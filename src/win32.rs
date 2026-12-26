//! @file src/win32.rs
//! @brief Windows 네이티브 API(레지스트리·프로세스·서비스·권한) 안전 래퍼

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoot {
    Hklm,
    Hkcu,
}

impl RegRoot {
    pub fn short_name(self) -> &'static str {
        match self {
            RegRoot::Hklm => "HKLM",
            RegRoot::Hkcu => "HKCU",
        }
    }

    pub fn from_short_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(RegRoot::Hklm),
            "HKCU" | "HKEY_CURRENT_USER" => Some(RegRoot::Hkcu),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegView {
    Default,
    Wow64_64,
    Wow64_32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    AlreadyAbsent,
}

pub fn classify_win32_delete_status(status: u32) -> Result<DeleteOutcome, u32> {
    match status {
        0 => Ok(DeleteOutcome::Deleted),
        2 | 3 => Ok(DeleteOutcome::AlreadyAbsent),
        other => Err(other),
    }
}

#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub image_name: String,
    pub exe_path: String,
    pub working_set_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RawService {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub pid: u32,
}

#[cfg(windows)]
mod imp {
    use super::{classify_win32_delete_status, DeleteOutcome, RawProcess, RawService, RegRoot, RegView};
    use std::ffi::OsStr;
    use std::io::IsTerminal;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND,
        ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
        ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, SYSTEMTIME,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
        RegQueryInfoKeyW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW,
        SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
        SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
        SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_STATE_ALL,
        SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_SYSTEM_START, SERVICE_WIN32,
    };
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn root_hkey(root: RegRoot) -> HKEY {
        match root {
            RegRoot::Hklm => HKEY_LOCAL_MACHINE,
            RegRoot::Hkcu => HKEY_CURRENT_USER,
        }
    }

    fn view_flag(view: RegView) -> u32 {
        match view {
            RegView::Default => 0,
            RegView::Wow64_64 => KEY_WOW64_64KEY,
            RegView::Wow64_32 => KEY_WOW64_32KEY,
        }
    }

    pub fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn from_wide_slice(slice: &[u16]) -> String {
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..len])
    }

    pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }

    fn decode_reg_string(bytes: &[u8]) -> String {
        let u16_len = bytes.len() / 2;
        let mut wide = Vec::with_capacity(u16_len);
        for chunk in bytes.as_chunks::<2>().0 {
            wide.push(u16::from_le_bytes(*chunk));
        }
        from_wide_slice(&wide).trim_end_matches('\0').to_string()
    }

    pub fn local_timestamp_iso() -> String {
        let mut st: SYSTEMTIME = unsafe { zeroed() };
        unsafe {
            GetLocalTime(&mut st);
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }

    pub fn is_elevated() -> bool {
        let mut token: HANDLE = null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let _guard = HandleGuard(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut return_len: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty()
            && !arg
                .chars()
                .any(|c| c == ' ' || c == '\t' || c == '"' || c == '\n')
        {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    pub fn relaunch_elevated(args: &[String]) -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|err| format!("실행 파일 경로 조회 실패: {}", err))?;
        let exe_str = exe.to_string_lossy();
        let params = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let op_w = to_wide_null("runas");
        let exe_w = to_wide_null(&exe_str);
        let params_w = to_wide_null(&params);
        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                op_w.as_ptr(),
                exe_w.as_ptr(),
                if params.is_empty() {
                    null()
                } else {
                    params_w.as_ptr()
                },
                null(),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) > 32 {
            Ok(())
        } else {
            Err(format!(
                "관리자 승격 실행 실패 (ShellExecuteW 코드: {})",
                res as isize
            ))
        }
    }

    pub fn relaunch_elevated_and_wait(args: &[String]) -> Result<u32, String> {
        let exe = std::env::current_exe()
            .map_err(|err| format!("실행 파일 경로 조회 실패: {}", err))?;
        let exe_str = exe.to_string_lossy();
        let params = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let op_w = to_wide_null("runas");
        let exe_w = to_wide_null(&exe_str);
        let params_w = to_wide_null(&params);
        let dir_w = std::env::current_dir()
            .ok()
            .map(|d| to_wide_null(&d.to_string_lossy()));

        let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = op_w.as_ptr();
        sei.lpFile = exe_w.as_ptr();
        sei.lpParameters = if params.is_empty() {
            null()
        } else {
            params_w.as_ptr()
        };
        sei.lpDirectory = dir_w.as_ref().map_or(null(), |d| d.as_ptr());
        sei.nShow = SW_SHOWNORMAL;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err("관리자 권한 승격이 취소됨".into());
            }
            return Err(format!("관리자 승격 실행 실패 (ShellExecuteExW 코드: {})", err));
        }

        if sei.hProcess.is_null() {
            return Err("관리자 승격 프로세스 핸들을 얻지 못함".into());
        }
        let _guard = HandleGuard(sei.hProcess);

        let wait_res = unsafe { WaitForSingleObject(sei.hProcess, INFINITE) };
        if wait_res != 0 {
            return Err(format!(
                "관리자 승격 프로세스 대기 실패 (코드: {})",
                wait_res
            ));
        }

        let mut exit_code: u32 = 1;
        let code_ok = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) };
        if code_ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "관리자 승격 프로세스 종료 코드 조회 실패 (코드: {})",
                err
            ));
        }
        Ok(exit_code)
    }

    pub fn is_sole_console_owner() -> bool {
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return false;
        }
        let mut pids = [0u32; 2];
        let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
        count == 1 && pids[0] == unsafe { GetCurrentProcessId() }
    }

    pub fn enum_subkeys(root: RegRoot, subkey: &str, view: RegView) -> Result<Vec<String>, u32> {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                subkey_w.as_ptr(),
                0,
                KEY_READ | view_flag(view),
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        let _guard = RegKeyGuard(hkey);

        let mut names = Vec::new();
        let mut buf = vec![0u16; 512];
        let mut index = 0u32;
        loop {
            let mut len = buf.len() as u32;
            let st = unsafe {
                RegEnumKeyExW(
                    hkey,
                    index,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if st == ERROR_NO_MORE_ITEMS {
                break;
            }
            if st == ERROR_MORE_DATA {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if st != ERROR_SUCCESS {
                break;
            }
            names.push(from_wide_slice(&buf[..len as usize]));
            index += 1;
        }
        Ok(names)
    }

    pub fn read_string_value(
        root: RegRoot,
        subkey: &str,
        value_name: &str,
        view: RegView,
    ) -> Option<String> {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                subkey_w.as_ptr(),
                0,
                KEY_READ | view_flag(view),
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let _guard = RegKeyGuard(hkey);

        let value_w = to_wide_null(value_name);
        let value_ptr = if value_name.is_empty() {
            null()
        } else {
            value_w.as_ptr()
        };

        let mut buf = vec![0u8; 512];
        loop {
            let mut value_type: u32 = 0;
            let mut data_len: u32 = buf.len() as u32;
            let st = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_ptr,
                    null(),
                    &mut value_type,
                    buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if st == ERROR_MORE_DATA {
                buf.resize(data_len.max((buf.len() * 2) as u32) as usize, 0);
                continue;
            }
            if st != ERROR_SUCCESS {
                return None;
            }
            if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
                return None;
            }
            let text = decode_reg_string(&buf[..data_len as usize]);
            return Some(text);
        }
    }

    pub fn enum_string_values(
        root: RegRoot,
        subkey: &str,
        view: RegView,
    ) -> Result<Vec<(String, String)>, u32> {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                subkey_w.as_ptr(),
                0,
                KEY_READ | view_flag(view),
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        let _guard = RegKeyGuard(hkey);

        let mut results = Vec::new();
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 2048];
        let mut index = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut value_type: u32 = 0;
            let st = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut value_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if st == ERROR_NO_MORE_ITEMS {
                break;
            }
            if st == ERROR_MORE_DATA {
                if name_len as usize >= name_buf.len() {
                    name_buf.resize(name_buf.len() * 2, 0);
                } else {
                    data_buf.resize(data_len.max((data_buf.len() * 2) as u32) as usize, 0);
                }
                continue;
            }
            if st != ERROR_SUCCESS {
                break;
            }
            if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
                let name = from_wide_slice(&name_buf[..name_len as usize]);
                let data = decode_reg_string(&data_buf[..data_len as usize]);
                results.push((name, data));
            }
            index += 1;
        }
        Ok(results)
    }

    pub fn inspect_reg_key(
        root: RegRoot,
        subkey: &str,
        view: RegView,
    ) -> Result<Option<(usize, usize)>, u32> {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                subkey_w.as_ptr(),
                0,
                KEY_READ | view_flag(view),
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status == ERROR_ACCESS_DENIED {
            return Ok(Some((0, 0)));
        }
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        let _guard = RegKeyGuard(hkey);

        let mut subkey_count: u32 = 0;
        let mut value_count: u32 = 0;
        let info_st = unsafe {
            RegQueryInfoKeyW(
                hkey,
                null_mut(),
                null_mut(),
                null(),
                &mut subkey_count,
                null_mut(),
                null_mut(),
                &mut value_count,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if info_st == ERROR_SUCCESS {
            Ok(Some((subkey_count as usize, value_count as usize)))
        } else {
            Ok(Some((0, 0)))
        }
    }

    pub fn delete_reg_value(
        root: RegRoot,
        subkey: &str,
        value_name: &str,
        view: RegView,
    ) -> Result<DeleteOutcome, String> {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE | view_flag(view),
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(DeleteOutcome::AlreadyAbsent);
        }
        if status != ERROR_SUCCESS {
            return Err(format!(
                "레지스트리 키 열기 실패 ({}\\{}, 코드 {})",
                root.short_name(),
                subkey,
                status
            ));
        }
        let _guard = RegKeyGuard(hkey);
        let del_st = unsafe { RegDeleteValueW(hkey, value_w.as_ptr()) };
        match classify_win32_delete_status(del_st) {
            Ok(outcome) => Ok(outcome),
            Err(code) => Err(format!(
                "레지스트리 값 삭제 실패 ({}\\{} [{}], 코드 {})",
                root.short_name(),
                subkey,
                value_name,
                code
            )),
        }
    }

    pub fn delete_reg_tree(
        root: RegRoot,
        subkey: &str,
        view: RegView,
    ) -> Result<DeleteOutcome, String> {
        let trimmed = subkey.trim();
        if trimmed.is_empty() {
            return Err("잘못된 레지스트리 삭제 경로: 빈 경로".into());
        }
        let (parent, leaf) = match trimmed.rsplit_once('\\') {
            Some((p, l)) if !p.is_empty() && !l.is_empty() => (p, l),
            _ => return Err(format!("잘못된 레지스트리 삭제 경로: {}", subkey)),
        };
        let parent_w = to_wide_null(parent);
        let leaf_w = to_wide_null(leaf);
        let mut hkey: HKEY = null_mut();
        let status = unsafe {
            RegOpenKeyExW(
                root_hkey(root),
                parent_w.as_ptr(),
                0,
                KEY_WRITE | view_flag(view),
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(DeleteOutcome::AlreadyAbsent);
        }
        if status != ERROR_SUCCESS {
            return Err(format!(
                "레지스트리 부모 키 열기 실패 ({}\\{}, 코드 {})",
                root.short_name(),
                parent,
                status
            ));
        }
        let _guard = RegKeyGuard(hkey);
        let del_st = unsafe { RegDeleteTreeW(hkey, leaf_w.as_ptr()) };
        match classify_win32_delete_status(del_st) {
            Ok(outcome) => Ok(outcome),
            Err(code) => Err(format!(
                "레지스트리 하위 트리 삭제 실패 ({}\\{}, 코드 {})",
                root.short_name(),
                trimmed,
                code
            )),
        }
    }

    pub fn enumerate_processes() -> Result<Vec<RawProcess>, String> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return Err("프로세스 스냅샷 생성 실패 (CreateToolhelp32Snapshot)".into());
        }
        let _guard = HandleGuard(snap);

        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        let mut out = Vec::new();
        if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
            return Ok(out);
        }
        loop {
            let pid = entry.th32ProcessID;
            let image_name = from_wide_slice(&entry.szExeFile);
            let (working_set_bytes, exe_path) = query_process_details(pid);
            out.push(RawProcess {
                pid,
                image_name,
                exe_path,
                working_set_bytes,
            });
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
        Ok(out)
    }

    fn query_process_details(pid: u32) -> (u64, String) {
        if pid == 0 {
            return (0, String::new());
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return (0, String::new());
        }
        let _guard = HandleGuard(handle);
        let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                handle,
                &mut counters,
                size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
        };
        let working_set_bytes = if ok != 0 {
            counters.WorkingSetSize as u64
        } else {
            0
        };

        let mut buf = vec![0u16; 260];
        let mut exe_path = String::new();
        loop {
            let mut len = buf.len() as u32;
            let path_ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
            if path_ok != 0 {
                exe_path = from_wide_slice(&buf[..len as usize]);
                break;
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_INSUFFICIENT_BUFFER && buf.len() < 4096 {
                buf.resize((buf.len() * 2).min(4096), 0);
                continue;
            }
            break;
        }
        (working_set_bytes, exe_path)
    }

    pub fn terminate_process(pid: u32) -> Result<(), String> {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!("프로세스 열기 실패 (PID {})", pid));
        }
        let _guard = HandleGuard(handle);
        let ok = unsafe { TerminateProcess(handle, 1) };
        if ok != 0 {
            Ok(())
        } else {
            Err(format!("프로세스 종료 실패 (PID {})", pid))
        }
    }

    fn service_state_label(state: u32) -> &'static str {
        match state {
            SERVICE_RUNNING => "RUNNING",
            SERVICE_STOPPED => "STOPPED",
            2 => "START_PENDING",
            3 => "STOP_PENDING",
            5 => "CONTINUE_PENDING",
            6 => "PAUSE_PENDING",
            7 => "PAUSED",
            _ => "UNKNOWN",
        }
    }

    pub fn enumerate_services() -> Result<Vec<RawService>, String> {
        let scm = unsafe {
            OpenSCManagerW(
                null(),
                null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if scm.is_null() {
            return Err("서비스 관리자 열기 실패 (OpenSCManagerW)".into());
        }
        let _guard = ScHandleGuard(scm);

        let mut buf: Vec<u64> = Vec::new();
        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let mut resume_handle: u32 = 0;

        loop {
            let buf_bytes = (buf.len() * size_of::<u64>()) as u32;
            let buf_ptr = if buf.is_empty() {
                null_mut()
            } else {
                buf.as_mut_ptr().cast::<u8>()
            };
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf_ptr,
                    buf_bytes,
                    &mut bytes_needed,
                    &mut services_returned,
                    &mut resume_handle,
                    null(),
                )
            };
            if ok != 0 {
                break;
            }
            let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER {
                let target_bytes = (bytes_needed as usize).max(buf_bytes as usize + 65536);
                let words = target_bytes.div_ceil(size_of::<u64>());
                buf.resize(words, 0);
                continue;
            }
            return Err(format!(
                "서비스 열거 실패 (EnumServicesStatusExW 코드 {})",
                err
            ));
        }

        let ptr = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
        let mut services = Vec::with_capacity(services_returned as usize);
        for i in 0..services_returned as usize {
            let item = unsafe { &*ptr.add(i) };
            let name = unsafe { from_wide_ptr(item.lpServiceName) };
            let display_name = unsafe { from_wide_ptr(item.lpDisplayName) };
            services.push(RawService {
                name,
                display_name,
                state: service_state_label(item.ServiceStatusProcess.dwCurrentState).to_string(),
                pid: item.ServiceStatusProcess.dwProcessId,
            });
        }
        Ok(services)
    }

    pub fn query_service_start_type(service_name: &str) -> String {
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return "UNKNOWN".into();
        }
        let _scm_guard = ScHandleGuard(scm);

        let name_w = to_wide_null(service_name);
        let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG) };
        if svc.is_null() {
            return "UNKNOWN".into();
        }
        let _svc_guard = ScHandleGuard(svc);

        let mut needed: u32 = 0;
        unsafe {
            QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return "UNKNOWN".into();
        }
        let words = (needed as usize).div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let ok = unsafe {
            QueryServiceConfigW(
                svc,
                buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                (words * size_of::<u64>()) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return "UNKNOWN".into();
        }
        let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
        match cfg.dwStartType {
            SERVICE_BOOT_START => "BOOT_START".into(),
            SERVICE_SYSTEM_START => "SYSTEM_START".into(),
            SERVICE_AUTO_START => "AUTO_START".into(),
            SERVICE_DEMAND_START => "DEMAND_START".into(),
            SERVICE_DISABLED => "DISABLED".into(),
            _ => "UNKNOWN".into(),
        }
    }

    pub fn stop_service(service_name: &str) -> Result<(), String> {
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err("서비스 관리자 열기 실패 (OpenSCManagerW)".into());
        }
        let _scm_guard = ScHandleGuard(scm);

        let name_w = to_wide_null(service_name);
        let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_STOP) };
        if svc.is_null() {
            return Err(format!("서비스 열기 실패 ({})", service_name));
        }
        let _svc_guard = ScHandleGuard(svc);

        let mut status: SERVICE_STATUS = unsafe { zeroed() };
        let ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if err == ERROR_SERVICE_NOT_ACTIVE {
            Ok(())
        } else {
            Err(format!("서비스 정지 실패 ({}, 코드 {})", service_name, err))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{DeleteOutcome, RawProcess, RawService, RegRoot, RegView};

    pub fn local_timestamp_iso() -> String {
        "1970-01-01 00:00:00".into()
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn relaunch_elevated(_args: &[String]) -> Result<(), String> {
        Err("Windows 전용 기능".into())
    }
    pub fn relaunch_elevated_and_wait(_args: &[String]) -> Result<u32, String> {
        Err("Windows 전용 기능".into())
    }
    pub fn is_sole_console_owner() -> bool {
        false
    }
    pub fn enum_subkeys(_root: RegRoot, _subkey: &str, _view: RegView) -> Result<Vec<String>, u32> {
        Err(1)
    }
    pub fn read_string_value(
        _root: RegRoot,
        _subkey: &str,
        _value_name: &str,
        _view: RegView,
    ) -> Option<String> {
        None
    }
    pub fn enum_string_values(
        _root: RegRoot,
        _subkey: &str,
        _view: RegView,
    ) -> Result<Vec<(String, String)>, u32> {
        Err(1)
    }
    pub fn inspect_reg_key(
        _root: RegRoot,
        _subkey: &str,
        _view: RegView,
    ) -> Result<Option<(usize, usize)>, u32> {
        Err(1)
    }
    pub fn delete_reg_value(
        _root: RegRoot,
        _subkey: &str,
        _value_name: &str,
        _view: RegView,
    ) -> Result<DeleteOutcome, String> {
        Err("Windows 전용 기능".into())
    }
    pub fn delete_reg_tree(
        _root: RegRoot,
        _subkey: &str,
        _view: RegView,
    ) -> Result<DeleteOutcome, String> {
        Err("Windows 전용 기능".into())
    }
    pub fn enumerate_processes() -> Result<Vec<RawProcess>, String> {
        Err("Windows 전용 기능".into())
    }
    pub fn terminate_process(_pid: u32) -> Result<(), String> {
        Err("Windows 전용 기능".into())
    }
    pub fn enumerate_services() -> Result<Vec<RawService>, String> {
        Err("Windows 전용 기능".into())
    }
    pub fn query_service_start_type(_service_name: &str) -> String {
        "UNKNOWN".into()
    }
    pub fn stop_service(_service_name: &str) -> Result<(), String> {
        Err("Windows 전용 기능".into())
    }
}

pub use imp::{
    delete_reg_tree, delete_reg_value, enum_string_values, enum_subkeys, enumerate_processes,
    enumerate_services, inspect_reg_key, is_elevated, is_sole_console_owner, local_timestamp_iso,
    query_service_start_type, read_string_value, relaunch_elevated, relaunch_elevated_and_wait,
    stop_service, terminate_process,
};
