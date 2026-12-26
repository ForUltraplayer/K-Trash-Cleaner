//! @file src/scanner.rs
//! @brief 무권한 7계층 읽기 전용 K-보안 스캐너 및 시스템 진단

use crate::catalog::{self, Category, Signature};
use crate::config::UserConfig;
use crate::win32::{self, RegRoot, RegView};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

const MAX_FOLDER_WALK_DEPTH: usize = 8;
const MAX_FOLDER_WALK_ENTRIES: usize = 5_000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledEntry {
    pub display_name: String,
    pub publisher: String,
    pub display_version: String,
    pub install_date: String,
    pub quiet_uninstall_string: String,
    pub uninstall_string: String,
    pub registry_key: String,
    pub root: String,
    pub view: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub image_name: String,
    pub working_set_bytes: u64,
    pub working_set_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_type: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub kind: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub root: String,
    pub view: String,
    pub subkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeHostEntry {
    pub browser: String,
    pub host_name: String,
    pub manifest_path: String,
    pub registry_key: String,
    pub root: String,
    pub view: String,
    pub subkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskFolderEntry {
    pub path: String,
    pub root_label: String,
    pub relative_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub total_mb: f64,
    pub is_empty: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorRegistryEntry {
    pub vendor_key: String,
    pub registry_key: String,
    pub root: String,
    pub view: String,
    pub subkey: String,
    pub subkey_count: usize,
    pub value_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedApp {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub category: Category,
    pub category_label: String,
    pub ignored: bool,
    pub installed: Vec<InstalledEntry>,
    pub processes: Vec<ProcessEntry>,
    pub services: Vec<ServiceEntry>,
    pub startup_entries: Vec<StartupEntry>,
    pub native_hosts: Vec<NativeHostEntry>,
    #[serde(default)]
    pub disk_folders: Vec<DiskFolderEntry>,
    #[serde(default)]
    pub vendor_registry: Vec<VendorRegistryEntry>,
    pub total_ram_bytes: u64,
    pub total_ram_mb: f64,
    #[serde(default)]
    pub total_disk_bytes: u64,
    #[serde(default)]
    pub total_disk_mb: f64,
    pub running_service_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerHealth {
    pub layer: String,
    pub label: String,
    pub ok: bool,
    pub scanned_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub detected_apps: usize,
    pub ignored_matches_hidden: usize,
    pub installed_entries: usize,
    pub process_entries: usize,
    pub running_services: usize,
    pub total_services: usize,
    pub startup_entries: usize,
    pub native_host_entries: usize,
    #[serde(default)]
    pub disk_folder_entries: usize,
    #[serde(default)]
    pub total_disk_bytes: u64,
    #[serde(default)]
    pub total_disk_mb: f64,
    #[serde(default)]
    pub vendor_registry_entries: usize,
    pub total_ram_bytes: u64,
    pub total_ram_mb: f64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: String,
    pub elevated: bool,
    pub layers: Vec<LayerHealth>,
    pub summary: ScanSummary,
    pub detected: Vec<DetectedApp>,
}

#[derive(Debug, Clone, Default)]
pub struct SystemSnapshot {
    pub installed: Vec<InstalledEntry>,
    pub processes: Vec<ProcessEntry>,
    pub services: Vec<ServiceEntry>,
    pub startup_entries: Vec<StartupEntry>,
    pub native_hosts: Vec<NativeHostEntry>,
    pub disk_folders: Vec<DiskFolderEntry>,
    pub vendor_registry: Vec<VendorRegistryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub elevated: bool,
    pub layers_ok: usize,
    pub layers_total: usize,
    pub layers: Vec<LayerHealth>,
    pub config_path: String,
    pub config_exists: bool,
    pub ignored_count: usize,
    pub custom_rule_count: usize,
    pub builtin_catalog_count: usize,
    pub effective_catalog_count: usize,
}

pub fn bytes_to_mb(bytes: u64) -> f64 {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    (mb * 100.0).round() / 100.0
}

pub fn scan_exit_code(report: &ScanReport) -> i32 {
    if report.detected.is_empty() {
        0
    } else {
        2
    }
}

pub fn extract_command_exe_name(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe_path = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let end = pos + 4;
            let after = trimmed.as_bytes().get(end).copied();
            if after.is_none() || after == Some(b' ') || after == Some(b'\t') {
                &trimmed[..end]
            } else {
                trimmed.split_whitespace().next()?
            }
        } else {
            trimmed.split_whitespace().next()?
        }
    };
    let file_name = exe_path.rsplit(['\\', '/']).next()?.trim();
    if file_name.is_empty() {
        None
    } else {
        Some(file_name.to_string())
    }
}

fn view_label(view: RegView) -> &'static str {
    match view {
        RegView::Wow64_64 => "64",
        RegView::Wow64_32 => "32",
        RegView::Default => "default",
    }
}

fn collect_uninstall_entries() -> (Vec<InstalledEntry>, LayerHealth) {
    let targets = [
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            RegView::Wow64_64,
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            RegView::Wow64_32,
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            RegRoot::Hkcu,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            RegView::Default,
            "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    let mut entries = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut any_ok = false;
    let mut first_err: Option<String> = None;

    for (root, subkey, view, label_prefix) in targets {
        match win32::enum_subkeys(root, subkey, view) {
            Ok(subkeys) => {
                any_ok = true;
                for name in subkeys {
                    let item_path = format!("{}\\{}", subkey, name);
                    let display_key = format!("{}\\{}", label_prefix, name);
                    if !seen_keys.insert(display_key.to_ascii_lowercase()) {
                        continue;
                    }
                    let display_name = win32::read_string_value(root, &item_path, "DisplayName", view)
                        .unwrap_or_default();
                    if display_name.trim().is_empty() {
                        continue;
                    }
                    let publisher = win32::read_string_value(root, &item_path, "Publisher", view)
                        .unwrap_or_default();
                    let display_version =
                        win32::read_string_value(root, &item_path, "DisplayVersion", view)
                            .unwrap_or_default();
                    let install_date =
                        win32::read_string_value(root, &item_path, "InstallDate", view)
                            .unwrap_or_default();
                    let quiet_uninstall_string =
                        win32::read_string_value(root, &item_path, "QuietUninstallString", view)
                            .unwrap_or_default();
                    let uninstall_string =
                        win32::read_string_value(root, &item_path, "UninstallString", view)
                            .unwrap_or_default();
                    entries.push(InstalledEntry {
                        display_name: display_name.trim().to_string(),
                        publisher: publisher.trim().to_string(),
                        display_version: display_version.trim().to_string(),
                        install_date: install_date.trim().to_string(),
                        quiet_uninstall_string: quiet_uninstall_string.trim().to_string(),
                        uninstall_string: uninstall_string.trim().to_string(),
                        registry_key: display_key,
                        root: root.short_name().to_string(),
                        view: view_label(view).to_string(),
                    });
                }
            }
            Err(code) => {
                if first_err.is_none() {
                    first_err = Some(format!("{} (오류 코드 {})", label_prefix, code));
                }
            }
        }
    }

    let health = LayerHealth {
        layer: "uninstall".into(),
        label: "설치 프로그램(Uninstall)".into(),
        ok: any_ok,
        scanned_count: entries.len(),
        error: if any_ok { None } else { first_err },
    };
    (entries, health)
}

fn collect_processes() -> (Vec<ProcessEntry>, LayerHealth) {
    match win32::enumerate_processes() {
        Ok(raw) => {
            let entries: Vec<ProcessEntry> = raw
                .into_iter()
                .map(|p| ProcessEntry {
                    pid: p.pid,
                    image_name: p.image_name,
                    working_set_bytes: p.working_set_bytes,
                    working_set_mb: bytes_to_mb(p.working_set_bytes),
                })
                .collect();
            let health = LayerHealth {
                layer: "processes".into(),
                label: "실행 프로세스".into(),
                ok: true,
                scanned_count: entries.len(),
                error: None,
            };
            (entries, health)
        }
        Err(err) => (
            Vec::new(),
            LayerHealth {
                layer: "processes".into(),
                label: "실행 프로세스".into(),
                ok: false,
                scanned_count: 0,
                error: Some(err),
            },
        ),
    }
}

fn collect_services() -> (Vec<ServiceEntry>, LayerHealth) {
    match win32::enumerate_services() {
        Ok(raw) => {
            let entries: Vec<ServiceEntry> = raw
                .into_iter()
                .map(|s| ServiceEntry {
                    name: s.name,
                    display_name: s.display_name,
                    state: s.state,
                    start_type: "UNKNOWN".into(),
                    pid: s.pid,
                })
                .collect();
            let health = LayerHealth {
                layer: "services".into(),
                label: "Windows 서비스".into(),
                ok: true,
                scanned_count: entries.len(),
                error: None,
            };
            (entries, health)
        }
        Err(err) => (
            Vec::new(),
            LayerHealth {
                layer: "services".into(),
                label: "Windows 서비스".into(),
                ok: false,
                scanned_count: 0,
                error: Some(err),
            },
        ),
    }
}

fn collect_startup_entries() -> (Vec<StartupEntry>, LayerHealth) {
    let reg_targets = [
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            RegView::Wow64_64,
            "HKLM\\...\\Run",
        ),
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            RegView::Wow64_32,
            "HKLM\\WOW6432Node\\...\\Run",
        ),
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            RegView::Wow64_64,
            "HKLM\\...\\RunOnce",
        ),
        (
            RegRoot::Hklm,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            RegView::Wow64_32,
            "HKLM\\WOW6432Node\\...\\RunOnce",
        ),
        (
            RegRoot::Hkcu,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            RegView::Default,
            "HKCU\\...\\Run",
        ),
        (
            RegRoot::Hkcu,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            RegView::Default,
            "HKCU\\...\\RunOnce",
        ),
    ];

    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut any_ok = false;

    for (root, subkey, view, label) in reg_targets {
        if let Ok(values) = win32::enum_string_values(root, subkey, view) {
            any_ok = true;
            for (name, command) in values {
                let dedup_key = format!(
                    "reg|{}|{}|{}|{}",
                    root.short_name(),
                    subkey.to_ascii_lowercase(),
                    name.to_ascii_lowercase(),
                    command.to_ascii_lowercase()
                );
                if !seen.insert(dedup_key) {
                    continue;
                }
                entries.push(StartupEntry {
                    kind: "registry".into(),
                    name,
                    command,
                    location: label.into(),
                    root: root.short_name().into(),
                    view: view_label(view).into(),
                    subkey: subkey.into(),
                });
            }
        }
    }

    let mut folders = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        folders.push((
            Path::new(&appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            "User Startup",
        ));
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        folders.push((
            Path::new(&program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
            "Common Startup",
        ));
    }

    for (folder, label) in folders {
        if let Ok(read_dir) = fs::read_dir(&folder) {
            any_ok = true;
            for item in read_dir.flatten() {
                let path = item.path();
                if !path.is_file() {
                    continue;
                }
                let file_name = match path.file_name().and_then(|n| n.to_str()) {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                if file_name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !matches!(ext.as_str(), "lnk" | "exe" | "bat" | "cmd") {
                    continue;
                }
                entries.push(StartupEntry {
                    kind: "startup_folder".into(),
                    name: file_name,
                    command: path.to_string_lossy().to_string(),
                    location: label.into(),
                    root: String::new(),
                    view: String::new(),
                    subkey: String::new(),
                });
            }
        }
    }

    let health = LayerHealth {
        layer: "startup".into(),
        label: "자동 시작(Run/Startup)".into(),
        ok: any_ok,
        scanned_count: entries.len(),
        error: if any_ok {
            None
        } else {
            Some("자동 시작 경로 접근 실패".into())
        },
    };
    (entries, health)
}

fn collect_native_hosts() -> (Vec<NativeHostEntry>, LayerHealth) {
    let browsers = [
        ("Chrome", "SOFTWARE\\Google\\Chrome\\NativeMessagingHosts"),
        ("Edge", "SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts"),
        (
            "Whale",
            "SOFTWARE\\Naver\\Naver Whale\\NativeMessagingHosts",
        ),
        (
            "Brave",
            "SOFTWARE\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts",
        ),
    ];
    let scopes = [
        (RegRoot::Hklm, RegView::Wow64_64),
        (RegRoot::Hklm, RegView::Wow64_32),
        (RegRoot::Hkcu, RegView::Default),
    ];

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for (browser, base_key) in browsers {
        for (root, view) in scopes {
            if let Ok(hosts) = win32::enum_subkeys(root, base_key, view) {
                for host_name in hosts {
                    let full_subkey = format!("{}\\{}", base_key, host_name);
                    let dedup_key = format!(
                        "{}|{}|{}|{}",
                        browser,
                        root.short_name(),
                        view_label(view),
                        host_name.to_ascii_lowercase()
                    );
                    if !seen.insert(dedup_key) {
                        continue;
                    }
                    let manifest_path =
                        win32::read_string_value(root, &full_subkey, "", view).unwrap_or_default();
                    let view_suffix = if root == RegRoot::Hklm && view == RegView::Wow64_32 {
                        " (WOW6432Node)"
                    } else {
                        ""
                    };
                    entries.push(NativeHostEntry {
                        browser: browser.into(),
                        host_name,
                        manifest_path,
                        registry_key: format!(
                            "{}\\{}{}",
                            root.short_name(),
                            full_subkey,
                            view_suffix
                        ),
                        root: root.short_name().into(),
                        view: view_label(view).into(),
                        subkey: full_subkey,
                    });
                }
            }
        }
    }

    // NativeMessagingHosts keys may not exist on clean machines; registry queries still succeeded.
    let health = LayerHealth {
        layer: "native_messaging".into(),
        label: "브라우저 NativeMessagingHosts".into(),
        ok: true,
        scanned_count: entries.len(),
        error: None,
    };
    (entries, health)
}

pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn known_folder_roots() -> Vec<(String, PathBuf)> {
    let vars = [
        ("ProgramFiles", "ProgramFiles"),
        ("ProgramFiles(x86)", "ProgramFiles(x86)"),
        ("ProgramData", "ProgramData"),
        ("LOCALAPPDATA", "LOCALAPPDATA"),
    ];
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for (label, env_key) in vars {
        if let Some(val) = std::env::var_os(env_key) {
            if val.is_empty() {
                continue;
            }
            let path = PathBuf::from(val);
            let norm = path
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            if seen.insert(norm) {
                roots.push((label.to_string(), path));
            }
        }
    }
    roots
}

pub fn known_folder_root_paths() -> Vec<PathBuf> {
    known_folder_roots().into_iter().map(|(_, p)| p).collect()
}

pub fn custom_folder_roots() -> Vec<(String, PathBuf)> {
    let mut roots = known_folder_roots();
    let temp = std::env::temp_dir();
    let norm = temp
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if !temp.as_os_str().is_empty()
        && !roots.iter().any(|(_, p)| {
            p.to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(&norm)
        })
    {
        roots.push(("TEMP".to_string(), temp));
    }
    roots
}

fn path_component_eq_ci(a: &Component<'_>, b: &Component<'_>) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

fn relative_under_root(target: &Path, root: &Path) -> Option<String> {
    if !target.is_absolute()
        || !root.is_absolute()
        || target.components().any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let target_comps: Vec<Component<'_>> = target.components().collect();
    let root_comps: Vec<Component<'_>> = root.components().collect();
    if target_comps.len() <= root_comps.len() {
        return None;
    }
    if !root_comps
        .iter()
        .zip(target_comps.iter())
        .all(|(rc, tc)| path_component_eq_ci(rc, tc))
    {
        return None;
    }
    let rel_parts: Vec<String> = target_comps[root_comps.len()..]
        .iter()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    Some(rel_parts.join("\\"))
}

fn resolve_non_reparse_dir(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = root.to_path_buf();
    for seg in rel.split('\\') {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if is_reparse_point(&meta) || !meta.is_dir() {
            return None;
        }
    }
    Some(cur)
}

fn measure_folder_no_follow(dir: &Path) -> (usize, usize, u64, bool) {
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut file_count = 0usize;
    let mut subdir_count = 0usize;
    let mut total_bytes = 0u64;
    let mut visited_entries = 0usize;
    let mut truncated = false;

    while let Some((current, depth)) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&current) else {
            continue;
        };
        for item in read_dir.flatten() {
            if visited_entries >= MAX_FOLDER_WALK_ENTRIES {
                truncated = true;
                return (file_count, subdir_count, total_bytes, truncated);
            }
            visited_entries += 1;

            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                subdir_count += 1;
                if depth < MAX_FOLDER_WALK_DEPTH {
                    stack.push((path, depth + 1));
                } else {
                    truncated = true;
                }
            } else if meta.is_file() {
                file_count += 1;
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }

    (file_count, subdir_count, total_bytes, truncated)
}

pub fn collect_disk_folders_from_roots(
    roots: &[(String, PathBuf)],
) -> (Vec<DiskFolderEntry>, LayerHealth) {
    collect_disk_folders_with_custom(roots, &[])
}

pub fn collect_disk_folders_with_custom(
    roots: &[(String, PathBuf)],
    custom_rules: &[Signature],
) -> (Vec<DiskFolderEntry>, LayerHealth) {
    let mut entries = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut any_root_ok = false;

    for (root_label, root_path) in roots {
        let Ok(root_meta) = fs::symlink_metadata(root_path) else {
            continue;
        };
        if !root_meta.is_dir() || is_reparse_point(&root_meta) {
            continue;
        }
        any_root_ok = true;

        for rel in catalog::ALLOWED_VENDOR_FOLDERS {
            if !catalog::is_allowed_vendor_folder_rel(rel) {
                continue;
            }
            let Some(candidate) = resolve_non_reparse_dir(root_path, rel) else {
                continue;
            };
            let key = candidate
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            if !seen_paths.insert(key) {
                continue;
            }
            let (file_count, subdir_count, total_bytes, truncated) =
                measure_folder_no_follow(&candidate);
            let is_empty = file_count == 0 && subdir_count == 0 && !truncated;
            entries.push(DiskFolderEntry {
                path: candidate.to_string_lossy().to_string(),
                root_label: root_label.clone(),
                relative_path: (*rel).to_string(),
                file_count,
                total_bytes,
                total_mb: bytes_to_mb(total_bytes),
                is_empty,
                truncated,
            });
        }
    }

    if !custom_rules.is_empty() {
        let mut custom_roots: Vec<(String, PathBuf)> = roots.to_vec();
        let temp = std::env::temp_dir();
        let temp_norm = temp
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if !temp.as_os_str().is_empty()
            && !custom_roots.iter().any(|(_, p)| {
                p.to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&temp_norm)
            })
        {
            custom_roots.push(("TEMP".to_string(), temp));
        }

        let valid_custom_roots: Vec<(String, PathBuf)> = custom_roots
            .into_iter()
            .filter(|(_, root_path)| {
                fs::symlink_metadata(root_path)
                    .map(|m| m.is_dir() && !is_reparse_point(&m))
                    .unwrap_or(false)
            })
            .collect();
        if !valid_custom_roots.is_empty() {
            any_root_ok = true;
        }

        for raw in catalog::custom_folder_paths(custom_rules) {
            let raw_path = Path::new(&raw);
            let candidates: Vec<(String, PathBuf, String)> = if raw_path.is_absolute() {
                valid_custom_roots
                    .iter()
                    .find_map(|(root_label, root_path)| {
                        let rel = relative_under_root(raw_path, root_path)?;
                        if !catalog::is_safe_custom_vendor_rel(&rel) {
                            return None;
                        }
                        let candidate = resolve_non_reparse_dir(root_path, &rel)?;
                        Some((root_label.clone(), candidate, rel))
                    })
                    .into_iter()
                    .collect()
            } else if catalog::is_safe_custom_vendor_rel(&raw) {
                valid_custom_roots
                    .iter()
                    .filter_map(|(root_label, root_path)| {
                        let candidate = resolve_non_reparse_dir(root_path, &raw)?;
                        Some((root_label.clone(), candidate, raw.replace('/', "\\")))
                    })
                    .collect()
            } else {
                Vec::new()
            };

            for (root_label, candidate, rel) in candidates {
                let key = candidate
                    .to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .to_ascii_lowercase();
                if !seen_paths.insert(key) {
                    continue;
                }
                let (file_count, subdir_count, total_bytes, truncated) =
                    measure_folder_no_follow(&candidate);
                let is_empty = file_count == 0 && subdir_count == 0 && !truncated;
                entries.push(DiskFolderEntry {
                    path: candidate.to_string_lossy().to_string(),
                    root_label,
                    relative_path: rel,
                    file_count,
                    total_bytes,
                    total_mb: bytes_to_mb(total_bytes),
                    is_empty,
                    truncated,
                });
            }
        }
    }

    let health = LayerHealth {
        layer: "disk_folders".into(),
        label: "벤더 잔여 폴더".into(),
        ok: any_root_ok,
        scanned_count: entries.len(),
        error: if any_root_ok {
            None
        } else {
            Some("기준 폴더 루트 접근 실패".into())
        },
    };
    (entries, health)
}

fn collect_disk_folders(custom_rules: &[Signature]) -> (Vec<DiskFolderEntry>, LayerHealth) {
    let roots = known_folder_roots();
    collect_disk_folders_with_custom(&roots, custom_rules)
}

fn collect_vendor_registry(custom_rules: &[Signature]) -> (Vec<VendorRegistryEntry>, LayerHealth) {
    let scopes = [
        (RegRoot::Hklm, RegView::Wow64_64, "HKLM\\SOFTWARE"),
        (
            RegRoot::Hklm,
            RegView::Wow64_32,
            "HKLM\\SOFTWARE\\WOW6432Node",
        ),
        (RegRoot::Hkcu, RegView::Default, "HKCU\\SOFTWARE"),
    ];

    let custom_keys = catalog::custom_vendor_registry_rels(custom_rules);
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut any_scope_ok = false;

    for (root, view, display_prefix) in scopes {
        if win32::inspect_reg_key(root, "SOFTWARE", view).is_ok() {
            any_scope_ok = true;
        }
        let all_keys = catalog::ALLOWED_VENDOR_REGISTRY_KEYS
            .iter()
            .map(|k| ((*k).to_string(), false))
            .chain(custom_keys.iter().map(|k| (k.clone(), true)));

        for (vendor_key, is_custom) in all_keys {
            let allowed_rel = if is_custom {
                catalog::is_safe_custom_vendor_rel(&vendor_key)
            } else {
                catalog::is_allowed_vendor_registry_rel(&vendor_key)
            };
            if !allowed_rel {
                continue;
            }
            let subkey = format!("SOFTWARE\\{}", vendor_key);
            let allowed_subkey = if is_custom {
                catalog::is_safe_custom_registry_subkey(&subkey, &custom_keys)
            } else {
                catalog::is_allowed_vendor_registry_subkey(&subkey)
            };
            if !allowed_subkey {
                continue;
            }
            let dedup_key = format!(
                "{}|{}|{}",
                root.short_name(),
                view_label(view),
                subkey.to_ascii_lowercase()
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            if let Ok(Some((subkey_count, value_count))) =
                win32::inspect_reg_key(root, &subkey, view)
            {
                entries.push(VendorRegistryEntry {
                    vendor_key,
                    registry_key: format!("{}\\{}", display_prefix, subkey_tail(&subkey)),
                    root: root.short_name().to_string(),
                    view: view_label(view).to_string(),
                    subkey,
                    subkey_count,
                    value_count,
                });
            }
        }
    }

    let health = LayerHealth {
        layer: "vendor_registry".into(),
        label: "벤더 레지스트리".into(),
        ok: any_scope_ok,
        scanned_count: entries.len(),
        error: if any_scope_ok {
            None
        } else {
            Some("벤더 레지스트리 루트 접근 실패".into())
        },
    };
    (entries, health)
}

fn subkey_tail(subkey: &str) -> &str {
    subkey
        .strip_prefix("SOFTWARE\\")
        .or_else(|| subkey.strip_prefix("software\\"))
        .unwrap_or(subkey)
}

pub fn collect_live_snapshot() -> (SystemSnapshot, Vec<LayerHealth>) {
    collect_live_snapshot_with_custom(&[])
}

pub fn collect_live_snapshot_with_custom(
    custom_rules: &[Signature],
) -> (SystemSnapshot, Vec<LayerHealth>) {
    let (installed, h1) = collect_uninstall_entries();
    let (processes, h2) = collect_processes();
    let (services, h3) = collect_services();
    let (startup_entries, h4) = collect_startup_entries();
    let (native_hosts, h5) = collect_native_hosts();
    let (disk_folders, h6) = collect_disk_folders(custom_rules);
    let (vendor_registry, h7) = collect_vendor_registry(custom_rules);

    let snapshot = SystemSnapshot {
        installed,
        processes,
        services,
        startup_entries,
        native_hosts,
        disk_folders,
        vendor_registry,
    };
    (snapshot, vec![h1, h2, h3, h4, h5, h6, h7])
}

fn best_remnant_owner_index<F>(sigs: &[Signature], has_core_hit: &[bool], matcher: F) -> Option<usize>
where
    F: Fn(&Signature) -> Option<usize>,
{
    let mut best: Option<(usize, (usize, bool))> = None;
    for (idx, sig) in sigs.iter().enumerate() {
        if let Some(specificity) = matcher(sig) {
            let score = (specificity, has_core_hit[idx]);
            match best {
                Some((_, best_score)) if score <= best_score => {}
                _ => best = Some((idx, score)),
            }
        }
    }
    best.map(|(idx, _)| idx)
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_snapshot(
    snapshot: &SystemSnapshot,
    sigs: &[Signature],
    ignored_ids: &[String],
    include_ignored: bool,
    elevated: bool,
    scanned_at: String,
    duration_ms: u64,
    layers: Vec<LayerHealth>,
) -> ScanReport {
    let empty_custom = HashSet::new();
    analyze_snapshot_with_custom(
        snapshot,
        sigs,
        &empty_custom,
        ignored_ids,
        include_ignored,
        elevated,
        scanned_at,
        duration_ms,
        layers,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_snapshot_with_custom(
    snapshot: &SystemSnapshot,
    sigs: &[Signature],
    custom_rule_ids: &HashSet<String>,
    ignored_ids: &[String],
    include_ignored: bool,
    elevated: bool,
    scanned_at: String,
    duration_ms: u64,
    layers: Vec<LayerHealth>,
) -> ScanReport {
    let ignored_lower: HashSet<String> = ignored_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    // Assign each NativeMessagingHosts key to at most one signature (host name > manifest path > longest pattern).
    let mut native_hosts_by_sig: Vec<Vec<NativeHostEntry>> = vec![Vec::new(); sigs.len()];
    for nh in &snapshot.native_hosts {
        if let Some(owner_idx) =
            catalog::best_native_host_signature_index(sigs, &nh.host_name, &nh.manifest_path)
        {
            native_hosts_by_sig[owner_idx].push(nh.clone());
        }
    }

    let mut installed_by_sig: Vec<Vec<InstalledEntry>> = Vec::with_capacity(sigs.len());
    let mut processes_by_sig: Vec<Vec<ProcessEntry>> = Vec::with_capacity(sigs.len());
    let mut services_by_sig: Vec<Vec<ServiceEntry>> = Vec::with_capacity(sigs.len());
    let mut startup_by_sig: Vec<Vec<StartupEntry>> = Vec::with_capacity(sigs.len());
    let mut has_core_hit: Vec<bool> = Vec::with_capacity(sigs.len());

    for (idx, sig) in sigs.iter().enumerate() {
        let installed: Vec<InstalledEntry> = snapshot
            .installed
            .iter()
            .filter(|e| catalog::matches_installed(sig, &e.display_name, &e.publisher))
            .cloned()
            .collect();

        let processes: Vec<ProcessEntry> = snapshot
            .processes
            .iter()
            .filter(|p| catalog::matches_process(sig, &p.image_name))
            .cloned()
            .collect();

        let services: Vec<ServiceEntry> = snapshot
            .services
            .iter()
            .filter(|s| catalog::matches_service(sig, &s.name, &s.display_name))
            .cloned()
            .collect();

        let startup_entries: Vec<StartupEntry> = snapshot
            .startup_entries
            .iter()
            .filter(|st| {
                let exe = extract_command_exe_name(&st.command);
                catalog::matches_startup(sig, &st.name, &st.command, exe.as_deref())
            })
            .cloned()
            .collect();

        let core_hit = !installed.is_empty()
            || !processes.is_empty()
            || !services.is_empty()
            || !startup_entries.is_empty()
            || !native_hosts_by_sig[idx].is_empty();

        installed_by_sig.push(installed);
        processes_by_sig.push(processes);
        services_by_sig.push(services);
        startup_by_sig.push(startup_entries);
        has_core_hit.push(core_hit);
    }

    // Assign each Layer 6 vendor folder and Layer 7 vendor registry key to at most one signature,
    // preferring signatures that already matched Layers 1-5.
    let mut folders_by_sig: Vec<Vec<DiskFolderEntry>> = vec![Vec::new(); sigs.len()];
    for folder in &snapshot.disk_folders {
        if let Some(owner_idx) = best_remnant_owner_index(sigs, &has_core_hit, |s| {
            let allow_custom = custom_rule_ids.contains(&s.id.to_ascii_lowercase());
            catalog::matches_disk_folder_for_sig(
                s,
                &folder.path,
                &folder.relative_path,
                allow_custom,
            )
        }) {
            folders_by_sig[owner_idx].push(folder.clone());
        }
    }

    let mut vreg_by_sig: Vec<Vec<VendorRegistryEntry>> = vec![Vec::new(); sigs.len()];
    for vr in &snapshot.vendor_registry {
        if let Some(owner_idx) = best_remnant_owner_index(sigs, &has_core_hit, |s| {
            let allow_custom = custom_rule_ids.contains(&s.id.to_ascii_lowercase());
            catalog::matches_vendor_registry_for_sig(s, &vr.vendor_key, allow_custom)
        }) {
            vreg_by_sig[owner_idx].push(vr.clone());
        }
    }

    let mut detected = Vec::new();
    let mut ignored_matches_hidden = 0usize;

    for (idx, sig) in sigs.iter().enumerate() {
        let installed = std::mem::take(&mut installed_by_sig[idx]);
        let processes = std::mem::take(&mut processes_by_sig[idx]);
        let services = std::mem::take(&mut services_by_sig[idx]);
        let startup_entries = std::mem::take(&mut startup_by_sig[idx]);
        let native_hosts = std::mem::take(&mut native_hosts_by_sig[idx]);
        let disk_folders = std::mem::take(&mut folders_by_sig[idx]);
        let vendor_registry = std::mem::take(&mut vreg_by_sig[idx]);

        if installed.is_empty()
            && processes.is_empty()
            && services.is_empty()
            && startup_entries.is_empty()
            && native_hosts.is_empty()
            && disk_folders.is_empty()
            && vendor_registry.is_empty()
        {
            continue;
        }

        let is_ignored = ignored_lower.contains(&sig.id.to_ascii_lowercase());
        if is_ignored && !include_ignored {
            ignored_matches_hidden += 1;
            continue;
        }

        let total_ram_bytes: u64 = processes.iter().map(|p| p.working_set_bytes).sum();
        let total_disk_bytes: u64 = disk_folders.iter().map(|f| f.total_bytes).sum();
        let running_service_count = services
            .iter()
            .filter(|s| s.state.eq_ignore_ascii_case("RUNNING"))
            .count();

        detected.push(DetectedApp {
            id: sig.id.clone(),
            name: sig.name.clone(),
            vendor: sig.vendor.clone(),
            category: sig.category,
            category_label: sig.category.label_ko().to_string(),
            ignored: is_ignored,
            installed,
            processes,
            services,
            startup_entries,
            native_hosts,
            disk_folders,
            vendor_registry,
            total_ram_bytes,
            total_ram_mb: bytes_to_mb(total_ram_bytes),
            total_disk_bytes,
            total_disk_mb: bytes_to_mb(total_disk_bytes),
            running_service_count,
        });
    }

    detected.sort_by(|a, b| {
        a.vendor
            .to_ascii_lowercase()
            .cmp(&b.vendor.to_ascii_lowercase())
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    let total_ram_bytes: u64 = detected.iter().map(|a| a.total_ram_bytes).sum();
    let total_disk_bytes: u64 = detected.iter().map(|a| a.total_disk_bytes).sum();
    let summary = ScanSummary {
        detected_apps: detected.len(),
        ignored_matches_hidden,
        installed_entries: detected.iter().map(|a| a.installed.len()).sum(),
        process_entries: detected.iter().map(|a| a.processes.len()).sum(),
        running_services: detected.iter().map(|a| a.running_service_count).sum(),
        total_services: detected.iter().map(|a| a.services.len()).sum(),
        startup_entries: detected.iter().map(|a| a.startup_entries.len()).sum(),
        native_host_entries: detected.iter().map(|a| a.native_hosts.len()).sum(),
        disk_folder_entries: detected.iter().map(|a| a.disk_folders.len()).sum(),
        total_disk_bytes,
        total_disk_mb: bytes_to_mb(total_disk_bytes),
        vendor_registry_entries: detected.iter().map(|a| a.vendor_registry.len()).sum(),
        total_ram_bytes,
        total_ram_mb: bytes_to_mb(total_ram_bytes),
        duration_ms,
    };

    ScanReport {
        scanned_at,
        elevated,
        layers,
        summary,
        detected,
    }
}

pub fn format_scan_text(report: &ScanReport) -> String {
    let mut out = String::new();
    let priv_label = if report.elevated { "관리자" } else { "일반" };
    let _ = writeln!(
        out,
        "K-Trash Cleaner (ktc) 스캔 결과 | 탐지 {}건 | RAM {:.2} MB | 실행 서비스 {}건 | 자동 시작 {}건 | 잔여 폴더 {}건 ({:.2} MB) | 벤더 키 {}건 | {} ms | 권한: {}",
        report.summary.detected_apps,
        report.summary.total_ram_mb,
        report.summary.running_services,
        report.summary.startup_entries,
        report.summary.disk_folder_entries,
        report.summary.total_disk_mb,
        report.summary.vendor_registry_entries,
        report.summary.duration_ms,
        priv_label
    );

    let layer_line = report
        .layers
        .iter()
        .map(|l| {
            format!(
                "{}({} {})",
                l.label,
                if l.ok { "정상" } else { "오류" },
                l.scanned_count
            )
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let _ = writeln!(out, "스캔 계층: {}", layer_line);

    if report.summary.ignored_matches_hidden > 0 {
        let _ = writeln!(
            out,
            "제외 숨김: {}건 (--include-ignored로 표시)",
            report.summary.ignored_matches_hidden
        );
    }

    if report.detected.is_empty() {
        let _ = writeln!(out, "탐지 항목 없음 (exit 0)");
        return out;
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<24} {:<12} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>9}",
        "ID", "분류", "설치", "프로세스", "서비스", "자동", "브리지", "폴더", "키", "RAM(MB)"
    );
    let _ = writeln!(out, "{}", "-".repeat(105));
    for app in &report.detected {
        let _ = writeln!(
            out,
            "{:<24} {:<12} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>9.2}",
            app.id,
            app.category_label,
            app.installed.len(),
            app.processes.len(),
            app.services.len(),
            app.startup_entries.len(),
            app.native_hosts.len(),
            app.disk_folders.len(),
            app.vendor_registry.len(),
            app.total_ram_mb
        );
        for svc in &app.services {
            let _ = writeln!(
                out,
                "  - 서비스: {} [{} / {}]",
                svc.name, svc.state, svc.start_type
            );
        }
        for inst in &app.installed {
            if inst.display_version.is_empty() {
                let _ = writeln!(out, "  - 설치: {}", inst.display_name);
            } else {
                let _ = writeln!(out, "  - 설치: {} {}", inst.display_name, inst.display_version);
            }
        }
        for st in &app.startup_entries {
            let _ = writeln!(out, "  - 자동: {} | {} -> {}", st.location, st.name, st.command);
        }
        for nh in &app.native_hosts {
            let _ = writeln!(out, "  - 브리지: {} {}", nh.browser, nh.host_name);
        }
        for folder in &app.disk_folders {
            let mut flags = String::new();
            if folder.is_empty {
                flags.push_str(", 빈 폴더");
            }
            if folder.truncated {
                flags.push_str(", 상한 도달");
            }
            let _ = writeln!(
                out,
                "  - 폴더: {} ({}개 파일, {:.2} MB{})",
                folder.path, folder.file_count, folder.total_mb, flags
            );
        }
        for vr in &app.vendor_registry {
            let _ = writeln!(
                out,
                "  - 레지스트리: {} (하위 {}개, 값 {}개)",
                vr.registry_key, vr.subkey_count, vr.value_count
            );
        }
    }
    out
}

pub fn scan_system(config: &UserConfig, include_ignored: bool) -> ScanReport {
    let start = Instant::now();
    let (snapshot, layers) = collect_live_snapshot_with_custom(&config.custom_rules);
    let sigs = catalog::effective_catalog(&config.custom_rules);
    let custom_rule_ids: HashSet<String> = config
        .custom_rules
        .iter()
        .map(|s| s.id.to_ascii_lowercase())
        .collect();
    let mut report = analyze_snapshot_with_custom(
        &snapshot,
        &sigs,
        &custom_rule_ids,
        &config.ignored_ids,
        include_ignored,
        win32::is_elevated(),
        win32::local_timestamp_iso(),
        0,
        layers,
    );

    // Resolve service start type only for matched services to keep scan fast.
    for app in &mut report.detected {
        for svc in &mut app.services {
            svc.start_type = win32::query_service_start_type(&svc.name);
        }
    }

    report.summary.duration_ms = start.elapsed().as_millis() as u64;
    report
}

pub fn run_doctor(config_path: &Path, config: &UserConfig) -> DoctorReport {
    let (_snapshot, layers) = collect_live_snapshot();
    let layers_ok = layers.iter().filter(|l| l.ok).count();
    let layers_total = layers.len();
    let builtin_catalog_count = catalog::builtin_catalog().len();
    let effective_catalog_count = catalog::effective_catalog(&config.custom_rules).len();

    DoctorReport {
        elevated: win32::is_elevated(),
        layers_ok,
        layers_total,
        layers,
        config_path: config_path.to_string_lossy().to_string(),
        config_exists: config_path.exists(),
        ignored_count: config.ignored_ids.len(),
        custom_rule_count: config.custom_rules.len(),
        builtin_catalog_count,
        effective_catalog_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_layers() -> Vec<LayerHealth> {
        vec![
            LayerHealth {
                layer: "uninstall".into(),
                label: "설치 프로그램".into(),
                ok: true,
                scanned_count: 2,
                error: None,
            },
            LayerHealth {
                layer: "processes".into(),
                label: "실행 프로세스".into(),
                ok: true,
                scanned_count: 2,
                error: None,
            },
            LayerHealth {
                layer: "services".into(),
                label: "서비스".into(),
                ok: true,
                scanned_count: 1,
                error: None,
            },
            LayerHealth {
                layer: "startup".into(),
                label: "자동 시작".into(),
                ok: true,
                scanned_count: 1,
                error: None,
            },
            LayerHealth {
                layer: "native_messaging".into(),
                label: "브라우저 브리지".into(),
                ok: true,
                scanned_count: 1,
                error: None,
            },
            LayerHealth {
                layer: "disk_folders".into(),
                label: "벤더 잔여 폴더".into(),
                ok: true,
                scanned_count: 0,
                error: None,
            },
            LayerHealth {
                layer: "vendor_registry".into(),
                label: "벤더 레지스트리".into(),
                ok: true,
                scanned_count: 0,
                error: None,
            },
        ]
    }

    #[test]
    fn analyze_snapshot_groups_five_layers_and_sums_ram() {
        let snap = SystemSnapshot {
            installed: vec![
                InstalledEntry {
                    display_name: "AhnLab Safe Transaction".into(),
                    publisher: "AhnLab, Inc.".into(),
                    display_version: "1.3.0".into(),
                    install_date: "20260101".into(),
                    quiet_uninstall_string: "".into(),
                    uninstall_string: "\"C:\\Program Files\\AhnLab\\ASTx\\uninst.exe\"".into(),
                    registry_key: "HKLM\\...\\ASTx".into(),
                    root: "HKLM".into(),
                    view: "64".into(),
                },
                InstalledEntry {
                    display_name: "AhnLab V3 Lite".into(),
                    publisher: "AhnLab, Inc.".into(),
                    display_version: "4.0".into(),
                    install_date: "20260101".into(),
                    quiet_uninstall_string: "".into(),
                    uninstall_string: "".into(),
                    registry_key: "HKLM\\...\\V3Lite".into(),
                    root: "HKLM".into(),
                    view: "64".into(),
                },
            ],
            processes: vec![
                ProcessEntry {
                    pid: 1001,
                    image_name: "astx.exe".into(),
                    working_set_bytes: 20 * 1024 * 1024,
                    working_set_mb: 20.0,
                },
                ProcessEntry {
                    pid: 1002,
                    image_name: "astxagent.exe".into(),
                    working_set_bytes: 12 * 1024 * 1024,
                    working_set_mb: 12.0,
                },
            ],
            services: vec![ServiceEntry {
                name: "ASTxSvc".into(),
                display_name: "AhnLab Safe Transaction Service".into(),
                state: "RUNNING".into(),
                start_type: "AUTO_START".into(),
                pid: 1001,
            }],
            startup_entries: vec![StartupEntry {
                kind: "registry".into(),
                name: "ASTx".into(),
                command: "\"C:\\Program Files\\AhnLab\\ASTx\\astx.exe\" /bg".into(),
                location: "HKLM\\...\\Run".into(),
                root: "HKLM".into(),
                view: "64".into(),
                subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
            }],
            native_hosts: vec![NativeHostEntry {
                browser: "Chrome".into(),
                host_name: "com.ahnlab.astx".into(),
                manifest_path: "C:\\Program Files\\AhnLab\\ASTx\\nmh.json".into(),
                registry_key: "HKLM\\SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\com.ahnlab.astx".into(),
                root: "HKLM".into(),
                view: "64".into(),
                subkey: "SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\com.ahnlab.astx".into(),
            }],
            disk_folders: vec![],
            vendor_registry: vec![],
        };

        let sigs = catalog::builtin_catalog();
        let report = analyze_snapshot(
            &snap,
            &sigs,
            &[],
            false,
            false,
            "2026-12-22 12:00:00".into(),
            42,
            sample_layers(),
        );
        assert_eq!(report.summary.detected_apps, 1);
        assert_eq!(report.summary.total_ram_bytes, 32 * 1024 * 1024);
        assert_eq!(report.summary.total_ram_mb, 32.0);
        assert_eq!(report.summary.running_services, 1);
        assert_eq!(report.summary.startup_entries, 1);
        assert_eq!(report.summary.native_host_entries, 1);
        assert_eq!(scan_exit_code(&report), 2);
        assert_eq!(report.detected[0].id, "ahnlab-astx");
    }

    #[test]
    fn ignored_ids_hide_matches_unless_include_ignored_set() {
        let snap = SystemSnapshot {
            installed: vec![InstalledEntry {
                display_name: "VeraPort".into(),
                publisher: "Wizvera".into(),
                display_version: "3.8".into(),
                install_date: "".into(),
                quiet_uninstall_string: "".into(),
                uninstall_string: "".into(),
                registry_key: "HKLM\\...\\VeraPort".into(),
                root: "HKLM".into(),
                view: "64".into(),
            }],
            ..SystemSnapshot::default()
        };
        let sigs = catalog::builtin_catalog();

        let hidden = analyze_snapshot(
            &snap,
            &sigs,
            &["WIZVERA-VERAPORT".into()],
            false,
            false,
            "2026-12-22 12:00:00".into(),
            10,
            sample_layers(),
        );
        assert_eq!(hidden.summary.detected_apps, 0);
        assert_eq!(hidden.summary.ignored_matches_hidden, 1);
        assert_eq!(scan_exit_code(&hidden), 0);

        let shown = analyze_snapshot(
            &snap,
            &sigs,
            &["wizvera-veraport".into()],
            true,
            false,
            "2026-12-22 12:00:00".into(),
            10,
            sample_layers(),
        );
        assert_eq!(shown.summary.detected_apps, 1);
        assert!(shown.detected[0].ignored);
        assert_eq!(scan_exit_code(&shown), 2);
    }

    #[test]
    fn extract_command_exe_name_handles_quoted_and_unquoted_paths() {
        assert_eq!(
            extract_command_exe_name("\"C:\\Program Files (x86)\\Wizvera\\veraport.exe\" --bg"),
            Some("veraport.exe".into())
        );
        assert_eq!(
            extract_command_exe_name("C:\\Program Files\\AhnLab\\ASTx\\astx.exe /quiet"),
            Some("astx.exe".into())
        );
        assert_eq!(
            extract_command_exe_name("  noslauncher.exe  "),
            Some("noslauncher.exe".into())
        );
        assert_eq!(extract_command_exe_name(""), None);
    }

    #[test]
    fn scan_exit_code_matches_contract() {
        let empty = ScanReport {
            scanned_at: "2026-12-22 12:00:00".into(),
            elevated: false,
            layers: vec![],
            summary: ScanSummary {
                detected_apps: 0,
                ignored_matches_hidden: 0,
                installed_entries: 0,
                process_entries: 0,
                running_services: 0,
                total_services: 0,
                startup_entries: 0,
                native_host_entries: 0,
                disk_folder_entries: 0,
                total_disk_bytes: 0,
                total_disk_mb: 0.0,
                vendor_registry_entries: 0,
                total_ram_bytes: 0,
                total_ram_mb: 0.0,
                duration_ms: 1,
            },
            detected: vec![],
        };
        assert_eq!(scan_exit_code(&empty), 0);
    }

    #[test]
    fn analyze_snapshot_assigns_native_host_to_single_app() {
        let snap = SystemSnapshot {
            native_hosts: vec![NativeHostEntry {
                browser: "Chrome".into(),
                host_name: "kr.co.raon.touchenex".into(),
                manifest_path: r"C:\Program Files (x86)\iniLINE\CrossEX\nmh\touchenex.json".into(),
                registry_key: r"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\kr.co.raon.touchenex".into(),
                root: "HKLM".into(),
                view: "64".into(),
                subkey: r"SOFTWARE\Google\Chrome\NativeMessagingHosts\kr.co.raon.touchenex".into(),
            }],
            ..SystemSnapshot::default()
        };
        let sigs = catalog::builtin_catalog();
        let report = analyze_snapshot(
            &snap,
            &sigs,
            &[],
            false,
            false,
            "2026-12-22 12:00:00".into(),
            5,
            sample_layers(),
        );
        assert_eq!(report.summary.detected_apps, 1);
        assert_eq!(report.summary.native_host_entries, 1);
        assert_eq!(report.detected[0].id, "raon-touchen-ex");
    }

    #[test]
    fn analyze_snapshot_assigns_vendor_folder_and_registry_to_single_app() {
        let snap = SystemSnapshot {
            installed: vec![InstalledEntry {
                display_name: "TouchEn nxKey".into(),
                publisher: "RaonSecure".into(),
                display_version: "1.0".into(),
                install_date: "".into(),
                quiet_uninstall_string: "".into(),
                uninstall_string: "".into(),
                registry_key: r"HKLM\...\TouchEn nxKey".into(),
                root: "HKLM".into(),
                view: "32".into(),
            }],
            disk_folders: vec![
                DiskFolderEntry {
                    path: r"C:\Program Files (x86)\RaonSecure".into(),
                    root_label: "ProgramFiles(x86)".into(),
                    relative_path: "RaonSecure".into(),
                    file_count: 3,
                    total_bytes: 2 * 1024 * 1024,
                    total_mb: 2.0,
                    is_empty: false,
                    truncated: false,
                },
                DiskFolderEntry {
                    path: r"C:\ProgramData\Wizvera".into(),
                    root_label: "ProgramData".into(),
                    relative_path: "Wizvera".into(),
                    file_count: 0,
                    total_bytes: 0,
                    total_mb: 0.0,
                    is_empty: true,
                    truncated: false,
                },
            ],
            vendor_registry: vec![VendorRegistryEntry {
                vendor_key: "RaonSecure".into(),
                registry_key: r"HKLM\SOFTWARE\WOW6432Node\RaonSecure".into(),
                root: "HKLM".into(),
                view: "32".into(),
                subkey: r"SOFTWARE\RaonSecure".into(),
                subkey_count: 2,
                value_count: 4,
            }],
            ..SystemSnapshot::default()
        };
        let sigs = catalog::builtin_catalog();
        let report = analyze_snapshot(
            &snap,
            &sigs,
            &[],
            false,
            false,
            "2026-12-22 12:00:00".into(),
            9,
            sample_layers(),
        );
        // Only 1 RaonSecure app + 1 standalone Wizvera residual owner (not all 9 raon-* or 4 wizvera-* sigs).
        assert_eq!(report.summary.detected_apps, 2);
        assert_eq!(report.summary.disk_folder_entries, 2);
        assert_eq!(report.summary.vendor_registry_entries, 1);
        assert_eq!(report.summary.total_disk_mb, 2.0);
        let raon = report
            .detected
            .iter()
            .find(|a| a.id == "raon-touchen-nxkey")
            .expect("raon-touchen-nxkey owns folder & registry");
        assert_eq!(raon.disk_folders.len(), 1);
        assert_eq!(raon.vendor_registry.len(), 1);
    }

    #[test]
    fn format_scan_text_prints_startup_folder_and_registry_details() {
        let snap = SystemSnapshot {
            startup_entries: vec![StartupEntry {
                kind: "registry".into(),
                name: "IPinside_LWS".into(),
                command: r"C:\Program Files (x86)\IPinside_LWS\I3GProc.exe".into(),
                location: r"HKLM\...\Run".into(),
                root: "HKLM".into(),
                view: "32".into(),
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            }],
            disk_folders: vec![DiskFolderEntry {
                path: r"C:\Program Files (x86)\IPinside_LWS".into(),
                root_label: "ProgramFiles(x86)".into(),
                relative_path: "IPinside_LWS".into(),
                file_count: 4,
                total_bytes: 1024 * 1024,
                total_mb: 1.0,
                is_empty: false,
                truncated: false,
            }],
            vendor_registry: vec![VendorRegistryEntry {
                vendor_key: "Interezen".into(),
                registry_key: r"HKLM\SOFTWARE\WOW6432Node\Interezen".into(),
                root: "HKLM".into(),
                view: "32".into(),
                subkey: r"SOFTWARE\Interezen".into(),
                subkey_count: 1,
                value_count: 2,
            }],
            ..SystemSnapshot::default()
        };
        let sigs = catalog::builtin_catalog();
        let report = analyze_snapshot(
            &snap,
            &sigs,
            &[],
            false,
            false,
            "2026-12-22 12:00:00".into(),
            12,
            sample_layers(),
        );
        let text = format_scan_text(&report);
        assert!(text.contains(
            r"  - 자동: HKLM\...\Run | IPinside_LWS -> C:\Program Files (x86)\IPinside_LWS\I3GProc.exe"
        ));
        assert!(text.contains(r"  - 폴더: C:\Program Files (x86)\IPinside_LWS (4개 파일, 1.00 MB)"));
        assert!(
            text.contains(r"  - 레지스트리: HKLM\SOFTWARE\WOW6432Node\Interezen (하위 1개, 값 2개)")
        );
    }

    #[test]
    fn collect_disk_folders_measures_files_empty_and_skips_reparse_points_and_v3() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("ktc-scan-folders-{}", nanos));
        let root = base.join("root");
        let outside = base.join("outside_secret");
        fs::create_dir_all(root.join("RaonSecure")).unwrap();
        fs::write(root.join("RaonSecure").join("a.bin"), vec![1u8; 1024]).unwrap();
        fs::write(root.join("RaonSecure").join("b.bin"), vec![2u8; 512]).unwrap();
        fs::create_dir_all(root.join("Wizvera")).unwrap();
        fs::create_dir_all(root.join("AhnLab").join("Safe Transaction")).unwrap();
        fs::write(
            root.join("AhnLab").join("Safe Transaction").join("astx.dat"),
            b"ok",
        )
        .unwrap();
        fs::create_dir_all(root.join("AhnLab").join("V3 Lite")).unwrap();
        fs::write(root.join("AhnLab").join("V3 Lite").join("v3.dat"), b"keep").unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();

        #[cfg(windows)]
        {
            let link = root.join("iniLINE");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&outside)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
        }

        let roots = vec![("TestRoot".to_string(), root.clone())];
        let (entries, health) = collect_disk_folders_from_roots(&roots);
        assert!(health.ok);

        let raon = entries
            .iter()
            .find(|e| e.relative_path == "RaonSecure")
            .expect("RaonSecure");
        assert_eq!(raon.file_count, 2);
        assert_eq!(raon.total_bytes, 1536);
        assert!(!raon.is_empty);

        let wiz = entries
            .iter()
            .find(|e| e.relative_path == "Wizvera")
            .expect("Wizvera");
        assert_eq!(wiz.file_count, 0);
        assert!(wiz.is_empty);

        assert!(entries
            .iter()
            .any(|e| e.relative_path == "AhnLab\\Safe Transaction"));
        assert!(!entries
            .iter()
            .any(|e| e.relative_path.to_ascii_lowercase().contains("v3")));
        #[cfg(windows)]
        assert!(
            !entries.iter().any(|e| e.relative_path == "iniLINE"),
            "junction folder must be skipped"
        );

        #[cfg(windows)]
        {
            let _ = fs::remove_dir(root.join("iniLINE"));
        }
        let _ = fs::remove_dir_all(&base);
    }
}
