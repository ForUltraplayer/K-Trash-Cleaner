//! @file src/cleaner.rs
//! @brief Dry-run 기본 안전 언인스톨 플래너, 명령 파서 및 실행기

use crate::catalog;
use crate::config::UserConfig;
use crate::scanner::{self, InstalledEntry, ScanReport};
use crate::win32::{self, DeleteOutcome, RegRoot, RegView};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct CleanOptions {
    pub apply: bool,
    pub only: Vec<String>,
    pub exclude: Vec<String>,
    pub prune_remnants: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UninstallCommand {
    pub display_name: String,
    pub source: String,
    pub program: String,
    pub args: Vec<String>,
    pub rendered: String,
    #[serde(default)]
    pub registry_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_registry_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemnantAction {
    pub kind: String,
    pub target: String,
    pub root: String,
    pub view: String,
    pub subkey: String,
    pub value_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanAppPlan {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub stop_services: Vec<String>,
    pub terminate_processes: Vec<(u32, String)>,
    pub uninstall_commands: Vec<UninstallCommand>,
    pub remnant_actions: Vec<RemnantAction>,
    pub skipped_remnant_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanPlan {
    pub mode: String,
    pub prune_remnants: bool,
    pub total_apps: usize,
    pub total_services_to_stop: usize,
    pub total_processes_to_kill: usize,
    pub total_uninstall_commands: usize,
    pub total_remnants_to_prune: usize,
    pub total_remnants_skipped: usize,
    pub apps: Vec<CleanAppPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepOutcome {
    pub step: String,
    pub target: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanAppResult {
    pub id: String,
    pub name: String,
    pub steps: Vec<StepOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanDiff {
    pub before_apps: usize,
    pub after_apps: usize,
    pub removed_apps: usize,
    pub before_ram_mb: f64,
    pub after_ram_mb: f64,
    pub reclaimed_ram_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanExecutionReport {
    pub plan: CleanPlan,
    pub results: Vec<CleanAppResult>,
    pub diff: CleanDiff,
    pub after_scan: ScanReport,
}

fn parse_windows_args(tail: &str) -> Vec<String> {
    let mut args = Vec::new();
    let chars: Vec<char> = tail.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut current = String::new();
        let mut in_quotes = false;
        let mut backslashes = 0usize;

        while i < chars.len() {
            let ch = chars[i];
            if ch == '\\' {
                backslashes += 1;
                i += 1;
            } else if ch == '"' {
                current.push_str(&"\\".repeat(backslashes / 2));
                if backslashes % 2 == 1 {
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                backslashes = 0;
                i += 1;
            } else if (ch == ' ' || ch == '\t') && !in_quotes {
                current.push_str(&"\\".repeat(backslashes));
                break;
            } else {
                current.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                current.push(ch);
                i += 1;
            }
        }
        if i >= chars.len() && backslashes > 0 {
            current.push_str(&"\\".repeat(backslashes));
        }
        if !current.is_empty() || in_quotes {
            args.push(current);
        }
    }
    args
}

pub fn parse_windows_command_line(cmd: &str) -> Option<(String, Vec<String>)> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(after_open) = trimmed.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        let program = after_open[..close_idx].trim().to_string();
        if program.is_empty() {
            return None;
        }
        let rest = &after_open[close_idx + 1..];
        return Some((program, parse_windows_args(rest)));
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(exe_pos) = lower.find(".exe") {
        let exe_end = exe_pos + 4;
        let boundary = trimmed.as_bytes().get(exe_end).copied();
        if boundary.is_none() || boundary == Some(b' ') || boundary == Some(b'\t') {
            let program = trimmed[..exe_end].trim().to_string();
            let rest = &trimmed[exe_end..];
            return Some((program, parse_windows_args(rest)));
        }
    }

    let mut parts = parse_windows_args(trimmed);
    if parts.is_empty() {
        None
    } else {
        let program = parts.remove(0);
        Some((program, parts))
    }
}

fn format_command_preview(program: &str, args: &[String]) -> String {
    let p = if program.contains(' ') {
        format!("\"{}\"", program)
    } else {
        program.to_string()
    };
    if args.is_empty() {
        return p;
    }
    let formatted_args = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{}\"", a)
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("{} {}", p, formatted_args)
}

fn extract_msi_product_code(args: &[String]) -> Option<(bool, String)> {
    let mut i = 0usize;
    while i < args.len() {
        let token = args[i].trim();
        let upper = token.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("/I").or_else(|| upper.strip_prefix("-I")) {
            let orig_rest = token[2..].trim();
            if !orig_rest.is_empty() {
                return Some((true, orig_rest.to_string()));
            }
            if let Some(next) = args.get(i + 1) {
                if !rest.is_empty() || next.starts_with('{') {
                    return Some((true, next.trim().to_string()));
                }
            }
        }
        if let Some(rest) = upper.strip_prefix("/X").or_else(|| upper.strip_prefix("-X")) {
            let orig_rest = token[2..].trim();
            if !orig_rest.is_empty() {
                return Some((false, orig_rest.to_string()));
            }
            if let Some(next) = args.get(i + 1) {
                if !rest.is_empty() || next.starts_with('{') {
                    return Some((false, next.trim().to_string()));
                }
            }
        }
        i += 1;
    }
    None
}

fn is_msiexec(program: &str) -> bool {
    let name = program
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    name == "msiexec.exe" || name == "msiexec"
}

fn is_inno_uninstaller(program: &str) -> bool {
    let name = program
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    if let Some(stem) = name
        .strip_prefix("unins")
        .and_then(|s| s.strip_suffix(".exe"))
    {
        return !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_installshield_uninstaller(program: &str) -> bool {
    let name = program
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    name == "isuninst.exe"
}

pub fn build_uninstall_command(entry: &InstalledEntry) -> Option<UninstallCommand> {
    let (raw, is_quiet_source) = if !entry.quiet_uninstall_string.trim().is_empty() {
        (entry.quiet_uninstall_string.trim(), true)
    } else if !entry.uninstall_string.trim().is_empty() {
        (entry.uninstall_string.trim(), false)
    } else {
        return None;
    };

    let (program, mut args) = parse_windows_command_line(raw)?;
    let mut source = if is_quiet_source {
        "QuietUninstallString".to_string()
    } else {
        "UninstallString(Raw)".to_string()
    };

    let mut final_program = program;

    if is_msiexec(&final_program) {
        if let Some((was_install, guid)) = extract_msi_product_code(&args) {
            let has_quiet = args.iter().any(|a| {
                let u = a.to_ascii_uppercase();
                u.starts_with("/Q") || u.starts_with("-Q")
            });
            if was_install || !has_quiet {
                final_program = "msiexec.exe".into();
                args = vec!["/x".into(), guid, "/qn".into(), "/norestart".into()];
                source = "MsiExec(/I→/x /qn)".into();
            } else {
                final_program = "msiexec.exe".into();
                source = "MsiExec(Quiet)".into();
            }
        }
    } else if !is_quiet_source && is_inno_uninstaller(&final_program) {
        let upper_args: HashSet<String> = args.iter().map(|a| a.to_ascii_uppercase()).collect();
        if !upper_args.contains("/VERYSILENT") && !upper_args.contains("/SILENT") {
            args.push("/VERYSILENT".into());
        }
        if !upper_args.contains("/SUPPRESSMSGBOXES") {
            args.push("/SUPPRESSMSGBOXES".into());
        }
        if !upper_args.contains("/NORESTART") {
            args.push("/NORESTART".into());
        }
        source = "InnoSetup(Quiet)".into();
    } else if !is_quiet_source && is_installshield_uninstaller(&final_program) {
        if !args.iter().any(|a| a.eq_ignore_ascii_case("-a")) {
            args.push("-a".into());
        }
        source = "InstallShield(Quiet)".into();
    }

    let rendered = format_command_preview(&final_program, &args);
    Some(UninstallCommand {
        display_name: entry.display_name.clone(),
        source,
        program: final_program,
        args,
        rendered,
        registry_key: entry.registry_key.clone(),
        extra_registry_keys: Vec::new(),
    })
}

fn remnant_dedupe_key(action: &RemnantAction) -> String {
    match action.kind.as_str() {
        "native_host_key" | "vendor_registry_key" => format!(
            "{}|{}|{}|{}",
            action.kind,
            action.root.trim().to_ascii_lowercase(),
            action.view.trim().to_ascii_lowercase(),
            action.subkey.trim().trim_end_matches('\\').to_ascii_lowercase()
        ),
        "run_value" => format!(
            "{}|{}|{}|{}|{}",
            action.kind,
            action.root.trim().to_ascii_lowercase(),
            action.view.trim().to_ascii_lowercase(),
            action.subkey.trim().trim_end_matches('\\').to_ascii_lowercase(),
            action.value_name.trim().to_ascii_lowercase()
        ),
        _ => format!(
            "{}|{}",
            action.kind,
            action
                .target
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        ),
    }
}

pub fn build_clean_plan(report: &ScanReport, options: &CleanOptions) -> CleanPlan {
    let only_set: HashSet<String> = options
        .only
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let exclude_set: HashSet<String> = options
        .exclude
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut apps = Vec::new();
    let mut seen_remnants: HashSet<String> = HashSet::new();

    for app in &report.detected {
        let id_lower = app.id.to_ascii_lowercase();
        if !only_set.is_empty() && !only_set.contains(&id_lower) {
            continue;
        }
        if exclude_set.contains(&id_lower) {
            continue;
        }
        if app.ignored && only_set.is_empty() {
            continue;
        }

        let mut stop_services = Vec::new();
        let mut seen_services = HashSet::new();
        for svc in &app.services {
            if !svc.state.eq_ignore_ascii_case("STOPPED")
                && seen_services.insert(svc.name.to_ascii_lowercase())
            {
                stop_services.push(svc.name.clone());
            }
        }

        let terminate_processes: Vec<(u32, String)> = app
            .processes
            .iter()
            .map(|p| (p.pid, p.image_name.clone()))
            .collect();

        let mut uninstall_commands: Vec<UninstallCommand> = Vec::new();
        let mut seen_cmd_idx = std::collections::HashMap::<String, usize>::new();
        for entry in &app.installed {
            if let Some(cmd) = build_uninstall_command(entry) {
                let key = format!(
                    "{}|{}",
                    cmd.program.to_ascii_lowercase(),
                    cmd.args
                        .iter()
                        .map(|a| a.to_ascii_lowercase())
                        .collect::<Vec<_>>()
                        .join("\0")
                );
                if let Some(&existing_idx) = seen_cmd_idx.get(&key) {
                    let existing = &mut uninstall_commands[existing_idx];
                    if !cmd.registry_key.is_empty()
                        && !cmd.registry_key.eq_ignore_ascii_case(&existing.registry_key)
                        && !existing
                            .extra_registry_keys
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(&cmd.registry_key))
                    {
                        existing.extra_registry_keys.push(cmd.registry_key);
                    }
                } else {
                    seen_cmd_idx.insert(key, uninstall_commands.len());
                    uninstall_commands.push(cmd);
                }
            }
        }

        let mut all_remnants = Vec::new();
        let mut push_unique = |action: RemnantAction| {
            let dedupe_key = remnant_dedupe_key(&action);
            if seen_remnants.insert(dedupe_key) {
                all_remnants.push(action);
            }
        };

        for nh in &app.native_hosts {
            push_unique(RemnantAction {
                kind: "native_host_key".into(),
                target: nh.registry_key.clone(),
                root: nh.root.clone(),
                view: nh.view.clone(),
                subkey: nh.subkey.clone(),
                value_name: String::new(),
            });
        }
        for st in &app.startup_entries {
            if st.kind == "registry" {
                push_unique(RemnantAction {
                    kind: "run_value".into(),
                    target: format!("{} [{}]", st.location, st.name),
                    root: st.root.clone(),
                    view: st.view.clone(),
                    subkey: st.subkey.clone(),
                    value_name: st.name.clone(),
                });
            } else {
                push_unique(RemnantAction {
                    kind: "startup_file".into(),
                    target: st.command.clone(),
                    root: String::new(),
                    view: String::new(),
                    subkey: String::new(),
                    value_name: st.name.clone(),
                });
            }
        }
        for vr in &app.vendor_registry {
            push_unique(RemnantAction {
                kind: "vendor_registry_key".into(),
                target: vr.registry_key.clone(),
                root: vr.root.clone(),
                view: vr.view.clone(),
                subkey: vr.subkey.clone(),
                value_name: String::new(),
            });
        }
        for folder in &app.disk_folders {
            push_unique(RemnantAction {
                kind: "disk_folder".into(),
                target: folder.path.clone(),
                root: folder.root_label.clone(),
                view: String::new(),
                subkey: folder.relative_path.clone(),
                value_name: String::new(),
            });
        }

        let (remnant_actions, skipped_remnant_count) = if options.prune_remnants {
            (all_remnants, 0)
        } else {
            (Vec::new(), all_remnants.len())
        };

        apps.push(CleanAppPlan {
            id: app.id.clone(),
            name: app.name.clone(),
            vendor: app.vendor.clone(),
            stop_services,
            terminate_processes,
            uninstall_commands,
            remnant_actions,
            skipped_remnant_count,
        });
    }

    let total_apps = apps.len();
    let total_services_to_stop = apps.iter().map(|a| a.stop_services.len()).sum();
    let total_processes_to_kill = apps.iter().map(|a| a.terminate_processes.len()).sum();
    let total_uninstall_commands = apps.iter().map(|a| a.uninstall_commands.len()).sum();
    let total_remnants_to_prune = apps.iter().map(|a| a.remnant_actions.len()).sum();
    let total_remnants_skipped = apps.iter().map(|a| a.skipped_remnant_count).sum();

    CleanPlan {
        mode: if options.apply {
            "apply".into()
        } else {
            "dry-run".into()
        },
        prune_remnants: options.prune_remnants,
        total_apps,
        total_services_to_stop,
        total_processes_to_kill,
        total_uninstall_commands,
        total_remnants_to_prune,
        total_remnants_skipped,
        apps,
    }
}

fn parse_reg_view(view: &str) -> RegView {
    match view {
        "64" => RegView::Wow64_64,
        "32" => RegView::Wow64_32,
        _ => RegView::Default,
    }
}

fn run_uninstaller(cmd: &UninstallCommand) -> StepOutcome {
    match Command::new(&cmd.program).args(&cmd.args).status() {
        Ok(status) => {
            let code = status.code().unwrap_or(-1);
            let ok = status.success() || code == 3010;
            let detail = if code == 3010 {
                "성공(재부팅 권장, 코드 3010)".into()
            } else if ok {
                format!("종료 코드 {}", code)
            } else {
                format!("비정상 종료 코드 {}", code)
            };
            StepOutcome {
                step: "uninstall".into(),
                target: cmd.rendered.clone(),
                ok,
                detail,
            }
        }
        Err(err) => StepOutcome {
            step: "uninstall".into(),
            target: cmd.rendered.clone(),
            ok: false,
            detail: format!("실행 실패: {}", err),
        },
    }
}

pub fn outcome_from_delete_result(
    target: &str,
    deleted_detail: &str,
    res: Result<DeleteOutcome, String>,
) -> StepOutcome {
    match res {
        Ok(DeleteOutcome::Deleted) => StepOutcome {
            step: "prune_remnant".into(),
            target: target.to_string(),
            ok: true,
            detail: deleted_detail.to_string(),
        },
        Ok(DeleteOutcome::AlreadyAbsent) => StepOutcome {
            step: "prune_remnant".into(),
            target: target.to_string(),
            ok: true,
            detail: "이미 제거됨".into(),
        },
        Err(err) => StepOutcome {
            step: "prune_remnant".into(),
            target: target.to_string(),
            ok: false,
            detail: err,
        },
    }
}

pub fn validate_vendor_registry_for_delete(root_str: &str, subkey: &str) -> Result<RegRoot, String> {
    let root = RegRoot::from_short_name(root_str)
        .ok_or_else(|| format!("안전 차단: 잘못된 레지스트리 루트 ({})", root_str))?;
    if !catalog::is_allowed_vendor_registry_subkey(subkey) {
        return Err(format!(
            "안전 차단: 허용되지 않은 벤더 레지스트리 경로 ({}\\{})",
            root.short_name(),
            subkey
        ));
    }
    Ok(root)
}

fn component_eq_ci(a: &Component<'_>, b: &Component<'_>) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

pub fn validate_disk_folder_for_delete_with_roots(
    target: &Path,
    allowed_roots: &[PathBuf],
) -> Result<bool, String> {
    if target.as_os_str().is_empty() || !target.is_absolute() {
        return Err(format!(
            "안전 차단: 절대 경로가 아닌 잔여 폴더 ({})",
            target.display()
        ));
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "안전 차단: 상위 디렉터리 참조 포함 ({})",
            target.display()
        ));
    }

    let target_comps: Vec<Component<'_>> = target.components().collect();
    let mut matched: Option<(&PathBuf, String)> = None;
    for root in allowed_roots {
        if !root.is_absolute() {
            continue;
        }
        let root_comps: Vec<Component<'_>> = root.components().collect();
        if target_comps.len() <= root_comps.len() {
            continue;
        }
        let prefix_match = root_comps
            .iter()
            .zip(target_comps.iter())
            .all(|(rc, tc)| component_eq_ci(rc, tc));
        if prefix_match {
            let rel_parts: Vec<String> = target_comps[root_comps.len()..]
                .iter()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect();
            matched = Some((root, rel_parts.join("\\")));
            break;
        }
    }

    let Some((matched_root, rel)) = matched else {
        return Err(format!(
            "안전 차단: 알려진 기준 루트 외부 경로 ({})",
            target.display()
        ));
    };

    if !catalog::is_allowed_vendor_folder_rel(&rel) {
        return Err(format!(
            "안전 차단: 허용되지 않은 벤더 폴더 경로 ({})",
            rel
        ));
    }

    let mut cur = matched_root.clone();
    for seg in rel.split('\\') {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if scanner::is_reparse_point(&meta) {
                    return Err(format!(
                        "안전 차단: 리파스 포인트/심볼릭 링크 경로는 삭제하지 않음 ({})",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!("안전 차단: 디렉터리가 아님 ({})", cur.display()));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(format!("폴더 메타데이터 조회 실패 ({}): {}", cur.display(), err))
            }
        }
    }

    Ok(true)
}

fn remove_dir_tree_no_follow(dir: &Path) -> Result<DeleteOutcome, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DeleteOutcome::AlreadyAbsent),
        Err(err) => return Err(format!("폴더 조회 실패 ({}): {}", dir.display(), err)),
    };
    if scanner::is_reparse_point(&meta) {
        return Err(format!(
            "안전 차단: 리파스 포인트/심볼릭 링크는 삭제하지 않음 ({})",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("안전 차단: 디렉터리가 아님 ({})", dir.display()));
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DeleteOutcome::AlreadyAbsent),
        Err(err) => return Err(format!("폴더 열기 실패 ({}): {}", dir.display(), err)),
    };
    for entry in entries {
        let entry = entry.map_err(|err| format!("폴더 항목 읽기 실패 ({}): {}", dir.display(), err))?;
        let path = entry.path();
        let child_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("항목 조회 실패 ({}): {}", path.display(), err)),
        };
        if scanner::is_reparse_point(&child_meta) {
            return Err(format!(
                "안전 차단: 내부 리파스 포인트/심볼릭 링크 발견 ({})",
                path.display()
            ));
        }
        if child_meta.is_dir() {
            let _ = remove_dir_tree_no_follow(&path)?;
        } else {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(format!("파일 삭제 실패 ({}): {}", path.display(), err)),
            }
        }
    }

    match fs::remove_dir(dir) {
        Ok(()) => Ok(DeleteOutcome::Deleted),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(DeleteOutcome::AlreadyAbsent),
        Err(err) => Err(format!("폴더 삭제 실패 ({}): {}", dir.display(), err)),
    }
}

pub fn prune_disk_folder_with_roots(target: &Path, allowed_roots: &[PathBuf]) -> StepOutcome {
    let target_str = target.to_string_lossy().to_string();
    match validate_disk_folder_for_delete_with_roots(target, allowed_roots) {
        Err(err) => StepOutcome {
            step: "prune_remnant".into(),
            target: target_str,
            ok: false,
            detail: err,
        },
        Ok(false) => StepOutcome {
            step: "prune_remnant".into(),
            target: target_str,
            ok: true,
            detail: "이미 제거됨".into(),
        },
        Ok(true) => {
            outcome_from_delete_result(&target_str, "벤더 잔여 폴더 삭제", remove_dir_tree_no_follow(target))
        }
    }
}

fn prune_remnant(action: &RemnantAction) -> StepOutcome {
    match action.kind.as_str() {
        "native_host_key" => {
            let root = match RegRoot::from_short_name(&action.root) {
                Some(r) => r,
                None => {
                    return StepOutcome {
                        step: "prune_remnant".into(),
                        target: action.target.clone(),
                        ok: false,
                        detail: "잘못된 레지스트리 루트".into(),
                    }
                }
            };
            if !action
                .subkey
                .to_ascii_lowercase()
                .contains("\\nativemessaginghosts\\")
            {
                return StepOutcome {
                    step: "prune_remnant".into(),
                    target: action.target.clone(),
                    ok: false,
                    detail: format!("안전 차단: 허용되지 않은 NativeMessagingHosts 경로 ({})", action.subkey),
                };
            }
            outcome_from_delete_result(
                &action.target,
                "NativeMessagingHosts 키 삭제",
                win32::delete_reg_tree(root, &action.subkey, parse_reg_view(&action.view)),
            )
        }
        "run_value" => {
            let root = match RegRoot::from_short_name(&action.root) {
                Some(r) => r,
                None => {
                    return StepOutcome {
                        step: "prune_remnant".into(),
                        target: action.target.clone(),
                        ok: false,
                        detail: "잘못된 레지스트리 루트".into(),
                    }
                }
            };
            outcome_from_delete_result(
                &action.target,
                "Run 자동 시작 값 삭제",
                win32::delete_reg_value(
                    root,
                    &action.subkey,
                    &action.value_name,
                    parse_reg_view(&action.view),
                ),
            )
        }
        "startup_file" => match fs::remove_file(&action.target) {
            Ok(()) => StepOutcome {
                step: "prune_remnant".into(),
                target: action.target.clone(),
                ok: true,
                detail: "Startup 파일 삭제".into(),
            },
            Err(err) if err.kind() == ErrorKind::NotFound => StepOutcome {
                step: "prune_remnant".into(),
                target: action.target.clone(),
                ok: true,
                detail: "이미 제거됨".into(),
            },
            Err(err) => StepOutcome {
                step: "prune_remnant".into(),
                target: action.target.clone(),
                ok: false,
                detail: format!("파일 삭제 실패: {}", err),
            },
        },
        "vendor_registry_key" => match validate_vendor_registry_for_delete(&action.root, &action.subkey) {
            Ok(root) => outcome_from_delete_result(
                &action.target,
                "벤더 레지스트리 키 삭제",
                win32::delete_reg_tree(root, &action.subkey, parse_reg_view(&action.view)),
            ),
            Err(err) => StepOutcome {
                step: "prune_remnant".into(),
                target: action.target.clone(),
                ok: false,
                detail: err,
            },
        },
        "disk_folder" => {
            let roots = scanner::known_folder_root_paths();
            prune_disk_folder_with_roots(Path::new(&action.target), &roots)
        }
        _ => StepOutcome {
            step: "prune_remnant".into(),
            target: action.target.clone(),
            ok: false,
            detail: format!("미지원 잔여물 유형: {}", action.kind),
        },
    }
}

pub fn reconcile_uninstaller_outcomes(
    plan: &CleanPlan,
    results: &mut [CleanAppResult],
    after_scan: &ScanReport,
) {
    let remaining_keys: HashSet<String> = after_scan
        .detected
        .iter()
        .flat_map(|a| a.installed.iter())
        .map(|i| i.registry_key.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    for (app_plan, app_res) in plan.apps.iter().zip(results.iter_mut()) {
        for (cmd, step) in app_plan
            .uninstall_commands
            .iter()
            .zip(app_res.steps.iter_mut().filter(|s| s.step == "uninstall"))
        {
            if step.ok {
                continue;
            }
            let Some(code) = step
                .detail
                .strip_prefix("비정상 종료 코드 ")
                .and_then(|raw| raw.trim().parse::<i32>().ok())
            else {
                continue;
            };
            let mut keys = Vec::new();
            if !cmd.registry_key.trim().is_empty() {
                keys.push(cmd.registry_key.trim().to_ascii_lowercase());
            }
            for k in &cmd.extra_registry_keys {
                if !k.trim().is_empty() {
                    keys.push(k.trim().to_ascii_lowercase());
                }
            }
            if !keys.is_empty() && keys.iter().all(|k| !remaining_keys.contains(k)) {
                step.ok = true;
                step.detail = format!("제거 확인 (비표준 종료 코드 {})", code);
            }
        }
    }
}

pub fn execute_clean_plan(
    before_report: &ScanReport,
    plan: &CleanPlan,
    config: &UserConfig,
    options: &CleanOptions,
) -> Result<CleanExecutionReport, String> {
    if !options.apply {
        return Err("Dry-run 모드에서는 실행을 수행하지 않음".into());
    }
    if !win32::is_elevated() {
        return Err("관리자 권한 필요. 관리자 터미널 실행 또는 --elevate 옵션 사용".into());
    }

    let mut results = Vec::new();
    for app_plan in &plan.apps {
        let mut steps = Vec::new();

        for svc_name in &app_plan.stop_services {
            let outcome = match win32::stop_service(svc_name) {
                Ok(()) => StepOutcome {
                    step: "stop_service".into(),
                    target: svc_name.clone(),
                    ok: true,
                    detail: "정지 요청 완료".into(),
                },
                Err(err) => StepOutcome {
                    step: "stop_service".into(),
                    target: svc_name.clone(),
                    ok: false,
                    detail: err,
                },
            };
            steps.push(outcome);
        }

        for (pid, image_name) in &app_plan.terminate_processes {
            let outcome = match win32::terminate_process(*pid) {
                Ok(()) => StepOutcome {
                    step: "terminate_process".into(),
                    target: format!("{} (PID {})", image_name, pid),
                    ok: true,
                    detail: "종료 완료".into(),
                },
                Err(err) => StepOutcome {
                    step: "terminate_process".into(),
                    target: format!("{} (PID {})", image_name, pid),
                    ok: false,
                    detail: err,
                },
            };
            steps.push(outcome);
        }

        for cmd in &app_plan.uninstall_commands {
            steps.push(run_uninstaller(cmd));
        }

        if options.prune_remnants {
            for remnant in &app_plan.remnant_actions {
                steps.push(prune_remnant(remnant));
            }
        }

        results.push(CleanAppResult {
            id: app_plan.id.clone(),
            name: app_plan.name.clone(),
            steps,
        });
    }

    let after_scan = scanner::scan_system(config, !options.only.is_empty());
    reconcile_uninstaller_outcomes(plan, &mut results, &after_scan);
    let before_apps = before_report.summary.detected_apps;
    let after_apps = after_scan.summary.detected_apps;
    let removed_apps = before_apps.saturating_sub(after_apps);
    let before_ram_mb = before_report.summary.total_ram_mb;
    let after_ram_mb = after_scan.summary.total_ram_mb;
    let reclaimed_ram_mb = (((before_ram_mb - after_ram_mb).max(0.0)) * 100.0).round() / 100.0;

    Ok(CleanExecutionReport {
        plan: plan.clone(),
        results,
        diff: CleanDiff {
            before_apps,
            after_apps,
            removed_apps,
            before_ram_mb,
            after_ram_mb,
            reclaimed_ram_mb,
        },
        after_scan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Category;
    use crate::scanner::{
        DetectedApp, DiskFolderEntry, NativeHostEntry, ProcessEntry, ScanSummary, ServiceEntry,
        StartupEntry, VendorRegistryEntry,
    };

    fn make_installed(name: &str, quiet: &str, raw: &str) -> InstalledEntry {
        InstalledEntry {
            display_name: name.into(),
            publisher: "Vendor".into(),
            display_version: "1.0".into(),
            install_date: "".into(),
            quiet_uninstall_string: quiet.into(),
            uninstall_string: raw.into(),
            registry_key: "HKLM\\...\\Test".into(),
            root: "HKLM".into(),
            view: "64".into(),
        }
    }

    #[test]
    fn parse_quoted_path_and_args() {
        let cmd = r#""C:\Program Files (x86)\Wizvera\VeraPort\uninst.exe" /S --mode="silent""#;
        let (prog, args) = parse_windows_command_line(cmd).expect("parse");
        assert_eq!(
            prog,
            r"C:\Program Files (x86)\Wizvera\VeraPort\uninst.exe"
        );
        assert_eq!(args, vec!["/S", "--mode=silent"]);
    }

    #[test]
    fn parse_unquoted_path_with_spaces() {
        let cmd = r"C:\Program Files\AhnLab\Safe Transaction\unins000.exe /SILENT";
        let (prog, args) = parse_windows_command_line(cmd).expect("parse");
        assert_eq!(
            prog,
            r"C:\Program Files\AhnLab\Safe Transaction\unins000.exe"
        );
        assert_eq!(args, vec!["/SILENT"]);
    }

    #[test]
    fn parse_escaped_quotes_in_args() {
        let cmd = r#""C:\Tools\u.exe" --msg "hello \"world\"""#;
        let (prog, args) = parse_windows_command_line(cmd).expect("parse");
        assert_eq!(prog, r"C:\Tools\u.exe");
        assert_eq!(args, vec!["--msg", "hello \"world\""]);
    }

    #[test]
    fn msiexec_install_flag_converts_to_quiet_uninstall() {
        let entry1 = make_installed(
            "Sample Security",
            "",
            "MsiExec.exe /I{12345678-ABCD-1234-ABCD-1234567890AB}",
        );
        let cmd1 = build_uninstall_command(&entry1).expect("msiexec cmd");
        assert_eq!(cmd1.program, "msiexec.exe");
        assert_eq!(
            cmd1.args,
            vec![
                "/x",
                "{12345678-ABCD-1234-ABCD-1234567890AB}",
                "/qn",
                "/norestart"
            ]
        );
        assert_eq!(cmd1.source, "MsiExec(/I→/x /qn)");

        let entry2 = make_installed(
            "Sample Security 2",
            "",
            "msiexec.exe /i {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
        );
        let cmd2 = build_uninstall_command(&entry2).expect("msiexec spaced cmd");
        assert_eq!(
            cmd2.rendered,
            "msiexec.exe /x {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /qn /norestart"
        );
    }

    #[test]
    fn quiet_uninstall_string_takes_priority() {
        let entry = make_installed(
            "App",
            "\"C:\\App\\unins000.exe\" /VERYSILENT",
            "\"C:\\App\\unins000.exe\"",
        );
        let cmd = build_uninstall_command(&entry).expect("cmd");
        assert_eq!(cmd.source, "QuietUninstallString");
        assert_eq!(cmd.args, vec!["/VERYSILENT"]);
    }

    #[test]
    fn inno_setup_adds_silent_flags_once() {
        let entry = make_installed("InnoApp", "", r#""C:\Program Files\App\unins000.exe""#);
        let cmd = build_uninstall_command(&entry).expect("inno");
        assert_eq!(cmd.source, "InnoSetup(Quiet)");
        assert_eq!(
            cmd.args,
            vec!["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
        );

        let entry_existing = make_installed(
            "InnoApp",
            "",
            r#""C:\Program Files\App\unins000.exe" /SILENT /NORESTART"#,
        );
        let cmd2 = build_uninstall_command(&entry_existing).expect("inno existing");
        assert_eq!(
            cmd2.args,
            vec!["/SILENT", "/NORESTART", "/SUPPRESSMSGBOXES"]
        );
    }

    #[test]
    fn unknown_uninstaller_preserved_verbatim() {
        let entry = make_installed(
            "CustomApp",
            "",
            r#""C:\Custom\RemoveTool.exe" --custom-flag"#,
        );
        let cmd = build_uninstall_command(&entry).expect("raw");
        assert_eq!(cmd.source, "UninstallString(Raw)");
        assert_eq!(cmd.program, r"C:\Custom\RemoveTool.exe");
        assert_eq!(cmd.args, vec!["--custom-flag"]);
    }

    fn sample_report() -> ScanReport {
        ScanReport {
            scanned_at: "2026-12-22 12:00:00".into(),
            elevated: false,
            layers: vec![],
            summary: ScanSummary {
                detected_apps: 2,
                ignored_matches_hidden: 0,
                installed_entries: 2,
                process_entries: 2,
                running_services: 1,
                total_services: 1,
                startup_entries: 1,
                native_host_entries: 1,
                disk_folder_entries: 0,
                total_disk_bytes: 0,
                total_disk_mb: 0.0,
                vendor_registry_entries: 0,
                total_ram_bytes: 20 * 1024 * 1024,
                total_ram_mb: 20.0,
                duration_ms: 50,
            },
            detected: vec![
                DetectedApp {
                    id: "ahnlab-astx".into(),
                    name: "AhnLab Safe Transaction".into(),
                    vendor: "AhnLab".into(),
                    category: Category::IntegratedSecurity,
                    category_label: "통합 보안".into(),
                    ignored: false,
                    installed: vec![make_installed(
                        "AhnLab Safe Transaction",
                        "",
                        "MsiExec.exe /I{11111111-1111-1111-1111-111111111111}",
                    )],
                    processes: vec![ProcessEntry {
                        pid: 100,
                        image_name: "astx.exe".into(),
                        working_set_bytes: 10 * 1024 * 1024,
                        working_set_mb: 10.0,
                    }],
                    services: vec![ServiceEntry {
                        name: "ASTxSvc".into(),
                        display_name: "ASTx".into(),
                        state: "RUNNING".into(),
                        start_type: "AUTO_START".into(),
                        pid: 100,
                    }],
                    startup_entries: vec![StartupEntry {
                        kind: "registry".into(),
                        name: "ASTx".into(),
                        command: r"C:\AhnLab\astx.exe".into(),
                        location: "HKLM\\...\\Run".into(),
                        root: "HKLM".into(),
                        view: "64".into(),
                        subkey: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".into(),
                    }],
                    native_hosts: vec![NativeHostEntry {
                        browser: "Chrome".into(),
                        host_name: "com.ahnlab.astx".into(),
                        manifest_path: "m.json".into(),
                        registry_key: "HKLM\\...\\com.ahnlab.astx".into(),
                        root: "HKLM".into(),
                        view: "64".into(),
                        subkey: "SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\com.ahnlab.astx".into(),
                    }],
                    disk_folders: vec![],
                    vendor_registry: vec![],
                    total_ram_bytes: 10 * 1024 * 1024,
                    total_ram_mb: 10.0,
                    total_disk_bytes: 0,
                    total_disk_mb: 0.0,
                    running_service_count: 1,
                },
                DetectedApp {
                    id: "wizvera-veraport".into(),
                    name: "VeraPort".into(),
                    vendor: "Wizvera".into(),
                    category: Category::BrowserBridge,
                    category_label: "브라우저 브리지".into(),
                    ignored: false,
                    installed: vec![make_installed(
                        "VeraPort",
                        "",
                        r#""C:\Wizvera\unins000.exe""#,
                    )],
                    processes: vec![ProcessEntry {
                        pid: 200,
                        image_name: "veraport.exe".into(),
                        working_set_bytes: 10 * 1024 * 1024,
                        working_set_mb: 10.0,
                    }],
                    services: vec![],
                    startup_entries: vec![],
                    native_hosts: vec![],
                    disk_folders: vec![],
                    vendor_registry: vec![],
                    total_ram_bytes: 10 * 1024 * 1024,
                    total_ram_mb: 10.0,
                    total_disk_bytes: 0,
                    total_disk_mb: 0.0,
                    running_service_count: 0,
                },
            ],
        }
    }

    #[test]
    fn clean_plan_filters_only_exclude_and_prune_default_off() {
        let report = sample_report();

        let default_plan = build_clean_plan(&report, &CleanOptions::default());
        assert_eq!(default_plan.mode, "dry-run");
        assert_eq!(default_plan.total_apps, 2);
        assert_eq!(default_plan.total_remnants_to_prune, 0);
        assert_eq!(default_plan.total_remnants_skipped, 2);

        let only_plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec!["AHNLAB-ASTX".into()],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert_eq!(only_plan.total_apps, 1);
        assert_eq!(only_plan.apps[0].id, "ahnlab-astx");
        assert_eq!(only_plan.total_remnants_to_prune, 2);
        assert_eq!(only_plan.total_remnants_skipped, 0);

        let exclude_plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec![],
                exclude: vec!["ahnlab-astx".into()],
                prune_remnants: false,
            },
        );
        assert_eq!(exclude_plan.total_apps, 1);
        assert_eq!(exclude_plan.apps[0].id, "wizvera-veraport");
    }

    #[test]
    fn msiexec_uninstall_without_quiet_adds_qn_norestart() {
        let entry = make_installed(
            "Sample",
            "",
            "msiexec.exe /X{99999999-8888-7777-6666-555555555555}",
        );
        let cmd = build_uninstall_command(&entry).expect("msiexec /X");
        assert_eq!(cmd.source, "MsiExec(/I→/x /qn)");
        assert_eq!(
            cmd.rendered,
            "msiexec.exe /x {99999999-8888-7777-6666-555555555555} /qn /norestart"
        );
    }

    #[test]
    fn installshield_adds_silent_flag_once() {
        let entry = make_installed(
            "LegacyApp",
            "",
            r#""C:\Windows\IsUninst.exe" -f"C:\App\Uninst.isu""#,
        );
        let cmd = build_uninstall_command(&entry).expect("isuninst");
        assert_eq!(cmd.source, "InstallShield(Quiet)");
        assert!(cmd.args.iter().any(|a| a == "-a"));
    }

    #[test]
    fn clean_plan_deduplicates_commands_and_skips_ignored_unless_only() {
        let mut report = sample_report();
        report.detected[0].installed.push(make_installed(
            "AhnLab Safe Transaction",
            "",
            "MsiExec.exe /I{11111111-1111-1111-1111-111111111111}",
        ));
        report.detected[1].ignored = true;
        report.detected[0].startup_entries.push(StartupEntry {
            kind: "startup_folder".into(),
            name: "ASTx.lnk".into(),
            command: r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\ASTx.lnk".into(),
            location: "Common Startup".into(),
            root: "".into(),
            view: "".into(),
            subkey: "".into(),
        });

        let plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert_eq!(plan.total_apps, 1);
        assert_eq!(plan.apps[0].uninstall_commands.len(), 1);
        assert_eq!(plan.apps[0].remnant_actions.len(), 3);
        assert!(plan.apps[0].remnant_actions.iter().any(|r| r.kind == "startup_file"));

        let targeted = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec!["wizvera-veraport".into()],
                exclude: vec![],
                prune_remnants: false,
            },
        );
        assert_eq!(targeted.total_apps, 1);
        assert_eq!(targeted.apps[0].id, "wizvera-veraport");
    }

    #[test]
    fn clean_plan_skips_stopped_services() {
        let mut report = sample_report();
        report.detected[0].services.push(ServiceEntry {
            name: "ASTxStopped".into(),
            display_name: "ASTx Stopped".into(),
            state: "STOPPED".into(),
            start_type: "DEMAND_START".into(),
            pid: 0,
        });
        let plan = build_clean_plan(&report, &CleanOptions::default());
        assert_eq!(plan.apps[0].stop_services, vec!["ASTxSvc"]);
    }

    #[test]
    fn clean_plan_deduplicates_duplicate_remnant_keys_and_paths() {
        let mut report = sample_report();
        // Duplicate native host inside second app and duplicate folder with trailing slash.
        let dup_nh = report.detected[0].native_hosts[0].clone();
        report.detected[1].native_hosts.push(dup_nh);
        report.detected[0].disk_folders.push(DiskFolderEntry {
            path: r"C:\Program Files (x86)\RaonSecure\".into(),
            root_label: "ProgramFiles(x86)".into(),
            relative_path: "RaonSecure".into(),
            file_count: 1,
            total_bytes: 100,
            total_mb: 0.0,
            is_empty: false,
            truncated: false,
        });
        report.detected[1].disk_folders.push(DiskFolderEntry {
            path: r"c:\program files (x86)\raonsecure".into(),
            root_label: "ProgramFiles(x86)".into(),
            relative_path: "RaonSecure".into(),
            file_count: 1,
            total_bytes: 100,
            total_mb: 0.0,
            is_empty: false,
            truncated: false,
        });
        report.detected[0].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "RaonSecure".into(),
            registry_key: r"HKLM\SOFTWARE\RaonSecure".into(),
            root: "HKLM".into(),
            view: "64".into(),
            subkey: r"SOFTWARE\RaonSecure".into(),
            subkey_count: 1,
            value_count: 1,
        });
        report.detected[1].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "RaonSecure".into(),
            registry_key: r"HKLM\SOFTWARE\RaonSecure".into(),
            root: "HKLM".into(),
            view: "64".into(),
            subkey: r"software\raonsecure\".into(),
            subkey_count: 1,
            value_count: 1,
        });

        let plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        // App 0 keeps native_host + run_value + vendor_registry + disk_folder (4).
        // App 1's duplicates are all stripped (0).
        assert_eq!(plan.apps[0].remnant_actions.len(), 4);
        assert_eq!(plan.apps[1].remnant_actions.len(), 0);
        assert_eq!(plan.total_remnants_to_prune, 4);
    }

    #[test]
    fn clean_plan_keeps_layer_6_and_7_skipped_unless_prune_remnants() {
        let mut report = sample_report();
        report.detected[1].disk_folders.push(DiskFolderEntry {
            path: r"C:\ProgramData\Wizvera".into(),
            root_label: "ProgramData".into(),
            relative_path: "Wizvera".into(),
            file_count: 0,
            total_bytes: 0,
            total_mb: 0.0,
            is_empty: true,
            truncated: false,
        });
        report.detected[1].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "Wizvera".into(),
            registry_key: r"HKCU\SOFTWARE\Wizvera".into(),
            root: "HKCU".into(),
            view: "default".into(),
            subkey: r"SOFTWARE\Wizvera".into(),
            subkey_count: 0,
            value_count: 1,
        });

        let dry = build_clean_plan(&report, &CleanOptions::default());
        assert_eq!(dry.total_remnants_to_prune, 0);
        assert_eq!(dry.apps[1].skipped_remnant_count, 2);

        let prune = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert_eq!(prune.apps[1].remnant_actions.len(), 2);
        assert!(prune.apps[1]
            .remnant_actions
            .iter()
            .any(|a| a.kind == "disk_folder"));
        assert!(prune.apps[1]
            .remnant_actions
            .iter()
            .any(|a| a.kind == "vendor_registry_key"));
    }

    #[test]
    fn win32_error_file_not_found_treated_as_ok_already_removed() {
        assert_eq!(
            win32::classify_win32_delete_status(0),
            Ok(DeleteOutcome::Deleted)
        );
        assert_eq!(
            win32::classify_win32_delete_status(2),
            Ok(DeleteOutcome::AlreadyAbsent)
        );
        assert_eq!(
            win32::classify_win32_delete_status(3),
            Ok(DeleteOutcome::AlreadyAbsent)
        );
        assert_eq!(win32::classify_win32_delete_status(5), Err(5));

        let ok_absent = outcome_from_delete_result(
            "HKLM\\SOFTWARE\\RaonSecure",
            "벤더 레지스트리 키 삭제",
            win32::classify_win32_delete_status(2).map_err(|c| format!("코드 {}", c)),
        );
        assert!(ok_absent.ok);
        assert_eq!(ok_absent.detail, "이미 제거됨");

        let denied = outcome_from_delete_result(
            "HKLM\\SOFTWARE\\RaonSecure",
            "벤더 레지스트리 키 삭제",
            win32::classify_win32_delete_status(5).map_err(|c| format!("코드 {}", c)),
        );
        assert!(!denied.ok);
    }

    #[test]
    fn reconcile_uninstaller_marks_removed_nonstandard_exit_code_ok() {
        let mut report = sample_report();
        report.detected[0].id = "raon-touchen-nxkey".into();
        report.detected[0].name = "TouchEn nxKey".into();
        report.detected[0].installed = vec![InstalledEntry {
            display_name: "TouchEn nxKey".into(),
            publisher: "RaonSecure".into(),
            display_version: "1.0".into(),
            install_date: "".into(),
            quiet_uninstall_string: "".into(),
            uninstall_string: r#""C:\Program Files (x86)\RaonSecure\CKSetup32.exe" /uninstall appm"#
                .into(),
            registry_key: r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\TouchEn nxKey".into(),
            root: "HKLM".into(),
            view: "32".into(),
        }];

        let plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: true,
                only: vec!["raon-touchen-nxkey".into()],
                exclude: vec![],
                prune_remnants: false,
            },
        );

        let mut results_removed = vec![CleanAppResult {
            id: "raon-touchen-nxkey".into(),
            name: "TouchEn nxKey".into(),
            steps: vec![StepOutcome {
                step: "uninstall".into(),
                target: plan.apps[0].uninstall_commands[0].rendered.clone(),
                ok: false,
                detail: "비정상 종료 코드 1".into(),
            }],
        }];

        let mut clean_after = sample_report();
        clean_after.detected.clear();
        reconcile_uninstaller_outcomes(&plan, &mut results_removed, &clean_after);
        assert!(results_removed[0].steps[0].ok);
        assert_eq!(
            results_removed[0].steps[0].detail,
            "제거 확인 (비표준 종료 코드 1)"
        );

        // When the Uninstall key is still present, keep ok = false.
        let mut results_still_present = vec![CleanAppResult {
            id: "raon-touchen-nxkey".into(),
            name: "TouchEn nxKey".into(),
            steps: vec![StepOutcome {
                step: "uninstall".into(),
                target: plan.apps[0].uninstall_commands[0].rendered.clone(),
                ok: false,
                detail: "비정상 종료 코드 1".into(),
            }],
        }];
        reconcile_uninstaller_outcomes(&plan, &mut results_still_present, &report);
        assert!(!results_still_present[0].steps[0].ok);
        assert_eq!(results_still_present[0].steps[0].detail, "비정상 종료 코드 1");

        // Launch failure must stay ok = false even when after_scan is empty.
        let mut results_launch_err = vec![CleanAppResult {
            id: "raon-touchen-nxkey".into(),
            name: "TouchEn nxKey".into(),
            steps: vec![StepOutcome {
                step: "uninstall".into(),
                target: plan.apps[0].uninstall_commands[0].rendered.clone(),
                ok: false,
                detail: "실행 실패: not found".into(),
            }],
        }];
        reconcile_uninstaller_outcomes(&plan, &mut results_launch_err, &clean_after);
        assert!(!results_launch_err[0].steps[0].ok);
    }

    #[test]
    fn disk_folder_delete_blocks_disallowed_paths_ahnlab_root_v3_and_junctions() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("ktc-clean-folders-{}", nanos));
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("RaonSecure").join("sub")).unwrap();
        fs::write(root.join("RaonSecure").join("sub").join("x.dat"), b"x").unwrap();
        fs::create_dir_all(root.join("AhnLab").join("V3 Lite")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let allowed_roots = vec![root.clone()];

        assert!(validate_disk_folder_for_delete_with_roots(&root.join("AhnLab"), &allowed_roots).is_err());
        assert!(
            validate_disk_folder_for_delete_with_roots(&root.join("AhnLab").join("V3 Lite"), &allowed_roots)
                .is_err()
        );
        assert!(validate_disk_folder_for_delete_with_roots(&outside, &allowed_roots).is_err());
        assert!(
            validate_disk_folder_for_delete_with_roots(&root.join("RaonSecure").join("..").join("outside"), &allowed_roots)
                .is_err()
        );

        #[cfg(windows)]
        {
            let junction = root.join("iniLINE");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junction)
                .arg(&outside)
                .status()
                .expect("mklink /J");
            assert!(status.success());
            let j_res = prune_disk_folder_with_roots(&junction, &allowed_roots);
            assert!(!j_res.ok, "junction deletion must be refused");
            assert!(outside.exists(), "outside target must survive");
            let _ = fs::remove_dir(&junction);
        }

        // Valid allowed folder deletes cleanly, and second attempt returns AlreadyAbsent (ok: true).
        let del1 = prune_disk_folder_with_roots(&root.join("RaonSecure"), &allowed_roots);
        assert!(del1.ok, "expected ok, got {:?}", del1);
        assert_eq!(del1.detail, "벤더 잔여 폴더 삭제");
        assert!(!root.join("RaonSecure").exists());

        let del2 = prune_disk_folder_with_roots(&root.join("RaonSecure"), &allowed_roots);
        assert!(del2.ok);
        assert_eq!(del2.detail, "이미 제거됨");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn vendor_registry_delete_hard_blocks_empty_root_ahnlab_v3_and_invalid_hive() {
        for (root, subkey) in [
            ("HKLM", ""),
            ("HKLM", "SOFTWARE"),
            ("HKLM", "SOFTWARE\\WOW6432Node"),
            ("HKLM", "SOFTWARE\\AhnLab"),
            ("HKLM", "SOFTWARE\\WOW6432Node\\AhnLab"),
            ("HKLM", "SOFTWARE\\AhnLab\\V3"),
            ("HKLM", "SOFTWARE\\AhnLab\\V3Lite"),
            ("HKLM", "SOFTWARE\\Microsoft"),
            ("HKCU", "SOFTWARE\\Hancom"),
            ("HKCR", "SOFTWARE\\RaonSecure"),
        ] {
            assert!(
                validate_vendor_registry_for_delete(root, subkey).is_err(),
                "must block {}\\{}",
                root,
                subkey
            );
        }

        for (root, subkey) in [
            ("HKLM", "SOFTWARE\\RaonSecure"),
            ("HKLM", "SOFTWARE\\WOW6432Node\\iniLINE"),
            ("HKLM", "SOFTWARE\\AhnLab\\Safe Transaction"),
            ("HKLM", "SOFTWARE\\AhnLab\\ASP\\Safe Transaction"),
            ("HKCU", "SOFTWARE\\AhnLab\\Online Security"),
        ] {
            assert!(
                validate_vendor_registry_for_delete(root, subkey).is_ok(),
                "must allow {}\\{}",
                root,
                subkey
            );
        }
    }
}
