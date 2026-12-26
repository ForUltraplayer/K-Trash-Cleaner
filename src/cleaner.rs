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
    #[serde(default)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanAppPlan {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub stop_services: Vec<String>,
    pub terminate_processes: Vec<(u32, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terminate_process_paths: Vec<String>,
    pub uninstall_commands: Vec<UninstallCommand>,
    pub remnant_actions: Vec<RemnantAction>,
    pub skipped_remnant_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanPlanDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl CleanPlanDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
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
    #[serde(default)]
    pub total_folders_to_prune: usize,
    #[serde(default)]
    pub total_folder_bytes: u64,
    #[serde(default)]
    pub total_folder_mb: f64,
    #[serde(default)]
    pub total_registry_keys_to_prune: usize,
    pub apps: Vec<CleanAppPlan>,
}

impl CleanPlan {
    pub fn has_actions(&self) -> bool {
        self.total_services_to_stop > 0
            || self.total_processes_to_kill > 0
            || self.total_uninstall_commands > 0
            || self.total_remnants_to_prune > 0
    }
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes == 0 {
        "0 B".into()
    } else if bytes < 1024 {
        format!("{} B", bytes)
    } else if (bytes as f64) < MB {
        format!("{:.1} KB", bytes as f64 / KB)
    } else if (bytes as f64) < GB {
        format!("{:.2} MB", bytes as f64 / MB)
    } else {
        format!("{:.2} GB", bytes as f64 / GB)
    }
}

pub fn plan_requires_elevation(plan: &CleanPlan) -> bool {
    for app in &plan.apps {
        if !app.stop_services.is_empty()
            || !app.terminate_processes.is_empty()
            || !app.uninstall_commands.is_empty()
        {
            return true;
        }
        for rem in &app.remnant_actions {
            let needs_admin = match rem.kind.as_str() {
                "native_host_key" | "run_value" | "vendor_registry_key" => {
                    !rem.root.eq_ignore_ascii_case("HKCU")
                }
                "disk_folder" => !rem.root.eq_ignore_ascii_case("LOCALAPPDATA"),
                "startup_file" => !rem.root.eq_ignore_ascii_case("User Startup"),
                _ => true,
            };
            if needs_admin {
                return true;
            }
        }
    }
    false
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{:08x}", word);
    }
    out
}

fn push_len_prefixed(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn encode_len_prefixed_list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("{}:{}", s.len(), s))
        .collect::<Vec<_>>()
        .join(",")
}

fn canonical_plan_entries(plan: &CleanPlan) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    entries.push((
        format!("mode|prune_remnants={}", plan.prune_remnants),
        if plan.prune_remnants {
            "잔여물 정리 모드: 포함".to_string()
        } else {
            "잔여물 정리 모드: 제외".to_string()
        },
    ));

    let mut apps: Vec<&CleanAppPlan> = plan.apps.iter().collect();
    apps.sort_by_key(|a| a.id.to_ascii_lowercase());

    for app in apps {
        let app_id = app.id.to_ascii_lowercase();

        for svc in &app.stop_services {
            entries.push((
                format!("svc|{}|{}", app_id, svc.trim().to_ascii_lowercase()),
                format!("[{}] 서비스 정지: {}", app.id, svc),
            ));
        }

        // Exclude PID so a restarted process with the same image name and path does not trip mismatch.
        for (idx, (_, name)) in app.terminate_processes.iter().enumerate() {
            let exe_path = app
                .terminate_process_paths
                .get(idx)
                .map(|s| s.trim())
                .unwrap_or("");
            let norm_path = exe_path.replace('/', "\\").to_ascii_lowercase();
            let label = if exe_path.is_empty() {
                format!("[{}] 프로세스 종료: {}", app.id, name)
            } else {
                format!("[{}] 프로세스 종료: {} ({})", app.id, name, exe_path)
            };
            entries.push((
                format!(
                    "proc|{}|{}|{}",
                    app_id,
                    name.trim().to_ascii_lowercase(),
                    norm_path
                ),
                label,
            ));
        }

        for cmd in &app.uninstall_commands {
            let mut extras: Vec<String> = cmd
                .extra_registry_keys
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .collect();
            extras.sort();
            let key = format!(
                "uninst|{}|{}|{}|{}|{}",
                app_id,
                cmd.program.trim().to_ascii_lowercase(),
                encode_len_prefixed_list(&cmd.args),
                cmd.registry_key.trim().to_ascii_lowercase(),
                encode_len_prefixed_list(&extras)
            );
            entries.push((
                key,
                format!("[{}] 제거 실행 [{}]: {}", app.id, cmd.source, cmd.rendered),
            ));
        }

        for rem in &app.remnant_actions {
            let subkey = rem
                .subkey
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            let target = rem
                .target
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            let key = format!(
                "rem|{}|{}|{}|{}|{}|{}|{}",
                app_id,
                rem.kind.trim().to_ascii_lowercase(),
                rem.root.trim().to_ascii_lowercase(),
                rem.view.trim().to_ascii_lowercase(),
                subkey,
                rem.value_name.trim().to_ascii_lowercase(),
                target
            );
            entries.push((
                key,
                format!("[{}] 잔여물 정리 [{}]: {}", app.id, rem.kind, rem.target),
            ));
        }

        if app.skipped_remnant_count > 0 {
            entries.push((
                format!("skip|{}|{}", app_id, app.skipped_remnant_count),
                format!("[{}] 잔여물 보류: {}건", app.id, app.skipped_remnant_count),
            ));
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    entries
}

pub fn plan_fingerprint(plan: &CleanPlan) -> String {
    let mut buf = Vec::new();
    push_len_prefixed(&mut buf, "ktc-plan-v2");
    let entries = canonical_plan_entries(plan);
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (key, _) in &entries {
        push_len_prefixed(&mut buf, key);
    }
    sha256_hex(&buf)
}

pub fn diff_clean_plans(before: &CleanPlan, after: &CleanPlan) -> CleanPlanDiff {
    let b = canonical_plan_entries(before);
    let a = canonical_plan_entries(after);
    let mut i = 0usize;
    let mut j = 0usize;
    let mut added = Vec::new();
    let mut removed = Vec::new();

    while i < b.len() && j < a.len() {
        match b[i].0.cmp(&a[j].0) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                removed.push(b[i].1.clone());
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                added.push(a[j].1.clone());
                j += 1;
            }
        }
    }
    while i < b.len() {
        removed.push(b[i].1.clone());
        i += 1;
    }
    while j < a.len() {
        added.push(a[j].1.clone());
        j += 1;
    }
    CleanPlanDiff { added, removed }
}

pub fn is_valid_plan_fingerprint(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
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
        let terminate_process_paths: Vec<String> = app
            .processes
            .iter()
            .map(|p| p.exe_path.clone())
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
                size_bytes: 0,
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
                    size_bytes: 0,
                });
            } else {
                push_unique(RemnantAction {
                    kind: "startup_file".into(),
                    target: st.command.clone(),
                    root: st.location.clone(),
                    view: String::new(),
                    subkey: String::new(),
                    value_name: st.name.clone(),
                    size_bytes: 0,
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
                size_bytes: 0,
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
                size_bytes: folder.total_bytes,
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
            terminate_process_paths,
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
    let total_folders_to_prune = apps
        .iter()
        .flat_map(|a| a.remnant_actions.iter())
        .filter(|r| r.kind == "disk_folder")
        .count();
    let total_folder_bytes: u64 = apps
        .iter()
        .flat_map(|a| a.remnant_actions.iter())
        .filter(|r| r.kind == "disk_folder")
        .map(|r| r.size_bytes)
        .sum();
    let total_folder_mb = scanner::bytes_to_mb(total_folder_bytes);
    let total_registry_keys_to_prune = apps
        .iter()
        .flat_map(|a| a.remnant_actions.iter())
        .filter(|r| r.kind == "vendor_registry_key" || r.kind == "native_host_key")
        .count();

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
        total_folders_to_prune,
        total_folder_bytes,
        total_folder_mb,
        total_registry_keys_to_prune,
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
    if plan_requires_elevation(plan) && !win32::is_elevated() {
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
                        exe_path: String::new(),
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
                        exe_path: String::new(),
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

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn clean_plan_computes_folder_count_bytes_and_registry_key_count() {
        let mut report = sample_report();
        report.detected[0].disk_folders.push(DiskFolderEntry {
            path: r"C:\Users\demo\AppData\Local\RaonSecure".into(),
            root_label: "LOCALAPPDATA".into(),
            relative_path: "RaonSecure".into(),
            file_count: 2,
            total_bytes: 2048,
            total_mb: 0.0,
            is_empty: false,
            truncated: false,
        });
        report.detected[0].disk_folders.push(DiskFolderEntry {
            path: r"C:\ProgramData\Wizvera".into(),
            root_label: "ProgramData".into(),
            relative_path: "Wizvera".into(),
            file_count: 1,
            total_bytes: 1024 * 1024,
            total_mb: 1.0,
            is_empty: false,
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

        let plan = build_clean_plan(
            &report,
            &CleanOptions {
                apply: false,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert_eq!(plan.total_folders_to_prune, 2);
        assert_eq!(plan.total_folder_bytes, 1024 * 1024 + 2048);
        // native_host_key (1) + vendor_registry_key (1) = 2
        assert_eq!(plan.total_registry_keys_to_prune, 2);
        assert!(plan.has_actions());
        assert_eq!(format_bytes_human(0), "0 B");
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(2048), "2.0 KB");
        assert_eq!(format_bytes_human(2 * 1024 * 1024), "2.00 MB");
    }

    #[test]
    fn plan_requires_elevation_distinguishes_user_only_vs_system_targets() {
        let mut user_only_report = sample_report();
        user_only_report.detected.truncate(1);
        user_only_report.detected[0].services.clear();
        user_only_report.detected[0].processes.clear();
        user_only_report.detected[0].installed.clear();
        user_only_report.detected[0].native_hosts.clear();
        user_only_report.detected[0].startup_entries = vec![StartupEntry {
            kind: "startup_folder".into(),
            name: "sample.lnk".into(),
            command: r"C:\Users\demo\AppData\Roaming\...\Startup\sample.lnk".into(),
            location: "User Startup".into(),
            root: "".into(),
            view: "".into(),
            subkey: "".into(),
        }];
        user_only_report.detected[0].disk_folders.push(DiskFolderEntry {
            path: r"C:\Users\demo\AppData\Local\RaonSecure".into(),
            root_label: "LOCALAPPDATA".into(),
            relative_path: "RaonSecure".into(),
            file_count: 1,
            total_bytes: 100,
            total_mb: 0.0,
            is_empty: false,
            truncated: false,
        });
        user_only_report.detected[0].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "Demo".into(),
            registry_key: r"HKCU\SOFTWARE\Demo".into(),
            root: "HKCU".into(),
            view: "default".into(),
            subkey: r"SOFTWARE\Demo".into(),
            subkey_count: 0,
            value_count: 0,
        });

        let user_plan = build_clean_plan(
            &user_only_report,
            &CleanOptions {
                apply: true,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert!(!plan_requires_elevation(&user_plan));

        // Non-LOCALAPPDATA root such as TEMP requires elevation.
        user_only_report.detected[0].disk_folders[0].root_label = "TEMP".into();
        let temp_plan = build_clean_plan(
            &user_only_report,
            &CleanOptions {
                apply: true,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert!(plan_requires_elevation(&temp_plan));
        user_only_report.detected[0].disk_folders[0].root_label = "LOCALAPPDATA".into();

        // Common Startup requires elevation.
        user_only_report.detected[0].startup_entries[0].location = "Common Startup".into();
        let common_plan = build_clean_plan(
            &user_only_report,
            &CleanOptions {
                apply: true,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert!(plan_requires_elevation(&common_plan));

        // HKLM registry key requires elevation.
        user_only_report.detected[0].startup_entries.clear();
        user_only_report.detected[0].vendor_registry[0].root = "HKLM".into();
        let hklm_plan = build_clean_plan(
            &user_only_report,
            &CleanOptions {
                apply: true,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert!(plan_requires_elevation(&hklm_plan));

        // ProgramData folder requires elevation.
        user_only_report.detected[0].vendor_registry.clear();
        user_only_report.detected[0].disk_folders[0].root_label = "ProgramData".into();
        let pd_plan = build_clean_plan(
            &user_only_report,
            &CleanOptions {
                apply: true,
                only: vec![],
                exclude: vec![],
                prune_remnants: true,
            },
        );
        assert!(plan_requires_elevation(&pd_plan));

        // Default full sample report has services/processes/uninstall -> requires elevation.
        let full_plan = build_clean_plan(&sample_report(), &CleanOptions::default());
        assert!(plan_requires_elevation(&full_plan));
    }

    #[test]
    fn plan_fingerprint_detects_any_target_change_and_ignores_order() {
        let mut r1 = sample_report();
        let mut r2 = sample_report();
        r2.detected.reverse();

        let opts = CleanOptions {
            apply: true,
            only: vec![],
            exclude: vec![],
            prune_remnants: true,
        };
        let p1 = build_clean_plan(&r1, &opts);
        let p2 = build_clean_plan(&r2, &opts);
        let fp1 = plan_fingerprint(&p1);
        let fp2 = plan_fingerprint(&p2);
        assert!(is_valid_plan_fingerprint(&fp1));
        assert_eq!(fp1, fp2);

        // Changing prune_remnants changes fingerprint.
        let p_keep = build_clean_plan(
            &r1,
            &CleanOptions {
                prune_remnants: false,
                ..opts.clone()
            },
        );
        assert_ne!(fp1, plan_fingerprint(&p_keep));

        // Adding a vendor registry key changes fingerprint.
        r1.detected[0].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "RaonSecure".into(),
            registry_key: r"HKCU\SOFTWARE\RaonSecure".into(),
            root: "HKCU".into(),
            view: "default".into(),
            subkey: r"SOFTWARE\RaonSecure".into(),
            subkey_count: 0,
            value_count: 0,
        });
        let p_added = build_clean_plan(&r1, &opts);
        assert_ne!(fp1, plan_fingerprint(&p_added));
        assert!(!is_valid_plan_fingerprint("abc"));
    }

    #[test]
    fn plan_fingerprint_ignores_pid_when_name_and_path_match_and_catches_path_change() {
        let mut r1 = sample_report();
        r1.detected[0].processes[0].pid = 1000;
        r1.detected[0].processes[0].exe_path =
            r"C:\Program Files\AhnLab\Safe Transaction\astx.exe".into();

        let mut r2 = r1.clone();
        r2.detected[0].processes[0].pid = 9999;

        let opts = CleanOptions {
            apply: true,
            only: vec![],
            exclude: vec![],
            prune_remnants: true,
        };
        let p1 = build_clean_plan(&r1, &opts);
        let p2 = build_clean_plan(&r2, &opts);
        assert_eq!(plan_fingerprint(&p1), plan_fingerprint(&p2));
        assert!(diff_clean_plans(&p1, &p2).is_empty());

        // Different executable path must invalidate fingerprint and appear in diff.
        let mut r3 = r1.clone();
        r3.detected[0].processes[0].exe_path = r"C:\Temp\evil\astx.exe".into();
        let p3 = build_clean_plan(&r3, &opts);
        assert_ne!(plan_fingerprint(&p1), plan_fingerprint(&p3));
        let path_diff = diff_clean_plans(&p1, &p3);
        assert_eq!(path_diff.removed.len(), 1);
        assert_eq!(path_diff.added.len(), 1);
        assert!(path_diff.added[0].contains(r"C:\Temp\evil\astx.exe"));

        // Added registry key appears in diff.added.
        let mut r4 = r1.clone();
        r4.detected[0].vendor_registry.push(VendorRegistryEntry {
            vendor_key: "RaonSecure".into(),
            registry_key: r"HKCU\SOFTWARE\RaonSecure".into(),
            root: "HKCU".into(),
            view: "default".into(),
            subkey: r"SOFTWARE\RaonSecure".into(),
            subkey_count: 0,
            value_count: 0,
        });
        let p4 = build_clean_plan(&r4, &opts);
        let reg_diff = diff_clean_plans(&p1, &p4);
        assert!(reg_diff.removed.is_empty());
        assert_eq!(reg_diff.added.len(), 1);
        assert!(reg_diff.added[0].contains(r"HKCU\SOFTWARE\RaonSecure"));
    }

    #[test]
    fn builtin_allowlist_blocks_third_party_vendors_like_valve_and_discord() {
        for (root, subkey) in [
            ("HKCU", "SOFTWARE\\Valve"),
            ("HKLM", "SOFTWARE\\Valve"),
            ("HKCU", "SOFTWARE\\Discord"),
            ("HKLM", "SOFTWARE\\WOW6432Node\\Discord"),
        ] {
            assert!(
                validate_vendor_registry_for_delete(root, subkey).is_err(),
                "must block {}\\{}",
                root,
                subkey
            );
        }

        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("ktc-block-3p-{}", nanos));
        let root = base.join("root");
        let valve_dir = root.join("Valve");
        let discord_dir = root.join("Discord");
        let allowed_dir = root.join("RaonSecure");
        fs::create_dir_all(&valve_dir).unwrap();
        fs::create_dir_all(&discord_dir).unwrap();
        fs::create_dir_all(&allowed_dir).unwrap();
        let allowed_roots = vec![root];

        assert!(validate_disk_folder_for_delete_with_roots(&valve_dir, &allowed_roots).is_err());
        assert!(validate_disk_folder_for_delete_with_roots(&discord_dir, &allowed_roots).is_err());
        assert!(validate_disk_folder_for_delete_with_roots(&allowed_dir, &allowed_roots).is_ok());

        let del = prune_disk_folder_with_roots(&allowed_dir, &allowed_roots);
        assert!(del.ok);
        assert!(!allowed_dir.exists());
        assert!(valve_dir.exists());
        assert!(discord_dir.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    fn prune_reg_key_with_allowed_list(
        root_str: &str,
        subkey: &str,
        view: &str,
        allowed_subkeys: &[&str],
    ) -> StepOutcome {
        let Some(root) = RegRoot::from_short_name(root_str) else {
            return StepOutcome {
                step: "prune_remnant".into(),
                target: format!("{}\\{}", root_str, subkey),
                ok: false,
                detail: "잘못된 레지스트리 루트".into(),
            };
        };
        if !allowed_subkeys
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(subkey))
        {
            return StepOutcome {
                step: "prune_remnant".into(),
                target: format!("{}\\{}", root_str, subkey),
                ok: false,
                detail: format!("안전 차단: 시험 허용 목록 외부 키 ({}\\{})", root_str, subkey),
            };
        }
        outcome_from_delete_result(
            &format!("{}\\{}", root_str, subkey),
            "벤더 레지스트리 키 삭제",
            win32::delete_reg_tree(root, subkey, parse_reg_view(view)),
        )
    }

    #[cfg(windows)]
    #[test]
    fn isolated_hkcu_test_key_prunes_via_test_only_helper() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let subkey = format!(
            "SOFTWARE\\KtcUnitTest_{}_{}",
            std::process::id(),
            nanos
        );
        let full = format!("HKCU\\{}", subkey);

        struct RegCleanup(String);
        impl Drop for RegCleanup {
            fn drop(&mut self) {
                let _ = Command::new("reg")
                    .args(["delete", &self.0, "/f"])
                    .output();
            }
        }
        let _cleanup = RegCleanup(full.clone());

        let created = Command::new("reg")
            .args(["add", &full, "/f"])
            .output()
            .expect("reg add");
        assert!(created.status.success());

        // Disallowed key is rejected without deleting.
        let blocked = prune_reg_key_with_allowed_list(
            "HKCU",
            &subkey,
            "default",
            &["SOFTWARE\\OtherTestKey"],
        );
        assert!(!blocked.ok);

        let allowed = prune_reg_key_with_allowed_list("HKCU", &subkey, "default", &[&subkey]);
        assert!(allowed.ok, "unexpected failure: {:?}", allowed);
        assert_eq!(allowed.detail, "벤더 레지스트리 키 삭제");

        let query = Command::new("reg")
            .args(["query", &full])
            .output()
            .expect("reg query");
        assert!(!query.status.success(), "test key should be deleted");
    }
}
