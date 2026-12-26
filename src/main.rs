//! @file src/main.rs
//! @brief K-Trash Cleaner (ktc) CLI 진입점 (scan · clean · catalog · ignore · doctor)

use clap::{Arg, ArgAction, Command};
use k_trash_cleaner::catalog::{self, Category};
use k_trash_cleaner::cleaner::{self, CleanExecutionReport, CleanOptions, CleanPlan};
use k_trash_cleaner::config;
use k_trash_cleaner::report;
use k_trash_cleaner::scanner;
use k_trash_cleaner::win32;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

fn build_cli() -> Command {
    Command::new("ktc")
        .version(env!("CARGO_PKG_VERSION"))
        .about("K-Trash Cleaner (ktc) — Windows 한국 보안 프로그램 7계층 스캔 · 안전 정리 CLI")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("config")
                .long("config")
                .global(true)
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .help("설정 파일 경로 (기본: %LOCALAPPDATA%\\KTrashCleaner\\config.json, 환경 변수: KTC_CONFIG)"),
        )
        .subcommand(
            Command::new("scan")
                .about("7계층 읽기 전용 스캔 (종료 코드: 0=클린, 2=탐지, 1=오류)")
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("JSON 출력"),
                )
                .arg(
                    Arg::new("html")
                        .long("html")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf))
                        .help("오프라인 단일 HTML 리포트 저장 경로"),
                )
                .arg(
                    Arg::new("include-ignored")
                        .long("include-ignored")
                        .action(ArgAction::SetTrue)
                        .help("ignored_ids 제외 항목 포함 출력"),
                ),
        )
        .subcommand(
            Command::new("clean")
                .about("정리 계획 표시 후 확인을 거쳐 삭제 (터미널 외/--json/--dry-run은 계획만 출력)")
                .arg(
                    Arg::new("apply")
                        .long("apply")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("dry-run")
                        .help("명시적 정리 실행 (기본은 잔여물 제외, --prune-remnants로 포함)"),
                )
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("apply")
                        .help("계획만 출력하고 실행하지 않음 (확인 질문 생략)"),
                )
                .arg(
                    Arg::new("only")
                        .long("only")
                        .value_name("ID,...")
                        .value_delimiter(',')
                        .action(ArgAction::Append)
                        .help("정리 대상 ID 목록 (쉼표 구분)"),
                )
                .arg(
                    Arg::new("exclude")
                        .long("exclude")
                        .value_name("ID,...")
                        .value_delimiter(',')
                        .action(ArgAction::Append)
                        .help("정리 제외 ID 목록 (쉼표 구분)"),
                )
                .arg(
                    Arg::new("yes")
                        .long("yes")
                        .action(ArgAction::SetTrue)
                        .help("--apply 실행 시 확인 프롬프트 생략"),
                )
                .arg(
                    Arg::new("prune-remnants")
                        .long("prune-remnants")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("keep-remnants")
                        .help("--apply 실행 시 NativeMessagingHosts/Run/Startup/벤더 잔여 폴더·레지스트리 키도 정리"),
                )
                .arg(
                    Arg::new("keep-remnants")
                        .long("keep-remnants")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("prune-remnants")
                        .help("잔여물(브리지·자동 시작·폴더·레지스트리 키)을 정리 대상에서 제외"),
                )
                .arg(
                    Arg::new("elevate")
                        .long("elevate")
                        .action(ArgAction::SetTrue)
                        .help("비관리자 상태 시 UAC 관리자 승격 재실행"),
                )
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("JSON 출력 (단독 실행 시 계획만 출력)"),
                )
                .arg(
                    Arg::new("approved-plan-hash")
                        .long("approved-plan-hash")
                        .value_name("SHA256")
                        .requires("apply")
                        .conflicts_with("dry-run")
                        .hide(true),
                )
                .arg(
                    Arg::new("result-file")
                        .long("result-file")
                        .value_name("PATH")
                        .value_parser(clap::value_parser!(PathBuf))
                        .requires("approved-plan-hash")
                        .hide(true),
                )
                .arg(
                    Arg::new("pause-on-exit")
                        .long("pause-on-exit")
                        .action(ArgAction::SetTrue)
                        .requires("approved-plan-hash")
                        .hide(true),
                ),
        )
        .subcommand(
            Command::new("catalog")
                .about("내장 · 커스텀 시그니처 카탈로그 조회")
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("JSON 출력"),
                )
                .arg(
                    Arg::new("category")
                        .long("category")
                        .value_name("CAT")
                        .help("분류 필터 (예: keyboard_security, 키보드 보안)"),
                ),
        )
        .subcommand(
            Command::new("ignore")
                .about("제외 목록(ignored_ids) 관리")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("list").about("제외 목록 조회").arg(
                        Arg::new("json")
                            .long("json")
                            .action(ArgAction::SetTrue)
                            .help("JSON 출력"),
                    ),
                )
                .subcommand(
                    Command::new("add")
                        .about("제외 ID 추가")
                        .arg(Arg::new("id").required(true).value_name("ID")),
                )
                .subcommand(
                    Command::new("remove")
                        .about("제외 ID 제거")
                        .arg(Arg::new("id").required(true).value_name("ID")),
                ),
        )
        .subcommand(
            Command::new("doctor")
                .about("권한 · 7계층 스캔 가능 여부 · 설정 상태 점검")
                .arg(
                    Arg::new("json")
                        .long("json")
                        .action(ArgAction::SetTrue)
                        .help("JSON 출력"),
                ),
        )
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("JSON 직렬화 실패: {}", err))?;
    println!("{}", text);
    Ok(())
}

fn print_scan_text(report: &scanner::ScanReport) {
    print!("{}", scanner::format_scan_text(report));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanAction {
    DryRun,
    Interactive,
    Apply {
        skip_prompt: bool,
        allow_elevate: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CleanBehavior {
    prune_remnants: bool,
    action: CleanAction,
}

#[allow(clippy::too_many_arguments)]
fn resolve_clean_behavior(
    apply: bool,
    dry_run: bool,
    yes: bool,
    prune_remnants_flag: bool,
    keep_remnants_flag: bool,
    elevate_flag: bool,
    json: bool,
    has_approved_hash: bool,
    is_tty: bool,
) -> CleanBehavior {
    let prune_remnants = if apply {
        prune_remnants_flag
    } else {
        !keep_remnants_flag
    };
    let action = if dry_run {
        CleanAction::DryRun
    } else if apply {
        CleanAction::Apply {
            skip_prompt: yes || json || has_approved_hash,
            allow_elevate: elevate_flag && !has_approved_hash,
        }
    } else if json || !is_tty {
        CleanAction::DryRun
    } else {
        CleanAction::Interactive
    };
    CleanBehavior {
        prune_remnants,
        action,
    }
}

fn format_clean_plan_text(plan: &CleanPlan, keep_remnants: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "K-Trash Cleaner (ktc) 정리 계획 [{}] | 대상 {}건 | 서비스 정지 {}건 | 프로세스 종료 {}건 | 제거 명령 {}건 | 잔여물 정리 {}건 (보류 {}건)",
        plan.mode,
        plan.total_apps,
        plan.total_services_to_stop,
        plan.total_processes_to_kill,
        plan.total_uninstall_commands,
        plan.total_remnants_to_prune,
        plan.total_remnants_skipped
    );

    if plan.apps.is_empty() {
        let _ = writeln!(out, "정리 대상 없음");
        return out;
    }

    let skip_reason = if keep_remnants {
        "--keep-remnants 지정"
    } else {
        "--prune-remnants 미지정"
    };

    for app in &plan.apps {
        let _ = writeln!(out);
        let _ = writeln!(out, "[{}] {} ({})", app.id, app.name, app.vendor);
        for svc in &app.stop_services {
            let _ = writeln!(out, "  1) 서비스 정지: {}", svc);
        }
        for (pid, name) in &app.terminate_processes {
            let _ = writeln!(out, "  2) 프로세스 종료: {} (PID {})", name, pid);
        }
        for cmd in &app.uninstall_commands {
            let _ = writeln!(out, "  3) 제거 실행 [{}]: {}", cmd.source, cmd.rendered);
        }
        for rem in &app.remnant_actions {
            let _ = writeln!(out, "  4) 잔여물 정리 [{}]: {}", rem.kind, rem.target);
        }
        if app.skipped_remnant_count > 0 {
            let _ = writeln!(
                out,
                "  4) 잔여물 보류: {}건 ({})",
                app.skipped_remnant_count, skip_reason
            );
        }
    }

    if plan.mode == "dry-run" {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Dry-run 상태. 실제 변경 없음 (실행 시 터미널에서 ktc clean 또는 --apply 지정)"
        );
    }
    out
}

fn format_clean_execution_text(exec: &CleanExecutionReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for app_res in &exec.results {
        let _ = writeln!(out, "[{}] {}", app_res.id, app_res.name);
        for s in &app_res.steps {
            let mark = if s.ok { "OK" } else { "ERR" };
            let _ = writeln!(out, "  [{}] {} | {} | {}", mark, s.step, s.target, s.detail);
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "전/후 비교 | 탐지 {}건 → {}건 (제거 {}건) | RAM {:.2} MB → {:.2} MB (회수 {:.2} MB)",
        exec.diff.before_apps,
        exec.diff.after_apps,
        exec.diff.removed_apps,
        exec.diff.before_ram_mb,
        exec.diff.after_ram_mb,
        exec.diff.reclaimed_ram_mb
    );
    out
}

const IRREVERSIBLE_WARNING: &str = "삭제한 항목은 되돌릴 수 없습니다.";

fn format_clean_prompt(plan: &CleanPlan) -> String {
    let mut pre_parts = Vec::new();
    if plan.total_services_to_stop > 0 {
        pre_parts.push(format!("서비스 {}개 정지", plan.total_services_to_stop));
    }
    if plan.total_processes_to_kill > 0 {
        pre_parts.push(format!("프로세스 {}개 종료", plan.total_processes_to_kill));
    }
    if plan.total_uninstall_commands > 0 {
        pre_parts.push(format!("프로그램 {}개 제거", plan.total_uninstall_commands));
    }

    let rem_phrase = if plan.total_remnants_to_prune > 0 {
        let mut rem_details = Vec::new();
        if plan.total_folders_to_prune > 0 {
            rem_details.push(format!(
                "폴더 {}개 {}",
                plan.total_folders_to_prune,
                cleaner::format_bytes_human(plan.total_folder_bytes)
            ));
        }
        if plan.total_registry_keys_to_prune > 0 {
            rem_details.push(format!("레지스트리 키 {}개", plan.total_registry_keys_to_prune));
        }
        let other = plan
            .total_remnants_to_prune
            .saturating_sub(plan.total_folders_to_prune + plan.total_registry_keys_to_prune);
        if other > 0 {
            rem_details.push(format!("자동 시작 {}개", other));
        }
        Some(format!(
            "흔적 {}곳({})",
            plan.total_remnants_to_prune,
            rem_details.join(", ")
        ))
    } else {
        None
    };

    match (pre_parts.is_empty(), rem_phrase) {
        (false, Some(rem)) => format!("{} 후 {}을 지울까요? [y/N] ", pre_parts.join(", "), rem),
        (true, Some(rem)) => format!("{}을 지울까요? [y/N] ", rem),
        (false, None) => {
            if plan.total_uninstall_commands > 0 {
                let mut stop_kill = Vec::new();
                if plan.total_services_to_stop > 0 {
                    stop_kill.push(format!("서비스 {}개 정지", plan.total_services_to_stop));
                }
                if plan.total_processes_to_kill > 0 {
                    stop_kill.push(format!("프로세스 {}개 종료", plan.total_processes_to_kill));
                }
                if stop_kill.is_empty() {
                    format!("프로그램 {}개를 지울까요? [y/N] ", plan.total_uninstall_commands)
                } else {
                    format!(
                        "{} 후 프로그램 {}개를 지울까요? [y/N] ",
                        stop_kill.join(", "),
                        plan.total_uninstall_commands
                    )
                }
            } else {
                format!("{}를 진행할까요? [y/N] ", pre_parts.join(", "))
            }
        }
        (true, None) => "지울까요? [y/N] ".into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmOutcome {
    Yes,
    Cancelled,
    Eof,
}

fn confirm_clean_with_io<R: BufRead, W: Write>(
    plan: &CleanPlan,
    reader: &mut R,
    writer: &mut W,
) -> Result<ConfirmOutcome, String> {
    writeln!(writer, "{}", IRREVERSIBLE_WARNING)
        .map_err(|err| format!("출력 실패: {}", err))?;
    write!(writer, "{}", format_clean_prompt(plan))
        .map_err(|err| format!("출력 실패: {}", err))?;
    writer
        .flush()
        .map_err(|err| format!("출력 플러시 실패: {}", err))?;
    let mut input = String::new();
    let bytes = reader
        .read_line(&mut input)
        .map_err(|err| format!("입력 읽기 실패: {}", err))?;
    if bytes == 0 {
        return Ok(ConfirmOutcome::Eof);
    }
    if input.trim().eq_ignore_ascii_case("y") {
        Ok(ConfirmOutcome::Yes)
    } else {
        Ok(ConfirmOutcome::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ElevatedResult {
    exit_code: i32,
    stdout: String,
    stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    changed_plan: Option<CleanPlan>,
}

fn format_plan_change_report(
    expected: &CleanPlan,
    actual: &CleanPlan,
    keep_remnants: bool,
) -> String {
    use std::fmt::Write as _;
    let diff = cleaner::diff_clean_plans(expected, actual);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "경고: 승격 전 확인한 정리 목록과 승격 후 목록이 달라 아무것도 삭제하지 않았습니다."
    );
    if !diff.is_empty() {
        let _ = writeln!(out, "달라진 항목:");
        for item in &diff.added {
            let _ = writeln!(out, "  + {}", item);
        }
        for item in &diff.removed {
            let _ = writeln!(out, "  - {}", item);
        }
    }
    let _ = writeln!(
        out,
        "아래 최신 계획을 확인한 뒤 'ktc clean'을 다시 실행해 주세요."
    );
    let _ = writeln!(out);
    out.push_str(&format_clean_plan_text(actual, keep_remnants));
    out
}

fn relay_elevated_result<W: Write, E: Write>(
    expected_plan: &CleanPlan,
    res: &ElevatedResult,
    keep_remnants: bool,
    json: bool,
    stdout_w: &mut W,
    stderr_w: &mut E,
) -> Result<i32, String> {
    if let Some(actual_plan) = &res.changed_plan {
        if json {
            let diff = cleaner::diff_clean_plans(expected_plan, actual_plan);
            let payload = serde_json::json!({
                "status": "plan_changed",
                "added": diff.added,
                "removed": diff.removed,
                "message": "승격 전후 목록이 달라 삭제를 중단했습니다. ktc clean을 다시 실행해 주세요.",
                "plan": actual_plan,
            });
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|err| format!("JSON 직렬화 실패: {}", err))?;
            writeln!(stdout_w, "{}", text).map_err(|err| format!("출력 실패: {}", err))?;
            let _ = stdout_w.flush();
            return Ok(1);
        }
        let report = format_plan_change_report(expected_plan, actual_plan, keep_remnants);
        write!(stdout_w, "{}", report).map_err(|err| format!("출력 실패: {}", err))?;
        let _ = stdout_w.flush();
        return Ok(1);
    }

    if !res.stdout.is_empty() {
        write!(stdout_w, "{}", res.stdout).map_err(|err| format!("출력 실패: {}", err))?;
        let _ = stdout_w.flush();
    }
    if !res.stderr.is_empty() {
        write!(stderr_w, "{}", res.stderr).map_err(|err| format!("오류 출력 실패: {}", err))?;
        let _ = stderr_w.flush();
    }
    Ok(res.exit_code)
}

struct ElevTempDirGuard(PathBuf);

impl Drop for ElevTempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_result_file_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("안전 차단: 유효하지 않은 결과 파일 경로 ({})", path.display()));
    }
    if path.file_name().and_then(|n| n.to_str()) != Some("result.json") {
        return Err(format!(
            "안전 차단: 결과 파일 이름은 result.json이어야 함 ({})",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("안전 차단: 상위 디렉터리 없음 ({})", path.display()))?;
    let parent_name = parent
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !parent_name.starts_with("ktc-elev-") {
        return Err(format!(
            "안전 차단: 허용되지 않은 결과 디렉터리 ({})",
            parent.display()
        ));
    }
    let meta = fs::symlink_metadata(parent)
        .map_err(|err| format!("결과 디렉터리 조회 실패 ({}): {}", parent.display(), err))?;
    if !meta.is_dir() || scanner::is_reparse_point(&meta) {
        return Err(format!(
            "안전 차단: 유효하지 않은 결과 디렉터리 ({})",
            parent.display()
        ));
    }
    if path.exists() {
        return Err(format!("안전 차단: 결과 파일이 이미 존재함 ({})", path.display()));
    }
    Ok(())
}

fn write_elevated_result(path: &Path, result: &ElevatedResult) -> Result<(), String> {
    validate_result_file_path(path)?;
    let json = serde_json::to_string_pretty(result)
        .map_err(|err| format!("결과 JSON 직렬화 실패: {}", err))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| format!("결과 파일 생성 실패 ({}): {}", path.display(), err))?;
    file.write_all(json.as_bytes())
        .map_err(|err| format!("결과 파일 기록 실패 ({}): {}", path.display(), err))
}

#[allow(clippy::too_many_arguments)]
fn build_elevated_args(
    config_abs: Option<&Path>,
    only: &[String],
    exclude: &[String],
    prune_remnants: bool,
    json: bool,
    approved_plan_hash: &str,
    result_file: &Path,
    pause_on_exit: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(cfg) = config_abs {
        args.push("--config".into());
        args.push(cfg.to_string_lossy().to_string());
    }
    args.push("clean".into());
    args.push("--apply".into());
    if !only.is_empty() {
        args.push("--only".into());
        args.push(only.join(","));
    }
    if !exclude.is_empty() {
        args.push("--exclude".into());
        args.push(exclude.join(","));
    }
    if prune_remnants {
        args.push("--prune-remnants".into());
    }
    if json {
        args.push("--json".into());
    }
    args.push("--approved-plan-hash".into());
    args.push(approved_plan_hash.to_string());
    args.push("--result-file".into());
    args.push(result_file.to_string_lossy().to_string());
    if pause_on_exit {
        args.push("--pause-on-exit".into());
    }
    args
}

fn pause_console_if_interactive() {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return;
    }
    print!("\n창을 닫으려면 Enter 키를 누르세요...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

#[allow(clippy::too_many_arguments)]
fn elevate_and_relay(
    cfg_override: Option<&PathBuf>,
    cfg_path: &Path,
    only: &[String],
    exclude: &[String],
    prune_remnants: bool,
    keep_remnants_flag: bool,
    json: bool,
    plan: &CleanPlan,
) -> Result<i32, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let elev_dir = std::env::temp_dir().join(format!("ktc-elev-{}-{}", std::process::id(), nanos));
    fs::create_dir_all(&elev_dir)
        .map_err(|err| format!("승격 결과 디렉터리 생성 실패 ({}): {}", elev_dir.display(), err))?;
    let _guard = ElevTempDirGuard(elev_dir.clone());
    let result_path = elev_dir.join("result.json");

    let env_cfg_set = std::env::var_os("KTC_CONFIG")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let cfg_abs_buf = if cfg_override.is_some() || env_cfg_set || cfg_path.exists() {
        Some(if cfg_path.is_absolute() {
            cfg_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|d| d.join(cfg_path))
                .unwrap_or_else(|_| cfg_path.to_path_buf())
        })
    } else {
        None
    };

    let approved_hash = cleaner::plan_fingerprint(plan);
    let relaunch_args = build_elevated_args(
        cfg_abs_buf.as_deref(),
        only,
        exclude,
        prune_remnants,
        json,
        &approved_hash,
        &result_path,
        !json,
    );

    if !json {
        println!("관리자 권한 창을 여는 중입니다. UAC 확인 후 작업이 끝날 때까지 기다립니다...");
        let _ = io::stdout().flush();
    }

    let child_exit = win32::relaunch_elevated_and_wait(&relaunch_args)?;
    if result_path.exists() {
        let raw = fs::read_to_string(&result_path)
            .map_err(|err| format!("승격 결과 파일 읽기 실패 ({}): {}", result_path.display(), err))?;
        let res: ElevatedResult = serde_json::from_str(&raw)
            .map_err(|err| format!("승격 결과 JSON 파싱 실패: {}", err))?;
        relay_elevated_result(
            plan,
            &res,
            keep_remnants_flag || !prune_remnants,
            json,
            &mut io::stdout(),
            &mut io::stderr(),
        )
    } else {
        Err(format!(
            "관리자 승격 창이 결과를 남기지 않고 종료됨 (종료 코드: {})",
            child_exit
        ))
    }
}

fn finalize_elevated_child(
    stdout_buf: &str,
    stderr_buf: &str,
    exit_code: i32,
    changed_plan: Option<CleanPlan>,
    result_file: Option<&Path>,
    pause_on_exit: bool,
) -> i32 {
    if !stdout_buf.is_empty() {
        print!("{}", stdout_buf);
        let _ = io::stdout().flush();
    }
    if !stderr_buf.is_empty() {
        eprint!("{}", stderr_buf);
        let _ = io::stderr().flush();
    }
    if let Some(path) = result_file {
        let res = ElevatedResult {
            exit_code,
            stdout: stdout_buf.to_string(),
            stderr: stderr_buf.to_string(),
            changed_plan,
        };
        if let Err(err) = write_elevated_result(path, &res) {
            eprintln!("오류: {}", err);
        }
    }
    if pause_on_exit {
        pause_console_if_interactive();
    }
    exit_code
}

struct CleanArgs {
    apply: bool,
    dry_run: bool,
    only: Vec<String>,
    exclude: Vec<String>,
    yes: bool,
    prune_remnants_flag: bool,
    keep_remnants_flag: bool,
    elevate_flag: bool,
    json: bool,
    approved_hash: Option<String>,
}

struct CleanDeps<ScanFn, ExecFn, ElevFn> {
    is_tty: bool,
    is_elevated: bool,
    scan: ScanFn,
    execute: ExecFn,
    elevate: ElevFn,
}

fn write_json_to<T: serde::Serialize, W: Write>(value: &T, writer: &mut W) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| format!("JSON 직렬화 실패: {}", err))?;
    writeln!(writer, "{}", text).map_err(|err| format!("출력 실패: {}", err))
}

fn run_clean_with_deps<ScanFn, ExecFn, ElevFn, R, W, E>(
    args: &CleanArgs,
    deps: &mut CleanDeps<ScanFn, ExecFn, ElevFn>,
    reader: &mut R,
    stdout_w: &mut W,
    stderr_w: &mut E,
) -> Result<i32, String>
where
    ScanFn: FnMut(bool) -> scanner::ScanReport,
    ExecFn: FnMut(&scanner::ScanReport, &CleanPlan, &CleanOptions) -> Result<CleanExecutionReport, String>,
    ElevFn: FnMut(bool, &CleanPlan) -> Result<ElevatedResult, String>,
    R: BufRead,
    W: Write,
    E: Write,
{
    if let Some(raw_hash) = args.approved_hash.as_deref() {
        let prune_remnants = args.prune_remnants_flag;
        if !cleaner::is_valid_plan_fingerprint(raw_hash) {
            writeln!(stderr_w, "오류: 유효하지 않은 승인 계획 해시 ({})", raw_hash)
                .map_err(|err| format!("오류 출력 실패: {}", err))?;
            return Ok(1);
        }

        let opts = CleanOptions {
            apply: true,
            only: args.only.clone(),
            exclude: args.exclude.clone(),
            prune_remnants,
        };
        let before = (deps.scan)(!args.only.is_empty());
        let fresh_plan = cleaner::build_clean_plan(&before, &opts);
        let fresh_hash = cleaner::plan_fingerprint(&fresh_plan);

        if !fresh_hash.eq_ignore_ascii_case(raw_hash) {
            if args.json {
                let payload = serde_json::json!({
                    "status": "plan_changed",
                    "expected_hash": raw_hash,
                    "actual_hash": fresh_hash,
                    "message": "승격 전후 목록이 달라 삭제를 중단했습니다. ktc clean을 다시 실행해 주세요.",
                    "plan": fresh_plan,
                });
                write_json_to(&payload, stdout_w)?;
            } else {
                write!(
                    stdout_w,
                    "경고: 승격 전 확인한 정리 목록이 달라져 아무것도 삭제하지 않았습니다.\n이 창을 닫고 원래 창에서 달라진 항목을 확인한 뒤 'ktc clean'을 다시 실행해 주세요.\n\n{}",
                    format_clean_plan_text(&fresh_plan, !prune_remnants)
                )
                .map_err(|err| format!("출력 실패: {}", err))?;
            }
            return Ok(1);
        }

        if !fresh_plan.has_actions() {
            if args.json {
                write_json_to(&fresh_plan, stdout_w)?;
            } else {
                writeln!(stdout_w, "정리 대상 없음").map_err(|err| format!("출력 실패: {}", err))?;
            }
            return Ok(0);
        }

        if cleaner::plan_requires_elevation(&fresh_plan) && !deps.is_elevated {
            writeln!(
                stderr_w,
                "오류: 관리자 권한 필요. 관리자 터미널 실행 또는 --elevate 옵션 사용"
            )
            .map_err(|err| format!("오류 출력 실패: {}", err))?;
            return Ok(1);
        }

        return match (deps.execute)(&before, &fresh_plan, &opts) {
            Ok(exec) => {
                if args.json {
                    write_json_to(&exec, stdout_w)?;
                } else {
                    write!(stdout_w, "{}", format_clean_execution_text(&exec))
                        .map_err(|err| format!("출력 실패: {}", err))?;
                }
                Ok(0)
            }
            Err(e) => {
                writeln!(stderr_w, "오류: {}", e)
                    .map_err(|err| format!("오류 출력 실패: {}", err))?;
                Ok(1)
            }
        };
    }

    let behavior = resolve_clean_behavior(
        args.apply,
        args.dry_run,
        args.yes,
        args.prune_remnants_flag,
        args.keep_remnants_flag,
        args.elevate_flag,
        args.json,
        false,
        deps.is_tty,
    );
    let opts = CleanOptions {
        apply: !matches!(behavior.action, CleanAction::DryRun),
        only: args.only.clone(),
        exclude: args.exclude.clone(),
        prune_remnants: behavior.prune_remnants,
    };
    let before = (deps.scan)(!args.only.is_empty());
    let plan = cleaner::build_clean_plan(&before, &opts);

    match behavior.action {
        CleanAction::DryRun => {
            if args.json {
                write_json_to(&plan, stdout_w)?;
            } else {
                write!(
                    stdout_w,
                    "{}",
                    format_clean_plan_text(&plan, args.keep_remnants_flag)
                )
                .map_err(|err| format!("출력 실패: {}", err))?;
            }
            Ok(0)
        }
        CleanAction::Interactive => {
            if plan.apps.is_empty() {
                writeln!(stdout_w, "정리 대상 없음")
                    .map_err(|err| format!("출력 실패: {}", err))?;
                return Ok(0);
            }
            if !plan.has_actions() {
                write!(
                    stdout_w,
                    "{}\n실행할 정리 작업 없음\n",
                    format_clean_plan_text(&plan, args.keep_remnants_flag)
                )
                .map_err(|err| format!("출력 실패: {}", err))?;
                return Ok(0);
            }
            writeln!(
                stdout_w,
                "{}",
                format_clean_plan_text(&plan, args.keep_remnants_flag)
            )
            .map_err(|err| format!("출력 실패: {}", err))?;
            match confirm_clean_with_io(&plan, reader, stdout_w)? {
                ConfirmOutcome::Cancelled => {
                    writeln!(stdout_w, "실행 취소")
                        .map_err(|err| format!("출력 실패: {}", err))?;
                    return Ok(0);
                }
                ConfirmOutcome::Eof => {
                    writeln!(stdout_w, "\n실행 취소")
                        .map_err(|err| format!("출력 실패: {}", err))?;
                    return Ok(0);
                }
                ConfirmOutcome::Yes => {}
            }
            if cleaner::plan_requires_elevation(&plan) && !deps.is_elevated {
                let res = (deps.elevate)(behavior.prune_remnants, &plan)?;
                return relay_elevated_result(
                    &plan,
                    &res,
                    args.keep_remnants_flag || !behavior.prune_remnants,
                    false,
                    stdout_w,
                    stderr_w,
                );
            }
            let exec = (deps.execute)(&before, &plan, &opts)?;
            write!(stdout_w, "{}", format_clean_execution_text(&exec))
                .map_err(|err| format!("출력 실패: {}", err))?;
            Ok(0)
        }
        CleanAction::Apply {
            skip_prompt,
            allow_elevate,
        } => {
            if !plan.has_actions() {
                if args.json {
                    write_json_to(&plan, stdout_w)?;
                } else if plan.apps.is_empty() {
                    writeln!(stdout_w, "정리 대상 없음")
                        .map_err(|err| format!("출력 실패: {}", err))?;
                } else {
                    write!(
                        stdout_w,
                        "{}\n실행할 정리 작업 없음\n",
                        format_clean_plan_text(&plan, args.keep_remnants_flag)
                    )
                    .map_err(|err| format!("출력 실패: {}", err))?;
                }
                return Ok(0);
            }
            if cleaner::plan_requires_elevation(&plan) && !deps.is_elevated && !allow_elevate {
                return Err(
                    "관리자 권한 필요. 관리자 터미널 실행 또는 --elevate 옵션 사용".into(),
                );
            }
            if !skip_prompt {
                writeln!(
                    stdout_w,
                    "{}",
                    format_clean_plan_text(&plan, args.keep_remnants_flag)
                )
                .map_err(|err| format!("출력 실패: {}", err))?;
                match confirm_clean_with_io(&plan, reader, stdout_w)? {
                    ConfirmOutcome::Cancelled => {
                        writeln!(stdout_w, "실행 취소")
                            .map_err(|err| format!("출력 실패: {}", err))?;
                        return Ok(0);
                    }
                    ConfirmOutcome::Eof => {
                        writeln!(stdout_w, "\n실행 취소")
                            .map_err(|err| format!("출력 실패: {}", err))?;
                        return Ok(0);
                    }
                    ConfirmOutcome::Yes => {}
                }
            }
            if cleaner::plan_requires_elevation(&plan) && !deps.is_elevated {
                let res = (deps.elevate)(behavior.prune_remnants, &plan)?;
                return relay_elevated_result(
                    &plan,
                    &res,
                    args.keep_remnants_flag || !behavior.prune_remnants,
                    args.json,
                    stdout_w,
                    stderr_w,
                );
            }
            let exec = (deps.execute)(&before, &plan, &opts)?;
            if args.json {
                write_json_to(&exec, stdout_w)?;
            } else {
                write!(stdout_w, "{}", format_clean_execution_text(&exec))
                    .map_err(|err| format!("출력 실패: {}", err))?;
            }
            Ok(0)
        }
    }
}

fn run() -> Result<i32, String> {
    let matches = match build_cli().try_get_matches() {
        Ok(m) => m,
        Err(err) => {
            let _ = err.print();
            if err.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                && std::env::args_os().len() <= 1
                && win32::is_sole_console_owner()
            {
                println!();
                println!("터미널(PowerShell/CMD)에서 'ktc scan' 또는 'ktc clean'을 실행해 사용하세요.");
                pause_console_if_interactive();
                return Ok(0);
            }
            return Ok(err.exit_code());
        }
    };
    let cfg_override = matches.get_one::<PathBuf>("config");
    let cfg_path = config::resolve_config_path(cfg_override.map(PathBuf::as_path));
    let mut cfg = config::load_config(&cfg_path)?;

    match matches.subcommand() {
        Some(("scan", sub)) => {
            let json = sub.get_flag("json");
            let html = sub.get_one::<PathBuf>("html");
            let include_ignored = sub.get_flag("include-ignored");

            let report = scanner::scan_system(&cfg, include_ignored);
            if let Some(html_path) = html {
                if let Some(parent) = html_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|err| {
                            format!(
                                "HTML 디렉터리 생성 실패 ({}): {}",
                                parent.display(),
                                err
                            )
                        })?;
                    }
                }
                let content = report::render_html_report(&report);
                fs::write(html_path, content).map_err(|err| {
                    format!("HTML 리포트 저장 실패 ({}): {}", html_path.display(), err)
                })?;
                if !json {
                    eprintln!("HTML 리포트 저장: {}", html_path.display());
                }
            }
            if json {
                print_json(&report)?;
            } else {
                print_scan_text(&report);
            }
            Ok(scanner::scan_exit_code(&report))
        }
        Some(("clean", sub)) => {
            let apply = sub.get_flag("apply");
            let dry_run = sub.get_flag("dry-run");
            let only: Vec<String> = sub
                .get_many::<String>("only")
                .map(|vals| vals.cloned().collect())
                .unwrap_or_default();
            let exclude: Vec<String> = sub
                .get_many::<String>("exclude")
                .map(|vals| vals.cloned().collect())
                .unwrap_or_default();
            let yes = sub.get_flag("yes");
            let prune_remnants_flag = sub.get_flag("prune-remnants");
            let keep_remnants_flag = sub.get_flag("keep-remnants");
            let elevate_flag = sub.get_flag("elevate");
            let json = sub.get_flag("json");
            let approved_hash = sub.get_one::<String>("approved-plan-hash").cloned();
            let result_file = sub.get_one::<PathBuf>("result-file").map(PathBuf::as_path);
            let pause_on_exit = sub.get_flag("pause-on-exit");

            if let Some(raw_hash) = approved_hash.as_deref() {
                let prune_remnants = prune_remnants_flag;
                if !cleaner::is_valid_plan_fingerprint(raw_hash) {
                    let msg = format!("오류: 유효하지 않은 승인 계획 해시 ({})\n", raw_hash);
                    let code = finalize_elevated_child("", &msg, 1, None, result_file, pause_on_exit);
                    return Ok(code);
                }

                let opts = CleanOptions {
                    apply: true,
                    only: only.clone(),
                    exclude: exclude.clone(),
                    prune_remnants,
                };
                let before = scanner::scan_system(&cfg, !only.is_empty());
                let fresh_plan = cleaner::build_clean_plan(&before, &opts);
                let fresh_hash = cleaner::plan_fingerprint(&fresh_plan);

                if !fresh_hash.eq_ignore_ascii_case(raw_hash) {
                    let (out, err) = if json {
                        let payload = serde_json::json!({
                            "status": "plan_changed",
                            "expected_hash": raw_hash,
                            "actual_hash": fresh_hash,
                            "message": "승격 전후 목록이 달라 삭제를 중단했습니다. ktc clean을 다시 실행해 주세요.",
                            "plan": fresh_plan,
                        });
                        match serde_json::to_string_pretty(&payload) {
                            Ok(text) => (
                                format!("{}\n", text),
                                "경고: 승격 전 확인한 정리 목록이 달라져 실행을 중단했습니다.\n".into(),
                            ),
                            Err(e) => (String::new(), format!("오류: JSON 직렬화 실패: {}\n", e)),
                        }
                    } else {
                        let text = format!(
                            "경고: 승격 전 확인한 정리 목록이 달라져 아무것도 삭제하지 않았습니다.\n이 창을 닫고 원래 창에서 달라진 항목을 확인한 뒤 'ktc clean'을 다시 실행해 주세요.\n\n{}",
                            format_clean_plan_text(&fresh_plan, !prune_remnants)
                        );
                        (text, String::new())
                    };
                    let code = finalize_elevated_child(
                        &out,
                        &err,
                        1,
                        Some(fresh_plan),
                        result_file,
                        pause_on_exit,
                    );
                    return Ok(code);
                }

                if !fresh_plan.has_actions() {
                    let out = if json {
                        match serde_json::to_string_pretty(&fresh_plan) {
                            Ok(text) => format!("{}\n", text),
                            Err(e) => {
                                let code = finalize_elevated_child(
                                    "",
                                    &format!("오류: JSON 직렬화 실패: {}\n", e),
                                    1,
                                    None,
                                    result_file,
                                    pause_on_exit,
                                );
                                return Ok(code);
                            }
                        }
                    } else {
                        "정리 대상 없음\n".into()
                    };
                    let code = finalize_elevated_child(&out, "", 0, None, result_file, pause_on_exit);
                    return Ok(code);
                }

                if cleaner::plan_requires_elevation(&fresh_plan) && !win32::is_elevated() {
                    let msg = "오류: 관리자 권한 필요. 관리자 터미널 실행 또는 --elevate 옵션 사용\n";
                    let code = finalize_elevated_child("", msg, 1, None, result_file, pause_on_exit);
                    return Ok(code);
                }

                match cleaner::execute_clean_plan(&before, &fresh_plan, &cfg, &opts) {
                    Ok(exec) => {
                        let out = if json {
                            match serde_json::to_string_pretty(&exec) {
                                Ok(text) => format!("{}\n", text),
                                Err(e) => {
                                    let code = finalize_elevated_child(
                                        "",
                                        &format!("오류: JSON 직렬화 실패: {}\n", e),
                                        1,
                                        None,
                                        result_file,
                                        pause_on_exit,
                                    );
                                    return Ok(code);
                                }
                            }
                        } else {
                            format_clean_execution_text(&exec)
                        };
                        let code = finalize_elevated_child(
                            &out,
                            "",
                            0,
                            None,
                            result_file,
                            pause_on_exit,
                        );
                        return Ok(code);
                    }
                    Err(e) => {
                        let msg = format!("오류: {}\n", e);
                        let code = finalize_elevated_child(
                            "",
                            &msg,
                            1,
                            None,
                            result_file,
                            pause_on_exit,
                        );
                        return Ok(code);
                    }
                }
            }

            let args = CleanArgs {
                apply,
                dry_run,
                only: only.clone(),
                exclude: exclude.clone(),
                yes,
                prune_remnants_flag,
                keep_remnants_flag,
                elevate_flag,
                json,
                approved_hash: None,
            };
            let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();
            let is_elevated = win32::is_elevated();
            let mut deps = CleanDeps {
                is_tty,
                is_elevated,
                scan: |include_ignored: bool| scanner::scan_system(&cfg, include_ignored),
                execute: |before: &scanner::ScanReport, plan: &CleanPlan, opts: &CleanOptions| {
                    cleaner::execute_clean_plan(before, plan, &cfg, opts)
                },
                elevate: |prune_remnants: bool, plan: &CleanPlan| {
                    let code = elevate_and_relay(
                        cfg_override,
                        &cfg_path,
                        &only,
                        &exclude,
                        prune_remnants,
                        keep_remnants_flag,
                        json,
                        plan,
                    )?;
                    Ok(ElevatedResult {
                        exit_code: code,
                        stdout: String::new(),
                        stderr: String::new(),
                        changed_plan: None,
                    })
                },
            };
            run_clean_with_deps(
                &args,
                &mut deps,
                &mut io::stdin().lock(),
                &mut io::stdout(),
                &mut io::stderr(),
            )
        }
        Some(("catalog", sub)) => {
            let json = sub.get_flag("json");
            let filter_cat = match sub.get_one::<String>("category") {
                Some(raw) => Some(Category::from_str(raw)?),
                None => None,
            };
            let items: Vec<_> = catalog::effective_catalog(&cfg.custom_rules)
                .into_iter()
                .filter(|s| filter_cat.map(|c| s.category == c).unwrap_or(true))
                .collect();

            if json {
                print_json(&items)?;
            } else {
                println!("K-Trash Cleaner (ktc) 시그니처 카탈로그 | 총 {}종", items.len());
                println!("{:<25} {:<24} {:<16} 분류", "ID", "이름", "제조사");
                println!("{}", "-".repeat(82));
                for s in &items {
                    println!(
                        "{:<25} {:<24} {:<16} {}",
                        s.id,
                        s.name,
                        s.vendor,
                        s.category.label_ko()
                    );
                }
            }
            Ok(0)
        }
        Some(("ignore", sub)) => match sub.subcommand() {
            Some(("list", list_sub)) => {
                let json = list_sub.get_flag("json");
                if json {
                    print_json(&cfg.ignored_ids)?;
                } else if cfg.ignored_ids.is_empty() {
                    println!("제외 목록 비어 있음 ({})", cfg_path.display());
                } else {
                    println!(
                        "제외 목록 ({}건 | {}):",
                        cfg.ignored_ids.len(),
                        cfg_path.display()
                    );
                    for id in &cfg.ignored_ids {
                        println!("- {}", id);
                    }
                }
                Ok(0)
            }
            Some(("add", add_sub)) => {
                let id = add_sub.get_one::<String>("id").expect("required id");
                if cfg.add_ignored(id) {
                    config::save_config(&cfg_path, &cfg)?;
                    println!("제외 추가: {} ({})", id, cfg_path.display());
                } else {
                    println!("변경 없음(기존 항목 또는 빈 값): {}", id);
                }
                Ok(0)
            }
            Some(("remove", rm_sub)) => {
                let id = rm_sub.get_one::<String>("id").expect("required id");
                if cfg.remove_ignored(id) {
                    config::save_config(&cfg_path, &cfg)?;
                    println!("제외 제거: {} ({})", id, cfg_path.display());
                } else {
                    println!("미존재 항목: {}", id);
                }
                Ok(0)
            }
            _ => Err("알 수 없는 ignore 하위 명령".into()),
        },
        Some(("doctor", sub)) => {
            let json = sub.get_flag("json");
            let doc = scanner::run_doctor(&cfg_path, &cfg);
            if json {
                print_json(&doc)?;
            } else {
                println!(
                    "K-Trash Cleaner (ktc) 진단 | 권한: {} | 스캔 계층: {}/{} | 내장 카탈로그: {}종 | 유효 카탈로그: {}종",
                    if doc.elevated { "관리자" } else { "일반" },
                    doc.layers_ok,
                    doc.layers_total,
                    doc.builtin_catalog_count,
                    doc.effective_catalog_count
                );
                println!(
                    "설정 파일: {} ({})",
                    doc.config_path,
                    if doc.config_exists { "존재" } else { "미생성" }
                );
                println!(
                    "제외 ID: {}건 | 커스텀 규칙: {}건",
                    doc.ignored_count, doc.custom_rule_count
                );
                for l in &doc.layers {
                    println!(
                        "  - {} [{} | {}건]{}",
                        l.label,
                        if l.ok { "정상" } else { "오류" },
                        l.scanned_count,
                        l.error
                            .as_deref()
                            .map(|e| format!(" : {}", e))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(0)
        }
        _ => Err("알 수 없는 명령".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            eprintln!("오류: {}", err);
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_plan(folders: usize, bytes: u64, reg_keys: usize) -> CleanPlan {
        CleanPlan {
            mode: "apply".into(),
            prune_remnants: true,
            total_apps: 1,
            total_services_to_stop: 0,
            total_processes_to_kill: 0,
            total_uninstall_commands: 0,
            total_remnants_to_prune: folders + reg_keys,
            total_remnants_skipped: 0,
            total_folders_to_prune: folders,
            total_folder_bytes: bytes,
            total_folder_mb: 0.0,
            total_registry_keys_to_prune: reg_keys,
            apps: vec![],
        }
    }

    #[test]
    fn resolve_clean_behavior_matrix() {
        assert_eq!(
            resolve_clean_behavior(false, false, false, false, false, false, false, false, true),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::Interactive,
            }
        );
        assert_eq!(
            resolve_clean_behavior(false, false, false, false, false, false, false, false, false),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::DryRun,
            }
        );
        assert_eq!(
            resolve_clean_behavior(false, false, false, false, false, false, true, false, true),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::DryRun,
            }
        );
        assert_eq!(
            resolve_clean_behavior(false, true, false, false, false, false, false, false, true),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::DryRun,
            }
        );
        assert_eq!(
            resolve_clean_behavior(false, false, false, false, true, false, false, false, true),
            CleanBehavior {
                prune_remnants: false,
                action: CleanAction::Interactive,
            }
        );
        assert_eq!(
            resolve_clean_behavior(true, false, true, false, false, false, false, false, false),
            CleanBehavior {
                prune_remnants: false,
                action: CleanAction::Apply {
                    skip_prompt: true,
                    allow_elevate: false,
                },
            }
        );
        assert_eq!(
            resolve_clean_behavior(true, false, true, true, false, true, false, false, false),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::Apply {
                    skip_prompt: true,
                    allow_elevate: true,
                },
            }
        );
        assert_eq!(
            resolve_clean_behavior(true, false, false, true, false, true, false, true, true),
            CleanBehavior {
                prune_remnants: true,
                action: CleanAction::Apply {
                    skip_prompt: true,
                    allow_elevate: false,
                },
            }
        );
    }

    #[test]
    fn confirm_clean_prompt_lists_actual_actions_omits_zeros_and_warns_irreversible() {
        // 1. Programs + services + processes + remnants (folders, registry keys, startup).
        let full_plan = CleanPlan {
            total_services_to_stop: 1,
            total_processes_to_kill: 2,
            total_uninstall_commands: 2,
            total_remnants_to_prune: 6,
            total_folders_to_prune: 2,
            total_folder_bytes: 10 * 1024 * 1024 + 460 * 1024,
            total_registry_keys_to_prune: 3,
            ..sample_plan(2, 10 * 1024 * 1024 + 460 * 1024, 3)
        };
        assert_eq!(
            format_clean_prompt(&full_plan),
            "서비스 1개 정지, 프로세스 2개 종료, 프로그램 2개 제거 후 흔적 6곳(폴더 2개 10.45 MB, 레지스트리 키 3개, 자동 시작 1개)을 지울까요? [y/N] "
        );

        // 2. Programs + remnants (0 services/processes omitted).
        let prog_rem_plan = CleanPlan {
            total_uninstall_commands: 2,
            total_remnants_to_prune: 5,
            total_folders_to_prune: 2,
            total_folder_bytes: 10 * 1024 * 1024 + 460 * 1024,
            total_registry_keys_to_prune: 3,
            ..sample_plan(2, 10 * 1024 * 1024 + 460 * 1024, 3)
        };
        assert_eq!(
            format_clean_prompt(&prog_rem_plan),
            "프로그램 2개 제거 후 흔적 5곳(폴더 2개 10.45 MB, 레지스트리 키 3개)을 지울까요? [y/N] "
        );

        // 3. Remnants only (0 programs/services/processes omitted).
        let rem_only_plan = sample_plan(2, 2048, 3);
        let expected_rem = "흔적 5곳(폴더 2개 2.0 KB, 레지스트리 키 3개)을 지울까요? [y/N] ";
        assert_eq!(format_clean_prompt(&rem_only_plan), expected_rem);

        // 4. Programs only (--keep-remnants).
        let prog_only_plan = CleanPlan {
            total_uninstall_commands: 2,
            total_remnants_to_prune: 0,
            total_folders_to_prune: 0,
            total_folder_bytes: 0,
            total_registry_keys_to_prune: 0,
            ..sample_plan(0, 0, 0)
        };
        assert_eq!(
            format_clean_prompt(&prog_only_plan),
            "프로그램 2개를 지울까요? [y/N] "
        );

        let expected_output = format!("{}\n{}", IRREVERSIBLE_WARNING, expected_rem);
        for (input, expected) in [
            ("y\n", ConfirmOutcome::Yes),
            ("Y\r\n", ConfirmOutcome::Yes),
            ("  y  \n", ConfirmOutcome::Yes),
            ("\n", ConfirmOutcome::Cancelled),
            ("n\n", ConfirmOutcome::Cancelled),
            ("yes\n", ConfirmOutcome::Cancelled),
            ("maybe\n", ConfirmOutcome::Cancelled),
            ("", ConfirmOutcome::Eof),
        ] {
            let mut reader = Cursor::new(input.as_bytes());
            let mut writer = Vec::new();
            let got =
                confirm_clean_with_io(&rem_only_plan, &mut reader, &mut writer).expect("confirm");
            assert_eq!(got, expected, "input={:?}", input);
            assert_eq!(String::from_utf8(writer).unwrap(), expected_output);
        }
    }

    fn make_scan_report_with_proc(pid: u32, exe_path: &str, with_extra_reg: bool) -> scanner::ScanReport {
        let mut vendor_registry = vec![scanner::VendorRegistryEntry {
            vendor_key: "RaonSecure".into(),
            registry_key: r"HKCU\SOFTWARE\RaonSecure".into(),
            root: "HKCU".into(),
            view: "default".into(),
            subkey: r"SOFTWARE\RaonSecure".into(),
            subkey_count: 0,
            value_count: 0,
        }];
        if with_extra_reg {
            vendor_registry.push(scanner::VendorRegistryEntry {
                vendor_key: "Wizvera".into(),
                registry_key: r"HKCU\SOFTWARE\Wizvera".into(),
                root: "HKCU".into(),
                view: "default".into(),
                subkey: r"SOFTWARE\Wizvera".into(),
                subkey_count: 0,
                value_count: 0,
            });
        }
        scanner::ScanReport {
            scanned_at: "2026-12-27 00:00:00".into(),
            elevated: false,
            layers: vec![],
            summary: scanner::ScanSummary {
                detected_apps: 1,
                ignored_matches_hidden: 0,
                installed_entries: 1,
                process_entries: 1,
                running_services: 0,
                total_services: 0,
                startup_entries: 0,
                native_host_entries: 0,
                disk_folder_entries: 0,
                total_disk_bytes: 0,
                total_disk_mb: 0.0,
                vendor_registry_entries: vendor_registry.len(),
                total_ram_bytes: 0,
                total_ram_mb: 0.0,
                duration_ms: 1,
            },
            detected: vec![scanner::DetectedApp {
                id: "raon-touchen-nxkey".into(),
                name: "TouchEn nxKey".into(),
                vendor: "RaonSecure".into(),
                category: Category::KeyboardSecurity,
                category_label: "키보드 보안".into(),
                ignored: false,
                installed: vec![scanner::InstalledEntry {
                    display_name: "TouchEn nxKey".into(),
                    publisher: "RaonSecure".into(),
                    display_version: "1.0".into(),
                    install_date: String::new(),
                    quiet_uninstall_string: r#""C:\Program Files (x86)\RaonSecure\unins000.exe" /VERYSILENT"#.into(),
                    uninstall_string: String::new(),
                    registry_key: r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\TouchEn".into(),
                    root: "HKLM".into(),
                    view: "32".into(),
                }],
                processes: vec![scanner::ProcessEntry {
                    pid,
                    image_name: "nxkey.exe".into(),
                    exe_path: exe_path.into(),
                    working_set_bytes: 0,
                    working_set_mb: 0.0,
                }],
                services: vec![],
                startup_entries: vec![],
                native_hosts: vec![],
                disk_folders: vec![],
                vendor_registry,
                total_ram_bytes: 0,
                total_ram_mb: 0.0,
                total_disk_bytes: 0,
                total_disk_mb: 0.0,
                running_service_count: 0,
            }],
        }
    }

    fn make_dummy_exec_report(plan: &CleanPlan) -> CleanExecutionReport {
        CleanExecutionReport {
            plan: plan.clone(),
            results: vec![cleaner::CleanAppResult {
                id: "raon-touchen-nxkey".into(),
                name: "TouchEn nxKey".into(),
                steps: vec![cleaner::StepOutcome {
                    step: "uninstall".into(),
                    target: "unins000.exe".into(),
                    ok: true,
                    detail: "종료 코드 0".into(),
                }],
            }],
            diff: cleaner::CleanDiff {
                before_apps: 1,
                after_apps: 0,
                removed_apps: 1,
                before_ram_mb: 0.0,
                after_ram_mb: 0.0,
                reclaimed_ram_mb: 0.0,
            },
            after_scan: scanner::ScanReport {
                scanned_at: "2026-12-27 00:00:01".into(),
                elevated: true,
                layers: vec![],
                summary: scanner::ScanSummary {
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
            },
        }
    }

    #[test]
    fn run_clean_with_deps_interactive_cancel_eof_and_elevated_relay() {
        let base_report = make_scan_report_with_proc(
            1000,
            r"C:\Program Files (x86)\RaonSecure\nxkey.exe",
            false,
        );
        let default_args = CleanArgs {
            apply: false,
            dry_run: false,
            only: vec![],
            exclude: vec![],
            yes: false,
            prune_remnants_flag: false,
            keep_remnants_flag: false,
            elevate_flag: false,
            json: false,
            approved_hash: None,
        };

        // 1. Enter / EOF cancel without calling execute or elevate.
        for input in ["\n", "n\n", "yes\n", ""] {
            let mut exec_called = false;
            let mut elev_called = false;
            let mut deps = CleanDeps {
                is_tty: true,
                is_elevated: false,
                scan: |_: bool| base_report.clone(),
                execute: |_: &scanner::ScanReport, _: &CleanPlan, _: &CleanOptions| {
                    exec_called = true;
                    Err("should not run".into())
                },
                elevate: |_: bool, _: &CleanPlan| {
                    elev_called = true;
                    Err("should not elevate".into())
                },
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &default_args,
                &mut deps,
                &mut Cursor::new(input.as_bytes()),
                &mut out,
                &mut err,
            )
            .expect("cancel run");
            assert_eq!(code, 0);
            assert!(!exec_called && !elev_called);
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(IRREVERSIBLE_WARNING));
            assert!(text.contains("프로세스 1개 종료, 프로그램 1개 제거 후 흔적 1곳(레지스트리 키 1개)을 지울까요? [y/N] "));
            assert!(text.contains("실행 취소"));
        }

        // 2. Non-TTY prints dry-run plan only.
        {
            let mut exec_called = false;
            let mut elev_called = false;
            let mut deps = CleanDeps {
                is_tty: false,
                is_elevated: false,
                scan: |_: bool| base_report.clone(),
                execute: |_: &scanner::ScanReport, _: &CleanPlan, _: &CleanOptions| {
                    exec_called = true;
                    Err("should not run".into())
                },
                elevate: |_: bool, _: &CleanPlan| {
                    elev_called = true;
                    Err("should not elevate".into())
                },
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &default_args,
                &mut deps,
                &mut Cursor::new(b"y\n"),
                &mut out,
                &mut err,
            )
            .expect("non-tty run");
            assert_eq!(code, 0);
            assert!(!exec_called && !elev_called);
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("정리 계획 [dry-run]"));
            assert!(!text.contains("지울까요?"));
        }

        // 3. Elevated child accepts PID-only change when image name and exe_path match.
        {
            let expected_plan = cleaner::build_clean_plan(
                &base_report,
                &CleanOptions {
                    apply: true,
                    only: vec![],
                    exclude: vec![],
                    prune_remnants: true,
                },
            );
            let hash = cleaner::plan_fingerprint(&expected_plan);
            let pid_changed_report = make_scan_report_with_proc(
                4242,
                r"C:\Program Files (x86)\RaonSecure\nxkey.exe",
                false,
            );
            let mut executed = false;
            let mut deps = CleanDeps {
                is_tty: false,
                is_elevated: true,
                scan: |_: bool| pid_changed_report.clone(),
                execute: |_: &scanner::ScanReport, plan: &CleanPlan, _: &CleanOptions| {
                    executed = true;
                    Ok(make_dummy_exec_report(plan))
                },
                elevate: |_: bool, _: &CleanPlan| Err("should not re-elevate".into()),
            };
            let child_args = CleanArgs {
                apply: true,
                dry_run: false,
                only: vec![],
                exclude: vec![],
                yes: false,
                prune_remnants_flag: true,
                keep_remnants_flag: false,
                elevate_flag: false,
                json: false,
                approved_hash: Some(hash),
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &child_args,
                &mut deps,
                &mut Cursor::new(b""),
                &mut out,
                &mut err,
            )
            .expect("pid change child");
            assert_eq!(code, 0);
            assert!(executed);
            assert!(String::from_utf8(out).unwrap().contains("전/후 비교"));
        }

        // 4. Plan drift after UAC aborts deletion and relays diff + re-run guidance to original window.
        {
            let drifted_report = make_scan_report_with_proc(
                1000,
                r"C:\Program Files (x86)\RaonSecure\nxkey.exe",
                true,
            );
            let drifted_plan = cleaner::build_clean_plan(
                &drifted_report,
                &CleanOptions {
                    apply: true,
                    only: vec![],
                    exclude: vec![],
                    prune_remnants: true,
                },
            );
            let mut executed = false;
            let mut deps = CleanDeps {
                is_tty: true,
                is_elevated: false,
                scan: |_: bool| base_report.clone(),
                execute: |_: &scanner::ScanReport, _: &CleanPlan, _: &CleanOptions| {
                    executed = true;
                    Err("should not run".into())
                },
                elevate: |_: bool, _: &CleanPlan| {
                    Ok(ElevatedResult {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: String::new(),
                        changed_plan: Some(drifted_plan.clone()),
                    })
                },
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &default_args,
                &mut deps,
                &mut Cursor::new(b"y\n"),
                &mut out,
                &mut err,
            )
            .expect("drifted relay");
            assert_eq!(code, 1);
            assert!(!executed);
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("달라진 항목:"), "{}", text);
            assert!(text.contains("+ [raon-touchen-nxkey] 잔여물 정리 [vendor_registry_key]: HKCU\\SOFTWARE\\Wizvera"), "{}", text);
            assert!(text.contains("ktc clean"), "{}", text);
            assert!(text.contains("다시 실행"), "{}", text);
        }

        // 5. --apply --yes preserves v0.1.0 prune_remnants=false default; --prune-remnants turns it on.
        for (prune_flag, expected_prune) in [(false, false), (true, true)] {
            let mut observed_prune = None;
            let mut deps = CleanDeps {
                is_tty: false,
                is_elevated: true,
                scan: |_: bool| base_report.clone(),
                execute: |_: &scanner::ScanReport, plan: &CleanPlan, opts: &CleanOptions| {
                    observed_prune = Some(opts.prune_remnants);
                    Ok(make_dummy_exec_report(plan))
                },
                elevate: |_: bool, _: &CleanPlan| Err("should not elevate".into()),
            };
            let compat_args = CleanArgs {
                apply: true,
                dry_run: false,
                only: vec![],
                exclude: vec![],
                yes: true,
                prune_remnants_flag: prune_flag,
                keep_remnants_flag: false,
                elevate_flag: false,
                json: false,
                approved_hash: None,
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &compat_args,
                &mut deps,
                &mut Cursor::new(b""),
                &mut out,
                &mut err,
            )
            .expect("compat run");
            assert_eq!(code, 0);
            assert_eq!(observed_prune, Some(expected_prune));
        }

        // 6. --keep-remnants with remnants-only plan exits 0 without prompting.
        {
            let mut rem_only = base_report.clone();
            rem_only.detected[0].installed.clear();
            rem_only.detected[0].processes.clear();
            let mut exec_called = false;
            let mut elev_called = false;
            let mut deps = CleanDeps {
                is_tty: true,
                is_elevated: false,
                scan: |_: bool| rem_only.clone(),
                execute: |_: &scanner::ScanReport, _: &CleanPlan, _: &CleanOptions| {
                    exec_called = true;
                    Err("should not run".into())
                },
                elevate: |_: bool, _: &CleanPlan| {
                    elev_called = true;
                    Err("should not elevate".into())
                },
            };
            let keep_args = CleanArgs {
                keep_remnants_flag: true,
                ..CleanArgs {
                    apply: false,
                    dry_run: false,
                    only: vec![],
                    exclude: vec![],
                    yes: false,
                    prune_remnants_flag: false,
                    keep_remnants_flag: false,
                    elevate_flag: false,
                    json: false,
                    approved_hash: None,
                }
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_clean_with_deps(
                &keep_args,
                &mut deps,
                &mut Cursor::new(b"y\n"),
                &mut out,
                &mut err,
            )
            .expect("keep remnants zero actions");
            assert_eq!(code, 0);
            assert!(!exec_called && !elev_called);
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains("지울까요?"));
            assert!(text.contains("실행할 정리 작업 없음"));
        }
    }

    #[test]
    fn build_elevated_args_includes_hash_result_file_and_omits_yes_and_elevate() {
        let cfg = PathBuf::from(r"C:\Temp\cfg.json");
        let res = PathBuf::from(r"C:\Temp\ktc-elev-123\result.json");
        let hash = "a".repeat(64);
        let args = build_elevated_args(
            Some(&cfg),
            &["id-a".into(), "id-b".into()],
            &["id-c".into()],
            true,
            false,
            &hash,
            &res,
            true,
        );
        assert!(args.contains(&"--apply".to_string()));
        assert!(args.contains(&"--prune-remnants".to_string()));
        assert!(args.contains(&"--approved-plan-hash".to_string()));
        assert!(args.contains(&hash));
        assert!(args.contains(&"--result-file".to_string()));
        assert!(args.contains(&"--pause-on-exit".to_string()));
        assert!(!args.contains(&"--yes".to_string()));
        assert!(!args.contains(&"--elevate".to_string()));
    }

    #[test]
    fn validate_result_file_path_blocks_unsafe_paths() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("ktc-res-val-{}", nanos));
        let valid_dir = base.join("ktc-elev-unit");
        let bad_dir = base.join("other-dir");
        fs::create_dir_all(&valid_dir).unwrap();
        fs::create_dir_all(&bad_dir).unwrap();

        assert!(validate_result_file_path(&valid_dir.join("result.json")).is_ok());
        assert!(validate_result_file_path(&valid_dir.join("other.json")).is_err());
        assert!(validate_result_file_path(&bad_dir.join("result.json")).is_err());
        assert!(validate_result_file_path(Path::new("ktc-elev-rel/result.json")).is_err());
        assert!(
            validate_result_file_path(&valid_dir.join("..").join("ktc-elev-unit").join("result.json"))
                .is_err()
        );

        let existing = valid_dir.join("result.json");
        fs::write(&existing, "{}").unwrap();
        assert!(validate_result_file_path(&existing).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_argument_conflicts_and_requirements() {
        assert!(build_cli()
            .try_get_matches_from(["ktc", "clean", "--apply", "--dry-run"])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from(["ktc", "clean", "--prune-remnants", "--keep-remnants"])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from(["ktc", "clean", "--approved-plan-hash", &"a".repeat(64)])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from(["ktc", "clean", "--result-file", r"C:\Temp\ktc-elev-1\result.json"])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from(["ktc", "clean", "--pause-on-exit"])
            .is_err());
        assert!(build_cli()
            .try_get_matches_from([
                "ktc",
                "clean",
                "--apply",
                "--approved-plan-hash",
                &"a".repeat(64),
                "--result-file",
                r"C:\Temp\ktc-elev-1\result.json",
                "--pause-on-exit",
            ])
            .is_ok());
        assert!(build_cli()
            .try_get_matches_from([
                "ktc",
                "clean",
                "--apply",
                "--yes",
                "--prune-remnants",
                "--elevate",
            ])
            .is_ok());
        assert!(build_cli()
            .try_get_matches_from([
                "ktc",
                "clean",
                "--apply",
                "--yes",
                "--only",
                "ahnlab-astx",
                "--prune-remnants",
            ])
            .is_ok());
    }
}
