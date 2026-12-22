//! @file src/main.rs
//! @brief K-Trash Cleaner (ktc) CLI 진입점 (scan · clean · catalog · ignore · doctor)

use clap::{Arg, ArgAction, Command};
use k_trash_cleaner::catalog::{self, Category};
use k_trash_cleaner::cleaner::{self, CleanOptions};
use k_trash_cleaner::config;
use k_trash_cleaner::report;
use k_trash_cleaner::scanner;
use k_trash_cleaner::win32;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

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
                .about("언인스톨 계획 출력(기본 Dry-run) 또는 실행(--apply)")
                .arg(
                    Arg::new("apply")
                        .long("apply")
                        .action(ArgAction::SetTrue)
                        .help("실제 정리 실행 (관리자 권한 필요)"),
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
                        .help("실행 전 확인 프롬프트 생략"),
                )
                .arg(
                    Arg::new("prune-remnants")
                        .long("prune-remnants")
                        .action(ArgAction::SetTrue)
                        .help("언인스톨 완료 뒤 NativeMessagingHosts/Run/Startup/벤더 잔여 폴더·레지스트리 키 정리"),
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
                        .help("JSON 출력"),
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

fn print_clean_plan_text(plan: &cleaner::CleanPlan) {
    println!(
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
        println!("정리 대상 없음");
        return;
    }

    for app in &plan.apps {
        println!();
        println!("[{}] {} ({})", app.id, app.name, app.vendor);
        for svc in &app.stop_services {
            println!("  1) 서비스 정지: {}", svc);
        }
        for (pid, name) in &app.terminate_processes {
            println!("  2) 프로세스 종료: {} (PID {})", name, pid);
        }
        for cmd in &app.uninstall_commands {
            println!("  3) 제거 실행 [{}]: {}", cmd.source, cmd.rendered);
        }
        for rem in &app.remnant_actions {
            println!("  4) 잔여물 정리 [{}]: {}", rem.kind, rem.target);
        }
        if app.skipped_remnant_count > 0 {
            println!(
                "  4) 잔여물 보류: {}건 (--prune-remnants 미지정)",
                app.skipped_remnant_count
            );
        }
    }

    if plan.mode == "dry-run" {
        println!();
        println!("Dry-run 상태. 실제 변경 없음 (실행 시 --apply 지정)");
    }
}

fn build_elevated_args(
    config: Option<&PathBuf>,
    only: &[String],
    exclude: &[String],
    yes: bool,
    prune_remnants: bool,
    json: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(cfg) = config {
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
    if yes {
        args.push("--yes".into());
    }
    if prune_remnants {
        args.push("--prune-remnants".into());
    }
    if json {
        args.push("--json".into());
    }
    args
}

fn confirm_apply() -> Result<bool, String> {
    print!("계속 진행 [y/N]: ");
    io::stdout()
        .flush()
        .map_err(|err| format!("출력 플러시 실패: {}", err))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|err| format!("입력 읽기 실패: {}", err))?;
    let answer = input.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

fn run() -> Result<i32, String> {
    let matches = build_cli().get_matches();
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
            let only: Vec<String> = sub
                .get_many::<String>("only")
                .map(|vals| vals.cloned().collect())
                .unwrap_or_default();
            let exclude: Vec<String> = sub
                .get_many::<String>("exclude")
                .map(|vals| vals.cloned().collect())
                .unwrap_or_default();
            let yes = sub.get_flag("yes");
            let prune_remnants = sub.get_flag("prune-remnants");
            let elevate = sub.get_flag("elevate");
            let json = sub.get_flag("json");

            let opts = CleanOptions {
                apply,
                only: only.clone(),
                exclude: exclude.clone(),
                prune_remnants,
            };
            let before = scanner::scan_system(&cfg, !only.is_empty());
            let plan = cleaner::build_clean_plan(&before, &opts);

            if !apply {
                if json {
                    print_json(&plan)?;
                } else {
                    print_clean_plan_text(&plan);
                }
                return Ok(0);
            }

            if !win32::is_elevated() {
                if elevate {
                    let relaunch_args = build_elevated_args(
                        cfg_override,
                        &only,
                        &exclude,
                        yes,
                        prune_remnants,
                        json,
                    );
                    win32::relaunch_elevated(&relaunch_args)?;
                    if !json {
                        println!("관리자 승격 창 실행 요청 완료");
                    }
                    return Ok(0);
                }
                return Err(
                    "관리자 권한 필요. 관리자 터미널 실행 또는 --elevate 옵션 사용".into(),
                );
            }

            if plan.apps.is_empty() {
                if json {
                    print_json(&plan)?;
                } else {
                    println!("정리 대상 없음");
                }
                return Ok(0);
            }

            if !yes && !json {
                print_clean_plan_text(&plan);
                if !confirm_apply()? {
                    println!("실행 취소");
                    return Ok(0);
                }
            }

            let exec = cleaner::execute_clean_plan(&before, &plan, &cfg, &opts)?;
            if json {
                print_json(&exec)?;
            } else {
                for app_res in &exec.results {
                    println!("[{}] {}", app_res.id, app_res.name);
                    for s in &app_res.steps {
                        let mark = if s.ok { "OK" } else { "ERR" };
                        println!("  [{}] {} | {} | {}", mark, s.step, s.target, s.detail);
                    }
                }
                println!();
                println!(
                    "전/후 비교 | 탐지 {}건 → {}건 (제거 {}건) | RAM {:.2} MB → {:.2} MB (회수 {:.2} MB)",
                    exec.diff.before_apps,
                    exec.diff.after_apps,
                    exec.diff.removed_apps,
                    exec.diff.before_ram_mb,
                    exec.diff.after_ram_mb,
                    exec.diff.reclaimed_ram_mb
                );
            }
            Ok(0)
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
                println!("{:<25} {:<24} {:<16} {}", "ID", "이름", "제조사", "분류");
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
