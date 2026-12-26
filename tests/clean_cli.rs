//! @file tests/clean_cli.rs
//! @brief Safe read-only and non-destructive CLI integration tests for ktc clean

use k_trash_cleaner::catalog::{Category, Signature};
use k_trash_cleaner::cleaner::CleanPlan;
use k_trash_cleaner::config::{save_config, UserConfig};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ktc-cli-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_ktc(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ktc"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run ktc")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn read_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path).expect("read json file");
    serde_json::from_str(&raw).expect("parse json file")
}

#[cfg(windows)]
fn create_hkcu_key(rel: &str) {
    let full = format!(r"HKCU\SOFTWARE\{}", rel);
    let out = Command::new("reg")
        .args(["add", &full, "/f"])
        .output()
        .expect("reg add");
    assert!(
        out.status.success(),
        "reg add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(windows)]
fn delete_hkcu_key(rel: &str) {
    let full = format!(r"HKCU\SOFTWARE\{}", rel);
    let _ = Command::new("reg").args(["delete", &full, "/f"]).output();
}

#[cfg(windows)]
fn hkcu_key_exists(rel: &str) -> bool {
    let full = format!(r"HKCU\SOFTWARE\{}", rel);
    Command::new("reg")
        .args(["query", &full])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn no_args_piped_prints_help_without_hanging() {
    let out = run_ktc(&[]);
    let combined = format!("{}{}", stdout_str(&out), stderr_str(&out));
    assert!(combined.contains("Usage:") || combined.contains("ktc"), "{}", combined);
    assert!(!combined.contains("Enter 키를 누르세요"), "{}", combined);
}

#[test]
fn non_tty_clean_json_and_dry_run_print_plan_only() {
    let temp = TempDirGuard::new("nontty");
    let cfg_path = temp.path().join("config.json");
    let cfg_str = cfg_path.to_string_lossy().to_string();
    save_config(&cfg_path, &UserConfig::default()).expect("save empty config");

    for args in [
        vec!["--config", &cfg_str, "clean"],
        vec!["--config", &cfg_str, "clean", "--dry-run"],
        vec!["--config", &cfg_str, "clean", "--keep-remnants", "--dry-run"],
    ] {
        let out = run_ktc(&args);
        assert!(out.status.success(), "args={:?}, err={}", args, stderr_str(&out));
        let text = stdout_str(&out);
        assert!(text.contains("정리 계획 [dry-run]"), "{}", text);
        assert!(!text.contains("지울까요?"), "{}", text);
    }

    let out_json = run_ktc(&["--config", &cfg_str, "clean", "--json"]);
    assert!(out_json.status.success(), "{}", stderr_str(&out_json));
    let plan: CleanPlan = serde_json::from_str(&stdout_str(&out_json)).expect("parse plan json");
    assert_eq!(plan.mode, "dry-run");
    assert!(plan.prune_remnants);

    let out_only_empty = run_ktc(&[
        "--config",
        &cfg_str,
        "clean",
        "--only",
        "ktc-nonexistent-id-xyz",
        "--dry-run",
    ]);
    assert!(out_only_empty.status.success(), "{}", stderr_str(&out_only_empty));
    assert!(stdout_str(&out_only_empty).contains("정리 대상 없음"));
}

#[test]
fn empty_target_exits_without_prompting() {
    let temp = TempDirGuard::new("empty");
    let cfg_path = temp.path().join("config.json");
    let cfg_str = cfg_path.to_string_lossy().to_string();
    save_config(&cfg_path, &UserConfig::default()).expect("save empty config");

    let out = run_ktc(&[
        "--config",
        &cfg_str,
        "clean",
        "--apply",
        "--only",
        "ktc-nonexistent-id-xyz",
    ]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("정리 대상 없음"), "{}", text);
    assert!(!text.contains("지울까요?"), "{}", text);
}

#[test]
fn approved_plan_hash_rejects_malformed_and_mismatched_without_deleting() {
    let temp = TempDirGuard::new("hashguard");
    let cfg_path = temp.path().join("config.json");
    let cfg_str = cfg_path.to_string_lossy().to_string();
    save_config(&cfg_path, &UserConfig::default()).expect("save empty config");

    // 1. Malformed hash rejected, result.json written, no hang on --pause-on-exit.
    let bad_dir = temp.path().join("ktc-elev-malformed");
    fs::create_dir_all(&bad_dir).expect("create malformed dir");
    let bad_res = bad_dir.join("result.json");
    let bad_res_str = bad_res.to_string_lossy().to_string();
    let out_bad = run_ktc(&[
        "--config",
        &cfg_str,
        "clean",
        "--apply",
        "--only",
        "ktc-nonexistent-id-xyz",
        "--approved-plan-hash",
        "not-a-hash",
        "--result-file",
        &bad_res_str,
        "--pause-on-exit",
    ]);
    assert_eq!(out_bad.status.code(), Some(1));
    assert_eq!(read_json(&bad_res)["exit_code"], 1);
    assert!(!stdout_str(&out_bad).contains("Enter 키를 누르세요"));

    // 2. Valid 64-hex hash that does not match empty plan is rejected with guidance & changed_plan.
    let mismatch_dir = temp.path().join("ktc-elev-mismatch");
    fs::create_dir_all(&mismatch_dir).expect("create mismatch dir");
    let mismatch_res = mismatch_dir.join("result.json");
    let mismatch_res_str = mismatch_res.to_string_lossy().to_string();
    let fake_hash = "0".repeat(64);
    let out_mismatch = run_ktc(&[
        "--config",
        &cfg_str,
        "clean",
        "--apply",
        "--only",
        "ktc-nonexistent-id-xyz",
        "--approved-plan-hash",
        &fake_hash,
        "--result-file",
        &mismatch_res_str,
        "--pause-on-exit",
    ]);
    assert_eq!(out_mismatch.status.code(), Some(1));
    let mismatch_text = stdout_str(&out_mismatch);
    assert!(mismatch_text.contains("아무것도 삭제하지 않았습니다"), "{}", mismatch_text);
    assert!(mismatch_text.contains("ktc clean"), "{}", mismatch_text);
    let mismatch_json = read_json(&mismatch_res);
    assert_eq!(mismatch_json["exit_code"], 1);
    assert!(mismatch_json["changed_plan"].is_object());
}

#[cfg(windows)]
#[test]
fn custom_rule_cannot_target_non_allowlisted_vendor_folder_or_registry() {
    let temp = TempDirGuard::new("customblock");
    let valve_dir = temp.path().join("Valve");
    fs::create_dir_all(&valve_dir).expect("create temp Valve folder");
    fs::write(valve_dir.join("keep.txt"), b"keep").expect("write keep.txt");

    let reg_rel = format!(
        "KtcCustomBlocked_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    create_hkcu_key(&reg_rel);
    struct RegGuard(String);
    impl Drop for RegGuard {
        fn drop(&mut self) {
            delete_hkcu_key(&self.0);
        }
    }
    let _reg_guard = RegGuard(reg_rel.clone());

    let cfg_path = temp.path().join("config.json");
    let cfg_str = cfg_path.to_string_lossy().to_string();
    let cfg = UserConfig {
        ignored_ids: vec![],
        custom_rules: vec![Signature {
            id: "ktc-custom-valve".into(),
            name: "Custom Valve Test".into(),
            vendor: "Valve".into(),
            category: Category::BrowserBridge,
            display_name_patterns: vec![],
            publisher_patterns: vec![],
            process_names: vec![],
            service_names: vec![],
            native_host_patterns: vec![],
            run_value_patterns: vec![],
            folder_paths: vec![
                "Valve".into(),
                "Discord".into(),
                valve_dir.to_string_lossy().to_string(),
            ],
            vendor_registry_paths: vec!["Valve".into(), "Discord".into(), reg_rel.clone()],
            exclude_patterns: vec![],
        }],
    };
    save_config(&cfg_path, &cfg).expect("save custom config");

    let out = run_ktc(&[
        "--config",
        &cfg_str,
        "clean",
        "--only",
        "ktc-custom-valve",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let plan: CleanPlan = serde_json::from_str(&stdout_str(&out)).expect("parse plan");
    assert_eq!(plan.total_apps, 0);
    assert_eq!(plan.total_remnants_to_prune, 0);
    assert!(valve_dir.exists());
    assert!(hkcu_key_exists(&reg_rel));
}
