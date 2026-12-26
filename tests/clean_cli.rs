//! @file tests/clean_cli.rs
//! @brief End-to-end CLI tests for ktc clean using isolated temp folders and HKCU test keys

use k_trash_cleaner::catalog::{Category, Signature};
use k_trash_cleaner::cleaner::{plan_fingerprint, CleanPlan};
use k_trash_cleaner::config::{save_config, UserConfig};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const TEST_ID: &str = "ktc-e2e-dummy";

struct TestFixture {
    base_dir: PathBuf,
    config_path: PathBuf,
    dummy_folder: PathBuf,
    reg_keys: Vec<String>,
}

impl TestFixture {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let base_dir = std::env::temp_dir().join(format!("ktc-e2e-{}-{}-{}", tag, pid, nanos));
        let dummy_folder = base_dir.join("DummyPayload");
        fs::create_dir_all(&dummy_folder).expect("create dummy folder");
        fs::write(dummy_folder.join("sample.bin"), vec![0x42u8; 2048]).expect("write sample file");

        let reg_rel = format!("KtcE2eTest_{}_{}_{}", tag, pid, nanos);
        create_hkcu_key(&reg_rel);

        let config_path = base_dir.join("config.json");
        let fixture = Self {
            base_dir,
            config_path,
            dummy_folder,
            reg_keys: vec![reg_rel],
        };
        fixture.write_config();
        fixture
    }

    fn write_config(&self) {
        let cfg = UserConfig {
            ignored_ids: vec![],
            custom_rules: vec![Signature {
                id: TEST_ID.into(),
                name: "KTC E2E Dummy".into(),
                vendor: "KtcTest".into(),
                category: Category::BrowserBridge,
                display_name_patterns: vec![],
                publisher_patterns: vec![],
                process_names: vec![],
                service_names: vec![],
                native_host_patterns: vec![],
                run_value_patterns: vec![],
                folder_paths: vec![self.dummy_folder.to_string_lossy().to_string()],
                vendor_registry_paths: self.reg_keys.clone(),
                exclude_patterns: vec![],
            }],
        };
        save_config(&self.config_path, &cfg).expect("save test config");
    }

    fn add_extra_reg_key(&mut self) {
        let extra = format!("{}_extra", self.reg_keys[0]);
        create_hkcu_key(&extra);
        self.reg_keys.push(extra);
        self.write_config();
    }

    fn remove_extra_reg_keys(&mut self) {
        while self.reg_keys.len() > 1 {
            if let Some(key) = self.reg_keys.pop() {
                delete_hkcu_key(&key);
            }
        }
        self.write_config();
    }

    fn new_elev_result_path(&self, label: &str) -> PathBuf {
        let dir = self.base_dir.join(format!("ktc-elev-{}", label));
        fs::create_dir_all(&dir).expect("create elev dir");
        dir.join("result.json")
    }

    fn run_ktc(&self, args: &[&str], stdin_data: Option<&str>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ktc"));
        cmd.arg("--config").arg(&self.config_path).args(args);
        run_with_stdin(cmd, stdin_data)
    }
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        for key in &self.reg_keys {
            delete_hkcu_key(key);
        }
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

fn run_with_stdin(mut cmd: Command, stdin_data: Option<&str>) -> Output {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn ktc");
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data.as_bytes());
        }
    }
    child.wait_with_output().expect("wait ktc")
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

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn read_result_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path).expect("read result.json");
    serde_json::from_str(&raw).expect("parse result.json")
}

#[test]
fn no_args_piped_prints_help_without_hanging() {
    let cmd = Command::new(env!("CARGO_BIN_EXE_ktc"));
    let out = run_with_stdin(cmd, None);
    let combined = format!("{}{}", stdout_str(&out), stderr_str(&out));
    assert!(combined.contains("Usage:") || combined.contains("ktc"), "{}", combined);
    assert!(!combined.contains("Enter 키를 누르세요"), "{}", combined);
}

#[cfg(windows)]
#[test]
fn non_tty_clean_and_json_and_dry_run_do_not_delete() {
    let fx = TestFixture::new("nontty");
    let primary_key = fx.reg_keys[0].clone();

    let out_piped = fx.run_ktc(&["clean", "--only", TEST_ID], None);
    assert!(out_piped.status.success(), "{}", stderr_str(&out_piped));
    assert!(stdout_str(&out_piped).contains("Dry-run 상태"));
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));

    let out_json = fx.run_ktc(&["clean", "--only", TEST_ID, "--json"], None);
    assert!(out_json.status.success(), "{}", stderr_str(&out_json));
    let plan: CleanPlan = serde_json::from_str(&stdout_str(&out_json)).expect("parse plan json");
    assert_eq!(plan.mode, "dry-run");
    assert!(plan.prune_remnants);
    assert_eq!(plan.total_folders_to_prune, 1);
    assert_eq!(plan.total_folder_bytes, 2048);
    assert_eq!(plan.total_registry_keys_to_prune, 1);
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));

    let out_dry = fx.run_ktc(&["clean", "--only", TEST_ID, "--dry-run"], None);
    assert!(out_dry.status.success(), "{}", stderr_str(&out_dry));
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));

    let out_keep = fx.run_ktc(
        &["clean", "--only", TEST_ID, "--keep-remnants", "--dry-run"],
        None,
    );
    assert!(out_keep.status.success(), "{}", stderr_str(&out_keep));
    let keep_text = stdout_str(&out_keep);
    assert!(
        keep_text.contains("잔여물 보류: 2건 (--keep-remnants 지정)"),
        "{}",
        keep_text
    );
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));
}

#[cfg(windows)]
#[test]
fn empty_target_exits_without_prompting() {
    let fx = TestFixture::new("empty");
    let out = fx.run_ktc(&["clean", "--apply", "--only", "ktc-nonexistent-id-xyz"], None);
    assert!(out.status.success(), "{}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("정리 대상 없음"), "{}", text);
    assert!(!text.contains("지울까요?"), "{}", text);
}

#[cfg(windows)]
#[test]
fn apply_prompt_cancels_on_enter_n_yes_and_eof_and_deletes_on_y() {
    let fx = TestFixture::new("prompt");
    let primary_key = fx.reg_keys[0].clone();

    for input in [Some("\n"), Some("n\n"), Some("yes\n"), None] {
        let out = fx.run_ktc(
            &["clean", "--apply", "--prune-remnants", "--only", TEST_ID],
            input,
        );
        assert!(out.status.success(), "input={:?}, err={}", input, stderr_str(&out));
        let text = stdout_str(&out);
        assert!(text.contains("지울까요? [y/N]"), "{}", text);
        assert!(text.contains("폴더 1개 2.0 KB"), "{}", text);
        assert!(text.contains("레지스트리 키 1개"), "{}", text);
        assert!(text.contains("실행 취소"), "{}", text);
        assert!(fx.dummy_folder.exists(), "folder removed on {:?}", input);
        assert!(hkcu_key_exists(&primary_key), "key removed on {:?}", input);
    }

    let out_yes = fx.run_ktc(
        &["clean", "--apply", "--prune-remnants", "--only", TEST_ID],
        Some("y\n"),
    );
    assert!(out_yes.status.success(), "{}", stderr_str(&out_yes));
    assert!(!fx.dummy_folder.exists(), "folder should be deleted on y");
    assert!(!hkcu_key_exists(&primary_key), "key should be deleted on y");
}

#[cfg(windows)]
#[test]
fn apply_yes_preserves_v010_automation_semantics() {
    let fx = TestFixture::new("compat");
    let primary_key = fx.reg_keys[0].clone();

    // --apply --yes without --prune-remnants leaves remnants intact.
    let out_keep = fx.run_ktc(&["clean", "--apply", "--yes", "--only", TEST_ID], None);
    assert!(out_keep.status.success(), "{}", stderr_str(&out_keep));
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));

    // --apply --yes --prune-remnants removes both remnants.
    let out_prune = fx.run_ktc(
        &[
            "clean",
            "--apply",
            "--yes",
            "--prune-remnants",
            "--only",
            TEST_ID,
        ],
        None,
    );
    assert!(out_prune.status.success(), "{}", stderr_str(&out_prune));
    assert!(!fx.dummy_folder.exists());
    assert!(!hkcu_key_exists(&primary_key));
}

#[cfg(windows)]
#[test]
fn approved_plan_hash_blocks_malformed_and_drift_and_executes_exact_match_with_result_file() {
    let mut fx = TestFixture::new("elevhash");
    let primary_key = fx.reg_keys[0].clone();

    // 1. Malformed hash rejected, nothing deleted, result.json written.
    let bad_res_path = fx.new_elev_result_path("malformed");
    let bad_res_str = bad_res_path.to_string_lossy().to_string();
    let out_bad = fx.run_ktc(
        &[
            "clean",
            "--apply",
            "--prune-remnants",
            "--only",
            TEST_ID,
            "--approved-plan-hash",
            "not-a-hash",
            "--result-file",
            &bad_res_str,
            "--pause-on-exit",
        ],
        None,
    );
    assert_eq!(out_bad.status.code(), Some(1));
    let bad_json = read_result_json(&bad_res_path);
    assert_eq!(bad_json["exit_code"], 1);
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));

    // 2. Capture fingerprint from dry-run JSON plan, then drift by adding an extra HKCU key.
    let out_plan = fx.run_ktc(&["clean", "--only", TEST_ID, "--json"], None);
    assert!(out_plan.status.success(), "{}", stderr_str(&out_plan));
    let plan: CleanPlan = serde_json::from_str(&stdout_str(&out_plan)).expect("parse plan");
    let approved_hash = plan_fingerprint(&plan);

    fx.add_extra_reg_key();
    let extra_key = fx.reg_keys[1].clone();
    let drift_res_path = fx.new_elev_result_path("drift");
    let drift_res_str = drift_res_path.to_string_lossy().to_string();
    let out_drift = fx.run_ktc(
        &[
            "clean",
            "--apply",
            "--prune-remnants",
            "--only",
            TEST_ID,
            "--approved-plan-hash",
            &approved_hash,
            "--result-file",
            &drift_res_str,
            "--pause-on-exit",
        ],
        None,
    );
    assert_eq!(out_drift.status.code(), Some(1));
    let drift_text = stdout_str(&out_drift);
    assert!(
        drift_text.contains("변경되어 아무것도 삭제하지 않음"),
        "{}",
        drift_text
    );
    assert!(drift_text.contains(&extra_key), "{}", drift_text);
    let drift_json = read_result_json(&drift_res_path);
    assert_eq!(drift_json["exit_code"], 1);
    assert!(fx.dummy_folder.exists());
    assert!(hkcu_key_exists(&primary_key));
    assert!(hkcu_key_exists(&extra_key));

    // 3. Revert extra key so fingerprint matches; executes without prompting or pausing (piped).
    fx.remove_extra_reg_keys();
    let ok_res_path = fx.new_elev_result_path("match");
    let ok_res_str = ok_res_path.to_string_lossy().to_string();
    let out_ok = fx.run_ktc(
        &[
            "clean",
            "--apply",
            "--prune-remnants",
            "--only",
            TEST_ID,
            "--approved-plan-hash",
            &approved_hash,
            "--result-file",
            &ok_res_str,
            "--pause-on-exit",
        ],
        None,
    );
    assert_eq!(out_ok.status.code(), Some(0), "{}", stderr_str(&out_ok));
    let ok_text = stdout_str(&out_ok);
    assert!(!ok_text.contains("지울까요?"), "{}", ok_text);
    assert!(!ok_text.contains("Enter 키를 누르세요"), "{}", ok_text);
    let ok_json = read_result_json(&ok_res_path);
    assert_eq!(ok_json["exit_code"], 0);
    assert!(!fx.dummy_folder.exists());
    assert!(!hkcu_key_exists(&primary_key));
}
