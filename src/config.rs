//! @file src/config.rs
//! @brief 사용자 제외 목록 및 커스텀 시그니처 설정 관리

use crate::catalog::Signature;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub ignored_ids: Vec<String>,
    pub custom_rules: Vec<Signature>,
}

impl UserConfig {
    pub fn is_ignored(&self, id: &str) -> bool {
        self.ignored_ids
            .iter()
            .any(|item| item.eq_ignore_ascii_case(id))
    }

    pub fn add_ignored(&mut self, id: &str) -> bool {
        let trimmed = id.trim();
        if trimmed.is_empty() || self.is_ignored(trimmed) {
            return false;
        }
        self.ignored_ids.push(trimmed.to_string());
        self.ignored_ids.sort_by_key(|a| a.to_ascii_lowercase());
        true
    }

    pub fn remove_ignored(&mut self, id: &str) -> bool {
        let before = self.ignored_ids.len();
        self.ignored_ids
            .retain(|item| !item.eq_ignore_ascii_case(id.trim()));
        self.ignored_ids.len() != before
    }
}

pub fn default_config_path() -> PathBuf {
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("KTrashCleaner")
            .join("config.json");
    }
    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        return PathBuf::from(user_profile)
            .join("AppData")
            .join("Local")
            .join("KTrashCleaner")
            .join("config.json");
    }
    PathBuf::from("KTrashCleaner").join("config.json")
}

pub fn resolve_config_path(override_path: Option<&Path>) -> PathBuf {
    if let Some(path) = override_path {
        return path.to_path_buf();
    }
    if let Some(env_path) = std::env::var_os("KTC_CONFIG") {
        if !env_path.is_empty() {
            return PathBuf::from(env_path);
        }
    }
    default_config_path()
}

pub fn load_config(path: &Path) -> Result<UserConfig, String> {
    if !path.exists() {
        return Ok(UserConfig::default());
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("설정 파일 읽기 실패 ({}): {}", path.display(), err))?;
    if raw.trim().is_empty() {
        return Ok(UserConfig::default());
    }
    serde_json::from_str::<UserConfig>(&raw)
        .map_err(|err| format!("설정 파일 JSON 파싱 실패 ({}): {}", path.display(), err))
}

pub fn save_config(path: &Path, config: &UserConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("설정 디렉터리 생성 실패 ({}): {}", parent.display(), err))?;
        }
    }
    let json = serde_json::to_string_pretty(config)
        .map_err(|err| format!("설정 JSON 직렬화 실패: {}", err))?;
    fs::write(path, format!("{}\n", json))
        .map_err(|err| format!("설정 파일 저장 실패 ({}): {}", path.display(), err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Category;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_config_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir()
            .join(format!("ktc-config-test-{}-{}", tag, nanos))
            .join("config.json")
    }

    #[test]
    fn config_roundtrip_and_ignore_ops() {
        let path = temp_config_path("roundtrip");
        let mut cfg = UserConfig::default();
        assert!(cfg.add_ignored("ahnlab-astx"));
        assert!(!cfg.add_ignored("AHNLAB-ASTX"));
        assert!(cfg.add_ignored("wizvera-veraport"));
        cfg.custom_rules.push(Signature {
            id: "custom-sample".into(),
            name: "Custom Sample Agent".into(),
            vendor: "Example".into(),
            category: Category::BrowserBridge,
            display_name_patterns: vec!["custom sample".into()],
            publisher_patterns: vec![],
            process_names: vec!["customsample.exe".into()],
            service_names: vec![],
            native_host_patterns: vec!["com.example.customsample".into()],
            run_value_patterns: vec![],
            folder_paths: vec![],
            vendor_registry_paths: vec![],
            exclude_patterns: vec![],
        });

        save_config(&path, &cfg).expect("save config");
        let loaded = load_config(&path).expect("load config");
        assert!(loaded.is_ignored("AhnLab-ASTx"));
        assert!(loaded.is_ignored("wizvera-veraport"));
        assert_eq!(loaded.custom_rules.len(), 1);
        assert_eq!(loaded.custom_rules[0].id, "custom-sample");

        let mut mutable = loaded;
        assert!(mutable.remove_ignored("AHNLAB-ASTX"));
        assert!(!mutable.remove_ignored("non-existent"));
        assert!(!mutable.is_ignored("ahnlab-astx"));

        if let Some(dir) = path.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn missing_config_returns_default() {
        let path = temp_config_path("missing");
        let cfg = load_config(&path).expect("missing config should default");
        assert!(cfg.ignored_ids.is_empty());
        assert!(cfg.custom_rules.is_empty());
    }

    #[test]
    fn default_config_path_uses_ktrashcleaner_dir() {
        let path = default_config_path();
        assert!(path.ends_with(Path::new("KTrashCleaner").join("config.json")));
    }
}
