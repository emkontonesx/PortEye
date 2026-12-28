use crate::types::{BackendKind, PortEyeError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RefreshMode {
    #[default]
    Auto,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    En,
    Tr,
    Ru,
}

/// Persistent application configuration stored under `%APPDATA%/PortEye/config.json`
/// (or platform equivalent config dir).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub backend: BackendKind,
    pub refresh_mode: RefreshMode,
    pub refresh_interval_ms: u64,
    pub theme: ThemePreference,
    pub language: Language,
    pub minimize_to_tray: bool,
    pub watch_notifications: bool,
    pub group_by_process: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            backend: if cfg!(windows) {
                BackendKind::WinApi
            } else {
                BackendKind::Native
            },
            refresh_mode: RefreshMode::Auto,
            refresh_interval_ms: 1000,
            theme: ThemePreference::System,
            language: Language::En,
            minimize_to_tray: false,
            watch_notifications: true,
            group_by_process: false,
        }
    }
}

impl AppConfig {
    pub fn config_path() -> Result<PathBuf> {
        let base = dirs::config_dir()
            .ok_or_else(|| PortEyeError::Backend("could not locate user config directory".into()))?;
        Ok(base.join("PortEye").join("config.json"))
    }

    pub fn load() -> Self {
        let Ok(path) = Self::config_path() else {
            return Self::default();
        };
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }
}
