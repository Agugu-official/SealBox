//! Persistent desktop application settings stored as JSON under the user's OS config directory.
//!
//! # Security
//! `settings.json` **never** stores archive passwords, vault master passwords, or keyfile secrets.
//! When `remember_vault_master` is enabled, the master key is persisted exclusively in the OS
//! credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service).

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::archive::ConflictPolicy;
use sealbox_core::security::{read_regular_file_to_string_bounded, reject_if_symlink_or_reparse};
use serde::{Deserialize, Serialize};

/// Maximum number of recently opened archive paths retained in [`AppSettings::recent_archives`].
pub const MAX_RECENT_ARCHIVES: usize = 15;

/// Upper bound on `settings.json` file size read from disk (1 MiB).
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;

/// Default compression preset identifier applied to new compression tasks.
pub const DEFAULT_PRESET_ID: &str = "balanced-7z";

static SETTINGS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Desktop UI color scheme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[serde(alias = "System")]
    System,
    #[default]
    #[serde(alias = "Dark")]
    Dark,
    #[serde(alias = "Light")]
    Light,
}

/// Default file overwrite policy applied when extracting archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultConflictMode {
    #[default]
    #[serde(alias = "Overwrite")]
    Overwrite,
    #[serde(alias = "Skip")]
    Skip,
    #[serde(alias = "AutoRename", alias = "auto_rename")]
    AutoRename,
}

impl From<DefaultConflictMode> for ConflictPolicy {
    fn from(mode: DefaultConflictMode) -> Self {
        match mode {
            DefaultConflictMode::Overwrite => ConflictPolicy::Overwrite,
            DefaultConflictMode::Skip => ConflictPolicy::Skip,
            DefaultConflictMode::AutoRename => ConflictPolicy::AutoRename,
        }
    }
}

/// Persistent non-secret desktop preferences serialized to `settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemeMode,
    pub show_sidebar: bool,
    pub mini_drop_mode: bool,
    pub vault_path: String,
    /// Uses OS Credential Manager / Keychain when `true`; never persists secrets in `settings.json`.
    pub remember_vault_master: bool,
    pub default_preset_id: String,
    pub smart_extract_default: bool,
    pub strip_single_redundant_dir: bool,
    pub open_folder_after_extract: bool,
    pub conflict_mode: DefaultConflictMode,
    pub recent_archives: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            show_sidebar: true,
            mini_drop_mode: false,
            vault_path: default_vault_path().to_string_lossy().into_owned(),
            remember_vault_master: true,
            default_preset_id: DEFAULT_PRESET_ID.to_string(),
            smart_extract_default: true,
            strip_single_redundant_dir: false,
            open_folder_after_extract: true,
            conflict_mode: DefaultConflictMode::Overwrite,
            recent_archives: Vec::new(),
        }
    }
}

/// Returns the platform-appropriate SealBox configuration directory:
/// - Windows: `%APPDATA%\SealBox` (falls back to `%USERPROFILE%\AppData\Roaming\SealBox`)
/// - Unix (Linux/macOS): `$XDG_CONFIG_HOME/sealbox` or `$HOME/.config/sealbox`
pub fn default_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        resolve_windows_config_dir(
            std::env::var_os("APPDATA"),
            std::env::var_os("USERPROFILE"),
            std::env::temp_dir(),
        )
    }
    #[cfg(not(windows))]
    {
        resolve_unix_config_dir(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("HOME"),
            std::env::temp_dir(),
        )
    }
}

/// Returns the default `settings.json` path inside [`default_config_dir`].
pub fn default_settings_path() -> PathBuf {
    default_config_dir().join("settings.json")
}

/// Returns the default local encrypted vault path (`<app_data_dir>/default.sbvault`).
pub fn default_vault_path() -> PathBuf {
    default_config_dir().join("default.sbvault")
}

#[cfg(any(windows, test))]
fn resolve_windows_config_dir(
    appdata: Option<OsString>,
    userprofile: Option<OsString>,
    fallback_temp: PathBuf,
) -> PathBuf {
    if let Some(dir) = appdata.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("SealBox");
    }
    if let Some(profile) = userprofile.filter(|v| !v.is_empty()) {
        return PathBuf::from(profile)
            .join("AppData")
            .join("Roaming")
            .join("SealBox");
    }
    fallback_temp.join("SealBox")
}

#[cfg(any(not(windows), test))]
fn resolve_unix_config_dir(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
    fallback_temp: PathBuf,
) -> PathBuf {
    if let Some(xdg) = xdg_config_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("sealbox");
    }
    if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home_dir).join(".config").join("sealbox");
    }
    fallback_temp.join("sealbox")
}

impl AppSettings {
    /// Loads settings from [`default_settings_path`], falling back cleanly to defaults if the
    /// file does not exist or cannot be parsed.
    pub fn load_or_default() -> Self {
        Self::load_from_path(&default_settings_path())
    }

    /// Loads settings from an explicit path, falling back cleanly to [`AppSettings::default`]
    /// on missing, oversized, symlinked, or malformed files.
    pub fn load_from_path(path: &Path) -> Self {
        let Ok(raw) = read_regular_file_to_string_bounded(path, MAX_SETTINGS_FILE_BYTES) else {
            return Self::default();
        };
        let Ok(mut settings) = serde_json::from_str::<Self>(&raw) else {
            return Self::default();
        };
        settings.normalize_recent_archives();
        if settings.default_preset_id.trim().is_empty() {
            settings.default_preset_id = DEFAULT_PRESET_ID.to_string();
        }
        if settings.vault_path.trim().is_empty() {
            settings.vault_path = default_vault_path().to_string_lossy().into_owned();
        }
        settings
    }

    /// Atomically persists settings to [`default_settings_path`] via a sibling temporary file
    /// and rename. Never writes passwords or secrets.
    pub fn save(&self) -> Result<(), String> {
        self.save_to_path(&default_settings_path())
    }

    /// Atomically persists settings to `path` via an exclusive sibling temporary file,
    /// `sync_all()`, and atomic rename, refusing to overwrite symlinks or reparse points.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if path.as_os_str().is_empty() {
            return Err("settings path must not be empty".to_string());
        }

        reject_if_symlink_or_reparse(path)
            .map_err(|e| format!("refusing to write settings to unsafe path: {e}"))?;

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create settings directory: {e}"))?;
        }

        let mut normalized = self.clone();
        normalized.normalize_recent_archives();

        let json = serde_json::to_string_pretty(&normalized)
            .map_err(|e| format!("failed to serialize settings: {e}"))?;

        let (tmp_path, mut tmp_file) = create_exclusive_temp_sibling(path)?;
        let write_res = (|| -> std::io::Result<()> {
            tmp_file.write_all(json.as_bytes())?;
            tmp_file.write_all(b"\n")?;
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write temporary settings file: {err}"));
        }

        if let Err(err) = reject_if_symlink_or_reparse(path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("refusing to replace unsafe settings target: {err}"));
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to atomically replace settings file: {err}"));
        }

        Ok(())
    }

    /// Inserts `path` at the front of `recent_archives`, deduplicating any earlier occurrence
    /// and enforcing the [`MAX_RECENT_ARCHIVES`] (15) cap.
    pub fn push_recent_archive(&mut self, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        self.recent_archives
            .retain(|existing| !recent_paths_equal(existing, trimmed));
        self.recent_archives.insert(0, trimmed.to_string());
        self.recent_archives.truncate(MAX_RECENT_ARCHIVES);
    }

    /// Deduplicates `recent_archives` in-place (preserving most-recent-first order), removes empty
    /// entries, and truncates to [`MAX_RECENT_ARCHIVES`] (15).
    pub fn normalize_recent_archives(&mut self) {
        let mut deduped: Vec<String> =
            Vec::with_capacity(self.recent_archives.len().min(MAX_RECENT_ARCHIVES));
        for entry in self.recent_archives.drain(..) {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if deduped.iter().any(|seen| recent_paths_equal(seen, trimmed)) {
                continue;
            }
            deduped.push(trimmed.to_string());
            if deduped.len() >= MAX_RECENT_ARCHIVES {
                break;
            }
        }
        self.recent_archives = deduped;
    }
}

fn recent_paths_equal(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.replace('\\', "/")
            .eq_ignore_ascii_case(&b.replace('\\', "/"))
    } else {
        a == b
    }
}

fn create_exclusive_temp_sibling(target: &Path) -> Result<(PathBuf, fs::File), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_string());
    let pid = std::process::id();

    for _ in 0..64 {
        let seq = SETTINGS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let candidate = parent.join(format!(".{base_name}.{pid}.{nanos:x}.{seq:x}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temporary settings file '{}': {err}",
                    candidate.display()
                ));
            }
        }
    }

    Err("failed to allocate unique temporary settings file after 64 attempts".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "sealbox-desktop-settings-{label}-{}-{nanos:x}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp settings test dir");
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

    #[test]
    fn defaults_match_specification() {
        let defaults = AppSettings::default();
        assert_eq!(defaults.theme, ThemeMode::Dark);
        assert!(defaults.show_sidebar);
        assert!(!defaults.mini_drop_mode);
        assert!(defaults.vault_path.ends_with("default.sbvault"));
        assert!(defaults.remember_vault_master);
        assert_eq!(defaults.default_preset_id, "balanced-7z");
        assert!(defaults.smart_extract_default);
        assert!(!defaults.strip_single_redundant_dir);
        assert!(defaults.open_folder_after_extract);
        assert_eq!(defaults.conflict_mode, DefaultConflictMode::Overwrite);
        assert!(defaults.recent_archives.is_empty());
    }

    #[test]
    fn json_roundtrip_and_atomic_save_load() {
        let sandbox = TempDirGuard::new("roundtrip");
        let path = sandbox.path().join("nested").join("settings.json");

        // Missing file cleanly returns defaults.
        assert_eq!(AppSettings::load_from_path(&path), AppSettings::default());

        let mut custom = AppSettings {
            theme: ThemeMode::Light,
            show_sidebar: false,
            mini_drop_mode: true,
            vault_path: sandbox
                .path()
                .join("custom.sbvault")
                .to_string_lossy()
                .into_owned(),
            remember_vault_master: false,
            default_preset_id: "fast-zstd".to_string(),
            smart_extract_default: false,
            strip_single_redundant_dir: true,
            open_folder_after_extract: false,
            conflict_mode: DefaultConflictMode::AutoRename,
            recent_archives: Vec::new(),
        };
        custom.push_recent_archive("archive_a.7z");
        custom.push_recent_archive("archive_b.zip");

        custom
            .save_to_path(&path)
            .expect("initial save must succeed");
        let loaded = AppSettings::load_from_path(&path);
        assert_eq!(loaded, custom);

        // Overwrite atomically and ensure no stray temp files remain.
        custom.theme = ThemeMode::System;
        custom.conflict_mode = DefaultConflictMode::Skip;
        custom
            .save_to_path(&path)
            .expect("second save must succeed");
        let reloaded = AppSettings::load_from_path(&path);
        assert_eq!(reloaded, custom);

        let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(entries.len(), 1, "no temporary sibling files should remain");
    }

    #[test]
    fn partial_json_fills_missing_fields_with_defaults() {
        let sandbox = TempDirGuard::new("partial");
        let path = sandbox.path().join("settings.json");
        fs::write(&path, r#"{"theme":"light","show_sidebar":false}"#).unwrap();

        let loaded = AppSettings::load_from_path(&path);
        assert_eq!(loaded.theme, ThemeMode::Light);
        assert!(!loaded.show_sidebar);
        assert_eq!(loaded.default_preset_id, "balanced-7z");
        assert!(loaded.smart_extract_default);
        assert!(loaded.remember_vault_master);
        assert_eq!(loaded.conflict_mode, DefaultConflictMode::Overwrite);
    }

    #[test]
    fn recent_archives_dedup_order_and_cap() {
        let mut settings = AppSettings::default();
        settings.push_recent_archive("");
        settings.push_recent_archive("   ");
        assert!(settings.recent_archives.is_empty());

        for i in 1..=20 {
            settings.push_recent_archive(&format!("/archives/pack_{i:02}.7z"));
        }

        assert_eq!(settings.recent_archives.len(), MAX_RECENT_ARCHIVES);
        assert_eq!(settings.recent_archives[0], "/archives/pack_20.7z");
        assert_eq!(settings.recent_archives[14], "/archives/pack_06.7z");

        // Re-opening an existing archive moves it to the front without duplicating it.
        settings.push_recent_archive("/archives/pack_10.7z");
        assert_eq!(settings.recent_archives.len(), MAX_RECENT_ARCHIVES);
        assert_eq!(settings.recent_archives[0], "/archives/pack_10.7z");
        assert_eq!(
            settings
                .recent_archives
                .iter()
                .filter(|p| p.as_str() == "/archives/pack_10.7z")
                .count(),
            1
        );

        // Saving/loading a hand-edited JSON with duplicates & >15 items normalizes it.
        let sandbox = TempDirGuard::new("recent-norm");
        let path = sandbox.path().join("settings.json");
        let raw_list: Vec<String> = (0..18)
            .map(|i| {
                if i % 3 == 0 {
                    "/dup/same.7z".to_string()
                } else {
                    format!("/item/{i}.zip")
                }
            })
            .collect();
        let raw_json = serde_json::json!({ "recent_archives": raw_list }).to_string();
        fs::write(&path, raw_json).unwrap();

        let loaded = AppSettings::load_from_path(&path);
        assert!(loaded.recent_archives.len() <= MAX_RECENT_ARCHIVES);
        assert_eq!(loaded.recent_archives[0], "/dup/same.7z");
        assert_eq!(
            loaded
                .recent_archives
                .iter()
                .filter(|p| p.as_str() == "/dup/same.7z")
                .count(),
            1
        );
    }

    #[test]
    fn settings_json_contains_zero_password_fields() {
        let mut settings = AppSettings::default();
        settings.push_recent_archive("sample.7z");

        let value = serde_json::to_value(&settings).expect("serialize settings to JSON value");
        let obj = value
            .as_object()
            .expect("settings must serialize as JSON object");

        let forbidden_substrings = [
            "password",
            "secret",
            "passphrase",
            "master_key",
            "token",
            "credential",
        ];
        for key in obj.keys() {
            let lower = key.to_ascii_lowercase();
            for forbidden in forbidden_substrings {
                assert!(
                    !lower.contains(forbidden),
                    "settings JSON key '{key}' must never store password/secret fields"
                );
            }
        }

        // Exact expected schema keys (11 fields, zero credential storage).
        assert_eq!(obj.len(), 11);
        assert!(obj.contains_key("theme"));
        assert!(obj.contains_key("show_sidebar"));
        assert!(obj.contains_key("mini_drop_mode"));
        assert!(obj.contains_key("vault_path"));
        assert!(obj.contains_key("remember_vault_master"));
        assert!(obj.contains_key("default_preset_id"));
        assert!(obj.contains_key("smart_extract_default"));
        assert!(obj.contains_key("strip_single_redundant_dir"));
        assert!(obj.contains_key("open_folder_after_extract"));
        assert!(obj.contains_key("conflict_mode"));
        assert!(obj.contains_key("recent_archives"));
    }

    #[test]
    fn config_dir_resolution_windows_and_unix() {
        let fallback = PathBuf::from("fallback_tmp");

        assert_eq!(
            resolve_windows_config_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Roaming")),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("SealBox")
        );
        assert_eq!(
            resolve_windows_config_dir(
                Some(OsString::new()),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
            ),
            PathBuf::from(r"C:\Users\Alice")
                .join("AppData")
                .join("Roaming")
                .join("SealBox")
        );

        assert_eq!(
            resolve_unix_config_dir(
                Some(OsString::from("/home/alice/.custom-cfg")),
                Some(OsString::from("/home/alice")),
                fallback.clone(),
            ),
            PathBuf::from("/home/alice/.custom-cfg").join("sealbox")
        );
        assert_eq!(
            resolve_unix_config_dir(None, Some(OsString::from("/home/alice")), fallback.clone(),),
            PathBuf::from("/home/alice").join(".config").join("sealbox")
        );
        assert_eq!(
            resolve_unix_config_dir(None, None, fallback.clone()),
            fallback.join("sealbox")
        );
    }

    #[test]
    fn conflict_mode_converts_to_core_policy() {
        assert_eq!(
            ConflictPolicy::from(DefaultConflictMode::Overwrite),
            ConflictPolicy::Overwrite
        );
        assert_eq!(
            ConflictPolicy::from(DefaultConflictMode::Skip),
            ConflictPolicy::Skip
        );
        assert_eq!(
            ConflictPolicy::from(DefaultConflictMode::AutoRename),
            ConflictPolicy::AutoRename
        );
    }
}
