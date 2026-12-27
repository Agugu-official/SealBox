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

use sealbox_sdk::{
    ConflictPolicy, read_regular_file_to_string_bounded, reject_if_symlink_or_reparse,
};
use serde::{Deserialize, Serialize};

/// Maximum number of recently opened archive paths retained in [`AppSettings::recent_archives`].
pub const MAX_RECENT_ARCHIVES: usize = 15;

/// Upper bound on `settings.json` file size read from disk (1 MiB).
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;

/// Default compression preset identifier applied to new compression tasks.
pub const DEFAULT_PRESET_ID: &str = "balanced-7z";

/// Default idle timeout (in minutes) before the unlocked vault automatically locks (`0` = disabled).
pub const DEFAULT_VAULT_AUTO_LOCK_MINUTES: u32 = 15;

/// Maximum permitted idle vault auto-lock timeout in minutes (24 hours).
pub const MAX_VAULT_AUTO_LOCK_MINUTES: u32 = 1440;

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
    #[serde(
        rename = "overwrite_older",
        alias = "OverwriteOlder",
        alias = "overwrite-older"
    )]
    OverwriteOlder,
}

impl From<DefaultConflictMode> for ConflictPolicy {
    fn from(mode: DefaultConflictMode) -> Self {
        match mode {
            DefaultConflictMode::Overwrite => ConflictPolicy::Overwrite,
            DefaultConflictMode::Skip => ConflictPolicy::Skip,
            DefaultConflictMode::AutoRename => ConflictPolicy::AutoRename,
            DefaultConflictMode::OverwriteOlder => ConflictPolicy::OverwriteOlder,
        }
    }
}

/// Persistent non-secret desktop preferences serialized to `settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemeMode,
    pub show_sidebar: bool,
    /// Skip inertia for whole vertical wheel steps in the archive list.
    pub direct_wheel_scroll: bool,
    pub mini_drop_mode: bool,
    pub vault_path: String,
    /// Uses OS Credential Manager / Keychain when `true`; never persists secrets in `settings.json`.
    pub remember_vault_master: bool,
    /// Idle timeout in minutes before an unlocked vault automatically locks (`0` disables auto-lock;
    /// clamped to `<= MAX_VAULT_AUTO_LOCK_MINUTES`).
    pub vault_auto_lock_minutes: u32,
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
            direct_wheel_scroll: false,
            mini_drop_mode: false,
            vault_path: default_vault_path().to_string_lossy().into_owned(),
            remember_vault_master: true,
            vault_auto_lock_minutes: DEFAULT_VAULT_AUTO_LOCK_MINUTES,
            default_preset_id: DEFAULT_PRESET_ID.to_string(),
            smart_extract_default: true,
            strip_single_redundant_dir: false,
            open_folder_after_extract: true,
            conflict_mode: DefaultConflictMode::Overwrite,
            recent_archives: Vec::new(),
        }
    }
}

/// Marker filenames adjacent to the executable that activate Portable storage mode.
const PORTABLE_MARKER_FILES: &[&str] = &["portable.flag", "sealbox.portable"];

/// Active storage mode resolved for SealBox configuration and vault files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigStorageMode {
    /// Explicit directory override via `SEALBOX_CONFIG_DIR`.
    EnvOverride,
    /// Portable mode activated by a regular `portable.flag` or `sealbox.portable` file next to the executable.
    Portable,
    /// Debug build isolation (`SealBox-Dev` / `sealbox-dev`) preventing dev runs from touching production data.
    DebugIsolated,
    /// Standard per-user OS configuration directory (`SealBox` / `sealbox`).
    Standard,
}

/// Returns the platform-appropriate SealBox configuration directory using priority:
/// 1. `SEALBOX_CONFIG_DIR` environment variable (if set and non-empty)
/// 2. Portable mode (`<exe_dir>/data` when `<exe_dir>/portable.flag` or `<exe_dir>/sealbox.portable`
///    exists as a regular non-symlink/non-reparse file)
/// 3. Debug build isolation (`SealBox-Dev` on Windows, `sealbox-dev` on Unix when `debug_assertions`)
/// 4. Standard per-user OS config directory (`%APPDATA%\SealBox` / `$XDG_CONFIG_HOME/sealbox`)
pub fn default_config_dir() -> PathBuf {
    resolve_active_config_dir_and_mode().0
}

/// Returns the active [`ConfigStorageMode`] selected for this process.
pub fn active_config_mode() -> ConfigStorageMode {
    resolve_active_config_dir_and_mode().1
}

/// Returns the default `settings.json` path inside [`default_config_dir`].
pub fn default_settings_path() -> PathBuf {
    default_config_dir().join("settings.json")
}

/// Returns the default local encrypted vault path (`<app_data_dir>/default.sbvault`).
pub fn default_vault_path() -> PathBuf {
    default_config_dir().join("default.sbvault")
}

/// Returns the platform-appropriate local (non-roaming) SealBox log directory using priority:
/// 1. `SEALBOX_LOG_DIR` environment variable (if set and non-empty)
/// 2. `SEALBOX_CONFIG_DIR` environment variable -> `<SEALBOX_CONFIG_DIR>/logs`
/// 3. Portable mode (`<exe_dir>/portable.flag` or `<exe_dir>/sealbox.portable`) -> `<exe_dir>/data/logs`
/// 4. Non-roaming per-user local OS log directory (with Debug build isolation):
///    - Windows: `%LOCALAPPDATA%\SealBox[-Dev]\logs`
///    - macOS: `~/Library/Logs/SealBox[-Dev]`
///    - Linux / other Unix: `$XDG_STATE_HOME/sealbox[-dev]/logs` (fallback `~/.local/state/sealbox[-dev]/logs`)
pub fn default_log_dir() -> PathBuf {
    resolve_active_log_dir()
}

fn resolve_active_config_dir_and_mode() -> (PathBuf, ConfigStorageMode) {
    let exe_path = std::env::current_exe().ok();
    let exe_dir = exe_path.as_deref().and_then(Path::parent);
    let env_override = std::env::var_os("SEALBOX_CONFIG_DIR");

    #[cfg(windows)]
    let platform_base = |is_debug: bool| {
        resolve_windows_config_dir(
            std::env::var_os("APPDATA"),
            std::env::var_os("USERPROFILE"),
            std::env::temp_dir(),
            is_debug,
        )
    };

    #[cfg(not(windows))]
    let platform_base = |is_debug: bool| {
        resolve_unix_config_dir(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("HOME"),
            std::env::temp_dir(),
            is_debug,
        )
    };

    resolve_config_dir_with_context(
        env_override,
        exe_dir,
        platform_base,
        cfg!(debug_assertions),
    )
}

fn resolve_config_dir_with_context(
    env_override: Option<OsString>,
    exe_dir: Option<&Path>,
    platform_base_dir: impl FnOnce(bool) -> PathBuf,
    is_debug: bool,
) -> (PathBuf, ConfigStorageMode) {
    if let Some(override_dir) = env_override.filter(|v| !v.is_empty()) {
        return (PathBuf::from(override_dir), ConfigStorageMode::EnvOverride);
    }

    if let Some(dir) = exe_dir.filter(|p| !p.as_os_str().is_empty()) {
        if has_portable_marker(dir) {
            return (dir.join("data"), ConfigStorageMode::Portable);
        }
    }

    let mode = if is_debug {
        ConfigStorageMode::DebugIsolated
    } else {
        ConfigStorageMode::Standard
    };
    (platform_base_dir(is_debug), mode)
}

pub(crate) fn has_portable_marker(exe_dir: &Path) -> bool {
    PORTABLE_MARKER_FILES
        .iter()
        .any(|name| is_regular_non_symlink_file(&exe_dir.join(name)))
}

/// Settings and shell registration must agree on portable markers and reject reparse points.
pub(crate) fn is_regular_non_symlink_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    let kind = meta.file_type();
    kind.is_file() && !kind.is_symlink()
}

#[cfg(any(windows, test))]
fn resolve_windows_config_dir(
    appdata: Option<OsString>,
    userprofile: Option<OsString>,
    fallback_temp: PathBuf,
    is_debug: bool,
) -> PathBuf {
    let app_dir = if is_debug { "SealBox-Dev" } else { "SealBox" };
    if let Some(dir) = appdata.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(app_dir);
    }
    if let Some(profile) = userprofile.filter(|v| !v.is_empty()) {
        return PathBuf::from(profile)
            .join("AppData")
            .join("Roaming")
            .join(app_dir);
    }
    fallback_temp.join(app_dir)
}

#[cfg(any(not(windows), test))]
fn resolve_unix_config_dir(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
    fallback_temp: PathBuf,
    is_debug: bool,
) -> PathBuf {
    let app_dir = if is_debug { "sealbox-dev" } else { "sealbox" };
    if let Some(xdg) = xdg_config_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join(app_dir);
    }
    if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home_dir).join(".config").join(app_dir);
    }
    fallback_temp.join(app_dir)
}

fn resolve_active_log_dir() -> PathBuf {
    let exe_path = std::env::current_exe().ok();
    let exe_dir = exe_path.as_deref().and_then(Path::parent);
    let log_env_override = std::env::var_os("SEALBOX_LOG_DIR");
    let cfg_env_override = std::env::var_os("SEALBOX_CONFIG_DIR");

    #[cfg(windows)]
    let platform_log_dir = |is_debug: bool| {
        resolve_windows_log_dir(
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
            std::env::temp_dir(),
            is_debug,
        )
    };

    #[cfg(target_os = "macos")]
    let platform_log_dir = |is_debug: bool| {
        resolve_macos_log_dir(std::env::var_os("HOME"), std::env::temp_dir(), is_debug)
    };

    #[cfg(all(not(windows), not(target_os = "macos")))]
    let platform_log_dir = |is_debug: bool| {
        resolve_unix_log_dir(
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("HOME"),
            std::env::temp_dir(),
            is_debug,
        )
    };

    resolve_log_dir_with_context(
        log_env_override,
        cfg_env_override,
        exe_dir,
        platform_log_dir,
        cfg!(debug_assertions),
    )
}

fn resolve_log_dir_with_context(
    log_env_override: Option<OsString>,
    config_env_override: Option<OsString>,
    exe_dir: Option<&Path>,
    platform_log_dir: impl FnOnce(bool) -> PathBuf,
    is_debug: bool,
) -> PathBuf {
    if let Some(override_dir) = log_env_override.filter(|v| !v.is_empty()) {
        return PathBuf::from(override_dir);
    }

    if let Some(cfg_dir) = config_env_override.filter(|v| !v.is_empty()) {
        return PathBuf::from(cfg_dir).join("logs");
    }

    if let Some(dir) = exe_dir.filter(|p| !p.as_os_str().is_empty()) {
        if has_portable_marker(dir) {
            return dir.join("data").join("logs");
        }
    }

    platform_log_dir(is_debug)
}

#[cfg(any(windows, test))]
fn resolve_windows_log_dir(
    local_appdata: Option<OsString>,
    userprofile: Option<OsString>,
    fallback_temp: PathBuf,
    is_debug: bool,
) -> PathBuf {
    let app_dir = if is_debug { "SealBox-Dev" } else { "SealBox" };
    if let Some(dir) = local_appdata.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(app_dir).join("logs");
    }
    if let Some(profile) = userprofile.filter(|v| !v.is_empty()) {
        return PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join(app_dir)
            .join("logs");
    }
    fallback_temp.join(app_dir).join("logs")
}

#[cfg(any(target_os = "macos", test))]
fn resolve_macos_log_dir(
    home: Option<OsString>,
    fallback_temp: PathBuf,
    is_debug: bool,
) -> PathBuf {
    let app_dir = if is_debug { "SealBox-Dev" } else { "SealBox" };
    if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home_dir)
            .join("Library")
            .join("Logs")
            .join(app_dir);
    }
    fallback_temp.join(app_dir).join("logs")
}

#[cfg(any(all(not(windows), not(target_os = "macos")), test))]
fn resolve_unix_log_dir(
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
    fallback_temp: PathBuf,
    is_debug: bool,
) -> PathBuf {
    let app_dir = if is_debug { "sealbox-dev" } else { "sealbox" };
    if let Some(xdg) = xdg_state_home.filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join(app_dir).join("logs");
    }
    if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".local")
            .join("state")
            .join(app_dir)
            .join("logs");
    }
    fallback_temp.join(app_dir).join("logs")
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
        let raw = match read_regular_file_to_string_bounded(path, MAX_SETTINGS_FILE_BYTES) {
            Ok(raw) => raw,
            Err(sealbox_sdk::SealBoxError::Io(ref err)) if err.kind() == ErrorKind::NotFound => {
                return Self::default();
            }
            Err(sealbox_sdk::SealBoxError::NotFound(_)) => {
                return Self::default();
            }
            Err(err) => {
                log::warn!(
                    "failed to read settings.json ({}); falling back to defaults",
                    sealbox_sdk::summarize_error_for_log(&err)
                );
                return Self::default();
            }
        };
        let mut settings = match serde_json::from_str::<Self>(&raw) {
            Ok(settings) => settings,
            Err(err) => {
                log::warn!(
                    "failed to parse settings.json (line {}, col {}); falling back to defaults",
                    err.line(),
                    err.column()
                );
                return Self::default();
            }
        };
        settings.normalize();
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
        normalized.normalize();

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

    /// Normalizes loaded or edited settings in-place:
    /// - Deduplicates and caps `recent_archives` to [`MAX_RECENT_ARCHIVES`]
    /// - Restores default `default_preset_id` and `vault_path` when blank
    /// - Clamps `vault_auto_lock_minutes` to `<= MAX_VAULT_AUTO_LOCK_MINUTES` (`0` stays `0`)
    pub fn normalize(&mut self) {
        self.normalize_recent_archives();
        if self.default_preset_id.trim().is_empty() {
            self.default_preset_id = DEFAULT_PRESET_ID.to_string();
        }
        if self.vault_path.trim().is_empty() {
            self.vault_path = default_vault_path().to_string_lossy().into_owned();
        }
        self.vault_auto_lock_minutes = self
            .vault_auto_lock_minutes
            .min(MAX_VAULT_AUTO_LOCK_MINUTES);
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
        assert!(!defaults.direct_wheel_scroll);
        assert!(!defaults.mini_drop_mode);
        assert!(defaults.vault_path.ends_with("default.sbvault"));
        assert!(defaults.remember_vault_master);
        assert_eq!(
            defaults.vault_auto_lock_minutes,
            DEFAULT_VAULT_AUTO_LOCK_MINUTES
        );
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
            direct_wheel_scroll: true,
            mini_drop_mode: true,
            vault_path: sandbox
                .path()
                .join("custom.sbvault")
                .to_string_lossy()
                .into_owned(),
            remember_vault_master: false,
            vault_auto_lock_minutes: 30,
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
        custom.vault_auto_lock_minutes = 0;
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
        assert!(!loaded.direct_wheel_scroll);
        assert_eq!(loaded.default_preset_id, "balanced-7z");
        assert!(loaded.smart_extract_default);
        assert!(loaded.remember_vault_master);
        assert_eq!(
            loaded.vault_auto_lock_minutes,
            DEFAULT_VAULT_AUTO_LOCK_MINUTES
        );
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

        // Exact expected schema keys, zero credential storage.
        assert_eq!(obj.len(), 13);
        assert!(obj.contains_key("theme"));
        assert!(obj.contains_key("show_sidebar"));
        assert_eq!(obj["direct_wheel_scroll"], false);
        assert!(obj.contains_key("mini_drop_mode"));
        assert!(obj.contains_key("vault_path"));
        assert!(obj.contains_key("remember_vault_master"));
        assert!(obj.contains_key("vault_auto_lock_minutes"));
        assert!(obj.contains_key("default_preset_id"));
        assert!(obj.contains_key("smart_extract_default"));
        assert!(obj.contains_key("strip_single_redundant_dir"));
        assert!(obj.contains_key("open_folder_after_extract"));
        assert!(obj.contains_key("conflict_mode"));
        assert!(obj.contains_key("recent_archives"));
    }

    #[test]
    fn legacy_json_missing_vault_auto_lock_minutes_defaults_to_15() {
        let sandbox = TempDirGuard::new("legacy-auto-lock");
        let path = sandbox.path().join("settings.json");
        let legacy_json = r#"{
  "theme": "dark",
  "show_sidebar": true,
  "mini_drop_mode": false,
  "vault_path": "C:/vault/legacy.sbvault",
  "remember_vault_master": false,
  "default_preset_id": "balanced-7z",
  "smart_extract_default": true,
  "strip_single_redundant_dir": false,
  "open_folder_after_extract": true,
  "conflict_mode": "auto-rename",
  "recent_archives": ["a.7z"]
}"#;
        fs::write(&path, legacy_json).unwrap();

        let loaded = AppSettings::load_from_path(&path);
        assert_eq!(loaded.vault_auto_lock_minutes, 15);
        assert_eq!(
            loaded.vault_auto_lock_minutes,
            DEFAULT_VAULT_AUTO_LOCK_MINUTES
        );
        assert_eq!(loaded.vault_path, "C:/vault/legacy.sbvault");
        assert!(!loaded.remember_vault_master);
        assert_eq!(loaded.conflict_mode, DefaultConflictMode::AutoRename);
        assert_eq!(loaded.recent_archives, vec!["a.7z".to_string()]);
    }

    #[test]
    fn vault_auto_lock_minutes_clamps_and_preserves_zero() {
        let sandbox = TempDirGuard::new("auto-lock-clamp");

        // Direct normalize() clamping and boundary checks.
        let mut settings = AppSettings {
            vault_auto_lock_minutes: MAX_VAULT_AUTO_LOCK_MINUTES + 1,
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(
            settings.vault_auto_lock_minutes,
            MAX_VAULT_AUTO_LOCK_MINUTES
        );

        settings.vault_auto_lock_minutes = u32::MAX;
        settings.normalize();
        assert_eq!(settings.vault_auto_lock_minutes, 1440);

        settings.vault_auto_lock_minutes = 1440;
        settings.normalize();
        assert_eq!(settings.vault_auto_lock_minutes, 1440);

        settings.vault_auto_lock_minutes = 0;
        settings.normalize();
        assert_eq!(settings.vault_auto_lock_minutes, 0);

        // Load from disk clamps >1440 to 1440.
        let high_path = sandbox.path().join("high.json");
        fs::write(&high_path, r#"{"vault_auto_lock_minutes": 9999}"#).unwrap();
        assert_eq!(
            AppSettings::load_from_path(&high_path).vault_auto_lock_minutes,
            MAX_VAULT_AUTO_LOCK_MINUTES
        );

        // Load from disk preserves 0 (disabled).
        let zero_path = sandbox.path().join("zero.json");
        fs::write(&zero_path, r#"{"vault_auto_lock_minutes": 0}"#).unwrap();
        assert_eq!(
            AppSettings::load_from_path(&zero_path).vault_auto_lock_minutes,
            0
        );

        // Save to disk also clamps >1440 before serializing.
        let save_path = sandbox.path().join("clamped-save.json");
        let oversized = AppSettings {
            vault_auto_lock_minutes: 2000,
            ..AppSettings::default()
        };
        oversized.save_to_path(&save_path).unwrap();
        let raw = fs::read_to_string(&save_path).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["vault_auto_lock_minutes"], 1440);
        assert_eq!(
            AppSettings::load_from_path(&save_path).vault_auto_lock_minutes,
            1440
        );
    }

    #[test]
    fn config_dir_resolution_windows_and_unix() {
        let fallback = PathBuf::from("fallback_tmp");

        assert_eq!(
            resolve_windows_config_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Roaming")),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                false,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("SealBox")
        );
        assert_eq!(
            resolve_windows_config_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Roaming")),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                true,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("SealBox-Dev")
        );
        assert_eq!(
            resolve_windows_config_dir(
                Some(OsString::new()),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                false,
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
                false,
            ),
            PathBuf::from("/home/alice/.custom-cfg").join("sealbox")
        );
        assert_eq!(
            resolve_unix_config_dir(
                Some(OsString::from("/home/alice/.custom-cfg")),
                Some(OsString::from("/home/alice")),
                fallback.clone(),
                true,
            ),
            PathBuf::from("/home/alice/.custom-cfg").join("sealbox-dev")
        );
        assert_eq!(
            resolve_unix_config_dir(
                None,
                Some(OsString::from("/home/alice")),
                fallback.clone(),
                false,
            ),
            PathBuf::from("/home/alice").join(".config").join("sealbox")
        );
        assert_eq!(
            resolve_unix_config_dir(
                None,
                Some(OsString::from("/home/alice")),
                fallback.clone(),
                true,
            ),
            PathBuf::from("/home/alice")
                .join(".config")
                .join("sealbox-dev")
        );
        assert_eq!(
            resolve_unix_config_dir(None, None, fallback.clone(), false),
            fallback.join("sealbox")
        );
    }

    #[test]
    fn config_storage_modes_cover_env_portable_debug_and_standard() {
        let sandbox = TempDirGuard::new("storage-modes");
        let exe_dir = sandbox.path().join("bin");
        fs::create_dir_all(&exe_dir).unwrap();
        let fallback = PathBuf::from("fallback_tmp");

        let win_base = |is_debug: bool| {
            resolve_windows_config_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Roaming")),
                None,
                fallback.clone(),
                is_debug,
            )
        };

        // 4) Standard release mode when no override/marker and is_debug = false.
        let (dir, mode) =
            resolve_config_dir_with_context(None, Some(&exe_dir), win_base, false);
        assert_eq!(mode, ConfigStorageMode::Standard);
        assert_eq!(
            dir,
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("SealBox")
        );

        // 3) Debug isolated mode when no override/marker and is_debug = true.
        let (dir, mode) =
            resolve_config_dir_with_context(None, Some(&exe_dir), win_base, true);
        assert_eq!(mode, ConfigStorageMode::DebugIsolated);
        assert_eq!(
            dir,
            PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("SealBox-Dev")
        );

        // Empty env var does not trigger EnvOverride.
        let (_, mode) = resolve_config_dir_with_context(
            Some(OsString::new()),
            Some(&exe_dir),
            win_base,
            false,
        );
        assert_eq!(mode, ConfigStorageMode::Standard);

        // Directory named portable.flag must NOT activate Portable mode.
        let dir_marker = exe_dir.join("portable.flag");
        fs::create_dir(&dir_marker).unwrap();
        let (_, mode) =
            resolve_config_dir_with_context(None, Some(&exe_dir), win_base, false);
        assert_eq!(mode, ConfigStorageMode::Standard);
        fs::remove_dir(&dir_marker).unwrap();

        // Symlinked portable.flag must NOT activate Portable mode.
        let real_target = sandbox.path().join("outside.txt");
        fs::write(&real_target, b"not-a-marker").unwrap();
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&real_target, &dir_marker).is_ok();
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&real_target, &dir_marker).is_ok();
        if symlink_created {
            let (_, mode) =
                resolve_config_dir_with_context(None, Some(&exe_dir), win_base, false);
            assert_eq!(
                mode,
                ConfigStorageMode::Standard,
                "symlinked portable.flag must be rejected"
            );
            let _ = fs::remove_file(&dir_marker);
        }

        // 2) Portable mode with regular portable.flag outranks DebugIsolated & Standard.
        fs::write(&dir_marker, b"").unwrap();
        let (dir, mode) =
            resolve_config_dir_with_context(None, Some(&exe_dir), win_base, true);
        assert_eq!(mode, ConfigStorageMode::Portable);
        assert_eq!(dir, exe_dir.join("data"));

        // 1) EnvOverride outranks Portable mode.
        let custom_env = sandbox.path().join("custom-env-cfg");
        let (dir, mode) = resolve_config_dir_with_context(
            Some(custom_env.as_os_str().to_os_string()),
            Some(&exe_dir),
            win_base,
            true,
        );
        assert_eq!(mode, ConfigStorageMode::EnvOverride);
        assert_eq!(dir, custom_env);

        // Alternate marker sealbox.portable also activates Portable mode.
        fs::remove_file(&dir_marker).unwrap();
        fs::write(exe_dir.join("sealbox.portable"), b"").unwrap();
        let (dir, mode) =
            resolve_config_dir_with_context(None, Some(&exe_dir), win_base, false);
        assert_eq!(mode, ConfigStorageMode::Portable);
        assert_eq!(dir, exe_dir.join("data"));
    }

    #[test]
    fn active_config_mode_helpers_are_consistent() {
        let mode = active_config_mode();
        if let Some(dir) = std::env::var_os("SEALBOX_CONFIG_DIR").filter(|v| !v.is_empty()) {
            assert_eq!(mode, ConfigStorageMode::EnvOverride);
            assert_eq!(default_config_dir(), PathBuf::from(dir));
        } else if mode != ConfigStorageMode::Portable {
            let expected = if cfg!(debug_assertions) {
                ConfigStorageMode::DebugIsolated
            } else {
                ConfigStorageMode::Standard
            };
            assert_eq!(mode, expected);
        }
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
        assert_eq!(
            ConflictPolicy::from(DefaultConflictMode::OverwriteOlder),
            ConflictPolicy::OverwriteOlder
        );
    }

    #[test]
    fn overwrite_older_conflict_mode_roundtrips_json_and_aliases() {
        let sandbox = TempDirGuard::new("overwrite-older");
        let path = sandbox.path().join("settings.json");

        // Canonical serialization is `"overwrite_older"`.
        let serialized = serde_json::to_string(&DefaultConflictMode::OverwriteOlder).unwrap();
        assert_eq!(serialized, r#""overwrite_older""#);

        // Save/load full AppSettings roundtrip preserves OverwriteOlder.
        let settings = AppSettings {
            conflict_mode: DefaultConflictMode::OverwriteOlder,
            ..AppSettings::default()
        };
        settings.save_to_path(&path).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["conflict_mode"], "overwrite_older");
        assert_eq!(
            AppSettings::load_from_path(&path).conflict_mode,
            DefaultConflictMode::OverwriteOlder
        );

        // Aliases deserialize cleanly to OverwriteOlder.
        for alias_json in [r#""overwrite_older""#, r#""overwrite-older""#, r#""OverwriteOlder""#] {
            let parsed: DefaultConflictMode = serde_json::from_str(alias_json).unwrap();
            assert_eq!(parsed, DefaultConflictMode::OverwriteOlder);
        }
    }

    #[test]
    fn log_dir_resolution_uses_non_roaming_platform_locations_and_priorities() {
        let sandbox = TempDirGuard::new("log-dir-modes");
        let exe_dir = sandbox.path().join("bin");
        fs::create_dir_all(&exe_dir).unwrap();
        let fallback = PathBuf::from("fallback_tmp");

        // Windows uses non-roaming LOCALAPPDATA (never Roaming APPDATA).
        assert_eq!(
            resolve_windows_log_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                false,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("SealBox")
                .join("logs")
        );
        assert_eq!(
            resolve_windows_log_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                true,
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("SealBox-Dev")
                .join("logs")
        );
        assert_eq!(
            resolve_windows_log_dir(
                Some(OsString::new()),
                Some(OsString::from(r"C:\Users\Alice")),
                fallback.clone(),
                false,
            ),
            PathBuf::from(r"C:\Users\Alice")
                .join("AppData")
                .join("Local")
                .join("SealBox")
                .join("logs")
        );

        // macOS uses ~/Library/Logs/SealBox[-Dev].
        assert_eq!(
            resolve_macos_log_dir(Some(OsString::from("/Users/alice")), fallback.clone(), false),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Logs")
                .join("SealBox")
        );
        assert_eq!(
            resolve_macos_log_dir(Some(OsString::from("/Users/alice")), fallback.clone(), true),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Logs")
                .join("SealBox-Dev")
        );

        // Linux / Unix uses $XDG_STATE_HOME/sealbox[-dev]/logs or ~/.local/state/sealbox[-dev]/logs.
        assert_eq!(
            resolve_unix_log_dir(
                Some(OsString::from("/home/alice/.state")),
                Some(OsString::from("/home/alice")),
                fallback.clone(),
                false,
            ),
            PathBuf::from("/home/alice/.state")
                .join("sealbox")
                .join("logs")
        );
        assert_eq!(
            resolve_unix_log_dir(
                None,
                Some(OsString::from("/home/alice")),
                fallback.clone(),
                true,
            ),
            PathBuf::from("/home/alice")
                .join(".local")
                .join("state")
                .join("sealbox-dev")
                .join("logs")
        );

        // Priority chain: SEALBOX_LOG_DIR > SEALBOX_CONFIG_DIR/logs > Portable > Platform default.
        let win_log = |is_debug: bool| {
            resolve_windows_log_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
                None,
                fallback.clone(),
                is_debug,
            )
        };

        assert_eq!(
            resolve_log_dir_with_context(None, None, Some(&exe_dir), win_log, true),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("SealBox-Dev")
                .join("logs")
        );

        // Portable mode -> <exe_dir>/data/logs.
        fs::write(exe_dir.join("portable.flag"), b"").unwrap();
        assert_eq!(
            resolve_log_dir_with_context(None, None, Some(&exe_dir), win_log, false),
            exe_dir.join("data").join("logs")
        );

        // SEALBOX_CONFIG_DIR outranks Portable mode -> <cfg>/logs.
        let custom_cfg = sandbox.path().join("cfg-override");
        assert_eq!(
            resolve_log_dir_with_context(
                None,
                Some(custom_cfg.as_os_str().to_os_string()),
                Some(&exe_dir),
                win_log,
                false,
            ),
            custom_cfg.join("logs")
        );

        // SEALBOX_LOG_DIR outranks SEALBOX_CONFIG_DIR and Portable mode.
        let custom_log = sandbox.path().join("explicit-logs");
        assert_eq!(
            resolve_log_dir_with_context(
                Some(custom_log.as_os_str().to_os_string()),
                Some(custom_cfg.as_os_str().to_os_string()),
                Some(&exe_dir),
                win_log,
                false,
            ),
            custom_log
        );
    }
}
