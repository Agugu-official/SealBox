//! Windows Shell HKCU registry integration, safe in-use DLL staging, and Win10/11
//! `UserChoice`-compliant file associations for SealBox Stage 4.
//!
//! # Security & Isolation Guarantees
//! - **Strictly HKCU-only writes**: Every registry write targets `HKEY_CURRENT_USER`
//!   (`HKCU\Software\SealBox\...`, `HKCU\Software\Classes\...`,
//!   `HKCU\Software\RegisteredApplications`). `HKEY_LOCAL_MACHINE` is only probed read-only to
//!   detect stale machine-wide CLSID conflicts.
//! - **Single-pointer architecture**: `sealbox_shell.dll` reads `HKCU\Software\SealBox\Shell` to
//!   locate `sealbox-desktop.exe` and menu preferences, while `InprocServer32` always points to
//!   the staged copy under `%LOCALAPPDATA%\SealBox\shell\v1\sealbox_shell.dll` (never `build/` or
//!   `target/`).
//! - **Debug overwrite protection**: Debug builds refuse to overwrite an active Release or
//!   Portable registration unless `force_debug` (`--force-debug`) is explicitly enabled.
//! - **No `UserChoice` tampering**: File associations register ProgIDs, `OpenWithProgids`, and
//!   `Capabilities` / `RegisteredApplications` per Microsoft Windows 10/11 guidelines and never
//!   touch protected `UserChoice` hashes.
//! - **Zero-warning cross-platform builds**: Non-Windows targets compile clean fallback stubs.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(windows, test))]
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::security::reject_if_symlink_or_reparse;
use serde::{Deserialize, Serialize};

/// Canonical fixed COM CLSID shared verbatim with `sealbox_shell.dll`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SEALBOX_SHELL_CLSID: &str = "{A7B4E820-6C91-4D53-9F1E-5345414C424F}";

/// Canonical fixed COM CLSID shared verbatim with `sealbox_thumb.dll`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SEALBOX_THUMB_CLSID: &str = "{A7B4E820-6C91-4D53-9F1E-5345414C5448}";

/// Single-pointer registry key under `HKEY_CURRENT_USER` shared with `sealbox_shell.dll`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SHELL_POINTER_KEY: &str = r"Software\SealBox\Shell";

/// Canonical filename of the native Windows Explorer shell extension DLL.
#[cfg_attr(not(windows), allow(dead_code))]
pub const SHELL_DLL_FILENAME: &str = "sealbox_shell.dll";

/// Canonical filename of the opt-in archive cover thumbnail provider DLL.
#[cfg_attr(not(windows), allow(dead_code))]
pub const THUMB_DLL_FILENAME: &str = "sealbox_thumb.dll";

/// Windows Shell `IThumbnailProvider` ShellEx handler GUID.
#[cfg_attr(not(windows), allow(dead_code))]
pub const THUMBNAIL_HANDLER_GUID: &str = "{e357fccd-a995-4576-b01f-234630154e96}";

/// Archive/comic extensions registered by the opt-in archive cover thumbnail provider.
#[cfg_attr(not(windows), allow(dead_code))]
pub const THUMBNAIL_EXTENSIONS: &[&str] = &[".cbz", ".cb7", ".cbr", ".zip", ".7z", ".rar"];

/// Relative CLSID registration key under `HKCU\Software\Classes` (also probed read-only in `HKLM`).
#[cfg(windows)]
const SHELL_CLSID_SUBKEY: &str = r"Software\Classes\CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C424F}";

/// Relative `InprocServer32` key under `HKCU\Software\Classes`.
#[cfg(windows)]
const SHELL_INPROC_SUBKEY: &str =
    r"Software\Classes\CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C424F}\InprocServer32";

/// Relative CLSID registration key for `sealbox_thumb.dll` under `HKCU\Software\Classes`
/// (also probed read-only in `HKLM`).
#[cfg(windows)]
const THUMB_CLSID_SUBKEY: &str = r"Software\Classes\CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C5448}";

/// Relative `InprocServer32` key for `sealbox_thumb.dll` under `HKCU\Software\Classes`.
#[cfg(windows)]
const THUMB_INPROC_SUBKEY: &str =
    r"Software\Classes\CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C5448}\InprocServer32";

/// Context menu handler registration for all files (`*`).
#[cfg(windows)]
const SHELL_FILE_HANDLER_SUBKEY: &str = r"Software\Classes\*\shellex\ContextMenuHandlers\SealBox";

/// Context menu handler registration for directories (`Directory`).
///
/// NOTE: Intentionally NOT registered under `Folder\shellex\ContextMenuHandlers` because
/// registering on both `Directory` and `Folder` produces duplicate context menus on folders.
#[cfg(windows)]
const SHELL_DIR_HANDLER_SUBKEY: &str =
    r"Software\Classes\Directory\shellex\ContextMenuHandlers\SealBox";

/// Right-drag drop handler registration for folders (`Folder\shellex\DragDropHandlers`).
#[cfg(windows)]
const SHELL_FOLDER_DRAGDROP_SUBKEY: &str =
    r"Software\Classes\Folder\shellex\DragDropHandlers\SealBox";

/// Windows 10/11 Default Apps capabilities root key under `HKCU`.
#[cfg(windows)]
const CAPABILITIES_KEY: &str = r"Software\SealBox\Capabilities";

/// File association mappings under [`CAPABILITIES_KEY`].
#[cfg(windows)]
const CAPABILITIES_FILE_ASSOC_KEY: &str = r"Software\SealBox\Capabilities\FileAssociations";

/// Per-user `RegisteredApplications` key under `HKCU`.
#[cfg(windows)]
const REGISTERED_APPLICATIONS_KEY: &str = r"Software\RegisteredApplications";

/// Registered application name value in [`REGISTERED_APPLICATIONS_KEY`].
#[cfg(windows)]
const REGISTERED_APP_NAME: &str = "SealBox";

/// Archive extensions registered for Windows 10/11 Open With / Default Apps discovery.
#[cfg_attr(not(windows), allow(dead_code))]
pub const ASSOCIATED_EXTENSIONS: &[&str] = &[
    ".7z", ".zip", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".tzst",
    ".lz4", ".lz5", ".cab", ".iso", ".wim", ".001",
];

#[cfg_attr(not(windows), allow(dead_code))]
static STAGING_BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Build flavor written to `HKCU\Software\SealBox\Shell\BuildFlavor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildFlavor {
    Debug,
    Release,
    Portable,
}

impl BuildFlavor {
    /// Returns the canonical lowercase registry string (`"debug"`, `"release"`, or `"portable"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
            Self::Portable => "portable",
        }
    }

    /// Parses a registry `BuildFlavor` string case-insensitively.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(Self::Debug),
            "release" => Some(Self::Release),
            "portable" => Some(Self::Portable),
            _ => None,
        }
    }
}

impl fmt::Display for BuildFlavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explorer context menu presentation style written to `HKCU\Software\SealBox\Shell\MenuStyle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MenuStyle {
    #[default]
    Cascaded,
    Flat,
}

impl MenuStyle {
    /// Returns the canonical lowercase registry string (`"cascaded"` or `"flat"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cascaded => "cascaded",
            Self::Flat => "flat",
        }
    }

    /// Parses a registry `MenuStyle` string case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cascaded" => Some(Self::Cascaded),
            "flat" => Some(Self::Flat),
            _ => None,
        }
    }
}

impl fmt::Display for MenuStyle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Snapshot of the current per-user Windows Shell registration state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRegistrationStatus {
    pub registered: bool,
    pub target_exe: Option<String>,
    pub target_exe_exists: bool,
    pub build_flavor: Option<String>,
    pub menu_style: Option<String>,
    pub shell_dll_path: Option<String>,
    pub shell_dll_exists: bool,
    pub version: Option<String>,
    pub registered_at: Option<String>,
    pub associations_registered: bool,
    pub thumbnails_registered: bool,
    pub thumb_dll_path: Option<String>,
    pub thumb_dll_exists: bool,
    pub hklm_conflict_detected: bool,
    pub current_exe: String,
    pub current_flavor: String,
}

/// Options controlling [`register_shell`].
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterShellOptions {
    /// Allows a Debug build to overwrite an active Release or Portable registration.
    pub force_debug: bool,
    /// Context menu layout style (`cascaded` submenu vs `flat` top-level items).
    pub menu_style: MenuStyle,
    /// Whether to also register Win10/11 `UserChoice`-compliant file associations.
    pub register_associations: bool,
    /// Whether to also register the opt-in archive cover thumbnail provider (default `false`).
    pub register_thumbnails: bool,
}

impl Default for RegisterShellOptions {
    fn default() -> Self {
        Self {
            force_debug: false,
            menu_style: MenuStyle::Cascaded,
            register_associations: false,
            register_thumbnails: false,
        }
    }
}

/// Returns `true` only when `path` exists as a regular file and is NOT a symlink or Windows
/// reparse point (matching `settings.rs` portable marker hardening).
fn is_regular_non_symlink_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

/// Validates that `staging_dir` and its existing parent directories up to `SealBox`
/// (`SealBox`, `SealBox\shell`, `SealBox\shell\v1`) are not symlinks or Windows reparse points.
#[cfg_attr(not(windows), allow(dead_code))]
fn validate_staging_dir_chain(staging_dir: &Path) -> Result<(), String> {
    let mut dirs_to_check: Vec<&Path> = Vec::new();
    let mut found_sealbox = false;

    for ancestor in staging_dir.ancestors() {
        if ancestor.as_os_str().is_empty() || ancestor.parent().is_none() {
            break;
        }
        dirs_to_check.push(ancestor);
        if ancestor
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("SealBox"))
        {
            found_sealbox = true;
            break;
        }
    }

    if !found_sealbox {
        // Fallback for custom/test staging directories without a `SealBox` ancestor:
        // inspect `staging_dir` and its immediate parent (stopping before `temp_dir()`).
        let temp_dir = std::env::temp_dir();
        dirs_to_check.clear();
        for ancestor in staging_dir.ancestors().take(2) {
            if ancestor.as_os_str().is_empty()
                || ancestor.parent().is_none()
                || ancestor == temp_dir
            {
                break;
            }
            dirs_to_check.push(ancestor);
        }
    }

    for dir in dirs_to_check {
        reject_if_symlink_or_reparse(dir).map_err(|err| {
            format!(
                "refusing to use unsafe shell DLL staging directory '{}': {err}",
                dir.display()
            )
        })?;
    }

    Ok(())
}

/// Determines the [`BuildFlavor`] for `exe_path`:
/// - `Portable` if a regular non-symlink/non-reparse sibling `portable.flag` or `sealbox.portable`
///   marker file exists next to the exe.
/// - Otherwise `Debug` when `cfg!(debug_assertions)` is active, else `Release`.
pub fn current_build_flavor(exe_path: &Path) -> BuildFlavor {
    if let Some(dir) = exe_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if is_regular_non_symlink_file(&dir.join("portable.flag"))
            || is_regular_non_symlink_file(&dir.join("sealbox.portable"))
        {
            return BuildFlavor::Portable;
        }
    }
    if cfg!(debug_assertions) {
        BuildFlavor::Debug
    } else {
        BuildFlavor::Release
    }
}

/// Enforces the debug overwrite guard for file association registration against an existing
/// [`ShellRegistrationStatus`] snapshot.
#[cfg_attr(not(windows), allow(dead_code))]
fn check_file_associations_debug_guard(
    target_exe: &Path,
    force_debug: bool,
    existing: &ShellRegistrationStatus,
) -> Result<(), String> {
    check_debug_overwrite_guard(
        current_build_flavor(target_exe),
        force_debug,
        existing.build_flavor.as_deref(),
        existing.target_exe.as_deref(),
        existing.target_exe_exists,
    )
}

/// Enforces the debug overwrite protection policy as a pure function:
/// refuses when `current_flavor == BuildFlavor::Debug && !force_debug` and an existing
/// `"release"` or `"portable"` registration still points to a `TargetExe` that exists on disk.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn check_debug_overwrite_guard(
    current_flavor: BuildFlavor,
    force_debug: bool,
    existing_flavor: Option<&str>,
    existing_target_exe: Option<&str>,
    existing_target_exists: bool,
) -> Result<(), String> {
    if current_flavor != BuildFlavor::Debug || force_debug || !existing_target_exists {
        return Ok(());
    }

    let Some(parsed_existing) = existing_flavor.and_then(BuildFlavor::parse) else {
        return Ok(());
    };

    if matches!(
        parsed_existing,
        BuildFlavor::Release | BuildFlavor::Portable
    ) {
        let target_display = existing_target_exe.unwrap_or("<unknown>");
        return Err(format!(
            "拒绝使用 Debug 构建覆盖当前有效的 {} 右键菜单注册（TargetExe: {}）。如确需开发调试覆盖，请显式传入 --force-debug。\n\
             Refusing to overwrite active {} shell registration (TargetExe: {}) from a Debug build; pass --force-debug to override.",
            parsed_existing.as_str(),
            target_display,
            parsed_existing.as_str(),
            target_display,
        ));
    }

    Ok(())
}

/// Resolves the canonical staging directory `%LOCALAPPDATA%\SealBox\shell\v1`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn default_shell_staging_dir() -> Result<PathBuf, String> {
    resolve_shell_staging_dir(
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("USERPROFILE"),
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_shell_staging_dir(
    local_app_data: Option<OsString>,
    user_profile: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(dir) = local_app_data.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir).join("SealBox").join("shell").join("v1"));
    }
    if let Some(profile) = user_profile.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("SealBox")
            .join("shell")
            .join("v1"));
    }
    Err("unable to resolve %LOCALAPPDATA% or %USERPROFILE% for SealBox shell DLL staging".into())
}

/// Searches for a native Windows shell DLL (`filename`) relative to `exe_path`:
/// 1. `<exe_dir>/<filename>` (regular non-symlink/non-reparse file only)
/// 2. Up to 4 parent ancestors of `exe_dir` (`exe_dir.ancestors().skip(1).take(4)`) that are
///    non-root Cargo workspace roots (`ancestor.parent().is_some()` and `Cargo.toml` is a file):
///    - `<ancestor>/build/windows-shell/Release/<filename>`
///    - `<ancestor>/build/windows-shell/<filename>`
///    - `<ancestor>/build/native/win-x64/<filename>`
#[cfg_attr(not(windows), allow(dead_code))]
fn find_source_native_dll(exe_path: &Path, filename: &str) -> Option<PathBuf> {
    let exe_dir = exe_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let sibling = exe_dir.join(filename);
    if is_regular_non_symlink_file(&sibling) {
        return Some(sibling);
    }

    const RELATIVE_DIRS: &[&[&str]] = &[
        &["build", "windows-shell", "Release"],
        &["build", "windows-shell"],
        &["build", "native", "win-x64"],
    ];

    for ancestor in exe_dir.ancestors().skip(1).take(4) {
        if ancestor.parent().is_none() || !ancestor.join("Cargo.toml").is_file() {
            continue;
        }
        for rel in RELATIVE_DIRS {
            let mut candidate = ancestor.to_path_buf();
            for segment in *rel {
                candidate.push(segment);
            }
            candidate.push(filename);
            if is_regular_non_symlink_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

/// Searches for the source `sealbox_shell.dll` relative to `exe_path`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn find_source_shell_dll(exe_path: &Path) -> Option<PathBuf> {
    find_source_native_dll(exe_path, SHELL_DLL_FILENAME)
}

/// Searches for the source `sealbox_thumb.dll` relative to `exe_path`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn find_source_thumb_dll(exe_path: &Path) -> Option<PathBuf> {
    find_source_native_dll(exe_path, THUMB_DLL_FILENAME)
}

/// Safely stages `src` into `<staging_dir>/<filename>` without failing when Windows Explorer or
/// `dllhost.exe` currently holds the previous DLL mapped in memory:
/// 1. Validates `src` and the `staging_dir` ancestor chain against symlinks/reparse points.
/// 2. Sweeps leftover `<old_prefix>*.dll` files in `staging_dir` (ignoring locked ones).
/// 3. Skips copying if `<staging_dir>/<filename>` already matches `src` in size and bytes.
/// 4. Attempts direct copy; if locked, renames the active DLL to `<old_prefix><pid>_<seq>.dll`
///    (permitted by Windows for loaded images) and then copies `src` into place.
#[cfg_attr(not(windows), allow(dead_code))]
fn stage_native_dll(
    src: &Path,
    staging_dir: &Path,
    filename: &str,
    old_prefix: &str,
    label: &str,
) -> Result<PathBuf, String> {
    reject_if_symlink_or_reparse(src).map_err(|err| {
        format!(
            "refusing to stage {label} from unsafe source '{}': {err}",
            src.display()
        )
    })?;
    if !is_regular_non_symlink_file(src) {
        return Err(format!(
            "source {label} not found or is not a regular file: {}",
            src.display()
        ));
    }

    validate_staging_dir_chain(staging_dir)?;

    fs::create_dir_all(staging_dir).map_err(|err| {
        format!(
            "failed to create shell DLL staging directory '{}': {err}",
            staging_dir.display()
        )
    })?;

    validate_staging_dir_chain(staging_dir)?;
    cleanup_old_staged_dlls(staging_dir, old_prefix);

    let dest = staging_dir.join(filename);
    reject_if_symlink_or_reparse(&dest).map_err(|err| {
        format!(
            "refusing to stage {label} onto unsafe destination '{}': {err}",
            dest.display()
        )
    })?;

    if fs::symlink_metadata(&dest).is_ok() {
        match files_identical(src, &dest) {
            Ok(true) => return Ok(dest),
            Ok(false) => {}
            Err(_) => {
                // Fall through and attempt normal replacement / rename fallback.
            }
        }
    }

    match fs::copy(src, &dest) {
        Ok(_) => Ok(dest),
        Err(copy_err) if fs::symlink_metadata(&dest).is_ok() => {
            let backup = allocate_old_dll_path(staging_dir, old_prefix)?;
            reject_if_symlink_or_reparse(&backup).map_err(|err| {
                format!(
                    "refusing to rotate {label} onto unsafe backup path '{}': {err}",
                    backup.display()
                )
            })?;
            fs::rename(&dest, &backup).map_err(|rename_err| {
                format!(
                    "failed to replace in-use {label} '{}' (copy error: {copy_err}; rename fallback error: {rename_err})",
                    dest.display()
                )
            })?;

            if let Err(second_copy_err) = fs::copy(src, &dest) {
                // Best-effort rollback so Explorer is not left without a DLL on unexpected failure.
                let _ = fs::rename(&backup, &dest);
                return Err(format!(
                    "failed to copy staged {label} '{}' after rotating previous DLL: {second_copy_err}",
                    dest.display()
                ));
            }
            Ok(dest)
        }
        Err(copy_err) => Err(format!(
            "failed to copy {label} '{}' to '{}': {copy_err}",
            src.display(),
            dest.display()
        )),
    }
}

/// Safely stages `src` into `<staging_dir>/sealbox_shell.dll`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn stage_shell_dll(src: &Path, staging_dir: &Path) -> Result<PathBuf, String> {
    stage_native_dll(
        src,
        staging_dir,
        SHELL_DLL_FILENAME,
        "sealbox_shell.old.",
        "shell extension DLL",
    )
}

/// Safely stages `src` into `<staging_dir>/sealbox_thumb.dll`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn stage_thumb_dll(src: &Path, staging_dir: &Path) -> Result<PathBuf, String> {
    stage_native_dll(
        src,
        staging_dir,
        THUMB_DLL_FILENAME,
        "sealbox_thumb.old.",
        "thumbnail provider DLL",
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
fn cleanup_old_staged_dlls(staging_dir: &Path, old_prefix: &str) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(old_prefix) && name_str.ends_with(".dll") {
            let entry_path = entry.path();
            if is_regular_non_symlink_file(&entry_path) {
                let _ = fs::remove_file(entry_path);
            }
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn allocate_old_dll_path(staging_dir: &Path, old_prefix: &str) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for _ in 0..128 {
        let seq = STAGING_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = staging_dir.join(format!("{old_prefix}{pid}_{seq}.dll"));
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    Err("unable to allocate unique backup filename for in-use shell DLL".into())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn files_identical(a: &Path, b: &Path) -> io::Result<bool> {
    let meta_a = fs::metadata(a)?;
    let meta_b = fs::metadata(b)?;
    if meta_a.len() != meta_b.len() {
        return Ok(false);
    }

    let mut file_a = File::open(a)?;
    let mut file_b = File::open(b)?;
    let mut buf_a = [0u8; 32 * 1024];
    let mut buf_b = [0u8; 32 * 1024];

    loop {
        let n_a = file_a.read(&mut buf_a)?;
        if n_a == 0 {
            let n_b = file_b.read(&mut buf_b[..1])?;
            return Ok(n_b == 0);
        }
        file_b.read_exact(&mut buf_b[..n_a])?;
        if buf_a[..n_a] != buf_b[..n_a] {
            return Ok(false);
        }
    }
}

/// Normalizes a filesystem path for registry strings (resolves relative paths on Windows and
/// strips Windows `\\?\` / `\\?\UNC\` verbatim prefixes rejected by Explorer/Shell).
pub fn normalize_registry_path(path: &Path) -> String {
    let raw_in = path.to_string_lossy();
    let abs = if cfg!(windows) && !raw_in.starts_with(r"\\?\") {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let raw = abs.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };

    if cfg!(windows) {
        stripped.replace('/', r"\")
    } else {
        stripped
    }
}

/// Returns the ProgID registered for archive extension `ext` (e.g. `".7z"` -> `"SealBox.Archive.7z"`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn prog_id_for_extension(ext: &str) -> String {
    let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    format!("SealBox.Archive.{clean}")
}

/// Returns the friendly display name for archive extension `ext` (e.g. `".7z"` -> `"SealBox 7Z Archive"`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn friendly_name_for_extension(ext: &str) -> String {
    let clean = ext.trim().trim_start_matches('.').to_ascii_uppercase();
    format!("SealBox {clean} Archive")
}

/// Formats the `shell\open\command` registry value for `target_exe`:
/// `"<target_exe>" --open -- "%1"`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn format_open_command(target_exe: &Path) -> String {
    format!(
        "\"{}\" --open -- \"%1\"",
        normalize_registry_path(target_exe)
    )
}

/// Formats the `DefaultIcon` registry value for `target_exe`: `"<target_exe>",0`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn format_default_icon(target_exe: &Path) -> String {
    format!("\"{}\",0", normalize_registry_path(target_exe))
}

/// Formats the per-extension `IThumbnailProvider` ShellEx registry subkey under `HKCU`
/// (e.g. `".cbz"` -> `Software\Classes\.cbz\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn thumbnail_shellex_subkey(ext: &str) -> String {
    let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    format!(r"Software\Classes\.{clean}\ShellEx\{THUMBNAIL_HANDLER_GUID}")
}

#[cfg(windows)]
fn current_unix_timestamp_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .to_string()
}

/// Queries the current per-user Windows Shell registration and file association status.
pub fn query_shell_status() -> ShellRegistrationStatus {
    platform::query_shell_status()
}

/// Registers the SealBox Windows Shell context menu under `HKCU` (and optionally Win10/11
/// `UserChoice`-compliant file associations), enforcing debug overwrite protection and safe
/// in-use DLL staging.
pub fn register_shell(opts: &RegisterShellOptions) -> Result<ShellRegistrationStatus, String> {
    platform::register_shell(opts)
}

/// Unregisters the SealBox Windows Shell context menu from `HKCU` (and optionally removes file
/// associations), then notifies Explorer via `SHChangeNotify`.
pub fn unregister_shell(include_associations: bool) -> Result<(), String> {
    platform::unregister_shell(include_associations)
}

/// Registers Win10/11 `UserChoice`-compliant file associations for [`ASSOCIATED_EXTENSIONS`]
/// under `HKCU\Software\Classes`, `HKCU\Software\SealBox\Capabilities`, and
/// `HKCU\Software\RegisteredApplications`. Never writes to `UserChoice`.
///
/// Enforces Debug overwrite protection against active Release/Portable registrations unless
/// `force_debug` is `true`.
///
/// Returns the number of registered archive extensions.
pub fn register_file_associations(target_exe: &Path, force_debug: bool) -> Result<usize, String> {
    platform::register_file_associations(target_exe, force_debug)
}

/// Removes SealBox's `HKCU` ProgIDs, `OpenWithProgids` values, `Capabilities`, and
/// `RegisteredApplications` entry, then notifies Explorer via `SHChangeNotify`.
pub fn unregister_file_associations() -> Result<(), String> {
    platform::unregister_file_associations()
}

/// Registers the opt-in SealBox archive cover thumbnail provider (`sealbox_thumb.dll`) strictly
/// under `HKCU\Software\Classes\CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C5448}\InprocServer32` and
/// `HKCU\Software\Classes\.<ext>\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}` for
/// [`THUMBNAIL_EXTENSIONS`], then notifies Explorer via `SHChangeNotify`.
///
/// Enforces Debug overwrite protection against active Release/Portable registrations unless
/// `force_debug` is `true`, and stages `sealbox_thumb.dll` under
/// `%LOCALAPPDATA%\SealBox\shell\v1\sealbox_thumb.dll`.
///
/// Returns the number of registered thumbnail extensions.
pub fn register_thumbnail_provider(target_exe: &Path, force_debug: bool) -> Result<usize, String> {
    platform::register_thumbnail_provider(target_exe, force_debug)
}

/// Unregisters the SealBox archive cover thumbnail provider from `HKCU` (removing per-extension
/// `ShellEx\{e357fccd-...}` entries only when they point to [`SEALBOX_THUMB_CLSID`], plus
/// `CLSID\{A7B4E820-6C91-4D53-9F1E-5345414C5448}`), then notifies Explorer via `SHChangeNotify`.
pub fn unregister_thumbnail_provider() -> Result<(), String> {
    platform::unregister_thumbnail_provider()
}

#[cfg(windows)]
mod platform {
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
        RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

    use super::{
        ASSOCIATED_EXTENSIONS, CAPABILITIES_FILE_ASSOC_KEY, CAPABILITIES_KEY, REGISTERED_APP_NAME,
        REGISTERED_APPLICATIONS_KEY, RegisterShellOptions, SEALBOX_SHELL_CLSID,
        SEALBOX_THUMB_CLSID, SHELL_CLSID_SUBKEY, SHELL_DIR_HANDLER_SUBKEY,
        SHELL_FILE_HANDLER_SUBKEY, SHELL_FOLDER_DRAGDROP_SUBKEY, SHELL_INPROC_SUBKEY,
        SHELL_POINTER_KEY, ShellRegistrationStatus, THUMB_CLSID_SUBKEY, THUMB_INPROC_SUBKEY,
        THUMBNAIL_EXTENSIONS, check_debug_overwrite_guard, check_file_associations_debug_guard,
        current_build_flavor, current_unix_timestamp_string, default_shell_staging_dir,
        find_source_shell_dll, find_source_thumb_dll, format_default_icon, format_open_command,
        friendly_name_for_extension, normalize_registry_path, prog_id_for_extension,
        stage_shell_dll, stage_thumb_dll, thumbnail_shellex_subkey,
    };

    /// RAII guard ensuring an opened/created Win32 `HKEY` handle is always closed on drop.
    pub(super) struct OwnedHKey(HKEY);

    impl OwnedHKey {
        fn raw(&self) -> HKEY {
            self.0
        }
    }

    impl Drop for OwnedHKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned non-predefined handle returned by
                // `RegOpenKeyExW` or `RegCreateKeyExW`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn encode_wide_nul(text: &str) -> Result<Vec<u16>, String> {
        if text.contains('\0') {
            return Err("registry string contains interior NUL character".into());
        }
        Ok(text.encode_utf16().chain(std::iter::once(0)).collect())
    }

    pub(super) fn write_reg_sz(
        root: HKEY,
        subkey: &str,
        value_name: Option<&str>,
        value: &str,
    ) -> Result<(), String> {
        let subkey_w = encode_wide_nul(subkey)?;
        let value_name_w = match value_name {
            Some(name) if !name.is_empty() => Some(encode_wide_nul(name)?),
            _ => None,
        };
        let value_w = encode_wide_nul(value)?;

        let mut raw_key: HKEY = std::ptr::null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `raw_key` is a valid out-pointer.
        let status: WIN32_ERROR = unsafe {
            RegCreateKeyExW(
                root,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut raw_key,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegCreateKeyExW('{subkey}') failed with Win32 error {status}"
            ));
        }
        let key = OwnedHKey(raw_key);

        let byte_len = value_w
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("registry string value too large for '{subkey}'"))?;

        let name_ptr = value_name_w
            .as_ref()
            .map_or(std::ptr::null(), |w| w.as_ptr());

        // SAFETY: `key.raw()` is open with `KEY_WRITE`, `name_ptr` is null or NUL-terminated,
        // and `value_w` holds `byte_len` bytes of NUL-terminated UTF-16 data.
        let set_status: WIN32_ERROR = unsafe {
            RegSetValueExW(
                key.raw(),
                name_ptr,
                0,
                REG_SZ,
                value_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if set_status != ERROR_SUCCESS {
            return Err(format!(
                "RegSetValueExW('{subkey}', '{}') failed with Win32 error {set_status}",
                value_name.unwrap_or("(Default)")
            ));
        }
        Ok(())
    }

    pub(super) fn read_reg_sz(
        root: HKEY,
        subkey: &str,
        value_name: Option<&str>,
    ) -> Result<Option<String>, String> {
        let subkey_w = encode_wide_nul(subkey)?;
        let value_name_w = match value_name {
            Some(name) if !name.is_empty() => Some(encode_wide_nul(name)?),
            _ => None,
        };

        let mut raw_key: HKEY = std::ptr::null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `raw_key` is a valid out-pointer.
        let open_status: WIN32_ERROR =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut raw_key) };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_status != ERROR_SUCCESS {
            return Err(format!(
                "RegOpenKeyExW('{subkey}') failed with Win32 error {open_status}"
            ));
        }
        let key = OwnedHKey(raw_key);

        let name_ptr = value_name_w
            .as_ref()
            .map_or(std::ptr::null(), |w| w.as_ptr());

        let mut val_type: REG_VALUE_TYPE = 0;
        let mut cb_data: u32 = 0;
        // SAFETY: Querying required byte length with null `lpdata`.
        let size_status: WIN32_ERROR = unsafe {
            RegQueryValueExW(
                key.raw(),
                name_ptr,
                std::ptr::null(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut cb_data,
            )
        };
        if size_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if size_status != ERROR_SUCCESS {
            return Err(format!(
                "RegQueryValueExW('{subkey}', '{}') size probe failed with Win32 error {size_status}",
                value_name.unwrap_or("(Default)")
            ));
        }

        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }
        if cb_data == 0 {
            return Ok(Some(String::new()));
        }

        // Bounded retry loop in case the registry value grows between size probe and read.
        for _ in 0..4 {
            let wide_cap = (cb_data as usize).div_ceil(std::mem::size_of::<u16>());
            let mut buf = vec![0u16; wide_cap];
            let mut actual_bytes = u32::try_from(buf.len() * std::mem::size_of::<u16>())
                .map_err(|_| "registry value buffer overflow".to_string())?;

            // SAFETY: `buf` is writable for `actual_bytes` bytes.
            let read_status: WIN32_ERROR = unsafe {
                RegQueryValueExW(
                    key.raw(),
                    name_ptr,
                    std::ptr::null(),
                    &mut val_type,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut actual_bytes,
                )
            };

            if read_status == ERROR_MORE_DATA {
                cb_data = actual_bytes;
                continue;
            }
            if read_status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if read_status != ERROR_SUCCESS {
                return Err(format!(
                    "RegQueryValueExW('{subkey}', '{}') read failed with Win32 error {read_status}",
                    value_name.unwrap_or("(Default)")
                ));
            }
            if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                return Ok(None);
            }

            let unit_len = (actual_bytes as usize) / std::mem::size_of::<u16>();
            buf.truncate(unit_len);
            while buf.last() == Some(&0) {
                buf.pop();
            }
            return Ok(Some(String::from_utf16_lossy(&buf)));
        }

        Err(format!(
            "RegQueryValueExW('{subkey}', '{}') exceeded retry limit due to concurrent modification",
            value_name.unwrap_or("(Default)")
        ))
    }

    pub(super) fn reg_key_exists(root: HKEY, subkey: &str) -> bool {
        let Ok(subkey_w) = encode_wide_nul(subkey) else {
            return false;
        };
        let mut raw_key: HKEY = std::ptr::null_mut();
        // SAFETY: Read-only existence probe; handle is immediately wrapped in `OwnedHKey`.
        let status: WIN32_ERROR =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut raw_key) };
        if status == ERROR_SUCCESS {
            let _guard = OwnedHKey(raw_key);
            true
        } else {
            false
        }
    }

    pub(super) fn delete_reg_tree(root: HKEY, subkey: &str) -> Result<(), String> {
        let subkey_w = encode_wide_nul(subkey)?;
        // SAFETY: `subkey_w` is NUL-terminated UTF-16.
        let status: WIN32_ERROR = unsafe { RegDeleteTreeW(root, subkey_w.as_ptr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!(
                "RegDeleteTreeW('{subkey}') failed with Win32 error {status}"
            ))
        }
    }

    pub(super) fn delete_reg_value(
        root: HKEY,
        subkey: &str,
        value_name: &str,
    ) -> Result<(), String> {
        let subkey_w = encode_wide_nul(subkey)?;
        let value_name_w = encode_wide_nul(value_name)?;

        let mut raw_key: HKEY = std::ptr::null_mut();
        // SAFETY: Opens `subkey` with `KEY_WRITE` solely to delete a single named value.
        let open_status: WIN32_ERROR =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_WRITE, &mut raw_key) };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_status != ERROR_SUCCESS {
            return Err(format!(
                "RegOpenKeyExW('{subkey}') for delete value failed with Win32 error {open_status}"
            ));
        }
        let key = OwnedHKey(raw_key);

        // SAFETY: `key.raw()` is open with `KEY_WRITE` and `value_name_w` is NUL-terminated.
        let del_status: WIN32_ERROR = unsafe { RegDeleteValueW(key.raw(), value_name_w.as_ptr()) };
        if del_status == ERROR_SUCCESS || del_status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!(
                "RegDeleteValueW('{subkey}', '{value_name}') failed with Win32 error {del_status}"
            ))
        }
    }

    fn notify_shell_assoc_changed() {
        // SAFETY: Standard Win32 shell notification with null item pointers for
        // `SHCNE_ASSOCCHANGED` + `SHCNF_IDLIST`.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    fn current_exe_path() -> Result<PathBuf, String> {
        std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable path: {err}"))
    }

    pub(super) fn query_shell_status() -> ShellRegistrationStatus {
        let exe_path = current_exe_path().unwrap_or_default();
        let current_exe = if exe_path.as_os_str().is_empty() {
            String::new()
        } else {
            normalize_registry_path(&exe_path)
        };
        let current_flavor = current_build_flavor(&exe_path).as_str().to_string();

        let target_exe = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("TargetExe"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let build_flavor = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("BuildFlavor"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let menu_style = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("MenuStyle"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let pointer_dll = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("ShellDllPath"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let version = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("Version"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let registered_at = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("RegisteredAt"))
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());

        let inproc_dll = read_reg_sz(HKEY_CURRENT_USER, SHELL_INPROC_SUBKEY, None)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let file_handler = read_reg_sz(HKEY_CURRENT_USER, SHELL_FILE_HANDLER_SUBKEY, None)
            .ok()
            .flatten();
        let dir_handler = read_reg_sz(HKEY_CURRENT_USER, SHELL_DIR_HANDLER_SUBKEY, None)
            .ok()
            .flatten();

        let shell_dll_path = pointer_dll.or_else(|| inproc_dll.clone());
        let target_exe_exists = target_exe
            .as_deref()
            .is_some_and(|p| Path::new(p).is_file());
        let shell_dll_exists = shell_dll_path
            .as_deref()
            .is_some_and(|p| Path::new(p).is_file());

        let handlers_ok = file_handler
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_SHELL_CLSID))
            && dir_handler
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_SHELL_CLSID));

        let registered = target_exe.is_some() && inproc_dll.is_some() && handlers_ok;

        let reg_app_value = read_reg_sz(
            HKEY_CURRENT_USER,
            REGISTERED_APPLICATIONS_KEY,
            Some(REGISTERED_APP_NAME),
        )
        .ok()
        .flatten();
        let associations_registered = reg_app_value
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(CAPABILITIES_KEY))
            && reg_key_exists(HKEY_CURRENT_USER, CAPABILITIES_FILE_ASSOC_KEY);

        let thumb_dll_path = read_reg_sz(HKEY_CURRENT_USER, THUMB_INPROC_SUBKEY, None)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty());
        let thumb_dll_exists = thumb_dll_path
            .as_deref()
            .is_some_and(|p| Path::new(p).is_file());
        let any_thumb_ext_registered = THUMBNAIL_EXTENSIONS.iter().any(|ext| {
            let subkey = thumbnail_shellex_subkey(ext);
            read_reg_sz(HKEY_CURRENT_USER, &subkey, None)
                .ok()
                .flatten()
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_THUMB_CLSID))
        });
        let thumbnails_registered = thumb_dll_path.is_some() && any_thumb_ext_registered;

        // Read-only HKLM probe to detect stale machine-wide COM CLSID registrations.
        let hklm_conflict_detected = reg_key_exists(HKEY_LOCAL_MACHINE, SHELL_CLSID_SUBKEY)
            || reg_key_exists(HKEY_LOCAL_MACHINE, THUMB_CLSID_SUBKEY);

        ShellRegistrationStatus {
            registered,
            target_exe,
            target_exe_exists,
            build_flavor,
            menu_style,
            shell_dll_path,
            shell_dll_exists,
            version,
            registered_at,
            associations_registered,
            thumbnails_registered,
            thumb_dll_path,
            thumb_dll_exists,
            hklm_conflict_detected,
            current_exe,
            current_flavor,
        }
    }

    pub(super) fn register_shell(
        opts: &RegisterShellOptions,
    ) -> Result<ShellRegistrationStatus, String> {
        let current_exe = current_exe_path()?;
        let normalized_exe = normalize_registry_path(&current_exe);
        let flavor = current_build_flavor(&current_exe);

        // 1. Enforce Debug Overwrite Protection before modifying staged files or registry keys.
        let existing = query_shell_status();
        check_debug_overwrite_guard(
            flavor,
            opts.force_debug,
            existing.build_flavor.as_deref(),
            existing.target_exe.as_deref(),
            existing.target_exe_exists,
        )?;

        // 2. Locate and safely stage `sealbox_shell.dll` under `%LOCALAPPDATA%\SealBox\shell\v1`.
        let src_dll = find_source_shell_dll(&current_exe).ok_or_else(|| {
            format!(
                "无法找到 sealbox_shell.dll（已搜索 {} 及其上级构建目录）。请先构建原生 Windows Shell 扩展。\n\
                 Could not locate sealbox_shell.dll next to {} or in ancestor build directories.",
                current_exe.display(),
                current_exe.display(),
            )
        })?;
        let staging_dir = default_shell_staging_dir()?;
        let staged_dll = stage_shell_dll(&src_dll, &staging_dir)?;
        let normalized_dll = normalize_registry_path(&staged_dll);

        // 3. Populate single-pointer key `HKCU\Software\SealBox\Shell` BEFORE exposing COM handlers
        //    so Explorer never observes a partially configured registration.
        let registered_at = current_unix_timestamp_string();
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("TargetExe"),
            &normalized_exe,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("BuildFlavor"),
            flavor.as_str(),
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("MenuStyle"),
            opts.menu_style.as_str(),
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("ShellDllPath"),
            &normalized_dll,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("Version"),
            env!("CARGO_PKG_VERSION"),
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_POINTER_KEY,
            Some("RegisteredAt"),
            &registered_at,
        )?;

        // 4. Register Classic `IContextMenu` COM server strictly under `HKCU\Software\Classes`.
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_CLSID_SUBKEY,
            None,
            "SealBox Shell Extension",
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_INPROC_SUBKEY,
            None,
            &normalized_dll,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_INPROC_SUBKEY,
            Some("ThreadingModel"),
            "Apartment",
        )?;

        // 5. Register context menu handlers on `*` and `Directory` ONLY (never `Folder`
        //    ContextMenuHandlers), plus right-drag handler on `Folder\shellex\DragDropHandlers`.
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_FILE_HANDLER_SUBKEY,
            None,
            SEALBOX_SHELL_CLSID,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_DIR_HANDLER_SUBKEY,
            None,
            SEALBOX_SHELL_CLSID,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            SHELL_FOLDER_DRAGDROP_SUBKEY,
            None,
            SEALBOX_SHELL_CLSID,
        )?;

        // 6. Optional Win10/11 `UserChoice`-compliant file associations and opt-in thumbnails.
        if opts.register_associations {
            register_file_associations_inner(&current_exe, opts.force_debug)?;
        }
        if opts.register_thumbnails {
            register_thumbnail_provider_inner(&current_exe, opts.force_debug)?;
        }

        // 7. Broadcast shell association refresh to Windows Explorer.
        notify_shell_assoc_changed();

        Ok(query_shell_status())
    }

    pub(super) fn unregister_shell(include_associations: bool) -> Result<(), String> {
        // Remove handlers first so Explorer stops instantiating the CLSID immediately.
        delete_reg_tree(HKEY_CURRENT_USER, SHELL_FILE_HANDLER_SUBKEY)?;
        delete_reg_tree(HKEY_CURRENT_USER, SHELL_DIR_HANDLER_SUBKEY)?;
        delete_reg_tree(HKEY_CURRENT_USER, SHELL_FOLDER_DRAGDROP_SUBKEY)?;
        delete_reg_tree(HKEY_CURRENT_USER, SHELL_CLSID_SUBKEY)?;
        delete_reg_tree(HKEY_CURRENT_USER, SHELL_POINTER_KEY)?;

        if include_associations {
            unregister_file_associations_inner()?;
        }

        notify_shell_assoc_changed();
        Ok(())
    }

    pub(super) fn register_file_associations(
        target_exe: &Path,
        force_debug: bool,
    ) -> Result<usize, String> {
        let count = register_file_associations_inner(target_exe, force_debug)?;
        notify_shell_assoc_changed();
        Ok(count)
    }

    fn register_file_associations_inner(
        target_exe: &Path,
        force_debug: bool,
    ) -> Result<usize, String> {
        if target_exe.as_os_str().is_empty() {
            return Err("cannot register file associations for empty executable path".into());
        }

        let existing = query_shell_status();
        check_file_associations_debug_guard(target_exe, force_debug, &existing)?;

        let default_icon = format_default_icon(target_exe);
        let open_command = format_open_command(target_exe);

        write_reg_sz(
            HKEY_CURRENT_USER,
            CAPABILITIES_KEY,
            Some("ApplicationName"),
            "SealBox",
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            CAPABILITIES_KEY,
            Some("ApplicationDescription"),
            "Lightweight native archive manager",
        )?;

        for &ext in ASSOCIATED_EXTENSIONS {
            let prog_id = prog_id_for_extension(ext);
            let prog_id_key = format!(r"Software\Classes\{prog_id}");
            let icon_key = format!(r"{prog_id_key}\DefaultIcon");
            let open_cmd_key = format!(r"{prog_id_key}\shell\open\command");
            let open_with_key = format!(r"Software\Classes\{ext}\OpenWithProgids");

            write_reg_sz(
                HKEY_CURRENT_USER,
                &prog_id_key,
                None,
                &friendly_name_for_extension(ext),
            )?;
            write_reg_sz(HKEY_CURRENT_USER, &icon_key, None, &default_icon)?;
            write_reg_sz(HKEY_CURRENT_USER, &open_cmd_key, None, &open_command)?;
            write_reg_sz(HKEY_CURRENT_USER, &open_with_key, Some(&prog_id), "")?;
            write_reg_sz(
                HKEY_CURRENT_USER,
                CAPABILITIES_FILE_ASSOC_KEY,
                Some(ext),
                &prog_id,
            )?;
        }

        write_reg_sz(
            HKEY_CURRENT_USER,
            REGISTERED_APPLICATIONS_KEY,
            Some(REGISTERED_APP_NAME),
            CAPABILITIES_KEY,
        )?;

        Ok(ASSOCIATED_EXTENSIONS.len())
    }

    pub(super) fn unregister_file_associations() -> Result<(), String> {
        unregister_file_associations_inner()?;
        notify_shell_assoc_changed();
        Ok(())
    }

    fn unregister_file_associations_inner() -> Result<(), String> {
        delete_reg_value(
            HKEY_CURRENT_USER,
            REGISTERED_APPLICATIONS_KEY,
            REGISTERED_APP_NAME,
        )?;
        delete_reg_tree(HKEY_CURRENT_USER, CAPABILITIES_KEY)?;

        for &ext in ASSOCIATED_EXTENSIONS {
            let prog_id = prog_id_for_extension(ext);
            let open_with_key = format!(r"Software\Classes\{ext}\OpenWithProgids");
            let prog_id_key = format!(r"Software\Classes\{prog_id}");

            // Remove ONLY SealBox's value under `OpenWithProgids` so sibling apps remain intact.
            delete_reg_value(HKEY_CURRENT_USER, &open_with_key, &prog_id)?;
            delete_reg_tree(HKEY_CURRENT_USER, &prog_id_key)?;
        }

        Ok(())
    }

    pub(super) fn register_thumbnail_provider(
        target_exe: &Path,
        force_debug: bool,
    ) -> Result<usize, String> {
        let count = register_thumbnail_provider_inner(target_exe, force_debug)?;
        notify_shell_assoc_changed();
        Ok(count)
    }

    fn register_thumbnail_provider_inner(
        target_exe: &Path,
        force_debug: bool,
    ) -> Result<usize, String> {
        if target_exe.as_os_str().is_empty() {
            return Err("cannot register thumbnail provider for empty executable path".into());
        }

        let existing = query_shell_status();
        check_file_associations_debug_guard(target_exe, force_debug, &existing)?;

        let src_dll = find_source_thumb_dll(target_exe).ok_or_else(|| {
            format!(
                "无法找到 sealbox_thumb.dll（已搜索 {} 及其上级构建目录）。请先构建原生 Windows Shell 扩展。\n\
                 Could not locate sealbox_thumb.dll next to {} or in ancestor build directories.",
                target_exe.display(),
                target_exe.display(),
            )
        })?;
        let staging_dir = default_shell_staging_dir()?;
        let staged_dll = stage_thumb_dll(&src_dll, &staging_dir)?;
        let normalized_dll = normalize_registry_path(&staged_dll);

        // Register COM thumbnail provider strictly under `HKCU\Software\Classes` (process-isolated
        // in `dllhost.exe` by default).
        write_reg_sz(
            HKEY_CURRENT_USER,
            THUMB_CLSID_SUBKEY,
            None,
            "SealBox Archive Thumbnail Provider",
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            THUMB_INPROC_SUBKEY,
            None,
            &normalized_dll,
        )?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            THUMB_INPROC_SUBKEY,
            Some("ThreadingModel"),
            "Apartment",
        )?;

        for &ext in THUMBNAIL_EXTENSIONS {
            let shellex_key = thumbnail_shellex_subkey(ext);
            write_reg_sz(
                HKEY_CURRENT_USER,
                &shellex_key,
                None,
                SEALBOX_THUMB_CLSID,
            )?;
        }

        Ok(THUMBNAIL_EXTENSIONS.len())
    }

    pub(super) fn unregister_thumbnail_provider() -> Result<(), String> {
        for &ext in THUMBNAIL_EXTENSIONS {
            let shellex_key = thumbnail_shellex_subkey(ext);
            let current = read_reg_sz(HKEY_CURRENT_USER, &shellex_key, None)?;
            if current
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_THUMB_CLSID))
            {
                delete_reg_tree(HKEY_CURRENT_USER, &shellex_key)?;
            }
        }

        delete_reg_tree(HKEY_CURRENT_USER, THUMB_CLSID_SUBKEY)?;
        notify_shell_assoc_changed();
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;

    use super::{
        RegisterShellOptions, ShellRegistrationStatus, current_build_flavor,
        normalize_registry_path,
    };

    const UNSUPPORTED_MSG: &str = "Windows Shell registration is only supported on Windows";

    pub(super) fn query_shell_status() -> ShellRegistrationStatus {
        let exe_path = std::env::current_exe().unwrap_or_default();
        let current_exe = if exe_path.as_os_str().is_empty() {
            String::new()
        } else {
            normalize_registry_path(&exe_path)
        };
        let current_flavor = current_build_flavor(&exe_path).as_str().to_string();

        ShellRegistrationStatus {
            registered: false,
            target_exe: None,
            target_exe_exists: false,
            build_flavor: None,
            menu_style: None,
            shell_dll_path: None,
            shell_dll_exists: false,
            version: None,
            registered_at: None,
            associations_registered: false,
            thumbnails_registered: false,
            thumb_dll_path: None,
            thumb_dll_exists: false,
            hklm_conflict_detected: false,
            current_exe,
            current_flavor,
        }
    }

    pub(super) fn register_shell(
        _opts: &RegisterShellOptions,
    ) -> Result<ShellRegistrationStatus, String> {
        Err(UNSUPPORTED_MSG.into())
    }

    pub(super) fn unregister_shell(_include_associations: bool) -> Result<(), String> {
        Err(UNSUPPORTED_MSG.into())
    }

    pub(super) fn register_file_associations(
        _target_exe: &Path,
        _force_debug: bool,
    ) -> Result<usize, String> {
        Err(UNSUPPORTED_MSG.into())
    }

    pub(super) fn unregister_file_associations() -> Result<(), String> {
        Err(UNSUPPORTED_MSG.into())
    }

    pub(super) fn register_thumbnail_provider(
        _target_exe: &Path,
        _force_debug: bool,
    ) -> Result<usize, String> {
        Err(UNSUPPORTED_MSG.into())
    }

    pub(super) fn unregister_thumbnail_provider() -> Result<(), String> {
        Err(UNSUPPORTED_MSG.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "sealbox-shell-reg-{label}-{}-{nanos:x}-{seq}",
                std::process::id()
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

    #[test]
    fn build_flavor_and_menu_style_roundtrip() {
        for (variant, expected) in [
            (BuildFlavor::Debug, "debug"),
            (BuildFlavor::Release, "release"),
            (BuildFlavor::Portable, "portable"),
        ] {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
            assert_eq!(BuildFlavor::parse(expected), Some(variant));
            assert_eq!(
                BuildFlavor::parse(&format!("  {}  ", expected.to_ascii_uppercase())),
                Some(variant)
            );
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(serde_json::from_str::<BuildFlavor>(&json).unwrap(), variant);
        }
        assert_eq!(BuildFlavor::parse(""), None);
        assert_eq!(BuildFlavor::parse("nightly"), None);

        assert_eq!(MenuStyle::default(), MenuStyle::Cascaded);
        for (variant, expected) in [(MenuStyle::Cascaded, "cascaded"), (MenuStyle::Flat, "flat")] {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
            assert_eq!(MenuStyle::parse(expected), Some(variant));
            assert_eq!(
                MenuStyle::parse(&format!(" {} ", expected.to_ascii_uppercase())),
                Some(variant)
            );
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(serde_json::from_str::<MenuStyle>(&json).unwrap(), variant);
        }
        assert_eq!(MenuStyle::parse("compact"), None);
    }

    #[test]
    fn current_build_flavor_detects_portable_markers_and_rejects_dir_or_symlink() {
        let sandbox = TempDirGuard::new("flavor");

        let plain_dir = sandbox.path().join("plain");
        fs::create_dir_all(&plain_dir).unwrap();
        let plain_exe = plain_dir.join("sealbox-desktop.exe");
        let expected_non_portable = if cfg!(debug_assertions) {
            BuildFlavor::Debug
        } else {
            BuildFlavor::Release
        };
        assert_eq!(current_build_flavor(&plain_exe), expected_non_portable);

        // Directory named `portable.flag` must NOT activate Portable flavor.
        let dir_marker_dir = sandbox.path().join("dir-marker");
        fs::create_dir_all(dir_marker_dir.join("portable.flag")).unwrap();
        assert_eq!(
            current_build_flavor(&dir_marker_dir.join("sealbox-desktop.exe")),
            expected_non_portable,
            "directory named portable.flag must not activate Portable flavor"
        );

        // Symlinked `portable.flag` must NOT activate Portable flavor.
        let symlink_marker_dir = sandbox.path().join("symlink-marker");
        fs::create_dir_all(&symlink_marker_dir).unwrap();
        let outside_target = sandbox.path().join("outside-flag.txt");
        fs::write(&outside_target, b"").unwrap();
        let symlink_flag = symlink_marker_dir.join("portable.flag");
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&outside_target, &symlink_flag).is_ok();
        #[cfg(windows)]
        let symlink_created =
            std::os::windows::fs::symlink_file(&outside_target, &symlink_flag).is_ok();
        if symlink_created {
            assert_eq!(
                current_build_flavor(&symlink_marker_dir.join("sealbox-desktop.exe")),
                expected_non_portable,
                "symlinked portable.flag must not activate Portable flavor"
            );
        }

        let portable_flag_dir = sandbox.path().join("portable-flag");
        fs::create_dir_all(&portable_flag_dir).unwrap();
        fs::write(portable_flag_dir.join("portable.flag"), b"").unwrap();
        assert_eq!(
            current_build_flavor(&portable_flag_dir.join("sealbox-desktop.exe")),
            BuildFlavor::Portable
        );

        let portable_dot_dir = sandbox.path().join("portable-dot");
        fs::create_dir_all(&portable_dot_dir).unwrap();
        fs::write(portable_dot_dir.join("sealbox.portable"), b"").unwrap();
        assert_eq!(
            current_build_flavor(&portable_dot_dir.join("sealbox-desktop.exe")),
            BuildFlavor::Portable
        );
    }

    #[test]
    fn file_associations_debug_guard_blocks_debug_unless_forced_or_portable() {
        let sandbox = TempDirGuard::new("assoc-guard");
        let existing_release = ShellRegistrationStatus {
            registered: true,
            target_exe: Some(r"C:\Program Files\SealBox\sealbox-desktop.exe".to_string()),
            target_exe_exists: true,
            build_flavor: Some("release".to_string()),
            menu_style: Some("cascaded".to_string()),
            shell_dll_path: None,
            shell_dll_exists: false,
            version: None,
            registered_at: None,
            associations_registered: true,
            thumbnails_registered: false,
            thumb_dll_path: None,
            thumb_dll_exists: false,
            hklm_conflict_detected: false,
            current_exe: String::new(),
            current_flavor: "debug".to_string(),
        };

        let plain_dir = sandbox.path().join("plain");
        fs::create_dir_all(&plain_dir).unwrap();
        let plain_exe = plain_dir.join("sealbox-desktop.exe");

        if cfg!(debug_assertions) {
            let err = check_file_associations_debug_guard(&plain_exe, false, &existing_release)
                .expect_err("Debug build must refuse overwriting active release associations");
            assert!(err.contains("--force-debug"));
            assert!(
                check_file_associations_debug_guard(&plain_exe, true, &existing_release).is_ok()
            );
        } else {
            assert!(
                check_file_associations_debug_guard(&plain_exe, false, &existing_release).is_ok()
            );
        }

        let portable_dir = sandbox.path().join("portable");
        fs::create_dir_all(&portable_dir).unwrap();
        fs::write(portable_dir.join("portable.flag"), b"").unwrap();
        let portable_exe = portable_dir.join("sealbox-desktop.exe");
        assert!(
            check_file_associations_debug_guard(&portable_exe, false, &existing_release).is_ok()
        );
    }

    #[test]
    fn debug_overwrite_guard_protects_active_release_and_portable() {
        // Active Release + Debug without --force-debug => blocked with clear guidance.
        let err = check_debug_overwrite_guard(
            BuildFlavor::Debug,
            false,
            Some("release"),
            Some(r"C:\Program Files\SealBox\sealbox-desktop.exe"),
            true,
        )
        .expect_err("debug must refuse overwriting active release");
        assert!(err.contains("--force-debug"));
        assert!(err.contains("release"));

        // Active Portable + Debug without --force-debug => blocked.
        let err = check_debug_overwrite_guard(
            BuildFlavor::Debug,
            false,
            Some("PORTABLE"),
            Some(r"D:\Tools\SealBox\sealbox-desktop.exe"),
            true,
        )
        .expect_err("debug must refuse overwriting active portable");
        assert!(err.contains("--force-debug"));
        assert!(err.contains("portable"));

        // Explicit --force-debug overrides the guard.
        assert!(
            check_debug_overwrite_guard(
                BuildFlavor::Debug,
                true,
                Some("release"),
                Some(r"C:\Program Files\SealBox\sealbox-desktop.exe"),
                true,
            )
            .is_ok()
        );

        // Stale registration (TargetExe missing on disk) does not block Debug.
        assert!(
            check_debug_overwrite_guard(
                BuildFlavor::Debug,
                false,
                Some("release"),
                Some(r"C:\Deleted\sealbox-desktop.exe"),
                false,
            )
            .is_ok()
        );

        // Debug overwriting Debug, or Release/Portable overwriting anything => allowed.
        assert!(
            check_debug_overwrite_guard(
                BuildFlavor::Debug,
                false,
                Some("debug"),
                Some(r"E:\repo\target\debug\sealbox-desktop.exe"),
                true,
            )
            .is_ok()
        );
        assert!(
            check_debug_overwrite_guard(
                BuildFlavor::Release,
                false,
                Some("portable"),
                Some(r"D:\SealBox\sealbox-desktop.exe"),
                true,
            )
            .is_ok()
        );
        assert!(
            check_debug_overwrite_guard(
                BuildFlavor::Portable,
                false,
                Some("release"),
                Some(r"C:\SealBox\sealbox-desktop.exe"),
                true,
            )
            .is_ok()
        );
        assert!(check_debug_overwrite_guard(BuildFlavor::Debug, false, None, None, false).is_ok());
    }

    #[test]
    fn find_source_shell_dll_checks_sibling_and_cargo_workspace_ancestors() {
        let sandbox = TempDirGuard::new("find-dll");
        let exe_dir = sandbox.path().join("target").join("debug");
        fs::create_dir_all(&exe_dir).unwrap();
        let exe_path = exe_dir.join("sealbox-desktop.exe");

        // Nothing present yet.
        assert_eq!(find_source_shell_dll(&exe_path), None);

        // Fallback 3: `<ancestor>/build/native/win-x64/sealbox_shell.dll` MUST be ignored
        // when the ancestor does NOT have `Cargo.toml` (prevents arbitrary ancestor hijacking).
        let native_dll = sandbox
            .path()
            .join("build")
            .join("native")
            .join("win-x64")
            .join(SHELL_DLL_FILENAME);
        fs::create_dir_all(native_dll.parent().unwrap()).unwrap();
        fs::write(&native_dll, b"native").unwrap();
        assert_eq!(
            find_source_shell_dll(&exe_path),
            None,
            "ancestor without Cargo.toml must be skipped"
        );

        // Once the workspace root contains `Cargo.toml`, ancestor build candidates are discovered.
        fs::write(sandbox.path().join("Cargo.toml"), b"[workspace]\n").unwrap();
        assert_eq!(find_source_shell_dll(&exe_path), Some(native_dll.clone()));

        // Fallback 2: `<ancestor>/build/windows-shell/sealbox_shell.dll` takes precedence.
        let flat_shell_dll = sandbox
            .path()
            .join("build")
            .join("windows-shell")
            .join(SHELL_DLL_FILENAME);
        fs::create_dir_all(flat_shell_dll.parent().unwrap()).unwrap();
        fs::write(&flat_shell_dll, b"flat").unwrap();
        assert_eq!(
            find_source_shell_dll(&exe_path),
            Some(flat_shell_dll.clone())
        );

        // Fallback 1: `<ancestor>/build/windows-shell/Release/sealbox_shell.dll` wins over flat.
        let release_shell_dll = sandbox
            .path()
            .join("build")
            .join("windows-shell")
            .join("Release")
            .join(SHELL_DLL_FILENAME);
        fs::create_dir_all(release_shell_dll.parent().unwrap()).unwrap();
        fs::write(&release_shell_dll, b"release").unwrap();
        assert_eq!(
            find_source_shell_dll(&exe_path),
            Some(release_shell_dll.clone())
        );

        // Direct sibling `<exe_dir>/sealbox_shell.dll` has highest priority.
        let sibling_dll = exe_dir.join(SHELL_DLL_FILENAME);
        fs::write(&sibling_dll, b"sibling").unwrap();
        assert_eq!(find_source_shell_dll(&exe_path), Some(sibling_dll));
    }

    #[test]
    fn stage_shell_dll_copies_skips_identical_and_cleans_leftovers() {
        let sandbox = TempDirGuard::new("stage");
        let src_dir = sandbox.path().join("src");
        let staging_dir = sandbox.path().join("staging").join("v1");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();

        let stale_old = staging_dir.join("sealbox_shell.old.9999_0.dll");
        fs::write(&stale_old, b"stale-old-dll").unwrap();

        let src_dll = src_dir.join(SHELL_DLL_FILENAME);
        fs::write(&src_dll, b"sealbox-shell-v1-payload").unwrap();

        let staged = stage_shell_dll(&src_dll, &staging_dir).expect("initial stage must succeed");
        assert_eq!(staged, staging_dir.join(SHELL_DLL_FILENAME));
        assert_eq!(fs::read(&staged).unwrap(), b"sealbox-shell-v1-payload");
        assert!(
            !stale_old.exists(),
            "leftover sealbox_shell.old.*.dll must be cleaned up"
        );

        // Identical source bytes must skip copy (also verifies files_identical).
        assert!(files_identical(&src_dll, &staged).unwrap());
        let staged_again =
            stage_shell_dll(&src_dll, &staging_dir).expect("identical re-stage must succeed");
        assert_eq!(staged_again, staged);
        assert_eq!(
            fs::read(&staged_again).unwrap(),
            b"sealbox-shell-v1-payload"
        );

        // Updated payload replaces staged DLL cleanly.
        fs::write(&src_dll, b"sealbox-shell-v2-updated-payload").unwrap();
        assert!(!files_identical(&src_dll, &staged).unwrap());
        let staged_v2 = stage_shell_dll(&src_dll, &staging_dir).expect("update stage must succeed");
        assert_eq!(
            fs::read(&staged_v2).unwrap(),
            b"sealbox-shell-v2-updated-payload"
        );
    }

    #[cfg(windows)]
    #[test]
    fn stage_shell_dll_rotates_locked_dll_on_sharing_violation() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;

        let sandbox = TempDirGuard::new("stage-locked");
        let src_dir = sandbox.path().join("src");
        let staging_dir = sandbox.path().join("staging");
        fs::create_dir_all(&src_dir).unwrap();

        let src_dll = src_dir.join(SHELL_DLL_FILENAME);
        fs::write(&src_dll, b"version-1-dll").unwrap();
        let staged = stage_shell_dll(&src_dll, &staging_dir).expect("initial stage");

        // Simulate Windows Explorer holding the loaded DLL with READ + DELETE share (no WRITE).
        let locked_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(&staged)
            .expect("open staged DLL with loader-like share flags");

        fs::write(&src_dll, b"version-2-dll-longer").unwrap();
        let staged_v2 =
            stage_shell_dll(&src_dll, &staging_dir).expect("rename-fallback stage must succeed");
        assert_eq!(fs::read(&staged_v2).unwrap(), b"version-2-dll-longer");

        let old_files: Vec<_> = fs::read_dir(&staging_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("sealbox_shell.old.") && n.ends_with(".dll"))
            })
            .collect();
        assert_eq!(
            old_files.len(),
            1,
            "rotated .old. DLL must exist while locked"
        );

        // Release lock and re-stage: leftover `.old.` DLL is now swept cleanly.
        drop(locked_handle);
        let _ = stage_shell_dll(&src_dll, &staging_dir).expect("cleanup pass must succeed");
        let remaining_old: Vec<_> = fs::read_dir(&staging_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("sealbox_shell.old.") && n.ends_with(".dll"))
            })
            .collect();
        assert!(
            remaining_old.is_empty(),
            "unlocked .old. DLL should be swept on next stage"
        );
    }

    #[test]
    fn format_open_command_icon_prog_id_and_staging_dir() {
        let exe = Path::new(r"\\?\C:\Program Files\SealBox\sealbox-desktop.exe");
        assert_eq!(
            format_open_command(exe),
            r#""C:\Program Files\SealBox\sealbox-desktop.exe" --open -- "%1""#
        );
        assert_eq!(
            format_default_icon(exe),
            r#""C:\Program Files\SealBox\sealbox-desktop.exe",0"#
        );

        let unc_exe = Path::new(r"\\?\UNC\fileserver\share\sealbox-desktop.exe");
        assert_eq!(
            format_open_command(unc_exe),
            r#""\\fileserver\share\sealbox-desktop.exe" --open -- "%1""#
        );

        assert_eq!(prog_id_for_extension(".7z"), "SealBox.Archive.7z");
        assert_eq!(prog_id_for_extension(".TAR"), "SealBox.Archive.tar");
        assert_eq!(prog_id_for_extension(".001"), "SealBox.Archive.001");
        assert_eq!(friendly_name_for_extension(".zst"), "SealBox ZST Archive");

        assert!(ASSOCIATED_EXTENSIONS.contains(&".7z"));
        assert!(ASSOCIATED_EXTENSIONS.contains(&".zip"));
        assert!(ASSOCIATED_EXTENSIONS.contains(&".001"));
        assert!(ASSOCIATED_EXTENSIONS.iter().all(|ext| ext.starts_with('.')));

        assert_eq!(
            resolve_shell_staging_dir(
                Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
                Some(OsString::from(r"C:\Users\Alice")),
            )
            .unwrap(),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("SealBox")
                .join("shell")
                .join("v1")
        );
        assert_eq!(
            resolve_shell_staging_dir(
                Some(OsString::new()),
                Some(OsString::from(r"C:\Users\Alice")),
            )
            .unwrap(),
            PathBuf::from(r"C:\Users\Alice")
                .join("AppData")
                .join("Local")
                .join("SealBox")
                .join("shell")
                .join("v1")
        );
        assert!(resolve_shell_staging_dir(None, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn registry_primitives_roundtrip_under_isolated_hkcu_key() {
        use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

        struct TestRegKeyGuard {
            subkey: String,
        }

        impl Drop for TestRegKeyGuard {
            fn drop(&mut self) {
                let _ = platform::delete_reg_tree(HKEY_CURRENT_USER, &self.subkey);
            }
        }

        let root_subkey = format!(r"Software\SealBox_UnitTest_{}", std::process::id());
        let nested_subkey = format!(r"{root_subkey}\Nested\Child");
        let _guard = TestRegKeyGuard {
            subkey: root_subkey.clone(),
        };

        // Start clean even if an aborted prior process with the same PID left anything behind.
        platform::delete_reg_tree(HKEY_CURRENT_USER, &root_subkey).unwrap();
        assert!(!platform::reg_key_exists(HKEY_CURRENT_USER, &root_subkey));
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &root_subkey, Some("Missing")).unwrap(),
            None
        );

        // Write `(Default)`, Unicode, and empty-string `REG_SZ` values.
        platform::write_reg_sz(HKEY_CURRENT_USER, &nested_subkey, None, "默认名称 SealBox")
            .unwrap();
        platform::write_reg_sz(
            HKEY_CURRENT_USER,
            &nested_subkey,
            Some("TargetExe"),
            r"C:\SealBox\sealbox-desktop.exe",
        )
        .unwrap();
        platform::write_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("EmptyMarker"), "").unwrap();

        assert!(platform::reg_key_exists(HKEY_CURRENT_USER, &root_subkey));
        assert!(platform::reg_key_exists(HKEY_CURRENT_USER, &nested_subkey));
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, None).unwrap(),
            Some("默认名称 SealBox".to_string())
        );
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("TargetExe")).unwrap(),
            Some(r"C:\SealBox\sealbox-desktop.exe".to_string())
        );
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("EmptyMarker")).unwrap(),
            Some(String::new())
        );

        // Overwrite existing value cleanly.
        platform::write_reg_sz(
            HKEY_CURRENT_USER,
            &nested_subkey,
            Some("TargetExe"),
            r"D:\Updated\sealbox-desktop.exe",
        )
        .unwrap();
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("TargetExe")).unwrap(),
            Some(r"D:\Updated\sealbox-desktop.exe".to_string())
        );

        // Deleting a single value preserves siblings and is idempotent.
        platform::delete_reg_value(HKEY_CURRENT_USER, &nested_subkey, "EmptyMarker").unwrap();
        platform::delete_reg_value(HKEY_CURRENT_USER, &nested_subkey, "EmptyMarker").unwrap();
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("EmptyMarker")).unwrap(),
            None
        );
        assert_eq!(
            platform::read_reg_sz(HKEY_CURRENT_USER, &nested_subkey, Some("TargetExe")).unwrap(),
            Some(r"D:\Updated\sealbox-desktop.exe".to_string())
        );

        // Deleting the root tree cleans up nested keys and is idempotent.
        platform::delete_reg_tree(HKEY_CURRENT_USER, &root_subkey).unwrap();
        platform::delete_reg_tree(HKEY_CURRENT_USER, &root_subkey).unwrap();
        assert!(!platform::reg_key_exists(HKEY_CURRENT_USER, &root_subkey));
        assert!(!platform::reg_key_exists(HKEY_CURRENT_USER, &nested_subkey));
    }

    #[test]
    fn thumbnail_constants_options_and_shellex_subkey_invariants() {
        assert_eq!(
            SEALBOX_THUMB_CLSID,
            "{A7B4E820-6C91-4D53-9F1E-5345414C5448}"
        );
        assert_ne!(SEALBOX_THUMB_CLSID, SEALBOX_SHELL_CLSID);
        assert_eq!(THUMB_DLL_FILENAME, "sealbox_thumb.dll");
        assert_eq!(
            THUMBNAIL_HANDLER_GUID,
            "{e357fccd-a995-4576-b01f-234630154e96}"
        );
        assert_eq!(
            THUMBNAIL_EXTENSIONS,
            &[".cbz", ".cb7", ".cbr", ".zip", ".7z", ".rar"]
        );
        assert!(THUMBNAIL_EXTENSIONS.iter().all(|ext| ext.starts_with('.')));

        // Thumbnail provider registration MUST be strictly opt-in by default.
        let default_opts = RegisterShellOptions::default();
        assert!(!default_opts.register_thumbnails);
        assert!(!default_opts.register_associations);
        assert!(!default_opts.force_debug);

        assert_eq!(
            thumbnail_shellex_subkey(".cbz"),
            r"Software\Classes\.cbz\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}"
        );
        assert_eq!(
            thumbnail_shellex_subkey("CB7"),
            r"Software\Classes\.cb7\ShellEx\{e357fccd-a995-4576-b01f-234630154e96}"
        );

        let status = ShellRegistrationStatus {
            registered: true,
            target_exe: Some(r"C:\SealBox\sealbox-desktop.exe".to_string()),
            target_exe_exists: true,
            build_flavor: Some("portable".to_string()),
            menu_style: Some("cascaded".to_string()),
            shell_dll_path: Some(r"C:\Local\SealBox\shell\v1\sealbox_shell.dll".to_string()),
            shell_dll_exists: true,
            version: Some("0.1.0".to_string()),
            registered_at: Some("1700000000".to_string()),
            associations_registered: true,
            thumbnails_registered: true,
            thumb_dll_path: Some(r"C:\Local\SealBox\shell\v1\sealbox_thumb.dll".to_string()),
            thumb_dll_exists: true,
            hklm_conflict_detected: false,
            current_exe: r"C:\SealBox\sealbox-desktop.exe".to_string(),
            current_flavor: "portable".to_string(),
        };
        let json = serde_json::to_string(&status).unwrap();
        let parsed: ShellRegistrationStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, status);
    }

    #[test]
    fn find_and_stage_thumb_dll_isolated_from_shell_dll() {
        let sandbox = TempDirGuard::new("thumb-dll");
        let exe_dir = sandbox.path().join("target").join("debug");
        fs::create_dir_all(&exe_dir).unwrap();
        let exe_path = exe_dir.join("sealbox-desktop.exe");

        // Without Cargo.toml, ancestor build candidate is ignored.
        let release_thumb = sandbox
            .path()
            .join("build")
            .join("windows-shell")
            .join("Release")
            .join(THUMB_DLL_FILENAME);
        fs::create_dir_all(release_thumb.parent().unwrap()).unwrap();
        fs::write(&release_thumb, b"thumb-v1").unwrap();
        assert_eq!(find_source_thumb_dll(&exe_path), None);

        // With Cargo.toml, workspace ancestor candidate is discovered.
        fs::write(sandbox.path().join("Cargo.toml"), b"[workspace]\n").unwrap();
        assert_eq!(
            find_source_thumb_dll(&exe_path),
            Some(release_thumb.clone())
        );

        // Direct sibling next to exe takes highest priority.
        let sibling_thumb = exe_dir.join(THUMB_DLL_FILENAME);
        fs::write(&sibling_thumb, b"thumb-sibling").unwrap();
        assert_eq!(find_source_thumb_dll(&exe_path), Some(sibling_thumb.clone()));

        // Staging thumb DLL cleans only `sealbox_thumb.old.*.dll` and preserves `sealbox_shell.*`.
        let staging_dir = sandbox.path().join("SealBox").join("shell").join("v1");
        fs::create_dir_all(&staging_dir).unwrap();
        let existing_shell = staging_dir.join(SHELL_DLL_FILENAME);
        let stale_shell_old = staging_dir.join("sealbox_shell.old.1_0.dll");
        let stale_thumb_old = staging_dir.join("sealbox_thumb.old.1_0.dll");
        fs::write(&existing_shell, b"shell-active").unwrap();
        fs::write(&stale_shell_old, b"shell-old").unwrap();
        fs::write(&stale_thumb_old, b"thumb-old").unwrap();

        let staged = stage_thumb_dll(&sibling_thumb, &staging_dir).expect("stage thumb dll");
        assert_eq!(staged, staging_dir.join(THUMB_DLL_FILENAME));
        assert_eq!(fs::read(&staged).unwrap(), b"thumb-sibling");
        assert!(
            !stale_thumb_old.exists(),
            "stale sealbox_thumb.old.*.dll must be cleaned up"
        );
        assert!(
            existing_shell.exists() && stale_shell_old.exists(),
            "staging thumb DLL must not disturb sealbox_shell DLLs"
        );

        // Identical re-stage is a safe no-op; updated payload replaces staged DLL.
        let staged_again =
            stage_thumb_dll(&sibling_thumb, &staging_dir).expect("identical thumb re-stage");
        assert_eq!(staged_again, staged);

        fs::write(&sibling_thumb, b"thumb-sibling-v2").unwrap();
        let staged_v2 = stage_thumb_dll(&sibling_thumb, &staging_dir).expect("updated thumb stage");
        assert_eq!(fs::read(&staged_v2).unwrap(), b"thumb-sibling-v2");
    }

    #[cfg(windows)]
    #[test]
    fn stage_thumb_dll_rotates_locked_dll_on_sharing_violation() {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;

        let sandbox = TempDirGuard::new("thumb-stage-locked");
        let src_dir = sandbox.path().join("src");
        let staging_dir = sandbox.path().join("SealBox").join("shell").join("v1");
        fs::create_dir_all(&src_dir).unwrap();

        let src_dll = src_dir.join(THUMB_DLL_FILENAME);
        fs::write(&src_dll, b"thumb-v1").unwrap();
        let staged = stage_thumb_dll(&src_dll, &staging_dir).expect("initial thumb stage");

        let locked_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(&staged)
            .expect("open staged thumb DLL with loader-like share flags");

        fs::write(&src_dll, b"thumb-v2-longer").unwrap();
        let staged_v2 =
            stage_thumb_dll(&src_dll, &staging_dir).expect("thumb rename-fallback must succeed");
        assert_eq!(fs::read(&staged_v2).unwrap(), b"thumb-v2-longer");

        let old_files: Vec<_> = fs::read_dir(&staging_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("sealbox_thumb.old.") && n.ends_with(".dll"))
            })
            .collect();
        assert_eq!(old_files.len(), 1, "rotated thumb .old. DLL must exist");

        drop(locked_handle);
        let _ = stage_thumb_dll(&src_dll, &staging_dir).expect("thumb cleanup pass");
        let remaining_old: Vec<_> = fs::read_dir(&staging_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("sealbox_thumb.old.") && n.ends_with(".dll"))
            })
            .collect();
        assert!(
            remaining_old.is_empty(),
            "unlocked thumb .old. DLL should be swept on next stage"
        );
    }
}
