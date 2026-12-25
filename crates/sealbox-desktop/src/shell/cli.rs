//! Command-line argument parser, response-file reader, and path derivation helpers
//! for Windows Shell / OS file-manager integration in `sealbox-desktop`.
//!
//! Designed to be strictly zero-UI and zero-extra-dependency (`std` + `sealbox-sdk`).

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use sealbox_sdk::{
    derive_archive_stem, open_regular_file_read_no_follow, reject_if_symlink_or_reparse,
};

/// Maximum permitted size for a `--list-file` selection response file (16 MiB).
pub const MAX_LIST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Required filename prefix inside `std::env::temp_dir()` before `--delete-list-file`
/// is allowed to remove a response file.
pub const TEMP_LIST_FILE_PREFIX: &str = "sealbox_sel_";

/// Maximum numeric collision suffix tried by [`derive_quick_archive_path`].
const MAX_QUICK_ARCHIVE_COLLISIONS: u32 = 9_999;

/// Action requested when launching `sealbox-desktop` from Explorer or the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellAction {
    /// Open archives in the full workspace (default when plain paths or `--open` are passed).
    Open,
    /// Smart extract archives into their parent folder (`--smart-extract`).
    SmartExtract,
    /// Extract archives directly into their parent folder (`--extract-here`).
    ExtractHere,
    /// Extract each archive into a derived subfolder (`--extract-to-folder`).
    ExtractToFolder,
    /// Open the interactive extraction dialog (`--extract-dialog`).
    ExtractDialog,
    /// Open the interactive compression dialog (`--compress-dialog`).
    CompressDialog,
    /// Immediately compress selected inputs to a sibling `.7z` archive (`--quick-compress-7z`).
    QuickCompress7z,
    /// Immediately compress selected inputs to a sibling `.zip` archive (`--quick-compress-zip`).
    QuickCompressZip,
    /// Test archive integrity (`--test`).
    TestArchive,
    /// Compute file/archive hashes (`--hash`).
    ComputeHash,
}

impl ShellAction {
    /// Returns whether this shell action defaults to compact task-progress UI mode.
    pub const fn default_compact_task(self) -> bool {
        matches!(
            self,
            Self::SmartExtract
                | Self::ExtractHere
                | Self::ExtractToFolder
                | Self::QuickCompress7z
                | Self::QuickCompressZip
                | Self::TestArchive
        )
    }

    /// Canonical CLI flag name corresponding to this action.
    pub const fn flag_name(self) -> &'static str {
        match self {
            Self::Open => "--open",
            Self::SmartExtract => "--smart-extract",
            Self::ExtractHere => "--extract-here",
            Self::ExtractToFolder => "--extract-to-folder",
            Self::ExtractDialog => "--extract-dialog",
            Self::CompressDialog => "--compress-dialog",
            Self::QuickCompress7z => "--quick-compress-7z",
            Self::QuickCompressZip => "--quick-compress-zip",
            Self::TestArchive => "--test",
            Self::ComputeHash => "--hash",
        }
    }
}

/// Top-level command parsed from `sealbox-desktop` launch arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellCommand {
    /// Launch the desktop UI (or compact task window) for the specified action and paths.
    LaunchUi {
        action: ShellAction,
        paths: Vec<PathBuf>,
        output_dir: Option<PathBuf>,
        compact_task: bool,
    },
    /// Register Windows Explorer shell integration.
    RegisterShell {
        force_debug: bool,
        menu_style: Option<String>,
        register_associations: bool,
        register_thumbnails: bool,
    },
    /// Unregister Windows Explorer shell integration.
    UnregisterShell {
        unregister_associations: bool,
        unregister_thumbnails: bool,
    },
    /// Print Windows shell / association / thumbnail registration status.
    ShellStatus { json: bool },
    /// Register archive file associations only.
    RegisterAssociations { force_debug: bool },
    /// Unregister archive file associations only.
    UnregisterAssociations,
    /// Register opt-in archive cover thumbnail provider only.
    RegisterThumbnails { force_debug: bool },
    /// Unregister archive cover thumbnail provider only.
    UnregisterThumbnails,
    /// Print CLI usage help and exit.
    ShowHelp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManagementMode {
    RegisterShell,
    UnregisterShell,
    ShellStatus,
    RegisterAssociations,
    UnregisterAssociations,
    RegisterThumbnails,
    UnregisterThumbnails,
}

impl ManagementMode {
    const fn flag_name(self) -> &'static str {
        match self {
            Self::RegisterShell => "--shell-register",
            Self::UnregisterShell => "--shell-unregister",
            Self::ShellStatus => "--shell-status",
            Self::RegisterAssociations => "--register-associations",
            Self::UnregisterAssociations => "--unregister-associations",
            Self::RegisterThumbnails => "--register-thumbnails",
            Self::UnregisterThumbnails => "--unregister-thumbnails",
        }
    }
}

#[derive(Debug)]
enum PathSource {
    Direct(PathBuf),
    ListFile(PathBuf),
}

/// Parses launch arguments from the current process environment (`std::env::args_os().skip(1)`).
pub fn parse_launch_args_from_env() -> Result<ShellCommand, String> {
    parse_launch_args(std::env::args_os().skip(1))
}

/// Parses `sealbox-desktop` command-line arguments (excluding `argv[0]`).
///
/// - Supports `--` as an end-of-options separator so filenames starting with `-`
///   (e.g. `-weird-archive.zip`) are always accepted safely.
/// - Repeatable `--list-file <path>` options read UTF-8 (with or without BOM) or
///   UTF-16 LE BOM response files, rejecting symlinks/reparse points and files over 16 MiB.
/// - Preserves exact path ordering while deduplicating exact duplicates.
pub fn parse_launch_args<I, S>(args: I) -> Result<ShellCommand, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter().map(Into::into);
    let mut end_of_options = false;

    let mut action: Option<ShellAction> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut compact_override: Option<bool> = None;
    let mut delete_list_file = false;
    let mut path_sources: Vec<PathSource> = Vec::new();

    let mut mgmt_mode: Option<ManagementMode> = None;
    let mut force_debug = false;
    let mut menu_style: Option<String> = None;
    let mut with_associations = false;
    let mut with_thumbnails = false;
    let mut explicit_register_assoc = false;
    let mut explicit_unregister_assoc = false;
    let mut explicit_register_thumbs = false;
    let mut explicit_unregister_thumbs = false;
    let mut status_json = false;

    while let Some(raw_arg) = iter.next() {
        if end_of_options {
            path_sources.push(PathSource::Direct(PathBuf::from(raw_arg)));
            continue;
        }

        let Some(arg_str) = raw_arg.to_str() else {
            // Non-UTF-8 OS strings cannot match ASCII flags; preserve them as paths.
            path_sources.push(PathSource::Direct(PathBuf::from(raw_arg)));
            continue;
        };

        if arg_str == "--" {
            end_of_options = true;
            continue;
        }

        match arg_str {
            "-h" | "--help" => return Ok(ShellCommand::ShowHelp),

            // Shell / UI action verbs
            "--open" => set_action(&mut action, ShellAction::Open)?,
            "--smart-extract" => set_action(&mut action, ShellAction::SmartExtract)?,
            "--extract-here" => set_action(&mut action, ShellAction::ExtractHere)?,
            "--extract-to-folder" => set_action(&mut action, ShellAction::ExtractToFolder)?,
            "--extract-dialog" => set_action(&mut action, ShellAction::ExtractDialog)?,
            "--compress-dialog" => set_action(&mut action, ShellAction::CompressDialog)?,
            "--quick-compress-7z" => set_action(&mut action, ShellAction::QuickCompress7z)?,
            "--quick-compress-zip" => set_action(&mut action, ShellAction::QuickCompressZip)?,
            "--test" => set_action(&mut action, ShellAction::TestArchive)?,
            "--hash" => set_action(&mut action, ShellAction::ComputeHash)?,

            // Input & window modifiers
            "--output-dir" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "option '--output-dir' requires a directory path".to_string())?;
                if value.is_empty() {
                    return Err(
                        "option '--output-dir' requires a non-empty directory path".to_string()
                    );
                }
                if value.to_str().is_some_and(|s| s.contains('\0')) {
                    return Err("option '--output-dir' contains an embedded NUL byte".to_string());
                }
                output_dir = Some(PathBuf::from(value));
            }
            "--list-file" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "option '--list-file' requires a file path".to_string())?;
                if value.is_empty() {
                    return Err("option '--list-file' requires a non-empty file path".to_string());
                }
                path_sources.push(PathSource::ListFile(PathBuf::from(value)));
            }
            "--delete-list-file" => {
                delete_list_file = true;
            }
            "--compact" => {
                if compact_override == Some(false) {
                    return Err("cannot specify both '--compact' and '--full-window'".to_string());
                }
                compact_override = Some(true);
            }
            "--full-window" => {
                if compact_override == Some(true) {
                    return Err("cannot specify both '--compact' and '--full-window'".to_string());
                }
                compact_override = Some(false);
            }

            // Shell / association management commands & flags
            "--shell-register" => set_management_mode(&mut mgmt_mode, ManagementMode::RegisterShell)?,
            "--shell-unregister" => {
                set_management_mode(&mut mgmt_mode, ManagementMode::UnregisterShell)?;
            }
            "--shell-status" => set_management_mode(&mut mgmt_mode, ManagementMode::ShellStatus)?,
            "--force-debug" => {
                force_debug = true;
            }
            "--menu-style" => {
                let value = iter
                    .next()
                    .ok_or_else(|| {
                        "option '--menu-style' requires a value ('cascaded' or 'flat')".to_string()
                    })?;
                let value_str = value.to_str().ok_or_else(|| {
                    "option '--menu-style' value must be 'cascaded' or 'flat'".to_string()
                })?;
                menu_style = Some(parse_menu_style(value_str)?);
            }
            "--with-associations" => {
                with_associations = true;
            }
            "--with-thumbnails" => {
                with_thumbnails = true;
            }
            "--register-associations" => {
                explicit_register_assoc = true;
            }
            "--unregister-associations" => {
                explicit_unregister_assoc = true;
            }
            "--register-thumbnails" => {
                explicit_register_thumbs = true;
            }
            "--unregister-thumbnails" => {
                explicit_unregister_thumbs = true;
            }
            "--json" => {
                status_json = true;
            }

            _ => {
                if let Some(val) = arg_str.strip_prefix("--output-dir=") {
                    if val.is_empty() {
                        return Err(
                            "option '--output-dir' requires a non-empty directory path".to_string()
                        );
                    }
                    if val.contains('\0') {
                        return Err(
                            "option '--output-dir' contains an embedded NUL byte".to_string()
                        );
                    }
                    output_dir = Some(PathBuf::from(val));
                } else if let Some(val) = arg_str.strip_prefix("--list-file=") {
                    if val.is_empty() {
                        return Err(
                            "option '--list-file' requires a non-empty file path".to_string()
                        );
                    }
                    path_sources.push(PathSource::ListFile(PathBuf::from(val)));
                } else if let Some(val) = arg_str.strip_prefix("--menu-style=") {
                    menu_style = Some(parse_menu_style(val)?);
                } else if arg_str.starts_with('-') {
                    // Before `--`, treat an unknown `-...` token as a path only if it already
                    // exists on disk; otherwise report a clear flag error.
                    let candidate = PathBuf::from(&raw_arg);
                    if fs::symlink_metadata(&candidate).is_ok() {
                        path_sources.push(PathSource::Direct(candidate));
                    } else {
                        return Err(format!(
                            "unknown option '{arg_str}' (use '--' before paths starting with '-')"
                        ));
                    }
                } else {
                    path_sources.push(PathSource::Direct(PathBuf::from(raw_arg)));
                }
            }
        }
    }

    if explicit_register_assoc && explicit_unregister_assoc {
        return Err(
            "cannot specify both '--register-associations' and '--unregister-associations'"
                .to_string(),
        );
    }
    if explicit_register_thumbs && explicit_unregister_thumbs {
        return Err(
            "cannot specify both '--register-thumbnails' and '--unregister-thumbnails'".to_string(),
        );
    }

    // Resolve standalone `--register-associations` / `--unregister-associations` and
    // `--register-thumbnails` / `--unregister-thumbnails` vs combined usage with
    // `--shell-register` / `--shell-unregister`.
    if explicit_register_assoc {
        match mgmt_mode {
            None => mgmt_mode = Some(ManagementMode::RegisterAssociations),
            Some(ManagementMode::RegisterShell) => with_associations = true,
            Some(other) => {
                return Err(format!(
                    "cannot combine '{}' with '--register-associations'",
                    other.flag_name()
                ));
            }
        }
    }
    if explicit_unregister_assoc {
        match mgmt_mode {
            None => mgmt_mode = Some(ManagementMode::UnregisterAssociations),
            Some(ManagementMode::UnregisterShell) => with_associations = true,
            Some(other) => {
                return Err(format!(
                    "cannot combine '{}' with '--unregister-associations'",
                    other.flag_name()
                ));
            }
        }
    }
    if explicit_register_thumbs {
        match mgmt_mode {
            None => mgmt_mode = Some(ManagementMode::RegisterThumbnails),
            Some(ManagementMode::RegisterShell) => with_thumbnails = true,
            Some(other) => {
                return Err(format!(
                    "cannot combine '{}' with '--register-thumbnails'",
                    other.flag_name()
                ));
            }
        }
    }
    if explicit_unregister_thumbs {
        match mgmt_mode {
            None => mgmt_mode = Some(ManagementMode::UnregisterThumbnails),
            Some(ManagementMode::UnregisterShell) => with_thumbnails = true,
            Some(other) => {
                return Err(format!(
                    "cannot combine '{}' with '--unregister-thumbnails'",
                    other.flag_name()
                ));
            }
        }
    }

    if let Some(mode) = mgmt_mode {
        if let Some(act) = action {
            return Err(format!(
                "cannot combine '{}' with UI action '{}'",
                mode.flag_name(),
                act.flag_name()
            ));
        }
        if output_dir.is_some()
            || compact_override.is_some()
            || delete_list_file
            || !path_sources.is_empty()
        {
            return Err(format!(
                "'{}' cannot be combined with file paths, '--output-dir', '--list-file', '--compact', or '--full-window'",
                mode.flag_name()
            ));
        }

        match mode {
            ManagementMode::RegisterShell => {
                if status_json {
                    return Err("option '--json' is only valid with '--shell-status'".to_string());
                }
                return Ok(ShellCommand::RegisterShell {
                    force_debug,
                    menu_style,
                    register_associations: with_associations,
                    register_thumbnails: with_thumbnails,
                });
            }
            ManagementMode::UnregisterShell => {
                if force_debug || menu_style.is_some() || status_json {
                    return Err(
                        "'--shell-unregister' cannot be combined with '--force-debug', '--menu-style', or '--json'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::UnregisterShell {
                    unregister_associations: with_associations,
                    unregister_thumbnails: with_thumbnails,
                });
            }
            ManagementMode::ShellStatus => {
                if force_debug || menu_style.is_some() || with_associations || with_thumbnails {
                    return Err(
                        "'--shell-status' cannot be combined with '--force-debug', '--menu-style', '--with-associations', or '--with-thumbnails'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::ShellStatus { json: status_json });
            }
            ManagementMode::RegisterAssociations => {
                if menu_style.is_some() || with_associations || with_thumbnails || status_json {
                    return Err(
                        "'--register-associations' cannot be combined with '--menu-style', '--with-associations', '--with-thumbnails', or '--json'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::RegisterAssociations { force_debug });
            }
            ManagementMode::UnregisterAssociations => {
                if force_debug
                    || menu_style.is_some()
                    || with_associations
                    || with_thumbnails
                    || status_json
                {
                    return Err(
                        "'--unregister-associations' cannot be combined with '--force-debug', '--menu-style', '--with-associations', '--with-thumbnails', or '--json'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::UnregisterAssociations);
            }
            ManagementMode::RegisterThumbnails => {
                if menu_style.is_some() || with_associations || with_thumbnails || status_json {
                    return Err(
                        "'--register-thumbnails' cannot be combined with '--menu-style', '--with-associations', '--with-thumbnails', or '--json'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::RegisterThumbnails { force_debug });
            }
            ManagementMode::UnregisterThumbnails => {
                if force_debug
                    || menu_style.is_some()
                    || with_associations
                    || with_thumbnails
                    || status_json
                {
                    return Err(
                        "'--unregister-thumbnails' cannot be combined with '--force-debug', '--menu-style', '--with-associations', '--with-thumbnails', or '--json'"
                            .to_string(),
                    );
                }
                return Ok(ShellCommand::UnregisterThumbnails);
            }
        }
    }

    // Validate that management-only modifiers were not passed without a management command.
    if force_debug {
        return Err(
            "option '--force-debug' requires '--shell-register', '--register-associations', or '--register-thumbnails'"
                .to_string(),
        );
    }
    if menu_style.is_some() {
        return Err("option '--menu-style' requires '--shell-register'".to_string());
    }
    if with_associations {
        return Err(
            "option '--with-associations' requires '--shell-register' or '--shell-unregister'"
                .to_string(),
        );
    }
    if with_thumbnails {
        return Err(
            "option '--with-thumbnails' requires '--shell-register' or '--shell-unregister'"
                .to_string(),
        );
    }
    if status_json {
        return Err("option '--json' requires '--shell-status'".to_string());
    }

    // Collect paths in exact argument order while deduplicating exact duplicates.
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut list_files_to_clean: Vec<PathBuf> = Vec::new();

    for source in path_sources {
        match source {
            PathSource::Direct(path) => {
                if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
                    paths.push(path);
                }
            }
            PathSource::ListFile(list_path) => {
                let entries = read_selection_list_file(&list_path)?;
                for entry in entries {
                    if seen.insert(entry.clone()) {
                        paths.push(entry);
                    }
                }
                if delete_list_file {
                    list_files_to_clean.push(list_path);
                }
            }
        }
    }

    for list_path in list_files_to_clean {
        try_delete_safe_temp_list_file(&list_path);
    }

    let resolved_action = action.unwrap_or(ShellAction::Open);
    let compact_task = compact_override.unwrap_or_else(|| resolved_action.default_compact_task());

    Ok(ShellCommand::LaunchUi {
        action: resolved_action,
        paths,
        output_dir,
        compact_task,
    })
}

fn set_action(slot: &mut Option<ShellAction>, next: ShellAction) -> Result<(), String> {
    match *slot {
        Some(prev) if prev != next => Err(format!(
            "conflicting shell actions: '{}' and '{}'",
            prev.flag_name(),
            next.flag_name()
        )),
        _ => {
            *slot = Some(next);
            Ok(())
        }
    }
}

fn set_management_mode(
    slot: &mut Option<ManagementMode>,
    next: ManagementMode,
) -> Result<(), String> {
    match *slot {
        Some(prev) if prev != next => Err(format!(
            "conflicting shell commands: '{}' and '{}'",
            prev.flag_name(),
            next.flag_name()
        )),
        _ => {
            *slot = Some(next);
            Ok(())
        }
    }
}

fn parse_menu_style(raw: &str) -> Result<String, String> {
    if raw.eq_ignore_ascii_case("cascaded") {
        Ok("cascaded".to_string())
    } else if raw.eq_ignore_ascii_case("flat") {
        Ok("flat".to_string())
    } else {
        Err(format!(
            "invalid '--menu-style' value '{raw}': expected 'cascaded' or 'flat'"
        ))
    }
}

/// Safely reads a selection list response file written by `sealbox_shell.dll`.
///
/// Security invariants:
/// - Rejects symlinks and Windows reparse points via [`reject_if_symlink_or_reparse`] and
///   [`open_regular_file_read_no_follow`].
/// - Enforces a strict [`MAX_LIST_FILE_BYTES`] (16 MiB) ceiling both before and during reading.
/// - Supports UTF-8 (with optional UTF-8 BOM) and UTF-16 LE BOM encodings.
fn read_selection_list_file(path: &Path) -> Result<Vec<PathBuf>, String> {
    reject_if_symlink_or_reparse(path)
        .map_err(|err| format!("refusing list file '{}': {err}", path.display()))?;

    let file = open_regular_file_read_no_follow(path)
        .map_err(|err| format!("failed to open list file '{}': {err}", path.display()))?;

    let meta = file
        .metadata()
        .map_err(|err| format!("failed to inspect list file '{}': {err}", path.display()))?;
    if meta.len() > MAX_LIST_FILE_BYTES {
        return Err(format!(
            "list file '{}' ({} bytes) exceeds maximum allowed size ({MAX_LIST_FILE_BYTES} bytes)",
            path.display(),
            meta.len()
        ));
    }

    let initial_cap = meta.len().min(MAX_LIST_FILE_BYTES).min(1024 * 1024) as usize;
    let mut bytes = Vec::with_capacity(initial_cap);
    let mut bounded = file.take(MAX_LIST_FILE_BYTES.saturating_add(1));
    bounded
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read list file '{}': {err}", path.display()))?;

    if (bytes.len() as u64) > MAX_LIST_FILE_BYTES {
        return Err(format!(
            "list file '{}' exceeds maximum allowed size ({MAX_LIST_FILE_BYTES} bytes)",
            path.display()
        ));
    }

    let text = decode_list_file_bytes(&bytes, path)?;
    let mut paths = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.contains('\0') {
            return Err(format!(
                "list file '{}' contains an embedded NUL byte",
                path.display()
            ));
        }
        paths.push(PathBuf::from(line));
    }
    Ok(paths)
}

fn decode_list_file_bytes(bytes: &[u8], path: &Path) -> Result<String, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let payload = &bytes[2..];
        let chunks = payload.chunks_exact(2);
        if !chunks.remainder().is_empty() {
            return Err(format!(
                "list file '{}' has truncated UTF-16 LE payload",
                path.display()
            ));
        }
        let mut units = Vec::with_capacity(payload.len() / 2);
        for chunk in chunks {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        return String::from_utf16(&units).map_err(|err| {
            format!(
                "list file '{}' is not valid UTF-16 LE: {err}",
                path.display()
            )
        });
    }

    let utf8_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(utf8_bytes)
        .map_err(|err| format!("list file '{}' is not valid UTF-8: {err}", path.display()))?;
    Ok(text.strip_prefix('\u{FEFF}').unwrap_or(text).to_string())
}

/// Deletes `path` only when it is a regular (non-symlink/reparse) direct child file of
/// `std::env::temp_dir()` whose filename starts with [`TEMP_LIST_FILE_PREFIX`] (`sealbox_sel_`).
fn try_delete_safe_temp_list_file(path: &Path) {
    if !is_safe_deletable_temp_list_file(path) {
        return;
    }
    let _ = fs::remove_file(path);
}

fn is_safe_deletable_temp_list_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !file_name.starts_with(TEMP_LIST_FILE_PREFIX) {
        return false;
    }

    if reject_if_symlink_or_reparse(path).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }

    let Some(parent) = path.parent() else {
        return false;
    };
    if reject_if_symlink_or_reparse(parent).is_err() {
        return false;
    }
    let Ok(canon_temp) = fs::canonicalize(std::env::temp_dir()) else {
        return false;
    };
    let Ok(canon_parent) = fs::canonicalize(parent) else {
        return false;
    };

    canon_parent == canon_temp
}

/// Derives a clean extraction folder name from an archive path, matching 7-Zip's intuitive rules.
///
/// - Strips compound and multi-volume archive suffixes case-insensitively (`.tar.gz`, `.tar.zst`,
///   `.tar.xz`, `.tar.bz2`, `.tar.lz4`, `.tar.lz5`, `.tar.br`, `.part1.rar`, `.part01.rar`,
///   `.7z.001`, `.zip.001`, `.rar.001`, etc.) and single extensions (`.zip`, `.7z`, `.rar`,
///   `.tgz`, `.tzst`, `.txz`, `.tbz2`, etc.).
/// - Sanitizes trailing dots/spaces and unsafe Windows characters, falling back to `"extracted"`.
pub fn derive_extract_folder_name(archive_path: &Path) -> String {
    derive_archive_stem(archive_path, "extracted")
}

/// Derives a default quick-compression archive output path from selected input paths and a target
/// archive extension (e.g. `"7z"` or `"zip"`).
///
/// - Single input file `C:\dir\report.pdf` + `"7z"` -> `C:\dir\report.7z`.
/// - Single input directory `C:\dir\project` + `"7z"` -> `C:\dir\project.7z`.
/// - Multiple inputs inside `C:\dir\photos\...` + `"7z"` -> `C:\dir\photos\photos.7z`
///   (falls back to `"archive.7z"` when the parent directory is a drive/filesystem root).
/// - Avoids overwriting existing files/symlinks (`symlink_metadata().is_ok()`) by appending
///   `_1`, `_2`, ... up to `_9999`.
pub fn derive_quick_archive_path(inputs: &[PathBuf], ext: &str) -> Option<PathBuf> {
    let first = inputs.first()?;
    let clean_ext = ext.trim().trim_start_matches('.');
    if clean_ext.is_empty()
        || clean_ext.contains(['/', '\\', '\0'])
        || clean_ext.ends_with(['.', ' '])
    {
        return None;
    }

    let (out_dir, raw_stem): (&Path, Option<String>) = if inputs.len() == 1 {
        let is_dir = fs::metadata(first).is_ok_and(|meta| meta.is_dir());
        let stem = if is_dir {
            first
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        } else {
            first
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
        };
        let parent = first.parent().unwrap_or(first.as_path());
        (parent, stem)
    } else {
        let parent = first.parent().unwrap_or(Path::new(""));
        let stem = parent
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        (parent, stem)
    };

    let stem = sanitize_quick_archive_stem(raw_stem.as_deref());
    let primary = out_dir.join(format!("{stem}.{clean_ext}"));
    if fs::symlink_metadata(&primary).is_err() {
        return Some(primary);
    }

    for index in 1..=MAX_QUICK_ARCHIVE_COLLISIONS {
        let candidate = out_dir.join(format!("{stem}_{index}.{clean_ext}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return Some(candidate);
        }
    }

    None
}

fn sanitize_quick_archive_stem(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "archive".to_string();
    };
    let trimmed = raw.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "archive".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Returns concise command-line usage help for `sealbox-desktop`.
pub fn shell_help_text() -> &'static str {
    "\
SealBox Desktop - Lightweight Native Archive Manager

USAGE:
    sealbox-desktop [ACTION] [OPTIONS] [--] [PATHS...]
    sealbox-desktop <MANAGEMENT-COMMAND> [OPTIONS]

ACTIONS:
    --open                   Open archives in the workspace (default)
    --smart-extract          Smart extract selected archives (compact task window)
    --extract-here           Extract directly into archive parent folder (compact)
    --extract-to-folder      Extract each archive into its own folder (compact)
    --extract-dialog         Open interactive Extract dialog
    --compress-dialog        Open interactive Compress dialog
    --quick-compress-7z      Quickly compress selection to sibling .7z (compact)
    --quick-compress-zip     Quickly compress selection to sibling .zip (compact)
    --test                   Test archive integrity (compact)
    --hash                   Compute cryptographic hashes for selection

INPUT & WINDOW OPTIONS:
    --output-dir <DIR>       Override destination directory (e.g. Explorer right-drag target)
    --list-file <PATH>       Read newline-separated input paths from response file
                             (repeatable; UTF-8 / UTF-16 LE BOM, max 16 MiB)
    --delete-list-file       Delete response file after reading (temp sealbox_sel_* only)
    --compact                Force compact task-progress window mode
    --full-window            Force full workspace window mode
    --                       Treat all following arguments literally as file paths

WINDOWS SHELL & ASSOCIATION MANAGEMENT:
    --shell-register         Register Explorer context menu & right-drag integration
      --force-debug          Allow registration from a debug build path
      --menu-style <STYLE>   Context menu layout: 'cascaded' or 'flat'
      --with-associations    Also register/unregister archive file associations
      --with-thumbnails      Also register/unregister opt-in archive cover thumbnails
    --shell-unregister       Unregister Explorer context menu & right-drag integration
    --shell-status           Display current shell integration status
      --json                 Output shell status as JSON
    --register-associations  Register archive file associations only
      --force-debug          Allow Debug build to overwrite Release/Portable registration
    --unregister-associations
                             Unregister archive file associations only
    --register-thumbnails    Register opt-in archive cover thumbnail provider only
      --force-debug          Allow Debug build to overwrite Release/Portable registration
    --unregister-thumbnails  Unregister archive cover thumbnail provider only
    -h, --help               Show this help text and exit
"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("sealbox_shell_cli_{label}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn empty_args_and_plain_paths_default_to_open_full_window() {
        let cmd = parse_launch_args::<_, &str>([]).unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::Open,
                paths: Vec::new(),
                output_dir: None,
                compact_task: false,
            }
        );

        let cmd = parse_launch_args(["a.zip", "b.7z", "a.zip"]).unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::Open,
                paths: vec![PathBuf::from("a.zip"), PathBuf::from("b.7z")],
                output_dir: None,
                compact_task: false,
            }
        );
    }

    #[test]
    fn double_dash_handles_leading_dash_filenames() {
        let cmd = parse_launch_args([
            "--smart-extract",
            "--",
            "-leading-dash.zip",
            "--looks-like-flag.7z",
            "--help",
        ])
        .unwrap();

        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::SmartExtract,
                paths: vec![
                    PathBuf::from("-leading-dash.zip"),
                    PathBuf::from("--looks-like-flag.7z"),
                    PathBuf::from("--help"),
                ],
                output_dir: None,
                compact_task: true,
            }
        );
    }

    #[test]
    fn unknown_flag_errors_unless_existing_path() {
        let err = parse_launch_args(["--not-a-real-flag"]).unwrap_err();
        assert!(err.contains("unknown option"));

        let tmp = TestTempDir::new("existing_dash");
        let dash_file = tmp.path().join("-existing.zip");
        fs::write(&dash_file, b"PK").unwrap();

        // Absolute path doesn't start with '-', so test relative-style by passing the filename
        // only when it exists; verify via `--` as well as a real leading-dash file check.
        let cmd = parse_launch_args(["--", dash_file.to_str().unwrap()]).unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::Open,
                paths: vec![dash_file],
                output_dir: None,
                compact_task: false,
            }
        );
    }

    #[test]
    fn all_action_verbs_and_compact_defaults_and_overrides() {
        let cases = [
            ("--open", ShellAction::Open, false),
            ("--smart-extract", ShellAction::SmartExtract, true),
            ("--extract-here", ShellAction::ExtractHere, true),
            ("--extract-to-folder", ShellAction::ExtractToFolder, true),
            ("--extract-dialog", ShellAction::ExtractDialog, false),
            ("--compress-dialog", ShellAction::CompressDialog, false),
            ("--quick-compress-7z", ShellAction::QuickCompress7z, true),
            ("--quick-compress-zip", ShellAction::QuickCompressZip, true),
            ("--test", ShellAction::TestArchive, true),
            ("--hash", ShellAction::ComputeHash, false),
        ];

        for (flag, expected_action, expected_compact) in cases {
            let cmd = parse_launch_args([flag, "sample.7z"]).unwrap();
            assert_eq!(
                cmd,
                ShellCommand::LaunchUi {
                    action: expected_action,
                    paths: vec![PathBuf::from("sample.7z")],
                    output_dir: None,
                    compact_task: expected_compact,
                },
                "failed for flag {flag}"
            );
        }

        // Override compact -> full window
        let full = parse_launch_args(["--smart-extract", "--full-window", "a.zip"]).unwrap();
        assert_eq!(
            full,
            ShellCommand::LaunchUi {
                action: ShellAction::SmartExtract,
                paths: vec![PathBuf::from("a.zip")],
                output_dir: None,
                compact_task: false,
            }
        );

        // Override full window -> compact
        let compact = parse_launch_args(["--open", "--compact", "a.zip"]).unwrap();
        assert_eq!(
            compact,
            ShellCommand::LaunchUi {
                action: ShellAction::Open,
                paths: vec![PathBuf::from("a.zip")],
                output_dir: None,
                compact_task: true,
            }
        );

        // Conflicting overrides & conflicting actions rejected
        assert!(parse_launch_args(["--compact", "--full-window"]).is_err());
        assert!(parse_launch_args(["--extract-here", "--test"]).is_err());
    }

    #[test]
    fn output_dir_flag_supports_separate_equals_drive_root_and_list_file() {
        // Direct right-drag format emitted by `sealbox_shell.dll`:
        // `<exe> --smart-extract --output-dir "D:\" -- "C:\a.zip" "C:\b.7z"`
        let cmd = parse_launch_args([
            "--smart-extract",
            "--output-dir",
            r"D:\",
            "--",
            r"C:\a.zip",
            r"C:\b.7z",
        ])
        .unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::SmartExtract,
                paths: vec![PathBuf::from(r"C:\a.zip"), PathBuf::from(r"C:\b.7z")],
                output_dir: Some(PathBuf::from(r"D:\")),
                compact_task: true,
            }
        );

        // `--output-dir=<dir>` form
        let cmd = parse_launch_args([
            "--quick-compress-7z",
            r"--output-dir=D:\Target Folder\Sub",
            "--",
            r"C:\src\file.txt",
        ])
        .unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::QuickCompress7z,
                paths: vec![PathBuf::from(r"C:\src\file.txt")],
                output_dir: Some(PathBuf::from(r"D:\Target Folder\Sub")),
                compact_task: true,
            }
        );

        // List-file right-drag format emitted by `sealbox_shell.dll`
        let tmp = TestTempDir::new("output_dir_list");
        let list_path = tmp.path().join("sel.txt");
        fs::write(&list_path, "C:\\a\\one.zip\nC:\\a\\two.7z\n").unwrap();
        let cmd = parse_launch_args([
            OsString::from("--extract-here"),
            OsString::from("--output-dir"),
            OsString::from(r"E:\DropDest"),
            OsString::from("--list-file"),
            list_path.into_os_string(),
        ])
        .unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::ExtractHere,
                paths: vec![PathBuf::from(r"C:\a\one.zip"), PathBuf::from(r"C:\a\two.7z")],
                output_dir: Some(PathBuf::from(r"E:\DropDest")),
                compact_task: true,
            }
        );

        // `--output-dir` appearing after `--` is treated literally as a path, not an option.
        let cmd = parse_launch_args(["--open", "--", "--output-dir", "file.zip"]).unwrap();
        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::Open,
                paths: vec![PathBuf::from("--output-dir"), PathBuf::from("file.zip")],
                output_dir: None,
                compact_task: false,
            }
        );

        // Missing/empty/NUL/management-combined `--output-dir` must error.
        assert!(parse_launch_args(["--smart-extract", "--output-dir"]).is_err());
        assert!(parse_launch_args(["--smart-extract", "--output-dir", ""]).is_err());
        assert!(parse_launch_args(["--smart-extract", "--output-dir="]).is_err());
        assert!(parse_launch_args(["--smart-extract", "--output-dir", "D:\\bad\0dir"]).is_err());
        assert!(parse_launch_args(["--shell-register", "--output-dir", r"D:\out"]).is_err());
    }

    #[test]
    fn list_file_parses_utf8_utf8_bom_and_utf16_le_bom_with_dedup() {
        let tmp = TestTempDir::new("list_encodings");

        let utf8_path = tmp.path().join("utf8.txt");
        fs::write(&utf8_path, "C:\\a\\one.zip\r\n\r\n   \nC:\\a\\two.7z\n").unwrap();

        let utf8_bom_path = tmp.path().join("utf8_bom.txt");
        let mut utf8_bom_bytes = vec![0xEF, 0xBB, 0xBF];
        utf8_bom_bytes.extend_from_slice("C:\\a\\two.7z\nC:\\a\\中文.rar\r\n".as_bytes());
        fs::write(&utf8_bom_path, utf8_bom_bytes).unwrap();

        let utf16_path = tmp.path().join("utf16le.txt");
        let utf16_text = "C:\\b\\归档.tar.zst\r\n\nC:\\a\\one.zip\r\nC:\\b\\-weird.zip";
        let mut utf16_bytes = vec![0xFF, 0xFE];
        for unit in utf16_text.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&utf16_path, utf16_bytes).unwrap();

        let cmd = parse_launch_args([
            OsString::from("--extract-to-folder"),
            OsString::from("--list-file"),
            utf8_path.into_os_string(),
            OsString::from("--list-file"),
            utf8_bom_path.into_os_string(),
            OsString::from("--list-file"),
            utf16_path.into_os_string(),
        ])
        .unwrap();

        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::ExtractToFolder,
                paths: vec![
                    PathBuf::from(r"C:\a\one.zip"),
                    PathBuf::from(r"C:\a\two.7z"),
                    PathBuf::from(r"C:\a\中文.rar"),
                    PathBuf::from(r"C:\b\归档.tar.zst"),
                    PathBuf::from(r"C:\b\-weird.zip"),
                ],
                output_dir: None,
                compact_task: true,
            }
        );
    }

    #[test]
    fn delete_list_file_safety_guard_only_deletes_temp_sealbox_sel_files() {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        // 1. Temp file with `sealbox_sel_` prefix -> MUST be deleted.
        let safe_temp = std::env::temp_dir().join(format!("sealbox_sel_test_{pid}_{seq}.txt"));
        fs::write(&safe_temp, "C:\\dir\\a.zip\n").unwrap();

        // 2. Temp file WITHOUT `sealbox_sel_` prefix -> MUST NOT be deleted.
        let temp_wrong_prefix =
            std::env::temp_dir().join(format!("unrelated_list_{pid}_{seq}.txt"));
        fs::write(&temp_wrong_prefix, "C:\\dir\\b.zip\n").unwrap();

        // 3. File in a subdirectory of `std::env::temp_dir()` WITH `sealbox_sel_` prefix -> MUST NOT be deleted
        //    (must be a direct child of `temp_dir()`, and avoids polluting the workspace directory).
        let nested_dir = TestTempDir::new("nested_guard");
        let nested_file = nested_dir.path().join("sealbox_sel_keepme.txt");
        fs::write(&nested_file, "C:\\dir\\c.zip\n").unwrap();

        let cmd = parse_launch_args([
            OsString::from("--smart-extract"),
            OsString::from("--delete-list-file"),
            OsString::from("--list-file"),
            safe_temp.clone().into_os_string(),
            OsString::from("--list-file"),
            temp_wrong_prefix.clone().into_os_string(),
            OsString::from("--list-file"),
            nested_file.clone().into_os_string(),
        ])
        .unwrap();

        assert_eq!(
            cmd,
            ShellCommand::LaunchUi {
                action: ShellAction::SmartExtract,
                paths: vec![
                    PathBuf::from(r"C:\dir\a.zip"),
                    PathBuf::from(r"C:\dir\b.zip"),
                    PathBuf::from(r"C:\dir\c.zip"),
                ],
                output_dir: None,
                compact_task: true,
            }
        );

        assert!(
            !safe_temp.exists(),
            "safe temp sealbox_sel_* file should be deleted"
        );
        assert!(
            temp_wrong_prefix.exists(),
            "temp file without sealbox_sel_ prefix must NOT be deleted"
        );
        assert!(
            nested_file.exists(),
            "file in a temp_dir subdirectory must NOT be deleted even with sealbox_sel_ prefix"
        );

        // Cleanup test fixtures (`nested_dir` cleans itself on Drop).
        let _ = fs::remove_file(&temp_wrong_prefix);
    }

    #[test]
    fn registry_and_management_cli_flags() {
        assert_eq!(
            parse_launch_args([
                "--shell-register",
                "--force-debug",
                "--menu-style",
                "flat",
                "--with-associations",
            ])
            .unwrap(),
            ShellCommand::RegisterShell {
                force_debug: true,
                menu_style: Some("flat".to_string()),
                register_associations: true,
                register_thumbnails: false,
            }
        );

        assert_eq!(
            parse_launch_args([
                "--shell-register",
                "--with-associations",
                "--with-thumbnails",
            ])
            .unwrap(),
            ShellCommand::RegisterShell {
                force_debug: false,
                menu_style: None,
                register_associations: true,
                register_thumbnails: true,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-register", "--register-thumbnails"]).unwrap(),
            ShellCommand::RegisterShell {
                force_debug: false,
                menu_style: None,
                register_associations: false,
                register_thumbnails: true,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-register", "--menu-style=CASCADED"]).unwrap(),
            ShellCommand::RegisterShell {
                force_debug: false,
                menu_style: Some("cascaded".to_string()),
                register_associations: false,
                register_thumbnails: false,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-unregister"]).unwrap(),
            ShellCommand::UnregisterShell {
                unregister_associations: false,
                unregister_thumbnails: false,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-unregister", "--with-associations"]).unwrap(),
            ShellCommand::UnregisterShell {
                unregister_associations: true,
                unregister_thumbnails: false,
            }
        );

        assert_eq!(
            parse_launch_args([
                "--shell-unregister",
                "--with-associations",
                "--with-thumbnails",
            ])
            .unwrap(),
            ShellCommand::UnregisterShell {
                unregister_associations: true,
                unregister_thumbnails: true,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-unregister", "--unregister-thumbnails"]).unwrap(),
            ShellCommand::UnregisterShell {
                unregister_associations: false,
                unregister_thumbnails: true,
            }
        );

        assert_eq!(
            parse_launch_args(["--shell-status", "--json"]).unwrap(),
            ShellCommand::ShellStatus { json: true }
        );

        assert_eq!(
            parse_launch_args(["--shell-status"]).unwrap(),
            ShellCommand::ShellStatus { json: false }
        );

        assert_eq!(
            parse_launch_args(["--register-associations"]).unwrap(),
            ShellCommand::RegisterAssociations { force_debug: false }
        );

        assert_eq!(
            parse_launch_args(["--register-associations", "--force-debug"]).unwrap(),
            ShellCommand::RegisterAssociations { force_debug: true }
        );

        assert_eq!(
            parse_launch_args(["--unregister-associations"]).unwrap(),
            ShellCommand::UnregisterAssociations
        );

        assert_eq!(
            parse_launch_args(["--register-thumbnails"]).unwrap(),
            ShellCommand::RegisterThumbnails { force_debug: false }
        );

        assert_eq!(
            parse_launch_args(["--register-thumbnails", "--force-debug"]).unwrap(),
            ShellCommand::RegisterThumbnails { force_debug: true }
        );

        assert_eq!(
            parse_launch_args(["--unregister-thumbnails"]).unwrap(),
            ShellCommand::UnregisterThumbnails
        );

        assert_eq!(
            parse_launch_args(["--help"]).unwrap(),
            ShellCommand::ShowHelp
        );
        assert_eq!(parse_launch_args(["-h"]).unwrap(), ShellCommand::ShowHelp);

        // Invalid combinations
        assert!(parse_launch_args(["--shell-register", "--menu-style", "invalid"]).is_err());
        assert!(parse_launch_args(["--shell-register", "--shell-unregister"]).is_err());
        assert!(parse_launch_args(["--shell-register", "foo.zip"]).is_err());
        assert!(parse_launch_args(["--unregister-associations", "--force-debug"]).is_err());
        assert!(parse_launch_args(["--unregister-thumbnails", "--force-debug"]).is_err());
        assert!(parse_launch_args(["--register-thumbnails", "--unregister-thumbnails"]).is_err());
        assert!(parse_launch_args(["--register-thumbnails", "--menu-style", "flat"]).is_err());
        assert!(parse_launch_args(["--register-thumbnails", "--with-thumbnails"]).is_err());
        assert!(parse_launch_args(["--shell-status", "--with-thumbnails"]).is_err());
        assert!(parse_launch_args(["--with-thumbnails"]).is_err());
        assert!(parse_launch_args(["--json"]).is_err());
        assert!(parse_launch_args(["--force-debug"]).is_err());
    }

    #[test]
    fn derive_extract_folder_name_handles_compound_split_and_edge_cases() {
        let downloads = Path::new(if cfg!(windows) { r"C:\dl" } else { "/dl" });
        assert_eq!(
            derive_extract_folder_name(&downloads.join("release.tar.gz")),
            "release"
        );
        assert_eq!(
            derive_extract_folder_name(&downloads.join("backup.TAR.ZST")),
            "backup"
        );
        // On Unix a backslash is part of the file name, which must fail the folder safety check.
        #[cfg(unix)]
        assert_eq!(
            derive_extract_folder_name(Path::new(r"C:\dl\release.tar.gz")),
            "extracted"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("src.tar.xz")),
            "src"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("logs.tar.bz2")),
            "logs"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("fast.tar.lz4")),
            "fast"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("fast5.tar.lz5")),
            "fast5"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("web.tar.br")),
            "web"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("movie.part1.rar")),
            "movie"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("movie.part01.rar")),
            "movie"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("dataset.7z.001")),
            "dataset"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("photos.zip.001")),
            "photos"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("clips.rar.001")),
            "clips"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("bundle.zip")),
            "bundle"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("bundle.tgz")),
            "bundle"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("bundle.tzst")),
            "bundle"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("bundle.txz")),
            "bundle"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("bundle.tbz2")),
            "bundle"
        );
        assert_eq!(
            derive_extract_folder_name(Path::new("trailing... .zip")),
            "trailing"
        );
        assert_eq!(derive_extract_folder_name(Path::new("....zip")), "extracted");
        assert_eq!(derive_extract_folder_name(Path::new("")), "extracted");
    }

    #[test]
    fn derive_quick_archive_path_single_multi_and_collision_avoidance() {
        let tmp = TestTempDir::new("quick_archive");

        // 1. Single file
        let report = tmp.path().join("report.pdf");
        fs::write(&report, b"pdf").unwrap();
        assert_eq!(
            derive_quick_archive_path(std::slice::from_ref(&report), "7z"),
            Some(tmp.path().join("report.7z"))
        );

        // 2. Single directory (including dots in directory name)
        let proj = tmp.path().join("project.v2");
        fs::create_dir_all(&proj).unwrap();
        assert_eq!(
            derive_quick_archive_path(std::slice::from_ref(&proj), "7z"),
            Some(tmp.path().join("project.v2.7z"))
        );

        // 3. Multi-select uses parent directory name
        let photos_dir = tmp.path().join("photos");
        fs::create_dir_all(&photos_dir).unwrap();
        let p1 = photos_dir.join("a.jpg");
        let p2 = photos_dir.join("b.jpg");
        fs::write(&p1, b"1").unwrap();
        fs::write(&p2, b"2").unwrap();
        assert_eq!(
            derive_quick_archive_path(&[p1.clone(), p2.clone()], "zip"),
            Some(photos_dir.join("photos.zip"))
        );

        // 4. Multi-select at filesystem/drive root falls back to `archive.<ext>`
        #[cfg(windows)]
        let root_inputs = vec![PathBuf::from(r"C:\a.txt"), PathBuf::from(r"C:\b.txt")];
        #[cfg(not(windows))]
        let root_inputs = vec![PathBuf::from("/a.txt"), PathBuf::from("/b.txt")];

        let root_out = derive_quick_archive_path(&root_inputs, "7z").unwrap();
        assert_eq!(
            root_out.file_name().and_then(|n| n.to_str()),
            Some("archive.7z")
        );

        // 5. Collision auto-numbering (_1, _2, ...)
        fs::write(tmp.path().join("report.7z"), b"existing0").unwrap();
        assert_eq!(
            derive_quick_archive_path(std::slice::from_ref(&report), "7z"),
            Some(tmp.path().join("report_1.7z"))
        );

        fs::write(tmp.path().join("report_1.7z"), b"existing1").unwrap();
        assert_eq!(
            derive_quick_archive_path(std::slice::from_ref(&report), "7z"),
            Some(tmp.path().join("report_2.7z"))
        );

        // 6. Empty inputs or invalid ext -> None
        assert_eq!(derive_quick_archive_path(&[], "7z"), None);
        assert_eq!(derive_quick_archive_path(&[p1], ""), None);
    }

    #[test]
    fn list_file_rejects_oversized_directory_and_corrupt_encodings() {
        let tmp = TestTempDir::new("list_security");

        // 1. Oversized (> 16 MiB) must be rejected before reading.
        let huge_path = tmp.path().join("huge.txt");
        let f = fs::File::create(&huge_path).unwrap();
        f.set_len(MAX_LIST_FILE_BYTES + 1).unwrap();
        drop(f);
        let err = parse_launch_args([
            OsString::from("--list-file"),
            huge_path.into_os_string(),
        ])
        .unwrap_err();
        assert!(err.contains("exceeds maximum allowed size"), "err was: {err}");

        // 2. Directory passed as list file must be rejected.
        let err = parse_launch_args([
            OsString::from("--list-file"),
            tmp.path().as_os_str().to_os_string(),
        ])
        .unwrap_err();
        assert!(err.contains("failed to open list file"), "err was: {err}");

        // 3. Truncated UTF-16 LE BOM file must be rejected.
        let bad_utf16 = tmp.path().join("bad_utf16.txt");
        fs::write(&bad_utf16, [0xFF, 0xFE, 0x41]).unwrap();
        let err = parse_launch_args([
            OsString::from("--list-file"),
            bad_utf16.into_os_string(),
        ])
        .unwrap_err();
        assert!(err.contains("truncated UTF-16 LE"), "err was: {err}");

        // 4. Embedded NUL byte must be rejected.
        let nul_file = tmp.path().join("nul.txt");
        fs::write(&nul_file, b"C:\\a.zip\0evil\n").unwrap();
        let err = parse_launch_args([
            OsString::from("--list-file"),
            nul_file.into_os_string(),
        ])
        .unwrap_err();
        assert!(err.contains("NUL byte"), "err was: {err}");
    }

    #[test]
    fn help_text_documents_core_flags() {
        let help = shell_help_text();
        for token in [
            "--smart-extract",
            "--extract-here",
            "--extract-to-folder",
            "--quick-compress-7z",
            "--output-dir",
            "--list-file",
            "--delete-list-file",
            "--shell-register",
            "--menu-style",
            "--with-thumbnails",
            "--register-thumbnails",
            "--unregister-thumbnails",
            "--",
        ] {
            assert!(help.contains(token), "help text missing {token}");
        }
    }
}
