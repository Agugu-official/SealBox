use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::ArchiveEntry;
use crate::fs_meta::is_symlink_or_reparse;
use crate::{Result, SealBoxError};

/// Returns `true` if `c` is a Unicode bidirectional control character (overrides, isolates,
/// embeddings, or directional marks) commonly abused for filename extension spoofing (e.g. RLO).
pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if `c` is a non-ASCII Unicode whitespace/format character that should not
/// trail a path component or folder name.
pub(crate) fn is_trailing_unicode_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}'
            | '\u{2000}'..='\u{200B}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// Returns `true` if `name` refers to a Windows reserved DOS/console device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1..=COM9`, `LPT1..=LPT9`),
/// ignoring ASCII case, trailing spaces before any `.` extension, and extensions.
pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let bytes = base.as_bytes();
    match bytes.len() {
        3 => {
            base.eq_ignore_ascii_case("CON")
                || base.eq_ignore_ascii_case("PRN")
                || base.eq_ignore_ascii_case("AUX")
                || base.eq_ignore_ascii_case("NUL")
        }
        4 => {
            (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
                && matches!(bytes[3], b'1'..=b'9')
        }
        6 => base.eq_ignore_ascii_case("CONIN$"),
        7 => base.eq_ignore_ascii_case("CONOUT$"),
        _ => false,
    }
}

/// Validates a single relative archive path or link-target component against cross-platform
/// path traversal, Win32 device/ADS/illegal-character, control-character, trailing-dot/space,
/// and Unicode Bidi spoofing rules.
pub fn is_safe_path_component(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." {
        return false;
    }

    if let Some(last) = part.chars().next_back() {
        if matches!(last, ' ' | '.') || is_trailing_unicode_whitespace(last) {
            return false;
        }
    }

    for c in part.chars() {
        if matches!(
            c,
            '\x00'..='\x1F'
                | '\x7F'
                | '/'
                | '\\'
                | ':'
                | '<'
                | '>'
                | '"'
                | '|'
                | '?'
                | '*'
        ) || is_bidi_control(c)
        {
            return false;
        }
    }

    !is_windows_reserved_device_name(part)
}

/// Sanitizes an archive entry path to prevent Zip-Slip / path traversal and illegal path attacks.
///
/// Always returns a clean relative path using forward-slash normalized components.
pub fn sanitize_archive_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }

    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }

    let path = Path::new(&normalized);
    let mut clean = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if !is_safe_path_component(&s) {
                    return Err(SealBoxError::UnsafePath(raw.to_string()));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SealBoxError::UnsafePath(raw.to_string()));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }

    Ok(clean)
}

/// Category of path collision detected among entries in an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathCollisionKind {
    /// Two entries normalize to the exact same relative path.
    ExactDuplicate,
    /// Two entries normalize to distinct exact paths that collide under case-insensitive folding.
    CaseInsensitiveDuplicate,
    /// A file (or symlink) entry collides with a directory entry or an ancestor directory of
    /// another entry (e.g., `doc.pdf` and `doc.pdf/a.cmd`).
    FileDirConflict,
}

/// Describes a pair of colliding archive entries discovered by [`detect_path_collisions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCollision {
    pub first_index: u32,
    pub second_index: u32,
    pub first_path: String,
    pub second_path: String,
    pub kind: PathCollisionKind,
}

/// Scans archive entries for exact duplicates, case-insensitive duplicates, and file-vs-directory
/// conflicts (including ancestor clashes such as `doc.pdf` + `doc.pdf/a.cmd` in either order).
pub fn detect_path_collisions(entries: &[ArchiveEntry]) -> Vec<PathCollision> {
    let mut collisions = Vec::new();
    // Normalized exact path -> (first_index, first_raw_path, is_dir)
    let mut exact_entries: HashMap<String, (u32, String, bool)> = HashMap::new();
    // Case-folded normalized path -> (first_index, first_raw_path, is_dir)
    let mut folded_entries: HashMap<String, (u32, String, bool)> = HashMap::new();
    // Case-folded path of non-directory entries -> (first_index, first_raw_path)
    let mut folded_files: HashMap<String, (u32, String)> = HashMap::new();
    // Case-folded ancestor directory implied by child entries -> (first_index, first_raw_path)
    let mut folded_implicit_dirs: HashMap<String, (u32, String)> = HashMap::new();

    for entry in entries {
        let parts: Vec<&str> = entry
            .path
            .split(['/', '\\'])
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();
        if parts.is_empty() {
            continue;
        }

        let exact_path = parts.join("/");
        let folded_parts: Vec<String> = parts.iter().map(|p| p.to_lowercase()).collect();
        let folded_path = folded_parts.join("/");

        // 1. Check whether any ancestor directory prefix was previously seen as a file/symlink,
        //    and record each ancestor prefix as an implicit directory.
        if folded_parts.len() > 1 {
            let mut prefix = String::with_capacity(folded_path.len());
            let mut reported_ancestor_conflict = false;
            for part in &folded_parts[..folded_parts.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);

                if !reported_ancestor_conflict {
                    if let Some((first_index, first_path)) = folded_files.get(&prefix) {
                        collisions.push(PathCollision {
                            first_index: *first_index,
                            second_index: entry.index,
                            first_path: first_path.clone(),
                            second_path: entry.path.clone(),
                            kind: PathCollisionKind::FileDirConflict,
                        });
                        reported_ancestor_conflict = true;
                    }
                }

                folded_implicit_dirs
                    .entry(prefix.clone())
                    .or_insert_with(|| (entry.index, entry.path.clone()));
            }
        }

        // 2. Check the entry's own path against exact duplicates, case-insensitive duplicates,
        //    same-path file/dir conflicts, and reverse ancestor conflicts (`a/b` before `a`).
        if let Some((first_index, first_path, first_is_dir)) = exact_entries.get(&exact_path) {
            let kind = if *first_is_dir != entry.is_dir {
                PathCollisionKind::FileDirConflict
            } else {
                PathCollisionKind::ExactDuplicate
            };
            collisions.push(PathCollision {
                first_index: *first_index,
                second_index: entry.index,
                first_path: first_path.clone(),
                second_path: entry.path.clone(),
                kind,
            });
        } else if let Some((first_index, first_path, first_is_dir)) =
            folded_entries.get(&folded_path)
        {
            let kind = if *first_is_dir != entry.is_dir {
                PathCollisionKind::FileDirConflict
            } else {
                PathCollisionKind::CaseInsensitiveDuplicate
            };
            collisions.push(PathCollision {
                first_index: *first_index,
                second_index: entry.index,
                first_path: first_path.clone(),
                second_path: entry.path.clone(),
                kind,
            });
        } else if !entry.is_dir {
            if let Some((first_index, first_path)) = folded_implicit_dirs.get(&folded_path) {
                collisions.push(PathCollision {
                    first_index: *first_index,
                    second_index: entry.index,
                    first_path: first_path.clone(),
                    second_path: entry.path.clone(),
                    kind: PathCollisionKind::FileDirConflict,
                });
            }
        }

        exact_entries
            .entry(exact_path)
            .or_insert_with(|| (entry.index, entry.path.clone(), entry.is_dir));
        folded_entries
            .entry(folded_path.clone())
            .or_insert_with(|| (entry.index, entry.path.clone(), entry.is_dir));
        if !entry.is_dir {
            folded_files
                .entry(folded_path)
                .or_insert_with(|| (entry.index, entry.path.clone()));
        }
    }

    collisions
}

/// Replaces C0/C1 control characters (`\x00..=\x1F`, `\x7F..=\x9F`) and Unicode Bidi controls
/// (`\u{202A}..=\u{202E}`, `\u{2066}..=\u{2069}`, `\u{200E}`, `\u{200F}`, `\u{061C}`) with safe
/// escaped forms (`\xNN` / `\u{XXXX}`) so untrusted names or archive comments cannot inject
/// terminal escape sequences or visually spoof text.
pub fn sanitize_for_terminal(raw: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let code = c as u32;
        if matches!(code, 0x00..=0x1F | 0x7F..=0x9F) {
            let _ = write!(out, "\\x{code:02X}");
        } else if is_bidi_control(c) {
            let _ = write!(out, "\\u{{{code:04X}}}");
        } else {
            out.push(c);
        }
    }
    out
}


// ============================================================================
// 2. Symlink / Hardlink Escape Guard
// ============================================================================

/// Distinguishes how an archive link target is resolved relative to `extract_root`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// Symbolic link (`kpid::kSymLink`): relative targets resolve from the link entry's parent directory.
    Symlink,
    /// Hard link (`kpid::kHardLink`, e.g. TAR/7z): relative targets resolve from `extract_root`.
    Hardlink,
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}


/// Checks existing on-disk components under `extract_root` to detect pre-existing symlinks/junctions
/// and multi-hop symlink chains (e.g. `a/b/l1 -> ../..` followed by `a/b/l1/l2 -> ../outside`).
fn verify_no_disk_symlink_chain(
    extract_root: &Path,
    entry_parent_parts: &[String],
    resolved_parts: &[String],
    raw_link_target: &str,
) -> Result<()> {
    let Ok(root_meta) = fs::symlink_metadata(extract_root) else {
        // Pure lexical validation when extract_root does not yet exist on disk.
        return Ok(());
    };
    if !root_meta.is_dir() && !is_symlink_or_reparse(&root_meta) {
        return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
    }

    // 1. No intermediate parent of the link entry itself may already be a symlink/reparse point.
    let mut cur = extract_root.to_path_buf();
    for part in entry_parent_parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err(SealBoxError::UnsafePath(raw_link_target.to_string())),
        }
    }

    // 2. No existing component along the resolved target path may be a symlink/reparse point,
    //    and the deepest existing prefix must canonicalize strictly within canonical extract_root.
    let mut cur_target = extract_root.to_path_buf();
    let mut deepest_existing = extract_root.to_path_buf();
    for part in resolved_parts {
        cur_target.push(part);
        match fs::symlink_metadata(&cur_target) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
                }
                deepest_existing = cur_target.clone();
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err(SealBoxError::UnsafePath(raw_link_target.to_string())),
        }
    }

    if matches!(
        (
            fs::canonicalize(extract_root),
            fs::canonicalize(&deepest_existing),
        ),
        (Ok(canon_root), Ok(canon_existing)) if !canon_existing.starts_with(&canon_root)
    ) {
        return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
    }

    Ok(())
}

/// Validates that an archive symbolic link or hardlink target cannot escape `extract_root`.
///
/// - For [`LinkKind::Symlink`], relative targets are resolved from `entry_rel_path`'s parent directory.
/// - For [`LinkKind::Hardlink`], targets are resolved from `extract_root` (matching TAR/7z
///   `kpid::kHardLink` semantics, so e.g. `a/b/c/link -> ../../outside.txt` is rejected).
///
/// Rejects absolute targets (POSIX `/` or Windows `\`, UNC `\\server\share`, device paths),
/// Windows drive prefixes (`C:\...`, `C:relative`), NUL bytes, unsafe entry paths, relative
/// `..` traversals that ascend above `extract_root`, and (when `extract_root` exists on disk)
/// pre-existing symlink/junction chains along either the entry parent or resolved target path.
///
/// Returns the normalized resolved destination path rooted under `extract_root`.
pub fn validate_link_target_with_kind(
    extract_root: &Path,
    entry_rel_path: &Path,
    raw_link_target: &str,
    kind: LinkKind,
) -> Result<PathBuf> {
    if extract_root.as_os_str().is_empty() {
        return Err(SealBoxError::UnsafePath("empty extract root".to_string()));
    }

    if raw_link_target.is_empty()
        || raw_link_target.contains('\0')
        || raw_link_target.starts_with('/')
        || raw_link_target.starts_with('\\')
        || has_windows_drive_prefix(raw_link_target)
    {
        return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
    }

    let entry_str = entry_rel_path
        .to_str()
        .ok_or_else(|| SealBoxError::UnsafePath(entry_rel_path.display().to_string()))?;
    let clean_entry = sanitize_archive_path(entry_str)?;

    let mut entry_parent_parts: Vec<String> = Vec::new();
    if let Some(parent) = clean_entry.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                entry_parent_parts.push(part.to_string_lossy().into_owned());
            }
        }
    }

    let mut stack: Vec<String> = match kind {
        LinkKind::Symlink => entry_parent_parts.clone(),
        LinkKind::Hardlink => Vec::new(),
    };

    let normalized_target = raw_link_target.replace('\\', "/");
    for comp in Path::new(&normalized_target).components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if !is_safe_path_component(&s) {
                    return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
                }
                stack.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
            }
        }
    }

    if stack.is_empty() {
        return Err(SealBoxError::UnsafePath(raw_link_target.to_string()));
    }

    verify_no_disk_symlink_chain(extract_root, &entry_parent_parts, &stack, raw_link_target)?;

    let mut resolved = extract_root.to_path_buf();
    for part in stack {
        resolved.push(part);
    }

    Ok(resolved)
}

/// Validates that a **symbolic link** target cannot escape `extract_root`.
///
/// Relative targets are resolved from `entry_rel_path`'s parent directory.
/// For archive-root-relative **hardlinks** (TAR/7z `kpid::kHardLink`), use
/// [`validate_hardlink_target`] or [`validate_link_target_with_kind`] with [`LinkKind::Hardlink`].
pub fn validate_link_target(
    extract_root: &Path,
    entry_rel_path: &Path,
    raw_link_target: &str,
) -> Result<PathBuf> {
    validate_link_target_with_kind(
        extract_root,
        entry_rel_path,
        raw_link_target,
        LinkKind::Symlink,
    )
}

/// Validates that a **symbolic link** target cannot escape `extract_root`.
pub fn validate_symlink_target(
    extract_root: &Path,
    entry_rel_path: &Path,
    raw_link_target: &str,
) -> Result<PathBuf> {
    validate_link_target_with_kind(
        extract_root,
        entry_rel_path,
        raw_link_target,
        LinkKind::Symlink,
    )
}

/// Validates that an archive-root-relative **hardlink** target (`kpid::kHardLink`) cannot escape `extract_root`.
pub fn validate_hardlink_target(
    extract_root: &Path,
    entry_rel_path: &Path,
    raw_link_target: &str,
) -> Result<PathBuf> {
    validate_link_target_with_kind(
        extract_root,
        entry_rel_path,
        raw_link_target,
        LinkKind::Hardlink,
    )
}
