use crate::archive::{ArchiveEntry, ArchiveSummary, CancelToken};
use crate::{Result, SealBoxError};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default maximum total uncompressed extraction size (16 GiB).
pub const DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default maximum entry count allowed before flagging an archive as suspicious.
pub const DEFAULT_MAX_ENTRY_COUNT: u32 = 500_000;
/// Default maximum uncompressed-to-packed ratio allowed for archives at or above `min_bytes_for_ratio_check`.
pub const DEFAULT_MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Default minimum uncompressed byte threshold before enforcing the compression ratio check (10 MiB).
pub const DEFAULT_MIN_BYTES_FOR_RATIO_CHECK: u64 = 10 * 1024 * 1024;

/// Directory name prefix used for per-process SealBox staging directories.
pub const TEMP_DIR_PREFIX: &str = "sealbox-tmp-";
/// Default upper bound for synchronous zero-overwriting when shredding temporary files (64 MiB).
pub const DEFAULT_SHRED_CAP_BYTES: u64 = 64 * 1024 * 1024;

static TEMP_NAME_COUNTER: AtomicU64 = AtomicU64::new(0);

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
// 1. Zip Bomb Guard
// ============================================================================

/// Configurable thresholds for offline Zip Bomb / decompression bomb detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZipBombPolicy {
    pub max_total_uncompressed_bytes: u64,
    pub max_entry_count: u32,
    pub max_compression_ratio: f64,
    pub min_bytes_for_ratio_check: u64,
}

impl Default for ZipBombPolicy {
    fn default() -> Self {
        Self {
            max_total_uncompressed_bytes: DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
            max_entry_count: DEFAULT_MAX_ENTRY_COUNT,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            min_bytes_for_ratio_check: DEFAULT_MIN_BYTES_FOR_RATIO_CHECK,
        }
    }
}

/// Result of static header-based Zip Bomb risk assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ZipBombAssessment {
    Safe,
    Suspicious {
        reason: String,
        estimated_uncompressed: u64,
        ratio: f64,
    },
}

impl ZipBombAssessment {
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Safe)
    }

    pub fn is_suspicious(&self) -> bool {
        matches!(self, Self::Suspicious { .. })
    }
}

/// Evaluates archive header metadata against a `ZipBombPolicy` before extraction begins.
pub fn assess_archive_bomb_risk(
    summary: &ArchiveSummary,
    policy: &ZipBombPolicy,
) -> ZipBombAssessment {
    let ratio = if summary.total_uncompressed_size == 0 || summary.total_packed_size == 0 {
        0.0
    } else {
        summary.total_uncompressed_size as f64 / summary.total_packed_size as f64
    };

    let mut reasons = Vec::new();

    if summary.total_uncompressed_size > policy.max_total_uncompressed_bytes {
        reasons.push(format!(
            "uncompressed size ({} bytes) exceeds limit ({} bytes)",
            summary.total_uncompressed_size, policy.max_total_uncompressed_bytes
        ));
    }

    if summary.entry_count > policy.max_entry_count {
        reasons.push(format!(
            "entry count ({}) exceeds limit ({})",
            summary.entry_count, policy.max_entry_count
        ));
    }

    if summary.total_uncompressed_size >= policy.min_bytes_for_ratio_check
        && summary.total_packed_size > 0
        && policy.max_compression_ratio.is_finite()
        && policy.max_compression_ratio > 0.0
        && ratio > policy.max_compression_ratio
    {
        reasons.push(format!(
            "compression ratio ({ratio:.2}x) exceeds limit ({:.2}x)",
            policy.max_compression_ratio
        ));
    }

    if reasons.is_empty() {
        ZipBombAssessment::Safe
    } else {
        ZipBombAssessment::Suspicious {
            reason: reasons.join("; "),
            estimated_uncompressed: summary.total_uncompressed_size,
            ratio,
        }
    }
}

/// Thread-safe streaming byte counter that aborts extraction if live output exceeds a byte budget.
#[derive(Debug)]
pub struct ZipBombTracker {
    max_bytes: u64,
    extracted_bytes: AtomicU64,
}

impl ZipBombTracker {
    pub fn new(max_total_uncompressed_bytes: u64) -> Self {
        Self {
            max_bytes: max_total_uncompressed_bytes,
            extracted_bytes: AtomicU64::new(0),
        }
    }

    pub fn from_policy(policy: &ZipBombPolicy) -> Self {
        Self::new(policy.max_total_uncompressed_bytes)
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn extracted_bytes(&self) -> u64 {
        self.extracted_bytes.load(Ordering::Acquire)
    }

    pub fn reset(&self) {
        self.extracted_bytes.store(0, Ordering::Release);
    }

    /// Adds `delta` newly extracted bytes to the running total.
    ///
    /// Immediately trips `cancel.cancel()` and returns `Err(SealBoxError::LimitExceeded(_))`
    /// if the cumulative byte count exceeds `max_bytes` or overflows `u64`.
    pub fn record_bytes(&self, delta: u64, cancel: &CancelToken) -> Result<()> {
        let mut current = self.extracted_bytes.load(Ordering::Acquire);
        let (new_total, overflowed) = loop {
            let (next, ovf) = match current.checked_add(delta) {
                Some(n) => (n, false),
                None => (u64::MAX, true),
            };
            match self.extracted_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break (next, ovf),
                Err(actual) => current = actual,
            }
        };

        if overflowed || new_total > self.max_bytes {
            cancel.cancel();
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({new_total}) exceeded limit ({})",
                self.max_bytes
            )));
        }

        Ok(())
    }

    /// Updates the tracker with a cumulative extracted byte count (e.g. from progress callbacks).
    ///
    /// Uses an atomic maximum so concurrent/out-of-order reports never regress the watermark.
    pub fn record_total_bytes(&self, total: u64, cancel: &CancelToken) -> Result<()> {
        let prev = self.extracted_bytes.fetch_max(total, Ordering::AcqRel);
        let observed = prev.max(total);

        if observed > self.max_bytes {
            cancel.cancel();
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded limit ({})",
                self.max_bytes
            )));
        }

        Ok(())
    }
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

#[cfg(windows)]
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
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

// ============================================================================
// 3. RAII Secure Temp File & Dir Manager
// ============================================================================

fn sanitize_temp_prefix(prefix: &str, fallback: &str) -> String {
    let cleaned: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn next_unique_name(prefix: &str, suffix: &str) -> String {
    let seq = TEMP_NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{nanos:x}-{seq:x}{suffix}")
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` is always safe to call and cannot fail.
    unsafe { geteuid() }
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o0100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        // Covers x86, x86_64, riscv32, riscv64, s390x, loongarch64, mips/mips64, sparc/sparc64.
        0o0400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        // Safe fallback on other Unix targets; post-open descriptor checks still reject symlinks.
        0
    }
}

#[cfg(unix)]
pub(crate) const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        // Covers x86, x86_64, arm, aarch64, powerpc/64, riscv32/64, s390x, loongarch64, m68k, etc.
        0o0004000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_eloop() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        62
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        90
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        62
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        // Covers x86, x86_64, arm, aarch64, powerpc/64, riscv32/64, s390x, loongarch64, etc.
        40
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        // Never false-positives as an OS errno; `is_symlink_open_error` falls back to `symlink_metadata`.
        -1
    }
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
#[cfg(windows)]
const WIN_FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;

fn process_temp_dir_name() -> &'static str {
    static DIR_NAME: OnceLock<String> = OnceLock::new();
    DIR_NAME.get_or_init(|| {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(32);
        for b in nonce {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        format!("{TEMP_DIR_PREFIX}{}-{hex}", std::process::id())
    })
}

fn process_temp_base_dir(base_dir: &Path) -> PathBuf {
    base_dir.join(process_temp_dir_name())
}

fn verify_secure_temp_dir(pid_dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(pid_dir)?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing to use unsafe temp staging directory: {}",
            pid_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_euid();
        if meta.uid() != expected_uid {
            return Err(SealBoxError::UnsafePath(format!(
                "temp staging directory not owned by current user (uid {} != {}): {}",
                meta.uid(),
                expected_uid,
                pid_dir.display()
            )));
        }
        let perms = meta.mode() & 0o777;
        if perms != 0o700 {
            return Err(SealBoxError::UnsafePath(format!(
                "temp staging directory has insecure permissions ({perms:04o}, expected 0700): {}",
                pid_dir.display()
            )));
        }
    }
    Ok(())
}

fn ensure_process_temp_dir(base_dir: &Path, pid_dir: &Path) -> Result<()> {
    for attempt in 0..8 {
        if !base_dir.exists() {
            fs::create_dir_all(base_dir)?;
        }

        let create_res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(pid_dir)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(pid_dir)
            }
        };

        match create_res {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(SealBoxError::Io(e)),
        }

        match verify_secure_temp_dir(pid_dir) {
            Ok(()) => return Ok(()),
            // A concurrent SecureTempDir drop may remove an empty pid_dir between create and verify.
            Err(SealBoxError::Io(e)) if e.kind() == ErrorKind::NotFound && attempt + 1 < 8 => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("loop always returns on the final attempt")
}

fn create_file_exclusive(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Rejects `path` with [`SealBoxError::UnsafePath`] if it already exists as a symlink or
/// Windows reparse point. Non-existent paths and normal files/directories return `Ok(())`.
pub fn reject_if_symlink_or_reparse(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(SealBoxError::UnsafePath(format!(
            "refusing to access or overwrite symlink/reparse point: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    }
}

/// Opens an existing regular file for reading without following symlinks or Windows reparse points,
/// using `O_NONBLOCK` on Unix so named pipes (FIFOs) never block indefinitely, and verifying
/// post-open handle metadata to eliminate local TOCTOU symlink/FIFO races.
pub fn open_regular_file_read_no_follow(path: &Path) -> Result<File> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(SealBoxError::NotFound(path.display().to_string()));
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing non-regular or symlink/reparse file: {}",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts.open(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SealBoxError::NotFound(path.display().to_string())
        } else if is_symlink_open_error(path, &err) {
            SealBoxError::UnsafePath(format!(
                "refusing to follow symlink/reparse point: {}",
                path.display()
            ))
        } else {
            SealBoxError::Io(err)
        }
    })?;

    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing non-regular or symlink/reparse file: {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Opens an existing regular file for reading while permitting user-specified symlinks to regular
/// files, using `O_NONBLOCK` on Unix + post-open `fstat` regular-file verification so named pipes
/// (FIFOs) and device nodes can never block indefinitely.
pub(crate) fn open_regular_file_read_nonblock(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nonblock());
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("path is not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Reads an existing UTF-8 regular file into memory without following symlinks/reparse points,
/// without blocking on FIFOs, and strictly enforcing a hard byte cap (`max_bytes`).
pub fn read_regular_file_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read;

    let file = open_regular_file_read_no_follow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let initial_cap = meta.len().min(max_bytes).min(1024 * 1024) as usize;
    let mut buf = Vec::with_capacity(initial_cap);
    let mut bounded = file.take(max_bytes.saturating_add(1));
    bounded.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }

    String::from_utf8(buf).map_err(|err| {
        SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("file '{}' is not valid UTF-8: {err}", path.display()),
        ))
    })
}

/// Opens a brand-new exclusive file (`create_new(true)`) with non-following OS flags
/// (`O_NOFOLLOW` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and optional `0o600` mode.
pub(crate) fn open_exclusive_new_file_no_follow(
    path: &Path,
    mode_0600: bool,
) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow());
        if mode_0600 {
            opts.mode(0o600);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _ = mode_0600;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("newly created file is not a regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err);
        }
    }
    Ok(file)
}

/// Exclusively creates a sibling temporary file beside `target` using a 128-bit CSPRNG nonce,
/// `create_new(true)` with retry on `AlreadyExists`, non-following OS flags (`O_NOFOLLOW` /
/// `FILE_FLAG_OPEN_REPARSE_POINT`), optional Unix `0o600` permissions, and post-open regular-file
/// verification.
pub(crate) fn create_exclusive_temp_sibling(
    target: &Path,
    tag: &str,
    mode_0600: bool,
) -> Result<(PathBuf, File)> {
    const MAX_ATTEMPTS: usize = 64;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let base_name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("sealbox"));
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());

    for _ in 0..MAX_ATTEMPTS {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut hex = String::with_capacity(32);
        for b in nonce {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0F) as usize] as char);
        }

        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(&base_name);
        tmp_name.push(format!(".{tag}.{hex}.tmp"));
        let candidate = match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };

        match open_exclusive_new_file_no_follow(&candidate, mode_0600) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) if is_symlink_open_error(&candidate, &e) => continue,
            Err(e) => return Err(SealBoxError::Io(e)),
        }
    }

    Err(SealBoxError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!("failed to allocate unique '{tag}' staging temporary file"),
    )))
}

/// Enforces `0o600` permissions on an existing regular file via a non-following descriptor
/// (`O_NOFOLLOW | O_NONBLOCK` + `fchmod`), rejecting symlinks and non-regular files (e.g. FIFOs)
/// with [`SealBoxError::UnsafePath`] without blocking.
#[cfg(unix)]
pub(crate) fn enforce_regular_file_mode_0600_if_present(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SealBoxError::Vault(format!(
                "failed to stat protected file before permission check: {e}"
            )));
        }
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "protected path is a symlink or non-regular file: {}",
            path.display()
        )));
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow() | unix_o_nonblock())
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if is_symlink_open_error(path, &e) => {
            return Err(SealBoxError::UnsafePath(format!(
                "refusing symlink at protected file path: {}",
                path.display()
            )));
        }
        Err(e) => {
            return Err(SealBoxError::Vault(format!(
                "failed to open protected file for permission check: {e}"
            )));
        }
    };

    let meta = file.metadata().map_err(|e| {
        SealBoxError::Vault(format!("failed to stat protected file descriptor: {e}"))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "protected path is not a regular file: {}",
            path.display()
        )));
    }
    if (meta.permissions().mode() & 0o7777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                SealBoxError::Vault(format!(
                    "failed to enforce 0600 permissions on protected file: {e}"
                ))
            })?;
    }
    Ok(())
}

fn create_dir_exclusive(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn open_file_write_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn is_symlink_open_error(path: &Path, err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(unix_eloop()) {
            return true;
        }
    }
    let _ = err;
    fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m))
}

/// Clears read-only attributes on a regular file via an already-opened non-following descriptor/handle
/// (`fchmod` on Unix, `SetFileInformationByHandle` on Windows), eliminating symlink TOCTOU and FIFO hangs.
fn clear_readonly_file_no_follow(path: &Path) -> std::io::Result<bool> {
    let pre_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Ok(false);
    }

    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(path)?
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .access_mode(WIN_FILE_READ_ATTRIBUTES | WIN_FILE_WRITE_ATTRIBUTES)
                .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?
        }
    };

    let fd_meta = file.metadata()?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Ok(false);
    }

    let mut perms = fd_meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o200);
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
        }
        file.set_permissions(perms)?;
    }
    Ok(true)
}

/// Clears read-only attributes on a directory via an already-opened non-following descriptor/handle.
fn clear_readonly_dir_no_follow(dir: &Path) {
    let Ok(pre_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_dir() {
        return;
    }

    let opened = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(dir)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .access_mode(WIN_FILE_READ_ATTRIBUTES | WIN_FILE_WRITE_ATTRIBUTES)
                .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
                .open(dir)
        }
    };
    let Ok(handle) = opened else {
        return;
    };
    let Ok(fd_meta) = handle.metadata() else {
        return;
    };
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_dir() {
        return;
    }
    let mut perms = fd_meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o700);
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
        }
        let _ = handle.set_permissions(perms);
    }
}

fn overwrite_file_with_zeros(path: &Path, max_shred_bytes: Option<u64>) -> Result<u64> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Ok(0);
    }

    let mut file = match open_file_write_no_follow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) if is_symlink_open_error(path, &e) => return Ok(0),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            match clear_readonly_file_no_follow(path) {
                Ok(true) => match open_file_write_no_follow(path) {
                    Ok(f) => f,
                    Err(e2) if e2.kind() == ErrorKind::NotFound => return Ok(0),
                    Err(e2) if is_symlink_open_error(path, &e2) => return Ok(0),
                    Err(e2) => return Err(SealBoxError::Io(e2)),
                },
                Ok(false) => return Ok(0),
                Err(e2) if e2.kind() == ErrorKind::NotFound => return Ok(0),
                Err(e2) if is_symlink_open_error(path, &e2) => return Ok(0),
                Err(e2) => return Err(SealBoxError::Io(e2)),
            }
        }
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    // Re-verify the opened descriptor/handle itself (TOCTOU-free) before writing any zeros.
    let fd_meta = file.metadata()?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Ok(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.uid() != current_euid() {
            return Ok(0);
        }
    }

    let file_len = fd_meta.len();
    let target_bytes = match max_shred_bytes {
        Some(cap) => file_len.min(cap),
        None => file_len,
    };

    if target_bytes == 0 {
        return Ok(0);
    }

    file.seek(SeekFrom::Start(0))?;

    let zeros = [0u8; 16 * 1024];
    let mut remaining = target_bytes;
    while remaining > 0 {
        let chunk = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..chunk])?;
        remaining -= chunk as u64;
    }

    file.flush()?;
    let _ = file.sync_data();
    Ok(target_bytes)
}

fn remove_symlink_entry(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(file_err) => match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SealBoxError::Io(file_err)),
        },
    }
}

fn shred_and_remove_file(path: &Path, max_shred_bytes: Option<u64>) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&meta) {
        return remove_symlink_entry(path);
    }

    let shred_res = overwrite_file_with_zeros(path, max_shred_bytes);

    let remove_res = match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    };

    shred_res?;
    remove_res
}

fn shred_and_remove_dir(dir: &Path, max_shred_bytes: Option<u64>) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&meta) {
        return remove_symlink_entry(dir);
    }

    if !meta.is_dir() {
        return shred_and_remove_file(dir, max_shred_bytes);
    }

    clear_readonly_dir_no_follow(dir);

    let mut first_err: Option<SealBoxError> = None;

    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry_res in entries {
                match entry_res {
                    Ok(entry) => {
                        let child_path = entry.path();
                        let child_res = match fs::symlink_metadata(&child_path) {
                            Ok(child_meta) => {
                                if is_symlink_or_reparse(&child_meta) {
                                    remove_symlink_entry(&child_path)
                                } else if child_meta.is_dir() {
                                    shred_and_remove_dir(&child_path, max_shred_bytes)
                                } else {
                                    shred_and_remove_file(&child_path, max_shred_bytes)
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                            Err(e) => Err(SealBoxError::Io(e)),
                        };
                        if let Err(err) = child_res {
                            first_err.get_or_insert(err);
                        }
                    }
                    Err(e) => {
                        first_err.get_or_insert(SealBoxError::Io(e));
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            first_err.get_or_insert(SealBoxError::Io(e));
        }
    }

    match fs::remove_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            first_err.get_or_insert(SealBoxError::Io(e));
        }
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn try_remove_empty_dir(dir: &Path) {
    let _ = fs::remove_dir(dir);
}

/// RAII temporary file created inside a dedicated `sealbox-tmp-<pid>` directory.
///
/// On `Drop` (or explicit `close()`), the file is overwritten with zeros (up to
/// `max_shred_bytes`, or the entire file when `None`), flushed, and unlinked.
#[derive(Debug)]
pub struct SecureTempFile {
    path: PathBuf,
    pid_dir: PathBuf,
    max_shred_bytes: Option<u64>,
    cleaned: bool,
}

impl SecureTempFile {
    /// Creates a new uniquely named `SecureTempFile` under the OS temp directory.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, "file")
    }

    /// Creates a new uniquely named `SecureTempFile` under `<base_dir>/sealbox-tmp-<pid>/`.
    pub fn new_in(base_dir: &Path) -> Result<Self> {
        Self::new_in_with_prefix(base_dir, "file")
    }

    /// Creates a new uniquely named `SecureTempFile` with a custom filename prefix under the OS temp directory.
    pub fn with_prefix(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, prefix)
    }

    /// Creates a new uniquely named `SecureTempFile` with a custom filename prefix under `<base_dir>/sealbox-tmp-<pid>-<nonce>/`.
    pub fn new_in_with_prefix(base_dir: &Path, prefix: &str) -> Result<Self> {
        let pid_dir = process_temp_base_dir(base_dir);
        let safe_prefix = sanitize_temp_prefix(prefix, "file");
        ensure_process_temp_dir(base_dir, &pid_dir)?;

        for _ in 0..64 {
            let candidate = pid_dir.join(next_unique_name(&safe_prefix, ".tmp"));
            match create_file_exclusive(&candidate) {
                Ok(_file) => {
                    return Ok(Self {
                        path: candidate,
                        pid_dir,
                        max_shred_bytes: Some(DEFAULT_SHRED_CAP_BYTES),
                        cleaned: false,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Concurrent drop may have removed an empty pid_dir between ensure and open.
                    ensure_process_temp_dir(base_dir, &pid_dir)?;
                    continue;
                }
                Err(e) => return Err(SealBoxError::Io(e)),
            }
        }

        Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique secure temporary file",
        )))
    }

    /// Configures the zero-overwrite cap (`None` overwrites the entire file regardless of size).
    pub fn with_max_shred_bytes(mut self, max_shred_bytes: Option<u64>) -> Self {
        self.max_shred_bytes = max_shred_bytes;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly shreds and deletes the temporary file, returning any I/O error.
    pub fn close(mut self) -> Result<()> {
        self.cleaned = true;
        let res = shred_and_remove_file(&self.path, self.max_shred_bytes);
        try_remove_empty_dir(&self.pid_dir);
        res
    }
}

impl Drop for SecureTempFile {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            let _ = shred_and_remove_file(&self.path, self.max_shred_bytes);
            try_remove_empty_dir(&self.pid_dir);
        }
    }
}

/// RAII temporary directory created inside a dedicated `sealbox-tmp-<pid>` directory.
///
/// On `Drop` (or explicit `close()`), all contained regular files are securely shredded with zeros
/// (without following symlinks) before removing the entire directory tree.
#[derive(Debug)]
pub struct SecureTempDir {
    path: PathBuf,
    pid_dir: PathBuf,
    max_shred_bytes: Option<u64>,
    cleaned: bool,
}

impl SecureTempDir {
    /// Creates a new uniquely named `SecureTempDir` under the OS temp directory.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, "dir")
    }

    /// Creates a new uniquely named `SecureTempDir` under `<base_dir>/sealbox-tmp-<pid>/`.
    pub fn new_in(base_dir: &Path) -> Result<Self> {
        Self::new_in_with_prefix(base_dir, "dir")
    }

    /// Creates a new uniquely named `SecureTempDir` with a custom directory prefix under the OS temp directory.
    pub fn with_prefix(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, prefix)
    }

    /// Creates a new uniquely named `SecureTempDir` with a custom directory prefix under `<base_dir>/sealbox-tmp-<pid>-<nonce>/`.
    pub fn new_in_with_prefix(base_dir: &Path, prefix: &str) -> Result<Self> {
        let pid_dir = process_temp_base_dir(base_dir);
        let safe_prefix = sanitize_temp_prefix(prefix, "dir");
        ensure_process_temp_dir(base_dir, &pid_dir)?;

        for _ in 0..64 {
            let candidate = pid_dir.join(next_unique_name(&safe_prefix, ""));
            match create_dir_exclusive(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        pid_dir,
                        max_shred_bytes: Some(DEFAULT_SHRED_CAP_BYTES),
                        cleaned: false,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    ensure_process_temp_dir(base_dir, &pid_dir)?;
                    continue;
                }
                Err(e) => return Err(SealBoxError::Io(e)),
            }
        }

        Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique secure temporary directory",
        )))
    }

    /// Configures the per-file zero-overwrite cap (`None` overwrites every file in full).
    pub fn with_max_shred_bytes(mut self, max_shred_bytes: Option<u64>) -> Self {
        self.max_shred_bytes = max_shred_bytes;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly shreds all contained files and deletes the directory tree, returning any I/O error.
    pub fn close(mut self) -> Result<()> {
        self.cleaned = true;
        let res = shred_and_remove_dir(&self.path, self.max_shred_bytes);
        try_remove_empty_dir(&self.pid_dir);
        res
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            let _ = shred_and_remove_dir(&self.path, self.max_shred_bytes);
            try_remove_empty_dir(&self.pid_dir);
        }
    }
}

fn newest_modified_time(dir: &Path, dir_meta: &fs::Metadata) -> Option<SystemTime> {
    let mut newest = dir_meta.modified().ok();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(ts) = fs::symlink_metadata(entry.path()).and_then(|meta| meta.modified()) {
                newest = Some(match newest {
                    Some(current) if current >= ts => current,
                    _ => ts,
                });
            }
        }
    }
    newest
}

/// Cleans up orphaned `sealbox-tmp-*` staging directories inside `base_dir` whose age is at least
/// `max_age_secs`, skipping the active process's own `sealbox-tmp-<current_pid>` directory.
///
/// Returns the number of stale `sealbox-tmp-*` directories successfully removed.
pub fn sweep_stale_temp_dirs(base_dir: &Path, max_age_secs: u64) -> usize {
    let entries = match fs::read_dir(base_dir) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };

    let now = SystemTime::now();
    let current_pid_dir = process_temp_dir_name();
    let legacy_pid_dir = format!("{TEMP_DIR_PREFIX}{}", std::process::id());
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };

        if !name_str.starts_with(TEMP_DIR_PREFIX)
            || name_str == current_pid_dir
            || name_str == legacy_pid_dir
        {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != current_euid() {
                continue;
            }
        }

        let is_stale = if max_age_secs == 0 {
            true
        } else {
            newest_modified_time(&path, &meta)
                .and_then(|ts| now.duration_since(ts).ok())
                .is_some_and(|age| age >= Duration::from_secs(max_age_secs))
        };

        if !is_stale {
            continue;
        }

        let _ = shred_and_remove_dir(&path, Some(DEFAULT_SHRED_CAP_BYTES));
        if !path.exists() {
            removed += 1;
        }
    }

    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchiveFormat;

    struct TestSandbox {
        path: PathBuf,
    }

    impl TestSandbox {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sealbox-sec-test-{}-{}-{}",
                std::process::id(),
                label,
                next_unique_name("sbx", "")
            ));
            fs::create_dir_all(&dir).expect("create test sandbox dir");
            Self { path: dir }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_summary(entry_count: u32, uncompressed: u64, packed: u64) -> ArchiveSummary {
        ArchiveSummary {
            format: ArchiveFormat::Zip,
            entry_count,
            total_uncompressed_size: uncompressed,
            total_packed_size: packed,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            is_solid: false,
        }
    }

    fn make_entry(index: u32, path: &str, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size: if is_dir { 0 } else { 128 },
            packed_size: if is_dir { 0 } else { 64 },
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    // ------------------------------------------------------------------------
    // Existing sanitize_archive_path tests (kept intact) + hardened path rules
    // ------------------------------------------------------------------------

    #[test]
    fn accepts_normal_relative_paths() {
        let p = sanitize_archive_path("folder/sub\\file.txt").unwrap();
        assert_eq!(p, PathBuf::from("folder").join("sub").join("file.txt"));
        assert!(sanitize_archive_path(".gitignore").is_ok());
        assert!(sanitize_archive_path("dir/.DS_Store").is_ok());
        assert!(sanitize_archive_path("My Archive (2026)/测试文档.txt").is_ok());
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        assert!(sanitize_archive_path("../evil.exe").is_err());
        assert!(sanitize_archive_path("a/../../evil.exe").is_err());
        assert!(sanitize_archive_path("/etc/passwd").is_err());
        assert!(sanitize_archive_path("C:\\Windows\\system32\\cmd.exe").is_err());
        assert!(sanitize_archive_path("bad\0name").is_err());
    }

    #[test]
    fn windows_reserved_device_names_cover_all_devices_and_extensions() {
        let reserved = [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "CONIN$",
            "conin$",
            "CONOUT$",
            "ConOut$",
            "COM1",
            "COM5",
            "com9",
            "LPT1",
            "LPT4",
            "lpt9",
            "CON.txt",
            "con .txt",
            "NUL   .tar.gz",
            "CONIN$ .log",
            "CONOUT$.bin",
            "com1 .exe",
            "LPT9.data",
            "AUX   ",
        ];
        for name in reserved {
            assert!(
                is_windows_reserved_device_name(name),
                "expected '{name}' to be recognized as a Windows reserved device name"
            );
        }

        let safe = [
            "",
            ".hidden",
            "COM0",
            "LPT0",
            "COM10",
            "LPT10",
            "CON_extracted",
            "CONSOLE",
            "NULLED.txt",
            "CONIN",
            "CONOUT",
            "file.CON",
            "文档.txt",
        ];
        for name in safe {
            assert!(
                !is_windows_reserved_device_name(name),
                "expected '{name}' NOT to be flagged as a Windows reserved device name"
            );
        }
    }

    #[test]
    fn is_safe_path_component_and_sanitize_archive_path_reject_all_unsafe_patterns() {
        assert!(!is_safe_path_component(""));
        assert!(!is_safe_path_component("."));
        assert!(!is_safe_path_component(".."));
        assert!(!is_safe_path_component("a/b"));
        assert!(!is_safe_path_component("a\\b"));

        // Colons anywhere (drive prefixes, NTFS ADS)
        for bad in ["C:", "C:rel", "file.txt:Zone.Identifier", ":stream", "a:b"] {
            assert!(!is_safe_path_component(bad), "should reject '{bad}'");
            assert!(sanitize_archive_path(bad).is_err(), "should reject '{bad}'");
            assert!(
                sanitize_archive_path(&format!("dir/{bad}")).is_err(),
                "should reject 'dir/{bad}'"
            );
        }

        // C0 controls (0x00..=0x1F) and DEL (0x7F)
        for code in (0x00u8..=0x1Fu8).chain(std::iter::once(0x7Fu8)) {
            let name = format!("bad{}name.txt", code as char);
            assert!(
                !is_safe_path_component(&name),
                "should reject control char 0x{code:02X}"
            );
            assert!(
                sanitize_archive_path(&format!("dir/{name}")).is_err(),
                "sanitize_archive_path should reject control char 0x{code:02X}"
            );
        }

        // Win32 illegal characters
        for ch in ['<', '>', '"', '|', '?', '*'] {
            let name = format!("bad{ch}name.txt");
            assert!(!is_safe_path_component(&name), "should reject '{ch}'");
            assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
        }

        // Trailing ASCII spaces and dots
        for bad in ["file.txt ", "file.txt.", "dir .", "...", ".. "] {
            assert!(!is_safe_path_component(bad), "should reject '{bad}'");
            assert!(sanitize_archive_path(&format!("ok/{bad}")).is_err());
        }

        // Windows reserved device names
        for bad in [
            "CON",
            "con.txt",
            "NUL .bin",
            "CONIN$",
            "CONOUT$.log",
            "COM1",
            "LPT9.txt",
        ] {
            assert!(!is_safe_path_component(bad), "should reject '{bad}'");
            assert!(sanitize_archive_path(&format!("sub/{bad}")).is_err());
        }

        // Unicode Bidi overrides / isolates / marks
        let bidi_chars = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        for ch in bidi_chars {
            let name = format!("gpj.{ch}exe");
            assert!(
                !is_safe_path_component(&name),
                "should reject Bidi control U+{:04X}",
                ch as u32
            );
            assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
        }

        // Trailing Unicode whitespace / BOM / zero-width space
        let trailing_ws = [
            '\u{00A0}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}',
            '\u{2006}', '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{200B}', '\u{202F}',
            '\u{205F}', '\u{3000}', '\u{FEFF}',
        ];
        for ch in trailing_ws {
            let name = format!("doc.pdf{ch}");
            assert!(
                !is_safe_path_component(&name),
                "should reject trailing Unicode whitespace U+{:04X}",
                ch as u32
            );
            assert!(sanitize_archive_path(&format!("dir/{name}")).is_err());
        }

        // Valid components pass
        for ok in ["README.md", ".env", "a.b.c", "file name.txt", "文档_2026.7z"] {
            assert!(is_safe_path_component(ok), "should accept '{ok}'");
        }
    }

    #[test]
    fn detect_path_collisions_handles_duplicates_and_file_dir_clashes() {
        // Clean archive (explicit dirs both before and after children) has zero collisions.
        let clean = vec![
            make_entry(0, "dir/", true),
            make_entry(1, "dir/a.txt", false),
            make_entry(2, "other/b.txt", false),
            make_entry(3, "other/", true),
        ];
        assert!(detect_path_collisions(&clean).is_empty());

        // Exact duplicates (including separator normalization and leading `./`).
        let exact = vec![
            make_entry(0, "dir/file.txt", false),
            make_entry(1, "dir\\file.txt", false),
            make_entry(2, "./dir/file.txt", false),
        ];
        let exact_hits = detect_path_collisions(&exact);
        assert_eq!(exact_hits.len(), 2);
        assert_eq!(exact_hits[0].kind, PathCollisionKind::ExactDuplicate);
        assert_eq!(exact_hits[0].first_index, 0);
        assert_eq!(exact_hits[0].second_index, 1);
        assert_eq!(exact_hits[1].kind, PathCollisionKind::ExactDuplicate);
        assert_eq!(exact_hits[1].first_index, 0);
        assert_eq!(exact_hits[1].second_index, 2);

        // Case-insensitive duplicates.
        let ci = vec![
            make_entry(0, "Docs/README.md", false),
            make_entry(1, "docs/readme.md", false),
        ];
        let ci_hits = detect_path_collisions(&ci);
        assert_eq!(
            ci_hits,
            vec![PathCollision {
                first_index: 0,
                second_index: 1,
                first_path: "Docs/README.md".to_string(),
                second_path: "docs/readme.md".to_string(),
                kind: PathCollisionKind::CaseInsensitiveDuplicate,
            }]
        );

        // Forward ancestor clash (`doc.pdf` file followed by `doc.pdf/a.cmd`).
        let forward_clash = vec![
            make_entry(0, "doc.pdf", false),
            make_entry(1, "doc.pdf/a.cmd", false),
        ];
        let forward_hits = detect_path_collisions(&forward_clash);
        assert_eq!(
            forward_hits,
            vec![PathCollision {
                first_index: 0,
                second_index: 1,
                first_path: "doc.pdf".to_string(),
                second_path: "doc.pdf/a.cmd".to_string(),
                kind: PathCollisionKind::FileDirConflict,
            }]
        );

        // Reverse & case-insensitive ancestor clash (`Doc.pdf/a.cmd` followed by `doc.pdf`).
        let reverse_clash = vec![
            make_entry(0, "Doc.pdf/a.cmd", false),
            make_entry(1, "doc.pdf", false),
        ];
        let reverse_hits = detect_path_collisions(&reverse_clash);
        assert_eq!(
            reverse_hits,
            vec![PathCollision {
                first_index: 0,
                second_index: 1,
                first_path: "Doc.pdf/a.cmd".to_string(),
                second_path: "doc.pdf".to_string(),
                kind: PathCollisionKind::FileDirConflict,
            }]
        );

        // Same-path file vs explicit directory conflict.
        let same_path_clash = vec![
            make_entry(0, "Payload/", true),
            make_entry(1, "payload", false),
        ];
        let same_hits = detect_path_collisions(&same_path_clash);
        assert_eq!(same_hits.len(), 1);
        assert_eq!(same_hits[0].kind, PathCollisionKind::FileDirConflict);

        // Serde roundtrip check.
        let json = serde_json::to_string(&forward_hits[0]).expect("serialize PathCollision");
        let parsed: PathCollision =
            serde_json::from_str(&json).expect("deserialize PathCollision");
        assert_eq!(parsed, forward_hits[0]);
    }

    #[test]
    fn sanitize_for_terminal_escapes_c0_c1_and_bidi_controls() {
        assert_eq!(
            sanitize_for_terminal("normal/测试_文档-2026.txt"),
            "normal/测试_文档-2026.txt"
        );
        assert_eq!(
            sanitize_for_terminal("\x1b[31mRED\x1b[0m"),
            "\\x1B[31mRED\\x1B[0m"
        );
        assert_eq!(
            sanitize_for_terminal("a\0b\rc\nd\te\x7Ff"),
            "a\\x00b\\x0Dc\\x0Ad\\x09e\\x7Ff"
        );
        assert_eq!(
            sanitize_for_terminal("csi\u{0080}\u{009B}2J\u{009F}"),
            "csi\\x80\\x9B2J\\x9F"
        );
        assert_eq!(
            sanitize_for_terminal("gpj.\u{202E}exe"),
            "gpj.\\u{202E}exe"
        );
        assert_eq!(
            sanitize_for_terminal("\u{061C}\u{200E}\u{200F}\u{202A}\u{2066}x\u{2069}"),
            "\\u{061C}\\u{200E}\\u{200F}\\u{202A}\\u{2066}x\\u{2069}"
        );

        // Verify output contains no raw C0, C1, or Bidi control characters.
        let hostile: String = (0x00u32..=0x1Fu32)
            .chain(0x7Fu32..=0x9Fu32)
            .chain(0x202Au32..=0x202Eu32)
            .chain(0x2066u32..=0x2069u32)
            .chain([0x061Cu32, 0x200Eu32, 0x200Fu32])
            .filter_map(char::from_u32)
            .collect();
        let cleaned = sanitize_for_terminal(&hostile);
        assert!(cleaned.chars().all(|c| {
            let code = c as u32;
            !matches!(code, 0x00..=0x1F | 0x7F..=0x9F) && !is_bidi_control(c)
        }));
    }

    // ------------------------------------------------------------------------
    // Zip Bomb Guard tests
    // ------------------------------------------------------------------------

    #[test]
    fn zip_bomb_policy_defaults_and_serde_roundtrip() {
        let policy = ZipBombPolicy::default();
        assert_eq!(
            policy.max_total_uncompressed_bytes,
            16 * 1024 * 1024 * 1024
        );
        assert_eq!(policy.max_entry_count, 500_000);
        assert_eq!(policy.max_compression_ratio.to_bits(), 100.0_f64.to_bits());
        assert_eq!(policy.min_bytes_for_ratio_check, 10 * 1024 * 1024);

        let json = serde_json::to_string(&policy).expect("serialize policy");
        let decoded: ZipBombPolicy = serde_json::from_str(&json).expect("deserialize policy");
        assert_eq!(decoded, policy);
    }

    #[test]
    fn assess_safe_normal_archive() {
        let policy = ZipBombPolicy::default();
        let summary = make_summary(1_200, 250 * 1024 * 1024, 50 * 1024 * 1024);
        assert_eq!(
            assess_archive_bomb_risk(&summary, &policy),
            ZipBombAssessment::Safe
        );
    }

    #[test]
    fn assess_small_highly_compressible_text_does_not_false_positive() {
        let policy = ZipBombPolicy::default();
        // 2 MiB uncompressed from 1 KiB packed => 2048x ratio, but below 10 MiB threshold.
        let summary = make_summary(1, 2 * 1024 * 1024, 1024);
        assert_eq!(
            assess_archive_bomb_risk(&summary, &policy),
            ZipBombAssessment::Safe
        );
    }

    #[test]
    fn assess_flags_high_compression_ratio_above_threshold() {
        let policy = ZipBombPolicy::default();
        // 50 MiB uncompressed from 100 KiB packed => 512x ratio, above 10 MiB threshold.
        let summary = make_summary(5, 50 * 1024 * 1024, 100 * 1024);
        let assessment = assess_archive_bomb_risk(&summary, &policy);
        match assessment {
            ZipBombAssessment::Suspicious {
                reason,
                estimated_uncompressed,
                ratio,
            } => {
                assert!(reason.contains("ratio"), "unexpected reason: {reason}");
                assert_eq!(estimated_uncompressed, 50 * 1024 * 1024);
                assert!(ratio > 500.0);
            }
            ZipBombAssessment::Safe => panic!("expected Suspicious assessment"),
        }
    }

    #[test]
    fn assess_flags_excessive_uncompressed_size_and_entry_count() {
        let policy = ZipBombPolicy {
            max_total_uncompressed_bytes: 1024,
            max_entry_count: 10,
            max_compression_ratio: 100.0,
            min_bytes_for_ratio_check: 10 * 1024 * 1024,
        };

        let too_big = make_summary(1, 2048, 2048);
        assert!(assess_archive_bomb_risk(&too_big, &policy).is_suspicious());

        let too_many = make_summary(11, 512, 512);
        assert!(assess_archive_bomb_risk(&too_many, &policy).is_suspicious());
    }

    #[test]
    fn assess_handles_zero_packed_size_cleanly() {
        let policy = ZipBombPolicy::default();
        let summary = make_summary(3, 20 * 1024 * 1024, 0);
        assert!(assess_archive_bomb_risk(&summary, &policy).is_safe());
    }

    #[test]
    fn tracker_trips_cancel_and_returns_limit_exceeded() {
        let tracker = ZipBombTracker::new(100);
        let cancel = CancelToken::new();

        tracker.record_bytes(40, &cancel).unwrap();
        tracker.record_bytes(60, &cancel).unwrap();
        assert_eq!(tracker.extracted_bytes(), 100);
        assert!(!cancel.is_cancelled());

        let err = tracker.record_bytes(1, &cancel).unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert!(cancel.is_cancelled());
        assert_eq!(tracker.extracted_bytes(), 101);
    }

    #[test]
    fn tracker_prevents_u64_overflow_bypass() {
        let tracker = ZipBombTracker::new(u64::MAX);
        let cancel = CancelToken::new();

        tracker.record_bytes(10, &cancel).unwrap();
        let err = tracker.record_bytes(u64::MAX, &cancel).unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn tracker_is_thread_safe_under_concurrent_updates() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ZipBombTracker>();

        let tracker = ZipBombTracker::new(500);
        let cancel = CancelToken::new();

        let exceeded_count = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                handles.push(scope.spawn(|| {
                    let mut tripped = 0usize;
                    for _ in 0..20 {
                        if matches!(
                            tracker.record_bytes(10, &cancel),
                            Err(SealBoxError::LimitExceeded(_))
                        ) {
                            tripped += 1;
                        }
                    }
                    tripped
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("thread panicked"))
                .sum::<usize>()
        });

        // 8 * 20 * 10 = 1600 bytes total against a 500-byte budget => 110 calls must fail.
        assert_eq!(tracker.extracted_bytes(), 1600);
        assert_eq!(exceeded_count, 110);
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn tracker_record_total_bytes_tracks_monotonic_watermark() {
        let tracker = ZipBombTracker::new(1000);
        let cancel = CancelToken::new();

        tracker.record_total_bytes(600, &cancel).unwrap();
        tracker.record_total_bytes(300, &cancel).unwrap();
        assert_eq!(tracker.extracted_bytes(), 600);
        assert!(!cancel.is_cancelled());

        let err = tracker.record_total_bytes(1001, &cancel).unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert!(cancel.is_cancelled());
    }

    // ------------------------------------------------------------------------
    // Symlink / Hardlink Escape Guard tests
    // ------------------------------------------------------------------------

    #[test]
    fn validate_link_target_accepts_valid_internal_links() {
        let root = Path::new("/tmp/sealbox_extract");

        let sibling =
            validate_link_target(root, Path::new("dir/sub/link"), "target.txt").unwrap();
        assert_eq!(sibling, root.join("dir").join("sub").join("target.txt"));

        let parent_dir =
            validate_link_target(root, Path::new("dir/sub/link"), "../other/file.txt").unwrap();
        assert_eq!(parent_dir, root.join("dir").join("other").join("file.txt"));

        let back_to_root =
            validate_link_target(root, Path::new("dir/sub/link"), "../../top.txt").unwrap();
        assert_eq!(back_to_root, root.join("top.txt"));

        let backslash_rel =
            validate_link_target(root, Path::new("dir\\sub\\link"), "..\\sibling.txt").unwrap();
        assert_eq!(backslash_rel, root.join("dir").join("sibling.txt"));

        let dot_self =
            validate_link_target(root, Path::new("dir/link"), "./nested/../keep.txt").unwrap();
        assert_eq!(dot_self, root.join("dir").join("keep.txt"));
    }

    #[test]
    fn validate_link_target_rejects_escape_and_illegal_targets() {
        let root = Path::new("/tmp/sealbox_extract");

        // Escapes above extract_root via `..`
        assert!(validate_link_target(root, Path::new("link"), "../outside.txt").is_err());
        assert!(
            validate_link_target(root, Path::new("a/b/link"), "../../../outside.txt").is_err()
        );
        assert!(
            validate_link_target(root, Path::new("link"), "sub/../../outside.txt").is_err()
        );
        assert!(
            validate_link_target(root, Path::new("a/link"), "..\\..\\outside.txt").is_err()
        );

        // Absolute, UNC, device, drive-prefixed, NUL, and empty targets
        assert!(validate_link_target(root, Path::new("a/link"), "/etc/passwd").is_err());
        assert!(validate_link_target(root, Path::new("a/link"), "\\Windows\\win.ini").is_err());
        assert!(validate_link_target(root, Path::new("a/link"), "\\\\server\\share\\x").is_err());
        assert!(
            validate_link_target(root, Path::new("a/link"), "C:\\Windows\\System32\\cmd.exe")
                .is_err()
        );
        assert!(validate_link_target(root, Path::new("a/link"), "C:/Windows/win.ini").is_err());
        assert!(validate_link_target(root, Path::new("a/link"), "C:relative.txt").is_err());
        assert!(validate_link_target(root, Path::new("a/link"), "bad\0target").is_err());
        assert!(validate_link_target(root, Path::new("a/link"), "").is_err());

        // Unsafe entry path or empty root
        assert!(validate_link_target(root, Path::new("../link"), "ok.txt").is_err());
        assert!(validate_link_target(Path::new(""), Path::new("link"), "ok.txt").is_err());
    }

    #[test]
    fn validate_hardlink_target_resolves_relative_to_extract_root() {
        let root = Path::new("/tmp/sealbox_extract");

        // Nested hardlink whose target is root-relative (TAR/7z kpid::kHardLink):
        // `a/b/c/link -> ../../outside.txt` MUST be rejected because hardlinks resolve from root!
        assert!(
            validate_hardlink_target(root, Path::new("a/b/c/link"), "../../outside.txt").is_err(),
            "hardlink escaping extract_root must be rejected even from a nested entry path"
        );
        assert!(
            validate_link_target_with_kind(
                root,
                Path::new("a/b/c/link"),
                "../outside.txt",
                LinkKind::Hardlink
            )
            .is_err()
        );
        assert!(
            validate_hardlink_target(root, Path::new("a/b/c/link"), "dir/../../outside.txt")
                .is_err()
        );
        // Hardlink pointing to extract_root itself (`.`) is invalid
        assert!(validate_hardlink_target(root, Path::new("a/b/link"), ".").is_err());

        // Valid root-relative hardlinks inside extract_root succeed
        let ok1 = validate_hardlink_target(root, Path::new("a/b/c/link"), "a/target.txt").unwrap();
        assert_eq!(ok1, root.join("a").join("target.txt"));

        let ok2 =
            validate_hardlink_target(root, Path::new("a/b/c/link"), "x/y/../z.txt").unwrap();
        assert_eq!(ok2, root.join("x").join("z.txt"));
    }

    #[test]
    fn validate_link_target_rejects_empty_resolved_stack_and_unsafe_components() {
        let root = Path::new("/tmp/sealbox_extract");

        // Resolving to extract_root itself (`stack.is_empty()`) must be rejected for BOTH kinds.
        assert!(validate_symlink_target(root, Path::new("link"), ".").is_err());
        assert!(validate_symlink_target(root, Path::new("link"), "./").is_err());
        assert!(validate_symlink_target(root, Path::new("a/link"), "..").is_err());
        assert!(validate_symlink_target(root, Path::new("a/b/link"), "../..").is_err());
        assert!(validate_hardlink_target(root, Path::new("a/link"), ".").is_err());
        assert!(validate_hardlink_target(root, Path::new("a/link"), "sub/..").is_err());

        // Link targets must obey unified `is_safe_path_component` rules.
        let bad_targets = [
            "CON.txt",
            "sub/NUL .bin",
            "CONIN$",
            "file.txt:Zone.Identifier",
            "sub/target ",
            "sub/target.",
            "sub/target\u{00A0}",
            "sub/target\u{3000}",
            "sub/gpj.\u{202E}exe",
            "sub/bad*name.txt",
            "sub/bad?name.txt",
            "sub/bad\x1fname.txt",
            "sub/bad\x7fname.txt",
        ];
        for target in bad_targets {
            assert!(
                validate_symlink_target(root, Path::new("dir/link"), target).is_err(),
                "symlink target '{target}' must be rejected"
            );
            assert!(
                validate_hardlink_target(root, Path::new("dir/link"), target).is_err(),
                "hardlink target '{target}' must be rejected"
            );
        }
    }

    #[test]
    fn validate_link_target_detects_existing_on_disk_junction_or_symlink_chain() {
        let sandbox = TestSandbox::new("link_chain");
        let root = sandbox.path().join("extract_root");
        let outside = sandbox.path().join("outside");
        fs::create_dir_all(root.join("a").join("b")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let hop1 = root.join("a").join("b").join("l1");
        let created_link = create_test_dir_link(&hop1, &root);
        if created_link {
            // Even though `a/b/l1/l2 -> ../outside.txt` looks lexically inside `extract_root`,
            // `a/b/l1` is a symlink/junction on disk so it MUST be rejected!
            assert!(
                validate_symlink_target(&root, Path::new("a/b/l1/l2"), "../outside.txt").is_err()
            );
            assert!(
                validate_hardlink_target(&root, Path::new("a/b/l1/l2"), "a/b/l1/target.txt")
                    .is_err()
            );
            let _ = remove_symlink_entry(&hop1);
        }
    }

    fn create_test_dir_link(link_path: &Path, target_dir: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_dir, link_path).is_ok()
        }
        #[cfg(windows)]
        {
            // Try directory symlink first; fall back to unprivileged NTFS junction (`mklink /J`).
            if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
                return true;
            }
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .is_ok_and(|o| o.status.success())
        }
    }

    // ------------------------------------------------------------------------
    // RAII Secure Temp File & Dir Manager tests
    // ------------------------------------------------------------------------

    #[test]
    fn overwrite_file_with_zeros_shreds_full_and_capped_bytes() {
        let sandbox = TestSandbox::new("shred");

        let full_path = sandbox.path().join("secret_full.bin");
        fs::write(&full_path, b"TOP-SECRET-KEY-MATERIAL-1234567890").unwrap();
        let wiped = overwrite_file_with_zeros(&full_path, None).unwrap();
        assert_eq!(wiped, 34);
        assert_eq!(fs::read(&full_path).unwrap(), vec![0u8; 34]);

        let capped_path = sandbox.path().join("secret_capped.bin");
        fs::write(&capped_path, b"ABCDEFGHIJ").unwrap();
        let wiped_cap = overwrite_file_with_zeros(&capped_path, Some(4)).unwrap();
        assert_eq!(wiped_cap, 4);
        assert_eq!(fs::read(&capped_path).unwrap(), b"\0\0\0\0EFGHIJ");
    }

    #[test]
    fn secure_temp_file_creates_under_pid_dir_and_cleans_up_on_drop() {
        let sandbox = TestSandbox::new("tmpfile");
        let expected_pid_dir = process_temp_base_dir(sandbox.path());
        let expected_prefix = format!("{TEMP_DIR_PREFIX}{}-", std::process::id());
        let dir_name = expected_pid_dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("pid dir filename");
        assert!(
            dir_name.starts_with(&expected_prefix) && dir_name.len() == expected_prefix.len() + 32,
            "staging temp dir must include 128-bit random hex nonce, got: {dir_name}"
        );

        let created_path = {
            let tmp = SecureTempFile::new_in_with_prefix(sandbox.path(), "payload")
                .unwrap()
                .with_max_shred_bytes(None);
            let p = tmp.path().to_path_buf();
            assert_eq!(p.parent(), Some(expected_pid_dir.as_path()));
            assert!(p.exists());
            fs::write(&p, b"sensitive-archive-bytes").unwrap();
            assert_eq!(fs::read(&p).unwrap(), b"sensitive-archive-bytes");
            p
        };

        assert!(!created_path.exists());
        assert!(!expected_pid_dir.exists());
    }

    #[test]
    fn ensure_process_temp_dir_rejects_preexisting_symlink_junction_file_and_loose_mode() {
        let sandbox = TestSandbox::new("unsafe_pid_dir");
        let outside = sandbox.path().join("outside_target");
        fs::create_dir_all(&outside).unwrap();

        // 1. Pre-existing regular file at pid_dir path must be rejected
        let file_trap = sandbox.path().join("sealbox-tmp-file-trap");
        fs::write(&file_trap, b"not-a-dir").unwrap();
        assert!(matches!(
            ensure_process_temp_dir(sandbox.path(), &file_trap),
            Err(SealBoxError::UnsafePath(_))
        ));

        // 2. Pre-existing symlink / NTFS junction at pid_dir path must be rejected
        let link_trap = sandbox.path().join("sealbox-tmp-link-trap");
        if create_test_dir_link(&link_trap, &outside) {
            assert!(matches!(
                ensure_process_temp_dir(sandbox.path(), &link_trap),
                Err(SealBoxError::UnsafePath(_))
            ));
            let _ = remove_symlink_entry(&link_trap);
        }

        // 3. On Unix, pre-existing directory with mode != 0o700 (e.g. 0o777) must be rejected
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose_dir = sandbox.path().join("sealbox-tmp-loose");
            fs::create_dir(&loose_dir).unwrap();
            fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                ensure_process_temp_dir(sandbox.path(), &loose_dir),
                Err(SealBoxError::UnsafePath(_))
            ));
        }
    }

    #[test]
    fn secure_temp_dir_never_shreds_through_junction_or_symlink() {
        let sandbox = TestSandbox::new("no_shred_link");
        let victim_dir = sandbox.path().join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_file = victim_dir.join("precious.txt");
        fs::write(&victim_file, b"DO-NOT-SHRED-ME").unwrap();

        {
            let tmp = SecureTempDir::new_in(sandbox.path()).unwrap();
            let trap_dir = tmp.path().join("linked_dir");
            assert!(
                create_test_dir_link(&trap_dir, &victim_dir),
                "expected to create test junction/symlink"
            );
            // Also test file symlink if OS permits unprivileged file symlinks
            let trap_file = tmp.path().join("linked_file.txt");
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink(&victim_file, &trap_file);
            #[cfg(windows)]
            let _ = std::os::windows::fs::symlink_file(&victim_file, &trap_file);
        }

        // Victim file MUST remain 100% untouched after SecureTempDir drops!
        assert_eq!(fs::read(&victim_file).unwrap(), b"DO-NOT-SHRED-ME");
    }

    #[test]
    fn secure_temp_file_cleans_up_readonly_file() {
        let sandbox = TestSandbox::new("readonly");

        let created_path = {
            let tmp = SecureTempFile::new_in(sandbox.path()).unwrap();
            let p = tmp.path().to_path_buf();
            fs::write(&p, b"readonly-secret").unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&p, perms).unwrap();
            p
        };

        assert!(!created_path.exists());
    }

    #[test]
    fn secure_temp_dir_shreds_nested_contents_and_removes_tree_on_drop() {
        let sandbox = TestSandbox::new("tmpdir");

        let dir_path = {
            let tmp_dir = SecureTempDir::new_in_with_prefix(sandbox.path(), "extract").unwrap();
            let root = tmp_dir.path().to_path_buf();
            let nested = root.join("a").join("b");
            fs::create_dir_all(&nested).unwrap();
            fs::write(root.join("top.bin"), b"secret-top").unwrap();
            fs::write(nested.join("deep.bin"), b"secret-deep").unwrap();
            assert!(nested.join("deep.bin").exists());
            root
        };

        assert!(!dir_path.exists());
    }

    #[test]
    fn sweep_stale_temp_dirs_removes_orphans_and_preserves_active_and_unrelated() {
        let sandbox = TestSandbox::new("sweep");

        // Orphaned directories from dead/foreign PIDs
        let orphan1 = sandbox.path().join(format!("{TEMP_DIR_PREFIX}99999991"));
        let orphan2 = sandbox.path().join(format!("{TEMP_DIR_PREFIX}99999992"));
        fs::create_dir_all(orphan1.join("sub")).unwrap();
        fs::write(orphan1.join("sub").join("leak.bin"), b"orphan-secret").unwrap();
        fs::create_dir_all(&orphan2).unwrap();
        fs::write(orphan2.join("stale.tmp"), b"stale-data").unwrap();

        // Unrelated directory that must never be touched
        let unrelated = sandbox.path().join("other-app-dir");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("keep.txt"), b"keep").unwrap();

        // Active temp dir owned by the current process (must not be swept)
        let active_dir = SecureTempDir::new_in(sandbox.path()).unwrap();
        let active_file = active_dir.path().join("in-use.bin");
        fs::write(&active_file, b"live-work").unwrap();

        // Fresh orphans should not be swept when max_age_secs is large
        assert_eq!(sweep_stale_temp_dirs(sandbox.path(), 3600), 0);
        assert!(orphan1.exists());
        assert!(orphan2.exists());

        // Sweeping with max_age_secs = 0 removes both orphaned dirs, preserving active & unrelated
        assert_eq!(sweep_stale_temp_dirs(sandbox.path(), 0), 2);
        assert!(!orphan1.exists());
        assert!(!orphan2.exists());
        assert!(unrelated.join("keep.txt").exists());
        assert!(active_file.exists());
    }

    #[test]
    fn read_regular_file_to_string_bounded_enforces_cap_and_rejects_links_and_dirs() {
        let sandbox = TestSandbox::new("bounded_read");
        let ok_file = sandbox.path().join("manifest.sha256");
        fs::write(&ok_file, "abcd  hello.txt\n").unwrap();

        let text = read_regular_file_to_string_bounded(&ok_file, 64).unwrap();
        assert_eq!(text, "abcd  hello.txt\n");

        // Exceeding hard byte cap must return LimitExceeded.
        let err = read_regular_file_to_string_bounded(&ok_file, 4).unwrap_err();
        assert!(
            matches!(err, SealBoxError::LimitExceeded(_)),
            "expected LimitExceeded, got: {err:?}"
        );

        // Missing file must return NotFound.
        let missing = sandbox.path().join("nope.sha256");
        assert!(matches!(
            read_regular_file_to_string_bounded(&missing, 64),
            Err(SealBoxError::NotFound(_))
        ));

        // Directory must return UnsafePath.
        let sub = sandbox.path().join("sub_dir");
        fs::create_dir(&sub).unwrap();
        assert!(matches!(
            read_regular_file_to_string_bounded(&sub, 64),
            Err(SealBoxError::UnsafePath(_))
        ));

        // Symlink / Windows junction must return UnsafePath.
        let link_dir = sandbox.path().join("link_dir");
        assert!(create_test_dir_link(&link_dir, &sub));
        assert!(matches!(
            read_regular_file_to_string_bounded(&link_dir, 64),
            Err(SealBoxError::UnsafePath(_))
        ));

        #[cfg(unix)]
        {
            let link_file = sandbox.path().join("link_file");
            std::os::unix::fs::symlink(&ok_file, &link_file).unwrap();
            assert!(matches!(
                read_regular_file_to_string_bounded(&link_file, 64),
                Err(SealBoxError::UnsafePath(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_fifo_is_rejected_immediately_without_blocking() {
        let sandbox = TestSandbox::new("unix_fifo");
        let fifo = sandbox.path().join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        assert!(matches!(
            open_regular_file_read_no_follow(&fifo),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(matches!(
            read_regular_file_to_string_bounded(&fifo, 1024),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(matches!(
            enforce_regular_file_mode_0600_if_present(&fifo),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(!clear_readonly_file_no_follow(&fifo).unwrap());
        assert!(open_regular_file_read_nonblock(&fifo).is_err());
    }
}
