//! Zero-extraction archive comparison, bounded in-memory text diff, and selective
//! changed-entry extraction.
//!
//! Compares two archives purely from central-directory / header metadata (`list_entries`)
//! in O(N + M) time with zero disk writes, supports bounded Myers line-level text diffs
//! via `extract_entry_to_mem` (capped at 4 MiB by default with binary NUL rejection), and
//! extracts only `Added` + `Modified` entries from the right archive after validating every
//! path through [`crate::security::sanitize_archive_path`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::archive::{ArchiveEntry, CancelToken, ExtractOptions, ProgressEvent};
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::password::SecretPassword;
use crate::security::sanitize_archive_path;
use crate::{Result, SealBoxError};

/// Default maximum uncompressed byte budget loaded into memory per side during text diff (4 MiB).
pub const DEFAULT_MAX_TEXT_DIFF_BYTES: u64 = 4 * 1024 * 1024;
/// Default number of unchanged context lines included around each diff hunk.
pub const DEFAULT_TEXT_DIFF_CONTEXT_LINES: usize = 3;
/// Default maximum number of lines per side processed by the line-level diff engine.
pub const DEFAULT_TEXT_DIFF_MAX_LINES: usize = 10_000;

/// Hard upper bound on Myers shortest-edit-script search depth `D`.
///
/// Trace memory is bounded by `(D + 1) * (D + 2) / 2 * size_of::<u32>()` (~2.1 MiB at `D = 1024`).
/// If two bounded inputs differ by more than `MAX_MYERS_EDIT_DISTANCE` lines after common
/// prefix/suffix trimming, the diff falls back gracefully to a linear delete-then-insert script
/// covering the differing middle span, guaranteeing bounded RAM and fast completion.
const MAX_MYERS_EDIT_DISTANCE: usize = 1024;

/// Options controlling metadata-level archive comparison.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveDiffOptions {
    /// When `true`, entries differing only in modification timestamp are classified as
    /// [`DiffStatus::Unchanged`] rather than [`DiffStatus::TimestampOnly`].
    pub ignore_timestamps: bool,
    /// When `true`, explicit directory entries (`entry.is_dir == true`) are omitted from diffing.
    pub ignore_directories: bool,
    /// When `true`, archive paths are matched case-insensitively (e.g. `Docs/A.txt` == `docs/a.txt`).
    pub case_insensitive_paths: bool,
}

/// Classification of a normalized archive path across `left` (baseline) and `right` (target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiffStatus {
    /// Entry exists only in the right archive.
    Added,
    /// Entry exists only in the left archive.
    Removed,
    /// Entry exists in both archives with different kind, uncompressed size, or CRC32.
    Modified,
    /// Entry matches in kind, size, and CRC32 (when available on both sides), differing only in mtime.
    TimestampOnly,
    /// Entry metadata matches across both archives under the active [`ArchiveDiffOptions`].
    Unchanged,
}

impl DiffStatus {
    /// Returns `true` for any non-identical status (`Added`, `Removed`, `Modified`, or `TimestampOnly`).
    pub fn is_difference(self) -> bool {
        !matches!(self, Self::Unchanged)
    }

    /// Returns `true` for content/structural changes (`Added`, `Removed`, or `Modified`).
    pub fn is_content_change(self) -> bool {
        matches!(self, Self::Added | Self::Removed | Self::Modified)
    }

    /// Returns `true` if this entry should be materialized from the right archive during
    /// changed-only extraction (`Added` or `Modified`).
    pub fn is_extractable_change(self) -> bool {
        matches!(self, Self::Added | Self::Modified)
    }
}

/// Per-side metadata snapshot captured for a [`DiffEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSideMeta {
    pub index: u32,
    /// Original unnormalized entry path as reported by the archive engine.
    pub raw_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_encrypted: bool,
    #[serde(default)]
    pub is_symlink: bool,
}

impl From<&ArchiveEntry> for DiffSideMeta {
    fn from(entry: &ArchiveEntry) -> Self {
        Self {
            index: entry.index,
            raw_path: entry.path.clone(),
            is_dir: entry.is_dir,
            size: entry.size,
            packed_size: entry.packed_size,
            modified_unix_secs: entry.modified_unix_secs,
            crc32: entry.crc32,
            is_encrypted: entry.is_encrypted,
            is_symlink: entry.is_symlink,
        }
    }
}

/// Single entry comparison result in an [`ArchiveDiffReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    /// Normalized forward-slash relative path used for display and matching.
    pub path: String,
    pub status: DiffStatus,
    /// Directory flag for display (prefers the right side when present, otherwise left).
    pub is_dir: bool,
    pub left: Option<DiffSideMeta>,
    pub right: Option<DiffSideMeta>,
    /// Signed uncompressed byte delta (`right.size - left.size`, saturated to `i64`).
    pub size_delta_bytes: i64,
}

/// Aggregate counts and byte statistics for an [`ArchiveDiffReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArchiveDiffSummary {
    pub total_entries: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub timestamp_only: usize,
    pub unchanged: usize,
    pub left_total_bytes: u64,
    pub right_total_bytes: u64,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub modified_left_bytes: u64,
    pub modified_right_bytes: u64,
}

impl ArchiveDiffSummary {
    /// Returns `true` if any entry is `Added`, `Removed`, `Modified`, or `TimestampOnly`.
    pub fn has_differences(&self) -> bool {
        self.added > 0 || self.removed > 0 || self.modified > 0 || self.timestamp_only > 0
    }

    /// Returns `true` if any entry is `Added`, `Removed`, or `Modified`.
    pub fn has_content_differences(&self) -> bool {
        self.added > 0 || self.removed > 0 || self.modified > 0
    }
}

/// Complete metadata comparison report between two archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDiffReport {
    pub left_label: String,
    pub right_label: String,
    pub options: ArchiveDiffOptions,
    pub summary: ArchiveDiffSummary,
    /// Deterministically sorted by normalized `path`.
    pub entries: Vec<DiffEntry>,
}

impl ArchiveDiffReport {
    /// Iterates over all non-`Unchanged` entries.
    pub fn differences(&self) -> impl Iterator<Item = &DiffEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.status.is_difference())
    }

    /// Iterates over entries eligible for changed-only extraction (`Added` and `Modified`).
    pub fn extractable_entries(&self) -> impl Iterator<Item = &DiffEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.status.is_extractable_change())
    }

    /// Iterates over entries matching a specific [`DiffStatus`].
    pub fn entries_with_status(&self, status: DiffStatus) -> impl Iterator<Item = &DiffEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.status == status)
    }

    /// Looks up a diff entry by archive path, applying the report's normalization and
    /// case-sensitivity settings.
    pub fn find_entry(&self, path: &str) -> Option<&DiffEntry> {
        let normalized = normalize_diff_path(path);
        if normalized.is_empty() {
            return None;
        }
        if !self.options.case_insensitive_paths {
            self.entries
                .binary_search_by(|entry| entry.path.as_str().cmp(normalized.as_ref()))
                .ok()
                .map(|idx| &self.entries[idx])
        } else {
            let needle = fold_path_case(normalized.as_ref());
            self.entries
                .iter()
                .find(|entry| fold_path_case(&entry.path) == needle)
        }
    }
}

/// Options controlling bounded in-memory archive entry text diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TextDiffOptions {
    /// Maximum uncompressed bytes read into RAM per archive side (default: 4 MiB).
    pub max_bytes: u64,
    /// Unchanged context lines included before and after each diff hunk (default: 3).
    pub context_lines: usize,
    /// Maximum lines per side processed by the line diff engine (default: 10,000).
    pub max_lines: usize,
}

impl Default for TextDiffOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_TEXT_DIFF_BYTES,
            context_lines: DEFAULT_TEXT_DIFF_CONTEXT_LINES,
            max_lines: DEFAULT_TEXT_DIFF_MAX_LINES,
        }
    }
}

/// Kind of a single line inside a [`TextDiffHunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TextDiffLineKind {
    Context,
    Added,
    Removed,
}

/// Single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiffLine {
    pub kind: TextDiffLineKind,
    /// 1-based line number in the left text (`None` for [`TextDiffLineKind::Added`]).
    pub left_line: Option<usize>,
    /// 1-based line number in the right text (`None` for [`TextDiffLineKind::Removed`]).
    pub right_line: Option<usize>,
    /// Line content without trailing `\n` or `\r\n`.
    pub content: String,
}

/// Contiguous unified-diff hunk with surrounding context lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiffHunk {
    /// 1-based starting line in the left text (`0` when inserting into an empty/leading position).
    pub left_start: usize,
    pub left_count: usize,
    /// 1-based starting line in the right text (`0` when deleting down to an empty/leading position).
    pub right_start: usize,
    pub right_count: usize,
    pub lines: Vec<TextDiffLine>,
}

/// Bounded in-memory line-level text diff report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiffReport {
    pub left_path: Option<String>,
    pub right_path: Option<String>,
    /// `true` when either input exceeded `max_lines` and was bounded to the prefix.
    pub truncated: bool,
    /// Total number of lines observed in the left input.
    pub left_line_count: usize,
    /// Total number of lines observed in the right input.
    pub right_line_count: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hunks: Vec<TextDiffHunk>,
}

impl TextDiffReport {
    /// Returns `true` when no line differences were found (and input was not truncated).
    pub fn is_identical(&self) -> bool {
        self.hunks.is_empty() && !self.truncated
    }

    /// Formats the diff report as standard unified diff text (`---`, `+++`, `@@ ... @@`).
    pub fn to_unified_diff(&self) -> String {
        let mut out = String::new();
        let left_name = self.left_path.as_deref().unwrap_or("/dev/null");
        let right_name = self.right_path.as_deref().unwrap_or("/dev/null");
        let _ = writeln!(out, "--- {left_name}");
        let _ = writeln!(out, "+++ {right_name}");

        for hunk in &self.hunks {
            let _ = writeln!(
                out,
                "@@ -{},{} +{},{} @@",
                hunk.left_start, hunk.left_count, hunk.right_start, hunk.right_count
            );
            for line in &hunk.lines {
                let prefix = match line.kind {
                    TextDiffLineKind::Context => ' ',
                    TextDiffLineKind::Added => '+',
                    TextDiffLineKind::Removed => '-',
                };
                out.push(prefix);
                out.push_str(&line.content);
                out.push('\n');
            }
        }
        out
    }
}

/// Summary returned by [`extract_changed_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedExtractSummary {
    /// Sanitized relative paths of all `Added` and `Modified` entries selected for extraction.
    pub extracted_paths: Vec<String>,
    /// Sorted, deduplicated right-archive indices passed to [`ExtractOptions::selected_indices`].
    pub extracted_indices: Vec<u32>,
    /// Total declared uncompressed bytes across selected changed entries.
    pub total_uncompressed_bytes: u64,
}

/// Normalizes an archive entry path to `/`-separated segments, removing empty and `.` segments
/// while preserving `..` segments intact so unsafe traversal entries are never disguised.
///
/// Uses a zero-allocation fast path when `raw` is already normalized.
pub fn normalize_diff_path(raw: &str) -> Cow<'_, str> {
    if is_already_normalized(raw) {
        return Cow::Borrowed(raw);
    }

    let mut out = String::with_capacity(raw.len());
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(seg);
    }
    Cow::Owned(out)
}

fn is_already_normalized(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }

    let mut seg_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\\' {
            return false;
        }
        if b == b'/' {
            let seg = &bytes[seg_start..idx];
            if seg.is_empty() || seg == b"." {
                return false;
            }
            seg_start = idx + 1;
        }
    }

    let last_seg = &bytes[seg_start..];
    !last_seg.is_empty() && last_seg != b"."
}

fn fold_path_case(path: &str) -> Cow<'_, str> {
    if path.is_ascii() {
        if path.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(path.to_ascii_lowercase())
        } else {
            Cow::Borrowed(path)
        }
    } else {
        Cow::Owned(path.to_lowercase())
    }
}

fn saturating_u64_diff(right: u64, left: u64) -> i64 {
    if right >= left {
        i64::try_from(right - left).unwrap_or(i64::MAX)
    } else {
        let mag = left - right;
        i64::try_from(mag)
            .map(i64::wrapping_neg)
            .unwrap_or(i64::MIN)
    }
}

fn effective_entry_size(entry: &ArchiveEntry) -> u64 {
    if entry.is_dir { 0 } else { entry.size }
}

fn classify_entry_pair(
    left: &ArchiveEntry,
    right: &ArchiveEntry,
    opts: &ArchiveDiffOptions,
) -> DiffStatus {
    if left.is_dir != right.is_dir || left.is_symlink != right.is_symlink {
        return DiffStatus::Modified;
    }

    if !left.is_dir {
        if left.size != right.size {
            return DiffStatus::Modified;
        }
        if let (Some(left_crc), Some(right_crc)) = (left.crc32, right.crc32) {
            if left_crc != right_crc {
                return DiffStatus::Modified;
            }
        }
    }

    if !opts.ignore_timestamps && left.modified_unix_secs != right.modified_unix_secs {
        DiffStatus::TimestampOnly
    } else {
        DiffStatus::Unchanged
    }
}

/// Compares two archive entry lists purely by metadata in O(N + M) expected time
/// (plus deterministic output sorting).
///
/// Entries are matched by normalized relative path. When an archive contains duplicate
/// normalized paths, the last entry wins (matching archive extraction semantics).
pub fn diff_entry_lists(
    left: &[ArchiveEntry],
    right: &[ArchiveEntry],
    opts: &ArchiveDiffOptions,
) -> ArchiveDiffReport {
    let mut left_map: HashMap<Cow<'_, str>, (Cow<'_, str>, &ArchiveEntry)> =
        HashMap::with_capacity(left.len());
    for entry in left {
        if opts.ignore_directories && entry.is_dir {
            continue;
        }
        let norm = normalize_diff_path(&entry.path);
        if norm.is_empty() {
            continue;
        }
        let key = if opts.case_insensitive_paths {
            Cow::Owned(fold_path_case(norm.as_ref()).into_owned())
        } else {
            norm.clone()
        };
        left_map.insert(key, (norm, entry));
    }

    let mut right_map: HashMap<Cow<'_, str>, (Cow<'_, str>, &ArchiveEntry)> =
        HashMap::with_capacity(right.len());
    for entry in right {
        if opts.ignore_directories && entry.is_dir {
            continue;
        }
        let norm = normalize_diff_path(&entry.path);
        if norm.is_empty() {
            continue;
        }
        let key = if opts.case_insensitive_paths {
            Cow::Owned(fold_path_case(norm.as_ref()).into_owned())
        } else {
            norm.clone()
        };
        right_map.insert(key, (norm, entry));
    }

    let mut summary = ArchiveDiffSummary::default();
    let mut entries = Vec::with_capacity(left_map.len().max(right_map.len()));

    for (key, (right_display, right_entry)) in right_map {
        let right_bytes = effective_entry_size(right_entry);
        summary.right_total_bytes = summary.right_total_bytes.saturating_add(right_bytes);

        if let Some((_left_display, left_entry)) = left_map.remove(&key) {
            let left_bytes = effective_entry_size(left_entry);
            summary.left_total_bytes = summary.left_total_bytes.saturating_add(left_bytes);

            let status = classify_entry_pair(left_entry, right_entry, opts);
            match status {
                DiffStatus::Modified => {
                    summary.modified += 1;
                    summary.modified_left_bytes =
                        summary.modified_left_bytes.saturating_add(left_bytes);
                    summary.modified_right_bytes =
                        summary.modified_right_bytes.saturating_add(right_bytes);
                }
                DiffStatus::TimestampOnly => summary.timestamp_only += 1,
                DiffStatus::Unchanged => summary.unchanged += 1,
                DiffStatus::Added | DiffStatus::Removed => {}
            }

            entries.push(DiffEntry {
                path: right_display.into_owned(),
                status,
                is_dir: right_entry.is_dir,
                left: Some(DiffSideMeta::from(left_entry)),
                right: Some(DiffSideMeta::from(right_entry)),
                size_delta_bytes: saturating_u64_diff(right_bytes, left_bytes),
            });
        } else {
            summary.added += 1;
            summary.added_bytes = summary.added_bytes.saturating_add(right_bytes);

            entries.push(DiffEntry {
                path: right_display.into_owned(),
                status: DiffStatus::Added,
                is_dir: right_entry.is_dir,
                left: None,
                right: Some(DiffSideMeta::from(right_entry)),
                size_delta_bytes: saturating_u64_diff(right_bytes, 0),
            });
        }
    }

    for (_key, (left_display, left_entry)) in left_map {
        let left_bytes = effective_entry_size(left_entry);
        summary.left_total_bytes = summary.left_total_bytes.saturating_add(left_bytes);
        summary.removed += 1;
        summary.removed_bytes = summary.removed_bytes.saturating_add(left_bytes);

        entries.push(DiffEntry {
            path: left_display.into_owned(),
            status: DiffStatus::Removed,
            is_dir: left_entry.is_dir,
            left: Some(DiffSideMeta::from(left_entry)),
            right: None,
            size_delta_bytes: saturating_u64_diff(0, left_bytes),
        });
    }

    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path).then_with(|| a.status.cmp(&b.status)));
    summary.total_entries = entries.len();

    ArchiveDiffReport {
        left_label: String::new(),
        right_label: String::new(),
        options: opts.clone(),
        summary,
        entries,
    }
}

/// Compares two archives purely from header metadata with zero disk extraction.
///
/// Passwords are forwarded directly to [`ArchiveEngine::list_entries`] and are never logged
/// or embedded in error messages.
pub fn diff_archives(
    engine: &dyn ArchiveEngine,
    left: &ArchiveSource,
    left_pw: Option<&SecretPassword>,
    right: &ArchiveSource,
    right_pw: Option<&SecretPassword>,
    opts: &ArchiveDiffOptions,
) -> Result<ArchiveDiffReport> {
    let left_entries = engine.list_entries(left, left_pw.map(SecretPassword::expose))?;
    let right_entries = engine.list_entries(right, right_pw.map(SecretPassword::expose))?;

    let mut report = diff_entry_lists(&left_entries, &right_entries, opts);
    report.left_label = left.label().to_string();
    report.right_label = right.label().to_string();
    Ok(report)
}

#[derive(Debug, Clone, Copy)]
enum RawEdit<'a> {
    Equal {
        left_line: usize,
        right_line: usize,
        text: &'a str,
    },
    Removed {
        left_line: usize,
        text: &'a str,
    },
    Added {
        right_line: usize,
        text: &'a str,
    },
}

/// Computes a bounded line-level unified diff between two in-memory byte slices.
///
/// - Cleanly rejects inputs containing binary NUL (`0x00`) bytes with
///   [`SealBoxError::UnsupportedFormat`].
/// - Decodes UTF-8 lossily so legacy non-UTF-8 text files never panic.
/// - Bounds line processing to `max_lines` per side, marking [`TextDiffReport::truncated`]
///   when either side exceeds `max_lines`.
pub fn diff_text_bytes(
    left: &[u8],
    right: &[u8],
    context_lines: usize,
    max_lines: usize,
) -> Result<TextDiffReport> {
    if left.contains(&0) || right.contains(&0) {
        return Err(SealBoxError::UnsupportedFormat(
            "binary content containing NUL bytes cannot be text-diffed".into(),
        ));
    }

    let left_text = String::from_utf8_lossy(left);
    let right_text = String::from_utf8_lossy(right);

    let (left_lines, left_total, left_truncated) = collect_bounded_lines(&left_text, max_lines);
    let (right_lines, right_total, right_truncated) = collect_bounded_lines(&right_text, max_lines);
    let truncated = left_truncated || right_truncated;

    let ops = compute_line_edits(&left_lines, &right_lines);
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    for op in &ops {
        match op {
            RawEdit::Added { .. } => added_lines += 1,
            RawEdit::Removed { .. } => removed_lines += 1,
            RawEdit::Equal { .. } => {}
        }
    }

    let hunks = build_hunks(&ops, context_lines);

    Ok(TextDiffReport {
        left_path: None,
        right_path: None,
        truncated,
        left_line_count: left_total,
        right_line_count: right_total,
        added_lines,
        removed_lines,
        hunks,
    })
}

fn collect_bounded_lines(text: &str, max_lines: usize) -> (Vec<&str>, usize, bool) {
    let mut lines = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;

    for line in text.lines() {
        total += 1;
        if lines.len() < max_lines {
            lines.push(line);
        } else {
            truncated = true;
        }
    }

    (lines, total, truncated)
}

fn compute_line_edits<'a>(left: &[&'a str], right: &[&'a str]) -> Vec<RawEdit<'a>> {
    let mut prefix = 0usize;
    let min_len = left.len().min(right.len());
    while prefix < min_len && left[prefix] == right[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let max_suffix = min_len - prefix;
    while suffix < max_suffix && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix] {
        suffix += 1;
    }

    let mid_left = &left[prefix..left.len() - suffix];
    let mid_right = &right[prefix..right.len() - suffix];

    let mut ops = Vec::with_capacity(left.len().max(right.len()));

    for (idx, &text) in left[..prefix].iter().enumerate() {
        ops.push(RawEdit::Equal {
            left_line: idx + 1,
            right_line: idx + 1,
            text,
        });
    }

    if mid_left.is_empty() {
        for (idx, &text) in mid_right.iter().enumerate() {
            ops.push(RawEdit::Added {
                right_line: prefix + idx + 1,
                text,
            });
        }
    } else if mid_right.is_empty() {
        for (idx, &text) in mid_left.iter().enumerate() {
            ops.push(RawEdit::Removed {
                left_line: prefix + idx + 1,
                text,
            });
        }
    } else if let Some(mid_ops) = myers_diff_bounded(mid_left, mid_right, prefix) {
        ops.extend(mid_ops);
    } else {
        // Bounded fallback when edit distance exceeds MAX_MYERS_EDIT_DISTANCE:
        // emit removals then additions for the differing middle span.
        for (idx, &text) in mid_left.iter().enumerate() {
            ops.push(RawEdit::Removed {
                left_line: prefix + idx + 1,
                text,
            });
        }
        for (idx, &text) in mid_right.iter().enumerate() {
            ops.push(RawEdit::Added {
                right_line: prefix + idx + 1,
                text,
            });
        }
    }

    let left_suffix_start = left.len() - suffix;
    let right_suffix_start = right.len() - suffix;
    for offset in 0..suffix {
        ops.push(RawEdit::Equal {
            left_line: left_suffix_start + offset + 1,
            right_line: right_suffix_start + offset + 1,
            text: left[left_suffix_start + offset],
        });
    }

    ops
}

/// Bounded Myers O((N + M) * D) shortest edit script with compact triangular trace storage.
///
/// Returns `None` if the shortest edit distance exceeds `MAX_MYERS_EDIT_DISTANCE` or line
/// indices exceed `u32::MAX`.
fn myers_diff_bounded<'a>(
    a: &[&'a str],
    b: &[&'a str],
    line_offset: usize,
) -> Option<Vec<RawEdit<'a>>> {
    let n = a.len();
    let m = b.len();
    if u32::try_from(n).is_err() || u32::try_from(m).is_err() {
        return None;
    }

    let max_d = (n + m).min(MAX_MYERS_EDIT_DISTANCE);
    let offset = max_d as isize;
    let mut v = vec![0u32; 2 * max_d + 1];

    // Step `d` only visits diagonals `k = -d, -d + 2, ..., d` (`d + 1` entries).
    // Flat storage index for step `d` starts at `d * (d + 1) / 2`.
    let mut trace: Vec<u32> = Vec::new();
    let mut found_d: Option<usize> = None;

    for d in 0..=max_d {
        let d_isize = d as isize;
        let mut k = -d_isize;
        while k <= d_isize {
            let mut x: usize = if d == 0 {
                0
            } else if k == -d_isize
                || (k != d_isize
                    && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize])
            {
                v[(k + 1 + offset) as usize] as usize
            } else {
                v[(k - 1 + offset) as usize] as usize + 1
            };

            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[(k + offset) as usize] = x as u32;

            if x >= n && y >= m {
                found_d = Some(d);
                break;
            }
            k += 2;
        }

        if found_d.is_some() {
            break;
        }

        // Persist active diagonals of step `d` for backtracking.
        trace.reserve(d + 1);
        let mut save_k = -d_isize;
        while save_k <= d_isize {
            trace.push(v[(save_k + offset) as usize]);
            save_k += 2;
        }
    }

    let final_d = found_d?;

    let mut rev_ops = Vec::with_capacity(n + m);
    let mut x = n;
    let mut y = m;

    for step in (1..=final_d).rev() {
        let prev_d = step - 1;
        let prev_base = prev_d * (prev_d + 1) / 2;
        let prev_get = |diag: isize| -> usize {
            let idx = ((diag + prev_d as isize) / 2) as usize;
            trace[prev_base + idx] as usize
        };

        let step_isize = step as isize;
        let k = x as isize - y as isize;
        let prev_k = if k == -step_isize
            || (k != step_isize && prev_get(k - 1) < prev_get(k + 1))
        {
            k + 1
        } else {
            k - 1
        };

        let prev_x = prev_get(prev_k);
        let prev_y = (prev_x as isize - prev_k) as usize;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            rev_ops.push(RawEdit::Equal {
                left_line: line_offset + x + 1,
                right_line: line_offset + y + 1,
                text: a[x],
            });
        }

        if prev_k == k + 1 {
            // Vertical move (insertion from `b`).
            y = prev_y;
            rev_ops.push(RawEdit::Added {
                right_line: line_offset + prev_y + 1,
                text: b[prev_y],
            });
        } else {
            // Horizontal move (deletion from `a`).
            x = prev_x;
            rev_ops.push(RawEdit::Removed {
                left_line: line_offset + prev_x + 1,
                text: a[prev_x],
            });
        }
    }

    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        rev_ops.push(RawEdit::Equal {
            left_line: line_offset + x + 1,
            right_line: line_offset + y + 1,
            text: a[x],
        });
    }

    rev_ops.reverse();
    Some(rev_ops)
}

fn build_hunks(ops: &[RawEdit<'_>], context_lines: usize) -> Vec<TextDiffHunk> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if matches!(op, RawEdit::Equal { .. }) {
            continue;
        }
        let start = idx.saturating_sub(context_lines);
        let end = (idx + 1).saturating_add(context_lines).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut hunks = Vec::with_capacity(ranges.len());
    for (h_start, h_end) in ranges {
        let slice = &ops[h_start..h_end];
        let mut lines = Vec::with_capacity(slice.len());
        let mut left_start: Option<usize> = None;
        let mut right_start: Option<usize> = None;
        let mut left_count = 0usize;
        let mut right_count = 0usize;

        for op in slice {
            match *op {
                RawEdit::Equal {
                    left_line,
                    right_line,
                    text,
                } => {
                    if left_start.is_none() {
                        left_start = Some(left_line);
                    }
                    if right_start.is_none() {
                        right_start = Some(right_line);
                    }
                    left_count += 1;
                    right_count += 1;
                    lines.push(TextDiffLine {
                        kind: TextDiffLineKind::Context,
                        left_line: Some(left_line),
                        right_line: Some(right_line),
                        content: text.to_string(),
                    });
                }
                RawEdit::Removed { left_line, text } => {
                    if left_start.is_none() {
                        left_start = Some(left_line);
                    }
                    left_count += 1;
                    lines.push(TextDiffLine {
                        kind: TextDiffLineKind::Removed,
                        left_line: Some(left_line),
                        right_line: None,
                        content: text.to_string(),
                    });
                }
                RawEdit::Added { right_line, text } => {
                    if right_start.is_none() {
                        right_start = Some(right_line);
                    }
                    right_count += 1;
                    lines.push(TextDiffLine {
                        kind: TextDiffLineKind::Added,
                        left_line: None,
                        right_line: Some(right_line),
                        content: text.to_string(),
                    });
                }
            }
        }

        let resolved_left_start = left_start.unwrap_or_else(|| last_left_line_before(ops, h_start));
        let resolved_right_start =
            right_start.unwrap_or_else(|| last_right_line_before(ops, h_start));

        hunks.push(TextDiffHunk {
            left_start: resolved_left_start,
            left_count,
            right_start: resolved_right_start,
            right_count,
            lines,
        });
    }

    hunks
}

fn last_left_line_before(ops: &[RawEdit<'_>], idx: usize) -> usize {
    ops[..idx]
        .iter()
        .rev()
        .find_map(|op| match *op {
            RawEdit::Equal { left_line, .. } | RawEdit::Removed { left_line, .. } => {
                Some(left_line)
            }
            RawEdit::Added { .. } => None,
        })
        .unwrap_or(0)
}

fn last_right_line_before(ops: &[RawEdit<'_>], idx: usize) -> usize {
    ops[..idx]
        .iter()
        .rev()
        .find_map(|op| match *op {
            RawEdit::Equal { right_line, .. } | RawEdit::Added { right_line, .. } => {
                Some(right_line)
            }
            RawEdit::Removed { .. } => None,
        })
        .unwrap_or(0)
}

fn read_text_side_bounded(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    password: Option<&SecretPassword>,
    side: Option<&DiffSideMeta>,
    max_bytes: u64,
    cancel: &CancelToken,
) -> Result<Vec<u8>> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let Some(meta) = side else {
        return Ok(Vec::new());
    };

    if meta.is_dir {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "cannot text-diff directory entry '{}'",
            meta.raw_path
        )));
    }
    if meta.is_symlink {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing to text-diff symlink entry '{}'",
            meta.raw_path
        )));
    }
    if meta.size > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "entry '{}' ({} bytes) exceeds text diff byte cap ({max_bytes} bytes)",
            meta.raw_path, meta.size
        )));
    }

    let bytes = engine.extract_entry_to_mem(
        source,
        password.map(SecretPassword::expose),
        meta.index,
        max_bytes,
        cancel,
    )?;

    if (bytes.len() as u64) > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "extracted entry '{}' ({} bytes) exceeded text diff byte cap ({max_bytes} bytes)",
            meta.raw_path,
            bytes.len()
        )));
    }

    Ok(bytes)
}

/// Streams a single [`DiffEntry`] from both archives strictly in memory (capped at
/// `opts.max_bytes`, defaulting to 4 MiB) and produces a bounded [`TextDiffReport`].
///
/// Supports `Modified`, `Added` (`left: None`), `Removed` (`right: None`), and
/// `TimestampOnly`/`Unchanged` file entries. Rejects directories, symlinks, oversized files,
/// and binary payloads containing NUL bytes.
#[allow(clippy::too_many_arguments)]
pub fn diff_archive_entry_text(
    engine: &dyn ArchiveEngine,
    left_source: &ArchiveSource,
    left_pw: Option<&SecretPassword>,
    right_source: &ArchiveSource,
    right_pw: Option<&SecretPassword>,
    diff_entry: &DiffEntry,
    opts: &TextDiffOptions,
    cancel: &CancelToken,
) -> Result<TextDiffReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }
    if opts.max_bytes == 0 {
        return Err(SealBoxError::LimitExceeded(
            "text diff max_bytes must be greater than zero".into(),
        ));
    }

    let left_bytes = read_text_side_bounded(
        engine,
        left_source,
        left_pw,
        diff_entry.left.as_ref(),
        opts.max_bytes,
        cancel,
    )?;
    let right_bytes = read_text_side_bounded(
        engine,
        right_source,
        right_pw,
        diff_entry.right.as_ref(),
        opts.max_bytes,
        cancel,
    )?;

    let mut report = diff_text_bytes(&left_bytes, &right_bytes, opts.context_lines, opts.max_lines)?;
    report.left_path = diff_entry.left.as_ref().map(|m| m.raw_path.clone());
    report.right_path = diff_entry.right.as_ref().map(|m| m.raw_path.clone());
    Ok(report)
}

/// Convenience wrapper around [`diff_archive_entry_text`] when callers hold raw
/// `Option<&ArchiveEntry>` references rather than a [`DiffEntry`].
#[allow(clippy::too_many_arguments)]
pub fn diff_archive_entry_pair_text(
    engine: &dyn ArchiveEngine,
    left_source: &ArchiveSource,
    left_pw: Option<&SecretPassword>,
    left_entry: Option<&ArchiveEntry>,
    right_source: &ArchiveSource,
    right_pw: Option<&SecretPassword>,
    right_entry: Option<&ArchiveEntry>,
    opts: &TextDiffOptions,
    cancel: &CancelToken,
) -> Result<TextDiffReport> {
    let left_meta = left_entry.map(DiffSideMeta::from);
    let right_meta = right_entry.map(DiffSideMeta::from);
    let path = right_entry
        .or(left_entry)
        .map(|e| normalize_diff_path(&e.path).into_owned())
        .unwrap_or_default();
    let is_dir = right_entry
        .or(left_entry)
        .is_some_and(|entry| entry.is_dir);
    let status = match (left_entry, right_entry) {
        (None, Some(_)) => DiffStatus::Added,
        (Some(_), None) => DiffStatus::Removed,
        (Some(l), Some(r)) => classify_entry_pair(l, r, &ArchiveDiffOptions::default()),
        (None, None) => DiffStatus::Unchanged,
    };
    let synthetic = DiffEntry {
        path,
        status,
        is_dir,
        left: left_meta,
        right: right_meta,
        size_delta_bytes: 0,
    };
    diff_archive_entry_text(
        engine,
        left_source,
        left_pw,
        right_source,
        right_pw,
        &synthetic,
        opts,
        cancel,
    )
}

/// Extracts ONLY entries classified as [`DiffStatus::Added`] or [`DiffStatus::Modified`] from
/// `right_source` using `ExtractOptions::selected_indices`.
///
/// Security & correctness invariants:
/// - Validates BOTH `entry.path` and `right.raw_path` through [`sanitize_archive_path`] to block
///   Zip-Slip (`..`), absolute paths, Windows drive/device prefixes, and Bidi spoofing before any
///   extraction begins.
/// - Enforces `base_options.max_total_uncompressed_bytes` upfront before calling `engine.extract`.
/// - Short-circuits cleanly without invoking `engine.extract` when there are zero `Added`/`Modified`
///   entries (since an empty `ExtractOptions::selected_indices` means "extract all").
#[allow(clippy::too_many_arguments)]
pub fn extract_changed_entries(
    engine: &dyn ArchiveEngine,
    right_source: &ArchiveSource,
    right_pw: Option<&SecretPassword>,
    report: &ArchiveDiffReport,
    base_options: &ExtractOptions,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<ChangedExtractSummary> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let mut extracted_paths = Vec::new();
    let mut extracted_indices = Vec::new();
    let mut total_uncompressed_bytes = 0u64;

    for entry in report.extractable_entries() {
        let right_meta = entry.right.as_ref().ok_or_else(|| {
            SealBoxError::NotFound(format!(
                "missing right-archive metadata for changed entry '{}'",
                entry.path
            ))
        })?;

        // Validate both the raw archive path (catches leading `/`, `\`, drive prefixes)
        // and the normalized diff path against Zip-Slip and illegal filenames.
        let sanitized_raw = sanitize_archive_path(&right_meta.raw_path)?;
        let _ = sanitize_archive_path(&entry.path)?;

        let clean_str = sanitized_raw
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");

        extracted_paths.push(clean_str);
        extracted_indices.push(right_meta.index);
        if !right_meta.is_dir {
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(right_meta.size);
        }
    }

    if extracted_indices.is_empty() {
        return Ok(ChangedExtractSummary {
            extracted_paths,
            extracted_indices,
            total_uncompressed_bytes: 0,
        });
    }

    if base_options.output_dir.trim().is_empty() {
        return Err(SealBoxError::UnsafePath(
            "extract_changed_entries requires a non-empty output_dir".into(),
        ));
    }

    if let Some(limit) = base_options.max_total_uncompressed_bytes {
        if total_uncompressed_bytes > limit {
            return Err(SealBoxError::LimitExceeded(format!(
                "changed entries uncompressed size ({total_uncompressed_bytes} bytes) exceeds limit ({limit} bytes)"
            )));
        }
    }

    extracted_indices.sort_unstable();
    extracted_indices.dedup();

    let mut options = base_options.clone();
    options.selected_indices = extracted_indices.clone();

    engine.extract(
        right_source,
        right_pw.map(SecretPassword::expose),
        &options,
        cancel,
        on_progress,
    )?;

    Ok(ChangedExtractSummary {
        extracted_paths,
        extracted_indices,
        total_uncompressed_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Instant;

    use crate::archive::{ArchiveSummary, CompressItem, CompressOptions, ConflictPolicy};

    fn make_entry(
        index: u32,
        path: &str,
        is_dir: bool,
        size: u64,
        modified_unix_secs: Option<i64>,
        crc32: Option<u32>,
    ) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size: size / 2,
            modified_unix_secs,
            crc32,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    struct MockDiffEngine {
        archives: HashMap<String, Vec<ArchiveEntry>>,
        payloads: HashMap<(String, u32), Vec<u8>>,
        expected_passwords: HashMap<String, String>,
        recorded_extracts: Mutex<Vec<(String, ExtractOptions)>>,
        recorded_mem_reads: Mutex<Vec<(String, u32, u64)>>,
    }

    impl MockDiffEngine {
        fn new() -> Self {
            Self {
                archives: HashMap::new(),
                payloads: HashMap::new(),
                expected_passwords: HashMap::new(),
                recorded_extracts: Mutex::new(Vec::new()),
                recorded_mem_reads: Mutex::new(Vec::new()),
            }
        }

        fn with_archive(mut self, label: &str, entries: Vec<ArchiveEntry>) -> Self {
            self.archives.insert(label.to_string(), entries);
            self
        }

        fn with_payload(mut self, label: &str, index: u32, bytes: &[u8]) -> Self {
            self.payloads
                .insert((label.to_string(), index), bytes.to_vec());
            self
        }

        fn with_password(mut self, label: &str, password: &str) -> Self {
            self.expected_passwords
                .insert(label.to_string(), password.to_string());
            self
        }

        fn check_password(&self, source: &ArchiveSource, password: Option<&str>) -> Result<()> {
            if let Some(expected) = self.expected_passwords.get(source.label()) {
                match password {
                    None => return Err(SealBoxError::PasswordRequired),
                    Some(actual) if actual != expected => return Err(SealBoxError::InvalidPassword),
                    Some(_) => {}
                }
            }
            Ok(())
        }
    }

    impl ArchiveEngine for MockDiffEngine {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn list_entries(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            self.check_password(source, password)?;
            self.archives
                .get(source.label())
                .cloned()
                .ok_or_else(|| SealBoxError::NotFound(source.label().to_string()))
        }

        fn test_password(
            &self,
            source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(self.check_password(source, Some(password)).is_ok())
        }

        fn extract(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
            options: &ExtractOptions,
            cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            self.check_password(source, password)?;
            self.recorded_extracts
                .lock()
                .unwrap()
                .push((source.label().to_string(), options.clone()));
            on_progress(ProgressEvent {
                completed_bytes: 1,
                total_bytes: 1,
                current_entry: source.label().to_string(),
            });
            Ok(())
        }

        fn compress(
            &self,
            _output_archive: &Path,
            _items: &[CompressItem],
            _options: &CompressOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn extract_entry_to_mem(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
            entry_index: u32,
            max_bytes: u64,
            cancel: &CancelToken,
        ) -> Result<Vec<u8>> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            self.check_password(source, password)?;
            self.recorded_mem_reads.lock().unwrap().push((
                source.label().to_string(),
                entry_index,
                max_bytes,
            ));

            let data = self
                .payloads
                .get(&(source.label().to_string(), entry_index))
                .ok_or_else(|| {
                    SealBoxError::NotFound(format!("{}#{entry_index}", source.label()))
                })?;

            if max_bytes > 0 && (data.len() as u64) > max_bytes {
                return Err(SealBoxError::LimitExceeded(format!(
                    "payload {}#{entry_index} exceeds {max_bytes}",
                    source.label()
                )));
            }

            Ok(data.clone())
        }
    }

    #[test]
    fn normalize_diff_path_fast_path_matches_reference_normalization() {
        let cases = [
            ("", ""),
            (".", ""),
            ("./", ""),
            ("/", ""),
            ("///", ""),
            ("a.txt", "a.txt"),
            ("dir/sub/file.txt", "dir/sub/file.txt"),
            ("dir\\sub\\file.txt", "dir/sub/file.txt"),
            ("./dir//sub/./file.txt/", "dir/sub/file.txt"),
            ("dir/.", "dir"),
            ("dir/.hidden", "dir/.hidden"),
            ("../escape.txt", "../escape.txt"),
            ("a/b/../c", "a/b/../c"),
        ];

        for (raw, expected) in cases {
            let norm = normalize_diff_path(raw);
            assert_eq!(norm.as_ref(), expected, "failed for raw path {raw:?}");
        }

        assert!(matches!(normalize_diff_path("dir/file.txt"), Cow::Borrowed(_)));
        assert!(matches!(normalize_diff_path("dir\\file.txt"), Cow::Owned(_)));
    }

    #[test]
    fn crc_vs_mtime_and_kind_classification_matrix() {
        let left = vec![
            // Same size & mtime, different CRC -> Modified
            make_entry(0, "crc_changed.bin", false, 100, Some(1_000), Some(0xAAAA)),
            // Same size & CRC, different mtime -> TimestampOnly (or Unchanged if ignore_timestamps)
            make_entry(1, "mtime_only.txt", false, 100, Some(1_000), Some(0xBBBB)),
            // Identical metadata -> Unchanged
            make_entry(2, "same.txt", false, 50, Some(1_000), Some(0xCCCC)),
            // Size changed (even with no CRC) -> Modified
            make_entry(3, "size_changed.log", false, 200, Some(1_000), None),
            // File turned into directory -> Modified
            make_entry(4, "kind_flip", false, 10, Some(1_000), Some(0x1111)),
            // Removed file
            make_entry(5, "deleted.txt", false, 80, Some(1_000), Some(0x2222)),
            // Missing CRC on one side, same size, different mtime -> TimestampOnly
            make_entry(6, "partial_crc.txt", false, 64, Some(1_000), None),
            // Explicit directory with changed mtime
            make_entry(7, "docs/", true, 0, Some(1_000), None),
        ];

        let right = vec![
            make_entry(0, "./crc_changed.bin", false, 100, Some(1_000), Some(0xDDDD)),
            make_entry(1, "mtime_only.txt", false, 100, Some(2_000), Some(0xBBBB)),
            make_entry(2, "same.txt", false, 50, Some(1_000), Some(0xCCCC)),
            make_entry(3, "size_changed.log", false, 250, Some(1_000), None),
            make_entry(4, "kind_flip/", true, 0, Some(1_000), None),
            make_entry(5, "partial_crc.txt", false, 64, Some(3_000), Some(0x9999)),
            make_entry(6, "docs", true, 0, Some(5_000), None),
            // Added file with Windows separator
            make_entry(7, "new\\added.txt", false, 42, Some(4_000), Some(0x3333)),
        ];

        let default_report = diff_entry_lists(&left, &right, &ArchiveDiffOptions::default());
        assert_eq!(default_report.summary.added, 1);
        assert_eq!(default_report.summary.removed, 1);
        assert_eq!(default_report.summary.modified, 3);
        assert_eq!(default_report.summary.timestamp_only, 3);
        assert_eq!(default_report.summary.unchanged, 1);
        assert_eq!(default_report.summary.total_entries, 9);
        assert_eq!(default_report.summary.added_bytes, 42);
        assert_eq!(default_report.summary.removed_bytes, 80);

        assert_eq!(
            default_report.find_entry("crc_changed.bin").unwrap().status,
            DiffStatus::Modified
        );
        assert_eq!(
            default_report.find_entry("mtime_only.txt").unwrap().status,
            DiffStatus::TimestampOnly
        );
        assert_eq!(
            default_report.find_entry("same.txt").unwrap().status,
            DiffStatus::Unchanged
        );
        assert_eq!(
            default_report.find_entry("size_changed.log").unwrap().status,
            DiffStatus::Modified
        );
        assert_eq!(
            default_report
                .find_entry("size_changed.log")
                .unwrap()
                .size_delta_bytes,
            50
        );
        assert_eq!(
            default_report.find_entry("kind_flip").unwrap().status,
            DiffStatus::Modified
        );
        assert_eq!(
            default_report.find_entry("deleted.txt").unwrap().status,
            DiffStatus::Removed
        );
        assert_eq!(
            default_report.find_entry("deleted.txt").unwrap().size_delta_bytes,
            -80
        );
        assert_eq!(
            default_report.find_entry("partial_crc.txt").unwrap().status,
            DiffStatus::TimestampOnly
        );
        assert_eq!(
            default_report.find_entry("docs").unwrap().status,
            DiffStatus::TimestampOnly
        );
        assert_eq!(
            default_report.find_entry("new/added.txt").unwrap().status,
            DiffStatus::Added
        );

        // With ignore_timestamps + ignore_directories:
        let relaxed_opts = ArchiveDiffOptions {
            ignore_timestamps: true,
            ignore_directories: true,
            case_insensitive_paths: false,
        };
        let relaxed = diff_entry_lists(&left, &right, &relaxed_opts);
        assert_eq!(relaxed.summary.timestamp_only, 0);
        assert_eq!(relaxed.summary.unchanged, 3);
        assert!(relaxed.find_entry("docs").is_none());
        // kind_flip is a file on left and a dir on right -> right dir is ignored so left becomes Removed.
        assert_eq!(
            relaxed.find_entry("kind_flip").unwrap().status,
            DiffStatus::Removed
        );
        // CRC difference still triggers Modified even when timestamps are ignored.
        assert_eq!(
            relaxed.find_entry("crc_changed.bin").unwrap().status,
            DiffStatus::Modified
        );
    }

    #[test]
    fn case_insensitive_path_matching_and_serde_roundtrip() {
        let left = vec![
            make_entry(0, "Docs/README.MD", false, 120, Some(100), Some(0x11)),
            make_entry(1, "Src/Main.rs", false, 300, Some(100), Some(0x22)),
        ];
        let right = vec![
            make_entry(0, "docs/readme.md", false, 120, Some(100), Some(0x11)),
            make_entry(1, "src/main.rs", false, 310, Some(200), Some(0x33)),
        ];

        let opts = ArchiveDiffOptions {
            ignore_timestamps: false,
            ignore_directories: false,
            case_insensitive_paths: true,
        };
        let report = diff_entry_lists(&left, &right, &opts);
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.summary.modified, 1);
        assert_eq!(report.summary.added, 0);
        assert_eq!(report.summary.removed, 0);
        assert_eq!(
            report.find_entry("DOCS/README.MD").unwrap().status,
            DiffStatus::Unchanged
        );

        let json = serde_json::to_string(&report).expect("serialize ArchiveDiffReport");
        let parsed: ArchiveDiffReport =
            serde_json::from_str(&json).expect("deserialize ArchiveDiffReport");
        assert_eq!(parsed, report);
    }

    #[test]
    fn ten_thousand_entry_metadata_diff_is_fast_and_accurate() {
        const N: usize = 10_000;
        let mut left = Vec::with_capacity(N);
        let mut right = Vec::with_capacity(N);

        for i in 0..N {
            let path = format!("pkg/sub_{:02}/file_{i:05}.dat", i % 64);
            let crc_val = (i as u32).wrapping_mul(2654435761);
            let crc = Some(crc_val);
            left.push(make_entry(i as u32, &path, false, 1024, Some(1_700_000_000), crc));

            if i < 200 {
                // Removed from right
                continue;
            } else if i < 500 {
                // Modified CRC
                right.push(make_entry(
                    i as u32,
                    &path,
                    false,
                    1024,
                    Some(1_700_000_000),
                    Some(crc_val ^ 0xFF),
                ));
            } else if i < 700 {
                // TimestampOnly
                right.push(make_entry(
                    i as u32,
                    &path,
                    false,
                    1024,
                    Some(1_700_000_500),
                    crc,
                ));
            } else {
                // Unchanged
                right.push(make_entry(
                    i as u32,
                    &path,
                    false,
                    1024,
                    Some(1_700_000_000),
                    crc,
                ));
            }
        }
        // Add 300 brand-new entries on the right.
        for j in 0..300usize {
            let path = format!("pkg/added/new_{j:04}.dat");
            right.push(make_entry(
                (N + j) as u32,
                &path,
                false,
                2048,
                Some(1_700_001_000),
                Some(j as u32),
            ));
        }

        let start = Instant::now();
        let report = diff_entry_lists(&left, &right, &ArchiveDiffOptions::default());
        let elapsed = start.elapsed();

        assert_eq!(report.summary.removed, 200);
        assert_eq!(report.summary.modified, 300);
        assert_eq!(report.summary.timestamp_only, 200);
        assert_eq!(report.summary.unchanged, 9_300);
        assert_eq!(report.summary.added, 300);
        assert_eq!(report.summary.total_entries, 10_300);
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "10k-entry metadata diff took unexpectedly long: {elapsed:?}"
        );
    }

    #[test]
    fn diff_archives_uses_zero_extraction_and_forwards_passwords_safely() {
        let engine = MockDiffEngine::new()
            .with_archive(
                "v1.7z",
                vec![
                    make_entry(0, "a.txt", false, 10, Some(100), Some(1)),
                    make_entry(1, "b.txt", false, 20, Some(100), Some(2)),
                ],
            )
            .with_archive(
                "v2.7z",
                vec![
                    make_entry(0, "a.txt", false, 10, Some(100), Some(1)),
                    make_entry(1, "b.txt", false, 25, Some(200), Some(3)),
                    make_entry(2, "c.txt", false, 30, Some(200), Some(4)),
                ],
            )
            .with_password("v1.7z", "left-secret")
            .with_password("v2.7z", "right-secret");

        let left_src = ArchiveSource::Path("v1.7z".into());
        let right_src = ArchiveSource::Path("v2.7z".into());
        let left_pw = SecretPassword::new("left-secret");
        let right_pw = SecretPassword::new("right-secret");

        let report = diff_archives(
            &engine,
            &left_src,
            Some(&left_pw),
            &right_src,
            Some(&right_pw),
            &ArchiveDiffOptions::default(),
        )
        .expect("diff_archives should succeed");

        assert_eq!(report.left_label, "v1.7z");
        assert_eq!(report.right_label, "v2.7z");
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.summary.modified, 1);
        assert_eq!(report.summary.added, 1);
        assert!(engine.recorded_extracts.lock().unwrap().is_empty());
        assert!(engine.recorded_mem_reads.lock().unwrap().is_empty());

        // Wrong password fails cleanly without leaking plaintext password.
        let wrong_pw = SecretPassword::new("DO_NOT_LEAK_ME");
        let err = diff_archives(
            &engine,
            &left_src,
            Some(&wrong_pw),
            &right_src,
            Some(&right_pw),
            &ArchiveDiffOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::InvalidPassword));
        assert!(!err.to_string().contains("DO_NOT_LEAK_ME"));
    }

    #[test]
    fn diff_text_bytes_produces_accurate_hunks_context_and_unified_output() {
        let mut left_lines = Vec::new();
        let mut right_lines = Vec::new();
        for i in 1..=20 {
            left_lines.push(format!("line {i}"));
            if i == 3 {
                right_lines.push("line 3 modified".to_string());
            } else if i == 18 {
                right_lines.push("line 18".to_string());
                right_lines.push("line 18.5 inserted".to_string());
            } else {
                right_lines.push(format!("line {i}"));
            }
        }
        let left_bytes = left_lines.join("\n").into_bytes();
        let right_bytes = right_lines.join("\n").into_bytes();

        let report = diff_text_bytes(&left_bytes, &right_bytes, 2, 1000).expect("text diff ok");
        assert!(!report.truncated);
        assert!(!report.is_identical());
        assert_eq!(report.left_line_count, 20);
        assert_eq!(report.right_line_count, 21);
        assert_eq!(report.removed_lines, 1);
        assert_eq!(report.added_lines, 2);
        assert_eq!(report.hunks.len(), 2);

        // First hunk around line 3 with 2 lines of context: lines 1..=5.
        let h0 = &report.hunks[0];
        assert_eq!(h0.left_start, 1);
        assert_eq!(h0.left_count, 5);
        assert_eq!(h0.right_start, 1);
        assert_eq!(h0.right_count, 5);

        // Second hunk around inserted line after 18 with 2 lines of context: left 17..=20.
        let h1 = &report.hunks[1];
        assert_eq!(h1.left_start, 17);
        assert_eq!(h1.left_count, 4);
        assert_eq!(h1.right_start, 17);
        assert_eq!(h1.right_count, 5);

        let unified = report.to_unified_diff();
        assert!(unified.contains("@@ -1,5 +1,5 @@"));
        assert!(unified.contains("-line 3\n+line 3 modified\n"));
        assert!(unified.contains("@@ -17,4 +17,5 @@"));
        assert!(unified.contains("+line 18.5 inserted\n"));
    }

    #[test]
    fn diff_text_bytes_rejects_binary_nul_and_enforces_max_lines_truncation() {
        let text = b"hello\nworld\n";
        let bin = b"\x89PNG\r\n\x1a\n\x00IHDR";

        assert!(matches!(
            diff_text_bytes(text, bin, 3, 100),
            Err(SealBoxError::UnsupportedFormat(_))
        ));
        assert!(matches!(
            diff_text_bytes(bin, text, 3, 100),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Identical inputs yield zero hunks.
        let identical = diff_text_bytes(text, text, 3, 100).expect("identical text diff");
        assert!(identical.is_identical());
        assert!(identical.hunks.is_empty());

        // Pure insertion into empty left file.
        let added = diff_text_bytes(b"", b"a\nb\n", 3, 100).expect("pure insertion");
        assert_eq!(added.hunks.len(), 1);
        assert_eq!(added.hunks[0].left_start, 0);
        assert_eq!(added.hunks[0].left_count, 0);
        assert_eq!(added.hunks[0].right_start, 1);
        assert_eq!(added.hunks[0].right_count, 2);

        // Line cap truncation.
        let many_a = (0..50).map(|i| format!("a{i}")).collect::<Vec<_>>().join("\n");
        let many_b = (0..50).map(|i| format!("b{i}")).collect::<Vec<_>>().join("\n");
        let bounded = diff_text_bytes(many_a.as_bytes(), many_b.as_bytes(), 1, 10)
            .expect("bounded text diff");
        assert!(bounded.truncated);
        assert_eq!(bounded.left_line_count, 50);
        assert_eq!(bounded.right_line_count, 50);
        assert_eq!(bounded.removed_lines, 10);
        assert_eq!(bounded.added_lines, 10);
    }

    #[test]
    fn diff_archive_entry_text_respects_byte_cap_binary_and_cancel() {
        let engine = MockDiffEngine::new()
            .with_archive(
                "old.zip",
                vec![
                    make_entry(0, "config.toml", false, 20, Some(100), Some(1)),
                    make_entry(1, "huge.log", false, 5 * 1024 * 1024, Some(100), Some(2)),
                    make_entry(2, "blob.bin", false, 8, Some(100), Some(3)),
                ],
            )
            .with_archive(
                "new.zip",
                vec![
                    make_entry(0, "config.toml", false, 24, Some(200), Some(10)),
                    make_entry(1, "huge.log", false, 5 * 1024 * 1024, Some(200), Some(20)),
                    make_entry(2, "blob.bin", false, 8, Some(200), Some(30)),
                ],
            )
            .with_payload("old.zip", 0, b"mode = \"debug\"\nport = 80\n")
            .with_payload("new.zip", 0, b"mode = \"release\"\nport = 80\n")
            .with_payload("old.zip", 2, b"abc\x00defg")
            .with_payload("new.zip", 2, b"abc\x00xyz!");

        let left_src = ArchiveSource::Path("old.zip".into());
        let right_src = ArchiveSource::Path("new.zip".into());
        let report = diff_archives(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            &ArchiveDiffOptions::default(),
        )
        .unwrap();

        let opts = TextDiffOptions::default();
        assert_eq!(opts.max_bytes, 4 * 1024 * 1024);
        let cancel = CancelToken::new();

        // Normal modified text file.
        let cfg_entry = report.find_entry("config.toml").unwrap();
        let text_diff = diff_archive_entry_text(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            cfg_entry,
            &opts,
            &cancel,
        )
        .expect("config.toml diff should succeed");
        assert_eq!(text_diff.left_path.as_deref(), Some("config.toml"));
        assert_eq!(text_diff.right_path.as_deref(), Some("config.toml"));
        assert_eq!(text_diff.added_lines, 1);
        assert_eq!(text_diff.removed_lines, 1);

        // Oversized (> 4 MiB) rejected before even invoking extract_entry_to_mem.
        let reads_before = engine.recorded_mem_reads.lock().unwrap().len();
        let huge_entry = report.find_entry("huge.log").unwrap();
        assert!(matches!(
            diff_archive_entry_text(
                &engine,
                &left_src,
                None,
                &right_src,
                None,
                huge_entry,
                &opts,
                &cancel,
            ),
            Err(SealBoxError::LimitExceeded(_))
        ));
        assert_eq!(engine.recorded_mem_reads.lock().unwrap().len(), reads_before);

        // Binary entry rejected cleanly.
        let bin_entry = report.find_entry("blob.bin").unwrap();
        assert!(matches!(
            diff_archive_entry_text(
                &engine,
                &left_src,
                None,
                &right_src,
                None,
                bin_entry,
                &opts,
                &cancel,
            ),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Cancelled token short-circuits immediately.
        let cancelled = CancelToken::new();
        cancelled.cancel();
        assert!(matches!(
            diff_archive_entry_text(
                &engine,
                &left_src,
                None,
                &right_src,
                None,
                cfg_entry,
                &opts,
                &cancelled,
            ),
            Err(SealBoxError::Cancelled)
        ));
    }

    #[test]
    fn extract_changed_entries_extracts_only_added_and_modified_and_blocks_zip_slip() {
        let engine = MockDiffEngine::new()
            .with_archive(
                "left.7z",
                vec![
                    make_entry(0, "unchanged.txt", false, 10, Some(100), Some(0x1)),
                    make_entry(1, "mtime_only.txt", false, 20, Some(100), Some(0x2)),
                    make_entry(2, "modified.txt", false, 30, Some(100), Some(0x3)),
                    make_entry(3, "removed.txt", false, 40, Some(100), Some(0x4)),
                ],
            )
            .with_archive(
                "right.7z",
                vec![
                    make_entry(10, "unchanged.txt", false, 10, Some(100), Some(0x1)),
                    make_entry(11, "mtime_only.txt", false, 20, Some(999), Some(0x2)),
                    make_entry(12, "modified.txt", false, 35, Some(200), Some(0x33)),
                    make_entry(13, "sub/added.txt", false, 50, Some(200), Some(0x55)),
                ],
            );

        let left_src = ArchiveSource::Path("left.7z".into());
        let right_src = ArchiveSource::Path("right.7z".into());
        let report = diff_archives(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            &ArchiveDiffOptions::default(),
        )
        .unwrap();

        let extract_opts = ExtractOptions {
            output_dir: "out_dir".into(),
            selected_indices: Vec::new(),
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 2,
            max_total_uncompressed_bytes: Some(1024),
            filter_junk: false,
        };
        let cancel = CancelToken::new();
        let summary = extract_changed_entries(
            &engine,
            &right_src,
            None,
            &report,
            &extract_opts,
            &cancel,
            &|_| {},
        )
        .expect("changed-only extraction should succeed");

        assert_eq!(summary.extracted_indices, vec![12, 13]);
        assert_eq!(
            summary.extracted_paths,
            vec!["modified.txt".to_string(), "sub/added.txt".to_string()]
        );
        assert_eq!(summary.total_uncompressed_bytes, 85);

        let recorded = engine.recorded_extracts.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, "right.7z");
        assert_eq!(recorded[0].1.selected_indices, vec![12, 13]);
        drop(recorded);

        // When there are zero Added/Modified entries, engine.extract must NOT be called.
        let no_change_report = diff_entry_lists(
            &[make_entry(0, "same.txt", false, 10, Some(100), Some(1))],
            &[make_entry(0, "same.txt", false, 10, Some(200), Some(1))],
            &ArchiveDiffOptions::default(),
        );
        let empty_summary = extract_changed_entries(
            &engine,
            &right_src,
            None,
            &no_change_report,
            &extract_opts,
            &cancel,
            &|_| {},
        )
        .expect("empty changed-only extraction should short-circuit");
        assert!(empty_summary.extracted_indices.is_empty());
        assert_eq!(engine.recorded_extracts.lock().unwrap().len(), 1);

        // Zip-Slip path in Added/Modified entries MUST be rejected before engine.extract runs.
        let evil_report = diff_entry_lists(
            &[],
            &[make_entry(99, "../evil.sh", false, 16, Some(100), Some(7))],
            &ArchiveDiffOptions::default(),
        );
        assert!(matches!(
            extract_changed_entries(
                &engine,
                &right_src,
                None,
                &evil_report,
                &extract_opts,
                &cancel,
                &|_| {},
            ),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert_eq!(engine.recorded_extracts.lock().unwrap().len(), 1);

        // Leading-slash absolute raw_path MUST also be rejected even though normalized path strips it.
        let abs_report = diff_entry_lists(
            &[],
            &[make_entry(100, "/etc/passwd", false, 16, Some(100), Some(8))],
            &ArchiveDiffOptions::default(),
        );
        assert!(matches!(
            extract_changed_entries(
                &engine,
                &right_src,
                None,
                &abs_report,
                &extract_opts,
                &cancel,
                &|_| {},
            ),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert_eq!(engine.recorded_extracts.lock().unwrap().len(), 1);

        // Windows reserved device name rejected before extract.
        let device_report = diff_entry_lists(
            &[],
            &[make_entry(101, "sub/CON.txt", false, 16, Some(100), Some(9))],
            &ArchiveDiffOptions::default(),
        );
        assert!(matches!(
            extract_changed_entries(
                &engine,
                &right_src,
                None,
                &device_report,
                &extract_opts,
                &cancel,
                &|_| {},
            ),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert_eq!(engine.recorded_extracts.lock().unwrap().len(), 1);

        // Cumulative byte cap enforced before calling engine.extract.
        let tight_opts = ExtractOptions {
            max_total_uncompressed_bytes: Some(50),
            ..extract_opts.clone()
        };
        assert!(matches!(
            extract_changed_entries(
                &engine,
                &right_src,
                None,
                &report,
                &tight_opts,
                &cancel,
                &|_| {},
            ),
            Err(SealBoxError::LimitExceeded(_))
        ));
        assert_eq!(engine.recorded_extracts.lock().unwrap().len(), 1);
    }

    #[test]
    fn diff_text_bytes_handles_large_edit_distance_fallback_crlf_and_non_utf8() {
        // Exceed MAX_MYERS_EDIT_DISTANCE (1024) while keeping shared prefix & suffix.
        let mut left = vec!["header-1".to_string(), "header-2".to_string()];
        let mut right = vec!["header-1".to_string(), "header-2".to_string()];
        for i in 0..700 {
            left.push(format!("old-line-{i}"));
            right.push(format!("new-line-{i}"));
        }
        left.push("footer-1".to_string());
        right.push("footer-1".to_string());

        let left_bytes = left.join("\r\n").into_bytes();
        let right_bytes = right.join("\n").into_bytes();

        let report = diff_text_bytes(&left_bytes, &right_bytes, 1, 5_000)
            .expect("large edit distance fallback must succeed");
        assert!(!report.truncated);
        assert_eq!(report.removed_lines, 700);
        assert_eq!(report.added_lines, 700);
        assert_eq!(report.hunks.len(), 1);
        assert_eq!(report.hunks[0].lines.first().unwrap().content, "header-2");
        assert_eq!(report.hunks[0].lines.last().unwrap().content, "footer-1");

        // Non-UTF-8 bytes without NUL (e.g. legacy GBK / Latin-1) decode lossily without error.
        let non_utf8_left = b"line1\n\xC4\xE3\xBA\xC3\n";
        let non_utf8_right = b"line1\n\xCA\xC0\xBD\xE7\n";
        let lossy = diff_text_bytes(non_utf8_left, non_utf8_right, 1, 100)
            .expect("non-UTF-8 without NUL should not fail");
        assert_eq!(lossy.left_line_count, 2);
        assert_eq!(lossy.right_line_count, 2);
    }

    #[test]
    fn diff_archive_entry_text_supports_single_sided_added_removed_and_rejects_dir_symlink_zero_cap()
    {
        let mut sym = make_entry(3, "link.txt", false, 8, Some(100), Some(1));
        sym.is_symlink = true;
        let dir = make_entry(4, "folder/", true, 0, Some(100), None);

        let engine = MockDiffEngine::new()
            .with_archive("l.zip", vec![make_entry(0, "gone.txt", false, 6, Some(100), Some(1))])
            .with_archive(
                "r.zip",
                vec![
                    make_entry(1, "added.txt", false, 10, Some(200), Some(2)),
                    sym.clone(),
                    dir.clone(),
                ],
            )
            .with_payload("l.zip", 0, b"alpha\n")
            .with_payload("r.zip", 1, b"beta\ngamma\n");

        let left_src = ArchiveSource::Path("l.zip".into());
        let right_src = ArchiveSource::Path("r.zip".into());
        let report = diff_archives(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            &ArchiveDiffOptions::default(),
        )
        .unwrap();

        let cancel = CancelToken::new();
        let opts = TextDiffOptions::default();

        let added = diff_archive_entry_text(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            report.find_entry("added.txt").unwrap(),
            &opts,
            &cancel,
        )
        .expect("added entry text diff");
        assert_eq!(added.left_path, None);
        assert_eq!(added.right_path.as_deref(), Some("added.txt"));
        assert_eq!(added.added_lines, 2);
        assert_eq!(added.removed_lines, 0);

        let removed = diff_archive_entry_text(
            &engine,
            &left_src,
            None,
            &right_src,
            None,
            report.find_entry("gone.txt").unwrap(),
            &opts,
            &cancel,
        )
        .expect("removed entry text diff");
        assert_eq!(removed.left_path.as_deref(), Some("gone.txt"));
        assert_eq!(removed.right_path, None);
        assert_eq!(removed.removed_lines, 1);
        assert_eq!(removed.added_lines, 0);

        // Symlink and directory rejected cleanly.
        assert!(matches!(
            diff_archive_entry_text(
                &engine,
                &left_src,
                None,
                &right_src,
                None,
                report.find_entry("link.txt").unwrap(),
                &opts,
                &cancel,
            ),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(matches!(
            diff_archive_entry_text(
                &engine,
                &left_src,
                None,
                &right_src,
                None,
                report.find_entry("folder").unwrap(),
                &opts,
                &cancel,
            ),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // max_bytes == 0 rejected upfront (prevents unbounded extract_entry_to_mem).
        let zero_opts = TextDiffOptions {
            max_bytes: 0,
            ..TextDiffOptions::default()
        };
        assert!(matches!(
            diff_archive_entry_pair_text(
                &engine,
                &left_src,
                None,
                None,
                &right_src,
                None,
                Some(&make_entry(1, "added.txt", false, 10, Some(200), Some(2))),
                &zero_opts,
                &cancel,
            ),
            Err(SealBoxError::LimitExceeded(_))
        ));
    }
}
