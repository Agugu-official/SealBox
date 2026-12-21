//! Opt-in multi-layer recursive archive extraction (`--recursive`) with strict security guardrails.
//!
//! Designed strictly around SealBox's security & lightweight architecture baselines:
//! - **Strict extension allowlist ONLY** ([`is_recursive_archive_path`]): only unpacks `.zip`,
//!   `.7z`, `.rar`, `.tar`, `.tar.gz`/`.tgz`, `.tar.zst`/`.tzst`, `.tar.xz`/`.txz`, and
//!   `.tar.bz2`/`.tbz2` (case-insensitive). ZIP-based document and package containers (`.docx`,
//!   `.xlsx`, `.pptx`, `.apk`, `.jar`, `.epub`, `.vsix`, `.nupkg`, `.3mf`, etc.) are never
//!   unpacked.
//! - **Cross-layer dual quotas & hard depth cap**: enforces cumulative remaining uncompressed byte
//!   budget across every layer (both via [`ExtractOptions::max_total_uncompressed_bytes`], live
//!   [`ZipBombTracker`] progress monitoring, and post-extraction actual on-disk byte verification),
//!   a global entry count cap, and a hard recursion depth ceiling ([`HARD_MAX_RECURSIVE_DEPTH`]).
//! - **SHA-256 cycle detection**: verifies every extracted inner archive is a regular non-symlink
//!   file and streams its SHA-256 digest into a cross-layer seen set to defeat `42.zip` fan-out
//!   and Zip Quine loops.
//! - **Default intermediate preservation & multi-volume protection**: preserves intermediate
//!   archives by default; even when `delete_intermediate` is enabled, multi-volume archives and
//!   symlinks/reparse points are never deleted, and removal occurs only after inner extraction
//!   succeeds completely.
//! - **Transitive MotW preservation**: always extracts via [`ArchiveEngine::extract`] (and
//!   [`ArchiveEngine::extract_nested_entry_to_temp`] for double-layer `.tar.*`), never staging
//!   archive bytes through `extract_entry_to_mem`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveSummary, CancelToken, ConflictPolicy, ExtractOptions, ProgressEvent,
        is_multi_volume_archive,
    },
    engine::{ArchiveEngine, ArchiveSource},
    hash::{HashAlgorithm, compute_file_hashes},
    nested::{apply_junk_filter_to_options, is_double_layer_tar},
    password::{PasswordVault, RankingContext, SecretPassword},
    prober::{
        CandidateSource, ProbeCandidate, append_ephemeral_hints, pick_fastest_probe_entry,
        probe_passwords_parallel,
    },
    security::{
        DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES, ZipBombTracker, is_symlink_or_reparse,
        sanitize_archive_path,
    },
    smart_extract::{
        SmartExtractPolicy, deduplicate_archive_inputs, derive_archive_stem, detect_volume_group,
        plan_smart_extract,
    },
    vault::SqlitePasswordVault,
};

/// Default maximum recursion depth beyond the outer archive (depth 0 -> 1 -> 2 -> 3).
pub const DEFAULT_MAX_RECURSIVE_DEPTH: u32 = 3;

/// Hard upper bound for recursive extraction depth; caller requests above this are clamped.
pub const HARD_MAX_RECURSIVE_DEPTH: u32 = 8;

/// Default maximum cumulative entry count allowed across all recursive extraction layers.
pub const DEFAULT_MAX_RECURSIVE_ENTRIES: u64 = 100_000;

const MAX_COLLISION_ATTEMPTS: u32 = 10_000;

const RECURSIVE_COMPOUND_EXTENSIONS: &[&str] = &[".tar.gz", ".tar.zst", ".tar.xz", ".tar.bz2"];
const RECURSIVE_SINGLE_EXTENSIONS: &[&str] = &[
    ".zip", ".7z", ".rar", ".tar", ".tgz", ".tzst", ".txz", ".tbz2",
];

/// Configuration controlling opt-in multi-layer recursive archive extraction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecursiveExtractOptions {
    /// Maximum recursion depth beyond the outer archive (clamped to [`HARD_MAX_RECURSIVE_DEPTH`]).
    pub max_depth: u32,
    /// Cumulative maximum uncompressed bytes allowed across all layers.
    pub max_total_bytes: u64,
    /// Cumulative maximum archive entries allowed across all layers.
    pub max_total_entries: u64,
    /// Delete successfully extracted intermediate inner archives (depth >= 1).
    ///
    /// Defaults to `false`. Even when `true`, the top-level outer archive (depth 0), multi-volume
    /// archives, unreadable/failed archives, cycle-skipped archives, and symlinks/reparse points
    /// are NEVER deleted.
    pub delete_intermediate: bool,
    /// Apply Bandizip-style Smart Extract folder planning per archive layer.
    pub smart_extract: bool,
    /// Base extraction options (conflict policy, threads, junk filtering, etc.).
    pub extract_options: ExtractOptions,
    /// Worker thread count for automatic vault & filename-hint password probing.
    pub probe_threads: usize,
}

impl Default for RecursiveExtractOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_RECURSIVE_DEPTH,
            max_total_bytes: DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
            max_total_entries: DEFAULT_MAX_RECURSIVE_ENTRIES,
            delete_intermediate: false,
            smart_extract: true,
            extract_options: ExtractOptions::default(),
            probe_threads: 4,
        }
    }
}

/// Outcome recorded for a single archive visited during recursive extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecursiveLayerStatus {
    /// Archive was extracted successfully.
    Extracted,
    /// Recursion refused because the archive's SHA-256 digest was already seen (`42.zip` / Zip Quine).
    CycleSkipped,
    /// Recursion stopped because the configured or hard maximum depth ceiling was reached.
    DepthLimitReached,
    /// Inner archive could not be read/unlocked (preserved intact on disk).
    SkippedUnreadable { reason: String },
}

/// Audit record for a single archive encountered during recursive extraction.
///
/// Never stores or logs any plaintext passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveLayerEvent {
    pub depth: u32,
    pub archive_path: PathBuf,
    pub output_dir: Option<PathBuf>,
    pub sha256: Option<String>,
    pub entries_extracted: u64,
    pub bytes_extracted: u64,
    pub matched_password_id: Option<i64>,
    pub intermediate_deleted: bool,
    pub status: RecursiveLayerStatus,
}

/// Aggregate summary returned by [`extract_recursive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveExtractReport {
    pub archives_extracted: usize,
    pub max_depth_reached: u32,
    pub total_bytes_extracted: u64,
    pub total_entries_extracted: u64,
    pub cycles_detected: usize,
    pub intermediates_deleted: usize,
    pub skipped_unreadable: usize,
    pub final_output_dir: PathBuf,
    pub events: Vec<RecursiveLayerEvent>,
}

fn ends_with_ascii_ignore_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Returns `true` if `path` matches the strict case-insensitive recursive-extraction extension
/// allowlist.
///
/// Allowed extensions ONLY:
/// `.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, `.tgz`, `.tar.zst`, `.tzst`, `.tar.xz`, `.txz`,
/// `.tar.bz2`, `.tbz2`.
///
/// Never uses a blacklist: ZIP-based document and package formats (`.docx`, `.xlsx`, `.pptx`,
/// `.apk`, `.jar`, `.epub`, `.vsix`, `.nupkg`, `.3mf`, etc.) always return `false`.
pub fn is_recursive_archive_path(path: &Path) -> bool {
    if path
        .to_str()
        .is_some_and(|s| s.ends_with('/') || s.ends_with('\\'))
    {
        return false;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.is_empty() || file_name.contains('\0') {
        return false;
    }

    for suffix in RECURSIVE_COMPOUND_EXTENSIONS
        .iter()
        .chain(RECURSIVE_SINGLE_EXTENSIONS.iter())
    {
        if ends_with_ascii_ignore_case(file_name, suffix) {
            let stem = &file_name[..file_name.len() - suffix.len()];
            return !stem.is_empty() && stem != "." && stem != "..";
        }
    }

    false
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_empty_root_marker(raw: &str) -> bool {
    if raw.contains('\0') {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    normalized
        .split('/')
        .all(|seg| seg.is_empty() || seg == ".")
}

fn normalized_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if cfg!(windows) {
        raw.replace('\\', "/").to_lowercase()
    } else {
        raw.into_owned()
    }
}

/// Verifies that `target` lies strictly under `root` and that neither `target` nor any intermediate
/// component below `root` is a symlink or Windows reparse point.
fn verify_no_symlink_components_under(root: &Path, target: &Path) -> Result<fs::Metadata> {
    let rel = target.strip_prefix(root).map_err(|_| {
        SealBoxError::UnsafePath(format!(
            "extracted path '{}' escapes root '{}'",
            target.display(),
            root.display()
        ))
    })?;

    let mut cur = root.to_path_buf();
    let mut last_meta: Option<fs::Metadata> = None;

    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                let meta = fs::symlink_metadata(&cur)?;
                if is_symlink_or_reparse(&meta) {
                    return Err(SealBoxError::UnsafePath(format!(
                        "symlink or reparse point rejected: {}",
                        cur.display()
                    )));
                }
                last_meta = Some(meta);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SealBoxError::UnsafePath(target.display().to_string()));
            }
        }
    }

    last_meta.ok_or_else(|| SealBoxError::UnsafePath(target.display().to_string()))
}

fn compute_archive_sha256(
    path: &Path,
    owning_root: Option<&Path>,
    cancel: &CancelToken,
) -> Result<String> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if let Some(root) = owning_root {
        let meta = verify_no_symlink_components_under(root, path)?;
        if !meta.is_file() {
            return Err(SealBoxError::UnsafePath(format!(
                "refusing to recurse into non-regular file: {}",
                path.display()
            )));
        }
    } else {
        match fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(SealBoxError::UnsafePath(format!(
                    "archive path is not a regular file: {}",
                    path.display()
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(SealBoxError::NotFound(path.display().to_string()));
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }

    let hash_report = compute_file_hashes(path, &[HashAlgorithm::Sha256], cancel, &|_, _| {})?;
    hash_report
        .digest(HashAlgorithm::Sha256)
        .map(str::to_string)
        .ok_or_else(|| SealBoxError::Engine {
            code: -1,
            message: "SHA-256 digest missing from file hash report".into(),
        })
}

struct RecursiveBudget {
    max_total_bytes: u64,
    max_total_entries: u64,
    tracker: ZipBombTracker,
    total_entries_extracted: u64,
}

impl RecursiveBudget {
    fn new(max_total_bytes: u64, max_total_entries: u64) -> Self {
        Self {
            max_total_bytes,
            max_total_entries,
            tracker: ZipBombTracker::new(max_total_bytes),
            total_entries_extracted: 0,
        }
    }

    fn remaining_bytes(&self) -> u64 {
        self.max_total_bytes
            .saturating_sub(self.tracker.extracted_bytes())
    }

    fn extracted_bytes(&self) -> u64 {
        self.tracker.extracted_bytes()
    }

    fn check_entries(&self, additional_entries: u64) -> Result<()> {
        let projected = self
            .total_entries_extracted
            .checked_add(additional_entries)
            .ok_or_else(|| {
                SealBoxError::LimitExceeded(format!(
                    "cumulative entry count overflowed limit ({})",
                    self.max_total_entries
                ))
            })?;
        if projected > self.max_total_entries {
            return Err(SealBoxError::LimitExceeded(format!(
                "cumulative extracted entries ({projected}) exceeded limit ({})",
                self.max_total_entries
            )));
        }
        Ok(())
    }

    fn commit_entries(&mut self, additional_entries: u64) -> Result<()> {
        self.check_entries(additional_entries)?;
        self.total_entries_extracted += additional_entries;
        Ok(())
    }

    fn check_declared_bytes(&self, declared_bytes: u64) -> Result<()> {
        let remaining = self.remaining_bytes();
        if declared_bytes > remaining {
            return Err(SealBoxError::LimitExceeded(format!(
                "declared archive uncompressed size ({declared_bytes} bytes) exceeds remaining recursive budget ({remaining} bytes of {} total)",
                self.max_total_bytes
            )));
        }
        Ok(())
    }

    fn record_extracted_bytes(&self, actual_bytes: u64, cancel: &CancelToken) -> Result<()> {
        self.tracker.record_bytes(actual_bytes, cancel)
    }
}

struct ResolvedPassword {
    secret: Option<SecretPassword>,
    matched_vault_id: Option<i64>,
    unencrypted_summary: Option<ArchiveSummary>,
}

fn resolve_layer_password<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    archive_path: &Path,
    explicit_password: Option<&SecretPassword>,
    vault: Option<&SqlitePasswordVault>,
    probe_threads: usize,
    cancel: &CancelToken,
) -> Result<ResolvedPassword> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let target_entry_index = match engine.inspect(source, None) {
        Ok(summary) => {
            if !summary.has_encrypted_headers && !summary.has_encrypted_entries {
                return Ok(ResolvedPassword {
                    secret: None,
                    matched_vault_id: None,
                    unencrypted_summary: Some(summary),
                });
            }
            match engine.list_entries(source, None) {
                Ok(entries) => pick_fastest_probe_entry(&entries),
                Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => None,
                Err(err) => return Err(err),
            }
        }
        Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => None,
        Err(err) => return Err(err),
    };

    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    // Step 1: Try caller's explicit password first.
    let explicit_tried = explicit_password.filter(|p| !p.is_empty());
    if let Some(pwd) = explicit_tried {
        if engine.test_password(source, pwd.expose(), target_entry_index, cancel)? {
            return Ok(ResolvedPassword {
                secret: Some(pwd.clone()),
                matched_vault_id: None,
                unencrypted_summary: None,
            });
        }
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
    }

    // Step 2: Build ranked vault candidates FIRST, followed by high-confidence ephemeral filename hints.
    let now_unix = now_unix_secs();
    let archive_filename = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ctx = RankingContext {
        archive_filename: archive_filename.clone(),
        source_hint: None,
        now_unix,
    };

    let mut candidates: Vec<ProbeCandidate> = if let Some(v) = vault {
        v.ranked_probe_candidates(&ctx)?
    } else {
        Vec::new()
    };
    append_ephemeral_hints(&mut candidates, &archive_filename);

    // Avoid re-running slow KDF on an explicit password that already failed in Step 1.
    if let Some(pwd) = explicit_tried {
        candidates.retain(|cand| cand.secret.expose() != pwd.expose());
    }

    if candidates.is_empty() {
        return Err(if explicit_tried.is_some() {
            SealBoxError::InvalidPassword
        } else {
            SealBoxError::PasswordRequired
        });
    }

    let outcome = probe_passwords_parallel(
        engine,
        source,
        &candidates,
        target_entry_index,
        probe_threads.max(1),
        cancel,
    )?;

    if outcome.cancelled || cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    match (outcome.matched_source, outcome.matched_secret) {
        (Some(CandidateSource::Vault(record_id)), Some(secret)) => {
            if let Some(v) = vault {
                // Record vault stats ONLY for CandidateSource::Vault(id), never for EphemeralHint.
                let _ = v.record_outcome(record_id, true, now_unix);
            }
            Ok(ResolvedPassword {
                secret: Some(secret),
                matched_vault_id: Some(record_id),
                unencrypted_summary: None,
            })
        }
        (Some(CandidateSource::EphemeralHint), Some(secret)) => Ok(ResolvedPassword {
            secret: Some(secret),
            matched_vault_id: None,
            unencrypted_summary: None,
        }),
        _ => Err(if explicit_tried.is_some() {
            SealBoxError::InvalidPassword
        } else {
            SealBoxError::PasswordRequired
        }),
    }
}

fn select_planned_entries(
    entries: &[ArchiveEntry],
    extract_options: &ExtractOptions,
) -> Vec<ArchiveEntry> {
    if extract_options.selected_indices.is_empty() {
        entries.to_vec()
    } else {
        let selected: HashSet<u32> = extract_options.selected_indices.iter().copied().collect();
        entries
            .iter()
            .filter(|e| selected.contains(&e.index))
            .cloned()
            .collect()
    }
}

/// Validates every planned entry path via [`sanitize_archive_path`] and computes expected relative
/// file paths for non-directory, non-symlink entries.
fn collect_expected_relative_files(
    entries: &[ArchiveEntry],
    preserve_paths: bool,
) -> Result<Vec<PathBuf>> {
    let mut expected = Vec::new();
    for entry in entries {
        if is_empty_root_marker(&entry.path) {
            continue;
        }
        let clean = sanitize_archive_path(&entry.path)?;
        if entry.is_dir || entry.is_symlink {
            continue;
        }
        if preserve_paths {
            expected.push(clean);
        } else if let Some(leaf) = clean.file_name() {
            expected.push(PathBuf::from(leaf));
        }
    }
    Ok(expected)
}

fn allocate_safe_subdir(parent_dir: &Path, archive_path: &Path) -> Result<PathBuf> {
    let desired = derive_archive_stem(archive_path, "extracted");
    let primary = parent_dir.join(&desired);
    let primary_blocked = match fs::symlink_metadata(&primary) {
        Ok(meta) => is_symlink_or_reparse(&meta) || !meta.is_dir(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    if !primary_blocked {
        return Ok(primary);
    }

    for idx in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate = parent_dir.join(format!("{desired}_{idx}"));
        if matches!(
            fs::symlink_metadata(&candidate),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(candidate);
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "cannot allocate non-colliding recursive extraction directory for '{}' in '{}'",
            desired,
            parent_dir.display()
        ),
    )))
}

/// Checks if extracting `entries` into `target_dir` would collide with the archive file itself
/// (e.g. `box.zip` extracting a top-level file or directory also named `box.zip` into its own
/// parent directory).
fn entries_collide_with_self_archive(
    archive_path: &Path,
    target_dir: &Path,
    entries: &[ArchiveEntry],
    preserve_paths: bool,
) -> Result<bool> {
    let Some(archive_parent) = archive_path.parent() else {
        return Ok(false);
    };
    if normalized_path_key(archive_parent) != normalized_path_key(target_dir) {
        return Ok(false);
    }
    let Some(archive_name) = archive_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(false);
    };
    let archive_name_lower = archive_name.to_lowercase();

    for entry in entries {
        if is_empty_root_marker(&entry.path) {
            continue;
        }
        let clean = sanitize_archive_path(&entry.path)?;
        let colliding_name = if preserve_paths {
            clean.components().next().and_then(|c| match c {
                Component::Normal(p) => Some(p.to_string_lossy().into_owned()),
                _ => None,
            })
        } else if !entry.is_dir {
            clean.file_name().map(|n| n.to_string_lossy().into_owned())
        } else {
            None
        };

        if let Some(name) = colliding_name
            && name.to_lowercase() == archive_name_lower
        {
            return Ok(true);
        }
    }

    Ok(false)
}

fn plan_layer_target_dir(
    archive_path: &Path,
    depth: u32,
    layer_base_dir: &Path,
    entries: &[ArchiveEntry],
    smart_extract: bool,
    preserve_paths: bool,
) -> Result<PathBuf> {
    let mut target_dir = if smart_extract {
        let plan = plan_smart_extract(
            archive_path,
            entries,
            layer_base_dir,
            &SmartExtractPolicy::default(),
        )?;
        plan.effective_output_dir
    } else {
        layer_base_dir.to_path_buf()
    };

    // Guard inner archives against overwriting themselves (e.g., `box.zip` containing a different
    // `box.zip` at archive root) by isolating into a clean stem-named subdirectory.
    if depth >= 1
        && entries_collide_with_self_archive(archive_path, &target_dir, entries, preserve_paths)?
    {
        target_dir = allocate_safe_subdir(layer_base_dir, archive_path)?;
    }

    Ok(target_dir)
}

struct PreExtractSnapshot {
    pre_existing_expected: HashMap<String, (u64, Option<SystemTime>)>,
    dir_snapshots: HashMap<PathBuf, HashSet<String>>,
}

fn snapshot_before_extract(
    target_dir: &Path,
    expected_rel_files: &[PathBuf],
    conflict_policy: ConflictPolicy,
) -> PreExtractSnapshot {
    let mut pre_existing_expected: HashMap<String, (u64, Option<SystemTime>)> = HashMap::new();
    let mut dir_snapshots: HashMap<PathBuf, HashSet<String>> = HashMap::new();

    for rel in expected_rel_files {
        let full = target_dir.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            pre_existing_expected.insert(
                normalized_path_key(&full),
                (meta.len(), meta.modified().ok()),
            );
        }

        if conflict_policy == ConflictPolicy::AutoRename
            && let Some(parent) = full.parent()
            && !dir_snapshots.contains_key(parent)
        {
            let mut names = HashSet::new();
            if let Ok(read_dir) = fs::read_dir(parent) {
                for dir_entry in read_dir.flatten() {
                    names.insert(normalized_path_key(&dir_entry.path()));
                }
            }
            dir_snapshots.insert(parent.to_path_buf(), names);
        }
    }

    PreExtractSnapshot {
        pre_existing_expected,
        dir_snapshots,
    }
}

struct MeasuredExtraction {
    actual_disk_bytes: u64,
    discovered_inner_archives: Vec<PathBuf>,
}

fn measure_extracted_outputs(
    target_dir: &Path,
    expected_rel_files: &[PathBuf],
    snapshot: &PreExtractSnapshot,
    conflict_policy: ConflictPolicy,
) -> Result<MeasuredExtraction> {
    let mut candidate_paths: Vec<PathBuf> = Vec::with_capacity(expected_rel_files.len());

    for rel in expected_rel_files {
        let full = target_dir.join(rel);
        let key = normalized_path_key(&full);
        if matches!(
            conflict_policy,
            ConflictPolicy::Skip | ConflictPolicy::AutoRename
        ) && snapshot.pre_existing_expected.contains_key(&key)
        {
            continue;
        }
        candidate_paths.push(full);
    }

    // When AutoRename is active, also inspect any newly created sibling files in directories
    // touched by this layer (e.g. `inner (1).zip` or `inner_1.zip`).
    if conflict_policy == ConflictPolicy::AutoRename {
        for (dir, before_keys) in &snapshot.dir_snapshots {
            if let Ok(read_dir) = fs::read_dir(dir) {
                for dir_entry in read_dir.flatten() {
                    let path = dir_entry.path();
                    let key = normalized_path_key(&path);
                    if !before_keys.contains(&key) {
                        candidate_paths.push(path);
                    }
                }
            }
        }
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut actual_disk_bytes: u64 = 0;
    let mut inner_archives: Vec<PathBuf> = Vec::new();

    for path in candidate_paths {
        let key = normalized_path_key(&path);
        if !seen_keys.insert(key.clone()) {
            continue;
        }

        let meta = match verify_no_symlink_components_under(target_dir, &path) {
            Ok(meta) => meta,
            Err(SealBoxError::Io(err)) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };

        if !meta.is_file() {
            continue;
        }

        if conflict_policy == ConflictPolicy::OverwriteOlder
            && let Some(&(prev_len, prev_mtime)) = snapshot.pre_existing_expected.get(&key)
            && prev_mtime.is_some()
            && (meta.len(), meta.modified().ok()) == (prev_len, prev_mtime)
        {
            continue;
        }

        actual_disk_bytes = actual_disk_bytes.saturating_add(meta.len());

        if is_recursive_archive_path(&path) {
            inner_archives.push(path);
        }
    }

    inner_archives.sort_by_key(|p| normalized_path_key(p));
    let deduplicated = deduplicate_archive_inputs(&inner_archives);

    Ok(MeasuredExtraction {
        actual_disk_bytes,
        discovered_inner_archives: deduplicated,
    })
}

fn run_engine_extract_bounded<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    password: Option<&str>,
    extract_options: &ExtractOptions,
    remaining_bytes: u64,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<()> {
    let layer_tracker = ZipBombTracker::new(remaining_bytes);
    let live_limit_exceeded = AtomicBool::new(false);

    let progress_guard = |ev: ProgressEvent| {
        if layer_tracker
            .record_total_bytes(ev.completed_bytes, cancel)
            .is_err()
        {
            live_limit_exceeded.store(true, Ordering::Release);
        }
        on_progress(ev);
    };

    let res = engine.extract(source, password, extract_options, cancel, &progress_guard);

    if live_limit_exceeded.load(Ordering::Acquire) {
        return Err(SealBoxError::LimitExceeded(format!(
            "extracted bytes ({}) exceeded remaining recursive byte budget ({remaining_bytes})",
            layer_tracker.extracted_bytes()
        )));
    }

    res
}

struct LayerOutcome {
    target_dir: PathBuf,
    entries_extracted: u64,
    bytes_extracted: u64,
    matched_password_id: Option<i64>,
    discovered_inner_archives: Vec<PathBuf>,
}

fn is_fatal_inner_error(err: &SealBoxError) -> bool {
    matches!(
        err,
        SealBoxError::Cancelled
            | SealBoxError::LimitExceeded(_)
            | SealBoxError::UnsafePath(_)
            | SealBoxError::Io(_)
            | SealBoxError::Vault(_)
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_single_layer<E: ArchiveEngine + ?Sized>(
    engine: &E,
    archive_path: &Path,
    depth: u32,
    layer_base_dir: &Path,
    explicit_password: Option<&SecretPassword>,
    vault: Option<&SqlitePasswordVault>,
    options: &RecursiveExtractOptions,
    budget: &mut RecursiveBudget,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<LayerOutcome> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
    let resolved = resolve_layer_password(
        engine,
        &source,
        archive_path,
        explicit_password,
        vault,
        options.probe_threads,
        cancel,
    )?;
    let effective_password = resolved.secret.as_ref().map(SecretPassword::expose);

    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let outer_summary = match resolved.unencrypted_summary {
        Some(summary) => summary,
        None => engine.inspect(&source, effective_password)?,
    };
    let outer_entries = engine.list_entries(&source, effective_password)?;

    let mut base_layer_opts = options.extract_options.clone();
    // `selected_indices` only applies to the top-level outer archive (depth 0).
    if depth >= 1 {
        base_layer_opts.selected_indices.clear();
    }

    let remaining_bytes = budget.remaining_bytes();

    // Transparently unwrap double-layer `.tar.*` archives (`.tar.gz`, `.tar.zst`, `.tar.xz`,
    // `.tar.bz2`, `.tgz`, `.tzst`, `.txz`, `.tbz2`) via MotW-preserving `extract_nested_entry_to_temp`.
    if is_double_layer_tar(source.label(), &outer_summary, &outer_entries) {
        let staged = engine.extract_nested_entry_to_temp(
            &source,
            effective_password,
            &outer_entries[0],
            remaining_bytes,
            cancel,
        )?;
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let staged_meta = fs::symlink_metadata(&staged.extracted_archive_path)?;
        if is_symlink_or_reparse(&staged_meta) || !staged_meta.is_file() {
            return Err(SealBoxError::UnsafePath(
                staged.extracted_archive_path.display().to_string(),
            ));
        }
        if staged_meta.len() > remaining_bytes {
            return Err(SealBoxError::LimitExceeded(format!(
                "staged inner tar ({} bytes) exceeds remaining recursive budget ({remaining_bytes} bytes)",
                staged_meta.len()
            )));
        }

        let inner_source =
            ArchiveSource::Path(staged.extracted_archive_path.to_string_lossy().into_owned());
        let inner_entries = engine.list_entries(&inner_source, None)?;

        return extract_entries_layer(
            engine,
            archive_path,
            &inner_source,
            None,
            depth,
            layer_base_dir,
            &inner_entries,
            &base_layer_opts,
            options.smart_extract,
            resolved.matched_vault_id,
            Some(staged_meta.len()),
            budget,
            cancel,
            on_progress,
        );
    }

    extract_entries_layer(
        engine,
        archive_path,
        &source,
        effective_password,
        depth,
        layer_base_dir,
        &outer_entries,
        &base_layer_opts,
        options.smart_extract,
        resolved.matched_vault_id,
        None,
        budget,
        cancel,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_entries_layer<E: ArchiveEngine + ?Sized>(
    engine: &E,
    display_archive_path: &Path,
    extract_source: &ArchiveSource,
    extract_password: Option<&str>,
    depth: u32,
    layer_base_dir: &Path,
    entries: &[ArchiveEntry],
    base_layer_opts: &ExtractOptions,
    smart_extract: bool,
    matched_password_id: Option<i64>,
    staged_tar_bytes: Option<u64>,
    budget: &mut RecursiveBudget,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<LayerOutcome> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let filter_junk = base_layer_opts.filter_junk;
    let filtered_opts = apply_junk_filter_to_options(entries, base_layer_opts, filter_junk);

    let Some(mut layer_opts) = filtered_opts else {
        // Junk filtering left zero entries to extract.
        let target_dir = plan_layer_target_dir(
            display_archive_path,
            depth,
            layer_base_dir,
            &[],
            smart_extract,
            base_layer_opts.preserve_paths,
        )?;
        fs::create_dir_all(&target_dir)?;
        if let Some(padded_tar) = staged_tar_bytes
            && padded_tar > 0
        {
            budget.record_extracted_bytes(padded_tar, cancel)?;
        }
        return Ok(LayerOutcome {
            target_dir,
            entries_extracted: 0,
            bytes_extracted: staged_tar_bytes.unwrap_or(0),
            matched_password_id,
            discovered_inner_archives: Vec::new(),
        });
    };

    let planned_entries = select_planned_entries(entries, &layer_opts);
    let planned_entry_count = planned_entries.len() as u64;
    budget.check_entries(planned_entry_count)?;

    let expected_rel_files =
        collect_expected_relative_files(&planned_entries, layer_opts.preserve_paths)?;

    let declared_bytes: u64 = planned_entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .fold(0u64, |acc, e| acc.saturating_add(e.size));
    budget.check_declared_bytes(declared_bytes)?;

    let target_dir = plan_layer_target_dir(
        display_archive_path,
        depth,
        layer_base_dir,
        &planned_entries,
        smart_extract,
        layer_opts.preserve_paths,
    )?;
    fs::create_dir_all(&target_dir)?;

    let remaining_bytes = budget.remaining_bytes();
    layer_opts.output_dir = target_dir.to_string_lossy().into_owned();
    layer_opts.max_total_uncompressed_bytes = Some(remaining_bytes);

    let snapshot =
        snapshot_before_extract(&target_dir, &expected_rel_files, layer_opts.conflict_policy);

    run_engine_extract_bounded(
        engine,
        extract_source,
        extract_password,
        &layer_opts,
        remaining_bytes,
        cancel,
        on_progress,
    )?;

    let measured = measure_extracted_outputs(
        &target_dir,
        &expected_rel_files,
        &snapshot,
        layer_opts.conflict_policy,
    )?;

    // Account for actual on-disk extracted bytes; also account for zero-file padded `.tar` bombs.
    let bytes_to_charge = if measured.actual_disk_bytes == 0 && planned_entries.is_empty() {
        staged_tar_bytes.unwrap_or(0)
    } else {
        measured.actual_disk_bytes
    };
    budget.record_extracted_bytes(bytes_to_charge, cancel)?;
    budget.commit_entries(planned_entry_count)?;

    Ok(LayerOutcome {
        target_dir,
        entries_extracted: planned_entry_count,
        bytes_extracted: bytes_to_charge,
        matched_password_id,
        discovered_inner_archives: measured.discovered_inner_archives,
    })
}

fn try_delete_intermediate(archive_path: &Path, owning_root: &Path) -> Result<bool> {
    // Hard safety guardrail: NEVER delete multi-volume archives (prevents orphan volume destruction).
    if is_multi_volume_archive(archive_path) || detect_volume_group(archive_path).is_some() {
        return Ok(false);
    }

    // Re-verify non-symlink regular file immediately before unlinking.
    let meta = verify_no_symlink_components_under(owning_root, archive_path)?;
    if !meta.is_file() {
        return Ok(false);
    }

    fs::remove_file(archive_path)?;
    Ok(true)
}

struct QueueItem {
    archive_path: PathBuf,
    depth: u32,
    owning_root: Option<PathBuf>,
    sha256: String,
}

/// Performs opt-in multi-layer recursive archive extraction with strict extension allowlisting,
/// cross-layer byte & entry quotas, hard recursion depth cap, SHA-256 cycle detection, MotW
/// preservation, per-layer password resolution, and cooperative cancellation.
#[allow(clippy::too_many_arguments)]
pub fn extract_recursive<E: ArchiveEngine + ?Sized>(
    engine: &E,
    archive_path: &Path,
    base_output_dir: &Path,
    explicit_password: Option<&SecretPassword>,
    vault: Option<&SqlitePasswordVault>,
    options: &RecursiveExtractOptions,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<RecursiveExtractReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let effective_max_depth = options.max_depth.min(HARD_MAX_RECURSIVE_DEPTH);
    let effective_max_bytes = match options.extract_options.max_total_uncompressed_bytes {
        Some(inner_cap) => options.max_total_bytes.min(inner_cap),
        None => options.max_total_bytes,
    };

    let mut budget = RecursiveBudget::new(effective_max_bytes, options.max_total_entries);
    let mut seen_archive_hashes: HashSet<String> = HashSet::new();

    let outer_sha256 = compute_archive_sha256(archive_path, None, cancel)?;
    seen_archive_hashes.insert(outer_sha256.clone());

    let mut queue: VecDeque<QueueItem> = VecDeque::new();
    queue.push_back(QueueItem {
        archive_path: archive_path.to_path_buf(),
        depth: 0,
        owning_root: None,
        sha256: outer_sha256,
    });

    let mut report = RecursiveExtractReport {
        archives_extracted: 0,
        max_depth_reached: 0,
        total_bytes_extracted: 0,
        total_entries_extracted: 0,
        cycles_detected: 0,
        intermediates_deleted: 0,
        skipped_unreadable: 0,
        final_output_dir: base_output_dir.to_path_buf(),
        events: Vec::new(),
    };

    while let Some(item) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let layer_base_dir = if item.depth == 0 {
            base_output_dir.to_path_buf()
        } else {
            item.archive_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| base_output_dir.to_path_buf())
        };

        let layer_res = extract_single_layer(
            engine,
            &item.archive_path,
            item.depth,
            &layer_base_dir,
            explicit_password,
            vault,
            options,
            &mut budget,
            cancel,
            on_progress,
        );

        let outcome = match layer_res {
            Ok(outcome) => outcome,
            Err(err) => {
                if item.depth == 0 || is_fatal_inner_error(&err) {
                    return Err(err);
                }
                // Inner archive is unreadable/corrupt/locked: preserve it intact and continue.
                report.skipped_unreadable += 1;
                report.events.push(RecursiveLayerEvent {
                    depth: item.depth,
                    archive_path: item.archive_path,
                    output_dir: None,
                    sha256: Some(item.sha256),
                    entries_extracted: 0,
                    bytes_extracted: 0,
                    matched_password_id: None,
                    intermediate_deleted: false,
                    status: RecursiveLayerStatus::SkippedUnreadable {
                        reason: err.to_string(),
                    },
                });
                continue;
            }
        };

        if item.depth == 0 {
            report.final_output_dir = outcome.target_dir.clone();
        }
        report.archives_extracted += 1;
        report.max_depth_reached = report.max_depth_reached.max(item.depth);
        report.total_bytes_extracted = budget.extracted_bytes();
        report.total_entries_extracted = budget.total_entries_extracted;

        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        // Only delete intermediate archives (depth >= 1) AFTER inner extraction succeeded completely,
        // and NEVER delete multi-volume archives or symlinks/reparse points.
        let mut intermediate_deleted = false;
        if options.delete_intermediate
            && item.depth >= 1
            && let Some(owning_root) = item.owning_root.as_deref()
            && try_delete_intermediate(&item.archive_path, owning_root)?
        {
            intermediate_deleted = true;
            report.intermediates_deleted += 1;
        }

        report.events.push(RecursiveLayerEvent {
            depth: item.depth,
            archive_path: item.archive_path,
            output_dir: Some(outcome.target_dir.clone()),
            sha256: Some(item.sha256),
            entries_extracted: outcome.entries_extracted,
            bytes_extracted: outcome.bytes_extracted,
            matched_password_id: outcome.matched_password_id,
            intermediate_deleted,
            status: RecursiveLayerStatus::Extracted,
        });

        // Enqueue discovered inner archives matching the strict allowlist.
        let next_depth = item.depth.saturating_add(1);
        for inner_path in outcome.discovered_inner_archives {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }

            if next_depth > effective_max_depth {
                report.events.push(RecursiveLayerEvent {
                    depth: next_depth,
                    archive_path: inner_path,
                    output_dir: None,
                    sha256: None,
                    entries_extracted: 0,
                    bytes_extracted: 0,
                    matched_password_id: None,
                    intermediate_deleted: false,
                    status: RecursiveLayerStatus::DepthLimitReached,
                });
                continue;
            }

            let inner_sha256 =
                compute_archive_sha256(&inner_path, Some(&outcome.target_dir), cancel)?;

            if !seen_archive_hashes.insert(inner_sha256.clone()) {
                report.cycles_detected += 1;
                report.events.push(RecursiveLayerEvent {
                    depth: next_depth,
                    archive_path: inner_path,
                    output_dir: None,
                    sha256: Some(inner_sha256),
                    entries_extracted: 0,
                    bytes_extracted: 0,
                    matched_password_id: None,
                    intermediate_deleted: false,
                    status: RecursiveLayerStatus::CycleSkipped,
                });
                continue;
            }

            queue.push_back(QueueItem {
                archive_path: inner_path,
                depth: next_depth,
                owning_root: Some(outcome.target_dir.clone()),
                sha256: inner_sha256,
            });
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use super::*;
    use crate::archive::{ArchiveFormat, CompressItem, CompressOptions};

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("sb-recursive-{}-{label}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create recursive test temp dir");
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

    #[derive(Clone)]
    struct MockFileEntry {
        path: String,
        content: Vec<u8>,
        declared_size: Option<u64>,
        modified_unix_secs: Option<i64>,
        is_dir: bool,
        is_encrypted: bool,
    }

    impl MockFileEntry {
        fn file(path: &str, content: impl Into<Vec<u8>>) -> Self {
            Self {
                path: path.to_string(),
                content: content.into(),
                declared_size: None,
                modified_unix_secs: None,
                is_dir: false,
                is_encrypted: false,
            }
        }

        fn with_declared_size(mut self, size: u64) -> Self {
            self.declared_size = Some(size);
            self
        }

        fn with_modified_unix_secs(mut self, ts: i64) -> Self {
            self.modified_unix_secs = Some(ts);
            self
        }

        fn encrypted(mut self) -> Self {
            self.is_encrypted = true;
            self
        }
    }

    #[derive(Clone)]
    struct MockArchiveSpec {
        format: ArchiveFormat,
        password: Option<String>,
        encrypt_headers: bool,
        corrupt: bool,
        enforce_max_bytes: bool,
        entries: Vec<MockFileEntry>,
    }

    impl MockArchiveSpec {
        fn new(format: ArchiveFormat, entries: Vec<MockFileEntry>) -> Self {
            Self {
                format,
                password: None,
                encrypt_headers: false,
                corrupt: false,
                enforce_max_bytes: true,
                entries,
            }
        }

        fn with_password(mut self, password: &str, encrypt_headers: bool) -> Self {
            self.password = Some(password.to_string());
            self.encrypt_headers = encrypt_headers;
            for e in &mut self.entries {
                if !e.is_dir {
                    e.is_encrypted = true;
                }
            }
            self
        }

        fn corrupt(mut self) -> Self {
            self.corrupt = true;
            self
        }

        fn ignore_max_bytes_in_mock(mut self) -> Self {
            self.enforce_max_bytes = false;
            self
        }
    }

    /// Deterministic content-addressed mock `ArchiveEngine` backed by real files on disk.
    ///
    /// Looks up archive definitions by exact raw file bytes so extracted inner archives can live
    /// anywhere on disk and identical bytes naturally share the same spec (great for Zip Quine /
    /// `42.zip` tests!).
    struct ContentMockEngine {
        by_bytes: HashMap<Vec<u8>, MockArchiveSpec>,
        inspected_paths: Mutex<Vec<PathBuf>>,
        extract_calls: Mutex<Vec<(PathBuf, ExtractOptions)>>,
        mem_extract_calls: AtomicUsize,
    }

    impl ContentMockEngine {
        fn new() -> Self {
            Self {
                by_bytes: HashMap::new(),
                inspected_paths: Mutex::new(Vec::new()),
                extract_calls: Mutex::new(Vec::new()),
                mem_extract_calls: AtomicUsize::new(0),
            }
        }

        fn register(&mut self, raw_bytes: impl Into<Vec<u8>>, spec: MockArchiveSpec) -> Vec<u8> {
            let bytes = raw_bytes.into();
            self.by_bytes.insert(bytes.clone(), spec);
            bytes
        }

        fn lookup(&self, source: &ArchiveSource) -> Result<MockArchiveSpec> {
            let path = Path::new(source.label());
            let raw = fs::read(path).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    SealBoxError::NotFound(source.label().to_string())
                } else {
                    SealBoxError::Io(err)
                }
            })?;
            self.by_bytes
                .get(&raw)
                .cloned()
                .ok_or_else(|| SealBoxError::UnsupportedFormat(source.label().to_string()))
        }

        fn to_archive_entries(spec: &MockArchiveSpec) -> Vec<ArchiveEntry> {
            spec.entries
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    let size = e.declared_size.unwrap_or(e.content.len() as u64);
                    ArchiveEntry {
                        index: i as u32,
                        path: e.path.clone(),
                        is_dir: e.is_dir,
                        size,
                        packed_size: size,
                        modified_unix_secs: e.modified_unix_secs,
                        crc32: None,
                        is_encrypted: e.is_encrypted,
                        is_symlink: false,
                    }
                })
                .collect()
        }
    }

    impl ArchiveEngine for ContentMockEngine {
        fn inspect(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            self.inspected_paths
                .lock()
                .unwrap()
                .push(PathBuf::from(source.label()));
            let spec = self.lookup(source)?;
            if spec.corrupt {
                return Err(SealBoxError::CorruptArchive(format!(
                    "corrupt mock archive: {}",
                    source.label()
                )));
            }
            if spec.encrypt_headers
                && let Some(expected) = spec.password.as_deref()
                && password != Some(expected)
            {
                return Err(if password.is_some() {
                    SealBoxError::InvalidPassword
                } else {
                    SealBoxError::PasswordRequired
                });
            }
            let entries = Self::to_archive_entries(&spec);
            let total_size: u64 = entries.iter().map(|e| e.size).sum();
            Ok(ArchiveSummary {
                format: spec.format,
                entry_count: entries.len() as u32,
                total_uncompressed_size: total_size,
                total_packed_size: total_size,
                has_encrypted_headers: spec.encrypt_headers && spec.password.is_some(),
                has_encrypted_entries: spec.password.is_some()
                    || entries.iter().any(|e| e.is_encrypted),
                is_solid: false,
            })
        }

        fn list_entries(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            let spec = self.lookup(source)?;
            if spec.corrupt {
                return Err(SealBoxError::CorruptArchive(format!(
                    "corrupt mock archive: {}",
                    source.label()
                )));
            }
            if spec.encrypt_headers
                && let Some(expected) = spec.password.as_deref()
                && password != Some(expected)
            {
                return Err(if password.is_some() {
                    SealBoxError::InvalidPassword
                } else {
                    SealBoxError::PasswordRequired
                });
            }
            Ok(Self::to_archive_entries(&spec))
        }

        fn test_password(
            &self,
            source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            cancel: &CancelToken,
        ) -> Result<bool> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let spec = self.lookup(source)?;
            if spec.corrupt {
                return Err(SealBoxError::CorruptArchive("corrupt".into()));
            }
            Ok(spec.password.as_deref() == Some(password))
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
            let spec = self.lookup(source)?;
            if spec.corrupt {
                return Err(SealBoxError::CorruptArchive("corrupt stream".into()));
            }
            if let Some(expected) = spec.password.as_deref()
                && password != Some(expected)
            {
                return Err(if password.is_some() {
                    SealBoxError::InvalidPassword
                } else {
                    SealBoxError::PasswordRequired
                });
            }

            self.extract_calls
                .lock()
                .unwrap()
                .push((PathBuf::from(source.label()), options.clone()));

            let out_dir = PathBuf::from(&options.output_dir);
            fs::create_dir_all(&out_dir)?;

            let selected: HashSet<u32> = options.selected_indices.iter().copied().collect();
            let total_bytes: u64 = spec.entries.iter().map(|e| e.content.len() as u64).sum();
            let mut written: u64 = 0;

            for (idx, entry) in spec.entries.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                if !selected.is_empty() && !selected.contains(&(idx as u32)) {
                    continue;
                }
                let clean = sanitize_archive_path(&entry.path)?;
                let mut dest = if options.preserve_paths {
                    out_dir.join(&clean)
                } else {
                    out_dir.join(clean.file_name().unwrap())
                };

                if entry.is_dir {
                    fs::create_dir_all(&dest)?;
                    continue;
                }

                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }

                if dest.exists() {
                    match options.conflict_policy {
                        ConflictPolicy::Skip => continue,
                        ConflictPolicy::AutoRename => {
                            let parent = dest.parent().unwrap_or(&out_dir);
                            let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                            let ext = dest.extension().and_then(|e| e.to_str());
                            let mut n = 1u32;
                            loop {
                                let renamed = match ext {
                                    Some(e) => format!("{stem} ({n}).{e}"),
                                    None => format!("{stem} ({n})"),
                                };
                                let candidate = parent.join(renamed);
                                if !candidate.exists() {
                                    dest = candidate;
                                    break;
                                }
                                n += 1;
                            }
                        }
                        ConflictPolicy::OverwriteOlder => {
                            if let (Ok(existing_meta), Some(entry_ts)) =
                                (fs::symlink_metadata(&dest), entry.modified_unix_secs)
                                && let Ok(existing_mtime) = existing_meta.modified()
                                && let Ok(existing_secs) = existing_mtime.duration_since(UNIX_EPOCH)
                                && (existing_secs.as_secs() as i64) >= entry_ts
                            {
                                continue;
                            }
                        }
                        ConflictPolicy::Ask | ConflictPolicy::Overwrite => {}
                    }
                }

                let next_written = written.saturating_add(entry.content.len() as u64);
                if spec.enforce_max_bytes
                    && let Some(cap) = options.max_total_uncompressed_bytes
                    && next_written > cap
                {
                    return Err(SealBoxError::LimitExceeded(format!(
                        "mock engine cap exceeded ({next_written} > {cap})"
                    )));
                }

                fs::write(&dest, &entry.content)?;
                if let Some(entry_ts) = entry.modified_unix_secs
                    && entry_ts >= 0
                {
                    let target_time = UNIX_EPOCH + std::time::Duration::from_secs(entry_ts as u64);
                    let file = fs::File::options().write(true).open(&dest)?;
                    let _ = file.set_modified(target_time);
                }
                written = next_written;

                on_progress(ProgressEvent {
                    completed_bytes: written,
                    total_bytes: total_bytes.max(written),
                    current_entry: entry.path.clone(),
                });
            }

            Ok(())
        }

        fn extract_entry_to_mem(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            _entry_index: u32,
            _max_bytes: u64,
            _cancel: &CancelToken,
        ) -> Result<Vec<u8>> {
            self.mem_extract_calls.fetch_add(1, Ordering::SeqCst);
            Err(SealBoxError::UnsupportedFormat(
                "extract_entry_to_mem must never be called by recursive extractor".into(),
            ))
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
    }

    #[test]
    fn is_recursive_archive_path_enforces_strict_allowlist_and_blocks_office_containers() {
        let allowed = [
            "a.zip",
            "dir/sub/ARCHIVE.ZIP",
            "pack.7z",
            "pack.7Z",
            "bundle.rar",
            "bundle.part1.rar",
            "backup.tar",
            "release.tar.gz",
            "release.TAR.GZ",
            "release.tgz",
            "release.TGZ",
            "release.tar.zst",
            "release.tzst",
            "release.tar.xz",
            "release.txz",
            "release.tar.bz2",
            "release.tbz2",
            "v1.2.3.tar.zst",
        ];
        for path in allowed {
            assert!(
                is_recursive_archive_path(Path::new(path)),
                "expected allowlisted archive path to match: {path}"
            );
        }

        // Office & ZIP-based package containers MUST NEVER be unpacked.
        let forbidden_containers = [
            "report.docx",
            "REPORT.DOCX",
            "budget.xlsx",
            "slides.pptx",
            "app.apk",
            "app.APK",
            "library.jar",
            "book.epub",
            "extension.vsix",
            "package.nupkg",
            "mesh.3mf",
            "writer.odt",
            "calc.ods",
            "impress.odp",
            "webapp.war",
            "wheel.whl",
            "addon.xpi",
            "comic.cbz",
        ];
        for path in forbidden_containers {
            assert!(
                !is_recursive_archive_path(Path::new(path)),
                "ZIP-based document/package container MUST be rejected: {path}"
            );
        }

        // Non-allowlisted formats, bare stream codecs, multi-volume fragments, and malformed names.
        let rejected_other = [
            "single.gz",
            "single.zst",
            "single.xz",
            "single.bz2",
            "disk.iso",
            "setup.cab",
            "install.wim",
            "split.7z.001",
            "split.z01",
            "split.r00",
            "readme.txt",
            "fake.zip.bak",
            "fake.tar.gz.tmp",
            ".zip",
            ".7z",
            ".tar.gz",
            ".tgz",
            "..zip",
            "spoof.zip ",
            "spoof.zip.",
            "spoof.tar.gz ",
            "null\0.zip",
            "folder.zip/",
            "folder.zip\\",
            "",
        ];
        for path in rejected_other {
            assert!(
                !is_recursive_archive_path(Path::new(path)),
                "non-allowlisted or malformed path MUST be rejected: {path:?}"
            );
        }
    }

    #[test]
    fn recursive_extract_unpacks_three_layers_preserves_office_and_uses_motw_safe_extract() {
        let tmp = TestTempDir::new("three_layers");
        let out_dir = tmp.path().join("out");

        let mut engine = ContentMockEngine::new();
        let tar_bytes = engine.register(
            b"TAR-L2-BYTES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Tar,
                vec![MockFileEntry::file(
                    "final_payload.txt",
                    b"hello-deep-world",
                )],
            ),
        );
        let tar_gz_bytes = engine.register(
            b"TARGZ-L2-BYTES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Gzip,
                vec![MockFileEntry::file("inner.tar", tar_bytes)],
            ),
        );
        let mid_7z_bytes = engine.register(
            b"7Z-L1-BYTES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::SevenZip,
                vec![
                    MockFileEntry::file("inner.tar.gz", tar_gz_bytes),
                    MockFileEntry::file("mid_note.txt", b"middle-layer"),
                ],
            ),
        );

        // Register Office/package payloads as valid mock archives too — if the allowlist ever
        // slipped, the mock WOULD unpack them and our assertions below would catch it!
        let office_names = [
            "report.docx",
            "sheet.xlsx",
            "deck.pptx",
            "app.apk",
            "lib.jar",
            "book.epub",
            "ext.vsix",
            "pkg.nupkg",
            "model.3mf",
        ];
        let mut outer_entries = vec![MockFileEntry::file("mid.7z", mid_7z_bytes)];
        for name in office_names {
            let bytes = engine.register(
                format!("MOCK-ZIP-CONTAINER-{name}").into_bytes(),
                MockArchiveSpec::new(
                    ArchiveFormat::Zip,
                    vec![MockFileEntry::file("should_never_exist.txt", b"UNPACKED!")],
                ),
            );
            outer_entries.push(MockFileEntry::file(name, bytes));
        }

        let outer_bytes = engine.register(
            b"ZIP-L0-BYTES".to_vec(),
            MockArchiveSpec::new(ArchiveFormat::Zip, outer_entries),
        );
        let outer_path = tmp.path().join("outer.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        let opts = RecursiveExtractOptions::default();
        assert!(
            !opts.delete_intermediate,
            "default must preserve intermediates"
        );
        assert_eq!(opts.max_depth, DEFAULT_MAX_RECURSIVE_DEPTH);
        assert_eq!(opts.max_total_bytes, DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES);
        assert_eq!(opts.max_total_entries, DEFAULT_MAX_RECURSIVE_ENTRIES);

        let cancel = CancelToken::new();
        let report = extract_recursive(
            &engine,
            &outer_path,
            &out_dir,
            None,
            None,
            &opts,
            &cancel,
            &|_| {},
        )
        .expect("3-layer recursive extraction should succeed");

        assert_eq!(report.archives_extracted, 3);
        assert_eq!(report.max_depth_reached, 2);
        assert_eq!(report.cycles_detected, 0);
        assert_eq!(report.intermediates_deleted, 0);
        assert_eq!(report.skipped_unreadable, 0);
        assert_eq!(report.final_output_dir, out_dir.join("outer"));
        assert_eq!(
            engine.mem_extract_calls.load(Ordering::SeqCst),
            0,
            "extract_entry_to_mem must never be invoked (MotW preservation)"
        );

        // Verify deep payload & intermediate files exist.
        let mid_dir = report.final_output_dir.join("mid");
        assert_eq!(
            fs::read(mid_dir.join("final_payload.txt")).unwrap(),
            b"hello-deep-world"
        );
        assert_eq!(
            fs::read(mid_dir.join("mid_note.txt")).unwrap(),
            b"middle-layer"
        );
        // Intermediate archives preserved by default.
        assert!(report.final_output_dir.join("mid.7z").is_file());
        assert!(mid_dir.join("inner.tar.gz").is_file());

        // Verify NONE of the Office/package ZIP containers were inspected or unpacked.
        let inspected = engine.inspected_paths.lock().unwrap();
        for name in office_names {
            assert!(report.final_output_dir.join(name).is_file());
            assert!(
                !inspected
                    .iter()
                    .any(|p| p.file_name().and_then(|n| n.to_str()) == Some(name)),
                "Office/package container '{name}' must never be inspected for recursion"
            );
        }
        assert!(
            !report
                .final_output_dir
                .join("should_never_exist.txt")
                .exists()
        );
    }

    #[test]
    fn recursive_extract_enforces_depth_cap_and_clamps_to_hard_max_8() {
        let tmp = TestTempDir::new("depth_cap");

        // Build an 11-layer chain: layer0.zip -> layer1.zip -> ... -> layer10.zip -> leaf.txt
        let mut engine = ContentMockEngine::new();
        let mut child_bytes = b"deepest-leaf".to_vec();
        let mut child_name = "leaf.txt".to_string();

        for level in (0..=10).rev() {
            let payload = format!("LAYER-{level}-ARCHIVE-BYTES").into_bytes();
            let spec = MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file(&child_name, child_bytes)],
            );
            child_bytes = engine.register(payload, spec);
            child_name = format!("layer{level}.zip");
        }

        let root_archive = tmp.path().join("layer0.zip");
        fs::write(&root_archive, &child_bytes).unwrap();

        // 1. Default max_depth = 3 -> extracts depths 0, 1, 2, 3 (4 archives), stops before layer4.zip.
        let out_default = tmp.path().join("out_default");
        let report_default = extract_recursive(
            &engine,
            &root_archive,
            &out_default,
            None,
            None,
            &RecursiveExtractOptions::default(),
            &CancelToken::new(),
            &|_| {},
        )
        .expect("default depth extraction should succeed");
        assert_eq!(report_default.archives_extracted, 4);
        assert_eq!(report_default.max_depth_reached, 3);
        assert!(out_default.join("layer4.zip").is_file());
        assert!(!out_default.join("layer5.zip").exists());
        assert!(
            report_default
                .events
                .iter()
                .any(|e| { e.depth == 4 && e.status == RecursiveLayerStatus::DepthLimitReached })
        );

        // 2. Caller asks for max_depth = 99 -> clamped strictly to HARD_MAX_RECURSIVE_DEPTH (8)!
        let out_hard = tmp.path().join("out_hard");
        let opts_hard = RecursiveExtractOptions {
            max_depth: 99,
            ..RecursiveExtractOptions::default()
        };
        let report_hard = extract_recursive(
            &engine,
            &root_archive,
            &out_hard,
            None,
            None,
            &opts_hard,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("clamped depth extraction should succeed");
        assert_eq!(
            report_hard.max_depth_reached, HARD_MAX_RECURSIVE_DEPTH,
            "depth must be clamped at HARD_MAX_RECURSIVE_DEPTH (8)"
        );
        assert_eq!(
            report_hard.archives_extracted,
            (HARD_MAX_RECURSIVE_DEPTH as usize) + 1
        );
        assert!(out_hard.join("layer9.zip").is_file());
        assert!(!out_hard.join("layer10.zip").exists());
        assert!(!out_hard.join("leaf.txt").exists());

        // 3. max_depth = 0 -> only outer archive extracted.
        let out_zero = tmp.path().join("out_zero");
        let opts_zero = RecursiveExtractOptions {
            max_depth: 0,
            ..RecursiveExtractOptions::default()
        };
        let report_zero = extract_recursive(
            &engine,
            &root_archive,
            &out_zero,
            None,
            None,
            &opts_zero,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("max_depth=0 should succeed");
        assert_eq!(report_zero.archives_extracted, 1);
        assert_eq!(report_zero.max_depth_reached, 0);
        assert!(out_zero.join("layer1.zip").is_file());
        assert!(!out_zero.join("layer2.zip").exists());
    }

    #[test]
    fn recursive_extract_enforces_cross_layer_byte_quota_and_lying_header_disk_check() {
        let tmp = TestTempDir::new("byte_quota");

        // Case A: Honest sizes exceeding cumulative quota across depth 0 + depth 1.
        let mut engine = ContentMockEngine::new();
        let inner_bytes = engine.register(
            vec![b'I'; 60],
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("inner_data.bin", vec![b'B'; 60])],
            ),
        );
        let outer_bytes = engine.register(
            b"OUTER-BYTE-QUOTA".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("inner.zip", inner_bytes),
                    MockFileEntry::file("a.bin", vec![b'A'; 40]),
                ],
            ),
        );
        let outer_path = tmp.path().join("outer.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        // Depth 0 writes 60 + 40 = 100 bytes; Depth 1 needs 60 bytes -> total 160 > 150.
        let opts_too_small = RecursiveExtractOptions {
            max_total_bytes: 150,
            ..RecursiveExtractOptions::default()
        };
        let err = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_fail"),
            None,
            None,
            &opts_too_small,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap_err();
        assert!(
            matches!(err, SealBoxError::LimitExceeded(_)),
            "expected LimitExceeded, got {err:?}"
        );

        // Exact cumulative budget (100 + 60 = 160) succeeds and passes exact remaining cap (60) to depth 1.
        let opts_exact = RecursiveExtractOptions {
            max_total_bytes: 160,
            ..RecursiveExtractOptions::default()
        };
        let report_ok = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_ok"),
            None,
            None,
            &opts_exact,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("exact cumulative byte budget should succeed");
        assert_eq!(report_ok.total_bytes_extracted, 160);

        let calls = engine.extract_calls.lock().unwrap();
        let last_two = &calls[calls.len() - 2..];
        assert_eq!(last_two[0].1.max_total_uncompressed_bytes, Some(160));
        assert_eq!(last_two[1].1.max_total_uncompressed_bytes, Some(60));
        drop(calls);

        // Case B: Lying header (declares 5 bytes, ignores mock cap, writes 80 bytes on disk
        // when remaining budget is only 50 bytes) -> caught by post-extraction disk measurement!
        let mut lying_engine = ContentMockEngine::new();
        let lying_inner = lying_engine.register(
            vec![b'L'; 50],
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("bomb.bin", vec![b'X'; 80]).with_declared_size(5)],
            )
            .ignore_max_bytes_in_mock(),
        );
        let lying_outer = lying_engine.register(
            b"LYING-OUTER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("inner.zip", lying_inner),
                    MockFileEntry::file("pad.bin", vec![b'P'; 50]),
                ],
            ),
        );
        let lying_path = tmp.path().join("lying.zip");
        fs::write(&lying_path, &lying_outer).unwrap();

        let opts_lying = RecursiveExtractOptions {
            max_total_bytes: 150, // Depth 0 uses 100 bytes; 50 remain; Depth 1 writes 80 -> 180 > 150
            ..RecursiveExtractOptions::default()
        };
        let err = extract_recursive(
            &lying_engine,
            &lying_path,
            &tmp.path().join("out_lying"),
            None,
            None,
            &opts_lying,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap_err();
        assert!(
            matches!(err, SealBoxError::LimitExceeded(_)),
            "lying-header inner archive must be caught by disk byte check: {err:?}"
        );

        let lying_calls = lying_engine.extract_calls.lock().unwrap();
        assert_eq!(lying_calls[0].1.max_total_uncompressed_bytes, Some(150));
        assert_eq!(lying_calls[1].1.max_total_uncompressed_bytes, Some(50));
    }

    #[test]
    fn recursive_extract_enforces_global_entry_count_quota() {
        let tmp = TestTempDir::new("entry_quota");
        let mut engine = ContentMockEngine::new();

        let inner_bytes = engine.register(
            b"INNER-3-ENTRIES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("e1.txt", b"1"),
                    MockFileEntry::file("e2.txt", b"2"),
                    MockFileEntry::file("e3.txt", b"3"),
                ],
            ),
        );
        let outer_bytes = engine.register(
            b"OUTER-3-ENTRIES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("inner.zip", inner_bytes),
                    MockFileEntry::file("o1.txt", b"a"),
                    MockFileEntry::file("o2.txt", b"b"),
                ],
            ),
        );
        let outer_path = tmp.path().join("outer.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        // 3 + 3 = 6 > 5 -> must abort with LimitExceeded before extracting inner.zip.
        let opts_fail = RecursiveExtractOptions {
            max_total_entries: 5,
            ..RecursiveExtractOptions::default()
        };
        let err = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_fail"),
            None,
            None,
            &opts_fail,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert_eq!(
            engine.extract_calls.lock().unwrap().len(),
            1,
            "inner archive must not be extracted once entry cap is exceeded"
        );

        // Exact cap (6) succeeds cleanly.
        let opts_ok = RecursiveExtractOptions {
            max_total_entries: 6,
            ..RecursiveExtractOptions::default()
        };
        let report = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_ok"),
            None,
            None,
            &opts_ok,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("exact entry quota should succeed");
        assert_eq!(report.total_entries_extracted, 6);
    }

    #[test]
    fn recursive_extract_detects_sha256_zip_quine_and_42zip_cycles() {
        let tmp = TestTempDir::new("cycles");

        // 1. Direct self-quine: quine.zip extracts an identical byte-for-byte copy of itself.
        let mut engine = ContentMockEngine::new();
        let quine_bytes = b"ZIP-QUINE-SELF-BYTES".to_vec();
        engine.register(
            quine_bytes.clone(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("copy_of_self.zip", quine_bytes.clone()),
                    MockFileEntry::file("note.txt", b"hi"),
                ],
            ),
        );
        let quine_path = tmp.path().join("quine.zip");
        fs::write(&quine_path, &quine_bytes).unwrap();

        let opts = RecursiveExtractOptions {
            delete_intermediate: true,
            ..RecursiveExtractOptions::default()
        };
        let report = extract_recursive(
            &engine,
            &quine_path,
            &tmp.path().join("out_quine"),
            None,
            None,
            &opts,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("zip quine must terminate cleanly");
        assert_eq!(report.archives_extracted, 1);
        assert_eq!(report.cycles_detected, 1);
        assert_eq!(report.intermediates_deleted, 0);
        assert!(
            report
                .events
                .iter()
                .any(|e| { e.status == RecursiveLayerStatus::CycleSkipped && e.sha256.is_some() })
        );

        // 2. 2-cycle (A -> B -> A_copy) + 42.zip identical sibling duplicates (dup1, dup2).
        let mut engine2 = ContentMockEngine::new();
        let dup_bytes = engine2.register(
            b"42ZIP-IDENTICAL-CHILD".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("leaf.txt", b"ok")],
            ),
        );
        let a_bytes = b"CYCLE-A-BYTES".to_vec();
        let b_bytes = engine2.register(
            b"CYCLE-B-BYTES".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("back_to_a.zip", a_bytes.clone())],
            ),
        );
        engine2.register(
            a_bytes.clone(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("b.zip", b_bytes),
                    MockFileEntry::file("dup1.zip", dup_bytes.clone()),
                    MockFileEntry::file("dup2.zip", dup_bytes),
                ],
            ),
        );

        let a_path = tmp.path().join("a.zip");
        fs::write(&a_path, &a_bytes).unwrap();

        let report2 = extract_recursive(
            &engine2,
            &a_path,
            &tmp.path().join("out_cycle2"),
            None,
            None,
            &RecursiveExtractOptions::default(),
            &CancelToken::new(),
            &|_| {},
        )
        .expect("2-cycle and sibling duplicates must terminate cleanly");

        // Extracted: a.zip (depth 0), b.zip (depth 1), dup1.zip (depth 1).
        // Cycle-skipped: dup2.zip (identical to dup1.zip) and back_to_a.zip (identical to a.zip).
        assert_eq!(report2.archives_extracted, 3);
        assert_eq!(report2.cycles_detected, 2);
    }

    #[test]
    fn recursive_extract_handles_intermediate_deletion_and_refuses_multivolume_delete() {
        let tmp = TestTempDir::new("intermediates");

        // 1. Standalone inner archive with delete_intermediate = true:
        //    - depth 0 outer.zip is preserved
        //    - depth 1 good.zip is deleted AFTER payload.txt succeeds
        //    - depth 1 broken.zip is preserved & counted in skipped_unreadable
        let mut engine = ContentMockEngine::new();
        let good_inner = engine.register(
            b"GOOD-INNER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("payload.txt", b"safe-payload")],
            ),
        );
        let broken_inner = engine.register(
            b"BROKEN-INNER".to_vec(),
            MockArchiveSpec::new(ArchiveFormat::Zip, vec![]).corrupt(),
        );
        let outer_bytes = engine.register(
            b"OUTER-MIX".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("good.zip", good_inner),
                    MockFileEntry::file("broken.zip", broken_inner),
                ],
            ),
        );
        let outer_path = tmp.path().join("outer.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        let opts_del = RecursiveExtractOptions {
            delete_intermediate: true,
            ..RecursiveExtractOptions::default()
        };
        let report = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_del"),
            None,
            None,
            &opts_del,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("standalone intermediate deletion run should succeed");

        assert_eq!(report.archives_extracted, 2);
        assert_eq!(report.intermediates_deleted, 1);
        assert_eq!(report.skipped_unreadable, 1);
        assert!(
            outer_path.is_file(),
            "depth 0 outer archive must never be deleted"
        );
        assert!(
            !report.final_output_dir.join("good.zip").exists(),
            "succeeded standalone intermediate should be removed"
        );
        assert!(
            report.final_output_dir.join("payload.txt").is_file(),
            "extracted inner payload must exist"
        );
        assert!(
            report.final_output_dir.join("broken.zip").is_file(),
            "failed/unreadable intermediate must never be deleted"
        );

        // 2. Multi-volume inner archives (`vol.part1.rar` + `vol.part2.rar` AND `split.zip` + `split.z01`)
        //    MUST NEVER be deleted even when delete_intermediate = true!
        let mut mv_engine = ContentMockEngine::new();
        let rar_part1 = mv_engine.register(
            b"RAR-PART1".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Rar5,
                vec![MockFileEntry::file("from_rar.txt", b"rar-data")],
            ),
        );
        let split_zip = mv_engine.register(
            b"SPLIT-ZIP-PRIMARY".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("from_split_zip.txt", b"zip-data")],
            ),
        );
        let mv_outer = mv_engine.register(
            b"MV-OUTER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::SevenZip,
                vec![
                    MockFileEntry::file("vol.part1.rar", rar_part1),
                    MockFileEntry::file("vol.part2.rar", b"RAR-PART2-BYTES".to_vec()),
                    MockFileEntry::file("split.zip", split_zip),
                    MockFileEntry::file("split.z01", b"SPLIT-Z01-BYTES".to_vec()),
                ],
            ),
        );
        let mv_outer_path = tmp.path().join("mv_outer.7z");
        fs::write(&mv_outer_path, &mv_outer).unwrap();

        let mv_report = extract_recursive(
            &mv_engine,
            &mv_outer_path,
            &tmp.path().join("out_mv"),
            None,
            None,
            &opts_del,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("multi-volume recursive extraction should succeed");

        assert_eq!(mv_report.archives_extracted, 3);
        assert_eq!(
            mv_report.intermediates_deleted, 0,
            "multi-volume intermediates must NEVER be deleted"
        );
        assert!(mv_report.final_output_dir.join("vol.part1.rar").is_file());
        assert!(mv_report.final_output_dir.join("vol.part2.rar").is_file());
        assert!(mv_report.final_output_dir.join("split.zip").is_file());
        assert!(mv_report.final_output_dir.join("split.z01").is_file());
        assert!(mv_report.final_output_dir.join("from_rar.txt").is_file());
        assert!(
            mv_report
                .final_output_dir
                .join("from_split_zip.txt")
                .is_file()
        );
    }

    #[test]
    fn recursive_extract_resolves_per_layer_passwords_and_tracks_vault_stats_safely() {
        let tmp = TestTempDir::new("passwords");
        let vault_path = tmp.path().join("test.sbvault");
        let master = SecretPassword::new("master-key-xyz");
        let vault = SqlitePasswordVault::open(&vault_path, &master).expect("open test vault");

        let wrong_id = vault
            .upsert_password("wrong", &SecretPassword::new("not-this-one"), &[], 0)
            .unwrap();
        let vault_id = vault
            .upsert_password(
                "vault-match",
                &SecretPassword::new("vault-layer-secret"),
                &["vault_inner".to_string()],
                5,
            )
            .unwrap();

        let mut engine = ContentMockEngine::new();
        let vault_inner = engine.register(
            b"VAULT-INNER-7Z".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::SevenZip,
                vec![MockFileEntry::file("vault_unlocked.txt", b"from-vault").encrypted()],
            )
            .with_password("vault-layer-secret", true),
        );
        let hint_inner = engine.register(
            b"HINT-INNER-ZIP".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("hint_unlocked.txt", b"from-hint").encrypted()],
            )
            .with_password("ephemeral99", false),
        );
        let outer_bytes = engine.register(
            b"OUTER-EXPLICIT-ZIP".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("vault_inner.7z", vault_inner).encrypted(),
                    MockFileEntry::file("pack_pwd=ephemeral99.zip", hint_inner).encrypted(),
                ],
            )
            .with_password("explicit-outer-pw", true),
        );

        let outer_path = tmp.path().join("outer_locked.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        let explicit = SecretPassword::new("explicit-outer-pw");
        let report = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_pw"),
            Some(&explicit),
            Some(&vault),
            &RecursiveExtractOptions::default(),
            &CancelToken::new(),
            &|_| {},
        )
        .expect("per-layer password resolution should unlock all 3 archives");

        assert_eq!(report.archives_extracted, 3);
        assert!(report.final_output_dir.join("vault_unlocked.txt").is_file());
        assert!(report.final_output_dir.join("hint_unlocked.txt").is_file());

        // Verify vault stats updated ONLY for CandidateSource::Vault(vault_id), never EphemeralHint!
        let records = vault.list_records().unwrap();
        assert_eq!(
            records.len(),
            2,
            "ephemeral filename hint must NEVER be auto-persisted into the vault"
        );
        let matched_rec = records.iter().find(|r| r.id == vault_id).unwrap();
        assert_eq!(matched_rec.success_count, 1);
        let wrong_rec = records.iter().find(|r| r.id == wrong_id).unwrap();
        assert_eq!(wrong_rec.success_count, 0);

        // Verify matched_password_id attribution per layer (Vault vs Explicit vs EphemeralHint).
        let outer_ev = report
            .events
            .iter()
            .find(|e| e.depth == 0 && e.status == RecursiveLayerStatus::Extracted)
            .unwrap();
        assert_eq!(outer_ev.matched_password_id, None);

        let vault_ev = report
            .events
            .iter()
            .find(|e| e.archive_path.file_name().and_then(|n| n.to_str()) == Some("vault_inner.7z"))
            .unwrap();
        assert_eq!(vault_ev.matched_password_id, Some(vault_id));

        let hint_ev = report
            .events
            .iter()
            .find(|e| {
                e.archive_path.file_name().and_then(|n| n.to_str())
                    == Some("pack_pwd=ephemeral99.zip")
            })
            .unwrap();
        assert_eq!(hint_ev.matched_password_id, None);

        // Verify zero secret leakage in report Debug or JSON output (the ephemeral hint string
        // only exists in the caller's original archive filename `pack_pwd=ephemeral99.zip`, never
        // in any password field or non-filename metadata).
        let debug_str = format!("{report:?}");
        let json_str = serde_json::to_string(&report).unwrap();
        for secret in ["explicit-outer-pw", "vault-layer-secret"] {
            assert!(!debug_str.contains(secret), "Debug leaked secret!");
            assert!(!json_str.contains(secret), "JSON leaked secret!");
        }
        assert!(
            !hint_ev
                .output_dir
                .as_ref()
                .unwrap()
                .to_string_lossy()
                .contains("ephemeral99"),
            "output_dir should not repeat filename password hint"
        );
    }

    #[test]
    fn recursive_extract_responds_promptly_to_cancellation() {
        let tmp = TestTempDir::new("cancel");
        let mut engine = ContentMockEngine::new();
        let inner_bytes = engine.register(
            b"CANCEL-INNER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("leaf.txt", b"never")],
            ),
        );
        let outer_bytes = engine.register(
            b"CANCEL-OUTER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("inner.zip", inner_bytes)],
            ),
        );
        let outer_path = tmp.path().join("outer.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        // 1. Pre-cancelled token aborts immediately before any archive I/O.
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let err = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_pre"),
            None,
            None,
            &RecursiveExtractOptions::default(),
            &pre_cancel,
            &|_| {},
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::Cancelled));
        assert!(engine.extract_calls.lock().unwrap().is_empty());

        // 2. Cancelling mid-flight during depth 0 stops before depth 1 begins.
        let mid_cancel = CancelToken::new();
        let triggered = AtomicBool::new(false);
        let err_mid = extract_recursive(
            &engine,
            &outer_path,
            &tmp.path().join("out_mid"),
            None,
            None,
            &RecursiveExtractOptions::default(),
            &mid_cancel,
            &|_| {
                if !triggered.swap(true, Ordering::SeqCst) {
                    mid_cancel.cancel();
                }
            },
        )
        .unwrap_err();
        assert!(matches!(err_mid, SealBoxError::Cancelled));
        assert_eq!(
            engine.extract_calls.lock().unwrap().len(),
            1,
            "depth 1 must not start after cancellation during depth 0"
        );
    }

    #[test]
    fn recursive_extract_ignores_preexisting_archives_and_isolates_self_name_collision() {
        let tmp = TestTempDir::new("isolation");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let mut engine = ContentMockEngine::new();
        let unrelated_bytes = engine.register(
            b"UNRELATED-PREEXISTING".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("unrelated_unpacked.txt", b"BAD")],
            ),
        );
        let unrelated_path = out_dir.join("unrelated.zip");
        fs::write(&unrelated_path, &unrelated_bytes).unwrap();

        // Depth 0 extracts `box.zip` flat into `out_dir`; depth 1 `box.zip` contains a DIFFERENT
        // `box.zip` at its root, which extracts `leaf.txt`.
        let inner_box = engine.register(
            b"BOX-INNER-DIFFERENT-SHA".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("leaf.txt", b"safe-leaf")],
            ),
        );
        let outer_box = engine.register(
            b"BOX-MID-DIFFERENT-SHA".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("box.zip", inner_box)],
            ),
        );
        let top_outer = engine.register(
            b"TOP-OUTER".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("box.zip", outer_box)],
            ),
        );
        let top_path = tmp.path().join("top.zip");
        fs::write(&top_path, &top_outer).unwrap();

        let opts = RecursiveExtractOptions {
            delete_intermediate: true,
            ..RecursiveExtractOptions::default()
        };
        let report = extract_recursive(
            &engine,
            &top_path,
            &out_dir,
            None,
            None,
            &opts,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("self-colliding nested filename should isolate cleanly");

        assert_eq!(report.archives_extracted, 3);
        assert_eq!(report.intermediates_deleted, 2);
        // Unrelated pre-existing archive in output dir MUST be completely untouched!
        assert!(unrelated_path.is_file());
        assert!(!out_dir.join("unrelated_unpacked.txt").exists());
        // Deep leaf extracted safely into isolated `box/` subfolder!
        assert_eq!(
            fs::read(out_dir.join("box").join("leaf.txt")).unwrap(),
            b"safe-leaf"
        );
    }

    #[test]
    fn recursive_extract_rejects_zip_slip_even_when_smart_extract_disabled() {
        let tmp = TestTempDir::new("zip_slip");
        let mut engine = ContentMockEngine::new();
        let evil_bytes = engine.register(
            b"EVIL-ZIP-SLIP".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("../escape.txt", b"pwned")],
            ),
        );
        let evil_path = tmp.path().join("evil.zip");
        fs::write(&evil_path, &evil_bytes).unwrap();

        let opts = RecursiveExtractOptions {
            smart_extract: false,
            ..RecursiveExtractOptions::default()
        };
        let err = extract_recursive(
            &engine,
            &evil_path,
            &tmp.path().join("out"),
            None,
            None,
            &opts,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::UnsafePath(_)));
        assert!(
            engine.extract_calls.lock().unwrap().is_empty(),
            "engine.extract must not be called when entry path fails Zip-Slip sanitization"
        );
    }

    fn create_dir_link_for_test(link_path: &Path, target_dir: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_dir, link_path).is_ok()
        }
        #[cfg(windows)]
        {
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
                .is_ok_and(|out| out.status.success())
        }
    }

    #[test]
    fn recursive_extract_rejects_symlink_or_reparse_inner_archive_path() {
        let tmp = TestTempDir::new("symlink_guard");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_zip = outside_dir.join("secret.zip");
        fs::write(&outside_zip, b"OUTSIDE-SECRET-ZIP").unwrap();

        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let link_dir = out_dir.join("linked");
        assert!(
            create_dir_link_for_test(&link_dir, &outside_dir),
            "failed to create directory symlink/junction for test"
        );

        // `verify_no_symlink_components_under` and `compute_archive_sha256` MUST reject traversing
        // the symlink/junction component before hashing, extracting, or deleting anything.
        let target_through_link = link_dir.join("secret.zip");
        let res = compute_archive_sha256(&target_through_link, Some(&out_dir), &CancelToken::new());
        assert!(
            matches!(res, Err(SealBoxError::UnsafePath(_))),
            "expected UnsafePath when traversing symlink/reparse component, got {res:?}"
        );

        let del_res = try_delete_intermediate(&target_through_link, &out_dir);
        assert!(
            matches!(del_res, Err(SealBoxError::UnsafePath(_))),
            "expected UnsafePath when attempting intermediate deletion through symlink/reparse"
        );
        assert!(
            outside_zip.is_file(),
            "outside target file behind symlink/junction must remain untouched"
        );

        // Clean up the junction/symlink before TestTempDir drops.
        let _ = fs::remove_dir(&link_dir).or_else(|_| fs::remove_file(&link_dir));
    }

    #[test]
    fn recursive_extract_preserves_preexisting_archives_under_auto_rename_and_overwrite_older() {
        let tmp = TestTempDir::new("conflict_policies");

        // 1. ConflictPolicy::AutoRename with delete_intermediate = true:
        //    Pre-existing `inner.zip` MUST stay untouched (not counted, not unpacked, not deleted),
        //    while newly renamed `inner (1).zip` IS counted, unpacked, and deleted.
        let out_rename = tmp.path().join("out_rename");
        fs::create_dir_all(&out_rename).unwrap();

        let mut engine = ContentMockEngine::new();
        let preexisting_bytes = engine.register(
            b"PREEXISTING-INNER-ZIP-DO-NOT-TOUCH".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("preexisting_unpacked.txt", b"BAD")],
            ),
        );
        let preexisting_path = out_rename.join("inner.zip");
        fs::write(&preexisting_path, &preexisting_bytes).unwrap();

        let fresh_inner_bytes = engine.register(
            b"FRESH-INNER-ZIP".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("fresh_payload.txt", b"good-renamed")],
            ),
        );
        let outer_bytes = engine.register(
            b"OUTER-AUTO-RENAME".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![MockFileEntry::file("inner.zip", fresh_inner_bytes.clone())],
            ),
        );
        let outer_path = tmp.path().join("outer_rename.zip");
        fs::write(&outer_path, &outer_bytes).unwrap();

        let opts_rename = RecursiveExtractOptions {
            delete_intermediate: true,
            extract_options: ExtractOptions {
                conflict_policy: ConflictPolicy::AutoRename,
                ..ExtractOptions::default()
            },
            ..RecursiveExtractOptions::default()
        };
        let report_rename = extract_recursive(
            &engine,
            &outer_path,
            &out_rename,
            None,
            None,
            &opts_rename,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("AutoRename recursive extraction should succeed");

        assert_eq!(report_rename.archives_extracted, 2);
        assert_eq!(report_rename.intermediates_deleted, 1);
        assert_eq!(
            report_rename.total_bytes_extracted,
            (fresh_inner_bytes.len() + b"good-renamed".len()) as u64,
            "pre-existing inner.zip bytes must NOT be double-counted under AutoRename"
        );
        assert_eq!(
            fs::read(&preexisting_path).unwrap(),
            preexisting_bytes,
            "pre-existing inner.zip must remain untouched on disk"
        );
        assert!(
            !out_rename.join("preexisting_unpacked.txt").exists(),
            "pre-existing inner.zip must NEVER be unpacked under AutoRename"
        );
        assert!(
            !out_rename.join("inner (1).zip").exists(),
            "newly extracted renamed intermediate should be deleted after success"
        );
        assert_eq!(
            fs::read(out_rename.join("fresh_payload.txt")).unwrap(),
            b"good-renamed"
        );

        // 2a. ConflictPolicy::OverwriteOlder (pre-existing is NEWER) with delete_intermediate = true:
        //     Engine skips overwriting `inner.zip` -> must NOT charge bytes, unpack, or delete it!
        let out_newer = tmp.path().join("out_overwrite_older_skip");
        fs::create_dir_all(&out_newer).unwrap();

        let newer_ts = 1_760_000_000i64;
        let older_ts = 1_750_000_000i64;

        let preexisting_newer_path = out_newer.join("inner.zip");
        fs::write(&preexisting_newer_path, &preexisting_bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&preexisting_newer_path)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(newer_ts as u64))
            .unwrap();

        let outer_older_entry = engine.register(
            b"OUTER-OVERWRITE-OLDER-SKIP".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("inner.zip", fresh_inner_bytes.clone())
                        .with_modified_unix_secs(older_ts),
                ],
            ),
        );
        let outer_older_path = tmp.path().join("outer_older.zip");
        fs::write(&outer_older_path, &outer_older_entry).unwrap();

        let opts_overwrite_older = RecursiveExtractOptions {
            delete_intermediate: true,
            extract_options: ExtractOptions {
                conflict_policy: ConflictPolicy::OverwriteOlder,
                ..ExtractOptions::default()
            },
            ..RecursiveExtractOptions::default()
        };
        let report_skip_newer = extract_recursive(
            &engine,
            &outer_older_path,
            &out_newer,
            None,
            None,
            &opts_overwrite_older,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("OverwriteOlder with newer pre-existing archive should succeed");

        assert_eq!(report_skip_newer.archives_extracted, 1);
        assert_eq!(report_skip_newer.intermediates_deleted, 0);
        assert_eq!(report_skip_newer.total_bytes_extracted, 0);
        assert_eq!(
            fs::read(&preexisting_newer_path).unwrap(),
            preexisting_bytes,
            "newer pre-existing inner.zip must stay untouched"
        );
        assert!(!out_newer.join("preexisting_unpacked.txt").exists());
        assert!(!out_newer.join("fresh_payload.txt").exists());

        // 2b. ConflictPolicy::OverwriteOlder (pre-existing is OLDER) with delete_intermediate = true:
        //     Engine overwrites `inner.zip` -> newly written archive IS unpacked and then deleted!
        let out_older = tmp.path().join("out_overwrite_older_replace");
        fs::create_dir_all(&out_older).unwrap();

        let preexisting_older_path = out_older.join("inner.zip");
        fs::write(&preexisting_older_path, &preexisting_bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&preexisting_older_path)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(older_ts as u64))
            .unwrap();

        let outer_newer_entry = engine.register(
            b"OUTER-OVERWRITE-OLDER-REPLACE".to_vec(),
            MockArchiveSpec::new(
                ArchiveFormat::Zip,
                vec![
                    MockFileEntry::file("inner.zip", fresh_inner_bytes.clone())
                        .with_modified_unix_secs(newer_ts),
                ],
            ),
        );
        let outer_newer_path = tmp.path().join("outer_newer.zip");
        fs::write(&outer_newer_path, &outer_newer_entry).unwrap();

        let report_replaced = extract_recursive(
            &engine,
            &outer_newer_path,
            &out_older,
            None,
            None,
            &opts_overwrite_older,
            &CancelToken::new(),
            &|_| {},
        )
        .expect("OverwriteOlder replacing older pre-existing archive should succeed");

        assert_eq!(report_replaced.archives_extracted, 2);
        assert_eq!(report_replaced.intermediates_deleted, 1);
        assert_eq!(
            report_replaced.total_bytes_extracted,
            (fresh_inner_bytes.len() + b"good-renamed".len()) as u64
        );
        assert!(!preexisting_older_path.exists());
        assert!(!out_older.join("preexisting_unpacked.txt").exists());
        assert_eq!(
            fs::read(out_older.join("fresh_payload.txt")).unwrap(),
            b"good-renamed"
        );
    }
}
