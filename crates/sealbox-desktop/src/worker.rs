//! UI-agnostic background job orchestration for SealBox Desktop.
//!
//! All heavy archive, cryptography, hashing, PAR2, recovery, and SQLite vault operations run on
//! dedicated worker threads and deliver typed results via completion/progress callbacks so `main.rs`
//! can forward updates straight into `slint::invoke_from_event_loop` without ever blocking the UI.
//!
//! # Security
//! - Passwords are always held in [`SecretPassword`] (`ZeroizeOnDrop`) and are **never** logged,
//!   printed in `Debug`/`Display`, embedded in error strings, or serialized to disk.
//! - Nested archives and double-layer `.tar.*` streams are staged via
//!   [`ArchiveEngine::extract_nested_entry_to_temp`] with a strict 256 MiB cap so OS origin tags
//!   (Windows MotW `:Zone.Identifier` / macOS `com.apple.quarantine`) propagate transitively.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sealbox_core::archive::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressOptions, CompressionMethod,
    ConflictPolicy, ExtractOptions, ProgressEvent, UpdateOperation, collect_compress_items,
};
use sealbox_core::classifier::partition_for_high_speed;
use sealbox_core::encoding::CodepageId;
use sealbox_core::engine::{
    ArchiveEngine, ArchiveSource, NestedArchiveTemp, detect_single_inner_tar,
};
use sealbox_core::filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered};
use sealbox_core::hash::{
    FileHashReport, HashAlgorithm, ManifestVerifyItem, compute_file_hashes, verify_manifest,
};
use sealbox_core::keyfile::{derive_2fa_password, generate_keyfile};
use sealbox_core::par2::{
    Par2CreateOptions, Par2CreateReport, Par2RepairReport, Par2VerifyReport, create_par2_set,
    repair_par2_set, verify_par2_set,
};
use sealbox_core::password::{PasswordRecord, PasswordVault, RankingContext, SecretPassword};
use sealbox_core::preview::{
    HexPreview, PreviewContent, PreviewKind, PreviewLimits, classify_preview_kind,
    decode_image_from_bytes, decode_thumbnail_from_bytes, preview_hex_from_bytes,
    preview_text_from_bytes,
};
use sealbox_core::prober::{
    CandidateSource, ProbeCandidate, append_ephemeral_hints, pick_fastest_probe_entry,
    probe_passwords_parallel,
};
use sealbox_core::recovery::{
    RecoveryConfig, RecoveryOutcome, RecoveryProgress, run_password_recovery,
};
use sealbox_core::repair::{SevenZipDiagnostic, ZipRepairReport, diagnose_7z_header, repair_zip};
use sealbox_core::security::{
    SecureTempDir, ZipBombAssessment, ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk,
    read_regular_file_to_string_bounded, reject_if_symlink_or_reparse, sanitize_archive_path,
};
use sealbox_core::sevenzip::{SevenZipEngine, SevenZipSession};
use sealbox_core::sfx::{SfxBuildReport, SfxFlavor, create_sfx_archive};
use sealbox_core::smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract};
use sealbox_core::sync::{LocalFolderSyncTransport, MergeStats, sync_vault_with_transport};
use sealbox_core::task::{BatchConvertReport, batch_convert_archives};
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::vault_import::{
    VaultImportFormat, VaultImportReport, import_passwords_from_file,
};
use sealbox_core::{Result, SealBoxError};

/// Maximum uncompressed size (256 MiB) allowed for transparent double-layer `.tar.*` unwrapping
/// and nested archive opening into a [`SecureTempDir`].
pub const NESTED_ARCHIVE_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum checksum manifest size read into memory for verification (16 MiB).
const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Minimum interval between forwarded password-recovery progress notifications to avoid flooding
/// the UI event loop during high-throughput probing.
const RECOVERY_PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(50);

// ============================================================================
// Request & Result Payloads
// ============================================================================

/// Fully opened archive payload delivered to the UI after [`open_archive_job`] or
/// [`nested_open_job`] completes.
#[derive(Debug)]
pub struct LoadedArchivePayload {
    pub path: PathBuf,
    pub display_title: String,
    pub summary: ArchiveSummary,
    pub entries: Vec<ArchiveEntry>,
    pub comment: Option<String>,
    pub bomb_warning: Option<String>,
    pub used_password: Option<SecretPassword>,
    pub matched_from_vault: bool,
    pub prompt_save_password: bool,
    pub session: Arc<SevenZipSession>,
    pub double_layer_temp: Option<NestedArchiveTemp>,
}

/// Parameters for opening an archive with optional manual password, 2FA keyfile, vault
/// auto-probing, and transparent double-layer `.tar.*` unwrapping.
#[derive(Debug, Clone)]
pub struct OpenArchiveRequest {
    pub path: PathBuf,
    pub display_title: Option<String>,
    pub manual_password: Option<SecretPassword>,
    pub keyfile_path: Option<PathBuf>,
    pub auto_unwrap_tar: bool,
    pub probe_threads: usize,
}

/// Parameters for extracting an entire archive or selected entries.
#[derive(Debug, Clone)]
pub struct ExtractRequest {
    pub archive_path: PathBuf,
    pub output_dir: PathBuf,
    pub password: Option<SecretPassword>,
    pub keyfile_path: Option<PathBuf>,
    /// Empty means extract all entries.
    pub selected_indices: Vec<u32>,
    pub smart_extract: bool,
    pub strip_single_redundant_dir: bool,
    pub conflict_policy: ConflictPolicy,
    pub preserve_paths: bool,
    pub threads: u32,
    /// Optional hard cumulative uncompressed output byte cap (Zip-Bomb guard).
    pub max_total_uncompressed_bytes: Option<u64>,
}

/// Completion summary returned by [`extract_job`].
#[derive(Debug, Clone)]
pub struct ExtractResult {
    pub effective_output_dir: PathBuf,
    pub smart_mode: Option<SmartExtractMode>,
    pub extracted_bytes: u64,
    pub elapsed_ms: u64,
    pub matched_from_vault: bool,
}

/// Parameters for creating a new archive (with filtering, high-speed mode, 2FA keyfile, or SFX).
#[derive(Debug, Clone)]
pub struct CompressRequest {
    pub output_path: PathBuf,
    pub inputs: Vec<PathBuf>,
    pub options: CompressOptions,
    pub filter: FilterOptions,
    pub high_speed_mode: bool,
    pub keyfile_path: Option<PathBuf>,
    pub sfx_flavor: Option<SfxFlavor>,
    pub sfx_stub_path: Option<PathBuf>,
    pub verify_sfx: bool,
}

/// Completion summary returned by [`compress_job`].
#[derive(Debug, Clone)]
pub struct CompressResult {
    pub output_path: PathBuf,
    pub item_count: usize,
    pub compressible_count: usize,
    pub store_only_count: usize,
    pub total_output_bytes: u64,
    pub volume_count: usize,
    pub sfx_report: Option<SfxBuildReport>,
    pub keyfile_fingerprint: Option<String>,
    pub elapsed_ms: u64,
}

/// Parameters for incrementally updating an existing archive (add, delete, rename).
///
/// Note: On Windows, drop any open [`SevenZipSession`] holding `archive_path` before launching an
/// in-place update (`output_path: None`) so the final atomic rename is not blocked by an open handle.
#[derive(Debug, Clone)]
pub struct UpdateRequest {
    pub archive_path: PathBuf,
    /// Destination path; defaults to in-place update of `archive_path` when `None`.
    pub output_path: Option<PathBuf>,
    pub password: Option<SecretPassword>,
    pub keyfile_path: Option<PathBuf>,
    /// Disk files or directories to add to the archive.
    pub add_paths: Vec<PathBuf>,
    /// Optional folder prefix inside the archive (e.g. `"docs/sub"`) for added files.
    pub add_target_dir: Option<String>,
    /// 0-based archive entry indices to remove.
    pub delete_indices: Vec<u32>,
    /// `(entry_index, new_archive_path)` rename pairs.
    pub renames: Vec<(u32, String)>,
    pub filter: Option<FilterOptions>,
    pub level: Option<u32>,
    pub threads: u32,
}

/// Completion summary returned by [`update_job`].
#[derive(Debug, Clone)]
pub struct UpdateResult {
    pub output_path: PathBuf,
    pub kept: usize,
    pub renamed: usize,
    pub deleted: usize,
    pub added: usize,
    pub elapsed_ms: u64,
}

/// Parameters for zero-disk archive integrity verification.
#[derive(Debug, Clone)]
pub struct TestArchiveRequest {
    pub archive_path: PathBuf,
    pub password: Option<SecretPassword>,
    pub keyfile_path: Option<PathBuf>,
    pub threads: u32,
}

/// Completion summary returned by [`test_archive_job`].
#[derive(Debug, Clone)]
pub struct TestArchiveResult {
    pub archive_path: PathBuf,
    pub elapsed_ms: u64,
    pub matched_from_vault: bool,
}

/// Parameters for in-memory Quick Look or thumbnail decoding on an already-open [`SevenZipSession`].
#[derive(Debug, Clone)]
pub struct PreviewEntryRequest {
    pub entry: ArchiveEntry,
    pub codepage: CodepageId,
    pub force_hex: bool,
    pub limits: PreviewLimits,
    /// When `Some((max_width, max_height))`, image entries are downscaled via
    /// [`decode_thumbnail_from_bytes`].
    pub thumbnail_max_size: Option<(u32, u32)>,
}

/// Decoded preview payload returned by [`preview_entry_job`].
#[derive(Debug, Clone)]
pub struct PreviewEntryResult {
    pub entry_index: u32,
    pub entry_path: String,
    pub content: PreviewContent,
}

/// Parameters for safely extracting and opening a nested archive entry in a [`SecureTempDir`].
#[derive(Debug, Clone)]
pub struct NestedOpenRequest {
    pub outer_archive_path: PathBuf,
    pub outer_display_title: String,
    pub outer_password: Option<SecretPassword>,
    pub entry: ArchiveEntry,
    pub nested_manual_password: Option<SecretPassword>,
    pub nested_keyfile_path: Option<PathBuf>,
    pub auto_unwrap_tar: bool,
    pub probe_threads: usize,
}

/// Parameters for creating a PAR2 2.0 recovery volume set.
#[derive(Debug, Clone)]
pub struct Par2CreateRequest {
    pub input_files: Vec<PathBuf>,
    pub output_index_path: PathBuf,
    pub options: Par2CreateOptions,
}

/// Parameters for streaming multi-algorithm file hashing.
#[derive(Debug, Clone)]
pub struct HashFileRequest {
    pub path: PathBuf,
    /// Empty defaults to [`HashAlgorithm::all`].
    pub algorithms: Vec<HashAlgorithm>,
}

/// Parameters for verifying a GNU coreutils checksum manifest.
#[derive(Debug, Clone)]
pub struct VerifyManifestRequest {
    pub manifest_path: PathBuf,
    /// Base directory for relative paths in the manifest (defaults to `manifest_path`'s parent).
    pub base_dir: Option<PathBuf>,
    /// Explicit algorithm override (defaults to inferring from `manifest_path` extension).
    pub algorithm: Option<HashAlgorithm>,
}

/// Result returned by [`verify_manifest_job`].
#[derive(Debug, Clone)]
pub struct VerifyManifestResult {
    pub manifest_path: PathBuf,
    pub algorithm: HashAlgorithm,
    pub items: Vec<ManifestVerifyItem>,
}

/// Parameters for verified batch archive format conversion.
#[derive(Debug, Clone)]
pub struct BatchConvertRequest {
    pub inputs: Vec<PathBuf>,
    pub output_dir: PathBuf,
    pub source_password: Option<SecretPassword>,
    pub source_keyfile_path: Option<PathBuf>,
    pub target_options: CompressOptions,
    pub delete_originals: bool,
}

/// Parameters for zero-disk parallel password recovery (dictionary+rules or mask).
#[derive(Debug, Clone)]
pub struct PasswordRecoveryRequest {
    pub archive_path: PathBuf,
    pub config: RecoveryConfig,
}

/// Parameters for unlocking (or creating) a local encrypted `.sbvault` database off the UI thread.
#[derive(Debug, Clone)]
pub struct VaultUnlockRequest {
    pub vault_path: PathBuf,
    pub master_password: SecretPassword,
}

/// Unlocked vault handle and active record list returned by [`vault_unlock_job`].
pub struct VaultUnlockResult {
    pub vault_path: PathBuf,
    pub vault: Arc<SqlitePasswordVault>,
    pub records: Vec<PasswordRecord>,
}

impl fmt::Debug for VaultUnlockResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultUnlockResult")
            .field("vault_path", &self.vault_path)
            .field("record_count", &self.records.len())
            .finish_non_exhaustive()
    }
}

/// Parameters for bidirectional encrypted vault sync against a local cloud-synced directory.
#[derive(Debug, Clone)]
pub struct VaultSyncRequest {
    pub local_vault_path: PathBuf,
    pub master_password: SecretPassword,
    pub remote_dir: PathBuf,
    pub remote_filename: Option<String>,
}

/// Sync summary and optional refreshed record list returned by [`vault_sync_job`].
#[derive(Debug, Clone)]
pub struct VaultSyncResult {
    pub stats: MergeStats,
    pub remote_path: PathBuf,
    pub refreshed_records: Option<Vec<PasswordRecord>>,
}

/// Parameters for saving a newly discovered manual password into an unlocked vault.
#[derive(Debug, Clone)]
pub struct VaultSaveDiscoveredRequest {
    pub suggested_label: String,
    pub secret: SecretPassword,
    pub tags: Vec<String>,
}

/// Result returned by [`vault_save_discovered_job`].
#[derive(Debug, Clone)]
pub struct VaultSaveDiscoveredResult {
    pub record_id: i64,
    pub inserted: bool,
    pub records: Vec<PasswordRecord>,
}

/// Parameters for rotating an unlocked vault's master password off the UI thread.
#[derive(Debug, Clone)]
pub struct VaultChangeMasterRequest {
    pub current_master: SecretPassword,
    pub new_master: SecretPassword,
}

/// Parameters for batch-importing passwords from a file into an unlocked vault off the UI thread.
#[derive(Debug, Clone)]
pub struct VaultImportRequest {
    pub file_path: PathBuf,
    pub format: VaultImportFormat,
    pub default_tag: Option<String>,
}

/// Aggregate import counts (zero secrets) and refreshed metadata list returned by
/// [`vault_import_job`].
#[derive(Debug, Clone)]
pub struct VaultImportResult {
    pub report: VaultImportReport,
    pub records: Vec<PasswordRecord>,
}

/// Parameters for generating a cryptographically random 2FA keyfile.
#[derive(Debug, Clone)]
pub struct KeygenRequest {
    pub output_path: PathBuf,
    pub size_bytes: usize,
}

/// Result returned by [`keygen_job`].
#[derive(Debug, Clone)]
pub struct KeygenResult {
    pub output_path: PathBuf,
    pub size_bytes: usize,
    /// Non-secret one-way domain-separated SHA-256 fingerprint (64 lowercase hex chars).
    pub fingerprint: String,
}

// ============================================================================
// Archive Jobs
// ============================================================================

/// Opens an archive on a background worker thread with optional manual password, automatic
/// unlocked-vault parallel probing, Zip-Bomb assessment, reusable [`SevenZipSession`], and
/// transparent double-layer `.tar.gz`/`.tar.zst`/`.tar.bz2`/`.tar.xz` unwrapping (<= 256 MiB).
pub fn open_archive_job<F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: OpenArchiveRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<LoadedArchivePayload>) + Send + 'static,
{
    spawn_worker(
        "sealbox-open",
        move || open_archive_impl(&engine, vault.as_deref(), req, &cancel),
        on_complete,
    );
}

/// Extracts archive entries (all or selected) on a background worker thread with optional Smart
/// Extract, `ZipBombTracker` cap, 2FA keyfile derivation, unlocked-vault auto-probing, progress
/// reporting, and cancellation.
pub fn extract_job<P, F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: ExtractRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<ExtractResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-extract",
        move || extract_impl(&engine, vault.as_deref(), req, &cancel, &on_progress),
        on_complete,
    );
}

/// Creates a new archive on a background worker thread with `ArchiveFilter`, optional High-Speed
/// Archiving (`partition_for_high_speed`), 2FA keyfile derivation, and optional SFX stub building.
pub fn compress_job<P, F>(
    engine: SevenZipEngine,
    req: CompressRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<CompressResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-compress",
        move || compress_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Updates an archive on a background worker thread (add disk files, delete selected indices,
/// or rename entries).
pub fn update_job<P, F>(
    engine: SevenZipEngine,
    req: UpdateRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<UpdateResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-update",
        move || update_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Verifies full archive integrity in memory (zero disk writes) on a background worker thread,
/// with optional unlocked-vault parallel password probing when no explicit password is supplied.
pub fn test_archive_job<P, F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: TestArchiveRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<TestArchiveResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-test",
        move || test_archive_impl(&engine, vault.as_deref(), req, &cancel, &on_progress),
        on_complete,
    );
}

/// Streams a single entry directly from an already-open [`SevenZipSession`] into memory (zero
/// archive reopen, zero disk writes) and decodes it as a full image, thumbnail, text, or hex dump.
pub fn preview_entry_job<F>(
    session: Arc<SevenZipSession>,
    req: PreviewEntryRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<PreviewEntryResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-preview",
        move || preview_entry_impl(&session, req, &cancel),
        on_complete,
    );
}

/// Safely extracts a nested archive entry into a [`SecureTempDir`] (bounded to 256 MiB, preserving
/// OS MotW/quarantine tags) and opens it via the full [`open_archive_job`] pipeline.
pub fn nested_open_job<F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: NestedOpenRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<LoadedArchivePayload>) + Send + 'static,
{
    spawn_worker(
        "sealbox-nested",
        move || nested_open_impl(&engine, vault.as_deref(), req, &cancel),
        on_complete,
    );
}

// ============================================================================
// Toolbox Jobs (PAR2, Repair, Hash, Convert, Recovery, Vault, Keygen)
// ============================================================================

/// Creates a PAR2 2.0 recovery volume set on a background worker thread.
pub fn par2_create_job<F>(req: Par2CreateRequest, cancel: CancelToken, on_complete: F)
where
    F: FnOnce(Result<Par2CreateReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-par2-create",
        move || {
            create_par2_set(
                &req.input_files,
                &req.output_index_path,
                &req.options,
                &cancel,
            )
        },
        on_complete,
    );
}

/// Verifies protected files against a `.par2` index and sibling recovery volumes.
pub fn par2_verify_job<F>(par2_index_path: PathBuf, cancel: CancelToken, on_complete: F)
where
    F: FnOnce(Result<Par2VerifyReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-par2-verify",
        move || verify_par2_set(&par2_index_path, &cancel),
        on_complete,
    );
}

/// Repairs damaged or missing files using PAR2 Reed-Solomon recovery slices.
pub fn par2_repair_job<F>(par2_index_path: PathBuf, cancel: CancelToken, on_complete: F)
where
    F: FnOnce(Result<Par2RepairReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-par2-repair",
        move || repair_par2_set(&par2_index_path, &cancel),
        on_complete,
    );
}

/// Salvages intact entries from a damaged or truncated ZIP archive into a clean ZIP output.
pub fn repair_zip_job<F>(damaged_path: PathBuf, repaired_output: PathBuf, on_complete: F)
where
    F: FnOnce(Result<ZipRepairReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-repair-zip",
        move || repair_zip(&damaged_path, &repaired_output),
        on_complete,
    );
}

/// Inspects a 7z archive's signature header, header CRCs, and truncation bounds.
pub fn diagnose_7z_job<F>(archive_path: PathBuf, on_complete: F)
where
    F: FnOnce(Result<SevenZipDiagnostic>) + Send + 'static,
{
    spawn_worker(
        "sealbox-diagnose-7z",
        move || diagnose_7z_header(&archive_path),
        on_complete,
    );
}

/// Computes single-pass streaming multi-algorithm file hashes on a background worker thread.
pub fn hash_file_job<P, F>(
    req: HashFileRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(u64, u64) + Send + Sync + 'static,
    F: FnOnce(Result<FileHashReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-hash",
        move || {
            let algos: &[HashAlgorithm] = if req.algorithms.is_empty() {
                HashAlgorithm::all()
            } else {
                &req.algorithms
            };
            compute_file_hashes(&req.path, algos, &cancel, &on_progress)
        },
        on_complete,
    );
}

/// Reads and verifies a GNU coreutils checksum manifest on a background worker thread.
pub fn verify_manifest_job<F>(req: VerifyManifestRequest, cancel: CancelToken, on_complete: F)
where
    F: FnOnce(Result<VerifyManifestResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-verify-manifest",
        move || verify_manifest_impl(req, &cancel),
        on_complete,
    );
}

/// Batch-converts archives with full post-conversion integrity verification.
pub fn batch_convert_job<P, F>(
    engine: SevenZipEngine,
    req: BatchConvertRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(usize, usize, &Path) + Send + Sync + 'static,
    F: FnOnce(Result<BatchConvertReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-batch-convert",
        move || batch_convert_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Runs streaming zero-disk parallel password recovery (dictionary+rules or mask) with live
/// throttled progress updates and atomic JSON checkpoint resume support.
pub fn password_recovery_job<P, F>(
    engine: SevenZipEngine,
    req: PasswordRecoveryRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(RecoveryProgress) + Send + Sync + 'static,
    F: FnOnce(Result<RecoveryOutcome>) + Send + 'static,
{
    spawn_worker(
        "sealbox-recovery",
        move || password_recovery_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Unlocks or initializes an encrypted `.sbvault` database off the UI thread (Argon2id KDF).
pub fn vault_unlock_job<F>(req: VaultUnlockRequest, on_complete: F)
where
    F: FnOnce(Result<VaultUnlockResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-unlock",
        move || vault_unlock_impl(req),
        on_complete,
    );
}

/// Synchronizes a local encrypted vault bidirectionally with a cloud-synced directory.
pub fn vault_sync_job<F>(
    existing_vault: Option<Arc<SqlitePasswordVault>>,
    req: VaultSyncRequest,
    on_complete: F,
) where
    F: FnOnce(Result<VaultSyncResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-sync",
        move || vault_sync_impl(existing_vault.as_deref(), req),
        on_complete,
    );
}

/// Saves a newly discovered manual password into an unlocked vault without duplicates.
pub fn vault_save_discovered_job<F>(
    vault: Arc<SqlitePasswordVault>,
    req: VaultSaveDiscoveredRequest,
    on_complete: F,
) where
    F: FnOnce(Result<VaultSaveDiscoveredResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-save",
        move || {
            let (record_id, inserted) =
                vault.save_discovered_password(&req.suggested_label, &req.secret, &req.tags)?;
            let records = vault.list_records()?;
            Ok(VaultSaveDiscoveredResult {
                record_id,
                inserted,
                records,
            })
        },
        on_complete,
    );
}

/// Lists all password metadata records from an unlocked vault off the UI thread.
pub fn vault_list_records_job<F>(vault: Arc<SqlitePasswordVault>, on_complete: F)
where
    F: FnOnce(Result<Vec<PasswordRecord>>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-list",
        move || vault.list_records(),
        on_complete,
    );
}

/// Atomically rotates an unlocked vault's master password off the UI thread (Argon2id + full
/// AES-256-GCM re-encryption inside a single SQLite transaction).
pub fn vault_change_master_job<F>(
    vault: Arc<SqlitePasswordVault>,
    req: VaultChangeMasterRequest,
    on_complete: F,
) where
    F: FnOnce(Result<()>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-rekey",
        move || vault.change_master_password(&req.current_master, &req.new_master),
        on_complete,
    );
}

/// Batch-imports passwords from a `.txt`, `.csv`, or `.json` file into an unlocked vault off the
/// UI thread and returns only aggregate counts (zero secrets) plus the refreshed metadata list.
pub fn vault_import_job<F>(
    vault: Arc<SqlitePasswordVault>,
    req: VaultImportRequest,
    on_complete: F,
) where
    F: FnOnce(Result<VaultImportResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-vault-import",
        move || {
            let report = import_passwords_from_file(
                &vault,
                &req.file_path,
                req.format,
                req.default_tag.as_deref(),
            )?;
            let records = vault.list_records()?;
            Ok(VaultImportResult { report, records })
        },
        on_complete,
    );
}

/// Generates a cryptographically random 2FA keyfile on a background worker thread.
pub fn keygen_job<F>(req: KeygenRequest, on_complete: F)
where
    F: FnOnce(Result<KeygenResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-keygen",
        move || {
            let fingerprint = generate_keyfile(&req.output_path, req.size_bytes)?;
            Ok(KeygenResult {
                output_path: req.output_path,
                size_bytes: req.size_bytes,
                fingerprint,
            })
        },
        on_complete,
    );
}

// ============================================================================
// Core Implementations & Helpers
// ============================================================================

fn spawn_worker<T, W, C>(name: &str, work: W, on_complete: C)
where
    T: Send + 'static,
    W: FnOnce() -> Result<T> + Send + 'static,
    C: FnOnce(Result<T>) + Send + 'static,
{
    let callback = Arc::new(Mutex::new(Some(on_complete)));
    let thread_cb = Arc::clone(&callback);
    let spawn_res = std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let result = work();
            let cb = thread_cb.lock().ok().and_then(|mut g| g.take());
            if let Some(cb) = cb {
                cb(result);
            }
        });

    if let Err(err) = spawn_res {
        let cb = callback.lock().ok().and_then(|mut g| g.take());
        if let Some(cb) = cb {
            cb(Err(SealBoxError::Io(err)));
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn normalize_optional_password(pwd: Option<SecretPassword>) -> Option<SecretPassword> {
    pwd.filter(|p| !p.is_empty())
}

fn normalize_optional_path(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| !p.as_os_str().is_empty())
}

fn resolve_effective_password(
    password: Option<SecretPassword>,
    keyfile: Option<&Path>,
) -> Result<(Option<SecretPassword>, Option<String>)> {
    let norm_pwd = normalize_optional_password(password);
    match keyfile.filter(|p| !p.as_os_str().is_empty()) {
        Some(kf_path) => {
            let derived = derive_2fa_password(norm_pwd.as_ref(), kf_path)?;
            Ok((
                Some(derived.derived_password),
                Some(derived.keyfile_fingerprint),
            ))
        }
        None => Ok((norm_pwd, None)),
    }
}

fn effective_probe_threads(requested: usize) -> usize {
    if requested == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4)
    } else {
        requested.clamp(1, 64)
    }
}

fn format_bomb_warning(summary: &ArchiveSummary) -> Option<String> {
    match assess_archive_bomb_risk(summary, &ZipBombPolicy::default()) {
        ZipBombAssessment::Safe => None,
        ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        } => Some(format!(
            "Suspicious archive ({reason}; estimated {estimated_uncompressed} bytes, ratio {ratio:.1}x)"
        )),
    }
}

fn merge_bomb_warnings(outer: Option<String>, inner: Option<String>) -> Option<String> {
    match (outer, inner) {
        (None, None) => None,
        (Some(w), None) | (None, Some(w)) => Some(w),
        (Some(o), Some(i)) => Some(format!("{o}; inner layer: {i}")),
    }
}

fn should_prompt_save_password(
    vault: Option<&SqlitePasswordVault>,
    secret: &SecretPassword,
    manual_plain_provided: bool,
) -> bool {
    if !manual_plain_provided {
        return false;
    }
    let Some(vault) = vault else {
        return false;
    };
    match vault.find_record_by_secret(secret) {
        Ok(None) => true,
        Ok(Some(existing)) => {
            let _ = vault.record_outcome(existing.id, true, now_unix_secs());
            false
        }
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_vault_for_archive(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    archive_filename: &str,
    vault: Option<&SqlitePasswordVault>,
    keyfile: Option<&Path>,
    target_entry_index: Option<u32>,
    requested_threads: usize,
    cancel: &CancelToken,
) -> Result<Option<(SecretPassword, CandidateSource)>> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let now_unix = now_unix_secs();
    let ctx = RankingContext {
        archive_filename: archive_filename.to_string(),
        source_hint: None,
        now_unix,
    };
    let mut candidates = match vault {
        Some(v) => v.ranked_probe_candidates(&ctx)?,
        None => Vec::new(),
    };
    append_ephemeral_hints(&mut candidates, archive_filename);
    if candidates.is_empty() {
        return Ok(None);
    }

    if let Some(kf_path) = keyfile.filter(|p| !p.as_os_str().is_empty()) {
        let mut derived = Vec::with_capacity(candidates.len());
        for cand in candidates {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let d = derive_2fa_password(Some(&cand.secret), kf_path)?;
            derived.push(ProbeCandidate {
                source: cand.source,
                secret: d.derived_password,
            });
        }
        candidates = derived;
    }

    let threads = effective_probe_threads(requested_threads);
    let outcome = probe_passwords_parallel(
        engine,
        source,
        &candidates,
        target_entry_index,
        threads,
        cancel,
    )?;

    if outcome.cancelled {
        return Err(SealBoxError::Cancelled);
    }

    if let (Some(matched_source), Some(secret)) = (outcome.matched_source, outcome.matched_secret) {
        if let (CandidateSource::Vault(rec_id), Some(v)) = (matched_source, vault) {
            let _ = v.record_outcome(rec_id, true, now_unix);
        }
        Ok(Some((secret, matched_source)))
    } else {
        Ok(None)
    }
}

struct UnwrappedTarLayer {
    session: SevenZipSession,
    summary: ArchiveSummary,
    entries: Vec<ArchiveEntry>,
    path: PathBuf,
    comment: Option<String>,
    bomb_warning: Option<String>,
    temp: NestedArchiveTemp,
}

fn try_unwrap_double_layer_tar(
    engine: &SevenZipEngine,
    outer_source: &ArchiveSource,
    outer_password: Option<&str>,
    outer_summary: &ArchiveSummary,
    outer_entries: &[ArchiveEntry],
    cancel: &CancelToken,
) -> Result<Option<UnwrappedTarLayer>> {
    let Some(inner_idx) = detect_single_inner_tar(outer_summary, outer_entries) else {
        return Ok(None);
    };
    let Some(inner_entry) = outer_entries
        .iter()
        .find(|e| e.index == inner_idx && e.size <= NESTED_ARCHIVE_MAX_BYTES)
    else {
        return Ok(None);
    };

    let tar_temp = match engine.extract_nested_entry_to_temp(
        outer_source,
        outer_password,
        inner_entry,
        NESTED_ARCHIVE_MAX_BYTES,
        cancel,
    ) {
        Ok(temp) => temp,
        Err(SealBoxError::Cancelled) => return Err(SealBoxError::Cancelled),
        // Oversized stream or unreadable inner payload: gracefully keep the outer archive open.
        Err(_) => return Ok(None),
    };

    let inner_src = ArchiveSource::Path(
        tar_temp
            .extracted_archive_path
            .to_string_lossy()
            .into_owned(),
    );
    let Ok(inner_session) = engine.open_session(&inner_src, None) else {
        return Ok(None);
    };
    let (Ok(inner_summary), Ok(inner_entries)) =
        (inner_session.summary(), inner_session.list_entries())
    else {
        return Ok(None);
    };

    let comment = inner_session
        .comment()
        .ok()
        .flatten()
        .filter(|c| !c.is_empty());
    let bomb_warning = format_bomb_warning(&inner_summary);
    let path = tar_temp.extracted_archive_path.clone();

    Ok(Some(UnwrappedTarLayer {
        session: inner_session,
        summary: inner_summary,
        entries: inner_entries,
        path,
        comment,
        bomb_warning,
        temp: tar_temp,
    }))
}

fn open_archive_impl(
    engine: &SevenZipEngine,
    vault: Option<&SqlitePasswordVault>,
    req: OpenArchiveRequest,
    cancel: &CancelToken,
) -> Result<LoadedArchivePayload> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let archive_filename = req
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.path.display().to_string());
    let display_title = req
        .display_title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| archive_filename.clone());

    let source = ArchiveSource::Path(req.path.to_string_lossy().into_owned());
    let manual_pwd = normalize_optional_password(req.manual_password);
    let keyfile = normalize_optional_path(req.keyfile_path);
    let manual_plain_provided = manual_pwd.is_some() && keyfile.is_none();

    let mut used_password: Option<SecretPassword> = None;
    let mut matched_from_vault = false;
    let mut prompt_save_password = false;

    let (mut session, mut summary, mut entries) = if manual_pwd.is_some() {
        let (eff_pwd, _) = resolve_effective_password(manual_pwd, keyfile.as_deref())?;
        let eff_pwd = eff_pwd.expect("manual password normalized non-empty");
        let s = engine.open_session(&source, Some(eff_pwd.expose()))?;
        let sum = s.summary()?;
        let list = s.list_entries()?;
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        // For formats with unencrypted headers (e.g. ZIP or non-`-mhe` 7z), opening the header
        // succeeds even with a wrong password; verify against the smallest encrypted entry now.
        if !sum.has_encrypted_headers && sum.has_encrypted_entries {
            let target_idx = pick_fastest_probe_entry(&list);
            let verified = engine.test_password(&source, eff_pwd.expose(), target_idx, cancel)?;
            if !verified {
                return Err(SealBoxError::InvalidPassword);
            }
        }

        if sum.has_encrypted_headers || sum.has_encrypted_entries {
            prompt_save_password =
                should_prompt_save_password(vault, &eff_pwd, manual_plain_provided);
            used_password = Some(eff_pwd);
        }
        (s, sum, list)
    } else if let Some(kf_path) = keyfile.as_deref() {
        let kf_only = derive_2fa_password(None, kf_path)?.derived_password;
        match engine.open_session(&source, Some(kf_only.expose())) {
            Ok(mut s) => {
                let sum = s.summary()?;
                let list = s.list_entries()?;
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                if !sum.has_encrypted_headers && sum.has_encrypted_entries {
                    let target_idx = pick_fastest_probe_entry(&list);
                    if engine.test_password(&source, kf_only.expose(), target_idx, cancel)? {
                        used_password = Some(kf_only);
                    } else {
                        let Some((matched, matched_source)) = probe_vault_for_archive(
                            engine,
                            &source,
                            &archive_filename,
                            vault,
                            Some(kf_path),
                            target_idx,
                            req.probe_threads,
                            cancel,
                        )?
                        else {
                            return Err(SealBoxError::InvalidPassword);
                        };
                        drop(s);
                        s = engine.open_session(&source, Some(matched.expose()))?;
                        matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                        if matched_source == CandidateSource::EphemeralHint {
                            prompt_save_password =
                                should_prompt_save_password(vault, &matched, false);
                        }
                        used_password = Some(matched);
                    }
                } else if sum.has_encrypted_headers {
                    used_password = Some(kf_only);
                }
                (s, sum, list)
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    &source,
                    &archive_filename,
                    vault,
                    Some(kf_path),
                    None,
                    req.probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                let s = engine.open_session(&source, Some(matched.expose()))?;
                let sum = s.summary()?;
                let list = s.list_entries()?;
                matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                if matched_source == CandidateSource::EphemeralHint {
                    prompt_save_password = should_prompt_save_password(vault, &matched, false);
                }
                used_password = Some(matched);
                (s, sum, list)
            }
            Err(err) => return Err(err),
        }
    } else {
        match engine.open_session(&source, None) {
            Ok(mut s) => {
                let sum = s.summary()?;
                let list = s.list_entries()?;
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                // Unencrypted headers with encrypted entries (e.g. encrypted ZIP): auto-probe
                // vault + high-confidence filename hints so the session is immediately ready.
                if sum.has_encrypted_entries {
                    let target_idx = pick_fastest_probe_entry(&list);
                    if let Some((matched, matched_source)) = probe_vault_for_archive(
                        engine,
                        &source,
                        &archive_filename,
                        vault,
                        None,
                        target_idx,
                        req.probe_threads,
                        cancel,
                    )? {
                        drop(s);
                        s = engine.open_session(&source, Some(matched.expose()))?;
                        matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                        if matched_source == CandidateSource::EphemeralHint {
                            prompt_save_password =
                                should_prompt_save_password(vault, &matched, true);
                        }
                        used_password = Some(matched);
                    }
                }
                (s, sum, list)
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    &source,
                    &archive_filename,
                    vault,
                    None,
                    None,
                    req.probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                let s = engine.open_session(&source, Some(matched.expose()))?;
                let sum = s.summary()?;
                let list = s.list_entries()?;
                matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                if matched_source == CandidateSource::EphemeralHint {
                    prompt_save_password = should_prompt_save_password(vault, &matched, true);
                }
                used_password = Some(matched);
                (s, sum, list)
            }
            Err(err) => return Err(err),
        }
    };

    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let mut effective_path = req.path;
    let mut comment = session.comment().ok().flatten().filter(|c| !c.is_empty());
    let mut bomb_warning = format_bomb_warning(&summary);
    let mut double_layer_temp: Option<NestedArchiveTemp> = None;

    // Transparently unwrap double-layer `.tar.gz`/`.tar.zst`/`.tar.bz2`/`.tar.xz` archives up to
    // 256 MiB via `extract_nested_entry_to_temp` (preserving MotW/quarantine).
    if req.auto_unwrap_tar {
        let unwrapped = try_unwrap_double_layer_tar(
            engine,
            &source,
            used_password.as_ref().map(SecretPassword::expose),
            &summary,
            &entries,
            cancel,
        )?;
        if let Some(inner) = unwrapped {
            session = inner.session;
            summary = inner.summary;
            entries = inner.entries;
            effective_path = inner.path;
            comment = inner.comment.or(comment);
            bomb_warning = merge_bomb_warnings(bomb_warning, inner.bomb_warning);
            double_layer_temp = Some(inner.temp);
        }
    }

    Ok(LoadedArchivePayload {
        path: effective_path,
        display_title,
        summary,
        entries,
        comment,
        bomb_warning,
        used_password,
        matched_from_vault,
        prompt_save_password,
        session: Arc::new(session),
        double_layer_temp,
    })
}

fn nested_open_impl(
    engine: &SevenZipEngine,
    vault: Option<&SqlitePasswordVault>,
    req: NestedOpenRequest,
    cancel: &CancelToken,
) -> Result<LoadedArchivePayload> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let outer_source = ArchiveSource::Path(req.outer_archive_path.to_string_lossy().into_owned());
    let outer_pwd = normalize_optional_password(req.outer_password);
    let nested_temp = engine.extract_nested_entry_to_temp(
        &outer_source,
        outer_pwd.as_ref().map(SecretPassword::expose),
        &req.entry,
        NESTED_ARCHIVE_MAX_BYTES,
        cancel,
    )?;

    let display_title = if req.outer_display_title.trim().is_empty() {
        nested_temp.display_name.clone()
    } else {
        format!("{} / {}", req.outer_display_title, nested_temp.display_name)
    };

    let open_req = OpenArchiveRequest {
        path: nested_temp.extracted_archive_path.clone(),
        display_title: Some(display_title),
        manual_password: req.nested_manual_password,
        keyfile_path: req.nested_keyfile_path,
        auto_unwrap_tar: req.auto_unwrap_tar,
        probe_threads: req.probe_threads,
    };

    let mut payload = open_archive_impl(engine, vault, open_req, cancel)?;
    // If the nested archive was not itself unwrapped into a fresh inner `.tar` temp dir,
    // retain `nested_temp` on the payload so the staged file remains available on disk.
    // Otherwise `nested_temp` drops right here on this background thread, shredding the
    // intermediate layer off the UI thread.
    if payload.double_layer_temp.is_none() {
        payload.double_layer_temp = Some(nested_temp);
    }
    Ok(payload)
}

struct ExtractExecParams<'a> {
    selected_indices: &'a [u32],
    conflict_policy: ConflictPolicy,
    preserve_paths: bool,
    threads: u32,
}

#[allow(clippy::too_many_arguments)]
fn resolve_operation_password(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    archive_path: &Path,
    vault: Option<&SqlitePasswordVault>,
    password: Option<SecretPassword>,
    keyfile: Option<&Path>,
    probe_threads: usize,
    cancel: &CancelToken,
) -> Result<(Option<SecretPassword>, bool)> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let manual_pwd = normalize_optional_password(password);
    if manual_pwd.is_some() {
        let (eff_pwd, _) = resolve_effective_password(manual_pwd, keyfile)?;
        return Ok((eff_pwd, false));
    }

    let archive_filename = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_path.display().to_string());

    if let Some(kf_path) = keyfile.filter(|p| !p.as_os_str().is_empty()) {
        let kf_only = derive_2fa_password(None, kf_path)?.derived_password;
        match engine.inspect(source, Some(kf_only.expose())) {
            Ok(sum) => {
                if !sum.has_encrypted_headers && sum.has_encrypted_entries {
                    let entries = engine.list_entries(source, Some(kf_only.expose()))?;
                    let target_idx = pick_fastest_probe_entry(&entries);
                    if engine.test_password(source, kf_only.expose(), target_idx, cancel)? {
                        return Ok((Some(kf_only), false));
                    }
                    let Some((matched, matched_source)) = probe_vault_for_archive(
                        engine,
                        source,
                        &archive_filename,
                        vault,
                        Some(kf_path),
                        target_idx,
                        probe_threads,
                        cancel,
                    )?
                    else {
                        return Err(SealBoxError::InvalidPassword);
                    };
                    return Ok((Some(matched), matches!(matched_source, CandidateSource::Vault(_))));
                }
                return Ok((Some(kf_only), false));
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    source,
                    &archive_filename,
                    vault,
                    Some(kf_path),
                    None,
                    probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                return Ok((Some(matched), matches!(matched_source, CandidateSource::Vault(_))));
            }
            Err(err) => return Err(err),
        }
    }

    match engine.inspect(source, None) {
        Ok(sum) => {
            if !sum.has_encrypted_entries {
                return Ok((None, false));
            }
            let entries = engine.list_entries(source, None)?;
            let target_idx = pick_fastest_probe_entry(&entries);
            let Some((matched, matched_source)) = probe_vault_for_archive(
                engine,
                source,
                &archive_filename,
                vault,
                None,
                target_idx,
                probe_threads,
                cancel,
            )?
            else {
                return Err(SealBoxError::PasswordRequired);
            };
            Ok((Some(matched), matches!(matched_source, CandidateSource::Vault(_))))
        }
        Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
            let Some((matched, matched_source)) = probe_vault_for_archive(
                engine,
                source,
                &archive_filename,
                vault,
                None,
                None,
                probe_threads,
                cancel,
            )?
            else {
                return Err(SealBoxError::PasswordRequired);
            };
            Ok((Some(matched), matches!(matched_source, CandidateSource::Vault(_))))
        }
        Err(err) => Err(err),
    }
}

fn extract_impl(
    engine: &dyn ArchiveEngine,
    vault: Option<&SqlitePasswordVault>,
    req: ExtractRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<ExtractResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let ExtractRequest {
        archive_path,
        output_dir,
        password,
        keyfile_path,
        selected_indices,
        smart_extract,
        strip_single_redundant_dir,
        conflict_policy,
        preserve_paths,
        threads,
        max_total_uncompressed_bytes,
    } = req;

    let started = Instant::now();
    let keyfile = normalize_optional_path(keyfile_path);
    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
    let (effective_pwd, matched_from_vault) = resolve_operation_password(
        engine,
        &source,
        &archive_path,
        vault,
        password,
        keyfile.as_deref(),
        0,
        cancel,
    )?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);

    let bomb_tracker = if let Some(cap) = max_total_uncompressed_bytes {
        if selected_indices.is_empty() {
            let sum = engine.inspect(&source, pwd_ref)?;
            if sum.total_uncompressed_size > cap {
                return Err(SealBoxError::LimitExceeded(format!(
                    "archive uncompressed size ({} bytes) exceeds limit ({cap} bytes)",
                    sum.total_uncompressed_size
                )));
            }
        }
        Some(ZipBombTracker::new(cap))
    } else {
        None
    };

    let smart_plan = if smart_extract && preserve_paths {
        let all_entries = engine.list_entries(&source, pwd_ref)?;
        let target_entries: Vec<ArchiveEntry> = if selected_indices.is_empty() {
            all_entries
        } else {
            let selected: HashSet<u32> = selected_indices.iter().copied().collect();
            all_entries
                .into_iter()
                .filter(|e| selected.contains(&e.index))
                .collect()
        };

        if let Some(cap) = max_total_uncompressed_bytes {
            let entry_sum = target_entries
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.size));
            if entry_sum > cap {
                return Err(SealBoxError::LimitExceeded(format!(
                    "selected archive entry sizes ({entry_sum} bytes) exceed limit ({cap} bytes)"
                )));
            }
        }

        let policy = SmartExtractPolicy {
            strip_single_redundant_dir,
            ..SmartExtractPolicy::default()
        };
        Some(plan_smart_extract(
            &archive_path,
            &target_entries,
            &output_dir,
            &policy,
        )?)
    } else {
        None
    };

    let exec_params = ExtractExecParams {
        selected_indices: &selected_indices,
        conflict_policy,
        preserve_paths,
        threads,
    };

    let (effective_output_dir, smart_mode, extracted_bytes) = match smart_plan {
        Some(plan) => match plan.mode {
            mode @ (SmartExtractMode::ExtractFlat | SmartExtractMode::CreateArchiveSubdir(_)) => {
                fs::create_dir_all(&plan.effective_output_dir)?;
                let bytes = extract_with_guard(
                    engine,
                    &source,
                    pwd_ref,
                    &plan.effective_output_dir,
                    &exec_params,
                    cancel,
                    bomb_tracker.as_ref(),
                    on_progress,
                )?;
                (plan.effective_output_dir, Some(mode), bytes)
            }
            SmartExtractMode::ExtractAndStripTopDir { top_dir } => {
                fs::create_dir_all(&plan.effective_output_dir)?;
                let staging =
                    SecureTempDir::new_in_with_prefix(&plan.effective_output_dir, "smart-strip")?;
                let bytes = extract_with_guard(
                    engine,
                    &source,
                    pwd_ref,
                    staging.path(),
                    &exec_params,
                    cancel,
                    bomb_tracker.as_ref(),
                    on_progress,
                )?;
                let inner_dir = staging.path().join(&top_dir);
                match fs::symlink_metadata(&inner_dir) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(SealBoxError::UnsafePath(inner_dir.display().to_string()));
                    }
                    Ok(meta) if meta.is_dir() => {
                        move_dir_contents_with_policy(
                            &inner_dir,
                            &plan.effective_output_dir,
                            conflict_policy,
                        )?;
                    }
                    _ => {
                        move_dir_contents_with_policy(
                            staging.path(),
                            &plan.effective_output_dir,
                            conflict_policy,
                        )?;
                    }
                }
                staging.close()?;
                (
                    plan.effective_output_dir,
                    Some(SmartExtractMode::ExtractAndStripTopDir { top_dir }),
                    bytes,
                )
            }
        },
        None => {
            fs::create_dir_all(&output_dir)?;
            let bytes = extract_with_guard(
                engine,
                &source,
                pwd_ref,
                &output_dir,
                &exec_params,
                cancel,
                bomb_tracker.as_ref(),
                on_progress,
            )?;
            (output_dir, None, bytes)
        }
    };

    Ok(ExtractResult {
        effective_output_dir,
        smart_mode,
        extracted_bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
        matched_from_vault,
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_with_guard(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    password: Option<&str>,
    target_dir: &Path,
    params: &ExtractExecParams<'_>,
    cancel: &CancelToken,
    bomb_tracker: Option<&ZipBombTracker>,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<u64> {
    let opts = ExtractOptions {
        output_dir: target_dir.to_string_lossy().into_owned(),
        selected_indices: params.selected_indices.to_vec(),
        conflict_policy: params.conflict_policy,
        preserve_paths: params.preserve_paths,
        threads: params.threads,
        max_total_uncompressed_bytes: bomb_tracker.map(ZipBombTracker::max_bytes),
        filter_junk: false,
    };

    let observed_bytes = AtomicU64::new(0);
    let wrapped_progress = |ev: ProgressEvent| {
        observed_bytes.fetch_max(ev.completed_bytes, Ordering::Relaxed);
        if let Some(tracker) = bomb_tracker {
            let _ = tracker.record_total_bytes(ev.completed_bytes, cancel);
        }
        on_progress(ev);
    };

    let res = engine.extract(source, password, &opts, cancel, &wrapped_progress);

    if let Some(tracker) = bomb_tracker {
        let observed = tracker.extracted_bytes();
        if observed > tracker.max_bytes() {
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded limit ({})",
                tracker.max_bytes()
            )));
        }
    }

    res?;
    Ok(observed_bytes.load(Ordering::Relaxed))
}

fn compress_impl(
    engine: &dyn ArchiveEngine,
    req: CompressRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<CompressResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if req.inputs.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input files or directories selected for compression".into(),
        ));
    }
    if req.options.volume_size_bytes == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "volume_size_bytes must be greater than 0".into(),
        ));
    }
    if req.options.dict_size_bytes == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "dict_size_bytes must be greater than 0".into(),
        ));
    }
    if req.options.word_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "word_size must be greater than 0".into(),
        ));
    }

    let started = Instant::now();
    reject_if_symlink_or_reparse(&req.output_path)?;
    if req.options.volume_size_bytes.is_some_and(|v| v > 0) {
        let mut vol1_os = req.output_path.as_os_str().to_os_string();
        vol1_os.push(".001");
        reject_if_symlink_or_reparse(&PathBuf::from(vol1_os))?;
    }

    let mut opts = req.options;
    let keyfile = normalize_optional_path(req.keyfile_path);
    let (effective_pwd, keyfile_fingerprint) =
        resolve_effective_password(opts.password.take(), keyfile.as_deref())?;
    opts.password = effective_pwd;

    let archive_filter = ArchiveFilter::new(req.filter);
    let items = collect_compress_items_filtered(&req.inputs, &archive_filter)?;
    if items.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input items remained after applying filter rules".into(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let item_count = items.len();
    let (compressible_count, store_only_count, sfx_report) = if let Some(flavor) = req.sfx_flavor {
        let mut sfx_opts = opts.clone();
        let (ordered_items, comp_count, store_count) = if req.high_speed_mode {
            let (compressible, store_only) = partition_for_high_speed(&items);
            let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
            let store_files = store_only.len();
            if comp_files == 0 && !store_only.is_empty() {
                sfx_opts.method = CompressionMethod::Store;
                sfx_opts.level = Some(0);
            }
            let mut combined = compressible;
            combined.extend(store_only);
            (combined, comp_files, store_files)
        } else {
            let file_count = items.iter().filter(|i| !i.is_dir).count();
            (items, file_count, 0)
        };

        let stub_override = normalize_optional_path(req.sfx_stub_path);
        let report = create_sfx_archive(
            engine,
            &req.output_path,
            &ordered_items,
            &sfx_opts,
            flavor,
            stub_override.as_deref(),
            req.verify_sfx,
            cancel,
            on_progress,
        )?;
        (comp_count, store_count, Some(report))
    } else if req.high_speed_mode {
        let (compressible, store_only) = partition_for_high_speed(&items);
        let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
        let store_files = store_only.len();

        if store_only.is_empty() {
            engine.compress(&req.output_path, &compressible, &opts, cancel, on_progress)?;
        } else if comp_files == 0 {
            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            engine.compress(&req.output_path, &items, &store_opts, cancel, on_progress)?;
        } else if opts.volume_size_bytes.is_none()
            && matches!(opts.format, ArchiveFormat::SevenZip | ArchiveFormat::Zip)
        {
            // Two-phase high-speed archiving: compress compressible entries first, then append
            // already-compressed/high-entropy files using Store/Copy mode via `update_archive`.
            engine.compress(&req.output_path, &compressible, &opts, cancel, on_progress)?;

            if cancel.is_cancelled() {
                let _ = fs::remove_file(&req.output_path);
                return Err(SealBoxError::Cancelled);
            }

            let out_src = ArchiveSource::Path(req.output_path.to_string_lossy().into_owned());
            let pwd_ref = opts.password.as_ref().map(SecretPassword::expose);
            let existing = engine.list_entries(&out_src, pwd_ref)?;
            let mut ops: Vec<UpdateOperation> = existing
                .iter()
                .map(|e| UpdateOperation::Keep(e.index))
                .collect();
            for item in &store_only {
                ops.push(UpdateOperation::Add(item.clone()));
            }

            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            store_opts.solid = false;
            store_opts.dict_size_bytes = None;
            store_opts.word_size = None;

            if let Err(err) = engine.update_archive(
                &req.output_path,
                &req.output_path,
                pwd_ref,
                &ops,
                &store_opts,
                cancel,
                on_progress,
            ) {
                let _ = fs::remove_file(&req.output_path);
                return Err(err);
            }
        } else {
            let mut ordered = compressible;
            ordered.extend(store_only);
            engine.compress(&req.output_path, &ordered, &opts, cancel, on_progress)?;
        }

        (comp_files, store_files, None)
    } else {
        let file_count = items.iter().filter(|i| !i.is_dir).count();
        engine.compress(&req.output_path, &items, &opts, cancel, on_progress)?;
        (file_count, 0, None)
    };

    let is_split = opts.volume_size_bytes.is_some() && sfx_report.is_none();
    let (total_output_bytes, volume_count) = measure_output_size(&req.output_path, is_split);

    Ok(CompressResult {
        output_path: req.output_path,
        item_count,
        compressible_count,
        store_only_count,
        total_output_bytes,
        volume_count,
        sfx_report,
        keyfile_fingerprint,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

struct PlannedUpdateOps {
    ops: Vec<UpdateOperation>,
    kept: usize,
    renamed: usize,
    deleted: usize,
    added: usize,
}

fn build_update_operations(
    existing_entries: &[ArchiveEntry],
    add_paths: &[PathBuf],
    add_target_dir: Option<&str>,
    delete_indices: &[u32],
    renames: &[(u32, String)],
    filter: Option<&FilterOptions>,
) -> Result<PlannedUpdateOps> {
    let delete_set: HashSet<u32> = delete_indices.iter().copied().collect();
    let mut rename_map: BTreeMap<u32, String> = BTreeMap::new();

    for (idx, raw_new_path) in renames {
        if delete_set.contains(idx) {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "entry index {idx} cannot be both deleted and renamed"
            )));
        }
        let safe_path = sanitize_archive_path(raw_new_path.trim())?;
        let normalized = safe_path.to_string_lossy().replace('\\', "/");
        if rename_map.insert(*idx, normalized).is_some() {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "duplicate rename target for entry index {idx}"
            )));
        }
    }

    let valid_indices: HashSet<u32> = existing_entries.iter().map(|e| e.index).collect();
    for &idx in &delete_set {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot delete index {idx}: entry does not exist in archive"
            )));
        }
    }
    for &idx in rename_map.keys() {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot rename index {idx}: entry does not exist in archive"
            )));
        }
    }

    let target_prefix = match add_target_dir.map(str::trim) {
        Some(dir) if !dir.is_empty() && dir != "/" => {
            let safe = sanitize_archive_path(dir)?;
            Some(safe.to_string_lossy().replace('\\', "/"))
        }
        _ => None,
    };

    let mut ops = Vec::with_capacity(existing_entries.len() + add_paths.len());
    let mut kept = 0usize;
    let mut renamed = 0usize;
    let mut deleted = 0usize;

    for entry in existing_entries {
        if delete_set.contains(&entry.index) {
            deleted += 1;
            continue;
        }
        if let Some(new_path) = rename_map.get(&entry.index) {
            ops.push(UpdateOperation::Rename {
                old_index: entry.index,
                new_path: new_path.clone(),
            });
            renamed += 1;
        } else {
            ops.push(UpdateOperation::Keep(entry.index));
            kept += 1;
        }
    }

    let added_items = if add_paths.is_empty() {
        Vec::new()
    } else if let Some(filter_opts) = filter {
        let compiled = ArchiveFilter::new(filter_opts.clone());
        collect_compress_items_filtered(add_paths, &compiled)?
    } else {
        collect_compress_items(add_paths)?
    };
    let added = added_items.len();

    for mut item in added_items {
        if let Some(prefix) = &target_prefix {
            item.archive_path = format!("{prefix}/{}", item.archive_path);
        }
        ops.push(UpdateOperation::Add(item));
    }

    Ok(PlannedUpdateOps {
        ops,
        kept,
        renamed,
        deleted,
        added,
    })
}

fn update_impl(
    engine: &dyn ArchiveEngine,
    req: UpdateRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<UpdateResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if req.add_paths.is_empty()
        && req.delete_indices.is_empty()
        && req.renames.is_empty()
        && req.output_path.is_none()
    {
        return Err(SealBoxError::UnsupportedFormat(
            "archive update requires at least one add, delete, rename, or output target".into(),
        ));
    }

    let started = Instant::now();
    let keyfile = normalize_optional_path(req.keyfile_path);
    let (effective_pwd, _) = resolve_effective_password(req.password, keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(req.archive_path.to_string_lossy().into_owned());

    let summary = engine.inspect(&src, pwd_ref)?;
    let existing_entries = engine.list_entries(&src, pwd_ref)?;
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let planned = build_update_operations(
        &existing_entries,
        &req.add_paths,
        req.add_target_dir.as_deref(),
        &req.delete_indices,
        &req.renames,
        req.filter.as_ref(),
    )?;

    let out_path = req.output_path.unwrap_or_else(|| req.archive_path.clone());
    reject_if_symlink_or_reparse(&out_path)?;

    let opts = CompressOptions {
        format: summary.format,
        method: CompressionMethod::Default,
        level: req.level,
        threads: req.threads,
        password: effective_pwd,
        encrypt_headers: summary.has_encrypted_headers,
        solid: summary.is_solid,
        ..CompressOptions::default()
    };

    engine.update_archive(
        &req.archive_path,
        &out_path,
        opts.password.as_ref().map(SecretPassword::expose),
        &planned.ops,
        &opts,
        cancel,
        on_progress,
    )?;

    Ok(UpdateResult {
        output_path: out_path,
        kept: planned.kept,
        renamed: planned.renamed,
        deleted: planned.deleted,
        added: planned.added,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn test_archive_impl(
    engine: &dyn ArchiveEngine,
    vault: Option<&SqlitePasswordVault>,
    req: TestArchiveRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<TestArchiveResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let started = Instant::now();
    let keyfile = normalize_optional_path(req.keyfile_path);
    let source = ArchiveSource::Path(req.archive_path.to_string_lossy().into_owned());
    let (effective_pwd, matched_from_vault) = resolve_operation_password(
        engine,
        &source,
        &req.archive_path,
        vault,
        req.password,
        keyfile.as_deref(),
        0,
        cancel,
    )?;

    engine.test_archive(
        &source,
        effective_pwd.as_ref().map(SecretPassword::expose),
        req.threads,
        cancel,
        on_progress,
    )?;

    Ok(TestArchiveResult {
        archive_path: req.archive_path,
        elapsed_ms: started.elapsed().as_millis() as u64,
        matched_from_vault,
    })
}

fn preview_entry_impl(
    session: &SevenZipSession,
    req: PreviewEntryRequest,
    cancel: &CancelToken,
) -> Result<PreviewEntryResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let kind = classify_preview_kind(&req.entry, req.force_hex);
    let content = match kind {
        PreviewKind::ExternalOnly => decode_preview_from_bytes(
            &req.entry,
            &[],
            req.codepage,
            req.force_hex,
            &req.limits,
            req.thumbnail_max_size,
        )?,
        PreviewKind::Image => {
            if req.limits.max_image_compressed_bytes == 0 {
                return Err(SealBoxError::LimitExceeded(
                    "max_image_compressed_bytes is 0".into(),
                ));
            }
            if req.entry.size > req.limits.max_image_compressed_bytes {
                return Err(SealBoxError::LimitExceeded(format!(
                    "image entry size ({} bytes) exceeds preview limit ({} bytes)",
                    req.entry.size, req.limits.max_image_compressed_bytes
                )));
            }
            let bytes = session.extract_entry_to_mem(
                req.entry.index,
                req.limits.max_image_compressed_bytes,
                cancel,
            )?;
            decode_preview_from_bytes(
                &req.entry,
                &bytes,
                req.codepage,
                req.force_hex,
                &req.limits,
                req.thumbnail_max_size,
            )?
        }
        PreviewKind::Text => {
            if req.limits.max_text_bytes == 0 {
                PreviewContent::Text(preview_text_from_bytes(
                    &[],
                    req.codepage,
                    req.entry.size > 0,
                ))
            } else {
                let bytes = session.extract_entry_to_mem(
                    req.entry.index,
                    req.limits.max_text_bytes,
                    cancel,
                )?;
                decode_preview_from_bytes(
                    &req.entry,
                    &bytes,
                    req.codepage,
                    req.force_hex,
                    &req.limits,
                    req.thumbnail_max_size,
                )?
            }
        }
        PreviewKind::Hex => {
            if req.limits.max_hex_bytes == 0 {
                PreviewContent::Hex(HexPreview {
                    lines: Vec::new(),
                    total_bytes_previewed: 0,
                    truncated: req.entry.size > 0,
                })
            } else {
                let bytes = session.extract_entry_to_mem(
                    req.entry.index,
                    req.limits.max_hex_bytes as u64,
                    cancel,
                )?;
                decode_preview_from_bytes(
                    &req.entry,
                    &bytes,
                    req.codepage,
                    req.force_hex,
                    &req.limits,
                    req.thumbnail_max_size,
                )?
            }
        }
    };

    Ok(PreviewEntryResult {
        entry_index: req.entry.index,
        entry_path: req.entry.path,
        content,
    })
}

fn decode_preview_from_bytes(
    entry: &ArchiveEntry,
    bytes: &[u8],
    codepage: CodepageId,
    force_hex: bool,
    limits: &PreviewLimits,
    thumbnail_max_size: Option<(u32, u32)>,
) -> Result<PreviewContent> {
    match classify_preview_kind(entry, force_hex) {
        PreviewKind::ExternalOnly => {
            let extension = if entry.is_dir {
                String::new()
            } else {
                entry_extension_lower(&entry.path)
            };
            Ok(PreviewContent::ExternalOnly {
                extension,
                size: entry.size,
            })
        }
        PreviewKind::Image => {
            let decoded = match thumbnail_max_size {
                Some((max_w, max_h)) => decode_thumbnail_from_bytes(bytes, max_w, max_h, limits)?,
                None => decode_image_from_bytes(bytes, limits)?,
            };
            Ok(PreviewContent::Image(decoded))
        }
        PreviewKind::Text => {
            let cap = usize::try_from(limits.max_text_bytes).unwrap_or(usize::MAX);
            let view = &bytes[..bytes.len().min(cap)];
            let truncated = bytes.len() > cap || entry.size > view.len() as u64;
            Ok(PreviewContent::Text(preview_text_from_bytes(
                view, codepage, truncated,
            )))
        }
        PreviewKind::Hex => {
            let mut hex = preview_hex_from_bytes(bytes, 0, limits.max_hex_bytes);
            if entry.size > hex.total_bytes_previewed as u64 {
                hex.truncated = true;
            }
            Ok(PreviewContent::Hex(hex))
        }
    }
}

fn entry_extension_lower(path: &str) -> String {
    let leaf = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match leaf.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn infer_hash_algo_from_manifest_path(path: &Path) -> HashAlgorithm {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return HashAlgorithm::Sha256;
    };
    match ext.to_ascii_lowercase().as_str() {
        "crc32" | "sfv" => HashAlgorithm::Crc32,
        "crc64" => HashAlgorithm::Crc64Ecma,
        "md5" | "md5sum" => HashAlgorithm::Md5,
        "sha1" | "sha1sum" => HashAlgorithm::Sha1,
        "sha256" | "sha256sum" => HashAlgorithm::Sha256,
        "sha512" | "sha512sum" => HashAlgorithm::Sha512,
        "b2b256" | "blake2b256" => HashAlgorithm::Blake2b256,
        "b2sum" | "blake2b" | "blake2b512" => HashAlgorithm::Blake2b512,
        "b3sum" | "blake3" | "b3" => HashAlgorithm::Blake3,
        _ => HashAlgorithm::Sha256,
    }
}

fn verify_manifest_impl(
    req: VerifyManifestRequest,
    cancel: &CancelToken,
) -> Result<VerifyManifestResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }
    let content = read_regular_file_to_string_bounded(&req.manifest_path, MAX_MANIFEST_FILE_BYTES)?;
    let algorithm = req
        .algorithm
        .unwrap_or_else(|| infer_hash_algo_from_manifest_path(&req.manifest_path));
    let base_dir = req.base_dir.unwrap_or_else(|| {
        req.manifest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });

    let items = verify_manifest(&base_dir, &content, algorithm, cancel)?;
    Ok(VerifyManifestResult {
        manifest_path: req.manifest_path,
        algorithm,
        items,
    })
}

fn batch_convert_impl(
    engine: &dyn ArchiveEngine,
    req: BatchConvertRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(usize, usize, &Path) + Send + Sync),
) -> Result<BatchConvertReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let keyfile = normalize_optional_path(req.source_keyfile_path);
    let (source_pwd, _) = resolve_effective_password(req.source_password, keyfile.as_deref())?;

    let mut target_opts = req.target_options;
    target_opts.password = normalize_optional_password(target_opts.password);

    batch_convert_archives(
        engine,
        &req.inputs,
        &req.output_dir,
        source_pwd.as_ref().map(SecretPassword::expose),
        &target_opts,
        req.delete_originals,
        cancel,
        on_progress,
    )
}

fn password_recovery_impl(
    engine: &dyn ArchiveEngine,
    req: PasswordRecoveryRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(RecoveryProgress) + Send + Sync),
) -> Result<RecoveryOutcome> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let source = ArchiveSource::Path(req.archive_path.to_string_lossy().into_owned());
    let mut cfg = req.config;
    if cfg.target_entry_index.is_none() {
        cfg.target_entry_index = engine
            .list_entries(&source, None)
            .ok()
            .and_then(|entries| pick_fastest_probe_entry(&entries));
    }

    // Emit the first progress update immediately and throttle subsequent updates to avoid
    // saturating the Slint event queue on high-throughput ZIP/dictionary runs.
    let last_emit = Mutex::new(
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now),
    );
    let throttled = |prog: RecoveryProgress| {
        let should_emit = match last_emit.lock() {
            Ok(mut guard) => {
                if guard.elapsed() >= RECOVERY_PROGRESS_MIN_INTERVAL {
                    *guard = Instant::now();
                    true
                } else {
                    false
                }
            }
            Err(_) => true,
        };
        if should_emit {
            on_progress(prog);
        }
    };

    run_password_recovery(engine, &source, &cfg, cancel, &throttled)
}

fn vault_unlock_impl(req: VaultUnlockRequest) -> Result<VaultUnlockResult> {
    if req.master_password.is_empty() {
        return Err(SealBoxError::InvalidPassword);
    }
    {
        let path_str = req.vault_path.to_string_lossy();
        let parent_to_create = if path_str != ":memory:" && !path_str.starts_with("file:") {
            req.vault_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
        } else {
            None
        };
        if let Some(parent) = parent_to_create {
            fs::create_dir_all(parent)?;
        }
    }

    let vault = Arc::new(SqlitePasswordVault::open(
        &req.vault_path,
        &req.master_password,
    )?);
    let records = vault.list_records()?;
    Ok(VaultUnlockResult {
        vault_path: req.vault_path,
        vault,
        records,
    })
}

fn vault_sync_impl(
    existing_vault: Option<&SqlitePasswordVault>,
    req: VaultSyncRequest,
) -> Result<VaultSyncResult> {
    if req.master_password.is_empty() {
        return Err(SealBoxError::InvalidPassword);
    }
    let remote_filename = req
        .remote_filename
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            req.local_vault_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "default.sbvault".to_string());

    let transport = LocalFolderSyncTransport::new(&req.remote_dir, remote_filename);
    let remote_path = transport.remote_path();
    let stats = sync_vault_with_transport(&req.local_vault_path, &req.master_password, &transport)?;
    let refreshed_records = match existing_vault {
        Some(v) => Some(v.list_records()?),
        None => None,
    };

    Ok(VaultSyncResult {
        stats,
        remote_path,
        refreshed_records,
    })
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn allocate_unique_rename_path(dst_path: &Path) -> Result<PathBuf> {
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| SealBoxError::UnsafePath(dst_path.display().to_string()))?;

    let (stem, ext_suffix) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (file_name.as_str(), String::new()),
    };

    for idx in 1u64..=100_000 {
        let candidate = parent.join(format!("{stem}_{idx}{ext_suffix}"));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "unable to allocate unique destination name for {}",
            dst_path.display()
        ),
    )))
}

/// Moves extracted entries from a staging directory into `dst_dir` while enforcing
/// [`ConflictPolicy`] and rejecting symlinks or Windows reparse points.
fn move_dir_contents_with_policy(
    src_dir: &Path,
    dst_dir: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    let src_dir_meta = fs::symlink_metadata(src_dir)?;
    if is_symlink_or_reparse(&src_dir_meta) || !src_dir_meta.is_dir() {
        return Err(SealBoxError::UnsafePath(src_dir.display().to_string()));
    }

    match fs::symlink_metadata(dst_dir) {
        Ok(dst_dir_meta) => {
            if is_symlink_or_reparse(&dst_dir_meta) || !dst_dir_meta.is_dir() {
                return Err(SealBoxError::UnsafePath(dst_dir.display().to_string()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dst_dir)?;
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    }

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_path = entry.path();
        let src_meta = fs::symlink_metadata(&src_path)?;
        if is_symlink_or_reparse(&src_meta) {
            return Err(SealBoxError::UnsafePath(src_path.display().to_string()));
        }

        let dst_path = dst_dir.join(entry.file_name());
        match fs::symlink_metadata(&dst_path) {
            Ok(dst_meta) => {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(SealBoxError::UnsafePath(dst_path.display().to_string()));
                }
                if src_meta.is_dir() && dst_meta.is_dir() {
                    move_dir_contents_with_policy(&src_path, &dst_path, conflict_policy)?;
                    let _ = fs::remove_dir(&src_path);
                } else {
                    match conflict_policy {
                        ConflictPolicy::Overwrite | ConflictPolicy::Ask => {
                            if dst_meta.is_dir() {
                                fs::remove_dir_all(&dst_path)?;
                            } else {
                                fs::remove_file(&dst_path)?;
                            }
                            fs::rename(&src_path, &dst_path)?;
                        }
                        ConflictPolicy::Skip => {}
                        ConflictPolicy::AutoRename => {
                            let renamed_dst = allocate_unique_rename_path(&dst_path)?;
                            fs::rename(&src_path, &renamed_dst)?;
                        }
                        ConflictPolicy::OverwriteOlder => {
                            let should_overwrite = match (src_meta.modified(), dst_meta.modified()) {
                                (Ok(src_t), Ok(dst_t)) => src_t > dst_t,
                                _ => false,
                            };
                            if should_overwrite {
                                if dst_meta.is_dir() {
                                    fs::remove_dir_all(&dst_path)?;
                                } else {
                                    fs::remove_file(&dst_path)?;
                                }
                                fs::rename(&src_path, &dst_path)?;
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::rename(&src_path, &dst_path)?;
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Ok(())
}

fn measure_output_size(output: &Path, is_split: bool) -> (u64, usize) {
    if !is_split || output.exists() {
        let size = fs::metadata(output).map_or(0, |m| m.len());
        return (size, usize::from(output.exists()));
    }

    let mut total_bytes = 0u64;
    let mut volumes = 0usize;
    let base_os = output.as_os_str();
    for idx in 1u32..=9999 {
        let mut vol_os = base_os.to_os_string();
        vol_os.push(format!(".{idx:03}"));
        let vol_path = PathBuf::from(vol_os);
        match fs::metadata(&vol_path) {
            Ok(meta) => {
                total_bytes = total_bytes.saturating_add(meta.len());
                volumes += 1;
            }
            Err(_) => break,
        }
    }
    (total_bytes, volumes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    use sealbox_core::archive::CompressItem;
    use sealbox_core::hash::{ManifestVerifyStatus, format_manifest};
    use sealbox_core::recovery::{RecoveryStrategy, RuleTransform};

    struct TestSandbox(PathBuf);

    impl TestSandbox {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "sealbox-desktop-worker-{label}-{}-{nanos:x}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create worker test sandbox");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockArchiveEngine {
        summary: ArchiveSummary,
        entries: Vec<ArchiveEntry>,
        extract_files: Vec<(String, Vec<u8>)>,
        expected_password: Option<String>,
    }

    impl ArchiveEngine for MockArchiveEngine {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            if self.summary.has_encrypted_headers {
                match (&self.expected_password, password) {
                    (Some(expected), Some(got)) if expected == got => {}
                    (Some(_), Some(_)) => return Err(SealBoxError::InvalidPassword),
                    (Some(_), None) => return Err(SealBoxError::PasswordRequired),
                    _ => {}
                }
            }
            Ok(self.summary.clone())
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            if self.summary.has_encrypted_headers {
                match (&self.expected_password, password) {
                    (Some(expected), Some(got)) if expected == got => {}
                    (Some(_), Some(_)) => return Err(SealBoxError::InvalidPassword),
                    (Some(_), None) => return Err(SealBoxError::PasswordRequired),
                    _ => {}
                }
            }
            Ok(self.entries.clone())
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            cancel: &CancelToken,
        ) -> Result<bool> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            Ok(self.expected_password.as_deref() == Some(password))
        }

        fn extract(
            &self,
            _source: &ArchiveSource,
            password: Option<&str>,
            options: &ExtractOptions,
            cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if let Some(expected) = &self.expected_password {
                match password {
                    Some(got) if got == expected => {}
                    Some(_) => return Err(SealBoxError::InvalidPassword),
                    None => return Err(SealBoxError::PasswordRequired),
                }
            }
            let mut completed = 0u64;
            let total: u64 = self.extract_files.iter().map(|(_, b)| b.len() as u64).sum();
            for (rel, data) in &self.extract_files {
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                let out = Path::new(&options.output_dir).join(rel);
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, data)?;
                completed = completed.saturating_add(data.len() as u64);
                on_progress(ProgressEvent {
                    completed_bytes: completed,
                    total_bytes: total,
                    current_entry: rel.clone(),
                });
            }
            Ok(())
        }

        fn test_archive(
            &self,
            _source: &ArchiveSource,
            password: Option<&str>,
            _threads: u32,
            cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if let Some(expected) = &self.expected_password {
                match password {
                    Some(got) if got == expected => {}
                    Some(_) => return Err(SealBoxError::InvalidPassword),
                    None => return Err(SealBoxError::PasswordRequired),
                }
            }
            Ok(())
        }

        fn compress(
            &self,
            output_archive: &Path,
            _items: &[CompressItem],
            _options: &CompressOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            fs::write(output_archive, b"MOCK_ARCHIVE")?;
            Ok(())
        }
    }

    fn make_entry(index: u32, path: &str, size: u64, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size: size,
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    fn synthetic_4x4_bmp() -> Vec<u8> {
        let mut bmp = Vec::with_capacity(102);
        // BITMAPFILEHEADER (14 bytes)
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&102u32.to_le_bytes());
        bmp.extend_from_slice(&0u16.to_le_bytes());
        bmp.extend_from_slice(&0u16.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        // BITMAPINFOHEADER (40 bytes)
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&4i32.to_le_bytes());
        bmp.extend_from_slice(&4i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&48u32.to_le_bytes());
        bmp.extend_from_slice(&2835u32.to_le_bytes());
        bmp.extend_from_slice(&2835u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        // 4x4 BGR pixels (each row = 12 bytes, already 4-byte aligned)
        for _ in 0..16 {
            bmp.extend_from_slice(&[0x40, 0x80, 0xC0]);
        }
        bmp
    }

    #[test]
    fn should_prompt_save_password_checks_vault_membership() {
        let sandbox = TestSandbox::new("prompt-save");
        let master = SecretPassword::new("MasterKey#2026");
        let vault = SqlitePasswordVault::open(sandbox.path().join("v.sbvault"), &master).unwrap();
        let candidate = SecretPassword::new("ArchivePass!99");

        // Vault locked -> never prompt.
        assert!(!should_prompt_save_password(None, &candidate, true));
        // Non-manual (e.g. vault match / keyfile) -> never prompt.
        assert!(!should_prompt_save_password(
            Some(&vault),
            &candidate,
            false
        ));
        // Manual plain password unknown to unlocked vault -> prompt!
        assert!(should_prompt_save_password(Some(&vault), &candidate, true));

        // Once saved, prompt flips to false.
        let (_, inserted) = vault
            .save_discovered_password("sample.7z", &candidate, &[])
            .unwrap();
        assert!(inserted);
        assert!(!should_prompt_save_password(Some(&vault), &candidate, true));
    }

    #[test]
    fn resolve_effective_password_handles_empty_and_2fa_keyfile() {
        let sandbox = TestSandbox::new("eff-pwd");
        let (none_pwd, none_fp) =
            resolve_effective_password(Some(SecretPassword::new("")), None).unwrap();
        assert!(none_pwd.is_none());
        assert!(none_fp.is_none());

        let kf_path = sandbox.path().join("secret.key");
        let expected_fp = generate_keyfile(&kf_path, 64).unwrap();

        let (derived_pwd, derived_fp) = resolve_effective_password(
            Some(SecretPassword::new("user-pass")),
            Some(kf_path.as_path()),
        )
        .unwrap();
        assert_eq!(derived_fp.as_deref(), Some(expected_fp.as_str()));
        assert_eq!(derived_pwd.as_ref().unwrap().expose().len(), 64);

        // Empty keyfile path is ignored cleanly.
        let (plain_pwd, plain_fp) =
            resolve_effective_password(Some(SecretPassword::new("only-pass")), Some(Path::new("")))
                .unwrap();
        assert_eq!(plain_pwd.as_ref().unwrap().expose(), "only-pass");
        assert!(plain_fp.is_none());
    }

    #[test]
    fn request_debug_output_never_leaks_plaintext_passwords() {
        let secret_text = "ULTRA_SECRET_DO_NOT_LEAK_42";
        let open_req = OpenArchiveRequest {
            path: PathBuf::from("a.7z"),
            display_title: None,
            manual_password: Some(SecretPassword::new(secret_text)),
            keyfile_path: None,
            auto_unwrap_tar: true,
            probe_threads: 0,
        };
        let extract_req = ExtractRequest {
            archive_path: PathBuf::from("a.7z"),
            output_dir: PathBuf::from("out"),
            password: Some(SecretPassword::new(secret_text)),
            keyfile_path: None,
            selected_indices: Vec::new(),
            smart_extract: true,
            strip_single_redundant_dir: false,
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 0,
            max_total_uncompressed_bytes: None,
        };
        let compress_req = CompressRequest {
            output_path: PathBuf::from("out.7z"),
            inputs: vec![PathBuf::from("in.txt")],
            options: CompressOptions {
                password: Some(SecretPassword::new(secret_text)),
                ..CompressOptions::default()
            },
            filter: FilterOptions::default(),
            high_speed_mode: false,
            keyfile_path: None,
            sfx_flavor: None,
            sfx_stub_path: None,
            verify_sfx: true,
        };
        let vault_req = VaultUnlockRequest {
            vault_path: PathBuf::from("v.sbvault"),
            master_password: SecretPassword::new(secret_text),
        };
        let save_req = VaultSaveDiscoveredRequest {
            suggested_label: "lbl".into(),
            secret: SecretPassword::new(secret_text),
            tags: Vec::new(),
        };
        let rekey_req = VaultChangeMasterRequest {
            current_master: SecretPassword::new(secret_text),
            new_master: SecretPassword::new("NEW_ULTRA_SECRET_DO_NOT_LEAK_99"),
        };

        for rendered in [
            format!("{open_req:?}"),
            format!("{extract_req:?}"),
            format!("{compress_req:?}"),
            format!("{vault_req:?}"),
            format!("{save_req:?}"),
            format!("{rekey_req:?}"),
        ] {
            assert!(
                !rendered.contains(secret_text)
                    && !rendered.contains("NEW_ULTRA_SECRET_DO_NOT_LEAK_99"),
                "Debug output leaked plaintext password: {rendered}"
            );
        }
    }

    #[test]
    fn decode_preview_from_bytes_supports_text_hex_image_and_thumbnail() {
        let limits = PreviewLimits::default();

        // 1. Text preview
        let text_entry = make_entry(0, "notes/readme.txt", 13, false);
        let text_res = decode_preview_from_bytes(
            &text_entry,
            b"hello\nsealbox",
            CodepageId::Utf8,
            false,
            &limits,
            None,
        )
        .unwrap();
        match text_res {
            PreviewContent::Text(tp) => {
                assert_eq!(tp.content, "hello\nsealbox");
                assert_eq!(tp.line_count, 2);
                assert!(!tp.truncated);
            }
            other => panic!("expected Text preview, got {other:?}"),
        }

        // 2. Forced Hex preview
        let hex_res =
            decode_preview_from_bytes(&text_entry, b"ABCD", CodepageId::Auto, true, &limits, None)
                .unwrap();
        match hex_res {
            PreviewContent::Hex(hp) => {
                assert_eq!(hp.total_bytes_previewed, 4);
                assert_eq!(hp.lines.len(), 1);
                assert_eq!(hp.lines[0].ascii, "ABCD");
            }
            other => panic!("expected Hex preview, got {other:?}"),
        }

        // 3. Full image + downscaled thumbnail preview
        let bmp_bytes = synthetic_4x4_bmp();
        let img_entry = make_entry(1, "gallery/tile.bmp", bmp_bytes.len() as u64, false);
        let full = decode_preview_from_bytes(
            &img_entry,
            &bmp_bytes,
            CodepageId::Auto,
            false,
            &limits,
            None,
        )
        .unwrap();
        match full {
            PreviewContent::Image(img) => {
                assert_eq!(img.width, 4);
                assert_eq!(img.height, 4);
                assert_eq!(img.format_name, "BMP");
            }
            other => panic!("expected Image preview, got {other:?}"),
        }

        let thumb = decode_preview_from_bytes(
            &img_entry,
            &bmp_bytes,
            CodepageId::Auto,
            false,
            &limits,
            Some((2, 2)),
        )
        .unwrap();
        match thumb {
            PreviewContent::Image(img) => {
                assert_eq!(img.width, 2);
                assert_eq!(img.height, 2);
                assert_eq!(img.original_width, 4);
                assert_eq!(img.original_height, 4);
            }
            other => panic!("expected thumbnail Image preview, got {other:?}"),
        }

        // 4. External-only classification
        let bin_entry = make_entry(2, "installer/setup.exe", 999, false);
        let ext_only =
            decode_preview_from_bytes(&bin_entry, &[], CodepageId::Auto, false, &limits, None)
                .unwrap();
        assert_eq!(
            ext_only,
            PreviewContent::ExternalOnly {
                extension: "exe".to_string(),
                size: 999,
            }
        );
    }

    #[test]
    fn extract_strip_top_dir_and_bomb_guard_with_mock_engine() {
        let sandbox = TestSandbox::new("extract-mock");
        let out_dir = sandbox.path().join("extracted");

        let mock = MockArchiveEngine {
            summary: ArchiveSummary {
                format: ArchiveFormat::Zip,
                entry_count: 1,
                total_uncompressed_size: 11,
                total_packed_size: 11,
                has_encrypted_headers: false,
                has_encrypted_entries: false,
                is_solid: false,
            },
            entries: vec![make_entry(0, "project/hello.txt", 11, false)],
            extract_files: vec![("project/hello.txt".into(), b"hello world".to_vec())],
            expected_password: None,
        };

        let cancel = CancelToken::new();
        let req = ExtractRequest {
            archive_path: sandbox.path().join("project.zip"),
            output_dir: out_dir.clone(),
            password: None,
            keyfile_path: None,
            selected_indices: Vec::new(),
            smart_extract: true,
            strip_single_redundant_dir: true,
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 1,
            max_total_uncompressed_bytes: Some(1024),
        };
        let res = extract_impl(&mock, None, req, &cancel, &|_| {}).unwrap();
        assert!(!res.matched_from_vault);
        assert_eq!(
            res.smart_mode,
            Some(SmartExtractMode::ExtractAndStripTopDir {
                top_dir: "project".to_string()
            })
        );
        assert_eq!(fs::read(out_dir.join("hello.txt")).unwrap(), b"hello world");

        // Tight Zip-Bomb cap must reject with LimitExceeded.
        let bomb_req = ExtractRequest {
            archive_path: sandbox.path().join("project.zip"),
            output_dir: sandbox.path().join("bomb-out"),
            password: None,
            keyfile_path: None,
            selected_indices: Vec::new(),
            smart_extract: false,
            strip_single_redundant_dir: false,
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 1,
            max_total_uncompressed_bytes: Some(4),
        };
        assert!(matches!(
            extract_impl(&mock, None, bomb_req, &cancel, &|_| {}),
            Err(SealBoxError::LimitExceeded(_))
        ));
    }

    #[test]
    fn extract_and_test_auto_probe_unlocked_vault() {
        let sandbox = TestSandbox::new("extract-test-vault");
        let vault_path = sandbox.path().join("probe.sbvault");
        let vault = SqlitePasswordVault::open(&vault_path, &SecretPassword::new("Master#2026"))
            .expect("open test vault");
        vault
            .upsert_password("wrong", &SecretPassword::new("nope-1"), &[], 0)
            .unwrap();
        vault
            .upsert_password("right", &SecretPassword::new("Secret-Vault-Pass!"), &[], 5)
            .unwrap();

        let mock = MockArchiveEngine {
            summary: ArchiveSummary {
                format: ArchiveFormat::SevenZip,
                entry_count: 1,
                total_uncompressed_size: 7,
                total_packed_size: 7,
                has_encrypted_headers: true,
                has_encrypted_entries: true,
                is_solid: false,
            },
            entries: vec![make_entry(0, "secret.txt", 7, false)],
            extract_files: vec![("secret.txt".into(), b"topsec!".to_vec())],
            expected_password: Some("Secret-Vault-Pass!".to_string()),
        };

        let cancel = CancelToken::new();
        let out_dir = sandbox.path().join("out");
        let req = ExtractRequest {
            archive_path: sandbox.path().join("locked.7z"),
            output_dir: out_dir.clone(),
            password: None,
            keyfile_path: None,
            selected_indices: Vec::new(),
            smart_extract: false,
            strip_single_redundant_dir: false,
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: true,
            threads: 1,
            max_total_uncompressed_bytes: None,
        };
        let ext_res = extract_impl(&mock, Some(&vault), req, &cancel, &|_| {}).unwrap();
        assert!(ext_res.matched_from_vault);
        assert_eq!(fs::read(out_dir.join("secret.txt")).unwrap(), b"topsec!");

        let test_res = test_archive_impl(
            &mock,
            Some(&vault),
            TestArchiveRequest {
                archive_path: sandbox.path().join("locked.7z"),
                password: None,
                keyfile_path: None,
                threads: 1,
            },
            &cancel,
            &|_| {},
        )
        .unwrap();
        assert!(test_res.matched_from_vault);

        // Without vault and without manual password -> PasswordRequired.
        let err = test_archive_impl(
            &mock,
            None,
            TestArchiveRequest {
                archive_path: sandbox.path().join("locked.7z"),
                password: None,
                keyfile_path: None,
                threads: 1,
            },
            &cancel,
            &|_| {},
        );
        assert!(matches!(err, Err(SealBoxError::PasswordRequired)));
    }

    #[test]
    fn build_update_operations_validates_renames_and_prefix() {
        let sandbox = TestSandbox::new("update-ops");
        let add_file = sandbox.path().join("new.txt");
        fs::write(&add_file, b"abc").unwrap();

        let existing = vec![
            make_entry(0, "keep.txt", 4, false),
            make_entry(1, "old.txt", 4, false),
            make_entry(2, "drop.txt", 4, false),
        ];

        let planned = build_update_operations(
            &existing,
            std::slice::from_ref(&add_file),
            Some("docs/sub"),
            &[2],
            &[(1, "renamed.txt".to_string())],
            None,
        )
        .unwrap();
        assert_eq!(planned.kept, 1);
        assert_eq!(planned.renamed, 1);
        assert_eq!(planned.deleted, 1);
        assert_eq!(planned.added, 1);
        assert!(planned.ops.iter().any(|op| matches!(
            op,
            UpdateOperation::Add(item) if item.archive_path == "docs/sub/new.txt"
        )));

        // Zip-Slip rename target is rejected.
        assert!(matches!(
            build_update_operations(
                &existing,
                &[],
                None,
                &[],
                &[(1, "../escape.txt".to_string())],
                None
            ),
            Err(SealBoxError::UnsafePath(_))
        ));
    }

    #[test]
    fn vault_hash_par2_and_recovery_helpers_work_off_thread() {
        let sandbox = TestSandbox::new("toolbox");
        let vault_path = sandbox.path().join("sub").join("user.sbvault");
        let remote_dir = sandbox.path().join("cloud");
        let master = SecretPassword::new("StrongMaster#2026");

        // 1. vault_unlock_job -> vault_save_discovered_job -> vault_sync_job
        let (tx, rx) = mpsc::channel();
        vault_unlock_job(
            VaultUnlockRequest {
                vault_path: vault_path.clone(),
                master_password: master.clone(),
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let unlocked = rx.recv().unwrap().unwrap();
        assert!(unlocked.records.is_empty());

        let (tx, rx) = mpsc::channel();
        vault_save_discovered_job(
            Arc::clone(&unlocked.vault),
            VaultSaveDiscoveredRequest {
                suggested_label: "release.7z".into(),
                secret: SecretPassword::new("FoundPass!1"),
                tags: vec!["release".into()],
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let saved = rx.recv().unwrap().unwrap();
        assert!(saved.inserted);
        assert_eq!(saved.records.len(), 1);

        let (tx, rx) = mpsc::channel();
        vault_sync_job(
            Some(Arc::clone(&unlocked.vault)),
            VaultSyncRequest {
                local_vault_path: vault_path,
                master_password: master,
                remote_dir: remote_dir.clone(),
                remote_filename: None,
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let synced = rx.recv().unwrap().unwrap();
        assert!(synced.remote_path.is_file());
        assert_eq!(synced.refreshed_records.as_ref().map(Vec::len), Some(1));

        // 2. keygen_job
        let key_out = sandbox.path().join("my.key");
        let (tx, rx) = mpsc::channel();
        keygen_job(
            KeygenRequest {
                output_path: key_out.clone(),
                size_bytes: 128,
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let kg = rx.recv().unwrap().unwrap();
        assert_eq!(kg.fingerprint.len(), 64);
        assert!(key_out.is_file());

        // 3. hash_file_job + verify_manifest_job
        let sample_file = sandbox.path().join("payload.bin");
        fs::write(&sample_file, b"sealbox-payload-12345").unwrap();
        let (tx, rx) = mpsc::channel();
        hash_file_job(
            HashFileRequest {
                path: sample_file.clone(),
                algorithms: vec![HashAlgorithm::Sha256, HashAlgorithm::Blake3],
            },
            CancelToken::new(),
            |_, _| {},
            move |res| {
                let _ = tx.send(res);
            },
        );
        let hash_report = rx.recv().unwrap().unwrap();
        let sha256 = hash_report
            .digest(HashAlgorithm::Sha256)
            .unwrap()
            .to_string();

        let manifest_path = sandbox.path().join("checksums.sha256");
        fs::write(
            &manifest_path,
            format_manifest(&[(sha256, "payload.bin".to_string())]),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        verify_manifest_job(
            VerifyManifestRequest {
                manifest_path,
                base_dir: None,
                algorithm: None,
            },
            CancelToken::new(),
            move |res| {
                let _ = tx.send(res);
            },
        );
        let verified = rx.recv().unwrap().unwrap();
        assert_eq!(verified.algorithm, HashAlgorithm::Sha256);
        assert_eq!(verified.items.len(), 1);
        assert_eq!(verified.items[0].status, ManifestVerifyStatus::Ok);

        // 4. par2_create_job + par2_verify_job + par2_repair_job
        let par2_index = sandbox.path().join("payload.bin.par2");
        let (tx, rx) = mpsc::channel();
        par2_create_job(
            Par2CreateRequest {
                input_files: vec![sample_file.clone()],
                output_index_path: par2_index.clone(),
                options: Par2CreateOptions::default(),
            },
            CancelToken::new(),
            move |res| {
                let _ = tx.send(res);
            },
        );
        let created = rx.recv().unwrap().unwrap();
        assert!(created.recovery_slices_created > 0);

        let (tx, rx) = mpsc::channel();
        par2_verify_job(par2_index.clone(), CancelToken::new(), move |res| {
            let _ = tx.send(res);
        });
        let par2_verify = rx.recv().unwrap().unwrap();
        assert!(par2_verify.all_intact);

        // Corrupt a single slice within the 10% recovery budget and verify par2_repair_job restores exact bytes.
        let mut corrupted = b"sealbox-payload-12345".to_vec();
        corrupted[0] ^= 0xFF;
        fs::write(&sample_file, &corrupted).unwrap();
        let (tx, rx) = mpsc::channel();
        par2_repair_job(par2_index, CancelToken::new(), move |res| {
            let _ = tx.send(res);
        });
        let repaired = rx.recv().unwrap().unwrap();
        assert!(repaired.verified_after_repair);
        assert_eq!(fs::read(&sample_file).unwrap(), b"sealbox-payload-12345");

        // 5. diagnose_7z_job
        let (tx, rx) = mpsc::channel();
        diagnose_7z_job(sample_file, move |res| {
            let _ = tx.send(res);
        });
        let diag = rx.recv().unwrap().unwrap();
        assert!(!diag.has_start_signature);

        // 6. password_recovery_impl with MockArchiveEngine
        let mock = MockArchiveEngine {
            summary: ArchiveSummary {
                format: ArchiveFormat::Zip,
                entry_count: 1,
                total_uncompressed_size: 8,
                total_packed_size: 8,
                has_encrypted_headers: false,
                has_encrypted_entries: true,
                is_solid: false,
            },
            entries: vec![ArchiveEntry {
                is_encrypted: true,
                ..make_entry(0, "secret.txt", 8, false)
            }],
            extract_files: Vec::new(),
            expected_password: Some("53cr3t".to_string()),
        };
        let recovery_req = PasswordRecoveryRequest {
            archive_path: sandbox.path().join("locked.zip"),
            config: RecoveryConfig::new(RecoveryStrategy::WordlistList {
                candidates: vec!["wrong".into(), "secret".into()],
                rules: vec![RuleTransform::AsIs, RuleTransform::LeetSpeak],
            }),
        };
        let outcome =
            password_recovery_impl(&mock, recovery_req, &CancelToken::new(), &|_| {}).unwrap();
        assert_eq!(
            outcome.found_password.as_ref().map(SecretPassword::expose),
            Some("53cr3t")
        );
        assert!(outcome.attempts >= 2);
    }

    #[test]
    fn vault_change_master_and_import_jobs_work_off_thread_without_leaking_secrets() {
        let sandbox = TestSandbox::new("vault-rekey-import");
        let vault_path = sandbox.path().join("rotate.sbvault");
        let old_master = SecretPassword::new("OldMaster#2026");
        let new_master = SecretPassword::new("NewMaster#2027");

        let vault = Arc::new(SqlitePasswordVault::open(&vault_path, &old_master).unwrap());

        // 1. Batch import from CSV off-thread.
        let csv_path = sandbox.path().join("passwords.csv");
        fs::write(
            &csv_path,
            "label,password,tags,priority\nalpha,SecretAlpha!1,work,5\nbeta,SecretBeta!2,home,0\ndup_alpha,SecretAlpha!1,work,1\n",
        )
        .unwrap();

        let (tx, rx) = mpsc::channel();
        vault_import_job(
            Arc::clone(&vault),
            VaultImportRequest {
                file_path: csv_path,
                format: VaultImportFormat::Auto,
                default_tag: None,
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let imported = rx.recv().unwrap().unwrap();
        assert_eq!(imported.report.detected_format, Some(VaultImportFormat::Csv));
        assert_eq!(imported.report.inserted, 2);
        assert_eq!(imported.report.deduplicated, 1);
        assert_eq!(imported.report.invalid_rows, 0);
        assert_eq!(imported.records.len(), 2);
        let debug_rep = format!("{:?}", imported.report);
        assert!(!debug_rep.contains("SecretAlpha!1"));
        assert!(!debug_rep.contains("SecretBeta!2"));

        // 2. Wrong current master password is rejected without mutating vault.
        let (tx, rx) = mpsc::channel();
        vault_change_master_job(
            Arc::clone(&vault),
            VaultChangeMasterRequest {
                current_master: SecretPassword::new("WrongMaster"),
                new_master: new_master.clone(),
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        let bad_res = rx.recv().unwrap();
        assert!(matches!(bad_res, Err(SealBoxError::InvalidPassword)));

        // 3. Valid master password rotation succeeds off-thread.
        let (tx, rx) = mpsc::channel();
        vault_change_master_job(
            Arc::clone(&vault),
            VaultChangeMasterRequest {
                current_master: old_master.clone(),
                new_master: new_master.clone(),
            },
            move |res| {
                let _ = tx.send(res);
            },
        );
        rx.recv().unwrap().unwrap();

        // Live handle and reopened handle both decrypt preserved entries under new master only.
        assert_eq!(vault.list_records().unwrap().len(), 2);
        drop(vault);
        assert!(matches!(
            SqlitePasswordVault::open(&vault_path, &old_master),
            Err(SealBoxError::InvalidPassword)
        ));
        let reopened = SqlitePasswordVault::open(&vault_path, &new_master).unwrap();
        assert_eq!(reopened.list_records().unwrap().len(), 2);
        assert!(
            reopened
                .find_record_by_secret(&SecretPassword::new("SecretAlpha!1"))
                .unwrap()
                .is_some()
        );
    }
}
