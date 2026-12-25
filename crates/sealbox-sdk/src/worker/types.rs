//! Typed request and result payloads for background worker jobs.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use sealbox_core::archive::{ArchiveEntry, ArchiveSummary, CompressOptions, ConflictPolicy};
use sealbox_core::encoding::CodepageId;
use sealbox_core::engine::NestedArchiveTemp;
use sealbox_core::filter::FilterOptions;
use sealbox_core::hash::{HashAlgorithm, ManifestVerifyItem};
use sealbox_core::par2::Par2CreateOptions;
use sealbox_core::password::{PasswordRecord, SecretPassword};
use sealbox_core::preview::{PreviewContent, PreviewLimits};
use sealbox_core::recovery::RecoveryConfig;
use sealbox_core::reproducible::ReproduciblePlanSummary;
use sealbox_core::sevenzip::SevenZipSession;
use sealbox_core::sfx::{SfxBuildReport, SfxFlavor};
use sealbox_core::smart_extract::SmartExtractMode;
use sealbox_core::sync::MergeStats;
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::vault_import::{VaultImportFormat, VaultImportReport};

/// Maximum uncompressed size (256 MiB) allowed for transparent double-layer `.tar.*` unwrapping
/// and nested archive opening into a [`SecureTempDir`](crate::SecureTempDir).
pub const NESTED_ARCHIVE_MAX_BYTES: u64 = 256 * 1024 * 1024;

// ============================================================================
// Request & Result Payloads
// ============================================================================

/// Fully opened archive payload delivered to the UI after [`open_archive_job`](super::open_archive_job) or
/// [`nested_open_job`](super::nested_open_job) completes.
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

/// Completion summary returned by [`extract_job`](super::extract_job).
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
    /// Only applies to ordinary compression. Privacy packing preserves the prepared order.
    pub high_speed_mode: bool,
    pub strip_metadata: bool,
    pub deterministic: bool,
    pub keyfile_path: Option<PathBuf>,
    pub sfx_flavor: Option<SfxFlavor>,
    pub sfx_stub_path: Option<PathBuf>,
    pub verify_sfx: bool,
}

/// Completion summary returned by [`compress_job`](super::compress_job).
#[derive(Debug, Clone)]
pub struct CompressResult {
    pub output_path: PathBuf,
    pub item_count: usize,
    pub compressible_count: usize,
    pub store_only_count: usize,
    pub total_output_bytes: u64,
    pub volume_count: usize,
    pub sfx_report: Option<SfxBuildReport>,
    pub repro_summary: Option<ReproduciblePlanSummary>,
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

/// Completion summary returned by [`update_job`](super::update_job).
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

/// Completion summary returned by [`test_archive_job`](super::test_archive_job).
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
    /// `decode_thumbnail_from_bytes`.
    pub thumbnail_max_size: Option<(u32, u32)>,
}

/// Decoded preview payload returned by [`preview_entry_job`](super::preview_entry_job).
#[derive(Debug, Clone)]
pub struct PreviewEntryResult {
    pub entry_index: u32,
    pub entry_path: String,
    pub content: PreviewContent,
}

/// Parameters for safely extracting and opening a nested archive entry in a [`SecureTempDir`](crate::SecureTempDir).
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

/// Result returned by [`verify_manifest_job`](super::verify_manifest_job).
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

/// Unlocked vault handle and active record list returned by [`vault_unlock_job`](super::vault_unlock_job).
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

/// Sync summary and optional refreshed record list returned by [`vault_sync_job`](super::vault_sync_job).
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

/// Result returned by [`vault_save_discovered_job`](super::vault_save_discovered_job).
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
/// [`vault_import_job`](super::vault_import_job).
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

/// Result returned by [`keygen_job`](super::keygen_job).
#[derive(Debug, Clone)]
pub struct KeygenResult {
    pub output_path: PathBuf,
    pub size_bytes: usize,
    /// Non-secret one-way domain-separated SHA-256 fingerprint (64 lowercase hex chars).
    pub fingerprint: String,
}
