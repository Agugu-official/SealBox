use sealbox_core::{
    archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, ConflictPolicy, ExtractOptions, ProgressEvent,
    },
    encoding::CodepageId,
    hash::{FileHashReport, HashAlgorithm, HashDigest},
    password::{PasswordRecord, SecretPassword},
    preview::{DecodedImage, HexLine, HexPreview, PreviewContent, PreviewKind, PreviewLimits, TextPreview},
    security::ZipBombPolicy,
    smart_extract::{SmartExtractMode, SmartExtractPlan, SmartExtractPolicy},
    sync::{MergeStats, WebDavSyncConfig},
    tree::{DirTreeEntry, SortColumn, SortOrder, TreeNode},
};

use crate::error::FfiError;

/// Best-effort volatile byte wipe for temporary secret material crossing the FFI boundary.
pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8` inside `buf`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Encodes arbitrary binary key material (e.g. Android Keystore unwrapped bytes) into a
/// lowercase hex [`SecretPassword`] and immediately wipes the caller-owned byte buffer.
pub(crate) fn encode_secret_bytes_as_hex(
    mut key_bytes: Vec<u8>,
) -> Result<SecretPassword, FfiError> {
    if key_bytes.is_empty() {
        return Err(FfiError::Vault {
            message: "master key bytes must not be empty".to_string(),
        });
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(key_bytes.len().saturating_mul(2));
    for &byte in &key_bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    wipe_bytes(&mut key_bytes);
    Ok(SecretPassword::new(encoded))
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDirItem {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub packed_bytes: u64,
    pub is_encrypted: bool,
    pub entry_index: Option<u32>,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_symlink: bool,
}

impl From<&TreeNode> for FfiDirItem {
    fn from(node: &TreeNode) -> Self {
        Self {
            name: node.name.clone(),
            full_path: node.full_path.clone(),
            is_dir: node.is_dir,
            size_bytes: node.size,
            packed_bytes: node.packed_size,
            is_encrypted: node.is_encrypted,
            entry_index: node.entry_index,
            modified_unix_secs: node.modified_unix_secs,
            crc32: node.crc32,
            is_symlink: node.is_symlink,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDirSidebarEntry {
    pub path: String,
    pub name: String,
    pub depth: u32,
    pub child_count: u64,
}

impl From<DirTreeEntry> for FfiDirSidebarEntry {
    fn from(entry: DirTreeEntry) -> Self {
        Self {
            path: entry.path,
            name: entry.name,
            depth: u32::try_from(entry.depth).unwrap_or(u32::MAX),
            child_count: entry.child_count as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBreadcrumb {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSortColumn {
    Name,
    Size,
    PackedSize,
    Ratio,
    Modified,
    Crc,
}

impl From<FfiSortColumn> for SortColumn {
    fn from(value: FfiSortColumn) -> Self {
        match value {
            FfiSortColumn::Name => Self::Name,
            FfiSortColumn::Size => Self::Size,
            FfiSortColumn::PackedSize => Self::PackedSize,
            FfiSortColumn::Ratio => Self::Ratio,
            FfiSortColumn::Modified => Self::Modified,
            FfiSortColumn::Crc => Self::Crc,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSortOrder {
    Asc,
    Desc,
}

impl From<FfiSortOrder> for SortOrder {
    fn from(value: FfiSortOrder) -> Self {
        match value {
            FfiSortOrder::Asc => Self::Asc,
            FfiSortOrder::Desc => Self::Desc,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCodepage {
    Auto,
    Utf8,
    Gbk,
    Big5,
    ShiftJis,
    EucKr,
    Windows1251,
    Cp866,
    Windows1252,
}

impl From<FfiCodepage> for CodepageId {
    fn from(value: FfiCodepage) -> Self {
        match value {
            FfiCodepage::Auto => Self::Auto,
            FfiCodepage::Utf8 => Self::Utf8,
            FfiCodepage::Gbk => Self::Gbk,
            FfiCodepage::Big5 => Self::Big5,
            FfiCodepage::ShiftJis => Self::ShiftJis,
            FfiCodepage::EucKr => Self::EucKr,
            FfiCodepage::Windows1251 => Self::Windows1251,
            FfiCodepage::Cp866 => Self::Cp866,
            FfiCodepage::Windows1252 => Self::Windows1252,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiArchiveEntry {
    pub index: u32,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_encrypted: bool,
    pub is_symlink: bool,
}

impl From<FfiArchiveEntry> for ArchiveEntry {
    fn from(entry: FfiArchiveEntry) -> Self {
        Self {
            index: entry.index,
            path: entry.path,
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

impl From<&ArchiveEntry> for FfiArchiveEntry {
    fn from(entry: &ArchiveEntry) -> Self {
        Self {
            index: entry.index,
            path: entry.path.clone(),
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

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiArchiveSummary {
    pub format_name: String,
    pub entry_count: u32,
    pub total_uncompressed_size: u64,
    pub total_packed_size: u64,
    pub has_encrypted_headers: bool,
    pub has_encrypted_entries: bool,
    pub is_solid: bool,
}

impl From<&ArchiveSummary> for FfiArchiveSummary {
    fn from(summary: &ArchiveSummary) -> Self {
        let format_name = match &summary.format {
            ArchiveFormat::Rar => "rar".to_string(),
            ArchiveFormat::Rar5 => "rar5".to_string(),
            ArchiveFormat::Iso => "iso".to_string(),
            ArchiveFormat::Cab => "cab".to_string(),
            ArchiveFormat::Unknown => "unknown".to_string(),
            other => other.to_7z_name().unwrap_or("unknown").to_string(),
        };
        Self {
            format_name,
            entry_count: summary.entry_count,
            total_uncompressed_size: summary.total_uncompressed_size,
            total_packed_size: summary.total_packed_size,
            has_encrypted_headers: summary.has_encrypted_headers,
            has_encrypted_entries: summary.has_encrypted_entries,
            is_solid: summary.is_solid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConflictPolicy {
    Ask,
    Overwrite,
    Skip,
    AutoRename,
    OverwriteOlder,
}

impl From<FfiConflictPolicy> for ConflictPolicy {
    fn from(value: FfiConflictPolicy) -> Self {
        match value {
            FfiConflictPolicy::Ask => Self::Ask,
            FfiConflictPolicy::Overwrite => Self::Overwrite,
            FfiConflictPolicy::Skip => Self::Skip,
            FfiConflictPolicy::AutoRename => Self::AutoRename,
            FfiConflictPolicy::OverwriteOlder => Self::OverwriteOlder,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExtractOptions {
    pub output_dir: String,
    pub selected_indices: Vec<u32>,
    pub conflict_policy: FfiConflictPolicy,
    pub preserve_paths: bool,
    pub threads: u32,
    pub max_total_uncompressed_bytes: Option<u64>,
    pub filter_junk: bool,
}

impl FfiExtractOptions {
    /// Validates FFI extraction options and applies safe Zip-Bomb defaults.
    ///
    /// - Rejects empty `output_dir`.
    /// - Rejects interactive-only [`FfiConflictPolicy::Ask`] (which would otherwise degrade to
    ///   overwrite in headless C++ extraction).
    /// - Defaults `None` byte cap to [`ZipBombPolicy::default`] (16 GiB) and rejects `Some(0)`
    ///   so callers cannot accidentally disable Zip-Bomb protection.
    pub(crate) fn into_validated_core_options(self) -> Result<ExtractOptions, FfiError> {
        if self.output_dir.trim().is_empty() {
            return Err(FfiError::Io {
                message: "output_dir must not be empty".to_string(),
            });
        }
        if self.conflict_policy == FfiConflictPolicy::Ask {
            return Err(FfiError::UnsupportedFormat {
                message: "FfiConflictPolicy::Ask is interactive-only; prompt in UI and pass Overwrite, Skip, AutoRename, or OverwriteOlder".to_string(),
            });
        }
        let max_bytes = match self.max_total_uncompressed_bytes {
            Some(0) => {
                return Err(FfiError::LimitExceeded {
                    message: "max_total_uncompressed_bytes must be > 0 (pass None for the default 16 GiB Zip-Bomb cap)".to_string(),
                });
            }
            Some(cap) => cap,
            None => ZipBombPolicy::default().max_total_uncompressed_bytes,
        };
        Ok(ExtractOptions {
            output_dir: self.output_dir,
            selected_indices: self.selected_indices,
            conflict_policy: self.conflict_policy.into(),
            preserve_paths: self.preserve_paths,
            threads: self.threads,
            max_total_uncompressed_bytes: Some(max_bytes),
            filter_junk: self.filter_junk,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiProgressEvent {
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub current_entry: String,
}

impl From<ProgressEvent> for FfiProgressEvent {
    fn from(event: ProgressEvent) -> Self {
        Self {
            completed_bytes: event.completed_bytes,
            total_bytes: event.total_bytes,
            current_entry: event.current_entry,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSmartExtractMode {
    ExtractFlat,
    CreateArchiveSubdir { subdir: String },
    ExtractAndStripTopDir { top_dir: String },
}

impl From<SmartExtractMode> for FfiSmartExtractMode {
    fn from(mode: SmartExtractMode) -> Self {
        match mode {
            SmartExtractMode::ExtractFlat => Self::ExtractFlat,
            SmartExtractMode::CreateArchiveSubdir(subdir) => Self::CreateArchiveSubdir { subdir },
            SmartExtractMode::ExtractAndStripTopDir { top_dir } => {
                Self::ExtractAndStripTopDir { top_dir }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartExtractPolicy {
    pub strip_single_redundant_dir: bool,
    pub strip_matching_stem_only: bool,
    pub fallback_folder_name: String,
}

impl From<SmartExtractPolicy> for FfiSmartExtractPolicy {
    fn from(policy: SmartExtractPolicy) -> Self {
        Self {
            strip_single_redundant_dir: policy.strip_single_redundant_dir,
            strip_matching_stem_only: policy.strip_matching_stem_only,
            fallback_folder_name: policy.fallback_folder_name,
        }
    }
}

impl From<FfiSmartExtractPolicy> for SmartExtractPolicy {
    fn from(policy: FfiSmartExtractPolicy) -> Self {
        Self {
            strip_single_redundant_dir: policy.strip_single_redundant_dir,
            strip_matching_stem_only: policy.strip_matching_stem_only,
            fallback_folder_name: policy.fallback_folder_name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSmartExtractPlan {
    pub mode: FfiSmartExtractMode,
    pub effective_output_dir: String,
    pub strip_prefix: Option<String>,
    pub root_item_count: u64,
    pub single_root_name: Option<String>,
}

impl From<SmartExtractPlan> for FfiSmartExtractPlan {
    fn from(plan: SmartExtractPlan) -> Self {
        Self {
            mode: plan.mode.into(),
            effective_output_dir: plan.effective_output_dir.to_string_lossy().into_owned(),
            strip_prefix: plan.strip_prefix,
            root_item_count: plan.root_item_count as u64,
            single_root_name: plan.single_root_name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPreviewLimits {
    pub max_image_compressed_bytes: u64,
    pub max_image_dimension: u32,
    pub max_decoded_pixels: u64,
    pub max_text_bytes: u64,
    pub max_hex_bytes: u64,
}

impl From<PreviewLimits> for FfiPreviewLimits {
    fn from(limits: PreviewLimits) -> Self {
        Self {
            max_image_compressed_bytes: limits.max_image_compressed_bytes,
            max_image_dimension: limits.max_image_dimension,
            max_decoded_pixels: limits.max_decoded_pixels,
            max_text_bytes: limits.max_text_bytes,
            max_hex_bytes: limits.max_hex_bytes as u64,
        }
    }
}

impl From<FfiPreviewLimits> for PreviewLimits {
    fn from(limits: FfiPreviewLimits) -> Self {
        Self {
            max_image_compressed_bytes: limits.max_image_compressed_bytes,
            max_image_dimension: limits.max_image_dimension,
            max_decoded_pixels: limits.max_decoded_pixels,
            max_text_bytes: limits.max_text_bytes,
            max_hex_bytes: usize::try_from(limits.max_hex_bytes).unwrap_or(usize::MAX),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPreviewKind {
    Image,
    Text,
    Hex,
    ExternalOnly,
}

impl From<PreviewKind> for FfiPreviewKind {
    fn from(kind: PreviewKind) -> Self {
        match kind {
            PreviewKind::Image => Self::Image,
            PreviewKind::Text => Self::Text,
            PreviewKind::Hex => Self::Hex,
            PreviewKind::ExternalOnly => Self::ExternalOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDecodedImage {
    pub width: u32,
    pub height: u32,
    pub rgba8: Vec<u8>,
    pub format_name: String,
    pub original_width: u32,
    pub original_height: u32,
}

impl From<DecodedImage> for FfiDecodedImage {
    fn from(img: DecodedImage) -> Self {
        Self {
            width: img.width,
            height: img.height,
            rgba8: img.rgba8,
            format_name: img.format_name,
            original_width: img.original_width,
            original_height: img.original_height,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTextPreview {
    pub content: String,
    pub encoding_used: String,
    pub truncated: bool,
    pub line_count: u64,
    pub is_binary_like: bool,
}

impl From<TextPreview> for FfiTextPreview {
    fn from(text: TextPreview) -> Self {
        Self {
            content: text.content,
            encoding_used: text.encoding_used,
            truncated: text.truncated,
            line_count: text.line_count as u64,
            is_binary_like: text.is_binary_like,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHexLine {
    pub offset: u64,
    pub hex: String,
    pub ascii: String,
}

impl From<HexLine> for FfiHexLine {
    fn from(line: HexLine) -> Self {
        Self {
            offset: line.offset,
            hex: line.hex,
            ascii: line.ascii,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHexPreview {
    pub lines: Vec<FfiHexLine>,
    pub total_bytes_previewed: u64,
    pub truncated: bool,
}

impl From<HexPreview> for FfiHexPreview {
    fn from(hex: HexPreview) -> Self {
        Self {
            lines: hex.lines.into_iter().map(Into::into).collect(),
            total_bytes_previewed: hex.total_bytes_previewed as u64,
            truncated: hex.truncated,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPreviewContent {
    Image { image: FfiDecodedImage },
    Text { text: FfiTextPreview },
    Hex { hex: FfiHexPreview },
    ExternalOnly { extension: String, size: u64 },
}

impl From<PreviewContent> for FfiPreviewContent {
    fn from(content: PreviewContent) -> Self {
        match content {
            PreviewContent::Image(image) => Self::Image {
                image: image.into(),
            },
            PreviewContent::Text(text) => Self::Text { text: text.into() },
            PreviewContent::Hex(hex) => Self::Hex { hex: hex.into() },
            PreviewContent::ExternalOnly { extension, size } => {
                Self::ExternalOnly { extension, size }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasswordRecord {
    pub id: i64,
    pub label: String,
    pub tags: Vec<String>,
    pub manual_priority: i32,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_success_unix: Option<i64>,
}

impl From<PasswordRecord> for FfiPasswordRecord {
    fn from(rec: PasswordRecord) -> Self {
        Self {
            id: rec.id,
            label: rec.label,
            tags: rec.tags,
            manual_priority: rec.manual_priority,
            success_count: rec.success_count,
            failure_count: rec.failure_count,
            last_success_unix: rec.last_success_unix,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiSavedPasswordResult {
    pub record_id: i64,
    pub inserted: bool,
}

/// Outcome of vault-backed concurrent password probing.
///
/// Intentionally omits any plaintext password so matched secrets stay inside Rust memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiProbeOutcome {
    pub matched: bool,
    pub matched_record_id: Option<i64>,
    pub attempts: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiMergeStats {
    pub inserted: u64,
    pub updated_local: u64,
    pub updated_remote: u64,
    pub unchanged: u64,
    pub tombstones_applied: u64,
}

impl From<MergeStats> for FfiMergeStats {
    fn from(stats: MergeStats) -> Self {
        Self {
            inserted: stats.inserted as u64,
            updated_local: stats.updated_local as u64,
            updated_remote: stats.updated_remote as u64,
            unchanged: stats.unchanged as u64,
            tombstones_applied: stats.tombstones_applied as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiWebDavSyncConfig {
    pub endpoint_url: String,
    pub username: String,
    pub remote_path: String,
}

impl From<FfiWebDavSyncConfig> for WebDavSyncConfig {
    fn from(cfg: FfiWebDavSyncConfig) -> Self {
        Self {
            endpoint_url: cfg.endpoint_url,
            username: cfg.username,
            remote_path: cfg.remote_path,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHashAlgorithm {
    Crc32,
    Crc64Ecma,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake2b256,
    Blake2b512,
    Blake3,
}

impl From<FfiHashAlgorithm> for HashAlgorithm {
    fn from(algo: FfiHashAlgorithm) -> Self {
        match algo {
            FfiHashAlgorithm::Crc32 => Self::Crc32,
            FfiHashAlgorithm::Crc64Ecma => Self::Crc64Ecma,
            FfiHashAlgorithm::Md5 => Self::Md5,
            FfiHashAlgorithm::Sha1 => Self::Sha1,
            FfiHashAlgorithm::Sha256 => Self::Sha256,
            FfiHashAlgorithm::Sha512 => Self::Sha512,
            FfiHashAlgorithm::Blake2b256 => Self::Blake2b256,
            FfiHashAlgorithm::Blake2b512 => Self::Blake2b512,
            FfiHashAlgorithm::Blake3 => Self::Blake3,
        }
    }
}

impl From<HashAlgorithm> for FfiHashAlgorithm {
    fn from(algo: HashAlgorithm) -> Self {
        match algo {
            HashAlgorithm::Crc32 => Self::Crc32,
            HashAlgorithm::Crc64Ecma => Self::Crc64Ecma,
            HashAlgorithm::Md5 => Self::Md5,
            HashAlgorithm::Sha1 => Self::Sha1,
            HashAlgorithm::Sha256 => Self::Sha256,
            HashAlgorithm::Sha512 => Self::Sha512,
            HashAlgorithm::Blake2b256 => Self::Blake2b256,
            HashAlgorithm::Blake2b512 => Self::Blake2b512,
            HashAlgorithm::Blake3 => Self::Blake3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiHashDigest {
    pub algorithm: FfiHashAlgorithm,
    pub hex: String,
}

impl From<HashDigest> for FfiHashDigest {
    fn from(digest: HashDigest) -> Self {
        Self {
            algorithm: digest.algorithm.into(),
            hex: digest.hex,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFileHashReport {
    pub path: Option<String>,
    pub bytes_hashed: u64,
    pub digests: Vec<FfiHashDigest>,
}

impl From<FileHashReport> for FfiFileHashReport {
    fn from(report: FileHashReport) -> Self {
        Self {
            path: report.path.map(|p| p.to_string_lossy().into_owned()),
            bytes_hashed: report.bytes_hashed,
            digests: report.digests.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiKeyfileDerivation {
    pub keyfile_fingerprint: String,
    pub scheme: String,
}
