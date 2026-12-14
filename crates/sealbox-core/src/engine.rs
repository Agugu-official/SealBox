use std::path::Path;

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveSummary, CancelToken, CompressItem, CompressOptions, ExtractOptions,
        ProgressEvent, UpdateOperation,
    },
};

/// Source abstraction allowing desktop path access and Android SAF raw file descriptor (`fd`) pass-through.
#[derive(Debug, Clone)]
pub enum ArchiveSource {
    Path(String),
    #[cfg(unix)]
    FileDescriptor {
        fd: i32,
        display_name: String,
    },
}

/// Format-agnostic archive backend trait.
///
/// Production builds implement this over `sealbox-7z-sys` (native 7-Zip / 7-Zip-zstd).
/// Tests can supply lightweight in-memory mocks without needing `7z.dll`/`7z.so`.
pub trait ArchiveEngine: Send + Sync {
    /// Inspect high-level archive metadata without extracting files.
    fn inspect(&self, source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary>;

    /// List archive entries for constructing the in-memory virtual tree.
    fn list_entries(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>>;

    /// Fast in-memory password test (header-only or single smallest entry, zero disk writes).
    fn test_password(
        &self,
        source: &ArchiveSource,
        password: &str,
        target_entry_index: Option<u32>,
        cancel: &CancelToken,
    ) -> Result<bool>;

    /// Extract archive entries to disk with progress reporting and cooperative cancellation.
    fn extract(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()>;

    /// Create a new archive on disk with progress reporting and cooperative cancellation.
    fn compress(
        &self,
        output_archive: &Path,
        items: &[CompressItem],
        options: &CompressOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()>;

    /// Retrieve archive-level UTF-8 comment, if present.
    fn get_comment(
        &self,
        _source: &ArchiveSource,
        _password: Option<&str>,
    ) -> Result<Option<String>> {
        Err(SealBoxError::UnsupportedFormat(
            "get_comment is not supported by this engine".into(),
        ))
    }

    /// Stream a single archive entry into memory with zero disk writes and an optional byte cap (`max_bytes > 0`).
    fn extract_entry_to_mem(
        &self,
        _source: &ArchiveSource,
        _password: Option<&str>,
        _entry_index: u32,
        _max_bytes: u64,
        _cancel: &CancelToken,
    ) -> Result<Vec<u8>> {
        Err(SealBoxError::UnsupportedFormat(
            "extract_entry_to_mem is not supported by this engine".into(),
        ))
    }

    /// Verify full archive integrity (CRC / MAC / stream decompression) with zero disk writes.
    fn test_archive(
        &self,
        _source: &ArchiveSource,
        _password: Option<&str>,
        _threads: u32,
        _cancel: &CancelToken,
        _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        Err(SealBoxError::UnsupportedFormat(
            "test_archive is not supported by this engine".into(),
        ))
    }

    /// Incrementally update an existing archive (keep, rename, add, and delete by omission).
    #[allow(clippy::too_many_arguments)]
    fn update_archive(
        &self,
        _existing_archive: &Path,
        _output_archive: &Path,
        _existing_password: Option<&str>,
        _ops: &[UpdateOperation],
        _options: &CompressOptions,
        _cancel: &CancelToken,
        _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        Err(SealBoxError::UnsupportedFormat(
            "update_archive is not supported by this engine".into(),
        ))
    }
}
