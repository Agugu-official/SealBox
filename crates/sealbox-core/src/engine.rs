use std::path::Path;

use crate::{
    Result,
    archive::{
        ArchiveEntry, ArchiveSummary, CancelToken, CompressItem, CompressOptions, ExtractOptions,
        ProgressEvent,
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
/// Production builds implement this over `sealbox-7z-sys` (native 7-Zip / bit7z).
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
}
