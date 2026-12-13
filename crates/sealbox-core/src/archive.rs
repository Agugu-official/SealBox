use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    SevenZip,
    Zip,
    Rar,
    Rar5,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Iso,
    Cab,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub index: u32,
    /// Normalized UTF-8 path using `/` separators.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub crc32: Option<u32>,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub format: ArchiveFormat,
    pub entry_count: u32,
    pub total_uncompressed_size: u64,
    pub total_packed_size: u64,
    pub has_encrypted_headers: bool,
    pub has_encrypted_entries: bool,
    pub is_solid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Ask,
    Overwrite,
    Skip,
    AutoRename,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractOptions {
    pub output_dir: String,
    /// Empty means extract all entries.
    pub selected_indices: Vec<u32>,
    pub conflict_policy: ConflictPolicy,
    pub preserve_paths: bool,
    pub threads: u32,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            output_dir: String::new(),
            selected_indices: Vec::new(),
            conflict_policy: ConflictPolicy::Ask,
            preserve_paths: true,
            threads: 0, // 0 = auto
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub current_entry: String,
}

/// Cooperative cancellation token shared across UI, scheduler, and native C++ engine callbacks.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}
