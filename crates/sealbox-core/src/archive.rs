use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    Brotli,
    Lz4,
    Lz5,
    Lizard,
    Iso,
    Cab,
    Other(String),
    Unknown,
}

impl ArchiveFormat {
    pub fn from_7z_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "7z" => Self::SevenZip,
            "zip" => Self::Zip,
            "rar" => Self::Rar,
            "rar5" => Self::Rar5,
            "tar" => Self::Tar,
            "gzip" | "gz" => Self::Gzip,
            "bzip2" | "bz2" => Self::Bzip2,
            "xz" => Self::Xz,
            "zstd" | "zst" => Self::Zstd,
            "brotli" | "br" => Self::Brotli,
            "lz4" => Self::Lz4,
            "lz5" => Self::Lz5,
            "lizard" => Self::Lizard,
            "iso" => Self::Iso,
            "cab" => Self::Cab,
            "" => Self::Unknown,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn to_7z_name(&self) -> Option<&str> {
        match self {
            Self::SevenZip => Some("7z"),
            Self::Zip => Some("zip"),
            Self::Tar => Some("tar"),
            Self::Gzip => Some("gzip"),
            Self::Bzip2 => Some("bzip2"),
            Self::Xz => Some("xz"),
            Self::Zstd => Some("zstd"),
            Self::Brotli => Some("brotli"),
            Self::Lz4 => Some("lz4"),
            Self::Lz5 => Some("lz5"),
            Self::Lizard => Some("lizard"),
            Self::Other(s) if !s.is_empty() => Some(s.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CompressionMethod {
    #[default]
    Default,
    Store,
    Lzma2,
    FastLzma2,
    Deflate,
    Zstd,
    Brotli,
    Lz4,
    Lz5,
    Lizard,
    Custom(String),
}

impl CompressionMethod {
    pub fn to_7z_method(&self, format: &ArchiveFormat) -> Option<&str> {
        match self {
            Self::Default => None,
            Self::Store => match format {
                ArchiveFormat::Zip => Some("Store"),
                _ => Some("Copy"),
            },
            Self::Lzma2 => Some("LZMA2"),
            Self::FastLzma2 => Some("FLZMA2"),
            Self::Deflate => Some("Deflate"),
            Self::Zstd => match format {
                ArchiveFormat::Zip => Some("ZSTD"),
                _ => Some("zstd"),
            },
            Self::Brotli => Some("brotli"),
            Self::Lz4 => Some("lz4"),
            Self::Lz5 => Some("lz5"),
            Self::Lizard => Some("lizard"),
            Self::Custom(s) if !s.is_empty() => Some(s.as_str()),
            Self::Custom(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressItem {
    pub source_path: std::path::PathBuf,
    /// Relative path stored inside the archive using `/` separators.
    pub archive_path: String,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct CompressOptions {
    pub format: ArchiveFormat,
    pub method: CompressionMethod,
    pub level: Option<u32>,
    pub threads: u32,
    pub password: Option<String>,
    pub encrypt_headers: bool,
    pub solid: bool,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Default,
            level: Some(5),
            threads: 0,
            password: None,
            encrypt_headers: true,
            solid: true,
        }
    }
}

/// Recursively collects filesystem files & directories into normalized `CompressItem` entries.
pub fn collect_compress_items(inputs: &[std::path::PathBuf]) -> crate::Result<Vec<CompressItem>> {
    use std::time::UNIX_EPOCH;

    fn push_recursive(
        disk_path: &std::path::Path,
        rel_prefix: &str,
        out: &mut Vec<CompressItem>,
    ) -> crate::Result<()> {
        let meta = std::fs::metadata(disk_path)?;
        let modified_unix_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        if meta.is_dir() {
            out.push(CompressItem {
                source_path: disk_path.to_path_buf(),
                archive_path: rel_prefix.to_string(),
                size: 0,
                modified_unix_secs,
                is_dir: true,
            });
            let mut entries: Vec<_> = std::fs::read_dir(disk_path)?
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = format!("{rel_prefix}/{name}");
                push_recursive(&entry.path(), &child_rel, out)?;
            }
        } else {
            out.push(CompressItem {
                source_path: disk_path.to_path_buf(),
                archive_path: rel_prefix.to_string(),
                size: meta.len(),
                modified_unix_secs,
                is_dir: false,
            });
        }
        Ok(())
    }

    let mut items = Vec::new();
    for input in inputs {
        if !input.exists() {
            return Err(crate::SealBoxError::NotFound(input.display().to_string()));
        }
        let base_name = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| crate::SealBoxError::UnsafePath(input.display().to_string()))?;
        push_recursive(input, &base_name, &mut items)?;
    }
    Ok(items)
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
