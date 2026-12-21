use std::fs;
use std::path::{Path, PathBuf};

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressItem, CompressOptions,
        ConflictPolicy, ExtractOptions, OpenOptions, ProgressEvent, UpdateOperation,
    },
    security::{SecureTempDir, is_symlink_or_reparse, sanitize_archive_path},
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

impl ArchiveSource {
    /// Returns the human-readable path or display name identifying this archive source.
    pub fn label(&self) -> &str {
        #[allow(clippy::infallible_destructuring_match)]
        match self {
            Self::Path(path) => path.as_str(),
            #[cfg(unix)]
            Self::FileDescriptor { display_name, .. } => display_name.as_str(),
        }
    }
}

/// RAII handle for a nested archive (or single inner `.tar` stream) extracted safely to an OS
/// temporary directory via [`ArchiveEngine::extract`] so OS origin security tags
/// (Windows MotW `:Zone.Identifier` / macOS `com.apple.quarantine`) propagate transitively.
///
/// Move `temp_dir` (or this entire struct) onto a background thread before dropping when closing
/// a UI tab so `SecureTempDir`'s zero-overwrite shredding never blocks the UI thread.
#[derive(Debug)]
pub struct NestedArchiveTemp {
    pub temp_dir: SecureTempDir,
    pub extracted_archive_path: PathBuf,
    pub display_name: String,
}

/// Detects a two-layer compressed tar archive (e.g. `.tar.gz`, `.tar.zst`, `.tar.bz2`,
/// `.tar.xz`, `.tar.lz4`, `.tar.lz5`, `.tar.lizard`, `.tar.br`) whose outer single-stream
/// compressor wraps a single inner `.tar` file entry.
///
/// Returns `Some(entry.index)` when `summary.format` is one of the single-stream compressor
/// formats (`Gzip | Bzip2 | Xz | Zstd | Lz4 | Lz5 | Lizard | Brotli`) and `entries` contains
/// a single non-directory, non-symlink file whose filename ends with `.tar` (case-insensitive)
/// or whose stem before a single-stream compressor extension ends with `.tar`.
pub fn detect_single_inner_tar(summary: &ArchiveSummary, entries: &[ArchiveEntry]) -> Option<u32> {
    let is_single_stream = matches!(
        summary.format,
        ArchiveFormat::Gzip
            | ArchiveFormat::Bzip2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zstd
            | ArchiveFormat::Lz4
            | ArchiveFormat::Lz5
            | ArchiveFormat::Lizard
            | ArchiveFormat::Brotli
    );
    if !is_single_stream {
        return None;
    }

    let mut files = entries.iter().filter(|e| !e.is_dir);
    let entry = files.next()?;
    if files.next().is_some() || entry.is_symlink {
        return None;
    }

    if entry_name_implies_inner_tar(&entry.path) {
        Some(entry.index)
    } else {
        None
    }
}

/// Returns `true` if `path` has a standard nested archive extension suitable for direct
/// nested opening inside SealBox.
///
/// Uses an explicit allowlist (`.7z`, `.zip`, `.rar`, `.tar`, `.gz`, `.tgz`, `.bz2`,
/// `.tbz2`, `.xz`, `.txz`, `.zst`, `.tzst`, `.iso`, `.cab`, `.wim`) so ZIP-based document
/// or package formats (`.docx`, `.xlsx`, `.pptx`, `.apk`, `.jar`, `.epub`, etc.) are never
/// misclassified as nested archives.
pub fn is_nested_archive_entry(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path.ends_with('/') || path.ends_with('\\') {
        return false;
    }
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    ext.eq_ignore_ascii_case("7z")
        || ext.eq_ignore_ascii_case("zip")
        || ext.eq_ignore_ascii_case("rar")
        || ext.eq_ignore_ascii_case("tar")
        || ext.eq_ignore_ascii_case("gz")
        || ext.eq_ignore_ascii_case("tgz")
        || ext.eq_ignore_ascii_case("bz2")
        || ext.eq_ignore_ascii_case("tbz2")
        || ext.eq_ignore_ascii_case("xz")
        || ext.eq_ignore_ascii_case("txz")
        || ext.eq_ignore_ascii_case("zst")
        || ext.eq_ignore_ascii_case("tzst")
        || ext.eq_ignore_ascii_case("iso")
        || ext.eq_ignore_ascii_case("cab")
        || ext.eq_ignore_ascii_case("wim")
}

fn entry_name_implies_inner_tar(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path.ends_with('/') || path.ends_with('\\') {
        return false;
    }
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if ends_with_ascii_ignore_case(file_name, ".tar") && file_name.len() > 4 {
        return true;
    }
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    is_single_stream_compressor_ext(ext)
        && ends_with_ascii_ignore_case(stem, ".tar")
        && stem.len() > 4
}

fn ends_with_ascii_ignore_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn is_single_stream_compressor_ext(ext: &str) -> bool {
    ext.eq_ignore_ascii_case("gz")
        || ext.eq_ignore_ascii_case("gzip")
        || ext.eq_ignore_ascii_case("bz2")
        || ext.eq_ignore_ascii_case("bzip2")
        || ext.eq_ignore_ascii_case("xz")
        || ext.eq_ignore_ascii_case("zst")
        || ext.eq_ignore_ascii_case("zstd")
        || ext.eq_ignore_ascii_case("lz4")
        || ext.eq_ignore_ascii_case("lz5")
        || ext.eq_ignore_ascii_case("lizard")
        || ext.eq_ignore_ascii_case("br")
        || ext.eq_ignore_ascii_case("brotli")
}

fn noop_progress(_event: ProgressEvent) {}

fn resolve_extracted_nested_file(temp_dir: &Path, expected_leaf: &str) -> Result<PathBuf> {
    let expected_path = temp_dir.join(expected_leaf);
    if let Ok(meta) = fs::symlink_metadata(&expected_path) {
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(SealBoxError::UnsafePath(
                expected_path.display().to_string(),
            ));
        }
        return Ok(expected_path);
    }

    // Fallback for single-stream formats whose internal stream name differed from `entry.path`:
    // locate the sole extracted regular non-symlink file inside the fresh `SecureTempDir`.
    let mut found: Option<PathBuf> = None;
    for dir_entry in fs::read_dir(temp_dir)? {
        let dir_entry = dir_entry?;
        let path = dir_entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_symlink_or_reparse(&meta) {
            return Err(SealBoxError::UnsafePath(path.display().to_string()));
        }
        if meta.is_file() {
            if found.is_some() {
                return Err(SealBoxError::NotFound(format!(
                    "multiple files extracted while staging nested archive '{expected_leaf}'"
                )));
            }
            found = Some(path);
        }
    }

    found.ok_or_else(|| {
        SealBoxError::NotFound(format!(
            "nested archive entry '{expected_leaf}' was not materialized on disk"
        ))
    })
}

/// Format-agnostic archive backend trait.
///
/// Production builds implement this over `sealbox-7z-sys` (native 7-Zip / 7-Zip-zstd).
/// Tests can supply lightweight in-memory mocks without needing `7z.dll`/`7z.so`.
pub trait ArchiveEngine: Send + Sync {
    /// Inspect high-level archive metadata without extracting files.
    fn inspect(&self, source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary>;

    /// Inspect high-level archive metadata using extended [`OpenOptions`] (e.g. legacy code page).
    fn inspect_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
    ) -> Result<ArchiveSummary> {
        self.inspect(source, open_opts.password)
    }

    /// List archive entries for constructing the in-memory virtual tree.
    fn list_entries(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>>;

    /// List archive entries using extended [`OpenOptions`] (e.g. legacy code page).
    fn list_entries_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
    ) -> Result<Vec<ArchiveEntry>> {
        self.list_entries(source, open_opts.password)
    }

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

    /// Extract archive entries to disk using extended [`OpenOptions`] (e.g. legacy code page).
    fn extract_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        self.extract(source, open_opts.password, options, cancel, on_progress)
    }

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

    /// Safely extracts a single nested archive (or inner `.tar`) entry into a fresh
    /// [`SecureTempDir`] via [`ArchiveEngine::extract`] (`preserve_paths: false`), ensuring
    /// Windows MotW `:Zone.Identifier` and macOS `com.apple.quarantine` propagate transitively
    /// (`CVE-2025-0411` immunity) while enforcing `max_bytes`.
    fn extract_nested_entry_to_temp(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        entry: &ArchiveEntry,
        max_bytes: u64,
        cancel: &CancelToken,
    ) -> Result<NestedArchiveTemp> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        if entry.is_dir {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "cannot open directory entry '{}' as nested archive",
                entry.path
            )));
        }
        if entry.is_symlink {
            return Err(SealBoxError::UnsafePath(format!(
                "refusing to open symlink entry '{}' as nested archive",
                entry.path
            )));
        }
        if entry.size > max_bytes {
            return Err(SealBoxError::LimitExceeded(format!(
                "nested archive '{}' ({} bytes) exceeds max_bytes ({max_bytes})",
                entry.path, entry.size
            )));
        }

        let clean_rel = sanitize_archive_path(&entry.path)?;
        let display_name = clean_rel
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| SealBoxError::UnsafePath(entry.path.clone()))?
            .to_string();

        let temp_dir = SecureTempDir::with_prefix("nested")?;
        let output_dir = temp_dir
            .path()
            .to_str()
            .ok_or_else(|| SealBoxError::UnsafePath(temp_dir.path().display().to_string()))?
            .to_string();

        let options = ExtractOptions {
            output_dir,
            selected_indices: vec![entry.index],
            conflict_policy: ConflictPolicy::Overwrite,
            preserve_paths: false,
            threads: 0,
            max_total_uncompressed_bytes: Some(max_bytes),
            filter_junk: false,
        };

        self.extract(source, password, &options, cancel, &noop_progress)?;

        let extracted_archive_path = resolve_extracted_nested_file(temp_dir.path(), &display_name)?;
        Ok(NestedArchiveTemp {
            temp_dir,
            extracted_archive_path,
            display_name,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct RecordingMockEngine {
        recorded_options: Mutex<Option<ExtractOptions>>,
        file_name_to_write: String,
        payload: Vec<u8>,
    }

    impl RecordingMockEngine {
        fn new(file_name_to_write: &str, payload: &[u8]) -> Self {
            Self {
                recorded_options: Mutex::new(None),
                file_name_to_write: file_name_to_write.to_string(),
                payload: payload.to_vec(),
            }
        }
    }

    impl ArchiveEngine for RecordingMockEngine {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            _password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(false)
        }

        fn extract(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            options: &ExtractOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            *self.recorded_options.lock().unwrap() = Some(options.clone());
            let out_path = Path::new(&options.output_dir).join(&self.file_name_to_write);
            fs::write(out_path, &self.payload)?;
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
    }

    fn make_entry(
        index: u32,
        path: &str,
        size: u64,
        is_dir: bool,
        is_symlink: bool,
    ) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size: size,
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink,
        }
    }

    #[test]
    fn extract_nested_entry_to_temp_uses_extract_with_flatten_and_size_cap() {
        let mock = RecordingMockEngine::new("inner.zip", b"PK\x03\x04mock");
        let source = ArchiveSource::Path("outer.zip".to_string());
        assert_eq!(source.label(), "outer.zip");

        let entry = make_entry(7, "sub/dir/inner.zip", 10, false, false);
        let cancel = CancelToken::new();

        let nested = mock
            .extract_nested_entry_to_temp(&source, None, &entry, 1024, &cancel)
            .expect("nested extraction should succeed");

        assert_eq!(nested.display_name, "inner.zip");
        assert_eq!(
            nested.extracted_archive_path,
            nested.temp_dir.path().join("inner.zip")
        );
        assert_eq!(
            fs::read(&nested.extracted_archive_path).unwrap(),
            b"PK\x03\x04mock"
        );

        let recorded = mock
            .recorded_options
            .lock()
            .unwrap()
            .clone()
            .expect("extract must be invoked");
        assert_eq!(recorded.selected_indices, vec![7]);
        assert!(!recorded.preserve_paths);
        assert_eq!(recorded.max_total_uncompressed_bytes, Some(1024));
        assert_eq!(recorded.conflict_policy, ConflictPolicy::Overwrite);

        let staged_dir = nested.temp_dir.path().to_path_buf();
        assert!(staged_dir.is_dir());
        drop(nested);
        assert!(!staged_dir.exists());
    }

    #[test]
    fn extract_nested_entry_to_temp_rejects_unsafe_oversized_and_cancelled() {
        let mock = RecordingMockEngine::new("inner.zip", b"data");
        let source = ArchiveSource::Path("outer.zip".to_string());
        let cancel = CancelToken::new();

        let dir_entry = make_entry(0, "folder.zip/", 0, true, false);
        assert!(matches!(
            mock.extract_nested_entry_to_temp(&source, None, &dir_entry, 1024, &cancel),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        let sym_entry = make_entry(1, "link.zip", 16, false, true);
        assert!(matches!(
            mock.extract_nested_entry_to_temp(&source, None, &sym_entry, 1024, &cancel),
            Err(SealBoxError::UnsafePath(_))
        ));

        let traversal_entry = make_entry(2, "../escape.zip", 16, false, false);
        assert!(matches!(
            mock.extract_nested_entry_to_temp(&source, None, &traversal_entry, 1024, &cancel),
            Err(SealBoxError::UnsafePath(_))
        ));

        let huge_entry = make_entry(3, "bomb.zip", 2048, false, false);
        assert!(matches!(
            mock.extract_nested_entry_to_temp(&source, None, &huge_entry, 1024, &cancel),
            Err(SealBoxError::LimitExceeded(_))
        ));

        let cancelled = CancelToken::new();
        cancelled.cancel();
        let ok_entry = make_entry(4, "ok.zip", 16, false, false);
        assert!(matches!(
            mock.extract_nested_entry_to_temp(&source, None, &ok_entry, 1024, &cancelled),
            Err(SealBoxError::Cancelled)
        ));

        assert!(mock.recorded_options.lock().unwrap().is_none());
    }
}
