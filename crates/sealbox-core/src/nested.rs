//! Transparent double-layer `.tar.*` inspection and one-step extraction.
//!
//! Single-stream compressed tarballs (`.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tar.zst`, `.tar.lz4`,
//! `.tar.lz5`, `.tar.br`, `.tar.lizard`, `.tgz`, `.txz`, `.tbz2`, `.tzst`, etc.) appear to 7-Zip
//! as an outer single-stream archive containing a single `.tar` entry. This module detects that
//! layout, stages the inner `.tar` into a [`crate::security::SecureTempDir`] via
//! [`ArchiveEngine::extract_nested_entry_to_temp`] (preserving OS origin tags / MotW and
//! guaranteeing RAII zero-overwrite cleanup on drop), and exposes the inner `.tar` contents
//! transparently to callers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, ExtractOptions, ProgressEvent,
    },
    engine::{ArchiveEngine, ArchiveSource, detect_single_inner_tar},
    filter::is_junk_entry,
    security::DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
    smart_extract::{SmartExtractPolicy, plan_smart_extract},
};

/// Result of transparently inspecting and listing an archive (unwrapping double-layer `.tar.*`).
#[derive(Debug, Clone)]
pub struct TransparentInspect {
    /// Format of the outer archive container (e.g. `ArchiveFormat::Gzip` for `.tar.gz`).
    pub outer_format: ArchiveFormat,
    /// `true` when an outer single-stream compressor wrapped a single inner `.tar` that was
    /// transparently unwrapped.
    pub is_nested_tar: bool,
    /// Effective archive summary (inner `.tar` summary when `is_nested_tar == true`).
    pub summary: ArchiveSummary,
    /// Effective archive entries (inner `.tar` entries when `is_nested_tar == true`).
    pub entries: Vec<ArchiveEntry>,
}

fn is_single_stream_format(format: &ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::Gzip
            | ArchiveFormat::Bzip2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zstd
            | ArchiveFormat::Brotli
            | ArchiveFormat::Lz4
            | ArchiveFormat::Lz5
            | ArchiveFormat::Lizard
    )
}

fn archive_filename_implies_tar_stream(archive_filename: &str) -> bool {
    let file_name = archive_filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(archive_filename);
    let Some((before_ext, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if before_ext.is_empty() || ext.is_empty() {
        return false;
    }

    if matches!(
        ext.to_ascii_lowercase().as_str(),
        "tgz" | "txz" | "tbz" | "tbz2" | "tzst" | "tzstd" | "tlz" | "tlz4" | "tlz5" | "tbr"
    ) {
        return true;
    }

    let is_stream_ext = matches!(
        ext.to_ascii_lowercase().as_str(),
        "gz" | "gzip"
            | "bz2"
            | "bzip2"
            | "xz"
            | "zst"
            | "zstd"
            | "br"
            | "brotli"
            | "lz4"
            | "lz5"
            | "lizard"
    );
    if !is_stream_ext {
        return false;
    }

    before_ext
        .rsplit_once('.')
        .is_some_and(|(stem, tar_ext)| !stem.is_empty() && tar_ext.eq_ignore_ascii_case("tar"))
}

/// Returns `true` when an archive is a two-layer compressed tar archive whose outer single-stream
/// compressor wraps a single non-directory, non-symlink `.tar` stream.
pub fn is_double_layer_tar(
    archive_filename: &str,
    summary: &ArchiveSummary,
    entries: &[ArchiveEntry],
) -> bool {
    if !is_single_stream_format(&summary.format) || entries.len() != 1 {
        return false;
    }
    let only = &entries[0];
    if only.is_dir || only.is_symlink {
        return false;
    }

    detect_single_inner_tar(summary, entries).is_some()
        || archive_filename_implies_tar_stream(archive_filename)
}

/// Inspects and lists an archive, transparently unwrapping a double-layer `.tar.*` archive into
/// a secure RAII temporary directory when detected.
pub fn inspect_and_list_transparent<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    password: Option<&str>,
) -> Result<TransparentInspect> {
    let outer_summary = engine.inspect(source, password)?;
    let outer_entries = engine.list_entries(source, password)?;

    if !is_double_layer_tar(source.label(), &outer_summary, &outer_entries) {
        return Ok(TransparentInspect {
            outer_format: outer_summary.format.clone(),
            is_nested_tar: false,
            summary: outer_summary,
            entries: outer_entries,
        });
    }

    let cancel = CancelToken::new();
    let staged = engine.extract_nested_entry_to_temp(
        source,
        password,
        &outer_entries[0],
        DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
        &cancel,
    )?;

    let inner_source =
        ArchiveSource::Path(staged.extracted_archive_path.to_string_lossy().into_owned());
    let inner_summary = engine.inspect(&inner_source, None)?;
    let inner_entries = engine.list_entries(&inner_source, None)?;

    // `staged` drops here, zero-shredding and removing its `SecureTempDir`.
    Ok(TransparentInspect {
        outer_format: outer_summary.format,
        is_nested_tar: true,
        summary: inner_summary,
        entries: inner_entries,
    })
}

/// Applies junk-entry filtering to `options.selected_indices` for a given entry list.
///
/// Returns `None` when filtering leaves zero entries to extract (so callers do not accidentally
/// pass an empty `selected_indices`, which means "extract all" in [`ExtractOptions`]).
pub(crate) fn apply_junk_filter_to_options(
    entries: &[ArchiveEntry],
    options: &ExtractOptions,
    filter_junk: bool,
) -> Option<ExtractOptions> {
    let effective_filter_junk = filter_junk || options.filter_junk;
    if !effective_filter_junk {
        return Some(options.clone());
    }

    let mut filtered_opts = options.clone();
    filtered_opts.filter_junk = true;
    if options.selected_indices.is_empty() {
        let has_any_junk = entries.iter().any(|e| is_junk_entry(&e.path));
        if !has_any_junk {
            return Some(filtered_opts);
        }
        let non_junk: Vec<u32> = entries
            .iter()
            .filter(|e| !is_junk_entry(&e.path))
            .map(|e| e.index)
            .collect();
        if non_junk.is_empty() {
            return None;
        }
        filtered_opts.selected_indices = non_junk;
        Some(filtered_opts)
    } else {
        let junk_indices: HashSet<u32> = entries
            .iter()
            .filter(|e| is_junk_entry(&e.path))
            .map(|e| e.index)
            .collect();
        let remaining: Vec<u32> = options
            .selected_indices
            .iter()
            .copied()
            .filter(|idx| !junk_indices.contains(idx))
            .collect();
        if remaining.is_empty() {
            return None;
        }
        filtered_opts.selected_indices = remaining;
        Some(filtered_opts)
    }
}

fn resolve_target_dir(
    archive_label: &str,
    entries: &[ArchiveEntry],
    base_output_dir: &Path,
    smart_extract: bool,
) -> Result<PathBuf> {
    if smart_extract {
        let plan = plan_smart_extract(
            Path::new(archive_label),
            entries,
            base_output_dir,
            &SmartExtractPolicy::default(),
        )?;
        Ok(plan.effective_output_dir)
    } else {
        Ok(base_output_dir.to_path_buf())
    }
}

/// Extracts an archive in a single logical step, transparently unwrapping double-layer `.tar.*`
/// archives through a secure RAII temporary directory and optionally applying Smart Extract and
/// OS-junk filtering.
///
/// Returns the final resolved output directory path.
#[allow(clippy::too_many_arguments)]
pub fn extract_transparent<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    password: Option<&str>,
    options: &ExtractOptions,
    smart_extract: bool,
    filter_junk: bool,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<PathBuf> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let outer_summary = engine.inspect(source, password)?;
    let outer_entries = engine.list_entries(source, password)?;
    let base_output_dir = PathBuf::from(&options.output_dir);

    if is_double_layer_tar(source.label(), &outer_summary, &outer_entries) {
        let max_temp_bytes = options
            .max_total_uncompressed_bytes
            .unwrap_or(DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES);
        let staged = engine.extract_nested_entry_to_temp(
            source,
            password,
            &outer_entries[0],
            max_temp_bytes,
            cancel,
        )?;
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let inner_source =
            ArchiveSource::Path(staged.extracted_archive_path.to_string_lossy().into_owned());
        let inner_entries = engine.list_entries(&inner_source, None)?;

        // Always derive Smart Extract subfolder stem from the outer archive filename.
        let target_dir = resolve_target_dir(
            source.label(),
            &inner_entries,
            &base_output_dir,
            smart_extract,
        )?;

        if let Some(mut inner_options) =
            apply_junk_filter_to_options(&inner_entries, options, filter_junk)
        {
            inner_options.output_dir = target_dir.to_string_lossy().into_owned();
            engine.extract(&inner_source, None, &inner_options, cancel, on_progress)?;
        }

        // `staged` drops here (even on error), shredding and removing the temp directory.
        return Ok(target_dir);
    }

    let target_dir = resolve_target_dir(
        source.label(),
        &outer_entries,
        &base_output_dir,
        smart_extract,
    )?;

    if let Some(mut final_options) =
        apply_junk_filter_to_options(&outer_entries, options, filter_junk)
    {
        final_options.output_dir = target_dir.to_string_lossy().into_owned();
        engine.extract(source, password, &final_options, cancel, on_progress)?;
    }

    Ok(target_dir)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Mutex;

    use super::*;
    use crate::archive::{CompressItem, CompressOptions};

    fn make_entry(index: u32, path: &str, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size: if is_dir { 0 } else { 128 },
            packed_size: if is_dir { 0 } else { 64 },
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    fn make_summary(format: ArchiveFormat, entry_count: u32) -> ArchiveSummary {
        ArchiveSummary {
            format,
            entry_count,
            total_uncompressed_size: u64::from(entry_count) * 128,
            total_packed_size: u64::from(entry_count) * 64,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            is_solid: false,
        }
    }

    struct NestedMockEngine {
        outer_path: String,
        outer_summary: ArchiveSummary,
        outer_entries: Vec<ArchiveEntry>,
        inner_summary: ArchiveSummary,
        inner_entries: Vec<ArchiveEntry>,
        fail_inner_extract: bool,
        staged_dirs: Mutex<Vec<PathBuf>>,
        extract_calls: Mutex<Vec<(String, ExtractOptions)>>,
    }

    impl NestedMockEngine {
        fn new_tar_gz(outer_path: &str, inner_entries: Vec<ArchiveEntry>) -> Self {
            Self {
                outer_path: outer_path.to_string(),
                outer_summary: make_summary(ArchiveFormat::Gzip, 1),
                outer_entries: vec![make_entry(0, "release.tar", false)],
                inner_summary: make_summary(ArchiveFormat::Tar, inner_entries.len() as u32),
                inner_entries,
                fail_inner_extract: false,
                staged_dirs: Mutex::new(Vec::new()),
                extract_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl ArchiveEngine for NestedMockEngine {
        fn inspect(&self, source: &ArchiveSource, _password: Option<&str>) -> Result<ArchiveSummary> {
            if source.label() == self.outer_path {
                Ok(self.outer_summary.clone())
            } else {
                Ok(self.inner_summary.clone())
            }
        }

        fn list_entries(
            &self,
            source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            if source.label() == self.outer_path {
                Ok(self.outer_entries.clone())
            } else {
                Ok(self.inner_entries.clone())
            }
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            _password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(true)
        }

        fn extract(
            &self,
            source: &ArchiveSource,
            _password: Option<&str>,
            options: &ExtractOptions,
            _cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            self.extract_calls
                .lock()
                .unwrap()
                .push((source.label().to_string(), options.clone()));

            if source.label() == self.outer_path {
                let out_dir = PathBuf::from(&options.output_dir);
                self.staged_dirs.lock().unwrap().push(out_dir.clone());
                let staged_tar = out_dir.join(&self.outer_entries[0].path);
                fs::write(staged_tar, b"fake tar bytes")?;
                return Ok(());
            }

            if self.fail_inner_extract {
                return Err(SealBoxError::CorruptArchive("simulated inner tar failure".into()));
            }

            on_progress(ProgressEvent {
                completed_bytes: 128,
                total_bytes: 128,
                current_entry: "inner".to_string(),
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
    }

    #[test]
    fn is_double_layer_tar_detects_single_stream_tarballs_only() {
        let gz = make_summary(ArchiveFormat::Gzip, 1);
        let zst = make_summary(ArchiveFormat::Zstd, 1);
        let zip = make_summary(ArchiveFormat::Zip, 1);

        // Explicit `.tar` inner entry
        assert!(is_double_layer_tar(
            "archive.tar.gz",
            &gz,
            &[make_entry(0, "archive.tar", false)]
        ));
        assert!(is_double_layer_tar(
            "archive.tar.zst",
            &zst,
            &[make_entry(0, "ARCHIVE.TAR", false)]
        ));
        // Bare inner entry name with `.tgz` / `.txz` / `.tbz2` / `.tzst` / `.tlz4` / `.tbr`
        for name in [
            "pkg.tgz",
            "pkg.txz",
            "pkg.tbz2",
            "pkg.tzst",
            "pkg.tlz4",
            "pkg.tbr",
            "pkg.tar.xz",
        ] {
            assert!(
                is_double_layer_tar(name, &gz, &[make_entry(0, "pkg", false)]),
                "expected double-layer tar for '{name}'"
            );
        }

        // Negative cases
        assert!(!is_double_layer_tar(
            "readme.txt.gz",
            &gz,
            &[make_entry(0, "readme.txt", false)]
        ));
        assert!(!is_double_layer_tar(
            "wrapper.zip",
            &zip,
            &[make_entry(0, "inner.tar", false)]
        ));
        assert!(!is_double_layer_tar(
            "multi.tar.gz",
            &gz,
            &[
                make_entry(0, "a.tar", false),
                make_entry(1, "b.tar", false),
            ]
        ));
        assert!(!is_double_layer_tar(
            "dir.tar.gz",
            &gz,
            &[make_entry(0, "folder.tar", true)]
        ));
    }

    #[test]
    fn inspect_and_list_transparent_unwraps_tar_and_cleans_up_temp_dir() {
        let inner_entries = vec![
            make_entry(0, "README.md", false),
            make_entry(1, "src/lib.rs", false),
        ];
        let engine = NestedMockEngine::new_tar_gz("/tmp/release.tar.gz", inner_entries);
        let source = ArchiveSource::Path("/tmp/release.tar.gz".to_string());

        let result = inspect_and_list_transparent(&engine, &source, None)
            .expect("transparent inspect should succeed");

        assert_eq!(result.outer_format, ArchiveFormat::Gzip);
        assert!(result.is_nested_tar);
        assert_eq!(result.summary.format, ArchiveFormat::Tar);
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.entries[0].path, "README.md");

        // Verify the RAII temp directory was created and then completely removed on exit.
        let staged = engine.staged_dirs.lock().unwrap();
        assert_eq!(staged.len(), 1);
        assert!(
            !staged[0].exists(),
            "RAII SecureTempDir must be cleaned up after inspect_and_list_transparent"
        );
    }

    #[test]
    fn extract_transparent_uses_outer_stem_filters_junk_and_cleans_temp_even_on_error() {
        let base_dir = std::env::temp_dir().join(format!(
            "sb-nested-extract-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let inner_entries = vec![
            make_entry(0, "README.md", false),
            make_entry(1, "LICENSE", false),
            make_entry(2, "__MACOSX/._README.md", false),
        ];
        let engine = NestedMockEngine::new_tar_gz("/downloads/my-app.tar.gz", inner_entries);
        let source = ArchiveSource::Path("/downloads/my-app.tar.gz".to_string());
        let opts = ExtractOptions {
            output_dir: base_dir.to_string_lossy().into_owned(),
            ..ExtractOptions::default()
        };
        let cancel = CancelToken::new();

        let target = extract_transparent(&engine, &source, None, &opts, true, true, &cancel, &|_| {})
            .expect("transparent extract should succeed");

        // Multiple root items -> smart extract creates subfolder using OUTER stem `my-app`.
        assert_eq!(target, base_dir.join("my-app"));

        let calls = engine.extract_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        // Second call extracts inner tar with junk index 2 filtered out.
        assert_eq!(calls[1].1.selected_indices, vec![0, 1]);
        assert_eq!(calls[1].1.output_dir, target.to_string_lossy());

        let staged = engine.staged_dirs.lock().unwrap();
        assert_eq!(staged.len(), 1);
        assert!(!staged[0].exists(), "temp dir must be cleaned up on success");
        drop(staged);
        drop(calls);

        // Now verify RAII cleanup also happens when inner extraction fails.
        let mut failing_engine = NestedMockEngine::new_tar_gz(
            "/downloads/broken.tar.gz",
            vec![make_entry(0, "only.txt", false)],
        );
        failing_engine.fail_inner_extract = true;
        let err = extract_transparent(
            &failing_engine,
            &ArchiveSource::Path("/downloads/broken.tar.gz".to_string()),
            None,
            &opts,
            true,
            true,
            &cancel,
            &|_| {},
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::CorruptArchive(_)));

        let failing_staged = failing_engine.staged_dirs.lock().unwrap();
        assert_eq!(failing_staged.len(), 1);
        assert!(
            !failing_staged[0].exists(),
            "temp dir must be cleaned up even when inner extraction fails"
        );

        let _ = fs::remove_dir_all(&base_dir);
    }
}
