//! Batch multi-archive extraction with multi-volume deduplication, vault password auto-probing,
//! transparent `.tar.*` unwrapping, and per-archive fault isolation.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::{
    Result, SealBoxError,
    archive::{CancelToken, ExtractOptions, ProgressEvent},
    engine::{ArchiveEngine, ArchiveSource},
    nested::{apply_junk_filter_to_options, extract_transparent},
    password::{PasswordVault, RankingContext, SecretPassword},
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    smart_extract::{SmartExtractPolicy, deduplicate_archive_inputs, plan_smart_extract},
    vault::SqlitePasswordVault,
};

/// Configuration controlling a batch extraction run across multiple archives.
#[derive(Debug, Clone)]
pub struct BatchExtractOptions {
    pub base_output_dir: PathBuf,
    pub smart_extract: bool,
    pub transparent_nested: bool,
    pub filter_junk: bool,
    pub extract_options: ExtractOptions,
    pub probe_threads: usize,
}

impl Default for BatchExtractOptions {
    fn default() -> Self {
        Self {
            base_output_dir: PathBuf::new(),
            smart_extract: true,
            transparent_nested: true,
            filter_junk: true,
            extract_options: ExtractOptions::default(),
            probe_threads: 4,
        }
    }
}

/// Outcome recorded for a single deduplicated archive processed in [`extract_batch`].
#[derive(Debug, Clone)]
pub struct BatchItemResult {
    pub archive_path: PathBuf,
    pub output_dir: Option<PathBuf>,
    pub matched_password_id: Option<i64>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

/// Aggregate summary returned by [`extract_batch`].
#[derive(Debug, Clone)]
pub struct BatchExtractReport {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub items: Vec<BatchItemResult>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn resolve_vault_password<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    archive_path: &Path,
    vault: &SqlitePasswordVault,
    probe_threads: usize,
    cancel: &CancelToken,
) -> Result<Option<(i64, SecretPassword)>> {
    let target_entry_index = match engine.inspect(source, None) {
        Ok(summary) => {
            if !summary.has_encrypted_headers && !summary.has_encrypted_entries {
                return Ok(None);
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

    let now_unix = now_unix_secs();
    let archive_filename = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ctx = RankingContext {
        archive_filename,
        source_hint: None,
        now_unix,
    };

    let candidates = vault.ranked_probe_candidates(&ctx)?;
    if candidates.is_empty() {
        return Err(SealBoxError::PasswordRequired);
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

    match (outcome.matched_record_id, outcome.matched_secret) {
        (Some(record_id), Some(secret)) => {
            // Best-effort vault statistics update; never discard a successful password match.
            let _ = vault.record_outcome(record_id, true, now_unix);
            Ok(Some((record_id, secret)))
        }
        _ => Err(SealBoxError::PasswordRequired),
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_single_archive<E: ArchiveEngine + ?Sized>(
    engine: &E,
    archive_path: &Path,
    index: usize,
    total: usize,
    explicit_password: Option<&str>,
    vault: Option<&SqlitePasswordVault>,
    options: &BatchExtractOptions,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(usize, usize, &Path, ProgressEvent) + Send + Sync),
) -> Result<(PathBuf, Option<i64>)> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());

    let mut matched_password_id = None;
    let mut probed_secret: Option<SecretPassword> = None;
    if explicit_password.is_none() {
        if let Some(vault) = vault {
            if let Some((rec_id, secret)) = resolve_vault_password(
                engine,
                &source,
                archive_path,
                vault,
                options.probe_threads,
                cancel,
            )? {
                matched_password_id = Some(rec_id);
                probed_secret = Some(secret);
            }
        }
    }

    let effective_password = explicit_password.or_else(|| probed_secret.as_ref().map(|s| s.expose()));

    let mut item_options = options.extract_options.clone();
    item_options.output_dir = options.base_output_dir.to_string_lossy().into_owned();

    let forward_progress = |ev: ProgressEvent| {
        on_progress(index, total, archive_path, ev);
    };

    let output_dir = if options.transparent_nested {
        extract_transparent(
            engine,
            &source,
            effective_password,
            &item_options,
            options.smart_extract,
            options.filter_junk,
            cancel,
            &forward_progress,
        )?
    } else {
        let entries = engine.list_entries(&source, effective_password)?;
        let target_dir = if options.smart_extract {
            let plan = plan_smart_extract(
                archive_path,
                &entries,
                &options.base_output_dir,
                &SmartExtractPolicy::default(),
            )?;
            plan.effective_output_dir
        } else {
            options.base_output_dir.clone()
        };

        if let Some(mut final_options) =
            apply_junk_filter_to_options(&entries, &item_options, options.filter_junk)
        {
            final_options.output_dir = target_dir.to_string_lossy().into_owned();
            engine.extract(
                &source,
                effective_password,
                &final_options,
                cancel,
                &forward_progress,
            )?;
        }
        target_dir
    };

    Ok((output_dir, matched_password_id))
}

/// Sequentially extracts a batch of archives after deduplicating multi-volume sibling selections.
///
/// - Deduplicates sibling volumes (`.001`, `.part1.rar`, `.zip`/`.z01`, `.rar`/`.r00`) via
///   [`deduplicate_archive_inputs`].
/// - Stops starting new archives as soon as `cancel.is_cancelled()` becomes `true`.
/// - Automatically probes the encrypted [`SqlitePasswordVault`] when `explicit_password` is `None`
///   and the archive requires a password, updating vault usage statistics via `record_outcome`.
/// - Isolates per-archive failures so one corrupt or locked archive never aborts the rest of the
///   batch.
pub fn extract_batch<E: ArchiveEngine + ?Sized>(
    engine: &E,
    archives: &[PathBuf],
    explicit_password: Option<&str>,
    vault: Option<&SqlitePasswordVault>,
    options: &BatchExtractOptions,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(usize, usize, &Path, ProgressEvent) + Send + Sync),
) -> BatchExtractReport {
    let unique_archives = deduplicate_archive_inputs(archives);
    let total = unique_archives.len();
    let mut items = Vec::with_capacity(total);
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for (index, archive_path) in unique_archives.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }

        let started = Instant::now();
        let outcome = extract_single_archive(
            engine,
            archive_path,
            index,
            total,
            explicit_password,
            vault,
            options,
            cancel,
            on_progress,
        );
        let elapsed_ms = started.elapsed().as_millis() as u64;

        match outcome {
            Ok((output_dir, matched_password_id)) => {
                succeeded += 1;
                items.push(BatchItemResult {
                    archive_path: archive_path.clone(),
                    output_dir: Some(output_dir),
                    matched_password_id,
                    elapsed_ms,
                    error: None,
                });
            }
            Err(err) => {
                failed += 1;
                items.push(BatchItemResult {
                    archive_path: archive_path.clone(),
                    output_dir: None,
                    matched_password_id: None,
                    elapsed_ms,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    BatchExtractReport {
        total,
        succeeded,
        failed,
        items,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::archive::{ArchiveEntry, ArchiveFormat, ArchiveSummary, CompressItem, CompressOptions};

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("sb-batch-{}-{label}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create batch test temp dir");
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

    struct MockArchiveSpec {
        password: Option<String>,
        fail_corrupt: bool,
        entries: Vec<ArchiveEntry>,
    }

    struct BatchMockEngine {
        archives: HashMap<String, MockArchiveSpec>,
        extracted_sources: Mutex<Vec<String>>,
    }

    impl BatchMockEngine {
        fn new() -> Self {
            Self {
                archives: HashMap::new(),
                extracted_sources: Mutex::new(Vec::new()),
            }
        }

        fn add_archive(&mut self, path: &Path, password: Option<&str>, fail_corrupt: bool) {
            let entry = ArchiveEntry {
                index: 0,
                path: "hello.txt".to_string(),
                is_dir: false,
                size: 64,
                packed_size: 32,
                modified_unix_secs: None,
                crc32: None,
                is_encrypted: password.is_some(),
                is_symlink: false,
            };
            self.archives.insert(
                path.to_string_lossy().into_owned(),
                MockArchiveSpec {
                    password: password.map(str::to_string),
                    fail_corrupt,
                    entries: vec![entry],
                },
            );
        }
    }

    impl ArchiveEngine for BatchMockEngine {
        fn inspect(&self, source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary> {
            let spec = self
                .archives
                .get(source.label())
                .ok_or_else(|| SealBoxError::NotFound(source.label().to_string()))?;
            if spec.fail_corrupt {
                return Err(SealBoxError::CorruptArchive(format!(
                    "corrupt archive {}",
                    source.label()
                )));
            }
            if let Some(expected) = &spec.password {
                if password != Some(expected.as_str()) {
                    return Err(SealBoxError::PasswordRequired);
                }
            }
            Ok(ArchiveSummary {
                format: ArchiveFormat::SevenZip,
                entry_count: spec.entries.len() as u32,
                total_uncompressed_size: 64,
                total_packed_size: 32,
                has_encrypted_headers: spec.password.is_some(),
                has_encrypted_entries: spec.password.is_some(),
                is_solid: false,
            })
        }

        fn list_entries(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            let spec = self
                .archives
                .get(source.label())
                .ok_or_else(|| SealBoxError::NotFound(source.label().to_string()))?;
            if let Some(expected) = &spec.password {
                if password != Some(expected.as_str()) {
                    return Err(SealBoxError::PasswordRequired);
                }
            }
            Ok(spec.entries.clone())
        }

        fn test_password(
            &self,
            source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            let spec = self
                .archives
                .get(source.label())
                .ok_or_else(|| SealBoxError::NotFound(source.label().to_string()))?;
            Ok(spec.password.as_deref() == Some(password))
        }

        fn extract(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
            _options: &ExtractOptions,
            _cancel: &CancelToken,
            on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            let spec = self
                .archives
                .get(source.label())
                .ok_or_else(|| SealBoxError::NotFound(source.label().to_string()))?;
            if spec.fail_corrupt {
                return Err(SealBoxError::CorruptArchive("corrupt stream".into()));
            }
            if let Some(expected) = &spec.password {
                if password != Some(expected.as_str()) {
                    return Err(SealBoxError::InvalidPassword);
                }
            }
            self.extracted_sources
                .lock()
                .unwrap()
                .push(source.label().to_string());
            on_progress(ProgressEvent {
                completed_bytes: 64,
                total_bytes: 64,
                current_entry: "hello.txt".to_string(),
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
    fn extract_batch_deduplicates_multivolume_and_isolates_errors() {
        let tmp = TestTempDir::new("dedup_and_isolation");
        let dir = tmp.path();
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let vol1 = dir.join("pack.7z.001");
        let vol2 = dir.join("pack.7z.002");
        let broken = dir.join("broken.7z");
        let good = dir.join("good.7z");
        for p in [&vol1, &vol2, &broken, &good] {
            fs::write(p, b"stub").unwrap();
        }

        let mut engine = BatchMockEngine::new();
        engine.add_archive(&vol1, None, false);
        engine.add_archive(&broken, None, true);
        engine.add_archive(&good, None, false);

        let opts = BatchExtractOptions {
            base_output_dir: out_dir.clone(),
            ..BatchExtractOptions::default()
        };
        let cancel = CancelToken::new();
        let progress_seen = Mutex::new(Vec::new());

        // Select `.002` and `.001` together -> must collapse to `.001` only once!
        let report = extract_batch(
            &engine,
            &[vol2, broken.clone(), vol1.clone(), good.clone()],
            None,
            None,
            &opts,
            &cancel,
            &|idx, total, path, _ev| {
                progress_seen
                    .lock()
                    .unwrap()
                    .push((idx, total, path.to_path_buf()));
            },
        );

        assert_eq!(report.total, 3);
        assert_eq!(report.succeeded, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.items.len(), 3);

        // Item 0: deduplicated primary volume succeeded.
        assert_eq!(report.items[0].archive_path, vol1);
        assert_eq!(report.items[0].output_dir.as_deref(), Some(out_dir.as_path()));
        assert!(report.items[0].error.is_none());

        // Item 1: broken archive failed cleanly without aborting item 2.
        assert_eq!(report.items[1].archive_path, broken);
        assert!(report.items[1].output_dir.is_none());
        assert!(report.items[1].error.as_deref().unwrap_or("").contains("corrupt"));

        // Item 2: subsequent archive still succeeded.
        assert_eq!(report.items[2].archive_path, good);
        assert_eq!(report.items[2].output_dir.as_deref(), Some(out_dir.as_path()));
        assert!(report.items[2].error.is_none());

        assert_eq!(engine.extracted_sources.lock().unwrap().len(), 2);
        assert_eq!(progress_seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn extract_batch_probes_vault_and_updates_stats_on_match() {
        let tmp = TestTempDir::new("vault_probe");
        let dir = tmp.path();
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let locked = dir.join("secret_pack.7z");
        fs::write(&locked, b"stub").unwrap();

        let vault_path = dir.join("test.sbvault");
        let master = SecretPassword::new("master-pass-123");
        let vault = SqlitePasswordVault::open(&vault_path, &master).expect("open vault");
        let _wrong_id = vault
            .upsert_password("wrong", &SecretPassword::new("nope"), &[], 0)
            .unwrap();
        let right_id = vault
            .upsert_password(
                "right",
                &SecretPassword::new("open-sesame"),
                &["secret".to_string()],
                5,
            )
            .unwrap();

        let mut engine = BatchMockEngine::new();
        engine.add_archive(&locked, Some("open-sesame"), false);

        let opts = BatchExtractOptions {
            base_output_dir: out_dir,
            probe_threads: 2,
            ..BatchExtractOptions::default()
        };
        let cancel = CancelToken::new();

        let report = extract_batch(&engine, &[locked], None, Some(&vault), &opts, &cancel, &|_, _, _, _| {});
        assert_eq!(report.total, 1);
        assert_eq!(report.succeeded, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(report.items[0].matched_password_id, Some(right_id));
        assert!(report.items[0].error.is_none());

        // Verify vault stats were updated via `record_outcome`.
        let records = vault.list_records().unwrap();
        let matched = records.iter().find(|r| r.id == right_id).unwrap();
        assert_eq!(matched.success_count, 1);
        assert!(matched.last_success_unix.is_some());
    }

    #[test]
    fn extract_batch_stops_early_when_cancelled() {
        let tmp = TestTempDir::new("cancel");
        let a1 = tmp.path().join("a1.7z");
        let a2 = tmp.path().join("a2.7z");
        fs::write(&a1, b"stub").unwrap();
        fs::write(&a2, b"stub").unwrap();

        let mut engine = BatchMockEngine::new();
        engine.add_archive(&a1, None, false);
        engine.add_archive(&a2, None, false);

        let cancel = CancelToken::new();
        cancel.cancel();

        let opts = BatchExtractOptions {
            base_output_dir: tmp.path().join("out"),
            ..BatchExtractOptions::default()
        };
        let report = extract_batch(&engine, &[a1, a2], None, None, &opts, &cancel, &|_, _, _, _| {});
        assert_eq!(report.total, 2);
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.failed, 0);
        assert!(report.items.is_empty());
    }
}
