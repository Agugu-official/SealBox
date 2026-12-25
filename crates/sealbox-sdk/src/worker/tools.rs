//! Background toolbox jobs: PAR2 create/verify/repair, ZIP repair, 7z diagnostics,
//! multi-algorithm file hashing, manifest verification, batch format conversion, and offline
//! password recovery.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sealbox_core::archive::{CancelToken, ExtractOptions};
use sealbox_core::diff::{
    ArchiveDiffOptions, ArchiveDiffReport, ChangedExtractSummary, diff_archives,
    extract_changed_entries,
};
use sealbox_core::engine::{ArchiveEngine, ArchiveSource};
use sealbox_core::grep::{GrepOptions, GrepPattern, GrepProgress, GrepReport, grep_archive};
use sealbox_core::hash::{FileHashReport, HashAlgorithm, compute_file_hashes, verify_manifest};
use sealbox_core::par2::{
    Par2CreateReport, Par2RepairReport, Par2VerifyReport, create_par2_set, repair_par2_set,
    verify_par2_set,
};
use sealbox_core::password::SecretPassword;
use sealbox_core::prober::pick_fastest_probe_entry;
use sealbox_core::recovery::{RecoveryOutcome, RecoveryProgress, run_password_recovery};
use sealbox_core::repair::{SevenZipDiagnostic, ZipRepairReport, diagnose_7z_header, repair_zip};
use sealbox_core::security::read_regular_file_to_string_bounded;
use sealbox_core::sevenzip::SevenZipEngine;
use sealbox_core::task::{BatchConvertReport, batch_convert_archives};
use sealbox_core::{Result, SealBoxError};

use super::types::{
    BatchConvertRequest, HashFileRequest, Par2CreateRequest, PasswordRecoveryRequest,
    VerifyManifestRequest, VerifyManifestResult,
};
use super::{
    normalize_optional_password, normalize_optional_path, resolve_effective_password, spawn_worker,
};

/// Maximum checksum manifest size read into memory for verification (16 MiB).
const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Minimum interval between forwarded password-recovery progress notifications to avoid flooding
/// the UI event loop during high-throughput probing.
const RECOVERY_PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(50);

// ============================================================================
// Toolbox Jobs (PAR2, Repair, Hash, Convert, Recovery, Vault, Keygen)
// ============================================================================

/// Compare two archives without extracting them. Share the potentially large
/// report across follow-up extractions instead of cloning its entry lists.
pub fn diff_job<F>(
    engine: SevenZipEngine,
    left: PathBuf,
    left_password: Option<SecretPassword>,
    right: PathBuf,
    right_password: Option<SecretPassword>,
    options: ArchiveDiffOptions,
    on_complete: F,
) where
    F: FnOnce(Result<Arc<ArchiveDiffReport>>) + Send + 'static,
{
    spawn_worker(
        "sealbox-tools-diff",
        move || {
            diff_archives(
                &engine,
                &ArchiveSource::Path(left.to_string_lossy().into_owned()),
                left_password.as_ref(),
                &ArchiveSource::Path(right.to_string_lossy().into_owned()),
                right_password.as_ref(),
                &options,
            )
            .map(Arc::new)
        },
        on_complete,
    );
}

/// Extract only added and modified files from the right side of a comparison.
pub fn extract_changed_job<F>(
    engine: SevenZipEngine,
    right: PathBuf,
    password: Option<SecretPassword>,
    report: Arc<ArchiveDiffReport>,
    options: ExtractOptions,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<ChangedExtractSummary>) + Send + 'static,
{
    spawn_worker(
        "sealbox-tools-diff-extract",
        move || {
            extract_changed_entries(
                &engine,
                &ArchiveSource::Path(right.to_string_lossy().into_owned()),
                password.as_ref(),
                &report,
                &options,
                &cancel,
                &|_| {},
            )
        },
        on_complete,
    );
}

/// Search archive contents in memory with the core's bounded scan policy.
pub fn grep_job<P, F>(
    engine: SevenZipEngine,
    path: PathBuf,
    password: Option<SecretPassword>,
    query: GrepPattern,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(GrepProgress) + Send + 'static,
    F: FnOnce(Result<GrepReport>) + Send + 'static,
{
    spawn_worker(
        "sealbox-tools-grep",
        move || {
            grep_archive(
                &engine,
                &ArchiveSource::Path(path.to_string_lossy().into_owned()),
                password.as_ref(),
                &query,
                &GrepOptions::default(),
                &cancel,
                &on_progress,
            )
        },
        on_complete,
    );
}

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

pub(super) fn password_recovery_impl(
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
