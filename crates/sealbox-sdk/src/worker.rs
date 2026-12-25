//! Background archive, vault and maintenance jobs.
//!
//! Jobs execute on named threads. Progress and completion handlers run off the
//! caller's thread, except for thread creation errors reported synchronously.
//! Forward callbacks to the client's event loop before touching UI state.
//!
//! # Security
//! - Passwords are always held in [`SecretPassword`] (`ZeroizeOnDrop`) and are **never** logged,
//!   printed in `Debug`/`Display`, embedded in error strings, or serialized to disk.
//! - Nested archives and double-layer `.tar.*` streams are staged via
//!   [`ArchiveEngine::extract_nested_entry_to_temp`] with a strict 256 MiB cap so OS origin tags
//!   (Windows MotW `:Zone.Identifier` / macOS `com.apple.quarantine`) propagate transitively.

mod archive;
mod tools;
mod types;
mod vault;

#[cfg(test)]
mod tests;

pub use archive::{
    compress_job, external_preview_job, extract_job, nested_open_job, open_archive_job,
    preview_entry_job, test_archive_job, thumbnail_stream_job, update_job,
};
pub use tools::{
    batch_convert_job, diagnose_7z_job, diff_job, extract_changed_job, grep_job, hash_file_job,
    par2_create_job, par2_repair_job, par2_verify_job, password_recovery_job, repair_zip_job,
    verify_manifest_job,
};
pub use types::{
    BatchConvertRequest, CompressRequest, CompressResult, ExtractRequest, ExtractResult,
    HashFileRequest, KeygenRequest, KeygenResult, LoadedArchivePayload, NESTED_ARCHIVE_MAX_BYTES,
    NestedOpenRequest, OpenArchiveRequest, Par2CreateRequest, PasswordRecoveryRequest,
    PreviewEntryRequest, PreviewEntryResult, TestArchiveRequest, TestArchiveResult, UpdateRequest,
    UpdateResult, VaultChangeMasterRequest, VaultImportRequest, VaultImportResult,
    VaultSaveDiscoveredRequest, VaultSaveDiscoveredResult, VaultSyncRequest, VaultSyncResult,
    VaultUnlockRequest, VaultUnlockResult, VerifyManifestRequest, VerifyManifestResult,
};
pub use vault::{
    keygen_job, vault_change_master_job, vault_delete_job, vault_import_job,
    vault_list_records_job, vault_save_discovered_job, vault_sync_job, vault_unlock_job,
    vault_upsert_job,
};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sealbox_core::archive::{ArchiveSummary, CancelToken};
use sealbox_core::engine::{ArchiveEngine, ArchiveSource};
use sealbox_core::keyfile::derive_2fa_password;
use sealbox_core::password::{PasswordVault, RankingContext, SecretPassword};
use sealbox_core::prober::{
    CandidateSource, ProbeCandidate, append_ephemeral_hints, probe_passwords_parallel,
};
use sealbox_core::security::{ZipBombAssessment, ZipBombPolicy, assess_archive_bomb_risk};
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::{Result, SealBoxError};

// ============================================================================
// Core Implementations & Helpers
// ============================================================================

fn spawn_worker<T, W, C>(name: &str, work: W, on_complete: C)
where
    T: Send + 'static,
    W: FnOnce() -> Result<T> + Send + 'static,
    C: FnOnce(Result<T>) + Send + 'static,
{
    let job_name = name.to_string();
    let thread_job_name = job_name.clone();
    let callback = Arc::new(Mutex::new(Some(on_complete)));
    let thread_cb = Arc::clone(&callback);
    let spawn_res = std::thread::Builder::new()
        .name(job_name.clone())
        .spawn(move || {
            let started = Instant::now();
            log::debug!("worker[{thread_job_name}] started");
            let result = work();
            let elapsed_ms = started.elapsed().as_millis();
            match &result {
                Ok(_) => log::debug!("worker[{thread_job_name}] completed in {elapsed_ms}ms"),
                Err(SealBoxError::Cancelled) => {
                    log::debug!("worker[{thread_job_name}] cancelled after {elapsed_ms}ms")
                }
                Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                    log::debug!("worker[{thread_job_name}] auth prompt needed ({elapsed_ms}ms)")
                }
                Err(err) => log::warn!(
                    "worker[{thread_job_name}] failed after {elapsed_ms}ms: {}",
                    crate::summarize_error_for_log(err)
                ),
            }
            let cb = thread_cb.lock().ok().and_then(|mut g| g.take());
            if let Some(cb) = cb {
                cb(result);
            }
        });

    if let Err(err) = spawn_res {
        log::error!(
            "worker[{job_name}] thread spawn failed: kind={:?}",
            err.kind()
        );
        let cb = callback.lock().ok().and_then(|mut g| g.take());
        if let Some(cb) = cb {
            cb(Err(SealBoxError::Io(err)));
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn normalize_optional_password(pwd: Option<SecretPassword>) -> Option<SecretPassword> {
    pwd.filter(|p| !p.is_empty())
}

fn normalize_optional_path(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| !p.as_os_str().is_empty())
}

fn resolve_effective_password(
    password: Option<SecretPassword>,
    keyfile: Option<&Path>,
) -> Result<(Option<SecretPassword>, Option<String>)> {
    let norm_pwd = normalize_optional_password(password);
    match keyfile.filter(|p| !p.as_os_str().is_empty()) {
        Some(kf_path) => {
            let derived = derive_2fa_password(norm_pwd.as_ref(), kf_path)?;
            Ok((
                Some(derived.derived_password),
                Some(derived.keyfile_fingerprint),
            ))
        }
        None => Ok((norm_pwd, None)),
    }
}

fn effective_probe_threads(requested: usize) -> usize {
    if requested == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4)
    } else {
        requested.clamp(1, 64)
    }
}

fn format_bomb_warning(summary: &ArchiveSummary) -> Option<String> {
    match assess_archive_bomb_risk(summary, &ZipBombPolicy::default()) {
        ZipBombAssessment::Safe => None,
        ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        } => Some(format!(
            "Suspicious archive ({reason}; estimated {estimated_uncompressed} bytes, ratio {ratio:.1}x)"
        )),
    }
}

fn merge_bomb_warnings(outer: Option<String>, inner: Option<String>) -> Option<String> {
    match (outer, inner) {
        (None, None) => None,
        (Some(w), None) | (None, Some(w)) => Some(w),
        (Some(o), Some(i)) => Some(format!("{o}; inner layer: {i}")),
    }
}

fn should_prompt_save_password(
    vault: Option<&SqlitePasswordVault>,
    secret: &SecretPassword,
    manual_plain_provided: bool,
) -> bool {
    if !manual_plain_provided {
        return false;
    }
    let Some(vault) = vault else {
        return false;
    };
    match vault.find_record_by_secret(secret) {
        Ok(None) => true,
        Ok(Some(existing)) => {
            let _ = vault.record_outcome(existing.id, true, now_unix_secs());
            false
        }
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_vault_for_archive(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    archive_filename: &str,
    vault: Option<&SqlitePasswordVault>,
    keyfile: Option<&Path>,
    target_entry_index: Option<u32>,
    requested_threads: usize,
    cancel: &CancelToken,
) -> Result<Option<(SecretPassword, CandidateSource)>> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let now_unix = now_unix_secs();
    let ctx = RankingContext {
        archive_filename: archive_filename.to_string(),
        source_hint: None,
        now_unix,
    };
    let mut candidates = match vault {
        Some(v) => v.ranked_probe_candidates(&ctx)?,
        None => Vec::new(),
    };
    append_ephemeral_hints(&mut candidates, archive_filename);
    if candidates.is_empty() {
        return Ok(None);
    }

    if let Some(kf_path) = keyfile.filter(|p| !p.as_os_str().is_empty()) {
        let mut derived = Vec::with_capacity(candidates.len());
        for cand in candidates {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let d = derive_2fa_password(Some(&cand.secret), kf_path)?;
            derived.push(ProbeCandidate {
                source: cand.source,
                secret: d.derived_password,
            });
        }
        candidates = derived;
    }

    let threads = effective_probe_threads(requested_threads);
    let outcome = probe_passwords_parallel(
        engine,
        source,
        &candidates,
        target_entry_index,
        threads,
        cancel,
    )?;

    if outcome.cancelled {
        return Err(SealBoxError::Cancelled);
    }

    if let (Some(matched_source), Some(secret)) = (outcome.matched_source, outcome.matched_secret) {
        if let (CandidateSource::Vault(rec_id), Some(v)) = (matched_source, vault) {
            let _ = v.record_outcome(rec_id, true, now_unix);
        }
        Ok(Some((secret, matched_source)))
    } else {
        Ok(None)
    }
}
