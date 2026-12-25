//! Background archive worker jobs: open, extract, compress, update, test, preview, and nested
//! archive staging.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

use sealbox_core::archive::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressOptions, CompressionMethod,
    ConflictPolicy, ExtractOptions, ProgressEvent, UpdateOperation, collect_compress_items,
};
use sealbox_core::classifier::partition_for_high_speed;
use sealbox_core::encoding::CodepageId;
use sealbox_core::engine::{
    ArchiveEngine, ArchiveSource, NestedArchiveTemp, detect_single_inner_tar,
};
use sealbox_core::filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered};
use sealbox_core::keyfile::derive_2fa_password;
use sealbox_core::password::SecretPassword;
use sealbox_core::preview::{
    DecodedImage, HexPreview, PreviewContent, PreviewKind, PreviewLimits, classify_preview_kind,
    decode_image_from_bytes, decode_thumbnail_from_bytes, preview_hex_from_bytes,
    preview_text_from_bytes,
};
use sealbox_core::prober::{CandidateSource, pick_fastest_probe_entry};
use sealbox_core::reproducible::{
    PrivacyPackOptions, apply_deterministic_compress_options, prepare_reproducible_items,
};
use sealbox_core::security::{
    SecureTempDir, ZipBombTracker, reject_if_symlink_or_reparse, sanitize_archive_path,
};
use sealbox_core::sevenzip::{SevenZipEngine, SevenZipSession};
use sealbox_core::sfx::create_sfx_archive;
use sealbox_core::smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract};
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::{Result, SealBoxError};

use super::types::{
    CompressRequest, CompressResult, ExtractRequest, ExtractResult, LoadedArchivePayload,
    NESTED_ARCHIVE_MAX_BYTES, NestedOpenRequest, OpenArchiveRequest, PreviewEntryRequest,
    PreviewEntryResult, TestArchiveRequest, TestArchiveResult, UpdateRequest, UpdateResult,
};
use super::{
    format_bomb_warning, merge_bomb_warnings, normalize_optional_password, normalize_optional_path,
    probe_vault_for_archive, resolve_effective_password, should_prompt_save_password, spawn_worker,
};

// ============================================================================
// Archive Jobs
// ============================================================================

/// Opens an archive on a background worker thread with optional manual password, automatic
/// unlocked-vault parallel probing, Zip-Bomb assessment, reusable [`SevenZipSession`], and
/// transparent double-layer `.tar.gz`/`.tar.zst`/`.tar.bz2`/`.tar.xz` unwrapping (<= 256 MiB).
pub fn open_archive_job<F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: OpenArchiveRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<LoadedArchivePayload>) + Send + 'static,
{
    spawn_worker(
        "sealbox-open",
        move || open_archive_impl(&engine, vault.as_deref(), req, &cancel),
        on_complete,
    );
}

/// Extracts archive entries (all or selected) on a background worker thread with optional Smart
/// Extract, `ZipBombTracker` cap, 2FA keyfile derivation, unlocked-vault auto-probing, progress
/// reporting, and cancellation.
pub fn extract_job<P, F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: ExtractRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<ExtractResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-extract",
        move || extract_impl(&engine, vault.as_deref(), req, &cancel, &on_progress),
        on_complete,
    );
}

/// Creates a new archive on a background worker thread with `ArchiveFilter`, optional High-Speed
/// Archiving (`partition_for_high_speed`), 2FA keyfile derivation, and optional SFX stub building.
pub fn compress_job<P, F>(
    engine: SevenZipEngine,
    req: CompressRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<CompressResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-compress",
        move || compress_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Updates an archive on a background worker thread (add disk files, delete selected indices,
/// or rename entries).
pub fn update_job<P, F>(
    engine: SevenZipEngine,
    req: UpdateRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<UpdateResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-update",
        move || update_impl(&engine, req, &cancel, &on_progress),
        on_complete,
    );
}

/// Verifies full archive integrity in memory (zero disk writes) on a background worker thread,
/// with optional unlocked-vault parallel password probing when no explicit password is supplied.
pub fn test_archive_job<P, F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: TestArchiveRequest,
    cancel: CancelToken,
    on_progress: P,
    on_complete: F,
) where
    P: Fn(ProgressEvent) + Send + Sync + 'static,
    F: FnOnce(Result<TestArchiveResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-test",
        move || test_archive_impl(&engine, vault.as_deref(), req, &cancel, &on_progress),
        on_complete,
    );
}

/// Streams a single entry directly from an already-open [`SevenZipSession`] into memory (zero
/// archive reopen, zero disk writes) and decodes it as a full image, thumbnail, text, or hex dump.
pub fn preview_entry_job<F>(
    session: Arc<SevenZipSession>,
    req: PreviewEntryRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<PreviewEntryResult>) + Send + 'static,
{
    spawn_worker(
        "sealbox-preview",
        move || preview_entry_impl(&session, req, &cancel),
        on_complete,
    );
}

/// Decode only the entries requested by the client on one long-lived thread.
/// The client owns viewport ordering and must wake its request source on close.
/// A corrupt image yields None without terminating the rest of the stream.
pub fn thumbnail_stream_job<N, R, F>(
    session: Arc<SevenZipSession>,
    max_dim: u32,
    cancel: CancelToken,
    mut next: N,
    mut ready: R,
    on_complete: F,
) where
    N: FnMut(&CancelToken) -> Option<u32> + Send + 'static,
    R: FnMut(u32, Option<DecodedImage>) + Send + 'static,
    F: FnOnce(Result<()>) + Send + 'static,
{
    spawn_worker(
        "sealbox-gallery-thumbs",
        move || {
            let limits = PreviewLimits::default();
            while !cancel.is_cancelled() {
                let Some(index) = next(&cancel) else { break };
                if cancel.is_cancelled() {
                    break;
                }
                let frame = session
                    .extract_entry_to_mem(index, limits.max_image_compressed_bytes, &cancel)
                    .ok()
                    .and_then(|bytes| {
                        if cancel.is_cancelled() {
                            return None;
                        }
                        decode_thumbnail_from_bytes(&bytes, max_dim, max_dim, &limits).ok()
                    });
                if !cancel.is_cancelled() {
                    ready(index, frame);
                }
            }
            Ok(())
        },
        on_complete,
    );
}

/// Stage exactly one regular file in a private directory using the engine's
/// origin tagging. The caller must retain the guard while the viewer is open.
pub fn external_preview_job<F>(
    engine: SevenZipEngine,
    archive_path: PathBuf,
    password: Option<SecretPassword>,
    entry: ArchiveEntry,
    on_complete: F,
) where
    F: FnOnce(Result<(SecureTempDir, PathBuf)>) + Send + 'static,
{
    const MAX_EXTERNAL_PREVIEW_BYTES: u64 = 256 * 1024 * 1024;

    spawn_worker(
        "sealbox-external-open",
        move || {
            if entry.is_dir || entry.is_symlink {
                return Err(SealBoxError::UnsafePath(entry.path));
            }
            let clean_rel = sanitize_archive_path(&entry.path)?;
            let leaf = clean_rel
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| SealBoxError::UnsafePath(entry.path.clone()))?
                .to_string();
            let temp_dir = SecureTempDir::with_prefix("preview")?;
            let out_dir = temp_dir.path().to_string_lossy().into_owned();
            let opts = ExtractOptions {
                output_dir: out_dir,
                selected_indices: vec![entry.index],
                conflict_policy: ConflictPolicy::Overwrite,
                preserve_paths: false,
                threads: 0,
                max_total_uncompressed_bytes: Some(MAX_EXTERNAL_PREVIEW_BYTES),
                filter_junk: false,
            };
            let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
            let cancel = CancelToken::new();
            engine.extract(
                &source,
                password.as_ref().map(SecretPassword::expose),
                &opts,
                &cancel,
                &|_| {},
            )?;
            let extracted = temp_dir.path().join(&leaf);
            reject_if_symlink_or_reparse(&extracted)?;
            if !extracted.is_file() {
                return Err(SealBoxError::NotFound(format!(
                    "extracted external preview file missing: {leaf}"
                )));
            }
            Ok((temp_dir, extracted))
        },
        on_complete,
    );
}

/// Safely extracts a nested archive entry into a [`SecureTempDir`] (bounded to 256 MiB, preserving
/// OS MotW/quarantine tags) and opens it via the full [`open_archive_job`] pipeline.
pub fn nested_open_job<F>(
    engine: SevenZipEngine,
    vault: Option<Arc<SqlitePasswordVault>>,
    req: NestedOpenRequest,
    cancel: CancelToken,
    on_complete: F,
) where
    F: FnOnce(Result<LoadedArchivePayload>) + Send + 'static,
{
    spawn_worker(
        "sealbox-nested",
        move || nested_open_impl(&engine, vault.as_deref(), req, &cancel),
        on_complete,
    );
}

struct UnwrappedTarLayer {
    session: SevenZipSession,
    summary: ArchiveSummary,
    entries: Vec<ArchiveEntry>,
    path: PathBuf,
    comment: Option<String>,
    bomb_warning: Option<String>,
    temp: NestedArchiveTemp,
}

fn try_unwrap_double_layer_tar(
    engine: &SevenZipEngine,
    outer_source: &ArchiveSource,
    outer_password: Option<&str>,
    outer_summary: &ArchiveSummary,
    outer_entries: &[ArchiveEntry],
    cancel: &CancelToken,
) -> Result<Option<UnwrappedTarLayer>> {
    let Some(inner_idx) = detect_single_inner_tar(outer_summary, outer_entries) else {
        return Ok(None);
    };
    let Some(inner_entry) = outer_entries
        .iter()
        .find(|e| e.index == inner_idx && e.size <= NESTED_ARCHIVE_MAX_BYTES)
    else {
        return Ok(None);
    };

    let tar_temp = match engine.extract_nested_entry_to_temp(
        outer_source,
        outer_password,
        inner_entry,
        NESTED_ARCHIVE_MAX_BYTES,
        cancel,
    ) {
        Ok(temp) => temp,
        Err(SealBoxError::Cancelled) => return Err(SealBoxError::Cancelled),
        // Oversized stream or unreadable inner payload: gracefully keep the outer archive open.
        Err(_) => return Ok(None),
    };

    let inner_src = ArchiveSource::Path(
        tar_temp
            .extracted_archive_path
            .to_string_lossy()
            .into_owned(),
    );
    let Ok(inner_session) = engine.open_session(&inner_src, None) else {
        return Ok(None);
    };
    let (Ok(inner_summary), Ok(inner_entries)) =
        (inner_session.summary(), inner_session.list_entries())
    else {
        return Ok(None);
    };

    let comment = inner_session
        .comment()
        .ok()
        .flatten()
        .filter(|c| !c.is_empty());
    let bomb_warning = format_bomb_warning(&inner_summary);
    let path = tar_temp.extracted_archive_path.clone();

    Ok(Some(UnwrappedTarLayer {
        session: inner_session,
        summary: inner_summary,
        entries: inner_entries,
        path,
        comment,
        bomb_warning,
        temp: tar_temp,
    }))
}

fn open_archive_impl(
    engine: &SevenZipEngine,
    vault: Option<&SqlitePasswordVault>,
    req: OpenArchiveRequest,
    cancel: &CancelToken,
) -> Result<LoadedArchivePayload> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let archive_filename = req
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.path.display().to_string());
    let display_title = req
        .display_title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| archive_filename.clone());

    let source = ArchiveSource::Path(req.path.to_string_lossy().into_owned());
    let manual_pwd = normalize_optional_password(req.manual_password);
    let keyfile = normalize_optional_path(req.keyfile_path);
    let manual_plain_provided = manual_pwd.is_some() && keyfile.is_none();

    let mut used_password: Option<SecretPassword> = None;
    let mut matched_from_vault = false;
    let mut prompt_save_password = false;

    let (mut session, mut summary, mut entries) = if manual_pwd.is_some() {
        let (eff_pwd, _) = resolve_effective_password(manual_pwd, keyfile.as_deref())?;
        let eff_pwd = eff_pwd.expect("manual password normalized non-empty");
        let s = engine.open_session(&source, Some(eff_pwd.expose()))?;
        let sum = s.summary()?;
        let list = s.list_entries()?;
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        // For formats with unencrypted headers (e.g. ZIP or non-`-mhe` 7z), opening the header
        // succeeds even with a wrong password; verify against the smallest encrypted entry now.
        if !sum.has_encrypted_headers && sum.has_encrypted_entries {
            let target_idx = pick_fastest_probe_entry(&list);
            let verified = engine.test_password(&source, eff_pwd.expose(), target_idx, cancel)?;
            if !verified {
                return Err(SealBoxError::InvalidPassword);
            }
        }

        if sum.has_encrypted_headers || sum.has_encrypted_entries {
            prompt_save_password =
                should_prompt_save_password(vault, &eff_pwd, manual_plain_provided);
            used_password = Some(eff_pwd);
        }
        (s, sum, list)
    } else if let Some(kf_path) = keyfile.as_deref() {
        let kf_only = derive_2fa_password(None, kf_path)?.derived_password;
        match engine.open_session(&source, Some(kf_only.expose())) {
            Ok(mut s) => {
                let sum = s.summary()?;
                let list = s.list_entries()?;
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                if !sum.has_encrypted_headers && sum.has_encrypted_entries {
                    let target_idx = pick_fastest_probe_entry(&list);
                    if engine.test_password(&source, kf_only.expose(), target_idx, cancel)? {
                        used_password = Some(kf_only);
                    } else {
                        let Some((matched, matched_source)) = probe_vault_for_archive(
                            engine,
                            &source,
                            &archive_filename,
                            vault,
                            Some(kf_path),
                            target_idx,
                            req.probe_threads,
                            cancel,
                        )?
                        else {
                            return Err(SealBoxError::InvalidPassword);
                        };
                        drop(s);
                        s = engine.open_session(&source, Some(matched.expose()))?;
                        matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                        if matched_source == CandidateSource::EphemeralHint {
                            prompt_save_password =
                                should_prompt_save_password(vault, &matched, false);
                        }
                        used_password = Some(matched);
                    }
                } else if sum.has_encrypted_headers {
                    used_password = Some(kf_only);
                }
                (s, sum, list)
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    &source,
                    &archive_filename,
                    vault,
                    Some(kf_path),
                    None,
                    req.probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                let s = engine.open_session(&source, Some(matched.expose()))?;
                let sum = s.summary()?;
                let list = s.list_entries()?;
                matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                if matched_source == CandidateSource::EphemeralHint {
                    prompt_save_password = should_prompt_save_password(vault, &matched, false);
                }
                used_password = Some(matched);
                (s, sum, list)
            }
            Err(err) => return Err(err),
        }
    } else {
        match engine.open_session(&source, None) {
            Ok(mut s) => {
                let sum = s.summary()?;
                let list = s.list_entries()?;
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                // Unencrypted headers with encrypted entries (e.g. encrypted ZIP): auto-probe
                // vault + high-confidence filename hints so the session is immediately ready.
                if sum.has_encrypted_entries {
                    let target_idx = pick_fastest_probe_entry(&list);
                    if let Some((matched, matched_source)) = probe_vault_for_archive(
                        engine,
                        &source,
                        &archive_filename,
                        vault,
                        None,
                        target_idx,
                        req.probe_threads,
                        cancel,
                    )? {
                        drop(s);
                        s = engine.open_session(&source, Some(matched.expose()))?;
                        matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                        if matched_source == CandidateSource::EphemeralHint {
                            prompt_save_password =
                                should_prompt_save_password(vault, &matched, true);
                        }
                        used_password = Some(matched);
                    }
                }
                (s, sum, list)
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    &source,
                    &archive_filename,
                    vault,
                    None,
                    None,
                    req.probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                let s = engine.open_session(&source, Some(matched.expose()))?;
                let sum = s.summary()?;
                let list = s.list_entries()?;
                matched_from_vault = matches!(matched_source, CandidateSource::Vault(_));
                if matched_source == CandidateSource::EphemeralHint {
                    prompt_save_password = should_prompt_save_password(vault, &matched, true);
                }
                used_password = Some(matched);
                (s, sum, list)
            }
            Err(err) => return Err(err),
        }
    };

    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let mut effective_path = req.path;
    let mut comment = session.comment().ok().flatten().filter(|c| !c.is_empty());
    let mut bomb_warning = format_bomb_warning(&summary);
    let mut double_layer_temp: Option<NestedArchiveTemp> = None;

    // Transparently unwrap double-layer `.tar.gz`/`.tar.zst`/`.tar.bz2`/`.tar.xz` archives up to
    // 256 MiB via `extract_nested_entry_to_temp` (preserving MotW/quarantine).
    if req.auto_unwrap_tar {
        let unwrapped = try_unwrap_double_layer_tar(
            engine,
            &source,
            used_password.as_ref().map(SecretPassword::expose),
            &summary,
            &entries,
            cancel,
        )?;
        if let Some(inner) = unwrapped {
            session = inner.session;
            summary = inner.summary;
            entries = inner.entries;
            effective_path = inner.path;
            comment = inner.comment.or(comment);
            bomb_warning = merge_bomb_warnings(bomb_warning, inner.bomb_warning);
            double_layer_temp = Some(inner.temp);
        }
    }

    Ok(LoadedArchivePayload {
        path: effective_path,
        display_title,
        summary,
        entries,
        comment,
        bomb_warning,
        used_password,
        matched_from_vault,
        prompt_save_password,
        session: Arc::new(session),
        double_layer_temp,
    })
}

fn nested_open_impl(
    engine: &SevenZipEngine,
    vault: Option<&SqlitePasswordVault>,
    req: NestedOpenRequest,
    cancel: &CancelToken,
) -> Result<LoadedArchivePayload> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let outer_source = ArchiveSource::Path(req.outer_archive_path.to_string_lossy().into_owned());
    let outer_pwd = normalize_optional_password(req.outer_password);
    let nested_temp = engine.extract_nested_entry_to_temp(
        &outer_source,
        outer_pwd.as_ref().map(SecretPassword::expose),
        &req.entry,
        NESTED_ARCHIVE_MAX_BYTES,
        cancel,
    )?;

    let display_title = if req.outer_display_title.trim().is_empty() {
        nested_temp.display_name.clone()
    } else {
        format!("{} / {}", req.outer_display_title, nested_temp.display_name)
    };

    let open_req = OpenArchiveRequest {
        path: nested_temp.extracted_archive_path.clone(),
        display_title: Some(display_title),
        manual_password: req.nested_manual_password,
        keyfile_path: req.nested_keyfile_path,
        auto_unwrap_tar: req.auto_unwrap_tar,
        probe_threads: req.probe_threads,
    };

    let mut payload = open_archive_impl(engine, vault, open_req, cancel)?;
    // If the nested archive was not itself unwrapped into a fresh inner `.tar` temp dir,
    // retain `nested_temp` on the payload so the staged file remains available on disk.
    // Otherwise `nested_temp` drops right here on this background thread, shredding the
    // intermediate layer off the UI thread.
    if payload.double_layer_temp.is_none() {
        payload.double_layer_temp = Some(nested_temp);
    }
    Ok(payload)
}

struct ExtractExecParams<'a> {
    selected_indices: &'a [u32],
    conflict_policy: ConflictPolicy,
    preserve_paths: bool,
    threads: u32,
}

#[allow(clippy::too_many_arguments)]
fn resolve_operation_password(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    archive_path: &Path,
    vault: Option<&SqlitePasswordVault>,
    password: Option<SecretPassword>,
    keyfile: Option<&Path>,
    probe_threads: usize,
    cancel: &CancelToken,
) -> Result<(Option<SecretPassword>, bool)> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let manual_pwd = normalize_optional_password(password);
    if manual_pwd.is_some() {
        let (eff_pwd, _) = resolve_effective_password(manual_pwd, keyfile)?;
        return Ok((eff_pwd, false));
    }

    let archive_filename = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_path.display().to_string());

    if let Some(kf_path) = keyfile.filter(|p| !p.as_os_str().is_empty()) {
        let kf_only = derive_2fa_password(None, kf_path)?.derived_password;
        match engine.inspect(source, Some(kf_only.expose())) {
            Ok(sum) => {
                if !sum.has_encrypted_headers && sum.has_encrypted_entries {
                    let entries = engine.list_entries(source, Some(kf_only.expose()))?;
                    let target_idx = pick_fastest_probe_entry(&entries);
                    if engine.test_password(source, kf_only.expose(), target_idx, cancel)? {
                        return Ok((Some(kf_only), false));
                    }
                    let Some((matched, matched_source)) = probe_vault_for_archive(
                        engine,
                        source,
                        &archive_filename,
                        vault,
                        Some(kf_path),
                        target_idx,
                        probe_threads,
                        cancel,
                    )?
                    else {
                        return Err(SealBoxError::InvalidPassword);
                    };
                    return Ok((
                        Some(matched),
                        matches!(matched_source, CandidateSource::Vault(_)),
                    ));
                }
                return Ok((Some(kf_only), false));
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                let Some((matched, matched_source)) = probe_vault_for_archive(
                    engine,
                    source,
                    &archive_filename,
                    vault,
                    Some(kf_path),
                    None,
                    probe_threads,
                    cancel,
                )?
                else {
                    return Err(SealBoxError::PasswordRequired);
                };
                return Ok((
                    Some(matched),
                    matches!(matched_source, CandidateSource::Vault(_)),
                ));
            }
            Err(err) => return Err(err),
        }
    }

    match engine.inspect(source, None) {
        Ok(sum) => {
            if !sum.has_encrypted_entries {
                return Ok((None, false));
            }
            let entries = engine.list_entries(source, None)?;
            let target_idx = pick_fastest_probe_entry(&entries);
            let Some((matched, matched_source)) = probe_vault_for_archive(
                engine,
                source,
                &archive_filename,
                vault,
                None,
                target_idx,
                probe_threads,
                cancel,
            )?
            else {
                return Err(SealBoxError::PasswordRequired);
            };
            Ok((
                Some(matched),
                matches!(matched_source, CandidateSource::Vault(_)),
            ))
        }
        Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
            let Some((matched, matched_source)) = probe_vault_for_archive(
                engine,
                source,
                &archive_filename,
                vault,
                None,
                None,
                probe_threads,
                cancel,
            )?
            else {
                return Err(SealBoxError::PasswordRequired);
            };
            Ok((
                Some(matched),
                matches!(matched_source, CandidateSource::Vault(_)),
            ))
        }
        Err(err) => Err(err),
    }
}

pub(super) fn extract_impl(
    engine: &dyn ArchiveEngine,
    vault: Option<&SqlitePasswordVault>,
    req: ExtractRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<ExtractResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let ExtractRequest {
        archive_path,
        output_dir,
        password,
        keyfile_path,
        selected_indices,
        smart_extract,
        strip_single_redundant_dir,
        conflict_policy,
        preserve_paths,
        threads,
        max_total_uncompressed_bytes,
    } = req;

    let started = Instant::now();
    let keyfile = normalize_optional_path(keyfile_path);
    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
    let (effective_pwd, matched_from_vault) = resolve_operation_password(
        engine,
        &source,
        &archive_path,
        vault,
        password,
        keyfile.as_deref(),
        0,
        cancel,
    )?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);

    let bomb_tracker = if let Some(cap) = max_total_uncompressed_bytes {
        if selected_indices.is_empty() {
            let sum = engine.inspect(&source, pwd_ref)?;
            if sum.total_uncompressed_size > cap {
                return Err(SealBoxError::LimitExceeded(format!(
                    "archive uncompressed size ({} bytes) exceeds limit ({cap} bytes)",
                    sum.total_uncompressed_size
                )));
            }
        }
        Some(ZipBombTracker::new(cap))
    } else {
        None
    };

    let smart_plan = if smart_extract && preserve_paths {
        let all_entries = engine.list_entries(&source, pwd_ref)?;
        let target_entries: Vec<ArchiveEntry> = if selected_indices.is_empty() {
            all_entries
        } else {
            let selected: HashSet<u32> = selected_indices.iter().copied().collect();
            all_entries
                .into_iter()
                .filter(|e| selected.contains(&e.index))
                .collect()
        };

        if let Some(cap) = max_total_uncompressed_bytes {
            let entry_sum = target_entries
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.size));
            if entry_sum > cap {
                return Err(SealBoxError::LimitExceeded(format!(
                    "selected archive entry sizes ({entry_sum} bytes) exceed limit ({cap} bytes)"
                )));
            }
        }

        let policy = SmartExtractPolicy {
            strip_single_redundant_dir,
            ..SmartExtractPolicy::default()
        };
        Some(plan_smart_extract(
            &archive_path,
            &target_entries,
            &output_dir,
            &policy,
        )?)
    } else {
        None
    };

    let exec_params = ExtractExecParams {
        selected_indices: &selected_indices,
        conflict_policy,
        preserve_paths,
        threads,
    };

    let (effective_output_dir, smart_mode, extracted_bytes) = match smart_plan {
        Some(plan) => match plan.mode {
            mode @ (SmartExtractMode::ExtractFlat | SmartExtractMode::CreateArchiveSubdir(_)) => {
                fs::create_dir_all(&plan.effective_output_dir)?;
                let bytes = extract_with_guard(
                    engine,
                    &source,
                    pwd_ref,
                    &plan.effective_output_dir,
                    &exec_params,
                    cancel,
                    bomb_tracker.as_ref(),
                    on_progress,
                )?;
                (plan.effective_output_dir, Some(mode), bytes)
            }
            SmartExtractMode::ExtractAndStripTopDir { top_dir } => {
                fs::create_dir_all(&plan.effective_output_dir)?;
                let staging =
                    SecureTempDir::new_in_with_prefix(&plan.effective_output_dir, "smart-strip")?;
                let bytes = extract_with_guard(
                    engine,
                    &source,
                    pwd_ref,
                    staging.path(),
                    &exec_params,
                    cancel,
                    bomb_tracker.as_ref(),
                    on_progress,
                )?;
                let inner_dir = staging.path().join(&top_dir);
                reject_if_symlink_or_reparse(&inner_dir)?;
                match fs::symlink_metadata(&inner_dir) {
                    Ok(meta) if meta.is_dir() => {
                        move_dir_contents_with_policy(
                            &inner_dir,
                            &plan.effective_output_dir,
                            conflict_policy,
                        )?;
                    }
                    _ => {
                        move_dir_contents_with_policy(
                            staging.path(),
                            &plan.effective_output_dir,
                            conflict_policy,
                        )?;
                    }
                }
                staging.close()?;
                (
                    plan.effective_output_dir,
                    Some(SmartExtractMode::ExtractAndStripTopDir { top_dir }),
                    bytes,
                )
            }
        },
        None => {
            fs::create_dir_all(&output_dir)?;
            let bytes = extract_with_guard(
                engine,
                &source,
                pwd_ref,
                &output_dir,
                &exec_params,
                cancel,
                bomb_tracker.as_ref(),
                on_progress,
            )?;
            (output_dir, None, bytes)
        }
    };

    Ok(ExtractResult {
        effective_output_dir,
        smart_mode,
        extracted_bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
        matched_from_vault,
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_with_guard(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    password: Option<&str>,
    target_dir: &Path,
    params: &ExtractExecParams<'_>,
    cancel: &CancelToken,
    bomb_tracker: Option<&ZipBombTracker>,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<u64> {
    let opts = ExtractOptions {
        output_dir: target_dir.to_string_lossy().into_owned(),
        selected_indices: params.selected_indices.to_vec(),
        conflict_policy: params.conflict_policy,
        preserve_paths: params.preserve_paths,
        threads: params.threads,
        max_total_uncompressed_bytes: bomb_tracker.map(ZipBombTracker::max_bytes),
        filter_junk: false,
    };

    let observed_bytes = AtomicU64::new(0);
    let wrapped_progress = |ev: ProgressEvent| {
        observed_bytes.fetch_max(ev.completed_bytes, Ordering::Relaxed);
        if let Some(tracker) = bomb_tracker {
            let _ = tracker.record_total_bytes(ev.completed_bytes, cancel);
        }
        on_progress(ev);
    };

    let res = engine.extract(source, password, &opts, cancel, &wrapped_progress);

    if let Some(tracker) = bomb_tracker {
        let observed = tracker.extracted_bytes();
        if observed > tracker.max_bytes() {
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded limit ({})",
                tracker.max_bytes()
            )));
        }
    }

    res?;
    Ok(observed_bytes.load(Ordering::Relaxed))
}

fn compress_impl(
    engine: &dyn ArchiveEngine,
    req: CompressRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<CompressResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if req.inputs.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input files or directories selected for compression".into(),
        ));
    }
    if req.options.volume_size_bytes == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "volume_size_bytes must be greater than 0".into(),
        ));
    }
    if req.options.dict_size_bytes == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "dict_size_bytes must be greater than 0".into(),
        ));
    }
    if req.options.word_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "word_size must be greater than 0".into(),
        ));
    }

    let started = Instant::now();
    reject_if_symlink_or_reparse(&req.output_path)?;
    if req.options.volume_size_bytes.is_some_and(|v| v > 0) {
        let mut vol1_os = req.output_path.as_os_str().to_os_string();
        vol1_os.push(".001");
        reject_if_symlink_or_reparse(&PathBuf::from(vol1_os))?;
    }

    let mut opts = req.options;
    let keyfile = normalize_optional_path(req.keyfile_path);
    let (effective_pwd, keyfile_fingerprint) =
        resolve_effective_password(opts.password.take(), keyfile.as_deref())?;
    opts.password = effective_pwd;

    let strip_os_junk = req.filter.exclude_os_junk;
    let archive_filter = ArchiveFilter::new(req.filter);
    let items = collect_compress_items_filtered(&req.inputs, &archive_filter)?;
    if items.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input items remained after applying filter rules".into(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    // Source paths can point into staging. Keep its guard alive until the engine
    // has consumed all inputs, including the optional SFX verification pass.
    let (items, _staging, repro_summary) = if req.strip_metadata || req.deterministic {
        let policy = PrivacyPackOptions {
            deterministic: req.deterministic,
            strip_os_junk,
            strip_image_metadata: req.strip_metadata,
            strip_owner_metadata: true,
            sort_entries: true,
            ..PrivacyPackOptions::default()
        };
        let (prepared, staging, summary) = prepare_reproducible_items(&items, &policy)?;
        if prepared.is_empty() {
            return Err(SealBoxError::NotFound(
                "no input items remained after privacy/reproducible preparation".into(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        opts = apply_deterministic_compress_options(&opts, &policy);
        (prepared, staging, Some(summary))
    } else {
        (items, None, None)
    };

    // Two-phase high-speed updates would change the prepared order.
    let high_speed = req.high_speed_mode && repro_summary.is_none();
    let item_count = items.len();
    let (compressible_count, store_only_count, sfx_report) = if let Some(flavor) = req.sfx_flavor {
        let mut sfx_opts = opts.clone();
        let (ordered_items, comp_count, store_count) = if high_speed {
            let (compressible, store_only) = partition_for_high_speed(&items);
            let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
            let store_files = store_only.len();
            if comp_files == 0 && !store_only.is_empty() {
                sfx_opts.method = CompressionMethod::Store;
                sfx_opts.level = Some(0);
            }
            let mut combined = compressible;
            combined.extend(store_only);
            (combined, comp_files, store_files)
        } else {
            let file_count = items.iter().filter(|i| !i.is_dir).count();
            (items, file_count, 0)
        };

        let stub_override = normalize_optional_path(req.sfx_stub_path);
        let report = create_sfx_archive(
            engine,
            &req.output_path,
            &ordered_items,
            &sfx_opts,
            flavor,
            stub_override.as_deref(),
            req.verify_sfx,
            cancel,
            on_progress,
        )?;
        (comp_count, store_count, Some(report))
    } else if high_speed {
        let (compressible, store_only) = partition_for_high_speed(&items);
        let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
        let store_files = store_only.len();

        if store_only.is_empty() {
            engine.compress(&req.output_path, &compressible, &opts, cancel, on_progress)?;
        } else if comp_files == 0 {
            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            engine.compress(&req.output_path, &items, &store_opts, cancel, on_progress)?;
        } else if opts.volume_size_bytes.is_none()
            && matches!(opts.format, ArchiveFormat::SevenZip | ArchiveFormat::Zip)
        {
            // Two-phase high-speed archiving: compress compressible entries first, then append
            // already-compressed/high-entropy files using Store/Copy mode via `update_archive`.
            engine.compress(&req.output_path, &compressible, &opts, cancel, on_progress)?;

            if cancel.is_cancelled() {
                let _ = fs::remove_file(&req.output_path);
                return Err(SealBoxError::Cancelled);
            }

            let out_src = ArchiveSource::Path(req.output_path.to_string_lossy().into_owned());
            let pwd_ref = opts.password.as_ref().map(SecretPassword::expose);
            let existing = engine.list_entries(&out_src, pwd_ref)?;
            let mut ops: Vec<UpdateOperation> = existing
                .iter()
                .map(|e| UpdateOperation::Keep(e.index))
                .collect();
            for item in &store_only {
                ops.push(UpdateOperation::Add(item.clone()));
            }

            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            store_opts.solid = false;
            store_opts.dict_size_bytes = None;
            store_opts.word_size = None;

            if let Err(err) = engine.update_archive(
                &req.output_path,
                &req.output_path,
                pwd_ref,
                &ops,
                &store_opts,
                cancel,
                on_progress,
            ) {
                let _ = fs::remove_file(&req.output_path);
                return Err(err);
            }
        } else {
            let mut ordered = compressible;
            ordered.extend(store_only);
            engine.compress(&req.output_path, &ordered, &opts, cancel, on_progress)?;
        }

        (comp_files, store_files, None)
    } else {
        let file_count = items.iter().filter(|i| !i.is_dir).count();
        engine.compress(&req.output_path, &items, &opts, cancel, on_progress)?;
        (file_count, 0, None)
    };

    let is_split = opts.volume_size_bytes.is_some() && sfx_report.is_none();
    let (total_output_bytes, volume_count) = measure_output_size(&req.output_path, is_split);

    Ok(CompressResult {
        output_path: req.output_path,
        item_count,
        compressible_count,
        store_only_count,
        total_output_bytes,
        volume_count,
        sfx_report,
        repro_summary,
        keyfile_fingerprint,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

pub(super) struct PlannedUpdateOps {
    pub(super) ops: Vec<UpdateOperation>,
    pub(super) kept: usize,
    pub(super) renamed: usize,
    pub(super) deleted: usize,
    pub(super) added: usize,
}

pub(super) fn build_update_operations(
    existing_entries: &[ArchiveEntry],
    add_paths: &[PathBuf],
    add_target_dir: Option<&str>,
    delete_indices: &[u32],
    renames: &[(u32, String)],
    filter: Option<&FilterOptions>,
) -> Result<PlannedUpdateOps> {
    let delete_set: HashSet<u32> = delete_indices.iter().copied().collect();
    let mut rename_map: BTreeMap<u32, String> = BTreeMap::new();

    for (idx, raw_new_path) in renames {
        if delete_set.contains(idx) {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "entry index {idx} cannot be both deleted and renamed"
            )));
        }
        let safe_path = sanitize_archive_path(raw_new_path.trim())?;
        let normalized = safe_path.to_string_lossy().replace('\\', "/");
        if rename_map.insert(*idx, normalized).is_some() {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "duplicate rename target for entry index {idx}"
            )));
        }
    }

    let valid_indices: HashSet<u32> = existing_entries.iter().map(|e| e.index).collect();
    for &idx in &delete_set {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot delete index {idx}: entry does not exist in archive"
            )));
        }
    }
    for &idx in rename_map.keys() {
        if !valid_indices.contains(&idx) {
            return Err(SealBoxError::NotFound(format!(
                "cannot rename index {idx}: entry does not exist in archive"
            )));
        }
    }

    let target_prefix = match add_target_dir.map(str::trim) {
        Some(dir) if !dir.is_empty() && dir != "/" => {
            let safe = sanitize_archive_path(dir)?;
            Some(safe.to_string_lossy().replace('\\', "/"))
        }
        _ => None,
    };

    let mut ops = Vec::with_capacity(existing_entries.len() + add_paths.len());
    let mut kept = 0usize;
    let mut renamed = 0usize;
    let mut deleted = 0usize;

    for entry in existing_entries {
        if delete_set.contains(&entry.index) {
            deleted += 1;
            continue;
        }
        if let Some(new_path) = rename_map.get(&entry.index) {
            ops.push(UpdateOperation::Rename {
                old_index: entry.index,
                new_path: new_path.clone(),
            });
            renamed += 1;
        } else {
            ops.push(UpdateOperation::Keep(entry.index));
            kept += 1;
        }
    }

    let added_items = if add_paths.is_empty() {
        Vec::new()
    } else if let Some(filter_opts) = filter {
        let compiled = ArchiveFilter::new(filter_opts.clone());
        collect_compress_items_filtered(add_paths, &compiled)?
    } else {
        collect_compress_items(add_paths)?
    };
    let added = added_items.len();

    for mut item in added_items {
        if let Some(prefix) = &target_prefix {
            item.archive_path = format!("{prefix}/{}", item.archive_path);
        }
        ops.push(UpdateOperation::Add(item));
    }

    Ok(PlannedUpdateOps {
        ops,
        kept,
        renamed,
        deleted,
        added,
    })
}

fn update_impl(
    engine: &dyn ArchiveEngine,
    req: UpdateRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<UpdateResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    if req.add_paths.is_empty()
        && req.delete_indices.is_empty()
        && req.renames.is_empty()
        && req.output_path.is_none()
    {
        return Err(SealBoxError::UnsupportedFormat(
            "archive update requires at least one add, delete, rename, or output target".into(),
        ));
    }

    let started = Instant::now();
    let keyfile = normalize_optional_path(req.keyfile_path);
    let (effective_pwd, _) = resolve_effective_password(req.password, keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(req.archive_path.to_string_lossy().into_owned());

    let summary = engine.inspect(&src, pwd_ref)?;
    let existing_entries = engine.list_entries(&src, pwd_ref)?;
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let planned = build_update_operations(
        &existing_entries,
        &req.add_paths,
        req.add_target_dir.as_deref(),
        &req.delete_indices,
        &req.renames,
        req.filter.as_ref(),
    )?;

    let out_path = req.output_path.unwrap_or_else(|| req.archive_path.clone());
    reject_if_symlink_or_reparse(&out_path)?;

    let opts = CompressOptions {
        format: summary.format,
        method: CompressionMethod::Default,
        level: req.level,
        threads: req.threads,
        password: effective_pwd,
        encrypt_headers: summary.has_encrypted_headers,
        solid: summary.is_solid,
        ..CompressOptions::default()
    };

    engine.update_archive(
        &req.archive_path,
        &out_path,
        opts.password.as_ref().map(SecretPassword::expose),
        &planned.ops,
        &opts,
        cancel,
        on_progress,
    )?;

    Ok(UpdateResult {
        output_path: out_path,
        kept: planned.kept,
        renamed: planned.renamed,
        deleted: planned.deleted,
        added: planned.added,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

pub(super) fn test_archive_impl(
    engine: &dyn ArchiveEngine,
    vault: Option<&SqlitePasswordVault>,
    req: TestArchiveRequest,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<TestArchiveResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let started = Instant::now();
    let keyfile = normalize_optional_path(req.keyfile_path);
    let source = ArchiveSource::Path(req.archive_path.to_string_lossy().into_owned());
    let (effective_pwd, matched_from_vault) = resolve_operation_password(
        engine,
        &source,
        &req.archive_path,
        vault,
        req.password,
        keyfile.as_deref(),
        0,
        cancel,
    )?;

    engine.test_archive(
        &source,
        effective_pwd.as_ref().map(SecretPassword::expose),
        req.threads,
        cancel,
        on_progress,
    )?;

    Ok(TestArchiveResult {
        archive_path: req.archive_path,
        elapsed_ms: started.elapsed().as_millis() as u64,
        matched_from_vault,
    })
}

fn preview_entry_impl(
    session: &SevenZipSession,
    req: PreviewEntryRequest,
    cancel: &CancelToken,
) -> Result<PreviewEntryResult> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let kind = classify_preview_kind(&req.entry, req.force_hex);
    let content = match kind {
        PreviewKind::ExternalOnly => decode_preview_from_bytes(
            &req.entry,
            &[],
            req.codepage,
            req.force_hex,
            &req.limits,
            req.thumbnail_max_size,
        )?,
        PreviewKind::Image => {
            if req.limits.max_image_compressed_bytes == 0 {
                return Err(SealBoxError::LimitExceeded(
                    "max_image_compressed_bytes is 0".into(),
                ));
            }
            if req.entry.size > req.limits.max_image_compressed_bytes {
                return Err(SealBoxError::LimitExceeded(format!(
                    "image entry size ({} bytes) exceeds preview limit ({} bytes)",
                    req.entry.size, req.limits.max_image_compressed_bytes
                )));
            }
            let bytes = session.extract_entry_to_mem(
                req.entry.index,
                req.limits.max_image_compressed_bytes,
                cancel,
            )?;
            decode_preview_from_bytes(
                &req.entry,
                &bytes,
                req.codepage,
                req.force_hex,
                &req.limits,
                req.thumbnail_max_size,
            )?
        }
        PreviewKind::Text => {
            if req.limits.max_text_bytes == 0 {
                PreviewContent::Text(preview_text_from_bytes(
                    &[],
                    req.codepage,
                    req.entry.size > 0,
                ))
            } else {
                let bytes = session.extract_entry_to_mem(
                    req.entry.index,
                    req.limits.max_text_bytes,
                    cancel,
                )?;
                decode_preview_from_bytes(
                    &req.entry,
                    &bytes,
                    req.codepage,
                    req.force_hex,
                    &req.limits,
                    req.thumbnail_max_size,
                )?
            }
        }
        PreviewKind::Hex => {
            if req.limits.max_hex_bytes == 0 {
                PreviewContent::Hex(HexPreview {
                    lines: Vec::new(),
                    total_bytes_previewed: 0,
                    truncated: req.entry.size > 0,
                })
            } else {
                let bytes = session.extract_entry_to_mem(
                    req.entry.index,
                    req.limits.max_hex_bytes as u64,
                    cancel,
                )?;
                decode_preview_from_bytes(
                    &req.entry,
                    &bytes,
                    req.codepage,
                    req.force_hex,
                    &req.limits,
                    req.thumbnail_max_size,
                )?
            }
        }
    };

    Ok(PreviewEntryResult {
        entry_index: req.entry.index,
        entry_path: req.entry.path,
        content,
    })
}

pub(super) fn decode_preview_from_bytes(
    entry: &ArchiveEntry,
    bytes: &[u8],
    codepage: CodepageId,
    force_hex: bool,
    limits: &PreviewLimits,
    thumbnail_max_size: Option<(u32, u32)>,
) -> Result<PreviewContent> {
    match classify_preview_kind(entry, force_hex) {
        PreviewKind::ExternalOnly => {
            let extension = if entry.is_dir {
                String::new()
            } else {
                entry_extension_lower(&entry.path)
            };
            Ok(PreviewContent::ExternalOnly {
                extension,
                size: entry.size,
            })
        }
        PreviewKind::Image => {
            let decoded = match thumbnail_max_size {
                Some((max_w, max_h)) => decode_thumbnail_from_bytes(bytes, max_w, max_h, limits)?,
                None => decode_image_from_bytes(bytes, limits)?,
            };
            Ok(PreviewContent::Image(decoded))
        }
        PreviewKind::Text => {
            let cap = usize::try_from(limits.max_text_bytes).unwrap_or(usize::MAX);
            let view = &bytes[..bytes.len().min(cap)];
            let truncated = bytes.len() > cap || entry.size > view.len() as u64;
            Ok(PreviewContent::Text(preview_text_from_bytes(
                view, codepage, truncated,
            )))
        }
        PreviewKind::Hex => {
            let mut hex = preview_hex_from_bytes(bytes, 0, limits.max_hex_bytes);
            if entry.size > hex.total_bytes_previewed as u64 {
                hex.truncated = true;
            }
            Ok(PreviewContent::Hex(hex))
        }
    }
}

fn entry_extension_lower(path: &str) -> String {
    let leaf = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match leaf.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn allocate_unique_rename_path(dst_path: &Path) -> Result<PathBuf> {
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| SealBoxError::UnsafePath(dst_path.display().to_string()))?;

    let (stem, ext_suffix) = match file_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (file_name.as_str(), String::new()),
    };

    for idx in 1u64..=100_000 {
        let candidate = parent.join(format!("{stem}_{idx}{ext_suffix}"));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }

    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "unable to allocate unique destination name for {}",
            dst_path.display()
        ),
    )))
}

/// Moves extracted entries from a staging directory into `dst_dir` while enforcing
/// [`ConflictPolicy`] and rejecting symlinks or Windows reparse points.
fn move_dir_contents_with_policy(
    src_dir: &Path,
    dst_dir: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    reject_if_symlink_or_reparse(src_dir)?;
    let src_dir_meta = fs::symlink_metadata(src_dir)?;
    if !src_dir_meta.is_dir() {
        return Err(SealBoxError::UnsafePath(src_dir.display().to_string()));
    }

    reject_if_symlink_or_reparse(dst_dir)?;
    match fs::symlink_metadata(dst_dir) {
        Ok(dst_dir_meta) => {
            if !dst_dir_meta.is_dir() {
                return Err(SealBoxError::UnsafePath(dst_dir.display().to_string()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dst_dir)?;
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    }

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let src_path = entry.path();
        reject_if_symlink_or_reparse(&src_path)?;
        let src_meta = fs::symlink_metadata(&src_path)?;

        let dst_path = dst_dir.join(entry.file_name());
        reject_if_symlink_or_reparse(&dst_path)?;
        match fs::symlink_metadata(&dst_path) {
            Ok(dst_meta) => {
                if src_meta.is_dir() && dst_meta.is_dir() {
                    move_dir_contents_with_policy(&src_path, &dst_path, conflict_policy)?;
                    let _ = fs::remove_dir(&src_path);
                } else {
                    match conflict_policy {
                        ConflictPolicy::Overwrite | ConflictPolicy::Ask => {
                            if dst_meta.is_dir() {
                                fs::remove_dir_all(&dst_path)?;
                            } else {
                                fs::remove_file(&dst_path)?;
                            }
                            fs::rename(&src_path, &dst_path)?;
                        }
                        ConflictPolicy::Skip => {}
                        ConflictPolicy::AutoRename => {
                            let renamed_dst = allocate_unique_rename_path(&dst_path)?;
                            fs::rename(&src_path, &renamed_dst)?;
                        }
                        ConflictPolicy::OverwriteOlder => {
                            let should_overwrite = match (src_meta.modified(), dst_meta.modified())
                            {
                                (Ok(src_t), Ok(dst_t)) => src_t > dst_t,
                                _ => false,
                            };
                            if should_overwrite {
                                if dst_meta.is_dir() {
                                    fs::remove_dir_all(&dst_path)?;
                                } else {
                                    fs::remove_file(&dst_path)?;
                                }
                                fs::rename(&src_path, &dst_path)?;
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::rename(&src_path, &dst_path)?;
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Ok(())
}

fn measure_output_size(output: &Path, is_split: bool) -> (u64, usize) {
    if !is_split || output.exists() {
        let size = fs::metadata(output).map_or(0, |m| m.len());
        return (size, usize::from(output.exists()));
    }

    let mut total_bytes = 0u64;
    let mut volumes = 0usize;
    let base_os = output.as_os_str();
    for idx in 1u32..=9999 {
        let mut vol_os = base_os.to_os_string();
        vol_os.push(format!(".{idx:03}"));
        let vol_path = PathBuf::from(vol_os);
        match fs::metadata(&vol_path) {
            Ok(meta) => {
                total_bytes = total_bytes.saturating_add(meta.len());
                volumes += 1;
            }
            Err(_) => break,
        }
    }
    (total_bytes, volumes)
}
