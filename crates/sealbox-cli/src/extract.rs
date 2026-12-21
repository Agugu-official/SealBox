use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use sealbox_core::{
    Result, SealBoxError,
    archive::{
        CancelToken, ConflictPolicy, ExtractOptions, OpenOptions, is_multi_volume_archive,
    },
    batch::{BatchExtractOptions, extract_batch},
    engine::{ArchiveEngine, ArchiveSource},
    nested::extract_transparent,
    password::SecretPassword,
    recursive::{
        HARD_MAX_RECURSIVE_DEPTH, RecursiveExtractOptions, RecursiveLayerStatus, extract_recursive,
    },
    security::{
        SecureTempDir, ZipBombAssessment, ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk,
        sanitize_for_terminal,
    },
    smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract},
    vault::SqlitePasswordVault,
};

use crate::cli::{BatchExtractArgs, ExtractArgs};
use crate::helpers::{
    is_symlink_or_reparse, load_engine, move_dir_contents_with_policy,
    parse_optional_native_code_page,
};
use crate::vault::{
    ENV_MASTER_PASSWORD, ENV_PASSWORD, resolve_explicit_password, resolve_read_password,
    resolve_secret_input,
};

pub(crate) fn cmd_extract(lib_override: Option<&Path>, args: ExtractArgs) -> Result<()> {
    if args.delete_source && is_multi_volume_archive(Path::new(&args.archive)) {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "refusing --delete-source on multi-volume archive '{}': deleting only one volume would orphan sibling volumes; extract without --delete-source and remove the volume set manually",
            sanitize_for_terminal(&args.archive)
        )));
    }

    let code_page = parse_optional_native_code_page(args.code_page.as_deref())?;
    let engine = load_engine(lib_override)?;
    let cancel = CancelToken::new();
    let conflict_policy = ConflictPolicy::from(args.overwrite);

    if args.recursive {
        if code_page.is_some() {
            return Err(SealBoxError::UnsupportedFormat(
                "--code-page is not supported with --recursive extraction".into(),
            ));
        }
        if args.keyfile.is_some() && args.vault.is_some() {
            return Err(SealBoxError::UnsupportedFormat(
                "--keyfile cannot be combined with --vault during --recursive extraction".into(),
            ));
        }

        let explicit_pwd =
            resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
        let vault_db = match args.vault {
            Some(vault_path) => {
                let master_secret = resolve_secret_input(
                    args.master_password,
                    args.master_password_stdin,
                    ENV_MASTER_PASSWORD,
                    "master password",
                )?
                .ok_or_else(|| {
                    SealBoxError::Vault(
                        "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required when using --vault"
                            .into(),
                    )
                })?;
                Some(SqlitePasswordVault::open(&vault_path, &master_secret)?)
            }
            None => {
                if args.master_password.is_some() || args.master_password_stdin {
                    return Err(SealBoxError::Vault(
                        "--vault <PATH> is required when using --master-password or --master-password-stdin"
                            .into(),
                    ));
                }
                None
            }
        };

        let probe_threads = if args.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get().min(8))
                .unwrap_or(4)
        } else {
            args.threads as usize
        };

        let mut rec_opts = RecursiveExtractOptions {
            max_depth: args.max_depth,
            delete_intermediate: args.delete_intermediate,
            smart_extract: !args.no_smart,
            extract_options: ExtractOptions {
                conflict_policy,
                threads: args.threads,
                max_total_uncompressed_bytes: args.max_bytes,
                filter_junk: args.filter_junk,
                ..ExtractOptions::default()
            },
            probe_threads,
            ..RecursiveExtractOptions::default()
        };
        if let Some(cap) = args.max_bytes {
            rec_opts.max_total_bytes = cap;
        }

        if !args.json && args.max_depth > HARD_MAX_RECURSIVE_DEPTH {
            eprintln!(
                "Warning: --max-depth {} exceeds hard ceiling ({HARD_MAX_RECURSIVE_DEPTH}); clamping to {HARD_MAX_RECURSIVE_DEPTH}.",
                args.max_depth
            );
        }

        let base_output = PathBuf::from(&args.output);
        let start = Instant::now();
        let report = extract_recursive(
            &engine,
            Path::new(&args.archive),
            &base_output,
            explicit_pwd.as_ref(),
            vault_db.as_ref(),
            &rec_opts,
            &cancel,
            &|_| {},
        )?;

        if args.delete_source {
            fs::remove_file(&args.archive)?;
        }

        if args.json {
            println!("{}", sealbox_core::to_json_pretty(&report)?);
            return Ok(());
        }

        for ev in &report.events {
            let safe_arc = sanitize_for_terminal(&ev.archive_path.display().to_string());
            match &ev.status {
                RecursiveLayerStatus::Extracted => {
                    let out_display = ev
                        .output_dir
                        .as_ref()
                        .map(|p| sanitize_for_terminal(&p.display().to_string()))
                        .unwrap_or_else(|| "-".to_string());
                    let vault_tag = ev
                        .matched_password_id
                        .map(|id| format!(" [vault #{id}]"))
                        .unwrap_or_default();
                    let del_tag = if ev.intermediate_deleted {
                        " [intermediate deleted]"
                    } else {
                        ""
                    };
                    println!(
                        "  [depth={}] EXTRACTED    {safe_arc} -> {out_display} ({} entries, {} bytes){vault_tag}{del_tag}",
                        ev.depth, ev.entries_extracted, ev.bytes_extracted
                    );
                }
                RecursiveLayerStatus::CycleSkipped => {
                    println!("  [depth={}] CYCLE        {safe_arc} (SHA-256 already seen)", ev.depth);
                }
                RecursiveLayerStatus::DepthLimitReached => {
                    println!("  [depth={}] DEPTH_LIMIT  {safe_arc}", ev.depth);
                }
                RecursiveLayerStatus::SkippedUnreadable { reason } => {
                    println!(
                        "  [depth={}] SKIPPED      {safe_arc} ({})",
                        ev.depth,
                        sanitize_for_terminal(reason)
                    );
                }
            }
        }

        println!(
            "Recursive extract finished in {:?}: archives_extracted={}, max_depth_reached={}, total_entries={}, total_bytes={}, cycles_detected={}, intermediates_deleted={}, skipped_unreadable={}, output={}",
            start.elapsed(),
            report.archives_extracted,
            report.max_depth_reached,
            report.total_entries_extracted,
            report.total_bytes_extracted,
            report.cycles_detected,
            report.intermediates_deleted,
            report.skipped_unreadable,
            sanitize_for_terminal(&report.final_output_dir.display().to_string())
        );

        if args.delete_source {
            println!(
                "Deleted source archive: {}",
                sanitize_for_terminal(&args.archive)
            );
        }

        return Ok(());
    }

    let src = ArchiveSource::Path(args.archive.clone());

    let effective_pwd = resolve_read_password(
        &engine,
        &src,
        &args.archive,
        args.password,
        args.password_stdin,
        args.keyfile.as_deref(),
        args.vault,
        args.master_password,
        args.master_password_stdin,
        args.threads,
        &cancel,
    )?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page,
    };

    // Pre-flight Zip-Bomb cap check (or risk warning when --max-bytes is omitted).
    let bomb_tracker = if let Some(cap) = args.max_bytes {
        let sum = engine.inspect_with_options(&src, &open_opts)?;
        if sum.total_uncompressed_size > cap {
            return Err(SealBoxError::LimitExceeded(format!(
                "archive uncompressed size ({} bytes) exceeds --max-bytes limit ({cap} bytes)",
                sum.total_uncompressed_size
            )));
        }
        Some(ZipBombTracker::new(cap))
    } else {
        if let Ok(ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        }) = engine
            .inspect_with_options(&src, &open_opts)
            .map(|sum| assess_archive_bomb_risk(&sum, &ZipBombPolicy::default()))
        {
            eprintln!(
                "Warning: archive flagged as suspicious Zip-Bomb risk ({}; estimated={estimated_uncompressed} bytes, ratio={ratio:.2}x); pass --max-bytes to enforce a hard byte cap.",
                sanitize_for_terminal(&reason)
            );
        }
        None
    };

    let base_output = PathBuf::from(&args.output);
    let start = Instant::now();

    let final_output_dir = if args.nested {
        fs::create_dir_all(&base_output)?;
        let extract_opts = ExtractOptions {
            output_dir: base_output.to_string_lossy().into_owned(),
            conflict_policy,
            threads: args.threads,
            max_total_uncompressed_bytes: bomb_tracker.as_ref().map(ZipBombTracker::max_bytes),
            filter_junk: args.filter_junk,
            ..ExtractOptions::default()
        };
        let target_dir = extract_transparent(
            &engine,
            &src,
            pwd_ref,
            &extract_opts,
            args.smart,
            args.filter_junk,
            &cancel,
            &|ev| {
                if let Some(ref tracker) = bomb_tracker {
                    let _ = tracker.record_total_bytes(ev.completed_bytes, &cancel);
                }
            },
        )?;
        if let Some(ref tracker) = bomb_tracker {
            let observed = tracker.extracted_bytes();
            if observed > tracker.max_bytes() {
                return Err(SealBoxError::LimitExceeded(format!(
                    "extracted bytes ({observed}) exceeded --max-bytes limit ({})",
                    tracker.max_bytes()
                )));
            }
        }
        target_dir
    } else {
        let smart_plan = if args.smart {
            let entries = engine.list_entries_with_options(&src, &open_opts)?;
            if let Some(cap) = args.max_bytes {
                let entry_sum: u64 = entries
                    .iter()
                    .fold(0u64, |acc, e| acc.saturating_add(e.size));
                if entry_sum > cap {
                    return Err(SealBoxError::LimitExceeded(format!(
                        "archive entry sizes ({entry_sum} bytes) exceed --max-bytes limit ({cap} bytes)"
                    )));
                }
            }
            let policy = SmartExtractPolicy {
                strip_single_redundant_dir: args.strip_single_dir,
                ..SmartExtractPolicy::default()
            };
            Some(plan_smart_extract(
                Path::new(&args.archive),
                &entries,
                &base_output,
                &policy,
            )?)
        } else {
            None
        };

        match smart_plan {
            Some(ref plan) => match &plan.mode {
                SmartExtractMode::ExtractFlat => {
                    println!(
                        "Smart Extract: flat -> {}",
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        &plan.effective_output_dir,
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    plan.effective_output_dir.clone()
                }
                SmartExtractMode::CreateArchiveSubdir(subdir) => {
                    println!(
                        "Smart Extract: create subfolder '{}' -> {}",
                        sanitize_for_terminal(subdir),
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        &plan.effective_output_dir,
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    plan.effective_output_dir.clone()
                }
                SmartExtractMode::ExtractAndStripTopDir { top_dir } => {
                    println!(
                        "Smart Extract: strip redundant top dir '{}' -> {}",
                        sanitize_for_terminal(top_dir),
                        sanitize_for_terminal(&plan.effective_output_dir.display().to_string())
                    );
                    fs::create_dir_all(&plan.effective_output_dir)?;
                    let staging = SecureTempDir::new_in_with_prefix(
                        &plan.effective_output_dir,
                        "smart-strip",
                    )?;
                    extract_with_guard(
                        &engine,
                        &src,
                        &open_opts,
                        staging.path(),
                        args.threads,
                        conflict_policy,
                        args.filter_junk,
                        &cancel,
                        bomb_tracker.as_ref(),
                    )?;
                    let inner_dir = staging.path().join(top_dir);
                    match fs::symlink_metadata(&inner_dir) {
                        Ok(meta) if is_symlink_or_reparse(&meta) => {
                            return Err(SealBoxError::UnsafePath(inner_dir.display().to_string()));
                        }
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
                    plan.effective_output_dir.clone()
                }
            },
            None => {
                extract_with_guard(
                    &engine,
                    &src,
                    &open_opts,
                    &base_output,
                    args.threads,
                    conflict_policy,
                    args.filter_junk,
                    &cancel,
                    bomb_tracker.as_ref(),
                )?;
                base_output
            }
        }
    };

    println!(
        "Extracted to {} in {:?}",
        sanitize_for_terminal(&final_output_dir.display().to_string()),
        start.elapsed()
    );

    if args.delete_source {
        fs::remove_file(&args.archive)?;
        println!(
            "Deleted source archive: {}",
            sanitize_for_terminal(&args.archive)
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_with_guard(
    engine: &dyn ArchiveEngine,
    src: &ArchiveSource,
    open_opts: &OpenOptions<'_>,
    target_dir: &Path,
    threads: u32,
    conflict_policy: ConflictPolicy,
    filter_junk: bool,
    cancel: &CancelToken,
    bomb_tracker: Option<&ZipBombTracker>,
) -> Result<()> {
    let opts = ExtractOptions {
        output_dir: target_dir.to_string_lossy().into_owned(),
        conflict_policy,
        threads,
        max_total_uncompressed_bytes: bomb_tracker.map(ZipBombTracker::max_bytes),
        filter_junk,
        ..ExtractOptions::default()
    };

    let res = engine.extract_with_options(src, open_opts, &opts, cancel, &|ev| {
        if let Some(tracker) = bomb_tracker {
            let _ = tracker.record_total_bytes(ev.completed_bytes, cancel);
        }
    });

    if let Some(tracker) = bomb_tracker {
        let observed = tracker.extracted_bytes();
        if observed > tracker.max_bytes() {
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded --max-bytes limit ({})",
                tracker.max_bytes()
            )));
        }
    }

    res
}

pub(crate) fn cmd_batch_extract(lib_override: Option<&Path>, args: BatchExtractArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let explicit_pwd =
        resolve_secret_input(args.password, args.password_stdin, ENV_PASSWORD, "password")?;

    let vault_db = match args.vault {
        Some(vault_path) => {
            let master_secret = resolve_secret_input(
                args.master_password,
                args.master_password_stdin,
                ENV_MASTER_PASSWORD,
                "master password",
            )?
            .ok_or_else(|| {
                SealBoxError::Vault(
                    "--master-password, --master-password-stdin, or SEALBOX_MASTER_PASSWORD is required when using --vault"
                        .into(),
                )
            })?;
            Some(SqlitePasswordVault::open(&vault_path, &master_secret)?)
        }
        None => {
            if args.master_password.is_some() || args.master_password_stdin {
                return Err(SealBoxError::Vault(
                    "--vault <PATH> is required when using --master-password or --master-password-stdin"
                        .into(),
                ));
            }
            None
        }
    };

    fs::create_dir_all(&args.output)?;
    let probe_threads = if args.threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4)
    } else {
        args.threads as usize
    };

    let batch_opts = BatchExtractOptions {
        base_output_dir: args.output,
        smart_extract: args.smart,
        transparent_nested: args.nested,
        filter_junk: args.filter_junk,
        extract_options: ExtractOptions {
            conflict_policy: ConflictPolicy::from(args.conflict),
            threads: args.threads,
            filter_junk: args.filter_junk,
            ..ExtractOptions::default()
        },
        probe_threads,
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    let report = extract_batch(
        &engine,
        &args.archives,
        explicit_pwd.as_ref().map(SecretPassword::expose),
        vault_db.as_ref(),
        &batch_opts,
        &cancel,
        &|_, _, _, _| {},
    );

    for item in &report.items {
        let src_label = sanitize_for_terminal(&item.archive_path.display().to_string());
        match (&item.output_dir, &item.error) {
            (Some(out), None) => {
                let pwd_tag = item
                    .matched_password_id
                    .map(|id| format!(" [vault #{id}]"))
                    .unwrap_or_default();
                println!(
                    "OK      {src_label} -> {} ({} ms){pwd_tag}",
                    sanitize_for_terminal(&out.display().to_string()),
                    item.elapsed_ms
                );
            }
            (_, Some(err)) => {
                println!(
                    "FAILED  {src_label} ({} ms): {}",
                    item.elapsed_ms,
                    sanitize_for_terminal(err)
                );
            }
            (None, None) => {
                println!("FAILED  {src_label} ({} ms): no output produced", item.elapsed_ms);
            }
        }
    }

    println!(
        "Batch extract finished in {:?}: total={}, succeeded={}, failed={}",
        start.elapsed(),
        report.total,
        report.succeeded,
        report.failed
    );

    if report.failed > 0 {
        return Err(SealBoxError::CorruptArchive(format!(
            "{} of {} archive extraction(s) failed",
            report.failed, report.total
        )));
    }

    Ok(())
}
