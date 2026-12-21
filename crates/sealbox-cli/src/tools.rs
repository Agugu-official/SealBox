use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sealbox_core::{
    Result, SealBoxError,
    archive::CancelToken,
    engine::{ArchiveEngine, ArchiveSource},
    hash::{ManifestVerifyStatus, compute_file_hashes, format_manifest, verify_manifest},
    par2::{Par2CreateOptions, Par2FileStatus, create_par2_set, repair_par2_set, verify_par2_set},
    prober::pick_fastest_probe_entry,
    recovery::{RecoveryConfig, RecoveryStrategy, run_password_recovery},
    repair::{diagnose_7z_header, repair_zip},
    security::{read_regular_file_to_string_bounded, sanitize_for_terminal},
    task::{CliAuthHint, PresetStore, TaskSpec, export_cli_command_with_auth, format_extension},
};

use crate::cli::{Diagnose7zArgs, HashArgs, Par2Action, PresetsAction, RecoverArgs, RepairArgs};
use crate::helpers::{
    default_par2_index_path, derive_manifest_rel_path, infer_hash_algo_from_manifest_path,
    load_engine, parse_hash_algorithms, parse_par2_volume_scheme, parse_recovery_rules,
    parse_shell_dialect,
};

pub(crate) fn cmd_hash(args: HashArgs) -> Result<()> {
    let cancel = CancelToken::new();

    if let Some(manifest_path) = args.verify {
        const MAX_HASH_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
        let content =
            read_regular_file_to_string_bounded(&manifest_path, MAX_HASH_MANIFEST_BYTES)?;
        let hash_algo = match args.algo.as_deref() {
            Some(raw) => {
                let parsed = parse_hash_algorithms(raw)?;
                if parsed.len() != 1 {
                    return Err(SealBoxError::UnsupportedFormat(
                        "--verify requires a single concrete hash algorithm (not 'all')".into(),
                    ));
                }
                parsed[0]
            }
            None => infer_hash_algo_from_manifest_path(&manifest_path),
        };

        let effective_base = args.base_dir.unwrap_or_else(|| {
            manifest_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        });

        let results = verify_manifest(&effective_base, &content, hash_algo, &cancel)?;
        let mut ok_count = 0usize;
        let mut mismatch_count = 0usize;
        let mut missing_count = 0usize;
        let mut error_count = 0usize;

        for item in &results {
            let safe_rel = sanitize_for_terminal(&item.relative_path);
            match &item.status {
                ManifestVerifyStatus::Ok => {
                    ok_count += 1;
                    println!("OK        {safe_rel}");
                }
                ManifestVerifyStatus::Mismatch { actual_hex } => {
                    mismatch_count += 1;
                    println!(
                        "MISMATCH  {safe_rel} (expected {}, actual {actual_hex})",
                        item.expected_hex
                    );
                }
                ManifestVerifyStatus::Missing => {
                    missing_count += 1;
                    println!("MISSING   {safe_rel}");
                }
                ManifestVerifyStatus::Error(msg) => {
                    error_count += 1;
                    println!("ERROR     {safe_rel} ({})", sanitize_for_terminal(msg));
                }
            }
        }

        println!(
            "Verified {} entry(ies) [{}]: {ok_count} ok, {mismatch_count} mismatch, {missing_count} missing, {error_count} error",
            results.len(),
            hash_algo.name()
        );

        if mismatch_count > 0 || missing_count > 0 || error_count > 0 {
            return Err(SealBoxError::CorruptArchive(format!(
                "manifest verification failed ({mismatch_count} mismatch, {missing_count} missing, {error_count} error)"
            )));
        }

        return Ok(());
    }

    if args.files.is_empty() {
        return Err(SealBoxError::NotFound(
            "hash requires one or more input <files...> (or --verify <MANIFEST>)".into(),
        ));
    }

    let algos = parse_hash_algorithms(args.algo.as_deref().unwrap_or("sha256"))?;
    if args.manifest.is_some() && algos.len() != 1 {
        return Err(SealBoxError::UnsupportedFormat(
            "--manifest requires a single concrete hash algorithm (not 'all')".into(),
        ));
    }

    let manifest_dir = args.manifest.as_ref().map(|m| {
        m.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });
    let mut manifest_entries: Vec<(String, String)> = Vec::new();

    for file in &args.files {
        let report = compute_file_hashes(file, &algos, &cancel, &|_, _| {})?;
        if algos.len() == 1 {
            let hex = &report.digests[0].hex;
            println!("{hex}  {}", file.display());
            if let Some(ref mdir) = manifest_dir {
                let rel = derive_manifest_rel_path(file, mdir);
                manifest_entries.push((hex.clone(), rel));
            }
        } else {
            println!("File: {} ({} bytes)", file.display(), report.bytes_hashed);
            for d in &report.digests {
                println!("  {:<12} {}", d.algorithm.name(), d.hex);
            }
        }
    }

    if let Some(out_path) = args.manifest {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let formatted = format_manifest(&manifest_entries);
        fs::write(&out_path, formatted)?;
        println!(
            "Wrote manifest ({} entry(ies)) -> {}",
            manifest_entries.len(),
            out_path.display()
        );
    }

    Ok(())
}

pub(crate) fn cmd_par2(action: Par2Action) -> Result<()> {
    let cancel = CancelToken::new();
    match action {
        Par2Action::Create(args) => {
            let args = *args;
            let scheme = parse_par2_volume_scheme(&args.volume_scheme)?;
            let index_path = args
                .output
                .unwrap_or_else(|| default_par2_index_path(&args.inputs[0]));
            let opts = Par2CreateOptions {
                redundancy_percent: args.redundancy,
                slice_size: args.slice_size,
                volume_scheme: scheme,
                threads: args.threads,
            };
            let start = Instant::now();
            let report = create_par2_set(&args.inputs, &index_path, &opts, &cancel)?;
            println!(
                "Created PAR2 recovery set: {} in {:?}",
                report.index_path.display(),
                start.elapsed()
            );
            println!("Recovery Set ID: {}", report.recovery_set_id_hex);
            println!("Slice Size: {} bytes", report.slice_size);
            println!(
                "Slices: {} input, {} recovery ({}%)",
                report.total_input_slices, report.recovery_slices_created, args.redundancy
            );
            println!("Recovery Volumes ({}):", report.volume_paths.len());
            for vol in &report.volume_paths {
                println!("  {}", vol.display());
            }
            Ok(())
        }
        Par2Action::Verify { index } => {
            let report = verify_par2_set(&index, &cancel)?;
            println!("Recovery Set ID: {}", report.recovery_set_id_hex);
            println!("Slice Size: {} bytes", report.slice_size);
            for (name, status) in &report.files {
                let safe_name = sanitize_for_terminal(name);
                match status {
                    Par2FileStatus::Intact => println!("  INTACT   {safe_name}"),
                    Par2FileStatus::Damaged {
                        valid_slices,
                        total_slices,
                    } => {
                        println!(
                            "  DAMAGED  {safe_name} ({valid_slices}/{total_slices} slices valid)"
                        )
                    }
                    Par2FileStatus::Missing { total_slices } => {
                        println!("  MISSING  {safe_name} (0/{total_slices} slices)")
                    }
                }
            }
            println!(
                "Missing Slices: {}, Available Recovery Slices: {}",
                report.missing_slices, report.available_recovery_slices
            );
            println!("All Intact: {}", report.all_intact);
            println!("Repairable: {}", report.repairable);

            if !report.all_intact {
                return Err(SealBoxError::CorruptArchive(format!(
                    "PAR2 verification found {} missing/damaged slice(s) (repairable={})",
                    report.missing_slices, report.repairable
                )));
            }
            Ok(())
        }
        Par2Action::Repair { index } => {
            let start = Instant::now();
            let report = repair_par2_set(&index, &cancel)?;
            println!(
                "PAR2 repair completed in {:?}: {} file(s) repaired, {} slice(s) reconstructed, verified={}",
                start.elapsed(),
                report.repaired_files.len(),
                report.slices_reconstructed,
                report.verified_after_repair
            );
            for name in &report.repaired_files {
                println!("  REPAIRED {}", sanitize_for_terminal(name));
            }
            Ok(())
        }
    }
}

pub(crate) fn cmd_repair(args: RepairArgs) -> Result<()> {
    let start = Instant::now();
    let report = repair_zip(&args.damaged_zip, &args.output)?;
    println!(
        "Repaired ZIP -> {} in {:?}",
        args.output.display(),
        start.elapsed()
    );
    println!("Bytes Scanned: {}", report.bytes_scanned);
    println!("Had Valid EOCD: {}", report.had_valid_eocd);
    println!(
        "Entries: found={}, recovered={}, skipped={}",
        report.entries_found, report.entries_recovered, report.entries_skipped
    );
    for name in &report.recovered_names {
        println!("  [RECOVERED] {}", sanitize_for_terminal(name));
    }
    for warn in &report.warnings {
        println!("  [WARNING]   {}", sanitize_for_terminal(warn));
    }
    Ok(())
}

pub(crate) fn cmd_diagnose_7z(args: Diagnose7zArgs) -> Result<()> {
    let diag = diagnose_7z_header(&args.archive)?;
    println!(
        "Archive: {}",
        sanitize_for_terminal(&args.archive.display().to_string())
    );
    println!("File Size: {} bytes", diag.file_size);
    println!("Has 7z Start Signature: {}", diag.has_start_signature);
    println!(
        "Format Version: {}.{}",
        diag.version_major, diag.version_minor
    );
    println!("Next Header Offset: {}", diag.next_header_offset);
    println!("Next Header Size: {}", diag.next_header_size);
    println!("Appears Truncated: {}", diag.appears_truncated);
    if diag.notes.is_empty() {
        println!("Notes: none (header looks structurally healthy)");
    } else {
        println!("Notes:");
        for note in &diag.notes {
            println!("  - {}", sanitize_for_terminal(note));
        }
    }
    Ok(())
}

pub(crate) fn cmd_recover(lib_override: Option<&Path>, args: RecoverArgs) -> Result<()> {
    let strategy = match (args.mask, args.wordlist) {
        (Some(pattern), None) => RecoveryStrategy::Mask {
            pattern,
            custom_charset: args.custom_charset,
        },
        (None, Some(wordlist_path)) => {
            if args.custom_charset.is_some() {
                return Err(SealBoxError::UnsupportedFormat(
                    "--custom-charset can only be used with --mask".into(),
                ));
            }
            let parsed_rules = parse_recovery_rules(args.rules.as_deref())?;
            RecoveryStrategy::Dictionary {
                wordlist_path,
                rules: parsed_rules,
            }
        }
        (None, None) => {
            return Err(SealBoxError::UnsupportedFormat(
                "recover requires either --mask <PATTERN> or --wordlist <PATH>".into(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(SealBoxError::UnsupportedFormat(
                "specify either --mask or --wordlist, not both".into(),
            ));
        }
    };

    let engine = load_engine(lib_override)?;
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    // If archive headers are unencrypted, target the smallest encrypted entry for fast verification.
    let target_entry_index = engine
        .list_entries(&src, None)
        .ok()
        .and_then(|entries| pick_fastest_probe_entry(&entries));

    let mut cfg = RecoveryConfig::new(strategy);
    cfg.threads = args.threads;
    cfg.checkpoint_path = args.checkpoint;
    cfg.target_entry_index = target_entry_index;

    let quiet = args.quiet;
    let last_report = Mutex::new(Instant::now() - Duration::from_secs(10));
    let outcome = run_password_recovery(&engine, &src, &cfg, &cancel, &|prog| {
        if quiet {
            return;
        }
        let Ok(mut guard) = last_report.lock() else {
            return;
        };
        if guard.elapsed() >= Duration::from_millis(500) {
            *guard = Instant::now();
            let est = prog
                .total_estimated
                .map(|t| format!("/{t}"))
                .unwrap_or_default();
            // SECURITY: `prog.current_sample_masked` only carries `"len=N"`, never plaintext.
            eprintln!(
                "Progress: {}{est} attempts ({:.1}/s, sample {})",
                prog.attempts, prog.attempts_per_sec, prog.current_sample_masked
            );
        }
    })?;

    if let Some(secret) = outcome.found_password {
        if quiet {
            println!(
                "Recovered password: [REDACTED (len={})] ({} attempts in {} ms)",
                secret.expose().chars().count(),
                outcome.attempts,
                outcome.elapsed_ms
            );
        } else {
            // Explicit final recovered result line requested by the user.
            println!("Recovered password: {}", secret.expose());
            eprintln!(
                "Completed in {} attempt(s) ({} ms, resumed_from={})",
                outcome.attempts, outcome.elapsed_ms, outcome.resumed_from
            );
        }
        Ok(())
    } else {
        eprintln!(
            "Password not found after {} attempt(s) in {} ms (cancelled={}, resumed_from={})",
            outcome.attempts, outcome.elapsed_ms, outcome.cancelled, outcome.resumed_from
        );
        Err(SealBoxError::InvalidPassword)
    }
}

pub(crate) fn cmd_presets(action: Option<PresetsAction>) -> Result<()> {
    let store = PresetStore::with_builtins();
    match action.unwrap_or(PresetsAction::List) {
        PresetsAction::List => {
            println!(
                "Built-in SealBox compression presets ({}):",
                store.presets().len()
            );
            for p in store.presets() {
                println!(
                    "  {:<16} {:<22} format={:?} method={:?} level={} solid={} high_speed={} exclude_junk={}",
                    p.id,
                    p.name,
                    p.format,
                    p.method,
                    p.level,
                    p.solid,
                    p.high_speed,
                    p.exclude_os_junk
                );
                println!("      {}", p.description);
            }
            Ok(())
        }
        PresetsAction::ExportScript(args) => {
            let args = *args;
            let dialect = parse_shell_dialect(&args.shell)?;
            let auth = if let Some(vault_path) = args.vault {
                CliAuthHint::Vault(vault_path)
            } else if args.auth_placeholder {
                CliAuthHint::Placeholder
            } else {
                CliAuthHint::None
            };

            let spec = match args.task.trim().to_ascii_lowercase().as_str() {
                "compress" => {
                    let chosen = store.find(&args.preset).ok_or_else(|| {
                        let ids: Vec<&str> =
                            store.presets().iter().map(|p| p.id.as_str()).collect();
                        SealBoxError::NotFound(format!(
                            "unknown preset '{}' (available presets: {})",
                            args.preset,
                            ids.join(", ")
                        ))
                    })?;
                    let out = args.output.unwrap_or_else(|| {
                        PathBuf::from(format!("archive.{}", format_extension(&chosen.format)))
                    });
                    chosen.to_task_spec(out, args.inputs, args.threads)
                }
                "extract" => {
                    let archive = args.inputs.into_iter().next().ok_or_else(|| {
                        SealBoxError::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "export-script --task extract requires an archive input",
                        ))
                    })?;
                    let out_dir = args.output.unwrap_or_else(|| PathBuf::from("./extracted"));
                    TaskSpec::Extract {
                        archive,
                        output_dir: out_dir,
                        smart: args.smart,
                        threads: args.threads,
                        delete_source_after: args.delete_originals,
                    }
                }
                "test" => {
                    let archive = args.inputs.into_iter().next().ok_or_else(|| {
                        SealBoxError::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "export-script --task test requires an archive input",
                        ))
                    })?;
                    TaskSpec::Test {
                        archive,
                        threads: args.threads,
                    }
                }
                "convert" | "batch-convert" => {
                    let chosen = store.find(&args.preset).ok_or_else(|| {
                        let ids: Vec<&str> =
                            store.presets().iter().map(|p| p.id.as_str()).collect();
                        SealBoxError::NotFound(format!(
                            "unknown preset '{}' (available presets: {})",
                            args.preset,
                            ids.join(", ")
                        ))
                    })?;
                    let out_dir = args.output.unwrap_or_else(|| PathBuf::from("./converted"));
                    TaskSpec::BatchConvert {
                        inputs: args.inputs,
                        output_dir: out_dir,
                        target_format: chosen.format.clone(),
                        target_method: chosen.method.clone(),
                        level: chosen.level,
                        solid: chosen.solid,
                        threads: args.threads,
                        delete_originals: args.delete_originals,
                    }
                }
                other => {
                    return Err(SealBoxError::UnsupportedFormat(format!(
                        "unknown export-script task '{other}' (expected: compress, extract, test, convert)"
                    )));
                }
            };

            let script = export_cli_command_with_auth(&spec, dialect, &auth);
            println!("{script}");
            Ok(())
        }
    }
}
