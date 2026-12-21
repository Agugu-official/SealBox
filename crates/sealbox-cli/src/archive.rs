use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use sealbox_core::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveFormat, CancelToken, CompressOptions, CompressionMethod,
        UpdateOperation, collect_compress_items,
    },
    classifier::partition_for_high_speed,
    engine::{ArchiveEngine, ArchiveSource},
    filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered},
    password::SecretPassword,
    reproducible::{
        DEFAULT_FIXED_MTIME_UNIX, PrivacyPackOptions, apply_deterministic_compress_options,
        prepare_reproducible_items,
    },
    security::{reject_if_symlink_or_reparse, sanitize_for_terminal},
    sfx::{SfxFlavor, create_sfx_archive},
    task::{PresetStore, batch_convert_archives},
};

use crate::cli::{CompressArgs, ConvertArgs, UpdateArgs};
use crate::helpers::{
    load_engine, measure_output_size, parse_compression_method, parse_rename_spec,
    parse_zip_encryption,
};
use crate::vault::{read_secret_line_from_reader, resolve_explicit_password};

pub(crate) fn cmd_compress(lib_override: Option<&Path>, args: CompressArgs) -> Result<()> {
    if args.volume_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--volume-size must be greater than 0".into(),
        ));
    }
    if args.dict_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--dict-size must be greater than 0".into(),
        ));
    }
    if args.word_size == Some(0) {
        return Err(SealBoxError::UnsupportedFormat(
            "--word-size must be greater than 0".into(),
        ));
    }

    let store = PresetStore::with_builtins();
    let active_preset = match args.preset.as_deref() {
        Some(id) => {
            let found = store.find(id).ok_or_else(|| {
                let ids: Vec<&str> = store.presets().iter().map(|p| p.id.as_str()).collect();
                SealBoxError::NotFound(format!(
                    "unknown preset '{id}' (available presets: {})",
                    ids.join(", ")
                ))
            })?;
            Some(found.clone())
        }
        None => None,
    };

    let sfx_flavor = match args.sfx.as_deref() {
        Some(raw) => Some(SfxFlavor::from_name(raw).ok_or_else(|| {
            SealBoxError::UnsupportedFormat(format!(
                "invalid --sfx flavor '{raw}' (expected: gui or console)"
            ))
        })?),
        None => None,
    };

    let archive_format = if sfx_flavor.is_some() {
        if let Some(ref fmt_str) = args.format {
            let parsed = ArchiveFormat::from_7z_name(fmt_str);
            if parsed != ArchiveFormat::SevenZip {
                return Err(SealBoxError::UnsupportedFormat(format!(
                    "--sfx only supports 7z format, got '{fmt_str}'"
                )));
            }
        }
        ArchiveFormat::SevenZip
    } else if let Some(fmt_str) = args.format {
        ArchiveFormat::from_7z_name(&fmt_str)
    } else if let Some(ref p) = active_preset {
        p.format.clone()
    } else {
        let inferred = args
            .output
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("7z");
        ArchiveFormat::from_7z_name(inferred)
    };

    let compression_method = match args.method.as_deref() {
        Some(m) => parse_compression_method(m),
        None => active_preset
            .as_ref()
            .map_or(CompressionMethod::Default, |p| p.method.clone()),
    };

    let effective_level = args
        .level
        .unwrap_or_else(|| active_preset.as_ref().map_or(5, |p| p.level));
    let effective_encrypt_headers = args
        .encrypt_headers
        .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.encrypt_headers));
    let effective_solid = args
        .solid
        .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.solid));
    let effective_volume_size = args
        .volume_size
        .or_else(|| active_preset.as_ref().and_then(|p| p.volume_size_bytes));
    let effective_high_speed =
        args.high_speed || active_preset.as_ref().is_some_and(|p| p.high_speed);
    let effective_exclude_junk = args.exclude_os_junk
        || args
            .exclude_junk
            .unwrap_or_else(|| active_preset.as_ref().is_none_or(|p| p.exclude_os_junk));

    let normalized_zip_enc = args
        .zip_encryption
        .as_deref()
        .map(parse_zip_encryption)
        .transpose()?;

    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;

    let filter_opts = FilterOptions {
        exclude_os_junk: effective_exclude_junk,
        exclude_vcs: args.exclude_vcs,
        respect_gitignore: args.respect_gitignore,
        exclude_globs: args.exclude,
        include_globs: Vec::new(),
    };
    let filter = ArchiveFilter::new(filter_opts);
    let mut items = collect_compress_items_filtered(&args.inputs, &filter)?;
    if items.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input items remained after applying filter rules".into(),
        ));
    }

    let engine = load_engine(lib_override)?;
    let mut opts = CompressOptions {
        format: archive_format,
        method: compression_method,
        level: Some(effective_level),
        threads: args.threads,
        password: effective_pwd,
        encrypt_headers: effective_encrypt_headers,
        solid: effective_solid,
        dict_size_bytes: args.dict_size,
        word_size: args.word_size,
        volume_size_bytes: effective_volume_size,
        zip_encryption: normalized_zip_enc,
        comment: args.comment,
        sfx_stub_path: None,
    };

    let effective_deterministic = args.deterministic || args.fixed_mtime.is_some();
    let (_repro_staging_guard, repro_summary) = if effective_deterministic || args.strip_metadata {
        let privacy_opts = PrivacyPackOptions {
            deterministic: effective_deterministic,
            fixed_mtime_unix: args.fixed_mtime.unwrap_or(DEFAULT_FIXED_MTIME_UNIX),
            respect_source_date_epoch: args.fixed_mtime.is_none(),
            strip_os_junk: effective_exclude_junk,
            strip_image_metadata: args.strip_metadata,
            strip_owner_metadata: true,
            sort_entries: effective_deterministic,
        };
        let (prepared_items, staging_guard, summary) =
            prepare_reproducible_items(&items, &privacy_opts)?;
        if prepared_items.is_empty() {
            return Err(SealBoxError::NotFound(
                "no input items remained after privacy/reproducible sanitization".into(),
            ));
        }
        items = prepared_items;
        opts = apply_deterministic_compress_options(&opts, &privacy_opts);
        (staging_guard, Some(summary))
    } else {
        (None, None)
    };

    if let Some(ref summary) = repro_summary {
        if summary.images_stripped_count > 0 {
            println!(
                "Privacy strip: sanitized {} image(s), removed {} metadata byte(s)",
                summary.images_stripped_count, summary.total_metadata_bytes_stripped
            );
        }
        if let Some(mtime) = summary.effective_mtime_unix {
            let src_tag = if summary.used_source_date_epoch {
                " (SOURCE_DATE_EPOCH)"
            } else {
                ""
            };
            println!("Deterministic mode: fixed_mtime={mtime}{src_tag}, threads=1");
        }
    }

    let cancel = CancelToken::new();
    let start = Instant::now();

    reject_if_symlink_or_reparse(&args.output)?;
    if opts.volume_size_bytes.is_some_and(|v| v > 0) {
        let mut vol1_os = args.output.as_os_str().to_os_string();
        vol1_os.push(".001");
        reject_if_symlink_or_reparse(&PathBuf::from(vol1_os))?;
    }

    if let Some(flavor) = sfx_flavor {
        let mut sfx_opts = opts.clone();
        let ordered_items = if effective_high_speed {
            let (compressible, store_only) = partition_for_high_speed(&items);
            let comp_files = compressible.iter().filter(|i| !i.is_dir).count();
            println!(
                "High-speed mode: {comp_files} compressible, {} store-only item(s)",
                store_only.len()
            );
            if comp_files == 0 && !store_only.is_empty() {
                sfx_opts.method = CompressionMethod::Store;
                sfx_opts.level = Some(0);
            }
            let mut combined = compressible;
            combined.extend(store_only);
            combined
        } else {
            items
        };

        let report = create_sfx_archive(
            &engine,
            &args.output,
            &ordered_items,
            &sfx_opts,
            flavor,
            args.sfx_stub.as_deref(),
            true,
            &cancel,
            &|_| {},
        )?;
        println!(
            "Created SFX archive {} ({} item(s), flavor={:?}, stub={} [{} bytes], total={} bytes, verified={}) in {:?}",
            report.output_path.display(),
            ordered_items.len(),
            report.flavor,
            report.stub_path.display(),
            report.stub_size_bytes,
            report.total_size_bytes,
            report.verified,
            start.elapsed()
        );
        return Ok(());
    }

    if effective_high_speed {
        let (compressible, store_only) = partition_for_high_speed(&items);
        let comp_file_count = compressible.iter().filter(|i| !i.is_dir).count();
        println!(
            "High-speed mode: {comp_file_count} compressible, {} store-only item(s)",
            store_only.len()
        );

        if store_only.is_empty() {
            engine.compress(&args.output, &compressible, &opts, &cancel, &|_| {})?;
        } else if comp_file_count == 0 {
            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            engine.compress(&args.output, &items, &store_opts, &cancel, &|_| {})?;
        } else if opts.volume_size_bytes.is_none()
            && matches!(opts.format, ArchiveFormat::SevenZip | ArchiveFormat::Zip)
        {
            // Two-phase high-speed archiving: compress compressible entries first, then append
            // already-compressed/high-entropy files using Store/Copy mode via `update_archive`.
            engine.compress(&args.output, &compressible, &opts, &cancel, &|_| {})?;

            let out_src = ArchiveSource::Path(args.output.to_string_lossy().into_owned());
            let pwd_ref = opts.password.as_ref().map(SecretPassword::expose);
            let existing = engine.list_entries(&out_src, pwd_ref)?;
            let mut ops: Vec<UpdateOperation> =
                existing.iter().map(|e| UpdateOperation::Keep(e.index)).collect();
            for item in &store_only {
                ops.push(UpdateOperation::Add(item.clone()));
            }

            let mut store_opts = opts.clone();
            store_opts.method = CompressionMethod::Store;
            store_opts.level = Some(0);
            store_opts.solid = false;
            store_opts.dict_size_bytes = None;
            store_opts.word_size = None;

            engine.update_archive(
                &args.output,
                &args.output,
                pwd_ref,
                &ops,
                &store_opts,
                &cancel,
                &|_| {},
            )?;
        } else {
            let mut ordered = compressible;
            ordered.extend(store_only);
            engine.compress(&args.output, &ordered, &opts, &cancel, &|_| {})?;
        }
    } else {
        engine.compress(&args.output, &items, &opts, &cancel, &|_| {})?;
    }

    let is_split = opts.volume_size_bytes.is_some();
    let (size, volumes) = measure_output_size(&args.output, is_split);
    if is_split && volumes > 0 {
        println!(
            "Compressed {} item(s) -> {} ({volumes} volume(s), {size} bytes total) in {:?}",
            items.len(),
            args.output.display(),
            start.elapsed()
        );
    } else {
        println!(
            "Compressed {} item(s) -> {} ({size} bytes) in {:?}",
            items.len(),
            args.output.display(),
            start.elapsed()
        );
    }

    Ok(())
}

pub(crate) fn cmd_update(lib_override: Option<&Path>, args: UpdateArgs) -> Result<()> {
    if args.add.is_empty()
        && args.delete_index.is_empty()
        && args.rename.is_empty()
        && args.output.is_none()
    {
        return Err(SealBoxError::UnsupportedFormat(
            "update requires at least one of --add, --delete-index, --rename, or --output".into(),
        ));
    }

    let delete_set: HashSet<u32> = args.delete_index.into_iter().collect();
    let mut rename_map: BTreeMap<u32, String> = BTreeMap::new();
    for spec in &args.rename {
        let (idx, new_path) = parse_rename_spec(spec)?;
        if delete_set.contains(&idx) {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "entry index {idx} cannot be both deleted and renamed"
            )));
        }
        if rename_map.insert(idx, new_path).is_some() {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "duplicate --rename entry index {idx}"
            )));
        }
    }

    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive.to_string_lossy().into_owned());

    let summary = engine.inspect(&src, pwd_ref)?;
    let existing_entries: Vec<ArchiveEntry> = engine.list_entries(&src, pwd_ref)?;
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

    let mut ops = Vec::with_capacity(existing_entries.len() + args.add.len());
    let mut kept = 0usize;
    let mut renamed = 0usize;
    let mut deleted = 0usize;

    for entry in &existing_entries {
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

    let added_items = if args.add.is_empty() {
        Vec::new()
    } else {
        collect_compress_items(&args.add)?
    };
    let added = added_items.len();
    for item in added_items {
        ops.push(UpdateOperation::Add(item));
    }

    let out_path = args.output.unwrap_or_else(|| args.archive.clone());
    reject_if_symlink_or_reparse(&out_path)?;
    let opts = CompressOptions {
        format: summary.format,
        method: CompressionMethod::Default,
        level: args.level,
        threads: args.threads,
        password: effective_pwd,
        encrypt_headers: summary.has_encrypted_headers,
        solid: summary.is_solid,
        ..CompressOptions::default()
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    engine.update_archive(
        &args.archive,
        &out_path,
        opts.password.as_ref().map(SecretPassword::expose),
        &ops,
        &opts,
        &cancel,
        &|_| {},
    )?;

    println!(
        "Updated {} -> {} (kept={kept}, renamed={renamed}, deleted={deleted}, added={added}) in {:?}",
        sanitize_for_terminal(&args.archive.display().to_string()),
        sanitize_for_terminal(&out_path.display().to_string()),
        start.elapsed()
    );
    Ok(())
}

pub(crate) fn cmd_convert(lib_override: Option<&Path>, args: ConvertArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let source_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let out_pwd = if args.output_password_stdin {
        let stdin = io::stdin();
        Some(read_secret_line_from_reader(stdin.lock(), "output password")?)
    } else {
        args.output_password.map(SecretPassword::new)
    };

    if source_pwd.is_some() && out_pwd.is_none() {
        eprintln!(
            "Warning: source archive password/keyfile was provided, but --output-password was omitted; converted output archive(s) will be UNENCRYPTED."
        );
    }

    let target_format = ArchiveFormat::from_7z_name(&args.format);
    if target_format.to_7z_name().is_none() {
        return Err(SealBoxError::UnsupportedFormat(format!(
            "unsupported target conversion format '{}'",
            args.format
        )));
    }

    let has_out_pwd = out_pwd.is_some();
    let target_opts = CompressOptions {
        format: target_format,
        method: parse_compression_method(&args.method),
        level: Some(args.level),
        threads: args.threads,
        password: out_pwd,
        encrypt_headers: has_out_pwd,
        solid: args.solid,
        ..CompressOptions::default()
    };

    let cancel = CancelToken::new();
    let start = Instant::now();
    let report = batch_convert_archives(
        &engine,
        &args.inputs,
        &args.output_dir,
        source_pwd.as_ref().map(SecretPassword::expose),
        &target_opts,
        args.delete_originals,
        &cancel,
        &|idx, total, path| {
            eprintln!(
                "[{idx}/{total}] Converting {}...",
                sanitize_for_terminal(&path.display().to_string())
            );
        },
    )?;

    for item in &report.items {
        match (&item.output, &item.error) {
            (Some(out), None) => {
                let del_tag = if item.deleted_original {
                    " [original deleted]"
                } else {
                    ""
                };
                println!(
                    "OK      {} -> {} (verified={}){del_tag}",
                    sanitize_for_terminal(&item.source.display().to_string()),
                    sanitize_for_terminal(&out.display().to_string()),
                    item.verified
                );
            }
            (_, Some(err)) => {
                println!(
                    "FAILED  {} ({})",
                    sanitize_for_terminal(&item.source.display().to_string()),
                    sanitize_for_terminal(err)
                );
            }
            (None, None) => {
                println!(
                    "FAILED  {} (no output produced)",
                    sanitize_for_terminal(&item.source.display().to_string())
                );
            }
        }
    }

    println!(
        "Batch convert finished in {:?}: total={}, succeeded={}, failed={}, deleted_originals={}",
        start.elapsed(),
        report.total,
        report.succeeded,
        report.failed,
        report.deleted_originals
    );

    if report.failed > 0 {
        return Err(SealBoxError::CorruptArchive(format!(
            "{} of {} archive conversion(s) failed",
            report.failed, report.total
        )));
    }

    Ok(())
}
