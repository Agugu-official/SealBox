use std::fs;
use std::path::Path;
use std::time::Instant;

use sealbox_core::{
    Result, SealBoxError,
    archive::{CancelToken, ExtractOptions, OpenOptions},
    bench::{BenchConfig, DEFAULT_SAMPLE_BYTES, format_bench_markdown, run_archive_benchmark},
    diff::{
        ArchiveDiffOptions, DiffStatus, TextDiffOptions, diff_archive_entry_text, diff_archives,
        extract_changed_entries,
    },
    encoding::{
        CodepageId, rank_encoding_candidates, recover_mojibake_sample_bytes,
        remap_mojibake_entry_name,
    },
    engine::{ArchiveEngine, ArchiveSource},
    filter::FilterOptions,
    grep::{GrepOptions, GrepPattern, grep_archive},
    password::SecretPassword,
    preview::{PreviewContent, PreviewLimits, preview_archive_entry},
    security::{
        ZipBombAssessment, ZipBombPolicy, assess_archive_bomb_risk, reject_if_symlink_or_reparse,
        sanitize_for_terminal,
    },
};

use crate::cli::{BenchArgs, DiffArgs, GrepArgs, InspectArgs, ListArgs, PreviewArgs, TestArgs};
use crate::helpers::{load_engine, parse_codepage, parse_optional_native_code_page};
use crate::vault::{resolve_explicit_password, resolve_read_password};

pub(crate) fn cmd_info(lib_override: Option<&Path>) -> Result<()> {
    println!("SealBox CLI v{}", env!("CARGO_PKG_VERSION"));
    match load_engine(lib_override) {
        Ok(engine) => {
            println!("7-Zip Engine: {}", engine.lib_path().display());
            println!("Discovered Formats: {}", engine.format_count());
        }
        Err(e) => {
            println!(
                "7-Zip Engine: not loaded ({})",
                sanitize_for_terminal(&e.to_string())
            );
        }
    }
    Ok(())
}

pub(crate) fn cmd_inspect(lib_override: Option<&Path>, args: InspectArgs) -> Result<()> {
    let code_page = parse_optional_native_code_page(args.code_page.as_deref())?;
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page,
    };
    let sum = engine.inspect_with_options(&src, &open_opts)?;

    println!("Format: {:?}", sum.format);
    println!("Entries: {}", sum.entry_count);
    println!("Uncompressed: {} bytes", sum.total_uncompressed_size);
    println!("Packed: {} bytes", sum.total_packed_size);
    println!("Encrypted Headers: {}", sum.has_encrypted_headers);
    println!("Encrypted Entries: {}", sum.has_encrypted_entries);
    println!("Solid: {}", sum.is_solid);

    if let Ok(Some(comment)) = engine
        .get_comment(&src, pwd_ref)
        .map(|opt| opt.filter(|c| !c.is_empty()))
    {
        println!("Comment: {}", sanitize_for_terminal(&comment));
    }

    let assessment = assess_archive_bomb_risk(&sum, &ZipBombPolicy::default());
    match assessment {
        ZipBombAssessment::Safe => {
            println!("Zip-Bomb Risk: Safe");
        }
        ZipBombAssessment::Suspicious {
            reason,
            estimated_uncompressed,
            ratio,
        } => {
            println!(
                "Zip-Bomb Risk: Suspicious ({}; estimated={estimated_uncompressed} bytes, ratio={ratio:.2}x)",
                sanitize_for_terminal(&reason)
            );
        }
    }

    Ok(())
}

pub(crate) fn cmd_list(lib_override: Option<&Path>, args: ListArgs) -> Result<()> {
    let native_cp = parse_optional_native_code_page(Some(&args.codepage))?;
    let cp_id = if native_cp.is_some() {
        CodepageId::Auto
    } else {
        parse_codepage(&args.codepage)?
    };
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let open_opts = OpenOptions {
        password: pwd_ref,
        code_page: native_cp,
    };
    let entries = engine.list_entries_with_options(&src, &open_opts)?;

    if args.detect_codepage {
        let sample_bufs: Vec<Vec<u8>> = entries
            .iter()
            .map(|e| recover_mojibake_sample_bytes(&e.path))
            .collect();
        let sample_slices: Vec<&[u8]> = sample_bufs.iter().map(Vec::as_slice).collect();
        let ranked = rank_encoding_candidates(&sample_slices);
        println!("Detected codepage candidates:");
        for (idx, cand) in ranked.iter().enumerate() {
            let repl_tag = if cand.had_replacement_chars {
                " [replacement-chars]"
            } else {
                ""
            };
            println!(
                "  {}. {:<36} confidence={:.2}{repl_tag} sample=\"{}\"",
                idx + 1,
                cand.codepage.label(),
                cand.confidence,
                sanitize_for_terminal(&cand.decoded_sample)
            );
        }
    }

    println!("Total entries: {}", entries.len());
    for e in entries.iter().take(args.limit) {
        let kind = if e.is_dir { "D" } else { "F" };
        let enc = if e.is_encrypted { "*" } else { " " };
        let display_path = if native_cp.is_some() {
            sanitize_for_terminal(&e.path)
        } else {
            sanitize_for_terminal(&remap_mojibake_entry_name(&e.path, cp_id))
        };
        println!("[{kind}{enc}] {:>10}  {display_path}", e.size);
    }
    if entries.len() > args.limit {
        println!("... ({} more entries)", entries.len() - args.limit);
    }
    Ok(())
}

pub(crate) fn cmd_test(lib_override: Option<&Path>, args: TestArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let src = ArchiveSource::Path(args.archive.clone());
    let cancel = CancelToken::new();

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

    let start = Instant::now();
    engine.test_archive(
        &src,
        effective_pwd.as_ref().map(SecretPassword::expose),
        args.threads,
        &cancel,
        &|_| {},
    )?;
    println!(
        "OK: {} passed zero-disk integrity verification in {:?}",
        sanitize_for_terminal(&args.archive),
        start.elapsed()
    );
    Ok(())
}

fn format_diff_json_object(fields: &[(&str, String)]) -> String {
    let mut out = String::from("{\n");
    for (idx, (key, value_json)) in fields.iter().enumerate() {
        out.push_str("  \"");
        out.push_str(key);
        out.push_str("\": ");
        for (line_idx, line) in value_json.lines().enumerate() {
            if line_idx > 0 {
                out.push('\n');
                out.push_str("  ");
            }
            out.push_str(line);
        }
        if idx + 1 < fields.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push('}');
    out
}

pub(crate) fn cmd_diff(lib_override: Option<&Path>, args: DiffArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let left_src = ArchiveSource::Path(args.left);
    let right_src = ArchiveSource::Path(args.right);
    let left_pw = args.left_password.map(SecretPassword::new);
    let right_pw = args.right_password.map(SecretPassword::new);

    let diff_opts = ArchiveDiffOptions {
        ignore_timestamps: args.ignore_timestamps,
        ignore_directories: args.ignore_dirs,
        case_insensitive_paths: args.case_insensitive,
    };

    let report = diff_archives(
        &engine,
        &left_src,
        left_pw.as_ref(),
        &right_src,
        right_pw.as_ref(),
        &diff_opts,
    )?;

    let cancel = CancelToken::new();

    let text_report = match args.text_entry.as_deref() {
        Some(entry_path) => {
            let diff_entry = report.find_entry(entry_path).ok_or_else(|| {
                SealBoxError::NotFound(format!(
                    "entry '{}' not found in either archive",
                    sanitize_for_terminal(entry_path)
                ))
            })?;
            Some(diff_archive_entry_text(
                &engine,
                &left_src,
                left_pw.as_ref(),
                &right_src,
                right_pw.as_ref(),
                diff_entry,
                &TextDiffOptions::default(),
                &cancel,
            )?)
        }
        None => None,
    };

    let extract_summary = match args.extract_changed.as_deref() {
        Some(out_dir) => {
            reject_if_symlink_or_reparse(out_dir)?;
            fs::create_dir_all(out_dir)?;
            let extract_opts = ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            };
            Some(extract_changed_entries(
                &engine,
                &right_src,
                right_pw.as_ref(),
                &report,
                &extract_opts,
                &cancel,
                &|_| {},
            )?)
        }
        None => None,
    };

    if args.json {
        match (&text_report, &extract_summary) {
            (None, None) => {
                println!("{}", sealbox_core::to_json_pretty(&report)?);
            }
            (Some(tr), None) => {
                println!("{}", sealbox_core::to_json_pretty(tr)?);
            }
            (None, Some(ex)) => {
                let json = format_diff_json_object(&[
                    ("diff", sealbox_core::to_json_pretty(&report)?),
                    ("extracted", sealbox_core::to_json_pretty(ex)?),
                ]);
                println!("{json}");
            }
            (Some(tr), Some(ex)) => {
                let json = format_diff_json_object(&[
                    ("diff", sealbox_core::to_json_pretty(&report)?),
                    ("text_diff", sealbox_core::to_json_pretty(tr)?),
                    ("extracted", sealbox_core::to_json_pretty(ex)?),
                ]);
                println!("{json}");
            }
        }
        return Ok(());
    }

    if let Some(ref tr) = text_report {
        for line in tr.to_unified_diff().lines() {
            println!("{}", sanitize_for_terminal(line));
        }
        if tr.is_identical() {
            println!("(entries are identical)");
        }
        if tr.truncated {
            println!(
                "(text diff truncated: left={} lines, right={} lines)",
                tr.left_line_count, tr.right_line_count
            );
        }
    } else {
        let s = &report.summary;
        println!(
            "Diff: {} vs {} (+{} added, -{} removed, ~{} modified, T{} timestamp-only, ={} unchanged)",
            sanitize_for_terminal(&report.left_label),
            sanitize_for_terminal(&report.right_label),
            s.added,
            s.removed,
            s.modified,
            s.timestamp_only,
            s.unchanged
        );
        if !s.has_differences() {
            println!("No differences found.");
        } else {
            for entry in report.differences() {
                let tag = match entry.status {
                    DiffStatus::Added => "+",
                    DiffStatus::Removed => "-",
                    DiffStatus::Modified => "~",
                    DiffStatus::TimestampOnly => "T",
                    DiffStatus::Unchanged => "=",
                };
                let kind = if entry.is_dir { "D" } else { "F" };
                println!(
                    "  [{tag}{kind}] {:>+10}  {}",
                    entry.size_delta_bytes,
                    sanitize_for_terminal(&entry.path)
                );
            }
        }
    }

    if let (Some(ex), Some(out_dir)) = (&extract_summary, args.extract_changed.as_deref()) {
        println!(
            "Extracted {} changed entr(y/ies) ({} bytes) -> {}",
            ex.extracted_indices.len(),
            ex.total_uncompressed_bytes,
            sanitize_for_terminal(&out_dir.display().to_string())
        );
    }

    Ok(())
}

pub(crate) fn cmd_grep(lib_override: Option<&Path>, args: GrepArgs) -> Result<()> {
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    let case_sensitive = !args.ignore_case;
    let query = if args.regex {
        GrepPattern::regex(args.pattern, case_sensitive)
    } else if args.glob {
        GrepPattern::glob(args.pattern, case_sensitive)
    } else {
        GrepPattern::literal(args.pattern, case_sensitive)
    };

    let opts = GrepOptions {
        path_filter: FilterOptions {
            include_globs: args.include,
            exclude_globs: args.exclude,
            ..FilterOptions::default()
        },
        max_matches: args.max_matches,
        context_lines: args.context,
        ..GrepOptions::default()
    };

    let report = grep_archive(
        &engine,
        &src,
        effective_pwd.as_ref(),
        &query,
        &opts,
        &cancel,
        &|_| {},
    )?;

    if args.json {
        println!("{}", sealbox_core::to_json_pretty(&report)?);
        return Ok(());
    }

    for m in &report.matches {
        let safe_path = sanitize_for_terminal(&m.entry_path);
        let before_start = m.line_number.saturating_sub(m.before_context.len());
        for (offset, ctx_line) in m.before_context.iter().enumerate() {
            println!(
                "{safe_path}-{}- {}",
                before_start + offset,
                sanitize_for_terminal(ctx_line)
            );
        }
        println!(
            "{safe_path}:{}:{}: {}",
            m.line_number,
            m.column,
            sanitize_for_terminal(&m.line_text)
        );
        for (offset, ctx_line) in m.after_context.iter().enumerate() {
            println!(
                "{safe_path}-{}- {}",
                m.line_number + 1 + offset,
                sanitize_for_terminal(ctx_line)
            );
        }
    }

    let mut flags = String::new();
    if report.truncated {
        flags.push_str(", truncated");
    }
    if report.cancelled {
        flags.push_str(", cancelled");
    }
    println!(
        "Matches: {} in {} file(s) (scanned={} files / {} bytes, skipped_binary={}, skipped_oversized={}{flags})",
        report.matches.len(),
        report.files_matched,
        report.files_scanned,
        report.bytes_scanned,
        report.files_skipped_binary,
        report.files_skipped_oversized
    );

    Ok(())
}

pub(crate) fn resolve_bench_sample_bytes(sample_mib: Option<u64>, sample_kib: Option<u64>) -> Result<u64> {
    let bytes = match (sample_mib, sample_kib) {
        (Some(mib), None) => mib.checked_mul(1024 * 1024).ok_or_else(|| {
            SealBoxError::LimitExceeded("--sample-mib value overflowed byte size".into())
        })?,
        (None, Some(kib)) => kib.checked_mul(1024).ok_or_else(|| {
            SealBoxError::LimitExceeded("--sample-kib value overflowed byte size".into())
        })?,
        (None, None) => DEFAULT_SAMPLE_BYTES,
        (Some(_), Some(_)) => {
            return Err(SealBoxError::UnsupportedFormat(
                "specify either --sample-mib or --sample-kib, not both".into(),
            ));
        }
    };
    if bytes == 0 {
        return Err(SealBoxError::UnsupportedFormat(
            "benchmark corpus size (--sample-mib / --sample-kib) must be greater than 0".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn cmd_bench(lib_override: Option<&Path>, args: BenchArgs) -> Result<()> {
    let sample_bytes = resolve_bench_sample_bytes(args.sample_mib, args.sample_kib)?;
    let engine = load_engine(lib_override)?;
    let cancel = CancelToken::new();
    let cfg = BenchConfig {
        sample_bytes,
        warmup_rounds: args.warmup,
        measured_rounds: args.rounds,
        threads: args.threads,
        probe_candidates: args.probe_candidates,
    };
    let report = run_archive_benchmark(&engine, &cfg, &cancel)?;

    if args.json {
        println!("{}", sealbox_core::to_json_pretty(&report)?);
    } else {
        print!("{}", format_bench_markdown(&report));
    }
    Ok(())
}

pub(crate) fn cmd_preview(lib_override: Option<&Path>, args: PreviewArgs) -> Result<()> {
    let cp_id = parse_codepage(&args.codepage)?;
    let engine = load_engine(lib_override)?;
    let effective_pwd =
        resolve_explicit_password(args.password, args.password_stdin, args.keyfile.as_deref())?;
    let pwd_ref = effective_pwd.as_ref().map(SecretPassword::expose);
    let src = ArchiveSource::Path(args.archive);
    let cancel = CancelToken::new();

    let entries = engine.list_entries(&src, pwd_ref)?;
    let entry = entries
        .iter()
        .find(|e| e.index == args.index)
        .ok_or_else(|| {
            SealBoxError::NotFound(format!("archive entry index {} not found", args.index))
        })?;

    let mut limits = PreviewLimits::default();
    if let Some(cap) = args.max_bytes {
        limits.max_text_bytes = cap;
        limits.max_hex_bytes = usize::try_from(cap).unwrap_or(usize::MAX);
        limits.max_image_compressed_bytes = cap;
    }

    let content =
        preview_archive_entry(&engine, &src, pwd_ref, entry, cp_id, args.hex, &limits, &cancel)?;
    let safe_path = sanitize_for_terminal(&entry.path);

    match content {
        PreviewContent::Text(txt) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Text, encoding={}, lines={}, binary_like={}, truncated={}]",
                entry.index,
                entry.size,
                txt.encoding_used,
                txt.line_count,
                txt.is_binary_like,
                txt.truncated
            );
            for line in txt.content.lines() {
                println!("{}", sanitize_for_terminal(line));
            }
        }
        PreviewContent::Hex(hx) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Hex, previewed={} bytes, truncated={}]",
                entry.index, entry.size, hx.total_bytes_previewed, hx.truncated
            );
            for line in &hx.lines {
                println!("{:08x}  {:<47}  |{}|", line.offset, line.hex, line.ascii);
            }
        }
        PreviewContent::Image(img) => {
            println!(
                "Entry #{}: {safe_path} ({} bytes) [Image]",
                entry.index, entry.size
            );
            println!("Format: {}", img.format_name);
            println!(
                "Dimensions: {}x{} (decoded {}x{}, RGBA8 {} bytes)",
                img.original_width,
                img.original_height,
                img.width,
                img.height,
                img.rgba8.len()
            );
        }
        PreviewContent::ExternalOnly { extension, size } => {
            let ext_display = if extension.is_empty() {
                "(none)".to_string()
            } else {
                format!(".{}", sanitize_for_terminal(&extension))
            };
            println!(
                "Entry #{}: {safe_path} ({size} bytes) [ExternalOnly, extension={ext_display}]",
                entry.index
            );
            println!("Hint: pass --hex to inspect raw bytes in RAM.");
        }
    }

    Ok(())
}
