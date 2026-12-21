use std::time::UNIX_EPOCH;

use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressItem, CompressOptions, CompressionMethod,
        ConflictPolicy, ExtractOptions, collect_compress_items,
    },
    batch::{BatchExtractOptions, extract_batch},
    classifier::{Compressibility, classify_file, partition_for_high_speed},
    engine::{ArchiveEngine, ArchiveSource, detect_single_inner_tar, is_nested_archive_entry},
    filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered},
    nested::{extract_transparent, inspect_and_list_transparent},
    password::SecretPassword,
    prober::pick_fastest_probe_entry,
    recovery::{RecoveryConfig, RecoveryStrategy, run_password_recovery},
    smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract},
};

use crate::common::{
    generate_incompressible_bytes, load_native_engine, make_temp_dir, snapshot_dir_tree,
    to_win32_verbatim_path, zone_identifier_ads_path,
};

#[test]
fn e2e_split_multivolume_compress_and_extract() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("split_multivolume");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // ~300 KB high-entropy payload so compressed size remains > 250 KB across >= 3 volumes
    let big_payload = generate_incompressible_bytes(300_000, 0x5117_0004);
    let small_note = "Multi-volume split archive verification manifest.\n".repeat(16);
    std::fs::write(src_dir.join("blob_300k.bin"), &big_payload).unwrap();
    std::fs::write(src_dir.join("manifest.txt"), &small_note).unwrap();

    let items =
        collect_compress_items(&[src_dir.join("blob_300k.bin"), src_dir.join("manifest.txt")])
            .unwrap();
    let cancel = CancelToken::new();

    let base_archive = work.join("dataset.7z");
    engine
        .compress(
            &base_archive,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(1),
                threads: 2,
                password: None,
                encrypt_headers: false,
                solid: false,
                volume_size_bytes: Some(100_000),
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("split multi-volume compression failed");

    let vol1 = work.join("dataset.7z.001");
    let vol2 = work.join("dataset.7z.002");
    let vol3 = work.join("dataset.7z.003");
    assert!(vol1.is_file(), "expected .001 volume at {}", vol1.display());
    assert!(vol2.is_file(), "expected .002 volume at {}", vol2.display());
    assert!(vol3.is_file(), "expected .003 volume at {}", vol3.display());
    assert_eq!(std::fs::metadata(&vol1).unwrap().len(), 100_000);
    assert_eq!(std::fs::metadata(&vol2).unwrap().len(), 100_000);
    assert!(std::fs::metadata(&vol3).unwrap().len() > 0);

    let vol1_src = ArchiveSource::Path(vol1.to_string_lossy().into_owned());
    let summary = engine
        .inspect(&vol1_src, None)
        .expect("inspect .001 volume failed");
    assert_eq!(summary.format, ArchiveFormat::SevenZip);
    assert_eq!(summary.entry_count, 2);

    let entries = engine
        .list_entries(&vol1_src, None)
        .expect("list_entries .001 volume failed");
    let mut names: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["blob_300k.bin", "manifest.txt"]);

    engine
        .test_archive(&vol1_src, None, 2, &cancel, &|_| {})
        .expect("test_archive on .001 multi-volume failed");

    let out_dir = work.join("extracted");
    engine
        .extract(
            &vol1_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract .001 multi-volume failed");

    assert_eq!(
        std::fs::read(out_dir.join("blob_300k.bin")).unwrap(),
        big_payload
    );
    assert_eq!(
        std::fs::read_to_string(out_dir.join("manifest.txt")).unwrap(),
        small_note
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_smart_extract_classifier_filter_and_recovery() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("wave1_integration");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();

    // Compressible text + incompressible PNG + OS junk files
    let text_payload = "Repeatable structured report text for SealBox smart extract.\n".repeat(120);
    let mut png_payload = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png_payload.extend_from_slice(&generate_incompressible_bytes(16 * 1024, 0x9988_7766));
    let sub_doc = "Nested document inside sub/.\n".repeat(20);

    let text_path = src_dir.join("readme.txt");
    let png_path = src_dir.join("photo.png");
    let ds_store_root = src_dir.join(".DS_Store");
    let thumbs_root = src_dir.join("Thumbs.db");
    let sub_dir = src_dir.join("sub");
    std::fs::write(&text_path, &text_payload).unwrap();
    std::fs::write(&png_path, &png_payload).unwrap();
    std::fs::write(&ds_store_root, b"macos junk").unwrap();
    std::fs::write(&thumbs_root, b"windows junk").unwrap();
    std::fs::write(sub_dir.join(".DS_Store"), b"nested macos junk").unwrap();
    std::fs::write(sub_dir.join("Thumbs.db"), b"nested windows junk").unwrap();
    std::fs::write(sub_dir.join("doc.txt"), &sub_doc).unwrap();

    // 1. Filter out .DS_Store & Thumbs.db via collect_compress_items_filtered
    let filter = ArchiveFilter::new(FilterOptions::default());
    let filtered_items = collect_compress_items_filtered(
        &[
            text_path.clone(),
            png_path.clone(),
            ds_store_root,
            thumbs_root,
            sub_dir,
        ],
        &filter,
    )
    .expect("collect_compress_items_filtered failed");

    let filtered_paths: Vec<&str> = filtered_items
        .iter()
        .map(|i| i.archive_path.as_str())
        .collect();
    assert!(
        !filtered_paths
            .iter()
            .any(|p| p.contains(".DS_Store") || p.contains("Thumbs.db")),
        "OS junk leaked through filter: {filtered_paths:?}"
    );
    assert!(filtered_paths.contains(&"readme.txt"));
    assert!(filtered_paths.contains(&"photo.png"));
    assert!(filtered_paths.contains(&"sub/doc.txt"));

    // 2. Verify compressibility classifier & high-speed partitioning
    assert_eq!(
        classify_file(&text_path).compressibility,
        Compressibility::Compressible
    );
    assert_eq!(
        classify_file(&png_path).compressibility,
        Compressibility::Incompressible
    );
    let (compressible, store_only) = partition_for_high_speed(&filtered_items);
    assert!(
        store_only.iter().any(|i| i.archive_path == "photo.png"),
        "photo.png should be routed to store_only"
    );
    assert!(
        compressible.iter().any(|i| i.archive_path == "readme.txt"),
        "readme.txt should stay in compressible"
    );

    // 3. Compress filtered items with real SevenZipEngine and run plan_smart_extract + extract
    let cancel = CancelToken::new();
    let bundle_path = work.join("project_bundle.7z");
    engine
        .compress(
            &bundle_path,
            &filtered_items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: Some(3),
                threads: 2,
                password: None,
                encrypt_headers: false,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress filtered bundle failed");

    let bundle_src = ArchiveSource::Path(bundle_path.to_string_lossy().into_owned());
    let bundle_entries = engine.list_entries(&bundle_src, None).unwrap();
    assert!(
        !bundle_entries
            .iter()
            .any(|e| e.path.contains(".DS_Store") || e.path.contains("Thumbs.db"))
    );

    let extract_base = work.join("smart_out");
    std::fs::create_dir_all(&extract_base).unwrap();
    let plan = plan_smart_extract(
        &bundle_path,
        &bundle_entries,
        &extract_base,
        &SmartExtractPolicy::default(),
    )
    .expect("plan_smart_extract failed");

    assert_eq!(
        plan.mode,
        SmartExtractMode::CreateArchiveSubdir("project_bundle".into())
    );
    assert_eq!(
        plan.effective_output_dir,
        extract_base.join("project_bundle")
    );

    engine
        .extract(
            &bundle_src,
            None,
            &ExtractOptions {
                output_dir: plan.effective_output_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("smart extract execution failed");

    assert_eq!(
        std::fs::read_to_string(plan.effective_output_dir.join("readme.txt")).unwrap(),
        text_payload
    );
    assert_eq!(
        std::fs::read(plan.effective_output_dir.join("photo.png")).unwrap(),
        png_payload
    );
    assert_eq!(
        std::fs::read_to_string(plan.effective_output_dir.join("sub/doc.txt")).unwrap(),
        sub_doc
    );
    assert!(!plan.effective_output_dir.join(".DS_Store").exists());
    assert!(!plan.effective_output_dir.join("Thumbs.db").exists());
    assert!(!plan.effective_output_dir.join("sub/.DS_Store").exists());

    // 4. Create an encrypted archive with password "ab42" and recover it via mask "ab?d?d" with zero disk writes
    let secret_zip = work.join("locked_mask.zip");
    let recovery_items = collect_compress_items(&[text_path]).unwrap();
    engine
        .compress(
            &secret_zip,
            &recovery_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new("ab42")),
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("encrypted archive compression for recovery failed");

    let secret_src = ArchiveSource::Path(secret_zip.to_string_lossy().into_owned());
    let secret_entries = engine.list_entries(&secret_src, None).unwrap();
    let target_idx = pick_fastest_probe_entry(&secret_entries);

    let before_snap = snapshot_dir_tree(&work);

    let mut recovery_cfg = RecoveryConfig::new(RecoveryStrategy::Mask {
        pattern: "ab?d?d".into(),
        custom_charset: None,
    });
    recovery_cfg.threads = 4;
    recovery_cfg.batch_size = 16;
    recovery_cfg.checkpoint_path = None;
    recovery_cfg.target_entry_index = target_idx;

    let outcome = run_password_recovery(&engine, &secret_src, &recovery_cfg, &cancel, &|_| {})
        .expect("run_password_recovery failed");

    let after_snap = snapshot_dir_tree(&work);
    assert_eq!(
        before_snap, after_snap,
        "password recovery must perform zero disk writes"
    );
    assert!(!outcome.cancelled);
    let recovered = outcome
        .found_password
        .expect("expected run_password_recovery to find password");
    assert_eq!(recovered.expose(), "ab42");

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_extract_conflict_policy_skip_auto_rename_overwrite() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("conflict_policy");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("hello.txt"), "NEW").unwrap();
    std::fs::write(src_dir.join("sibling.txt"), "SIBLING").unwrap();

    let items = collect_compress_items(&[src_dir.join("hello.txt"), src_dir.join("sibling.txt")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    for (ext, format, method) in [
        ("7z", ArchiveFormat::SevenZip, CompressionMethod::Lzma2),
        ("zip", ArchiveFormat::Zip, CompressionMethod::Deflate),
    ] {
        let arc_path = work.join(format!("conflict.{ext}"));
        engine
            .compress(
                &arc_path,
                &items,
                &CompressOptions {
                    format,
                    method,
                    level: Some(3),
                    solid: ext == "7z",
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("compress {ext} failed: {e}"));
        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());

        // 1. ConflictPolicy::Skip preserves ORIGINAL and still extracts non-conflicting sibling
        let out_skip = work.join(format!("out_skip_{ext}"));
        std::fs::create_dir_all(&out_skip).unwrap();
        std::fs::write(out_skip.join("hello.txt"), "ORIGINAL").unwrap();
        engine
            .extract(
                &src,
                None,
                &ExtractOptions {
                    output_dir: out_skip.to_string_lossy().into_owned(),
                    conflict_policy: ConflictPolicy::Skip,
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("extract {ext} with Skip failed: {e}"));
        assert_eq!(
            std::fs::read_to_string(out_skip.join("hello.txt")).unwrap(),
            "ORIGINAL"
        );
        assert_eq!(
            std::fs::read_to_string(out_skip.join("sibling.txt")).unwrap(),
            "SIBLING"
        );

        // 2. ConflictPolicy::AutoRename preserves ORIGINAL and creates `hello (1).txt` with NEW
        let out_rename = work.join(format!("out_rename_{ext}"));
        std::fs::create_dir_all(&out_rename).unwrap();
        std::fs::write(out_rename.join("hello.txt"), "ORIGINAL").unwrap();
        engine
            .extract(
                &src,
                None,
                &ExtractOptions {
                    output_dir: out_rename.to_string_lossy().into_owned(),
                    conflict_policy: ConflictPolicy::AutoRename,
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("extract {ext} with AutoRename failed: {e}"));
        assert_eq!(
            std::fs::read_to_string(out_rename.join("hello.txt")).unwrap(),
            "ORIGINAL"
        );
        assert_eq!(
            std::fs::read_to_string(out_rename.join("hello (1).txt")).unwrap(),
            "NEW"
        );
        assert_eq!(
            std::fs::read_to_string(out_rename.join("sibling.txt")).unwrap(),
            "SIBLING"
        );

        // Second AutoRename extraction creates `hello (2).txt` without clobbering (1)
        engine
            .extract(
                &src,
                None,
                &ExtractOptions {
                    output_dir: out_rename.to_string_lossy().into_owned(),
                    conflict_policy: ConflictPolicy::AutoRename,
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("second extract {ext} with AutoRename failed: {e}"));
        assert_eq!(
            std::fs::read_to_string(out_rename.join("hello.txt")).unwrap(),
            "ORIGINAL"
        );
        assert_eq!(
            std::fs::read_to_string(out_rename.join("hello (1).txt")).unwrap(),
            "NEW"
        );
        assert_eq!(
            std::fs::read_to_string(out_rename.join("hello (2).txt")).unwrap(),
            "NEW"
        );

        // 3. ConflictPolicy::Overwrite replaces ORIGINAL with NEW
        let out_overwrite = work.join(format!("out_overwrite_{ext}"));
        std::fs::create_dir_all(&out_overwrite).unwrap();
        std::fs::write(out_overwrite.join("hello.txt"), "ORIGINAL").unwrap();
        engine
            .extract(
                &src,
                None,
                &ExtractOptions {
                    output_dir: out_overwrite.to_string_lossy().into_owned(),
                    conflict_policy: ConflictPolicy::Overwrite,
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("extract {ext} with Overwrite failed: {e}"));
        assert_eq!(
            std::fs::read_to_string(out_overwrite.join("hello.txt")).unwrap(),
            "NEW"
        );
        assert_eq!(
            std::fs::read_to_string(out_overwrite.join("sibling.txt")).unwrap(),
            "SIBLING"
        );
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[cfg(windows)]
fn e2e_windows_long_path_over_260_chars() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("long_path");
    let cancel = CancelToken::new();
    let payload = generate_incompressible_bytes(16 * 1024 + 73, 0x2600_2800);

    // Build a deeply nested source path (>280 chars) without \\?\ prefix to prove both
    // compress (FileInStream) and extract (FileOutStream + create_directories) handle >MAX_PATH.
    let seg = "long_directory_segment_0123456789_abcdef";
    let mut deep_src_dir = work.join("src");
    for idx in 0..7 {
        deep_src_dir = deep_src_dir.join(format!("{seg}_{idx}"));
    }
    let deep_src_file = deep_src_dir.join("deep_payload_file.bin");
    assert!(
        deep_src_file.to_string_lossy().len() > 280,
        "test precondition: source path must exceed 280 chars, got {}",
        deep_src_file.to_string_lossy().len()
    );
    std::fs::create_dir_all(to_win32_verbatim_path(&deep_src_dir))
        .expect("create deeply nested source directory");
    std::fs::write(to_win32_verbatim_path(&deep_src_file), &payload)
        .expect("write deeply nested source payload");

    let items = vec![CompressItem {
        source_path: deep_src_file.clone(),
        archive_path: "nested_alpha/nested_beta/deep_payload_file.bin".into(),
        size: payload.len() as u64,
        modified_unix_secs: 1_765_000_000,
        is_dir: false,
    }];

    for (ext, format, method) in [
        ("7z", ArchiveFormat::SevenZip, CompressionMethod::Lzma2),
        ("zip", ArchiveFormat::Zip, CompressionMethod::Deflate),
    ] {
        // Put the archive itself inside a >280-char directory to exercise FileOutStream::create
        // and FileInStream::open_fs_path on long archive paths too.
        let mut deep_arc_dir = work.join(format!("arc_{ext}"));
        for idx in 0..7 {
            deep_arc_dir = deep_arc_dir.join(format!("{seg}_{idx}"));
        }
        let arc_path = deep_arc_dir.join(format!("deep_archive.{ext}"));
        assert!(
            arc_path.to_string_lossy().len() > 280,
            "archive path must exceed 280 chars"
        );

        engine
            .compress(
                &arc_path,
                &items,
                &CompressOptions {
                    format,
                    method,
                    level: Some(3),
                    threads: 2,
                    solid: ext == "7z",
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("long-path compress {ext} failed: {e}"));

        // Extract into a deeply nested output_dir (>280 chars) without \\?\ prefix
        let mut deep_out_dir = work.join(format!("out_{ext}"));
        for idx in 0..7 {
            deep_out_dir = deep_out_dir.join(format!("{seg}_{idx}"));
        }
        let expected_extracted = deep_out_dir.join("nested_alpha/nested_beta/deep_payload_file.bin");
        assert!(
            deep_out_dir.to_string_lossy().len() > 280
                && expected_extracted.to_string_lossy().len() > 320,
            "output_dir ({}) and extracted file ({}) must exceed 280 chars",
            deep_out_dir.to_string_lossy().len(),
            expected_extracted.to_string_lossy().len()
        );

        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
        engine
            .extract(
                &src,
                None,
                &ExtractOptions {
                    output_dir: deep_out_dir.to_string_lossy().into_owned(),
                    threads: 2,
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("long-path extract {ext} failed: {e}"));

        let actual = std::fs::read(to_win32_verbatim_path(&expected_extracted))
            .unwrap_or_else(|e| panic!("failed to read long-path extracted {ext} file: {e}"));
        assert_eq!(actual, payload, "byte-for-byte mismatch for long-path {ext}");
    }

    let _ = std::fs::remove_dir_all(to_win32_verbatim_path(&work));
}

#[test]
fn e2e_double_layer_tar_gz_and_nested_archive_preserves_motw() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("tar_gz_nested_motw");
    let cancel = CancelToken::new();
    let motw_tag = "[ZoneTransfer]\r\nZoneId=3\r\n";

    // 1. Create a real nested inner.zip inside a real .tar, then gzip the .tar -> .tar.gz.
    let inner_zip_src_dir = work.join("inner_zip_src");
    std::fs::create_dir_all(inner_zip_src_dir.join("deep")).unwrap();
    let leaf_payload = b"Three-layer MotW leaf payload -- UTF-8 \xE4\xB8\xAD\xE6\x96\x87\xE6\xA0\xA1\xE9\xAA\x8C\n";
    std::fs::write(inner_zip_src_dir.join("deep/secret_leaf.txt"), leaf_payload).unwrap();

    let inner_zip_path = work.join("inner.zip");
    let inner_zip_items = collect_compress_items(&[inner_zip_src_dir.join("deep")]).unwrap();
    engine
        .compress(
            &inner_zip_path,
            &inner_zip_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress inner.zip");

    let tar_src_dir = work.join("tar_src");
    std::fs::create_dir_all(tar_src_dir.join("docs")).unwrap();
    std::fs::create_dir_all(tar_src_dir.join("nested")).unwrap();
    let readme_payload = "Hello from inside double-layer .tar.gz!\n".as_bytes();
    let zh_payload = "双层 tar.gz 透传解压与 Windows MotW 继承测试\n".as_bytes();
    std::fs::write(tar_src_dir.join("readme.txt"), readme_payload).unwrap();
    std::fs::write(tar_src_dir.join("docs/notes_中文.txt"), zh_payload).unwrap();
    std::fs::copy(&inner_zip_path, tar_src_dir.join("nested/inner.zip")).unwrap();

    let tar_path = work.join("bundle.tar");
    let tar_items = collect_compress_items(&[
        tar_src_dir.join("readme.txt"),
        tar_src_dir.join("docs"),
        tar_src_dir.join("nested"),
    ])
    .unwrap();
    engine
        .compress(
            &tar_path,
            &tar_items,
            &CompressOptions {
                format: ArchiveFormat::Tar,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress bundle.tar");

    let tar_gz_path = work.join("bundle.tar.gz");
    let gz_items = collect_compress_items(std::slice::from_ref(&tar_path)).unwrap();
    engine
        .compress(
            &tar_gz_path,
            &gz_items,
            &CompressOptions {
                format: ArchiveFormat::Gzip,
                level: Some(6),
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress bundle.tar.gz");

    // Clean up intermediate build files so only bundle.tar.gz remains.
    std::fs::remove_file(&tar_path).unwrap();
    std::fs::remove_file(&inner_zip_path).unwrap();
    std::fs::remove_dir_all(&tar_src_dir).unwrap();
    std::fs::remove_dir_all(&inner_zip_src_dir).unwrap();

    // Attach Windows Mark-of-the-Web (:Zone.Identifier, ZoneId=3) ONLY to the outermost .tar.gz.
    let outer_ads = zone_identifier_ads_path(&tar_gz_path);
    std::fs::write(&outer_ads, motw_tag).expect("attach :Zone.Identifier onto bundle.tar.gz");
    assert!(
        std::fs::read_to_string(&outer_ads)
            .unwrap()
            .contains("ZoneId=3")
    );

    // 2. Open outer .tar.gz and verify detect_single_inner_tar detects the inner .tar stream.
    let outer_src = ArchiveSource::Path(tar_gz_path.to_string_lossy().into_owned());
    let outer_session = engine
        .open_session(&outer_src, None)
        .expect("open_session on bundle.tar.gz");
    let outer_summary = outer_session.summary().unwrap();
    assert_eq!(outer_summary.format, ArchiveFormat::Gzip);
    let outer_entries = outer_session.list_entries().unwrap();
    assert_eq!(outer_entries.len(), 1);

    let inner_tar_idx = detect_single_inner_tar(&outer_summary, &outer_entries)
        .expect("detect_single_inner_tar must recognize single inner .tar inside .tar.gz");
    let inner_tar_entry = outer_entries
        .iter()
        .find(|e| e.index == inner_tar_idx)
        .expect("inner .tar entry missing");

    // 3. Extract inner .tar via extract_nested_entry_to_temp and verify MotW is preserved!
    let inner_tar_temp = engine
        .extract_nested_entry_to_temp(&outer_src, None, inner_tar_entry, 64 * 1024 * 1024, &cancel)
        .expect("extract_nested_entry_to_temp for inner .tar failed");
    assert!(inner_tar_temp.extracted_archive_path.is_file());
    let inner_tar_staged_dir = inner_tar_temp.temp_dir.path().to_path_buf();

    let inner_tar_ads =
        std::fs::read_to_string(zone_identifier_ads_path(&inner_tar_temp.extracted_archive_path))
            .expect("extracted inner .tar MUST preserve :Zone.Identifier MotW");
    assert!(
        inner_tar_ads.contains("ZoneId=3"),
        "expected ZoneId=3 on staged inner .tar, got: {inner_tar_ads:?}"
    );

    // 4. Open staged inner .tar cleanly and verify its entries & contents.
    let inner_tar_src =
        ArchiveSource::Path(inner_tar_temp.extracted_archive_path.to_string_lossy().into_owned());
    let inner_tar_session = engine
        .open_session(&inner_tar_src, None)
        .expect("open_session on staged inner .tar");
    let inner_tar_summary = inner_tar_session.summary().unwrap();
    assert_eq!(inner_tar_summary.format, ArchiveFormat::Tar);
    let inner_tar_entries = inner_tar_session.list_entries().unwrap();
    assert!(
        detect_single_inner_tar(&inner_tar_summary, &inner_tar_entries).is_none(),
        "Tar container must not trigger detect_single_inner_tar"
    );

    let readme_entry = inner_tar_entries
        .iter()
        .find(|e| e.path == "readme.txt")
        .expect("missing readme.txt in inner .tar");
    let zh_entry = inner_tar_entries
        .iter()
        .find(|e| e.path == "docs/notes_中文.txt")
        .expect("missing docs/notes_中文.txt in inner .tar");
    let nested_zip_entry = inner_tar_entries
        .iter()
        .find(|e| e.path == "nested/inner.zip")
        .expect("missing nested/inner.zip in inner .tar");

    assert!(!is_nested_archive_entry(&readme_entry.path));
    assert!(is_nested_archive_entry(&nested_zip_entry.path));

    assert_eq!(
        inner_tar_session
            .extract_entry_to_mem(readme_entry.index, 1024 * 1024, &cancel)
            .unwrap(),
        readme_payload
    );
    assert_eq!(
        inner_tar_session
            .extract_entry_to_mem(zh_entry.index, 1024 * 1024, &cancel)
            .unwrap(),
        zh_payload
    );

    // 5. Extract nested/inner.zip via extract_nested_entry_to_temp (3-layer transitive MotW!).
    let inner_zip_temp = engine
        .extract_nested_entry_to_temp(
            &inner_tar_src,
            None,
            nested_zip_entry,
            64 * 1024 * 1024,
            &cancel,
        )
        .expect("extract_nested_entry_to_temp for nested/inner.zip failed");
    assert_eq!(inner_zip_temp.display_name, "inner.zip");
    assert!(inner_zip_temp.extracted_archive_path.is_file());
    let inner_zip_staged_dir = inner_zip_temp.temp_dir.path().to_path_buf();

    let inner_zip_ads =
        std::fs::read_to_string(zone_identifier_ads_path(&inner_zip_temp.extracted_archive_path))
            .expect("staged nested inner.zip MUST transitively preserve :Zone.Identifier MotW");
    assert!(
        inner_zip_ads.contains("ZoneId=3"),
        "expected ZoneId=3 on staged nested inner.zip, got: {inner_zip_ads:?}"
    );

    let inner_zip_src = ArchiveSource::Path(
        inner_zip_temp
            .extracted_archive_path
            .to_string_lossy()
            .into_owned(),
    );
    let inner_zip_session = engine
        .open_session(&inner_zip_src, None)
        .expect("open_session on staged inner.zip");
    let inner_zip_entries = inner_zip_session.list_entries().unwrap();
    let leaf_entry = inner_zip_entries
        .iter()
        .find(|e| e.path == "deep/secret_leaf.txt")
        .expect("missing deep/secret_leaf.txt in nested inner.zip");
    assert_eq!(
        inner_zip_session
            .extract_entry_to_mem(leaf_entry.index, 1024 * 1024, &cancel)
            .unwrap(),
        leaf_payload
    );

    let leaf_out_dir = work.join("out_leaf");
    engine
        .extract(
            &inner_zip_src,
            None,
            &ExtractOptions {
                output_dir: leaf_out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract staged inner.zip to disk");
    let extracted_leaf = leaf_out_dir.join("deep/secret_leaf.txt");
    assert_eq!(std::fs::read(&extracted_leaf).unwrap(), leaf_payload);
    let leaf_ads = std::fs::read_to_string(zone_identifier_ads_path(&extracted_leaf))
        .expect("final extracted leaf file from 3-layer archive MUST carry :Zone.Identifier MotW");
    assert!(
        leaf_ads.contains("ZoneId=3"),
        "expected ZoneId=3 on final extracted leaf, got: {leaf_ads:?}"
    );

    // 6. Drop sessions BEFORE NestedArchiveTemp handles so Windows releases locks cleanly.
    drop(inner_zip_session);
    drop(inner_zip_temp);
    drop(inner_tar_session);
    drop(inner_tar_temp);
    drop(outer_session);

    assert!(
        !inner_zip_staged_dir.exists(),
        "inner_zip SecureTempDir must be cleaned up on drop"
    );
    assert!(
        !inner_tar_staged_dir.exists(),
        "inner_tar SecureTempDir must be cleaned up on drop"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_multivolume_split_roundtrip_and_missing_volume_error() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("multivol_missing");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // ~120 KB incompressible payload split at 40 KiB -> at least 3 volumes (.001, .002, .003)
    let payload = generate_incompressible_bytes(120 * 1024, 0x5EA1_7001);
    let payload_path = src_dir.join("big_payload.bin");
    std::fs::write(&payload_path, &payload).unwrap();
    let items = collect_compress_items(&[payload_path]).unwrap();
    let cancel = CancelToken::new();

    let base_archive = work.join("split_pack.7z");
    engine
        .compress(
            &base_archive,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Store,
                level: Some(0),
                threads: 2,
                volume_size_bytes: Some(40_960),
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("multi-volume 7z compress failed");

    let vol1 = work.join("split_pack.7z.001");
    let vol2 = work.join("split_pack.7z.002");
    let vol3 = work.join("split_pack.7z.003");
    assert!(vol1.is_file(), "expected .001 volume");
    assert!(vol2.is_file(), "expected .002 volume");
    assert!(vol3.is_file(), "expected .003 volume");

    let src = ArchiveSource::Path(vol1.to_string_lossy().into_owned());
    let summary = engine
        .inspect(&src, None)
        .expect("inspect complete multi-volume 7z should succeed");
    assert_eq!(summary.entry_count, 1);

    let out_dir = work.join("out");
    engine
        .extract(
            &src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract complete multi-volume 7z should succeed");
    assert_eq!(std::fs::read(out_dir.join("big_payload.bin")).unwrap(), payload);

    // Delete middle volume `.002` and verify `MissingVolume` names the missing `.002` part.
    std::fs::remove_file(&vol2).unwrap();
    let err = engine
        .inspect(&src, None)
        .expect_err("inspect with missing .002 volume must fail");
    match err {
        SealBoxError::MissingVolume(name) => {
            assert!(
                name.contains(".002"),
                "expected missing volume name to mention '.002', got '{name}'"
            );
        }
        other => panic!("expected SealBoxError::MissingVolume, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_double_layer_tar_zst_transparent_inspect_and_extract() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("tar_zst_transparent");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();
    std::fs::write(src_dir.join("alpha.txt"), "alpha content inside tar.zst").unwrap();
    std::fs::write(src_dir.join("sub/beta.txt"), "beta nested content").unwrap();

    let cancel = CancelToken::new();
    let tar_items =
        collect_compress_items(&[src_dir.join("alpha.txt"), src_dir.join("sub")]).unwrap();
    let tar_path = work.join("bundle.tar");
    engine
        .compress(
            &tar_path,
            &tar_items,
            &CompressOptions {
                format: ArchiveFormat::Tar,
                method: CompressionMethod::Default,
                level: None,
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("create inner .tar failed");

    let zst_items = collect_compress_items(std::slice::from_ref(&tar_path)).unwrap();
    let tar_zst_path = work.join("bundle.tar.zst");
    engine
        .compress(
            &tar_zst_path,
            &zst_items,
            &CompressOptions {
                format: ArchiveFormat::Zstd,
                method: CompressionMethod::Zstd,
                level: Some(3),
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress .tar -> .tar.zst failed");

    let zst_src = ArchiveSource::Path(tar_zst_path.to_string_lossy().into_owned());
    let inspected = inspect_and_list_transparent(&engine, &zst_src, None)
        .expect("inspect_and_list_transparent failed");
    assert_eq!(inspected.outer_format, ArchiveFormat::Zstd);
    assert!(inspected.is_nested_tar);
    assert_eq!(inspected.summary.format, ArchiveFormat::Tar);
    let inner_paths: Vec<&str> = inspected
        .entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.path.as_str())
        .collect();
    assert!(inner_paths.contains(&"alpha.txt"), "got {inner_paths:?}");
    assert!(inner_paths.contains(&"sub/beta.txt"), "got {inner_paths:?}");

    let out_base = work.join("out");
    std::fs::create_dir_all(&out_base).unwrap();
    let target_dir = extract_transparent(
        &engine,
        &zst_src,
        None,
        &ExtractOptions {
            output_dir: out_base.to_string_lossy().into_owned(),
            threads: 2,
            ..ExtractOptions::default()
        },
        true,
        false,
        &cancel,
        &|_| {},
    )
    .expect("extract_transparent on .tar.zst failed");

    // Multiple root entries -> smart extract creates subfolder using outer stem `bundle`.
    assert_eq!(target_dir, out_base.join("bundle"));
    assert_eq!(
        std::fs::read_to_string(target_dir.join("alpha.txt")).unwrap(),
        "alpha content inside tar.zst"
    );
    assert_eq!(
        std::fs::read_to_string(target_dir.join("sub/beta.txt")).unwrap(),
        "beta nested content"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_conflict_overwrite_older_and_mtime_restoration() {
    use std::time::Duration;

    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("overwrite_older_mtime");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Known archive timestamp: 2020-06-15 12:00:00 UTC
    const ARCHIVE_MTIME_SECS: u64 = 1_592_222_400;
    const NEWER_MTIME_SECS: u64 = 1_735_689_600; // 2025-01-01 00:00:00 UTC
    const OLDER_MTIME_SECS: u64 = 946_684_800; // 2000-01-01 00:00:00 UTC

    let archive_content = "ARCHIVE_ORIGINAL_CONTENT_2020";
    let src_file = src_dir.join("doc.txt");
    {
        let mut f = std::fs::File::create(&src_file).unwrap();
        std::io::Write::write_all(&mut f, archive_content.as_bytes()).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(ARCHIVE_MTIME_SECS))
            .unwrap();
    }

    let items = collect_compress_items(std::slice::from_ref(&src_file)).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].modified_unix_secs, ARCHIVE_MTIME_SECS as i64);

    let arc_path = work.join("mtime.7z");
    let cancel = CancelToken::new();
    engine
        .compress(
            &arc_path,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress mtime.7z failed");

    let arc_src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
    let out_dir = work.join("out");
    engine
        .extract(
            &arc_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                conflict_policy: ConflictPolicy::Overwrite,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("initial extract failed");

    let extracted_file = out_dir.join("doc.txt");
    assert_eq!(
        std::fs::read_to_string(&extracted_file).unwrap(),
        archive_content
    );
    let restored_secs = std::fs::metadata(&extracted_file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        restored_secs.abs_diff(ARCHIVE_MTIME_SECS) <= 2,
        "expected restored mtime near {ARCHIVE_MTIME_SECS}, got {restored_secs}"
    );

    // Overwrite disk file with sentinel content and a NEWER mtime -> OverwriteOlder MUST KEEP it.
    let sentinel = "NEWER_DISK_SENTINEL_2025";
    {
        let mut f = std::fs::File::create(&extracted_file).unwrap();
        std::io::Write::write_all(&mut f, sentinel.as_bytes()).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(NEWER_MTIME_SECS))
            .unwrap();
    }
    engine
        .extract(
            &arc_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                conflict_policy: ConflictPolicy::OverwriteOlder,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract OverwriteOlder (newer disk file) failed");
    assert_eq!(
        std::fs::read_to_string(&extracted_file).unwrap(),
        sentinel,
        "OverwriteOlder must keep newer destination file"
    );

    // Set disk file mtime to an OLDER timestamp (year 2000) -> OverwriteOlder MUST OVERWRITE it.
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&extracted_file)
            .unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(OLDER_MTIME_SECS))
            .unwrap();
    }
    engine
        .extract(
            &arc_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                conflict_policy: ConflictPolicy::OverwriteOlder,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract OverwriteOlder (older disk file) failed");
    assert_eq!(
        std::fs::read_to_string(&extracted_file).unwrap(),
        archive_content,
        "OverwriteOlder must overwrite older destination file"
    );
    let final_secs = std::fs::metadata(&extracted_file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        final_secs.abs_diff(ARCHIVE_MTIME_SECS) <= 2,
        "expected overwritten mtime restored near {ARCHIVE_MTIME_SECS}, got {final_secs}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_extract_filter_junk_skips_macos_and_windows_metadata() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("filter_junk");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("__MACOSX")).unwrap();
    std::fs::create_dir_all(src_dir.join("clean")).unwrap();

    std::fs::write(src_dir.join("__MACOSX/._secret"), b"resource-fork").unwrap();
    std::fs::write(src_dir.join(".DS_Store"), b"finder-meta").unwrap();
    std::fs::write(src_dir.join("Thumbs.db"), b"thumb-cache").unwrap();
    std::fs::write(src_dir.join("desktop.ini"), b"[.ShellClassInfo]").unwrap();
    std::fs::write(src_dir.join("clean/keep.txt"), "valuable user data").unwrap();

    let items = collect_compress_items(&[
        src_dir.join("__MACOSX"),
        src_dir.join(".DS_Store"),
        src_dir.join("Thumbs.db"),
        src_dir.join("desktop.ini"),
        src_dir.join("clean"),
    ])
    .unwrap();
    let cancel = CancelToken::new();
    let arc_path = work.join("with_junk.7z");
    engine
        .compress(
            &arc_path,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress with_junk.7z failed");

    let arc_src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
    let listed = engine.list_entries(&arc_src, None).unwrap();
    assert!(listed.iter().any(|e| e.path == ".DS_Store"));
    assert!(listed.iter().any(|e| e.path == "Thumbs.db"));
    assert!(listed.iter().any(|e| e.path == "desktop.ini"));
    assert!(listed.iter().any(|e| e.path == "__MACOSX/._secret"));
    assert!(listed.iter().any(|e| e.path == "clean/keep.txt"));

    let out_dir = work.join("out");
    engine
        .extract(
            &arc_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                filter_junk: true,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract with filter_junk=true failed");

    assert_eq!(
        std::fs::read_to_string(out_dir.join("clean/keep.txt")).unwrap(),
        "valuable user data"
    );
    assert!(!out_dir.join(".DS_Store").exists());
    assert!(!out_dir.join("Thumbs.db").exists());
    assert!(!out_dir.join("desktop.ini").exists());
    assert!(!out_dir.join("__MACOSX/._secret").exists());
    assert!(!out_dir.join("__MACOSX").exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_batch_extract_deduplicates_volumes_and_isolates_errors() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("batch_e2e");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let cancel = CancelToken::new();

    // 1. Real multi-volume `.7z.001` / `.7z.002` / `.7z.003`
    let mv_payload = generate_incompressible_bytes(110 * 1024, 0xBA7C_1001);
    let mv_file = src_dir.join("mv_payload.bin");
    std::fs::write(&mv_file, &mv_payload).unwrap();
    let mv_items = collect_compress_items(std::slice::from_ref(&mv_file)).unwrap();
    let mv_base = work.join("vol.7z");
    engine
        .compress(
            &mv_base,
            &mv_items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Store,
                level: Some(0),
                threads: 2,
                volume_size_bytes: Some(40_960),
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress multi-volume vol.7z failed");
    let vol1 = work.join("vol.7z.001");
    let vol2 = work.join("vol.7z.002");
    let vol3 = work.join("vol.7z.003");
    assert!(vol1.is_file() && vol2.is_file() && vol3.is_file());

    // 2. Real broken `.7z`
    let broken = work.join("broken.7z");
    std::fs::write(&broken, b"definitely-corrupt-not-a-valid-7z-archive").unwrap();

    // 3. Real double-layer `archive.tar.zst`
    let tar_src_a = src_dir.join("one.txt");
    let tar_src_b = src_dir.join("two.txt");
    std::fs::write(&tar_src_a, "batch tar.zst file one").unwrap();
    std::fs::write(&tar_src_b, "batch tar.zst file two").unwrap();
    let tar_items = collect_compress_items(&[tar_src_a, tar_src_b]).unwrap();
    let inner_tar = work.join("archive.tar");
    engine
        .compress(
            &inner_tar,
            &tar_items,
            &CompressOptions {
                format: ArchiveFormat::Tar,
                method: CompressionMethod::Default,
                level: None,
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress archive.tar failed");
    let zst_items = collect_compress_items(std::slice::from_ref(&inner_tar)).unwrap();
    let tar_zst = work.join("archive.tar.zst");
    engine
        .compress(
            &tar_zst,
            &zst_items,
            &CompressOptions {
                format: ArchiveFormat::Zstd,
                method: CompressionMethod::Zstd,
                level: Some(3),
                threads: 2,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress archive.tar.zst failed");

    let out_dir = work.join("batch_out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let batch_opts = BatchExtractOptions {
        base_output_dir: out_dir.clone(),
        smart_extract: true,
        transparent_nested: true,
        filter_junk: false,
        extract_options: ExtractOptions {
            conflict_policy: ConflictPolicy::Overwrite,
            threads: 2,
            ..ExtractOptions::default()
        },
        probe_threads: 2,
    };

    let report = extract_batch(
        &engine,
        &[vol1.clone(), vol2, vol3, broken.clone(), tar_zst.clone()],
        None,
        None,
        &batch_opts,
        &cancel,
        &|_, _, _, _| {},
    );

    assert_eq!(report.total, 3, "sibling volumes must deduplicate to 1: {report:?}");
    assert_eq!(report.succeeded, 2, "report: {report:?}");
    assert_eq!(report.failed, 1, "report: {report:?}");
    assert_eq!(report.items.len(), 3);

    // Item 0: vol.7z.001 (single top-level file -> flat extract into out_dir)
    assert_eq!(report.items[0].archive_path, vol1);
    assert!(report.items[0].error.is_none());
    assert_eq!(
        std::fs::read(out_dir.join("mv_payload.bin")).unwrap(),
        mv_payload
    );

    // Item 1: broken.7z failed cleanly without stopping item 2
    assert_eq!(report.items[1].archive_path, broken);
    assert!(report.items[1].error.is_some());
    assert!(report.items[1].output_dir.is_none());

    // Item 2: archive.tar.zst (2 root files -> smart extract creates out_dir/archive/)
    assert_eq!(report.items[2].archive_path, tar_zst);
    assert!(report.items[2].error.is_none());
    assert_eq!(
        report.items[2].output_dir.as_deref(),
        Some(out_dir.join("archive").as_path())
    );
    assert_eq!(
        std::fs::read_to_string(out_dir.join("archive/one.txt")).unwrap(),
        "batch tar.zst file one"
    );
    assert_eq!(
        std::fs::read_to_string(out_dir.join("archive/two.txt")).unwrap(),
        "batch tar.zst file two"
    );

    let _ = std::fs::remove_dir_all(&work);
}
