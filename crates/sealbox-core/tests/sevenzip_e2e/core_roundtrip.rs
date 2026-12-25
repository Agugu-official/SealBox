use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::UNIX_EPOCH;

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressItem, CompressOptions, CompressionMethod,
        ExtractOptions, OpenOptions, UpdateOperation, collect_compress_items,
    },
    engine::{ArchiveEngine, ArchiveSource},
    password::{PasswordVault, RankingContext, SecretPassword},
    preview::{self, PreviewLimits},
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    sevenzip::{SevenZipEngine, SevenZipSession},
    tree::VirtualTree,
    vault::SqlitePasswordVault,
};

use crate::common::{
    build_raw_store_zip, generate_incompressible_bytes, load_native_engine, make_temp_dir,
    snapshot_dir_tree, workspace_native_dll,
};

#[test]
fn e2e_reject_password_for_unencrypted_output_before_creating_or_replacing_files() {
    let Some(engine) = load_native_engine() else {
        return;
    };
    let work = make_temp_dir("unsupported_encryption");
    let source = work.join("note.txt");
    std::fs::write(&source, b"compression test").unwrap();
    let items = collect_compress_items(&[source]).unwrap();
    let cancel = CancelToken::new();
    for (format, ext) in [(ArchiveFormat::Tar, "tar"), (ArchiveFormat::Zstd, "zst")] {
        let output = work.join(format!("test.{ext}"));
        let mut options = CompressOptions {
            format,
            password: Some(SecretPassword::new("fixture")),
            ..CompressOptions::default()
        };
        let result = engine.compress(&output, &items, &options, &cancel, &|_| {});
        assert!(
            matches!(result, Err(SealBoxError::UnsupportedFormat(_))),
            "{ext}: {result:?}"
        );
        assert!(!output.exists(), "unexpected output for {ext}");

        options.password = None;
        engine
            .compress(&output, &items, &options, &cancel, &|_| {})
            .unwrap();
        let original = std::fs::read(&output).unwrap();
        assert!(!original.is_empty());
        if ext == "tar" {
            // In-place updates take their real format from the open archive.
            let update = CompressOptions {
                password: Some(SecretPassword::new("fixture")),
                ..CompressOptions::default()
            };
            let result = engine.update_archive(
                &output,
                &output,
                None,
                &[UpdateOperation::Keep(0)],
                &update,
                &cancel,
                &|_| {},
            );
            assert!(
                matches!(result, Err(SealBoxError::UnsupportedFormat(_))),
                "{result:?}"
            );
            assert_eq!(std::fs::read(&output).unwrap(), original);
        }
    }
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn e2e_self_hosted_compress_zstd_flzma2_lz4_zip_and_parallel_vault_probing() {
    let dll = workspace_native_dll();
    if !dll.is_file() {
        eprintln!(
            "Skipping E2E native test: run scripts/build-7z.ps1 first (missing {})",
            dll.display()
        );
        return;
    }

    let engine = SevenZipEngine::load(&dll).expect("failed to load native 7z.dll");
    assert!(
        engine.format_count() >= 30,
        "expected 7-Zip-zstd to expose >=30 formats, got {}",
        engine.format_count()
    );

    let work = make_temp_dir("full_roundtrip");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();
    let payload_hello = "Hello SealBox with 7-Zip-zstd! ".repeat(64);
    let payload_zh = "UTF-8 中文路径与多编解码器压缩解压测试内容\n".repeat(48);
    std::fs::write(src_dir.join("hello.txt"), &payload_hello).unwrap();
    std::fs::write(src_dir.join("nested/中文测试.txt"), &payload_zh).unwrap();

    let items = collect_compress_items(&[src_dir.join("hello.txt"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    assert_eq!(items.len(), 3);

    let cancel = CancelToken::new();

    // -------------------------------------------------------------------------
    // 1. Compress with 7z + Zstd + Encrypted Headers (-m0=zstd -mhe=on)
    // -------------------------------------------------------------------------
    let zstd_archive = work.join("secret_zstd.7z");
    engine
        .compress(
            &zstd_archive,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: Some(3),
                threads: 4,
                password: Some(SecretPassword::new("Secret#Zstd2026")),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("7z+Zstd compression failed");

    let zstd_src = ArchiveSource::Path(zstd_archive.to_string_lossy().into_owned());
    assert!(matches!(
        engine.inspect(&zstd_src, None),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.inspect(&zstd_src, Some("wrong-pass")),
        Err(SealBoxError::InvalidPassword)
    ));

    // Build encrypted vault with 15 decoys + 1 tag-boosted correct entry and probe in parallel
    let vault_path = work.join("test.sbvault");
    let vault =
        SqlitePasswordVault::open(&vault_path, &SecretPassword::new("MasterVaultKey!")).unwrap();
    for i in 0..15 {
        vault
            .upsert_password(
                &format!("decoy-{i}"),
                &SecretPassword::new(format!("wrong_candidate_{i}")),
                &[],
                0,
            )
            .unwrap();
    }
    let correct_id = vault
        .upsert_password(
            "zstd-tag-match",
            &SecretPassword::new("Secret#Zstd2026"),
            &["zstd".into()],
            5,
        )
        .unwrap();

    let ctx = RankingContext {
        archive_filename: "secret_zstd.7z".into(),
        source_hint: None,
        now_unix: 1_765_000_000,
    };
    let candidates = vault.ranked_probe_candidates(&ctx).unwrap();
    assert_eq!(candidates[0].vault_record_id(), Some(correct_id));

    let outcome = probe_passwords_parallel(&engine, &zstd_src, &candidates, None, 4, &cancel)
        .expect("probing failed");
    assert_eq!(outcome.matched_record_id, Some(correct_id));
    let matched_pwd = outcome.matched_secret.expect("missing matched secret");
    assert_eq!(matched_pwd.expose(), "Secret#Zstd2026");

    let summary = engine.inspect(&zstd_src, Some(matched_pwd.expose())).unwrap();
    assert_eq!(summary.format, ArchiveFormat::SevenZip);
    assert!(summary.has_encrypted_headers);

    let entries = engine
        .list_entries(&zstd_src, Some(matched_pwd.expose()))
        .unwrap();
    let tree = VirtualTree::from_entries(&entries);
    assert_eq!(tree.dir_len("nested"), 1);

    let out_zstd = work.join("out_zstd");
    engine
        .extract(
            &zstd_src,
            Some(matched_pwd.expose()),
            &ExtractOptions {
                output_dir: out_zstd.to_string_lossy().into_owned(),
                threads: 4,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("7z+Zstd extraction failed");
    assert_eq!(
        std::fs::read_to_string(out_zstd.join("hello.txt")).unwrap(),
        payload_hello
    );
    assert_eq!(
        std::fs::read_to_string(out_zstd.join("nested/中文测试.txt")).unwrap(),
        payload_zh
    );

    // -------------------------------------------------------------------------
    // 2. Compress & roundtrip with Fast-LZMA2 and LZ4 (extra 7-Zip-zstd codecs)
    // -------------------------------------------------------------------------
    for (name, method) in [
        ("flzma2", CompressionMethod::FastLzma2),
        ("lz4", CompressionMethod::Lz4),
        ("lzma2", CompressionMethod::Lzma2),
    ] {
        let arc_path = work.join(format!("pack_{name}.7z"));
        engine
            .compress(
                &arc_path,
                &items,
                &CompressOptions {
                    format: ArchiveFormat::SevenZip,
                    method,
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
            .unwrap_or_else(|e| panic!("7z+{name} compression failed: {e}"));

        let out_dir = work.join(format!("out_{name}"));
        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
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
            .unwrap_or_else(|e| panic!("7z+{name} extraction failed: {e}"));

        assert_eq!(
            std::fs::read_to_string(out_dir.join("nested/中文测试.txt")).unwrap(),
            payload_zh
        );
    }

    // -------------------------------------------------------------------------
    // 3. Compress & roundtrip ZIP (Deflate + AES256 + UTF-8) + smallest-file probe
    // -------------------------------------------------------------------------
    let zip_path = work.join("secret_aes.zip");
    engine
        .compress(
            &zip_path,
            &items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                threads: 2,
                password: Some(SecretPassword::new("ZipPass#999")),
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("ZIP+AES256 compression failed");

    let zip_src = ArchiveSource::Path(zip_path.to_string_lossy().into_owned());
    let zip_entries = engine.list_entries(&zip_src, None).unwrap();
    let probe_idx = pick_fastest_probe_entry(&zip_entries);
    assert!(probe_idx.is_some());
    assert!(!engine
        .test_password(&zip_src, "bad-zip-pass", probe_idx, &cancel)
        .unwrap());
    assert!(engine
        .test_password(&zip_src, "ZipPass#999", probe_idx, &cancel)
        .unwrap());

    let out_zip = work.join("out_zip");
    engine
        .extract(
            &zip_src,
            Some("ZipPass#999"),
            &ExtractOptions {
                output_dir: out_zip.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("ZIP+AES256 extraction failed");
    assert_eq!(
        std::fs::read_to_string(out_zip.join("nested/中文测试.txt")).unwrap(),
        payload_zh
    );

    // -------------------------------------------------------------------------
    // 4. Pre-cancelled compression returns Cancelled and leaves no output file
    // -------------------------------------------------------------------------
    let cancelled_token = CancelToken::new();
    cancelled_token.cancel();
    let cancelled_arc = work.join("should_not_exist.7z");
    assert!(matches!(
        engine.compress(
            &cancelled_arc,
            &items,
            &CompressOptions::default(),
            &cancelled_token,
            &|_| {}
        ),
        Err(SealBoxError::Cancelled)
    ));
    assert!(!cancelled_arc.exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_extract_entry_to_mem_and_limit() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("extract_mem");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    let bin_payload = generate_incompressible_bytes(48 * 1024 + 137, 0x5EA1_B001);
    let txt_payload = "SealBox in-memory streaming preview — UTF-8 中文校验!\n".repeat(32);
    std::fs::write(src_dir.join("alpha.bin"), &bin_payload).unwrap();
    std::fs::write(src_dir.join("nested/readme.txt"), &txt_payload).unwrap();

    let items = collect_compress_items(&[src_dir.join("alpha.bin"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    for (ext, format, method) in [
        ("7z", ArchiveFormat::SevenZip, CompressionMethod::Lzma2),
        ("zip", ArchiveFormat::Zip, CompressionMethod::Deflate),
    ] {
        let arc_path = work.join(format!("mem_test.{ext}"));
        engine
            .compress(
                &arc_path,
                &items,
                &CompressOptions {
                    format,
                    method,
                    level: Some(3),
                    threads: 2,
                    password: None,
                    encrypt_headers: false,
                    solid: ext == "7z",
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .unwrap_or_else(|e| panic!("compress {ext} failed: {e}"));

        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
        let entries = engine.list_entries(&src, None).expect("list_entries failed");

        let bin_entry = entries
            .iter()
            .find(|e| e.path == "alpha.bin")
            .expect("missing alpha.bin entry");
        let txt_entry = entries
            .iter()
            .find(|e| e.path == "nested/readme.txt")
            .expect("missing nested/readme.txt entry");

        // Unbounded read (max_bytes = 0)
        let extracted_unbounded = engine
            .extract_entry_to_mem(&src, None, bin_entry.index, 0, &cancel)
            .expect("unbounded extract_entry_to_mem failed");
        assert_eq!(extracted_unbounded, bin_payload);

        // Exact boundary cap succeeds
        let extracted_exact = engine
            .extract_entry_to_mem(&src, None, bin_entry.index, bin_payload.len() as u64, &cancel)
            .expect("exact-cap extract_entry_to_mem failed");
        assert_eq!(extracted_exact, bin_payload);

        // UTF-8 text entry matches exactly
        let extracted_txt = engine
            .extract_entry_to_mem(&src, None, txt_entry.index, 1024 * 1024, &cancel)
            .expect("text extract_entry_to_mem failed");
        assert_eq!(extracted_txt, txt_payload.as_bytes());

        // Cap smaller by 1 byte -> LimitExceeded
        let err_one_short = engine.extract_entry_to_mem(
            &src,
            None,
            bin_entry.index,
            (bin_payload.len() - 1) as u64,
            &cancel,
        );
        assert!(
            matches!(err_one_short, Err(SealBoxError::LimitExceeded(_))),
            "expected LimitExceeded for {ext} (len-1), got {err_one_short:?}"
        );

        // Much smaller cap -> LimitExceeded
        let err_small = engine.extract_entry_to_mem(&src, None, bin_entry.index, 1024, &cancel);
        assert!(
            matches!(err_small, Err(SealBoxError::LimitExceeded(_))),
            "expected LimitExceeded for {ext} (1024), got {err_small:?}"
        );
    }

    // Encrypted ZIP (unencrypted headers -> exercises MemExtractCallback password path)
    let enc_zip = work.join("mem_secret.zip");
    engine
        .compress(
            &enc_zip,
            &items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new("MemPass#77")),
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress encrypted zip failed");
    let enc_src = ArchiveSource::Path(enc_zip.to_string_lossy().into_owned());
    let enc_entries = engine.list_entries(&enc_src, None).unwrap();
    let enc_bin = enc_entries
        .iter()
        .find(|e| e.path == "alpha.bin")
        .expect("missing alpha.bin in encrypted zip");
    assert!(matches!(
        engine.extract_entry_to_mem(&enc_src, None, enc_bin.index, 0, &cancel),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.extract_entry_to_mem(&enc_src, Some("wrong"), enc_bin.index, 0, &cancel),
        Err(SealBoxError::InvalidPassword)
    ));
    let enc_bytes = engine
        .extract_entry_to_mem(&enc_src, Some("MemPass#77"), enc_bin.index, 0, &cancel)
        .expect("encrypted extract_entry_to_mem failed");
    assert_eq!(enc_bytes, bin_payload);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_test_archive_valid_and_corrupt() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("test_archive");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload = generate_incompressible_bytes(64 * 1024, 0xC0FF_EE02);
    std::fs::write(src_dir.join("payload.bin"), &payload).unwrap();
    let items = collect_compress_items(&[src_dir.join("payload.bin")]).unwrap();
    let cancel = CancelToken::new();

    // 1. Encrypted 7z archive (encrypted headers + encrypted data)
    let enc_7z = work.join("encrypted.7z");
    engine
        .compress(
            &enc_7z,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new("VerifyPass#2026")),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("encrypted 7z compression failed");

    let enc_src = ArchiveSource::Path(enc_7z.to_string_lossy().into_owned());
    assert!(matches!(
        engine.test_archive(&enc_src, None, 2, &cancel, &|_| {}),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.test_archive(&enc_src, Some("WrongPassword!"), 2, &cancel, &|_| {}),
        Err(SealBoxError::InvalidPassword)
    ));
    engine
        .test_archive(&enc_src, Some("VerifyPass#2026"), 2, &cancel, &|_| {})
        .expect("test_archive should succeed with correct password");

    // 1b. Encrypted 7z WITHOUT encrypted headers (so Open succeeds and sb_archive_test_archive itself verifies password)
    let enc_data_7z = work.join("encrypted_data_only.7z");
    engine
        .compress(
            &enc_data_7z,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new("DataOnly#2026")),
                encrypt_headers: false,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("data-only encrypted 7z compression failed");

    let enc_data_src = ArchiveSource::Path(enc_data_7z.to_string_lossy().into_owned());
    assert!(matches!(
        engine.test_archive(&enc_data_src, None, 2, &cancel, &|_| {}),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.test_archive(&enc_data_src, Some("WrongDataPass!"), 2, &cancel, &|_| {}),
        Err(SealBoxError::InvalidPassword)
    ));
    engine
        .test_archive(&enc_data_src, Some("DataOnly#2026"), 2, &cancel, &|_| {})
        .expect("data-only encrypted 7z test_archive should succeed with correct password");

    // 2. Flip bytes inside the encrypted archive body -> test_archive must fail
    let mut enc_corrupt_bytes = std::fs::read(&enc_7z).unwrap();
    assert!(enc_corrupt_bytes.len() > 256);
    let mid = enc_corrupt_bytes.len() / 2;
    for b in &mut enc_corrupt_bytes[mid..mid + 16] {
        *b ^= 0xFF;
    }
    let enc_corrupt_path = work.join("encrypted_corrupt.7z");
    std::fs::write(&enc_corrupt_path, &enc_corrupt_bytes).unwrap();
    let enc_corrupt_src = ArchiveSource::Path(enc_corrupt_path.to_string_lossy().into_owned());
    let corrupt_enc_res =
        engine.test_archive(&enc_corrupt_src, Some("VerifyPass#2026"), 2, &cancel, &|_| {});
    assert!(
        corrupt_enc_res.is_err(),
        "expected error for corrupted encrypted 7z, got Ok"
    );

    // 3. Also test unencrypted 7z body corruption -> must report CorruptArchive / Err
    let plain_7z = work.join("plain.7z");
    engine
        .compress(
            &plain_7z,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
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
        .expect("plain 7z compression failed");

    let plain_src = ArchiveSource::Path(plain_7z.to_string_lossy().into_owned());
    engine
        .test_archive(&plain_src, None, 2, &cancel, &|_| {})
        .expect("plain 7z test_archive should pass");

    let mut plain_corrupt_bytes = std::fs::read(&plain_7z).unwrap();
    let pmid = plain_corrupt_bytes.len() / 2;
    for b in &mut plain_corrupt_bytes[pmid..pmid + 16] {
        *b ^= 0xA5;
    }
    let plain_corrupt_path = work.join("plain_corrupt.7z");
    std::fs::write(&plain_corrupt_path, &plain_corrupt_bytes).unwrap();
    let plain_corrupt_src = ArchiveSource::Path(plain_corrupt_path.to_string_lossy().into_owned());
    let corrupt_plain_res = engine.test_archive(&plain_corrupt_src, None, 2, &cancel, &|_| {});
    assert!(
        matches!(corrupt_plain_res, Err(SealBoxError::CorruptArchive(_))),
        "expected CorruptArchive for corrupted plain 7z, got {corrupt_plain_res:?}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_update_archive_add_rename_delete() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("update_archive");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let keep_content = "kept file content unchanged\n".repeat(40);
    let rename_content = "renamed file content — 中文校验\n".repeat(35);
    let delete_content = "this file will be omitted/deleted\n".repeat(25);
    let add_content = "newly added file via update_archive!\n".repeat(50);

    let keep_disk = src_dir.join("keep.txt");
    let rename_disk = src_dir.join("rename_me.txt");
    let delete_disk = src_dir.join("delete_me.txt");
    let add_disk = src_dir.join("added.txt");

    std::fs::write(&keep_disk, &keep_content).unwrap();
    std::fs::write(&rename_disk, &rename_content).unwrap();
    std::fs::write(&delete_disk, &delete_content).unwrap();
    std::fs::write(&add_disk, &add_content).unwrap();

    let initial_items = collect_compress_items(&[keep_disk, rename_disk, delete_disk]).unwrap();
    let add_meta = std::fs::metadata(&add_disk).unwrap();
    let add_mtime = add_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cancel = CancelToken::new();

    for (ext, format, method) in [
        ("7z", ArchiveFormat::SevenZip, CompressionMethod::Lzma2),
        ("zip", ArchiveFormat::Zip, CompressionMethod::Deflate),
    ] {
        let arc_path = work.join(format!("mutable.{ext}"));
        let opts = CompressOptions {
            format: format.clone(),
            method,
            level: Some(3),
            threads: 2,
            password: None,
            encrypt_headers: false,
            solid: ext == "7z",
            ..CompressOptions::default()
        };

        engine
            .compress(&arc_path, &initial_items, &opts, &cancel, &|_| {})
            .unwrap_or_else(|e| panic!("initial compress {ext} failed: {e}"));

        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
        let before_entries = engine.list_entries(&src, None).unwrap();
        assert_eq!(before_entries.len(), 3);

        let keep_idx = before_entries
            .iter()
            .find(|e| e.path == "keep.txt")
            .expect("missing keep.txt")
            .index;
        let rename_idx = before_entries
            .iter()
            .find(|e| e.path == "rename_me.txt")
            .expect("missing rename_me.txt")
            .index;
        assert!(before_entries.iter().any(|e| e.path == "delete_me.txt"));

        // Keep 1, rename 1, delete 1 (by omission), add 1 — IN-PLACE (existing == output)
        let ops = vec![
            UpdateOperation::Keep(keep_idx),
            UpdateOperation::Rename {
                old_index: rename_idx,
                new_path: "renamed/moved.txt".into(),
            },
            UpdateOperation::Add(CompressItem {
                source_path: add_disk.clone(),
                archive_path: "added.txt".into(),
                size: add_meta.len(),
                modified_unix_secs: add_mtime,
                is_dir: false,
            }),
        ];

        engine
            .update_archive(&arc_path, &arc_path, None, &ops, &opts, &cancel, &|_| {})
            .unwrap_or_else(|e| panic!("in-place update_archive {ext} failed: {e}"));

        // Reopen & verify exact entry list
        let after_entries = engine.list_entries(&src, None).unwrap();
        let mut after_paths: Vec<String> = after_entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.clone())
            .collect();
        after_paths.sort();
        assert_eq!(
            after_paths,
            vec!["added.txt", "keep.txt", "renamed/moved.txt"],
            "unexpected entries after {ext} update"
        );

        engine
            .test_archive(&src, None, 2, &cancel, &|_| {})
            .unwrap_or_else(|e| panic!("test_archive after {ext} update failed: {e}"));

        let out_dir = work.join(format!("out_{ext}"));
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
            .unwrap_or_else(|e| panic!("extract after {ext} update failed: {e}"));

        assert_eq!(
            std::fs::read_to_string(out_dir.join("keep.txt")).unwrap(),
            keep_content
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("renamed/moved.txt")).unwrap(),
            rename_content
        );
        assert_eq!(
            std::fs::read_to_string(out_dir.join("added.txt")).unwrap(),
            add_content
        );
        assert!(!out_dir.join("delete_me.txt").exists());
        assert!(!out_dir.join("rename_me.txt").exists());
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_non_bmp_unicode_filename_and_password_roundtrip() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("non_bmp_unicode");
    let non_bmp_dir = "dir_𠀀🚀";
    let non_bmp_file = "file_𠀀🚀_测试.txt";
    let expected_rel_path = format!("{non_bmp_dir}/{non_bmp_file}");
    let non_bmp_password = "Pass#𠀀🚀_密码_2026!";
    let payload = "Non-BMP UTF-8 roundtrip payload: 𠀀 🚀 CJK-Ext-B & Emoji!\n".repeat(32);

    let src_sub = work.join("src").join(non_bmp_dir);
    std::fs::create_dir_all(&src_sub).unwrap();
    std::fs::write(src_sub.join(non_bmp_file), &payload).unwrap();

    let items = collect_compress_items(&[src_sub]).expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. 7z with encrypt_headers = true and non-BMP filename + password
    let arc_7z = work.join("non_bmp_secret.7z");
    engine
        .compress(
            &arc_7z,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new(non_bmp_password)),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("7z non-BMP compress failed");

    let src_7z = ArchiveSource::Path(arc_7z.to_string_lossy().into_owned());
    assert!(matches!(
        engine.inspect(&src_7z, None),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.inspect(&src_7z, Some("Pass#wrong_𠀀")),
        Err(SealBoxError::InvalidPassword)
    ));
    let sum_7z = engine
        .inspect(&src_7z, Some(non_bmp_password))
        .expect("inspect 7z with non-BMP password");
    assert!(sum_7z.has_encrypted_headers);

    let entries_7z = engine
        .list_entries(&src_7z, Some(non_bmp_password))
        .expect("list_entries 7z with non-BMP password");
    assert!(
        entries_7z.iter().any(|e| e.path == expected_rel_path),
        "expected exact non-BMP path '{expected_rel_path}' in 7z entries: {entries_7z:?}"
    );

    engine
        .test_archive(&src_7z, Some(non_bmp_password), 2, &cancel, &|_| {})
        .expect("test_archive 7z with non-BMP password");

    let out_7z = work.join("out_7z");
    engine
        .extract(
            &src_7z,
            Some(non_bmp_password),
            &ExtractOptions {
                output_dir: out_7z.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract 7z with non-BMP password");
    assert_eq!(
        std::fs::read_to_string(out_7z.join(non_bmp_dir).join(non_bmp_file)).unwrap(),
        payload
    );

    // 2. ZIP (Deflate + AES256 + UTF-8 `cu=true`) with non-BMP UTF-8 filename roundtrip.
    // Note: upstream 7-Zip `ZipHandlerOut::UpdateItems` enforces ASCII-only passwords when
    // creating encrypted ZIPs (`IsSimpleAsciiString` -> `E_INVALIDARG`), whereas 7z natively
    // hashes UTF-16LE passwords and supports full non-BMP Unicode passwords (verified above).
    let zip_ascii_password = "ZipAesPass#2026!";
    let arc_zip = work.join("non_bmp_filename.zip");
    engine
        .compress(
            &arc_zip,
            &items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                threads: 2,
                password: Some(SecretPassword::new(zip_ascii_password)),
                encrypt_headers: false,
                solid: false,
                zip_encryption: Some("AES256".into()),
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("ZIP non-BMP filename compress failed");

    let src_zip = ArchiveSource::Path(arc_zip.to_string_lossy().into_owned());
    let entries_zip = engine
        .list_entries(&src_zip, None)
        .expect("list_entries ZIP with non-BMP filename");
    assert!(
        entries_zip.iter().any(|e| e.path == expected_rel_path),
        "expected exact non-BMP path '{expected_rel_path}' in ZIP entries: {entries_zip:?}"
    );
    assert!(matches!(
        engine.test_archive(&src_zip, None, 2, &cancel, &|_| {}),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.test_archive(&src_zip, Some("WrongZipPass"), 2, &cancel, &|_| {}),
        Err(SealBoxError::InvalidPassword)
    ));
    engine
        .test_archive(&src_zip, Some(zip_ascii_password), 2, &cancel, &|_| {})
        .expect("test_archive ZIP with non-BMP filename");

    let out_zip = work.join("out_zip");
    engine
        .extract(
            &src_zip,
            Some(zip_ascii_password),
            &ExtractOptions {
                output_dir: out_zip.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract ZIP with non-BMP filename");
    assert_eq!(
        std::fs::read_to_string(out_zip.join(non_bmp_dir).join(non_bmp_file)).unwrap(),
        payload
    );

    // Confirm ZIP creation with a non-ASCII/non-BMP password fails cleanly with SB_INVALID_ARG
    // (code 1, never SB_INTERNAL_ERROR) and leaves no partial archive on disk.
    let bad_zip = work.join("non_bmp_pwd_rejected.zip");
    let bad_zip_res = engine.compress(
        &bad_zip,
        &items,
        &CompressOptions {
            format: ArchiveFormat::Zip,
            method: CompressionMethod::Deflate,
            level: Some(5),
            threads: 2,
            password: Some(SecretPassword::new(non_bmp_password)),
            encrypt_headers: false,
            solid: false,
            zip_encryption: Some("AES256".into()),
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(
        matches!(bad_zip_res, Err(SealBoxError::Engine { code: 1, .. })),
        "ZIP creation with non-ASCII password must return SB_INVALID_ARG (code 1), got: {bad_zip_res:?}"
    );
    assert!(
        !bad_zip.exists(),
        "rejected ZIP creation must clean up any partial output archive"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_update_retains_zip_comment_and_7z_encryption() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("update_retains_meta");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload_a = "Initial entry A content — 保留原内容\n".repeat(24);
    let payload_b = "Added entry B via incremental update\n".repeat(24);
    let file_a = src_dir.join("a.txt");
    let file_b = src_dir.join("b.txt");
    std::fs::write(&file_a, &payload_a).unwrap();
    std::fs::write(&file_b, &payload_b).unwrap();

    let items_a = collect_compress_items(std::slice::from_ref(&file_a)).unwrap();
    let add_b_item = CompressItem {
        source_path: file_b.clone(),
        archive_path: "b.txt".into(),
        size: payload_b.len() as u64,
        modified_unix_secs: 1_765_000_000,
        is_dir: false,
    };
    let cancel = CancelToken::new();

    // 1. Incremental update of a commented ZIP with `comment: None` MUST retain EOCD comment
    let zip_path = work.join("commented.zip");
    let orig_comment = "SealBox ZIP EOCD Comment — 中文🚀";
    engine
        .compress(
            &zip_path,
            &items_a,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                comment: Some(orig_comment.into()),
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress commented ZIP");

    let zip_src = ArchiveSource::Path(zip_path.to_string_lossy().into_owned());
    assert_eq!(
        engine.get_comment(&zip_src, None).unwrap().as_deref(),
        Some(orig_comment)
    );
    let zip_before = engine.list_entries(&zip_src, None).unwrap();
    let zip_a_idx = zip_before
        .iter()
        .find(|e| e.path == "a.txt")
        .expect("missing a.txt in commented ZIP")
        .index;

    engine
        .update_archive(
            &zip_path,
            &zip_path,
            None,
            &[
                UpdateOperation::Keep(zip_a_idx),
                UpdateOperation::Add(add_b_item.clone()),
            ],
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                comment: None,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("update_archive on commented ZIP failed");

    assert_eq!(
        engine.get_comment(&zip_src, None).unwrap().as_deref(),
        Some(orig_comment),
        "update_archive with comment=None MUST retain existing ZIP EOCD comment"
    );
    engine
        .test_archive(&zip_src, None, 2, &cancel, &|_| {})
        .expect("test_archive after commented ZIP update");
    let out_zip = work.join("out_zip");
    engine
        .extract(
            &zip_src,
            None,
            &ExtractOptions {
                output_dir: out_zip.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract updated commented ZIP");
    assert_eq!(
        std::fs::read_to_string(out_zip.join("a.txt")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read_to_string(out_zip.join("b.txt")).unwrap(),
        payload_b
    );

    // 2. Incremental update of a header+data encrypted 7z MUST retain both header & data encryption
    let enc_7z = work.join("encrypted_he.7z");
    let he_pass = "KeepHeaderAndData#2026";
    engine
        .compress(
            &enc_7z,
            &items_a,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new(he_pass)),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress header-encrypted 7z");

    let enc_src = ArchiveSource::Path(enc_7z.to_string_lossy().into_owned());
    let enc_before = engine.list_entries(&enc_src, Some(he_pass)).unwrap();
    let enc_a_idx = enc_before
        .iter()
        .find(|e| e.path == "a.txt")
        .expect("missing a.txt in encrypted 7z")
        .index;

    // Pass password: None and encrypt_headers: false in update options to prove existing
    // encryption & header encryption are inherited rather than silently stripped.
    engine
        .update_archive(
            &enc_7z,
            &enc_7z,
            Some(he_pass),
            &[
                UpdateOperation::Keep(enc_a_idx),
                UpdateOperation::Add(add_b_item.clone()),
            ],
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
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
        .expect("update_archive on header-encrypted 7z failed");

    assert!(
        matches!(
            engine.inspect(&enc_src, None),
            Err(SealBoxError::PasswordRequired)
        ),
        "updated 7z MUST still require password (header encryption retained)"
    );
    assert!(matches!(
        engine.inspect(&enc_src, Some("WrongPass!")),
        Err(SealBoxError::InvalidPassword)
    ));
    let enc_sum = engine
        .inspect(&enc_src, Some(he_pass))
        .expect("inspect updated encrypted 7z");
    assert!(
        enc_sum.has_encrypted_headers,
        "updated 7z MUST retain has_encrypted_headers=true"
    );
    assert!(
        enc_sum.has_encrypted_entries,
        "updated 7z MUST retain has_encrypted_entries=true"
    );
    let enc_after = engine.list_entries(&enc_src, Some(he_pass)).unwrap();
    assert_eq!(enc_after.len(), 2);
    assert!(
        enc_after.iter().all(|e| e.is_encrypted),
        "both kept and newly added 7z entries MUST remain encrypted: {enc_after:?}"
    );
    engine
        .test_archive(&enc_src, Some(he_pass), 2, &cancel, &|_| {})
        .expect("test_archive updated header-encrypted 7z");

    let out_enc = work.join("out_enc_he");
    engine
        .extract(
            &enc_src,
            Some(he_pass),
            &ExtractOptions {
                output_dir: out_enc.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract updated header-encrypted 7z");
    assert_eq!(
        std::fs::read_to_string(out_enc.join("a.txt")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read_to_string(out_enc.join("b.txt")).unwrap(),
        payload_b
    );

    // 3. Also verify data-only encrypted 7z (`encrypt_headers: false`) retains data encryption
    let data_7z = work.join("encrypted_data_only.7z");
    let data_pass = "KeepDataOnly#2026";
    engine
        .compress(
            &data_7z,
            &items_a,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new(data_pass)),
                encrypt_headers: false,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress data-only encrypted 7z");

    let data_src = ArchiveSource::Path(data_7z.to_string_lossy().into_owned());
    let data_before = engine.list_entries(&data_src, None).unwrap();
    let data_a_idx = data_before
        .iter()
        .find(|e| e.path == "a.txt")
        .expect("missing a.txt in data-only 7z")
        .index;

    engine
        .update_archive(
            &data_7z,
            &data_7z,
            Some(data_pass),
            &[
                UpdateOperation::Keep(data_a_idx),
                UpdateOperation::Add(add_b_item),
            ],
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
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
        .expect("update_archive on data-only encrypted 7z failed");

    assert!(matches!(
        engine.test_archive(&data_src, None, 2, &cancel, &|_| {}),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.test_archive(&data_src, Some("WrongDataPass"), 2, &cancel, &|_| {}),
        Err(SealBoxError::InvalidPassword)
    ));
    let data_after = engine.list_entries(&data_src, None).unwrap();
    assert_eq!(data_after.len(), 2);
    assert!(
        data_after.iter().all(|e| e.is_encrypted),
        "data-only encrypted 7z update MUST encrypt both kept and added entries: {data_after:?}"
    );
    engine
        .test_archive(&data_src, Some(data_pass), 2, &cancel, &|_| {})
        .expect("test_archive updated data-only 7z with correct password");

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_zstd_ultra_level_thread_cap_explicit_threads_and_invalid_property() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("zstd_ultra_threads");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload_path = src_dir.join("sample.txt");
    let payload: Vec<u8> = b"SealBox Zstd ultra-level thread-cap regression payload 0123456789\n"
        .iter()
        .copied()
        .cycle()
        .take(64 * 1024)
        .collect();
    std::fs::write(&payload_path, &payload).unwrap();

    let items = collect_compress_items(std::slice::from_ref(&payload_path)).unwrap();
    let cancel = CancelToken::new();

    // 1. Zstd ultra level 20 with threads = 0 (exercises C++ `min(hw_threads, 4)` OOM guard).
    let ultra_auto = work.join("ultra_auto.7z");
    engine
        .compress(
            &ultra_auto,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: Some(20),
                threads: 0,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress Zstd level 20 with auto thread cap");
    let ultra_auto_src = ArchiveSource::Path(ultra_auto.to_string_lossy().into_owned());
    engine
        .test_archive(&ultra_auto_src, None, 0, &cancel, &|_| {})
        .expect("test_archive ultra_auto.7z");
    let out_auto = work.join("out_auto");
    engine
        .extract(
            &ultra_auto_src,
            None,
            &ExtractOptions {
                output_dir: out_auto.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract ultra_auto.7z");
    assert_eq!(std::fs::read(out_auto.join("sample.txt")).unwrap(), payload);

    // 2. Zstd ultra level 20 with explicit threads = 2 passthrough.
    let ultra_explicit = work.join("ultra_explicit.7z");
    engine
        .compress(
            &ultra_explicit,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: Some(20),
                threads: 2,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress Zstd level 20 with explicit threads=2");
    let ultra_exp_src = ArchiveSource::Path(ultra_explicit.to_string_lossy().into_owned());
    engine
        .test_archive(&ultra_exp_src, None, 2, &cancel, &|_| {})
        .expect("test_archive ultra_explicit.7z");
    let out_exp = work.join("out_exp");
    engine
        .extract(
            &ultra_exp_src,
            None,
            &ExtractOptions {
                output_dir: out_exp.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract ultra_explicit.7z");
    assert_eq!(std::fs::read(out_exp.join("sample.txt")).unwrap(), payload);

    // 3. Zstd ultra level 22 with threads = 0 (upper bound of ultra levels 20..=22).
    let ultra_22 = work.join("ultra_22.7z");
    engine
        .compress(
            &ultra_22,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: Some(22),
                threads: 0,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress Zstd level 22 with auto thread cap");
    let ultra_22_src = ArchiveSource::Path(ultra_22.to_string_lossy().into_owned());
    engine
        .test_archive(&ultra_22_src, None, 0, &cancel, &|_| {})
        .expect("test_archive ultra_22.7z");

    // 4. Invalid ZIP encryption property (`em=NotACipher`) triggers immediate
    // ISetProperties::SetProperties rejection -> `SealBoxError::UnsupportedFormat`, while
    // an unknown 7z codec (`0=NoSuchCodec999`) triggers UpdateItems E_INVALIDARG.
    let bad_zip_prop = work.join("invalid_prop.zip");
    let bad_zip_res = engine.compress(
        &bad_zip_prop,
        &items,
        &CompressOptions {
            format: ArchiveFormat::Zip,
            password: Some(SecretPassword::new("PropCheck#1")),
            zip_encryption: Some("NotACipher".into()),
            level: Some(5),
            threads: 1,
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(
        matches!(bad_zip_res, Err(SealBoxError::UnsupportedFormat(_))),
        "SetProperties rejection on ZIP must map to SealBoxError::UnsupportedFormat, got: {bad_zip_res:?}"
    );
    assert!(!bad_zip_prop.exists());

    let bad_7z_prop = work.join("invalid_method.7z");
    let bad_7z_res = engine.compress(
        &bad_7z_prop,
        &items,
        &CompressOptions {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Custom("NoSuchCodec999".into()),
            level: Some(5),
            threads: 1,
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(
        bad_7z_res.is_err(),
        "invalid 7z codec method must fail cleanly instead of producing a bogus archive"
    );
    assert!(!bad_7z_prop.exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_sevenzip_session_reuses_handle_and_batch_extracts_images() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("session_batch_images");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("gallery")).unwrap();

    struct ExpectedPng {
        archive_path: String,
        orig_w: u32,
        orig_h: u32,
        thumb_w: u32,
        thumb_h: u32,
        png_bytes: Vec<u8>,
        full_rgba: Vec<u8>,
        expected_uniform_rgba: Option<[u8; 4]>,
    }

    let make_uniform_png = |name: &str,
                            w: u32,
                            h: u32,
                            thumb_w: u32,
                            thumb_h: u32,
                            rgba: [u8; 4]|
     -> ExpectedPng {
        let mut img = RgbaImage::new(w, h);
        for pixel in img.pixels_mut() {
            *pixel = Rgba(rgba);
        }
        let full_rgba = img.clone().into_raw();
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .expect("encode uniform PNG");
        ExpectedPng {
            archive_path: format!("gallery/{name}"),
            orig_w: w,
            orig_h: h,
            thumb_w,
            thumb_h,
            png_bytes,
            full_rgba,
            expected_uniform_rgba: Some(rgba),
        }
    };

    let make_pattern_small_png = |name: &str, w: u32, h: u32| -> ExpectedPng {
        let mut img = RgbaImage::new(w, h);
        for y in 0..h {
            for x in 0..w {
                let r = ((x * 29 + y * 7) % 256) as u8;
                let g = ((y * 37 + 13) % 256) as u8;
                let b = (((x + y) * 19) % 256) as u8;
                let a = if (x ^ y) % 4 == 0 { 220 } else { 255 };
                img.put_pixel(x, y, Rgba([r, g, b, a]));
            }
        }
        let full_rgba = img.clone().into_raw();
        let mut png_bytes = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .expect("encode patterned PNG");
        ExpectedPng {
            archive_path: format!("gallery/{name}"),
            orig_w: w,
            orig_h: h,
            thumb_w: w,
            thumb_h: h,
            png_bytes,
            full_rgba,
            expected_uniform_rgba: None,
        }
    };

    // 5 real PNGs: 4 larger than 64x64 (tests aspect-preserving downscale) + 1 smaller patterned PNG (never upscaled)
    let expected_pngs = vec![
        make_uniform_png("01_red_wide.png", 128, 64, 64, 32, [220, 40, 40, 255]),
        make_uniform_png("02_green_sq.png", 96, 96, 64, 64, [30, 185, 65, 255]),
        make_uniform_png("03_blue_tall.png", 64, 128, 32, 64, [40, 95, 235, 255]),
        make_pattern_small_png("04_pattern_small.png", 48, 32),
        make_uniform_png("05_gold_wide.png", 160, 80, 64, 32, [245, 195, 25, 255]),
    ];

    for png in &expected_pngs {
        let disk_path = src_dir.join(&png.archive_path);
        std::fs::write(&disk_path, &png.png_bytes).unwrap();
    }

    let items = collect_compress_items(&[src_dir.join("gallery")]).unwrap();
    let cancel = CancelToken::new();
    let arc_path = work.join("solid_gallery.7z");

    engine
        .compress(
            &arc_path,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress solid 7z gallery");

    std::fs::remove_dir_all(&src_dir).unwrap();
    let before_snap = snapshot_dir_tree(&work);

    // Open ONE persistent SevenZipSession and perform all metadata & batch image reads without reopening.
    let arc_src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
    let session: SevenZipSession = engine
        .open_session(&arc_src, None)
        .expect("open_session on solid_gallery.7z");
    assert_eq!(session.source_label(), arc_src.label());
    assert_eq!(session.format_name(), "7z");

    let summary = session.summary().expect("session.summary failed");
    assert_eq!(summary.format, ArchiveFormat::SevenZip);
    assert!(summary.is_solid, "expected solid .7z archive");
    assert!(summary.entry_count >= 5);

    let entries = session.list_entries().expect("session.list_entries failed");
    let img_indices = preview::list_image_entry_indices(&entries);
    assert_eq!(img_indices.len(), 5, "expected exactly 5 PNG entries");

    let by_index: BTreeMap<u32, &ExpectedPng> = img_indices
        .iter()
        .map(|&idx| {
            let entry = entries
                .iter()
                .find(|e| e.index == idx)
                .expect("missing entry for index");
            let expected = expected_pngs
                .iter()
                .find(|p| p.archive_path == entry.path)
                .unwrap_or_else(|| panic!("unexpected image path: {}", entry.path));
            (idx, expected)
        })
        .collect();
    assert_eq!(by_index.len(), 5);

    // Deliberately pass reversed + duplicated indices to verify ascending sort & dedup locality.
    let mut requested: Vec<u32> = img_indices.iter().rev().copied().collect();
    requested.push(img_indices[0]);
    requested.push(img_indices[2]);

    let limits = PreviewLimits::default();
    let batch = session
        .extract_entries_to_mem_batch(&requested, limits.max_image_compressed_bytes, &cancel)
        .expect("extract_entries_to_mem_batch failed");
    assert_eq!(
        batch.len(),
        5,
        "batch must deduplicate duplicate indices and return all 5 PNGs"
    );

    let returned_indices: Vec<u32> = batch.iter().map(|(idx, _)| *idx).collect();
    assert_eq!(
        returned_indices, img_indices,
        "batch must return entries in ascending index order for solid-archive locality"
    );

    for (idx, bytes_res) in batch {
        let raw_png = bytes_res.unwrap_or_else(|e| panic!("entry {idx} batch extract failed: {e}"));
        let expected = by_index[&idx];
        assert_eq!(
            raw_png, expected.png_bytes,
            "raw PNG bytes mismatch for {}",
            expected.archive_path
        );

        let full = preview::decode_image_from_bytes(&raw_png, &limits)
            .expect("decode_image_from_bytes failed");
        assert_eq!(full.format_name, "PNG");
        assert_eq!(full.width, expected.orig_w);
        assert_eq!(full.height, expected.orig_h);
        assert_eq!(full.rgba8, expected.full_rgba);

        let thumb = preview::decode_thumbnail_from_bytes(&raw_png, 64, 64, &limits)
            .expect("decode_thumbnail_from_bytes failed");
        assert_eq!(thumb.format_name, "PNG");
        assert_eq!(thumb.original_width, expected.orig_w);
        assert_eq!(thumb.original_height, expected.orig_h);
        assert_eq!(thumb.width, expected.thumb_w);
        assert_eq!(thumb.height, expected.thumb_h);
        assert_eq!(
            thumb.rgba8.len(),
            (expected.thumb_w * expected.thumb_h * 4) as usize
        );

        if let Some(rgba) = expected.expected_uniform_rgba {
            for (px_i, px) in thumb.rgba8.chunks_exact(4).enumerate() {
                assert_eq!(
                    px, &rgba,
                    "thumbnail pixel {px_i} mismatch for {}",
                    expected.archive_path
                );
            }
        } else {
            assert_eq!(
                thumb.rgba8, expected.full_rgba,
                "unscaled patterned PNG thumbnail must match source pixels identically"
            );
        }
    }

    // Reuse the SAME open session to verify per-entry byte-cap isolation without reopening:
    // choose a cap larger than uniform PNGs but smaller than the patterned PNG.
    let min_png_len = expected_pngs
        .iter()
        .map(|p| p.png_bytes.len() as u64)
        .min()
        .unwrap();
    let max_png_len = expected_pngs
        .iter()
        .map(|p| p.png_bytes.len() as u64)
        .max()
        .unwrap();
    assert!(
        min_png_len + 64 < max_png_len,
        "expected size spread between uniform ({min_png_len}) and patterned ({max_png_len}) PNGs"
    );
    let partial_cap = min_png_len + 64;
    let capped_batch = session
        .extract_entries_to_mem_batch(&img_indices, partial_cap, &cancel)
        .expect("per-entry LimitExceeded must not abort batch");
    assert_eq!(capped_batch.len(), 5);
    let mut ok_count = 0usize;
    let mut limit_err_count = 0usize;
    for (idx, res) in capped_batch {
        let expected_len = by_index[&idx].png_bytes.len() as u64;
        if expected_len <= partial_cap {
            assert_eq!(res.expect("small PNG must fit cap").len() as u64, expected_len);
            ok_count += 1;
        } else {
            assert!(
                matches!(res, Err(SealBoxError::LimitExceeded(_))),
                "oversized PNG (idx={idx}, len={expected_len}) must fail with LimitExceeded, got {res:?}"
            );
            limit_err_count += 1;
        }
    }
    assert!(ok_count >= 1 && limit_err_count >= 1);

    // Zero disk writes throughout the entire session lifecycle.
    assert_eq!(
        snapshot_dir_tree(&work),
        before_snap,
        "SevenZipSession in-memory operations must leave zero temporary files in work dir"
    );

    drop(session);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_legacy_zip_code_page_gbk_and_shift_jis() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("legacy_zip_cp");
    let cancel = CancelToken::new();

    // 1. GBK (CP936) legacy ZIP
    let gbk_name = "中文测试.txt";
    let (gbk_raw, _, gbk_unmappable) = encoding_rs::GBK.encode(gbk_name);
    assert!(!gbk_unmappable);
    let gbk_payload = b"GBK legacy zip payload content";
    let gbk_zip = work.join("legacy_gbk.zip");
    std::fs::write(&gbk_zip, build_raw_store_zip(&gbk_raw, gbk_payload)).unwrap();

    let gbk_src = ArchiveSource::Path(gbk_zip.to_string_lossy().into_owned());
    let gbk_open = OpenOptions {
        password: None,
        code_page: Some(936),
    };
    let gbk_entries = engine
        .list_entries_with_options(&gbk_src, &gbk_open)
        .expect("list GBK zip with code_page=936 failed");
    assert_eq!(gbk_entries.len(), 1);
    assert_eq!(gbk_entries[0].path, gbk_name);

    let out_gbk = work.join("out_gbk");
    engine
        .extract_with_options(
            &gbk_src,
            &gbk_open,
            &ExtractOptions {
                output_dir: out_gbk.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract GBK zip with code_page=936 failed");
    assert_eq!(std::fs::read(out_gbk.join(gbk_name)).unwrap(), gbk_payload);

    // 2. Shift-JIS (CP932) legacy ZIP
    let sjis_name = "テスト.txt";
    let (sjis_raw, _, sjis_unmappable) = encoding_rs::SHIFT_JIS.encode(sjis_name);
    assert!(!sjis_unmappable);
    let sjis_payload = b"Shift-JIS legacy zip payload content";
    let sjis_zip = work.join("legacy_sjis.zip");
    std::fs::write(&sjis_zip, build_raw_store_zip(&sjis_raw, sjis_payload)).unwrap();

    let sjis_src = ArchiveSource::Path(sjis_zip.to_string_lossy().into_owned());
    let sjis_open = OpenOptions {
        password: None,
        code_page: Some(932),
    };
    let sjis_entries = engine
        .list_entries_with_options(&sjis_src, &sjis_open)
        .expect("list Shift-JIS zip with code_page=932 failed");
    assert_eq!(sjis_entries.len(), 1);
    assert_eq!(sjis_entries[0].path, sjis_name);

    let out_sjis = work.join("out_sjis");
    engine
        .extract_with_options(
            &sjis_src,
            &sjis_open,
            &ExtractOptions {
                output_dir: out_sjis.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract Shift-JIS zip with code_page=932 failed");
    assert_eq!(std::fs::read(out_sjis.join(sjis_name)).unwrap(), sjis_payload);

    let _ = std::fs::remove_dir_all(&work);
}
