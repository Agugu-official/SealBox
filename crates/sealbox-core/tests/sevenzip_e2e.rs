#![cfg(all(feature = "native-7z", target_os = "windows"))]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressItem, CompressOptions, CompressionMethod,
        ConflictPolicy, ExtractOptions, OpenOptions, UpdateOperation, collect_compress_items,
    },
    batch::{BatchExtractOptions, extract_batch},
    classifier::{Compressibility, classify_file, partition_for_high_speed},
    diff::{
        ArchiveDiffOptions, DiffStatus, TextDiffOptions, diff_archive_entry_text, diff_archives,
        extract_changed_entries,
    },
    encoding::CodepageId,
    engine::{ArchiveEngine, ArchiveSource, detect_single_inner_tar, is_nested_archive_entry},
    filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered},
    grep::{GrepOptions, GrepPattern, grep_archive},
    hash::{self, HashAlgorithm, ManifestVerifyStatus},
    keyfile,
    nested::{extract_transparent, inspect_and_list_transparent},
    par2::{self, Par2CreateOptions, Par2FileStatus, Par2VolumeScheme},
    password::{PasswordVault, RankingContext, SecretPassword},
    preview::{self, PreviewContent, PreviewLimits},
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    recovery::{RecoveryConfig, RecoveryStrategy, run_password_recovery},
    repair,
    reproducible::{PrivacyPackOptions, compress_reproducible},
    security::{ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk},
    sevenzip::{SevenZipEngine, SevenZipSession},
    sfx::{self, SfxFlavor},
    smart_extract::{SmartExtractMode, SmartExtractPolicy, plan_smart_extract},
    tree::VirtualTree,
    vault::SqlitePasswordVault,
};

fn workspace_native_dir() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.join("../../build/native/win-x64")
}

fn workspace_native_dll() -> PathBuf {
    workspace_native_dir().join("7z.dll")
}

fn workspace_native_sfx_stub(flavor: SfxFlavor) -> PathBuf {
    workspace_native_dir().join(flavor.stub_filename())
}

fn load_native_engine() -> Option<SevenZipEngine> {
    let dll = workspace_native_dll();
    if !dll.is_file() {
        eprintln!(
            "Skipping E2E native test: run scripts/build-7z.ps1 first (missing {})",
            dll.display()
        );
        return None;
    }
    Some(SevenZipEngine::load(&dll).expect("failed to load native 7z.dll"))
}

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sealbox_e2e_{}_{}_{}_{}",
        prefix,
        std::process::id(),
        seq,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic splitmix64 PRNG producing high-entropy incompressible bytes.
fn generate_incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn snapshot_dir_tree(root: &Path) -> BTreeMap<PathBuf, u64> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, u64>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                out.insert(rel, 0);
                walk(base, &path, out);
            } else {
                out.insert(rel, meta.len());
            }
        }
    }

    let mut snap = BTreeMap::new();
    walk(root, root, &mut snap);
    snap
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
fn e2e_repair_damaged_zip_and_reopen_with_7z() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("repair_zip");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    let report_txt = "Quarterly salvage report — UTF-8 内容完整恢复校验\n".repeat(48);
    let nested_bin = generate_incompressible_bytes(12 * 1024 + 55, 0x2190_CAFE);
    std::fs::write(src_dir.join("report.txt"), &report_txt).unwrap();
    std::fs::write(src_dir.join("nested/data.bin"), &nested_bin).unwrap();

    let items = collect_compress_items(&[src_dir.join("report.txt"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. Create a real Stored ZIP via SevenZipEngine
    let orig_zip = work.join("original_stored.zip");
    engine
        .compress(
            &orig_zip,
            &items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Store,
                level: Some(0),
                threads: 2,
                password: None,
                encrypt_headers: false,
                solid: false,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("Stored ZIP compression failed");

    // 2. Truncate the Central Directory + EOCD to simulate a damaged/cut-off ZIP
    let orig_bytes = std::fs::read(&orig_zip).unwrap();
    let cd_sig = repair::CDH_SIG.to_le_bytes();
    let cd_offset = orig_bytes
        .windows(4)
        .position(|w| w == cd_sig)
        .expect("expected Central Directory signature PK\\x01\\x02 in original ZIP");
    assert!(cd_offset > 30);

    let damaged_zip = work.join("damaged_no_cd.zip");
    std::fs::write(&damaged_zip, &orig_bytes[..cd_offset]).unwrap();

    // Confirm the truncated ZIP fails real 7z.dll integrity check before repair
    let damaged_src = ArchiveSource::Path(damaged_zip.to_string_lossy().into_owned());
    let pre_repair_test = engine.test_archive(&damaged_src, None, 2, &cancel, &|_| {});
    assert!(
        matches!(pre_repair_test, Err(SealBoxError::CorruptArchive(_))),
        "expected CorruptArchive for truncated ZIP before repair, got {pre_repair_test:?}"
    );

    // 3. Repair using pure-Rust repair::repair_zip
    let repaired_zip = work.join("repaired.zip");
    let report =
        repair::repair_zip(&damaged_zip, &repaired_zip).expect("repair::repair_zip failed");
    assert!(
        !report.had_valid_eocd,
        "truncated ZIP must not have a valid EOCD"
    );
    assert!(
        report.entries_recovered >= 2,
        "expected >=2 recovered entries, got {report:?}"
    );
    assert!(
        report.recovered_names.iter().any(|n| n == "report.txt"),
        "missing report.txt in recovered_names: {:?}",
        report.recovered_names
    );
    assert!(
        report
            .recovered_names
            .iter()
            .any(|n| n == "nested/data.bin"),
        "missing nested/data.bin in recovered_names: {:?}",
        report.recovered_names
    );

    // 4. Open repaired ZIP with REAL SevenZipEngine, verify integrity, and extract cleanly
    let repaired_src = ArchiveSource::Path(repaired_zip.to_string_lossy().into_owned());
    let summary = engine
        .inspect(&repaired_src, None)
        .expect("SevenZipEngine failed to inspect repaired ZIP");
    assert_eq!(summary.format, ArchiveFormat::Zip);

    engine
        .test_archive(&repaired_src, None, 2, &cancel, &|_| {})
        .expect("SevenZipEngine test_archive failed on repaired ZIP");

    let out_dir = work.join("repaired_out");
    engine
        .extract(
            &repaired_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("SevenZipEngine extract failed on repaired ZIP");

    assert_eq!(
        std::fs::read_to_string(out_dir.join("report.txt")).unwrap(),
        report_txt
    );
    assert_eq!(
        std::fs::read(out_dir.join("nested/data.bin")).unwrap(),
        nested_bin
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_par2_corrupt_7z_and_repair_reopen() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("par2_corrupt_7z");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    let bin_payload = generate_incompressible_bytes(128 * 1024 + 313, 0x5EA1_2001);
    let txt_payload = "SealBox Wave 2 PAR2 Reed-Solomon archive protection — 中文完整性校验\n".repeat(64);
    std::fs::write(src_dir.join("payload.bin"), &bin_payload).unwrap();
    std::fs::write(src_dir.join("nested/report.txt"), &txt_payload).unwrap();

    let items = collect_compress_items(&[src_dir.join("payload.bin"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. Create a real .7z archive via SevenZipEngine
    let archive_path = work.join("protected.7z");
    engine
        .compress(
            &archive_path,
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
        .expect("7z compression failed");

    let archive_src = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
    engine
        .test_archive(&archive_src, None, 2, &cancel, &|_| {})
        .expect("initial 7z test_archive should pass");

    let orig_7z_bytes = std::fs::read(&archive_path).unwrap();
    assert!(orig_7z_bytes.len() > 64 * 1024);

    // 2. Create a .par2 recovery set with 20% redundancy
    let par2_index = work.join("protected.7z.par2");
    let par2_report = par2::create_par2_set(
        std::slice::from_ref(&archive_path),
        &par2_index,
        &Par2CreateOptions {
            redundancy_percent: 20,
            slice_size: None,
            volume_scheme: Par2VolumeScheme::ExponentialVolumes,
            threads: 2,
        },
        &cancel,
    )
    .expect("create_par2_set failed");

    assert!(par2_report.index_path.is_file());
    assert!(!par2_report.volume_paths.is_empty());
    assert!(
        par2_report.total_input_slices >= 10,
        "expected >=10 slices for ~128 KiB archive, got {}",
        par2_report.total_input_slices
    );
    assert!(
        par2_report.recovery_slices_created >= 2,
        "expected >=2 recovery slices at 20% redundancy, got {}",
        par2_report.recovery_slices_created
    );

    let intact_verify = par2::verify_par2_set(&par2_index, &cancel).expect("initial verify failed");
    assert!(intact_verify.all_intact);
    assert!(intact_verify.repairable);
    assert_eq!(intact_verify.missing_slices, 0);

    // 3. Corrupt multiple bytes in two distinct slices of the .7z file
    let slice_size = par2_report.slice_size as usize;
    let slice_a = 1usize;
    let slice_b = (par2_report.total_input_slices / 2).max(2);
    assert!(slice_a < slice_b && slice_b < par2_report.total_input_slices);

    let mut corrupted = orig_7z_bytes.clone();
    let off_a = slice_a * slice_size + 8.min(slice_size / 4);
    let end_a = (off_a + 16).min((slice_a + 1) * slice_size).min(corrupted.len());
    let off_b = slice_b * slice_size + 8.min(slice_size / 4);
    let end_b = (off_b + 16).min((slice_b + 1) * slice_size).min(corrupted.len());
    assert!(off_a < end_a && off_b < end_b && end_a <= slice_b * slice_size);

    for b in &mut corrupted[off_a..end_a] {
        *b ^= 0xFF;
    }
    for b in &mut corrupted[off_b..end_b] {
        *b ^= 0xA5;
    }
    std::fs::write(&archive_path, &corrupted).unwrap();

    // 4. Verify SevenZipEngine::test_archive FAILS on the corrupted .7z
    let corrupt_test = engine.test_archive(&archive_src, None, 2, &cancel, &|_| {});
    assert!(
        corrupt_test.is_err(),
        "expected SevenZipEngine::test_archive to fail on corrupted .7z, got Ok"
    );

    // Confirm PAR2 sees exactly 2 damaged slices and marks set repairable
    let damaged_verify =
        par2::verify_par2_set(&par2_index, &cancel).expect("verify on corrupted 7z failed");
    assert!(!damaged_verify.all_intact);
    assert!(damaged_verify.repairable);
    assert_eq!(damaged_verify.missing_slices, 2);
    assert_eq!(damaged_verify.files.len(), 1);
    assert_eq!(damaged_verify.files[0].0, "protected.7z");
    assert_eq!(
        damaged_verify.files[0].1,
        Par2FileStatus::Damaged {
            valid_slices: par2_report.total_input_slices - 2,
            total_slices: par2_report.total_input_slices,
        }
    );

    // 5. Run par2::repair_par2_set and verify byte-for-byte restoration
    let repair_report = par2::repair_par2_set(&par2_index, &cancel).expect("repair_par2_set failed");
    assert!(repair_report.verified_after_repair);
    assert_eq!(repair_report.slices_reconstructed, 2);
    assert_eq!(repair_report.repaired_files, vec!["protected.7z"]);
    assert_eq!(
        std::fs::read(&archive_path).unwrap(),
        orig_7z_bytes,
        "repaired .7z must match original bytes identically"
    );

    // 6. Verify SevenZipEngine::test_archive and full extraction PASS byte-for-byte
    engine
        .test_archive(&archive_src, None, 2, &cancel, &|_| {})
        .expect("test_archive should pass after PAR2 repair");

    let out_dir = work.join("extracted");
    engine
        .extract(
            &archive_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("full extraction should pass after PAR2 repair");

    assert_eq!(std::fs::read(out_dir.join("payload.bin")).unwrap(), bin_payload);
    assert_eq!(
        std::fs::read_to_string(out_dir.join("nested/report.txt")).unwrap(),
        txt_payload
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_par2_multivolume_missing_volume_rebuild() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("par2_multivolume_rebuild");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    // ~280 KB incompressible payload split at 100 KB -> exactly 3 volumes:
    // .001 (100 KB), .002 (100 KB, ~35.6% of total), .003 (~80 KB).
    // 45% PAR2 redundancy comfortably exceeds .002's share so full volume deletion is repairable.
    let big_payload = generate_incompressible_bytes(280_000, 0x5EA1_2002);
    let manifest_txt = "Split 3-volume PAR2 missing-volume rebuild check — 中文验证\n".repeat(24);
    std::fs::write(src_dir.join("dataset_280k.bin"), &big_payload).unwrap();
    std::fs::write(src_dir.join("nested/manifest.txt"), &manifest_txt).unwrap();

    let items = collect_compress_items(&[src_dir.join("dataset_280k.bin"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. Create a split 3-volume .7z.001/.002/.003 via SevenZipEngine
    let base_archive = work.join("split_par2.7z");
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

    let vol1 = work.join("split_par2.7z.001");
    let vol2 = work.join("split_par2.7z.002");
    let vol3 = work.join("split_par2.7z.003");
    let vol4 = work.join("split_par2.7z.004");
    assert!(vol1.is_file(), "expected .001 at {}", vol1.display());
    assert!(vol2.is_file(), "expected .002 at {}", vol2.display());
    assert!(vol3.is_file(), "expected .003 at {}", vol3.display());
    assert!(!vol4.exists(), "expected exactly 3 volumes, but .004 exists");
    assert_eq!(std::fs::metadata(&vol1).unwrap().len(), 100_000);
    assert_eq!(std::fs::metadata(&vol2).unwrap().len(), 100_000);
    assert!(std::fs::metadata(&vol3).unwrap().len() > 50_000);

    let orig_vol2_bytes = std::fs::read(&vol2).unwrap();

    // 2. Generate .par2 set (45% redundancy) protecting all 3 volumes
    let par2_index = work.join("split_par2.7z.par2");
    let create_report = par2::create_par2_set(
        &[vol1.clone(), vol2.clone(), vol3.clone()],
        &par2_index,
        &Par2CreateOptions {
            redundancy_percent: 45,
            slice_size: None,
            volume_scheme: Par2VolumeScheme::ExponentialVolumes,
            threads: 2,
        },
        &cancel,
    )
    .expect("create_par2_set for multi-volume archive failed");
    assert!(create_report.index_path.is_file());
    assert!(!create_report.volume_paths.is_empty());

    // 3. DELETE .7z.002 completely from disk
    std::fs::remove_file(&vol2).expect("failed to delete .7z.002");
    assert!(!vol2.exists());

    // Confirm real SevenZipEngine cannot open the inner .7z archive while .002 is absent
    // (7-Zip may fall back to the outer raw "Split" container, never a valid inner SevenZip archive)
    let vol1_src = ArchiveSource::Path(vol1.to_string_lossy().into_owned());
    let pre_repair_inspect = engine.inspect(&vol1_src, None);
    assert!(
        !matches!(pre_repair_inspect, Ok(ref s) if s.format == ArchiveFormat::SevenZip),
        "expected .7z.001 not to open as ArchiveFormat::SevenZip while .7z.002 is missing, got {pre_repair_inspect:?}"
    );

    // 4. Run par2::verify_par2_set and assert missing & repairable
    let verify_report =
        par2::verify_par2_set(&par2_index, &cancel).expect("verify_par2_set failed");
    assert!(!verify_report.all_intact);
    assert!(
        verify_report.repairable,
        "expected missing .002 to be repairable with 45% redundancy: {verify_report:?}"
    );
    assert!(verify_report.missing_slices > 0);
    assert!(verify_report.available_recovery_slices >= verify_report.missing_slices);

    let mut status_by_name: BTreeMap<String, Par2FileStatus> =
        verify_report.files.into_iter().collect();
    assert_eq!(
        status_by_name.remove("split_par2.7z.001"),
        Some(Par2FileStatus::Intact)
    );
    assert_eq!(
        status_by_name.remove("split_par2.7z.003"),
        Some(Par2FileStatus::Intact)
    );
    assert_eq!(
        status_by_name.remove("split_par2.7z.002"),
        Some(Par2FileStatus::Missing {
            total_slices: verify_report.missing_slices,
        })
    );
    assert!(status_by_name.is_empty());

    // 5. Run par2::repair_par2_set to reconstruct .7z.002 from scratch
    let repair_report =
        par2::repair_par2_set(&par2_index, &cancel).expect("repair_par2_set failed");
    assert!(repair_report.verified_after_repair);
    assert_eq!(repair_report.slices_reconstructed, verify_report.missing_slices);
    assert_eq!(repair_report.repaired_files, vec!["split_par2.7z.002"]);
    assert!(vol2.is_file(), "rebuilt .7z.002 should exist on disk");
    assert_eq!(
        std::fs::read(&vol2).unwrap(),
        orig_vol2_bytes,
        "rebuilt .7z.002 must match deleted volume byte-for-byte"
    );

    // 6. Open .7z.001 via REAL SevenZipEngine and extract all files identically
    let summary = engine
        .inspect(&vol1_src, None)
        .expect("inspect .001 after PAR2 rebuild failed");
    assert_eq!(summary.format, ArchiveFormat::SevenZip);

    engine
        .test_archive(&vol1_src, None, 2, &cancel, &|_| {})
        .expect("test_archive .001 after PAR2 rebuild failed");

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
        .expect("extract .001 after PAR2 rebuild failed");

    assert_eq!(
        std::fs::read(out_dir.join("dataset_280k.bin")).unwrap(),
        big_payload
    );
    assert_eq!(
        std::fs::read_to_string(out_dir.join("nested/manifest.txt")).unwrap(),
        manifest_txt
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_2fa_keyfile_encrypt_and_extract() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("2fa_keyfile");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let secret_doc = "Confidential 2FA keyfile-encrypted payload — 机密文档校验\n".repeat(48);
    let secret_bin = generate_incompressible_bytes(32 * 1024 + 77, 0x5EA1_2003);
    std::fs::write(src_dir.join("secret.txt"), &secret_doc).unwrap();
    std::fs::write(src_dir.join("keys.bin"), &secret_bin).unwrap();

    let items = collect_compress_items(&[src_dir.join("secret.txt"), src_dir.join("keys.bin")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. Generate primary and decoy random keyfiles via keyfile::generate_keyfile
    let primary_kf = work.join("primary.key");
    let wrong_kf = work.join("wrong.key");
    let primary_fp = keyfile::generate_keyfile(&primary_kf, keyfile::DEFAULT_KEYFILE_BYTES)
        .expect("generate_keyfile primary failed");
    let wrong_fp = keyfile::generate_keyfile(&wrong_kf, 64).expect("generate_keyfile wrong failed");
    assert_eq!(primary_fp.len(), 64);
    assert_ne!(primary_fp, wrong_fp);

    // 2. Derive deterministic 2FA password from user password + primary keyfile
    let user_pw = SecretPassword::new("SealBox#UserPass-2026!");
    let derived = keyfile::derive_2fa_password(Some(&user_pw), &primary_kf)
        .expect("derive_2fa_password failed");
    assert_eq!(derived.keyfile_fingerprint(), primary_fp);
    assert_eq!(derived.scheme(), keyfile::KEYFILE_SCHEME_V1);
    assert_eq!(derived.derived_password().expose().len(), 64);

    // 3. Encrypt a real .7z archive with header encryption (-mhe=on)
    let enc_archive = work.join("vault_2fa.7z");
    {
        let opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Zstd,
            level: Some(3),
            threads: 2,
            password: Some(derived.derived_password().clone()),
            encrypt_headers: true,
            solid: true,
            ..CompressOptions::default()
        };
        engine
            .compress(&enc_archive, &items, &opts, &cancel, &|_| {})
            .expect("2FA encrypted 7z compression failed");
    }

    let enc_src = ArchiveSource::Path(enc_archive.to_string_lossy().into_owned());

    // 4. Verify missing password, raw user password, wrong keyfile, keyfile-only, and wrong password all FAIL
    assert!(matches!(
        engine.inspect(&enc_src, None),
        Err(SealBoxError::PasswordRequired)
    ));

    // Raw user password alone MUST fail
    assert!(matches!(
        engine.inspect(&enc_src, Some(user_pw.expose())),
        Err(SealBoxError::InvalidPassword)
    ));
    assert!(matches!(
        engine.test_archive(&enc_src, Some(user_pw.expose()), 2, &cancel, &|_| {}),
        Err(SealBoxError::InvalidPassword)
    ));

    // Correct user password + wrong keyfile MUST fail
    let wrong_kf_derived = keyfile::derive_2fa_password(Some(&user_pw), &wrong_kf)
        .expect("derive_2fa_password with wrong keyfile failed");
    assert!(matches!(
        engine.inspect(&enc_src, Some(wrong_kf_derived.derived_password().expose())),
        Err(SealBoxError::InvalidPassword)
    ));
    assert!(matches!(
        engine.test_archive(
            &enc_src,
            Some(wrong_kf_derived.derived_password().expose()),
            2,
            &cancel,
            &|_| {}
        ),
        Err(SealBoxError::InvalidPassword)
    ));

    // Primary keyfile alone (missing user password) MUST fail
    let kf_only_derived =
        keyfile::derive_2fa_password(None, &primary_kf).expect("keyfile-only derivation failed");
    assert!(matches!(
        engine.inspect(&enc_src, Some(kf_only_derived.derived_password().expose())),
        Err(SealBoxError::InvalidPassword)
    ));

    // Wrong user password + primary keyfile MUST fail
    let wrong_pw = SecretPassword::new("WrongUserPass-2026!");
    let wrong_pw_derived = keyfile::derive_2fa_password(Some(&wrong_pw), &primary_kf)
        .expect("wrong password derivation failed");
    assert!(matches!(
        engine.inspect(&enc_src, Some(wrong_pw_derived.derived_password().expose())),
        Err(SealBoxError::InvalidPassword)
    ));

    // 5. Re-derive with correct password + primary keyfile and verify inspect + test + extract SUCCEED
    let unlock_derived = keyfile::derive_2fa_password(Some(&user_pw), &primary_kf)
        .expect("re-deriving 2FA password failed");
    let unlock_secret = unlock_derived.derived_password();

    let summary = engine
        .inspect(&enc_src, Some(unlock_secret.expose()))
        .expect("inspect should succeed with correct 2FA password + keyfile");
    assert_eq!(summary.format, ArchiveFormat::SevenZip);
    assert!(summary.has_encrypted_headers);
    assert_eq!(summary.entry_count, 2);

    engine
        .test_archive(&enc_src, Some(unlock_secret.expose()), 2, &cancel, &|_| {})
        .expect("test_archive should succeed with correct 2FA password + keyfile");

    let out_dir = work.join("extracted");
    engine
        .extract(
            &enc_src,
            Some(unlock_secret.expose()),
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract should succeed with correct 2FA password + keyfile");

    assert_eq!(
        std::fs::read_to_string(out_dir.join("secret.txt")).unwrap(),
        secret_doc
    );
    assert_eq!(std::fs::read(out_dir.join("keys.bin")).unwrap(), secret_bin);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_in_archive_image_and_text_preview() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("in_archive_preview");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("gallery")).unwrap();
    std::fs::create_dir_all(src_dir.join("docs")).unwrap();

    // 1. Build a real valid 120x80 RGBA PNG image with deterministic pixels
    const IMG_W: u32 = 120;
    const IMG_H: u32 = 80;
    let mut img = RgbaImage::new(IMG_W, IMG_H);
    for y in 0..IMG_H {
        for x in 0..IMG_W {
            let r = ((x * 19 + y * 3) % 256) as u8;
            let g = ((y * 23 + 11) % 256) as u8;
            let b = (((x + y) * 13) % 256) as u8;
            let a = if (x + y) % 5 == 0 { 200 } else { 255 };
            img.put_pixel(x, y, Rgba([r, g, b, a]));
        }
    }
    let expected_rgba = img.clone().into_raw();
    let mut png_bytes = Vec::new();
    DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .expect("encode valid PNG image");
    assert!(png_bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

    let text_payload = "SealBox Quick Look In-Archive Preview\n\
        Line 2: Pure in-memory streaming via SevenZipEngine::extract_entry_to_mem\n\
        Line 3: 中文 UTF-8 预览测试 — 零磁盘落盘验证!\n\
        Line 4: Ready for Slint Desktop & Android UniFFI.\n";

    std::fs::write(src_dir.join("gallery/artwork.png"), &png_bytes).unwrap();
    std::fs::write(src_dir.join("docs/notes.txt"), text_payload).unwrap();

    let items = collect_compress_items(&[src_dir.join("gallery"), src_dir.join("docs")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 2. Compress into a real .7z archive, then remove source files before previewing
    let arc_path = work.join("preview_pack.7z");
    engine
        .compress(
            &arc_path,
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
        .expect("compress preview archive failed");

    std::fs::remove_dir_all(&src_dir).unwrap();
    let before_snap = snapshot_dir_tree(&work);

    let arc_src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
    let entries = engine
        .list_entries(&arc_src, None)
        .expect("list_entries failed");

    let png_entry = entries
        .iter()
        .find(|e| e.path == "gallery/artwork.png")
        .expect("missing gallery/artwork.png entry");
    let txt_entry = entries
        .iter()
        .find(|e| e.path == "docs/notes.txt")
        .expect("missing docs/notes.txt entry");
    assert_eq!(
        preview::list_image_entry_indices(&entries),
        vec![png_entry.index]
    );

    let limits = PreviewLimits::default();

    // 3. Image preview via preview_archive_entry -> verify exact dimensions & RGBA pixels
    let img_preview = preview::preview_archive_entry(
        &engine,
        &arc_src,
        None,
        png_entry,
        CodepageId::Auto,
        false,
        &limits,
        &cancel,
    )
    .expect("in-archive PNG preview failed");

    match img_preview {
        PreviewContent::Image(decoded) => {
            assert_eq!(decoded.format_name, "PNG");
            assert_eq!(decoded.width, IMG_W);
            assert_eq!(decoded.height, IMG_H);
            assert_eq!(decoded.original_width, IMG_W);
            assert_eq!(decoded.original_height, IMG_H);
            assert_eq!(decoded.rgba8.len(), (IMG_W * IMG_H * 4) as usize);
            assert_eq!(
                decoded.rgba8, expected_rgba,
                "lossless PNG RGBA pixels decoded from .7z must match source identically"
            );
        }
        other => panic!("expected PreviewContent::Image, got {other:?}"),
    }

    // 4. Thumbnail downscale from in-memory extracted PNG bytes (fit inside 40x40)
    let raw_png_mem = engine
        .extract_entry_to_mem(
            &arc_src,
            None,
            png_entry.index,
            limits.max_image_compressed_bytes,
            &cancel,
        )
        .expect("extract_entry_to_mem for PNG failed");
    assert_eq!(raw_png_mem, png_bytes);

    let thumb = preview::decode_thumbnail_from_bytes(&raw_png_mem, 40, 40, &limits)
        .expect("decode_thumbnail_from_bytes failed");
    assert_eq!(thumb.format_name, "PNG");
    assert_eq!(thumb.original_width, IMG_W);
    assert_eq!(thumb.original_height, IMG_H);
    assert_eq!(thumb.width, 40);
    assert!(
        (26..=27).contains(&thumb.height),
        "expected 3:2 aspect-ratio thumbnail height ~27 for 120x80 -> 40x?, got {}",
        thumb.height
    );
    assert_eq!(thumb.rgba8.len(), (thumb.width * thumb.height * 4) as usize);

    // 5. UTF-8 text preview via preview_archive_entry
    let txt_preview = preview::preview_archive_entry(
        &engine,
        &arc_src,
        None,
        txt_entry,
        CodepageId::Auto,
        false,
        &limits,
        &cancel,
    )
    .expect("in-archive text preview failed");

    match txt_preview {
        PreviewContent::Text(txt) => {
            assert_eq!(txt.content, text_payload);
            assert_eq!(txt.encoding_used, "UTF-8");
            assert!(!txt.truncated);
            assert!(!txt.is_binary_like);
            assert_eq!(txt.line_count, 4);
        }
        other => panic!("expected PreviewContent::Text, got {other:?}"),
    }

    // 6. Force-hex preview on PNG entry checks PNG magic header
    let hex_preview = preview::preview_archive_entry(
        &engine,
        &arc_src,
        None,
        png_entry,
        CodepageId::Auto,
        true,
        &limits,
        &cancel,
    )
    .expect("in-archive hex preview failed");
    match hex_preview {
        PreviewContent::Hex(hex) => {
            assert!(!hex.lines.is_empty());
            assert!(
                hex.lines[0].hex.starts_with("89 50 4E 47 0D 0A 1A 0A"),
                "unexpected PNG hex header: {}",
                hex.lines[0].hex
            );
        }
        other => panic!("expected PreviewContent::Hex, got {other:?}"),
    }

    // 7. Verify ZERO disk extraction occurred anywhere in the working directory
    let after_snap = snapshot_dir_tree(&work);
    assert_eq!(
        before_snap, after_snap,
        "in-archive preview must perform ZERO disk extraction"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_streaming_hash_and_manifest_verify() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("streaming_hash");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // > 160 KB incompressible payload ensures compressed .7z exceeds STREAM_CHUNK_SIZE (64 KiB)
    let payload = generate_incompressible_bytes(160 * 1024 + 511, 0x5EA1_2005);
    std::fs::write(src_dir.join("firmware.bin"), &payload).unwrap();
    let items = collect_compress_items(&[src_dir.join("firmware.bin")]).unwrap();
    let cancel = CancelToken::new();

    // 1. Compress a real .7z archive via SevenZipEngine
    let arc_path = work.join("release_pkg.7z");
    engine
        .compress(
            &arc_path,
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
        .expect("compress archive for hashing failed");

    let arc_len = std::fs::metadata(&arc_path).unwrap().len();
    assert!(
        arc_len > hash::STREAM_CHUNK_SIZE as u64,
        "expected archive ({arc_len} B) to span multiple 64 KiB streaming hash chunks"
    );

    // 2. Hash with ALL 9 algorithms in a single streaming pass
    let all_algos = HashAlgorithm::all();
    assert_eq!(all_algos.len(), 9);

    let progress_calls = AtomicU64::new(0);
    let last_completed = AtomicU64::new(0);
    let report = hash::compute_file_hashes(&arc_path, all_algos, &cancel, &|done, total| {
        assert!(done <= total);
        progress_calls.fetch_add(1, Ordering::Relaxed);
        last_completed.store(done, Ordering::Relaxed);
    })
    .expect("compute_file_hashes failed");

    assert_eq!(report.path.as_deref(), Some(arc_path.as_path()));
    assert_eq!(report.bytes_hashed, arc_len);
    assert_eq!(report.digests.len(), 9);
    assert!(
        progress_calls.load(Ordering::Relaxed) >= 2,
        "expected multi-chunk progress notifications"
    );
    assert_eq!(last_completed.load(Ordering::Relaxed), arc_len);

    // Cross-check every single one of the 9 digests against in-memory computation
    let raw_bytes = std::fs::read(&arc_path).unwrap();
    let mem_report = hash::compute_bytes_hashes(&raw_bytes, all_algos);
    assert_eq!(report.digests, mem_report.digests);
    for &algo in all_algos {
        let hex = report
            .digest(algo)
            .unwrap_or_else(|| panic!("missing digest for {algo}"));
        assert_eq!(hex.len(), algo.hex_len());
        assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    // 3. Write .sha256 manifest and verify Ok
    let expected_sha256 = report
        .digest(HashAlgorithm::Sha256)
        .expect("missing SHA-256 digest")
        .to_string();
    let manifest_content =
        hash::format_manifest(&[(expected_sha256.clone(), "release_pkg.7z".to_string())]);
    let manifest_path = work.join("release_pkg.7z.sha256");
    std::fs::write(&manifest_path, &manifest_content).unwrap();

    let loaded_manifest = std::fs::read_to_string(&manifest_path).unwrap();
    let ok_items = hash::verify_manifest(&work, &loaded_manifest, HashAlgorithm::Sha256, &cancel)
        .expect("verify_manifest on intact archive failed");
    assert_eq!(ok_items.len(), 1);
    assert_eq!(ok_items[0].relative_path, "release_pkg.7z");
    assert_eq!(ok_items[0].expected_hex, expected_sha256);
    assert_eq!(ok_items[0].status, ManifestVerifyStatus::Ok);

    // 4. Corrupt exactly 1 byte and verify Mismatch
    let mut corrupted = raw_bytes;
    let flip_pos = corrupted.len() / 2;
    corrupted[flip_pos] ^= 0x01;
    std::fs::write(&arc_path, &corrupted).unwrap();

    let bad_items = hash::verify_manifest(&work, &loaded_manifest, HashAlgorithm::Sha256, &cancel)
        .expect("verify_manifest on corrupted archive failed");
    assert_eq!(bad_items.len(), 1);
    assert_eq!(bad_items[0].relative_path, "release_pkg.7z");
    assert_eq!(bad_items[0].expected_hex, expected_sha256);
    match &bad_items[0].status {
        ManifestVerifyStatus::Mismatch { actual_hex } => {
            assert_eq!(actual_hex.len(), 64);
            assert_ne!(actual_hex, &expected_sha256);
        }
        other => panic!("expected ManifestVerifyStatus::Mismatch, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_sfx_self_extracting_archive_build_and_verify() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let stub_path = workspace_native_sfx_stub(SfxFlavor::Console);
    if !stub_path.is_file() {
        eprintln!(
            "Skipping E2E SFX test: run scripts/build-7z.ps1 -BuildSfx first (missing {})",
            stub_path.display()
        );
        return;
    }

    // Confirm directory-based stub discovery and stub validation succeed on real 7zCon.sfx
    let discovered = sfx::find_sfx_stub(SfxFlavor::Console, Some(&workspace_native_dir()))
        .expect("find_sfx_stub should locate build/native/win-x64/7zCon.sfx");
    assert_eq!(discovered, stub_path);
    let expected_stub_len =
        sfx::validate_sfx_stub(&stub_path).expect("validate_sfx_stub failed on real 7zCon.sfx");
    assert!(expected_stub_len > 64 * 1024);

    let work = make_temp_dir("sfx_build_verify");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    let readme_txt = "SealBox Self-Extracting Archive (SFX) E2E verification — 中文内容校验\n".repeat(40);
    let bin_payload = generate_incompressible_bytes(48 * 1024 + 99, 0x5EA1_2006);
    std::fs::write(src_dir.join("readme.txt"), &readme_txt).unwrap();
    std::fs::write(src_dir.join("nested/payload.bin"), &bin_payload).unwrap();

    let items = collect_compress_items(&[src_dir.join("readme.txt"), src_dir.join("nested")])
        .expect("collect_compress_items failed");
    let cancel = CancelToken::new();

    // 1. Build a real .exe SFX archive via sfx::create_sfx_archive (with verify_after_build = true)
    let sfx_exe = work.join("sealbox_bundle.exe");
    let report = sfx::create_sfx_archive(
        &engine,
        &sfx_exe,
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
        SfxFlavor::Console,
        Some(&stub_path),
        true,
        &cancel,
        &|_| {},
    )
    .expect("sfx::create_sfx_archive failed");

    assert_eq!(report.output_path, sfx_exe);
    assert_eq!(report.stub_path, stub_path);
    assert_eq!(report.flavor, SfxFlavor::Console);
    assert!(report.verified);
    assert_eq!(report.stub_size_bytes, expected_stub_len);
    assert!(report.total_size_bytes > expected_stub_len);

    // 2. Assert output starts with PE "MZ" magic and embeds 7z signature immediately after the stub
    let sfx_bytes = std::fs::read(&sfx_exe).unwrap();
    assert_eq!(sfx_bytes.len() as u64, report.total_size_bytes);
    assert!(
        sfx_bytes.starts_with(b"MZ"),
        "SFX .exe output must start with PE MZ header"
    );
    let stub_end = expected_stub_len as usize;
    assert_eq!(
        &sfx_bytes[stub_end..stub_end + 6],
        b"7z\xBC\xAF\x27\x1C",
        "expected 7z archive signature directly after 7zCon.sfx PE stub"
    );

    // 3. Assert SevenZipEngine::inspect + list_entries + test_archive + extract all succeed cleanly
    let sfx_src = ArchiveSource::Path(sfx_exe.to_string_lossy().into_owned());
    let summary = engine
        .inspect(&sfx_src, None)
        .expect("SevenZipEngine::inspect failed on SFX .exe");
    assert_eq!(summary.format, ArchiveFormat::SevenZip);
    assert!(!summary.has_encrypted_headers);
    assert!(summary.entry_count >= 2);

    let entries = engine
        .list_entries(&sfx_src, None)
        .expect("SevenZipEngine::list_entries failed on SFX .exe");
    assert!(entries.iter().any(|e| e.path == "readme.txt"));
    assert!(entries.iter().any(|e| e.path == "nested/payload.bin"));

    engine
        .test_archive(&sfx_src, None, 2, &cancel, &|_| {})
        .expect("SevenZipEngine::test_archive failed on SFX .exe");

    let out_dir = work.join("extracted_sfx");
    engine
        .extract(
            &sfx_src,
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("SevenZipEngine::extract failed on SFX .exe");

    assert_eq!(
        std::fs::read_to_string(out_dir.join("readme.txt")).unwrap(),
        readme_txt
    );
    assert_eq!(
        std::fs::read(out_dir.join("nested/payload.bin")).unwrap(),
        bin_payload
    );

    // 4. Also verify encrypted-header SFX build & roundtrip via sfx::create_sfx_archive
    let enc_sfx_exe = work.join("sealbox_secret.exe");
    let enc_report = sfx::create_sfx_archive(
        &engine,
        &enc_sfx_exe,
        &items,
        &CompressOptions {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: Some(3),
            threads: 2,
            password: Some(SecretPassword::new("SfxSecret#2026")),
            encrypt_headers: true,
            solid: true,
            ..CompressOptions::default()
        },
        SfxFlavor::Console,
        Some(&stub_path),
        true,
        &cancel,
        &|_| {},
    )
    .expect("encrypted sfx::create_sfx_archive failed");
    assert!(enc_report.verified);
    assert!(std::fs::read(&enc_sfx_exe).unwrap().starts_with(b"MZ"));

    let enc_sfx_src = ArchiveSource::Path(enc_sfx_exe.to_string_lossy().into_owned());
    assert!(matches!(
        engine.inspect(&enc_sfx_src, None),
        Err(SealBoxError::PasswordRequired)
    ));
    assert!(matches!(
        engine.inspect(&enc_sfx_src, Some("WrongSfxPass")),
        Err(SealBoxError::InvalidPassword)
    ));
    let enc_summary = engine
        .inspect(&enc_sfx_src, Some("SfxSecret#2026"))
        .expect("inspect encrypted SFX failed");
    assert_eq!(enc_summary.format, ArchiveFormat::SevenZip);
    assert!(enc_summary.has_encrypted_headers);

    let enc_out_dir = work.join("extracted_enc_sfx");
    engine
        .extract(
            &enc_sfx_src,
            Some("SfxSecret#2026"),
            &ExtractOptions {
                output_dir: enc_out_dir.to_string_lossy().into_owned(),
                threads: 2,
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract encrypted SFX failed");
    assert_eq!(
        std::fs::read(enc_out_dir.join("nested/payload.bin")).unwrap(),
        bin_payload
    );

    let _ = std::fs::remove_dir_all(&work);
}

fn dir_total_file_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                total = total.saturating_add(dir_total_file_bytes(&p));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn build_zip64_overflow_archive(sizes: &[(&str, u64)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();

    for &(name, uncomp_size) in sizes {
        let name_bytes = name.as_bytes();
        let lfh_offset = buf.len() as u32;

        // ZIP64 Extended Information Extra Field (Header ID 0x0001, data size 16: uncomp + comp)
        let mut extra = Vec::with_capacity(20);
        extra.extend_from_slice(&0x0001u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&uncomp_size.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());

        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&45u16.to_le_bytes()); // version needed (4.5)
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&0u32.to_le_bytes()); // crc32
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size -> ZIP64
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size -> ZIP64
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&extra);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&45u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&45u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
        cd.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size -> ZIP64
        cd.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size -> ZIP64
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
        cd.extend_from_slice(&extra);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);

    // End of Central Directory
    let count = sizes.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    buf
}

struct TarEntrySpec<'a> {
    name: &'a str,
    typeflag: u8,
    link_target: &'a str,
    data: &'a [u8],
}

fn build_multi_entry_tar(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
    let mut tar = Vec::new();
    for entry in entries {
        let mut header = [0u8; 512];
        header[..entry.name.len()].copy_from_slice(entry.name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", entry.data.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = entry.typeflag;
        header[157..157 + entry.link_target.len()].copy_from_slice(entry.link_target.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(chksum.as_bytes());

        tar.extend_from_slice(&header);
        if !entry.data.is_empty() {
            tar.extend_from_slice(entry.data);
            let rem = entry.data.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
    }
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

#[test]
fn e2e_zip64_summary_u64_overflow_saturates_instead_of_wrapping() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("zip64_u64_overflow");
    let zip_path = work.join("overflow_wrap.zip");
    // Unchecked u64 addition of 0x8000_0000_0000_0000 + 0x8000_0000_0000_0001 wraps to 1!
    let bytes = build_zip64_overflow_archive(&[
        ("a.bin", 0x8000_0000_0000_0000u64),
        ("b.bin", 0x8000_0000_0000_0001u64),
    ]);
    std::fs::write(&zip_path, bytes).unwrap();

    let src = ArchiveSource::Path(zip_path.to_string_lossy().into_owned());
    let summary = engine
        .inspect(&src, None)
        .expect("inspect crafted ZIP64 archive");
    assert_eq!(summary.entry_count, 2);
    assert_eq!(
        summary.total_uncompressed_size,
        u64::MAX,
        "sb_archive_get_summary must saturate on u64 overflow instead of wrapping to 1"
    );
    assert!(
        assess_archive_bomb_risk(&summary, &ZipBombPolicy::default()).is_suspicious(),
        "overflowing ZIP64 summary must be flagged as Suspicious"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_zip_bomb_live_extraction_blocked_for_gzip_zstd_and_lying_zip() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("zip_bomb_live");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload_a = src_dir.join("zeros_a.bin");
    let payload_b = src_dir.join("zeros_b.bin");
    let zeros = vec![0u8; 512 * 1024]; // 512 KiB of zeros (highly compressible!)
    std::fs::write(&payload_a, &zeros).unwrap();
    std::fs::write(&payload_b, &zeros).unwrap();

    let cancel_ok = CancelToken::new();
    let cap_bytes: u64 = 8 * 1024; // 8 KiB budget

    // 1. Single-stream .gz bomb (7-Zip GzHandler reports compressed packSize via IProgress!)
    let gz_path = work.join("bomb.gz");
    let gz_items = collect_compress_items(std::slice::from_ref(&payload_a)).unwrap();
    engine
        .compress(
            &gz_path,
            &gz_items,
            &CompressOptions {
                format: ArchiveFormat::Gzip,
                level: Some(9),
                ..CompressOptions::default()
            },
            &cancel_ok,
            &|_| {},
        )
        .expect("compress gzip bomb");
    assert!(
        std::fs::metadata(&gz_path).unwrap().len() < cap_bytes,
        "gzip packed size must be smaller than cap to prove compressed-size progress is bypassed"
    );
    let gz_src = ArchiveSource::Path(gz_path.to_string_lossy().into_owned());

    // 1a. Enforced directly via C++ max_output_bytes
    let out_gz_cap = work.join("out_gz_cap");
    let res = engine.extract(
        &gz_src,
        None,
        &ExtractOptions {
            output_dir: out_gz_cap.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: Some(cap_bytes),
            ..ExtractOptions::default()
        },
        &CancelToken::new(),
        &|_| {},
    );
    assert!(
        matches!(res, Err(SealBoxError::LimitExceeded(_))),
        "expected LimitExceeded for gzip bomb with C++ cap, got: {res:?}"
    );
    assert!(
        dir_total_file_bytes(&out_gz_cap) <= cap_bytes,
        "gzip bomb wrote {} bytes (> {cap_bytes})",
        dir_total_file_bytes(&out_gz_cap)
    );

    // 1b. Enforced via Rust ZipBombTracker in progress_cb (even with C++ cap unset!)
    let out_gz_tracker = work.join("out_gz_tracker");
    let gz_tracker = ZipBombTracker::new(cap_bytes);
    let gz_cancel = CancelToken::new();
    let res = engine.extract(
        &gz_src,
        None,
        &ExtractOptions {
            output_dir: out_gz_tracker.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: None,
            ..ExtractOptions::default()
        },
        &gz_cancel,
        &|ev| {
            let _ = gz_tracker.record_total_bytes(ev.completed_bytes, &gz_cancel);
        },
    );
    assert!(
        res.is_err() && gz_cancel.is_cancelled() && gz_tracker.extracted_bytes() > cap_bytes,
        "ZipBombTracker via progress_cb must catch gzip bomb; res={res:?}, observed={}",
        gz_tracker.extracted_bytes()
    );
    assert!(dir_total_file_bytes(&out_gz_tracker) <= cap_bytes);

    // 2. Single-stream .zst bomb (7-Zip ZstdHandler reports kSize=0 & compressed packSize!)
    let zst_path = work.join("bomb.zst");
    engine
        .compress(
            &zst_path,
            &gz_items,
            &CompressOptions {
                format: ArchiveFormat::Zstd,
                level: Some(3),
                ..CompressOptions::default()
            },
            &cancel_ok,
            &|_| {},
        )
        .expect("compress zstd bomb");
    assert!(std::fs::metadata(&zst_path).unwrap().len() < cap_bytes);
    let zst_src = ArchiveSource::Path(zst_path.to_string_lossy().into_owned());

    let out_zst_cap = work.join("out_zst_cap");
    let res = engine.extract(
        &zst_src,
        None,
        &ExtractOptions {
            output_dir: out_zst_cap.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: Some(cap_bytes),
            ..ExtractOptions::default()
        },
        &CancelToken::new(),
        &|_| {},
    );
    assert!(
        matches!(res, Err(SealBoxError::LimitExceeded(_))),
        "expected LimitExceeded for zstd bomb, got: {res:?}"
    );
    assert!(dir_total_file_bytes(&out_zst_cap) <= cap_bytes);

    let out_zst_tracker = work.join("out_zst_tracker");
    let zst_tracker = ZipBombTracker::new(cap_bytes);
    let zst_cancel = CancelToken::new();
    let res = engine.extract(
        &zst_src,
        None,
        &ExtractOptions {
            output_dir: out_zst_tracker.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: None,
            ..ExtractOptions::default()
        },
        &zst_cancel,
        &|ev| {
            let _ = zst_tracker.record_total_bytes(ev.completed_bytes, &zst_cancel);
        },
    );
    assert!(
        res.is_err() && zst_cancel.is_cancelled() && zst_tracker.extracted_bytes() > cap_bytes,
        "ZipBombTracker must catch zstd bomb; res={res:?}, observed={}",
        zst_tracker.extracted_bytes()
    );
    assert!(dir_total_file_bytes(&out_zst_tracker) <= cap_bytes);

    // 3. Multi-entry lying-header .zip bomb (headers claim 1 byte per entry while inflating to 1 MiB)
    let zip_path = work.join("lying_bomb.zip");
    let zip_items = collect_compress_items(&[payload_a.clone(), payload_b.clone()]).unwrap();
    engine
        .compress(
            &zip_path,
            &zip_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(9),
                ..CompressOptions::default()
            },
            &cancel_ok,
            &|_| {},
        )
        .expect("compress lying zip");

    let mut zip_bytes = std::fs::read(&zip_path).unwrap();
    let mut patched_lfh = 0usize;
    let mut patched_cdh = 0usize;
    for i in 0..zip_bytes.len().saturating_sub(30) {
        if zip_bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] && i + 26 <= zip_bytes.len() {
            // Set General Purpose Bit Flag bit 3 (data descriptor) so 7-Zip disables its
            // internal unpackSize limit (ZipHandler.cpp:1247) and decompresses past item.Size!
            zip_bytes[i + 6] |= 0x08;
            zip_bytes[i + 22..i + 26].copy_from_slice(&1u32.to_le_bytes());
            patched_lfh += 1;
        } else if zip_bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] && i + 28 <= zip_bytes.len() {
            zip_bytes[i + 8] |= 0x08;
            zip_bytes[i + 24..i + 28].copy_from_slice(&1u32.to_le_bytes());
            patched_cdh += 1;
        }
    }
    assert_eq!(patched_lfh, 2);
    assert_eq!(patched_cdh, 2);
    std::fs::write(&zip_path, &zip_bytes).unwrap();

    let zip_src = ArchiveSource::Path(zip_path.to_string_lossy().into_owned());
    let zip_summary = engine.inspect(&zip_src, None).expect("inspect lying zip");
    assert_eq!(
        zip_summary.total_uncompressed_size, 2,
        "lying zip headers should fool static summary into reporting 2 bytes"
    );

    let out_zip_cap = work.join("out_zip_cap");
    let res = engine.extract(
        &zip_src,
        None,
        &ExtractOptions {
            output_dir: out_zip_cap.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: Some(cap_bytes),
            ..ExtractOptions::default()
        },
        &CancelToken::new(),
        &|_| {},
    );
    assert!(
        matches!(res, Err(SealBoxError::LimitExceeded(_))),
        "expected LimitExceeded for lying-header zip bomb, got: {res:?}"
    );
    assert!(dir_total_file_bytes(&out_zip_cap) <= cap_bytes);

    let out_zip_tracker = work.join("out_zip_tracker");
    let zip_tracker = ZipBombTracker::new(cap_bytes);
    let zip_cancel = CancelToken::new();
    let res = engine.extract(
        &zip_src,
        None,
        &ExtractOptions {
            output_dir: out_zip_tracker.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: None,
            ..ExtractOptions::default()
        },
        &zip_cancel,
        &|ev| {
            let _ = zip_tracker.record_total_bytes(ev.completed_bytes, &zip_cancel);
        },
    );
    assert!(
        res.is_err() && zip_cancel.is_cancelled() && zip_tracker.extracted_bytes() > cap_bytes,
        "ZipBombTracker must catch lying-header zip bomb; res={res:?}, observed={}",
        zip_tracker.extracted_bytes()
    );
    assert!(dir_total_file_bytes(&out_zip_tracker) <= cap_bytes);

    // 4. Multi-entry cumulative lying-header ZIP where each individual entry (6 KiB) is below
    //    the 8 KiB cap, but combined (12 KiB) exceeds it — proves cumulative accounting does
    //    NOT reset between entries even when ZipHandler resets lps->OutSize to lying item.Size.
    let small_a = src_dir.join("small_a.bin");
    let small_b = src_dir.join("small_b.bin");
    std::fs::write(&small_a, vec![0x41u8; 6 * 1024]).unwrap();
    std::fs::write(&small_b, vec![0x42u8; 6 * 1024]).unwrap();
    let multi_zip = work.join("multi_reset_lying.zip");
    let multi_items = collect_compress_items(&[small_a, small_b]).unwrap();
    engine
        .compress(
            &multi_zip,
            &multi_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(9),
                ..CompressOptions::default()
            },
            &cancel_ok,
            &|_| {},
        )
        .expect("compress multi_reset_lying.zip");
    let mut mbytes = std::fs::read(&multi_zip).unwrap();
    for i in 0..mbytes.len().saturating_sub(30) {
        if mbytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] && i + 26 <= mbytes.len() {
            mbytes[i + 6] |= 0x08;
            mbytes[i + 22..i + 26].copy_from_slice(&1u32.to_le_bytes());
        } else if mbytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] && i + 28 <= mbytes.len() {
            mbytes[i + 8] |= 0x08;
            mbytes[i + 24..i + 28].copy_from_slice(&1u32.to_le_bytes());
        }
    }
    std::fs::write(&multi_zip, &mbytes).unwrap();

    let multi_src = ArchiveSource::Path(multi_zip.to_string_lossy().into_owned());
    let out_multi_tracker = work.join("out_multi_tracker");
    let multi_tracker = ZipBombTracker::new(cap_bytes);
    let multi_cancel = CancelToken::new();
    let res = engine.extract(
        &multi_src,
        None,
        &ExtractOptions {
            output_dir: out_multi_tracker.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: None,
            ..ExtractOptions::default()
        },
        &multi_cancel,
        &|ev| {
            let _ = multi_tracker.record_total_bytes(ev.completed_bytes, &multi_cancel);
        },
    );
    assert!(
        res.is_err() && multi_cancel.is_cancelled() && multi_tracker.extracted_bytes() > cap_bytes,
        "cumulative accounting across entries must not reset; res={res:?}, observed={}",
        multi_tracker.extracted_bytes()
    );
    assert!(dir_total_file_bytes(&out_multi_tracker) <= cap_bytes);

    // 5. Explicit Some(0) cap rejects any non-empty extraction with LimitExceeded
    let out_zero_cap = work.join("out_zero_cap");
    let zero_res = engine.extract(
        &gz_src,
        None,
        &ExtractOptions {
            output_dir: out_zero_cap.to_string_lossy().into_owned(),
            max_total_uncompressed_bytes: Some(0),
            ..ExtractOptions::default()
        },
        &CancelToken::new(),
        &|_| {},
    );
    assert!(
        matches!(zero_res, Err(SealBoxError::LimitExceeded(_))),
        "Some(0) max_total_uncompressed_bytes must reject non-empty output, got: {zero_res:?}"
    );
    assert_eq!(dir_total_file_bytes(&out_zero_cap), 0);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_extract_blocks_preexisting_junction_and_escaping_tar_links() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("symlink_junction_escape");
    let cancel = CancelToken::new();

    // 1. Pre-existing NTFS junction inside extract_dir pointing to outside victim directory.
    // Archive pairs `sub/pwn.txt` with trailing benign `after.txt` to prove immediate E_ABORT
    // stops extraction before `after.txt` is ever written.
    let arc_path = work.join("benign_relative_with_after.zip");
    std::fs::write(
        &arc_path,
        build_synthetic_stored_zip(&[
            ("sub/pwn.txt", b"OVERWRITTEN-BY-ATTACKER"),
            ("after.txt", b"MUST-NOT-BE-WRITTEN"),
        ]),
    )
    .unwrap();

    let victim_dir = work.join("victim_outside");
    std::fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("pwn.txt");
    std::fs::write(&victim_file, b"ORIGINAL-PRECIOUS-DATA").unwrap();

    let extract_dir = work.join("extract_target");
    std::fs::create_dir_all(&extract_dir).unwrap();
    let junction_path = extract_dir.join("sub");
    let mk_out = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_path.to_string_lossy(),
            &victim_dir.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(
        mk_out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mk_out.stderr)
    );

    let arc_src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
    let ext_res = engine.extract(
        &arc_src,
        None,
        &ExtractOptions {
            output_dir: extract_dir.to_string_lossy().into_owned(),
            ..ExtractOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(
        matches!(ext_res, Err(SealBoxError::UnsafePath(_))),
        "extracting through a pre-existing NTFS junction MUST fail with UnsafePath, got: {ext_res:?}"
    );
    assert_eq!(
        std::fs::read(&victim_file).unwrap(),
        b"ORIGINAL-PRECIOUS-DATA",
        "victim file outside extract_dir MUST NOT be modified!"
    );
    assert!(
        !extract_dir.join("after.txt").exists(),
        "pre-existing NTFS junction MUST abort immediately via E_ABORT before writing after.txt!"
    );

    // Clean up junction before removing work dir
    let _ = std::fs::remove_dir(&junction_path);

    // 2. Escaping TAR hardlinks & symlinks (relative escape, drive letter, UNC, empty-stack)
    // paired with trailing `after.txt` to prove immediate E_ABORT termination.
    let tar_escape_cases = [
        ("escaping_hardlink", "a/b/c/hl", b'1', "../../outside.txt"),
        ("escaping_symlink", "a/sl", b'2', "../../outside.txt"),
        ("drive_symlink", "a/drv", b'2', r"C:\Windows\win.ini"),
        ("unc_symlink", "a/unc", b'2', r"\\server\share\secret.txt"),
        ("empty_stack_symlink", "a/empty", b'2', ".."),
    ];
    for (label, entry_name, typeflag, target) in tar_escape_cases {
        let tar_path = work.join(format!("{label}.tar"));
        std::fs::write(
            &tar_path,
            build_multi_entry_tar(&[
                TarEntrySpec {
                    name: entry_name,
                    typeflag,
                    link_target: target,
                    data: b"",
                },
                TarEntrySpec {
                    name: "after.txt",
                    typeflag: b'0',
                    link_target: "",
                    data: b"MUST-NOT-BE-WRITTEN",
                },
            ]),
        )
        .unwrap();
        let out_dir = work.join(format!("out_{label}"));
        let res = engine.extract(
            &ArchiveSource::Path(tar_path.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        );
        assert!(
            matches!(res, Err(SealBoxError::UnsafePath(_))),
            "TAR case '{label}' MUST fail with UnsafePath, got: {res:?}"
        );
        assert!(
            !out_dir.join("after.txt").exists(),
            "TAR case '{label}' wrote trailing after.txt — immediate E_ABORT did not fire!"
        );
        assert_eq!(dir_total_file_bytes(&out_dir), 0);
    }

    // 3. In-bounds TAR symlink/hardlink MUST NOT materialize bogus regular files on disk while
    // allowing normal sibling/trailing entries to extract cleanly.
    let benign_tar = work.join("benign_links.tar");
    std::fs::write(
        &benign_tar,
        build_multi_entry_tar(&[
            TarEntrySpec {
                name: "a/target.txt",
                typeflag: b'0',
                link_target: "",
                data: b"REAL-TARGET",
            },
            TarEntrySpec {
                name: "a/good_sym",
                typeflag: b'2',
                link_target: "target.txt",
                data: b"",
            },
            TarEntrySpec {
                name: "a/good_hard",
                typeflag: b'1',
                link_target: "a/target.txt",
                data: b"",
            },
            TarEntrySpec {
                name: "after.txt",
                typeflag: b'0',
                link_target: "",
                data: b"AFTER-OK",
            },
        ]),
    )
    .unwrap();
    let benign_tar_out = work.join("out_benign_links");
    engine
        .extract(
            &ArchiveSource::Path(benign_tar.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: benign_tar_out.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("in-bounds TAR links should be skipped without failing normal extraction");
    assert_eq!(
        std::fs::read(benign_tar_out.join("a/target.txt")).unwrap(),
        b"REAL-TARGET"
    );
    assert_eq!(
        std::fs::read(benign_tar_out.join("after.txt")).unwrap(),
        b"AFTER-OK"
    );
    assert!(
        std::fs::symlink_metadata(benign_tar_out.join("a/good_sym")).is_err(),
        "in-bounds TAR symlink MUST NOT be materialized as a bogus file or symlink"
    );
    assert!(
        std::fs::symlink_metadata(benign_tar_out.join("a/good_hard")).is_err(),
        "in-bounds TAR hardlink MUST NOT be materialized as a bogus file or hardlink"
    );

    // 4. ZIP Unix symlinks (S_IFLNK = 0o120777 in external attrs, target in payload):
    // (a) Escaping ZIP Unix symlink MUST abort immediately with UnsafePath before `after.txt`.
    const UNIX_VERSION_MADE_BY: u16 = (3u16 << 8) | 20u16;
    const UNIX_SYMLINK_EXT_ATTRS: u32 = 0o120777u32 << 16;
    const UNIX_REG_EXT_ATTRS: u32 = 0o100644u32 << 16;

    let escaping_zip_sym = work.join("escaping_zip_unix_symlink.zip");
    std::fs::write(
        &escaping_zip_sym,
        build_synthetic_stored_zip_with_attrs(&[
            (
                "sub/link_escape",
                b"../../outside.txt",
                UNIX_VERSION_MADE_BY,
                UNIX_SYMLINK_EXT_ATTRS,
            ),
            (
                "after.txt",
                b"MUST-NOT-BE-WRITTEN",
                UNIX_VERSION_MADE_BY,
                UNIX_REG_EXT_ATTRS,
            ),
        ]),
    )
    .unwrap();
    let zip_sym_out = work.join("out_zip_sym_escape");
    let zip_sym_res = engine.extract(
        &ArchiveSource::Path(escaping_zip_sym.to_string_lossy().into_owned()),
        None,
        &ExtractOptions {
            output_dir: zip_sym_out.to_string_lossy().into_owned(),
            ..ExtractOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(
        matches!(zip_sym_res, Err(SealBoxError::UnsafePath(_))),
        "escaping ZIP Unix symlink MUST fail with UnsafePath, got: {zip_sym_res:?}"
    );
    assert!(
        !zip_sym_out.join("after.txt").exists(),
        "escaping ZIP Unix symlink MUST abort via E_ABORT before writing after.txt!"
    );
    assert_eq!(dir_total_file_bytes(&zip_sym_out), 0);

    // (b) In-bounds ZIP Unix symlink MUST NOT materialize a bogus regular file on disk, while
    // extracting sibling regular files cleanly.
    let benign_zip_sym = work.join("benign_zip_unix_symlink.zip");
    std::fs::write(
        &benign_zip_sym,
        build_synthetic_stored_zip_with_attrs(&[
            (
                "sub/link_ok",
                b"target.txt",
                UNIX_VERSION_MADE_BY,
                UNIX_SYMLINK_EXT_ATTRS,
            ),
            (
                "sub/target.txt",
                b"ZIP-TARGET-OK",
                UNIX_VERSION_MADE_BY,
                UNIX_REG_EXT_ATTRS,
            ),
            (
                "after.txt",
                b"ZIP-AFTER-OK",
                UNIX_VERSION_MADE_BY,
                UNIX_REG_EXT_ATTRS,
            ),
        ]),
    )
    .unwrap();
    let zip_sym_ok_out = work.join("out_zip_sym_benign");
    engine
        .extract(
            &ArchiveSource::Path(benign_zip_sym.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: zip_sym_ok_out.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("in-bounds ZIP Unix symlink should be skipped cleanly");
    assert_eq!(
        std::fs::read(zip_sym_ok_out.join("sub/target.txt")).unwrap(),
        b"ZIP-TARGET-OK"
    );
    assert_eq!(
        std::fs::read(zip_sym_ok_out.join("after.txt")).unwrap(),
        b"ZIP-AFTER-OK"
    );
    assert!(
        std::fs::symlink_metadata(zip_sym_ok_out.join("sub/link_ok")).is_err(),
        "in-bounds ZIP Unix symlink MUST NOT materialize a bogus regular file on disk"
    );

    let _ = std::fs::remove_dir_all(&work);
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Builds a valid Stored ZIP with the UTF-8 filename flag (bit 11 = 0x0800) set so arbitrary
/// adversarial entry names (spaces, colons, Bidi controls, C0 bytes, device names) are passed
/// verbatim to 7-Zip's ZipHandler.
fn build_synthetic_stored_zip_with_attrs(
    entries: &[(&str, &[u8], u16, u32)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();

    for &(name, data, version_made_by, external_attrs) in entries {
        let name_bytes = name.as_bytes();
        let lfh_offset = buf.len() as u32;
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let flags: u16 = 0x0800; // EFS UTF-8 filename encoding

        // Local File Header
        buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        buf.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
        buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes()); // comp size
        buf.extend_from_slice(&size.to_le_bytes()); // uncomp size
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(data);

        // Central Directory Header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&version_made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes()); // comp size
        cd.extend_from_slice(&size.to_le_bytes()); // uncomp size
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&external_attrs.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);

    // End of Central Directory
    let count = entries.len() as u16;
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());

    buf
}

fn build_synthetic_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let with_attrs: Vec<(&str, &[u8], u16, u32)> = entries
        .iter()
        .map(|&(name, data)| (name, data, 20u16, 0u32))
        .collect();
    build_synthetic_stored_zip_with_attrs(&with_attrs)
}

#[cfg(windows)]
fn to_win32_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    let normalized = raw.replace('/', "\\");
    if let Some(unc) = normalized.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{normalized}"))
    }
}

#[cfg(windows)]
fn zone_identifier_ads_path(file: &Path) -> PathBuf {
    let mut os = file.as_os_str().to_os_string();
    os.push(":Zone.Identifier");
    PathBuf::from(os)
}

#[test]
fn e2e_extract_blocks_cve_2023_38831_ads_device_bidi_and_aborts_immediately() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("adversarial_paths");
    let cancel = CancelToken::new();

    // Positive control: prove our synthetic Stored ZIP builder produces a valid archive
    // that 7-Zip extracts cleanly when entry names are benign.
    let benign_zip = work.join("benign_control.zip");
    std::fs::write(
        &benign_zip,
        build_synthetic_stored_zip(&[("ok.txt", b"BENIGN-CONTROL-OK")]),
    )
    .unwrap();
    let benign_out = work.join("out_benign");
    engine
        .extract(
            &ArchiveSource::Path(benign_zip.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: benign_out.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("benign synthetic ZIP must extract cleanly");
    assert_eq!(
        std::fs::read(benign_out.join("ok.txt")).unwrap(),
        b"BENIGN-CONTROL-OK"
    );

    // Every adversarial case pairs a hostile entry with a trailing benign `after.txt`.
    // Extraction MUST return `SealBoxError::UnsafePath` (NEVER `IoError`) AND abort immediately
    // via `E_ABORT` before writing `after.txt` to disk.
    type ZipEntrySpec<'a> = (&'a str, &'a [u8]);
    let cases: &[(&str, &[ZipEntrySpec<'_>])] = &[
        (
            "cve_2023_38831_pair",
            &[
                ("doc.pdf ", b"decoy pdf"),
                ("doc.pdf /doc.pdf .cmd", b"@echo pwned"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "cve_2023_38831_dir_only",
            &[
                ("doc.pdf /doc.pdf .cmd", b"@echo pwned"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "device_nul_txt",
            &[
                ("NUL.txt", b"dos device"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "device_con_space_txt",
            &[
                ("CON .txt", b"dos device space"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "ads_evil_exe",
            &[
                ("doc.txt:evil.exe", b"ads payload"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "ads_default_data",
            &[
                ("a.txt::$DATA", b"ads data stream"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "ads_motw_spoof",
            &[
                (
                    "a.txt:Zone.Identifier:$DATA",
                    b"[ZoneTransfer]\r\nZoneId=0\r\n",
                ),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "bidi_rlo_spoof",
            &[
                ("evil\u{202E}fdp.exe", b"bidi payload"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "ctrl_esc_name",
            &[
                ("bad\x1bname.txt", b"ansi control payload"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "ctrl_del_name",
            &[
                ("bad\x7fname.txt", b"del control payload"),
                ("after.txt", b"MUST-NOT-BE-WRITTEN"),
            ],
        ),
        (
            "win32_illegal_lt",
            &[("a<b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "win32_illegal_gt",
            &[("a>b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "win32_illegal_quote",
            &[("a\"b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "win32_illegal_pipe",
            &[("a|b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "win32_illegal_question",
            &[("a?b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "win32_illegal_star",
            &[("a*b.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "trailing_ascii_dot",
            &[("doc.pdf.", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "trailing_unicode_nbsp",
            &[("u_nbsp\u{00A0}", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "trailing_unicode_zwsp",
            &[("u_zwsp\u{200B}", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "trailing_unicode_ideographic_space",
            &[("u_ideo\u{3000}", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "trailing_unicode_bom",
            &[("u_bom\u{FEFF}", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "device_conin_dollar",
            &[("CONIN$", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "device_conout_dollar",
            &[("CONOUT$", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "device_com1",
            &[("COM1.txt", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
        (
            "device_lpt9",
            &[("LPT9.log", b"x"), ("after.txt", b"MUST-NOT-BE-WRITTEN")],
        ),
    ];

    for (label, entries) in cases {
        let zip_path = work.join(format!("{label}.zip"));
        std::fs::write(&zip_path, build_synthetic_stored_zip(entries)).unwrap();

        let out_dir = work.join(format!("out_{label}"));
        let res = engine.extract(
            &ArchiveSource::Path(zip_path.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        );
        assert!(
            matches!(res, Err(SealBoxError::UnsafePath(_))),
            "case '{label}' MUST return SealBoxError::UnsafePath (never IoError), got: {res:?}"
        );
        assert!(
            !out_dir.join("after.txt").exists(),
            "case '{label}' wrote trailing after.txt — immediate E_ABORT did not stop extraction!"
        );
        assert_eq!(
            dir_total_file_bytes(&out_dir),
            0,
            "case '{label}' must not leave any extracted file bytes on disk"
        );
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_windows_motw_zone_identifier_and_nested_propagation() {
    #[cfg(not(windows))]
    {
        eprintln!(
            "Note: Windows MotW :Zone.Identifier ADS propagation test is a no-op on non-Windows targets"
        );
    }

    #[cfg(windows)]
    {
        let Some(engine) = load_native_engine() else {
            return;
        };

        let work = make_temp_dir("motw_propagation");
        let src_dir = work.join("src");
        std::fs::create_dir_all(src_dir.join("nested")).unwrap();

        let doc_payload = b"Downloaded document payload for MotW propagation check";
        let bin_payload = generate_incompressible_bytes(4096, 0xA070_0003);
        let deep_payload = b"Deeply nested ZIP-inside-ZIP leaf file (CVE-2025-0411 check)";
        std::fs::write(src_dir.join("doc.txt"), doc_payload).unwrap();
        std::fs::write(src_dir.join("nested/payload.bin"), &bin_payload).unwrap();

        let items = collect_compress_items(&[src_dir.join("doc.txt"), src_dir.join("nested")])
            .expect("collect_compress_items failed");
        let cancel = CancelToken::new();
        let motw_tag = "[ZoneTransfer]\r\nZoneId=3\r\n";

        // 1. Real .7z and .zip archives tagged with :Zone.Identifier (ZoneId=3)
        for (ext, format, method) in [
            ("7z", ArchiveFormat::SevenZip, CompressionMethod::Lzma2),
            ("zip", ArchiveFormat::Zip, CompressionMethod::Deflate),
        ] {
            let arc_path = work.join(format!("downloaded.{ext}"));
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
                .unwrap_or_else(|e| panic!("compress {ext} for MotW failed: {e}"));

            let arc_ads = zone_identifier_ads_path(&arc_path);
            std::fs::write(&arc_ads, motw_tag).expect("write :Zone.Identifier ADS onto archive");
            assert!(
                std::fs::read_to_string(&arc_ads)
                    .unwrap()
                    .contains("ZoneId=3"),
                "precondition failed: archive ADS must contain ZoneId=3"
            );

            let out_dir = work.join(format!("out_{ext}"));
            engine
                .extract(
                    &ArchiveSource::Path(arc_path.to_string_lossy().into_owned()),
                    None,
                    &ExtractOptions {
                        output_dir: out_dir.to_string_lossy().into_owned(),
                        threads: 2,
                        ..ExtractOptions::default()
                    },
                    &cancel,
                    &|_| {},
                )
                .unwrap_or_else(|e| panic!("extract MotW {ext} failed: {e}"));

            let out_doc = out_dir.join("doc.txt");
            let out_bin = out_dir.join("nested/payload.bin");
            assert_eq!(std::fs::read(&out_doc).unwrap(), doc_payload);
            assert_eq!(std::fs::read(&out_bin).unwrap(), bin_payload);

            let doc_ads = std::fs::read_to_string(zone_identifier_ads_path(&out_doc))
                .unwrap_or_else(|e| panic!("missing :Zone.Identifier on {ext} doc.txt: {e}"));
            let bin_ads = std::fs::read_to_string(zone_identifier_ads_path(&out_bin))
                .unwrap_or_else(|e| panic!("missing :Zone.Identifier on {ext} payload.bin: {e}"));
            assert!(
                doc_ads.contains("ZoneId=3"),
                "expected ZoneId=3 on extracted {ext} doc.txt, got: {doc_ads:?}"
            );
            assert!(
                bin_ads.contains("ZoneId=3"),
                "expected ZoneId=3 on extracted {ext} payload.bin, got: {bin_ads:?}"
            );
        }

        // 2. Nested ZIP-inside-ZIP transitive MotW propagation (tag ONLY outer.zip!)
        let deep_src = work.join("deep_src").join("sub");
        std::fs::create_dir_all(&deep_src).unwrap();
        std::fs::write(deep_src.join("deep_leaf.txt"), deep_payload).unwrap();

        let inner_zip = work.join("inner.zip");
        let inner_items = collect_compress_items(&[work.join("deep_src").join("sub")]).unwrap();
        engine
            .compress(
                &inner_zip,
                &inner_items,
                &CompressOptions {
                    format: ArchiveFormat::Zip,
                    method: CompressionMethod::Deflate,
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("compress inner.zip");
        assert!(
            std::fs::read_to_string(zone_identifier_ads_path(&inner_zip)).is_err(),
            "clean inner.zip must start without :Zone.Identifier"
        );

        let outer_zip = work.join("outer.zip");
        let outer_items = collect_compress_items(std::slice::from_ref(&inner_zip)).unwrap();
        engine
            .compress(
                &outer_zip,
                &outer_items,
                &CompressOptions {
                    format: ArchiveFormat::Zip,
                    method: CompressionMethod::Deflate,
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("compress outer.zip");
        std::fs::write(zone_identifier_ads_path(&outer_zip), motw_tag)
            .expect("attach :Zone.Identifier to outer.zip");

        let out_outer = work.join("out_outer");
        engine
            .extract(
                &ArchiveSource::Path(outer_zip.to_string_lossy().into_owned()),
                None,
                &ExtractOptions {
                    output_dir: out_outer.to_string_lossy().into_owned(),
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("extract outer.zip");

        let extracted_inner_zip = out_outer.join("inner.zip");
        let inner_zip_ads =
            std::fs::read_to_string(zone_identifier_ads_path(&extracted_inner_zip))
                .expect("extracted inner.zip MUST inherit :Zone.Identifier from outer.zip");
        assert!(
            inner_zip_ads.contains("ZoneId=3"),
            "expected ZoneId=3 on extracted inner.zip, got: {inner_zip_ads:?}"
        );

        let out_inner = work.join("out_inner");
        engine
            .extract(
                &ArchiveSource::Path(extracted_inner_zip.to_string_lossy().into_owned()),
                None,
                &ExtractOptions {
                    output_dir: out_inner.to_string_lossy().into_owned(),
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("extract nested inner.zip");

        let leaf_file = out_inner.join("sub/deep_leaf.txt");
        assert_eq!(std::fs::read(&leaf_file).unwrap(), deep_payload);
        let leaf_ads = std::fs::read_to_string(zone_identifier_ads_path(&leaf_file))
            .expect("nested leaf file MUST inherit :Zone.Identifier transitively");
        assert!(
            leaf_ads.contains("ZoneId=3"),
            "expected ZoneId=3 on nested leaf file, got: {leaf_ads:?}"
        );

        // 3. Negative control: untagged archive does NOT spuriously attach MotW
        let out_clean = work.join("out_clean");
        engine
            .extract(
                &ArchiveSource::Path(inner_zip.to_string_lossy().into_owned()),
                None,
                &ExtractOptions {
                    output_dir: out_clean.to_string_lossy().into_owned(),
                    ..ExtractOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("extract clean inner.zip");
        assert!(
            std::fs::read_to_string(zone_identifier_ads_path(
                &out_clean.join("sub/deep_leaf.txt")
            ))
            .is_err(),
            "untagged archive must not attach :Zone.Identifier"
        );

        let _ = std::fs::remove_dir_all(&work);
    }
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
fn e2e_extract_blocks_clean_named_file_dir_collisions_pre_flight_rust_and_cpp() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("clean_file_dir_collision");
    let cancel = CancelToken::new();

    // 1. Clean-named file + child under same name (`doc.pdf` + `doc.pdf/evil.cmd` + `after.txt`)
    let fwd_zip = work.join("collision_fwd.zip");
    std::fs::write(
        &fwd_zip,
        build_synthetic_stored_zip(&[
            ("doc.pdf", b"DECOY-PDF-BYTES"),
            ("doc.pdf/evil.cmd", b"@echo pwned"),
            ("after.txt", b"MUST-NOT-BE-WRITTEN"),
        ]),
    )
    .unwrap();

    // 2. Reverse order (`doc.pdf/evil.cmd` + `doc.pdf` + `after.txt`)
    let rev_zip = work.join("collision_rev.zip");
    std::fs::write(
        &rev_zip,
        build_synthetic_stored_zip(&[
            ("doc.pdf/evil.cmd", b"@echo pwned"),
            ("doc.pdf", b"DECOY-PDF-BYTES"),
            ("after.txt", b"MUST-NOT-BE-WRITTEN"),
        ]),
    )
    .unwrap();

    // 3. Case-variant explicit directory + file (`Payload/` + `payload` + `after.txt`)
    let case_zip = work.join("collision_case_dir_file.zip");
    std::fs::write(
        &case_zip,
        build_synthetic_stored_zip_with_attrs(&[
            ("Payload/", b"", 20u16, 0x10u32),
            ("payload", b"FILE-CLASH", 20u16, 0x20u32),
            ("after.txt", b"MUST-NOT-BE-WRITTEN", 20u16, 0x20u32),
        ]),
    )
    .unwrap();

    for (label, zip_path) in [
        ("fwd", &fwd_zip),
        ("rev", &rev_zip),
        ("case_dir_file", &case_zip),
    ] {
        let out_dir = work.join(format!("out_{label}"));
        let res = engine.extract(
            &ArchiveSource::Path(zip_path.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_dir.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        );
        assert!(
            matches!(res, Err(SealBoxError::UnsafePath(_))),
            "collision case '{label}' MUST fail pre-flight with UnsafePath, got: {res:?}"
        );
        assert!(
            !out_dir.join("doc.pdf").exists() && !out_dir.join("after.txt").exists(),
            "collision case '{label}' MUST write ZERO entries before rejecting!"
        );
        assert_eq!(
            dir_total_file_bytes(&out_dir),
            0,
            "collision case '{label}' must leave 0 bytes on disk"
        );
    }

    // 4. Directly exercise C++ `sb_archive_extract` (bypassing Rust `SevenZipEngine::extract`)
    // to prove BOTH C++ pre-flight collision detection AND invalid-arg guards (`""` output dir,
    // `selected_count > 0 && selected_indices == NULL`).
    let lib_c = std::ffi::CString::new(engine.lib_path().to_str().unwrap()).unwrap();
    let zip_c = std::ffi::CString::new(fwd_zip.to_str().unwrap()).unwrap();
    let cpp_out = work.join("out_cpp_direct");
    let cpp_out_c = std::ffi::CString::new(cpp_out.to_str().unwrap()).unwrap();
    let empty_c = std::ffi::CString::new("").unwrap();

    unsafe {
        let mut raw_eng: *mut sealbox_7z_sys::SbEngine = std::ptr::null_mut();
        assert_eq!(
            sealbox_7z_sys::sb_engine_create(lib_c.as_ptr(), &mut raw_eng),
            sealbox_7z_sys::SbStatus::Ok as i32
        );
        let mut raw_arc: *mut sealbox_7z_sys::SbArchive = std::ptr::null_mut();
        assert_eq!(
            sealbox_7z_sys::sb_archive_open_path(
                raw_eng,
                zip_c.as_ptr(),
                std::ptr::null(),
                &mut raw_arc
            ),
            sealbox_7z_sys::SbStatus::Ok as i32
        );

        // Direct C++ pre-flight file-dir collision rejection -> SB_UNSAFE_PATH with 0 disk writes
        let rc_collision = sealbox_7z_sys::sb_archive_extract(
            raw_arc,
            cpp_out_c.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            sealbox_7z_sys::SbConflictPolicy::Overwrite as u32,
            sealbox_7z_sys::SB_EXTRACT_PRESERVE_PATHS,
            None,
            std::ptr::null_mut(),
        );
        assert_eq!(
            rc_collision,
            sealbox_7z_sys::SbStatus::UnsafePath as i32,
            "C++ sb_archive_extract must independently reject file-dir collisions with SB_UNSAFE_PATH"
        );
        assert!(!cpp_out.exists(), "C++ pre-flight collision check must not even create out_dir");

        // Empty output_dir_utf8 -> SB_INVALID_ARG
        let rc_empty_dir = sealbox_7z_sys::sb_archive_extract(
            raw_arc,
            empty_c.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            sealbox_7z_sys::SbConflictPolicy::Overwrite as u32,
            sealbox_7z_sys::SB_EXTRACT_PRESERVE_PATHS,
            None,
            std::ptr::null_mut(),
        );
        assert_eq!(
            rc_empty_dir,
            sealbox_7z_sys::SbStatus::InvalidArg as i32,
            "sb_archive_extract must reject empty output_dir_utf8 with SB_INVALID_ARG"
        );

        // selected_count > 0 && selected_indices == NULL -> SB_INVALID_ARG
        let rc_null_sel = sealbox_7z_sys::sb_archive_extract(
            raw_arc,
            cpp_out_c.as_ptr(),
            std::ptr::null(),
            2,
            0,
            0,
            sealbox_7z_sys::SbConflictPolicy::Overwrite as u32,
            sealbox_7z_sys::SB_EXTRACT_PRESERVE_PATHS,
            None,
            std::ptr::null_mut(),
        );
        assert_eq!(
            rc_null_sel,
            sealbox_7z_sys::SbStatus::InvalidArg as i32,
            "sb_archive_extract must reject selected_count > 0 with NULL selected_indices"
        );

        sealbox_7z_sys::sb_archive_close(raw_arc);
        sealbox_7z_sys::sb_engine_destroy(raw_eng);
    }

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
fn e2e_update_archive_rejects_reparse_output_target_and_leaves_no_temps() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("update_reparse_guard");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let f1 = src_dir.join("a.txt");
    let f2 = src_dir.join("b.txt");
    std::fs::write(&f1, b"alpha").unwrap();
    std::fs::write(&f2, b"beta").unwrap();

    let arc = work.join("base.zip");
    let cancel = CancelToken::new();
    let items_a = collect_compress_items(std::slice::from_ref(&f1)).unwrap();
    engine
        .compress(
            &arc,
            &items_a,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress base.zip");

    let victim_dir = work.join("victim");
    std::fs::create_dir_all(&victim_dir).unwrap();
    let trap_out = work.join("trap_out.zip");
    let mk = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &trap_out.to_string_lossy(),
            &victim_dir.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(mk.status.success());

    let add_b = collect_compress_items(std::slice::from_ref(&f2))
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let res = engine.update_archive(
        &arc,
        &trap_out,
        None,
        &[UpdateOperation::Keep(0), UpdateOperation::Add(add_b)],
        &CompressOptions {
            format: ArchiveFormat::Zip,
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    let _ = std::fs::remove_dir(&trap_out);

    assert!(
        matches!(res, Err(SealBoxError::UnsafePath(_))),
        "sb_archive_update MUST refuse reparse/symlink output target with UnsafePath, got: {res:?}"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&work)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".sb_tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "sb_archive_update left staging temps behind: {leftovers:?}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_windows_motw_propagated_on_crc_error_and_mid_stream_abort() {
    #[cfg(not(target_os = "windows"))]
    {
        eprintln!("Note: Windows MotW CRC/abort propagation test is a no-op on non-Windows targets");
        return;
    }

    #[cfg(target_os = "windows")]
    {
        let Some(engine) = load_native_engine() else {
            return;
        };

        let work = make_temp_dir("motw_crc_and_abort");
        let cancel = CancelToken::new();
        let motw_tag = "[ZoneTransfer]\r\nZoneId=3\r\n";

        // 1. Deliberately flip 1 byte in a stored ZIP entry payload so 7-Zip writes 100% of
        //    the payload to disk and then calls SetOperationResult(kCRCError).
        //    Extracted file MUST still carry :Zone.Identifier (CVE-2025-0411 / KVE-2026-0743).
        let src_dir = work.join("src_crc");
        std::fs::create_dir_all(&src_dir).unwrap();
        let payload_src = src_dir.join("payload.bin");
        let payload_bytes = vec![0x5Au8; 16 * 1024];
        std::fs::write(&payload_src, &payload_bytes).unwrap();

        let crc_zip = work.join("bad_crc.zip");
        let items = collect_compress_items(std::slice::from_ref(&payload_src)).unwrap();
        engine
            .compress(
                &crc_zip,
                &items,
                &CompressOptions {
                    format: ArchiveFormat::Zip,
                    method: CompressionMethod::Store,
                    level: Some(0),
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("compress stored bad_crc.zip");

        let mut zip_bytes = std::fs::read(&crc_zip).unwrap();
        assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
        let fname_len = u16::from_le_bytes([zip_bytes[26], zip_bytes[27]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[28], zip_bytes[29]]) as usize;
        let flip_idx = 30 + fname_len + extra_len + 64;
        assert_eq!(zip_bytes[flip_idx], 0x5Au8);
        zip_bytes[flip_idx] ^= 0x01;
        std::fs::write(&crc_zip, &zip_bytes).unwrap();
        std::fs::write(zone_identifier_ads_path(&crc_zip), motw_tag)
            .expect("write :Zone.Identifier onto bad_crc.zip");

        let out_crc = work.join("out_crc");
        let crc_res = engine.extract(
            &ArchiveSource::Path(crc_zip.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_crc.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        );
        assert!(
            crc_res.is_err(),
            "corrupted-CRC extraction must return an error, got: {crc_res:?}"
        );
        let extracted_bad = out_crc.join("payload.bin");
        assert!(
            extracted_bad.is_file(),
            "expected 7-Zip to write payload bytes before CRC mismatch"
        );
        let bad_ads = std::fs::read_to_string(zone_identifier_ads_path(&extracted_bad))
            .expect("CRC-failed extracted file MUST STILL have :Zone.Identifier MotW");
        assert!(
            bad_ads.contains("ZoneId=3"),
            "expected ZoneId=3 on CRC-failed extracted file, got: {bad_ads:?}"
        );

        // 2. Single-stream .zst archive hitting `max_total_uncompressed_bytes` mid-stream
        //    (ZstdHandler reports unknown/0 kSize, so FileOutStream::Write writes partial payload
        //    and returns E_ABORT before SetOperationResult(kOK)).
        //    Any partial file left on disk MUST STILL carry :Zone.Identifier.
        let src_abort = work.join("src_abort");
        std::fs::create_dir_all(&src_abort).unwrap();
        let big_src = src_abort.join("big.bin");
        std::fs::write(&big_src, vec![0x33u8; 256 * 1024]).unwrap();

        let abort_zst = work.join("big.bin.zst");
        let big_items = collect_compress_items(std::slice::from_ref(&big_src)).unwrap();
        engine
            .compress(
                &abort_zst,
                &big_items,
                &CompressOptions {
                    format: ArchiveFormat::Zstd,
                    level: Some(3),
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("compress big.bin.zst");
        std::fs::write(zone_identifier_ads_path(&abort_zst), motw_tag)
            .expect("write :Zone.Identifier onto big.bin.zst");

        let out_abort = work.join("out_abort");
        let abort_res = engine.extract(
            &ArchiveSource::Path(abort_zst.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_abort.to_string_lossy().into_owned(),
                max_total_uncompressed_bytes: Some(4096),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        );
        assert!(
            matches!(abort_res, Err(SealBoxError::LimitExceeded(_))),
            "mid-stream byte cap hit must return LimitExceeded, got: {abort_res:?}"
        );
        let partial_file = out_abort.join("big.bin");
        assert!(
            partial_file.is_file(),
            "expected partial file on disk after mid-stream E_ABORT"
        );
        let abort_ads = std::fs::read_to_string(zone_identifier_ads_path(&partial_file))
            .expect("mid-stream aborted partial file MUST STILL have :Zone.Identifier MotW");
        assert!(
            abort_ads.contains("ZoneId=3"),
            "expected ZoneId=3 on mid-stream aborted partial file, got: {abort_ads:?}"
        );

        let _ = std::fs::remove_dir_all(&work);
    }
}

#[test]
fn e2e_compress_and_split_reject_reparse_or_symlink_output_target() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("compress_reparse_guard");
    let src_file = work.join("hello.txt");
    std::fs::write(&src_file, vec![b'X'; 8192]).unwrap();
    let items = collect_compress_items(std::slice::from_ref(&src_file)).unwrap();
    let cancel = CancelToken::new();

    let victim_dir = work.join("victim");
    std::fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = work.join("victim_file.txt");
    std::fs::write(&victim_file, b"DO-NOT-CLOBBER").unwrap();

    // 1. Single-volume compress output is a symlink / Windows NTFS junction.
    let trap_zip = work.join("trap_single.zip");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_file, &trap_zip).unwrap();
    #[cfg(windows)]
    {
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &trap_zip.to_string_lossy(),
                &victim_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn mklink /J");
        assert!(mk.status.success());
    }

    let single_res = engine.compress(
        &trap_zip,
        &items,
        &CompressOptions {
            format: ArchiveFormat::Zip,
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&trap_zip);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&trap_zip);

    assert!(
        matches!(single_res, Err(SealBoxError::UnsafePath(_))),
        "compress MUST reject symlink/reparse output target with UnsafePath, got: {single_res:?}"
    );
    assert_eq!(std::fs::read(&victim_file).unwrap(), b"DO-NOT-CLOBBER");

    // 2. Split-volume compress where `<base>.001` is a pre-planted symlink / Windows junction.
    let split_base = work.join("split_out.7z");
    let trap_vol1 = work.join("split_out.7z.001");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_file, &trap_vol1).unwrap();
    #[cfg(windows)]
    {
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &trap_vol1.to_string_lossy(),
                &victim_dir.to_string_lossy(),
            ])
            .output()
            .expect("spawn mklink /J");
        assert!(mk.status.success());
    }

    let split_res = engine.compress(
        &split_base,
        &items,
        &CompressOptions {
            format: ArchiveFormat::SevenZip,
            volume_size_bytes: Some(4096),
            ..CompressOptions::default()
        },
        &cancel,
        &|_| {},
    );
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&trap_vol1);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&trap_vol1);

    assert!(
        matches!(split_res, Err(SealBoxError::UnsafePath(_))),
        "split compress MUST reject symlink/reparse .001 volume target with UnsafePath, got: {split_res:?}"
    );
    assert_eq!(std::fs::read(&victim_file).unwrap(), b"DO-NOT-CLOBBER");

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
fn e2e_vault_save_discovered_password_deduplicates_across_random_nonces() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("vault_save_discovered_e2e");
    let src_dir = work.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload_file = src_dir.join("secret_doc.txt");
    std::fs::write(&payload_file, b"Confidential Stage 3 E2E vault test payload").unwrap();
    let items = collect_compress_items(std::slice::from_ref(&payload_file)).unwrap();
    let cancel = CancelToken::new();

    let pass_a = SecretPassword::new("VaultDisc#Alpha2026!");
    let pass_b = SecretPassword::new("VaultDisc#Beta2026!");
    let pass_c = SecretPassword::new("VaultDisc#Gamma2026!");

    let arc_a = work.join("release_alpha.7z");
    let arc_b = work.join("release_beta.7z");
    for (arc, pwd) in [(&arc_a, &pass_a), (&arc_b, &pass_b)] {
        engine
            .compress(
                arc,
                &items,
                &CompressOptions {
                    format: ArchiveFormat::SevenZip,
                    method: CompressionMethod::Lzma2,
                    level: Some(3),
                    threads: 2,
                    password: Some(pwd.clone()),
                    encrypt_headers: true,
                    solid: true,
                    ..CompressOptions::default()
                },
                &cancel,
                &|_| {},
            )
            .expect("compress encrypted .7z for vault discovery E2E");
    }

    let vault_path = work.join("discovered_e2e.sbvault");
    let master = SecretPassword::new("Stage3VaultMaster#2026");
    let vault = SqlitePasswordVault::open(&vault_path, &master).expect("open vault");

    // 1. First discovery inserts once and returns was_new = true.
    let (id_a, was_new_a) = vault
        .save_discovered_password("shared_release.7z", &pass_a, &["alpha".into()])
        .expect("first save_discovered_password");
    assert!(was_new_a, "first insert must return was_new = true");

    // 2. Duplicate secret value under BOTH same label and a different label returns was_new = false
    //    even though AES-256-GCM encrypts every row with a fresh random 96-bit nonce.
    let (dup_same_id, was_new_dup_same) = vault
        .save_discovered_password("shared_release.7z", &pass_a, &["dup".into()])
        .expect("duplicate save with same label");
    assert_eq!(dup_same_id, id_a);
    assert!(!was_new_dup_same, "duplicate secret must return was_new = false");

    let (dup_other_id, was_new_dup_other) = vault
        .save_discovered_password("mirror_download.7z", &pass_a, &["mirror".into()])
        .expect("duplicate save with different label");
    assert_eq!(dup_other_id, id_a);
    assert!(
        !was_new_dup_other,
        "duplicate secret under another label must return was_new = false"
    );
    assert_eq!(vault.list_records().unwrap().len(), 1);

    // 3. Different secret with colliding suggested label MUST disambiguate instead of overwriting!
    let (id_b, was_new_b) = vault
        .save_discovered_password("shared_release.7z", &pass_b, &["beta".into()])
        .expect("save colliding label for pass_b");
    assert!(was_new_b);
    assert_ne!(id_b, id_a);

    let (id_c, was_new_c) = vault
        .save_discovered_password("shared_release.7z", &pass_c, &["gamma".into()])
        .expect("save colliding label for pass_c");
    assert!(was_new_c);
    assert_ne!(id_c, id_a);
    assert_ne!(id_c, id_b);

    // Re-discovering pass_b under any label deduplicates back to id_b with was_new = false.
    let (dup_b_id, was_new_dup_b) = vault
        .save_discovered_password("shared_release.7z", &pass_b, &[])
        .expect("duplicate save for pass_b");
    assert_eq!(dup_b_id, id_b);
    assert!(!was_new_dup_b);

    let records = vault.list_records().unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].label, "shared_release.7z");
    assert_eq!(records[1].label, "shared_release.7z (2)");
    assert_eq!(records[2].label, "shared_release.7z (3)");

    // None of the existing passwords were overwritten.
    assert_eq!(vault.get_secret(id_a).unwrap().expose(), pass_a.expose());
    assert_eq!(vault.get_secret(id_b).unwrap().expose(), pass_b.expose());
    assert_eq!(vault.get_secret(id_c).unwrap().expose(), pass_c.expose());

    // 4. Verify on-disk SQLite rows use distinct random 12-byte AES-GCM nonces and store zero plaintext.
    vault.checkpoint().expect("checkpoint vault WAL");
    {
        let raw_conn = rusqlite::Connection::open_with_flags(
            &vault_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open vault read-only via rusqlite");
        let mut stmt = raw_conn
            .prepare("SELECT secret_nonce, secret_ct FROM passwords WHERE deleted = 0 ORDER BY id ASC")
            .unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        let nonces: std::collections::HashSet<&[u8]> =
            rows.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(nonces.len(), 3, "each stored record must have a distinct random nonce");
        for (nonce, ct) in &rows {
            assert_eq!(nonce.len(), 12, "AES-256-GCM nonce must be 12 bytes");
            assert!(
                !ct.windows(pass_a.expose().len()).any(|w| w == pass_a.expose().as_bytes())
                    && !ct.windows(pass_b.expose().len()).any(|w| w == pass_b.expose().as_bytes())
                    && !ct.windows(pass_c.expose().len()).any(|w| w == pass_c.expose().as_bytes()),
                "SQLite ciphertext must never contain plaintext passwords"
            );
        }
    }

    // 5. Reopen vault from disk: deduplication persists AND parallel probing unlocks both real .7z archives!
    drop(vault);
    let reopened = SqlitePasswordVault::open(&vault_path, &master).expect("reopen vault");
    assert_eq!(
        reopened
            .save_discovered_password("after_reopen.7z", &pass_a, &[])
            .unwrap(),
        (id_a, false)
    );
    assert_eq!(
        reopened
            .save_discovered_password("after_reopen.7z", &pass_b, &[])
            .unwrap(),
        (id_b, false)
    );

    for (arc_path, filename, expected_id, expected_pwd) in [
        (&arc_a, "release_alpha.7z", id_a, &pass_a),
        (&arc_b, "release_beta.7z", id_b, &pass_b),
    ] {
        let src = ArchiveSource::Path(arc_path.to_string_lossy().into_owned());
        let ctx = RankingContext {
            archive_filename: filename.to_string(),
            source_hint: None,
            now_unix: 1_765_100_000,
        };
        let candidates = reopened.ranked_probe_candidates(&ctx).unwrap();
        assert_eq!(candidates.len(), 3);
        let outcome = probe_passwords_parallel(&engine, &src, &candidates, None, 2, &cancel)
            .expect("probe_passwords_parallel failed");
        assert_eq!(outcome.matched_record_id, Some(expected_id));
        assert_eq!(
            outcome.matched_secret.expect("missing matched secret").expose(),
            expected_pwd.expose()
        );
    }

    drop(reopened);
    let _ = std::fs::remove_dir_all(&work);
}

/// Builds a minimal valid Store-method ZIP archive with raw filename bytes and GP bit 11 = 0
/// (legacy non-UTF-8 code page mode).
fn build_raw_store_zip(filename_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let name_len = u16::try_from(filename_bytes.len()).expect("filename len fits u16");
    let data_len = u32::try_from(payload.len()).expect("payload len fits u32");

    let mut out = Vec::new();

    // Local File Header (PK\x03\x04)
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flags (bit 11 = 0)
    out.extend_from_slice(&0u16.to_le_bytes()); // compression method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
    out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(filename_bytes);
    out.extend_from_slice(payload);

    let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");

    // Central Directory File Header (PK\x01\x02)
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flags (bit 11 = 0)
    out.extend_from_slice(&0u16.to_le_bytes()); // compression method = Store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external file attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(filename_bytes);

    let cd_size = u32::try_from(out.len()).expect("total len fits u32") - cd_offset;

    // End of Central Directory Record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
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

#[test]
fn e2e_archive_diff_metadata_text_and_extract_changed() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("diff_e2e");
    let left_dir = work.join("left");
    let right_dir = work.join("right");
    std::fs::create_dir_all(left_dir.join("docs")).unwrap();
    std::fs::create_dir_all(right_dir.join("docs")).unwrap();

    // Shared unchanged file (identical content + identical mtime)
    let unchanged_l = left_dir.join("unchanged.txt");
    let unchanged_r = right_dir.join("unchanged.txt");
    std::fs::write(&unchanged_l, "same content across versions\n").unwrap();
    std::fs::write(&unchanged_r, "same content across versions\n").unwrap();

    // Timestamp-only file (identical content, different mtimes)
    let ts_l = left_dir.join("touched.txt");
    let ts_r = right_dir.join("touched.txt");
    std::fs::write(&ts_l, "only timestamp changed\n").unwrap();
    std::fs::write(&ts_r, "only timestamp changed\n").unwrap();

    // Modified multi-line text file
    let mod_l = left_dir.join("docs/changelog.txt");
    let mod_r = right_dir.join("docs/changelog.txt");
    std::fs::write(
        &mod_l,
        "line 1: header\nline 2: old value\nline 3: keep\nline 4: tail\n",
    )
    .unwrap();
    std::fs::write(
        &mod_r,
        "line 1: header\nline 2: new value\nline 3: keep\nline 4: tail\nline 5: added line\n",
    )
    .unwrap();

    // Removed file (left only)
    let removed_l = left_dir.join("obsolete.txt");
    std::fs::write(&removed_l, "removed in right archive\n").unwrap();

    // Added file (right only)
    let added_r = right_dir.join("docs/new_feature.txt");
    std::fs::write(&added_r, "brand new feature notes\n").unwrap();

    // Binary file modified across versions (for NUL rejection check in text diff)
    let bin_l = left_dir.join("blob.bin");
    let bin_r = right_dir.join("blob.bin");
    std::fs::write(&bin_l, [0x00, 0x01, 0x02, 0x03]).unwrap();
    std::fs::write(&bin_r, [0x00, 0x01, 0xFF, 0xFE]).unwrap();

    let mut left_items = collect_compress_items(&[
        unchanged_l,
        ts_l,
        left_dir.join("docs"),
        removed_l,
        bin_l,
    ])
    .unwrap();
    for item in &mut left_items {
        item.modified_unix_secs = 1_700_000_000;
    }

    let mut right_items = collect_compress_items(&[
        unchanged_r,
        ts_r,
        right_dir.join("docs"),
        bin_r,
    ])
    .unwrap();
    for item in &mut right_items {
        item.modified_unix_secs = if item.archive_path == "touched.txt" {
            1_710_000_000
        } else {
            1_700_000_000
        };
    }

    let cancel = CancelToken::new();
    let left_arc = work.join("left.7z");
    let right_arc = work.join("right.7z");
    let right_pw = SecretPassword::new("RightDiffPass#2026");

    engine
        .compress(
            &left_arc,
            &left_items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                encrypt_headers: false,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress left.7z failed");

    engine
        .compress(
            &right_arc,
            &right_items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new(right_pw.expose())),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress right.7z failed");

    let left_src = ArchiveSource::Path(left_arc.to_string_lossy().into_owned());
    let right_src = ArchiveSource::Path(right_arc.to_string_lossy().into_owned());

    // 1. Metadata diff (ignoring directories to focus on file entries)
    let report = diff_archives(
        &engine,
        &left_src,
        None,
        &right_src,
        Some(&right_pw),
        &ArchiveDiffOptions {
            ignore_timestamps: false,
            ignore_directories: true,
            case_insensitive_paths: false,
        },
    )
    .expect("diff_archives failed");

    assert_eq!(report.summary.added, 1, "summary: {:?}", report.summary);
    assert_eq!(report.summary.removed, 1, "summary: {:?}", report.summary);
    assert_eq!(report.summary.modified, 2, "summary: {:?}", report.summary);
    assert_eq!(
        report.summary.timestamp_only, 1,
        "summary: {:?}",
        report.summary
    );
    assert_eq!(report.summary.unchanged, 1, "summary: {:?}", report.summary);

    assert_eq!(
        report.find_entry("docs/new_feature.txt").unwrap().status,
        DiffStatus::Added
    );
    assert_eq!(
        report.find_entry("obsolete.txt").unwrap().status,
        DiffStatus::Removed
    );
    assert_eq!(
        report.find_entry("docs/changelog.txt").unwrap().status,
        DiffStatus::Modified
    );
    assert_eq!(
        report.find_entry("blob.bin").unwrap().status,
        DiffStatus::Modified
    );
    assert_eq!(
        report.find_entry("touched.txt").unwrap().status,
        DiffStatus::TimestampOnly
    );
    assert_eq!(
        report.find_entry("unchanged.txt").unwrap().status,
        DiffStatus::Unchanged
    );

    // 2. `--ignore-timestamps` collapses TimestampOnly -> Unchanged
    let report_no_ts = diff_archives(
        &engine,
        &left_src,
        None,
        &right_src,
        Some(&right_pw),
        &ArchiveDiffOptions {
            ignore_timestamps: true,
            ignore_directories: true,
            case_insensitive_paths: false,
        },
    )
    .expect("diff_archives ignore_timestamps failed");
    assert_eq!(report_no_ts.summary.timestamp_only, 0);
    assert_eq!(report_no_ts.summary.unchanged, 2);

    // 3. In-memory unified text diff on modified text entry
    let changelog_entry = report.find_entry("docs/changelog.txt").unwrap();
    let text_diff = diff_archive_entry_text(
        &engine,
        &left_src,
        None,
        &right_src,
        Some(&right_pw),
        changelog_entry,
        &TextDiffOptions::default(),
        &cancel,
    )
    .expect("diff_archive_entry_text failed");
    assert!(!text_diff.is_identical());
    assert_eq!(text_diff.removed_lines, 1);
    assert_eq!(text_diff.added_lines, 2);
    let unified = text_diff.to_unified_diff();
    assert!(unified.contains("-line 2: old value"), "unified:\n{unified}");
    assert!(unified.contains("+line 2: new value"), "unified:\n{unified}");
    assert!(unified.contains("+line 5: added line"), "unified:\n{unified}");

    // Binary entry is rejected cleanly by text diff
    let blob_entry = report.find_entry("blob.bin").unwrap();
    let bin_err = diff_archive_entry_text(
        &engine,
        &left_src,
        None,
        &right_src,
        Some(&right_pw),
        blob_entry,
        &TextDiffOptions::default(),
        &cancel,
    );
    assert!(
        matches!(bin_err, Err(SealBoxError::UnsupportedFormat(_))),
        "expected UnsupportedFormat on binary diff, got {bin_err:?}"
    );

    // 4. Selective changed-only extraction materializes ONLY Added + Modified entries
    let changed_out = work.join("changed_only");
    std::fs::create_dir_all(&changed_out).unwrap();
    let extracted = extract_changed_entries(
        &engine,
        &right_src,
        Some(&right_pw),
        &report,
        &ExtractOptions {
            output_dir: changed_out.to_string_lossy().into_owned(),
            threads: 2,
            ..ExtractOptions::default()
        },
        &cancel,
        &|_| {},
    )
    .expect("extract_changed_entries failed");

    assert_eq!(extracted.extracted_indices.len(), 3);
    assert_eq!(
        std::fs::read_to_string(changed_out.join("docs/new_feature.txt")).unwrap(),
        "brand new feature notes\n"
    );
    assert_eq!(
        std::fs::read_to_string(changed_out.join("docs/changelog.txt")).unwrap(),
        "line 1: header\nline 2: new value\nline 3: keep\nline 4: tail\nline 5: added line\n"
    );
    assert_eq!(
        std::fs::read(changed_out.join("blob.bin")).unwrap(),
        vec![0x00, 0x01, 0xFF, 0xFE]
    );
    assert!(!changed_out.join("unchanged.txt").exists());
    assert!(!changed_out.join("touched.txt").exists());
    assert!(!changed_out.join("obsolete.txt").exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_archive_grep_literal_regex_and_binary_skip() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("grep_e2e");
    let src_dir = work.join("src");
    std::fs::create_dir_all(src_dir.join("logs")).unwrap();
    std::fs::create_dir_all(src_dir.join("docs")).unwrap();
    std::fs::create_dir_all(src_dir.join("assets")).unwrap();

    std::fs::write(
        src_dir.join("logs/server.log"),
        "INFO boot sealbox daemon\nWARN-503 upstream slow\nERR-404 missing resource\nINFO shutdown\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("docs/guide.txt"),
        "Welcome to SealBox 中文全文检索测试\nContact ops on ERR-500 failure.\n",
    )
    .unwrap();
    // Binary payload deliberately containing NUL bytes AND the searchable needle "ERR-404"
    let mut bin_blob = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0x00, 0x00, 0x0D];
    bin_blob.extend_from_slice(b"ERR-404 SealBox hidden inside binary");
    std::fs::write(src_dir.join("assets/blob.bin"), &bin_blob).unwrap();

    let items = collect_compress_items(&[
        src_dir.join("logs"),
        src_dir.join("docs"),
        src_dir.join("assets"),
    ])
    .unwrap();
    let cancel = CancelToken::new();
    let archive_path = work.join("searchable.7z");
    let archive_pw = SecretPassword::new("GrepPass#2026");

    engine
        .compress(
            &archive_path,
            &items,
            &CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(3),
                threads: 2,
                password: Some(SecretPassword::new(archive_pw.expose())),
                encrypt_headers: true,
                solid: true,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress searchable.7z failed");

    let src = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());

    // 1. Case-insensitive literal search with 1 line of surrounding context + binary skip
    let lit_report = grep_archive(
        &engine,
        &src,
        Some(&archive_pw),
        &GrepPattern::literal("SealBox", false),
        &GrepOptions {
            context_lines: 1,
            ..GrepOptions::default()
        },
        &cancel,
        &|_| {},
    )
    .expect("literal grep_archive failed");

    assert_eq!(lit_report.files_skipped_binary, 1);
    assert_eq!(lit_report.files_scanned, 2);
    assert_eq!(lit_report.files_matched, 2);
    assert_eq!(lit_report.matches.len(), 2);
    assert!(
        lit_report
            .matches
            .iter()
            .all(|m| m.entry_path != "assets/blob.bin"),
        "binary file must be skipped: {:?}",
        lit_report.matches
    );
    let log_hit = lit_report
        .matches
        .iter()
        .find(|m| m.entry_path == "logs/server.log")
        .expect("missing logs/server.log match");
    assert_eq!(log_hit.line_number, 1);
    assert_eq!(log_hit.after_context, vec!["WARN-503 upstream slow"]);

    // 2. Regex search across archive (binary file containing "ERR-404" must still be skipped)
    let regex_report = grep_archive(
        &engine,
        &src,
        Some(&archive_pw),
        &GrepPattern::regex(r"ERR-\d+", true),
        &GrepOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("regex grep_archive failed");

    assert_eq!(regex_report.files_skipped_binary, 1);
    assert_eq!(regex_report.matches.len(), 2);
    let matched_slices: Vec<&str> = regex_report
        .matches
        .iter()
        .map(|m| &m.line_text[m.match_start..m.match_end])
        .collect();
    assert!(matched_slices.contains(&"ERR-404"));
    assert!(matched_slices.contains(&"ERR-500"));

    // 3. Glob search scoped via include filter
    let glob_report = grep_archive(
        &engine,
        &src,
        Some(&archive_pw),
        &GrepPattern::glob("*WARN-50*", true),
        &GrepOptions {
            path_filter: FilterOptions {
                include_globs: vec!["logs/**".to_string()],
                ..FilterOptions::default()
            },
            ..GrepOptions::default()
        },
        &cancel,
        &|_| {},
    )
    .expect("glob grep_archive failed");

    assert_eq!(glob_report.files_scanned, 1);
    assert_eq!(glob_report.matches.len(), 1);
    assert_eq!(glob_report.matches[0].entry_path, "logs/server.log");
    assert_eq!(glob_report.matches[0].line_number, 2);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_reproducible_privacy_pack_strips_exif_and_matches_sha256() {
    let Some(engine) = load_native_engine() else {
        return;
    };

    let work = make_temp_dir("repro_e2e");
    let run_a = work.join("run_a");
    let run_b = work.join("run_b");
    std::fs::create_dir_all(run_a.join("photos")).unwrap();
    std::fs::create_dir_all(run_a.join("docs")).unwrap();
    std::fs::create_dir_all(run_b.join("photos")).unwrap();
    std::fs::create_dir_all(run_b.join("docs")).unwrap();

    // Build a real decodable JPEG and inject an APP1 EXIF segment + COM comment after SOI.
    let base_img = DynamicImage::ImageRgba8(RgbaImage::from_pixel(4, 4, Rgba([0xCC, 0x66, 0x33, 0xFF])));
    let mut base_jpeg_cursor = Cursor::new(Vec::new());
    base_img
        .to_rgb8()
        .write_to(&mut base_jpeg_cursor, ImageFormat::Jpeg)
        .expect("encode base jpeg");
    let base_jpeg = base_jpeg_cursor.into_inner();
    assert_eq!(&base_jpeg[..2], &[0xFF, 0xD8]);

    let exif_payload = b"Exif\0\0GPS=37.7749,-122.4194;CameraSerial=SECRET-CAM-999";
    let exif_len = u16::try_from(exif_payload.len() + 2).unwrap();
    let mut dirty_jpeg = Vec::with_capacity(base_jpeg.len() + exif_payload.len() + 32);
    dirty_jpeg.extend_from_slice(&base_jpeg[..2]);
    dirty_jpeg.push(0xFF);
    dirty_jpeg.push(0xE1); // APP1 EXIF
    dirty_jpeg.extend_from_slice(&exif_len.to_be_bytes());
    dirty_jpeg.extend_from_slice(exif_payload);
    dirty_jpeg.extend_from_slice(&base_jpeg[2..]);

    let expected_pixels = image::load_from_memory(&dirty_jpeg)
        .expect("decode dirty jpeg")
        .to_rgba8();

    let note_bytes = b"Deterministic release artifact payload for SealBox.\n";

    // Write identical payloads into run_a and run_b with DIFFERENT wall-clock mtimes + OS junk.
    let mtime_a = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let mtime_b = UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);

    for (root, mtime) in [(&run_a, mtime_a), (&run_b, mtime_b)] {
        let jpg_path = root.join("photos/sample.jpg");
        let txt_path = root.join("docs/readme.txt");
        let junk_path = root.join(".DS_Store");
        std::fs::write(&jpg_path, &dirty_jpeg).unwrap();
        std::fs::write(&txt_path, note_bytes).unwrap();
        std::fs::write(&junk_path, b"macos-finder-junk").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&jpg_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&txt_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    // Collect items in deliberately different input orders across run_a vs run_b!
    let items_a = collect_compress_items(&[
        run_a.join("photos"),
        run_a.join("docs"),
        run_a.join(".DS_Store"),
    ])
    .unwrap();
    let items_b = collect_compress_items(&[
        run_b.join(".DS_Store"),
        run_b.join("docs"),
        run_b.join("photos"),
    ])
    .unwrap();

    let privacy = PrivacyPackOptions {
        deterministic: true,
        fixed_mtime_unix: 1_704_067_200,
        respect_source_date_epoch: false,
        strip_os_junk: true,
        strip_image_metadata: true,
        strip_owner_metadata: true,
        sort_entries: true,
    };

    let base_opts = CompressOptions {
        format: ArchiveFormat::SevenZip,
        method: CompressionMethod::Lzma2,
        level: Some(5),
        threads: 4, // Deliberately multi-threaded in base_opts; deterministic mode must force 1.
        encrypt_headers: false,
        solid: true,
        ..CompressOptions::default()
    };

    let cancel = CancelToken::new();
    let arc_a = work.join("release_a.7z");
    let arc_b = work.join("release_b.7z");

    let summary_a = compress_reproducible(
        &engine,
        &arc_a,
        &items_a,
        &base_opts,
        &privacy,
        &cancel,
        &|_| {},
    )
    .expect("compress_reproducible run_a failed");
    let summary_b = compress_reproducible(
        &engine,
        &arc_b,
        &items_b,
        &base_opts,
        &privacy,
        &cancel,
        &|_| {},
    )
    .expect("compress_reproducible run_b failed");

    assert_eq!(summary_a.images_stripped_count, 1);
    assert_eq!(summary_b.images_stripped_count, 1);
    assert!(summary_a.total_metadata_bytes_stripped >= exif_payload.len() as u64);
    assert_eq!(summary_a.junk_excluded_count, 1);
    assert_eq!(summary_b.junk_excluded_count, 1);

    // 1. Byte-for-byte identical SHA-256 across both runs!
    let hash_a = hash::compute_file_hashes(&arc_a, &[HashAlgorithm::Sha256], &cancel, &|_, _| {})
        .expect("hash arc_a failed");
    let hash_b = hash::compute_file_hashes(&arc_b, &[HashAlgorithm::Sha256], &cancel, &|_, _| {})
        .expect("hash arc_b failed");
    assert_eq!(
        hash_a.digests[0].hex, hash_b.digests[0].hex,
        "deterministic .7z archives must have identical SHA-256"
    );
    assert_eq!(
        std::fs::read(&arc_a).unwrap(),
        std::fs::read(&arc_b).unwrap(),
        "deterministic .7z archives must be byte-for-byte identical"
    );

    // 2. Inspect archive entries: .DS_Store excluded, EXIF stripped from sample.jpg, pixels preserved!
    let src_a = ArchiveSource::Path(arc_a.to_string_lossy().into_owned());
    let entries = engine.list_entries(&src_a, None).unwrap();
    assert!(!entries.iter().any(|e| e.path.contains(".DS_Store")));
    let jpg_entry = entries
        .iter()
        .find(|e| e.path == "photos/sample.jpg")
        .expect("missing photos/sample.jpg in archive");
    assert_eq!(jpg_entry.modified_unix_secs, Some(1_704_067_200));

    let extracted_jpg = engine
        .extract_entry_to_mem(&src_a, None, jpg_entry.index, 1024 * 1024, &cancel)
        .expect("extract sample.jpg to mem failed");
    assert!(
        !extracted_jpg.windows(4).any(|w| w == b"Exif"),
        "EXIF APP1 header must be stripped from archived JPEG"
    );
    assert!(
        !extracted_jpg.windows(10).any(|w| w == b"SECRET-CAM"),
        "camera serial EXIF payload must be stripped from archived JPEG"
    );
    assert!(extracted_jpg.len() < dirty_jpeg.len());

    // Decoded pixels must remain bit-exact (lossless stripping)
    let actual_pixels = image::load_from_memory(&extracted_jpg)
        .expect("decode stripped archived jpeg")
        .to_rgba8();
    assert_eq!(actual_pixels, expected_pixels);

    // Original source JPEG on disk must remain untouched (staged lazily in SecureTempDir)
    assert_eq!(std::fs::read(run_a.join("photos/sample.jpg")).unwrap(), dirty_jpeg);

    let _ = std::fs::remove_dir_all(&work);
}
