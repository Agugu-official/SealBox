#![cfg(all(feature = "native-7z", target_os = "windows"))]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ExtractOptions,
        collect_compress_items,
    },
    engine::{ArchiveEngine, ArchiveSource},
    password::{PasswordVault, RankingContext, SecretPassword},
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    sevenzip::SevenZipEngine,
    tree::VirtualTree,
    vault::SqlitePasswordVault,
};

fn workspace_native_dll() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.join("../../build/native/win-x64/7z.dll")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sealbox_e2e_{}_{}",
        prefix,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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
                password: Some("Secret#Zstd2026".into()),
                encrypt_headers: true,
                solid: true,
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
    assert_eq!(candidates[0].record_id, correct_id);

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
                password: Some("ZipPass#999".into()),
                encrypt_headers: false,
                solid: false,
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
