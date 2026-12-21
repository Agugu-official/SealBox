use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ExtractOptions,
        collect_compress_items,
    },
    diff::{
        ArchiveDiffOptions, DiffStatus, TextDiffOptions, diff_archive_entry_text, diff_archives,
        extract_changed_entries,
    },
    encoding::CodepageId,
    engine::{ArchiveEngine, ArchiveSource},
    filter::FilterOptions,
    grep::{GrepOptions, GrepPattern, grep_archive},
    hash::{self, HashAlgorithm, ManifestVerifyStatus},
    keyfile,
    par2::{self, Par2CreateOptions, Par2FileStatus, Par2VolumeScheme},
    password::{PasswordVault, RankingContext, SecretPassword},
    preview::{self, PreviewContent, PreviewLimits},
    prober::probe_passwords_parallel,
    repair,
    reproducible::{PrivacyPackOptions, compress_reproducible},
    sfx::{self, SfxFlavor},
    vault::SqlitePasswordVault,
};

use crate::common::{
    generate_incompressible_bytes, load_native_engine, make_temp_dir, snapshot_dir_tree,
    workspace_native_dir, workspace_native_sfx_stub,
};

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
