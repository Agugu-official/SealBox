use sealbox_core::{
    SealBoxError,
    archive::{
        ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ExtractOptions,
        UpdateOperation, collect_compress_items,
    },
    engine::{ArchiveEngine, ArchiveSource},
    security::{ZipBombPolicy, ZipBombTracker, assess_archive_bomb_risk},
};

use crate::common::{
    TarEntrySpec, build_multi_entry_tar, build_synthetic_stored_zip,
    build_synthetic_stored_zip_with_attrs, build_zip64_overflow_archive, dir_total_file_bytes,
    generate_incompressible_bytes, load_native_engine, make_temp_dir, zone_identifier_ads_path,
};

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
