#![cfg(all(feature = "native-7z", target_os = "macos"))]

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sealbox_core::{
    archive::{
        ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ExtractOptions,
        collect_compress_items,
    },
    engine::{ArchiveEngine, ArchiveSource},
    sevenzip::SevenZipEngine,
};

static MACOS_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = MACOS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "sealbox_macos_e2e_{label}_{}_{nanos:x}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create macOS temp dir");
    dir
}

fn load_macos_native_engine() -> Option<SevenZipEngine> {
    if let Ok(engine) = SevenZipEngine::load_auto() {
        return Some(engine);
    }
    eprintln!("Skipping macOS quarantine E2E: native 7z.so/7z.dylib not found (set SEALBOX_7Z_LIB)");
    None
}

fn set_quarantine_xattr(path: &Path, value: &str) {
    let out = Command::new("/usr/bin/xattr")
        .args(["-w", "com.apple.quarantine", value])
        .arg(path)
        .output()
        .expect("invoke /usr/bin/xattr -w");
    assert!(
        out.status.success(),
        "xattr -w failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn read_quarantine_xattr(path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(path)
        .output()
        .expect("invoke /usr/bin/xattr -p");
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[test]
fn e2e_macos_quarantine_direct_nested_and_fd_propagation() {
    let Some(engine) = load_macos_native_engine() else {
        return;
    };

    let work = make_temp_dir("quarantine_propagation");
    let cancel = CancelToken::new();

    // Build inner.zip containing nested/payload.txt, then outer.zip containing inner.zip + direct.txt.
    let inner_src = work.join("inner_src");
    std::fs::create_dir_all(inner_src.join("nested")).unwrap();
    std::fs::write(inner_src.join("nested/payload.txt"), b"nested-payload").unwrap();

    let inner_zip = work.join("inner.zip");
    let inner_items = collect_compress_items(&[inner_src.join("nested")]).unwrap();
    engine
        .compress(
            &inner_zip,
            &inner_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress inner.zip");

    let direct_txt = work.join("direct.txt");
    std::fs::write(&direct_txt, b"direct-payload").unwrap();
    let outer_zip = work.join("outer.zip");
    let outer_items = collect_compress_items(&[inner_zip.clone(), direct_txt]).unwrap();
    engine
        .compress(
            &outer_zip,
            &outer_items,
            &CompressOptions {
                format: ArchiveFormat::Zip,
                ..CompressOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("compress outer.zip");

    let quarantine_tag = "0081;65a00000;Safari;12345678-1234-1234-1234-1234567890AB";
    set_quarantine_xattr(&outer_zip, quarantine_tag);
    assert_eq!(
        read_quarantine_xattr(&outer_zip).as_deref(),
        Some(quarantine_tag)
    );

    // 1. Direct path extraction propagates com.apple.quarantine to extracted files & nested archive.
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
        .expect("extract outer.zip by path");

    assert_eq!(
        read_quarantine_xattr(&out_outer.join("direct.txt")).as_deref(),
        Some(quarantine_tag),
        "direct extracted file must inherit com.apple.quarantine"
    );
    let extracted_inner = out_outer.join("inner.zip");
    assert_eq!(
        read_quarantine_xattr(&extracted_inner).as_deref(),
        Some(quarantine_tag),
        "extracted nested archive must inherit com.apple.quarantine"
    );

    // 2. Transitive nested extraction propagates com.apple.quarantine to grandchild files.
    let out_inner = work.join("out_inner");
    engine
        .extract(
            &ArchiveSource::Path(extracted_inner.to_string_lossy().into_owned()),
            None,
            &ExtractOptions {
                output_dir: out_inner.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract nested inner.zip");
    assert_eq!(
        read_quarantine_xattr(&out_inner.join("nested/payload.txt")).as_deref(),
        Some(quarantine_tag),
        "nested grandchild payload must transitively inherit com.apple.quarantine"
    );

    // 3. Descriptor-based extraction (`ArchiveSource::FileDescriptor` -> `sb_archive_open_fd`) must also
    // read `fgetxattr(fd, "com.apple.quarantine")` and propagate it to extracted files.
    let fd_file = File::open(&outer_zip).expect("open outer.zip fd");
    let out_fd = work.join("out_fd");
    engine
        .extract(
            &ArchiveSource::FileDescriptor {
                fd: fd_file.as_raw_fd(),
                display_name: "outer.zip".to_string(),
            },
            None,
            &ExtractOptions {
                output_dir: out_fd.to_string_lossy().into_owned(),
                ..ExtractOptions::default()
            },
            &cancel,
            &|_| {},
        )
        .expect("extract outer.zip via sb_archive_open_fd");
    drop(fd_file);

    assert_eq!(
        read_quarantine_xattr(&out_fd.join("direct.txt")).as_deref(),
        Some(quarantine_tag),
        "sb_archive_open_fd extraction must propagate com.apple.quarantine"
    );

    // 4. CRC-corrupted extraction (`SetOperationResult(kCRCError)`) must STILL tag the extracted
    // file with `com.apple.quarantine` (no MotW/quarantine bypass via flipped CRC bit).
    let bad_src = work.join("bad_payload.bin");
    std::fs::write(&bad_src, vec![0x5Au8; 4096]).unwrap();
    let bad_zip = work.join("bad_crc.zip");
    let bad_items = collect_compress_items(std::slice::from_ref(&bad_src)).unwrap();
    engine
        .compress(
            &bad_zip,
            &bad_items,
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
    let mut bad_bytes = std::fs::read(&bad_zip).unwrap();
    assert_eq!(&bad_bytes[0..4], b"PK\x03\x04");
    let fname_len = u16::from_le_bytes([bad_bytes[26], bad_bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bad_bytes[28], bad_bytes[29]]) as usize;
    let flip_idx = 30 + fname_len + extra_len + 32;
    assert_eq!(bad_bytes[flip_idx], 0x5Au8);
    bad_bytes[flip_idx] ^= 0x01;
    std::fs::write(&bad_zip, &bad_bytes).unwrap();
    set_quarantine_xattr(&bad_zip, quarantine_tag);

    let out_bad = work.join("out_bad_crc");
    let bad_res = engine.extract(
        &ArchiveSource::Path(bad_zip.to_string_lossy().into_owned()),
        None,
        &ExtractOptions {
            output_dir: out_bad.to_string_lossy().into_owned(),
            ..ExtractOptions::default()
        },
        &cancel,
        &|_| {},
    );
    assert!(bad_res.is_err(), "corrupted CRC archive must return error");
    let bad_extracted = out_bad.join("bad_payload.bin");
    if bad_extracted.is_file() {
        assert_eq!(
            read_quarantine_xattr(&bad_extracted).as_deref(),
            Some(quarantine_tag),
            "CRC-failed extracted file MUST STILL carry com.apple.quarantine"
        );
    }

    let _ = std::fs::remove_dir_all(&work);
}
