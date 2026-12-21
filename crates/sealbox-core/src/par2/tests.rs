use std::fs;
use std::io::Write;
use std::path::Path;

use crate::archive::CancelToken;
use crate::SealBoxError;
use super::codec::{
    build_temp_sibling_path, build_volume_path, encode_hex, md5_bytes, write_file_atomic,
};
use super::gf::{GF16_TABLE_LEN, gf16};
use super::packet::{
    FileDescData, HASH_16K_LEN, PACKET_HEADER_LEN, PACKET_MAGIC, PACKET_TYPE_FILE_DESC,
    PACKET_TYPE_IFSC, PACKET_TYPE_MAIN, SliceChecksum, build_packet, compute_file_id,
    encode_file_desc_body, encode_ifsc_body, encode_main_body, parse_main_body,
};
use super::*;
use crate::security::SecureTempDir;

/// Deterministic PRNG (xorshift64*) for reproducible test payloads.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.max(1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let x = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((x >> 56) as u8);
    }
    out
}

#[test]
fn gf16_mul_inv_identity() {
    let gf = gf16();

    // Exact PAR2 generator constant count and leading entries (2^1, 2^2, 2^4, 2^7, 2^8).
    assert_eq!(gf.input_constants.len(), 32_768);
    assert_eq!(gf.input_constant(0), 2);
    assert_eq!(gf.input_constant(1), 4);
    assert_eq!(gf.input_constant(2), 16);
    assert_eq!(gf.input_constant(3), 128);
    assert_eq!(gf.input_constant(4), 256);

    // All 32,768 generator constants must be distinct and non-zero.
    let mut seen = vec![false; GF16_TABLE_LEN];
    for &c in gf.input_constants.iter() {
        assert_ne!(c, 0);
        assert!(!seen[c as usize], "duplicate PAR2 generator constant {c}");
        seen[c as usize] = true;
    }

    // Verify a * inv(a) == 1, div(a, a) == 1, and mul(a, 0) == 0 across ALL 65,535 non-zero elements!
    for a in 1u16..=u16::MAX {
        let inv_a = gf.inv(a);
        assert_eq!(gf.mul(a, inv_a), 1, "failed a * inv(a) == 1 for a={a}");
        assert_eq!(gf.mul(inv_a, a), 1, "failed inv(a) * a == 1 for a={a}");
        assert_eq!(gf.div(a, a), 1, "failed a / a == 1 for a={a}");
        assert_eq!(gf.mul(a, 1), a);
        assert_eq!(gf.mul(a, 0), 0);
        assert_eq!(gf.mul(0, a), 0);
    }

    // Verify split-table `mul_add_slice` matches direct word-by-word `gf.mul` for slices >= 512 bytes.
    let src = pseudo_random_bytes(0xCAFE_BABE, 2048);
    for factor in [0u16, 1, 2, 0x00FF, 0xFF00, 0x1234, 0xBEEF, 0xFFFF] {
        let mut fast = vec![0xA5u8; src.len()];
        let mut slow = vec![0xA5u8; src.len()];
        gf.mul_add_slice(&mut fast, &src, factor);
        for (d, s) in slow.chunks_exact_mut(2).zip(src.chunks_exact(2)) {
            let prod = gf.mul(u16::from_le_bytes([s[0], s[1]]), factor);
            let [p0, p1] = prod.to_le_bytes();
            d[0] ^= p0;
            d[1] ^= p1;
        }
        assert_eq!(fast, slow, "split-table mismatch for factor=0x{factor:04X}");
    }
}

#[test]
fn par2_single_file_multi_slice_corruption_repair() {
    let dir = SecureTempDir::with_prefix("par2-single").expect("temp dir");
    let file_path = dir.path().join("payload.bin");
    let par2_path = dir.path().join("payload.bin.par2");

    // Non-multiple-of-slice-size file (10,333 bytes with 512-byte slices -> 21 slices, last partial).
    let original = pseudo_random_bytes(0x1122_3344, 10_333);
    fs::write(&file_path, &original).expect("write original");

    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 25,
        slice_size: Some(512),
        volume_scheme: Par2VolumeScheme::ExponentialVolumes,
        threads: 2,
    };
    let create_rep =
        create_par2_set(std::slice::from_ref(&file_path), &par2_path, &opts, &cancel)
            .expect("create PAR2 set");
    assert_eq!(create_rep.slice_size, 512);
    assert_eq!(create_rep.total_input_slices, 21);
    assert!(create_rep.recovery_slices_created >= 5);
    assert!(!create_rep.volume_paths.is_empty());

    // Original file must not be mutated during creation.
    assert_eq!(fs::read(&file_path).expect("read original"), original);

    // Clean verification passes.
    let clean_verify = verify_par2_set(&par2_path, &cancel).expect("verify clean");
    assert!(clean_verify.all_intact);
    assert!(clean_verify.repairable);
    assert_eq!(clean_verify.missing_slices, 0);

    // Corrupt 3 distinct slices: slice 0 (start), slice 9 (middle), and slice 20 (partial tail).
    let mut corrupted = original.clone();
    corrupted[17] ^= 0xFF;
    corrupted[9 * 512 + 100] ^= 0xAA;
    corrupted[20 * 512 + 5] ^= 0x55;
    fs::write(&file_path, &corrupted).expect("write corrupted");

    let dmg_verify = verify_par2_set(&par2_path, &cancel).expect("verify damaged");
    assert!(!dmg_verify.all_intact);
    assert!(dmg_verify.repairable);
    assert_eq!(dmg_verify.missing_slices, 3);
    assert_eq!(
        dmg_verify.files,
        vec![(
            "payload.bin".to_string(),
            Par2FileStatus::Damaged {
                valid_slices: 18,
                total_slices: 21,
            }
        )]
    );

    let repair_rep = repair_par2_set(&par2_path, &cancel).expect("repair damaged file");
    assert_eq!(repair_rep.repaired_files, vec!["payload.bin".to_string()]);
    assert_eq!(repair_rep.slices_reconstructed, 3);
    assert!(repair_rep.verified_after_repair);

    // Exact byte-for-byte restoration including exact non-aligned file length!
    let restored = fs::read(&file_path).expect("read restored");
    assert_eq!(restored.len(), original.len());
    assert_eq!(restored, original);
}

#[test]
fn par2_multivolume_whole_file_deletion_reconstruct() {
    let dir = SecureTempDir::with_prefix("par2-multivol").expect("temp dir");
    let f1 = dir.path().join("archive.7z.001");
    let f2 = dir.path().join("archive.7z.002");
    let f3 = dir.path().join("archive.7z.003");
    let par2_path = dir.path().join("archive.7z.par2");

    let d1 = pseudo_random_bytes(0xA001, 4_096);
    let d2 = pseudo_random_bytes(0xA002, 4_096);
    let d3 = pseudo_random_bytes(0xA003, 3_211); // Partial final slice on .003
    fs::write(&f1, &d1).expect("write .001");
    fs::write(&f2, &d2).expect("write .002");
    fs::write(&f3, &d3).expect("write .003");

    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 50,
        slice_size: Some(512),
        volume_scheme: Par2VolumeScheme::UniformVolumes {
            blocks_per_volume: 4,
        },
        threads: 0,
    };
    let create_rep = create_par2_set(
        &[f1.clone(), f2.clone(), f3.clone()],
        &par2_path,
        &opts,
        &cancel,
    )
    .expect("create multivolume PAR2");
    // 8 + 8 + 7 = 23 input slices -> 50% = 12 recovery slices -> 3 uniform volumes of 4 blocks.
    assert_eq!(create_rep.total_input_slices, 23);
    assert_eq!(create_rep.recovery_slices_created, 12);
    assert_eq!(create_rep.volume_paths.len(), 3);

    // Completely DELETE .002!
    fs::remove_file(&f2).expect("delete .002");
    assert!(!f2.exists());

    let verify_rep = verify_par2_set(&par2_path, &cancel).expect("verify missing .002");
    assert!(!verify_rep.all_intact);
    assert!(verify_rep.repairable);
    assert_eq!(verify_rep.missing_slices, 8);
    assert_eq!(verify_rep.available_recovery_slices, 12);
    assert!(verify_rep.files.iter().any(|(name, status)| {
        name == "archive.7z.002" && *status == Par2FileStatus::Missing { total_slices: 8 }
    }));

    let repair_rep = repair_par2_set(&par2_path, &cancel).expect("reconstruct .002");
    assert_eq!(
        repair_rep.repaired_files,
        vec!["archive.7z.002".to_string()]
    );
    assert_eq!(repair_rep.slices_reconstructed, 8);
    assert!(repair_rep.verified_after_repair);

    // Verify .002 is recreated byte-for-byte identical and .001/.003 remain untouched.
    assert_eq!(fs::read(&f2).expect("read reconstructed .002"), d2);
    assert_eq!(fs::read(&f1).expect("read .001"), d1);
    assert_eq!(fs::read(&f3).expect("read .003"), d3);
}

#[test]
fn par2_insufficient_recovery_blocks_reports_unrepairable() {
    let dir = SecureTempDir::with_prefix("par2-insuff").expect("temp dir");
    let file_path = dir.path().join("data.bin");
    let par2_path = dir.path().join("data.bin.par2");

    // 20 slices of 256 bytes = 5120 bytes; 10% redundancy -> 2 recovery slices.
    let original = pseudo_random_bytes(0xDEAD_BEEF, 20 * 256);
    fs::write(&file_path, &original).expect("write data");

    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 10,
        slice_size: Some(256),
        volume_scheme: Par2VolumeScheme::SingleVolume,
        threads: 1,
    };
    let create_rep =
        create_par2_set(std::slice::from_ref(&file_path), &par2_path, &opts, &cancel)
            .expect("create PAR2");
    assert_eq!(create_rep.recovery_slices_created, 2);

    // Corrupt 4 slices (> 2 recovery blocks).
    let mut damaged = original.clone();
    for s in [0usize, 5, 11, 19] {
        damaged[s * 256 + 10] ^= 0xFF;
    }
    fs::write(&file_path, &damaged).expect("write damaged");

    let verify_rep = verify_par2_set(&par2_path, &cancel).expect("verify unrepairable");
    assert!(!verify_rep.all_intact);
    assert!(!verify_rep.repairable);
    assert_eq!(verify_rep.missing_slices, 4);
    assert_eq!(verify_rep.available_recovery_slices, 2);

    let err = repair_par2_set(&par2_path, &cancel).expect_err("must fail repair");
    assert!(matches!(err, SealBoxError::CorruptArchive(_)));
}

#[test]
fn par2_packet_framing_and_non_consecutive_exponents_spec_compliance() {
    let dir = SecureTempDir::with_prefix("par2-spec").expect("temp dir");
    let fa = dir.path().join("zeta.bin");
    let fb = dir.path().join("alpha.bin");
    let par2_path = dir.path().join("bundle.par2");

    let data_a = pseudo_random_bytes(0x5555, 2_003);
    let data_b = pseudo_random_bytes(0x7777, 1_501);
    fs::write(&fa, &data_a).expect("write zeta");
    fs::write(&fb, &data_b).expect("write alpha");

    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 40,
        slice_size: Some(512),
        volume_scheme: Par2VolumeScheme::ExponentialVolumes,
        threads: 2,
    };
    let rep = create_par2_set(&[fa.clone(), fb.clone()], &par2_path, &opts, &cancel)
        .expect("create PAR2");

    // Inspect raw index packet framing directly against PAR2 2.0 wire format.
    let index_bytes = fs::read(&par2_path).expect("read index");
    assert!(index_bytes.len() >= PACKET_HEADER_LEN);
    assert_eq!(&index_bytes[0..8], PACKET_MAGIC);
    let main_len = u64::from_le_bytes(index_bytes[8..16].try_into().unwrap()) as usize;
    assert_eq!(main_len % 4, 0);
    let main_md5 = &index_bytes[16..32];
    let set_id = &index_bytes[32..48];
    let main_type = &index_bytes[48..64];
    assert_eq!(main_type, PACKET_TYPE_MAIN);
    assert_eq!(md5_bytes(&index_bytes[32..main_len]), main_md5);
    assert_eq!(md5_bytes(&index_bytes[64..main_len]), set_id);
    assert_eq!(encode_hex(set_id), rep.recovery_set_id_hex);

    // Verify File IDs in Main packet body are strictly sorted ascending by raw 16-byte value.
    let parsed_main = parse_main_body(&index_bytes[64..main_len]).expect("parse main");
    assert_eq!(parsed_main.recoverable_file_ids.len(), 2);
    assert!(parsed_main.recoverable_file_ids[0] < parsed_main.recoverable_file_ids[1]);

    // Delete the first exponential volume (exponent 0) so only non-consecutive/higher exponents
    // remain, AND prepend noise bytes to a surviving volume to test magic resync scanning!
    assert!(rep.volume_paths.len() >= 2);
    fs::remove_file(&rep.volume_paths[0]).expect("remove vol0");
    let vol1_orig = fs::read(&rep.volume_paths[1]).expect("read vol1");
    let mut noisy = b"GARBAGE_PREFIX_PAR2\0PKT_FAKE_HDR".to_vec();
    noisy.extend_from_slice(&vol1_orig);
    fs::write(&rep.volume_paths[1], &noisy).expect("write noisy vol1");

    // Corrupt 1 slice in zeta.bin and 1 slice in alpha.bin (using non-zero exponents only!).
    let mut dmg_a = data_a.clone();
    dmg_a[600] ^= 0x3C;
    fs::write(&fa, &dmg_a).expect("corrupt zeta");

    let mut dmg_b = data_b.clone();
    dmg_b[1499] ^= 0xC3;
    fs::write(&fb, &dmg_b).expect("corrupt alpha");

    let repair = repair_par2_set(&par2_path, &cancel).expect("repair with non-zero exponents");
    assert!(repair.verified_after_repair);
    assert_eq!(repair.slices_reconstructed, 2);
    assert_eq!(fs::read(&fa).expect("read zeta"), data_a);
    assert_eq!(fs::read(&fb).expect("read alpha"), data_b);
}

#[test]
fn par2_rejects_unsafe_filedesc_path_traversal() {
    let dir = SecureTempDir::with_prefix("par2-traversal").expect("temp dir");
    let par2_path = dir.path().join("evil.par2");

    let payload = b"hello world!".to_vec();
    let hash_full = md5_bytes(&payload);
    let hash_16k = hash_full;
    let evil_name = "../escape.bin";
    let file_id = compute_file_id(&hash_16k, payload.len() as u64, evil_name.as_bytes());

    let main_body = encode_main_body(16, &[file_id]).expect("main body");
    let set_id = md5_bytes(&main_body);

    let desc = FileDescData {
        file_id,
        hash_full,
        hash_16k,
        file_len: payload.len() as u64,
        filename: evil_name.to_string(),
    };
    let mut padded_slice = vec![0u8; 16];
    padded_slice[..payload.len()].copy_from_slice(&payload);
    let ifsc = vec![SliceChecksum {
        md5: md5_bytes(&padded_slice),
        crc32: crc32fast::hash(&padded_slice),
    }];

    let mut raw = Vec::new();
    raw.extend_from_slice(&build_packet(&set_id, PACKET_TYPE_MAIN, &main_body));
    raw.extend_from_slice(&build_packet(
        &set_id,
        PACKET_TYPE_FILE_DESC,
        &encode_file_desc_body(&desc),
    ));
    raw.extend_from_slice(&build_packet(
        &set_id,
        PACKET_TYPE_IFSC,
        &encode_ifsc_body(&file_id, &ifsc),
    ));
    fs::write(&par2_path, &raw).expect("write crafted par2");

    let cancel = CancelToken::new();
    let err = verify_par2_set(&par2_path, &cancel).expect_err("must reject traversal");
    assert!(matches!(err, SealBoxError::UnsafePath(_)));
}

#[test]
fn par2_cancellation_returns_cancelled() {
    let dir = SecureTempDir::with_prefix("par2-cancel").expect("temp dir");
    let file_path = dir.path().join("sample.bin");
    let par2_path = dir.path().join("sample.bin.par2");
    fs::write(&file_path, pseudo_random_bytes(42, 4096)).expect("write sample");

    let cancel = CancelToken::new();
    cancel.cancel();

    let err = create_par2_set(
        &[file_path],
        &par2_path,
        &Par2CreateOptions::default(),
        &cancel,
    )
    .expect_err("cancelled create must return Cancelled");
    assert!(matches!(err, SealBoxError::Cancelled));
}

#[test]
fn par2_auto_slice_size_and_trailing_garbage_truncation_repair() {
    let dir = SecureTempDir::with_prefix("par2-auto").expect("temp dir");
    let file_path = dir.path().join("auto_target.bin");
    let par2_path = dir.path().join("auto_target.bin.par2");

    let original = pseudo_random_bytes(0x9876_5432, 3_007);
    fs::write(&file_path, &original).expect("write original");

    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 15,
        slice_size: None,
        volume_scheme: Par2VolumeScheme::SingleVolume,
        threads: 1,
    };
    let create_rep =
        create_par2_set(std::slice::from_ref(&file_path), &par2_path, &opts, &cancel)
            .expect("create auto PAR2");
    assert_eq!(create_rep.slice_size % 4, 0);
    assert!(create_rep.slice_size >= 4);
    assert_eq!(create_rep.volume_paths.len(), 1);

    // Append trailing garbage bytes without touching the original prefix.
    let mut bloated = original.clone();
    bloated.extend_from_slice(b"EXTRA_TRAILING_GARBAGE_BYTES");
    fs::write(&file_path, &bloated).expect("write bloated");

    let verify_rep = verify_par2_set(&par2_path, &cancel).expect("verify bloated");
    assert!(!verify_rep.all_intact);
    assert!(verify_rep.repairable);
    assert_eq!(verify_rep.missing_slices, 0);

    let repair_rep = repair_par2_set(&par2_path, &cancel).expect("repair bloated");
    assert_eq!(repair_rep.slices_reconstructed, 0);
    assert_eq!(
        repair_rep.repaired_files,
        vec!["auto_target.bin".to_string()]
    );
    assert!(repair_rep.verified_after_repair);
    assert_eq!(fs::read(&file_path).expect("read repaired"), original);
}

fn create_test_dir_link(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
            return true;
        }
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

fn remove_test_link(path: &Path) {
    if fs::remove_file(path).is_err() {
        let _ = fs::remove_dir(path);
    }
}

fn write_crafted_par2_index(
    par2_path: &Path,
    slice_size: u64,
    entries: &[(&str, &[u8])],
    include_ifsc: bool,
) {
    let mut descs = Vec::with_capacity(entries.len());
    let mut ifscs = Vec::with_capacity(entries.len());

    for &(name, payload) in entries {
        let hash_full = md5_bytes(payload);
        let hash_16k = md5_bytes(&payload[..payload.len().min(HASH_16K_LEN)]);
        let file_len = payload.len() as u64;
        let file_id = compute_file_id(&hash_16k, file_len, name.as_bytes());
        descs.push(FileDescData {
            file_id,
            hash_full,
            hash_16k,
            file_len,
            filename: name.to_string(),
        });

        if include_ifsc && slice_size > 0 && slice_size <= 1024 * 1024 {
            let sz = slice_size as usize;
            let total_slices = payload.len().div_ceil(sz);
            let mut checksums = Vec::with_capacity(total_slices);
            for s in 0..total_slices {
                let start = s * sz;
                let end = (start + sz).min(payload.len());
                let mut buf = vec![0u8; sz];
                buf[..(end - start)].copy_from_slice(&payload[start..end]);
                checksums.push(SliceChecksum {
                    md5: md5_bytes(&buf),
                    crc32: crc32fast::hash(&buf),
                });
            }
            ifscs.push((file_id, checksums));
        }
    }

    descs.sort_by_key(|d| d.file_id);
    let ids: Vec<[u8; 16]> = descs.iter().map(|d| d.file_id).collect();
    let main_body = encode_main_body(slice_size, &ids).expect("encode main");
    let set_id = md5_bytes(&main_body);

    let mut raw = Vec::new();
    raw.extend_from_slice(&build_packet(&set_id, PACKET_TYPE_MAIN, &main_body));
    for desc in &descs {
        raw.extend_from_slice(&build_packet(
            &set_id,
            PACKET_TYPE_FILE_DESC,
            &encode_file_desc_body(desc),
        ));
    }
    for (fid, checksums) in &ifscs {
        raw.extend_from_slice(&build_packet(
            &set_id,
            PACKET_TYPE_IFSC,
            &encode_ifsc_body(fid, checksums),
        ));
    }
    fs::write(par2_path, &raw).expect("write crafted par2");
}

#[test]
fn par2_rejects_symlink_target_and_symlink_parent_dir() {
    let dir = SecureTempDir::with_prefix("par2-symlink").expect("temp dir");
    let work_dir = dir.path().join("set");
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(&work_dir).expect("create set dir");
    fs::create_dir_all(&outside_dir).expect("create outside dir");

    let victim_file = outside_dir.join("victim.bin");
    let victim_bytes = b"EXTERNAL-VICTIM-DO-NOT-TOUCH-1234";
    fs::write(&victim_file, victim_bytes).expect("write victim");

    // 1. Intermediate parent directory under `base_dir` is a symlink/junction.
    let sub_dir = work_dir.join("nested");
    fs::create_dir_all(&sub_dir).expect("create nested");
    let real_file = sub_dir.join("victim.bin");
    let original = pseudo_random_bytes(0x4242, 1024);
    fs::write(&real_file, &original).expect("write original");

    let par2_path = work_dir.join("nested.par2");
    let cancel = CancelToken::new();
    let opts = Par2CreateOptions {
        redundancy_percent: 25,
        slice_size: Some(256),
        volume_scheme: Par2VolumeScheme::SingleVolume,
        threads: 1,
    };
    create_par2_set(std::slice::from_ref(&real_file), &par2_path, &opts, &cancel)
        .expect("create par2");

    // Replace `set/nested` with a symlink/junction pointing to `outside`.
    fs::remove_dir_all(&sub_dir).expect("remove nested dir");
    assert!(
        create_test_dir_link(&sub_dir, &outside_dir),
        "expected to create test directory symlink/junction"
    );

    let verify_err =
        verify_par2_set(&par2_path, &cancel).expect_err("must reject symlink parent dir");
    assert!(matches!(verify_err, SealBoxError::UnsafePath(_)));

    let repair_err =
        repair_par2_set(&par2_path, &cancel).expect_err("must reject repair through symlink");
    assert!(matches!(repair_err, SealBoxError::UnsafePath(_)));
    assert_eq!(
        fs::read(&victim_file).expect("read victim"),
        victim_bytes,
        "external victim file must never be modified"
    );
    remove_test_link(&sub_dir);

    // 2. Target path itself is a symlink/reparse point.
    let direct_dir = dir.path().join("direct");
    fs::create_dir_all(&direct_dir).expect("create direct dir");
    let direct_target = direct_dir.join("target.bin");
    fs::write(&direct_target, &original).expect("write direct target");
    let direct_par2 = direct_dir.join("target.par2");
    create_par2_set(
        std::slice::from_ref(&direct_target),
        &direct_par2,
        &opts,
        &cancel,
    )
    .expect("create direct par2");

    fs::remove_file(&direct_target).expect("remove direct target");
    // Prefer a file symlink when OS privileges permit; fall back to a reparse junction at target path.
    let linked_target = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim_file, &direct_target).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&victim_file, &direct_target).is_ok()
                || create_test_dir_link(&direct_target, &outside_dir)
        }
    };
    assert!(linked_target, "expected to place symlink/reparse point at target");

    let direct_verify_err =
        verify_par2_set(&direct_par2, &cancel).expect_err("must reject symlink target");
    assert!(matches!(direct_verify_err, SealBoxError::UnsafePath(_)));

    let direct_repair_err =
        repair_par2_set(&direct_par2, &cancel).expect_err("must reject symlink repair target");
    assert!(matches!(direct_repair_err, SealBoxError::UnsafePath(_)));
    assert_eq!(
        fs::read(&victim_file).expect("read victim"),
        victim_bytes,
        "external victim file must remain untouched"
    );
    remove_test_link(&direct_target);
}

#[test]
fn par2_rejects_ads_and_windows_reserved_device_names() {
    let dir = SecureTempDir::with_prefix("par2-ads-dev").expect("temp dir");
    let cancel = CancelToken::new();
    let payload = b"0123456789abcdef";

    let malicious_names = [
        "payload.bin:Zone.Identifier",
        "sub/file.txt:hidden_stream",
        ":ads_root",
        "CON",
        "con.txt",
        "sub/NUL.bin",
        "COM1",
        "sub/LPT9.dat",
        "CONIN$",
        "CONOUT$.log",
    ];

    for (idx, bad_name) in malicious_names.iter().enumerate() {
        let par2_path = dir.path().join(format!("malicious_{idx}.par2"));
        write_crafted_par2_index(&par2_path, 16, &[(bad_name, payload)], true);

        let v_err = verify_par2_set(&par2_path, &cancel)
            .expect_err(&format!("verify must reject '{bad_name}'"));
        assert!(
            matches!(v_err, SealBoxError::UnsafePath(_)),
            "expected UnsafePath for '{bad_name}', got {v_err:?}"
        );

        let r_err = repair_par2_set(&par2_path, &cancel)
            .expect_err(&format!("repair must reject '{bad_name}'"));
        assert!(
            matches!(r_err, SealBoxError::UnsafePath(_)),
            "expected UnsafePath on repair for '{bad_name}', got {r_err:?}"
        );
    }
}

#[test]
fn par2_rejects_oversized_slice_size_and_slice_count_overflow() {
    let dir = SecureTempDir::with_prefix("par2-oom-cap").expect("temp dir");
    let cancel = CancelToken::new();

    // 1. Header slice_size > 256 MiB (MAX_SLICE_SIZE_BYTES + 4) rejected with LimitExceeded.
    let big_slice_par2 = dir.path().join("huge_slice.par2");
    write_crafted_par2_index(
        &big_slice_par2,
        MAX_SLICE_SIZE_BYTES + 4,
        &[("tiny.bin", b"abcd")],
        false,
    );
    let err = verify_par2_set(&big_slice_par2, &cancel)
        .expect_err("must reject > 256 MiB slice_size");
    assert!(
        matches!(err, SealBoxError::LimitExceeded(_)),
        "expected LimitExceeded, got {err:?}"
    );

    // 2. Absurd u64::MAX - 3 slice_size rejected cleanly without OOM or panic.
    let max_slice_par2 = dir.path().join("u64max_slice.par2");
    write_crafted_par2_index(
        &max_slice_par2,
        u64::MAX - 3,
        &[("tiny.bin", b"abcd")],
        false,
    );
    let err2 =
        verify_par2_set(&max_slice_par2, &cancel).expect_err("must reject u64::MAX-3 slice");
    assert!(matches!(err2, SealBoxError::LimitExceeded(_)));

    // 3. FileDesc declaring file_len yielding > MAX_INPUT_SLICES slices rejected with LimitExceeded.
    let overflow_slices_par2 = dir.path().join("too_many_slices.par2");
    let huge_len = (MAX_INPUT_SLICES as u64 + 10) * 64;
    let hash = md5_bytes(b"fake");
    let fid = compute_file_id(&hash, huge_len, b"huge.bin");
    let main_body = encode_main_body(64, &[fid]).expect("main");
    let set_id = md5_bytes(&main_body);
    let desc = FileDescData {
        file_id: fid,
        hash_full: hash,
        hash_16k: hash,
        file_len: huge_len,
        filename: "huge.bin".to_string(),
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(&build_packet(&set_id, PACKET_TYPE_MAIN, &main_body));
    raw.extend_from_slice(&build_packet(
        &set_id,
        PACKET_TYPE_FILE_DESC,
        &encode_file_desc_body(&desc),
    ));
    fs::write(&overflow_slices_par2, &raw).expect("write overflow par2");
    let err3 = verify_par2_set(&overflow_slices_par2, &cancel)
        .expect_err("must reject > MAX_INPUT_SLICES");
    assert!(matches!(err3, SealBoxError::LimitExceeded(_)));

    // 4. Explicit slice_size > 256 MiB in create_par2_set is also rejected with LimitExceeded.
    let input_file = dir.path().join("in.bin");
    fs::write(&input_file, b"hello").expect("write input");
    let out_par2 = dir.path().join("out.par2");
    let bad_opts = Par2CreateOptions {
        slice_size: Some(MAX_SLICE_SIZE_BYTES + 4),
        ..Par2CreateOptions::default()
    };
    let create_err = create_par2_set(&[input_file], &out_par2, &bad_opts, &cancel)
        .expect_err("must reject > 256 MiB explicit slice_size");
    assert!(matches!(create_err, SealBoxError::LimitExceeded(_)));
}

#[test]
fn par2_rejects_duplicate_file_ids_and_colliding_paths_on_parse() {
    let dir = SecureTempDir::with_prefix("par2-dups").expect("temp dir");
    let cancel = CancelToken::new();

    // 1. Duplicate File IDs in Main packet.
    let payload = b"duplicate-id-test";
    let hash = md5_bytes(payload);
    let fid = compute_file_id(&hash, payload.len() as u64, b"file.bin");
    let dup_main = encode_main_body(32, &[fid, fid]).expect("main");
    let dup_set_id = md5_bytes(&dup_main);
    let desc = FileDescData {
        file_id: fid,
        hash_full: hash,
        hash_16k: hash,
        file_len: payload.len() as u64,
        filename: "file.bin".to_string(),
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(&build_packet(&dup_set_id, PACKET_TYPE_MAIN, &dup_main));
    raw.extend_from_slice(&build_packet(
        &dup_set_id,
        PACKET_TYPE_FILE_DESC,
        &encode_file_desc_body(&desc),
    ));
    let dup_id_path = dir.path().join("dup_id.par2");
    fs::write(&dup_id_path, &raw).expect("write dup_id");
    let err = verify_par2_set(&dup_id_path, &cancel).expect_err("must reject duplicate IDs");
    assert!(matches!(err, SealBoxError::CorruptArchive(_)));

    // 2. Case-insensitive colliding paths across distinct File IDs.
    let case_path = dir.path().join("case_collide.par2");
    write_crafted_par2_index(
        &case_path,
        32,
        &[("Docs/Report.bin", b"first"), ("docs/report.bin", b"second")],
        true,
    );
    let case_err =
        verify_par2_set(&case_path, &cancel).expect_err("must reject case-colliding paths");
    assert!(matches!(case_err, SealBoxError::CorruptArchive(_)));

    // 3. File-vs-directory ancestor path collision across distinct File IDs.
    let dir_clash_path = dir.path().join("dir_clash.par2");
    write_crafted_par2_index(
        &dir_clash_path,
        32,
        &[("item.bin", b"as-file"), ("item.bin/child.bin", b"as-dir")],
        true,
    );
    let clash_err = verify_par2_set(&dir_clash_path, &cancel)
        .expect_err("must reject file/dir path collision");
    assert!(matches!(clash_err, SealBoxError::CorruptArchive(_)));
}

#[test]
fn par2_write_file_atomic_uses_random_create_new_refuses_symlink_and_cleans_up() {
    let dir = SecureTempDir::with_prefix("par2-atomic").expect("temp dir");
    let target = dir.path().join("index.par2");
    fs::write(&target, b"ORIGINAL").expect("write original");

    // Random staging sibling paths must not be predictable or identical across calls.
    let p1 = build_temp_sibling_path(&target);
    let p2 = build_temp_sibling_path(&target);
    assert_ne!(p1, p2);

    // Mid-write failure leaves original target untouched and zero `.par2tmp.*` files behind.
    let err = write_file_atomic(&target, |w| {
        w.write_all(b"PARTIAL_GARBAGE")?;
        Err(SealBoxError::Cancelled)
    })
    .expect_err("closure error must propagate");
    assert!(matches!(err, SealBoxError::Cancelled));
    assert_eq!(fs::read(&target).expect("read original"), b"ORIGINAL");
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".par2tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover staging files: {leftovers:?}");

    // Symlink/junction target must be rejected with UnsafePath without modifying outside dir.
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).expect("create outside");
    let link_target = dir.path().join("symlink_target.par2");
    assert!(create_test_dir_link(&link_target, &outside));
    let link_err = write_file_atomic(&link_target, |w| {
        w.write_all(b"SHOULD_NOT_WRITE")?;
        Ok(())
    })
    .expect_err("must refuse symlink target");
    assert!(matches!(link_err, SealBoxError::UnsafePath(_)));
    remove_test_link(&link_target);
}

#[test]
fn build_volume_path_handles_multibyte_utf8_without_panicking() {
    // Previously panicked when byte index `len - 5` straddled a multi-byte UTF-8 char.
    for (input, expected_file) in [
        ("测试.7z", "测试.7z.vol00+02.par2"),
        ("备份.zip", "备份.zip.vol00+02.par2"),
        ("résumé.zip", "résumé.zip.vol00+02.par2"),
        ("测试.par2", "测试.vol00+02.par2"),
        ("备份.PAR2", "备份.vol00+02.par2"),
        ("短", "短.vol00+02.par2"),
    ] {
        let vol = build_volume_path(Path::new(input), 0, 2, 2);
        assert_eq!(
            vol.file_name().unwrap().to_string_lossy(),
            expected_file,
            "unexpected volume name for input '{input}'"
        );
    }
}
