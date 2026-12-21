use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};
use rayon::prelude::*;

use crate::archive::CancelToken;
use crate::security::{is_symlink_or_reparse, open_regular_file_read_no_follow};
use crate::{Result, SealBoxError};

use super::codec::{
    IO_BUF_SIZE, MAX_RS_MEMORY_BYTES, TempFileCleanupGuard, check_cancelled, compute_file_md5,
    copy_slice_range_zero_padded, create_temp_sibling_file, encode_hex,
    ZERO_BUF, ensure_no_symlink_under_base, finalize_md5, md5_bytes, read_up_to,
};
use super::gf::{gf16, select_and_invert_recovery_matrix};
use super::packet::{FileDescData, LoadedPar2Set, SliceChecksum, load_par2_set};
use super::{MAX_INPUT_SLICES, Par2FileStatus, Par2RepairReport, Par2VerifyReport};

#[derive(Debug)]
struct VerifiedFileInfo {
    desc: FileDescData,
    clean_rel: PathBuf,
    disk_path: PathBuf,
    status: Par2FileStatus,
    global_slice_start: usize,
    slice_valid: Vec<bool>,
}

#[derive(Debug)]
struct VerificationState {
    set: LoadedPar2Set,
    files: Vec<VerifiedFileInfo>,
    missing_slice_globals: Vec<usize>,
    all_intact: bool,
    repairable: bool,
}


/// Verifies a PAR2 recovery set starting from `par2_index_path`.
///
/// - Automatically discovers sibling `.par2` volume files matching the same `recovery_set_id`.
/// - Uses a full-file MD5 fast path for intact files, falling back to slice-by-slice
///   CRC-32 + MD5 verification when a file is damaged or truncated.
pub fn verify_par2_set(par2_index_path: &Path, cancel: &CancelToken) -> Result<Par2VerifyReport> {
    let state = inspect_and_verify_set(par2_index_path, cancel)?;
    let files = state
        .files
        .into_iter()
        .map(|f| (f.desc.filename, f.status))
        .collect();

    Ok(Par2VerifyReport {
        recovery_set_id_hex: state.set.recovery_set_id_hex,
        slice_size: state.set.main.slice_size,
        files,
        missing_slices: state.missing_slice_globals.len(),
        available_recovery_slices: state.set.recovery_slices.len(),
        repairable: state.repairable,
        all_intact: state.all_intact,
    })
}

/// Repairs all damaged and missing input files belonging to the PAR2 recovery set.
///
/// - Solves the `GF(2^16)` Reed-Solomon linear system to reconstruct all missing/damaged slices.
/// - Writes every reconstructed file atomically via a same-directory temporary file + rename,
///   truncating back to exact original `file_len` and verifying full MD5 before replacing targets.
pub fn repair_par2_set(par2_index_path: &Path, cancel: &CancelToken) -> Result<Par2RepairReport> {
    check_cancelled(cancel)?;
    let state = inspect_and_verify_set(par2_index_path, cancel)?;

    if state.all_intact {
        return Ok(Par2RepairReport {
            repaired_files: Vec::new(),
            slices_reconstructed: 0,
            verified_after_repair: true,
        });
    }

    let slice_size = state.set.main.slice_size;
    let slice_size_usize = usize::try_from(slice_size).map_err(|_| {
        SealBoxError::LimitExceeded("PAR2 slice_size exceeds addressable memory".into())
    })?;
    let k = state.missing_slice_globals.len();
    let avail_rec = state.set.recovery_slices.len();

    if avail_rec < k {
        return Err(SealBoxError::CorruptArchive(format!(
            "cannot repair PAR2 set: need {k} recovery slices, only {avail_rec} available"
        )));
    }

    let gf = gf16();

    // Map each global slice index belonging to a damaged/missing file to its `(file_idx, local_slice)`.
    let mut missing_targets: Vec<(usize, usize)> = Vec::with_capacity(k);
    for (file_idx, info) in state.files.iter().enumerate() {
        for (local_s, &valid) in info.slice_valid.iter().enumerate() {
            if !valid {
                missing_targets.push((file_idx, local_s));
            }
        }
    }
    debug_assert_eq!(missing_targets.len(), k);

    let missing_constants: Vec<u16> = state
        .missing_slice_globals
        .iter()
        .map(|&global_idx| gf.input_constant(global_idx))
        .collect();
    let avail_exponents: Vec<u32> = state
        .set
        .recovery_slices
        .iter()
        .map(|loc| loc.exponent)
        .collect();

    let (chosen_rec_indices, inv_matrix) =
        select_and_invert_recovery_matrix(gf, &missing_constants, &avail_exponents)?;
    let chosen_exponents: Vec<u32> = chosen_rec_indices
        .iter()
        .map(|&idx| state.set.recovery_slices[idx].exponent)
        .collect();

    // Identify all files requiring reconstruction or truncation.
    let repair_file_indices: Vec<usize> = state
        .files
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| (!matches!(f.status, Par2FileStatus::Intact)).then_some(idx))
        .collect();

    // RAII guard ensures all staging temp files are deleted on early error or cancellation.
    let mut cleanup_guard = TempFileCleanupGuard::new();
    let mut staging_map: HashMap<usize, (PathBuf, File)> =
        HashMap::with_capacity(repair_file_indices.len());

    // Step 1: Allocate same-directory staging temp files and copy intact slices from damaged files.
    let mut copy_buf = vec![0u8; IO_BUF_SIZE];
    for &file_idx in &repair_file_indices {
        check_cancelled(cancel)?;
        let info = &state.files[file_idx];
        ensure_no_symlink_under_base(&state.set.base_dir, &info.clean_rel)?;
        if let Some(parent) = info.disk_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        ensure_no_symlink_under_base(&state.set.base_dir, &info.clean_rel)?;

        let (tmp_path, mut tmp_file) = create_temp_sibling_file(&info.disk_path)?;
        cleanup_guard.register(tmp_path.clone());
        tmp_file.set_len(info.desc.file_len)?;

        if matches!(info.status, Par2FileStatus::Damaged { .. })
            && info.slice_valid.iter().any(|&v| v)
        {
            let mut src_file = open_regular_file_read_no_follow(&info.disk_path)?;
            for (local_s, &is_valid) in info.slice_valid.iter().enumerate() {
                if !is_valid {
                    continue;
                }
                check_cancelled(cancel)?;
                let offset = (local_s as u64).checked_mul(slice_size).ok_or_else(|| {
                    SealBoxError::LimitExceeded("PAR2 slice offset overflows u64".into())
                })?;
                let expected_bytes = info.desc.file_len.saturating_sub(offset).min(slice_size);
                copy_slice_range_zero_padded(
                    &mut src_file,
                    &mut tmp_file,
                    offset,
                    expected_bytes,
                    &mut copy_buf,
                )?;
            }
            // Drop `src_file` immediately so no handle lingers before final rename on Windows.
        }

        staging_map.insert(file_idx, (tmp_path, tmp_file));
    }

    // Step 2: Reconstruct all `k` missing slices in memory-bounded horizontal stripes.
    if k > 0 {
        let max_stripe = (MAX_RS_MEMORY_BYTES / (2 * k)).max(4);
        let stripe_size = (slice_size_usize.min(max_stripe) & !1).max(2);
        let mut input_buf = vec![0u8; stripe_size];

        let mut stripe_off = 0usize;
        while stripe_off < slice_size_usize {
            check_cancelled(cancel)?;
            let cur_len = (slice_size_usize - stripe_off).min(stripe_size);
            debug_assert_eq!(cur_len % 2, 0);

            // Seed each syndrome buffer with its chosen recovery slice's stripe.
            let mut syndromes: Vec<Vec<u8>> = Vec::with_capacity(k);
            for &rec_idx in &chosen_rec_indices {
                check_cancelled(cancel)?;
                let loc = &state.set.recovery_slices[rec_idx];
                let rec_pos = loc
                    .data_offset
                    .checked_add(stripe_off as u64)
                    .ok_or_else(|| {
                        SealBoxError::LimitExceeded("PAR2 recovery slice offset overflows u64".into())
                    })?;
                let mut rec_file = open_regular_file_read_no_follow(&loc.path)?;
                rec_file.seek(SeekFrom::Start(rec_pos))?;
                let mut buf = vec![0u8; cur_len];
                rec_file.read_exact(&mut buf)?;
                syndromes.push(buf);
            }

            // XOR out contributions of every valid input slice across all files.
            for info in &state.files {
                if !info.slice_valid.iter().any(|&v| v) {
                    continue;
                }
                ensure_no_symlink_under_base(&state.set.base_dir, &info.clean_rel)?;
                let mut src_file = open_regular_file_read_no_follow(&info.disk_path)?;
                let src_actual_len = src_file.metadata()?.len();

                for (local_s, &is_valid) in info.slice_valid.iter().enumerate() {
                    if !is_valid {
                        continue;
                    }
                    check_cancelled(cancel)?;

                    let file_pos = (local_s as u64)
                        .checked_mul(slice_size)
                        .and_then(|base| base.checked_add(stripe_off as u64))
                        .ok_or_else(|| {
                            SealBoxError::LimitExceeded("PAR2 slice read offset overflows u64".into())
                        })?;
                    let logical_rem = info.desc.file_len.saturating_sub(file_pos);
                    let to_read = logical_rem.min(cur_len as u64) as usize;
                    if to_read == 0 || file_pos >= src_actual_len {
                        // Entire stripe lies in the zero-padded tail beyond file_len/EOF.
                        continue;
                    }

                    let readable = (src_actual_len - file_pos).min(to_read as u64) as usize;
                    src_file.seek(SeekFrom::Start(file_pos))?;
                    let read_n = read_up_to(&mut src_file, &mut input_buf[..readable])?;
                    input_buf[read_n..cur_len].fill(0);

                    let global_idx = info.global_slice_start + local_s;
                    let base_const = gf.input_constant(global_idx);
                    let stripe_in = &input_buf[..cur_len];

                    if k > 1 {
                        syndromes.par_iter_mut().enumerate().for_each(|(a, syn)| {
                            let factor = gf.pow(base_const, chosen_exponents[a]);
                            gf.mul_add_slice(syn, stripe_in, factor);
                        });
                    } else {
                        let factor = gf.pow(base_const, chosen_exponents[0]);
                        gf.mul_add_slice(&mut syndromes[0], stripe_in, factor);
                    }
                }
                // `src_file` is dropped here before moving to the next file.
            }

            // Solve D_missing = inv_matrix * syndromes for this stripe.
            let reconstructed_stripes: Vec<Vec<u8>> = if k > 1 {
                (0..k)
                    .into_par_iter()
                    .map(|j| {
                        let mut out = vec![0u8; cur_len];
                        for (a, syn) in syndromes.iter().enumerate() {
                            let factor = inv_matrix[j][a];
                            gf.mul_add_slice(&mut out, syn, factor);
                        }
                        out
                    })
                    .collect()
            } else {
                let mut out = vec![0u8; cur_len];
                gf.mul_add_slice(&mut out, &syndromes[0], inv_matrix[0][0]);
                vec![out]
            };

            // When processing full slices in a single pass, verify IFSC checksums immediately.
            let full_slice_pass = stripe_off == 0 && cur_len == slice_size_usize;
            for (j, &(file_idx, local_s)) in missing_targets.iter().enumerate() {
                let slice_bytes = &reconstructed_stripes[j];
                let info = &state.files[file_idx];

                if let Some(ifsc) = full_slice_pass
                    .then(|| state.set.ifsc_map.get(&info.desc.file_id))
                    .flatten()
                {
                    let expected = ifsc[local_s];
                    let actual_crc = crc32fast::hash(slice_bytes);
                    let actual_md5 = md5_bytes(slice_bytes);
                    if actual_crc != expected.crc32 || actual_md5 != expected.md5 {
                        return Err(SealBoxError::CorruptArchive(format!(
                            "reconstructed slice {local_s} of '{}' failed IFSC checksum verification",
                            info.desc.filename
                        )));
                    }
                }

                let file_pos = (local_s as u64)
                    .checked_mul(slice_size)
                    .and_then(|base| base.checked_add(stripe_off as u64))
                    .ok_or_else(|| {
                        SealBoxError::LimitExceeded("PAR2 slice write offset overflows u64".into())
                    })?;
                let write_len = info
                    .desc
                    .file_len
                    .saturating_sub(file_pos)
                    .min(cur_len as u64) as usize;
                if write_len > 0 {
                    let (_, staging_file) = staging_map.get_mut(&file_idx).ok_or_else(|| {
                        SealBoxError::CorruptArchive("internal PAR2 staging map mismatch".into())
                    })?;
                    staging_file.seek(SeekFrom::Start(file_pos))?;
                    staging_file.write_all(&slice_bytes[..write_len])?;
                }
            }

            stripe_off += cur_len;
        }
    }

    // Step 3: Flush, sync, close, and verify full MD5 + exact length of every staging file.
    let mut ready_renames: Vec<(usize, PathBuf, PathBuf)> =
        Vec::with_capacity(repair_file_indices.len());
    for &file_idx in &repair_file_indices {
        check_cancelled(cancel)?;
        let (tmp_path, mut tmp_file) = staging_map.remove(&file_idx).ok_or_else(|| {
            SealBoxError::CorruptArchive("missing staging file during PAR2 finalize".into())
        })?;
        let info = &state.files[file_idx];

        tmp_file.set_len(info.desc.file_len)?;
        tmp_file.flush()?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        let actual_len = fs::metadata(&tmp_path)?.len();
        let actual_md5 = compute_file_md5(&tmp_path, cancel)?;
        if actual_len != info.desc.file_len || actual_md5 != info.desc.hash_full {
            return Err(SealBoxError::CorruptArchive(format!(
                "repaired file '{}' failed full MD5 verification before commit",
                info.desc.filename
            )));
        }

        ready_renames.push((file_idx, tmp_path, info.disk_path.clone()));
    }

    // Step 4: Atomically commit verified temp files into place (all handles are now closed).
    let mut repaired_files = Vec::with_capacity(ready_renames.len());
    for (file_idx, tmp_path, target_path) in ready_renames {
        ensure_no_symlink_under_base(&state.set.base_dir, &state.files[file_idx].clean_rel)?;
        fs::rename(&tmp_path, &target_path)?;
        cleanup_guard.disarm(&tmp_path);
        repaired_files.push(state.files[file_idx].desc.filename.clone());
    }

    // Step 5: Independent post-repair full verification pass.
    let post_verify = verify_par2_set(par2_index_path, cancel)?;

    Ok(Par2RepairReport {
        repaired_files,
        slices_reconstructed: k,
        verified_after_repair: post_verify.all_intact,
    })
}

// ============================================================================
// Verification & Packet Loading
// ============================================================================

fn inspect_and_verify_set(
    par2_index_path: &Path,
    cancel: &CancelToken,
) -> Result<VerificationState> {
    check_cancelled(cancel)?;
    let set = load_par2_set(par2_index_path, cancel)?;
    let slice_size = set.main.slice_size;

    let mut verified_files = Vec::with_capacity(set.main.recoverable_file_ids.len());
    let mut missing_slice_globals = Vec::new();
    let mut global_cursor = 0usize;
    let mut io_buf = vec![0u8; IO_BUF_SIZE];

    for file_id in &set.main.recoverable_file_ids {
        check_cancelled(cancel)?;
        let desc = set.file_descs.get(file_id).ok_or_else(|| {
            SealBoxError::CorruptArchive(format!(
                "missing PAR2 FileDesc packet for File ID {}",
                encode_hex(file_id)
            ))
        })?;

        let clean_rel = set
            .sanitized_rel_paths
            .get(file_id)
            .cloned()
            .ok_or_else(|| SealBoxError::UnsafePath(desc.filename.clone()))?;
        let disk_path = ensure_no_symlink_under_base(&set.base_dir, &clean_rel)?;

        let total_slices_u64 = desc.file_len.div_ceil(slice_size);
        let total_slices = usize::try_from(total_slices_u64).map_err(|_| {
            SealBoxError::LimitExceeded("PAR2 file slice count overflows usize".into())
        })?;

        if global_cursor
            .checked_add(total_slices)
            .is_none_or(|sum| sum > MAX_INPUT_SLICES)
        {
            return Err(SealBoxError::LimitExceeded(format!(
                "PAR2 recovery set exceeds maximum {MAX_INPUT_SLICES} input slices"
            )));
        }

        let ifsc_entries = if total_slices > 0 {
            let entries = set.ifsc_map.get(file_id).ok_or_else(|| {
                SealBoxError::CorruptArchive(format!(
                    "missing PAR2 IFSC packet for '{}'",
                    desc.filename
                ))
            })?;
            if entries.len() != total_slices {
                return Err(SealBoxError::CorruptArchive(format!(
                    "PAR2 IFSC slice count mismatch for '{}': expected {total_slices}, found {}",
                    desc.filename,
                    entries.len()
                )));
            }
            entries.as_slice()
        } else {
            &[]
        };

        let (status, slice_valid) = verify_single_file(
            &disk_path,
            desc,
            slice_size,
            total_slices,
            ifsc_entries,
            &mut io_buf,
            cancel,
        )?;

        for (local_s, &is_valid) in slice_valid.iter().enumerate() {
            if !is_valid {
                missing_slice_globals.push(global_cursor + local_s);
            }
        }

        verified_files.push(VerifiedFileInfo {
            desc: desc.clone(),
            clean_rel,
            disk_path,
            status,
            global_slice_start: global_cursor,
            slice_valid,
        });
        global_cursor += total_slices;
    }

    let all_intact = verified_files
        .iter()
        .all(|f| matches!(f.status, Par2FileStatus::Intact));
    let k = missing_slice_globals.len();
    let avail = set.recovery_slices.len();

    let repairable = if k == 0 {
        true
    } else if avail < k {
        false
    } else {
        // Consecutive exponents 0..avail are mathematically guaranteed full-rank (Vandermonde);
        // for gapped exponents we verify matrix invertibility explicitly.
        let consecutive = set
            .recovery_slices
            .iter()
            .enumerate()
            .all(|(i, loc)| loc.exponent == i as u32);
        if consecutive {
            true
        } else {
            let gf = gf16();
            let missing_constants: Vec<u16> = missing_slice_globals
                .iter()
                .map(|&g| gf.input_constant(g))
                .collect();
            let exps: Vec<u32> = set.recovery_slices.iter().map(|loc| loc.exponent).collect();
            select_and_invert_recovery_matrix(gf, &missing_constants, &exps).is_ok()
        }
    };

    Ok(VerificationState {
        set,
        files: verified_files,
        missing_slice_globals,
        all_intact,
        repairable,
    })
}

fn verify_single_file(
    disk_path: &Path,
    desc: &FileDescData,
    slice_size: u64,
    total_slices: usize,
    ifsc_entries: &[SliceChecksum],
    io_buf: &mut [u8],
    cancel: &CancelToken,
) -> Result<(Par2FileStatus, Vec<bool>)> {
    let meta = match fs::symlink_metadata(disk_path) {
        Ok(m) => {
            if is_symlink_or_reparse(&m) {
                return Err(SealBoxError::UnsafePath(format!(
                    "refusing to verify symlink/reparse point: {}",
                    disk_path.display()
                )));
            }
            if m.is_file() {
                m
            } else {
                return Ok((
                    Par2FileStatus::Missing { total_slices },
                    vec![false; total_slices],
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((
                Par2FileStatus::Missing { total_slices },
                vec![false; total_slices],
            ));
        }
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    let actual_len = meta.len();

    // Fast path: exact file length + full MD5 match.
    if actual_len == desc.file_len {
        let full_md5 = compute_file_md5(disk_path, cancel)?;
        if full_md5 == desc.hash_full {
            return Ok((Par2FileStatus::Intact, vec![true; total_slices]));
        }
    }

    if total_slices == 0 {
        return Ok((
            Par2FileStatus::Damaged {
                valid_slices: 0,
                total_slices: 0,
            },
            Vec::new(),
        ));
    }

    // Slow path: streaming slice-by-slice CRC-32 + MD5 verification against IFSC checksums.
    let mut file = open_regular_file_read_no_follow(disk_path)?;
    let mut slice_valid = vec![false; total_slices];
    let mut valid_count = 0usize;

    for (local_s, expected) in ifsc_entries.iter().enumerate() {
        check_cancelled(cancel)?;
        let offset = (local_s as u64).checked_mul(slice_size).ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 slice offset overflows u64".into())
        })?;
        if offset >= actual_len {
            continue;
        }

        let logical_slice_len = desc.file_len.saturating_sub(offset).min(slice_size);
        let to_read = (actual_len - offset).min(logical_slice_len);
        if to_read == 0 {
            continue;
        }

        file.seek(SeekFrom::Start(offset))?;
        let mut crc_hasher = crc32fast::Hasher::new();
        let mut md5_hasher = Md5::new();
        let mut hashed = 0u64;

        while hashed < to_read {
            check_cancelled(cancel)?;
            let chunk = (to_read - hashed).min(io_buf.len() as u64) as usize;
            let n = read_up_to(&mut file, &mut io_buf[..chunk])?;
            if n == 0 {
                break;
            }
            crc_hasher.update(&io_buf[..n]);
            md5_hasher.update(&io_buf[..n]);
            hashed += n as u64;
        }

        let mut pad_remaining = slice_size.saturating_sub(hashed);
        while pad_remaining > 0 {
            let chunk = pad_remaining.min(ZERO_BUF.len() as u64) as usize;
            crc_hasher.update(&ZERO_BUF[..chunk]);
            md5_hasher.update(&ZERO_BUF[..chunk]);
            pad_remaining -= chunk as u64;
        }

        // CRC-32 check first (SIMD-accelerated), then cryptographic MD5 confirmation.
        if crc_hasher.finalize() == expected.crc32 && finalize_md5(md5_hasher) == expected.md5 {
            slice_valid[local_s] = true;
            valid_count += 1;
        }
    }

    Ok((
        Par2FileStatus::Damaged {
            valid_slices: valid_count,
            total_slices,
        },
        slice_valid,
    ))
}
