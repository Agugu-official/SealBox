use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use md5::{Digest, Md5};
use rayon::prelude::*;

use crate::archive::CancelToken;
use crate::security::{
    fill_os_random, is_symlink_or_reparse, open_exclusive_new_file_no_follow,
    open_regular_file_read_no_follow, sanitize_archive_path,
};
use crate::{Result, SealBoxError};

use super::gf::{GF16_ORDER, Gf16Tables, gf16};
use super::packet::{
    CREATOR_STRING, FileDescData, HASH_16K_LEN, PACKET_TYPE_CREATOR, PACKET_TYPE_FILE_DESC,
    PACKET_TYPE_IFSC, PACKET_TYPE_MAIN, SliceChecksum, build_packet, compute_file_id,
    encode_file_desc_body, encode_ifsc_body, encode_main_body,
    pad_to_4_bytes, write_recv_slic_packet,
};
use super::{
    MAX_INPUT_SLICES, MAX_SLICE_SIZE_BYTES, Par2CreateOptions, Par2CreateReport,
    Par2VolumeScheme,
};

/// Fixed I/O buffer size used for streaming scans and checksums.
pub(super) const IO_BUF_SIZE: usize = 64 * 1024;
/// Soft memory ceiling for in-memory Reed-Solomon slice buffers during create/repair.
pub(super) const MAX_RS_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum attempts when allocating an exclusive random sibling staging file.
const MAX_TEMP_CREATE_ATTEMPTS: usize = 64;
/// Shared zero buffer used for streaming zero-padded slice checksums without allocating `slice_size`.
pub(super) static ZERO_BUF: [u8; IO_BUF_SIZE] = [0u8; IO_BUF_SIZE];


struct InputFileRecord {
    source_path: PathBuf,
    desc: FileDescData,
    ifsc: Vec<SliceChecksum>,
    num_slices: usize,
}



/// Creates a standard PAR2 2.0 recovery volume set protecting `input_files`.
///
/// - Never mutates any original input file.
/// - Writes the index file at `output_index_path` (e.g. `archive.7z.par2`) and one or more
///   recovery volume files (e.g. `archive.7z.vol00+04.par2`) containing `Main`, `FileDesc`,
///   `IFSC`, `RecvSlic`, and `Creator` packets.
/// - Parallelizes Reed-Solomon slice accumulation across `rayon` according to `opts.threads`.
pub fn create_par2_set(
    input_files: &[PathBuf],
    output_index_path: &Path,
    opts: &Par2CreateOptions,
    cancel: &CancelToken,
) -> Result<Par2CreateReport> {
    check_cancelled(cancel)?;

    if input_files.is_empty() {
        return Err(SealBoxError::NotFound(
            "no input files provided for PAR2 creation".into(),
        ));
    }

    let base_dir = parent_dir_or_dot(output_index_path);
    if let Some(parent) = output_index_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }

    // Validate inputs and collect file sizes before choosing slice size.
    let mut file_sizes: Vec<u64> = Vec::with_capacity(input_files.len());
    let mut stored_names: Vec<String> = Vec::with_capacity(input_files.len());
    let mut seen_folded_names: HashSet<String> = HashSet::with_capacity(input_files.len());
    let mut total_bytes: u64 = 0;

    for path in input_files {
        check_cancelled(cancel)?;
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SealBoxError::NotFound(path.display().to_string()));
            }
            Err(e) => return Err(SealBoxError::Io(e)),
        };
        if !meta.is_file() {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "PAR2 input path is not a regular file: {}",
                path.display()
            )));
        }
        let rel_name = derive_stored_filename(path, &base_dir)?;
        if !seen_folded_names.insert(rel_name.to_lowercase()) {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "duplicate or case-colliding input filename in PAR2 set: {rel_name}"
            )));
        }
        let len = meta.len();
        total_bytes = total_bytes.checked_add(len).ok_or_else(|| {
            SealBoxError::LimitExceeded("total PAR2 input byte length overflows u64".into())
        })?;
        file_sizes.push(len);
        stored_names.push(rel_name);
    }

    if total_bytes == 0 {
        return Err(SealBoxError::UnsupportedFormat(
            "cannot create PAR2 recovery set for empty (0-byte) input files".into(),
        ));
    }

    let slice_size = resolve_slice_size(&file_sizes, total_bytes, opts.slice_size)?;
    let slice_size_usize = usize::try_from(slice_size).map_err(|_| {
        SealBoxError::LimitExceeded("PAR2 slice_size exceeds addressable memory".into())
    })?;
    let total_input_slices = count_total_slices(&file_sizes, slice_size)?;
    if total_input_slices == 0 {
        return Err(SealBoxError::UnsupportedFormat(
            "PAR2 input set has 0 slices".into(),
        ));
    }
    if total_input_slices > MAX_INPUT_SLICES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 input slice count ({total_input_slices}) exceeds spec maximum ({MAX_INPUT_SLICES})"
        )));
    }

    let redundancy_pct = opts.redundancy_percent.clamp(1, 50) as usize;
    let recovery_slices_count = total_input_slices
        .saturating_mul(redundancy_pct)
        .div_ceil(100)
        .max(1);
    if recovery_slices_count > GF16_ORDER {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 recovery slice count ({recovery_slices_count}) exceeds GF(2^16) limit ({GF16_ORDER})"
        )));
    }

    // Pass 1: Read each input file once (read-only) to compute FileDesc hashes and IFSC slice checksums.
    let mut records: Vec<InputFileRecord> = Vec::with_capacity(input_files.len());
    let mut slice_buf = vec![0u8; slice_size_usize];

    for ((src_path, rel_name), &expected_len) in input_files
        .iter()
        .zip(stored_names)
        .zip(file_sizes.iter())
    {
        check_cancelled(cancel)?;
        let record = scan_input_file_for_metadata(
            src_path,
            rel_name,
            expected_len,
            slice_size,
            &mut slice_buf,
            cancel,
        )?;
        records.push(record);
    }

    // CRITICAL PAR2 2.0 RULE: Sort recoverable files ascending by raw 16-byte File ID.
    records.sort_by_key(|r| r.desc.file_id);
    for pair in records.windows(2) {
        if pair[0].desc.file_id == pair[1].desc.file_id {
            return Err(SealBoxError::UnsupportedFormat(
                "duplicate File ID detected in PAR2 input set".into(),
            ));
        }
    }

    // Assemble critical metadata packets.
    let sorted_ids: Vec<[u8; 16]> = records.iter().map(|r| r.desc.file_id).collect();
    let main_body = encode_main_body(slice_size, &sorted_ids)?;
    let recovery_set_id = md5_bytes(&main_body);
    let recovery_set_id_hex = encode_hex(&recovery_set_id);

    let main_pkt = build_packet(&recovery_set_id, PACKET_TYPE_MAIN, &main_body);
    let mut file_desc_pkts = Vec::with_capacity(records.len());
    let mut ifsc_pkts = Vec::with_capacity(records.len());
    for rec in &records {
        let fd_body = encode_file_desc_body(&rec.desc);
        file_desc_pkts.push(build_packet(
            &recovery_set_id,
            PACKET_TYPE_FILE_DESC,
            &fd_body,
        ));
        if !rec.ifsc.is_empty() {
            let ifsc_body = encode_ifsc_body(&rec.desc.file_id, &rec.ifsc);
            ifsc_pkts.push(build_packet(&recovery_set_id, PACKET_TYPE_IFSC, &ifsc_body));
        }
    }
    let creator_body = pad_to_4_bytes(CREATOR_STRING);
    let creator_pkt = build_packet(&recovery_set_id, PACKET_TYPE_CREATOR, &creator_body);

    // Plan volume layout and paths.
    let volume_plan = plan_volumes(recovery_slices_count as u32, opts.volume_scheme);
    let digit_width = recovery_slices_count.to_string().len().max(2);
    let volume_paths: Vec<PathBuf> = volume_plan
        .iter()
        .map(|&(start_exp, count)| {
            build_volume_path(output_index_path, start_exp, count, digit_width)
        })
        .collect();

    // Write the index `.par2` file (Main + FileDesc + IFSC + Creator) atomically.
    check_cancelled(cancel)?;
    write_file_atomic(output_index_path, |w| {
        w.write_all(&main_pkt)?;
        for pkt in &file_desc_pkts {
            w.write_all(pkt)?;
        }
        for pkt in &ifsc_pkts {
            w.write_all(pkt)?;
        }
        w.write_all(&creator_pkt)?;
        Ok(())
    })?;

    // Compute and write recovery volume files in memory-bounded batches.
    let gf = gf16();
    let threads = resolve_threads(opts.threads);
    let total_rec_bytes = recovery_slices_count.saturating_mul(slice_size_usize);

    if total_rec_bytes <= MAX_RS_MEMORY_BYTES {
        // Single-pass disk read: compute all recovery slices in memory, then emit all volumes.
        let mut recovery_bufs = vec![vec![0u8; slice_size_usize]; recovery_slices_count];
        compute_recovery_batch(
            gf,
            &records,
            slice_size_usize,
            0,
            &mut recovery_bufs,
            threads,
            cancel,
        )?;

        for (&(start_exp, count), vol_path) in volume_plan.iter().zip(volume_paths.iter()) {
            check_cancelled(cancel)?;
            let start = start_exp as usize;
            let end = start + count as usize;
            write_file_atomic(vol_path, |w| {
                w.write_all(&main_pkt)?;
                for pkt in &file_desc_pkts {
                    w.write_all(pkt)?;
                }
                for pkt in &ifsc_pkts {
                    w.write_all(pkt)?;
                }
                for (offset, rec_data) in recovery_bufs[start..end].iter().enumerate() {
                    let exp = start_exp + offset as u32;
                    write_recv_slic_packet(w, &recovery_set_id, exp, rec_data)?;
                }
                w.write_all(&creator_pkt)?;
                Ok(())
            })?;
        }
    } else {
        // Bounded-memory streaming path for large recovery sets (> 64 MiB total recovery data).
        let max_blocks_per_pass = (MAX_RS_MEMORY_BYTES / slice_size_usize).max(1);

        for (&(vol_start, vol_count), vol_path) in volume_plan.iter().zip(volume_paths.iter()) {
            check_cancelled(cancel)?;
            write_file_atomic(vol_path, |w| {
                w.write_all(&main_pkt)?;
                for pkt in &file_desc_pkts {
                    w.write_all(pkt)?;
                }
                for pkt in &ifsc_pkts {
                    w.write_all(pkt)?;
                }

                let mut remaining = vol_count as usize;
                let mut cur_exp = vol_start;
                while remaining > 0 {
                    check_cancelled(cancel)?;
                    let batch_len = remaining.min(max_blocks_per_pass);
                    let mut batch_bufs = vec![vec![0u8; slice_size_usize]; batch_len];
                    compute_recovery_batch(
                        gf,
                        &records,
                        slice_size_usize,
                        cur_exp,
                        &mut batch_bufs,
                        threads,
                        cancel,
                    )?;
                    for (offset, rec_data) in batch_bufs.iter().enumerate() {
                        write_recv_slic_packet(
                            w,
                            &recovery_set_id,
                            cur_exp + offset as u32,
                            rec_data,
                        )?;
                    }
                    cur_exp += batch_len as u32;
                    remaining -= batch_len;
                }

                w.write_all(&creator_pkt)?;
                Ok(())
            })?;
        }
    }

    Ok(Par2CreateReport {
        index_path: output_index_path.to_path_buf(),
        volume_paths,
        slice_size,
        total_input_slices,
        recovery_slices_created: recovery_slices_count,
        recovery_set_id_hex,
    })
}


// ============================================================================
// Encoding & Planning Helpers
// ============================================================================

fn compute_recovery_batch(
    gf: &Gf16Tables,
    records: &[InputFileRecord],
    slice_size_usize: usize,
    start_exp: u32,
    recovery_bufs: &mut [Vec<u8>],
    threads: usize,
    cancel: &CancelToken,
) -> Result<()> {
    let batch_len = recovery_bufs.len();
    let use_parallel = threads > 1 && batch_len > 1;

    let mut run_work = || -> Result<()> {
        let mut input_buf = vec![0u8; slice_size_usize];
        let mut global_slice_idx = 0usize;

        for rec in records {
            if rec.num_slices == 0 {
                continue;
            }
            let mut file = crate::security::open_regular_file_read_nonblock(&rec.source_path)?;
            let mut total_read: u64 = 0;
            for _ in 0..rec.num_slices {
                check_cancelled(cancel)?;
                let remaining = rec.desc.file_len.saturating_sub(total_read);
                let to_read = remaining.min(slice_size_usize as u64) as usize;
                let n = read_up_to(&mut file, &mut input_buf[..to_read])?;
                if n < to_read {
                    return Err(SealBoxError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "input file '{}' shrank while encoding PAR2 recovery slices",
                            rec.source_path.display()
                        ),
                    )));
                }
                total_read += n as u64;
                input_buf[n..].fill(0);

                let base_const = gf.input_constant(global_slice_idx);
                if use_parallel {
                    recovery_bufs
                        .par_iter_mut()
                        .enumerate()
                        .for_each(|(offset, rec_buf)| {
                            let factor = gf.pow(base_const, start_exp + offset as u32);
                            gf.mul_add_slice(rec_buf, &input_buf, factor);
                        });
                } else {
                    for (offset, rec_buf) in recovery_bufs.iter_mut().enumerate() {
                        let factor = gf.pow(base_const, start_exp + offset as u32);
                        gf.mul_add_slice(rec_buf, &input_buf, factor);
                    }
                }
                global_slice_idx += 1;
            }
        }
        Ok(())
    };

    if use_parallel {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|e| SealBoxError::Engine {
                code: -1,
                message: format!("failed to build PAR2 rayon thread pool: {e}"),
            })?;
        pool.install(run_work)
    } else {
        run_work()
    }
}

fn scan_input_file_for_metadata(
    source_path: &Path,
    rel_name: String,
    expected_len: u64,
    slice_size: u64,
    slice_buf: &mut [u8],
    cancel: &CancelToken,
) -> Result<InputFileRecord> {
    let mut file = crate::security::open_regular_file_read_nonblock(source_path)?;
    let num_slices = usize::try_from(expected_len.div_ceil(slice_size))
        .map_err(|_| SealBoxError::LimitExceeded("PAR2 file slice count overflows usize".into()))?;

    let mut full_hasher = Md5::new();
    let mut first_16k_hasher = Md5::new();
    let mut hashed_16k: usize = 0;
    let mut total_read: u64 = 0;
    let mut ifsc = Vec::with_capacity(num_slices);

    for _ in 0..num_slices {
        check_cancelled(cancel)?;
        let remaining_expected = expected_len.saturating_sub(total_read);
        let to_read = remaining_expected.min(slice_buf.len() as u64) as usize;
        let n = read_up_to(&mut file, &mut slice_buf[..to_read])?;
        if n < to_read {
            return Err(SealBoxError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "input file '{}' shrank while reading for PAR2 creation",
                    source_path.display()
                ),
            )));
        }

        let actual_chunk = &slice_buf[..n];
        full_hasher.update(actual_chunk);
        if hashed_16k < HASH_16K_LEN {
            let take = (HASH_16K_LEN - hashed_16k).min(n);
            first_16k_hasher.update(&actual_chunk[..take]);
            hashed_16k += take;
        }
        total_read += n as u64;

        // Zero-pad the final slice in memory before computing IFSC MD5 + CRC-32.
        slice_buf[n..].fill(0);
        let slice_md5 = md5_bytes(slice_buf);
        let slice_crc32 = crc32fast::hash(slice_buf);
        ifsc.push(SliceChecksum {
            md5: slice_md5,
            crc32: slice_crc32,
        });
    }

    let hash_full = finalize_md5(full_hasher);
    let hash_16k = finalize_md5(first_16k_hasher);
    let file_id = compute_file_id(&hash_16k, expected_len, rel_name.as_bytes());

    Ok(InputFileRecord {
        source_path: source_path.to_path_buf(),
        desc: FileDescData {
            file_id,
            hash_full,
            hash_16k,
            file_len: expected_len,
            filename: rel_name,
        },
        ifsc,
        num_slices,
    })
}

fn resolve_slice_size(file_sizes: &[u64], total_bytes: u64, explicit: Option<u64>) -> Result<u64> {
    let non_empty_count = file_sizes.iter().filter(|&&s| s > 0).count();
    if non_empty_count > MAX_INPUT_SLICES {
        return Err(SealBoxError::LimitExceeded(format!(
            "cannot protect {non_empty_count} non-empty files (PAR2 spec maximum is {MAX_INPUT_SLICES} slices)"
        )));
    }

    if let Some(sz) = explicit {
        if sz == 0 || sz % 4 != 0 {
            return Err(SealBoxError::UnsupportedFormat(format!(
                "PAR2 slice_size ({sz}) must be non-zero and a multiple of 4 bytes"
            )));
        }
        if sz > MAX_SLICE_SIZE_BYTES {
            return Err(SealBoxError::LimitExceeded(format!(
                "PAR2 slice_size ({sz} bytes) exceeds maximum allowed ({MAX_SLICE_SIZE_BYTES} bytes)"
            )));
        }
        return Ok(sz);
    }

    let target_slices: u64 = if total_bytes <= 64 * 1024 {
        32
    } else if total_bytes <= 10 * 1024 * 1024 {
        200
    } else {
        2_000
    };

    let raw = total_bytes.div_ceil(target_slices).max(4);
    let mut slice_size = align_up_4(raw)?;

    while count_total_slices(file_sizes, slice_size)? > MAX_INPUT_SLICES {
        let next = slice_size.checked_mul(2).ok_or_else(|| {
            SealBoxError::LimitExceeded("unable to find valid PAR2 slice_size within u64".into())
        })?;
        slice_size = align_up_4(next)?;
    }

    if slice_size > MAX_SLICE_SIZE_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "computed PAR2 slice_size ({slice_size} bytes) exceeds maximum allowed ({MAX_SLICE_SIZE_BYTES} bytes)"
        )));
    }

    Ok(slice_size)
}

fn align_up_4(val: u64) -> Result<u64> {
    let rem = val % 4;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(4 - rem).ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 slice_size overflows u64 when 4-byte aligned".into())
        })
    }
}

fn count_total_slices(file_sizes: &[u64], slice_size: u64) -> Result<usize> {
    let mut total: usize = 0;
    for &sz in file_sizes {
        let n = usize::try_from(sz.div_ceil(slice_size))
            .map_err(|_| SealBoxError::LimitExceeded("PAR2 slice count overflows usize".into()))?;
        total = total.checked_add(n).ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 total slice count overflows usize".into())
        })?;
    }
    Ok(total)
}

fn plan_volumes(total_blocks: u32, scheme: Par2VolumeScheme) -> Vec<(u32, u32)> {
    debug_assert!(total_blocks > 0);
    match scheme {
        Par2VolumeScheme::SingleVolume => vec![(0, total_blocks)],
        Par2VolumeScheme::ExponentialVolumes => {
            let mut out = Vec::new();
            let mut start = 0u32;
            let mut size = 1u32;
            while start < total_blocks {
                let remaining = total_blocks - start;
                let count = size.min(remaining);
                out.push((start, count));
                start += count;
                size = size.saturating_mul(2);
            }
            out
        }
        Par2VolumeScheme::UniformVolumes { blocks_per_volume } => {
            let step = blocks_per_volume.max(1);
            let mut out = Vec::new();
            let mut start = 0u32;
            while start < total_blocks {
                let count = step.min(total_blocks - start);
                out.push((start, count));
                start += count;
            }
            out
        }
    }
}

pub(super) fn build_volume_path(
    output_index_path: &Path,
    start_exp: u32,
    count: u32,
    width: usize,
) -> PathBuf {
    let raw_name = output_index_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recovery.par2".to_string());

    let stem = if raw_name.len() > 5
        && raw_name.as_bytes()[raw_name.len() - 5..].eq_ignore_ascii_case(b".par2")
    {
        &raw_name[..raw_name.len() - 5]
    } else {
        raw_name.as_str()
    };

    let vol_name = format!("{stem}.vol{start_exp:0width$}+{count:0width$}.par2");
    match output_index_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(vol_name),
        _ => PathBuf::from(vol_name),
    }
}

fn derive_stored_filename(input_path: &Path, base_dir: &Path) -> Result<String> {
    let rel_candidate = input_path
        .strip_prefix(base_dir)
        .ok()
        .map(Path::to_path_buf)
        .or_else(|| {
            let c_base = fs::canonicalize(base_dir).ok()?;
            let c_in = fs::canonicalize(input_path).ok()?;
            c_in.strip_prefix(&c_base).ok().map(Path::to_path_buf)
        });

    let raw_rel = match rel_candidate {
        Some(rel) if !rel.as_os_str().is_empty() => path_to_forward_slash(&rel),
        _ => input_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| SealBoxError::UnsafePath(input_path.display().to_string()))?,
    };

    let sanitized = sanitize_archive_path(&raw_rel)?;
    Ok(path_to_forward_slash(&sanitized))
}

pub(super) fn path_to_forward_slash(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

// ============================================================================
// I/O, Hashing, Concurrency & Temp-File Utilities
// ============================================================================

#[inline]
pub(super) fn check_cancelled(cancel: &CancelToken) -> Result<()> {
    if cancel.is_cancelled() {
        Err(SealBoxError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) fn resolve_threads(requested: usize) -> usize {
    let max_hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    if requested == 0 {
        max_hw
    } else {
        requested.min(max_hw.max(64)).max(1)
    }
}

pub(super) fn parent_dir_or_dot(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[inline]
pub(super) fn finalize_md5(hasher: Md5) -> [u8; 16] {
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

#[inline]
pub(super) fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    finalize_md5(hasher)
}

pub(super) fn compute_file_md5(path: &Path, cancel: &CancelToken) -> Result<[u8; 16]> {
    let mut file = open_regular_file_read_no_follow(path)?;
    let mut hasher = Md5::new();
    let mut buf = [0u8; IO_BUF_SIZE];
    loop {
        check_cancelled(cancel)?;
        let n = read_up_to(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(finalize_md5(hasher))
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(super) fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub(super) fn copy_slice_range_zero_padded(
    src: &mut File,
    dst: &mut File,
    offset: u64,
    expected_len: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    src.seek(SeekFrom::Start(offset))?;
    dst.seek(SeekFrom::Start(offset))?;

    let mut remaining = expected_len;
    while remaining > 0 {
        let chunk = remaining.min(buf.len() as u64) as usize;
        let read_n = read_up_to(src, &mut buf[..chunk])?;
        if read_n < chunk {
            buf[read_n..chunk].fill(0);
        }
        dst.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(())
}

pub(super) fn reject_if_symlink_target(target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(SealBoxError::UnsafePath(format!(
                    "refusing to read or overwrite symlink/reparse point: {}",
                    target.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    }
}

/// Verifies via `fs::symlink_metadata` that neither any existing intermediate parent directory
/// under `base_dir` nor the target path itself is a symlink or Windows reparse point.
pub(super) fn ensure_no_symlink_under_base(base_dir: &Path, rel_path: &Path) -> Result<PathBuf> {
    let comps: Vec<_> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return Err(SealBoxError::UnsafePath(rel_path.display().to_string()));
    }

    let mut cur = base_dir.to_path_buf();
    let last_idx = comps.len() - 1;
    for (idx, part) in comps.iter().enumerate() {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(SealBoxError::UnsafePath(format!(
                        "refusing to traverse or modify symlink/reparse point: {}",
                        cur.display()
                    )));
                }
                if idx < last_idx && !meta.is_dir() {
                    return Err(SealBoxError::UnsafePath(format!(
                        "intermediate path component is not a directory: {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                for rest in &comps[(idx + 1)..] {
                    cur.push(rest);
                }
                break;
            }
            Err(e) => return Err(SealBoxError::Io(e)),
        }
    }

    Ok(cur)
}

pub(super) fn build_temp_sibling_path(target: &Path) -> PathBuf {
    let mut nonce = [0u8; 16];
    fill_os_random(&mut nonce);
    let mut name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("par2"));
    name.push(format!(".par2tmp.{}", encode_hex(&nonce)));
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

pub(super) fn create_temp_sibling_file(target: &Path) -> Result<(PathBuf, File)> {
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let candidate = build_temp_sibling_path(target);
        match open_exclusive_new_file_no_follow(&candidate, false) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SealBoxError::Io(e)),
        }
    }
    Err(SealBoxError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique PAR2 staging temporary file",
    )))
}

pub(super) fn write_file_atomic<F>(target: &Path, writer_fn: F) -> Result<()>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<()>,
{
    reject_if_symlink_target(target)?;
    let (tmp_path, file) = create_temp_sibling_file(target)?;
    // Declare guard BEFORE writer so the File handle closes before Drop removes `tmp_path` on error.
    let mut guard = TempFileCleanupGuard::new();
    guard.register(tmp_path.clone());

    {
        let mut writer = BufWriter::new(file);
        writer_fn(&mut writer)?;
        writer.flush()?;
        let inner = writer
            .into_inner()
            .map_err(|e| SealBoxError::Io(e.into_error()))?;
        inner.sync_all()?;
    }

    reject_if_symlink_target(target)?;
    fs::rename(&tmp_path, target)?;
    guard.disarm(&tmp_path);
    Ok(())
}

pub(super) struct TempFileCleanupGuard {
    paths: Vec<PathBuf>,
}

impl TempFileCleanupGuard {
    pub(super) fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub(super) fn register(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    pub(super) fn disarm(&mut self, path: &Path) {
        if let Some(pos) = self.paths.iter().position(|p| p == path) {
            self.paths.swap_remove(pos);
        }
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}
