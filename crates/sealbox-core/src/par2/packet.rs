use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};

use crate::archive::CancelToken;
use crate::security::{is_symlink_or_reparse, open_regular_file_read_no_follow, sanitize_archive_path};
use crate::{Result, SealBoxError};

use super::codec::{
    IO_BUF_SIZE, MAX_RS_MEMORY_BYTES, check_cancelled, encode_hex, finalize_md5, md5_bytes,
    parent_dir_or_dot, path_to_forward_slash, read_up_to,
};
use super::gf::GF16_ORDER;
use super::{MAX_INPUT_SLICES, MAX_SLICE_SIZE_BYTES};

/// 64-byte PAR2 packet header size.
pub(super) const PACKET_HEADER_LEN: usize = 64;
/// 8-byte PAR2 packet magic signature.
pub(super) const PACKET_MAGIC: &[u8; 8] = b"PAR2\0PKT";

/// 16-byte PAR2 packet type identifiers.
pub(super) const PACKET_TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
pub(super) const PACKET_TYPE_FILE_DESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
pub(super) const PACKET_TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
pub(super) const PACKET_TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";
pub(super) const PACKET_TYPE_CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

/// Creator string embedded in generated PAR2 Creator packets.
pub(super) const CREATOR_STRING: &[u8] = b"SealBox PAR2 Engine";
/// Byte length hashed for `FileDesc::hash_16k`.
pub(super) const HASH_16K_LEN: usize = 16 * 1024;


#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MainPacketData {
    pub(super) slice_size: u64,
    pub(super) recoverable_file_ids: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileDescData {
    pub(super) file_id: [u8; 16],
    pub(super) hash_full: [u8; 16],
    pub(super) hash_16k: [u8; 16],
    pub(super) file_len: u64,
    pub(super) filename: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SliceChecksum {
    pub(super) md5: [u8; 16],
    pub(super) crc32: u32,
}

#[derive(Debug, Clone)]
pub(super) struct RecoverySliceLoc {
    pub(super) exponent: u32,
    pub(super) path: PathBuf,
    pub(super) data_offset: u64,
    pub(super) data_len: u64,
}

#[derive(Debug)]
pub(super) struct LoadedPar2Set {
    pub(super) recovery_set_id_hex: String,
    pub(super) base_dir: PathBuf,
    pub(super) main: MainPacketData,
    pub(super) file_descs: HashMap<[u8; 16], FileDescData>,
    pub(super) sanitized_rel_paths: HashMap<[u8; 16], PathBuf>,
    pub(super) ifsc_map: HashMap<[u8; 16], Vec<SliceChecksum>>,
    pub(super) recovery_slices: Vec<RecoverySliceLoc>,
}

pub(super) fn load_par2_set(par2_index_path: &Path, cancel: &CancelToken) -> Result<LoadedPar2Set> {
    if !par2_index_path.is_file() {
        return Err(SealBoxError::NotFound(
            par2_index_path.display().to_string(),
        ));
    }

    let base_dir = parent_dir_or_dot(par2_index_path);
    let mut main_pkt: Option<MainPacketData> = None;
    let mut file_descs: HashMap<[u8; 16], FileDescData> = HashMap::new();
    let mut ifsc_map: HashMap<[u8; 16], Vec<SliceChecksum>> = HashMap::new();
    let mut recovery_candidates: HashMap<(u32, u64), RecoverySliceLoc> = HashMap::new();
    let mut target_set_id: Option<[u8; 16]> = None;

    // Scan the primary index file first to establish the target `recovery_set_id`.
    scan_par2_file(
        par2_index_path,
        &mut target_set_id,
        &mut main_pkt,
        &mut file_descs,
        &mut ifsc_map,
        &mut recovery_candidates,
        cancel,
    )?;

    let recovery_set_id = target_set_id.ok_or_else(|| {
        SealBoxError::CorruptArchive(format!(
            "no valid PAR2 packets found in '{}'",
            par2_index_path.display()
        ))
    })?;

    // Discover and scan all sibling `.par2` files matching `recovery_set_id`.
    let index_canon = fs::canonicalize(par2_index_path).ok();
    let mut sibling_paths = Vec::new();
    if let Ok(entries) = fs::read_dir(&base_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                continue;
            }
            let is_par2 = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
            if !is_par2 {
                continue;
            }
            if path == par2_index_path {
                continue;
            }
            if matches!(
                (&index_canon, fs::canonicalize(&path)),
                (Some(ic), Ok(pc)) if *ic == pc
            ) {
                continue;
            }
            sibling_paths.push(path);
        }
    }
    sibling_paths.sort();

    let mut fixed_set_id = Some(recovery_set_id);
    for sib_path in sibling_paths {
        check_cancelled(cancel)?;
        // Ignore unreadable sibling files silently so unrelated/locked files don't break verify,
        // while still propagating limit/corruption/cancellation errors from matching-set packets.
        match scan_par2_file(
            &sib_path,
            &mut fixed_set_id,
            &mut main_pkt,
            &mut file_descs,
            &mut ifsc_map,
            &mut recovery_candidates,
            cancel,
        ) {
            Ok(()) | Err(SealBoxError::Io(_)) => {}
            Err(err) => return Err(err),
        }
    }

    let main = main_pkt.ok_or_else(|| {
        SealBoxError::CorruptArchive("missing valid PAR2 Main packet in recovery set".into())
    })?;

    validate_slice_size_limit(main.slice_size)?;

    // Validate all recoverable file descriptors, path safety, path uniqueness, and slice budgets
    // up front on parse before touching any protected target file on disk.
    let mut seen_file_ids: HashSet<[u8; 16]> =
        HashSet::with_capacity(main.recoverable_file_ids.len());
    let mut seen_folded_files: HashMap<String, String> =
        HashMap::with_capacity(main.recoverable_file_ids.len());
    let mut seen_folded_ancestors: HashMap<String, String> = HashMap::new();
    let mut sanitized_rel_paths: HashMap<[u8; 16], PathBuf> =
        HashMap::with_capacity(main.recoverable_file_ids.len());
    let mut total_input_slices = 0usize;

    for file_id in &main.recoverable_file_ids {
        if !seen_file_ids.insert(*file_id) {
            return Err(SealBoxError::CorruptArchive(format!(
                "duplicate File ID {} in PAR2 Main packet",
                encode_hex(file_id)
            )));
        }

        let desc = file_descs.get(file_id).ok_or_else(|| {
            SealBoxError::CorruptArchive(format!(
                "missing PAR2 FileDesc packet for File ID {}",
                encode_hex(file_id)
            ))
        })?;

        let clean_rel = sanitize_archive_path(&desc.filename)?;
        let normalized_rel = path_to_forward_slash(&clean_rel);
        let folded_parts: Vec<String> = normalized_rel
            .split('/')
            .map(str::to_lowercase)
            .collect();
        let folded_rel = folded_parts.join("/");

        if let Some(prev) = seen_folded_files.get(&folded_rel) {
            return Err(SealBoxError::CorruptArchive(format!(
                "colliding file paths in PAR2 recovery set: '{prev}' and '{}'",
                desc.filename
            )));
        }
        if let Some(prev) = seen_folded_ancestors.get(&folded_rel) {
            return Err(SealBoxError::CorruptArchive(format!(
                "file/directory path collision in PAR2 recovery set: '{}' conflicts with '{prev}'",
                desc.filename
            )));
        }

        if folded_parts.len() > 1 {
            let mut prefix = String::with_capacity(folded_rel.len());
            for part in &folded_parts[..folded_parts.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                if let Some(prev) = seen_folded_files.get(&prefix) {
                    return Err(SealBoxError::CorruptArchive(format!(
                        "file/directory path collision in PAR2 recovery set: '{prev}' conflicts with '{}'",
                        desc.filename
                    )));
                }
                seen_folded_ancestors
                    .entry(prefix.clone())
                    .or_insert_with(|| desc.filename.clone());
            }
        }
        seen_folded_files.insert(folded_rel, desc.filename.clone());

        let total_slices_u64 = desc.file_len.div_ceil(main.slice_size);
        let total_slices = usize::try_from(total_slices_u64).map_err(|_| {
            SealBoxError::LimitExceeded("PAR2 file slice count overflows usize".into())
        })?;
        total_input_slices = total_input_slices
            .checked_add(total_slices)
            .filter(|&sum| sum <= MAX_INPUT_SLICES)
            .ok_or_else(|| {
                SealBoxError::LimitExceeded(format!(
                    "PAR2 recovery set exceeds maximum {MAX_INPUT_SLICES} input slices"
                ))
            })?;

        if total_slices > 0 {
            let entries = ifsc_map.get(file_id).ok_or_else(|| {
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
        }

        sanitized_rel_paths.insert(*file_id, clean_rel);
    }

    // Keep only recovery slices whose exact packet payload length matches `main.slice_size`,
    // deduplicating by exponent in ascending order.
    let expected_rec_len = main.slice_size;
    let mut recovery_map: BTreeMap<u32, RecoverySliceLoc> = BTreeMap::new();
    for loc in recovery_candidates.into_values() {
        if loc.data_len == expected_rec_len {
            recovery_map.entry(loc.exponent).or_insert(loc);
        }
    }
    if recovery_map.len() > GF16_ORDER {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 recovery slice count ({}) exceeds GF(2^16) limit ({GF16_ORDER})",
            recovery_map.len()
        )));
    }
    let recovery_slices: Vec<RecoverySliceLoc> = recovery_map.into_values().collect();

    Ok(LoadedPar2Set {
        recovery_set_id_hex: encode_hex(&recovery_set_id),
        base_dir,
        main,
        file_descs,
        sanitized_rel_paths,
        ifsc_map,
        recovery_slices,
    })
}

fn scan_par2_file(
    path: &Path,
    target_set_id: &mut Option<[u8; 16]>,
    main_pkt: &mut Option<MainPacketData>,
    file_descs: &mut HashMap<[u8; 16], FileDescData>,
    ifsc_map: &mut HashMap<[u8; 16], Vec<SliceChecksum>>,
    recovery_candidates: &mut HashMap<(u32, u64), RecoverySliceLoc>,
    cancel: &CancelToken,
) -> Result<()> {
    let mut file = open_regular_file_read_no_follow(path)?;
    let file_len = file.metadata()?.len();
    if file_len < PACKET_HEADER_LEN as u64 {
        return Ok(());
    }

    let mut scan_buf = vec![0u8; IO_BUF_SIZE];
    let mut cursor: u64 = 0;

    while cursor
        .checked_add(PACKET_HEADER_LEN as u64)
        .is_some_and(|end| end <= file_len)
    {
        check_cancelled(cancel)?;
        let Some(pkt_start) = find_next_packet_magic(&mut file, file_len, cursor, &mut scan_buf)?
        else {
            break;
        };

        if !pkt_start
            .checked_add(PACKET_HEADER_LEN as u64)
            .is_some_and(|end| end <= file_len)
        {
            break;
        }

        let mut header = [0u8; PACKET_HEADER_LEN];
        file.seek(SeekFrom::Start(pkt_start))?;
        file.read_exact(&mut header)?;

        let pkt_len = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let valid_bounds = pkt_len >= PACKET_HEADER_LEN as u64
            && pkt_len % 4 == 0
            && pkt_start
                .checked_add(pkt_len)
                .is_some_and(|end| end <= file_len);
        if !valid_bounds {
            cursor = pkt_start.saturating_add(1);
            continue;
        }

        let expected_pkt_md5: [u8; 16] = header[16..32].try_into().unwrap();
        let pkt_set_id: [u8; 16] = header[32..48].try_into().unwrap();
        let pkt_type: [u8; 16] = header[48..64].try_into().unwrap();
        let body_len = pkt_len - (PACKET_HEADER_LEN as u64);

        // If we already locked onto a Recovery Set ID, skip non-matching packets fast.
        if target_set_id.is_some_and(|target_id| pkt_set_id != target_id) {
            if verify_packet_md5(
                &mut file,
                &header,
                pkt_start,
                body_len,
                &expected_pkt_md5,
                &mut scan_buf,
            )? {
                cursor = pkt_start.saturating_add(pkt_len);
            } else {
                cursor = pkt_start.saturating_add(1);
            }
            continue;
        }

        if &pkt_type == PACKET_TYPE_RECV_SLIC {
            // Stream-verify Recovery Slice packets without buffering large slice payloads in RAM.
            let slice_data_len = body_len.saturating_sub(4);
            if body_len < 8 || slice_data_len % 4 != 0 || slice_data_len > MAX_SLICE_SIZE_BYTES {
                cursor = pkt_start.saturating_add(1);
                continue;
            }
            if !verify_packet_md5(
                &mut file,
                &header,
                pkt_start,
                body_len,
                &expected_pkt_md5,
                &mut scan_buf,
            )? {
                cursor = pkt_start.saturating_add(1);
                continue;
            }
            if target_set_id.is_none() {
                *target_set_id = Some(pkt_set_id);
            }
            let mut exp_bytes = [0u8; 4];
            file.seek(SeekFrom::Start(pkt_start.saturating_add(PACKET_HEADER_LEN as u64)))?;
            file.read_exact(&mut exp_bytes)?;
            let exponent = u32::from_le_bytes(exp_bytes);
            if recovery_candidates.len() < GF16_ORDER * 2 {
                recovery_candidates
                    .entry((exponent, slice_data_len))
                    .or_insert_with(|| RecoverySliceLoc {
                        exponent,
                        path: path.to_path_buf(),
                        data_offset: pkt_start
                            .saturating_add(PACKET_HEADER_LEN as u64)
                            .saturating_add(4),
                        data_len: slice_data_len,
                    });
            }
            cursor = pkt_start.saturating_add(pkt_len);
            continue;
        }

        // Metadata packets (Main, FileDesc, IFSC, Creator, or unknown extensions).
        // Guard against absurd metadata packet sizes (> 64 MiB).
        if body_len > MAX_RS_MEMORY_BYTES as u64 {
            cursor = pkt_start.saturating_add(1);
            continue;
        }

        let mut body = vec![0u8; body_len as usize];
        file.seek(SeekFrom::Start(pkt_start.saturating_add(PACKET_HEADER_LEN as u64)))?;
        file.read_exact(&mut body)?;

        let mut hasher = Md5::new();
        hasher.update(&header[32..64]);
        hasher.update(&body);
        let computed = finalize_md5(hasher);
        if computed != expected_pkt_md5 {
            cursor = pkt_start.saturating_add(1);
            continue;
        }

        if target_set_id.is_none() {
            *target_set_id = Some(pkt_set_id);
        }

        match &pkt_type {
            t if t == PACKET_TYPE_MAIN => {
                if md5_bytes(&body) == pkt_set_id {
                    let parsed = parse_main_body(&body)?;
                    if let Some(existing) = main_pkt.as_ref() {
                        if existing != &parsed {
                            return Err(SealBoxError::CorruptArchive(
                                "conflicting PAR2 Main packets for the same recovery set".into(),
                            ));
                        }
                    } else {
                        *main_pkt = Some(parsed);
                    }
                }
            }
            t if t == PACKET_TYPE_FILE_DESC => {
                if let Some(parsed) = parse_file_desc_body(&body) {
                    if let Some(existing) = file_descs.get(&parsed.file_id) {
                        if existing != &parsed {
                            return Err(SealBoxError::CorruptArchive(format!(
                                "conflicting PAR2 FileDesc packets for File ID {}",
                                encode_hex(&parsed.file_id)
                            )));
                        }
                    } else {
                        file_descs.insert(parsed.file_id, parsed);
                    }
                }
            }
            t if t == PACKET_TYPE_IFSC => {
                if let Some((file_id, entries)) = parse_ifsc_body(&body)? {
                    if let Some(existing) = ifsc_map.get(&file_id) {
                        if existing != &entries {
                            return Err(SealBoxError::CorruptArchive(format!(
                                "conflicting PAR2 IFSC packets for File ID {}",
                                encode_hex(&file_id)
                            )));
                        }
                    } else {
                        ifsc_map.insert(file_id, entries);
                    }
                }
            }
            _ => {}
        }

        cursor = pkt_start.saturating_add(pkt_len);
    }

    Ok(())
}

fn find_next_packet_magic(
    file: &mut File,
    file_len: u64,
    start_offset: u64,
    scan_buf: &mut [u8],
) -> io::Result<Option<u64>> {
    let mut pos = start_offset;
    while pos.checked_add(8).is_some_and(|end| end <= file_len) {
        file.seek(SeekFrom::Start(pos))?;
        let n = read_up_to(file, scan_buf)?;
        if n < 8 {
            return Ok(None);
        }
        if let Some(rel) = scan_buf[..n]
            .windows(8)
            .position(|window| window == PACKET_MAGIC)
        {
            return Ok(Some(pos.saturating_add(rel as u64)));
        }
        pos = pos.saturating_add((n - 7) as u64);
    }
    Ok(None)
}

fn verify_packet_md5(
    file: &mut File,
    header: &[u8; PACKET_HEADER_LEN],
    pkt_start: u64,
    body_len: u64,
    expected_md5: &[u8; 16],
    buf: &mut [u8],
) -> io::Result<bool> {
    let mut hasher = Md5::new();
    hasher.update(&header[32..64]);
    file.seek(SeekFrom::Start(pkt_start + PACKET_HEADER_LEN as u64))?;

    let mut remaining = body_len;
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = read_up_to(file, &mut buf[..to_read])?;
        if n == 0 {
            return Ok(false);
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    Ok(finalize_md5(hasher) == *expected_md5)
}

// ============================================================================
// Binary Packet Encoding & Decoding (PAR2 2.0 Format)
// ============================================================================

pub(super) fn build_packet(recovery_set_id: &[u8; 16], pkt_type: &[u8; 16], body: &[u8]) -> Vec<u8> {
    debug_assert_eq!(body.len() % 4, 0, "PAR2 packet body must be 4-byte aligned");
    let total_len = (PACKET_HEADER_LEN + body.len()) as u64;

    let mut hasher = Md5::new();
    hasher.update(recovery_set_id);
    hasher.update(pkt_type);
    hasher.update(body);
    let pkt_md5 = finalize_md5(hasher);

    let mut out = Vec::with_capacity(PACKET_HEADER_LEN + body.len());
    out.extend_from_slice(PACKET_MAGIC);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&pkt_md5);
    out.extend_from_slice(recovery_set_id);
    out.extend_from_slice(pkt_type);
    out.extend_from_slice(body);
    out
}

pub(super) fn write_recv_slic_packet(
    writer: &mut impl Write,
    recovery_set_id: &[u8; 16],
    exponent: u32,
    recovery_data: &[u8],
) -> io::Result<()> {
    debug_assert_eq!(recovery_data.len() % 4, 0);
    let exp_bytes = exponent.to_le_bytes();
    let total_len = (PACKET_HEADER_LEN + 4 + recovery_data.len()) as u64;

    let mut hasher = Md5::new();
    hasher.update(recovery_set_id);
    hasher.update(PACKET_TYPE_RECV_SLIC);
    hasher.update(exp_bytes);
    hasher.update(recovery_data);
    let pkt_md5 = finalize_md5(hasher);

    writer.write_all(PACKET_MAGIC)?;
    writer.write_all(&total_len.to_le_bytes())?;
    writer.write_all(&pkt_md5)?;
    writer.write_all(recovery_set_id)?;
    writer.write_all(PACKET_TYPE_RECV_SLIC)?;
    writer.write_all(&exp_bytes)?;
    writer.write_all(recovery_data)?;
    Ok(())
}

pub(super) fn encode_main_body(slice_size: u64, sorted_file_ids: &[[u8; 16]]) -> Result<Vec<u8>> {
    let count = u32::try_from(sorted_file_ids.len()).map_err(|_| {
        SealBoxError::LimitExceeded("PAR2 recoverable file count exceeds u32::MAX".into())
    })?;
    let mut body = Vec::with_capacity(12 + sorted_file_ids.len() * 16);
    body.extend_from_slice(&slice_size.to_le_bytes());
    body.extend_from_slice(&count.to_le_bytes());
    for id in sorted_file_ids {
        body.extend_from_slice(id);
    }
    Ok(body)
}

pub(super) fn validate_slice_size_limit(slice_size: u64) -> Result<()> {
    if slice_size == 0 || slice_size % 4 != 0 {
        return Err(SealBoxError::CorruptArchive(format!(
            "invalid PAR2 slice_size ({slice_size}): must be non-zero and a multiple of 4 bytes"
        )));
    }
    if slice_size > MAX_SLICE_SIZE_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 slice_size ({slice_size} bytes) exceeds maximum allowed ({MAX_SLICE_SIZE_BYTES} bytes)"
        )));
    }
    if usize::try_from(slice_size).is_err() {
        return Err(SealBoxError::LimitExceeded(
            "PAR2 slice_size exceeds addressable memory".into(),
        ));
    }
    Ok(())
}

pub(super) fn parse_main_body(body: &[u8]) -> Result<MainPacketData> {
    if body.len() < 12 {
        return Err(SealBoxError::CorruptArchive(
            "PAR2 Main packet body shorter than 12 bytes".into(),
        ));
    }
    let slice_size = u64::from_le_bytes(body[0..8].try_into().unwrap());
    validate_slice_size_limit(slice_size)?;

    let count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
    if count > MAX_INPUT_SLICES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 Main packet recoverable file count ({count}) exceeds maximum ({MAX_INPUT_SLICES})"
        )));
    }
    let recoverable_bytes = count.checked_mul(16).ok_or_else(|| {
        SealBoxError::LimitExceeded("PAR2 Main packet file ID table overflows usize".into())
    })?;
    let min_len = 12usize.checked_add(recoverable_bytes).ok_or_else(|| {
        SealBoxError::LimitExceeded("PAR2 Main packet length overflows usize".into())
    })?;
    if body.len() < min_len || (body.len() - min_len) % 16 != 0 {
        return Err(SealBoxError::CorruptArchive(
            "PAR2 Main packet body has invalid file ID section length".into(),
        ));
    }

    let mut ids = Vec::with_capacity(count);
    let mut seen_ids = HashSet::with_capacity(count);
    for chunk in body[12..min_len].chunks_exact(16) {
        let id: [u8; 16] = chunk.try_into().unwrap();
        if !seen_ids.insert(id) {
            return Err(SealBoxError::CorruptArchive(format!(
                "duplicate File ID {} in PAR2 Main packet",
                encode_hex(&id)
            )));
        }
        ids.push(id);
    }
    Ok(MainPacketData {
        slice_size,
        recoverable_file_ids: ids,
    })
}

pub(super) fn compute_file_id(hash_16k: &[u8; 16], file_len: u64, unpadded_name: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(hash_16k);
    hasher.update(file_len.to_le_bytes());
    hasher.update(unpadded_name);
    finalize_md5(hasher)
}

pub(super) fn encode_file_desc_body(desc: &FileDescData) -> Vec<u8> {
    let name_bytes = desc.filename.as_bytes();
    let padded_name_len = (name_bytes.len() + 3) & !3;
    let mut body = Vec::with_capacity(56 + padded_name_len);
    body.extend_from_slice(&desc.file_id);
    body.extend_from_slice(&desc.hash_full);
    body.extend_from_slice(&desc.hash_16k);
    body.extend_from_slice(&desc.file_len.to_le_bytes());
    body.extend_from_slice(name_bytes);
    body.resize(56 + padded_name_len, 0);
    body
}

pub(super) fn parse_file_desc_body(body: &[u8]) -> Option<FileDescData> {
    if body.len() < 60 || body.len() % 4 != 0 {
        return None;
    }
    let file_id: [u8; 16] = body[0..16].try_into().ok()?;
    let hash_full: [u8; 16] = body[16..32].try_into().ok()?;
    let hash_16k: [u8; 16] = body[32..48].try_into().ok()?;
    let file_len = u64::from_le_bytes(body[48..56].try_into().ok()?);

    let mut name_raw = &body[56..];
    while let Some(stripped) = name_raw.strip_suffix(&[0]) {
        name_raw = stripped;
    }
    if name_raw.is_empty() {
        return None;
    }

    // Verify canonical PAR2 File ID integrity.
    if compute_file_id(&hash_16k, file_len, name_raw) != file_id {
        return None;
    }

    let filename = String::from_utf8(name_raw.to_vec()).ok()?;
    Some(FileDescData {
        file_id,
        hash_full,
        hash_16k,
        file_len,
        filename,
    })
}

pub(super) fn encode_ifsc_body(file_id: &[u8; 16], checksums: &[SliceChecksum]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + checksums.len() * 20);
    body.extend_from_slice(file_id);
    for entry in checksums {
        body.extend_from_slice(&entry.md5);
        body.extend_from_slice(&entry.crc32.to_le_bytes());
    }
    body
}

pub(super) fn parse_ifsc_body(body: &[u8]) -> Result<Option<([u8; 16], Vec<SliceChecksum>)>> {
    if body.len() < 16 || (body.len() - 16) % 20 != 0 {
        return Ok(None);
    }
    let file_id: [u8; 16] = body[0..16].try_into().unwrap();
    let count = (body.len() - 16) / 20;
    if count > MAX_INPUT_SLICES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 IFSC slice count ({count}) exceeds maximum ({MAX_INPUT_SLICES})"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for chunk in body[16..].chunks_exact(20) {
        let md5: [u8; 16] = chunk[0..16].try_into().unwrap();
        let crc32 = u32::from_le_bytes(chunk[16..20].try_into().unwrap());
        entries.push(SliceChecksum { md5, crc32 });
    }
    Ok(Some((file_id, entries)))
}

pub(super) fn pad_to_4_bytes(bytes: &[u8]) -> Vec<u8> {
    let padded_len = (bytes.len() + 3) & !3;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(bytes);
    out.resize(padded_len, 0);
    out
}
