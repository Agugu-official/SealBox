//! Pure-Rust damaged ZIP structural salvage and 7z header/tail diagnostics.
//!
//! All scanning and payload copying streams through fixed-size buffers so large
//! archives are never loaded wholly into memory.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::encoding::decode_filename;
use crate::security::{
    is_symlink_or_reparse, open_exclusive_new_file_no_follow, open_regular_file_read_no_follow,
    sanitize_archive_path, sanitize_for_terminal,
};
use crate::{Result, SealBoxError};

/// ZIP Local File Header signature (`PK\x03\x04`).
pub const LFH_SIG: u32 = 0x0403_4b50;
/// ZIP Central Directory File Header signature (`PK\x01\x02`).
pub const CDH_SIG: u32 = 0x0201_4b50;
/// ZIP End of Central Directory signature (`PK\x05\x06`).
pub const EOCD_SIG: u32 = 0x0605_4b50;
/// ZIP Data Descriptor signature (`PK\x07\x08`).
pub const DATA_DESC_SIG: u32 = 0x0807_4b50;

const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;

const LFH_SIG_BYTES: [u8; 4] = LFH_SIG.to_le_bytes();
const CDH_SIG_BYTES: [u8; 4] = CDH_SIG.to_le_bytes();
const EOCD_SIG_BYTES: [u8; 4] = EOCD_SIG.to_le_bytes();
const DATA_DESC_SIG_BYTES: [u8; 4] = DATA_DESC_SIG.to_le_bytes();
const ZIP64_EOCD_SIG_BYTES: [u8; 4] = ZIP64_EOCD_SIG.to_le_bytes();

const LFH_FIXED_LEN: usize = 30;
const CDH_FIXED_LEN: usize = 46;
const EOCD_FIXED_LEN: usize = 22;
const ZIP64_EOCD_FIXED_LEN: usize = 56;
const ZIP64_LOCATOR_FIXED_LEN: usize = 20;

const FLAG_ENCRYPTED: u16 = 1 << 0;
const FLAG_DATA_DESCRIPTOR: u16 = 1 << 3;
const FLAG_UTF8: u16 = 1 << 11;

const MAX_ZIP_FILENAME_LEN: usize = 4096;
const MAX_EOCD_COMMENT_LEN: u64 = 65_535;
const SCAN_CHUNK_SIZE: usize = 64 * 1024;
const COPY_BUF_SIZE: usize = 64 * 1024;
/// Maximum attempts when allocating an exclusive random sibling staging file.
const MAX_TEMP_CREATE_ATTEMPTS: usize = 64;

/// 7z 6-byte magic signature (`7z\xBC\xAF\x27\x1C`).
const SEVENZ_SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const SEVENZ_START_HEADER_LEN: usize = 32;
/// Upper bound on end-header size we stream-hash for CRC diagnostics (64 MiB).
const SEVENZ_MAX_DIAGNOSTIC_CRC_BYTES: u64 = 64 * 1024 * 1024;

/// A Local File Header entry discovered by scanning a damaged ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SalvagedZipEntry {
    pub filename: String,
    pub compression_method: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub data_offset: u64,
    pub flags: u16,
    pub truncated: bool,
}

/// Summary report returned after salvaging a damaged ZIP archive into a clean output file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipRepairReport {
    pub entries_found: usize,
    pub entries_recovered: usize,
    pub entries_skipped: usize,
    pub bytes_scanned: u64,
    pub had_valid_eocd: bool,
    pub recovered_names: Vec<String>,
    pub warnings: Vec<String>,
}

/// Structural health diagnosis of a 7z archive's 32-byte `SignatureHeader` and end-header bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevenZipDiagnostic {
    pub has_start_signature: bool,
    pub version_major: u8,
    pub version_minor: u8,
    pub next_header_offset: u64,
    pub next_header_size: u64,
    pub file_size: u64,
    pub appears_truncated: bool,
    pub notes: Vec<String>,
}

struct InternalZipEntry {
    entry: SalvagedZipEntry,
    version_needed: u16,
    mod_time: u16,
    mod_date: u16,
    preserved_extra: Vec<u8>,
}

struct ZipScanResult {
    entries: Vec<InternalZipEntry>,
    unsafe_skipped: usize,
    bytes_scanned: u64,
    warnings: Vec<String>,
}

struct ParsedLfhHeader {
    version_needed: u16,
    flags: u16,
    compression_method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    data_offset: u64,
    raw_name: String,
    preserved_extra: Vec<u8>,
}

enum LfhCandidate {
    Valid(ParsedLfhHeader),
    FalsePositive,
}

struct CentralDirRecord {
    filename_bytes: Vec<u8>,
    version_needed: u16,
    flags: u16,
    compression_method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    preserved_extra: Vec<u8>,
    is_dir: bool,
}

/// Streams a potentially damaged ZIP archive and salvages all structurally valid Local File Headers.
///
/// - Validates header sanity (supported compression methods: `0` Store, `8` Deflate, `93` Zstd,
///   `99` WinZip AE-x; filename length and bounds within file size).
/// - Handles bit 3 (Data Descriptor) entries whose LFH declares `compressed_size == 0` by scanning
///   forward to a verified Data Descriptor (`PK\x07\x08` or 12-byte signature-less descriptor) or
///   the next valid ZIP structural header (`PK\x03\x04` / `PK\x01\x02` / `PK\x05\x06`).
/// - Sanitizes all entry filenames via [`crate::security::sanitize_archive_path`], skipping unsafe
///   traversal/absolute paths.
pub fn scan_damaged_zip(path: &Path) -> Result<Vec<SalvagedZipEntry>> {
    let mut file = open_input_file(path)?;
    let scan = scan_zip_internal(&mut file)?;
    Ok(scan.entries.into_iter().map(|e| e.entry).collect())
}

/// Salvages intact entries from `damaged_path` and writes a clean, standard ZIP archive
/// (contiguous Local File Headers + raw payloads + rebuilt Central Directory + valid EOCD)
/// to `repaired_output`.
///
/// Truncated trailing entries and unsafe paths (e.g. Zip-Slip traversal) are skipped and reported
/// in [`ZipRepairReport::warnings`].
pub fn repair_zip(damaged_path: &Path, repaired_output: &Path) -> Result<ZipRepairReport> {
    let mut src = open_input_file(damaged_path)?;

    reject_unsafe_output_target(repaired_output)?;

    if paths_refer_to_same_file(damaged_path, repaired_output) {
        return Err(SealBoxError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "repaired_output must be a different path from damaged_path",
        )));
    }

    let had_valid_eocd = check_valid_eocd(&mut src)?;
    let scan = scan_zip_internal(&mut src)?;

    let entries_found = scan.entries.len().saturating_add(scan.unsafe_skipped);
    let mut entries_recovered = 0usize;
    let mut entries_skipped = scan.unsafe_skipped;
    let mut recovered_names = Vec::with_capacity(scan.entries.len());
    let mut warnings = scan.warnings;

    write_zip_atomic(repaired_output, |writer| {
        let mut current_offset: u64 = 0;
        let mut cd_records = Vec::with_capacity(scan.entries.len());
        let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
        let mut seen_folded_names: HashMap<String, String> =
            HashMap::with_capacity(scan.entries.len());

        for item in scan.entries {
            let entry = item.entry;
            if entry.truncated {
                entries_skipped += 1;
                warnings.push(format!(
                    "skipped truncated entry '{}' at offset {} (incomplete payload)",
                    sanitize_for_terminal(&entry.filename),
                    entry.local_header_offset
                ));
                continue;
            }

            let name_bytes = entry.filename.as_bytes();
            if name_bytes.len() > u16::MAX as usize {
                entries_skipped += 1;
                warnings.push(format!(
                    "skipped entry at offset {}: sanitized UTF-8 filename exceeds 65535 bytes",
                    entry.local_header_offset
                ));
                continue;
            }

            // Recompute CRC-32 for unencrypted Store entries when missing (e.g. missing data descriptor).
            let mut crc32 = entry.crc32;
            let mut uncompressed_size = entry.uncompressed_size;
            if entry.compression_method == 0 && (entry.flags & FLAG_ENCRYPTED) == 0 {
                uncompressed_size = entry.compressed_size;
                if crc32 == 0 && entry.compressed_size > 0 {
                    crc32 = compute_file_range_crc32(
                        &mut src,
                        entry.data_offset,
                        entry.compressed_size,
                        &mut copy_buf,
                    )?;
                }
            }

            // Clear bit 3 (we write exact sizes & CRC directly into LFH/CDH) and mark UTF-8 when needed.
            let mut clean_flags = entry.flags & !FLAG_DATA_DESCRIPTOR;
            if !entry.filename.is_ascii() {
                clean_flags |= FLAG_UTF8;
            }

            let needs_zip64_lfh =
                entry.compressed_size >= u32::MAX as u64 || uncompressed_size >= u32::MAX as u64;
            let version_needed = resolve_version_needed(
                item.version_needed,
                entry.compression_method,
                needs_zip64_lfh,
            );

            let lfh_extra = build_lfh_extra(
                &item.preserved_extra,
                needs_zip64_lfh,
                uncompressed_size,
                entry.compressed_size,
            );
            if lfh_extra.len() > u16::MAX as usize {
                entries_skipped += 1;
                warnings.push(format!(
                    "skipped entry '{}': extra field exceeds 65535 bytes",
                    sanitize_for_terminal(&entry.filename)
                ));
                continue;
            }

            // Detect exact and case-insensitive duplicate entry names (including trailing-slash collisions).
            let folded_key = entry.filename.trim_end_matches('/').to_lowercase();
            if let Some(first_name) = seen_folded_names.get(&folded_key) {
                let display_cur = sanitize_for_terminal(&entry.filename);
                let display_first = sanitize_for_terminal(first_name);
                if *first_name == entry.filename {
                    warnings.push(format!(
                        "duplicate entry name '{display_cur}' at offset {} (exact duplicate)",
                        entry.local_header_offset
                    ));
                } else {
                    warnings.push(format!(
                        "duplicate entry name '{display_cur}' at offset {} (case-insensitive collision with '{display_first}')",
                        entry.local_header_offset
                    ));
                }
            } else {
                seen_folded_names.insert(folded_key, entry.filename.clone());
            }

            let new_local_header_offset = current_offset;
            let (lfh_comp_u32, lfh_uncomp_u32) = if needs_zip64_lfh {
                (u32::MAX, u32::MAX)
            } else {
                (entry.compressed_size as u32, uncompressed_size as u32)
            };

            let mut lfh = [0u8; LFH_FIXED_LEN];
            lfh[0..4].copy_from_slice(&LFH_SIG_BYTES);
            lfh[4..6].copy_from_slice(&version_needed.to_le_bytes());
            lfh[6..8].copy_from_slice(&clean_flags.to_le_bytes());
            lfh[8..10].copy_from_slice(&entry.compression_method.to_le_bytes());
            lfh[10..12].copy_from_slice(&item.mod_time.to_le_bytes());
            lfh[12..14].copy_from_slice(&item.mod_date.to_le_bytes());
            lfh[14..18].copy_from_slice(&crc32.to_le_bytes());
            lfh[18..22].copy_from_slice(&lfh_comp_u32.to_le_bytes());
            lfh[22..26].copy_from_slice(&lfh_uncomp_u32.to_le_bytes());
            lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            lfh[28..30].copy_from_slice(&(lfh_extra.len() as u16).to_le_bytes());

            writer.write_all(&lfh)?;
            writer.write_all(name_bytes)?;
            writer.write_all(&lfh_extra)?;

            copy_exact_range(
                &mut src,
                writer,
                entry.data_offset,
                entry.compressed_size,
                &mut copy_buf,
            )?;

            current_offset = current_offset
                .checked_add(LFH_FIXED_LEN as u64)
                .and_then(|v| v.checked_add(name_bytes.len() as u64))
                .and_then(|v| v.checked_add(lfh_extra.len() as u64))
                .and_then(|v| v.checked_add(entry.compressed_size))
                .ok_or_else(|| {
                    SealBoxError::LimitExceeded(
                        "repaired ZIP archive exceeds u64 offset range".into(),
                    )
                })?;

            let is_dir = entry.filename.ends_with('/');
            cd_records.push(CentralDirRecord {
                filename_bytes: name_bytes.to_vec(),
                version_needed,
                flags: clean_flags,
                compression_method: entry.compression_method,
                mod_time: item.mod_time,
                mod_date: item.mod_date,
                crc32,
                compressed_size: entry.compressed_size,
                uncompressed_size,
                local_header_offset: new_local_header_offset,
                preserved_extra: item.preserved_extra,
                is_dir,
            });

            entries_recovered += 1;
            recovered_names.push(entry.filename);
        }

        if entries_recovered == 0 {
            warnings.push("no recoverable ZIP entries found".to_string());
        }

        // Write freshly rebuilt Central Directory.
        let cd_start_offset = current_offset;
        for rec in &cd_records {
            let need_uncomp_64 = rec.uncompressed_size >= u32::MAX as u64;
            let need_comp_64 = rec.compressed_size >= u32::MAX as u64;
            let need_offset_64 = rec.local_header_offset >= u32::MAX as u64;
            let needs_zip64_cd = need_uncomp_64 || need_comp_64 || need_offset_64;

            let version_needed =
                resolve_version_needed(rec.version_needed, rec.compression_method, needs_zip64_cd);
            let version_made_by: u16 = (3u16 << 8) | version_needed;
            let cd_extra = {
                let full = build_cdh_extra(
                    &rec.preserved_extra,
                    need_uncomp_64,
                    need_comp_64,
                    need_offset_64,
                    rec.uncompressed_size,
                    rec.compressed_size,
                    rec.local_header_offset,
                );
                if full.len() <= u16::MAX as usize {
                    full
                } else {
                    build_cdh_extra(
                        &[],
                        need_uncomp_64,
                        need_comp_64,
                        need_offset_64,
                        rec.uncompressed_size,
                        rec.compressed_size,
                        rec.local_header_offset,
                    )
                }
            };
            let cd_extra_slice: &[u8] = &cd_extra;

            let cd_comp_u32 = if need_comp_64 {
                u32::MAX
            } else {
                rec.compressed_size as u32
            };
            let cd_uncomp_u32 = if need_uncomp_64 {
                u32::MAX
            } else {
                rec.uncompressed_size as u32
            };
            let cd_offset_u32 = if need_offset_64 {
                u32::MAX
            } else {
                rec.local_header_offset as u32
            };
            let external_attrs: u32 = if rec.is_dir {
                0x0000_0010 | (0o040755u32 << 16)
            } else {
                0o100644u32 << 16
            };

            let mut cdh = [0u8; CDH_FIXED_LEN];
            cdh[0..4].copy_from_slice(&CDH_SIG_BYTES);
            cdh[4..6].copy_from_slice(&version_made_by.to_le_bytes());
            cdh[6..8].copy_from_slice(&version_needed.to_le_bytes());
            cdh[8..10].copy_from_slice(&rec.flags.to_le_bytes());
            cdh[10..12].copy_from_slice(&rec.compression_method.to_le_bytes());
            cdh[12..14].copy_from_slice(&rec.mod_time.to_le_bytes());
            cdh[14..16].copy_from_slice(&rec.mod_date.to_le_bytes());
            cdh[16..20].copy_from_slice(&rec.crc32.to_le_bytes());
            cdh[20..24].copy_from_slice(&cd_comp_u32.to_le_bytes());
            cdh[24..28].copy_from_slice(&cd_uncomp_u32.to_le_bytes());
            cdh[28..30].copy_from_slice(&(rec.filename_bytes.len() as u16).to_le_bytes());
            cdh[30..32].copy_from_slice(&(cd_extra_slice.len() as u16).to_le_bytes());
            cdh[32..34].copy_from_slice(&0u16.to_le_bytes()); // file comment length
            cdh[34..36].copy_from_slice(&0u16.to_le_bytes()); // disk number start
            cdh[36..38].copy_from_slice(&0u16.to_le_bytes()); // internal file attributes
            cdh[38..42].copy_from_slice(&external_attrs.to_le_bytes());
            cdh[42..46].copy_from_slice(&cd_offset_u32.to_le_bytes());

            writer.write_all(&cdh)?;
            writer.write_all(&rec.filename_bytes)?;
            writer.write_all(cd_extra_slice)?;

            current_offset = current_offset
                .checked_add(CDH_FIXED_LEN as u64)
                .and_then(|v| v.checked_add(rec.filename_bytes.len() as u64))
                .and_then(|v| v.checked_add(cd_extra_slice.len() as u64))
                .ok_or_else(|| {
                    SealBoxError::LimitExceeded(
                        "repaired ZIP central directory exceeds u64 offset range".into(),
                    )
                })?;
        }

        let cd_size = current_offset.saturating_sub(cd_start_offset);
        let total_entries = cd_records.len() as u64;
        let needs_zip64_eocd = total_entries >= u16::MAX as u64
            || cd_size >= u32::MAX as u64
            || cd_start_offset >= u32::MAX as u64;

        if needs_zip64_eocd {
            let zip64_eocd_offset = current_offset;
            let mut z64 = [0u8; ZIP64_EOCD_FIXED_LEN];
            z64[0..4].copy_from_slice(&ZIP64_EOCD_SIG_BYTES);
            z64[4..12].copy_from_slice(&44u64.to_le_bytes());
            z64[12..14].copy_from_slice(&((3u16 << 8) | 45u16).to_le_bytes());
            z64[14..16].copy_from_slice(&45u16.to_le_bytes());
            z64[16..20].copy_from_slice(&0u32.to_le_bytes());
            z64[20..24].copy_from_slice(&0u32.to_le_bytes());
            z64[24..32].copy_from_slice(&total_entries.to_le_bytes());
            z64[32..40].copy_from_slice(&total_entries.to_le_bytes());
            z64[40..48].copy_from_slice(&cd_size.to_le_bytes());
            z64[48..56].copy_from_slice(&cd_start_offset.to_le_bytes());
            writer.write_all(&z64)?;

            let mut loc = [0u8; ZIP64_LOCATOR_FIXED_LEN];
            loc[0..4].copy_from_slice(&ZIP64_EOCD_LOCATOR_SIG.to_le_bytes());
            loc[4..8].copy_from_slice(&0u32.to_le_bytes());
            loc[8..16].copy_from_slice(&zip64_eocd_offset.to_le_bytes());
            loc[16..20].copy_from_slice(&1u32.to_le_bytes());
            writer.write_all(&loc)?;
        }

        let eocd_entries_u16 = total_entries.min(u16::MAX as u64) as u16;
        let eocd_cd_size_u32 = cd_size.min(u32::MAX as u64) as u32;
        let eocd_cd_offset_u32 = cd_start_offset.min(u32::MAX as u64) as u32;

        let mut eocd = [0u8; EOCD_FIXED_LEN];
        eocd[0..4].copy_from_slice(&EOCD_SIG_BYTES);
        eocd[4..6].copy_from_slice(&0u16.to_le_bytes());
        eocd[6..8].copy_from_slice(&0u16.to_le_bytes());
        eocd[8..10].copy_from_slice(&eocd_entries_u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&eocd_entries_u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&eocd_cd_size_u32.to_le_bytes());
        eocd[16..20].copy_from_slice(&eocd_cd_offset_u32.to_le_bytes());
        eocd[20..22].copy_from_slice(&0u16.to_le_bytes());
        writer.write_all(&eocd)?;
        Ok(())
    })?;

    Ok(ZipRepairReport {
        entries_found,
        entries_recovered,
        entries_skipped,
        bytes_scanned: scan.bytes_scanned,
        had_valid_eocd,
        recovered_names,
        warnings,
    })
}

/// Diagnoses a 7z archive's 32-byte `SignatureHeader` (`37 7A BC AF 27 1C`), checking
/// `StartHeaderCRC`, end-header bounds (`32 + next_header_offset + next_header_size <= file_size`),
/// and end-header CRC integrity.
pub fn diagnose_7z_header(path: &Path) -> Result<SevenZipDiagnostic> {
    let mut file = open_input_file(path)?;
    let file_size = file.metadata()?.len();

    if file_size < SEVENZ_START_HEADER_LEN as u64 {
        let mut prefix = [0u8; 6];
        let read_len = usize::try_from(file_size).unwrap_or(0).min(6);
        if read_len > 0 {
            file.read_exact(&mut prefix[..read_len])?;
        }
        let has_start_signature = read_len == 6 && prefix == SEVENZ_SIGNATURE;
        let mut notes = vec![format!(
            "file is only {file_size} bytes, smaller than the 32-byte 7z SignatureHeader"
        )];
        if !has_start_signature {
            notes.push("missing 7z start signature (37 7A BC AF 27 1C)".to_string());
        }
        return Ok(SevenZipDiagnostic {
            has_start_signature,
            version_major: 0,
            version_minor: 0,
            next_header_offset: 0,
            next_header_size: 0,
            file_size,
            appears_truncated: true,
            notes,
        });
    }

    let mut header = [0u8; SEVENZ_START_HEADER_LEN];
    file.read_exact(&mut header)?;

    let has_start_signature = header[0..6] == SEVENZ_SIGNATURE;
    if !has_start_signature {
        return Ok(SevenZipDiagnostic {
            has_start_signature: false,
            version_major: 0,
            version_minor: 0,
            next_header_offset: 0,
            next_header_size: 0,
            file_size,
            appears_truncated: false,
            notes: vec![
                "missing 7z start signature (37 7A BC AF 27 1C); file is not a 7z archive or its start header is corrupted".to_string(),
            ],
        });
    }

    let version_major = header[6];
    let version_minor = header[7];
    let start_header_crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let next_header_offset = u64::from_le_bytes([
        header[12], header[13], header[14], header[15], header[16], header[17], header[18],
        header[19],
    ]);
    let next_header_size = u64::from_le_bytes([
        header[20], header[21], header[22], header[23], header[24], header[25], header[26],
        header[27],
    ]);
    let next_header_crc = u32::from_le_bytes([header[28], header[29], header[30], header[31]]);

    let mut notes = Vec::new();
    if version_major != 0 {
        notes.push(format!(
            "unexpected 7z format major version {version_major}.{version_minor} (expected 0.x)"
        ));
    }

    let computed_start_crc = crc32_ieee(&header[12..32]);
    if computed_start_crc != start_header_crc {
        notes.push(format!(
            "StartHeader CRC mismatch (header 0x{start_header_crc:08x}, computed 0x{computed_start_crc:08x}); header fields may be corrupted"
        ));
    }

    let end_header_start = (SEVENZ_START_HEADER_LEN as u64).checked_add(next_header_offset);
    let expected_end = end_header_start.and_then(|start| start.checked_add(next_header_size));

    let appears_truncated = match (end_header_start, expected_end) {
        (Some(start), Some(end)) if end <= file_size => {
            if next_header_offset == 0 && next_header_size == 0 {
                notes.push(
                    "next_header_offset and next_header_size are both 0 (empty archive or unfinished 7z stream)".to_string(),
                );
            } else {
                if end < file_size {
                    notes.push(format!(
                        "file contains {} trailing bytes after the 7z end header",
                        file_size - end
                    ));
                }
                if next_header_size > 0 && next_header_size <= SEVENZ_MAX_DIAGNOSTIC_CRC_BYTES {
                    let mut crc_buf = vec![0u8; COPY_BUF_SIZE];
                    let computed_next_crc =
                        compute_file_range_crc32(&mut file, start, next_header_size, &mut crc_buf)?;
                    if computed_next_crc != next_header_crc {
                        notes.push(format!(
                            "EndHeader CRC mismatch (header 0x{next_header_crc:08x}, computed 0x{computed_next_crc:08x}); archive tail metadata may be damaged"
                        ));
                    }
                } else if next_header_size > SEVENZ_MAX_DIAGNOSTIC_CRC_BYTES {
                    notes.push(format!(
                        "EndHeader size ({next_header_size} bytes) exceeds diagnostic CRC check cap; skipped tail CRC verification"
                    ));
                }
            }
            false
        }
        (_, Some(end)) => {
            notes.push(format!(
                "archive appears truncated: 32 + next_header_offset ({next_header_offset}) + next_header_size ({next_header_size}) = {end} bytes, but file is {file_size} bytes ({} bytes missing)",
                end - file_size
            ));
            true
        }
        _ => {
            notes.push(
                "32 + next_header_offset + next_header_size overflows u64; archive header is corrupted or truncated".to_string(),
            );
            true
        }
    };

    Ok(SevenZipDiagnostic {
        has_start_signature,
        version_major,
        version_minor,
        next_header_offset,
        next_header_size,
        file_size,
        appears_truncated,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Internal ZIP scanning, validation, and I/O helpers
// ---------------------------------------------------------------------------

struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn reject_unsafe_output_target(target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(SealBoxError::UnsafePath(format!(
                    "refusing to overwrite symlink/reparse point: {}",
                    target.display()
                )));
            }
            if meta.is_dir() {
                return Err(SealBoxError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "repaired_output path is an existing directory: {}",
                        target.display()
                    ),
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    }
}

fn build_temp_sibling_path(target: &Path) -> PathBuf {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("repaired.zip"));
    name.push(format!(".ziptmp.{}", encode_hex(&nonce)));
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn create_temp_sibling_file(target: &Path) -> Result<(PathBuf, File)> {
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
        "failed to allocate unique ZIP repair staging temporary file",
    )))
}

fn write_zip_atomic<T, F>(target: &Path, writer_fn: F) -> Result<T>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<T>,
{
    reject_unsafe_output_target(target)?;
    let (tmp_path, out_file) = create_temp_sibling_file(target)?;
    // Declare RAII cleanup guard BEFORE writer so the File handle closes prior to Drop removal.
    let mut cleanup_guard = TempFileCleanupGuard::new(tmp_path.clone());

    let res = {
        let mut writer = BufWriter::new(out_file);
        let value = writer_fn(&mut writer)?;
        writer.flush()?;
        let inner = writer
            .into_inner()
            .map_err(|e| SealBoxError::Io(e.into_error()))?;
        inner.sync_all()?;
        value
    };

    reject_unsafe_output_target(target)?;
    fs::rename(&tmp_path, target)?;
    cleanup_guard.disarm();
    Ok(res)
}

fn open_input_file(path: &Path) -> Result<File> {
    open_regular_file_read_no_follow(path)
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_supported_zip_method(method: u16) -> bool {
    matches!(method, 0 | 8 | 93 | 99)
}

fn resolve_version_needed(original: u16, method: u16, needs_zip64: bool) -> u16 {
    let min_for_method = match method {
        0 => 10,
        8 => 20,
        99 => 51,
        93 => 63,
        _ => 20,
    };
    let min_ver = if needs_zip64 {
        min_for_method.max(45)
    } else {
        min_for_method
    };
    let orig_low = original & 0x00FF;
    if (min_ver..=63).contains(&orig_low) {
        orig_low
    } else {
        min_ver
    }
}

fn scan_zip_internal(file: &mut File) -> Result<ZipScanResult> {
    let file_size = file.metadata()?.len();
    let mut entries = Vec::new();
    let mut unsafe_skipped = 0usize;
    let mut warnings = Vec::new();

    if file_size < LFH_FIXED_LEN as u64 {
        return Ok(ZipScanResult {
            entries,
            unsafe_skipped,
            bytes_scanned: file_size,
            warnings,
        });
    }

    let mut scan_buf = vec![0u8; SCAN_CHUNK_SIZE + 3];
    let mut crc_buf = vec![0u8; COPY_BUF_SIZE];
    let mut cursor: u64 = 0;

    while cursor < file_size {
        let Some((lfh_offset, _)) =
            find_next_signature(file, file_size, cursor, &[LFH_SIG_BYTES], &mut scan_buf)?
        else {
            break;
        };

        let header = match parse_lfh_header(file, file_size, lfh_offset)? {
            LfhCandidate::Valid(h) => h,
            LfhCandidate::FalsePositive => {
                cursor = lfh_offset.saturating_add(4);
                continue;
            }
        };

        let sanitized_name = match sanitize_zip_entry_name(&header.raw_name) {
            Ok(name) => name,
            Err(_) => {
                unsafe_skipped += 1;
                warnings.push(format!(
                    "skipped unsafe entry path '{}' at offset {lfh_offset}",
                    sanitize_for_terminal(&header.raw_name)
                ));
                let skip_end = if (header.flags & FLAG_DATA_DESCRIPTOR) == 0 {
                    header
                        .data_offset
                        .checked_add(header.compressed_size)
                        .filter(|&end| end <= file_size)
                } else {
                    None
                };
                cursor = skip_end.unwrap_or_else(|| lfh_offset.saturating_add(4));
                continue;
            }
        };

        let has_data_desc = (header.flags & FLAG_DATA_DESCRIPTOR) != 0;
        let (crc32, compressed_size, uncompressed_size, truncated, next_cursor) =
            if has_data_desc && header.compressed_size == 0 {
                resolve_streaming_entry_bounds(
                    file,
                    file_size,
                    header.data_offset,
                    header.compression_method,
                    header.flags,
                    header.crc32,
                    header.uncompressed_size,
                    &mut scan_buf,
                    &mut crc_buf,
                    &mut warnings,
                    &sanitized_name,
                )?
            } else {
                resolve_sized_entry_bounds(
                    file,
                    file_size,
                    header.data_offset,
                    header.flags,
                    header.crc32,
                    header.compressed_size,
                    header.uncompressed_size,
                )?
            };

        entries.push(InternalZipEntry {
            entry: SalvagedZipEntry {
                filename: sanitized_name,
                compression_method: header.compression_method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset: lfh_offset,
                data_offset: header.data_offset,
                flags: header.flags,
                truncated,
            },
            version_needed: header.version_needed,
            mod_time: header.mod_time,
            mod_date: header.mod_date,
            preserved_extra: header.preserved_extra,
        });

        cursor = next_cursor.max(lfh_offset.saturating_add(4));
    }

    Ok(ZipScanResult {
        entries,
        unsafe_skipped,
        bytes_scanned: file_size,
        warnings,
    })
}

fn parse_lfh_header(file: &mut File, file_size: u64, lfh_offset: u64) -> io::Result<LfhCandidate> {
    if lfh_offset
        .checked_add(LFH_FIXED_LEN as u64)
        .is_none_or(|end| end > file_size)
    {
        return Ok(LfhCandidate::FalsePositive);
    }

    let mut buf = [0u8; LFH_FIXED_LEN];
    file.seek(SeekFrom::Start(lfh_offset))?;
    file.read_exact(&mut buf)?;

    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != LFH_SIG {
        return Ok(LfhCandidate::FalsePositive);
    }

    let version_needed = u16::from_le_bytes([buf[4], buf[5]]);
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    let compression_method = u16::from_le_bytes([buf[8], buf[9]]);
    let mod_time = u16::from_le_bytes([buf[10], buf[11]]);
    let mod_date = u16::from_le_bytes([buf[12], buf[13]]);
    let crc32 = u32::from_le_bytes([buf[14], buf[15], buf[16], buf[17]]);
    let raw_comp_size = u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]);
    let raw_uncomp_size = u32::from_le_bytes([buf[22], buf[23], buf[24], buf[25]]);
    let name_len = u16::from_le_bytes([buf[26], buf[27]]) as usize;
    let extra_len = u16::from_le_bytes([buf[28], buf[29]]) as usize;

    if !is_supported_zip_method(compression_method)
        || name_len == 0
        || name_len > MAX_ZIP_FILENAME_LEN
    {
        return Ok(LfhCandidate::FalsePositive);
    }

    let Some(data_offset) = lfh_offset
        .checked_add(LFH_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(name_len as u64))
        .and_then(|v| v.checked_add(extra_len as u64))
    else {
        return Ok(LfhCandidate::FalsePositive);
    };

    if data_offset > file_size {
        return Ok(LfhCandidate::FalsePositive);
    }

    let mut name_bytes = vec![0u8; name_len];
    file.read_exact(&mut name_bytes)?;

    if name_bytes.contains(&0) {
        return Ok(LfhCandidate::FalsePositive);
    }

    let raw_name = decode_filename(&name_bytes, None);
    if raw_name.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Ok(LfhCandidate::FalsePositive);
    }

    let mut extra_bytes = vec![0u8; extra_len];
    if extra_len > 0 {
        file.read_exact(&mut extra_bytes)?;
    }

    let (compressed_size, uncompressed_size) =
        parse_zip64_lfh_sizes(&extra_bytes, raw_comp_size, raw_uncomp_size);
    let preserved_extra = strip_zip64_extra(&extra_bytes);

    Ok(LfhCandidate::Valid(ParsedLfhHeader {
        version_needed,
        flags,
        compression_method,
        mod_time,
        mod_date,
        crc32,
        compressed_size,
        uncompressed_size,
        data_offset,
        raw_name,
        preserved_extra,
    }))
}

fn sanitize_zip_entry_name(raw_name: &str) -> Result<String> {
    let is_dir = raw_name.ends_with('/') || raw_name.ends_with('\\');
    let clean_path = sanitize_archive_path(raw_name)?;
    let mut normalized = clean_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if is_dir && !normalized.ends_with('/') {
        normalized.push('/');
    }
    Ok(normalized)
}

fn parse_zip64_lfh_sizes(extra: &[u8], raw_comp: u32, raw_uncomp: u32) -> (u64, u64) {
    let mut comp = u64::from(raw_comp);
    let mut uncomp = u64::from(raw_uncomp);

    if raw_comp != u32::MAX && raw_uncomp != u32::MAX {
        return (comp, uncomp);
    }

    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + data_size > extra.len() {
            break;
        }
        if header_id == ZIP64_EXTRA_ID {
            let block = &extra[pos..pos + data_size];
            let mut cursor = 0usize;
            if raw_uncomp == u32::MAX && cursor + 8 <= block.len() {
                uncomp = u64::from_le_bytes([
                    block[cursor],
                    block[cursor + 1],
                    block[cursor + 2],
                    block[cursor + 3],
                    block[cursor + 4],
                    block[cursor + 5],
                    block[cursor + 6],
                    block[cursor + 7],
                ]);
                cursor += 8;
            }
            if raw_comp == u32::MAX && cursor + 8 <= block.len() {
                comp = u64::from_le_bytes([
                    block[cursor],
                    block[cursor + 1],
                    block[cursor + 2],
                    block[cursor + 3],
                    block[cursor + 4],
                    block[cursor + 5],
                    block[cursor + 6],
                    block[cursor + 7],
                ]);
            }
            break;
        }
        pos += data_size;
    }

    (comp, uncomp)
}

fn strip_zip64_extra(extra: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        if pos + 4 + data_size > extra.len() {
            break;
        }
        if header_id != ZIP64_EXTRA_ID {
            kept.extend_from_slice(&extra[pos..pos + 4 + data_size]);
        }
        pos += 4 + data_size;
    }
    kept
}

fn build_lfh_extra(
    preserved: &[u8],
    needs_zip64: bool,
    uncompressed_size: u64,
    compressed_size: u64,
) -> Vec<u8> {
    let mut extra = Vec::with_capacity(preserved.len() + if needs_zip64 { 20 } else { 0 });
    extra.extend_from_slice(preserved);
    if needs_zip64 {
        extra.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&uncompressed_size.to_le_bytes());
        extra.extend_from_slice(&compressed_size.to_le_bytes());
    }
    extra
}

fn build_cdh_extra(
    preserved: &[u8],
    need_uncomp_64: bool,
    need_comp_64: bool,
    need_offset_64: bool,
    uncompressed_size: u64,
    compressed_size: u64,
    local_header_offset: u64,
) -> Vec<u8> {
    let mut z64_payload = Vec::with_capacity(24);
    if need_uncomp_64 {
        z64_payload.extend_from_slice(&uncompressed_size.to_le_bytes());
    }
    if need_comp_64 {
        z64_payload.extend_from_slice(&compressed_size.to_le_bytes());
    }
    if need_offset_64 {
        z64_payload.extend_from_slice(&local_header_offset.to_le_bytes());
    }

    let mut extra = Vec::with_capacity(
        preserved.len() + if z64_payload.is_empty() { 0 } else { 4 + z64_payload.len() },
    );
    extra.extend_from_slice(preserved);
    if !z64_payload.is_empty() {
        extra.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
        extra.extend_from_slice(&(z64_payload.len() as u16).to_le_bytes());
        extra.extend_from_slice(&z64_payload);
    }
    extra
}

fn resolve_sized_entry_bounds(
    file: &mut File,
    file_size: u64,
    data_offset: u64,
    flags: u16,
    lfh_crc32: u32,
    declared_comp_size: u64,
    declared_uncomp_size: u64,
) -> io::Result<(u32, u64, u64, bool, u64)> {
    match data_offset.checked_add(declared_comp_size) {
        Some(end) if end <= file_size => {
            let mut crc32 = lfh_crc32;
            let mut uncomp_size = declared_uncomp_size;
            let mut next_cursor = end;

            let signed_dd = if (flags & FLAG_DATA_DESCRIPTOR) != 0 {
                try_read_signed_data_descriptor(file, file_size, end, declared_comp_size)?
            } else {
                None
            };
            if let Some((dd_crc, dd_uncomp, dd_len)) = signed_dd {
                if crc32 == 0 {
                    crc32 = dd_crc;
                }
                if uncomp_size == 0 {
                    uncomp_size = dd_uncomp;
                }
                next_cursor = end + dd_len;
            }

            Ok((crc32, declared_comp_size, uncomp_size, false, next_cursor))
        }
        _ => {
            let available = file_size.saturating_sub(data_offset);
            Ok((lfh_crc32, available, declared_uncomp_size, true, file_size))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_streaming_entry_bounds(
    file: &mut File,
    file_size: u64,
    data_offset: u64,
    method: u16,
    flags: u16,
    lfh_crc32: u32,
    lfh_uncomp_size: u64,
    scan_buf: &mut [u8],
    crc_buf: &mut [u8],
    warnings: &mut Vec<String>,
    entry_name: &str,
) -> io::Result<(u32, u64, u64, bool, u64)> {
    const TARGETS: [[u8; 4]; 5] = [
        DATA_DESC_SIG_BYTES,
        LFH_SIG_BYTES,
        CDH_SIG_BYTES,
        EOCD_SIG_BYTES,
        ZIP64_EOCD_SIG_BYTES,
    ];

    let mut search_pos = data_offset;
    while search_pos < file_size {
        let Some((sig_off, sig)) =
            find_next_signature(file, file_size, search_pos, &TARGETS, scan_buf)?
        else {
            break;
        };

        if sig == DATA_DESC_SIG_BYTES {
            let payload_len = sig_off - data_offset;
            if let Some((dd_crc, dd_uncomp, dd_len)) =
                try_read_signed_data_descriptor(file, file_size, sig_off, payload_len)?
            {
                return Ok((dd_crc, payload_len, dd_uncomp, false, sig_off + dd_len));
            }
            search_pos = sig_off.saturating_add(4);
            continue;
        }

        // Verify the candidate boundary is actually a real ZIP structural header.
        let is_valid_boundary = if sig == LFH_SIG_BYTES {
            matches!(parse_lfh_header(file, file_size, sig_off)?, LfhCandidate::Valid(_))
        } else if sig == CDH_SIG_BYTES {
            peek_valid_cdh(file, file_size, sig_off)?
        } else if sig == EOCD_SIG_BYTES {
            peek_valid_eocd(file, file_size, sig_off)?
        } else if sig == ZIP64_EOCD_SIG_BYTES {
            peek_valid_zip64_eocd(file, file_size, sig_off)?
        } else {
            false
        };

        if !is_valid_boundary {
            search_pos = sig_off.saturating_add(4);
            continue;
        }

        // Check for a signature-less 12-byte Data Descriptor immediately preceding the next header.
        if let Some(dd_start) = sig_off.checked_sub(12).filter(|&s| s >= data_offset) {
            let mut dd = [0u8; 12];
            file.seek(SeekFrom::Start(dd_start))?;
            file.read_exact(&mut dd)?;
            let dd_crc = u32::from_le_bytes([dd[0], dd[1], dd[2], dd[3]]);
            let dd_comp = u64::from(u32::from_le_bytes([dd[4], dd[5], dd[6], dd[7]]));
            let dd_uncomp = u64::from(u32::from_le_bytes([dd[8], dd[9], dd[10], dd[11]]));
            if dd_comp == dd_start - data_offset {
                return Ok((dd_crc, dd_comp, dd_uncomp, false, sig_off));
            }
        }

        // Check for a signature-less 20-byte ZIP64 Data Descriptor immediately preceding the next header.
        if let Some(dd_start) = sig_off.checked_sub(20).filter(|&s| s >= data_offset) {
            let mut dd = [0u8; 20];
            file.seek(SeekFrom::Start(dd_start))?;
            file.read_exact(&mut dd)?;
            let dd_crc = u32::from_le_bytes([dd[0], dd[1], dd[2], dd[3]]);
            let dd_comp = u64::from_le_bytes([
                dd[4], dd[5], dd[6], dd[7], dd[8], dd[9], dd[10], dd[11],
            ]);
            let dd_uncomp = u64::from_le_bytes([
                dd[12], dd[13], dd[14], dd[15], dd[16], dd[17], dd[18], dd[19],
            ]);
            if dd_comp == dd_start - data_offset {
                return Ok((dd_crc, dd_comp, dd_uncomp, false, sig_off));
            }
        }

        // No matching data descriptor found; bound payload by the verified next ZIP header.
        let payload_len = sig_off - data_offset;
        if method == 0 && (flags & FLAG_ENCRYPTED) == 0 {
            let crc = compute_file_range_crc32(file, data_offset, payload_len, crc_buf)?;
            return Ok((crc, payload_len, payload_len, false, sig_off));
        }

        warnings.push(format!(
            "entry '{entry_name}' used bit-3 streaming without a verifiable data descriptor; bounded by next header at offset {sig_off}"
        ));
        return Ok((lfh_crc32, payload_len, lfh_uncomp_size, false, sig_off));
    }

    // Reached EOF without finding a data descriptor or next valid header.
    let available = file_size.saturating_sub(data_offset);
    Ok((lfh_crc32, available, lfh_uncomp_size, true, file_size))
}

fn try_read_signed_data_descriptor(
    file: &mut File,
    file_size: u64,
    offset: u64,
    expected_comp_size: u64,
) -> io::Result<Option<(u32, u64, u64)>> {
    // 32-bit signed Data Descriptor: 4B sig + 4B crc + 4B comp + 4B uncomp = 16 bytes.
    if offset.checked_add(16).is_some_and(|end| end <= file_size) {
        let mut dd16 = [0u8; 16];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut dd16)?;
        if dd16[0..4] == DATA_DESC_SIG_BYTES {
            let crc = u32::from_le_bytes([dd16[4], dd16[5], dd16[6], dd16[7]]);
            let comp = u64::from(u32::from_le_bytes([dd16[8], dd16[9], dd16[10], dd16[11]]));
            let uncomp = u64::from(u32::from_le_bytes([dd16[12], dd16[13], dd16[14], dd16[15]]));
            if comp == expected_comp_size {
                return Ok(Some((crc, uncomp, 16)));
            }
        }
    }

    // 64-bit ZIP64 signed Data Descriptor: 4B sig + 4B crc + 8B comp + 8B uncomp = 24 bytes.
    if offset.checked_add(24).is_some_and(|end| end <= file_size) {
        let mut dd24 = [0u8; 24];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut dd24)?;
        if dd24[0..4] == DATA_DESC_SIG_BYTES {
            let crc = u32::from_le_bytes([dd24[4], dd24[5], dd24[6], dd24[7]]);
            let comp = u64::from_le_bytes([
                dd24[8], dd24[9], dd24[10], dd24[11], dd24[12], dd24[13], dd24[14], dd24[15],
            ]);
            let uncomp = u64::from_le_bytes([
                dd24[16], dd24[17], dd24[18], dd24[19], dd24[20], dd24[21], dd24[22], dd24[23],
            ]);
            if comp == expected_comp_size {
                return Ok(Some((crc, uncomp, 24)));
            }
        }
    }

    Ok(None)
}

fn peek_valid_cdh(file: &mut File, file_size: u64, offset: u64) -> io::Result<bool> {
    if offset
        .checked_add(CDH_FIXED_LEN as u64)
        .is_none_or(|end| end > file_size)
    {
        return Ok(false);
    }
    let mut buf = [0u8; CDH_FIXED_LEN];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    if buf[0..4] != CDH_SIG_BYTES {
        return Ok(false);
    }
    let method = u16::from_le_bytes([buf[10], buf[11]]);
    let name_len = u16::from_le_bytes([buf[28], buf[29]]) as u64;
    let extra_len = u16::from_le_bytes([buf[30], buf[31]]) as u64;
    let comment_len = u16::from_le_bytes([buf[32], buf[33]]) as u64;
    if !is_supported_zip_method(method) || name_len == 0 || name_len > MAX_ZIP_FILENAME_LEN as u64 {
        return Ok(false);
    }
    let Some(end) = offset
        .checked_add(CDH_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .and_then(|v| v.checked_add(comment_len))
    else {
        return Ok(false);
    };
    Ok(end <= file_size)
}

fn peek_valid_eocd(file: &mut File, file_size: u64, offset: u64) -> io::Result<bool> {
    if offset
        .checked_add(EOCD_FIXED_LEN as u64)
        .is_none_or(|end| end > file_size)
    {
        return Ok(false);
    }
    let mut buf = [0u8; EOCD_FIXED_LEN];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    if buf[0..4] != EOCD_SIG_BYTES {
        return Ok(false);
    }
    let comment_len = u16::from_le_bytes([buf[20], buf[21]]) as u64;
    Ok(offset
        .checked_add(EOCD_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(comment_len))
        == Some(file_size))
}

fn peek_valid_zip64_eocd(file: &mut File, file_size: u64, offset: u64) -> io::Result<bool> {
    if offset
        .checked_add(ZIP64_EOCD_FIXED_LEN as u64)
        .is_none_or(|end| end > file_size)
    {
        return Ok(false);
    }
    let mut buf = [0u8; 12];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    if buf[0..4] != ZIP64_EOCD_SIG_BYTES {
        return Ok(false);
    }
    let record_size = u64::from_le_bytes([
        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
    ]);
    Ok(record_size >= 44
        && offset
            .checked_add(12)
            .and_then(|v| v.checked_add(record_size))
            .is_some_and(|end| end <= file_size))
}

/// Checks whether `file` ends with a structurally valid EOCD pointing to a valid Central Directory.
fn check_valid_eocd(file: &mut File) -> io::Result<bool> {
    let file_size = file.metadata()?.len();
    if file_size < EOCD_FIXED_LEN as u64 {
        return Ok(false);
    }

    let window_len = file_size.min(EOCD_FIXED_LEN as u64 + MAX_EOCD_COMMENT_LEN);
    let window_start = file_size - window_len;
    let mut tail = vec![0u8; window_len as usize];
    file.seek(SeekFrom::Start(window_start))?;
    file.read_exact(&mut tail)?;

    let max_start = tail.len() - EOCD_FIXED_LEN;
    for pos in (0..=max_start).rev() {
        if tail[pos..pos + 4] != EOCD_SIG_BYTES {
            continue;
        }
        let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as u64;
        let eocd_offset = window_start + pos as u64;
        if eocd_offset
            .checked_add(EOCD_FIXED_LEN as u64)
            .and_then(|v| v.checked_add(comment_len))
            != Some(file_size)
        {
            continue;
        }

        let total_entries = u16::from_le_bytes([tail[pos + 10], tail[pos + 11]]);
        let cd_size = u32::from_le_bytes([
            tail[pos + 12],
            tail[pos + 13],
            tail[pos + 14],
            tail[pos + 15],
        ]);
        let cd_offset = u32::from_le_bytes([
            tail[pos + 16],
            tail[pos + 17],
            tail[pos + 18],
            tail[pos + 19],
        ]);

        if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
            // Verify ZIP64 EOCD Locator immediately preceding EOCD.
            if let Some(loc_off) = eocd_offset.checked_sub(ZIP64_LOCATOR_FIXED_LEN as u64) {
                let mut loc = [0u8; ZIP64_LOCATOR_FIXED_LEN];
                file.seek(SeekFrom::Start(loc_off))?;
                file.read_exact(&mut loc)?;
                if u32::from_le_bytes([loc[0], loc[1], loc[2], loc[3]]) == ZIP64_EOCD_LOCATOR_SIG {
                    let z64_off = u64::from_le_bytes([
                        loc[8], loc[9], loc[10], loc[11], loc[12], loc[13], loc[14], loc[15],
                    ]);
                    if peek_valid_zip64_eocd(file, file_size, z64_off)? {
                        return Ok(true);
                    }
                }
            }
            continue;
        }

        let cd_end = u64::from(cd_offset).checked_add(u64::from(cd_size));
        if cd_end.is_none_or(|end| end > eocd_offset) {
            continue;
        }

        if total_entries == 0 {
            if cd_size == 0 {
                return Ok(true);
            }
            continue;
        }

        if (cd_size as usize) < CDH_FIXED_LEN {
            continue;
        }

        let mut sig = [0u8; 4];
        file.seek(SeekFrom::Start(u64::from(cd_offset)))?;
        file.read_exact(&mut sig)?;
        if sig == CDH_SIG_BYTES {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Scans `file` forward from `start_offset` in fixed chunks for the earliest occurrence of any
/// 4-byte signature in `targets`.
fn find_next_signature(
    file: &mut File,
    file_size: u64,
    start_offset: u64,
    targets: &[[u8; 4]],
    buf: &mut [u8],
) -> io::Result<Option<(u64, [u8; 4])>> {
    debug_assert!(buf.len() >= 7);
    if start_offset.checked_add(4).is_none_or(|end| end > file_size) {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(start_offset))?;
    let mut carry = 0usize;
    let mut chunk_file_offset = start_offset;

    loop {
        let n = read_full_or_eof(file, &mut buf[carry..])?;
        let total = carry + n;
        if n == 0 || total < 4 {
            return Ok(None);
        }

        let limit = total - 3;
        for i in 0..limit {
            if buf[i] == b'P' && buf[i + 1] == b'K' {
                let candidate = [buf[i], buf[i + 1], buf[i + 2], buf[i + 3]];
                if targets.contains(&candidate) {
                    return Ok(Some((chunk_file_offset + i as u64, candidate)));
                }
            }
        }

        buf.copy_within(total - 3..total, 0);
        chunk_file_offset += (total - 3) as u64;
        carry = 3;
    }
}

fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn copy_exact_range<W: Write>(
    src: &mut File,
    dst: &mut W,
    offset: u64,
    len: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    src.seek(SeekFrom::Start(offset))?;
    let mut remaining = len;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        src.read_exact(&mut buf[..to_read])?;
        dst.write_all(&buf[..to_read])?;
        remaining -= to_read as u64;
    }
    Ok(())
}

fn compute_file_range_crc32(
    file: &mut File,
    offset: u64,
    len: u64,
    buf: &mut [u8],
) -> io::Result<u32> {
    file.seek(SeekFrom::Start(offset))?;
    let mut crc = 0u32;
    let mut remaining = len;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        file.read_exact(&mut buf[..to_read])?;
        crc = crc32_update(crc, &buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(crc)
}

// ---------------------------------------------------------------------------
// Pure-Rust IEEE 802.3 CRC-32 (PKZIP & 7z standard polynomial 0xEDB88320)
// ---------------------------------------------------------------------------

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32_update(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in bytes {
        let idx = ((c ^ u32::from(b)) & 0xFF) as usize;
        c = (c >> 8) ^ CRC32_TABLE[idx];
    }
    !c
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_update(0, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sealbox_repair_test_{}_{}_{}",
                std::process::id(),
                id,
                label
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self { path: dir }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Builds a valid synthetic Stored (method 0) ZIP archive in memory and returns
    /// `(zip_bytes, central_directory_offset)`.
    fn build_synthetic_stored_zip(entries: &[(&str, &[u8])]) -> (Vec<u8>, usize) {
        let mut out = Vec::new();
        let mut cd_entries: Vec<(String, u32, u32, u32)> = Vec::new();

        for &(name, data) in entries {
            let lfh_offset = out.len() as u32;
            let crc = crc32_ieee(data);
            let size = data.len() as u32;
            let name_bytes = name.as_bytes();
            let flags: u16 = if name.is_ascii() { 0 } else { FLAG_UTF8 };

            out.extend_from_slice(&LFH_SIG_BYTES);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // method = Store
            out.extend_from_slice(&0x1234u16.to_le_bytes()); // mod_time
            out.extend_from_slice(&0x5678u16.to_le_bytes()); // mod_date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            cd_entries.push((name.to_string(), crc, size, lfh_offset));
        }

        let cd_offset = out.len();
        for (name, crc, size, lfh_offset) in &cd_entries {
            let name_bytes = name.as_bytes();
            let flags: u16 = if name.is_ascii() { 0 } else { FLAG_UTF8 };

            out.extend_from_slice(&CDH_SIG_BYTES);
            out.extend_from_slice(&0x0314u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x1234u16.to_le_bytes());
            out.extend_from_slice(&0x5678u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&lfh_offset.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }

        let cd_size = (out.len() - cd_offset) as u32;
        let count = cd_entries.len() as u16;

        out.extend_from_slice(&EOCD_SIG_BYTES);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        (out, cd_offset)
    }

    /// Independent minimal ZIP parser to verify repaired archives have valid EOCD,
    /// Central Directory, Local File Headers, and intact payloads.
    fn parse_repaired_stored_zip(bytes: &[u8]) -> Vec<(String, Vec<u8>, u32)> {
        assert!(bytes.len() >= EOCD_FIXED_LEN, "zip too short for EOCD");
        let eocd_pos = bytes.len() - EOCD_FIXED_LEN;
        assert_eq!(&bytes[eocd_pos..eocd_pos + 4], &EOCD_SIG_BYTES);

        let entries_on_disk = u16::from_le_bytes([bytes[eocd_pos + 8], bytes[eocd_pos + 9]]);
        let total_entries = u16::from_le_bytes([bytes[eocd_pos + 10], bytes[eocd_pos + 11]]);
        assert_eq!(entries_on_disk, total_entries);

        let cd_size = u32::from_le_bytes([
            bytes[eocd_pos + 12],
            bytes[eocd_pos + 13],
            bytes[eocd_pos + 14],
            bytes[eocd_pos + 15],
        ]) as usize;
        let cd_offset = u32::from_le_bytes([
            bytes[eocd_pos + 16],
            bytes[eocd_pos + 17],
            bytes[eocd_pos + 18],
            bytes[eocd_pos + 19],
        ]) as usize;
        assert_eq!(cd_offset + cd_size, eocd_pos);

        let mut cursor = cd_offset;
        let mut parsed = Vec::new();
        for _ in 0..total_entries {
            assert_eq!(&bytes[cursor..cursor + 4], &CDH_SIG_BYTES);
            let cd_crc = u32::from_le_bytes([
                bytes[cursor + 16],
                bytes[cursor + 17],
                bytes[cursor + 18],
                bytes[cursor + 19],
            ]);
            let cd_comp = u32::from_le_bytes([
                bytes[cursor + 20],
                bytes[cursor + 21],
                bytes[cursor + 22],
                bytes[cursor + 23],
            ]) as usize;
            let cd_uncomp = u32::from_le_bytes([
                bytes[cursor + 24],
                bytes[cursor + 25],
                bytes[cursor + 26],
                bytes[cursor + 27],
            ]) as usize;
            let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
            let lfh_offset = u32::from_le_bytes([
                bytes[cursor + 42],
                bytes[cursor + 43],
                bytes[cursor + 44],
                bytes[cursor + 45],
            ]) as usize;
            let name = String::from_utf8(
                bytes[cursor + CDH_FIXED_LEN..cursor + CDH_FIXED_LEN + name_len].to_vec(),
            )
            .unwrap();
            cursor += CDH_FIXED_LEN + name_len + extra_len + comment_len;

            // Validate matching LFH and extract payload.
            assert_eq!(&bytes[lfh_offset..lfh_offset + 4], &LFH_SIG_BYTES);
            let lfh_flags = u16::from_le_bytes([bytes[lfh_offset + 6], bytes[lfh_offset + 7]]);
            assert_eq!(lfh_flags & FLAG_DATA_DESCRIPTOR, 0);
            let lfh_crc = u32::from_le_bytes([
                bytes[lfh_offset + 14],
                bytes[lfh_offset + 15],
                bytes[lfh_offset + 16],
                bytes[lfh_offset + 17],
            ]);
            let lfh_comp = u32::from_le_bytes([
                bytes[lfh_offset + 18],
                bytes[lfh_offset + 19],
                bytes[lfh_offset + 20],
                bytes[lfh_offset + 21],
            ]) as usize;
            let lfh_name_len =
                u16::from_le_bytes([bytes[lfh_offset + 26], bytes[lfh_offset + 27]]) as usize;
            let lfh_extra_len =
                u16::from_le_bytes([bytes[lfh_offset + 28], bytes[lfh_offset + 29]]) as usize;
            assert_eq!(lfh_crc, cd_crc);
            assert_eq!(lfh_comp, cd_comp);
            assert_eq!(cd_comp, cd_uncomp);

            let data_start = lfh_offset + LFH_FIXED_LEN + lfh_name_len + lfh_extra_len;
            let payload = bytes[data_start..data_start + lfh_comp].to_vec();
            assert_eq!(crc32_ieee(&payload), cd_crc);
            parsed.push((name, payload, cd_crc));
        }

        assert_eq!(cursor, eocd_pos);
        parsed
    }

    fn build_synthetic_7z(packed_payload: &[u8], end_header: &[u8]) -> Vec<u8> {
        let next_header_offset = packed_payload.len() as u64;
        let next_header_size = end_header.len() as u64;
        let next_header_crc = crc32_ieee(end_header);

        let mut start_header = [0u8; 20];
        start_header[0..8].copy_from_slice(&next_header_offset.to_le_bytes());
        start_header[8..16].copy_from_slice(&next_header_size.to_le_bytes());
        start_header[16..20].copy_from_slice(&next_header_crc.to_le_bytes());
        let start_header_crc = crc32_ieee(&start_header);

        let mut out = Vec::with_capacity(32 + packed_payload.len() + end_header.len());
        out.extend_from_slice(&SEVENZ_SIGNATURE);
        out.push(0); // major version
        out.push(4); // minor version
        out.extend_from_slice(&start_header_crc.to_le_bytes());
        out.extend_from_slice(&start_header);
        out.extend_from_slice(packed_payload);
        out.extend_from_slice(end_header);
        out
    }

    #[test]
    fn crc32_matches_standard_ieee_vector() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn repair_zip_recovers_stored_entries_after_eocd_and_cd_truncation() {
        let dir = TempTestDir::new("zip_cd_truncated");
        let payload_a = b"Hello SealBox salvage engine!";
        let payload_b: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        let (full_zip, cd_offset) = build_synthetic_stored_zip(&[
            ("hello.txt", payload_a),
            ("nested/dir/", b""),
            ("nested/dir/payload.bin", &payload_b),
        ]);

        // Verify original has valid EOCD, then chop off CD & EOCD.
        let intact_path = dir.file("intact.zip");
        std::fs::write(&intact_path, &full_zip).unwrap();
        let mut intact_file = File::open(&intact_path).unwrap();
        assert!(check_valid_eocd(&mut intact_file).unwrap());

        let damaged_path = dir.file("damaged.zip");
        std::fs::write(&damaged_path, &full_zip[..cd_offset]).unwrap();

        let scanned = scan_damaged_zip(&damaged_path).unwrap();
        assert_eq!(scanned.len(), 3);
        assert_eq!(scanned[0].filename, "hello.txt");
        assert_eq!(scanned[1].filename, "nested/dir/");
        assert_eq!(scanned[2].filename, "nested/dir/payload.bin");
        assert!(scanned.iter().all(|e| !e.truncated));

        let repaired_path = dir.file("repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert!(!report.had_valid_eocd);
        assert_eq!(report.entries_found, 3);
        assert_eq!(report.entries_recovered, 3);
        assert_eq!(report.entries_skipped, 0);
        assert_eq!(report.bytes_scanned, cd_offset as u64);
        assert_eq!(
            report.recovered_names,
            vec!["hello.txt", "nested/dir/", "nested/dir/payload.bin"]
        );

        let mut repaired_file = File::open(&repaired_path).unwrap();
        assert!(check_valid_eocd(&mut repaired_file).unwrap());

        let repaired_bytes = std::fs::read(&repaired_path).unwrap();
        let parsed = parse_repaired_stored_zip(&repaired_bytes);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, "hello.txt");
        assert_eq!(parsed[0].1, payload_a);
        assert_eq!(parsed[1].0, "nested/dir/");
        assert!(parsed[1].1.is_empty());
        assert_eq!(parsed[2].0, "nested/dir/payload.bin");
        assert_eq!(parsed[2].1, payload_b);
    }

    #[test]
    fn repair_zip_skips_truncated_trailing_entry_and_recovers_complete_prefix() {
        let dir = TempTestDir::new("zip_truncated_tail");
        let payload_1 = b"first entry is completely intact";
        let payload_2 = vec![0xABu8; 2048];
        let (full_zip, cd_offset) =
            build_synthetic_stored_zip(&[("first.txt", payload_1), ("second.bin", &payload_2)]);

        // Truncate right in the middle of second.bin's payload.
        let cut_at = cd_offset - 500;
        let damaged_path = dir.file("truncated.zip");
        std::fs::write(&damaged_path, &full_zip[..cut_at]).unwrap();

        let scanned = scan_damaged_zip(&damaged_path).unwrap();
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0].filename, "first.txt");
        assert!(!scanned[0].truncated);
        assert_eq!(scanned[1].filename, "second.bin");
        assert!(scanned[1].truncated);

        let repaired_path = dir.file("repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert!(!report.had_valid_eocd);
        assert_eq!(report.entries_found, 2);
        assert_eq!(report.entries_recovered, 1);
        assert_eq!(report.entries_skipped, 1);
        assert_eq!(report.recovered_names, vec!["first.txt"]);
        assert!(!report.warnings.is_empty());

        let repaired_bytes = std::fs::read(&repaired_path).unwrap();
        let parsed = parse_repaired_stored_zip(&repaired_bytes);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "first.txt");
        assert_eq!(parsed[0].1, payload_1);
    }

    #[test]
    fn scan_and_repair_handles_bit3_data_descriptor_entries() {
        let dir = TempTestDir::new("zip_bit3");
        let mut damaged = Vec::new();

        // Entry 1: bit 3 + signed 16-byte Data Descriptor, WITH a decoy PK\x07\x08 inside payload!
        let mut payload_1 = b"prefix-".to_vec();
        payload_1.extend_from_slice(&DATA_DESC_SIG_BYTES);
        payload_1.extend_from_slice(b"-suffix-data");
        let crc_1 = crc32_ieee(&payload_1);
        let len_1 = payload_1.len() as u32;

        damaged.extend_from_slice(&LFH_SIG_BYTES);
        damaged.extend_from_slice(&20u16.to_le_bytes());
        damaged.extend_from_slice(&FLAG_DATA_DESCRIPTOR.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes()); // Store
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes()); // crc = 0 in LFH
        damaged.extend_from_slice(&0u32.to_le_bytes()); // comp = 0 in LFH
        damaged.extend_from_slice(&0u32.to_le_bytes()); // uncomp = 0 in LFH
        damaged.extend_from_slice(&(b"stream1.txt".len() as u16).to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(b"stream1.txt");
        damaged.extend_from_slice(&payload_1);
        damaged.extend_from_slice(&DATA_DESC_SIG_BYTES);
        damaged.extend_from_slice(&crc_1.to_le_bytes());
        damaged.extend_from_slice(&len_1.to_le_bytes());
        damaged.extend_from_slice(&len_1.to_le_bytes());

        // Entry 2: bit 3 + signature-less 12-byte Data Descriptor right before Entry 3.
        let payload_2 = b"signature-less descriptor payload";
        let crc_2 = crc32_ieee(payload_2);
        let len_2 = payload_2.len() as u32;

        damaged.extend_from_slice(&LFH_SIG_BYTES);
        damaged.extend_from_slice(&20u16.to_le_bytes());
        damaged.extend_from_slice(&FLAG_DATA_DESCRIPTOR.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes()); // Store
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&(b"stream2.txt".len() as u16).to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(b"stream2.txt");
        damaged.extend_from_slice(payload_2);
        damaged.extend_from_slice(&crc_2.to_le_bytes());
        damaged.extend_from_slice(&len_2.to_le_bytes());
        damaged.extend_from_slice(&len_2.to_le_bytes());

        // Entry 3: bit 3 Store with NO Data Descriptor at all, bounded by Entry 4.
        let payload_3 = b"no descriptor but bounded by next LFH";
        let crc_3 = crc32_ieee(payload_3);

        damaged.extend_from_slice(&LFH_SIG_BYTES);
        damaged.extend_from_slice(&20u16.to_le_bytes());
        damaged.extend_from_slice(&FLAG_DATA_DESCRIPTOR.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes()); // Store
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&0u32.to_le_bytes());
        damaged.extend_from_slice(&(b"stream3.txt".len() as u16).to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(b"stream3.txt");
        damaged.extend_from_slice(payload_3);

        // Entry 4: normal Stored entry (no CD/EOCD after it).
        let payload_4 = b"final normal entry";
        let crc_4 = crc32_ieee(payload_4);
        let len_4 = payload_4.len() as u32;

        damaged.extend_from_slice(&LFH_SIG_BYTES);
        damaged.extend_from_slice(&20u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(&crc_4.to_le_bytes());
        damaged.extend_from_slice(&len_4.to_le_bytes());
        damaged.extend_from_slice(&len_4.to_le_bytes());
        damaged.extend_from_slice(&(b"normal4.txt".len() as u16).to_le_bytes());
        damaged.extend_from_slice(&0u16.to_le_bytes());
        damaged.extend_from_slice(b"normal4.txt");
        damaged.extend_from_slice(payload_4);

        let damaged_path = dir.file("bit3_damaged.zip");
        std::fs::write(&damaged_path, &damaged).unwrap();

        let scanned = scan_damaged_zip(&damaged_path).unwrap();
        assert_eq!(scanned.len(), 4);
        assert_eq!(scanned[0].crc32, crc_1);
        assert_eq!(scanned[0].compressed_size, len_1 as u64);
        assert_eq!(scanned[1].crc32, crc_2);
        assert_eq!(scanned[1].compressed_size, len_2 as u64);
        assert_eq!(scanned[2].crc32, crc_3);
        assert_eq!(scanned[2].compressed_size, payload_3.len() as u64);
        assert_eq!(scanned[3].crc32, crc_4);

        let repaired_path = dir.file("bit3_repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert_eq!(report.entries_recovered, 4);
        assert_eq!(report.entries_skipped, 0);

        let repaired_bytes = std::fs::read(&repaired_path).unwrap();
        let parsed = parse_repaired_stored_zip(&repaired_bytes);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].1, payload_1);
        assert_eq!(parsed[1].1, payload_2);
        assert_eq!(parsed[2].1, payload_3);
        assert_eq!(parsed[3].1, payload_4);
    }

    #[test]
    fn scan_and_repair_skips_garbage_prefix_and_rejects_zip_slip() {
        let dir = TempTestDir::new("zip_slip_and_prefix");
        let (raw_zip, cd_offset) = build_synthetic_stored_zip(&[
            ("../../evil.exe", b"malicious payload"),
            ("safe/readme.txt", b"legitimate content"),
        ]);

        let mut prefixed = vec![0xDE, 0xAD, 0xBE, 0xEF, b'S', b'F', b'X', 0x00];
        prefixed.extend_from_slice(&raw_zip[..cd_offset]);

        let damaged_path = dir.file("prefixed_zipslip.zip");
        std::fs::write(&damaged_path, &prefixed).unwrap();

        let scanned = scan_damaged_zip(&damaged_path).unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].filename, "safe/readme.txt");

        let repaired_path = dir.file("safe_repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert_eq!(report.entries_found, 2);
        assert_eq!(report.entries_recovered, 1);
        assert_eq!(report.entries_skipped, 1);
        assert_eq!(report.recovered_names, vec!["safe/readme.txt"]);
        assert!(report.warnings.iter().any(|w| w.contains("unsafe")));

        let repaired_bytes = std::fs::read(&repaired_path).unwrap();
        let parsed = parse_repaired_stored_zip(&repaired_bytes);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "safe/readme.txt");
        assert_eq!(parsed[0].1, b"legitimate content");
    }

    #[test]
    fn zip_handles_missing_and_empty_files() {
        let dir = TempTestDir::new("zip_empty_missing");
        let missing = dir.file("does_not_exist.zip");
        assert!(matches!(
            scan_damaged_zip(&missing),
            Err(SealBoxError::NotFound(_))
        ));
        assert!(matches!(
            repair_zip(&missing, &dir.file("out.zip")),
            Err(SealBoxError::NotFound(_))
        ));

        let empty_path = dir.file("empty.zip");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(scan_damaged_zip(&empty_path).unwrap().is_empty());

        let repaired_empty = dir.file("repaired_empty.zip");
        let report = repair_zip(&empty_path, &repaired_empty).unwrap();
        assert_eq!(report.entries_found, 0);
        assert_eq!(report.entries_recovered, 0);
        assert!(!report.had_valid_eocd);
        let mut f = File::open(&repaired_empty).unwrap();
        assert!(check_valid_eocd(&mut f).unwrap());
    }

    #[test]
    fn scan_and_repair_handles_multi_chunk_boundary_spanning_signatures() {
        let dir = TempTestDir::new("zip_multichunk");
        // Place garbage > 64 KiB so the second scan chunk boundary falls inside/near LFH.
        let big_payload: Vec<u8> = (0u8..=250).cycle().take(SCAN_CHUNK_SIZE + 123).collect();
        let small_payload = b"after 64KiB chunk boundary";
        let (full_zip, cd_offset) = build_synthetic_stored_zip(&[
            ("big.bin", &big_payload),
            ("after_boundary.txt", small_payload),
        ]);

        // Also prepend garbage so the first LFH sits right across the 64 KiB boundary.
        let mut damaged = vec![0x55u8; SCAN_CHUNK_SIZE - 2];
        damaged.extend_from_slice(&full_zip[..cd_offset]);

        let damaged_path = dir.file("multichunk_damaged.zip");
        std::fs::write(&damaged_path, &damaged).unwrap();

        let repaired_path = dir.file("multichunk_repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert_eq!(report.entries_recovered, 2);
        assert_eq!(report.entries_skipped, 0);

        let repaired_bytes = std::fs::read(&repaired_path).unwrap();
        let parsed = parse_repaired_stored_zip(&repaired_bytes);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "big.bin");
        assert_eq!(parsed[0].1, big_payload);
        assert_eq!(parsed[1].0, "after_boundary.txt");
        assert_eq!(parsed[1].1, small_payload);
    }

    #[test]
    fn diagnose_7z_header_valid_and_truncated() {
        let dir = TempTestDir::new("sevenz_diag");
        let packed = vec![0x42u8; 256];
        let end_header = b"\x01\x04\x06\x00\x01\x09\x80\x00\x00";
        let valid_7z = build_synthetic_7z(&packed, end_header);

        let valid_path = dir.file("valid.7z");
        std::fs::write(&valid_path, &valid_7z).unwrap();

        let diag = diagnose_7z_header(&valid_path).unwrap();
        assert!(diag.has_start_signature);
        assert_eq!(diag.version_major, 0);
        assert_eq!(diag.version_minor, 4);
        assert_eq!(diag.next_header_offset, packed.len() as u64);
        assert_eq!(diag.next_header_size, end_header.len() as u64);
        assert_eq!(diag.file_size, valid_7z.len() as u64);
        assert!(!diag.appears_truncated);
        assert!(diag.notes.is_empty());

        // Truncate the tail so end header is incomplete.
        let truncated_path = dir.file("truncated.7z");
        std::fs::write(&truncated_path, &valid_7z[..valid_7z.len() - 4]).unwrap();

        let trunc_diag = diagnose_7z_header(&truncated_path).unwrap();
        assert!(trunc_diag.has_start_signature);
        assert_eq!(trunc_diag.version_major, 0);
        assert_eq!(trunc_diag.version_minor, 4);
        assert_eq!(trunc_diag.next_header_offset, packed.len() as u64);
        assert_eq!(trunc_diag.next_header_size, end_header.len() as u64);
        assert_eq!(trunc_diag.file_size, (valid_7z.len() - 4) as u64);
        assert!(trunc_diag.appears_truncated);
        assert!(trunc_diag.notes.iter().any(|n| n.contains("truncated")));
    }

    #[test]
    fn diagnose_7z_header_detects_short_invalid_and_corrupted_crc() {
        let dir = TempTestDir::new("sevenz_edge");

        // Missing file -> NotFound.
        assert!(matches!(
            diagnose_7z_header(&dir.file("missing.7z")),
            Err(SealBoxError::NotFound(_))
        ));

        // File shorter than 32 bytes but starts with 7z magic.
        let short_path = dir.file("short.7z");
        std::fs::write(&short_path, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]).unwrap();
        let short_diag = diagnose_7z_header(&short_path).unwrap();
        assert!(short_diag.has_start_signature);
        assert!(short_diag.appears_truncated);

        // Non-7z file.
        let not_7z = dir.file("not_7z.bin");
        std::fs::write(&not_7z, vec![0x50u8; 64]).unwrap();
        let bad_sig = diagnose_7z_header(&not_7z).unwrap();
        assert!(!bad_sig.has_start_signature);
        assert!(!bad_sig.appears_truncated);

        // Corrupted StartHeaderCRC & EndHeader byte (size still matches).
        let mut corrupted = build_synthetic_7z(&[0x11u8; 64], b"end-header-bytes");
        corrupted[8] ^= 0xFF; // flip StartHeaderCRC
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF; // flip EndHeader payload byte
        let corrupted_path = dir.file("corrupted_crc.7z");
        std::fs::write(&corrupted_path, &corrupted).unwrap();
        let crc_diag = diagnose_7z_header(&corrupted_path).unwrap();
        assert!(crc_diag.has_start_signature);
        assert!(!crc_diag.appears_truncated);
        assert!(crc_diag.notes.iter().any(|n| n.contains("StartHeader CRC")));
        assert!(crc_diag.notes.iter().any(|n| n.contains("EndHeader CRC")));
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

    fn count_temp_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .expect("read_dir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".ziptmp."))
            .count()
    }

    #[test]
    fn repair_zip_atomic_failure_cleanup_and_symlink_refusal() {
        let dir = TempTestDir::new("zip_atomic_cleanup");
        let (full_zip, cd_offset) = build_synthetic_stored_zip(&[("ok.txt", b"hello")]);
        let damaged_path = dir.file("damaged.zip");
        fs::write(&damaged_path, &full_zip[..cd_offset]).unwrap();

        // 1. Sibling temp paths use random nonces (unpredictable, unique).
        let target_new = dir.file("new_out.zip");
        assert_ne!(
            build_temp_sibling_path(&target_new),
            build_temp_sibling_path(&target_new)
        );

        // 2. Mid-write error leaves zero partial target and zero `.ziptmp.*` files.
        let err = write_zip_atomic(&target_new, |w| {
            w.write_all(b"PARTIAL_ZIP_DATA")?;
            Err::<(), _>(SealBoxError::Cancelled)
        })
        .expect_err("mid-write error must propagate");
        assert!(matches!(err, SealBoxError::Cancelled));
        assert!(!target_new.exists(), "partial output must never appear");
        assert_eq!(count_temp_files(&dir.path), 0);

        // 3. Mid-write error preserves any pre-existing output file untouched.
        let existing_out = dir.file("existing.zip");
        fs::write(&existing_out, b"KEEP-EXISTING-BYTES").unwrap();
        let err2 = write_zip_atomic(&existing_out, |w| {
            w.write_all(b"CORRUPT-PARTIAL")?;
            Err::<(), _>(SealBoxError::Cancelled)
        })
        .expect_err("mid-write error must propagate");
        assert!(matches!(err2, SealBoxError::Cancelled));
        assert_eq!(fs::read(&existing_out).unwrap(), b"KEEP-EXISTING-BYTES");
        assert_eq!(count_temp_files(&dir.path), 0);

        // 4. Symlink/reparse output target is refused with UnsafePath and leaves zero temps.
        let outside_dir = dir.file("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let victim = outside_dir.join("victim.zip");
        fs::write(&victim, b"UNTOUCHED-VICTIM").unwrap();

        let symlink_out = dir.file("link_out.zip");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&victim, &symlink_out).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&victim, &symlink_out).is_ok()
                    || create_test_dir_link(&symlink_out, &outside_dir)
            }
        };
        assert!(linked, "expected to create symlink/reparse target");

        let link_err =
            repair_zip(&damaged_path, &symlink_out).expect_err("must refuse symlink target");
        assert!(matches!(link_err, SealBoxError::UnsafePath(_)));
        assert_eq!(fs::read(&victim).unwrap(), b"UNTOUCHED-VICTIM");
        assert_eq!(count_temp_files(&dir.path), 0);
        remove_test_link(&symlink_out);

        // 5. Existing directory at repaired_output fails cleanly without leaving temp files.
        let dir_out = dir.file("existing_dir");
        fs::create_dir_all(&dir_out).unwrap();
        let dir_err = repair_zip(&damaged_path, &dir_out).expect_err("must refuse directory");
        assert!(matches!(dir_err, SealBoxError::Io(_)));
        assert_eq!(count_temp_files(&dir.path), 0);
    }

    #[test]
    fn repair_zip_rejects_ads_and_windows_device_names_with_warnings() {
        let dir = TempTestDir::new("zip_ads_device");
        let (full_zip, cd_offset) = build_synthetic_stored_zip(&[
            ("doc.txt:Zone.Identifier", b"ads1"),
            ("sub/stream.bin:hidden", b"ads2"),
            ("CON", b"dev1"),
            ("dir/NUL.txt", b"dev2"),
            ("COM1", b"dev3"),
            ("LPT9.dat", b"dev4"),
            ("CONIN$", b"dev5"),
            ("safe/ok.txt", b"clean-payload"),
        ]);

        let damaged_path = dir.file("ads_device.zip");
        fs::write(&damaged_path, &full_zip[..cd_offset]).unwrap();

        let scanned = scan_damaged_zip(&damaged_path).unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].filename, "safe/ok.txt");

        let repaired_path = dir.file("ads_device_repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert_eq!(report.entries_found, 8);
        assert_eq!(report.entries_recovered, 1);
        assert_eq!(report.entries_skipped, 7);
        assert_eq!(report.recovered_names, vec!["safe/ok.txt"]);

        let unsafe_warnings: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.contains("unsafe"))
            .collect();
        assert_eq!(unsafe_warnings.len(), 7);
        assert!(report.warnings.iter().any(|w| w.contains("Zone.Identifier")));
        assert!(report.warnings.iter().any(|w| w.contains("CON")));
        assert!(report.warnings.iter().any(|w| w.contains("NUL.txt")));
        assert!(report.warnings.iter().any(|w| w.contains("COM1")));
        assert!(report.warnings.iter().any(|w| w.contains("LPT9.dat")));
        assert!(report.warnings.iter().any(|w| w.contains("CONIN$")));

        let parsed = parse_repaired_stored_zip(&fs::read(&repaired_path).unwrap());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "safe/ok.txt");
        assert_eq!(parsed[0].1, b"clean-payload");
    }

    #[test]
    fn repair_zip_warns_on_exact_and_case_insensitive_duplicate_entry_names() {
        let dir = TempTestDir::new("zip_dup_names");
        let (full_zip, cd_offset) = build_synthetic_stored_zip(&[
            ("Docs/Readme.txt", b"first-copy"),
            ("docs/readme.txt", b"case-collision"),
            ("Docs/Readme.txt", b"exact-duplicate"),
            ("Folder/", b""),
            ("folder", b"dir-vs-file-case-collision"),
            ("unique.txt", b"only-copy"),
        ]);

        let damaged_path = dir.file("dups.zip");
        fs::write(&damaged_path, &full_zip[..cd_offset]).unwrap();

        let repaired_path = dir.file("dups_repaired.zip");
        let report = repair_zip(&damaged_path, &repaired_path).unwrap();
        assert_eq!(report.entries_found, 6);
        assert_eq!(report.entries_recovered, 6);
        assert_eq!(report.entries_skipped, 0);

        let dup_warnings: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.contains("duplicate entry name"))
            .collect();
        assert_eq!(
            dup_warnings.len(),
            3,
            "expected 3 duplicate warnings, got: {:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("docs/readme.txt") && w.contains("case-insensitive"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("Docs/Readme.txt") && w.contains("exact duplicate"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("'folder'") && w.contains("Folder/"))
        );
    }
}
