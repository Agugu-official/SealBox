//! Privacy sanitization and deterministic, reproducible archive preparation.
//!
//! Provides pure-Rust, zero-new-dependency primitives for building privacy-clean and
//! bit-reproducible archives:
//! - Lossless JPEG metadata stripping (removes `APP1` EXIF/XMP, `APP13` IPTC/Photoshop,
//!   other non-color `APPn` segments, `COM` comments, and trailing data after `EOI` while
//!   preserving `APP0` JFIF, `APP2` ICC profiles, `APP14` Adobe color transform, `SOF*`,
//!   `DHT`, `DQT`, `DRI`, `SOS`, entropy-coded scan bytes, and `EOI` bit-exact).
//! - Lossless PNG metadata stripping (validates signature, chunk structure, and CRC32 via
//!   `crc32fast`, preserving all critical chunks and color/transparency/DPI/APNG ancillary
//!   chunks while removing `eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`, other private ancillary
//!   chunks, and trailing data after `IEND`).
//! - Canonical item ordering, Zip-Slip path sanitization, OS junk filtering via
//!   [`ArchiveFilter`], duplicate path rejection, and symlink/reparse-point rejection.
//! - Lazy [`SecureTempDir`] staging with `SOURCE_DATE_EPOCH` / fixed Unix timestamp
//!   normalization via stdlib [`std::fs::File::set_modified`] and single-threaded
//!   deterministic [`CompressOptions`] enforcement.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::archive::{CancelToken, CompressItem, CompressOptions, ProgressEvent};
use crate::engine::ArchiveEngine;
use crate::filter::{ArchiveFilter, FilterOptions};
use crate::security::{
    SecureTempDir, open_regular_file_read_no_follow, reject_if_symlink_or_reparse,
    sanitize_archive_path,
};
use crate::{Result, SealBoxError};

/// Default fixed deterministic timestamp: `2024-01-01T00:00:00Z`.
pub const DEFAULT_FIXED_MTIME_UNIX: i64 = 1_704_067_200;

/// Standard environment variable for reproducible build timestamps (reproducible-builds.org).
pub const SOURCE_DATE_EPOCH_ENV: &str = "SOURCE_DATE_EPOCH";

/// Upper bound on Unix timestamps accepted for deterministic archiving (`9999-12-31T23:59:59Z`),
/// keeping conversions safe across Windows `FILETIME`, POSIX `time_t`, ZIP, 7z, and TAR.
pub const MAX_REPRODUCIBLE_MTIME_UNIX: i64 = 253_402_300_799;

/// Hard per-image byte cap when reading JPEG/PNG files into memory for lossless metadata stripping
/// (128 MiB), preventing OOM on adversarial inputs while covering real high-resolution photos.
pub const DEFAULT_MAX_IMAGE_SANITIZE_BYTES: u64 = 128 * 1024 * 1024;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_JPEG_SEGMENTS: usize = 65_536;
const MAX_PNG_CHUNKS: usize = 1_000_000;
const MAX_PNG_CHUNK_LEN: usize = 0x7FFF_FFFF;
const STREAM_COPY_BUF_BYTES: usize = 64 * 1024;

fn default_true() -> bool {
    true
}

fn default_fixed_mtime_unix() -> i64 {
    DEFAULT_FIXED_MTIME_UNIX
}

/// Configuration for privacy sanitization and deterministic reproducible archiving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyPackOptions {
    /// Enforce deterministic archiving: fixed timestamps, single-threaded compression,
    /// and deterministic staging. Defaults to `true`.
    #[serde(default = "default_true")]
    pub deterministic: bool,

    /// Fallback Unix timestamp (seconds since `1970-01-01T00:00:00Z`) applied when
    /// `deterministic` is `true` and `SOURCE_DATE_EPOCH` is unset or ignored.
    /// Defaults to `1_704_067_200` (`2024-01-01T00:00:00Z`).
    #[serde(default = "default_fixed_mtime_unix")]
    pub fixed_mtime_unix: i64,

    /// When `true` and `deterministic` is `true`, read `SOURCE_DATE_EPOCH` from the process
    /// environment to override `fixed_mtime_unix`. Defaults to `true`.
    #[serde(default = "default_true")]
    pub respect_source_date_epoch: bool,

    /// Exclude OS metadata junk (`.DS_Store`, `._*`, `__MACOSX`, `Thumbs.db`, `ehthumbs.db`,
    /// `desktop.ini`, `$RECYCLE.BIN`) via [`ArchiveFilter`]. Defaults to `true`.
    #[serde(default = "default_true")]
    pub strip_os_junk: bool,

    /// Losslessly strip privacy/tracking metadata from JPEG and PNG files without pixel
    /// re-encoding. Defaults to `true`.
    #[serde(default = "default_true")]
    pub strip_image_metadata: bool,

    /// Normalize host/owner/permission metadata on staged files (e.g. uniform `0600` mode on
    /// Unix inside the private `0700` staging directory). Defaults to `true`.
    #[serde(default = "default_true")]
    pub strip_owner_metadata: bool,

    /// Sort archive entries canonically in lexicographical UTF-8 byte order of `archive_path`.
    /// Defaults to `true`.
    #[serde(default = "default_true")]
    pub sort_entries: bool,
}

impl Default for PrivacyPackOptions {
    fn default() -> Self {
        Self {
            deterministic: true,
            fixed_mtime_unix: DEFAULT_FIXED_MTIME_UNIX,
            respect_source_date_epoch: true,
            strip_os_junk: true,
            strip_image_metadata: true,
            strip_owner_metadata: true,
            sort_entries: true,
        }
    }
}

impl PrivacyPackOptions {
    /// Preset that strips OS junk and image/owner metadata without forcing deterministic
    /// timestamps or single-threaded compression.
    pub fn privacy_only() -> Self {
        Self {
            deterministic: false,
            ..Self::default()
        }
    }

    /// Resolves the effective deterministic Unix timestamp (seconds since Unix epoch) and whether
    /// `SOURCE_DATE_EPOCH` supplied the value.
    ///
    /// Fails with an error if `SOURCE_DATE_EPOCH` is set to a malformed/non-UTF-8/out-of-range
    /// value, or if `fixed_mtime_unix` is negative or exceeds [`MAX_REPRODUCIBLE_MTIME_UNIX`].
    pub fn resolve_mtime_unix(&self) -> Result<(i64, bool)> {
        if self.respect_source_date_epoch {
            match std::env::var(SOURCE_DATE_EPOCH_ENV) {
                Ok(raw) => {
                    let parsed = parse_source_date_epoch(&raw)?;
                    return Ok((parsed, true));
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(SealBoxError::Io(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("{SOURCE_DATE_EPOCH_ENV} is not valid UTF-8"),
                    )));
                }
            }
        }
        validate_mtime_unix(self.fixed_mtime_unix)?;
        Ok((self.fixed_mtime_unix, false))
    }

    /// Pure variant of [`Self::resolve_mtime_unix`] taking an explicit optional `SOURCE_DATE_EPOCH`
    /// string (avoids mutating process-global environment variables in callers and tests).
    pub fn resolve_mtime_unix_with_env(&self, source_date_epoch: Option<&str>) -> Result<(i64, bool)> {
        if self.respect_source_date_epoch {
            if let Some(raw) = source_date_epoch {
                let parsed = parse_source_date_epoch(raw)?;
                return Ok((parsed, true));
            }
        }
        validate_mtime_unix(self.fixed_mtime_unix)?;
        Ok((self.fixed_mtime_unix, false))
    }
}

/// Per-file sanitization report produced by [`prepare_reproducible_items`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedFileReport {
    /// Canonical `/`-separated archive path.
    pub archive_path: String,
    /// Detected image format when image sanitization ran (`Some("jpeg")` or `Some("png")`).
    pub format: Option<String>,
    /// File size in bytes before sanitization.
    pub original_bytes: u64,
    /// File size in bytes after sanitization.
    pub sanitized_bytes: u64,
    /// Number of metadata bytes removed (`original_bytes.saturating_sub(sanitized_bytes)`).
    pub bytes_stripped: u64,
    /// `true` if image metadata segments/chunks were removed.
    pub metadata_stripped: bool,
    /// `true` if this file was staged into the [`SecureTempDir`].
    pub staged: bool,
}

/// Summary produced by [`prepare_reproducible_items`] and [`compress_reproducible`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReproduciblePlanSummary {
    /// Total input items inspected before filtering.
    pub input_item_count: usize,
    /// Number of items retained after canonicalization and filtering.
    pub output_item_count: usize,
    /// Number of OS junk entries excluded.
    pub junk_excluded_count: usize,
    /// Number of files materialized into the staging directory.
    pub staged_file_count: usize,
    /// Number of JPEG/PNG files that had metadata stripped.
    pub images_stripped_count: usize,
    /// Cumulative metadata bytes removed across all stripped images.
    pub total_metadata_bytes_stripped: u64,
    /// Effective deterministic Unix timestamp applied (`None` when `deterministic` is `false`).
    pub effective_mtime_unix: Option<i64>,
    /// `true` if `SOURCE_DATE_EPOCH` determined `effective_mtime_unix`.
    pub used_source_date_epoch: bool,
    /// Per-file details for files that were metadata-stripped or staged.
    pub file_reports: Vec<SanitizedFileReport>,
}

/// Parses a `SOURCE_DATE_EPOCH` value strictly as a non-negative ASCII base-10 Unix timestamp.
pub fn parse_source_date_epoch(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid {SOURCE_DATE_EPOCH_ENV} value: '{raw}' (expected non-negative integer)"),
        )));
    }
    let parsed = trimmed.parse::<i64>().map_err(|_| {
        SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{SOURCE_DATE_EPOCH_ENV} value out of i64 range: '{raw}'"),
        ))
    })?;
    validate_mtime_unix(parsed)?;
    Ok(parsed)
}

fn validate_mtime_unix(secs: i64) -> Result<()> {
    if !(0..=MAX_REPRODUCIBLE_MTIME_UNIX).contains(&secs) {
        return Err(SealBoxError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "deterministic timestamp {secs} out of supported range 0..={MAX_REPRODUCIBLE_MTIME_UNIX}"
            ),
        )));
    }
    Ok(())
}

fn unix_secs_to_system_time(secs: i64) -> Result<SystemTime> {
    validate_mtime_unix(secs)?;
    UNIX_EPOCH
        .checked_add(Duration::from_secs(secs as u64))
        .ok_or_else(|| {
            SealBoxError::Io(io::Error::new(
                ErrorKind::InvalidInput,
                format!("timestamp {secs} overflows SystemTime"),
            ))
        })
}

// ============================================================================
// Pure-Rust Lossless Image Metadata Strippers
// ============================================================================

/// Returns `true` if a JPEG `APPn` / `COM` segment should be stripped for privacy.
///
/// Preserves:
/// - `APP0` (`0xE0`): JFIF / JFXX header (density/aspect ratio & decoder compatibility)
/// - `APP2` (`0xE2`) with `ICC_PROFILE\0` payload (color profile fidelity)
/// - `APP14` (`0xEE`) with 12-byte `Adobe` payload (CMYK/YCCK color transform marker)
///
/// Strips:
/// - `APP1` (`0xE1`): EXIF (GPS, camera serial, timestamps, thumbnails) & XMP
/// - `APP2` (`0xE2`) without `ICC_PROFILE\0` (e.g. MPF / FlashPix metadata)
/// - `APP3`..`APP13` (`0xE3..=0xED`): includes `APP12` Ducky/Picture Info & `APP13` IPTC/Photoshop
/// - `APP14` (`0xEE`) without standard Adobe color transform header
/// - `APP15` (`0xEF`)
/// - `COM` (`0xFE`): JPEG comment segments
fn should_strip_jpeg_segment(marker: u8, payload: &[u8]) -> bool {
    match marker {
        0xE0 => false, // APP0 JFIF
        0xE2 => !payload.starts_with(b"ICC_PROFILE\0"),
        0xEE => !(payload.len() == 12 && payload.starts_with(b"Adobe")),
        0xE1 | 0xE3..=0xED | 0xEF | 0xFE => true,
        _ => false,
    }
}

/// Losslessly strips privacy metadata from a JPEG byte stream without re-encoding pixels.
///
/// Validates the JPEG `SOI` (`0xFF 0xD8`), walks all marker segments and entropy-coded scans
/// (including progressive multi-scan JPEGs, `0xFF 0x00` byte stuffing, and `RST0..=RST7` restart
/// markers), strips `APP1` (EXIF/XMP), `APP13` (IPTC/Photoshop), non-color `APPn` segments,
/// `COM` (`0xFF 0xFE`) comments, and any trailing bytes after `EOI` (`0xFF 0xD9`).
///
/// Returns `Ok((sanitized_bytes, stripped))` where `stripped` is `true` if any metadata segment
/// or trailing data was removed. Fully bounds-checked and panic-free on malformed inputs.
pub fn strip_jpeg_metadata(bytes: &[u8]) -> Result<(Vec<u8>, bool)> {
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(SealBoxError::UnsupportedFormat(
            "invalid JPEG signature: missing SOI (0xFF 0xD8)".into(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut pos: usize = 2;
    let mut stripped = false;
    let mut seen_eoi = false;
    let mut segment_count: usize = 0;

    while pos < bytes.len() {
        segment_count += 1;
        if segment_count > MAX_JPEG_SEGMENTS {
            return Err(SealBoxError::LimitExceeded(format!(
                "JPEG segment count exceeds limit ({MAX_JPEG_SEGMENTS})"
            )));
        }

        if bytes[pos] != 0xFF {
            return Err(SealBoxError::CorruptArchive(format!(
                "unexpected non-marker byte {:#04x} at JPEG offset {pos}",
                bytes[pos]
            )));
        }

        // Skip marker prefix and any ITU-T T.81 fill 0xFF bytes.
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(SealBoxError::CorruptArchive(
                "truncated JPEG: EOF while reading marker".into(),
            ));
        }

        let marker = bytes[pos];
        pos += 1;

        match marker {
            0x00 => {
                return Err(SealBoxError::CorruptArchive(format!(
                    "unexpected byte-stuffed 0xFF 0x00 outside JPEG scan at offset {}",
                    pos - 1
                )));
            }
            0xD8 => {
                return Err(SealBoxError::CorruptArchive(
                    "unexpected duplicate JPEG SOI marker".into(),
                ));
            }
            0xD9 => {
                // EOI: end of primary JPEG image. Any trailing bytes after EOI are stripped.
                out.extend_from_slice(&[0xFF, 0xD9]);
                seen_eoi = true;
                if pos < bytes.len() {
                    stripped = true;
                }
                break;
            }
            0x01 | 0xD0..=0xD7 => {
                // Standalone markers (TEM, RST0..=RST7) carry no length field.
                out.extend_from_slice(&[0xFF, marker]);
            }
            _ => {
                let len_end = pos.checked_add(2).ok_or_else(|| {
                    SealBoxError::CorruptArchive("JPEG offset overflow".into())
                })?;
                if len_end > bytes.len() {
                    return Err(SealBoxError::CorruptArchive(format!(
                        "truncated JPEG segment 0xFF{marker:02X}: missing 2-byte length"
                    )));
                }
                let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if seg_len < 2 {
                    return Err(SealBoxError::CorruptArchive(format!(
                        "invalid JPEG segment 0xFF{marker:02X} length {seg_len} (< 2)"
                    )));
                }
                let seg_end = pos.checked_add(seg_len).ok_or_else(|| {
                    SealBoxError::CorruptArchive("JPEG segment end overflow".into())
                })?;
                if seg_end > bytes.len() {
                    return Err(SealBoxError::CorruptArchive(format!(
                        "truncated JPEG segment 0xFF{marker:02X}: declares {seg_len} bytes, only {} remain",
                        bytes.len() - pos
                    )));
                }

                let payload = &bytes[len_end..seg_end];

                if marker == 0xDA {
                    // SOS (Start of Scan): emit header verbatim, then copy entropy-coded scan
                    // data bit-exact up to the next non-stuffed, non-restart marker.
                    out.extend_from_slice(&[0xFF, 0xDA]);
                    out.extend_from_slice(&bytes[pos..seg_end]);
                    pos = seg_end;

                    let scan_start = pos;
                    let mut found_next_marker = false;
                    while pos < bytes.len() {
                        if bytes[pos] != 0xFF {
                            pos += 1;
                            continue;
                        }
                        let ff_pos = pos;
                        let mut next = pos + 1;
                        while next < bytes.len() && bytes[next] == 0xFF {
                            next += 1;
                        }
                        if next >= bytes.len() {
                            return Err(SealBoxError::CorruptArchive(
                                "truncated JPEG: EOF inside entropy-coded scan".into(),
                            ));
                        }
                        let next_byte = bytes[next];
                        if next_byte == 0x00 {
                            if next == ff_pos + 1 {
                                // Standard stuffed literal 0xFF byte inside scan data.
                                pos = next + 1;
                                continue;
                            }
                            return Err(SealBoxError::CorruptArchive(
                                "malformed JPEG: 0xFF fill bytes followed by 0x00 in scan".into(),
                            ));
                        }
                        if matches!(next_byte, 0xD0..=0xD7) {
                            // Restart marker RST0..=RST7 stays inside entropy-coded scan.
                            pos = next + 1;
                            continue;
                        }
                        // Encountered a real marker terminating this scan (e.g. EOI, next SOS,
                        // DHT, DQT, DRI, or post-scan comment/APPn).
                        out.extend_from_slice(&bytes[scan_start..ff_pos]);
                        pos = ff_pos;
                        found_next_marker = true;
                        break;
                    }
                    if !found_next_marker {
                        return Err(SealBoxError::CorruptArchive(
                            "truncated JPEG: missing terminating marker after scan data".into(),
                        ));
                    }
                } else if should_strip_jpeg_segment(marker, payload) {
                    stripped = true;
                    pos = seg_end;
                } else {
                    out.extend_from_slice(&[0xFF, marker]);
                    out.extend_from_slice(&bytes[pos..seg_end]);
                    pos = seg_end;
                }
            }
        }
    }

    if !seen_eoi {
        return Err(SealBoxError::CorruptArchive(
            "truncated JPEG: missing EOI marker (0xFF 0xD9)".into(),
        ));
    }

    if !stripped {
        return Ok((bytes.to_vec(), false));
    }

    Ok((out, true))
}

/// Returns `true` if a PNG chunk type should be kept.
///
/// Always keeps all critical chunks (uppercase first byte: `IHDR`, `PLTE`, `IDAT`, `IEND`, etc.)
/// plus an explicit allowlist of rendering/color/transparency/animation ancillary chunks so
/// `eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`, and unknown private metadata chunks are stripped.
fn should_keep_png_chunk(chunk_type: &[u8; 4]) -> bool {
    // Bit 5 == 0 (uppercase ASCII) denotes a PNG critical chunk.
    if chunk_type[0].is_ascii_uppercase() {
        return true;
    }
    matches!(
        chunk_type,
        b"tRNS"
            | b"gAMA"
            | b"cHRM"
            | b"sRGB"
            | b"iCCP"
            | b"cICP"
            | b"mDCV"
            | b"cLLI"
            | b"bKGD"
            | b"sBIT"
            | b"pHYs"
            | b"acTL"
            | b"fcTL"
            | b"fdAT"
    )
}

/// Losslessly strips privacy and timestamp ancillary chunks from a PNG byte stream without
/// re-encoding pixel data.
///
/// Validates the 8-byte PNG signature, chunk lengths (`<= 2^31 - 1`), ASCII chunk type names,
/// `IHDR`/`IEND` structure, and every chunk's CRC32 via `crc32fast`. Strips `eXIf`, `tEXt`,
/// `iTXt`, `zTXt`, `tIME`, non-allowlisted ancillary chunks, and trailing bytes after `IEND`,
/// while keeping `IHDR`, `PLTE`, `IDAT`, `IEND`, `tRNS`, `gAMA`, `cHRM`, `sRGB`, `iCCP`,
/// `cICP`, `mDCV`, `cLLI`, `bKGD`, `sBIT`, `pHYs`, and APNG chunks bit-exact.
///
/// Returns `Ok((sanitized_bytes, stripped))`. Fully bounds-checked and panic-free.
pub fn strip_png_metadata(bytes: &[u8]) -> Result<(Vec<u8>, bool)> {
    if bytes.len() < PNG_SIGNATURE.len() || bytes[..PNG_SIGNATURE.len()] != PNG_SIGNATURE {
        return Err(SealBoxError::UnsupportedFormat(
            "invalid PNG signature".into(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut pos: usize = PNG_SIGNATURE.len();
    let mut stripped = false;
    let mut seen_ihdr = false;
    let mut seen_idat = false;
    let mut seen_iend = false;
    let mut chunk_count: usize = 0;

    while pos < bytes.len() {
        chunk_count += 1;
        if chunk_count > MAX_PNG_CHUNKS {
            return Err(SealBoxError::LimitExceeded(format!(
                "PNG chunk count exceeds limit ({MAX_PNG_CHUNKS})"
            )));
        }

        let header_end = pos.checked_add(8).ok_or_else(|| {
            SealBoxError::CorruptArchive("PNG chunk header offset overflow".into())
        })?;
        if header_end > bytes.len() {
            return Err(SealBoxError::CorruptArchive(
                "truncated PNG: incomplete chunk header".into(),
            ));
        }

        let data_len = u32::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]) as usize;
        if data_len > MAX_PNG_CHUNK_LEN {
            return Err(SealBoxError::CorruptArchive(format!(
                "invalid PNG chunk length {data_len} (> 2^31 - 1)"
            )));
        }

        let chunk_type = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(SealBoxError::CorruptArchive(format!(
                "invalid PNG chunk type bytes: {chunk_type:02X?}"
            )));
        }

        let data_end = header_end.checked_add(data_len).ok_or_else(|| {
            SealBoxError::CorruptArchive("PNG chunk payload offset overflow".into())
        })?;
        let crc_end = data_end.checked_add(4).ok_or_else(|| {
            SealBoxError::CorruptArchive("PNG chunk CRC offset overflow".into())
        })?;
        if crc_end > bytes.len() {
            return Err(SealBoxError::CorruptArchive(
                "truncated PNG: incomplete chunk payload or CRC32".into(),
            ));
        }

        let expected_crc = u32::from_be_bytes([
            bytes[data_end],
            bytes[data_end + 1],
            bytes[data_end + 2],
            bytes[data_end + 3],
        ]);
        let actual_crc = crc32fast::hash(&bytes[pos + 4..data_end]);
        if actual_crc != expected_crc {
            let chunk_name = std::str::from_utf8(&chunk_type).unwrap_or("????");
            return Err(SealBoxError::CorruptArchive(format!(
                "PNG chunk '{chunk_name}' CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            )));
        }

        if !seen_ihdr {
            if &chunk_type != b"IHDR" {
                return Err(SealBoxError::CorruptArchive(
                    "invalid PNG: first chunk must be IHDR".into(),
                ));
            }
            if data_len != 13 {
                return Err(SealBoxError::CorruptArchive(format!(
                    "invalid PNG: IHDR length must be 13, got {data_len}"
                )));
            }
            seen_ihdr = true;
        } else if &chunk_type == b"IHDR" {
            return Err(SealBoxError::CorruptArchive(
                "invalid PNG: duplicate IHDR chunk".into(),
            ));
        }

        if &chunk_type == b"IDAT" {
            seen_idat = true;
        }

        if &chunk_type == b"IEND" {
            if data_len != 0 {
                return Err(SealBoxError::CorruptArchive(format!(
                    "invalid PNG: IEND length must be 0, got {data_len}"
                )));
            }
            out.extend_from_slice(&bytes[pos..crc_end]);
            seen_iend = true;
            pos = crc_end;
            if pos < bytes.len() {
                stripped = true;
            }
            break;
        }

        if should_keep_png_chunk(&chunk_type) {
            out.extend_from_slice(&bytes[pos..crc_end]);
        } else {
            stripped = true;
        }

        pos = crc_end;
    }

    if !seen_ihdr || !seen_idat || !seen_iend {
        return Err(SealBoxError::CorruptArchive(
            "truncated PNG: missing required IHDR, IDAT, or IEND chunk".into(),
        ));
    }

    if !stripped {
        return Ok((bytes.to_vec(), false));
    }

    Ok((out, true))
}

// ============================================================================
// Canonicalization, Deterministic Staging & Options
// ============================================================================

fn normalize_safe_archive_path(raw: &str) -> Result<String> {
    let clean = sanitize_archive_path(raw)?;
    let mut parts = Vec::new();
    for comp in clean.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| SealBoxError::UnsafePath(raw.to_string()))?;
                parts.push(s);
            }
            _ => return Err(SealBoxError::UnsafePath(raw.to_string())),
        }
    }
    if parts.is_empty() {
        return Err(SealBoxError::UnsafePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

fn verify_source_not_symlink_or_special(path: &Path) -> Result<()> {
    reject_if_symlink_or_reparse(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() && !meta.is_dir() {
                return Err(SealBoxError::UnsafePath(format!(
                    "refusing non-regular special file: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SealBoxError::Io(err)),
    }
}

fn canonicalize_items_with_stats(
    items: &[CompressItem],
    opts: &PrivacyPackOptions,
    effective_mtime: Option<i64>,
) -> Result<(Vec<CompressItem>, usize)> {
    let junk_filter = if opts.strip_os_junk {
        Some(ArchiveFilter::new(FilterOptions {
            exclude_os_junk: true,
            ..FilterOptions::none()
        }))
    } else {
        None
    };

    let mut seen_paths = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    let mut junk_excluded_count: usize = 0;

    for item in items {
        // Validate path safety FIRST so traversal paths like `../.DS_Store` are always rejected.
        let norm_path = normalize_safe_archive_path(&item.archive_path)?;

        // Always reject symlinks, Windows reparse points, and non-regular special files.
        verify_source_not_symlink_or_special(&item.source_path)?;

        if let Some(filter) = junk_filter.as_ref() {
            if !filter.should_include(&norm_path, item.is_dir) {
                junk_excluded_count += 1;
                continue;
            }
        }

        if !seen_paths.insert(norm_path.clone()) {
            return Err(SealBoxError::UnsafePath(format!(
                "duplicate normalized archive path: {norm_path}"
            )));
        }

        let mut normalized = item.clone();
        normalized.archive_path = norm_path;
        if let Some(mtime) = effective_mtime {
            normalized.modified_unix_secs = mtime;
        }
        out.push(normalized);
    }

    if opts.sort_entries {
        out.sort_by(|a, b| a.archive_path.as_bytes().cmp(b.archive_path.as_bytes()));
    }

    Ok((out, junk_excluded_count))
}

/// Normalizes archive paths to `/` separators, validates against Zip-Slip and unsafe path
/// components, excludes OS junk when `opts.strip_os_junk` is enabled, rejects duplicate
/// normalized archive paths and symlinks/reparse points, applies the resolved deterministic
/// timestamp when `opts.deterministic` is enabled, and sorts lexicographically by UTF-8
/// `archive_path` bytes when `opts.sort_entries` is enabled.
pub fn canonicalize_compress_items(
    items: &[CompressItem],
    opts: &PrivacyPackOptions,
) -> Result<Vec<CompressItem>> {
    let effective_mtime = if opts.deterministic {
        Some(opts.resolve_mtime_unix()?.0)
    } else {
        None
    };
    let (canonical, _) = canonicalize_items_with_stats(items, opts, effective_mtime)?;
    Ok(canonical)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageCandidateKind {
    JpegStrict,
    JpegSniffed,
    PngStrict,
}

fn detect_image_candidate(archive_path: &str, head: &[u8]) -> Option<ImageCandidateKind> {
    if head.len() >= PNG_SIGNATURE.len() && head[..PNG_SIGNATURE.len()] == PNG_SIGNATURE {
        return Some(ImageCandidateKind::PngStrict);
    }

    let ext = archive_path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext);

    if let Some(ext) = ext {
        if ext.eq_ignore_ascii_case("png") {
            return Some(ImageCandidateKind::PngStrict);
        }
        if ext.eq_ignore_ascii_case("jpg")
            || ext.eq_ignore_ascii_case("jpeg")
            || ext.eq_ignore_ascii_case("jpe")
            || ext.eq_ignore_ascii_case("jfif")
        {
            return Some(ImageCandidateKind::JpegStrict);
        }
    }

    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some(ImageCandidateKind::JpegSniffed);
    }

    None
}

fn read_remaining_bounded(
    file: &mut File,
    prefix: &[u8],
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "image '{}' ({} bytes) exceeds metadata sanitization limit ({max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let remaining_cap = max_bytes.saturating_sub(prefix.len() as u64);
    let initial_cap = (meta.len().min(max_bytes) as usize).max(prefix.len());
    let mut buf = Vec::with_capacity(initial_cap);
    buf.extend_from_slice(prefix);

    let mut bounded = file.take(remaining_cap.saturating_add(1));
    bounded.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "image '{}' exceeds metadata sanitization limit ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

fn create_staged_file(path: &Path, strip_owner_metadata: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if strip_owner_metadata {
            opts.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = strip_owner_metadata;

    let file = opts.open(path)?;

    #[cfg(unix)]
    if strip_owner_metadata {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    Ok(file)
}

fn ensure_staging_dir(slot: &mut Option<SecureTempDir>) -> Result<&Path> {
    if slot.is_none() {
        *slot = Some(SecureTempDir::with_prefix("repro")?);
    }
    Ok(slot.as_ref().expect("staging dir initialized").path())
}

fn stream_copy_with_prefix(
    src: &mut File,
    prefix: &[u8],
    dst: &mut File,
) -> io::Result<u64> {
    dst.write_all(prefix)?;
    let mut total = prefix.len() as u64;
    let mut buf = [0u8; STREAM_COPY_BUF_BYTES];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
    }
    Ok(total)
}

fn prepare_reproducible_items_internal(
    items: &[CompressItem],
    opts: &PrivacyPackOptions,
    override_source_date_epoch: Option<Option<&str>>,
) -> Result<(
    Vec<CompressItem>,
    Option<SecureTempDir>,
    ReproduciblePlanSummary,
)> {
    let (effective_mtime, used_sde, target_system_time) = if opts.deterministic {
        let (secs, used_sde) = match override_source_date_epoch {
            Some(env_override) => opts.resolve_mtime_unix_with_env(env_override)?,
            None => opts.resolve_mtime_unix()?,
        };
        let sys_time = unix_secs_to_system_time(secs)?;
        (Some(secs), used_sde, Some(sys_time))
    } else {
        (None, false, None)
    };

    let (mut canonical, junk_excluded_count) =
        canonicalize_items_with_stats(items, opts, effective_mtime)?;

    let mut summary = ReproduciblePlanSummary {
        input_item_count: items.len(),
        output_item_count: canonical.len(),
        junk_excluded_count,
        staged_file_count: 0,
        images_stripped_count: 0,
        total_metadata_bytes_stripped: 0,
        effective_mtime_unix: effective_mtime,
        used_source_date_epoch: used_sde,
        file_reports: Vec::new(),
    };

    if canonical.is_empty() || (!opts.deterministic && !opts.strip_image_metadata) {
        return Ok((canonical, None, summary));
    }

    let mut staging_dir: Option<SecureTempDir> = None;

    for (idx, item) in canonical.iter_mut().enumerate() {
        if item.is_dir {
            reject_if_symlink_or_reparse(&item.source_path)?;
            let meta = match fs::symlink_metadata(&item.source_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(SealBoxError::NotFound(
                        item.source_path.display().to_string(),
                    ));
                }
                Err(err) => return Err(SealBoxError::Io(err)),
            };
            if !meta.is_dir() {
                return Err(SealBoxError::UnsafePath(format!(
                    "expected directory for '{}', found non-directory",
                    item.source_path.display()
                )));
            }
            continue;
        }

        let mut src_file = open_regular_file_read_no_follow(&item.source_path)?;
        let src_meta = src_file.metadata()?;
        let original_bytes = src_meta.len();
        item.size = original_bytes;

        let needs_mtime_stage = match target_system_time {
            Some(target) => src_meta.modified().ok() != Some(target),
            None => false,
        };

        let mut head = [0u8; 8];
        let mut head_len = 0usize;
        if opts.strip_image_metadata {
            while head_len < head.len() {
                let n = src_file.read(&mut head[head_len..])?;
                if n == 0 {
                    break;
                }
                head_len += n;
            }
        }
        let head_slice = &head[..head_len];

        let mut buffered_payload: Option<Vec<u8>> = None;
        let mut metadata_was_stripped = false;
        let mut detected_format: Option<&'static str> = None;

        if opts.strip_image_metadata {
            if let Some(kind) = detect_image_candidate(&item.archive_path, head_slice) {
                match kind {
                    ImageCandidateKind::PngStrict => {
                        detected_format = Some("png");
                        let raw = read_remaining_bounded(
                            &mut src_file,
                            head_slice,
                            &item.source_path,
                            DEFAULT_MAX_IMAGE_SANITIZE_BYTES,
                        )?;
                        let (clean, did_strip) = strip_png_metadata(&raw)?;
                        if did_strip {
                            metadata_was_stripped = true;
                            buffered_payload = Some(clean);
                        } else if needs_mtime_stage {
                            buffered_payload = Some(raw);
                        }
                    }
                    ImageCandidateKind::JpegStrict => {
                        detected_format = Some("jpeg");
                        let raw = read_remaining_bounded(
                            &mut src_file,
                            head_slice,
                            &item.source_path,
                            DEFAULT_MAX_IMAGE_SANITIZE_BYTES,
                        )?;
                        let (clean, did_strip) = strip_jpeg_metadata(&raw)?;
                        if did_strip {
                            metadata_was_stripped = true;
                            buffered_payload = Some(clean);
                        } else if needs_mtime_stage {
                            buffered_payload = Some(raw);
                        }
                    }
                    ImageCandidateKind::JpegSniffed => {
                        if src_meta.len() <= DEFAULT_MAX_IMAGE_SANITIZE_BYTES {
                            let raw = read_remaining_bounded(
                                &mut src_file,
                                head_slice,
                                &item.source_path,
                                DEFAULT_MAX_IMAGE_SANITIZE_BYTES,
                            )?;
                            match strip_jpeg_metadata(&raw) {
                                Ok((clean, true)) => {
                                    detected_format = Some("jpeg");
                                    metadata_was_stripped = true;
                                    buffered_payload = Some(clean);
                                }
                                Ok((_, false)) => {
                                    detected_format = Some("jpeg");
                                    if needs_mtime_stage {
                                        buffered_payload = Some(raw);
                                    }
                                }
                                Err(_) => {
                                    // Non-JPEG file whose first 3 bytes happened to be FF D8 FF.
                                    if needs_mtime_stage {
                                        buffered_payload = Some(raw);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let should_stage = metadata_was_stripped || needs_mtime_stage;

        if !should_stage {
            continue;
        }

        let dir = ensure_staging_dir(&mut staging_dir)?;
        let staged_path = dir.join(format!("staged-{idx:08}"));
        let mut staged_file = create_staged_file(&staged_path, opts.strip_owner_metadata)?;

        let staged_len = if let Some(ref bytes_to_write) = buffered_payload {
            staged_file.write_all(bytes_to_write)?;
            bytes_to_write.len() as u64
        } else {
            stream_copy_with_prefix(&mut src_file, head_slice, &mut staged_file)?
        };

        staged_file.flush()?;
        if let Some(target_time) = target_system_time {
            staged_file.set_modified(target_time)?;
        }

        let bytes_stripped = if metadata_was_stripped {
            original_bytes.saturating_sub(staged_len)
        } else {
            0
        };

        item.source_path = staged_path;
        item.size = staged_len;

        summary.staged_file_count += 1;
        if metadata_was_stripped {
            summary.images_stripped_count += 1;
            summary.total_metadata_bytes_stripped = summary
                .total_metadata_bytes_stripped
                .saturating_add(bytes_stripped);
        }
        summary.file_reports.push(SanitizedFileReport {
            archive_path: item.archive_path.clone(),
            format: detected_format.map(str::to_string),
            original_bytes,
            sanitized_bytes: staged_len,
            bytes_stripped,
            metadata_stripped: metadata_was_stripped,
            staged: true,
        });
    }

    Ok((canonical, staging_dir, summary))
}

/// Canonicalizes `items` and lazily stages files into a [`SecureTempDir`] ONLY when JPEG/PNG
/// metadata stripping or deterministic timestamp normalization (`std::fs::File::set_modified`)
/// is needed.
///
/// Original source files on disk are never modified. Callers must keep the returned
/// `Option<SecureTempDir>` alive until archiving finishes; dropping it securely shreds and
/// deletes all staged files.
pub fn prepare_reproducible_items(
    items: &[CompressItem],
    opts: &PrivacyPackOptions,
) -> Result<(
    Vec<CompressItem>,
    Option<SecureTempDir>,
    ReproduciblePlanSummary,
)> {
    prepare_reproducible_items_internal(items, opts, None)
}

/// Derives deterministic [`CompressOptions`] from `base` according to `opts`.
///
/// When `opts.deterministic` is `true`, forces `threads = 1` (so multi-threaded encoders do not
/// introduce nondeterministic block/chunk boundaries) and fills an unspecified `level` with `Some(5)`.
/// Never inspects or logs `SecretPassword` contents.
pub fn apply_deterministic_compress_options(
    base: &CompressOptions,
    opts: &PrivacyPackOptions,
) -> CompressOptions {
    let mut out = base.clone();
    if opts.deterministic {
        out.threads = 1;
        if out.level.is_none() {
            out.level = Some(5);
        }
    }
    out
}

/// End-to-end privacy-sanitized and deterministic archiving helper over any [`ArchiveEngine`].
///
/// Rejects cancellation and symlink/reparse targets at `output_archive`, prepares canonicalized
/// and sanitized items via [`prepare_reproducible_items`], applies
/// [`apply_deterministic_compress_options`], invokes [`ArchiveEngine::compress`], and
/// automatically shreds/cleans the staging directory before returning.
pub fn compress_reproducible(
    engine: &dyn ArchiveEngine,
    output_archive: &Path,
    items: &[CompressItem],
    base_options: &CompressOptions,
    privacy: &PrivacyPackOptions,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
) -> Result<ReproduciblePlanSummary> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }
    reject_if_symlink_or_reparse(output_archive)?;

    let (prepared_items, _staging_guard, summary) = prepare_reproducible_items(items, privacy)?;
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let compress_options = apply_deterministic_compress_options(base_options, privacy);
    engine.compress(
        output_archive,
        &prepared_items,
        &compress_options,
        cancel,
        on_progress,
    )?;

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{ArchiveEntry, ArchiveFormat, ArchiveSummary, ExtractOptions};
    use crate::engine::ArchiveSource;
    use crate::password::SecretPassword;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir {
        path: PathBuf,
        links: Vec<PathBuf>,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sb-repro-{}-{label}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test dir");
            Self {
                path,
                links: Vec::new(),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write_bytes(&self, rel: &str, data: &[u8]) -> PathBuf {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(&full, data).expect("write fixture");
            full
        }

        fn track_link(&mut self, link: PathBuf) {
            self.links.push(link);
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            for link in self.links.drain(..).rev() {
                let _ = fs::remove_file(&link).or_else(|_| fs::remove_dir(&link));
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len() + 2).expect("segment fits in u16");
        let mut out = Vec::with_capacity(4 + payload.len());
        out.push(0xFF);
        out.push(marker);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn make_png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        let len = u32::try_from(data.len()).expect("chunk fits in u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let crc = crc32fast::hash(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn encode_real_png_1x1() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(2, 2, image::Rgba([0x12, 0x34, 0x56, 0xFF]));
        let mut cursor = io::Cursor::new(Vec::new());
        img.write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode png");
        cursor.into_inner()
    }

    fn encode_real_jpeg_2x2() -> Vec<u8> {
        let img = image::RgbImage::from_pixel(4, 4, image::Rgb([0xAA, 0x55, 0x22]));
        let mut cursor = io::Cursor::new(Vec::new());
        img.write_to(&mut cursor, image::ImageFormat::Jpeg)
            .expect("encode jpeg");
        cursor.into_inner()
    }

    fn inject_jpeg_segments_after_soi(jpeg: &[u8], segments: &[Vec<u8>]) -> Vec<u8> {
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8]);
        let mut out = Vec::new();
        out.extend_from_slice(&jpeg[..2]);
        for seg in segments {
            out.extend_from_slice(seg);
        }
        out.extend_from_slice(&jpeg[2..]);
        out
    }

    fn inject_png_chunks_after_ihdr(png: &[u8], chunks: &[Vec<u8>]) -> Vec<u8> {
        assert_eq!(&png[..8], &PNG_SIGNATURE);
        // IHDR is always 8 (sig) + 4 (len) + 4 (type) + 13 (data) + 4 (crc) = 33 bytes.
        let ihdr_end = 8 + 4 + 4 + 13 + 4;
        let mut out = Vec::new();
        out.extend_from_slice(&png[..ihdr_end]);
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&png[ihdr_end..]);
        out
    }

    fn make_item(source_path: PathBuf, archive_path: &str, is_dir: bool) -> CompressItem {
        let size = if is_dir {
            0
        } else {
            fs::symlink_metadata(&source_path).map(|m| m.len()).unwrap_or(0)
        };
        CompressItem {
            source_path,
            archive_path: archive_path.to_string(),
            size,
            modified_unix_secs: 1_750_000_000,
            is_dir,
        }
    }

    // ---- JPEG stripping tests ----

    #[test]
    fn strip_jpeg_removes_exif_xmp_iptc_com_and_preserves_scan_and_pixels_bit_exact() {
        let base_jpeg = encode_real_jpeg_2x2();
        let expected_pixels = image::load_from_memory(&base_jpeg)
            .expect("decode original jpeg")
            .to_rgba8();

        let exif = make_jpeg_segment(0xE1, b"Exif\0\0GPS=37.7749,-122.4194;Serial=CAM999");
        let xmp = make_jpeg_segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp>secret</xmp>");
        let icc = make_jpeg_segment(0xE2, b"ICC_PROFILE\0\x01\x01FAKE_ICC");
        let mpf = make_jpeg_segment(0xE2, b"MPF\0PRIVATE_THUMB");
        let iptc = make_jpeg_segment(0xED, b"Photoshop 3.0\0Author=Alice");
        let com = make_jpeg_segment(0xFE, b"Shot by Alice on secret laptop");

        let mut dirty = inject_jpeg_segments_after_soi(&base_jpeg, &[exif, xmp, icc.clone(), mpf, iptc, com]);
        // Append trailing hidden payload after EOI as well.
        dirty.extend_from_slice(b"TRAILING_SECRET_DATA");

        let (clean, stripped) = strip_jpeg_metadata(&dirty).expect("strip jpeg");
        assert!(stripped);
        assert!(!clean.windows(3).any(|w| w == b"GPS"));
        assert!(!clean.windows(5).any(|w| w == b"Alice"));
        assert!(!clean.windows(15).any(|w| w == b"TRAILING_SECRET"));
        // ICC profile preserved for color fidelity.
        assert!(clean.windows(b"ICC_PROFILE\0".len()).any(|w| w == b"ICC_PROFILE\0"));

        // Decoded pixels must be 100% identical (zero re-encoding).
        let actual_pixels = image::load_from_memory(&clean)
            .expect("decode stripped jpeg")
            .to_rgba8();
        assert_eq!(actual_pixels, expected_pixels);

        // Second pass is idempotent and reports stripped == false.
        let (clean2, stripped2) = strip_jpeg_metadata(&clean).expect("second pass jpeg");
        assert!(!stripped2);
        assert_eq!(clean2, clean);
    }

    #[test]
    fn strip_jpeg_preserves_byte_stuffing_restart_markers_and_progressive_scans() {
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        let app0 = make_jpeg_segment(0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        let exif = make_jpeg_segment(0xE1, b"Exif\0\0SECRET_GPS");
        let dqt = make_jpeg_segment(0xDB, &[0x00, 0x10, 0x11, 0x12]);
        let dri = make_jpeg_segment(0xDD, &[0x00, 0x04]);
        let sof2 = make_jpeg_segment(0xC2, &[0x08, 0x00, 0x04, 0x00, 0x04, 0x01, 0x01, 0x11, 0x00]);
        let dht = make_jpeg_segment(0xC4, &[0x00, 0x01, 0x02]);
        let sos1 = make_jpeg_segment(0xDA, &[0x01, 0x01, 0x00, 0x00, 0x00, 0x00]);
        let scan1: &[u8] = &[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD7, 0x78];
        let sos2 = make_jpeg_segment(0xDA, &[0x01, 0x01, 0x00, 0x01, 0x3F, 0x00]);
        let scan2: &[u8] = &[0xAB, 0xFF, 0x00, 0xCD];
        let com_between = make_jpeg_segment(0xFE, b"hidden comment");

        jpeg.extend_from_slice(&app0);
        jpeg.extend_from_slice(&exif);
        jpeg.extend_from_slice(&dqt);
        jpeg.extend_from_slice(&dri);
        jpeg.extend_from_slice(&sof2);
        jpeg.extend_from_slice(&dht);
        jpeg.extend_from_slice(&sos1);
        jpeg.extend_from_slice(scan1);
        jpeg.extend_from_slice(&com_between);
        jpeg.extend_from_slice(&sos2);
        jpeg.extend_from_slice(scan2);
        jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI

        let (clean, stripped) = strip_jpeg_metadata(&jpeg).expect("strip progressive jpeg");
        assert!(stripped);

        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xFF, 0xD8]);
        expected.extend_from_slice(&app0);
        expected.extend_from_slice(&dqt);
        expected.extend_from_slice(&dri);
        expected.extend_from_slice(&sof2);
        expected.extend_from_slice(&dht);
        expected.extend_from_slice(&sos1);
        expected.extend_from_slice(scan1);
        expected.extend_from_slice(&sos2);
        expected.extend_from_slice(scan2);
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(clean, expected);
    }

    #[test]
    fn strip_jpeg_rejects_malformed_and_truncated_inputs_without_panicking() {
        let cases: &[&[u8]] = &[
            b"",
            &[0xFF],
            b"not a jpeg",
            &[0xFF, 0xD8],                                     // missing EOI
            &[0xFF, 0xD8, 0x00, 0xFF, 0xD9],                   // non-marker byte
            &[0xFF, 0xD8, 0xFF],                               // trailing 0xFF
            &[0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xD9],             // stuffed 0x00 outside scan
            &[0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xD9],             // duplicate SOI
            &[0xFF, 0xD8, 0xFF, 0xE1, 0x00],                   // truncated length
            &[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x01, 0xFF, 0xD9], // seg_len < 2
            &[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x00],             // seg_len == 0
            &[0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF, 0x01],       // truncated payload
            &[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22], // truncated scan (no EOI)
            &[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0xFF],       // EOF on 0xFF inside scan
            &[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0xFF, 0xFF, 0x00, 0xFF, 0xD9], // invalid FF FF 00
        ];

        for (i, case) in cases.iter().enumerate() {
            assert!(
                strip_jpeg_metadata(case).is_err(),
                "malformed JPEG case #{i} should fail safely"
            );
        }
    }

    // ---- PNG stripping tests ----

    #[test]
    fn strip_png_removes_exif_text_time_and_preserves_critical_and_color_chunks() {
        let base_png = encode_real_png_1x1();
        let expected_pixels = image::load_from_memory(&base_png)
            .expect("decode original png")
            .to_rgba8();

        let exif = make_png_chunk(b"eXIf", b"MM\x00\x2AGPS_COORDS");
        let text = make_png_chunk(b"tEXt", b"Author\0Bob Secret");
        let itxt = make_png_chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0<xmp/>");
        let ztxt = make_png_chunk(b"zTXt", b"Software\0\0compressed");
        let time = make_png_chunk(b"tIME", &[0x07, 0xEA, 0x05, 0x10, 0x0C, 0x1E, 0x00]);
        let srgb = make_png_chunk(b"sRGB", &[0x00]);
        let gama = make_png_chunk(b"gAMA", &45455u32.to_be_bytes());
        let phys = make_png_chunk(b"pHYs", &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]);

        let mut dirty = inject_png_chunks_after_ihdr(
            &base_png,
            &[exif, text, itxt, ztxt, time, srgb.clone(), gama.clone(), phys.clone()],
        );
        dirty.extend_from_slice(b"EXTRA_AFTER_IEND");

        let (clean, stripped) = strip_png_metadata(&dirty).expect("strip png");
        assert!(stripped);
        assert!(!clean.windows(4).any(|w| w == b"eXIf"));
        assert!(!clean.windows(4).any(|w| w == b"tEXt"));
        assert!(!clean.windows(4).any(|w| w == b"iTXt"));
        assert!(!clean.windows(4).any(|w| w == b"zTXt"));
        assert!(!clean.windows(4).any(|w| w == b"tIME"));
        assert!(!clean.windows(5).any(|w| w == b"EXTRA"));

        // Color/DPI ancillary chunks must remain intact with valid CRCs.
        assert!(clean.windows(srgb.len()).any(|w| w == srgb.as_slice()));
        assert!(clean.windows(gama.len()).any(|w| w == gama.as_slice()));
        assert!(clean.windows(phys.len()).any(|w| w == phys.as_slice()));

        let actual_pixels = image::load_from_memory(&clean)
            .expect("decode stripped png")
            .to_rgba8();
        assert_eq!(actual_pixels, expected_pixels);

        // Idempotent second pass.
        let (clean2, stripped2) = strip_png_metadata(&clean).expect("second pass png");
        assert!(!stripped2);
        assert_eq!(clean2, clean);
    }

    #[test]
    fn strip_png_rejects_corrupt_crc_and_malformed_inputs_without_panicking() {
        let valid_png = encode_real_png_1x1();
        let mut bad_crc = valid_png.clone();
        // Flip a bit inside IHDR's CRC32 (bytes 29..33).
        bad_crc[32] ^= 0x01;
        assert!(matches!(
            strip_png_metadata(&bad_crc),
            Err(SealBoxError::CorruptArchive(_))
        ));

        // Truncated before IEND.
        let truncated = &valid_png[..valid_png.len() - 4];
        assert!(matches!(
            strip_png_metadata(truncated),
            Err(SealBoxError::CorruptArchive(_))
        ));

        // Invalid signature.
        assert!(matches!(
            strip_png_metadata(b"not a png"),
            Err(SealBoxError::UnsupportedFormat(_))
        ));

        // Chunk length > 2^31 - 1.
        let mut huge_len = PNG_SIGNATURE.to_vec();
        huge_len.extend_from_slice(&0x8000_0001u32.to_be_bytes());
        huge_len.extend_from_slice(b"IHDR");
        huge_len.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            strip_png_metadata(&huge_len),
            Err(SealBoxError::CorruptArchive(_))
        ));

        // First chunk is not IHDR.
        let mut missing_ihdr = PNG_SIGNATURE.to_vec();
        missing_ihdr.extend_from_slice(&make_png_chunk(b"IEND", &[]));
        assert!(matches!(
            strip_png_metadata(&missing_ihdr),
            Err(SealBoxError::CorruptArchive(_))
        ));

        // Non-alphabetic chunk type.
        let mut bad_type = PNG_SIGNATURE.to_vec();
        bad_type.extend_from_slice(&0u32.to_be_bytes());
        bad_type.extend_from_slice(b"IH\x00R");
        bad_type.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            strip_png_metadata(&bad_type),
            Err(SealBoxError::CorruptArchive(_))
        ));
    }

    // ---- SOURCE_DATE_EPOCH tests ----

    #[test]
    fn source_date_epoch_parsing_and_resolution() {
        assert_eq!(parse_source_date_epoch("0").unwrap(), 0);
        assert_eq!(parse_source_date_epoch("1704067200").unwrap(), 1_704_067_200);
        assert_eq!(parse_source_date_epoch("  1600000000\n").unwrap(), 1_600_000_000);

        assert!(parse_source_date_epoch("").is_err());
        assert!(parse_source_date_epoch("   ").is_err());
        assert!(parse_source_date_epoch("-1").is_err());
        assert!(parse_source_date_epoch("+100").is_err());
        assert!(parse_source_date_epoch("123.45").is_err());
        assert!(parse_source_date_epoch("not-a-number").is_err());
        assert!(parse_source_date_epoch("99999999999999999999999").is_err());

        let opts = PrivacyPackOptions::default();
        assert_eq!(
            opts.resolve_mtime_unix_with_env(Some("1672531200")).unwrap(),
            (1_672_531_200, true)
        );
        assert_eq!(
            opts.resolve_mtime_unix_with_env(None).unwrap(),
            (DEFAULT_FIXED_MTIME_UNIX, false)
        );

        let ignore_env = PrivacyPackOptions {
            respect_source_date_epoch: false,
            fixed_mtime_unix: 1_577_836_800,
            ..PrivacyPackOptions::default()
        };
        assert_eq!(
            ignore_env.resolve_mtime_unix_with_env(Some("1672531200")).unwrap(),
            (1_577_836_800, false)
        );
    }

    // ---- Canonicalization & sorting tests ----

    #[test]
    fn canonicalize_sorts_normalizes_filters_junk_and_rejects_duplicates_and_unsafe() {
        let dir = TestDir::new("canon");
        let f_z = dir.write_bytes("z.txt", b"z");
        let f_a = dir.write_bytes("a.txt", b"a");
        let f_sub = dir.write_bytes("sub/b.txt", b"b");
        let f_ds = dir.write_bytes(".DS_Store", b"junk");
        let f_thumbs = dir.write_bytes("sub/Thumbs.db", b"junk");

        let items = vec![
            make_item(f_z.clone(), "z.txt", false),
            make_item(f_ds, ".DS_Store", false),
            make_item(f_sub.clone(), r".\sub\\b.txt", false),
            make_item(f_thumbs, r"sub\Thumbs.db", false),
            make_item(f_a.clone(), "a.txt", false),
        ];

        let opts = PrivacyPackOptions {
            respect_source_date_epoch: false,
            ..PrivacyPackOptions::default()
        };
        let canonical = canonicalize_compress_items(&items, &opts).expect("canonicalize");
        let names: Vec<&str> = canonical.iter().map(|i| i.archive_path.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "sub/b.txt", "z.txt"]);
        assert!(
            canonical
                .iter()
                .all(|i| i.modified_unix_secs == DEFAULT_FIXED_MTIME_UNIX)
        );

        // Duplicate after path normalization must be rejected.
        let dup_items = vec![
            make_item(f_sub.clone(), "sub/b.txt", false),
            make_item(f_sub, r".\sub\b.txt", false),
        ];
        assert!(matches!(
            canonicalize_compress_items(&dup_items, &opts),
            Err(SealBoxError::UnsafePath(_))
        ));

        // Zip-Slip path (even ending in .DS_Store) must be rejected.
        let traversal = vec![make_item(f_a, "../.DS_Store", false)];
        assert!(matches!(
            canonicalize_compress_items(&traversal, &opts),
            Err(SealBoxError::UnsafePath(_))
        ));
    }

    #[test]
    fn canonicalize_rejects_symlink_or_reparse_inputs() {
        let mut dir = TestDir::new("sym");
        let target_dir = dir.path().join("real_dir");
        fs::create_dir_all(&target_dir).expect("create target dir");
        let link_path = dir.path().join("link_dir");

        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&target_dir, &link_path).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&target_dir, &link_path).is_ok()
            || std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .is_ok_and(|out| out.status.success());

        assert!(created, "must be able to create dir symlink or NTFS junction");
        dir.track_link(link_path.clone());

        let items = vec![make_item(link_path, "link_dir", true)];
        let opts = PrivacyPackOptions {
            respect_source_date_epoch: false,
            ..PrivacyPackOptions::default()
        };
        assert!(matches!(
            canonicalize_compress_items(&items, &opts),
            Err(SealBoxError::UnsafePath(_))
        ));
    }

    // ---- Staging, mtime normalization, and end-to-end tests ----

    #[test]
    fn prepare_reproducible_stages_strips_images_and_sets_modified_without_mutating_sources() {
        let dir = TestDir::new("stage");
        let txt_path = dir.write_bytes("notes.txt", b"hello deterministic world");
        let orig_txt_mtime = fs::metadata(&txt_path).unwrap().modified().unwrap();

        let base_png = encode_real_png_1x1();
        let dirty_png = inject_png_chunks_after_ihdr(
            &base_png,
            &[
                make_png_chunk(b"eXIf", b"GPS_SECRET"),
                make_png_chunk(b"tIME", &[0x07, 0xE8, 1, 2, 3, 4, 5]),
            ],
        );
        let png_path = dir.write_bytes("img/photo.png", &dirty_png);

        let base_jpg = encode_real_jpeg_2x2();
        let dirty_jpg = inject_jpeg_segments_after_soi(
            &base_jpg,
            &[
                make_jpeg_segment(0xE1, b"Exif\0\0GPS=SECRET"),
                make_jpeg_segment(0xFE, b"private camera comment"),
            ],
        );
        let jpg_path = dir.write_bytes("img/cam.jpg", &dirty_jpg);
        let img_dir = dir.path().join("img");
        let ds_path = dir.write_bytes(".DS_Store", b"macos junk");

        let items = vec![
            make_item(txt_path.clone(), "notes.txt", false),
            make_item(png_path.clone(), r"img\photo.png", false),
            make_item(jpg_path.clone(), r"img\cam.jpg", false),
            make_item(img_dir, "img", true),
            make_item(ds_path, ".DS_Store", false),
        ];

        let opts = PrivacyPackOptions {
            deterministic: true,
            fixed_mtime_unix: 1_704_067_200,
            respect_source_date_epoch: true,
            ..PrivacyPackOptions::default()
        };

        let target_epoch = 1_672_531_200i64; // 2023-01-01T00:00:00Z
        let (prepared, staging, summary) =
            prepare_reproducible_items_internal(&items, &opts, Some(Some("1672531200")))
                .expect("prepare reproducible items");

        let staging_dir = staging.expect("staging dir must be allocated");
        assert_eq!(summary.input_item_count, 5);
        assert_eq!(summary.output_item_count, 4);
        assert_eq!(summary.junk_excluded_count, 1);
        assert_eq!(summary.staged_file_count, 3);
        assert_eq!(summary.images_stripped_count, 2);
        assert!(summary.total_metadata_bytes_stripped > 0);
        assert_eq!(summary.effective_mtime_unix, Some(target_epoch));
        assert!(summary.used_source_date_epoch);

        let paths: Vec<&str> = prepared.iter().map(|i| i.archive_path.as_str()).collect();
        assert_eq!(paths, vec!["img", "img/cam.jpg", "img/photo.png", "notes.txt"]);

        let expected_sys_time = UNIX_EPOCH + Duration::from_secs(target_epoch as u64);
        for item in &prepared {
            assert_eq!(item.modified_unix_secs, target_epoch);
            if !item.is_dir {
                assert!(item.source_path.starts_with(staging_dir.path()));
                let staged_meta = fs::metadata(&item.source_path).expect("staged file exists");
                assert_eq!(staged_meta.modified().unwrap(), expected_sys_time);
                assert_eq!(staged_meta.len(), item.size);
            }
        }

        // Staged JPEG and PNG have metadata removed while original source files remain untouched.
        let staged_jpg = fs::read(&prepared[1].source_path).unwrap();
        assert!(!staged_jpg.windows(3).any(|w| w == b"GPS"));
        assert!(!staged_jpg.windows(7).any(|w| w == b"private"));
        assert_eq!(fs::read(&jpg_path).unwrap(), dirty_jpg);

        let staged_png = fs::read(&prepared[2].source_path).unwrap();
        assert!(!staged_png.windows(4).any(|w| w == b"eXIf"));
        assert!(!staged_png.windows(4).any(|w| w == b"tIME"));
        assert_eq!(fs::read(&png_path).unwrap(), dirty_png);
        assert_eq!(fs::metadata(&txt_path).unwrap().modified().unwrap(), orig_txt_mtime);

        // Dropping staging dir cleans up temporary files.
        let staged_root = staging_dir.path().to_path_buf();
        drop(staging_dir);
        assert!(!staged_root.exists());
    }

    #[test]
    fn prepare_reproducible_skips_staging_when_not_needed() {
        let dir = TestDir::new("nostage");
        let txt_path = dir.write_bytes("plain.txt", b"no images here");
        let items = vec![make_item(txt_path.clone(), "plain.txt", false)];

        let opts = PrivacyPackOptions::privacy_only();
        let (prepared, staging, summary) =
            prepare_reproducible_items_internal(&items, &opts, Some(None)).expect("prepare");

        assert!(staging.is_none(), "should not allocate SecureTempDir when unnecessary");
        assert_eq!(summary.staged_file_count, 0);
        assert_eq!(summary.images_stripped_count, 0);
        assert_eq!(summary.effective_mtime_unix, None);
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].source_path, txt_path);
    }

    #[test]
    fn apply_deterministic_compress_options_forces_single_thread_without_leaking_password() {
        let base = CompressOptions {
            format: ArchiveFormat::SevenZip,
            level: None,
            threads: 8,
            password: Some(SecretPassword::new("SuperSecretPwd")),
            ..CompressOptions::default()
        };

        let det = apply_deterministic_compress_options(&base, &PrivacyPackOptions::default());
        assert_eq!(det.threads, 1);
        assert_eq!(det.level, Some(5));
        assert!(det.password.is_some());
        let debug = format!("{det:?}");
        assert!(!debug.contains("SuperSecretPwd"));

        let non_det =
            apply_deterministic_compress_options(&base, &PrivacyPackOptions::privacy_only());
        assert_eq!(non_det.threads, 8);
        assert_eq!(non_det.level, None);
    }

    struct RecordingCompressEngine {
        recorded: Mutex<Option<(Vec<String>, u32)>>,
    }

    impl ArchiveEngine for RecordingCompressEngine {
        fn inspect(&self, _: &ArchiveSource, _: Option<&str>) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }
        fn list_entries(&self, _: &ArchiveSource, _: Option<&str>) -> Result<Vec<ArchiveEntry>> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }
        fn test_password(
            &self,
            _: &ArchiveSource,
            _: &str,
            _: Option<u32>,
            _: &CancelToken,
        ) -> Result<bool> {
            Ok(false)
        }
        fn extract(
            &self,
            _: &ArchiveSource,
            _: Option<&str>,
            _: &ExtractOptions,
            _: &CancelToken,
            _: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }
        fn compress(
            &self,
            _: &Path,
            items: &[CompressItem],
            options: &CompressOptions,
            _: &CancelToken,
            _: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            let names = items.iter().map(|i| i.archive_path.clone()).collect();
            *self.recorded.lock().unwrap() = Some((names, options.threads));
            Ok(())
        }
    }

    #[test]
    fn compress_reproducible_orchestrates_end_to_end() {
        let dir = TestDir::new("e2e");
        let b_path = dir.write_bytes("b.txt", b"bbb");
        let a_path = dir.write_bytes("a.txt", b"aaa");
        let out_arc = dir.path().join("out.7z");

        let engine = RecordingCompressEngine {
            recorded: Mutex::new(None),
        };
        let items = vec![
            make_item(b_path, "b.txt", false),
            make_item(a_path, "a.txt", false),
        ];
        let base_opts = CompressOptions {
            threads: 4,
            ..CompressOptions::default()
        };
        let privacy = PrivacyPackOptions {
            respect_source_date_epoch: false,
            ..PrivacyPackOptions::default()
        };
        let cancel = CancelToken::new();

        let summary = compress_reproducible(
            &engine,
            &out_arc,
            &items,
            &base_opts,
            &privacy,
            &cancel,
            &|_| {},
        )
        .expect("compress_reproducible");

        assert_eq!(summary.output_item_count, 2);
        assert_eq!(summary.staged_file_count, 2);
        let (names, threads) = engine.recorded.lock().unwrap().clone().unwrap();
        assert_eq!(names, vec!["a.txt", "b.txt"]);
        assert_eq!(threads, 1);
    }
}
