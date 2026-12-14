//! Bounded-memory in-archive preview, image-bomb defense, and text/hex decoders.
//!
//! Designed to power continuous image viewing and Spacebar Quick Look across Desktop (Slint)
//! and Android (Kotlin via UniFFI) while strictly bounding both compressed payload buffers
//! and decoded RGBA pixel allocations.

use std::io::Cursor;

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use image::imageops::FilterType;
use image::{DynamicImage, ImageError, ImageFormat, ImageReader, Limits as ImageLimits};
use serde::{Deserialize, Serialize};

use crate::archive::{ArchiveEntry, CancelToken};
use crate::encoding::{CodepageId, decode_with_override};
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::{Result, SealBoxError};

/// Default maximum compressed image payload buffered into memory (32 MiB).
pub const DEFAULT_MAX_IMAGE_COMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
/// Default maximum allowed image width or height in pixels.
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 16_384;
/// Default maximum allowed decoded pixel count (`width * height`, 64 MP -> ~256 MiB RGBA8).
pub const DEFAULT_MAX_DECODED_PIXELS: u64 = 64_000_000;
/// Default maximum text entry bytes buffered into memory for preview (2 MiB).
pub const DEFAULT_MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;
/// Default maximum bytes rendered in hex preview mode (64 KiB).
pub const DEFAULT_MAX_HEX_BYTES: usize = 64 * 1024;

/// Bytes sampled from the beginning of a text payload when detecting binary-like content.
const BINARY_DETECT_SAMPLE_BYTES: usize = 8 * 1024;
/// Maximum decoder allocation budget permitted during header-only dimension probing (4 MiB).
const MAX_IMAGE_PROBE_ALLOC_BYTES: u64 = 4 * 1024 * 1024;
/// Minimum decoder scratch allocation allowance so small explicit pixel limits never reject
/// tiny valid images during header/inflate setup.
const MIN_IMAGE_DECODER_SCRATCH_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes formatted per line in [`HexPreview`].
const HEX_BYTES_PER_LINE: usize = 16;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Extensions treated as text-previewable by [`is_likely_text_ext`].
const LIKELY_TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "markdown", "rs", "cpp", "cc", "cxx", "h", "hpp", "c", "py", "js", "jsx", "ts",
    "tsx", "json", "toml", "yaml", "yml", "xml", "html", "htm", "css", "csv", "tsv", "ini", "cfg",
    "conf", "log", "sh", "ps1", "bat", "cmd", "sql", "kt", "kts", "java", "go", "slint", "diff",
    "patch",
];

/// Hard memory and dimension bounds enforced during in-archive preview and image decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PreviewLimits {
    /// Maximum compressed image size read into RAM before decoding (default: 32 MiB).
    pub max_image_compressed_bytes: u64,
    /// Maximum allowed width or height of an image in pixels (default: 16,384).
    pub max_image_dimension: u32,
    /// Maximum decoded pixel count `width * height` (default: 64,000,000 — prevents image bombs).
    pub max_decoded_pixels: u64,
    /// Maximum bytes read into RAM for text previews (default: 2 MiB).
    pub max_text_bytes: u64,
    /// Maximum bytes rendered in hex preview mode (default: 64 KiB).
    pub max_hex_bytes: usize,
}

impl Default for PreviewLimits {
    fn default() -> Self {
        Self {
            max_image_compressed_bytes: DEFAULT_MAX_IMAGE_COMPRESSED_BYTES,
            max_image_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            max_decoded_pixels: DEFAULT_MAX_DECODED_PIXELS,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_hex_bytes: DEFAULT_MAX_HEX_BYTES,
        }
    }
}

/// Decoded RGBA8 raster ready for upload to Slint (`SharedPixelBuffer`) or Android (`Bitmap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedImage {
    /// Width of the returned `rgba8` pixel buffer (may be smaller than `original_width` for thumbnails).
    pub width: u32,
    /// Height of the returned `rgba8` pixel buffer (may be smaller than `original_height` for thumbnails).
    pub height: u32,
    /// Tightly packed row-major 8-bit RGBA pixels (`width * height * 4` bytes).
    pub rgba8: Vec<u8>,
    /// Human-readable detected image format name (e.g., `"PNG"`, `"JPEG"`, `"WebP"`, `"GIF"`, `"BMP"`).
    pub format_name: String,
    /// Original coded width reported by the image header before any thumbnail downscaling.
    pub original_width: u32,
    /// Original coded height reported by the image header before any thumbnail downscaling.
    pub original_height: u32,
}

/// Decoded text payload ready for Quick Look display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPreview {
    pub content: String,
    pub encoding_used: String,
    pub truncated: bool,
    pub line_count: usize,
    pub is_binary_like: bool,
}

/// Single 16-byte formatted row in a hexadecimal preview dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexLine {
    pub offset: u64,
    pub hex: String,
    pub ascii: String,
}

/// Formatted hexadecimal dump bounded by `max_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexPreview {
    pub lines: Vec<HexLine>,
    pub total_bytes_previewed: usize,
    pub truncated: bool,
}

/// Coarse preview classification for routing UI renderers without touching archive payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PreviewKind {
    Image,
    Text,
    Hex,
    ExternalOnly,
}

/// In-memory preview payload produced by [`preview_archive_entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreviewContent {
    Image(DecodedImage),
    Text(TextPreview),
    Hex(HexPreview),
    ExternalOnly { extension: String, size: u64 },
}

impl PreviewContent {
    /// Returns the coarse [`PreviewKind`] corresponding to this preview payload.
    pub fn kind(&self) -> PreviewKind {
        match self {
            Self::Image(_) => PreviewKind::Image,
            Self::Text(_) => PreviewKind::Text,
            Self::Hex(_) => PreviewKind::Hex,
            Self::ExternalOnly { .. } => PreviewKind::ExternalOnly,
        }
    }
}

/// Returns `true` if `path` ends with a supported in-memory image extension
/// (`.jpg`, `.jpeg`, `.png`, `.webp`, `.gif`, `.bmp`, case-insensitive).
pub fn is_supported_image_ext(path: &str) -> bool {
    let Some(ext) = extract_extension(path) else {
        return false;
    };
    ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("webp")
        || ext.eq_ignore_ascii_case("gif")
        || ext.eq_ignore_ascii_case("bmp")
}

/// Returns `true` if `path` ends with a common plain-text, markup, config, or source-code
/// extension (case-insensitive).
pub fn is_likely_text_ext(path: &str) -> bool {
    let Some(ext) = extract_extension(path) else {
        return false;
    };
    LIKELY_TEXT_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

/// Classifies an archive entry into a [`PreviewKind`] without decompressing any bytes.
pub fn classify_preview_kind(entry: &ArchiveEntry, force_hex: bool) -> PreviewKind {
    if entry.is_dir || entry.is_symlink {
        return PreviewKind::ExternalOnly;
    }
    if force_hex {
        return PreviewKind::Hex;
    }
    if is_supported_image_ext(&entry.path) {
        return PreviewKind::Image;
    }
    if is_likely_text_ext(&entry.path) {
        return PreviewKind::Text;
    }
    PreviewKind::ExternalOnly
}

/// Collects sorted entry indices of all supported non-directory, non-symlink image entries
/// for continuous image viewer navigation.
pub fn list_image_entry_indices(entries: &[ArchiveEntry]) -> Vec<u32> {
    let mut indices: Vec<u32> = entries
        .iter()
        .filter(|entry| !entry.is_dir && !entry.is_symlink && is_supported_image_ext(&entry.path))
        .map(|entry| entry.index)
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

/// Decodes an image from raw bytes into RGBA8 with strict header-first image-bomb protection.
///
/// Dimensions are inspected from the file header via `ImageReader::into_dimensions()` **before**
/// allocating the pixel buffer, rejecting oversized dimensions or pixel counts with
/// [`SealBoxError::LimitExceeded`].
pub fn decode_image_from_bytes(bytes: &[u8], limits: &PreviewLimits) -> Result<DecodedImage> {
    let (dynamic, format, orig_w, orig_h) = decode_dynamic_image(bytes, limits)?;
    let rgba = dynamic.into_rgba8();
    let (width, height) = rgba.dimensions();

    Ok(DecodedImage {
        width,
        height,
        rgba8: rgba.into_raw(),
        format_name: format_display_name(format),
        original_width: orig_w,
        original_height: orig_h,
    })
}

/// Decodes an image from raw bytes with image-bomb defense and downscales it to fit inside
/// `max_width x max_height` while preserving aspect ratio (never upscaling).
///
/// Uses [`FilterType::Triangle`] for fast, crisp downscaling suitable for gallery grids
/// and Quick Look thumbnails.
pub fn decode_thumbnail_from_bytes(
    bytes: &[u8],
    max_width: u32,
    max_height: u32,
    limits: &PreviewLimits,
) -> Result<DecodedImage> {
    if max_width == 0 || max_height == 0 {
        return Err(SealBoxError::LimitExceeded(
            "thumbnail max_width and max_height must be greater than zero".into(),
        ));
    }

    let (dynamic, format, orig_w, orig_h) = decode_dynamic_image(bytes, limits)?;
    let resized = if orig_w > max_width || orig_h > max_height {
        dynamic.resize(max_width, max_height, FilterType::Triangle)
    } else {
        dynamic
    };
    let rgba = resized.into_rgba8();
    let (width, height) = rgba.dimensions();

    Ok(DecodedImage {
        width,
        height,
        rgba8: rgba.into_raw(),
        format_name: format_display_name(format),
        original_width: orig_w,
        original_height: orig_h,
    })
}

/// Decodes a bounded byte buffer into a [`TextPreview`], detecting binary-like payloads and
/// applying either auto-detection or an explicit [`CodepageId`] override.
pub fn preview_text_from_bytes(
    bytes: &[u8],
    codepage: CodepageId,
    truncated: bool,
) -> TextPreview {
    let is_binary_like = detect_binary_like(bytes);
    let effective_bytes = if truncated {
        trim_incomplete_utf8_tail(bytes)
    } else {
        bytes
    };

    let encoding_used = detect_encoding_label(effective_bytes, codepage);
    let content = decode_with_override(effective_bytes, codepage);
    let line_count = content.lines().count();

    TextPreview {
        content,
        encoding_used,
        truncated,
        line_count,
        is_binary_like,
    }
}

/// Formats up to `max_bytes` of `bytes` into clean 16-byte hexadecimal + printable ASCII rows
/// starting at `base_offset`.
pub fn preview_hex_from_bytes(bytes: &[u8], base_offset: u64, max_bytes: usize) -> HexPreview {
    let preview_len = bytes.len().min(max_bytes);
    let truncated = bytes.len() > max_bytes;
    let slice = &bytes[..preview_len];

    let line_count = preview_len.div_ceil(HEX_BYTES_PER_LINE);
    let mut lines = Vec::with_capacity(line_count);

    for (row_idx, chunk) in slice.chunks(HEX_BYTES_PER_LINE).enumerate() {
        let offset = base_offset.saturating_add((row_idx * HEX_BYTES_PER_LINE) as u64);

        let mut hex = String::with_capacity(chunk.len().saturating_mul(3));
        let mut ascii = String::with_capacity(chunk.len());

        for (col, &byte) in chunk.iter().enumerate() {
            if col > 0 {
                hex.push(' ');
            }
            hex.push(HEX_UPPER[(byte >> 4) as usize] as char);
            hex.push(HEX_UPPER[(byte & 0x0F) as usize] as char);

            if (0x20..=0x7E).contains(&byte) {
                ascii.push(byte as char);
            } else {
                ascii.push('.');
            }
        }

        lines.push(HexLine { offset, hex, ascii });
    }

    HexPreview {
        lines,
        total_bytes_previewed: preview_len,
        truncated,
    }
}

/// Extracts and decodes an archive entry strictly in memory using bounded limits.
///
/// Enforces `max_bytes` directly inside [`ArchiveEngine::extract_entry_to_mem`] so oversized
/// entries are rejected before buffering in RAM. Never logs or formats `password`.
#[allow(clippy::too_many_arguments)]
pub fn preview_archive_entry(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    password: Option<&str>,
    entry: &ArchiveEntry,
    codepage: CodepageId,
    force_hex: bool,
    limits: &PreviewLimits,
    cancel: &CancelToken,
) -> Result<PreviewContent> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    match classify_preview_kind(entry, force_hex) {
        PreviewKind::ExternalOnly => {
            let extension = if entry.is_dir {
                String::new()
            } else {
                extract_extension(&entry.path)
                    .map(|ext| ext.to_ascii_lowercase())
                    .unwrap_or_default()
            };
            Ok(PreviewContent::ExternalOnly {
                extension,
                size: entry.size,
            })
        }
        PreviewKind::Image => {
            if limits.max_image_compressed_bytes == 0 {
                return Err(SealBoxError::LimitExceeded(
                    "max_image_compressed_bytes is 0".into(),
                ));
            }
            if entry.size > limits.max_image_compressed_bytes {
                return Err(SealBoxError::LimitExceeded(format!(
                    "image entry size ({} bytes) exceeds limit ({} bytes)",
                    entry.size, limits.max_image_compressed_bytes
                )));
            }
            let bytes = engine.extract_entry_to_mem(
                source,
                password,
                entry.index,
                limits.max_image_compressed_bytes,
                cancel,
            )?;
            let decoded = decode_image_from_bytes(&bytes, limits)?;
            Ok(PreviewContent::Image(decoded))
        }
        PreviewKind::Text => {
            if limits.max_text_bytes == 0 {
                return Ok(PreviewContent::Text(preview_text_from_bytes(
                    &[],
                    codepage,
                    entry.size > 0,
                )));
            }
            let bytes = engine.extract_entry_to_mem(
                source,
                password,
                entry.index,
                limits.max_text_bytes,
                cancel,
            )?;
            let cap = usize::try_from(limits.max_text_bytes).unwrap_or(usize::MAX);
            let view = &bytes[..bytes.len().min(cap)];
            let truncated = bytes.len() > cap || entry.size > view.len() as u64;
            Ok(PreviewContent::Text(preview_text_from_bytes(
                view, codepage, truncated,
            )))
        }
        PreviewKind::Hex => {
            if limits.max_hex_bytes == 0 {
                return Ok(PreviewContent::Hex(HexPreview {
                    lines: Vec::new(),
                    total_bytes_previewed: 0,
                    truncated: entry.size > 0,
                }));
            }
            let max_bytes = limits.max_hex_bytes as u64;
            let bytes =
                engine.extract_entry_to_mem(source, password, entry.index, max_bytes, cancel)?;
            let mut hex = preview_hex_from_bytes(&bytes, 0, limits.max_hex_bytes);
            if entry.size > hex.total_bytes_previewed as u64 {
                hex.truncated = true;
            }
            Ok(PreviewContent::Hex(hex))
        }
    }
}

/// Core header-first image decoder shared by [`decode_image_from_bytes`] and
/// [`decode_thumbnail_from_bytes`].
fn decode_dynamic_image(
    bytes: &[u8],
    limits: &PreviewLimits,
) -> Result<(DynamicImage, ImageFormat, u32, u32)> {
    if (bytes.len() as u64) > limits.max_image_compressed_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "image payload size ({} bytes) exceeds limit ({} bytes)",
            bytes.len(),
            limits.max_image_compressed_bytes
        )));
    }

    let mut probe_reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(SealBoxError::Io)?;
    let format = probe_reader.format().ok_or_else(|| {
        SealBoxError::UnsupportedFormat("unrecognized or unsupported image format".into())
    })?;

    // Enforce strict dimension & allocation caps during header inspection so oversized headers
    // or metadata bombs fail immediately without unbounded RAM allocation.
    let mut probe_limits = ImageLimits::default();
    probe_limits.max_image_width = Some(limits.max_image_dimension);
    probe_limits.max_image_height = Some(limits.max_image_dimension);
    probe_limits.max_alloc = Some(MAX_IMAGE_PROBE_ALLOC_BYTES);
    probe_reader.limits(probe_limits);

    let (orig_w, orig_h) = probe_reader.into_dimensions().map_err(map_image_error)?;

    if orig_w == 0 || orig_h == 0 {
        return Err(SealBoxError::CorruptArchive(
            "image header declares zero width or height".into(),
        ));
    }

    let total_pixels = u64::from(orig_w).saturating_mul(u64::from(orig_h));
    if orig_w > limits.max_image_dimension
        || orig_h > limits.max_image_dimension
        || total_pixels > limits.max_decoded_pixels
    {
        return Err(SealBoxError::LimitExceeded(format!(
            "image dimensions {orig_w}x{orig_h} ({total_pixels} pixels) exceed preview limits \
             (max dimension {}, max pixels {})",
            limits.max_image_dimension, limits.max_decoded_pixels
        )));
    }

    // Defense-in-depth: apply strict dimension & allocation caps to the full decode pass as well.
    let mut decode_reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut decode_limits = ImageLimits::default();
    decode_limits.max_image_width = Some(limits.max_image_dimension);
    decode_limits.max_image_height = Some(limits.max_image_dimension);
    // Allow up to 8 bytes/pixel (e.g., 16-bit RGBA intermediate) plus scratch headroom.
    decode_limits.max_alloc = Some(
        limits
            .max_decoded_pixels
            .saturating_mul(8)
            .saturating_add(MIN_IMAGE_DECODER_SCRATCH_BYTES),
    );
    decode_reader.limits(decode_limits);

    let dynamic = decode_reader.decode().map_err(map_image_error)?;
    Ok((dynamic, format, orig_w, orig_h))
}

fn map_image_error(err: ImageError) -> SealBoxError {
    match err {
        ImageError::Limits(e) => SealBoxError::LimitExceeded(e.to_string()),
        ImageError::Unsupported(e) => SealBoxError::UnsupportedFormat(e.to_string()),
        ImageError::IoError(e) => SealBoxError::Io(e),
        ImageError::Decoding(e) => {
            SealBoxError::CorruptArchive(format!("image decode failed: {e}"))
        }
        ImageError::Parameter(e) => {
            SealBoxError::CorruptArchive(format!("invalid image parameters: {e}"))
        }
        ImageError::Encoding(e) => {
            SealBoxError::CorruptArchive(format!("image encoding error: {e}"))
        }
    }
}

fn format_display_name(format: ImageFormat) -> String {
    match format {
        ImageFormat::Jpeg => "JPEG".to_string(),
        ImageFormat::Png => "PNG".to_string(),
        ImageFormat::WebP => "WebP".to_string(),
        ImageFormat::Gif => "GIF".to_string(),
        ImageFormat::Bmp => "BMP".to_string(),
        other => format!("{other:?}"),
    }
}

/// Platform-independent extension extraction from archive paths using `/` or `\` separators.
///
/// Ignores directory segments, hidden dotfiles without a stem (e.g., `.png`), and trailing dots.
fn extract_extension(path: &str) -> Option<&str> {
    let file_name = path.rsplit(['/', '\\']).next()?;
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return None;
    }
    let (stem, ext) = file_name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext)
}

/// Heuristic binary detection for text preview payloads.
///
/// Never treats high bytes (`0x80..=0xFF`) as binary so legacy CJK/Cyrillic codepages
/// (GBK, Big5, Shift-JIS, EUC-KR, Windows-1251, CP866) are never falsely flagged.
fn detect_binary_like(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }

    let sample = &bytes[..bytes.len().min(BINARY_DETECT_SAMPLE_BYTES)];
    let mut ctrl_count = 0usize;

    for &b in sample {
        if b == 0x00 {
            return true;
        }
        if matches!(b, 0x01..=0x08 | 0x0E..=0x1A | 0x1C..=0x1F) {
            ctrl_count += 1;
        }
    }

    ctrl_count.saturating_mul(20) > sample.len()
}

/// If a truncated byte slice is valid UTF-8 except for a split trailing multi-byte sequence,
/// trims the incomplete 1..=3 tail bytes so UTF-8 auto-detection does not misclassify the file.
fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(err) => {
            if err.error_len().is_none() {
                &bytes[..err.valid_up_to()]
            } else {
                bytes
            }
        }
    }
}

fn detect_encoding_label(bytes: &[u8], codepage: CodepageId) -> String {
    if let Some(enc) = codepage.to_encoding_rs() {
        return enc.name().to_string();
    }

    if std::str::from_utf8(bytes).is_ok() {
        return "UTF-8".to_string();
    }

    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(bytes, true);
    let guessed = detector.guess(None, Utf8Detection::Allow);
    guessed.name().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;

    use image::{Rgba, RgbaImage};

    use crate::archive::{
        ArchiveSummary, CompressItem, CompressOptions, ExtractOptions, ProgressEvent,
    };

    fn make_entry(index: u32, path: &str, size: u64, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size: size,
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    fn encode_test_image(width: u32, height: u32, format: ImageFormat) -> Vec<u8> {
        let mut img = RgbaImage::new(width, height);
        for y in 0..height {
            for x in 0..width {
                let r = ((x * 37) % 256) as u8;
                let g = ((y * 53) % 256) as u8;
                let b = (((x + y) * 29) % 256) as u8;
                img.put_pixel(x, y, Rgba([r, g, b, 255]));
            }
        }
        let mut buf = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut buf), format)
            .expect("encode synthetic test image");
        buf
    }

    /// Builds a valid 33-byte PNG header (signature + IHDR chunk with valid CRC32)
    /// advertising huge dimensions without allocating any pixel buffer.
    fn build_png_ihdr_bomb(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(33);
        // 8-byte PNG signature
        out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR length (13 bytes)
        out.extend_from_slice(&13u32.to_be_bytes());
        // IHDR type + payload (17 bytes total covered by CRC32)
        let mut ihdr = Vec::with_capacity(17);
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(6); // color type: RGBA
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        let crc = crc32fast::hash(&ihdr);
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    #[derive(Clone, Copy)]
    enum CapBehavior {
        RejectOverflow,
        TruncatePrefix,
    }

    struct MockPreviewEngine {
        payloads: HashMap<u32, Vec<u8>>,
        cap_behavior: CapBehavior,
        recorded_calls: Mutex<Vec<(u32, u64)>>,
    }

    impl MockPreviewEngine {
        fn new(payloads: HashMap<u32, Vec<u8>>, cap_behavior: CapBehavior) -> Self {
            Self {
                payloads,
                cap_behavior,
                recorded_calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(u32, u64)> {
            self.recorded_calls.lock().unwrap().clone()
        }
    }

    impl ArchiveEngine for MockPreviewEngine {
        fn inspect(&self, _source: &ArchiveSource, _password: Option<&str>) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Ok(Vec::new())
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            _password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(true)
        }

        fn extract(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            _options: &ExtractOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Ok(())
        }

        fn compress(
            &self,
            _output_archive: &Path,
            _items: &[CompressItem],
            _options: &CompressOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Ok(())
        }

        fn extract_entry_to_mem(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            entry_index: u32,
            max_bytes: u64,
            cancel: &CancelToken,
        ) -> Result<Vec<u8>> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            self.recorded_calls
                .lock()
                .unwrap()
                .push((entry_index, max_bytes));

            let data = self
                .payloads
                .get(&entry_index)
                .ok_or_else(|| SealBoxError::NotFound(format!("entry {entry_index}")))?;

            if max_bytes > 0 && (data.len() as u64) > max_bytes {
                return match self.cap_behavior {
                    CapBehavior::RejectOverflow => Err(SealBoxError::LimitExceeded(format!(
                        "entry {entry_index} exceeded max_bytes ({max_bytes})"
                    ))),
                    CapBehavior::TruncatePrefix => Ok(data[..max_bytes as usize].to_vec()),
                };
            }

            Ok(data.clone())
        }
    }

    #[test]
    fn default_preview_limits_and_serde_roundtrip() {
        let limits = PreviewLimits::default();
        assert_eq!(limits.max_image_compressed_bytes, 32 * 1024 * 1024);
        assert_eq!(limits.max_image_dimension, 16_384);
        assert_eq!(limits.max_decoded_pixels, 64_000_000);
        assert_eq!(limits.max_text_bytes, 2 * 1024 * 1024);
        assert_eq!(limits.max_hex_bytes, 64 * 1024);

        let json = serde_json::to_string(&limits).expect("serialize PreviewLimits");
        let parsed: PreviewLimits = serde_json::from_str(&json).expect("deserialize PreviewLimits");
        assert_eq!(parsed, limits);

        // Partial JSON fills remaining fields from Default.
        let partial: PreviewLimits =
            serde_json::from_str(r#"{"max_image_dimension": 4096}"#).expect("partial deserialize");
        assert_eq!(partial.max_image_dimension, 4096);
        assert_eq!(partial.max_decoded_pixels, 64_000_000);
    }

    #[test]
    fn extension_classifiers_handle_case_separators_and_edge_cases() {
        for img_path in [
            "photo.jpg",
            "folder/IMG_001.JPEG",
            "nested\\sub\\cover.Png",
            "art.WEBP",
            "anim.gif",
            "bitmap.BmP",
        ] {
            assert!(
                is_supported_image_ext(img_path),
                "expected image extension match for {img_path}"
            );
        }

        for non_img in [
            "readme.txt",
            "vector.svg",
            "raw.tiff",
            ".png",
            "dir.jpg/readme",
            "dir.jpg\\readme",
            "trailing.",
            "dir/",
            "",
        ] {
            assert!(
                !is_supported_image_ext(non_img),
                "expected non-image for {non_img}"
            );
        }

        for txt_path in [
            "a.txt",
            "a.MD",
            "src/lib.rs",
            "engine/a.cpp",
            "engine/a.h",
            "engine/a.hpp",
            "engine/a.c",
            "tool.py",
            "web/app.js",
            "web/app.ts",
            "pkg.json",
            "Cargo.toml",
            "ci.yaml",
            "ci.yml",
            "manifest.xml",
            "index.html",
            "style.css",
            "data.csv",
            "config.ini",
            "app.cfg",
            "run.log",
            "build.sh",
            "build.ps1",
            "run.bat",
            "schema.sql",
            "Main.kt",
            "App.java",
            "main.go",
            "ui/window.slint",
        ] {
            assert!(
                is_likely_text_ext(txt_path),
                "expected likely text match for {txt_path}"
            );
        }

        for non_txt in [
            "photo.png",
            "movie.mp4",
            "book.pdf",
            "app.exe",
            "archive.7z",
            "blob.bin",
            "README",
            ".txt",
            "dir.txt/file",
        ] {
            assert!(
                !is_likely_text_ext(non_txt),
                "expected non-text for {non_txt}"
            );
        }
    }

    #[test]
    fn list_image_entry_indices_filters_and_sorts() {
        let mut symlink_img = make_entry(7, "gallery/link.jpg", 12, false);
        symlink_img.is_symlink = true;

        let entries = vec![
            make_entry(9, "gallery/page_03.WEBP", 1024, false),
            make_entry(2, "gallery/folder.png", 0, true),
            make_entry(4, "readme.txt", 256, false),
            make_entry(1, "gallery/page_01.jpg", 2048, false),
            symlink_img,
            make_entry(5, "gallery/page_02.PNG", 4096, false),
            make_entry(3, "archive.zip", 8192, false),
            make_entry(0, "cover.bmp", 512, false),
            make_entry(6, "clip.gif", 300, false),
        ];

        assert_eq!(list_image_entry_indices(&entries), vec![0, 1, 5, 6, 9]);
    }

    #[test]
    fn decode_image_from_bytes_supports_png_bmp_jpeg_gif_webp() {
        let limits = PreviewLimits::default();
        let cases = [
            (ImageFormat::Png, "PNG", true),
            (ImageFormat::Bmp, "BMP", true),
            (ImageFormat::Jpeg, "JPEG", false),
            (ImageFormat::Gif, "GIF", false),
            (ImageFormat::WebP, "WebP", true),
        ];

        for (format, expected_name, lossless) in cases {
            let encoded = encode_test_image(6, 4, format);
            let decoded = decode_image_from_bytes(&encoded, &limits)
                .unwrap_or_else(|e| panic!("failed decoding {expected_name}: {e}"));

            assert_eq!(decoded.width, 6, "width mismatch for {expected_name}");
            assert_eq!(decoded.height, 4, "height mismatch for {expected_name}");
            assert_eq!(decoded.original_width, 6);
            assert_eq!(decoded.original_height, 4);
            assert_eq!(decoded.format_name, expected_name);
            assert_eq!(decoded.rgba8.len(), 6 * 4 * 4);

            if lossless {
                // Pixel (1, 2): r = 37, g = 106, b = 87, a = 255
                let idx = (2 * 6 + 1) * 4;
                assert_eq!(
                    &decoded.rgba8[idx..idx + 4],
                    &[37, 106, 87, 255],
                    "pixel mismatch for lossless {expected_name}"
                );
            }
        }
    }

    #[test]
    fn decode_thumbnail_downscales_preserving_aspect_ratio_and_never_upscales() {
        let limits = PreviewLimits::default();

        // Landscape 40x20 -> fit inside 10x10 => 10x5
        let landscape = encode_test_image(40, 20, ImageFormat::Png);
        let thumb = decode_thumbnail_from_bytes(&landscape, 10, 10, &limits)
            .expect("decode landscape thumbnail");
        assert_eq!(thumb.width, 10);
        assert_eq!(thumb.height, 5);
        assert_eq!(thumb.original_width, 40);
        assert_eq!(thumb.original_height, 20);
        assert_eq!(thumb.rgba8.len(), 10 * 5 * 4);
        assert_eq!(thumb.format_name, "PNG");

        // Portrait 12x30 -> fit inside 10x10 => 4x10
        let portrait = encode_test_image(12, 30, ImageFormat::Png);
        let p_thumb = decode_thumbnail_from_bytes(&portrait, 10, 10, &limits)
            .expect("decode portrait thumbnail");
        assert_eq!(p_thumb.width, 4);
        assert_eq!(p_thumb.height, 10);
        assert_eq!(p_thumb.original_width, 12);
        assert_eq!(p_thumb.original_height, 30);

        // Smaller than box -> never upscaled
        let unchanged = decode_thumbnail_from_bytes(&landscape, 100, 100, &limits)
            .expect("decode non-upscaled thumbnail");
        assert_eq!(unchanged.width, 40);
        assert_eq!(unchanged.height, 20);
        assert_eq!(unchanged.original_width, 40);
        assert_eq!(unchanged.original_height, 20);

        // Zero target dimensions rejected
        let zero_err = decode_thumbnail_from_bytes(&landscape, 0, 10, &limits)
            .expect_err("zero max_width must fail");
        assert!(matches!(zero_err, SealBoxError::LimitExceeded(_)));
    }

    #[test]
    fn decode_image_rejects_dimension_pixel_size_and_header_bombs() {
        let png_32x16 = encode_test_image(32, 16, ImageFormat::Png);

        // 1. Dimension cap rejection
        let dim_limits = PreviewLimits {
            max_image_dimension: 16,
            ..PreviewLimits::default()
        };
        let err = decode_image_from_bytes(&png_32x16, &dim_limits)
            .expect_err("32x16 must exceed max_image_dimension=16");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // 2. Pixel count cap rejection (each dimension <= 100, but 32*16 = 512 > 400)
        let pixel_limits = PreviewLimits {
            max_image_dimension: 100,
            max_decoded_pixels: 400,
            ..PreviewLimits::default()
        };
        let err = decode_image_from_bytes(&png_32x16, &pixel_limits)
            .expect_err("512 pixels must exceed max_decoded_pixels=400");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // 3. Compressed payload byte limit rejection
        let size_limits = PreviewLimits {
            max_image_compressed_bytes: 8,
            ..PreviewLimits::default()
        };
        let err = decode_image_from_bytes(&png_32x16, &size_limits)
            .expect_err("payload larger than 8 bytes must fail");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // 4. Synthetic 33-byte PNG decompression-bomb header (20,000 x 20,000 = 400 MP)
        // Must fail immediately on header inspection under default limits without OOM!
        let bomb_header = build_png_ihdr_bomb(20_000, 20_000);
        let err = decode_image_from_bytes(&bomb_header, &PreviewLimits::default())
            .expect_err("20,000x20,000 PNG bomb header must be rejected");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // 5. Unrecognized payload returns UnsupportedFormat
        let bad = decode_image_from_bytes(b"definitely not an image", &PreviewLimits::default())
            .expect_err("garbage bytes must fail");
        assert!(matches!(bad, SealBoxError::UnsupportedFormat(_)));
    }

    #[test]
    fn preview_text_handles_utf8_gbk_binary_and_truncated_multibyte() {
        // UTF-8 auto detection
        let utf8 = preview_text_from_bytes(
            "第一行\nSecond line\r\nThird line\n".as_bytes(),
            CodepageId::Auto,
            false,
        );
        assert_eq!(utf8.encoding_used, "UTF-8");
        assert_eq!(utf8.line_count, 3);
        assert!(!utf8.truncated);
        assert!(!utf8.is_binary_like);
        assert!(utf8.content.contains("第一行"));

        // Explicit GBK/GB18030 decoding (CodepageId::Gbk uses the GB18030 superset codec)
        let gbk_source = "你好，SealBox 预览引擎！\n第二行日志";
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(gbk_source);
        let gbk = preview_text_from_bytes(&gbk_bytes, CodepageId::Gbk, false);
        assert_eq!(gbk.content, gbk_source);
        assert_eq!(gbk.encoding_used, "gb18030");
        assert_eq!(gbk.line_count, 2);
        assert!(!gbk.is_binary_like);

        // NUL-containing binary payload flagged as binary-like
        let bin = preview_text_from_bytes(
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00",
            CodepageId::Auto,
            false,
        );
        assert!(bin.is_binary_like);

        // Truncated UTF-8 ending mid-character trims cleanly and remains UTF-8
        let full = "你好世界";
        let cut_mid_char = &full.as_bytes()[..7]; // 6 bytes ("你好") + 1st byte of '世'
        let truncated_preview = preview_text_from_bytes(cut_mid_char, CodepageId::Auto, true);
        assert_eq!(truncated_preview.encoding_used, "UTF-8");
        assert_eq!(truncated_preview.content, "你好");
        assert!(truncated_preview.truncated);
        assert!(!truncated_preview.is_binary_like);
    }

    #[test]
    fn preview_hex_formats_16_byte_rows_offsets_and_truncation() {
        let sample = b"Hello, SealBox!\x00\x01\x7F\xFF!";
        let hex = preview_hex_from_bytes(sample, 0x100, 64);

        assert_eq!(hex.total_bytes_previewed, 20);
        assert!(!hex.truncated);
        assert_eq!(hex.lines.len(), 2);

        assert_eq!(hex.lines[0].offset, 0x100);
        assert_eq!(
            hex.lines[0].hex,
            "48 65 6C 6C 6F 2C 20 53 65 61 6C 42 6F 78 21 00"
        );
        assert_eq!(hex.lines[0].ascii, "Hello, SealBox!.");

        assert_eq!(hex.lines[1].offset, 0x110);
        assert_eq!(hex.lines[1].hex, "01 7F FF 21");
        assert_eq!(hex.lines[1].ascii, "...!");

        // Truncation at max_bytes
        let truncated = preview_hex_from_bytes(sample, 0, 16);
        assert_eq!(truncated.total_bytes_previewed, 16);
        assert!(truncated.truncated);
        assert_eq!(truncated.lines.len(), 1);

        // Empty slice
        let empty = preview_hex_from_bytes(&[], 0, 64);
        assert_eq!(empty.total_bytes_previewed, 0);
        assert!(!empty.truncated);
        assert!(empty.lines.is_empty());
    }

    #[test]
    fn preview_archive_entry_routes_kinds_enforces_caps_and_checks_cancel() {
        let png_bytes = encode_test_image(8, 6, ImageFormat::Png);
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("归档内文本预览\n第二行");
        let big_payload = vec![0xABu8; 1024];

        let mut payloads = HashMap::new();
        payloads.insert(0, png_bytes.clone());
        payloads.insert(1, gbk_bytes.to_vec());
        payloads.insert(2, big_payload.clone());
        payloads.insert(3, b"%PDF-1.7\n...".to_vec());

        let engine = MockPreviewEngine::new(payloads.clone(), CapBehavior::RejectOverflow);
        let source = ArchiveSource::Path("demo.7z".into());
        let limits = PreviewLimits {
            max_image_compressed_bytes: 4096,
            max_image_dimension: 256,
            max_decoded_pixels: 65_536,
            max_text_bytes: 512,
            max_hex_bytes: 32,
        };
        let cancel = CancelToken::new();

        // 1. Image entry decoded cleanly and capped via extract_entry_to_mem
        let img_entry = make_entry(0, "photos/sample.PNG", png_bytes.len() as u64, false);
        let content = preview_archive_entry(
            &engine,
            &source,
            None,
            &img_entry,
            CodepageId::Auto,
            false,
            &limits,
            &cancel,
        )
        .expect("preview image entry");
        assert_eq!(content.kind(), PreviewKind::Image);
        match content {
            PreviewContent::Image(img) => {
                assert_eq!(img.width, 8);
                assert_eq!(img.height, 6);
                assert_eq!(img.format_name, "PNG");
            }
            other => panic!("expected Image preview, got {other:?}"),
        }

        // 2. Text entry with GBK override
        let txt_entry = make_entry(1, "docs/notes.txt", gbk_bytes.len() as u64, false);
        let content = preview_archive_entry(
            &engine,
            &source,
            None,
            &txt_entry,
            CodepageId::Gbk,
            false,
            &limits,
            &cancel,
        )
        .expect("preview text entry");
        assert_eq!(content.kind(), PreviewKind::Text);
        match content {
            PreviewContent::Text(txt) => {
                assert_eq!(txt.content, "归档内文本预览\n第二行");
                assert_eq!(txt.encoding_used, "gb18030");
                assert!(!txt.truncated);
                assert!(!txt.is_binary_like);
            }
            other => panic!("expected Text preview, got {other:?}"),
        }

        // 3. ExternalOnly entry does NOT call extract_entry_to_mem
        let calls_before = engine.calls().len();
        let pdf_entry = make_entry(3, "manual/guide.PDF", 5_000_000, false);
        let content = preview_archive_entry(
            &engine,
            &source,
            None,
            &pdf_entry,
            CodepageId::Auto,
            false,
            &limits,
            &cancel,
        )
        .expect("preview external-only entry");
        assert_eq!(engine.calls().len(), calls_before);
        assert_eq!(
            content,
            PreviewContent::ExternalOnly {
                extension: "pdf".into(),
                size: 5_000_000,
            }
        );

        // 4. Directory entry never invokes extraction even with force_hex = true
        let dir_entry = make_entry(99, "photos/", 0, true);
        let content = preview_archive_entry(
            &engine,
            &source,
            None,
            &dir_entry,
            CodepageId::Auto,
            true,
            &limits,
            &cancel,
        )
        .expect("preview directory entry");
        assert_eq!(engine.calls().len(), calls_before);
        assert_eq!(content.kind(), PreviewKind::ExternalOnly);

        // 5. Oversized entry rejected at extract_entry_to_mem cap (RejectOverflow)
        let big_txt = make_entry(2, "logs/huge.log", big_payload.len() as u64, false);
        let err = preview_archive_entry(
            &engine,
            &source,
            None,
            &big_txt,
            CodepageId::Auto,
            false,
            &limits,
            &cancel,
        )
        .expect_err("oversized text entry must fail with LimitExceeded");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // Verify exact max_bytes passed to extract_entry_to_mem for each call
        assert_eq!(
            engine.calls(),
            vec![
                (0, limits.max_image_compressed_bytes),
                (1, limits.max_text_bytes),
                (2, limits.max_text_bytes),
            ]
        );

        // 6. Force-hex with a prefix-truncating engine preserves `truncated = true`
        let prefix_engine = MockPreviewEngine::new(payloads, CapBehavior::TruncatePrefix);
        let big_bin = make_entry(2, "data/blob.bin", big_payload.len() as u64, false);
        let content = preview_archive_entry(
            &prefix_engine,
            &source,
            None,
            &big_bin,
            CodepageId::Auto,
            true,
            &limits,
            &cancel,
        )
        .expect("force hex preview");
        assert_eq!(prefix_engine.calls(), vec![(2, limits.max_hex_bytes as u64)]);
        match content {
            PreviewContent::Hex(hex) => {
                assert_eq!(hex.total_bytes_previewed, 32);
                assert!(hex.truncated);
                assert_eq!(hex.lines.len(), 2);
                assert_eq!(hex.lines[0].offset, 0);
                assert_eq!(hex.lines[1].offset, 16);
            }
            other => panic!("expected Hex preview, got {other:?}"),
        }

        // 7. Cancelled token short-circuits before calling engine
        let cancelled = CancelToken::new();
        cancelled.cancel();
        let err = preview_archive_entry(
            &prefix_engine,
            &source,
            None,
            &img_entry,
            CodepageId::Auto,
            false,
            &limits,
            &cancelled,
        )
        .expect_err("cancelled preview must return Cancelled");
        assert!(matches!(err, SealBoxError::Cancelled));
        assert_eq!(prefix_engine.calls().len(), 1);
    }

    #[test]
    fn decode_image_caps_header_probe_alloc_without_breaking_large_valid_images() {
        // 1. Valid 1x1 PNG header followed by an oversized 5 MiB `tEXt` metadata chunk:
        //    stays well below `DEFAULT_MAX_IMAGE_COMPRESSED_BYTES` (32 MiB), yet exceeds
        //    `MAX_IMAGE_PROBE_ALLOC_BYTES` (4 MiB) and must fail during header probing.
        let mut metadata_bomb = build_png_ihdr_bomb(1, 1);
        let text_payload_len = (MAX_IMAGE_PROBE_ALLOC_BYTES as usize) + (1024 * 1024);
        let mut chunk_body = Vec::with_capacity(4 + 4 + text_payload_len);
        chunk_body.extend_from_slice(b"tEXt");
        chunk_body.extend_from_slice(b"key\0");
        chunk_body.resize(chunk_body.len() + text_payload_len, b'A');
        let data_len = (chunk_body.len() - 4) as u32;
        let crc = crc32fast::hash(&chunk_body);
        metadata_bomb.extend_from_slice(&data_len.to_be_bytes());
        metadata_bomb.extend_from_slice(&chunk_body);
        metadata_bomb.extend_from_slice(&crc.to_be_bytes());
        // Append valid IEND chunk.
        let iend_crc = crc32fast::hash(b"IEND");
        metadata_bomb.extend_from_slice(&0u32.to_be_bytes());
        metadata_bomb.extend_from_slice(b"IEND");
        metadata_bomb.extend_from_slice(&iend_crc.to_be_bytes());

        let err = decode_image_from_bytes(&metadata_bomb, &PreviewLimits::default())
            .expect_err("oversized PNG metadata chunk must fail during header probe");
        assert!(
            matches!(err, SealBoxError::LimitExceeded(_)),
            "expected LimitExceeded during header probe, got: {err:?}"
        );

        // 2. Valid 1200x1200 PNG whose decoded RGBA8 buffer (~5.76 MiB) exceeds
        //    `MAX_IMAGE_PROBE_ALLOC_BYTES` (4 MiB) must still probe and decode cleanly.
        let mut large_png = Vec::new();
        DynamicImage::ImageRgba8(RgbaImage::new(1200, 1200))
            .write_to(&mut Cursor::new(&mut large_png), ImageFormat::Png)
            .expect("encode 1200x1200 solid PNG");
        let decoded = decode_image_from_bytes(&large_png, &PreviewLimits::default())
            .expect("1200x1200 valid PNG must decode cleanly");
        assert_eq!(decoded.width, 1200);
        assert_eq!(decoded.height, 1200);
        assert_eq!(decoded.rgba8.len(), 1200 * 1200 * 4);
    }
}
