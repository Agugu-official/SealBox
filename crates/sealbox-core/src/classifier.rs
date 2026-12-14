//! High-Speed Archiving compressibility classifier.
//!
//! Identifies already-compressed media, archives, packages, and high-entropy binary data
//! so callers can route them to Store/Copy mode instead of wasting CPU cycles attempting
//! to recompress incompressible payloads.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::archive::CompressItem;

/// Bytes read from the start of a file for magic-signature detection.
const MAGIC_READ_LEN: usize = 64;

/// Bytes sampled from the start of an unknown-extension file for Shannon entropy estimation.
const ENTROPY_SAMPLE_LEN: usize = 4096;

/// Minimum byte count required before applying the entropy heuristic so tiny files are not
/// misclassified by small-sample noise.
const MIN_ENTROPY_SAMPLE_LEN: usize = 256;

/// Shannon entropy threshold (bits/byte) above which unknown data is treated as incompressible.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.85;

/// Shannon entropy threshold (bits/byte) below which unknown data is confidently compressible.
const LOW_ENTROPY_THRESHOLD: f64 = 6.50;

/// Classification outcome guiding whether an item should be compressed or stored verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Compressibility {
    /// Already compressed or high-entropy data; skip compression (Store/Copy).
    Incompressible,
    /// Structured, text, or uncompressed data that benefits from compression.
    Compressible,
    /// Could not be definitively classified; callers should keep standard compression enabled.
    Unknown,
}

/// Detailed compressibility decision for a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileClassification {
    pub compressibility: Compressibility,
    pub reason: &'static str,
    pub detected_kind: &'static str,
}

impl FileClassification {
    pub const fn new(
        compressibility: Compressibility,
        reason: &'static str,
        detected_kind: &'static str,
    ) -> Self {
        Self {
            compressibility,
            reason,
            detected_kind,
        }
    }

    const fn incompressible(reason: &'static str, detected_kind: &'static str) -> Self {
        Self::new(Compressibility::Incompressible, reason, detected_kind)
    }

    const fn compressible(reason: &'static str, detected_kind: &'static str) -> Self {
        Self::new(Compressibility::Compressible, reason, detected_kind)
    }

    const fn unknown(reason: &'static str, detected_kind: &'static str) -> Self {
        Self::new(Compressibility::Unknown, reason, detected_kind)
    }
}

/// Inspects a file header slice for known magic byte signatures.
///
/// Returns `Some(FileClassification)` when a signature matches with high confidence,
/// or `None` when the caller should fall back to extension and/or entropy heuristics.
pub fn classify_magic_bytes(header: &[u8]) -> Option<FileClassification> {
    if header.len() < 2 {
        return None;
    }

    // Images
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(FileClassification::incompressible(
            "magic: jpeg image",
            "jpeg",
        ));
    }
    if header.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(FileClassification::incompressible(
            "magic: png image",
            "png",
        ));
    }
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return Some(FileClassification::incompressible(
            "magic: gif image",
            "gif",
        ));
    }

    // RIFF container: distinguish compressed WEBP from uncompressed WAVE audio.
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        match &header[8..12] {
            b"WEBP" => {
                return Some(FileClassification::incompressible(
                    "magic: webp image",
                    "webp",
                ));
            }
            b"WAVE" => {
                return Some(FileClassification::compressible(
                    "magic: uncompressed wav audio",
                    "wav",
                ));
            }
            _ => {}
        }
    }

    // ISO Base Media File Format (MP4 / MOV / HEIC / AVIF / M4A): 4-byte BE box size + "ftyp".
    if header.len() >= 8
        && header[0] == 0
        && header[1] == 0
        && &header[4..8] == b"ftyp"
    {
        let kind = match header.get(8..12) {
            Some(b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1") => "heic",
            Some(b"avif" | b"avis") => "avif",
            Some(b"qt  ") => "mov",
            Some(b"M4A " | b"M4B " | b"M4P ") => "m4a",
            _ => "mp4",
        };
        return Some(FileClassification::incompressible(
            "magic: iso-bmff ftyp media",
            kind,
        ));
    }

    // Matroska / WebM (EBML header)
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let kind = if contains_subslice(header, b"webm") {
            "webm"
        } else {
            "mkv"
        };
        return Some(FileClassification::incompressible(
            "magic: ebml video container",
            kind,
        ));
    }

    // Audio: MP3 (ID3v2 tag or MPEG Layer III frame sync), OGG, FLAC
    if header.starts_with(b"ID3")
        && (header.len() < 4 || matches!(header[3], 2..=4))
        && (header.len() < 5 || header[4] == 0)
    {
        return Some(FileClassification::incompressible(
            "magic: mp3 id3 audio",
            "mp3",
        ));
    }
    if is_mp3_frame_sync(header) {
        return Some(FileClassification::incompressible(
            "magic: mp3 frame sync audio",
            "mp3",
        ));
    }
    if header.starts_with(b"OggS") {
        return Some(FileClassification::incompressible(
            "magic: ogg container",
            "ogg",
        ));
    }
    if header.starts_with(b"fLaC") {
        return Some(FileClassification::incompressible(
            "magic: flac audio",
            "flac",
        ));
    }

    // Archives & compressed streams
    if header.starts_with(&[b'P', b'K', 0x03, 0x04])
        || header.starts_with(&[b'P', b'K', 0x05, 0x06])
        || header.starts_with(&[b'P', b'K', 0x07, 0x08])
    {
        return Some(FileClassification::incompressible(
            "magic: zip archive/container",
            "zip",
        ));
    }
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(FileClassification::incompressible(
            "magic: 7z archive",
            "7z",
        ));
    }
    if header.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]) {
        return Some(FileClassification::incompressible(
            "magic: rar5 archive",
            "rar5",
        ));
    }
    if header.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00]) {
        return Some(FileClassification::incompressible(
            "magic: rar4 archive",
            "rar",
        ));
    }
    if header.starts_with(&[0x1F, 0x8B]) && (header.len() < 3 || header[2] == 0x08) {
        return Some(FileClassification::incompressible(
            "magic: gzip stream",
            "gzip",
        ));
    }
    if header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some(FileClassification::incompressible(
            "magic: zstd stream",
            "zstd",
        ));
    }
    if header.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some(FileClassification::incompressible(
            "magic: xz stream",
            "xz",
        ));
    }
    if header.starts_with(b"BZh") && (header.len() < 4 || matches!(header[3], b'1'..=b'9')) {
        return Some(FileClassification::incompressible(
            "magic: bzip2 stream",
            "bzip2",
        ));
    }
    if header.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        return Some(FileClassification::incompressible(
            "magic: lz4 frame",
            "lz4",
        ));
    }

    // Fonts & Documents
    if header.starts_with(b"wOF2") {
        return Some(FileClassification::incompressible(
            "magic: woff2 compressed font",
            "woff2",
        ));
    }
    if header.starts_with(b"wOFF") {
        return Some(FileClassification::incompressible(
            "magic: woff compressed font",
            "woff",
        ));
    }
    if header.starts_with(b"%PDF-") {
        return Some(FileClassification::incompressible(
            "magic: pdf document",
            "pdf",
        ));
    }

    None
}

/// Classifies a path purely by its file extension (case-insensitive).
pub fn classify_extension(path: &Path) -> FileClassification {
    let Some(raw_ext) = path.extension().and_then(|e| e.to_str()) else {
        return FileClassification::unknown("extension: missing", "unknown");
    };

    let ext = raw_ext.to_ascii_lowercase();
    match ext.as_str() {
        // Compressed images
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "webp" | "heic" | "heif" | "avif"
        | "jxl" | "jp2" | "j2k" => {
            FileClassification::incompressible("extension: compressed image", "image")
        }

        // Compressed video
        "mp4" | "m4v" | "mov" | "mkv" | "webm" | "avi" | "wmv" | "flv" | "f4v" | "mpeg" | "mpg"
        | "m2ts" | "3gp" | "3g2" | "vob" | "ogv" => {
            FileClassification::incompressible("extension: compressed video", "video")
        }

        // Compressed audio
        "mp3" | "aac" | "m4a" | "m4b" | "ogg" | "oga" | "opus" | "flac" | "wma" | "alac"
        | "ape" | "wv" | "mka" | "ac3" => {
            FileClassification::incompressible("extension: compressed audio", "audio")
        }

        // Compressed archives
        "zip" | "7z" | "rar" | "gz" | "gzip" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "zst"
        | "zstd" | "tzst" | "lz4" | "lz5" | "lzma" | "br" | "cab" | "arj" | "lzh" | "lha"
        | "ace" | "z" => {
            FileClassification::incompressible("extension: compressed archive", "archive")
        }

        // Compressed packages, installers & container images
        "apk" | "aab" | "ipa" | "jar" | "war" | "ear" | "xpi" | "crx" | "deb" | "rpm" | "dmg"
        | "pkg" | "msi" | "appimage" | "whl" | "nupkg" | "vsix" | "snap" | "flatpak"
        | "squashfs" => {
            FileClassification::incompressible("extension: compressed package", "package")
        }

        // Compressed documents, ebooks & web fonts
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "cbz" | "cbr" | "pdf"
        | "woff" | "woff2" => {
            FileClassification::incompressible("extension: compressed document/font", "document")
        }

        // Plain text, structured data, markup & configs
        "txt" | "md" | "markdown" | "rst" | "adoc" | "rtf" | "tex" | "log" | "csv" | "tsv"
        | "ini" | "cfg" | "conf" | "env" | "properties" | "toml" | "yaml" | "yml" | "json"
        | "jsonc" | "jsonl" | "ndjson" | "xml" | "xsd" | "xsl" | "html" | "htm" | "xhtml"
        | "css" | "scss" | "sass" | "less" | "svg" => {
            FileClassification::compressible("extension: text/markup/data", "text")
        }

        // Source code, build scripts & schemas
        "rs" | "c" | "h" | "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" | "cs" | "java" | "kt"
        | "kts" | "swift" | "go" | "py" | "pyi" | "rb" | "php" | "js" | "mjs" | "cjs" | "jsx"
        | "ts" | "mts" | "cts" | "tsx" | "lua" | "pl" | "pm" | "r" | "dart" | "zig" | "nim"
        | "v" | "scala" | "groovy" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd"
        | "cmake" | "mk" | "gradle" | "proto" | "thrift" | "graphql" | "gql" | "slint" | "asm"
        | "s" => FileClassification::compressible("extension: source code", "code"),

        // SQL & diffs
        "sql" | "ddl" | "dml" | "diff" | "patch" => {
            FileClassification::compressible("extension: sql/patch text", "sql")
        }

        // Uncompressed bitmap/raw images
        "bmp" | "dib" | "ppm" | "pgm" | "pbm" | "pnm" | "tga" | "tiff" | "tif" | "ico" | "raw"
        | "dng" | "cr2" | "nef" | "arw" => {
            FileClassification::compressible("extension: uncompressed/raw image", "raw-image")
        }

        // Uncompressed audio
        "wav" | "wave" | "pcm" | "aiff" | "aif" | "au" => {
            FileClassification::compressible("extension: uncompressed audio", "raw-audio")
        }

        // Uncompressed archive containers
        "tar" | "cpio" => {
            FileClassification::compressible("extension: uncompressed container", "tar")
        }

        _ => FileClassification::unknown("extension: unrecognized", "unknown"),
    }
}

/// Computes the Shannon entropy of `data` in bits per byte (`0.0..=8.0`).
///
/// Returns `0.0` for empty or uniform-byte slices.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }

    if entropy <= 0.0 { 0.0 } else { entropy }
}

/// Classifies an on-disk file for High-Speed Archiving without large allocations.
///
/// Pipeline:
/// 1. Reads up to the first 64 bytes and checks magic signatures (`classify_magic_bytes`).
/// 2. Falls back to extension classification (`classify_extension`).
/// 3. For unknown extensions with at least 256 bytes of content, samples up to 4 KiB
///    and checks Shannon entropy (> `7.85` bits/byte -> `Incompressible`).
/// 4. Gracefully degrades to extension classification if the path is unreadable or missing.
pub fn classify_file(path: &Path) -> FileClassification {
    let mut file = match crate::security::open_regular_file_read_nonblock(path) {
        Ok(f) => f,
        Err(_) => return classify_extension(path),
    };

    let mut magic_buf = [0u8; MAGIC_READ_LEN];
    let magic_len = match read_up_to(&mut file, &mut magic_buf) {
        Ok(n) => n,
        Err(_) => return classify_extension(path),
    };

    if let Some(magic_class) = classify_magic_bytes(&magic_buf[..magic_len]) {
        return magic_class;
    }

    let ext_class = classify_extension(path);
    if ext_class.compressibility != Compressibility::Unknown {
        return ext_class;
    }

    // If EOF was already reached within the first 64 bytes, entropy cannot exceed 6.0 bits/byte.
    if magic_len < MAGIC_READ_LEN {
        return FileClassification::unknown("fallback: tiny unknown file", "unknown");
    }

    let mut sample = [0u8; ENTROPY_SAMPLE_LEN];
    sample[..magic_len].copy_from_slice(&magic_buf[..magic_len]);
    let extra = read_up_to(&mut file, &mut sample[magic_len..]).unwrap_or(0);
    let total_read = magic_len + extra;

    if total_read < MIN_ENTROPY_SAMPLE_LEN {
        return FileClassification::unknown("fallback: small unknown file", "unknown");
    }

    let entropy = shannon_entropy(&sample[..total_read]);
    if entropy > HIGH_ENTROPY_THRESHOLD {
        FileClassification::incompressible(
            "entropy: high-entropy binary (>7.85 bits/byte)",
            "high-entropy",
        )
    } else if entropy < LOW_ENTROPY_THRESHOLD {
        FileClassification::compressible(
            "entropy: low-to-medium entropy data",
            "compressible-data",
        )
    } else {
        FileClassification::unknown("entropy: borderline binary sample", "unknown")
    }
}

/// Partitions `CompressItem` entries into `(compressible_items, store_only_items)` for
/// Bandizip-style High-Speed Archiving.
///
/// Directories and `Compressible` / `Unknown` files stay in `compressible_items`;
/// `Incompressible` files are routed to `store_only_items` so they can be written with
/// Store/Copy mode. Relative ordering within each partition is preserved.
pub fn partition_for_high_speed(
    items: &[CompressItem],
) -> (Vec<CompressItem>, Vec<CompressItem>) {
    let mut compressible = Vec::new();
    let mut store_only = Vec::new();

    for item in items {
        if item.is_dir {
            compressible.push(item.clone());
            continue;
        }

        let mut classification = classify_file(&item.source_path);
        if classification.compressibility == Compressibility::Unknown {
            classification = classify_extension(Path::new(&item.archive_path));
        }

        if classification.compressibility == Compressibility::Incompressible {
            store_only.push(item.clone());
        } else {
            compressible.push(item.clone());
        }
    }

    (compressible, store_only)
}

/// Checks for valid MPEG Audio Layer III (MP3) frame sync without colliding with UTF-16 LE BOM
/// (`0xFF 0xFE`) or `0xFF 0xFF` padding.
fn is_mp3_frame_sync(header: &[u8]) -> bool {
    if header.len() < 2 || header[0] != 0xFF {
        return false;
    }
    if !matches!(header[1], 0xFB | 0xFA | 0xF3 | 0xF2 | 0xE3 | 0xE2) {
        return false;
    }
    if header.len() >= 3 {
        let bitrate_idx = header[2] >> 4;
        let sample_rate_idx = (header[2] >> 2) & 0x03;
        if bitrate_idx == 0x0F || sample_rate_idx == 0x03 {
            return false;
        }
    }
    true
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if total > 0 {
                    return Ok(total);
                }
                return Err(err);
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sealbox_classifier_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            fs::write(&path, bytes).expect("write test fixture");
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Deterministic xorshift64* pseudo-random byte generator (no extra crate dependencies).
    /// Prefixes non-magic bytes so tests exercise the entropy path deterministically.
    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.max(1);
        for _ in 0..8 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
        }
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.push((val >> 56) as u8);
        }
        if out.len() >= 4 {
            out[0..4].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        }
        out
    }

    #[test]
    fn detects_all_supported_incompressible_magic_signatures() {
        let cases: &[(&str, &[u8], &str)] = &[
            ("jpeg", &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10], "jpeg"),
            (
                "png",
                &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
                "png",
            ),
            ("gif87a", b"GIF87a\x01\x00\x01\x00", "gif"),
            ("gif89a", b"GIF89a\x01\x00\x01\x00", "gif"),
            ("webp", b"RIFF\x24\x00\x00\x00WEBPVP8 ", "webp"),
            ("mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00", "mp4"),
            ("mov", b"\x00\x00\x00\x14ftypqt  \x00\x00\x00\x00", "mov"),
            ("heic", b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00", "heic"),
            ("mkv", &[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86], "mkv"),
            (
                "webm",
                b"\x1A\x45\xDF\xA3\x01\x00\x00\x00\x42\x82\x84webm",
                "webm",
            ),
            ("mp3_id3", b"ID3\x03\x00\x00\x00\x00\x00\x00", "mp3"),
            ("mp3_sync", &[0xFF, 0xFB, 0x90, 0x00], "mp3"),
            ("ogg", b"OggS\x00\x02\x00\x00", "ogg"),
            ("flac", b"fLaC\x00\x00\x00\x22", "flac"),
            ("zip", &[b'P', b'K', 0x03, 0x04, 0x14, 0x00], "zip"),
            ("zip_empty", &[b'P', b'K', 0x05, 0x06, 0x00, 0x00], "zip"),
            ("7z", &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04], "7z"),
            (
                "rar4",
                &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF],
                "rar",
            ),
            (
                "rar5",
                &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00],
                "rar5",
            ),
            ("gzip", &[0x1F, 0x8B, 0x08, 0x00, 0x00], "gzip"),
            ("zstd", &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00], "zstd"),
            ("xz", &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00], "xz"),
            ("bz2", b"BZh91AY&SY", "bzip2"),
            ("lz4", &[0x04, 0x22, 0x4D, 0x18, 0x64, 0x40], "lz4"),
            ("woff2", b"wOF2\x00\x01\x00\x00", "woff2"),
            ("pdf", b"%PDF-1.7\n%\xE2\xE3\xCF\xD3", "pdf"),
        ];

        for &(label, header, expected_kind) in cases {
            let class = classify_magic_bytes(header)
                .unwrap_or_else(|| panic!("expected magic match for {label}"));
            assert_eq!(
                class.compressibility,
                Compressibility::Incompressible,
                "failed compressibility for {label}"
            );
            assert_eq!(class.detected_kind, expected_kind, "wrong kind for {label}");
        }
    }

    #[test]
    fn magic_bytes_distinguish_wav_and_avoid_false_positives() {
        let wav = classify_magic_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt ")
            .expect("wav magic should match");
        assert_eq!(wav.compressibility, Compressibility::Compressible);
        assert_eq!(wav.detected_kind, "wav");

        // UTF-16 LE BOM must NOT be confused with an MP3 sync frame.
        assert_eq!(classify_magic_bytes(&[0xFF, 0xFE, b'H', 0x00]), None);
        // CSV starting with "ID3001" must NOT be confused with ID3v2.
        assert_eq!(classify_magic_bytes(b"ID3001,name,value\n"), None);
        // Plain text and empty slices return None.
        assert_eq!(classify_magic_bytes(b"hello world"), None);
        assert_eq!(classify_magic_bytes(b""), None);
        assert_eq!(classify_magic_bytes(&[0xFF]), None);
    }

    #[test]
    fn classifies_extensions_case_insensitively() {
        for path in [
            "photo.JPG",
            "clip.mp4",
            "track.FLAC",
            "bundle.7z",
            "app.apk",
            "report.docx",
            "font.woff2",
            "doc.PDF",
        ] {
            let class = classify_extension(Path::new(path));
            assert_eq!(
                class.compressibility,
                Compressibility::Incompressible,
                "expected incompressible for {path}"
            );
        }

        for path in [
            "notes.txt",
            "src/main.RS",
            "app.ts",
            "bitmap.BMP",
            "audio.wav",
            "sensor.raw",
            "backup.tar",
            "schema.SQL",
            "config.json",
        ] {
            let class = classify_extension(Path::new(path));
            assert_eq!(
                class.compressibility,
                Compressibility::Compressible,
                "expected compressible for {path}"
            );
        }

        for path in ["README", "blob.unknownext", "archive.dat"] {
            let class = classify_extension(Path::new(path));
            assert_eq!(
                class.compressibility,
                Compressibility::Unknown,
                "expected unknown for {path}"
            );
        }
    }

    #[test]
    fn shannon_entropy_handles_edge_cases_and_distributions() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0xAA; 1024]), 0.0);

        // Two equally frequent byte values => exactly 1.0 bit/byte.
        let half_and_half: Vec<u8> = (0..1024).map(|i| if i % 2 == 0 { 0 } else { 1 }).collect();
        let e_binary = shannon_entropy(&half_and_half);
        assert!((e_binary - 1.0).abs() < 1e-12, "got {e_binary}");

        // Uniform distribution over all 256 byte values => exactly 8.0 bits/byte.
        let uniform: Vec<u8> = (0..16).flat_map(|_| 0u8..=255u8).collect();
        let e_uniform = shannon_entropy(&uniform);
        assert!((e_uniform - 8.0).abs() < 1e-12, "got {e_uniform}");

        // Pseudo-random 4 KiB payload exceeds 7.85 bits/byte.
        let random = pseudo_random_bytes(4096, 0xDEAD_BEEF_CAFE_BABE);
        let e_random = shannon_entropy(&random);
        assert!(
            e_random > HIGH_ENTROPY_THRESHOLD,
            "expected > {HIGH_ENTROPY_THRESHOLD}, got {e_random}"
        );
    }

    #[test]
    fn classify_file_combines_magic_extension_and_entropy() {
        let dir = TestDir::new("classify_file");

        // 1. Magic bytes override a misleading extension (.txt containing a PNG header).
        let disguised_png = dir.write(
            "disguised.txt",
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00],
        );
        let class = classify_file(&disguised_png);
        assert_eq!(class.compressibility, Compressibility::Incompressible);
        assert_eq!(class.detected_kind, "png");

        // 2. Unknown extension with high-entropy 4 KiB payload => Incompressible via entropy.
        let random_blob = dir.write("cipher.bin", &pseudo_random_bytes(4096, 42));
        let class = classify_file(&random_blob);
        assert_eq!(class.compressibility, Compressibility::Incompressible);
        assert_eq!(class.detected_kind, "high-entropy");

        // 3. Unknown extension with repetitive 4 KiB payload => Compressible via entropy.
        let repetitive_blob = dir.write("zeros.bin", &[b'A'; 4096]);
        let class = classify_file(&repetitive_blob);
        assert_eq!(class.compressibility, Compressibility::Compressible);

        // 4. Tiny unknown file (< 64 bytes) does not trigger false high-entropy classification.
        let tiny = dir.write("tiny.xyz", b"short payload");
        assert_eq!(classify_file(&tiny).compressibility, Compressibility::Unknown);

        // 5. Empty file with known extension gracefully uses extension fallback.
        let empty_json = dir.write("empty.json", b"");
        assert_eq!(
            classify_file(&empty_json).compressibility,
            Compressibility::Compressible
        );

        // 6. Missing / unreadable path gracefully falls back to extension.
        let missing_mp4 = dir.0.join("does_not_exist.mp4");
        assert_eq!(
            classify_file(&missing_mp4).compressibility,
            Compressibility::Incompressible
        );
        let missing_unknown = dir.0.join("does_not_exist.xyz");
        assert_eq!(
            classify_file(&missing_unknown).compressibility,
            Compressibility::Unknown
        );
    }

    #[test]
    fn partition_for_high_speed_separates_compressible_and_store_only_items() {
        let dir = TestDir::new("partition");

        let folder = dir.0.join("assets");
        fs::create_dir_all(&folder).expect("create assets dir");

        let text_path = dir.write("assets/readme.md", b"# SealBox\nHello world!\n");
        let jpeg_path = dir.write("assets/photo.dat", &[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x16]);
        let random_path = dir.write("assets/encrypted.bin", &pseudo_random_bytes(4096, 999));
        let tiny_unknown = dir.write("assets/flag.custom", b"ok");
        let missing_zip = dir.0.join("assets/nested.zip");

        let items = vec![
            CompressItem {
                source_path: folder,
                archive_path: "assets".to_string(),
                size: 0,
                modified_unix_secs: 0,
                is_dir: true,
            },
            CompressItem {
                source_path: text_path,
                archive_path: "assets/readme.md".to_string(),
                size: 23,
                modified_unix_secs: 0,
                is_dir: false,
            },
            CompressItem {
                source_path: jpeg_path,
                archive_path: "assets/photo.dat".to_string(),
                size: 6,
                modified_unix_secs: 0,
                is_dir: false,
            },
            CompressItem {
                source_path: random_path,
                archive_path: "assets/encrypted.bin".to_string(),
                size: 4096,
                modified_unix_secs: 0,
                is_dir: false,
            },
            CompressItem {
                source_path: tiny_unknown,
                archive_path: "assets/flag.custom".to_string(),
                size: 2,
                modified_unix_secs: 0,
                is_dir: false,
            },
            CompressItem {
                source_path: missing_zip,
                archive_path: "assets/nested.zip".to_string(),
                size: 0,
                modified_unix_secs: 0,
                is_dir: false,
            },
        ];

        let (compressible, store_only) = partition_for_high_speed(&items);

        let comp_paths: Vec<&str> = compressible.iter().map(|i| i.archive_path.as_str()).collect();
        let store_paths: Vec<&str> = store_only.iter().map(|i| i.archive_path.as_str()).collect();

        assert_eq!(
            comp_paths,
            vec!["assets", "assets/readme.md", "assets/flag.custom"]
        );
        assert_eq!(
            store_paths,
            vec!["assets/photo.dat", "assets/encrypted.bin", "assets/nested.zip"]
        );
    }
}
