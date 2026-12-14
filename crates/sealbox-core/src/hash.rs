//! Streaming single-pass multi-algorithm file hasher and checksum manifest verifier.
//!
//! Computes multiple checksums and cryptographic digests (7-Zip / NanaZip set plus BLAKE3)
//! over a file in a single sequential 64 KiB streaming I/O pass with cooperative cancellation
//! and progress reporting, and generates/verifies GNU coreutils-compatible checksum manifests
//! (`.sha256`, `.md5`, `.b3sum`, etc.) with Zip-Slip / path-traversal protection.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use blake2::{Blake2b, Blake2b512, Digest as _, digest::consts::U32};
use serde::{Deserialize, Serialize};

use crate::archive::CancelToken;
use crate::security::{is_symlink_or_reparse, sanitize_archive_path};
use crate::{Result, SealBoxError};

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o0100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        // Covers x86, x86_64, riscv32, riscv64, s390x, loongarch64, mips/mips64, sparc/sparc64.
        0o0400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Streaming read buffer size (64 KiB) used by [`compute_file_hashes`].
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

type Blake2b256Hasher = Blake2b<U32>;

/// Supported checksum and cryptographic hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HashAlgorithm {
    /// IEEE 802.3 CRC-32 (8 lowercase hex characters).
    Crc32,
    /// CRC-64-XZ / reflected ECMA-182 polynomial `0xC96C_5795_D787_0F42` matching 7-Zip and XZ
    /// (16 lowercase hex characters).
    Crc64Ecma,
    /// MD5 (32 lowercase hex characters; legacy interoperability only).
    Md5,
    /// SHA-1 (40 lowercase hex characters; legacy interoperability only).
    Sha1,
    /// SHA-256 (64 lowercase hex characters).
    Sha256,
    /// SHA-512 (128 lowercase hex characters).
    Sha512,
    /// BLAKE2b-256 (64 lowercase hex characters).
    Blake2b256,
    /// BLAKE2b-512 (128 lowercase hex characters).
    Blake2b512,
    /// BLAKE3 (64 lowercase hex characters).
    Blake3,
}

const ALL_ALGORITHMS: [HashAlgorithm; 9] = [
    HashAlgorithm::Crc32,
    HashAlgorithm::Crc64Ecma,
    HashAlgorithm::Md5,
    HashAlgorithm::Sha1,
    HashAlgorithm::Sha256,
    HashAlgorithm::Sha512,
    HashAlgorithm::Blake2b256,
    HashAlgorithm::Blake2b512,
    HashAlgorithm::Blake3,
];

impl HashAlgorithm {
    /// Returns the canonical human-readable display name for this algorithm.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Crc64Ecma => "CRC64",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
            Self::Blake2b256 => "BLAKE2b-256",
            Self::Blake2b512 => "BLAKE2b-512",
            Self::Blake3 => "BLAKE3",
        }
    }

    /// Parses an algorithm name case-insensitively, accepting common CLI and tool aliases
    /// (e.g. `"crc32"`, `"crc64"`, `"crc64-ecma"`, `"crc64-xz"`, `"md5"`, `"sha-1"`, `"sha256"`,
    /// `"sha-512"`, `"blake2b-256"`, `"blake2b-512"`, `"blake2b"`, `"blake3"`, `"b3sum"`).
    pub fn from_name(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }

        let mut normalized = String::with_capacity(trimmed.len());
        let mut prev_sep = true;
        for ch in trimmed.chars() {
            if ch == '-' || ch == '_' {
                if prev_sep {
                    return None;
                }
                prev_sep = true;
            } else if ch.is_ascii_alphanumeric() {
                normalized.push(ch.to_ascii_lowercase());
                prev_sep = false;
            } else {
                return None;
            }
        }
        if prev_sep {
            return None;
        }

        match normalized.as_str() {
            "crc32" => Some(Self::Crc32),
            "crc64" | "crc64ecma" | "crc64ecma182" | "crc64xz" => Some(Self::Crc64Ecma),
            "md5" => Some(Self::Md5),
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            "blake2b256" | "b2b256" => Some(Self::Blake2b256),
            "blake2b512" | "blake2b" | "b2b512" | "b2sum" => Some(Self::Blake2b512),
            "blake3" | "b3" | "b3sum" => Some(Self::Blake3),
            _ => None,
        }
    }

    /// Returns a slice containing every supported [`HashAlgorithm`] in canonical order.
    pub fn all() -> &'static [Self] {
        &ALL_ALGORITHMS
    }

    /// Returns the expected lowercase hexadecimal digest length (in ASCII characters).
    pub const fn hex_len(&self) -> usize {
        match self {
            Self::Crc32 => 8,
            Self::Crc64Ecma => 16,
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 => 64,
            Self::Sha512 => 128,
            Self::Blake2b256 => 64,
            Self::Blake2b512 => 128,
            Self::Blake3 => 64,
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for HashAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::from_name(s).ok_or_else(|| format!("unknown hash algorithm: {s}"))
    }
}

// ============================================================================
// Pure-Rust CRC-64-XZ (Reflected ECMA-182, matching 7-Zip's XzCrc64.c)
// ============================================================================

/// Reflected ECMA-182 / XZ CRC-64 polynomial used by 7-Zip (`vendor/7zip/C/XzCrc64.c`).
const CRC64_XZ_POLY: u64 = 0xC96C_5795_D787_0F42;
const CRC64_XZ_INIT: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Precomputed slicing-by-8 lookup tables for reflected CRC-64-XZ.
const CRC64_XZ_TABLES: [[u64; 256]; 8] = {
    let mut tables = [[0u64; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0usize;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC64_XZ_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }

    let mut t = 1usize;
    while t < 8 {
        let mut idx = 0usize;
        while idx < 256 {
            let prev = tables[t - 1][idx];
            tables[t][idx] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            idx += 1;
        }
        t += 1;
    }

    tables
};

#[derive(Clone)]
struct Crc64XzHasher {
    state: u64,
}

impl Crc64XzHasher {
    const fn new() -> Self {
        Self {
            state: CRC64_XZ_INIT,
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        let chunks = data.chunks_exact(8);
        let remainder = chunks.remainder();

        for chunk in chunks {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]) ^ crc;
            crc = CRC64_XZ_TABLES[7][(word & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[6][((word >> 8) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[5][((word >> 16) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[4][((word >> 24) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[3][((word >> 32) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[2][((word >> 40) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[1][((word >> 48) & 0xFF) as usize]
                ^ CRC64_XZ_TABLES[0][((word >> 56) & 0xFF) as usize];
        }

        for &b in remainder {
            crc = CRC64_XZ_TABLES[0][((crc ^ u64::from(b)) & 0xFF) as usize] ^ (crc >> 8);
        }

        self.state = crc;
    }

    const fn finalize(self) -> u64 {
        self.state ^ CRC64_XZ_INIT
    }
}

// ============================================================================
// Single-Pass Streaming Multi-Algorithm Hasher
// ============================================================================

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

enum ActiveHasher {
    Crc32(crc32fast::Hasher),
    Crc64Ecma(Crc64XzHasher),
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(Box<sha2::Sha512>),
    Blake2b256(Box<Blake2b256Hasher>),
    Blake2b512(Box<Blake2b512>),
    Blake3(Box<blake3::Hasher>),
}

impl ActiveHasher {
    fn new(algo: HashAlgorithm) -> Self {
        match algo {
            HashAlgorithm::Crc32 => Self::Crc32(crc32fast::Hasher::new()),
            HashAlgorithm::Crc64Ecma => Self::Crc64Ecma(Crc64XzHasher::new()),
            HashAlgorithm::Md5 => Self::Md5(md5::Md5::new()),
            HashAlgorithm::Sha1 => Self::Sha1(sha1::Sha1::new()),
            HashAlgorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
            HashAlgorithm::Sha512 => Self::Sha512(Box::new(sha2::Sha512::new())),
            HashAlgorithm::Blake2b256 => Self::Blake2b256(Box::new(Blake2b256Hasher::new())),
            HashAlgorithm::Blake2b512 => Self::Blake2b512(Box::new(Blake2b512::new())),
            HashAlgorithm::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(data),
            Self::Crc64Ecma(h) => h.update(data),
            Self::Md5(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha512(h) => (**h).update(data),
            Self::Blake2b256(h) => (**h).update(data),
            Self::Blake2b512(h) => (**h).update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    fn finalize(self) -> String {
        match self {
            Self::Crc32(h) => format!("{:08x}", h.finalize()),
            Self::Crc64Ecma(h) => format!("{:016x}", h.finalize()),
            Self::Md5(h) => encode_hex_lower(&h.finalize()[..]),
            Self::Sha1(h) => encode_hex_lower(&h.finalize()[..]),
            Self::Sha256(h) => encode_hex_lower(&h.finalize()[..]),
            Self::Sha512(h) => encode_hex_lower(&(*h).finalize()[..]),
            Self::Blake2b256(h) => encode_hex_lower(&(*h).finalize()[..]),
            Self::Blake2b512(h) => encode_hex_lower(&(*h).finalize()[..]),
            Self::Blake3(h) => encode_hex_lower(h.finalize().as_bytes()),
        }
    }
}

/// Computed digest for a single [`HashAlgorithm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashDigest {
    pub algorithm: HashAlgorithm,
    /// Lowercase fixed-width hexadecimal representation of the digest.
    pub hex: String,
}

/// Aggregated result of hashing a byte slice or file across one or more algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashReport {
    pub path: Option<PathBuf>,
    pub bytes_hashed: u64,
    pub digests: Vec<HashDigest>,
}

impl FileHashReport {
    /// Looks up the computed hex digest for `algorithm`, if present in this report.
    pub fn digest(&self, algorithm: HashAlgorithm) -> Option<&str> {
        self.digests
            .iter()
            .find(|d| d.algorithm == algorithm)
            .map(|d| d.hex.as_str())
    }
}

/// Streaming single-pass multi-algorithm hasher.
///
/// Each incoming chunk is fanned out to every active algorithm in memory so callers never
/// need to re-read files or streams when computing multiple hashes simultaneously.
pub struct MultiHasher {
    hashers: Vec<(HashAlgorithm, ActiveHasher)>,
    bytes_hashed: u64,
}

impl MultiHasher {
    /// Creates a new `MultiHasher` for the requested algorithms.
    ///
    /// Duplicate algorithms in `algos` are deduplicated while preserving first-seen order.
    pub fn new(algos: &[HashAlgorithm]) -> Self {
        let mut hashers: Vec<(HashAlgorithm, ActiveHasher)> = Vec::with_capacity(algos.len());
        for &algo in algos {
            if !hashers.iter().any(|(existing, _)| *existing == algo) {
                hashers.push((algo, ActiveHasher::new(algo)));
            }
        }
        Self {
            hashers,
            bytes_hashed: 0,
        }
    }

    /// Feeds a chunk of bytes into all configured hashers.
    pub fn update(&mut self, data: &[u8]) {
        for (_, hasher) in &mut self.hashers {
            hasher.update(data);
        }
        self.bytes_hashed = self.bytes_hashed.saturating_add(data.len() as u64);
    }

    /// Returns the total number of bytes fed into this hasher so far.
    pub fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Consumes the hasher and returns all finalized digests in algorithm order.
    pub fn finalize(self) -> Vec<HashDigest> {
        self.hashers
            .into_iter()
            .map(|(algorithm, hasher)| HashDigest {
                algorithm,
                hex: hasher.finalize(),
            })
            .collect()
    }
}

impl fmt::Debug for MultiHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let algorithms: Vec<HashAlgorithm> = self.hashers.iter().map(|(a, _)| *a).collect();
        f.debug_struct("MultiHasher")
            .field("algorithms", &algorithms)
            .field("bytes_hashed", &self.bytes_hashed)
            .finish()
    }
}

/// Computes all requested hash digests for an in-memory byte slice in a single pass.
///
/// Duplicate algorithms in `algos` are deduplicated while preserving first-seen order.
pub fn compute_bytes_hashes(data: &[u8], algos: &[HashAlgorithm]) -> FileHashReport {
    let mut hasher = MultiHasher::new(algos);
    hasher.update(data);
    let bytes_hashed = hasher.bytes_hashed();
    FileHashReport {
        path: None,
        bytes_hashed,
        digests: hasher.finalize(),
    }
}

/// Computes all requested hash digests for a file on disk in a single streaming I/O pass.
///
/// Reads the file once in 64 KiB ([`STREAM_CHUNK_SIZE`]) chunks, updating every requested
/// algorithm per chunk. Rejects non-regular files (directories, FIFOs, devices, sockets) before
/// reading. Checks `cancel.is_cancelled()` before opening and between chunks, returning
/// `Err(SealBoxError::Cancelled)` promptly upon cancellation. Invokes
/// `on_progress(bytes_read, total_bytes)` after each chunk (and once with `(0, 0)` for empty
/// files).
///
/// Duplicate algorithms in `algos` are deduplicated while preserving first-seen order.
pub fn compute_file_hashes(
    path: &Path,
    algos: &[HashAlgorithm],
    cancel: &CancelToken,
    on_progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<FileHashReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let pre_meta = fs::metadata(path)?;
    if !pre_meta.is_file() {
        return Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("cannot hash non-regular file: {}", path.display()),
        )));
    }

    let file = crate::security::open_regular_file_read_nonblock(path)?;
    hash_opened_file(path, file, algos, cancel, on_progress, false)
}

fn compute_file_hashes_no_follow(
    path: &Path,
    algos: &[HashAlgorithm],
    cancel: &CancelToken,
    on_progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<FileHashReport> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let pre_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&pre_meta) {
        return Err(SealBoxError::UnsafePath(format!(
            "symlink or reparse point rejected: {}",
            path.display()
        )));
    }
    if !pre_meta.is_file() {
        return Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("cannot hash non-regular file: {}", path.display()),
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | crate::security::unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    hash_opened_file(path, file, algos, cancel, on_progress, true)
}

fn hash_opened_file(
    path: &Path,
    mut file: File,
    algos: &[HashAlgorithm],
    cancel: &CancelToken,
    on_progress: &(dyn Fn(u64, u64) + Send + Sync),
    reject_symlinks: bool,
) -> Result<FileHashReport> {
    let meta = file.metadata()?;
    if reject_symlinks && is_symlink_or_reparse(&meta) {
        return Err(SealBoxError::UnsafePath(format!(
            "symlink or reparse point rejected: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("cannot hash non-regular file: {}", path.display()),
        )));
    }

    let total_bytes = meta.len();
    let mut hasher = MultiHasher::new(algos);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut reported_any = false;

    loop {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(SealBoxError::Io(e)),
        };

        hasher.update(&buf[..n]);
        let completed = hasher.bytes_hashed();
        on_progress(completed, total_bytes.max(completed));
        reported_any = true;
    }

    if !reported_any {
        on_progress(0, total_bytes);
    }

    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let bytes_hashed = hasher.bytes_hashed();
    Ok(FileHashReport {
        path: Some(path.to_path_buf()),
        bytes_hashed,
        digests: hasher.finalize(),
    })
}

// ============================================================================
// Checksum Manifest Generation & Verification (GNU coreutils format)
// ============================================================================

/// A single parsed line from a GNU coreutils checksum manifest (`.sha256`, `.md5`, `.b3sum`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Expected lowercase hexadecimal digest.
    pub expected_hex: String,
    /// Relative path recorded in the manifest.
    pub relative_path: String,
    /// `true` when separated by `" *"` (binary mode), `false` when separated by `"  "` (text mode).
    pub binary_mode: bool,
}

/// Verification outcome for a single [`ManifestVerifyItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestVerifyStatus {
    /// File exists and its computed digest matches `expected_hex`.
    Ok,
    /// File exists, but its computed digest differs from `expected_hex`.
    Mismatch { actual_hex: String },
    /// Target file does not exist on disk.
    Missing,
    /// Verification failed due to an unsafe path (e.g. traversal attempt) or I/O error.
    Error(String),
}

/// Verification report for one entry in a checksum manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestVerifyItem {
    pub relative_path: String,
    pub expected_hex: String,
    pub status: ManifestVerifyStatus,
}

/// Parses a GNU coreutils checksum manifest (`.sha256`, `.md5`, `.b3sum`, etc.).
///
/// Supports both text mode (`<hex>  <path>`) and binary mode (`<hex> *<path>`),
/// strips an optional leading UTF-8 BOM, handles LF/CRLF line endings, normalizes
/// expected digests to lowercase hex, and ignores blank lines, `#` comment lines,
/// and malformed lines.
pub fn parse_manifest(content: &str) -> Vec<ManifestEntry> {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut entries = Vec::new();

    for line in content.lines() {
        let trimmed_start = line.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }

        let Some(space_idx) = line.find(' ') else {
            continue;
        };

        let hex_part = &line[..space_idx];
        if hex_part.len() < 8
            || hex_part.len() % 2 != 0
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }

        let rest = &line[space_idx..];
        let (binary_mode, path_part) = if let Some(path) = rest.strip_prefix(" *") {
            (true, path)
        } else if let Some(path) = rest.strip_prefix("  ") {
            (false, path)
        } else {
            continue;
        };

        if path_part.is_empty() {
            continue;
        }

        entries.push(ManifestEntry {
            expected_hex: hex_part.to_ascii_lowercase(),
            relative_path: path_part.to_string(),
            binary_mode,
        });
    }

    entries
}

/// Formats `(hex_digest, relative_path)` pairs into a GNU coreutils checksum manifest
/// (`<hex>  <relative_path>\n`, lowercase hex, `/` path separators).
///
/// Each tuple element is `(hex_digest, relative_path)`, matching the `<hex>  <path>`
/// column order of [`ManifestEntry`] and [`parse_manifest`].
pub fn format_manifest(entries: &[(String, String)]) -> String {
    let mut out = String::new();
    for (hex, relative_path) in entries {
        let normalized_path = relative_path.replace('\\', "/");
        out.push_str(&hex.trim().to_ascii_lowercase());
        out.push_str("  ");
        out.push_str(&normalized_path);
        out.push('\n');
    }
    out
}

/// Formats typed [`ManifestEntry`] records into a GNU coreutils checksum manifest,
/// preserving each entry's `binary_mode` marker (`" *"` vs `"  "`).
pub fn format_manifest_entries(entries: &[ManifestEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        let normalized_path = entry.relative_path.replace('\\', "/");
        out.push_str(&entry.expected_hex.trim().to_ascii_lowercase());
        if entry.binary_mode {
            out.push_str(" *");
        } else {
            out.push_str("  ");
        }
        out.push_str(&normalized_path);
        out.push('\n');
    }
    out
}

/// Verifies every entry in a checksum manifest against files rooted under `base_dir`.
///
/// # Security
/// Every manifest entry path is sanitized with [`crate::security::sanitize_archive_path`]
/// before touching the filesystem. Traversal attempts (`..`), absolute paths (`/etc/passwd`,
/// `C:\...`), UNC paths, and NUL-byte paths are rejected immediately with
/// [`ManifestVerifyStatus::Error`] without performing any filesystem I/O outside `base_dir`.
/// Each path component under `base_dir` is also inspected via [`fs::symlink_metadata`], rejecting
/// symlinks, Windows reparse points/junctions, and non-regular files before hashing.
///
/// Checks `cancel.is_cancelled()` before each file and during streaming reads, aborting
/// immediately with `Err(SealBoxError::Cancelled)` if cancelled.
pub fn verify_manifest(
    base_dir: &Path,
    content: &str,
    algo: HashAlgorithm,
    cancel: &CancelToken,
) -> Result<Vec<ManifestVerifyItem>> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    let entries = parse_manifest(content);
    let mut results = Vec::with_capacity(entries.len());

    for entry in entries {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let safe_rel = match sanitize_archive_path(&entry.relative_path) {
            Ok(rel) => rel,
            Err(err) => {
                results.push(ManifestVerifyItem {
                    relative_path: entry.relative_path,
                    expected_hex: entry.expected_hex,
                    status: ManifestVerifyStatus::Error(err.to_string()),
                });
                continue;
            }
        };

        let mut cur = base_dir.to_path_buf();
        let mut preflight_status: Option<ManifestVerifyStatus> = None;
        for comp in safe_rel.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        preflight_status = Some(ManifestVerifyStatus::Error(
                            SealBoxError::UnsafePath(format!(
                                "symlink or reparse point rejected: {}",
                                entry.relative_path
                            ))
                            .to_string(),
                        ));
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    preflight_status = Some(ManifestVerifyStatus::Missing);
                    break;
                }
                Err(err) => {
                    preflight_status = Some(ManifestVerifyStatus::Error(
                        SealBoxError::Io(err).to_string(),
                    ));
                    break;
                }
            }
        }

        let status = if let Some(early_status) = preflight_status {
            early_status
        } else {
            match compute_file_hashes_no_follow(&cur, &[algo], cancel, &|_, _| {}) {
                Ok(report) => {
                    let actual_hex = report
                        .digests
                        .into_iter()
                        .next()
                        .map(|d| d.hex)
                        .unwrap_or_default();
                    if actual_hex.eq_ignore_ascii_case(&entry.expected_hex) {
                        ManifestVerifyStatus::Ok
                    } else {
                        ManifestVerifyStatus::Mismatch { actual_hex }
                    }
                }
                Err(SealBoxError::Cancelled) => return Err(SealBoxError::Cancelled),
                Err(SealBoxError::Io(err)) if err.kind() == ErrorKind::NotFound => {
                    ManifestVerifyStatus::Missing
                }
                Err(err) => ManifestVerifyStatus::Error(err.to_string()),
            }
        };

        results.push(ManifestVerifyItem {
            relative_path: entry.relative_path,
            expected_hex: entry.expected_hex,
            status,
        });
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::security::SecureTempDir;

    fn hash_one(data: &[u8], algo: HashAlgorithm) -> String {
        let report = compute_bytes_hashes(data, &[algo]);
        assert_eq!(report.path, None);
        assert_eq!(report.bytes_hashed, data.len() as u64);
        assert_eq!(report.digests.len(), 1);
        assert_eq!(report.digests[0].algorithm, algo);
        assert_eq!(report.digests[0].hex.len(), algo.hex_len());
        report.digests[0].hex.clone()
    }

    #[test]
    fn official_vectors_empty() {
        let report = compute_bytes_hashes(b"", HashAlgorithm::all());
        assert_eq!(report.bytes_hashed, 0);
        assert_eq!(report.digests.len(), HashAlgorithm::all().len());

        assert_eq!(report.digest(HashAlgorithm::Crc32), Some("00000000"));
        assert_eq!(
            report.digest(HashAlgorithm::Crc64Ecma),
            Some("0000000000000000")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Md5),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha1),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha256),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha512),
            Some(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake2b256),
            Some("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake2b512),
            Some(
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
                 d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
            )
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake3),
            Some("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        );
    }

    #[test]
    fn official_vectors_abc() {
        assert_eq!(hash_one(b"abc", HashAlgorithm::Crc32), "352441c2");
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Crc64Ecma),
            "2cd8094a1a277627"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Md5),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Sha1),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Sha256),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Sha512),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Blake2b256),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Blake2b512),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hash_one(b"abc", HashAlgorithm::Blake3),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn official_vectors_123456789() {
        let data = b"123456789";
        let report = compute_bytes_hashes(data, HashAlgorithm::all());
        assert_eq!(report.bytes_hashed, 9);

        assert_eq!(report.digest(HashAlgorithm::Crc32), Some("cbf43926"));
        // Exact CRC-64-XZ / 7-Zip check value: 0x995DC9BBDF1939FA.
        assert_eq!(
            report.digest(HashAlgorithm::Crc64Ecma),
            Some("995dc9bbdf1939fa")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Md5),
            Some("25f9e794323b453885f5181f1b624d0b")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha1),
            Some("f7c3bc1d808e04732adf679965ccc34ca7ae3441")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha256),
            Some("15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Sha512),
            Some(
                "d9e6762dd1c8eaf6d61b3c6192fc408d4d6d5f1176d0c29169bc24e71c3f274a\
                 d27fcd5811b313d681f7e55ec02d73d499c95455b6b5bb503acf574fba8ffe85"
            )
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake2b256),
            Some("16e0bf1f85594a11e75030981c0b670370b3ad83a43f49ae58a2fd6f6513cde9")
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake2b512),
            Some(
                "f5ab8bafa6f2f72b431188ac38ae2de7bb618fb3d38b6cbf639defcdd5e10a86\
                 b22fccff571da37e42b23b80b657ee4d936478f582280a87d6dbb1da73f5c47d"
            )
        );
        assert_eq!(
            report.digest(HashAlgorithm::Blake3),
            Some("b7d65b48420d1033cb2595293263b6f72eabee20d55e699d0df1973b3c9deed1")
        );
    }

    #[test]
    fn crc64_slicing_by_8_matches_reference_byte_loop_and_chunking() {
        fn reference_crc64_xz(data: &[u8]) -> u64 {
            let mut crc = CRC64_XZ_INIT;
            for &b in data {
                crc ^= u64::from(b);
                for _ in 0..8 {
                    if (crc & 1) != 0 {
                        crc = (crc >> 1) ^ CRC64_XZ_POLY;
                    } else {
                        crc >>= 1;
                    }
                }
            }
            crc ^ CRC64_XZ_INIT
        }

        // Verify exact 7-Zip / XZ check value on "123456789".
        let mut check = Crc64XzHasher::new();
        check.update(b"123456789");
        assert_eq!(check.finalize(), 0x995D_C9BB_DF19_39FA);

        // Verify lengths around 8-byte slicing boundaries and arbitrary streaming splits.
        let payload: Vec<u8> = (0..4099).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        for len in [0usize, 1, 2, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 4099] {
            let slice = &payload[..len];
            let expected = reference_crc64_xz(slice);

            let mut single = Crc64XzHasher::new();
            single.update(slice);
            assert_eq!(
                single.finalize(),
                expected,
                "single-shot mismatch at len={len}"
            );

            let mut chunked = Crc64XzHasher::new();
            for chunk in slice.chunks(5) {
                chunked.update(chunk);
            }
            assert_eq!(
                chunked.finalize(),
                expected,
                "chunked mismatch at len={len}"
            );
        }
    }

    #[test]
    fn algorithm_name_roundtrip_aliases_and_dedup() {
        let all = HashAlgorithm::all();
        assert_eq!(all.len(), 9);

        for &algo in all {
            assert_eq!(HashAlgorithm::from_name(algo.name()), Some(algo));
            assert_eq!(algo.to_string().parse::<HashAlgorithm>().ok(), Some(algo));
        }

        assert_eq!(
            HashAlgorithm::from_name("crc-32"),
            Some(HashAlgorithm::Crc32)
        );
        assert_eq!(
            HashAlgorithm::from_name("CRC64-ECMA"),
            Some(HashAlgorithm::Crc64Ecma)
        );
        assert_eq!(
            HashAlgorithm::from_name("crc64_xz"),
            Some(HashAlgorithm::Crc64Ecma)
        );
        assert_eq!(HashAlgorithm::from_name("md-5"), Some(HashAlgorithm::Md5));
        assert_eq!(HashAlgorithm::from_name("sha1"), Some(HashAlgorithm::Sha1));
        assert_eq!(
            HashAlgorithm::from_name("SHA_256"),
            Some(HashAlgorithm::Sha256)
        );
        assert_eq!(
            HashAlgorithm::from_name("sha512"),
            Some(HashAlgorithm::Sha512)
        );
        assert_eq!(
            HashAlgorithm::from_name("blake2b256"),
            Some(HashAlgorithm::Blake2b256)
        );
        assert_eq!(
            HashAlgorithm::from_name("blake2b"),
            Some(HashAlgorithm::Blake2b512)
        );
        assert_eq!(
            HashAlgorithm::from_name("b2sum"),
            Some(HashAlgorithm::Blake2b512)
        );
        assert_eq!(
            HashAlgorithm::from_name("b3sum"),
            Some(HashAlgorithm::Blake3)
        );
        assert_eq!(
            HashAlgorithm::from_name("  blake-3  "),
            Some(HashAlgorithm::Blake3)
        );

        for invalid in [
            "", "   ", "unknown", "--md5", "sha256-", "sha--256", "sha 256",
        ] {
            assert_eq!(
                HashAlgorithm::from_name(invalid),
                None,
                "should reject {invalid:?}"
            );
        }

        // Duplicate algorithms are deduplicated while preserving first-seen order.
        let dedup_report = compute_bytes_hashes(
            b"abc",
            &[
                HashAlgorithm::Sha256,
                HashAlgorithm::Blake3,
                HashAlgorithm::Sha256,
                HashAlgorithm::Crc32,
                HashAlgorithm::Blake3,
            ],
        );
        let algos: Vec<HashAlgorithm> = dedup_report.digests.iter().map(|d| d.algorithm).collect();
        assert_eq!(
            algos,
            vec![
                HashAlgorithm::Sha256,
                HashAlgorithm::Blake3,
                HashAlgorithm::Crc32,
            ]
        );
    }

    #[test]
    fn streaming_file_hashes_single_pass_matches_bytes_and_reports_progress() {
        let dir = SecureTempDir::with_prefix("hash-stream").unwrap();
        let file_path = dir.path().join("payload.bin");

        // 200 KiB payload (> 3 chunks of 64 KiB) to exercise multi-chunk streaming.
        let payload: Vec<u8> = (0..(200 * 1024 + 137))
            .map(|i| ((i * 73 + 19) % 251) as u8)
            .collect();
        fs::write(&file_path, &payload).unwrap();

        let expected = compute_bytes_hashes(&payload, HashAlgorithm::all());
        let cancel = CancelToken::new();
        let progress_events = Mutex::new(Vec::<(u64, u64)>::new());

        let report =
            compute_file_hashes(&file_path, HashAlgorithm::all(), &cancel, &|done, total| {
                progress_events.lock().unwrap().push((done, total));
            })
            .unwrap();

        assert_eq!(report.path.as_deref(), Some(file_path.as_path()));
        assert_eq!(report.bytes_hashed, payload.len() as u64);
        assert_eq!(report.digests, expected.digests);

        let events = progress_events.lock().unwrap();
        assert!(
            events.len() >= 4,
            "expected >= 4 progress callbacks, got {}",
            events.len()
        );
        let mut prev_done = 0u64;
        for &(done, total) in events.iter() {
            assert!(done > prev_done);
            assert_eq!(total, payload.len() as u64);
            prev_done = done;
        }
        assert_eq!(
            events.last().copied(),
            Some((payload.len() as u64, payload.len() as u64))
        );
    }

    #[test]
    fn streaming_file_hashes_empty_file_and_error_cases() {
        let dir = SecureTempDir::with_prefix("hash-empty").unwrap();
        let empty_path = dir.path().join("empty.dat");
        fs::write(&empty_path, b"").unwrap();

        let cancel = CancelToken::new();
        let events = Mutex::new(Vec::<(u64, u64)>::new());
        let report = compute_file_hashes(&empty_path, HashAlgorithm::all(), &cancel, &|d, t| {
            events.lock().unwrap().push((d, t));
        })
        .unwrap();

        assert_eq!(report.bytes_hashed, 0);
        assert_eq!(
            report.digests,
            compute_bytes_hashes(b"", HashAlgorithm::all()).digests
        );
        assert_eq!(*events.lock().unwrap(), vec![(0, 0)]);

        // Missing file returns NotFound I/O error.
        let missing = dir.path().join("does-not-exist.bin");
        let err = compute_file_hashes(&missing, &[HashAlgorithm::Sha256], &cancel, &|_, _| {})
            .unwrap_err();
        assert!(
            matches!(err, SealBoxError::Io(ref io_err) if io_err.kind() == ErrorKind::NotFound)
        );

        // Directory cannot be hashed.
        let dir_err =
            compute_file_hashes(dir.path(), &[HashAlgorithm::Sha256], &cancel, &|_, _| {})
                .unwrap_err();
        assert!(matches!(dir_err, SealBoxError::Io(_)));
    }

    #[test]
    fn streaming_file_hashes_honors_cancellation() {
        let dir = SecureTempDir::with_prefix("hash-cancel").unwrap();
        let file_path = dir.path().join("large.bin");
        let payload = vec![0xA5u8; 256 * 1024];
        fs::write(&file_path, &payload).unwrap();

        // 1. Pre-cancelled token aborts before reading.
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let pre_calls = AtomicUsize::new(0);
        let err = compute_file_hashes(&file_path, HashAlgorithm::all(), &pre_cancel, &|_, _| {
            pre_calls.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap_err();
        assert!(matches!(err, SealBoxError::Cancelled));
        assert_eq!(pre_calls.load(Ordering::SeqCst), 0);

        // 2. Cancellation triggered during chunk 1 aborts before remaining chunks.
        let mid_cancel = CancelToken::new();
        let mid_calls = AtomicUsize::new(0);
        let cancel_handle = mid_cancel.clone();
        let err = compute_file_hashes(&file_path, HashAlgorithm::all(), &mid_cancel, &|_, _| {
            mid_calls.fetch_add(1, Ordering::SeqCst);
            cancel_handle.cancel();
        })
        .unwrap_err();
        assert!(matches!(err, SealBoxError::Cancelled));
        assert_eq!(mid_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn parse_and_format_manifest_roundtrip_and_comments() {
        let raw = concat!(
            "\u{FEFF}# SealBox SHA-256 checksums\r\n",
            "\r\n",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  docs/readme.txt\r\n",
            "  # indented comment\n",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 *bin/my app (1).bin\n",
            "not a valid line\n",
            "deadbeef single_space_is_not_gnu.txt\n",
            "12345678  \n",
        );

        let entries = parse_manifest(raw);
        assert_eq!(
            entries,
            vec![
                ManifestEntry {
                    expected_hex:
                        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                            .to_string(),
                    relative_path: "docs/readme.txt".to_string(),
                    binary_mode: false,
                },
                ManifestEntry {
                    expected_hex:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                            .to_string(),
                    relative_path: "bin/my app (1).bin".to_string(),
                    binary_mode: true,
                },
            ]
        );

        let formatted = format_manifest(&[
            (
                "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".to_string(),
                r"docs\readme.txt".to_string(),
            ),
            (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                "empty.dat".to_string(),
            ),
        ]);
        assert_eq!(
            formatted,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  docs/readme.txt\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.dat\n"
        );
        assert_eq!(parse_manifest(&formatted).len(), 2);
        assert_eq!(format_manifest(&[]), "");

        let formatted_entries = format_manifest_entries(&entries);
        assert_eq!(parse_manifest(&formatted_entries), entries);
    }

    #[test]
    fn verify_manifest_ok_mismatch_missing_and_traversal_rejection() {
        let outer = SecureTempDir::with_prefix("hash-manifest").unwrap();
        let base_dir = outer.path().join("release");
        fs::create_dir_all(base_dir.join("sub")).unwrap();

        // Legitimate files inside base_dir.
        fs::write(base_dir.join("ok.txt"), b"abc").unwrap();
        fs::write(base_dir.join("sub").join("nested.bin"), b"123456789").unwrap();
        fs::write(base_dir.join("tampered.txt"), b"tampered-content").unwrap();

        // Real file OUTSIDE base_dir whose hash IS known — traversal MUST still be rejected!
        let outside_secret = outer.path().join("outside_secret.txt");
        fs::write(&outside_secret, b"top-secret-outside").unwrap();

        let ok_sha256 = hash_one(b"abc", HashAlgorithm::Sha256);
        let nested_sha256 = hash_one(b"123456789", HashAlgorithm::Sha256);
        let tampered_actual = hash_one(b"tampered-content", HashAlgorithm::Sha256);
        let wrong_sha256 = hash_one(b"expected-original", HashAlgorithm::Sha256);
        let secret_sha256 = hash_one(b"top-secret-outside", HashAlgorithm::Sha256);

        let manifest = format!(
            "# Mixed verification manifest\n\
             {ok_sha256}  ok.txt\n\
             {} *./sub/nested.bin\n\
             {wrong_sha256}  tampered.txt\n\
             {ok_sha256}  missing.txt\n\
             {secret_sha256}  ../outside_secret.txt\n\
             {secret_sha256}  sub/../../outside_secret.txt\n\
             {secret_sha256}  ..\\outside_secret.txt\n\
             {secret_sha256}  /etc/passwd\n\
             {secret_sha256}  C:\\Windows\\win.ini\n",
            nested_sha256.to_ascii_uppercase()
        );

        let cancel = CancelToken::new();
        let items = verify_manifest(&base_dir, &manifest, HashAlgorithm::Sha256, &cancel).unwrap();
        assert_eq!(items.len(), 9);

        assert_eq!(items[0].relative_path, "ok.txt");
        assert_eq!(items[0].status, ManifestVerifyStatus::Ok);

        assert_eq!(items[1].relative_path, "./sub/nested.bin");
        assert_eq!(items[1].status, ManifestVerifyStatus::Ok);

        assert_eq!(items[2].relative_path, "tampered.txt");
        assert_eq!(
            items[2].status,
            ManifestVerifyStatus::Mismatch {
                actual_hex: tampered_actual,
            }
        );

        assert_eq!(items[3].relative_path, "missing.txt");
        assert_eq!(items[3].status, ManifestVerifyStatus::Missing);

        // Every traversal / absolute path must be rejected with Error (never Ok or Missing).
        for item in &items[4..] {
            match &item.status {
                ManifestVerifyStatus::Error(msg) => {
                    assert!(
                        msg.contains("unsafe archive entry path rejected"),
                        "unexpected error message for {}: {msg}",
                        item.relative_path
                    );
                }
                other => panic!(
                    "path traversal {} must be rejected with Error, got {:?}",
                    item.relative_path, other
                ),
            }
        }
    }

    #[test]
    fn verify_manifest_blake3_and_cancellation() {
        let dir = SecureTempDir::with_prefix("hash-b3").unwrap();
        fs::write(dir.path().join("hello.txt"), b"abc").unwrap();

        let digest = hash_one(b"abc", HashAlgorithm::Blake3);
        let manifest = format_manifest(&[(digest, "hello.txt".to_string())]);

        let cancel = CancelToken::new();
        let items = verify_manifest(dir.path(), &manifest, HashAlgorithm::Blake3, &cancel).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, ManifestVerifyStatus::Ok);

        // Pre-cancelled verification returns Cancelled.
        cancel.cancel();
        let err =
            verify_manifest(dir.path(), &manifest, HashAlgorithm::Blake3, &cancel).unwrap_err();
        assert!(matches!(err, SealBoxError::Cancelled));
    }

    #[test]
    fn serde_roundtrip_types() {
        let report = compute_bytes_hashes(b"abc", &[HashAlgorithm::Crc32, HashAlgorithm::Blake3]);
        let json = serde_json::to_string(&report).unwrap();
        let decoded: FileHashReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);

        let item = ManifestVerifyItem {
            relative_path: "a.bin".to_string(),
            expected_hex: "cbf43926".to_string(),
            status: ManifestVerifyStatus::Mismatch {
                actual_hex: "352441c2".to_string(),
            },
        };
        let item_json = serde_json::to_string(&item).unwrap();
        let item_decoded: ManifestVerifyItem = serde_json::from_str(&item_json).unwrap();
        assert_eq!(item_decoded, item);
    }

    #[cfg(unix)]
    #[test]
    fn compute_file_hashes_rejects_non_regular_unix_socket() {
        let dir = std::env::temp_dir().join(format!("sb-hash-sock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create short socket test dir");
        let sock_path = dir.join("h.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix socket");

        let cancel = CancelToken::new();
        let err = compute_file_hashes(&sock_path, &[HashAlgorithm::Sha256], &cancel, &|_, _| {})
            .unwrap_err();
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir_all(&dir);

        assert!(
            matches!(err, SealBoxError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput),
            "expected Io(InvalidInput) for unix socket, got: {err:?}"
        );
    }

    #[test]
    fn verify_manifest_rejects_file_symlinks_and_directory_symlink_junctions() {
        let outer = SecureTempDir::with_prefix("hash-symlink").unwrap();
        let base_dir = outer.path().join("release");
        fs::create_dir_all(&base_dir).unwrap();

        let outside_secret = outer.path().join("outside_secret.txt");
        fs::write(&outside_secret, b"secret-outside-base-dir").unwrap();
        let secret_sha256 = hash_one(b"secret-outside-base-dir", HashAlgorithm::Sha256);

        let cancel = CancelToken::new();

        // 1. Intermediate directory symlink / NTFS junction pointing to `outer`.
        let dir_link = base_dir.join("escape_dir");
        #[cfg(unix)]
        let dir_link_created = std::os::unix::fs::symlink(outer.path(), &dir_link).is_ok();
        #[cfg(windows)]
        let dir_link_created = std::os::windows::fs::symlink_dir(outer.path(), &dir_link).is_ok()
            || std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &dir_link.to_string_lossy(),
                    &outer.path().to_string_lossy(),
                ])
                .output()
                .is_ok_and(|out| out.status.success());

        assert!(
            dir_link_created,
            "test requires creating a directory symlink or NTFS junction"
        );

        let dir_manifest = format!("{secret_sha256}  escape_dir/outside_secret.txt\n");
        let dir_items =
            verify_manifest(&base_dir, &dir_manifest, HashAlgorithm::Sha256, &cancel).unwrap();
        assert_eq!(dir_items.len(), 1);
        match &dir_items[0].status {
            ManifestVerifyStatus::Error(msg) => {
                assert!(
                    msg.contains("symlink") || msg.contains("reparse"),
                    "expected symlink/reparse rejection, got: {msg}"
                );
            }
            other => panic!("directory symlink/junction must be rejected with Error, got: {other:?}"),
        }

        // 2. Direct file symlink + dangling symlink (always works on Unix; works on Windows Dev Mode).
        let file_link = base_dir.join("leak.txt");
        let dangling_link = base_dir.join("dangling.txt");
        #[cfg(unix)]
        let file_links_created = {
            std::os::unix::fs::symlink(&outside_secret, &file_link).unwrap();
            std::os::unix::fs::symlink(outer.path().join("nonexistent.txt"), &dangling_link)
                .unwrap();
            true
        };
        #[cfg(windows)]
        let file_links_created =
            std::os::windows::fs::symlink_file(&outside_secret, &file_link).is_ok()
                && std::os::windows::fs::symlink_file(
                    outer.path().join("nonexistent.txt"),
                    &dangling_link,
                )
                .is_ok();

        if file_links_created {
            let file_manifest = format!(
                "{secret_sha256}  leak.txt\n{secret_sha256}  dangling.txt\n"
            );
            let file_items =
                verify_manifest(&base_dir, &file_manifest, HashAlgorithm::Sha256, &cancel).unwrap();
            assert_eq!(file_items.len(), 2);
            for item in &file_items {
                assert!(
                    matches!(item.status, ManifestVerifyStatus::Error(_)),
                    "symlink {} must be rejected with Error, got {:?}",
                    item.relative_path,
                    item.status
                );
            }
        }

        // Clean up directory link/junction explicitly before SecureTempDir drop.
        let _ = fs::remove_file(&dir_link).or_else(|_| fs::remove_dir(&dir_link));
    }
}
