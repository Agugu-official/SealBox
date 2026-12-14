//! Spec-compliant PAR2 (Parity Volume Set Specification 2.0) Reed-Solomon `GF(2^16)`
//! recovery engine in pure Rust.
//!
//! Compatible with MultiPar and `par2cmdline`:
//! - Galois Field `GF(2^16)` with primitive polynomial `0x1100B` (`x^16 + x^12 + x^3 + x + 1`),
//!   precomputed 65,536-entry log/antilog tables, and the 32,768 standard generator constants
//!   `2^n` where `n % 3 != 0 && n % 5 != 0 && n % 17 != 0 && n % 257 != 0`.
//! - Standard 64-byte PAR2 packet headers (`PAR2\0PKT`) and packet types (`Main`, `FileDesc`,
//!   `IFSC`, `RecvSlic`, `Creator`) with MD5 packet verification and Recovery Set ID matching.
//! - Vandermonde encoding parallelized via `rayon` and Gaussian elimination decoding over
//!   `GF(2^16)` with bounded-memory striping and atomic temp-file + rename repair.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use md5::{Digest, Md5};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::archive::CancelToken;
use crate::security::{
    is_symlink_or_reparse, open_exclusive_new_file_no_follow, open_regular_file_read_no_follow,
    sanitize_archive_path,
};
use crate::{Result, SealBoxError};

// ============================================================================
// Constants (PAR2 2.0 Specification)
// ============================================================================

/// Primitive polynomial for PAR2 `GF(2^16)`: `x^16 + x^12 + x^3 + x + 1` (`0x1100B`).
const GF16_PRIMITIVE_POLY: u32 = 0x1100B;
/// Multiplicative group order `2^16 - 1 = 3 * 5 * 17 * 257`.
const GF16_ORDER: usize = 65_535;
/// Table size (`65,536` entries) for precomputed log/antilog lookups.
const GF16_TABLE_LEN: usize = 65_536;
/// Maximum number of recoverable input slices allowed by PAR2 2.0 (`phi(65535) = 32,768`).
pub const MAX_INPUT_SLICES: usize = 32_768;

/// 64-byte PAR2 packet header size.
const PACKET_HEADER_LEN: usize = 64;
/// 8-byte PAR2 packet magic signature.
const PACKET_MAGIC: &[u8; 8] = b"PAR2\0PKT";

/// 16-byte PAR2 packet type identifiers.
const PACKET_TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
const PACKET_TYPE_FILE_DESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
const PACKET_TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
const PACKET_TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";
const PACKET_TYPE_CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

/// Creator string embedded in generated PAR2 Creator packets.
const CREATOR_STRING: &[u8] = b"SealBox PAR2 Engine";
/// Byte length hashed for `FileDesc::hash_16k`.
const HASH_16K_LEN: usize = 16 * 1024;
/// Fixed I/O buffer size used for streaming scans and checksums.
const IO_BUF_SIZE: usize = 64 * 1024;
/// Soft memory ceiling for in-memory Reed-Solomon slice buffers during create/repair.
const MAX_RS_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling for PAR2 `slice_size` (256 MiB) to prevent OOM DoS from untrusted headers.
pub const MAX_SLICE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
/// Hard ceiling for in-memory `GF(2^16)` inversion/elimination matrices (256 MiB).
const MAX_MATRIX_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Maximum attempts when allocating an exclusive random sibling staging file.
const MAX_TEMP_CREATE_ATTEMPTS: usize = 64;
/// Shared zero buffer used for streaming zero-padded slice checksums without allocating `slice_size`.
static ZERO_BUF: [u8; IO_BUF_SIZE] = [0u8; IO_BUF_SIZE];

// ============================================================================
// Public High-Level API Types
// ============================================================================

/// Controls how recovery slices are partitioned across `.volXX+YY.par2` volume files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Par2VolumeScheme {
    /// Writes all recovery slices into a single `.vol00+NN.par2` volume file.
    SingleVolume,
    /// Powers-of-two volume sizing (`1, 2, 4, 8, ...` blocks per volume; PAR2 default).
    #[default]
    ExponentialVolumes,
    /// Fixed number of recovery blocks per volume (clamped to at least 1).
    UniformVolumes { blocks_per_volume: u32 },
}

/// Configuration for creating a PAR2 2.0 recovery volume set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Par2CreateOptions {
    /// Target parity redundancy percentage, clamped to `1..=50`.
    pub redundancy_percent: u8,
    /// Optional explicit slice size in bytes (must be `> 0` and a multiple of `4`).
    /// When `None`, an appropriate 4-byte-aligned slice size is chosen automatically.
    pub slice_size: Option<u64>,
    /// Partitioning strategy for recovery volume files.
    pub volume_scheme: Par2VolumeScheme,
    /// Worker thread count (`0` = auto).
    pub threads: usize,
}

impl Default for Par2CreateOptions {
    fn default() -> Self {
        Self {
            redundancy_percent: 10,
            slice_size: None,
            volume_scheme: Par2VolumeScheme::ExponentialVolumes,
            threads: 0,
        }
    }
}

/// Summary report returned after creating a PAR2 recovery set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Par2CreateReport {
    pub index_path: PathBuf,
    pub volume_paths: Vec<PathBuf>,
    pub slice_size: u64,
    pub total_input_slices: usize,
    pub recovery_slices_created: usize,
    pub recovery_set_id_hex: String,
}

/// Integrity status of a single protected input file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Par2FileStatus {
    /// File exists, matches exact original length, and passes full MD5 verification.
    Intact,
    /// File exists on disk but has corrupted slice(s) or an unexpected length.
    Damaged {
        valid_slices: usize,
        total_slices: usize,
    },
    /// File does not exist on disk.
    Missing { total_slices: usize },
}

/// Summary report returned after verifying a PAR2 recovery set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Par2VerifyReport {
    pub recovery_set_id_hex: String,
    pub slice_size: u64,
    pub files: Vec<(String, Par2FileStatus)>,
    pub missing_slices: usize,
    pub available_recovery_slices: usize,
    pub repairable: bool,
    pub all_intact: bool,
}

/// Summary report returned after repairing damaged/missing files using PAR2 recovery slices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Par2RepairReport {
    pub repaired_files: Vec<String>,
    pub slices_reconstructed: usize,
    pub verified_after_repair: bool,
}

// ============================================================================
// GF(2^16) Galois Field Arithmetic & Matrix Solver
// ============================================================================

struct Gf16Tables {
    log: Box<[u16]>,
    antilog: Box<[u16]>,
    input_constants: Box<[u16]>,
}

static GF16_TABLES: OnceLock<Gf16Tables> = OnceLock::new();

#[inline]
fn gf16() -> &'static Gf16Tables {
    GF16_TABLES.get_or_init(Gf16Tables::init)
}

impl Gf16Tables {
    fn init() -> Self {
        let mut log = vec![0u16; GF16_TABLE_LEN];
        let mut antilog = vec![0u16; GF16_TABLE_LEN];

        let mut val: u32 = 1;
        for (i, slot) in antilog.iter_mut().enumerate().take(GF16_ORDER) {
            *slot = val as u16;
            log[val as usize] = i as u16;
            val <<= 1;
            if (val & 0x1_0000) != 0 {
                val ^= GF16_PRIMITIVE_POLY;
            }
        }
        debug_assert_eq!(val, 1, "0x1100B must generate full order-65535 group");
        // 2^65535 == 2^0 == 1 in GF(2^16)*; simplifies branchless modular reduction.
        antilog[GF16_ORDER] = 1;

        let mut constants = Vec::with_capacity(MAX_INPUT_SLICES);
        for (n, &entry) in antilog.iter().enumerate().take(GF16_ORDER).skip(1) {
            if n % 3 != 0 && n % 5 != 0 && n % 17 != 0 && n % 257 != 0 {
                constants.push(entry);
            }
        }
        debug_assert_eq!(constants.len(), MAX_INPUT_SLICES);

        Self {
            log: log.into_boxed_slice(),
            antilog: antilog.into_boxed_slice(),
            input_constants: constants.into_boxed_slice(),
        }
    }

    #[inline]
    fn mul(&self, a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            return 0;
        }
        let sum = u32::from(self.log[a as usize]) + u32::from(self.log[b as usize]);
        // Max sum is 65534 + 65534 = 131068 = 0x1FFFC; (sum & 0xFFFF) + (sum >> 16) <= 65535.
        let idx = (sum & 0xFFFF) + (sum >> 16);
        self.antilog[idx as usize]
    }

    #[inline]
    fn inv(&self, a: u16) -> u16 {
        assert!(a != 0, "cannot invert 0 in GF(2^16)");
        let idx = GF16_ORDER - usize::from(self.log[a as usize]);
        self.antilog[idx]
    }

    #[cfg(test)]
    #[inline]
    fn div(&self, a: u16, b: u16) -> u16 {
        assert!(b != 0, "cannot divide by 0 in GF(2^16)");
        if a == 0 {
            return 0;
        }
        let diff =
            GF16_ORDER + usize::from(self.log[a as usize]) - usize::from(self.log[b as usize]);
        let idx = if diff >= GF16_ORDER {
            diff - GF16_ORDER
        } else {
            diff
        };
        self.antilog[idx]
    }

    #[inline]
    fn pow(&self, base: u16, exp: u32) -> u16 {
        if exp == 0 {
            return 1;
        }
        if base == 0 {
            return 0;
        }
        let prod = (u64::from(self.log[base as usize]) * u64::from(exp)) % (GF16_ORDER as u64);
        self.antilog[prod as usize]
    }

    #[inline]
    fn input_constant(&self, slice_index: usize) -> u16 {
        self.input_constants[slice_index]
    }

    /// Accumulates `dst[p] ^= gf_mul(src[p], factor)` across little-endian 16-bit words.
    ///
    /// Uses L1-cache-resident 8-bit split multiplication tables (`mul_lo` / `mul_hi`) for
    /// slices >= 512 bytes, exploiting linearity of `GF(2^16)` multiplication:
    /// `factor * (lo ^ (hi << 8)) == (factor * lo) ^ (factor * (hi << 8))`.
    fn mul_add_slice(&self, dst: &mut [u8], src: &[u8], factor: u16) {
        debug_assert_eq!(dst.len(), src.len());
        debug_assert_eq!(dst.len() % 2, 0);

        if factor == 0 || dst.is_empty() {
            return;
        }
        if factor == 1 {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= s;
            }
            return;
        }

        if dst.len() < 512 {
            for (d, s) in dst.chunks_exact_mut(2).zip(src.chunks_exact(2)) {
                let word = u16::from_le_bytes([s[0], s[1]]);
                let prod = self.mul(word, factor);
                let [p0, p1] = prod.to_le_bytes();
                d[0] ^= p0;
                d[1] ^= p1;
            }
            return;
        }

        let mut mul_lo = [0u16; 256];
        let mut mul_hi = [0u16; 256];
        for x in 1u16..=255 {
            mul_lo[x as usize] = self.mul(x, factor);
            mul_hi[x as usize] = self.mul(x << 8, factor);
        }

        for (d, s) in dst.chunks_exact_mut(2).zip(src.chunks_exact(2)) {
            let prod = mul_lo[s[0] as usize] ^ mul_hi[s[1] as usize];
            let [p0, p1] = prod.to_le_bytes();
            d[0] ^= p0;
            d[1] ^= p1;
        }
    }
}

/// Attempts Gauss-Jordan inversion of the `k x k` matrix `A[r][c] = missing_constants[c]^exponents[r]`.
fn try_invert_gf16_matrix(
    gf: &Gf16Tables,
    missing_constants: &[u16],
    exponents: &[u32],
) -> Option<Vec<Vec<u16>>> {
    let k = missing_constants.len();
    debug_assert_eq!(k, exponents.len());
    if k == 0 {
        return Some(Vec::new());
    }

    let width = 2 * k;
    let mut aug = vec![vec![0u16; width]; k];
    for (r, &exp) in exponents.iter().enumerate() {
        for (c, &base) in missing_constants.iter().enumerate() {
            aug[r][c] = gf.pow(base, exp);
        }
        aug[r][k + r] = 1;
    }

    for col in 0..k {
        let piv = (col..k).find(|&r| aug[r][col] != 0)?;
        if piv != col {
            aug.swap(col, piv);
        }

        let inv_piv = gf.inv(aug[col][col]);
        if inv_piv != 1 {
            for val in &mut aug[col][col..width] {
                *val = gf.mul(*val, inv_piv);
            }
        }

        let pivot_row = aug[col][col..width].to_vec();
        for (r, row) in aug.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let factor = row[col];
            if factor == 0 {
                continue;
            }
            for (dst, &src) in row[col..width].iter_mut().zip(pivot_row.iter()) {
                *dst ^= gf.mul(factor, src);
            }
        }
    }

    let inv = aug.into_iter().map(|row| row[k..width].to_vec()).collect();
    Some(inv)
}

/// Selects `k` linearly independent recovery slices from `available_exponents` and returns
/// `(chosen_indices, inverse_matrix)` where `inverse_matrix * A == I` over `GF(2^16)`.
fn select_and_invert_recovery_matrix(
    gf: &Gf16Tables,
    missing_constants: &[u16],
    available_exponents: &[u32],
) -> Result<(Vec<usize>, Vec<Vec<u16>>)> {
    let k = missing_constants.len();
    let total_avail = available_exponents.len();
    if total_avail < k {
        return Err(SealBoxError::CorruptArchive(format!(
            "insufficient PAR2 recovery slices: need {k}, only {total_avail} available"
        )));
    }
    if k == 0 {
        return Ok((Vec::new(), Vec::new()));
    }

    let aug_bytes = k
        .checked_mul(k)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 recovery matrix dimensions overflow memory".into())
        })?;
    if aug_bytes > MAX_MATRIX_MEMORY_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 recovery matrix ({aug_bytes} bytes for {k} missing slices) exceeds memory budget ({MAX_MATRIX_MEMORY_BYTES} bytes)"
        )));
    }

    // Fast path: the first `k` recovery slices are almost always full rank (guaranteed for
    // consecutive exponents `0..k`).
    if let Some(inv) = try_invert_gf16_matrix(gf, missing_constants, &available_exponents[..k]) {
        return Ok(((0..k).collect(), inv));
    }

    if total_avail == k {
        return Err(SealBoxError::CorruptArchive(
            "PAR2 recovery matrix is singular for the available recovery slice exponents".into(),
        ));
    }

    let work_bytes = total_avail
        .checked_mul(k)
        .and_then(|v| v.checked_mul(2))
        .ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 elimination matrix dimensions overflow memory".into())
        })?;
    if work_bytes > MAX_MATRIX_MEMORY_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 elimination matrix ({work_bytes} bytes) exceeds memory budget ({MAX_MATRIX_MEMORY_BYTES} bytes)"
        )));
    }

    // General path for non-consecutive exponents with surplus recovery blocks: find `k`
    // linearly independent rows via forward elimination across all available recovery slices.
    let mut work: Vec<Vec<u16>> = available_exponents
        .iter()
        .map(|&exp| {
            missing_constants
                .iter()
                .map(|&base| gf.pow(base, exp))
                .collect()
        })
        .collect();
    let mut orig_indices: Vec<usize> = (0..total_avail).collect();

    for col in 0..k {
        let Some(piv) = (col..total_avail).find(|&r| work[r][col] != 0) else {
            return Err(SealBoxError::CorruptArchive(
                "PAR2 recovery matrix is rank-deficient; insufficient independent recovery slices"
                    .into(),
            ));
        };
        if piv != col {
            work.swap(col, piv);
            orig_indices.swap(col, piv);
        }

        let inv_piv = gf.inv(work[col][col]);
        let piv_tail: Vec<u16> = work[col][col..k]
            .iter()
            .map(|&v| gf.mul(v, inv_piv))
            .collect();
        for row in &mut work[(col + 1)..total_avail] {
            let factor = row[col];
            if factor == 0 {
                continue;
            }
            for (dst, &src) in row[col..k].iter_mut().zip(piv_tail.iter()) {
                *dst ^= gf.mul(factor, src);
            }
        }
    }

    let chosen_indices = orig_indices[..k].to_vec();
    let chosen_exps: Vec<u32> = chosen_indices
        .iter()
        .map(|&idx| available_exponents[idx])
        .collect();
    let inv = try_invert_gf16_matrix(gf, missing_constants, &chosen_exps).ok_or_else(|| {
        SealBoxError::CorruptArchive(
            "selected PAR2 recovery submatrix unexpectedly failed inversion".into(),
        )
    })?;

    Ok((chosen_indices, inv))
}

// ============================================================================
// Internal PAR2 Packet & Set Structures
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct MainPacketData {
    slice_size: u64,
    recoverable_file_ids: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileDescData {
    file_id: [u8; 16],
    hash_full: [u8; 16],
    hash_16k: [u8; 16],
    file_len: u64,
    filename: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SliceChecksum {
    md5: [u8; 16],
    crc32: u32,
}

#[derive(Debug, Clone)]
struct RecoverySliceLoc {
    exponent: u32,
    path: PathBuf,
    data_offset: u64,
    data_len: u64,
}

#[derive(Debug)]
struct LoadedPar2Set {
    recovery_set_id_hex: String,
    base_dir: PathBuf,
    main: MainPacketData,
    file_descs: HashMap<[u8; 16], FileDescData>,
    sanitized_rel_paths: HashMap<[u8; 16], PathBuf>,
    ifsc_map: HashMap<[u8; 16], Vec<SliceChecksum>>,
    recovery_slices: Vec<RecoverySliceLoc>,
}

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

struct InputFileRecord {
    source_path: PathBuf,
    desc: FileDescData,
    ifsc: Vec<SliceChecksum>,
    num_slices: usize,
}

// ============================================================================
// Public High-Level API Functions
// ============================================================================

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

fn load_par2_set(par2_index_path: &Path, cancel: &CancelToken) -> Result<LoadedPar2Set> {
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

fn build_packet(recovery_set_id: &[u8; 16], pkt_type: &[u8; 16], body: &[u8]) -> Vec<u8> {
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

fn write_recv_slic_packet(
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

fn encode_main_body(slice_size: u64, sorted_file_ids: &[[u8; 16]]) -> Result<Vec<u8>> {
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

fn validate_slice_size_limit(slice_size: u64) -> Result<()> {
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

fn parse_main_body(body: &[u8]) -> Result<MainPacketData> {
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

fn compute_file_id(hash_16k: &[u8; 16], file_len: u64, unpadded_name: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(hash_16k);
    hasher.update(file_len.to_le_bytes());
    hasher.update(unpadded_name);
    finalize_md5(hasher)
}

fn encode_file_desc_body(desc: &FileDescData) -> Vec<u8> {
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

fn parse_file_desc_body(body: &[u8]) -> Option<FileDescData> {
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

fn encode_ifsc_body(file_id: &[u8; 16], checksums: &[SliceChecksum]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + checksums.len() * 20);
    body.extend_from_slice(file_id);
    for entry in checksums {
        body.extend_from_slice(&entry.md5);
        body.extend_from_slice(&entry.crc32.to_le_bytes());
    }
    body
}

fn parse_ifsc_body(body: &[u8]) -> Result<Option<([u8; 16], Vec<SliceChecksum>)>> {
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

fn pad_to_4_bytes(bytes: &[u8]) -> Vec<u8> {
    let padded_len = (bytes.len() + 3) & !3;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(bytes);
    out.resize(padded_len, 0);
    out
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

fn build_volume_path(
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

fn path_to_forward_slash(path: &Path) -> String {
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
fn check_cancelled(cancel: &CancelToken) -> Result<()> {
    if cancel.is_cancelled() {
        Err(SealBoxError::Cancelled)
    } else {
        Ok(())
    }
}

fn resolve_threads(requested: usize) -> usize {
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

fn parent_dir_or_dot(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[inline]
fn finalize_md5(hasher: Md5) -> [u8; 16] {
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

#[inline]
fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    finalize_md5(hasher)
}

fn compute_file_md5(path: &Path, cancel: &CancelToken) -> Result<[u8; 16]> {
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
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

fn copy_slice_range_zero_padded(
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

fn reject_if_symlink_target(target: &Path) -> Result<()> {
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
fn ensure_no_symlink_under_base(base_dir: &Path, rel_path: &Path) -> Result<PathBuf> {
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

fn build_temp_sibling_path(target: &Path) -> PathBuf {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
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
        "failed to allocate unique PAR2 staging temporary file",
    )))
}

fn write_file_atomic<F>(target: &Path, writer_fn: F) -> Result<()>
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

struct TempFileCleanupGuard {
    paths: Vec<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn register(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn disarm(&mut self, path: &Path) {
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

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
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
}
