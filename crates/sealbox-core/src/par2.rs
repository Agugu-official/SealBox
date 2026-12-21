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


mod codec;
mod gf;
mod packet;
mod verify;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub use codec::create_par2_set;
pub use verify::{repair_par2_set, verify_par2_set};

/// Maximum number of recoverable input slices allowed by PAR2 2.0 (`phi(65535) = 32,768`).
pub const MAX_INPUT_SLICES: usize = 32_768;
/// Hard ceiling for PAR2 `slice_size` (256 MiB) to prevent OOM DoS from untrusted headers.
pub const MAX_SLICE_SIZE_BYTES: u64 = 256 * 1024 * 1024;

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
