//! Reproducible, statistically honest offline benchmark harness for SealBox core workloads.
//!
//! Strictly follows the four benchmark rules in `docs/ARCHITECTURE.md`:
//! 1. **Comparable conditions locked**: Records OS, arch, build flavor (`full`/`foss`), build
//!    profile, optional commit SHA, OS page-cache disclosure, locked thread count, deterministic
//!    corpus size/seed, warmup/measured round counts, and interleaved execution order.
//! 2. **Warmup & anomalies fully retained**: Separates `warmup_samples` and `measured_samples`
//!    without dropping cold-start jitter, errors, or cancellations; explicitly distinguishes
//!    `fast_fail_only` vs `valid_match` password-probe cases (fast failure != speed improvement).
//! 3. **Honest pooled statistics**: Computes nearest-rank percentiles (`min`, `median`, `p95`,
//!    `p99`, `max`), pooled `total_wall_ms`, and pooled rates (`throughput_mib_per_sec` /
//!    `ops_per_sec`) over steady-state successful samples only — never averaging per-round
//!    percentiles and strictly separating per-operation latency from end-to-end wall clock as well
//!    as attempts/sec from effective MiB/s.
//! 4. **Explicit gaps & zero fabrication**: Zero successful samples yield `None` (rendered as
//!    `"unavailable"` in Markdown) rather than fabricated zeros; missing/unknown conditions are
//!    disclosed directly in `BenchReport.notes`.

use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::archive::{
    ArchiveFormat, CancelToken, CompressItem, CompressOptions, CompressionMethod, ConflictPolicy,
    ExtractOptions, ProgressEvent, collect_compress_items,
};
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::hash::{HashAlgorithm, compute_file_hashes};
use crate::password::SecretPassword;
use crate::prober::{ProbeCandidate, probe_passwords_parallel};
use crate::security::{SecureTempDir, reject_if_symlink_or_reparse, sanitize_for_terminal};
use crate::{Result, SealBoxError};

/// Fixed PRNG seed for [`generate_synthetic_corpus`] so benchmark inputs are 100% reproducible
/// offline across runs and platforms with zero committed fixture blobs.
pub const SYNTHETIC_CORPUS_SEED: u64 = 0x5EA1_B077_2026_0001;

/// Default synthetic corpus size for quick local benchmark runs (2 MiB).
pub const DEFAULT_SAMPLE_BYTES: u64 = 2 * 1024 * 1024;

/// Default number of warmup rounds retained separately before steady-state measurement.
pub const DEFAULT_WARMUP_ROUNDS: usize = 1;

/// Default number of steady-state measured rounds.
pub const DEFAULT_MEASURED_ROUNDS: usize = 3;

/// Default thread setting (`0` resolves to `std::thread::available_parallelism()` and locks it).
pub const DEFAULT_BENCH_THREADS: u32 = 0;

/// Default number of deterministic password candidates evaluated per password-probe round.
pub const DEFAULT_PROBE_CANDIDATES: usize = 16;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;
const WRITE_BUF_CAPACITY: usize = 64 * 1024;
const PROBE_FIXTURE_BYTES: usize = 4 * 1024;
const BENCH_ENCRYPTED_PASSWORD: &str = "SealBox#Bench2026!Target";
const BENCH_SANITY_WRONG_PASSWORD: &str = "SealBox#Bench2026!SanityWrong";

/// Configuration controlling a single [`run_archive_benchmark`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BenchConfig {
    /// Exact total size (in bytes) of the deterministic offline synthetic corpus.
    pub sample_bytes: u64,
    /// Number of warmup rounds executed before measured rounds (retained in `warmup_samples`).
    pub warmup_rounds: usize,
    /// Number of steady-state measured rounds pooled into [`BenchStats`].
    pub measured_rounds: usize,
    /// Concurrency level (`0` auto-detects logical CPUs once and locks that value across all cases).
    pub threads: u32,
    /// Number of candidates tested in password-probe cases.
    pub probe_candidates: usize,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            sample_bytes: DEFAULT_SAMPLE_BYTES,
            warmup_rounds: DEFAULT_WARMUP_ROUNDS,
            measured_rounds: DEFAULT_MEASURED_ROUNDS,
            threads: DEFAULT_BENCH_THREADS,
            probe_candidates: DEFAULT_PROBE_CANDIDATES,
        }
    }
}

/// Metadata describing a generated deterministic offline synthetic corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticCorpus {
    pub root_dir: PathBuf,
    pub seed: u64,
    pub total_bytes: u64,
    /// Deterministically ordered list of regular files inside `root_dir`.
    pub files: Vec<PathBuf>,
}

/// High-level workload category of a benchmark case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchCaseKind {
    Compress,
    Extract,
    PasswordProbe,
    Hash,
}

impl BenchCaseKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compress => "compress",
            Self::Extract => "extract",
            Self::PasswordProbe => "password_probe",
            Self::Hash => "hash",
        }
    }
}

impl fmt::Display for BenchCaseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit classification for password-probe benchmark cases.
///
/// Per `docs/ARCHITECTURE.md` benchmark rule #2, fast failure (wrong-password rejection or header
/// check early exit) must never be conflated with valid password-match throughput.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeBenchMode {
    /// Only rejected wrong candidates were tested (fast-fail path; NOT a valid unlock).
    FastFailOnly,
    /// Deterministic wrong candidates followed by a verified valid password hit.
    ValidMatch,
}

impl ProbeBenchMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastFailOnly => "fast_fail_only",
            Self::ValidMatch => "valid_match",
        }
    }
}

impl fmt::Display for ProbeBenchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single recorded benchmark observation (warmup or steady-state; success, error, or cancelled).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchSample {
    /// Zero-based interleaved round index (`0..warmup_rounds` are warmup; `warmup_rounds..` are measured).
    pub round: usize,
    pub is_warmup: bool,
    pub duration_ms: f64,
    pub bytes_processed: u64,
    pub ops_count: u64,
    pub ok: bool,
    #[serde(default)]
    pub cancelled: bool,
    pub error: Option<String>,
}

impl BenchSample {
    pub fn success(
        round: usize,
        is_warmup: bool,
        duration_ms: f64,
        bytes_processed: u64,
        ops_count: u64,
    ) -> Self {
        Self {
            round,
            is_warmup,
            duration_ms,
            bytes_processed,
            ops_count,
            ok: true,
            cancelled: false,
            error: None,
        }
    }

    pub fn failure(
        round: usize,
        is_warmup: bool,
        duration_ms: f64,
        error: impl Into<String>,
    ) -> Self {
        Self {
            round,
            is_warmup,
            duration_ms,
            bytes_processed: 0,
            ops_count: 0,
            ok: false,
            cancelled: false,
            error: Some(error.into()),
        }
    }

    pub fn cancelled(round: usize, is_warmup: bool, duration_ms: f64) -> Self {
        Self {
            round,
            is_warmup,
            duration_ms,
            bytes_processed: 0,
            ops_count: 0,
            ok: false,
            cancelled: true,
            error: Some(SealBoxError::Cancelled.to_string()),
        }
    }
}

/// Pooled steady-state statistics computed over non-warmup successful [`BenchSample`]s.
///
/// Accounting invariant over non-warmup inputs:
/// `sample_count + error_count + cancelled_count == total_non_warmup_samples`.
///
/// Whenever `sample_count == 0`, every timing and rate field is `None` (rendered as
/// `"unavailable"` in Markdown) — zeros are never fabricated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchStats {
    pub sample_count: usize,
    pub error_count: usize,
    pub cancelled_count: usize,
    /// Sum of durations across pooled successful steady-state samples (NOT end-to-end wall clock).
    pub total_wall_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub median_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Pooled effective byte throughput (`sum(bytes) / MiB / sum(seconds)`); `None` if not byte-oriented or zero duration.
    pub throughput_mib_per_sec: Option<f64>,
    /// Pooled operation/attempt rate (`sum(ops) / sum(seconds)`); `None` if not op-oriented or zero duration.
    pub ops_per_sec: Option<f64>,
}

impl BenchStats {
    /// Alias for [`Self::throughput_mib_per_sec`] (effective MiB/s over pooled steady-state bytes).
    pub fn effective_mib_per_sec(&self) -> Option<f64> {
        self.throughput_mib_per_sec
    }

    /// Alias for [`Self::ops_per_sec`] (attempts/sec for password-probe cases).
    pub fn attempts_per_sec(&self) -> Option<f64> {
        self.ops_per_sec
    }
}

/// Full benchmark record for a single workload case, retaining both warmup and measured samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchCaseReport {
    pub name: String,
    pub kind: BenchCaseKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_mode: Option<ProbeBenchMode>,
    pub warmup_samples: Vec<BenchSample>,
    pub measured_samples: Vec<BenchSample>,
    pub stats: BenchStats,
}

/// Complete, self-describing benchmark report with locked comparable conditions, raw samples,
/// and honest pooled steady-state statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub os: String,
    pub arch: String,
    /// Build flavor: `"foss"` when compiled with `--features foss`, otherwise `"full"`.
    pub flavor: String,
    /// Build optimization profile (`"debug"` or `"release"`).
    pub build_profile: String,
    /// Optional commit SHA injected via `SEALBOX_GIT_SHA` at compile time (`None` => unknown).
    pub git_commit: Option<String>,
    /// Honest disclosure of OS page cache condition during the run.
    pub page_cache_state: String,
    /// Effective concurrency locked across all benchmark cases.
    pub threads: u32,
    pub sample_bytes: u64,
    pub corpus_seed: u64,
    pub warmup_rounds: usize,
    pub measured_rounds: usize,
    pub probe_candidates: usize,
    /// Always `true`: cases execute in interleaved round order with per-round rotation.
    pub interleaved: bool,
    /// End-to-end wall-clock elapsed duration of the entire benchmark run (setup + warmup + measured).
    pub total_wall_ms: f64,
    pub cancelled: bool,
    pub cases: Vec<BenchCaseReport>,
    pub notes: Vec<String>,
}

// ============================================================================
// Deterministic Offline Synthetic Corpus Builder (xorshift64 + Structured Text)
// ============================================================================

#[derive(Debug, Clone)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
}

fn write_structured_log_file(path: &Path, target_bytes: u64, seed: u64) -> Result<()> {
    const LEVELS: [&str; 4] = ["INFO", "DEBUG", "WARN", "TRACE"];
    const MODULES: [&str; 6] = [
        "archive::lzma2",
        "archive::zstd",
        "archive::zip",
        "prober::pool",
        "hash::stream",
        "security::path",
    ];
    const ACTIONS: [&str; 5] = [
        "verified_crc32_segment",
        "flushed_stream_window",
        "checked_header_nonce",
        "indexed_virtual_tree_node",
        "sanitized_relative_entry",
    ];

    reject_if_symlink_or_reparse(path)?;
    let file = File::create(path)?;
    let mut writer = BufWriter::with_capacity(WRITE_BUF_CAPACITY, file);
    let mut rng = XorShift64::new(seed);
    let mut remaining = target_bytes;
    let mut line_buf = String::with_capacity(192);
    let mut seq: u64 = 0;

    while remaining > 0 {
        let v = rng.next_u64();
        let day = (v % 28) + 1;
        let hour = (v >> 8) % 24;
        let min = (v >> 16) % 60;
        let sec = (v >> 24) % 60;
        let level = LEVELS[((v >> 32) as usize) % LEVELS.len()];
        let module = MODULES[((v >> 36) as usize) % MODULES.len()];
        let action = ACTIONS[((v >> 40) as usize) % ACTIONS.len()];
        let payload_len = ((v >> 44) & 0xFFFF) + 256;

        line_buf.clear();
        let _ = writeln!(
            line_buf,
            "2026-01-{day:02}T{hour:02}:{min:02}:{sec:02}Z seq={seq:08} level={level} mod={module} bytes={payload_len} event={action}"
        );

        let bytes = line_buf.as_bytes();
        let take = (remaining as usize).min(bytes.len());
        writer.write_all(&bytes[..take])?;
        remaining -= take as u64;
        seq += 1;
    }

    writer.flush()?;
    Ok(())
}

fn write_source_like_file(path: &Path, target_bytes: u64, seed: u64) -> Result<()> {
    const TOKENS: [&str; 8] = [
        "alpha_block",
        "beta_stream",
        "gamma_frame",
        "delta_chunk",
        "epsilon_tree",
        "zeta_header",
        "eta_digest",
        "theta_window",
    ];

    reject_if_symlink_or_reparse(path)?;
    let file = File::create(path)?;
    let mut writer = BufWriter::with_capacity(WRITE_BUF_CAPACITY, file);
    let mut rng = XorShift64::new(seed);
    let mut remaining = target_bytes;
    let mut block_buf = String::with_capacity(256);
    let mut idx: u64 = 0;

    while remaining > 0 {
        let v = rng.next_u64();
        let ident_a = TOKENS[(v as usize) % TOKENS.len()];
        let ident_b = TOKENS[((v >> 8) as usize) % TOKENS.len()];
        let coeff = (v >> 16) & 0xFFFF;
        let mask = (v >> 32) & 0xFFFF_FFFF;

        block_buf.clear();
        let _ = write!(
            block_buf,
            "fn bench_stage_{idx:05}(input: u64) -> u64 {{\n    let {ident_a} = input.wrapping_mul({coeff});\n    let {ident_b} = {ident_a} ^ 0x{mask:08x};\n    {ident_b}.rotate_left(7)\n}}\n\n"
        );

        let bytes = block_buf.as_bytes();
        let take = (remaining as usize).min(bytes.len());
        writer.write_all(&bytes[..take])?;
        remaining -= take as u64;
        idx += 1;
    }

    writer.flush()?;
    Ok(())
}

fn write_random_binary_file(path: &Path, target_bytes: u64, seed: u64) -> Result<()> {
    reject_if_symlink_or_reparse(path)?;
    let file = File::create(path)?;
    let mut writer = BufWriter::with_capacity(WRITE_BUF_CAPACITY, file);
    let mut rng = XorShift64::new(seed);
    let mut remaining = target_bytes;
    let mut chunk = [0u8; 8192];

    while remaining > 0 {
        let to_write = (remaining as usize).min(chunk.len());
        let mut offset = 0usize;
        while offset < to_write {
            let word = rng.next_u64().to_le_bytes();
            let copy_len = (to_write - offset).min(word.len());
            chunk[offset..offset + copy_len].copy_from_slice(&word[..copy_len]);
            offset += copy_len;
        }
        writer.write_all(&chunk[..to_write])?;
        remaining -= to_write as u64;
    }

    writer.flush()?;
    Ok(())
}

/// Generates a deterministic offline synthetic corpus of exact `total_bytes` inside `dir`.
///
/// Combines highly compressible structured logs (~45%), moderately compressible source-like text
/// (~25%), and high-entropy `xorshift64` binary bytes (~30%) using [`SYNTHETIC_CORPUS_SEED`] and
/// LF (`\n`) line endings so identical inputs are reproduced byte-for-byte on every platform with
/// zero committed fixture files.
pub fn generate_synthetic_corpus(dir: &Path, total_bytes: u64) -> Result<SyntheticCorpus> {
    reject_if_symlink_or_reparse(dir)?;
    fs::create_dir_all(dir)?;

    if total_bytes == 0 {
        return Ok(SyntheticCorpus {
            root_dir: dir.to_path_buf(),
            seed: SYNTHETIC_CORPUS_SEED,
            total_bytes: 0,
            files: Vec::new(),
        });
    }

    let log_bytes = total_bytes / 100 * 45 + (total_bytes % 100) * 45 / 100;
    let src_bytes = total_bytes / 100 * 25 + (total_bytes % 100) * 25 / 100;
    let bin_bytes = total_bytes - log_bytes - src_bytes;

    let mut files = Vec::with_capacity(3);

    if log_bytes > 0 || src_bytes > 0 {
        let text_dir = dir.join("text");
        reject_if_symlink_or_reparse(&text_dir)?;
        fs::create_dir_all(&text_dir)?;

        if log_bytes > 0 {
            let log_path = text_dir.join("structured_log.txt");
            write_structured_log_file(&log_path, log_bytes, SYNTHETIC_CORPUS_SEED)?;
            files.push(log_path);
        }
        if src_bytes > 0 {
            let src_path = text_dir.join("source_like.txt");
            write_source_like_file(
                &src_path,
                src_bytes,
                SYNTHETIC_CORPUS_SEED ^ 0xA5A5_5A5A_1234_5678,
            )?;
            files.push(src_path);
        }
    }

    if bin_bytes > 0 {
        let bin_dir = dir.join("binary");
        reject_if_symlink_or_reparse(&bin_dir)?;
        fs::create_dir_all(&bin_dir)?;

        let bin_path = bin_dir.join("random_blob.bin");
        write_random_binary_file(
            &bin_path,
            bin_bytes,
            SYNTHETIC_CORPUS_SEED ^ 0xDEAD_BEEF_CAFE_BABE,
        )?;
        files.push(bin_path);
    }

    Ok(SyntheticCorpus {
        root_dir: dir.to_path_buf(),
        seed: SYNTHETIC_CORPUS_SEED,
        total_bytes,
        files,
    })
}

// ============================================================================
// Pooled Honest Statistics (Nearest-Rank Percentiles, Zero Fabrication)
// ============================================================================

fn nearest_rank_percentile(sorted: &[f64], percentile: u32) -> f64 {
    debug_assert!(!sorted.is_empty());
    let n = sorted.len() as u128;
    let p = u128::from(percentile.clamp(1, 100));
    let rank = (n * p).div_ceil(100) as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Computes honest pooled statistics over steady-state (`!is_warmup`) samples.
///
/// - Warmup samples (`is_warmup == true`) are excluded from steady-state percentiles and counters
///   so warmup cold jitter never contaminates steady-state estimates while remaining retained on
///   [`BenchCaseReport::warmup_samples`].
/// - Cancelled samples increment `cancelled_count`; failed samples (or samples with non-finite /
///   negative durations) increment `error_count`. Neither is ever pooled into successful latencies.
/// - Percentiles (`median_ms`, `p95_ms`, `p99_ms`) use exact integer nearest-rank indexing over
///   the **pooled** sorted successful durations — never averaging per-round percentiles.
/// - Throughput (`throughput_mib_per_sec`) and operation rate (`ops_per_sec`) are pooled totals
///   divided by pooled successful elapsed seconds, and return `None` when total duration is `0.0`
///   or no bytes/ops apply.
/// - When zero successful steady-state samples exist, every `Option<f64>` metric is `None`.
pub fn compute_pooled_stats(samples: &[BenchSample]) -> BenchStats {
    let mut ok_durations: Vec<f64> = Vec::new();
    let mut error_count: usize = 0;
    let mut cancelled_count: usize = 0;
    let mut total_ok_ms: f64 = 0.0;
    let mut total_ok_bytes: u128 = 0;
    let mut total_ok_ops: u128 = 0;

    for sample in samples {
        if sample.is_warmup {
            continue;
        }
        if sample.cancelled {
            cancelled_count += 1;
            continue;
        }
        if !sample.ok || !sample.duration_ms.is_finite() || sample.duration_ms < 0.0 {
            error_count += 1;
            continue;
        }

        ok_durations.push(sample.duration_ms);
        total_ok_ms += sample.duration_ms;
        total_ok_bytes += u128::from(sample.bytes_processed);
        total_ok_ops += u128::from(sample.ops_count);
    }

    if ok_durations.is_empty() {
        return BenchStats {
            sample_count: 0,
            error_count,
            cancelled_count,
            total_wall_ms: None,
            min_ms: None,
            median_ms: None,
            p95_ms: None,
            p99_ms: None,
            max_ms: None,
            throughput_mib_per_sec: None,
            ops_per_sec: None,
        };
    }

    ok_durations.sort_by(f64::total_cmp);
    let sample_count = ok_durations.len();
    let min_ms = Some(ok_durations[0]);
    let median_ms = Some(nearest_rank_percentile(&ok_durations, 50));
    let p95_ms = Some(nearest_rank_percentile(&ok_durations, 95));
    let p99_ms = Some(nearest_rank_percentile(&ok_durations, 99));
    let max_ms = Some(ok_durations[sample_count - 1]);

    let total_ok_secs = total_ok_ms / 1000.0;
    let throughput_mib_per_sec = if total_ok_bytes > 0 && total_ok_secs > 0.0 {
        let rate = (total_ok_bytes as f64 / BYTES_PER_MIB) / total_ok_secs;
        rate.is_finite().then_some(rate)
    } else {
        None
    };
    let ops_per_sec = if total_ok_ops > 0 && total_ok_secs > 0.0 {
        let rate = (total_ok_ops as f64) / total_ok_secs;
        rate.is_finite().then_some(rate)
    } else {
        None
    };

    BenchStats {
        sample_count,
        error_count,
        cancelled_count,
        total_wall_ms: Some(total_ok_ms),
        min_ms,
        median_ms,
        p95_ms,
        p99_ms,
        max_ms,
        throughput_mib_per_sec,
        ops_per_sec,
    }
}

// ============================================================================
// Interleaved Archive, Password-Probe & Streaming-Hash Benchmark Runner
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchCaseId {
    Compress7zLzma2,
    Extract7zLzma2,
    Compress7zZstd,
    Extract7zZstd,
    CompressZipDeflate,
    ExtractZipDeflate,
    ProbeEncrypted7zHit,
    ProbeEncrypted7zFastFail,
    HashStreamingMulti,
}

const ALL_CASES: [BenchCaseId; 9] = [
    BenchCaseId::Compress7zLzma2,
    BenchCaseId::Extract7zLzma2,
    BenchCaseId::Compress7zZstd,
    BenchCaseId::Extract7zZstd,
    BenchCaseId::CompressZipDeflate,
    BenchCaseId::ExtractZipDeflate,
    BenchCaseId::ProbeEncrypted7zHit,
    BenchCaseId::ProbeEncrypted7zFastFail,
    BenchCaseId::HashStreamingMulti,
];

impl BenchCaseId {
    const fn index(self) -> usize {
        match self {
            Self::Compress7zLzma2 => 0,
            Self::Extract7zLzma2 => 1,
            Self::Compress7zZstd => 2,
            Self::Extract7zZstd => 3,
            Self::CompressZipDeflate => 4,
            Self::ExtractZipDeflate => 5,
            Self::ProbeEncrypted7zHit => 6,
            Self::ProbeEncrypted7zFastFail => 7,
            Self::HashStreamingMulti => 8,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Compress7zLzma2 => "compress_7z_lzma2",
            Self::Extract7zLzma2 => "extract_7z_lzma2",
            Self::Compress7zZstd => "compress_7z_zstd",
            Self::Extract7zZstd => "extract_7z_zstd",
            Self::CompressZipDeflate => "compress_zip_deflate",
            Self::ExtractZipDeflate => "extract_zip_deflate",
            Self::ProbeEncrypted7zHit => "probe_encrypted_7z_hit",
            Self::ProbeEncrypted7zFastFail => "probe_encrypted_7z_fast_fail",
            Self::HashStreamingMulti => "hash_streaming_multi",
        }
    }

    const fn kind(self) -> BenchCaseKind {
        match self {
            Self::Compress7zLzma2 | Self::Compress7zZstd | Self::CompressZipDeflate => {
                BenchCaseKind::Compress
            }
            Self::Extract7zLzma2 | Self::Extract7zZstd | Self::ExtractZipDeflate => {
                BenchCaseKind::Extract
            }
            Self::ProbeEncrypted7zHit | Self::ProbeEncrypted7zFastFail => {
                BenchCaseKind::PasswordProbe
            }
            Self::HashStreamingMulti => BenchCaseKind::Hash,
        }
    }

    const fn probe_mode(self) -> Option<ProbeBenchMode> {
        match self {
            Self::ProbeEncrypted7zHit => Some(ProbeBenchMode::ValidMatch),
            Self::ProbeEncrypted7zFastFail => Some(ProbeBenchMode::FastFailOnly),
            _ => None,
        }
    }
}

#[derive(Debug)]
enum FixtureState {
    Ready(ArchiveSource),
    Unavailable(String),
    Cancelled,
}

struct PreparedFixtures {
    lzma2: FixtureState,
    zstd: FixtureState,
    zip_deflate: FixtureState,
    encrypted_7z: FixtureState,
    probe_hit_candidates: Vec<ProbeCandidate>,
    probe_miss_candidates: Vec<ProbeCandidate>,
    expected_password: SecretPassword,
}

struct CaseAccumulator {
    warmup_samples: Vec<BenchSample>,
    measured_samples: Vec<BenchSample>,
}

impl CaseAccumulator {
    fn new(warmup_cap: usize, measured_cap: usize) -> Self {
        Self {
            warmup_samples: Vec::with_capacity(warmup_cap),
            measured_samples: Vec::with_capacity(measured_cap),
        }
    }

    fn push(&mut self, sample: BenchSample) {
        if sample.is_warmup {
            self.warmup_samples.push(sample);
        } else {
            self.measured_samples.push(sample);
        }
    }
}

fn noop_progress(_event: ProgressEvent) {}

fn noop_hash_progress(_done: u64, _total: u64) {}

fn resolve_threads(requested: u32) -> u32 {
    if requested > 0 {
        requested
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().min(u32::MAX as usize) as u32)
            .unwrap_or(1)
            .max(1)
    }
}

fn current_flavor() -> &'static str {
    if cfg!(feature = "foss") {
        "foss"
    } else {
        "full"
    }
}

fn current_build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn path_to_utf8_string(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| SealBoxError::UnsafePath(path.display().to_string()))
}

fn lzma2_compress_options(threads: u32) -> CompressOptions {
    CompressOptions {
        format: ArchiveFormat::SevenZip,
        method: CompressionMethod::Lzma2,
        level: Some(5),
        threads,
        password: None,
        encrypt_headers: false,
        solid: true,
        ..CompressOptions::default()
    }
}

fn zstd_compress_options(threads: u32) -> CompressOptions {
    CompressOptions {
        format: ArchiveFormat::SevenZip,
        method: CompressionMethod::Zstd,
        level: Some(3),
        threads,
        password: None,
        encrypt_headers: false,
        solid: true,
        ..CompressOptions::default()
    }
}

fn zip_deflate_compress_options(threads: u32) -> CompressOptions {
    CompressOptions {
        format: ArchiveFormat::Zip,
        method: CompressionMethod::Deflate,
        level: Some(5),
        threads,
        password: None,
        encrypt_headers: false,
        solid: false,
        ..CompressOptions::default()
    }
}

fn prepare_archive_fixture<E: ArchiveEngine + ?Sized>(
    engine: &E,
    archive_path: &Path,
    items: &[CompressItem],
    options: &CompressOptions,
    cancel: &CancelToken,
) -> FixtureState {
    if cancel.is_cancelled() {
        return FixtureState::Cancelled;
    }
    match engine.compress(archive_path, items, options, cancel, &noop_progress) {
        Ok(()) => match path_to_utf8_string(archive_path) {
            Ok(path_str) => FixtureState::Ready(ArchiveSource::Path(path_str)),
            Err(err) => FixtureState::Unavailable(err.to_string()),
        },
        Err(SealBoxError::Cancelled) => FixtureState::Cancelled,
        Err(err) => FixtureState::Unavailable(err.to_string()),
    }
}

fn prepare_encrypted_probe_fixture<E: ArchiveEngine + ?Sized>(
    engine: &E,
    work_dir: &Path,
    threads: u32,
    expected_password: &SecretPassword,
    cancel: &CancelToken,
) -> FixtureState {
    if cancel.is_cancelled() {
        return FixtureState::Cancelled;
    }

    let payload_path = work_dir.join("probe_payload.txt");
    if let Err(err) = write_structured_log_file(
        &payload_path,
        PROBE_FIXTURE_BYTES as u64,
        SYNTHETIC_CORPUS_SEED ^ 0x1122_3344_5566_7788,
    ) {
        return FixtureState::Unavailable(format!("failed to create probe payload: {err}"));
    }

    let probe_items = match collect_compress_items(std::slice::from_ref(&payload_path)) {
        Ok(items) => items,
        Err(err) => {
            return FixtureState::Unavailable(format!("failed to collect probe item: {err}"));
        }
    };

    let enc_path = work_dir.join("fixture_encrypted.7z");
    let enc_opts = CompressOptions {
        format: ArchiveFormat::SevenZip,
        method: CompressionMethod::Lzma2,
        level: Some(1),
        threads,
        password: Some(expected_password.clone()),
        encrypt_headers: true,
        solid: true,
        ..CompressOptions::default()
    };

    match engine.compress(&enc_path, &probe_items, &enc_opts, cancel, &noop_progress) {
        Ok(()) => {}
        Err(SealBoxError::Cancelled) => return FixtureState::Cancelled,
        Err(err) => {
            return FixtureState::Unavailable(format!(
                "encrypted 7z fixture compression failed: {err}"
            ));
        }
    }

    let enc_path_str = match path_to_utf8_string(&enc_path) {
        Ok(s) => s,
        Err(err) => return FixtureState::Unavailable(err.to_string()),
    };
    let source = ArchiveSource::Path(enc_path_str);

    // Sanity-verify that the engine genuinely rejects wrong passwords and accepts the valid
    // password; otherwise `probe_passwords_parallel` (which treats `test_password` errors as
    // non-matches) could turn broken-engine fast failures into bogus high attempts/sec numbers.
    match engine.test_password(&source, BENCH_SANITY_WRONG_PASSWORD, None, cancel) {
        Ok(false) => {}
        Ok(true) => {
            return FixtureState::Unavailable(
                "engine accepted wrong sanity password on encrypted 7z fixture".into(),
            );
        }
        Err(SealBoxError::Cancelled) => return FixtureState::Cancelled,
        Err(err) => {
            return FixtureState::Unavailable(format!(
                "engine failed wrong-password sanity check: {err}"
            ));
        }
    }

    match engine.test_password(&source, expected_password.expose(), None, cancel) {
        Ok(true) => FixtureState::Ready(source),
        Ok(false) => FixtureState::Unavailable(
            "engine rejected valid password on encrypted 7z fixture".into(),
        ),
        Err(SealBoxError::Cancelled) => FixtureState::Cancelled,
        Err(err) => {
            FixtureState::Unavailable(format!("engine failed valid-password sanity check: {err}"))
        }
    }
}

fn build_probe_candidates(
    count: usize,
    expected_password: &SecretPassword,
) -> (Vec<ProbeCandidate>, Vec<ProbeCandidate>) {
    if count == 0 {
        return (Vec::new(), Vec::new());
    }

    let mut hit_candidates = Vec::with_capacity(count);
    for idx in 0..count.saturating_sub(1) {
        hit_candidates.push(ProbeCandidate::ephemeral_hint(SecretPassword::new(
            format!("sealbox-bench-decoy-{idx:04}"),
        )));
    }
    hit_candidates.push(ProbeCandidate::ephemeral_hint(expected_password.clone()));

    let mut miss_candidates = Vec::with_capacity(count);
    for idx in 0..count {
        miss_candidates.push(ProbeCandidate::ephemeral_hint(SecretPassword::new(
            format!("sealbox-bench-miss-{idx:04}"),
        )));
    }

    (hit_candidates, miss_candidates)
}

struct RoundCtx<'a> {
    work_dir: &'a Path,
    corpus_bytes: u64,
    threads: u32,
    round: usize,
    is_warmup: bool,
    cancel: &'a CancelToken,
}

fn run_compress_case<E: ArchiveEngine + ?Sized>(
    engine: &E,
    ctx: &RoundCtx<'_>,
    items: &[CompressItem],
    options: &CompressOptions,
    label: &str,
    ext: &str,
) -> BenchSample {
    let out_archive = ctx
        .work_dir
        .join(format!("round_{}_{label}.{ext}", ctx.round));
    let _ = fs::remove_file(&out_archive);

    let start = Instant::now();
    let res = engine.compress(&out_archive, items, options, ctx.cancel, &noop_progress);
    let dur_ms = elapsed_ms(start);

    // Clean up round output outside the timed measurement window to keep disk usage bounded.
    let _ = fs::remove_file(&out_archive);

    match res {
        Ok(()) => BenchSample::success(ctx.round, ctx.is_warmup, dur_ms, ctx.corpus_bytes, 0),
        Err(SealBoxError::Cancelled) => BenchSample::cancelled(ctx.round, ctx.is_warmup, dur_ms),
        Err(err) => BenchSample::failure(ctx.round, ctx.is_warmup, dur_ms, err.to_string()),
    }
}

fn run_extract_case<E: ArchiveEngine + ?Sized>(
    engine: &E,
    ctx: &RoundCtx<'_>,
    fixture: &FixtureState,
    label: &str,
) -> BenchSample {
    let source = match fixture {
        FixtureState::Ready(src) => src,
        FixtureState::Cancelled => return BenchSample::cancelled(ctx.round, ctx.is_warmup, 0.0),
        FixtureState::Unavailable(reason) => {
            return BenchSample::failure(
                ctx.round,
                ctx.is_warmup,
                0.0,
                format!("fixture unavailable: {reason}"),
            );
        }
    };

    let out_dir = ctx.work_dir.join(format!("out_{}_{label}", ctx.round));
    let _ = fs::remove_dir_all(&out_dir);
    if let Err(err) = fs::create_dir_all(&out_dir) {
        return BenchSample::failure(
            ctx.round,
            ctx.is_warmup,
            0.0,
            format!("failed to create extraction staging dir: {err}"),
        );
    }
    let out_dir_str = match path_to_utf8_string(&out_dir) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_dir_all(&out_dir);
            return BenchSample::failure(ctx.round, ctx.is_warmup, 0.0, err.to_string());
        }
    };

    let extract_opts = ExtractOptions {
        output_dir: out_dir_str,
        selected_indices: Vec::new(),
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: ctx.threads,
        max_total_uncompressed_bytes: None,
        filter_junk: false,
    };

    let start = Instant::now();
    let res = engine.extract(source, None, &extract_opts, ctx.cancel, &noop_progress);
    let dur_ms = elapsed_ms(start);

    // Clean up extracted files outside the timed measurement window.
    let _ = fs::remove_dir_all(&out_dir);

    match res {
        Ok(()) => BenchSample::success(ctx.round, ctx.is_warmup, dur_ms, ctx.corpus_bytes, 0),
        Err(SealBoxError::Cancelled) => BenchSample::cancelled(ctx.round, ctx.is_warmup, dur_ms),
        Err(err) => BenchSample::failure(ctx.round, ctx.is_warmup, dur_ms, err.to_string()),
    }
}

fn run_probe_case<E: ArchiveEngine + ?Sized>(
    engine: &E,
    ctx: &RoundCtx<'_>,
    fixtures: &PreparedFixtures,
    mode: ProbeBenchMode,
) -> BenchSample {
    let source = match &fixtures.encrypted_7z {
        FixtureState::Ready(src) => src,
        FixtureState::Cancelled => return BenchSample::cancelled(ctx.round, ctx.is_warmup, 0.0),
        FixtureState::Unavailable(reason) => {
            return BenchSample::failure(
                ctx.round,
                ctx.is_warmup,
                0.0,
                format!("encrypted fixture unavailable: {reason}"),
            );
        }
    };

    let candidates = match mode {
        ProbeBenchMode::ValidMatch => &fixtures.probe_hit_candidates,
        ProbeBenchMode::FastFailOnly => &fixtures.probe_miss_candidates,
    };

    if candidates.is_empty() {
        return BenchSample::failure(
            ctx.round,
            ctx.is_warmup,
            0.0,
            "probe_candidates must be >= 1 to execute password-probe benchmark",
        );
    }

    let start = Instant::now();
    let res = probe_passwords_parallel(
        engine,
        source,
        candidates,
        None,
        ctx.threads as usize,
        ctx.cancel,
    );
    let dur_ms = elapsed_ms(start);

    match res {
        Ok(outcome) => {
            if outcome.cancelled || ctx.cancel.is_cancelled() {
                return BenchSample::cancelled(ctx.round, ctx.is_warmup, dur_ms);
            }
            match mode {
                ProbeBenchMode::ValidMatch => {
                    let matched_expected = outcome
                        .matched_secret
                        .as_ref()
                        .is_some_and(|s| s.expose() == fixtures.expected_password.expose());
                    if matched_expected {
                        // Record actual attempts executed (`bytes_processed = 0` so attempts/sec
                        // is strictly separated from effective MiB/s).
                        BenchSample::success(
                            ctx.round,
                            ctx.is_warmup,
                            dur_ms,
                            0,
                            outcome.attempts as u64,
                        )
                    } else {
                        BenchSample::failure(
                            ctx.round,
                            ctx.is_warmup,
                            dur_ms,
                            "valid_match probe did not match expected password (fast-fail only)",
                        )
                    }
                }
                ProbeBenchMode::FastFailOnly => {
                    if outcome.matched_secret.is_some() {
                        BenchSample::failure(
                            ctx.round,
                            ctx.is_warmup,
                            dur_ms,
                            "fast_fail_only probe unexpectedly matched a wrong candidate",
                        )
                    } else {
                        BenchSample::success(
                            ctx.round,
                            ctx.is_warmup,
                            dur_ms,
                            0,
                            outcome.attempts as u64,
                        )
                    }
                }
            }
        }
        Err(SealBoxError::Cancelled) => BenchSample::cancelled(ctx.round, ctx.is_warmup, dur_ms),
        Err(err) => BenchSample::failure(ctx.round, ctx.is_warmup, dur_ms, err.to_string()),
    }
}

fn run_hash_case(
    corpus: &SyntheticCorpus,
    round: usize,
    is_warmup: bool,
    cancel: &CancelToken,
) -> BenchSample {
    let algos = HashAlgorithm::all();
    let start = Instant::now();
    let mut total_hashed: u64 = 0;

    for file_path in &corpus.files {
        match compute_file_hashes(file_path, algos, cancel, &noop_hash_progress) {
            Ok(report) => {
                total_hashed = total_hashed.saturating_add(report.bytes_hashed);
            }
            Err(SealBoxError::Cancelled) => {
                return BenchSample::cancelled(round, is_warmup, elapsed_ms(start));
            }
            Err(err) => {
                return BenchSample::failure(round, is_warmup, elapsed_ms(start), err.to_string());
            }
        }
    }

    let dur_ms = elapsed_ms(start);
    BenchSample::success(round, is_warmup, dur_ms, total_hashed, 0)
}

/// Runs the full offline interleaved SealBox benchmark suite against `engine`.
///
/// Executes `config.warmup_rounds + config.measured_rounds` interleaved rounds (rotating case
/// order each round to cancel ordering & thermal bias) covering:
/// - `compress_7z_lzma2` & `extract_7z_lzma2`
/// - `compress_7z_zstd` & `extract_7z_zstd` (gracefully retaining errors if Zstd codec is absent)
/// - `compress_zip_deflate` & `extract_zip_deflate`
/// - `probe_encrypted_7z_hit` (`ProbeBenchMode::ValidMatch`, attempts/sec separate from MiB/s)
/// - `probe_encrypted_7z_fast_fail` (`ProbeBenchMode::FastFailOnly`, explicitly separated)
/// - `hash_streaming_multi` (9-algorithm single-pass streaming hash over the full corpus)
///
/// Per-case errors and cooperative cancellations are retained inside [`BenchReport`] rather than
/// dropped; fatal setup errors (invalid config or temp-dir I/O failures) return `Err`.
pub fn run_archive_benchmark<E: ArchiveEngine + ?Sized>(
    engine: &E,
    config: &BenchConfig,
    cancel: &CancelToken,
) -> Result<BenchReport> {
    if config.sample_bytes == 0 {
        return Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            "benchmark sample_bytes must be greater than 0",
        )));
    }
    let total_rounds = config
        .warmup_rounds
        .checked_add(config.measured_rounds)
        .ok_or_else(|| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "warmup_rounds + measured_rounds overflowed usize",
            ))
        })?;

    let bench_start = Instant::now();
    let effective_threads = resolve_threads(config.threads);

    // Use SecureTempDir for safe isolated staging and guaranteed RAII cleanup; zero-shred cap is
    // set to 0 because synthetic corpus data contains no user secrets.
    let work_dir = SecureTempDir::with_prefix("bench")?.with_max_shred_bytes(Some(0));
    let corpus_dir = work_dir.path().join("corpus");
    let corpus = generate_synthetic_corpus(&corpus_dir, config.sample_bytes)?;

    let mut compress_roots = Vec::with_capacity(2);
    for sub in ["text", "binary"] {
        let p = corpus.root_dir.join(sub);
        if p.exists() {
            compress_roots.push(p);
        }
    }
    let corpus_items = collect_compress_items(&compress_roots)?;

    let lzma2_opts = lzma2_compress_options(effective_threads);
    let zstd_opts = zstd_compress_options(effective_threads);
    let zip_opts = zip_deflate_compress_options(effective_threads);

    let fixtures_dir = work_dir.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir)?;

    let expected_password = SecretPassword::new(BENCH_ENCRYPTED_PASSWORD);
    let (probe_hit_candidates, probe_miss_candidates) =
        build_probe_candidates(config.probe_candidates, &expected_password);

    let fixtures = PreparedFixtures {
        lzma2: prepare_archive_fixture(
            engine,
            &fixtures_dir.join("fixture_lzma2.7z"),
            &corpus_items,
            &lzma2_opts,
            cancel,
        ),
        zstd: prepare_archive_fixture(
            engine,
            &fixtures_dir.join("fixture_zstd.7z"),
            &corpus_items,
            &zstd_opts,
            cancel,
        ),
        zip_deflate: prepare_archive_fixture(
            engine,
            &fixtures_dir.join("fixture_deflate.zip"),
            &corpus_items,
            &zip_opts,
            cancel,
        ),
        encrypted_7z: prepare_encrypted_probe_fixture(
            engine,
            &fixtures_dir,
            effective_threads,
            &expected_password,
            cancel,
        ),
        probe_hit_candidates,
        probe_miss_candidates,
        expected_password,
    };

    let mut accumulators: Vec<CaseAccumulator> = ALL_CASES
        .iter()
        .map(|_| CaseAccumulator::new(config.warmup_rounds, config.measured_rounds))
        .collect();

    let mut observed_cancel = cancel.is_cancelled()
        || matches!(fixtures.lzma2, FixtureState::Cancelled)
        || matches!(fixtures.zstd, FixtureState::Cancelled)
        || matches!(fixtures.zip_deflate, FixtureState::Cancelled)
        || matches!(fixtures.encrypted_7z, FixtureState::Cancelled);

    let rounds_dir = work_dir.path().join("rounds");
    fs::create_dir_all(&rounds_dir)?;

    for round_idx in 0..total_rounds {
        let is_warmup = round_idx < config.warmup_rounds;
        let round_ctx = RoundCtx {
            work_dir: &rounds_dir,
            corpus_bytes: corpus.total_bytes,
            threads: effective_threads,
            round: round_idx,
            is_warmup,
            cancel,
        };
        let mut order = ALL_CASES;
        order.rotate_left(round_idx % ALL_CASES.len());

        for case_id in order {
            let sample = if observed_cancel || cancel.is_cancelled() {
                observed_cancel = true;
                BenchSample::cancelled(round_idx, is_warmup, 0.0)
            } else {
                match case_id {
                    BenchCaseId::Compress7zLzma2 => run_compress_case(
                        engine,
                        &round_ctx,
                        &corpus_items,
                        &lzma2_opts,
                        "lzma2",
                        "7z",
                    ),
                    BenchCaseId::Extract7zLzma2 => {
                        run_extract_case(engine, &round_ctx, &fixtures.lzma2, "lzma2")
                    }
                    BenchCaseId::Compress7zZstd => run_compress_case(
                        engine,
                        &round_ctx,
                        &corpus_items,
                        &zstd_opts,
                        "zstd",
                        "7z",
                    ),
                    BenchCaseId::Extract7zZstd => {
                        run_extract_case(engine, &round_ctx, &fixtures.zstd, "zstd")
                    }
                    BenchCaseId::CompressZipDeflate => run_compress_case(
                        engine,
                        &round_ctx,
                        &corpus_items,
                        &zip_opts,
                        "deflate",
                        "zip",
                    ),
                    BenchCaseId::ExtractZipDeflate => {
                        run_extract_case(engine, &round_ctx, &fixtures.zip_deflate, "deflate")
                    }
                    BenchCaseId::ProbeEncrypted7zHit => {
                        run_probe_case(engine, &round_ctx, &fixtures, ProbeBenchMode::ValidMatch)
                    }
                    BenchCaseId::ProbeEncrypted7zFastFail => {
                        run_probe_case(engine, &round_ctx, &fixtures, ProbeBenchMode::FastFailOnly)
                    }
                    BenchCaseId::HashStreamingMulti => {
                        run_hash_case(&corpus, round_idx, is_warmup, cancel)
                    }
                }
            };

            if sample.cancelled {
                observed_cancel = true;
            }
            accumulators[case_id.index()].push(sample);
        }
    }

    let cases: Vec<BenchCaseReport> = ALL_CASES
        .iter()
        .zip(accumulators)
        .map(|(&case_id, acc)| {
            let stats = compute_pooled_stats(&acc.measured_samples);
            BenchCaseReport {
                name: case_id.name().to_string(),
                kind: case_id.kind(),
                probe_mode: case_id.probe_mode(),
                warmup_samples: acc.warmup_samples,
                measured_samples: acc.measured_samples,
                stats,
            }
        })
        .collect();

    let git_commit = option_env!("SEALBOX_GIT_SHA")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    let mut notes = Vec::new();
    if cfg!(debug_assertions) {
        notes.push(
            "Compiled in debug profile: timings include debug checks and must not be extrapolated to release builds.".into(),
        );
    }
    if config.threads == 0 {
        notes.push(format!(
            "Requested threads=0 resolved and locked to {effective_threads} logical thread(s)."
        ));
    }
    if git_commit.is_none() {
        notes.push("Git commit SHA unknown at build time (SEALBOX_GIT_SHA not set).".into());
    }
    notes.push(
        "OS page cache is NOT flushed between rounds (in-process temp staging); results reflect warm page-cache behavior unless externally isolated.".into(),
    );
    notes.push(
        "Short runs and small synthetic corpora must not be extrapolated into universal performance commitments.".into(),
    );
    notes.push(
        "Percentiles (median/P95/P99) and rates are computed over pooled steady-state successful samples only; warmup, error, and cancelled samples are retained in full and never dropped.".into(),
    );
    notes.push(
        "Password-probe cases explicitly separate valid_match from fast_fail_only and report attempts/sec independently of effective MiB/s; fast failure is NOT a performance improvement.".into(),
    );

    let total_wall_ms = elapsed_ms(bench_start);

    Ok(BenchReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        flavor: current_flavor().to_string(),
        build_profile: current_build_profile().to_string(),
        git_commit,
        page_cache_state: "warm_in_process_unflushed".to_string(),
        threads: effective_threads,
        sample_bytes: corpus.total_bytes,
        corpus_seed: corpus.seed,
        warmup_rounds: config.warmup_rounds,
        measured_rounds: config.measured_rounds,
        probe_candidates: config.probe_candidates,
        interleaved: true,
        total_wall_ms,
        cancelled: observed_cancel,
        cases,
        notes,
    })
}

// ============================================================================
// Markdown Report Formatter
// ============================================================================

fn fmt_opt_f64(value: Option<f64>) -> String {
    match value {
        Some(v) if v.is_finite() => format!("{v:.2}"),
        _ => "unavailable".to_string(),
    }
}

fn sanitize_md_cell(raw: &str) -> String {
    sanitize_for_terminal(raw).replace('|', "\\|")
}

/// Formats a [`BenchReport`] as an honest, self-contained Markdown report with locked conditions,
/// pooled steady-state table, explicit `"unavailable"` markers, warmup/anomaly disclosures, and
/// methodology caveats.
pub fn format_bench_markdown(report: &BenchReport) -> String {
    let mut out = String::with_capacity(2048);

    let sample_mib = report.sample_bytes as f64 / BYTES_PER_MIB;
    let commit_display = report.git_commit.as_deref().unwrap_or("unknown");

    let _ = writeln!(out, "# SealBox Benchmark Report\n");
    let _ = writeln!(out, "## Locked Conditions\n");
    let _ = writeln!(out, "- **OS / Arch**: `{}` / `{}`", report.os, report.arch);
    let _ = writeln!(
        out,
        "- **Flavor / Profile**: `{}` / `{}`",
        report.flavor, report.build_profile
    );
    let _ = writeln!(out, "- **Git Commit**: `{commit_display}`");
    let _ = writeln!(out, "- **Page Cache State**: `{}`", report.page_cache_state);
    let _ = writeln!(out, "- **Threads**: `{}`", report.threads);
    let _ = writeln!(
        out,
        "- **Synthetic Corpus**: `{} bytes` ({sample_mib:.2} MiB, seed `0x{:016X}`)",
        report.sample_bytes, report.corpus_seed
    );
    let _ = writeln!(
        out,
        "- **Rounds**: `{} warmup` + `{} measured` (interleaved: `{}`)",
        report.warmup_rounds, report.measured_rounds, report.interleaved
    );
    let _ = writeln!(out, "- **Probe Candidates**: `{}`", report.probe_candidates);
    let _ = writeln!(
        out,
        "- **End-to-End Wall Clock**: `{:.2} ms` (includes setup, warmup, and measured rounds)",
        report.total_wall_ms
    );
    let _ = writeln!(out, "- **Cancelled**: `{}`\n", report.cancelled);

    let _ = writeln!(out, "## Pooled Steady-State Results\n");
    let _ = writeln!(
        out,
        "| Case | Kind | Probe Mode | OK / Err / Cancel | Warmup (n) | Min (ms) | Median (ms) | P95 (ms) | P99 (ms) | Max (ms) | Pooled Wall (ms) | Effective MiB/s | Attempts/s |"
    );
    let _ = writeln!(
        out,
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
    );

    for case in &report.cases {
        let probe_mode = case.probe_mode.map_or("-", ProbeBenchMode::as_str);
        let s = &case.stats;
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {} / {} / {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            sanitize_md_cell(&case.name),
            case.kind.as_str(),
            probe_mode,
            s.sample_count,
            s.error_count,
            s.cancelled_count,
            case.warmup_samples.len(),
            fmt_opt_f64(s.min_ms),
            fmt_opt_f64(s.median_ms),
            fmt_opt_f64(s.p95_ms),
            fmt_opt_f64(s.p99_ms),
            fmt_opt_f64(s.max_ms),
            fmt_opt_f64(s.total_wall_ms),
            fmt_opt_f64(s.throughput_mib_per_sec),
            fmt_opt_f64(s.ops_per_sec),
        );
    }

    let _ = writeln!(out, "\n## Warmup & Anomalies Retained\n");
    let mut any_detail = false;
    for case in &report.cases {
        if !case.warmup_samples.is_empty() {
            any_detail = true;
            let warmup_ok = case
                .warmup_samples
                .iter()
                .filter(|s| s.ok && !s.cancelled)
                .count();
            let warmup_err = case
                .warmup_samples
                .iter()
                .filter(|s| !s.ok && !s.cancelled)
                .count();
            let warmup_cancel = case.warmup_samples.iter().filter(|s| s.cancelled).count();
            let warmup_ms: Vec<String> = case
                .warmup_samples
                .iter()
                .map(|s| format!("r{}={:.2}ms", s.round, s.duration_ms))
                .collect();
            let _ = writeln!(
                out,
                "- `{}` warmup (ok={warmup_ok}, err={warmup_err}, cancel={warmup_cancel}): {}",
                sanitize_md_cell(&case.name),
                warmup_ms.join(", ")
            );
        }

        for sample in case
            .warmup_samples
            .iter()
            .chain(case.measured_samples.iter())
            .filter(|s| !s.ok || s.cancelled)
        {
            any_detail = true;
            let phase = if sample.is_warmup {
                "warmup"
            } else {
                "measured"
            };
            let status = if sample.cancelled {
                "cancelled"
            } else {
                "error"
            };
            let detail = sample.error.as_deref().unwrap_or("unspecified failure");
            let _ = writeln!(
                out,
                "- `{}` [{phase} round {}] **{status}** ({:.2} ms): {}",
                sanitize_md_cell(&case.name),
                sample.round,
                sample.duration_ms,
                sanitize_md_cell(detail)
            );
        }
    }
    if !any_detail {
        let _ = writeln!(out, "- No warmup samples or anomalies recorded.");
    }

    let _ = writeln!(out, "\n## Methodology Notes\n");
    if report.notes.is_empty() {
        let _ = writeln!(
            out,
            "- Missing or inapplicable metrics are explicitly marked `unavailable` and never zero-filled."
        );
    } else {
        for note in &report.notes {
            let _ = writeln!(out, "- {}", sanitize_md_cell(note));
        }
        let _ = writeln!(
            out,
            "- Missing or inapplicable metrics are explicitly marked `unavailable` and never zero-filled."
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::archive::{ArchiveEntry, ArchiveSummary};

    struct MockBenchEngine {
        fail_zstd: bool,
        broken_probe: bool,
        cancel_after_calls: Option<(usize, CancelToken)>,
        call_count: AtomicUsize,
        trace: Mutex<Vec<String>>,
        encrypted_password: Mutex<Option<String>>,
        delay_us: u64,
    }

    impl MockBenchEngine {
        fn new(fail_zstd: bool) -> Self {
            Self {
                fail_zstd,
                broken_probe: false,
                cancel_after_calls: None,
                call_count: AtomicUsize::new(0),
                trace: Mutex::new(Vec::new()),
                encrypted_password: Mutex::new(None),
                delay_us: 100,
            }
        }

        fn record(&self, label: &str) {
            self.trace.lock().unwrap().push(label.to_string());
        }

        fn maybe_trigger_cancel(&self) {
            let n = self.call_count.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((_, token)) = self
                .cancel_after_calls
                .as_ref()
                .filter(|(threshold, _)| n >= *threshold)
            {
                token.cancel();
            }
        }
    }

    impl ArchiveEngine for MockBenchEngine {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Err(SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            cancel: &CancelToken,
        ) -> Result<bool> {
            self.maybe_trigger_cancel();
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if self.delay_us > 0 {
                std::thread::sleep(Duration::from_micros(self.delay_us));
            }
            if self.broken_probe {
                return Ok(false);
            }
            self.record("test_password");
            let expected = self.encrypted_password.lock().unwrap();
            Ok(expected.as_deref() == Some(password))
        }

        fn extract(
            &self,
            source: &ArchiveSource,
            _password: Option<&str>,
            options: &ExtractOptions,
            cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            self.maybe_trigger_cancel();
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if self.delay_us > 0 {
                std::thread::sleep(Duration::from_micros(self.delay_us));
            }
            let label = source.label();
            if label.contains("lzma2") {
                self.record("extract_lzma2");
            } else if label.contains("zstd") {
                self.record("extract_zstd");
            } else {
                self.record("extract_zip");
            }
            fs::create_dir_all(&options.output_dir)?;
            fs::write(Path::new(&options.output_dir).join("restored.bin"), b"ok")?;
            Ok(())
        }

        fn compress(
            &self,
            output_archive: &Path,
            items: &[CompressItem],
            options: &CompressOptions,
            cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            self.maybe_trigger_cancel();
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if self.delay_us > 0 {
                std::thread::sleep(Duration::from_micros(self.delay_us));
            }
            if self.fail_zstd && options.method == CompressionMethod::Zstd {
                self.record("compress_zstd_err");
                return Err(SealBoxError::UnsupportedFormat(
                    "zstd codec unavailable in this build".into(),
                ));
            }
            let is_fixture = output_archive
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("fixture_"));
            if !is_fixture {
                let tag = match (&options.format, &options.method) {
                    (ArchiveFormat::SevenZip, CompressionMethod::Lzma2) => "compress_lzma2",
                    (ArchiveFormat::SevenZip, CompressionMethod::Zstd) => "compress_zstd",
                    (ArchiveFormat::Zip, CompressionMethod::Deflate) => "compress_zip",
                    _ => "compress_other",
                };
                self.record(tag);
            }
            if let Some(pwd) = &options.password {
                *self.encrypted_password.lock().unwrap() = Some(pwd.expose().to_string());
            }
            let total_size: u64 = items.iter().map(|i| i.size).sum();
            fs::write(output_archive, total_size.to_le_bytes())?;
            Ok(())
        }
    }

    #[test]
    fn synthetic_corpus_is_deterministic_and_exact_size() {
        let dir_a = SecureTempDir::with_prefix("corpus-a")
            .unwrap()
            .with_max_shred_bytes(Some(0));
        let dir_b = SecureTempDir::with_prefix("corpus-b")
            .unwrap()
            .with_max_shred_bytes(Some(0));

        // Non-power-of-two size verifies exact byte accounting with zero off-by-one drift.
        let target_bytes = 64 * 1024 + 137;
        let corpus_a = generate_synthetic_corpus(dir_a.path(), target_bytes).unwrap();
        let corpus_b = generate_synthetic_corpus(dir_b.path(), target_bytes).unwrap();

        assert_eq!(corpus_a.seed, SYNTHETIC_CORPUS_SEED);
        assert_eq!(corpus_a.total_bytes, target_bytes);
        assert_eq!(corpus_a.files.len(), 3);
        assert_eq!(corpus_b.files.len(), 3);

        let mut actual_sum = 0u64;
        for (pa, pb) in corpus_a.files.iter().zip(corpus_b.files.iter()) {
            let rel_a = pa.strip_prefix(dir_a.path()).unwrap();
            let rel_b = pb.strip_prefix(dir_b.path()).unwrap();
            assert_eq!(rel_a, rel_b);

            let bytes_a = fs::read(pa).unwrap();
            let bytes_b = fs::read(pb).unwrap();
            assert_eq!(
                bytes_a, bytes_b,
                "corpus must be byte-for-byte reproducible"
            );
            actual_sum += bytes_a.len() as u64;

            if pa.extension().and_then(|e| e.to_str()) == Some("txt") {
                assert!(
                    std::str::from_utf8(&bytes_a).is_ok(),
                    "text corpus file must remain valid UTF-8"
                );
            }
        }
        assert_eq!(actual_sum, target_bytes);

        // Edge sizes: 0, 1, 7, 100 bytes.
        for small in [0u64, 1, 7, 100] {
            let td = SecureTempDir::with_prefix("corpus-small")
                .unwrap()
                .with_max_shred_bytes(Some(0));
            let c = generate_synthetic_corpus(td.path(), small).unwrap();
            assert_eq!(c.total_bytes, small);
            let disk_sum: u64 = c.files.iter().map(|p| fs::metadata(p).unwrap().len()).sum();
            assert_eq!(disk_sum, small);
        }
    }

    #[test]
    fn pooled_stats_nearest_rank_percentiles_and_no_p95_averaging() {
        // Construct 20 steady-state samples (1.0..=20.0 ms, unsorted) plus a huge warmup outlier
        // and one error + one cancellation.
        let mut samples: Vec<BenchSample> = vec![
            BenchSample::success(0, true, 9_999.0, 1024 * 1024, 0),
            BenchSample::failure(0, true, 500.0, "warmup transient error"),
        ];
        // Insert steady-state durations in reversed order to verify sorting.
        for i in (1..=20u64).rev() {
            samples.push(BenchSample::success(
                i as usize,
                false,
                i as f64,
                1024 * 1024, // 1 MiB each => 20 MiB total
                0,
            ));
        }
        samples.push(BenchSample::failure(21, false, 777.0, "disk glitch"));
        samples.push(BenchSample::cancelled(22, false, 12.0));

        let stats = compute_pooled_stats(&samples);
        assert_eq!(stats.sample_count, 20);
        assert_eq!(stats.error_count, 1);
        assert_eq!(stats.cancelled_count, 1);
        assert_eq!(stats.min_ms, Some(1.0));
        assert_eq!(stats.median_ms, Some(10.0)); // ceil(20 * 0.50) = 10 -> 10.0
        assert_eq!(stats.p95_ms, Some(19.0)); // ceil(20 * 0.95) = 19 -> 19.0
        assert_eq!(stats.p99_ms, Some(20.0)); // ceil(20 * 0.99) = 20 -> 20.0
        assert_eq!(stats.max_ms, Some(20.0));
        // Sum 1..=20 = 210 ms = 0.21 s; 20 MiB / 0.21 s
        assert_eq!(stats.total_wall_ms, Some(210.0));
        let expected_mib_s = 20.0 / 0.21;
        assert!((stats.effective_mib_per_sec().unwrap() - expected_mib_s).abs() < 1e-9);
        assert_eq!(stats.attempts_per_sec(), None);

        // Explicitly verify pooled P95 != arithmetic average of two per-batch P95s.
        let batch_a: Vec<BenchSample> = [10.0, 10.0, 10.0, 10.0, 100.0]
            .into_iter()
            .enumerate()
            .map(|(i, ms)| BenchSample::success(i, false, ms, 0, 10))
            .collect();
        let batch_b: Vec<BenchSample> = [20.0; 15]
            .into_iter()
            .enumerate()
            .map(|(i, ms)| BenchSample::success(i + 5, false, ms, 0, 10))
            .collect();
        let p95_a = compute_pooled_stats(&batch_a).p95_ms.unwrap(); // 100.0
        let p95_b = compute_pooled_stats(&batch_b).p95_ms.unwrap(); // 20.0
        let naive_avg_p95 = (p95_a + p95_b) / 2.0; // 60.0 (mathematically wrong!)

        let mut pooled = Vec::new();
        pooled.extend(batch_a);
        pooled.extend(batch_b);
        let pooled_stats = compute_pooled_stats(&pooled);
        // Sorted pooled (n=20): four 10s, fifteen 20s, one 100 -> rank 19 is 20.0, rank 20 is 100.0!
        assert_eq!(pooled_stats.p95_ms, Some(20.0));
        assert_eq!(pooled_stats.p99_ms, Some(100.0));
        assert_ne!(pooled_stats.p95_ms.unwrap(), naive_avg_p95);
        // 200 ops / (40 + 300 + 100 = 440 ms = 0.44 s)
        assert!((pooled_stats.ops_per_sec.unwrap() - (200.0 / 0.44)).abs() < 1e-9);
        assert_eq!(pooled_stats.throughput_mib_per_sec, None);
    }

    #[test]
    fn pooled_stats_returns_none_on_zero_successes_and_guards_anomalies() {
        // Empty slice.
        let empty = compute_pooled_stats(&[]);
        assert_eq!(empty.sample_count, 0);
        assert_eq!(empty.error_count, 0);
        assert_eq!(empty.cancelled_count, 0);
        assert_eq!(empty.min_ms, None);
        assert_eq!(empty.median_ms, None);
        assert_eq!(empty.p95_ms, None);
        assert_eq!(empty.p99_ms, None);
        assert_eq!(empty.max_ms, None);
        assert_eq!(empty.total_wall_ms, None);
        assert_eq!(empty.throughput_mib_per_sec, None);
        assert_eq!(empty.ops_per_sec, None);

        // Warmup-only + errors + cancellations + NaN/negative anomalies -> 0 successes, all None.
        let mixed_failures = vec![
            BenchSample::success(0, true, 5.0, 1024, 1),
            BenchSample::failure(1, false, 12.0, "codec missing"),
            BenchSample::cancelled(2, false, 3.0),
            BenchSample::success(3, false, f64::NAN, 1024, 1),
            BenchSample::success(4, false, -5.0, 1024, 1),
        ];
        let stats = compute_pooled_stats(&mixed_failures);
        assert_eq!(stats.sample_count, 0);
        assert_eq!(stats.error_count, 3); // explicit failure + NaN + negative duration
        assert_eq!(stats.cancelled_count, 1);
        assert_eq!(stats.min_ms, None);
        assert_eq!(stats.median_ms, None);
        assert_eq!(stats.p95_ms, None);
        assert_eq!(stats.p99_ms, None);
        assert_eq!(stats.max_ms, None);
        assert_eq!(stats.total_wall_ms, None);
        assert_eq!(stats.throughput_mib_per_sec, None);
        assert_eq!(stats.ops_per_sec, None);

        // Zero-duration sample: latencies are 0.0, but rates MUST remain None (never Infinity/NaN).
        let zero_dur = compute_pooled_stats(&[BenchSample::success(0, false, 0.0, 4096, 10)]);
        assert_eq!(zero_dur.sample_count, 1);
        assert_eq!(zero_dur.min_ms, Some(0.0));
        assert_eq!(zero_dur.throughput_mib_per_sec, None);
        assert_eq!(zero_dur.ops_per_sec, None);
    }

    #[test]
    fn run_archive_benchmark_interleaves_retains_zstd_errors_and_tags_probes() {
        let engine = MockBenchEngine::new(true);
        let config = BenchConfig {
            sample_bytes: 32 * 1024,
            warmup_rounds: 1,
            measured_rounds: 3,
            threads: 2,
            probe_candidates: 6,
        };
        let cancel = CancelToken::new();

        let report = run_archive_benchmark(&engine, &config, &cancel).unwrap();

        // Locked comparable conditions.
        assert_eq!(report.os, std::env::consts::OS);
        assert_eq!(report.arch, std::env::consts::ARCH);
        assert_eq!(
            report.flavor,
            if cfg!(feature = "foss") {
                "foss"
            } else {
                "full"
            }
        );
        assert_eq!(report.threads, 2);
        assert_eq!(report.sample_bytes, 32 * 1024);
        assert_eq!(report.corpus_seed, SYNTHETIC_CORPUS_SEED);
        assert_eq!(report.warmup_rounds, 1);
        assert_eq!(report.measured_rounds, 3);
        assert_eq!(report.probe_candidates, 6);
        assert!(report.interleaved);
        assert!(!report.cancelled);
        assert!(report.total_wall_ms >= 0.0);
        assert_eq!(report.cases.len(), 9);

        // Verify true interleaved execution: compress_lzma2 should NOT run 4 times consecutively.
        let trace = engine.trace.lock().unwrap();
        let lzma2_positions: Vec<usize> = trace
            .iter()
            .enumerate()
            .filter_map(|(idx, op)| (op == "compress_lzma2").then_some(idx))
            .collect();
        assert_eq!(lzma2_positions.len(), 4);
        for pair in lzma2_positions.windows(2) {
            assert!(
                pair[1] - pair[0] > 1,
                "expected interleaved rounds between compress_lzma2 calls, trace: {trace:?}"
            );
        }

        // Verify warmup/measured retention and stats across all cases.
        let find_case = |name: &str| {
            report
                .cases
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing case {name}"))
        };

        for case in &report.cases {
            assert_eq!(case.warmup_samples.len(), 1);
            assert_eq!(case.measured_samples.len(), 3);
            assert!(case.warmup_samples.iter().all(|s| s.is_warmup));
            assert!(case.measured_samples.iter().all(|s| !s.is_warmup));
        }

        // Zstd codec unavailable: errors gracefully retained, stats strictly None.
        for zstd_case in ["compress_7z_zstd", "extract_7z_zstd"] {
            let c = find_case(zstd_case);
            assert_eq!(c.stats.sample_count, 0);
            assert_eq!(c.stats.error_count, 3);
            assert_eq!(c.stats.cancelled_count, 0);
            assert_eq!(c.stats.median_ms, None);
            assert_eq!(c.stats.p95_ms, None);
            assert_eq!(c.stats.throughput_mib_per_sec, None);
            assert!(c.warmup_samples.iter().all(|s| !s.ok && s.error.is_some()));
        }

        // Byte-oriented successful cases report MiB/s (when duration > 0) and NEVER ops/sec.
        for ok_byte_case in [
            "compress_7z_lzma2",
            "extract_7z_lzma2",
            "compress_zip_deflate",
            "extract_zip_deflate",
            "hash_streaming_multi",
        ] {
            let c = find_case(ok_byte_case);
            assert_eq!(
                c.stats.sample_count, 3,
                "case {ok_byte_case} should succeed"
            );
            assert_eq!(c.stats.error_count, 0);
            assert_eq!(c.probe_mode, None);
            assert!(c.stats.median_ms.is_some());
            assert_eq!(c.stats.ops_per_sec, None);
        }

        // Password-probe cases explicitly tagged valid_match vs fast_fail_only, and separate from MiB/s.
        let hit = find_case("probe_encrypted_7z_hit");
        assert_eq!(hit.probe_mode, Some(ProbeBenchMode::ValidMatch));
        assert_eq!(hit.stats.sample_count, 3);
        assert_eq!(hit.stats.throughput_mib_per_sec, None);
        assert!(hit.stats.attempts_per_sec().is_some());

        let miss = find_case("probe_encrypted_7z_fast_fail");
        assert_eq!(miss.probe_mode, Some(ProbeBenchMode::FastFailOnly));
        assert_eq!(miss.stats.sample_count, 3);
        assert_eq!(miss.stats.throughput_mib_per_sec, None);
        assert!(miss.stats.attempts_per_sec().is_some());
        assert!(miss.measured_samples.iter().all(|s| s.ops_count == 6));

        // Ensure benchmark password never leaks into Debug, JSON, or Markdown output.
        let json = serde_json::to_string_pretty(&report).unwrap();
        let md = format_bench_markdown(&report);
        let dbg = format!("{report:?}");
        for rendered in [&json, &md, &dbg] {
            assert!(
                !rendered.contains(BENCH_ENCRYPTED_PASSWORD),
                "benchmark password leaked into rendered output"
            );
        }

        // JSON roundtrip integrity (tolerant of 1-ULP decimal-to-f64 parsing differences).
        let roundtripped: BenchReport = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtripped.os, report.os);
        assert_eq!(roundtripped.arch, report.arch);
        assert_eq!(roundtripped.flavor, report.flavor);
        assert_eq!(roundtripped.build_profile, report.build_profile);
        assert_eq!(roundtripped.git_commit, report.git_commit);
        assert_eq!(roundtripped.page_cache_state, report.page_cache_state);
        assert_eq!(roundtripped.threads, report.threads);
        assert_eq!(roundtripped.sample_bytes, report.sample_bytes);
        assert_eq!(roundtripped.corpus_seed, report.corpus_seed);
        assert_eq!(roundtripped.warmup_rounds, report.warmup_rounds);
        assert_eq!(roundtripped.measured_rounds, report.measured_rounds);
        assert_eq!(roundtripped.probe_candidates, report.probe_candidates);
        assert_eq!(roundtripped.interleaved, report.interleaved);
        assert_eq!(roundtripped.cancelled, report.cancelled);
        assert_eq!(roundtripped.notes, report.notes);
        assert!((roundtripped.total_wall_ms - report.total_wall_ms).abs() < 1e-9);
        assert_eq!(roundtripped.cases.len(), report.cases.len());
        for (a, b) in roundtripped.cases.iter().zip(report.cases.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.probe_mode, b.probe_mode);
            assert_eq!(a.warmup_samples.len(), b.warmup_samples.len());
            assert_eq!(a.measured_samples.len(), b.measured_samples.len());
            assert_eq!(a.stats.sample_count, b.stats.sample_count);
            assert_eq!(a.stats.error_count, b.stats.error_count);
            assert_eq!(a.stats.cancelled_count, b.stats.cancelled_count);
            for (ma, mb) in [
                (a.stats.min_ms, b.stats.min_ms),
                (a.stats.median_ms, b.stats.median_ms),
                (a.stats.p95_ms, b.stats.p95_ms),
                (a.stats.p99_ms, b.stats.p99_ms),
                (a.stats.max_ms, b.stats.max_ms),
                (a.stats.total_wall_ms, b.stats.total_wall_ms),
                (
                    a.stats.throughput_mib_per_sec,
                    b.stats.throughput_mib_per_sec,
                ),
                (a.stats.ops_per_sec, b.stats.ops_per_sec),
            ] {
                match (ma, mb) {
                    (Some(va), Some(vb)) => assert!((va - vb).abs() < 1e-9),
                    (None, None) => {}
                    _ => panic!(
                        "JSON roundtrip metric mismatch for {}: {ma:?} vs {mb:?}",
                        a.name
                    ),
                }
            }
        }

        // Markdown contains locked conditions, probe mode tags, unavailable markers, and caveats.
        assert!(md.contains("# SealBox Benchmark Report"));
        assert!(md.contains("`valid_match`"));
        assert!(md.contains("`fast_fail_only`"));
        assert!(md.contains("unavailable"));
        assert!(md.contains("warm_in_process_unflushed"));
        assert!(md.contains("zstd codec unavailable"));
        assert!(md.contains("fast failure is NOT a performance improvement"));
    }

    #[test]
    fn run_archive_benchmark_rejects_broken_probe_engine_fast_fail_illusion() {
        let mut engine = MockBenchEngine::new(false);
        engine.broken_probe = true;
        let config = BenchConfig {
            sample_bytes: 8 * 1024,
            warmup_rounds: 1,
            measured_rounds: 2,
            threads: 1,
            probe_candidates: 4,
        };

        let report = run_archive_benchmark(&engine, &config, &CancelToken::new()).unwrap();
        for probe_name in ["probe_encrypted_7z_hit", "probe_encrypted_7z_fast_fail"] {
            let c = report.cases.iter().find(|c| c.name == probe_name).unwrap();
            assert_eq!(
                c.stats.sample_count, 0,
                "broken probe engine must NEVER produce bogus fast-fail stats for {probe_name}"
            );
            assert_eq!(c.stats.error_count, 2);
            assert_eq!(c.stats.ops_per_sec, None);
        }
    }

    #[test]
    fn run_archive_benchmark_retains_cancellations_without_fabricating_zeros() {
        // 1. Pre-cancelled token: returns honest report with cancelled_count and None stats.
        let engine = MockBenchEngine::new(false);
        let config = BenchConfig {
            sample_bytes: 8 * 1024,
            warmup_rounds: 1,
            measured_rounds: 2,
            threads: 1,
            probe_candidates: 4,
        };
        let pre_cancelled = CancelToken::new();
        pre_cancelled.cancel();

        let report = run_archive_benchmark(&engine, &config, &pre_cancelled).unwrap();
        assert!(report.cancelled);
        for case in &report.cases {
            assert_eq!(case.warmup_samples.len(), 1);
            assert_eq!(case.measured_samples.len(), 2);
            assert_eq!(case.stats.sample_count, 0);
            assert_eq!(case.stats.cancelled_count, 2);
            assert_eq!(case.stats.min_ms, None);
            assert_eq!(case.stats.throughput_mib_per_sec, None);
            assert_eq!(case.stats.ops_per_sec, None);
        }
        let md = format_bench_markdown(&report);
        assert!(md.contains("**Cancelled**: `true`"));
        assert!(md.contains("unavailable"));

        // 2. Mid-run cancellation: retains already-completed samples plus cancelled samples.
        let mid_cancel = CancelToken::new();
        let mut mid_engine = MockBenchEngine::new(false);
        // Fixtures take ~6 calls (4 compress + 2 sanity test_password), so trigger after 12 calls.
        mid_engine.cancel_after_calls = Some((12, mid_cancel.clone()));
        let mid_report = run_archive_benchmark(&mid_engine, &config, &mid_cancel).unwrap();
        assert!(mid_report.cancelled);
        let total_cancelled: usize = mid_report
            .cases
            .iter()
            .map(|c| c.stats.cancelled_count)
            .sum();
        assert!(total_cancelled > 0);

        // 3. Invalid zero sample_bytes rejected cleanly.
        let bad_cfg = BenchConfig {
            sample_bytes: 0,
            ..BenchConfig::default()
        };
        assert!(run_archive_benchmark(&engine, &bad_cfg, &CancelToken::new()).is_err());
    }

    #[test]
    fn zero_threads_zero_measured_rounds_zero_probe_candidates_and_md_sanitization() {
        let engine = MockBenchEngine::new(false);
        let config = BenchConfig {
            sample_bytes: 4 * 1024,
            warmup_rounds: 1,
            measured_rounds: 0,
            threads: 0,
            probe_candidates: 0,
        };
        let mut report = run_archive_benchmark(&engine, &config, &CancelToken::new()).unwrap();
        assert!(report.threads >= 1);
        assert!(report.notes.iter().any(|n| n.contains("threads=0")));
        assert_eq!(report.probe_candidates, 0);
        for case in &report.cases {
            assert_eq!(case.warmup_samples.len(), 1);
            assert!(case.measured_samples.is_empty());
            assert_eq!(case.stats.sample_count, 0);
            assert_eq!(case.stats.min_ms, None);
            assert_eq!(case.stats.throughput_mib_per_sec, None);
            assert_eq!(case.stats.ops_per_sec, None);
        }
        // Probe cases with probe_candidates=0 retain explicit warmup error instead of fabricating 1.
        let hit = report
            .cases
            .iter()
            .find(|c| c.name == "probe_encrypted_7z_hit")
            .unwrap();
        assert!(!hit.warmup_samples[0].ok);

        // Verify Markdown escaping strips raw pipe/newline/control injection from error messages.
        report.cases[0].measured_samples.push(BenchSample::failure(
            1,
            false,
            1.5,
            "bad|cell\n\x1b[31mred\u{202E}spoof",
        ));
        let md = format_bench_markdown(&report);
        assert!(md.contains("bad\\|cell"));
        assert!(!md.contains('\x1b'));
        assert!(!md.contains('\u{202E}'));
        assert!(md.contains("\\x1B"));
        assert!(md.contains("\\u{202E}"));
    }
}
