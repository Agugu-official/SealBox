use std::borrow::Cow;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Result, SealBoxError,
    archive::CancelToken,
    engine::{ArchiveEngine, ArchiveSource},
    password::SecretPassword,
    security::is_symlink_or_reparse,
};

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

/// Default number of candidate passwords dispatched per parallel batch.
pub const DEFAULT_BATCH_SIZE: usize = 256;

/// Default interval (in completed attempts) between periodic checkpoint writes.
pub const DEFAULT_CHECKPOINT_INTERVAL_ATTEMPTS: u64 = 10_000;

const LOWER_CHARSET: &[char] = &[
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
    't', 'u', 'v', 'w', 'x', 'y', 'z',
];
const UPPER_CHARSET: &[char] = &[
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S',
    'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
];
const DIGIT_CHARSET: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];
/// Standard 33 printable ASCII symbols (`0x20..=0x7E` excluding ASCII alphanumerics).
const SYMBOL_CHARSET: &[char] = &[
    ' ', '!', '"', '#', '$', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/', ':', ';', '<',
    '=', '>', '?', '@', '[', '\\', ']', '^', '_', '`', '{', '|', '}', '~',
];

static CHECKPOINT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic mutation rule applied to dictionary / wordlist base words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleTransform {
    AsIs,
    Lowercase,
    Uppercase,
    Capitalize,
    Reverse,
    /// Replaces `a/A -> 4`, `e/E -> 3`, `i/I -> 1`, `o/O -> 0`, `s/S -> 5`.
    LeetSpeak,
}

impl RuleTransform {
    /// Applies this transformation rule to a candidate word.
    pub fn apply(&self, word: &str) -> String {
        match self {
            Self::AsIs => word.to_string(),
            Self::Lowercase => word.to_lowercase(),
            Self::Uppercase => word.to_uppercase(),
            Self::Capitalize => {
                let mut chars = word.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => {
                        let mut out = String::with_capacity(word.len());
                        for ch in first.to_uppercase() {
                            out.push(ch);
                        }
                        for ch in chars {
                            for lower in ch.to_lowercase() {
                                out.push(lower);
                            }
                        }
                        out
                    }
                }
            }
            Self::Reverse => word.chars().rev().collect(),
            Self::LeetSpeak => word
                .chars()
                .map(|c| match c {
                    'a' | 'A' => '4',
                    'e' | 'E' => '3',
                    'i' | 'I' => '1',
                    'o' | 'O' => '0',
                    's' | 'S' => '5',
                    other => other,
                })
                .collect(),
        }
    }

    fn fingerprint_tag(&self) -> u8 {
        match self {
            Self::AsIs => 1,
            Self::Lowercase => 2,
            Self::Uppercase => 3,
            Self::Capitalize => 4,
            Self::Reverse => 5,
            Self::LeetSpeak => 6,
        }
    }
}

/// Candidate generation strategy for built-in password recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryStrategy {
    /// Streams base words line-by-line from disk and applies `rules` (defaults to `[AsIs]` if empty).
    Dictionary {
        wordlist_path: PathBuf,
        rules: Vec<RuleTransform>,
    },
    /// Combinatorial mask attack supporting `?l`, `?u`, `?d`, `?s`, `?a`, `?1`, `??`, and literals.
    Mask {
        pattern: String,
        custom_charset: Option<String>,
    },
    /// In-memory candidate list with rule transforms (useful for programmatic or test batches).
    WordlistList {
        candidates: Vec<String>,
        rules: Vec<RuleTransform>,
    },
}

/// Configuration for [`run_password_recovery`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryConfig {
    pub strategy: RecoveryStrategy,
    /// Worker thread count (`0` = auto, capped at `std::thread::available_parallelism()`).
    pub threads: usize,
    /// Candidates dispatched per parallel batch (default: [`DEFAULT_BATCH_SIZE`]).
    pub batch_size: usize,
    /// Optional path for atomic JSON checkpoint persistence and automatic resume.
    pub checkpoint_path: Option<PathBuf>,
    /// Minimum completed attempts between periodic checkpoint writes (`0` disables periodic saves,
    /// while pause/cancellation still persists the latest safe watermark when `checkpoint_path` is set).
    pub checkpoint_interval_attempts: u64,
    /// Optional archive entry index to target for fastest in-memory password verification.
    pub target_entry_index: Option<u32>,
}

impl RecoveryConfig {
    pub fn new(strategy: RecoveryStrategy) -> Self {
        Self {
            strategy,
            threads: 0,
            batch_size: DEFAULT_BATCH_SIZE,
            checkpoint_path: None,
            checkpoint_interval_attempts: DEFAULT_CHECKPOINT_INTERVAL_ATTEMPTS,
            target_entry_index: None,
        }
    }

    /// Resolves effective worker concurrency (`0` -> `available_parallelism()`, capped safely).
    pub fn effective_threads(&self) -> usize {
        let max_hw = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        if self.threads == 0 {
            max_hw
        } else {
            self.threads.clamp(1, max_hw.max(64))
        }
    }

    /// Resolves effective batch size (`0` falls back to [`DEFAULT_BATCH_SIZE`], capped at
    /// [`MAX_RECOVERY_BATCH_SIZE`] to prevent unbounded allocations from untrusted JSON).
    pub fn effective_batch_size(&self) -> usize {
        if self.batch_size == 0 {
            DEFAULT_BATCH_SIZE
        } else {
            self.batch_size.min(MAX_RECOVERY_BATCH_SIZE)
        }
    }
}

/// Hard upper bound on candidate batch size to guard against OOM when deserializing untrusted configs.
pub const MAX_RECOVERY_BATCH_SIZE: usize = 65_536;
/// Hard upper bound on checkpoint JSON file size (16 MiB).
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

/// Persistent resume checkpoint written atomically via temp file + rename.
///
/// Never stores raw passwords or candidate plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCheckpoint {
    pub strategy_fingerprint: String,
    pub completed_attempts: u64,
    pub resume_cursor: u64,
    pub updated_unix_secs: i64,
}

impl RecoveryCheckpoint {
    /// Atomically persists the checkpoint to `path` by creating an exclusive sibling temporary
    /// file (`create_new(true)` + random CSPRNG nonce + Unix `0o600` + non-following flags),
    /// writing + syncing it, and renaming it into place.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        if path.as_os_str().is_empty() {
            return Err(SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "recovery checkpoint path must not be empty",
            )));
        }

        match fs::symlink_metadata(path) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                return Err(SealBoxError::UnsafePath(format!(
                    "refusing to overwrite symlink or reparse point checkpoint: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(SealBoxError::Io(err)),
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let payload = serde_json::to_vec_pretty(self).map_err(|e| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("failed to serialize recovery checkpoint: {e}"),
            ))
        })?;

        let (tmp_path, mut file) = create_exclusive_temp_file(path)?;

        let write_result = (|| -> std::io::Result<()> {
            let fd_meta = file.metadata()?;
            if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "checkpoint temporary path is not a regular file: {}",
                        tmp_path.display()
                    ),
                ));
            }
            file.write_all(&payload)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(SealBoxError::Io(err));
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SealBoxError::Io(err));
        }

        Ok(())
    }

    /// Loads an existing checkpoint from `path`, returning `Ok(None)` if the file does not exist.
    ///
    /// Rejects symlinks/reparse points and enforces a strict size cap to prevent OOM.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        use std::io::Read as _;

        let file = match crate::security::open_regular_file_read_no_follow(path) {
            Ok(f) => f,
            Err(SealBoxError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };

        let mut bytes = Vec::new();
        file.take(MAX_CHECKPOINT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
            return Err(SealBoxError::LimitExceeded(format!(
                "recovery checkpoint exceeds maximum allowed size ({MAX_CHECKPOINT_BYTES} bytes)"
            )));
        }

        let checkpoint: Self = serde_json::from_slice(&bytes).map_err(|e| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("failed to parse recovery checkpoint: {e}"),
            ))
        })?;
        Ok(Some(checkpoint))
    }
}

/// Progress snapshot reported during [`run_password_recovery`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryProgress {
    /// Cumulative attempts completed across resumed and current runs.
    pub attempts: u64,
    /// Estimated total keyspace size when known and representable in `u64`.
    pub total_estimated: Option<u64>,
    /// Measured throughput (attempts per second) for the current recovery invocation.
    pub attempts_per_sec: f64,
    /// Strictly redacted sample indicator (e.g. `"len=6"`); never contains raw password characters.
    pub current_sample_masked: String,
}

/// Final result returned by [`run_password_recovery`].
#[derive(Debug, Clone)]
pub struct RecoveryOutcome {
    /// Matched password wrapped in [`SecretPassword`] (`ZeroizeOnDrop`), if recovered.
    pub found_password: Option<SecretPassword>,
    /// Number of candidate verifications executed during this invocation.
    pub attempts: u64,
    /// Wall-clock duration of this invocation in milliseconds.
    pub elapsed_ms: u64,
    /// Whether recovery stopped due to external cancellation.
    pub cancelled: bool,
    /// Starting candidate cursor (non-zero when resumed from a matching checkpoint).
    pub resumed_from: u64,
}

/// Exact combinatorial mask generator with O(1) index-to-candidate mapping and overflow-safe keyspace sizing.
///
/// Supported placeholders:
/// - `?l`: lowercase ASCII letters (`a-z`, 26)
/// - `?u`: uppercase ASCII letters (`A-Z`, 26)
/// - `?d`: ASCII digits (`0-9`, 10)
/// - `?s`: printable ASCII symbols (33)
/// - `?a`: all printable ASCII characters (`0x20..=0x7E`, 95)
/// - `?1`: deduplicated characters from `custom_charset`
/// - `??`: literal `'?'`
/// - any other character: literal character
#[derive(Debug, Clone)]
pub struct MaskGenerator {
    positions: Vec<Vec<char>>,
    total_space: Option<u64>,
}

impl MaskGenerator {
    /// Parses a mask pattern and optional custom charset (`?1`) into a compiled generator.
    pub fn parse(pattern: &str, custom_charset: Option<&str>) -> Result<Self> {
        if pattern.is_empty() {
            return Err(SealBoxError::UnsupportedFormat(
                "mask pattern cannot be empty".into(),
            ));
        }

        let custom_chars: Option<Vec<char>> = custom_charset.map(dedup_chars_preserve_order);
        let mut positions: Vec<Vec<char>> = Vec::new();
        let mut chars = pattern.chars();

        while let Some(ch) = chars.next() {
            if ch != '?' {
                positions.push(vec![ch]);
                continue;
            }

            let Some(token) = chars.next() else {
                return Err(SealBoxError::UnsupportedFormat(
                    "dangling '?' at end of mask pattern".into(),
                ));
            };

            match token {
                'l' => positions.push(LOWER_CHARSET.to_vec()),
                'u' => positions.push(UPPER_CHARSET.to_vec()),
                'd' => positions.push(DIGIT_CHARSET.to_vec()),
                's' => positions.push(SYMBOL_CHARSET.to_vec()),
                'a' => positions.push((0x20u8..=0x7Eu8).map(char::from).collect()),
                '1' => match &custom_chars {
                    Some(cs) if !cs.is_empty() => positions.push(cs.clone()),
                    _ => {
                        return Err(SealBoxError::UnsupportedFormat(
                            "mask pattern uses '?1' but custom_charset is missing or empty".into(),
                        ));
                    }
                },
                '?' => positions.push(vec!['?']),
                other => {
                    return Err(SealBoxError::UnsupportedFormat(format!(
                        "unknown mask placeholder '?{other}'"
                    )));
                }
            }
        }

        let total = positions
            .iter()
            .try_fold(1u64, |acc, charset| acc.checked_mul(charset.len() as u64));

        Ok(Self {
            positions,
            total_space: total,
        })
    }

    /// Returns the exact total keyspace size, or `None` if it exceeds `u64::MAX`.
    pub fn total_space(&self) -> Option<u64> {
        self.total_space
    }

    /// Returns the character length of every candidate produced by this mask.
    pub fn char_len(&self) -> usize {
        self.positions.len()
    }

    /// Computes the `index`-th candidate in O(pattern_len) time (O(1) w.r.t. keyspace size).
    ///
    /// Works even when `total_space()` overflows `u64` (for all indices `0..=u64::MAX`).
    /// Returns `None` if `index` is at or beyond `total_space()`.
    pub fn nth(&self, index: u64) -> Option<String> {
        if let Some(total) = self.total_space {
            if index >= total {
                return None;
            }
        }

        let mut rem = index;
        let mut out_chars = Zeroizing::new(vec!['\0'; self.positions.len()]);
        for (slot, charset) in self.positions.iter().enumerate().rev() {
            let radix = charset.len() as u64;
            let digit = (rem % radix) as usize;
            rem /= radix;
            out_chars[slot] = charset[digit];
        }

        if rem != 0 {
            out_chars.zeroize();
            return None;
        }

        let candidate: String = out_chars.iter().copied().collect();
        out_chars.zeroize();
        Some(candidate)
    }
}

/// Computes a deterministic, password-safe fingerprint for a recovery run so checkpoints
/// are only resumed against a matching `(source, strategy, target_entry_index)` tuple.
pub fn compute_strategy_fingerprint(
    source: &ArchiveSource,
    strategy: &RecoveryStrategy,
    target_entry_index: Option<u32>,
) -> String {
    let mut hasher = Fnv1a128::new();
    hasher.update_field(b"sealbox-recovery-v1");

    match source {
        ArchiveSource::Path(path) => {
            hasher.update_field(b"source:path");
            hasher.update_field(path.as_bytes());
        }
        #[cfg(unix)]
        ArchiveSource::FileDescriptor { display_name, .. } => {
            hasher.update_field(b"source:fd");
            hasher.update_field(display_name.as_bytes());
        }
    }

    match target_entry_index {
        Some(idx) => {
            hasher.update_field(b"entry:some");
            hasher.update_u64(u64::from(idx));
        }
        None => hasher.update_field(b"entry:none"),
    }

    match strategy {
        RecoveryStrategy::Dictionary {
            wordlist_path,
            rules,
        } => {
            hasher.update_field(b"strategy:dict");
            hasher.update_field(wordlist_path.to_string_lossy().as_bytes());
            hash_rules(&mut hasher, rules);
        }
        RecoveryStrategy::Mask {
            pattern,
            custom_charset,
        } => {
            hasher.update_field(b"strategy:mask");
            hasher.update_field(pattern.as_bytes());
            match custom_charset {
                Some(cs) => {
                    hasher.update_field(b"custom:some");
                    hasher.update_field(cs.as_bytes());
                }
                None => hasher.update_field(b"custom:none"),
            }
        }
        RecoveryStrategy::WordlistList { candidates, rules } => {
            hasher.update_field(b"strategy:list");
            hasher.update_u64(candidates.len() as u64);
            for word in candidates {
                hasher.update_field(word.as_bytes());
            }
            hash_rules(&mut hasher, rules);
        }
    }

    hasher.finish_hex()
}

/// Runs parallel zero-disk password recovery against [`ArchiveEngine::test_password`].
///
/// Streams candidates in bounded batches into a dedicated `rayon` pool, stops all workers
/// immediately via [`CancelToken`] on first match or external cancellation, periodically saves
/// lossless high-watermark checkpoints when configured, and wraps any recovered password in
/// [`SecretPassword`] (`ZeroizeOnDrop`).
pub fn run_password_recovery(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    config: &RecoveryConfig,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(RecoveryProgress) + Send + Sync),
) -> Result<RecoveryOutcome> {
    let started = Instant::now();
    let fingerprint =
        compute_strategy_fingerprint(source, &config.strategy, config.target_entry_index);

    let (resumed_from, checkpoint_base_attempts) = match &config.checkpoint_path {
        Some(cp_path) => match RecoveryCheckpoint::load(cp_path)? {
            Some(cp) if cp.strategy_fingerprint == fingerprint => {
                (cp.resume_cursor, cp.completed_attempts)
            }
            _ => (0, 0),
        },
        None => (0, 0),
    };

    let mut stream = CandidateStream::open(&config.strategy, resumed_from)?;
    let total_estimated = stream.total_estimated();

    if cancel.is_cancelled() {
        return Ok(RecoveryOutcome {
            found_password: None,
            attempts: 0,
            elapsed_ms: elapsed_ms_u64(&started),
            cancelled: true,
            resumed_from,
        });
    }

    let threads = config.effective_threads();
    let batch_size = config.effective_batch_size();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| SealBoxError::Engine {
            code: -1,
            message: format!("failed to create recovery thread pool: {e}"),
        })?;

    let mut batch: Vec<SecretPassword> = Vec::with_capacity(batch_size);
    let mut completed_cursor: u64 = resumed_from;
    let mut run_attempts: u64 = 0;
    let mut last_checkpoint_attempts: u64 = 0;

    loop {
        if cancel.is_cancelled() {
            break;
        }

        batch.clear();
        stream.fill_batch(batch_size, &mut batch)?;
        if batch.is_empty() {
            break;
        }

        let sample_masked = batch
            .last()
            .map(|c| mask_candidate_sample(c.expose()))
            .unwrap_or_else(|| "len=0".to_string());

        let batch_len = batch.len() as u64;
        let local_cancel = CancelToken::new();
        let batch_attempts = AtomicU64::new(0);
        let winner: Mutex<Option<SecretPassword>> = Mutex::new(None);
        let fatal_error: Mutex<Option<SealBoxError>> = Mutex::new(None);

        pool.install(|| {
            batch.par_iter().for_each(|candidate| {
                if cancel.is_cancelled() || local_cancel.is_cancelled() {
                    local_cancel.cancel();
                    return;
                }

                let test_res = engine.test_password(
                    source,
                    candidate.expose(),
                    config.target_entry_index,
                    &local_cancel,
                );

                match test_res {
                    Ok(true) => {
                        batch_attempts.fetch_add(1, Ordering::Relaxed);
                        local_cancel.cancel();
                        let mut guard = winner.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none() {
                            *guard = Some(candidate.clone());
                        }
                    }
                    Ok(false)
                    | Err(SealBoxError::InvalidPassword)
                    | Err(SealBoxError::PasswordRequired) => {
                        batch_attempts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(SealBoxError::Cancelled) => {
                        local_cancel.cancel();
                    }
                    Err(err) => {
                        local_cancel.cancel();
                        let mut guard = fatal_error.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none() {
                            *guard = Some(err);
                        }
                    }
                }
            });
        });

        let tested_in_batch = batch_attempts.load(Ordering::Relaxed);
        run_attempts = run_attempts.saturating_add(tested_in_batch);

        if let Some(err) = fatal_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
            if let Some(cp_path) = &config.checkpoint_path {
                if completed_cursor > resumed_from {
                    let cp = build_checkpoint(
                        &fingerprint,
                        checkpoint_base_attempts,
                        resumed_from,
                        completed_cursor,
                    );
                    let _ = cp.save_atomic(cp_path);
                }
            }
            return Err(err);
        }

        if let Some(found) = winner.into_inner().unwrap_or_else(|e| e.into_inner()) {
            emit_progress(
                on_progress,
                checkpoint_base_attempts.saturating_add(run_attempts),
                total_estimated,
                run_attempts,
                &started,
                mask_candidate_sample(found.expose()),
            );

            if let Some(cp_path) = &config.checkpoint_path {
                let _ = fs::remove_file(cp_path);
            }

            return Ok(RecoveryOutcome {
                found_password: Some(found),
                attempts: run_attempts,
                elapsed_ms: elapsed_ms_u64(&started),
                cancelled: false,
                resumed_from,
            });
        }

        // Advance the lossless contiguous watermark only if every item in the batch finished.
        if tested_in_batch == batch_len {
            completed_cursor = completed_cursor.saturating_add(batch_len);
        }

        emit_progress(
            on_progress,
            checkpoint_base_attempts.saturating_add(run_attempts),
            total_estimated,
            run_attempts,
            &started,
            sample_masked,
        );

        if cancel.is_cancelled() {
            break;
        }

        if let Some(cp_path) = &config.checkpoint_path {
            if config.checkpoint_interval_attempts > 0
                && run_attempts.saturating_sub(last_checkpoint_attempts)
                    >= config.checkpoint_interval_attempts
            {
                let cp = build_checkpoint(
                    &fingerprint,
                    checkpoint_base_attempts,
                    resumed_from,
                    completed_cursor,
                );
                cp.save_atomic(cp_path)?;
                last_checkpoint_attempts = run_attempts;
            }
        }
    }

    batch.clear();
    let was_cancelled = cancel.is_cancelled();

    if let Some(cp_path) = &config.checkpoint_path {
        if was_cancelled || completed_cursor > resumed_from {
            let cp = build_checkpoint(
                &fingerprint,
                checkpoint_base_attempts,
                resumed_from,
                completed_cursor,
            );
            cp.save_atomic(cp_path)?;
        }
    }

    Ok(RecoveryOutcome {
        found_password: None,
        attempts: run_attempts,
        elapsed_ms: elapsed_ms_u64(&started),
        cancelled: was_cancelled,
        resumed_from,
    })
}

/// Strictly redacts any candidate string to its character length (`len=N`) so raw password
/// characters can never leak into progress callbacks, UI labels, or logs.
fn mask_candidate_sample(candidate: &str) -> String {
    format!("len={}", candidate.chars().count())
}

fn emit_progress(
    on_progress: &(dyn Fn(RecoveryProgress) + Send + Sync),
    cumulative_attempts: u64,
    total_estimated: Option<u64>,
    run_attempts: u64,
    started: &Instant,
    current_sample_masked: String,
) {
    let elapsed_secs = started.elapsed().as_secs_f64();
    let attempts_per_sec = if elapsed_secs > 0.0 {
        (run_attempts as f64) / elapsed_secs
    } else {
        0.0
    };

    on_progress(RecoveryProgress {
        attempts: cumulative_attempts,
        total_estimated,
        attempts_per_sec,
        current_sample_masked,
    });
}

fn build_checkpoint(
    fingerprint: &str,
    checkpoint_base_attempts: u64,
    resumed_from: u64,
    completed_cursor: u64,
) -> RecoveryCheckpoint {
    let delta = completed_cursor.saturating_sub(resumed_from);
    RecoveryCheckpoint {
        strategy_fingerprint: fingerprint.to_string(),
        completed_attempts: checkpoint_base_attempts.saturating_add(delta),
        resume_cursor: completed_cursor,
        updated_unix_secs: current_unix_secs(),
    }
}

fn elapsed_ms_u64(started: &Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex_nonce() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_temp_path(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = CHECKPOINT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = random_hex_nonce();
    let mut name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("recovery_checkpoint"));
    name.push(format!(".tmp.{pid}.{seq}.{nonce}"));
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn create_exclusive_temp_file(target: &Path) -> Result<(PathBuf, File)> {
    const MAX_ATTEMPTS: usize = 8;
    for attempt in 0..MAX_ATTEMPTS {
        let tmp_path = build_temp_path(target);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(unix_o_nofollow());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }
        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_ATTEMPTS => {
                continue;
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        }
    }
    Err(SealBoxError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "failed to create unique recovery checkpoint temporary file",
    )))
}

fn dedup_chars_preserve_order(input: &str) -> Vec<char> {
    let mut out = Vec::new();
    for ch in input.chars() {
        if !out.contains(&ch) {
            out.push(ch);
        }
    }
    out
}

fn effective_rules(rules: &[RuleTransform]) -> Vec<RuleTransform> {
    if rules.is_empty() {
        vec![RuleTransform::AsIs]
    } else {
        rules.to_vec()
    }
}

fn expand_word_into_queue(
    word: &str,
    rules: &[RuleTransform],
    pending: &mut VecDeque<SecretPassword>,
) {
    if rules.is_empty() {
        pending.push_back(SecretPassword::new(word));
        return;
    }

    let mut seen: Vec<SecretPassword> = Vec::with_capacity(rules.len());
    for rule in rules {
        let variant = SecretPassword::new(rule.apply(word));
        if !seen
            .iter()
            .any(|existing| existing.expose() == variant.expose())
        {
            seen.push(variant);
        }
    }

    pending.extend(seen);
}

enum CandidateStream<'a> {
    Mask {
        generator: MaskGenerator,
        cursor: u64,
        exhausted: bool,
    },
    Dictionary {
        reader: BufReader<File>,
        line_buf: Vec<u8>,
        rules: Vec<RuleTransform>,
        pending: VecDeque<SecretPassword>,
        eof: bool,
    },
    WordlistList {
        candidates: &'a [String],
        word_index: usize,
        rules: Vec<RuleTransform>,
        pending: VecDeque<SecretPassword>,
    },
}

impl Drop for CandidateStream<'_> {
    fn drop(&mut self) {
        if let Self::Dictionary { line_buf, .. } = self {
            line_buf.zeroize();
        }
    }
}

/// Maximum byte length allowed for a single line in a dictionary wordlist (64 KiB).
/// Prevents unbounded OOM allocation when a malicious or binary file lacks newline delimiters.
const MAX_WORDLIST_LINE_BYTES: usize = 64 * 1024;

/// Reads a single `\n`-delimited line from `reader` into `line_buf` while strictly bounding
/// memory growth to `max_bytes`. Zeroizes `line_buf` immediately on cap breach.
fn read_wordlist_line_bounded(
    reader: &mut BufReader<File>,
    line_buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(SealBoxError::Io(err)),
        };
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > max_bytes {
                line_buf.zeroize();
                line_buf.clear();
                return Err(SealBoxError::LimitExceeded(format!(
                    "dictionary wordlist line exceeds maximum allowed length ({max_bytes} bytes)"
                )));
            }
            line_buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let avail_len = available.len();
        if total.saturating_add(avail_len) > max_bytes {
            line_buf.zeroize();
            line_buf.clear();
            return Err(SealBoxError::LimitExceeded(format!(
                "dictionary wordlist line exceeds maximum allowed length ({max_bytes} bytes)"
            )));
        }
        line_buf.extend_from_slice(available);
        reader.consume(avail_len);
        total += avail_len;
    }
}

impl<'a> CandidateStream<'a> {
    fn open(strategy: &'a RecoveryStrategy, resume_cursor: u64) -> Result<Self> {
        let mut stream = match strategy {
            RecoveryStrategy::Mask {
                pattern,
                custom_charset,
            } => {
                let generator = MaskGenerator::parse(pattern, custom_charset.as_deref())?;
                let exhausted = match generator.total_space() {
                    Some(total) => resume_cursor >= total,
                    None => false,
                };
                // O(1) seek straight to `resume_cursor`!
                return Ok(Self::Mask {
                    generator,
                    cursor: resume_cursor,
                    exhausted,
                });
            }
            RecoveryStrategy::Dictionary {
                wordlist_path,
                rules,
            } => {
                let file = crate::security::open_regular_file_read_no_follow(wordlist_path)?;
                Self::Dictionary {
                    reader: BufReader::new(file),
                    line_buf: Vec::with_capacity(256),
                    rules: effective_rules(rules),
                    pending: VecDeque::new(),
                    eof: false,
                }
            }
            RecoveryStrategy::WordlistList { candidates, rules } => Self::WordlistList {
                candidates: candidates.as_slice(),
                word_index: 0,
                rules: effective_rules(rules),
                pending: VecDeque::new(),
            },
        };

        stream.skip_candidates(resume_cursor)?;
        Ok(stream)
    }

    fn total_estimated(&self) -> Option<u64> {
        match self {
            Self::Mask { generator, .. } => generator.total_space(),
            Self::Dictionary { .. } => None,
            Self::WordlistList {
                candidates, rules, ..
            } => (candidates.len() as u64).checked_mul(rules.len().max(1) as u64),
        }
    }

    fn skip_candidates(&mut self, count: u64) -> Result<()> {
        for _ in 0..count {
            if self.next_candidate()?.is_none() {
                break;
            }
        }
        Ok(())
    }

    fn fill_batch(&mut self, max_items: usize, out: &mut Vec<SecretPassword>) -> Result<()> {
        for _ in 0..max_items {
            match self.next_candidate()? {
                Some(candidate) => out.push(candidate),
                None => break,
            }
        }
        Ok(())
    }

    fn next_candidate(&mut self) -> Result<Option<SecretPassword>> {
        match self {
            Self::Mask {
                generator,
                cursor,
                exhausted,
            } => {
                if *exhausted {
                    return Ok(None);
                }
                let Some(candidate) = generator.nth(*cursor) else {
                    *exhausted = true;
                    return Ok(None);
                };
                match cursor.checked_add(1) {
                    Some(next) => *cursor = next,
                    None => *exhausted = true,
                }
                Ok(Some(SecretPassword::new(candidate)))
            }
            Self::Dictionary {
                reader,
                line_buf,
                rules,
                pending,
                eof,
            } => {
                loop {
                    if let Some(next) = pending.pop_front() {
                        return Ok(Some(next));
                    }
                    if *eof {
                        return Ok(None);
                    }

                    line_buf.zeroize();
                    line_buf.clear();
                    let bytes_read =
                        read_wordlist_line_bounded(reader, line_buf, MAX_WORDLIST_LINE_BYTES)?;
                    if bytes_read == 0 {
                        *eof = true;
                        return Ok(None);
                    }

                    let mut decoded = String::from_utf8_lossy(line_buf);
                    let trimmed = decoded.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        expand_word_into_queue(trimmed, rules, pending);
                    }
                    if let Cow::Owned(ref mut owned) = decoded {
                        owned.zeroize();
                    }
                }
            }
            Self::WordlistList {
                candidates,
                word_index,
                rules,
                pending,
            } => loop {
                if let Some(next) = pending.pop_front() {
                    return Ok(Some(next));
                }
                if *word_index >= candidates.len() {
                    return Ok(None);
                }
                let word = &candidates[*word_index];
                *word_index += 1;
                if word.is_empty() {
                    continue;
                }
                expand_word_into_queue(word, rules, pending);
            },
        }
    }
}

/// Deterministic, dependency-free 128-bit FNV-1a hasher for checkpoint strategy fingerprinting.
struct Fnv1a128 {
    state: u128,
}

impl Fnv1a128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    fn new() -> Self {
        Self {
            state: Self::OFFSET_BASIS,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u128::from(byte);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }

    fn update_u64(&mut self, val: u64) {
        self.update(&val.to_le_bytes());
    }

    fn update_field(&mut self, bytes: &[u8]) {
        self.update_u64(bytes.len() as u64);
        self.update(bytes);
    }

    fn finish_hex(&self) -> String {
        format!("fnv1a128:{:032x}", self.state)
    }
}

fn hash_rules(hasher: &mut Fnv1a128, rules: &[RuleTransform]) {
    let normalized = effective_rules(rules);
    hasher.update_u64(normalized.len() as u64);
    for rule in normalized {
        hasher.update(&[rule.fingerprint_tag()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, CompressItem, CompressOptions, ExtractOptions,
        ProgressEvent,
    };

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sealbox_recovery_{prefix}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MockArchiveEngine {
        target_password: String,
        delay: Duration,
        calls: AtomicU64,
        tested_candidates: Mutex<Vec<String>>,
        fatal_on_call: Option<u64>,
    }

    impl MockArchiveEngine {
        fn new(target_password: impl Into<String>) -> Self {
            Self {
                target_password: target_password.into(),
                delay: Duration::ZERO,
                calls: AtomicU64::new(0),
                tested_candidates: Mutex::new(Vec::new()),
                fatal_on_call: None,
            }
        }

        fn with_delay(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        fn with_fatal_on_call(mut self, call_number: u64) -> Self {
            self.fatal_on_call = Some(call_number);
            self
        }

        fn call_count(&self) -> u64 {
            self.calls.load(Ordering::Relaxed)
        }

        fn tested_set(&self) -> HashSet<String> {
            self.tested_candidates
                .lock()
                .unwrap()
                .iter()
                .cloned()
                .collect()
        }
    }

    impl ArchiveEngine for MockArchiveEngine {
        fn inspect(&self, _source: &ArchiveSource, _password: Option<&str>) -> Result<ArchiveSummary> {
            Ok(ArchiveSummary {
                format: ArchiveFormat::SevenZip,
                entry_count: 1,
                total_uncompressed_size: 16,
                total_packed_size: 16,
                has_encrypted_headers: true,
                has_encrypted_entries: true,
                is_solid: false,
            })
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Ok(vec![ArchiveEntry {
                index: 0,
                path: "secret.txt".into(),
                is_dir: false,
                size: 16,
                packed_size: 16,
                modified_unix_secs: None,
                crc32: None,
                is_encrypted: true,
                is_symlink: false,
            }])
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            cancel: &CancelToken,
        ) -> Result<bool> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
            }

            let call_num = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(fail_at) = self.fatal_on_call {
                if call_num >= fail_at {
                    return Err(SealBoxError::CorruptArchive("mock fatal read error".into()));
                }
            }

            self.tested_candidates
                .lock()
                .unwrap()
                .push(password.to_string());
            Ok(password == self.target_password)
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
    }

    #[test]
    fn mask_generator_space_and_o1_indexing() {
        let mask_gen = MaskGenerator::parse("pw-?l?d", None).unwrap();
        assert_eq!(mask_gen.total_space(), Some(260));
        assert_eq!(mask_gen.char_len(), 5);
        assert_eq!(mask_gen.nth(0).as_deref(), Some("pw-a0"));
        assert_eq!(mask_gen.nth(9).as_deref(), Some("pw-a9"));
        assert_eq!(mask_gen.nth(10).as_deref(), Some("pw-b0"));
        assert_eq!(mask_gen.nth(259).as_deref(), Some("pw-z9"));
        assert_eq!(mask_gen.nth(260), None);

        // Verify all placeholder cardinalities, custom charset dedup, and `??` escape.
        assert_eq!(MaskGenerator::parse("?l", None).unwrap().total_space(), Some(26));
        assert_eq!(MaskGenerator::parse("?u", None).unwrap().total_space(), Some(26));
        assert_eq!(MaskGenerator::parse("?d", None).unwrap().total_space(), Some(10));
        assert_eq!(MaskGenerator::parse("?s", None).unwrap().total_space(), Some(33));
        assert_eq!(MaskGenerator::parse("?a", None).unwrap().total_space(), Some(95));

        let custom = MaskGenerator::parse("a???1", Some("xxy")).unwrap();
        assert_eq!(custom.total_space(), Some(2));
        assert_eq!(custom.nth(0).as_deref(), Some("a?x"));
        assert_eq!(custom.nth(1).as_deref(), Some("a?y"));
        assert_eq!(custom.nth(2), None);

        // Literal `??` followed by literal `d`.
        let escaped = MaskGenerator::parse("p??d", None).unwrap();
        assert_eq!(escaped.total_space(), Some(1));
        assert_eq!(escaped.nth(0).as_deref(), Some("p?d"));
        assert_eq!(escaped.nth(1), None);
    }

    #[test]
    fn mask_generator_handles_u64_overflow_and_invalid_patterns() {
        // 95^10 overflows u64::MAX (~5.98e19 > 1.84e19), so total_space() must be None,
        // while O(1) nth() still works cleanly for arbitrary u64 indices.
        let huge = MaskGenerator::parse("?a?a?a?a?a?a?a?a?a?a", None).unwrap();
        assert_eq!(huge.total_space(), None);
        assert_eq!(huge.nth(0).as_deref(), Some("          "));
        let sample = huge.nth(1_000_000).unwrap();
        assert_eq!(sample.chars().count(), 10);

        // Invalid patterns must be rejected.
        assert!(MaskGenerator::parse("", None).is_err());
        assert!(MaskGenerator::parse("abc?", None).is_err());
        assert!(MaskGenerator::parse("?z", None).is_err());
        assert!(MaskGenerator::parse("?1", None).is_err());
        assert!(MaskGenerator::parse("?1", Some("")).is_err());
    }

    #[test]
    fn rule_transforms_and_dictionary_recovery() {
        assert_eq!(RuleTransform::AsIs.apply("SealBox"), "SealBox");
        assert_eq!(RuleTransform::Lowercase.apply("SealBox"), "sealbox");
        assert_eq!(RuleTransform::Uppercase.apply("SealBox"), "SEALBOX");
        assert_eq!(RuleTransform::Capitalize.apply("sEALbOX"), "Sealbox");
        assert_eq!(RuleTransform::Capitalize.apply(""), "");
        assert_eq!(RuleTransform::Reverse.apply("SealBox"), "xoBlaeS");
        assert_eq!(RuleTransform::LeetSpeak.apply("SealBox"), "534lB0x");

        let dir = TempTestDir::new("dict");
        let wordlist = dir.path().join("words.txt");
        fs::write(&wordlist, "alpha\r\n\r\nsecret\nomega\n").unwrap();

        // Target is LeetSpeak("secret") == "53cr3t".
        let engine = MockArchiveEngine::new("53cr3t");
        let source = ArchiveSource::Path("locked.7z".into());
        let mut config = RecoveryConfig::new(RecoveryStrategy::Dictionary {
            wordlist_path: wordlist,
            rules: vec![
                RuleTransform::AsIs,
                RuleTransform::Uppercase,
                RuleTransform::Capitalize,
                RuleTransform::Reverse,
                RuleTransform::LeetSpeak,
            ],
        });
        config.threads = 2;
        config.batch_size = 4;

        let cancel = CancelToken::new();
        let samples = Arc::new(Mutex::new(Vec::<String>::new()));
        let samples_cb = Arc::clone(&samples);

        let outcome = run_password_recovery(&engine, &source, &config, &cancel, &move |p| {
            samples_cb.lock().unwrap().push(p.current_sample_masked);
        })
        .unwrap();

        assert!(!outcome.cancelled);
        assert_eq!(outcome.resumed_from, 0);
        assert_eq!(
            outcome.found_password.as_ref().map(SecretPassword::expose),
            Some("53cr3t")
        );

        // Verify progress masking never leaked raw password text.
        let recorded = samples.lock().unwrap();
        assert!(!recorded.is_empty());
        for masked in recorded.iter() {
            assert!(masked.starts_with("len="), "unexpected mask: {masked}");
            assert!(!masked.contains("53cr3t"));
            assert!(!masked.contains("secret"));
        }

        // Missing dictionary returns NotFound.
        let missing_cfg = RecoveryConfig::new(RecoveryStrategy::Dictionary {
            wordlist_path: dir.path().join("does_not_exist.txt"),
            rules: vec![],
        });
        let err = run_password_recovery(&engine, &source, &missing_cfg, &cancel, &|_| {})
            .unwrap_err();
        assert!(matches!(err, SealBoxError::NotFound(_)));
    }

    #[test]
    fn parallel_match_triggers_immediate_cancellation() {
        // 10,000 candidates (`0000`..`9999`), match very early at `"0012"`.
        let engine = MockArchiveEngine::new("0012").with_delay(Duration::from_millis(2));
        let source = ArchiveSource::Path("parallel.7z".into());
        let mut config = RecoveryConfig::new(RecoveryStrategy::Mask {
            pattern: "?d?d?d?d".into(),
            custom_charset: None,
        });
        config.threads = 4;
        config.batch_size = 32;

        let cancel = CancelToken::new();
        let outcome = run_password_recovery(&engine, &source, &config, &cancel, &|_| {}).unwrap();

        assert!(!outcome.cancelled);
        assert_eq!(
            outcome.found_password.as_ref().map(SecretPassword::expose),
            Some("0012")
        );
        // Must stop within the first batch rather than testing all 10,000 candidates.
        assert!(
            engine.call_count() <= 32,
            "expected immediate cancellation after match, got {} calls",
            engine.call_count()
        );
        assert_eq!(outcome.attempts, engine.call_count());
    }

    #[test]
    fn pause_checkpoint_resume_roundtrip_mask_o1() {
        let dir = TempTestDir::new("resume_mask");
        let cp_path = dir.path().join("recovery.checkpoint.json");

        // Mask `?d?d` => 100 candidates `"00"`..`"99"`. Target is `"73"` (index 73).
        let source = ArchiveSource::Path("pin.7z".into());
        let mut config = RecoveryConfig::new(RecoveryStrategy::Mask {
            pattern: "?d?d".into(),
            custom_charset: None,
        });
        config.threads = 2;
        config.batch_size = 10;
        config.checkpoint_path = Some(cp_path.clone());
        config.checkpoint_interval_attempts = 10;

        // Pass 1: cancel inside progress callback once >= 30 candidates have completed.
        let engine_pass1 = MockArchiveEngine::new("73");
        let cancel_pass1 = CancelToken::new();
        let cancel_trigger = cancel_pass1.clone();
        let outcome1 = run_password_recovery(
            &engine_pass1,
            &source,
            &config,
            &cancel_pass1,
            &move |progress| {
                if progress.attempts >= 30 {
                    cancel_trigger.cancel();
                }
            },
        )
        .unwrap();

        assert!(outcome1.cancelled);
        assert!(outcome1.found_password.is_none());
        assert_eq!(outcome1.resumed_from, 0);
        assert_eq!(outcome1.attempts, 30);

        let saved_cp = RecoveryCheckpoint::load(&cp_path)
            .unwrap()
            .expect("checkpoint should exist after pause/cancel");
        assert_eq!(saved_cp.resume_cursor, 30);
        assert_eq!(saved_cp.completed_attempts, 30);

        // Pass 2: resume from checkpoint in O(1); must NOT re-test `"00"`..`"29"`.
        let engine_pass2 = MockArchiveEngine::new("73");
        let cancel_pass2 = CancelToken::new();
        let outcome2 =
            run_password_recovery(&engine_pass2, &source, &config, &cancel_pass2, &|_| {}).unwrap();

        assert!(!outcome2.cancelled);
        assert_eq!(outcome2.resumed_from, 30);
        assert_eq!(
            outcome2.found_password.as_ref().map(SecretPassword::expose),
            Some("73")
        );

        let tested_pass2 = engine_pass2.tested_set();
        for skipped in 0..30 {
            let skipped_str = format!("{skipped:02}");
            assert!(
                !tested_pass2.contains(&skipped_str),
                "pass 2 should not have re-tested already checkpointed candidate {skipped_str}"
            );
        }
        assert!(tested_pass2.contains("73"));
        // Checkpoint file is cleaned up once password is recovered.
        assert!(RecoveryCheckpoint::load(&cp_path).unwrap().is_none());
    }

    #[test]
    fn pause_checkpoint_resume_roundtrip_wordlist_and_fingerprint_mismatch() {
        let dir = TempTestDir::new("resume_list");
        let cp_path = dir.path().join("list.checkpoint.json");

        let words: Vec<String> = (0..25).map(|i| format!("word_{i:02}")).collect();
        let source = ArchiveSource::Path("list.7z".into());
        let mut config = RecoveryConfig::new(RecoveryStrategy::WordlistList {
            candidates: words,
            rules: vec![RuleTransform::AsIs],
        });
        config.threads = 2;
        config.batch_size = 5;
        config.checkpoint_path = Some(cp_path.clone());
        config.checkpoint_interval_attempts = 5;

        // Pass 1: stop after 10 attempts (target is `"word_18"`).
        let engine1 = MockArchiveEngine::new("word_18");
        let cancel1 = CancelToken::new();
        let cancel1_cb = cancel1.clone();
        let out1 = run_password_recovery(&engine1, &source, &config, &cancel1, &move |p| {
            if p.attempts >= 10 {
                cancel1_cb.cancel();
            }
        })
        .unwrap();
        assert!(out1.cancelled);
        assert_eq!(out1.attempts, 10);

        // If strategy changes, stale checkpoint fingerprint must NOT be applied.
        let mut different_config = RecoveryConfig::new(RecoveryStrategy::Mask {
            pattern: "?d?d".into(),
            custom_charset: None,
        });
        different_config.batch_size = 10;
        different_config.checkpoint_path = Some(cp_path.clone());
        let engine_mismatch = MockArchiveEngine::new("03");
        let out_mismatch = run_password_recovery(
            &engine_mismatch,
            &source,
            &different_config,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap();
        assert_eq!(out_mismatch.resumed_from, 0);
        assert_eq!(
            out_mismatch
                .found_password
                .as_ref()
                .map(SecretPassword::expose),
            Some("03")
        );

        // Re-create checkpoint for the original wordlist strategy and verify clean resume.
        let cp = RecoveryCheckpoint {
            strategy_fingerprint: compute_strategy_fingerprint(
                &source,
                &config.strategy,
                config.target_entry_index,
            ),
            completed_attempts: 10,
            resume_cursor: 10,
            updated_unix_secs: current_unix_secs(),
        };
        cp.save_atomic(&cp_path).unwrap();

        let engine2 = MockArchiveEngine::new("word_18");
        let out2 = run_password_recovery(
            &engine2,
            &source,
            &config,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap();
        assert!(!out2.cancelled);
        assert_eq!(out2.resumed_from, 10);
        assert_eq!(
            out2.found_password.as_ref().map(SecretPassword::expose),
            Some("word_18")
        );
        assert!(!engine2.tested_set().contains("word_00"));
        assert!(!engine2.tested_set().contains("word_09"));
    }

    #[test]
    fn checkpoint_atomic_save_overwrite_leaves_no_temp_files() {
        let dir = TempTestDir::new("atomic_cp");
        let cp_path = dir.path().join("state.json");

        let cp1 = RecoveryCheckpoint {
            strategy_fingerprint: "fnv1a128:00000000000000000000000000000001".into(),
            completed_attempts: 100,
            resume_cursor: 100,
            updated_unix_secs: 1_700_000_000,
        };
        cp1.save_atomic(&cp_path).unwrap();
        assert_eq!(RecoveryCheckpoint::load(&cp_path).unwrap(), Some(cp1));

        // Overwrite existing file atomically (critical on Windows).
        let cp2 = RecoveryCheckpoint {
            strategy_fingerprint: "fnv1a128:00000000000000000000000000000001".into(),
            completed_attempts: 250,
            resume_cursor: 250,
            updated_unix_secs: 1_700_000_042,
        };
        cp2.save_atomic(&cp_path).unwrap();
        assert_eq!(RecoveryCheckpoint::load(&cp_path).unwrap(), Some(cp2));

        let entries: Vec<PathBuf> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries, vec![cp_path]);
    }

    #[test]
    fn precancelled_and_fatal_engine_error_handling() {
        let engine = MockArchiveEngine::new("99");
        let source = ArchiveSource::Path("err.7z".into());
        let config = RecoveryConfig::new(RecoveryStrategy::Mask {
            pattern: "?d?d".into(),
            custom_charset: None,
        });

        let precancelled = CancelToken::new();
        precancelled.cancel();
        let out = run_password_recovery(&engine, &source, &config, &precancelled, &|_| {}).unwrap();
        assert!(out.cancelled);
        assert_eq!(out.attempts, 0);
        assert!(out.found_password.is_none());

        let failing_engine = MockArchiveEngine::new("NOT_IN_MASK").with_fatal_on_call(3);
        let err = run_password_recovery(
            &failing_engine,
            &source,
            &config,
            &CancelToken::new(),
            &|_| {},
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::CorruptArchive(_)));
    }

    #[test]
    fn checkpoint_save_atomic_uses_random_nonce_mode_600_and_rejects_symlinks() {
        let dir = TempTestDir::new("secure_cp");
        let cp_path = dir.path().join("recovery.json");

        // Random temp paths should carry distinct 32-hex nonces in the target's parent directory.
        let tmp_a = build_temp_path(&cp_path);
        let tmp_b = build_temp_path(&cp_path);
        assert_eq!(tmp_a.parent(), Some(dir.path()));
        assert_eq!(tmp_b.parent(), Some(dir.path()));
        assert_ne!(tmp_a, tmp_b);
        let name_a = tmp_a.file_name().unwrap().to_string_lossy();
        let nonce_a = name_a.rsplit('.').next().unwrap();
        assert_eq!(nonce_a.len(), 32);
        assert!(nonce_a.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let cp = RecoveryCheckpoint {
            strategy_fingerprint: "fnv1a128:00000000000000000000000000000042".into(),
            completed_attempts: 42,
            resume_cursor: 42,
            updated_unix_secs: 1_700_000_000,
        };
        cp.save_atomic(&cp_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "checkpoint file must have 0o600 permissions");
        }

        // Empty path rejected.
        assert!(cp.save_atomic(Path::new("")).is_err());

        // Symlink / reparse point destination must be rejected without touching its target.
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"do-not-overwrite").unwrap();
        let link_path = dir.path().join("cp_link.json");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, &link_path).unwrap();
            let err = cp.save_atomic(&link_path).unwrap_err();
            assert!(matches!(err, SealBoxError::UnsafePath(_)));
            assert_eq!(fs::read(&victim).unwrap(), b"do-not-overwrite");
        }

        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&victim, &link_path).is_ok() {
                let err = cp.save_atomic(&link_path).unwrap_err();
                assert!(matches!(err, SealBoxError::UnsafePath(_)));
                assert_eq!(fs::read(&victim).unwrap(), b"do-not-overwrite");
            }
            let target_dir = dir.path().join("junc_target");
            fs::create_dir(&target_dir).unwrap();
            let junc_path = dir.path().join("cp_junction");
            let created_junc = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .is_ok_and(|out| out.status.success());
            if created_junc {
                let err = cp.save_atomic(&junc_path).unwrap_err();
                assert!(matches!(err, SealBoxError::UnsafePath(_)));
                let _ = fs::remove_dir(&junc_path);
            }
        }
    }

    #[test]
    fn expand_word_into_queue_deduplicates_preserving_order_and_handles_empty_rules() {
        let mut queue = VecDeque::new();
        expand_word_into_queue("alpha", &[], &mut queue);
        let empty_rule_words: Vec<String> = queue.drain(..).map(|p| p.expose().to_string()).collect();
        assert_eq!(empty_rule_words, vec!["alpha"]);

        expand_word_into_queue(
            "alpha",
            &[
                RuleTransform::AsIs,
                RuleTransform::Lowercase, // duplicate of AsIs
                RuleTransform::Uppercase,
                RuleTransform::Capitalize,
                RuleTransform::AsIs, // duplicate again
                RuleTransform::LeetSpeak,
            ],
            &mut queue,
        );
        let expanded: Vec<String> = queue.drain(..).map(|p| p.expose().to_string()).collect();
        assert_eq!(expanded, vec!["alpha", "ALPHA", "Alpha", "4lph4"]);
    }

    #[test]
    fn recovery_config_caps_batch_size_and_checkpoint_load_rejects_oversized_or_symlink() {
        let mut cfg = RecoveryConfig::new(RecoveryStrategy::WordlistList {
            candidates: vec!["a".into()],
            rules: Vec::new(),
        });
        cfg.batch_size = usize::MAX;
        assert_eq!(cfg.effective_batch_size(), MAX_RECOVERY_BATCH_SIZE);

        let dir = crate::security::SecureTempDir::with_prefix("rec-bounds").unwrap();
        let big = dir.path().join("huge.ckpt");
        let f = fs::File::create(&big).unwrap();
        f.set_len(MAX_CHECKPOINT_BYTES + 1024).unwrap();
        drop(f);

        let err = RecoveryCheckpoint::load(&big).expect_err("must reject oversized checkpoint");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
    }

    #[test]
    fn dictionary_wordlist_rejects_oversized_line_symlink_and_directory() {
        let dir = crate::security::SecureTempDir::with_prefix("rec-wordlist-sec").unwrap();

        // 1. Overlong line without newline must fail with LimitExceeded (OOM defense).
        let huge_line_path = dir.path().join("huge_line.txt");
        let huge_line = vec![b'A'; MAX_WORDLIST_LINE_BYTES + 128];
        fs::write(&huge_line_path, &huge_line).unwrap();
        let strategy = RecoveryStrategy::Dictionary {
            wordlist_path: huge_line_path,
            rules: Vec::new(),
        };
        let mut stream = CandidateStream::open(&strategy, 0).expect("open regular wordlist");
        let err = stream
            .next_candidate()
            .expect_err("must reject oversized line");
        assert!(
            matches!(err, SealBoxError::LimitExceeded(_)),
            "expected LimitExceeded, got: {err:?}"
        );

        // 2. Directory passed as wordlist must be rejected with UnsafePath.
        let sub_dir = dir.path().join("not_a_file");
        fs::create_dir(&sub_dir).unwrap();
        let dir_strategy = RecoveryStrategy::Dictionary {
            wordlist_path: sub_dir.clone(),
            rules: Vec::new(),
        };
        assert!(matches!(
            CandidateStream::open(&dir_strategy, 0),
            Err(SealBoxError::UnsafePath(_))
        ));

        // 3. Symlink / Windows junction passed as wordlist must be rejected with UnsafePath.
        let real_wl = dir.path().join("real.txt");
        fs::write(&real_wl, b"pass1\npass2\n").unwrap();
        #[cfg(unix)]
        {
            let link_wl = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&real_wl, &link_wl).unwrap();
            let link_strategy = RecoveryStrategy::Dictionary {
                wordlist_path: link_wl,
                rules: Vec::new(),
            };
            assert!(matches!(
                CandidateStream::open(&link_strategy, 0),
                Err(SealBoxError::UnsafePath(_))
            ));

            // 4. FIFO passed as wordlist must fail immediately without blocking.
            let fifo_wl = dir.path().join("trap.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo_wl)
                .status()
                .expect("invoke mkfifo");
            assert!(status.success());
            let fifo_strategy = RecoveryStrategy::Dictionary {
                wordlist_path: fifo_wl,
                rules: Vec::new(),
            };
            assert!(matches!(
                CandidateStream::open(&fifo_strategy, 0),
                Err(SealBoxError::UnsafePath(_))
            ));
        }
        #[cfg(windows)]
        {
            let junc_wl = dir.path().join("junc_wl");
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc_wl.to_string_lossy(),
                    &sub_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            if mk.status.success() {
                let junc_strategy = RecoveryStrategy::Dictionary {
                    wordlist_path: junc_wl.clone(),
                    rules: Vec::new(),
                };
                let res = CandidateStream::open(&junc_strategy, 0);
                let _ = fs::remove_dir(&junc_wl);
                assert!(matches!(res, Err(SealBoxError::UnsafePath(_))));
            }
        }
    }
}
