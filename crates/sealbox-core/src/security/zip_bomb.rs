use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::archive::{ArchiveSummary, CancelToken};
use crate::{Result, SealBoxError};

/// Default maximum total uncompressed extraction size (16 GiB).
pub const DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default maximum entry count allowed before flagging an archive as suspicious.
pub const DEFAULT_MAX_ENTRY_COUNT: u32 = 500_000;
/// Default maximum uncompressed-to-packed ratio allowed for archives at or above `min_bytes_for_ratio_check`.
pub const DEFAULT_MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Default minimum uncompressed byte threshold before enforcing the compression ratio check (10 MiB).
pub const DEFAULT_MIN_BYTES_FOR_RATIO_CHECK: u64 = 10 * 1024 * 1024;


// ============================================================================
// 1. Zip Bomb Guard
// ============================================================================

/// Configurable thresholds for offline Zip Bomb / decompression bomb detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZipBombPolicy {
    pub max_total_uncompressed_bytes: u64,
    pub max_entry_count: u32,
    pub max_compression_ratio: f64,
    pub min_bytes_for_ratio_check: u64,
}

impl Default for ZipBombPolicy {
    fn default() -> Self {
        Self {
            max_total_uncompressed_bytes: DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
            max_entry_count: DEFAULT_MAX_ENTRY_COUNT,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
            min_bytes_for_ratio_check: DEFAULT_MIN_BYTES_FOR_RATIO_CHECK,
        }
    }
}

/// Result of static header-based Zip Bomb risk assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ZipBombAssessment {
    Safe,
    Suspicious {
        reason: String,
        estimated_uncompressed: u64,
        ratio: f64,
    },
}

impl ZipBombAssessment {
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Safe)
    }

    pub fn is_suspicious(&self) -> bool {
        matches!(self, Self::Suspicious { .. })
    }
}

/// Evaluates archive header metadata against a `ZipBombPolicy` before extraction begins.
pub fn assess_archive_bomb_risk(
    summary: &ArchiveSummary,
    policy: &ZipBombPolicy,
) -> ZipBombAssessment {
    let ratio = if summary.total_uncompressed_size == 0 || summary.total_packed_size == 0 {
        0.0
    } else {
        summary.total_uncompressed_size as f64 / summary.total_packed_size as f64
    };

    let mut reasons = Vec::new();

    if summary.total_uncompressed_size > policy.max_total_uncompressed_bytes {
        reasons.push(format!(
            "uncompressed size ({} bytes) exceeds limit ({} bytes)",
            summary.total_uncompressed_size, policy.max_total_uncompressed_bytes
        ));
    }

    if summary.entry_count > policy.max_entry_count {
        reasons.push(format!(
            "entry count ({}) exceeds limit ({})",
            summary.entry_count, policy.max_entry_count
        ));
    }

    if summary.total_uncompressed_size >= policy.min_bytes_for_ratio_check
        && summary.total_packed_size > 0
        && policy.max_compression_ratio.is_finite()
        && policy.max_compression_ratio > 0.0
        && ratio > policy.max_compression_ratio
    {
        reasons.push(format!(
            "compression ratio ({ratio:.2}x) exceeds limit ({:.2}x)",
            policy.max_compression_ratio
        ));
    }

    if reasons.is_empty() {
        ZipBombAssessment::Safe
    } else {
        ZipBombAssessment::Suspicious {
            reason: reasons.join("; "),
            estimated_uncompressed: summary.total_uncompressed_size,
            ratio,
        }
    }
}

/// Thread-safe streaming byte counter that aborts extraction if live output exceeds a byte budget.
#[derive(Debug)]
pub struct ZipBombTracker {
    max_bytes: u64,
    extracted_bytes: AtomicU64,
}

impl ZipBombTracker {
    pub fn new(max_total_uncompressed_bytes: u64) -> Self {
        Self {
            max_bytes: max_total_uncompressed_bytes,
            extracted_bytes: AtomicU64::new(0),
        }
    }

    pub fn from_policy(policy: &ZipBombPolicy) -> Self {
        Self::new(policy.max_total_uncompressed_bytes)
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn extracted_bytes(&self) -> u64 {
        self.extracted_bytes.load(Ordering::Acquire)
    }

    pub fn reset(&self) {
        self.extracted_bytes.store(0, Ordering::Release);
    }

    /// Adds `delta` newly extracted bytes to the running total.
    ///
    /// Immediately trips `cancel.cancel()` and returns `Err(SealBoxError::LimitExceeded(_))`
    /// if the cumulative byte count exceeds `max_bytes` or overflows `u64`.
    pub fn record_bytes(&self, delta: u64, cancel: &CancelToken) -> Result<()> {
        let mut current = self.extracted_bytes.load(Ordering::Acquire);
        let (new_total, overflowed) = loop {
            let (next, ovf) = match current.checked_add(delta) {
                Some(n) => (n, false),
                None => (u64::MAX, true),
            };
            match self.extracted_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break (next, ovf),
                Err(actual) => current = actual,
            }
        };

        if overflowed || new_total > self.max_bytes {
            cancel.cancel();
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({new_total}) exceeded limit ({})",
                self.max_bytes
            )));
        }

        Ok(())
    }

    /// Updates the tracker with a cumulative extracted byte count (e.g. from progress callbacks).
    ///
    /// Uses an atomic maximum so concurrent/out-of-order reports never regress the watermark.
    pub fn record_total_bytes(&self, total: u64, cancel: &CancelToken) -> Result<()> {
        let prev = self.extracted_bytes.fetch_max(total, Ordering::AcqRel);
        let observed = prev.max(total);

        if observed > self.max_bytes {
            cancel.cancel();
            return Err(SealBoxError::LimitExceeded(format!(
                "extracted bytes ({observed}) exceeded limit ({})",
                self.max_bytes
            )));
        }

        Ok(())
    }
}
