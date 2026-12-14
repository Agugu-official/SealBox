use serde::{Deserialize, Serialize};
use std::io::{self, BufRead};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Result, SealBoxError};

/// Wrapper for sensitive passwords that automatically wipes memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretPassword(String);

impl SecretPassword {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Reads a single password line from `reader` into a zeroizing buffer, stripping trailing
    /// CR/LF line endings in place so even mid-read UTF-8/I/O errors never leave plaintext behind.
    pub fn read_line_from<R: BufRead>(mut reader: R, label: &str) -> Result<Self> {
        let mut raw_line = Zeroizing::new(String::new());
        let bytes_read = reader.read_line(&mut raw_line)?;
        if bytes_read == 0 {
            return Err(SealBoxError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("no {label} provided on stdin"),
            )));
        }
        while raw_line.ends_with(['\r', '\n']) {
            raw_line.pop();
        }
        if raw_line.is_empty() {
            return Err(SealBoxError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("empty {label} read from stdin"),
            )));
        }
        Ok(Self(std::mem::take(&mut *raw_line)))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretPassword([REDACTED])")
    }
}

/// Metadata stored alongside each encrypted password entry in the local vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordRecord {
    pub id: i64,
    pub label: String,
    pub tags: Vec<String>,
    pub manual_priority: i32,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_success_unix: Option<i64>,
}

/// Contextual hints from the current archive used to prioritize password candidates.
#[derive(Debug, Clone, Default)]
pub struct RankingContext {
    pub archive_filename: String,
    pub source_hint: Option<String>,
    pub now_unix: i64,
}

/// Computes a deterministic priority score for candidate ordering.
///
/// Higher score means tried earlier during automatic password probing.
pub fn score_candidate(record: &PasswordRecord, ctx: &RankingContext) -> f64 {
    let manual_term = (record.manual_priority.clamp(-100, 100) as f64) * 10.0;

    let total_attempts = record.success_count + record.failure_count;
    let success_rate = if total_attempts == 0 {
        0.5
    } else {
        (record.success_count as f64 + 1.0) / (total_attempts as f64 + 2.0)
    };
    let rate_term = success_rate * 40.0;

    let recency_term = match record.last_success_unix {
        Some(ts) if ctx.now_unix >= ts => {
            let age_days = ((ctx.now_unix - ts) as f64) / 86_400.0;
            30.0 / (1.0 + age_days / 7.0)
        }
        _ => 0.0,
    };

    let filename_lower = ctx.archive_filename.to_lowercase();
    let tag_bonus = if record
        .tags
        .iter()
        .any(|t| !t.is_empty() && filename_lower.contains(&t.to_lowercase()))
    {
        25.0
    } else {
        0.0
    };

    manual_term + rate_term + recency_term + tag_bonus
}

/// Abstract encrypted password vault repository (implemented by SqlitePasswordVault using rusqlite(bundled) + Argon2id + AES-256-GCM).
pub trait PasswordVault: Send + Sync {
    fn list_records(&self) -> Result<Vec<PasswordRecord>>;
    fn get_secret(&self, id: i64) -> Result<SecretPassword>;
    fn upsert_password(
        &self,
        label: &str,
        secret: &SecretPassword,
        tags: &[String],
        manual_priority: i32,
    ) -> Result<i64>;
    fn delete_password(&self, id: i64) -> Result<()>;
    fn record_outcome(&self, id: i64, succeeded: bool, unix_ts: i64) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_priority_and_tag_boost_ranking() {
        let ctx = RankingContext {
            archive_filename: "anime_pack_2026.7z".into(),
            source_hint: None,
            now_unix: 1_765_000_000,
        };
        let tagged = PasswordRecord {
            id: 1,
            label: "site-a".into(),
            tags: vec!["anime".into()],
            manual_priority: 1,
            success_count: 5,
            failure_count: 1,
            last_success_unix: Some(ctx.now_unix - 3600),
        };
        let cold = PasswordRecord {
            id: 2,
            label: "old".into(),
            tags: vec![],
            manual_priority: 0,
            success_count: 0,
            failure_count: 10,
            last_success_unix: None,
        };
        assert!(score_candidate(&tagged, &ctx) > score_candidate(&cold, &ctx));
    }
}
