use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use rayon::prelude::*;

use crate::{
    Result,
    archive::{ArchiveEntry, CancelToken},
    engine::{ArchiveEngine, ArchiveSource},
    password::SecretPassword,
};

#[derive(Debug, Clone)]
pub struct ProbeCandidate {
    pub record_id: i64,
    pub secret: SecretPassword,
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub matched_record_id: Option<i64>,
    pub matched_secret: Option<SecretPassword>,
    pub attempts: usize,
    pub cancelled: bool,
}

/// Selects the smallest encrypted non-directory entry for ultra-fast in-memory password verification.
pub fn pick_fastest_probe_entry(entries: &[ArchiveEntry]) -> Option<u32> {
    entries
        .iter()
        .filter(|e| !e.is_dir && e.is_encrypted && e.size > 0)
        .min_by_key(|e| e.size)
        .map(|e| e.index)
}

/// Runs bounded-concurrency password probing against `ArchiveEngine::test_password`.
///
/// Immediately cancels remaining probes as soon as the first valid password matches.
pub fn probe_passwords_parallel<E: ArchiveEngine + ?Sized>(
    engine: &E,
    source: &ArchiveSource,
    candidates: &[ProbeCandidate],
    target_entry_index: Option<u32>,
    max_threads: usize,
    external_cancel: &CancelToken,
) -> Result<ProbeOutcome> {
    let local_cancel = CancelToken::new();
    let attempts = AtomicUsize::new(0);
    let winner: Mutex<Option<(i64, SecretPassword)>> = Mutex::new(None);

    let threads = max_threads.max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| crate::SealBoxError::Engine {
            code: -1,
            message: format!("failed to create probe thread pool: {e}"),
        })?;

    pool.install(|| {
        candidates.par_iter().for_each(|candidate| {
            if external_cancel.is_cancelled() || local_cancel.is_cancelled() {
                return;
            }

            attempts.fetch_add(1, Ordering::Relaxed);
            if let Ok(true) = engine.test_password(
                source,
                candidate.secret.expose(),
                target_entry_index,
                &local_cancel,
            ) {
                let mut guard = winner.lock().unwrap();
                if guard.is_none() {
                    *guard = Some((candidate.record_id, candidate.secret.clone()));
                    local_cancel.cancel();
                }
            }
        });
    });

    let matched = winner.into_inner().unwrap();
    let (matched_record_id, matched_secret) = match matched {
        Some((id, sec)) => (Some(id), Some(sec)),
        None => (None, None),
    };

    Ok(ProbeOutcome {
        matched_record_id,
        matched_secret,
        attempts: attempts.load(Ordering::Relaxed),
        cancelled: external_cancel.is_cancelled(),
    })
}
