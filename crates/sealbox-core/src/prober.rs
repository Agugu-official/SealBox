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

/// Maximum number of high-confidence ephemeral password hints extracted from an archive filename.
pub const MAX_FILENAME_PASSWORD_HINTS: usize = 3;

/// Maximum byte length accepted for a single extracted filename password hint.
const MAX_HINT_LEN_BYTES: usize = 128;

/// Origin of a candidate password used during automatic probing.
///
/// Explicitly distinguishes persistent vault entries from ephemeral hints so callers never rely
/// on sentinel record IDs like `-1` when updating vault usage statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateSource {
    Vault(i64),
    EphemeralHint,
}

#[derive(Debug, Clone)]
pub struct ProbeCandidate {
    pub source: CandidateSource,
    pub secret: SecretPassword,
}

impl ProbeCandidate {
    /// Creates a candidate sourced from a persisted password-vault record.
    pub fn from_vault(record_id: i64, secret: SecretPassword) -> Self {
        Self {
            source: CandidateSource::Vault(record_id),
            secret,
        }
    }

    /// Creates a transient candidate derived from a high-confidence hint (never auto-persisted).
    pub fn ephemeral_hint(secret: SecretPassword) -> Self {
        Self {
            source: CandidateSource::EphemeralHint,
            secret,
        }
    }

    /// Returns the backing vault record ID if this candidate originated from the vault.
    pub fn vault_record_id(&self) -> Option<i64> {
        match self.source {
            CandidateSource::Vault(id) => Some(id),
            CandidateSource::EphemeralHint => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub matched_source: Option<CandidateSource>,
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

/// Strips trailing known archive extensions (including multi-volume `.001` / `.partN.rar`).
fn strip_archive_stem(archive_filename: &str) -> &str {
    let base = archive_filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(archive_filename);

    let mut stem = base;
    for _ in 0..3 {
        let Some((head, ext)) = stem.rsplit_once('.') else {
            break;
        };
        if head.is_empty() || ext.is_empty() {
            break;
        }
        let ext_lower = ext.to_ascii_lowercase();
        let is_numeric_vol = ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit());
        let is_part_seg = ext.len() > 4
            && ext.as_bytes()[..4].eq_ignore_ascii_case(b"part")
            && ext.as_bytes()[4..].iter().all(u8::is_ascii_digit);
        let is_archive_ext = matches!(
            ext_lower.as_str(),
            "7z" | "zip"
                | "rar"
                | "tar"
                | "gz"
                | "gzip"
                | "bz2"
                | "bzip2"
                | "xz"
                | "zst"
                | "zstd"
                | "tgz"
                | "txz"
                | "tbz2"
                | "tzst"
                | "lz4"
                | "lz5"
                | "br"
        );
        if is_numeric_vol || is_part_seg || is_archive_ext {
            stem = head;
        } else {
            break;
        }
    }
    stem
}

fn match_explicit_marker(rest: &str, prev_char: Option<char>) -> Option<usize> {
    const CJK_MARKERS: &[&str] = &["解压密码", "提取码", "解压码", "密码"];
    for marker in CJK_MARKERS {
        if rest.starts_with(marker) {
            return Some(marker.len());
        }
    }

    // ASCII markers require start-of-string or a non-alphanumeric boundary so words like
    // `bypass=123` or `compass:abc` are never misread as password hints.
    if prev_char.is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }

    const ASCII_MARKERS: &[&str] = &["password", "passwd", "pwd", "pass", "pw"];
    for marker in ASCII_MARKERS {
        if let Some(prefix) = rest.get(..marker.len())
            && prefix.eq_ignore_ascii_case(marker)
        {
            return Some(marker.len());
        }
    }
    None
}

fn is_hint_delimiter(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ']' | ')' | '】' | '）' | '}' | ',' | '，' | ';' | '；')
}

/// Extracts up to [`MAX_FILENAME_PASSWORD_HINTS`] high-confidence password hints from explicit
/// markers inside `archive_filename` (e.g. `密码：abc`, `解压密码=xyz`, `pwd=secret`).
///
/// Intentionally refuses generic bracketed tags (`[1080p]`, `[汉化]`, `[RAW]`) and never reads
/// sibling `.txt` files.
pub fn extract_filename_password_hints(archive_filename: &str) -> Vec<SecretPassword> {
    let stem = strip_archive_stem(archive_filename);
    let mut hints: Vec<SecretPassword> = Vec::new();
    let mut byte_idx = 0usize;
    let mut prev_char: Option<char> = None;

    while byte_idx < stem.len() && hints.len() < MAX_FILENAME_PASSWORD_HINTS {
        let rest = &stem[byte_idx..];
        let Some(current_ch) = rest.chars().next() else {
            break;
        };

        if let Some(marker_len) = match_explicit_marker(rest, prev_char) {
            let mut after = &rest[marker_len..];
            after = after.trim_start_matches([' ', '\t']);

            let sep_len = if after.starts_with(':') || after.starts_with('=') {
                1
            } else if after.starts_with('：') {
                '：'.len_utf8()
            } else {
                0
            };

            if sep_len > 0 {
                let value_start = after[sep_len..].trim_start_matches([' ', '\t']);
                let end_offset = value_start
                    .find(is_hint_delimiter)
                    .unwrap_or(value_start.len());
                let mut token = &value_start[..end_offset];
                if token.len() >= 2
                    && ((token.starts_with('"') && token.ends_with('"'))
                        || (token.starts_with('\'') && token.ends_with('\'')))
                {
                    token = &token[1..token.len() - 1];
                }

                if !token.is_empty()
                    && token.len() <= MAX_HINT_LEN_BYTES
                    && !hints.iter().any(|existing| existing.expose() == token)
                {
                    hints.push(SecretPassword::new(token));
                }

                let consumed_in_rest = rest.len() - value_start.len() + end_offset;
                if consumed_in_rest > 0 {
                    prev_char = rest[..consumed_in_rest].chars().next_back();
                    byte_idx += consumed_in_rest;
                    continue;
                }
            }
        }

        prev_char = Some(current_ch);
        byte_idx += current_ch.len_utf8();
    }

    hints
}

/// Appends unique high-confidence filename hints after all persisted vault candidates so slow
/// KDF archives always try frequent vault passwords first.
pub fn append_ephemeral_hints(candidates: &mut Vec<ProbeCandidate>, archive_filename: &str) {
    for hint in extract_filename_password_hints(archive_filename) {
        if !candidates
            .iter()
            .any(|existing| existing.secret.expose() == hint.expose())
        {
            candidates.push(ProbeCandidate::ephemeral_hint(hint));
        }
    }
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
    let winner: Mutex<Option<(CandidateSource, SecretPassword)>> = Mutex::new(None);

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
                    *guard = Some((candidate.source, candidate.secret.clone()));
                    local_cancel.cancel();
                }
            }
        });
    });

    let matched = winner.into_inner().unwrap();
    let (matched_source, matched_record_id, matched_secret) = match matched {
        Some((source @ CandidateSource::Vault(id), sec)) => (Some(source), Some(id), Some(sec)),
        Some((source @ CandidateSource::EphemeralHint, sec)) => (Some(source), None, Some(sec)),
        None => (None, None, None),
    };

    Ok(ProbeOutcome {
        matched_source,
        matched_record_id,
        matched_secret,
        attempts: attempts.load(Ordering::Relaxed),
        cancelled: external_cancel.is_cancelled(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::archive::{
        ArchiveSummary, CompressItem, CompressOptions, ExtractOptions, ProgressEvent,
    };

    struct FixedPasswordMock {
        expected: String,
    }

    impl ArchiveEngine for FixedPasswordMock {
        fn inspect(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<ArchiveSummary> {
            Err(crate::SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn list_entries(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            Err(crate::SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(password == self.expected)
        }

        fn extract(
            &self,
            _source: &ArchiveSource,
            _password: Option<&str>,
            _options: &ExtractOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Err(crate::SealBoxError::UnsupportedFormat("mock".into()))
        }

        fn compress(
            &self,
            _output_archive: &Path,
            _items: &[CompressItem],
            _options: &CompressOptions,
            _cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            Err(crate::SealBoxError::UnsupportedFormat("mock".into()))
        }
    }

    fn expose_all(hints: Vec<SecretPassword>) -> Vec<String> {
        hints.into_iter().map(|s| s.expose().to_string()).collect()
    }

    #[test]
    fn extract_filename_hints_matches_explicit_cjk_and_ascii_markers() {
        assert_eq!(
            expose_all(extract_filename_password_hints("测试[密码：abc123].7z")),
            vec!["abc123"]
        );
        assert_eq!(
            expose_all(extract_filename_password_hints("pack_解压码=xyz999.zip")),
            vec!["xyz999"]
        );
        assert_eq!(
            expose_all(extract_filename_password_hints("doc(提取码:p@ss).rar")),
            vec!["p@ss"]
        );
        assert_eq!(
            expose_all(extract_filename_password_hints("release_pwd=MyPass.7z")),
            vec!["MyPass"]
        );
        assert_eq!(
            expose_all(extract_filename_password_hints(
                "pack [PASS: Secret!1].tar.gz"
            )),
            vec!["Secret!1"]
        );
        assert_eq!(
            expose_all(extract_filename_password_hints("a_解压密码='qwer'.part1.rar")),
            vec!["qwer"]
        );
    }

    #[test]
    fn extract_filename_hints_rejects_noise_and_partial_ascii_words() {
        assert!(extract_filename_password_hints("bypass=123.7z").is_empty());
        assert!(extract_filename_password_hints("compass_passable=1.zip").is_empty());
        assert!(extract_filename_password_hints("[1080p][汉化]movie.7z").is_empty());
        assert!(extract_filename_password_hints("empty_pwd=.7z").is_empty());
        let too_long = format!("pwd={}.7z", "a".repeat(MAX_HINT_LEN_BYTES + 1));
        assert!(extract_filename_password_hints(&too_long).is_empty());
    }

    #[test]
    fn append_ephemeral_hints_dedups_caps_at_three_and_keeps_vault_first() {
        let mut deduped = vec![ProbeCandidate::from_vault(
            42,
            SecretPassword::new("vault-first"),
        )];
        append_ephemeral_hints(&mut deduped, "pwd=vault-first pwd=h1 pwd=h2 pwd=h3.7z");

        // Extraction itself is capped at MAX_FILENAME_PASSWORD_HINTS (3): vault-first, h1, h2.
        // Deduping vault-first leaves vault-first + h1 + h2 (total 3, vault first).
        assert_eq!(deduped.len(), 3);
        assert_eq!(deduped[0].source, CandidateSource::Vault(42));
        assert_eq!(deduped[0].vault_record_id(), Some(42));
        assert_eq!(deduped[1].source, CandidateSource::EphemeralHint);
        assert_eq!(deduped[1].secret.expose(), "h1");
        assert_eq!(deduped[2].secret.expose(), "h2");
        assert_eq!(deduped[2].vault_record_id(), None);

        let mut capped = vec![ProbeCandidate::from_vault(
            7,
            SecretPassword::new("unrelated-vault"),
        )];
        append_ephemeral_hints(&mut capped, "pwd=h1 pwd=h2 pwd=h3 pwd=h4.7z");
        assert_eq!(capped.len(), 4);
        assert_eq!(capped[0].source, CandidateSource::Vault(7));
        assert_eq!(capped[1].secret.expose(), "h1");
        assert_eq!(capped[2].secret.expose(), "h2");
        assert_eq!(capped[3].secret.expose(), "h3");
    }

    #[test]
    fn parallel_probe_reports_ephemeral_hint_without_fake_record_id() {
        let engine = FixedPasswordMock {
            expected: "hint-secret".into(),
        };
        let src = ArchiveSource::Path("demo_pwd=hint-secret.7z".into());
        let mut candidates = vec![ProbeCandidate::from_vault(7, SecretPassword::new("wrong"))];
        append_ephemeral_hints(&mut candidates, "demo_pwd=hint-secret.7z");

        let outcome =
            probe_passwords_parallel(&engine, &src, &candidates, None, 2, &CancelToken::new())
                .unwrap();
        assert_eq!(outcome.matched_source, Some(CandidateSource::EphemeralHint));
        assert_eq!(outcome.matched_record_id, None);
        assert_eq!(
            outcome.matched_secret.as_ref().map(SecretPassword::expose),
            Some("hint-secret")
        );
    }
}
