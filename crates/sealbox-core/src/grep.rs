//! Bounded-memory in-archive full-text and pattern search (Archive Grep).
//!
//! Pure Rust implementation with zero external regex dependencies:
//! - Supports [`GrepPattern::Literal`], [`GrepPattern::Glob`], and [`GrepPattern::Regex`].
//! - Compiles glob and regular expression patterns into a bounded, linear-time
//!   **Thompson NFA** engine that executes in `O(line_len * nfa_states)` time and is
//!   strictly immune to catastrophic backtracking (ReDoS).
//! - Streams archive entries into memory via [`ArchiveEngine::extract_entry_to_mem`] with
//!   strict per-file and cumulative byte budgets, binary-content heuristics, path filtering
//!   via [`ArchiveFilter`], and cooperative cancellation via [`CancelToken`].

use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};

use crate::archive::CancelToken;
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::filter::{ArchiveFilter, FilterOptions};
use crate::password::SecretPassword;
use crate::{Result, SealBoxError};

/// Default maximum uncompressed size for a single entry scanned into memory (8 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Default cumulative uncompressed byte budget across an entire archive scan (256 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default global cap on returned matches across an archive.
pub const DEFAULT_MAX_MATCHES: usize = 5_000;
/// Default cap on returned matches per file entry.
pub const DEFAULT_MAX_MATCHES_PER_FILE: usize = 200;

/// Prefix length inspected by [`is_binary_bytes`].
const BINARY_DETECT_SAMPLE_BYTES: usize = 8 * 1024;
/// Hard byte cap on pattern length to prevent abusive allocations.
const MAX_PATTERN_BYTES: usize = 16 * 1024;
/// Hard cap on compiled Thompson NFA states.
const MAX_NFA_STATES: usize = 4_096;
/// Hard cap on parenthesized group nesting depth during regex parsing.
const MAX_REGEX_DEPTH: usize = 64;
/// Check cancellation token every N lines while scanning a large single file.
const CANCEL_CHECK_LINE_INTERVAL: usize = 256;

/// Search query pattern for in-archive full-text grep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrepPattern {
    /// Plain substring search.
    Literal {
        pattern: String,
        case_sensitive: bool,
    },
    /// Wildcard search (`*`, `?`, `[a-z]`, `[!a-z]`/`[^a-z]`, backslash escapes) compiled to
    /// the bounded linear-time Thompson NFA.
    Glob {
        pattern: String,
        case_sensitive: bool,
    },
    /// Regular expression search (`.`, `*`, `+`, `?`, `|`, `(...)`, `[a-z]`, `[^...]`,
    /// `\d`/`\D`/`\w`/`\W`/`\s`/`\S`, `^`, `$`, escaped literals) executed by a bounded
    /// linear-time Thompson NFA immune to ReDoS catastrophic backtracking.
    Regex {
        pattern: String,
        case_sensitive: bool,
    },
}

impl GrepPattern {
    /// Creates a [`GrepPattern::Literal`] query.
    pub fn literal(pattern: impl Into<String>, case_sensitive: bool) -> Self {
        Self::Literal {
            pattern: pattern.into(),
            case_sensitive,
        }
    }

    /// Creates a [`GrepPattern::Glob`] query.
    pub fn glob(pattern: impl Into<String>, case_sensitive: bool) -> Self {
        Self::Glob {
            pattern: pattern.into(),
            case_sensitive,
        }
    }

    /// Creates a [`GrepPattern::Regex`] query.
    pub fn regex(pattern: impl Into<String>, case_sensitive: bool) -> Self {
        Self::Regex {
            pattern: pattern.into(),
            case_sensitive,
        }
    }
}

/// Configuration controlling budgets, filtering, context lines, and binary skipping during grep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GrepOptions {
    /// Archive entry path filter (OS junk, VCS, include/exclude globs).
    pub path_filter: FilterOptions,
    /// Skip entries whose uncompressed size exceeds this limit (default: 8 MiB).
    pub max_file_bytes: u64,
    /// Stop scanning once cumulative uncompressed bytes read would exceed this cap (default: 256 MiB).
    pub max_total_bytes: u64,
    /// Maximum total matches collected across the entire scan (default: 5000).
    pub max_matches: usize,
    /// Maximum matches collected from any single file (default: 200).
    pub max_matches_per_file: usize,
    /// Number of surrounding lines captured before and after each match (default: 0).
    pub context_lines: usize,
    /// Skip entries detected as binary via NUL/control-byte heuristic (default: true).
    pub skip_binary: bool,
}

impl Default for GrepOptions {
    fn default() -> Self {
        Self {
            path_filter: FilterOptions::default(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_matches: DEFAULT_MAX_MATCHES,
            max_matches_per_file: DEFAULT_MAX_MATCHES_PER_FILE,
            context_lines: 0,
            skip_binary: true,
        }
    }
}

/// A single match hit within an archive entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepMatch {
    /// Archive entry path containing the match.
    pub entry_path: String,
    /// 1-based line number within the entry.
    pub line_number: usize,
    /// 1-based Unicode scalar value column of the match start within `line_text`.
    pub column: usize,
    /// Lossy UTF-8 decoded line text with trailing CR/LF stripped.
    pub line_text: String,
    /// Starting UTF-8 byte offset within `line_text` (always a char boundary).
    pub match_start: usize,
    /// Exclusive ending UTF-8 byte offset within `line_text` (always a char boundary).
    pub match_end: usize,
    /// Up to `GrepOptions::context_lines` lines preceding this match in file order.
    pub before_context: Vec<String>,
    /// Up to `GrepOptions::context_lines` lines following this match in file order.
    pub after_context: Vec<String>,
}

/// Incremental progress snapshot emitted by [`grep_archive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepProgress {
    pub files_scanned: usize,
    pub total_candidate_files: usize,
    pub matches_found: usize,
    pub bytes_scanned: u64,
    pub current_entry: String,
}

/// Aggregated result returned by [`grep_archive`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepReport {
    pub matches: Vec<GrepMatch>,
    pub files_scanned: usize,
    pub files_matched: usize,
    pub files_skipped_binary: usize,
    pub files_skipped_oversized: usize,
    pub bytes_scanned: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

/// Result of scanning a single in-memory byte buffer via [`search_bytes`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytesSearchResult {
    pub matches: Vec<GrepMatch>,
    pub skipped_binary: bool,
    pub truncated: bool,
}

/// Heuristic binary detector inspecting up to the first 8 KiB of `bytes`.
///
/// Treats NUL bytes (`0x00`) or >5% non-whitespace control bytes as binary while never
/// penalizing high bytes (`0x80..=0xFF`), preserving UTF-8 and legacy CJK/Cyrillic encodings.
pub fn is_binary_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(BINARY_DETECT_SAMPLE_BYTES)];
    let mut ctrl_count = 0usize;

    for &b in sample {
        if b == 0x00 {
            return true;
        }
        if matches!(b, 0x01..=0x08 | 0x0E..=0x1A | 0x1C..=0x1F) {
            ctrl_count += 1;
        }
    }

    ctrl_count.saturating_mul(20) > sample.len()
}

/// Scans an in-memory byte buffer line-by-line for `query` using `opts`.
///
/// Applies binary detection (when `opts.skip_binary` is `true`), UTF-8 lossy line decoding,
/// context-line capture, and `opts.max_matches_per_file` / `opts.max_matches` caps.
pub fn search_bytes(
    entry_path: &str,
    bytes: &[u8],
    query: &GrepPattern,
    opts: &GrepOptions,
) -> Result<BytesSearchResult> {
    let compiled = CompiledPattern::compile(query)?;
    let (res, _cancelled) =
        search_bytes_compiled(entry_path, bytes, &compiled, opts, opts.max_matches, None);
    Ok(res)
}

/// Searches archive entries in memory without writing any temporary files to disk.
///
/// Uses [`ArchiveEngine::list_entries`] followed by [`ArchiveEngine::extract_entry_to_mem`]
/// while enforcing path filtering, per-file and cumulative byte budgets, match limits,
/// binary skipping, and cooperative cancellation. Never logs or formats `password`.
pub fn grep_archive(
    engine: &dyn ArchiveEngine,
    source: &ArchiveSource,
    password: Option<&SecretPassword>,
    query: &GrepPattern,
    opts: &GrepOptions,
    cancel: &CancelToken,
    on_progress: &dyn Fn(GrepProgress),
) -> Result<GrepReport> {
    let compiled = CompiledPattern::compile(query)?;

    if cancel.is_cancelled() {
        return Ok(GrepReport {
            cancelled: true,
            ..GrepReport::default()
        });
    }

    let pw_str = password.map(SecretPassword::expose);
    let entries = match engine.list_entries(source, pw_str) {
        Ok(list) => list,
        Err(SealBoxError::Cancelled) => {
            return Ok(GrepReport {
                cancelled: true,
                ..GrepReport::default()
            });
        }
        Err(err) => return Err(err),
    };

    let filter = ArchiveFilter::new(opts.path_filter.clone());
    let mut candidates: Vec<_> = entries
        .into_iter()
        .filter(|entry| {
            !entry.is_dir && !entry.is_symlink && filter.should_include(&entry.path, false)
        })
        .collect();
    // Sort by ascending archive index for optimal solid-archive locality and deterministic order.
    candidates.sort_by_key(|entry| entry.index);

    let total_candidate_files = candidates.len();
    let mut report = GrepReport::default();

    for entry in candidates {
        if cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }

        if report.matches.len() >= opts.max_matches {
            if opts.max_matches > 0 {
                report.truncated = true;
            }
            break;
        }

        if entry.size > opts.max_file_bytes {
            report.files_skipped_oversized += 1;
            on_progress(GrepProgress {
                files_scanned: report.files_scanned,
                total_candidate_files,
                matches_found: report.matches.len(),
                bytes_scanned: report.bytes_scanned,
                current_entry: entry.path,
            });
            continue;
        }

        let remaining_total_bytes = opts.max_total_bytes.saturating_sub(report.bytes_scanned);
        if entry.size > remaining_total_bytes {
            report.truncated = true;
            break;
        }

        // Never pass `max_bytes == 0` to `extract_entry_to_mem` because 0 means unbounded in the
        // native engine ABI. Zero-budget entries are handled directly without extraction.
        let per_call_cap = opts.max_file_bytes.min(remaining_total_bytes);
        if per_call_cap == 0 {
            if entry.size > 0 {
                if opts.max_file_bytes == 0 {
                    report.files_skipped_oversized += 1;
                    continue;
                }
                report.truncated = true;
                break;
            }
            report.files_scanned += 1;
            on_progress(GrepProgress {
                files_scanned: report.files_scanned,
                total_candidate_files,
                matches_found: report.matches.len(),
                bytes_scanned: report.bytes_scanned,
                current_entry: entry.path,
            });
            continue;
        }

        let bytes =
            match engine.extract_entry_to_mem(source, pw_str, entry.index, per_call_cap, cancel) {
                Ok(data) => data,
                Err(SealBoxError::Cancelled) => {
                    report.cancelled = true;
                    break;
                }
                Err(SealBoxError::LimitExceeded(_)) => {
                    if per_call_cap < opts.max_file_bytes {
                        report.truncated = true;
                        break;
                    }
                    report.files_skipped_oversized += 1;
                    on_progress(GrepProgress {
                        files_scanned: report.files_scanned,
                        total_candidate_files,
                        matches_found: report.matches.len(),
                        bytes_scanned: report.bytes_scanned,
                        current_entry: entry.path,
                    });
                    continue;
                }
                Err(err) => return Err(err),
            };

        // Defense-in-depth cap check in case an engine/header under-reported actual payload length.
        let actual_len = bytes.len() as u64;
        if actual_len > opts.max_file_bytes {
            report.files_skipped_oversized += 1;
            on_progress(GrepProgress {
                files_scanned: report.files_scanned,
                total_candidate_files,
                matches_found: report.matches.len(),
                bytes_scanned: report.bytes_scanned,
                current_entry: entry.path,
            });
            continue;
        }
        if actual_len > remaining_total_bytes {
            report.truncated = true;
            break;
        }

        report.bytes_scanned = report.bytes_scanned.saturating_add(actual_len);

        let remaining_global_matches = opts.max_matches.saturating_sub(report.matches.len());
        let (file_res, mid_file_cancelled) = search_bytes_compiled(
            &entry.path,
            &bytes,
            &compiled,
            opts,
            remaining_global_matches,
            Some(cancel),
        );

        if file_res.skipped_binary {
            report.files_skipped_binary += 1;
        } else {
            report.files_scanned += 1;
            if !file_res.matches.is_empty() {
                report.files_matched += 1;
                report.matches.extend(file_res.matches);
            }
            if file_res.truncated {
                report.truncated = true;
            }
        }

        on_progress(GrepProgress {
            files_scanned: report.files_scanned,
            total_candidate_files,
            matches_found: report.matches.len(),
            bytes_scanned: report.bytes_scanned,
            current_entry: entry.path,
        });

        if mid_file_cancelled || cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }
    }

    Ok(report)
}

fn search_bytes_compiled(
    entry_path: &str,
    bytes: &[u8],
    compiled: &CompiledPattern,
    opts: &GrepOptions,
    remaining_global_matches: usize,
    cancel: Option<&CancelToken>,
) -> (BytesSearchResult, bool) {
    if opts.skip_binary && is_binary_bytes(bytes) {
        return (
            BytesSearchResult {
                matches: Vec::new(),
                skipped_binary: true,
                truncated: false,
            },
            false,
        );
    }

    let raw_lines = split_raw_lines(bytes);
    let max_for_this_file = opts.max_matches_per_file.min(remaining_global_matches);
    let mut matches = Vec::new();
    let mut truncated = false;
    let mut cancelled = false;
    let mut scratch = compiled.new_scratch();

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        if line_idx % CANCEL_CHECK_LINE_INTERVAL == 0
            && cancel.is_some_and(CancelToken::is_cancelled)
        {
            cancelled = true;
            break;
        }

        let line_cow = String::from_utf8_lossy(raw_line);
        let line: &str = &line_cow;

        let mut hit_spans = Vec::new();
        let line_hit_limit = max_for_this_file
            .saturating_sub(matches.len())
            .saturating_add(1);
        compiled.find_all_on_line(line, &mut scratch, line_hit_limit, &mut hit_spans);
        if hit_spans.is_empty() {
            continue;
        }

        let before_context = if opts.context_lines > 0 {
            let start = line_idx.saturating_sub(opts.context_lines);
            raw_lines[start..line_idx]
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect()
        } else {
            Vec::new()
        };

        let after_context = if opts.context_lines > 0 {
            let end = (line_idx + 1)
                .saturating_add(opts.context_lines)
                .min(raw_lines.len());
            raw_lines[line_idx + 1..end]
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect()
        } else {
            Vec::new()
        };

        let line_number = line_idx + 1;
        for (match_start, match_end) in hit_spans {
            if matches.len() >= max_for_this_file {
                truncated = true;
                break;
            }
            let column = line[..match_start].chars().count() + 1;
            matches.push(GrepMatch {
                entry_path: entry_path.to_string(),
                line_number,
                column,
                line_text: line.to_string(),
                match_start,
                match_end,
                before_context: before_context.clone(),
                after_context: after_context.clone(),
            });
        }

        if truncated {
            break;
        }
    }

    (
        BytesSearchResult {
            matches,
            skipped_binary: false,
            truncated,
        },
        cancelled,
    )
}

/// Splits raw bytes on LF (`\n`), stripping a single trailing CR (`\r`) per line without copying.
fn split_raw_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let mut end = i;
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            lines.push(&bytes[start..end]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        let mut end = bytes.len();
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        lines.push(&bytes[start..end]);
    }
    lines
}

fn invalid_pattern(msg: impl Into<String>) -> SealBoxError {
    SealBoxError::Io(io::Error::new(ErrorKind::InvalidInput, msg.into()))
}

fn fold_char(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_lowercase()
    } else {
        let mut lower = c.to_lowercase();
        match (lower.next(), lower.next()) {
            (Some(folded), None) => folded,
            _ => c,
        }
    }
}

// ============================================================================
// Compiled Pattern & Bounded Linear-Time Thompson NFA Engine
// ============================================================================

#[derive(Debug, Clone)]
enum CompiledPattern {
    LiteralExact(String),
    LiteralCaseInsensitive {
        ascii_lower: Option<Vec<u8>>,
        folded_chars: Vec<char>,
    },
    Nfa(ThompsonNfa),
}

struct PatternScratch {
    nfa: NfaScratch,
}

impl CompiledPattern {
    fn compile(query: &GrepPattern) -> Result<Self> {
        match query {
            GrepPattern::Literal {
                pattern,
                case_sensitive,
            } => {
                validate_pattern_bounds(pattern)?;
                if *case_sensitive {
                    Ok(Self::LiteralExact(pattern.clone()))
                } else {
                    let ascii_lower = if pattern.is_ascii() {
                        Some(pattern.bytes().map(|b| b.to_ascii_lowercase()).collect())
                    } else {
                        None
                    };
                    let folded_chars = pattern.chars().map(fold_char).collect();
                    Ok(Self::LiteralCaseInsensitive {
                        ascii_lower,
                        folded_chars,
                    })
                }
            }
            GrepPattern::Glob {
                pattern,
                case_sensitive,
            } => {
                validate_pattern_bounds(pattern)?;
                let ast = parse_glob_to_ast(pattern, *case_sensitive)?;
                let nfa = ThompsonNfa::compile(&ast)?;
                Ok(Self::Nfa(nfa))
            }
            GrepPattern::Regex {
                pattern,
                case_sensitive,
            } => {
                validate_pattern_bounds(pattern)?;
                let ast = parse_regex_to_ast(pattern, *case_sensitive)?;
                let nfa = ThompsonNfa::compile(&ast)?;
                Ok(Self::Nfa(nfa))
            }
        }
    }

    fn new_scratch(&self) -> PatternScratch {
        let state_count = match self {
            Self::Nfa(nfa) => nfa.states.len(),
            Self::LiteralExact(_) | Self::LiteralCaseInsensitive { .. } => 0,
        };
        PatternScratch {
            nfa: NfaScratch::new(state_count),
        }
    }

    fn find_all_on_line(
        &self,
        line: &str,
        scratch: &mut PatternScratch,
        max_hits: usize,
        out: &mut Vec<(usize, usize)>,
    ) {
        if max_hits == 0 {
            return;
        }
        match self {
            Self::LiteralExact(needle) => {
                let mut offset = 0usize;
                while offset <= line.len() && out.len() < max_hits {
                    let Some(rel) = line[offset..].find(needle.as_str()) else {
                        break;
                    };
                    let start = offset + rel;
                    let end = start + needle.len();
                    out.push((start, end));
                    offset = end;
                }
            }
            Self::LiteralCaseInsensitive {
                ascii_lower,
                folded_chars,
            } => {
                if line.is_ascii() {
                    if let Some(needle_bytes) = ascii_lower {
                        find_ascii_case_insensitive(line.as_bytes(), needle_bytes, max_hits, out);
                        return;
                    }
                }
                find_unicode_case_insensitive(line, folded_chars, max_hits, out);
            }
            Self::Nfa(nfa) => {
                nfa.find_all(line, &mut scratch.nfa, max_hits, out);
            }
        }
    }
}

fn validate_pattern_bounds(pattern: &str) -> Result<()> {
    if pattern.is_empty() {
        return Err(invalid_pattern("grep search pattern must not be empty"));
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "grep pattern length ({} bytes) exceeds maximum ({MAX_PATTERN_BYTES} bytes)",
            pattern.len()
        )));
    }
    Ok(())
}

fn find_ascii_case_insensitive(
    haystack: &[u8],
    needle_lower: &[u8],
    max_hits: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let nlen = needle_lower.len();
    if nlen == 0 || haystack.len() < nlen {
        return;
    }
    let first = needle_lower[0];
    let mut i = 0usize;
    while i + nlen <= haystack.len() && out.len() < max_hits {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + nlen]
                .iter()
                .zip(needle_lower.iter())
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            out.push((i, i + nlen));
            i += nlen;
        } else {
            i += 1;
        }
    }
}

fn find_unicode_case_insensitive(
    line: &str,
    needle_folded: &[char],
    max_hits: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let nlen = needle_folded.len();
    if nlen == 0 {
        return;
    }
    let chars: Vec<(usize, char)> = line
        .char_indices()
        .map(|(i, c)| (i, fold_char(c)))
        .collect();
    if chars.len() < nlen {
        return;
    }
    let mut i = 0usize;
    while i + nlen <= chars.len() && out.len() < max_hits {
        let matched = chars[i..i + nlen]
            .iter()
            .zip(needle_folded.iter())
            .all(|(&(_, h), &n)| h == n);
        if matched {
            let start_byte = chars[i].0;
            let end_byte = if i + nlen < chars.len() {
                chars[i + nlen].0
            } else {
                line.len()
            };
            out.push((start_byte, end_byte));
            i += nlen;
        } else {
            i += 1;
        }
    }
}

#[derive(Debug, Clone)]
enum ShorthandClass {
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl ShorthandClass {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Digit => ch.is_ascii_digit(),
            Self::NotDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_alphanumeric() || ch == '_',
            Self::NotWord => !(ch.is_alphanumeric() || ch == '_'),
            Self::Space => ch.is_whitespace(),
            Self::NotSpace => !ch.is_whitespace(),
        }
    }
}

#[derive(Debug, Clone)]
enum ClassItem {
    Range(char, char),
    Shorthand(ShorthandClass),
}

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal {
        ch: char,
        case_sensitive: bool,
    },
    Shorthand(ShorthandClass),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
        case_sensitive: bool,
    },
}

impl CharMatcher {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Any => true,
            Self::Literal {
                ch: expected,
                case_sensitive,
            } => {
                if *case_sensitive {
                    ch == *expected
                } else {
                    fold_char(ch) == fold_char(*expected)
                }
            }
            Self::Shorthand(sc) => sc.matches(ch),
            Self::Class {
                negated,
                items,
                case_sensitive,
            } => {
                let in_class = items.iter().any(|item| match item {
                    ClassItem::Shorthand(sc) => sc.matches(ch),
                    ClassItem::Range(lo, hi) => {
                        if *case_sensitive {
                            (*lo..=*hi).contains(&ch)
                        } else if lo.is_ascii() && hi.is_ascii() {
                            (*lo..=*hi).contains(&ch)
                                || (*lo..=*hi).contains(&ch.to_ascii_lowercase())
                                || (*lo..=*hi).contains(&ch.to_ascii_uppercase())
                        } else {
                            let folded = fold_char(ch);
                            let flo = fold_char(*lo);
                            let fhi = fold_char(*hi);
                            (*lo..=*hi).contains(&ch)
                                || (flo <= fhi && (flo..=fhi).contains(&folded))
                        }
                    }
                });
                if *negated { !in_class } else { in_class }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    Matcher(CharMatcher),
    AssertStart,
    AssertEnd,
    Concat(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    ZeroOrMore(Box<RegexAst>),
    OneOrMore(Box<RegexAst>),
    ZeroOrOne(Box<RegexAst>),
}

/// Translates a glob pattern (`*`, `?`, `[abc]`, `[!a-z]`/`[^a-z]`, `\x`) directly into a
/// [`RegexAst`] so glob grep executes on the same bounded linear-time Thompson NFA.
fn parse_glob_to_ast(pattern: &str, case_sensitive: bool) -> Result<RegexAst> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut nodes = Vec::with_capacity(chars.len());
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                nodes.push(RegexAst::ZeroOrMore(Box::new(RegexAst::Matcher(
                    CharMatcher::Any,
                ))));
            }
            '?' => {
                nodes.push(RegexAst::Matcher(CharMatcher::Any));
                i += 1;
            }
            '\\' => {
                if i + 1 < chars.len() {
                    nodes.push(RegexAst::Matcher(CharMatcher::Literal {
                        ch: chars[i + 1],
                        case_sensitive,
                    }));
                    i += 2;
                } else {
                    nodes.push(RegexAst::Matcher(CharMatcher::Literal {
                        ch: '\\',
                        case_sensitive,
                    }));
                    i += 1;
                }
            }
            '[' => {
                if let Some((matcher, next_i)) = parse_glob_char_class(&chars, i, case_sensitive) {
                    nodes.push(RegexAst::Matcher(matcher));
                    i = next_i;
                } else {
                    nodes.push(RegexAst::Matcher(CharMatcher::Literal {
                        ch: '[',
                        case_sensitive,
                    }));
                    i += 1;
                }
            }
            ch => {
                nodes.push(RegexAst::Matcher(CharMatcher::Literal {
                    ch,
                    case_sensitive,
                }));
                i += 1;
            }
        }
    }

    Ok(if nodes.is_empty() {
        RegexAst::Empty
    } else if nodes.len() == 1 {
        nodes.pop().unwrap()
    } else {
        RegexAst::Concat(nodes)
    })
}

fn parse_glob_char_class(
    chars: &[char],
    start: usize,
    case_sensitive: bool,
) -> Option<(CharMatcher, usize)> {
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }
    let negated = if chars[i] == '!' || chars[i] == '^' {
        i += 1;
        true
    } else {
        false
    };
    if i >= chars.len() {
        return None;
    }

    let mut items = Vec::new();
    let class_start = i;
    while i < chars.len() {
        if chars[i] == ']' && i > class_start {
            return Some((
                CharMatcher::Class {
                    negated,
                    items,
                    case_sensitive,
                },
                i + 1,
            ));
        }

        let lo = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            chars[i - 1]
        } else {
            let c = chars[i];
            i += 1;
            c
        };

        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            i += 1; // consume '-'
            let hi = if chars[i] == '\\' && i + 1 < chars.len() {
                i += 2;
                chars[i - 1]
            } else {
                let c = chars[i];
                i += 1;
                c
            };
            if lo <= hi {
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(hi, lo));
            }
        } else {
            items.push(ClassItem::Range(lo, lo));
        }
    }

    None
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    case_sensitive: bool,
    depth: usize,
}

fn parse_regex_to_ast(pattern: &str, case_sensitive: bool) -> Result<RegexAst> {
    let mut parser = RegexParser {
        chars: pattern.chars().collect(),
        pos: 0,
        case_sensitive,
        depth: 0,
    };
    let ast = parser.parse_alternation()?;
    if parser.pos < parser.chars.len() {
        return Err(invalid_pattern(format!(
            "unexpected '{}' at offset {} in regex pattern",
            parser.chars[parser.pos], parser.pos
        )));
    }
    Ok(ast)
}

impl RegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alternation(&mut self) -> Result<RegexAst> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<RegexAst> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            items.push(self.parse_repeat()?);
        }
        if items.is_empty() {
            Ok(RegexAst::Empty)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(RegexAst::Concat(items))
        }
    }

    fn parse_repeat(&mut self) -> Result<RegexAst> {
        let atom = self.parse_atom()?;
        if let Some(q @ ('*' | '+' | '?')) = self.peek() {
            if matches!(atom, RegexAst::AssertStart | RegexAst::AssertEnd) {
                return Err(invalid_pattern(format!(
                    "quantifier '{q}' cannot apply to anchor at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let wrapped = match q {
                '*' => RegexAst::ZeroOrMore(Box::new(atom)),
                '+' => RegexAst::OneOrMore(Box::new(atom)),
                '?' => RegexAst::ZeroOrOne(Box::new(atom)),
                _ => unreachable!(),
            };
            if matches!(self.peek(), Some('*' | '+' | '?')) {
                return Err(invalid_pattern(format!(
                    "chained quantifier '{}' at offset {} (use grouping)",
                    self.chars[self.pos], self.pos
                )));
            }
            Ok(wrapped)
        } else {
            Ok(atom)
        }
    }

    fn parse_atom(&mut self) -> Result<RegexAst> {
        let Some(ch) = self.peek() else {
            return Err(invalid_pattern("unexpected end of regex pattern"));
        };
        match ch {
            '*' | '+' | '?' => Err(invalid_pattern(format!(
                "dangling quantifier '{ch}' at offset {}",
                self.pos
            ))),
            '(' => {
                if self.depth >= MAX_REGEX_DEPTH {
                    return Err(SealBoxError::LimitExceeded(format!(
                        "regex group nesting depth exceeds limit ({MAX_REGEX_DEPTH})"
                    )));
                }
                self.pos += 1;
                self.depth += 1;
                let inner = self.parse_alternation()?;
                self.depth -= 1;
                if self.peek() != Some(')') {
                    return Err(invalid_pattern("unclosed group '(' in regex pattern"));
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_char_class(),
            '.' => {
                self.pos += 1;
                Ok(RegexAst::Matcher(CharMatcher::Any))
            }
            '^' => {
                self.pos += 1;
                Ok(RegexAst::AssertStart)
            }
            '$' => {
                self.pos += 1;
                Ok(RegexAst::AssertEnd)
            }
            '\\' => {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(invalid_pattern("trailing escape '\\' in regex pattern"));
                };
                self.pos += 1;
                Ok(RegexAst::Matcher(self.escape_to_matcher(esc)))
            }
            lit => {
                self.pos += 1;
                Ok(RegexAst::Matcher(CharMatcher::Literal {
                    ch: lit,
                    case_sensitive: self.case_sensitive,
                }))
            }
        }
    }

    fn escape_to_matcher(&self, esc: char) -> CharMatcher {
        match esc {
            'd' => CharMatcher::Shorthand(ShorthandClass::Digit),
            'D' => CharMatcher::Shorthand(ShorthandClass::NotDigit),
            'w' => CharMatcher::Shorthand(ShorthandClass::Word),
            'W' => CharMatcher::Shorthand(ShorthandClass::NotWord),
            's' => CharMatcher::Shorthand(ShorthandClass::Space),
            'S' => CharMatcher::Shorthand(ShorthandClass::NotSpace),
            't' => CharMatcher::Literal {
                ch: '\t',
                case_sensitive: true,
            },
            'n' => CharMatcher::Literal {
                ch: '\n',
                case_sensitive: true,
            },
            'r' => CharMatcher::Literal {
                ch: '\r',
                case_sensitive: true,
            },
            other => CharMatcher::Literal {
                ch: other,
                case_sensitive: self.case_sensitive,
            },
        }
    }

    fn parse_char_class(&mut self) -> Result<RegexAst> {
        self.pos += 1; // consume '['
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut items = Vec::new();
        let class_start = self.pos;

        while let Some(ch) = self.peek() {
            if ch == ']' && self.pos > class_start {
                self.pos += 1;
                return Ok(RegexAst::Matcher(CharMatcher::Class {
                    negated,
                    items,
                    case_sensitive: self.case_sensitive,
                }));
            }

            let first = self.parse_class_atom()?;
            let is_range = self.peek() == Some('-')
                && self
                    .chars
                    .get(self.pos + 1)
                    .is_some_and(|&next| next != ']');
            match first {
                ClassAtom::Single(lo) if is_range => {
                    self.pos += 1; // consume '-'
                    match self.parse_class_atom()? {
                        ClassAtom::Single(hi) => {
                            if lo > hi {
                                return Err(invalid_pattern(format!(
                                    "invalid character class range '{lo}-{hi}' in regex pattern"
                                )));
                            }
                            items.push(ClassItem::Range(lo, hi));
                        }
                        ClassAtom::Shorthand(sc) => {
                            items.push(ClassItem::Range(lo, lo));
                            items.push(ClassItem::Range('-', '-'));
                            items.push(ClassItem::Shorthand(sc));
                        }
                    }
                }
                ClassAtom::Single(c) => items.push(ClassItem::Range(c, c)),
                ClassAtom::Shorthand(sc) => items.push(ClassItem::Shorthand(sc)),
            }
        }

        Err(invalid_pattern(
            "unclosed character class '[' in regex pattern",
        ))
    }

    fn parse_class_atom(&mut self) -> Result<ClassAtom> {
        let Some(ch) = self.peek() else {
            return Err(invalid_pattern(
                "unclosed character class '[' in regex pattern",
            ));
        };
        self.pos += 1;
        if ch != '\\' {
            return Ok(ClassAtom::Single(ch));
        }
        let Some(esc) = self.peek() else {
            return Err(invalid_pattern(
                "trailing escape '\\' inside character class",
            ));
        };
        self.pos += 1;
        Ok(match esc {
            'd' => ClassAtom::Shorthand(ShorthandClass::Digit),
            'D' => ClassAtom::Shorthand(ShorthandClass::NotDigit),
            'w' => ClassAtom::Shorthand(ShorthandClass::Word),
            'W' => ClassAtom::Shorthand(ShorthandClass::NotWord),
            's' => ClassAtom::Shorthand(ShorthandClass::Space),
            'S' => ClassAtom::Shorthand(ShorthandClass::NotSpace),
            't' => ClassAtom::Single('\t'),
            'n' => ClassAtom::Single('\n'),
            'r' => ClassAtom::Single('\r'),
            other => ClassAtom::Single(other),
        })
    }
}

enum ClassAtom {
    Single(char),
    Shorthand(ShorthandClass),
}

#[derive(Debug, Clone)]
enum NfaState {
    MatchChar { matcher: CharMatcher, out: usize },
    Split(usize, usize),
    AssertStart { out: usize },
    AssertEnd { out: usize },
    Accept,
}

#[derive(Debug, Clone)]
struct ThompsonNfa {
    states: Vec<NfaState>,
    start: usize,
}

struct NfaScratch {
    seen: Vec<u32>,
    gen_id: u32,
    curr: Vec<(usize, usize)>,
    closed: Vec<(usize, usize)>,
    next: Vec<(usize, usize)>,
    stack: Vec<usize>,
}

impl NfaScratch {
    fn new(state_count: usize) -> Self {
        Self {
            seen: vec![0; state_count],
            gen_id: 0,
            curr: Vec::with_capacity(state_count.min(64)),
            closed: Vec::with_capacity(state_count.min(64)),
            next: Vec::with_capacity(state_count.min(64)),
            stack: Vec::with_capacity(state_count.min(64)),
        }
    }

    fn next_gen(&mut self) -> u32 {
        self.gen_id = self.gen_id.wrapping_add(1);
        if self.gen_id == 0 {
            self.seen.fill(0);
            self.gen_id = 1;
        }
        self.gen_id
    }
}

impl ThompsonNfa {
    fn compile(ast: &RegexAst) -> Result<Self> {
        let mut states = Vec::new();
        let accept = push_state(&mut states, NfaState::Accept)?;
        let start = compile_ast_node(&mut states, ast, accept)?;
        Ok(Self { states, start })
    }

    /// Finds up to `max_hits` non-overlapping leftmost-longest matches on `line`.
    fn find_all(
        &self,
        line: &str,
        scratch: &mut NfaScratch,
        max_hits: usize,
        out: &mut Vec<(usize, usize)>,
    ) {
        let chars: Vec<(usize, char)> = line.char_indices().collect();
        let n = chars.len();
        let mut search_pos = 0usize;
        let mut last_match_end: Option<usize> = None;

        while search_pos <= n && out.len() < max_hits {
            let Some((start_idx, end_idx)) = self.find_from(&chars, search_pos, scratch) else {
                break;
            };

            // Avoid emitting a redundant zero-length match immediately after a non-empty match
            // at the exact same offset (standard `regex::find_iter` semantics).
            if start_idx == end_idx && last_match_end == Some(end_idx) {
                if search_pos == n {
                    break;
                }
                search_pos += 1;
                continue;
            }

            let start_byte = if start_idx < n {
                chars[start_idx].0
            } else {
                line.len()
            };
            let end_byte = if end_idx < n {
                chars[end_idx].0
            } else {
                line.len()
            };
            out.push((start_byte, end_byte));
            last_match_end = Some(end_idx);

            if end_idx > start_idx {
                search_pos = end_idx;
            } else {
                if end_idx == n {
                    break;
                }
                search_pos = end_idx + 1;
            }
        }
    }

    /// Runs the linear-time Thompson NFA simulation starting at `search_start` in `chars`.
    ///
    /// Preserves non-decreasing thread `start` order across every step so each NFA state is
    /// visited at most once per character position (`O(n * states.len())` worst case).
    fn find_from(
        &self,
        chars: &[(usize, char)],
        search_start: usize,
        scratch: &mut NfaScratch,
    ) -> Option<(usize, usize)> {
        let n = chars.len();
        scratch.curr.clear();
        let mut best_match: Option<(usize, usize)> = None;

        for pos in search_start..=n {
            if best_match.is_none() {
                scratch.curr.push((self.start, pos));
            }

            // Epsilon closure in non-decreasing `start` order: first visit to any state owns the
            // leftmost possible start index.
            let eps_gen = scratch.next_gen();
            scratch.closed.clear();

            for idx in 0..scratch.curr.len() {
                let (state_id, start_idx) = scratch.curr[idx];
                if best_match.is_some_and(|(best_start, _)| start_idx > best_start) {
                    break;
                }
                if scratch.seen[state_id] == eps_gen {
                    continue;
                }
                scratch.seen[state_id] = eps_gen;
                scratch.stack.clear();
                scratch.stack.push(state_id);

                while let Some(u) = scratch.stack.pop() {
                    match &self.states[u] {
                        NfaState::Split(a, b) => {
                            for target in [*b, *a] {
                                if scratch.seen[target] != eps_gen {
                                    scratch.seen[target] = eps_gen;
                                    scratch.stack.push(target);
                                }
                            }
                        }
                        NfaState::AssertStart { out } => {
                            if pos == 0 && scratch.seen[*out] != eps_gen {
                                scratch.seen[*out] = eps_gen;
                                scratch.stack.push(*out);
                            }
                        }
                        NfaState::AssertEnd { out } => {
                            if pos == n && scratch.seen[*out] != eps_gen {
                                scratch.seen[*out] = eps_gen;
                                scratch.stack.push(*out);
                            }
                        }
                        NfaState::Accept => {
                            best_match = match best_match {
                                None => Some((start_idx, pos)),
                                Some((bs, be))
                                    if start_idx < bs || (start_idx == bs && pos > be) =>
                                {
                                    Some((start_idx, pos))
                                }
                                other => other,
                            };
                        }
                        NfaState::MatchChar { .. } => {
                            scratch.closed.push((u, start_idx));
                        }
                    }
                }
            }

            let Some(&(_, ch)) = chars.get(pos) else {
                break;
            };
            let step_gen = scratch.next_gen();
            scratch.next.clear();

            for &(u, start_idx) in &scratch.closed {
                if best_match.is_some_and(|(best_start, _)| start_idx > best_start) {
                    break;
                }
                if let NfaState::MatchChar { matcher, out } = &self.states[u] {
                    if matcher.matches(ch) && scratch.seen[*out] != step_gen {
                        scratch.seen[*out] = step_gen;
                        scratch.next.push((*out, start_idx));
                    }
                }
            }

            std::mem::swap(&mut scratch.curr, &mut scratch.next);
            if scratch.curr.is_empty() && best_match.is_some() {
                break;
            }
        }

        best_match
    }
}

fn push_state(states: &mut Vec<NfaState>, state: NfaState) -> Result<usize> {
    if states.len() >= MAX_NFA_STATES {
        return Err(SealBoxError::LimitExceeded(format!(
            "compiled grep pattern exceeds maximum NFA state budget ({MAX_NFA_STATES})"
        )));
    }
    let idx = states.len();
    states.push(state);
    Ok(idx)
}

fn compile_ast_node(states: &mut Vec<NfaState>, ast: &RegexAst, next: usize) -> Result<usize> {
    match ast {
        RegexAst::Empty => Ok(next),
        RegexAst::Matcher(matcher) => push_state(
            states,
            NfaState::MatchChar {
                matcher: matcher.clone(),
                out: next,
            },
        ),
        RegexAst::AssertStart => push_state(states, NfaState::AssertStart { out: next }),
        RegexAst::AssertEnd => push_state(states, NfaState::AssertEnd { out: next }),
        RegexAst::Concat(nodes) => {
            let mut cur = next;
            for node in nodes.iter().rev() {
                cur = compile_ast_node(states, node, cur)?;
            }
            Ok(cur)
        }
        RegexAst::Alt(branches) => {
            let mut entries = Vec::with_capacity(branches.len());
            for branch in branches {
                entries.push(compile_ast_node(states, branch, next)?);
            }
            let Some(&last) = entries.last() else {
                return Ok(next);
            };
            let mut cur = last;
            for &entry in entries[..entries.len() - 1].iter().rev() {
                cur = push_state(states, NfaState::Split(entry, cur))?;
            }
            Ok(cur)
        }
        RegexAst::ZeroOrOne(inner) => {
            let inner_entry = compile_ast_node(states, inner, next)?;
            push_state(states, NfaState::Split(inner_entry, next))
        }
        RegexAst::ZeroOrMore(inner) => {
            let split_idx = push_state(states, NfaState::Split(0, next))?;
            let inner_entry = compile_ast_node(states, inner, split_idx)?;
            states[split_idx] = NfaState::Split(inner_entry, next);
            Ok(split_idx)
        }
        RegexAst::OneOrMore(inner) => {
            let split_idx = push_state(states, NfaState::Split(0, next))?;
            let inner_entry = compile_ast_node(states, inner, split_idx)?;
            states[split_idx] = NfaState::Split(inner_entry, next);
            Ok(inner_entry)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Instant;

    use crate::archive::{
        ArchiveEntry, ArchiveSummary, CompressItem, CompressOptions, ExtractOptions, ProgressEvent,
    };

    fn make_entry(
        index: u32,
        path: &str,
        size: u64,
        is_dir: bool,
        is_symlink: bool,
    ) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size,
            packed_size: size,
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink,
        }
    }

    struct MockGrepEngine {
        entries: Vec<ArchiveEntry>,
        payloads: HashMap<u32, Vec<u8>>,
        expected_password: Option<String>,
        extracted_indices: Mutex<Vec<u32>>,
        enforce_max_bytes: bool,
        cancel_on_extract_index: Option<u32>,
    }

    impl MockGrepEngine {
        fn new(entries: Vec<ArchiveEntry>, payloads: HashMap<u32, Vec<u8>>) -> Self {
            Self {
                entries,
                payloads,
                expected_password: None,
                extracted_indices: Mutex::new(Vec::new()),
                enforce_max_bytes: true,
                cancel_on_extract_index: None,
            }
        }

        fn with_password(mut self, pw: &str) -> Self {
            self.expected_password = Some(pw.to_string());
            self
        }

        fn extracted(&self) -> Vec<u32> {
            self.extracted_indices.lock().unwrap().clone()
        }
    }

    impl ArchiveEngine for MockGrepEngine {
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
            password: Option<&str>,
        ) -> Result<Vec<ArchiveEntry>> {
            if let Some(expected) = self.expected_password.as_deref() {
                match password {
                    None => return Err(SealBoxError::PasswordRequired),
                    Some(got) if got != expected => return Err(SealBoxError::InvalidPassword),
                    _ => {}
                }
            }
            Ok(self.entries.clone())
        }

        fn test_password(
            &self,
            _source: &ArchiveSource,
            _password: &str,
            _target_entry_index: Option<u32>,
            _cancel: &CancelToken,
        ) -> Result<bool> {
            Ok(true)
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

        fn extract_entry_to_mem(
            &self,
            _source: &ArchiveSource,
            password: Option<&str>,
            entry_index: u32,
            max_bytes: u64,
            cancel: &CancelToken,
        ) -> Result<Vec<u8>> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if self.cancel_on_extract_index == Some(entry_index) {
                return Err(SealBoxError::Cancelled);
            }
            if let Some(expected) = self.expected_password.as_deref() {
                match password {
                    None => return Err(SealBoxError::PasswordRequired),
                    Some(got) if got != expected => return Err(SealBoxError::InvalidPassword),
                    _ => {}
                }
            }
            self.extracted_indices.lock().unwrap().push(entry_index);
            let data = self
                .payloads
                .get(&entry_index)
                .ok_or_else(|| SealBoxError::NotFound(format!("entry {entry_index}")))?;
            if self.enforce_max_bytes && max_bytes > 0 && (data.len() as u64) > max_bytes {
                return Err(SealBoxError::LimitExceeded(format!(
                    "entry {entry_index} exceeds max_bytes ({max_bytes})"
                )));
            }
            Ok(data.clone())
        }
    }

    #[test]
    fn defaults_and_serde_roundtrip() {
        let opts = GrepOptions::default();
        assert_eq!(opts.max_file_bytes, 8 * 1024 * 1024);
        assert_eq!(opts.max_total_bytes, 256 * 1024 * 1024);
        assert_eq!(opts.max_matches, 5_000);
        assert_eq!(opts.max_matches_per_file, 200);
        assert_eq!(opts.context_lines, 0);
        assert!(opts.skip_binary);

        let json = serde_json::to_string(&opts).expect("serialize GrepOptions");
        let parsed: GrepOptions = serde_json::from_str(&json).expect("deserialize GrepOptions");
        assert_eq!(parsed, opts);

        let pat = GrepPattern::regex(r"err_\d+", false);
        let pat_json = serde_json::to_string(&pat).expect("serialize GrepPattern");
        let pat_back: GrepPattern =
            serde_json::from_str(&pat_json).expect("deserialize GrepPattern");
        assert_eq!(pat_back, pat);
    }

    #[test]
    fn literal_case_sensitive_and_insensitive_with_unicode_and_crlf() {
        let data = "alpha Beta beta\r\n你好 CAFÉ world\ncafé again\n".as_bytes();
        let opts = GrepOptions::default();

        let sensitive = search_bytes(
            "notes.txt",
            data,
            &GrepPattern::literal("Beta", true),
            &opts,
        )
        .expect("case-sensitive literal search");
        assert_eq!(sensitive.matches.len(), 1);
        let m = &sensitive.matches[0];
        assert_eq!(m.entry_path, "notes.txt");
        assert_eq!(m.line_number, 1);
        assert_eq!(m.column, 7);
        assert_eq!(m.line_text, "alpha Beta beta");
        assert_eq!(&m.line_text[m.match_start..m.match_end], "Beta");

        let insensitive = search_bytes(
            "notes.txt",
            data,
            &GrepPattern::literal("beta", false),
            &opts,
        )
        .expect("case-insensitive ASCII literal search");
        assert_eq!(insensitive.matches.len(), 2);
        assert_eq!(insensitive.matches[0].column, 7);
        assert_eq!(insensitive.matches[1].column, 12);

        let unicode = search_bytes(
            "notes.txt",
            data,
            &GrepPattern::literal("café", false),
            &opts,
        )
        .expect("case-insensitive Unicode literal search");
        assert_eq!(unicode.matches.len(), 2);
        assert_eq!(unicode.matches[0].line_number, 2);
        // "你好 " is 3 Unicode scalar values, so 'C' starts at 1-based column 4.
        assert_eq!(unicode.matches[0].column, 4);
        assert_eq!(
            &unicode.matches[0].line_text
                [unicode.matches[0].match_start..unicode.matches[0].match_end],
            "CAFÉ"
        );
        assert_eq!(unicode.matches[1].line_number, 3);
        assert_eq!(unicode.matches[1].column, 1);
    }

    #[test]
    fn glob_wildcards_char_classes_and_escapes() {
        let data = b"error_042: timeout\nWARN_99: ok\nliteral *star* here\nfoo1bar\nfooXbar\n";
        let opts = GrepOptions::default();

        let r1 = search_bytes(
            "app.log",
            data,
            &GrepPattern::glob("error_???:*out", true),
            &opts,
        )
        .expect("glob wildcard search");
        assert_eq!(r1.matches.len(), 1);
        assert_eq!(r1.matches[0].line_number, 1);
        assert_eq!(
            &r1.matches[0].line_text[r1.matches[0].match_start..r1.matches[0].match_end],
            "error_042: timeout"
        );

        let r2 = search_bytes(
            "app.log",
            data,
            &GrepPattern::glob("warn_[0-9][0-9]", false),
            &opts,
        )
        .expect("glob case-insensitive class");
        assert_eq!(r2.matches.len(), 1);
        assert_eq!(r2.matches[0].line_number, 2);

        let r3 = search_bytes(
            "app.log",
            data,
            &GrepPattern::glob(r"\*star\*", true),
            &opts,
        )
        .expect("glob escaped wildcards");
        assert_eq!(r3.matches.len(), 1);
        assert_eq!(r3.matches[0].line_number, 3);
        assert_eq!(
            &r3.matches[0].line_text[r3.matches[0].match_start..r3.matches[0].match_end],
            "*star*"
        );

        let r4 = search_bytes(
            "app.log",
            data,
            &GrepPattern::glob("foo[!0-9]bar", true),
            &opts,
        )
        .expect("glob negated class");
        assert_eq!(r4.matches.len(), 1);
        assert_eq!(r4.matches[0].line_number, 5);
    }

    #[test]
    fn thompson_nfa_regex_features_and_syntax_validation() {
        let data = concat!(
            "2026-12-21 ERROR [auth] user_42 failed (code=500)\n",
            "2026-12-21 info  [core] ok\n",
            "ab abc abbc\n",
            "foo.bar fooXbar\n",
            "bracket ] and dash - test\n",
        )
        .as_bytes();
        let opts = GrepOptions::default();

        // Anchors, alternation, grouping, character classes, and shorthands (\d, \w, \s).
        let r1 = search_bytes(
            "sys.log",
            data,
            &GrepPattern::regex(r"^\d+-\d+-\d+\s+(ERROR|WARN)\s+\[([a-z]+)\]\s+\w+", true),
            &opts,
        )
        .expect("regex match");
        assert_eq!(r1.matches.len(), 1);
        assert_eq!(r1.matches[0].line_number, 1);
        assert_eq!(
            &r1.matches[0].line_text[r1.matches[0].match_start..r1.matches[0].match_end],
            "2026-12-21 ERROR [auth] user_42"
        );

        // Negated class + end anchor + case-insensitive (`CODE` matches `code`, `500` has no 1-4).
        let r2 = search_bytes(
            "sys.log",
            data,
            &GrepPattern::regex(r"CODE=[^1-4]+\)$", false),
            &opts,
        )
        .expect("regex end anchor + negated class");
        assert_eq!(r2.matches.len(), 1);
        assert_eq!(
            &r2.matches[0].line_text[r2.matches[0].match_start..r2.matches[0].match_end],
            "code=500)"
        );

        // Leftmost-longest + multiple non-overlapping matches on one line.
        let r3 = search_bytes("sys.log", data, &GrepPattern::regex(r"ab+c?", true), &opts)
            .expect("multiple regex matches");
        assert_eq!(r3.matches.len(), 3);
        let texts: Vec<&str> = r3
            .matches
            .iter()
            .map(|m| &m.line_text[m.match_start..m.match_end])
            .collect();
        assert_eq!(texts, vec!["ab", "abc", "abbc"]);

        // Escaped literal dot must not match 'X'.
        let r4 = search_bytes(
            "sys.log",
            data,
            &GrepPattern::regex(r"foo\.bar", true),
            &opts,
        )
        .expect("escaped dot");
        assert_eq!(r4.matches.len(), 1);
        assert_eq!(
            &r4.matches[0].line_text[r4.matches[0].match_start..r4.matches[0].match_end],
            "foo.bar"
        );

        // Class with leading ']' and trailing '-'.
        let r5 = search_bytes("sys.log", data, &GrepPattern::regex(r"[]a-]", true), &opts)
            .expect("special class chars");
        assert!(
            r5.matches
                .iter()
                .any(|m| { m.line_number == 5 && &m.line_text[m.match_start..m.match_end] == "]" })
        );
        assert!(
            r5.matches
                .iter()
                .any(|m| { m.line_number == 5 && &m.line_text[m.match_start..m.match_end] == "-" })
        );

        // Anchor '^' must only match at start of line, even after finding a match.
        let r6 = search_bytes("a.txt", b"aa", &GrepPattern::regex(r"^a", true), &opts)
            .expect("start anchor once");
        assert_eq!(r6.matches.len(), 1);
        assert_eq!(r6.matches[0].match_start, 0);
        assert_eq!(r6.matches[0].match_end, 1);

        // Epsilon cycles ((a*)*) must terminate cleanly without infinite loop.
        let r7 = search_bytes("a.txt", b"aaa", &GrepPattern::regex(r"(a*)*", true), &opts)
            .expect("epsilon cycle immunity");
        assert_eq!(r7.matches.len(), 1);
        assert_eq!(r7.matches[0].match_start, 0);
        assert_eq!(r7.matches[0].match_end, 3);

        // Invalid syntax patterns must return Err cleanly.
        for bad in [
            "", "(abc", "abc)", "[abc", "[z-a]", "*abc", "a**", r"abc\", "^*",
        ] {
            assert!(
                search_bytes("a.txt", b"abc", &GrepPattern::regex(bad, true), &opts).is_err(),
                "expected error for invalid regex {bad:?}"
            );
        }

        // Overly large NFA state count rejected with LimitExceeded.
        let huge_pattern = "a?".repeat(MAX_NFA_STATES);
        let err = search_bytes(
            "a.txt",
            b"a",
            &GrepPattern::regex(huge_pattern, true),
            &opts,
        )
        .expect_err("huge NFA pattern should exceed state budget");
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));

        // Excessive parenthesized nesting depth rejected without stack overflow.
        let deep = format!(
            "{}a{}",
            "(".repeat(MAX_REGEX_DEPTH + 4),
            ")".repeat(MAX_REGEX_DEPTH + 4)
        );
        let depth_err = search_bytes("a.txt", b"a", &GrepPattern::regex(deep, true), &opts)
            .expect_err("deep nesting should exceed depth limit");
        assert!(matches!(depth_err, SealBoxError::LimitExceeded(_)));
    }

    #[test]
    fn regex_redos_linear_time_proof() {
        // Classic pathological backtracking benchmark: `a?`x25 + `a`x25 against 25 'a's
        // (exponential 2^25 steps in backtracking engines; strictly linear in Thompson NFA).
        let pattern = format!("{}{}", "a?".repeat(25), "a".repeat(25));
        let compiled = CompiledPattern::compile(&GrepPattern::regex(pattern, true))
            .expect("compile ReDoS regex");
        let opts = GrepOptions::default();

        let hit_input = "a".repeat(25);
        let miss_input = "a".repeat(24);

        let start = Instant::now();
        let (hit_res, _) = search_bytes_compiled(
            "redos.txt",
            hit_input.as_bytes(),
            &compiled,
            &opts,
            opts.max_matches,
            None,
        );
        let (miss_res, _) = search_bytes_compiled(
            "redos.txt",
            miss_input.as_bytes(),
            &compiled,
            &opts,
            opts.max_matches,
            None,
        );
        let elapsed = start.elapsed();

        assert_eq!(hit_res.matches.len(), 1);
        assert_eq!(hit_res.matches[0].match_start, 0);
        assert_eq!(hit_res.matches[0].match_end, 25);
        assert!(miss_res.matches.is_empty());
        assert!(
            elapsed.as_millis() < 10,
            "Thompson NFA ReDoS benchmark exceeded 10ms budget: {elapsed:?}"
        );

        // Nested quantifier catastrophic backtracking pattern: (a+)+b against 500 'a's.
        let evil = CompiledPattern::compile(&GrepPattern::regex("(a+)+b", true))
            .expect("compile nested quantifier");
        let evil_input = "a".repeat(500);
        let start2 = Instant::now();
        let (evil_res, _) = search_bytes_compiled(
            "evil.txt",
            evil_input.as_bytes(),
            &evil,
            &opts,
            opts.max_matches,
            None,
        );
        let elapsed2 = start2.elapsed();
        assert!(evil_res.matches.is_empty());
        assert!(
            elapsed2.as_millis() < 10,
            "nested quantifier scan exceeded 10ms budget: {elapsed2:?}"
        );
    }

    #[test]
    fn binary_detection_skips_nul_and_control_bytes_but_preserves_utf8_and_cjk() {
        let opts = GrepOptions::default();
        let query = GrepPattern::literal("needle", true);

        let nul_blob = b"ELF\x00needle\x00binary";
        let r_nul = search_bytes("app.bin", nul_blob, &query, &opts).expect("binary skip");
        assert!(r_nul.skipped_binary);
        assert!(r_nul.matches.is_empty());

        // High control-byte ratio (>5%) without NUL is also treated as binary.
        let mut ctrl_blob = vec![0x01u8; 20];
        ctrl_blob.extend_from_slice(b"needle plain text padding");
        let r_ctrl = search_bytes("ctrl.bin", &ctrl_blob, &query, &opts).expect("ctrl skip");
        assert!(r_ctrl.skipped_binary);

        // Opting out of skip_binary scans safely with lossy UTF-8.
        let scan_bin_opts = GrepOptions {
            skip_binary: false,
            ..GrepOptions::default()
        };
        let r_forced =
            search_bytes("app.bin", nul_blob, &query, &scan_bin_opts).expect("forced binary scan");
        assert!(!r_forced.skipped_binary);
        assert_eq!(r_forced.matches.len(), 1);

        // UTF-8 CJK and legacy high-byte text must NOT be misclassified as binary.
        let utf8_cjk = "中文内容 needle 测试\n".as_bytes();
        let r_cjk = search_bytes("cjk.txt", utf8_cjk, &query, &opts).expect("cjk scan");
        assert!(!r_cjk.skipped_binary);
        assert_eq!(r_cjk.matches.len(), 1);

        // Raw GBK bytes (0xC4 0xE3 0xBA 0xC3 = "你好") + ASCII "needle".
        let gbk_bytes = b"\xC4\xE3\xBA\xC3 needle \xCA\xC0\xBD\xE7\n";
        let r_gbk = search_bytes("gbk.txt", gbk_bytes, &query, &opts).expect("gbk scan");
        assert!(!r_gbk.skipped_binary);
        assert_eq!(r_gbk.matches.len(), 1);
    }

    #[test]
    fn context_lines_capture_boundaries_correctly() {
        let data = b"line1 hit\nline2\nline3\nline4 hit\nline5\n";
        let opts = GrepOptions {
            context_lines: 2,
            ..GrepOptions::default()
        };
        let res = search_bytes("ctx.txt", data, &GrepPattern::literal("hit", true), &opts)
            .expect("context search");
        assert_eq!(res.matches.len(), 2);

        assert_eq!(res.matches[0].line_number, 1);
        assert!(res.matches[0].before_context.is_empty());
        assert_eq!(res.matches[0].after_context, vec!["line2", "line3"]);

        assert_eq!(res.matches[1].line_number, 4);
        assert_eq!(res.matches[1].before_context, vec!["line2", "line3"]);
        assert_eq!(res.matches[1].after_context, vec!["line5"]);
    }

    #[test]
    fn grep_archive_filters_budgets_binary_and_passwords() {
        let entries = vec![
            make_entry(0, "src/", 0, true, false),
            make_entry(1, "src/link.rs", 12, false, true),
            make_entry(2, "__MACOSX/.DS_Store", 10, false, false),
            make_entry(3, "src/main.rs", 38, false, false),
            make_entry(4, "src/logo.png", 16, false, false),
            make_entry(5, "src/huge.log", 1024, false, false),
            make_entry(6, "docs/readme.md", 24, false, false),
        ];

        let mut payloads = HashMap::new();
        payloads.insert(2, b"TODO junk\n".to_vec());
        payloads.insert(3, b"fn main() {\n    // TODO: fix\n}\n".to_vec());
        payloads.insert(4, b"\x89PNG\r\n\x1A\n\x00TODO\x00\x00\x00".to_vec());
        payloads.insert(5, vec![b'A'; 1024]);
        payloads.insert(6, b"Read docs\nTODO: update\n".to_vec());

        let engine = MockGrepEngine::new(entries, payloads).with_password("s3cr3t");
        let source = ArchiveSource::Path("demo.7z".into());
        let secret = SecretPassword::new("s3cr3t");
        let cancel = CancelToken::new();

        let opts = GrepOptions {
            path_filter: FilterOptions {
                exclude_os_junk: true,
                include_globs: vec!["src/**".into()],
                ..FilterOptions::default()
            },
            max_file_bytes: 512,
            max_total_bytes: 4096,
            context_lines: 1,
            ..GrepOptions::default()
        };

        let progress_events = Mutex::new(Vec::new());
        let report = grep_archive(
            &engine,
            &source,
            Some(&secret),
            &GrepPattern::literal("TODO", true),
            &opts,
            &cancel,
            &|p| progress_events.lock().unwrap().push(p),
        )
        .expect("grep_archive succeeds");

        assert!(!report.cancelled);
        assert!(!report.truncated);
        assert_eq!(report.files_scanned, 1); // src/main.rs
        assert_eq!(report.files_matched, 1);
        assert_eq!(report.files_skipped_binary, 1); // src/logo.png
        assert_eq!(report.files_skipped_oversized, 1); // src/huge.log
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].entry_path, "src/main.rs");
        assert_eq!(report.matches[0].line_number, 2);
        assert_eq!(report.matches[0].before_context, vec!["fn main() {"]);
        assert_eq!(report.matches[0].after_context, vec!["}"]);

        // Oversized entry (5), OS junk (2), symlink (1), dir (0), and filtered-out docs (6)
        // must never have been extracted into memory.
        assert_eq!(engine.extracted(), vec![3, 4]);
        assert!(!progress_events.lock().unwrap().is_empty());

        // Wrong password propagates InvalidPassword without ever exposing password text.
        let wrong = SecretPassword::new("wrong_pw_value");
        let err = grep_archive(
            &engine,
            &source,
            Some(&wrong),
            &GrepPattern::literal("TODO", true),
            &opts,
            &cancel,
            &|_| {},
        )
        .expect_err("wrong password must error");
        assert!(matches!(err, SealBoxError::InvalidPassword));
        assert!(!err.to_string().contains("wrong_pw_value"));
    }

    #[test]
    fn grep_archive_enforces_cumulative_bytes_and_match_caps() {
        let entries = vec![
            make_entry(0, "a.txt", 20, false, false),
            make_entry(1, "b.txt", 20, false, false),
            make_entry(2, "c.txt", 20, false, false),
        ];
        let mut payloads = HashMap::new();
        payloads.insert(0, b"hit\nhit\nhit\nxxxxxxxx".to_vec());
        payloads.insert(1, b"hit\nhit\nxxxxxxxxxxxx".to_vec());
        payloads.insert(2, b"hit\nxxxxxxxxxxxxxxxx".to_vec());

        let engine = MockGrepEngine::new(entries, payloads);
        let source = ArchiveSource::Path("caps.zip".into());
        let cancel = CancelToken::new();

        // Cumulative total byte budget stops after 2 files (40 bytes).
        let byte_cap_opts = GrepOptions {
            path_filter: FilterOptions::none(),
            max_file_bytes: 100,
            max_total_bytes: 40,
            max_matches: 100,
            max_matches_per_file: 2,
            ..GrepOptions::default()
        };
        let r_bytes = grep_archive(
            &engine,
            &source,
            None,
            &GrepPattern::literal("hit", true),
            &byte_cap_opts,
            &cancel,
            &|_| {},
        )
        .expect("byte-capped grep");
        assert!(r_bytes.truncated);
        assert_eq!(r_bytes.bytes_scanned, 40);
        assert_eq!(r_bytes.files_scanned, 2);
        assert_eq!(r_bytes.matches.len(), 4); // 2 capped from a.txt + 2 from b.txt
        assert_eq!(engine.extracted(), vec![0, 1]);

        // Global max_matches cap stops early without extracting c.txt.
        let engine2 = MockGrepEngine::new(
            vec![
                make_entry(0, "a.txt", 12, false, false),
                make_entry(1, "b.txt", 12, false, false),
            ],
            HashMap::from([
                (0, b"hit\nhit\nhit\n".to_vec()),
                (1, b"hit\nhit\nhit\n".to_vec()),
            ]),
        );
        let match_cap_opts = GrepOptions {
            path_filter: FilterOptions::none(),
            max_matches: 2,
            max_matches_per_file: 10,
            ..GrepOptions::default()
        };
        let r_matches = grep_archive(
            &engine2,
            &source,
            None,
            &GrepPattern::literal("hit", true),
            &match_cap_opts,
            &cancel,
            &|_| {},
        )
        .expect("match-capped grep");
        assert!(r_matches.truncated);
        assert_eq!(r_matches.matches.len(), 2);
        assert_eq!(engine2.extracted(), vec![0]);
    }

    #[test]
    fn grep_archive_cooperative_cancellation() {
        let entries = vec![
            make_entry(0, "a.txt", 10, false, false),
            make_entry(1, "b.txt", 10, false, false),
            make_entry(2, "c.txt", 10, false, false),
        ];
        let payloads = HashMap::from([
            (0, b"match one\n".to_vec()),
            (1, b"match two\n".to_vec()),
            (2, b"match tri\n".to_vec()),
        ]);
        let source = ArchiveSource::Path("cancel.7z".into());
        let opts = GrepOptions {
            path_filter: FilterOptions::none(),
            ..GrepOptions::default()
        };

        // 1. Pre-cancelled token returns immediately without scanning.
        let engine_pre = MockGrepEngine::new(entries.clone(), payloads.clone());
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let r_pre = grep_archive(
            &engine_pre,
            &source,
            None,
            &GrepPattern::literal("match", true),
            &opts,
            &pre_cancel,
            &|_| {},
        )
        .expect("pre-cancelled grep");
        assert!(r_pre.cancelled);
        assert_eq!(r_pre.files_scanned, 0);
        assert!(engine_pre.extracted().is_empty());

        // 2. Cancelling in on_progress after first file stops before extracting remaining files.
        let engine_mid = MockGrepEngine::new(entries.clone(), payloads.clone());
        let mid_cancel = CancelToken::new();
        let cancel_clone = mid_cancel.clone();
        let r_mid = grep_archive(
            &engine_mid,
            &source,
            None,
            &GrepPattern::literal("match", true),
            &opts,
            &mid_cancel,
            &move |p| {
                if p.files_scanned >= 1 {
                    cancel_clone.cancel();
                }
            },
        )
        .expect("mid-cancelled grep");
        assert!(r_mid.cancelled);
        assert_eq!(r_mid.files_scanned, 1);
        assert_eq!(r_mid.matches.len(), 1);
        assert_eq!(engine_mid.extracted(), vec![0]);

        // 3. Engine returning SealBoxError::Cancelled maps cleanly to report.cancelled = true.
        let mut engine_err = MockGrepEngine::new(entries, payloads);
        engine_err.cancel_on_extract_index = Some(1);
        let fresh_cancel = CancelToken::new();
        let r_err = grep_archive(
            &engine_err,
            &source,
            None,
            &GrepPattern::literal("match", true),
            &opts,
            &fresh_cancel,
            &|_| {},
        )
        .expect("engine-cancelled grep");
        assert!(r_err.cancelled);
        assert_eq!(r_err.files_scanned, 1);
        assert_eq!(r_err.matches.len(), 1);
    }

    #[test]
    fn grep_archive_handles_lying_headers_and_limit_exceeded() {
        // Archive header under-reports entry size as 8 bytes while actual stream is 128 bytes.
        let entries = vec![
            make_entry(0, "bomb.txt", 8, false, false),
            make_entry(1, "ok.txt", 10, false, false),
        ];
        let payloads = HashMap::from([(0, vec![b'x'; 128]), (1, b"found ok!\n".to_vec())]);
        let source = ArchiveSource::Path("lying.7z".into());
        let cancel = CancelToken::new();
        let opts = GrepOptions {
            path_filter: FilterOptions::none(),
            max_file_bytes: 64,
            max_total_bytes: 1024,
            ..GrepOptions::default()
        };

        // Case 1: engine enforces max_bytes and returns LimitExceeded -> skipped as oversized, scan continues.
        let engine_strict = MockGrepEngine::new(entries.clone(), payloads.clone());
        let r1 = grep_archive(
            &engine_strict,
            &source,
            None,
            &GrepPattern::literal("ok", true),
            &opts,
            &cancel,
            &|_| {},
        )
        .expect("strict limit exceeded skips oversized entry");
        assert_eq!(r1.files_skipped_oversized, 1);
        assert_eq!(r1.files_scanned, 1);
        assert_eq!(r1.matches.len(), 1);
        assert!(!r1.truncated);

        // Case 2: misbehaving engine returns oversized Vec anyway -> defense-in-depth skips it.
        let mut engine_lax = MockGrepEngine::new(entries, payloads);
        engine_lax.enforce_max_bytes = false;
        let r2 = grep_archive(
            &engine_lax,
            &source,
            None,
            &GrepPattern::literal("ok", true),
            &opts,
            &cancel,
            &|_| {},
        )
        .expect("defense-in-depth skips oversized entry");
        assert_eq!(r2.files_skipped_oversized, 1);
        assert_eq!(r2.files_scanned, 1);
        assert_eq!(r2.matches.len(), 1);
    }

    #[test]
    fn unlimited_usize_max_match_caps_do_not_overflow() {
        let opts = GrepOptions {
            max_matches: usize::MAX,
            max_matches_per_file: usize::MAX,
            ..GrepOptions::default()
        };
        let res = search_bytes(
            "unlimited.txt",
            b"foo bar foo\nfoo\n",
            &GrepPattern::literal("foo", true),
            &opts,
        )
        .expect("usize::MAX match limits must not overflow");
        assert!(!res.truncated);
        assert_eq!(res.matches.len(), 3);
    }
}
