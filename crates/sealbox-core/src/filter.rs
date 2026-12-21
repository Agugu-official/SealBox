//! Packaging filter rules engine for archive creation.
//!
//! Provides BetterZip-grade filtering for archive packaging:
//! - OS junk filtering (macOS `.DS_Store`, `._*`, `__MACOSX`; Windows `Thumbs.db`, `ehthumbs.db`,
//!   `desktop.ini`, `$RECYCLE.BIN`).
//! - VCS metadata filtering (`.git`, `.svn`, `.hg`).
//! - Pure-Rust polynomial-time glob matching (`*`, `?`, `**`, `[abc]`/`[!a-z]`, case-insensitive
//!   option, normalized `/` separators).
//! - `.gitignore` rule parsing and layered evaluation (comments `#`, negation `!`, directory-only
//!   trailing `/`, anchored leading/internal `/`, wildcards).
//! - Filesystem walker (`collect_compress_items_filtered`) with early directory pruning so excluded
//!   subtrees (such as `.git`, `target`, or `node_modules`) are never traversed.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::archive::{ArchiveEntry, CompressItem};
use crate::{Result, SealBoxError};

fn default_true() -> bool {
    true
}

/// Configuration for filtering files and directories when packaging an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOptions {
    /// Exclude common macOS and Windows OS metadata files and directories.
    ///
    /// Defaults to `true`. Covers `.DS_Store`, `._*`, `__MACOSX`, `__MACOSX/**`,
    /// `Thumbs.db`, `ehthumbs.db`, `desktop.ini`, and `$RECYCLE.BIN`.
    #[serde(default = "default_true")]
    pub exclude_os_junk: bool,

    /// Exclude version-control metadata directories (`.git`, `.git/**`, `.svn`, `.hg`).
    ///
    /// Defaults to `false`.
    #[serde(default)]
    pub exclude_vcs: bool,

    /// Load and apply `.gitignore` files encountered while walking directories.
    ///
    /// Defaults to `false`.
    #[serde(default)]
    pub respect_gitignore: bool,

    /// Additional glob patterns to exclude.
    #[serde(default)]
    pub exclude_globs: Vec<String>,

    /// Allowlist glob patterns; when non-empty, only items matching at least one include pattern
    /// (and not excluded by exclusion rules) are packaged.
    #[serde(default)]
    pub include_globs: Vec<String>,
}

impl Default for FilterOptions {
    fn default() -> Self {
        Self {
            exclude_os_junk: true,
            exclude_vcs: false,
            respect_gitignore: false,
            exclude_globs: Vec::new(),
            include_globs: Vec::new(),
        }
    }
}

impl FilterOptions {
    /// Returns options with all filters disabled (include everything).
    pub fn none() -> Self {
        Self {
            exclude_os_junk: false,
            exclude_vcs: false,
            respect_gitignore: false,
            exclude_globs: Vec::new(),
            include_globs: Vec::new(),
        }
    }
}

/// Normalizes path separators to `/` and collapses duplicate slashes without stripping trailing `/`.
fn normalize_glob_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        let c = if ch == '\\' { '/' } else { ch };
        if c == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(c);
            prev_slash = false;
        }
    }
    out
}

/// Normalizes a relative archive/filesystem path to clean `/`-separated segments with no leading
/// `./`, no leading `/`, and no trailing `/`.
fn normalize_rel_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    /// Exact character literal.
    Literal(char),
    /// `?` — matches any single character except `/`.
    AnyChar,
    /// `*` — matches zero or more characters except `/`.
    AnySegmentChars,
    /// `**` — matches zero or more characters including `/`.
    DoubleStar,
    /// `**/` at segment boundary — matches empty string (0 dirs) or any prefix ending with `/`.
    DoubleStarSlash,
    /// `[abc]` / `[!a-z]` — character class, never matches `/`.
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn fold_char(c: char, case_insensitive: bool) -> char {
    if !case_insensitive {
        return c;
    }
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

fn chars_eq(a: char, b: char, case_insensitive: bool) -> bool {
    fold_char(a, case_insensitive) == fold_char(b, case_insensitive)
}

fn class_matches(
    ch: char,
    negated: bool,
    ranges: &[(char, char)],
    case_insensitive: bool,
) -> bool {
    let target = fold_char(ch, case_insensitive);
    let in_class = ranges.iter().any(|&(lo, hi)| {
        if case_insensitive {
            let flo = fold_char(lo, true);
            let fhi = fold_char(hi, true);
            (flo..=fhi).contains(&target) || (lo..=hi).contains(&ch)
        } else {
            (lo..=hi).contains(&ch)
        }
    });
    if negated { !in_class } else { in_class }
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(GlobToken, usize)> {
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

    let mut ranges = Vec::new();
    let class_start = i;

    while i < chars.len() {
        if chars[i] == ']' && i > class_start {
            return Some((GlobToken::CharClass { negated, ranges }, i + 1));
        }

        let ch = chars[i];
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let end_ch = chars[i + 2];
            ranges.push((ch, end_ch));
            i += 3;
        } else {
            ranges.push((ch, ch));
            i += 1;
        }
    }

    None
}

#[derive(Debug, Clone)]
struct CompiledGlob {
    tokens: Vec<GlobToken>,
}

impl CompiledGlob {
    fn compile(pattern: &str) -> Self {
        let normalized = normalize_glob_str(pattern);
        let chars: Vec<char> = normalized.chars().collect();
        let mut tokens = Vec::with_capacity(chars.len());
        let mut i = 0;

        while i < chars.len() {
            match chars[i] {
                '*' => {
                    let start = i;
                    while i < chars.len() && chars[i] == '*' {
                        i += 1;
                    }
                    let star_count = i - start;
                    if star_count == 1 {
                        tokens.push(GlobToken::AnySegmentChars);
                    } else {
                        let at_seg_start = start == 0 || chars[start - 1] == '/';
                        if at_seg_start && i < chars.len() && chars[i] == '/' {
                            i += 1;
                            tokens.push(GlobToken::DoubleStarSlash);
                        } else {
                            tokens.push(GlobToken::DoubleStar);
                        }
                    }
                }
                '?' => {
                    tokens.push(GlobToken::AnyChar);
                    i += 1;
                }
                '[' => {
                    if let Some((tok, next_i)) = parse_char_class(&chars, i) {
                        tokens.push(tok);
                        i = next_i;
                    } else {
                        tokens.push(GlobToken::Literal('['));
                        i += 1;
                    }
                }
                ch => {
                    tokens.push(GlobToken::Literal(ch));
                    i += 1;
                }
            }
        }

        Self { tokens }
    }

    /// Evaluates the compiled glob against a normalized path using O(tokens * chars) DP.
    fn matches(&self, path: &str, case_insensitive: bool) -> bool {
        let normalized = normalize_glob_str(path);
        let text: Vec<char> = normalized.chars().collect();
        let n = text.len();

        let mut prev = vec![false; n + 1];
        let mut curr = vec![false; n + 1];
        prev[0] = true;

        for tok in &self.tokens {
            curr.fill(false);
            match tok {
                GlobToken::Literal(c) => {
                    for (j, &ch) in text.iter().enumerate() {
                        if prev[j] && chars_eq(*c, ch, case_insensitive) {
                            curr[j + 1] = true;
                        }
                    }
                }
                GlobToken::AnyChar => {
                    for (j, &ch) in text.iter().enumerate() {
                        if prev[j] && ch != '/' {
                            curr[j + 1] = true;
                        }
                    }
                }
                GlobToken::CharClass { negated, ranges } => {
                    for (j, &ch) in text.iter().enumerate() {
                        if prev[j]
                            && ch != '/'
                            && class_matches(ch, *negated, ranges, case_insensitive)
                        {
                            curr[j + 1] = true;
                        }
                    }
                }
                GlobToken::AnySegmentChars => {
                    for j in 0..=n {
                        if prev[j] {
                            curr[j] = true;
                        }
                        if j > 0 && curr[j - 1] && text[j - 1] != '/' {
                            curr[j] = true;
                        }
                    }
                }
                GlobToken::DoubleStar => {
                    let mut seen_prev = false;
                    for (&p, c) in prev.iter().zip(curr.iter_mut()) {
                        if p {
                            seen_prev = true;
                        }
                        *c = seen_prev;
                    }
                }
                GlobToken::DoubleStarSlash => {
                    let mut seen_prev = false;
                    for j in 0..=n {
                        if prev[j] {
                            curr[j] = true;
                            seen_prev = true;
                        }
                        if j > 0 && seen_prev && text[j - 1] == '/' {
                            curr[j] = true;
                        }
                    }
                }
            }
            std::mem::swap(&mut prev, &mut curr);
        }

        prev[n]
    }
}

/// Matches a normalized path against a glob pattern (case-sensitive).
///
/// Supports `*` (single path segment), `?` (single non-`/` character), `**` (cross-segment),
/// and character classes `[abc]`, `[a-z]`, `[!a-z]`/`[^a-z]`. Backslashes `\` are normalized
/// to `/` separators.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    glob_match_with_case(pattern, path, false)
}

/// Matches a normalized path against a glob pattern with configurable case sensitivity.
///
/// Use `case_insensitive = true` for Windows-style case-insensitive path matching.
pub fn glob_match_with_case(pattern: &str, path: &str, case_insensitive: bool) -> bool {
    CompiledGlob::compile(pattern).matches(path, case_insensitive)
}

#[derive(Debug, Clone)]
enum SegmentMatcher {
    DoubleStar,
    Glob(CompiledGlob),
}

#[derive(Debug, Clone)]
struct CompiledGlobRule {
    anchored: bool,
    dir_only: bool,
    match_full_path: bool,
    glob: CompiledGlob,
    segment_matchers: Vec<SegmentMatcher>,
}

impl CompiledGlobRule {
    fn compile(raw_pattern: &str) -> Option<Self> {
        let normalized = normalize_glob_str(raw_pattern);
        if normalized.is_empty() {
            return None;
        }

        let (dir_only, without_trailing) = if let Some(stripped) = normalized.strip_suffix('/') {
            (true, stripped)
        } else {
            (false, normalized.as_str())
        };
        if without_trailing.is_empty() {
            return None;
        }

        let anchored = without_trailing.contains('/');
        let body = without_trailing
            .strip_prefix('/')
            .unwrap_or(without_trailing);
        if body.is_empty() {
            return None;
        }

        let (glob, match_full_path) = if anchored {
            (CompiledGlob::compile(body), true)
        } else if body.contains("**") {
            (CompiledGlob::compile(&format!("**/{body}")), true)
        } else {
            (CompiledGlob::compile(body), false)
        };

        let segment_matchers = body
            .split('/')
            .map(|seg| {
                if seg.contains("**") {
                    SegmentMatcher::DoubleStar
                } else {
                    SegmentMatcher::Glob(CompiledGlob::compile(seg))
                }
            })
            .collect();

        Some(Self {
            anchored,
            dir_only,
            match_full_path,
            glob,
            segment_matchers,
        })
    }

    fn matches_path(&self, norm_path: &str, is_dir: bool, case_insensitive: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if self.match_full_path {
            self.glob.matches(norm_path, case_insensitive)
        } else {
            let basename = norm_path.rsplit('/').next().unwrap_or(norm_path);
            self.glob.matches(basename, case_insensitive)
        }
    }

    /// Returns `true` if `norm_dir` matches this rule OR could contain descendants that match it.
    fn can_dir_match_include(&self, norm_dir: &str, case_insensitive: bool) -> bool {
        if norm_dir.is_empty() || !self.anchored {
            return true;
        }
        if self.matches_path(norm_dir, true, case_insensitive) {
            return true;
        }

        let dir_segs: Vec<&str> = norm_dir.split('/').collect();
        for (idx, d_seg) in dir_segs.iter().enumerate() {
            let Some(matcher) = self.segment_matchers.get(idx) else {
                return false;
            };
            match matcher {
                SegmentMatcher::DoubleStar => return true,
                SegmentMatcher::Glob(g) => {
                    if !g.matches(d_seg, case_insensitive) {
                        return false;
                    }
                }
            }
        }

        self.segment_matchers.len() > dir_segs.len()
    }
}

#[derive(Debug, Clone)]
struct GitIgnoreRule {
    negated: bool,
    dir_only: bool,
    match_full_path: bool,
    glob: CompiledGlob,
}

impl GitIgnoreRule {
    fn matches(&self, norm_path: &str, is_dir: bool, case_insensitive: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if self.match_full_path {
            self.glob.matches(norm_path, case_insensitive)
        } else {
            let basename = norm_path.rsplit('/').next().unwrap_or(norm_path);
            self.glob.matches(basename, case_insensitive)
        }
    }
}

/// Parsed `.gitignore` rule set supporting comments (`#`), negation (`!`), directory-only
/// trailing `/`, anchored patterns (leading or internal `/`), and glob wildcards.
#[derive(Debug, Clone, Default)]
pub struct GitIgnoreRules {
    rules: Vec<GitIgnoreRule>,
}

impl GitIgnoreRules {
    /// Parses the text contents of a `.gitignore` file into compiled rules.
    pub fn parse(content: &str) -> Self {
        let mut rules = Vec::new();
        for line in content.lines() {
            if let Some(rule) = parse_gitignore_line(line) {
                rules.push(rule);
            }
        }
        Self { rules }
    }

    /// Returns `true` if no active rules were parsed.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns the number of parsed rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates only the rules directly against `(norm_path, is_dir)` (without ancestor checks).
    ///
    /// Returns `Some(true)` if ignored, `Some(false)` if explicitly un-ignored by a `!` negation,
    /// or `None` if no rule matched.
    fn evaluate_raw(
        &self,
        norm_path: &str,
        is_dir: bool,
        case_insensitive: bool,
    ) -> Option<bool> {
        let mut decision = None;
        for rule in &self.rules {
            if rule.matches(norm_path, is_dir, case_insensitive) {
                decision = Some(!rule.negated);
            }
        }
        decision
    }

    /// Returns `true` if `rel_path` is ignored by these rules (case-sensitive).
    ///
    /// Also checks ancestor directory prefixes so files inside an ignored directory (e.g. `build/`
    /// ignoring `build/output.o`) are reported as ignored, matching Git's semantics.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        self.is_ignored_with_case(rel_path, is_dir, false)
    }

    /// Returns `true` if `rel_path` is ignored by these rules with configurable case sensitivity.
    pub fn is_ignored_with_case(
        &self,
        rel_path: &str,
        is_dir: bool,
        case_insensitive: bool,
    ) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }

        // Per gitignore(5), if any ancestor directory is ignored, descendants cannot be re-included.
        for (idx, ch) in norm.char_indices() {
            if ch == '/' {
                let ancestor = &norm[..idx];
                if self.evaluate_raw(ancestor, true, case_insensitive) == Some(true) {
                    return true;
                }
            }
        }

        self.evaluate_raw(&norm, is_dir, case_insensitive) == Some(true)
    }
}

fn parse_gitignore_line(raw_line: &str) -> Option<GitIgnoreRule> {
    let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    // Strip unescaped trailing spaces per gitignore(5).
    let chars: Vec<char> = line.chars().collect();
    let mut end = chars.len();
    while end > 0 && chars[end - 1] == ' ' {
        let mut backslashes = 0usize;
        while end - 1 > backslashes && chars[end - 2 - backslashes] == '\\' {
            backslashes += 1;
        }
        if (backslashes & 1) != 0 {
            break;
        }
        end -= 1;
    }
    if end == 0 {
        return None;
    }

    let slice = &chars[..end];
    let (negated, rest) = if slice[0] == '!' {
        (true, &slice[1..])
    } else {
        (false, slice)
    };
    if rest.is_empty() {
        return None;
    }

    // Unescape gitignore control escapes (\# \! \  \\).
    let mut unescaped = String::with_capacity(rest.len());
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == '\\' && i + 1 < rest.len() {
            let next = rest[i + 1];
            if matches!(next, '#' | '!' | ' ' | '\\') {
                unescaped.push(next);
                i += 2;
                continue;
            }
        }
        unescaped.push(rest[i]);
        i += 1;
    }

    if unescaped.is_empty() {
        return None;
    }

    let (dir_only, without_trailing_slash) = if let Some(stripped) = unescaped.strip_suffix('/') {
        (true, stripped)
    } else {
        (false, unescaped.as_str())
    };
    if without_trailing_slash.is_empty() {
        return None;
    }

    // Leading or internal '/' anchors the pattern to the directory containing the .gitignore.
    let anchored = without_trailing_slash.contains('/');
    let body = without_trailing_slash
        .strip_prefix('/')
        .unwrap_or(without_trailing_slash);
    if body.is_empty() {
        return None;
    }

    let (glob, match_full_path) = if anchored {
        (CompiledGlob::compile(body), true)
    } else if body.contains("**") {
        (CompiledGlob::compile(&format!("**/{body}")), true)
    } else {
        (CompiledGlob::compile(body), false)
    };

    Some(GitIgnoreRule {
        negated,
        dir_only,
        match_full_path,
        glob,
    })
}

fn is_os_junk_segment(segment: &str) -> bool {
    segment.eq_ignore_ascii_case(".DS_Store")
        || segment.starts_with("._")
        || segment.eq_ignore_ascii_case("__MACOSX")
        || segment.eq_ignore_ascii_case("Thumbs.db")
        || segment.eq_ignore_ascii_case("ehthumbs.db")
        || segment.eq_ignore_ascii_case("desktop.ini")
        || segment.eq_ignore_ascii_case("$RECYCLE.BIN")
}

fn is_os_junk_path(norm_path: &str) -> bool {
    !norm_path.is_empty() && norm_path.split('/').any(is_os_junk_segment)
}

/// Returns `true` if `archive_path` refers to OS-generated metadata junk that should normally be
/// ignored when inspecting or extracting archives.
///
/// Normalizes `\` separators to `/` and trims leading/trailing `/`, then checks for macOS
/// `__MACOSX` directories, AppleDouble `._*` resource forks, `.DS_Store`, and Windows metadata
/// (`Thumbs.db`, `ehthumbs.db`, `desktop.ini`, `$RECYCLE.BIN`), all case-insensitively.
/// Normal dotfiles such as `.gitignore` or `.env` are **not** flagged as junk.
pub fn is_junk_entry(archive_path: &str) -> bool {
    let normalized = archive_path.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .split('/')
        .filter(|seg| !seg.is_empty())
        .any(is_os_junk_segment)
}

/// Returns a cloned list of archive entries with OS-generated junk entries removed.
pub fn filter_entries(entries: &[ArchiveEntry]) -> Vec<ArchiveEntry> {
    entries
        .iter()
        .filter(|entry| !is_junk_entry(&entry.path))
        .cloned()
        .collect()
}

fn is_vcs_path(norm_path: &str, case_insensitive: bool) -> bool {
    if norm_path.is_empty() {
        return false;
    }
    norm_path.split('/').any(|seg| {
        if case_insensitive {
            seg.eq_ignore_ascii_case(".git")
                || seg.eq_ignore_ascii_case(".svn")
                || seg.eq_ignore_ascii_case(".hg")
        } else {
            matches!(seg, ".git" | ".svn" | ".hg")
        }
    })
}

/// Compiled archive packaging filter combining OS junk, VCS, `.gitignore`, and custom glob rules.
#[derive(Debug, Clone)]
pub struct ArchiveFilter {
    options: FilterOptions,
    case_insensitive: bool,
    exclude_rules: Vec<CompiledGlobRule>,
    include_rules: Vec<CompiledGlobRule>,
    root_gitignore: Option<GitIgnoreRules>,
}

impl Default for ArchiveFilter {
    fn default() -> Self {
        Self::new(FilterOptions::default())
    }
}

impl ArchiveFilter {
    /// Builds a compiled `ArchiveFilter` from `FilterOptions`.
    ///
    /// Defaults to case-insensitive glob matching on Windows (`cfg!(windows)`) and case-sensitive
    /// on Unix-like platforms; override with [`ArchiveFilter::with_case_insensitive`].
    pub fn new(options: FilterOptions) -> Self {
        let exclude_rules = options
            .exclude_globs
            .iter()
            .filter_map(|p| CompiledGlobRule::compile(p))
            .collect();
        let include_rules = options
            .include_globs
            .iter()
            .filter_map(|p| CompiledGlobRule::compile(p))
            .collect();

        Self {
            options,
            case_insensitive: cfg!(windows),
            exclude_rules,
            include_rules,
            root_gitignore: None,
        }
    }

    /// Overrides case sensitivity for glob, VCS, and `.gitignore` matching.
    pub fn with_case_insensitive(mut self, case_insensitive: bool) -> Self {
        self.case_insensitive = case_insensitive;
        self
    }

    /// Attaches root-level `.gitignore` rules directly to this filter (useful when evaluating
    /// paths in memory without filesystem traversal).
    pub fn with_gitignore(mut self, rules: GitIgnoreRules) -> Self {
        self.root_gitignore = Some(rules);
        self
    }

    /// Returns the underlying `FilterOptions`.
    pub fn options(&self) -> &FilterOptions {
        &self.options
    }

    /// Returns whether case-insensitive matching is enabled.
    pub fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    /// Checks OS junk, VCS, and `exclude_globs` (including ancestor directory exclusions) against
    /// a normalized relative path.
    fn is_excluded_base(&self, norm_path: &str, is_dir: bool) -> bool {
        if self.options.exclude_os_junk && is_os_junk_path(norm_path) {
            return true;
        }
        if self.options.exclude_vcs && is_vcs_path(norm_path, self.case_insensitive) {
            return true;
        }

        if !self.exclude_rules.is_empty() {
            // If any ancestor directory matches an exclude rule, descendants are excluded too.
            for (idx, ch) in norm_path.char_indices() {
                if ch == '/' {
                    let ancestor = &norm_path[..idx];
                    if self
                        .exclude_rules
                        .iter()
                        .any(|r| r.matches_path(ancestor, true, self.case_insensitive))
                    {
                        return true;
                    }
                }
            }

            if self
                .exclude_rules
                .iter()
                .any(|r| r.matches_path(norm_path, is_dir, self.case_insensitive))
            {
                return true;
            }
        }

        false
    }

    fn matches_include_rules(&self, norm_path: &str, is_dir: bool) -> bool {
        self.include_rules
            .iter()
            .any(|r| r.matches_path(norm_path, is_dir, self.case_insensitive))
    }

    fn can_dir_match_includes(&self, norm_dir: &str) -> bool {
        if self.include_rules.is_empty() {
            return true;
        }
        self.include_rules
            .iter()
            .any(|r| r.can_dir_match_include(norm_dir, self.case_insensitive))
    }

    /// Returns `true` if `rel_path` should be included in the packaged archive (or traversed, when
    /// `is_dir` is `true` and `include_globs` is non-empty).
    pub fn should_include(&self, rel_path: &str, is_dir: bool) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return is_dir;
        }

        if self.is_excluded_base(&norm, is_dir) {
            return false;
        }

        if self
            .root_gitignore
            .as_ref()
            .is_some_and(|gi| gi.is_ignored_with_case(&norm, is_dir, self.case_insensitive))
        {
            return false;
        }

        if self.include_rules.is_empty() {
            return true;
        }

        if is_dir {
            self.can_dir_match_includes(&norm)
        } else {
            self.matches_include_rules(&norm, false)
        }
    }
}

/// Evaluates stacked `.gitignore` layers from outermost to innermost for a single entry whose
/// ancestors have already passed filtering.
fn is_ignored_by_stack(
    stack: &[(String, GitIgnoreRules)],
    norm_rel: &str,
    is_dir: bool,
    case_insensitive: bool,
) -> bool {
    let mut ignored = false;
    for (base_dir, rules) in stack {
        let layer_rel = if base_dir.is_empty() {
            norm_rel
        } else if let Some(rest) = norm_rel
            .strip_prefix(base_dir.as_str())
            .and_then(|s| s.strip_prefix('/'))
        {
            rest
        } else {
            continue;
        };

        if let Some(decision) = rules.evaluate_raw(layer_rel, is_dir, case_insensitive) {
            ignored = decision;
        }
    }
    ignored
}

fn modified_unix_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_skipped_entry(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || crate::security::is_symlink_or_reparse(meta) {
        return true;
    }
    !meta.is_dir() && !meta.is_file()
}

/// Recursively collects filesystem files and directories into normalized `CompressItem` entries
/// while applying `filter` rules and pruning excluded directories early.
///
/// Uses `symlink_metadata` to skip symlinks (and Windows reparse points / NTFS junctions) as well
/// as non-regular special files (FIFOs, sockets, device nodes), preventing infinite directory
/// symlink loops and special-file read hangs.
///
/// When `filter.options().respect_gitignore` is `true`, regular `.gitignore` files encountered
/// inside traversed directories are parsed and scoped to their subtree (inner rules override outer
/// rules).
pub fn collect_compress_items_filtered(
    inputs: &[PathBuf],
    filter: &ArchiveFilter,
) -> Result<Vec<CompressItem>> {
    collect_compress_items_filtered_internal(inputs, filter, None)
}

fn collect_compress_items_filtered_internal(
    inputs: &[PathBuf],
    filter: &ArchiveFilter,
    mut visited_dirs: Option<&mut Vec<PathBuf>>,
) -> Result<Vec<CompressItem>> {
    fn walk_dir(
        disk_dir: &Path,
        rel_dir: &str,
        archive_dir: &str,
        filter: &ArchiveFilter,
        gitignore_stack: &mut Vec<(String, GitIgnoreRules)>,
        out: &mut Vec<CompressItem>,
        visited_dirs: &mut Option<&mut Vec<PathBuf>>,
    ) -> Result<()> {
        if let Some(log) = visited_dirs.as_mut() {
            log.push(disk_dir.to_path_buf());
        }

        let mut pushed_gitignore = false;
        if filter.options.respect_gitignore {
            let gi_path = disk_dir.join(".gitignore");
            if std::fs::symlink_metadata(&gi_path)
                .is_ok_and(|gi_meta| !is_skipped_entry(&gi_meta) && gi_meta.is_file())
            {
                const MAX_GITIGNORE_BYTES: u64 = 4 * 1024 * 1024;
                let content = crate::security::read_regular_file_to_string_bounded(
                    &gi_path,
                    MAX_GITIGNORE_BYTES,
                )?;
                let parsed = GitIgnoreRules::parse(&content);
                if !parsed.is_empty() {
                    gitignore_stack.push((rel_dir.to_string(), parsed));
                    pushed_gitignore = true;
                }
            }
        }

        let mut entries: Vec<_> =
            std::fs::read_dir(disk_dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_path = entry.path();
            let child_rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let child_archive = format!("{archive_dir}/{name}");
            let child_meta = std::fs::symlink_metadata(&child_path)?;
            if is_skipped_entry(&child_meta) {
                continue;
            }
            let is_dir = child_meta.is_dir();

            if filter.is_excluded_base(&child_rel, is_dir)
                || is_ignored_by_stack(gitignore_stack, &child_rel, is_dir, filter.case_insensitive)
            {
                // Early prune: excluded directories are never read or descended into.
                continue;
            }

            if is_dir {
                if !filter.can_dir_match_includes(&child_rel) {
                    // Early prune: directory cannot match or contain any include_globs target.
                    continue;
                }

                let dir_idx = out.len();
                out.push(CompressItem {
                    source_path: child_path.clone(),
                    archive_path: child_archive.clone(),
                    size: 0,
                    modified_unix_secs: modified_unix_secs(&child_meta),
                    is_dir: true,
                });

                walk_dir(
                    &child_path,
                    &child_rel,
                    &child_archive,
                    filter,
                    gitignore_stack,
                    out,
                    visited_dirs,
                )?;

                // In allowlist mode, omit directories that neither matched directly nor yielded
                // any included descendants.
                if !filter.include_rules.is_empty()
                    && out.len() == dir_idx + 1
                    && !filter.matches_include_rules(&child_rel, true)
                {
                    out.pop();
                }
            } else {
                if !filter.include_rules.is_empty()
                    && !filter.matches_include_rules(&child_rel, false)
                {
                    continue;
                }
                out.push(CompressItem {
                    source_path: child_path,
                    archive_path: child_archive,
                    size: child_meta.len(),
                    modified_unix_secs: modified_unix_secs(&child_meta),
                    is_dir: false,
                });
            }
        }

        if pushed_gitignore {
            gitignore_stack.pop();
        }

        Ok(())
    }

    let mut items = Vec::new();
    for input in inputs {
        let meta = match std::fs::symlink_metadata(input) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(SealBoxError::NotFound(input.display().to_string()));
            }
            Err(err) => return Err(SealBoxError::Io(err)),
        };
        let base_name = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| SealBoxError::UnsafePath(input.display().to_string()))?;
        if is_skipped_entry(&meta) {
            continue;
        }

        if meta.is_dir() {
            if filter.is_excluded_base(&base_name, true) {
                continue;
            }
            if filter
                .root_gitignore
                .as_ref()
                .is_some_and(|gi| gi.is_ignored_with_case(&base_name, true, filter.case_insensitive))
            {
                continue;
            }

            let mut gitignore_stack = Vec::new();
            if let Some(gi) = filter.root_gitignore.as_ref().filter(|gi| !gi.is_empty()) {
                gitignore_stack.push((String::new(), gi.clone()));
            }

            let root_idx = items.len();
            items.push(CompressItem {
                source_path: input.clone(),
                archive_path: base_name.clone(),
                size: 0,
                modified_unix_secs: modified_unix_secs(&meta),
                is_dir: true,
            });

            walk_dir(
                input,
                "",
                &base_name,
                filter,
                &mut gitignore_stack,
                &mut items,
                &mut visited_dirs,
            )?;

            if !filter.include_rules.is_empty()
                && items.len() == root_idx + 1
                && !filter.matches_include_rules(&base_name, true)
            {
                items.pop();
            }
        } else if filter.should_include(&base_name, false) {
            items.push(CompressItem {
                source_path: input.clone(),
                archive_path: base_name,
                size: meta.len(),
                modified_unix_secs: modified_unix_secs(&meta),
                is_dir: false,
            });
        }
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
        links_to_remove: Vec<PathBuf>,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            // Keep path short so Unix domain socket paths stay well below macOS's 104-byte sun_path limit.
            let dir = std::env::temp_dir().join(format!(
                "sb-flt-{}-{seq}-{label}",
                std::process::id(),
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self {
                path: dir,
                links_to_remove: Vec::new(),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn track_link(&mut self, link: PathBuf) {
            self.links_to_remove.push(link);
        }

        fn write_file(&self, rel: &str, contents: &str) -> PathBuf {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("create parent directories");
            }
            std::fs::write(&full, contents).expect("write fixture file");
            full
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            for link in self.links_to_remove.drain(..).rev() {
                let _ = std::fs::remove_file(&link).or_else(|_| std::fs::remove_dir(&link));
            }
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn create_dir_link(link_path: &Path, target_dir: &Path) -> bool {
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
                .is_ok_and(|out| out.status.success())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (link_path, target_dir);
            false
        }
    }

    fn create_file_link(link_path: &Path, target_file: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_file, link_path).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target_file, link_path).is_ok()
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (link_path, target_file);
            false
        }
    }

    #[test]
    fn filter_options_default_and_serde_roundtrip() {
        let def = FilterOptions::default();
        assert!(def.exclude_os_junk);
        assert!(!def.exclude_vcs);
        assert!(!def.respect_gitignore);
        assert!(def.exclude_globs.is_empty());
        assert!(def.include_globs.is_empty());

        let from_empty: FilterOptions = serde_json::from_str("{}").expect("deserialize empty json");
        assert_eq!(from_empty, def);

        let custom = FilterOptions {
            exclude_os_junk: false,
            exclude_vcs: true,
            respect_gitignore: true,
            exclude_globs: vec!["*.tmp".to_string(), "dist/**".to_string()],
            include_globs: vec!["src/**/*.rs".to_string()],
        };
        let json = serde_json::to_string(&custom).expect("serialize custom options");
        let parsed: FilterOptions = serde_json::from_str(&json).expect("deserialize custom");
        assert_eq!(parsed, custom);
    }

    #[test]
    fn glob_match_single_segment_and_question_mark() {
        assert!(glob_match("*.rs", "main.rs"));
        assert!(glob_match("*.rs", ".rs"));
        assert!(!glob_match("*.rs", "src/main.rs"));

        assert!(glob_match("file?.txt", "file1.txt"));
        assert!(glob_match("file?.txt", "file中.txt"));
        assert!(!glob_match("file?.txt", "file10.txt"));
        assert!(!glob_match("file?.txt", "file/.txt"));

        assert!(glob_match("src/foo.rs", "src\\foo.rs"));
        assert!(glob_match("src\\*.rs", "src/lib.rs"));
    }

    #[test]
    fn glob_match_double_star_cross_segment() {
        assert!(glob_match("**", ""));
        assert!(glob_match("**", "a/b/c.txt"));

        assert!(glob_match("**/*.rs", "main.rs"));
        assert!(glob_match("**/*.rs", "src/main.rs"));
        assert!(glob_match("**/*.rs", "a/b/c/main.rs"));
        assert!(!glob_match("**/*.rs", "src/main.txt"));

        assert!(glob_match("src/**/test.rs", "src/test.rs"));
        assert!(glob_match("src/**/test.rs", "src/unit/test.rs"));
        assert!(glob_match("src/**/test.rs", "src/a/b/c/test.rs"));
        assert!(!glob_match("src/**/test.rs", "src/mytest.rs"));

        assert!(glob_match("__MACOSX/**", "__MACOSX/foo"));
        assert!(glob_match("__MACOSX/**", "__MACOSX/a/b/c"));
        assert!(!glob_match("__MACOSX/**", "__MACOSX"));

        // Polynomial DP handles adversarial repeated ** without exponential blowup.
        assert!(!glob_match(
            "a**a**a**a**a**a**b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn glob_match_character_classes_and_case_sensitivity() {
        assert!(glob_match("log[123].txt", "log2.txt"));
        assert!(!glob_match("log[123].txt", "log4.txt"));

        assert!(glob_match("part_[a-z].bin", "part_m.bin"));
        assert!(!glob_match("part_[a-z].bin", "part_M.bin"));
        assert!(glob_match_with_case("part_[a-z].bin", "part_M.bin", true));

        assert!(glob_match("part_[!a-z].bin", "part_9.bin"));
        assert!(!glob_match("part_[!a-z].bin", "part_k.bin"));
        assert!(!glob_match("part_[!a-z].bin", "part_/.bin"));
        assert!(glob_match("part_[^0-9].bin", "part_x.bin"));

        // Edge cases: literal ']', '-', and unclosed '['.
        assert!(glob_match("[]a]", "]"));
        assert!(glob_match("[!]]", "x"));
        assert!(!glob_match("[!]]", "]"));
        assert!(glob_match("[-a]", "-"));
        assert!(glob_match("[a-]", "-"));
        assert!(glob_match("unclosed[abc", "unclosed[abc"));

        // Case-insensitive Windows-style paths.
        assert!(!glob_match_with_case("Docs/*.PDF", "docs/report.pdf", false));
        assert!(glob_match_with_case("Docs/*.PDF", "docs/report.pdf", true));
    }

    #[test]
    fn os_junk_and_vcs_filtering() {
        let default_filter = ArchiveFilter::default();

        // OS junk excluded at root and nested paths.
        assert!(!default_filter.should_include(".DS_Store", false));
        assert!(!default_filter.should_include("photos/.DS_Store", false));
        assert!(!default_filter.should_include("._resource_fork", false));
        assert!(!default_filter.should_include("dir/._img.png", false));
        assert!(!default_filter.should_include("__MACOSX", true));
        assert!(!default_filter.should_include("__MACOSX/dir/._file", false));
        assert!(!default_filter.should_include("sub/__MACOSX/file.txt", false));
        assert!(!default_filter.should_include("Thumbs.db", false));
        assert!(!default_filter.should_include("images/thumbs.db", false));
        assert!(!default_filter.should_include("ehthumbs.db", false));
        assert!(!default_filter.should_include("desktop.ini", false));
        assert!(!default_filter.should_include("folder/Desktop.INI", false));
        assert!(!default_filter.should_include("$RECYCLE.BIN", true));
        assert!(!default_filter.should_include("$RECYCLE.BIN/S-1-5/deleted.txt", false));

        // VCS is NOT excluded by default.
        assert!(default_filter.should_include(".git", true));
        assert!(default_filter.should_include(".git/HEAD", false));
        assert!(default_filter.should_include("src/main.rs", false));

        // Enabling exclude_vcs excludes .git, .svn, .hg at any depth, but keeps .gitignore.
        let vcs_filter = ArchiveFilter::new(FilterOptions {
            exclude_vcs: true,
            ..Default::default()
        });
        assert!(!vcs_filter.should_include(".git", true));
        assert!(!vcs_filter.should_include(".git/objects/ab/cd", false));
        assert!(!vcs_filter.should_include("sub/.git/config", false));
        assert!(!vcs_filter.should_include(".svn", true));
        assert!(!vcs_filter.should_include("pkg/.svn/wc.db", false));
        assert!(!vcs_filter.should_include(".hg", true));
        assert!(!vcs_filter.should_include(".hg/dirstate", false));
        assert!(vcs_filter.should_include(".gitignore", false));
        assert!(vcs_filter.should_include(".gitattributes", false));
    }

    #[test]
    fn gitignore_parsing_with_comments_negation_anchoring_and_dir_only() {
        let rules = GitIgnoreRules::parse(
            r#"
# Comment line
   
*.log
!important.log
build/
/root_only.txt
docs/drafts/*.md
\#literal_hash.txt
\!literal_bang.txt
trailing_space\ 
"#,
        );

        assert!(!rules.is_empty());
        assert!(rules.is_ignored("app.log", false));
        assert!(rules.is_ignored("nested/debug.log", false));
        assert!(!rules.is_ignored("important.log", false));
        assert!(!rules.is_ignored("nested/important.log", false));

        // Directory-only rule `build/`: ignores dir and its contents, but NOT a regular file named `build`.
        assert!(!rules.is_ignored("build", false));
        assert!(rules.is_ignored("build", true));
        assert!(rules.is_ignored("build/output.o", false));
        assert!(rules.is_ignored("sub/build", true));
        assert!(rules.is_ignored("sub/build/output.o", false));

        // Anchored leading `/` rule.
        assert!(rules.is_ignored("root_only.txt", false));
        assert!(!rules.is_ignored("sub/root_only.txt", false));

        // Anchored internal `/` rule.
        assert!(rules.is_ignored("docs/drafts/wip.md", false));
        assert!(!rules.is_ignored("other/docs/drafts/wip.md", false));

        // Escaped special characters.
        assert!(rules.is_ignored("#literal_hash.txt", false));
        assert!(rules.is_ignored("!literal_bang.txt", false));
        assert!(rules.is_ignored("trailing_space ", false));
        assert!(!rules.is_ignored("trailing_space", false));

        // Classic whitelist-style .gitignore using `*`, `!*/`, and `!*.rs`.
        let whitelist = GitIgnoreRules::parse("*\n!*/\n!*.rs\n");
        assert!(!whitelist.is_ignored("src", true));
        assert!(!whitelist.is_ignored("src/main.rs", false));
        assert!(whitelist.is_ignored("src/notes.txt", false));

        // Attached directly to ArchiveFilter.
        let filter = ArchiveFilter::new(FilterOptions::none()).with_gitignore(whitelist);
        assert!(filter.should_include("src/main.rs", false));
        assert!(!filter.should_include("src/notes.txt", false));
    }

    #[test]
    fn archive_filter_include_and_exclude_globs() {
        let filter = ArchiveFilter::new(FilterOptions {
            exclude_os_junk: true,
            exclude_vcs: true,
            respect_gitignore: false,
            exclude_globs: vec!["**/generated/**".to_string(), "*.tmp".to_string()],
            include_globs: vec!["src/**/*.rs".to_string(), "Cargo.toml".to_string()],
        })
        .with_case_insensitive(false);

        assert!(filter.should_include("Cargo.toml", false));
        assert!(filter.should_include("src/main.rs", false));
        assert!(filter.should_include("src/nested/mod.rs", false));
        assert!(filter.should_include("src", true));
        assert!(filter.should_include("src/nested", true));

        // Disallowed by allowlist.
        assert!(!filter.should_include("README.md", false));
        assert!(!filter.should_include("tests/integration.rs", false));

        // Excluded even when matching include_globs.
        assert!(!filter.should_include("src/generated/proto.rs", false));
        assert!(!filter.should_include("src/.DS_Store", false));
        assert!(!filter.should_include(".git/hooks/check.rs", false));
    }

    #[test]
    fn collect_compress_items_filtered_prunes_dirs_and_respects_nested_gitignore() {
        let temp = TempDir::new("prune_and_gitignore");
        let project = temp.path().join("my_app");
        std::fs::create_dir_all(&project).expect("create project root");

        // Root .gitignore ignores target/, *.log, and build_tmp/.
        temp.write_file("my_app/.gitignore", "*.log\ntarget/\n!keep.log\n");
        temp.write_file("my_app/src/main.rs", "fn main() {}");
        temp.write_file("my_app/src/debug.log", "ignored log");
        temp.write_file("my_app/src/keep.log", "negated log");

        // Nested .gitignore re-ignores keep.log inside sub/ and un-ignores special.log.
        temp.write_file("my_app/sub/.gitignore", "keep.log\n!special.log\n");
        temp.write_file("my_app/sub/keep.log", "re-ignored in sub");
        temp.write_file("my_app/sub/special.log", "un-ignored in sub");
        temp.write_file("my_app/sub/other.log", "still ignored from root");

        // OS junk, VCS, and huge excluded directories that must be pruned early.
        temp.write_file("my_app/.DS_Store", "junk");
        temp.write_file("my_app/src/._main.rs", "apple double");
        temp.write_file("my_app/__MACOSX/src/main.rs", "macos fork");
        temp.write_file("my_app/Thumbs.db", "win thumb");
        temp.write_file("my_app/.git/HEAD", "ref: refs/heads/main");
        temp.write_file("my_app/.git/objects/aa/bb", "blob");
        temp.write_file("my_app/target/debug/my_app.exe", "binary");
        temp.write_file("my_app/node_modules/pkg/index.js", "module.exports = {};");

        let filter = ArchiveFilter::new(FilterOptions {
            exclude_os_junk: true,
            exclude_vcs: true,
            respect_gitignore: true,
            exclude_globs: vec!["node_modules".to_string()],
            include_globs: Vec::new(),
        });

        let mut visited_dirs = Vec::new();
        let items = collect_compress_items_filtered_internal(
            std::slice::from_ref(&project),
            &filter,
            Some(&mut visited_dirs),
        )
        .expect("collect filtered items");

        let paths: Vec<&str> = items.iter().map(|i| i.archive_path.as_str()).collect();

        // Expected included files.
        assert!(paths.contains(&"my_app/src/main.rs"));
        assert!(paths.contains(&"my_app/src/keep.log"));
        assert!(paths.contains(&"my_app/sub/special.log"));
        assert!(paths.contains(&"my_app/.gitignore"));

        // Expected excluded files and directories.
        assert!(!paths.iter().any(|p| p.contains(".DS_Store")));
        assert!(!paths.iter().any(|p| p.contains("._main.rs")));
        assert!(!paths.iter().any(|p| p.contains("__MACOSX")));
        assert!(!paths.iter().any(|p| p.contains("Thumbs.db")));
        assert!(!paths.iter().any(|p| p.contains(".git/") || *p == "my_app/.git"));
        assert!(!paths.iter().any(|p| p.contains("target")));
        assert!(!paths.iter().any(|p| p.contains("node_modules")));
        assert!(!paths.contains(&"my_app/src/debug.log"));
        assert!(!paths.contains(&"my_app/sub/keep.log"));
        assert!(!paths.contains(&"my_app/sub/other.log"));

        // Verify early pruning: excluded directories were NEVER descended into.
        assert!(!visited_dirs.contains(&project.join(".git")));
        assert!(!visited_dirs.contains(&project.join("target")));
        assert!(!visited_dirs.contains(&project.join("node_modules")));
        assert!(!visited_dirs.contains(&project.join("__MACOSX")));
        assert!(visited_dirs.contains(&project.join("src")));
        assert!(visited_dirs.contains(&project.join("sub")));
    }

    #[test]
    fn collect_compress_items_filtered_allowlist_prunes_empty_unmatched_dirs() {
        let temp = TempDir::new("allowlist");
        let project = temp.path().join("crate_pkg");
        temp.write_file("crate_pkg/src/lib.rs", "pub fn ok() {}");
        temp.write_file("crate_pkg/src/notes.txt", "skip");
        temp.write_file("crate_pkg/docs/guide.md", "skip");
        temp.write_file("crate_pkg/target/gen.rs", "excluded by exclude_globs");

        let filter = ArchiveFilter::new(FilterOptions {
            exclude_os_junk: true,
            exclude_vcs: true,
            respect_gitignore: false,
            exclude_globs: vec!["target".to_string()],
            include_globs: vec!["src/**/*.rs".to_string()],
        });

        let mut visited_dirs = Vec::new();
        let items = collect_compress_items_filtered_internal(
            std::slice::from_ref(&project),
            &filter,
            Some(&mut visited_dirs),
        )
        .expect("collect allowlisted items");

        let paths: Vec<&str> = items.iter().map(|i| i.archive_path.as_str()).collect();
        assert_eq!(paths, vec!["crate_pkg", "crate_pkg/src", "crate_pkg/src/lib.rs"]);

        // Both `target` (exclude_globs) and `docs` (cannot match `src/**/*.rs`) were pruned early.
        assert!(!visited_dirs.contains(&project.join("target")));
        assert!(!visited_dirs.contains(&project.join("docs")));
        assert!(visited_dirs.contains(&project.join("src")));
    }

    #[test]
    fn collect_compress_items_filtered_handles_single_files_and_missing_input() {
        let temp = TempDir::new("single_file");
        let good = temp.write_file("hello.txt", "world");
        let junk = temp.write_file(".DS_Store", "junk");

        let filter = ArchiveFilter::default();
        let items = collect_compress_items_filtered(&[good, junk], &filter).expect("collect");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].archive_path, "hello.txt");
        assert_eq!(items[0].size, 5);
        assert!(!items[0].is_dir);

        let missing = temp.path().join("does_not_exist.txt");
        let err = collect_compress_items_filtered(&[missing], &filter).unwrap_err();
        assert!(matches!(err, SealBoxError::NotFound(_)));
    }

    #[test]
    fn collect_compress_items_filtered_skips_symlink_loops_and_special_files() {
        let mut temp = TempDir::new("loop");
        let root = temp.path().join("root");
        let keep_file = temp.write_file("root/keep.txt", "hello");
        temp.write_file("root/sub/nested.txt", "nested");
        temp.write_file("root/.DS_Store", "junk");

        // Self-referential directory symlink / Windows NTFS junction loop: root/loop_self -> root.
        let loop_link = root.join("loop_self");
        assert!(
            create_dir_link(&loop_link, &root),
            "failed to create directory symlink/junction loop for test"
        );
        temp.track_link(loop_link.clone());

        // Best-effort file symlink and dangling symlink (always works on Unix; Windows with Dev Mode).
        let file_link = root.join("linked_keep.txt");
        if create_file_link(&file_link, &keep_file) {
            temp.track_link(file_link);
        }

        let dangling_link = root.join("dangling.txt");
        let nonexistent_target = root.join("no_such_target.txt");
        let dangling_ok = create_file_link(&dangling_link, &nonexistent_target);
        if dangling_ok {
            temp.track_link(dangling_link.clone());
        }

        // Symlinked .gitignore must NOT be followed to avoid external file reads / FIFO hangs.
        let gitignore_target = temp.write_file("outside_ignore", "*.txt\n");
        let gitignore_link = root.join(".gitignore");
        if create_file_link(&gitignore_link, &gitignore_target) {
            temp.track_link(gitignore_link);
        }

        // Non-regular special file (Unix domain socket: !is_dir && !is_file && !is_symlink).
        #[cfg(unix)]
        let _unix_socket_guard = {
            let sock_path = root.join("s.sock");
            let listener = std::os::unix::net::UnixListener::bind(&sock_path)
                .expect("create unix domain socket");
            temp.track_link(sock_path);
            listener
        };

        let filter = ArchiveFilter::new(FilterOptions {
            exclude_os_junk: true,
            exclude_vcs: false,
            respect_gitignore: true,
            exclude_globs: Vec::new(),
            include_globs: Vec::new(),
        });

        let mut visited_dirs = Vec::new();
        let items = collect_compress_items_filtered_internal(
            std::slice::from_ref(&root),
            &filter,
            Some(&mut visited_dirs),
        )
        .expect("filtered walker must not loop on symlinks or hang on special files");

        let rel_paths: Vec<&str> = items.iter().map(|i| i.archive_path.as_str()).collect();
        assert_eq!(
            rel_paths,
            vec!["root", "root/keep.txt", "root/sub", "root/sub/nested.txt"]
        );
        assert!(
            !visited_dirs.contains(&loop_link),
            "symlink/junction loop directory must never be visited"
        );

        // Passing a directory symlink/junction directly as a top-level input is safely skipped.
        let direct_link_items =
            collect_compress_items_filtered(std::slice::from_ref(&loop_link), &filter)
                .expect("direct symlink input should be skipped cleanly");
        assert!(direct_link_items.is_empty());

        // Passing a dangling symlink directly as a top-level input is safely skipped (not NotFound).
        if dangling_ok {
            let direct_dangling =
                collect_compress_items_filtered(std::slice::from_ref(&dangling_link), &filter)
                    .expect("direct dangling symlink input should be skipped cleanly");
            assert!(direct_dangling.is_empty());
        }
    }

    fn make_archive_entry(index: u32, path: &str, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size: if is_dir { 0 } else { 64 },
            packed_size: if is_dir { 0 } else { 32 },
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink: false,
        }
    }

    #[test]
    fn is_junk_entry_flags_os_metadata_and_keeps_normal_files() {
        // macOS junk (nested, mixed case, backslashes, leading/trailing slashes)
        assert!(is_junk_entry("__MACOSX/foo/._bar.txt"));
        assert!(is_junk_entry("__macosx/foo/bar.txt"));
        assert!(is_junk_entry("/__MACOSX/"));
        assert!(is_junk_entry("pkg\\__MACOSX\\sub\\file.txt"));
        assert!(is_junk_entry("._resource_fork"));
        assert!(is_junk_entry("dir/._photo.jpg"));
        assert!(is_junk_entry("dir/.DS_Store"));
        assert!(is_junk_entry("dir\\.ds_store"));
        assert!(is_junk_entry(".DS_Store"));

        // Windows junk
        assert!(is_junk_entry("Thumbs.db"));
        assert!(is_junk_entry("images/thumbs.db"));
        assert!(is_junk_entry("Desktop.ini"));
        assert!(is_junk_entry("folder\\desktop.INI"));
        assert!(is_junk_entry("ehthumbs.db"));
        assert!(is_junk_entry("$RECYCLE.BIN/deleted.txt"));

        // Normal files and normal dotfiles must NOT be flagged
        assert!(!is_junk_entry("docs/my_file.txt"));
        assert!(!is_junk_entry(".gitignore"));
        assert!(!is_junk_entry("project/.gitignore"));
        assert!(!is_junk_entry(".env"));
        assert!(!is_junk_entry("src/my_thumbs_db.rs"));
        assert!(!is_junk_entry(""));
        assert!(!is_junk_entry("/"));
        assert!(!is_junk_entry("///"));
    }

    #[test]
    fn filter_entries_removes_only_junk_entries_preserving_order() {
        let entries = vec![
            make_archive_entry(0, "__MACOSX/", true),
            make_archive_entry(1, "__MACOSX/project/._README.md", false),
            make_archive_entry(2, "project/README.md", false),
            make_archive_entry(3, "project/.DS_Store", false),
            make_archive_entry(4, "project/.gitignore", false),
            make_archive_entry(5, "project/Thumbs.db", false),
            make_archive_entry(6, "project/Desktop.ini", false),
            make_archive_entry(7, "project/src/main.rs", false),
        ];

        let kept = filter_entries(&entries);
        let paths: Vec<&str> = kept.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "project/README.md",
                "project/.gitignore",
                "project/src/main.rs"
            ]
        );
        let indices: Vec<u32> = kept.iter().map(|e| e.index).collect();
        assert_eq!(indices, vec![2, 4, 7]);
    }
}
