//! Safe, zero-plaintext-leakage batch password import into [`SqlitePasswordVault`].
//!
//! Supports auto-detected or explicit `PlainTextLines`, RFC-4180 `Csv`, and `Json` (including
//! SealBox structured exports and legacy `7-Zip-Password-Manager` exports), with strict file
//! security guards (symlink/reparse rejection, bounded file read) and automatic memory wiping
//! for all intermediate plaintext buffers.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Result, SealBoxError,
    password::{PasswordVault, SecretPassword},
    security::read_regular_file_to_string_bounded,
    vault::SqlitePasswordVault,
};

/// Hard maximum file size accepted by [`import_passwords_from_file`] (16 MiB).
pub const MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Hard maximum number of parsed password entries accepted in a single import batch.
pub const MAX_IMPORT_ENTRIES: usize = 50_000;

/// Input format selector for batch password imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultImportFormat {
    /// Detect format automatically from file extension and content structure.
    Auto,
    /// One password per line (skipping blank lines and `#` comments).
    PlainTextLines,
    /// RFC-4180 CSV with optional header row (`label`/`name`, `password`/`secret`, `tags`, `priority`).
    Csv,
    /// JSON array or wrapper object (`passwords`/`entries`/`items`) of strings or entry objects.
    Json,
}

/// Summary report returned after a batch password import.
///
/// Intentionally stores only aggregate counts and the resolved format; no password plaintext,
/// raw rows, or sensitive metadata can ever appear in fields, `Debug`, or serialized JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportReport {
    pub detected_format: Option<VaultImportFormat>,
    pub total_parsed: usize,
    pub inserted: usize,
    pub deduplicated: usize,
    pub skipped: usize,
    pub invalid_rows: usize,
}

/// Detects the concrete import format (`PlainTextLines`, `Csv`, or `Json`) from `path` and `content`.
///
/// Explicit recognized file extensions (`.json`, `.csv`, `.txt`) take precedence so malformed
/// structured files are diagnosed as their declared format rather than silently imported as lines.
/// For paths without a recognized extension, content structure is inspected safely.
pub fn detect_import_format(path: &Path, content: &str) -> VaultImportFormat {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("json") {
            return VaultImportFormat::Json;
        }
        if ext.eq_ignore_ascii_case("csv") {
            return VaultImportFormat::Csv;
        }
        if ext.eq_ignore_ascii_case("txt") {
            return VaultImportFormat::PlainTextLines;
        }
    }

    let stripped = strip_utf8_bom(content);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return VaultImportFormat::PlainTextLines;
    }

    if ((trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}')))
        && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok()
    {
        return VaultImportFormat::Json;
    }

    if looks_like_csv(stripped) {
        return VaultImportFormat::Csv;
    }

    VaultImportFormat::PlainTextLines
}

/// Imports passwords from an in-memory UTF-8 string into `vault`.
///
/// Every parsed secret is wrapped immediately in [`SecretPassword`] (`ZeroizeOnDrop`) and
/// persisted via [`SqlitePasswordVault::save_discovered_password`] so duplicate secrets are
/// deduplicated without overwriting existing labels. Enforces [`MAX_IMPORT_ENTRIES`] before
/// mutating the vault.
pub fn import_passwords_from_str(
    vault: &SqlitePasswordVault,
    content: &str,
    format: VaultImportFormat,
    default_tag: Option<&str>,
) -> Result<VaultImportReport> {
    import_passwords_from_str_with_limit(vault, content, format, default_tag, MAX_IMPORT_ENTRIES)
}

/// Safely reads a regular UTF-8 file (rejecting symlinks/reparse points, non-regular files, and
/// files exceeding [`MAX_IMPORT_FILE_BYTES`]) and imports its passwords into `vault`.
///
/// The raw file buffer is held in a [`Zeroizing`] container so plaintext is wiped from memory on
/// drop regardless of whether parsing or vault persistence succeeds or fails.
pub fn import_passwords_from_file(
    vault: &SqlitePasswordVault,
    path: &Path,
    format: VaultImportFormat,
    default_tag: Option<&str>,
) -> Result<VaultImportReport> {
    let content = Zeroizing::new(read_regular_file_to_string_bounded(
        path,
        MAX_IMPORT_FILE_BYTES,
    )?);
    let resolved = match format {
        VaultImportFormat::Auto => detect_import_format(path, &content),
        explicit => explicit,
    };
    import_passwords_from_str_with_limit(vault, &content, resolved, default_tag, MAX_IMPORT_ENTRIES)
}

struct ParsedEntry {
    label: String,
    secret: SecretPassword,
    tags: Vec<String>,
    manual_priority: Option<i32>,
}

impl std::fmt::Debug for ParsedEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedEntry")
            .field("label", &self.label)
            .field("secret", &"[REDACTED]")
            .field("tags", &self.tags)
            .field("manual_priority", &self.manual_priority)
            .finish()
    }
}

struct ParseOutput {
    entries: Vec<ParsedEntry>,
    skipped: usize,
    invalid_rows: usize,
}

fn import_passwords_from_str_with_limit(
    vault: &SqlitePasswordVault,
    content: &str,
    format: VaultImportFormat,
    default_tag: Option<&str>,
    max_entries: usize,
) -> Result<VaultImportReport> {
    let resolved = match format {
        VaultImportFormat::Auto => detect_import_format(Path::new(""), content),
        explicit => explicit,
    };

    let stripped = strip_utf8_bom(content);
    let parsed = match resolved {
        VaultImportFormat::PlainTextLines => parse_plaintext_lines(stripped, max_entries)?,
        VaultImportFormat::Csv => parse_csv(stripped, max_entries)?,
        VaultImportFormat::Json => parse_json(stripped, max_entries)?,
        VaultImportFormat::Auto => unreachable!("Auto format is always resolved before parsing"),
    };

    let mut report = VaultImportReport {
        detected_format: Some(resolved),
        total_parsed: parsed.entries.len(),
        inserted: 0,
        deduplicated: 0,
        skipped: parsed.skipped,
        invalid_rows: parsed.invalid_rows,
    };

    for entry in parsed.entries {
        let merged_tags = normalize_and_merge_tags(entry.tags, default_tag);
        let (new_id, inserted) =
            vault.save_discovered_password(&entry.label, &entry.secret, &merged_tags)?;
        if inserted {
            report.inserted += 1;
            if let Some(priority) = entry.manual_priority.filter(|&p| p != 0) {
                if let Some(record) = vault
                    .list_records()?
                    .into_iter()
                    .find(|rec| rec.id == new_id)
                {
                    vault.upsert_password(&record.label, &entry.secret, &merged_tags, priority)?;
                }
            }
        } else {
            report.deduplicated += 1;
        }
    }

    Ok(report)
}

fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

fn limit_exceeded_err(max_entries: usize) -> SealBoxError {
    SealBoxError::LimitExceeded(format!(
        "import entry count exceeded maximum allowed ({max_entries})"
    ))
}

fn push_parsed_entry(
    entries: &mut Vec<ParsedEntry>,
    entry: ParsedEntry,
    max_entries: usize,
) -> Result<()> {
    if entries.len() >= max_entries {
        return Err(limit_exceeded_err(max_entries));
    }
    entries.push(entry);
    Ok(())
}

fn next_auto_label(seq: &mut usize) -> String {
    *seq += 1;
    format!("imported-{seq}")
}

fn normalize_and_merge_tags(entry_tags: Vec<String>, default_tag: Option<&str>) -> Vec<String> {
    let mut out = Vec::with_capacity(entry_tags.len() + usize::from(default_tag.is_some()));
    let mut seen_lower: HashSet<String> = HashSet::new();

    for raw in entry_tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_lowercase();
        if seen_lower.insert(key) {
            out.push(trimmed.to_string());
        }
    }

    if let Some(tag) = default_tag {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            let key = trimmed.to_lowercase();
            if seen_lower.insert(key) {
                out.push(trimmed.to_string());
            }
        }
    }

    out
}

fn split_delimited_tags(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

// ============================================================================
// PlainTextLines Parser
// ============================================================================

fn parse_plaintext_lines(content: &str, max_entries: usize) -> Result<ParseOutput> {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut auto_label_seq = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            skipped += 1;
            continue;
        }

        let label = next_auto_label(&mut auto_label_seq);
        let secret = SecretPassword::new(line);
        push_parsed_entry(
            &mut entries,
            ParsedEntry {
                label,
                secret,
                tags: Vec::new(),
                manual_priority: None,
            },
            max_entries,
        )?;
    }

    Ok(ParseOutput {
        entries,
        skipped,
        invalid_rows: 0,
    })
}

// ============================================================================
// RFC-4180 CSV Parser
// ============================================================================

enum CsvRow {
    Blank,
    Malformed,
    Fields {
        cells: Vec<Zeroizing<String>>,
        had_quoted_field: bool,
    },
}

fn parse_csv_rows(content: &str, max_non_blank: Option<usize>) -> Vec<CsvRow> {
    let mut rows = Vec::new();
    let mut non_blank_seen = 0usize;
    let mut chars = content.chars().peekable();

    while let Some(&first) = chars.peek() {
        if max_non_blank.is_some_and(|limit| non_blank_seen >= limit) {
            break;
        }

        if first == '\n' {
            chars.next();
            rows.push(CsvRow::Blank);
            continue;
        }
        if first == '\r' {
            chars.next();
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            rows.push(CsvRow::Blank);
            continue;
        }

        let mut cells: Vec<Zeroizing<String>> = Vec::new();
        let mut had_quoted_field = false;
        let mut malformed = false;

        loop {
            if chars.peek() == Some(&'"') {
                had_quoted_field = true;
                chars.next();
                let mut cell = Zeroizing::new(String::new());
                let mut closed = false;

                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            cell.push('"');
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        cell.push(ch);
                    }
                }

                if !closed {
                    malformed = true;
                    break;
                }

                match chars.peek().copied() {
                    Some(',') => {
                        chars.next();
                        cells.push(cell);
                        continue;
                    }
                    Some('\r') => {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        cells.push(cell);
                        break;
                    }
                    Some('\n') => {
                        chars.next();
                        cells.push(cell);
                        break;
                    }
                    None => {
                        cells.push(cell);
                        break;
                    }
                    Some(_) => {
                        malformed = true;
                        for ch in chars.by_ref() {
                            if ch == '\n' {
                                break;
                            }
                            if ch == '\r' {
                                if chars.peek() == Some(&'\n') {
                                    chars.next();
                                }
                                break;
                            }
                        }
                        break;
                    }
                }
            } else {
                let mut cell = Zeroizing::new(String::new());
                let mut more_fields = false;

                while let Some(ch) = chars.peek().copied() {
                    match ch {
                        ',' => {
                            chars.next();
                            more_fields = true;
                            break;
                        }
                        '\r' => {
                            chars.next();
                            if chars.peek() == Some(&'\n') {
                                chars.next();
                            }
                            break;
                        }
                        '\n' => {
                            chars.next();
                            break;
                        }
                        _ => {
                            chars.next();
                            cell.push(ch);
                        }
                    }
                }

                cells.push(cell);
                if !more_fields {
                    break;
                }
            }
        }

        if malformed {
            non_blank_seen += 1;
            rows.push(CsvRow::Malformed);
        } else if cells.len() == 1 && !had_quoted_field && cells[0].trim().is_empty() {
            rows.push(CsvRow::Blank);
        } else {
            non_blank_seen += 1;
            rows.push(CsvRow::Fields {
                cells,
                had_quoted_field,
            });
        }
    }

    rows
}

#[derive(Debug, Clone, Copy)]
struct CsvColumnMap {
    label_col: Option<usize>,
    password_col: usize,
    tags_col: Option<usize>,
    priority_col: Option<usize>,
}

fn is_csv_password_header(name: &str) -> bool {
    matches!(name, "password" | "secret" | "pass" | "pwd" | "passphrase")
}

fn is_csv_label_header(name: &str) -> bool {
    matches!(
        name,
        "label"
            | "name"
            | "title"
            | "note"
            | "notes"
            | "remark"
            | "remarks"
            | "comment"
            | "comments"
            | "description"
            | "desc"
            | "archive"
            | "filename"
            | "file"
    )
}

fn is_csv_tags_header(name: &str) -> bool {
    matches!(
        name,
        "tags" | "tag" | "category" | "categories" | "group" | "groups" | "folder"
    )
}

fn is_csv_priority_header(name: &str) -> bool {
    matches!(
        name,
        "manual_priority" | "manualpriority" | "priority" | "weight" | "rank"
    )
}

fn is_csv_aux_header(name: &str) -> bool {
    matches!(
        name,
        "id" | "uuid"
            | "created"
            | "created_at"
            | "created_unix"
            | "updated"
            | "updated_at"
            | "updated_unix"
            | "usage"
            | "usage_count"
            | "usagecount"
            | "success_count"
            | "failure_count"
            | "deleted"
    )
}

fn detect_csv_header(
    cells: &[Zeroizing<String>],
    non_blank_row_count: usize,
) -> Option<CsvColumnMap> {
    let mut label_col = None;
    let mut password_col = None;
    let mut tags_col = None;
    let mut priority_col = None;
    let mut recognized_count = 0usize;

    for (idx, cell) in cells.iter().enumerate() {
        let normalized = cell.trim().to_ascii_lowercase();
        if is_csv_password_header(&normalized) {
            if password_col.is_none() {
                password_col = Some(idx);
            }
            recognized_count += 1;
        } else if is_csv_label_header(&normalized) {
            if label_col.is_none() {
                label_col = Some(idx);
            }
            recognized_count += 1;
        } else if is_csv_tags_header(&normalized) {
            if tags_col.is_none() {
                tags_col = Some(idx);
            }
            recognized_count += 1;
        } else if is_csv_priority_header(&normalized) {
            if priority_col.is_none() {
                priority_col = Some(idx);
            }
            recognized_count += 1;
        } else if is_csv_aux_header(&normalized) {
            recognized_count += 1;
        }
    }

    let password_col = password_col?;

    if cells.len() == 1 {
        // Single-column header (e.g. `password\nsecret1\n`) requires at least one data row so
        // a single-line wordlist containing the literal word "password" is not dropped.
        if non_blank_row_count >= 2 {
            return Some(CsvColumnMap {
                label_col: None,
                password_col,
                tags_col: None,
                priority_col: None,
            });
        }
        return None;
    }

    // Multi-column header requires at least one other recognized column alongside the password
    // column so headerless data rows like `router,password` are never misclassified as headers.
    if recognized_count >= 2 {
        Some(CsvColumnMap {
            label_col,
            password_col,
            tags_col,
            priority_col,
        })
    } else {
        None
    }
}

fn looks_like_csv(content: &str) -> bool {
    const SAMPLE_ROWS: usize = 16;
    let rows = parse_csv_rows(content, Some(SAMPLE_ROWS));

    let non_blank: Vec<&CsvRow> = rows
        .iter()
        .filter(|row| !matches!(row, CsvRow::Blank))
        .collect();
    if non_blank.is_empty() {
        return false;
    }

    let mut col_counts = Vec::with_capacity(non_blank.len());
    let mut any_quoted = false;

    for (idx, row) in non_blank.iter().enumerate() {
        match row {
            CsvRow::Malformed => return false,
            CsvRow::Blank => {}
            CsvRow::Fields {
                cells,
                had_quoted_field,
            } => {
                if idx == 0 {
                    if !had_quoted_field && cells.len() == 1 && cells[0].starts_with('#') {
                        return false;
                    }
                    if detect_csv_header(cells, non_blank.len()).is_some() {
                        return true;
                    }
                }
                any_quoted |= *had_quoted_field;
                col_counts.push(cells.len());
            }
        }
    }

    if col_counts.is_empty() {
        return false;
    }

    if col_counts.len() == 1 {
        return col_counts[0] >= 2 && any_quoted;
    }

    let first_cols = col_counts[0];
    let all_multi_col = col_counts.iter().all(|&c| c >= 2);
    let uniform_multi_col = first_cols >= 2 && col_counts.iter().all(|&c| c == first_cols);

    uniform_multi_col || (all_multi_col && any_quoted)
}

fn parse_csv(content: &str, max_entries: usize) -> Result<ParseOutput> {
    let mut rows = parse_csv_rows(content, None);
    let non_blank_count = rows
        .iter()
        .filter(|row| !matches!(row, CsvRow::Blank))
        .count();

    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut invalid_rows = 0usize;
    let mut auto_label_seq = 0usize;

    let mut header_map: Option<CsvColumnMap> = None;
    let mut checked_first_data_row = false;

    for row in &mut rows {
        match row {
            CsvRow::Blank => {
                skipped += 1;
            }
            CsvRow::Malformed => {
                checked_first_data_row = true;
                invalid_rows += 1;
            }
            CsvRow::Fields { cells, .. } => {
                if !checked_first_data_row {
                    checked_first_data_row = true;
                    if let Some(map) = detect_csv_header(cells, non_blank_count) {
                        header_map = Some(map);
                        continue;
                    }
                }

                let (label_opt, secret_opt, tags, priority) = if let Some(map) = header_map {
                    let Some(pass_cell) = cells.get_mut(map.password_col) else {
                        invalid_rows += 1;
                        continue;
                    };
                    let secret = if pass_cell.is_empty() {
                        None
                    } else {
                        Some(SecretPassword::new(std::mem::take(&mut **pass_cell)))
                    };
                    let label = map
                        .label_col
                        .and_then(|idx| cells.get(idx))
                        .map(|c| c.trim())
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let tags = map
                        .tags_col
                        .and_then(|idx| cells.get(idx))
                        .map(|c| split_delimited_tags(c))
                        .unwrap_or_default();
                    let priority = map
                        .priority_col
                        .and_then(|idx| cells.get(idx))
                        .and_then(|c| c.trim().parse::<i32>().ok());
                    (label, secret, tags, priority)
                } else {
                    match cells.len() {
                        0 => {
                            invalid_rows += 1;
                            continue;
                        }
                        1 => {
                            let pass_cell = &mut cells[0];
                            let secret = if pass_cell.is_empty() {
                                None
                            } else {
                                Some(SecretPassword::new(std::mem::take(&mut **pass_cell)))
                            };
                            (None, secret, Vec::new(), None)
                        }
                        _ => {
                            let label = {
                                let trimmed = cells[0].trim();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_string())
                                }
                            };
                            let pass_cell = &mut cells[1];
                            let secret = if pass_cell.is_empty() {
                                None
                            } else {
                                Some(SecretPassword::new(std::mem::take(&mut **pass_cell)))
                            };
                            let tags = cells
                                .get(2)
                                .map(|c| split_delimited_tags(c))
                                .unwrap_or_default();
                            let priority = cells.get(3).and_then(|c| c.trim().parse::<i32>().ok());
                            (label, secret, tags, priority)
                        }
                    }
                };

                let Some(secret) = secret_opt else {
                    invalid_rows += 1;
                    continue;
                };
                let label = label_opt.unwrap_or_else(|| next_auto_label(&mut auto_label_seq));

                push_parsed_entry(
                    &mut entries,
                    ParsedEntry {
                        label,
                        secret,
                        tags,
                        manual_priority: priority,
                    },
                    max_entries,
                )?;
            }
        }
    }

    Ok(ParseOutput {
        entries,
        skipped,
        invalid_rows,
    })
}

// ============================================================================
// JSON Parser (SealBox + Legacy 7-Zip-Password-Manager)
// ============================================================================

/// RAII wrapper around `serde_json::Value` that iteratively zeroizes every string value and
/// object key on drop, ensuring unimported/invalid/duplicate JSON secrets are wiped from heap.
struct ZeroizingJsonValue(serde_json::Value);

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        let mut stack = vec![std::mem::replace(&mut self.0, serde_json::Value::Null)];
        while let Some(val) = stack.pop() {
            match val {
                serde_json::Value::String(mut s) => s.zeroize(),
                serde_json::Value::Array(arr) => stack.extend(arr),
                serde_json::Value::Object(map) => {
                    for (mut k, v) in map {
                        k.zeroize();
                        stack.push(v);
                    }
                }
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_) => {}
            }
        }
    }
}

const JSON_WRAPPER_KEYS: &[&str] = &[
    "passwords",
    "entries",
    "items",
    "records",
    "password_list",
    "passwordlist",
    "list",
    "data",
];

const JSON_PRIMARY_SECRET_KEYS: &[&str] = &["password", "secret", "pass", "pwd", "passphrase"];
const JSON_FALLBACK_SECRET_KEYS: &[&str] = &["value", "key"];

const JSON_LABEL_KEYS: &[&str] = &[
    "label",
    "name",
    "title",
    "note",
    "notes",
    "remark",
    "remarks",
    "comment",
    "comments",
    "description",
    "desc",
    "archive",
    "filename",
    "file",
];

const JSON_TAG_KEYS: &[&str] = &[
    "tags",
    "tag",
    "categories",
    "category",
    "groups",
    "group",
    "folder",
];

const JSON_PRIORITY_KEYS: &[&str] = &[
    "manual_priority",
    "manualpriority",
    "priority",
    "weight",
    "rank",
];

fn find_key_ci(
    map: &serde_json::Map<String, serde_json::Value>,
    candidates: &[&str],
) -> Option<String> {
    for &cand in candidates {
        if map.contains_key(cand) {
            return Some(cand.to_string());
        }
        if let Some(found) = map.keys().find(|k| k.eq_ignore_ascii_case(cand)) {
            return Some(found.clone());
        }
    }
    None
}

fn take_secret_from_json_object(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Option<SecretPassword> {
    if let Some(key) = find_key_ci(map, JSON_PRIMARY_SECRET_KEYS) {
        return match map.get_mut(&key) {
            Some(serde_json::Value::String(s)) if !s.is_empty() => {
                Some(SecretPassword::new(std::mem::take(s)))
            }
            _ => None,
        };
    }

    if let Some(key) = find_key_ci(map, JSON_FALLBACK_SECRET_KEYS) {
        return match map.get_mut(&key) {
            Some(serde_json::Value::String(s)) if !s.is_empty() => {
                Some(SecretPassword::new(std::mem::take(s)))
            }
            _ => None,
        };
    }

    None
}

fn extract_label_from_json_object(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    for &cand in JSON_LABEL_KEYS {
        let value = map.get(cand).or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(cand))
                .map(|(_, v)| v)
        });
        if let Some(serde_json::Value::String(s)) = value {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_tags_from_json_object(map: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut tags = Vec::new();
    for &cand in JSON_TAG_KEYS {
        let value = map.get(cand).or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(cand))
                .map(|(_, v)| v)
        });
        match value {
            Some(serde_json::Value::Array(arr)) => {
                for item in arr {
                    if let serde_json::Value::String(s) = item {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            tags.push(trimmed.to_string());
                        }
                    }
                }
            }
            Some(serde_json::Value::String(s)) => {
                tags.extend(split_delimited_tags(s));
            }
            _ => {}
        }
    }
    tags
}

fn extract_priority_from_json_object(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<i32> {
    for &cand in JSON_PRIORITY_KEYS {
        let value = map.get(cand).or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(cand))
                .map(|(_, v)| v)
        });
        match value {
            Some(serde_json::Value::Number(n)) => {
                if let Some(v) = n.as_i64() {
                    return Some(v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32);
                }
            }
            Some(serde_json::Value::String(s)) => {
                if let Ok(v) = s.trim().parse::<i32>() {
                    return Some(v);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_deleted_json_object(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    map.get("deleted")
        .or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("deleted"))
                .map(|(_, v)| v)
        })
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn parse_json(content: &str, max_entries: usize) -> Result<ParseOutput> {
    // Report only line/column diagnostics so syntax error messages can never echo raw secrets.
    let parsed_raw: serde_json::Value = serde_json::from_str(content).map_err(|err| {
        SealBoxError::Vault(format!(
            "invalid JSON import payload at line {}, column {}",
            err.line(),
            err.column()
        ))
    })?;
    let mut root = ZeroizingJsonValue(parsed_raw);

    let items: &mut Vec<serde_json::Value> = match &mut root.0 {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(map) => {
            let wrapper_key = JSON_WRAPPER_KEYS.iter().find_map(|&cand| {
                if matches!(map.get(cand), Some(serde_json::Value::Array(_))) {
                    Some(cand.to_string())
                } else {
                    map.iter()
                        .find(|(k, v)| k.eq_ignore_ascii_case(cand) && v.is_array())
                        .map(|(k, _)| k.clone())
                }
            });
            match wrapper_key.and_then(|k| map.get_mut(&k)) {
                Some(serde_json::Value::Array(arr)) => arr,
                _ => {
                    return Err(SealBoxError::Vault(
                        "JSON import root must be an array or an object with a 'passwords', 'entries', or 'items' array"
                            .into(),
                    ));
                }
            }
        }
        _ => {
            return Err(SealBoxError::Vault(
                "JSON import root must be an array or an object with a 'passwords', 'entries', or 'items' array"
                    .into(),
            ));
        }
    };

    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut invalid_rows = 0usize;
    let mut auto_label_seq = 0usize;

    for item in items.iter_mut() {
        match item {
            serde_json::Value::String(s) => {
                if s.is_empty() {
                    invalid_rows += 1;
                    continue;
                }
                let secret = SecretPassword::new(std::mem::take(s));
                let label = next_auto_label(&mut auto_label_seq);
                push_parsed_entry(
                    &mut entries,
                    ParsedEntry {
                        label,
                        secret,
                        tags: Vec::new(),
                        manual_priority: None,
                    },
                    max_entries,
                )?;
            }
            serde_json::Value::Object(map) => {
                if is_deleted_json_object(map) {
                    skipped += 1;
                    continue;
                }
                let Some(secret) = take_secret_from_json_object(map) else {
                    invalid_rows += 1;
                    continue;
                };
                let label = extract_label_from_json_object(map)
                    .unwrap_or_else(|| next_auto_label(&mut auto_label_seq));
                let tags = extract_tags_from_json_object(map);
                let manual_priority = extract_priority_from_json_object(map);

                push_parsed_entry(
                    &mut entries,
                    ParsedEntry {
                        label,
                        secret,
                        tags,
                        manual_priority,
                    },
                    max_entries,
                )?;
            }
            _ => {
                invalid_rows += 1;
            }
        }
    }

    Ok(ParseOutput {
        entries,
        skipped,
        invalid_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestSandbox {
        dir: PathBuf,
    }

    impl TestSandbox {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "sealbox_vault_import_{label}_{}_{nanos:x}_{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create test sandbox");
            Self { dir }
        }

        fn path(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn open_memory_vault() -> SqlitePasswordVault {
        SqlitePasswordVault::open(":memory:", &SecretPassword::new("ImportMaster#2026"))
            .expect("open in-memory vault")
    }

    #[test]
    fn detect_import_format_respects_extensions_and_sniffs_content() {
        // Explicit extensions take precedence.
        assert_eq!(
            detect_import_format(Path::new("backup.json"), "not json yet"),
            VaultImportFormat::Json
        );
        assert_eq!(
            detect_import_format(Path::new("export.CSV"), "plain line"),
            VaultImportFormat::Csv
        );
        assert_eq!(
            detect_import_format(Path::new("wordlist.txt"), "site,pass\nsite2,pass2\n"),
            VaultImportFormat::PlainTextLines
        );

        // Content sniffing without recognized extension.
        assert_eq!(
            detect_import_format(Path::new(""), "\u{FEFF}[\"p1\", \"p2\"]"),
            VaultImportFormat::Json
        );
        assert_eq!(
            detect_import_format(
                Path::new("dump.dat"),
                r#"{"passwords": [{"password": "x"}]}"#
            ),
            VaultImportFormat::Json
        );
        assert_eq!(
            detect_import_format(Path::new(""), "label,password,tags\nsite,secret,work\n"),
            VaultImportFormat::Csv
        );
        assert_eq!(
            detect_import_format(Path::new("raw.tmp"), "site-a,pass-a\nsite-b,pass-b\n"),
            VaultImportFormat::Csv
        );
        assert_eq!(
            detect_import_format(Path::new(""), "\"site, a\",\"pass\"\"1\"\n"),
            VaultImportFormat::Csv
        );
        assert_eq!(
            detect_import_format(Path::new(""), "# comment\npass1\npass,with,comma\n"),
            VaultImportFormat::PlainTextLines
        );
        // Non-JSON bracketed password must not be misclassified as JSON.
        assert_eq!(
            detect_import_format(Path::new(""), "[NotJsonPassword]\nsecond-pass\n"),
            VaultImportFormat::PlainTextLines
        );
    }

    #[test]
    fn plaintext_lines_preserves_spaces_skips_comments_and_blanks_and_strips_bom() {
        let vault = open_memory_vault();
        let input = "\u{FEFF}# Exported wordlist\r\n\r\n  leading and trailing  \r\n   \t  \n# second comment\nplain-pass\nmiddle space pass\n";

        let report = import_passwords_from_str(
            &vault,
            input,
            VaultImportFormat::PlainTextLines,
            Some("wordlist"),
        )
        .unwrap();

        assert_eq!(
            report,
            VaultImportReport {
                detected_format: Some(VaultImportFormat::PlainTextLines),
                total_parsed: 3,
                inserted: 3,
                deduplicated: 0,
                skipped: 4,
                invalid_rows: 0,
            }
        );

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].label, "imported-1");
        assert_eq!(records[0].tags, vec!["wordlist".to_string()]);
        assert_eq!(
            vault.get_secret(records[0].id).unwrap().expose(),
            "  leading and trailing  "
        );
        assert_eq!(records[1].label, "imported-2");
        assert_eq!(
            vault.get_secret(records[1].id).unwrap().expose(),
            "plain-pass"
        );
        assert_eq!(records[2].label, "imported-3");
        assert_eq!(
            vault.get_secret(records[2].id).unwrap().expose(),
            "middle space pass"
        );
    }

    #[test]
    fn csv_handles_rfc4180_quotes_headers_tags_priority_and_invalid_rows() {
        let vault = open_memory_vault();
        let csv = concat!(
            "\u{FEFF}name,secret,tags,priority\r\n",
            "\"Site, Alpha\",\"p@ss,with\"\"quotes\"\"\",\"alpha; 2026\",5\r\n",
            ",\" spaced secret \",\"work,alpha\",-2\r\n",
            "\r\n",
            "missing-secret,,tag-only,1\r\n",
            "\"malformed\"trailing,still-bad,tag,0\r\n",
            "Site Beta,plain-beta,beta;beta; ,0\r\n",
        );

        let report =
            import_passwords_from_str(&vault, csv, VaultImportFormat::Auto, Some("work")).unwrap();

        assert_eq!(
            report,
            VaultImportReport {
                detected_format: Some(VaultImportFormat::Csv),
                total_parsed: 3,
                inserted: 3,
                deduplicated: 0,
                skipped: 1,
                invalid_rows: 2,
            }
        );

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 3);

        assert_eq!(records[0].label, "Site, Alpha");
        assert_eq!(
            vault.get_secret(records[0].id).unwrap().expose(),
            "p@ss,with\"quotes\""
        );
        assert_eq!(records[0].tags, vec!["alpha", "2026", "work"]);
        assert_eq!(records[0].manual_priority, 5);

        assert_eq!(records[1].label, "imported-1");
        assert_eq!(
            vault.get_secret(records[1].id).unwrap().expose(),
            " spaced secret "
        );
        // `default_tag` "work" must not duplicate existing "work".
        assert_eq!(records[1].tags, vec!["work", "alpha"]);
        assert_eq!(records[1].manual_priority, -2);

        assert_eq!(records[2].label, "Site Beta");
        assert_eq!(
            vault.get_secret(records[2].id).unwrap().expose(),
            "plain-beta"
        );
        assert_eq!(records[2].tags, vec!["beta", "work"]);
        assert_eq!(records[2].manual_priority, 0);

        // Unclosed quote at EOF is reported as an invalid row without panicking or leaking.
        let unclosed = "label,password\n\"unclosed-label,\"secret";
        let r_unclosed =
            import_passwords_from_str(&vault, unclosed, VaultImportFormat::Csv, None).unwrap();
        assert_eq!(r_unclosed.total_parsed, 0);
        assert_eq!(r_unclosed.invalid_rows, 1);
    }

    #[test]
    fn csv_headerless_one_col_and_two_col_and_literal_password_not_dropped() {
        let vault = open_memory_vault();

        // Headerless 2-col where row 1 happens to have literal password "password".
        let two_col = "router,password\nnas,hunter2\n";
        let r1 = import_passwords_from_str(&vault, two_col, VaultImportFormat::Csv, None).unwrap();
        assert_eq!(r1.total_parsed, 2);
        assert_eq!(r1.inserted, 2);
        assert_eq!(r1.invalid_rows, 0);

        // Headerless 1-col CSV.
        let one_col = "\"comma,pass\"\nsimple-pass\n";
        let r2 = import_passwords_from_str(&vault, one_col, VaultImportFormat::Csv, Some("csv1"))
            .unwrap();
        assert_eq!(r2.total_parsed, 2);
        assert_eq!(r2.inserted, 2);

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].label, "router");
        assert_eq!(
            vault.get_secret(records[0].id).unwrap().expose(),
            "password"
        );
        assert_eq!(records[1].label, "nas");
        assert_eq!(vault.get_secret(records[1].id).unwrap().expose(), "hunter2");
        assert_eq!(records[2].label, "imported-1");
        assert_eq!(
            vault.get_secret(records[2].id).unwrap().expose(),
            "comma,pass"
        );
        assert_eq!(records[2].tags, vec!["csv1"]);
        assert_eq!(records[3].label, "imported-2");
        assert_eq!(
            vault.get_secret(records[3].id).unwrap().expose(),
            "simple-pass"
        );
    }

    #[test]
    fn json_imports_sealbox_and_legacy_seven_zip_password_manager_schemas() {
        let vault = open_memory_vault();

        // 1. SealBox wrapper `{"passwords": [...]}` with mixed strings, objects, tombstone & invalid items.
        let sealbox_json = r#"{
            "passwords": [
                "bare-json-pass",
                {
                    "label": "sealbox-main",
                    "password": "SB#Secret1",
                    "tags": ["archive", "2026"],
                    "manual_priority": 12
                },
                {
                    "note": "note-fallback",
                    "pass": "SB#Secret2",
                    "tags": "forum; anime, Forum",
                    "priority": "4"
                },
                {
                    "label": "deleted-tombstone",
                    "password": "",
                    "deleted": true
                },
                {
                    "label": "missing-pass"
                },
                12345
            ]
        }"#;

        let r1 = import_passwords_from_str(
            &vault,
            sealbox_json,
            VaultImportFormat::Auto,
            Some("Archive"),
        )
        .unwrap();
        assert_eq!(
            r1,
            VaultImportReport {
                detected_format: Some(VaultImportFormat::Json),
                total_parsed: 3,
                inserted: 3,
                deduplicated: 0,
                skipped: 1,
                invalid_rows: 2,
            }
        );

        // 2. Legacy 7-Zip-Password-Manager PascalCase wrapper & fields.
        let legacy_json = r#"{
            "Entries": [
                {
                    "Name": "Game Pack 2025",
                    "Password": "Legacy7z#Pass1",
                    "Category": "games",
                    "Tags": "repack;games",
                    "Priority": 7
                },
                {
                    "Remark": "Backup Archive",
                    "Secret": "Legacy7z#Pass2",
                    "Group": "backups"
                }
            ]
        }"#;

        let r2 = import_passwords_from_str(
            &vault,
            legacy_json,
            VaultImportFormat::Auto,
            Some("migrated"),
        )
        .unwrap();
        assert_eq!(r2.detected_format, Some(VaultImportFormat::Json));
        assert_eq!(r2.total_parsed, 2);
        assert_eq!(r2.inserted, 2);
        assert_eq!(r2.invalid_rows, 0);

        // 3. Top-level array + `items` wrapper.
        let top_array_json = r#"["ArrayPass#1", {"label": "ArrayObj", "secret": "ArrayPass#2"}]"#;
        let r_arr =
            import_passwords_from_str(&vault, top_array_json, VaultImportFormat::Auto, None)
                .unwrap();
        assert_eq!(r_arr.detected_format, Some(VaultImportFormat::Json));
        assert_eq!(r_arr.inserted, 2);

        let items_json = r#"{"items": [{"title": "Doc Bundle", "password": "Item#Pass3"}]}"#;
        let r3 =
            import_passwords_from_str(&vault, items_json, VaultImportFormat::Json, None).unwrap();
        assert_eq!(r3.inserted, 1);

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 8);
        assert_eq!(records[0].label, "imported-1");
        assert_eq!(
            vault.get_secret(records[0].id).unwrap().expose(),
            "bare-json-pass"
        );
        assert_eq!(records[1].label, "sealbox-main");
        // Case-insensitive dedup keeps original casing "archive" without adding duplicate "Archive".
        assert_eq!(records[1].tags, vec!["archive", "2026"]);
        assert_eq!(records[1].manual_priority, 12);

        assert_eq!(records[2].label, "note-fallback");
        assert_eq!(records[2].tags, vec!["forum", "anime", "Archive"]);
        assert_eq!(records[2].manual_priority, 4);

        assert_eq!(records[3].label, "Game Pack 2025");
        assert_eq!(
            vault.get_secret(records[3].id).unwrap().expose(),
            "Legacy7z#Pass1"
        );
        assert_eq!(records[3].tags, vec!["repack", "games", "migrated"]);
        assert_eq!(records[3].manual_priority, 7);

        assert_eq!(records[4].label, "Backup Archive");
        assert_eq!(records[4].tags, vec!["backups", "migrated"]);

        assert_eq!(records[5].label, "imported-1 (2)");
        assert_eq!(
            vault.get_secret(records[5].id).unwrap().expose(),
            "ArrayPass#1"
        );
        assert_eq!(records[6].label, "ArrayObj");
        assert_eq!(
            vault.get_secret(records[6].id).unwrap().expose(),
            "ArrayPass#2"
        );

        assert_eq!(records[7].label, "Doc Bundle");
        assert_eq!(
            vault.get_secret(records[7].id).unwrap().expose(),
            "Item#Pass3"
        );
    }

    #[test]
    fn deduplicates_across_repeated_imports_without_overwriting_existing_labels() {
        let vault = open_memory_vault();

        // Seed an existing entry under label "shared-label".
        let seed_id = vault
            .upsert_password(
                "shared-label",
                &SecretPassword::new("original-secret"),
                &["seed".into()],
                9,
            )
            .unwrap();

        // Import same secret under another label + different secret under colliding "shared-label"
        // + intra-batch duplicate.
        let payload = concat!(
            "label,password,tags,priority\n",
            "renamed-dup,original-secret,newtag,1\n",
            "shared-label,brand-new-secret,fresh,4\n",
            "dup-in-batch,brand-new-secret,dup,2\n",
        );

        let first =
            import_passwords_from_str(&vault, payload, VaultImportFormat::Csv, None).unwrap();
        assert_eq!(first.total_parsed, 3);
        assert_eq!(first.inserted, 1);
        assert_eq!(first.deduplicated, 2);

        // Re-importing the exact same payload must deduplicate every row.
        let second =
            import_passwords_from_str(&vault, payload, VaultImportFormat::Csv, None).unwrap();
        assert_eq!(second.total_parsed, 3);
        assert_eq!(second.inserted, 0);
        assert_eq!(second.deduplicated, 3);

        let records = vault.list_records().unwrap();
        assert_eq!(records.len(), 2);
        // Original entry must remain completely intact (label, tags, priority, secret).
        assert_eq!(records[0].id, seed_id);
        assert_eq!(records[0].label, "shared-label");
        assert_eq!(records[0].tags, vec!["seed"]);
        assert_eq!(records[0].manual_priority, 9);
        assert_eq!(
            vault.get_secret(records[0].id).unwrap().expose(),
            "original-secret"
        );

        // New secret with colliding label must be disambiguated and keep its priority.
        assert_eq!(records[1].label, "shared-label (2)");
        assert_eq!(records[1].tags, vec!["fresh"]);
        assert_eq!(records[1].manual_priority, 4);
        assert_eq!(
            vault.get_secret(records[1].id).unwrap().expose(),
            "brand-new-secret"
        );
    }

    #[test]
    fn enforces_max_entries_limit_before_mutating_vault() {
        let vault = open_memory_vault();

        // Exact boundary check with small limit: 3 succeeds, 4 fails atomically.
        let three = "a\nb\nc\n";
        let ok = import_passwords_from_str_with_limit(
            &vault,
            three,
            VaultImportFormat::PlainTextLines,
            None,
            3,
        )
        .unwrap();
        assert_eq!(ok.inserted, 3);

        let vault2 = open_memory_vault();
        let four = "a\nb\nc\nd\n";
        let err = import_passwords_from_str_with_limit(
            &vault2,
            four,
            VaultImportFormat::PlainTextLines,
            None,
            3,
        )
        .unwrap_err();
        assert!(matches!(err, SealBoxError::LimitExceeded(_)));
        assert!(vault2.list_records().unwrap().is_empty());

        // Real public constant cap (`MAX_IMPORT_ENTRIES + 1`).
        let mut too_many = String::with_capacity((MAX_IMPORT_ENTRIES + 1) * 2);
        for _ in 0..=MAX_IMPORT_ENTRIES {
            too_many.push_str("p\n");
        }
        let err_public =
            import_passwords_from_str(&vault2, &too_many, VaultImportFormat::PlainTextLines, None)
                .unwrap_err();
        assert!(matches!(err_public, SealBoxError::LimitExceeded(_)));
        assert!(vault2.list_records().unwrap().is_empty());
    }

    #[test]
    fn import_from_file_succeeds_and_rejects_symlinks_reparse_and_oversized_files() {
        let sandbox = TestSandbox::new("file_guards");
        let vault = open_memory_vault();

        // 1. Valid JSON file import.
        let valid_json = sandbox.path().join("passwords.json");
        fs::write(&valid_json, r#"["FilePass#1", "FilePass#2"]"#).unwrap();
        let report =
            import_passwords_from_file(&vault, &valid_json, VaultImportFormat::Auto, Some("file"))
                .unwrap();
        assert_eq!(report.detected_format, Some(VaultImportFormat::Json));
        assert_eq!(report.inserted, 2);

        // 2. Oversized file (> MAX_IMPORT_FILE_BYTES) rejected before reading.
        let oversized = sandbox.path().join("bomb.txt");
        let f = fs::File::create(&oversized).unwrap();
        f.set_len(MAX_IMPORT_FILE_BYTES + 1).unwrap();
        drop(f);
        let err_big = import_passwords_from_file(&vault, &oversized, VaultImportFormat::Auto, None)
            .unwrap_err();
        assert!(
            matches!(err_big, SealBoxError::LimitExceeded(_)),
            "expected LimitExceeded for >16 MiB file, got {err_big:?}"
        );

        // 3. Symlink (Unix) or NTFS reparse point / junction (Windows) rejected as UnsafePath.
        let link_path = sandbox.path().join("evil_link.txt");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&valid_json, &link_path).unwrap();
        }
        #[cfg(windows)]
        {
            let target_dir = sandbox.path().join("target_dir");
            fs::create_dir(&target_dir).unwrap();
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success(), "mklink /J failed");
        }

        let err_link =
            import_passwords_from_file(&vault, &link_path, VaultImportFormat::Auto, None);

        #[cfg(windows)]
        let _ = fs::remove_dir(&link_path);
        #[cfg(unix)]
        let _ = fs::remove_file(&link_path);

        assert!(
            matches!(err_link, Err(SealBoxError::UnsafePath(_))),
            "expected UnsafePath for symlink/reparse point, got {err_link:?}"
        );

        // 4. Directory path rejected as UnsafePath; missing path rejected as NotFound.
        let err_dir =
            import_passwords_from_file(&vault, sandbox.path(), VaultImportFormat::Auto, None)
                .unwrap_err();
        assert!(matches!(err_dir, SealBoxError::UnsafePath(_)));

        let missing = sandbox.path().join("does_not_exist.txt");
        let err_missing =
            import_passwords_from_file(&vault, &missing, VaultImportFormat::Auto, None)
                .unwrap_err();
        assert!(matches!(err_missing, SealBoxError::NotFound(_)));

        // 5. Invalid UTF-8 file rejected as Io(InvalidData).
        let bad_utf8 = sandbox.path().join("bad_utf8.txt");
        fs::write(&bad_utf8, [0xFFu8, 0xFE, 0x00, 0x80]).unwrap();
        let err_utf8 =
            import_passwords_from_file(&vault, &bad_utf8, VaultImportFormat::PlainTextLines, None)
                .unwrap_err();
        assert!(matches!(err_utf8, SealBoxError::Io(_)));
    }

    #[test]
    fn report_debug_and_errors_never_leak_plaintext_secrets() {
        let vault = open_memory_vault();
        let secret_token = "ULTRA_SECRET_CANARY_987654321";

        let report = import_passwords_from_str(
            &vault,
            &format!("label,password\ncanary,{secret_token}\n"),
            VaultImportFormat::Csv,
            None,
        )
        .unwrap();

        let debug_out = format!("{report:?}");
        let json_out = serde_json::to_string(&report).unwrap();
        assert!(!debug_out.contains(secret_token));
        assert!(!json_out.contains(secret_token));

        // Malformed JSON containing a secret must never echo that secret in the error message.
        let bad_json = format!(r#"{{"passwords": ["{secret_token}""#);
        let err = import_passwords_from_str(&vault, &bad_json, VaultImportFormat::Json, None)
            .unwrap_err();
        let err_display = format!("{err}");
        let err_debug = format!("{err:?}");
        assert!(!err_display.contains(secret_token));
        assert!(!err_debug.contains(secret_token));
    }
}
