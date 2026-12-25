//! Unified task specification, compression presets, CLI command exporter,
//! and verified batch archive conversion orchestration.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::{
    ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ConflictPolicy, ExtractOptions,
    collect_compress_items, is_multi_volume_archive,
};
use crate::engine::{ArchiveEngine, ArchiveSource};
use crate::password::SecretPassword;
use crate::security::{
    DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES, SecureTempDir, create_exclusive_temp_sibling,
    is_bidi_control, is_safe_path_component, open_regular_file_read_no_follow,
    reject_if_symlink_or_reparse,
};
use crate::{Result, SealBoxError};

const MAX_PRESET_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Unified, serializable task specification shared across desktop UI, Android, and CLI.
///
/// # Security
/// By design, `TaskSpec` never stores plaintext passwords or vault master secrets.
/// Callers must pass credentials out-of-band at runtime or reference an encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskSpec {
    Extract {
        archive: PathBuf,
        output_dir: PathBuf,
        smart: bool,
        threads: u32,
        delete_source_after: bool,
    },
    Compress {
        output: PathBuf,
        inputs: Vec<PathBuf>,
        format: ArchiveFormat,
        method: CompressionMethod,
        level: u32,
        solid: bool,
        encrypt_headers: bool,
        threads: u32,
        volume_size_bytes: Option<u64>,
        high_speed: bool,
        exclude_os_junk: bool,
    },
    Test {
        archive: PathBuf,
        threads: u32,
    },
    BatchConvert {
        inputs: Vec<PathBuf>,
        output_dir: PathBuf,
        target_format: ArchiveFormat,
        target_method: CompressionMethod,
        level: u32,
        solid: bool,
        threads: u32,
        delete_originals: bool,
    },
}

/// Reusable compression profile that can be persisted as JSON and applied to tasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionPreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub format: ArchiveFormat,
    pub method: CompressionMethod,
    pub level: u32,
    pub solid: bool,
    pub encrypt_headers: bool,
    pub high_speed: bool,
    pub exclude_os_junk: bool,
    pub volume_size_bytes: Option<u64>,
}

impl CompressionPreset {
    /// Converts this preset into engine-ready [`CompressOptions`] without any password set.
    pub fn to_compress_options(&self, threads: u32) -> CompressOptions {
        CompressOptions {
            format: self.format.clone(),
            method: self.method.clone(),
            level: Some(self.level),
            threads,
            password: None,
            encrypt_headers: self.encrypt_headers,
            solid: self.solid,
            volume_size_bytes: self.volume_size_bytes,
            ..CompressOptions::default()
        }
    }

    /// Builds a [`TaskSpec::Compress`] from this preset for the given output and inputs.
    pub fn to_task_spec(&self, output: PathBuf, inputs: Vec<PathBuf>, threads: u32) -> TaskSpec {
        TaskSpec::Compress {
            output,
            inputs,
            format: self.format.clone(),
            method: self.method.clone(),
            level: self.level,
            solid: self.solid,
            encrypt_headers: self.encrypt_headers,
            threads,
            volume_size_bytes: self.volume_size_bytes,
            high_speed: self.high_speed,
            exclude_os_junk: self.exclude_os_junk,
        }
    }
}

/// Collection of compression presets with JSON file persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetStore {
    pub presets: Vec<CompressionPreset>,
}

impl Default for PresetStore {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl PresetStore {
    /// Creates a store from an explicit list of presets.
    pub fn new(presets: Vec<CompressionPreset>) -> Self {
        Self { presets }
    }

    /// Creates a store pre-populated with SealBox's built-in compression presets.
    pub fn with_builtins() -> Self {
        Self {
            presets: Self::builtin_presets(),
        }
    }

    /// Returns the built-in compression presets shipped with SealBox.
    pub fn builtin_presets() -> Vec<CompressionPreset> {
        vec![
            CompressionPreset {
                id: "balanced-7z".to_string(),
                name: "Balanced 7z".to_string(),
                description: "Balanced compression ratio and speed using 7z LZMA2 (level 5)."
                    .to_string(),
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: 5,
                solid: true,
                encrypt_headers: true,
                high_speed: false,
                exclude_os_junk: true,
                volume_size_bytes: None,
            },
            CompressionPreset {
                id: "ultra-7z-lzma2".to_string(),
                name: "Ultra 7z (LZMA2)".to_string(),
                description: "Maximum compression ratio with solid 7z LZMA2 (level 9).".to_string(),
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: 9,
                solid: true,
                encrypt_headers: true,
                high_speed: false,
                exclude_os_junk: true,
                volume_size_bytes: None,
            },
            CompressionPreset {
                id: "fast-zstd".to_string(),
                name: "Fast Zstd".to_string(),
                description: "High-speed multi-threaded 7z archive using Zstd compression."
                    .to_string(),
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: 3,
                solid: true,
                encrypt_headers: false,
                high_speed: true,
                exclude_os_junk: true,
                volume_size_bytes: None,
            },
            CompressionPreset {
                id: "universal-zip".to_string(),
                name: "Universal ZIP".to_string(),
                description: "Broadly compatible ZIP archive using Deflate compression."
                    .to_string(),
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: 6,
                solid: false,
                encrypt_headers: false,
                high_speed: false,
                exclude_os_junk: true,
                volume_size_bytes: None,
            },
            CompressionPreset {
                id: "store-only".to_string(),
                name: "Store Only (Fastest)".to_string(),
                description: "Zero-compression packaging for already compressed media or instant bundling."
                    .to_string(),
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Store,
                level: 0,
                solid: false,
                encrypt_headers: false,
                high_speed: true,
                exclude_os_junk: false,
                volume_size_bytes: None,
            },
        ]
    }

    /// Loads presets from a JSON file.
    ///
    /// Accepts either a serialized `PresetStore` object (`{"presets": [...]}`) or a bare JSON
    /// array of [`CompressionPreset`] objects.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum PresetFilePayload {
            Store(PresetStore),
            List(Vec<CompressionPreset>),
        }

        let file = open_regular_file_read_no_follow(path.as_ref())?;
        let mut raw_bytes = Vec::new();
        file.take(MAX_PRESET_FILE_BYTES + 1)
            .read_to_end(&mut raw_bytes)?;
        if raw_bytes.len() as u64 > MAX_PRESET_FILE_BYTES {
            return Err(SealBoxError::LimitExceeded(format!(
                "preset file exceeds maximum allowed size ({MAX_PRESET_FILE_BYTES} bytes)"
            )));
        }
        let raw = String::from_utf8(raw_bytes).map_err(|e| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("preset file is not valid UTF-8: {e}"),
            ))
        })?;
        let parsed: PresetFilePayload = serde_json::from_str(&raw).map_err(|e| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("invalid preset JSON: {e}"),
            ))
        })?;

        Ok(match parsed {
            PresetFilePayload::Store(store) => store,
            PresetFilePayload::List(presets) => Self { presets },
        })
    }

    /// Saves this preset store to a JSON file atomically via an exclusive CSPRNG-named sibling
    /// temporary file + `sync_all()` + rename, rejecting symlink/reparse targets.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        reject_if_symlink_or_reparse(path)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| {
            SealBoxError::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("failed to serialize presets: {e}"),
            ))
        })?;

        let (tmp_path, mut tmp_file) = create_exclusive_temp_sibling(path, "preset", false)?;
        let write_res = (|| -> std::io::Result<()> {
            tmp_file.write_all(json.as_bytes())?;
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SealBoxError::Io(err));
        }

        if let Err(err) = reject_if_symlink_or_reparse(path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SealBoxError::Io(err));
        }
        Ok(())
    }

    /// Returns all presets in this store.
    pub fn presets(&self) -> &[CompressionPreset] {
        &self.presets
    }

    /// Looks up a preset by its stable `id`.
    pub fn find(&self, id: &str) -> Option<&CompressionPreset> {
        self.presets.iter().find(|p| p.id == id)
    }

    /// Inserts a preset or replaces an existing preset with the same `id`.
    pub fn upsert(&mut self, preset: CompressionPreset) {
        if let Some(existing) = self.presets.iter_mut().find(|p| p.id == preset.id) {
            *existing = preset;
        } else {
            self.presets.push(preset);
        }
    }

    /// Removes a preset by `id`, returning `true` if one was removed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.presets.len();
        self.presets.retain(|p| p.id != id);
        self.presets.len() != before
    }
}

/// Target shell syntax for CLI script export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellDialect {
    PowerShell,
    PosixSh,
}

/// Non-secret authentication hint for exported CLI commands.
///
/// Intentionally cannot hold plaintext passwords.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CliAuthHint {
    /// Emit no extra auth flags unless implied by the task specification (e.g. `encrypt_headers`).
    #[default]
    None,
    /// Reference an encrypted `.sbvault` file via `--vault <path>`.
    Vault(PathBuf),
    /// Reference a keyfile, optionally in combination with a password placeholder.
    Keyfile { path: PathBuf, with_password: bool },
    /// Emit a non-secret placeholder flag (`--vault '<VAULT_PATH>'` or `--password '<PASSWORD>'`).
    Placeholder,
}

/// Safely escapes a single CLI argument for the given [`ShellDialect`].
///
/// Control characters (including `\r`, `\n`, and NUL `\0`), Unicode line/paragraph separators,
/// and Unicode Bidi control characters are stripped first so copied one-liners can never inject a
/// second shell command or spoof terminal display.
///
/// - In `PosixSh`, strings containing whitespace, shell metacharacters, or sanitized characters
///   are wrapped in single quotes (`'...'`), escaping embedded single quotes as `'\''`. This
///   neutralizes `$`, backticks, double quotes, globbing, and redirections.
/// - In `PowerShell`, strings containing whitespace, shell metacharacters, or sanitized characters
///   are wrapped in single quotes (`'...'`), doubling embedded single quotes (`''`) as well as
///   Unicode curly single quotes recognized by PowerShell as string delimiters. Inside PowerShell
///   single quotes, `$`, backticks, and double quotes are treated literally.
pub fn escape_shell_arg(arg: &str, dialect: ShellDialect) -> String {
    match dialect {
        ShellDialect::PosixSh => escape_posix_arg(arg),
        ShellDialect::PowerShell => escape_powershell_arg(arg),
    }
}

fn is_forbidden_shell_char(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') || is_bidi_control(ch)
}

fn sanitize_shell_text(arg: &str) -> (String, bool) {
    if !arg.chars().any(is_forbidden_shell_char) {
        return (arg.to_string(), false);
    }
    let cleaned: String = arg
        .chars()
        .filter(|&ch| !is_forbidden_shell_char(ch))
        .collect();
    (cleaned, true)
}

fn quote_posix_literal(cleaned: &str) -> String {
    let mut out = String::with_capacity(cleaned.len() + 2);
    out.push('\'');
    for ch in cleaned.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn escape_posix_arg(arg: &str) -> String {
    let (cleaned, sanitized) = sanitize_shell_text(arg);
    if !sanitized
        && !cleaned.is_empty()
        && cleaned.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'-' | b'.' | b'/' | b':' | b'+' | b'=' | b',' | b'@'
                )
        })
    {
        return cleaned;
    }

    quote_posix_literal(&cleaned)
}

fn escape_powershell_arg(arg: &str) -> String {
    let (cleaned, sanitized) = sanitize_shell_text(arg);
    if !sanitized
        && !cleaned.is_empty()
        && cleaned.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'\\')
        })
    {
        return cleaned;
    }

    quote_powershell_literal_sanitized(&cleaned)
}

/// Always wraps `arg` in PowerShell single quotes (`'...'`) for expression contexts
/// (assignments, arrays, string concatenation), stripping control/newline/NUL characters
/// and doubling single-quote delimiters.
fn quote_powershell_literal(arg: &str) -> String {
    let (cleaned, _) = sanitize_shell_text(arg);
    quote_powershell_literal_sanitized(&cleaned)
}

fn quote_powershell_literal_sanitized(cleaned: &str) -> String {
    let mut out = String::with_capacity(cleaned.len() + 2);
    out.push('\'');
    for ch in cleaned.chars() {
        // PowerShell treats ASCII `'` and Unicode curly single quotes as single-quote delimiters.
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Sanitizes control/newline/NUL/bidi characters and prefixes bare relative paths starting
/// with `-` with `./` to block leading-`-` option injection.
fn normalize_cli_path(path: &Path) -> (String, bool) {
    let raw = path.to_string_lossy();
    let (mut cleaned, sanitized) = sanitize_shell_text(&raw);
    if !path.is_absolute() && cleaned.starts_with('-') {
        cleaned.insert_str(0, "./");
    }
    (cleaned, sanitized)
}

fn escape_path(path: &Path, dialect: ShellDialect) -> String {
    let (normalized, sanitized) = normalize_cli_path(path);
    if sanitized {
        match dialect {
            ShellDialect::PosixSh => quote_posix_literal(&normalized),
            ShellDialect::PowerShell => quote_powershell_literal_sanitized(&normalized),
        }
    } else {
        escape_shell_arg(&normalized, dialect)
    }
}

fn is_safe_format_extension(ext: &str) -> bool {
    !ext.is_empty()
        && ext.len() <= 16
        && !ext.starts_with('.')
        && !ext.ends_with('.')
        && !ext.starts_with('-')
        && !ext.contains("..")
        && ext
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && is_safe_path_component(ext)
}

/// Returns the canonical filename extension (without leading dot) for an [`ArchiveFormat`].
pub fn format_extension(format: &ArchiveFormat) -> &str {
    match format {
        ArchiveFormat::SevenZip => "7z",
        ArchiveFormat::Zip => "zip",
        ArchiveFormat::Rar | ArchiveFormat::Rar5 => "rar",
        ArchiveFormat::Tar => "tar",
        ArchiveFormat::Gzip => "gz",
        ArchiveFormat::Bzip2 => "bz2",
        ArchiveFormat::Xz => "xz",
        ArchiveFormat::Zstd => "zst",
        ArchiveFormat::Brotli => "br",
        ArchiveFormat::Lz4 => "lz4",
        ArchiveFormat::Lz5 => "lz5",
        ArchiveFormat::Lizard => "liz",
        ArchiveFormat::Iso => "iso",
        ArchiveFormat::Cab => "cab",
        ArchiveFormat::Other(s) if is_safe_format_extension(s) => s.as_str(),
        ArchiveFormat::Other(_) | ArchiveFormat::Unknown => "7z",
    }
}

fn format_cli_name(format: &ArchiveFormat) -> &str {
    format.to_7z_name().unwrap_or_else(|| format_extension(format))
}

fn method_cli_name(method: &CompressionMethod) -> &str {
    match method {
        CompressionMethod::Default => "default",
        CompressionMethod::Store => "store",
        CompressionMethod::Lzma2 => "lzma2",
        CompressionMethod::FastLzma2 => "flzma2",
        CompressionMethod::Deflate => "deflate",
        CompressionMethod::Zstd => "zstd",
        CompressionMethod::Brotli => "brotli",
        CompressionMethod::Lz4 => "lz4",
        CompressionMethod::Lz5 => "lz5",
        CompressionMethod::Lizard => "lizard",
        CompressionMethod::Custom(s) if !s.is_empty() => s.as_str(),
        CompressionMethod::Custom(_) => "default",
    }
}

/// Generates a copy-pasteable, safely shell-escaped `sealbox` CLI command or script for `spec`.
///
/// Never embeds plaintext passwords. When encryption/password usage is indicated (such as
/// `encrypt_headers: true` on [`TaskSpec::Compress`]), emits a safe non-secret placeholder flag.
pub fn export_cli_command(spec: &TaskSpec, dialect: ShellDialect) -> String {
    export_cli_command_with_auth(spec, dialect, &CliAuthHint::None)
}

/// Variant of [`export_cli_command`] allowing the caller to include a `--vault <PATH>` (for
/// read/verify commands) or `--password '<PASSWORD>'` placeholder (for `compress`) without ever
/// accepting plaintext secrets.
pub fn export_cli_command_with_auth(
    spec: &TaskSpec,
    dialect: ShellDialect,
    auth: &CliAuthHint,
) -> String {
    match spec {
        TaskSpec::Extract {
            archive,
            output_dir,
            smart,
            threads,
            delete_source_after,
        } => {
            let mut parts = vec![
                "sealbox".to_string(),
                "extract".to_string(),
                escape_path(archive, dialect),
                "--output".to_string(),
                escape_path(output_dir, dialect),
            ];
            if *smart {
                parts.push("--smart".to_string());
            }
            if *threads > 0 {
                parts.push("--threads".to_string());
                parts.push(threads.to_string());
            }
            if *delete_source_after {
                parts.push("--delete-source".to_string());
            }
            append_read_auth_flags(&mut parts, auth, dialect);
            parts.join(" ")
        }
        TaskSpec::Compress {
            output,
            inputs,
            format,
            method,
            level,
            solid,
            encrypt_headers,
            threads,
            volume_size_bytes,
            high_speed,
            exclude_os_junk,
        } => {
            let mut parts = vec![
                "sealbox".to_string(),
                "compress".to_string(),
                escape_path(output, dialect),
            ];
            for input in inputs {
                parts.push(escape_path(input, dialect));
            }
            parts.push("--format".to_string());
            parts.push(escape_shell_arg(format_cli_name(format), dialect));
            parts.push("--method".to_string());
            parts.push(escape_shell_arg(method_cli_name(method), dialect));
            parts.push("--level".to_string());
            parts.push(level.to_string());
            parts.push("--solid".to_string());
            parts.push(bool_str(*solid).to_string());
            parts.push("--encrypt-headers".to_string());
            parts.push(bool_str(*encrypt_headers).to_string());
            if *threads > 0 {
                parts.push("--threads".to_string());
                parts.push(threads.to_string());
            }
            if let Some(volume_bytes) = (*volume_size_bytes).filter(|&v| v > 0) {
                parts.push("--volume-size".to_string());
                parts.push(volume_bytes.to_string());
            }
            if *high_speed {
                parts.push("--high-speed".to_string());
            }
            if *exclude_os_junk {
                parts.push("--exclude-os-junk".to_string());
            } else {
                // The CLI defaults to filtering even when no preset is given.
                parts.push("--exclude-junk".to_string());
                parts.push("false".to_string());
            }
            // A keyfile can encrypt headers on its own. Adding a password would
            // change the derived key. Vaults only apply to read-side operations.
            if let CliAuthHint::Keyfile { path, with_password } = auth {
                append_keyfile_flags(&mut parts, path, *with_password, dialect);
            } else if *encrypt_headers || !matches!(auth, CliAuthHint::None) {
                parts.push("--password".to_string());
                parts.push(escape_shell_arg("<PASSWORD>", dialect));
            }
            parts.join(" ")
        }
        TaskSpec::Test { archive, threads } => {
            let mut parts = vec![
                "sealbox".to_string(),
                "test".to_string(),
                escape_path(archive, dialect),
            ];
            if *threads > 0 {
                parts.push("--threads".to_string());
                parts.push(threads.to_string());
            }
            append_read_auth_flags(&mut parts, auth, dialect);
            parts.join(" ")
        }
        TaskSpec::BatchConvert {
            inputs,
            output_dir,
            target_format,
            target_method,
            level,
            solid,
            threads,
            delete_originals,
        } => export_batch_convert_script(
            inputs,
            output_dir,
            target_format,
            target_method,
            *level,
            *solid,
            *threads,
            *delete_originals,
            dialect,
            auth,
        ),
    }
}

fn append_keyfile_flags(
    parts: &mut Vec<String>,
    path: &Path,
    with_password: bool,
    dialect: ShellDialect,
) {
    parts.push("--keyfile".to_string());
    parts.push(escape_path(path, dialect));
    if with_password {
        parts.push("--password".to_string());
        parts.push(escape_shell_arg("<PASSWORD>", dialect));
    }
}

fn append_read_auth_flags(parts: &mut Vec<String>, auth: &CliAuthHint, dialect: ShellDialect) {
    match auth {
        CliAuthHint::None => {}
        CliAuthHint::Keyfile { path, with_password } => {
            append_keyfile_flags(parts, path, *with_password, dialect);
        }
        CliAuthHint::Vault(vault_path) => {
            parts.push("--vault".to_string());
            parts.push(escape_path(vault_path, dialect));
        }
        CliAuthHint::Placeholder => {
            parts.push("--vault".to_string());
            parts.push(escape_shell_arg("<VAULT_PATH>", dialect));
        }
    }
}

fn bool_str(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

#[allow(clippy::too_many_arguments)]
fn export_batch_convert_script(
    inputs: &[PathBuf],
    output_dir: &Path,
    target_format: &ArchiveFormat,
    target_method: &CompressionMethod,
    level: u32,
    solid: bool,
    threads: u32,
    delete_originals: bool,
    dialect: ShellDialect,
    auth: &CliAuthHint,
) -> String {
    if inputs.is_empty() {
        return "# No input archives specified for batch conversion.".to_string();
    }

    let fmt_arg = escape_shell_arg(format_cli_name(target_format), dialect);
    let method_arg = escape_shell_arg(method_cli_name(target_method), dialect);
    let ext = format_extension(target_format);
    let threads_flag = if threads > 0 {
        format!(" --threads {threads}")
    } else {
        String::new()
    };

    let mut auth_parts = Vec::new();
    append_read_auth_flags(&mut auth_parts, auth, dialect);
    let auth_suffix = if auth_parts.is_empty() {
        String::new()
    } else {
        format!(" {}", auth_parts.join(" "))
    };

    match dialect {
        ShellDialect::PowerShell => {
            let (safe_out_dir, _) = normalize_cli_path(output_dir);
            let mut lines = vec![
                "$ErrorActionPreference = 'Stop'".to_string(),
                format!(
                    "$outDir = {}",
                    quote_powershell_literal_sanitized(&safe_out_dir)
                ),
                "New-Item -ItemType Directory -Force -Path $outDir | Out-Null".to_string(),
                "$inputs = @(".to_string(),
            ];
            for (idx, input) in inputs.iter().enumerate() {
                let comma = if idx + 1 < inputs.len() { "," } else { "" };
                let (safe_input, _) = normalize_cli_path(input);
                lines.push(format!(
                    "    {}{comma}",
                    quote_powershell_literal_sanitized(&safe_input)
                ));
            }
            lines.push(")".to_string());
            lines.push("foreach ($src in $inputs) {".to_string());
            lines.push(
                "    $stem = [System.IO.Path]::GetFileNameWithoutExtension($src)".to_string(),
            );
            lines.push(
                "    if ([string]::IsNullOrEmpty($stem)) { $stem = [System.IO.Path]::GetFileName($src) }"
                    .to_string(),
            );
            lines.push(
                "    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sealbox-tmp-' + [System.Guid]::NewGuid().ToString('N'))"
                    .to_string(),
            );
            lines.push(
                "    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null".to_string(),
            );
            lines.push(format!(
                "    $dst = Join-Path $outDir ($stem + {})",
                quote_powershell_literal(&format!(".{ext}"))
            ));
            lines.push("    try {".to_string());
            lines.push(format!(
                "        sealbox extract $src --output $tmpDir{threads_flag}{auth_suffix}"
            ));
            lines.push(
                "        if ($LASTEXITCODE -ne 0) { throw \"sealbox extract failed ($LASTEXITCODE)\" }"
                    .to_string(),
            );
            lines.push(
                "        $items = @(Get-ChildItem -LiteralPath $tmpDir -Force | ForEach-Object { $_.FullName })"
                    .to_string(),
            );
            lines.push(
                "        if ($items.Count -eq 0) { throw \"sealbox extract produced no entries for $src\" }"
                    .to_string(),
            );
            lines.push(format!(
                "        sealbox compress $dst @items --format {fmt_arg} --method {method_arg} --level {level} --solid {}{threads_flag}",
                bool_str(solid)
            ));
            lines.push(
                "        if ($LASTEXITCODE -ne 0) { throw \"sealbox compress failed ($LASTEXITCODE)\" }"
                    .to_string(),
            );
            lines.push(format!("        sealbox test $dst{threads_flag}"));
            lines.push(
                "        if ($LASTEXITCODE -ne 0) { throw \"sealbox test failed ($LASTEXITCODE)\" }"
                    .to_string(),
            );
            if delete_originals {
                lines.push("        Remove-Item -LiteralPath $src -Force".to_string());
            }
            lines.push("    } finally {".to_string());
            lines.push(
                "        if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force }"
                    .to_string(),
            );
            lines.push("    }".to_string());
            lines.push("}".to_string());
            lines.join("\n")
        }
        ShellDialect::PosixSh => {
            let mut lines = vec![
                "#!/usr/bin/env sh".to_string(),
                "set -eu".to_string(),
                format!("out_dir={}", escape_path(output_dir, dialect)),
                "mkdir -p -- \"$out_dir\"".to_string(),
                "for src in \\".to_string(),
            ];
            for (idx, input) in inputs.iter().enumerate() {
                let cont = if idx + 1 < inputs.len() { " \\" } else { "" };
                lines.push(format!("    {}{cont}", escape_path(input, dialect)));
            }
            lines.push("do".to_string());
            lines.push("    base=\"$(basename -- \"$src\")\"".to_string());
            lines.push("    stem=\"${base%.*}\"".to_string());
            lines.push("    [ -n \"$stem\" ] || stem=\"$base\"".to_string());
            lines.push("    tmp_base=\"${TMPDIR:-/tmp}\"".to_string());
            lines.push(
                "    tmp_dir=\"$(mktemp -d \"${tmp_base%/}/sealbox-tmp.XXXXXX\")\"".to_string(),
            );
            lines.push(format!(
                "    dst=\"${{out_dir}}/${{stem}}.\"{}",
                escape_shell_arg(ext, dialect)
            ));
            lines.push("    trap 'rm -rf -- \"$tmp_dir\"' EXIT INT TERM".to_string());
            lines.push(format!(
                "    sealbox extract \"$src\" --output \"$tmp_dir\"{threads_flag}{auth_suffix}"
            ));
            lines.push("    set --".to_string());
            lines.push(
                "    for item in \"$tmp_dir\"/* \"$tmp_dir\"/.[!.]* \"$tmp_dir\"/..?*; do"
                    .to_string(),
            );
            lines.push("        if [ -e \"$item\" ] || [ -L \"$item\" ]; then".to_string());
            lines.push("            if [ \"$#\" -eq 0 ]; then".to_string());
            lines.push("                set -- \"$item\"".to_string());
            lines.push("            else".to_string());
            lines.push("                set -- \"$@\" \"$item\"".to_string());
            lines.push("            fi".to_string());
            lines.push("        fi".to_string());
            lines.push("    done".to_string());
            lines.push("    if [ \"$#\" -eq 0 ]; then".to_string());
            lines.push(
                "        printf 'No extracted entries found for %s\\n' \"$src\" >&2".to_string(),
            );
            lines.push("        exit 1".to_string());
            lines.push("    fi".to_string());
            lines.push(format!(
                "    sealbox compress \"$dst\" \"$@\" --format {fmt_arg} --method {method_arg} --level {level} --solid {}{threads_flag}",
                bool_str(solid)
            ));
            lines.push(format!("    sealbox test \"$dst\"{threads_flag}"));
            if delete_originals {
                lines.push("    rm -f -- \"$src\"".to_string());
            }
            lines.push("    rm -rf -- \"$tmp_dir\"".to_string());
            lines.push("    trap - EXIT INT TERM".to_string());
            lines.push("done".to_string());
            lines.join("\n")
        }
    }
}

/// Per-archive outcome inside a [`BatchConvertReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchConvertItemReport {
    pub source: PathBuf,
    pub output: Option<PathBuf>,
    pub verified: bool,
    pub deleted_original: bool,
    pub error: Option<String>,
}

/// Aggregated result of [`batch_convert_archives`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchConvertReport {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub cancelled: bool,
    pub deleted_originals: usize,
    pub items: Vec<BatchConvertItemReport>,
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Returns `true` if `path` exists as ANY filesystem entry — including a dangling symlink —
/// avoiding the `Path::exists()` symlink-following pitfall.
fn path_exists_or_symlink(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)
}

fn split_volume_path(base_path: &Path, idx: u32) -> PathBuf {
    let mut vol_os = base_path.as_os_str().to_os_string();
    vol_os.push(format!(".{idx:03}"));
    PathBuf::from(vol_os)
}

fn output_conflicts(candidate: &Path, is_split: bool) -> bool {
    path_exists_or_symlink(candidate)
        || (is_split && path_exists_or_symlink(&split_volume_path(candidate, 1)))
}

fn allocate_final_output_path(
    input: &Path,
    output_dir: &Path,
    target_format: &ArchiveFormat,
    delete_originals: bool,
    is_split: bool,
) -> Result<(PathBuf, bool)> {
    if let ArchiveFormat::Other(raw_ext) = target_format {
        if !is_safe_format_extension(raw_ext) {
            return Err(SealBoxError::UnsafePath(format!(
                "unsafe target archive format extension: {raw_ext}"
            )));
        }
    }

    let ext = format_extension(target_format);
    let raw_stem = input
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "archive".to_string());
    let default_name = format!("{raw_stem}.{ext}");
    let stem = if is_safe_path_component(&default_name) {
        raw_stem
    } else {
        "archive".to_string()
    };
    let default_path = output_dir.join(format!("{stem}.{ext}"));

    let same_as_input = paths_refer_to_same_file(input, &default_path);
    if same_as_input && delete_originals && !is_multi_volume_archive(input) {
        reject_if_symlink_or_reparse(&default_path)?;
        if is_split {
            let first_vol = split_volume_path(&default_path, 1);
            reject_if_symlink_or_reparse(&first_vol)?;
            if !path_exists_or_symlink(&first_vol) {
                // Split output creates `<default_path>.001..N` rather than overwriting `input`,
                // so `replace_in_place` stays `false` and `input` is only deleted after commit.
                return Ok((default_path, false));
            }
        } else {
            return Ok((default_path, true));
        }
    }

    if !output_conflicts(&default_path, is_split) {
        return Ok((default_path, false));
    }

    // Avoid clobbering any existing file, split volume, or dangling symlink (including keeping
    // the original untouched when `same_as_input && !delete_originals`, or when two inputs share
    // the same stem).
    for n in 1u64.. {
        let candidate = output_dir.join(format!("{stem}_{n}.{ext}"));
        if !output_conflicts(&candidate, is_split) {
            return Ok((candidate, false));
        }
    }

    unreachable!("u64 counter exhausted")
}

fn cleanup_split_volumes(base_path: &Path) {
    let _ = fs::remove_file(base_path);
    for idx in 1u32..=999_999 {
        let vol_path = split_volume_path(base_path, idx);
        if fs::remove_file(&vol_path).is_err() && idx > 1 {
            break;
        }
    }
}

fn collect_staged_split_volumes(staged_base: &Path) -> Vec<u32> {
    let mut indices = Vec::new();
    for idx in 1u32..=999_999 {
        let vol_path = split_volume_path(staged_base, idx);
        if path_exists_or_symlink(&vol_path) {
            indices.push(idx);
        } else {
            break;
        }
    }
    indices
}

fn collect_temp_dir_children(temp_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut children: Vec<PathBuf> = fs::read_dir(temp_dir)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    children.sort();
    Ok(children)
}

/// Converts a batch of archives to the format/settings specified by `target_opts`.
///
/// For each input archive:
/// 1. Extracts into a unique [`SecureTempDir`] staged in the OS temp directory (avoiding
///    cloud-sync folder revival inside `output_dir`, enforcing Unix `0o700`, handling read-only
///    extracted entries cleanly, and capping output at [`DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES`]).
/// 2. Re-collects extracted top-level entries cleanly (preserving archive hierarchy without the
///    temp directory wrapper).
/// 3. Compresses into the target archive in `output_dir`.
/// 4. Verifies output integrity via [`ArchiveEngine::test_archive`].
/// 5. Always shreds and removes the temporary directory (even on failure or cancellation).
/// 6. Deletes the original archive **only** when `delete_originals && verified_ok`.
///
/// `on_progress` is invoked with `(current_1_based, total, current_input_path)` before each item.
#[allow(clippy::too_many_arguments)]
pub fn batch_convert_archives(
    engine: &dyn ArchiveEngine,
    inputs: &[PathBuf],
    output_dir: &Path,
    source_password: Option<&str>,
    target_opts: &CompressOptions,
    delete_originals: bool,
    cancel: &CancelToken,
    on_progress: &(dyn Fn(usize, usize, &Path) + Send + Sync),
) -> Result<BatchConvertReport> {
    fs::create_dir_all(output_dir)?;

    let total = inputs.len();
    let mut report = BatchConvertReport {
        total,
        ..BatchConvertReport::default()
    };

    for (idx, input) in inputs.iter().enumerate() {
        if cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }

        on_progress(idx + 1, total, input.as_path());

        let outcome = convert_single_archive(
            engine,
            input,
            output_dir,
            source_password,
            target_opts,
            delete_originals,
            cancel,
        );

        match outcome {
            SingleConvertOutcome::Cancelled => {
                report.cancelled = true;
                break;
            }
            SingleConvertOutcome::Finished(item) => {
                if item.deleted_original {
                    report.deleted_originals += 1;
                }
                if item.error.is_none() && item.verified {
                    report.succeeded += 1;
                } else {
                    report.failed += 1;
                }
                report.items.push(item);
            }
        }
    }

    Ok(report)
}

enum SingleConvertOutcome {
    Cancelled,
    Finished(BatchConvertItemReport),
}

fn convert_single_archive(
    engine: &dyn ArchiveEngine,
    input: &Path,
    output_dir: &Path,
    source_password: Option<&str>,
    target_opts: &CompressOptions,
    delete_originals: bool,
    cancel: &CancelToken,
) -> SingleConvertOutcome {
    let fail = |err: SealBoxError, output: Option<PathBuf>, verified: bool| {
        if matches!(err, SealBoxError::Cancelled) || cancel.is_cancelled() {
            SingleConvertOutcome::Cancelled
        } else {
            SingleConvertOutcome::Finished(BatchConvertItemReport {
                source: input.to_path_buf(),
                output,
                verified,
                deleted_original: false,
                error: Some(err.to_string()),
            })
        }
    };

    if !input.exists() {
        return fail(
            SealBoxError::NotFound(input.display().to_string()),
            None,
            false,
        );
    }

    let temp_guard = match SecureTempDir::with_prefix("convert") {
        Ok(guard) => guard,
        Err(err) => return fail(err, None, false),
    };

    let source = ArchiveSource::Path(input.to_string_lossy().into_owned());
    let extract_opts = ExtractOptions {
        output_dir: temp_guard.path().to_string_lossy().into_owned(),
        selected_indices: Vec::new(),
        conflict_policy: ConflictPolicy::Overwrite,
        preserve_paths: true,
        threads: target_opts.threads,
        max_total_uncompressed_bytes: Some(DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES),
        filter_junk: false,
    };

    if let Err(err) = engine.extract(&source, source_password, &extract_opts, cancel, &|_| {}) {
        return fail(err, None, false);
    }

    if cancel.is_cancelled() {
        return SingleConvertOutcome::Cancelled;
    }

    let extracted_children = match collect_temp_dir_children(temp_guard.path()) {
        Ok(children) => children,
        Err(err) => return fail(err, None, false),
    };

    let items = match collect_compress_items(&extracted_children) {
        Ok(items) => items,
        Err(err) => return fail(err, None, false),
    };

    let is_split = target_opts.volume_size_bytes.is_some_and(|v| v > 0);
    let (final_output, replace_in_place) = match allocate_final_output_path(
        input,
        output_dir,
        &target_opts.format,
        delete_originals,
        is_split,
    ) {
        Ok(allocated) => allocated,
        Err(err) => return fail(err, None, false),
    };

    // Always stage into a unique sibling temporary path (for both single-volume and split-volume
    // conversions) so failed/cancelled compression or verification NEVER deletes or corrupts the
    // original input archive.
    let compress_target = match create_exclusive_temp_sibling(&final_output, "convert", false) {
        Ok((staged_path, staged_file)) => {
            drop(staged_file);
            staged_path
        }
        Err(err) => return fail(err, None, false),
    };

    let cleanup_output = |target: &Path| {
        if is_split {
            cleanup_split_volumes(target);
        } else {
            let _ = fs::remove_file(target);
        }
    };

    if let Err(err) = engine.compress(&compress_target, &items, target_opts, cancel, &|_| {}) {
        cleanup_output(&compress_target);
        return fail(err, None, false);
    }

    if cancel.is_cancelled() {
        cleanup_output(&compress_target);
        return SingleConvertOutcome::Cancelled;
    }

    // Verify full integrity of the newly created archive before committing or touching the original.
    let staged_split_indices = if is_split {
        collect_staged_split_volumes(&compress_target)
    } else {
        Vec::new()
    };
    let verify_path = if !staged_split_indices.is_empty() {
        split_volume_path(&compress_target, staged_split_indices[0])
    } else {
        compress_target.clone()
    };
    let target_source = ArchiveSource::Path(verify_path.to_string_lossy().into_owned());
    let verified_ok = match engine.test_archive(
        &target_source,
        target_opts.password.as_ref().map(SecretPassword::expose),
        target_opts.threads,
        cancel,
        &|_| {},
    ) {
        Ok(()) => true,
        Err(err) => {
            cleanup_output(&compress_target);
            return fail(err, None, false);
        }
    };

    // Always clean up temp directory before finalizing / deleting original.
    drop(temp_guard);

    if cancel.is_cancelled() {
        cleanup_output(&compress_target);
        return SingleConvertOutcome::Cancelled;
    }

    // Atomically commit staged output(s) into `final_output` (or `<final_output>.001..N`) after
    // verifying target safety so neither existing files nor symlinks/reparse points are clobbered.
    let replaced_input_in_place = if !staged_split_indices.is_empty() {
        let _ = fs::remove_file(&compress_target);
        for &idx in &staged_split_indices {
            let dest_vol = split_volume_path(&final_output, idx);
            if let Err(err) = reject_if_symlink_or_reparse(&dest_vol) {
                cleanup_output(&compress_target);
                return fail(err, None, false);
            }
            if path_exists_or_symlink(&dest_vol) {
                cleanup_output(&compress_target);
                return fail(
                    SealBoxError::Io(std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "destination split volume already exists: {}",
                            dest_vol.display()
                        ),
                    )),
                    None,
                    false,
                );
            }
        }
        let mut committed: Vec<PathBuf> = Vec::with_capacity(staged_split_indices.len());
        for &idx in &staged_split_indices {
            let src_vol = split_volume_path(&compress_target, idx);
            let dest_vol = split_volume_path(&final_output, idx);
            if let Err(err) = fs::rename(&src_vol, &dest_vol) {
                for done in committed {
                    let _ = fs::remove_file(done);
                }
                cleanup_output(&compress_target);
                return fail(SealBoxError::Io(err), None, false);
            }
            committed.push(dest_vol);
        }
        false
    } else {
        if let Err(err) = reject_if_symlink_or_reparse(&final_output) {
            cleanup_output(&compress_target);
            return fail(err, None, false);
        }
        let allow_overwrite_input =
            replace_in_place || (is_split && delete_originals && paths_refer_to_same_file(input, &final_output));
        if !allow_overwrite_input && path_exists_or_symlink(&final_output) {
            cleanup_output(&compress_target);
            return fail(
                SealBoxError::Io(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "destination output path appeared concurrently: {}",
                        final_output.display()
                    ),
                )),
                None,
                false,
            );
        }
        if let Err(err) = fs::rename(&compress_target, &final_output) {
            cleanup_output(&compress_target);
            return fail(SealBoxError::Io(err), None, false);
        }
        allow_overwrite_input
    };

    let mut deleted_original = false;
    if delete_originals && verified_ok {
        if replaced_input_in_place {
            deleted_original = true;
        } else if is_multi_volume_archive(input) {
            return SingleConvertOutcome::Finished(BatchConvertItemReport {
                source: input.to_path_buf(),
                output: Some(final_output),
                verified: true,
                deleted_original: false,
                error: Some(format!(
                    "converted and verified, but refused to delete multi-volume source '{}' to avoid orphaning sibling volumes",
                    input.display()
                )),
            });
        } else {
            if let Err(err) = fs::remove_file(input) {
                return SingleConvertOutcome::Finished(BatchConvertItemReport {
                    source: input.to_path_buf(),
                    output: Some(final_output),
                    verified: true,
                    deleted_original: false,
                    error: Some(format!(
                        "converted and verified, but failed to delete original: {err}"
                    )),
                });
            }
            deleted_original = true;
        }
    }

    SingleConvertOutcome::Finished(BatchConvertItemReport {
        source: input.to_path_buf(),
        output: Some(final_output),
        verified: verified_ok,
        deleted_original,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static STAGED_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

    use crate::archive::{ArchiveEntry, ArchiveSummary, CompressItem, ProgressEvent};

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = STAGED_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("sealbox-task-test-{label}-{pid}-{seq}"));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MockConvertEngine {
        fail_verify: bool,
        fail_extract: bool,
        fail_compress: bool,
        make_extracted_readonly: bool,
        emit_split_volumes: bool,
        cancel_after_first_verify: Option<CancelToken>,
        cancel_during_compress: Option<CancelToken>,
        extracted_passwords: Mutex<Vec<Option<String>>>,
        tested_passwords: Mutex<Vec<Option<String>>>,
        compressed_item_paths: Mutex<Vec<Vec<String>>>,
        extracted_max_bytes: Mutex<Vec<Option<u64>>>,
        extracted_output_dirs: Mutex<Vec<PathBuf>>,
        #[cfg(unix)]
        extracted_dir_modes: Mutex<Vec<u32>>,
    }

    impl MockConvertEngine {
        fn new() -> Self {
            Self {
                fail_verify: false,
                fail_extract: false,
                fail_compress: false,
                make_extracted_readonly: false,
                emit_split_volumes: false,
                cancel_after_first_verify: None,
                cancel_during_compress: None,
                extracted_passwords: Mutex::new(Vec::new()),
                tested_passwords: Mutex::new(Vec::new()),
                compressed_item_paths: Mutex::new(Vec::new()),
                extracted_max_bytes: Mutex::new(Vec::new()),
                extracted_output_dirs: Mutex::new(Vec::new()),
                #[cfg(unix)]
                extracted_dir_modes: Mutex::new(Vec::new()),
            }
        }
    }

    fn source_to_path(source: &ArchiveSource) -> PathBuf {
        match source {
            ArchiveSource::Path(p) => PathBuf::from(p),
            #[cfg(unix)]
            ArchiveSource::FileDescriptor { display_name, .. } => PathBuf::from(display_name),
        }
    }

    impl ArchiveEngine for MockConvertEngine {
        fn inspect(&self, _source: &ArchiveSource, _password: Option<&str>) -> Result<ArchiveSummary> {
            Ok(ArchiveSummary {
                format: ArchiveFormat::Zip,
                entry_count: 2,
                total_uncompressed_size: 32,
                total_packed_size: 16,
                has_encrypted_headers: false,
                has_encrypted_entries: false,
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
                path: "docs/readme.txt".to_string(),
                is_dir: false,
                size: 12,
                packed_size: 12,
                modified_unix_secs: None,
                crc32: Some(0x1234_5678),
                is_encrypted: false,
                is_symlink: false,
            }])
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
            source: &ArchiveSource,
            password: Option<&str>,
            options: &ExtractOptions,
            cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            if self.fail_extract {
                return Err(SealBoxError::CorruptArchive("mock extract failure".into()));
            }
            self.extracted_passwords
                .lock()
                .unwrap()
                .push(password.map(str::to_string));
            self.extracted_max_bytes
                .lock()
                .unwrap()
                .push(options.max_total_uncompressed_bytes);

            let src_path = source_to_path(source);
            let src_content = fs::read_to_string(&src_path)?;

            let out_root = Path::new(&options.output_dir);
            self.extracted_output_dirs
                .lock()
                .unwrap()
                .push(out_root.to_path_buf());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = fs::symlink_metadata(out_root)?.mode() & 0o777;
                self.extracted_dir_modes.lock().unwrap().push(mode);
            }

            let docs_dir = out_root.join("docs");
            let readme_path = docs_dir.join("readme.txt");
            let hello_path = out_root.join("hello.txt");
            fs::create_dir_all(&docs_dir)?;
            fs::write(&readme_path, &src_content)?;
            fs::write(&hello_path, b"hello sealbox")?;

            if self.make_extracted_readonly {
                for path in [&readme_path, &hello_path] {
                    let mut perms = fs::metadata(path)?.permissions();
                    perms.set_readonly(true);
                    fs::set_permissions(path, perms)?;
                }
            }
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
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let recorded: Vec<String> = items.iter().map(|i| i.archive_path.clone()).collect();
            self.compressed_item_paths.lock().unwrap().push(recorded);

            let fmt_tag = format_extension(&options.format);
            let payload = format!("CONVERTED:{fmt_tag}:items={}", items.len());
            if self.emit_split_volumes && options.volume_size_bytes.is_some_and(|v| v > 0) {
                let vol1 = split_volume_path(output_archive, 1);
                let vol2 = split_volume_path(output_archive, 2);
                fs::write(&vol1, format!("{payload}:part1"))?;
                if self.fail_compress {
                    return Err(SealBoxError::CorruptArchive(
                        "mock split compress failure".into(),
                    ));
                }
                fs::write(&vol2, format!("{payload}:part2"))?;
            } else {
                if self.fail_compress {
                    return Err(SealBoxError::CorruptArchive("mock compress failure".into()));
                }
                fs::write(output_archive, payload)?;
            }
            if let Some(tok) = &self.cancel_during_compress {
                tok.cancel();
            }
            Ok(())
        }

        fn test_archive(
            &self,
            source: &ArchiveSource,
            password: Option<&str>,
            _threads: u32,
            cancel: &CancelToken,
            _on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
        ) -> Result<()> {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            self.tested_passwords
                .lock()
                .unwrap()
                .push(password.map(str::to_string));

            let path = source_to_path(source);
            if !path.is_file() {
                return Err(SealBoxError::NotFound(path.display().to_string()));
            }
            if self.fail_verify {
                return Err(SealBoxError::CorruptArchive(
                    "mock verification CRC mismatch".into(),
                ));
            }
            if let Some(tok) = &self.cancel_after_first_verify {
                tok.cancel();
            }
            Ok(())
        }
    }

    #[test]
    fn builtin_presets_cover_all_five_profiles() {
        let presets = PresetStore::builtin_presets();
        let names: Vec<&str> = presets.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Balanced 7z",
                "Ultra 7z (LZMA2)",
                "Fast Zstd",
                "Universal ZIP",
                "Store Only (Fastest)",
            ]
        );

        // Verify unique IDs and safe CompressOptions conversion (no password populated).
        let mut ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 5);

        for preset in &presets {
            let opts = preset.to_compress_options(4);
            assert!(opts.password.is_none());
            assert_eq!(opts.threads, 4);
            assert_eq!(opts.level, Some(preset.level));
            assert_eq!(opts.format, preset.format);
            assert_eq!(opts.method, preset.method);
        }
    }

    #[test]
    fn preset_store_json_roundtrip_and_crud() {
        let dir = TestDir::new("preset-roundtrip");
        let file = dir.path().join("nested").join("presets.json");

        let mut store = PresetStore::with_builtins();
        store.upsert(CompressionPreset {
            id: "split-backup".to_string(),
            name: "Split Backup 100MB".to_string(),
            description: "Multi-volume 7z archive".to_string(),
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::FastLzma2,
            level: 6,
            solid: true,
            encrypt_headers: true,
            high_speed: true,
            exclude_os_junk: true,
            volume_size_bytes: Some(100 * 1024 * 1024),
        });

        store.save_to_file(&file).unwrap();
        let loaded = PresetStore::load_from_file(&file).unwrap();
        assert_eq!(loaded, store);
        assert_eq!(
            loaded.find("split-backup").unwrap().volume_size_bytes,
            Some(100 * 1024 * 1024)
        );

        // Also accepts a bare JSON array of presets.
        let list_file = dir.path().join("presets-list.json");
        let list_json = serde_json::to_string_pretty(store.presets()).unwrap();
        fs::write(&list_file, list_json).unwrap();
        let loaded_from_list = PresetStore::load_from_file(&list_file).unwrap();
        assert_eq!(loaded_from_list, store);

        // Upsert update + remove behavior.
        assert!(store.remove("split-backup"));
        assert!(!store.remove("split-backup"));
        assert!(store.find("split-backup").is_none());

        // Corrupted JSON returns Err.
        let bad_file = dir.path().join("bad.json");
        fs::write(&bad_file, "{ not valid json").unwrap();
        assert!(PresetStore::load_from_file(&bad_file).is_err());
    }

    #[test]
    fn task_spec_json_roundtrip_all_variants() {
        let specs = vec![
            TaskSpec::Extract {
                archive: PathBuf::from("in/a.7z"),
                output_dir: PathBuf::from("out"),
                smart: true,
                threads: 4,
                delete_source_after: false,
            },
            TaskSpec::Compress {
                output: PathBuf::from("out/pkg.7z"),
                inputs: vec![PathBuf::from("src"), PathBuf::from("README.md")],
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Zstd,
                level: 3,
                solid: true,
                encrypt_headers: true,
                threads: 8,
                volume_size_bytes: Some(50_000_000),
                high_speed: true,
                exclude_os_junk: true,
            },
            TaskSpec::Test {
                archive: PathBuf::from("in/check.zip"),
                threads: 2,
            },
            TaskSpec::BatchConvert {
                inputs: vec![PathBuf::from("a.zip"), PathBuf::from("b.rar")],
                output_dir: PathBuf::from("converted"),
                target_format: ArchiveFormat::SevenZip,
                target_method: CompressionMethod::Lzma2,
                level: 7,
                solid: true,
                threads: 0,
                delete_originals: true,
            },
        ];

        let json = serde_json::to_string_pretty(&specs).unwrap();
        let back: Vec<TaskSpec> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, specs);
    }

    #[test]
    fn posix_shell_escaping_handles_spaces_quotes_dollars_and_backticks() {
        assert_eq!(
            escape_shell_arg("archive_1.7z", ShellDialect::PosixSh),
            "archive_1.7z"
        );
        assert_eq!(
            escape_shell_arg("my archive.7z", ShellDialect::PosixSh),
            "'my archive.7z'"
        );
        assert_eq!(
            escape_shell_arg("it's $HOME/\"doc\" `id`.7z", ShellDialect::PosixSh),
            "'it'\\''s $HOME/\"doc\" `id`.7z'"
        );
        assert_eq!(escape_shell_arg("", ShellDialect::PosixSh), "''");
    }

    #[test]
    fn powershell_escaping_handles_spaces_quotes_dollars_backticks_and_curly_quotes() {
        assert_eq!(
            escape_shell_arg("archive_1.7z", ShellDialect::PowerShell),
            "archive_1.7z"
        );
        assert_eq!(
            escape_shell_arg("my archive.7z", ShellDialect::PowerShell),
            "'my archive.7z'"
        );
        assert_eq!(
            escape_shell_arg("it's $env:PATH \"doc\" `n`id`.7z", ShellDialect::PowerShell),
            "'it''s $env:PATH \"doc\" `n`id`.7z'"
        );
        assert_eq!(
            escape_shell_arg("curly\u{2019}quote.7z", ShellDialect::PowerShell),
            "'curly\u{2019}\u{2019}quote.7z'"
        );
        assert_eq!(escape_shell_arg("", ShellDialect::PowerShell), "''");
    }

    #[test]
    fn export_cli_command_formats_extract_compress_and_test_safely() {
        let extract = TaskSpec::Extract {
            archive: PathBuf::from("dir/my 'pack' $1 `x`.7z"),
            output_dir: PathBuf::from("out dir"),
            smart: true,
            threads: 4,
            delete_source_after: true,
        };

        let ps_extract = export_cli_command(&extract, ShellDialect::PowerShell);
        assert_eq!(
            ps_extract,
            "sealbox extract 'dir/my ''pack'' $1 `x`.7z' --output 'out dir' --smart --threads 4 --delete-source"
        );

        let sh_extract = export_cli_command_with_auth(
            &extract,
            ShellDialect::PosixSh,
            &CliAuthHint::Vault(PathBuf::from("/vaults/my vault.sbvault")),
        );
        assert_eq!(
            sh_extract,
            "sealbox extract 'dir/my '\\''pack'\\'' $1 `x`.7z' --output 'out dir' --smart --threads 4 --delete-source --vault '/vaults/my vault.sbvault'"
        );

        // Compress with encrypt_headers=true emits safe placeholder, never a plaintext secret.
        let compress_enc = TaskSpec::Compress {
            output: PathBuf::from("out/secret pack.7z"),
            inputs: vec![PathBuf::from("folder $1"), PathBuf::from("file`2.txt")],
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: 7,
            solid: true,
            encrypt_headers: true,
            threads: 6,
            volume_size_bytes: Some(10_485_760),
            high_speed: true,
            exclude_os_junk: true,
        };
        let ps_compress = export_cli_command(&compress_enc, ShellDialect::PowerShell);
        assert!(ps_compress.contains("sealbox compress 'out/secret pack.7z' 'folder $1' 'file`2.txt'"));
        assert!(ps_compress.contains("--format 7z --method lzma2 --level 7 --solid true --encrypt-headers true"));
        assert!(ps_compress.contains("--threads 6 --volume-size 10485760 --high-speed --exclude-os-junk"));
        assert!(ps_compress.contains("--password '<PASSWORD>'"));

        // Compress with encrypt_headers=false omits password placeholder.
        let compress_plain = TaskSpec::Compress {
            output: PathBuf::from("out/secret pack.7z"),
            inputs: vec![PathBuf::from("folder $1"), PathBuf::from("file`2.txt")],
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: 7,
            solid: true,
            encrypt_headers: false,
            threads: 0,
            volume_size_bytes: None,
            high_speed: false,
            exclude_os_junk: false,
        };
        let sh_compress_plain = export_cli_command(&compress_plain, ShellDialect::PosixSh);
        assert!(!sh_compress_plain.contains("--password"));
        assert!(!sh_compress_plain.contains("--threads"));

        // Test with Placeholder auth emits `--vault '<VAULT_PATH>'`.
        let test_spec = TaskSpec::Test {
            archive: PathBuf::from("check $me.zip"),
            threads: 2,
        };
        let sh_test = export_cli_command_with_auth(
            &test_spec,
            ShellDialect::PosixSh,
            &CliAuthHint::Placeholder,
        );
        assert_eq!(
            sh_test,
            "sealbox test 'check $me.zip' --threads 2 --vault '<VAULT_PATH>'"
        );
    }

    #[test]
    fn export_cli_command_batch_convert_emits_multiline_loops() {
        let spec = TaskSpec::BatchConvert {
            inputs: vec![
                PathBuf::from("a.zip"),
                PathBuf::from("dir/my 'odd' $file `1`.rar"),
            ],
            output_dir: PathBuf::from("out dir"),
            target_format: ArchiveFormat::SevenZip,
            target_method: CompressionMethod::Zstd,
            level: 3,
            solid: true,
            threads: 4,
            delete_originals: true,
        };

        let ps_script = export_cli_command(&spec, ShellDialect::PowerShell);
        assert!(ps_script.lines().count() > 10);
        assert!(ps_script.contains("$outDir = 'out dir'"));
        assert!(ps_script.contains("    'a.zip',"));
        assert!(ps_script.contains("'dir/my ''odd'' $file `1`.rar'"));
        assert!(ps_script.contains("($stem + '.7z')"));
        assert!(ps_script.contains("sealbox extract $src"));
        assert!(ps_script.contains("sealbox compress $dst"));
        assert!(ps_script.contains("sealbox test $dst"));
        assert!(ps_script.contains("Remove-Item -LiteralPath $src -Force"));

        let sh_script = export_cli_command(&spec, ShellDialect::PosixSh);
        assert!(sh_script.starts_with("#!/usr/bin/env sh\nset -eu\n"));
        assert!(sh_script.contains("'dir/my '\\''odd'\\'' $file `1`.rar'"));
        assert!(sh_script.contains("sealbox extract \"$src\""));
        assert!(sh_script.contains("sealbox compress \"$dst\""));
        assert!(sh_script.contains("sealbox test \"$dst\""));
        assert!(sh_script.contains("rm -f -- \"$src\""));

        // When delete_originals is false, no delete statement is emitted.
        let keep_spec = TaskSpec::BatchConvert {
            inputs: vec![
                PathBuf::from("a.zip"),
                PathBuf::from("dir/my 'odd' $file `1`.rar"),
            ],
            output_dir: PathBuf::from("out dir"),
            target_format: ArchiveFormat::SevenZip,
            target_method: CompressionMethod::Zstd,
            level: 3,
            solid: true,
            threads: 4,
            delete_originals: false,
        };
        assert!(!export_cli_command(&keep_spec, ShellDialect::PowerShell).contains("Remove-Item -LiteralPath $src"));
        assert!(!export_cli_command(&keep_spec, ShellDialect::PosixSh).contains("rm -f -- \"$src\""));
    }

    #[test]
    fn batch_convert_succeeds_verifies_cleans_temp_and_deletes_originals() {
        let dir = TestDir::new("batch-ok");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();

        let arc1 = in_dir.join("alpha.zip");
        let arc2 = in_dir.join("beta.rar");
        fs::write(&arc1, "payload-alpha").unwrap();
        fs::write(&arc2, "payload-beta").unwrap();

        let engine = MockConvertEngine::new();
        let target_opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: Some(5),
            threads: 2,
            password: Some(SecretPassword::new("target-secret")),
            ..CompressOptions::default()
        };
        let cancel = CancelToken::new();
        let progress_log: Mutex<Vec<(usize, usize, PathBuf)>> = Mutex::new(Vec::new());

        let report = batch_convert_archives(
            &engine,
            &[arc1.clone(), arc2.clone()],
            &out_dir,
            Some("source-secret"),
            &target_opts,
            true,
            &cancel,
            &|cur, tot, path| {
                progress_log
                    .lock()
                    .unwrap()
                    .push((cur, tot, path.to_path_buf()));
            },
        )
        .unwrap();

        assert_eq!(report.total, 2);
        assert_eq!(report.succeeded, 2);
        assert_eq!(report.failed, 0);
        assert!(!report.cancelled);
        assert_eq!(report.deleted_originals, 2);
        assert_eq!(report.items.len(), 2);

        // Outputs exist, originals were deleted only after verification.
        assert!(out_dir.join("alpha.7z").is_file());
        assert!(out_dir.join("beta.7z").is_file());
        assert!(!arc1.exists());
        assert!(!arc2.exists());

        // No temporary directories left behind in output_dir.
        let remaining_entries: Vec<String> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining_entries.len(), 2);
        assert!(remaining_entries.iter().all(|n| !n.starts_with(".sealbox-")));

        // Verify temp dir name did NOT leak into re-collected archive paths.
        let compressed = engine.compressed_item_paths.lock().unwrap();
        assert_eq!(compressed.len(), 2);
        for item_paths in compressed.iter() {
            assert!(item_paths.contains(&"docs/readme.txt".to_string()));
            assert!(item_paths.contains(&"hello.txt".to_string()));
            assert!(
                item_paths
                    .iter()
                    .all(|p| !p.contains(".sealbox-convert") && !p.contains("sealbox-tmp-"))
            );
        }

        // Batch conversion enforces default Zip-Bomb cap and stages outside output_dir.
        assert_eq!(
            *engine.extracted_max_bytes.lock().unwrap(),
            vec![
                Some(DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES),
                Some(DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES),
            ]
        );
        let os_tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let canon_out = fs::canonicalize(&out_dir).unwrap();
        for staged_dir in engine.extracted_output_dirs.lock().unwrap().iter() {
            assert!(!staged_dir.exists(), "temp dir must be cleaned up: {staged_dir:?}");
            assert!(
                !staged_dir.starts_with(&out_dir) && !staged_dir.starts_with(&canon_out),
                "temp dir must not be created inside output_dir: {staged_dir:?}"
            );
            let staged_parent = staged_dir.parent().and_then(Path::parent);
            if let Some(base) = staged_parent.and_then(|p| fs::canonicalize(p).ok()) {
                assert_eq!(base, os_tmp);
            }
        }

        // Source password went to extract; target password went to test_archive.
        assert_eq!(
            *engine.extracted_passwords.lock().unwrap(),
            vec![
                Some("source-secret".to_string()),
                Some("source-secret".to_string())
            ]
        );
        assert_eq!(
            *engine.tested_passwords.lock().unwrap(),
            vec![
                Some("target-secret".to_string()),
                Some("target-secret".to_string())
            ]
        );

        // Progress callback invoked cleanly.
        let prog = progress_log.lock().unwrap();
        assert_eq!(prog.len(), 2);
        assert_eq!(prog[0], (1, 2, arc1));
        assert_eq!(prog[1], (2, 2, arc2));
    }

    #[test]
    fn batch_convert_verification_failure_preserves_original_and_cleans_up() {
        let dir = TestDir::new("batch-verify-fail");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();

        let arc = in_dir.join("important.zip");
        fs::write(&arc, "precious-data").unwrap();

        let mut engine = MockConvertEngine::new();
        engine.fail_verify = true;
        let target_opts = CompressOptions::default();
        let cancel = CancelToken::new();

        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&arc),
            &out_dir,
            None,
            &target_opts,
            true, // delete_originals requested, MUST NOT delete because verify fails!
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();

        assert_eq!(report.total, 1);
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.failed, 1);
        assert!(!report.cancelled);
        assert_eq!(report.deleted_originals, 0);
        assert!(!report.items[0].verified);
        assert!(!report.items[0].deleted_original);
        assert!(report.items[0].error.is_some());

        // Original MUST remain intact; unverified output & OS temp dir MUST be removed.
        assert!(arc.is_file());
        assert_eq!(fs::read_to_string(&arc).unwrap(), "precious-data");
        assert!(!out_dir.join("important.7z").exists());
        assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
        for staged_dir in engine.extracted_output_dirs.lock().unwrap().iter() {
            assert!(!staged_dir.exists(), "temp dir must be cleaned up on verify failure");
        }
    }

    #[test]
    fn batch_convert_in_place_same_path_recompression_is_atomic_and_safe() {
        let dir = TestDir::new("batch-inplace");
        let arc = dir.path().join("same.7z");
        fs::write(&arc, "original-bytes").unwrap();

        // 1. If verification fails, original bytes MUST survive untouched.
        let mut fail_engine = MockConvertEngine::new();
        fail_engine.fail_verify = true;
        let opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            ..CompressOptions::default()
        };
        let cancel = CancelToken::new();

        let fail_report = batch_convert_archives(
            &fail_engine,
            std::slice::from_ref(&arc),
            dir.path(),
            None,
            &opts,
            true,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(fail_report.failed, 1);
        assert_eq!(fs::read_to_string(&arc).unwrap(), "original-bytes");

        // 2. If verification succeeds with delete_originals=true, file is replaced in-place.
        let ok_engine = MockConvertEngine::new();
        let ok_report = batch_convert_archives(
            &ok_engine,
            std::slice::from_ref(&arc),
            dir.path(),
            None,
            &opts,
            true,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(ok_report.succeeded, 1);
        assert_eq!(ok_report.deleted_originals, 1);
        assert!(arc.is_file());
        assert!(fs::read_to_string(&arc).unwrap().starts_with("CONVERTED:7z:"));

        // No staged or temp files left in directory.
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["same.7z".to_string()]);
    }

    #[test]
    fn batch_convert_keep_originals_when_flag_false() {
        let dir = TestDir::new("batch-keep");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();

        let arc = in_dir.join("keepme.zip");
        fs::write(&arc, "keep-data").unwrap();

        let engine = MockConvertEngine::new();
        let cancel = CancelToken::new();
        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&arc),
            &out_dir,
            None,
            &CompressOptions::default(),
            false,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();

        assert_eq!(report.succeeded, 1);
        assert_eq!(report.deleted_originals, 0);
        assert!(report.items[0].verified);
        assert!(!report.items[0].deleted_original);
        assert!(arc.is_file());
        assert!(out_dir.join("keepme.7z").is_file());
    }

    #[test]
    fn batch_convert_stops_cleanly_on_cancellation() {
        let dir = TestDir::new("batch-cancel");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();

        let arc1 = in_dir.join("first.zip");
        let arc2 = in_dir.join("second.zip");
        fs::write(&arc1, "one").unwrap();
        fs::write(&arc2, "two").unwrap();

        let cancel = CancelToken::new();
        let mut engine = MockConvertEngine::new();
        engine.cancel_after_first_verify = Some(cancel.clone());

        let report = batch_convert_archives(
            &engine,
            &[arc1.clone(), arc2.clone()],
            &out_dir,
            None,
            &CompressOptions::default(),
            true,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();

        assert!(report.cancelled);
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.deleted_originals, 0);
        // Neither original should have been deleted once cancellation fired.
        assert!(arc1.is_file());
        assert!(arc2.is_file());
        // No partial output or temp directories remain.
        assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
    }

    #[test]
    fn escape_shell_arg_sanitizes_newlines_cr_nul_and_control_chars() {
        let payloads = [
            "a.7z\nrm -rf /",
            "a.7z\r\n& calc.exe",
            "a.7z\0; id",
            "line1\rline2",
            "uni\u{2028}sep\u{2029}end",
            "spoof\u{202E}txt.exe",
            "ansi\x1b[31mred",
            "\n",
        ];

        for dialect in [ShellDialect::PosixSh, ShellDialect::PowerShell] {
            for payload in payloads {
                let escaped = escape_shell_arg(payload, dialect);
                assert!(
                    !escaped.contains('\n')
                        && !escaped.contains('\r')
                        && !escaped.contains('\0'),
                    "escaped arg leaked newline/CR/NUL for {dialect:?}: {escaped:?}"
                );
                assert!(
                    !escaped.chars().any(is_forbidden_shell_char),
                    "escaped arg leaked forbidden control/bidi char for {dialect:?}: {escaped:?}"
                );
                assert!(
                    escaped.starts_with('\'') && escaped.ends_with('\''),
                    "sanitized arg must be single-quoted for {dialect:?}: {escaped:?}"
                );
            }
        }

        assert_eq!(
            escape_shell_arg("a.7z\nrm -rf /", ShellDialect::PosixSh),
            "'a.7zrm -rf /'"
        );
        assert_eq!(
            escape_shell_arg("a.7z\r\n& calc.exe", ShellDialect::PowerShell),
            "'a.7z& calc.exe'"
        );
    }

    #[test]
    fn export_cli_command_prefixes_leading_dash_relative_paths() {
        let extract = TaskSpec::Extract {
            archive: PathBuf::from("-evil.7z"),
            output_dir: PathBuf::from("--out dir"),
            smart: false,
            threads: 0,
            delete_source_after: false,
        };
        assert_eq!(
            export_cli_command_with_auth(
                &extract,
                ShellDialect::PosixSh,
                &CliAuthHint::Vault(PathBuf::from("-vault.sbvault")),
            ),
            "sealbox extract ./-evil.7z --output './--out dir' --vault ./-vault.sbvault"
        );
        assert_eq!(
            export_cli_command(&extract, ShellDialect::PowerShell),
            "sealbox extract ./-evil.7z --output './--out dir'"
        );

        let compress = TaskSpec::Compress {
            output: PathBuf::from("-pkg.7z"),
            inputs: vec![
                PathBuf::from("--delete-source"),
                PathBuf::from("./-already.txt"),
                PathBuf::from("dir/-nested.txt"),
                PathBuf::from("/-abs.txt"),
                PathBuf::from("\n-sneaky.txt"),
            ],
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: 5,
            solid: true,
            encrypt_headers: false,
            threads: 0,
            volume_size_bytes: None,
            high_speed: false,
            exclude_os_junk: false,
        };
        let sh_compress = export_cli_command(&compress, ShellDialect::PosixSh);
        assert!(
            sh_compress.starts_with(
                "sealbox compress ./-pkg.7z ./--delete-source ./-already.txt dir/-nested.txt /-abs.txt './-sneaky.txt' "
            ),
            "unexpected compress command: {sh_compress}"
        );
        assert!(!sh_compress.contains('\n'));

        let test_spec = TaskSpec::Test {
            archive: PathBuf::from("-check.zip"),
            threads: 0,
        };
        assert_eq!(
            export_cli_command(&test_spec, ShellDialect::PosixSh),
            "sealbox test ./-check.zip"
        );
        assert_eq!(
            export_cli_command(&test_spec, ShellDialect::PowerShell),
            "sealbox test ./-check.zip"
        );
    }

    #[test]
    fn export_compression_preserves_disabled_junk_filter_and_keyfile_mode() {
        let spec = TaskSpec::Compress {
            output: PathBuf::from("out.7z"),
            inputs: vec![PathBuf::from("src")],
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Lzma2,
            level: 5,
            solid: true,
            encrypt_headers: true,
            threads: 0,
            volume_size_bytes: None,
            high_speed: false,
            exclude_os_junk: false,
        };
        for dialect in [ShellDialect::PowerShell, ShellDialect::PosixSh] {
            for with_password in [false, true] {
                let auth = CliAuthHint::Keyfile {
                    path: PathBuf::from("keys/team key.sbkey"),
                    with_password,
                };
                let cmd = export_cli_command_with_auth(&spec, dialect, &auth);
                assert!(cmd.contains("--exclude-junk false"));
                assert!(!cmd.contains("--exclude-os-junk"));
                assert!(cmd.contains("--keyfile 'keys/team key.sbkey'"));
                assert_eq!(cmd.contains("--password"), with_password);
                assert_eq!(cmd.contains("'<PASSWORD>'"), with_password);
            }
        }
    }

    #[test]
    fn export_cli_command_compress_never_emits_vault_flag() {
        let compress_plain = TaskSpec::Compress {
            output: PathBuf::from("out.7z"),
            inputs: vec![PathBuf::from("src")],
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Zstd,
            level: 3,
            solid: true,
            encrypt_headers: false,
            threads: 0,
            volume_size_bytes: None,
            high_speed: false,
            exclude_os_junk: false,
        };

        for dialect in [ShellDialect::PosixSh, ShellDialect::PowerShell] {
            let with_vault = export_cli_command_with_auth(
                &compress_plain,
                dialect,
                &CliAuthHint::Vault(PathBuf::from("/vaults/main.sbvault")),
            );
            assert!(
                !with_vault.contains("--vault"),
                "sealbox compress must never emit --vault: {with_vault}"
            );
            assert!(
                with_vault.contains("--password '<PASSWORD>'"),
                "compress with vault auth hint should emit password placeholder: {with_vault}"
            );

            let with_placeholder = export_cli_command_with_auth(
                &compress_plain,
                dialect,
                &CliAuthHint::Placeholder,
            );
            assert!(!with_placeholder.contains("--vault"));
            assert!(with_placeholder.contains("--password '<PASSWORD>'"));
        }
    }

    #[test]
    fn export_cli_command_batch_convert_handles_dotfiles_empty_dirs_and_injections() {
        let spec = TaskSpec::BatchConvert {
            inputs: vec![
                PathBuf::from("-evil.zip"),
                PathBuf::from("bad\ninject.rar"),
            ],
            output_dir: PathBuf::from("-out\r\ndir"),
            target_format: ArchiveFormat::SevenZip,
            target_method: CompressionMethod::Zstd,
            level: 3,
            solid: true,
            threads: 0,
            delete_originals: false,
        };

        let sh = export_cli_command(&spec, ShellDialect::PosixSh);
        assert!(sh.contains("out_dir='./-outdir'"), "sh={sh}");
        assert!(sh.contains("    ./-evil.zip \\"), "sh={sh}");
        assert!(sh.contains("    'badinject.rar'\n"), "sh={sh}");
        assert!(sh.contains("tmp_base=\"${TMPDIR:-/tmp}\""), "sh={sh}");
        assert!(
            sh.contains("for item in \"$tmp_dir\"/* \"$tmp_dir\"/.[!.]* \"$tmp_dir\"/..?*; do"),
            "sh={sh}"
        );
        assert!(sh.contains("if [ -e \"$item\" ] || [ -L \"$item\" ]; then"), "sh={sh}");
        assert!(sh.contains("if [ \"$#\" -eq 0 ]; then"), "sh={sh}");
        assert!(sh.contains("sealbox compress \"$dst\" \"$@\""), "sh={sh}");
        assert!(
            !sh.contains("sealbox compress \"$dst\" \"$tmp_dir\"/*"),
            "must not pass unguarded glob to sealbox compress: {sh}"
        );
        assert!(!sh.contains('\r'));

        let ps = export_cli_command(&spec, ShellDialect::PowerShell);
        assert!(ps.contains("$outDir = './-outdir'"), "ps={ps}");
        assert!(ps.contains("    './-evil.zip',"), "ps={ps}");
        assert!(ps.contains("    'badinject.rar'\n"), "ps={ps}");
        assert!(ps.contains("[System.IO.Path]::GetTempPath()"), "ps={ps}");
        assert!(ps.contains("if ($items.Count -eq 0)"), "ps={ps}");
        assert!(!ps.contains('\r'));
    }

    #[test]
    fn batch_convert_stages_in_os_temp_enforces_limit_and_cleans_readonly_files() {
        let dir = TestDir::new("batch-secure-tmp");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();

        let arc = in_dir.join("readonly_payload.zip");
        fs::write(&arc, "secret-payload").unwrap();

        let mut engine = MockConvertEngine::new();
        engine.make_extracted_readonly = true;

        let target_opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            method: CompressionMethod::Zstd,
            level: Some(3),
            threads: 1,
            password: Some(SecretPassword::new("out-pass")),
            ..CompressOptions::default()
        };
        let cancel = CancelToken::new();

        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&arc),
            &out_dir,
            None,
            &target_opts,
            false,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();

        assert_eq!(report.succeeded, 1);
        assert_eq!(report.failed, 0);
        assert!(out_dir.join("readonly_payload.7z").is_file());

        // Zip-bomb limit was enforced during extraction.
        assert_eq!(
            *engine.extracted_max_bytes.lock().unwrap(),
            vec![Some(DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES)]
        );

        // Staging dir lived outside output_dir and was removed even with read-only extracted files.
        let staged_dirs = engine.extracted_output_dirs.lock().unwrap();
        assert_eq!(staged_dirs.len(), 1);
        assert!(!staged_dirs[0].starts_with(&out_dir));
        assert!(
            !staged_dirs[0].exists(),
            "SecureTempDir must clean up read-only extracted files: {:?}",
            staged_dirs[0]
        );

        #[cfg(unix)]
        {
            let modes = engine.extracted_dir_modes.lock().unwrap();
            assert_eq!(*modes, vec![0o700]);
        }

        // Output directory contains only the final archive, never a temp directory.
        let entries: Vec<String> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["readonly_payload.7z".to_string()]);
    }

    #[test]
    fn format_extension_and_convert_reject_traversal_extensions() {
        for bad in [
            "../../evil",
            "/etc/passwd",
            "..\\pwn",
            "a:b",
            "-flag",
            ".hidden",
            "trailing.",
        ] {
            assert_eq!(
                format_extension(&ArchiveFormat::Other(bad.to_string())),
                "7z",
                "unsafe ArchiveFormat::Other('{bad}') must fall back safely"
            );
        }
        assert_eq!(
            format_extension(&ArchiveFormat::Other("tar.gz".to_string())),
            "tar.gz"
        );

        let dir = TestDir::new("convert-bad-ext");
        let in_arc = dir.path().join("sample.zip");
        let out_dir = dir.path().join("out");
        fs::write(&in_arc, "payload").unwrap();

        let engine = MockConvertEngine::new();
        let bad_opts = CompressOptions {
            format: ArchiveFormat::Other("../../escaped".to_string()),
            ..CompressOptions::default()
        };
        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&in_arc),
            &out_dir,
            None,
            &bad_opts,
            false,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(report.succeeded, 0);
        assert_eq!(report.failed, 1);
        assert!(
            report.items[0]
                .error
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("unsafe"),
            "expected unsafe path error for traversal extension: {:?}",
            report.items[0].error
        );
    }

    #[test]
    fn preset_store_save_is_atomic_and_rejects_symlink_targets() {
        let dir = TestDir::new("preset-atomic");
        let target = dir.path().join("presets.json");
        let store = PresetStore::with_builtins();
        store.save_to_file(&target).unwrap();
        let reloaded = PresetStore::load_from_file(&target).unwrap();
        assert_eq!(reloaded.presets().len(), store.presets().len());

        // No `.preset.*.tmp` files left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover preset temps: {leftovers:?}");

        // Reject symlink / junction target on both save and load.
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let link = dir.path().join("link_presets.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        {
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }
        assert!(matches!(
            store.save_to_file(&link),
            Err(SealBoxError::UnsafePath(_))
        ));
        assert!(matches!(
            PresetStore::load_from_file(&link),
            Err(SealBoxError::UnsafePath(_))
        ));
        #[cfg(windows)]
        let _ = fs::remove_dir(&link);
        #[cfg(unix)]
        let _ = fs::remove_file(&link);
    }

    #[test]
    fn batch_convert_refuses_deleting_multivolume_source_and_avoids_dangling_symlinks() {
        let dir = TestDir::new("convert-multivol-symlink");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        // Multi-volume input `.7z.001` with delete_originals=true must keep source intact.
        let part1 = in_dir.join("archive.7z.001");
        let part2 = in_dir.join("archive.7z.002");
        fs::write(&part1, "part1-bytes").unwrap();
        fs::write(&part2, "part2-bytes").unwrap();

        let engine = MockConvertEngine::new();
        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&part1),
            &out_dir,
            None,
            &CompressOptions::default(),
            true,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(report.deleted_originals, 0);
        assert!(part1.is_file(), "multi-volume part1 must NOT be deleted");
        assert!(part2.is_file(), "multi-volume part2 must remain intact");

        // Pre-existing dangling symlink (Unix) or junction (Windows) at output path must be skipped
        // in favor of `_1` instead of writing through it.
        let src2 = in_dir.join("doc.zip");
        fs::write(&src2, "doc-bytes").unwrap();
        let trap_out = out_dir.join("doc.7z");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("nonexistent_victim"), &trap_out).unwrap();
        #[cfg(windows)]
        {
            let victim_dir = dir.path().join("victim_dir");
            fs::create_dir_all(&victim_dir).unwrap();
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &trap_out.to_string_lossy(),
                    &victim_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }

        let report2 = batch_convert_archives(
            &engine,
            std::slice::from_ref(&src2),
            &out_dir,
            None,
            &CompressOptions::default(),
            false,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(report2.succeeded, 1);
        assert_eq!(
            report2.items[0].output.as_deref(),
            Some(out_dir.join("doc_1.7z").as_path()),
            "must advance to doc_1.7z instead of writing through symlink/reparse trap"
        );
        assert!(out_dir.join("doc_1.7z").is_file());

        #[cfg(windows)]
        let _ = fs::remove_dir(&trap_out);
        #[cfg(unix)]
        let _ = fs::remove_file(&trap_out);
    }

    #[test]
    fn batch_convert_in_place_split_failure_and_cancel_preserve_original() {
        let dir = TestDir::new("convert-inplace-split-fail");
        let work = dir.path();
        let arc = work.join("precious.7z");
        fs::write(&arc, "ORIGINAL-IRREPLACEABLE-BYTES").unwrap();

        let split_opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            volume_size_bytes: Some(1024),
            ..CompressOptions::default()
        };

        // 1. Compress failure during in-place split conversion must NOT delete original `precious.7z`.
        let mut engine_fail_comp = MockConvertEngine::new();
        engine_fail_comp.emit_split_volumes = true;
        engine_fail_comp.fail_compress = true;
        let rep1 = batch_convert_archives(
            &engine_fail_comp,
            std::slice::from_ref(&arc),
            work,
            None,
            &split_opts,
            true,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(rep1.failed, 1);
        assert_eq!(rep1.deleted_originals, 0);
        assert_eq!(
            fs::read_to_string(&arc).unwrap(),
            "ORIGINAL-IRREPLACEABLE-BYTES",
            "compress failure MUST preserve original archive"
        );
        assert!(!work.join("precious.7z.001").exists());

        // 2. Verification failure during in-place split conversion must NOT delete original `precious.7z`.
        let mut engine_fail_ver = MockConvertEngine::new();
        engine_fail_ver.emit_split_volumes = true;
        engine_fail_ver.fail_verify = true;
        let rep2 = batch_convert_archives(
            &engine_fail_ver,
            std::slice::from_ref(&arc),
            work,
            None,
            &split_opts,
            true,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();
        assert_eq!(rep2.failed, 1);
        assert_eq!(rep2.deleted_originals, 0);
        assert_eq!(
            fs::read_to_string(&arc).unwrap(),
            "ORIGINAL-IRREPLACEABLE-BYTES",
            "verify failure MUST preserve original archive"
        );
        assert!(!work.join("precious.7z.001").exists());

        // 3. Cancellation after split compression must NOT delete original `precious.7z`.
        let cancel = CancelToken::new();
        let mut engine_cancel = MockConvertEngine::new();
        engine_cancel.emit_split_volumes = true;
        engine_cancel.cancel_during_compress = Some(cancel.clone());
        let rep3 = batch_convert_archives(
            &engine_cancel,
            std::slice::from_ref(&arc),
            work,
            None,
            &split_opts,
            true,
            &cancel,
            &|_, _, _| {},
        )
        .unwrap();
        assert!(rep3.cancelled);
        assert_eq!(
            fs::read_to_string(&arc).unwrap(),
            "ORIGINAL-IRREPLACEABLE-BYTES",
            "cancellation MUST preserve original archive"
        );
        assert!(!work.join("precious.7z.001").exists());

        // Ensure zero staging `.tmp` or `.001` leftovers remain.
        let entries: Vec<String> = fs::read_dir(work)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["precious.7z".to_string()]);
    }

    #[test]
    fn batch_convert_in_place_split_success_commits_volumes_and_deletes_original() {
        let dir = TestDir::new("convert-inplace-split-ok");
        let work = dir.path();
        let arc = work.join("movie.7z");
        fs::write(&arc, "movie-archive-source").unwrap();

        let mut engine = MockConvertEngine::new();
        engine.emit_split_volumes = true;
        let split_opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            volume_size_bytes: Some(1024),
            ..CompressOptions::default()
        };

        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&arc),
            work,
            None,
            &split_opts,
            true,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();

        assert_eq!(report.succeeded, 1);
        assert_eq!(report.failed, 0);
        assert_eq!(report.deleted_originals, 1);
        assert!(report.items[0].deleted_original);
        assert!(
            !arc.exists(),
            "original unsplit archive MUST actually be deleted when deleted_original=true"
        );
        assert!(work.join("movie.7z.001").is_file());
        assert!(work.join("movie.7z.002").is_file());
        assert!(
            fs::read_to_string(work.join("movie.7z.001"))
                .unwrap()
                .starts_with("CONVERTED:7z:")
        );
    }

    #[test]
    fn batch_convert_in_place_split_rejects_symlink_at_first_volume() {
        let dir = TestDir::new("convert-inplace-split-symlink");
        let work = dir.path();
        let arc = work.join("sample.7z");
        fs::write(&arc, "original-keep").unwrap();

        let first_vol = work.join("sample.7z.001");
        let victim = work.join("victim.txt");
        fs::write(&victim, "DO-NOT-CLOBBER").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &first_vol).unwrap();
        #[cfg(windows)]
        {
            let victim_dir = work.join("victim_dir");
            fs::create_dir(&victim_dir).unwrap();
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &first_vol.to_string_lossy(),
                    &victim_dir.to_string_lossy(),
                ])
                .output()
                .expect("spawn mklink /J");
            assert!(mk.status.success());
        }

        let mut engine = MockConvertEngine::new();
        engine.emit_split_volumes = true;
        let split_opts = CompressOptions {
            format: ArchiveFormat::SevenZip,
            volume_size_bytes: Some(1024),
            ..CompressOptions::default()
        };

        let report = batch_convert_archives(
            &engine,
            std::slice::from_ref(&arc),
            work,
            None,
            &split_opts,
            true,
            &CancelToken::new(),
            &|_, _, _| {},
        )
        .unwrap();

        #[cfg(windows)]
        let _ = fs::remove_dir(&first_vol);
        #[cfg(unix)]
        let _ = fs::remove_file(&first_vol);

        assert_eq!(report.failed, 1);
        assert_eq!(report.deleted_originals, 0);
        assert_eq!(fs::read_to_string(&arc).unwrap(), "original-keep");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "DO-NOT-CLOBBER");
    }
}
