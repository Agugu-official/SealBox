//! Lightweight, privacy-first local rotating file logger and crash panic hook for SealBox Desktop.
//!
//! # Design & Privacy Invariants
//! - **Zero heavy dependencies**: Built directly on the `log` facade (`log = "0.4"`, already in the
//!   workspace lockfile) + pure `std` rotating file I/O (no `tracing`, `chrono`, or async runtime).
//! - **Bounded local storage**: Writes at most 3 files (`sealbox.log`, `sealbox.log.1`,
//!   `sealbox.log.2`) capped at [`MAX_LOG_FILE_BYTES`] (2 MiB each, <= 6 MiB total) under the
//!   non-roaming local log directory returned by [`crate::settings::default_log_dir`].
//! - **Symlink & reparse-point hardened**: Refuses to follow symlinks or Windows reparse points on
//!   the log directory, active log file, and rotated siblings via
//!   [`sealbox_core::security::reject_if_symlink_or_reparse`].
//! - **Privacy-first**: Never logs `SecretPassword` values, vault secrets, or raw user archive
//!   filenames/paths. Home directory prefixes are folded to `~`, control/newline bytes are
//!   scrubbed to prevent log forging, and accidental `password=`/`secret=`/`token=` patterns are
//!   masked as defense-in-depth.
//! - **Crash visibility under `panic = "abort"`**: Installs a `std::panic::set_hook` handler that
//!   synchronously flushes panic thread, location, and sanitized payload to `sealbox.log` before
//!   aborting, even in Release builds with `windows_subsystem = "windows"`.

use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once, OnceLock, TryLockError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use log::{Level, LevelFilter, Log, Metadata, Record};
use sealbox_core::SealBoxError;
use sealbox_core::security::reject_if_symlink_or_reparse;

use crate::settings::default_log_dir;

/// Canonical filename of the active desktop log file.
pub const LOG_FILE_NAME: &str = "sealbox.log";

/// Maximum size in bytes of a single log file before rotation (2 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Number of rotated backup files retained alongside [`LOG_FILE_NAME`] (`sealbox.log.1` and `.2`,
/// giving at most 3 files / <= 6 MiB total on disk).
pub const MAX_ROTATED_FILES: usize = 2;

/// Maximum character count preserved per formatted log message or panic payload.
const MAX_LOG_MESSAGE_CHARS: usize = 2048;

/// Maximum bounded attempts for the panic hook to acquire the logger sink lock without deadlocking.
const PANIC_LOCK_RETRIES: usize = 10;

/// Delay between panic-hook `try_lock()` retries when another thread is mid-write.
const PANIC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(2);

static GLOBAL_LOGGER: OnceLock<SealBoxLogger> = OnceLock::new();
static PANIC_HOOK_ONCE: Once = Once::new();

thread_local! {
    /// Per-thread re-entrancy guard making self-deadlock inside the logger or panic hook impossible.
    static IN_LOGGER: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;

impl ReentrancyGuard {
    fn try_enter() -> Option<Self> {
        IN_LOGGER.with(|flag| {
            if flag.get() {
                None
            } else {
                flag.set(true);
                Some(Self)
            }
        })
    }
}

impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        IN_LOGGER.with(|flag| flag.set(false));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogFilter {
    app: LevelFilter,
    other: LevelFilter,
}

impl LogFilter {
    fn from_env() -> Self {
        let raw = std::env::var("SEALBOX_LOG").ok();
        Self::parse(raw.as_deref())
    }

    fn parse(spec: Option<&str>) -> Self {
        let Some(token) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::default_levels();
        };
        match token.to_ascii_lowercase().as_str() {
            "off" | "none" | "0" => Self {
                app: LevelFilter::Off,
                other: LevelFilter::Off,
            },
            "error" => Self {
                app: LevelFilter::Error,
                other: LevelFilter::Error,
            },
            "warn" | "warning" => Self {
                app: LevelFilter::Warn,
                other: LevelFilter::Warn,
            },
            "info" => Self {
                app: LevelFilter::Info,
                other: LevelFilter::Warn,
            },
            "debug" => Self {
                app: LevelFilter::Debug,
                other: LevelFilter::Info,
            },
            "trace" => Self {
                app: LevelFilter::Trace,
                other: LevelFilter::Debug,
            },
            _ => Self::default_levels(),
        }
    }

    const fn default_levels() -> Self {
        Self {
            app: LevelFilter::Info,
            other: LevelFilter::Warn,
        }
    }

    fn is_enabled(self, metadata: &Metadata<'_>) -> bool {
        let limit = if is_app_target(metadata.target()) {
            self.app
        } else {
            self.other
        };
        metadata.level() <= limit
    }

    fn max_level(self) -> LevelFilter {
        self.app.max(self.other)
    }

    fn is_off(self) -> bool {
        self.app == LevelFilter::Off && self.other == LevelFilter::Off
    }
}

fn is_app_target(target: &str) -> bool {
    target == "sealbox"
        || target == "sealbox_desktop"
        || target.starts_with("sealbox_desktop::")
        || target == "sealbox_core"
        || target.starts_with("sealbox_core::")
}

struct RotatingFileSink {
    dir: PathBuf,
    file_name: String,
    max_file_bytes: u64,
    max_rotated_files: usize,
    file: Option<File>,
    current_size: u64,
}

impl RotatingFileSink {
    fn open(
        dir: PathBuf,
        file_name: impl Into<String>,
        max_file_bytes: u64,
        max_rotated_files: usize,
    ) -> io::Result<Self> {
        let file_name = file_name.into();
        reject_symlink_io(&dir)?;
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "log directory path exists and is not a directory",
                ));
            }
        } else {
            fs::create_dir_all(&dir)?;
        }
        reject_symlink_io(&dir)?;

        let active_path = dir.join(&file_name);
        let (file, current_size) = open_append_regular_file(&active_path)?;

        let mut sink = Self {
            dir,
            file_name,
            max_file_bytes,
            max_rotated_files,
            file: Some(file),
            current_size,
        };

        if sink.max_file_bytes > 0 && sink.current_size >= sink.max_file_bytes {
            sink.rotate();
        }

        Ok(sink)
    }

    fn active_path(&self) -> PathBuf {
        self.dir.join(&self.file_name)
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        self.dir.join(format!("{}.{index}", self.file_name))
    }

    fn write_line(&mut self, line: &str) {
        let bytes = line.as_bytes();
        if self.max_file_bytes > 0
            && self.current_size > 0
            && self.current_size.saturating_add(bytes.len() as u64) > self.max_file_bytes
        {
            self.rotate();
        }

        if self.file.is_none() {
            if let Ok((file, size)) = open_append_regular_file(&self.active_path()) {
                self.file = Some(file);
                self.current_size = size;
            } else {
                return;
            }
        }

        if let Some(file) = self.file.as_mut() {
            if file.write_all(bytes).is_ok() {
                self.current_size = self.current_size.saturating_add(bytes.len() as u64);
                let _ = file.flush();
            }
        }
    }

    fn flush(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    fn rotate(&mut self) {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
        }

        let active = self.active_path();
        if self.max_rotated_files == 0 {
            if reject_symlink_io(&active).is_ok() {
                if let Ok(file) = open_truncate_regular_file(&active) {
                    self.file = Some(file);
                    self.current_size = 0;
                    return;
                }
            }
        } else {
            let oldest = self.rotated_path(self.max_rotated_files);
            if fs::symlink_metadata(&oldest).is_ok() && reject_symlink_io(&oldest).is_ok() {
                let _ = fs::remove_file(&oldest);
            }

            for idx in (1..self.max_rotated_files).rev() {
                let src = self.rotated_path(idx);
                let dst = self.rotated_path(idx + 1);
                if fs::symlink_metadata(&src).is_ok()
                    && reject_symlink_io(&src).is_ok()
                    && reject_symlink_io(&dst).is_ok()
                {
                    let _ = fs::rename(&src, &dst);
                }
            }

            let first = self.rotated_path(1);
            if fs::symlink_metadata(&active).is_ok()
                && reject_symlink_io(&active).is_ok()
                && reject_symlink_io(&first).is_ok()
            {
                let _ = fs::rename(&active, &first);
            }
        }

        if let Ok((file, size)) = open_append_regular_file(&active) {
            self.file = Some(file);
            self.current_size = size;
        } else {
            self.current_size = 0;
        }
    }
}

fn reject_symlink_io(path: &Path) -> io::Result<()> {
    reject_if_symlink_or_reparse(path)
        .map_err(|err| io::Error::new(io::ErrorKind::PermissionDenied, err.to_string()))
}

fn verify_opened_regular_file(file: &File) -> io::Result<u64> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log target is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to write to reparse point log file",
            ));
        }
    }
    Ok(meta.len())
}

fn open_append_regular_file(path: &Path) -> io::Result<(File, u64)> {
    reject_symlink_io(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log file path exists and is not a regular file",
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    let size = verify_opened_regular_file(&file)?;
    Ok((file, size))
}

fn open_truncate_regular_file(path: &Path) -> io::Result<File> {
    reject_symlink_io(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    let _ = verify_opened_regular_file(&file)?;
    Ok(file)
}

struct SealBoxLogger {
    filter: LogFilter,
    mirror_stderr: bool,
    sink: Mutex<Option<RotatingFileSink>>,
}

impl SealBoxLogger {
    fn write_panic_line(&self, line: &str) {
        if self.filter.is_off() {
            return;
        }
        let Some(_guard) = ReentrancyGuard::try_enter() else {
            return;
        };
        for attempt in 0..PANIC_LOCK_RETRIES {
            match self.sink.try_lock() {
                Ok(mut guard) => {
                    if let Some(sink) = guard.as_mut() {
                        sink.write_line(line);
                        sink.flush();
                    }
                    return;
                }
                Err(TryLockError::Poisoned(poisoned)) => {
                    let mut guard = poisoned.into_inner();
                    if let Some(sink) = guard.as_mut() {
                        sink.write_line(line);
                        sink.flush();
                    }
                    return;
                }
                Err(TryLockError::WouldBlock) => {
                    if attempt + 1 < PANIC_LOCK_RETRIES {
                        std::thread::sleep(PANIC_LOCK_RETRY_DELAY);
                    }
                }
            }
        }
    }
}

impl Log for SealBoxLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.is_enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let Some(_guard) = ReentrancyGuard::try_enter() else {
            return;
        };

        let raw_msg = record.args().to_string();
        let clean_msg = sanitize_log_text(&raw_msg);
        let line = format_log_line(SystemTime::now(), record.level(), record.target(), &clean_msg);

        {
            let mut guard = self
                .sink
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(sink) = guard.as_mut() {
                sink.write_line(&line);
            }
        }

        if self.mirror_stderr {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(line.as_bytes());
            let _ = stderr.flush();
        }
    }

    fn flush(&self) {
        let Some(_guard) = ReentrancyGuard::try_enter() else {
            return;
        };
        {
            let mut guard = self
                .sink
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(sink) = guard.as_mut() {
                sink.flush();
            }
        }
        if self.mirror_stderr {
            let _ = io::stderr().flush();
        }
    }
}

/// Initializes SealBox Desktop's lightweight rotating local logger and installs the synchronous
/// crash panic hook.
///
/// - Controlled via `SEALBOX_LOG` (`off`, `error`, `warn`, `info`, `debug`, `trace`; defaults to
///   `info` for SealBox targets and `warn` for third-party crates).
/// - Writes bounded logs (2 MiB x 3 files) to [`default_log_dir`] and mirrors output to `stderr`
///   in debug builds so the attached dev console displays live diagnostics.
/// - Never fails startup: if the log directory is read-only or fails symlink validation, degrades
///   cleanly and returns `None`.
pub fn init_logging() -> Option<PathBuf> {
    let filter = LogFilter::from_env();
    let mirror_stderr = cfg!(debug_assertions) && !filter.is_off();

    let (sink, active_path) = if filter.is_off() {
        (None, None)
    } else {
        let log_dir = default_log_dir();
        let target_path = log_dir.join(LOG_FILE_NAME);
        match RotatingFileSink::open(
            log_dir,
            LOG_FILE_NAME,
            MAX_LOG_FILE_BYTES,
            MAX_ROTATED_FILES,
        ) {
            Ok(sink) => (Some(sink), Some(target_path)),
            Err(err) => {
                if mirror_stderr {
                    let _ = writeln!(
                        io::stderr(),
                        "sealbox-desktop: file logging unavailable (kind={:?}); continuing without log file",
                        err.kind()
                    );
                }
                (None, None)
            }
        }
    };

    let logger = GLOBAL_LOGGER.get_or_init(|| SealBoxLogger {
        filter,
        mirror_stderr,
        sink: Mutex::new(sink),
    });

    if log::set_logger(logger).is_ok() {
        log::set_max_level(logger.filter.max_level());
    }

    install_panic_hook();
    active_path
}

fn install_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current();
            let thread_name = thread.name().unwrap_or("<unnamed>");
            let location = info
                .location()
                .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()));
            let payload = panic_payload_as_str(info.payload());
            let line = format_panic_record(
                SystemTime::now(),
                thread_name,
                location.as_deref(),
                payload,
            );
            if let Some(logger) = GLOBAL_LOGGER.get() {
                logger.write_panic_line(&line);
            }
            prev_hook(info);
        }));
    });
}

fn panic_payload_as_str(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "<non-string panic payload>"
    }
}

fn format_panic_record(
    now: SystemTime,
    thread_name: &str,
    location: Option<&str>,
    payload: &str,
) -> String {
    let safe_thread = sanitize_log_text(thread_name);
    let safe_loc = location
        .map(redact_home_in_text)
        .unwrap_or_else(|| "<unknown>".to_string());
    let safe_payload = redact_home_in_text(payload);
    let msg = format!("PANIC in thread '{safe_thread}' at {safe_loc}: {safe_payload}");
    format_log_line(now, Level::Error, "sealbox_desktop::panic", &msg)
}

fn format_log_line(now: SystemTime, level: Level, target: &str, message: &str) -> String {
    let ts = format_utc_timestamp(now);
    let level_tag = match level {
        Level::Error => "ERROR",
        Level::Warn => "WARN ",
        Level::Info => "INFO ",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    };
    format!("{ts} [{level_tag}] [{target}] {message}\n")
}

fn format_utc_timestamp(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    format_unix_millis_utc(dur.as_secs(), dur.subsec_millis())
}

/// Formats `(secs, millis)` since `1970-01-01T00:00:00Z` as ISO-8601 UTC without external crates
/// using Howard Hinnant's civil-from-days algorithm.
fn format_unix_millis_utc(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{:03}Z",
        millis.min(999)
    )
}

/// Folds user home directory prefixes (`%USERPROFILE%` / `$HOME`) in `path` to `~` and scrubs
/// control characters. Intended exclusively for application/runtime paths (log file, `7z.dll`),
/// never for raw user archive filenames.
pub(crate) fn redact_path_for_log(path: &Path) -> String {
    let homes = active_home_prefixes();
    let home_refs: Vec<&str> = homes.iter().map(String::as_str).collect();
    redact_path_for_log_with_homes(path, &home_refs)
}

/// Folds any user home directory prefix occurring inside free-form diagnostic text (such as
/// engine loader errors or panic payloads) to `~` and sanitizes control/secret patterns.
pub(crate) fn redact_home_in_text(text: &str) -> String {
    let homes = active_home_prefixes();
    let home_refs: Vec<&str> = homes.iter().map(String::as_str).collect();
    redact_home_in_text_with_homes(text, &home_refs)
}

/// Produces a privacy-safe diagnostic summary of a [`SealBoxError`] containing only error
/// category, engine status code, or OS error kind — never raw user archive paths or secrets.
pub(crate) fn summarize_error_for_log(err: &SealBoxError) -> String {
    match err {
        SealBoxError::NotFound(_) => "NotFound".to_string(),
        SealBoxError::UnsupportedFormat(_) => "UnsupportedFormat".to_string(),
        SealBoxError::PasswordRequired => "PasswordRequired".to_string(),
        SealBoxError::InvalidPassword => "InvalidPassword".to_string(),
        SealBoxError::UnsafePath(_) => "UnsafePath".to_string(),
        SealBoxError::Cancelled => "Cancelled".to_string(),
        SealBoxError::LimitExceeded(_) => "LimitExceeded".to_string(),
        SealBoxError::CorruptArchive(_) => "CorruptArchive".to_string(),
        SealBoxError::MissingVolume(_) => "MissingVolume".to_string(),
        SealBoxError::Vault(_) => "VaultError".to_string(),
        SealBoxError::Engine { code, .. } => format!("EngineError(code={code})"),
        SealBoxError::Io(io_err) => match io_err.raw_os_error() {
            Some(os_code) => format!("IoError(kind={:?}, os={os_code})", io_err.kind()),
            None => format!("IoError(kind={:?})", io_err.kind()),
        },
    }
}

/// Collapses newlines/control bytes to prevent log forging, masks accidental `password=` /
/// `secret=` / `token=` assignments as defense-in-depth, and bounds line length cleanly on
/// UTF-8 character boundaries.
pub(crate) fn sanitize_log_text(raw: &str) -> String {
    let mut single_line = String::with_capacity(raw.len().min(MAX_LOG_MESSAGE_CHARS + 32));
    let mut truncated = false;

    for (chars_written, ch) in raw.chars().enumerate() {
        if chars_written >= MAX_LOG_MESSAGE_CHARS {
            truncated = true;
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            single_line.push(' ');
        } else {
            single_line.push(ch);
        }
    }

    let masked = mask_secret_assignments(&single_line);
    if truncated {
        format!("{masked}...(truncated)")
    } else {
        masked
    }
}

fn active_home_prefixes() -> Vec<String> {
    let mut homes = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(val) = std::env::var("USERPROFILE") {
            if !val.trim().is_empty() {
                homes.push(val);
            }
        }
    }
    if let Ok(val) = std::env::var("HOME") {
        if !val.trim().is_empty() && !homes.iter().any(|existing| existing == &val) {
            homes.push(val);
        }
    }
    homes
}

fn redact_path_for_log_with_homes(path: &Path, homes: &[&str]) -> String {
    let raw = path.to_string_lossy();
    let folded = fold_home_prefix_in_path(&raw, homes);
    sanitize_log_text(&folded)
}

fn fold_home_prefix_in_path(raw: &str, homes: &[&str]) -> String {
    for home in homes {
        let trimmed_home = home.trim_end_matches(['\\', '/']);
        if trimmed_home.is_empty() {
            continue;
        }
        if let Some(rest) = strip_path_prefix_boundary(raw, trimmed_home) {
            return format!("~{rest}");
        }
    }
    raw.to_string()
}

fn redact_home_in_text_with_homes(text: &str, homes: &[&str]) -> String {
    let mut current = text.to_string();
    for home in homes {
        let trimmed_home = home.trim_end_matches(['\\', '/']);
        if trimmed_home.len() < 3 {
            continue;
        }
        current = replace_home_occurrences(&current, trimmed_home);
    }
    sanitize_log_text(&current)
}

fn replace_home_occurrences(text: &str, home: &str) -> String {
    let home_norm = normalize_match_key(home);
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;

    while idx < text.len() {
        let slice = &text[idx..];
        if let Some(matched_bytes) = match_home_prefix_len(slice, &home_norm) {
            let after = &slice[matched_bytes..];
            let boundary_ok = after.is_empty()
                || after.starts_with(['\\', '/', ' ', '\t', '"', '\'', ')', ']', ',', ';']);
            if boundary_ok {
                out.push('~');
                idx += matched_bytes;
                continue;
            }
        }
        let ch = slice.chars().next().expect("idx < text.len()");
        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

fn strip_path_prefix_boundary<'a>(raw: &'a str, home: &str) -> Option<&'a str> {
    let home_norm = normalize_match_key(home);
    let matched_bytes = match_home_prefix_len(raw, &home_norm)?;
    let rest = &raw[matched_bytes..];
    if rest.is_empty() || rest.starts_with(['\\', '/']) {
        Some(rest)
    } else {
        None
    }
}

fn normalize_match_key(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\\' {
                '/'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn match_home_prefix_len(text: &str, home_norm: &str) -> Option<usize> {
    let mut text_chars = text.char_indices();
    let mut home_chars = home_norm.chars();
    let mut matched_end = 0usize;

    for expected in &mut home_chars {
        let (byte_idx, actual) = text_chars.next()?;
        let actual_norm = if actual == '\\' {
            '/'
        } else {
            actual.to_ascii_lowercase()
        };
        if actual_norm != expected {
            return None;
        }
        matched_end = byte_idx + actual.len_utf8();
    }
    Some(matched_end)
}

fn mask_secret_assignments(input: &str) -> String {
    const SECRET_KEYS: &[&str] = &[
        "password",
        "passphrase",
        "master_key",
        "secret",
        "token",
    ];

    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched_key_len = None;
        let prev_is_ident = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident {
            for &key in SECRET_KEYS {
                let klen = key.len();
                if i + klen < lower_bytes.len() && &lower_bytes[i..i + klen] == key.as_bytes() {
                    let sep_pos = i + klen;
                    let after_key = bytes[sep_pos];
                    let is_assignment = after_key == b'='
                        || after_key == b':'
                        || (after_key == b'"'
                            && sep_pos + 1 < bytes.len()
                            && bytes[sep_pos + 1] == b':');
                    if is_assignment {
                        matched_key_len = Some(klen);
                        break;
                    }
                }
            }
        }

        if let Some(klen) = matched_key_len {
            let mut pos = i + klen;
            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
            }
            // Include `=` or `:` separator.
            pos += 1;
            // Include optional spaces immediately after `:` or `=`.
            while pos < bytes.len() && bytes[pos] == b' ' {
                pos += 1;
            }
            out.push_str(&input[i..pos]);

            if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos];
                pos += 1;
                while pos < bytes.len() && bytes[pos] != quote {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == quote {
                    pos += 1;
                }
            } else {
                while pos < bytes.len()
                    && !matches!(
                        bytes[pos],
                        b' ' | b',' | b';' | b'&' | b')' | b']' | b'}' | b'"' | b'\''
                    )
                {
                    pos += 1;
                }
            }
            out.push_str("<REDACTED>");
            i = pos;
        } else {
            let ch = input[i..].chars().next().expect("i < bytes.len()");
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "sealbox-desktop-log-{label}-{}-{nanos:x}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp log test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn log_filter_parses_env_values_and_separates_app_vs_third_party() {
        let default_filter = LogFilter::parse(None);
        assert_eq!(default_filter.app, LevelFilter::Info);
        assert_eq!(default_filter.other, LevelFilter::Warn);
        assert_eq!(LogFilter::parse(Some("")), default_filter);
        assert_eq!(LogFilter::parse(Some("invalid-level")), default_filter);

        let app_info = Metadata::builder()
            .level(Level::Info)
            .target("sealbox_desktop::worker")
            .build();
        let third_party_info = Metadata::builder()
            .level(Level::Info)
            .target("winit::platform_impl")
            .build();
        let third_party_warn = Metadata::builder()
            .level(Level::Warn)
            .target("winit::platform_impl")
            .build();

        assert!(default_filter.is_enabled(&app_info));
        assert!(!default_filter.is_enabled(&third_party_info));
        assert!(default_filter.is_enabled(&third_party_warn));

        let debug_filter = LogFilter::parse(Some(" DEBUG "));
        assert_eq!(debug_filter.app, LevelFilter::Debug);
        assert_eq!(debug_filter.other, LevelFilter::Info);
        assert!(debug_filter.is_enabled(&third_party_info));

        let off_filter = LogFilter::parse(Some("off"));
        assert!(off_filter.is_off());
        assert!(!off_filter.is_enabled(&third_party_warn));
    }

    #[test]
    fn utc_timestamp_formats_known_epochs_and_leap_day() {
        assert_eq!(format_unix_millis_utc(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_unix_millis_utc(1_700_000_000, 42),
            "2023-11-14T22:13:20.042Z"
        );
        // 2024-02-29T23:59:59.999Z
        assert_eq!(
            format_unix_millis_utc(1_709_251_199, 999),
            "2024-02-29T23:59:59.999Z"
        );
    }

    #[test]
    fn rotating_sink_enforces_size_limit_and_max_three_files() {
        let sandbox = TempDirGuard::new("rotation");
        let log_dir = sandbox.path().join("logs");

        let mut sink = RotatingFileSink::open(log_dir.clone(), LOG_FILE_NAME, 64, 2)
            .expect("open rotating sink");

        for i in 0..10 {
            sink.write_line(&format!("line-{i:02}: 0123456789abcdef0123456789\n"));
        }
        sink.flush();

        let active = log_dir.join("sealbox.log");
        let backup_1 = log_dir.join("sealbox.log.1");
        let backup_2 = log_dir.join("sealbox.log.2");
        let backup_3 = log_dir.join("sealbox.log.3");

        assert!(active.is_file(), "active sealbox.log must exist");
        assert!(backup_1.is_file(), "rotated sealbox.log.1 must exist");
        assert!(backup_2.is_file(), "rotated sealbox.log.2 must exist");
        assert!(
            !backup_3.exists(),
            "rotation must never retain more than MAX_ROTATED_FILES backups"
        );

        let active_text = fs::read_to_string(&active).unwrap();
        assert!(
            active_text.contains("line-09"),
            "most recent log line must live in active sealbox.log"
        );
        assert!(
            active_text.len() <= 64,
            "active file must stay within configured size budget"
        );
    }

    #[test]
    fn rotating_sink_rejects_directory_or_symlink_log_targets() {
        let sandbox = TempDirGuard::new("unsafe-targets");
        let log_dir = sandbox.path().join("logs");
        fs::create_dir_all(log_dir.join(LOG_FILE_NAME)).unwrap();

        // Directory colliding with sealbox.log must be rejected cleanly.
        assert!(RotatingFileSink::open(log_dir.clone(), LOG_FILE_NAME, 1024, 2).is_err());

        // Symlinked log file must be rejected when OS grants symlink creation privileges.
        let sym_dir = sandbox.path().join("sym-logs");
        fs::create_dir_all(&sym_dir).unwrap();
        let outside = sandbox.path().join("outside.txt");
        fs::write(&outside, b"victim").unwrap();
        let sym_log = sym_dir.join(LOG_FILE_NAME);
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&outside, &sym_log).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&outside, &sym_log).is_ok();
        if created {
            assert!(
                RotatingFileSink::open(sym_dir, LOG_FILE_NAME, 1024, 2).is_err(),
                "symlinked sealbox.log must be rejected"
            );
            assert_eq!(fs::read(&outside).unwrap(), b"victim");
        }
    }

    #[test]
    fn home_redaction_handles_windows_unix_and_boundary_safety() {
        let win_homes = [r"C:\Users\Alice"];
        assert_eq!(
            redact_path_for_log_with_homes(
                Path::new(r"C:\Users\Alice\AppData\Local\SealBox\logs\sealbox.log"),
                &win_homes,
            ),
            r"~\AppData\Local\SealBox\logs\sealbox.log"
        );
        assert_eq!(
            redact_path_for_log_with_homes(
                Path::new(r"c:/users/alice/AppData/Local/SealBox"),
                &win_homes,
            ),
            "~/AppData/Local/SealBox"
        );
        // Must NOT match partial username prefix (`Alice2`).
        assert_eq!(
            redact_path_for_log_with_homes(
                Path::new(r"C:\Users\Alice2\SealBox"),
                &win_homes,
            ),
            r"C:\Users\Alice2\SealBox"
        );

        let unix_homes = ["/home/alice"];
        assert_eq!(
            redact_path_for_log_with_homes(
                Path::new("/home/alice/.local/state/sealbox/logs/sealbox.log"),
                &unix_homes,
            ),
            "~/.local/state/sealbox/logs/sealbox.log"
        );

        assert_eq!(
            redact_home_in_text_with_homes(
                r"failed loading C:\Users\Alice\Tools\7z.dll (code -1)",
                &win_homes,
            ),
            r"failed loading ~\Tools\7z.dll (code -1)"
        );
    }

    #[test]
    fn sanitize_log_text_blocks_log_forging_masks_secrets_and_truncates_utf8() {
        let forged = "line1\r\n2026-01-01T00:00:00.000Z [ERROR] fake\tentry";
        let clean = sanitize_log_text(forged);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\t'));

        // Secret key-value assignments are redacted while natural phrases stay intact.
        let leaky = r#"auth failed: password=MySecret123, token="abc def", secret: xyz; invalid password"#;
        let masked = sanitize_log_text(leaky);
        assert!(!masked.contains("MySecret123"));
        assert!(!masked.contains("abc def"));
        assert!(!masked.contains("xyz"));
        assert!(masked.contains("password=<REDACTED>"));
        assert!(masked.contains("token=<REDACTED>"));
        assert!(masked.contains("secret: <REDACTED>"));
        assert!(masked.contains("invalid password"));

        // Multi-byte UTF-8 truncation must never panic on char boundary.
        let long_cn = "中".repeat(MAX_LOG_MESSAGE_CHARS + 50);
        let truncated = sanitize_log_text(&long_cn);
        assert!(truncated.ends_with("...(truncated)"));
    }

    #[test]
    fn summarize_error_for_log_never_leaks_archive_paths_or_vault_messages() {
        let secret_path = r"E:\Private\SensitiveArchive_2026.7z";
        assert_eq!(
            summarize_error_for_log(&SealBoxError::NotFound(secret_path.into())),
            "NotFound"
        );
        assert_eq!(
            summarize_error_for_log(&SealBoxError::Engine {
                code: -7,
                message: format!("failed opening {secret_path}"),
            }),
            "EngineError(code=-7)"
        );
        assert_eq!(
            summarize_error_for_log(&SealBoxError::Vault("secret db detail".into())),
            "VaultError"
        );
        let io_summary = summarize_error_for_log(&SealBoxError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            secret_path,
        )));
        assert!(!io_summary.contains("SensitiveArchive"));
        assert!(io_summary.contains("PermissionDenied"));
    }

    #[test]
    fn format_panic_record_sanitizes_payload_and_formats_structured_line() {
        let line = format_panic_record(
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            "sealbox-open",
            Some("src/main.rs:42:5"),
            "unexpected failure\npassword=supersecret",
        );
        assert!(line.starts_with("2023-11-14T22:13:20.000Z [ERROR] [sealbox_desktop::panic] "));
        assert!(line.contains("PANIC in thread 'sealbox-open' at src/main.rs:42:5:"));
        assert!(!line.contains("supersecret"));
        assert!(line.contains("password=<REDACTED>"));
        assert!(line.ends_with('\n'));
    }
}
