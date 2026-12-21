use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::fs_meta::is_symlink_or_reparse;
use crate::{Result, SealBoxError};

#[cfg(unix)]
use super::fs::current_euid;
use super::fs::{
    create_dir_exclusive, create_file_exclusive, fill_os_random, shred_and_remove_dir,
    shred_and_remove_file, try_remove_empty_dir,
};

/// Directory name prefix used for per-process SealBox staging directories.
pub const TEMP_DIR_PREFIX: &str = "sealbox-tmp-";
/// Default upper bound for synchronous zero-overwriting when shredding temporary files (64 MiB).
pub const DEFAULT_SHRED_CAP_BYTES: u64 = 64 * 1024 * 1024;

static TEMP_NAME_COUNTER: AtomicU64 = AtomicU64::new(0);


// ============================================================================
// 3. RAII Secure Temp File & Dir Manager
// ============================================================================

fn sanitize_temp_prefix(prefix: &str, fallback: &str) -> String {
    let cleaned: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(super) fn next_unique_name(prefix: &str, suffix: &str) -> String {
    let seq = TEMP_NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{nanos:x}-{seq:x}{suffix}")
}


fn process_temp_dir_name() -> &'static str {
    static DIR_NAME: OnceLock<String> = OnceLock::new();
    DIR_NAME.get_or_init(|| {
        let mut nonce = [0u8; 16];
        fill_os_random(&mut nonce);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(32);
        for b in nonce {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        format!("{TEMP_DIR_PREFIX}{}-{hex}", std::process::id())
    })
}

pub(super) fn process_temp_base_dir(base_dir: &Path) -> PathBuf {
    base_dir.join(process_temp_dir_name())
}

fn verify_secure_temp_dir(pid_dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(pid_dir)?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing to use unsafe temp staging directory: {}",
            pid_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = current_euid();
        if meta.uid() != expected_uid {
            return Err(SealBoxError::UnsafePath(format!(
                "temp staging directory not owned by current user (uid {} != {}): {}",
                meta.uid(),
                expected_uid,
                pid_dir.display()
            )));
        }
        let perms = meta.mode() & 0o777;
        if perms != 0o700 {
            return Err(SealBoxError::UnsafePath(format!(
                "temp staging directory has insecure permissions ({perms:04o}, expected 0700): {}",
                pid_dir.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn ensure_process_temp_dir(base_dir: &Path, pid_dir: &Path) -> Result<()> {
    for attempt in 0..8 {
        if !base_dir.exists() {
            fs::create_dir_all(base_dir)?;
        }

        let create_res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(pid_dir)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(pid_dir)
            }
        };

        match create_res {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(SealBoxError::Io(e)),
        }

        match verify_secure_temp_dir(pid_dir) {
            Ok(()) => return Ok(()),
            // A concurrent SecureTempDir drop may remove an empty pid_dir between create and verify.
            Err(SealBoxError::Io(e)) if e.kind() == ErrorKind::NotFound && attempt + 1 < 8 => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    unreachable!("loop always returns on the final attempt")
}


/// RAII temporary file created inside a dedicated `sealbox-tmp-<pid>` directory.
///
/// On `Drop` (or explicit `close()`), the file is overwritten with zeros (up to
/// `max_shred_bytes`, or the entire file when `None`), flushed, and unlinked.
#[derive(Debug)]
pub struct SecureTempFile {
    path: PathBuf,
    pid_dir: PathBuf,
    max_shred_bytes: Option<u64>,
    cleaned: bool,
}

impl SecureTempFile {
    /// Creates a new uniquely named `SecureTempFile` under the OS temp directory.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, "file")
    }

    /// Creates a new uniquely named `SecureTempFile` under `<base_dir>/sealbox-tmp-<pid>/`.
    pub fn new_in(base_dir: &Path) -> Result<Self> {
        Self::new_in_with_prefix(base_dir, "file")
    }

    /// Creates a new uniquely named `SecureTempFile` with a custom filename prefix under the OS temp directory.
    pub fn with_prefix(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, prefix)
    }

    /// Creates a new uniquely named `SecureTempFile` with a custom filename prefix under `<base_dir>/sealbox-tmp-<pid>-<nonce>/`.
    pub fn new_in_with_prefix(base_dir: &Path, prefix: &str) -> Result<Self> {
        let pid_dir = process_temp_base_dir(base_dir);
        let safe_prefix = sanitize_temp_prefix(prefix, "file");
        ensure_process_temp_dir(base_dir, &pid_dir)?;

        for _ in 0..64 {
            let candidate = pid_dir.join(next_unique_name(&safe_prefix, ".tmp"));
            match create_file_exclusive(&candidate) {
                Ok(_file) => {
                    return Ok(Self {
                        path: candidate,
                        pid_dir,
                        max_shred_bytes: Some(DEFAULT_SHRED_CAP_BYTES),
                        cleaned: false,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Concurrent drop may have removed an empty pid_dir between ensure and open.
                    ensure_process_temp_dir(base_dir, &pid_dir)?;
                    continue;
                }
                Err(e) => return Err(SealBoxError::Io(e)),
            }
        }

        Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique secure temporary file",
        )))
    }

    /// Configures the zero-overwrite cap (`None` overwrites the entire file regardless of size).
    pub fn with_max_shred_bytes(mut self, max_shred_bytes: Option<u64>) -> Self {
        self.max_shred_bytes = max_shred_bytes;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly shreds and deletes the temporary file, returning any I/O error.
    pub fn close(mut self) -> Result<()> {
        self.cleaned = true;
        let res = shred_and_remove_file(&self.path, self.max_shred_bytes);
        try_remove_empty_dir(&self.pid_dir);
        res
    }
}

impl Drop for SecureTempFile {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            let _ = shred_and_remove_file(&self.path, self.max_shred_bytes);
            try_remove_empty_dir(&self.pid_dir);
        }
    }
}

/// RAII temporary directory created inside a dedicated `sealbox-tmp-<pid>` directory.
///
/// On `Drop` (or explicit `close()`), all contained regular files are securely shredded with zeros
/// (without following symlinks) before removing the entire directory tree.
#[derive(Debug)]
pub struct SecureTempDir {
    path: PathBuf,
    pid_dir: PathBuf,
    max_shred_bytes: Option<u64>,
    cleaned: bool,
}

impl SecureTempDir {
    /// Creates a new uniquely named `SecureTempDir` under the OS temp directory.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, "dir")
    }

    /// Creates a new uniquely named `SecureTempDir` under `<base_dir>/sealbox-tmp-<pid>/`.
    pub fn new_in(base_dir: &Path) -> Result<Self> {
        Self::new_in_with_prefix(base_dir, "dir")
    }

    /// Creates a new uniquely named `SecureTempDir` with a custom directory prefix under the OS temp directory.
    pub fn with_prefix(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        Self::new_in_with_prefix(&base, prefix)
    }

    /// Creates a new uniquely named `SecureTempDir` with a custom directory prefix under `<base_dir>/sealbox-tmp-<pid>-<nonce>/`.
    pub fn new_in_with_prefix(base_dir: &Path, prefix: &str) -> Result<Self> {
        let pid_dir = process_temp_base_dir(base_dir);
        let safe_prefix = sanitize_temp_prefix(prefix, "dir");
        ensure_process_temp_dir(base_dir, &pid_dir)?;

        for _ in 0..64 {
            let candidate = pid_dir.join(next_unique_name(&safe_prefix, ""));
            match create_dir_exclusive(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        pid_dir,
                        max_shred_bytes: Some(DEFAULT_SHRED_CAP_BYTES),
                        cleaned: false,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    ensure_process_temp_dir(base_dir, &pid_dir)?;
                    continue;
                }
                Err(e) => return Err(SealBoxError::Io(e)),
            }
        }

        Err(SealBoxError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique secure temporary directory",
        )))
    }

    /// Configures the per-file zero-overwrite cap (`None` overwrites every file in full).
    pub fn with_max_shred_bytes(mut self, max_shred_bytes: Option<u64>) -> Self {
        self.max_shred_bytes = max_shred_bytes;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly shreds all contained files and deletes the directory tree, returning any I/O error.
    pub fn close(mut self) -> Result<()> {
        self.cleaned = true;
        let res = shred_and_remove_dir(&self.path, self.max_shred_bytes);
        try_remove_empty_dir(&self.pid_dir);
        res
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            let _ = shred_and_remove_dir(&self.path, self.max_shred_bytes);
            try_remove_empty_dir(&self.pid_dir);
        }
    }
}

fn newest_modified_time(dir: &Path, dir_meta: &fs::Metadata) -> Option<SystemTime> {
    let mut newest = dir_meta.modified().ok();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(ts) = fs::symlink_metadata(entry.path()).and_then(|meta| meta.modified()) {
                newest = Some(match newest {
                    Some(current) if current >= ts => current,
                    _ => ts,
                });
            }
        }
    }
    newest
}

/// Cleans up orphaned `sealbox-tmp-*` staging directories inside `base_dir` whose age is at least
/// `max_age_secs`, skipping the active process's own `sealbox-tmp-<current_pid>` directory.
///
/// Returns the number of stale `sealbox-tmp-*` directories successfully removed.
pub fn sweep_stale_temp_dirs(base_dir: &Path, max_age_secs: u64) -> usize {
    let entries = match fs::read_dir(base_dir) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };

    let now = SystemTime::now();
    let current_pid_dir = process_temp_dir_name();
    let legacy_pid_dir = format!("{TEMP_DIR_PREFIX}{}", std::process::id());
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };

        if !name_str.starts_with(TEMP_DIR_PREFIX)
            || name_str == current_pid_dir
            || name_str == legacy_pid_dir
        {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != current_euid() {
                continue;
            }
        }

        let is_stale = if max_age_secs == 0 {
            true
        } else {
            newest_modified_time(&path, &meta)
                .and_then(|ts| now.duration_since(ts).ok())
                .is_some_and(|age| age >= Duration::from_secs(max_age_secs))
        };

        if !is_stale {
            continue;
        }

        let _ = shred_and_remove_dir(&path, Some(DEFAULT_SHRED_CAP_BYTES));
        if !path.exists() {
            removed += 1;
        }
    }

    removed
}
