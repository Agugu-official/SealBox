use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::fs_meta::is_symlink_or_reparse;
use crate::{Result, SealBoxError};

/// Fills `buf` from the OS CSPRNG (panics only if the OS entropy source is unavailable).
///
/// Single choke point so modules outside `vault` never reach into `argon2`'s re-exported
/// `rand_core` directly.
pub fn fill_os_random(buf: &mut [u8]) {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    OsRng.fill_bytes(buf);
}

#[cfg(unix)]
pub(super) fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` is always safe to call and cannot fail.
    unsafe { geteuid() }
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o0100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        // Covers x86, x86_64, riscv32, riscv64, s390x, loongarch64, mips/mips64, sparc/sparc64.
        0o0400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        // Safe fallback on other Unix targets; post-open descriptor checks still reject symlinks.
        0
    }
}

#[cfg(unix)]
pub(crate) const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        // Covers x86, x86_64, arm, aarch64, powerpc/64, riscv32/64, s390x, loongarch64, m68k, etc.
        0o0004000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_eloop() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        62
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        90
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        62
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        // Covers x86, x86_64, arm, aarch64, powerpc/64, riscv32/64, s390x, loongarch64, etc.
        40
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        // Never false-positives as an OS errno; `is_symlink_open_error` falls back to `symlink_metadata`.
        -1
    }
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
#[cfg(windows)]
const WIN_FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;


pub(super) fn create_file_exclusive(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Rejects `path` with [`SealBoxError::UnsafePath`] if it already exists as a symlink or
/// Windows reparse point. Non-existent paths and normal files/directories return `Ok(())`.
pub fn reject_if_symlink_or_reparse(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(SealBoxError::UnsafePath(format!(
            "refusing to access or overwrite symlink/reparse point: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    }
}

/// Opens an existing regular file for reading without following symlinks or Windows reparse points,
/// using `O_NONBLOCK` on Unix so named pipes (FIFOs) never block indefinitely, and verifying
/// post-open handle metadata to eliminate local TOCTOU symlink/FIFO races.
pub fn open_regular_file_read_no_follow(path: &Path) -> Result<File> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(SealBoxError::NotFound(path.display().to_string()));
        }
        Err(err) => return Err(SealBoxError::Io(err)),
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing non-regular or symlink/reparse file: {}",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts.open(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SealBoxError::NotFound(path.display().to_string())
        } else if is_symlink_open_error(path, &err) {
            SealBoxError::UnsafePath(format!(
                "refusing to follow symlink/reparse point: {}",
                path.display()
            ))
        } else {
            SealBoxError::Io(err)
        }
    })?;

    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "refusing non-regular or symlink/reparse file: {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Opens an existing regular file for reading while permitting user-specified symlinks to regular
/// files, using `O_NONBLOCK` on Unix + post-open `fstat` regular-file verification so named pipes
/// (FIFOs) and device nodes can never block indefinitely.
pub(crate) fn open_regular_file_read_nonblock(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nonblock());
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("path is not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Reads an existing UTF-8 regular file into memory without following symlinks/reparse points,
/// without blocking on FIFOs, and strictly enforcing a hard byte cap (`max_bytes`).
pub fn read_regular_file_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read;

    let file = open_regular_file_read_no_follow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let initial_cap = meta.len().min(max_bytes).min(1024 * 1024) as usize;
    let mut buf = Vec::with_capacity(initial_cap);
    let mut bounded = file.take(max_bytes.saturating_add(1));
    bounded.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SealBoxError::LimitExceeded(format!(
            "file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }

    String::from_utf8(buf).map_err(|err| {
        SealBoxError::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("file '{}' is not valid UTF-8: {err}", path.display()),
        ))
    })
}

/// Opens a brand-new exclusive file (`create_new(true)`) with non-following OS flags
/// (`O_NOFOLLOW` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and optional `0o600` mode.
pub(crate) fn open_exclusive_new_file_no_follow(
    path: &Path,
    mode_0600: bool,
) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow());
        if mode_0600 {
            opts.mode(0o600);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _ = mode_0600;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("newly created file is not a regular file: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err);
        }
    }
    Ok(file)
}

/// Exclusively creates a sibling temporary file beside `target` using a 128-bit CSPRNG nonce,
/// `create_new(true)` with retry on `AlreadyExists`, non-following OS flags (`O_NOFOLLOW` /
/// `FILE_FLAG_OPEN_REPARSE_POINT`), optional Unix `0o600` permissions, and post-open regular-file
/// verification.
pub(crate) fn create_exclusive_temp_sibling(
    target: &Path,
    tag: &str,
    mode_0600: bool,
) -> Result<(PathBuf, File)> {
    const MAX_ATTEMPTS: usize = 64;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let base_name = target
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("sealbox"));
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());

    for _ in 0..MAX_ATTEMPTS {
        let mut nonce = [0u8; 16];
        fill_os_random(&mut nonce);
        let mut hex = String::with_capacity(32);
        for b in nonce {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0F) as usize] as char);
        }

        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(&base_name);
        tmp_name.push(format!(".{tag}.{hex}.tmp"));
        let candidate = match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };

        match open_exclusive_new_file_no_follow(&candidate, mode_0600) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) if is_symlink_open_error(&candidate, &e) => continue,
            Err(e) => return Err(SealBoxError::Io(e)),
        }
    }

    Err(SealBoxError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!("failed to allocate unique '{tag}' staging temporary file"),
    )))
}

/// Enforces `0o600` permissions on an existing regular file via a non-following descriptor
/// (`O_NOFOLLOW | O_NONBLOCK` + `fchmod`), rejecting symlinks and non-regular files (e.g. FIFOs)
/// with [`SealBoxError::UnsafePath`] without blocking.
#[cfg(unix)]
pub(crate) fn enforce_regular_file_mode_0600_if_present(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SealBoxError::Vault(format!(
                "failed to stat protected file before permission check: {e}"
            )));
        }
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "protected path is a symlink or non-regular file: {}",
            path.display()
        )));
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow() | unix_o_nonblock())
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if is_symlink_open_error(path, &e) => {
            return Err(SealBoxError::UnsafePath(format!(
                "refusing symlink at protected file path: {}",
                path.display()
            )));
        }
        Err(e) => {
            return Err(SealBoxError::Vault(format!(
                "failed to open protected file for permission check: {e}"
            )));
        }
    };

    let meta = file.metadata().map_err(|e| {
        SealBoxError::Vault(format!("failed to stat protected file descriptor: {e}"))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(SealBoxError::UnsafePath(format!(
            "protected path is not a regular file: {}",
            path.display()
        )));
    }
    if (meta.permissions().mode() & 0o7777) != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                SealBoxError::Vault(format!(
                    "failed to enforce 0600 permissions on protected file: {e}"
                ))
            })?;
    }
    Ok(())
}

pub(super) fn create_dir_exclusive(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn open_file_write_no_follow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn is_symlink_open_error(path: &Path, err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(unix_eloop()) {
            return true;
        }
    }
    let _ = err;
    fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m))
}

/// Clears read-only attributes on a regular file via an already-opened non-following descriptor/handle
/// (`fchmod` on Unix, `SetFileInformationByHandle` on Windows), eliminating symlink TOCTOU and FIFO hangs.
pub(super) fn clear_readonly_file_no_follow(path: &Path) -> std::io::Result<bool> {
    let pre_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Ok(false);
    }

    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(path)?
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .access_mode(WIN_FILE_READ_ATTRIBUTES | WIN_FILE_WRITE_ATTRIBUTES)
                .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?
        }
    };

    let fd_meta = file.metadata()?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Ok(false);
    }

    let mut perms = fd_meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o200);
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
        }
        file.set_permissions(perms)?;
    }
    Ok(true)
}

/// Clears read-only attributes on a directory via an already-opened non-following descriptor/handle.
fn clear_readonly_dir_no_follow(dir: &Path) {
    let Ok(pre_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_dir() {
        return;
    }

    let opened = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(dir)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .access_mode(WIN_FILE_READ_ATTRIBUTES | WIN_FILE_WRITE_ATTRIBUTES)
                .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
                .open(dir)
        }
    };
    let Ok(handle) = opened else {
        return;
    };
    let Ok(fd_meta) = handle.metadata() else {
        return;
    };
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_dir() {
        return;
    }
    let mut perms = fd_meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o700);
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
        }
        let _ = handle.set_permissions(perms);
    }
}

pub(super) fn overwrite_file_with_zeros(path: &Path, max_shred_bytes: Option<u64>) -> Result<u64> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Ok(0);
    }

    let mut file = match open_file_write_no_follow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) if is_symlink_open_error(path, &e) => return Ok(0),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            match clear_readonly_file_no_follow(path) {
                Ok(true) => match open_file_write_no_follow(path) {
                    Ok(f) => f,
                    Err(e2) if e2.kind() == ErrorKind::NotFound => return Ok(0),
                    Err(e2) if is_symlink_open_error(path, &e2) => return Ok(0),
                    Err(e2) => return Err(SealBoxError::Io(e2)),
                },
                Ok(false) => return Ok(0),
                Err(e2) if e2.kind() == ErrorKind::NotFound => return Ok(0),
                Err(e2) if is_symlink_open_error(path, &e2) => return Ok(0),
                Err(e2) => return Err(SealBoxError::Io(e2)),
            }
        }
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    // Re-verify the opened descriptor/handle itself (TOCTOU-free) before writing any zeros.
    let fd_meta = file.metadata()?;
    if is_symlink_or_reparse(&fd_meta) || !fd_meta.is_file() {
        return Ok(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.uid() != current_euid() {
            return Ok(0);
        }
    }

    let file_len = fd_meta.len();
    let target_bytes = match max_shred_bytes {
        Some(cap) => file_len.min(cap),
        None => file_len,
    };

    if target_bytes == 0 {
        return Ok(0);
    }

    file.seek(SeekFrom::Start(0))?;

    let zeros = [0u8; 16 * 1024];
    let mut remaining = target_bytes;
    while remaining > 0 {
        let chunk = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..chunk])?;
        remaining -= chunk as u64;
    }

    file.flush()?;
    let _ = file.sync_data();
    Ok(target_bytes)
}

pub(super) fn remove_symlink_entry(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(file_err) => match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SealBoxError::Io(file_err)),
        },
    }
}

pub(super) fn shred_and_remove_file(path: &Path, max_shred_bytes: Option<u64>) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&meta) {
        return remove_symlink_entry(path);
    }

    let shred_res = overwrite_file_with_zeros(path, max_shred_bytes);

    let remove_res = match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SealBoxError::Io(e)),
    };

    shred_res?;
    remove_res
}

pub(super) fn shred_and_remove_dir(dir: &Path, max_shred_bytes: Option<u64>) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SealBoxError::Io(e)),
    };

    if is_symlink_or_reparse(&meta) {
        return remove_symlink_entry(dir);
    }

    if !meta.is_dir() {
        return shred_and_remove_file(dir, max_shred_bytes);
    }

    clear_readonly_dir_no_follow(dir);

    let mut first_err: Option<SealBoxError> = None;

    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry_res in entries {
                match entry_res {
                    Ok(entry) => {
                        let child_path = entry.path();
                        let child_res = match fs::symlink_metadata(&child_path) {
                            Ok(child_meta) => {
                                if is_symlink_or_reparse(&child_meta) {
                                    remove_symlink_entry(&child_path)
                                } else if child_meta.is_dir() {
                                    shred_and_remove_dir(&child_path, max_shred_bytes)
                                } else {
                                    shred_and_remove_file(&child_path, max_shred_bytes)
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                            Err(e) => Err(SealBoxError::Io(e)),
                        };
                        if let Err(err) = child_res {
                            first_err.get_or_insert(err);
                        }
                    }
                    Err(e) => {
                        first_err.get_or_insert(SealBoxError::Io(e));
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            first_err.get_or_insert(SealBoxError::Io(e));
        }
    }

    match fs::remove_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            first_err.get_or_insert(SealBoxError::Io(e));
        }
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub(super) fn try_remove_empty_dir(dir: &Path) {
    let _ = fs::remove_dir(dir);
}
