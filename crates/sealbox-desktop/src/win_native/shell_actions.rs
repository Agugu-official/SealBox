//! Win32 shell actions: DWM immersive dark title bar, `ShellExecuteW` open, Explorer reveal,
//! and plain UTF-16 text clipboard copy.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HWND};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::core::{BOOL, w};

const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;

pub(super) fn apply_window_dark_mode(hwnd: isize, dark: bool) {
    if hwnd == 0 {
        return;
    }
    let hwnd = hwnd as HWND;
    let enabled: BOOL = i32::from(dark);
    let size = std::mem::size_of::<BOOL>() as u32;

    // SAFETY: `enabled` is a valid `BOOL` passed by pointer with exact byte length `size`.
    let hr = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&raw const enabled).cast::<c_void>(),
            size,
        )
    };
    if hr < 0 {
        // Fallback for older Windows 10 1903/1909 builds before attribute 20 was finalized.
        // SAFETY: Same valid `BOOL` pointer and length as above.
        let _ = unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
                (&raw const enabled).cast::<c_void>(),
                size,
            )
        };
    }
}

fn encode_path_wide_nul(path: &Path) -> Result<Vec<u16>, String> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err("path contains interior NUL character".into());
    }
    wide.push(0);
    Ok(wide)
}

/// Normalizes a Windows path for `explorer.exe /select,`:
/// - Resolves relative paths to absolute without adding `\\?\`.
/// - Strips `\\?\` verbatim prefixes (`\\?\UNC\server\share` -> `\\server\share`,
///   `\\?\C:\...` -> `C:\...`) because Explorer rejects verbatim prefixes.
/// - Converts forward slashes (`/`) to backslashes (`\`).
pub(super) fn normalize_explorer_path(path: &Path) -> Result<PathBuf, String> {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut wide: Vec<u16> = abs.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err("path contains interior NUL character".into());
    }

    const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const VERBATIM_UNC_PREFIX: [u16; 8] = [
        b'\\' as u16,
        b'\\' as u16,
        b'?' as u16,
        b'\\' as u16,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        b'\\' as u16,
    ];

    if wide.starts_with(&VERBATIM_UNC_PREFIX) {
        let mut stripped = Vec::with_capacity(wide.len().saturating_sub(6));
        stripped.push(b'\\' as u16);
        stripped.push(b'\\' as u16);
        stripped.extend_from_slice(&wide[8..]);
        wide = stripped;
    } else if wide.starts_with(&VERBATIM_PREFIX) {
        wide.drain(..4);
    }

    for unit in &mut wide {
        if *unit == b'/' as u16 {
            *unit = b'\\' as u16;
        }
    }

    Ok(PathBuf::from(OsString::from_wide(&wide)))
}

pub(super) fn shell_open_path(path: &Path) -> Result<(), String> {
    let path_wide = encode_path_wide_nul(path)?;

    // SAFETY: `w!("open")` and `path_wide` are NUL-terminated UTF-16 strings.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            w!("open"),
            path_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };

    // Per Win32 documentation, values <= 32 indicate an error code.
    let code = result as usize;
    if code <= 32 {
        return Err(format!("ShellExecuteW failed with error code {code}"));
    }
    Ok(())
}

pub(super) fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    let normalized = normalize_explorer_path(path)?;
    // Note: `explorer.exe` delegates to the running shell and frequently exits with code 1
    // even on success, so spawning without blocking on exit status is intentional.
    Command::new("explorer.exe")
        .arg("/select,")
        .arg(normalized)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("failed to launch explorer.exe: {err}"))
}

pub(super) fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    const CF_UNICODETEXT: u32 = 13;

    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let byte_len = wide
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| "clipboard text too large".to_string())?;

    // SAFETY: Standard Win32 clipboard sequence; `hglobal` ownership transfers to the OS
    // only when `SetClipboardData` succeeds, otherwise freed explicitly before returning.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err(format!(
                "OpenClipboard failed with Win32 error {}",
                GetLastError()
            ));
        }

        let result = (|| -> Result<(), String> {
            if EmptyClipboard() == 0 {
                return Err(format!(
                    "EmptyClipboard failed with Win32 error {}",
                    GetLastError()
                ));
            }

            let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, byte_len);
            if hglobal.is_null() {
                return Err("GlobalAlloc failed for clipboard buffer".into());
            }

            let ptr = GlobalLock(hglobal);
            if ptr.is_null() {
                GlobalFree(hglobal);
                return Err("GlobalLock failed for clipboard buffer".into());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr.cast::<u16>(), wide.len());
            GlobalUnlock(hglobal);

            if SetClipboardData(CF_UNICODETEXT, hglobal).is_null() {
                let err = GetLastError();
                GlobalFree(hglobal);
                return Err(format!("SetClipboardData failed with Win32 error {err}"));
            }
            Ok(())
        })();

        let _ = CloseClipboard();
        result
    }
}
