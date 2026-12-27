//! Windows-native desktop integrations for SealBox, with clean cross-platform fallback stubs
//! under `#[cfg(not(windows))]` so Linux and macOS builds compile with zero warnings.
//!
//! Provided capabilities:
//! - [`WindowsCredentialKeyring`]: OS-native master-key storage backed by Windows Credential
//!   Manager (`CredWriteW` / `CredReadW` / `CredDeleteW` / `CredFree`), scrubbing transient
//!   secret buffers immediately before freeing.
//! - [`apply_window_dark_mode`]: DWM immersive dark title-bar toggle (`DWMWA_USE_IMMERSIVE_DARK_MODE`
//!   attribute `20`, with Windows 10 1903/1909 fallback attribute `19`).
//! - [`shell_open_path`] & [`reveal_in_explorer`]: OS shell open and Explorer file reveal.
//! - [`spawn_background_temp_cleanup`]: Detached background worker for [`SecureTempDir`] shredding
//!   so UI tabs never stall on zero-overwrite cleanup.
//! - [`start_fast_drag_out`]: Zero-temp Windows OLE COM `IDataObject` + `IDropSource` supporting
//!   `CFSTR_FILEDESCRIPTORW`, `CFSTR_PREFERREDDROPEFFECT`, and lazy on-demand `CFSTR_FILECONTENTS`
//!   (`IStream`).
//! - [`copy_virtual_entries_to_clipboard`] & [`clear_virtual_clipboard_on_exit`]: Zero-temp
//!   Windows OLE virtual-file clipboard copy (`Ctrl+C` -> Explorer `Ctrl+V`) reusing the MTA
//!   `IDataObject` + `IDataObjectAsyncCapability` pipeline with clean exit-time clipboard cleanup.

use std::fmt;
use std::path::Path;

use sealbox_sdk::{
    CancelToken, KeyringProvider, Result as CoreResult, SecretPassword, SecureTempDir,
};

/// Lazy content producer for a dragged virtual archive entry.
///
/// Invoked on a background COM MTA worker thread only when the drop target actually requests
/// `CFSTR_FILECONTENTS`, bypassing `%TEMP%` staging and never blocking the Slint UI STA thread.
pub type DragContentProvider =
    Box<dyn Fn(&CancelToken) -> CoreResult<Vec<u8>> + Send + Sync>;

/// Callback invoked on a COM MTA worker thread when an async drop target calls
/// `IDataObjectAsyncCapability::StartOperation`.
pub type DragOutAsyncStartCallback = Box<dyn FnOnce() + Send>;

/// Callback invoked when an async drop target finishes or aborts via
/// `IDataObjectAsyncCapability::EndOperation` (or releases the object early).
pub type DragOutAsyncEndCallback = Box<dyn FnOnce(Result<(), String>) + Send>;

/// Lifecycle hooks and cooperative cancellation token for asynchronous OLE drag-out
/// (`IDataObjectAsyncCapability`).
#[derive(Default)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct DragOutAsyncHooks {
    pub cancel: CancelToken,
    pub on_async_start: Option<DragOutAsyncStartCallback>,
    pub on_async_end: Option<DragOutAsyncEndCallback>,
}

/// Single virtual archive entry prepared for zero-temp Windows OLE fast drag-out.
#[cfg_attr(not(windows), allow(dead_code))]
pub struct DragOutItem {
    /// Sanitized single-component file name presented to the drop target (e.g. `"report.pdf"`).
    pub filename: String,
    /// Uncompressed byte length reported in `FILEDESCRIPTORW`.
    pub size: u64,
    /// On-demand byte provider invoked only when the drop target requests file contents.
    pub provider: DragContentProvider,
}

impl fmt::Debug for DragOutItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DragOutItem")
            .field("filename", &self.filename)
            .field("size", &self.size)
            .field("provider", &"<Fn(&CancelToken)>")
            .finish()
    }
}

/// Outcome returned by [`start_fast_drag_out`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum DragOutOutcome {
    /// The drop target completed a synchronous drop (`DRAGDROP_S_DROP`).
    Dropped,
    /// The drop target (e.g. Windows Explorer) initiated an asynchronous drop via
    /// `IDataObjectAsyncCapability::StartOperation`; extraction runs on an MTA worker thread and
    /// completion is signaled through [`DragOutAsyncHooks::on_async_end`].
    AsyncStarted,
    /// The user cancelled the drag or released outside a valid drop target.
    Cancelled,
}

/// OS-native keyring provider backed by Windows Credential Manager on Windows,
/// delegating cleanly to [`sealbox_sdk::NoopKeyring`] on non-Windows targets.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCredentialKeyring;

impl WindowsCredentialKeyring {
    pub fn new() -> Self {
        Self
    }
}

impl KeyringProvider for WindowsCredentialKeyring {
    fn store_master_key(&self, vault_id: &str, secret: &SecretPassword) -> CoreResult<()> {
        platform::store_master_key(vault_id, secret)
    }

    fn load_master_key(&self, vault_id: &str) -> CoreResult<Option<SecretPassword>> {
        platform::load_master_key(vault_id)
    }

    fn delete_master_key(&self, vault_id: &str) -> CoreResult<()> {
        platform::delete_master_key(vault_id)
    }
}

#[cfg(windows)]
fn requests_no_activation(flags: u32, show: u16) -> bool {
    use windows_sys::Win32::System::Threading::STARTF_USESHOWWINDOW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SW_SHOWMINNOACTIVE, SW_SHOWNA, SW_SHOWNOACTIVATE,
    };

    flags & STARTF_USESHOWWINDOW != 0
        && matches!(
            i32::from(show),
            SW_SHOWNOACTIVATE | SW_SHOWNA | SW_SHOWMINNOACTIVE
        )
}

/// Whether the launcher explicitly requested that the first window leave focus alone.
#[cfg(windows)]
pub(crate) fn start_without_activation() -> bool {
    use windows_sys::Win32::System::Threading::{GetStartupInfoW, STARTUPINFOW};

    let mut info = STARTUPINFOW::default();
    // SAFETY: GetStartupInfoW writes one complete STARTUPINFOW into our local buffer.
    unsafe { GetStartupInfoW(&mut info) };
    requests_no_activation(info.dwFlags, info.wShowWindow)
}

/// Applies or removes the Windows DWM immersive dark title bar on the given native `HWND`.
///
/// No-op on non-Windows platforms or when `hwnd == 0`.
#[cfg(any(windows, test))]
pub fn apply_window_dark_mode(hwnd: isize, dark: bool) {
    platform::apply_window_dark_mode(hwnd, dark);
}

/// Opens `path` with the default OS application (`ShellExecuteW("open")` on Windows,
/// `open` on macOS, `xdg-open` on Linux/other Unix).
pub fn shell_open_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("cannot open empty path".into());
    }
    platform::shell_open_path(path)
}

/// Reveals `path` in the OS file manager (`explorer.exe /select, <path>` on Windows,
/// `open -R` on macOS, `xdg-open <dir>` on Linux/other Unix).
pub fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("cannot reveal empty path".into());
    }
    platform::reveal_in_explorer(path)
}

/// Copies plain UTF-8 text (such as a non-secret checksum digest) to the OS clipboard.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    platform::copy_text_to_clipboard(text)
}

/// Detach the same cleanup worker used by the shutdown tracker.
pub fn spawn_background_temp_cleanup(dir: SecureTempDir) {
    drop(spawn_background_temp_cleanup_tracked(dir));
}

/// Variant of [`spawn_background_temp_cleanup`] returning the worker [`std::thread::JoinHandle`]
/// so process shutdown can join in-flight shredders cleanly after hiding the window.
pub fn spawn_background_temp_cleanup_tracked(
    dir: SecureTempDir,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("sealbox-temp-shred".into())
        .spawn(move || {
            let _ = dir.close();
        })
        .ok()
}

/// Initiates an asynchronous-capable Windows OLE virtual-file drag-and-drop operation using
/// `CFSTR_FILEDESCRIPTORW`, on-demand `CFSTR_FILECONTENTS` (`IStream`), and
/// `IDataObjectAsyncCapability` marshaled from a COM MTA apartment so archive decompression
/// never runs on the Slint UI STA thread.
///
/// Every item filename is validated via [`sealbox_sdk::is_safe_path_component`] before
/// starting OLE drag-and-drop. On non-Windows platforms, returns an explicit unsupported error.
pub fn start_fast_drag_out(
    items: Vec<DragOutItem>,
    hooks: DragOutAsyncHooks,
) -> Result<DragOutOutcome, String> {
    platform::start_fast_drag_out(items, hooks)
}

/// Places virtual archive entries onto the Windows OLE clipboard using an MTA-marshaled
/// `IDataObject` supporting `CFSTR_FILEDESCRIPTORW`, `CFSTR_PREFERREDDROPEFFECT`
/// (`DROPEFFECT_COPY`), lazy on-demand `CFSTR_FILECONTENTS` (`IStream`), and
/// `IDataObjectAsyncCapability`.
///
/// Must be called from the UI STA thread. Explorer pulls file streams lazily on `Ctrl+V` on
/// COM MTA worker threads with zero `%TEMP%` staging and without blocking the UI thread.
/// On non-Windows platforms, returns an explicit unsupported error.
#[allow(dead_code)] // Wired into desktop Ctrl+C clipboard shortcut in wave-2.
pub fn copy_virtual_entries_to_clipboard(
    items: Vec<DragOutItem>,
    hooks: DragOutAsyncHooks,
) -> Result<(), String> {
    platform::copy_virtual_entries_to_clipboard(items, hooks)
}

/// Releases SealBox's virtual-file clipboard `IDataObject` on process exit, calling
/// `OleSetClipboard(NULL)` **only** if our data object is still the current clipboard owner
/// (`OleIsCurrentClipboard == S_OK`) so clipboard contents copied from other apps are never
/// clobbered and no dangling lazy `IStream` remains after exit.
///
/// Must be called from the same UI STA thread that called [`copy_virtual_entries_to_clipboard`].
/// No-op on non-Windows platforms or when no virtual clipboard entry is active.
#[allow(dead_code)] // Wired into desktop shutdown hook in wave-2.
pub fn clear_virtual_clipboard_on_exit() {
    platform::clear_virtual_clipboard_on_exit();
}

/// Validates a single dragged filename component against SealBox's cross-platform path-safety
/// rules and encodes it into a NUL-terminated UTF-16 `FILEDESCRIPTORW::cFileName` buffer.
#[cfg(any(windows, test))]
pub(crate) fn validate_and_encode_drag_filename(filename: &str) -> Result<[u16; 260], String> {
    if !sealbox_sdk::is_safe_path_component(filename) {
        return Err(format!(
            "unsafe drag-out filename rejected: {}",
            sealbox_sdk::sanitize_for_terminal(filename)
        ));
    }

    let mut buf = [0u16; 260];
    let mut len = 0usize;
    for unit in filename.encode_utf16() {
        // Reserve the final code unit for the mandatory NUL terminator (`MAX_PATH = 260`).
        if len >= 259 {
            return Err("drag-out filename exceeds Win32 MAX_PATH (259 UTF-16 code units)".into());
        }
        buf[len] = unit;
        len += 1;
    }
    if len == 0 {
        return Err("drag-out filename cannot be empty".into());
    }
    buf[len] = 0;
    Ok(buf)
}

#[cfg(windows)]
mod keyring;
#[cfg(windows)]
mod ole_drag;
#[cfg(windows)]
mod shell_actions;
#[cfg(not(windows))]
mod unix;

/// Unified per-OS backend namespace consumed by the cross-platform facade above: Windows
/// Credential Manager / Win32 shell / OLE COM backends on Windows, portable fallbacks elsewhere.
#[cfg(windows)]
mod platform {
    pub(super) use super::keyring::{delete_master_key, load_master_key, store_master_key};
    pub(super) use super::ole_drag::*;
    pub(super) use super::shell_actions::*;
}
#[cfg(not(windows))]
use unix as platform;

#[cfg(test)]
mod tests;
