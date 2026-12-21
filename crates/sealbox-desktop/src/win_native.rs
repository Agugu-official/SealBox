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

use sealbox_core::Result as CoreResult;
use sealbox_core::archive::CancelToken;
use sealbox_core::password::SecretPassword;
use sealbox_core::security::SecureTempDir;
use sealbox_core::sync::KeyringProvider;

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
/// delegating cleanly to [`sealbox_core::sync::NoopKeyring`] on non-Windows targets.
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

/// Moves a [`SecureTempDir`] onto a detached background worker thread so closing a nested
/// archive tab or external preview never stalls the UI thread while zero-overwriting up to
/// 64 MiB of temporary files.
///
/// If spawning a background thread fails, `dir` is dropped synchronously so sensitive files are
/// still shredded rather than leaked.
pub fn spawn_background_temp_cleanup(dir: SecureTempDir) {
    let _ = spawn_background_temp_cleanup_tracked(dir);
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
/// Every item filename is validated via [`sealbox_core::security::is_safe_path_component`] before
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
    if !sealbox_core::security::is_safe_path_component(filename) {
        return Err(format!(
            "unsafe drag-out filename rejected: {}",
            sealbox_core::security::sanitize_for_terminal(filename)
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
mod platform {
    use std::cell::RefCell;
    use std::ffi::{OsString, c_void};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, compiler_fence, fence};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};
    use std::time::Duration;

    use sealbox_core::archive::CancelToken;
    use sealbox_core::password::SecretPassword;
    use sealbox_core::{Result as CoreResult, SealBoxError};
    use windows_sys::Win32::Foundation::{
        DATA_S_SAMEFORMATETC, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS,
        DV_E_DVASPECT, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_ABORT, E_FAIL, E_INVALIDARG,
        E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, E_UNEXPECTED, ERROR_NOT_FOUND,
        GetLastError, GlobalFree, HGLOBAL, HWND, OLE_E_ADVISENOTSUPPORTED, S_FALSE, S_OK,
    };
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    use windows_sys::Win32::Security::Credentials::{
        CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_MAX_GENERIC_TARGET_NAME_LENGTH,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows_sys::Win32::System::Com::{
        DATADIR_GET, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::{
        DROPEFFECT, DROPEFFECT_COPY, DoDragDrop, OleInitialize, OleIsCurrentClipboard,
        OleSetClipboard, OleUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, CFSTR_PREFERREDDROPEFFECT, FD_ATTRIBUTES,
        FD_FILESIZE, FD_UNICODE, FILEDESCRIPTORW, SHCreateStdEnumFmtEtc, ShellExecuteW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_sys::core::{BOOL, GUID, HRESULT, IID_IUnknown, IUnknown_Vtbl, w};

    use super::{
        DragContentProvider, DragOutAsyncEndCallback, DragOutAsyncHooks,
        DragOutAsyncStartCallback, DragOutItem, DragOutOutcome, validate_and_encode_drag_filename,
    };

    const CRED_TARGET_PREFIX: &str = "SealBox/Vault/";
    const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;

    // Mouse button state flags for `IDropSource::QueryContinueDrag` (defined in `WinUser.h`).
    pub(super) const MK_LBUTTON: u32 = 0x0001;
    pub(super) const MK_RBUTTON: u32 = 0x0002;
    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLIPBRD_E_CANT_OPEN: HRESULT = 0x8004_01D0u32 as i32;

    // Standard OLE COM interface identifiers.
    pub(super) const IID_IDATA_OBJECT: GUID =
        GUID::from_u128(0x0000010e_0000_0000_c000_000000000046);
    pub(super) const IID_IDATA_OBJECT_ASYNC_CAPABILITY: GUID =
        GUID::from_u128(0x3d8b0590_f691_11d2_8ea9_006097df5bd4);
    pub(super) const IID_IDROP_SOURCE: GUID =
        GUID::from_u128(0x00000121_0000_0000_c000_000000000046);

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CreateStreamOnHGlobal(
            hglobal: HGLOBAL,
            fdeleteonrelease: BOOL,
            ppstm: *mut *mut c_void,
        ) -> HRESULT;
        fn CoInitializeEx(pvreserved: *const c_void, dwcoinit: u32) -> HRESULT;
        fn CoUninitialize();
        fn CoIncrementMTAUsage(pcookie: *mut *mut c_void) -> HRESULT;
        fn CoMarshalInterThreadInterfaceInStream(
            riid: *const GUID,
            punk: *mut c_void,
            ppstm: *mut *mut c_void,
        ) -> HRESULT;
        fn CoGetInterfaceAndReleaseStream(
            pstm: *mut c_void,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> HRESULT;
    }

    /// RAII byte buffer that volatile-zeros its memory before deallocation.
    struct ZeroizingBytes(Vec<u8>);

    impl ZeroizingBytes {
        fn from_slice(src: &[u8]) -> Self {
            Self(src.to_vec())
        }

        fn as_slice(&self) -> &[u8] {
            &self.0
        }

        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr()
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }

    impl Drop for ZeroizingBytes {
        fn drop(&mut self) {
            for byte in &mut self.0 {
                // SAFETY: `byte` is a valid, aligned mutable reference inside `self.0`.
                unsafe {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
    }

    /// RAII guard for a `CREDENTIALW` allocation returned by `CredReadW`.
    ///
    /// Scrubs the `CredentialBlob` bytes in place before invoking `CredFree`.
    struct CredGuard(*mut CREDENTIALW);

    impl Drop for CredGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `CredReadW` and remains valid until `CredFree`.
                unsafe {
                    let cred = &*self.0;
                    if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
                        let len = cred.CredentialBlobSize as usize;
                        for offset in 0..len {
                            std::ptr::write_volatile(cred.CredentialBlob.add(offset), 0);
                        }
                        compiler_fence(Ordering::SeqCst);
                    }
                    CredFree(self.0.cast_const().cast::<c_void>());
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn encode_target_name(vault_id: &str) -> CoreResult<Vec<u16>> {
        if vault_id.is_empty() || vault_id.contains('\0') {
            return Err(SealBoxError::Vault(
                "invalid vault_id for Windows Credential Manager".into(),
            ));
        }

        let target = format!("{CRED_TARGET_PREFIX}{vault_id}");
        let mut wide: Vec<u16> = target.encode_utf16().collect();
        if wide.len() > CRED_MAX_GENERIC_TARGET_NAME_LENGTH as usize {
            return Err(SealBoxError::Vault(
                "vault_id exceeds Windows Credential Manager target length limit".into(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    pub(super) fn store_master_key(vault_id: &str, secret: &SecretPassword) -> CoreResult<()> {
        let mut target_wide = encode_target_name(vault_id)?;
        let mut user_wide: Vec<u16> = "SealBox".encode_utf16().chain(std::iter::once(0)).collect();

        let mut blob = ZeroizingBytes::from_slice(secret.expose().as_bytes());
        if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
            return Err(SealBoxError::Vault(
                "master password exceeds Windows Credential Manager blob size limit".into(),
            ));
        }
        let blob_len_u32 = u32::try_from(blob.len()).map_err(|_| {
            SealBoxError::Vault("master password length overflow for Credential Manager".into())
        })?;

        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target_wide.as_mut_ptr(),
            CredentialBlobSize: blob_len_u32,
            CredentialBlob: if blob.is_empty() {
                std::ptr::null_mut()
            } else {
                blob.as_mut_ptr()
            },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user_wide.as_mut_ptr(),
            ..Default::default()
        };

        // SAFETY: All pointers in `cred` remain valid and NUL-terminated for the duration of
        // `CredWriteW`. `blob` is wiped on drop immediately after this call returns.
        let ok = unsafe { CredWriteW(&cred, 0) };
        drop(blob);

        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(SealBoxError::Vault(format!(
                "CredWriteW failed with Win32 error {err}"
            )));
        }
        Ok(())
    }

    pub(super) fn load_master_key(vault_id: &str) -> CoreResult<Option<SecretPassword>> {
        let target_wide = encode_target_name(vault_id)?;
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `target_wide` is NUL-terminated UTF-16 and `cred_ptr` is a valid out-pointer.
        let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(SealBoxError::Vault(format!(
                "CredReadW failed with Win32 error {err}"
            )));
        }

        let cred_guard = CredGuard(cred_ptr);
        if cred_guard.0.is_null() {
            return Ok(None);
        }

        // SAFETY: `CredReadW` succeeded and `cred_guard` owns the non-null `CREDENTIALW` buffer.
        let raw = unsafe {
            let cred = &*cred_guard.0;
            if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                ZeroizingBytes::from_slice(&[])
            } else {
                let len = cred.CredentialBlobSize as usize;
                let slice = std::slice::from_raw_parts(cred.CredentialBlob, len);
                ZeroizingBytes::from_slice(slice)
            }
        };

        // Immediately scrub Win32 heap credential blob and invoke `CredFree`.
        drop(cred_guard);

        let secret = match std::str::from_utf8(raw.as_slice()) {
            Ok(text) => SecretPassword::new(text),
            Err(_) => {
                drop(raw);
                return Err(SealBoxError::Vault(
                    "stored Windows Credential Manager entry is not valid UTF-8".into(),
                ));
            }
        };
        drop(raw);
        Ok(Some(secret))
    }

    pub(super) fn delete_master_key(vault_id: &str) -> CoreResult<()> {
        let target_wide = encode_target_name(vault_id)?;

        // SAFETY: `target_wide` is a valid NUL-terminated UTF-16 target name.
        let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(());
            }
            return Err(SealBoxError::Vault(format!(
                "CredDeleteW failed with Win32 error {err}"
            )));
        }
        Ok(())
    }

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

    // ========================================================================
    // Windows OLE Virtual-File Fast Drag-Out (`IDataObject` + `IDropSource`)
    // ========================================================================

    /// ABI-exact Win32 `STGMEDIUM` union (every Win32 variant is pointer-sized).
    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)] // Fields are read across the Win32 COM ABI by OLE drop targets.
    pub(super) union StgMediumUnion {
        pub(super) h_global: HGLOBAL,
        pub(super) pstm: *mut c_void,
    }

    /// ABI-exact Win32 `STGMEDIUM` struct (avoids requiring `Win32_Graphics_Gdi` feature gate).
    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)] // Fields are read across the Win32 COM ABI by OLE drop targets.
    pub(super) struct StgMedium {
        pub(super) tymed: u32,
        pub(super) u: StgMediumUnion,
        pub(super) p_unk_for_release: *mut c_void,
    }

    impl Default for StgMedium {
        fn default() -> Self {
            Self {
                tymed: 0,
                u: StgMediumUnion {
                    h_global: std::ptr::null_mut(),
                },
                p_unk_for_release: std::ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    #[allow(dead_code)] // Function pointers are dispatched across the Win32 COM ABI.
    pub(super) struct IDataObjectVtbl {
        pub(super) base: IUnknown_Vtbl,
        pub(super) get_data: unsafe extern "system" fn(
            this: *mut c_void,
            pformatetc_in: *const FORMATETC,
            pmedium: *mut StgMedium,
        ) -> HRESULT,
        pub(super) get_data_here: unsafe extern "system" fn(
            this: *mut c_void,
            pformatetc: *const FORMATETC,
            pmedium: *mut StgMedium,
        ) -> HRESULT,
        pub(super) query_get_data:
            unsafe extern "system" fn(this: *mut c_void, pformatetc: *const FORMATETC) -> HRESULT,
        pub(super) get_canonical_format_etc: unsafe extern "system" fn(
            this: *mut c_void,
            pformatetc_in: *const FORMATETC,
            pformatetc_out: *mut FORMATETC,
        ) -> HRESULT,
        pub(super) set_data: unsafe extern "system" fn(
            this: *mut c_void,
            pformatetc: *const FORMATETC,
            pmedium: *const StgMedium,
            frelease: BOOL,
        ) -> HRESULT,
        pub(super) enum_format_etc: unsafe extern "system" fn(
            this: *mut c_void,
            dwdirection: u32,
            ppenum_format_etc: *mut *mut c_void,
        ) -> HRESULT,
        pub(super) d_advise: unsafe extern "system" fn(
            this: *mut c_void,
            pformatetc: *const FORMATETC,
            advf: u32,
            padv_sink: *mut c_void,
            pdw_connection: *mut u32,
        ) -> HRESULT,
        pub(super) d_unadvise:
            unsafe extern "system" fn(this: *mut c_void, dw_connection: u32) -> HRESULT,
        pub(super) enum_d_advise: unsafe extern "system" fn(
            this: *mut c_void,
            ppenum_advise: *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    #[allow(dead_code)] // Function pointers are dispatched across the Win32 COM ABI.
    pub(super) struct IDataObjectAsyncCapabilityVtbl {
        pub(super) base: IUnknown_Vtbl,
        pub(super) set_async_mode:
            unsafe extern "system" fn(this: *mut c_void, f_do_op_async: BOOL) -> HRESULT,
        pub(super) get_async_mode:
            unsafe extern "system" fn(this: *mut c_void, pf_is_op_async: *mut BOOL) -> HRESULT,
        pub(super) start_operation:
            unsafe extern "system" fn(this: *mut c_void, pbc_reserved: *mut c_void) -> HRESULT,
        pub(super) in_operation:
            unsafe extern "system" fn(this: *mut c_void, pf_in_async_op: *mut BOOL) -> HRESULT,
        pub(super) end_operation: unsafe extern "system" fn(
            this: *mut c_void,
            h_result: HRESULT,
            pbc_reserved: *mut c_void,
            dw_effects: u32,
        ) -> HRESULT,
    }

    #[repr(C)]
    #[allow(dead_code)] // Function pointers are dispatched across the Win32 COM ABI.
    pub(super) struct IDropSourceVtbl {
        pub(super) base: IUnknown_Vtbl,
        pub(super) query_continue_drag: unsafe extern "system" fn(
            this: *mut c_void,
            f_escape_pressed: BOOL,
            grf_key_state: u32,
        ) -> HRESULT,
        pub(super) give_feedback:
            unsafe extern "system" fn(this: *mut c_void, dw_effect: DROPEFFECT) -> HRESULT,
    }

    /// Prefix of the COM `IStream` vtable used to clamp logical stream size (and read in tests).
    #[repr(C)]
    #[allow(dead_code)] // Padding slots preserve exact COM `IStream` vtable offsets.
    pub(super) struct IStreamVtblHead {
        pub(super) base: IUnknown_Vtbl,
        #[cfg(test)]
        pub(super) read: unsafe extern "system" fn(
            this: *mut c_void,
            pv: *mut c_void,
            cb: u32,
            pcb_read: *mut u32,
        ) -> HRESULT,
        #[cfg(not(test))]
        _read: *const c_void,
        _write: *const c_void,
        _seek: *const c_void,
        pub(super) set_size:
            unsafe extern "system" fn(this: *mut c_void, lib_new_size: u64) -> HRESULT,
    }

    /// COM `IEnumFORMATETC` vtable layout used in unit tests to verify `EnumFormatEtc` entries.
    #[cfg(test)]
    #[repr(C)]
    #[allow(dead_code)] // Full COM vtable preserves exact slot layout.
    pub(super) struct IEnumFormatEtcVtbl {
        pub(super) base: IUnknown_Vtbl,
        pub(super) next: unsafe extern "system" fn(
            this: *mut c_void,
            celt: u32,
            rgelt: *mut FORMATETC,
            pcelt_fetched: *mut u32,
        ) -> HRESULT,
        pub(super) skip: unsafe extern "system" fn(this: *mut c_void, celt: u32) -> HRESULT,
        pub(super) reset: unsafe extern "system" fn(this: *mut c_void) -> HRESULT,
        pub(super) clone:
            unsafe extern "system" fn(this: *mut c_void, ppenum: *mut *mut c_void) -> HRESULT,
    }

    #[derive(Clone, Copy)]
    pub(super) struct VirtualFileFormats {
        pub(super) file_descriptor: u16,
        pub(super) file_contents: u16,
        pub(super) preferred_drop_effect: u16,
    }

    fn guid_eq(a: GUID, b: GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    struct ValidatedDragMeta {
        c_file_name: [u16; 260],
        size: u64,
    }

    struct AsyncCallbacks {
        on_start: Option<DragOutAsyncStartCallback>,
        on_end: Option<DragOutAsyncEndCallback>,
    }

    #[repr(C)]
    struct VirtualFileDataObject {
        #[allow(dead_code)] // Offset-0 COM vtable pointer for `IDataObject`.
        vtbl: *const IDataObjectVtbl,
        #[allow(dead_code)] // Secondary COM vtable pointer for `IDataObjectAsyncCapability`.
        async_vtbl: *const IDataObjectAsyncCapabilityVtbl,
        ref_count: AtomicU32,
        async_mode: AtomicBool,
        in_operation: AtomicBool,
        async_started: Arc<AtomicBool>,
        cf_file_descriptor: u16,
        cf_file_contents: u16,
        cf_preferred_drop_effect: u16,
        descriptors: Vec<ValidatedDragMeta>,
        providers: Vec<DragContentProvider>,
        cancel: CancelToken,
        callbacks: Mutex<AsyncCallbacks>,
    }

    impl Drop for VirtualFileDataObject {
        fn drop(&mut self) {
            if self.in_operation.swap(false, Ordering::AcqRel) {
                let on_end = self.callbacks.lock().ok().and_then(|mut g| g.on_end.take());
                if let Some(cb) = on_end {
                    let res = if self.cancel.is_cancelled() {
                        Err("已取消后台拖出操作".into())
                    } else {
                        Err("后台拖出未收到目标完成通知".into())
                    };
                    cb(res);
                }
            }
        }
    }

    #[repr(C)]
    struct DropSourceObject {
        #[allow(dead_code)] // Offset-0 COM vtable pointer read by Win32 OLE.
        vtbl: *const IDropSourceVtbl,
        ref_count: AtomicU32,
    }

    static DATA_OBJECT_VTBL: IDataObjectVtbl = IDataObjectVtbl {
        base: IUnknown_Vtbl {
            QueryInterface: data_object_query_interface,
            AddRef: data_object_add_ref,
            Release: data_object_release,
        },
        get_data: data_object_get_data,
        get_data_here: data_object_get_data_here,
        query_get_data: data_object_query_get_data,
        get_canonical_format_etc: data_object_get_canonical_format_etc,
        set_data: data_object_set_data,
        enum_format_etc: data_object_enum_format_etc,
        d_advise: data_object_d_advise,
        d_unadvise: data_object_d_unadvise,
        enum_d_advise: data_object_enum_d_advise,
    };

    static ASYNC_CAP_VTBL: IDataObjectAsyncCapabilityVtbl = IDataObjectAsyncCapabilityVtbl {
        base: IUnknown_Vtbl {
            QueryInterface: async_cap_query_interface,
            AddRef: async_cap_add_ref,
            Release: async_cap_release,
        },
        set_async_mode: async_cap_set_async_mode,
        get_async_mode: async_cap_get_async_mode,
        start_operation: async_cap_start_operation,
        in_operation: async_cap_in_operation,
        end_operation: async_cap_end_operation,
    };

    static DROP_SOURCE_VTBL: IDropSourceVtbl = IDropSourceVtbl {
        base: IUnknown_Vtbl {
            QueryInterface: drop_source_query_interface,
            AddRef: drop_source_add_ref,
            Release: drop_source_release,
        },
        query_continue_drag: drop_source_query_continue_drag,
        give_feedback: drop_source_give_feedback,
    };

    /// Owning RAII wrapper for a raw COM interface pointer that invokes `IUnknown::Release` on drop.
    pub(super) struct ComPtr(*mut c_void);

    impl ComPtr {
        pub(super) fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` points to a COM object whose first pointer is an `IUnknown_Vtbl`.
                unsafe {
                    let vtbl = *self.0.cast::<*const IUnknown_Vtbl>();
                    ((*vtbl).Release)(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// RAII guard balancing `OleInitialize(NULL)` with `OleUninitialize()`.
    pub(super) struct OleInitGuard;

    impl OleInitGuard {
        pub(super) fn init() -> Result<Self, String> {
            // SAFETY: Standard Win32 STA OLE initialization on the calling UI thread.
            let hr = unsafe { OleInitialize(std::ptr::null()) };
            // Both `S_OK` and `S_FALSE` increment the thread's OLE init refcount and require
            // a matching `OleUninitialize()` call.
            if hr == S_OK || hr == S_FALSE {
                Ok(Self)
            } else {
                Err(format!(
                    "OleInitialize failed with HRESULT 0x{:08X}",
                    hr as u32
                ))
            }
        }
    }

    impl Drop for OleInitGuard {
        fn drop(&mut self) {
            // SAFETY: Balances the `OleInitialize` call that returned `S_OK` or `S_FALSE`.
            unsafe {
                OleUninitialize();
            }
        }
    }

    fn build_file_group_descriptor_hglobal(
        descriptors: &[ValidatedDragMeta],
    ) -> Result<HGLOBAL, HRESULT> {
        let count = descriptors.len();
        let c_items = u32::try_from(count).map_err(|_| E_OUTOFMEMORY)?;
        let header_size = std::mem::size_of::<u32>();
        let desc_size = std::mem::size_of::<FILEDESCRIPTORW>();
        let total_size = count
            .checked_mul(desc_size)
            .and_then(|bytes| bytes.checked_add(header_size))
            .ok_or(E_OUTOFMEMORY)?;

        // SAFETY: Allocates a movable, zero-initialized global memory block for COM transfer.
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_size) };
        if hglobal.is_null() {
            return Err(E_OUTOFMEMORY);
        }

        // SAFETY: `hglobal` is a non-null movable handle allocated above.
        let base_ptr = unsafe { GlobalLock(hglobal) };
        if base_ptr.is_null() {
            unsafe {
                GlobalFree(hglobal);
            }
            return Err(E_OUTOFMEMORY);
        }

        let byte_ptr = base_ptr.cast::<u8>();
        // SAFETY: `byte_ptr` points to `header_size + count * desc_size` writable bytes.
        // `FILEGROUPDESCRIPTORW` and `FILEDESCRIPTORW` are `#[repr(C, packed(1))]`, so
        // `write_unaligned` preserves exact Win32 ABI layout without alignment UB.
        unsafe {
            std::ptr::write_unaligned(byte_ptr.cast::<u32>(), c_items);
            for (idx, meta) in descriptors.iter().enumerate() {
                let desc = FILEDESCRIPTORW {
                    dwFlags: (FD_ATTRIBUTES | FD_FILESIZE | FD_UNICODE) as u32,
                    dwFileAttributes: FILE_ATTRIBUTE_NORMAL,
                    nFileSizeHigh: (meta.size >> 32) as u32,
                    nFileSizeLow: meta.size as u32,
                    cFileName: meta.c_file_name,
                    ..Default::default()
                };
                let dst = byte_ptr
                    .add(header_size + idx * desc_size)
                    .cast::<FILEDESCRIPTORW>();
                std::ptr::write_unaligned(dst, desc);
            }
            GlobalUnlock(hglobal);
        }
        Ok(hglobal)
    }

    fn build_hglobal_from_bytes(bytes: &[u8]) -> Result<HGLOBAL, HRESULT> {
        if bytes.is_empty() {
            // SAFETY: Allocates a valid 0-byte movable HGLOBAL (not locked).
            let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 0) };
            if hglobal.is_null() {
                return Err(E_OUTOFMEMORY);
            }
            return Ok(hglobal);
        }

        // SAFETY: Allocates `bytes.len()` bytes in a movable global memory block.
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
        if hglobal.is_null() {
            return Err(E_OUTOFMEMORY);
        }
        // SAFETY: `hglobal` is a valid non-empty handle allocated above.
        let dst = unsafe { GlobalLock(hglobal) };
        if dst.is_null() {
            unsafe {
                GlobalFree(hglobal);
            }
            return Err(E_OUTOFMEMORY);
        }
        // SAFETY: `dst` points to `bytes.len()` writable bytes disjoint from `bytes`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
            GlobalUnlock(hglobal);
        }
        Ok(hglobal)
    }

    fn build_stream_from_bytes(bytes: &[u8]) -> Result<*mut c_void, HRESULT> {
        let mut pstm: *mut c_void = std::ptr::null_mut();
        if bytes.is_empty() {
            // `GlobalLock` returns NULL for a 0-byte `GMEM_MOVEABLE` handle; passing NULL to
            // `CreateStreamOnHGlobal` with `fDeleteOnRelease = TRUE` yields a valid empty `IStream`.
            // SAFETY: Standard OLE `CreateStreamOnHGlobal` call with valid out-pointer.
            let hr = unsafe { CreateStreamOnHGlobal(std::ptr::null_mut(), 1, &mut pstm) };
            if hr < 0 || pstm.is_null() {
                return Err(if hr < 0 { hr } else { E_FAIL });
            }
            return Ok(pstm);
        }

        let hglobal = build_hglobal_from_bytes(bytes)?;
        // SAFETY: Transfers ownership of `hglobal` to the created `IStream` (`fDeleteOnRelease = 1`).
        let hr = unsafe { CreateStreamOnHGlobal(hglobal, 1, &mut pstm) };
        if hr < 0 || pstm.is_null() {
            unsafe {
                GlobalFree(hglobal);
            }
            return Err(if hr < 0 { hr } else { E_FAIL });
        }

        // Clamp logical stream length to the exact payload size in case `GlobalSize` rounds up.
        // SAFETY: `pstm` is a valid `IStream` interface pointer returned by `CreateStreamOnHGlobal`.
        let set_size_hr = unsafe {
            let vtbl = *pstm.cast::<*const IStreamVtblHead>();
            ((*vtbl).set_size)(pstm, bytes.len() as u64)
        };
        if set_size_hr < 0 {
            unsafe {
                let vtbl = *pstm.cast::<*const IStreamVtblHead>();
                ((*vtbl).base.Release)(pstm);
            }
            return Err(set_size_hr);
        }
        Ok(pstm)
    }

    fn build_contents_medium(bytes: &[u8], prefer_stream: bool) -> Result<StgMedium, HRESULT> {
        if prefer_stream {
            let pstm = build_stream_from_bytes(bytes)?;
            Ok(StgMedium {
                tymed: TYMED_ISTREAM as u32,
                u: StgMediumUnion { pstm },
                p_unk_for_release: std::ptr::null_mut(),
            })
        } else {
            let h_global = build_hglobal_from_bytes(bytes)?;
            Ok(StgMedium {
                tymed: TYMED_HGLOBAL as u32,
                u: StgMediumUnion { h_global },
                p_unk_for_release: std::ptr::null_mut(),
            })
        }
    }

    impl VirtualFileDataObject {
        fn get_file_contents_medium(
            &self,
            idx: usize,
            requested_tymed: u32,
        ) -> Result<StgMedium, HRESULT> {
            let want_stream = (requested_tymed & (TYMED_ISTREAM as u32)) != 0;
            let want_hglobal = (requested_tymed & (TYMED_HGLOBAL as u32)) != 0;
            if !want_stream && !want_hglobal {
                return Err(DV_E_TYMED);
            }
            if self.cancel.is_cancelled() {
                return Err(E_ABORT);
            }

            let provider = self.providers.get(idx).ok_or(DV_E_LINDEX)?;
            let bytes = provider(&self.cancel).map_err(|err| match err {
                SealBoxError::Cancelled => E_ABORT,
                _ => E_FAIL,
            })?;
            if self.cancel.is_cancelled() {
                return Err(E_ABORT);
            }
            // Build `IStream`/`HGLOBAL` and drop `bytes` immediately so large dragged payloads are
            // never retained alongside the OS-owned medium (preventing 2x peak RAM).
            let medium = build_contents_medium(&bytes, want_stream)?;
            drop(bytes);
            Ok(medium)
        }
    }

    /// Converts an `IDataObjectAsyncCapability*` secondary interface pointer back to the
    /// canonical `VirtualFileDataObject*` base pointer using exact `offset_of!` arithmetic.
    unsafe fn async_cap_to_base(this: *mut c_void) -> *mut VirtualFileDataObject {
        let offset = std::mem::offset_of!(VirtualFileDataObject, async_vtbl);
        // SAFETY: `this` points to the `async_vtbl` field of a live `VirtualFileDataObject`.
        unsafe { this.cast::<u8>().sub(offset).cast::<VirtualFileDataObject>() }
    }

    unsafe extern "system" fn data_object_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv_object: *mut *mut c_void,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if ppv_object.is_null() {
                return E_POINTER;
            }
            // SAFETY: Caller passed a valid out-pointer; COM requires zeroing on failure.
            unsafe {
                *ppv_object = std::ptr::null_mut();
            }
            if this.is_null() || riid.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `riid` is a valid GUID pointer and `this` is a live `VirtualFileDataObject`.
            let iid = unsafe { *riid };
            if guid_eq(iid, IID_IUnknown) || guid_eq(iid, IID_IDATA_OBJECT) {
                unsafe {
                    let obj = &*this.cast::<VirtualFileDataObject>();
                    obj.ref_count.fetch_add(1, Ordering::Relaxed);
                    *ppv_object = this;
                }
                S_OK
            } else if guid_eq(iid, IID_IDATA_OBJECT_ASYNC_CAPABILITY) {
                unsafe {
                    let base = this.cast::<VirtualFileDataObject>();
                    (*base).ref_count.fetch_add(1, Ordering::Relaxed);
                    let async_ptr = (&raw mut (*base).async_vtbl).cast::<c_void>();
                    *ppv_object = async_ptr;
                }
                S_OK
            } else {
                E_NOINTERFACE
            }
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn async_cap_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv_object: *mut *mut c_void,
    ) -> HRESULT {
        if this.is_null() {
            if !ppv_object.is_null() {
                unsafe {
                    *ppv_object = std::ptr::null_mut();
                }
            }
            return E_INVALIDARG;
        }
        unsafe { data_object_query_interface(async_cap_to_base(this).cast(), riid, ppv_object) }
    }

    unsafe extern "system" fn async_cap_add_ref(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        unsafe { data_object_add_ref(async_cap_to_base(this).cast()) }
    }

    unsafe extern "system" fn async_cap_release(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        unsafe { data_object_release(async_cap_to_base(this).cast()) }
    }

    unsafe extern "system" fn async_cap_set_async_mode(
        this: *mut c_void,
        f_do_op_async: BOOL,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `this` is a valid `IDataObjectAsyncCapability*` sub-object pointer.
            let obj = unsafe { &*async_cap_to_base(this) };
            obj.async_mode.store(f_do_op_async != 0, Ordering::Release);
            S_OK
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn async_cap_get_async_mode(
        this: *mut c_void,
        pf_is_op_async: *mut BOOL,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if pf_is_op_async.is_null() {
                return E_POINTER;
            }
            if this.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `this` and `pf_is_op_async` were validated non-null above.
            let obj = unsafe { &*async_cap_to_base(this) };
            let enabled = obj.async_mode.load(Ordering::Acquire);
            unsafe {
                *pf_is_op_async = i32::from(enabled);
            }
            S_OK
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn async_cap_start_operation(
        this: *mut c_void,
        _pbc_reserved: *mut c_void,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `this` is a valid `IDataObjectAsyncCapability*` sub-object pointer.
            let obj = unsafe { &*async_cap_to_base(this) };
            obj.in_operation.store(true, Ordering::Release);
            obj.async_started.store(true, Ordering::Release);
            let on_start = obj.callbacks.lock().ok().and_then(|mut g| g.on_start.take());
            if let Some(cb) = on_start {
                cb();
            }
            S_OK
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn async_cap_in_operation(
        this: *mut c_void,
        pf_in_async_op: *mut BOOL,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if pf_in_async_op.is_null() {
                return E_POINTER;
            }
            if this.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `this` and `pf_in_async_op` were validated non-null above.
            let obj = unsafe { &*async_cap_to_base(this) };
            let active = obj.in_operation.load(Ordering::Acquire);
            unsafe {
                *pf_in_async_op = i32::from(active);
            }
            S_OK
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn async_cap_end_operation(
        this: *mut c_void,
        h_result: HRESULT,
        _pbc_reserved: *mut c_void,
        _dw_effects: u32,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `this` is a valid `IDataObjectAsyncCapability*` sub-object pointer.
            let obj = unsafe { &*async_cap_to_base(this) };
            obj.in_operation.store(false, Ordering::Release);
            let on_end = obj.callbacks.lock().ok().and_then(|mut g| g.on_end.take());
            if let Some(cb) = on_end {
                let res = if h_result >= 0 {
                    Ok(())
                } else if obj.cancel.is_cancelled() || h_result == E_ABORT {
                    Err("已取消后台拖出操作".into())
                } else {
                    Err(format!("后台拖出失败（HRESULT 0x{:08X}）", h_result as u32))
                };
                cb(res);
            }
            S_OK
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_add_ref(this: *mut c_void) -> u32 {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return 0;
            }
            // SAFETY: `this` points to a live heap-allocated `VirtualFileDataObject`.
            let obj = unsafe { &*this.cast::<VirtualFileDataObject>() };
            obj.ref_count
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1)
        }))
        .unwrap_or(0)
    }

    unsafe extern "system" fn data_object_release(this: *mut c_void) -> u32 {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return 0;
            }
            // SAFETY: `this` points to a live heap-allocated `VirtualFileDataObject`.
            let prev = unsafe {
                let obj = &*this.cast::<VirtualFileDataObject>();
                obj.ref_count.fetch_sub(1, Ordering::Release)
            };
            if prev == 1 {
                fence(Ordering::Acquire);
                // SAFETY: Reference count reached zero; reclaim the original `Box` allocation.
                unsafe {
                    drop(Box::from_raw(this.cast::<VirtualFileDataObject>()));
                }
                0
            } else {
                prev.saturating_sub(1)
            }
        }))
        .unwrap_or(0)
    }

    unsafe extern "system" fn data_object_get_data(
        this: *mut c_void,
        pformatetc_in: *const FORMATETC,
        pmedium: *mut StgMedium,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() || pformatetc_in.is_null() || pmedium.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `pmedium` is a valid out-pointer; initialize to empty before populating.
            unsafe {
                *pmedium = StgMedium::default();
            }

            // SAFETY: `this` and `pformatetc_in` were validated non-null above.
            let (obj, fmt) = unsafe { (&*this.cast::<VirtualFileDataObject>(), *pformatetc_in) };

            if (fmt.dwAspect & DVASPECT_CONTENT) == 0 {
                return DV_E_DVASPECT;
            }

            if fmt.cfFormat == obj.cf_file_descriptor {
                if fmt.lindex != -1 {
                    return DV_E_LINDEX;
                }
                if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                    return DV_E_TYMED;
                }
                match build_file_group_descriptor_hglobal(&obj.descriptors) {
                    Ok(h_global) => {
                        // SAFETY: `pmedium` is a valid caller-provided `StgMedium`.
                        unsafe {
                            *pmedium = StgMedium {
                                tymed: TYMED_HGLOBAL as u32,
                                u: StgMediumUnion { h_global },
                                p_unk_for_release: std::ptr::null_mut(),
                            };
                        }
                        S_OK
                    }
                    Err(hr) => hr,
                }
            } else if fmt.cfFormat == obj.cf_file_contents {
                let idx = if fmt.lindex == -1 && obj.descriptors.len() == 1 {
                    0usize
                } else {
                    match usize::try_from(fmt.lindex) {
                        Ok(index) if index < obj.descriptors.len() => index,
                        _ => return DV_E_LINDEX,
                    }
                };

                match obj.get_file_contents_medium(idx, fmt.tymed) {
                    Ok(medium) => {
                        // SAFETY: `pmedium` is a valid caller-provided `StgMedium`.
                        unsafe {
                            *pmedium = medium;
                        }
                        S_OK
                    }
                    Err(hr) => hr,
                }
            } else if fmt.cfFormat == obj.cf_preferred_drop_effect {
                if fmt.lindex != -1 {
                    return DV_E_LINDEX;
                }
                if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                    return DV_E_TYMED;
                }
                match build_hglobal_from_bytes(&DROPEFFECT_COPY.to_ne_bytes()) {
                    Ok(h_global) => {
                        // SAFETY: `pmedium` is a valid caller-provided `StgMedium`.
                        unsafe {
                            *pmedium = StgMedium {
                                tymed: TYMED_HGLOBAL as u32,
                                u: StgMediumUnion { h_global },
                                p_unk_for_release: std::ptr::null_mut(),
                            };
                        }
                        S_OK
                    }
                    Err(hr) => hr,
                }
            } else {
                DV_E_FORMATETC
            }
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_get_data_here(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _pmedium: *mut StgMedium,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| E_NOTIMPL)).unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_query_get_data(
        this: *mut c_void,
        pformatetc: *const FORMATETC,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() || pformatetc.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: Both pointers were validated non-null above.
            let (obj, fmt) = unsafe { (&*this.cast::<VirtualFileDataObject>(), *pformatetc) };

            if (fmt.dwAspect & DVASPECT_CONTENT) == 0 {
                return DV_E_DVASPECT;
            }

            if fmt.cfFormat == obj.cf_file_descriptor {
                if fmt.lindex != -1 {
                    return DV_E_LINDEX;
                }
                if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                    return DV_E_TYMED;
                }
                S_OK
            } else if fmt.cfFormat == obj.cf_file_contents {
                let valid_index = fmt.lindex == -1
                    || usize::try_from(fmt.lindex).is_ok_and(|i| i < obj.descriptors.len());
                if !valid_index {
                    return DV_E_LINDEX;
                }
                if (fmt.tymed & ((TYMED_ISTREAM | TYMED_HGLOBAL) as u32)) == 0 {
                    return DV_E_TYMED;
                }
                S_OK
            } else if fmt.cfFormat == obj.cf_preferred_drop_effect {
                if fmt.lindex != -1 {
                    return DV_E_LINDEX;
                }
                if (fmt.tymed & (TYMED_HGLOBAL as u32)) == 0 {
                    return DV_E_TYMED;
                }
                S_OK
            } else {
                DV_E_FORMATETC
            }
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_get_canonical_format_etc(
        _this: *mut c_void,
        pformatetc_in: *const FORMATETC,
        pformatetc_out: *mut FORMATETC,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if pformatetc_in.is_null() || pformatetc_out.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: Both caller-provided `FORMATETC` pointers were validated non-null above.
            unsafe {
                *pformatetc_out = *pformatetc_in;
                (*pformatetc_out).ptd = std::ptr::null_mut();
            }
            DATA_S_SAMEFORMATETC
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_set_data(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _pmedium: *const StgMedium,
        _frelease: BOOL,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| E_NOTIMPL)).unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_enum_format_etc(
        this: *mut c_void,
        dwdirection: u32,
        ppenum_format_etc: *mut *mut c_void,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if ppenum_format_etc.is_null() {
                return E_POINTER;
            }
            // SAFETY: Caller provided a valid out-pointer.
            unsafe {
                *ppenum_format_etc = std::ptr::null_mut();
            }
            if this.is_null() {
                return E_INVALIDARG;
            }
            if dwdirection != DATADIR_GET as u32 {
                return E_NOTIMPL;
            }

            // SAFETY: `this` is a valid `VirtualFileDataObject`.
            let obj = unsafe { &*this.cast::<VirtualFileDataObject>() };
            let formats = [
                FORMATETC {
                    cfFormat: obj.cf_file_descriptor,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL as u32,
                },
                FORMATETC {
                    cfFormat: obj.cf_file_contents,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT,
                    lindex: -1,
                    tymed: (TYMED_ISTREAM | TYMED_HGLOBAL) as u32,
                },
                FORMATETC {
                    cfFormat: obj.cf_preferred_drop_effect,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL as u32,
                },
            ];

            // SAFETY: `formats` contains 3 valid `FORMATETC` structs and `ppenum_format_etc` is valid.
            unsafe {
                SHCreateStdEnumFmtEtc(formats.len() as u32, formats.as_ptr(), ppenum_format_etc)
            }
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_d_advise(
        _this: *mut c_void,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padv_sink: *mut c_void,
        pdw_connection: *mut u32,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if !pdw_connection.is_null() {
                // SAFETY: Caller provided a valid out-pointer.
                unsafe {
                    *pdw_connection = 0;
                }
            }
            OLE_E_ADVISENOTSUPPORTED
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_d_unadvise(
        _this: *mut c_void,
        _dw_connection: u32,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| OLE_E_ADVISENOTSUPPORTED)).unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn data_object_enum_d_advise(
        _this: *mut c_void,
        ppenum_advise: *mut *mut c_void,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if !ppenum_advise.is_null() {
                // SAFETY: Caller provided a valid out-pointer.
                unsafe {
                    *ppenum_advise = std::ptr::null_mut();
                }
            }
            OLE_E_ADVISENOTSUPPORTED
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn drop_source_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv_object: *mut *mut c_void,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if ppv_object.is_null() {
                return E_POINTER;
            }
            // SAFETY: Caller provided a valid out-pointer.
            unsafe {
                *ppv_object = std::ptr::null_mut();
            }
            if this.is_null() || riid.is_null() {
                return E_INVALIDARG;
            }
            // SAFETY: `riid` and `this` were validated non-null above.
            let iid = unsafe { *riid };
            if guid_eq(iid, IID_IUnknown) || guid_eq(iid, IID_IDROP_SOURCE) {
                unsafe {
                    let obj = &*this.cast::<DropSourceObject>();
                    obj.ref_count.fetch_add(1, Ordering::Relaxed);
                    *ppv_object = this;
                }
                S_OK
            } else {
                E_NOINTERFACE
            }
        }))
        .unwrap_or(E_UNEXPECTED)
    }

    unsafe extern "system" fn drop_source_add_ref(this: *mut c_void) -> u32 {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return 0;
            }
            // SAFETY: `this` points to a live heap-allocated `DropSourceObject`.
            let obj = unsafe { &*this.cast::<DropSourceObject>() };
            obj.ref_count
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1)
        }))
        .unwrap_or(0)
    }

    unsafe extern "system" fn drop_source_release(this: *mut c_void) -> u32 {
        catch_unwind(AssertUnwindSafe(|| {
            if this.is_null() {
                return 0;
            }
            // SAFETY: `this` points to a live heap-allocated `DropSourceObject`.
            let prev = unsafe {
                let obj = &*this.cast::<DropSourceObject>();
                obj.ref_count.fetch_sub(1, Ordering::Release)
            };
            if prev == 1 {
                fence(Ordering::Acquire);
                // SAFETY: Reference count reached zero; reclaim the original `Box` allocation.
                unsafe {
                    drop(Box::from_raw(this.cast::<DropSourceObject>()));
                }
                0
            } else {
                prev.saturating_sub(1)
            }
        }))
        .unwrap_or(0)
    }

    unsafe extern "system" fn drop_source_query_continue_drag(
        _this: *mut c_void,
        f_escape_pressed: BOOL,
        grf_key_state: u32,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| {
            if f_escape_pressed != 0 || (grf_key_state & MK_RBUTTON) != 0 {
                DRAGDROP_S_CANCEL
            } else if (grf_key_state & MK_LBUTTON) == 0 {
                DRAGDROP_S_DROP
            } else {
                S_OK
            }
        }))
        .unwrap_or(DRAGDROP_S_CANCEL)
    }

    unsafe extern "system" fn drop_source_give_feedback(
        _this: *mut c_void,
        _dw_effect: DROPEFFECT,
    ) -> HRESULT {
        catch_unwind(AssertUnwindSafe(|| DRAGDROP_S_USEDEFAULTCURSORS))
            .unwrap_or(DRAGDROP_S_USEDEFAULTCURSORS)
    }

    pub(super) fn register_virtual_file_formats() -> Result<VirtualFileFormats, String> {
        // SAFETY: `CFSTR_FILEDESCRIPTORW`, `CFSTR_FILECONTENTS`, and `CFSTR_PREFERREDDROPEFFECT`
        // are static NUL-terminated UTF-16 constants provided by `windows-sys`.
        let cf_desc_raw = unsafe { RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) };
        let cf_cont_raw = unsafe { RegisterClipboardFormatW(CFSTR_FILECONTENTS) };
        let cf_pref_raw = unsafe { RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT) };

        let file_descriptor = u16::try_from(cf_desc_raw)
            .ok()
            .filter(|&v| v != 0)
            .ok_or_else(|| "RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) failed".to_string())?;
        let file_contents = u16::try_from(cf_cont_raw)
            .ok()
            .filter(|&v| v != 0)
            .ok_or_else(|| "RegisterClipboardFormatW(CFSTR_FILECONTENTS) failed".to_string())?;
        let preferred_drop_effect = u16::try_from(cf_pref_raw)
            .ok()
            .filter(|&v| v != 0)
            .ok_or_else(|| {
                "RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT) failed".to_string()
            })?;
        Ok(VirtualFileFormats {
            file_descriptor,
            file_contents,
            preferred_drop_effect,
        })
    }

    pub(super) fn create_virtual_file_data_object(
        items: Vec<DragOutItem>,
        hooks: DragOutAsyncHooks,
    ) -> Result<(ComPtr, VirtualFileFormats, Arc<AtomicBool>), String> {
        if items.is_empty() {
            return Err("no items provided for drag-out".into());
        }
        if i32::try_from(items.len()).is_err() {
            return Err("drag-out item count exceeds Win32 limit".into());
        }

        let mut descriptors = Vec::with_capacity(items.len());
        let mut providers = Vec::with_capacity(items.len());
        for item in items {
            let c_file_name = validate_and_encode_drag_filename(&item.filename)?;
            descriptors.push(ValidatedDragMeta {
                c_file_name,
                size: item.size,
            });
            providers.push(item.provider);
        }

        let formats = register_virtual_file_formats()?;
        let async_started = Arc::new(AtomicBool::new(false));

        let obj = Box::new(VirtualFileDataObject {
            vtbl: &raw const DATA_OBJECT_VTBL,
            async_vtbl: &raw const ASYNC_CAP_VTBL,
            ref_count: AtomicU32::new(1),
            async_mode: AtomicBool::new(true),
            in_operation: AtomicBool::new(false),
            async_started: Arc::clone(&async_started),
            cf_file_descriptor: formats.file_descriptor,
            cf_file_contents: formats.file_contents,
            cf_preferred_drop_effect: formats.preferred_drop_effect,
            descriptors,
            providers,
            cancel: hooks.cancel,
            callbacks: Mutex::new(AsyncCallbacks {
                on_start: hooks.on_async_start,
                on_end: hooks.on_async_end,
            }),
        });
        let raw = Box::into_raw(obj).cast::<c_void>();
        Ok((ComPtr(raw), formats, async_started))
    }

    pub(super) fn create_drop_source_object() -> ComPtr {
        let obj = Box::new(DropSourceObject {
            vtbl: &raw const DROP_SOURCE_VTBL,
            ref_count: AtomicU32::new(1),
        });
        ComPtr(Box::into_raw(obj).cast::<c_void>())
    }

    /// Keeps the process-wide COM Multi-Threaded Apartment (MTA) alive so asynchronous
    /// `IDataObject` calls from Windows Explorer continue executing on COM MTA worker threads
    /// after the short-lived marshaling thread exits.
    fn ensure_process_mta_alive() -> Result<(), String> {
        static MTA_READY: OnceLock<Result<(), HRESULT>> = OnceLock::new();
        let res = *MTA_READY.get_or_init(|| {
            let mut cookie: *mut c_void = std::ptr::null_mut();
            // SAFETY: `cookie` is a valid out-pointer for `CoIncrementMTAUsage`.
            let hr = unsafe { CoIncrementMTAUsage(&mut cookie) };
            if hr >= 0 { Ok(()) } else { Err(hr) }
        });
        res.map_err(|hr| format!("CoIncrementMTAUsage failed with HRESULT 0x{:08X}", hr as u32))
    }

    struct ComMtaGuard;
    impl ComMtaGuard {
        fn init() -> Result<Self, String> {
            // SAFETY: Initializes the calling worker thread in the COM MTA.
            let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED) };
            if hr == S_OK || hr == S_FALSE {
                Ok(Self)
            } else {
                Err(format!(
                    "CoInitializeEx(COINIT_MULTITHREADED) failed with HRESULT 0x{:08X}",
                    hr as u32
                ))
            }
        }
    }
    impl Drop for ComMtaGuard {
        fn drop(&mut self) {
            // SAFETY: Balances `CoInitializeEx` on this worker thread.
            unsafe {
                CoUninitialize();
            }
        }
    }

    /// Creates `VirtualFileDataObject` inside the COM MTA and marshals an `IDataObject` proxy into
    /// the calling STA thread so cross-process `GetData(CFSTR_FILECONTENTS)` RPCs from Windows
    /// Explorer execute directly on MTA RPC worker threads—never blocking the Slint UI STA thread.
    pub(super) fn create_mta_marshaled_data_object(
        items: Vec<DragOutItem>,
        hooks: DragOutAsyncHooks,
    ) -> Result<(ComPtr, VirtualFileFormats, Arc<AtomicBool>), String> {
        if items.is_empty() {
            return Err("no items provided for drag-out".into());
        }
        if i32::try_from(items.len()).is_err() {
            return Err("drag-out item count exceeds Win32 limit".into());
        }
        // Pre-validate filenames before touching COM or spawning a helper thread.
        for item in &items {
            let _ = validate_and_encode_drag_filename(&item.filename)?;
        }

        let (tx, rx) =
            mpsc::sync_channel::<Result<(usize, VirtualFileFormats, Arc<AtomicBool>), String>>(1);
        let handle = std::thread::Builder::new()
            .name("sealbox-ole-mta-marshal".into())
            .spawn(move || {
                let res = (|| {
                    let _mta = ComMtaGuard::init()?;
                    ensure_process_mta_alive()?;
                    let (obj, formats, async_started) =
                        create_virtual_file_data_object(items, hooks)?;
                    let mut pstm: *mut c_void = std::ptr::null_mut();
                    // SAFETY: `obj` is a valid MTA `IDataObject` pointer; `pstm` is a valid out-ptr.
                    let hr = unsafe {
                        CoMarshalInterThreadInterfaceInStream(
                            &IID_IDATA_OBJECT,
                            obj.as_ptr(),
                            &mut pstm,
                        )
                    };
                    // Drop our local reference now; the marshal stream holds the COM stub alive.
                    drop(obj);
                    if hr < 0 || pstm.is_null() {
                        return Err(format!(
                            "CoMarshalInterThreadInterfaceInStream failed with HRESULT 0x{:08X}",
                            hr as u32
                        ));
                    }
                    Ok((pstm as usize, formats, async_started))
                })();
                let _ = tx.send(res);
            })
            .map_err(|err| format!("failed to spawn MTA marshal thread: {err}"))?;

        let (stream_addr, formats, async_started) = rx
            .recv()
            .map_err(|_| "MTA marshal thread exited unexpectedly".to_string())??;
        let _ = handle.join();

        let mut proxy_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `stream_addr` is a valid `IStream*` returned by
        // `CoMarshalInterThreadInterfaceInStream`; this call unmarshals and releases the stream.
        let hr = unsafe {
            CoGetInterfaceAndReleaseStream(
                stream_addr as *mut c_void,
                &IID_IDATA_OBJECT,
                &mut proxy_ptr,
            )
        };
        if hr < 0 || proxy_ptr.is_null() {
            return Err(format!(
                "CoGetInterfaceAndReleaseStream failed with HRESULT 0x{:08X}",
                hr as u32
            ));
        }
        Ok((ComPtr(proxy_ptr), formats, async_started))
    }

    pub(super) fn start_fast_drag_out(
        items: Vec<DragOutItem>,
        hooks: DragOutAsyncHooks,
    ) -> Result<DragOutOutcome, String> {
        if items.is_empty() {
            return Err("no items provided for drag-out".into());
        }
        for item in &items {
            let _ = validate_and_encode_drag_filename(&item.filename)?;
        }

        // Initialize OLE FIRST so `OleUninitialize()` runs strictly AFTER all `ComPtr`s release.
        let _ole = OleInitGuard::init()?;
        let (data_obj, _formats, async_started) =
            create_mta_marshaled_data_object(items, hooks)?;
        let drop_source = create_drop_source_object();

        let mut effect: DROPEFFECT = 0;
        // SAFETY: `data_obj` (MTA proxy) and `drop_source` are valid COM interface pointers with
        // refcount >= 1, and OLE is initialized on this STA thread via `_ole`.
        let hr = unsafe {
            DoDragDrop(
                data_obj.as_ptr(),
                drop_source.as_ptr(),
                DROPEFFECT_COPY,
                &mut effect,
            )
        };

        if hr == DRAGDROP_S_DROP {
            if async_started.load(Ordering::Acquire) {
                Ok(DragOutOutcome::AsyncStarted)
            } else {
                Ok(DragOutOutcome::Dropped)
            }
        } else if hr == DRAGDROP_S_CANCEL || hr >= 0 {
            Ok(DragOutOutcome::Cancelled)
        } else {
            Err(format!(
                "DoDragDrop failed with HRESULT 0x{:08X}",
                hr as u32
            ))
        }
    }

    /// Tracks the virtual `IDataObject` currently registered on this STA thread's OLE clipboard
    /// along with the [`OleInitGuard`] keeping OLE initialized for its lifetime.
    ///
    /// Field declaration order is load-bearing: `data_obj` (`IUnknown::Release`) drops strictly
    /// before `_ole` (`OleUninitialize`).
    struct ActiveClipboardEntry {
        data_obj: ComPtr,
        _ole: OleInitGuard,
    }

    impl Drop for ActiveClipboardEntry {
        fn drop(&mut self) {
            // Only clear the system clipboard if our `IDataObject` is still the current owner;
            // never clobber data the user subsequently copied from another application.
            // SAFETY: `self.data_obj` is a live STA COM proxy and `self._ole` is still active.
            if unsafe { OleIsCurrentClipboard(self.data_obj.as_ptr()) } == S_OK {
                // SAFETY: OLE is initialized on this STA thread via `self._ole`.
                for attempt in 0..5 {
                    let hr = unsafe { OleSetClipboard(std::ptr::null_mut()) };
                    if hr != CLIPBRD_E_CANT_OPEN || attempt == 4 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    thread_local! {
        static ACTIVE_VIRTUAL_CLIPBOARD: RefCell<Option<ActiveClipboardEntry>> =
            const { RefCell::new(None) };
    }

    #[allow(dead_code)] // Called by `super::copy_virtual_entries_to_clipboard` (wave-2 wiring).
    pub(super) fn copy_virtual_entries_to_clipboard(
        items: Vec<DragOutItem>,
        hooks: DragOutAsyncHooks,
    ) -> Result<(), String> {
        if items.is_empty() {
            return Err("no items provided for virtual clipboard copy".into());
        }
        if i32::try_from(items.len()).is_err() {
            return Err("virtual clipboard item count exceeds Win32 limit".into());
        }
        for item in &items {
            let _ = validate_and_encode_drag_filename(&item.filename)?;
        }

        // Initialize OLE BEFORE constructing the STA COM proxy so `ole` outlives `data_obj`.
        let ole = OleInitGuard::init()?;
        let (data_obj, _formats, _async_started) =
            create_mta_marshaled_data_object(items, hooks)?;

        // Retry briefly if another Windows process (e.g. Clipboard History / RDP) transiently
        // holds the clipboard open.
        let mut hr = E_FAIL;
        for attempt in 0..8 {
            // SAFETY: `data_obj` is a valid STA-marshaled `IDataObject` proxy with refcount >= 1
            // and OLE is initialized on this STA thread via `ole`.
            hr = unsafe { OleSetClipboard(data_obj.as_ptr()) };
            if hr != CLIPBRD_E_CANT_OPEN || attempt == 7 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        if hr < 0 {
            // Drop `data_obj` before `ole` uninitializes OLE on this thread.
            drop(data_obj);
            drop(ole);
            return Err(format!(
                "OleSetClipboard failed with HRESULT 0x{:08X}",
                hr as u32
            ));
        }

        // Replace the STA-local active entry AFTER `OleSetClipboard` succeeds so dropping any
        // previous `ActiveClipboardEntry` observes `OleIsCurrentClipboard == S_FALSE` and leaves
        // the newly published clipboard data intact. Drop outside the `RefCell` borrow.
        let new_entry = ActiveClipboardEntry {
            data_obj,
            _ole: ole,
        };
        let previous = ACTIVE_VIRTUAL_CLIPBOARD.with(|slot| slot.borrow_mut().replace(new_entry));
        drop(previous);
        Ok(())
    }

    #[allow(dead_code)] // Called by `super::clear_virtual_clipboard_on_exit` (wave-2 wiring).
    pub(super) fn clear_virtual_clipboard_on_exit() {
        let active = ACTIVE_VIRTUAL_CLIPBOARD
            .try_with(|slot| slot.borrow_mut().take())
            .ok()
            .flatten();
        // Dropping `active` checks `OleIsCurrentClipboard`, calls `OleSetClipboard(NULL)` only if
        // our `IDataObject` is still on the clipboard, releases `data_obj`, and balances OLE init.
        drop(active);
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;
    use std::process::Command;

    use sealbox_core::Result as CoreResult;
    use sealbox_core::password::SecretPassword;
    use sealbox_core::sync::{KeyringProvider, NoopKeyring};

    use super::{DragOutAsyncHooks, DragOutItem, DragOutOutcome};

    pub(super) fn store_master_key(vault_id: &str, secret: &SecretPassword) -> CoreResult<()> {
        NoopKeyring.store_master_key(vault_id, secret)
    }

    pub(super) fn load_master_key(vault_id: &str) -> CoreResult<Option<SecretPassword>> {
        NoopKeyring.load_master_key(vault_id)
    }

    pub(super) fn delete_master_key(vault_id: &str) -> CoreResult<()> {
        NoopKeyring.delete_master_key(vault_id)
    }

    #[cfg(test)]
    pub(super) fn apply_window_dark_mode(_hwnd: isize, _dark: bool) {}

    pub(super) fn shell_open_path(path: &Path) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg(path)
                .spawn()
                .map(|_| ())
                .map_err(|err| format!("failed to launch open: {err}"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Command::new("xdg-open")
                .arg(path)
                .spawn()
                .map(|_| ())
                .map_err(|err| format!("failed to launch xdg-open: {err}"))
        }
    }

    pub(super) fn reveal_in_explorer(path: &Path) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg("-R")
                .arg(path)
                .spawn()
                .map(|_| ())
                .map_err(|err| format!("failed to launch Finder via open -R: {err}"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let target_dir = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            Command::new("xdg-open")
                .arg(target_dir)
                .spawn()
                .map(|_| ())
                .map_err(|err| format!("failed to launch xdg-open: {err}"))
        }
    }

    pub(super) fn start_fast_drag_out(
        _items: Vec<DragOutItem>,
        _hooks: DragOutAsyncHooks,
    ) -> Result<DragOutOutcome, String> {
        Err("Fast OLE drag-out is Windows-only".into())
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn copy_virtual_entries_to_clipboard(
        _items: Vec<DragOutItem>,
        _hooks: DragOutAsyncHooks,
    ) -> Result<(), String> {
        Err("Virtual file clipboard copy is Windows-only".into())
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn clear_virtual_clipboard_on_exit() {}

    pub(super) fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
        use std::io::Write;
        use std::process::Stdio;

        #[cfg(target_os = "macos")]
        let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
        #[cfg(not(target_os = "macos"))]
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];

        for (bin, args) in candidates {
            if let Ok(mut child) = Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().is_ok_and(|s| s.success()) {
                    return Ok(());
                }
            }
        }
        Err("no clipboard utility available on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    static TEST_VAULT_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_test_vault_id() -> String {
        let seq = TEST_VAULT_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        format!("test-{}-{nanos:x}-{seq}", std::process::id())
    }

    struct KeyringCleanupGuard {
        vault_id: String,
    }

    impl Drop for KeyringCleanupGuard {
        fn drop(&mut self) {
            let _ = WindowsCredentialKeyring::new().delete_master_key(&self.vault_id);
        }
    }

    #[test]
    fn windows_credential_keyring_roundtrip_and_cleanup() {
        let keyring = WindowsCredentialKeyring::new();
        let vault_id = unique_test_vault_id();
        let _cleanup = KeyringCleanupGuard {
            vault_id: vault_id.clone(),
        };

        let secret_v1 = SecretPassword::new("SealBox-Keyring-Test-密码-2026!@#");
        let secret_v2 = SecretPassword::new("SealBox-Updated-Master-Key-9999");

        // Debug representation must never contain any secret material.
        let dbg = format!("{keyring:?}");
        assert!(!dbg.contains("SealBox-Keyring-Test"));

        #[cfg(windows)]
        {
            assert!(keyring.load_master_key(&vault_id).unwrap().is_none());

            keyring.store_master_key(&vault_id, &secret_v1).unwrap();
            let loaded_v1 = keyring
                .load_master_key(&vault_id)
                .unwrap()
                .expect("stored credential should be loaded");
            assert_eq!(loaded_v1.expose(), secret_v1.expose());

            // Overwriting an existing vault entry should update cleanly.
            keyring.store_master_key(&vault_id, &secret_v2).unwrap();
            let loaded_v2 = keyring
                .load_master_key(&vault_id)
                .unwrap()
                .expect("updated credential should be loaded");
            assert_eq!(loaded_v2.expose(), secret_v2.expose());

            // Deletion must remove the entry and remain idempotent on repeat calls.
            keyring.delete_master_key(&vault_id).unwrap();
            assert!(keyring.load_master_key(&vault_id).unwrap().is_none());
            keyring.delete_master_key(&vault_id).unwrap();

            // Invalid vault IDs must be rejected before calling Win32 APIs.
            assert!(keyring.load_master_key("").is_err());
            assert!(keyring.store_master_key("bad\0id", &secret_v1).is_err());
            assert!(keyring.delete_master_key("bad\0id").is_err());
        }

        #[cfg(not(windows))]
        {
            keyring.store_master_key(&vault_id, &secret_v1).unwrap();
            assert!(keyring.load_master_key(&vault_id).unwrap().is_none());
            keyring.store_master_key(&vault_id, &secret_v2).unwrap();
            keyring.delete_master_key(&vault_id).unwrap();
        }
    }

    #[test]
    fn drag_out_filename_sanitization_for_filedescriptorw() {
        let ok_ascii = validate_and_encode_drag_filename("report_2026.pdf").unwrap();
        let expected_ascii: Vec<u16> = "report_2026.pdf".encode_utf16().collect();
        assert_eq!(&ok_ascii[..expected_ascii.len()], expected_ascii.as_slice());
        assert_eq!(ok_ascii[expected_ascii.len()], 0);

        let ok_unicode = validate_and_encode_drag_filename("归档_测试.7z").unwrap();
        let expected_unicode: Vec<u16> = "归档_测试.7z".encode_utf16().collect();
        assert_eq!(
            &ok_unicode[..expected_unicode.len()],
            expected_unicode.as_slice()
        );
        assert_eq!(ok_unicode[expected_unicode.len()], 0);

        // Exact MAX_PATH boundary: 259 UTF-16 code units + 1 NUL terminator fits, 260 does not.
        let max_valid = "a".repeat(259);
        let encoded_max = validate_and_encode_drag_filename(&max_valid).unwrap();
        assert_eq!(encoded_max[258], b'a' as u16);
        assert_eq!(encoded_max[259], 0);
        let too_long = "a".repeat(260);
        assert!(validate_and_encode_drag_filename(&too_long).is_err());

        for unsafe_name in [
            "",
            ".",
            "..",
            "../evil.exe",
            "sub/file.txt",
            "sub\\file.txt",
            "file.txt:Zone.Identifier",
            "CON",
            "nul.txt",
            "COM1",
            "LPT9.log",
            "trailing.",
            "trailing ",
            "bad<name>.txt",
            "wild*.txt",
            "ctrl\nname.txt",
            "null\0name.txt",
            "invoice\u{202E}fdp.exe",
        ] {
            assert!(
                validate_and_encode_drag_filename(unsafe_name).is_err(),
                "expected unsafe filename to be rejected: {unsafe_name:?}"
            );
        }
    }

    #[test]
    fn spawn_background_temp_cleanup_shreds_and_removes_dir() {
        let temp_dir = SecureTempDir::with_prefix("desktop-bg-shred").unwrap();
        let dir_path = temp_dir.path().to_path_buf();
        let file_path = dir_path.join("sensitive.bin");
        fs::write(&file_path, b"confidential extracted preview payload").unwrap();
        assert!(dir_path.exists());
        assert!(file_path.exists());

        spawn_background_temp_cleanup(temp_dir);

        let deadline = Instant::now() + Duration::from_secs(5);
        while (dir_path.exists() || file_path.exists()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(
            !file_path.exists() && !dir_path.exists(),
            "background cleanup thread should shred and remove {}",
            dir_path.display()
        );
    }

    #[test]
    fn apply_window_dark_mode_ignores_null_hwnd() {
        apply_window_dark_mode(0, true);
        apply_window_dark_mode(0, false);
    }

    #[test]
    fn start_fast_drag_out_validates_inputs_before_ole() {
        let empty_res = start_fast_drag_out(Vec::new(), DragOutAsyncHooks::default());
        #[cfg(windows)]
        {
            assert!(empty_res.is_err());

            let unsafe_item = DragOutItem {
                filename: "../escape.exe".into(),
                size: 4,
                provider: Box::new(|_| Ok(b"nope".to_vec())),
            };
            let unsafe_res = start_fast_drag_out(vec![unsafe_item], DragOutAsyncHooks::default());
            assert!(unsafe_res.is_err());
        }
        #[cfg(not(windows))]
        {
            assert_eq!(empty_res.unwrap_err(), "Fast OLE drag-out is Windows-only");
        }
    }

    #[test]
    fn copy_virtual_entries_to_clipboard_validates_inputs_before_ole() {
        let empty_res = copy_virtual_entries_to_clipboard(Vec::new(), DragOutAsyncHooks::default());
        #[cfg(windows)]
        {
            assert!(empty_res.is_err());

            let unsafe_item = DragOutItem {
                filename: "../escape.exe".into(),
                size: 4,
                provider: Box::new(|_| Ok(b"nope".to_vec())),
            };
            let unsafe_res =
                copy_virtual_entries_to_clipboard(vec![unsafe_item], DragOutAsyncHooks::default());
            assert!(unsafe_res.is_err());
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                empty_res.unwrap_err(),
                "Virtual file clipboard copy is Windows-only"
            );
        }

        // Calling exit cleanup when no virtual clipboard object is active must be a safe no-op.
        clear_virtual_clipboard_on_exit();
    }

    #[cfg(windows)]
    #[test]
    fn normalize_explorer_path_strips_verbatim_prefix_and_normalizes_slashes() {
        let drive =
            platform::normalize_explorer_path(Path::new(r"\\?\C:\Users\Alice/out.txt")).unwrap();
        assert_eq!(drive, Path::new(r"C:\Users\Alice\out.txt"));

        let unc =
            platform::normalize_explorer_path(Path::new(r"\\?\UNC\server\share/dir/a.7z")).unwrap();
        assert_eq!(unc, Path::new(r"\\server\share\dir\a.7z"));
    }

    #[cfg(windows)]
    #[test]
    fn virtual_file_data_object_and_drop_source_com_contract() {
        use std::ffi::c_void;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        use windows_sys::Win32::Foundation::{
            DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC,
            DV_E_LINDEX, DV_E_TYMED, E_NOINTERFACE, GlobalFree, S_OK,
        };
        use windows_sys::Win32::System::Com::{
            DATADIR_GET, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL, TYMED_ISTREAM,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        use windows_sys::Win32::System::Ole::DROPEFFECT_COPY;
        use windows_sys::Win32::UI::Shell::{FD_FILESIZE, FD_UNICODE, FILEDESCRIPTORW};
        use windows_sys::core::{GUID, IID_IUnknown, IUnknown_Vtbl};

        unsafe fn read_all_from_istream(pstm: *mut c_void) -> Vec<u8> {
            let mut out = Vec::new();
            let mut chunk = [0u8; 64];
            loop {
                let mut read_bytes = 0u32;
                let hr = unsafe {
                    let vtbl = *pstm.cast::<*const platform::IStreamVtblHead>();
                    ((*vtbl).read)(
                        pstm,
                        chunk.as_mut_ptr().cast::<c_void>(),
                        chunk.len() as u32,
                        &mut read_bytes,
                    )
                };
                assert!(
                    hr >= 0,
                    "IStream::Read failed with HRESULT 0x{:08X}",
                    hr as u32
                );
                if read_bytes == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..read_bytes as usize]);
            }
            out
        }

        let _ole = platform::OleInitGuard::init().unwrap();

        let calls_empty = Arc::new(AtomicUsize::new(0));
        let calls_payload = Arc::new(AtomicUsize::new(0));
        let calls_empty_clone = Arc::clone(&calls_empty);
        let calls_payload_clone = Arc::clone(&calls_payload);
        let payload_bytes = b"SealBox virtual drag-out stream payload".to_vec();
        let expected_payload = payload_bytes.clone();
        let cancel = CancelToken::new();
        let async_started_cb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let async_ended_cb = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s_flag = Arc::clone(&async_started_cb);
        let e_flag = Arc::clone(&async_ended_cb);

        let items = vec![
            DragOutItem {
                filename: "empty.txt".into(),
                size: 0,
                provider: Box::new(move |_| {
                    calls_empty_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }),
            },
            DragOutItem {
                filename: "readme.md".into(),
                size: payload_bytes.len() as u64,
                provider: Box::new(move |_| {
                    calls_payload_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(payload_bytes.clone())
                }),
            },
        ];

        let hooks = DragOutAsyncHooks {
            cancel: cancel.clone(),
            on_async_start: Some(Box::new(move || {
                s_flag.store(true, Ordering::SeqCst);
            })),
            on_async_end: Some(Box::new(move |res| {
                assert!(res.is_ok());
                e_flag.store(true, Ordering::SeqCst);
            })),
        };

        let (data_obj, formats, async_started_flag) =
            platform::create_virtual_file_data_object(items, hooks).unwrap();
        let cf_desc = formats.file_descriptor;
        let cf_cont = formats.file_contents;
        let cf_pref = formats.preferred_drop_effect;
        let raw = data_obj.as_ptr();
        let vtbl = unsafe { &**raw.cast::<*const platform::IDataObjectVtbl>() };

        // 1) QueryInterface + AddRef/Release refcounting + IDataObjectAsyncCapability identity check.
        let mut qi_out: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe { (vtbl.base.QueryInterface)(raw, &IID_IUnknown, &mut qi_out) },
            S_OK
        );
        assert_eq!(qi_out, raw);
        assert_eq!(unsafe { (vtbl.base.Release)(qi_out) }, 1);

        let mut qi_data: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe { (vtbl.base.QueryInterface)(raw, &platform::IID_IDATA_OBJECT, &mut qi_data) },
            S_OK
        );
        assert_eq!(qi_data, raw);
        assert_eq!(unsafe { (vtbl.base.Release)(qi_data) }, 1);

        let mut qi_async: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                (vtbl.base.QueryInterface)(
                    raw,
                    &platform::IID_IDATA_OBJECT_ASYNC_CAPABILITY,
                    &mut qi_async,
                )
            },
            S_OK
        );
        assert!(!qi_async.is_null());
        assert_ne!(qi_async, raw);
        let async_vtbl =
            unsafe { &**qi_async.cast::<*const platform::IDataObjectAsyncCapabilityVtbl>() };

        // COM identity rule: QI(IID_IUnknown) from secondary interface must equal canonical `raw`.
        let mut qi_unk_from_async: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe { (async_vtbl.base.QueryInterface)(qi_async, &IID_IUnknown, &mut qi_unk_from_async) },
            S_OK
        );
        assert_eq!(qi_unk_from_async, raw);
        assert_eq!(unsafe { (vtbl.base.Release)(qi_unk_from_async) }, 2);

        // Verify IDataObjectAsyncCapability contract (GetAsyncMode / StartOperation / InOperation / EndOperation).
        let mut is_async = 0i32;
        assert_eq!(
            unsafe { (async_vtbl.get_async_mode)(qi_async, &mut is_async) },
            S_OK
        );
        assert_ne!(is_async, 0);
        let mut in_op = 1i32;
        assert_eq!(
            unsafe { (async_vtbl.in_operation)(qi_async, &mut in_op) },
            S_OK
        );
        assert_eq!(in_op, 0);
        assert_eq!(
            unsafe { (async_vtbl.start_operation)(qi_async, std::ptr::null_mut()) },
            S_OK
        );
        assert!(async_started_flag.load(Ordering::SeqCst));
        assert!(async_started_cb.load(Ordering::SeqCst));
        assert_eq!(
            unsafe { (async_vtbl.in_operation)(qi_async, &mut in_op) },
            S_OK
        );
        assert_ne!(in_op, 0);
        assert_eq!(
            unsafe { (async_vtbl.end_operation)(qi_async, S_OK, std::ptr::null_mut(), DROPEFFECT_COPY) },
            S_OK
        );
        assert!(async_ended_cb.load(Ordering::SeqCst));
        assert_eq!(
            unsafe { (async_vtbl.in_operation)(qi_async, &mut in_op) },
            S_OK
        );
        assert_eq!(in_op, 0);
        assert_eq!(unsafe { (async_vtbl.base.Release)(qi_async) }, 1);

        // Verify GetCanonicalFormatEtc copies *pformatetc_in and nulls ptd.
        let mut canon_out = FORMATETC {
            cfFormat: 0,
            ptd: 0x1234usize as *mut _,
            dwAspect: 0,
            lindex: 0,
            tymed: 0,
        };
        let canon_in = FORMATETC {
            cfFormat: cf_desc,
            ptd: 0x5678usize as *mut _,
            dwAspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: TYMED_HGLOBAL as u32,
        };
        assert_eq!(
            unsafe { (vtbl.get_canonical_format_etc)(raw, &canon_in, &mut canon_out) },
            windows_sys::Win32::Foundation::DATA_S_SAMEFORMATETC
        );
        assert_eq!(canon_out.cfFormat, cf_desc);
        assert_eq!(canon_out.dwAspect, DVASPECT_CONTENT);
        assert_eq!(canon_out.lindex, -1);
        assert!(canon_out.ptd.is_null());

        let bogus_iid = GUID::from_u128(0xdeadbeef_0000_0000_c000_000000000046);
        let mut qi_bogus: *mut c_void = raw;
        assert_eq!(
            unsafe { (vtbl.base.QueryInterface)(raw, &bogus_iid, &mut qi_bogus) },
            E_NOINTERFACE
        );
        assert!(qi_bogus.is_null());

        // 2) QueryGetData + EnumFormatEtc.
        let desc_fmt = FORMATETC {
            cfFormat: cf_desc,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: TYMED_HGLOBAL as u32,
        };
        assert_eq!(unsafe { (vtbl.query_get_data)(raw, &desc_fmt) }, S_OK);

        let cont_probe_fmt = FORMATETC {
            cfFormat: cf_cont,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: (TYMED_ISTREAM | TYMED_HGLOBAL) as u32,
        };
        assert_eq!(unsafe { (vtbl.query_get_data)(raw, &cont_probe_fmt) }, S_OK);

        let bad_index_fmt = FORMATETC {
            lindex: 99,
            ..cont_probe_fmt
        };
        assert_eq!(
            unsafe { (vtbl.query_get_data)(raw, &bad_index_fmt) },
            DV_E_LINDEX
        );

        let unknown_fmt = FORMATETC {
            cfFormat: 1, // CF_TEXT
            ..desc_fmt
        };
        assert_eq!(
            unsafe { (vtbl.query_get_data)(raw, &unknown_fmt) },
            DV_E_FORMATETC
        );

        let pref_fmt = FORMATETC {
            cfFormat: cf_pref,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: TYMED_HGLOBAL as u32,
        };
        assert_eq!(unsafe { (vtbl.query_get_data)(raw, &pref_fmt) }, S_OK);
        assert_eq!(
            unsafe {
                (vtbl.query_get_data)(
                    raw,
                    &FORMATETC {
                        lindex: 0,
                        ..pref_fmt
                    },
                )
            },
            DV_E_LINDEX
        );
        assert_eq!(
            unsafe {
                (vtbl.query_get_data)(
                    raw,
                    &FORMATETC {
                        tymed: TYMED_ISTREAM as u32,
                        ..pref_fmt
                    },
                )
            },
            DV_E_TYMED
        );

        let mut enum_ptr: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe { (vtbl.enum_format_etc)(raw, DATADIR_GET as u32, &mut enum_ptr) },
            S_OK
        );
        assert!(!enum_ptr.is_null());
        let mut enumerated = Vec::new();
        unsafe {
            let enum_vtbl = &**enum_ptr.cast::<*const platform::IEnumFormatEtcVtbl>();
            loop {
                let mut fmt = FORMATETC {
                    cfFormat: 0,
                    ptd: std::ptr::null_mut(),
                    dwAspect: 0,
                    lindex: 0,
                    tymed: 0,
                };
                let mut fetched = 0u32;
                let hr = (enum_vtbl.next)(enum_ptr, 1, &mut fmt, &mut fetched);
                if hr != S_OK || fetched == 0 {
                    break;
                }
                enumerated.push(fmt);
            }
            (enum_vtbl.base.Release)(enum_ptr);
        }
        assert_eq!(enumerated.len(), 3);
        assert!(enumerated.iter().any(|f| {
            f.cfFormat == cf_desc && f.lindex == -1 && f.tymed == TYMED_HGLOBAL as u32
        }));
        assert!(enumerated.iter().any(|f| {
            f.cfFormat == cf_cont
                && f.lindex == -1
                && f.tymed == (TYMED_ISTREAM | TYMED_HGLOBAL) as u32
        }));
        assert!(enumerated.iter().any(|f| {
            f.cfFormat == cf_pref && f.lindex == -1 && f.tymed == TYMED_HGLOBAL as u32
        }));

        // 2b) GetData(CFSTR_PREFERREDDROPEFFECT) returns DROPEFFECT_COPY without invoking providers.
        let mut pref_med = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &pref_fmt, &mut pref_med) },
            S_OK
        );
        assert_eq!(pref_med.tymed, TYMED_HGLOBAL as u32);
        assert_eq!(calls_empty.load(Ordering::SeqCst), 0);
        assert_eq!(calls_payload.load(Ordering::SeqCst), 0);
        unsafe {
            let hglobal = pref_med.u.h_global;
            assert!(!hglobal.is_null());
            let ptr = GlobalLock(hglobal);
            assert!(!ptr.is_null());
            let effect = std::ptr::read_unaligned(ptr.cast::<u32>());
            assert_eq!(effect, DROPEFFECT_COPY);
            GlobalUnlock(hglobal);
            GlobalFree(hglobal);
        }
        let mut bad_pref_med = platform::StgMedium::default();
        assert_eq!(
            unsafe {
                (vtbl.get_data)(
                    raw,
                    &FORMATETC {
                        lindex: 0,
                        ..pref_fmt
                    },
                    &mut bad_pref_med,
                )
            },
            DV_E_LINDEX
        );
        assert_eq!(
            unsafe {
                (vtbl.get_data)(
                    raw,
                    &FORMATETC {
                        tymed: TYMED_ISTREAM as u32,
                        ..pref_fmt
                    },
                    &mut bad_pref_med,
                )
            },
            DV_E_TYMED
        );

        // 3) GetData(CFSTR_FILEDESCRIPTORW) must populate FILEGROUPDESCRIPTORW without calling providers!
        let mut desc_med = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &desc_fmt, &mut desc_med) },
            S_OK
        );
        assert_eq!(desc_med.tymed, TYMED_HGLOBAL as u32);
        assert_eq!(calls_empty.load(Ordering::SeqCst), 0);
        assert_eq!(calls_payload.load(Ordering::SeqCst), 0);

        unsafe {
            let hglobal = desc_med.u.h_global;
            assert!(!hglobal.is_null());
            let ptr = GlobalLock(hglobal).cast::<u8>();
            assert!(!ptr.is_null());
            let c_items = std::ptr::read_unaligned(ptr.cast::<u32>());
            assert_eq!(c_items, 2);

            let header = std::mem::size_of::<u32>();
            let stride = std::mem::size_of::<FILEDESCRIPTORW>();
            let fd0 = std::ptr::read_unaligned(ptr.add(header).cast::<FILEDESCRIPTORW>());
            let fd1 = std::ptr::read_unaligned(ptr.add(header + stride).cast::<FILEDESCRIPTORW>());

            let required_flags = (FD_FILESIZE | FD_UNICODE) as u32;
            assert_eq!(fd0.dwFlags & required_flags, required_flags);
            assert_eq!(fd1.dwFlags & required_flags, required_flags);
            let fd0_low = fd0.nFileSizeLow;
            let fd1_low = fd1.nFileSizeLow;
            assert_eq!(fd0_low, 0);
            assert_eq!(fd1_low, expected_payload.len() as u32);

            let fd1_name_arr = fd1.cFileName;
            let nul_pos = fd1_name_arr.iter().position(|&c| c == 0).unwrap();
            assert_eq!(
                String::from_utf16(&fd1_name_arr[..nul_pos]).unwrap(),
                "readme.md"
            );

            GlobalUnlock(hglobal);
            GlobalFree(hglobal);
        }

        // 4) GetData(CFSTR_FILECONTENTS, lindex = 1, TYMED_ISTREAM) lazily extracts ONLY item 1.
        let cont1_fmt = FORMATETC {
            cfFormat: cf_cont,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT,
            lindex: 1,
            tymed: TYMED_ISTREAM as u32,
        };
        let mut cont1_med = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &cont1_fmt, &mut cont1_med) },
            S_OK
        );
        assert_eq!(cont1_med.tymed, TYMED_ISTREAM as u32);
        assert_eq!(calls_empty.load(Ordering::SeqCst), 0);
        assert_eq!(calls_payload.load(Ordering::SeqCst), 1);

        unsafe {
            let pstm = cont1_med.u.pstm;
            assert!(!pstm.is_null());
            let stream_bytes = read_all_from_istream(pstm);
            assert_eq!(stream_bytes, expected_payload);
            let stm_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
            ((*stm_vtbl).Release)(pstm);
        }

        // Repeat GetData for item 1 streams fresh on demand without retaining a duplicate Vec copy.
        let mut cont1_repeat = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &cont1_fmt, &mut cont1_repeat) },
            S_OK
        );
        assert_eq!(calls_payload.load(Ordering::SeqCst), 2);
        unsafe {
            let pstm = cont1_repeat.u.pstm;
            assert_eq!(read_all_from_istream(pstm), expected_payload);
            let stm_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
            ((*stm_vtbl).Release)(pstm);
        }

        // 5) Empty 0-byte file item 0 must produce a valid 0-byte IStream cleanly.
        let cont0_fmt = FORMATETC {
            lindex: 0,
            ..cont1_fmt
        };
        let mut cont0_med = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &cont0_fmt, &mut cont0_med) },
            S_OK
        );
        assert_eq!(calls_empty.load(Ordering::SeqCst), 1);
        unsafe {
            let pstm = cont0_med.u.pstm;
            assert!(!pstm.is_null());
            assert!(read_all_from_istream(pstm).is_empty());
            let stm_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
            ((*stm_vtbl).Release)(pstm);
        }

        // 5b) Cooperative cancellation via CancelToken must abort GetData with E_ABORT.
        cancel.cancel();
        let mut cont1_cancelled = platform::StgMedium::default();
        assert_eq!(
            unsafe { (vtbl.get_data)(raw, &cont1_fmt, &mut cont1_cancelled) },
            windows_sys::Win32::Foundation::E_ABORT
        );

        // 6) IDropSource contract checks.
        let drop_source = platform::create_drop_source_object();
        let ds_raw = drop_source.as_ptr();
        let ds_vtbl = unsafe { &**ds_raw.cast::<*const platform::IDropSourceVtbl>() };

        let mut qi_ds: *mut c_void = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                (ds_vtbl.base.QueryInterface)(ds_raw, &platform::IID_IDROP_SOURCE, &mut qi_ds)
            },
            S_OK
        );
        assert_eq!(qi_ds, ds_raw);
        assert_eq!(unsafe { (ds_vtbl.base.Release)(qi_ds) }, 1);

        assert_eq!(
            unsafe { (ds_vtbl.query_continue_drag)(ds_raw, 1, platform::MK_LBUTTON) },
            DRAGDROP_S_CANCEL
        );
        assert_eq!(
            unsafe { (ds_vtbl.query_continue_drag)(ds_raw, 0, platform::MK_RBUTTON) },
            DRAGDROP_S_CANCEL
        );
        assert_eq!(
            unsafe { (ds_vtbl.query_continue_drag)(ds_raw, 0, 0) },
            DRAGDROP_S_DROP
        );
        assert_eq!(
            unsafe { (ds_vtbl.query_continue_drag)(ds_raw, 0, platform::MK_LBUTTON) },
            S_OK
        );
        assert_eq!(
            unsafe { (ds_vtbl.give_feedback)(ds_raw, DROPEFFECT_COPY) },
            DRAGDROP_S_USEDEFAULTCURSORS
        );

        drop(drop_source);
        drop(data_obj);
    }

    #[cfg(windows)]
    #[test]
    fn mta_marshaled_data_object_executes_get_data_off_sta_thread() {
        use std::ffi::c_void;
        use std::sync::{Arc, Mutex};
        use std::thread::ThreadId;

        use windows_sys::Win32::Foundation::S_OK;
        use windows_sys::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, TYMED_ISTREAM};
        use windows_sys::Win32::System::Ole::DROPEFFECT_COPY;
        use windows_sys::core::IUnknown_Vtbl;

        // Run inside a dedicated STA thread so test-runner COM state cannot interfere.
        let handle = std::thread::spawn(|| {
            let _ole = platform::OleInitGuard::init().unwrap();
            let sta_tid = std::thread::current().id();
            let provider_tid: Arc<Mutex<Option<ThreadId>>> = Arc::new(Mutex::new(None));
            let provider_tid_clone = Arc::clone(&provider_tid);
            let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let started_c = Arc::clone(&started);
            let ended_c = Arc::clone(&ended);

            let items = vec![DragOutItem {
                filename: "async_payload.bin".into(),
                size: 10,
                provider: Box::new(move |_| {
                    *provider_tid_clone.lock().unwrap() = Some(std::thread::current().id());
                    Ok(b"0123456789".to_vec())
                }),
            }];
            let hooks = DragOutAsyncHooks {
                cancel: CancelToken::new(),
                on_async_start: Some(Box::new(move || {
                    started_c.store(true, Ordering::SeqCst);
                })),
                on_async_end: Some(Box::new(move |res| {
                    assert!(res.is_ok());
                    ended_c.store(true, Ordering::SeqCst);
                })),
            };

            let (proxy, formats, async_started) =
                platform::create_mta_marshaled_data_object(items, hooks).unwrap();
            let cf_cont = formats.file_contents;
            let raw = proxy.as_ptr();
            let vtbl = unsafe { &**raw.cast::<*const platform::IDataObjectVtbl>() };

            // Query IDataObjectAsyncCapability across the STA->MTA COM proxy!
            let mut async_ptr: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    (vtbl.base.QueryInterface)(
                        raw,
                        &platform::IID_IDATA_OBJECT_ASYNC_CAPABILITY,
                        &mut async_ptr,
                    )
                },
                S_OK
            );
            assert!(!async_ptr.is_null());
            let async_vtbl =
                unsafe { &**async_ptr.cast::<*const platform::IDataObjectAsyncCapabilityVtbl>() };

            let mut is_async = 0i32;
            assert_eq!(
                unsafe { (async_vtbl.get_async_mode)(async_ptr, &mut is_async) },
                S_OK
            );
            assert_ne!(is_async, 0);
            assert_eq!(
                unsafe { (async_vtbl.start_operation)(async_ptr, std::ptr::null_mut()) },
                S_OK
            );
            assert!(async_started.load(Ordering::SeqCst));
            assert!(started.load(Ordering::SeqCst));

            // Calling GetData(CFSTR_FILECONTENTS) through the STA proxy MUST run the provider
            // on a background COM MTA RPC worker thread, NEVER on the STA UI thread!
            let fmt = FORMATETC {
                cfFormat: cf_cont,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: 0,
                tymed: TYMED_ISTREAM as u32,
            };
            let mut med = platform::StgMedium::default();
            assert_eq!(unsafe { (vtbl.get_data)(raw, &fmt, &mut med) }, S_OK);
            assert_eq!(med.tymed, TYMED_ISTREAM as u32);
            unsafe {
                let pstm = med.u.pstm;
                assert!(!pstm.is_null());
                let mut buf = [0u8; 16];
                let mut read = 0u32;
                let stm_vtbl = *pstm.cast::<*const platform::IStreamVtblHead>();
                assert_eq!(
                    ((*stm_vtbl).read)(pstm, buf.as_mut_ptr().cast(), 16, &mut read),
                    S_OK
                );
                assert_eq!(&buf[..read as usize], b"0123456789");
                let unk_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
                ((*unk_vtbl).Release)(pstm);
            }

            let ran_on = provider_tid
                .lock()
                .unwrap()
                .expect("provider must have been called");
            assert_ne!(
                ran_on, sta_tid,
                "CFSTR_FILECONTENTS extraction must execute on MTA worker thread, not UI STA thread"
            );

            assert_eq!(
                unsafe {
                    (async_vtbl.end_operation)(
                        async_ptr,
                        S_OK,
                        std::ptr::null_mut(),
                        DROPEFFECT_COPY,
                    )
                },
                S_OK
            );
            assert!(ended.load(Ordering::SeqCst));
            unsafe {
                (async_vtbl.base.Release)(async_ptr);
            }
            drop(proxy);
        });
        handle.join().expect("MTA COM drag-out test thread panicked");
    }

    #[cfg(windows)]
    #[test]
    fn virtual_clipboard_roundtrip_lazy_mta_and_exit_cleanup() {
        use std::ffi::c_void;
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};
        use std::thread::ThreadId;

        use windows_sys::Win32::Foundation::{GlobalFree, S_OK};
        use windows_sys::Win32::System::Com::{
            DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL, TYMED_ISTREAM,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        use windows_sys::Win32::System::Ole::{DROPEFFECT_COPY, OleGetClipboard, OleSetClipboard};
        use windows_sys::Win32::UI::Shell::FILEDESCRIPTORW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage,
        };
        use windows_sys::core::IUnknown_Vtbl;

        const CF_UNICODETEXT: u16 = 13;
        const CLIPBRD_E_CANT_OPEN: i32 = 0x8004_01D0u32 as i32;

        // Pump pending Win32 STA messages on the test thread so OLE's hidden clipboard window
        // (`CLIPBRDWNDCLASS`) can service transient Windows Clipboard History / shell probes
        // instead of stalling `OpenClipboard` with `CLIPBRD_E_CANT_OPEN`.
        unsafe fn pump_sta_messages() {
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            while unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }

        unsafe fn ole_get_clipboard_with_retry(ppdataobj: &mut *mut c_void) -> i32 {
            for attempt in 0..20 {
                unsafe { pump_sta_messages() };
                let hr = unsafe { OleGetClipboard(ppdataobj) };
                if hr != CLIPBRD_E_CANT_OPEN || attempt == 19 {
                    return hr;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            CLIPBRD_E_CANT_OPEN
        }

        unsafe fn get_data_with_clipboard_retry(
            vtbl: &platform::IDataObjectVtbl,
            obj: *mut c_void,
            fmt: &FORMATETC,
            med: &mut platform::StgMedium,
        ) -> i32 {
            for attempt in 0..20 {
                unsafe { pump_sta_messages() };
                let hr = unsafe { (vtbl.get_data)(obj, fmt, med) };
                if hr != CLIPBRD_E_CANT_OPEN || attempt == 19 {
                    return hr;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            CLIPBRD_E_CANT_OPEN
        }

        unsafe fn query_get_data_with_clipboard_retry(
            vtbl: &platform::IDataObjectVtbl,
            obj: *mut c_void,
            fmt: &FORMATETC,
        ) -> i32 {
            for attempt in 0..20 {
                unsafe { pump_sta_messages() };
                let hr = unsafe { (vtbl.query_get_data)(obj, fmt) };
                if hr != CLIPBRD_E_CANT_OPEN || attempt == 19 {
                    return hr;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            CLIPBRD_E_CANT_OPEN
        }

        // Serialize tests touching the process-wide Windows clipboard.
        static CLIPBOARD_TEST_LOCK: Mutex<()> = Mutex::new(());
        let _guard = CLIPBOARD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let handle = std::thread::spawn(|| {
            let publisher_sta_tid = std::thread::current().id();
            let formats = platform::register_virtual_file_formats().unwrap();

            // 1) Virtual clipboard copy initializes OLE itself and publishes a lazy MTA IDataObject
            //    with multiple virtual files (verifying multi-file `lindex = 0, 1` through ole32).
            let calls0 = Arc::new(AtomicUsize::new(0));
            let calls0_c = Arc::clone(&calls0);
            let calls1 = Arc::new(AtomicUsize::new(0));
            let calls1_c = Arc::clone(&calls1);
            let provider_tid: Arc<Mutex<Option<ThreadId>>> = Arc::new(Mutex::new(None));
            let provider_tid_c = Arc::clone(&provider_tid);
            let payload0 = b"SealBox zero-temp virtual clipboard payload #0".to_vec();
            let expected_payload0 = payload0.clone();
            let payload1 = b"Second virtual file payload #1".to_vec();
            let expected_payload1 = payload1.clone();

            let items = vec![
                DragOutItem {
                    filename: "clip_sample.txt".into(),
                    size: payload0.len() as u64,
                    provider: Box::new(move |_| {
                        calls0_c.fetch_add(1, Ordering::SeqCst);
                        *provider_tid_c.lock().unwrap() = Some(std::thread::current().id());
                        Ok(payload0.clone())
                    }),
                },
                DragOutItem {
                    filename: "second_file.bin".into(),
                    size: payload1.len() as u64,
                    provider: Box::new(move |_| {
                        calls1_c.fetch_add(1, Ordering::SeqCst);
                        Ok(payload1.clone())
                    }),
                },
            ];
            copy_virtual_entries_to_clipboard(items, DragOutAsyncHooks::default()).unwrap();
            assert_eq!(
                calls0.load(Ordering::SeqCst) + calls1.load(Ordering::SeqCst),
                0,
                "publishing to clipboard must not eagerly extract archive payloads"
            );

            // Simulate Windows Explorer pressing Ctrl+V from a separate STA apartment while the
            // publisher UI STA thread pumps its Win32 message loop (`CLIPBRDWNDCLASS`).
            let (done_tx, done_rx) = std::sync::mpsc::channel::<ThreadId>();
            let calls0_obs = Arc::clone(&calls0);
            let calls1_obs = Arc::clone(&calls1);
            let consumer = std::thread::spawn(move || {
                let _ole_consumer = platform::OleInitGuard::init().unwrap();
                let consumer_sta_tid = std::thread::current().id();

                let mut clip_ptr: *mut c_void = std::ptr::null_mut();
                assert_eq!(unsafe { ole_get_clipboard_with_retry(&mut clip_ptr) }, S_OK);
                assert!(!clip_ptr.is_null());
                let vtbl = unsafe { &**clip_ptr.cast::<*const platform::IDataObjectVtbl>() };

                // (a) CFSTR_PREFERREDDROPEFFECT == DROPEFFECT_COPY.
                let pref_fmt = FORMATETC {
                    cfFormat: formats.preferred_drop_effect,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL as u32,
                };
                let mut pref_med = platform::StgMedium::default();
                assert_eq!(
                    unsafe {
                        get_data_with_clipboard_retry(vtbl, clip_ptr, &pref_fmt, &mut pref_med)
                    },
                    S_OK
                );
                assert_eq!(pref_med.tymed, TYMED_HGLOBAL as u32);
                unsafe {
                    let ptr = GlobalLock(pref_med.u.h_global);
                    assert!(!ptr.is_null());
                    assert_eq!(
                        std::ptr::read_unaligned(ptr.cast::<u32>()),
                        DROPEFFECT_COPY
                    );
                    GlobalUnlock(pref_med.u.h_global);
                    GlobalFree(pref_med.u.h_global);
                }

                // (b) CFSTR_FILEDESCRIPTORW returns both virtual filenames with zero provider calls.
                let desc_fmt = FORMATETC {
                    cfFormat: formats.file_descriptor,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL as u32,
                };
                let mut desc_med = platform::StgMedium::default();
                assert_eq!(
                    unsafe {
                        get_data_with_clipboard_retry(vtbl, clip_ptr, &desc_fmt, &mut desc_med)
                    },
                    S_OK
                );
                assert_eq!(calls0_obs.load(Ordering::SeqCst), 0);
                assert_eq!(calls1_obs.load(Ordering::SeqCst), 0);
                unsafe {
                    let ptr = GlobalLock(desc_med.u.h_global).cast::<u8>();
                    assert!(!ptr.is_null());
                    assert_eq!(std::ptr::read_unaligned(ptr.cast::<u32>()), 2);
                    let header = std::mem::size_of::<u32>();
                    let stride = std::mem::size_of::<FILEDESCRIPTORW>();
                    let fd0 = std::ptr::read_unaligned(ptr.add(header).cast::<FILEDESCRIPTORW>());
                    let fd1 = std::ptr::read_unaligned(
                        ptr.add(header + stride).cast::<FILEDESCRIPTORW>(),
                    );
                    let name0 = fd0.cFileName;
                    let nul0 = name0.iter().position(|&c| c == 0).unwrap();
                    assert_eq!(
                        String::from_utf16(&name0[..nul0]).unwrap(),
                        "clip_sample.txt"
                    );
                    let name1 = fd1.cFileName;
                    let nul1 = name1.iter().position(|&c| c == 0).unwrap();
                    assert_eq!(
                        String::from_utf16(&name1[..nul1]).unwrap(),
                        "second_file.bin"
                    );
                    GlobalUnlock(desc_med.u.h_global);
                    GlobalFree(desc_med.u.h_global);
                }

                // (c) Pull CFSTR_FILECONTENTS lazily for both items (`lindex = 0` and `lindex = 1`)
                //     as `TYMED_ISTREAM` via real cross-apartment `OleGetClipboard`.
                for (idx, expected_bytes) in [(0i32, &expected_payload0), (1i32, &expected_payload1)]
                {
                    let cont_fmt = FORMATETC {
                        cfFormat: formats.file_contents,
                        ptd: std::ptr::null_mut(),
                        dwAspect: DVASPECT_CONTENT,
                        lindex: idx,
                        tymed: TYMED_ISTREAM as u32,
                    };
                    let mut cont_med = platform::StgMedium::default();
                    assert_eq!(
                        unsafe {
                            get_data_with_clipboard_retry(vtbl, clip_ptr, &cont_fmt, &mut cont_med)
                        },
                        S_OK,
                        "GetData(CFSTR_FILECONTENTS, lindex={idx}, TYMED_ISTREAM) must succeed"
                    );
                    assert_eq!(cont_med.tymed, TYMED_ISTREAM as u32);
                    unsafe {
                        let pstm = cont_med.u.pstm;
                        assert!(!pstm.is_null());
                        let mut buf = vec![0u8; expected_bytes.len() + 16];
                        let mut read = 0u32;
                        let stm_vtbl = *pstm.cast::<*const platform::IStreamVtblHead>();
                        assert_eq!(
                            ((*stm_vtbl).read)(
                                pstm,
                                buf.as_mut_ptr().cast(),
                                buf.len() as u32,
                                &mut read,
                            ),
                            S_OK
                        );
                        assert_eq!(&buf[..read as usize], expected_bytes.as_slice());
                        let unk_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
                        ((*unk_vtbl).Release)(pstm);
                    }
                }
                unsafe {
                    (vtbl.base.Release)(clip_ptr);
                }
                let _ = done_tx.send(consumer_sta_tid);
            });

            let consumer_sta_tid = loop {
                unsafe { pump_sta_messages() };
                if let Ok(tid) = done_rx.try_recv() {
                    break tid;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            consumer
                .join()
                .expect("consumer STA clipboard paste thread panicked");

            assert_eq!(calls0.load(Ordering::SeqCst), 1);
            assert_eq!(calls1.load(Ordering::SeqCst), 1);
            let ran_on = provider_tid
                .lock()
                .unwrap()
                .expect("lazy provider must have executed");
            assert_ne!(
                ran_on, publisher_sta_tid,
                "virtual clipboard extraction must execute on MTA worker thread, not publisher STA"
            );
            assert_ne!(
                ran_on, consumer_sta_tid,
                "virtual clipboard extraction must execute on MTA worker thread, not consumer STA"
            );

            let desc_fmt = FORMATETC {
                cfFormat: formats.file_descriptor,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: -1,
                tymed: TYMED_HGLOBAL as u32,
            };

            // 2) Replacing our clipboard entry must NOT be clobbered when dropping the previous one.
            copy_virtual_entries_to_clipboard(
                vec![DragOutItem {
                    filename: "second_item.bin".into(),
                    size: 3,
                    provider: Box::new(|_| Ok(b"abc".to_vec())),
                }],
                DragOutAsyncHooks::default(),
            )
            .unwrap();
            let mut clip2: *mut c_void = std::ptr::null_mut();
            assert_eq!(unsafe { ole_get_clipboard_with_retry(&mut clip2) }, S_OK);
            let vtbl2 = unsafe { &**clip2.cast::<*const platform::IDataObjectVtbl>() };
            assert_eq!(
                unsafe { query_get_data_with_clipboard_retry(vtbl2, clip2, &desc_fmt) },
                S_OK
            );
            unsafe {
                (vtbl2.base.Release)(clip2);
            }

            // 3) Exit cleanup clears our virtual clipboard entry cleanly and is idempotent.
            clear_virtual_clipboard_on_exit();
            clear_virtual_clipboard_on_exit();

            // 4) Simulate Slint's persistent STA OLE init and verify:
            //    (a) clipboard no longer advertises our virtual file descriptor after exit cleanup,
            //    (b) exit cleanup does NOT clobber clipboard data replaced by another copy.
            let _ole = platform::OleInitGuard::init().unwrap();
            let mut after_clear: *mut c_void = std::ptr::null_mut();
            if unsafe { ole_get_clipboard_with_retry(&mut after_clear) } == S_OK
                && !after_clear.is_null()
            {
                let vtbl_ac =
                    unsafe { &**after_clear.cast::<*const platform::IDataObjectVtbl>() };
                assert_ne!(
                    unsafe { query_get_data_with_clipboard_retry(vtbl_ac, after_clear, &desc_fmt) },
                    S_OK,
                    "virtual file descriptor must be removed after clear_virtual_clipboard_on_exit"
                );
                unsafe {
                    (vtbl_ac.base.Release)(after_clear);
                }
            }

            copy_virtual_entries_to_clipboard(
                vec![DragOutItem {
                    filename: "ephemeral.txt".into(),
                    size: 2,
                    provider: Box::new(|_| Ok(b"hi".to_vec())),
                }],
                DragOutAsyncHooks::default(),
            )
            .unwrap();
            let mut text_ok = Err(String::new());
            for attempt in 0..20 {
                unsafe { pump_sta_messages() };
                text_ok = copy_text_to_clipboard("sealbox-preserve-clipboard-test");
                if text_ok.is_ok() || attempt == 19 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            text_ok.unwrap();
            clear_virtual_clipboard_on_exit();

            let mut after_text: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                unsafe { ole_get_clipboard_with_retry(&mut after_text) },
                S_OK
            );
            assert!(!after_text.is_null());
            let vtbl_txt = unsafe { &**after_text.cast::<*const platform::IDataObjectVtbl>() };
            let text_fmt = FORMATETC {
                cfFormat: CF_UNICODETEXT,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: -1,
                tymed: TYMED_HGLOBAL as u32,
            };
            assert_eq!(
                unsafe { query_get_data_with_clipboard_retry(vtbl_txt, after_text, &text_fmt) },
                S_OK,
                "clear_virtual_clipboard_on_exit must preserve non-SealBox clipboard contents"
            );
            unsafe {
                (vtbl_txt.base.Release)(after_text);
                // Clean up test string from the system clipboard.
                let _ = OleSetClipboard(std::ptr::null_mut());
            }
        });
        handle
            .join()
            .expect("Windows virtual clipboard roundtrip test thread panicked");
    }
}
