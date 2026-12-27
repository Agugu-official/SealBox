//! Zero-temp Windows OLE virtual-file drag-out and clipboard (`IDataObject` + `IDropSource` +
//! `IDataObjectAsyncCapability`) marshaled through a COM MTA so decompression never runs on the
//! Slint UI STA thread.

use std::cell::RefCell;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

#[cfg(test)]
use super::tests::clipboard::{is_current as OleIsCurrentClipboard, set as OleSetClipboard};
use sealbox_sdk::{CancelToken, SealBoxError};
use windows_sys::Win32::Foundation::{
    DATA_S_SAMEFORMATETC, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS,
    DV_E_DVASPECT, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_ABORT, E_FAIL, E_INVALIDARG,
    E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, E_UNEXPECTED, GlobalFree, HGLOBAL,
    OLE_E_ADVISENOTSUPPORTED, S_FALSE, S_OK,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::System::Com::{
    DATADIR_GET, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL, TYMED_ISTREAM,
};
use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::{
    DROPEFFECT, DROPEFFECT_COPY, DoDragDrop, OleInitialize, OleUninitialize,
};
#[cfg(not(test))]
use windows_sys::Win32::System::Ole::{OleIsCurrentClipboard, OleSetClipboard};
use windows_sys::Win32::UI::Shell::{
    CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, CFSTR_PREFERREDDROPEFFECT, FD_ATTRIBUTES,
    FD_FILESIZE, FD_UNICODE, FILEDESCRIPTORW, SHCreateStdEnumFmtEtc,
};
use windows_sys::core::{BOOL, GUID, HRESULT, IID_IUnknown, IUnknown_Vtbl};

use super::{
    DragContentProvider, DragOutAsyncEndCallback, DragOutAsyncHooks, DragOutAsyncStartCallback,
    DragOutItem, DragOutOutcome, validate_and_encode_drag_filename,
};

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
