use super::*;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEST_VAULT_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
#[test]
fn only_explicit_nonactivating_show_commands_suppress_startup_focus() {
    use windows_sys::Win32::System::Threading::{STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SW_HIDE, SW_MINIMIZE, SW_SHOW, SW_SHOWMAXIMIZED, SW_SHOWMINNOACTIVE, SW_SHOWNA,
        SW_SHOWNOACTIVATE, SW_SHOWNORMAL,
    };

    for show in [SW_SHOWNOACTIVATE, SW_SHOWNA, SW_SHOWMINNOACTIVE] {
        assert!(!requests_no_activation(STARTF_USESTDHANDLES, show as u16));
        assert!(requests_no_activation(
            STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
            show as u16
        ));
    }
    for show in [
        SW_SHOWNORMAL,
        SW_SHOW,
        SW_SHOWMAXIMIZED,
        SW_MINIMIZE,
        SW_HIDE,
    ] {
        assert!(!requests_no_activation(STARTF_USESHOWWINDOW, show as u16));
    }
}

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

    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, TYMED_ISTREAM};
    use windows_sys::Win32::System::Ole::DROPEFFECT_COPY;
    use windows_sys::core::IUnknown_Vtbl;

    // Run inside a dedicated STA thread so test-runner COM state cannot interfere.
    let handle = std::thread::spawn(|| {
        let _ole = platform::OleInitGuard::init().unwrap();
        let sta_tid = std::thread::current().id();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started_c = Arc::clone(&started);
        let ended_c = Arc::clone(&ended);

        let payloads = [b"first".as_slice(), b"second file"];
        let items = payloads
            .iter()
            .enumerate()
            .map(|(index, &payload)| {
                let reads = Arc::clone(&reads);
                DragOutItem {
                    filename: format!("item-{index}.bin"),
                    size: payload.len() as u64,
                    provider: Box::new(move |_| {
                        reads
                            .lock()
                            .unwrap()
                            .push((index, std::thread::current().id()));
                        Ok(payload.to_vec())
                    }),
                }
            })
            .collect();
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

        // Exercise real STA -> MTA reads for distinct file indexes, without
        // publishing anything to the interactive Windows clipboard.
        assert!(reads.lock().unwrap().is_empty());
        for (index, expected) in payloads.into_iter().enumerate() {
            let fmt = FORMATETC {
                cfFormat: cf_cont,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT,
                lindex: index as i32,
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
                let unk_vtbl = *pstm.cast::<*const IUnknown_Vtbl>();
                ((*unk_vtbl).Release)(pstm);
                assert_eq!(&buf[..read as usize], expected);
            }
            let calls = reads.lock().unwrap();
            assert_eq!(calls.len(), index + 1);
            assert_eq!(calls[index].0, index);
            assert_ne!(calls[index].1, sta_tid);
        }

        assert_eq!(
            unsafe {
                (async_vtbl.end_operation)(async_ptr, S_OK, std::ptr::null_mut(), DROPEFFECT_COPY)
            },
            S_OK
        );
        assert!(ended.load(Ordering::SeqCst));
        unsafe {
            (async_vtbl.base.Release)(async_ptr);
        }
        drop(proxy);
    });
    handle
        .join()
        .expect("MTA COM drag-out test thread panicked");
}

#[cfg(windows)]
pub(super) mod clipboard {
    use super::*;
    use std::cell::Cell;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{S_FALSE, S_OK};

    // Only replace the two OLE calls that share the user's clipboard. The real
    // COM proxy stays alive in ActiveClipboardEntry. Never dereference this ID.
    thread_local! {
        static OWNER: Cell<usize> = const { Cell::new(0) };
    }

    pub unsafe fn set(object: *mut c_void) -> i32 {
        OWNER.set(object as usize);
        S_OK
    }

    pub unsafe fn is_current(object: *mut c_void) -> i32 {
        if OWNER.get() == object as usize {
            S_OK
        } else {
            S_FALSE
        }
    }

    #[test]
    fn replacing_and_releasing_virtual_clipboard_preserves_other_owners() {
        let publish = || {
            copy_virtual_entries_to_clipboard(
                vec![DragOutItem {
                    filename: "example.txt".into(),
                    size: 3,
                    provider: Box::new(|_| Ok(b"abc".to_vec())),
                }],
                DragOutAsyncHooks::default(),
            )
            .unwrap();
            let owner = OWNER.get();
            assert_ne!(owner, 0);
            owner
        };

        let first = publish();
        let second = publish();
        assert_ne!(first, second);
        clear_virtual_clipboard_on_exit();
        assert_eq!(OWNER.get(), 0);

        publish();
        const OTHER_APP: usize = usize::MAX;
        OWNER.set(OTHER_APP);
        clear_virtual_clipboard_on_exit();
        clear_virtual_clipboard_on_exit();
        assert_eq!(OWNER.get(), OTHER_APP);
    }
}
