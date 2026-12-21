//! Win32 `HKCU` registry I/O, RAII `HKEY` wrappers, Explorer `SHChangeNotify` broadcast,
//! and shell/association/thumbnail registration execution.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

use super::registry::{
    ASSOCIATED_EXTENSIONS, CAPABILITIES_FILE_ASSOC_KEY, CAPABILITIES_KEY, REGISTERED_APP_NAME,
    REGISTERED_APPLICATIONS_KEY, RegisterShellOptions, SEALBOX_SHELL_CLSID,
    SEALBOX_THUMB_CLSID, SHELL_CLSID_SUBKEY, SHELL_DIR_HANDLER_SUBKEY,
    SHELL_FILE_HANDLER_SUBKEY, SHELL_FOLDER_DRAGDROP_SUBKEY, SHELL_INPROC_SUBKEY,
    SHELL_POINTER_KEY, ShellRegistrationStatus, THUMB_CLSID_SUBKEY, THUMB_INPROC_SUBKEY,
    THUMBNAIL_EXTENSIONS, check_debug_overwrite_guard, check_file_associations_debug_guard,
    current_build_flavor, current_unix_timestamp_string, default_shell_staging_dir,
    find_source_shell_dll, find_source_thumb_dll, format_default_icon, format_open_command,
    friendly_name_for_extension, normalize_registry_path, prog_id_for_extension,
    stage_shell_dll, stage_thumb_dll, thumbnail_shellex_subkey,
};

/// RAII guard ensuring an opened/created Win32 `HKEY` handle is always closed on drop.
pub(super) struct OwnedHKey(HKEY);

impl OwnedHKey {
    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned non-predefined handle returned by
            // `RegOpenKeyExW` or `RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn encode_wide_nul(text: &str) -> Result<Vec<u16>, String> {
    if text.contains('\0') {
        return Err("registry string contains interior NUL character".into());
    }
    Ok(text.encode_utf16().chain(std::iter::once(0)).collect())
}

pub(super) fn write_reg_sz(
    root: HKEY,
    subkey: &str,
    value_name: Option<&str>,
    value: &str,
) -> Result<(), String> {
    let subkey_w = encode_wide_nul(subkey)?;
    let value_name_w = match value_name {
        Some(name) if !name.is_empty() => Some(encode_wide_nul(name)?),
        _ => None,
    };
    let value_w = encode_wide_nul(value)?;

    let mut raw_key: HKEY = std::ptr::null_mut();
    // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `raw_key` is a valid out-pointer.
    let status: WIN32_ERROR = unsafe {
        RegCreateKeyExW(
            root,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut raw_key,
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "RegCreateKeyExW('{subkey}') failed with Win32 error {status}"
        ));
    }
    let key = OwnedHKey(raw_key);

    let byte_len = value_w
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("registry string value too large for '{subkey}'"))?;

    let name_ptr = value_name_w
        .as_ref()
        .map_or(std::ptr::null(), |w| w.as_ptr());

    // SAFETY: `key.raw()` is open with `KEY_WRITE`, `name_ptr` is null or NUL-terminated,
    // and `value_w` holds `byte_len` bytes of NUL-terminated UTF-16 data.
    let set_status: WIN32_ERROR = unsafe {
        RegSetValueExW(
            key.raw(),
            name_ptr,
            0,
            REG_SZ,
            value_w.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    if set_status != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW('{subkey}', '{}') failed with Win32 error {set_status}",
            value_name.unwrap_or("(Default)")
        ));
    }
    Ok(())
}

pub(super) fn read_reg_sz(
    root: HKEY,
    subkey: &str,
    value_name: Option<&str>,
) -> Result<Option<String>, String> {
    let subkey_w = encode_wide_nul(subkey)?;
    let value_name_w = match value_name {
        Some(name) if !name.is_empty() => Some(encode_wide_nul(name)?),
        _ => None,
    };

    let mut raw_key: HKEY = std::ptr::null_mut();
    // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `raw_key` is a valid out-pointer.
    let open_status: WIN32_ERROR =
        unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut raw_key) };
    if open_status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if open_status != ERROR_SUCCESS {
        return Err(format!(
            "RegOpenKeyExW('{subkey}') failed with Win32 error {open_status}"
        ));
    }
    let key = OwnedHKey(raw_key);

    let name_ptr = value_name_w
        .as_ref()
        .map_or(std::ptr::null(), |w| w.as_ptr());

    let mut val_type: REG_VALUE_TYPE = 0;
    let mut cb_data: u32 = 0;
    // SAFETY: Querying required byte length with null `lpdata`.
    let size_status: WIN32_ERROR = unsafe {
        RegQueryValueExW(
            key.raw(),
            name_ptr,
            std::ptr::null(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut cb_data,
        )
    };
    if size_status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if size_status != ERROR_SUCCESS {
        return Err(format!(
            "RegQueryValueExW('{subkey}', '{}') size probe failed with Win32 error {size_status}",
            value_name.unwrap_or("(Default)")
        ));
    }

    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return Ok(None);
    }
    if cb_data == 0 {
        return Ok(Some(String::new()));
    }

    // Bounded retry loop in case the registry value grows between size probe and read.
    for _ in 0..4 {
        let wide_cap = (cb_data as usize).div_ceil(std::mem::size_of::<u16>());
        let mut buf = vec![0u16; wide_cap];
        let mut actual_bytes = u32::try_from(buf.len() * std::mem::size_of::<u16>())
            .map_err(|_| "registry value buffer overflow".to_string())?;

        // SAFETY: `buf` is writable for `actual_bytes` bytes.
        let read_status: WIN32_ERROR = unsafe {
            RegQueryValueExW(
                key.raw(),
                name_ptr,
                std::ptr::null(),
                &mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_bytes,
            )
        };

        if read_status == ERROR_MORE_DATA {
            cb_data = actual_bytes;
            continue;
        }
        if read_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if read_status != ERROR_SUCCESS {
            return Err(format!(
                "RegQueryValueExW('{subkey}', '{}') read failed with Win32 error {read_status}",
                value_name.unwrap_or("(Default)")
            ));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }

        let unit_len = (actual_bytes as usize) / std::mem::size_of::<u16>();
        buf.truncate(unit_len);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        return Ok(Some(String::from_utf16_lossy(&buf)));
    }

    Err(format!(
        "RegQueryValueExW('{subkey}', '{}') exceeded retry limit due to concurrent modification",
        value_name.unwrap_or("(Default)")
    ))
}

pub(super) fn reg_key_exists(root: HKEY, subkey: &str) -> bool {
    let Ok(subkey_w) = encode_wide_nul(subkey) else {
        return false;
    };
    let mut raw_key: HKEY = std::ptr::null_mut();
    // SAFETY: Read-only existence probe; handle is immediately wrapped in `OwnedHKey`.
    let status: WIN32_ERROR =
        unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut raw_key) };
    if status == ERROR_SUCCESS {
        let _guard = OwnedHKey(raw_key);
        true
    } else {
        false
    }
}

pub(super) fn delete_reg_tree(root: HKEY, subkey: &str) -> Result<(), String> {
    let subkey_w = encode_wide_nul(subkey)?;
    // SAFETY: `subkey_w` is NUL-terminated UTF-16.
    let status: WIN32_ERROR = unsafe { RegDeleteTreeW(root, subkey_w.as_ptr()) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!(
            "RegDeleteTreeW('{subkey}') failed with Win32 error {status}"
        ))
    }
}

pub(super) fn delete_reg_value(
    root: HKEY,
    subkey: &str,
    value_name: &str,
) -> Result<(), String> {
    let subkey_w = encode_wide_nul(subkey)?;
    let value_name_w = encode_wide_nul(value_name)?;

    let mut raw_key: HKEY = std::ptr::null_mut();
    // SAFETY: Opens `subkey` with `KEY_WRITE` solely to delete a single named value.
    let open_status: WIN32_ERROR =
        unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_WRITE, &mut raw_key) };
    if open_status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if open_status != ERROR_SUCCESS {
        return Err(format!(
            "RegOpenKeyExW('{subkey}') for delete value failed with Win32 error {open_status}"
        ));
    }
    let key = OwnedHKey(raw_key);

    // SAFETY: `key.raw()` is open with `KEY_WRITE` and `value_name_w` is NUL-terminated.
    let del_status: WIN32_ERROR = unsafe { RegDeleteValueW(key.raw(), value_name_w.as_ptr()) };
    if del_status == ERROR_SUCCESS || del_status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!(
            "RegDeleteValueW('{subkey}', '{value_name}') failed with Win32 error {del_status}"
        ))
    }
}

fn notify_shell_assoc_changed() {
    // SAFETY: Standard Win32 shell notification with null item pointers for
    // `SHCNE_ASSOCCHANGED` + `SHCNF_IDLIST`.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

fn current_exe_path() -> Result<PathBuf, String> {
    std::env::current_exe()
        .map_err(|err| format!("failed to resolve current executable path: {err}"))
}

pub(super) fn query_shell_status() -> ShellRegistrationStatus {
    let exe_path = current_exe_path().unwrap_or_default();
    let current_exe = if exe_path.as_os_str().is_empty() {
        String::new()
    } else {
        normalize_registry_path(&exe_path)
    };
    let current_flavor = current_build_flavor(&exe_path).as_str().to_string();

    let target_exe = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("TargetExe"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let build_flavor = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("BuildFlavor"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let menu_style = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("MenuStyle"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let pointer_dll = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("ShellDllPath"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let version = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("Version"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let registered_at = read_reg_sz(HKEY_CURRENT_USER, SHELL_POINTER_KEY, Some("RegisteredAt"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());

    let inproc_dll = read_reg_sz(HKEY_CURRENT_USER, SHELL_INPROC_SUBKEY, None)
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let file_handler = read_reg_sz(HKEY_CURRENT_USER, SHELL_FILE_HANDLER_SUBKEY, None)
        .ok()
        .flatten();
    let dir_handler = read_reg_sz(HKEY_CURRENT_USER, SHELL_DIR_HANDLER_SUBKEY, None)
        .ok()
        .flatten();

    let shell_dll_path = pointer_dll.or_else(|| inproc_dll.clone());
    let target_exe_exists = target_exe
        .as_deref()
        .is_some_and(|p| Path::new(p).is_file());
    let shell_dll_exists = shell_dll_path
        .as_deref()
        .is_some_and(|p| Path::new(p).is_file());

    let handlers_ok = file_handler
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_SHELL_CLSID))
        && dir_handler
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_SHELL_CLSID));

    let registered = target_exe.is_some() && inproc_dll.is_some() && handlers_ok;

    let reg_app_value = read_reg_sz(
        HKEY_CURRENT_USER,
        REGISTERED_APPLICATIONS_KEY,
        Some(REGISTERED_APP_NAME),
    )
    .ok()
    .flatten();
    let associations_registered = reg_app_value
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case(CAPABILITIES_KEY))
        && reg_key_exists(HKEY_CURRENT_USER, CAPABILITIES_FILE_ASSOC_KEY);

    let thumb_dll_path = read_reg_sz(HKEY_CURRENT_USER, THUMB_INPROC_SUBKEY, None)
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let thumb_dll_exists = thumb_dll_path
        .as_deref()
        .is_some_and(|p| Path::new(p).is_file());
    let any_thumb_ext_registered = THUMBNAIL_EXTENSIONS.iter().any(|ext| {
        let subkey = thumbnail_shellex_subkey(ext);
        read_reg_sz(HKEY_CURRENT_USER, &subkey, None)
            .ok()
            .flatten()
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_THUMB_CLSID))
    });
    let thumbnails_registered = thumb_dll_path.is_some() && any_thumb_ext_registered;

    // Read-only HKLM probe to detect stale machine-wide COM CLSID registrations.
    let hklm_conflict_detected = reg_key_exists(HKEY_LOCAL_MACHINE, SHELL_CLSID_SUBKEY)
        || reg_key_exists(HKEY_LOCAL_MACHINE, THUMB_CLSID_SUBKEY);

    ShellRegistrationStatus {
        registered,
        target_exe,
        target_exe_exists,
        build_flavor,
        menu_style,
        shell_dll_path,
        shell_dll_exists,
        version,
        registered_at,
        associations_registered,
        thumbnails_registered,
        thumb_dll_path,
        thumb_dll_exists,
        hklm_conflict_detected,
        current_exe,
        current_flavor,
    }
}

pub(super) fn register_shell(
    opts: &RegisterShellOptions,
) -> Result<ShellRegistrationStatus, String> {
    let current_exe = current_exe_path()?;
    let normalized_exe = normalize_registry_path(&current_exe);
    let flavor = current_build_flavor(&current_exe);

    // 1. Enforce Debug Overwrite Protection before modifying staged files or registry keys.
    let existing = query_shell_status();
    check_debug_overwrite_guard(
        flavor,
        opts.force_debug,
        existing.build_flavor.as_deref(),
        existing.target_exe.as_deref(),
        existing.target_exe_exists,
    )?;

    // 2. Locate and safely stage `sealbox_shell.dll` under `%LOCALAPPDATA%\SealBox\shell\v1`.
    let src_dll = find_source_shell_dll(&current_exe).ok_or_else(|| {
        format!(
            "无法找到 sealbox_shell.dll（已搜索 {} 及其上级构建目录）。请先构建原生 Windows Shell 扩展。\n\
             Could not locate sealbox_shell.dll next to {} or in ancestor build directories.",
            current_exe.display(),
            current_exe.display(),
        )
    })?;
    let staging_dir = default_shell_staging_dir()?;
    let staged_dll = stage_shell_dll(&src_dll, &staging_dir)?;
    let normalized_dll = normalize_registry_path(&staged_dll);

    // 3. Populate single-pointer key `HKCU\Software\SealBox\Shell` BEFORE exposing COM handlers
    //    so Explorer never observes a partially configured registration.
    let registered_at = current_unix_timestamp_string();
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("TargetExe"),
        &normalized_exe,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("BuildFlavor"),
        flavor.as_str(),
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("MenuStyle"),
        opts.menu_style.as_str(),
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("ShellDllPath"),
        &normalized_dll,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("Version"),
        env!("CARGO_PKG_VERSION"),
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_POINTER_KEY,
        Some("RegisteredAt"),
        &registered_at,
    )?;

    // 4. Register Classic `IContextMenu` COM server strictly under `HKCU\Software\Classes`.
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_CLSID_SUBKEY,
        None,
        "SealBox Shell Extension",
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_INPROC_SUBKEY,
        None,
        &normalized_dll,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_INPROC_SUBKEY,
        Some("ThreadingModel"),
        "Apartment",
    )?;

    // 5. Register context menu handlers on `*` and `Directory` ONLY (never `Folder`
    //    ContextMenuHandlers), plus right-drag handler on `Folder\shellex\DragDropHandlers`.
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_FILE_HANDLER_SUBKEY,
        None,
        SEALBOX_SHELL_CLSID,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_DIR_HANDLER_SUBKEY,
        None,
        SEALBOX_SHELL_CLSID,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        SHELL_FOLDER_DRAGDROP_SUBKEY,
        None,
        SEALBOX_SHELL_CLSID,
    )?;

    // 6. Optional Win10/11 `UserChoice`-compliant file associations and opt-in thumbnails.
    if opts.register_associations {
        register_file_associations_inner(&current_exe, opts.force_debug)?;
    }
    if opts.register_thumbnails {
        register_thumbnail_provider_inner(&current_exe, opts.force_debug)?;
    }

    // 7. Broadcast shell association refresh to Windows Explorer.
    notify_shell_assoc_changed();

    Ok(query_shell_status())
}

pub(super) fn unregister_shell(include_associations: bool) -> Result<(), String> {
    // Remove handlers first so Explorer stops instantiating the CLSID immediately.
    delete_reg_tree(HKEY_CURRENT_USER, SHELL_FILE_HANDLER_SUBKEY)?;
    delete_reg_tree(HKEY_CURRENT_USER, SHELL_DIR_HANDLER_SUBKEY)?;
    delete_reg_tree(HKEY_CURRENT_USER, SHELL_FOLDER_DRAGDROP_SUBKEY)?;
    delete_reg_tree(HKEY_CURRENT_USER, SHELL_CLSID_SUBKEY)?;
    delete_reg_tree(HKEY_CURRENT_USER, SHELL_POINTER_KEY)?;

    if include_associations {
        unregister_file_associations_inner()?;
    }

    notify_shell_assoc_changed();
    Ok(())
}

pub(super) fn register_file_associations(
    target_exe: &Path,
    force_debug: bool,
) -> Result<usize, String> {
    let count = register_file_associations_inner(target_exe, force_debug)?;
    notify_shell_assoc_changed();
    Ok(count)
}

fn register_file_associations_inner(
    target_exe: &Path,
    force_debug: bool,
) -> Result<usize, String> {
    if target_exe.as_os_str().is_empty() {
        return Err("cannot register file associations for empty executable path".into());
    }

    let existing = query_shell_status();
    check_file_associations_debug_guard(target_exe, force_debug, &existing)?;

    let default_icon = format_default_icon(target_exe);
    let open_command = format_open_command(target_exe);

    write_reg_sz(
        HKEY_CURRENT_USER,
        CAPABILITIES_KEY,
        Some("ApplicationName"),
        "SealBox",
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        CAPABILITIES_KEY,
        Some("ApplicationDescription"),
        "Lightweight native archive manager",
    )?;

    for &ext in ASSOCIATED_EXTENSIONS {
        let prog_id = prog_id_for_extension(ext);
        let prog_id_key = format!(r"Software\Classes\{prog_id}");
        let icon_key = format!(r"{prog_id_key}\DefaultIcon");
        let open_cmd_key = format!(r"{prog_id_key}\shell\open\command");
        let open_with_key = format!(r"Software\Classes\{ext}\OpenWithProgids");

        write_reg_sz(
            HKEY_CURRENT_USER,
            &prog_id_key,
            None,
            &friendly_name_for_extension(ext),
        )?;
        write_reg_sz(HKEY_CURRENT_USER, &icon_key, None, &default_icon)?;
        write_reg_sz(HKEY_CURRENT_USER, &open_cmd_key, None, &open_command)?;
        write_reg_sz(HKEY_CURRENT_USER, &open_with_key, Some(&prog_id), "")?;
        write_reg_sz(
            HKEY_CURRENT_USER,
            CAPABILITIES_FILE_ASSOC_KEY,
            Some(ext),
            &prog_id,
        )?;
    }

    write_reg_sz(
        HKEY_CURRENT_USER,
        REGISTERED_APPLICATIONS_KEY,
        Some(REGISTERED_APP_NAME),
        CAPABILITIES_KEY,
    )?;

    Ok(ASSOCIATED_EXTENSIONS.len())
}

pub(super) fn unregister_file_associations() -> Result<(), String> {
    unregister_file_associations_inner()?;
    notify_shell_assoc_changed();
    Ok(())
}

fn unregister_file_associations_inner() -> Result<(), String> {
    delete_reg_value(
        HKEY_CURRENT_USER,
        REGISTERED_APPLICATIONS_KEY,
        REGISTERED_APP_NAME,
    )?;
    delete_reg_tree(HKEY_CURRENT_USER, CAPABILITIES_KEY)?;

    for &ext in ASSOCIATED_EXTENSIONS {
        let prog_id = prog_id_for_extension(ext);
        let open_with_key = format!(r"Software\Classes\{ext}\OpenWithProgids");
        let prog_id_key = format!(r"Software\Classes\{prog_id}");

        // Remove ONLY SealBox's value under `OpenWithProgids` so sibling apps remain intact.
        delete_reg_value(HKEY_CURRENT_USER, &open_with_key, &prog_id)?;
        delete_reg_tree(HKEY_CURRENT_USER, &prog_id_key)?;
    }

    Ok(())
}

pub(super) fn register_thumbnail_provider(
    target_exe: &Path,
    force_debug: bool,
) -> Result<usize, String> {
    let count = register_thumbnail_provider_inner(target_exe, force_debug)?;
    notify_shell_assoc_changed();
    Ok(count)
}

fn register_thumbnail_provider_inner(
    target_exe: &Path,
    force_debug: bool,
) -> Result<usize, String> {
    if target_exe.as_os_str().is_empty() {
        return Err("cannot register thumbnail provider for empty executable path".into());
    }

    let existing = query_shell_status();
    check_file_associations_debug_guard(target_exe, force_debug, &existing)?;

    let src_dll = find_source_thumb_dll(target_exe).ok_or_else(|| {
        format!(
            "无法找到 sealbox_thumb.dll（已搜索 {} 及其上级构建目录）。请先构建原生 Windows Shell 扩展。\n\
             Could not locate sealbox_thumb.dll next to {} or in ancestor build directories.",
            target_exe.display(),
            target_exe.display(),
        )
    })?;
    let staging_dir = default_shell_staging_dir()?;
    let staged_dll = stage_thumb_dll(&src_dll, &staging_dir)?;
    let normalized_dll = normalize_registry_path(&staged_dll);

    // Register COM thumbnail provider strictly under `HKCU\Software\Classes` (process-isolated
    // in `dllhost.exe` by default).
    write_reg_sz(
        HKEY_CURRENT_USER,
        THUMB_CLSID_SUBKEY,
        None,
        "SealBox Archive Thumbnail Provider",
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        THUMB_INPROC_SUBKEY,
        None,
        &normalized_dll,
    )?;
    write_reg_sz(
        HKEY_CURRENT_USER,
        THUMB_INPROC_SUBKEY,
        Some("ThreadingModel"),
        "Apartment",
    )?;

    for &ext in THUMBNAIL_EXTENSIONS {
        let shellex_key = thumbnail_shellex_subkey(ext);
        write_reg_sz(
            HKEY_CURRENT_USER,
            &shellex_key,
            None,
            SEALBOX_THUMB_CLSID,
        )?;
    }

    Ok(THUMBNAIL_EXTENSIONS.len())
}

pub(super) fn unregister_thumbnail_provider() -> Result<(), String> {
    for &ext in THUMBNAIL_EXTENSIONS {
        let shellex_key = thumbnail_shellex_subkey(ext);
        let current = read_reg_sz(HKEY_CURRENT_USER, &shellex_key, None)?;
        if current
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case(SEALBOX_THUMB_CLSID))
        {
            delete_reg_tree(HKEY_CURRENT_USER, &shellex_key)?;
        }
    }

    delete_reg_tree(HKEY_CURRENT_USER, THUMB_CLSID_SUBKEY)?;
    notify_shell_assoc_changed();
    Ok(())
}
