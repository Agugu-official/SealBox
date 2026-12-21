//! Windows Credential Manager backend (`CredWriteW` / `CredReadW` / `CredDeleteW` / `CredFree`)
//! for [`super::WindowsCredentialKeyring`], scrubbing transient secret buffers before freeing.

use std::ffi::c_void;
use std::sync::atomic::{Ordering, compiler_fence};

use sealbox_core::password::SecretPassword;
use sealbox_core::{Result as CoreResult, SealBoxError};
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_MAX_GENERIC_TARGET_NAME_LENGTH,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

const CRED_TARGET_PREFIX: &str = "SealBox/Vault/";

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
