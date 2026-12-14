use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::Arc;

use sealbox_7z_sys as ffi;

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressItem, CompressOptions,
        ExtractOptions, ProgressEvent,
    },
    engine::{ArchiveEngine, ArchiveSource},
};

struct RawEngineHandle(NonNull<ffi::SbEngine>);

// SAFETY: SbEngine holds an immutable loaded 7-Zip DLL module & discovered format table.
// Each open/probe/extract call creates its own independent COM IInArchive & stream handle.
unsafe impl Send for RawEngineHandle {}
unsafe impl Sync for RawEngineHandle {}

impl Drop for RawEngineHandle {
    fn drop(&mut self) {
        unsafe {
            ffi::sb_engine_destroy(self.0.as_ptr());
        }
    }
}

struct RawArchiveHandle(NonNull<ffi::SbArchive>);

impl Drop for RawArchiveHandle {
    fn drop(&mut self) {
        unsafe {
            ffi::sb_archive_close(self.0.as_ptr());
        }
    }
}

/// Production `ArchiveEngine` backed by native `7z.dll` / `7z.so` (7-Zip-zstd or official 7-Zip).
#[derive(Clone)]
pub struct SevenZipEngine {
    inner: Arc<RawEngineHandle>,
    lib_path: PathBuf,
}

impl SevenZipEngine {
    /// Loads a specific `7z.dll` / `7z.so` / `7z.dylib` library path.
    pub fn load(lib_path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = lib_path.as_ref().to_path_buf();
        let path_str = path_buf
            .to_str()
            .ok_or_else(|| SealBoxError::NotFound(path_buf.display().to_string()))?;
        let c_path = CString::new(path_str)
            .map_err(|_| SealBoxError::NotFound(path_buf.display().to_string()))?;

        let mut raw: *mut ffi::SbEngine = ptr::null_mut();
        let code = unsafe { ffi::sb_engine_create(c_path.as_ptr(), &mut raw) };
        map_status(code, path_str)?;

        let handle = NonNull::new(raw).ok_or_else(|| SealBoxError::Engine {
            code: -1,
            message: "sb_engine_create succeeded with null handle".into(),
        })?;

        Ok(Self {
            inner: Arc::new(RawEngineHandle(handle)),
            lib_path: path_buf,
        })
    }

    /// Searches standard runtime and workspace locations for the native 7-Zip shared library.
    pub fn load_auto() -> Result<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();

        if let Ok(env_path) = std::env::var("SEALBOX_7Z_LIB") {
            if !env_path.is_empty() {
                candidates.push(PathBuf::from(env_path));
            }
        }

        let lib_names: &[&str] = if cfg!(target_os = "windows") {
            &["7z.dll"]
        } else if cfg!(target_os = "macos") {
            &["7z.dylib", "lib7z.dylib", "7z.so"]
        } else {
            &["lib7z.so", "7z.so"]
        };

        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in lib_names {
                    candidates.push(dir.join(name));
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
            candidates.push(cwd.join("build/native/win-x64/7z.dll"));
            #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
            candidates.push(cwd.join("build/native/win-arm64/7z.dll"));
            for name in lib_names {
                candidates.push(cwd.join(name));
            }
        }

        for candidate in &candidates {
            if candidate.is_file() {
                return Self::load(candidate);
            }
        }

        Err(SealBoxError::NotFound(format!(
            "native 7-Zip library not found (searched {} candidates; set SEALBOX_7Z_LIB or run scripts/build-7z.ps1)",
            candidates.len()
        )))
    }

    pub fn lib_path(&self) -> &Path {
        &self.lib_path
    }

    pub fn format_count(&self) -> u32 {
        unsafe { ffi::sb_engine_format_count(self.inner.0.as_ptr()) }
    }

    fn open_raw(&self, source: &ArchiveSource, password: Option<&str>) -> Result<RawArchiveHandle> {
        let c_pwd = match password {
            Some(p) if !p.is_empty() => Some(CString::new(p).map_err(|_| {
                SealBoxError::InvalidPassword
            })?),
            _ => None,
        };
        let pwd_ptr = c_pwd.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        let mut raw_arc: *mut ffi::SbArchive = ptr::null_mut();

        let (code, ctx_name) = match source {
            ArchiveSource::Path(p) => {
                let c_path = CString::new(p.as_str())
                    .map_err(|_| SealBoxError::NotFound(p.clone()))?;
                let rc = unsafe {
                    ffi::sb_archive_open_path(
                        self.inner.0.as_ptr(),
                        c_path.as_ptr(),
                        pwd_ptr,
                        &mut raw_arc,
                    )
                };
                (rc, p.as_str())
            }
            #[cfg(unix)]
            ArchiveSource::FileDescriptor { fd, display_name } => {
                let c_name = CString::new(display_name.as_str())
                    .map_err(|_| SealBoxError::NotFound(display_name.clone()))?;
                let rc = unsafe {
                    ffi::sb_archive_open_fd(
                        self.inner.0.as_ptr(),
                        *fd,
                        c_name.as_ptr(),
                        pwd_ptr,
                        &mut raw_arc,
                    )
                };
                (rc, display_name.as_str())
            }
        };

        map_status(code, ctx_name)?;
        let nn = NonNull::new(raw_arc).ok_or_else(|| SealBoxError::Engine {
            code: -1,
            message: "sb_archive_open returned null handle".into(),
        })?;
        Ok(RawArchiveHandle(nn))
    }
}

impl ArchiveEngine for SevenZipEngine {
    fn inspect(&self, source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary> {
        let arc = self.open_raw(source, password)?;
        let mut raw_sum = ffi::SbArchiveSummary {
            format_name: [0; 32],
            entry_count: 0,
            total_uncompressed_size: 0,
            total_packed_size: 0,
            has_encrypted_headers: 0,
            has_encrypted_entries: 0,
            is_solid: 0,
        };

        let code = unsafe { ffi::sb_archive_get_summary(arc.0.as_ptr(), &mut raw_sum) };
        map_status(code, "inspect")?;

        let fmt_cstr = unsafe { CStr::from_ptr(raw_sum.format_name.as_ptr()) };
        let fmt_name = fmt_cstr.to_string_lossy();

        Ok(ArchiveSummary {
            format: ArchiveFormat::from_7z_name(&fmt_name),
            entry_count: raw_sum.entry_count,
            total_uncompressed_size: raw_sum.total_uncompressed_size,
            total_packed_size: raw_sum.total_packed_size,
            has_encrypted_headers: raw_sum.has_encrypted_headers != 0,
            has_encrypted_entries: raw_sum.has_encrypted_entries != 0,
            is_solid: raw_sum.is_solid != 0,
        })
    }

    fn list_entries(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        let arc = self.open_raw(source, password)?;
        let mut entries: Vec<ArchiveEntry> = Vec::new();

        unsafe extern "C" fn visit(
            user_data: *mut c_void,
            entry: *const ffi::SbEntryInfo,
        ) -> c_int {
            if user_data.is_null() || entry.is_null() {
                return 1;
            }
            let out = unsafe { &mut *(user_data as *mut Vec<ArchiveEntry>) };
            let e = unsafe { &*entry };
            let path = if !e.path_utf8.is_null() && e.path_len > 0 {
                let bytes = unsafe {
                    std::slice::from_raw_parts(e.path_utf8 as *const u8, e.path_len)
                };
                String::from_utf8_lossy(bytes).into_owned()
            } else {
                String::new()
            };

            out.push(ArchiveEntry {
                index: e.index,
                path,
                is_dir: e.is_dir != 0,
                size: e.size,
                packed_size: e.packed_size,
                modified_unix_secs: if e.modified_unix_secs > 0 {
                    Some(e.modified_unix_secs)
                } else {
                    None
                },
                crc32: if e.crc32 != 0 { Some(e.crc32) } else { None },
                is_encrypted: e.is_encrypted != 0,
            });
            0
        }

        let code = unsafe {
            ffi::sb_archive_list_entries(
                arc.0.as_ptr(),
                Some(visit),
                (&mut entries as *mut Vec<ArchiveEntry>).cast::<c_void>(),
            )
        };
        map_status(code, "list_entries")?;
        Ok(entries)
    }

    fn test_password(
        &self,
        source: &ArchiveSource,
        password: &str,
        target_entry_index: Option<u32>,
        cancel: &CancelToken,
    ) -> Result<bool> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let path = match source {
            ArchiveSource::Path(p) => p,
            #[cfg(unix)]
            ArchiveSource::FileDescriptor { .. } => {
                return Err(SealBoxError::UnsupportedFormat(
                    "fd-based probing planned in Stage 3".into(),
                ));
            }
        };

        let c_path = CString::new(path.as_str()).map_err(|_| SealBoxError::NotFound(path.clone()))?;
        let c_pwd = CString::new(password).map_err(|_| SealBoxError::InvalidPassword)?;
        let idx = target_entry_index.map_or(-1i64, i64::from);

        let code = unsafe {
            ffi::sb_archive_test_password_mem(
                self.inner.0.as_ptr(),
                c_path.as_ptr(),
                c_pwd.as_ptr(),
                idx,
            )
        };

        match ffi::SbStatus::from_code(code) {
            ffi::SbStatus::Ok => Ok(true),
            ffi::SbStatus::InvalidPassword | ffi::SbStatus::PasswordRequired => Ok(false),
            _ => {
                map_status(code, path)?;
                Ok(false)
            }
        }
    }

    fn extract(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let arc = self.open_raw(source, password)?;
        let c_out = CString::new(options.output_dir.as_str())
            .map_err(|_| SealBoxError::UnsafePath(options.output_dir.clone()))?;

        struct CallbackCtx<'a> {
            cancel: &'a CancelToken,
            on_progress: &'a (dyn Fn(ProgressEvent) + Send + Sync),
        }

        unsafe extern "C" fn on_c_progress(
            user_data: *mut c_void,
            completed_bytes: u64,
            total_bytes: u64,
            current_entry_utf8: *const c_char,
        ) -> c_int {
            if user_data.is_null() {
                return 0;
            }
            let ctx = unsafe { &*(user_data as *const CallbackCtx<'_>) };
            if ctx.cancel.is_cancelled() {
                return 1;
            }
            let entry = if !current_entry_utf8.is_null() {
                unsafe { CStr::from_ptr(current_entry_utf8) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            };
            (ctx.on_progress)(ProgressEvent {
                completed_bytes,
                total_bytes,
                current_entry: entry,
            });
            if ctx.cancel.is_cancelled() { 1 } else { 0 }
        }

        let ctx = CallbackCtx {
            cancel,
            on_progress,
        };

        let (sel_ptr, sel_len) = if options.selected_indices.is_empty() {
            (ptr::null(), 0u32)
        } else {
            (
                options.selected_indices.as_ptr(),
                options.selected_indices.len() as u32,
            )
        };

        let code = unsafe {
            ffi::sb_archive_extract(
                arc.0.as_ptr(),
                c_out.as_ptr(),
                sel_ptr,
                sel_len,
                options.threads,
                Some(on_c_progress),
                (&ctx as *const CallbackCtx<'_>) as *mut c_void,
            )
        };
        map_status(code, &options.output_dir)
    }

    fn compress(
        &self,
        output_archive: &Path,
        items: &[CompressItem],
        options: &CompressOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let fmt_name = options
            .format
            .to_7z_name()
            .ok_or_else(|| SealBoxError::UnsupportedFormat(format!("{:?}", options.format)))?;
        let c_fmt = CString::new(fmt_name)
            .map_err(|_| SealBoxError::UnsupportedFormat(fmt_name.to_string()))?;

        let c_method = match options.method.to_7z_method(&options.format) {
            Some(m) => Some(
                CString::new(m)
                    .map_err(|_| SealBoxError::UnsupportedFormat(m.to_string()))?,
            ),
            None => None,
        };

        let c_pwd = match options.password.as_deref() {
            Some(p) if !p.is_empty() => {
                Some(CString::new(p).map_err(|_| SealBoxError::InvalidPassword)?)
            }
            _ => None,
        };

        let out_str = output_archive
            .to_str()
            .ok_or_else(|| SealBoxError::UnsafePath(output_archive.display().to_string()))?;
        let c_out = CString::new(out_str)
            .map_err(|_| SealBoxError::UnsafePath(output_archive.display().to_string()))?;

        // Keep owned CStrings alive across the FFI call.
        let mut owned_strings: Vec<(CString, CString)> = Vec::with_capacity(items.len());
        for item in items {
            let src_str = item
                .source_path
                .to_str()
                .ok_or_else(|| SealBoxError::NotFound(item.source_path.display().to_string()))?;
            let c_src = CString::new(src_str)
                .map_err(|_| SealBoxError::NotFound(item.source_path.display().to_string()))?;
            let c_arc = CString::new(item.archive_path.as_str())
                .map_err(|_| SealBoxError::UnsafePath(item.archive_path.clone()))?;
            owned_strings.push((c_src, c_arc));
        }

        let ffi_items: Vec<ffi::SbCompressItem> = items
            .iter()
            .zip(owned_strings.iter())
            .map(|(item, (c_src, c_arc))| ffi::SbCompressItem {
                source_path_utf8: c_src.as_ptr(),
                archive_path_utf8: c_arc.as_ptr(),
                size: item.size,
                modified_unix_secs: item.modified_unix_secs,
                attrib: 0,
                is_dir: u8::from(item.is_dir),
            })
            .collect();

        let ffi_opts = ffi::SbCompressOptions {
            format_name_utf8: c_fmt.as_ptr(),
            method_utf8: c_method.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            password_utf8: c_pwd.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            level: options.level.unwrap_or(u32::MAX),
            threads: options.threads,
            encrypt_headers: u8::from(options.encrypt_headers),
            solid: u8::from(options.solid),
        };

        struct CallbackCtx<'a> {
            cancel: &'a CancelToken,
            on_progress: &'a (dyn Fn(ProgressEvent) + Send + Sync),
        }

        unsafe extern "C" fn on_c_progress(
            user_data: *mut c_void,
            completed_bytes: u64,
            total_bytes: u64,
            current_entry_utf8: *const c_char,
        ) -> c_int {
            if user_data.is_null() {
                return 0;
            }
            let ctx = unsafe { &*(user_data as *const CallbackCtx<'_>) };
            if ctx.cancel.is_cancelled() {
                return 1;
            }
            let entry = if !current_entry_utf8.is_null() {
                unsafe { CStr::from_ptr(current_entry_utf8) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            };
            (ctx.on_progress)(ProgressEvent {
                completed_bytes,
                total_bytes,
                current_entry: entry,
            });
            if ctx.cancel.is_cancelled() { 1 } else { 0 }
        }

        let ctx = CallbackCtx {
            cancel,
            on_progress,
        };

        let code = unsafe {
            ffi::sb_archive_compress(
                self.inner.0.as_ptr(),
                c_out.as_ptr(),
                ffi_items.as_ptr(),
                ffi_items.len() as u32,
                &ffi_opts,
                Some(on_c_progress),
                (&ctx as *const CallbackCtx<'_>) as *mut c_void,
            )
        };
        map_status(code, out_str)
    }
}

fn map_status(code: c_int, context: &str) -> Result<()> {
    match ffi::SbStatus::from_code(code) {
        ffi::SbStatus::Ok => Ok(()),
        ffi::SbStatus::NotFound => Err(SealBoxError::NotFound(context.to_string())),
        ffi::SbStatus::UnsupportedFormat => {
            Err(SealBoxError::UnsupportedFormat(context.to_string()))
        }
        ffi::SbStatus::PasswordRequired => Err(SealBoxError::PasswordRequired),
        ffi::SbStatus::InvalidPassword => Err(SealBoxError::InvalidPassword),
        ffi::SbStatus::Cancelled => Err(SealBoxError::Cancelled),
        ffi::SbStatus::InvalidArg => Err(SealBoxError::UnsafePath(context.to_string())),
        other => Err(SealBoxError::Engine {
            code,
            message: format!("{other:?} ({context})"),
        }),
    }
}
