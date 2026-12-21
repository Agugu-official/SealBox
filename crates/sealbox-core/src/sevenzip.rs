use std::collections::HashSet;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};

use sealbox_7z_sys as ffi;
use zeroize::Zeroize;

/// NUL-terminated UTF-8 buffer for passing sensitive passwords across FFI that
/// deterministically wipes its backing allocation on drop.
struct ZeroizingCString {
    buf: Vec<u8>,
}

impl ZeroizingCString {
    fn new(s: &str) -> std::result::Result<Self, ()> {
        if s.as_bytes().contains(&0) {
            return Err(());
        }
        let mut buf = Vec::with_capacity(s.len() + 1);
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        Ok(Self { buf })
    }

    fn as_ptr(&self) -> *const c_char {
        self.buf.as_ptr().cast::<c_char>()
    }
}

impl Drop for ZeroizingCString {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

use crate::{
    Result, SealBoxError,
    archive::{
        ArchiveEntry, ArchiveFormat, ArchiveSummary, CancelToken, CompressItem, CompressOptions,
        ConflictPolicy, ExtractOptions, OpenOptions, ProgressEvent, UpdateOperation,
    },
    engine::{ArchiveEngine, ArchiveSource},
};

pub use crate::engine::{NestedArchiveTemp, detect_single_inner_tar, is_nested_archive_entry};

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

// SAFETY: Each `SbArchive` owns its independent COM `IInArchive` and stream handle.
// It is intentionally `!Sync` so all COM access is serialized exclusively via `Mutex`.
unsafe impl Send for RawArchiveHandle {}

impl Drop for RawArchiveHandle {
    fn drop(&mut self) {
        unsafe {
            ffi::sb_archive_close(self.0.as_ptr());
        }
    }
}

/// Persistent open read-only archive session backed by a single native `SbArchive` handle.
///
/// Serializes COM calls through an internal `Mutex` so desktop galleries and Quick Look
/// viewers can inspect metadata and stream entries into memory without reopening the archive
/// on every operation.
pub struct SevenZipSession {
    // Field drop order is safety-critical: `archive` MUST drop before `_engine` so
    // `sb_archive_close` releases COM objects inside `7z.dll`/`7z.so` while the shared
    // library is still loaded in memory.
    archive: Mutex<RawArchiveHandle>,
    _engine: Arc<RawEngineHandle>,
    source_label: String,
    format_name: String,
}

impl std::fmt::Debug for SevenZipSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SevenZipSession")
            .field("source_label", &self.source_label)
            .field("format_name", &self.format_name)
            .finish_non_exhaustive()
    }
}

impl SevenZipSession {
    /// Returns the source path or display label associated with this open session.
    pub fn source_label(&self) -> &str {
        &self.source_label
    }

    /// Returns the native 7-Zip format name reported when the session was opened.
    pub fn format_name(&self) -> &str {
        &self.format_name
    }

    fn lock_archive(&self) -> Result<MutexGuard<'_, RawArchiveHandle>> {
        self.archive.lock().map_err(|_| SealBoxError::Engine {
            code: ffi::SbStatus::InternalError as i32,
            message: format!("archive session mutex poisoned ({})", self.source_label),
        })
    }

    /// Returns high-level archive metadata without reopening the archive.
    pub fn summary(&self) -> Result<ArchiveSummary> {
        let guard = self.lock_archive()?;
        let (summary, _) = summary_from_raw(&guard)?;
        Ok(summary)
    }

    /// Lists all entries in the open archive without reopening it.
    pub fn list_entries(&self) -> Result<Vec<ArchiveEntry>> {
        let guard = self.lock_archive()?;
        list_entries_from_raw(&guard)
    }

    /// Retrieves the archive-level UTF-8 comment, if present, without reopening the archive.
    pub fn comment(&self) -> Result<Option<String>> {
        let guard = self.lock_archive()?;
        get_comment_from_raw(&guard)
    }

    /// Streams a single entry into memory using the already-open `SbArchive` handle.
    pub fn extract_entry_to_mem(
        &self,
        entry_index: u32,
        max_bytes: u64,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        let guard = self.lock_archive()?;
        extract_entry_to_mem_from_raw(&guard, entry_index, max_bytes, cancel)
    }

    /// Streams multiple entries into memory in ascending index order on the single open session
    /// for optimal solid-archive locality.
    ///
    /// Per-entry failures (such as `LimitExceeded` or corrupt entries) are returned in the
    /// matching `(entry_index, Result<Vec<u8>>)` element so remaining entries continue;
    /// cooperative cancellation via `cancel` aborts the batch with `Err(SealBoxError::Cancelled)`.
    pub fn extract_entries_to_mem_batch(
        &self,
        entry_indices: &[u32],
        max_bytes_per_entry: u64,
        cancel: &CancelToken,
    ) -> Result<Vec<(u32, Result<Vec<u8>>)>> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }
        if entry_indices.is_empty() {
            return Ok(Vec::new());
        }

        let mut sorted = entry_indices.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let guard = self.lock_archive()?;
        let mut results = Vec::with_capacity(sorted.len());
        for entry_index in sorted {
            if cancel.is_cancelled() {
                return Err(SealBoxError::Cancelled);
            }
            let item_res =
                extract_entry_to_mem_from_raw(&guard, entry_index, max_bytes_per_entry, cancel);
            if matches!(item_res, Err(SealBoxError::Cancelled)) {
                return Err(SealBoxError::Cancelled);
            }
            results.push((entry_index, item_res));
        }
        Ok(results)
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
        let actual_abi = unsafe { ffi::sb_engine_abi_version() };
        if actual_abi != ffi::SEALBOX_7Z_ABI_VERSION {
            return Err(SealBoxError::Engine {
                code: ffi::SbStatus::InternalError as i32,
                message: format!(
                    "sealbox-engine-7z ABI mismatch: expected v{}, got v{actual_abi}",
                    ffi::SEALBOX_7Z_ABI_VERSION
                ),
            });
        }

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
        let env_lib = std::env::var_os("SEALBOX_7Z_LIB")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let exe_path = std::env::current_exe().ok();
        let exe_dir = exe_path.as_deref().and_then(Path::parent);
        let cwd = std::env::current_dir().ok();

        let candidates = collect_auto_candidates(
            env_lib.as_deref(),
            exe_dir,
            cwd.as_deref(),
            workspace_native_subdir(),
            default_lib_names(),
            platform_system_lib_candidates(),
            cfg!(debug_assertions),
            |dir| dir.parent().is_some() && dir.join("Cargo.toml").is_file(),
        );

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

    /// Opens a persistent read-only [`SevenZipSession`] backed by a single `SbArchive` handle
    /// so repeated metadata lookups and in-memory entry extractions avoid reopening the archive.
    pub fn open_session(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<SevenZipSession> {
        let arc = self.open_raw(source, password)?;
        let (_, format_name) = summary_from_raw(&arc)?;
        Ok(SevenZipSession {
            archive: Mutex::new(arc),
            _engine: Arc::clone(&self.inner),
            source_label: source.label().to_string(),
            format_name,
        })
    }

    /// Safely extracts a single nested archive (or inner `.tar`) entry into a fresh
    /// [`SecureTempDir`](crate::security::SecureTempDir) via [`ArchiveEngine::extract`]
    /// (`preserve_paths: false`), guaranteeing Windows MotW `:Zone.Identifier` and macOS
    /// `com.apple.quarantine` propagate transitively (`CVE-2025-0411` immunity).
    pub fn extract_nested_entry_to_temp(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        entry: &ArchiveEntry,
        max_bytes: u64,
        cancel: &CancelToken,
    ) -> Result<NestedArchiveTemp> {
        <Self as ArchiveEngine>::extract_nested_entry_to_temp(
            self, source, password, entry, max_bytes, cancel,
        )
    }

    fn open_raw(&self, source: &ArchiveSource, password: Option<&str>) -> Result<RawArchiveHandle> {
        self.open_raw_ex(source, password, None)
    }

    fn open_raw_ex(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        code_page: Option<u32>,
    ) -> Result<RawArchiveHandle> {
        let c_pwd = match password {
            Some(p) if !p.is_empty() => {
                Some(ZeroizingCString::new(p).map_err(|_| SealBoxError::InvalidPassword)?)
            }
            _ => None,
        };
        let pwd_ptr = c_pwd.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        let mut missing_buf = [0 as c_char; 512];
        let open_opts = ffi::SbOpenOptions {
            password_utf8: pwd_ptr,
            code_page: code_page.unwrap_or(0),
            missing_volume_buf: missing_buf.as_mut_ptr(),
            missing_volume_buf_len: missing_buf.len(),
        };
        let mut raw_arc: *mut ffi::SbArchive = ptr::null_mut();

        let (code, ctx_name) = match source {
            ArchiveSource::Path(p) => {
                let c_path = CString::new(p.as_str())
                    .map_err(|_| SealBoxError::NotFound(p.clone()))?;
                let rc = unsafe {
                    ffi::sb_archive_open_path_ex(
                        self.inner.0.as_ptr(),
                        c_path.as_ptr(),
                        &open_opts,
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
                    ffi::sb_archive_open_fd_ex(
                        self.inner.0.as_ptr(),
                        *fd,
                        c_name.as_ptr(),
                        &open_opts,
                        &mut raw_arc,
                    )
                };
                (rc, display_name.as_str())
            }
        };

        if ffi::SbStatus::from_code(code) == ffi::SbStatus::MissingVolume {
            missing_buf[missing_buf.len() - 1] = 0;
            let missing_name = unsafe { CStr::from_ptr(missing_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let detail = if missing_name.is_empty() {
                ctx_name.to_string()
            } else {
                missing_name
            };
            return Err(SealBoxError::MissingVolume(detail));
        }

        map_status(code, ctx_name)?;
        let nn = NonNull::new(raw_arc).ok_or_else(|| SealBoxError::Engine {
            code: -1,
            message: "sb_archive_open returned null handle".into(),
        })?;
        Ok(RawArchiveHandle(nn))
    }

    fn extract_with_code_page(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        code_page: Option<u32>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let arc = self.open_raw_ex(source, password, code_page)?;
        let c_out = CString::new(options.output_dir.as_str())
            .map_err(|_| SealBoxError::UnsafePath(options.output_dir.clone()))?;

        let zero_byte_cap = options.max_total_uncompressed_bytes == Some(0);
        if options.preserve_paths || zero_byte_cap {
            let entries = list_entries_from_raw(&arc)?;
            let selected_filter: Option<HashSet<u32>> = if options.selected_indices.is_empty() {
                None
            } else {
                Some(options.selected_indices.iter().copied().collect())
            };
            let checked_entries: Vec<ArchiveEntry> = match selected_filter.as_ref() {
                Some(set) => entries
                    .into_iter()
                    .filter(|e| set.contains(&e.index))
                    .collect(),
                None => entries,
            };

            if options.preserve_paths {
                for collision in crate::security::detect_path_collisions(&checked_entries) {
                    if collision.kind == crate::security::PathCollisionKind::FileDirConflict {
                        return Err(SealBoxError::UnsafePath(format!(
                            "file-directory path collision between '{}' and '{}'",
                            collision.first_path, collision.second_path
                        )));
                    }
                }
            }

            if zero_byte_cap && checked_entries.iter().any(|e| !e.is_dir && e.size > 0) {
                return Err(SealBoxError::LimitExceeded(
                    "extracted bytes exceeded max_total_uncompressed_bytes (0)".into(),
                ));
            }
        }

        let max_output_bytes = options.max_total_uncompressed_bytes.unwrap_or(0);
        let ctx = ProgressCallbackCtx::new(cancel, on_progress, zero_byte_cap);

        let (sel_ptr, sel_len) = if options.selected_indices.is_empty() {
            (ptr::null(), 0u32)
        } else {
            let count = u32::try_from(options.selected_indices.len()).map_err(|_| {
                SealBoxError::Engine {
                    code: ffi::SbStatus::InvalidArg as i32,
                    message: "selected_indices length exceeds u32::MAX".into(),
                }
            })?;
            (options.selected_indices.as_ptr(), count)
        };

        let conflict_policy = map_conflict_policy(options.conflict_policy);
        let extract_flags = map_extract_flags(options.preserve_paths, options.filter_junk);
        let ffi_opts = ffi::SbExtractOptions {
            selected_indices: sel_ptr,
            selected_count: sel_len,
            threads: options.threads,
            max_output_bytes,
            conflict_policy,
            extract_flags,
        };

        let code = unsafe {
            ffi::sb_archive_extract_ex(
                arc.0.as_ptr(),
                c_out.as_ptr(),
                &ffi_opts,
                Some(on_c_progress),
                (&ctx as *const ProgressCallbackCtx<'_>) as *mut c_void,
            )
        };
        if ctx.zero_cap_exceeded.load(Ordering::Acquire) {
            return Err(SealBoxError::LimitExceeded(
                "extracted bytes exceeded max_total_uncompressed_bytes (0)".into(),
            ));
        }
        map_status(code, &options.output_dir)
    }
}

impl ArchiveEngine for SevenZipEngine {
    fn inspect(&self, source: &ArchiveSource, password: Option<&str>) -> Result<ArchiveSummary> {
        let arc = self.open_raw(source, password)?;
        let (summary, _) = summary_from_raw(&arc)?;
        Ok(summary)
    }

    fn inspect_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
    ) -> Result<ArchiveSummary> {
        let arc = self.open_raw_ex(source, open_opts.password, open_opts.code_page)?;
        let (summary, _) = summary_from_raw(&arc)?;
        Ok(summary)
    }

    fn list_entries(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Vec<ArchiveEntry>> {
        let arc = self.open_raw(source, password)?;
        list_entries_from_raw(&arc)
    }

    fn list_entries_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
    ) -> Result<Vec<ArchiveEntry>> {
        let arc = self.open_raw_ex(source, open_opts.password, open_opts.code_page)?;
        list_entries_from_raw(&arc)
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

        #[allow(clippy::infallible_destructuring_match)]
        let path = match source {
            ArchiveSource::Path(p) => p,
            #[cfg(unix)]
            ArchiveSource::FileDescriptor { .. } => {
                return Err(SealBoxError::UnsupportedFormat(
                    "fd-based probing planned in Stage 5".into(),
                ));
            }
        };

        let c_path = CString::new(path.as_str()).map_err(|_| SealBoxError::NotFound(path.clone()))?;
        let c_pwd = ZeroizingCString::new(password).map_err(|_| SealBoxError::InvalidPassword)?;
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
        self.extract_with_code_page(source, password, None, options, cancel, on_progress)
    }

    fn extract_with_options(
        &self,
        source: &ArchiveSource,
        open_opts: &OpenOptions<'_>,
        options: &ExtractOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        self.extract_with_code_page(
            source,
            open_opts.password,
            open_opts.code_page,
            options,
            cancel,
            on_progress,
        )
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

        crate::security::reject_if_symlink_or_reparse(output_archive)?;

        let owned_opts = OwnedCompressOptions::from_options(options, true)?;
        let ffi_opts = owned_opts.as_ffi();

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

        let ctx = ProgressCallbackCtx::new(cancel, on_progress, false);

        let items_ptr = if ffi_items.is_empty() {
            ptr::null()
        } else {
            ffi_items.as_ptr()
        };

        let item_count = u32::try_from(ffi_items.len()).map_err(|_| SealBoxError::Engine {
            code: ffi::SbStatus::InvalidArg as i32,
            message: "compress items length exceeds u32::MAX".into(),
        })?;

        let code = unsafe {
            ffi::sb_archive_compress(
                self.inner.0.as_ptr(),
                c_out.as_ptr(),
                items_ptr,
                item_count,
                &ffi_opts,
                Some(on_c_progress),
                (&ctx as *const ProgressCallbackCtx<'_>) as *mut c_void,
            )
        };
        map_status(code, out_str)
    }

    fn get_comment(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
    ) -> Result<Option<String>> {
        let arc = self.open_raw(source, password)?;
        get_comment_from_raw(&arc)
    }

    fn extract_entry_to_mem(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        entry_index: u32,
        max_bytes: u64,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let arc = self.open_raw(source, password)?;
        extract_entry_to_mem_from_raw(&arc, entry_index, max_bytes, cancel)
    }

    fn test_archive(
        &self,
        source: &ArchiveSource,
        password: Option<&str>,
        threads: u32,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let arc = self.open_raw(source, password)?;
        let ctx = ProgressCallbackCtx::new(cancel, on_progress, false);

        let code = unsafe {
            ffi::sb_archive_test_archive(
                arc.0.as_ptr(),
                threads,
                Some(on_c_progress),
                (&ctx as *const ProgressCallbackCtx<'_>) as *mut c_void,
            )
        };
        map_status(code, "test_archive")
    }

    fn update_archive(
        &self,
        existing_archive: &Path,
        output_archive: &Path,
        existing_password: Option<&str>,
        ops: &[UpdateOperation],
        options: &CompressOptions,
        cancel: &CancelToken,
        on_progress: &(dyn Fn(ProgressEvent) + Send + Sync),
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(SealBoxError::Cancelled);
        }

        let existing_str = existing_archive
            .to_str()
            .ok_or_else(|| SealBoxError::NotFound(existing_archive.display().to_string()))?;
        let c_existing = CString::new(existing_str)
            .map_err(|_| SealBoxError::NotFound(existing_archive.display().to_string()))?;

        crate::security::reject_if_symlink_or_reparse(output_archive)?;

        let out_str = output_archive
            .to_str()
            .ok_or_else(|| SealBoxError::UnsafePath(output_archive.display().to_string()))?;
        let c_out = CString::new(out_str)
            .map_err(|_| SealBoxError::UnsafePath(output_archive.display().to_string()))?;

        let c_existing_pwd = match existing_password {
            Some(p) if !p.is_empty() => {
                Some(ZeroizingCString::new(p).map_err(|_| SealBoxError::InvalidPassword)?)
            }
            _ => None,
        };

        let owned_opts = OwnedCompressOptions::from_options(options, false)?;
        let ffi_opts = owned_opts.as_ffi();

        struct OwnedUpdateStrings {
            source_path: Option<CString>,
            archive_path: Option<CString>,
        }

        let mut owned_strings: Vec<OwnedUpdateStrings> = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                UpdateOperation::Keep(_) => {
                    owned_strings.push(OwnedUpdateStrings {
                        source_path: None,
                        archive_path: None,
                    });
                }
                UpdateOperation::Rename { new_path, .. } => {
                    let c_arc = CString::new(new_path.as_str())
                        .map_err(|_| SealBoxError::UnsafePath(new_path.clone()))?;
                    owned_strings.push(OwnedUpdateStrings {
                        source_path: None,
                        archive_path: Some(c_arc),
                    });
                }
                UpdateOperation::Add(item) => {
                    let c_src = if item.is_dir {
                        match item.source_path.to_str() {
                            Some(s) if !s.is_empty() => Some(CString::new(s).map_err(|_| {
                                SealBoxError::NotFound(item.source_path.display().to_string())
                            })?),
                            _ => None,
                        }
                    } else {
                        let src_str = item.source_path.to_str().ok_or_else(|| {
                            SealBoxError::NotFound(item.source_path.display().to_string())
                        })?;
                        Some(CString::new(src_str).map_err(|_| {
                            SealBoxError::NotFound(item.source_path.display().to_string())
                        })?)
                    };
                    let c_arc = CString::new(item.archive_path.as_str())
                        .map_err(|_| SealBoxError::UnsafePath(item.archive_path.clone()))?;
                    owned_strings.push(OwnedUpdateStrings {
                        source_path: c_src,
                        archive_path: Some(c_arc),
                    });
                }
            }
        }

        let ffi_items: Vec<ffi::SbUpdateItem> = ops
            .iter()
            .zip(owned_strings.iter())
            .map(|(op, strs)| match op {
                UpdateOperation::Keep(old_index) => ffi::SbUpdateItem {
                    op_kind: ffi::SbUpdateOpKind::Keep as u32,
                    old_index: *old_index,
                    source_path_utf8: ptr::null(),
                    archive_path_utf8: ptr::null(),
                    size: 0,
                    modified_unix_secs: 0,
                    attrib: 0,
                    is_dir: 0,
                },
                UpdateOperation::Rename { old_index, .. } => ffi::SbUpdateItem {
                    op_kind: ffi::SbUpdateOpKind::Rename as u32,
                    old_index: *old_index,
                    source_path_utf8: ptr::null(),
                    archive_path_utf8: strs
                        .archive_path
                        .as_ref()
                        .map_or(ptr::null(), |s| s.as_ptr()),
                    size: 0,
                    modified_unix_secs: 0,
                    attrib: 0,
                    is_dir: 0,
                },
                UpdateOperation::Add(item) => ffi::SbUpdateItem {
                    op_kind: ffi::SbUpdateOpKind::Add as u32,
                    old_index: 0,
                    source_path_utf8: strs
                        .source_path
                        .as_ref()
                        .map_or(ptr::null(), |s| s.as_ptr()),
                    archive_path_utf8: strs
                        .archive_path
                        .as_ref()
                        .map_or(ptr::null(), |s| s.as_ptr()),
                    size: item.size,
                    modified_unix_secs: item.modified_unix_secs,
                    attrib: 0,
                    is_dir: u8::from(item.is_dir),
                },
            })
            .collect();

        let ctx = ProgressCallbackCtx::new(cancel, on_progress, false);

        let items_ptr = if ffi_items.is_empty() {
            ptr::null()
        } else {
            ffi_items.as_ptr()
        };

        let item_count = u32::try_from(ffi_items.len()).map_err(|_| SealBoxError::Engine {
            code: ffi::SbStatus::InvalidArg as i32,
            message: "update items length exceeds u32::MAX".into(),
        })?;

        let code = unsafe {
            ffi::sb_archive_update(
                self.inner.0.as_ptr(),
                c_existing.as_ptr(),
                c_out.as_ptr(),
                c_existing_pwd.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                items_ptr,
                item_count,
                &ffi_opts,
                Some(on_c_progress),
                (&ctx as *const ProgressCallbackCtx<'_>) as *mut c_void,
            )
        };
        map_status(code, out_str)
    }
}

fn summary_from_raw(arc: &RawArchiveHandle) -> Result<(ArchiveSummary, String)> {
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
    let fmt_name = fmt_cstr.to_string_lossy().into_owned();

    let summary = ArchiveSummary {
        format: ArchiveFormat::from_7z_name(&fmt_name),
        entry_count: raw_sum.entry_count,
        total_uncompressed_size: raw_sum.total_uncompressed_size,
        total_packed_size: raw_sum.total_packed_size,
        has_encrypted_headers: raw_sum.has_encrypted_headers != 0,
        has_encrypted_entries: raw_sum.has_encrypted_entries != 0,
        is_solid: raw_sum.is_solid != 0,
    };
    Ok((summary, fmt_name))
}

fn get_comment_from_raw(arc: &RawArchiveHandle) -> Result<Option<String>> {
    let mut len: usize = 0;
    let code = unsafe { ffi::sb_archive_get_comment(arc.0.as_ptr(), ptr::null_mut(), 0, &mut len) };
    map_status(code, "get_comment")?;
    if len == 0 {
        return Ok(None);
    }

    let mut buf = vec![0u8; len.saturating_add(1)];
    let mut actual_len: usize = 0;
    let code = unsafe {
        ffi::sb_archive_get_comment(
            arc.0.as_ptr(),
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
            &mut actual_len,
        )
    };
    map_status(code, "get_comment")?;
    if actual_len == 0 {
        return Ok(None);
    }

    buf.truncate(actual_len.min(len));
    let comment = String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Ok(Some(comment))
}

fn extract_entry_to_mem_from_raw(
    arc: &RawArchiveHandle,
    entry_index: u32,
    max_bytes: u64,
    cancel: &CancelToken,
) -> Result<Vec<u8>> {
    if cancel.is_cancelled() {
        return Err(SealBoxError::Cancelled);
    }

    struct MemSinkCtx<'a> {
        cancel: &'a CancelToken,
        buf: Vec<u8>,
        max_bytes: u64,
        limit_exceeded: bool,
    }

    unsafe extern "C" fn on_mem_write(
        user_data: *mut c_void,
        data: *const u8,
        len: usize,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            if user_data.is_null() {
                return 1;
            }
            let ctx = unsafe { &mut *(user_data as *mut MemSinkCtx<'_>) };
            if ctx.cancel.is_cancelled() {
                return 1;
            }
            if len > 0 {
                if data.is_null() {
                    return 1;
                }
                if ctx.max_bytes > 0
                    && (ctx.buf.len() as u64).saturating_add(len as u64) > ctx.max_bytes
                {
                    ctx.limit_exceeded = true;
                    return 1;
                }
                let slice = unsafe { std::slice::from_raw_parts(data, len) };
                ctx.buf.extend_from_slice(slice);
            }
            if ctx.cancel.is_cancelled() { 1 } else { 0 }
        }))
        .unwrap_or(1)
    }

    let mut ctx = MemSinkCtx {
        cancel,
        buf: Vec::new(),
        max_bytes,
        limit_exceeded: false,
    };

    let code = unsafe {
        ffi::sb_archive_extract_entry_to_mem(
            arc.0.as_ptr(),
            entry_index,
            max_bytes,
            Some(on_mem_write),
            (&mut ctx as *mut MemSinkCtx<'_>).cast::<c_void>(),
        )
    };

    if ctx.limit_exceeded {
        return Err(SealBoxError::LimitExceeded(format!(
            "entry {entry_index} exceeded max_bytes ({max_bytes})"
        )));
    }
    map_status(code, &format!("extract_entry_to_mem({entry_index})"))?;
    Ok(ctx.buf)
}

fn list_entries_from_raw(arc: &RawArchiveHandle) -> Result<Vec<ArchiveEntry>> {
    let mut entries: Vec<ArchiveEntry> = Vec::new();

    unsafe extern "C" fn visit(user_data: *mut c_void, entry: *const ffi::SbEntryInfo) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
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
                is_symlink: e.is_symlink != 0,
            });
            0
        }))
        .unwrap_or(1)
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

struct ProgressCallbackCtx<'a> {
    cancel: &'a CancelToken,
    on_progress: &'a (dyn Fn(ProgressEvent) + Send + Sync),
    enforce_zero_cap: bool,
    zero_cap_exceeded: AtomicBool,
}

impl<'a> ProgressCallbackCtx<'a> {
    fn new(
        cancel: &'a CancelToken,
        on_progress: &'a (dyn Fn(ProgressEvent) + Send + Sync),
        enforce_zero_cap: bool,
    ) -> Self {
        Self {
            cancel,
            on_progress,
            enforce_zero_cap,
            zero_cap_exceeded: AtomicBool::new(false),
        }
    }
}

unsafe extern "C" fn on_c_progress(
    user_data: *mut c_void,
    completed_bytes: u64,
    total_bytes: u64,
    current_entry_utf8: *const c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if user_data.is_null() {
            return 0;
        }
        let ctx = unsafe { &*(user_data as *const ProgressCallbackCtx<'_>) };
        if ctx.cancel.is_cancelled() {
            return 1;
        }
        if ctx.enforce_zero_cap && completed_bytes > 0 {
            ctx.zero_cap_exceeded.store(true, Ordering::Release);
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
    }))
    .unwrap_or(1)
}

struct OwnedCompressOptions {
    c_fmt: Option<CString>,
    c_method: Option<CString>,
    c_pwd: Option<ZeroizingCString>,
    c_zip_enc: Option<CString>,
    c_comment: Option<CString>,
    c_sfx_stub: Option<CString>,
    level: u32,
    threads: u32,
    encrypt_headers: u8,
    solid: u8,
    dict_size_bytes: u64,
    word_size: u32,
    volume_size_bytes: u64,
}

impl OwnedCompressOptions {
    fn from_options(options: &CompressOptions, require_format: bool) -> Result<Self> {
        let c_fmt = match options.format.to_7z_name() {
            Some(fmt_name) => Some(
                CString::new(fmt_name)
                    .map_err(|_| SealBoxError::UnsupportedFormat(fmt_name.to_string()))?,
            ),
            None if require_format => {
                return Err(SealBoxError::UnsupportedFormat(format!(
                    "{:?}",
                    options.format
                )));
            }
            None => None,
        };

        let c_method = match options.method.to_7z_method(&options.format) {
            Some(m) => {
                Some(CString::new(m).map_err(|_| SealBoxError::UnsupportedFormat(m.to_string()))?)
            }
            None => None,
        };

        let c_pwd = match options.password.as_ref() {
            Some(p) if !p.is_empty() => {
                Some(ZeroizingCString::new(p.expose()).map_err(|_| SealBoxError::InvalidPassword)?)
            }
            _ => None,
        };

        let c_zip_enc = match options.zip_encryption.as_deref() {
            Some(enc) if !enc.is_empty() => Some(
                CString::new(enc)
                    .map_err(|_| SealBoxError::UnsupportedFormat("invalid zip_encryption".into()))?,
            ),
            _ => None,
        };

        let c_comment = match options.comment.as_deref() {
            Some(comment) if !comment.is_empty() => Some(
                CString::new(comment)
                    .map_err(|_| SealBoxError::UnsafePath("archive comment contains NUL".into()))?,
            ),
            _ => None,
        };

        let c_sfx_stub = match options.sfx_stub_path.as_deref() {
            Some(path) => {
                let s = path
                    .to_str()
                    .ok_or_else(|| SealBoxError::NotFound(path.display().to_string()))?;
                Some(
                    CString::new(s)
                        .map_err(|_| SealBoxError::UnsafePath(path.display().to_string()))?,
                )
            }
            None => None,
        };

        Ok(Self {
            c_fmt,
            c_method,
            c_pwd,
            c_zip_enc,
            c_comment,
            c_sfx_stub,
            level: options.level.unwrap_or(u32::MAX),
            threads: options.threads,
            encrypt_headers: u8::from(options.encrypt_headers),
            solid: u8::from(options.solid),
            dict_size_bytes: options.dict_size_bytes.unwrap_or(0),
            word_size: options.word_size.unwrap_or(0),
            volume_size_bytes: options.volume_size_bytes.unwrap_or(0),
        })
    }

    fn as_ffi(&self) -> ffi::SbCompressOptions {
        ffi::SbCompressOptions {
            format_name_utf8: self.c_fmt.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            method_utf8: self.c_method.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            password_utf8: self.c_pwd.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            level: self.level,
            threads: self.threads,
            encrypt_headers: self.encrypt_headers,
            solid: self.solid,
            dict_size_bytes: self.dict_size_bytes,
            word_size: self.word_size,
            volume_size_bytes: self.volume_size_bytes,
            zip_encryption_utf8: self.c_zip_enc.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            comment_utf8: self.c_comment.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            sfx_stub_path_utf8: self.c_sfx_stub.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        }
    }
}

const EXE_ANCESTOR_WORKSPACE_DEPTH: usize = 4;

fn default_lib_names() -> &'static [&'static str] {
    if cfg!(target_os = "windows") {
        &["7z.dll"]
    } else if cfg!(target_os = "macos") {
        &["7z.dylib", "lib7z.dylib", "7z.so"]
    } else {
        &["lib7z.so", "7z.so"]
    }
}

fn platform_system_lib_candidates() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "/opt/homebrew/lib/7zip/7z.so",
            "/opt/homebrew/lib/7zip/7z.dylib",
            "/usr/local/lib/7zip/7z.so",
            "/usr/local/lib/7zip/7z.dylib",
            "/usr/lib/7zip/7z.so",
        ]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        &["/usr/lib/7zip/7z.so", "/usr/local/lib/7zip/7z.so"]
    }
    #[cfg(not(unix))]
    {
        &[]
    }
}

/// Builds the ordered, deduplicated search list used by [`SevenZipEngine::load_auto`]:
/// 1. Explicit `SEALBOX_7Z_LIB` override
/// 2. `<exe_dir>/<lib>` (production / portable / staged layout)
/// 3. `<ancestor>/<workspace_subdir>/<lib>` walking up to 4 parent ancestors of `exe_dir`,
///    probing only non-root directories satisfying `is_workspace_root` (e.g. containing `Cargo.toml`)
/// 4. Platform system library paths (ahead of all `cwd` candidates to prevent CWD DLL hijacking)
/// 5. `<cwd>/<workspace_subdir>/<lib>` only when `cwd` is a non-root directory satisfying
///    `is_workspace_root`
/// 6. Bare `<cwd>/<lib>` only when `allow_cwd_bare` is `true` (disabled in Release builds)
#[allow(clippy::too_many_arguments)]
fn collect_auto_candidates<F>(
    env_lib: Option<&Path>,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
    workspace_subdir: Option<&str>,
    lib_names: &[&str],
    system_paths: &[&str],
    allow_cwd_bare: bool,
    is_workspace_root: F,
) -> Vec<PathBuf>
where
    F: Fn(&Path) -> bool,
{
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_unique = |path: PathBuf| {
        if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
            candidates.push(path);
        }
    };

    if let Some(env_path) = env_lib.filter(|p| !p.as_os_str().is_empty()) {
        push_unique(env_path.to_path_buf());
    }

    if let Some(dir) = exe_dir.filter(|p| !p.as_os_str().is_empty()) {
        for name in lib_names {
            push_unique(dir.join(name));
        }

        if let Some(subdir) = workspace_subdir.filter(|s| !s.is_empty()) {
            for ancestor in dir.ancestors().skip(1).take(EXE_ANCESTOR_WORKSPACE_DEPTH) {
                if ancestor.parent().is_none() || !is_workspace_root(ancestor) {
                    continue;
                }
                for name in lib_names {
                    push_unique(ancestor.join(subdir).join(name));
                }
            }
        }
    }

    for sys_path in system_paths {
        if !sys_path.is_empty() {
            push_unique(PathBuf::from(sys_path));
        }
    }

    if let Some(dir) = cwd.filter(|p| !p.as_os_str().is_empty()) {
        if let Some(subdir) = workspace_subdir.filter(|s| !s.is_empty()) {
            if dir.parent().is_some() && is_workspace_root(dir) {
                for name in lib_names {
                    push_unique(dir.join(subdir).join(name));
                }
            }
        }
        if allow_cwd_bare {
            for name in lib_names {
                push_unique(dir.join(name));
            }
        }
    }

    candidates
}

/// Workspace-relative native library directory for the current build flavor.
///
/// `foss` builds MUST only ever probe the `*-foss` directory produced by
/// `scripts/build-7z.{ps1,sh} --foss`, so a full (UnRAR-enabled) library can never be
/// auto-loaded into a FOSS binary during development.
fn workspace_native_subdir() -> Option<&'static str> {
    workspace_native_subdir_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(feature = "foss"),
    )
}

fn workspace_native_subdir_for(
    target_os: &str,
    target_arch: &str,
    foss: bool,
) -> Option<&'static str> {
    let subdir = match (target_os, target_arch, foss) {
        ("windows", "x86_64", false) => "build/native/win-x64",
        ("windows", "x86_64", true) => "build/native/win-x64-foss",
        ("windows", "aarch64", false) => "build/native/win-arm64",
        ("windows", "aarch64", true) => "build/native/win-arm64-foss",
        ("linux", "x86_64", false) => "build/native/linux-x64",
        ("linux", "x86_64", true) => "build/native/linux-x64-foss",
        ("linux", "aarch64", false) => "build/native/linux-arm64",
        ("linux", "aarch64", true) => "build/native/linux-arm64-foss",
        ("macos", "aarch64", false) => "build/native/macos-arm64",
        ("macos", "aarch64", true) => "build/native/macos-arm64-foss",
        ("macos", "x86_64", false) => "build/native/macos-x64",
        ("macos", "x86_64", true) => "build/native/macos-x64-foss",
        _ => return None,
    };
    Some(subdir)
}

fn map_conflict_policy(policy: ConflictPolicy) -> u32 {
    match policy {
        ConflictPolicy::Overwrite | ConflictPolicy::Ask => ffi::SbConflictPolicy::Overwrite as u32,
        ConflictPolicy::Skip => ffi::SbConflictPolicy::Skip as u32,
        ConflictPolicy::AutoRename => ffi::SbConflictPolicy::AutoRename as u32,
        ConflictPolicy::OverwriteOlder => ffi::SbConflictPolicy::OverwriteOlder as u32,
    }
}

fn map_extract_flags(preserve_paths: bool, filter_junk: bool) -> u32 {
    let mut flags = 0u32;
    if preserve_paths {
        flags |= ffi::SB_EXTRACT_PRESERVE_PATHS;
    }
    if filter_junk {
        flags |= ffi::SB_EXTRACT_FILTER_JUNK;
    }
    flags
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
        ffi::SbStatus::UnsafePath => Err(SealBoxError::UnsafePath(context.to_string())),
        ffi::SbStatus::LimitExceeded => Err(SealBoxError::LimitExceeded(context.to_string())),
        ffi::SbStatus::CorruptArchive => Err(SealBoxError::CorruptArchive(context.to_string())),
        ffi::SbStatus::MissingVolume => Err(SealBoxError::MissingVolume(context.to_string())),
        other => Err(SealBoxError::Engine {
            code,
            message: format!("{other:?} ({context})"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::SecretPassword;

    #[test]
    fn extract_policy_and_flags_map_to_abi_v3() {
        assert_eq!(
            map_conflict_policy(ConflictPolicy::Overwrite),
            ffi::SbConflictPolicy::Overwrite as u32
        );
        assert_eq!(
            map_conflict_policy(ConflictPolicy::Ask),
            ffi::SbConflictPolicy::Overwrite as u32
        );
        assert_eq!(
            map_conflict_policy(ConflictPolicy::Skip),
            ffi::SbConflictPolicy::Skip as u32
        );
        assert_eq!(
            map_conflict_policy(ConflictPolicy::AutoRename),
            ffi::SbConflictPolicy::AutoRename as u32
        );
        assert_eq!(
            map_conflict_policy(ConflictPolicy::OverwriteOlder),
            ffi::SbConflictPolicy::OverwriteOlder as u32
        );
        assert_eq!(
            map_extract_flags(true, false),
            ffi::SB_EXTRACT_PRESERVE_PATHS
        );
        assert_eq!(map_extract_flags(false, false), 0);
        assert_eq!(
            map_extract_flags(false, true),
            ffi::SB_EXTRACT_FILTER_JUNK
        );
        assert_eq!(
            map_extract_flags(true, true),
            ffi::SB_EXTRACT_PRESERVE_PATHS | ffi::SB_EXTRACT_FILTER_JUNK
        );
    }

    #[test]
    fn owned_compress_options_treats_empty_secret_password_as_null() {
        let empty = CompressOptions {
            password: Some(SecretPassword::new("")),
            ..CompressOptions::default()
        };
        let owned_empty = OwnedCompressOptions::from_options(&empty, true)
            .expect("empty secret password should convert cleanly");
        assert!(owned_empty.as_ffi().password_utf8.is_null());

        let present = CompressOptions {
            password: Some(SecretPassword::new("TopSecret#3")),
            ..CompressOptions::default()
        };
        let owned_present = OwnedCompressOptions::from_options(&present, true)
            .expect("non-empty secret password should convert cleanly");
        let ffi_opts = owned_present.as_ffi();
        assert!(!ffi_opts.password_utf8.is_null());
        let raw = unsafe { CStr::from_ptr(ffi_opts.password_utf8) };
        assert_eq!(raw.to_str().unwrap(), "TopSecret#3");
    }

    #[test]
    fn linked_native_engine_matches_expected_abi_v3() {
        assert_eq!(
            unsafe { ffi::sb_engine_abi_version() },
            ffi::SEALBOX_7Z_ABI_VERSION
        );
    }

    fn test_summary(format: ArchiveFormat, entry_count: u32) -> ArchiveSummary {
        ArchiveSummary {
            format,
            entry_count,
            total_uncompressed_size: 4096,
            total_packed_size: 1024,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            is_solid: false,
        }
    }

    fn test_entry(index: u32, path: &str, is_dir: bool, is_symlink: bool) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir,
            size: if is_dir { 0 } else { 4096 },
            packed_size: if is_dir { 0 } else { 1024 },
            modified_unix_secs: None,
            crc32: None,
            is_encrypted: false,
            is_symlink,
        }
    }

    #[test]
    fn detect_single_inner_tar_recognizes_compressed_tar_streams() {
        let single_stream_formats = [
            ArchiveFormat::Gzip,
            ArchiveFormat::Bzip2,
            ArchiveFormat::Xz,
            ArchiveFormat::Zstd,
            ArchiveFormat::Lz4,
            ArchiveFormat::Lz5,
            ArchiveFormat::Lizard,
            ArchiveFormat::Brotli,
        ];
        for fmt in single_stream_formats {
            let summary = test_summary(fmt.clone(), 1);
            let entries = [test_entry(0, "backup.tar", false, false)];
            assert_eq!(
                detect_single_inner_tar(&summary, &entries),
                Some(0),
                "expected inner tar detection for {fmt:?}"
            );
        }

        // Case-insensitive .TAR, non-zero entry index, and subdirectory path.
        assert_eq!(
            detect_single_inner_tar(
                &test_summary(ArchiveFormat::Gzip, 1),
                &[test_entry(4, "ARCHIVE.TAR", false, false)]
            ),
            Some(4)
        );
        assert_eq!(
            detect_single_inner_tar(
                &test_summary(ArchiveFormat::Zstd, 1),
                &[test_entry(2, "nested/bundle.tar", false, false)]
            ),
            Some(2)
        );

        // Inner entry retaining compound .tar.<comp> name (stem ends with .tar).
        for (fmt, name) in [
            (ArchiveFormat::Gzip, "release.tar.gz"),
            (ArchiveFormat::Zstd, "release.TAR.ZST"),
            (ArchiveFormat::Bzip2, "release.tar.bz2"),
            (ArchiveFormat::Xz, "release.tar.xz"),
            (ArchiveFormat::Lz4, "release.tar.lz4"),
            (ArchiveFormat::Lz5, "release.tar.lz5"),
            (ArchiveFormat::Lizard, "release.tar.lizard"),
            (ArchiveFormat::Brotli, "release.tar.br"),
        ] {
            assert_eq!(
                detect_single_inner_tar(
                    &test_summary(fmt.clone(), 1),
                    &[test_entry(0, name, false, false)]
                ),
                Some(0),
                "expected compound stem detection for {fmt:?} / {name}"
            );
        }

        // Non-compressor container formats must NOT auto-unwrap even with a single .tar entry.
        for fmt in [
            ArchiveFormat::Tar,
            ArchiveFormat::Zip,
            ArchiveFormat::SevenZip,
            ArchiveFormat::Rar,
            ArchiveFormat::Rar5,
            ArchiveFormat::Iso,
            ArchiveFormat::Cab,
            ArchiveFormat::Unknown,
        ] {
            assert_eq!(
                detect_single_inner_tar(
                    &test_summary(fmt.clone(), 1),
                    &[test_entry(0, "backup.tar", false, false)]
                ),
                None,
                "did not expect inner tar unwrap for {fmt:?}"
            );
        }

        // Non-tar files, false-positive extensions, empty/multi-file/dir/symlink entries.
        let gzip = test_summary(ArchiveFormat::Gzip, 1);
        for bad_name in ["readme.txt", "notes.tar.txt", ".tar", ""] {
            assert_eq!(
                detect_single_inner_tar(&gzip, &[test_entry(0, bad_name, false, false)]),
                None,
                "should not detect '{bad_name}' as inner tar"
            );
        }
        assert_eq!(detect_single_inner_tar(&gzip, &[]), None);
        assert_eq!(
            detect_single_inner_tar(
                &test_summary(ArchiveFormat::Gzip, 2),
                &[
                    test_entry(0, "a.tar", false, false),
                    test_entry(1, "b.tar", false, false),
                ]
            ),
            None
        );
        assert_eq!(
            detect_single_inner_tar(&gzip, &[test_entry(0, "dir.tar", true, false)]),
            None
        );
        assert_eq!(
            detect_single_inner_tar(&gzip, &[test_entry(0, "link.tar", false, true)]),
            None
        );
    }

    #[test]
    fn is_nested_archive_entry_matches_standard_extensions_only() {
        let accepted = [
            "inner.7z",
            "sub/inner.zip",
            "dir\\INNER.RAR",
            "bundle.tar",
            "bundle.gz",
            "bundle.tar.gz",
            "bundle.tgz",
            "bundle.bz2",
            "bundle.tar.bz2",
            "bundle.tbz2",
            "bundle.xz",
            "bundle.tar.xz",
            "bundle.txz",
            "bundle.zst",
            "bundle.tar.zst",
            "bundle.tzst",
            "disc/image.ISO",
            "setup.cab",
            "sources/install.wim",
        ];
        for path in accepted {
            assert!(
                is_nested_archive_entry(path),
                "expected '{path}' to be detected as a nested archive"
            );
        }

        // Reject ZIP-based office/package formats, normal files, dirs, dotfiles, and malformed names.
        let rejected = [
            "report.docx",
            "budget.xlsx",
            "slides.pptx",
            "app.apk",
            "library.jar",
            "ebook.epub",
            "plugin.vsix",
            "pkg.nupkg",
            "mesh.3mf",
            "photo.png",
            "notes.txt",
            "README",
            ".zip",
            "folder.zip/",
            "folder.zip\\",
            "spoof.zip ",
            "bad\0.zip",
            "",
        ];
        for path in rejected {
            assert!(
                !is_nested_archive_entry(path),
                "expected '{path}' NOT to be detected as a nested archive"
            );
        }
    }

    #[test]
    fn session_and_nested_temp_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SevenZipSession>();
        assert_send_sync::<NestedArchiveTemp>();
    }

    #[test]
    fn auto_candidates_prioritize_env_exe_workspace_system_then_cwd() {
        let env_lib = Path::new("/override/custom-7z.dll");
        let repo = Path::new("/workspace/SealBox");
        let exe_dir = repo.join("target").join("release");
        let cwd_workspace = Path::new("/workspace/OtherSealBox");
        let subdir = "build/native/win-x64";

        let is_ws = |p: &Path| p == repo || p == cwd_workspace;

        // Debug-like mode (`allow_cwd_bare = true`): system paths still outrank all cwd paths.
        let candidates = collect_auto_candidates(
            Some(env_lib),
            Some(&exe_dir),
            Some(cwd_workspace),
            Some(subdir),
            &["7z.dll"],
            &["/usr/lib/7zip/7z.so"],
            true,
            is_ws,
        );

        let idx_env = candidates
            .iter()
            .position(|p| p == env_lib)
            .expect("env override must be present");
        let idx_exe = candidates
            .iter()
            .position(|p| p == &exe_dir.join("7z.dll"))
            .expect("exe_dir/7z.dll must be present");
        let idx_repo = candidates
            .iter()
            .position(|p| p == &repo.join(subdir).join("7z.dll"))
            .expect("ancestor repo native dll must be present");
        let idx_sys = candidates
            .iter()
            .position(|p| p == Path::new("/usr/lib/7zip/7z.so"))
            .expect("system path must be present");
        let idx_cwd_sub = candidates
            .iter()
            .position(|p| p == &cwd_workspace.join(subdir).join("7z.dll"))
            .expect("cwd workspace subdir dll must be present when cwd is a workspace root");
        let idx_cwd_direct = candidates
            .iter()
            .position(|p| p == &cwd_workspace.join("7z.dll"))
            .expect("cwd direct dll must be present when allow_cwd_bare is true");

        assert_eq!(idx_env, 0);
        assert_eq!(idx_exe, 1);
        assert!(idx_exe < idx_repo);
        assert!(idx_repo < idx_sys, "system paths must follow workspace ancestors");
        assert!(
            idx_sys < idx_cwd_sub,
            "system paths must strictly outrank all cwd candidates"
        );
        assert!(idx_cwd_sub < idx_cwd_direct);

        // Release-like mode (`allow_cwd_bare = false`): bare `<cwd>/<lib>` must be omitted.
        let release_candidates = collect_auto_candidates(
            Some(env_lib),
            Some(&exe_dir),
            Some(cwd_workspace),
            Some(subdir),
            &["7z.dll"],
            &["/usr/lib/7zip/7z.so"],
            false,
            is_ws,
        );
        assert!(
            !release_candidates.contains(&cwd_workspace.join("7z.dll")),
            "bare cwd library must be omitted when allow_cwd_bare is false"
        );

        // Non-workspace cwd (e.g. Downloads): neither `<cwd>/<subdir>/<lib>` nor bare `<cwd>/<lib>` in Release.
        let downloads_cwd = Path::new("/users/alice/Downloads");
        let downloads_candidates = collect_auto_candidates(
            None,
            Some(&exe_dir),
            Some(downloads_cwd),
            Some(subdir),
            &["7z.dll"],
            &["/usr/lib/7zip/7z.so"],
            false,
            is_ws,
        );
        assert!(
            !downloads_candidates.contains(&downloads_cwd.join(subdir).join("7z.dll")),
            "non-workspace cwd must not probe workspace_subdir"
        );
        assert!(
            !downloads_candidates.contains(&downloads_cwd.join("7z.dll")),
            "Release mode must never probe bare cwd"
        );
    }

    #[test]
    fn auto_candidates_find_workspace_dll_and_skip_roots_without_cargo_toml() {
        let repo = Path::new(r"E:\Apps\Workbench\Projects\SealBox");
        let release_exe_dir = repo.join("target").join("release");
        let unrelated_cwd = Path::new(r"D:\Downloads");
        let subdir = "build/native/win-x64";

        let candidates = collect_auto_candidates(
            None,
            Some(&release_exe_dir),
            Some(unrelated_cwd),
            Some(subdir),
            &["7z.dll"],
            &[],
            false,
            |p| p == repo,
        );

        assert_eq!(candidates[0], release_exe_dir.join("7z.dll"));
        let expected_repo_dll = repo.join(subdir).join("7z.dll");
        assert!(
            candidates.contains(&expected_repo_dll),
            "target/release exe must discover <repo>/build/native/win-x64/7z.dll"
        );
        assert!(
            !candidates.contains(&unrelated_cwd.join(subdir).join("7z.dll")),
            "unrelated non-workspace Explorer cwd must not be probed"
        );
        assert!(
            !candidates.contains(&unrelated_cwd.join("7z.dll")),
            "bare unrelated cwd must not be probed when allow_cwd_bare is false"
        );

        // Even if `is_workspace_root` returned true everywhere, filesystem/drive roots MUST be skipped.
        #[cfg(windows)]
        let shallow_exe_dir = Path::new(r"C:\SealBox");
        #[cfg(not(windows))]
        let shallow_exe_dir = Path::new("/SealBox");
        #[cfg(windows)]
        let root_path = Path::new(r"C:\");
        #[cfg(not(windows))]
        let root_path = Path::new("/");

        let root_candidates = collect_auto_candidates(
            None,
            Some(shallow_exe_dir),
            Some(root_path),
            Some(subdir),
            &["7z.dll"],
            &[],
            false,
            |_| true,
        );
        assert!(
            !root_candidates.contains(&root_path.join(subdir).join("7z.dll")),
            "filesystem/drive root must never be probed for workspace_subdir"
        );

        // Deep cross-target deps dir (4 ancestors up reaches repo), while 5+ ancestors are not walked.
        let deep_exe_dir = repo
            .join("target")
            .join("x86_64-pc-windows-msvc")
            .join("release")
            .join("deps");
        let deep_candidates = collect_auto_candidates(
            None,
            Some(&deep_exe_dir),
            Some(unrelated_cwd),
            Some(subdir),
            &["7z.dll"],
            &[],
            false,
            |_| true,
        );
        assert!(deep_candidates.contains(&expected_repo_dll));
        let too_high_ancestor = repo.parent().unwrap().join(subdir).join("7z.dll");
        assert!(
            !deep_candidates.contains(&too_high_ancestor),
            "ancestor walk must stay bounded to 4 levels"
        );
    }

    #[test]
    fn auto_candidates_deduplicate_identical_paths_and_ignore_empty_env() {
        let repo = Path::new("/workspace/SealBox");
        let exe_dir = repo.join("target").join("debug");
        let subdir = "build/native/win-x64";
        let exe_dll = exe_dir.join("7z.dll");

        // Empty env var is ignored, and cwd == repo overlaps the ancestor workspace candidate.
        let candidates_empty_env = collect_auto_candidates(
            Some(Path::new("")),
            Some(&exe_dir),
            Some(repo),
            Some(subdir),
            &["7z.dll"],
            &[],
            true,
            |p| p == repo,
        );
        assert_eq!(candidates_empty_env[0], exe_dll);
        let unique_count: HashSet<&PathBuf> = candidates_empty_env.iter().collect();
        assert_eq!(
            unique_count.len(),
            candidates_empty_env.len(),
            "candidate list must not contain duplicates"
        );

        // Explicit env matching exe_dir/7z.dll stays at index 0 and appears only once.
        let candidates_dup_env = collect_auto_candidates(
            Some(&exe_dll),
            Some(&exe_dir),
            Some(&exe_dir),
            Some(subdir),
            &["7z.dll"],
            &[],
            true,
            |p| p == repo,
        );
        assert_eq!(candidates_dup_env[0], exe_dll);
        assert_eq!(
            candidates_dup_env.iter().filter(|p| *p == &exe_dll).count(),
            1
        );
    }

    #[test]
    fn workspace_native_subdir_for_maps_full_and_foss_flavors() {
        let cases: &[(&str, &str, &str)] = &[
            ("windows", "x86_64", "build/native/win-x64"),
            ("windows", "aarch64", "build/native/win-arm64"),
            ("linux", "x86_64", "build/native/linux-x64"),
            ("linux", "aarch64", "build/native/linux-arm64"),
            ("macos", "aarch64", "build/native/macos-arm64"),
            ("macos", "x86_64", "build/native/macos-x64"),
        ];
        for &(os, arch, full) in cases {
            assert_eq!(
                workspace_native_subdir_for(os, arch, false),
                Some(full),
                "full flavor mismatch for ({os}, {arch})"
            );
            let expected_foss = format!("{full}-foss");
            assert_eq!(
                workspace_native_subdir_for(os, arch, true),
                Some(expected_foss.as_str()),
                "foss flavor mismatch for ({os}, {arch})"
            );
        }
        assert_eq!(workspace_native_subdir_for("freebsd", "x86_64", false), None);
        assert_eq!(workspace_native_subdir_for("windows", "x86", true), None);
    }

    #[test]
    fn workspace_native_subdir_tracks_compiled_flavor() {
        let Some(subdir) = workspace_native_subdir() else {
            return;
        };
        assert!(subdir.starts_with("build/native/"));
        if cfg!(feature = "foss") {
            assert!(
                subdir.ends_with("-foss"),
                "foss build must only probe the -foss native dir, got {subdir}"
            );
        } else {
            assert!(
                !subdir.ends_with("-foss"),
                "full build must probe the full native dir, got {subdir}"
            );
        }
        if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            let expected = if cfg!(feature = "foss") {
                "build/native/win-x64-foss"
            } else {
                "build/native/win-x64"
            };
            assert_eq!(subdir, expected);
        }
    }
}
