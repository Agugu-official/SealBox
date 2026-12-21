use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sealbox_core::{
    SealBoxError,
    archive::{ArchiveEntry, ArchiveSummary, ExtractOptions, ProgressEvent},
    engine::{ArchiveEngine, ArchiveSource},
    password::{PasswordVault, RankingContext, SecretPassword},
    preview::{
        PreviewKind, PreviewLimits, classify_preview_kind, decode_image_from_bytes,
        decode_thumbnail_from_bytes, list_image_entry_indices, preview_hex_from_bytes,
        preview_text_from_bytes,
    },
    prober::{pick_fastest_probe_entry, probe_passwords_parallel},
    sevenzip::{SevenZipEngine, SevenZipSession},
    smart_extract::{SmartExtractPolicy, plan_smart_extract},
    tree::VirtualTree,
};

use crate::{
    callbacks::{FfiCancelToken, FfiProgressListener},
    error::FfiError,
    tree::{
        build_breadcrumbs, read_tree_dir_len, read_tree_dir_page, read_tree_filtered_count,
        read_tree_filtered_sorted_page, read_tree_sidebar, rebuild_tree_with_codepage,
    },
    types::{
        FfiArchiveSummary, FfiBreadcrumb, FfiCodepage, FfiDecodedImage, FfiDirItem,
        FfiDirSidebarEntry, FfiExtractOptions, FfiHexPreview, FfiPreviewContent, FfiPreviewLimits,
        FfiProbeOutcome, FfiSmartExtractPlan, FfiSmartExtractPolicy, FfiSortColumn, FfiSortOrder,
    },
    vault::FfiPasswordVault,
};

/// Minimum interval between forwarded JNI/FFI progress callbacks to avoid callback storms.
const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(100);
/// Minimum progress delta (in per-mille, 10 = 1%) that bypasses the time throttle.
const PROGRESS_THROTTLE_MIN_PER_MILLE_DELTA: u32 = 10;

pub(crate) fn build_fd_source(fd: i32, display_name: String) -> Result<ArchiveSource, FfiError> {
    #[cfg(unix)]
    {
        if fd < 0 {
            return Err(FfiError::Io {
                message: "file descriptor must be non-negative".to_string(),
            });
        }
        if display_name.trim().is_empty() {
            return Err(FfiError::Io {
                message: "display_name must not be empty for fd archive source".to_string(),
            });
        }
        Ok(ArchiveSource::FileDescriptor { fd, display_name })
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, display_name);
        Err(FfiError::UnsupportedFormat {
            message: "file descriptor archive sources are only supported on Unix/Android targets"
                .to_string(),
        })
    }
}

fn extract_extension(path: &str) -> String {
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    file_name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

struct ProgressThrottleState {
    last_emitted_at: Option<Instant>,
    last_per_mille: Option<u32>,
}

pub(crate) fn make_throttled_progress_cb(
    listener: Option<Arc<dyn FfiProgressListener>>,
    min_interval: Duration,
) -> Box<dyn Fn(ProgressEvent) + Send + Sync> {
    match listener {
        Some(cb) => {
            let state = Mutex::new(ProgressThrottleState {
                last_emitted_at: None,
                last_per_mille: None,
            });
            Box::new(move |event: ProgressEvent| {
                let is_complete =
                    event.total_bytes > 0 && event.completed_bytes >= event.total_bytes;
                let per_mille = if event.total_bytes > 0 {
                    let ratio = (event.completed_bytes.min(event.total_bytes) as u128)
                        .saturating_mul(1_000)
                        / (event.total_bytes as u128);
                    ratio as u32
                } else {
                    0
                };

                let should_emit = {
                    let now = Instant::now();
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    let first = guard.last_emitted_at.is_none();
                    let elapsed_ok = guard
                        .last_emitted_at
                        .is_some_and(|t| now.saturating_duration_since(t) >= min_interval);
                    let delta_ok = event.total_bytes > 0
                        && guard.last_per_mille.is_some_and(|prev| {
                            per_mille.saturating_sub(prev) >= PROGRESS_THROTTLE_MIN_PER_MILLE_DELTA
                        });

                    if first || is_complete || elapsed_ok || delta_ok {
                        guard.last_emitted_at = Some(now);
                        guard.last_per_mille = Some(per_mille);
                        true
                    } else {
                        false
                    }
                };

                // Invoke foreign callback strictly outside the mutex to prevent re-entrancy deadlocks.
                if should_emit {
                    cb.on_progress(event.into());
                }
            })
        }
        None => Box::new(|_| {}),
    }
}

fn make_progress_cb(
    listener: Option<Arc<dyn FfiProgressListener>>,
) -> Box<dyn Fn(ProgressEvent) + Send + Sync> {
    make_throttled_progress_cb(listener, PROGRESS_THROTTLE_INTERVAL)
}

/// Persistent open archive session keeping heavy entry trees and native handles inside Rust.
#[derive(uniffi::Object)]
pub struct FfiArchiveSession {
    session: SevenZipSession,
    summary: ArchiveSummary,
    entries: Vec<ArchiveEntry>,
    tree: RwLock<VirtualTree>,
}

impl fmt::Debug for FfiArchiveSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiArchiveSession")
            .field("source_label", &self.session.source_label())
            .field("format_name", &self.session.format_name())
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl FfiArchiveSession {
    fn new(session: SevenZipSession) -> Result<Self, FfiError> {
        let summary = session.summary()?;
        let entries = session.list_entries()?;
        let tree = VirtualTree::from_entries(&entries);
        Ok(Self {
            session,
            summary,
            entries,
            tree: RwLock::new(tree),
        })
    }

    fn find_entry(&self, entry_index: u32) -> Result<&ArchiveEntry, FfiError> {
        self.entries
            .iter()
            .find(|entry| entry.index == entry_index)
            .ok_or_else(|| FfiError::NotFound {
                message: format!("archive entry index {entry_index}"),
            })
    }
}

#[uniffi::export]
impl FfiArchiveSession {
    pub fn source_label(&self) -> String {
        self.session.source_label().to_string()
    }

    pub fn format_name(&self) -> String {
        self.session.format_name().to_string()
    }

    pub fn summary(&self) -> FfiArchiveSummary {
        FfiArchiveSummary::from(&self.summary)
    }

    pub fn comment(&self) -> Result<Option<String>, FfiError> {
        Ok(self.session.comment()?)
    }

    pub fn total_entries(&self) -> u64 {
        let guard = self.tree.read().unwrap_or_else(|e| e.into_inner());
        guard.total_entries() as u64
    }

    pub fn dir_len(&self, dir_path: String) -> u64 {
        read_tree_dir_len(&self.tree, &dir_path)
    }

    pub fn list_dir_page(&self, dir_path: String, offset: u64, limit: u64) -> Vec<FfiDirItem> {
        read_tree_dir_page(&self.tree, &dir_path, offset, limit)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_dir_filtered_sorted_page(
        &self,
        dir_path: String,
        query: String,
        sort_col: FfiSortColumn,
        sort_order: FfiSortOrder,
        global_search: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<FfiDirItem> {
        read_tree_filtered_sorted_page(
            &self.tree,
            &dir_path,
            &query,
            sort_col,
            sort_order,
            global_search,
            offset,
            limit,
        )
    }

    pub fn list_dir_filtered_count(
        &self,
        dir_path: String,
        query: String,
        global_search: bool,
    ) -> u64 {
        read_tree_filtered_count(&self.tree, &dir_path, &query, global_search)
    }

    pub fn list_dir_sidebar(&self) -> Vec<FfiDirSidebarEntry> {
        read_tree_sidebar(&self.tree)
    }

    pub fn breadcrumbs(&self, dir_path: String) -> Vec<FfiBreadcrumb> {
        build_breadcrumbs(&dir_path)
    }

    pub fn set_codepage(&self, codepage: FfiCodepage) {
        rebuild_tree_with_codepage(&self.tree, &self.entries, codepage);
    }

    pub fn image_entry_indices(&self) -> Vec<u32> {
        list_image_entry_indices(&self.entries)
    }

    pub fn plan_smart_extract(
        &self,
        base_output_dir: String,
        policy: FfiSmartExtractPolicy,
    ) -> Result<FfiSmartExtractPlan, FfiError> {
        let core_policy: SmartExtractPolicy = policy.into();
        let plan = plan_smart_extract(
            Path::new(self.session.source_label()),
            &self.entries,
            Path::new(&base_output_dir),
            &core_policy,
        )?;
        Ok(plan.into())
    }

    pub fn extract_entry_to_mem(
        &self,
        entry_index: u32,
        max_bytes: u64,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<Vec<u8>, FfiError> {
        Ok(self
            .session
            .extract_entry_to_mem(entry_index, max_bytes, cancel.inner())?)
    }

    /// Previews a single entry directly from the already-open session without reopening disk I/O.
    pub fn preview_entry(
        &self,
        entry_index: u32,
        codepage: FfiCodepage,
        force_hex: bool,
        limits: FfiPreviewLimits,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<FfiPreviewContent, FfiError> {
        if cancel.is_cancelled() {
            return Err(FfiError::Cancelled);
        }
        let entry = self.find_entry(entry_index)?;
        let core_limits: PreviewLimits = limits.into();

        match classify_preview_kind(entry, force_hex) {
            PreviewKind::ExternalOnly => {
                let extension = if entry.is_dir {
                    String::new()
                } else {
                    extract_extension(&entry.path)
                };
                Ok(FfiPreviewContent::ExternalOnly {
                    extension,
                    size: entry.size,
                })
            }
            PreviewKind::Image => {
                if core_limits.max_image_compressed_bytes == 0 {
                    return Err(FfiError::LimitExceeded {
                        message: "max_image_compressed_bytes is 0".to_string(),
                    });
                }
                if entry.size > core_limits.max_image_compressed_bytes {
                    return Err(FfiError::LimitExceeded {
                        message: format!(
                            "image entry size ({} bytes) exceeds limit ({} bytes)",
                            entry.size, core_limits.max_image_compressed_bytes
                        ),
                    });
                }
                let bytes = self.session.extract_entry_to_mem(
                    entry.index,
                    core_limits.max_image_compressed_bytes,
                    cancel.inner(),
                )?;
                let decoded = decode_image_from_bytes(&bytes, &core_limits)?;
                Ok(FfiPreviewContent::Image {
                    image: decoded.into(),
                })
            }
            PreviewKind::Text => {
                if core_limits.max_text_bytes == 0 {
                    let text = preview_text_from_bytes(&[], codepage.into(), entry.size > 0);
                    return Ok(FfiPreviewContent::Text { text: text.into() });
                }
                let bytes = self.session.extract_entry_to_mem(
                    entry.index,
                    core_limits.max_text_bytes,
                    cancel.inner(),
                )?;
                let cap = usize::try_from(core_limits.max_text_bytes).unwrap_or(usize::MAX);
                let view = &bytes[..bytes.len().min(cap)];
                let truncated = bytes.len() > cap || entry.size > view.len() as u64;
                let text = preview_text_from_bytes(view, codepage.into(), truncated);
                Ok(FfiPreviewContent::Text { text: text.into() })
            }
            PreviewKind::Hex => {
                if core_limits.max_hex_bytes == 0 {
                    let hex = FfiHexPreview {
                        lines: Vec::new(),
                        total_bytes_previewed: 0,
                        truncated: entry.size > 0,
                    };
                    return Ok(FfiPreviewContent::Hex { hex });
                }
                let bytes = self.session.extract_entry_to_mem(
                    entry.index,
                    core_limits.max_hex_bytes as u64,
                    cancel.inner(),
                )?;
                let mut hex = preview_hex_from_bytes(&bytes, 0, core_limits.max_hex_bytes);
                if entry.size > hex.total_bytes_previewed as u64 {
                    hex.truncated = true;
                }
                Ok(FfiPreviewContent::Hex { hex: hex.into() })
            }
        }
    }

    /// Decodes a bounded thumbnail directly from the open session for gallery scrolling.
    pub fn decode_thumbnail(
        &self,
        entry_index: u32,
        max_width: u32,
        max_height: u32,
        limits: FfiPreviewLimits,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<FfiDecodedImage, FfiError> {
        if cancel.is_cancelled() {
            return Err(FfiError::Cancelled);
        }
        let entry = self.find_entry(entry_index)?;
        let core_limits: PreviewLimits = limits.into();
        if entry.is_dir || entry.is_symlink {
            return Err(FfiError::UnsupportedFormat {
                message: "cannot decode thumbnail for directory or symlink entry".to_string(),
            });
        }
        if core_limits.max_image_compressed_bytes == 0 {
            return Err(FfiError::LimitExceeded {
                message: "max_image_compressed_bytes is 0".to_string(),
            });
        }
        if entry.size > core_limits.max_image_compressed_bytes {
            return Err(FfiError::LimitExceeded {
                message: format!(
                    "image entry size ({} bytes) exceeds limit ({} bytes)",
                    entry.size, core_limits.max_image_compressed_bytes
                ),
            });
        }
        let bytes = self.session.extract_entry_to_mem(
            entry.index,
            core_limits.max_image_compressed_bytes,
            cancel.inner(),
        )?;
        let thumb = decode_thumbnail_from_bytes(&bytes, max_width, max_height, &core_limits)?;
        Ok(thumb.into())
    }
}

/// UniFFI handle to the native 7-Zip / 7-Zip-zstd engine shared across sessions and jobs.
#[derive(uniffi::Object)]
pub struct FfiArchiveEngine {
    inner: SevenZipEngine,
}

impl fmt::Debug for FfiArchiveEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiArchiveEngine")
            .field("lib_path", &self.inner.lib_path())
            .finish_non_exhaustive()
    }
}

impl FfiArchiveEngine {
    fn open_source(
        &self,
        source: &ArchiveSource,
        password: Option<&SecretPassword>,
    ) -> Result<Arc<FfiArchiveSession>, FfiError> {
        let session = self
            .inner
            .open_session(source, password.map(SecretPassword::expose))?;
        Ok(Arc::new(FfiArchiveSession::new(session)?))
    }

    fn extract_source(
        &self,
        source: &ArchiveSource,
        password: Option<&SecretPassword>,
        options: FfiExtractOptions,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let core_opts: ExtractOptions = options.into_validated_core_options()?;
        let on_progress = make_progress_cb(listener);
        self.inner.extract(
            source,
            password.map(SecretPassword::expose),
            &core_opts,
            cancel.inner(),
            on_progress.as_ref(),
        )?;
        Ok(())
    }

    fn test_source(
        &self,
        source: &ArchiveSource,
        password: Option<&SecretPassword>,
        threads: u32,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let on_progress = make_progress_cb(listener);
        self.inner.test_archive(
            source,
            password.map(SecretPassword::expose),
            threads,
            cancel.inner(),
            on_progress.as_ref(),
        )?;
        Ok(())
    }

    fn probe_source_with_vault(
        &self,
        source: &ArchiveSource,
        vault: &FfiPasswordVault,
        max_threads: u32,
        now_unix: i64,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<FfiProbeOutcome, FfiError> {
        if cancel.is_cancelled() {
            return Ok(FfiProbeOutcome {
                matched: false,
                matched_record_id: None,
                attempts: 0,
                cancelled: true,
            });
        }

        let target_entry_index = match self.inner.inspect(source, None) {
            Ok(summary) => {
                if !summary.has_encrypted_headers && !summary.has_encrypted_entries {
                    return Ok(FfiProbeOutcome {
                        matched: false,
                        matched_record_id: None,
                        attempts: 0,
                        cancelled: false,
                    });
                }
                match self.inner.list_entries(source, None) {
                    Ok(entries) => pick_fastest_probe_entry(&entries),
                    Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => None,
                    Err(err) => return Err(err.into()),
                }
            }
            Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => None,
            Err(err) => return Err(err.into()),
        };

        let archive_filename = Path::new(source.label())
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ctx = RankingContext {
            archive_filename,
            source_hint: None,
            now_unix,
        };

        let candidates = vault.inner().ranked_probe_candidates(&ctx)?;
        if candidates.is_empty() {
            return Ok(FfiProbeOutcome {
                matched: false,
                matched_record_id: None,
                attempts: 0,
                cancelled: cancel.is_cancelled(),
            });
        }

        let outcome = probe_passwords_parallel(
            &self.inner,
            source,
            &candidates,
            target_entry_index,
            max_threads.max(1) as usize,
            cancel.inner(),
        )?;

        if let Some(record_id) = outcome.matched_record_id {
            let _ = vault.inner().record_outcome(record_id, true, now_unix);
        }

        Ok(FfiProbeOutcome {
            matched: outcome.matched_record_id.is_some(),
            matched_record_id: outcome.matched_record_id,
            attempts: outcome.attempts as u64,
            cancelled: outcome.cancelled,
        })
    }
}

#[uniffi::export]
impl FfiArchiveEngine {
    #[uniffi::constructor]
    pub fn load(lib_path: String) -> Result<Arc<Self>, FfiError> {
        let engine = SevenZipEngine::load(&lib_path)?;
        Ok(Arc::new(Self { inner: engine }))
    }

    #[uniffi::constructor]
    pub fn load_auto() -> Result<Arc<Self>, FfiError> {
        let engine = SevenZipEngine::load_auto()?;
        Ok(Arc::new(Self { inner: engine }))
    }

    pub fn lib_path(&self) -> String {
        self.inner.lib_path().to_string_lossy().into_owned()
    }

    pub fn format_count(&self) -> u32 {
        self.inner.format_count()
    }

    pub fn open_path(
        &self,
        archive_path: String,
        password: Option<String>,
    ) -> Result<Arc<FfiArchiveSession>, FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = ArchiveSource::Path(archive_path);
        self.open_source(&source, secret.as_ref())
    }

    pub fn open_fd(
        &self,
        fd: i32,
        display_name: String,
        password: Option<String>,
    ) -> Result<Arc<FfiArchiveSession>, FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = build_fd_source(fd, display_name)?;
        self.open_source(&source, secret.as_ref())
    }

    /// Opens an archive using a secret fetched directly from `vault`, keeping plaintext off FFI.
    pub fn open_path_with_vault_record(
        &self,
        archive_path: String,
        vault: Arc<FfiPasswordVault>,
        record_id: i64,
    ) -> Result<Arc<FfiArchiveSession>, FfiError> {
        let secret = vault.inner().get_secret(record_id)?;
        let source = ArchiveSource::Path(archive_path);
        self.open_source(&source, Some(&secret))
    }

    /// Opens a Unix/Android file descriptor archive using a vault secret without exposing plaintext.
    pub fn open_fd_with_vault_record(
        &self,
        fd: i32,
        display_name: String,
        vault: Arc<FfiPasswordVault>,
        record_id: i64,
    ) -> Result<Arc<FfiArchiveSession>, FfiError> {
        let secret = vault.inner().get_secret(record_id)?;
        let source = build_fd_source(fd, display_name)?;
        self.open_source(&source, Some(&secret))
    }

    pub fn extract_path(
        &self,
        archive_path: String,
        password: Option<String>,
        options: FfiExtractOptions,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = ArchiveSource::Path(archive_path);
        self.extract_source(&source, secret.as_ref(), options, cancel, listener)
    }

    pub fn extract_fd(
        &self,
        fd: i32,
        display_name: String,
        password: Option<String>,
        options: FfiExtractOptions,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = build_fd_source(fd, display_name)?;
        self.extract_source(&source, secret.as_ref(), options, cancel, listener)
    }

    /// Extracts an archive using a secret fetched directly from `vault`, keeping plaintext off FFI.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_path_with_vault_record(
        &self,
        archive_path: String,
        vault: Arc<FfiPasswordVault>,
        record_id: i64,
        options: FfiExtractOptions,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = vault.inner().get_secret(record_id)?;
        let source = ArchiveSource::Path(archive_path);
        self.extract_source(&source, Some(&secret), options, cancel, listener)
    }

    /// Extracts a Unix/Android file descriptor archive using a vault secret without exposing plaintext.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_fd_with_vault_record(
        &self,
        fd: i32,
        display_name: String,
        vault: Arc<FfiPasswordVault>,
        record_id: i64,
        options: FfiExtractOptions,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = vault.inner().get_secret(record_id)?;
        let source = build_fd_source(fd, display_name)?;
        self.extract_source(&source, Some(&secret), options, cancel, listener)
    }

    pub fn test_archive_path(
        &self,
        archive_path: String,
        password: Option<String>,
        threads: u32,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = ArchiveSource::Path(archive_path);
        self.test_source(&source, secret.as_ref(), threads, cancel, listener)
    }

    pub fn test_archive_fd(
        &self,
        fd: i32,
        display_name: String,
        password: Option<String>,
        threads: u32,
        cancel: Arc<FfiCancelToken>,
        listener: Option<Arc<dyn FfiProgressListener>>,
    ) -> Result<(), FfiError> {
        let secret = password.map(SecretPassword::new);
        let source = build_fd_source(fd, display_name)?;
        self.test_source(&source, secret.as_ref(), threads, cancel, listener)
    }

    pub fn probe_path_with_vault(
        &self,
        archive_path: String,
        vault: Arc<FfiPasswordVault>,
        max_threads: u32,
        now_unix: i64,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<FfiProbeOutcome, FfiError> {
        let source = ArchiveSource::Path(archive_path);
        self.probe_source_with_vault(&source, &vault, max_threads, now_unix, cancel)
    }

    pub fn probe_fd_with_vault(
        &self,
        fd: i32,
        display_name: String,
        vault: Arc<FfiPasswordVault>,
        max_threads: u32,
        now_unix: i64,
        cancel: Arc<FfiCancelToken>,
    ) -> Result<FfiProbeOutcome, FfiError> {
        // Validate fd source first (also surfaces platform/argument errors cleanly).
        let _source = build_fd_source(fd, display_name)?;
        let _ = (vault, max_threads, now_unix, cancel);
        // Fail loudly rather than letting parallel prober swallow UnsupportedFormat into a silent non-match:
        // concurrent fd probing requires C ABI v4 lock-free `pread()` support (Stage 5).
        Err(FfiError::UnsupportedFormat {
            message: "fd-based parallel password probing requires C ABI v4 pread() support; use probe_path_with_vault or open_fd with an explicit password".to_string(),
        })
    }
}
