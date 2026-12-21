#![cfg_attr(all(not(debug_assertions), not(test)), windows_subsystem = "windows")]

mod models;
mod settings;
mod shell_cli;
mod shell_registry;
mod win_native;
mod worker;

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use rfd::FileDialog;
use sealbox_core::SealBoxError;
use sealbox_core::archive::{
    ArchiveEntry, ArchiveFormat, CancelToken, CompressOptions, CompressionMethod, ConflictPolicy,
    ExtractOptions, ProgressEvent, is_multi_volume_archive,
};
use sealbox_core::diff::{
    ArchiveDiffOptions, ArchiveDiffReport, DiffStatus, diff_archives, extract_changed_entries,
};
use sealbox_core::encoding::CodepageId;
use sealbox_core::engine::{ArchiveEngine, ArchiveSource, is_nested_archive_entry};
use sealbox_core::filter::{ArchiveFilter, FilterOptions, collect_compress_items_filtered};
use sealbox_core::grep::{GrepOptions, GrepPattern, grep_archive};
use sealbox_core::hash::ManifestVerifyStatus;
use sealbox_core::keyfile::derive_2fa_password;
use sealbox_core::par2::{Par2CreateOptions, Par2FileStatus};
use sealbox_core::password::{PasswordRecord, PasswordVault, SecretPassword};
use sealbox_core::preview::{
    PreviewContent, PreviewLimits, decode_thumbnail_from_bytes, is_supported_image_ext,
};
use sealbox_core::recovery::{RecoveryConfig, RecoveryStrategy, RuleTransform};
use sealbox_core::reproducible::{
    PrivacyPackOptions, apply_deterministic_compress_options, prepare_reproducible_items,
};
use sealbox_core::security::{
    SecureTempDir, reject_if_symlink_or_reparse, sanitize_archive_path, sweep_stale_temp_dirs,
};
use sealbox_core::sevenzip::{SevenZipEngine, SevenZipSession};
use sealbox_core::sfx::{SfxFlavor, create_sfx_archive};
use sealbox_core::smart_extract::SmartExtractMode;
use sealbox_core::sync::KeyringProvider;
use sealbox_core::task::{
    CliAuthHint, CompressionPreset, PresetStore, ShellDialect, TaskSpec,
    export_cli_command_with_auth, format_extension,
};
use sealbox_core::tree::{SortColumn, SortOrder};
use sealbox_core::vault::SqlitePasswordVault;
use sealbox_core::vault_import::{VaultImportFormat, VaultImportReport};
use slint::winit_030::winit::dpi::LogicalSize;
use slint::winit_030::winit::event::WindowEvent;
#[cfg(windows)]
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
use slint::{
    CloseRequestResponse, ComponentHandle, Image, Model, ModelNotify, ModelRc, ModelTracker,
    SharedString, VecModel, Weak,
};

use crate::models::{
    ArchiveRowData, ByteCappedImageCache, CachedRgbaFrame, DEFAULT_IMAGE_CACHE_MAX_BYTES,
    OpenArchivePayload, TabManager, format_archive_badge, format_bytes, format_ratio,
    format_unix_secs,
};
use crate::settings::{
    AppSettings, ConfigStorageMode, DefaultConflictMode, MAX_VAULT_AUTO_LOCK_MINUTES, ThemeMode,
    active_config_mode, default_config_dir,
};
use crate::shell_cli::{
    ShellAction, ShellCommand, derive_extract_folder_name, derive_quick_archive_path,
    parse_launch_args_from_env, shell_help_text,
};
use crate::shell_registry::{
    MenuStyle, RegisterShellOptions, ShellRegistrationStatus, query_shell_status,
    register_file_associations, register_shell, register_thumbnail_provider,
    unregister_file_associations, unregister_shell, unregister_thumbnail_provider,
};
#[cfg(windows)]
use crate::win_native::apply_window_dark_mode;
use crate::win_native::{
    DragOutAsyncHooks, DragOutItem, DragOutOutcome, WindowsCredentialKeyring,
    clear_virtual_clipboard_on_exit, copy_text_to_clipboard, copy_virtual_entries_to_clipboard,
    reveal_in_explorer, shell_open_path, spawn_background_temp_cleanup,
    spawn_background_temp_cleanup_tracked, start_fast_drag_out,
};

slint::include_modules!();

/// Maximum uncompressed byte cap (256 MiB) for external preview staging and drag-out streaming.
const MAX_EXTERNAL_PREVIEW_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum uncompressed byte cap (512 MiB) per virtual file in zero-temp OLE drag-out.
const MAX_DRAG_OUT_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
/// Thumbnail dimension box for Gallery View async decoding.
const GALLERY_THUMB_MAX_DIM: u32 = 256;
/// Maximum number of queued on-demand viewport thumbnail requests per gallery view.
const GALLERY_MAX_PENDING_QUEUE: usize = 64;
/// Placeholder shown in ToolsDialog when a recovered password is hidden (never stores plaintext).
const MASKED_PASSWORD_PLACEHOLDER: &str = "••••••••••••";
/// Hard upper bound (in UTF-8 bytes) for an explicit click-read clipboard password candidate.
const MAX_CLIPBOARD_PASSWORD_BYTES: usize = 4096;
/// Periodic check interval (seconds) for automatic idle vault locking on the UI thread.
const VAULT_AUTO_LOCK_TICK_SECS: u64 = 15;
/// Common idle auto-lock presets offered in the Settings dialog (`0` = disabled).
const AUTO_LOCK_PRESET_MINUTES: &[u32] = &[0, 5, 15, 30, 60];

/// Persists `AppSettings` on a single serialized background writer thread, coalescing rapid UI
/// toggles so `sync_all()` never stalls the Slint UI event loop.
fn save_settings_async(snapshot: AppSettings) {
    static WRITER: OnceLock<mpsc::Sender<AppSettings>> = OnceLock::new();
    let tx = WRITER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<AppSettings>();
        let _ = std::thread::Builder::new()
            .name("sealbox-settings-io".into())
            .spawn(move || {
                while let Ok(mut latest) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        latest = newer;
                    }
                    let _ = latest.save();
                }
            });
        tx
    });
    let _ = tx.send(snapshot);
}

const CODEPAGES: &[(CodepageId, &str)] = &[
    (CodepageId::Auto, "自动检测"),
    (CodepageId::Utf8, "UTF-8"),
    (CodepageId::Gbk, "简体中文 GBK"),
    (CodepageId::Big5, "繁体中文 Big5"),
    (CodepageId::ShiftJis, "日文 Shift-JIS"),
    (CodepageId::EucKr, "韩文 EUC-KR"),
    (CodepageId::Windows1251, "俄文 Win-1251"),
    (CodepageId::Cp866, "DOS CP866"),
    (CodepageId::Windows1252, "西欧 Win-1252"),
];

const ARCHIVE_DIALOG_EXTENSIONS: &[&str] = &[
    "7z", "zip", "rar", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "tzst", "lz4",
    "lz5", "liz", "br", "iso", "cab", "wim", "001",
];

// ============================================================================
// Virtualized Lazy File Table Model (100k+ entries without copying Vec)
// ============================================================================

/// Custom lazy [`slint::Model`] backed directly by the active tab's [`ArchiveViewController`].
///
/// Only rows visible in Slint's `ListView` viewport are materialized into [`FileRow`], keeping
/// memory overhead O(viewport) even for archives with 100,000+ entries.
pub struct LazyFileTableModel {
    tabs: Rc<RefCell<TabManager>>,
    notify: ModelNotify,
}

impl LazyFileTableModel {
    pub fn new(tabs: Rc<RefCell<TabManager>>) -> Self {
        Self {
            tabs,
            notify: ModelNotify::default(),
        }
    }

    pub fn notify_reset(&self) {
        self.notify.reset();
    }

    pub fn notify_row_changed(&self, row: usize) {
        self.notify.row_changed(row);
    }
}

impl Model for LazyFileTableModel {
    type Data = FileRow;

    fn row_count(&self) -> usize {
        self.tabs
            .borrow()
            .active_tab()
            .map_or(0, |tab| tab.view.row_count())
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let data = self
            .tabs
            .borrow()
            .active_tab()
            .and_then(|tab| tab.view.get_row(row))?;
        Some(archive_row_to_slint(row, data))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn archive_row_to_slint(row_index: usize, row: ArchiveRowData) -> FileRow {
    FileRow {
        row_index: row_index as i32,
        entry_index: row.entry_index.map_or(-1, |idx| idx as i32),
        name: row.name.into(),
        full_path: row.full_path.into(),
        size_text: row.size_text.into(),
        packed_text: row.packed_text.into(),
        ratio_text: row.ratio_text.into(),
        modified_text: row.modified_text.into(),
        crc_text: row.crc_text.into(),
        badge: row.badge.into(),
        is_dir: row.is_dir,
        is_encrypted: row.is_encrypted,
        is_symlink: row.is_symlink,
        is_image: row.is_image,
        is_nested_archive: row.is_nested_archive,
        selected: row.selected,
    }
}

// ============================================================================
// Virtualized On-Demand Gallery Grid Model (O(viewport) RGBA8 Memory)
// ============================================================================

#[derive(Debug, Clone)]
struct GalleryItemMeta {
    entry_index: u32,
    name: String,
    size_text: String,
    size_bytes: u64,
    selected: bool,
}

#[derive(Default)]
struct GalleryDecodeQueueState {
    pending: VecDeque<u32>,
    closed: bool,
}

type SharedGalleryQueue = Arc<(Mutex<GalleryDecodeQueueState>, Condvar)>;

fn new_gallery_queue() -> SharedGalleryQueue {
    Arc::new((Mutex::new(GalleryDecodeQueueState::default()), Condvar::new()))
}

fn close_gallery_queue(queue: &SharedGalleryQueue) {
    let (lock, cv) = &**queue;
    if let Ok(mut guard) = lock.lock() {
        guard.closed = true;
        guard.pending.clear();
    }
    cv.notify_all();
}

struct GalleryModelInner {
    tab_id: Option<u64>,
    generation: u64,
    cols: usize,
    items: Vec<GalleryItemMeta>,
    entry_to_pos: HashMap<u32, usize>,
    in_flight: HashSet<u32>,
    decode_queue: Option<SharedGalleryQueue>,
    max_compressed_bytes: u64,
}

impl Default for GalleryModelInner {
    fn default() -> Self {
        Self {
            tab_id: None,
            generation: 0,
            cols: 4,
            items: Vec::new(),
            entry_to_pos: HashMap::new(),
            in_flight: HashSet::new(),
            decode_queue: None,
            max_compressed_bytes: PreviewLimits::default().max_image_compressed_bytes,
        }
    }
}

/// Custom virtualized [`slint::Model`] for Gallery View grid rows.
///
/// Never stores `slint::Image` copies across all `N` archive images: only the ~4–6 rows currently
/// materialized in Slint's `ListView` viewport obtain `slint::Image` handles from
/// [`ByteCappedImageCache`] (capped at 32 MiB), and uncached visible cards are enqueued on demand.
pub struct LazyGalleryGridModel {
    inner: RefCell<GalleryModelInner>,
    image_cache: Rc<RefCell<ByteCappedImageCache>>,
    notify: ModelNotify,
}

impl LazyGalleryGridModel {
    pub fn new(image_cache: Rc<RefCell<ByteCappedImageCache>>) -> Self {
        Self {
            inner: RefCell::new(GalleryModelInner::default()),
            image_cache,
            notify: ModelNotify::default(),
        }
    }

    pub fn set_columns(&self, cols: usize) {
        let clamped = cols.max(1);
        let changed = {
            let mut inner = self.inner.borrow_mut();
            if inner.cols == clamped {
                false
            } else {
                inner.cols = clamped;
                true
            }
        };
        if changed {
            self.notify.reset();
        }
    }

    fn reset_items(
        &self,
        tab_id: u64,
        generation: u64,
        items: Vec<GalleryItemMeta>,
        decode_queue: Option<SharedGalleryQueue>,
    ) {
        {
            let mut inner = self.inner.borrow_mut();
            if let Some(prev_q) = inner.decode_queue.take() {
                close_gallery_queue(&prev_q);
            }
            let mut entry_to_pos = HashMap::with_capacity(items.len());
            for (pos, item) in items.iter().enumerate() {
                entry_to_pos.insert(item.entry_index, pos);
            }
            inner.tab_id = Some(tab_id);
            inner.generation = generation;
            inner.items = items;
            inner.entry_to_pos = entry_to_pos;
            inner.in_flight.clear();
            inner.decode_queue = decode_queue;
        }
        self.notify.reset();
    }

    fn clear_all(&self, new_generation: u64) {
        {
            let mut inner = self.inner.borrow_mut();
            if let Some(prev_q) = inner.decode_queue.take() {
                close_gallery_queue(&prev_q);
            }
            inner.tab_id = None;
            inner.generation = new_generation;
            inner.items.clear();
            inner.entry_to_pos.clear();
            inner.in_flight.clear();
        }
        self.notify.reset();
    }

    fn set_selected(&self, entry_index: u32, selected: bool) {
        let changed_row = {
            let mut inner = self.inner.borrow_mut();
            if let Some(&pos) = inner.entry_to_pos.get(&entry_index) {
                if let Some(item) = inner.items.get_mut(pos) {
                    item.selected = selected;
                    Some(pos / inner.cols.max(1))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(row) = changed_row {
            self.notify.row_changed(row);
        }
    }

    fn clear_all_selections(&self) {
        let changed_rows: Vec<usize> = {
            let mut inner = self.inner.borrow_mut();
            let cols = inner.cols.max(1);
            let mut rows = Vec::new();
            for (pos, item) in inner.items.iter_mut().enumerate() {
                if item.selected {
                    item.selected = false;
                    let r = pos / cols;
                    if rows.last().copied() != Some(r) {
                        rows.push(r);
                    }
                }
            }
            rows
        };
        for row in changed_rows {
            self.notify.row_changed(row);
        }
    }

    fn notify_entry_updated(&self, entry_index: u32) {
        let row = {
            let mut inner = self.inner.borrow_mut();
            inner.in_flight.remove(&entry_index);
            inner
                .entry_to_pos
                .get(&entry_index)
                .map(|&pos| pos / inner.cols.max(1))
        };
        if let Some(row) = row {
            self.notify.row_changed(row);
        }
    }

    fn item_count(&self) -> usize {
        self.inner.borrow().items.len()
    }

    fn entry_index_at_pos(&self, pos: usize) -> Option<u32> {
        self.inner.borrow().items.get(pos).map(|i| i.entry_index)
    }

    fn pos_of_entry(&self, entry_index: u32) -> Option<usize> {
        self.inner.borrow().entry_to_pos.get(&entry_index).copied()
    }
}

impl Model for LazyGalleryGridModel {
    type Data = GalleryGridRow;

    fn row_count(&self) -> usize {
        let inner = self.inner.borrow();
        if inner.items.is_empty() {
            0
        } else {
            inner.items.len().div_ceil(inner.cols.max(1))
        }
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let mut inner = self.inner.borrow_mut();
        let cols = inner.cols.max(1);
        let start = row.checked_mul(cols)?;
        if start >= inner.items.len() {
            return None;
        }
        let end = (start + cols).min(inner.items.len());
        let tab_id = inner.tab_id;
        let max_bytes = inner.max_compressed_bytes;

        let mut cache = self.image_cache.borrow_mut();
        let mut cards = Vec::with_capacity(end - start);
        let mut to_enqueue: Vec<u32> = Vec::new();

        for idx in start..end {
            let item = &inner.items[idx];
            let cached_img = tab_id
                .and_then(|tid| cache.get((tid, item.entry_index, true)))
                .and_then(CachedRgbaFrame::to_slint_image);

            let (thumb, loaded) = match cached_img {
                Some(img) => (img, true),
                None => {
                    if item.size_bytes <= max_bytes && !inner.in_flight.contains(&item.entry_index) {
                        to_enqueue.push(item.entry_index);
                    }
                    (Image::default(), false)
                }
            };

            cards.push(GalleryThumbRow {
                entry_index: item.entry_index as i32,
                name: item.name.clone().into(),
                size_text: item.size_text.clone().into(),
                thumb,
                loaded,
                selected: item.selected,
            });
        }
        drop(cache);

        if !to_enqueue.is_empty() {
            let mut dropped_from_queue = Vec::new();
            if let Some(queue) = inner.decode_queue.clone() {
                let (lock, cv) = &*queue;
                if let Ok(mut guard) = lock.lock() {
                    if !guard.closed {
                        for entry_idx in &to_enqueue {
                            if inner.in_flight.insert(*entry_idx) {
                                // Push newest visible cards to front so scrolling stays snappy.
                                guard.pending.push_front(*entry_idx);
                                while guard.pending.len() > GALLERY_MAX_PENDING_QUEUE {
                                    if let Some(evicted_idx) = guard.pending.pop_back() {
                                        dropped_from_queue.push(evicted_idx);
                                    }
                                }
                            }
                        }
                        cv.notify_one();
                    }
                }
            }
            for evicted_idx in dropped_from_queue {
                inner.in_flight.remove(&evicted_idx);
            }
        }

        Some(GalleryGridRow {
            items: ModelRc::new(VecModel::from(cards)),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ============================================================================
// Application Runtime State (UI-Thread Owned)
// ============================================================================

struct TabSessionStack {
    current: Option<Arc<SevenZipSession>>,
    parent_stack: Vec<Arc<SevenZipSession>>,
    external_temps: Vec<SecureTempDir>,
}

impl TabSessionStack {
    fn new(session: Arc<SevenZipSession>) -> Self {
        Self {
            current: Some(session),
            parent_stack: Vec::new(),
            external_temps: Vec::new(),
        }
    }

    fn push_nested(&mut self, child_session: Arc<SevenZipSession>) {
        if let Some(prev) = self.current.replace(child_session) {
            self.parent_stack.push(prev);
        }
    }

    fn pop_nested(&mut self) {
        self.current = self.parent_stack.pop();
    }

    fn drop_sessions_and_take_temps(&mut self) -> Vec<SecureTempDir> {
        self.current = None;
        self.parent_stack.clear();
        std::mem::take(&mut self.external_temps)
    }
}

struct PendingSavePassword {
    suggested_label: String,
    secret: SecretPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellTaskKind {
    SmartExtract,
    ExtractHere,
    ExtractToFolder,
    QuickCompress7z,
    QuickCompressZip,
    TestArchive,
}

impl ShellTaskKind {
    fn from_shell_action(action: ShellAction) -> Option<Self> {
        match action {
            ShellAction::SmartExtract => Some(Self::SmartExtract),
            ShellAction::ExtractHere => Some(Self::ExtractHere),
            ShellAction::ExtractToFolder => Some(Self::ExtractToFolder),
            ShellAction::QuickCompress7z => Some(Self::QuickCompress7z),
            ShellAction::QuickCompressZip => Some(Self::QuickCompressZip),
            ShellAction::TestArchive => Some(Self::TestArchive),
            ShellAction::Open
            | ShellAction::ExtractDialog
            | ShellAction::CompressDialog
            | ShellAction::ComputeHash => None,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::SmartExtract => "智能解压",
            Self::ExtractHere => "解压到当前文件夹",
            Self::ExtractToFolder => "解压到同名文件夹",
            Self::QuickCompress7z => "快速压缩为 7z",
            Self::QuickCompressZip => "快速压缩为 ZIP",
            Self::TestArchive => "测试归档完整性",
        }
    }

    const fn needs_vault(self) -> bool {
        matches!(
            self,
            Self::SmartExtract
                | Self::ExtractHere
                | Self::ExtractToFolder
                | Self::TestArchive
        )
    }

    const fn auto_close_on_clean_success(self) -> bool {
        !matches!(self, Self::TestArchive)
    }
}

struct ShellTaskBatch {
    kind: ShellTaskKind,
    compact_mode: bool,
    output_dir_override: Option<PathBuf>,
    remaining_paths: VecDeque<PathBuf>,
    total_items: usize,
    completed_ok: usize,
    failed_items: Vec<String>,
    last_output_dir: Option<PathBuf>,
    last_summary_detail: String,
    cancelled: bool,
    started_at: Instant,
}

enum PendingPasswordAction {
    OpenArchive {
        path: PathBuf,
        replace_tab_id: Option<u64>,
        preserve_dir: Option<String>,
        preserve_codepage: Option<CodepageId>,
    },
    OpenNested {
        entry: ArchiveEntry,
    },
    Extract {
        req: worker::ExtractRequest,
        open_folder_after: bool,
    },
    Test {
        archive_path: PathBuf,
    },
    ShellExtractItem {
        kind: ShellTaskKind,
        req: Box<worker::ExtractRequest>,
        ordinal: usize,
        total: usize,
    },
    ShellTestItem {
        archive_path: PathBuf,
        ordinal: usize,
        total: usize,
    },
}

enum RenameModalMode {
    Rename {
        tab_id: u64,
        entry_index: u32,
        old_path: String,
    },
    CreateFolder {
        tab_id: u64,
        parent_dir: String,
    },
}

struct PreviewState {
    tab_id: Option<u64>,
    entry: Option<ArchiveEntry>,
    force_hex: bool,
    image_indices: Vec<u32>,
    current_image_pos: Option<usize>,
    zoom_percent: i32,
    cancel: Option<CancelToken>,
    generation: u64,
}

impl Default for PreviewState {
    fn default() -> Self {
        Self {
            tab_id: None,
            entry: None,
            force_hex: false,
            image_indices: Vec::new(),
            current_image_pos: None,
            zoom_percent: 100,
            cancel: None,
            generation: 0,
        }
    }
}

struct QueuedPasswordPrompt {
    archive_title: String,
    error_message: String,
    action: PendingPasswordAction,
}

struct ActiveTaskEntry {
    id: u64,
    title: String,
    detail: String,
    progress: f32,
    cancel: CancelToken,
}

#[derive(Default)]
struct GalleryState {
    tab_id: Option<u64>,
    cancel: Option<CancelToken>,
    generation: u64,
    selected_entry_index: Option<u32>,
}

struct AppState {
    engine: Option<SevenZipEngine>,
    engine_error: Option<String>,
    settings: AppSettings,
    presets: Vec<CompressionPreset>,
    tabs: Rc<RefCell<TabManager>>,
    file_model: Rc<LazyFileTableModel>,
    gallery_model: Rc<LazyGalleryGridModel>,
    sessions: HashMap<u64, TabSessionStack>,
    image_cache: Rc<RefCell<ByteCappedImageCache>>,

    vault: Option<Arc<SqlitePasswordVault>>,
    vault_master_secret: Option<SecretPassword>,
    vault_unlocking_on_startup: bool,
    last_activity_at: Instant,
    startup_deferred_password_opens: Vec<PathBuf>,
    pending_save_password: Option<PendingSavePassword>,

    next_task_id: u64,
    active_tasks: Vec<ActiveTaskEntry>,
    preview: PreviewState,
    gallery: GalleryState,

    compress_inputs: Vec<PathBuf>,
    tools_convert_inputs: Vec<PathBuf>,
    tools_cancel: Option<CancelToken>,
    tools_diff_last_report: Option<(PathBuf, ArchiveDiffReport)>,
    grep_cancel: Option<CancelToken>,
    recovery_cancel: Option<CancelToken>,
    recovered_password: Option<SecretPassword>,

    pending_password_action: Option<PendingPasswordAction>,
    pending_password_queue: VecDeque<QueuedPasswordPrompt>,
    rename_mode: Option<RenameModalMode>,

    active_shell_task: Option<ShellTaskBatch>,
    shell_task_waiting_for_vault: bool,
    pending_extract_dialog_for_path: Option<PathBuf>,

    pending_dropped_paths: Vec<PathBuf>,
    drop_flush_scheduled: bool,
    last_row_click: Option<(usize, Instant)>,
    exit_cleanup_handles: Vec<std::thread::JoinHandle<()>>,
}

impl AppState {
    fn new(
        engine: Option<SevenZipEngine>,
        engine_error: Option<String>,
        settings: AppSettings,
        tabs: Rc<RefCell<TabManager>>,
        file_model: Rc<LazyFileTableModel>,
        image_cache: Rc<RefCell<ByteCappedImageCache>>,
        gallery_model: Rc<LazyGalleryGridModel>,
    ) -> Self {
        Self {
            engine,
            engine_error,
            settings,
            presets: PresetStore::builtin_presets(),
            tabs,
            file_model,
            gallery_model,
            sessions: HashMap::new(),
            image_cache,
            vault: None,
            vault_master_secret: None,
            vault_unlocking_on_startup: false,
            last_activity_at: Instant::now(),
            startup_deferred_password_opens: Vec::new(),
            pending_save_password: None,
            next_task_id: 0,
            active_tasks: Vec::new(),
            preview: PreviewState::default(),
            gallery: GalleryState::default(),
            compress_inputs: Vec::new(),
            tools_convert_inputs: Vec::new(),
            tools_cancel: None,
            tools_diff_last_report: None,
            grep_cancel: None,
            recovery_cancel: None,
            recovered_password: None,
            pending_password_action: None,
            pending_password_queue: VecDeque::new(),
            rename_mode: None,
            active_shell_task: None,
            shell_task_waiting_for_vault: false,
            pending_extract_dialog_for_path: None,
            pending_dropped_paths: Vec::new(),
            drop_flush_scheduled: false,
            last_row_click: None,
            exit_cleanup_handles: Vec::new(),
        }
    }

    fn require_engine(&self, app: &MainWindow) -> Option<SevenZipEngine> {
        if let Some(engine) = &self.engine {
            return Some(engine.clone());
        }
        let msg = self
            .engine_error
            .as_deref()
            .unwrap_or("未找到原生 7z 动态库 (7z.dll / 7z.so)");
        app.set_status_text(format!("引擎不可用：{msg}").into());
        None
    }

    fn active_session(&self, tab_id: u64) -> Option<Arc<SevenZipSession>> {
        self.sessions
            .get(&tab_id)
            .and_then(|stack| stack.current.as_ref().map(Arc::clone))
    }

    fn cleanup_all_temps_on_exit(&mut self) {
        for task in self.active_tasks.drain(..) {
            task.cancel.cancel();
        }
        if let Some(c) = self.preview.cancel.take() {
            c.cancel();
        }
        self.preview.generation = self.preview.generation.wrapping_add(1);
        if let Some(c) = self.gallery.cancel.take() {
            c.cancel();
        }
        self.gallery.generation = self.gallery.generation.wrapping_add(1);
        self.gallery_model.clear_all(self.gallery.generation);
        if let Some(c) = self.tools_cancel.take() {
            c.cancel();
        }
        if let Some(c) = self.grep_cancel.take() {
            c.cancel();
        }
        self.tools_diff_last_report = None;
        if let Some(c) = self.recovery_cancel.take() {
            c.cancel();
        }
        self.recovered_password = None;
        self.pending_save_password = None;
        self.vault = None;
        self.vault_master_secret = None;
        self.active_shell_task = None;
        self.shell_task_waiting_for_vault = false;
        self.pending_extract_dialog_for_path = None;

        // Release ALL native 7-Zip file handles FIRST so Windows never blocks shredding/deletion.
        let mut all_temps: Vec<SecureTempDir> = Vec::new();
        for (_, mut stack) in self.sessions.drain() {
            all_temps.extend(stack.drop_sessions_and_take_temps());
        }
        all_temps.extend(self.tabs.borrow_mut().close_all_tabs());
        self.image_cache.borrow_mut().clear();

        for temp in all_temps {
            if let Some(handle) = spawn_background_temp_cleanup_tracked(temp) {
                self.exit_cleanup_handles.push(handle);
            }
        }
    }

    fn join_exit_cleanups(&mut self) {
        for handle in self.exit_cleanup_handles.drain(..) {
            let _ = handle.join();
        }
    }
}

type SharedState = Rc<RefCell<AppState>>;

thread_local! {
    static UI_STATE: RefCell<Option<std::rc::Weak<RefCell<AppState>>>> = const { RefCell::new(None) };
}

fn register_ui_state(state: &SharedState) {
    UI_STATE.with(|slot| {
        *slot.borrow_mut() = Some(Rc::downgrade(state));
    });
}

fn clear_ui_state() {
    UI_STATE.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn upgrade_ui_state() -> Option<SharedState> {
    UI_STATE.with(|slot| slot.borrow().as_ref().and_then(std::rc::Weak::upgrade))
}

// ============================================================================
// Pure Helpers (Path Classification, Formatting, Mappings)
// ============================================================================

fn vault_keyring_id(vault_path: &Path) -> String {
    let abs = std::path::absolute(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
    let mut normalized = abs.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        normalized = normalized.to_ascii_lowercase();
    }
    if normalized.is_empty() {
        "default".to_string()
    } else {
        normalized
    }
}

fn is_droppable_archive_path(path: &Path) -> bool {
    if path.is_dir() {
        return false;
    }
    if is_multi_volume_archive(path) {
        return true;
    }
    let path_str = path.to_string_lossy();
    if is_nested_archive_entry(&path_str) {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "lz4"
            | "lz5"
            | "liz"
            | "lizard"
            | "br"
            | "brotli"
            | "tbz"
            | "taz"
            | "arj"
            | "lzh"
            | "lha"
            | "rpm"
            | "deb"
            | "cpio"
            | "dmg"
            | "vhd"
            | "vhdx"
            | "vmdk"
            | "squashfs"
            | "xar"
            | "msi"
            | "001"
    )
}

fn format_from_compress_idx(idx: i32) -> (ArchiveFormat, Option<SfxFlavor>, &'static str) {
    match idx {
        1 => (ArchiveFormat::Zip, None, "zip"),
        2 => (ArchiveFormat::Tar, None, "tar"),
        3 => (ArchiveFormat::Zstd, None, "zst"),
        4 => (ArchiveFormat::SevenZip, Some(SfxFlavor::Gui), "exe"),
        5 => (ArchiveFormat::SevenZip, Some(SfxFlavor::Console), "exe"),
        _ => (ArchiveFormat::SevenZip, None, "7z"),
    }
}

fn compress_format_idx_from_format(format: &ArchiveFormat) -> i32 {
    match format {
        ArchiveFormat::Zip => 1,
        ArchiveFormat::Tar => 2,
        ArchiveFormat::Zstd => 3,
        _ => 0,
    }
}

fn method_from_idx(idx: i32) -> CompressionMethod {
    match idx {
        1 => CompressionMethod::Lzma2,
        2 => CompressionMethod::FastLzma2,
        3 => CompressionMethod::Zstd,
        4 => CompressionMethod::Brotli,
        5 => CompressionMethod::Lz4,
        6 => CompressionMethod::Deflate,
        7 => CompressionMethod::Store,
        _ => CompressionMethod::Default,
    }
}

fn method_to_idx(method: &CompressionMethod) -> i32 {
    match method {
        CompressionMethod::Default => 0,
        CompressionMethod::Lzma2 => 1,
        CompressionMethod::FastLzma2 => 2,
        CompressionMethod::Zstd => 3,
        CompressionMethod::Brotli => 4,
        CompressionMethod::Lz4 => 5,
        CompressionMethod::Deflate => 6,
        CompressionMethod::Store => 7,
        _ => 0,
    }
}

fn conflict_mode_from_idx(idx: i32) -> DefaultConflictMode {
    match idx {
        0 => DefaultConflictMode::Overwrite,
        1 => DefaultConflictMode::Skip,
        3 => DefaultConflictMode::OverwriteOlder,
        _ => DefaultConflictMode::AutoRename,
    }
}

fn conflict_mode_to_idx(mode: DefaultConflictMode) -> i32 {
    match mode {
        DefaultConflictMode::Overwrite => 0,
        DefaultConflictMode::Skip => 1,
        DefaultConflictMode::AutoRename => 2,
        DefaultConflictMode::OverwriteOlder => 3,
    }
}

fn should_auto_lock_vault(
    vault_unlocked: bool,
    auto_lock_minutes: u32,
    last_activity_at: Instant,
    now: Instant,
) -> bool {
    if !vault_unlocked || auto_lock_minutes == 0 {
        return false;
    }
    let timeout = Duration::from_secs(u64::from(auto_lock_minutes).saturating_mul(60));
    now.saturating_duration_since(last_activity_at) >= timeout
}

fn auto_lock_preset_idx_from_minutes(minutes: u32) -> i32 {
    AUTO_LOCK_PRESET_MINUTES
        .iter()
        .position(|&m| m == minutes)
        .map_or(AUTO_LOCK_PRESET_MINUTES.len() as i32, |idx| idx as i32)
}

fn parse_vault_auto_lock_input(raw: &str) -> Result<u32, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("自动锁定时间不能为空（请输入 0–1440 的整数分钟，0 表示关闭）。");
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| "自动锁定时间请输入 0–1440 之间的非负整数（0 表示关闭）。")
}

fn format_vault_import_format(fmt: Option<VaultImportFormat>) -> &'static str {
    match fmt {
        Some(VaultImportFormat::PlainTextLines) => "TXT 逐行文本",
        Some(VaultImportFormat::Csv) => "CSV",
        Some(VaultImportFormat::Json) => "JSON",
        Some(VaultImportFormat::Auto) | None => "自动检测",
    }
}

fn format_vault_import_summary(report: &VaultImportReport) -> String {
    format!(
        "批量导入完成（格式：{} · 新增导入 {} · 去重跳过 {} · 空白/注释跳过 {} · 无效行 {}）",
        format_vault_import_format(report.detected_format),
        report.inserted,
        report.deduplicated,
        report.skipped,
        report.invalid_rows
    )
}

fn touch_activity(state: &SharedState) {
    state.borrow_mut().last_activity_at = Instant::now();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipboardPasswordError {
    Unavailable,
    Empty,
    TooLarge,
    InvalidUnicode,
    #[cfg_attr(windows, allow(dead_code))]
    UnsupportedPlatform,
}

fn clipboard_password_error_message(err: ClipboardPasswordError) -> &'static str {
    match err {
        ClipboardPasswordError::Unavailable => "无法访问系统剪贴板，请稍后重试或手动输入密码。",
        ClipboardPasswordError::Empty => "剪贴板中没有可用的纯文本密码。",
        ClipboardPasswordError::TooLarge => "剪贴板文本超过 4096 字节上限，已拒绝作为密码尝试。",
        ClipboardPasswordError::InvalidUnicode => "剪贴板文本不是有效的 Unicode 字符串，已拒绝尝试。",
        ClipboardPasswordError::UnsupportedPlatform => {
            "当前平台暂不支持一键读取剪贴板密码，请手动粘贴到密码输入框。"
        }
    }
}

fn volatile_zero_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid aligned mutable reference inside the caller's slice.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn sanitize_clipboard_password(mut raw: String) -> Result<SecretPassword, ClipboardPasswordError> {
    // Strip ONLY trailing CR/LF line endings (never strip leading/trailing spaces, which may be
    // intentional password characters).
    let trimmed_len = raw.trim_end_matches(['\r', '\n']).len();
    // SAFETY: `trimmed_len` is a valid UTF-8 boundary returned by `trim_end_matches`, and we
    // immediately truncate `raw` to `trimmed_len` right after zeroizing the discarded suffix.
    unsafe {
        let bytes = raw.as_bytes_mut();
        volatile_zero_bytes(&mut bytes[trimmed_len..]);
    }
    raw.truncate(trimmed_len);

    if raw.is_empty() {
        return Err(ClipboardPasswordError::Empty);
    }
    if raw.len() > MAX_CLIPBOARD_PASSWORD_BYTES {
        // SAFETY: `raw` is dropped immediately after wiping its backing UTF-8 bytes.
        unsafe {
            volatile_zero_bytes(raw.as_bytes_mut());
        }
        return Err(ClipboardPasswordError::TooLarge);
    }
    Ok(SecretPassword::new(raw))
}

/// Reads plain Unicode text from the OS clipboard strictly on explicit user click.
///
/// Never polls in the background, guards all Win32 clipboard/global-memory handles with RAII,
/// zeroizes transient buffers, trims trailing `\r\n`, and rejects empty or >4096-byte payloads.
#[cfg(windows)]
fn read_clipboard_password() -> Result<SecretPassword, ClipboardPasswordError> {
    use windows_sys::Win32::Foundation::HGLOBAL;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    // Any valid UTF-16 string whose UTF-8 representation is <= 4096 bytes has at most 4096
    // UTF-16 code units; allow small headroom for trailing CR/LF before trimming.
    const MAX_CLIPBOARD_UTF16_SCAN: usize = MAX_CLIPBOARD_PASSWORD_BYTES + 256;

    struct ClipboardOpenGuard;
    impl Drop for ClipboardOpenGuard {
        fn drop(&mut self) {
            // SAFETY: Paired exclusively with a successful `OpenClipboard` call on this thread.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    struct GlobalLockGuard(HGLOBAL);
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            // SAFETY: Paired exclusively with a successful `GlobalLock` on `self.0`.
            unsafe {
                let _ = GlobalUnlock(self.0);
            }
        }
    }

    struct ZeroizingU16Vec(Vec<u16>);
    impl Drop for ZeroizingU16Vec {
        fn drop(&mut self) {
            for unit in &mut self.0 {
                // SAFETY: `unit` is a valid aligned mutable reference inside `self.0`.
                unsafe {
                    std::ptr::write_volatile(unit, 0);
                }
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }

    // SAFETY: Standard Win32 clipboard read sequence; `ClipboardOpenGuard` and `GlobalLockGuard`
    // guarantee release on every exit path, and `GlobalSize` bounds the UTF-16 read slice.
    let wide = unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err(ClipboardPasswordError::Unavailable);
        }
        let _open_guard = ClipboardOpenGuard;

        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
            return Err(ClipboardPasswordError::Empty);
        }

        let handle = GetClipboardData(CF_UNICODETEXT) as HGLOBAL;
        if handle.is_null() {
            return Err(ClipboardPasswordError::Empty);
        }

        let raw_bytes = GlobalSize(handle);
        let total_units = raw_bytes / std::mem::size_of::<u16>();
        if total_units == 0 {
            return Err(ClipboardPasswordError::Empty);
        }

        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return Err(ClipboardPasswordError::Unavailable);
        }
        let _lock_guard = GlobalLockGuard(handle);

        let scan_len = total_units.min(MAX_CLIPBOARD_UTF16_SCAN);
        let slice = std::slice::from_raw_parts(ptr.cast::<u16>(), scan_len);
        let copy_len = match slice.iter().position(|&unit| unit == 0) {
            Some(nul_pos) => nul_pos,
            None if total_units > scan_len => return Err(ClipboardPasswordError::TooLarge),
            None => scan_len,
        };

        ZeroizingU16Vec(slice[..copy_len].to_vec())
    };

    let decoded = String::from_utf16(&wide.0).map_err(|_| ClipboardPasswordError::InvalidUnicode)?;
    drop(wide);
    sanitize_clipboard_password(decoded)
}

#[cfg(not(windows))]
fn read_clipboard_password() -> Result<SecretPassword, ClipboardPasswordError> {
    Err(ClipboardPasswordError::UnsupportedPlatform)
}

fn sort_col_from_idx(idx: i32) -> SortColumn {
    match idx {
        1 => SortColumn::Size,
        2 => SortColumn::PackedSize,
        3 => SortColumn::Ratio,
        4 => SortColumn::Modified,
        5 => SortColumn::Crc,
        _ => SortColumn::Name,
    }
}

fn sort_col_to_idx(col: SortColumn) -> i32 {
    match col {
        SortColumn::Name => 0,
        SortColumn::Size => 1,
        SortColumn::PackedSize => 2,
        SortColumn::Ratio => 3,
        SortColumn::Modified => 4,
        SortColumn::Crc => 5,
    }
}

fn codepage_from_idx(idx: i32) -> CodepageId {
    CODEPAGES
        .get(idx.max(0) as usize)
        .map_or(CodepageId::Auto, |&(cp, _)| cp)
}

fn codepage_to_idx(cp: CodepageId) -> i32 {
    CODEPAGES
        .iter()
        .position(|&(candidate, _)| candidate == cp)
        .unwrap_or(0) as i32
}

fn suggest_archive_output_path(inputs: &[PathBuf], ext: &str) -> PathBuf {
    let Some(first) = inputs.first() else {
        return PathBuf::from(format!("archive.{ext}"));
    };
    let parent = first
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = if inputs.len() == 1 {
        if first.is_dir() {
            first
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "archive".to_string())
        } else {
            first
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "archive".to_string())
        }
    } else {
        parent
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "archive".to_string())
    };
    parent.join(format!("{stem}.{ext}"))
}

fn suggest_archive_output_path_in_dir(
    inputs: &[PathBuf],
    ext: &str,
    output_dir: &Path,
) -> PathBuf {
    let base_name = suggest_archive_output_path(inputs, ext)
        .file_name()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("archive.{ext}")));
    output_dir.join(base_name)
}

fn derive_quick_archive_path_in_dir(
    inputs: &[PathBuf],
    ext: &str,
    output_dir: Option<&Path>,
) -> Option<PathBuf> {
    let Some(dir) = output_dir else {
        return derive_quick_archive_path(inputs, ext);
    };
    let first = inputs.first()?;
    let clean_ext = ext.trim().trim_start_matches('.');
    if clean_ext.is_empty()
        || clean_ext.contains(['/', '\\', '\0'])
        || clean_ext.ends_with(['.', ' '])
    {
        return None;
    }
    let raw_stem = if inputs.len() == 1 {
        if fs::metadata(first).is_ok_and(|meta| meta.is_dir()) {
            first.file_name().map(|n| n.to_string_lossy().into_owned())
        } else {
            first.file_stem().map(|n| n.to_string_lossy().into_owned())
        }
    } else {
        first
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
    };
    let stem = raw_stem
        .as_deref()
        .map(|s| s.trim().trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("archive");
    let primary = dir.join(format!("{stem}.{clean_ext}"));
    if fs::symlink_metadata(&primary).is_err() {
        return Some(primary);
    }
    for index in 1..=9_999u32 {
        let candidate = dir.join(format!("{stem}_{index}.{clean_ext}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return Some(candidate);
        }
    }
    None
}

fn unique_output_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let ext = base
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    for i in 1..10_000u32 {
        let candidate = if ext.is_empty() {
            parent.join(format!("{stem} ({i})"))
        } else {
            parent.join(format!("{stem} ({i}).{ext}"))
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    base.to_path_buf()
}

fn replace_output_extension(current: &str, new_ext: &str) -> String {
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path = PathBuf::from(trimmed);
    path.with_extension(new_ext).to_string_lossy().into_owned()
}

fn summarize_paths(paths: &[PathBuf]) -> String {
    match paths {
        [] => String::new(),
        [single] => single.to_string_lossy().into_owned(),
        [first, ..] => {
            let first_name = first
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| first.to_string_lossy().into_owned());
            format!("已选 {} 项（{first_name} 等）", paths.len())
        }
    }
}

fn format_vault_rows(records: &[PasswordRecord]) -> ModelRc<VaultRow> {
    let rows: Vec<VaultRow> = records
        .iter()
        .map(|rec| {
            let last_str = rec
                .last_success_unix
                .map(|ts| format!(" · {}", format_unix_secs(Some(ts))))
                .unwrap_or_default();
            VaultRow {
                id: rec.id as i32,
                label: rec.label.clone().into(),
                tags: rec.tags.join(", ").into(),
                priority: rec.manual_priority,
                stats: format!(
                    "命中 {} · 失败 {}{last_str}",
                    rec.success_count, rec.failure_count
                )
                .into(),
            }
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn format_recent_items(paths: &[String]) -> ModelRc<RecentItem> {
    let items: Vec<RecentItem> = paths
        .iter()
        .map(|p| {
            let name = Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| p.clone());
            RecentItem {
                path: p.clone().into(),
                name: name.into(),
            }
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

fn format_hex_dump(hex: &sealbox_core::preview::HexPreview) -> String {
    let mut out = String::with_capacity(hex.lines.len() * 78);
    for (idx, line) in hex.lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{:08X}  {:<47}  {}",
            line.offset, line.hex, line.ascii
        ));
    }
    out
}

fn apply_native_theme_to_winit(winit_win: &winit::window::Window, dark: bool) {
    #[cfg(windows)]
    if let Ok(handle) = winit_win.window_handle() {
        if let RawWindowHandle::Win32(win32) = handle.as_raw() {
            apply_window_dark_mode(win32.hwnd.get(), dark);
        }
    }
    winit_win.set_theme(Some(if dark {
        winit::window::Theme::Dark
    } else {
        winit::window::Theme::Light
    }));
}

fn apply_native_theme(window: &slint::Window, dark: bool) {
    window.with_winit_window(|winit_win| apply_native_theme_to_winit(winit_win, dark));
}

fn sync_task_bar(app: &MainWindow, tasks: &[ActiveTaskEntry]) {
    if let Some(latest) = tasks.last() {
        app.set_task_active(true);
        let title = if tasks.len() > 1 {
            format!("{}（共 {} 项并行任务）", latest.title, tasks.len())
        } else {
            latest.title.clone()
        };
        let avg_progress = tasks.iter().map(|t| t.progress).sum::<f32>() / (tasks.len() as f32);
        app.set_task_title(title.into());
        app.set_task_detail(latest.detail.clone().into());
        app.set_task_progress(avg_progress.clamp(0.0, 1.0));
    } else {
        app.set_task_active(false);
        app.set_task_progress(0.0);
        app.set_task_detail("".into());
    }
}

fn register_task_with_token(
    app: &MainWindow,
    state: &SharedState,
    title: impl Into<String>,
    detail: impl Into<String>,
    cancel: CancelToken,
) -> u64 {
    let mut st = state.borrow_mut();
    st.next_task_id = st.next_task_id.wrapping_add(1);
    let task_id = st.next_task_id;
    st.active_tasks.push(ActiveTaskEntry {
        id: task_id,
        title: title.into(),
        detail: detail.into(),
        progress: 0.0,
        cancel,
    });
    sync_task_bar(app, &st.active_tasks);
    task_id
}

fn set_task_running(
    app: &MainWindow,
    state: &SharedState,
    title: impl Into<String>,
    detail: impl Into<String>,
) -> (u64, CancelToken) {
    touch_activity(state);
    let cancel = CancelToken::new();
    let task_id = register_task_with_token(app, state, title, detail, cancel.clone());
    (task_id, cancel)
}

fn finish_task_bar(app: &MainWindow, state: &SharedState, task_id: u64) {
    let mut st = state.borrow_mut();
    st.active_tasks.retain(|t| t.id != task_id);
    sync_task_bar(app, &st.active_tasks);
}

fn dispatch_progress_to_ui(weak: &Weak<MainWindow>, task_id: u64, ev: ProgressEvent) {
    let weak = weak.clone();
    let ratio = if ev.total_bytes > 0 {
        (ev.completed_bytes as f64 / ev.total_bytes as f64).clamp(0.0, 1.0) as f32
    } else {
        0.0
    };
    let detail = if ev.current_entry.is_empty() {
        if ev.total_bytes > 0 {
            format!(
                "{} / {}",
                format_bytes(ev.completed_bytes),
                format_bytes(ev.total_bytes)
            )
        } else {
            format_bytes(ev.completed_bytes)
        }
    } else {
        ev.current_entry
    };
    let _ = slint::invoke_from_event_loop(move || {
        let (Some(app), Some(state)) = (weak.upgrade(), upgrade_ui_state()) else {
            return;
        };
        let mut st = state.borrow_mut();
        if let Some(entry) = st.active_tasks.iter_mut().find(|t| t.id == task_id) {
            entry.progress = ratio;
            entry.detail = detail;
            sync_task_bar(&app, &st.active_tasks);
        }
    });
}

fn invalidate_gallery(app: &MainWindow, state: &SharedState) {
    let gallery_model = {
        let mut st = state.borrow_mut();
        if let Some(c) = st.gallery.cancel.take() {
            c.cancel();
        }
        st.gallery.generation = st.gallery.generation.wrapping_add(1);
        st.gallery.tab_id = None;
        st.gallery.selected_entry_index = None;
        let gen_id = st.gallery.generation;
        st.gallery_model.clear_all(gen_id);
        Rc::clone(&st.gallery_model)
    };
    let _ = gallery_model;
    app.set_gallery_item_count(0);
    app.set_gallery_count_text("".into());
}

fn invalidate_preview(app: &MainWindow, state: &SharedState) {
    {
        let mut st = state.borrow_mut();
        if let Some(c) = st.preview.cancel.take() {
            c.cancel();
        }
        st.preview.generation = st.preview.generation.wrapping_add(1);
        st.preview.tab_id = None;
        st.preview.entry = None;
        st.preview.image_indices.clear();
        st.preview.current_image_pos = None;
    }
    app.set_preview_open(false);
    app.set_preview_image(Image::default());
    app.set_preview_text_content("".into());
}

// ============================================================================
// UI Synchronization & Active Tab Projection
// ============================================================================

fn sync_tabs_and_active_view(app: &MainWindow, state: &SharedState, refresh_gallery: bool) {
    let (tab_rows, active_snapshot, file_model) = {
        let st = state.borrow();
        let tm = st.tabs.borrow();
        let tab_rows: Vec<TabRow> = tm
            .tab_summaries()
            .into_iter()
            .map(|t| TabRow {
                id: t.tab_id as i32,
                title: t.title.into(),
                format_badge: t.format_badge.into(),
                active: t.active,
                is_nested: t.is_nested,
            })
            .collect();

        let active_snapshot = tm.active_tab().map(|tab| {
            let cur_dir = tab.view.current_dir().to_string();
            let breadcrumbs: Vec<BreadcrumbRow> = tab
                .view
                .breadcrumbs()
                .into_iter()
                .map(|(label, dir_path)| BreadcrumbRow {
                    label: if dir_path.is_empty() {
                        tab.display_title.clone().into()
                    } else {
                        label.into()
                    },
                    dir_path: dir_path.into(),
                })
                .collect();

            let sidebar = tab.view.sidebar_dirs();
            let dir_count_text = format!("{} 个目录", sidebar.len());
            let dir_nodes: Vec<DirNodeRow> = sidebar
                .into_iter()
                .map(|d| {
                    let is_active = d.path == cur_dir;
                    let label = if d.path.is_empty() {
                        tab.display_title.clone()
                    } else {
                        d.name
                    };
                    DirNodeRow {
                        path: d.path.into(),
                        name: label.into(),
                        depth: d.depth as i32,
                        child_count: d.child_count as i32,
                        active: is_active,
                    }
                })
                .collect();

            let summary_text = format!(
                "{} 项 · {} → {} ({})",
                tab.summary.entry_count,
                format_bytes(tab.summary.total_uncompressed_size),
                format_bytes(tab.summary.total_packed_size),
                format_ratio(
                    tab.summary.total_uncompressed_size,
                    tab.summary.total_packed_size
                )
            );

            (
                tab.tab_id,
                tab.full_title(),
                tab.archive_path.to_string_lossy().into_owned(),
                cur_dir,
                tab.is_nested(),
                breadcrumbs,
                dir_nodes,
                dir_count_text,
                sort_col_to_idx(tab.view.sort_col()),
                tab.view.sort_order() == SortOrder::Asc,
                tab.view.filter_query().to_string(),
                codepage_to_idx(tab.view.codepage()),
                tab.view.selected_count() as i32,
                tab.view.has_selection(),
                format_archive_badge(&tab.summary.format),
                tab.summary.is_solid,
                tab.summary.has_encrypted_headers || tab.summary.has_encrypted_entries,
                tab.bomb_warning.clone().unwrap_or_default(),
                summary_text,
            )
        });

        (tab_rows, active_snapshot, Rc::clone(&st.file_model))
    };

    app.set_tabs(ModelRc::new(VecModel::from(tab_rows)));

    if let Some((
        _tab_id,
        full_title,
        archive_path,
        cur_dir,
        is_nested,
        breadcrumbs,
        dir_nodes,
        dir_count_text,
        sort_col,
        sort_asc,
        filter_q,
        cp_idx,
        selected_count,
        has_selection,
        format_badge,
        is_solid,
        is_encrypted,
        bomb_warning,
        summary_text,
    )) = active_snapshot
    {
        app.set_has_archive(true);
        app.set_window_title(format!("{full_title} — SealBox").into());
        app.set_current_archive(archive_path.into());
        app.set_current_dir(
            if cur_dir.is_empty() {
                "/".to_string()
            } else {
                cur_dir.clone()
            }
            .into(),
        );
        app.set_can_navigate_up(!cur_dir.is_empty() || is_nested);
        app.set_is_nested_archive(is_nested);
        app.set_nested_stack_label(if is_nested { full_title } else { String::new() }.into());
        app.set_breadcrumbs(ModelRc::new(VecModel::from(breadcrumbs)));
        app.set_dir_nodes(ModelRc::new(VecModel::from(dir_nodes)));
        app.set_dir_count_text(dir_count_text.into());
        app.set_sort_column(sort_col);
        app.set_sort_ascending(sort_asc);
        if app.get_filter_query().as_str() != filter_q {
            app.set_filter_query(filter_q.into());
        }
        app.set_codepage_index(cp_idx);
        app.set_selected_count(selected_count);
        app.set_has_selection(has_selection);
        app.set_archive_format_badge(format_badge.into());
        app.set_archive_is_solid(is_solid);
        app.set_archive_is_encrypted(is_encrypted);
        app.set_security_alert_text(bomb_warning.into());
        app.set_archive_summary_text(summary_text.into());
    } else {
        app.set_has_archive(false);
        app.set_window_title("SealBox".into());
        app.set_current_archive("".into());
        app.set_current_dir("/".into());
        app.set_can_navigate_up(false);
        app.set_is_nested_archive(false);
        app.set_nested_stack_label("".into());
        app.set_breadcrumbs(ModelRc::new(VecModel::<BreadcrumbRow>::default()));
        app.set_dir_nodes(ModelRc::new(VecModel::<DirNodeRow>::default()));
        app.set_dir_count_text("".into());
        app.set_selected_row_index(-1);
        app.set_selected_count(0);
        app.set_has_selection(false);
        app.set_archive_format_badge("".into());
        app.set_archive_is_solid(false);
        app.set_archive_is_encrypted(false);
        app.set_security_alert_text("".into());
        app.set_archive_summary_text("".into());
        app.set_gallery_mode(false);
        invalidate_gallery(app, state);
    }

    file_model.notify_reset();

    if refresh_gallery && app.get_gallery_mode() && app.get_has_archive() {
        load_gallery_for_active_tab(app, state);
    }
}

fn sync_selection_badges(app: &MainWindow, state: &SharedState) {
    let (count, has_sel) = state
        .borrow()
        .tabs
        .borrow()
        .active_tab()
        .map_or((0, false), |tab| {
            (tab.view.selected_count() as i32, tab.view.has_selection())
        });
    app.set_selected_count(count);
    app.set_has_selection(has_sel);
}

fn sync_recent_list(app: &MainWindow, state: &SharedState) {
    let recent = state.borrow().settings.recent_archives.clone();
    app.set_recent_items(format_recent_items(&recent));
}

fn sync_presets_to_ui(app: &MainWindow, state: &SharedState) {
    let (names, options, default_idx, default_summary) = {
        let st = state.borrow();
        let names: Vec<SharedString> = st.presets.iter().map(|p| p.name.clone().into()).collect();
        let options: Vec<PresetOption> = st
            .presets
            .iter()
            .map(|p| PresetOption {
                id: p.id.clone().into(),
                name: p.name.clone().into(),
                summary: p.description.clone().into(),
            })
            .collect();
        let idx = st
            .presets
            .iter()
            .position(|p| p.id == st.settings.default_preset_id)
            .unwrap_or(0);
        let summary = st
            .presets
            .get(idx)
            .map(|p| p.description.clone())
            .unwrap_or_default();
        (names, options, idx as i32, summary)
    };

    app.set_preset_names(ModelRc::new(VecModel::from(names)));
    app.set_compress_presets(ModelRc::new(VecModel::from(options)));
    app.set_default_preset_index(default_idx);
    app.set_default_preset_summary(default_summary.into());
}

fn apply_preset_to_compress_dialog(app: &MainWindow, preset: &CompressionPreset, idx: i32) {
    let fmt_idx = compress_format_idx_from_format(&preset.format);
    let ext = format_extension(&preset.format);
    app.set_compress_selected_preset_idx(idx);
    app.set_compress_format_idx(fmt_idx);
    app.set_compress_method_idx(method_to_idx(&preset.method));
    app.set_compress_level(preset.level as i32);
    app.set_compress_solid(preset.solid);
    app.set_compress_high_speed(preset.high_speed);
    app.set_compress_exclude_junk(preset.exclude_os_junk);
    app.set_compress_encrypt_headers(preset.encrypt_headers);
    app.set_compress_volume_size_mb(
        preset
            .volume_size_bytes
            .map(|b| (b / (1024 * 1024)).max(1).to_string())
            .unwrap_or_default()
            .into(),
    );

    let current_out = app.get_compress_output_path().to_string();
    if !current_out.trim().is_empty() {
        app.set_compress_output_path(replace_output_extension(&current_out, ext).into());
    }
}

fn refresh_compress_cli_preview(app: &MainWindow, state: &SharedState) {
    let (format, sfx_flavor, ext) = format_from_compress_idx(app.get_compress_format_idx());
    let method = method_from_idx(app.get_compress_method_idx());
    let level = app.get_compress_level().clamp(0, 9) as u32;
    let solid = app.get_compress_solid();
    let high_speed = app.get_compress_high_speed();
    let exclude_os_junk = app.get_compress_exclude_junk();
    let encrypt_headers = app.get_compress_encrypt_headers();
    let volume_size_bytes = parse_volume_size_mb(&app.get_compress_volume_size_mb());

    let inputs = {
        let st = state.borrow();
        if st.compress_inputs.is_empty() {
            vec![PathBuf::from("<INPUT_PATH>")]
        } else {
            st.compress_inputs.clone()
        }
    };
    let output_str = app.get_compress_output_path().to_string();
    let output = if output_str.trim().is_empty() {
        PathBuf::from(format!("archive.{ext}"))
    } else {
        PathBuf::from(output_str.trim())
    };

    let has_pwd = !app.get_compress_password().is_empty();
    let keyfile_str = app.get_compress_keyfile_path().to_string();
    let has_keyfile = !keyfile_str.trim().is_empty();

    let spec = TaskSpec::Compress {
        output,
        inputs,
        format,
        method,
        level,
        solid,
        encrypt_headers: encrypt_headers && (has_pwd || has_keyfile),
        threads: 0,
        volume_size_bytes,
        high_speed,
        exclude_os_junk,
    };

    let dialect = if app.get_compress_cli_dialect_ps() {
        ShellDialect::PowerShell
    } else {
        ShellDialect::PosixSh
    };
    let auth_hint = if has_pwd || has_keyfile {
        CliAuthHint::Placeholder
    } else {
        CliAuthHint::None
    };

    let mut cmd = export_cli_command_with_auth(&spec, dialect, &auth_hint);
    if has_keyfile {
        cmd.push_str(&format!(
            " --keyfile {}",
            sealbox_core::task::escape_shell_arg(keyfile_str.trim(), dialect)
        ));
    }
    if app.get_compress_respect_gitignore() {
        cmd.push_str(" --respect-gitignore");
    }
    if app.get_compress_strip_metadata() {
        cmd.push_str(" --strip-metadata");
    }
    if app.get_compress_deterministic() {
        cmd.push_str(" --deterministic");
    }
    if let Some(flavor) = sfx_flavor {
        let flavor_name = match flavor {
            SfxFlavor::Gui => "gui",
            SfxFlavor::Console => "console",
        };
        cmd.push_str(&format!(" --sfx {flavor_name}"));
    }

    app.set_compress_cli_preview(cmd.into());
}

fn parse_volume_size_mb(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mb: u64 = trimmed.parse().ok()?;
    if mb == 0 {
        None
    } else {
        mb.checked_mul(1024 * 1024)
    }
}

// ============================================================================
// Core Async Workflows (Open, Nested Open, Extract, Compress, Update, Test)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn start_open_archive(
    app: &MainWindow,
    state: &SharedState,
    path: PathBuf,
    manual_password: Option<SecretPassword>,
    keyfile_path: Option<PathBuf>,
    replace_tab_id: Option<u64>,
    preserve_dir: Option<String>,
    preserve_codepage: Option<CodepageId>,
    from_vault_probe: bool,
) {
    if !path.is_file() {
        app.set_status_text(format!("归档不存在或不是常规文件：{}", path.display()).into());
        return;
    }

    // Reuse already-open tab unless explicitly reloading or supplying fresh credentials.
    if replace_tab_id.is_none() && manual_password.is_none() && keyfile_path.is_none() {
        let existing_id = state.borrow().tabs.borrow().find_tab_by_path(&path);
        if let Some(tab_id) = existing_id {
            state.borrow().tabs.borrow_mut().activate_tab(tab_id);
            app.set_selected_row_index(-1);
            sync_tabs_and_active_view(app, state, true);
            app.set_status_text(format!("已切换到打开的标签：{}", path.display()).into());
            let open_extract = {
                let mut st = state.borrow_mut();
                if st.pending_extract_dialog_for_path.as_deref() == Some(path.as_path()) {
                    st.pending_extract_dialog_for_path = None;
                    true
                } else {
                    false
                }
            };
            if open_extract {
                open_extract_dialog_for_active_tab(app, state);
            }
            return;
        }
    }

    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let vault = state.borrow().vault.clone();
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());

    let (task_id, cancel) =
        set_task_running(app, state, format!("正在打开 {filename}"), "解析归档目录...");
    let req = worker::OpenArchiveRequest {
        path: path.clone(),
        display_title: None,
        manual_password,
        keyfile_path,
        auto_unwrap_tar: true,
        probe_threads: 0,
    };

    let weak = app.as_weak();
    worker::open_archive_job(engine, vault, req, cancel, move |result| {
        let _ = slint::invoke_from_event_loop(move || {
            let (Some(app), Some(state)) = (weak.upgrade(), upgrade_ui_state()) else {
                if let Ok(mut loaded) = result {
                    let temp = loaded.double_layer_temp.take().map(|nt| nt.temp_dir);
                    drop(loaded);
                    if let Some(t) = temp {
                        spawn_background_temp_cleanup(t);
                    }
                }
                return;
            };
            finish_task_bar(&app, &state, task_id);

            match result {
                Ok(loaded) => {
                    let matched_vault = loaded.matched_from_vault;
                    let prompt_save = loaded.prompt_save_password;
                    let used_password = loaded.used_password.clone();
                    let title_for_status = loaded.display_title.clone();
                    let entry_count = loaded.entries.len();
                    let session = loaded.session;

                    let root_temp_dir = loaded.double_layer_temp.map(|nt| nt.temp_dir);
                    let mut payload =
                        OpenArchivePayload::new(loaded.path, loaded.summary, loaded.entries)
                            .with_display_title(loaded.display_title)
                            .with_comment(loaded.comment)
                            .with_bomb_warning(loaded.bomb_warning)
                            .with_password(loaded.used_password)
                            .with_root_temp_dir(root_temp_dir);

                    if let Some(cp) = preserve_codepage {
                        payload = payload.with_codepage(cp);
                    }

                    let mut need_invalidate_preview = false;
                    let mut need_invalidate_gallery = false;
                    let tab_id = {
                        let mut st = state.borrow_mut();
                        let tab_id = if let Some(existing_id) = replace_tab_id {
                            // Reload an existing tab in place (e.g. after update or smart probe).
                            let mut tm = st.tabs.borrow_mut();
                            if let Some(tab) = tm.tab_mut(existing_id) {
                                let prev_archive_path = tab.archive_path.clone();
                                let prev_display_title = tab.display_title.clone();
                                let old_temp = tab.root_temp_dir.take();

                                tab.archive_path = payload.archive_path;
                                // Preserve the user-facing outer title (e.g. `foo.tar.gz`) when
                                // reloading an already-unwrapped temp `.tar` in place.
                                if tab.archive_path == prev_archive_path && !prev_display_title.is_empty() {
                                    tab.display_title = prev_display_title;
                                } else {
                                    tab.display_title = payload.display_title;
                                }
                                tab.summary = payload.summary;
                                tab.comment = payload.comment;
                                tab.bomb_warning = payload.bomb_warning;
                                tab.password = payload.password;
                                tab.view = crate::models::ArchiveViewController::from_entries_with_codepage(
                                    payload.entries,
                                    payload.codepage,
                                );
                                if let Some(dir) = preserve_dir.as_deref() {
                                    let _ = tab.view.navigate_to(dir);
                                }

                                // CRITICAL: Never shred `old_temp` if it still backs either the
                                // newly loaded `tab.archive_path` (e.g. smart probe on unwrapped
                                // `.tar`) or any parent layer in `tab.nested_stack`!
                                let old_temp_still_needed = old_temp.as_ref().is_some_and(|old_t| {
                                    tab.archive_path.starts_with(old_t.path())
                                        || tab
                                            .nested_stack
                                            .iter()
                                            .any(|l| l.parent_archive_path.starts_with(old_t.path()))
                                });

                                let mut temp_to_shred: Option<SecureTempDir> = None;
                                if old_temp_still_needed {
                                    tab.root_temp_dir = old_temp;
                                    if let Some(new_t) = payload.root_temp_dir {
                                        if let Some(last_layer) = tab.nested_stack.last_mut() {
                                            last_layer.extra_temp_dirs.push(new_t);
                                        } else {
                                            temp_to_shred = Some(new_t);
                                        }
                                    }
                                } else if tab.is_nested() {
                                    tab.root_temp_dir = old_temp;
                                    if let Some(new_t) = payload.root_temp_dir {
                                        if let Some(last_layer) = tab.nested_stack.last_mut() {
                                            last_layer.extra_temp_dirs.push(new_t);
                                        }
                                    }
                                } else {
                                    tab.root_temp_dir = payload.root_temp_dir;
                                    temp_to_shred = old_temp;
                                }

                                drop(tm);
                                st.image_cache.borrow_mut().purge_tab(existing_id);
                                if st.preview.tab_id == Some(existing_id) {
                                    need_invalidate_preview = true;
                                }
                                if st.gallery.tab_id == Some(existing_id) {
                                    need_invalidate_gallery = true;
                                }
                                // Replace session FIRST so old native 7z handle drops before shredding.
                                if let Some(stack) = st.sessions.get_mut(&existing_id) {
                                    stack.current = Some(session);
                                } else {
                                    st.sessions
                                        .insert(existing_id, TabSessionStack::new(session));
                                }
                                if let Some(old_t) = temp_to_shred {
                                    spawn_background_temp_cleanup(old_t);
                                }
                                existing_id
                            } else {
                                drop(tm);
                                let new_id = st.tabs.borrow_mut().open_tab(payload);
                                st.sessions.insert(new_id, TabSessionStack::new(session));
                                new_id
                            }
                        } else {
                            let new_id = st.tabs.borrow_mut().open_tab(payload);
                            st.sessions.insert(new_id, TabSessionStack::new(session));
                            new_id
                        };

                        st.settings
                            .push_recent_archive(&path.to_string_lossy());
                        save_settings_async(st.settings.clone());
                        tab_id
                    };

                    if need_invalidate_preview {
                        invalidate_preview(&app, &state);
                    }
                    if need_invalidate_gallery {
                        invalidate_gallery(&app, &state);
                    }

                    exit_mini_mode_if_needed(&app, &state);

                    app.set_selected_row_index(-1);
                    sync_recent_list(&app, &state);
                    sync_tabs_and_active_view(&app, &state, true);

                    let vault_note = if matched_vault {
                        " · 密码本自动试密解锁"
                    } else {
                        ""
                    };
                    app.set_status_text(
                        format!(
                            "已打开 {title_for_status}（{entry_count} 项，标签 #{tab_id}{vault_note}）"
                        )
                        .into(),
                    );

                    if prompt_save {
                        if let Some(secret) = used_password {
                            let suggested = path
                                .file_stem()
                                .map(|s| s.to_string_lossy().into_owned())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| title_for_status.clone());
                            state.borrow_mut().pending_save_password = Some(PendingSavePassword {
                                suggested_label: suggested.clone(),
                                secret,
                            });
                            app.set_save_password_label(suggested.into());
                            app.set_save_password_archive_hint(title_for_status.into());
                            app.set_save_password_banner_visible(true);
                        }
                    }

                    let open_extract = {
                        let mut st = state.borrow_mut();
                        if st.pending_extract_dialog_for_path.as_deref() == Some(path.as_path()) {
                            st.pending_extract_dialog_for_path = None;
                            true
                        } else {
                            false
                        }
                    };
                    if open_extract {
                        open_extract_dialog_for_active_tab(&app, &state);
                    }
                }
                Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                    // If silent startup vault unlock is still in-flight, defer showing prompt until it completes!
                    let defer = {
                        let mut st = state.borrow_mut();
                        if st.vault_unlocking_on_startup && replace_tab_id.is_none() {
                            st.startup_deferred_password_opens.push(path.clone());
                            true
                        } else {
                            false
                        }
                    };
                    if defer {
                        app.set_status_text("正在等待后台密码本自动解锁后重试...".into());
                        return;
                    }

                    let err_msg = if from_vault_probe {
                        "密码本中未找到匹配密码，请手动输入密码或选择 2FA 密钥文件。"
                    } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                        "密码或密钥文件不正确，请重新输入。"
                    } else {
                        ""
                    };
                    open_password_prompt(
                        &app,
                        &state,
                        filename,
                        err_msg,
                        PendingPasswordAction::OpenArchive {
                            path,
                            replace_tab_id,
                            preserve_dir,
                            preserve_codepage,
                        },
                    );
                }
                Err(SealBoxError::Cancelled) => {
                    let mut st = state.borrow_mut();
                    if st.pending_extract_dialog_for_path.as_deref() == Some(path.as_path()) {
                        st.pending_extract_dialog_for_path = None;
                    }
                    app.set_status_text("已取消打开归档".into());
                }
                Err(err) => {
                    let mut st = state.borrow_mut();
                    if st.pending_extract_dialog_for_path.as_deref() == Some(path.as_path()) {
                        st.pending_extract_dialog_for_path = None;
                    }
                    app.set_status_text(format!("打开归档失败：{err}").into());
                }
            }
        });
    });
}

fn start_nested_open(
    app: &MainWindow,
    state: &SharedState,
    entry: ArchiveEntry,
    nested_manual_password: Option<SecretPassword>,
    nested_keyfile_path: Option<PathBuf>,
    from_vault_probe: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let Some((tab_id, outer_path, outer_title, outer_password)) =
        state.borrow().tabs.borrow().active_tab().map(|tab| {
            (
                tab.tab_id,
                tab.archive_path.clone(),
                tab.display_title.clone(),
                tab.password.clone(),
            )
        })
    else {
        return;
    };

    let vault = state.borrow().vault.clone();
    let entry_label = entry.path.clone();
    let (task_id, cancel) = set_task_running(
        app,
        state,
        format!("正在打开嵌套归档 {entry_label}"),
        "提取至安全临时沙箱 (保留 MotW)...",
    );

    let req = worker::NestedOpenRequest {
        outer_archive_path: outer_path,
        outer_display_title: outer_title,
        outer_password,
        entry: entry.clone(),
        nested_manual_password,
        nested_keyfile_path,
        auto_unwrap_tar: true,
        probe_threads: 0,
    };

    let weak = app.as_weak();
    worker::nested_open_job(engine, vault, req, cancel, move |result| {
        let _ = slint::invoke_from_event_loop(move || {
            let (Some(app), Some(state)) = (weak.upgrade(), upgrade_ui_state()) else {
                if let Ok(mut loaded) = result {
                    let temp = loaded.double_layer_temp.take().map(|nt| nt.temp_dir);
                    drop(loaded);
                    if let Some(t) = temp {
                        spawn_background_temp_cleanup(t);
                    }
                }
                return;
            };
            finish_task_bar(&app, &state, task_id);

            match result {
                Ok(mut loaded) => {
                    let Some(temp_wrapper) = loaded.double_layer_temp.take() else {
                        app.set_status_text("嵌套归档临时层异常缺失".into());
                        return;
                    };
                    let child_title = temp_wrapper.display_name.clone();
                    let temp_dir = temp_wrapper.temp_dir;
                    let entry_count = loaded.entries.len();
                    let prompt_save = loaded.prompt_save_password;
                    let used_password = loaded.used_password.clone();
                    let session = loaded.session;

                    let child_payload = OpenArchivePayload::new(
                        loaded.path,
                        loaded.summary,
                        loaded.entries,
                    )
                    .with_display_title(child_title.clone())
                    .with_comment(loaded.comment)
                    .with_bomb_warning(loaded.bomb_warning)
                    .with_password(loaded.used_password);

                    let pushed = {
                        let mut st = state.borrow_mut();
                        let tab_exists = st.tabs.borrow().tab(tab_id).is_some();
                        if tab_exists {
                            if let Some(tab) = st.tabs.borrow_mut().tab_mut(tab_id) {
                                tab.push_nested(
                                    entry_label.clone(),
                                    temp_dir,
                                    child_payload,
                                );
                            }
                            if let Some(stack) = st.sessions.get_mut(&tab_id) {
                                stack.push_nested(session);
                            }
                            st.image_cache.borrow_mut().purge_tab(tab_id);
                            true
                        } else {
                            // Drop `session` FIRST so Windows releases the archive handle BEFORE
                            // background shredding starts on `temp_dir`!
                            drop(session);
                            spawn_background_temp_cleanup(temp_dir);
                            false
                        }
                    };

                    if !pushed {
                        return;
                    }

                    invalidate_preview(&app, &state);
                    invalidate_gallery(&app, &state);
                    app.set_selected_row_index(-1);
                    sync_tabs_and_active_view(&app, &state, true);
                    app.set_status_text(
                        format!("已进入嵌套归档 {child_title}（{entry_count} 项）").into(),
                    );

                    if prompt_save {
                        if let Some(secret) = used_password {
                            state.borrow_mut().pending_save_password = Some(PendingSavePassword {
                                suggested_label: child_title.clone(),
                                secret,
                            });
                            app.set_save_password_label(child_title.clone().into());
                            app.set_save_password_archive_hint(child_title.into());
                            app.set_save_password_banner_visible(true);
                        }
                    }
                }
                Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                    let err_msg = if from_vault_probe {
                        "密码本中未找到匹配密码，请手动输入嵌套归档密码或选择 2FA 密钥文件。"
                    } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                        "嵌套归档密码或密钥文件不正确，请重试。"
                    } else {
                        ""
                    };
                    open_password_prompt(
                        &app,
                        &state,
                        entry_label,
                        err_msg,
                        PendingPasswordAction::OpenNested { entry },
                    );
                }
                Err(SealBoxError::Cancelled) => {
                    app.set_status_text("已取消打开嵌套归档".into());
                }
                Err(err) => {
                    app.set_status_text(format!("打开嵌套归档失败：{err}").into());
                }
            }
        });
    });
}

fn start_extract_job(
    app: &MainWindow,
    state: &SharedState,
    req: worker::ExtractRequest,
    open_folder_after: bool,
    from_vault_probe: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let vault = state.borrow().vault.clone();
    let archive_name = req
        .archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.archive_path.display().to_string());
    let title = if req.selected_indices.is_empty() {
        if req.smart_extract {
            format!("智能解压 {archive_name}")
        } else {
            format!("解压 {archive_name}")
        }
    } else {
        format!("解压所选 {} 项 ({archive_name})", req.selected_indices.len())
    };

    let (task_id, cancel) =
        set_task_running(app, state, title, req.output_dir.to_string_lossy());
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();
    let req_for_retry = req.clone();

    worker::extract_job(
        engine,
        vault,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let mode_hint = match &done.smart_mode {
                            Some(SmartExtractMode::ExtractFlat) => " · 单顶层直出",
                            Some(SmartExtractMode::CreateArchiveSubdir(_)) => " · 自动建同名目录",
                            Some(SmartExtractMode::ExtractAndStripTopDir { .. }) => {
                                " · 已剥离冗余顶目录"
                            }
                            None => "",
                        };
                        let vault_note = if done.matched_from_vault {
                            " · 密码本自动试密解锁"
                        } else {
                            ""
                        };
                        app.set_status_text(
                            format!(
                                "解压完成 → {}（{}，{} ms{mode_hint}{vault_note}）",
                                done.effective_output_dir.display(),
                                format_bytes(done.extracted_bytes),
                                done.elapsed_ms
                            )
                            .into(),
                        );
                        if open_folder_after {
                            let _ = shell_open_path(&done.effective_output_dir);
                        }
                    }
                    Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                        let err_msg = if from_vault_probe {
                            "密码本中未找到匹配密码，请手动输入解压密码或选择 2FA 密钥文件。"
                        } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                            "解压密码不正确，请重新输入。"
                        } else {
                            "该归档包含加密条目，请输入密码后继续解压。"
                        };
                        open_password_prompt(
                            &app,
                            &state,
                            archive_name,
                            err_msg,
                            PendingPasswordAction::Extract {
                                req: req_for_retry,
                                open_folder_after,
                            },
                        );
                    }
                    Err(SealBoxError::Cancelled) => {
                        app.set_status_text("已取消解压任务".into());
                    }
                    Err(err) => {
                        app.set_status_text(format!("解压失败：{err}").into());
                    }
                }
            });
        },
    );
}

fn start_compress_job(app: &MainWindow, state: &SharedState, req: worker::CompressRequest) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let out_name = req
        .output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.output_path.display().to_string());
    let (task_id, cancel) = set_task_running(
        app,
        state,
        format!("正在压缩 {out_name}"),
        summarize_paths(&req.inputs),
    );
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();

    worker::compress_job(
        engine,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let vol_note = if done.volume_count > 1 {
                            format!("，共 {} 分卷", done.volume_count)
                        } else {
                            String::new()
                        };
                        let hs_note = if done.store_only_count > 0 {
                            format!(
                                "，压缩 {} 项 + 高速直存 {} 项",
                                done.compressible_count, done.store_only_count
                            )
                        } else {
                            String::new()
                        };
                        let sfx_note = if done.sfx_report.is_some() {
                            "，SFX 自解压包已生成"
                        } else {
                            ""
                        };
                        let kf_note = done
                            .keyfile_fingerprint
                            .as_deref()
                            .map(|fp| format!("，2FA 密钥指纹 {}…", &fp[..fp.len().min(12)]))
                            .unwrap_or_default();

                        app.set_status_text(
                            format!(
                                "压缩完成 → {}（{} 项，{}{vol_note}{hs_note}{sfx_note}{kf_note}，{} ms）",
                                done.output_path.display(),
                                done.item_count,
                                format_bytes(done.total_output_bytes),
                                done.elapsed_ms
                            )
                            .into(),
                        );

                        if done.output_path.exists() {
                            let _ = reveal_in_explorer(&done.output_path);
                        }
                    }
                    Err(SealBoxError::Cancelled) => {
                        app.set_status_text("已取消压缩任务".into());
                    }
                    Err(err) => {
                        app.set_status_text(format!("压缩失败：{err}").into());
                    }
                }
            });
        },
    );
}

fn start_reproducible_compress_job(
    app: &MainWindow,
    state: &SharedState,
    req: worker::CompressRequest,
    strip_metadata: bool,
    deterministic: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let out_name = req
        .output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.output_path.display().to_string());
    let mode_tag = match (strip_metadata, deterministic) {
        (true, true) => "隐私脱敏 + 确定性打包",
        (true, false) => "隐私脱敏打包",
        (false, true) => "确定性打包",
        (false, false) => "压缩",
    };
    let (task_id, cancel) = set_task_running(
        app,
        state,
        format!("正在{mode_tag} {out_name}"),
        summarize_paths(&req.inputs),
    );
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();

    struct ReproCompressOutcome {
        output_path: PathBuf,
        item_count: usize,
        total_output_bytes: u64,
        volume_count: usize,
        keyfile_fingerprint: Option<String>,
        repro_summary: sealbox_core::reproducible::ReproduciblePlanSummary,
        elapsed_ms: u64,
    }

    let spawn_res = std::thread::Builder::new()
        .name("sealbox-repro-compress".into())
        .spawn(move || {
            let started = Instant::now();
            let result = (|| -> sealbox_core::Result<ReproCompressOutcome> {
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }
                if req.inputs.is_empty() {
                    return Err(SealBoxError::NotFound(
                        "no input files or directories selected for compression".into(),
                    ));
                }
                reject_if_symlink_or_reparse(&req.output_path)?;
                if req.options.volume_size_bytes.is_some_and(|v| v > 0) {
                    let mut vol1_os = req.output_path.as_os_str().to_os_string();
                    vol1_os.push(".001");
                    reject_if_symlink_or_reparse(&PathBuf::from(vol1_os))?;
                }

                let mut base_opts = req.options;
                let mut keyfile_fingerprint = None;
                if let Some(kf) = req.keyfile_path.as_deref().filter(|p| !p.as_os_str().is_empty()) {
                    let derived = derive_2fa_password(base_opts.password.as_ref(), kf)?;
                    keyfile_fingerprint = Some(derived.keyfile_fingerprint);
                    base_opts.password = Some(derived.derived_password);
                }

                let archive_filter = ArchiveFilter::new(req.filter.clone());
                let raw_items = collect_compress_items_filtered(&req.inputs, &archive_filter)?;
                if raw_items.is_empty() {
                    return Err(SealBoxError::NotFound(
                        "no input items remained after applying filter rules".into(),
                    ));
                }
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }

                let privacy_opts = PrivacyPackOptions {
                    deterministic,
                    strip_os_junk: req.filter.exclude_os_junk,
                    strip_image_metadata: strip_metadata,
                    strip_owner_metadata: strip_metadata || deterministic,
                    sort_entries: true,
                    ..PrivacyPackOptions::default()
                };
                let (prepared_items, _repro_staging_guard, repro_summary) =
                    prepare_reproducible_items(&raw_items, &privacy_opts)?;
                if prepared_items.is_empty() {
                    return Err(SealBoxError::NotFound(
                        "no input items remained after privacy/reproducible preparation".into(),
                    ));
                }
                if cancel.is_cancelled() {
                    return Err(SealBoxError::Cancelled);
                }

                let effective_opts =
                    apply_deterministic_compress_options(&base_opts, &privacy_opts);
                let on_progress = |ev: ProgressEvent| {
                    dispatch_progress_to_ui(&weak_prog, task_id, ev);
                };

                if let Some(flavor) = req.sfx_flavor {
                    let _ = create_sfx_archive(
                        &engine,
                        &req.output_path,
                        &prepared_items,
                        &effective_opts,
                        flavor,
                        req.sfx_stub_path.as_deref(),
                        req.verify_sfx,
                        &cancel,
                        &on_progress,
                    )?;
                } else {
                    engine.compress(
                        &req.output_path,
                        &prepared_items,
                        &effective_opts,
                        &cancel,
                        &on_progress,
                    )?;
                }

                // Keep `_repro_staging_guard` alive until compression completes, then drop off-thread.
                drop(_repro_staging_guard);

                let is_split =
                    effective_opts.volume_size_bytes.is_some() && req.sfx_flavor.is_none();
                let (total_bytes, volume_count) = if is_split {
                    let mut sum = 0u64;
                    let mut count = 0usize;
                    for idx in 1..=9_999u32 {
                        let mut os = req.output_path.as_os_str().to_os_string();
                        os.push(format!(".{idx:03}"));
                        match fs::metadata(PathBuf::from(os)) {
                            Ok(meta) => {
                                sum = sum.saturating_add(meta.len());
                                count += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    (sum, count)
                } else {
                    let len = fs::metadata(&req.output_path).map_or(0, |m| m.len());
                    (len, usize::from(len > 0))
                };

                Ok(ReproCompressOutcome {
                    output_path: req.output_path,
                    item_count: prepared_items.len(),
                    total_output_bytes: total_bytes,
                    volume_count,
                    keyfile_fingerprint,
                    repro_summary,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                })
            })();

            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(ReproCompressOutcome {
                        output_path,
                        item_count,
                        total_output_bytes,
                        volume_count,
                        keyfile_fingerprint,
                        repro_summary,
                        elapsed_ms,
                    }) => {
                        let vol_note = if volume_count > 1 {
                            format!("，共 {volume_count} 分卷")
                        } else {
                            String::new()
                        };
                        let exif_note = if repro_summary.images_stripped_count > 0 {
                            format!(
                                "，已脱敏 {} 张图片（剥离 {}）",
                                repro_summary.images_stripped_count,
                                format_bytes(repro_summary.total_metadata_bytes_stripped)
                            )
                        } else if strip_metadata {
                            "，隐私脱敏已检查".to_string()
                        } else {
                            String::new()
                        };
                        let det_note = if deterministic { "，确定性打包" } else { "" };
                        let kf_note = keyfile_fingerprint
                            .as_deref()
                            .map(|fp| format!("，2FA 密钥指纹 {}…", &fp[..fp.len().min(12)]))
                            .unwrap_or_default();

                        app.set_status_text(
                            format!(
                                "压缩完成 → {}（{} 项，{}{vol_note}{exif_note}{det_note}{kf_note}，{} ms）",
                                output_path.display(),
                                item_count,
                                format_bytes(total_output_bytes),
                                elapsed_ms
                            )
                            .into(),
                        );

                        if output_path.exists() {
                            let _ = reveal_in_explorer(&output_path);
                        }
                    }
                    Err(SealBoxError::Cancelled) => {
                        app.set_status_text("已取消压缩任务".into());
                    }
                    Err(err) => {
                        app.set_status_text(format!("压缩失败：{err}").into());
                    }
                }
            });
        });

    if let Err(err) = spawn_res {
        finish_task_bar(app, state, task_id);
        app.set_status_text(format!("启动打包线程失败：{err}").into());
    }
}

fn start_inplace_update(
    app: &MainWindow,
    state: &SharedState,
    tab_id: u64,
    action_title: String,
    req: worker::UpdateRequest,
    cleanup_temp_after: Option<SecureTempDir>,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        if let Some(t) = cleanup_temp_after {
            spawn_background_temp_cleanup(t);
        }
        return;
    };

    invalidate_preview(app, state);
    invalidate_gallery(app, state);

    let (archive_path, preserve_dir, preserve_cp, password) = {
        let mut st = state.borrow_mut();
        // CRITICAL on Windows: release the tab's `SevenZipSession` handle BEFORE atomic in-place replace!
        if let Some(stack) = st.sessions.get_mut(&tab_id) {
            stack.current = None;
        }
        let tm = st.tabs.borrow();
        let Some(tab) = tm.tab(tab_id) else {
            if let Some(t) = cleanup_temp_after {
                spawn_background_temp_cleanup(t);
            }
            return;
        };
        (
            tab.archive_path.clone(),
            tab.view.current_dir().to_string(),
            tab.view.codepage(),
            tab.password.clone(),
        )
    };

    let (task_id, cancel) =
        set_task_running(app, state, action_title.clone(), archive_path.to_string_lossy());
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();

    worker::update_job(
        engine,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            if let Some(t) = cleanup_temp_after {
                spawn_background_temp_cleanup(t);
            }
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        app.set_status_text(
                            format!(
                                "{action_title}完成（新增 {} · 重命名 {} · 删除 {} · 保留 {}，{} ms）",
                                done.added, done.renamed, done.deleted, done.kept, done.elapsed_ms
                            )
                            .into(),
                        );
                        start_open_archive(
                            &app,
                            &state,
                            done.output_path,
                            password,
                            None,
                            Some(tab_id),
                            Some(preserve_dir),
                            Some(preserve_cp),
                            false,
                        );
                    }
                    Err(err) => {
                        app.set_status_text(format!("{action_title}失败：{err}").into());
                        // Reopen original archive session so browsing & preview keep working.
                        start_open_archive(
                            &app,
                            &state,
                            archive_path,
                            password,
                            None,
                            Some(tab_id),
                            Some(preserve_dir),
                            Some(preserve_cp),
                            false,
                        );
                    }
                }
            });
        },
    );
}

fn start_test_archive(
    app: &MainWindow,
    state: &SharedState,
    archive_path: PathBuf,
    password: Option<SecretPassword>,
    keyfile_path: Option<PathBuf>,
    from_vault_probe: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let vault = state.borrow().vault.clone();
    let name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_path.display().to_string());
    let (task_id, cancel) =
        set_task_running(app, state, format!("正在校验 {name}"), "零落盘全量完整性校验...");
    let req = worker::TestArchiveRequest {
        archive_path: archive_path.clone(),
        password,
        keyfile_path,
        threads: 0,
    };

    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();

    worker::test_archive_job(
        engine,
        vault,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let verified_name = done
                            .archive_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or(name);
                        let vault_note = if done.matched_from_vault {
                            " · 密码本自动试密解锁"
                        } else {
                            ""
                        };
                        app.set_status_text(
                            format!(
                                "校验通过：{verified_name} 全部数据完整无损（{} ms{vault_note}）",
                                done.elapsed_ms
                            )
                            .into(),
                        );
                    }
                    Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                        let msg = if from_vault_probe {
                            "密码本中未找到匹配密码，请手动输入密码或选择 2FA 密钥文件。"
                        } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                            "密码不正确，请输入正确密码重新校验。"
                        } else {
                            "校验加密归档需要输入密码。"
                        };
                        open_password_prompt(
                            &app,
                            &state,
                            name,
                            msg,
                            PendingPasswordAction::Test { archive_path },
                        );
                    }
                    Err(SealBoxError::Cancelled) => {
                        app.set_status_text("已取消完整性校验".into());
                    }
                    Err(err) => {
                        app.set_status_text(format!("校验发现损坏或错误：{err}").into());
                    }
                }
            });
        },
    );
}

// ============================================================================
// Password Prompt & Vault Workflows
// ============================================================================

fn open_password_prompt(
    app: &MainWindow,
    state: &SharedState,
    archive_title: String,
    error_message: &str,
    action: PendingPasswordAction,
) {
    if app.get_password_prompt_open() {
        state
            .borrow_mut()
            .pending_password_queue
            .push_back(QueuedPasswordPrompt {
                archive_title,
                error_message: error_message.to_string(),
                action,
            });
        return;
    }
    let vault_unlocked = state.borrow().vault.is_some();
    state.borrow_mut().pending_password_action = Some(action);
    app.set_password_prompt_archive_title(archive_title.into());
    app.set_password_prompt_password("".into());
    if error_message.is_empty() {
        app.set_password_prompt_keyfile_path("".into());
    }
    app.set_password_prompt_error_message(error_message.into());
    app.set_password_prompt_vault_available(vault_unlocked);
    app.set_password_prompt_open(true);
    if app.get_shell_task_mode() {
        resize_window_for_shell_task(app, true);
    }
}

fn maybe_show_next_password_prompt(app: &MainWindow, state: &SharedState) {
    if app.get_password_prompt_open() {
        return;
    }
    let next = state.borrow_mut().pending_password_queue.pop_front();
    if let Some(item) = next {
        open_password_prompt(
            app,
            state,
            item.archive_title,
            &item.error_message,
            item.action,
        );
    }
}

fn lock_vault_state(
    app: &MainWindow,
    state: &SharedState,
    vault_status: &str,
    main_status: Option<&str>,
) {
    {
        let mut guard = state.borrow_mut();
        guard.vault = None;
        guard.vault_master_secret = None;
        guard.pending_save_password = None;
    }
    app.set_vault_unlocked(false);
    app.set_vault_busy(false);
    app.set_vault_records(ModelRc::new(VecModel::<VaultRow>::default()));
    app.set_vault_master_password("".into());
    app.set_vault_new_password("".into());
    app.set_vault_change_master_open(false);
    app.set_vault_current_master_password("".into());
    app.set_vault_new_master_password("".into());
    app.set_vault_confirm_master_password("".into());
    app.set_password_prompt_vault_available(false);
    app.set_save_password_label("".into());
    app.set_save_password_banner_visible(false);
    app.set_vault_status_message(vault_status.into());
    if let Some(status) = main_status {
        app.set_status_text(status.into());
    }
}

fn trigger_vault_unlock(
    app: &MainWindow,
    vault_path: PathBuf,
    master_password: SecretPassword,
    remember_in_keyring: bool,
    silent_startup: bool,
) {
    if !silent_startup {
        app.set_vault_status_message("正在使用 Argon2id 派生主密钥并解锁...".into());
    }

    let req = worker::VaultUnlockRequest {
        vault_path: vault_path.clone(),
        master_password: master_password.clone(),
    };

    let weak = app.as_weak();
    worker::vault_unlock_job(req, move |result| {
        // Offload OS Credential Manager write/delete (`CredWriteW`/`CredDeleteW`) off the UI thread.
        if !silent_startup {
            if let Ok(ref unlocked) = result {
                let keyring_id = vault_keyring_id(&unlocked.vault_path);
                let keyring = WindowsCredentialKeyring::new();
                if remember_in_keyring {
                    let _ = keyring.store_master_key(&keyring_id, &master_password);
                } else {
                    let _ = keyring.delete_master_key(&keyring_id);
                }
            }
        }

        let _ = slint::invoke_from_event_loop(move || {
            let (Some(app), Some(state)) = (weak.upgrade(), upgrade_ui_state()) else {
                return;
            };

            let deferred_opens = {
                let mut st = state.borrow_mut();
                if silent_startup {
                    st.vault_unlocking_on_startup = false;
                }
                std::mem::take(&mut st.startup_deferred_password_opens)
            };

            match result {
                Ok(unlocked) => {
                    let count = unlocked.records.len();
                    let rows = format_vault_rows(&unlocked.records);

                    {
                        let mut st = state.borrow_mut();
                        st.vault = Some(unlocked.vault);
                        st.vault_master_secret = Some(master_password);
                        st.last_activity_at = Instant::now();
                    }

                    app.set_vault_unlocked(true);
                    app.set_vault_busy(false);
                    app.set_vault_records(rows);
                    app.set_password_prompt_vault_available(true);
                    app.set_vault_status_message(
                        format!(
                            "密码本已解锁（共 {count} 条加密记录{}）",
                            if silent_startup {
                                " · 系统凭据库自动免密解锁"
                            } else {
                                ""
                            }
                        )
                        .into(),
                    );
                    if silent_startup {
                        app.set_status_text(
                            format!("密码本已自动解锁（{count} 条密码可用于智能试密）").into(),
                        );
                    }

                    // Retry any startup CLI encrypted archives that waited for vault auto-unlock!
                    for pending_path in deferred_opens {
                        start_open_archive(
                            &app,
                            &state,
                            pending_path,
                            None,
                            None,
                            None,
                            None,
                            None,
                            false,
                        );
                    }
                    if silent_startup {
                        resume_pending_shell_task_if_ready(&app, &state);
                    }
                }
                Err(err) => {
                    if silent_startup {
                        // Silent auto-unlock failed (e.g. master password rotated): stay locked cleanly.
                        for pending_path in deferred_opens {
                            let title = pending_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| pending_path.display().to_string());
                            open_password_prompt(
                                &app,
                                &state,
                                title,
                                "",
                                PendingPasswordAction::OpenArchive {
                                    path: pending_path,
                                    replace_tab_id: None,
                                    preserve_dir: None,
                                    preserve_codepage: None,
                                },
                            );
                        }
                        resume_pending_shell_task_if_ready(&app, &state);
                    } else {
                        app.set_vault_status_message(format!("解锁失败：{err}").into());
                    }
                }
            }
        });
    });
}

// ============================================================================
// Quick Look Preview & Gallery Thumbnail Async Loader
// ============================================================================

fn open_preview_for_entry(
    app: &MainWindow,
    state: &SharedState,
    entry: ArchiveEntry,
    force_hex: bool,
) {
    if entry.is_dir {
        app.set_status_text(format!("目录条目：{}", entry.path).into());
        return;
    }
    if entry.is_symlink {
        app.set_status_text(
            format!("安全拦截：已禁止预览符号链接条目 {}", entry.path).into(),
        );
        return;
    }

    let (tab_id, session, codepage, image_indices, display_path) = {
        let st = state.borrow();
        let tm = st.tabs.borrow();
        let Some(tab) = tm.active_tab() else {
            return;
        };
        let Some(session) = st.active_session(tab.tab_id) else {
            app.set_status_text("归档会话正在更新，请稍后预览".into());
            return;
        };
        let display_path = tab.view.display_path_for_entry(&entry);
        (
            tab.tab_id,
            session,
            tab.view.codepage(),
            tab.view.image_entry_indices(),
            display_path,
        )
    };

    let current_image_pos = image_indices.iter().position(|&idx| idx == entry.index);
    let can_prev = current_image_pos.is_some_and(|pos| pos > 0);
    let can_next = current_image_pos.is_some_and(|pos| pos + 1 < image_indices.len());
    let index_text = current_image_pos
        .map(|pos| format!("{} / {}", pos + 1, image_indices.len()))
        .unwrap_or_default();

    let (generation, cached_hit) = {
        let mut st = state.borrow_mut();
        if let Some(prev) = st.preview.cancel.take() {
            prev.cancel();
        }
        st.preview.generation = st.preview.generation.wrapping_add(1);
        let gen_id = st.preview.generation;
        st.preview.tab_id = Some(tab_id);
        st.preview.entry = Some(entry.clone());
        st.preview.force_hex = force_hex;
        st.preview.image_indices = image_indices;
        st.preview.current_image_pos = current_image_pos;
        st.preview.zoom_percent = 100;

        // Avoid transient full-frame RGBA clone: build Slint Image directly from cached borrow.
        let hit = if !force_hex && is_supported_image_ext(&entry.path) {
            st.image_cache
                .borrow_mut()
                .get((tab_id, entry.index, false))
                .and_then(|frame| {
                    frame.to_slint_image().map(|img| {
                        (
                            img,
                            format!(
                                "{} × {} · {}",
                                frame.original_width, frame.original_height, frame.format_name
                            ),
                        )
                    })
                })
        } else {
            None
        };
        (gen_id, hit)
    };

    app.set_preview_open(true);
    app.set_preview_title(display_path.clone().into());
    app.set_preview_zoom_percent(100);
    app.set_preview_can_prev(can_prev);
    app.set_preview_can_next(can_next);
    app.set_preview_image_index_text(index_text.into());
    app.set_preview_error_text("".into());
    app.set_preview_truncated(false);

    // Fast path: full decoded image already resident in ByteCappedImageCache!
    if let Some((img, dims)) = cached_hit {
        app.set_preview_image(img);
        app.set_preview_image_dims(dims.into());
        app.set_preview_mode("image".into());
        return;
    }

    app.set_preview_mode("loading".into());
    let cancel = CancelToken::new();
    state.borrow_mut().preview.cancel = Some(cancel.clone());

    let req = worker::PreviewEntryRequest {
        entry,
        codepage,
        force_hex,
        limits: PreviewLimits::default(),
        thumbnail_max_size: None,
    };

    let weak = app.as_weak();
    worker::preview_entry_job(session, req, cancel, move |result| {
        let _ = slint::invoke_from_event_loop(move || {
            let (Some(app), Some(state)) = (weak.upgrade(), upgrade_ui_state()) else {
                return;
            };
            {
                let st = state.borrow();
                if st.preview.generation != generation
                    || !app.get_preview_open()
                    || st.tabs.borrow().tab(tab_id).is_none()
                {
                    return;
                }
            }

            match result {
                Ok(preview_res) => {
                    let title = if display_path.is_empty() {
                        preview_res.entry_path
                    } else {
                        display_path
                    };
                    app.set_preview_title(title.into());
                    match preview_res.content {
                        PreviewContent::Image(decoded) => {
                            let frame = CachedRgbaFrame::from_decoded(decoded);
                            let dims = format!(
                                "{} × {} · {}",
                                frame.original_width, frame.original_height, frame.format_name
                            );
                            let slint_img = {
                                let st = state.borrow();
                                let mut cache = st.image_cache.borrow_mut();
                                let (ins_res, _evicted) =
                                    cache.insert_with_evictions((tab_id, preview_res.entry_index, false), frame);
                                match ins_res {
                                    Ok(cached) => cached.to_slint_image(),
                                    Err(uncached) => uncached.to_slint_image(),
                                }
                            };
                            if let Some(img) = slint_img {
                                app.set_preview_image(img);
                                app.set_preview_image_dims(dims.into());
                                app.set_preview_mode("image".into());
                            } else {
                                app.set_preview_error_text("图片像素缓冲区转换失败".into());
                                app.set_preview_mode("error".into());
                            }
                        }
                        PreviewContent::Text(text) => {
                            app.set_preview_text_content(text.content.into());
                            app.set_preview_encoding_label(
                                format!("{} · {} 行", text.encoding_used, text.line_count).into(),
                            );
                            app.set_preview_truncated(text.truncated);
                            app.set_preview_mode("text".into());
                        }
                        PreviewContent::Hex(hex) => {
                            app.set_preview_text_content(format_hex_dump(&hex).into());
                            app.set_preview_encoding_label(
                                format!("Hex · {}", format_bytes(hex.total_bytes_previewed as u64))
                                    .into(),
                            );
                            app.set_preview_truncated(hex.truncated);
                            app.set_preview_mode("hex".into());
                        }
                        PreviewContent::ExternalOnly { extension, size } => {
                            let ext_label = if extension.is_empty() {
                                "二进制文件".to_string()
                            } else {
                                format!(".{extension}")
                            };
                            app.set_preview_encoding_label(
                                format!("{ext_label} · {}", format_bytes(size)).into(),
                            );
                            app.set_preview_mode("external".into());
                        }
                    }
                }
                Err(SealBoxError::Cancelled) => {}
                Err(err) => {
                    app.set_preview_error_text(err.to_string().into());
                    app.set_preview_mode("error".into());
                }
            }
        });
    });
}

fn load_gallery_for_active_tab(app: &MainWindow, state: &SharedState) {
    let setup = {
        let mut st = state.borrow_mut();
        if let Some(prev) = st.gallery.cancel.take() {
            prev.cancel();
        }
        st.gallery.generation = st.gallery.generation.wrapping_add(1);
        let gen_id = st.gallery.generation;

        let active_data = {
            let tm = st.tabs.borrow();
            tm.active_tab().map(|tab| {
                let img_indices = tab.view.image_entry_indices();
                let selected_set: HashSet<u32> =
                    tab.view.selected_indices_vec().into_iter().collect();
                let mut items = Vec::with_capacity(img_indices.len());
                for idx in img_indices {
                    if let Some(entry) = tab.view.entry_by_index(idx) {
                        let remapped = tab.view.display_path_for_entry(entry);
                        let name = remapped
                            .rsplit('/')
                            .next()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&remapped)
                            .to_string();
                        items.push(GalleryItemMeta {
                            entry_index: entry.index,
                            name,
                            size_text: format_bytes(entry.size),
                            size_bytes: entry.size,
                            selected: selected_set.contains(&entry.index),
                        });
                    }
                }
                (tab.tab_id, items)
            })
        };

        if let Some((tab_id, items)) = active_data {
            let count = items.len();
            let session = st.active_session(tab_id);
            let cancel = CancelToken::new();
            let queue = session.as_ref().map(|_| new_gallery_queue());
            st.gallery.tab_id = Some(tab_id);
            st.gallery.selected_entry_index = items.first().map(|i| i.entry_index);
            st.gallery.cancel = Some(cancel.clone());
            st.gallery_model
                .reset_items(tab_id, gen_id, items, queue.clone());
            Some((tab_id, session, count, queue, gen_id, cancel))
        } else {
            st.gallery.tab_id = None;
            st.gallery.selected_entry_index = None;
            st.gallery_model.clear_all(gen_id);
            None
        }
    };

    let Some((tab_id, session, count, queue, generation, cancel)) = setup else {
        app.set_gallery_item_count(0);
        app.set_gallery_count_text("".into());
        return;
    };

    app.set_gallery_item_count(count as i32);
    app.set_gallery_count_text(format!("画廊 · {count} 张图片").into());

    let (Some(session), Some(queue)) = (session, queue) else {
        return;
    };
    if count == 0 {
        return;
    }

    // Spawn a single demand-driven viewport decoder worker that sleeps on `Condvar` until
    // `LazyGalleryGridModel::row_data` requests visible uncached cards—zero O(N) eager decoding.
    let weak = app.as_weak();
    let _ = std::thread::Builder::new()
        .name("sealbox-gallery-thumbs".into())
        .spawn(move || {
            let limits = PreviewLimits::default();
            loop {
                if cancel.is_cancelled() {
                    break;
                }
                let next_entry = {
                    let (lock, cv) = &*queue;
                    let Ok(mut guard) = lock.lock() else {
                        break;
                    };
                    while guard.pending.is_empty() && !guard.closed && !cancel.is_cancelled() {
                        match cv.wait(guard) {
                            Ok(g) => guard = g,
                            Err(_) => return,
                        }
                    }
                    if guard.closed || cancel.is_cancelled() {
                        break;
                    }
                    guard.pending.pop_front()
                };
                let Some(entry_index) = next_entry else {
                    continue;
                };
                if cancel.is_cancelled() {
                    break;
                }

                let decoded_frame = session
                    .extract_entry_to_mem(entry_index, limits.max_image_compressed_bytes, &cancel)
                    .ok()
                    .and_then(|bytes| {
                        if cancel.is_cancelled() {
                            return None;
                        }
                        decode_thumbnail_from_bytes(
                            &bytes,
                            GALLERY_THUMB_MAX_DIM,
                            GALLERY_THUMB_MAX_DIM,
                            &limits,
                        )
                        .ok()
                        .map(CachedRgbaFrame::from_decoded)
                    });

                if cancel.is_cancelled() {
                    break;
                }

                let weak_ui = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let (Some(_app), Some(state)) = (weak_ui.upgrade(), upgrade_ui_state()) else {
                        return;
                    };
                    let (gallery_model, evicted_entries) = {
                        let st = state.borrow();
                        // CRITICAL: Check BOTH generation AND live tab existence so closed/switched
                        // tabs can NEVER resurrect RGBA frames into `ByteCappedImageCache`!
                        if st.gallery.generation != generation
                            || st.gallery.tab_id != Some(tab_id)
                            || st.tabs.borrow().tab(tab_id).is_none()
                        {
                            return;
                        }
                        let mut evicted_entries = Vec::new();
                        if let Some(frame) = decoded_frame {
                            let mut cache = st.image_cache.borrow_mut();
                            let (_, evicted) =
                                cache.insert_with_evictions((tab_id, entry_index, true), frame);
                            for (ev_tid, ev_idx, ev_is_thumb) in evicted {
                                if ev_tid == tab_id && ev_is_thumb && ev_idx != entry_index {
                                    evicted_entries.push(ev_idx);
                                }
                            }
                        }
                        (Rc::clone(&st.gallery_model), evicted_entries)
                    };
                    gallery_model.notify_entry_updated(entry_index);
                    for ev_idx in evicted_entries {
                        gallery_model.notify_entry_updated(ev_idx);
                    }
                });
            }
        });
}

// ============================================================================
// OS Drag-and-Drop Batch Processor & Window Sizing
// ============================================================================

fn resize_window_for_mode(app: &MainWindow, mini_mode: bool) {
    let (min_size, target_size) = if mini_mode {
        (
            LogicalSize::new(320.0_f64, 280.0_f64),
            LogicalSize::new(400.0_f64, 340.0_f64),
        )
    } else {
        (
            LogicalSize::new(840.0_f64, 540.0_f64),
            LogicalSize::new(1180.0_f64, 740.0_f64),
        )
    };
    app.window().with_winit_window(|winit_win| {
        // Lower/update `min_inner_size` BEFORE requesting inner size so Windows
        // `WM_GETMINMAXINFO` never clamps shrinking into Mini Mode at 840x540!
        winit_win.set_min_inner_size(Some(min_size));
        let _ = winit_win.request_inner_size(target_size);
    });
    // Re-assert on the next event-loop tick after Slint syncs `Window` layout properties.
    let weak = app.as_weak();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            if app.get_mini_drop_mode() == mini_mode && !app.get_shell_task_mode() {
                app.window().with_winit_window(|winit_win| {
                    winit_win.set_min_inner_size(Some(min_size));
                    let _ = winit_win.request_inner_size(target_size);
                });
            }
        }
    });
}

fn resize_window_for_shell_task(app: &MainWindow, expanded_for_prompt: bool) {
    let (min_size, target_size) = if expanded_for_prompt {
        (
            LogicalSize::new(440.0_f64, 360.0_f64),
            LogicalSize::new(520.0_f64, 380.0_f64),
        )
    } else {
        (
            LogicalSize::new(420.0_f64, 190.0_f64),
            LogicalSize::new(480.0_f64, 220.0_f64),
        )
    };
    app.window().with_winit_window(|winit_win| {
        winit_win.set_min_inner_size(Some(min_size));
        let _ = winit_win.request_inner_size(target_size);
    });
    let weak = app.as_weak();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            if app.get_shell_task_mode()
                && app.get_password_prompt_open() == expanded_for_prompt
            {
                app.window().with_winit_window(|winit_win| {
                    winit_win.set_min_inner_size(Some(min_size));
                    let _ = winit_win.request_inner_size(target_size);
                });
            }
        }
    });
}

fn open_extract_dialog_for_active_tab(app: &MainWindow, state: &SharedState) {
    let info = {
        let guard = state.borrow();
        let tm = guard.tabs.borrow();
        tm.active_tab().map(|tab| {
            let base_dir = tab
                .nested_stack
                .first()
                .map(|l| &l.parent_archive_path)
                .unwrap_or(&tab.archive_path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            (
                tab.full_title(),
                base_dir,
                tab.view.has_selection(),
                guard.settings.smart_extract_default,
                guard.settings.strip_single_redundant_dir,
                guard.settings.conflict_mode,
                guard.settings.open_folder_after_extract,
            )
        })
    };
    let Some((title, base_dir, has_sel, smart, strip, conflict, open_after)) = info else {
        app.set_status_text("请先打开一个归档文件".into());
        return;
    };
    app.set_extract_archive_title(title.into());
    app.set_extract_output_dir(base_dir.to_string_lossy().into_owned().into());
    app.set_extract_smart(smart);
    app.set_extract_strip_redundant_dir(strip);
    app.set_extract_conflict_policy_idx(conflict_mode_to_idx(conflict));
    app.set_extract_preserve_paths(true);
    app.set_extract_open_folder_after(open_after);
    app.set_extract_selected_only(has_sel);
    app.set_extract_dialog_open(true);
}

// ============================================================================
// Windows Shell Integration (Headless CLI, UI Status Sync & Compact Task Mode)
// ============================================================================

#[cfg(windows)]
fn attach_parent_console_if_available() {
    // SAFETY: Attaching to the parent process's console (when invoked from cmd/PowerShell)
    // is safe and returns 0 harmlessly when launched without an attached console.
    unsafe {
        let _ = windows_sys::Win32::System::Console::AttachConsole(
            windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_available() {}

fn format_config_mode_cli(mode: ConfigStorageMode) -> &'static str {
    match mode {
        ConfigStorageMode::EnvOverride => "env-override (SEALBOX_CONFIG_DIR)",
        ConfigStorageMode::Portable => "portable (<exe_dir>/data)",
        ConfigStorageMode::DebugIsolated => "debug-isolated (SealBox-Dev)",
        ConfigStorageMode::Standard => "standard",
    }
}

fn format_config_mode_ui(mode: ConfigStorageMode) -> &'static str {
    match mode {
        ConfigStorageMode::EnvOverride => "环境变量覆盖 (SEALBOX_CONFIG_DIR)",
        ConfigStorageMode::Portable => "便携模式 (Portable)",
        ConfigStorageMode::DebugIsolated => "开发隔离模式 (SealBox-Dev)",
        ConfigStorageMode::Standard => "标准用户目录 (Standard)",
    }
}

fn print_shell_status_human(status: &ShellRegistrationStatus) {
    let cfg_mode = format_config_mode_cli(active_config_mode());
    let cfg_dir = default_config_dir();
    println!("SealBox Shell Integration Status");
    println!("  CurrentExe:     {} ({})", status.current_exe, status.current_flavor);
    println!("  ConfigMode:     {} [{}]", cfg_mode, cfg_dir.display());
    println!("  Registered:     {}", if status.registered { "yes" } else { "no" });
    match status.target_exe.as_deref() {
        Some(exe) => println!(
            "  TargetExe:      {} ({})",
            exe,
            if status.target_exe_exists {
                "exists"
            } else {
                "MISSING"
            }
        ),
        None => println!("  TargetExe:      <none>"),
    }
    println!(
        "  BuildFlavor:    {}",
        status.build_flavor.as_deref().unwrap_or("<none>")
    );
    println!(
        "  MenuStyle:      {}",
        status.menu_style.as_deref().unwrap_or("<none>")
    );
    match status.shell_dll_path.as_deref() {
        Some(dll) => println!(
            "  ShellDllPath:   {} ({})",
            dll,
            if status.shell_dll_exists {
                "exists"
            } else {
                "MISSING"
            }
        ),
        None => println!("  ShellDllPath:   <none>"),
    }
    println!(
        "  Associations:   {}",
        if status.associations_registered {
            "registered"
        } else {
            "not registered"
        }
    );
    println!(
        "  Thumbnails:     {}",
        if status.thumbnails_registered {
            "registered"
        } else {
            "not registered"
        }
    );
    match status.thumb_dll_path.as_deref() {
        Some(dll) => println!(
            "  ThumbDllPath:   {} ({})",
            dll,
            if status.thumb_dll_exists {
                "exists"
            } else {
                "MISSING"
            }
        ),
        None => println!("  ThumbDllPath:   <none>"),
    }
    println!(
        "  HKLM Conflict:  {}",
        if status.hklm_conflict_detected {
            "YES (machine-wide CLSID may shadow per-user HKCU registration)"
        } else {
            "none"
        }
    );
}

fn execute_headless_shell_command(cmd: ShellCommand) -> i32 {
    match cmd {
        ShellCommand::ShowHelp => {
            print!("{}", shell_help_text());
            0
        }
        ShellCommand::ShellStatus { json } => {
            let status = query_shell_status();
            if json {
                match serde_json::to_string_pretty(&status) {
                    Ok(out) => {
                        println!("{out}");
                        0
                    }
                    Err(err) => {
                        eprintln!("Failed to serialize shell status as JSON: {err}");
                        1
                    }
                }
            } else {
                print_shell_status_human(&status);
                0
            }
        }
        ShellCommand::RegisterShell {
            force_debug,
            menu_style,
            register_associations,
            register_thumbnails,
        } => {
            let resolved_style = match menu_style.as_deref() {
                Some(raw) => match MenuStyle::parse(raw) {
                    Some(style) => style,
                    None => {
                        eprintln!(
                            "Invalid --menu-style '{raw}': expected 'cascaded' or 'flat'"
                        );
                        return 1;
                    }
                },
                None => MenuStyle::Cascaded,
            };
            let opts = RegisterShellOptions {
                force_debug,
                menu_style: resolved_style,
                register_associations,
                register_thumbnails,
            };
            match register_shell(&opts) {
                Ok(status) => {
                    println!(
                        "Registered SealBox Windows Shell integration (flavor={}, menu_style={}, associations={}, thumbnails={}).",
                        status.build_flavor.as_deref().unwrap_or(&status.current_flavor),
                        status.menu_style.as_deref().unwrap_or(resolved_style.as_str()),
                        status.associations_registered,
                        status.thumbnails_registered
                    );
                    if let Some(exe) = status.target_exe.as_deref() {
                        println!("  TargetExe:    {exe}");
                    }
                    if let Some(dll) = status.shell_dll_path.as_deref() {
                        println!("  ShellDllPath: {dll}");
                    }
                    if status.thumbnails_registered {
                        if let Some(thumb_dll) = status.thumb_dll_path.as_deref() {
                            println!("  ThumbDllPath: {thumb_dll}");
                        }
                    }
                    if status.hklm_conflict_detected {
                        eprintln!(
                            "WARNING: HKLM CLSID registration detected; machine-wide registration may override per-user HKCU settings."
                        );
                    }
                    0
                }
                Err(err) => {
                    eprintln!("Failed to register shell integration: {err}");
                    1
                }
            }
        }
        ShellCommand::UnregisterShell {
            unregister_associations,
            unregister_thumbnails,
        } => {
            let shell_res = unregister_shell(unregister_associations);
            let thumb_res = if unregister_thumbnails {
                unregister_thumbnail_provider()
            } else {
                Ok(())
            };
            match (shell_res, thumb_res) {
                (Ok(()), Ok(())) => {
                    println!(
                        "Unregistered SealBox Windows Shell integration (associations_removed={}, thumbnails_removed={}).",
                        unregister_associations, unregister_thumbnails
                    );
                    0
                }
                (Err(err), _) => {
                    eprintln!("Failed to unregister shell integration: {err}");
                    1
                }
                (Ok(()), Err(err)) => {
                    eprintln!("Failed to unregister archive thumbnail provider: {err}");
                    1
                }
            }
        }
        ShellCommand::RegisterAssociations { force_debug } => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("Failed to locate current executable: {err}");
                    return 1;
                }
            };
            match register_file_associations(&exe, force_debug) {
                Ok(count) => {
                    println!(
                        "Registered {count} archive file associations under HKCU for '{}'.",
                        exe.display()
                    );
                    0
                }
                Err(err) => {
                    eprintln!("Failed to register archive file associations: {err}");
                    1
                }
            }
        }
        ShellCommand::UnregisterAssociations => match unregister_file_associations() {
            Ok(()) => {
                println!("Unregistered SealBox archive file associations under HKCU.");
                0
            }
            Err(err) => {
                eprintln!("Failed to unregister archive file associations: {err}");
                1
            }
        },
        ShellCommand::RegisterThumbnails { force_debug } => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("Failed to locate current executable: {err}");
                    return 1;
                }
            };
            match register_thumbnail_provider(&exe, force_debug) {
                Ok(count) => {
                    println!(
                        "Registered {count} archive thumbnail extensions under HKCU for '{}'.",
                        exe.display()
                    );
                    let status = query_shell_status();
                    if !status.registered || !status.target_exe_exists {
                        println!(
                            "  Note: Shell TargetExe is not registered yet; sealbox_thumb.dll will fall back to Stored-ZIP until --shell-register is run or 7z.dll is placed alongside sealbox_thumb.dll."
                        );
                    }
                    0
                }
                Err(err) => {
                    eprintln!("Failed to register archive thumbnail provider: {err}");
                    1
                }
            }
        }
        ShellCommand::UnregisterThumbnails => match unregister_thumbnail_provider() {
            Ok(()) => {
                println!("Unregistered SealBox archive thumbnail provider under HKCU.");
                0
            }
            Err(err) => {
                eprintln!("Failed to unregister archive thumbnail provider: {err}");
                1
            }
        },
        ShellCommand::LaunchUi { .. } => 0,
    }
}

fn apply_shell_status_to_ui(app: &MainWindow, status: &ShellRegistrationStatus) {
    app.set_shell_current_exe(status.current_exe.clone().into());
    app.set_shell_current_flavor(status.current_flavor.clone().into());
    app.set_shell_config_mode(format_config_mode_ui(active_config_mode()).into());
    app.set_shell_registered(status.registered);
    app.set_shell_registered_exe(status.target_exe.clone().unwrap_or_default().into());
    app.set_shell_registered_flavor(status.build_flavor.clone().unwrap_or_default().into());
    app.set_shell_registered_exe_exists(status.target_exe_exists);
    app.set_shell_dll_path(status.shell_dll_path.clone().unwrap_or_default().into());
    app.set_shell_dll_exists(status.shell_dll_exists);
    app.set_shell_associations_registered(status.associations_registered);
    app.set_shell_thumbnails_registered(status.thumbnails_registered);
    app.set_shell_thumb_dll_path(status.thumb_dll_path.clone().unwrap_or_default().into());
    app.set_shell_thumb_dll_exists(status.thumb_dll_exists);
    app.set_shell_hklm_conflict(status.hklm_conflict_detected);
    if let Some(style_str) = status.menu_style.as_deref() {
        let idx = match MenuStyle::parse(style_str) {
            Some(MenuStyle::Flat) => 1,
            _ => 0,
        };
        app.set_shell_menu_style_idx(idx);
    }
    app.set_shell_is_debug_build(cfg!(debug_assertions));
}

fn sync_shell_status_to_ui(app: &MainWindow) -> ShellRegistrationStatus {
    let status = query_shell_status();
    apply_shell_status_to_ui(app, &status);
    status
}

fn schedule_shell_task_auto_close(app: &MainWindow) {
    let weak = app.as_weak();
    slint::Timer::single_shot(Duration::from_millis(400), move || {
        if let Some(app) = weak.upgrade() {
            if app.get_shell_task_mode()
                && app.get_shell_task_done()
                && app.get_shell_task_error().is_empty()
                && !app.get_password_prompt_open()
            {
                let _ = app.hide();
            }
        }
    });
}

fn start_shell_task_batch(
    app: &MainWindow,
    state: &SharedState,
    kind: ShellTaskKind,
    paths: Vec<PathBuf>,
    output_dir: Option<PathBuf>,
    compact_mode: bool,
) {
    if compact_mode {
        app.set_mini_drop_mode(false);
        app.set_shell_task_mode(true);
        app.set_shell_task_done(false);
        app.set_shell_task_error("".into());
        app.set_window_title(format!("{} — SealBox", kind.label()).into());
        resize_window_for_shell_task(app, false);
    }

    if state.borrow().require_engine(app).is_none() {
        if compact_mode {
            let msg = state
                .borrow()
                .engine_error
                .clone()
                .unwrap_or_else(|| "未找到原生 7z 动态库 (7z.dll / 7z.so)".to_string());
            app.set_task_active(false);
            app.set_task_title(kind.label().into());
            app.set_task_detail("".into());
            app.set_shell_task_error(format!("7-Zip 引擎不可用：{msg}").into());
            app.set_shell_task_done(true);
        }
        return;
    }

    if paths.is_empty() {
        if compact_mode {
            app.set_task_active(false);
            app.set_task_title(kind.label().into());
            app.set_shell_task_error("未收到任何输入文件或目录。".into());
            app.set_shell_task_done(true);
        }
        return;
    }

    if matches!(
        kind,
        ShellTaskKind::QuickCompress7z | ShellTaskKind::QuickCompressZip
    ) {
        launch_shell_quick_compress(app, state, kind, paths, output_dir, compact_mode);
        return;
    }

    let total_items = paths.len();
    let waiting_for_vault = kind.needs_vault() && state.borrow().vault_unlocking_on_startup;
    {
        let mut st = state.borrow_mut();
        st.active_shell_task = Some(ShellTaskBatch {
            kind,
            compact_mode,
            output_dir_override: output_dir,
            remaining_paths: VecDeque::from(paths),
            total_items,
            completed_ok: 0,
            failed_items: Vec::new(),
            last_output_dir: None,
            last_summary_detail: String::new(),
            cancelled: false,
            started_at: Instant::now(),
        });
        st.shell_task_waiting_for_vault = waiting_for_vault;
    }

    if waiting_for_vault {
        app.set_task_active(true);
        app.set_task_title(format!("{}（准备密码本）", kind.label()).into());
        app.set_task_detail("正在通过系统凭据库自动解锁密码本...".into());
        app.set_task_progress(0.0);
        return;
    }

    advance_shell_task_batch(app, state);
}

fn resume_pending_shell_task_if_ready(app: &MainWindow, state: &SharedState) {
    let should_resume = {
        let mut st = state.borrow_mut();
        if st.shell_task_waiting_for_vault && !st.vault_unlocking_on_startup {
            st.shell_task_waiting_for_vault = false;
            st.active_shell_task.is_some()
        } else {
            false
        }
    };
    if should_resume {
        advance_shell_task_batch(app, state);
    }
}

fn advance_shell_task_batch(app: &MainWindow, state: &SharedState) {
    let next_step = {
        let mut st = state.borrow_mut();
        let Some(batch) = st.active_shell_task.as_mut() else {
            return;
        };
        if batch.cancelled || batch.remaining_paths.is_empty() {
            Err(st.active_shell_task.take().expect("batch present"))
        } else {
            let path = batch.remaining_paths.pop_front().expect("non-empty queue");
            let ordinal = batch.total_items - batch.remaining_paths.len();
            let kind = batch.kind;
            let total = batch.total_items;
            let output_dir_override = batch.output_dir_override.clone();
            let strip_dir = st.settings.strip_single_redundant_dir;
            let conflict_mode = st.settings.conflict_mode;
            Ok((
                kind,
                path,
                ordinal,
                total,
                output_dir_override,
                strip_dir,
                conflict_mode,
            ))
        }
    };

    match next_step {
        Err(finished_batch) => {
            finalize_shell_task_batch(app, state, finished_batch);
        }
        Ok((kind, archive_path, ordinal, total, output_dir_override, strip_dir, conflict_mode)) => {
            match kind {
                ShellTaskKind::SmartExtract
                | ShellTaskKind::ExtractHere
                | ShellTaskKind::ExtractToFolder => {
                    let base_dir = output_dir_override.unwrap_or_else(|| {
                        archive_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| PathBuf::from("."))
                    });
                    let output_dir = match kind {
                        ShellTaskKind::ExtractToFolder => {
                            base_dir.join(derive_extract_folder_name(&archive_path))
                        }
                        _ => base_dir,
                    };
                let is_smart = matches!(kind, ShellTaskKind::SmartExtract);
                let req = worker::ExtractRequest {
                    archive_path,
                    output_dir,
                    password: None,
                    keyfile_path: None,
                    selected_indices: Vec::new(),
                    smart_extract: is_smart,
                    strip_single_redundant_dir: is_smart && strip_dir,
                    conflict_policy: ConflictPolicy::from(conflict_mode),
                    preserve_paths: true,
                    threads: 0,
                    max_total_uncompressed_bytes: None,
                };
                launch_shell_extract_item(app, state, kind, req, ordinal, total, false);
            }
                ShellTaskKind::TestArchive => {
                    launch_shell_test_item(
                        app,
                        state,
                        archive_path,
                        None,
                        None,
                        ordinal,
                        total,
                        false,
                    );
                }
                ShellTaskKind::QuickCompress7z | ShellTaskKind::QuickCompressZip => {}
            }
        }
    }
}

fn launch_shell_extract_item(
    app: &MainWindow,
    state: &SharedState,
    kind: ShellTaskKind,
    req: worker::ExtractRequest,
    ordinal: usize,
    total: usize,
    from_vault_probe: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        if let Some(mut batch) = state.borrow_mut().active_shell_task.take() {
            batch
                .failed_items
                .push("7-Zip 原生引擎不可用".to_string());
            finalize_shell_task_batch(app, state, batch);
        }
        return;
    };
    let vault = state.borrow().vault.clone();
    let archive_name = req
        .archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| req.archive_path.display().to_string());
    let title = if total > 1 {
        format!("[{ordinal}/{total}] {} {archive_name}", kind.label())
    } else {
        format!("{} {archive_name}", kind.label())
    };
    let (task_id, cancel) =
        set_task_running(app, state, title, req.output_dir.to_string_lossy());
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();
    let req_for_retry = req.clone();

    worker::extract_job(
        engine,
        vault,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let mode_hint = match &done.smart_mode {
                            Some(SmartExtractMode::ExtractFlat) => " · 单顶层直出",
                            Some(SmartExtractMode::CreateArchiveSubdir(_)) => " · 自动建同名目录",
                            Some(SmartExtractMode::ExtractAndStripTopDir { .. }) => {
                                " · 已剥离冗余顶目录"
                            }
                            None => "",
                        };
                        let vault_note = if done.matched_from_vault {
                            " · 密码本自动试密解锁"
                        } else {
                            ""
                        };
                        let summary = format!(
                            "已解压至 {}（{}，{} ms{mode_hint}{vault_note}）",
                            done.effective_output_dir.display(),
                            format_bytes(done.extracted_bytes),
                            done.elapsed_ms
                        );
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.completed_ok += 1;
                            batch.last_output_dir = Some(done.effective_output_dir);
                            batch.last_summary_detail = summary;
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                    Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                        let cancelled = state
                            .borrow()
                            .active_shell_task
                            .as_ref()
                            .is_some_and(|b| b.cancelled);
                        if cancelled {
                            advance_shell_task_batch(&app, &state);
                            return;
                        }
                        let err_msg = if from_vault_probe {
                            "密码本中未找到匹配密码，请手动输入解压密码或选择 2FA 密钥文件。"
                        } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                            "解压密码不正确，请重新输入。"
                        } else {
                            "该归档包含加密条目，请输入密码后继续解压。"
                        };
                        if app.get_shell_task_mode() {
                            app.set_task_title(format!("等待密码：{archive_name}").into());
                            app.set_task_detail("请输入归档密码或使用密码本试密。".into());
                        }
                        open_password_prompt(
                            &app,
                            &state,
                            archive_name,
                            err_msg,
                            PendingPasswordAction::ShellExtractItem {
                                kind,
                                req: Box::new(req_for_retry),
                                ordinal,
                                total,
                            },
                        );
                    }
                    Err(SealBoxError::Cancelled) => {
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.cancelled = true;
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                    Err(err) => {
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.failed_items.push(format!("{archive_name}: {err}"));
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                }
            });
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn launch_shell_test_item(
    app: &MainWindow,
    state: &SharedState,
    archive_path: PathBuf,
    password: Option<SecretPassword>,
    keyfile_path: Option<PathBuf>,
    ordinal: usize,
    total: usize,
    from_vault_probe: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        if let Some(mut batch) = state.borrow_mut().active_shell_task.take() {
            batch
                .failed_items
                .push("7-Zip 原生引擎不可用".to_string());
            finalize_shell_task_batch(app, state, batch);
        }
        return;
    };
    let vault = state.borrow().vault.clone();
    let archive_name = archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive_path.display().to_string());
    let title = if total > 1 {
        format!("[{ordinal}/{total}] 校验归档 {archive_name}")
    } else {
        format!("正在校验 {archive_name}")
    };
    let (task_id, cancel) =
        set_task_running(app, state, title, "零落盘全量完整性校验...");
    let req = worker::TestArchiveRequest {
        archive_path: archive_path.clone(),
        password,
        keyfile_path,
        threads: 0,
    };
    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();

    worker::test_archive_job(
        engine,
        vault,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let vault_note = if done.matched_from_vault {
                            " · 密码本自动试密解锁"
                        } else {
                            ""
                        };
                        let summary = format!(
                            "校验通过：{archive_name} 全部数据完整无损（{} ms{vault_note}）",
                            done.elapsed_ms
                        );
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.completed_ok += 1;
                            batch.last_summary_detail = summary;
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                    Err(SealBoxError::PasswordRequired | SealBoxError::InvalidPassword) => {
                        let cancelled = state
                            .borrow()
                            .active_shell_task
                            .as_ref()
                            .is_some_and(|b| b.cancelled);
                        if cancelled {
                            advance_shell_task_batch(&app, &state);
                            return;
                        }
                        let msg = if from_vault_probe {
                            "密码本中未找到匹配密码，请手动输入密码或选择 2FA 密钥文件。"
                        } else if matches!(result, Err(SealBoxError::InvalidPassword)) {
                            "密码不正确，请输入正确密码重新校验。"
                        } else {
                            "校验加密归档需要输入密码。"
                        };
                        if app.get_shell_task_mode() {
                            app.set_task_title(format!("等待密码：{archive_name}").into());
                            app.set_task_detail("请输入归档密码以继续完整性校验。".into());
                        }
                        open_password_prompt(
                            &app,
                            &state,
                            archive_name,
                            msg,
                            PendingPasswordAction::ShellTestItem {
                                archive_path,
                                ordinal,
                                total,
                            },
                        );
                    }
                    Err(SealBoxError::Cancelled) => {
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.cancelled = true;
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                    Err(err) => {
                        if let Some(batch) = state.borrow_mut().active_shell_task.as_mut() {
                            batch.failed_items.push(format!("{archive_name}: {err}"));
                        }
                        advance_shell_task_batch(&app, &state);
                    }
                }
            });
        },
    );
}

fn launch_shell_quick_compress(
    app: &MainWindow,
    state: &SharedState,
    kind: ShellTaskKind,
    paths: Vec<PathBuf>,
    output_dir: Option<PathBuf>,
    compact_mode: bool,
) {
    let Some(engine) = state.borrow().require_engine(app) else {
        return;
    };
    let (ext, options) = match kind {
        ShellTaskKind::QuickCompressZip => (
            "zip",
            CompressOptions {
                format: ArchiveFormat::Zip,
                method: CompressionMethod::Deflate,
                level: Some(5),
                threads: 0,
                solid: false,
                ..CompressOptions::default()
            },
        ),
        _ => (
            "7z",
            CompressOptions {
                format: ArchiveFormat::SevenZip,
                method: CompressionMethod::Lzma2,
                level: Some(5),
                threads: 0,
                solid: true,
                ..CompressOptions::default()
            },
        ),
    };

    let Some(output_path) = derive_quick_archive_path_in_dir(&paths, ext, output_dir.as_deref())
    else {
        let err_msg = "无法为所选输入生成无冲突的输出归档路径。";
        app.set_status_text(err_msg.into());
        if compact_mode {
            app.set_task_active(false);
            app.set_task_title(kind.label().into());
            app.set_shell_task_error(err_msg.into());
            app.set_shell_task_done(true);
        }
        return;
    };

    let out_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| output_path.display().to_string());
    let detail = summarize_paths(&paths);
    let (task_id, cancel) =
        set_task_running(app, state, format!("{} → {out_name}", kind.label()), detail);

    let req = worker::CompressRequest {
        output_path,
        inputs: paths,
        options,
        filter: FilterOptions::default(),
        high_speed_mode: false,
        keyfile_path: None,
        sfx_flavor: None,
        sfx_stub_path: None,
        verify_sfx: false,
    };

    let weak_prog = app.as_weak();
    let weak_done = app.as_weak();
    worker::compress_job(
        engine,
        req,
        cancel,
        move |ev| dispatch_progress_to_ui(&weak_prog, task_id, ev),
        move |result| {
            let _ = slint::invoke_from_event_loop(move || {
                let (Some(app), Some(state)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                    return;
                };
                finish_task_bar(&app, &state, task_id);

                match result {
                    Ok(done) => {
                        let summary = format!(
                            "压缩完成 → {}（{} 项，{}，{} ms）",
                            done.output_path.display(),
                            done.item_count,
                            format_bytes(done.total_output_bytes),
                            done.elapsed_ms
                        );
                        app.set_status_text(summary.clone().into());
                        if compact_mode && app.get_shell_task_mode() {
                            app.set_task_title(format!("{}完成", kind.label()).into());
                            app.set_task_detail(summary.into());
                            app.set_task_progress(1.0);
                            app.set_shell_task_error("".into());
                            app.set_shell_task_done(true);
                            schedule_shell_task_auto_close(&app);
                        }
                    }
                    Err(SealBoxError::Cancelled) => {
                        app.set_status_text("已取消快速压缩任务".into());
                        if compact_mode && app.get_shell_task_mode() {
                            app.set_task_title(format!("{}已取消", kind.label()).into());
                            app.set_task_detail("用户主动取消了压缩任务".into());
                            app.set_shell_task_error("任务已取消".into());
                            app.set_shell_task_done(true);
                        }
                    }
                    Err(err) => {
                        let msg = format!("压缩失败：{err}");
                        app.set_status_text(msg.clone().into());
                        if compact_mode && app.get_shell_task_mode() {
                            app.set_task_title(format!("{}失败", kind.label()).into());
                            app.set_task_detail("".into());
                            app.set_shell_task_error(msg.into());
                            app.set_shell_task_done(true);
                        }
                    }
                }
            });
        },
    );
}

fn finalize_shell_task_batch(app: &MainWindow, state: &SharedState, batch: ShellTaskBatch) {
    let elapsed_ms = batch.started_at.elapsed().as_millis() as u64;
    let clean_success =
        !batch.cancelled && batch.failed_items.is_empty() && batch.completed_ok == batch.total_items;

    let (title, detail, error) = if batch.cancelled {
        (
            format!("{}已取消", batch.kind.label()),
            format!(
                "已完成 {} / {} 项（耗时 {} ms）",
                batch.completed_ok, batch.total_items, elapsed_ms
            ),
            "任务已取消".to_string(),
        )
    } else if !batch.failed_items.is_empty() {
        (
            format!(
                "{}完成，{} 项失败（成功 {}/{}）",
                batch.kind.label(),
                batch.failed_items.len(),
                batch.completed_ok,
                batch.total_items
            ),
            format!(
                "共 {} 项 · 成功 {} · 失败 {}（耗时 {} ms）",
                batch.total_items,
                batch.completed_ok,
                batch.failed_items.len(),
                elapsed_ms
            ),
            batch.failed_items.join("\n"),
        )
    } else if matches!(batch.kind, ShellTaskKind::TestArchive) {
        let title = if batch.total_items == 1 {
            "归档完整性校验通过".to_string()
        } else {
            format!(
                "校验通过：全部 {}/{} 个归档完整无损",
                batch.completed_ok, batch.total_items
            )
        };
        let detail = if batch.total_items == 1 && !batch.last_summary_detail.is_empty() {
            batch.last_summary_detail.clone()
        } else {
            format!(
                "零落盘全量校验完成，共 {} 个归档（耗时 {} ms）",
                batch.total_items, elapsed_ms
            )
        };
        (title, detail, String::new())
    } else {
        let title = if batch.total_items == 1 {
            format!("{}完成", batch.kind.label())
        } else {
            format!(
                "{}完成（{}/{}）",
                batch.kind.label(),
                batch.completed_ok,
                batch.total_items
            )
        };
        let detail = if batch.total_items == 1 && !batch.last_summary_detail.is_empty() {
            batch.last_summary_detail.clone()
        } else {
            format!(
                "已处理 {} 个归档（耗时 {} ms）",
                batch.total_items, elapsed_ms
            )
        };
        (title, detail, String::new())
    };

    app.set_status_text(
        if error.is_empty() {
            format!("{title} · {detail}")
        } else {
            format!("{title}：{error}")
        }
        .into(),
    );

    // Open output folder only for single-archive extractions to avoid spamming Explorer windows.
    if clean_success
        && batch.total_items == 1
        && matches!(
            batch.kind,
            ShellTaskKind::SmartExtract
                | ShellTaskKind::ExtractHere
                | ShellTaskKind::ExtractToFolder
        )
        && state.borrow().settings.open_folder_after_extract
    {
        if let Some(ref out_dir) = batch.last_output_dir {
            let _ = shell_open_path(out_dir);
        }
    }

    if batch.compact_mode && app.get_shell_task_mode() {
        let progress = if clean_success {
            1.0
        } else {
            (batch.completed_ok as f32 / batch.total_items.max(1) as f32).clamp(0.0, 1.0)
        };
        app.set_task_title(title.into());
        app.set_task_detail(detail.into());
        app.set_task_progress(progress);
        app.set_shell_task_error(error.into());
        app.set_shell_task_done(true);
        if clean_success && batch.kind.auto_close_on_clean_success() {
            schedule_shell_task_auto_close(app);
        }
    }
}

fn dispatch_shell_launch_action(
    app: &MainWindow,
    state: &SharedState,
    action: ShellAction,
    paths: Vec<PathBuf>,
    output_dir: Option<PathBuf>,
    compact_task: bool,
) {
    if let Some(kind) = ShellTaskKind::from_shell_action(action) {
        if !paths.is_empty() {
            start_shell_task_batch(app, state, kind, paths, output_dir, compact_task);
        }
        return;
    }

    match action {
        ShellAction::Open => {
            if !paths.is_empty() {
                exit_mini_mode_if_needed(app, state);
                process_dropped_paths(app, state, paths);
            }
        }
        ShellAction::ExtractDialog => {
            exit_mini_mode_if_needed(app, state);
            if let Some(first) = paths.into_iter().next() {
                state.borrow_mut().pending_extract_dialog_for_path = Some(first.clone());
                start_open_archive(app, state, first, None, None, None, None, None, false);
            }
        }
        ShellAction::CompressDialog => {
            open_compress_dialog_with_inputs(
                app,
                state,
                (!paths.is_empty()).then_some(paths),
                output_dir,
            );
        }
        ShellAction::ComputeHash => {
            exit_mini_mode_if_needed(app, state);
            sync_shell_status_to_ui(app);
            app.set_tools_active_tab(2);
            if let Some(first) = paths.into_iter().next() {
                app.set_tools_hash_file_path(first.to_string_lossy().into_owned().into());
                app.set_tools_dialog_open(true);
                app.invoke_tools_hash_compute_all();
            } else {
                app.set_tools_dialog_open(true);
            }
        }
        ShellAction::SmartExtract
        | ShellAction::ExtractHere
        | ShellAction::ExtractToFolder
        | ShellAction::QuickCompress7z
        | ShellAction::QuickCompressZip
        | ShellAction::TestArchive => {}
    }
}

fn wire_shell_callbacks(app: &MainWindow, state: &SharedState) {
    // shell-task-open-workbench()
    {
        let weak = app.as_weak();
        app.on_shell_task_open_workbench(move || {
            if let Some(app) = weak.upgrade() {
                app.set_shell_task_mode(false);
                app.set_mini_drop_mode(false);
                app.set_window_title("SealBox".into());
                sync_shell_status_to_ui(&app);
                resize_window_for_mode(&app, false);
            }
        });
    }

    // shell-task-close()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_shell_task_close(move || {
            {
                let mut guard = st.borrow_mut();
                for task in &guard.active_tasks {
                    task.cancel.cancel();
                }
                guard.active_shell_task = None;
                guard.shell_task_waiting_for_vault = false;
            }
            if let Some(app) = weak.upgrade() {
                let _ = app.hide();
            }
        });
    }

    // shell-refresh-status()
    {
        let weak = app.as_weak();
        app.on_shell_refresh_status(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let status = sync_shell_status_to_ui(&app);
            let msg = if status.registered {
                if status.hklm_conflict_detected {
                    "已刷新状态：当前用户右键菜单已注册（警告：检测到 HKLM 机器级冲突注册）"
                } else if !status.target_exe_exists {
                    "已刷新状态：右键菜单已注册，但指向的可执行文件不存在，请重新注册"
                } else if !status.shell_dll_exists {
                    "已刷新状态：右键菜单已注册，但托管的 sealbox_shell.dll 缺失，请重新注册"
                } else {
                    "已刷新状态：Windows 资源管理器右键菜单已正常注册"
                }
            } else {
                "已刷新状态：当前用户尚未注册 Windows 资源管理器右键菜单"
            };
            app.set_shell_status_message(msg.into());
        });
    }

    // shell-register-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_register_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let menu_style = if app.get_shell_menu_style_idx() == 1 {
                MenuStyle::Flat
            } else {
                MenuStyle::Cascaded
            };
            let register_associations = app.get_shell_include_associations();
            let register_thumbnails = app.get_shell_include_thumbnails();
            let force_debug = app.get_shell_force_debug();
            let opts = RegisterShellOptions {
                force_debug,
                menu_style,
                register_associations,
                register_thumbnails,
            };

            app.set_tools_busy(true);
            app.set_shell_status_message("正在托管右键扩展 DLL 并写入当前用户注册表...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-register".into())
                .spawn(move || {
                    let result = register_shell(&opts);
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(status) => {
                                apply_shell_status_to_ui(&app, &status);
                                let style_label = match menu_style {
                                    MenuStyle::Cascaded => "折叠子菜单",
                                    MenuStyle::Flat => "平铺菜单",
                                };
                                let assoc_note = if status.associations_registered {
                                    "（已同步注册归档文件关联）"
                                } else {
                                    ""
                                };
                                let thumb_note = if register_thumbnails && status.thumbnails_registered
                                {
                                    "（已同步注册图包/漫画封面缩略图）"
                                } else {
                                    ""
                                };
                                let hklm_note = if status.hklm_conflict_detected {
                                    "；注意：检测到 HKLM 机器级冲突注册，可能覆盖当前用户配置"
                                } else {
                                    ""
                                };
                                let msg = format!(
                                    "注册成功：已启用当前用户右键菜单（{style_label}）{assoc_note}{thumb_note}{hklm_note}。"
                                );
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            Err(err) => {
                                sync_shell_status_to_ui(&app);
                                let msg = format!("注册右键菜单失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动注册线程失败：{err}").into());
            }
        });
    }

    // shell-unregister-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_unregister_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let include_assoc = app.get_shell_include_associations();
            let include_thumbs = app.get_shell_include_thumbnails();
            app.set_tools_busy(true);
            app.set_shell_status_message("正在清理当前用户右键菜单注册项...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-unregister".into())
                .spawn(move || {
                    let shell_res = unregister_shell(include_assoc);
                    let thumb_res = if include_thumbs {
                        unregister_thumbnail_provider()
                    } else {
                        Ok(())
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        sync_shell_status_to_ui(&app);
                        match (shell_res, thumb_res) {
                            (Ok(()), Ok(())) => {
                                let assoc_note = if include_assoc {
                                    "并清除归档文件关联"
                                } else {
                                    "（已保留文件关联）"
                                };
                                let thumb_note = if include_thumbs {
                                    "与封面缩略图注册"
                                } else {
                                    ""
                                };
                                let msg = format!(
                                    "已卸载当前用户的 Windows 右键菜单{assoc_note}{thumb_note}。"
                                );
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            (Err(err), _) => {
                                let msg = format!("卸载右键菜单失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            (Ok(()), Err(err)) => {
                                let msg = format!("右键菜单已卸载，但清理封面缩略图失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动卸载线程失败：{err}").into());
            }
        });
    }

    // shell-register-assoc-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_register_assoc_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let force_debug = app.get_shell_force_debug();
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    app.set_shell_status_message(format!("获取当前程序路径失败：{err}").into());
                    return;
                }
            };

            app.set_tools_busy(true);
            app.set_shell_status_message("正在注册归档文件「打开方式」与默认应用能力...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-reg-assoc".into())
                .spawn(move || {
                    let result = register_file_associations(&exe, force_debug);
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        sync_shell_status_to_ui(&app);
                        match result {
                            Ok(count) => {
                                let msg = format!(
                                    "已为 {count} 种归档格式注册 HKCU「打开方式」与默认应用能力（可在 Windows 设置 → 默认应用 中一键设为默认）。"
                                );
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            Err(err) => {
                                let msg = format!("注册文件关联失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动文件关联线程失败：{err}").into());
            }
        });
    }

    // shell-unregister-assoc-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_unregister_assoc_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.set_tools_busy(true);
            app.set_shell_status_message("正在清理当前用户归档文件关联...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-unreg-assoc".into())
                .spawn(move || {
                    let result = unregister_file_associations();
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        sync_shell_status_to_ui(&app);
                        match result {
                            Ok(()) => {
                                let msg = "已清理当前用户的 SealBox 归档文件关联注册。";
                                app.set_shell_status_message(msg.into());
                                app.set_status_text(msg.into());
                            }
                            Err(err) => {
                                let msg = format!("清理文件关联失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动清理线程失败：{err}").into());
            }
        });
    }

    // shell-register-thumbs-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_register_thumbs_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let force_debug = app.get_shell_force_debug();
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    app.set_shell_status_message(format!("获取当前程序路径失败：{err}").into());
                    return;
                }
            };

            app.set_tools_busy(true);
            app.set_shell_status_message("正在托管 sealbox_thumb.dll 并注册图包/漫画封面缩略图...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-reg-thumbs".into())
                .spawn(move || {
                    let result = register_thumbnail_provider(&exe, force_debug);
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        let status = sync_shell_status_to_ui(&app);
                        match result {
                            Ok(count) => {
                                let target_hint =
                                    if !status.registered || !status.target_exe_exists {
                                        "（提示：右键菜单尚未注册 TargetExe，7z/Deflate/RAR 封面需先注册右键菜单或在 DLL 同目录放置 7z.dll，否则仅支持 Stored-ZIP）"
                                    } else {
                                        ""
                                    };
                                let msg = format!(
                                    "已为 {count} 种归档/漫画格式注册 HKCU 封面缩略图提供程序 (sealbox_thumb.dll){target_hint}。"
                                );
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            Err(err) => {
                                let msg = format!("注册封面缩略图失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动缩略图注册线程失败：{err}").into());
            }
        });
    }

    // shell-unregister-thumbs-clicked()
    {
        let weak = app.as_weak();
        app.on_shell_unregister_thumbs_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.set_tools_busy(true);
            app.set_shell_status_message("正在清理当前用户归档封面缩略图注册...".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-shell-unreg-thumbs".into())
                .spawn(move || {
                    let result = unregister_thumbnail_provider();
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        sync_shell_status_to_ui(&app);
                        match result {
                            Ok(()) => {
                                let msg = "已清理当前用户的 SealBox 归档封面缩略图注册。";
                                app.set_shell_status_message(msg.into());
                                app.set_status_text(msg.into());
                            }
                            Err(err) => {
                                let msg = format!("清理封面缩略图失败：{err}");
                                app.set_shell_status_message(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_shell_status_message(format!("启动缩略图清理线程失败：{err}").into());
            }
        });
    }
}

fn exit_mini_mode_if_needed(app: &MainWindow, state: &SharedState) {
    if app.get_mini_drop_mode() {
        app.set_mini_drop_mode(false);
        let snapshot = {
            let mut st = state.borrow_mut();
            st.settings.mini_drop_mode = false;
            st.settings.clone()
        };
        save_settings_async(snapshot);
        resize_window_for_mode(app, false);
    }
}

fn is_writable_container_format(format: &ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::SevenZip | ArchiveFormat::Zip | ArchiveFormat::Tar
    )
}

fn process_dropped_paths(app: &MainWindow, state: &SharedState, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }

    let all_archives = paths.iter().all(|p| is_droppable_archive_path(p));
    let mini_mode = app.get_mini_drop_mode();
    let smart_extract_enabled = app.get_smart_extract_enabled();

    if all_archives {
        if mini_mode && smart_extract_enabled {
            let (strip_dir, conflict_mode, open_after) = {
                let st = state.borrow();
                (
                    st.settings.strip_single_redundant_dir,
                    st.settings.conflict_mode,
                    st.settings.open_folder_after_extract,
                )
            };
            // Launch concurrent Smart Extract jobs (never cancelling previous dropped archives).
            for (idx, archive_path) in paths.into_iter().enumerate() {
                let output_dir = archive_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                let req = worker::ExtractRequest {
                    archive_path,
                    output_dir,
                    password: None,
                    keyfile_path: None,
                    selected_indices: Vec::new(),
                    smart_extract: true,
                    strip_single_redundant_dir: strip_dir,
                    conflict_policy: ConflictPolicy::from(conflict_mode),
                    preserve_paths: true,
                    threads: 0,
                    max_total_uncompressed_bytes: None,
                };
                start_extract_job(app, state, req, open_after && idx == 0, false);
            }
        } else {
            for archive_path in paths {
                start_open_archive(
                    app,
                    state,
                    archive_path,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                );
            }
        }
        return;
    }

    // Non-archive files/folders dropped:
    if mini_mode {
        // Immediately compress with active default preset!
        let preset = {
            let st = state.borrow();
            let idx = (app.get_default_preset_index().max(0) as usize)
                .min(st.presets.len().saturating_sub(1));
            st.presets
                .get(idx)
                .cloned()
                .unwrap_or_else(|| PresetStore::builtin_presets().remove(0))
        };
        let ext = format_extension(&preset.format);
        let output_path = unique_output_path(&suggest_archive_output_path(&paths, ext));
        let req = worker::CompressRequest {
            output_path,
            inputs: paths,
            options: preset.to_compress_options(0),
            filter: FilterOptions {
                exclude_os_junk: preset.exclude_os_junk,
                ..FilterOptions::default()
            },
            high_speed_mode: preset.high_speed,
            keyfile_path: None,
            sfx_flavor: None,
            sfx_stub_path: None,
            verify_sfx: false,
        };
        start_compress_job(app, state, req);
    } else {
        // Honor Full Mode drag-drop overlay promise: if a writable non-nested archive tab is active,
        // incrementally add the dropped files into the active directory; otherwise open CompressDialog.
        let active_writable = {
            let st = state.borrow();
            let tm = st.tabs.borrow();
            tm.active_tab().map(|tab| {
                let writable = !tab.is_nested()
                    && tab.root_temp_dir.is_none()
                    && is_writable_container_format(&tab.summary.format);
                (
                    writable,
                    tab.tab_id,
                    tab.archive_path.clone(),
                    tab.password.clone(),
                    tab.view.current_dir().to_string(),
                )
            })
        };

        if let Some((true, tab_id, archive_path, password, current_dir)) = active_writable {
            let req = worker::UpdateRequest {
                archive_path,
                output_path: None,
                password,
                keyfile_path: None,
                add_paths: paths,
                add_target_dir: if current_dir.is_empty() {
                    None
                } else {
                    Some(current_dir)
                },
                delete_indices: Vec::new(),
                renames: Vec::new(),
                filter: Some(FilterOptions::default()),
                level: None,
                threads: 0,
            };
            start_inplace_update(app, state, tab_id, "拖入添加到归档".into(), req, None);
        } else {
            if active_writable.is_some() {
                app.set_status_text("当前归档格式或嵌套视图不支持原地添加，已打开新建压缩窗口".into());
            }
            open_compress_dialog_with_inputs(app, state, Some(paths), None);
        }
    }
}

fn open_compress_dialog_with_inputs(
    app: &MainWindow,
    state: &SharedState,
    prefill_inputs: Option<Vec<PathBuf>>,
    prefill_output_dir: Option<PathBuf>,
) {
    // Expand out of Mini Mode so CompressDialog is never clipped inside a 400x340 window!
    exit_mini_mode_if_needed(app, state);

    let default_preset = {
        let mut st = state.borrow_mut();
        if let Some(inputs) = prefill_inputs {
            st.compress_inputs = inputs;
        }
        let idx = st
            .presets
            .iter()
            .position(|p| p.id == st.settings.default_preset_id)
            .unwrap_or(0);
        (idx as i32, st.presets.get(idx).cloned(), st.compress_inputs.clone())
    };

    if app.get_compress_selected_preset_idx() < 0 {
        if let Some(preset) = default_preset.1 {
            apply_preset_to_compress_dialog(app, &preset, default_preset.0);
        }
    }

    let (_, _, ext) = format_from_compress_idx(app.get_compress_format_idx());
    app.set_compress_input_summary(summarize_paths(&default_preset.2).into());
    if let Some(dir) = prefill_output_dir {
        let base = if default_preset.2.is_empty() {
            dir.join(format!("archive.{ext}"))
        } else {
            suggest_archive_output_path_in_dir(&default_preset.2, ext, &dir)
        };
        let suggested = unique_output_path(&base);
        app.set_compress_output_path(suggested.to_string_lossy().into_owned().into());
    } else if !default_preset.2.is_empty() {
        let suggested = unique_output_path(&suggest_archive_output_path(&default_preset.2, ext));
        app.set_compress_output_path(suggested.to_string_lossy().into_owned().into());
    }
    app.set_compress_password("".into());
    refresh_compress_cli_preview(app, state);
    app.set_compress_dialog_open(true);
}

// ============================================================================
// Fast OLE Drag-Out & Virtual Clipboard Builder
// ============================================================================

fn build_virtual_items_for_indices(
    state: &SharedState,
    target_indices: Vec<u32>,
    empty_err: &str,
) -> Result<Vec<DragOutItem>, String> {
    let st = state.borrow();
    let tm = st.tabs.borrow();
    let tab = tm
        .active_tab()
        .ok_or_else(|| "当前没有打开的归档".to_string())?;
    let session = st
        .active_session(tab.tab_id)
        .ok_or_else(|| "当前归档会话不可用".to_string())?;

    let mut items = Vec::new();
    let mut used_names = HashSet::new();

    for idx in target_indices {
        let Some(entry) = tab.view.entry_by_index(idx) else {
            continue;
        };
        if entry.is_dir || entry.is_symlink {
            continue;
        }
        let Ok(clean_rel) = sanitize_archive_path(&entry.path) else {
            continue;
        };
        let Some(leaf) = clean_rel.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let mut filename = leaf.to_string();
        if !used_names.insert(filename.to_ascii_lowercase()) {
            let stem = Path::new(&filename)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let ext = Path::new(&filename)
                .extension()
                .map(|e| e.to_string_lossy().into_owned());
            filename = match ext {
                Some(ext) if !ext.is_empty() => format!("{stem}_{idx}.{ext}"),
                _ => format!("{stem}_{idx}"),
            };
            used_names.insert(filename.to_ascii_lowercase());
        }

        let session_clone = Arc::clone(&session);
        let entry_idx = entry.index;
        items.push(DragOutItem {
            filename,
            size: entry.size,
            provider: Box::new(move |cancel| {
                session_clone.extract_entry_to_mem(entry_idx, MAX_DRAG_OUT_ENTRY_BYTES, cancel)
            }),
        });
    }

    if items.is_empty() {
        return Err(empty_err.into());
    }
    Ok(items)
}

fn build_drag_out_items(
    state: &SharedState,
    trigger_entry_index: u32,
) -> Result<Vec<DragOutItem>, String> {
    let target_indices = {
        let st = state.borrow();
        let tm = st.tabs.borrow();
        let tab = tm
            .active_tab()
            .ok_or_else(|| "当前没有打开的归档".to_string())?;
        let selected = tab.view.selected_indices_vec();
        if selected.contains(&trigger_entry_index) {
            selected
        } else {
            vec![trigger_entry_index]
        }
    };
    build_virtual_items_for_indices(
        state,
        target_indices,
        "请选择至少一个常规文件条目（暂不支持直接拖出文件夹或符号链接）",
    )
}

fn build_clipboard_items(state: &SharedState) -> Result<Vec<DragOutItem>, String> {
    let selected = {
        let st = state.borrow();
        let tm = st.tabs.borrow();
        let tab = tm
            .active_tab()
            .ok_or_else(|| "当前没有打开的归档".to_string())?;
        tab.view.selected_indices_vec()
    };
    build_virtual_items_for_indices(
        state,
        selected,
        "请选择至少一个常规文件条目（暂不支持直接复制文件夹或符号链接到剪贴板）",
    )
}

// ============================================================================
// Main Entry Point & Complete Callback Wiring
// ============================================================================

fn main() -> Result<(), slint::PlatformError> {
    // 0) Parse CLI arguments BEFORE initializing Slint so headless shell-management subcommands
    //    execute with zero GUI overhead and return deterministic exit codes.
    let (launch_action, launch_paths, launch_output_dir, launch_compact_task) =
        match parse_launch_args_from_env() {
            Ok(ShellCommand::LaunchUi {
                action,
                paths,
                output_dir,
                compact_task,
            }) => (action, paths, output_dir, compact_task),
        Ok(headless_cmd) => {
            attach_parent_console_if_available();
            let code = execute_headless_shell_command(headless_cmd);
            std::process::exit(code);
        }
        Err(err) => {
            attach_parent_console_if_available();
            eprintln!("sealbox-desktop: {err}");
            eprintln!("Use '--help' for usage information.");
            std::process::exit(1);
        }
    };

    let start_in_shell_task_mode = launch_compact_task
        && !launch_paths.is_empty()
        && ShellTaskKind::from_shell_action(launch_action).is_some();

    // 1) Force Slint's winit 0.30 backend so OS drag-and-drop & Win32 DWM titlebar hooks work.
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .select()?;

    // 2) Load persistent settings, sweep stale orphaned temp sandboxes off-thread, & load 7-Zip.
    let _ = std::thread::Builder::new()
        .name("sealbox-stale-sweep".into())
        .spawn(|| {
            let _ = sweep_stale_temp_dirs(&std::env::temp_dir(), 3600);
        });
    let settings = AppSettings::load_or_default();
    let (engine, engine_error) = match SevenZipEngine::load_auto() {
        Ok(eng) => (Some(eng), None),
        Err(err) => (None, Some(err.to_string())),
    };

    // 3) Create virtualized models & shared UI state.
    let tabs = Rc::new(RefCell::new(TabManager::new()));
    let file_model = Rc::new(LazyFileTableModel::new(Rc::clone(&tabs)));
    let image_cache = Rc::new(RefCell::new(ByteCappedImageCache::new(
        DEFAULT_IMAGE_CACHE_MAX_BYTES,
    )));
    let gallery_model = Rc::new(LazyGalleryGridModel::new(Rc::clone(&image_cache)));
    let state: SharedState = Rc::new(RefCell::new(AppState::new(
        engine,
        engine_error,
        settings,
        tabs,
        Rc::clone(&file_model),
        Rc::clone(&image_cache),
        Rc::clone(&gallery_model),
    )));
    register_ui_state(&state);

    // 4) Instantiate MainWindow & apply initial settings/models.
    let app = MainWindow::new()?;
    app.set_rows(ModelRc::from(file_model));
    app.set_gallery_grid_rows(ModelRc::from(gallery_model));
    app.set_codepage_options(ModelRc::new(VecModel::from(
        CODEPAGES
            .iter()
            .map(|&(_, label)| SharedString::from(label))
            .collect::<Vec<_>>(),
    )));

    let initial_dark = !matches!(state.borrow().settings.theme, ThemeMode::Light);
    let initial_show_sidebar = state.borrow().settings.show_sidebar;
    let initial_mini_mode = state.borrow().settings.mini_drop_mode;
    let initial_smart_extract = state.borrow().settings.smart_extract_default;
    let initial_vault_path = state.borrow().settings.vault_path.clone();
    let initial_remember_vault = state.borrow().settings.remember_vault_master;
    let initial_auto_lock_minutes = state.borrow().settings.vault_auto_lock_minutes;

    app.set_dark_mode(initial_dark);
    app.set_show_dir_tree(initial_show_sidebar);
    app.set_smart_extract_enabled(initial_smart_extract);
    app.set_vault_path(initial_vault_path.clone().into());
    app.set_vault_remember_in_keyring(initial_remember_vault);
    app.set_vault_auto_lock_minutes(initial_auto_lock_minutes as i32);
    app.set_shell_task_done(false);
    app.set_shell_task_error("".into());
    if start_in_shell_task_mode {
        app.set_mini_drop_mode(false);
        app.set_shell_task_mode(true);
        resize_window_for_shell_task(&app, false);
    } else {
        app.set_mini_drop_mode(initial_mini_mode);
        app.set_shell_task_mode(false);
        sync_shell_status_to_ui(&app);
    }
    sync_presets_to_ui(&app, &state);
    sync_recent_list(&app, &state);

    if let Some(err) = state.borrow().engine_error.clone() {
        app.set_status_text(format!("警告：7-Zip 引擎未加载（{err}）").into());
    } else {
        app.set_status_text("SealBox 就绪 · 拖入归档即可极速浏览".into());
    }

    // 5) Apply native OS dark/light theme (and query OS system theme when `ThemeMode::System`).
    {
        let app_weak = app.as_weak();
        let state_weak = Rc::downgrade(&state);
        let _ = slint::spawn_local(async move {
            if let (Some(app), Some(state)) = (app_weak.upgrade(), state_weak.upgrade()) {
                if let Ok(winit_win) = app.window().winit_window().await {
                    let effective_dark = if matches!(state.borrow().settings.theme, ThemeMode::System) {
                        let sys_dark = !matches!(winit_win.theme(), Some(winit::window::Theme::Light));
                        app.set_dark_mode(sys_dark);
                        sys_dark
                    } else {
                        app.get_dark_mode()
                    };
                    apply_native_theme_to_winit(&winit_win, effective_dark);
                    if app.get_shell_task_mode() {
                        let expanded = app.get_password_prompt_open();
                        let (min_size, target_size) = if expanded {
                            (
                                LogicalSize::new(440.0_f64, 360.0_f64),
                                LogicalSize::new(520.0_f64, 380.0_f64),
                            )
                        } else {
                            (
                                LogicalSize::new(420.0_f64, 190.0_f64),
                                LogicalSize::new(480.0_f64, 220.0_f64),
                            )
                        };
                        winit_win.set_min_inner_size(Some(min_size));
                        let _ = winit_win.request_inner_size(target_size);
                    }
                }
            }
        });
    }

    // 6) Hook winit WindowEvents for OS drag-and-drop and live system ThemeChanged events.
    {
        let app_weak = app.as_weak();
        let state_weak = Rc::downgrade(&state);
        app.window().on_winit_window_event(move |_slint_win, event| {
            match event {
                WindowEvent::ThemeChanged(os_theme) => {
                    if let (Some(app), Some(state)) = (app_weak.upgrade(), state_weak.upgrade()) {
                        if matches!(state.borrow().settings.theme, ThemeMode::System) {
                            let is_dark = !matches!(os_theme, winit::window::Theme::Light);
                            app.set_dark_mode(is_dark);
                            apply_native_theme(app.window(), is_dark);
                        }
                    }
                }
                WindowEvent::HoveredFile(_) => {
                    if let Some(app) = app_weak.upgrade() {
                        if !app.get_shell_task_mode() {
                            app.set_drag_hover_active(true);
                        }
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    if let Some(app) = app_weak.upgrade() {
                        app.set_drag_hover_active(false);
                    }
                }
                WindowEvent::KeyboardInput { .. }
                | WindowEvent::MouseInput { .. }
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::Touch(_) => {
                    if let Some(state) = state_weak.upgrade() {
                        state.borrow_mut().last_activity_at = Instant::now();
                    }
                }
                WindowEvent::DroppedFile(path) => {
                    if let (Some(app), Some(state)) = (app_weak.upgrade(), state_weak.upgrade()) {
                        state.borrow_mut().last_activity_at = Instant::now();
                        app.set_drag_hover_active(false);
                        if app.get_shell_task_mode() {
                            return EventResult::Propagate;
                        }
                        let should_schedule = {
                            let mut st = state.borrow_mut();
                            st.pending_dropped_paths.push(path.clone());
                            if st.drop_flush_scheduled {
                                false
                            } else {
                                st.drop_flush_scheduled = true;
                                true
                            }
                        };
                        if should_schedule {
                            let app_flush = app.as_weak();
                            let _ = slint::invoke_from_event_loop(move || {
                                let (Some(app), Some(state)) =
                                    (app_flush.upgrade(), upgrade_ui_state())
                                else {
                                    return;
                                };
                                let batch = {
                                    let mut st = state.borrow_mut();
                                    st.drop_flush_scheduled = false;
                                    std::mem::take(&mut st.pending_dropped_paths)
                                };
                                process_dropped_paths(&app, &state, batch);
                            });
                        }
                    }
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }

    // 7) Cleanup all SecureTempDir handles on background threads when window closes (never block UI!).
    {
        let state_close = Rc::clone(&state);
        app.window().on_close_requested(move || {
            state_close.borrow_mut().cleanup_all_temps_on_exit();
            CloseRequestResponse::HideWindow
        });
    }

    // 8) Wire ALL Slint Callbacks (ZERO dead/empty callbacks).
    wire_window_and_mode_callbacks(&app, &state);
    wire_archive_and_tab_callbacks(&app, &state);
    wire_navigation_and_selection_callbacks(&app, &state);
    wire_preview_callbacks(&app, &state);
    wire_compress_dialog_callbacks(&app, &state);
    wire_vault_and_banner_callbacks(&app, &state);
    wire_tools_dialog_callbacks(&app, &state);
    wire_prompt_dialog_callbacks(&app, &state);
    wire_shell_callbacks(&app, &state);

    // 8b) Lightweight periodic timer for automatic idle vault locking (15s tick).
    let vault_auto_lock_timer = slint::Timer::default();
    {
        let weak = app.as_weak();
        let st = Rc::clone(&state);
        vault_auto_lock_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(VAULT_AUTO_LOCK_TICK_SECS),
            move || {
                let Some(app) = weak.upgrade() else {
                    return;
                };
                let expired_minutes = {
                    let guard = st.borrow();
                    if should_auto_lock_vault(
                        guard.vault.is_some(),
                        guard.settings.vault_auto_lock_minutes,
                        guard.last_activity_at,
                        Instant::now(),
                    ) {
                        Some(guard.settings.vault_auto_lock_minutes)
                    } else {
                        None
                    }
                };
                if let Some(mins) = expired_minutes {
                    let msg = format!(
                        "密码本因空闲超过 {mins} 分钟已自动锁定，内存中的主密钥已清零。"
                    );
                    lock_vault_state(&app, &st, &msg, Some(&msg));
                }
            },
        );
    }

    // 9) Silent background auto-unlock of local encrypted vault via Windows Credential Manager
    //    (offloaded completely off the UI thread so `CredReadW` never stalls startup).
    {
        let vault_path = PathBuf::from(&initial_vault_path);
        if initial_remember_vault && vault_path.is_file() {
            state.borrow_mut().vault_unlocking_on_startup = true;
            let app_weak = app.as_weak();
            let keyring_id = vault_keyring_id(&vault_path);
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-keyring-load".into())
                .spawn(move || {
                    let loaded = WindowsCredentialKeyring::new()
                        .load_master_key(&keyring_id)
                        .ok()
                        .flatten();
                    let _ = slint::invoke_from_event_loop(move || {
                        let (Some(app), Some(state)) = (app_weak.upgrade(), upgrade_ui_state()) else {
                            return;
                        };
                        if let Some(master_secret) = loaded {
                            trigger_vault_unlock(&app, vault_path, master_secret, true, true);
                        } else {
                            let deferred = {
                                let mut st = state.borrow_mut();
                                st.vault_unlocking_on_startup = false;
                                std::mem::take(&mut st.startup_deferred_password_opens)
                            };
                            for pending_path in deferred {
                                let title = pending_path
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| pending_path.display().to_string());
                                open_password_prompt(
                                    &app,
                                    &state,
                                    title,
                                    "",
                                    PendingPasswordAction::OpenArchive {
                                        path: pending_path,
                                        replace_tab_id: None,
                                        preserve_dir: None,
                                        preserve_codepage: None,
                                    },
                                );
                            }
                            resume_pending_shell_task_if_ready(&app, &state);
                        }
                    });
                });
            if spawn_res.is_err() {
                state.borrow_mut().vault_unlocking_on_startup = false;
                resume_pending_shell_task_if_ready(&app, &state);
            }
        }
    }

    // 10) Dispatch parsed shell/CLI launch action (compact task mode or full workbench).
    if launch_action != ShellAction::Open || !launch_paths.is_empty() {
        let app_weak = app.as_weak();
        let _ = slint::invoke_from_event_loop(move || {
            if let (Some(app), Some(state)) = (app_weak.upgrade(), upgrade_ui_state()) {
                dispatch_shell_launch_action(
                    &app,
                    &state,
                    launch_action,
                    launch_paths,
                    launch_output_dir,
                    start_in_shell_task_mode,
                );
            }
        });
    }

    let run_result = app.run();
    clear_virtual_clipboard_on_exit();
    vault_auto_lock_timer.stop();
    // Safety net: ensure any remaining temporary handles finish shredding cleanly BEFORE process
    // exit so OS termination never truncates zero-overwrite shredding mid-flight.
    {
        let mut st = state.borrow_mut();
        st.cleanup_all_temps_on_exit();
        st.join_exit_cleanups();
    }
    clear_ui_state();
    run_result
}

// ============================================================================
// Callback Wiring Groups
// ============================================================================

fn wire_window_and_mode_callbacks(app: &MainWindow, state: &SharedState) {
    // theme-toggled(bool)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_theme_toggled(move |dark| {
            if let Some(app) = weak.upgrade() {
                {
                    let mut guard = st.borrow_mut();
                    guard.settings.theme = if dark {
                        ThemeMode::Dark
                    } else {
                        ThemeMode::Light
                    };
                    save_settings_async(guard.settings.clone());
                }
                apply_native_theme(app.window(), dark);
                app.set_status_text(
                    if dark {
                        "已切换至暗色主题"
                    } else {
                        "已切换至浅色主题"
                    }
                    .into(),
                );
            }
        });
    }

    // toggle-mini-mode()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_mini_mode(move || {
            if let Some(app) = weak.upgrade() {
                let next = !app.get_mini_drop_mode();
                app.set_mini_drop_mode(next);
                {
                    let mut guard = st.borrow_mut();
                    guard.settings.mini_drop_mode = next;
                    save_settings_async(guard.settings.clone());
                }
                resize_window_for_mode(&app, next);
            }
        });
    }

    // toggle-dir-tree()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_dir_tree(move || {
            if let Some(app) = weak.upgrade() {
                let visible = app.get_show_dir_tree();
                let mut guard = st.borrow_mut();
                guard.settings.show_sidebar = visible;
                save_settings_async(guard.settings.clone());
            }
        });
    }

    // toggle-gallery-mode()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_gallery_mode(move || {
            if let Some(app) = weak.upgrade() {
                let next = !app.get_gallery_mode();
                app.set_gallery_mode(next);
                if next {
                    load_gallery_for_active_tab(&app, &st);
                } else {
                    invalidate_gallery(&app, &st);
                }
            }
        });
    }

    // default-preset-changed(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_default_preset_changed(move |idx| {
            if let Some(app) = weak.upgrade() {
                let summary = {
                    let mut guard = st.borrow_mut();
                    let pos = idx.max(0) as usize;
                    if let Some(preset) = guard.presets.get(pos).cloned() {
                        guard.settings.default_preset_id = preset.id.clone();
                        save_settings_async(guard.settings.clone());
                        preset.description
                    } else {
                        String::new()
                    }
                };
                if !summary.is_empty() {
                    app.set_default_preset_summary(summary.into());
                }
            }
        });
    }

    // smart-extract-toggled(bool)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_smart_extract_toggled(move |enabled| {
            {
                let mut guard = st.borrow_mut();
                guard.settings.smart_extract_default = enabled;
                save_settings_async(guard.settings.clone());
            }
            if let Some(app) = weak.upgrade() {
                app.set_status_text(
                    if enabled {
                        "已开启智能解压（拖入归档自动判断直出或建同名文件夹）"
                    } else {
                        "已关闭迷你模式自动智能解压（拖入归档将打开浏览）"
                    }
                    .into(),
                );
            }
        });
    }
}

fn wire_archive_and_tab_callbacks(app: &MainWindow, state: &SharedState) {
    // open-archive()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let picked = FileDialog::new()
                .set_title("打开归档文件")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_files();
            if let Some(paths) = picked {
                for path in paths {
                    start_open_archive(&app, &st, path, None, None, None, None, None, false);
                }
            }
        });
    }

    // open-recent(string)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_recent(move |raw_path| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let path = PathBuf::from(raw_path.as_str());
            if path.is_file() {
                start_open_archive(&app, &st, path, None, None, None, None, None, false);
            } else {
                {
                    let mut guard = st.borrow_mut();
                    guard
                        .settings
                        .recent_archives
                        .retain(|p| p != raw_path.as_str());
                    save_settings_async(guard.settings.clone());
                }
                sync_recent_list(&app, &st);
                app.set_status_text(
                    format!("最近记录的文件已不存在，已自动移除：{raw_path}").into(),
                );
            }
        });
    }

    // clear-recent()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_clear_recent(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            {
                let mut guard = st.borrow_mut();
                guard.settings.recent_archives.clear();
                save_settings_async(guard.settings.clone());
            }
            sync_recent_list(&app, &st);
            app.set_status_text("已清空最近打开记录".into());
        });
    }

    // select-tab(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_tab(move |tab_id| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let tid = tab_id as u64;
            let need_close_preview = st.borrow().preview.tab_id.is_some_and(|pt| pt != tid);
            if need_close_preview {
                invalidate_preview(&app, &st);
            }
            invalidate_gallery(&app, &st);
            {
                let guard = st.borrow();
                let _ = guard.tabs.borrow_mut().activate_tab(tid);
            }
            app.set_selected_row_index(-1);
            sync_tabs_and_active_view(&app, &st, true);
        });
    }

    // close-tab(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_close_tab(move |tab_id| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let tid = tab_id as u64;
            if st.borrow().preview.tab_id == Some(tid) {
                invalidate_preview(&app, &st);
            }
            invalidate_gallery(&app, &st);
            let temps_to_shred = {
                let mut guard = st.borrow_mut();
                // Drop native 7z handles FIRST so Windows never blocks temp file shredding.
                let mut temps = Vec::new();
                if let Some(mut stack) = guard.sessions.remove(&tid) {
                    temps.extend(stack.drop_sessions_and_take_temps());
                }
                if let Some(tab_temps) = guard.tabs.borrow_mut().close_tab(tid) {
                    temps.extend(tab_temps);
                }
                guard.image_cache.borrow_mut().purge_tab(tid);
                temps
            };
            for temp in temps_to_shred {
                spawn_background_temp_cleanup(temp);
            }
            app.set_selected_row_index(-1);
            sync_tabs_and_active_view(&app, &st, true);
        });
    }

    // open-extract-dialog()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_extract_dialog(move || {
            if let Some(app) = weak.upgrade() {
                open_extract_dialog_for_active_tab(&app, &st);
            }
        });
    }

    // smart-extract-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_smart_extract_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let params = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    let output_dir = tab
                        .nested_stack
                        .first()
                        .map(|l| &l.parent_archive_path)
                        .unwrap_or(&tab.archive_path)
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("."));
                    (
                        worker::ExtractRequest {
                            archive_path: tab.archive_path.clone(),
                            output_dir,
                            password: tab.password.clone(),
                            keyfile_path: None,
                            selected_indices: tab.view.selected_indices_vec(),
                            smart_extract: true,
                            strip_single_redundant_dir: guard.settings.strip_single_redundant_dir,
                            conflict_policy: ConflictPolicy::from(guard.settings.conflict_mode),
                            preserve_paths: true,
                            threads: 0,
                            max_total_uncompressed_bytes: None,
                        },
                        guard.settings.open_folder_after_extract,
                    )
                })
            };
            if let Some((req, open_after)) = params {
                start_extract_job(&app, &st, req, open_after, false);
            }
        });
    }

    // open-compress-dialog()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_compress_dialog(move || {
            if let Some(app) = weak.upgrade() {
                open_compress_dialog_with_inputs(&app, &st, None, None);
            }
        });
    }

    // add-files-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_add_files_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let active = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    (
                        tab.tab_id,
                        tab.archive_path.clone(),
                        tab.password.clone(),
                        tab.view.current_dir().to_string(),
                        tab.is_nested() || tab.root_temp_dir.is_some(),
                    )
                })
            };
            let Some((tab_id, archive_path, password, current_dir, is_temp_backed)) = active else {
                return;
            };
            if is_temp_backed {
                app.set_status_text("嵌套归档或双层 tar 暂不支持原地增删修改".into());
                return;
            }
            let Some(picked) = FileDialog::new()
                .set_title("选择要添加到当前归档的文件")
                .pick_files()
            else {
                return;
            };
            if picked.is_empty() {
                return;
            }
            let req = worker::UpdateRequest {
                archive_path,
                output_path: None,
                password,
                keyfile_path: None,
                add_paths: picked,
                add_target_dir: if current_dir.is_empty() {
                    None
                } else {
                    Some(current_dir)
                },
                delete_indices: Vec::new(),
                renames: Vec::new(),
                filter: Some(FilterOptions::default()),
                level: None,
                threads: 0,
            };
            start_inplace_update(&app, &st, tab_id, "添加文件到归档".into(), req, None);
        });
    }

    // create-folder-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_create_folder_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let active = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    (
                        tab.tab_id,
                        tab.view.current_dir().to_string(),
                        tab.is_nested() || tab.root_temp_dir.is_some(),
                    )
                })
            };
            let Some((tab_id, parent_dir, is_temp_backed)) = active else {
                return;
            };
            if is_temp_backed {
                app.set_status_text("嵌套归档或双层 tar 暂不支持原地新建目录".into());
                return;
            }
            st.borrow_mut().rename_mode = Some(RenameModalMode::CreateFolder {
                tab_id,
                parent_dir: parent_dir.clone(),
            });
            app.set_rename_dialog_title("新建归档目录".into());
            app.set_rename_confirm_label("确认创建".into());
            app.set_rename_current_path(
                if parent_dir.is_empty() {
                    "/".to_string()
                } else {
                    parent_dir
                }
                .into(),
            );
            app.set_rename_new_path("NewFolder".into());
            app.set_rename_error_message("".into());
            app.set_rename_dialog_open(true);
        });
    }

    // open-rename-dialog()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_rename_dialog(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let focused_row = app.get_selected_row_index();
            let target = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().and_then(|tab| {
                    if tab.is_nested() || tab.root_temp_dir.is_some() {
                        return Some(Err("嵌套归档或双层 tar 暂不支持原地重命名"));
                    }
                    let entry_idx = if focused_row >= 0 {
                        tab.view
                            .get_node(focused_row as usize)
                            .and_then(|n| n.entry_index)
                    } else {
                        None
                    }
                    .or_else(|| tab.view.selected_indices_vec().first().copied());

                    let Some(idx) = entry_idx else {
                        return Some(Err("请选择一个可重命名的归档条目（虚拟隐式目录无法直接重命名）"));
                    };
                    let entry = tab.view.entry_by_index(idx)?;
                    Some(Ok((tab.tab_id, idx, entry.path.clone())))
                })
            };
            match target {
                Some(Ok((tab_id, entry_index, old_path))) => {
                    st.borrow_mut().rename_mode = Some(RenameModalMode::Rename {
                        tab_id,
                        entry_index,
                        old_path: old_path.clone(),
                    });
                    app.set_rename_dialog_title("重命名归档条目".into());
                    app.set_rename_confirm_label("确认重命名".into());
                    app.set_rename_current_path(old_path.clone().into());
                    app.set_rename_new_path(old_path.into());
                    app.set_rename_error_message("".into());
                    app.set_rename_dialog_open(true);
                }
                Some(Err(msg)) => {
                    app.set_status_text(msg.into());
                }
                None => {}
            }
        });
    }

    // delete-selected-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_delete_selected_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let target = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    (
                        tab.tab_id,
                        tab.archive_path.clone(),
                        tab.password.clone(),
                        tab.view.selected_indices_vec(),
                        tab.is_nested() || tab.root_temp_dir.is_some(),
                    )
                })
            };
            let Some((tab_id, archive_path, password, indices, is_temp_backed)) = target else {
                return;
            };
            if is_temp_backed {
                app.set_status_text("嵌套归档或双层 tar 暂不支持原地删除条目".into());
                return;
            }
            if indices.is_empty() {
                app.set_status_text("请先选择要删除的归档条目".into());
                return;
            }
            let count = indices.len();
            let req = worker::UpdateRequest {
                archive_path,
                output_path: None,
                password,
                keyfile_path: None,
                add_paths: Vec::new(),
                add_target_dir: None,
                delete_indices: indices,
                renames: Vec::new(),
                filter: None,
                level: None,
                threads: 0,
            };
            start_inplace_update(&app, &st, tab_id, format!("删除 {count} 个条目"), req, None);
        });
    }

    // drag-out-selected() — Quick export selected entries to a chosen folder (or guide direct drag-out)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_drag_out_selected(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let params = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    (
                        tab.archive_path.clone(),
                        tab.password.clone(),
                        tab.view.selected_indices_vec(),
                        guard.settings.conflict_mode,
                        guard.settings.open_folder_after_extract,
                    )
                })
            };
            let Some((archive_path, password, selected_indices, conflict_mode, open_after)) = params
            else {
                return;
            };
            if selected_indices.is_empty() {
                app.set_status_text("请先选择条目；或直接按住文件行拖出到桌面/资源管理器".into());
                return;
            }
            let Some(dest_dir) = FileDialog::new()
                .set_title("快速导出所选条目到目标文件夹（提示：也可直接拖拽行到资源管理器）")
                .pick_folder()
            else {
                return;
            };
            let req = worker::ExtractRequest {
                archive_path,
                output_dir: dest_dir,
                password,
                keyfile_path: None,
                selected_indices,
                smart_extract: false,
                strip_single_redundant_dir: false,
                conflict_policy: ConflictPolicy::from(conflict_mode),
                preserve_paths: false,
                threads: 0,
                max_total_uncompressed_bytes: None,
            };
            start_extract_job(&app, &st, req, open_after, false);
        });
    }

    // copy-selected-to-clipboard() — True Zero-Temp Windows OLE Virtual Clipboard (`Ctrl+C` -> Explorer `Ctrl+V`)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_copy_selected_to_clipboard(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            match build_clipboard_items(&st) {
                Ok(items) => {
                    let count = items.len();
                    let cancel = CancelToken::new();
                    let async_task_id = Arc::new(Mutex::new(None::<u64>));
                    let task_id_start = Arc::clone(&async_task_id);
                    let task_id_end = Arc::clone(&async_task_id);
                    let weak_start = app.as_weak();
                    let weak_end = app.as_weak();
                    let cancel_for_ui = cancel.clone();

                    let hooks = DragOutAsyncHooks {
                        cancel,
                        on_async_start: Some(Box::new(move || {
                            let _ = slint::invoke_from_event_loop(move || {
                                let (Some(app), Some(state)) =
                                    (weak_start.upgrade(), upgrade_ui_state())
                                else {
                                    return;
                                };
                                let tid = register_task_with_token(
                                    &app,
                                    &state,
                                    format!("剪贴板虚拟粘贴（{count} 个文件）"),
                                    "正在通过异步 OLE 流式解压至粘贴目标...",
                                    cancel_for_ui,
                                );
                                if let Ok(mut slot) = task_id_start.lock() {
                                    *slot = Some(tid);
                                }
                            });
                        })),
                        on_async_end: Some(Box::new(move |res| {
                            let _ = slint::invoke_from_event_loop(move || {
                                let (Some(app), Some(state)) =
                                    (weak_end.upgrade(), upgrade_ui_state())
                                else {
                                    return;
                                };
                                if let Some(tid) = task_id_end.lock().ok().and_then(|mut g| g.take())
                                {
                                    finish_task_bar(&app, &state, tid);
                                }
                                match res {
                                    Ok(()) => app.set_status_text(
                                        format!("剪贴板虚拟文件粘贴完成（共 {count} 个文件）")
                                            .into(),
                                    ),
                                    Err(err) => app.set_status_text(err.into()),
                                }
                            });
                        })),
                    };

                    match copy_virtual_entries_to_clipboard(items, hooks) {
                        Ok(()) => {
                            app.set_status_text(
                                format!(
                                    "已复制 {count} 个虚拟文件到剪贴板，可在资源管理器直接 Ctrl+V 粘贴"
                                )
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_status_text(format!("复制到剪贴板失败：{err}").into());
                        }
                    }
                }
                Err(msg) => {
                    app.set_status_text(msg.into());
                }
            }
        });
    }

    // start-drag-out(int) — True Zero-Temp Async Windows OLE Fast Drag-Out
    // (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` + `IDataObjectAsyncCapability` on COM MTA)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_start_drag_out(move |entry_index| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if entry_index < 0 {
                return;
            }
            match build_drag_out_items(&st, entry_index as u32) {
                Ok(items) => {
                    let count = items.len();
                    let cancel = CancelToken::new();
                    let async_task_id = Arc::new(Mutex::new(None::<u64>));
                    let task_id_start = Arc::clone(&async_task_id);
                    let task_id_end = Arc::clone(&async_task_id);
                    let weak_start = app.as_weak();
                    let weak_end = app.as_weak();
                    let cancel_for_ui = cancel.clone();

                    let hooks = DragOutAsyncHooks {
                        cancel,
                        on_async_start: Some(Box::new(move || {
                            let _ = slint::invoke_from_event_loop(move || {
                                let (Some(app), Some(state)) =
                                    (weak_start.upgrade(), upgrade_ui_state())
                                else {
                                    return;
                                };
                                let tid = register_task_with_token(
                                    &app,
                                    &state,
                                    format!("后台快速拖出（{count} 个文件）"),
                                    "正在通过异步 OLE 流式解压至目标位置...",
                                    cancel_for_ui,
                                );
                                if let Ok(mut slot) = task_id_start.lock() {
                                    *slot = Some(tid);
                                }
                            });
                        })),
                        on_async_end: Some(Box::new(move |res| {
                            let _ = slint::invoke_from_event_loop(move || {
                                let (Some(app), Some(state)) =
                                    (weak_end.upgrade(), upgrade_ui_state())
                                else {
                                    return;
                                };
                                if let Some(tid) = task_id_end.lock().ok().and_then(|mut g| g.take())
                                {
                                    finish_task_bar(&app, &state, tid);
                                }
                                match res {
                                    Ok(()) => app.set_status_text(
                                        format!("零临时文件异步拖出完成（共 {count} 个文件）")
                                            .into(),
                                    ),
                                    Err(err) => app.set_status_text(err.into()),
                                }
                            });
                        })),
                    };

                    match start_fast_drag_out(items, hooks) {
                        Ok(DragOutOutcome::AsyncStarted) => {
                            app.set_status_text(
                                format!("正在后台零临时文件拖出（共 {count} 个文件，可随时取消）")
                                    .into(),
                            );
                        }
                        Ok(DragOutOutcome::Dropped) => {
                            app.set_status_text(
                                format!("零临时文件快速拖出成功（共 {count} 个文件）").into(),
                            );
                        }
                        Ok(DragOutOutcome::Cancelled) => {
                            app.set_status_text("已取消拖出操作".into());
                        }
                        Err(err) => {
                            app.set_status_text(format!("快速拖出失败：{err}").into());
                        }
                    }
                }
                Err(msg) => {
                    app.set_status_text(msg.into());
                }
            }
        });
    }

    // test-archive-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_test_archive_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let active = st
                .borrow()
                .tabs
                .borrow()
                .active_tab()
                .map(|tab| (tab.archive_path.clone(), tab.password.clone()));
            if let Some((path, pwd)) = active {
                start_test_archive(&app, &st, path, pwd, None, false);
            }
        });
    }

    // smart-probe-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_smart_probe_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let vault_unlocked = st.borrow().vault.is_some();
            if !vault_unlocked {
                app.set_vault_status_message("请先解锁加密密码本以启用自动试密。".into());
                app.set_vault_dialog_open(true);
                return;
            }
            let active = st.borrow().tabs.borrow().active_tab().map(|tab| {
                (
                    tab.tab_id,
                    tab.archive_path.clone(),
                    tab.view.current_dir().to_string(),
                    tab.view.codepage(),
                )
            });
            if let Some((tab_id, path, dir, cp)) = active {
                start_open_archive(
                    &app,
                    &st,
                    path,
                    None,
                    None,
                    Some(tab_id),
                    Some(dir),
                    Some(cp),
                    true,
                );
            }
        });
    }

    // open-vault-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_vault_clicked(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let (vault_path, remember, auto_lock_minutes, vault_arc) = {
                let mut guard = st.borrow_mut();
                guard.last_activity_at = Instant::now();
                (
                    guard.settings.vault_path.clone(),
                    guard.settings.remember_vault_master,
                    guard.settings.vault_auto_lock_minutes,
                    guard.vault.clone(),
                )
            };
            let unlocked = vault_arc.is_some();
            app.set_vault_path(vault_path.into());
            app.set_vault_remember_in_keyring(remember);
            app.set_vault_auto_lock_minutes(auto_lock_minutes as i32);
            app.set_vault_unlocked(unlocked);
            app.set_vault_master_password("".into());
            app.set_vault_new_password("".into());
            app.set_vault_change_master_open(false);
            app.set_vault_current_master_password("".into());
            app.set_vault_new_master_password("".into());
            app.set_vault_confirm_master_password("".into());
            app.set_vault_dialog_open(true);

            // Fetch vault records asynchronously off the UI thread so Mutex<Connection> never stalls UI.
            if let Some(vault) = vault_arc {
                let weak_done = app.as_weak();
                let vault_check = Arc::clone(&vault);
                worker::vault_list_records_job(vault, move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                            return;
                        };
                        if !st
                            .borrow()
                            .vault
                            .as_ref()
                            .is_some_and(|v| Arc::ptr_eq(v, &vault_check))
                        {
                            return;
                        }
                        if let Ok(records) = result {
                            app.set_vault_records(format_vault_rows(&records));
                        }
                    });
                });
            }
        });
    }

    // open-settings-dialog()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_settings_dialog(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let snapshot = {
                let mut guard = st.borrow_mut();
                guard.last_activity_at = Instant::now();
                guard.settings.clone()
            };
            app.set_settings_conflict_policy_idx(conflict_mode_to_idx(snapshot.conflict_mode));
            app.set_settings_smart_extract(snapshot.smart_extract_default);
            app.set_settings_strip_redundant_dir(snapshot.strip_single_redundant_dir);
            app.set_settings_open_folder_after(snapshot.open_folder_after_extract);
            app.set_settings_vault_auto_lock_preset_idx(auto_lock_preset_idx_from_minutes(
                snapshot.vault_auto_lock_minutes,
            ));
            app.set_settings_vault_auto_lock_minutes_text(
                snapshot.vault_auto_lock_minutes.to_string().into(),
            );
            app.set_settings_error_message("".into());
            app.set_settings_dialog_open(true);
        });
    }

    // open-tools-dialog()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_tools_dialog(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(active_path) = st
                .borrow()
                .tabs
                .borrow()
                .active_tab()
                .map(|tab| tab.archive_path.to_string_lossy().into_owned())
            {
                if app.get_tools_par2_input_path().is_empty() {
                    app.set_tools_par2_input_path(active_path.clone().into());
                }
                if app.get_tools_repair_input_path().is_empty() {
                    app.set_tools_repair_input_path(active_path.clone().into());
                }
                if app.get_tools_hash_file_path().is_empty() {
                    app.set_tools_hash_file_path(active_path.clone().into());
                }
                if app.get_tools_recovery_archive_path().is_empty() {
                    app.set_tools_recovery_archive_path(active_path.clone().into());
                }
                if app.get_tools_diff_left_path().is_empty() {
                    app.set_tools_diff_left_path(active_path.clone().into());
                }
                if app.get_tools_grep_archive_path().is_empty() {
                    app.set_tools_grep_archive_path(active_path.into());
                }
            }
            sync_shell_status_to_ui(&app);
            app.set_tools_dialog_open(true);
        });
    }

    // cancel-task-clicked()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_cancel_task_clicked(move || {
            let waiting_batch = {
                let mut guard = st.borrow_mut();
                for task in &guard.active_tasks {
                    task.cancel.cancel();
                }
                if let Some(batch) = guard.active_shell_task.as_mut() {
                    batch.cancelled = true;
                }
                if guard.shell_task_waiting_for_vault {
                    guard.shell_task_waiting_for_vault = false;
                    guard.active_shell_task.take()
                } else {
                    None
                }
            };
            if let Some(app) = weak.upgrade() {
                if let Some(batch) = waiting_batch {
                    app.set_task_active(false);
                    finalize_shell_task_batch(&app, &st, batch);
                } else {
                    app.set_task_detail("正在安全中断任务...".into());
                }
            }
        });
    }
}

fn wire_navigation_and_selection_callbacks(app: &MainWindow, state: &SharedState) {
    // navigate-up()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_navigate_up(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let moved_up = st
                .borrow()
                .tabs
                .borrow_mut()
                .active_tab_mut()
                .is_some_and(|tab| tab.view.navigate_up());
            if moved_up {
                app.set_selected_row_index(-1);
                sync_tabs_and_active_view(&app, &st, false);
            } else {
                // At nested archive root: Backspace / Up returns cleanly to the outer archive.
                let is_nested = st
                    .borrow()
                    .tabs
                    .borrow()
                    .active_tab()
                    .is_some_and(|tab| tab.is_nested());
                if is_nested {
                    app.invoke_pop_nested_archive();
                }
            }
        });
    }

    // navigate-to-dir(string)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_navigate_to_dir(move |dir_path| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let changed = st
                .borrow()
                .tabs
                .borrow_mut()
                .active_tab_mut()
                .is_some_and(|tab| tab.view.navigate_to(dir_path.as_str()));
            if changed {
                app.set_selected_row_index(-1);
                sync_tabs_and_active_view(&app, &st, false);
            }
        });
    }

    // pop-nested-archive()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_pop_nested_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            invalidate_preview(&app, &st);
            invalidate_gallery(&app, &st);
            let popped_temps = {
                let mut guard = st.borrow_mut();
                let active_id = guard.tabs.borrow().active_tab_id();
                if let Some(tid) = active_id {
                    // Release child session handle BEFORE shedding child SecureTempDir on Windows!
                    if let Some(stack) = guard.sessions.get_mut(&tid) {
                        stack.pop_nested();
                    }
                    guard.image_cache.borrow_mut().purge_tab(tid);
                }
                guard.tabs.borrow_mut().pop_nested_in_active()
            };

            if let Some(temps) = popped_temps {
                for temp in temps {
                    spawn_background_temp_cleanup(temp);
                }
                app.set_selected_row_index(-1);
                sync_tabs_and_active_view(&app, &st, true);
                app.set_status_text("已返回外层归档（内层临时沙箱正在后台零覆写清理）".into());
            }
        });
    }

    // codepage-changed(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_codepage_changed(move |idx| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let cp = codepage_from_idx(idx);
            {
                let guard = st.borrow();
                if let Some(tab) = guard.tabs.borrow_mut().active_tab_mut() {
                    tab.view.set_codepage(cp);
                }
            }
            app.set_selected_row_index(-1);
            sync_tabs_and_active_view(&app, &st, true);
            app.set_status_text(format!("文件名编码已切换为：{}", cp.label()).into());
        });
    }

    // filter-changed(string)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_filter_changed(move |query| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let (visible_count, file_model) = {
                let guard = st.borrow();
                let mut tm = guard.tabs.borrow_mut();
                let count = if let Some(tab) = tm.active_tab_mut() {
                    tab.view.set_filter(query.to_string(), false);
                    tab.view.row_count()
                } else {
                    0
                };
                (count, Rc::clone(&guard.file_model))
            };
            app.set_selected_row_index(-1);
            file_model.notify_reset();
            if !query.trim().is_empty() {
                app.set_status_text(format!("过滤结果：{visible_count} 项").into());
            }
        });
    }

    // sort-by-column(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sort_by_column(move |col_id| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let col = sort_col_from_idx(col_id);
            let (new_col, new_asc, file_model) = {
                let guard = st.borrow();
                let mut tm = guard.tabs.borrow_mut();
                let info = if let Some(tab) = tm.active_tab_mut() {
                    tab.view.toggle_sort(col);
                    (
                        sort_col_to_idx(tab.view.sort_col()),
                        tab.view.sort_order() == SortOrder::Asc,
                    )
                } else {
                    (0, true)
                };
                (info.0, info.1, Rc::clone(&guard.file_model))
            };
            app.set_sort_column(new_col);
            app.set_sort_ascending(new_asc);
            file_model.notify_reset();
        });
    }

    // select-row(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_row(move |row_idx| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if row_idx < 0 {
                return;
            }
            let r = row_idx as usize;
            let now = Instant::now();
            let file_model = {
                let mut guard = st.borrow_mut();
                // Double-clicking a FileListRow fires `clicked` twice before `double-clicked`.
                // Preserve selection on the rapid 2nd click of the same row so opening/previewing
                // does not immediately deselect the row.
                let is_rapid_repeat = guard
                    .last_row_click
                    .is_some_and(|(prev_r, at)| prev_r == r && now.duration_since(at) <= Duration::from_millis(500));
                guard.last_row_click = Some((r, now));
                if let Some(tab) = guard.tabs.borrow_mut().active_tab_mut() {
                    let already_selected = tab.view.get_row(r).is_some_and(|row| row.selected);
                    if !(is_rapid_repeat && already_selected) {
                        tab.view.toggle_select(r);
                    }
                }
                Rc::clone(&guard.file_model)
            };
            app.set_selected_row_index(row_idx);
            file_model.notify_row_changed(r);
            sync_selection_badges(&app, &st);
        });
    }

    // activate-row(int)
    let activate_row_impl = |app: &MainWindow, st: &SharedState, row_idx: i32| {
        if row_idx < 0 {
            return;
        }
        enum Action {
            EnterDir(String),
            OpenNested(ArchiveEntry),
            Preview(ArchiveEntry),
            RejectSymlink(String),
        }

        let action = {
            let guard = st.borrow();
            let tm = guard.tabs.borrow();
            tm.active_tab().and_then(|tab| {
                let node = tab.view.get_node(row_idx as usize)?;
                if node.is_dir {
                    return Some(Action::EnterDir(node.full_path.clone()));
                }
                if node.is_symlink {
                    return Some(Action::RejectSymlink(node.full_path.clone()));
                }
                let entry_idx = node.entry_index?;
                let entry = tab.view.entry_by_index(entry_idx)?.clone();
                if is_nested_archive_entry(&node.name) {
                    Some(Action::OpenNested(entry))
                } else {
                    Some(Action::Preview(entry))
                }
            })
        };

        match action {
            Some(Action::EnterDir(dir)) => {
                let changed = st
                    .borrow()
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .is_some_and(|tab| tab.view.navigate_to(&dir));
                if changed {
                    app.set_selected_row_index(-1);
                    sync_tabs_and_active_view(app, st, false);
                }
            }
            Some(Action::OpenNested(entry)) => {
                start_nested_open(app, st, entry, None, None, false);
            }
            Some(Action::Preview(entry)) => {
                open_preview_for_entry(app, st, entry, false);
            }
            Some(Action::RejectSymlink(path)) => {
                app.set_status_text(
                    format!("安全拦截：已禁止直接打开符号链接条目 {path}").into(),
                );
            }
            None => {}
        }
    };

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_activate_row(move |row_idx| {
            if let Some(app) = weak.upgrade() {
                activate_row_impl(&app, &st, row_idx);
            }
        });
    }

    // select-prev-row() & select-next-row()
    let move_focus_row = |app: &MainWindow, st: &SharedState, delta: i32| {
        if app.get_gallery_mode() {
            let gallery_model = {
                let mut guard = st.borrow_mut();
                let total = guard.gallery_model.item_count() as i32;
                if total == 0 {
                    return;
                }
                let cur_pos = guard
                    .gallery
                    .selected_entry_index
                    .and_then(|idx| guard.gallery_model.pos_of_entry(idx))
                    .map(|p| p as i32);
                let next_pos = match cur_pos {
                    None => {
                        if delta >= 0 {
                            0
                        } else {
                            total - 1
                        }
                    }
                    Some(p) => (p + delta).clamp(0, total - 1),
                };
                if let Some(next_entry) = guard.gallery_model.entry_index_at_pos(next_pos as usize) {
                    guard.gallery.selected_entry_index = Some(next_entry);
                    if let Some(tab) = guard.tabs.borrow_mut().active_tab_mut() {
                        tab.view.clear_selection();
                        tab.view.toggle_select_entry(next_entry);
                    }
                    guard.gallery_model.clear_all_selections();
                    guard.gallery_model.set_selected(next_entry, true);
                }
                Rc::clone(&guard.gallery_model)
            };
            let _ = gallery_model;
            sync_selection_badges(app, st);
            return;
        }

        let prev_idx = app.get_selected_row_index();
        let (next_idx, need_full_reset, file_model) = {
            let guard = st.borrow();
            let mut tm = guard.tabs.borrow_mut();
            let (next, full_reset) = if let Some(tab) = tm.active_tab_mut() {
                let count = tab.view.row_count() as i32;
                if count == 0 {
                    (None, false)
                } else {
                    let prev_sel_count = tab.view.selected_count();
                    let next = if prev_idx < 0 {
                        if delta >= 0 { 0 } else { count - 1 }
                    } else {
                        (prev_idx + delta).clamp(0, count - 1)
                    };
                    tab.view.clear_selection();
                    tab.view.toggle_select(next as usize);
                    // Only reset if multiple rows were previously highlighted; otherwise use O(1) row_changed!
                    (Some(next), prev_sel_count > 1)
                }
            } else {
                (None, false)
            };
            (next, full_reset, Rc::clone(&guard.file_model))
        };
        if let Some(idx) = next_idx {
            app.set_selected_row_index(idx);
            if need_full_reset {
                file_model.notify_reset();
            } else {
                if prev_idx >= 0 && prev_idx != idx {
                    file_model.notify_row_changed(prev_idx as usize);
                }
                file_model.notify_row_changed(idx as usize);
            }
            sync_selection_badges(app, st);
        }
    };

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_prev_row(move || {
            if let Some(app) = weak.upgrade() {
                move_focus_row(&app, &st, -1);
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_next_row(move || {
            if let Some(app) = weak.upgrade() {
                move_focus_row(&app, &st, 1);
            }
        });
    }

    // open-selected-entry()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_selected_entry(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if app.get_gallery_mode() {
                let entry = {
                    let guard = st.borrow();
                    let tm = guard.tabs.borrow();
                    tm.active_tab().and_then(|tab| {
                        let target_idx = guard
                            .gallery
                            .selected_entry_index
                            .or_else(|| tab.view.image_entry_indices().first().copied())?;
                        tab.view.entry_by_index(target_idx).cloned()
                    })
                };
                if let Some(entry) = entry {
                    open_preview_for_entry(&app, &st, entry, false);
                }
                return;
            }
            let row = app.get_selected_row_index();
            if row >= 0 {
                activate_row_impl(&app, &st, row);
            }
        });
    }

    // quick-look-selected()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_quick_look_selected(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let entry = {
                let guard = st.borrow();
                let tm = guard.tabs.borrow();
                tm.active_tab().and_then(|tab| {
                    if app.get_gallery_mode() {
                        let target_idx = guard
                            .gallery
                            .selected_entry_index
                            .or_else(|| tab.view.image_entry_indices().first().copied())?;
                        return tab.view.entry_by_index(target_idx).cloned();
                    }
                    let row = app.get_selected_row_index();
                    let entry_idx = if row >= 0 {
                        tab.view.get_node(row as usize).and_then(|n| n.entry_index)
                    } else {
                        None
                    }
                    .or_else(|| tab.view.selected_indices_vec().first().copied())?;
                    tab.view.entry_by_index(entry_idx).cloned()
                })
            };
            if let Some(entry) = entry {
                open_preview_for_entry(&app, &st, entry, false);
            } else {
                app.set_status_text("请先选择一个文件条目再按 Space 快速预览".into());
            }
        });
    }

    // select-gallery-entry(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_gallery_entry(move |entry_index| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if entry_index < 0 {
                return;
            }
            let target = entry_index as u32;
            let (selected_now, gallery_model) = {
                let mut guard = st.borrow_mut();
                guard.gallery.selected_entry_index = Some(target);
                let sel = guard
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .is_some_and(|tab| tab.view.toggle_select_entry(target));
                (sel, Rc::clone(&guard.gallery_model))
            };
            gallery_model.set_selected(target, selected_now);
            sync_selection_badges(&app, &st);
        });
    }

    // open-gallery-entry(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_gallery_entry(move |entry_index| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if entry_index < 0 {
                return;
            }
            let entry = st
                .borrow()
                .tabs
                .borrow()
                .active_tab()
                .and_then(|tab| tab.view.entry_by_index(entry_index as u32).cloned());
            if let Some(entry) = entry {
                st.borrow_mut().gallery.selected_entry_index = Some(entry.index);
                open_preview_for_entry(&app, &st, entry, false);
            }
        });
    }

    // gallery-columns-changed(int)
    {
        let st = Rc::clone(state);
        app.on_gallery_columns_changed(move |cols| {
            let model = Rc::clone(&st.borrow().gallery_model);
            model.set_columns(cols.max(1) as usize);
        });
    }
}

fn wire_preview_callbacks(app: &MainWindow, state: &SharedState) {
    // preview-close()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_close(move || {
            if let Some(app) = weak.upgrade() {
                invalidate_preview(&app, &st);
            }
        });
    }

    // preview-prev() & preview-next()
    let step_preview_image = |app: &MainWindow, st: &SharedState, delta: isize| {
        let next_entry = {
            let guard = st.borrow();
            let Some(pos) = guard.preview.current_image_pos else {
                return;
            };
            let target_pos = pos as isize + delta;
            if target_pos < 0 || target_pos as usize >= guard.preview.image_indices.len() {
                return;
            }
            let next_idx = guard.preview.image_indices[target_pos as usize];
            let tm = guard.tabs.borrow();
            tm.active_tab()
                .and_then(|tab| tab.view.entry_by_index(next_idx).cloned())
        };
        if let Some(entry) = next_entry {
            open_preview_for_entry(app, st, entry, false);
        }
    };

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_prev(move || {
            if let Some(app) = weak.upgrade() {
                step_preview_image(&app, &st, -1);
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_next(move || {
            if let Some(app) = weak.upgrade() {
                step_preview_image(&app, &st, 1);
            }
        });
    }

    // preview-zoom-in / out / reset
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_zoom_in(move || {
            if let Some(app) = weak.upgrade() {
                let next = (app.get_preview_zoom_percent() + 25).min(400);
                st.borrow_mut().preview.zoom_percent = next;
                app.set_preview_zoom_percent(next);
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_zoom_out(move || {
            if let Some(app) = weak.upgrade() {
                let next = (app.get_preview_zoom_percent() - 25).max(25);
                st.borrow_mut().preview.zoom_percent = next;
                app.set_preview_zoom_percent(next);
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_zoom_reset(move || {
            if let Some(app) = weak.upgrade() {
                st.borrow_mut().preview.zoom_percent = 100;
                app.set_preview_zoom_percent(100);
            }
        });
    }

    // preview-toggle-hex()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_toggle_hex(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let current = {
                let guard = st.borrow();
                guard
                    .preview
                    .entry
                    .clone()
                    .map(|e| (e, !guard.preview.force_hex))
            };
            if let Some((entry, next_force_hex)) = current {
                open_preview_for_entry(&app, &st, entry, next_force_hex);
            }
        });
    }

    // preview-open-external() — Safe temp extraction preserving OS MotW + background shred on tab close
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_preview_open_external(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                return;
            };
            let target = {
                let guard = st.borrow();
                let entry = guard.preview.entry.clone();
                let tm = guard.tabs.borrow();
                tm.active_tab().and_then(|tab| {
                    entry.map(|e| (tab.tab_id, tab.archive_path.clone(), tab.password.clone(), e))
                })
            };
            let Some((tab_id, archive_path, password, entry)) = target else {
                return;
            };
            if entry.is_dir || entry.is_symlink {
                app.set_status_text("安全拦截：无法外部打开目录或符号链接".into());
                return;
            }
            app.set_status_text(format!("正在安全提取以使用外部程序打开：{}", entry.path).into());

            let weak_done = app.as_weak();
            let _ = std::thread::Builder::new()
                .name("sealbox-external-open".into())
                .spawn(move || {
                    let result = (|| -> sealbox_core::Result<(SecureTempDir, PathBuf)> {
                        let clean_rel = sanitize_archive_path(&entry.path)?;
                        let leaf = clean_rel
                            .file_name()
                            .and_then(|n| n.to_str())
                            .ok_or_else(|| SealBoxError::UnsafePath(entry.path.clone()))?
                            .to_string();
                        let temp_dir = SecureTempDir::with_prefix("preview")?;
                        let out_dir = temp_dir.path().to_string_lossy().into_owned();
                        let opts = ExtractOptions {
                            output_dir: out_dir,
                            selected_indices: vec![entry.index],
                            conflict_policy: ConflictPolicy::Overwrite,
                            preserve_paths: false,
                            threads: 0,
                            max_total_uncompressed_bytes: Some(MAX_EXTERNAL_PREVIEW_BYTES),
                            filter_junk: false,
                        };
                        let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
                        let cancel = CancelToken::new();
                        engine.extract(
                            &source,
                            password.as_ref().map(SecretPassword::expose),
                            &opts,
                            &cancel,
                            &|_| {},
                        )?;
                        let extracted = temp_dir.path().join(&leaf);
                        if !extracted.is_file() {
                            return Err(SealBoxError::NotFound(format!(
                                "extracted external preview file missing: {leaf}"
                            )));
                        }
                        Ok((temp_dir, extracted))
                    })();

                    let _ = slint::invoke_from_event_loop(move || {
                        let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                            if let Ok((temp_dir, _)) = result {
                                spawn_background_temp_cleanup(temp_dir);
                            }
                            return;
                        };
                        match result {
                            Ok((temp_dir, file_path)) => {
                                let open_res = shell_open_path(&file_path);
                                {
                                    let mut guard = st.borrow_mut();
                                    if let Some(stack) = guard.sessions.get_mut(&tab_id) {
                                        stack.external_temps.push(temp_dir);
                                    } else {
                                        spawn_background_temp_cleanup(temp_dir);
                                    }
                                }
                                match open_res {
                                    Ok(()) => app.set_status_text(
                                        format!("已使用系统程序打开：{}", file_path.display())
                                            .into(),
                                    ),
                                    Err(err) => app.set_status_text(
                                        format!("外部打开失败：{err}").into(),
                                    ),
                                }
                            }
                            Err(err) => {
                                app.set_status_text(format!("提取外部预览文件失败：{err}").into());
                            }
                        }
                    });
                });
        });
    }
}

fn wire_compress_dialog_callbacks(app: &MainWindow, state: &SharedState) {
    // compress-close()
    {
        let weak = app.as_weak();
        app.on_compress_close(move || {
            if let Some(app) = weak.upgrade() {
                app.set_compress_password("".into());
                app.set_compress_dialog_open(false);
            }
        });
    }

    // compress-pick-inputs-files()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_pick_inputs_files(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(files) = FileDialog::new().set_title("选择待压缩的文件").pick_files() {
                if files.is_empty() {
                    return;
                }
                let (_, _, ext) = format_from_compress_idx(app.get_compress_format_idx());
                let summary = summarize_paths(&files);
                let suggested = unique_output_path(&suggest_archive_output_path(&files, ext));
                st.borrow_mut().compress_inputs = files;
                app.set_compress_input_summary(summary.into());
                if app.get_compress_output_path().trim().is_empty() {
                    app.set_compress_output_path(suggested.to_string_lossy().into_owned().into());
                }
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-pick-inputs-folder()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_pick_inputs_folder(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(folder) = FileDialog::new().set_title("选择待压缩的文件夹").pick_folder() {
                let inputs = vec![folder];
                let (_, _, ext) = format_from_compress_idx(app.get_compress_format_idx());
                let summary = summarize_paths(&inputs);
                let suggested = unique_output_path(&suggest_archive_output_path(&inputs, ext));
                st.borrow_mut().compress_inputs = inputs;
                app.set_compress_input_summary(summary.into());
                if app.get_compress_output_path().trim().is_empty() {
                    app.set_compress_output_path(suggested.to_string_lossy().into_owned().into());
                }
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-pick-output-path()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_pick_output_path(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let (_, _, ext) = format_from_compress_idx(app.get_compress_format_idx());
            let mut dialog = FileDialog::new()
                .set_title("选择输出归档路径")
                .add_filter("归档文件", &[ext])
                .add_filter("所有文件", &["*"]);
            let cur = app.get_compress_output_path().to_string();
            if !cur.trim().is_empty() {
                let p = PathBuf::from(cur.trim());
                if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
                    dialog = dialog.set_directory(parent);
                }
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    dialog = dialog.set_file_name(name);
                }
            }
            if let Some(path) = dialog.save_file() {
                app.set_compress_output_path(path.to_string_lossy().into_owned().into());
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-pick-keyfile()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_pick_keyfile(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 2FA 密钥文件")
                .add_filter("SealBox 密钥文件", &["sbkey"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_compress_keyfile_path(path.to_string_lossy().into_owned().into());
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-apply-preset(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_apply_preset(move |idx| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let preset = st.borrow().presets.get(idx.max(0) as usize).cloned();
            if let Some(preset) = preset {
                apply_preset_to_compress_dialog(&app, &preset, idx);
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-refresh-cli-preview()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_refresh_cli_preview(move || {
            if let Some(app) = weak.upgrade() {
                refresh_compress_cli_preview(&app, &st);
            }
        });
    }

    // compress-start()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_compress_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let inputs = st.borrow().compress_inputs.clone();
            if inputs.is_empty() {
                app.set_status_text("请先选择至少一个待压缩的文件或文件夹".into());
                return;
            }
            let out_str = app.get_compress_output_path().to_string();
            let trimmed_out = out_str.trim();
            if trimmed_out.is_empty() {
                app.set_status_text("请指定输出归档文件路径".into());
                return;
            }

            let raw_pwd = app.get_compress_password().to_string();
            app.set_compress_password("".into());
            let password = if raw_pwd.is_empty() {
                None
            } else {
                Some(SecretPassword::new(raw_pwd))
            };

            let keyfile_str = app.get_compress_keyfile_path().to_string();
            let keyfile_path = (!keyfile_str.trim().is_empty())
                .then(|| PathBuf::from(keyfile_str.trim()));

            let (format, sfx_flavor, _) = format_from_compress_idx(app.get_compress_format_idx());
            let method = method_from_idx(app.get_compress_method_idx());
            let level = Some(app.get_compress_level().clamp(0, 9) as u32);
            let comment_str = app.get_compress_comment().to_string();
            let comment = (!comment_str.trim().is_empty()).then_some(comment_str);

            let options = CompressOptions {
                format,
                method,
                level,
                threads: 0,
                password,
                encrypt_headers: app.get_compress_encrypt_headers(),
                solid: app.get_compress_solid(),
                volume_size_bytes: parse_volume_size_mb(&app.get_compress_volume_size_mb()),
                comment,
                ..CompressOptions::default()
            };

            let req = worker::CompressRequest {
                output_path: PathBuf::from(trimmed_out),
                inputs,
                options,
                filter: FilterOptions {
                    exclude_os_junk: app.get_compress_exclude_junk(),
                    respect_gitignore: app.get_compress_respect_gitignore(),
                    ..FilterOptions::default()
                },
                high_speed_mode: app.get_compress_high_speed(),
                keyfile_path,
                sfx_flavor,
                sfx_stub_path: None,
                verify_sfx: true,
            };

            let strip_metadata = app.get_compress_strip_metadata();
            let deterministic = app.get_compress_deterministic();

            app.set_compress_dialog_open(false);
            if strip_metadata || deterministic {
                start_reproducible_compress_job(&app, &st, req, strip_metadata, deterministic);
            } else {
                start_compress_job(&app, &st, req);
            }
        });
    }
}

fn wire_vault_and_banner_callbacks(app: &MainWindow, state: &SharedState) {
    // save-password-confirm()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_save_password_confirm(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let (vault, pending) = {
                let mut guard = st.borrow_mut();
                guard.last_activity_at = Instant::now();
                (guard.vault.clone(), guard.pending_save_password.take())
            };
            app.set_save_password_banner_visible(false);
            let (Some(vault), Some(pending)) = (vault, pending) else {
                app.set_status_text("密码本未解锁，无法保存密码".into());
                return;
            };
            let label = app.get_save_password_label().trim().to_string();
            let label = if label.is_empty() {
                pending.suggested_label
            } else {
                label
            };
            let req = worker::VaultSaveDiscoveredRequest {
                suggested_label: label,
                secret: pending.secret,
                tags: Vec::new(),
            };
            let weak_done = app.as_weak();
            let vault_check = Arc::clone(&vault);
            worker::vault_save_discovered_job(vault, req, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    match result {
                        Ok(saved) => {
                            if let Some(st) = upgrade_ui_state() {
                                let same_vault = st
                                    .borrow()
                                    .vault
                                    .as_ref()
                                    .is_some_and(|v| Arc::ptr_eq(v, &vault_check));
                                if same_vault {
                                    st.borrow_mut().last_activity_at = Instant::now();
                                    app.set_vault_records(format_vault_rows(&saved.records));
                                }
                            }
                            app.set_status_text(
                                if saved.inserted {
                                    format!("已加密保存该密码至本地密码本 (#{})", saved.record_id)
                                } else {
                                    format!(
                                        "密码本中已存在相同密码 (#{})，已更新命中统计",
                                        saved.record_id
                                    )
                                }
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_status_text(format!("保存密码失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    // save-password-dismiss()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_save_password_dismiss(move || {
            st.borrow_mut().pending_save_password = None;
            if let Some(app) = weak.upgrade() {
                app.set_save_password_label("".into());
                app.set_save_password_banner_visible(false);
            }
        });
    }

    // vault-close()
    {
        let weak = app.as_weak();
        app.on_vault_close(move || {
            if let Some(app) = weak.upgrade() {
                app.set_vault_master_password("".into());
                app.set_vault_new_password("".into());
                app.set_vault_change_master_open(false);
                app.set_vault_current_master_password("".into());
                app.set_vault_new_master_password("".into());
                app.set_vault_confirm_master_password("".into());
                app.set_vault_dialog_open(false);
            }
        });
    }

    // vault-pick-path()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_pick_path(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择本地加密密码本文件 (.sbvault)")
                .add_filter("SealBox 密码本", &["sbvault"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                let path_str = path.to_string_lossy().into_owned();
                {
                    let mut guard = st.borrow_mut();
                    guard.settings.vault_path = path_str.clone();
                    guard.last_activity_at = Instant::now();
                    save_settings_async(guard.settings.clone());
                }
                app.set_vault_path(path_str.into());
                lock_vault_state(&app, &st, "已切换密码本路径，请输入主密码解锁。", None);
            }
        });
    }

    // vault-unlock()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_unlock(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            touch_activity(&st);
            let raw_master = app.get_vault_master_password().to_string();
            app.set_vault_master_password("".into());
            if raw_master.is_empty() {
                app.set_vault_status_message("请输入密码本主密码。".into());
                return;
            }
            let path_str = app.get_vault_path().trim().to_string();
            let vault_path = if path_str.is_empty() {
                settings::default_vault_path()
            } else {
                PathBuf::from(&path_str)
            };
            let remember = app.get_vault_remember_in_keyring();
            {
                let mut guard = st.borrow_mut();
                guard.settings.vault_path = vault_path.to_string_lossy().into_owned();
                guard.settings.remember_vault_master = remember;
                save_settings_async(guard.settings.clone());
            }
            app.set_vault_path(vault_path.to_string_lossy().into_owned().into());
            trigger_vault_unlock(
                &app,
                vault_path,
                SecretPassword::new(raw_master),
                remember,
                false,
            );
        });
    }

    // vault-lock()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_lock(move || {
            if let Some(app) = weak.upgrade() {
                lock_vault_state(&app, &st, "密码本已锁定，内存中的主密钥已清零。", None);
            } else {
                let mut guard = st.borrow_mut();
                guard.vault = None;
                guard.vault_master_secret = None;
                guard.pending_save_password = None;
            }
        });
    }

    // vault-add-password()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_add_password(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            touch_activity(&st);
            let Some(vault) = st.borrow().vault.clone() else {
                app.set_vault_status_message("密码本尚未解锁。".into());
                return;
            };
            let label = app.get_vault_new_label().trim().to_string();
            let raw_pwd = app.get_vault_new_password().to_string();
            app.set_vault_new_password("".into());
            if label.is_empty() || raw_pwd.is_empty() {
                app.set_vault_status_message("请填写标签名称和密码。".into());
                return;
            }
            let tags: Vec<String> = app
                .get_vault_new_tags()
                .split([',', '，'])
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(String::from)
                .collect();
            let priority: i32 = app.get_vault_new_priority().trim().parse().unwrap_or(0);
            let secret = SecretPassword::new(raw_pwd);

            let weak_done = app.as_weak();
            let vault_check = Arc::clone(&vault);
            let _ = std::thread::Builder::new()
                .name("sealbox-vault-add".into())
                .spawn(move || {
                    let res = (|| -> sealbox_core::Result<Vec<PasswordRecord>> {
                        vault.upsert_password(&label, &secret, &tags, priority)?;
                        vault.list_records()
                    })();
                    let _ = slint::invoke_from_event_loop(move || {
                        let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                            return;
                        };
                        let same_vault = st
                            .borrow()
                            .vault
                            .as_ref()
                            .is_some_and(|v| Arc::ptr_eq(v, &vault_check));
                        match res {
                            Ok(records) if same_vault => {
                                st.borrow_mut().last_activity_at = Instant::now();
                                app.set_vault_records(format_vault_rows(&records));
                                app.set_vault_new_label("".into());
                                app.set_vault_new_tags("".into());
                                app.set_vault_new_priority("0".into());
                                app.set_vault_status_message(
                                    format!("已加密添加条目，当前共 {} 条记录。", records.len())
                                        .into(),
                                );
                            }
                            Ok(_) => {}
                            Err(err) if same_vault => {
                                app.set_vault_status_message(format!("添加失败：{err}").into());
                            }
                            Err(_) => {}
                        }
                    });
                });
        });
    }

    // vault-delete-password(int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_delete_password(move |id| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            touch_activity(&st);
            let Some(vault) = st.borrow().vault.clone() else {
                return;
            };
            let weak_done = app.as_weak();
            let vault_check = Arc::clone(&vault);
            let _ = std::thread::Builder::new()
                .name("sealbox-vault-del".into())
                .spawn(move || {
                    let res = (|| -> sealbox_core::Result<Vec<PasswordRecord>> {
                        vault.delete_password(i64::from(id))?;
                        vault.list_records()
                    })();
                    let _ = slint::invoke_from_event_loop(move || {
                        let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                            return;
                        };
                        let same_vault = st
                            .borrow()
                            .vault
                            .as_ref()
                            .is_some_and(|v| Arc::ptr_eq(v, &vault_check));
                        match res {
                            Ok(records) if same_vault => {
                                st.borrow_mut().last_activity_at = Instant::now();
                                app.set_vault_records(format_vault_rows(&records));
                                app.set_vault_status_message(
                                    format!("已删除条目，剩余 {} 条记录。", records.len()).into(),
                                );
                            }
                            Ok(_) => {}
                            Err(err) if same_vault => {
                                app.set_vault_status_message(format!("删除失败：{err}").into());
                            }
                            Err(_) => {}
                        }
                    });
                });
        });
    }

    // vault-pick-sync-dir()
    {
        let weak = app.as_weak();
        app.on_vault_pick_sync_dir(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(dir) = FileDialog::new()
                .set_title("选择跨设备同步共享目录（OneDrive / iCloud / Syncthing / 局域网）")
                .pick_folder()
            {
                app.set_vault_sync_dir(dir.to_string_lossy().into_owned().into());
            }
        });
    }

    // vault-sync-now()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_sync_now(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let sync_dir = app.get_vault_sync_dir().trim().to_string();
            if sync_dir.is_empty() {
                app.set_vault_status_message("请先选择共享同步文件夹。".into());
                return;
            }
            let (vault, master_pwd, local_path) = {
                let mut guard = st.borrow_mut();
                guard.last_activity_at = Instant::now();
                (
                    guard.vault.clone(),
                    guard.vault_master_secret.clone(),
                    PathBuf::from(&guard.settings.vault_path),
                )
            };
            let Some(master_password) = master_pwd else {
                app.set_vault_status_message("请先解锁密码本再执行双向加密同步。".into());
                return;
            };

            app.set_vault_status_message("正在执行端到端加密双向合并同步...".into());
            let req = worker::VaultSyncRequest {
                local_vault_path: local_path,
                master_password,
                remote_dir: PathBuf::from(sync_dir),
                remote_filename: None,
            };

            let weak_done = app.as_weak();
            let vault_check = vault.clone();
            worker::vault_sync_job(vault, req, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                        return;
                    };
                    let same_vault = match (&vault_check, &st.borrow().vault) {
                        (Some(expected), Some(current)) => Arc::ptr_eq(expected, current),
                        _ => false,
                    };
                    match result {
                        Ok(synced) if same_vault => {
                            st.borrow_mut().last_activity_at = Instant::now();
                            if let Some(recs) = synced.refreshed_records {
                                app.set_vault_records(format_vault_rows(&recs));
                            }
                            app.set_vault_status_message(
                                format!(
                                    "同步完成 → {}（新增 {} · 本地更新 {} · 远端更新 {} · 墓碑 {} · 未变 {}）",
                                    synced.remote_path.display(),
                                    synced.stats.inserted,
                                    synced.stats.updated_local,
                                    synced.stats.updated_remote,
                                    synced.stats.tombstones_applied,
                                    synced.stats.unchanged
                                )
                                .into(),
                            );
                        }
                        Ok(_) => {}
                        Err(err) if same_vault => {
                            app.set_vault_status_message(format!("同步失败：{err}").into());
                        }
                        Err(_) => {}
                    }
                });
            });
        });
    }

    // vault-generate-keyfile()
    {
        let weak = app.as_weak();
        app.on_vault_generate_keyfile(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(out_path) = FileDialog::new()
                .set_title("保存 2FA 随机密钥文件 (.sbkey)")
                .set_file_name("sealbox.sbkey")
                .add_filter("SealBox 密钥文件", &["sbkey"])
                .add_filter("所有文件", &["*"])
                .save_file()
            else {
                return;
            };
            app.set_vault_status_message("正在使用 CSPRNG 生成 4096 字节 2FA 密钥文件...".into());
            let req = worker::KeygenRequest {
                output_path: out_path,
                size_bytes: 4096,
            };
            let weak_done = app.as_weak();
            worker::keygen_job(req, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    match result {
                        Ok(done) => {
                            let msg = format!(
                                "已生成 2FA 密钥文件：{}（{} B，SHA-256 指纹：{}）",
                                done.output_path.display(),
                                done.size_bytes,
                                done.fingerprint
                            );
                            app.set_vault_status_message(msg.clone().into());
                            app.set_status_text(msg.into());
                        }
                        Err(err) => {
                            app.set_vault_status_message(format!("生成密钥文件失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    // vault-change-master-password() — Atomic Argon2id + AES-256-GCM master password rotation
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_change_master_password(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            // Read and IMMEDIATELY clear all Slint password properties before any validation path.
            let current_secret = SecretPassword::new(app.get_vault_current_master_password().to_string());
            let new_secret = SecretPassword::new(app.get_vault_new_master_password().to_string());
            let confirm_secret = SecretPassword::new(app.get_vault_confirm_master_password().to_string());
            app.set_vault_current_master_password("".into());
            app.set_vault_new_master_password("".into());
            app.set_vault_confirm_master_password("".into());

            if app.get_vault_busy() {
                return;
            }

            let vault_ctx = {
                let mut guard = st.borrow_mut();
                guard.last_activity_at = Instant::now();
                guard.vault.clone().map(|v| {
                    (
                        v,
                        PathBuf::from(&guard.settings.vault_path),
                        guard.settings.remember_vault_master,
                    )
                })
            };
            let Some((vault, vault_path, remember_in_keyring)) = vault_ctx else {
                app.set_vault_status_message("密码本尚未解锁，无法修改主密码。".into());
                return;
            };

            if current_secret.is_empty() {
                app.set_vault_status_message("请输入当前主密码。".into());
                return;
            }
            if new_secret.is_empty() {
                app.set_vault_status_message("新主密码不能为空。".into());
                return;
            }
            if new_secret.expose() != confirm_secret.expose() {
                app.set_vault_status_message("两次输入的新主密码不一致，请重新输入。".into());
                return;
            }
            drop(confirm_secret);

            app.set_vault_busy(true);
            app.set_vault_status_message("正在重新派生主密钥并原子重加密密码本...".into());

            let req = worker::VaultChangeMasterRequest {
                current_master: current_secret,
                new_master: new_secret.clone(),
            };
            let new_master_for_keyring = new_secret.clone();
            let new_master_for_state = new_secret;
            let vault_check = Arc::clone(&vault);
            let weak_done = app.as_weak();

            worker::vault_change_master_job(vault, req, move |result| {
                // Update OS keyring ONLY AFTER `change_master_password` succeeds on disk and
                // ONLY when `remember_vault_master` is enabled in AppSettings.
                let keyring_update: Option<bool> = if result.is_ok() && remember_in_keyring {
                    let keyring_id = vault_keyring_id(&vault_path);
                    let ok = WindowsCredentialKeyring::new()
                        .store_master_key(&keyring_id, &new_master_for_keyring)
                        .is_ok();
                    Some(ok)
                } else {
                    None
                };
                drop(new_master_for_keyring);

                let _ = slint::invoke_from_event_loop(move || {
                    let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                        return;
                    };
                    app.set_vault_busy(false);
                    let same_vault = st
                        .borrow()
                        .vault
                        .as_ref()
                        .is_some_and(|v| Arc::ptr_eq(v, &vault_check));

                    match result {
                        Ok(()) => {
                            if same_vault {
                                let mut guard = st.borrow_mut();
                                guard.vault_master_secret = Some(new_master_for_state);
                                guard.last_activity_at = Instant::now();
                            }
                            app.set_vault_change_master_open(false);
                            let msg = match keyring_update {
                                Some(true) => {
                                    "主密码已更新，所有记录已完成重加密，并已同步至系统凭据库。"
                                }
                                Some(false) => {
                                    "主密码已更新并完成重加密，但更新系统凭据库失败；下次解锁请手动输入新主密码。"
                                }
                                None => "主密码已更新，所有密码本记录已完成重加密。",
                            };
                            app.set_vault_status_message(msg.into());
                            app.set_status_text(msg.into());
                        }
                        Err(SealBoxError::InvalidPassword) => {
                            if same_vault {
                                app.set_vault_status_message("当前主密码不正确，未修改密码本。".into());
                            }
                        }
                        Err(err) => {
                            if same_vault {
                                app.set_vault_status_message(format!("修改主密码失败：{err}").into());
                            }
                        }
                    }
                });
            });
        });
    }

    // vault-import-passwords() — Batch import from .txt / .csv / .json off the UI thread
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_import_passwords(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if app.get_vault_busy() {
                return;
            }
            touch_activity(&st);
            let Some(vault) = st.borrow().vault.clone() else {
                app.set_vault_status_message("密码本尚未解锁，无法批量导入。".into());
                return;
            };
            let Some(file_path) = FileDialog::new()
                .set_title("选择要批量导入的密码文件 (.txt / .csv / .json)")
                .add_filter("密码导入文件", &["txt", "csv", "json"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            else {
                return;
            };

            touch_activity(&st);
            app.set_vault_busy(true);
            app.set_vault_status_message("正在安全解析并加密导入密码文件...".into());

            let req = worker::VaultImportRequest {
                file_path,
                format: VaultImportFormat::Auto,
                default_tag: None,
            };
            let vault_check = Arc::clone(&vault);
            let weak_done = app.as_weak();

            worker::vault_import_job(vault, req, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let (Some(app), Some(st)) = (weak_done.upgrade(), upgrade_ui_state()) else {
                        return;
                    };
                    app.set_vault_busy(false);
                    let same_vault = st
                        .borrow()
                        .vault
                        .as_ref()
                        .is_some_and(|v| Arc::ptr_eq(v, &vault_check));

                    match result {
                        Ok(imported) => {
                            let summary = format_vault_import_summary(&imported.report);
                            if same_vault {
                                st.borrow_mut().last_activity_at = Instant::now();
                                app.set_vault_records(format_vault_rows(&imported.records));
                                app.set_vault_status_message(summary.clone().into());
                            }
                            app.set_status_text(summary.into());
                        }
                        Err(err) => {
                            if same_vault {
                                app.set_vault_status_message(format!("批量导入失败：{err}").into());
                            }
                        }
                    }
                });
            });
        });
    }
}

fn wire_tools_dialog_callbacks(app: &MainWindow, state: &SharedState) {
    // tools-close()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_close(move || {
            st.borrow_mut().recovered_password = None;
            if let Some(app) = weak.upgrade() {
                app.set_tools_recovery_reveal(false);
                app.set_tools_recovery_result_text("".into());
                app.set_tools_recovery_found(false);
                app.set_tools_dialog_open(false);
            }
        });
    }

    // ---- Tab 0: PAR2 ----
    {
        let weak = app.as_weak();
        app.on_tools_par2_pick_input(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择目标数据文件（创建）或 .par2 索引（校验/修复）")
                .add_filter("PAR2 索引或归档", &["par2", "7z", "zip", "rar", "tar"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_par2_input_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_create(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择要保护的目标文件。".into());
                return;
            }
            let input_path = PathBuf::from(&raw);
            let mut out_os = input_path.as_os_str().to_os_string();
            out_os.push(".par2");
            let output_index_path = PathBuf::from(out_os);
            let redundancy = app.get_tools_par2_redundancy().clamp(1, 50) as u8;

            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log(
                format!("正在创建 PAR2 恢复卷（冗余度 {redundancy}%）...").into(),
            );

            let req = worker::Par2CreateRequest {
                input_files: vec![input_path],
                output_index_path,
                options: Par2CreateOptions {
                    redundancy_percent: redundancy,
                    ..Par2CreateOptions::default()
                },
            };
            let weak_done = app.as_weak();
            worker::par2_create_job(req, cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "PAR2 创建成功！\n索引文件：{}\n恢复集 ID：{}\n切片大小：{}\n输入切片：{}，恢复切片：{}\n恢复卷 ({} 个)：",
                                rep.index_path.display(),
                                rep.recovery_set_id_hex,
                                format_bytes(rep.slice_size),
                                rep.total_input_slices,
                                rep.recovery_slices_created,
                                rep.volume_paths.len()
                            );
                            for vp in &rep.volume_paths {
                                log.push_str(&format!("\n  - {}", vp.display()));
                            }
                            app.set_tools_par2_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 创建失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_verify(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择 .par2 索引文件。".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log("正在校验 PAR2 恢复集完整性...".into());

            let weak_done = app.as_weak();
            worker::par2_verify_job(PathBuf::from(raw), cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "PAR2 校验完成\n恢复集 ID：{}\n全部完整：{}\n缺失切片：{} / 可用恢复切片：{}\n是否可修复：{}",
                                rep.recovery_set_id_hex,
                                if rep.all_intact { "是" } else { "否" },
                                rep.missing_slices,
                                rep.available_recovery_slices,
                                if rep.repairable { "是" } else { "否" }
                            );
                            for (name, status) in &rep.files {
                                let status_str = match status {
                                    Par2FileStatus::Intact => "完整".to_string(),
                                    Par2FileStatus::Damaged {
                                        valid_slices,
                                        total_slices,
                                    } => format!("损坏 ({valid_slices}/{total_slices} 切片有效)"),
                                    Par2FileStatus::Missing { total_slices } => {
                                        format!("缺失 (0/{total_slices})")
                                    }
                                };
                                log.push_str(&format!("\n  - {name}: {status_str}"));
                            }
                            app.set_tools_par2_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 校验失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_repair(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择 .par2 索引文件。".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log("正在使用 Reed-Solomon GF(2¹⁶) 矩阵执行修复...".into());

            let weak_done = app.as_weak();
            worker::par2_repair_job(PathBuf::from(raw), cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let files = if rep.repaired_files.is_empty() {
                                "（无需修复，文件已完整）".to_string()
                            } else {
                                rep.repaired_files.join(", ")
                            };
                            app.set_tools_par2_log(
                                format!(
                                    "PAR2 修复完成！\n重建切片数：{}\n修复后二次校验：{}\n已修复文件：{files}",
                                    rep.slices_reconstructed,
                                    if rep.verified_after_repair { "通过" } else { "未通过" }
                                )
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 修复失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    // ---- Tab 1: Damaged ZIP Repair & 7z Diagnostics ----
    {
        let weak = app.as_weak();
        app.on_tools_repair_pick_input(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择损坏的 ZIP 或待诊断的 7z 归档")
                .add_filter("ZIP / 7z 归档", &["zip", "7z"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                let in_str = path.to_string_lossy().into_owned();
                app.set_tools_repair_input_path(in_str.into());
                if app.get_tools_repair_output_path().trim().is_empty()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                {
                    let stem = path
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "repaired".to_string());
                    let out = path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{stem}.repaired.zip"));
                    app.set_tools_repair_output_path(out.to_string_lossy().into_owned().into());
                }
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_pick_output(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择修复后的 ZIP 保存路径")
                .add_filter("ZIP 归档", &["zip"])
                .save_file()
            {
                app.set_tools_repair_output_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_zip(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let input_str = app.get_tools_repair_input_path().trim().to_string();
            if input_str.is_empty() {
                app.set_tools_repair_log("请先选择待修复的损坏 ZIP 文件。".into());
                return;
            }
            let input_path = PathBuf::from(&input_str);
            let output_str = app.get_tools_repair_output_path().trim().to_string();
            let output_path = if output_str.is_empty() {
                let stem = input_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive".to_string());
                let auto = input_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("{stem}.repaired.zip"));
                app.set_tools_repair_output_path(auto.to_string_lossy().into_owned().into());
                auto
            } else {
                PathBuf::from(output_str)
            };

            app.set_tools_busy(true);
            app.set_tools_repair_log("正在流式扫描 Local File Header 并重建中央目录...".into());
            let weak_done = app.as_weak();
            worker::repair_zip_job(input_path, output_path.clone(), move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "ZIP 修复完成 → {}\n扫描字节：{}\n原 EOCD 有效：{}\n发现条目：{} · 成功挽救：{} · 跳过：{}",
                                output_path.display(),
                                format_bytes(rep.bytes_scanned),
                                if rep.had_valid_eocd { "是" } else { "否（已重建）" },
                                rep.entries_found,
                                rep.entries_recovered,
                                rep.entries_skipped
                            );
                            if !rep.recovered_names.is_empty() {
                                log.push_str("\n\n已恢复条目：");
                                for name in rep.recovered_names.iter().take(50) {
                                    log.push_str(&format!("\n  + {name}"));
                                }
                                if rep.recovered_names.len() > 50 {
                                    log.push_str(&format!(
                                        "\n  ... 及另外 {} 项",
                                        rep.recovered_names.len() - 50
                                    ));
                                }
                            }
                            if !rep.warnings.is_empty() {
                                log.push_str("\n\n警告：");
                                for w in &rep.warnings {
                                    log.push_str(&format!("\n  ! {w}"));
                                }
                            }
                            app.set_tools_repair_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_repair_log(format!("ZIP 修复失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_diagnose_7z(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let input_str = app.get_tools_repair_input_path().trim().to_string();
            if input_str.is_empty() {
                app.set_tools_repair_log("请先选择待诊断的 7z 归档。".into());
                return;
            }
            app.set_tools_busy(true);
            app.set_tools_repair_log("正在检查 7z 32 字节签名头与尾部偏移边界...".into());
            let weak_done = app.as_weak();
            worker::diagnose_7z_job(PathBuf::from(input_str), move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(diag) => {
                            let mut log = format!(
                                "7z 结构诊断报告\n有效 7z 签名头：{}\n格式版本：{}.{}\n文件总大小：{}\nEnd Header 偏移：{}，大小：{}\n疑似截断：{}",
                                if diag.has_start_signature { "是" } else { "否" },
                                diag.version_major,
                                diag.version_minor,
                                format_bytes(diag.file_size),
                                diag.next_header_offset,
                                format_bytes(diag.next_header_size),
                                if diag.appears_truncated { "是（尾部不完整）" } else { "否" }
                            );
                            if !diag.notes.is_empty() {
                                log.push_str("\n\n诊断详情：");
                                for note in &diag.notes {
                                    log.push_str(&format!("\n  • {note}"));
                                }
                            }
                            app.set_tools_repair_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_repair_log(format!("7z 诊断失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    // ---- Tab 2: 9-Algorithm Hash & Manifest ----
    {
        let weak = app.as_weak();
        app.on_tools_hash_pick_file(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new().set_title("选择要计算哈希的文件").pick_file() {
                app.set_tools_hash_file_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_hash_pick_manifest(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 GNU 校验清单文件")
                .add_filter(
                    "校验清单",
                    &[
                        "sha256",
                        "sha512",
                        "sha1",
                        "md5",
                        "b3sum",
                        "b2sum",
                        "sfv",
                        "txt",
                    ],
                )
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_hash_manifest_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_hash_compute_all(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_hash_file_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_hash_status("请先选择目标文件".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_hash_status("正在单遍流式计算 9 种校验和...".into());

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            let req = worker::HashFileRequest {
                path: PathBuf::from(raw),
                algorithms: Vec::new(),
            };
            worker::hash_file_job(
                req,
                cancel,
                move |done, total| {
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            if let Some(pct) = done.saturating_mul(100).checked_div(total) {
                                app.set_tools_hash_status(
                                    format!("计算中：{pct}% ({})", format_bytes(done)).into(),
                                );
                            }
                        }
                    });
                },
                move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(rep) => {
                                let rows: Vec<HashDigestRow> = rep
                                    .digests
                                    .into_iter()
                                    .map(|d| HashDigestRow {
                                        algorithm: d.algorithm.name().into(),
                                        hex: d.hex.into(),
                                    })
                                    .collect();
                                app.set_tools_hash_rows(ModelRc::new(VecModel::from(rows)));
                                app.set_tools_hash_status(
                                    format!(
                                        "已完成全部 9 种哈希（{}）",
                                        format_bytes(rep.bytes_hashed)
                                    )
                                    .into(),
                                );
                            }
                            Err(err) => {
                                app.set_tools_hash_status(format!("计算失败：{err}").into());
                            }
                        }
                    });
                },
            );
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_hash_verify_manifest(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_hash_manifest_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_hash_status("请先选择校验清单文件".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_hash_status("正在验证校验清单...".into());

            let req = worker::VerifyManifestRequest {
                manifest_path: PathBuf::from(raw),
                base_dir: None,
                algorithm: None,
            };
            let weak_done = app.as_weak();
            worker::verify_manifest_job(req, cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(res) => {
                            let mut ok_n = 0usize;
                            let mut bad_n = 0usize;
                            let mut rows = Vec::with_capacity(res.items.len());
                            for item in res.items {
                                let (badge, detail) = match item.status {
                                    ManifestVerifyStatus::Ok => {
                                        ok_n += 1;
                                        ("OK", format!("{} ({})", item.relative_path, item.expected_hex))
                                    }
                                    ManifestVerifyStatus::Mismatch { actual_hex } => {
                                        bad_n += 1;
                                        (
                                            "MISMATCH",
                                            format!("{} · 实际 {actual_hex}", item.relative_path),
                                        )
                                    }
                                    ManifestVerifyStatus::Missing => {
                                        bad_n += 1;
                                        ("MISSING", format!("{} · 文件不存在", item.relative_path))
                                    }
                                    ManifestVerifyStatus::Error(e) => {
                                        bad_n += 1;
                                        ("ERROR", format!("{} · {e}", item.relative_path))
                                    }
                                };
                                rows.push(HashDigestRow {
                                    algorithm: badge.into(),
                                    hex: detail.into(),
                                });
                            }
                            app.set_tools_hash_rows(ModelRc::new(VecModel::from(rows)));
                            let manifest_name = res
                                .manifest_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| res.manifest_path.display().to_string());
                            app.set_tools_hash_status(
                                format!(
                                    "{manifest_name} ({}) 验证完成：通过 {ok_n} · 异常 {bad_n}",
                                    res.algorithm.name()
                                )
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_tools_hash_status(format!("清单验证失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_hash_copy_digest(move |hex| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            match copy_text_to_clipboard(hex.as_str()) {
                Ok(()) => app.set_tools_hash_status("已复制摘要到系统剪贴板".into()),
                Err(err) => app.set_tools_hash_status(format!("复制失败：{err}").into()),
            }
        });
    }

    // ---- Tab 3: Batch Format Conversion ----
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_convert_pick_inputs(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(files) = FileDialog::new()
                .set_title("选择要批量转换格式的源归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_files()
            {
                if files.is_empty() {
                    return;
                }
                let summary = summarize_paths(&files);
                if app.get_tools_convert_output_dir().trim().is_empty() {
                    if let Some(parent) = files[0].parent().filter(|p| !p.as_os_str().is_empty()) {
                        app.set_tools_convert_output_dir(
                            parent.to_string_lossy().into_owned().into(),
                        );
                    }
                }
                st.borrow_mut().tools_convert_inputs = files;
                app.set_tools_convert_inputs_summary(summary.into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_convert_pick_output_dir(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(dir) = FileDialog::new().set_title("选择批量转换输出目录").pick_folder() {
                app.set_tools_convert_output_dir(dir.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_convert_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_convert_log("7-Zip 原生引擎不可用，无法执行批量转换。".into());
                return;
            };
            let inputs = st.borrow().tools_convert_inputs.clone();
            if inputs.is_empty() {
                app.set_tools_convert_log("请先选择至少一个源归档。".into());
                return;
            }
            let out_dir = app.get_tools_convert_output_dir().trim().to_string();
            if out_dir.is_empty() {
                app.set_tools_convert_log("请先选择输出目录。".into());
                return;
            }

            let (format, _, _) = format_from_compress_idx(app.get_tools_convert_format_idx());
            let method = method_from_idx(app.get_tools_convert_method_idx());
            let level = Some(app.get_tools_convert_level().clamp(0, 9) as u32);
            let delete_originals = app.get_tools_convert_delete_originals();

            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_convert_log(
                format!("开始批量转换 {} 个归档...", inputs.len()).into(),
            );

            let req = worker::BatchConvertRequest {
                inputs,
                output_dir: PathBuf::from(out_dir),
                source_password: None,
                source_keyfile_path: None,
                target_options: CompressOptions {
                    format,
                    method,
                    level,
                    threads: 0,
                    solid: true,
                    ..CompressOptions::default()
                },
                delete_originals,
            };

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            worker::batch_convert_job(
                engine,
                req,
                cancel,
                move |idx, total, src_path| {
                    let label = src_path.display().to_string();
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            app.set_tools_convert_log(
                                format!("正在转换 [{}/{}]：{label}", idx + 1, total).into(),
                            );
                        }
                    });
                },
                move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(rep) => {
                                let mut log = format!(
                                    "批量转换结束：成功 {} / {} · 失败 {} · 已删除原归档 {}",
                                    rep.succeeded, rep.total, rep.failed, rep.deleted_originals
                                );
                                for item in &rep.items {
                                    if let Some(err) = &item.error {
                                        log.push_str(&format!(
                                            "\n  ✗ {} -> {err}",
                                            item.source.display()
                                        ));
                                    } else if let Some(out) = &item.output {
                                        log.push_str(&format!(
                                            "\n  ✓ {} -> {}{}",
                                            item.source.display(),
                                            out.display(),
                                            if item.deleted_original {
                                                " [原文件已删除]"
                                            } else {
                                                ""
                                            }
                                        ));
                                    }
                                }
                                app.set_tools_convert_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_convert_log(format!("批量转换失败：{err}").into());
                            }
                        }
                    });
                },
            );
        });
    }

    // ---- Tab 4: Offline Password Recovery ----
    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择要恢复密码的加密归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_recovery_archive_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_wordlist(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 UTF-8 密码字典文件")
                .add_filter("文本词表", &["txt", "lst", "dic"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_recovery_wordlist_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_checkpoint(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择或新建断点续算 JSON 文件")
                .set_file_name("recovery.checkpoint.json")
                .add_filter("JSON 断点文件", &["json"])
                .save_file()
            {
                app.set_tools_recovery_checkpoint_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_recovery_status_text("7-Zip 原生引擎不可用".into());
                return;
            };
            let archive_str = app.get_tools_recovery_archive_path().trim().to_string();
            if archive_str.is_empty() {
                app.set_tools_recovery_status_text("请先选择加密归档文件".into());
                return;
            }

            let strategy = if app.get_tools_recovery_mode() == 0 {
                let pattern = app.get_tools_recovery_mask().to_string();
                if pattern.is_empty() {
                    app.set_tools_recovery_status_text("请输入掩码表达式（例如 ab?d?d）".into());
                    return;
                }
                RecoveryStrategy::Mask {
                    pattern,
                    custom_charset: None,
                }
            } else {
                let wordlist = app.get_tools_recovery_wordlist_path().trim().to_string();
                if wordlist.is_empty() {
                    app.set_tools_recovery_status_text("请先选择 UTF-8 词表文件".into());
                    return;
                }
                let mut rules = vec![RuleTransform::AsIs];
                if app.get_tools_recovery_rule_lower() {
                    rules.push(RuleTransform::Lowercase);
                }
                if app.get_tools_recovery_rule_upper() {
                    rules.push(RuleTransform::Uppercase);
                }
                if app.get_tools_recovery_rule_capitalize() {
                    rules.push(RuleTransform::Capitalize);
                }
                if app.get_tools_recovery_rule_leet() {
                    rules.push(RuleTransform::LeetSpeak);
                }
                RecoveryStrategy::Dictionary {
                    wordlist_path: PathBuf::from(wordlist),
                    rules,
                }
            };

            let cp_str = app.get_tools_recovery_checkpoint_path().trim().to_string();
            let mut config = RecoveryConfig::new(strategy);
            if !cp_str.is_empty() {
                config.checkpoint_path = Some(PathBuf::from(cp_str));
            }

            let cancel = CancelToken::new();
            {
                let mut guard = st.borrow_mut();
                guard.recovery_cancel = Some(cancel.clone());
                guard.recovered_password = None;
            }

            app.set_tools_recovery_running(true);
            app.set_tools_recovery_found(false);
            app.set_tools_recovery_reveal(false);
            app.set_tools_recovery_result_text("".into());
            app.set_tools_recovery_progress(0.0);
            app.set_tools_recovery_attempts_text("0".into());
            app.set_tools_recovery_rate_text("0 /s".into());
            app.set_tools_recovery_status_text("多线程零落盘恢复任务已启动...".into());

            let req = worker::PasswordRecoveryRequest {
                archive_path: PathBuf::from(archive_str),
                config,
            };

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            worker::password_recovery_job(
                engine,
                req,
                cancel,
                move |prog| {
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            app.set_tools_recovery_attempts_text(prog.attempts.to_string().into());
                            app.set_tools_recovery_rate_text(
                                format!("{:.0} /s", prog.attempts_per_sec).into(),
                            );
                            if let Some(total) = prog.total_estimated.filter(|&t| t > 0) {
                                let ratio = (prog.attempts as f64 / total as f64).clamp(0.0, 1.0)
                                    as f32;
                                app.set_tools_recovery_progress(ratio);
                                app.set_tools_recovery_status_text(
                                    format!(
                                        "进度：{}/{}（当前样本 {}）",
                                        prog.attempts, total, prog.current_sample_masked
                                    )
                                    .into(),
                                );
                            } else {
                                app.set_tools_recovery_status_text(
                                    format!("已尝试 {} 次（{}）", prog.attempts, prog.current_sample_masked)
                                        .into(),
                                );
                            }
                        }
                    });
                },
                move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(st) = upgrade_ui_state() {
                            st.borrow_mut().recovery_cancel = None;
                        }
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_recovery_running(false);
                        match result {
                            Ok(outcome) => {
                                app.set_tools_recovery_attempts_text(
                                    outcome.attempts.to_string().into(),
                                );
                                if let Some(secret) = outcome.found_password {
                                    if let Some(st) = upgrade_ui_state() {
                                        st.borrow_mut().recovered_password = Some(secret);
                                    }
                                    app.set_tools_recovery_progress(1.0);
                                    app.set_tools_recovery_found(true);
                                    app.set_tools_recovery_reveal(false);
                                    // Keep plaintext out of unzeroized Slint SharedString until explicit reveal.
                                    app.set_tools_recovery_result_text(
                                        MASKED_PASSWORD_PLACEHOLDER.into(),
                                    );
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已恢复密码！共尝试 {} 次，耗时 {} ms（默认掩码保护）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                } else if outcome.cancelled {
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已暂停（尝试 {} 次，耗时 {} ms，若配置了断点文件已原子保存）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                } else {
                                    app.set_tools_recovery_progress(1.0);
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已穷尽候选空间未命中（尝试 {} 次，耗时 {} ms）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                }
                            }
                            Err(err) => {
                                app.set_tools_recovery_status_text(
                                    format!("恢复任务失败：{err}").into(),
                                );
                            }
                        }
                    });
                },
            );
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_cancel(move || {
            if let Some(cancel) = st.borrow().recovery_cancel.as_ref() {
                cancel.cancel();
            }
            if let Some(app) = weak.upgrade() {
                app.set_tools_recovery_status_text("正在停止工作线程并保存断点...".into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_toggle_reveal(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let next_reveal = !app.get_tools_recovery_reveal();
            if next_reveal {
                if let Some(secret) = st.borrow().recovered_password.as_ref() {
                    app.set_tools_recovery_result_text(secret.expose().into());
                    app.set_tools_recovery_reveal(true);
                }
            } else {
                app.set_tools_recovery_reveal(false);
                app.set_tools_recovery_result_text(MASKED_PASSWORD_PLACEHOLDER.into());
            }
        });
    }

    // ---- Tab 6: Archive Diff (Zero-Extraction Comparison & Changed-Only Extract) ----
    {
        let weak = app.as_weak();
        app.on_tools_diff_pick_left(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择基准归档（左侧）")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_diff_left_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_diff_pick_right(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择目标归档（右侧）")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_diff_right_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_diff_run(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_diff_summary("7-Zip 原生引擎不可用，无法执行归档对比。".into());
                return;
            };
            let left_str = app.get_tools_diff_left_path().trim().to_string();
            let right_str = app.get_tools_diff_right_path().trim().to_string();
            if left_str.is_empty() || right_str.is_empty() {
                app.set_tools_diff_summary("请先同时选择基准归档与目标归档。".into());
                return;
            }
            let left_path = PathBuf::from(&left_str);
            let right_path = PathBuf::from(&right_str);
            let left_pw = find_open_tab_password(&st, &left_path);
            let right_pw = find_open_tab_password(&st, &right_path);
            let opts = ArchiveDiffOptions {
                ignore_timestamps: app.get_tools_diff_ignore_timestamps(),
                ..ArchiveDiffOptions::default()
            };

            st.borrow_mut().tools_diff_last_report = None;
            app.set_tools_busy(true);
            app.set_tools_diff_has_changes(false);
            app.set_tools_diff_summary("正在零落盘比对归档元数据...".into());
            app.set_tools_diff_log("".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-diff".into())
                .spawn(move || {
                    let left_src = ArchiveSource::Path(left_path.to_string_lossy().into_owned());
                    let right_src = ArchiveSource::Path(right_path.to_string_lossy().into_owned());
                    let result = diff_archives(
                        &engine,
                        &left_src,
                        left_pw.as_ref(),
                        &right_src,
                        right_pw.as_ref(),
                        &opts,
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(report) => {
                                let s = &report.summary;
                                let summary_text = format!(
                                    "共 {} 项：+{} 新增 · -{} 移除 · ~{} 修改 · T {} 仅时间戳 · {} 未变更",
                                    s.total_entries,
                                    s.added,
                                    s.removed,
                                    s.modified,
                                    s.timestamp_only,
                                    s.unchanged
                                );
                                let has_extractable = s.added > 0 || s.modified > 0;
                                const MAX_DISPLAY_DIFFS: usize = 2_000;
                                let mut log = String::new();
                                let mut shown = 0usize;
                                let mut total_diffs = 0usize;
                                for entry in report.differences() {
                                    total_diffs += 1;
                                    if shown >= MAX_DISPLAY_DIFFS {
                                        continue;
                                    }
                                    shown += 1;
                                    match entry.status {
                                        DiffStatus::Added => {
                                            let sz = entry.right.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "+ {}  ({})",
                                                entry.path,
                                                format_bytes(sz)
                                            );
                                        }
                                        DiffStatus::Removed => {
                                            let sz = entry.left.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "- {}  ({})",
                                                entry.path,
                                                format_bytes(sz)
                                            );
                                        }
                                        DiffStatus::Modified => {
                                            let lsz = entry.left.as_ref().map_or(0, |m| m.size);
                                            let rsz = entry.right.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "~ {}  ({} -> {})",
                                                entry.path,
                                                format_bytes(lsz),
                                                format_bytes(rsz)
                                            );
                                        }
                                        DiffStatus::TimestampOnly => {
                                            let _ = writeln!(log, "T {}", entry.path);
                                        }
                                        DiffStatus::Unchanged => {}
                                    }
                                }
                                if total_diffs == 0 {
                                    log.push_str("两个归档在当前比对选项下完全一致，无任何差异。");
                                } else if total_diffs > MAX_DISPLAY_DIFFS {
                                    let _ = writeln!(
                                        log,
                                        "\n... 共 {total_diffs} 处差异，仅展示前 {MAX_DISPLAY_DIFFS} 条。"
                                    );
                                }
                                if let Some(st) = upgrade_ui_state() {
                                    st.borrow_mut().tools_diff_last_report =
                                        Some((right_path, report));
                                }
                                app.set_tools_diff_has_changes(has_extractable);
                                app.set_tools_diff_summary(summary_text.into());
                                app.set_tools_diff_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_diff_has_changes(false);
                                app.set_tools_diff_summary(format!("对比失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_tools_diff_summary(format!("启动对比线程失败：{err}").into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_diff_extract_changed(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_diff_summary("7-Zip 原生引擎不可用。".into());
                return;
            };
            let Some((right_path, report)) = st.borrow().tools_diff_last_report.clone() else {
                app.set_tools_diff_summary("请先执行一次归档对比。".into());
                return;
            };
            if report.summary.added == 0 && report.summary.modified == 0 {
                app.set_tools_diff_summary("当前对比结果没有可提取的新增或修改条目。".into());
                return;
            }
            let Some(dest_dir) = FileDialog::new()
                .set_title("选择仅解压变更文件的目标目录")
                .pick_folder()
            else {
                return;
            };

            let right_pw = find_open_tab_password(&st, &right_path);
            let conflict_policy = ConflictPolicy::from(st.borrow().settings.conflict_mode);
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_diff_summary(
                format!("正在提取变更文件至 {}...", dest_dir.display()).into(),
            );

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-diff-extract".into())
                .spawn(move || {
                    let right_src = ArchiveSource::Path(right_path.to_string_lossy().into_owned());
                    let base_opts = ExtractOptions {
                        output_dir: dest_dir.to_string_lossy().into_owned(),
                        conflict_policy,
                        preserve_paths: true,
                        ..ExtractOptions::default()
                    };
                    let result = extract_changed_entries(
                        &engine,
                        &right_src,
                        right_pw.as_ref(),
                        &report,
                        &base_opts,
                        &cancel,
                        &|_ev| {},
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(done) => {
                                let msg = format!(
                                    "已提取 {} 个变更条目（{}）至 {}",
                                    done.extracted_paths.len(),
                                    format_bytes(done.total_uncompressed_bytes),
                                    dest_dir.display()
                                );
                                app.set_tools_diff_summary(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            Err(SealBoxError::Cancelled) => {
                                app.set_tools_diff_summary("已取消变更文件提取。".into());
                            }
                            Err(err) => {
                                app.set_tools_diff_summary(format!("提取变更文件失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_tools_diff_summary(format!("启动提取线程失败：{err}").into());
            }
        });
    }

    // ---- Tab 7: Archive Grep (Bounded In-Memory Full-Text & Pattern Search) ----
    {
        let weak = app.as_weak();
        app.on_tools_grep_pick_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择要执行包内搜索的归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_grep_archive_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_grep_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_grep_summary("7-Zip 原生引擎不可用，无法执行包内搜索。".into());
                return;
            };
            let archive_str = app.get_tools_grep_archive_path().trim().to_string();
            if archive_str.is_empty() {
                app.set_tools_grep_summary("请先选择要搜索的归档文件。".into());
                return;
            }
            let pattern_str = app.get_tools_grep_pattern().to_string();
            if pattern_str.is_empty() {
                app.set_tools_grep_summary("请输入搜索关键字或表达式。".into());
                return;
            }

            let case_sensitive = app.get_tools_grep_case_sensitive();
            let query = match app.get_tools_grep_mode() {
                1 => GrepPattern::regex(pattern_str, case_sensitive),
                2 => GrepPattern::glob(pattern_str, case_sensitive),
                _ => GrepPattern::literal(pattern_str, case_sensitive),
            };
            let archive_path = PathBuf::from(&archive_str);
            let password = find_open_tab_password(&st, &archive_path);
            let cancel = CancelToken::new();
            st.borrow_mut().grep_cancel = Some(cancel.clone());

            app.set_tools_grep_running(true);
            app.set_tools_grep_summary("正在内存中流式搜索归档...".into());
            app.set_tools_grep_log("".into());

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            let last_prog_ui = Mutex::new(Instant::now() - Duration::from_secs(1));

            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-grep".into())
                .spawn(move || {
                    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
                    let opts = GrepOptions::default();
                    let result = grep_archive(
                        &engine,
                        &source,
                        password.as_ref(),
                        &query,
                        &opts,
                        &cancel,
                        &|prog| {
                            let should_emit = last_prog_ui
                                .lock()
                                .map(|mut t| {
                                    if t.elapsed() >= Duration::from_millis(80) {
                                        *t = Instant::now();
                                        true
                                    } else {
                                        false
                                    }
                                })
                                .unwrap_or(false);
                            if should_emit {
                                let weak = weak_prog.clone();
                                let line = format!(
                                    "扫描中：{}/{} 文件 · {} 处命中（{}）· {}",
                                    prog.files_scanned,
                                    prog.total_candidate_files,
                                    prog.matches_found,
                                    format_bytes(prog.bytes_scanned),
                                    prog.current_entry
                                );
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(app) = weak.upgrade() {
                                        app.set_tools_grep_summary(line.into());
                                    }
                                });
                            }
                        },
                    );

                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(st) = upgrade_ui_state() {
                            st.borrow_mut().grep_cancel = None;
                        }
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_grep_running(false);
                        match result {
                            Ok(report) => {
                                let mut flags = String::new();
                                if report.truncated {
                                    flags.push_str(" · [已截断]");
                                }
                                if report.cancelled {
                                    flags.push_str(" · [已停止]");
                                }
                                let summary = format!(
                                    "命中 {} 处（{} / {} 文件）· 跳过二进制 {} · 跳过超大 {} · 已扫描 {}{flags}",
                                    report.matches.len(),
                                    report.files_matched,
                                    report.files_scanned,
                                    report.files_skipped_binary,
                                    report.files_skipped_oversized,
                                    format_bytes(report.bytes_scanned)
                                );
                                const MAX_DISPLAY_MATCHES: usize = 2_000;
                                let mut log = String::new();
                                for m in report.matches.iter().take(MAX_DISPLAY_MATCHES) {
                                    let _ = writeln!(
                                        log,
                                        "{}:{}: {}",
                                        m.entry_path, m.line_number, m.line_text
                                    );
                                }
                                if report.matches.is_empty() {
                                    log.push_str(if report.cancelled {
                                        "搜索已停止，尚未发现匹配行。"
                                    } else {
                                        "未找到匹配内容。"
                                    });
                                } else if report.matches.len() > MAX_DISPLAY_MATCHES {
                                    let _ = writeln!(
                                        log,
                                        "\n... 共 {} 处命中，仅展示前 {MAX_DISPLAY_MATCHES} 条。",
                                        report.matches.len()
                                    );
                                }
                                app.set_tools_grep_summary(summary.into());
                                app.set_tools_grep_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_grep_summary(format!("搜索失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                st.borrow_mut().grep_cancel = None;
                app.set_tools_grep_running(false);
                app.set_tools_grep_summary(format!("启动搜索线程失败：{err}").into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_grep_cancel(move || {
            if let Some(cancel) = st.borrow().grep_cancel.as_ref() {
                cancel.cancel();
            }
            if let Some(app) = weak.upgrade() {
                app.set_tools_grep_summary("正在停止包内搜索...".into());
            }
        });
    }
}

fn find_open_tab_password(state: &SharedState, target: &Path) -> Option<SecretPassword> {
    let guard = state.borrow();
    let tm = guard.tabs.borrow();
    tm.tabs()
        .iter()
        .find(|tab| tab.archive_path == target)
        .and_then(|tab| tab.password.clone())
}

fn wire_prompt_dialog_callbacks(app: &MainWindow, state: &SharedState) {
    // ---- PasswordPromptDialog ----
    {
        let weak = app.as_weak();
        app.on_password_prompt_pick_keyfile(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 2FA 密钥文件")
                .add_filter("SealBox 密钥文件", &["sbkey"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_password_prompt_keyfile_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    let execute_pending_password_action =
        |app: &MainWindow,
         st: &SharedState,
         manual_password: Option<SecretPassword>,
         keyfile_path: Option<PathBuf>,
         from_vault_probe: bool| {
            let Some(action) = st.borrow_mut().pending_password_action.take() else {
                maybe_show_next_password_prompt(app, st);
                return;
            };
            match action {
                PendingPasswordAction::OpenArchive {
                    path,
                    replace_tab_id,
                    preserve_dir,
                    preserve_codepage,
                } => {
                    start_open_archive(
                        app,
                        st,
                        path,
                        manual_password,
                        keyfile_path,
                        replace_tab_id,
                        preserve_dir,
                        preserve_codepage,
                        from_vault_probe,
                    );
                }
                PendingPasswordAction::OpenNested { entry } => {
                    start_nested_open(app, st, entry, manual_password, keyfile_path, from_vault_probe);
                }
                PendingPasswordAction::Extract {
                    mut req,
                    open_folder_after,
                } => {
                    req.password = manual_password;
                    req.keyfile_path = keyfile_path;
                    start_extract_job(app, st, req, open_folder_after, from_vault_probe);
                }
                PendingPasswordAction::Test { archive_path } => {
                    start_test_archive(
                        app,
                        st,
                        archive_path,
                        manual_password,
                        keyfile_path,
                        from_vault_probe,
                    );
                }
                PendingPasswordAction::ShellExtractItem {
                    kind,
                    mut req,
                    ordinal,
                    total,
                } => {
                    req.password = manual_password;
                    req.keyfile_path = keyfile_path;
                    launch_shell_extract_item(
                        app,
                        st,
                        kind,
                        *req,
                        ordinal,
                        total,
                        from_vault_probe,
                    );
                }
                PendingPasswordAction::ShellTestItem {
                    archive_path,
                    ordinal,
                    total,
                } => {
                    launch_shell_test_item(
                        app,
                        st,
                        archive_path,
                        manual_password,
                        keyfile_path,
                        ordinal,
                        total,
                        from_vault_probe,
                    );
                }
            }
            maybe_show_next_password_prompt(app, st);
        };

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_password_prompt_try_vault(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            touch_activity(&st);
            if st.borrow().vault.is_none() {
                app.set_password_prompt_error_message(
                    "密码本尚未解锁，请先打开主工具栏「密码本」解锁后再试。".into(),
                );
                return;
            }
            let kf_str = app.get_password_prompt_keyfile_path().trim().to_string();
            let keyfile = (!kf_str.is_empty()).then(|| PathBuf::from(kf_str));
            app.set_password_prompt_password("".into());
            app.set_password_prompt_keyfile_path("".into());
            app.set_password_prompt_open(false);
            if app.get_shell_task_mode() {
                resize_window_for_shell_task(&app, false);
            }
            execute_pending_password_action(&app, &st, None, keyfile, true);
        });
    }

    // Explicit click-only opt-in clipboard password probe (NEVER background-polled)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_password_prompt_try_clipboard(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            touch_activity(&st);
            match read_clipboard_password() {
                Ok(secret) => {
                    let kf_str = app.get_password_prompt_keyfile_path().trim().to_string();
                    let keyfile = (!kf_str.is_empty()).then(|| PathBuf::from(kf_str));
                    app.set_password_prompt_password("".into());
                    app.set_password_prompt_keyfile_path("".into());
                    app.set_password_prompt_error_message("".into());
                    app.set_password_prompt_open(false);
                    if app.get_shell_task_mode() {
                        resize_window_for_shell_task(&app, false);
                    }
                    execute_pending_password_action(&app, &st, Some(secret), keyfile, false);
                }
                Err(err) => {
                    app.set_password_prompt_error_message(
                        clipboard_password_error_message(err).into(),
                    );
                }
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_password_prompt_confirm(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw_pwd = app.get_password_prompt_password().to_string();
            app.set_password_prompt_password("".into());
            let kf_str = app.get_password_prompt_keyfile_path().trim().to_string();
            let keyfile = (!kf_str.is_empty()).then(|| PathBuf::from(kf_str));
            app.set_password_prompt_keyfile_path("".into());
            if raw_pwd.is_empty() && keyfile.is_none() {
                app.set_password_prompt_error_message("请输入归档密码或选择 2FA 密钥文件。".into());
                return;
            }
            let pwd = (!raw_pwd.is_empty()).then(|| SecretPassword::new(raw_pwd));
            app.set_password_prompt_open(false);
            if app.get_shell_task_mode() {
                resize_window_for_shell_task(&app, false);
            }
            execute_pending_password_action(&app, &st, pwd, keyfile, false);
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_password_prompt_cancel(move || {
            let cancelled_action = st.borrow_mut().pending_password_action.take();
            if let Some(app) = weak.upgrade() {
                app.set_password_prompt_password("".into());
                app.set_password_prompt_keyfile_path("".into());
                app.set_password_prompt_error_message("".into());
                app.set_password_prompt_open(false);
                if app.get_shell_task_mode() {
                    resize_window_for_shell_task(&app, false);
                }
                match cancelled_action {
                    Some(PendingPasswordAction::OpenArchive { path, .. }) => {
                        let mut guard = st.borrow_mut();
                        if guard.pending_extract_dialog_for_path.as_deref() == Some(path.as_path())
                        {
                            guard.pending_extract_dialog_for_path = None;
                        }
                    }
                    Some(PendingPasswordAction::ShellExtractItem { req, .. }) => {
                        let name = req
                            .archive_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| req.archive_path.display().to_string());
                        if let Some(batch) = st.borrow_mut().active_shell_task.as_mut() {
                            batch
                                .failed_items
                                .push(format!("{name}: 已跳过（未输入密码）"));
                        }
                        advance_shell_task_batch(&app, &st);
                    }
                    Some(PendingPasswordAction::ShellTestItem { archive_path, .. }) => {
                        let name = archive_path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| archive_path.display().to_string());
                        if let Some(batch) = st.borrow_mut().active_shell_task.as_mut() {
                            batch
                                .failed_items
                                .push(format!("{name}: 已跳过（未输入密码）"));
                        }
                        advance_shell_task_batch(&app, &st);
                    }
                    _ => {}
                }
                maybe_show_next_password_prompt(&app, &st);
            }
        });
    }

    // ---- ExtractDialog ----
    {
        let weak = app.as_weak();
        app.on_extract_pick_output_dir(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(dir) = FileDialog::new().set_title("选择解压输出文件夹").pick_folder() {
                app.set_extract_output_dir(dir.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_extract_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let out_str = app.get_extract_output_dir().trim().to_string();
            if out_str.is_empty() {
                app.set_status_text("请先选择解压目标目录".into());
                return;
            }
            let smart = app.get_extract_smart();
            let strip = app.get_extract_strip_redundant_dir();
            let conflict_mode = conflict_mode_from_idx(app.get_extract_conflict_policy_idx());
            let preserve_paths = app.get_extract_preserve_paths();
            let open_after = app.get_extract_open_folder_after();
            let selected_only = app.get_extract_selected_only();

            let req = {
                let mut guard = st.borrow_mut();
                guard.settings.smart_extract_default = smart;
                guard.settings.strip_single_redundant_dir = strip;
                guard.settings.conflict_mode = conflict_mode;
                guard.settings.open_folder_after_extract = open_after;
                save_settings_async(guard.settings.clone());

                let tm = guard.tabs.borrow();
                tm.active_tab().map(|tab| {
                    let selected_indices = if selected_only {
                        tab.view.selected_indices_vec()
                    } else {
                        Vec::new()
                    };
                    worker::ExtractRequest {
                        archive_path: tab.archive_path.clone(),
                        output_dir: PathBuf::from(&out_str),
                        password: tab.password.clone(),
                        keyfile_path: None,
                        selected_indices,
                        smart_extract: smart,
                        strip_single_redundant_dir: strip,
                        conflict_policy: ConflictPolicy::from(conflict_mode),
                        preserve_paths,
                        threads: 0,
                        max_total_uncompressed_bytes: None,
                    }
                })
            };

            if let Some(req) = req {
                if selected_only && req.selected_indices.is_empty() {
                    app.set_status_text("当前没有已选中的条目，请切换为“全部条目”或先选中文件".into());
                    return;
                }
                app.set_extract_dialog_open(false);
                app.set_smart_extract_enabled(smart);
                start_extract_job(&app, &st, req, open_after, false);
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_extract_cancel(move || {
            if let Some(app) = weak.upgrade() {
                app.set_extract_dialog_open(false);
            }
        });
    }

    // ---- RenameDialog (handles both Rename and Create Folder modes) ----
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_rename_confirm(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw_input = app.get_rename_new_path().trim().to_string();
            if raw_input.is_empty() {
                app.set_rename_error_message("路径或名称不能为空。".into());
                return;
            }
            let safe_rel = match sanitize_archive_path(&raw_input) {
                Ok(p) => p,
                Err(err) => {
                    app.set_rename_error_message(format!("非法路径：{err}").into());
                    return;
                }
            };
            let normalized = safe_rel.to_string_lossy().replace('\\', "/");

            let Some(mode) = st.borrow_mut().rename_mode.take() else {
                app.set_rename_dialog_open(false);
                return;
            };

            match mode {
                RenameModalMode::Rename {
                    tab_id,
                    entry_index,
                    old_path,
                } => {
                    if normalized == old_path.replace('\\', "/") {
                        app.set_rename_dialog_open(false);
                        return;
                    }
                    let info = st.borrow().tabs.borrow().tab(tab_id).map(|t| {
                        (t.archive_path.clone(), t.password.clone())
                    });
                    let Some((archive_path, password)) = info else {
                        app.set_rename_dialog_open(false);
                        return;
                    };
                    app.set_rename_dialog_open(false);
                    let req = worker::UpdateRequest {
                        archive_path,
                        output_path: None,
                        password,
                        keyfile_path: None,
                        add_paths: Vec::new(),
                        add_target_dir: None,
                        delete_indices: Vec::new(),
                        renames: vec![(entry_index, normalized)],
                        filter: None,
                        level: None,
                        threads: 0,
                    };
                    start_inplace_update(&app, &st, tab_id, "重命名归档条目".into(), req, None);
                }
                RenameModalMode::CreateFolder { tab_id, parent_dir } => {
                    let info = st.borrow().tabs.borrow().tab(tab_id).map(|t| {
                        (t.archive_path.clone(), t.password.clone())
                    });
                    let Some((archive_path, password)) = info else {
                        app.set_rename_dialog_open(false);
                        return;
                    };
                    let temp_dir = match SecureTempDir::with_prefix("mkdir") {
                        Ok(t) => t,
                        Err(err) => {
                            app.set_rename_error_message(format!("无法创建临时目录：{err}").into());
                            st.borrow_mut().rename_mode =
                                Some(RenameModalMode::CreateFolder { tab_id, parent_dir });
                            return;
                        }
                    };
                    let target_folder = temp_dir.path().join(&safe_rel);
                    if let Err(err) = fs::create_dir_all(&target_folder) {
                        spawn_background_temp_cleanup(temp_dir);
                        app.set_rename_error_message(format!("目录名称无效：{err}").into());
                        st.borrow_mut().rename_mode =
                            Some(RenameModalMode::CreateFolder { tab_id, parent_dir });
                        return;
                    }
                    // Pick top-level component inside temp_dir so nested paths like `a/b` add cleanly.
                    let top_component = safe_rel
                        .components()
                        .next()
                        .map(|c| temp_dir.path().join(c.as_os_str()))
                        .unwrap_or(target_folder);

                    app.set_rename_dialog_open(false);
                    let req = worker::UpdateRequest {
                        archive_path,
                        output_path: None,
                        password,
                        keyfile_path: None,
                        add_paths: vec![top_component],
                        add_target_dir: if parent_dir.is_empty() {
                            None
                        } else {
                            Some(parent_dir)
                        },
                        delete_indices: Vec::new(),
                        renames: Vec::new(),
                        filter: None,
                        level: None,
                        threads: 0,
                    };
                    start_inplace_update(
                        &app,
                        &st,
                        tab_id,
                        format!("新建目录 {normalized}"),
                        req,
                        Some(temp_dir),
                    );
                }
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_rename_cancel(move || {
            st.borrow_mut().rename_mode = None;
            if let Some(app) = weak.upgrade() {
                app.set_rename_error_message("".into());
                app.set_rename_dialog_open(false);
            }
        });
    }

    // ---- SettingsDialog ----
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_settings_save(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw_minutes = app.get_settings_vault_auto_lock_minutes_text().to_string();
            let parsed_minutes = match parse_vault_auto_lock_input(&raw_minutes) {
                Ok(mins) => mins,
                Err(msg) => {
                    app.set_settings_error_message(msg.into());
                    return;
                }
            };

            let conflict_mode = conflict_mode_from_idx(app.get_settings_conflict_policy_idx());
            let smart = app.get_settings_smart_extract();
            let strip = app.get_settings_strip_redundant_dir();
            let open_after = app.get_settings_open_folder_after();

            let (normalized_minutes, snapshot) = {
                let mut guard = st.borrow_mut();
                guard.settings.conflict_mode = conflict_mode;
                guard.settings.smart_extract_default = smart;
                guard.settings.strip_single_redundant_dir = strip;
                guard.settings.open_folder_after_extract = open_after;
                guard.settings.vault_auto_lock_minutes = parsed_minutes;
                guard.settings.normalize();
                guard.last_activity_at = Instant::now();
                (guard.settings.vault_auto_lock_minutes, guard.settings.clone())
            };

            save_settings_async(snapshot);
            app.set_smart_extract_enabled(smart);
            app.set_vault_auto_lock_minutes(normalized_minutes as i32);
            app.set_settings_vault_auto_lock_preset_idx(auto_lock_preset_idx_from_minutes(
                normalized_minutes,
            ));
            app.set_settings_vault_auto_lock_minutes_text(normalized_minutes.to_string().into());
            app.set_settings_error_message("".into());
            app.set_settings_dialog_open(false);

            let status = if normalized_minutes == 0 {
                "偏好设置已保存（密码本空闲自动锁定：已关闭）".to_string()
            } else if parsed_minutes > MAX_VAULT_AUTO_LOCK_MINUTES {
                format!(
                    "偏好设置已保存（密码本空闲自动锁定已限制为上限 {normalized_minutes} 分钟）"
                )
            } else {
                format!("偏好设置已保存（密码本空闲自动锁定：{normalized_minutes} 分钟）")
            };
            app.set_status_text(status.into());
        });
    }

    {
        let weak = app.as_weak();
        app.on_settings_cancel(move || {
            if let Some(app) = weak.upgrade() {
                app.set_settings_error_message("".into());
                app.set_settings_dialog_open(false);
            }
        });
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use sealbox_core::archive::ArchiveSummary;

    fn sample_entry(index: u32, path: &str, size: u64) -> ArchiveEntry {
        ArchiveEntry {
            index,
            path: path.to_string(),
            is_dir: false,
            size,
            packed_size: size / 2,
            modified_unix_secs: Some(1_709_217_300),
            crc32: Some(0xABCD_1234),
            is_encrypted: false,
            is_symlink: false,
        }
    }

    #[test]
    fn lazy_file_table_model_reads_on_demand_for_large_archives() {
        let entries: Vec<ArchiveEntry> = (0..10_000u32)
            .map(|i| sample_entry(i, &format!("file_{i:05}.txt"), u64::from(i) * 100))
            .collect();
        let summary = ArchiveSummary {
            format: ArchiveFormat::SevenZip,
            entry_count: entries.len() as u32,
            total_uncompressed_size: 1_000_000,
            total_packed_size: 500_000,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            is_solid: true,
        };

        let tabs = Rc::new(RefCell::new(TabManager::new()));
        let model = LazyFileTableModel::new(Rc::clone(&tabs));
        assert_eq!(model.row_count(), 0);
        assert!(model.row_data(0).is_none());

        tabs.borrow_mut()
            .open_tab(OpenArchivePayload::new(PathBuf::from("big.7z"), summary, entries));
        model.notify_reset();

        assert_eq!(model.row_count(), 10_000);
        let first = model.row_data(0).expect("row 0");
        assert_eq!(first.name.as_str(), "file_00000.txt");
        assert_eq!(first.row_index, 0);
        assert_eq!(first.entry_index, 0);

        let last = model.row_data(9_999).expect("row 9999");
        assert_eq!(last.name.as_str(), "file_09999.txt");
        assert_eq!(last.row_index, 9_999);
        assert!(model.row_data(10_000).is_none());
    }

    #[test]
    fn droppable_archive_classification_distinguishes_archives_and_documents() {
        assert!(is_droppable_archive_path(Path::new("backup.7z")));
        assert!(is_droppable_archive_path(Path::new("photos.tar.zst")));
        assert!(is_droppable_archive_path(Path::new("split.7z.001")));
        assert!(is_droppable_archive_path(Path::new("pack.part1.rar")));
        assert!(is_droppable_archive_path(Path::new("disk.iso")));

        assert!(!is_droppable_archive_path(Path::new("report.docx")));
        assert!(!is_droppable_archive_path(Path::new("readme.txt")));
        assert!(!is_droppable_archive_path(Path::new("photo.png")));
        assert!(!is_droppable_archive_path(Path::new("app.apk")));
    }

    #[test]
    fn vault_keyring_id_is_non_empty_and_normalized() {
        let id = vault_keyring_id(Path::new("C:\\Users\\Alice\\SealBox\\default.sbvault"));
        assert!(!id.is_empty());
        assert!(!id.contains('\\'));
        assert!(!id.contains('\0'));
    }

    #[test]
    fn format_method_and_volume_helpers_roundtrip() {
        assert_eq!(parse_volume_size_mb(""), None);
        assert_eq!(parse_volume_size_mb("0"), None);
        assert_eq!(parse_volume_size_mb("100"), Some(100 * 1024 * 1024));

        for idx in 0..=7 {
            let m = method_from_idx(idx);
            assert_eq!(method_to_idx(&m), idx);
        }

        let (fmt, sfx, ext) = format_from_compress_idx(4);
        assert_eq!(fmt, ArchiveFormat::SevenZip);
        assert_eq!(sfx, Some(SfxFlavor::Gui));
        assert_eq!(ext, "exe");
    }

    #[test]
    fn lazy_gallery_grid_model_virtualizes_rows_and_bounds_on_demand_queue() {
        let cache = Rc::new(RefCell::new(ByteCappedImageCache::new(4096)));
        let model = LazyGalleryGridModel::new(Rc::clone(&cache));
        model.set_columns(4);

        let items: Vec<GalleryItemMeta> = (0..10_000u32)
            .map(|i| GalleryItemMeta {
                entry_index: i,
                name: format!("img_{i:05}.png"),
                size_text: "64 KiB".into(),
                size_bytes: 65_536,
                selected: false,
            })
            .collect();
        let queue = new_gallery_queue();
        model.reset_items(1, 1, items, Some(Arc::clone(&queue)));

        // 10,000 items across 4 columns -> 2,500 virtualized grid rows; zero queued eagerly!
        assert_eq!(model.row_count(), 2_500);
        assert_eq!(queue.0.lock().unwrap().pending.len(), 0);

        // Materializing row 0 enqueues ONLY the 4 visible cards in row 0.
        let r0 = model.row_data(0).expect("row 0");
        assert_eq!(r0.items.row_count(), 4);
        assert!(!r0.items.row_data(0).unwrap().loaded);
        assert_eq!(queue.0.lock().unwrap().pending.len(), 4);

        // Caching a frame for entry 0 makes row 0 card 0 immediately loaded on read.
        let frame = CachedRgbaFrame {
            width: 2,
            height: 2,
            original_width: 2,
            original_height: 2,
            format_name: "PNG".into(),
            rgba8: vec![255u8; 16],
        };
        let _ = cache.borrow_mut().insert((1, 0, true), frame);
        let r0_after = model.row_data(0).expect("row 0 after cache");
        assert!(r0_after.items.row_data(0).unwrap().loaded);
        assert!(!r0_after.items.row_data(1).unwrap().loaded);

        // Clearing releases all rows and closes the background worker queue cleanly.
        model.clear_all(2);
        assert_eq!(model.row_count(), 0);
        assert!(queue.0.lock().unwrap().closed);
    }

    #[test]
    fn shell_task_kind_and_config_mode_labels_cover_all_variants() {
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::SmartExtract),
            Some(ShellTaskKind::SmartExtract)
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::ExtractHere),
            Some(ShellTaskKind::ExtractHere)
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::ExtractToFolder),
            Some(ShellTaskKind::ExtractToFolder)
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::QuickCompress7z),
            Some(ShellTaskKind::QuickCompress7z)
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::QuickCompressZip),
            Some(ShellTaskKind::QuickCompressZip)
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::TestArchive),
            Some(ShellTaskKind::TestArchive)
        );
        assert_eq!(ShellTaskKind::from_shell_action(ShellAction::Open), None);
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::ExtractDialog),
            None
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::CompressDialog),
            None
        );
        assert_eq!(
            ShellTaskKind::from_shell_action(ShellAction::ComputeHash),
            None
        );

        assert!(ShellTaskKind::SmartExtract.needs_vault());
        assert!(ShellTaskKind::TestArchive.needs_vault());
        assert!(!ShellTaskKind::QuickCompress7z.needs_vault());
        assert!(!ShellTaskKind::QuickCompressZip.needs_vault());
        assert!(ShellTaskKind::SmartExtract.auto_close_on_clean_success());
        assert!(ShellTaskKind::QuickCompress7z.auto_close_on_clean_success());
        assert!(!ShellTaskKind::TestArchive.auto_close_on_clean_success());

        for mode in [
            ConfigStorageMode::EnvOverride,
            ConfigStorageMode::Portable,
            ConfigStorageMode::DebugIsolated,
            ConfigStorageMode::Standard,
        ] {
            assert!(!format_config_mode_cli(mode).is_empty());
            assert!(!format_config_mode_ui(mode).is_empty());
        }
    }

    #[test]
    fn conflict_mode_indices_roundtrip_all_four_variants() {
        let expected = [
            (0, DefaultConflictMode::Overwrite, ConflictPolicy::Overwrite),
            (1, DefaultConflictMode::Skip, ConflictPolicy::Skip),
            (
                2,
                DefaultConflictMode::AutoRename,
                ConflictPolicy::AutoRename,
            ),
            (
                3,
                DefaultConflictMode::OverwriteOlder,
                ConflictPolicy::OverwriteOlder,
            ),
        ];
        for (idx, mode, policy) in expected {
            assert_eq!(conflict_mode_from_idx(idx), mode);
            assert_eq!(conflict_mode_to_idx(mode), idx);
            assert_eq!(ConflictPolicy::from(mode), policy);
        }
    }

    #[test]
    fn vault_idle_auto_lock_logic_and_settings_parsing() {
        let base = Instant::now();
        // Locked vault never triggers auto-lock.
        assert!(!should_auto_lock_vault(
            false,
            15,
            base,
            base + Duration::from_secs(3600)
        ));
        // Zero minutes disables auto-lock.
        assert!(!should_auto_lock_vault(
            true,
            0,
            base,
            base + Duration::from_secs(86_400)
        ));
        // Before deadline: stay unlocked.
        assert!(!should_auto_lock_vault(
            true,
            15,
            base,
            base + Duration::from_secs(15 * 60 - 1)
        ));
        // At and past deadline: trigger auto-lock.
        assert!(should_auto_lock_vault(
            true,
            15,
            base,
            base + Duration::from_secs(15 * 60)
        ));
        assert!(should_auto_lock_vault(
            true,
            1,
            base,
            base + Duration::from_secs(90)
        ));

        // Presets and numeric input validation.
        assert_eq!(auto_lock_preset_idx_from_minutes(0), 0);
        assert_eq!(auto_lock_preset_idx_from_minutes(5), 1);
        assert_eq!(auto_lock_preset_idx_from_minutes(15), 2);
        assert_eq!(auto_lock_preset_idx_from_minutes(30), 3);
        assert_eq!(auto_lock_preset_idx_from_minutes(60), 4);
        assert_eq!(auto_lock_preset_idx_from_minutes(45), 5);

        assert_eq!(parse_vault_auto_lock_input("0"), Ok(0));
        assert_eq!(parse_vault_auto_lock_input(" 25 "), Ok(25));
        assert_eq!(parse_vault_auto_lock_input("5000"), Ok(5000));
        assert!(parse_vault_auto_lock_input("").is_err());
        assert!(parse_vault_auto_lock_input("-5").is_err());
        assert!(parse_vault_auto_lock_input("abc").is_err());

        // AppSettings::normalize clamps oversized parsed values to MAX_VAULT_AUTO_LOCK_MINUTES.
        let mut settings = AppSettings {
            vault_auto_lock_minutes: parse_vault_auto_lock_input("5000").unwrap(),
            ..AppSettings::default()
        };
        settings.normalize();
        assert_eq!(
            settings.vault_auto_lock_minutes,
            MAX_VAULT_AUTO_LOCK_MINUTES
        );
    }

    #[test]
    fn sanitize_clipboard_password_trims_crlf_and_enforces_bounds() {
        // Trims trailing CR/LF only while preserving spaces inside/around passwords.
        let ok = sanitize_clipboard_password("  pass word \r\n\n".to_string()).unwrap();
        assert_eq!(ok.expose(), "  pass word ");

        // Empty or CR/LF-only inputs are rejected.
        assert_eq!(
            sanitize_clipboard_password(String::new()).unwrap_err(),
            ClipboardPasswordError::Empty
        );
        assert_eq!(
            sanitize_clipboard_password("\r\n\r\n".to_string()).unwrap_err(),
            ClipboardPasswordError::Empty
        );

        // Exact 4096-byte boundary (plus trailing CRLF) succeeds; 4097 bytes is rejected.
        let exact_max = format!("{}\r\n", "a".repeat(MAX_CLIPBOARD_PASSWORD_BYTES));
        let exact_secret = sanitize_clipboard_password(exact_max).unwrap();
        assert_eq!(exact_secret.expose().len(), MAX_CLIPBOARD_PASSWORD_BYTES);

        let too_long = "b".repeat(MAX_CLIPBOARD_PASSWORD_BYTES + 1);
        assert_eq!(
            sanitize_clipboard_password(too_long).unwrap_err(),
            ClipboardPasswordError::TooLarge
        );

        // Neutral error messages exist for every variant.
        for err in [
            ClipboardPasswordError::Unavailable,
            ClipboardPasswordError::Empty,
            ClipboardPasswordError::TooLarge,
            ClipboardPasswordError::InvalidUnicode,
            ClipboardPasswordError::UnsupportedPlatform,
        ] {
            assert!(!clipboard_password_error_message(err).is_empty());
        }
    }

    #[test]
    fn vault_import_summary_formats_counts_without_secrets() {
        let report = VaultImportReport {
            detected_format: Some(VaultImportFormat::Json),
            total_parsed: 12,
            inserted: 7,
            deduplicated: 5,
            skipped: 3,
            invalid_rows: 2,
        };
        let summary = format_vault_import_summary(&report);
        assert!(summary.contains("JSON"));
        assert!(summary.contains("新增导入 7"));
        assert!(summary.contains("去重跳过 5"));
        assert!(summary.contains("空白/注释跳过 3"));
        assert!(summary.contains("无效行 2"));
    }
}
