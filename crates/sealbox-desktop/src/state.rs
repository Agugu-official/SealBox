use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use sealbox_sdk::{
    ArchiveDiffReport, ArchiveEntry, CancelToken, CodepageId, CompressionPreset, PresetStore,
    PreviewLimits, SecretPassword, SecureTempDir, SevenZipEngine, SevenZipSession,
    SqlitePasswordVault,
};
use slint::{Image, Model, ModelNotify, ModelRc, ModelTracker, VecModel};

use crate::models::{
    ArchiveRowData, ByteCappedImageCache, ExplorerNodeData, TabManager, to_slint_image,
};
use crate::settings::AppSettings;
use crate::shell_cli::ShellAction;
use crate::win_native::spawn_background_temp_cleanup_tracked;
use crate::{DirNodeRow, FileRow, GalleryGridRow, GalleryThumbRow, MainWindow, worker};

/// Maximum number of queued on-demand viewport thumbnail requests per gallery view.
const GALLERY_MAX_PENDING_QUEUE: usize = 64;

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
        icon_kind: row.icon_kind.into(),
        icon_index: row.icon_index,
        is_dir: row.is_dir,
        is_encrypted: row.is_encrypted,
        is_symlink: row.is_symlink,
        is_image: row.is_image,
        is_nested_archive: row.is_nested_archive,
        selected: row.selected,
    }
}

/// Custom lazy [`slint::Model`] for the VS Code-style mixed dir+file Explorer tree.
pub struct LazyExplorerTreeModel {
    tabs: Rc<RefCell<TabManager>>,
    notify: ModelNotify,
}

impl LazyExplorerTreeModel {
    pub fn new(tabs: Rc<RefCell<TabManager>>) -> Self {
        Self {
            tabs,
            notify: ModelNotify::default(),
        }
    }

    pub fn notify_reset(&self) {
        self.notify.reset();
    }
}

impl Model for LazyExplorerTreeModel {
    type Data = DirNodeRow;

    fn row_count(&self) -> usize {
        self.tabs
            .borrow()
            .active_tab()
            .map_or(0, |tab| tab.view.explorer_row_count())
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let data = self
            .tabs
            .borrow()
            .active_tab()
            .and_then(|tab| tab.view.get_explorer_row(row))?;
        Some(explorer_node_to_slint(data))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn explorer_node_to_slint(node: ExplorerNodeData) -> DirNodeRow {
    DirNodeRow {
        path: node.path.into(),
        name: node.name.into(),
        depth: node.depth as i32,
        is_dir: node.is_dir,
        is_symlink: node.is_symlink,
        entry_index: node.entry_index.map_or(-1, |idx| idx as i32),
        active: node.active,
        has_children: node.has_children,
        expanded: node.expanded,
        active_guide_depth: node.active_guide_depth,
        icon_index: node.icon_index,
    }
}

// ============================================================================
// Virtualized On-Demand Gallery Grid Model (O(viewport) RGBA8 Memory)
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct GalleryItemMeta {
    pub(crate) entry_index: u32,
    pub(crate) name: String,
    pub(crate) size_text: String,
    pub(crate) size_bytes: u64,
    pub(crate) selected: bool,
}

#[derive(Default)]
pub(crate) struct GalleryDecodeQueueState {
    pub(crate) pending: VecDeque<u32>,
    pub(crate) closed: bool,
}

pub(crate) type SharedGalleryQueue = Arc<(Mutex<GalleryDecodeQueueState>, Condvar)>;

pub(crate) fn new_gallery_queue() -> SharedGalleryQueue {
    Arc::new((Mutex::new(GalleryDecodeQueueState::default()), Condvar::new()))
}

pub(crate) fn close_gallery_queue(queue: &SharedGalleryQueue) {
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
    unavailable: HashSet<u32>,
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
            unavailable: HashSet::new(),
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

    pub(crate) fn reset_items(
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
            inner.unavailable.clear();
            inner.decode_queue = decode_queue;
        }
        self.notify.reset();
    }

    pub(crate) fn clear_all(&self, new_generation: u64) {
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
            inner.unavailable.clear();
        }
        self.notify.reset();
    }

    pub(crate) fn set_selected(&self, entry_index: u32, selected: bool) {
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

    pub(crate) fn clear_all_selections(&self) {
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

    pub(crate) fn mark_thumbnail_unavailable(&self, entry_index: u32) {
        self.inner.borrow_mut().unavailable.insert(entry_index);
        self.notify_entry_updated(entry_index);
    }

    pub(crate) fn stop_thumbnail_loading(&self) {
        let mut inner = self.inner.borrow_mut();
        if let Some(queue) = inner.decode_queue.take() {
            close_gallery_queue(&queue);
        }
        inner.in_flight.clear();
        drop(inner);
        self.notify.reset();
    }

    pub(crate) fn notify_entry_updated(&self, entry_index: u32) {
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

    pub(crate) fn item_count(&self) -> usize {
        self.inner.borrow().items.len()
    }

    pub(crate) fn entry_index_at_pos(&self, pos: usize) -> Option<u32> {
        self.inner.borrow().items.get(pos).map(|i| i.entry_index)
    }

    pub(crate) fn pos_of_entry(&self, entry_index: u32) -> Option<usize> {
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
                .and_then(to_slint_image);

            let (thumb, loaded) = match cached_img {
                Some(img) => (img, true),
                None => {
                    let unavailable = item.size_bytes > max_bytes
                        || inner.decode_queue.is_none()
                        || inner.unavailable.contains(&item.entry_index);
                    if !unavailable && !inner.in_flight.contains(&item.entry_index) {
                        to_enqueue.push(item.entry_index);
                    }
                    // Loaded means the request is complete. An empty image then
                    // indicates a terminal failure, distinct from a pending job.
                    (Image::default(), unavailable)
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

pub(crate) struct TabSessionStack {
    pub(crate) current: Option<Arc<SevenZipSession>>,
    pub(crate) parent_stack: Vec<Arc<SevenZipSession>>,
    pub(crate) external_temps: Vec<SecureTempDir>,
}

impl TabSessionStack {
    pub(crate) fn new(session: Arc<SevenZipSession>) -> Self {
        Self {
            current: Some(session),
            parent_stack: Vec::new(),
            external_temps: Vec::new(),
        }
    }

    pub(crate) fn push_nested(&mut self, child_session: Arc<SevenZipSession>) {
        if let Some(prev) = self.current.replace(child_session) {
            self.parent_stack.push(prev);
        }
    }

    pub(crate) fn pop_nested(&mut self) {
        self.current = self.parent_stack.pop();
    }

    pub(crate) fn drop_sessions_and_take_temps(&mut self) -> Vec<SecureTempDir> {
        self.current = None;
        self.parent_stack.clear();
        std::mem::take(&mut self.external_temps)
    }
}

pub(crate) struct PendingSavePassword {
    pub(crate) suggested_label: String,
    pub(crate) secret: SecretPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellTaskKind {
    SmartExtract,
    ExtractHere,
    ExtractToFolder,
    QuickCompress7z,
    QuickCompressZip,
    TestArchive,
}

impl ShellTaskKind {
    pub(crate) fn from_shell_action(action: ShellAction) -> Option<Self> {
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

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::SmartExtract => "智能解压",
            Self::ExtractHere => "解压到当前文件夹",
            Self::ExtractToFolder => "解压到同名文件夹",
            Self::QuickCompress7z => "快速压缩为 7z",
            Self::QuickCompressZip => "快速压缩为 ZIP",
            Self::TestArchive => "校验压缩包",
        }
    }

    pub(crate) const fn needs_vault(self) -> bool {
        matches!(
            self,
            Self::SmartExtract
                | Self::ExtractHere
                | Self::ExtractToFolder
                | Self::TestArchive
        )
    }

    pub(crate) const fn auto_close_on_clean_success(self) -> bool {
        !matches!(self, Self::TestArchive)
    }
}

pub(crate) struct ShellTaskBatch {
    pub(crate) kind: ShellTaskKind,
    pub(crate) compact_mode: bool,
    pub(crate) output_dir_override: Option<PathBuf>,
    pub(crate) remaining_paths: VecDeque<PathBuf>,
    pub(crate) total_items: usize,
    pub(crate) completed_ok: usize,
    pub(crate) failed_items: Vec<String>,
    pub(crate) skipped_items: Vec<String>,
    pub(crate) last_output_dir: Option<PathBuf>,
    pub(crate) last_summary_detail: String,
    pub(crate) cancelled: bool,
    pub(crate) started_at: Instant,
}

pub(crate) enum PendingPasswordAction {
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

pub(crate) enum RenameModalMode {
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

pub(crate) struct PreviewState {
    pub(crate) tab_id: Option<u64>,
    pub(crate) entry: Option<ArchiveEntry>,
    pub(crate) force_hex: bool,
    pub(crate) image_indices: Vec<u32>,
    pub(crate) current_image_pos: Option<usize>,
    pub(crate) zoom_percent: i32,
    pub(crate) cancel: Option<CancelToken>,
    pub(crate) generation: u64,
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

pub(crate) struct QueuedPasswordPrompt {
    pub(crate) archive_title: String,
    pub(crate) error_message: String,
    pub(crate) action: PendingPasswordAction,
}

pub(crate) struct ActiveTaskEntry {
    pub(crate) id: u64,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) progress: f32,
    pub(crate) cancel: CancelToken,
}

#[derive(Default)]
pub(crate) struct GalleryState {
    pub(crate) tab_id: Option<u64>,
    pub(crate) cancel: Option<CancelToken>,
    pub(crate) generation: u64,
    pub(crate) selected_entry_index: Option<u32>,
}

pub(crate) struct AppState {
    pub(crate) engine: Option<SevenZipEngine>,
    pub(crate) engine_error: Option<String>,
    pub(crate) settings: AppSettings,
    pub(crate) presets: Vec<CompressionPreset>,
    pub(crate) tabs: Rc<RefCell<TabManager>>,
    pub(crate) file_model: Rc<LazyFileTableModel>,
    pub(crate) explorer_model: Rc<LazyExplorerTreeModel>,
    pub(crate) gallery_model: Rc<LazyGalleryGridModel>,
    pub(crate) sessions: HashMap<u64, TabSessionStack>,
    pub(crate) image_cache: Rc<RefCell<ByteCappedImageCache>>,

    pub(crate) vault: Option<Arc<SqlitePasswordVault>>,
    pub(crate) vault_master_secret: Option<SecretPassword>,
    pub(crate) vault_unlocking_on_startup: bool,
    pub(crate) last_activity_at: Instant,
    pub(crate) startup_deferred_password_opens: Vec<PathBuf>,
    pub(crate) pending_save_password: Option<PendingSavePassword>,

    pub(crate) next_task_id: u64,
    pub(crate) active_tasks: Vec<ActiveTaskEntry>,
    pub(crate) preview: PreviewState,
    pub(crate) gallery: GalleryState,

    pub(crate) compress_inputs: Vec<PathBuf>,
    pub(crate) tools_convert_inputs: Vec<PathBuf>,
    pub(crate) tools_cancel: Option<CancelToken>,
    pub(crate) tools_diff_last_report: Option<(PathBuf, Arc<ArchiveDiffReport>)>,
    pub(crate) grep_cancel: Option<CancelToken>,
    pub(crate) recovery_cancel: Option<CancelToken>,
    pub(crate) recovered_password: Option<SecretPassword>,

    pub(crate) pending_password_action: Option<PendingPasswordAction>,
    pub(crate) pending_password_queue: VecDeque<QueuedPasswordPrompt>,
    pub(crate) rename_mode: Option<RenameModalMode>,

    pub(crate) active_shell_task: Option<ShellTaskBatch>,
    pub(crate) shell_task_waiting_for_vault: bool,
    pub(crate) pending_extract_dialog_for_path: Option<PathBuf>,

    pub(crate) pending_dropped_paths: Vec<PathBuf>,
    pub(crate) drop_flush_scheduled: bool,
    pub(crate) last_row_click: Option<(usize, Instant)>,
    pub(crate) exit_cleanup_handles: Vec<std::thread::JoinHandle<()>>,
}

pub(crate) struct UiModels {
    pub(crate) tabs: Rc<RefCell<TabManager>>,
    pub(crate) file_model: Rc<LazyFileTableModel>,
    pub(crate) explorer_model: Rc<LazyExplorerTreeModel>,
    pub(crate) image_cache: Rc<RefCell<ByteCappedImageCache>>,
    pub(crate) gallery_model: Rc<LazyGalleryGridModel>,
}

impl AppState {
    pub(crate) fn new(
        engine: Option<SevenZipEngine>,
        engine_error: Option<String>,
        settings: AppSettings,
        models: UiModels,
    ) -> Self {
        Self {
            engine,
            engine_error,
            settings,
            presets: PresetStore::builtin_presets(),
            tabs: models.tabs,
            file_model: models.file_model,
            explorer_model: models.explorer_model,
            gallery_model: models.gallery_model,
            sessions: HashMap::new(),
            image_cache: models.image_cache,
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

    pub(crate) fn require_engine(&self, app: &MainWindow) -> Option<SevenZipEngine> {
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

    pub(crate) fn active_session(&self, tab_id: u64) -> Option<Arc<SevenZipSession>> {
        self.sessions
            .get(&tab_id)
            .and_then(|stack| stack.current.as_ref().map(Arc::clone))
    }

    pub(crate) fn cleanup_all_temps_on_exit(&mut self) {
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

    pub(crate) fn join_exit_cleanups(&mut self) {
        for handle in self.exit_cleanup_handles.drain(..) {
            let _ = handle.join();
        }
    }
}

pub(crate) type SharedState = Rc<RefCell<AppState>>;

thread_local! {
    static UI_STATE: RefCell<Option<std::rc::Weak<RefCell<AppState>>>> = const { RefCell::new(None) };
}

pub(crate) fn register_ui_state(state: &SharedState) {
    UI_STATE.with(|slot| {
        *slot.borrow_mut() = Some(Rc::downgrade(state));
    });
}

pub(crate) fn clear_ui_state() {
    UI_STATE.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

pub(crate) fn upgrade_ui_state() -> Option<SharedState> {
    UI_STATE.with(|slot| slot.borrow().as_ref().and_then(std::rc::Weak::upgrade))
}
