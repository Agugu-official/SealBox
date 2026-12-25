use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use sealbox_sdk::{
    ArchiveFormat, CancelToken, CodepageId, CompressionMethod, PasswordRecord, ProgressEvent,
    SecretPassword, SfxFlavor, SortColumn, VaultImportFormat, VaultImportReport,
    is_multi_volume_archive, is_nested_archive_entry,
};
#[cfg(windows)]
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{WinitWindowAccessor, winit};
use slint::{Image, ModelRc, VecModel, Weak};

use crate::models::{format_bytes, format_unix_secs};
use crate::settings::DefaultConflictMode;
use crate::shell_cli::derive_quick_archive_path;
use crate::state::{ActiveTaskEntry, SharedState, upgrade_ui_state};
#[cfg(windows)]
use crate::win_native::apply_window_dark_mode;
use crate::{CODEPAGES, MainWindow, RecentItem, VaultRow};

/// Hard upper bound (in UTF-8 bytes) for an explicit click-read clipboard password candidate.
#[cfg(any(windows, test))]
pub(crate) const MAX_CLIPBOARD_PASSWORD_BYTES: usize = 4096;
/// Common idle auto-lock presets offered in the Settings dialog (`0` = disabled).
const AUTO_LOCK_PRESET_MINUTES: &[u32] = &[0, 5, 15, 30, 60];

// ============================================================================
// Pure Helpers (Path Classification, Formatting, Mappings)
// ============================================================================

pub(crate) fn vault_keyring_id(vault_path: &Path) -> String {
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

pub(crate) fn is_droppable_archive_path(path: &Path) -> bool {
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

pub(crate) fn format_from_compress_idx(idx: i32) -> (ArchiveFormat, Option<SfxFlavor>, &'static str) {
    match idx {
        1 => (ArchiveFormat::Zip, None, "zip"),
        2 => (ArchiveFormat::Tar, None, "tar"),
        3 => (ArchiveFormat::Zstd, None, "zst"),
        4 => (ArchiveFormat::SevenZip, Some(SfxFlavor::Gui), "exe"),
        5 => (ArchiveFormat::SevenZip, Some(SfxFlavor::Console), "exe"),
        _ => (ArchiveFormat::SevenZip, None, "7z"),
    }
}

pub(crate) fn compress_format_idx_from_format(format: &ArchiveFormat) -> i32 {
    match format {
        ArchiveFormat::Zip => 1,
        ArchiveFormat::Tar => 2,
        ArchiveFormat::Zstd => 3,
        _ => 0,
    }
}

pub(crate) fn method_from_idx(idx: i32) -> CompressionMethod {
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

pub(crate) fn method_to_idx(method: &CompressionMethod) -> i32 {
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

pub(crate) fn conflict_mode_from_idx(idx: i32) -> DefaultConflictMode {
    match idx {
        0 => DefaultConflictMode::Overwrite,
        1 => DefaultConflictMode::Skip,
        3 => DefaultConflictMode::OverwriteOlder,
        _ => DefaultConflictMode::AutoRename,
    }
}

pub(crate) fn conflict_mode_to_idx(mode: DefaultConflictMode) -> i32 {
    match mode {
        DefaultConflictMode::Overwrite => 0,
        DefaultConflictMode::Skip => 1,
        DefaultConflictMode::AutoRename => 2,
        DefaultConflictMode::OverwriteOlder => 3,
    }
}

pub(crate) fn should_auto_lock_vault(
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

pub(crate) fn auto_lock_preset_idx_from_minutes(minutes: u32) -> i32 {
    AUTO_LOCK_PRESET_MINUTES
        .iter()
        .position(|&m| m == minutes)
        .map_or(AUTO_LOCK_PRESET_MINUTES.len() as i32, |idx| idx as i32)
}

pub(crate) fn parse_vault_auto_lock_input(raw: &str) -> Result<u32, &'static str> {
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

pub(crate) fn format_vault_import_summary(report: &VaultImportReport) -> String {
    format!(
        "批量导入完成（格式：{} · 新增导入 {} · 去重跳过 {} · 空白/注释跳过 {} · 无效行 {}）",
        format_vault_import_format(report.detected_format),
        report.inserted,
        report.deduplicated,
        report.skipped,
        report.invalid_rows
    )
}

pub(crate) fn touch_activity(state: &SharedState) {
    state.borrow_mut().last_activity_at = Instant::now();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardPasswordError {
    #[cfg(any(windows, test))]
    Unavailable,
    #[cfg(any(windows, test))]
    Empty,
    #[cfg(any(windows, test))]
    TooLarge,
    #[cfg(any(windows, test))]
    InvalidUnicode,
    #[cfg(any(not(windows), test))]
    UnsupportedPlatform,
}

pub(crate) fn clipboard_password_error_message(err: ClipboardPasswordError) -> &'static str {
    match err {
        #[cfg(any(windows, test))]
        ClipboardPasswordError::Unavailable => "无法访问系统剪贴板，请稍后重试或手动输入密码。",
        #[cfg(any(windows, test))]
        ClipboardPasswordError::Empty => "剪贴板中没有可用的纯文本密码。",
        #[cfg(any(windows, test))]
        ClipboardPasswordError::TooLarge => "剪贴板文本超过 4096 字节上限，已拒绝作为密码尝试。",
        #[cfg(any(windows, test))]
        ClipboardPasswordError::InvalidUnicode => "剪贴板文本不是有效的 Unicode 字符串，已拒绝尝试。",
        #[cfg(any(not(windows), test))]
        ClipboardPasswordError::UnsupportedPlatform => {
            "当前平台暂不支持一键读取剪贴板密码，请手动粘贴到密码输入框。"
        }
    }
}

#[cfg(any(windows, test))]
fn volatile_zero_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid aligned mutable reference inside the caller's slice.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(any(windows, test))]
pub(crate) fn sanitize_clipboard_password(mut raw: String) -> Result<SecretPassword, ClipboardPasswordError> {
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
pub(crate) fn read_clipboard_password() -> Result<SecretPassword, ClipboardPasswordError> {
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
pub(crate) fn read_clipboard_password() -> Result<SecretPassword, ClipboardPasswordError> {
    Err(ClipboardPasswordError::UnsupportedPlatform)
}

pub(crate) fn sort_col_from_idx(idx: i32) -> SortColumn {
    match idx {
        1 => SortColumn::Size,
        2 => SortColumn::PackedSize,
        3 => SortColumn::Ratio,
        4 => SortColumn::Modified,
        5 => SortColumn::Crc,
        _ => SortColumn::Name,
    }
}

pub(crate) fn sort_col_to_idx(col: SortColumn) -> i32 {
    match col {
        SortColumn::Name => 0,
        SortColumn::Size => 1,
        SortColumn::PackedSize => 2,
        SortColumn::Ratio => 3,
        SortColumn::Modified => 4,
        SortColumn::Crc => 5,
    }
}

pub(crate) fn codepage_from_idx(idx: i32) -> CodepageId {
    CODEPAGES
        .get(idx.max(0) as usize)
        .map_or(CodepageId::Auto, |&(cp, _)| cp)
}

pub(crate) fn codepage_to_idx(cp: CodepageId) -> i32 {
    CODEPAGES
        .iter()
        .position(|&(candidate, _)| candidate == cp)
        .unwrap_or(0) as i32
}

pub(crate) fn suggest_archive_output_path(inputs: &[PathBuf], ext: &str) -> PathBuf {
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

pub(crate) fn suggest_archive_output_path_in_dir(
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

pub(crate) fn derive_quick_archive_path_in_dir(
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

pub(crate) fn unique_output_path(base: &Path) -> PathBuf {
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

pub(crate) fn replace_output_extension(current: &str, new_ext: &str) -> String {
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let path = PathBuf::from(trimmed);
    path.with_extension(new_ext).to_string_lossy().into_owned()
}

pub(crate) fn summarize_paths(paths: &[PathBuf]) -> String {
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

pub(crate) fn format_vault_rows(records: &[PasswordRecord]) -> ModelRc<VaultRow> {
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

pub(crate) fn format_recent_items(paths: &[String]) -> ModelRc<RecentItem> {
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

pub(crate) fn format_hex_dump(hex: &sealbox_sdk::HexPreview) -> String {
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

pub(crate) fn apply_native_theme_to_winit(winit_win: &winit::window::Window, dark: bool) {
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

pub(crate) fn apply_native_theme(window: &slint::Window, dark: bool) {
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

pub(crate) fn register_task_with_token(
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

pub(crate) fn set_task_running(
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

pub(crate) fn finish_task_bar(app: &MainWindow, state: &SharedState, task_id: u64) {
    let mut st = state.borrow_mut();
    st.active_tasks.retain(|t| t.id != task_id);
    sync_task_bar(app, &st.active_tasks);
}

pub(crate) fn dispatch_progress_to_ui(weak: &Weak<MainWindow>, task_id: u64, ev: ProgressEvent) {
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

pub(crate) fn invalidate_gallery(app: &MainWindow, state: &SharedState) {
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

pub(crate) fn invalidate_preview(app: &MainWindow, state: &SharedState) {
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
