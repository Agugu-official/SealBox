use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sealbox_sdk::{
    ArchiveEntry, ArchiveFormat, ArchiveSummary, ConflictPolicy, DecodedImage, SfxFlavor,
    VaultImportFormat, VaultImportReport,
};
use slint::Model;

use crate::helpers::{
    ClipboardPasswordError, MAX_CLIPBOARD_PASSWORD_BYTES, auto_lock_preset_idx_from_minutes,
    conflict_mode_from_idx, conflict_mode_to_idx, format_from_compress_idx,
    format_vault_import_summary, is_droppable_archive_path, method_from_idx, method_to_idx,
    parse_vault_auto_lock_input, sanitize_clipboard_password, should_auto_lock_vault,
    vault_keyring_id,
};
use crate::models::{ByteCappedImageCache, OpenArchivePayload, TabManager};
use crate::settings::{
    AppSettings, ConfigStorageMode, DefaultConflictMode, MAX_VAULT_AUTO_LOCK_MINUTES,
};
use crate::shell_cli::ShellAction;
use crate::shell_integration::{format_config_mode_cli, format_config_mode_ui};
use crate::state::{
    GalleryItemMeta, LazyFileTableModel, LazyGalleryGridModel, ShellTaskKind, new_gallery_queue,
};
use crate::ui_sync::parse_volume_size_mb;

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
fn only_whole_vertical_wheel_steps_can_skip_inertia() {
    use crate::is_whole_vertical_wheel;
    use slint::winit_030::winit::dpi::PhysicalPosition;
    use slint::winit_030::winit::event::MouseScrollDelta::{LineDelta, PixelDelta};

    assert!(is_whole_vertical_wheel(&LineDelta(0.0, -1.0)));
    assert!(is_whole_vertical_wheel(&LineDelta(0.0, 3.0)));
    for delta in [
        LineDelta(0.0, 0.0),
        LineDelta(0.0, 0.5),
        LineDelta(0.0, -1.25),
        LineDelta(1.0, 0.0),
        LineDelta(-1.0, 1.0),
        LineDelta(0.0, f32::INFINITY),
        LineDelta(0.0, f32::NAN),
        PixelDelta(PhysicalPosition::new(0.0, 120.0)),
    ] {
        assert!(!is_whole_vertical_wheel(&delta), "{delta:?}");
    }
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
    let frame = DecodedImage {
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

    // Simulate one failed decode. Repainting the same viewport must not retry it.
    let failed = queue.0.lock().unwrap().pending.pop_front().unwrap();
    assert_ne!(failed, 0);
    model.mark_thumbnail_unavailable(failed);
    for _ in 0..3 {
        let row = model.row_data(0).expect("repaint row");
        let card = row.items.row_data(failed as usize).unwrap();
        assert!(card.loaded);
        assert_eq!(card.thumb.size().width, 0);
    }
    assert!(!queue.0.lock().unwrap().pending.contains(&failed));

    // A missing worker must also stop the loading indicator, including for
    // rows that have never been visible.
    model.stop_thumbnail_loading();
    assert!(queue.0.lock().unwrap().closed);
    let uncached = model.row_data(1).unwrap().items.row_data(0).unwrap();
    assert!(uncached.loaded);
    assert_eq!(uncached.thumb.size().width, 0);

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

#[test]
fn preview_arrows_keep_working_after_an_image_error() {
    use std::cell::Cell;

    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Key, Platform, PlatformError, WindowAdapter, WindowEvent};
    use slint::{ComponentHandle, PhysicalSize};

    // Exercise the real MainWindow key handlers without a desktop or GPU on CI.
    struct PreviewPlatform(Rc<MinimalSoftwareWindow>);
    impl Platform for PreviewPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(self.0.clone())
        }
    }

    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(PreviewPlatform(window.clone()))).unwrap();
    let ui = crate::MainWindow::new().unwrap();
    ui.show().unwrap();
    window.set_size(PhysicalSize::new(640, 720));
    let page = Rc::new(Cell::new(1));
    let next = page.clone();
    ui.on_preview_next(move || next.set(next.get() + 1));
    let prev = page.clone();
    ui.on_preview_prev(move || prev.set(prev.get() - 1));
    let press = |key: Key| {
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
    };

    ui.set_preview_open(true);
    ui.set_preview_mode("image".into());
    ui.set_preview_can_next(true);
    press(Key::RightArrow);
    assert_eq!(page.get(), 2);
    ui.set_preview_mode("error".into());
    ui.set_preview_image_index_text("2 / 3".into());
    ui.set_preview_can_prev(true);
    press(Key::RightArrow);
    assert_eq!(page.get(), 3);
    ui.set_preview_can_next(false);
    press(Key::RightArrow);
    assert_eq!(page.get(), 3);
    press(Key::LeftArrow);
    assert_eq!(page.get(), 2);
    ui.set_preview_mode("text".into());
    press(Key::LeftArrow);
    assert_eq!(page.get(), 2);
    ui.hide().unwrap();
}
