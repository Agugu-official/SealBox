use std::path::{Path, PathBuf};
use std::rc::Rc;

use sealbox_sdk::{
    CliAuthHint, CompressionPreset, SfxFlavor, ShellDialect, SortOrder, TaskSpec,
    export_cli_command_with_auth, format_extension,
};
use slint::winit_030::WinitWindowAccessor;
use slint::winit_030::winit::dpi::LogicalSize;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::helpers::{
    apply_native_theme, codepage_to_idx, compress_format_idx_from_format, conflict_mode_to_idx,
    format_from_compress_idx, format_recent_items, invalidate_gallery, method_from_idx,
    method_to_idx, replace_output_extension, sort_col_to_idx,
};
use crate::models::{format_archive_badge, format_bytes, format_ratio};
use crate::preview_nav::load_gallery_for_active_tab;
use crate::settings::ThemeMode;
use crate::state::SharedState;
use crate::{
    BreadcrumbRow, MainWindow, PresetOption, TabRow, save_settings_async,
};

// ============================================================================
// UI Synchronization & Active Tab Projection
// ============================================================================

pub(crate) fn sync_tabs_and_active_view(app: &MainWindow, state: &SharedState, refresh_gallery: bool) {
    let (tab_rows, active_snapshot, file_model, explorer_model) = {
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
                tab.display_title.clone(),
                tab.archive_path.to_string_lossy().into_owned(),
                cur_dir,
                tab.is_nested(),
                breadcrumbs,
                sort_col_to_idx(tab.view.sort_col()),
                tab.view.sort_order() == SortOrder::Asc,
                tab.view.filter_query().to_string(),
                tab.view.searching_archive(),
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

        (
            tab_rows,
            active_snapshot,
            Rc::clone(&st.file_model),
            Rc::clone(&st.explorer_model),
        )
    };

    app.set_tabs(ModelRc::new(VecModel::from(tab_rows)));

    if let Some((
        _tab_id,
        full_title,
        display_title,
        archive_path,
        cur_dir,
        is_nested,
        breadcrumbs,
        sort_col,
        sort_asc,
        filter_q,
        archive_search,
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
        app.set_current_archive_title(display_title.into());
        app.set_current_dir(
            if cur_dir.is_empty() {
                "/".to_string()
            } else {
                cur_dir.clone()
            }
            .into(),
        );
        app.set_can_navigate_up(archive_search || !cur_dir.is_empty() || is_nested);
        app.set_is_nested_archive(is_nested);
        app.set_nested_stack_label(if is_nested { full_title } else { String::new() }.into());
        app.set_breadcrumbs(ModelRc::new(VecModel::from(breadcrumbs)));
        app.set_sort_column(sort_col);
        app.set_sort_ascending(sort_asc);
        if app.get_filter_query().as_str() != filter_q {
            app.set_filter_query(filter_q.into());
        }
        app.set_archive_search(archive_search);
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
        app.set_current_archive_title("".into());
        app.set_current_dir("/".into());
        app.set_filter_query("".into());
        app.set_archive_search(false);
        app.set_can_navigate_up(false);
        app.set_is_nested_archive(false);
        app.set_nested_stack_label("".into());
        app.set_breadcrumbs(ModelRc::new(VecModel::<BreadcrumbRow>::default()));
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
    explorer_model.notify_reset();

    if refresh_gallery && app.get_gallery_mode() && app.get_has_archive() {
        load_gallery_for_active_tab(app, state);
    }
}

pub(crate) fn sync_selection_badges(app: &MainWindow, state: &SharedState) {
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

pub(crate) fn sync_recent_list(app: &MainWindow, state: &SharedState) {
    let recent = state.borrow().settings.recent_archives.clone();
    app.set_recent_items(format_recent_items(&recent));
}

// Both the mini window and the full dialog display these labels. Preserve
// custom names and keep the stored preset IDs and CLI names language-neutral.
fn preset_display_name(preset: &CompressionPreset) -> &str {
    match (preset.id.as_str(), preset.name.as_str()) {
        ("balanced-7z", "Balanced 7z") => "均衡 7z",
        ("ultra-7z-lzma2", "Ultra 7z (LZMA2)") => "极限 7z",
        ("fast-zstd", "Fast Zstd") => "快速 Zstd",
        ("universal-zip", "Universal ZIP") => "通用 ZIP",
        ("store-only", "Store Only (Fastest)") => "仅打包",
        (_, name) => name,
    }
}

pub(crate) fn sync_presets_to_ui(app: &MainWindow, state: &SharedState) {
    let (names, options, default_idx, default_summary) = {
        let st = state.borrow();
        let options: Vec<PresetOption> = st
            .presets
            .iter()
            .map(|p| PresetOption {
                id: p.id.clone().into(),
                name: preset_display_name(p).into(),
                summary: p.description.clone().into(),
            })
            .collect();
        let names: Vec<SharedString> = options.iter().map(|p| p.name.clone()).collect();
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

pub(crate) fn apply_preset_to_compress_dialog(app: &MainWindow, preset: &CompressionPreset, idx: i32) {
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

    sync_compress_extension(app, ext);
}

pub(crate) fn sync_compress_extension(app: &MainWindow, ext: &str) {
    let current = app.get_compress_output_path();
    let next = replace_output_extension(&current, ext);
    if !next.is_empty() && !current.trim().eq_ignore_ascii_case(&next) {
        let suggested = crate::helpers::unique_output_path(Path::new(&next));
        app.set_compress_output_path(suggested.to_string_lossy().into_owned().into());
    }
}

pub(crate) fn refresh_compress_cli_preview(app: &MainWindow, state: &SharedState) {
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
    let auth_hint = if has_keyfile {
        CliAuthHint::Keyfile {
            path: PathBuf::from(keyfile_str.trim()),
            with_password: has_pwd,
        }
    } else if has_pwd {
        CliAuthHint::Placeholder
    } else {
        CliAuthHint::None
    };

    let mut cmd = export_cli_command_with_auth(&spec, dialect, &auth_hint);
    let comment = app.get_compress_comment();
    if !comment.trim().is_empty() {
        cmd.push_str(" --comment=");
        cmd.push_str(&sealbox_sdk::escape_shell_arg(&comment, dialect));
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

pub(crate) fn parse_volume_size_mb(raw: &str) -> Option<u64> {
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
// OS Drag-and-Drop Batch Processor & Window Sizing
// ============================================================================

pub(crate) fn resize_window_for_mode(app: &MainWindow, mini_mode: bool) {
    let (min_size, target_size) = if mini_mode {
        (
            LogicalSize::new(320.0_f64, 280.0_f64),
            LogicalSize::new(400.0_f64, 340.0_f64),
        )
    } else {
        (
            LogicalSize::new(624.0_f64, 460.0_f64),
            LogicalSize::new(1080.0_f64, 640.0_f64),
        )
    };
    app.window().with_winit_window(|winit_win| {
        // Lower/update `min_inner_size` BEFORE requesting inner size so Windows
        // `WM_GETMINMAXINFO` never clamps shrinking into Mini Mode at 624x460!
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

pub(crate) fn resize_window_for_shell_task(app: &MainWindow, expanded_for_prompt: bool) {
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

pub(crate) fn open_extract_dialog_for_active_tab(app: &MainWindow, state: &SharedState) {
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


pub(crate) fn exit_mini_mode_if_needed(app: &MainWindow, state: &SharedState) {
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


// ============================================================================
// Callback Wiring Groups
// ============================================================================

pub(crate) fn wire_window_and_mode_callbacks(app: &MainWindow, state: &SharedState) {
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
