use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rfd::FileDialog;
use sealbox_core::archive::{ArchiveFormat, CancelToken, CompressOptions, ConflictPolicy};
use sealbox_core::filter::FilterOptions;
use sealbox_core::password::SecretPassword;
use sealbox_core::task::{PresetStore, format_extension};
use slint::ComponentHandle;

use crate::helpers::{
    auto_lock_preset_idx_from_minutes, conflict_mode_to_idx, finish_task_bar,
    format_from_compress_idx, format_vault_rows, invalidate_gallery, invalidate_preview,
    is_droppable_archive_path, method_from_idx, register_task_with_token,
    suggest_archive_output_path, suggest_archive_output_path_in_dir, summarize_paths,
    unique_output_path,
};
use crate::preview_nav::{build_clipboard_items, build_drag_out_items};
use crate::shell_integration::{finalize_shell_task_batch, sync_shell_status_to_ui};
use crate::state::{RenameModalMode, SharedState, upgrade_ui_state};
use crate::ui_sync::{
    apply_preset_to_compress_dialog, exit_mini_mode_if_needed, open_extract_dialog_for_active_tab,
    parse_volume_size_mb, refresh_compress_cli_preview, sync_compress_extension, sync_recent_list,
    sync_tabs_and_active_view,
};
use crate::win_native::{
    DragOutAsyncHooks, DragOutOutcome, copy_virtual_entries_to_clipboard,
    spawn_background_temp_cleanup, start_fast_drag_out,
};
use crate::workflows::{
    start_compress_job, start_extract_job, start_inplace_update, start_open_archive,
    start_reproducible_compress_job, start_test_archive,
};
use crate::{ARCHIVE_DIALOG_EXTENSIONS, MainWindow, save_settings_async, worker};

fn is_writable_container_format(format: &ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::SevenZip | ArchiveFormat::Zip | ArchiveFormat::Tar
    )
}

pub(crate) fn process_dropped_paths(app: &MainWindow, state: &SharedState, paths: Vec<PathBuf>) {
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

pub(crate) fn open_compress_dialog_with_inputs(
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


pub(crate) fn wire_archive_and_tab_callbacks(app: &MainWindow, state: &SharedState) {
    // open-archive()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let picked = FileDialog::new()
                .set_title("打开压缩包")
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
                .set_title("选择要添加到压缩包的文件")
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
            app.set_rename_dialog_title("新建文件夹".into());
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
                    app.set_rename_dialog_title("重命名".into());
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


pub(crate) fn wire_compress_dialog_callbacks(app: &MainWindow, state: &SharedState) {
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
                .set_title("选择压缩包保存位置")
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
            // -1 denotes a custom format, not the first built-in preset.
            if idx == -1 {
                let (_, _, ext) = format_from_compress_idx(app.get_compress_format_idx());
                sync_compress_extension(&app, ext);
                refresh_compress_cli_preview(&app, &st);
                return;
            }
            let preset = st.borrow().presets.get(idx as usize).cloned();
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
                app.set_status_text("请指定压缩包保存位置".into());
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
