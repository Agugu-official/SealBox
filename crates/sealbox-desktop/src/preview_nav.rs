use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sealbox_core::SealBoxError;
use sealbox_core::archive::{ArchiveEntry, CancelToken, ConflictPolicy, ExtractOptions};
use sealbox_core::engine::{ArchiveEngine, ArchiveSource, is_nested_archive_entry};
use sealbox_core::password::SecretPassword;
use sealbox_core::preview::{
    PreviewContent, PreviewLimits, decode_thumbnail_from_bytes, is_supported_image_ext,
};
use sealbox_core::security::{SecureTempDir, sanitize_archive_path};
use sealbox_core::tree::SortOrder;
use slint::ComponentHandle;

use crate::helpers::{
    codepage_from_idx, format_hex_dump, invalidate_gallery, invalidate_preview, sort_col_from_idx,
    sort_col_to_idx,
};
use crate::models::{CachedRgbaFrame, format_bytes};
use crate::state::{GalleryItemMeta, SharedState, new_gallery_queue, upgrade_ui_state};
use crate::ui_sync::{sync_selection_badges, sync_tabs_and_active_view};
use crate::win_native::{DragOutItem, shell_open_path, spawn_background_temp_cleanup};
use crate::workflows::start_nested_open;
use crate::{MainWindow, worker};

/// Maximum uncompressed byte cap (256 MiB) for external preview staging and drag-out streaming.
const MAX_EXTERNAL_PREVIEW_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum uncompressed byte cap (512 MiB) per virtual file in zero-temp OLE drag-out.
const MAX_DRAG_OUT_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
/// Thumbnail dimension box for Gallery View async decoding.
const GALLERY_THUMB_MAX_DIM: u32 = 256;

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

pub(crate) fn load_gallery_for_active_tab(app: &MainWindow, state: &SharedState) {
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

pub(crate) fn build_drag_out_items(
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

pub(crate) fn build_clipboard_items(state: &SharedState) -> Result<Vec<DragOutItem>, String> {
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


pub(crate) fn wire_navigation_and_selection_callbacks(app: &MainWindow, state: &SharedState) {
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

    // explorer-click-dir(string)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_explorer_click_dir(move |dir_path| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let (dir_changed, explorer_changed, explorer_model) = {
                let guard = st.borrow();
                let res = guard
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .map_or((false, false), |tab| {
                        tab.view.click_explorer_dir(dir_path.as_str())
                    });
                (res.0, res.1, Rc::clone(&guard.explorer_model))
            };
            if dir_changed {
                app.set_selected_row_index(-1);
                sync_tabs_and_active_view(&app, &st, false);
            } else if explorer_changed {
                explorer_model.notify_reset();
            }
        });
    }

    // explorer-select-file(string, int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_explorer_select_file(move |full_path, entry_index| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let entry_idx = (entry_index >= 0).then_some(entry_index as u32);
            let row_idx = st
                .borrow()
                .tabs
                .borrow_mut()
                .active_tab_mut()
                .and_then(|tab| tab.view.select_explorer_file(full_path.as_str(), entry_idx));
            app.set_selected_row_index(row_idx.map_or(-1, |idx| idx as i32));
            sync_tabs_and_active_view(&app, &st, false);
            sync_selection_badges(&app, &st);
        });
    }

    // explorer-activate-file(string, int)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_explorer_activate_file(move |full_path, entry_index| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if entry_index < 0 {
                return;
            }
            let entry_u32 = entry_index as u32;
            enum Action {
                OpenNested(ArchiveEntry),
                Preview(ArchiveEntry),
                RejectSymlink(String),
            }
            let (row_idx, action) = {
                let guard = st.borrow();
                let mut tm = guard.tabs.borrow_mut();
                let Some(tab) = tm.active_tab_mut() else {
                    return;
                };
                let row_idx = tab
                    .view
                    .select_explorer_file(full_path.as_str(), Some(entry_u32));
                let action = tab.view.entry_by_index(entry_u32).cloned().map(|entry| {
                    if entry.is_symlink {
                        Action::RejectSymlink(entry.path)
                    } else if is_nested_archive_entry(&entry.path) {
                        Action::OpenNested(entry)
                    } else {
                        Action::Preview(entry)
                    }
                });
                (row_idx, action)
            };
            app.set_selected_row_index(row_idx.map_or(-1, |idx| idx as i32));
            sync_tabs_and_active_view(&app, &st, false);
            sync_selection_badges(&app, &st);
            match action {
                Some(Action::OpenNested(entry)) => {
                    start_nested_open(&app, &st, entry, None, None, false);
                }
                Some(Action::Preview(entry)) => open_preview_for_entry(&app, &st, entry, false),
                Some(Action::RejectSymlink(path)) => {
                    app.set_status_text(
                        format!("安全拦截：已禁止打开或预览符号链接条目 {path}").into(),
                    );
                }
                None => {}
            }
        });
    }

    // toggle-dir-expand(string)
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_dir_expand(move |dir_path| {
            let Some(_app) = weak.upgrade() else {
                return;
            };
            let (changed, explorer_model) = {
                let guard = st.borrow();
                let changed = guard
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .is_some_and(|tab| tab.view.toggle_dir_expanded(dir_path.as_str()));
                (changed, Rc::clone(&guard.explorer_model))
            };
            if changed {
                explorer_model.notify_reset();
            }
        });
    }

    // collapse-all-dirs()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_collapse_all_dirs(move || {
            let Some(_app) = weak.upgrade() else {
                return;
            };
            let (changed, explorer_model) = {
                let guard = st.borrow();
                let changed = guard
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .is_some_and(|tab| tab.view.collapse_all_dirs());
                (changed, Rc::clone(&guard.explorer_model))
            };
            if changed {
                explorer_model.notify_reset();
            }
        });
    }

    // expand-all-dirs()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_expand_all_dirs(move || {
            let Some(_app) = weak.upgrade() else {
                return;
            };
            let (changed, explorer_model) = {
                let guard = st.borrow();
                let changed = guard
                    .tabs
                    .borrow_mut()
                    .active_tab_mut()
                    .is_some_and(|tab| tab.view.expand_all_dirs());
                (changed, Rc::clone(&guard.explorer_model))
            };
            if changed {
                explorer_model.notify_reset();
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

pub(crate) fn wire_preview_callbacks(app: &MainWindow, state: &SharedState) {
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
