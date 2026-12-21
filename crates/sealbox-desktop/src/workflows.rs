use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use sealbox_core::SealBoxError;
use sealbox_core::archive::{ArchiveEntry, ProgressEvent};
use sealbox_core::encoding::CodepageId;
use sealbox_core::engine::ArchiveEngine;
use sealbox_core::filter::{ArchiveFilter, collect_compress_items_filtered};
use sealbox_core::keyfile::derive_2fa_password;
use sealbox_core::password::SecretPassword;
use sealbox_core::reproducible::{
    PrivacyPackOptions, apply_deterministic_compress_options, prepare_reproducible_items,
};
use sealbox_core::security::{SecureTempDir, reject_if_symlink_or_reparse};
use sealbox_core::sfx::create_sfx_archive;
use sealbox_core::smart_extract::SmartExtractMode;
use slint::ComponentHandle;

use crate::helpers::{
    dispatch_progress_to_ui, finish_task_bar, invalidate_gallery, invalidate_preview,
    set_task_running, summarize_paths,
};
use crate::models::{OpenArchivePayload, format_bytes};
use crate::state::{
    PendingPasswordAction, PendingSavePassword, SharedState, TabSessionStack, upgrade_ui_state,
};
use crate::ui_sync::{
    exit_mini_mode_if_needed, open_extract_dialog_for_active_tab, sync_recent_list,
    sync_tabs_and_active_view,
};
use crate::vault_callbacks::open_password_prompt;
use crate::win_native::{reveal_in_explorer, shell_open_path, spawn_background_temp_cleanup};
use crate::{MainWindow, save_settings_async, worker};

// ============================================================================
// Core Async Workflows (Open, Nested Open, Extract, Compress, Update, Test)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) fn start_open_archive(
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

pub(crate) fn start_nested_open(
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

pub(crate) fn start_extract_job(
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

pub(crate) fn start_compress_job(app: &MainWindow, state: &SharedState, req: worker::CompressRequest) {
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

pub(crate) fn start_reproducible_compress_job(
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

pub(crate) fn start_inplace_update(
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

pub(crate) fn start_test_archive(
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
