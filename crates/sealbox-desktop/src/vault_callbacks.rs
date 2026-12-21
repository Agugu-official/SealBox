use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use rfd::FileDialog;
use sealbox_core::SealBoxError;
use sealbox_core::archive::ConflictPolicy;
use sealbox_core::password::{PasswordRecord, PasswordVault, SecretPassword};
use sealbox_core::security::{SecureTempDir, sanitize_archive_path};
use sealbox_core::sync::KeyringProvider;
use sealbox_core::vault_import::VaultImportFormat;
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::helpers::{
    auto_lock_preset_idx_from_minutes, clipboard_password_error_message, conflict_mode_from_idx,
    format_vault_import_summary, format_vault_rows, parse_vault_auto_lock_input,
    read_clipboard_password, touch_activity, vault_keyring_id,
};
use crate::settings::{self, MAX_VAULT_AUTO_LOCK_MINUTES};
use crate::shell_integration::{
    advance_shell_task_batch, launch_shell_extract_item, launch_shell_test_item,
    resume_pending_shell_task_if_ready,
};
use crate::state::{
    PendingPasswordAction, QueuedPasswordPrompt, RenameModalMode, SharedState, upgrade_ui_state,
};
use crate::ui_sync::resize_window_for_shell_task;
use crate::win_native::{WindowsCredentialKeyring, spawn_background_temp_cleanup};
use crate::workflows::{
    start_extract_job, start_inplace_update, start_nested_open, start_open_archive,
    start_test_archive,
};
use crate::{MainWindow, VaultRow, save_settings_async, worker};

// ============================================================================
// Password Prompt & Vault Workflows
// ============================================================================

pub(crate) fn open_password_prompt(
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

pub(crate) fn lock_vault_state(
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

pub(crate) fn trigger_vault_unlock(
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


pub(crate) fn wire_vault_and_banner_callbacks(app: &MainWindow, state: &SharedState) {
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


pub(crate) fn find_open_tab_password(state: &SharedState, target: &Path) -> Option<SecretPassword> {
    let guard = state.borrow();
    let tm = guard.tabs.borrow();
    tm.tabs()
        .iter()
        .find(|tab| tab.archive_path == target)
        .and_then(|tab| tab.password.clone())
}

pub(crate) fn wire_prompt_dialog_callbacks(app: &MainWindow, state: &SharedState) {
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
