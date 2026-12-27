#![cfg_attr(all(not(debug_assertions), not(test)), windows_subsystem = "windows")]

mod archive_callbacks;
mod file_icons;
mod helpers;
mod logging;
mod models;
mod preview_nav;
mod settings;
mod shell;
pub(crate) use shell::cli as shell_cli;
pub(crate) use shell::integration as shell_integration;
pub(crate) use shell::registry as shell_registry;
mod state;
mod tools_callbacks;
mod ui_sync;
mod vault_callbacks;
mod win_native;
mod workflows;

const _: () = assert!(
    cfg!(feature = "foss") == sealbox_sdk::FOSS,
    "sealbox-desktop and sealbox-sdk must use the same foss feature"
);

#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use sealbox_sdk::{CodepageId, KeyringProvider, SevenZipEngine, sweep_stale_temp_dirs, worker};
use slint::winit_030::winit::dpi::LogicalSize;
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::{EventResult, WinitWindowAccessor, winit};
use slint::{CloseRequestResponse, ComponentHandle, ModelRc, SharedString, VecModel};

use crate::archive_callbacks::{
    process_dropped_paths, wire_archive_and_tab_callbacks, wire_compress_dialog_callbacks,
};
use crate::helpers::{
    apply_native_theme, apply_native_theme_to_winit, should_auto_lock_vault, vault_keyring_id,
};
use crate::models::{ByteCappedImageCache, DEFAULT_IMAGE_CACHE_MAX_BYTES, TabManager};
use crate::preview_nav::{wire_navigation_and_selection_callbacks, wire_preview_callbacks};
use crate::settings::{AppSettings, ThemeMode};
use crate::shell_cli::{ShellAction, ShellCommand, parse_launch_args_from_env};
use crate::shell_integration::{
    attach_parent_console_if_available, dispatch_shell_launch_action,
    execute_headless_shell_command, resume_pending_shell_task_if_ready, wire_shell_callbacks,
};
use crate::state::{
    AppState, LazyExplorerTreeModel, LazyFileTableModel, LazyGalleryGridModel,
    PendingPasswordAction, SharedState, ShellTaskKind, UiModels, clear_ui_state, register_ui_state,
    upgrade_ui_state,
};
use crate::tools_callbacks::wire_tools_dialog_callbacks;
use crate::ui_sync::{
    resize_window_for_shell_task, sync_presets_to_ui, sync_recent_list,
    wire_window_and_mode_callbacks,
};
use crate::vault_callbacks::{
    lock_vault_state, open_password_prompt, trigger_vault_unlock, wire_prompt_dialog_callbacks,
    wire_vault_and_banner_callbacks,
};
use crate::win_native::{WindowsCredentialKeyring, clear_virtual_clipboard_on_exit};

slint::include_modules!();

/// Periodic check interval (seconds) for automatic idle vault locking on the UI thread.
const VAULT_AUTO_LOCK_TICK_SECS: u64 = 15;

/// Persists `AppSettings` on a single serialized background writer thread, coalescing rapid UI
/// toggles so `sync_all()` never stalls the Slint UI event loop.
pub(crate) fn save_settings_async(snapshot: AppSettings) {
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
                    if let Err(err) = latest.save() {
                        log::warn!(
                            "failed to persist settings.json: {}",
                            logging::redact_home_in_text(&err)
                        );
                    }
                }
            });
        tx
    });
    let _ = tx.send(snapshot);
}

pub(crate) const CODEPAGES: &[(CodepageId, &str)] = &[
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

pub(crate) const ARCHIVE_DIALOG_EXTENSIONS: &[&str] = &[
    "7z", "zip",
    #[cfg(not(feature = "foss"))]
    "rar",
    "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "tzst", "lz4",
    "lz5", "liz", "br", "iso", "cab", "wim", "001",
];

// ============================================================================
// Main Entry Point & Complete Callback Wiring
// ============================================================================

// Slint converts both pixel and line deltas to lengths. Classify each event
// before conversion so high-resolution scrolling keeps its native behavior.
fn is_whole_vertical_wheel(delta: &winit::event::MouseScrollDelta) -> bool {
    matches!(
        delta,
        winit::event::MouseScrollDelta::LineDelta(x, y)
            if *x == 0.0 && *y != 0.0 && y.is_finite() && y.fract() == 0.0
    )
}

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

    // 0b) Initialize lightweight local rotating log + synchronous crash panic hook after headless
    //     CLI commands have exited so JSON/stdout management output is never polluted.
    let active_log_path = logging::init_logging();
    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let log_target = active_log_path
        .as_deref()
        .map(logging::redact_path_for_log)
        .unwrap_or_else(|| "<disabled>".to_string());
    log::info!(
        "SealBox Desktop v{} starting (profile={}, storage={:?}, shell_task={}, log={})",
        env!("CARGO_PKG_VERSION"),
        build_profile,
        settings::active_config_mode(),
        start_in_shell_task_mode,
        log_target,
    );

    // Keep winit for drag-and-drop and native window hooks. Avoid OpenGL startup
    // on Windows by default, while honoring an explicit SLINT_BACKEND renderer.
    let backend = if cfg!(windows) && std::env::var_os("SLINT_BACKEND").is_none() {
        "winit-software"
    } else {
        "winit"
    };
    let selector = slint::BackendSelector::new().backend_name(backend.into());
    #[cfg(windows)]
    let selector = if win_native::start_without_activation() {
        // Only the initial show should be passive. Keep clicks, IME and later dialogs normal.
        let first = std::cell::Cell::new(true);
        selector.with_winit_window_attributes_hook(move |attributes| {
            if first.replace(false) {
                attributes.with_active(false)
            } else {
                attributes
            }
        })
    } else {
        selector
    };
    if let Err(err) = selector.select() {
        log::error!("failed to select Slint winit backend: {err}");
        log::logger().flush();
        return Err(err);
    }

    // 2) Load persistent settings, sweep stale orphaned temp sandboxes off-thread, & load 7-Zip.
    let _ = std::thread::Builder::new()
        .name("sealbox-stale-sweep".into())
        .spawn(|| {
            let removed = sweep_stale_temp_dirs(&std::env::temp_dir(), 3600);
            if removed > 0 {
                log::info!("swept {removed} stale temporary sandbox dir(s)");
            }
        });
    let settings = AppSettings::load_or_default();
    let (engine, engine_error) = match SevenZipEngine::load_auto() {
        Ok(eng) => {
            log::info!(
                "7-Zip engine ready: formats={}, lib={}",
                eng.format_count(),
                logging::redact_path_for_log(eng.lib_path()),
            );
            (Some(eng), None)
        }
        Err(err) => {
            let raw_err = err.to_string();
            log::error!(
                "7-Zip engine unavailable: {}",
                logging::redact_home_in_text(&raw_err),
            );
            (None, Some(raw_err))
        }
    };

    // 3) Create virtualized models & shared UI state.
    let tabs = Rc::new(RefCell::new(TabManager::new()));
    let file_model = Rc::new(LazyFileTableModel::new(Rc::clone(&tabs)));
    let explorer_model = Rc::new(LazyExplorerTreeModel::new(Rc::clone(&tabs)));
    let image_cache = Rc::new(RefCell::new(ByteCappedImageCache::new(
        DEFAULT_IMAGE_CACHE_MAX_BYTES,
    )));
    let gallery_model = Rc::new(LazyGalleryGridModel::new(Rc::clone(&image_cache)));
    let state: SharedState = Rc::new(RefCell::new(AppState::new(
        engine,
        engine_error,
        settings,
        UiModels {
            tabs,
            file_model: Rc::clone(&file_model),
            explorer_model: Rc::clone(&explorer_model),
            image_cache,
            gallery_model: Rc::clone(&gallery_model),
        },
    )));
    register_ui_state(&state);

    // 4) Instantiate MainWindow & apply initial settings/models.
    let app = match MainWindow::new() {
        Ok(app) => app,
        Err(err) => {
            log::error!("failed to initialize Slint MainWindow: {err}");
            log::logger().flush();
            return Err(err);
        }
    };
    app.set_rows(ModelRc::from(file_model));
    app.set_dir_nodes(ModelRc::from(explorer_model));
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
                        if let WindowEvent::MouseWheel { delta, .. } = event {
                            if let Some(app) = app_weak.upgrade() {
                                let direct = state.borrow().settings.direct_wheel_scroll
                                    && is_whole_vertical_wheel(delta);
                                app.set_direct_wheel_event(direct);
                            }
                        }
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
            if let Err(err) = spawn_res {
                log::warn!(
                    "failed to spawn background keyring loader thread: kind={:?}",
                    err.kind()
                );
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
    match &run_result {
        Ok(()) => log::info!("SealBox Desktop exiting cleanly"),
        Err(err) => log::error!("Slint event loop terminated with error: {err}"),
    }
    log::logger().flush();
    run_result
}
