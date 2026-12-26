use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use sealbox_sdk::{
    ArchiveFormat, CompressOptions, CompressionMethod, ConflictPolicy, FilterOptions, SealBoxError,
    SecretPassword, SmartExtractMode,
};
use slint::ComponentHandle;

use crate::archive_callbacks::{open_compress_dialog_with_inputs, process_dropped_paths};
use crate::helpers::{
    derive_quick_archive_path_in_dir, dispatch_progress_to_ui, finish_task_bar, set_task_running,
    summarize_paths,
};
use crate::models::format_bytes;
use crate::settings::{ConfigStorageMode, active_config_mode, default_config_dir};
use crate::shell_cli::{
    ShellAction, ShellCommand, derive_extract_folder_name, shell_help_text,
};
use crate::shell_registry::{
    MenuStyle, RegisterShellOptions, ShellRegistrationStatus, query_shell_status,
    register_file_associations, register_shell, register_thumbnail_provider,
    unregister_file_associations, unregister_shell, unregister_thumbnail_provider,
};
use crate::state::{
    PendingPasswordAction, SharedState, ShellTaskBatch, ShellTaskKind, upgrade_ui_state,
};
use crate::ui_sync::{
    exit_mini_mode_if_needed, resize_window_for_mode, resize_window_for_shell_task,
};
use crate::vault_callbacks::open_password_prompt;
use crate::win_native::shell_open_path;
use crate::workflows::start_open_archive;
use crate::{MainWindow, worker};

// ============================================================================
// Windows Shell Integration (Headless CLI, UI Status Sync & Compact Task Mode)
// ============================================================================

#[cfg(windows)]
pub(crate) fn attach_parent_console_if_available() {
    // SAFETY: Attaching to the parent process's console (when invoked from cmd/PowerShell)
    // is safe and returns 0 harmlessly when launched without an attached console.
    unsafe {
        let _ = windows_sys::Win32::System::Console::AttachConsole(
            windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn attach_parent_console_if_available() {}

pub(crate) fn format_config_mode_cli(mode: ConfigStorageMode) -> &'static str {
    match mode {
        ConfigStorageMode::EnvOverride => "env-override (SEALBOX_CONFIG_DIR)",
        ConfigStorageMode::Portable => "portable (<exe_dir>/data)",
        ConfigStorageMode::DebugIsolated => "debug-isolated (SealBox-Dev)",
        ConfigStorageMode::Standard => "standard",
    }
}

pub(crate) fn format_config_mode_ui(mode: ConfigStorageMode) -> &'static str {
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

pub(crate) fn execute_headless_shell_command(cmd: ShellCommand) -> i32 {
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

pub(crate) fn sync_shell_status_to_ui(app: &MainWindow) -> ShellRegistrationStatus {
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
        app.set_shell_task_warning(false);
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
    app.set_shell_task_batch(total_items > 1);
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
            skipped_items: Vec::new(),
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

pub(crate) fn resume_pending_shell_task_if_ready(app: &MainWindow, state: &SharedState) {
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

pub(crate) fn advance_shell_task_batch(app: &MainWindow, state: &SharedState) {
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

pub(crate) fn launch_shell_extract_item(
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
pub(crate) fn launch_shell_test_item(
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
        strip_metadata: false,
        deterministic: false,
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
                            app.set_shell_task_warning(true);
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

pub(crate) fn finalize_shell_task_batch(app: &MainWindow, state: &SharedState, batch: ShellTaskBatch) {
    app.set_shell_task_batch(false);
    let elapsed_ms = batch.started_at.elapsed().as_millis();
    let failed = batch.failed_items.len();
    let skipped = batch.skipped_items.len();
    let finished = batch.completed_ok + failed + skipped;
    let clean_success = !batch.cancelled && batch.completed_ok == batch.total_items;
    let label = batch.kind.label();

    let (title, detail, issues) = if clean_success {
        let testing = matches!(batch.kind, ShellTaskKind::TestArchive);
        let title = if testing {
            "压缩包完整性校验通过".to_string()
        } else {
            format!("{label}完成")
        };
        let detail = if batch.total_items == 1 && !batch.last_summary_detail.is_empty() {
            batch.last_summary_detail
        } else {
            format!("全部 {} 项成功 · {elapsed_ms} ms", batch.total_items)
        };
        (title, detail, String::new())
    } else {
        let pending = batch.remaining_paths.len();
        // A running item has already left the queue, even while awaiting its password.
        let interrupted = batch.total_items.saturating_sub(finished + pending);
        let outcome = if batch.cancelled {
            "已取消"
        } else if failed == batch.total_items {
            "失败"
        } else if failed > 0 {
            "部分失败"
        } else {
            "已跳过"
        };
        let mut detail = format!(
            "成功 {} · 跳过 {skipped} · 失败 {failed}",
            batch.completed_ok
        );
        if interrupted > 0 {
            detail.push_str(&format!(" · 取消 {interrupted}"));
        }
        if pending > 0 {
            detail.push_str(&format!(" · 未开始 {pending}"));
        }
        let mut issues = batch.failed_items;
        issues.extend(batch.skipped_items);
        if issues.is_empty() {
            issues.push("已停止处理，已完成的项目不受影响".into());
        }
        (format!("{label} · {outcome}"), detail, issues.join("\n"))
    };

    let mut status = format!("{title} · {detail}");
    if let Some(first) = issues.lines().next() {
        status.push_str(" · ");
        status.push_str(first);
    }
    app.set_status_text(status.into());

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
        let progress = finished as f32 / batch.total_items.max(1) as f32;
        app.set_shell_task_warning(!clean_success && failed == 0);
        app.set_task_title(title.into());
        app.set_task_detail(detail.into());
        app.set_task_progress(progress);
        app.set_shell_task_error(issues.into());
        app.set_shell_task_done(true);
        if clean_success && batch.kind.auto_close_on_clean_success() {
            schedule_shell_task_auto_close(app);
        }
    }
}

pub(crate) fn dispatch_shell_launch_action(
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
            if app.get_tools_busy() {
                app.set_status_text("请等待当前工具任务完成后再计算哈希".into());
                return;
            }
            app.set_tools_active_tab(2);
            app.set_tools_dialog_open(true);
            match paths.as_slice() {
                [] => {}
                [file] => {
                    app.set_tools_hash_file_path(file.to_string_lossy().into_owned().into());
                    app.invoke_tools_hash_compute_all();
                }
                _ => {
                    app.set_tools_hash_file_path("".into());
                    app.invoke_tools_hash_clear();
                    app.set_tools_hash_status("一次只能计算一个文件，请重新选择".into());
                }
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

pub(crate) fn wire_shell_callbacks(app: &MainWindow, state: &SharedState) {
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
