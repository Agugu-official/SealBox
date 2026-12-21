//! Tools dialog Tab 3 (Batch Format Conversion) and Tab 4 (Offline Password Recovery) callbacks.

use std::path::PathBuf;
use std::rc::Rc;

use rfd::FileDialog;
use sealbox_core::archive::{CancelToken, CompressOptions};
use sealbox_core::recovery::{RecoveryConfig, RecoveryStrategy, RuleTransform};
use slint::ComponentHandle;

use crate::helpers::{format_from_compress_idx, method_from_idx, summarize_paths};
use crate::state::{SharedState, upgrade_ui_state};
use crate::{ARCHIVE_DIALOG_EXTENSIONS, MainWindow, worker};

/// Placeholder shown in ToolsDialog when a recovered password is hidden (never stores plaintext).
const MASKED_PASSWORD_PLACEHOLDER: &str = "••••••••••••";

pub(super) fn wire_convert_and_recovery_callbacks(app: &MainWindow, state: &SharedState) {
    // ---- Tab 3: Batch Format Conversion ----
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_convert_pick_inputs(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(files) = FileDialog::new()
                .set_title("选择要批量转换格式的源归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_files()
            {
                if files.is_empty() {
                    return;
                }
                let summary = summarize_paths(&files);
                if app.get_tools_convert_output_dir().trim().is_empty() {
                    if let Some(parent) = files[0].parent().filter(|p| !p.as_os_str().is_empty()) {
                        app.set_tools_convert_output_dir(
                            parent.to_string_lossy().into_owned().into(),
                        );
                    }
                }
                st.borrow_mut().tools_convert_inputs = files;
                app.set_tools_convert_inputs_summary(summary.into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_convert_pick_output_dir(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(dir) = FileDialog::new().set_title("选择批量转换输出目录").pick_folder() {
                app.set_tools_convert_output_dir(dir.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_convert_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_convert_log("7-Zip 原生引擎不可用，无法执行批量转换。".into());
                return;
            };
            let inputs = st.borrow().tools_convert_inputs.clone();
            if inputs.is_empty() {
                app.set_tools_convert_log("请先选择至少一个源归档。".into());
                return;
            }
            let out_dir = app.get_tools_convert_output_dir().trim().to_string();
            if out_dir.is_empty() {
                app.set_tools_convert_log("请先选择输出目录。".into());
                return;
            }

            let (format, _, _) = format_from_compress_idx(app.get_tools_convert_format_idx());
            let method = method_from_idx(app.get_tools_convert_method_idx());
            let level = Some(app.get_tools_convert_level().clamp(0, 9) as u32);
            let delete_originals = app.get_tools_convert_delete_originals();

            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_convert_log(
                format!("开始批量转换 {} 个归档...", inputs.len()).into(),
            );

            let req = worker::BatchConvertRequest {
                inputs,
                output_dir: PathBuf::from(out_dir),
                source_password: None,
                source_keyfile_path: None,
                target_options: CompressOptions {
                    format,
                    method,
                    level,
                    threads: 0,
                    solid: true,
                    ..CompressOptions::default()
                },
                delete_originals,
            };

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            worker::batch_convert_job(
                engine,
                req,
                cancel,
                move |idx, total, src_path| {
                    let label = src_path.display().to_string();
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            app.set_tools_convert_log(
                                format!("正在转换 [{}/{}]：{label}", idx + 1, total).into(),
                            );
                        }
                    });
                },
                move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(rep) => {
                                let mut log = format!(
                                    "批量转换结束：成功 {} / {} · 失败 {} · 已删除原归档 {}",
                                    rep.succeeded, rep.total, rep.failed, rep.deleted_originals
                                );
                                for item in &rep.items {
                                    if let Some(err) = &item.error {
                                        log.push_str(&format!(
                                            "\n  ✗ {} -> {err}",
                                            item.source.display()
                                        ));
                                    } else if let Some(out) = &item.output {
                                        log.push_str(&format!(
                                            "\n  ✓ {} -> {}{}",
                                            item.source.display(),
                                            out.display(),
                                            if item.deleted_original {
                                                " [原文件已删除]"
                                            } else {
                                                ""
                                            }
                                        ));
                                    }
                                }
                                app.set_tools_convert_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_convert_log(format!("批量转换失败：{err}").into());
                            }
                        }
                    });
                },
            );
        });
    }

    // ---- Tab 4: Offline Password Recovery ----
    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择要恢复密码的加密归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_recovery_archive_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_wordlist(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 UTF-8 密码字典文件")
                .add_filter("文本词表", &["txt", "lst", "dic"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_recovery_wordlist_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_recovery_pick_checkpoint(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择或新建断点续算 JSON 文件")
                .set_file_name("recovery.checkpoint.json")
                .add_filter("JSON 断点文件", &["json"])
                .save_file()
            {
                app.set_tools_recovery_checkpoint_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_recovery_status_text("7-Zip 原生引擎不可用".into());
                return;
            };
            let archive_str = app.get_tools_recovery_archive_path().trim().to_string();
            if archive_str.is_empty() {
                app.set_tools_recovery_status_text("请先选择加密归档文件".into());
                return;
            }

            let strategy = if app.get_tools_recovery_mode() == 0 {
                let pattern = app.get_tools_recovery_mask().to_string();
                if pattern.is_empty() {
                    app.set_tools_recovery_status_text("请输入掩码表达式（例如 ab?d?d）".into());
                    return;
                }
                RecoveryStrategy::Mask {
                    pattern,
                    custom_charset: None,
                }
            } else {
                let wordlist = app.get_tools_recovery_wordlist_path().trim().to_string();
                if wordlist.is_empty() {
                    app.set_tools_recovery_status_text("请先选择 UTF-8 词表文件".into());
                    return;
                }
                let mut rules = vec![RuleTransform::AsIs];
                if app.get_tools_recovery_rule_lower() {
                    rules.push(RuleTransform::Lowercase);
                }
                if app.get_tools_recovery_rule_upper() {
                    rules.push(RuleTransform::Uppercase);
                }
                if app.get_tools_recovery_rule_capitalize() {
                    rules.push(RuleTransform::Capitalize);
                }
                if app.get_tools_recovery_rule_leet() {
                    rules.push(RuleTransform::LeetSpeak);
                }
                RecoveryStrategy::Dictionary {
                    wordlist_path: PathBuf::from(wordlist),
                    rules,
                }
            };

            let cp_str = app.get_tools_recovery_checkpoint_path().trim().to_string();
            let mut config = RecoveryConfig::new(strategy);
            if !cp_str.is_empty() {
                config.checkpoint_path = Some(PathBuf::from(cp_str));
            }

            let cancel = CancelToken::new();
            {
                let mut guard = st.borrow_mut();
                guard.recovery_cancel = Some(cancel.clone());
                guard.recovered_password = None;
            }

            app.set_tools_recovery_running(true);
            app.set_tools_recovery_found(false);
            app.set_tools_recovery_reveal(false);
            app.set_tools_recovery_result_text("".into());
            app.set_tools_recovery_progress(0.0);
            app.set_tools_recovery_attempts_text("0".into());
            app.set_tools_recovery_rate_text("0 /s".into());
            app.set_tools_recovery_status_text("多线程零落盘恢复任务已启动...".into());

            let req = worker::PasswordRecoveryRequest {
                archive_path: PathBuf::from(archive_str),
                config,
            };

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            worker::password_recovery_job(
                engine,
                req,
                cancel,
                move |prog| {
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            app.set_tools_recovery_attempts_text(prog.attempts.to_string().into());
                            app.set_tools_recovery_rate_text(
                                format!("{:.0} /s", prog.attempts_per_sec).into(),
                            );
                            if let Some(total) = prog.total_estimated.filter(|&t| t > 0) {
                                let ratio = (prog.attempts as f64 / total as f64).clamp(0.0, 1.0)
                                    as f32;
                                app.set_tools_recovery_progress(ratio);
                                app.set_tools_recovery_status_text(
                                    format!(
                                        "进度：{}/{}（当前样本 {}）",
                                        prog.attempts, total, prog.current_sample_masked
                                    )
                                    .into(),
                                );
                            } else {
                                app.set_tools_recovery_status_text(
                                    format!("已尝试 {} 次（{}）", prog.attempts, prog.current_sample_masked)
                                        .into(),
                                );
                            }
                        }
                    });
                },
                move |result| {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(st) = upgrade_ui_state() {
                            st.borrow_mut().recovery_cancel = None;
                        }
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_recovery_running(false);
                        match result {
                            Ok(outcome) => {
                                app.set_tools_recovery_attempts_text(
                                    outcome.attempts.to_string().into(),
                                );
                                if let Some(secret) = outcome.found_password {
                                    if let Some(st) = upgrade_ui_state() {
                                        st.borrow_mut().recovered_password = Some(secret);
                                    }
                                    app.set_tools_recovery_progress(1.0);
                                    app.set_tools_recovery_found(true);
                                    app.set_tools_recovery_reveal(false);
                                    // Keep plaintext out of unzeroized Slint SharedString until explicit reveal.
                                    app.set_tools_recovery_result_text(
                                        MASKED_PASSWORD_PLACEHOLDER.into(),
                                    );
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已恢复密码！共尝试 {} 次，耗时 {} ms（默认掩码保护）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                } else if outcome.cancelled {
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已暂停（尝试 {} 次，耗时 {} ms，若配置了断点文件已原子保存）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                } else {
                                    app.set_tools_recovery_progress(1.0);
                                    app.set_tools_recovery_status_text(
                                        format!(
                                            "已穷尽候选空间未命中（尝试 {} 次，耗时 {} ms）",
                                            outcome.attempts, outcome.elapsed_ms
                                        )
                                        .into(),
                                    );
                                }
                            }
                            Err(err) => {
                                app.set_tools_recovery_status_text(
                                    format!("恢复任务失败：{err}").into(),
                                );
                            }
                        }
                    });
                },
            );
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_cancel(move || {
            if let Some(cancel) = st.borrow().recovery_cancel.as_ref() {
                cancel.cancel();
            }
            if let Some(app) = weak.upgrade() {
                app.set_tools_recovery_status_text("正在停止工作线程并保存断点...".into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_recovery_toggle_reveal(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let next_reveal = !app.get_tools_recovery_reveal();
            if next_reveal {
                if let Some(secret) = st.borrow().recovered_password.as_ref() {
                    app.set_tools_recovery_result_text(secret.expose().into());
                    app.set_tools_recovery_reveal(true);
                }
            } else {
                app.set_tools_recovery_reveal(false);
                app.set_tools_recovery_result_text(MASKED_PASSWORD_PLACEHOLDER.into());
            }
        });
    }
}
