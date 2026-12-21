//! Tools dialog Tab 6 (Archive Diff) and Tab 7 (Archive Grep) callbacks.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rfd::FileDialog;
use sealbox_core::SealBoxError;
use sealbox_core::archive::{CancelToken, ConflictPolicy, ExtractOptions};
use sealbox_core::diff::{
    ArchiveDiffOptions, DiffStatus, diff_archives, extract_changed_entries,
};
use sealbox_core::engine::ArchiveSource;
use sealbox_core::grep::{GrepOptions, GrepPattern, grep_archive};
use slint::ComponentHandle;

use crate::models::format_bytes;
use crate::state::{SharedState, upgrade_ui_state};
use crate::vault_callbacks::find_open_tab_password;
use crate::{ARCHIVE_DIALOG_EXTENSIONS, MainWindow};

pub(super) fn wire_diff_and_grep_callbacks(app: &MainWindow, state: &SharedState) {
    // ---- Tab 6: Archive Diff (Zero-Extraction Comparison & Changed-Only Extract) ----
    {
        let weak = app.as_weak();
        app.on_tools_diff_pick_left(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择基准归档（左侧）")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_diff_left_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_diff_pick_right(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择目标归档（右侧）")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_diff_right_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_diff_run(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_diff_summary("7-Zip 原生引擎不可用，无法执行归档对比。".into());
                return;
            };
            let left_str = app.get_tools_diff_left_path().trim().to_string();
            let right_str = app.get_tools_diff_right_path().trim().to_string();
            if left_str.is_empty() || right_str.is_empty() {
                app.set_tools_diff_summary("请先同时选择基准归档与目标归档。".into());
                return;
            }
            let left_path = PathBuf::from(&left_str);
            let right_path = PathBuf::from(&right_str);
            let left_pw = find_open_tab_password(&st, &left_path);
            let right_pw = find_open_tab_password(&st, &right_path);
            let opts = ArchiveDiffOptions {
                ignore_timestamps: app.get_tools_diff_ignore_timestamps(),
                ..ArchiveDiffOptions::default()
            };

            st.borrow_mut().tools_diff_last_report = None;
            app.set_tools_busy(true);
            app.set_tools_diff_has_changes(false);
            app.set_tools_diff_summary("正在零落盘比对归档元数据...".into());
            app.set_tools_diff_log("".into());

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-diff".into())
                .spawn(move || {
                    let left_src = ArchiveSource::Path(left_path.to_string_lossy().into_owned());
                    let right_src = ArchiveSource::Path(right_path.to_string_lossy().into_owned());
                    let result = diff_archives(
                        &engine,
                        &left_src,
                        left_pw.as_ref(),
                        &right_src,
                        right_pw.as_ref(),
                        &opts,
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(report) => {
                                let s = &report.summary;
                                let summary_text = format!(
                                    "共 {} 项：+{} 新增 · -{} 移除 · ~{} 修改 · T {} 仅时间戳 · {} 未变更",
                                    s.total_entries,
                                    s.added,
                                    s.removed,
                                    s.modified,
                                    s.timestamp_only,
                                    s.unchanged
                                );
                                let has_extractable = s.added > 0 || s.modified > 0;
                                const MAX_DISPLAY_DIFFS: usize = 2_000;
                                let mut log = String::new();
                                let mut shown = 0usize;
                                let mut total_diffs = 0usize;
                                for entry in report.differences() {
                                    total_diffs += 1;
                                    if shown >= MAX_DISPLAY_DIFFS {
                                        continue;
                                    }
                                    shown += 1;
                                    match entry.status {
                                        DiffStatus::Added => {
                                            let sz = entry.right.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "+ {}  ({})",
                                                entry.path,
                                                format_bytes(sz)
                                            );
                                        }
                                        DiffStatus::Removed => {
                                            let sz = entry.left.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "- {}  ({})",
                                                entry.path,
                                                format_bytes(sz)
                                            );
                                        }
                                        DiffStatus::Modified => {
                                            let lsz = entry.left.as_ref().map_or(0, |m| m.size);
                                            let rsz = entry.right.as_ref().map_or(0, |m| m.size);
                                            let _ = writeln!(
                                                log,
                                                "~ {}  ({} -> {})",
                                                entry.path,
                                                format_bytes(lsz),
                                                format_bytes(rsz)
                                            );
                                        }
                                        DiffStatus::TimestampOnly => {
                                            let _ = writeln!(log, "T {}", entry.path);
                                        }
                                        DiffStatus::Unchanged => {}
                                    }
                                }
                                if total_diffs == 0 {
                                    log.push_str("两个归档在当前比对选项下完全一致，无任何差异。");
                                } else if total_diffs > MAX_DISPLAY_DIFFS {
                                    let _ = writeln!(
                                        log,
                                        "\n... 共 {total_diffs} 处差异，仅展示前 {MAX_DISPLAY_DIFFS} 条。"
                                    );
                                }
                                if let Some(st) = upgrade_ui_state() {
                                    st.borrow_mut().tools_diff_last_report =
                                        Some((right_path, report));
                                }
                                app.set_tools_diff_has_changes(has_extractable);
                                app.set_tools_diff_summary(summary_text.into());
                                app.set_tools_diff_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_diff_has_changes(false);
                                app.set_tools_diff_summary(format!("对比失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_tools_diff_summary(format!("启动对比线程失败：{err}").into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_diff_extract_changed(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_diff_summary("7-Zip 原生引擎不可用。".into());
                return;
            };
            let Some((right_path, report)) = st.borrow().tools_diff_last_report.clone() else {
                app.set_tools_diff_summary("请先执行一次归档对比。".into());
                return;
            };
            if report.summary.added == 0 && report.summary.modified == 0 {
                app.set_tools_diff_summary("当前对比结果没有可提取的新增或修改条目。".into());
                return;
            }
            let Some(dest_dir) = FileDialog::new()
                .set_title("选择仅解压变更文件的目标目录")
                .pick_folder()
            else {
                return;
            };

            let right_pw = find_open_tab_password(&st, &right_path);
            let conflict_policy = ConflictPolicy::from(st.borrow().settings.conflict_mode);
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_diff_summary(
                format!("正在提取变更文件至 {}...", dest_dir.display()).into(),
            );

            let weak_done = app.as_weak();
            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-diff-extract".into())
                .spawn(move || {
                    let right_src = ArchiveSource::Path(right_path.to_string_lossy().into_owned());
                    let base_opts = ExtractOptions {
                        output_dir: dest_dir.to_string_lossy().into_owned(),
                        conflict_policy,
                        preserve_paths: true,
                        ..ExtractOptions::default()
                    };
                    let result = extract_changed_entries(
                        &engine,
                        &right_src,
                        right_pw.as_ref(),
                        &report,
                        &base_opts,
                        &cancel,
                        &|_ev| {},
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_busy(false);
                        match result {
                            Ok(done) => {
                                let msg = format!(
                                    "已提取 {} 个变更条目（{}）至 {}",
                                    done.extracted_paths.len(),
                                    format_bytes(done.total_uncompressed_bytes),
                                    dest_dir.display()
                                );
                                app.set_tools_diff_summary(msg.clone().into());
                                app.set_status_text(msg.into());
                            }
                            Err(SealBoxError::Cancelled) => {
                                app.set_tools_diff_summary("已取消变更文件提取。".into());
                            }
                            Err(err) => {
                                app.set_tools_diff_summary(format!("提取变更文件失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                app.set_tools_busy(false);
                app.set_tools_diff_summary(format!("启动提取线程失败：{err}").into());
            }
        });
    }

    // ---- Tab 7: Archive Grep (Bounded In-Memory Full-Text & Pattern Search) ----
    {
        let weak = app.as_weak();
        app.on_tools_grep_pick_archive(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择要执行包内搜索的归档")
                .add_filter("归档文件", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_grep_archive_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_grep_start(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let Some(engine) = st.borrow().require_engine(&app) else {
                app.set_tools_grep_summary("7-Zip 原生引擎不可用，无法执行包内搜索。".into());
                return;
            };
            let archive_str = app.get_tools_grep_archive_path().trim().to_string();
            if archive_str.is_empty() {
                app.set_tools_grep_summary("请先选择要搜索的归档文件。".into());
                return;
            }
            let pattern_str = app.get_tools_grep_pattern().to_string();
            if pattern_str.is_empty() {
                app.set_tools_grep_summary("请输入搜索关键字或表达式。".into());
                return;
            }

            let case_sensitive = app.get_tools_grep_case_sensitive();
            let query = match app.get_tools_grep_mode() {
                1 => GrepPattern::regex(pattern_str, case_sensitive),
                2 => GrepPattern::glob(pattern_str, case_sensitive),
                _ => GrepPattern::literal(pattern_str, case_sensitive),
            };
            let archive_path = PathBuf::from(&archive_str);
            let password = find_open_tab_password(&st, &archive_path);
            let cancel = CancelToken::new();
            st.borrow_mut().grep_cancel = Some(cancel.clone());

            app.set_tools_grep_running(true);
            app.set_tools_grep_summary("正在内存中流式搜索归档...".into());
            app.set_tools_grep_log("".into());

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            let last_prog_ui = Mutex::new(Instant::now() - Duration::from_secs(1));

            let spawn_res = std::thread::Builder::new()
                .name("sealbox-tools-grep".into())
                .spawn(move || {
                    let source = ArchiveSource::Path(archive_path.to_string_lossy().into_owned());
                    let opts = GrepOptions::default();
                    let result = grep_archive(
                        &engine,
                        &source,
                        password.as_ref(),
                        &query,
                        &opts,
                        &cancel,
                        &|prog| {
                            let should_emit = last_prog_ui
                                .lock()
                                .map(|mut t| {
                                    if t.elapsed() >= Duration::from_millis(80) {
                                        *t = Instant::now();
                                        true
                                    } else {
                                        false
                                    }
                                })
                                .unwrap_or(false);
                            if should_emit {
                                let weak = weak_prog.clone();
                                let line = format!(
                                    "扫描中：{}/{} 文件 · {} 处命中（{}）· {}",
                                    prog.files_scanned,
                                    prog.total_candidate_files,
                                    prog.matches_found,
                                    format_bytes(prog.bytes_scanned),
                                    prog.current_entry
                                );
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(app) = weak.upgrade() {
                                        app.set_tools_grep_summary(line.into());
                                    }
                                });
                            }
                        },
                    );

                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(st) = upgrade_ui_state() {
                            st.borrow_mut().grep_cancel = None;
                        }
                        let Some(app) = weak_done.upgrade() else {
                            return;
                        };
                        app.set_tools_grep_running(false);
                        match result {
                            Ok(report) => {
                                let mut flags = String::new();
                                if report.truncated {
                                    flags.push_str(" · [已截断]");
                                }
                                if report.cancelled {
                                    flags.push_str(" · [已停止]");
                                }
                                let summary = format!(
                                    "命中 {} 处（{} / {} 文件）· 跳过二进制 {} · 跳过超大 {} · 已扫描 {}{flags}",
                                    report.matches.len(),
                                    report.files_matched,
                                    report.files_scanned,
                                    report.files_skipped_binary,
                                    report.files_skipped_oversized,
                                    format_bytes(report.bytes_scanned)
                                );
                                const MAX_DISPLAY_MATCHES: usize = 2_000;
                                let mut log = String::new();
                                for m in report.matches.iter().take(MAX_DISPLAY_MATCHES) {
                                    let _ = writeln!(
                                        log,
                                        "{}:{}: {}",
                                        m.entry_path, m.line_number, m.line_text
                                    );
                                }
                                if report.matches.is_empty() {
                                    log.push_str(if report.cancelled {
                                        "搜索已停止，尚未发现匹配行。"
                                    } else {
                                        "未找到匹配内容。"
                                    });
                                } else if report.matches.len() > MAX_DISPLAY_MATCHES {
                                    let _ = writeln!(
                                        log,
                                        "\n... 共 {} 处命中，仅展示前 {MAX_DISPLAY_MATCHES} 条。",
                                        report.matches.len()
                                    );
                                }
                                app.set_tools_grep_summary(summary.into());
                                app.set_tools_grep_log(log.into());
                            }
                            Err(err) => {
                                app.set_tools_grep_summary(format!("搜索失败：{err}").into());
                            }
                        }
                    });
                });
            if let Err(err) = spawn_res {
                st.borrow_mut().grep_cancel = None;
                app.set_tools_grep_running(false);
                app.set_tools_grep_summary(format!("启动搜索线程失败：{err}").into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_grep_cancel(move || {
            if let Some(cancel) = st.borrow().grep_cancel.as_ref() {
                cancel.cancel();
            }
            if let Some(app) = weak.upgrade() {
                app.set_tools_grep_summary("正在停止包内搜索...".into());
            }
        });
    }
}
