//! Tools dialog Tab 1 (Damaged ZIP Repair & 7z Diagnostics) and Tab 2 (9-Algorithm Hash &
//! Checksum Manifest Verification) callbacks.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use rfd::FileDialog;
use sealbox_sdk::{CancelToken, ManifestVerifyStatus};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::models::format_bytes;
use crate::state::SharedState;
use crate::win_native::copy_text_to_clipboard;
use crate::{HashDigestRow, MainWindow, worker};

pub(super) fn wire_repair_and_hash_callbacks(app: &MainWindow, state: &SharedState) {
    // ---- Tab 1: Damaged ZIP Repair & 7z Diagnostics ----
    {
        let weak = app.as_weak();
        app.on_tools_repair_pick_input(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择损坏的 ZIP 或待诊断的 7z 归档")
                .add_filter("ZIP / 7z 归档", &["zip", "7z"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                let in_str = path.to_string_lossy().into_owned();
                app.set_tools_repair_input_path(in_str.into());
                if app.get_tools_repair_output_path().trim().is_empty()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                {
                    let stem = path
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "repaired".to_string());
                    let out = path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{stem}.repaired.zip"));
                    app.set_tools_repair_output_path(out.to_string_lossy().into_owned().into());
                }
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_pick_output(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择修复后的 ZIP 保存路径")
                .add_filter("ZIP 归档", &["zip"])
                .save_file()
            {
                app.set_tools_repair_output_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_zip(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let input_str = app.get_tools_repair_input_path().trim().to_string();
            if input_str.is_empty() {
                app.set_tools_repair_log("请先选择待修复的损坏 ZIP 文件。".into());
                return;
            }
            let input_path = PathBuf::from(&input_str);
            let output_str = app.get_tools_repair_output_path().trim().to_string();
            let output_path = if output_str.is_empty() {
                let stem = input_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive".to_string());
                let auto = input_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("{stem}.repaired.zip"));
                app.set_tools_repair_output_path(auto.to_string_lossy().into_owned().into());
                auto
            } else {
                PathBuf::from(output_str)
            };

            app.set_tools_busy(true);
            app.set_tools_repair_log("正在流式扫描 Local File Header 并重建中央目录...".into());
            let weak_done = app.as_weak();
            worker::repair_zip_job(input_path, output_path.clone(), move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "ZIP 修复完成 → {}\n扫描字节：{}\n原 EOCD 有效：{}\n发现条目：{} · 成功挽救：{} · 跳过：{}",
                                output_path.display(),
                                format_bytes(rep.bytes_scanned),
                                if rep.had_valid_eocd { "是" } else { "否（已重建）" },
                                rep.entries_found,
                                rep.entries_recovered,
                                rep.entries_skipped
                            );
                            if !rep.recovered_names.is_empty() {
                                log.push_str("\n\n已恢复条目：");
                                for name in rep.recovered_names.iter().take(50) {
                                    log.push_str(&format!("\n  + {name}"));
                                }
                                if rep.recovered_names.len() > 50 {
                                    log.push_str(&format!(
                                        "\n  ... 及另外 {} 项",
                                        rep.recovered_names.len() - 50
                                    ));
                                }
                            }
                            if !rep.warnings.is_empty() {
                                log.push_str("\n\n警告：");
                                for w in &rep.warnings {
                                    log.push_str(&format!("\n  ! {w}"));
                                }
                            }
                            app.set_tools_repair_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_repair_log(format!("ZIP 修复失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_repair_diagnose_7z(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let input_str = app.get_tools_repair_input_path().trim().to_string();
            if input_str.is_empty() {
                app.set_tools_repair_log("请先选择待诊断的 7z 归档。".into());
                return;
            }
            app.set_tools_busy(true);
            app.set_tools_repair_log("正在检查 7z 32 字节签名头与尾部偏移边界...".into());
            let weak_done = app.as_weak();
            worker::diagnose_7z_job(PathBuf::from(input_str), move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(diag) => {
                            let mut log = format!(
                                "7z 结构诊断报告\n有效 7z 签名头：{}\n格式版本：{}.{}\n文件总大小：{}\nEnd Header 偏移：{}，大小：{}\n疑似截断：{}",
                                if diag.has_start_signature { "是" } else { "否" },
                                diag.version_major,
                                diag.version_minor,
                                format_bytes(diag.file_size),
                                diag.next_header_offset,
                                format_bytes(diag.next_header_size),
                                if diag.appears_truncated { "是（尾部不完整）" } else { "否" }
                            );
                            if !diag.notes.is_empty() {
                                log.push_str("\n\n诊断详情：");
                                for note in &diag.notes {
                                    log.push_str(&format!("\n  • {note}"));
                                }
                            }
                            app.set_tools_repair_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_repair_log(format!("7z 诊断失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    // ---- Tab 2: 9-Algorithm Hash & Manifest ----
    {
        let weak = app.as_weak();
        app.on_tools_hash_clear(move || {
            if let Some(app) = weak.upgrade() {
                app.set_tools_hash_rows(ModelRc::default());
                app.set_tools_hash_status("".into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_hash_pick_file(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new().set_title("选择要计算哈希的文件").pick_file() {
                app.invoke_tools_hash_clear();
                app.set_tools_hash_file_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_hash_pick_manifest(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择 GNU 校验清单文件")
                .add_filter(
                    "校验清单",
                    &[
                        "sha256",
                        "sha512",
                        "sha1",
                        "md5",
                        "b3sum",
                        "b2sum",
                        "sfv",
                        "txt",
                    ],
                )
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.invoke_tools_hash_clear();
                app.set_tools_hash_manifest_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_hash_compute_all(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.invoke_tools_hash_clear();
            let raw = app.get_tools_hash_file_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_hash_status("请先选择目标文件".into());
                return;
            }
            if Path::new(&raw).is_dir() {
                app.set_tools_hash_status("请选择单个文件，无法计算文件夹的哈希".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_hash_status("正在单遍流式计算 9 种校验和...".into());

            let weak_prog = app.as_weak();
            let weak_done = app.as_weak();
            let req = worker::HashFileRequest {
                path: PathBuf::from(raw),
                algorithms: Vec::new(),
            };
            worker::hash_file_job(
                req,
                cancel,
                move |done, total| {
                    let weak = weak_prog.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            if let Some(pct) = done.saturating_mul(100).checked_div(total) {
                                app.set_tools_hash_status(
                                    format!("计算中：{pct}% ({})", format_bytes(done)).into(),
                                );
                            }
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
                                let rows: Vec<HashDigestRow> = rep
                                    .digests
                                    .into_iter()
                                    .map(|d| HashDigestRow {
                                        algorithm: d.algorithm.name().into(),
                                        hex: d.hex.into(),
                                    })
                                    .collect();
                                app.set_tools_hash_rows(ModelRc::new(VecModel::from(rows)));
                                app.set_tools_hash_status(
                                    format!(
                                        "已完成全部 9 种哈希（{}）",
                                        format_bytes(rep.bytes_hashed)
                                    )
                                    .into(),
                                );
                            }
                            Err(err) => {
                                app.set_tools_hash_status(format!("计算失败：{err}").into());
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
        app.on_tools_hash_verify_manifest(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            app.invoke_tools_hash_clear();
            let raw = app.get_tools_hash_manifest_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_hash_status("请先选择校验清单文件".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_hash_status("正在验证校验清单...".into());

            let req = worker::VerifyManifestRequest {
                manifest_path: PathBuf::from(raw),
                base_dir: None,
                algorithm: None,
            };
            let weak_done = app.as_weak();
            worker::verify_manifest_job(req, cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(res) => {
                            let mut ok_n = 0usize;
                            let mut bad_n = 0usize;
                            let mut rows = Vec::with_capacity(res.items.len());
                            for item in res.items {
                                let (badge, detail) = match item.status {
                                    ManifestVerifyStatus::Ok => {
                                        ok_n += 1;
                                        ("OK", format!("{} ({})", item.relative_path, item.expected_hex))
                                    }
                                    ManifestVerifyStatus::Mismatch { actual_hex } => {
                                        bad_n += 1;
                                        (
                                            "MISMATCH",
                                            format!("{} · 实际 {actual_hex}", item.relative_path),
                                        )
                                    }
                                    ManifestVerifyStatus::Missing => {
                                        bad_n += 1;
                                        ("MISSING", format!("{} · 文件不存在", item.relative_path))
                                    }
                                    ManifestVerifyStatus::Error(e) => {
                                        bad_n += 1;
                                        ("ERROR", format!("{} · {e}", item.relative_path))
                                    }
                                };
                                rows.push(HashDigestRow {
                                    algorithm: badge.into(),
                                    hex: detail.into(),
                                });
                            }
                            app.set_tools_hash_rows(ModelRc::new(VecModel::from(rows)));
                            let manifest_name = res
                                .manifest_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| res.manifest_path.display().to_string());
                            app.set_tools_hash_status(
                                format!(
                                    "{manifest_name} ({}) 验证完成：通过 {ok_n} · 异常 {bad_n}",
                                    res.algorithm.name()
                                )
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_tools_hash_status(format!("清单验证失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        app.on_tools_hash_copy_digest(move |hex| {
            let Some(app) = weak.upgrade() else {
                return;
            };
            match copy_text_to_clipboard(hex.as_str()) {
                Ok(()) => app.set_tools_hash_status("已复制摘要到系统剪贴板".into()),
                Err(err) => app.set_tools_hash_status(format!("复制失败：{err}").into()),
            }
        });
    }
}
