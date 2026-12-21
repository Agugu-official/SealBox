use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rfd::FileDialog;
use sealbox_core::SealBoxError;
use sealbox_core::archive::{CancelToken, CompressOptions, ConflictPolicy, ExtractOptions};
use sealbox_core::diff::{
    ArchiveDiffOptions, DiffStatus, diff_archives, extract_changed_entries,
};
use sealbox_core::engine::ArchiveSource;
use sealbox_core::grep::{GrepOptions, GrepPattern, grep_archive};
use sealbox_core::hash::ManifestVerifyStatus;
use sealbox_core::par2::{Par2CreateOptions, Par2FileStatus};
use sealbox_core::recovery::{RecoveryConfig, RecoveryStrategy, RuleTransform};
use slint::{ComponentHandle, ModelRc, VecModel};

use crate::helpers::{format_from_compress_idx, method_from_idx, summarize_paths};
use crate::models::format_bytes;
use crate::state::{SharedState, upgrade_ui_state};
use crate::vault_callbacks::find_open_tab_password;
use crate::win_native::copy_text_to_clipboard;
use crate::{ARCHIVE_DIALOG_EXTENSIONS, HashDigestRow, MainWindow, worker};

/// Placeholder shown in ToolsDialog when a recovered password is hidden (never stores plaintext).
const MASKED_PASSWORD_PLACEHOLDER: &str = "••••••••••••";

pub(crate) fn wire_tools_dialog_callbacks(app: &MainWindow, state: &SharedState) {
    // tools-close()
    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_close(move || {
            st.borrow_mut().recovered_password = None;
            if let Some(app) = weak.upgrade() {
                app.set_tools_recovery_reveal(false);
                app.set_tools_recovery_result_text("".into());
                app.set_tools_recovery_found(false);
                app.set_tools_dialog_open(false);
            }
        });
    }

    // ---- Tab 0: PAR2 ----
    {
        let weak = app.as_weak();
        app.on_tools_par2_pick_input(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new()
                .set_title("选择目标数据文件（创建）或 .par2 索引（校验/修复）")
                .add_filter("PAR2 索引或归档", &["par2", "7z", "zip", "rar", "tar"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                app.set_tools_par2_input_path(path.to_string_lossy().into_owned().into());
            }
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_create(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择要保护的目标文件。".into());
                return;
            }
            let input_path = PathBuf::from(&raw);
            let mut out_os = input_path.as_os_str().to_os_string();
            out_os.push(".par2");
            let output_index_path = PathBuf::from(out_os);
            let redundancy = app.get_tools_par2_redundancy().clamp(1, 50) as u8;

            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log(
                format!("正在创建 PAR2 恢复卷（冗余度 {redundancy}%）...").into(),
            );

            let req = worker::Par2CreateRequest {
                input_files: vec![input_path],
                output_index_path,
                options: Par2CreateOptions {
                    redundancy_percent: redundancy,
                    ..Par2CreateOptions::default()
                },
            };
            let weak_done = app.as_weak();
            worker::par2_create_job(req, cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "PAR2 创建成功！\n索引文件：{}\n恢复集 ID：{}\n切片大小：{}\n输入切片：{}，恢复切片：{}\n恢复卷 ({} 个)：",
                                rep.index_path.display(),
                                rep.recovery_set_id_hex,
                                format_bytes(rep.slice_size),
                                rep.total_input_slices,
                                rep.recovery_slices_created,
                                rep.volume_paths.len()
                            );
                            for vp in &rep.volume_paths {
                                log.push_str(&format!("\n  - {}", vp.display()));
                            }
                            app.set_tools_par2_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 创建失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_verify(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择 .par2 索引文件。".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log("正在校验 PAR2 恢复集完整性...".into());

            let weak_done = app.as_weak();
            worker::par2_verify_job(PathBuf::from(raw), cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let mut log = format!(
                                "PAR2 校验完成\n恢复集 ID：{}\n全部完整：{}\n缺失切片：{} / 可用恢复切片：{}\n是否可修复：{}",
                                rep.recovery_set_id_hex,
                                if rep.all_intact { "是" } else { "否" },
                                rep.missing_slices,
                                rep.available_recovery_slices,
                                if rep.repairable { "是" } else { "否" }
                            );
                            for (name, status) in &rep.files {
                                let status_str = match status {
                                    Par2FileStatus::Intact => "完整".to_string(),
                                    Par2FileStatus::Damaged {
                                        valid_slices,
                                        total_slices,
                                    } => format!("损坏 ({valid_slices}/{total_slices} 切片有效)"),
                                    Par2FileStatus::Missing { total_slices } => {
                                        format!("缺失 (0/{total_slices})")
                                    }
                                };
                                log.push_str(&format!("\n  - {name}: {status_str}"));
                            }
                            app.set_tools_par2_log(log.into());
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 校验失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_tools_par2_repair(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let raw = app.get_tools_par2_input_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_par2_log("请先选择 .par2 索引文件。".into());
                return;
            }
            let cancel = CancelToken::new();
            st.borrow_mut().tools_cancel = Some(cancel.clone());
            app.set_tools_busy(true);
            app.set_tools_par2_log("正在使用 Reed-Solomon GF(2¹⁶) 矩阵执行修复...".into());

            let weak_done = app.as_weak();
            worker::par2_repair_job(PathBuf::from(raw), cancel, move |result| {
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_done.upgrade() else {
                        return;
                    };
                    app.set_tools_busy(false);
                    match result {
                        Ok(rep) => {
                            let files = if rep.repaired_files.is_empty() {
                                "（无需修复，文件已完整）".to_string()
                            } else {
                                rep.repaired_files.join(", ")
                            };
                            app.set_tools_par2_log(
                                format!(
                                    "PAR2 修复完成！\n重建切片数：{}\n修复后二次校验：{}\n已修复文件：{files}",
                                    rep.slices_reconstructed,
                                    if rep.verified_after_repair { "通过" } else { "未通过" }
                                )
                                .into(),
                            );
                        }
                        Err(err) => {
                            app.set_tools_par2_log(format!("PAR2 修复失败：{err}").into());
                        }
                    }
                });
            });
        });
    }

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
        app.on_tools_hash_pick_file(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if let Some(path) = FileDialog::new().set_title("选择要计算哈希的文件").pick_file() {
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
            let raw = app.get_tools_hash_file_path().trim().to_string();
            if raw.is_empty() {
                app.set_tools_hash_status("请先选择目标文件".into());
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
