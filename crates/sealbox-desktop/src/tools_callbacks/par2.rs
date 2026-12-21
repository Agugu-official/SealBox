//! Tools dialog Tab 0: PAR2 recovery volume creation, verification, and repair callbacks.

use std::path::PathBuf;
use std::rc::Rc;

use rfd::FileDialog;
use sealbox_core::archive::CancelToken;
use sealbox_core::par2::{Par2CreateOptions, Par2FileStatus};
use slint::ComponentHandle;

use crate::models::format_bytes;
use crate::state::SharedState;
use crate::{MainWindow, worker};

pub(super) fn wire_par2_callbacks(app: &MainWindow, state: &SharedState) {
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
}
