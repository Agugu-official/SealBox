> Status: PLANNED (Stage 4) | Code: NONE | CI: NOT WIRED

# Windows Shell Extension (Stage 4)

计划在此目录实现独立的轻量级 C++ Windows 10+ 右键菜单扩展（`sealbox_shell.dll`，L2-A 零签名优先路线）：
- 体积控制在 100 KB 以内，不加载 Rust/Slint 运行时，确保不拖慢 `explorer.exe`。
- 首发采用纯 `HKCU` 单固定 CLSID 的经典 `IContextMenu`（零签名、免管理员、对齐 7-Zip 动态文案与无限制多选），架构上预留 `IExplorerCommand` 接口供未来签名/Microsoft Store 渠道无痛扩展。
- 实行「staging 副本 + `HKCU\Software\SealBox\Shell` 单指针」解耦机制，严禁直指 `build/`/`target/` 产物，彻底杜绝 Debug / Release / 便携版重复注册与 `explorer.exe` 锁 DLL 问题。
- 选中归档或普通文件后通过动作协议与 `--list-file` 清单调用 `TargetExe` 指向的 `sealbox-desktop.exe` 轻量任务浮窗执行。
