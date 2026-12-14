> Status: PLANNED (Stage 4) | Code: NONE | CI: NOT WIRED

# Windows Shell Extension (Stage 4)

计划在此目录实现独立的轻量级 C++ Windows 11 右键菜单扩展（`IExplorerCommand` COM/WinRT DLL）：
- 体积控制在 100 KB 以内，不加载 Rust/Slint 运行时，确保不拖慢 `explorer.exe`。
- 选中压缩包后提供「SealBox - 智能解压」/「SealBox - 打开」动作，直接调用 `sealbox.exe` 或 `sealbox-desktop.exe`。
