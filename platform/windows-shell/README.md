> Status: ACTIVE (Stage 4 Windows) | Code: C++17 COM DLLs + CTest | CI: [ci.yml](../../.github/workflows/ci.yml) (`windows-shell-check`)

# Windows Shell Extension (`platform/windows-shell/`)

本目录包含 SealBox 的两个独立原生 C++17 Windows 资源管理器 COM 扩展 DLL，均以纯 `HKCU`（免管理员、零签名门槛）注册、采用静态 VC 运行时 + Win10/11 系统内置 UCRT（零 `MSVCP140`/`VCRUNTIME140` 外部依赖）、不加载 Rust/Slint 运行时，并在 CI 与打包脚本中严格执行单 DLL **`< 100 KB`** 体积红线：

| 产物 | COM 接口与职责 | 固定 CLSID (`HKCU`) | 体积预算 |
| :--- | :--- | :--- | :---: |
| `sealbox_shell.dll` | 7-Zip 风格动态右键菜单（`IShellExtInit` + `IContextMenu`，注册于 `*` 与 `Directory`）与**右键拖放菜单**（`Folder\shellex\DragDropHandlers\SealBox`） | `{A7B4E820-6C91-4D53-9F1E-5345414C424F}` | `< 100 KB` |
| `sealbox_thumb.dll` | 可选（opt-in）归档/漫画封面缩略图提供器（`IInitializeWithStream` + `IThumbnailProvider`，覆盖 `.cbz`/`.cb7`/`.cbr`/`.zip`/`.7z`/`.rar`，优先加载旁置 `7z.dll` 并带 Stored-ZIP 回退） | `{A7B4E820-6C91-4D53-9F1E-5345414C5448}` | `< 100 KB` |

## 架构与隔离约定

- **逻辑与 COM 解耦**：菜单与命令协议（`sealbox_shell_logic` / `src/menu_logic.cpp`）及封面选择逻辑（`sealbox_thumb_logic` / `src/thumb_logic.cpp`）均为零 Win32/COM 依赖的纯 C++17 静态库，预留向未来签名/Store 渠道 `IExplorerCommand` 扩展的无痛复用边界。
- **Staging 副本 + 单指针解耦**：Rust 注册层（[shell/registry.rs](../../crates/sealbox-desktop/src/shell/registry.rs)）将 DLL 复制到 `%LOCALAPPDATA%\SealBox\shell\v1\` 并写入 `HKCU\Software\Classes\CLSID\...\InprocServer32`（严禁直指 `build/` 或 `target/`，防止 `explorer.exe` 锁文件）；运行时仅读取 `HKCU\Software\SealBox\Shell`（`TargetExe` / `BuildFlavor` / `MenuStyle`），切换便携版/正式版只需原子覆写指针，不产生重复菜单。
- **Debug 保护与多选协议**：Debug 构建默认禁止覆盖已有的 Release/Portable 注册（须显式传 `--force-debug`）且根菜单标题自动显示 `SealBox [DEV]`；超限多选通过临时 UTF-8 `--list-file` + `--delete-list-file` 与 `--` 选项终结符调用 `TargetExe`（对齐 [shell/cli.rs](../../crates/sealbox-desktop/src/shell/cli.rs)）。

## 编译与测试（CMake + CTest）

```powershell
# 配置并编译 Release COM DLL 与单元测试（非 Windows 宿主机仅构建可移植逻辑库与单测）
cmake -S platform/windows-shell -B build/windows-shell
cmake --build build/windows-shell --config Release --parallel

# 运行全部 CTest 用例（sealbox_shell_logic_tests + sealbox_thumb_provider_tests，Windows 下含真实 COM 冒烟测试）
ctest --test-dir build/windows-shell -C Release --output-on-failure
```

CI 门禁：`.github/workflows/ci.yml` 的 `windows-shell-check`（`windows-latest`）在改动 `platform/windows-shell/*` 时自动执行 Release 编译、CTest 全量校验，并断言 `sealbox_shell.dll` 与 `sealbox_thumb.dll` 均严格 `< 102400` 字节（`< 100 KB`）。

## 本地组装、打包与注册

- **本地 Debug / Release 联调组装**（[stage-app.ps1](../../scripts/stage-app.ps1)）：
  ```powershell
  # 聚合 sealbox-desktop.exe、sealbox.exe、7z.dll、SFX stub 与两个 Shell DLL 至 out/release/
  powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -WithShell
  ```
  > 旁置 `7z.dll` 与 `sealbox-desktop.exe` 同目录后，`sealbox_thumb.dll` 即可完整渲染 Deflate/7z/RAR 归档封面（避免从 `target/{debug,release}` 注册时因缺旁置 `7z.dll` 退化为仅 Stored-ZIP）。
- **便携版 ZIP 打包**（[package-win-portable.ps1](../../scripts/package-win-portable.ps1)）：自动编译并打包两个 DLL、合规声明及一键注册脚本至 `dist/SealBox-win-x64-{full,foss}-portable.zip`（传 `-StrictBudget` 可强制校验两 DLL `< 100 KB` 与 ZIP `<= 12 MiB`）。
- **注册与状态检查**（在 `out/release/` 或解压后的便携目录中执行）：
  ```powershell
  .\sealbox-desktop.exe --shell-register --with-associations --with-thumbnails
  .\sealbox-desktop.exe --shell-status
  .\sealbox-desktop.exe --shell-unregister --with-associations --with-thumbnails
  ```
