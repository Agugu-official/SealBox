# SealBox

轻量、高效率、跨平台的解压缩软件与本地加密密码本。

本仓维护 [Slint 桌面](crates/sealbox-desktop)、[系统集成](platform)和 [Android 客户端](android/README.md)。[SealBox Core](https://github.com/Agugu-official/sealbox-core) 提供 SDK、CLI、UniFFI 和原生引擎。普通桌面构建按 HTTPS 标签 `v0.1.1` 获取 SDK，无需另行克隆内核仓或配置 SSH。

## 核心设计目标

- **极致效率与小体积**：纯原生执行，零 WebView / 零 Dart VM / 零额外重型运行时。
- **全格式原生解压内核**：底层内嵌官方 7-Zip / 7-Zip-zstd 共享库（`7z.dll` / `7z.so` / `7z.dylib`），彻底告别外部调用 `7z.exe`。
- **智能加密密码本**：本地加密存储（`rusqlite(bundled)` + Argon2id + AES-256-GCM + `zeroize` 内存清零）、多因素候选排序、进程内纯内存并发试密。
- **差异化跨平台发布**：核心 100% 共享，各端按平台最佳实践独立集成与分发。

## 在压缩包里找文件

在桌面文件列表按 `/` 输入关键词可筛选当前目录。按回车或点「整个压缩包」可搜索所有文件名和路径。点击结果下方的路径可定位到原目录。跨目录选择会保留，点状态栏的「清除选择」可一次取消。

## 技术栈

| 层级 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| 归档引擎适配层 | **极薄 C++17 (CMake + 7-Zip-zstd 原生 COM 封装)** | 导出纯 C ABI (`sealbox_7z.h`)，动态发现全格式与签名，支持 Win32/POSIX `fd` 直连流 I/O，可随时切换官方 7-Zip |
| 核心业务层 | **Rust (`sealbox-core`)** | 并发试密调度、加密密码本、智能排序、虚拟目录树、乱码修复、Zip-Slip 防御 |
| 桌面业务接口 | **Rust (`sealbox-sdk`)** | 统一后台任务、进度、取消与错误摘要，复用核心类型和句柄 |
| 命令行 & 压测 | **Rust (`sealbox-cli`)** | 自动化基准测试、脚本调用与批量处理入口 |
| 桌面端 UI (Win / macOS / Linux) | **Rust + Slint (`sealbox-desktop`)** | 窗口、交互与系统桥接，仅经 SDK 访问归档业务 |
| Android 端 UI | **Kotlin + Jetpack Compose (`android/`) + UniFFI (`sealbox-ffi`)** | SAF 文件描述符 `fd` 直通、前台服务后台解压、通知栏进度 |

## 构建 Windows 桌面版

准备稳定版 Rust、Visual Studio C++ 桌面开发组件、CMake、PowerShell 和 Git。首次组装会下载[内核发行包](https://github.com/Agugu-official/sealbox-core/releases/tag/v0.1.1)，之后复用按版本缓存的文件。

```powershell
# 开发版使用隔离的配置和密码本
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Debug -Run

# 正式配置，可选 Windows 外壳扩展
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -WithShell
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -Foss -WithShell

# 便携包输出到 dist/
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1 -StrictBudget
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1 -Foss -StrictBudget
```

- 不加 `-Foss` 时包含 RAR 读取能力。`-Foss` 同时切换 Cargo 特性和原生发行包。组装目录 `out/{debug,release}[-foss]/` 和便携 ZIP 均附带同轨 CLI、动态库及自解压模块 `7z.sfx`（图形界面）和 `7zCon.sfx`（控制台）。
- [校验脚本](scripts/get-core-native.ps1) 用[版本锁](scripts/core-release.json)核对 `SHA256SUMS.txt`，再验证原生包。缓存位于 `build/core-cache/<tag>/`，Windows 首次同时检查两轨 DLL。校验失败时只移走报错的缓存文件，核实来源后重试。
- 首次组装或切换产物后需完整构建。`-SkipBuild` 只复用与上次记录的版本锁、桌面程序、CLI、DLL、SFX 哈希匹配的文件。便携 ZIP 上限 12 MiB，每个 Shell DLL 小于 100 KiB。
- Linux x64 使用 `pwsh -File scripts/get-core-native.ps1 -Target linux-x64` 和 `cargo build --release --locked`。将 `build/native/linux-x64/7z.so` 放在可执行文件旁。FOSS 同时使用 `-Foss`、`--features foss` 和 `linux-x64-foss` 目录。

### 注册 / 反注册 Windows 右键菜单与封面缩略图

右键菜单、右拖动作、归档文件关联与可选封面缩略图全部写入当前用户 `HKCU`（免管理员、零签名）。请在已旁置 Shell DLL 与 `7z.dll` 的目录（`out\release\` 经 `-WithShell` 组装后，或解压后的 `dist\SealBox-win-x64-*-portable\`）中执行（完整架构与 CTest 命令见 [platform/windows-shell/README.md](platform/windows-shell/README.md)）：

```powershell
# 注册右键菜单（按需附加 --with-associations 关联归档扩展名、--with-thumbnails 启用封面缩略图）
.\sealbox-desktop.exe --shell-register --with-associations --with-thumbnails

# 查看当前注册指针、文件关联与缩略图状态
.\sealbox-desktop.exe --shell-status

# 反注册右键菜单、文件关联与封面缩略图
.\sealbox-desktop.exe --shell-unregister --with-associations --with-thumbnails
```

> 便携版 ZIP 已附带 `Register-ContextMenu.cmd` 与 `Unregister-ContextMenu.cmd`，同目录存在 `portable.flag` 时配置与加密密码本自动隔离在 `.\data\` 目录中；若确需从 `out\debug\` 注册测试菜单，需显式附加 `--force-debug`。

## 本地双仓联调

在产品仓根目录执行。只改 UI 时直接用上面的组装命令即可。联调 SDK 源码使用 Cargo 覆盖，联调 CLI、动态库和 SFX 使用 `-LocalCoreDir`，两者相互独立。

```powershell
# 已有同级内核仓时跳过克隆
git clone https://github.com/Agugu-official/sealbox-core.git ../sealbox-core
Push-Location ../sealbox-core
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -BuildSfx
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -Foss -BuildSfx
cargo build --release --locked -p sealbox-cli
cargo build --release --locked -p sealbox-cli --features foss --target-dir target/foss
Pop-Location

# 确认 Cargo.lock 干净，且没有其他本地配置。已有配置时手动合并示例并保留原件。
git diff --quiet HEAD -- Cargo.lock
if ($LASTEXITCODE -or (Test-Path .cargo/config.toml) -or (Test-Path .cargo/config)) {
    throw "请先保留本地配置与锁文件改动"
}
Copy-Item .cargo/config.toml.example .cargo/config.toml
cargo check --workspace
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Debug -LocalCoreDir ../sealbox-core
```

`.cargo/config.toml` 已忽略。`[patch]` 会把 `Cargo.lock` 中三个 Git 依赖改成本地来源。结束时移走本次添加的覆盖，确认只有本地来源变化后还原联调前的锁文件。若期间另有依赖改动，单独保留这些改动再生成锁文件。

## 提交与升级

```powershell
node scripts/check-core-lock.mjs
node --test scripts/safe-git.test.mjs
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check -p sealbox-desktop --features foss --locked
```

升级内核时同时更新根 `Cargo.toml` 的 tag、`Cargo.lock` 及 `scripts/core-release.json` 中的 tag、完整提交 SHA 和官方清单的 SHA-256。CI 使用 `--locked`，拒绝本地覆盖、`path+file://`、`[[patch.unused]]` 以及缺失或不匹配的 Git 来源。桌面 CI 与常规发版覆盖 Windows 和 Linux，macOS 仅在手动选择 `include_macos` 时预览。

功能进展见[路线图](docs/ROADMAP.md)，分层和预算见[架构设计](docs/ARCHITECTURE.md)。Android 构建与 UniFFI 路径见 [Android 说明](android/README.md)。

## 许可证与第三方声明

- C++ 适配层、`sealbox-7z-sys`、`sealbox-core`、`sealbox-sdk`、`sealbox-cli`、`sealbox-ffi` 的自有源码可任选 [Apache-2.0](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/LICENSE-APACHE) 或 [MIT](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/LICENSE-MIT)。FFI 使用的 UniFFI 按 `MPL-2.0` 许可。
- `sealbox-desktop` 前端源码采用 [GPL-3.0-or-later](LICENSE)。包含 Slint 的桌面程序按 GPLv3 分发。
- 动态加载的 `7z.dll`、`7z.so`、`7z.dylib` 主要采用 `LGPL-2.1-or-later`。`full` 包含非 OSI 的 unRAR 限制，`foss` 排除该部分，仅使用 OSI 开源及公有领域组件。详细边界见[第三方声明](THIRD_PARTY_NOTICES.md)。
