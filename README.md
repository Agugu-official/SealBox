# SealBox

轻量、高效率、跨平台的解压缩软件与本地加密密码本。

## 核心设计目标

- **极致效率与小体积**：纯原生执行，零 WebView / 零 Dart VM / 零额外重型运行时。
- **全格式原生解压内核**：底层内嵌官方 7-Zip / 7-Zip-zstd 共享库（`7z.dll` / `7z.so` / `7z.dylib`），彻底告别外部调用 `7z.exe`。
- **智能加密密码本**：本地加密存储（`rusqlite(bundled)` + Argon2id + AES-256-GCM + `zeroize` 内存清零）、多因素候选排序、进程内纯内存并发试密。
- **差异化跨平台发布**：核心 100% 共享，各端按平台最佳实践独立集成与分发。

## 技术栈

| 层级 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| 归档引擎适配层 | **极薄 C++17 (CMake + 7-Zip-zstd 原生 COM 封装)** | 导出纯 C ABI (`sealbox_7z.h`)，动态发现全格式与签名，支持 Win32/POSIX `fd` 直连流 I/O，可随时切换官方 7-Zip |
| 核心业务层 | **Rust (`sealbox-core`)** | 并发试密调度、加密密码本、智能排序、虚拟目录树、乱码修复、Zip-Slip 防御 |
| 桌面业务接口 | **Rust (`sealbox-sdk`)** | 统一后台任务、进度、取消与错误摘要，复用核心类型和句柄 |
| 命令行 & 压测 | **Rust (`sealbox-cli`)** | 自动化基准测试、脚本调用与批量处理入口 |
| 桌面端 UI (Win / macOS / Linux) | **Rust + Slint (`sealbox-desktop`)** | 窗口、交互与系统桥接，仅经 SDK 访问归档业务 |
| Android 端 UI | **Kotlin + Jetpack Compose (`android/`) + UniFFI (`sealbox-ffi`)** | SAF 文件描述符 `fd` 直通、前台服务后台解压、通知栏进度 |

## 目录结构

```text
SealBox/
├── Cargo.toml                  # Rust Workspace 与 Release 体积/性能优化配置
├── Cargo.lock                  # 锁定的 Rust 依赖图
├── LICENSE                     # GPLv3 正文（桌面前端）
├── LICENSE-APACHE              # 内核可选许可 Apache-2.0
├── LICENSE-MIT                 # 内核可选许可 MIT
├── THIRD_PARTY_NOTICES.md      # 第三方许可声明与 full/foss UnRAR 隔离说明
├── docs/
│   ├── ARCHITECTURE.md         # 架构设计、性能红线与分平台发布策略
│   ├── ROADMAP.md              # 研发路线图与功能边界
│   ├── ENHANCEMENT_PLAN.md     # 竞品亮点补强规划（阶段 3 立项快照）
│   └── HISTORICAL_PITFALLS.md  # 主流归档软件历史坑点与安全防御矩阵
├── engine/sealbox-engine-7z/   # 极薄 C++17 7-Zip 适配层与纯 C ABI
├── crates/
│   ├── sealbox-7z-sys/         # Rust 底层 C ABI 绑定
│   ├── sealbox-core/           # 核心引擎、虚拟目录树、密码本与并发试密
│   ├── sealbox-sdk/            # 无 UI 依赖的业务接口与后台任务
│   ├── sealbox-cli/            # CLI 与性能基准工具
│   ├── sealbox-ffi/            # UniFFI 跨语言桥接（面向 Android Kotlin）
│   └── sealbox-desktop/        # 桌面三端统一 Slint UI 与 OS 桥接
├── scripts/
│   ├── build-7z.ps1            # Windows 原生 7z.dll / SFX stub 构建脚本
│   ├── build-7z.sh             # Linux/macOS 原生 7z.so / 7z.dylib 构建脚本
│   ├── stage-app.ps1           # Windows 本地 Debug/Release 联调组装脚本（out/）
│   ├── verify-win-artifacts.ps1 # Windows 构建变体与 SHA-256 校验
│   ├── package-win-portable.ps1 # Windows 便携版 ZIP 打包与体积预算校验（dist/）
│   └── safe-git.mjs            # 主共享工作树保护、提交与无损同步脚本
├── platform/
│   ├── windows-shell/          # Windows 原生 C++ 右键菜单与封面缩略图 COM DLL
│   ├── macos/                  # macOS Bundle 与 Homebrew Cask 模板
│   └── linux/                  # FreeDesktop / AppStream / KDE ServiceMenu 模板
├── android/                    # Android Kotlin + Compose 原生工程与 NDK 脚本
└── .github/workflows/
    ├── ci.yml                  # 多平台路径门控 CI 工作流
    └── release.yml             # 多平台 full/foss 发版构建与 SHA256SUMS 工作流
```

## 当前进度

完整功能边界与阶段验收标准见 [研发路线图](docs/ROADMAP.md)。

- [x] **阶段 0**：Monorepo 骨架、Rust Workspace、纯 C ABI 边界与基础 CI
- [x] **阶段 1**：原生 `7-Zip-zstd` COM 引擎（浏览 / 解压 / 压缩 / 纯内存并发试密）、`rusqlite(bundled)` + Argon2id + AES-256-GCM 本地加密密码本、`sealbox-cli` 与全链路端到端测试
- [x] **阶段 2A**：C++ 原生引擎 C ABI v3（`SEALBOX_7Z_ABI_VERSION = 3`：单条目内存提取、完整性校验、原位增量更新、分卷读写、高级压缩参数、SFX 自解压、冲突覆盖策略 `ConflictPolicy` 与路径安全状态码 `SB_UNSAFE_PATH`）
- [x] **阶段 2B**：Rust 核心全能业务层与 CLI 闭环（Smart Extract、媒体分类器、过滤与代码页增强、结构安全加固、`.par2` 恢复卷与损坏抢救、密码本 Schema v2 / 同步抽象 / 2FA / 密码恢复器、内存预览、多算法哈希与批量任务）
- [x] **阶段 3**：桌面端 Slint Fluent UI（`sealbox-desktop`，Windows 已落地：多标签主工作台、懒加载虚拟滚动与画廊看图、Quick Look、原位编辑、Keka 迷你拖放窗、Windows 凭据托管、OLE 快速拖出与 5 合一工具箱）
- [ ] **阶段 4（进行中 · Windows 已落地）**：Windows 原生 `sealbox_shell.dll`（`IContextMenu` + 右拖 `DragDropHandlers`）与 `sealbox_thumb.dll`（封面缩略图，双 DLL 均 `< 100 KB`）、`HKCU` 文件关联、本地组装（`stage-app.ps1`）、便携打包（`package-win-portable.ps1`）及多平台 `release.yml` 流水线已落地；macOS（Universal `.dmg` 签名公证 / Keychain / Finder 桥接）与 Linux（AppImage / Flatpak / Secret Service / 实机桌面集成）待目标主机闭环
- [ ] **阶段 5（进行中 · 脚手架与 FFI E2E 已落地）**：`android/` Kotlin + Jetpack Compose 工程骨架、`android/scripts/build-android-native.ps1` 与 `sealbox-ffi` UniFFI（Windows 真 `7z.dll` Full/FOSS E2E 已通过）已落地；待 Android SDK/NDK 交叉编译与真机验证

## 快速开始（Quick Start）

以下命令以 Windows（PowerShell + Rust 1.85+ + Visual Studio C++ 工具链 + CMake）为例；Linux / macOS 可使用 `bash scripts/build-7z.sh`（支持 `--foss`）构建本地 `7z.so` / `7z.dylib`。

### 1. 构建原生 `7z.dll`

```powershell
# Full 版（默认，SEALBOX_ENABLE_UNRAR=ON，含 RAR/RAR5 解压支持；输出 build/native/win-x64/7z.dll）
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -BuildSfx

# FOSS 纯开源版（SEALBOX_ENABLE_UNRAR=OFF，剔除 UnRAR；输出 build/native/win-x64-foss/7z.dll）
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -Foss -BuildSfx
```

> `-BuildSfx` 生成真实自解压测试使用的两个模块。单独编译某个包时使用 `cargo check -p sealbox-desktop --features foss` 等顶层开关。同时构建两个程序时使用 `cargo build -p sealbox-cli -p sealbox-desktop --features sealbox-cli/foss,sealbox-desktop/foss`。默认构建为 Full。

### 2. Debug / Release 本地运行与发版入口

`target/{debug,release}` 仅包含 Rust 二进制，不旁置 `7z.dll`、SFX stub 与 Shell COM DLL。本地直接运行或双击测试统一使用 [scripts/stage-app.ps1](scripts/stage-app.ps1)，发版打包使用 [scripts/package-win-portable.ps1](scripts/package-win-portable.ps1)：

```powershell
# ① 本地 Debug 联调组装并启动 -> out/debug/
#    不写入 portable.flag，自动隔离配置与密码本至 %APPDATA%\SealBox-Dev（不污染正式配置与 HKCU 注册）
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Debug -Run

# ② 本地 Release 联调组装（含 sealbox_shell.dll 与 sealbox_thumb.dll）-> out/release/
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -WithShell -Run

# ③ 本地 FOSS Release 组装 -> out/release-foss/（先执行 build-7z.ps1 -Foss；内置 SHA-256 防串味校验）
powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -Foss -WithShell

# ④ 正式 Windows 便携版 ZIP 打包 -> dist/SealBox-win-x64-{full,foss}-portable.zip
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1 -Foss
```

- `stage-app.ps1` 支持 `-Config Debug|Release`（默认 `Debug`）、`-Foss`（输出 `out/{debug,release}-foss/`）、`-WithShell`（同步编译并旁置 `sealbox_shell.dll` + `sealbox_thumb.dll`）、`-SkipBuild` 与 `-Run`。
- 两个 Windows 脚本均会在对应的 Cargo 输出目录记录构建变体和两个 EXE、`7z.dll` 的 SHA-256。首次组装、切换旧产物或替换文件后先正常构建，通过校验后可用 `-SkipBuild` 复用。
- `package-win-portable.ps1` 自动打包 `LICENSE`、`LICENSE-APACHE`、`LICENSE-MIT`、`THIRD_PARTY_NOTICES.md`、`portable.flag`、一键注册脚本与两个 Shell DLL；支持 `-SkipBuild` 与 `-StrictBudget`（强制校验 **`sealbox_shell.dll < 100 KB`**、**`sealbox_thumb.dll < 100 KB`** 且便携 ZIP **`<= 12 MiB`**）。

### 3. 注册 / 反注册 Windows 右键菜单与封面缩略图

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

### 4. 运行单元测试与真实 `7z.dll` E2E 测试

```powershell
# 运行整个工作区，含 SDK、桌面、CLI 和 UniFFI
cargo test --workspace

# 运行真实 7z.dll 全链路 E2E 测试（确认输出不含 "Skipping"）
cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture
cargo test -p sealbox-cli --test cli_e2e -- --nocapture
cargo test -p sealbox-ffi -- --nocapture
cargo test -p sealbox-sdk -- --nocapture
cargo test --workspace --features foss -- --nocapture
```

> `sevenzip_e2e`、`cli_e2e`、`sealbox-sdk` 与 `sealbox-ffi` 在缺少 `build/native/win-x64/7z.dll`（及 FOSS 测试所需的 `win-x64-foss/7z.dll`）时会打印 `Skipping` 并静默判绿；务必先完成第 1 步并通过 `--nocapture` 确认实跑。Windows Shell C++ 单测见 [platform/windows-shell/README.md](platform/windows-shell/README.md)。

日常 CI 和标签发版使用 Windows 与 Linux。macOS 测试和预览包可在对应的 GitHub Actions 工作流中手动勾选 `include_macos`，预览包单独上传。

## 许可证与第三方声明

- C++ 适配层、`sealbox-7z-sys`、`sealbox-core`、`sealbox-sdk`、`sealbox-cli`、`sealbox-ffi` 的自有源码可任选 [Apache-2.0](LICENSE-APACHE) 或 [MIT](LICENSE-MIT)。FFI 使用的 UniFFI 按 `MPL-2.0` 许可。
- `sealbox-desktop` 前端源码采用 [GPL-3.0-or-later](LICENSE)。包含 Slint 的桌面程序按 GPLv3 分发。
- 动态加载的 `7z.dll`、`7z.so`、`7z.dylib` 主要采用 `LGPL-2.1-or-later`。`full` 包含非 OSI 的 unRAR 限制，`foss` 排除该部分，仅使用 OSI 开源及公有领域组件。详细边界见[第三方声明](THIRD_PARTY_NOTICES.md)。
