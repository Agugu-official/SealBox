# SealBox

轻量、高效率、跨平台的解压缩软件与本地加密密码本。

## 核心设计目标

- **极致效率与小体积**：纯原生执行，零 WebView / 零 Dart VM / 零额外重型运行时。
- **全格式原生解压内核**：底层内嵌官方 7-Zip / 7-Zip-zstd 共享库（`7z.dll` / `7z.so`），彻底告别外部调用 `7z.exe`。
- **智能加密密码本**：本地加密存储（`rusqlite(bundled)` + Argon2id + AES-256-GCM + `zeroize` 内存清零）、多因素候选排序、进程内纯内存并发试密。
- **差异化跨平台发布**：核心 100% 共享，各端按平台最佳实践独立集成与分发。

## 技术栈

| 层级 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| 归档引擎适配层 | **极薄 C++17 (CMake + 7-Zip-zstd 原生 COM 封装)** | 导出纯 C ABI (`sealbox_7z.h`)，动态发现全格式与签名，支持 Win32/POSIX `fd` 直连流 I/O，可随时切换官方 7-Zip |
| 核心业务层 | **Rust (`sealbox-core`)** | 并发试密调度、加密密码本、智能排序、虚拟目录树、乱码修复、Zip-Slip 防御 |
| 命令行 & 压测 | **Rust (`sealbox-cli`)** | 自动化基准测试、脚本调用与桌面右键菜单轻量入口 |
| 桌面端 UI (Win / macOS / Linux) | **Rust + Slint (`sealbox-desktop`)** | 编译进同一原生二进制，零 FFI 开销、极低内存占用 |
| Android 端 UI | **Kotlin 原生 (`android/`) + UniFFI (`sealbox-ffi`)** | SAF 文件描述符 `fd` 直通、前台服务后台解压、通知栏进度 |

## 目录结构

```text
SealBox/
├── Cargo.toml                  # Rust Workspace 与 Release 体积/性能优化配置
├── docs/
│   ├── ARCHITECTURE.md         # 架构设计、性能红线与分平台发布策略
│   ├── ROADMAP.md              # 研发路线图与功能边界
│   ├── ENHANCEMENT_PLAN.md     # 竞品亮点补强规划（阶段 3 前置与阶段 3.5 后置）
│   └── HISTORICAL_PITFALLS.md  # 主流归档软件历史坑点与安全防御矩阵
├── engine/sealbox-engine-7z/   # 极薄 C++ 7-Zip 适配层与纯 C ABI
├── crates/
│   ├── sealbox-7z-sys/         # Rust 底层 C ABI 绑定
│   ├── sealbox-core/           # 核心引擎、虚拟目录树、密码本与并发试密
│   ├── sealbox-cli/            # CLI 与性能基准工具
│   ├── sealbox-ffi/            # UniFFI 跨语言桥接（面向 Android Kotlin）
│   └── sealbox-desktop/        # 桌面三端统一 Slint UI
├── scripts/                    # 原生 7-Zip / SFX stub 构建辅助脚本
├── platform/                   # Windows / macOS / Linux 专属系统集成与打包（Stage 4）
├── android/                    # Android Kotlin 原生工程（Stage 5）
└── .github/workflows/ci.yml    # 多平台 CI 工作流
```

## 当前进度

完整功能边界与阶段验收标准见 [研发路线图](docs/ROADMAP.md)。

- [x] **阶段 0**：Monorepo 骨架、Rust Workspace、纯 C ABI 边界与基础 CI
- [x] **阶段 1**：原生 `7-Zip-zstd` COM 引擎（浏览 / 解压 / 压缩 / 纯内存并发试密）、`rusqlite(bundled)` + Argon2id + AES-256-GCM 本地加密密码本、`sealbox-cli` 与全链路端到端测试
- [x] **阶段 2A**：C++ 原生引擎 C ABI v3（`SEALBOX_7Z_ABI_VERSION = 3`：单条目内存提取、完整性校验、原位增量更新、分卷读写、高级压缩参数、SFX 自解压、冲突覆盖策略 `ConflictPolicy` 与路径安全状态码 `SB_UNSAFE_PATH`）
- [x] **阶段 2B**：Rust 核心全能业务层与 CLI 闭环（Smart Extract、媒体分类器、过滤与代码页增强、结构安全加固、`.par2` 恢复卷与损坏抢救、密码本 Schema v2 / 同步抽象 / 2FA / 密码恢复器、内存预览、多算法哈希与批量任务）
- [x] **阶段 3**：桌面端 Slint Fluent UI（`sealbox-desktop`，Windows 已落地：多标签主工作台、懒加载虚拟滚动与画廊看图、Quick Look、原位编辑、Keka 迷你拖放窗、Windows 凭据托管、OLE 快速拖出与 5 合一工具箱）
- [ ] **阶段 4**：桌面系统深度集成与分发（`platform/`：Windows 轻量 C++ `IContextMenu` 右键菜单（纯 `HKCU` 零签名优先，预留 `IExplorerCommand` 扩展边界）、macOS Universal `.dmg`/Keychain、Linux 桌面集成与 AppImage/Flatpak）
- [ ] **阶段 5**：Android 原生客户端与跨端闭环（`android/` + `sealbox-ffi`：NDK `lib7z.so`、SAF `fd` 直通、前台服务、生物识别解锁与跨端加密同步）

## 快速开始（Quick Start）

以下命令以 Windows（PowerShell + Rust 1.85+ + Visual Studio C++ 工具链 + CMake）为例。

### 1. 构建原生 `7z.dll`

```powershell
# Full 版（默认，SEALBOX_ENABLE_UNRAR=ON，含 RAR/RAR5 解压支持；输出 build/native/win-x64/7z.dll）
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1

# FOSS 纯开源版（SEALBOX_ENABLE_UNRAR=OFF，剔除 UnRAR；输出 build/native/win-x64-foss/7z.dll）
powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -Foss
```

> 如需构建 SFX 自解压 stub（`7z.sfx` / `7zCon.sfx`），可附加 `-BuildSfx`。

### 2. 运行单元测试与真实 `7z.dll` E2E 测试

```powershell
# 运行核心库、CLI 与 FFI 单元/集成测试
cargo test -p sealbox-core -p sealbox-cli -p sealbox-ffi

# 运行真实 7z.dll 全链路 E2E 测试（确认输出不含 "Skipping E2E"）
cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture
```

> `sevenzip_e2e` 在缺少 `build/native/win-x64/7z.dll` 时会静默跳过并判绿；务必先完成第 1 步，并通过 `--nocapture` 确认未出现 `Skipping E2E`。

### 3. 构建 Windows 便携版 ZIP

```powershell
# 构建 Full 便携包（输出 dist/SealBox-win-x64-full-portable.zip）
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1

# 构建 FOSS 便携包（需先运行 build-7z.ps1 -Foss；输出 dist/SealBox-win-x64-foss-portable.zip）
powershell -ExecutionPolicy Bypass -File scripts/package-win-portable.ps1 -Foss
```

> 可选参数：`-SkipBuild` 复用已编译的 Release 产物，`-StrictBudget` 在 `sealbox_shell.dll >= 100 KB` 或便携 ZIP `> 12 MiB` 时直接报错退出。

### 4. 注册 / 反注册 Windows 右键菜单

右键菜单与归档文件关联全部写入当前用户 `HKCU`（免管理员权限、零签名门槛），且支持随便携目录无缝切换：

```powershell
# 仅注册资源管理器右键菜单
.\sealbox-desktop.exe --shell-register

# 同时注册右键菜单与归档文件关联
.\sealbox-desktop.exe --shell-register --with-associations

# 查看当前右键菜单注册状态
.\sealbox-desktop.exe --shell-status

# 反注册右键菜单（追加 --with-associations 可同步清理文件关联）
.\sealbox-desktop.exe --shell-unregister --with-associations
```

> 便携版 ZIP 内已附带 `Register-ContextMenu.cmd` 与 `Unregister-ContextMenu.cmd` 一键脚本，同目录存在 `portable.flag` 时配置与加密密码本自动隔离在 `.\data\` 目录中。

## 许可证与第三方声明

- SealBox 源码采用 [GNU General Public License v3.0 or later](LICENSE)（`GPL-3.0-or-later`）许可。
- `full` / `foss` 双轨构建的 UnRAR 隔离说明以及 `7-Zip-zstd`、SQLite、Slint 与 Rust 依赖许可详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
