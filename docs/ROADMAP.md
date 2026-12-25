# SealBox 研发路线图与功能边界（Roadmap）

本路线图在 [架构设计文档](ARCHITECTURE.md) 既定的分层与性能/体积红线（分发包 `6–12 MB`、冷启动 `< 250 ms`、静默内存 `15–35 MB`、零广告纯原生）及 [历史坑点防御矩阵](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/docs/HISTORICAL_PITFALLS.md) 的安全边界约束下，规划 SealBox 从阶段 1 内核迈向全平台旗舰归档软件的演进路径。

[产品仓](../README.md)维护 Slint、平台集成、Android 与产品分发。[内核仓](https://github.com/Agugu-official/sealbox-core)维护下文的 `engine/`、`crates/sealbox-{7z-sys,core,sdk,cli,ffi}` 和原生库构建。早期阶段记录的是功能演进，跨仓验证以两仓各自的 `AGENTS.md` 为准。

---

## 一、产品边界与核心架构决策

1. **极简归档内核优先**
   - 深度吸收主流归档软件的核心强项（Bandizip 的日常交互效率、WinRAR 的容错与固实体验、7-Zip/NanaZip 的现代编解码与轻量特性、BetterZip/MacZip 的过滤与预览体验）。
   - **明确非目标（Out of Scope）**：不引入非归档膨胀功能（云盘挂载、PDF 转换、图片有损压缩与水印、虚拟光驱、独立批量改名、重型双栏文件管理器），不接入主动杀软/云查杀接口。
2. **横向打地基推进策略**
   - 先把 **C++ C ABI v3** 与 **Rust `sealbox-core` 全部高阶能力**完整实现并通过 `sealbox-cli` 与真实 E2E 测完，再统一开发桌面端 Slint UI、各平台系统集成与 Android 原生客户端，避免跨端接口反复返工。
3. **关键技术取舍**
   - **跨格式纠错修复**：采用**纯标准 `.par2` 伴随恢复卷**（不改动原 7z/ZIP 字节流，100% 兼容 7-Zip/WinRAR/MultiPar，支持局部损毁修复与分卷整卷丢失重建）+ 损坏 ZIP 扫描抢救重建与 7z 头部/CRC 截断只读诊断（受损 7z 重建依托 `.par2` 恢复卷）；RAR 保持 `SEALBOX_ENABLE_UNRAR` 合法只读边界。
   - **包内预览与看图**：采用**裁剪版纯 Rust 图像解码**（JPG/PNG/WEBP/GIF/BMP，体积增量约 1 MB）+ 文本/代码/Hex 纯内存预览，保证桌面三端与 Android 行为完全一致；冷门格式按需安全临时提取交由系统默认程序打开。
   - **密码本解锁与同步**：主密码 + OS 原生凭据托管无感解锁（Windows Credential Manager / macOS Keychain / Linux Secret Service / Android Biometric Keystore）+ 自有同步目录 / WebDAV 端到端加密自动合并同步（零自建服务器）。
   - **安全防护**：坚持纯离线结构防护（Zip-Slip 路径防御、符号链接/硬链接逃逸拦截、Zip Bomb 膨胀比与字节配额拦截、RAII 安全临时文件清理），落盘查杀交由系统实时防护。
   - **Windows 右键菜单与封面缩略图（Win10+ 零签名优先，L2-A）**：保持 `platform/windows-shell/` 极轻 C++ COM DLL（`sealbox_shell.dll` 负责 `IContextMenu` 与右拖 `DragDropHandlers`，`sealbox_thumb.dll` 负责可选归档封面 `IThumbnailProvider`，单 DLL 均 `< 100 KB`，不加载 Rust/Slint，不做菜单内文件列表预览），采用**纯 `HKCU`** 注册（零签名/免管理员门槛，源码预留 `IExplorerCommand` 扩展边界），依托 `< 250 ms` 极速冷启动轻量任务浮窗与主窗口处理业务，绝不拖慢或拖垮 `explorer.exe`；细则见 [Windows Shell Extension README](../platform/windows-shell/README.md)。

---

## 二、分阶段路线图

### 阶段 0 & 阶段 1（已完成）
- 初始单仓骨架、Rust Workspace、纯 C ABI v1 边界与基础 CI。
- 原生 `7-Zip-zstd` COM 引擎（动态格式发现、浏览、解压、压缩、纯内存并发试密）。
- `rusqlite(bundled)` + Argon2id + AES-256-GCM 本地加密密码本、智能排序、`VirtualTree`、编码检测、Zip-Slip 防御、`sealbox-cli` 与全链路 E2E 测试。

---

### 内核与产品分工

- [x] 桌面仅依赖 `sealbox-sdk`。内核侧的 `foss` 特性逐层透传到原生适配器。
- [x] 产品通过 HTTPS 标签与锁文件固定内核提交，原生包使用同一版本的 SHA-256 清单。Windows 和 Linux 持续验证两轨，macOS 仅手动预览。
- [x] Android 从同级内核仓或显式指定目录构建 UniFFI 与 `lib7z.so`，客户端保留 Kotlin 与 JNI 输出。

### 阶段 2A：C++ 原生引擎 C ABI v3（`engine/sealbox-engine-7z` & `crates/sealbox-7z-sys`）（已完成）
> **完成标准**：[sealbox_7z.h](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/engine/sealbox-engine-7z/include/sealbox_7z.h)、`engine/sealbox-engine-7z/src/` 与 `sealbox-7z-sys` 同步锁步升级至 ABI v3（`SEALBOX_7Z_ABI_VERSION = 3u`，含 `SbConflictPolicy`、`SB_EXTRACT_PRESERVE_PATHS` 与 `SB_UNSAFE_PATH`），全链路 `sevenzip_e2e` 实测通过（无跳过）。

- [x] **单条目纯内存提取**（`sb_archive_extract_entry_to_mem`）：支持最大字节上限保护与取消回调，供包内预览与看图零落盘读取。
- [x] **完整性校验测试**（`sb_archive_test_archive`）：零磁盘写入校验归档全部条目 CRC/MAC 与密码正确性。
- [x] **原位增量编辑**（`sb_archive_update`）：基于 7-Zip `IOutArchive::UpdateItems` 支持免全量重压增/删/重命名条目。
- [x] **分卷压缩与多卷流式读取**：压缩支持指定分卷体积，打开支持 `IArchiveOpenVolumeCallback` 自动识别 `.001` / `.part1.rar` / `.z01` 多卷序列。
- [x] **高级压缩参数与 SFX 自解压**：扩展字典大小、词长、归档注释、ZIP 加密算法（AES-256 / ZipCrypto）；通过内核仓的 [build-7z.ps1](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/scripts/build-7z.ps1) 复用 `vendor/7zip/CPP/7zip/Bundles/SFXWin|SFXCon` 构建轻量自解压 stub（`7z.sfx` / `7zCon.sfx`），支持生成 `.exe` 自解压包（当前自动化 E2E 已实测验证 `7zCon.sfx` 发现、校验、封装与运行解压；GUI `7z.sfx` 交互体验随阶段 3–4 桌面集成验证）。

---

### 阶段 2B：Rust 核心全能业务层与 CLI 闭环（`crates/sealbox-core` & `crates/sealbox-cli`）（已完成）
> **完成标准**：核心业务全部封装在 `sealbox-core` 并暴露完整 CLI 子命令，单元测试与真实 E2E 全部通过。

- [x] **智能解压决策器（Smart Extract）**：基于归档条目路径（`sanitize_archive_path` 校验与顶层目录统计）自动选择平铺解压或创建归档同名目录（可选去除冗余单层同名目录）。
- [x] **高速归档分类器**：压缩前按文件魔数与扩展名识别低可压性媒体/已压缩文件并自动采用 `Store/Copy` 写入。
- [x] **打包过滤规则与代码页增强**：内置系统垃圾过滤（`.DS_Store`、`__MACOSX`、`Thumbs.db`、`desktop.ini`）、Glob 排除与 `.gitignore` 规则；支持单包代码页手动覆盖预览与自动检测置信度排序。
- [x] **结构安全加固**：新增 Zip Bomb 膨胀比/总字节配额拦截（含 C++ `FileOutStream::Write` 实写字节硬上限与 `u64` 饱和加法防护）、符号链接/硬链接目录逃逸拦截、RAII 安全临时文件清理器。
- [x] **跨格式纠错与损坏抢救**：纯 Rust 实现标准 `.par2`（Reed-Solomon）恢复卷生成、校验与重建；实现损坏 ZIP（Local File Header / EOCD 扫描）抢救重建，并提供 7z 头部签名、CRC 与截断状态只读诊断（受损 7z 重建依托 `.par2` 恢复卷）。
- [x] **密码本 Schema v2、2FA 与密码恢复器**：
  - 密码本补充 `uuid`、`updated_at`、`deleted` 软删除墓碑字段与双向确定性合并引擎；Core 已实现 `LocalFolderSyncTransport` 与 `WebDavSyncConfig` / `KeyringProvider` 抽象（具体 HTTP WebDAV 客户端与各平台 OS 原生 Keyring 适配器于阶段 3–5 落地）。
  - 2FA 密钥文件加密：基于 `HKDF-SHA256(password, SHA-256(keyfile))` 确定性派生标准 7z/ZIP 兼容密码（零厂商锁定，公开指纹经域分离单向派生）。
  - 密码恢复器：复用纯内存并发试密引擎，支持流式字典与变换规则、掩码暴力恢复、并发限流与断点续跑。
- [x] **内存预览核心、多算法哈希与批量任务**：
  - 裁剪纯 Rust 图片解码（JPG/PNG/WEBP/GIF/BMP 缩略图与原图解码）+ 文本/代码/Hex 内存预览。
  - 流式多算法哈希校验（CRC32/64、MD5、SHA-1/256/512、BLAKE2b/BLAKE3）与校验文件生成/比对。
  - 统一 `TaskSpec` 任务模型、预设模板（Presets）、批量格式转换（如批量转 7z-zstd）与 CLI 命令导出。

---

### 阶段 3：桌面端旗舰 UI（`crates/sealbox-desktop`）（Windows 已落地）
> **完成标准**：单二进制原生启动 `< 250 ms`、静默内存 `15–35 MB`，覆盖阶段 2 全部能力。随阶段 3 同步落地的前置看图/嵌套/入库优化及界面成型后的阶段 3.5 竞品补强项见 [竞品亮点补强规划](ENHANCEMENT_PLAN.md)。

- [x] **主工作台**：清爽单栏 + 多标签页（同窗多包切换与嵌套面包屑返回栈）+ 可折叠目录树 + 十万级懒加载虚拟滚动多列排序表格 + 实时过滤搜索与代码页一键切换。
- [x] **包内预览与连续看图**：空格键 Quick Look 预览（文本/代码/Hex/图片）；虚拟化缩略图画廊与连续翻页看图器（异步解码、32 MiB 按字节封顶 LRU、缩放/键盘切图、`SevenZipSession` 会话复用）；冷门格式安全临时提取交系统默认应用打开。
- [x] **原位编辑与快速拖放**：包内增删/重命名/拖入添加；Keka 式迷你拖放悬浮窗；Windows 窗口拖出实现 MTA 封送 OLE `IStream` 快速拖放（跳过 `%TEMP%` 临时目录且不阻塞 UI 线程）；支持带 MotW 传递的嵌套直开与 `.tar.gz`/`.tar.zst` 双层打开。
- [x] **密码本与工具面板**：Windows 凭据管理器无感解锁、自动并发试密与手动输密去重入库提示、密码恢复进度面板、PAR2 恢复向导、损坏修复、9 算法哈希、批量转换、压缩向导（含预设与 CLI 导出）与 Fluent 暗/亮双主题（同步 Win11 深色标题栏）。

---

### 阶段 4：桌面系统深度集成与分发（`platform/`）（进行中 · Windows 已落地）
- [x] **Windows 前置准备（`crates/sealbox-desktop` & 本地组装脚本）**：
  - 落地右键动作协议与轻量任务浮窗（`crates/sealbox-desktop/src/shell/{cli,integration}.rs`：支持 `--` 终结符、`--list-file`、`--output-dir` 与全部 10 条动作，遇加密包/冲突再升格弹窗）。
  - 落地 `7z.dll` / SFX FOSS 感知自动定位（`sevenzip.rs`、`sfx.rs`）、`build.rs` 嵌入 `.ico` 与 `VERSIONINFO` 资源、`portable.flag` / `DebugIsolated`（`%APPDATA%\SealBox-Dev`）隔离，以及本地可运行目录组装脚本 [stage-app.ps1](../scripts/stage-app.ps1)（`out/{debug,release}[-foss]/`）。
- [x] **Windows 右键菜单、封面缩略图、文件关联与便携发版（`platform/windows-shell/`，L2-A 零签名优先）**：
  - 落地 `sealbox_shell.dll`（`IContextMenu` 动态菜单 + 右拖 `DragDropHandlers`）与可选 `sealbox_thumb.dll`（归档/漫画封面 `IThumbnailProvider`），双 DLL 均受 CI `windows-shell-check` 与 [package-win-portable.ps1](../scripts/package-win-portable.ps1) 严格门禁 `< 100 KB`；架构、CLSID、防串味单指针规范与注册命令以 [platform/windows-shell/README.md](../platform/windows-shell/README.md) 及 [README.md](../README.md) 为单一真源。
  - 落地 `HKCU` `UserChoice` 合规文件关联（`crates/sealbox-desktop/src/shell/{registry,registry_win32}.rs`）、便携版 ZIP 组装（含 `LICENSE`/`THIRD_PARTY_NOTICES.md` 与 `full`/`foss` 双轨）以及 `.github/workflows/{ci,release}.yml` 自动化校验与发版流水线。
- [ ] **Windows 安装包与可选签名扩展（按需）**：传统安装包（MSI / Inno Setup）及签名/Microsoft Store 渠道的 `IExplorerCommand` 适配。
- [ ] **macOS（`platform/macos/`）**：仅通过 `include_macos` 手动预览 `arm64` / `x64` 产物，待实机补齐 Finder AppleEvent 打开、Keychain 托管、Universal `.dmg` 签名公证与 Homebrew Cask 接入（详见 [platform/macos/README.md](../platform/macos/README.md)）。
- [ ] **Linux（`platform/linux/`）**：产品发行流程复用内核发行包中的 `7z.so` 和 CLI，待实机校验 `.desktop`/AppStream/KDE ServiceMenu 模板并补齐 Secret Service 托管、AppImage 与 Flatpak 分发（详见 [platform/linux/README.md](../platform/linux/README.md)）。

---

### 阶段 5：Android 原生客户端与跨端闭环（`android/` & `crates/sealbox-ffi`）（进行中 · 脚手架与 FFI E2E 已落地）
- [x] `crates/sealbox-ffi` UniFFI 接口导出（虚拟树分页、内存预览、并发试密、密码本合并同步、任务取消与进度回调）及 Windows 真 `7z.dll`（`full`/`foss`）端到端测试。
- [ ] Android Kotlin + Jetpack Compose 原生客户端：`android/` 工程骨架、SAF `ParcelFileDescriptor` 零拷贝透传、Biometric Keystore、前台服务、32 MiB LRU 看图与 [build-android-native.ps1](../android/scripts/build-android-native.ps1) 已初始化；待 Android SDK/NDK 交叉编译 `lib7z.so`/`libsealbox_ffi.so`、JVM 单测与真机验证闭环（详见 [android/README.md](../android/README.md)）。
