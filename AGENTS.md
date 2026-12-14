# SealBox · Agent 工作入口

本仓库是 **SealBox**（Rust Workspace + 极薄 C++17 原生 `7-Zip-zstd` COM 适配层）。当前现役实现直接封装 7-Zip v23+ COM 虚表并采用 `rusqlite(bundled)` + Argon2id + AES-256-GCM 本地加密密码本（**无 `bit7z`、无 `SQLCipher`、无 OpenSSL**）；`.agents/skills/` 为唯一技能维护源，格式与基础编译告警交由 `.editorconfig` / Rust / CMake 原生工具校验。

## 任务路由

专项工作流由 `.agents/skills/` 按需加载；进入具体任务前先按表 1 跳直达对应入口：

| 任务 | 先读 |
| --- | --- |
| 架构分层、体积/内存红线、并发试密与 `full`/`foss` 发版策略 | [架构设计文档](docs/ARCHITECTURE.md) |
| 归档安全加固、OS 怪癖、MotW、编码/冲突与历史 CVE 兼容防御 | [历史坑点防御矩阵](docs/HISTORICAL_PITFALLS.md) |
| 修改 C ABI 或 C++17 7-Zip 引擎适配层 | [sealbox_7z.h](engine/sealbox-engine-7z/include/sealbox_7z.h) · [sealbox-7z-sys](crates/sealbox-7z-sys/src/lib.rs) · [build.rs](crates/sealbox-7z-sys/build.rs) |
| 修改核心业务（密码本、试密、虚拟树、安全校验）或 CLI | [sealbox-core](crates/sealbox-core/src/lib.rs) · [sealbox-cli](crates/sealbox-cli/src/main.rs) |
| 仓库结构优化、规则化简、上下文经济性、文档漂移或骨架整理 | Skill `repo-hygiene`（[SKILL.md](.agents/skills/repo-hygiene/SKILL.md)） |
| 技术选型、架构调整、新依赖/门禁/自动化评估或“值不值/反驳方案” | Skill `second-opinion`（[SKILL.md](.agents/skills/second-opinion/SKILL.md)） |

## 共同约定

- **C ABI 与原生引擎红线**：改动 `sealbox_7z.h` 必须同步锁步 `engine/sealbox-engine-7z/src/sealbox_7z.cpp` 与 `crates/sealbox-7z-sys/src/lib.rs`；**严禁 C++ 异常跨 FFI 边界**（一律转为 `SbStatus`）；`crates/sealbox-7z-sys/build.rs` 必须保持 CMake `Release` profile 以对齐 Rust 的 MSVC `/MD` CRT；热路径严禁 `std::iostream` 或整包读入内存（桌面走 Win32 `HANDLE`/POSIX 流，Android 走 `sb_archive_open_fd`）。
- **状态与安全红线**：重状态（如 `VirtualTree`）留驻 `sealbox-core`，UI 仅分页展示；所有解压落盘路径必须经 `security::sanitize_archive_path` 防 Zip-Slip；密码一律封装在 `SecretPassword`（`ZeroizeOnDrop`），**严禁将 `expose()` 写入日志、错误字符串、panic 或普通持久化 `String`**。
- **体积、依赖与合规边界**：坚守纯原生轻量化，严禁引入重运行时或 OpenSSL 膨胀；涉及 UnRAR/RAR5 的代码必须隔离在 `SEALBOX_ENABLE_UNRAR` 边界内，不得破坏 `full`/`foss` 分轨。
- **检索隔离与未启动占位**：全仓排查引用与符号优先用 `git grep`（避免误扫 `vendor/7zip/`、`build/`、`target/` 等未追踪大目录，不用会穿透忽略目录的 `rg -uu`）；`platform/{windows-shell,macos,linux}/`（Stage 4）与 `android/`（Stage 5）当前仅为架构占位（无源码与 CI），勿当作已初始化工程探索，也勿将平台专属代码塞入 `crates/`。
- **高爆炸半径先确认（Ask First）与临时态隔离**：移动/重命名/删除顶层目录（`build.rs`、`sevenzip_e2e.rs`、`build-7z.ps1` 与 CI 存在相对路径耦合），或修改 `Cargo.toml` 依赖/Profile、`**/build.rs`、`CMakeLists.txt`、`scripts/*`、`.github/workflows/*`、`.gitignore` 前，先说明影响范围与验证方案；单次任务进度、临时授权与待验证推断不写入 `AGENTS.md` / `SKILL.md` / `docs/`。

## 验证与交付

- **精确验证命令**：
  - 核心 / CLI / FFI 测试：`cargo test -p sealbox-core -p sealbox-cli -p sealbox-ffi`
  - 全 Workspace 检查：`cargo check --workspace`；CLI Release 检查：`cargo check -p sealbox-cli --release`
  - C++ 引擎独立构建：`cmake -S engine/sealbox-engine-7z -B build/engine` 后 `cmake --build build/engine --config Release`
  - Windows 原生 `7z.dll` 准备（仅在 `build/native/win-x64/7z.dll` 缺失时）：`powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1`
- **假绿陷阱**：[sevenzip_e2e.rs](crates/sealbox-core/tests/sevenzip_e2e.rs) 在缺少 `build/native/win-x64/7z.dll` 时会静默跳过并判绿。凡修改原生引擎、`sealbox-7z-sys` 或归档读写链路，必须跑 `cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture` 并确认输出不含 `Skipping E2E`。
- **交付纪律**：修改前保留工作树中与本任务无关的并行改动；交付时明确汇报实际改动文件、执行的验证命令与真实结果（如实注明 E2E 是否实际执行）及剩余未决项。
