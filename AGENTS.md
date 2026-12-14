# SealBox Agent Guide

Rust Workspace + 极薄 C++17 原生 7-Zip COM 适配层（`sealbox-engine-7z`）。仅记录跨模块硬约束、精确命令与按需路由；格式与编译告警交由 `.editorconfig` / Rust / CMake 原生工具校验。

## 精确验证命令

- **核心 / CLI / FFI 测试**：`cargo test -p sealbox-core -p sealbox-cli -p sealbox-ffi`
- **全 Workspace 编译检查**：`cargo check --workspace`
- **CLI Release 检查**：`cargo check -p sealbox-cli --release`
- **C++ 引擎独立构建**：
  - `cmake -S engine/sealbox-engine-7z -B build/engine`
  - `cmake --build build/engine --config Release`
- **准备 Windows 原生 `7z.dll`**（仅在 `build/native/win-x64/7z.dll` 缺失时执行）：
  - `powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1`
- **假绿陷阱**：`crates/sealbox-core/tests/sevenzip_e2e.rs` 在缺少 `build/native/win-x64/7z.dll` 时会静默跳过并判绿。凡修改原生引擎、`sealbox-7z-sys` 或归档读写链路，必须确认 E2E 实际执行（`cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture`，输出不得包含 `Skipping E2E`）。

## 跨层硬红线

### Always
- **C ABI 三端锁步**：改动 `engine/sealbox-engine-7z/include/sealbox_7z.h` 时，必须同步更新 `engine/sealbox-engine-7z/src/sealbox_7z.cpp` 与 `crates/sealbox-7z-sys/src/lib.rs`。
- **MSVC CRT 对齐**：`crates/sealbox-7z-sys/build.rs` 必须保持 CMake `Release` profile，以匹配 Rust 的 MSVC `/MD` 运行时。
- **状态与安全边界**：重状态（如 `VirtualTree`）留驻 `sealbox-core`，UI 层仅按窗口分页展示；所有解压落盘路径必须经过 `security::sanitize_archive_path` 防 Zip-Slip；密码封装在 `SecretPassword`（`ZeroizeOnDrop`）中。
- **受追踪检索隔离**：全仓排查引用与符号优先使用 `git grep`（避免误扫 `vendor/7zip/`、`build/`、`target/` 等未追踪大目录）。

### Never
- **严禁 C++ 异常跨 FFI 边界**：所有 C++ 异常必须在引擎边界捕获并转为 `SbStatus` 错误码。
- **严禁热路径重 IO**：引擎热路径不得使用 `std::iostream` 或将整个压缩包读入内存（桌面走 Win32 `HANDLE` / POSIX 流，Android 走 `sb_archive_open_fd`）。
- **严禁明文密码泄漏**：严禁将 `SecretPassword::expose()` 写入日志、错误字符串、panic 信息或普通持久化 `String`。
- **严禁引入重运行时或 OpenSSL 膨胀**：本地密码本保持纯 Rust 加密（`rusqlite(bundled)` + Argon2id + AES-256-GCM），严禁破坏原生轻量化目标。
- **严禁越界破坏 `full`/`foss` 合规分轨**：涉及 UnRAR/RAR5 代码必须隔离在 `SEALBOX_ENABLE_UNRAR` 边界内。

### Ask First（高爆炸半径变更先确认）
- 移动、重命名或删除顶层目录前（`crates/sealbox-7z-sys/build.rs`、`tests/sevenzip_e2e.rs`、`scripts/build-7z.ps1` 与 CI 存在相对路径耦合）。
- 修改 `Cargo.toml` 依赖/Profile、`**/build.rs`、`CMakeLists.txt`、`scripts/*`、`.github/workflows/*`、`.gitignore` 之前，先说明影响范围与验证方案。

## 按需路由（1 层披露）

- **架构分层、体积/内存红线与分平台发布策略** → `docs/ARCHITECTURE.md`
- **仓库结构优化、规则化简、上下文经济性与骨架整理** → 启用 Skill `repo-hygiene`（`.agents/skills/repo-hygiene/SKILL.md`）
- **技术选型、架构调整、新依赖/门禁/自动化与“高 ROI”方案评估或反驳** → 启用 Skill `second-opinion`（`.agents/skills/second-opinion/SKILL.md`）
- **未启动阶段占位目录**（当前仅架构占位，无源码与 CI）：`platform/{windows-shell,macos,linux}/`（Stage 2）、`android/`（Stage 3）。勿当作已初始化工程探索，也勿将平台专属代码塞入 `crates/`。
