# SealBox · Agent 工作入口

本仓库是 **SealBox**（Rust Workspace + 极薄 C++17 原生 `7-Zip-zstd` COM 适配层）。当前现役实现直接封装 7-Zip v23+ COM 虚表并采用 `rusqlite(bundled)` + Argon2id + AES-256-GCM 本地加密密码本（**无 `bit7z`、无 `SQLCipher`、无 OpenSSL**）；`.agents/skills/` 为唯一技能维护源，格式与基础编译告警交由 `.editorconfig` / Rust / CMake 原生工具校验。

**产品价值观（博采众长 × 极致轻量）**：本仓致力于收集并整合各类同类优秀项目的高价值设计与痛点解法，打磨成一个真正好用、极简轻量、纯本地隐私优先的一体化解压缩软件。借鉴与收编遵循四条标尺：**只借思路与能力，不缝合外部 `.exe` 或重运行时**；**轻量化与安全红线一票否决**（须过体积/内存预算与 [HISTORICAL_PITFALLS.md](docs/HISTORICAL_PITFALLS.md)）；**洁净实现且协议合规**（自研吸收思路可注明灵感来源，引入代码/依赖须兼容所属组件和最终发行版的许可 并守住 `full`/`foss` 分轨）；**克制收编**（高频刚需内置、小众能力 opt-in，进排期前先经 `second-opinion` 过筛，拒绝做成臃肿缝合怪）。

## 任务路由

专项工作流由 `.agents/skills/` 按需加载；进入具体任务前先按表 1 跳直达对应入口：

| 任务 | 先读 |
| --- | --- |
| 架构分层、体积/内存红线、并发试密与 `full`/`foss` 发版策略 | [架构设计文档](docs/ARCHITECTURE.md) |
| 归档安全加固、OS 怪癖、MotW、编码/冲突与历史 CVE 兼容防御 | [历史坑点防御矩阵](docs/HISTORICAL_PITFALLS.md) |
| 修改 C ABI 或 C++17 7-Zip 引擎适配层 | [sealbox_7z.h](engine/sealbox-engine-7z/include/sealbox_7z.h) · [sealbox-7z-sys](crates/sealbox-7z-sys/src/lib.rs) · [build.rs](crates/sealbox-7z-sys/build.rs) |
| 修改核心业务（密码本、试密、虚拟树、安全校验）或 CLI | [sealbox-core](crates/sealbox-core/src/lib.rs) · [sealbox-cli](crates/sealbox-cli/src/main.rs) |
| 桌面后台任务、进度、错误摘要与领域对象边界 | [SDK 接口](crates/sealbox-sdk/src/lib.rs) · [任务编排](crates/sealbox-sdk/src/worker.rs) |
| 修改桌面端（Slint UI、窗口交互与状态桥接） | [sealbox-desktop](crates/sealbox-desktop/src/main.rs) · [app.slint](crates/sealbox-desktop/ui/app.slint) |
| 仓库结构优化、规则化简、上下文经济性、文档漂移或骨架整理 | Skill `repo-hygiene`（[SKILL.md](.agents/skills/repo-hygiene/SKILL.md)） |
| 技术选型、架构调整、新依赖/门禁/自动化评估或“值不值/反驳方案”（含长期方向及执行中途新增/替换依赖、门禁、顶层目录的未问主动触发；明确跳过仅一句话提示风险） | Skill `second-opinion`（[SKILL.md](.agents/skills/second-opinion/SKILL.md)） |

## 共同约定

- **C ABI 与原生引擎红线**：改动 `sealbox_7z.h` 必须同步锁步 `engine/sealbox-engine-7z/src/`（`sealbox_7z` / `streams` / `callbacks` / `archive_write` / `platform_fs` 等全部拆分源码）与 `crates/sealbox-7z-sys/src/lib.rs`；**严禁 C++ 异常跨 FFI 边界**（一律转为 `SbStatus`）；`crates/sealbox-7z-sys/build.rs` 必须保持 CMake `Release` profile 以对齐 Rust 的 MSVC `/MD` CRT；热路径严禁 `std::iostream` 或整包读入内存（桌面走 Win32 `HANDLE`/POSIX 流，Android 走 `sb_archive_open_fd`）。
- **状态与安全红线**：重状态（如 `VirtualTree`）留驻 `sealbox-core`，UI 仅分页展示；所有解压落盘路径必须经 `security::sanitize_archive_path` 防 Zip-Slip；密码一律封装在 `SecretPassword`（`ZeroizeOnDrop`），**严禁将 `expose()` 写入日志、错误字符串、panic 或普通持久化 `String`**。
- **依赖边界**　桌面只经 `sealbox-sdk` 访问内核。SDK 按需重导出核心类型并执行后台任务，不引入 Slint 或桌面模块。CLI 和 FFI 直接依赖 Core。各顶层包的 `foss` 必须逐层传入底层绑定，CMake 开关与动态库同轨。
- **许可边界**　内核（含 C++ 适配层、7z-sys、Core、SDK、CLI、FFI）自有源码为 `Apache-2.0 OR MIT`，桌面源码为 `GPL-3.0-or-later`，含 Slint 的桌面程序按 GPLv3 分发。UniFFI 为 `MPL-2.0`。动态加载的 7-Zip 主要为 `LGPL-2.1-or-later`，Full 含非 OSI 的 unRAR 限制，FOSS 排除该部分。详见[第三方声明](THIRD_PARTY_NOTICES.md)。
- **体积、依赖与合规边界**：坚守纯原生轻量化，严禁引入重运行时或 OpenSSL 膨胀；涉及 UnRAR/RAR5 的代码必须隔离在 `SEALBOX_ENABLE_UNRAR` 边界内，不得破坏 `full`/`foss` 分轨。
- **检索隔离与平台边界**：全仓排查引用与符号优先用 `git grep`（避免误扫 `vendor/7zip/`、`build/`、`target/` 等未追踪大目录，不用会穿透忽略目录的 `rg -uu`）；进程内 OS 外壳扩展/COM DLL 与发行打包模板归属 `platform/{windows-shell,macos,linux}/`（Stage 4）及 `android/`（Stage 5），桌面主程序的 OS 桥接胶水归属 `crates/sealbox-desktop/src/{win_native,shell}`，勿将进程内系统扩展或打包模板塞入 `crates/`。
- **高爆炸半径先确认（Ask First）与临时态隔离**：移动/重命名/删除顶层目录（`build.rs`、`sevenzip_e2e.rs`、`build-7z.ps1` 与 CI 存在相对路径耦合），或修改 `Cargo.toml` 依赖/Profile、`**/build.rs`、`CMakeLists.txt`、`scripts/*`、`.github/workflows/*`、`.gitignore` 前，先说明影响范围与验证方案；不可逆写入、构建与发版操作遵循先预检/幂等、结果不明先回读对账、禁留半成品；单次任务进度、临时授权与待验证推断不写入 `AGENTS.md` / `SKILL.md` / `docs/`。

## 验证与交付

- **精确验证与本地入口**：
  - Rust 测试与检查：`cargo test --workspace`；`cargo clippy --workspace --all-targets -- -D warnings`；`cargo check --workspace`；`cargo check -p sealbox-cli --release`
  - C++ 引擎独立构建：`cmake -S engine/sealbox-engine-7z -B build/engine` 后 `cmake --build build/engine --config Release`
  - Windows Shell 扩展：`cmake -S platform/windows-shell -B build/windows-shell`、`cmake --build build/windows-shell --config Release`、`ctest --test-dir build/windows-shell -C Release --output-on-failure`
  - Windows 原生 `7z.dll` 与本地联调组装：缺 `build/native/win-x64/7z.dll` 时跑 `powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -BuildSfx`（FOSS 加 `-Foss`）；本地可运行目录组装跑 `powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Debug|Release [-Foss] [-WithShell] [-Run]`（输出 `out/{debug,release}[-foss]/`）
- **假绿陷阱**：[sevenzip_e2e.rs](crates/sealbox-core/tests/sevenzip_e2e.rs)、[cli_e2e.rs](crates/sealbox-cli/tests/cli_e2e.rs)、[SDK 原生任务](crates/sealbox-sdk/src/worker/tests.rs) 与 [sealbox-ffi](crates/sealbox-ffi/src/lib.rs) 在缺少 `build/native/win-x64[-foss]/7z.dll` 时均会打印 `Skipping` 并静默判绿；凡修改原生引擎、`sealbox-7z-sys`、归档读写或 FFI 链路，须加 `-- --nocapture` 实跑对应测试并确认输出不含 `Skipping`。
  - **反假测试与先排己雷**：严禁空断言或重型伪造桩“假测试”；缺陷定性前先排查本地脏状态与旧构建，缺改动前基线不断言本次引入。
- **交付与提交纪律**：动手前记录起始 `HEAD` SHA 并保留无关并行改动（多会话改同文件优先用 `git worktree`）；**主共享工作树始终停在 `main`，严禁在主工作树切分支或全局 `git stash`**。仅已完成且通过验证的任务可提交，统一经 `node scripts/safe-git.mjs submit` 按显式 `--file` 提交合入并无损追平本地 `main`（完整子命令与参数见 `node scripts/safe-git.mjs --help`；禁 `git add -A` 卷入并行改动/凭据/产物，手写逻辑与大规模生成物分提，废弃临时分支及时清理）；交付时汇报实际改动文件、验证命令与真实结果（含 E2E 是否实跑）及未决项。
  - **证据分层与盲区明示**：交付时严格区分「源码推导 / 静态检查」与「真实运行期实测（真 `7z.dll` / Slint 桌面交互）」，并如实注明未覆盖平台与 `foss` 分轨边界。
