# SealBox 产品架构

## 1. 前端与内核的职责

本仓维护产品界面和平台集成。[内核仓](https://github.com/Agugu-official/sealbox-core)维护 C++17 适配层、Rust 绑定、Core、SDK、CLI、UniFFI 和原生库构建。[内核架构](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/docs/ARCHITECTURE.md)与[历史坑点](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/docs/HISTORICAL_PITFALLS.md)记录 ABI 和安全约束。

- **桌面**　`sealbox-desktop → sealbox-sdk → sealbox-core → sealbox-7z-sys`。Slint 模型只保留可见分页、选择及窗口状态。后台任务、取消、进度与脱敏错误摘要由 SDK 编排。归档会话、虚拟树和密码本留在 Core。
- **Android**　Kotlin 通过 UniFFI 调用内核仓的 `sealbox-ffi`。SAF 传递文件描述符，FFI 侧复制并持有副本。`-CoreRepoDir` 或 `SEALBOX_CORE_DIR` 指定构建源码，JNI 和 Kotlin 文件输出到本仓。
- **桌面集成**　`platform/windows-shell` 是资源管理器进程内的两个轻型 COM DLL。主程序内的平台胶水在 `crates/sealbox-desktop/src/{shell,win_native}`。原生包提供独立 CLI，桌面通过 SDK 调用内核。
- **跨仓升级**　先核验内核标签和 Release 清单。将 HTTPS tag 写入根 `Cargo.toml`，更新 `Cargo.lock` 和 `scripts/core-release.json`。三个内核包必须指向同一个提交。`node scripts/check-core-lock.mjs` 拒绝本地覆盖、`path+file://`、`[[patch.unused]]` 和缺少 Git 来源的锁项。
- **原生包**　`get-core-native.ps1` 校验固定的 `SHA256SUMS.txt` 哈希和目标压缩包哈希，再写入 `build/native/<target>[-foss]`。Windows 同时对照另一轨的 DLL，组装记录覆盖桌面、CLI、动态库、SFX 和版本锁。`-LocalCoreDir` 仅供本地联调。
- **编译配置**　产品根保留体积优化、Fat LTO、密码学和归档热路径的 `opt-level = 3`、Debug Argon2 优化及 `release-small`。升级 SDK 时同时检查这两类预算。

## 2. 性能与体积预算

| 目标 | 体积预算（分发包） | 静默内存预算 | 冷启动目标 |
| :--- | :--- | :--- | :--- |
| Windows 便携版 / 安装包 | 6 – 12 MB | 15 – 35 MB | < 250 ms |
| Linux AppImage / Flatpak | 6 – 12 MB | 15 – 35 MB | < 250 ms |
| macOS Universal DMG | 10 – 18 MB | 20 – 40 MB | < 300 ms |
| Android `arm64-v8a` APK | 6 – 10 MB | 20 – 40 MB | < 300 ms |

### 基准测量口径

1. **可比条件锁定**：对比须锁定样本集、OS 页缓存冷热状态、并发度、提交 SHA 与构建变体（`full`/`foss`），以交错轮次抵消顺序与热降频影响；未知条件随结论列出，短测或小样本不外推为通用承诺。
2. **预热与异常全保留**：区分预热与稳态窗口但保留全量结果，严禁事后裁掉冷启动抖动、取消或报错样本；**快速失败（如密码错误或加密头校验速退）≠ 性能提升**。
3. **统计口径诚实**：严禁对多轮 P95/P99 取算术平均，或将分阶段中位数与不同条件提速百分比直接相加；严格区分单操作耗时与端到端墙钟、尝试速率与有效吞吐。
4. **缺口显性化与审慎归因**：不手改原始统计；基线或采样缺失标明未知 / `unavailable`，不臆测补零或下“无瓶颈”结论；掉速归因须交叉核对 I/O、线程池与引擎层。

## 3. 内核侧并发试密约束

- **无子进程开销**：所有试密通过进程内 `7z.dll` / `7z.so` 执行。
- **双模式快速探测**：
  - 加密头（7z `-mhe=on` / RAR5 加密文件名）：纯头校验，错误立即返回；
  - 非加密头：由 `pick_fastest_probe_entry` 选取包内最小非空加密文件进行纯内存解压验证（零磁盘写入）。
- **受控并发 + 即时取消**：按 `score_candidate` 优先级排序后送入有界 `rayon` 线程池；首个命中立即触发共享 `CancelToken` 终止剩余探测。

## 4. 分平台 Release 与开源合规策略

- **源码许可**　C++ 适配层、Rust 绑定、Core、SDK、CLI、FFI 采用 `Apache-2.0 OR MIT`。桌面前端源码采用 `GPL-3.0-or-later`，含 Slint 的桌面二进制按 GPLv3 分发。UniFFI 与动态库的条款见[第三方声明](../THIRD_PARTY_NOTICES.md)。
- **构建变体分离**　从顶层包启用 `foss`。SDK、Core 和底层绑定逐层传递特性，构建脚本据此设置 CMake 的 `SEALBOX_ENABLE_UNRAR`。混合选择会在编译期报错。
  - `full` 发行版：包含 UnRAR/RAR5 解压支持（GitHub Releases / 官网分发）；
  - `foss` 发行版：仅含 OSI 纯开源编解码器（适配 F-Droid 等纯开源渠道）。
- **Windows**：便携版 ZIP + 安装包（规划中）+ 独立轻量 C++ COM 扩展（`sealbox_shell.dll` 负责 `IContextMenu` 右键菜单与右拖 `DragDropHandlers`、`sealbox_thumb.dll` 负责可选归档封面 `IThumbnailProvider`，单 DLL 严格 `< 100 KB`、纯 `HKCU` 零签名优先，源码预留 `IExplorerCommand` 扩展边界，绝不在资源管理器进程内拉起大运行时；详见 [platform/windows-shell/README.md](../platform/windows-shell/README.md)）。
- **macOS**　CI 和预览包仅在手动选择 `include_macos` 时运行。签名公证与 Homebrew Cask 属于后续工作。
- **Linux**　常规发行 x64 压缩包。桌面集成模板、AppImage 与 Flatpak 分发进度见[路线图](ROADMAP.md)。
- **Android**：按 ABI 拆分 APK/AAB（主力 `arm64-v8a`），内置 NDK 编译的 `lib7z.so` 与 `libsealbox_ffi.so`。
