# SealBox 架构设计文档

## 1. 分层原则

1. **引擎边界纯 C ABI（`engine/sealbox-engine-7z/include/sealbox_7z.h`）**
   - 直接薄封装 7-Zip v23+ 原生 COM 虚表接口（不绑死第三方高层枚举），启动时通过 `GetNumberOfFormats` + `GetHandlerProperty2` 动态发现所有格式、扩展名与魔数签名；天然支持 `mcmilk/7-Zip-zstd` 的 Zstd / Brotli / LZ4 / LZ5 / Lizard / Fast-LZMA2，也可零代码改动切回官方 7-Zip。
   - 任何 C++ 异常严禁跨越 FFI 边界，必须在边界统一转换为 `SbStatus` 错误码。
   - 严禁在热路径使用 `std::iostream` 或整包读入内存；桌面走 Win32 `HANDLE` / POSIX 底层流，Android 通过 `sb_archive_open_fd` 直连 SAF `ParcelFileDescriptor`。
2. **Core 持有全部重状态（`crates/sealbox-core`）**
   - 十万级压缩包条目索引通过 `VirtualTree` 驻留 Rust 堆内存，桌面 Slint 与 Android Kotlin 仅按可视窗口分页读取，避免跨语言拷贝大数组。
   - 敏感密码一律封装在 `SecretPassword`（`ZeroizeOnDrop`）中，防止内存残留和误打印日志。
3. **SDK 负责与界面无关的业务编排（`crates/sealbox-sdk`）**
   - `sealbox-desktop → sealbox-sdk → sealbox-core → sealbox-7z-sys`。SDK 执行开包、压缩、解压、预览、工具箱与密码本任务。普通压缩和隐私打包共用输入校验、密钥派生、取消和输出统计。
   - SDK 按需公开领域值对象和会话句柄，复用核心类型。进度和结果通过回调传递。工作线程不能依赖 Slint、平台窗口或桌面配置目录。错误日志统一使用 `summarize_error_for_log`。
   - CLI 与 UniFFI 各自直接依赖核心。Android 的接口类型及 Kotlin 绑定由 `sealbox-ffi` 负责。
4. **前端负责展示和平台适配**
   - **桌面端（Win/macOS/Linux）** 使用 Slint 管理交互、可见行、窗口和系统集成，只经 SDK 访问归档业务。回调需投递到事件循环并确认标签页和任务仍有效。
   - **Android 端**：`android/` 使用 Kotlin 原生 UI 通过 UniFFI 调用 `sealbox-ffi`，获得最佳体积、内存控制及系统能力集成（SAF、Foreground Service、通知栏进度）。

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

## 3. 并发试密架构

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
- **Linux**：AppImage + Flatpak + `.desktop` 文件管理器右键动作。
- **Android**：按 ABI 拆分 APK/AAB（主力 `arm64-v8a`），内置 NDK 编译的 `lib7z.so` 与 `libsealbox_ffi.so`。
