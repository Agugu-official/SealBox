# SealBox 架构设计文档

## 1. 分层原则

1. **引擎边界纯 C ABI（`engine/sealbox-engine-7z/include/sealbox_7z.h`）**
   - 直接薄封装 7-Zip v23+ 原生 COM 虚表接口（不绑死第三方高层枚举），启动时通过 `GetNumberOfFormats` + `GetHandlerProperty2` 动态发现所有格式、扩展名与魔数签名；天然支持 `mcmilk/7-Zip-zstd` 的 Zstd / Brotli / LZ4 / LZ5 / Lizard / Fast-LZMA2，也可零代码改动切回官方 7-Zip。
   - 任何 C++ 异常严禁跨越 FFI 边界，必须在边界统一转换为 `SbStatus` 错误码。
   - 严禁在热路径使用 `std::iostream` 或整包读入内存；桌面走 Win32 `HANDLE` / POSIX 底层流，Android 通过 `sb_archive_open_fd` 直连 SAF `ParcelFileDescriptor`。
2. **Core 持有全部重状态（`crates/sealbox-core`）**
   - 十万级压缩包条目索引通过 `VirtualTree` 驻留 Rust 堆内存，桌面 Slint 与 Android Kotlin 仅按可视窗口分页读取，避免跨语言拷贝大数组。
   - 敏感密码一律封装在 `SecretPassword`（`ZeroizeOnDrop`）中，防止内存残留和误打印日志。
3. **UI 只做纯展示薄壳**
   - **桌面端（Win/macOS/Linux）**：`sealbox-desktop` 基于 Slint，与 `sealbox-core` 静态编译为单一高效原生进程。
   - **Android 端**：`android/` 使用 Kotlin 原生 UI 通过 UniFFI 调用 `sealbox-ffi`，获得最佳体积、内存控制及系统能力集成（SAF、Foreground Service、通知栏进度）。

## 2. 性能与体积预算

| 目标 | 体积预算（分发包） | 静默内存预算 | 冷启动目标 |
| :--- | :--- | :--- | :--- |
| Windows 便携版 / 安装包 | 6 – 12 MB | 15 – 35 MB | < 250 ms |
| Linux AppImage / Flatpak | 6 – 12 MB | 15 – 35 MB | < 250 ms |
| macOS Universal DMG | 10 – 18 MB | 20 – 40 MB | < 300 ms |
| Android `arm64-v8a` APK | 6 – 10 MB | 20 – 40 MB | < 300 ms |

## 3. 并发试密架构

- **无子进程开销**：所有试密通过进程内 `7z.dll` / `7z.so` 执行。
- **双模式快速探测**：
  - 加密头（7z `-mhe=on` / RAR5 加密文件名）：纯头校验，错误立即返回；
  - 非加密头：由 `pick_fastest_probe_entry` 选取包内最小非空加密文件进行纯内存解压验证（零磁盘写入）。
- **受控并发 + 即时取消**：按 `score_candidate` 优先级排序后送入有界 `rayon` 线程池；首个命中立即触发共享 `CancelToken` 终止剩余探测。

## 4. 分平台 Release 与开源合规策略

- **构建变体分离**：`SEALBOX_ENABLE_UNRAR` 编译选项用于区分：
  - `full` 发行版：包含 UnRAR/RAR5 解压支持（GitHub Releases / 官网分发）；
  - `foss` 发行版：仅含 OSI 纯开源编解码器（适配 F-Droid 等纯开源渠道）。
- **Windows**：便携版 ZIP + MSIX/安装包 + 独立轻量 C++ `IExplorerCommand` 右键菜单 DLL（绝不在资源管理器进程内拉起大运行时）。
- **macOS**：Universal `.dmg`（arm64 + x64）签名公证 + Homebrew Cask。
- **Linux**：AppImage + Flatpak + `.desktop` 文件管理器右键动作。
- **Android**：按 ABI 拆分 APK/AAB（主力 `arm64-v8a`），内置 NDK 编译的 `lib7z.so` 与 `libsealbox_ffi.so`。
