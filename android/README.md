> Status: PLANNED (Stage 5) | Code: NONE | CI: NOT WIRED

# SealBox Android Client (Stage 5)

Android 端定位为 **Kotlin 原生极简 UI** + **Rust UniFFI (`crates/sealbox-ffi`)** + **NDK 编译 `lib7z.so`**，目前工程本体尚未初始化。

## 核心定位与集成

- **体积预算**：`arm64-v8a` 独立 APK 6–10 MB。
- **SAF 零拷贝读取**：通过 Storage Access Framework (SAF) 获取 `ParcelFileDescriptor`，将原生整数 `fd` 直接透传至 Rust/C++ POSIX 流，避免整包拷贝到临时目录。
- **后台保活**：使用前台服务（Foreground Service）承载耗时解压、压缩与试密任务，配合通知栏进度条与取消令牌防止切后台被系统回收。
- **系统意图入口**：注册 `ACTION_VIEW` / `ACTION_SEND` 意图，支持从文件管理器与聊天软件直接打开加密归档。

## 前置技术约束

### 1. 16 KB 页对齐与 APK 体积硬约束
- Android 15+ 强制 `arm64-v8a` / `x86_64` 全部 `.so` 满足 16 KB ELF 页对齐（链接传入 `-Wl,-z,max-page-size=16384`，产物须过 `readelf -l` 校验）。
- 默认 `useLegacyPackaging=false` 以非压缩方式打包 `.so`，体积逼近 10 MB 上限；须严格按 ABI 拆包、开启 R8 full-mode，并核对 `lib7z.so` + `libsealbox_ffi.so` + `libc++_shared.so` 与 DEX 合计体积。

### 2. C++ STL、导出符号与 `full`/`foss` 双轨
- `libsealbox_ffi.so` 与 `lib7z.so` 必须共用同一 NDK 版本的 `libc++_shared.so`（`jniLibs` 仅打包单份，严禁混链 `c++_static`）。
- `cdylib` 发布构建须核验 `uniffi_*` 导出符号不被 `strip` 误删（`nm -D` 校验，避免 `strip = "symbols"` 触发 `UnsatisfiedLinkError`）。
- 严格维护 `full`/`foss` 双轨：`lib7z.so` 按 `SEALBOX_ENABLE_UNRAR` 隔离，`crates/sealbox-ffi` 透传 `--features foss` 以支持纯开源构建。

### 3. SAF 并发试密与存储边界
- SAF `ParcelFileDescriptor` 并发试密须待 **C ABI v4** 引入无锁 `pread()` 路径，避免多线程对 `dup()` 句柄共享 `lseek` 游标引发竞态误判。
- 明确分发渠道存储边界：GitHub Releases / F-Droid 走 `MANAGE_EXTERNAL_STORAGE` 直写高速路径；Google Play 或仅授权目录树时走 SAF `DocumentFile` 降级边界（留意 FUSE 批量小文件性能开销）。

### 4. 密钥与 JNI 零泄漏边界
- 自动试密全流程闭环在 Rust 侧完成，明文密码不触碰 JVM 堆；重状态（如 `VirtualTree`）留驻 Rust，UI 仅分页拉取。
- Biometric + Android Keystore 解出的主密钥以 `ByteArray` 传入 Rust，调用后在 `finally` 立即 `fill(0)` 擦除。
- 进度回调在 Rust `sealbox-ffi` 侧做节流（如 ≥ 100 ms 或变化 ≥ 1%），防止海量条目触发 JNI 回调风暴。

## 启动前提

- 须在具备 Android SDK / NDK / Gradle 与 `aarch64-linux-android` Rust target 的环境中初始化工程，并跑通 16 KB 对齐门禁、APK 体积核对与真机/ABI 实测校验。
- 严禁在纯 Windows 宿主机上提交未经编译验证的 Gradle / Kotlin 壳代码。
