> Status: INITIALIZED (Stage 5) | Code: Kotlin + Jetpack Compose + UniFFI `sealbox-ffi` | CI: Pending Android SDK/NDK runner

# SealBox Android Client (Stage 5)

Android 端采用 **Kotlin 2.1 + Jetpack Compose Material 3** 薄壳 UI + **Rust UniFFI ([sealbox-ffi](https://github.com/Agugu-official/sealbox-core/tree/v0.1.0/crates/sealbox-ffi), `uniffi 0.33.0`)** + **NDK 编译 `lib7z.so`**。全部重状态（`VirtualTree` 虚拟目录树、并发试密池、密码本 SQLite + Argon2id + AES-256-GCM、图像/文本/Hex 内存预览解码）留驻 Rust，UI 仅按可视窗口分页读取，瞄准 `arm64-v8a` 独立 APK **6–10 MB** 体积预算。

## 工程结构

```text
android/
├── settings.gradle.kts              # Gradle 多仓库配置与 :app 模块声明
├── build.gradle.kts                 # AGP 8.7.3 + Kotlin 2.1.0 + Compose Compiler 插件
├── gradle.properties                # R8 full-mode、AndroidX、非传递 R 类
├── uniffi.toml                      # UniFFI Kotlin 生成配置 (uniffi.sealbox_ffi, android=true)
├── scripts/
│   └── build-android-native.ps1     # 交叉编译 lib7z.so + cargo-ndk libsealbox_ffi.so + uniffi-bindgen
└── app/
    ├── build.gradle.kts             # minSdk 26 / targetSdk 35、full/foss 双轨 flavor、ABI 拆包、16 KB 页对齐
    ├── proguard-rules.pro           # R8 保留 uniffi.sealbox_ffi 与 JNA 符号
    └── src/
        ├── main/
        │   ├── AndroidManifest.xml  # .7z/.zip/.rar/.tar/.cbz/.cb7 意图入口、dataSync 前台服务、仅 WebDAV 用 INTERNET
        │   ├── java/                # uniffi-bindgen 自动生成的 uniffi/sealbox_ffi/sealbox_ffi.kt 落盘目录
        │   ├── kotlin/dev/sealbox/android/
        │   │   ├── config/FlavorConfig.kt                 # full/foss (SEALBOX_ENABLE_UNRAR) 格式能力矩阵
        │   │   ├── ffi/SealBoxFfiGateway.kt               # 与内核仓 sealbox-ffi 1:1 对齐的类型安全适配层
        │   │   ├── saf/SafFdBridge.kt                     # SAF ParcelFileDescriptor 零拷贝透传 + 文件名消毒
        │   │   ├── security/BiometricVaultKeystore.kt     # Android Keystore AES-256-GCM + BiometricPrompt + finally 擦零
        │   │   ├── sync/VaultSyncCoordinator.kt           # SAF 目录树 (Syncthing) + 零依赖 HttpURLConnection WebDAV 同步
        │   │   ├── gallery/ByteCappedBitmapCache.kt       # 32 MiB 按字节封顶 LRU 缓存 + RGBA8 Bitmap 解码
        │   │   ├── service/ExtractionForegroundService.kt # dataSync 前台服务、通知栏进度与 CancelToken 协同取消
        │   │   └── ui/
        │   │       ├── ArchiveViewModel.kt                # 分页拉取 Rust VirtualTree、密码弹窗与会话生命周期管理
        │   │       ├── ArchiveBrowserScreen.kt            # Material 3 浏览/搜索/排序/代码页/预览/解压界面
        │   │       ├── GalleryViewerScreen.kt             # 包内连续看图、32 MiB LRU 缩略图条、双指缩放与平移
        │   │       ├── VaultScreen.kt                     # 生物识别/主密码解锁、密码本管理与同步状态面板
        │   │       ├── MainActivity.kt                    # FragmentActivity + ACTION_VIEW/SEND 入口 + 底部导航
        │   │       └── theme/SealBoxTheme.kt              # Material 3 动态配色 + 暗/亮双主题
        │   └── res/values/{strings.xml,themes.xml}
        ├── full/jniLibs/<abi>/      # full 变体原生产物 (lib7z.so + libsealbox_ffi.so + libc++_shared.so)
        ├── foss/jniLibs/<abi>/      # foss 变体原生产物 (禁用 UnRAR，对应 --features foss)
        └── test/kotlin/dev/sealbox/android/               # 纯 JVM 单元测试 (消毒/双轨/LRU/擦零/ViewModel)
```

## 核心安全与架构约束

1. **SAF 零拷贝 `fd` 生命周期零泄漏**（`SafFdBridge.kt`）：
   - C++ `FileInStream::from_dup_fd`（[内核 streams.cpp](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/engine/sealbox-engine-7z/src/streams.cpp)）立即以 `fcntl(raw_fd, F_DUPFD_CLOEXEC, 0)` 复制句柄并仅拥有复制出的 fd。
   - Kotlin 侧严格传递 `pfd.fd`（绝不调用 `detachFd()`）并包在 `pfd.use { ... }` 内，确保返回、异常或取消均确定性关闭 `ParcelFileDescriptor`，零泄漏、零二次关闭。
2. **Biometric + Android Keystore 内存零残留**（`BiometricVaultKeystore.kt`）：
   - 使用 `AndroidKeyStore` 的 `AES/GCM/NoPadding`（256-bit、`setUserAuthenticationRequired(true)`、API 30+ `AUTH_BIOMETRIC_STRONG` 单次授权）包裹 32 字节 `.sbvault` 主密钥。
   - 解包后的瞬态 `ByteArray` 经 `SecretBufferGuard.useAndZero` 传入 `FfiPasswordVault.openWithKeyBytes`，并在 `finally` 内立即 `fill(0)`；`AndroidManifest.xml` 强制 `android:allowBackup="false"`。
3. **16 KB 页对齐与 `full`/`foss` 严格隔离**：
   - `build-android-native.ps1` 为 `lib7z.so` 与 `libsealbox_ffi.so` 统一传入 `-Wl,-z,max-page-size=16384`，`app/build.gradle.kts` 设置 `jniLibs.useLegacyPackaging = false` 与 `android:extractNativeLibs="false"`。
   - `libsealbox_ffi.so` 发布构建通过环境变量 `CARGO_PROFILE_<PROFILE>_STRIP=debuginfo` 保留 `uniffi_sealbox_ffi_*` 导出符号，并复制同版本 NDK 的单一 `libc++_shared.so`。
   - `full` / `foss` 分别输出至 `app/src/full/jniLibs` 与 `app/src/foss/jniLibs`，杜绝 UnRAR 产物串味。
4. **权限最小化与零遥测**：
   - `INTERNET` 权限**仅用于用户主动触发的 HTTPS WebDAV `.sbvault` 端到端加密同步**（基于系统自带 `HttpURLConnection`，零第三方网络库体积膨胀、默认拒绝明文 HTTP、零遥测/广告/后台上报）。
   - F-Droid / GitHub Releases 如需直写外部存储高速路径，可按渠道增量叠加存储策略；默认构建通过 SAF `ACTION_OPEN_DOCUMENT` / `ACTION_OPEN_DOCUMENT_TREE` 无感兼容 Play 与 F-Droid。

## 构建与验证步骤

### 前置依赖（Android 构建机）

- JDK 17+、Android SDK (API 35) 与 Android NDK (r27+ 推荐，原生支持 16 KB 页对齐)
- Rust 目标：`rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`
- 工具：`cargo install cargo-ndk` 及匹配 `uniffi = 0.33.0` 的 `uniffi-bindgen`
- Gradle 8.10+（或使用 Android Studio 打开 `android/` 目录）

在产品仓根运行脚本。先将 [sealbox-core](https://github.com/Agugu-official/sealbox-core) 克隆到产品仓同级，选择与 `scripts/core-release.json` 一致的提交。路径优先级为 `-CoreRepoDir` 参数、`SEALBOX_CORE_DIR` 环境变量、产品仓同级的 `sealbox-core`。脚本在内核仓的 `vendor/7zip` 与 Rust 工作区构建，绑定配置、JNI 输出和 Kotlin 源码均保留在本产品仓。切换版本后重新生成绑定。

### 1. 编译原生 `.so` 并生成 UniFFI Kotlin 绑定

```powershell
# full 版（arm64-v8a 主力包 + 16 KB 对齐 & uniffi 符号校验）
powershell -ExecutionPolicy Bypass -File android/scripts/build-android-native.ps1 `
    -Edition full -Abis arm64-v8a -Profile release-small -VerifyElf

# foss 纯开源版（无 UnRAR，对应 SEALBOX_ENABLE_UNRAR=0 & --features foss）
powershell -ExecutionPolicy Bypass -File android/scripts/build-android-native.ps1 `
    -Edition foss -Abis arm64-v8a -Profile release-small -VerifyElf
```

### 2. 运行 JVM 单元测试与打包 APK

```powershell
cd android
gradle testFullDebugUnitTest testFossDebugUnitTest
gradle assembleFullRelease assembleFossRelease
```

产物位于 `android/app/build/outputs/apk/{full,foss}/release/`，按 ABI 拆分并开启 R8 full-mode。
