> Status: PLANNED (Stage 5) | Code: NONE | CI: NOT WIRED

# SealBox Android Client (Stage 5)

Android 端采用 **Kotlin 原生极简 UI** + **Rust UniFFI (`crates/sealbox-ffi`)** + **NDK 编译 `lib7z.so`**：
- 目标体积：`arm64-v8a` 单包 6–10 MB。
- 核心集成：
  - 通过 Storage Access Framework (SAF) 获取 `ParcelFileDescriptor`，将原生整数 `fd` 直接透传至 Rust/C++ POSIX 流（零临时文件拷贝）。
  - 前台服务（Foreground Service）承载耗时解压/试密任务，配合系统通知栏进度条防止切后台被杀进程。
  - 注册系统 `ACTION_VIEW` / `ACTION_SEND` 意图，支持从文件管理器和聊天软件直接打开加密压缩包。
