# SealBox

轻量、高效率、跨平台的解压缩软件与本地加密密码本。

## 核心设计目标

- **极致效率与小体积**：纯原生执行，零 WebView / 零 Dart VM / 零额外重型运行时。
- **全格式原生解压内核**：底层内嵌官方 7-Zip / 7-Zip-zstd 共享库（`7z.dll` / `7z.so`），彻底告别外部调用 `7z.exe`。
- **智能加密密码本**：本地加密存储（Argon2id + AES-GCM + SQLCipher + `zeroize` 内存清零）、多因素候选排序、进程内纯内存并发试密。
- **差异化跨平台发布**：核心 100% 共享，各端按平台最佳实践独立集成与分发。

## 技术栈

| 层级 | 技术选型 | 说明 |
| :--- | :--- | :--- |
| 归档引擎适配层 | **极薄 C++17 (CMake + 7-Zip-zstd 原生 COM 封装)** | 导出纯 C ABI (`sealbox_7z.h`)，动态发现全格式与签名，支持 Win32/POSIX `fd` 直连流 I/O，可随时切换官方 7-Zip |
| 核心业务层 | **Rust (`sealbox-core`)** | 并发试密调度、加密密码本、智能排序、虚拟目录树、乱码修复、Zip-Slip 防御 |
| 命令行 & 压测 | **Rust (`sealbox-cli`)** | 自动化基准测试、脚本调用与桌面右键菜单轻量入口 |
| 桌面端 UI (Win / macOS / Linux) | **Rust + Slint (`sealbox-desktop`)** | 编译进同一原生二进制，零 FFI 开销、极低内存占用 |
| Android 端 UI | **Kotlin 原生 (`android/`) + UniFFI (`sealbox-ffi`)** | SAF 文件描述符 `fd` 直通、前台服务后台解压、通知栏进度 |

## 目录结构

```text
SealBox/
├── Cargo.toml                 # Rust Workspace 与 Release 体积/性能优化配置
├── docs/ARCHITECTURE.md       # 架构设计、性能红线与分平台发布策略
├── engine/sealbox-engine-7z/  # 极薄 C++ 7-Zip 适配层与纯 C ABI
├── crates/
│   ├── sealbox-7z-sys/        # Rust 底层 C ABI 绑定
│   ├── sealbox-core/          # 核心引擎、虚拟目录树、密码本与并发试密
│   ├── sealbox-cli/           # CLI 与性能基准工具
│   ├── sealbox-ffi/           # UniFFI 跨语言桥接（面向 Android Kotlin）
│   └── sealbox-desktop/       # 桌面三端统一 Slint UI
├── platform/                  # Windows / macOS / Linux 专属系统集成与打包脚本
├── android/                   # Android Kotlin 原生工程（Stage 3）
└── .github/workflows/ci.yml   # 多平台 CI 工作流
```

## 当前进度

- [x] **阶段 0**：Monorepo 骨架、Rust Workspace、纯 C ABI 边界、基础 CI
- [x] **阶段 1**：原生 `7-Zip-zstd` COM 引擎（浏览 / 解压 / 压缩 / 纯内存并发试密）、Argon2id + AES-256-GCM 本地加密密码本、`sealbox-cli` 与全链路端到端测试
- [ ] **阶段 2**：桌面端 Slint MVP（归档浏览 + 智能试密 + 密码本）与 Windows 右键菜单
- [ ] **阶段 3**：Android Kotlin 原生客户端（UniFFI + NDK `7z.so` + SAF `fd` 直通）
