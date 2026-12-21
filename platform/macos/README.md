> Status: TEMPLATES ONLY (Stage 4) | Native Build/Release CI: WIRED (`scripts/build-7z.sh`, `ci.yml`, `release.yml`) | Templates Wired/Runtime Verified: NO

# macOS Packaging & Distribution (Stage 4)

`scripts/build-7z.sh` 与 `.github/workflows/{ci,release}.yml` 已在 macOS Runner 上编译校验 Rust/C++ 工程，并按 `arm64`/`x64` × `full`/`foss` 打包 `7z.dylib` 与 CLI/桌面二进制 `.tar.gz`；本目录目前维护**可静态核验的 `.app` Bundle 与 Homebrew Cask 元数据模板**（尚未接入 `release.yml`，也未经 macOS 实机验证），在接入真实 macOS 实机验证环境前，不提前沉淀未经实测的签名、公证或 `.dmg` 组装脚本。

## 模板清单

| 文件 | 用途 | 渲染目标 |
| --- | --- | --- |
| `Info.plist.in` | macOS `.app` Bundle 元数据、主归档格式关联（`CFBundleDocumentTypes`）与补充 UTI 声明（`UTImportedTypeDeclarations`） | `SealBox.app/Contents/Info.plist` |
| `homebrew/sealbox.rb.in` | 现代 Homebrew Cask DSL 模板（`app` + `binary` CLI 软链 + `zap trash` 清理清单） | `Casks/s/sealbox.rb`（或自定义 Tap） |

## 占位符替换表

| 占位符 | 使用文件 | 说明与默认值 |
| --- | --- | --- |
| `@SEALBOX_BUNDLE_ID@` | `Info.plist.in` | macOS Bundle Identifier，默认 `io.github.sealbox.SealBox` |
| `@SEALBOX_VERSION@` | `Info.plist.in`、`homebrew/sealbox.rb.in` | 语义化版本号，与根 `Cargo.toml` 的 `[workspace.package].version` 对齐（当前 `0.1.0`，许可证 `GPL-3.0-or-later`） |
| `@SEALBOX_BUILD_NUMBER@` | `Info.plist.in` | 单调递增的 `CFBundleVersion` 构建号（例如 `1` 或 CI Run Number） |
| `@SEALBOX_SHA256@` | `homebrew/sealbox.rb.in` | 正式发布的 `SealBox-<version>-macos-universal.dmg` 的 64 位小写 SHA-256 校验和 |

### `full` / `foss` 分轨提示

- `Info.plist.in` 中涉及 RAR 的两处声明（`CFBundleDocumentTypes` 的 `RAR Archive` 与 `UTImportedTypeDeclarations` 的 `com.rarlab.rar-archive`）均以 `SEALBOX_ENABLE_UNRAR` 注释标出；生成 `foss` 分轨产物时必须将这两段一并剔除，以保持与 `SEALBOX_ENABLE_UNRAR=OFF` 能力边界一致。

## 证据分层与实机盲区明示

- **已静态核验项**：`Info.plist.in` 的 Apple Property List 1.0 XML 结构、字段键名与 UTI 声明结构；`homebrew/sealbox.rb.in` 的现代 Cask DSL 语法结构与关键 stanza；与 `Cargo.toml`（版本 `0.1.0`、许可 `GPL-3.0-or-later`、CLI 二进制名 `sealbox`、桌面二进制名 `sealbox-desktop`）及核心代码路径的交叉核对。
- **未实机验证盲区与接通 macOS 时的硬性前提**：
    1. **Finder 打开文件走 AppleEvent 而非 CLI `argv`**：macOS Finder 双击或「打开方式」传入归档路径时触发 Cocoa `application:openURLs:` 事件，而当前 `crates/sealbox-desktop/src/main.rs` 仅通过 `parse_launch_args_from_env()` 读取进程命令行参数；接通 macOS 桌面端时必须在窗口层补齐 `openURLs:` 事件桥接，否则声明的 `CFBundleDocumentTypes` 无法把双击目标送到主窗口。
    2. **`lib7z.dylib` 搜索路径与 `.app` 目录布局耦合**：`SevenZipEngine::load_auto`（`crates/sealbox-core/src/sevenzip.rs`）当前在 macOS 上依次探测 `SEALBOX_7Z_LIB`、`<exe_dir>/{7z.dylib,lib7z.dylib,7z.so}`（对应 `.app/Contents/MacOS/`）、工作区 `build/native/macos-{arm64,x64}` 与系统路径（`/opt/homebrew/lib/7zip/` 等）。若正式打包遵循 Apple 规范将 `lib7z.dylib` 放至 `SealBox.app/Contents/Frameworks/`，必须同步扩展 `load_auto` 的 `../Frameworks/` 搜索路径并修正 rpath / `install_name`。
    3. **配置与密码本默认目录尚未按 macOS 惯例分流**：`crates/sealbox-desktop/src/settings.rs` 当前对 `#[cfg(not(windows))]` 统一使用 `$XDG_CONFIG_HOME/sealbox`（回退 `~/.config/sealbox`），尚未增加 `~/Library/Application Support/SealBox` 分支；正式发布 Homebrew Cask 前须先对齐 macOS 数据目录实现与 `zap trash:` 路径。
    4. **模板未接入发版与缺少 macOS 实机验证/公证链路**：尽管 `scripts/build-7z.sh` 与 `.github/workflows/{ci,release}.yml` 已构建并归档 `arm64`/`x64` 的 `7z.dylib` 及 CLI/桌面 `.tar.gz`，但本目录 `Info.plist.in` 与 `homebrew/sealbox.rb.in` 模板尚未接入 `release.yml`，尚未在 macOS（`arm64` / `x86_64`）实机完成桌面交互、Universal 合并（`lipo`）、`SealBox.icns` 图标资源与 macOS Keychain 实测。在完成 macOS 实机验证前，本目录刻意不合入未经实测的 `codesign`、`xcrun notarytool`、`lipo`、`create-dmg` 脚本或 Automator 工程；提交官方 `homebrew/cask` 前须完成 Apple Developer ID 签名（Hardened Runtime）、`notarytool` 公证与 `stapler staple`，不可依赖已淘汰的 `--no-quarantine`。
