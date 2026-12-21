> Status: TEMPLATES ONLY (Stage 4) | Native Build/Release CI: WIRED (`scripts/build-7z.sh`, `ci.yml`, `release.yml`) | Templates Wired/Runtime Verified: NO

# Linux Desktop Integration Templates (Stage 4)

`scripts/build-7z.sh` 与 `.github/workflows/{ci,release}.yml` 已打通 Linux 侧编译校验及 `7z.so` + CLI/桌面二进制 `.tar.gz` 打包；本目录维护可静态核验、零额外运行时的 FreeDesktop / AppStream / KDE Plasma 6 声明式集成模板（尚未接入 `release.yml`，也未经 Linux 桌面实机运行验证），需要实机实测的 Flatpak / AppImage、GNOME Nautilus 扩展与 Secret Service 钥匙串适配将在 Linux 真机闭环后补齐。

## 文件清单

| 文件 | 规范 / 用途 | 适用范围 |
| --- | --- | --- |
| `io.github.sealbox.SealBox.desktop` | FreeDesktop Desktop Entry 1.5 主应用入口与归档 MIME 关联 | 所有遵循 XDG 规范的桌面环境 |
| `io.github.sealbox.SealBox.metainfo.xml` | AppStream 1.0+ 应用商店与发行版元数据 | 软件中心 / 发行版打包 |
| `servicemenus/sealbox-archive-actions.desktop` | KDE Plasma 6 Dolphin 右键菜单（归档专属解压与完整性校验动作） | 仅匹配标准归档 MIME |
| `servicemenus/sealbox-compress-actions.desktop` | KDE Plasma 6 Dolphin 右键菜单（任意文件/目录的压缩与校验和动作） | `all/all;`（任意文件与目录） |

## 安装路径与权限要求

前提：`sealbox-desktop` 可执行文件已安装至 `$PATH`（若安装到自定义前缀，打包阶段需将各 `.desktop` 中的 `Exec=` 改写为对应绝对路径）。

- **应用桌面入口**：复制到 `~/.local/share/applications/`（用户级）或 `/usr/share/applications/`（系统级），随后运行 `update-desktop-database` 刷新 MIME 关联缓存。
- **AppStream 元数据**：安装至 `/usr/share/metainfo/io.github.sealbox.SealBox.metainfo.xml`（或用户级 `~/.local/share/metainfo/`）。
- **KDE Plasma 6 Dolphin ServiceMenus**：复制到 `~/.local/share/kio/servicemenus/`（用户级）或 `/usr/share/kio/servicemenus/`（系统级），**且必须赋予可执行权限**（Plasma 6 / KIO 会忽略不可执行的 ServiceMenu 文件）：

```sh
mkdir -p ~/.local/share/applications ~/.local/share/kio/servicemenus
install -m 644 io.github.sealbox.SealBox.desktop ~/.local/share/applications/
install -m 755 servicemenus/sealbox-archive-actions.desktop ~/.local/share/kio/servicemenus/
install -m 755 servicemenus/sealbox-compress-actions.desktop ~/.local/share/kio/servicemenus/
# 若改用 cp 复制，务必补跑：
chmod +x ~/.local/share/kio/servicemenus/sealbox-archive-actions.desktop \
         ~/.local/share/kio/servicemenus/sealbox-compress-actions.desktop
update-desktop-database ~/.local/share/applications
```

> 说明：两个 ServiceMenu 文件共享相同的 `X-KDE-Submenu=SealBox`，在 Dolphin 中会自动合并到同一级 `SealBox` 子菜单下，并在选中归档与普通文件时按 MIME 自动过滤可见项。

## 与 `shell/cli.rs` 参数对应表

全部 10 条动作与 `crates/sealbox-desktop/src/shell/cli.rs` 中 `ShellAction::flag_name()` 100% 一一对应。所有 `Exec=` 均严格使用 `-- %F` 传入文件路径，`--` 用于终止选项解析，确保以 `-` 开头的文件名不会被误判为 CLI 标志：

| `ShellAction` 枚举 | CLI 标志 | `Exec=` 模板 | 所在文件 | 默认紧凑任务窗 (`default_compact_task`) |
| --- | --- | --- | --- | --- |
| `Open` | `--open` | `sealbox-desktop --open -- %F` | `io.github.sealbox.SealBox.desktop` | `false` |
| `SmartExtract` | `--smart-extract` | `sealbox-desktop --smart-extract -- %F` | `servicemenus/sealbox-archive-actions.desktop` | `true` |
| `ExtractHere` | `--extract-here` | `sealbox-desktop --extract-here -- %F` | `servicemenus/sealbox-archive-actions.desktop` | `true` |
| `ExtractToFolder` | `--extract-to-folder` | `sealbox-desktop --extract-to-folder -- %F` | `servicemenus/sealbox-archive-actions.desktop` | `true` |
| `ExtractDialog` | `--extract-dialog` | `sealbox-desktop --extract-dialog -- %F` | `servicemenus/sealbox-archive-actions.desktop` | `false` |
| `TestArchive` | `--test` | `sealbox-desktop --test -- %F` | `servicemenus/sealbox-archive-actions.desktop` | `true` |
| `CompressDialog` | `--compress-dialog` | `sealbox-desktop --compress-dialog -- %F` | `servicemenus/sealbox-compress-actions.desktop` | `false` |
| `QuickCompress7z` | `--quick-compress-7z` | `sealbox-desktop --quick-compress-7z -- %F` | `servicemenus/sealbox-compress-actions.desktop` | `true` |
| `QuickCompressZip` | `--quick-compress-zip` | `sealbox-desktop --quick-compress-zip -- %F` | `servicemenus/sealbox-compress-actions.desktop` | `true` |
| `ComputeHash` | `--hash` | `sealbox-desktop --hash -- %F` | `servicemenus/sealbox-compress-actions.desktop` | `false` |

## `full` 与 `foss` 发行版 MIME 差异

当前仓库模板默认对应 `full` 构建（启用 `SEALBOX_ENABLE_UNRAR`），包含 16 项标准归档 MIME。

构建或打包 **`foss`** 发行版（编译期剥离 RAR 编解码器）时，**必须同步从以下两个文件的 `MimeType=` 字段中移除 RAR 相关条目**（`application/vnd.rar;application/x-rar-compressed;`），防止桌面环境将 `.rar` 关联给不包含 UnRAR 能力的二进制：

- `io.github.sealbox.SealBox.desktop`
- `servicemenus/sealbox-archive-actions.desktop`

建议在 Linux 打包脚本中通过确定性替换自动剥离，同时保留 `Keywords=` 中的通用检索词或按发行版策略同步调整。

## 验证状态与实机盲区

### 已静态核验（Windows 宿主机）

- **CLI 标志对齐**：逐项核对 10 条 `Exec=` 标志与 `crates/sealbox-desktop/src/shell/cli.rs` 的 `ShellAction::flag_name()` 及 `--` 选项终结符逻辑完全一致。
- **Desktop Entry / ServiceMenu 语法**：核验必填键、列表项分号结尾、无重复 MIME、`Actions=` 与 `[Desktop Action ...]` 节名一一匹配，以及全量使用 `-- %F`。
- **AppStream XML 良构性**：通过 XML 解析器校验 `io.github.sealbox.SealBox.metainfo.xml` 结构合法，`launchable` 与主 `.desktop` 文件名一致，双语标签使用合法 BCP 47（`xml:lang="zh-CN"`）。
- **文件卫生**：全部文件为无 BOM UTF-8、纯 LF 换行、零尾随空格、文件尾保留单换行。

### 明确未覆盖实机盲区

- **无 Linux 桌面运行实测**：尽管 `.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 已在 `ubuntu-latest` 上编译 Rust/C++ 工程并归档 `7z.so` 与 `sealbox`/`sealbox-desktop` 二进制，本仓库尚未在 Linux（X11 / Wayland）实机运行桌面 GUI，`StartupWMClass=sealbox-desktop` 与窗口匹配尚未经实机验证。
- **未执行 Linux 校验工具链**：尚未在 Linux 环境下运行 `desktop-file-validate io.github.sealbox.SealBox.desktop` 与 `appstreamcli validate --no-net io.github.sealbox.SealBox.metainfo.xml`（注：`desktop-file-validate` 仅校验标准应用 `.desktop`，不适用于 KDE `Type=Service` 菜单文件），也未在 KDE Plasma 6 Dolphin 中实测右键菜单触发。
- **模板尚未接入发版流程与图标资产待补**：`scripts/build-7z.sh` 与 `release.yml` 已构建并打包 Linux x64 `7z.so` 及二进制 `.tar.gz`，但本目录 `.desktop`/AppStream/ServiceMenu 模板尚未纳入 `release.yml`；`Icon=io.github.sealbox.SealBox` 对应的 SVG / hicolor PNG 图标尚未入库；AppStream 的 `<releases>` 与 `<screenshots>` 待正式 Linux 桌面包就绪后补齐。
- **刻意延后项**：GNOME Nautilus 扩展、FreeDesktop Secret Service 钥匙串集成、Flatpak YAML 清单与 AppImage 打包脚本均延后至完成 Linux 桌面实机验证后再行落地。
