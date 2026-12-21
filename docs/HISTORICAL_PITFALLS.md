# 归档引擎历史坑点与防御矩阵（Historical Pitfalls）

本文档综合 **WinRAR、7-Zip、Bandizip、NanaZip、PeaZip、BetterZip** 的真实 CVE 与历史版本修复记录，沉淀为 SealBox 的长期防御基线与架构红线，与 [架构设计文档](ARCHITECTURE.md) 及 [研发路线图](ROADMAP.md) 配套使用。

---

## 1. 路径与文件系统攻击（Path & Filesystem Attacks）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **末尾空格/点号扩展名伪装与同名文件+目录陷阱**（`doc.pdf ` + `doc.pdf /doc.pdf .cmd`） | **WinRAR** `CVE-2023-38831` (<6.23)、WinRAR 5.40+ (`-oni`)；**Bandizip** v7.14 | **Critical** | C++ 与 Rust 路径/链接校验双端锁步拒绝每一段组件末尾的 ASCII `' '` 与 `'.'`；解压前检测文件-目录祖先冲突；预览与打开一律按精确 `entry_index` 定位，严禁前缀匹配。 |
| **Zip-Slip / 盘符相对路径 / UNC / NT 设备前缀穿越**（`..`、`C:../`、`\\server\share`、`\\?\`、`\??\`） | **WinRAR** `CVE-2025-6218` (≤7.11, CISA KEV)、`CVE-2018-20250`/`20251` (`UNACEV2.DLL`)；**7-Zip** GHSL `7zDec` | **Critical** | 统一归一化 `/` 与 `\` 并做严格组件解析（禁止正则或黑名单剥离）；在任何文件系统调用前拒绝盘符、根路径、UNC 与设备前缀；写入落地强制句柄级规范路径包含校验（Win32 `GetFinalPathNameByHandleW`、POSIX `openat(..., O_NOFOLLOW)`），违规即刻返回 `E_ABORT`。 |
| **NTFS 备用数据流（ADS `:`）与 `::$DATA` 覆写**（`file:evil.exe`、`file::$DATA`、`STM` 块） | **WinRAR** `CVE-2025-8088` (≤7.12, 0-day)、WinRAR 6.24 `::$DATA`；**7-Zip** `CVE-2026-58052` | **Critical** | C++ 与 Rust 双端统一拒绝路径或链接组件任意位置包含 `:`（不仅限于末尾），覆盖解压、PAR2、ZIP 抢救修复、CLI `--rename` 与校验清单核验，杜绝双端口径分裂。 |
| **符号链接/硬链接逃逸、过早物化与遇错继续“霰弹式”释放** | **7-Zip** `CVE-2025-11001`/`11002` (21.02–24.09)、`CVE-2025-55188` (25.00)、7-Zip 23.00 | **Critical** | 拒绝任何逃逸目标根目录的 `kSymLink`/`kHardLink`（无论归档创建端 OS，一律拦截 Windows 盘符/UNC/设备目标与空栈目标）；一旦触发安全拦截立即返回 `E_ABORT` 终止整个解压（严禁 `E_FAIL` 继续后续条目）；默认绝不落盘物化不可信符号链接/硬链接；`move_dir_contents`、PAR2 与 Smart Extract 拒绝穿越已有符号链接或重解析点。 |
| **压缩/哈希遍历中的符号链接目录死循环与特殊文件（FIFO/设备）阻塞** | **WinRAR / 7-Zip / PeaZip / BetterZip** 归档遍历与读取坑 | **High** | 压缩项收集与过滤器遍历使用 `symlink_metadata`，默认跳过符号链接及非普通文件（FIFO/套接字/设备）；POSIX 安全建文件使用 `O_NONBLOCK` + `S_ISREG` 校验后再清除 `O_NONBLOCK`；密钥文件与哈希计算强制要求 `metadata.is_file()`。 |

---

## 2. Windows / macOS / POSIX 跨平台 OS 怪癖（OS Quirks）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **Windows 保留 DOS 设备名**（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`9`、`LPT1`–`9`、`CONIN$`、`CONOUT$`、`CON .txt`） | **WinRAR / 7-Zip / Bandizip** Win32 设备挂起与静默失败 | **High** | 在调用 `CreateFileW` 之前，由 C++ 与 Rust 共享判定规则（截断首个 `.` 后去除末尾空格，大小写不敏感匹配）拦截所有保留设备名，覆盖路径组件、分卷名与 Smart Extract 生成目录名。 |
| **Windows `MAX_PATH`（260 字符）深层路径失败** | **WinRAR / 7-Zip / Bandizip** 深层归档解压失败 | **High** | Win32 长路径前缀（`\\?\` / `\\?\UNC\`）仅在组件安全校验全部通过（已拒绝 `..`、`.`、`:`、保留设备名与末尾空格/点号）后由 C++ 原生 I/O 层附加。 |
| **POSIX `"C"` locale 下 `path::wstring()` 崩溃与 32 位 `wchar_t` UTF-16 代理对失配** | **7-Zip** POSIX 移植（`UTFConvert.cpp`、`7zEncode.cpp` 16 位密码哈希） | **Critical** | POSIX 严禁调用 `std::filesystem::path::wstring()` 或 `path(const wchar_t*)`（一律显式走 UTF-8）；POSIX 侧宽字符转换按 UTF-16 代理对编解码至 32 位 `wchar_t`（并校验续字节与拒绝超长编码/孤立代理），保证跨平台密码及非 BMP 字符（Emoji/CJK Ext-B）一致。 |
| **Unicode 空白、Bidi RLO 扩展名欺骗与 C0/Win32 非法字符** | **7-Zip** `CVE-2026-130067` (<26.03)；**PeaZip** 终端与 Shell 转义坑 | **High** | 拒绝 C0/DEL（`0x00..=0x1F`、`0x7F`）、Win32 非法字符（`< > " \| ? *`）、Unicode 双向控制/隔离符（`U+202A..=U+202E`、`U+2066..=U+2069`、`U+200E/F`、`U+061C`）及末尾 Unicode 空白（`U+00A0`、`U+2000..=U+200B`、`U+202F`、`U+205F`、`U+3000`、`U+FEFF`）；CLI 打印不可信归档文本前一律经终端转义函数清洗。 |
| **云同步目录临时文件夹“复活”与 POSIX `+x` 可执行位丢失** | **BetterZip** v6.x（Dropbox 复活临时目录）、v4.1.3（`.app` 丢失 `+x`）、v5.3（临时目录名泄露） | **Medium** | 格式转换与同步暂存目录一律位于 OS 本地临时目录（`SecureTempDir` / Unix `0o700`），禁止建于用户同步目标目录内；完整 POSIX `+x` 权限恢复随阶段 4（macOS/Linux 系统集成）落地。 |

---

## 3. 解压策略、冲突处理、Smart Extract 与 MotW

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **Mark-of-the-Web (MotW) 丢失、嵌套归档中断、ADS 绕过与规范化剥离** | **7-Zip** `CVE-2025-0411` (0-day, <24.09)、`CVE-2026-58052` (<26.03)；**Bandizip** `KVE-2026-0743` (v7.43) | **Critical** | 打开源归档时读取 `:Zone.Identifier`（Win32，限制读取上限且保留 `ZoneId >= 3`）或 `com.apple.quarantine`（macOS）；落盘文件关闭后，基于**内核解析的规范句柄路径**（Win32 `GetFinalPathNameByHandleW` / macOS `fsetxattr(fd)`）无条件回写安全标记，保证嵌套解压传递且免疫规范化失步与 `:Zone.Identifier:$DATA` 伪造。 |
| **覆盖策略失效与大小写/文件-目录静默覆写** | **BetterZip** v4.1.1；**PeaZip** v10.1.0；**Bandizip** v6.16 | **High** | `ConflictPolicy`（`Overwrite`/`Skip`/`AutoRename`）贯通 C ABI 与 CLI，`preserve_paths` 贯通 `ExtractOptions` 与 C ABI；`AutoRename` 使用 `CREATE_NEW` / `O_CREAT \| O_EXCL \| O_NOFOLLOW` 原子探测重命名；提供大小写冲突与文件-目录祖先冲突检测。 |
| **Smart Extract 边缘陷阱**（归档名末尾空格、`__MACOSX` 干扰、已有符号链接目标目录、大小写分裂单根） | **Bandizip** v7.14（`foo .zip`）与 Smart Extract 规则；**BetterZip** v5.4 / v6.0.4 | **Medium** | 生成解压目录名复用统一安全校验与保留设备名拦截；目录冲突消歧以 `symlink_metadata` 识别符号链接/重解析点并拒绝穿透；单根目录判定按大小写折叠归并，若根名同时存在文件与目录冲突则禁止剥离顶层目录。 |

---

## 4. 编码与 Unicode（Encoding & Unicode）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **CP936/GBK 截断扩展汉字** | **Bandizip** v6.05（CP936 → GB18030） | **Medium** | `CodepageId::Gbk` 解码统一映射至 `encoding_rs::GB18030`（GBK/CP936 的严格解码超集，零额外依赖）。 |
| **Shift-JIS `0x5C` 尾字节反斜杠破坏**（`表`/`能`/`申` 因 `\` → `/` 损坏） | **Bandizip** 文档（Shift-JIS `0x5C` 陷阱） | **Medium** | Shift-JIS 乱码重映射前，将合法前导字节（`0x81..=0x9F \| 0xE0..=0xFC`）紧跟 `0x2F ('/')` 还原为 `0x5C ('\\')`（`0x2F` 绝非合法 Shift-JIS 尾字节，零误伤）。 |
| **预览与解压代码页不一致及乱码恢复表多处漂移** | **Bandizip** v6.09、v7.11 | **Low** | `sealbox-core` 的 `encoding` 模块作为唯一代码页检测与采样重映射真源，CLI 与 UI 不得复制独立映射表。 |
| **ZIP 编辑丢弃 UTF-8 标志、Info-ZIP `0x7075` 与 macOS NFD↔NFC 差异** | **Bandizip** v5.04、v5.07、v6.06、v7.42、Sonoma exFAT | **Medium** | ZIP 创建与增量更新强制 `cu=true`（UTF-8），ZIP 抢救写入 `FLAG_UTF8`，上游 7-Zip 原生支持 `0x7075`；MotW 已借句柄规范路径免疫规范化失步，完整展示层 NFD→NFC 归一化按需归属阶段 4。 |

---

## 5. 压缩、增量更新与分卷归档（Compression, Update & Multi-Volume）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **原位更新丢失加密/头加密/ZIP 注释及 Windows 杀软占用重命名失败** | **BetterZip** v2.1、v3.2、v5.0、v5.0.3 | **High** | 原位更新保留原密码与头加密设置（防止空字符串静默剥离密码），未指定新注释时保留原 ZIP EOCD 注释；校验写入归档路径安全性；Win32 原子替换对 `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` 做有限次短暂重试；格式转换丢弃原加密时显式告警。 |
| **多卷归档删除源文件产生孤儿分卷与缩容残留尾部旧卷** | **BetterZip** v2.x | **Medium** | 解压后删除源文件遇到多卷序列（`.001` / `.part1.rar` / `.z01`）必须拒绝仅删首卷并提示用户；分卷写入收尾自动清理未使用的尾部空卷。 |
| **Zstd 极限等级（20–22）多线程内存溢出（OOM）** | **NanaZip / 7-Zip-zstd** `gh-479` | **Medium** | `method == zstd` 且 `level >= 20`、未显式指定线程数（`threads == 0`）时保守限制自动并发数（如 `min(hw_threads, 4)`）；用户显式指定线程数时如实透传并上报 `SetProperties` 错误。 |

---

## 6. 解析器、编解码器与内存安全（Parser, Codec & Memory Safety）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **内置编解码器越界、整数下溢与死循环** | **NanaZip** `#639`/`#680`（Brotli/LZ4/LZ5 死循环）、`CVE-2026-54616`（LZ4 有符号转无符号）、`CVE-2026-111497`（Brotli <1.2.1）、`CVE-2024-11477`（`ZstdDec.c` <24.07） | **Critical** | 严禁自研编解码粘合或净室解码器，统一经极薄 COM ABI 消费上游安全版本 `7-Zip-zstd`（基线 `>= v26.05` / 7-Zip `>= 25.01` / Brotli `>= 1.2.1`）；加载引擎时强制校验 `sb_engine_abi_version() == SEALBOX_7Z_ABI_VERSION`；所有流实现严格传递 `processedSize`，POSIX `BSTR` 分配防长度溢出。 |
| **Zip-Bomb / Image-Bomb 无界内存与磁盘写入** | 主流归档软件共性（伪造 ZIP 头、单流 gz/zst 炸弹、超大尺寸图片头） | **High** | 原生 `FileOutStream::Write` 与 `BoundedMemOutStream::Write` 强制实写字节硬上限与饱和加法；批量格式转换同样受 `DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES` 保护；内存看图在探测尺寸阶段即设置严格 `Limits::max_alloc`。 |
| **原子写入半成品残留与可预测临时文件符号链接竞态** | PAR2 / ZIP 修复 / 恢复断点 / 同步写入 | **High** | 临时输出文件一律使用 `create_new(true)` + 随机 nonce（或 `SecureTempDir`）配合 RAII 清理守卫；读取与原子替换目标前核验非符号链接/重解析点。 |

---

## 7. CLI、密钥与密码本安全（CLI, Secrets & Password Vault）

| 失效模式 | 历史来源与 CVE | 风险 | SealBox 防御基线 |
| :--- | :--- | :---: | :--- |
| **Shell 封装命令注入、PowerShell 注入与 `-` 开头选项注入** | **PeaZip** `CVE-2026-105050` (<v11.3.0)、v11.1.0 PS 注入、`#15`、`#419`、`#936` | **Critical** | 运行时始终通过进程内 C ABI 调用 7-Zip，绝不拼接 `cmd.exe`/`sh`/`powershell` 子进程；CLI 命令导出器须对 `-` 开头相对路径补 `./` 前缀、转义或拒绝换行与控制字符、正确处理 POSIX 隐藏文件与空目录并与真实 CLI 参数对齐。 |
| **密码明文泄露（`Debug`、堆残留、命令行参数暴露、全局可读 `.sbvault`）** | **BetterZip / PeaZip** 密钥卫生教训；SealBox 安全红线 | **Critical** | 全链路密码统一封装为 `SecretPassword`（`ZeroizeOnDrop` + 脱敏 `Debug`），解密与候选生成严禁额外克隆未清零的普通 `String`；Unix 下 `.sbvault`、`-wal`、`-shm`、本地同步副本与断点文件强制 `0o600` 权限；支持隐藏帮助回显的环境变量（`SEALBOX_PASSWORD` / `SEALBOX_MASTER_PASSWORD`）及 `--password-stdin` / `--master-password-stdin`。 |

---

## 8. 明确拒绝的低 ROI 膨胀项（L0 Baseline & Rejected Bloat）

遵循纯原生轻量化与 L0 最简基线原则，以下方案因引入依赖膨胀、维护税高于安全/体验收益而被明确拒绝或隔离至对应平台阶段：

1. **不在 `sealbox-core` 引入 `unicode-normalization` 依赖**：MotW 规范化绕过（`KVE-2026-0743`）已通过内核句柄规范路径（`GetFinalPathNameByHandleW` / `fsetxattr(fd)`）零依赖免疫；macOS 展示层 NFD↔NFC 归一化按需归属阶段 4。
2. **不在 `sealbox-core` 直接引入 `windows-sys` / `libc` 依赖**：Win32/POSIX 底层文件系统怪癖统一收敛在 C++ 适配层 `engine/sealbox-engine-7z/src/{sealbox_7z,streams,callbacks,archive_write,platform_fs}.cpp`，避免 Rust Core 跨平台条件编译与依赖膨胀。
3. **默认绝不物化不可信符号链接/硬链接（拒绝双阶段延迟建链复杂度）**：直接拒绝落盘创建链接比“先记表后建链”攻击面更小、零竞态风险；如未来有明确需求，仅在阶段 4 评估显式 opt-in 开关。
4. **不维护自研 C++/Rust 编解码适配代码**：直接消费上游 `7-Zip-zstd` 稳定安全版本，避免高危解析器维护税与次生 CVE。
5. **不向核心层过早引入重型外围基建**：不在 `sealbox-core` 引入重型 HTTP WebDAV 客户端、跨平台 OS Keyring 绑定、主动杀软接口、常驻 Fuzz 基建或脆弱跨平台 Git Hook（WebDAV/Keyring 具体适配按 [研发路线图](ROADMAP.md) 归属阶段 3–5 平台层）。

---

## 9. 测试与样本防伪红线

1. **独立预期，禁源码自证**：归档与安全测试断言须源自格式规范或 CVE 机制，而非复刻现行实现；严禁为刷绿放宽断言；拒绝/报错场景须同步验证原态未变、原文件未损毁且无磁盘残留或明文泄漏。
2. **防纯边界漏检与回归双配**：阈值与防爆校验（如压缩比、路径长度、单文件上限）须覆盖区间内代表值（防 `<=` 误写为 `==`）及干净初态的非法状态跃迁；修缺陷须附“未修必现”对照并兼顾相邻正向主流程，双向排查“违规混过 / 合规误杀”。
3. **离线确定性夹具与自校验**：测试样本须离线确定性生成并仅落盘仓外临时目录、设体积上限，生成后先过正向对照自校验再入测；严禁将大体积或恶意二进制样本提交入 Git。
4. **真实原件不可替代边界**：涉及上游编解码器真实历史 CVE 或字节级兼容回放时，严禁仅以合成样本替代真实原件，并须在交付中明示未覆盖边界。
