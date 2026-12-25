# SealBox 竞品亮点补强规划（Post-UI Enhancement Plan）

> 历史规划快照（锚点：`2026-12-22` / commit `661b3df`）：本文档保留阶段 3 开发前立项评审时的原始瓶颈描述与方案取舍。第一部分（`SevenZipSession` 会话复用、32 MiB 字节封顶 LRU 看图、带 MotW 传递的嵌套直开、手动输密去重入库）以及第二部分中的递归解压核心（[内核递归解压](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/crates/sealbox-core/src/recursive.rs)）等项均已在后续主干落地，请勿将下文“现状瓶颈”误读为当前缺口；最新进度以 [README.md](../README.md) 与 [ROADMAP.md](ROADMAP.md) 为准。

本文档记录经 ROI 与安全红线评审后筛选出的开源竞品高价值特性借鉴方案（来源参考 `Mano3Viewer`、`MacPacker`、`OnlyUnzip`、`Complex-Unzip-Tool`、`ArchivePasswordTestTool`、`Keka`、`NanaZip`），按实施时机拆分为**阶段 3 随桌面端一并落地项**与**界面可用后的阶段 3.5 补强包**，避免在桌面 UI 成型前过早堆砌内核边缘能力。与 [架构设计文档](ARCHITECTURE.md)、[研发路线图](ROADMAP.md) 及 [历史坑点防御矩阵](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/docs/HISTORICAL_PITFALLS.md) 配套使用。

---

## 一、随阶段 3（桌面 UI）一并落地的结构前件

以下三项直接影响桌面首版可用性、内存预算与安全闭环，随阶段 3 开发同步落地：

1. **包内画廊看图性能与内存治理（借鉴 `Mano3Viewer` + Slint 实战经验）**
   - **现状瓶颈**：`SevenZipEngine::extract_entry_to_mem` 当前单条目重开归档（固实 7z 画廊退化为 $O(N^2)$）；`preview::decode_thumbnail_from_bytes` 先按最大 64 MP（≈256 MiB RGBA）全解码再缩放。
   - **落地方案**：面向画廊场景增加归档读会话复用或按索引顺序批量流式提取；桌面侧维护按**字节上限封顶**的缩略图 LRU 缓存，切包/关标签立即释放像素缓冲，严守静默内存 15–35 MB 红线。
2. **修正版嵌套归档免解压直开（借鉴 `MacPacker`）**
   - **核心红线**：严禁走 `extract_entry_to_mem` 落盘（会丢失仅由 `sb_archive_extract` 传递的 MotW `:Zone.Identifier` / `com.apple.quarantine`，重开 `CVE-2025-0411`）；严禁将整个内层归档链式读入内存。
   - **落地方案**：用户点击内层归档时，经带大小上限与 MotW 传递的 `sb_archive_extract` 异步提取至 OS 本地 `SecureTempDir`，在面包屑栈/新标签打开；关闭标签时将 `SecureTempDir` 清理移至**后台线程**（避免默认 64 MiB 零覆写阻塞 UI 主线程）。同步在引擎层补齐 `.tar.gz` / `.tar.zst` 透明双层打开（复用现有 `split` 解包模式）。
3. **手动输密成功一键提示入库（借鉴 `OnlyUnzip` 最小切片）**
   - **落地方案**：用户手工输入密码成功打开/解压加密包后，在 UI 轻量提示“保存到密码本”（非强制、显式确认）；入库前在内存中按解密值去重，避免 `passwords.label UNIQUE` 误覆盖同名条目或因 AES-GCM 随机 nonce 囤积重复密码。

---

## 二、阶段 3.5：界面可用后的体验补强包（Post-UI）

**启动门槛**：阶段 3 桌面端首版可稳定完成日常浏览、智能解压、包内看图与密码本管理后，再按需逐项补强。

### 1. 多层套娃递归解压（opt-in `--recursive` / 菜单动作）
- **定位**：解决多层嵌套加密资源包一键解到底的痛点；**绝不设为默认自动行为**。
- **强制安全与正确性护栏**：
  - **严格扩展名白名单**：仅递归展开 `.zip`、`.7z`、`.rar`、`.tar`、`.tar.gz`/`.tgz`、`.tar.zst`/`.tzst`、`.tar.xz`/`.txz`、`.tar.bz2`/`.tbz2`（**严禁使用黑名单**，防止误拆 `.docx`/`.xlsx`/`.pptx`/`.apk`/`.jar`/`.epub`/`.vsix`/`.nupkg`/`.3mf` 等 ZIP 容器文件）。
  - **跨层双配额与环检测**：扩展现有单包 `ZipBombTracker`，新增跨所有递归层的**累计剩余解压字节配额**、**全局总条目数配额**、最大递归深度（默认 3，硬上限 8）以及内层归档 SHA-256 环检测（防 `42.zip` 与 Zip Quine）。
  - **默认保留中间包**：避免毁损文档与触碰多卷孤儿删除红线；仅在用户显式勾选且非多卷时，待内层校验通过后再清理中间归档。

### 2. 高置信候选密码线索与显式剪贴板试密
- **定位**：降低高频下载场景的密码录入成本，同时不拖慢 7z/RAR5 慢速 KDF。
- **落地方案**：
  - **显式类型区分来源**：将试密候选拆为 `CandidateSource::Vault(i64) | EphemeralHint`，禁止使用 `-1` 哨兵复用库记录回写逻辑。
  - **高置信 + 低优先级排序**：仅从文件名提取高置信显式标记（如 `密码[:：]`、`pwd=`、`pass=`，最多 3 条），**排在高频密码本记录之后**，禁止盲扫 `[1080p]`/`[汉化]` 等噪声标签；默认不扫描同目录 `.txt` 说明文件（规避 GBK 编码与隐私误读）。
  - **显式剪贴板触发**：仅在桌面端提供“尝试剪贴板密码”按钮由用户点击触发，绝不后台轮询剪贴板，且复用现有前端栈能力，不向 `sealbox-core` 引入平台剪贴板依赖。

### 3. 图种 / 嵌入式归档偏移扫描（C ABI v4 搭车项）
- **现状**：`build_candidate_formats` 已按 0 偏移魔数优先匹配 65 种格式，普通改后缀文件（如 `.7z` 改名 `.pdf`）已原生可直接打开。
- **触发条件**：不单为图种提前升 C ABI；等阶段 3/5 因读会话句柄等更高优先级需求必须升级 **C ABI v4** 时，顺带在打开接口附 1 个 `SB_OPEN_SCAN_EMBEDDED` flag 位，供显式 `--scan-embedded` / 右键“强制按归档打开”使用（默认关闭，不扩大 polyglot 攻击面）。

### 4. 大字典 ZIP 试密会话池（按基准事件触发）
- **触发条件**：对 7z `-mhe=on` 与 RAR5 而言 KDF 占耗时 >99% 且验密在 `IInArchive::Open()` 完成，复用句柄收益极低；仅当后续实测万级以上大字典 ZIP CPU 恢复中 `sb_archive_open_path` 耗时占比 >50% 时，再于 C++ 侧增加每线程独立 `IInArchive` 会话池（注意 `IInArchive` 与 `FileInStream` 非线程安全）。

---

## 三、明确拒绝的低 ROI / 越线做法

1. **永久拒绝 C++ 链式内存流打开大嵌套归档**：多数压缩流不支持随机 `Seek`，实质等价整包入内存，击穿桌面 15–35 MB 静默内存预算。
2. **永久拒绝在 Rust 侧自研 ZipCrypto / WinZip AES 密码预筛器**：违反 [历史坑点防御矩阵](https://github.com/Agugu-official/sealbox-core/blob/v0.1.0/docs/HISTORICAL_PITFALLS.md)“不自研解析器”红线；除 ZipCrypto 1/256 误报外，ZIP64 / Data Descriptor 解析差异存在**假阴性静默漏掉真密码**风险。
3. **永久拒绝默认全格式魔数递归与静默删除中间包**：极易破坏 Office 文档、APK 及多卷归档。
4. **永久拒绝自动轮询剪贴板与无确认自动写入密码本**：存在隐私风险并污染 `.sbvault` 拖慢慢速 KDF 试密。
