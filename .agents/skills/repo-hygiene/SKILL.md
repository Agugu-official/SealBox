---
name: repo-hygiene
description: >-
  Use when auditing or optimizing repository structure, streamlining agent workflows,
  simplifying AGENTS.md or skills for progressive disclosure and context economy/ROI,
  performing doc-gardening (code-vs-doc truth alignment), or safely tidying the project
  skeleton without breaking builds or git hygiene. Do NOT use for routine feature coding,
  bug fixing, or single-file prose edits.
---

# Repository Hygiene & Agent-Friendly Optimization (`repo-hygiene`)

用于保持仓库极简、高信噪比、低维护熵增，并提升 Agent 上下文经济性与协作可靠性。

## 核心铁律

1. **默认只读审计，严禁突袭重构**：先输出分级体检报告并获用户确认，再执行任何目录、构建配置或文档改动。
2. **被动常驻 + 1 层显式路由**：跨模块致命约束与静默陷阱常驻 `AGENTS.md`；低频、多步骤、分阶段流程放入平级 `.agents/skills/<name>/SKILL.md` 并在 `AGENTS.md` 留 1 行按动作路由。**渐进式披露硬上限 1 层**（禁止索引套索引）。
3. **机械门禁优先，防前移留一行**：能由原生工具确定性校验的规则从文档删除；决定架构方向或存在逃生口的红线保留 1 行高密度约束；拒绝为小仓引入重型元治理基建与脆弱跨平台 Hook。
4. **软警戒触发复审，语义等价与致命红线优先**：用软行数警戒线触发精简，拒绝数值打分与强制删减配额；化简须保语义等价，安全、FFI/ABI 内存安全与开源合规约束**永不因触发低频而被淘汰**。

---

## 标准执行协议

### Step 1：只读体检（4 维扫描）

执行以下命令与核查前**不修改任何仓库文件**：

#### 1.1 Truth-Alignment（代码与文档真相核验）
对照 `README.md`、`docs/`、`AGENTS.md` 与真实源码 / `Cargo.toml` / `CMakeLists.txt` / `.github/workflows/`：
- **依赖与安全声明**：核验文档宣称的加密方案、依赖库、特性宏（如 `SEALBOX_ENABLE_UNRAR`）是否在源码与 manifest 中真实生效，清查已弃用技术残留（如废弃库名、过时阶段标签）。
- **目录树与单一事实源（SSOT）**：对比 `git ls-files` 顶层结构与 `README.md` 目录树，标出遗漏的活跃目录（如 `scripts/`）或名实不符项；同义长文只留一处权威正文，其余位置用链接指向。
- **跨语言契约锁步**：核查 C 头文件、C++ 实现、Rust `*-sys` 绑定与 ABI 版本校验是否一致，以及 `build.rs` / CI 的跨平台链接与覆盖范围。
- **冲突消解与文档防腐**：口径冲突按权威出处、提交 SHA、目标平台裁定；仍存双解时用「状态 + 操作 → A/B 可观察结果」最小区分场景提问。历史快照注明日期与 SHA，禁止「最近 / 本轮 / 刚才」等相对时间与顶部无分类无限堆段。

#### 1.2 Context Economy & Rule Triage（规则化简与上下文经济性）
检查 `AGENTS.md` 与所有 `.agents/skills/*/SKILL.md`：
- **软警戒线**（超线触发复审，不盲目截断）：`AGENTS.md` 目标 ≤ 100 行（**警戒线 120 行**）；单 `SKILL.md` 目标 ≤ 200 行（**警戒线 250 行**）；**路由硬上限 1 层**（仓内少于 3 个 Skill 时不建 `.agents/skills/README.md` 或 `references/`，避免人为制造 2 跳）。
- **三路分流漏斗（逐条审查每条规则）**：
  1. **下沉工具并删散文**：原生工具（`.editorconfig`、`rustfmt`、`clippy`、CMake 警告、单测、CI）可在 `<30s` 给出明确位置与原因 → 移交工具，从 Markdown 删除。
  2. **保留一行不变量**：跨层架构边界、类型逃生口（如 `SecretPassword::expose()`）、静默假绿陷阱、安全/ABI/合规红线 → 压缩为 1 行清晰祈使句。
  3. **直接删除**：空泛口号、可从 `Cargo.toml`/目录直接推断的废话、已被类型系统完全封闭的事实、未启动阶段的操作细则、单次任务的临时授权或进度记录。
- **语义等价与自由度校准**：
  - 合并/化简规则前先锁完整可观察边界、例外条款与失败模式（**1 个反例即推翻等价性**）；严禁把“未定义”擅自补成默认行为；以“减少误读与返工”而非字数最少衡量成效。
  - **自由度分级**：高脆弱/不可逆操作（构建脚本、ABI 锁步、发版）给**低自由度**精确命令；审计与整理给**中自由度**步骤清单；开放架构探索仅给**高自由度**目标与红线。
- **一进一出与 Skill 触发精度**：触及软警戒线时先清理/合并旧条目再新增；单 Skill 聚焦 `≤3` 个内聚职责；`description` 必须同时写明**适用触发词**与**负向不适用边界**（防日常编码误触发）。
- **嵌套 `AGENTS.md` 与 Skill 元数据规范**：禁滥建嵌套 `AGENTS.md`（仅当子目录确有独立常驻约束时才可建，且严禁弱化根红线）；Skill YAML 仅留 `name`/`description` 且与目录同名，禁硬编码宿主环境或工具名。

#### 1.3 Skeleton & Repo Hygiene（目录骨架与仓库洁癖）
- **目录准入与占位规范**：
  - 活跃源码/脚本目录必须包含至少一个被编译器、脚本或 CI 消费的真实产物；不建空目录。
  - 远期占位目录仅在同时满足「主架构文档已锁定近期阶段 + 具备独立语言/构建/运行时隔离边界」时保留，并在其 `README.md` 顶部标注状态头（如 `> Status: PLANNED (Stage N) | Code: NONE | CI: NOT WIRED`）；否则删除并收敛至 `docs/`。
- **产物、配置与诚实度核查**：
  - 核查构建输出与上游源码（`build/`、`target/`、`vendor/`）是否整目录隔离忽略，清除 `.gitignore` 与注释中的幽灵路径；核验应用型 Workspace 的 `Cargo.lock` 策略与 CI 覆盖范围。
  - 清理冗余包装或重复防御校验前，须确认**全部上游调用入口均已覆盖同等拦截**；若 Git 提交历史过短，直接标“历史不足不可测”，严禁臆造变更热点。

#### 1.4 Blast-Radius & Coupling Map（路径耦合与爆炸半径盘点）
凡涉及目录调整、文件迁移或配置清理，**一律先同时执行 `git grep` 与 `git grep --untracked` 查全仓入链**（仍尊重 `.gitignore`，绝不用会扫入 `vendor/`/`target/`/`build/` 的全局无忽略检索）：
- 重点核查：`Cargo.toml`、`**/build.rs`、`CMakeLists.txt`、`tests/**`、`scripts/**`、`.github/workflows/**`。
- 明确列出所有硬编码相对路径与下游消费者后，才能提出改动方案。

---

### Step 2：机制取舍校核 + 分级体检报告（Approval Gate）

- **零硬凑与双技能联动**：无真实失败或漂移信号时直接报「当前顺畅，无需改造」，严禁硬凑 P1/P2 优化项；**若审计提议新增 CI 门禁、外部依赖或顶层目录调整，须转交 `second-opinion` 完整档，不得绕过**。
- **反画靶子 ROI 校核**：凡提议新增规则、脚本、CI 门禁或目录调整，必须对照真实 **L0 最简基线**（复用现有目录/编译器报错/默认行为），严禁虚构极端蠢做法衬托方案；直白写清**持续维护税**（耗时、误报返工、跨平台摩擦）与**ROI 失效条件**。
- **按三级输出紧凑待拍板清单**（收敛为 3–5 项并附首选顺序）：
  - **P0（真相失真 / 安全 / 假绿 / 构建隐患）**：文档与代码实质背离、无效合规开关、ABI 缺校验、跨平台链接缺漏。
  - **P1（上下文冗余 / 配置洁癖）**：超线规则精简、幽灵 `.gitignore` 条目、缺失状态头与目录树同步。
  - **P2（结构与 CI 演进）**：目录重构、CI 增补原生门禁、lockfile 策略变更。

**硬红线**：未经用户逐项或整体批准，**绝不**移动/重命名目录，**绝不**修改 `Cargo.toml`、`**/build.rs`、`CMakeLists.txt`、`scripts/*`、`.github/workflows/*`、`.gitignore` 或现有代码/架构文档。

---

### Step 3：最小原子执行（Approved Only）

- 仅落地用户明确批准的条目，按逻辑主题分批处理，保持 `git diff` 极小且易审。
- 移动或合并路径时严格按依赖顺序：**先更新全部消费方与入链 → 用 `git diff --name-status -M100%` 复核纯移动文件自身的 `./`、`../` 相对链接是否静默错指同名文件 → 删旧路径后做真实缺席验证**（真移走旧路径再跑校验，严禁保留软链拐杖掩盖残留依赖）。
- 严禁顺手重排无关代码格式、重写未要求修改的文档段落或新增未经批准的脚本/目录。

---

### Step 4：强制验证门禁（Verification Gate）

每次落盘修改后，按改动范围执行对应验证并如实汇报：
1. **Rust / Workspace**：`cargo test -p sealbox-core -p sealbox-cli -p sealbox-ffi` 与 `cargo check --workspace`。
2. **C++ 引擎**：`cmake -S engine/sealbox-engine-7z -B build/engine` 与 `cmake --build build/engine --config Release`。
3. **原生 E2E 真实执行核验**（改动路径/引擎/构建链时必跑）：确认 `cargo test -p sealbox-core --test sevenzip_e2e -- --nocapture` 未输出 `Skipping E2E`。
4. **可发现性与洁癖收尾**：
   - 改动 `AGENTS.md` 或 Skill `description`/路由后，用**日常换词问法 + 负向边界场景**复核能否 1 跳直达目标且不误触发，并保留 **≥1 道未参与调优的不泄露路径新问法**防过拟合（重大导航重组时，可派 1 个干净上下文只读走查，确认无漏读红线）。
   - 涉及高危 ABI / 安全 / 壳集成改动收尾时，按需用干净上下文做**双向反例走查**（各找「漏报 / 失效」与「误杀 / 破坏」反例）。
   - 执行 `git status -sb` 与行数检查，确认无临时文件、无意外 Diff、无越线膨胀。

---

## 严禁反模式

- 禁止为凑行数删减安全/ABI/合规红线、把清晰约束压成失真电报体，或强行拆碎文件制造多跳假瘦身。
- 禁止引入数值化 ROI 打分表、强制删减配额、重型跨平台本地 Git Hook 或早于需求的元校验脚本。
- 禁止将单次任务进度、临时授权、待验证推断写入 `AGENTS.md` / `SKILL.md` / `docs/`，或无代码时新建空目录。
