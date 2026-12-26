# 1. 题目

**基于 SBOM 的多项目依赖漏洞影响面分析系统**

- **姓名**：宁安泽
- **学号**：[数据删除]
- **项目仓库**：https://github.com/ProjectNyaser/sbom-impact
- **完成日期**：2026年12月

---

# 2. 绪论

## 2.1 项目背景与痛点

现代软件开发大量依赖开源组件，一个项目往往包含几十到上百个第三方依赖。漏洞公告（CVE、OSV 等）持续发布，开发者需要尽快判断自己的项目是否受影响、先修哪个。

现实中，一个开发者通常同时维护多个本地项目，npm 与 Python 混用。现有工具各自为战：npm audit 只扫描当前 npm 项目，pip-audit 只扫描 Python 项目，结果散落在不同终端里；OSV-Scanner 以单仓库命令行扫描为主；Dependabot 绑定 GitHub 平台。想在同一个地方看到所有项目的漏洞情况，只能手工汇总。

我们在本机做了实测：对单个 npm 项目运行 npm audit 耗时约 8.9 秒，得到 11 个漏洞，其中 10 个是传递依赖；Python 项目的 requirements.txt 往往没有锁定精确版本，pip-audit 会直接拒绝匹配。归纳起来，现有做法有四个痛点：结果分散，没有跨项目统一视图；项目多了容易漏扫；只有漏洞列表，缺少按项目、组件、漏洞聚合的影响面与优先级；扫描结果不留存，难以回看历次扫描的漏洞命中变化。

## 2.2 开发意义

本系统把多个本地项目的依赖解析为统一格式的 SBOM（CycloneDX），与本地 OSV 漏洞数据匹配，在一个桌面窗口里给出影响面报告与升级建议。实际价值包括：把分散在各工具里的扫描结果汇总成统一视图，省去逐个仓库手工对照；每个项目保留当前有效结果与最近一次尝试状态，失败不会覆盖已有报告；报告直接回答哪些项目受影响、受哪个漏洞影响、升到哪个版本能修，帮助确定修复优先级；全程离线，不依赖云端服务，适合个人开发者和小团队。

## 2.3 主要完成的工作（MVP 范围）

本项目采用 AI-Native 方式开发，在 7 天内完成了最小可行产品（MVP）与本论文第一版，主要完成以下工作：

1. 完成核心需求分析与系统设计；
2. 实现核心业务闭环（项目接入与 SBOM 生成、漏洞匹配与影响面分析、影响面报告与升级建议）；
3. 实现本地数据持久化存储（数据库：SQLite），重新打开应用数据不丢失；
4. 完成系统本地运行验证与文档归档。

> **暂未实现（后续完整版扩展）**：账号体系与权限、自动提交修复 PR、运行时可达性分析、私有仓库扫描、模型调用与 AI 自动修复、告警推送（定时扫描与漏洞库周期更新已由常驻服务实现）；项目现已内置 16 个 OSV 包管理生态的组件与每生态单文件漏洞库，不再限定为 npm / pip 两个生态，但尚未覆盖 OSV 之外的非包管理生态与私有源。

---

# 3. 系统分析

## 3.1 目标用户

- **个人开发者 / 项目维护者**：同时维护多个本地项目，npm 与 pip 混用，需要快速判断哪些项目受某漏洞影响、先修哪个。
- **小团队技术负责人**：需要向团队或上级交代依赖风险，需要一份可筛选的影响面报告。

## 3.2 核心功能需求

| 编号 | 功能模块 | 功能描述（MVP 最低要求） | 优先级 |
| :--- | :--- | :--- | :--- |
| F1 | 项目接入与 SBOM 生成 | 添加本地项目目录：可选文件夹或输入路径，按各生态解析器支持的入口文件自动发现目录内全部生态并作为一个项目接入（表单只读预览将接入的生态，零候选禁止添加，不手动选生态；同一路径只允许一个项目），逐生态解析依赖声明文件，生成 CycloneDX 格式 SBOM 并匹配漏洞（内置 16 个 OSV 包管理生态，覆盖 npm / pip / Maven / Go / crates.io / RubyGems / Packagist / NuGet / Hex / Pub / SwiftURL / GitHub Actions / CRAN / Hackage / opam / Julia） | 必须 |
| F2 | 漏洞匹配与影响面分析 | 用每个生态一个本地 OSV SQLite 文件匹配 SBOM 中的组件与版本，按项目、组件、漏洞三级聚合影响面（含 MAL 恶意包归类） | 必须 |
| F3 | 影响面报告、升级建议与漏洞库 | 桌面界面三个一级页签（项目、影响面报告、漏洞库），展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选、当前扫描状态（最近尝试与最近成功结果）以及漏洞库一键更新与状态刷新，并由常驻服务在锁文件或漏洞库变化时自动重扫、按周期自动增量更新已就绪的漏洞库 | 必须 |

## 3.3 核心业务流程

```mermaid
flowchart TD
    A[启动桌面应用] --> L[漏洞库页 / index update、index list]
    L -->|全量或增量同步| OSV[(本地 OSV 数据 data/osv/<id>.sqlite)]
    L --> B[项目列表]
    B -->|添加项目| C[选择项目文件夹或输入路径，自动发现全部生态并作为一个项目接入]
    C --> D[点击扫描]
    D --> E[解析依赖声明文件]
    E --> F[生成 CycloneDX 格式 SBOM]
    F --> G[(SQLite 项目 + 多生态状态与命中表)]
    G --> H[与本地 OSV 单文件漏洞库匹配]
    H --> I[(SQLite 漏洞命中表)]
    I --> J[影响面报告页]
    J --> K[按项目 严重级别筛选与统一搜索]
    K --> I
    J -->|重新打开应用| G
```

---

# 4. 系统设计

## 4.1 整体架构设计

本项目是一个纯 Go + MyGO 单机桌面应用：没有独立的后端进程，不监听任何网络端口。窗口由 MyGO 的 `ui` 包直接绘制，没有 WebView，也没有前端构建链。技术栈如下：

- **桌面框架**：MyGO（`github.com/egoist/mygo`，原生 UI）
- **开发语言**：Go 1.27+（纯 Go，无 cgo）
- **生态组件**：`internal/ecosystem/` 注册表，内置 16 个 OSV 包管理生态的解析、归一化、版本比较与 PURL
- **数据库**：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- **漏洞数据**：不随分发包携带；运行期从 OSV 官方数据源按生态更新（手动 `index update` / 漏洞库页，或常驻服务每 6 小时对已就绪生态的自动增量更新），每个生态一个 SQLite 文件（`data/osv/<id>.sqlite`），只保存同步状态 `records` 与紧凑漏洞行 `vulns`，不保留原始 JSON、不做额外压缩
- **常驻自动化**：进程运行期间同一进程内运行 `internal/automation`，启动对账后每 `poll_seconds`（默认 60 秒）比对项目锁文件指纹与该生态 OSV 戳，变化才重扫；每 `auto_update_hours`（默认 6 小时）对已就绪生态自动增量更新；手动「扫描」按钮仍可随时强制重新扫描并替换当前结果
- **主题与托盘**：原生 UI 提供「暖纸」与「青夜」两套主题，页头一个主题图标按钮按跟随系统 → 浅色 → 深色循环（默认跟随系统，图标随当前模式切换，并同步窗口外观来源）；窗口关闭时若系统托盘可用则隐藏到托盘继续运行常驻服务，托盘菜单可打开主窗口或退出；窗口/任务栏、托盘与 exe 统一使用自定义图标（深墨圆角方块上的暖纸等距立方体包 + 橙色闪电），exe 文件属性带版本信息 1.0.0；日志写 `data/logs/app.log`（1 MiB 轮转），配置读 `data/config.json`（可被环境变量覆盖）

```mermaid
flowchart TB
    User([用户]) --> Win[MyGO 窗口]
    Win --> UI[原生 UI internal/nativeui 三页签]
    UI --> S[服务层 internal/service]
    UI --> SYNC[漏洞库页 / index update、index list]
    SYNC --> OSV[(本地 OSV 单文件 data/osv/<id>.sqlite)]
    Win -. 窗口开启期间 .-> AUTO[常驻自动化 internal/automation]
    AUTO --> S
    AUTO --> OSV
    S --> P[逻辑层 sbom 解析 / osv 匹配 / report 聚合]
    P --> ECO[internal/ecosystem 生态注册表与 16 个解析器]
    P --> D[数据层 internal/store]
    P --> OSV
    D --> DB[(SQLite 业务库)]
```

## 4.2 功能模块划分

- **界面模块**：MyGO 原生 UI 三个一级页签（`internal/nativeui/`）：项目列表、影响面报告、漏洞库；项目、漏洞两类列表用 `ui.List` 虚拟化，报告页统一搜索框 300ms 防抖（不区分大小写匹配漏洞 ID、组件、版本、生态、摘要、项目名），单项目扫描在后台 goroutine 异步执行并在切页/关窗时丢弃回调，批量扫描改用根 context 在切页后继续并保留进度。项目页右上角「添加项目」按钮展开/收起紧凑添加表单（默认收起）；添加项目后会触发常驻服务按需下载该项目所用各生态的 OSV 库（只下缺失的生态，下载完自动扫描）；表单的「本地路径」旁提供「选择文件夹…」，通过 `mygo.Dialog.Open`（`Directory: true`）在 goroutine 中打开，经 `c.Post` 回到 UI 线程，弹窗期间禁用按钮，取消不修改表单；选择文件夹与手输路径变化都会调用 `ecosystem.DetectCandidates` 收集目录内全部生态，表单只读显示「将接入：<id>（<evidence>）、…」，不再提供生态下拉；零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加。`service.CreateProject` 把全部候选生态一次性挂到同一个项目，并按 `projects.path` 去重；添加后常驻对账与手动扫描前会调用 `service.SyncProjectEcosystems` 重新探测目录，把之后出现的受支持生态追加进项目并扫描。漏洞库页每行展示生态、OSV 名称、状态（就绪 / 未准备）、记录数、文件大小与「更新」，页头提供「一键更新」「刷新状态」；任务在 goroutine 中执行、显示进度、禁用重入、完成后刷新；无可用漏洞库时项目页提示添加项目后会自动下载对应生态的库，并提供可选的「下载全部 16 个生态（约 320 MB）」按钮（点击切到漏洞库页并启动全量更新）；页头有常驻状态行与一个主题轮换图标按钮（默认跟随系统，点击在跟随系统 / 浅色 / 深色间循环）；项目列表支持多选与批量扫描、批量删除（二次确认）；项目卡片显示最近扫描、状态、组件数、漏洞数，失败时额外显示最近成功时间与失败原因。
- **服务层**：`internal/service/` 负责按项目添加（解析路径、自动发现全部生态并按路径去重）、持续发现（`SyncProjectEcosystems` 只追加尚未记录的生态）与扫描（`ScanProject` 逐生态扫描并聚合，`ScanProjectEcosystem` 扫描单个生态），界面与常驻服务直接调用；`Fingerprint(project, ecosystemID)` 计算某生态的指纹（该生态锁文件内容 sha256 与 OSV 数据戳）。
- **常驻自动化**：`internal/automation/` 以单个 goroutine 在进程运行期间运行：启动先对账一次，之后每 `poll_seconds`（默认 60 秒）逐项目逐生态比对指纹（`service.LockfileHash(project, ecosystemID)` + 每轮每生态只查一次的 `osv.DataStamp`）与该生态最近一次尝试指纹 `source_hash` / `osv_stamp`，相同就跳过、不同才重扫该生态并替换其当前结果；项目使用缺失的生态时按需首次下载该生态的 `all.zip`（添加项目后立即触发、启动时补查已有项目、同一生态失败后至少隔 1 小时重试），下载后自动扫描；每 `auto_update_hours`（默认 6 小时）对已有本地数据库的生态做一次增量更新（不批量下载未准备的生态），更新后自动重扫受影响项目；`auto_update: false` 或 `SBOM_IMPACT_AUTO_UPDATE=off` 可关闭定时更新；手动更新与自动更新共用同一把互斥锁；`Status()` 提供上次检查时间、正在扫描或更新的项目、最近自动重扫与最近错误，供页头状态行每 2 秒刷新。窗口关闭时托盘可用则隐藏到托盘继续运行，托盘菜单打开主窗口或退出；托盘不可用则随窗口退出。
- **逻辑层**：`internal/ecosystem/` 注册表与 16 个生态组件（解析、规范化、版本比较、PURL），以及目录探测 `DetectCandidates(root)` / `Detect(root)`：只检查各生态解析器实际支持的入口文件，跨生态固定顺序为 npm → pypi → crates.io → rubygems → packagist → nuget → hex → pub → swifturl → cran → hackage → opam → julia → maven → go → github-actions，同一生态按 `Lockfiles()` 顺序（如 pypi 为 requirements.txt → uv.lock → pyproject.toml）取第一个命中，返回全部候选生态的注册表 id 与相对命中文件名；`internal/sbom/` 调用注册表生态组件生成 SBOM；`internal/osv/` 负责漏洞匹配、严重级别、单文件存储、下载与集合同构同步；`internal/report/` 负责影响面聚合。
- **数据层与漏洞库 CLI**：`internal/store/` 通过 `modernc.org/sqlite` 读写 `projects`（项目，路径唯一）、`project_ecosystems`（每个生态各自的当前状态与指纹）与 `vulnerability_hits`（当前有效命中，按项目与生态归属）三张表，并在打开旧库时自动迁移 npm/pypi CHECK、旧快照历史、旧 hits 结构、旧 `projects.path` 单列 UNIQUE 与旧 per-ecosystem 项目行；`internal/osvindex/` 实现 `index update / list`，由 `sbom-impact.exe` 的 `index` 子命令调用。

## 4.3 数据库表结构设计

### 表 1：`projects`（项目）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `name` | TEXT | 是 | 项目显示名，默认取目录名 |
| `path` | TEXT | 是 | 本地项目绝对路径，`UNIQUE`；同一路径只允许一个项目 |
| `created_at` | DATETIME | 是 | 添加时间，ISO 8601 UTC |

### 表 2：`project_ecosystems`（项目生态状态）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `project_id` | INTEGER | 是 | 外键，关联 `projects.id`，项目删除时级联删除；与 `ecosystem` 组成复合主键 |
| `ecosystem` | TEXT | 是 | 生态注册表 id：npm / pypi / maven / go / crates.io / rubygems / packagist / nuget / hex / pub / swifturl / github-actions / cran / hackage / opam / julia |
| `last_attempt_at` | DATETIME | 是 | 该生态最近一次扫描尝试时间，ISO 8601 UTC；未扫描为空串 |
| `last_status` | TEXT | 是 | 该生态最近一次尝试状态：`''` / `success` / `failed` |
| `last_error` | TEXT | 否 | 该生态最近一次尝试的失败原因，成功时为 NULL |
| `last_success_at` | DATETIME | 是 | 该生态最近一次成功扫描时间；从未成功为空串 |
| `component_count` | INTEGER | 是 | 该生态最近一次成功扫描的组件数；从未成功为 0 |
| `source_hash` | TEXT | 是 | 该生态最近一次尝试时锁文件内容的 sha256（无锁文件为空串） |
| `osv_stamp` | TEXT | 是 | 该生态最近一次尝试时 OSV 数据戳 `MAX(records.modified)|COUNT(*)`（无数据为空串） |

唯一约束：`projects.path` 唯一；`project_ecosystems` 以 `(project_id, ecosystem)` 为主键。同一路径的多个生态共享一个项目，重复添加同路径拒绝。

### 表 3：`vulnerability_hits`（当前有效漏洞命中）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `project_id` | INTEGER | 是 | 外键，关联 `projects.id`，项目删除时级联删除 |
| `component_name` | TEXT | 是 | 组件名 |
| `component_version` | TEXT | 是 | 组件精确版本（取自 lockfile） |
| `ecosystem` | TEXT | 是 | 生态注册表 id（归属项目下的某个生态，如 npm / pypi / maven / go / crates.io / ...） |
| `osv_id` | TEXT | 是 | OSV 漏洞 ID |
| `summary` | TEXT | 否 | 漏洞摘要 |
| `severity` | TEXT | 否 | 严重级别，缺失为 unknown；`MAL-*` 恶意包归为 malicious |
| `fixed_version` | TEXT | 否 | 修复版本，没有则为 NULL |
| `osv_url` | TEXT | 否 | 漏洞详情链接 |

**业务库取舍**：不保留快照历史，也不保存组件清单 JSON。项目是主实体，目录内全部受支持生态在添加时一次性接入；`project_ecosystems` 逐生态记录最近一次尝试（时间、状态、错误、指纹）与最近一次成功结果（时间、组件数），`vulnerability_hits` 按项目 + 生态保存当前有效命中。某生态成功扫描时在单事务里更新该生态状态并只替换该生态的命中，失败扫描只更新该生态的尝试列并保留其上次成功命中，其他生态不受影响，因此报告不会因一次解析失败被清空。旧库的 `snapshots` 历史在打开时折叠为当前状态，旧 per-ecosystem 行再按路径合并为项目 + 多条 `project_ecosystems`，保留状态、指纹与命中并重建外键。

**OSV 单文件数据库（每生态一份 `data/osv/<id>.sqlite`，`format_version=3`）**：`meta`（`format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`full_diff_at`、`csv_etag`、`csv_last_modified`；水位线由 `MAX(records.modified)` 派生）、`records(id, modified)`（只做同步状态，与 `modified_id.csv` 同构）、`vulns(pkg, osv_id, entry)` 以及索引 `idx_vulns_osv_id`。其中 `vulns` 保存按包名聚合的漏洞范围 JSON；`withdrawn` 记录仍写入 `records` 以保持全量对比稳定，但不生成 `vulns` 行、不参与匹配。不再保存原始 OSV JSON，也不做压缩；将来 schema 变更或文件损坏需重建时，通过 `index update --force` 重新下载生成。旧 `format_version=2` 文件按版本不匹配当作未准备，`index update` 会走全量重建。

## 4.4 核心接口设计

应用是单进程桌面程序，界面直接调用内部包函数，不对外暴露 HTTP 接口。核心接口按调用方向分为项目接入、扫描、查询、漏洞库同步与常驻自动化五组，全部通过 `*store.Store` 访问同一个 SQLite 业务库。

| 函数 | 所属包 | 功能说明 | 核心参数 | 返回 |
| :--- | :--- | :--- | :--- | :--- |
| `CreateProject(st, in)` | `internal/service` | 校验路径、自动发现全部受支持生态并按路径去重后添加项目 | `CreateInput{Name, Path}`（`Name` 可空，默认目录名） | `store.Project`、`error` |
| `ScanProject(st, projectID)` | `internal/service` | 逐生态解析依赖、匹配漏洞并聚合结果；每个生态独立成功或失败 | 项目 id | `ScanResult`（status、component_count、vuln_count、error、warning）、`error` |
| `ScanProjectEcosystem(st, projectID, ecosystemID)` | `internal/service` | 扫描单个生态；成功只替换该生态当前结果与命中，失败只更新该生态尝试状态并保留其上次成功结果 | 项目 id、生态 id | `ScanResult`、`error` |
| `SyncProjectEcosystems(st, projectID)` | `internal/service` | 重新探测项目目录，只追加尚未记录的生态，已存在生态与命中不动 | 项目 id | 新增生态 id 列表、`error` |
| `st.ListProjects()` | `internal/store` | 项目列表（聚合各生态最近尝试与最近成功摘要，带全部生态 id） | 无 | `[]ProjectSummary`、`error` |
| `st.ListProjectEcosystems(projectID)` | `internal/store` | 读取项目下每个生态的状态与指纹 | 项目 id | `[]ProjectEcosystem`、`error` |
| `st.AddProjectEcosystem(projectID, ecosystem)` | `internal/store` | 幂等追加一个生态行 | 项目 id、生态 id | `inserted bool`、`error` |
| `st.DeleteProject(id)` | `internal/store` | 删除项目及其当前命中（级联） | 项目 id | `error` |
| `st.SaveScanSuccess(...)` | `internal/store` | 单事务更新该生态最近成功状态并只替换该生态 hits | 项目 id、生态 id、组件数、指纹、`[]HitInput` | `error` |
| `st.SaveScanFailure(...)` | `internal/store` | 只更新该生态最近尝试状态/错误/指纹，保留其上次成功结果 | 项目 id、生态 id、错误文案、指纹 | `error` |
| `st.ProjectScanFingerprint(id, ecosystem)` | `internal/store` | 读取该生态最近一次尝试指纹 | 项目 id、生态 id | `sourceHash, osvStamp, ok, error` |
| `st.HitsForProjects(projectID)` | `internal/store` | 读取全部或单个项目的当前有效命中 | 项目 id 或 nil | `[]Hit`、`error` |
| `report.ImpactReport(st, filters)` | `internal/report` | 影响面报告（读取各项目当前有效命中；失败但上次成功的项目仍参与；`Query` 不区分大小写匹配漏洞 ID/组件/版本/生态/摘要/项目名） | `Filters{ProjectID, Severity, Query}` | `Impact{Summary, Items}`、`error` |
| `report.VulnDetail(st, osvID)` | `internal/report` | 单个漏洞的详情与受影响项目 | OSV ID | `*Item`、`error` |
| `osv.UpdateEcosystem(id, opts)` | `internal/osv` | 更新一个生态的本地 OSV 单文件（轻量增量 / 全量 diff / `--force`） | `UpdateOptions{DataDir, BaseURL, Client, Out, Progress, Force, ForceDiff, Now}` | `UpdateResult`、`error` |
| `osv.DataStatusFor(id)` | `internal/osv` | 该生态漏洞库状态（存在、可读、记录数、条目数、字节数） | 生态 id | `DataStatus` |
| `osv.DataStamp(id)` | `internal/osv` | 该生态漏洞库的变化戳 `MAX(records.modified)|COUNT(*)`，不可读时为空串 | 生态 id | `string` |
| `osv.IsMaliciousID(id)` | `internal/osv` | 判断 OSV 记录是否为 `MAL-*` 恶意包，匹配与报告据此归为 `malicious` 分类 | OSV ID | `bool` |
| `service.Fingerprint(project, ecosystemID)` | `internal/service` | 该生态指纹：锁文件内容 sha256 + OSV 戳 | `store.Project`、生态 id | `sourceHash, osvStamp` |
| `ecosystem.DetectCandidates(root)` / `Detect(root)` | `internal/ecosystem` | 目录收集全部受支持生态 / 首项包装 | 项目目录 | `[]Detection{ID, Evidence}` / `id, evidence, ok` |
| `automation.New(st, opts)` / `Start(ctx)` / `Status()` | `internal/automation` | 启动/停止进程内常驻服务并读取运行状态（上次检查、正在扫描或更新、最近自动重扫、最近错误） | `Options{Interval, UpdateInterval, Scan, Update, Notify, Now, Logf}` / `context.Context` | `*Service` / `Status` |
| `config.Load(root)` | `internal/config` | 读默认值、`data/config.json` 与环境变量覆盖 | 数据根目录 | `Config`（`PollInterval()` / `UpdateInterval()`）、`error` |
| `paths.OpenLog()` | `internal/paths` | 打开 `data/logs/app.log`，超 1 MiB 先轮转为 `app.log.1` | 无 | `io.WriteCloser`、`error` |
| `setupTray(openWindow, quit)` | `cmd/sbom-impact`（`tray.go`） | 创建系统托盘（左键/菜单打开主窗口，菜单退出）；需在应用 ready 后调用 | 回调函数 | `*trayHandle`、`error` |
| `acquireSingleInstance()` | `cmd/sbom-impact`（`singleinstance_*.go`） | GUI 单实例锁；第二实例唤起已有主窗口后退出 | 无 | `release func()`、`primary bool` |

返回约定：错误通过 Go `error` 返回，由界面转成可读文案（如「该项目路径已存在」、未知生态、目录不存在、未找到受支持的依赖声明文件）；单生态扫描失败（路径不存在、lockfile 解析失败）不中断界面，只把该生态最近尝试状态更新为 `failed`、写入 `last_error` 并返回 `Error` 文案，同时保留该生态上次成功结果；该生态本地 OSV 数据文件缺失或不可读时扫描仍成功，`VulnCount=0`，`Warning` 提示该生态漏洞库未准备，可到「漏洞库」页一键更新或运行 `index update`；时间统一为 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`；影响面报告的 `Summary` 只统计当前筛选结果（`Projects` 为有命中的项目数，`Components` 为有命中的去重组件数，`Vulnerabilities` 为按 OSV ID 去重的漏洞数）。

---

# 5. 系统实现

## 5.1 核心界面展示

### （1）系统主界面 / 项目列表

系统启动 MyGO 原生 UI。页头将标题、说明与常驻服务状态并排成两行（状态行显示「自动监视中：每 60 秒 检查项目锁文件与漏洞库，每 6 小时 自动更新已就绪的漏洞库 · 上次检查 HH:MM:SS」，正在重扫或更新时也会在这里提示）；右侧是一个主题图标按钮，默认显示器（跟随系统），点击按 跟随系统 → 浅色（太阳）→ 深色（月亮）→ 跟随系统 轮换；其下是三个页签：「项目」「影响面报告」「漏洞库」，不提供快照历史视图。项目列表页标题与说明同一行，右侧「添加项目」按钮展开/收起紧凑表单（默认收起）：「本地路径」旁可点「选择文件夹…」或直接输入/粘贴路径，路径变化后自动发现目录内全部生态，只读显示「将接入：npm（package-lock.json）、pypi（requirements.txt）」，不再提供生态下拉，零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加；项目名称可留空（默认取目录名）。没有任何可用漏洞库数据时，页面会显示「本地 OSV 漏洞库尚未准备」提示，说明添加项目后会自动下载该项目所用生态的漏洞库，并提供可选的「下载全部 16 个生态（约 320 MB）」按钮（点击切到漏洞库页并开始全量更新）。下方是一张项目列表卡片，顶部内嵌批量操作栏：每张项目卡片第一行从左到右是方形选择框、项目名称、全部已发现生态的徽标、单行等宽路径（中间省略、悬停看完整路径）与「扫描」「删除（二次确认）」操作；第二行内联展示最近扫描、状态、组件数与漏洞命中数，最近一次扫描失败时额外显示最近成功时间与失败原因，组件数与漏洞数仍来自上一次成功结果。批量栏提供「全选 / 取消全选」、已选计数、「批量扫描」与「批量删除」（点击后出现红色确认条）；批量扫描在单个 goroutine 中按项目顺序逐个执行，卡片依次显示扫描中与结果，批量删除会一并移除所选项目的当前扫描结果与漏洞命中。图中一屏完整显示四条真实数据：Files2Picture（npm）解析出 143 个组件、命中 25 个漏洞，状态为成功；OptioBackend（pip）因 requirements.txt 未锁定精确版本而失败，卡片显示失败原因与「暂无成功结果」；dshana（npm，640 个组件、0 个漏洞命中）；toys（npm，124 个组件、3 个漏洞命中，由常驻服务在添加后自动扫描）。

![系统主界面](./assets/01-home.png)

### （2）核心操作界面：影响面报告

切换到影响面报告页，默认汇总各项目当前有效命中（即最近一次成功扫描的命中；最近一次尝试失败的项目仍保留上次成功结果，不会把报告清空或回退）。标题与说明同一行；顶部是一条汇总栏（单张卡片内四组指标并排），给出受影响项目、受影响组件、漏洞数与严重级别分布，图中汇总为 2 个受影响项目、13 个受影响组件、26 个漏洞（按严重级别：严重 1、高危 14、中危 9、低危 2；命中记录 28 条，同一漏洞可跨项目或组件重复命中，汇总按 OSV ID 去重），严重级别用文字颜色区分。汇总栏下方是一行无卡片边框的筛选工具条：项目、严重级别两个下拉与一个统一搜索框（不区分大小写、按子串匹配漏洞 ID、组件名、版本、生态、摘要与项目名）加右端「重置筛选」按钮等高，搜索输入 300ms 防抖。结果放在一张列表卡中，行与行用细分隔线区分（不再每条漏洞一张卡片），用 `ui.List` 虚拟化，按严重级别排序；每条第一行显示严重级别、OSV ID、摘要、修复版本（没有则显示暂无修复版本）与「详情」按钮，第二行在同一行内列出受影响的项目、组件、版本与详情链接（链接中间省略、悬停显示完整地址）。汇总数字随筛选条件变化，页面在数字下方标注各自口径。

![影响面报告](./assets/02-demo.png)

### （3）漏洞详情展开

点击任意一条漏洞的「详情」按钮，会在原位置展开该漏洞在全部项目当前有效结果中的受影响项与修复版本，再次点击可收起。例如图中展开的是第一条 `vite` 漏洞：toys 中 `vite` 8.3.6 命中 GHSA-p4f5-76q4-ffq7，页面给出修复版本 8.3.7、严重级别（严重）与详情链接，可直接作为升级依据。

![漏洞详情展开](./assets/03-report.png)

### （4）漏洞库

第三个页签「漏洞库」的标题、说明与「一键更新」「刷新状态」按钮在同一行；下方一张紧凑列表卡中每个生态一行，列出生态、OSV 名称、状态（就绪为绿色、未准备为灰色）、记录数、文件大小与左对齐的「更新」按钮，16 行在一屏内全部可见。说明文字写明「添加项目时自动下载对应生态，首次全量下载全部 16 个约 320 MB，之后默认增量更新，不提供勾选启用」。每个生态只有一个本地 SQLite 文件（`data/osv/<id>.sqlite`），不再向用户暴露快照与索引两层。任务在后台 goroutine 执行，界面显示进度文本，按钮禁用防重入，完成后自动刷新状态，失败时直接显示错误信息。图中数据目录的 16 个生态均已就绪（npm 234,844 条记录 / 69.6 MB、PyPI 27,441 条 / 34.2 MB、Packagist 7,659 条 / 17.0 MB、Maven 7,427 条 / 16.1 MB、NuGet 2,089 条 / 13.2 MB，其余生态更小，16 个文件合计约 162.3 MB）；官方 npm 单生态 all.zip 约 226 MB，其余生态小得多，因此不提供勾选启用开关，首次按项目使用的生态自动下载，也可手动一键下载全部。

![漏洞库页](./assets/05-library.png)

### （5）主题切换

页头右侧只有一个主题图标按钮，显示当前模式：显示器（跟随系统，默认）、太阳（浅色主题）、月亮（深色主题）；点击按 跟随系统 → 浅色 → 深色 → 跟随系统 轮换，悬停 tooltip 显示当前模式。浅色用「暖纸」（暖纸底、墨色字、印章青蓝强调），深色用「青夜」（深灰蓝底、浅色字、强调蓝）；跟随系统时由 `mygo.Theme.IsDark` 判断系统外观并通过 `OnUpdated` 响应变化，显式选择则固定为对应主题，每次切换都调用 `mygo.Theme.SetSource` 让窗框外观同步。圆角同为 Hana 全局 `--radius-md` 8px，颜色与边线随主题一起变化；主题只改原生 UI 的 token，不影响业务数据与常驻状态行。前四张图为浅色主题（暖纸）；下图为切到深色主题（青夜，月亮图标）后的主界面。

![青夜主题](./assets/06-midnight.png)

## 5.2 核心功能代码说明

核心闭环由 `internal/service/service.go` 的 `ScanProject` 串起来：它遍历项目下的 `project_ecosystems`，逐个调用 `ScanProjectEcosystem` 并聚合组件数、命中数与警告。以下摘录 `ScanProjectEcosystem` 的主要步骤（开头查项目与生态、结尾构造警告略）：

```go
	sourceHash, osvStamp := Fingerprint(*project, ecosystemID)
	components, parseErr := sbom.ParseComponents(project.Path, ecosystemID)
	if parseErr != nil {
		message := parseErr.Error()
		if err := st.SaveScanFailure(project.ID, ecosystemID, message, sourceHash, osvStamp); err != nil {
			return ScanResult{}, err
		}
		return ScanResult{Status: store.StatusFailed, Error: &message}, nil
	}

	var warning *string
	hits := []osv.Hit{}
	if osv.DataAvailable(ecosystemID) {
		hits, err = osv.MatchComponents(components)
		if err != nil {
			return ScanResult{}, err
		}
	} else {
		text := MissingOSVWarning
		warning = &text
	}

	hitInputs := make([]store.HitInput, 0, len(hits))
	for _, hit := range hits {
		summary := hit.Summary
		severity := hit.Severity
		hitInputs = append(hitInputs, store.HitInput{
			ComponentName:    hit.ComponentName,
			ComponentVersion: hit.ComponentVersion,
			Ecosystem:        hit.Ecosystem,
			OsvID:            hit.OsvID,
			Summary:          &summary,
			Severity:         &severity,
			FixedVersion:     hit.FixedVersion,
			OsvURL:           hit.OsvURL,
		})
	}
	if err := st.SaveScanSuccess(project.ID, ecosystemID, len(components), sourceHash, osvStamp, hitInputs); err != nil {
		return ScanResult{}, err
	}
```

**实现说明**：`ScanProject` 的输入是项目 id，开头调用 `st.GetProject` 取项目，不存在时返回「项目不存在」，再调用 `st.ListProjectEcosystems` 取出项目下全部生态逐个扫描并聚合（单个生态失败只记入聚合错误的 `Error`，不阻止其他生态）。`ScanProjectEcosystem` 先调用 `Fingerprint(*project, ecosystemID)` 得到该生态指纹：按该生态 `Lockfiles()` 匹配到的锁文件内容做 sha256（相对路径排序，逐个写 路径 + NUL + 内容 + NUL），再取 `osv.DataStamp(ecosystemID)`（`MAX(records.modified)|COUNT(*)`）；随后调用 `sbom.ParseComponents(project.Path, ecosystemID)`，由 `ecosystem.Get(ecosystemID)` 取出该生态组件，调用其 `Parse` 解析该生态入口文件生成组件列表（npm 支持 `package-lock.json` 与 `pnpm-lock.yaml`，pip 支持 `requirements.txt`、`uv.lock` 与 `pyproject.toml` 中的精确固定版本，其余生态的入口文件见 4.2 与 README）。解析失败时不抛 500 或中断界面，而是调用 `st.SaveScanFailure(project.ID, ecosystemID, ...)` 只更新该生态的最近尝试状态、错误与指纹并返回可读的 `Error`（例如 OptioBackend 的「requirements.txt 中没有 name==version 精确固定的依赖」），该生态上次成功结果与命中保持不变，项目内其他生态仍继续扫描。解析成功后检查该生态的本地 OSV 数据是否可用：可用时调用 `osv.MatchComponents` 查询该生态单文件 SQLite 的 `vulns` 表，按包名与由该生态组件提供的比较器（semver / PEP 440 / ComparableVersion 等）匹配版本范围，得到命中列表与最小修复版本；不可用时命中为空，并在 `warning` 中写入 `MissingOSVWarning`。随后把每条命中转换为 `store.HitInput`，通过 `st.SaveScanSuccess(project.ID, ecosystemID, ...)` 在同一事务里更新该生态最近成功状态、组件数、指纹，并删除该生态旧命中后插入本次命中，任一步失败整体回滚，最后返回状态、组件数、命中数与警告。不再把组件清单序列化进数据库。影响面报告直接读取 `HitsForProjects` 返回的当前有效命中；自动化按项目下的生态逐条比较指纹，避免失败生态被反复重扫。整个流程只读本地文件与 SQLite，不访问外网；原生 UI 在后台 goroutine 调用它，完成后回到主线程更新界面，单项目扫描切页或关窗时丢弃回调。

漏洞数据的下载与同步在 `internal/osv/fetch.go`、`index.go`、`update.go`：每个生态只有一个 `format_version=3` 的 SQLite 文件，包含 `meta(key,value)`、`records(id, modified)`、`vulns(pkg, osv_id, entry)` 与索引 `idx_vulns_osv_id`，不保存原始 JSON。首次或 `--force` 时，`UpdateEcosystem` 先拉完整 `modified_id.csv` 作为回退时间表，再下载 `all.zip` 到临时文件逐个校验并解析，在同一个事务里写入所有 `records`、non-withdrawn 的 `vulns` 行与 `meta`，随后 `VACUUM` 并原子替换；`records.modified` 优先取 `all.zip` JSON 的 `modified` 字段，缺失时才回退 CSV 时间，避免用清单时间覆盖旧记录的真实修改时间。全量响应不是条件请求，因此不写入 `csv_etag` / `csv_last_modified`，旧校验值随旧文件一起替换；withdrawn 记录仍写 `records` 但不生成 `vulns`。之后每次请求 `modified_id.csv` 都带已有的 `If-None-Match` / `If-Modified-Since`（校验值存在 `meta` 的 `csv_etag` / `csv_last_modified`），内容未变时服务器返回 304，直接跳过正文与后续流程，类似 RSS 阅读器的刷新；200 时把 CSV 行插入临时表 `incoming(id, modified)`：轻量增量流式读取，遇到时间严格小于 `SELECT MAX(modified) FROM records` 就停止并关闭响应，成功后保存新校验值（全量后的第一次增量从无条件请求开始并建立校验值）；完整 diff（距 `full_diff_at` 满 7 天或 `--full-diff`）读完整 CSV。两条路径之后共用同一段差异逻辑：`incoming LEFT JOIN records` 得到新增/改动 ID、拉取单条 JSON 并在事务内 upsert `records` 与重建 `vulns` 行；完整 diff 额外删除远端已无的 `records` 及对应 `vulns` 行。`internal/ecosystem` 的注册表让这些流程按 id 遍历生态，不写死 npm / PyPI。

**MAL 恶意包归类**：OpenSSF Malicious Packages 的记录以 `MAL-*` 为 ID 混在各生态 OSV feed 中（`affected.package.ecosystem` 仍是 npm/PyPI 等），不需要独立数据源。`osv.MatchComponents` 在命中后调用 `osv.IsMaliciousID` 判断 `MAL-` 前缀，把 `Hit.Severity` 统一置为 `malicious`（不冒充 CVSS）；`report.collect` 再对旧库中可能存成 `unknown` 的 `MAL-*` 命中做一次归一化，因此无需重建漏洞库或重扫。报告排序把 `malicious` 放在所有严重级别之前，`BySeverity` 单独统计；原生 UI 用红色「恶意」徽标、详情标题显示「恶意包详情」，修复版本为空时提示「无修复版本（建议移除）」，筛选下拉提供「恶意 (malicious)」。实测本地 npm 库 234,858 条 `vulns` 行中 226,061 条为 MAL（PyPI 12,258/27,897、RubyGems 4,380/5,603、crates.io 33/3,804、Go 26/13,092、Packagist 1/8,304）；演示的 4 个项目无 MAL 命中。

**常驻自动化服务**：`internal/automation/service.go` 用单个 goroutine 跑完整个生命周期（`Start(ctx)` 先按需补下载缺失生态并对账，之后按 `poll_seconds`（默认 60 秒）ticker 循环，ctx 取消即退出；添加项目时通过 `Trigger()` 唤醒循环）。每轮 `tick` 先看是否到了自动更新周期（距上次更新轮次 ≥ `auto_update_hours`，默认 6 小时）：遍历 `ecosystem.IDs()`，只对 `osv.DataAvailable(id)` 的生态调用 `UpdateEcosystem`，错误记入 `Status.LastError` 与日志但不中断；随后 `discoverEcosystems` 对每个项目调用 `service.SyncProjectEcosystems` 重新探测目录并追加新出现的生态；接着 `ensureUsedEcosystems` 遍历项目实际使用的全部生态（`ProjectSummary.Ecosystems`），只为缺失的生态下载 `all.zip`（同一生态失败后至少隔 1 小时重试），下载后由 `reconcile` 自动扫描；随后 `reconcile` 遍历 `st.ListProjects()`，对每个项目调用 `st.ListProjectEcosystems` 逐生态处理：每轮对每个生态只调用一次 `osv.DataStamp` 并在本轮内缓存，锁文件哈希由 `service.LockfileHash(project, ecosystemID)` 计算（两者合成与 `service.Fingerprint(project, ecosystemID)` 相同的指纹），再与该生态的 `st.ProjectScanFingerprint(projectID, ecosystemID)` 比较，不同才调用 `ScanProjectEcosystem`（成功只替换该生态当前结果，失败只更新该生态尝试状态并保留其上次成功结果），扫描结束后通过 `Notify` 钩子让原生 UI 用 `c.Post` 回到主线程刷新各页面的数据。页头状态行由 UI 侧每 2 秒读一次 `Status()` 刷新，显示上次检查时间、正在重扫的项目或正在更新的漏洞库、最近一次自动重扫与最近错误。手动「扫描」不经过指纹比较，始终调用 `ScanProject` 重新扫描项目全部生态；手动与自动的漏洞库更新都经过 `App.UpdateIndex` 的互斥锁，不会同时写同一个 SQLite 文件。进程接线在 `cmd/sbom-impact/main.go`：GUI 启动先获取单实例锁，重复启动时唤起已有主窗口后退出；首次启动先 `paths.OpenLog` 把日志写到 `data/logs/app.log`（1 MiB 轮转），再用 `config.Load` 读 `data/config.json` 与环境变量覆盖（`poll_seconds` / `auto_update` / `auto_update_hours`），按配置启动服务；`WhenReady` 里先 `setupTray` 再建窗口，窗口 `OnClose` 在托盘可用时 `PreventDefault` 并 `Hide`，托盘菜单「打开主窗口」调 `Show`，「退出」调 `mygo.App.Quit()`（此时 `CloseEvent.Quitting` 为真，放行关闭）。实测：升级后首次启动，缺少指纹的旧项目按生态各补扫一次，之后一轮轮询不再重复扫描；重复启动第二个 exe 在约 0.3 秒内退出，进程仍只有一个；用 `WM_CLOSE` 关窗后进程仍在、窗口隐藏（句柄归零）。另：在界面上新添加 toys 项目后，下一轮轮询自动完成首次扫描（当时默认 10 秒间隔，实测添加后 3 秒内完成；124 组件、3 命中，含 vite 严重漏洞）。

**应用图标与 Windows 资源**：图标资源已入库，`cmd/sbom-impact/assets/icon/` 包含 `icon-256.png`、`tray-32.png`、`icon.ico` 与 `app.rc`；`rsrc_windows_amd64.syso` 不纳入版本库；Windows 构建时 `tools/build` 把 `cmd/sbom-impact` 主包暂存到 `obj/build-stage`，在那里由 `windres` 把 `app.rc`（`1 ICON` 与 `VERSIONINFO` 1.0.0）编译生成资源，再编译 exe，构建结束后清理暂存目录，源码树不落构建产物。`cmd/sbom-impact/icon.go` 用 `//go:embed` 嵌入 `icon-256.png` 与 `tray-32.png`，加载时用 `png.DecodeConfig` 校验边长（256 / 32）；`cmd/sbom-impact/main.go` 建窗后调用 `w.SetIcon(appIconPNG())` 设置标题栏与任务栏图标，`tray.go` 用 `trayIconPNG()` 作为通知区图标，exe 文件图标与 `FileVersion` / `ProductVersion` 则由 .syso 提供。

---

# 6. 部署或运行说明

## 6.1 运行环境要求

- **操作系统**：Windows（实测 Windows 11 + PowerShell 7）；构建入口为 Go 自带的 `go generate ./...`，按当前 GOOS 执行 `cmd/sbom-impact/generate_windows.go`（`-H=windowsgui`，输出 `bin/sbom-impact.exe`）或 `generate_other.go`（输出 `bin/sbom-impact`）里的 `//go:generate` 指令，不依赖平台专用脚本或 Node；交叉编译可用 `GOOS=linux go generate ./...`（已验 linux / darwin 编译通过，运行时仍只在 Windows 上实机验证）；exe 图标与版本信息资源在构建期由 `tools/build` 在 `obj/build-stage` 调用 `windres` 从 `cmd/sbom-impact/assets/icon/app.rc` 生成 `rsrc_windows_amd64.syso`（不落源码树），Windows 构建需要 `windres` 在 PATH 中
- **运行环境**：预构建的单个 `sbom-impact.exe`（Windows GUI 子系统，`-ldflags "-H=windowsgui"`）直接运行，不带控制台窗口，不需要安装 Go 或其他运行时；拷到任意可写目录即可，`data/` 自动落在 exe 旁边；同一个可执行文件带 `index` 子命令时照常写继承的 stdout 并返回退出码（PowerShell 对 GUI 子系统程序默认不等待，命令末尾接 `| Out-String` 即可等待并拿到输出与退出码）；从源码构建（`go generate ./...`，执行 `cmd/sbom-impact/generate_windows.go` / `generate_other.go` 里的 `//go:generate`，见 6.2）需要 Go 1.27 及以上（实测 1.27.5）
- **数据库**：SQLite 由纯 Go 驱动 `modernc.org/sqlite` 编译进 exe，无需单独安装；数据根 = `SBOM_IMPACT_ROOT` > exe 所在目录 > 当前工作目录（不嗅探开发标记，开发时 exe 建在 `bin/`），业务库 `data/sbom_impact.db`、日志 `data/logs/app.log`（1 MiB 轮转）与可选配置 `data/config.json` 都在数据根下，不纳入版本管理
- **漏洞数据**：不随分发包携带；运行期从 OSV 官方数据源按生态更新（手动 `index update` / 漏洞库页，或常驻服务每 `auto_update_hours`（默认 6 小时）对已就绪生态的自动增量更新，`auto_update: false` 或 `SBOM_IMPACT_AUTO_UPDATE=off` 可关闭定时更新），每个生态一个本地 SQLite 文件 `data/osv/<id>.sqlite`（只存同步状态与匹配用漏洞行，不留原始 JSON），扫描时不联网
- **图形环境**：界面由 MyGO 原生绘制，不依赖浏览器、WebView 或系统 WebView2 Runtime；系统托盘可用时关窗隐藏到托盘继续运行常驻服务，托盘左键或菜单打开主窗口、菜单退出；托盘不可用时关窗即退出；窗口/任务栏、托盘与 exe 使用统一自定义图标（深墨圆角方块 + 暖纸立方体包 + 橙色闪电），exe 属性带版本信息 1.0.0

## 6.2 安装与启动步骤

以下命令与仓库 README 和 AGENTS.md 保持一致，在仓库根目录执行：

```powershell
# 1. 克隆仓库并进入项目目录
git clone https://github.com/ProjectNyaser/sbom-impact.git
cd sbom-impact

# 2. 可选：从源码构建（go generate 按 GOOS 执行 //go:generate：Windows 输出 bin/sbom-impact.exe，其他平台输出 bin/sbom-impact）
#    只需要 Go 1.27+；直接使用预构建 exe 可跳过此步
go generate ./...

# 3. 准备本地 OSV 数据（默认目录 data/osv，相对数据根；仓库内为 bin/data/osv，每生态一个 SQLite 文件）
#    首次更新下载该生态 all.zip 并写入单文件（全部 16 个生态体积取决于网络）
#    注意：PowerShell 下命令末尾接 | Out-String，才会等窗口版 exe 结束并捕获输出
bin\sbom-impact.exe index update --ecosystem all | Out-String

#    或只准备某个生态
bin\sbom-impact.exe index update --ecosystem maven,go,crates.io

#    之后日常更新默认轻量增量（流式读 modified_id.csv 到 MAX(records.modified) 停）；
#    距上次全量对比满 7 天自动走完整 CSV diff；--force / --full 强制全量重建
bin\sbom-impact.exe index update --ecosystem all

#    查看各生态状态、记录数、条目数与文件大小
bin\sbom-impact.exe index list

# 4. 运行（原生 UI，不监听端口）
bin\sbom-impact.exe
```

补充说明：

- 单一可执行文件：`sbom-impact.exe` 按 Windows GUI 子系统构建，窗口模式无控制台；`index` 子命令照常写继承的 stdout 并返回退出码，PowerShell 下在命令末尾接 `| Out-String`（或 `| Out-Host`）即可等待并捕获输出。
- 单实例：GUI 启动时获取 Windows 命名互斥体 `Local\sbom-impact-single-instance`；已有实例时第二个进程唤起已有主窗口（最小化或藏在托盘也会恢复）后退出；`index` 子命令在锁之前处理。
- 常驻自动化随程序启动：按 `data/config.json` / 环境变量（默认每 60 秒轮询、每 6 小时自动增量更新，`auto_update` 可关）；关窗隐藏到托盘继续运行，托盘菜单「退出」才结束；托盘不可用时关窗即退出；日志写 `data/logs/app.log`。
- 配置：可选 `data/config.json`，例如 `{"poll_seconds": 60, "auto_update": true, "auto_update_hours": 6}`；环境变量 `SBOM_IMPACT_AUTO_UPDATE`、`SBOM_IMPACT_POLL_SECONDS`、`SBOM_IMPACT_AUTO_UPDATE_HOURS` 可覆盖。
- 桌面端测试：`go test ./...`；静态检查：`go vet ./...`。
- 图形界面也提供同一套能力：第三个页签「漏洞库」列出 16 个生态的状态（就绪 / 未准备）、记录数、文件大小与「更新」，可单生态或使用「一键更新」，任务在后台 goroutine 运行并显示进度，完成后自动刷新。
- 数据库路径可用环境变量 `DATABASE_URL=sqlite:///...` 覆盖；OSV 数据目录可用 `OSV_DATA_DIR` 或 `--data-dir` 指定；数据根可用 `SBOM_IMPACT_ROOT` 显式指定（默认 exe 所在目录）。
- 如果某个生态的 OSV 数据文件缺失或不可读，扫描仍会成功并更新当前结果（命中为空），但返回 `warning` 提示该生态漏洞库未准备，界面以提示条展示并提供前往漏洞库的入口。

## 6.3 访问方式与演示账号

- **访问方式**：无需浏览器与端口地址，双击 `bin\sbom-impact.exe` 打开 MyGO 窗口即用；数据落在 exe 旁边的 `data/`；程序运行期间常驻服务自动对账并在锁文件或漏洞库变化时重扫，页头状态行显示上次检查时间；关窗隐藏到系统托盘继续运行，托盘菜单「打开主窗口」恢复窗口、「退出」才结束进程。
- **演示账号**：MVP 无需登录，打开窗口即用；首次使用（空库）时项目页会说明添加项目后会自动下载对应生态的漏洞库，也保留「下载全部 16 个生态（约 320 MB）」按钮；到项目列表页点「选择文件夹…」或输入本地项目路径（只读预览目录内全部生态，按项目一次接入；混合栈共享一个项目、卡片并排显示多个生态徽标），添加后常驻服务只下载该项目所用生态的库并自动扫描，也可点「扫描」立即重新扫描并查看影响面报告。

---

# 7. 总结

## 7.1 MVP 完成情况

截至实训结束，MVP 的三项核心功能全部落地并跑通「接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议」闭环：

- **F1 项目接入与 SBOM 生成**：支持添加本地项目目录，可通过「选择文件夹…」或手输路径选择目录，原生 UI 在路径变化时调用 `ecosystem.DetectCandidates` 收集全部生态：只检查各生态解析器实际支持的入口文件，跨生态按固定顺序收集全部候选（顺序即生态列表顺序），同一生态按 `Lockfiles()` 顺序取第一个命中（pypi 为 requirements.txt → uv.lock → pyproject.toml），`package.json`、`yarn.lock`、`Pipfile` 等解析器不支持的文件不作为证据；表单只读显示「将接入：<id>（<evidence>）、…」，零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加；`service.CreateProject` 把全部候选生态一次性写入同一个项目（`projects` + 多条 `project_ecosystems`），按 `projects.path` 唯一约束去重，混合栈目录共享一个项目记录；表单不再提供生态下拉。新增 `internal/ecosystem` 注册表与 16 个内置生态组件：npm、PyPI、Maven、Go、crates.io、RubyGems、Packagist、NuGet、Hex、Pub、SwiftURL、GitHub Actions、CRAN、Hackage、opam、Julia；各组件负责解析 lockfile 或清单（如 `pom.xml`、`go.mod`、`Cargo.lock`、`Gemfile.lock`、`composer.lock`、`packages.lock.json` / `packages.config`、`mix.lock`、`pubspec.lock`、`Package.resolved`、workflow 的 `uses:`、`renv.lock`、`cabal.project.freeze`、opam 锁定文件、`Manifest.toml`，npm 与 pip 兼容原有格式），生成 CycloneDX components 并匹配漏洞；每个生态独立保存最近尝试/成功状态与指纹，成功扫描只替换该生态当前结果与命中，解析失败只更新该生态尝试状态/错误并保留其上次成功结果。添加后每轮常驻对账与手动扫描前会重新探测目录，新出现的受支持生态自动追加并扫描；依赖文件消失时不自动删行，按失败语义记录错误并保留上次成功结果。
- **F2 漏洞匹配与影响面分析**：按生态从 OSV 官方数据源更新（`index update`），每个生态写入一个 `format_version=3` 的 SQLite 单文件（`meta + records + vulns`，不存原始 JSON），首次或 `--force` 下载 `all.zip` 并在同一事务写入全部 `records`、non-withdrawn 的 `vulns` 行与 `meta`（随后 `VACUUM`；`records.modified` 优先取 JSON 的 `modified`，全量不保存 CSV 校验值）；之后请求 `modified_id.csv` 带 `ETag` / `Last-Modified` 条件头（全量后的第一次增量先无条件建立校验值），内容未变时 304 直接跳过，变更时插入临时表 `incoming`，与 `records` 集合同构对比，水位线取 `MAX(records.modified)`，轻量增量流式早停，满 7 天或 `--full-diff` 做完整 diff 并清理远端删除条目；withdrawn 记录保留在 `records` 但不生成 `vulns` 行。匹配按注册表 `OSVName` 与 `MatchOSV` 查询 `vulns`（Packagist 接受带源前缀），按包名与该生态版本比较器（semver、PEP 440、Maven ComparableVersion、RubyGems、NuGet 等）匹配版本范围，给出最小修复版本并按受影响项保留各自的修复版本；严重级别优先取 OSV 的 database_specific，其次由 CVSS 向量计算；同一漏洞按项目、组件、漏洞三级聚合；影响面报告读取每个项目当前有效命中（最近一次成功扫描的 hits），最近一次尝试失败不会清空已有报告。
- **F3 影响面报告与升级建议**：桌面界面为 MyGO 原生 UI，三个一级页签（项目、影响面报告、漏洞库），报告支持按项目、严重级别筛选与统一搜索（不区分大小写匹配漏洞 ID、组件名、版本、生态、摘要、项目名，输入 300ms 防抖），漏洞详情原位展开，添加表单默认收起可由页头右侧按钮展开/收起；项目、漏洞两类列表虚拟化，单项目扫描在后台 goroutine 异步执行并在切页/关窗时丢弃回调，批量扫描切页后继续并保留进度；漏洞库页展示 16 个生态的就绪/未准备状态、记录数与文件大小，支持单行更新、一键更新与刷新状态，任务中禁用按钮并显示进度与错误；新增进程内常驻自动化服务：启动对账后每 60 秒先重新探测目录并追加新生态，再逐生态比对锁文件指纹与 OSV 戳（同生态 OSV 戳每轮只查一次），变化才自动重扫，每 6 小时对已就绪生态自动增量更新，手动与自动更新共用互斥锁，页头状态行实时显示监视状态与上次检查时间；新增「暖纸 / 青夜」两套主题与单图标轮换（跟随系统 / 浅色 / 深色，默认跟随系统）；项目列表支持多选与批量扫描、批量删除（二次确认），批量扫描切到其他页签后仍在后台继续并保留进度；按需首次下载（只为项目使用的缺失生态下载对应 `all.zip`，添加项目后立即触发，也可手动下载全部 16 个约 320 MB）、系统托盘（关窗隐藏继续常驻，菜单打开主窗口/退出）、日志落盘（`data/logs/app.log`）与配置（`data/config.json` + 环境变量）；统一自定义图标（窗口/任务栏/托盘/exe）与 exe 版本信息 1.0.0；SQLite 持久化，重新打开应用数据仍在。
- **真实数据验证**：不存 raw 的 v3 单文件实测（2026-12-23 数据快照）npm（234,833 条记录，234,846 条目，69.5 MB / 72,900,608 字节，全量 26.8 秒）、PyPI（27,437 条记录，27,893 条目，34.1 MB / 35,753,984 字节，全量 6.6 秒；随后无变动轻量增量 0.6 秒），相比 v2（553.8 MB / 135.1 MB）显著缩小；另实测 Maven（7,391 条记录，15.8 MB，6.3 秒）、Go（10,291 条记录，13,089 条目，5.2 MB，4.5 秒）、crates.io（3,363 条记录，3,801 条目，1.3 MB，2.9 秒）；对 Files2Picture（npm，143 个组件）扫描命中 25 条漏洞（高危 14、中危 9、低危 2）；对 OptioBackend（pip）扫描时因 requirements.txt 未锁定精确版本返回失败与明确提示；多生态项目实测：optio-server（Maven，4 组件 0 命中）、bookshop（Maven，6 组件 1 命中）、RoboCopyGUI（crates.io，434 组件 16 命中）、ntqq-signsrv（crates.io，81 组件 4 命中）、sbom-impact（Go，26 组件 3 命中）；toys（npm，124 组件 3 命中，含 vite 严重漏洞，由常驻服务在添加后自动扫描）。
- **质量保障**：Go 侧 166 个测试函数覆盖 16 个生态的解析/归一化/版本边界、目录探测与固定顺序/混合栈多候选/空目录/缺失路径、CVSS 分级、v3 单文件全量写入、集合同构增量与完整 diff、ETag 条件请求 304 跳过与校验值更新、全量 JSON modified 优先且不写校验值、下载客户端超时、withdrawn 存储与过滤、v2 旧文件未准备与全量重建、项目 + 多生态状态读写（同一项目多生态添加、单个生态成功扫描只替换该生态命中、事务回滚、失败保留该生态上次成功结果、首次失败无命中、项目删除级联清理全部生态与命中）、旧库迁移（snapshots 历史折叠为当前状态、缺指纹列的 legacy snapshots、旧 ecosystem CHECK、旧 path 单列 UNIQUE、旧 per-ecosystem 行按路径合并为项目 + 多生态并校验外键、重开幂等）、OSV 数据戳、锁文件指纹稳定性与变化、常驻自动化（每轮重新探测并追加新生态、新生态自动扫描、文件消失后标记失败并保留上次成功、按项目逐生态只在指纹变化时重扫、空指纹尝试只重扫一次、失败生态不重复重扫且不影响其他生态、改锁文件后重扫成功、自动更新只针对已就绪生态且可关闭、按需只为项目所用缺失生态下载且不拉未用生态、添加项目触发与失败冷却、更新/扫描出错不中断循环、Notify 只在状态变化时触发、整轮无新错误才清空 LastError、取消即停）、GUI 单实例互斥体（首个进程为主实例、第二实例退出、释放后可重新获取）、数据根（`SBOM_IMPACT_ROOT` > exe 目录 > cwd）、日志创建与 1 MiB 轮转、配置加载/校验/环境变量覆盖、托盘菜单与图标（含内嵌 PNG 尺寸/非空白/透明角及 `icon.ico`、`app.rc` 结构）、MAL 恶意包识别/排序/筛选与报告徽标、两套主题 token、单图标三态轮换与系统外观绑定、项目多选/全选、批量扫描顺序执行与批量删除确认、批量扫描切页后继续并保留进度、添加表单展开/收起、空库首次下载引导（切到漏洞库页并启动全量更新、忙碌时不重入）、原生 UI 交互（`ui.NewTester` 覆盖按项目添加全部生态→扫描→统一搜索与项目/严重级别筛选→展开详情→删除、扫描完成提示不重复统计数字、多生态徽标、失败状态与最近成功可见、无快照历史入口、选择文件夹的取消/错误/防重入与只读生态预览、零候选禁用、以及列表虚拟化、300ms 防抖、单项目扫描切页丢弃回调、漏洞库更新失败/切页后仍刷新状态与按钮恢复、页头常驻状态行；store/report 覆盖失败后保留该生态上次成功、重扫只替换该生态当前命中、混合栈项目多条生态聚合、同一漏洞的多个受影响项各自保留修复版本；检测覆盖 requirements 优先于 uv.lock、opam.lock 与不支持文件忽略、混合目录候选列表与重复路径拒绝）；另有可选的真实数据回归 `TestRealDataProjects`（对 Files2Picture 与 OptioBackend 做端到端扫描与报告汇总）；`go vet` 无告警；原生窗口实机走查通过（含升级旧库自动迁移、重复启动只保留单实例、常驻服务启动补扫缺指纹生态后不再重复扫描、向窗口发 `WM_CLOSE` 后进程仍在、窗口隐藏、日志落到 `data/logs/app.log`）。

同时也要诚实说明不足：系统为单机单用户，无账号与权限；常驻服务靠系统托盘保持后台运行（托盘创建失败时关窗即退出），不做开机自启与系统服务，也不做告警推送；托盘左键与菜单回调只按 MyGO API 实现并验证了关窗后进程存活，未做完整的人工点击验收；自动更新默认间隔 6 小时（可配置），间隔内仍需手动触发或等下一轮；本地不保留原始 OSV JSON、也不做额外压缩，将来 schema 变更或文件损坏需通过 `index update --force` 重新下载生成，旧 v2 文件也会被当作未准备并全量重建；Maven 仅解析直接依赖，`${prop}`、parent、dependencyManagement 为尽力解析，不处理外部 BOM import 与传递依赖；Go 不执行 `replace`，也不做完整 MVS 求解；各生态只接受其锁文件/清单中可确定的精确版本，PyPI 侧不做范围解析；报告汇总只统计当前筛选结果；界面自动化测试集中在原生 UI，Windows 以外的桌面平台未实机验证。

## 7.2 后续改进方向（向完整版毕业设计演进）

结合开发中实际踩到的坑，后续可以从以下方向扩展：

1. **OSV 数据规模与增量更新**：不存 raw 的 v3 单文件实测（2026-12-23）npm 234,833 条记录 / 69.5 MB、PyPI 27,437 条记录 / 34.1 MB，相比 v2 的 553.8 MB / 135.1 MB 显著下降；首次更新耗时 26.8 秒与 6.6 秒，之后无变动的轻量增量 0.6 秒。本地不留原始 JSON，schema 变更重建依赖 `index update --force` 重新下载；常驻服务已实现每 `auto_update_hours` 自动增量更新与变化自动重扫，且托盘可用时关窗后继续运行；后续可加开机自启/系统服务与有漏洞新增时的系统通知。
2. **依赖解析深度**：`requirements.txt` 未锁定版本时当前直接报错并提示先 `pip freeze` / `pip-compile`；Maven 未解析传递依赖与 BOM import，Go 未执行 `replace`，GitHub Actions 仅提取 workflow 的 `uses:` 引用。后续可接入本地解析器（如 uv / pip-tools、Maven 依赖树）在离线条件下生成完整锁定版本后再匹配。
3. **开发与交付流程**：开发中发现本地 Git 提交通道对尚未推送到远端的分支会报 Branch not found，因此本地 worktree 分支改用带签名的本地提交、合并时再 cherry-pick 回 main，保留了按天小步提交的历史。
4. **功能扩展**：账号体系与基础权限、开机自启与告警推送、报告导出（CSV / PDF）、运行时可达性分析、自动生成修复 PR、OSV 之外的非包管理生态与私有源、原生 UI 的任务队列与取消落库、跨平台打包（安装器 / 离线数据包）。
