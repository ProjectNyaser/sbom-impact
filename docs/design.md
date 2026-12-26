# 系统设计

> 项目：sbom-impact · 基于 SBOM 的多项目依赖漏洞影响面分析系统
> 版本：v0.4 · 2026-12-26

## 1. 整体架构

```mermaid
flowchart LR
    User[用户] --> Win[MyGO 窗口]
    Win --> NativeUI[原生 UI internal/nativeui]
    NativeUI --> Service[服务层 internal/service]
    Service --> SBOM[internal/sbom 解析与 SBOM 生成]
    Service --> OSV[internal/osv 匹配与严重级别]
    Service --> Report[internal/report 影响面聚合]
    Service --> Store[数据层 internal/store]
    Store --> DB[(SQLite data/sbom_impact.db)]
    OSV --> OSVData[(本地 OSV 数据 data/osv/<id>.sqlite)]
    Win -. 窗口开启期间 .-> Auto[常驻自动化 internal/automation]
    Auto --> Service
    Auto --> OSV
    Auto --> Store
```

- 桌面端：纯 Go + MyGO 单进程应用，无 cgo，不监听端口。MyGO 原生 UI 直接绘制三个一级页签（项目、影响面报告、漏洞库），无快照历史视图，无 WebView、无前端构建链。
- 常驻自动化：窗口运行期间同一进程内运行 `internal/automation`，启动先对账，之后每 `poll_seconds`（默认 60 秒）比对项目锁文件指纹与该生态 OSV 戳，变化才重扫；每 `auto_update_hours`（默认 6 小时）对已有本地数据库的生态做一次增量更新，更新后自动重扫受影响项目；运行状态显示在窗口页头。窗口关闭时若托盘可用则隐藏到托盘继续运行，托盘菜单可打开主窗口或退出；托盘不可用则关窗即退出。
- 运行环境约定：数据根 = `SBOM_IMPACT_ROOT` > exe 所在目录 > cwd（不嗅探开发标记；开发时 exe 建在 `bin/`）；配置 `data/config.json` + 环境变量；日志 `data/logs/app.log` 1 MiB 轮转；原生 UI 默认跟随系统（系统浅色用暖纸、深色用青夜），页头一个主题图标按钮按 跟随系统 → 浅色 → 深色 循环并同步窗口外观来源。
- 服务层与逻辑层：`internal/service` 提供项目添加与扫描，界面直接调用；`internal/ecosystem` 注册表提供生态解析、规范化、版本比较与 PURL。
- 数据层：SQLite 存项目、每个项目下每个生态的当前扫描状态与当前有效漏洞命中（`projects` 项目、`project_ecosystems` 逐生态状态/指纹、`vulnerability_hits` 当前命中，不保留快照历史）；每个生态一个本地 OSV SQLite 文件（`data/osv/<id>.sqlite`，只存同步状态 `records` 与匹配用 `vulns`，不存原始 JSON），由 `index update / list` 管理；`index update` 默认流式增量同步，满 7 天或 `--force` 走全量流程。
- 不依赖外部服务，扫描与查看报告全程离线。

## 2. 模块划分

### 2.1 界面页面

| 页面 | 实现 | 职责 |
| --- | --- | --- |
| 项目列表 | `internal/nativeui` 项目页 | 项目卡片（可显示多个生态徽标）、添加项目（选择文件夹或输入路径；只读预览将接入的全部生态，零候选禁用；按项目添加）、异步扫描、删除确认、显示最近扫描状态 |
| 影响面报告 | `internal/nativeui` 报告页 | 汇总数字、按项目/严重级别筛选、统一搜索（漏洞 ID/组件/版本/生态/摘要/项目名）、漏洞详情展开、升级建议 |
| 漏洞库 | `internal/nativeui` 漏洞库页 | 列出全部内置生态的 OSV 单文件状态（就绪 / 未准备）、记录数、文件大小，单行更新、一键更新与进度/错误提示 |

原生 UI 的项目与漏洞列表都用 `ui.List` 虚拟化，报告页统一搜索框 300ms 防抖，单项目扫描在后台 goroutine 执行并在切页/关窗时丢弃回调，批量扫描改用根 context 在切页后继续并保留进度；漏洞库页同步任务同样在 goroutine 执行并禁用重入。

### 2.2 桌面端分层

| 层 | 位置 | 职责 |
| --- | --- | --- |
| 窗口入口 | `cmd/sbom-impact/main.go`、`singleinstance_*.go` | 单实例锁（重复启动唤起已有窗口后退出）；打开原生 UI 窗口并设置窗口图标；`index` 子命令提供 update / list（在锁之前处理） |
| 界面层 | `internal/nativeui/` | MyGO 原生 UI 三页签、添加表单收起/展开、项目多选与批量扫描/删除、筛选防抖、异步扫描状态与回调保护、添加项目的文件夹选择（`pickDirFn` 可注入）与路径变化只读预览全部生态（`detectFn` 可注入）、项目卡片多生态徽标、漏洞库状态与后台同步、常驻状态行、空库首次下载引导、暖纸/青夜两套主题与单图标三态轮换 |
| 窗口与托盘 | `cmd/sbom-impact/`（`main.go`、`tray.go`、`icon.go`）、`cmd/sbom-impact/assets/icon/` | 启动时开日志、读配置、拉起自动化与托盘；关窗隐藏到托盘，托盘菜单打开主窗口/退出；托盘不可用时关窗即退出；窗口/托盘/exe 统一自定义图标（深墨圆角方块上的暖纸立方体包 + 橙色闪电），exe 资源带版本信息 1.0.0（构建期在 `obj/build-stage` 生成 `rsrc_windows_amd64.syso`，不落源码树） |
| 服务层 | `internal/service/` | 按项目添加（自动接入全部检测到的生态）；整项目逐生态扫描聚合，及单生态扫描 |
| 逻辑层 | `internal/ecosystem/`、`internal/sbom/`、`internal/osv/`、`internal/report/` | 生态注册表与解析/比较规则、lockfile 解析与 SBOM 生成、OSV 匹配、影响面聚合 |
| 数据层 | `internal/store/` | SQLite 表读写（modernc.org/sqlite，旧 ecosystem CHECK、旧 snapshots 历史、旧 hits.snapshot_id 与旧 per-ecosystem 项目行自动迁移为项目 + 多生态） |
| 配置与日志 | `internal/config/`、`internal/paths/` | `data/config.json` + 环境变量覆盖（`poll_seconds` / `auto_update` / `auto_update_hours`）；数据根（`SBOM_IMPACT_ROOT` > exe 目录 > cwd）；`data/logs/app.log` 落盘与 1 MiB 轮转 |
| 常驻自动化 | `internal/automation/` | 进程内单 goroutine 服务：启动对账、每 60 秒重新探测新生态并按指纹轮询、变化才重扫、每 6 小时对已就绪生态增量更新、状态供页头显示 |
| 漏洞库同步 | `internal/osvindex/`、`internal/osv/fetch.go`、`index.go`、`update.go` | 下载 all.zip、写单文件 `records + vulns + meta`、集合同构 CSV 增量/全量 diff、状态查询 |

应用是单进程桌面程序，界面直接调用内部包函数，不提供 HTTP 接口；早期 Python 实现、`--webview` 模式与 Vue 前端已移出仓库。

### 2.3 逻辑层模块

| 模块 | 文件 | 职责 |
| --- | --- | --- |
| ecosystem | `internal/ecosystem/` | 生态组件接口与注册表（`Register / Get / All`）；16 个生态解析器（npm、PyPI、Maven、Go、crates.io、RubyGems、Packagist、NuGet、Hex、Pub、SwiftURL、GitHub Actions、CRAN、Hackage、opam、Julia）；名称归一化、版本比较、PURL；目录探测 `DetectCandidates(root)` / `Detect(root)`（`detect.go`） |
| sbom | `internal/sbom/sbom.go` | 调用注册表生态组件的 `Parse` 并转换为 CycloneDX components |
| osv | `internal/osv/osv.go` | 读取该生态本地 OSV SQLite 文件 `vulns` 表，按生态与包名查询，按版本范围判断是否命中；withdrawn 记录无 `vulns` 行，不参与匹配 |
| osv schema | `internal/osv/index.go` | 单文件 schema（`meta` + `records` + `vulns`，`format_version=3`，不存原始 JSON）与 OSV 记录到索引行的转换 |
| osv fetch/update | `internal/osv/fetch.go`、`update.go` | 下载 all.zip（安全校验、不落盘解压）；`modified_id.csv` 带 `ETag` / `Last-Modified` 条件请求（304 直接跳过），变更时插入临时表 `incoming` 与 `records` 做集合同构对比；流式轻量增量、7 天全量 diff、`--force` 全量单事务写入 |
| severity | `internal/osv/severity.go` | 从 `database_specific.severity` 或 CVSS 向量得出严重级别 |
| report | `internal/report/report.go` | 按项目、组件、漏洞三级聚合，统计严重级别，给出升级建议 |

### 2.4 项目目录与生态自动识别

添加项目时「本地路径」旁提供「选择文件夹…」，调用 `mygo.Dialog.Open`（`Directory: true`）在 goroutine 中打开，结果通过 `c.Post` 回 UI 线程，弹窗期间按钮禁用；取消不改变表单，错误显示在表单错误区。选择文件夹与手输/粘贴路径变化都会触发 `ecosystem.DetectCandidates(root)`，表单只读显示「将接入：<id>（<evidence>）、…」；零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加；空路径清除候选与提示。添加时把全部候选生态一次性写入同一个项目（`projects` + 多条 `project_ecosystems`），同一目录的不同生态共享一个项目，项目卡片并排显示生态徽标；路径唯一，重复添加提示「该项目路径已存在」。不再提供手动生态下拉。

识别只检查各生态解析器真正支持的入口文件；`DetectCandidates` 按 `detect.go` 的 `detectOrder` 收集所有命中生态（顺序即候选顺序），每个生态只返回第一个命中文件：

npm → pypi → crates.io → rubygems → packagist → nuget → hex → pub → swifturl → cran → hackage → opam → julia → maven → go → github-actions。

同一生态内严格按该组件 `Lockfiles()` 的顺序检查：npm 为 `package-lock.json` → `pnpm-lock.yaml`；pypi 为 `requirements.txt` → `uv.lock` → `pyproject.toml`；nuget 为 `packages.lock.json` → `packages.config`；opam 为 `opam.locked` → `*.opam.locked` → `opam.lock`；github-actions 为 `.github/workflows/*.yml` → `.github/workflows/*.yaml`；其余生态各一个入口文件。`package.json`、`yarn.lock`、`Pipfile`、`Cargo.toml`、`Gemfile`、`*.csproj` 等解析器不支持的文件不再作为识别证据。按上述顺序逐条 glob，多个 glob 命中按文件名排序取第一个；evidence 返回相对项目根的斜杠路径。空目录、不存在的路径、文件路径均无候选。路径不变时不重复检测；路径变化重新检测并更新只读预览。`Detect` 保留为 `DetectCandidates` 首项包装。

持续发现：添加项目后，常驻服务每轮对账（`runCycle` 开头）与手动扫描 `ScanProject` 前都会调用 `service.SyncProjectEcosystems` 重新探测目录，把候选里尚未出现在 `project_ecosystems` 的生态追加进项目并纳入本轮扫描；已存在生态的状态与命中不因探测而改变。依赖文件消失时不会自动删行，现有生态的指纹变化触发一次失败扫描并保留其上次成功结果。

## 3. 核心数据库表结构与 ER 图

### 3.1 ER 图

```mermaid
erDiagram
    PROJECTS ||--o{ PROJECT_ECOSYSTEMS : has
    PROJECTS ||--o{ VULNERABILITY_HITS : has
    PROJECTS {
        int id PK
        string name
        string path UK
        datetime created_at
    }
    PROJECT_ECOSYSTEMS {
        int project_id PK,FK
        string ecosystem PK
        datetime last_attempt_at
        string last_status
        text last_error
        datetime last_success_at
        int component_count
        string source_hash
        string osv_stamp
    }
    VULNERABILITY_HITS {
        int id PK
        int project_id FK
        string component_name
        string component_version
        string ecosystem
        string osv_id
        string summary
        string severity
        string fixed_version
        string osv_url
    }
```

### 3.2 表结构

#### projects（项目）

| 字段名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| id | INTEGER | 是 | 主键，自增 |
| name | TEXT | 是 | 项目显示名，默认取目录名 |
| path | TEXT | 是 | 本地项目绝对路径，`UNIQUE`；同一路径只允许一个项目 |
| created_at | DATETIME | 是 | 添加时间，ISO 8601 UTC |

#### project_ecosystems（项目生态状态）

| 字段名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| project_id | INTEGER | 是 | 外键 → projects.id，项目删除时级联删除；与 ecosystem 组成主键 |
| ecosystem | TEXT | 是 | 生态注册表 id：`npm` / `pypi` / `maven` / `go` / `crates.io` / `rubygems` / `packagist` / `nuget` 等 |
| last_attempt_at | DATETIME | 是 | 该生态最近一次扫描尝试时间，ISO 8601 UTC；未扫描为空串 |
| last_status | TEXT | 是 | 该生态最近一次尝试状态：`''` / `success` / `failed` |
| last_error | TEXT | 否 | 该生态最近一次尝试的失败原因，成功时为 NULL |
| last_success_at | DATETIME | 是 | 该生态最近一次成功扫描时间；从未成功为空串 |
| component_count | INTEGER | 是 | 该生态最近一次成功扫描的组件数；从未成功为 0 |
| source_hash | TEXT | 是 | 该生态最近一次尝试时锁文件内容的 sha256（无锁文件为空串） |
| osv_stamp | TEXT | 是 | 该生态最近一次尝试时 OSV 数据戳 `MAX(records.modified)|COUNT(*)`（无数据为空串） |

#### vulnerability_hits（当前有效漏洞命中）

| 字段名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| id | INTEGER | 是 | 主键，自增 |
| project_id | INTEGER | 是 | 外键 → projects.id，项目删除时级联删除 |
| component_name | TEXT | 是 | 组件名 |
| component_version | TEXT | 是 | 组件精确版本（取自 lockfile） |
| ecosystem | TEXT | 是 | 生态注册表 id（归属项目下的某个生态，如 npm / pypi / maven / go / crates.io / ...） |
| osv_id | TEXT | 是 | OSV 漏洞 ID，如 `GHSA-...` |
| summary | TEXT | 否 | 漏洞摘要 |
| severity | TEXT | 否 | 严重级别，缺失为 `unknown` |
| fixed_version | TEXT | 否 | 修复版本，没有则为 NULL |
| osv_url | TEXT | 否 | 漏洞详情链接 |

设计取舍：项目是主实体，目录内所有受支持生态在添加时一次性接入；只保留每个生态的当前状态与当前有效命中，不保留快照历史。`project_ecosystems` 逐生态记录最近一次尝试（时间/状态/错误/指纹）与最近一次成功结果（时间/组件数），`vulnerability_hits` 按项目 + 生态保存命中；某生态成功扫描时单事务只替换该生态的 hits，失败时只更新该生态的尝试列并保留其上次成功 hits，其他生态不受影响。组件清单不落库，业务库共 3 张表。

### 3.3 OSV 单文件数据库（`data/osv/<id>.sqlite`）

该文件不属于业务库三张表，每个生态独立一份，`format_version=3`：

| 对象 | 结构 | 说明 |
| --- | --- | --- |
| `meta` | `key TEXT PRIMARY KEY, value TEXT` | `format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`full_diff_at`、`csv_etag`、`csv_last_modified`；水位线由 `MAX(records.modified)` 派生，不存入 meta |
| `records` | `id TEXT PRIMARY KEY, modified TEXT NOT NULL` | 只做同步状态；与 `modified_id.csv` 同构；withdrawn 记录也写入，但不生成 `vulns` 行；不存原始 JSON |
| `vulns` | `pkg, osv_id, entry`（主键 `pkg, osv_id`） | `entry` 为紧凑 JSON（`s/sev/u/r/v`）；仅 non-withdrawn 记录生成 |
| 索引 | `idx_vulns_osv_id ON vulns(osv_id)` | 增量/全量 diff 按 osv_id 删旧行插新行 |

同步策略：首次或 `--force` 下载完整 CSV 作为回退时间表，再下载 `all.zip`，解压解析后在同一个事务里写 `records + vulns + meta`，随后 `VACUUM` 并原子替换文件。`records.modified` 优先取 `all.zip` JSON 的 `modified`，缺失时才回退 CSV 时间；全量响应不是条件请求，因此不写 `csv_etag` / `csv_last_modified`，旧校验值随旧文件替换掉。之后每次请求 `modified_id.csv` 都带已有的 `If-None-Match` / `If-Modified-Since`，内容未变时服务器返回 304，直接跳过正文与后续流程；200 时将行插入临时表 `incoming`：轻量增量流式读到时间小于 `MAX(records.modified)` 即停并关闭响应，成功后保存新校验值；完整 diff（距 `full_diff_at` 满 7 天或 `--full-diff`）读完整 CSV。全量后的第一次增量从无条件请求开始，成功后建立校验值。两者之后走同一段逻辑：`incoming LEFT JOIN records` 得到新增/改动 ID、拉单条 JSON 并在事务内 upsert `records` 与重建 `vulns` 行；完整 diff 额外删除 `records` 有而 `incoming` 无的条目及对应 `vulns` 行。本地不保留原始 JSON，schema 变更需重建时用 `index update --force` 重新下载；旧 `format_version=2` 文件按版本不匹配当作未准备，`index update` 会走全量重建。

## 4. 核心服务接口设计

应用是单进程桌面程序，界面直接调用内部包函数，不暴露 HTTP 接口。所有函数通过 `*store.Store` 访问同一个 SQLite 业务库。

### 4.1 接口总表

| 函数 | 包 | 功能说明 | 核心参数 | 返回 |
| --- | --- | --- | --- | --- |
| `CreateProject(st, in)` | `internal/service` | 校验路径并自动发现全部受支持生态，按项目一次性接入，路径去重 | `CreateInput{Name, Path}`（`Name` 可空，默认目录名） | `store.Project`、`error` |
| `ScanProject(st, projectID)` | `internal/service` | 逐生态解析依赖、匹配漏洞并聚合结果；每个生态独立成功或失败 | 项目 id | `ScanResult`、`error` |
| `ScanProjectEcosystem(st, projectID, ecosystemID)` | `internal/service` | 扫描单个生态，成功只替换该生态当前结果与命中；失败只更新该生态尝试状态并保留其上次成功结果 | 项目 id、生态 id | `ScanResult`、`error` |
| `SyncProjectEcosystems(st, projectID)` | `internal/service` | 重新探测项目目录，只追加尚未记录的生态；已存在生态与命中不动 | 项目 id | 新增生态 id 列表、`error` |
| `st.ListProjects()` | `internal/store` | 项目列表（聚合各生态的最近尝试与最近成功摘要，带全部生态 id） | 无 | `[]ProjectSummary`、`error` |
| `st.ListProjectEcosystems(projectID)` | `internal/store` | 项目的逐生态状态与指纹 | 项目 id | `[]ProjectEcosystem`、`error` |
| `st.AddProjectEcosystem(projectID, ecosystem)` | `internal/store` | 幂等追加一个生态行（已存在或项目不存在都不重复） | 项目 id、生态 id | `inserted bool`、`error` |
| `st.DeleteProject(id)` | `internal/store` | 删除项目及其当前命中（级联） | 项目 id | `error` |
| `st.SaveScanSuccess(...)` | `internal/store` | 单事务更新该生态最近成功状态并只替换该生态 hits | 项目 id、生态 id、组件数、指纹、`[]HitInput` | `error` |
| `st.SaveScanFailure(...)` | `internal/store` | 只更新该生态最近尝试状态/错误/指纹，保留其上次成功结果 | 项目 id、生态 id、错误文案、指纹 | `error` |
| `st.ProjectScanFingerprint(id, ecosystem)` | `internal/store` | 读取该生态最近一次尝试的指纹 | 项目 id、生态 id | `sourceHash, osvStamp, ok, error` |
| `st.HitsForProjects(projectID)` | `internal/store` | 读取全部或单个项目的当前有效命中（仅最近成功过的项目） | 项目 id 或 nil | `[]Hit`、`error` |
| `report.ImpactReport(st, filters)` | `internal/report` | 影响面报告（读取各项目当前有效命中；失败但上次成功的项目仍参与；`Query` 不区分大小写匹配漏洞 ID/组件/版本/生态/摘要/项目名） | `Filters{ProjectID, Severity, Query}` | `Impact{Summary, Items}`、`error` |
| `report.VulnDetail(st, osvID)` | `internal/report` | 单个漏洞的详情与受影响项目 | OSV ID | `*Item`、`error` |
| `osv.UpdateEcosystem(id, opts)` | `internal/osv` | 更新一个生态的本地 OSV 单文件（轻量增量 / 全量 diff / `--force`） | `UpdateOptions{DataDir, BaseURL, Client, Out, Progress, Force, ForceDiff, Now}` | `UpdateResult`、`error` |
| `osv.DataStatusFor(id)` | `internal/osv` | 该生态漏洞库状态（存在、可读、记录数、条目数、字节数） | 生态 id | `DataStatus` |
| `osv.DataStamp(id)` | `internal/osv` | 该生态漏洞库的变化戳 `MAX(records.modified)|COUNT(*)`，不可读时为空串 | 生态 id | `string` |
| `service.Fingerprint(project, ecosystemID)` | `internal/service` | 该生态指纹：锁文件内容 sha256 + OSV 戳 | `store.Project`、生态 id | `sourceHash, osvStamp` |
| `ecosystem.DetectCandidates(root)` / `Detect(root)` | `internal/ecosystem` | 目录自动发现全部受支持生态 / 首候选包装 | 项目目录 | `[]Detection{ID, Evidence}` / `id, evidence, ok` |
| `automation.New(st, opts)` / `Start(ctx)` / `Status()` | `internal/automation` | 启动/停止进程内常驻服务，读取运行状态（上次检查、正在扫描或更新、最近自动重扫、最近错误） | `Options{Interval, UpdateInterval, Scan, Update, Notify, Now, Logf}` / `context.Context` | `*Service` / `Status` |
| `config.Load(root)` | `internal/config` | 读默认值、`data/config.json` 与环境变量覆盖 | 数据根目录 | `Config`（`PollInterval()` / `UpdateInterval()`）、`error` |
| `paths.OpenLog()` | `internal/paths` | 打开 `data/logs/app.log`，超 1 MiB 先轮转为 `app.log.1` | 无 | `io.WriteCloser`、`error` |

### 4.2 返回示例

`ScanProject` 返回的 `ScanResult`（界面直接展示这些字段）：

```go
type ScanResult struct {
    Status         string
    ComponentCount int
    VulnCount      int
    Error          *string
    Warning        *string
}
```

`st.ListProjects()` 的元素 `ProjectSummary` 汇总各生态状态并带 `ecosystems` 列表，序列化后形如：

```json
{
  "id": 1,
  "name": "Files2Picture",
  "path": "E:\\Hanako\\Workspace\\Projects\\Files2Picture",
  "created_at": "2026-12-22T02:00:00Z",
  "ecosystems": ["npm"],
  "last_attempt_at": "2026-12-22T02:00:05Z",
  "last_status": "success",
  "last_error": null,
  "last_success_at": "2026-12-22T02:00:05Z",
  "component_count": 143,
  "vuln_count": 25
}
```

### 4.3 返回约定

- 错误通过 Go `error` 返回，由界面转成可读提示（如「该项目路径已存在」、未知生态、目录不存在、未找到受支持的依赖声明文件）。
- 单生态扫描失败（路径不存在、lockfile 解析失败）不中断界面，只把该生态的最近尝试状态更新为 `failed` 并写入 `last_error`，保留该生态上次成功结果，返回 `Error` 文案；项目其他生态继续扫描。
- 该生态本地 OSV 数据文件缺失或不可读时扫描仍成功，`VulnCount=0`，`Warning` 提示该生态漏洞库未准备，可到「漏洞库」页一键更新或运行 `index update`。
- 时间统一 ISO 8601 UTC 字符串；普通漏洞严重级别缺失写 `unknown`，`MAL-*` 恶意包记录统一归为 `malicious`。
- 影响面报告只读取每个项目当前有效命中（最近一次成功扫描的 hits）；最近一次尝试失败的项目仍使用上次成功结果；`Affected` 为每个受影响项保留各自的 `fixed_version`，顶层 `Item.FixedVersion` 取首个非空值。
- 影响面报告的 `Summary` 只统计当前筛选结果：`Projects` 为有命中的项目数，`Components` 为有命中的去重组件数（项目 + 组件名 + 版本），`Vulnerabilities` 为按 OSV ID 去重的漏洞数（含恶意包），`BySeverity` 中会有 `malicious` 分类。

## 5. 关键设计决策

1. 项目是主实体，目录内全部受支持生态在添加时自动接入；只保留每个生态的当前有效结果，不存组件清单 JSON、不保留快照历史；业务库共 3 张表（`projects` 项目 + `project_ecosystems` 逐生态状态 + `vulnerability_hits` 当前命中）。
2. 单生态成功扫描在单事务里替换该生态当前命中；失败扫描只更新该生态最近尝试状态、错误与指纹，保留其上次成功结果，因此一次解析失败不会清空报告，也不影响项目内其他生态。
3. 桌面应用为纯 Go + MyGO 单进程，不监听端口，无 HTTP 接口与前端构建链；扫描在后台 goroutine 执行并更新对应生态的当前状态；常驻自动化服务顺序执行对账、重扫与更新，不做持久化任务队列。
4. `projects.path` 唯一：同一路径只允许一个项目；混合栈目录的全部生态挂在同一个项目下，各自维护状态与指纹，重复添加同路径拒绝。
5. 每个生态只维护一个 OSV SQLite 文件（`records + vulns + meta`），匹配直接读 `vulns`，缺文件时返回空并提示先更新漏洞库。
6. 生态通过 `internal/ecosystem` 注册表可扩展；`project_ecosystems.ecosystem` 存注册表 id，旧 npm/pypi 值与文件名不变。
7. `modified_id.csv` 与 `records` 集合同构：先入临时表 `incoming`，轻量与全量 diff 共用同一段差异逻辑；水位线直接取 `MAX(records.modified)`；`modified_id.csv` 以 `ETag` / `Last-Modified` 做条件请求，未变时 304 跳过正文；`index update` 默认轻量增量，周期 7 天全量 diff 兜底；withdrawn 写 `records` 不生成 `vulns` 行。
8. 常驻自动化在进程内以单 goroutine 运行，不另起进程、不做系统服务；每轮先重新探测各项目目录并追加新生态；去重靠每个项目下每个生态最近一次尝试的指纹：`source_hash`（锁文件内容 sha256）与 `osv_stamp`（`MAX(records.modified)|COUNT(*)`）都没变就不重扫；手动「扫描」始终重新扫描并替换当前结果；项目使用缺失生态时只为该生态下载 `all.zip`（添加项目后立即触发、启动时补查已有项目、失败后至少隔 1 小时重试），下载后自动扫描；周期自动更新只针对已有本地数据库的生态；手动更新与自动更新共用同一把互斥锁（`App.indexMu`）；`auto_update: false` 或 `SBOM_IMPACT_AUTO_UPDATE=off` 关闭自动更新（监视与重扫照常）。
9. 生产路径解析不嗅探开发标记：数据根 = `SBOM_IMPACT_ROOT` > exe 所在目录 > cwd；开发时构建产物就建在 `bin/`，发布时 exe 拷到哪数据就落在哪；日志写 `data/logs/app.log`；配置放 `data/config.json` 并允许环境变量覆盖；窗口关闭时托盘可用则隐藏到托盘保持常驻服务运行，托盘不可用则随窗口退出；界面主题（暖纸/青夜）只影响原生 UI token，不改变业务数据。
10. MAL 恶意包与 CVE/GHSA 一同接入但不混入严重级别量表：按 `MAL-` 前缀识别，匹配和报告统一记为 `malicious`（旧库里的 `unknown` 在报告层归一化，无需重建库），排在严重之前；无修复版本时界面显示「无修复版本（建议移除）」。
11. GUI 模式启动时获取 Windows 命名互斥体 `Local\sbom-impact-single-instance`，已有实例则唤起主窗口后退出，避免多开写同一 SQLite；`index` 子命令在锁之前处理，不阻塞命令行。
