# 系统设计

> 项目：sbom-impact · 基于 SBOM 的多项目依赖漏洞影响面分析系统
> 版本：v0.3 · 2026-12-23

## 1. 整体架构

```mermaid
flowchart LR
    User[用户] --> Win[MyGO 窗口]
    Win -->|默认: ui.View| NativeUI[原生 UI internal/nativeui]
    Win -->|--webview: mygo 方案 + /api/v1| WebUI[嵌入的 Vue 前端]
    NativeUI --> Service[服务层 internal/service]
    WebUI -->|api 自定义协议| API[接口层 internal/api]
    API --> Service
    Service --> SBOM[internal/sbom 解析与 SBOM 生成]
    Service --> OSV[internal/osv 匹配与严重级别]
    Service --> Report[internal/report 影响面聚合]
    Service --> Store[数据层 internal/store]
    Store --> DB[(SQLite data/sbom_impact.db)]
    OSV --> OSVData[(本地 OSV 数据 data/osv/<id>.sqlite)]
```

- 桌面端：纯 Go + MyGO 单进程应用，无 cgo。默认用 MyGO 原生 UI 直接绘制四个页面（项目、影响面报告、快照历史、漏洞库）；`--webview` 可选嵌入早期 Vue 前端，走 MyGO 的 `mygo` 与 `api` 自定义协议，不监听端口。
- 服务层与逻辑层：原生 UI 与接口层共用 `internal/service`，项目添加、扫描、删除和报告查询对两种界面行为一致；`internal/ecosystem` 注册表提供生态解析、规范化、版本比较与 PURL。
- 数据层：SQLite 存项目、快照、漏洞命中；每个生态一个本地 OSV SQLite 文件（`data/osv/<id>.sqlite`，只存同步状态 `records` 与匹配用 `vulns`，不存原始 JSON），由 `index update / list` 管理；`index update` 默认流式增量同步，满 7 天或 `--force` 走全量流程。
- 不依赖外部服务，扫描与查看报告全程离线。

## 2. 模块划分

### 2.1 界面页面

| 页面 | 原生 UI | WebView 路由（可选） | 职责 |
| --- | --- | --- | --- |
| 项目列表 | `internal/nativeui` 项目页 | `/` | 项目卡片、添加项目（选择文件夹或输入路径，自动识别生态并可手动覆盖）、异步扫描、删除确认、显示最近扫描状态 |
| 影响面报告 | `internal/nativeui` 报告页 | `/report` | 汇总数字、按项目/严重级别/OSV ID/组件筛选、漏洞详情展开、升级建议 |
| 快照历史 | `internal/nativeui` 快照页 | `/projects/:id/snapshots` | 单个项目的扫描历史与每次快照的漏洞数 |
| 漏洞库 | `internal/nativeui` 漏洞库页 | —（仅原生 UI） | 列出全部内置生态的 OSV 单文件状态（就绪 / 未准备）、记录数、文件大小，单行更新、一键更新与进度/错误提示 |

原生 UI 的三个列表（项目、漏洞、快照）都用 `ui.List` 虚拟化，文本筛选 300ms 防抖，扫描在后台 goroutine 执行并在切页/关窗时丢弃回调；漏洞库页同步任务同样在 goroutine 执行并禁用重入。

### 2.2 桌面端分层

| 层 | 位置 | 职责 |
| --- | --- | --- |
| 窗口入口 | `desktop/main.go` | 默认打开原生 UI 窗口；`--webview` 注册 `mygo` 静态资源与 `api` 协议处理器；`index` 子命令提供 update / list |
| 界面层 | `desktop/internal/nativeui/` | MyGO 原生 UI 四页、筛选防抖、异步扫描状态与回调保护、添加项目的文件夹选择（`pickDirFn` 可注入）与路径变化自动识别生态（`detectFn` 可注入）、漏洞库状态与后台同步 |
| 接口层（可选） | `desktop/internal/api/` | 接收 `/api/v1` 请求、参数校验、调用服务层、返回 JSON |
| 服务层 | `desktop/internal/service/` | 项目添加/扫描/删除，原生 UI 与接口层共用 |
| 逻辑层 | `desktop/internal/ecosystem/`、`internal/sbom/`、`internal/osv/`、`internal/report/` | 生态注册表与解析/比较规则、lockfile 解析与 SBOM 生成、OSV 匹配、影响面聚合 |
| 数据层 | `desktop/internal/store/` | SQLite 表读写（modernc.org/sqlite，旧 ecosystem CHECK 自动迁移） |
| 漏洞库同步 | `desktop/internal/osvindex/`、`internal/osv/fetch.go`、`index.go`、`update.go`、`cmd/osvindex/` | 下载 all.zip、写单文件 `records + vulns + meta`、集合同构 CSV 增量/全量 diff、状态查询 |

早期版本的 `backend/`（Python FastAPI）与 `frontend/`（Vue 3 + Vite）保留：前者作为接口与匹配逻辑的对照参考，后者由 `desktop/scripts/build.ps1` 构建并嵌入 `--webview` 模式。

### 2.3 逻辑层模块

| 模块 | 文件 | 职责 |
| --- | --- | --- |
| ecosystem | `desktop/internal/ecosystem/` | 生态组件接口与注册表（`Register / Get / All`）；16 个生态解析器（npm、PyPI、Maven、Go、crates.io、RubyGems、Packagist、NuGet、Hex、Pub、SwiftURL、GitHub Actions、CRAN、Hackage、opam、Julia）；名称归一化、版本比较、PURL；目录探测 `Detect(root)`（`detect.go`） |
| sbom | `desktop/internal/sbom/sbom.go` | 调用注册表生态组件的 `Parse` 并转换为 CycloneDX components |
| osv | `desktop/internal/osv/osv.go` | 读取该生态本地 OSV SQLite 文件 `vulns` 表，按生态与包名查询，按版本范围判断是否命中；withdrawn 记录无 `vulns` 行，不参与匹配 |
| osv schema | `desktop/internal/osv/index.go` | 单文件 schema（`meta` + `records` + `vulns`，`format_version=3`，不存原始 JSON）与 OSV 记录到索引行的转换 |
| osv fetch/update | `desktop/internal/osv/fetch.go`、`update.go` | 下载 all.zip（安全校验、不落盘解压）；把 `modified_id.csv` 插入临时表 `incoming`，与 `records` 做集合同构对比；流式轻量增量、7 天全量 diff、`--force` 全量单事务写入 |
| severity | `desktop/internal/osv/severity.go` | 从 `database_specific.severity` 或 CVSS 向量得出严重级别 |
| report | `desktop/internal/report/report.go` | 按项目、组件、漏洞三级聚合，统计严重级别，给出升级建议 |

### 2.4 项目目录与生态自动识别

添加项目时「本地路径」旁提供「选择文件夹…」，调用 `mygo.Dialog.Open`（`Directory: true`）在 goroutine 中打开，结果通过 `c.Post` 回 UI 线程，弹窗期间按钮禁用；取消不改变表单，错误显示在表单错误区。选择文件夹与手输/粘贴路径变化都会触发 `ecosystem.Detect(root)`，成功时设置 `formEcosystem` 并显示「已识别：<id>（<evidence>）」，失败显示「未能识别生态，请手动选择」且保留当前生态；空路径清除提示。

识别顺序在 `detect.go` 中固定为两层，命中即停：

1. 锁文件层：npm（`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`）→ pypi（`uv.lock`）→ crates.io（`Cargo.lock`）→ rubygems（`Gemfile.lock`）→ packagist（`composer.lock`）→ nuget（`packages.lock.json`）→ hex（`mix.lock`）→ pub（`pubspec.lock`）→ swifturl（`Package.resolved`）→ cran（`renv.lock`）→ hackage（`cabal.project.freeze`）→ opam（`opam.locked`、`*.opam.locked`）→ julia（`Manifest.toml`）。
2. 清单文件层：npm（`package.json`）→ pypi（`requirements.txt`、`requirements-*.txt`、`pyproject.toml`、`Pipfile`）→ maven（`pom.xml`）→ go（`go.mod`）→ crates.io（`Cargo.toml`）→ rubygems（`Gemfile`）→ packagist（`composer.json`）→ nuget（`packages.config`、`*.csproj`）→ hex（`mix.exs`）→ pub（`pubspec.yaml`）→ github-actions（`.github/workflows/*.yml`、`*.yaml`）→ hackage（`*.cabal`）→ opam（`*.opam`）→ julia（`Project.toml`）。

按上述规则表的顺序逐条 glob，同一层内命中即停，多个 glob 命中按文件名排序取第一个；evidence 返回相对项目根的斜杠路径。规则集中写在 `detect.go` 的固定规则表里，不在业务代码里写死判断。空目录、不存在的路径、文件路径均返回未识别。手动修改生态下拉后同一路径不再触发识别覆盖，路径变化时才重新识别；WebView 与 `/api/v1` 不参与识别，仍使用显式 `ecosystem`。

## 3. 核心数据库表结构与 ER 图

### 3.1 ER 图

```mermaid
erDiagram
    PROJECTS ||--o{ SNAPSHOTS : has
    SNAPSHOTS ||--o{ VULNERABILITY_HITS : hits
    PROJECTS {
        int id PK
        string name
        string path
        string ecosystem
        datetime created_at
    }
    SNAPSHOTS {
        int id PK
        int project_id FK
        datetime scanned_at
        string status
        int component_count
        text components_json
        text error
    }
    VULNERABILITY_HITS {
        int id PK
        int snapshot_id FK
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
| path | TEXT | 是 | 本地项目绝对路径，唯一 |
| ecosystem | TEXT | 是 | 生态注册表 id：`npm` / `pypi` / `maven` / `go` / `crates.io` / `rubygems` / `packagist` / `nuget` 等（旧库打开时自动迁移去掉 npm/pypi CHECK） |
| created_at | DATETIME | 是 | 添加时间，ISO 8601 UTC |

#### snapshots（扫描快照）

| 字段名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| id | INTEGER | 是 | 主键，自增 |
| project_id | INTEGER | 是 | 外键 → projects.id |
| scanned_at | DATETIME | 是 | 扫描时间，ISO 8601 UTC |
| status | TEXT | 是 | `success` / `failed` |
| component_count | INTEGER | 是 | 本次快照的组件数，失败时为 0 |
| components_json | TEXT | 是 | CycloneDX SBOM 的 components 数组（JSON 文本） |
| error | TEXT | 否 | 扫描失败原因 |

#### vulnerability_hits（漏洞命中）

| 字段名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| id | INTEGER | 是 | 主键，自增 |
| snapshot_id | INTEGER | 是 | 外键 → snapshots.id |
| component_name | TEXT | 是 | 组件名 |
| component_version | TEXT | 是 | 组件精确版本（取自 lockfile） |
| ecosystem | TEXT | 是 | 生态注册表 id（与 projects.ecosystem 相同：npm / pypi / maven / go / crates.io / ...） |
| osv_id | TEXT | 是 | OSV 漏洞 ID，如 `GHSA-...` |
| summary | TEXT | 否 | 漏洞摘要 |
| severity | TEXT | 否 | 严重级别，缺失为 `unknown` |
| fixed_version | TEXT | 否 | 修复版本，没有则为 NULL |
| osv_url | TEXT | 否 | 漏洞详情链接 |

设计取舍：组件不单独建表，直接存进快照的 `components_json`，把表数量控制在 3 张；影响面查询时从最新快照解析 JSON 并关联命中记录。

### 3.3 OSV 单文件数据库（`data/osv/<id>.sqlite`）

该文件不属于业务库三张表，每个生态独立一份，`format_version=3`：

| 对象 | 结构 | 说明 |
| --- | --- | --- |
| `meta` | `key TEXT PRIMARY KEY, value TEXT` | `format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`full_diff_at`；水位线由 `MAX(records.modified)` 派生，不存入 meta |
| `records` | `id TEXT PRIMARY KEY, modified TEXT NOT NULL` | 只做同步状态；与 `modified_id.csv` 同构；withdrawn 记录也写入，但不生成 `vulns` 行；不存原始 JSON |
| `vulns` | `pkg, osv_id, entry`（主键 `pkg, osv_id`） | `entry` 为紧凑 JSON（`s/sev/u/r/v`）；仅 non-withdrawn 记录生成 |
| 索引 | `idx_vulns_osv_id ON vulns(osv_id)` | 增量/全量 diff 按 osv_id 删旧行插新行 |

同步策略：首次或 `--force` 下载完整 CSV 与 `all.zip`，解压解析后在同一个事务里写 `records + vulns + meta`，随后 `VACUUM` 并原子替换文件。之后每次将 `modified_id.csv` 行插入临时表 `incoming`：轻量增量流式读到时间小于 `MAX(records.modified)` 即停并关闭响应；完整 diff（距 `full_diff_at` 满 7 天或 `--full-diff`）读完整 CSV。两者之后走同一段逻辑：`incoming LEFT JOIN records` 得到新增/改动 ID、拉单条 JSON 并在事务内 upsert `records` 与重建 `vulns` 行；完整 diff 额外删除 `records` 有而 `incoming` 无的条目及对应 `vulns` 行。本地不保留原始 JSON，schema 变更需重建时用 `index update --force` 重新下载；旧 `format_version=2` 文件按版本不匹配当作未准备，`index update` 会走全量重建。

## 4. 核心 API 接口设计

路径前缀：`/api/v1`。WebView 模式经 MyGO 的 `api` 自定义协议提供（Windows 上为 `http://api.localhost/api/v1`，macOS / Linux 为 `api://localhost/api/v1`）；原生 UI 直接调用 `internal/service`，行为与返回结构一致。

### 4.1 接口总表

| 方法 | 路径 | 功能说明 | 核心请求参数 |
| --- | --- | --- | --- |
| POST | `/projects` | 添加项目 | JSON：`name`（可选）、`path`、`ecosystem` |
| GET | `/projects` | 项目列表（含最近扫描摘要） | 无 |
| DELETE | `/projects/{id}` | 删除项目及其快照、命中 | 路径参数 `id` |
| POST | `/projects/{id}/scan` | 扫描项目：解析依赖生成 SBOM、匹配漏洞、写入快照 | 路径参数 `id` |
| GET | `/projects/{id}/snapshots` | 某项目的快照历史 | 路径参数 `id` |
| GET | `/reports/impact` | 影响面报告（默认取各项目最新快照） | 查询参数：`project_id`、`severity`、`osv_id`、`component` |
| GET | `/reports/vulns/{osv_id}` | 单个漏洞的详情与受影响项目 | 路径参数 `osv_id` |

### 4.2 返回示例

`POST /projects` → 201

```json
{
  "id": 1,
  "name": "Files2Picture",
  "path": "E:\\Hanako\\Workspace\\Projects\\Files2Picture",
  "ecosystem": "npm",
  "created_at": "2026-12-22T02:00:00Z"
}
```

`GET /projects`

```json
{
  "items": [
    {
      "id": 1,
      "name": "Files2Picture",
      "path": "E:\\Hanako\\Workspace\\Projects\\Files2Picture",
      "ecosystem": "npm",
      "last_scan_at": "2026-12-22T02:05:00Z",
      "last_status": "success",
      "component_count": 143,
      "vuln_count": 24
    }
  ]
}
```

`POST /projects/1/scan`

```json
{
  "snapshot_id": 1,
  "status": "success",
  "component_count": 143,
  "vuln_count": 24,
  "error": null,
  "warning": null
}
```

`GET /reports/impact?severity=high`

```json
{
  "summary": {
    "projects": 1,
    "components": 10,
    "vulnerabilities": 24,
    "by_severity": { "high": 14, "moderate": 8, "low": 2 }
  },
  "items": [
    {
      "osv_id": "GHSA-28wg-ghj8-5hjv",
      "summary": "nanoid predictable results in non-secure contexts",
      "severity": "high",
      "fixed_version": "3.3.16",
      "affected": [
        {
          "project_id": 1,
          "project_name": "Files2Picture",
          "component": "nanoid",
          "version": "3.3.15"
        }
      ]
    }
  ]
}
```

### 4.3 返回约定

- 成功：直接返回 JSON 对象；列表统一用 `{"items": [...]}`。
- 失败：`{"detail": "错误说明"}`，状态码与接口实现一致（400 / 404 / 409 / 422）。
- 扫描失败（路径不存在、lockfile 解析失败）仍返回 200，`status: "failed"` 并带 `error`。
- 该生态本地 OSV 数据文件缺失或不可读时扫描仍返回 200，`status: "success"`、`vuln_count: 0`，`warning` 提示该生态漏洞库未准备，可到「漏洞库」页一键更新或运行 `index update`。
- 时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`。
- 影响面报告的 `summary` 只统计当前筛选结果：`projects` 为有命中的项目数，`components` 为有命中的去重组件数（项目 + 组件名 + 版本），`vulnerabilities` 为按 OSV ID 去重的漏洞数。

## 5. 关键设计决策

1. 组件存进快照 JSON，不单独建组件表，表数量控制在 3 张。
2. 每次扫描新增一条快照，旧快照保留，历史可回看。
3. 桌面应用为纯 Go + MyGO 单进程，不监听端口；默认原生 UI，WebView 为可选形态；扫描在后台 goroutine 执行并写入快照，MVP 不做任务队列。
4. 同一路径重复添加返回 409，不重复建项目。
5. 每个生态只维护一个 OSV SQLite 文件（`records + vulns + meta`），匹配直接读 `vulns`，缺文件时返回空并提示先更新漏洞库。
6. 生态通过 `internal/ecosystem` 注册表可扩展；`projects.ecosystem` 存注册表 id，旧 npm/pypi 值、文件名与 API 契约不变。
7. `modified_id.csv` 与 `records` 集合同构：先入临时表 `incoming`，轻量与全量 diff 共用同一段差异逻辑；水位线直接取 `MAX(records.modified)`；`index update` 默认轻量增量，周期 7 天全量 diff 兜底；withdrawn 写 `records` 不生成 `vulns` 行。
