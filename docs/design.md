# 系统设计

> 项目：sbom-impact · 基于 SBOM 的多项目依赖漏洞影响面分析系统
> 版本：v0.1 · 2026-12-22

## 1. 整体架构

```mermaid
flowchart LR
    Browser[用户浏览器] --> Frontend[前端 Vue 3 + Vite]
    Frontend -->|REST /api/v1| API[后端 FastAPI]
    API --> Routes[路由层 app/api]
    Routes --> Services[逻辑层 app/services]
    Services --> Models[数据层 app/models.py]
    Models --> DB[(SQLite data/sbom_impact.db)]
    Services --> OSV[(本地 OSV 快照 data/osv-snapshot)]
    Services --> Parser[lockfile 解析与 SBOM 生成]
```

- 前端：Vue 3 + Vite，只通过 `/api/v1` 调后端，不直接读本地文件。
- 后端：FastAPI，路由层、逻辑层、数据层三层。
- 数据：SQLite 存项目、快照、漏洞命中；本地 OSV 快照目录只读。
- 不依赖外部服务，扫描与查看报告全程离线。

## 2. 模块划分

### 2.1 前端页面

| 页面 | 路由 | 职责 |
| --- | --- | --- |
| 项目列表页 | `/` | 项目卡片、添加项目、触发扫描、显示最近扫描状态 |
| 影响面报告页 | `/report` | 汇总数字、筛选、漏洞详情、升级建议 |
| 快照历史页 | `/projects/:id/snapshots` | 单个项目的扫描历史与每次快照的漏洞数 |

### 2.2 后端分层

| 层 | 位置 | 职责 |
| --- | --- | --- |
| 路由层 | `backend/app/api/` | 接收请求、参数校验、调用逻辑层、返回 JSON |
| 逻辑层 | `backend/app/services/` | lockfile 解析与 SBOM 生成、OSV 匹配、影响面聚合 |
| 数据层 | `backend/app/models.py` | SQLite 表模型与查询 |

### 2.3 逻辑层模块

| 模块 | 文件 | 职责 |
| --- | --- | --- |
| sbom | `services/sbom.py` | 解析 `package-lock.json`、`pnpm-lock.yaml`、`requirements.txt`、`uv.lock`、`pyproject.toml`，生成 CycloneDX JSON |
| osv | `services/osv.py` | 加载本地 OSV 快照（优先读 SQLite 紧凑索引，缺失时回退扫描原始 JSON），按生态与包名索引，按版本范围判断是否命中 |
| osv_index | `services/osv_index.py` | 把原始 OSV 快照编译成紧凑 SQLite 索引（由 `scripts/build_osv_index.py` 调用） |
| severity | `services/severity.py` | 从 `database_specific.severity` 或 CVSS 向量得出严重级别 |
| report | `services/report.py` | 按项目、组件、漏洞三级聚合，统计严重级别，给出升级建议 |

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
| ecosystem | TEXT | 是 | 生态：`npm` / `pypi` |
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
| ecosystem | TEXT | 是 | 生态：`npm` / `pypi` |
| osv_id | TEXT | 是 | OSV 漏洞 ID，如 `GHSA-...` |
| summary | TEXT | 否 | 漏洞摘要 |
| severity | TEXT | 否 | 严重级别，缺失为 `unknown` |
| fixed_version | TEXT | 否 | 修复版本，没有则为 NULL |
| osv_url | TEXT | 否 | 漏洞详情链接 |

设计取舍：组件不单独建表，直接存进快照的 `components_json`，把表数量控制在 3 张；影响面查询时从最新快照解析 JSON 并关联命中记录。

## 4. 核心 API 接口设计

路径前缀：`/api/v1`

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
      "component_count": 120,
      "vuln_count": 11
    }
  ]
}
```

`POST /projects/1/scan`

```json
{
  "snapshot_id": 12,
  "status": "success",
  "component_count": 120,
  "vuln_count": 11,
  "error": null,
  "warning": null
}
```

`GET /reports/impact?severity=high`

```json
{
  "summary": {
    "projects": 2,
    "components": 180,
    "vulnerabilities": 12,
    "by_severity": { "high": 7, "moderate": 4, "unknown": 1 }
  },
  "items": [
    {
      "osv_id": "GHSA-g2v6-rqmx-r4w6",
      "summary": "@vue/server-renderer: XSS via missing CR in attribute-name blacklist",
      "severity": "high",
      "fixed_version": "3.5.42",
      "affected": [
        {
          "project_id": 1,
          "project_name": "Files2Picture",
          "component": "vue",
          "version": "3.5.41"
        }
      ]
    }
  ]
}
```

### 4.3 返回约定

- 成功：直接返回 JSON 对象；列表统一用 `{"items": [...]}`。
- 失败：`{"detail": "错误说明"}`，状态码用 FastAPI 默认（400 / 404 / 409 / 422）。
- 扫描失败（路径不存在、lockfile 解析失败）仍返回 200，`status: "failed"` 并带 `error`。
- 本地 OSV 快照缺失时扫描仍返回 200，`status: "success"`、`vuln_count: 0`，`warning` 提示先准备 OSV 快照。
- 时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`。
- 影响面报告的 `summary` 只统计当前筛选结果：`projects` 为有命中的项目数，`components` 为有命中的去重组件数（项目 + 组件名 + 版本），`vulnerabilities` 为按 OSV ID 去重的漏洞数。

## 5. 关键设计决策

1. 组件存进快照 JSON，不单独建组件表，表数量控制在 3 张。
2. 每次扫描新增一条快照，旧快照保留，历史可回看。
3. 扫描与匹配同步完成，MVP 不做异步任务队列。
4. 同一路径重复添加返回 409，不重复建项目。
5. OSV 快照目录只读，缺失时报告接口返回空并提示先准备快照。
