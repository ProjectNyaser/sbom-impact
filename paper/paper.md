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

我们在本机做了实测：对单个 npm 项目运行 npm audit 耗时约 8.9 秒，得到 11 个漏洞，其中 10 个是传递依赖；Python 项目的 requirements.txt 往往没有锁定精确版本，pip-audit 会直接拒绝匹配。归纳起来，现有做法有四个痛点：结果分散，没有跨项目统一视图；项目多了容易漏扫；只有漏洞列表，缺少按项目、组件、漏洞聚合的影响面与优先级；扫描结果不留存，无法对比漏洞是新增还是已修复。

## 2.2 开发意义

本系统把多个本地项目的依赖解析为统一格式的 SBOM（CycloneDX），与本地 OSV 漏洞数据匹配，在一个页面里给出影响面报告与升级建议。实际价值包括：把分散在各工具里的扫描结果汇总成统一视图，省去逐个仓库手工对照；每次扫描留下快照，可追溯漏洞是新增还是已修复；报告直接回答哪些项目受影响、受哪个漏洞影响、升到哪个版本能修，帮助确定修复优先级；全程离线，不依赖云端服务，适合个人开发者和小团队。

## 2.3 主要完成的工作（MVP 范围）

本项目采用 AI-Native 方式开发，在 7 天内完成了最小可行产品（MVP）与本论文第一版，主要完成以下工作：

1. 完成核心需求分析与系统设计；
2. 实现核心业务闭环（项目接入与 SBOM 生成、漏洞匹配与影响面分析、影响面报告与升级建议）；
3. 实现后端数据持久化存储（数据库：SQLite），刷新页面数据不丢失；
4. 完成系统本地运行验证与文档归档。

> **暂未实现（后续完整版扩展）**：账号体系与权限、自动提交修复 PR、运行时可达性分析、私有仓库扫描、模型调用与 AI 自动修复、多生态全覆盖、定时扫描与告警推送。

---

# 3. 系统分析

## 3.1 目标用户

- **个人开发者 / 项目维护者**：同时维护多个本地项目，npm 与 pip 混用，需要快速判断哪些项目受某漏洞影响、先修哪个。
- **小团队技术负责人**：需要向团队或上级交代依赖风险，需要一份可筛选的影响面报告。

## 3.2 核心功能需求

| 编号 | 功能模块 | 功能描述（MVP 最低要求） | 优先级 |
| :--- | :--- | :--- | :--- |
| F1 | 项目接入与 SBOM 生成 | 添加本地项目目录并选择生态（npm / pip），解析依赖声明文件，生成 CycloneDX 格式 SBOM 并入库 | 必须 |
| F2 | 漏洞匹配与影响面分析 | 用本地 OSV 漏洞快照匹配 SBOM 中的组件与版本，按项目、组件、漏洞三级聚合影响面 | 必须 |
| F3 | 影响面报告与升级建议 | 网页展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选与历史记录 | 必须 |

## 3.3 核心业务流程

```mermaid
flowchart TD
    A[打开页面] --> B[项目列表页]
    B -->|添加项目| C[填写本地项目路径与生态 npm 或 pip]
    C --> D[点击扫描]
    D --> E[解析依赖声明文件]
    E --> F[生成 CycloneDX 格式 SBOM]
    F --> G[(SQLite 项目与组件表)]
    G --> H[与本地 OSV 漏洞快照匹配]
    H --> I[(SQLite 漏洞命中表)]
    I --> J[影响面报告页]
    J --> K[按项目 组件 漏洞 严重级别筛选]
    K --> I
    J -->|刷新页面| I
```

---

# 4. 系统设计

## 4.1 整体架构设计

本项目采用前后端分离架构，技术栈如下：

- **前端**：Vue 3 + Vite
- **后端**：FastAPI
- **数据库**：SQLite

```mermaid
flowchart TB
    User([用户浏览器]) --> FE[前端界面 Vue 3 + Vite]
    FE -- HTTP / JSON /api/v1 --> BE[后端 API 服务 FastAPI]
    BE --> R[路由层 app/api]
    R --> S[逻辑层 app/services]
    S --> D[数据层 app/models.py]
    D --> DB[(SQLite 数据库)]
    S --> OSV[(本地 OSV 快照)]
```

## 4.2 功能模块划分

- **前端模块**：项目列表页（`/`）、影响面报告页（`/report`）、快照历史页（`/projects/:id/snapshots`）
- **后端模块**：路由层 `app/api/`、逻辑层 `app/services/`（`sbom` 解析与 SBOM 生成、`osv` 漏洞匹配、`report` 影响面聚合）、数据层 `app/models.py`

## 4.3 数据库表结构设计

### 表 1：`projects`（项目）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `name` | TEXT | 是 | 项目显示名，默认取目录名 |
| `path` | TEXT | 是 | 本地项目绝对路径，唯一 |
| `ecosystem` | TEXT | 是 | 生态：npm / pypi |
| `created_at` | DATETIME | 是 | 添加时间，ISO 8601 UTC |

### 表 2：`snapshots`（扫描快照）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `project_id` | INTEGER | 是 | 外键，关联 `projects.id` |
| `scanned_at` | DATETIME | 是 | 扫描时间，ISO 8601 UTC |
| `status` | TEXT | 是 | 扫描状态：success / failed |
| `component_count` | INTEGER | 是 | 本次快照的组件数 |
| `components_json` | TEXT | 是 | CycloneDX SBOM 的 components 数组（JSON 文本） |
| `error` | TEXT | 否 | 扫描失败原因 |

### 表 3：`vulnerability_hits`（漏洞命中）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `snapshot_id` | INTEGER | 是 | 外键，关联 `snapshots.id` |
| `component_name` | TEXT | 是 | 组件名 |
| `component_version` | TEXT | 是 | 组件精确版本（取自 lockfile） |
| `ecosystem` | TEXT | 是 | 生态：npm / pypi |
| `osv_id` | TEXT | 是 | OSV 漏洞 ID |
| `summary` | TEXT | 否 | 漏洞摘要 |
| `severity` | TEXT | 否 | 严重级别，缺失为 unknown |
| `fixed_version` | TEXT | 否 | 修复版本，没有则为 NULL |
| `osv_url` | TEXT | 否 | 漏洞详情链接 |

## 4.4 核心 API 接口设计

| 接口路径 | 请求方式 | 功能说明 | 核心请求参数 | 预期返回 |
| :--- | :--- | :--- | :--- | :--- |
| `/api/v1/projects` | `GET` | 查询项目列表（含最近扫描摘要） | 无 | JSON 列表 `{"items": [...]}` |
| `/api/v1/projects` | `POST` | 添加项目 | `name`（可选）、`path`、`ecosystem` | 新增后的项目 |
| `/api/v1/projects/{id}` | `DELETE` | 删除项目及其快照、命中 | 路径参数 `id` | 204 无内容 |
| `/api/v1/projects/{id}/scan` | `POST` | 扫描项目：生成 SBOM、匹配漏洞、写入快照 | 路径参数 `id` | 扫描结果摘要（snapshot_id、status、component_count、vuln_count） |
| `/api/v1/projects/{id}/snapshots` | `GET` | 查询某项目的快照历史 | 路径参数 `id` | JSON 列表 |
| `/api/v1/reports/impact` | `GET` | 查询影响面报告（默认取各项目最新快照） | 查询参数 `project_id`、`severity`、`osv_id`、`component` | 汇总 + 受影响项列表 |
| `/api/v1/reports/vulns/{osv_id}` | `GET` | 查询单个漏洞的详情与受影响项目 | 路径参数 `osv_id` | 漏洞详情 |

---

# 5. 系统实现

## 5.1 核心界面展示

### （1）系统主界面 / 项目列表

系统主界面是项目列表页（`/`）。顶部表单填写本地项目路径、生态（npm / pip）与可选名称即可接入项目；下方卡片展示每个项目的名称、路径、生态、最近扫描时间、状态、组件数和漏洞命中数，并提供「扫描」「查看快照」「删除（二次确认）」操作。图中是两条真实数据：Files2Picture（npm）解析出 143 个组件、命中 24 个漏洞，状态为成功；OptioBackend（pip）因 requirements.txt 未锁定精确版本，状态为失败并给出具体原因。

![系统主界面](./assets/01-home.png)

### （2）核心操作界面：影响面报告

影响面报告页（`/report`）默认汇总各项目最新快照中的漏洞命中。顶部给出受影响项目、受影响组件、漏洞数与严重级别分布，图中共 24 条命中（高危 14、中危 8、低危 2）。筛选栏支持按项目、严重级别、漏洞 ID、组件名组合筛选，结果由服务端返回；列表按严重级别排序，每条显示 OSV ID、摘要、修复版本（没有则显示暂无修复版本）、OSV 详情链接以及受影响的项目、组件与版本。汇总数字随筛选条件变化，页面在数字下方标注了各自口径。

![影响面报告](./assets/02-demo.png)

### （3）漏洞详情展开

点击任意一条漏洞会调用 `GET /api/v1/reports/vulns/{osv_id}`，在列表内展开该漏洞在全部项目最新快照中的受影响项与修复版本。例如 `@vue/server-renderer` 3.5.39 命中 GHSA-g2v6-rqmx-r4w6，页面给出修复版本 3.5.42，可直接作为升级依据。

![漏洞详情展开](./assets/03-report.png)

### （4）快照历史

快照历史页（`/projects/:id/snapshots`）按时间倒序展示单个项目的每次扫描记录，包括扫描时间、状态、组件数、漏洞数与失败原因。每次扫描新增一条快照、旧快照保留，因此可以回看漏洞是新增还是已修复，刷新页面后数据仍然存在。

![快照历史](./assets/04-snapshots.png)

## 5.2 核心功能代码说明

核心闭环由扫描接口 `POST /api/v1/projects/{id}/scan` 串起来，以下为 `backend/app/api/projects.py` 中的实际实现：

```python
@router.post("/projects/{project_id}/scan")
def scan_project(project_id: int):
    project = models.get_project(project_id)
    if not project:
        raise HTTPException(status_code=404, detail="项目不存在")
    try:
        components = sbom.parse_components(project["path"], project["ecosystem"])
    except sbom.SbomError as exc:
        snapshot = models.create_snapshot(project_id, "failed", [], str(exc))
        return {
            "snapshot_id": snapshot["id"],
            "status": "failed",
            "component_count": 0,
            "vuln_count": 0,
            "error": str(exc),
            "warning": None,
        }
    warning: str | None = None
    if osv.snapshot_available(project["ecosystem"]):
        hits = osv.match_components(components)
    else:
        hits = []
        warning = "本地 OSV 快照缺失，请先准备 OSV 快照；本次未执行漏洞匹配"
    snapshot = models.create_snapshot(project_id, "success", components)
    models.add_hits(snapshot["id"], hits)
    return {
        "snapshot_id": snapshot["id"],
        "status": "success",
        "component_count": len(components),
        "vuln_count": len(hits),
        "error": None,
        "warning": warning,
    }
```

**实现说明**：接口输入是路径参数 `project_id`。先按 id 取项目，不存在返回 404；再调用 `sbom.parse_components` 解析项目目录下的 lockfile 或 requirements.txt 生成组件列表，解析失败（如缺少依赖文件、requirements.txt 没有 `name==version` 精确固定版本）时不抛 500，而是写入一条 `status=failed` 的快照并返回 200 与可读的 `error`，页面据此提示用户。解析成功后检查本地 OSV 快照是否可用：可用时调用 `osv.match_components` 用索引匹配组件版本范围，得到命中列表与最小修复版本；不可用时命中为空并在 `warning` 中提示先准备快照。最后把本次组件列表写入 `snapshots.components_json`、把命中写入 `vulnerability_hits`（通过 `snapshot_id` 关联），返回快照 id、组件数、命中数与警告信息。整个流程同步完成，不依赖外网。

---

# 6. 部署或运行说明

## 6.1 运行环境要求

- **操作系统**：Windows（PowerShell 7 实测）/ macOS / Linux
- **运行环境**：Python 3.11 及以上（实测 3.13.14），使用 uv 管理依赖；Node.js 20 及以上（实测 26.15.1），使用 pnpm 12 及以上（实测 12.4.1）
- **数据库**：SQLite（Python 内置，无需单独安装），数据文件默认写到仓库根目录的 `data/sbom_impact.db`，不纳入版本管理
- **漏洞数据**：本地 OSV 快照目录（npm 与 PyPI 两个子目录的 OSV JSON 文件），只读、离线使用；首次运行需执行脚本生成紧凑索引，索引默认写到快照目录同级的 `osv-index/`
- **浏览器**：支持 ES2020 的现代浏览器（Chrome / Edge / Firefox）

## 6.2 安装与启动步骤

以下命令与仓库 README 和 AGENTS.md 保持一致，在仓库根目录执行。先确认 `uv`、`node`、`pnpm` 已在命令行中可用（本机通过环境脚本激活，等价于把它们加入 PATH）。

```powershell
# 1. 克隆仓库并进入项目目录
git clone https://github.com/ProjectNyaser/sbom-impact.git
cd sbom-impact

# 2. 准备本地 OSV 快照（npm 与 PyPI 两个子目录），默认放在仓库根目录的 data/osv-snapshot
#    如放在其他位置，用环境变量指向它（相对路径按仓库根目录解析）：
#    $env:OSV_SNAPSHOT_DIR = 'data/osv-snapshot'

# 3. 安装后端依赖并生成 OSV 紧凑索引（一次性，npm 约 4–5 分钟、PyPI 约 30 秒）
cd backend
uv sync
uv run python scripts/build_osv_index.py

# 4. 启动后端（监听 127.0.0.1:8000，保持该终端运行）
uv run uvicorn app.main:app --reload

# 5. 另开一个终端启动前端（监听 127.0.0.1:5173，/api 代理到 127.0.0.1:8000）
cd frontend
pnpm install
pnpm dev
```

补充说明：

- 后端测试：`cd backend && uv run pytest`（44 个用例）；前端生产构建：`cd frontend && pnpm build`。
- 数据库路径可用环境变量 `DATABASE_URL=sqlite:///...` 覆盖；索引目录可用 `OSV_INDEX_DIR` 或脚本参数 `--index-dir` 覆盖，`--force` 强制重建。
- 如果 OSV 快照缺失，扫描仍会生成组件快照，但返回 `warning` 提示未做漏洞匹配，页面会以提示条展示。

## 6.3 访问地址与演示账号

- **前端访问地址**：`http://localhost:5173`
- **后端接口文档**：`http://localhost:8000/docs`（Swagger UI，可直接调试各接口）；健康检查 `http://127.0.0.1:8000/api/v1/health`
- **演示账号**：MVP 无需登录，打开页面即用；首次使用在项目列表页添加本地项目路径并选择生态，点击「扫描」即可查看影响面报告。

---

# 7. 总结

## 7.1 MVP 完成情况

截至实训结束，MVP 的三项核心功能全部落地并跑通「接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议」闭环：

- **F1 项目接入与 SBOM 生成**：支持添加本地项目目录（解析为绝对路径并按路径去重），npm 解析 `package-lock.json`（v1 / v3）与 `pnpm-lock.yaml`（v6 / v9），pip 解析 `requirements.txt`、`uv.lock` 与 `pyproject.toml` 中的精确固定版本，生成 CycloneDX components 存入快照；解析失败写入 failed 快照并保留可读原因。
- **F2 漏洞匹配与影响面分析**：读取本地 npm 与 PyPI 的 OSV 快照，按包名与版本范围（semver / PEP 440）匹配，给出最小修复版本；严重级别优先取 OSV 的 database_specific，其次由 CVSS 向量计算；同一漏洞按项目、组件、漏洞三级聚合。
- **F3 影响面报告与升级建议**：报告页支持按项目、严重级别、漏洞 ID、组件名组合筛选，漏洞详情可展开，快照历史按项目回看；SQLite 持久化，刷新页面数据仍在。
- **真实数据验证**：对 Files2Picture（npm，143 个组件）扫描命中 24 条漏洞（高危 14、中危 8、低危 2），使用索引后匹配耗时约 0.01 秒；对 OptioBackend（pip）扫描时因 requirements.txt 未锁定精确版本返回失败与明确提示，符合设计预期。
- **质量保障**：后端 44 个 pytest 用例覆盖 lockfile 解析、版本边界、CVSS 分级、索引构建与 7 个接口；前端经浏览器走查三个页面与添加、扫描、筛选、删除流程。

同时也要诚实说明不足：系统为单机单用户，无账号与权限；扫描为同步执行，没有任务队列；报告汇总只统计当前筛选结果；PyPI 侧只接受精确固定版本，不做范围解析；OSV 快照需要用户自行离线准备，未实现自动更新；前端尚无自动化测试。

## 7.2 后续改进方向（向完整版毕业设计演进）

结合开发中实际踩到的坑，后续可以从以下方向扩展：

1. **OSV 数据规模与增量更新**：原始快照包含 23 万余个 npm 记录与 2.7 万余个 PyPI 记录，直接扫描目录建索引耗时约 4 分钟，因此实现了 `scripts/build_osv_index.py` 编译成按包名分组的 SQLite 紧凑索引（npm 约 45 MB、PyPI 约 32 MB），扫描时只查索引。后续可基于 OSV 的 modified 时间戳做增量更新，或改为后台定时同步。
2. **依赖版本解析**：`requirements.txt` 未锁定版本时当前直接报错并提示先 `pip freeze` / `pip-compile`，后续可接入本地解析器（如 uv 或 pip-tools）在离线条件下生成锁定版本后再匹配。
3. **开发与交付流程**：开发中发现本地 Git 提交通道对尚未推送到远端的分支会报 Branch not found，因此本地 worktree 分支改用带签名的本地提交、合并时再 cherry-pick 回 main，保留了按天小步提交的历史。
4. **功能扩展**：账号体系与基础权限、定时扫描与告警推送、报告导出（CSV / PDF）、运行时可达性分析、自动生成修复 PR、更多语言生态，以及前端组件测试与公网部署。
