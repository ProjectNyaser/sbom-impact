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

本系统把多个本地项目的依赖解析为统一格式的 SBOM（CycloneDX），与本地 OSV 漏洞数据匹配，在一个桌面窗口里给出影响面报告与升级建议。实际价值包括：把分散在各工具里的扫描结果汇总成统一视图，省去逐个仓库手工对照；每次扫描留下快照，可追溯漏洞是新增还是已修复；报告直接回答哪些项目受影响、受哪个漏洞影响、升到哪个版本能修，帮助确定修复优先级；全程离线，不依赖云端服务，适合个人开发者和小团队。

## 2.3 主要完成的工作（MVP 范围）

本项目采用 AI-Native 方式开发，在 7 天内完成了最小可行产品（MVP）与本论文第一版，主要完成以下工作：

1. 完成核心需求分析与系统设计；
2. 实现核心业务闭环（项目接入与 SBOM 生成、漏洞匹配与影响面分析、影响面报告与升级建议）；
3. 实现本地数据持久化存储（数据库：SQLite），重新打开应用数据不丢失；
4. 完成系统本地运行验证与文档归档。

> **暂未实现（后续完整版扩展）**：账号体系与权限、自动提交修复 PR、运行时可达性分析、私有仓库扫描、模型调用与 AI 自动修复、定时扫描与告警推送；项目现已内置 16 个 OSV 包管理生态的组件与按需索引能力，不再限定为 npm / pip 两个生态，但尚未覆盖 OSV 之外的非包管理生态与私有源。

---

# 3. 系统分析

## 3.1 目标用户

- **个人开发者 / 项目维护者**：同时维护多个本地项目，npm 与 pip 混用，需要快速判断哪些项目受某漏洞影响、先修哪个。
- **小团队技术负责人**：需要向团队或上级交代依赖风险，需要一份可筛选的影响面报告。

## 3.2 核心功能需求

| 编号 | 功能模块 | 功能描述（MVP 最低要求） | 优先级 |
| :--- | :--- | :--- | :--- |
| F1 | 项目接入与 SBOM 生成 | 添加本地项目目录并从生态注册表选择生态（内置 16 个 OSV 包管理生态，覆盖 npm / pip / Maven / Go / crates.io / RubyGems / Packagist / NuGet / Hex / Pub / SwiftURL / GitHub Actions / CRAN / Hackage / opam / Julia），解析依赖声明文件，生成 CycloneDX 格式 SBOM 并入库 | 必须 |
| F2 | 漏洞匹配与影响面分析 | 用本地 OSV 漏洞快照与按生态独立的紧凑 SQLite 索引匹配 SBOM 中的组件与版本，按项目、组件、漏洞三级聚合影响面 | 必须 |
| F3 | 影响面报告、升级建议与漏洞库 | 四页桌面界面（项目、影响面报告、快照历史、漏洞库）展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选、历史记录以及快照下载、索引构建与增量同步 | 必须 |

## 3.3 核心业务流程

```mermaid
flowchart TD
    A[启动桌面应用] --> L[漏洞库页: index fetch / build / update / list]
    L -->|全量或增量同步| OSV[(本地 OSV 快照与各生态 SQLite 索引)]
    L --> B[项目列表]
    B -->|添加项目| C[填写本地项目路径并从 16 个生态注册表选择生态]
    C --> D[点击扫描]
    D --> E[解析依赖声明文件]
    E --> F[生成 CycloneDX 格式 SBOM]
    F --> G[(SQLite 项目与快照表)]
    G --> H[与本地 OSV 漏洞索引匹配]
    H --> I[(SQLite 漏洞命中表)]
    I --> J[影响面报告页]
    J --> K[按项目 组件 漏洞 严重级别筛选]
    K --> I
    J -->|重新打开应用| G
```

---

# 4. 系统设计

## 4.1 整体架构设计

本项目是一个纯 Go + MyGO 单机桌面应用：没有独立的后端进程，不监听任何网络端口。默认窗口由 MyGO 的 `ui` 包直接绘制，`--webview` 可选 WebView 模式承载嵌入页面。技术栈如下：

- **桌面框架**：MyGO（`github.com/egoist/mygo`，原生 UI；可选 WebView）
- **开发语言**：Go 1.27+（纯 Go，无 cgo）
- **生态组件**：`desktop/internal/ecosystem/` 注册表，内置 16 个 OSV 包管理生态的解析、归一化、版本比较与 PURL
- **数据库**：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- **漏洞数据**：不随分发包携带；运行期通过 `index fetch / update` 从 OSV 官方数据源按生态拉取快照（首次 `all.zip`，之后流式增量与周期全量 diff）并生成每生态一份紧凑 SQLite 索引

```mermaid
flowchart TB
    User([用户]) --> Win[MyGO 窗口]
    Win -->|默认| UI[原生 UI internal/nativeui 四页]
    Win -->|--webview| Web[嵌入页面]
    Web -->|api 自定义协议 /api/v1| API[接口层 internal/api]
    UI --> S[服务层 internal/service]
    UI --> SYNC[漏洞库页 / index fetch-build-update-list]
    SYNC --> OSV[(本地 OSV 快照与各生态索引)]
    API --> S
    S --> P[逻辑层 sbom 解析 / osv 匹配 / report 聚合]
    P --> ECO[internal/ecosystem 生态注册表与 16 个解析器]
    P --> D[数据层 internal/store]
    P --> OSV
    D --> DB[(SQLite 业务库)]
```

## 4.2 功能模块划分

- **界面模块**：MyGO 原生 UI 四个页面（`desktop/internal/nativeui/`）：项目列表、影响面报告、快照历史、漏洞库（数据 / 索引）；项目、漏洞、快照三类列表用 `ui.List` 虚拟化，文本筛选 300ms 防抖，扫描在后台 goroutine 异步执行并在切页/关窗时丢弃回调。漏洞库页列出全部内置生态的快照/索引状态，提供「下载快照」「构建索引」「一键更新」与「刷新状态」，任务在 goroutine 中执行、显示进度、禁用重入、完成后刷新；无可用索引时项目页显示提示与跳转按钮。可选的 WebView 模式通过 `api` 自定义协议访问 `/api/v1`。
- **服务与接口层**：`internal/service/` 负责项目添加（从注册表校验生态）、扫描、删除，原生 UI 与接口层共用；`internal/api/` 提供与接口契约一致的 `/api/v1` 七个接口（`--webview` 模式）。
- **逻辑层**：`internal/ecosystem/` 注册表与 16 个生态组件（解析、规范化、版本比较、PURL）；`internal/sbom/` 调用注册表生态组件生成 SBOM；`internal/osv/` 负责漏洞匹配、严重级别、索引构建、快照下载、流式增量与周期全量 diff；`internal/report/` 负责影响面聚合。
- **数据层与索引 CLI**：`internal/store/` 通过 `modernc.org/sqlite` 读写项目、快照、漏洞命中三张表，并在打开旧库时自动迁移 npm/pypi CHECK 约束；`internal/osvindex/` 与 `cmd/osvindex/` 实现 `index fetch / build / update / list`（与 `sbom-impact.exe` 等价，同一入口编译的控制台版）。

## 4.3 数据库表结构设计

### 表 1：`projects`（项目）

| 字段名 | 类型 | 是否必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | 是 | 主键，自增 |
| `name` | TEXT | 是 | 项目显示名，默认取目录名 |
| `path` | TEXT | 是 | 本地项目绝对路径，唯一 |
| `ecosystem` | TEXT | 是 | 生态注册表 id：npm / pypi / maven / go / crates.io / rubygems / packagist / nuget / hex / pub / swifturl / github-actions / cran / hackage / opam / julia（旧库的 npm/pypi CHECK 在打开时自动迁移） |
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
| `ecosystem` | TEXT | 是 | 生态注册表 id（与 `projects.ecosystem` 相同，如 npm / pypi / maven / go / crates.io / ...，不再只限 npm/pypi） |
| `osv_id` | TEXT | 是 | OSV 漏洞 ID |
| `summary` | TEXT | 否 | 漏洞摘要 |
| `severity` | TEXT | 否 | 严重级别，缺失为 unknown |
| `fixed_version` | TEXT | 否 | 修复版本，没有则为 NULL |
| `osv_url` | TEXT | 否 | 漏洞详情链接 |

**OSV 紧凑索引（每生态一份 `data/osv-index/<id>.sqlite`）**：`format_version=1`，包含 `meta`（`format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`watermark`、`full_diff_at`）、`vulns(pkg, osv_id, entry)`、`file_state(id, modified)` 以及索引 `idx_vulns_osv_id`。其中 `vulns` 保存按包名聚合的漏洞范围 JSON；`file_state` 保存每个 OSV ID 上次同步时的 modified 时间，用于流式增量状态与周期全量 diff；`withdrawn` 非空记录不写入索引。

## 4.4 核心接口设计

WebView 模式经 MyGO 的 `api` 自定义协议提供以下接口（路径前缀 `/api/v1`，Windows 下为 `http://api.localhost/api/v1`，不监听本地端口）；原生 UI 直接调用 `internal/service`，两类界面的行为与返回结构一致。

| 接口路径 | 请求方式 | 功能说明 | 核心请求参数 | 预期返回 |
| :--- | :--- | :--- | :--- | :--- |
| `/api/v1/projects` | `GET` | 查询项目列表（含最近扫描摘要） | 无 | JSON 列表 `{"items": [...]}` |
| `/api/v1/projects` | `POST` | 添加项目 | `name`（可选）、`path`、`ecosystem` | 201，新增后的项目 |
| `/api/v1/projects/{id}` | `DELETE` | 删除项目及其快照、命中 | 路径参数 `id` | 204 无内容 |
| `/api/v1/projects/{id}/scan` | `POST` | 扫描项目：生成 SBOM、匹配漏洞、写入快照 | 路径参数 `id` | 扫描结果摘要（snapshot_id、status、component_count、vuln_count、error、warning） |
| `/api/v1/projects/{id}/snapshots` | `GET` | 查询某项目的快照历史 | 路径参数 `id` | JSON 列表 `{"items": [...]}` |
| `/api/v1/reports/impact` | `GET` | 查询影响面报告（默认取各项目最新快照） | 查询参数 `project_id`、`severity`、`osv_id`、`component` | 汇总 + 受影响项列表 |
| `/api/v1/reports/vulns/{osv_id}` | `GET` | 查询单个漏洞的详情与受影响项目 | 路径参数 `osv_id` | 漏洞详情 |

返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一为 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`；本地 OSV 快照与索引都缺失时扫描仍返回 200，`status: "success"`、`vuln_count: 0`，`warning` 提示该生态本地索引未准备，可运行 `index fetch` 下载快照并用 `index build` 构建索引。

---

# 5. 系统实现

## 5.1 核心界面展示

### （1）系统主界面 / 项目列表

系统默认启动 MyGO 原生 UI，而不是 WebView。窗口顶部有四个页签：「项目」「影响面报告」「快照历史」「漏洞库」。项目列表页上方是添加表单：填写本地项目路径、从注册表读取的 16 个生态中选择生态（npm / pip / Maven / Go / crates.io / ...），项目名称可留空（默认取目录名）；下方卡片展示每个项目的名称、生态、路径（等宽字体底框，长路径中间省略）、最近扫描状态、组件数与漏洞命中数，并提供「扫描」「查看快照」「删除（二次确认）」操作。没有任何可用生态索引时，页面会显示「本地 OSV 漏洞库尚未准备」提示和「前往漏洞库」按钮。图中是两条真实数据：Files2Picture（npm）解析出 143 个组件、命中 25 个漏洞，状态为成功；OptioBackend（pip）因 requirements.txt 未锁定精确版本而失败，卡片直接给出具体原因。

![系统主界面](./assets/01-home.png)

### （2）核心操作界面：影响面报告

切换到影响面报告页，默认汇总各项目最新快照中的漏洞命中。顶部给出受影响项目、受影响组件、漏洞数与严重级别分布，图中共 25 条命中（高危 14、中危 9、低危 2）。筛选栏支持按项目、严重级别、漏洞 ID、组件名组合筛选，文本输入 300ms 防抖；结果列表用 `ui.List` 虚拟化，按严重级别排序，每条显示 OSV ID、严重级别、摘要、修复版本（没有则显示暂无修复版本）、详情链接以及受影响的项目、组件与版本，并可点击「详情」。汇总数字随筛选条件变化，页面在数字下方标注各自口径。

![影响面报告](./assets/02-demo.png)

### （3）漏洞详情展开

点击任意一条漏洞的「详情」按钮，会在原位置展开该漏洞在全部项目最新快照中的受影响项与修复版本，再次点击可收起。例如图中展开的是第一条 `nanoid` 漏洞：Files2Picture 中 `nanoid` 3.3.15 命中 GHSA-28wg-ghj8-5hjv，页面给出修复版本 3.3.16、严重级别与详情链接，可直接作为升级依据。

![漏洞详情展开](./assets/03-report.png)

### （4）快照历史

快照历史页默认在「全部项目」下按时间倒序汇总所有项目的每次扫描记录，并在「项目」列标出归属；在上方选择具体项目后只显示该项目的记录（带生态徽章与路径）。每条记录包括扫描时间、状态、组件数、漏洞数与失败原因。图中 Files2Picture 先后扫描五次，留下五条成功记录（143 个组件；更新 OSV 快照前四次为 24 个漏洞命中，更新后最近一次为 25 个）。每次扫描新增一条快照、旧快照保留，因此可以回看漏洞是新增还是已修复，重新打开应用后数据仍然存在。

![快照历史](./assets/04-snapshots.png)

### （5）漏洞库（数据 / 索引）

第四个页签「漏洞库」列出全部 16 个内置生态的 OSV 快照与索引状态：快照列显示已下载 JSON 文件数或「未下载」，索引列显示可读条数与体积或「未构建」，状态列显示「就绪」「缺索引」「缺快照」。每行提供「下载快照」「构建索引」按钮，页头提供「一键更新」与「刷新状态」；任务在后台 goroutine 执行，界面显示进度文本，按钮禁用防重入，完成后自动刷新状态，失败时直接显示错误信息。图中临时数据目录已准备 Maven、Go、crates.io 三个生态（就绪），其余生态为缺快照；官方 npm 单生态 all.zip 约 226 MB，其余 15 个生态合计不足 100 MB，因此默认全量管理，不提供勾选启用开关。

![漏洞库页](./assets/05-library.png)

## 5.2 核心功能代码说明

核心闭环由 `desktop/internal/service/service.go` 的 `ScanProject` 串起来：原生 UI 的后台扫描与 WebView 模式下的 `POST /api/v1/projects/{id}/scan` 都调用它。以下摘录函数体中段的 30 行（开头按 id 查项目与结尾写入命中记录略）：

```go
	components, parseErr := sbom.ParseComponents(project.Path, project.Ecosystem)
	if parseErr != nil {
		message := parseErr.Error()
		snapshot, err := st.CreateSnapshot(project.ID, "failed", []byte("[]"), 0, &message)
		if err != nil {
			return ScanResult{}, err
		}
		return ScanResult{SnapshotID: snapshot.ID, Status: "failed", Error: &message}, nil
	}

	var warning *string
	hits := []osv.Hit{}
	if osv.SnapshotAvailable(project.Ecosystem) {
		hits, err = osv.MatchComponents(components)
		if err != nil {
			return ScanResult{}, err
		}
	} else {
		text := MissingOSVWarning
		warning = &text
	}

	payload, err := json.Marshal(components)
	if err != nil {
		return ScanResult{}, err
	}
	snapshot, err := st.CreateSnapshot(project.ID, "success", payload, len(components), nil)
	if err != nil {
		return ScanResult{}, err
	}
```

**实现说明**：`ScanProject` 的输入是项目 id，开头调用 `st.GetProject` 取项目，不存在时返回「项目不存在」。首先调用 `sbom.ParseComponents`，由 `ecosystem.Get(project.Ecosystem)` 取出该生态组件，调用其 `Parse` 解析项目目录下的 lockfile 或清单生成组件列表（npm 支持 `package-lock.json` 与 `pnpm-lock.yaml`，pip 支持 `requirements.txt`、`uv.lock` 与 `pyproject.toml` 中的精确固定版本，其余生态的入口文件见 4.2 与 README）。解析失败时不抛 500 或中断界面，而是写入一条 `status=failed` 的快照并返回可读的 `error`（例如 OptioBackend 的「requirements.txt 中没有 name==version 精确固定的依赖」），页面据此展示失败原因。解析成功后检查该生态的本地 OSV 数据是否可用：可用时调用 `osv.MatchComponents` 优先查询紧凑 SQLite 索引（缺失时回退原始快照），按包名与由该生态组件提供的比较器（semver / PEP 440 / ComparableVersion 等）匹配版本范围，得到命中列表与最小修复版本；不可用时命中为空，并在 `warning` 中写入 `MissingOSVWarning` 提示前往漏洞库下载快照并构建索引。随后把组件列表 `json.Marshal` 后写入 `snapshots.components_json`，把每条命中转换为 `store.HitInput`，通过 `st.AddHits(snapshot.ID, hitInputs)` 关联到本次快照，最后返回快照 id、状态、组件数、命中数与警告。整个流程只读本地文件与 SQLite，不访问外网；原生 UI 在后台 goroutine 调用它，完成后回到主线程更新界面，切页或关窗时丢弃回调。

漏洞数据的下载与索引维护在 `internal/osv/fetch.go`、`index.go`、`update.go`：`FetchEcosystem` 下载并安全解压 `all.zip`（拒绝 `..`、绝对路径等穿越条目，跳过 withdrawn 非空记录）；`UpdateEcosystem` 首次调用前者全量建索引并用完整 `modified_id.csv` 初始化 `file_state` 与 `watermark`，之后默认流式读取 CSV、遇到时间严格小于水位线即停并关闭响应，仅对时间不早于水位线的记录按 `osv_id` 删旧插新，距上次全量 diff 满 7 天或传 `--full-diff` 时改为完整 CSV 对比并删除远端已不存在的条目。`internal/ecosystem` 的注册表让这些流程按 id 遍历生态，不写死 npm / PyPI。

---

# 6. 部署或运行说明

## 6.1 运行环境要求

- **操作系统**：Windows（实测 Windows 11 + PowerShell 7）；`desktop/scripts/build.ps1` 为 PowerShell 脚本
- **运行环境**：预构建的单个 `sbom-impact.exe`（Windows GUI 子系统，`-ldflags "-H=windowsgui"`）直接运行，不带控制台窗口，不需要安装 Go、Node.js 或其他运行时；同一个可执行文件带 `index` 子命令时照常写继承的 stdout 并返回退出码（PowerShell 对 GUI 子系统程序默认不等待，命令末尾接 `| Out-String` 即可等待并拿到输出与退出码）；从源码构建（执行 `build.ps1`，会重建嵌入的前端资源并编译 exe）需要 Go 1.27 及以上（实测 1.27.5）、Node.js 20+ 与 pnpm
- **数据库**：SQLite 由纯 Go 驱动 `modernc.org/sqlite` 编译进 exe，无需单独安装；数据文件默认写到仓库根目录的 `data/sbom_impact.db`，不纳入版本管理
- **漏洞数据**：不随分发包携带；运行期从 OSV 官方数据源按生态拉取快照与增量，快照目录为 `data/osv-snapshot/<OSVName>/`，紧凑索引为 `data/osv-index/<id>.sqlite`，均为本地读写、扫描时不联网
- **图形环境**：默认原生 UI 由 MyGO 直接绘制，不依赖浏览器或 WebView；`--webview` 模式在 Windows 上依赖系统 WebView2 Runtime

## 6.2 安装与启动步骤

以下命令与仓库 README 和 AGENTS.md 保持一致，在仓库根目录执行：

```powershell
# 1. 克隆仓库并进入项目目录
git clone https://github.com/ProjectNyaser/sbom-impact.git
cd sbom-impact

# 2. 可选：从源码构建（嵌入前端资源并编译 exe，输出 desktop/dist/sbom-impact.exe）
#    需要 Go 1.27+、Node.js 20+ 与 pnpm；直接使用预构建 exe 可跳过此步
pwsh -File desktop/scripts/build.ps1

# 3. 准备本地 OSV 数据（默认目录 data/osv-snapshot 与 data/osv-index）
#    全量下载全部内置生态的快照并建索引（约 350 MB，耗时取决于网络）
#    注意：PowerShell 下命令末尾接 | Out-String，才会等窗口版 exe 结束并捕获输出
desktop\dist\sbom-impact.exe index fetch --ecosystem all
desktop\dist\sbom-impact.exe index build --ecosystem all

#    或只准备某个生态
desktop\dist\sbom-impact.exe index fetch --ecosystem maven,go,crates.io
desktop\dist\sbom-impact.exe index build --ecosystem maven,go,crates.io

#    之后日常增量更新：默认轻量增量（流式读 modified_id.csv 到水位线早停），
#    距上次全量对比满 7 天自动走完整 CSV diff；--force / --full 强制全量重建
desktop\dist\sbom-impact.exe index update --ecosystem all

#    查看各生态快照与索引状态
desktop\dist\sbom-impact.exe index list

# 4. 运行（默认原生 UI，不启动 WebView、不监听端口）
desktop\dist\sbom-impact.exe

#    可选：WebView 模式（静态资源与 /api/v1 都经 MyGO 自定义协议，同样不监听端口）
desktop\dist\sbom-impact.exe --webview
```

补充说明：

- 单一可执行文件：`sbom-impact.exe` 按 Windows GUI 子系统构建，窗口模式无控制台；`index` 子命令照常写继承的 stdout 并返回退出码，PowerShell 下在命令末尾接 `| Out-String`（或 `| Out-Host`）即可等待并捕获输出。
- 桌面端测试：`cd desktop && go test ./...`；静态检查：`go vet ./...`。
- 图形界面也提供同一套能力：第四个页签「漏洞库」列出 16 个生态的快照/索引状态，可单生态或使用「一键更新」执行增量更新，任务在后台 goroutine 运行并显示进度，完成后自动刷新。
- 数据库路径可用环境变量 `DATABASE_URL=sqlite:///...` 覆盖；快照与索引目录可用 `OSV_SNAPSHOT_DIR` / `OSV_INDEX_DIR` 或 `--snapshot-dir` / `--index-dir` 指定；`SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 如果某个生态的快照与索引都缺失，扫描仍会生成组件快照，但返回 `warning` 提示该生态索引未准备，界面以提示条展示并提供前往漏洞库的入口。

## 6.3 访问方式与演示账号

- **访问方式**：无需浏览器与端口地址，双击 `desktop\dist\sbom-impact.exe` 打开 MyGO 窗口即用；`--webview` 模式也不监听端口，页面经 MyGO 的 `mygo` 方案加载，接口经 `api` 自定义协议访问（Windows 下为 `http://api.localhost`）。
- **演示账号**：MVP 无需登录，打开窗口即用；首次使用先到「漏洞库」页下载快照并构建索引（或使用 `index fetch / build`），再到项目列表页添加本地项目路径与生态，点击「扫描」即可查看影响面报告与快照历史。

---

# 7. 总结

## 7.1 MVP 完成情况

截至实训结束，MVP 的三项核心功能全部落地并跑通「接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议」闭环：

- **F1 项目接入与 SBOM 生成**：支持添加本地项目目录（解析为绝对路径并按路径去重），新增 `internal/ecosystem` 注册表与 16 个内置生态组件：npm、PyPI、Maven、Go、crates.io、RubyGems、Packagist、NuGet、Hex、Pub、SwiftURL、GitHub Actions、CRAN、Hackage、opam、Julia；各组件负责解析 lockfile 或清单（如 `pom.xml`、`go.mod`、`Cargo.lock`、`Gemfile.lock`、`composer.lock`、`packages.lock.json` / `packages.config`、`mix.lock`、`pubspec.lock`、`Package.resolved`、workflow 的 `uses:`、`renv.lock`、`cabal.project.freeze`、opam 锁定文件、`Manifest.toml`，npm 与 pip 兼容原有格式），生成 CycloneDX components 存入快照；解析失败写入 failed 快照并保留可读原因。
- **F2 漏洞匹配与影响面分析**：按生态从 OSV 官方数据源拉取快照（`index fetch`，`all.zip` 解压出 JSON）并生成每生态一份紧凑 SQLite 索引，按注册表 `OSVName` 与 `MatchOSV` 匹配记录（Packagist 接受带源前缀）；按包名与该生态版本比较器（semver、PEP 440、Maven ComparableVersion、RubyGems、NuGet 等）匹配版本范围，给出最小修复版本；索引跳过 withdrawn 记录，严重级别优先取 OSV 的 database_specific，其次由 CVSS 向量计算；同一漏洞按项目、组件、漏洞三级聚合。
- **F3 影响面报告与升级建议**：桌面界面默认原生 UI、`--webview` 可选；原生 UI 四个页签（项目、影响面报告、快照历史、漏洞库），报告支持按项目、严重级别、漏洞 ID、组件名组合筛选（文本 300ms 防抖），漏洞详情原位展开，快照历史按项目回看；项目、漏洞、快照三类列表虚拟化，扫描在后台 goroutine 异步执行并在切页/关窗时丢弃回调；漏洞库页展示 16 个生态的快照/索引状态，支持下载快照、构建索引、一键增量更新、刷新状态，任务中禁用按钮并显示进度与错误；SQLite 持久化，重新打开应用数据仍在。
- **真实数据验证**：对 Files2Picture（npm，143 个组件）扫描命中 25 条漏洞（高危 14、中危 9、低危 2；更新 OSV 快照前为 24 条，与早期参考实现逐字段一致，更新后新增一条）；对 OptioBackend（pip）扫描时因 requirements.txt 未锁定精确版本返回失败与明确提示；新增生态真实扫描：optio-server（Maven，4 组件 0 命中）、bookshop（Maven，6 组件 1 命中）、RoboCopyGUI（crates.io，434 组件 16 命中）、ntqq-signsrv（crates.io，81 组件 4 命中）、sbom-impact desktop（Go，26 组件 3 命中）；真实拉取并构建 Maven（7267 条）、Go（10102 条）、crates.io（3227 条）索引，对 crates.io 实测首次全量后执行轻量增量 0.4 秒且无变更。
- **质量保障**：Go 侧 91 个测试函数覆盖 16 个生态的解析/归一化/版本边界、CVSS 分级、索引构建与增量/全量同步、7 个接口与原生 UI 交互（`ui.NewTester` 覆盖添加→扫描→报告筛选→展开详情→快照→删除，以及列表虚拟化、300ms 防抖、异步扫描取消、漏洞库状态与更新进度）；`go vet` 与 `gofmt` 无告警；两种窗口模式均实机走查通过。

同时也要诚实说明不足：系统为单机单用户，无账号与权限；增量更新需要用户主动触发（命令行或漏洞库页），没有后台定时任务与通知；Maven 仅解析直接依赖，`${prop}`、parent、dependencyManagement 为尽力解析，不处理外部 BOM import 与传递依赖；Go 不执行 `replace`，也不做完整 MVS 求解；各生态只接受其锁文件/清单中可确定的精确版本，PyPI 侧不做范围解析；报告汇总只统计当前筛选结果；界面自动化测试集中在原生 UI，Windows 以外的桌面平台未实机验证。

## 7.2 后续改进方向（向完整版毕业设计演进）

结合开发中实际踩到的坑，后续可以从以下方向扩展：

1. **OSV 数据规模与增量更新**：原始快照包含 23 万余个 npm 记录与 2.7 万余个 PyPI 记录，全量重建索引实测 npm 约 510 秒、PyPI 约 51 秒；现已用按包名聚合的紧凑 SQLite 索引（含 file_state，npm 约 70 MB、PyPI 约 34 MB）与默认轻量增量缓解，无变更时 PyPI 增量实测约 0.5 秒。后续可把增量更新做成后台定时任务并提示有漏洞新增，完善周期全量 diff 的调度与失败恢复。
2. **依赖解析深度**：`requirements.txt` 未锁定版本时当前直接报错并提示先 `pip freeze` / `pip-compile`；Maven 未解析传递依赖与 BOM import，Go 未执行 `replace`，GitHub Actions 仅提取 workflow 的 `uses:` 引用。后续可接入本地解析器（如 uv / pip-tools、Maven 依赖树）在离线条件下生成完整锁定版本后再匹配。
3. **开发与交付流程**：开发中发现本地 Git 提交通道对尚未推送到远端的分支会报 Branch not found，因此本地 worktree 分支改用带签名的本地提交、合并时再 cherry-pick 回 main，保留了按天小步提交的历史。
4. **功能扩展**：账号体系与基础权限、定时扫描与告警推送、报告导出（CSV / PDF）、运行时可达性分析、自动生成修复 PR、OSV 之外的非包管理生态与私有源、原生 UI 的任务队列与取消落库、跨平台打包。
