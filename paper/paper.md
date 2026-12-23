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
| F2 | 漏洞匹配与影响面分析 | 用本地 OSV 漏洞快照（紧凑 SQLite 索引）匹配 SBOM 中的组件与版本，按项目、组件、漏洞三级聚合影响面 | 必须 |
| F3 | 影响面报告与升级建议 | 桌面界面展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选与历史记录 | 必须 |

## 3.3 核心业务流程

```mermaid
flowchart TD
    A[启动桌面应用] --> B[项目列表]
    B -->|添加项目| C[填写本地项目路径与生态 npm 或 pip]
    C --> D[点击扫描]
    D --> E[解析依赖声明文件]
    E --> F[生成 CycloneDX 格式 SBOM]
    F --> G[(SQLite 项目与快照表)]
    G --> H[与本地 OSV 漏洞快照索引匹配]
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
- **数据库**：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- **漏洞数据**：本地 OSV 原始快照与内置 `index` 子命令生成的紧凑 SQLite 索引

```mermaid
flowchart TB
    User([用户]) --> Win[MyGO 窗口]
    Win -->|默认| UI[原生 UI internal/nativeui]
    Win -->|--webview| Web[嵌入页面]
    Web -->|api 自定义协议 /api/v1| API[接口层 internal/api]
    UI --> S[服务层 internal/service]
    API --> S
    S --> P[逻辑层 sbom 解析 / osv 匹配 / report 聚合]
    P --> D[数据层 internal/store]
    D --> DB[(SQLite 数据库)]
    P --> OSV[(本地 OSV 索引与快照)]
```

## 4.2 功能模块划分

- **界面模块**：MyGO 原生 UI 三个页面（`desktop/internal/nativeui/`）：项目列表、影响面报告、快照历史；项目、漏洞、快照三类列表均用 `ui.List` 虚拟化，文本筛选 300ms 防抖，扫描在后台 goroutine 异步执行并在切页/关窗时丢弃回调。可选的 WebView 模式通过 `api` 自定义协议访问 `/api/v1` 接口。
- **服务与接口层**：`internal/service/` 负责项目添加、扫描、删除，原生 UI 与接口层共用；`internal/api/` 提供与接口契约一致的 `/api/v1` 七个接口（`--webview` 模式）。
- **逻辑层**：`internal/sbom/` 解析 lockfile 并生成 SBOM、`internal/osv/` 负责漏洞匹配、严重级别与索引构建、`internal/report/` 负责影响面聚合。
- **数据层**：`internal/store/` 通过 `modernc.org/sqlite` 读写项目、快照、漏洞命中三张表；`internal/osvindex/` 与 `cmd/osvindex/` 是索引构建 CLI（与 exe 的 `index` 子命令等价）。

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

返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一为 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`；本地 OSV 快照与索引都缺失时扫描仍返回 200，`status: "success"`、`vuln_count: 0`，`warning` 提示先准备快照。

---

# 5. 系统实现

## 5.1 核心界面展示

### （1）系统主界面 / 项目列表

系统默认启动 MyGO 原生 UI，而不是 WebView。窗口顶部有「项目」「影响面报告」「快照历史」三个页签。项目列表页上方是添加表单：填写本地项目路径、选择生态（npm / pip），项目名称可留空（默认取目录名）；下方卡片展示每个项目的名称、生态、路径（等宽字体底框，长路径中间省略）、最近扫描状态、组件数与漏洞命中数，并提供「扫描」「查看快照」「删除（二次确认）」操作。图中是两条真实数据：Files2Picture（npm）解析出 143 个组件、命中 24 个漏洞，状态为成功；OptioBackend（pip）因 requirements.txt 未锁定精确版本而失败，卡片直接给出具体原因。

![系统主界面](./assets/01-home.png)

### （2）核心操作界面：影响面报告

切换到影响面报告页，默认汇总各项目最新快照中的漏洞命中。顶部给出受影响项目、受影响组件、漏洞数与严重级别分布，图中共 24 条命中（高危 14、中危 8、低危 2）。筛选栏支持按项目、严重级别、漏洞 ID、组件名组合筛选，文本输入 300ms 防抖；结果列表用 `ui.List` 虚拟化，按严重级别排序，每条显示 OSV ID、严重级别、摘要、修复版本（没有则显示暂无修复版本）、详情链接以及受影响的项目、组件与版本，并可点击「详情」。汇总数字随筛选条件变化，页面在数字下方标注各自口径。

![影响面报告](./assets/02-demo.png)

### （3）漏洞详情展开

点击任意一条漏洞的「详情」按钮，会在原位置展开该漏洞在全部项目最新快照中的受影响项与修复版本，再次点击可收起。例如图中展开的是第一条 `nanoid` 漏洞：Files2Picture 中 `nanoid` 3.3.15 命中 GHSA-28wg-ghj8-5hjv，页面给出修复版本 3.3.16、严重级别与详情链接，可直接作为升级依据。

![漏洞详情展开](./assets/03-report.png)

### （4）快照历史

快照历史页选择项目后，按时间倒序展示该项目的每次扫描记录，包括扫描时间、状态、组件数、漏洞数与失败原因。图中 Files2Picture 连续扫描两次，留下两条成功记录（均为 143 个组件、24 个漏洞命中）。每次扫描新增一条快照、旧快照保留，因此可以回看漏洞是新增还是已修复，重新打开应用后数据仍然存在。

![快照历史](./assets/04-snapshots.png)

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

**实现说明**：`ScanProject` 的输入是项目 id，开头调用 `st.GetProject` 取项目，不存在时返回「项目不存在」。首先调用 `sbom.ParseComponents` 解析项目目录下的 lockfile 或 requirements.txt 生成组件列表（npm 支持 `package-lock.json` 与 `pnpm-lock.yaml`，pip 支持 `requirements.txt`、`uv.lock` 与 `pyproject.toml` 中的精确固定版本）。解析失败时不抛 500 或中断界面，而是写入一条 `status=failed` 的快照并返回可读的 `error`（例如 OptioBackend 的「requirements.txt 中没有 name==version 精确固定的依赖」），页面据此展示失败原因。解析成功后检查该生态的本地 OSV 数据是否可用：可用时调用 `osv.MatchComponents` 优先查询紧凑 SQLite 索引（缺失时回退原始快照），按包名与版本范围（semver / PEP 440）匹配，得到命中列表与最小修复版本；不可用时命中为空，并在 `warning` 中写入 `MissingOSVWarning` 提示先准备快照。随后把组件列表 `json.Marshal` 后写入 `snapshots.components_json`，把每条命中转换为 `store.HitInput`，通过 `st.AddHits(snapshot.ID, hitInputs)` 关联到本次快照，最后返回快照 id、状态、组件数、命中数与警告。整个流程只读本地文件与 SQLite，不访问外网；原生 UI 在后台 goroutine 调用它，完成后回到主线程更新界面，切页或关窗时丢弃回调。

---

# 6. 部署或运行说明

## 6.1 运行环境要求

- **操作系统**：Windows（实测 Windows 11 + PowerShell 7）；`desktop/scripts/build.ps1` 为 PowerShell 脚本
- **运行环境**：预构建的 `sbom-impact.exe` 直接运行，不需要安装 Go、Node.js 或其他运行时；从源码构建（执行 `build.ps1`，会重建嵌入的前端资源并编译 exe）需要 Go 1.27 及以上（实测 1.27.5）、Node.js 20+ 与 pnpm
- **数据库**：SQLite 由纯 Go 驱动 `modernc.org/sqlite` 编译进 exe，无需单独安装；数据文件默认写到仓库根目录的 `data/sbom_impact.db`，不纳入版本管理
- **漏洞数据**：本地 OSV 快照目录（npm 与 PyPI 两个子目录的 OSV JSON 文件），只读、离线使用；用内置 `index` 子命令生成紧凑索引，默认写到快照目录同级的 `osv-index/`
- **图形环境**：默认原生 UI 由 MyGO 直接绘制，不依赖浏览器或 WebView；`--webview` 模式在 Windows 上依赖系统 WebView2 Runtime

## 6.2 安装与启动步骤

以下命令与仓库 README 和 AGENTS.md 保持一致，在仓库根目录执行：

```powershell
# 1. 克隆仓库并进入项目目录
git clone https://github.com/ProjectNyaser/sbom-impact.git
cd sbom-impact

# 2. 准备本地 OSV 快照（npm 与 PyPI 两个子目录），默认放在仓库根目录的 data/osv-snapshot
#    如放在其他位置，用环境变量指向它（相对路径按仓库根目录解析）：
#    $env:OSV_SNAPSHOT_DIR = 'data/osv-snapshot'

# 3. 构建（嵌入前端资源并编译 exe，输出 desktop/dist/sbom-impact.exe）
#    需要 Go 1.27+、Node.js 20+ 与 pnpm
pwsh -File desktop/scripts/build.ps1

# 4. 为 OSV 快照生成紧凑 SQLite 索引（一次性，npm 约 4 分钟、PyPI 约 40 秒，可加 --force 强制重建）
desktop\dist\sbom-impact.exe index --snapshot-dir data\osv-snapshot --index-dir data\osv-index

# 5. 运行（默认原生 UI，不启动 WebView、不监听端口）
desktop\dist\sbom-impact.exe

#    可选：WebView 模式（静态资源与 /api/v1 都经 MyGO 自定义协议，同样不监听端口）
desktop\dist\sbom-impact.exe --webview
```

补充说明：

- 桌面端测试：`cd desktop && go test ./...`；静态检查：`go vet ./...`。
- 数据库路径可用环境变量 `DATABASE_URL=sqlite:///...` 覆盖；索引目录可用 `OSV_INDEX_DIR` 或 `--index-dir` 覆盖，`--snapshot-dir` 指定快照目录；`SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 如果 OSV 快照与索引都缺失，扫描仍会生成组件快照，但返回 `warning` 提示未做漏洞匹配，界面以提示条展示。

## 6.3 访问方式与演示账号

- **访问方式**：无需浏览器与端口地址，双击 `desktop\dist\sbom-impact.exe` 打开 MyGO 窗口即用；`--webview` 模式也不监听端口，页面经 MyGO 的 `mygo` 方案加载，接口经 `api` 自定义协议访问（Windows 下为 `http://api.localhost`）。
- **演示账号**：MVP 无需登录，打开窗口即用；首次使用在项目列表页添加本地项目路径并选择生态，点击「扫描」即可查看影响面报告与快照历史。

---

# 7. 总结

## 7.1 MVP 完成情况

截至实训结束，MVP 的三项核心功能全部落地并跑通「接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议」闭环：

- **F1 项目接入与 SBOM 生成**：支持添加本地项目目录（解析为绝对路径并按路径去重），npm 解析 `package-lock.json`（v1 / v3）与 `pnpm-lock.yaml`（v6 / v9），pip 解析 `requirements.txt`、`uv.lock` 与 `pyproject.toml` 中的精确固定版本，生成 CycloneDX components 存入快照；解析失败写入 failed 快照并保留可读原因。
- **F2 漏洞匹配与影响面分析**：读取本地 npm 与 PyPI 的 OSV 数据，优先查询内置 Go 代码生成的紧凑 SQLite 索引（索引缺失时回退原始快照），按包名与版本范围（semver / PEP 440）匹配，给出最小修复版本；严重级别优先取 OSV 的 database_specific，其次由 CVSS 向量计算；同一漏洞按项目、组件、漏洞三级聚合。
- **F3 影响面报告与升级建议**：桌面界面默认原生 UI、`--webview` 可选；报告支持按项目、严重级别、漏洞 ID、组件名组合筛选（文本 300ms 防抖），漏洞详情原位展开，快照历史按项目回看；三个列表均虚拟化，扫描后台异步执行，SQLite 持久化，重新打开应用数据仍在。
- **真实数据验证**：对 Files2Picture（npm，143 个组件）扫描命中 24 条漏洞（高危 14、中危 8、低危 2），使用索引后匹配耗时约 0.01 秒；对 OptioBackend（pip）扫描时因 requirements.txt 未锁定精确版本返回失败与明确提示，符合设计预期；与早期参考实现的报告结果逐字段核对一致。
- **质量保障**：Go 侧 53 个测试函数覆盖 lockfile 解析、版本边界、CVSS 分级、索引构建、7 个接口与原生 UI 交互（`ui.NewTester` 覆盖添加→扫描→报告筛选→展开详情→快照→删除，以及列表虚拟化、300ms 防抖、异步扫描取消）；`go vet` 与 `gofmt` 无告警；两种窗口模式均实机走查通过。

同时也要诚实说明不足：系统为单机单用户，无账号与权限；扫描在后台 goroutine 异步执行，但没有任务队列、进度条与取消落库；报告汇总只统计当前筛选结果；PyPI 侧只接受精确固定版本，不做范围解析；OSV 快照需要用户自行离线准备，索引为全量重建，未实现增量更新；界面自动化测试集中在原生 UI，Windows 以外的桌面平台未实机验证。

## 7.2 后续改进方向（向完整版毕业设计演进）

结合开发中实际踩到的坑，后续可以从以下方向扩展：

1. **OSV 数据规模与增量更新**：原始快照包含 23 万余个 npm 记录与 2.7 万余个 PyPI 记录，Go 侧全量重建索引实测 npm 约 230 秒、PyPI 约 40 秒，因此实现了 `internal/osv/index.go` 编译成按包名分组的 SQLite 紧凑索引（npm 约 45 MB、PyPI 约 32 MB），扫描时只查索引。后续可基于 OSV 的 modified 时间戳做增量更新，或改为后台定时同步。
2. **依赖版本解析**：`requirements.txt` 未锁定版本时当前直接报错并提示先 `pip freeze` / `pip-compile`，后续可接入本地解析器（如 uv 或 pip-tools）在离线条件下生成锁定版本后再匹配。
3. **开发与交付流程**：开发中发现本地 Git 提交通道对尚未推送到远端的分支会报 Branch not found，因此本地 worktree 分支改用带签名的本地提交、合并时再 cherry-pick 回 main，保留了按天小步提交的历史。
4. **功能扩展**：账号体系与基础权限、定时扫描与告警推送、报告导出（CSV / PDF）、运行时可达性分析、自动生成修复 PR、更多语言生态，以及原生 UI 的任务进度与取消、跨平台打包、增量索引与自动更新。
