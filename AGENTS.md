# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 主线：纯 Go + MyGO 桌面应用（`github.com/egoist/mygo`，无 cgo），位于 `desktop/`；默认原生 UI，`--webview` 可选 WebView 承载早期 Vue 前端；不监听端口（`mygo` 方案托管前端，`api` 方案托管 `/api/v1`）
- 生态：`desktop/internal/ecosystem/` 组件注册表（`Register / Get / All`，All 按 id 排序）；`Ecosystem` 接口含 `ID / Name / OSVName / MatchOSV / IndexFile / Lockfiles / Normalize / Compare / Parse / Purl`；批量新增生态必须通过注册表，不写死字符串
- 数据库：SQLite（`modernc.org/sqlite`，纯 Go），`data/sbom_impact.db`（不入库）；旧版 `projects.ecosystem` CHECK 在 `store.Open` 中自动迁移为无 CHECK（校验在 service/API 用注册表）
- 漏洞数据：每个生态一个本地 OSV SQLite 文件 `data/osv/<id>.sqlite`（`meta + records + vulns`，`format_version=3`，不存原始 JSON）；无独立快照目录、索引目录或 raw 表
- 早期版本：`backend/`（Python FastAPI 参考实现）与 `frontend/`（Vue 3 + Vite 前端），保留但不再是主线；`--webview` 模式复用后者与 `/api/v1` 契约
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`
- 论文：`paper/paper.md`（纯 Markdown）

桌面端分层（`desktop/`）：

- `main.go` 窗口入口（默认 `ui.View(app.View)` 原生 UI；`--webview` 用 `mygo.SetFrontend` + `protocol.HandleFunc("api", ...)`；`index` 子命令）
- `internal/ecosystem/` 注册表、16 个生态解析器（npm/pypi/maven/go/crates.io/rubygems/packagist/nuget/hex/pub/swifturl/github-actions/cran/hackage/opam/julia）、规范化、版本比较、PURL、目录探测 `Detect`（先锁文件后清单，规则见 `detect.go`）
- `internal/nativeui/` 原生 UI 四个页面（项目、影响面报告、快照历史、漏洞库）；项目/漏洞/快照列表虚拟化，文本筛选 300ms 防抖，扫描异步并在切页/关窗时丢弃回调；添加项目支持「选择文件夹…」（`mygo.Dialog.Open` 在 goroutine 中调用，`c.Post` 回 UI 线程，弹窗期间禁用）与路径变化自动识别生态（`Detect`，可手动覆盖，同一路径不重复覆盖；选择/输入路径与识别规则见 README）；漏洞库页只有就绪/未准备两态，单行更新与一键更新异步执行、显示进度与错误、完成后刷新状态、任务中禁用按钮；无可用漏洞库时项目页给出提示与跳转
- `internal/service/` 项目添加/扫描/删除，原生 UI 与 API 共用
- `internal/sbom/` 调用注册表生态组件生成 CycloneDX components
- `internal/osv/` 匹配、严重级别、单文件 schema（`index.go`）、状态（`info.go`）、下载与集合同构同步（`fetch.go`、`update.go`）
- `internal/api/` 路由层（WebView 模式；与早期 FastAPI 相同的 7 个接口与返回约定）
- `internal/osvindex/`、`cmd/osvindex/` CLI（`index update / list`，与 exe 的 `index` 子命令等价，同一入口）
- `internal/store/` 数据层（modernc.org/sqlite）
- `internal/web/` 嵌入 `frontend/dist`（仅 `--webview` 使用，由 `scripts/build.ps1` 复制到 `internal/web/static/`）
- `internal/paths/` 仓库根与数据路径解析

## 3. 构建与运行命令

从源码构建依赖：Go 1.27+ 在 PATH 中（本机在 `E:\Dev\go\bin`）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。

数据准备与同步：

- `desktop\dist\sbom-impact.exe index update [--ecosystem all|id,id] [--force|--full] [--full-diff] [--data-dir dir]`：默认轻量增量（流式读 modified_id.csv，到 `MAX(records.modified)` 水位线停）；首次/`--force` 走 all.zip 全量单事务；距上次全量对比满 7 天或 `--full-diff` 走完整 CSV diff（含远端删除清理）
- `desktop\dist\sbom-impact.exe index list [--data-dir dir]`：表格列出各生态状态（就绪/未准备）、记录数、条目数、文件大小
- `OSV_DATA_DIR` 环境变量或 `--data-dir` 指定数据目录，默认 `data/osv`
- exe 按 Windows GUI 子系统构建；PowerShell 对 GUI 子系统程序默认不等待，命令行中请把输出接到管道（如 `... | Out-String`），这样能等待并拿到 `$LASTEXITCODE`

构建与运行：

- 构建：`pwsh -File desktop/scripts/build.ps1`（输出单一 `desktop/dist/sbom-impact.exe`，`-ldflags "-H=windowsgui"`，不带控制台窗口；`index` 子命令写继承的 stdout，PowerShell 下接管道可等待并取退出码）
- 运行（默认原生 UI）：`desktop\dist\sbom-impact.exe`
- WebView 模式（可选）：`desktop\dist\sbom-impact.exe --webview`
- 测试：`cd desktop && go test ./...`；静态检查 `cd desktop && go vet ./...`

## 4. 红线与禁区

1. 严禁擅自增加「不做清单」里的功能（账号体系、自动提交 PR、运行时可达性分析、私有仓库扫描、模型调用）
2. 严禁把真实密钥写进代码或提交 `.env`
3. 修改接口或表结构前必须同步更新 `docs/design.md`
4. 依赖解析只支持注册表内的生态；新增生态必须注册组件，不在业务代码里写死生态名
5. 漏洞数据只读本地 OSV SQLite 文件，不在请求路径里实时访问外网（联网只发生在 `index update`）

## 5. 设计约束

- 表名：`projects`、`snapshots`、`vulnerability_hits`
- 核心字段：
  - `projects`：id, name, path（唯一）, ecosystem（注册表 id，如 npm / pypi / maven / go / crates.io / rubygems / packagist / nuget / ...）, created_at
  - `snapshots`：id, project_id, scanned_at, status（success / failed）, component_count, components_json, error
  - `vulnerability_hits`：id, snapshot_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url
- OSV 数据 schema（`data/osv/<id>.sqlite`，`format_version=3`）：`meta(key,value)`、`records(id, modified)`、`vulns(pkg, osv_id, entry)`、索引 `idx_vulns_osv_id`
  - `meta`：`format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`full_diff_at`（水位线由 `MAX(records.modified)` 派生，不存入 meta）
  - `records` 只做同步状态（id + modified），不存原始 JSON；withdrawn 记录仍写入 `records`，但不生成 `vulns` 行、不参与匹配；将来 schema 变更重建靠 `index update --force` 重下，旧 v2 文件按版本不匹配当作未准备并触发全量重建
  - `vulns.entry` 紧凑 JSON：`s/sev/u/r/v`
  - CSV 同步：`modified_id.csv` 先插入临时表 `incoming(id, modified)`，再与 `records` 做集合差（轻量只读水位线以上，完整 diff 额外删除远端已无的 ID）
- 现有兼容值：`npm` / `pypi` 的 projects.ecosystem 存储值、索引文件名 `npm.sqlite` / `pypi.sqlite` 与 API/DB 契约不变
- API 路径前缀：`/api/v1`（WebView 模式经 MyGO `api` 自定义协议提供；原生 UI 直接调用 `internal/service`，行为一致）
- 核心接口：`POST/GET /projects`、`DELETE /projects/{id}`、`POST /projects/{id}/scan`、`GET /projects/{id}/snapshots`、`GET /reports/impact`、`GET /reports/vulns/{osv_id}`
- 数据返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`
- 扫描接口：`warning` 非空时表示本次未做漏洞匹配（如该生态本地 OSV 漏洞库未准备，提示到「漏洞库」页一键更新或运行 `index update`）
- 添加项目：路径可选文件夹或手输；路径变化时自动识别生态，锁文件优先于清单文件（固定顺序见 `internal/ecosystem/detect.go` 与 README），成功切换下拉并显示「已识别：<id>（<evidence>）」，失败提示「未能识别生态，请手动选择」且不改当前生态；手动改下拉后同一路径不再覆盖，路径变化时重新识别。WebView 的 `/api/v1` 仍只接收显式 `ecosystem` 字段，不做自动识别。
