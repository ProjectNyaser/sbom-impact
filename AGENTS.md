# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 主线：纯 Go + MyGO 桌面应用（`github.com/egoist/mygo`，无 cgo），位于 `desktop/`；默认原生 UI，`--webview` 可选 WebView 承载早期 Vue 前端；不监听端口（`mygo` 方案托管前端，`api` 方案托管 `/api/v1`）
- 生态：`desktop/internal/ecosystem/` 组件注册表（`Register / Get / All`，All 按 id 排序）；`Ecosystem` 接口含 `ID / Name / OSVName / MatchOSV / IndexFile / Lockfiles / Normalize / Compare / Parse / Purl`；批量新增生态必须通过注册表，不写死字符串
- 数据库：SQLite（`modernc.org/sqlite`，纯 Go），`data/sbom_impact.db`（不入库）；旧版 `projects.ecosystem` CHECK 在 `store.Open` 中自动迁移为无 CHECK（校验在 service/API 用注册表）
- 漏洞数据：`data/osv-snapshot/<OSVName>/` 原始 JSON + `data/osv-index/<id>.sqlite` 紧凑索引（`meta + vulns + file_state`，`format_version=1`）
- 早期版本：`backend/`（Python FastAPI 参考实现）与 `frontend/`（Vue 3 + Vite 前端），保留但不再是主线；`--webview` 模式复用后者与 `/api/v1` 契约
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`
- 论文：`paper/paper.md`（纯 Markdown）

桌面端分层（`desktop/`）：

- `main.go` 窗口入口（默认 `ui.View(app.View)` 原生 UI；`--webview` 用 `mygo.SetFrontend` + `protocol.HandleFunc("api", ...)`；`index` 子命令）
- `internal/ecosystem/` 注册表、16 个生态解析器（npm/pypi/maven/go/crates.io/rubygems/packagist/nuget/hex/pub/swifturl/github-actions/cran/hackage/opam/julia）、规范化、版本比较、PURL
- `internal/nativeui/` 原生 UI 四个页面（项目、影响面报告、快照历史、漏洞库）；项目/漏洞/快照列表虚拟化，文本筛选 300ms 防抖，扫描异步并在切页/关窗时丢弃回调；漏洞库页异步执行下载/构建/一键更新、显示进度与错误、完成后刷新状态、任务中禁用按钮；无可用索引时项目页给出提示与跳转
- `internal/service/` 项目添加/扫描/删除，原生 UI 与 API 共用
- `internal/sbom/` 调用注册表生态组件生成 CycloneDX components
- `internal/osv/` 匹配、严重级别、索引构建（`index.go`）、fetch（`fetch.go`）、状态（`info.go`）、增量/全量同步（`update.go`）
- `internal/api/` 路由层（WebView 模式；与早期 FastAPI 相同的 7 个接口与返回约定）
- `internal/osvindex/`、`cmd/osvindex/` CLI（`index fetch / build / update / list`，与 `sbom-impact.exe` 等价，同一入口）
- `internal/store/` 数据层（modernc.org/sqlite）
- `internal/web/` 嵌入 `frontend/dist`（仅 `--webview` 使用，由 `scripts/build.ps1` 复制到 `internal/web/static/`）
- `internal/paths/` 仓库根与数据路径解析

## 3. 构建与运行命令

从源码构建依赖：Go 1.27+ 在 PATH 中（本机在 `E:\Dev\go\bin`）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。

数据准备与同步：

- `desktop\dist\sbom-impact.exe index fetch [--ecosystem all|id,id]`：下载 `<OSVName>/all.zip` 到 `data/osv-snapshot/<OSVName>/`；默认 all = 全部内置生态
- `desktop\dist\sbom-impact.exe index build [--ecosystem all|id,id] [--force]`：为已有快照的生态构建索引；默认 all 跳过缺快照生态并提示 fetch，显式缺快照报错
- `desktop\dist\sbom-impact.exe index update [--ecosystem all|id,id] [--force|--full] [--full-diff]`：默认轻量增量（流式读 modified_id.csv 到 watermark 停）；首次/`--force` 走 all.zip 全量；距上次全量对比满 7 天或 `--full-diff` 走完整 CSV diff（含远端删除清理）
- `desktop\dist\sbom-impact.exe index list`：表格列出各生态快照/索引状态
- exe 按 Windows GUI 子系统构建；PowerShell 对 GUI 子系统程序默认不等待，命令行中请把输出接到管道（如 `... | Out-String`），这样能等待并拿到 `$LASTEXITCODE`
- `--snapshot-dir` / `--index-dir` 可覆盖数据目录；`OSV_SNAPSHOT_DIR` / `OSV_INDEX_DIR` 环境变量同样有效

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
5. 漏洞数据只读本地快照与索引，不在请求路径里实时访问外网（联网只发生在 `index fetch / update`）

## 5. 设计约束

- 表名：`projects`、`snapshots`、`vulnerability_hits`
- 核心字段：
  - `projects`：id, name, path（唯一）, ecosystem（注册表 id，如 npm / pypi / maven / go / crates.io / rubygems / packagist / nuget / ...）, created_at
  - `snapshots`：id, project_id, scanned_at, status（success / failed）, component_count, components_json, error
  - `vulnerability_hits`：id, snapshot_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url
- 索引 schema（`data/osv-index/<id>.sqlite`）：`meta(key,value)`、`vulns(pkg, osv_id, entry)`、`file_state(id, modified)`、索引 `idx_vulns_osv_id`；`format_version=1` 不变
  - `meta`：`format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`watermark`（最大已处理 modified 时间）、`full_diff_at`
  - `vulns.entry` 紧凑 JSON：`s/sev/u/r/v`；withdrawn 非空记录不写入索引、不参与匹配
  - OSV 目录名：`data/osv-snapshot/<OSVName>/`（OSV 原名，如 `Go`、`GitHub Actions`、`crates.io`）；索引文件名 `<id>.sqlite`
- 现有兼容值：`npm` / `pypi` 的 projects.ecosystem 存储值、索引文件名 `npm.sqlite` / `pypi.sqlite` 与 API/DB 契约不变
- API 路径前缀：`/api/v1`（WebView 模式经 MyGO `api` 自定义协议提供；原生 UI 直接调用 `internal/service`，行为一致）
- 核心接口：`POST/GET /projects`、`DELETE /projects/{id}`、`POST /projects/{id}/scan`、`GET /projects/{id}/snapshots`、`GET /reports/impact`、`GET /reports/vulns/{osv_id}`
- 数据返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`
- 扫描接口：`warning` 非空时表示本次未做漏洞匹配（如该生态本地 OSV 快照/索引未准备）
