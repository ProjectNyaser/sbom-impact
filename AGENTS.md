# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 主线：纯 Go + MyGO 桌面应用（`github.com/egoist/mygo`，无 cgo），位于 `desktop/`；默认原生 UI（`ui` 包直接绘制），`--webview` 可选 WebView 承载早期 Vue 前端；不监听端口（`mygo` 方案托管前端，`api` 方案托管 `/api/v1`）；`index` 子命令重建 OSV 索引
- 数据库：SQLite（`modernc.org/sqlite`，纯 Go），文件位于 `data/`（不入库）
- 早期版本：`backend/`（Python FastAPI 参考实现）与 `frontend/`（Vue 3 + Vite 前端），保留但不再是主线；`--webview` 模式复用后者与 `/api/v1` 契约
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`
- 论文：`paper/paper.md`（纯 Markdown）

桌面端分层（`desktop/`）：

- `main.go` 窗口入口（默认 `ui.View(app.View)` 原生 UI；`--webview` 用 `mygo.SetFrontend` + `protocol.HandleFunc("api", ...)`；`index` 子命令）
- `internal/nativeui/` MyGO 原生 UI 三个页面（项目、影响面报告、快照历史）；项目/漏洞/快照列表用 `ui.List` 虚拟化，文本筛选 300ms 防抖，扫描异步执行并在切页/关窗时丢弃回调
- `internal/service/` 项目添加/扫描/删除，原生 UI 与 API 共用
- `internal/sbom/`、`internal/osv/`、`internal/report/` 逻辑层（含 `osv.BuildIndex` 索引构建）
- `internal/api/` 路由层（WebView 模式；与早期 FastAPI 相同的 7 个接口与返回约定）
- `internal/osvindex/`、`cmd/osvindex/` 索引构建 CLI（与 exe 的 `index` 子命令等价）
- `internal/store/` 数据层（modernc.org/sqlite）
- `internal/web/` 嵌入 `frontend/dist`（仅 `--webview` 使用，由 `scripts/build.ps1` 复制到 `internal/web/static/`）
- `internal/paths/` 仓库根与数据路径解析

## 3. 构建与运行命令

从源码构建依赖：Go 1.27+ 在 PATH 中（本机在 `E:\Dev\go\bin`）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。

数据准备（一次性）：

- OSV 快照目录：默认仓库根目录 `data/osv-snapshot`（npm 与 PyPI 的 OSV JSON，不入库），可用 `OSV_SNAPSHOT_DIR` 覆盖
- 重建紧凑索引：`desktop\dist\sbom-impact.exe index`（或 `cd desktop && go run ./cmd/osvindex`）；默认读快照目录并写到同级 `data/osv-index/npm.sqlite` 与 `pypi.sqlite`，可用 `OSV_INDEX_DIR` 或 `--snapshot-dir` / `--index-dir` 覆盖，`--force` 强制重建

构建与运行：

- 构建：`pwsh -File desktop/scripts/build.ps1`（输出 `desktop/dist/sbom-impact.exe`）
- 运行（默认原生 UI）：`desktop\dist\sbom-impact.exe`
- WebView 模式（可选）：`desktop\dist\sbom-impact.exe --webview`
- 重建 OSV 索引：`desktop\dist\sbom-impact.exe index`
- 测试：`cd desktop && go test ./...`；静态检查 `cd desktop && go vet ./...`

## 4. 红线与禁区

1. 严禁擅自增加「不做清单」里的功能（账号体系、自动提交 PR、运行时可达性分析、私有仓库扫描、模型调用）
2. 严禁把真实密钥写进代码或提交 `.env`
3. 修改接口或表结构前必须同步更新 `docs/design.md`
4. 依赖解析只支持 npm 与 pip 两种生态，不擅自扩展其他语言
5. 漏洞数据只读本地快照，不在请求路径里实时访问外网

## 5. 设计约束

- 表名：`projects`、`snapshots`、`vulnerability_hits`
- 核心字段：
  - `projects`：id, name, path（唯一）, ecosystem（npm / pypi）, created_at
  - `snapshots`：id, project_id, scanned_at, status（success / failed）, component_count, components_json, error
  - `vulnerability_hits`：id, snapshot_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url
- API 路径前缀：`/api/v1`（WebView 模式经 MyGO `api` 自定义协议提供；原生 UI 直接调用 `internal/service` 与逻辑层，行为一致）
- 核心接口：`POST/GET /projects`、`DELETE /projects/{id}`、`POST /projects/{id}/scan`、`GET /projects/{id}/snapshots`、`GET /reports/impact`、`GET /reports/vulns/{osv_id}`
- 数据返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`
- 扫描接口：`warning` 非空时表示本次未做漏洞匹配（如本地 OSV 快照缺失）
