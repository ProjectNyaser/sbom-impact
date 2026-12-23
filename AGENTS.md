# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 前端：Vue 3 + Vite，位于 `frontend/`
- 后端：Python FastAPI，位于 `backend/`
- 桌面版：纯 Go + MyGO（`github.com/egoist/mygo`，无 cgo），位于 `desktop/`；复用同一套前端与 `/api/v1` 契约，不监听端口（`mygo` 方案托管前端，`api` 方案托管 API）；`--native` 使用 MyGO 原生 UI，`index` 子命令重建 OSV 索引
- 数据库：SQLite，文件位于 `data/`（不入库）
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`
- 论文：`paper/paper.md`（纯 Markdown）

后端分层：

- `backend/app/main.py` 应用入口
- `backend/app/api/` 路由层
- `backend/app/services/` 逻辑层（SBOM 解析、漏洞匹配、报告生成）
- `backend/app/models.py` 数据层

桌面版分层（`desktop/`）：

- `main.go` 窗口入口（默认 `mygo.SetFrontend` + `protocol.HandleFunc("api", ...)`；`--native` 用 `ui.View`；`index` 子命令）
- `internal/api/` 路由层（与 FastAPI 相同的 7 个接口与返回约定）
- `internal/service/` 项目添加/扫描/删除，API 与原生 UI 共用
- `internal/sbom/`、`internal/osv/`、`internal/report/` 逻辑层（含 `osv.BuildIndex` 索引构建）
- `internal/nativeui/` MyGO 原生 UI 三个页面（项目、影响面报告、快照历史）；项目/漏洞/快照列表用 `ui.List` 虚拟化，文本筛选 300ms 防抖，扫描异步执行并在切页/关窗时丢弃回调
- `internal/osvindex/`、`cmd/osvindex/` 索引构建 CLI（与 exe 的 `index` 子命令等价）
- `internal/store/` 数据层（modernc.org/sqlite）
- `internal/web/` 嵌入 `frontend/dist`（由 `scripts/build.ps1` 复制到 `internal/web/static/`）

## 3. 启动命令

先 dot-source `E:\Hanako\Workspace\.agents\agent-profile.ps1` 激活 node / pnpm / uv 与 git 签名。

数据准备（一次性，先设置 `OSV_SNAPSHOT_DIR`）：

- OSV 快照目录：`E:\Hanako\Workspace\Projects\sbom-impact\data\osv-snapshot`（npm 与 PyPI 的 OSV JSON，不入库）
- 生成紧凑索引：`cd backend && uv run python scripts/build_osv_index.py`（读取 `OSV_SNAPSHOT_DIR` 指向的快照目录，索引默认写到快照同级的 `osv-index/npm.sqlite` 与 `pypi.sqlite`；可用 `OSV_INDEX_DIR` 或 `--snapshot-dir` / `--index-dir` 覆盖；`--force` 强制重建）

启动：

- 后端：`cd backend && uv sync && uv run uvicorn app.main:app --reload`（监听 `127.0.0.1:8000`，需设置 `OSV_SNAPSHOT_DIR` 指向 OSV 快照目录；数据库默认写仓库根目录 `data/sbom_impact.db`）
- 前端：`cd frontend && pnpm install && pnpm dev`（监听 `5173`，`/api` 代理到 `127.0.0.1:8000`）
- 测试：`cd backend && uv run pytest`
- 前端构建：`cd frontend && pnpm build`
- 桌面版构建：`pwsh -File desktop/scripts/build.ps1`（输出 `desktop/dist/sbom-impact.exe`）
- 桌面版运行：`desktop\dist\sbom-impact.exe`（webview）或 `desktop\dist\sbom-impact.exe --native`（原生 UI）
- 重建 OSV 索引：`desktop\dist\sbom-impact.exe index`（或 `cd desktop && go run ./cmd/osvindex`）
- 桌面版测试：`cd desktop && go test ./...`（Go 在 `E:\Dev\go\bin`，需加 PATH）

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
- API 路径前缀：`/api/v1`
- 核心接口：`POST/GET /projects`、`DELETE /projects/{id}`、`POST /projects/{id}/scan`、`GET /projects/{id}/snapshots`、`GET /reports/impact`、`GET /reports/vulns/{osv_id}`
- 数据返回约定：成功直接返回 JSON 对象，列表用 `{"items": [...]}`；错误 `{"detail": "..."}`；时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`
- 扫描接口：`warning` 非空时表示本次未做漏洞匹配（如本地 OSV 快照缺失）
