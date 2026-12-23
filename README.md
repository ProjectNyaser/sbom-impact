# sbom-impact

基于 SBOM 的多项目依赖漏洞影响面分析系统

## 这是什么

给多个本地项目做依赖安全体检：解析各项目的依赖声明生成统一的 SBOM（CycloneDX 格式），与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议。

## 核心闭环

接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议

## MVP 核心功能

| 编号 | 模块 | 说明 | 优先级 |
| --- | --- | --- | --- |
| F1 | 项目接入与 SBOM 生成 | 添加本地项目，解析 npm 与 pip 的依赖声明，生成 CycloneDX 格式 SBOM | P0 |
| F2 | 漏洞匹配与影响面分析 | 用本地缓存的 OSV 漏洞数据匹配 SBOM 组件，按项目 / 组件 / 漏洞三级聚合影响面 | P0 |
| F3 | 影响面报告与升级建议 | 网页展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选与历史记录 | P0 |

## 不做清单

- 账号体系与权限
- 自动提交修复 PR
- 运行时可达性分析（判断漏洞代码是否真的被调用）
- 私有仓库扫描
- 模型调用与 AI 自动修复

## 技术栈

- 原版（main）：Vue 3 + FastAPI + SQLite
- 桌面版（`desktop/`，纯 Go + MyGO）：Vue 3 + Go + modernc SQLite + MyGO 窗口

## 目录结构

```
sbom-impact/
├── AGENTS.md            # 给 AI 的项目说明书
├── README.md            # 项目简介与启动方式
├── .env.example         # 环境变量模板
├── .gitignore
├── docs/
│   ├── requirements.md  # 需求分析与不做清单（D2）
│   ├── design.md        # 系统设计：架构图、表结构、API（D3）
│   └── assets/
├── paper/
│   ├── paper.md         # 论文（D4 完成第 1-4 章）
│   └── assets/
├── backend/             # FastAPI 后端
│   ├── app/
│   ├── scripts/         # OSV 索引构建脚本
│   └── tests/           # pytest 测试
├── desktop/             # Go + MyGO 桌面版（纯 Go，无 cgo）
│   ├── main.go          # 窗口入口：默认 webview（mygo 静态前端 + api 协议），--native 用原生 UI；index 子命令
│   ├── cmd/osvindex/    # 独立索引构建小工具（与 exe index 等价）
│   ├── internal/        # store / sbom / osv / report / service / api / nativeui / osvindex / paths / web
│   └── scripts/         # build.ps1：构建前端并嵌入 exe
├── frontend/            # Vue 3 + Vite 前端
└── data/                # SQLite 数据库与 OSV 快照（不入库）
```

## 启动命令

依赖：Python 3.11+ 与 uv、Node.js 20+ 与 pnpm。以下命令在仓库根目录执行。

```powershell
# 1) 一次性：用本地 OSV 快照生成紧凑索引（npm 约 4–5 分钟，PyPI 约 30 秒）
#    快照默认放在仓库根目录的 data/osv-snapshot（npm/ 与 PyPI/ 两个子目录）；
#    放在其他位置时先设置环境变量：$env:OSV_SNAPSHOT_DIR = 'data/osv-snapshot'
cd backend
uv sync
uv run python scripts/build_osv_index.py

# 2) 后端（127.0.0.1:8000，单独开一个终端）
cd backend
uv run uvicorn app.main:app --reload

# 3) 前端（127.0.0.1:5173，/api 代理到 127.0.0.1:8000，另开一个终端）
cd frontend
pnpm install
pnpm dev
```

- 数据库默认写到仓库根目录的 `data/sbom_impact.db`（不入库），可用 `DATABASE_URL=sqlite:///...` 覆盖。
- 索引默认写到快照目录同级的 `osv-index/`（不入库），可用 `OSV_INDEX_DIR` 或脚本的 `--index-dir` 覆盖。
- 测试：`cd backend && uv run pytest`；前端构建：`cd frontend && pnpm build`。

## Go 桌面版（MyGO）

`desktop/` 是同一套 API 与前端界面的纯 Go 桌面壳：不监听任何端口，前端走 MyGO 的 `mygo` 方案，`/api/v1` 挂在 `api` 方案上（`protocol.HandleFunc("api", ...)`）。窗口加载嵌入的前端，退出即结束进程。

- 默认窗口：webview 模式（嵌入 Vue 前端）。
- `--native`：MyGO 原生 UI（`ui` 包直接绘制，不启动 webview），包含项目列表、影响面报告、快照历史三个页面，功能与文案对齐 webview 版；三个列表均用 `ui.List` 虚拟化，文本筛选 300ms 防抖（项目/严重级别立即生效），扫描在后台 goroutine 执行、按钮显示「扫描中…」并禁用，切页或关窗时丢弃未完成的回调。
- `index` 子命令：把本地 OSV 快照编译成紧凑 SQLite 索引（与 Python 的 `build_osv_index.py` 产出一致）；也可单独构建 `desktop/cmd/osvindex`。

依赖：Go 1.27+（`E:\Dev\go\bin`）、pnpm。数据与 Python 版共用：默认读仓库根目录 `data/` 下的 SQLite 数据库与 OSV 索引。

```powershell
# 1) 构建前端并嵌入 exe（输出 desktop/dist/sbom-impact.exe）
pwsh -File desktop/scripts/build.ps1

# 2) 运行（默认 webview；加 --native 用原生 UI）
desktop\dist\sbom-impact.exe
desktop\dist\sbom-impact.exe --native

# 3) 重建 OSV 索引（默认 npm + pypi，输出到快照目录同级 osv-index）
desktop\dist\sbom-impact.exe index --snapshot-dir data\osv-snapshot --index-dir data\osv-index
#    或：cd desktop && go run ./cmd/osvindex --force

# 4) 测试（解析 / 版本匹配 / 索引构建 / API / 原生 UI）
cd desktop
go test ./...
```

- 环境变量与 Python 版一致：`DATABASE_URL`（`sqlite:///...`）、`OSV_SNAPSHOT_DIR`、`OSV_INDEX_DIR`；相对路径按仓库根目录解析，`SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 真实数据回归（可选）：设置 `SBOM_IMPACT_REAL_DATA=1` 与 `SBOM_IMPACT_REAL_OSV_SNAPSHOT` 后运行 `go test ./internal/api -run TestRealDataProjects -v`，会扫描本机 Files2Picture 与 OptioBackend 并校验 143 组件 / 24 命中与失败记录。
- 桌面版前端仅在 `mygo` 方案页面下把 API 地址切到 `http://api.localhost`（Windows）或 `api://localhost`（macOS/Linux）；`pnpm dev` 仍走 Vite 代理。
