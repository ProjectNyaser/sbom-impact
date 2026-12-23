# sbom-impact

基于 SBOM 的多项目依赖漏洞影响面分析系统（Go + MyGO 桌面应用）

## 这是什么

给多个本地项目做依赖安全体检：解析各项目的依赖声明生成统一的 SBOM（CycloneDX 格式），与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议。

## 核心闭环

接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议

## 技术栈

- 桌面端：Go 1.27+（纯 Go，无 cgo）+ MyGO（`github.com/egoist/mygo`）；默认原生 UI（`ui` 包直接绘制），`--webview` 可选 WebView 承载早期 Vue 前端
- 数据层：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- 漏洞数据：本地 OSV 快照；内置 `index` 子命令把快照编译为紧凑 SQLite 索引（npm / PyPI），匹配时优先读索引、缺失回退原始 JSON
- 打包：单个 `sbom-impact.exe`，不监听任何端口，双击即用
- 早期版本：`backend/`（Python FastAPI 参考实现）与 `frontend/`（Vue 3 + Vite 前端）保留，供 `--webview` 模式嵌入与结果对照，不再是主线

## 目录结构

```
sbom-impact/
├── AGENTS.md            # 给 AI 的项目说明书
├── README.md            # 项目简介与启动方式
├── .env.example         # 环境变量模板
├── docs/
│   ├── requirements.md  # 需求分析与不做清单
│   ├── design.md        # 系统设计：架构图、表结构、API
│   └── assets/
├── paper/
│   ├── paper.md         # 论文
│   └── assets/
├── desktop/             # Go + MyGO 桌面应用（主线，纯 Go，无 cgo）
│   ├── main.go          # 窗口入口：默认原生 UI，--webview 可选；index 子命令
│   ├── internal/
│   │   ├── store/       # SQLite（projects / snapshots / vulnerability_hits）
│   │   ├── sbom/        # package-lock / pnpm-lock / requirements / uv.lock / pyproject
│   │   ├── osv/         # OSV 匹配、版本范围、严重级别、索引构建（index.go）
│   │   ├── report/      # 影响面聚合与排序
│   │   ├── service/     # 项目添加 / 扫描 / 删除（UI 与 API 共用）
│   │   ├── nativeui/    # MyGO 原生 UI 三页（项目、报告、快照历史）
│   │   ├── api/         # /api/v1 七个接口（--webview 模式）
│   │   ├── osvindex/    # 索引构建 CLI 逻辑（与 index 子命令等价）
│   │   ├── paths/       # 仓库根与数据路径解析
│   │   └── web/         # 嵌入前端静态资源（build.ps1 生成）
│   ├── cmd/osvindex/    # 独立索引构建小工具
│   └── scripts/build.ps1
├── backend/             # 早期版本：FastAPI 参考实现
├── frontend/            # 早期版本：Vue 3 前端（--webview 时嵌入）
└── data/                # SQLite 数据库与 OSV 快照 / 索引（不入库）
```

## 构建与运行

从源码构建依赖：Go 1.27+（在 PATH 中）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。直接运行已构建的 exe 不需要 Node.js 或 Python。

```powershell
# 1) 构建（前端资源 + exe，输出 desktop/dist/sbom-impact.exe）
pwsh -File desktop/scripts/build.ps1

# 2) 准备 OSV 快照（默认 data/osv-snapshot 下的 npm/ 与 PyPI/ 子目录；不入库）
#    为其生成紧凑索引（默认输出 data/osv-index/npm.sqlite 与 pypi.sqlite）
desktop\dist\sbom-impact.exe index --snapshot-dir data\osv-snapshot --index-dir data\osv-index

# 3) 运行（默认原生 UI：不启动 WebView，不监听端口）
desktop\dist\sbom-impact.exe

#    可选：WebView 模式（嵌入早期 Vue 前端，静态资源走 mygo 方案，/api/v1 走 api 方案）
desktop\dist\sbom-impact.exe --webview

# 4) 测试
cd desktop
go test ./...
```

说明：

- 默认打开 MyGO 原生 UI，包含项目列表、影响面报告、快照历史三个页面：添加项目、异步扫描、筛选（300ms 防抖）、漏洞详情展开、快照查看与删除确认；项目、报告、快照三类列表均用 `ui.List` 虚拟化。
- 数据库默认写到仓库根目录的 `data/sbom_impact.db`，可用 `DATABASE_URL=sqlite:///...` 覆盖。
- 环境变量：`DATABASE_URL`（`sqlite:///...`）、`OSV_SNAPSHOT_DIR`、`OSV_INDEX_DIR`；相对路径按仓库根目录解析，`SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 索引缺失或格式不符时，扫描按 Python 版同样的逻辑回退读取原始 OSV 快照目录；两者都缺失时扫描成功但带 `warning`。
- 真实数据回归（可选）：设置 `SBOM_IMPACT_REAL_DATA=1` 与 `SBOM_IMPACT_REAL_OSV_SNAPSHOT` 后运行 `go test ./internal/api -run TestRealDataProjects -v`，会扫描本机 Files2Picture 与 OptioBackend 并校验 143 组件 / 24 命中与失败记录。
- WebView 模式的前端在 `mygo` 方案页面下把 API 地址切到 `http://api.localhost`（Windows）或 `api://localhost`（macOS/Linux）；两者都不占端口。
