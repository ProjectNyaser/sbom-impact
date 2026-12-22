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

Vue 3 + FastAPI + SQLite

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
├── frontend/            # Vue 3 + Vite 前端
└── data/                # SQLite 数据库与 OSV 快照（不入库）
```

## 启动命令

先 dot-source `E:\Hanako\Workspace\.agents\agent-profile.ps1` 激活 node / pnpm / uv。

```powershell
# 0) 每个新终端先激活环境
. E:\Hanako\Workspace\.agents\agent-profile.ps1

# 1) 一次性：用本地 OSV 快照生成紧凑索引（npm 约 4–5 分钟，PyPI 约 30 秒）
$env:OSV_SNAPSHOT_DIR = 'E:\Hanako\Workspace\Projects\sbom-impact\data\osv-snapshot'
cd backend
uv sync
uv run python scripts/build_osv_index.py

# 2) 后端（127.0.0.1:8000，单独开一个终端）
$env:OSV_SNAPSHOT_DIR = 'E:\Hanako\Workspace\Projects\sbom-impact\data\osv-snapshot'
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
