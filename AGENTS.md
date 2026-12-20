# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 前端：Vue 3 + Vite，位于 `frontend/`
- 后端：Python FastAPI，位于 `backend/`
- 数据库：SQLite，文件位于 `data/`（不入库）
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`
- 论文：`paper/paper.md`（纯 Markdown）

后端分层：

- `backend/app/main.py` 应用入口
- `backend/app/api/` 路由层
- `backend/app/services/` 逻辑层（SBOM 解析、漏洞匹配、报告生成）
- `backend/app/models.py` 数据层

## 3. 启动命令

D5–D6 跑通后回填，预计：

- 后端：`cd backend && uvicorn app.main:app --reload`
- 前端：`cd frontend && pnpm dev`

## 4. 红线与禁区

1. 严禁擅自增加「不做清单」里的功能（账号体系、自动提交 PR、运行时可达性分析、私有仓库扫描、模型调用）
2. 严禁把真实密钥写进代码或提交 `.env`
3. 修改接口或表结构前必须同步更新 `docs/design.md`
4. 依赖解析只支持 npm 与 pip 两种生态，不擅自扩展其他语言
5. 漏洞数据只读本地快照，不在请求路径里实时访问外网

## 5. 设计约束

D2–D3 定稿后回填：表名、核心字段、API 路径前缀、数据返回约定。
