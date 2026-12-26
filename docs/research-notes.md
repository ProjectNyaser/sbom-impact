# 调研记录与现有方案对比

> 对应实训手册 2.2「快速网络调研」的产出：3–5 条真实发现，以及同类开源项目的核心能力。
> 调研日期：2026-12-20 / 21

## 一、现在大家怎么做（不用系统时）

1. npm 项目在终端跑 `npm audit` / `pnpm audit`，Python 项目跑 `pip-audit`，各查各的。
2. 依赖 GitHub 的 Dependabot 提醒，在 PR 列表里逐个看。
3. 安全公告出来后，人工对照各仓库 lockfile 判断是否受影响。
4. 需要汇报时，手工整理成表格。

## 二、现有做法容易出什么错

1. 结果分散：每个仓库、每个生态一份输出，没有跨项目的统一视图。
2. 容易漏：项目多了以后没人会逐个仓库重跑扫描。
3. 无法回答「先修哪个」：只有漏洞列表，没有按项目、组件、漏洞聚合的影响面与优先级。
4. 没有当前状态：每次扫描结果不持久化，没法直接回答“现在哪些项目有漏洞、上次扫描是否失败”。

## 三、同类开源项目 / 工具的核心能力

| 工具 | 形态 | 核心能力 | 局限 |
| --- | --- | --- | --- |
| npm audit / pnpm audit | 包管理器内置 | 扫本仓库 npm 依赖，查 registry advisory | 只管 npm，不跨项目，无持久化报告 |
| pip-audit | Python CLI | 扫 Python 依赖的已知漏洞 | 只管 Python，单项目 |
| OSV-Scanner（Google） | Go CLI | 用 OSV 数据库扫多生态 lockfile；支持本地 OSV 数据库离线扫描；给出升级建议 | 以单仓库命令行扫描为主，没有多项目持久化面板与当前状态汇总 |
| Dependabot | GitHub 集成 | 自动提依赖更新 PR | 绑定 GitHub 平台，云端，不产出跨项目影响面报告 |
| Renovate | 依赖更新机器人 | 多平台自动更新依赖版本 | 管版本更新，不做影响面评估 |
| Trivy / Grype | CLI / 镜像扫描 | 容器镜像与文件系统漏洞扫描 | 偏镜像与产物，不是多项目 SBOM 管理 |
| Snyk | 商业 SaaS | 全流程软件成分分析 | 收费、依赖云端 |

## 四、结论：我们的位置

- 单仓库、单生态的漏洞扫描已经成熟，本项目不重复造扫描引擎。
- 空白在聚合与报告层：多个本地项目、多种生态的统一影响面视图，持久化当前结果，按项目 / 组件 / 漏洞三级聚合，直接回答「哪些项目受影响、受哪个漏洞影响、升到哪个版本能修」。
- 因此差异化是：统一视图 + 当前状态持久化 + 影响面聚合报告；底层复用 OSV 数据与 CycloneDX 标准。

## 五、参考

- OSV-Scanner：https://github.com/google/osv-scanner （离线扫描使用本地 OSV 数据库，初次下载后无需网络）
- OSV 漏洞数据库：https://osv.dev
- CycloneDX：https://cyclonedx.org

## 六、实测记录（2026-12-21）

在本机挑了两个真实项目跑现成工具，验证痛点与边界。

| 项目 | 生态 | 工具 | 命令 | 耗时 | 结果 |
| --- | --- | --- | --- | --- | --- |
| Files2Picture | npm | npm audit | `npm audit --json` | 8.9 s | 11 个漏洞：4 moderate、7 high；其中 vue 为直接依赖，其余为传递依赖；全部标记 fixAvailable |
| VoteMiniApp/OptioBackend | pip | pip-audit（uvx） | `pip-audit -r requirements.txt --disable-pip --no-deps --format json` | 3.7 s | 失败：requirements.txt 写的是 `flask>=3.0`，未锁定精确版本，pip-audit 拒绝匹配；默认模式需建临时 venv 并升级 pip，本机也失败了 |

发现：

1. npm audit 单项目就要 8.9 秒，多项目逐个跑更慢；结果只有当前仓库的视角，没有跨项目聚合。
2. npm audit 给出的 11 个漏洞里 10 个是传递依赖，直接依赖只有 vue 一个。要知道「升级谁」得自己顺着依赖链看。
3. pip 项目经常不锁精确版本，现成工具会直接卡住。这印证了约束：组件版本只取 lockfile 的精确版本，不猜范围版本。
4. osv-scanner 本机未安装，未实测。
