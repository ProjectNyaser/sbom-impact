# 需求分析

> 项目：sbom-impact · 基于 SBOM 的多项目依赖漏洞影响面分析系统
> 版本：v0.2 · 2026-12-23

## 1. 项目背景与目标

### 1.1 背景与痛点

一句话：多个本地项目的依赖漏洞散在各语言生态里，没有统一视图，无法一眼看清哪些项目受影响、该先升级哪个。

现实中的做法和它们的毛病：

- 一个开发者手上往往有好几个项目，npm 和 Python 混着用。`npm audit` 和 `pip-audit` 各查各的，结果散在不同终端里，没法汇总。
- 安全公告（CVE / OSV）发布后，只能人工逐个仓库翻 lockfile，才能确认自己受不受影响。
- 知道某个包有漏洞之后，还要回答三个问题：哪些项目用了它、当前版本是多少、最低升到哪个版本能修。手工整理很慢，也容易漏。
- 升级常常是安全修复驱动的（比如为了修漏洞升级 Node 运行时版本），但升级前的影响面评估全靠手工。

### 1.2 目标

给多个本地项目做一次统一的依赖安全体检：解析依赖声明生成标准 SBOM，与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议，作为一个不监听端口的单机桌面应用全程离线使用。

报告要能直接回答三个问题：

1. 哪些项目受影响
2. 受哪个漏洞影响
3. 升到哪个版本能修

### 1.3 现有方案与定位

单仓库、单生态的漏洞扫描已经成熟（npm audit、pip-audit、OSV-Scanner、Trivy），本项目不重复造扫描引擎，价值在聚合与报告层：多个本地项目、多种生态的统一影响面视图，持久化每个项目的当前扫描结果，按项目、组件、漏洞三级聚合。对比详见 `docs/research-notes.md`。

## 2. 目标用户

| 角色 | 描述 | 典型场景 | 核心诉求 |
| --- | --- | --- | --- |
| 个人开发者 / 项目维护者 | 同时维护多个本地项目，npm 与 pip 混用 | 看到某个依赖爆出漏洞，想马上知道自己的哪些项目受影响 | 一个界面看清所有项目的影响面，拿到升级建议 |
| 小团队技术负责人 | 需要向团队或上级交代依赖风险 | 季度安全自查，要列受影响项目与处置建议 | 一份可筛选、可导出的影响面报告 |

MVP 阶段不做账号与权限，两类角色共用同一套桌面界面。

## 3. MVP 核心功能清单

| 编号 | 模块 | 功能描述 | 优先级 |
| --- | --- | --- | --- |
| F1 | 项目接入与 SBOM 生成 | 添加本地项目目录：可选文件夹或输入路径，按受支持入口文件自动识别生态候选（单候选只读、多候选仅在候选中选择、零候选禁止添加；同一路径可按不同生态分别添加），解析依赖声明文件，生成 CycloneDX 格式 SBOM 并匹配漏洞 | P0 |
| F2 | 漏洞匹配与影响面分析 | 用每个生态一个本地 OSV SQLite 文件匹配 SBOM 中的组件与版本，按项目、组件、漏洞三级聚合影响面 | P0 |
| F3 | 影响面报告与升级建议 | 桌面界面展示受影响项目、组件当前版本、修复版本与升级优先级，支持筛选、当前扫描状态（最近尝试与最近成功结果）、漏洞库更新管理，以及常驻后台自动监视（锁文件或漏洞库变化时自动重扫，周期自动增量更新已就绪漏洞库） | P0 |

两条核心闭环：

- **闭环一（数据进入）**：接入项目 → 解析依赖生成 SBOM → 匹配漏洞库 → 写入 SQLite
- **闭环二（结果使用）**：查看影响面报告 → 按项目、组件、漏洞筛选 → 拿到升级建议

## 4. 核心业务流程图

```mermaid
flowchart TD
    A[启动桌面应用] --> B[项目列表]
    B -->|添加项目| C[选择项目文件夹或输入路径，自动识别生态候选；每个生态分别添加]
    C --> D[点击扫描]
    D --> E[解析依赖声明文件]
    E --> F[生成 CycloneDX 格式 SBOM]
    F --> G[(SQLite 项目当前状态与命中表)]
    G --> H[与本地 OSV 漏洞库匹配]
    H --> I[(SQLite 漏洞命中表)]
    I --> J[影响面报告页]
    J --> K[按项目 组件 漏洞 严重级别筛选]
    K --> I
    J -->|重新打开应用| G
```

## 5. 不做清单

| 不做 | 原因 |
| --- | --- |
| 账号体系与权限 | 单机自用，没有多用户场景 |
| 自动提交修复 PR | 会改写用户仓库，风险高，超出 7 天范围 |
| 运行时可达性分析（漏洞代码是否真的被调用） | 需要调用图分析，工作量大，留作后续扩展 |
| 私有仓库 / 远程仓库扫描 | 只扫描本地目录，不接 GitHub / GitLab API |
| 模型调用与 AI 自动修复 | 不依赖外部模型，保证离线可用 |
| 非包管理生态与私有源全覆盖 | 内置 16 个 OSV 包管理生态，但不覆盖 OSV 之外的非包管理生态、私有仓库与私有源 |
| 自研漏洞扫描引擎与漏洞数据采集 | 复用 OSV 数据与 CycloneDX 标准，价值在聚合与报告 |
| 告警推送（邮件 / IM 通知） | 常驻服务已实现自动监视与周期更新，但不做告警推送 |

## 6. MVP 验收标准

- 接入 2 个以上本地项目（至少 1 个 npm、1 个 pip），能生成 SBOM 并入库
- 用本地 OSV 数据能匹配出至少一条真实漏洞记录
- 报告页能按项目、组件、漏洞三个维度筛选，重新打开应用后数据仍在

## 7. 非功能需求

| 类别 | 要求 |
| --- | --- |
| 离线 | 漏洞匹配只读本地 OSV SQLite 数据文件，扫描与看报告不访问外网 |
| 性能 | 单个项目的扫描在本地秒级完成（后台执行，不阻塞界面）；报告页筛选响应在 1 秒内 |
| 数据准确 | 组件版本取自 lockfile，不猜测范围版本；命中的漏洞保留 OSV ID 与来源链接 |
| 可复核 | 每个项目保留最近一次尝试（状态/错误/指纹）与最近一次成功结果；失败不覆盖已有报告 |
| 部署 | 单机运行：纯 Go + MyGO 桌面应用 + SQLite，单个 exe、不监听端口，无需外部服务；OSV 数据只在漏洞库同步时联网获取（手动 `index update` / 漏洞库页，或常驻服务每 6 小时对已就绪生态的自动增量更新） |

## 8. 边界与数据约束

| 项 | 约束 |
| --- | --- |
| 支持的依赖声明 | npm：`package-lock.json`、`pnpm-lock.yaml`；pip：`requirements.txt`（精确固定版本）、`uv.lock`、`pyproject.toml`；Maven：`pom.xml`（仅直接依赖，尽力解析属性/parent/dependencyManagement，不做传递依赖与 BOM import）；Go：`go.mod` require（含 indirect，不执行 replace）；crates.io：`Cargo.lock`；RubyGems：`Gemfile.lock` GEM specs；Packagist：`composer.lock`（packages + packages-dev）；NuGet：`packages.lock.json` / `packages.config`；Hex：`mix.lock`；Pub：`pubspec.lock`；SwiftURL：`Package.resolved`；GitHub Actions：`.github/workflows/*.yml|yaml` 的 `uses`；CRAN：`renv.lock`；Hackage：`cabal.project.freeze`；opam：`opam.locked` / `*.opam.locked` / `opam.lock`；Julia：`Manifest.toml` |
| 版本匹配 | 只按 lockfile 中的精确版本匹配，不猜范围版本 |
| 生态标识 | 使用生态注册表 id 与 OSV 生态名：`npm`、`PyPI`、`Maven`、`Go`、`crates.io`、`RubyGems`、`Packagist`（匹配带源前缀 `Packagist:*`）、`NuGet`、`Hex`、`Pub`、`SwiftURL`、`GitHub Actions`、`CRAN`、`Hackage`、`opam`、`Julia` |
| 漏洞数据 | 每个生态一个本地 OSV SQLite 文件（`data/osv/<id>.sqlite`，`meta + records + vulns`，`format_version=3`，不存原始 JSON）；`index update` 默认把 `modified_id.csv` 插入临时表与 `records` 集合同构对比，流式增量（水位线取 `MAX(records.modified)`），满 7 天或全量选项做完整 CSV diff；withdrawn 记录写入 `records` 但不生成 `vulns` 行；旧 v2 文件按版本不匹配当作未准备并重建 |
| 重复扫描 | 自动扫描只在指纹变化时重扫；手动扫描始终重新扫描并替换当前结果；失败扫描只更新尝试状态、保留上次成功结果；报告读取当前有效命中 |
| 项目去重 | 唯一键 `(path, ecosystem)`；同一路径可按不同生态分别添加，同路径同生态拒绝 |
| 生态自动识别 | 目录探测只检查项目根目录及 workflow 子路径，且只认各生态解析器实际支持的入口文件：跨生态按固定顺序收集全部候选、同一生态按 `Lockfiles()` 顺序取第一个命中（完整顺序见 README 与 `internal/ecosystem/detect.go`）；单候选只读提示「已识别：<id>（<evidence>）」，多候选只列候选下拉，零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加；同一路径可按不同生态分别添加 |
| 严重级别 | 取 OSV 记录中的 severity / CVSS，缺失标「未知」 |
| 升级建议 | 取 OSV affected ranges 中高于当前版本的已修复版本 |

## 9. 风险与应对

| 风险 | 影响 | 应对 |
| --- | --- | --- |
| OSV 数据体积大 | 本地存储与加载慢 | 每个生态一个 SQLite 文件，只存 `records(id, modified)` 状态与紧凑 `vulns` 行，不存原始 JSON、不做额外压缩（npm 实测约 69.5 MiB、PyPI 约 34.1 MiB）；增量只拉 CSV 头部与变动条目 |
| pnpm-lock.yaml 格式版本差异 | 解析失败 | 支持 lockfileVersion 6 / 9 的常见格式，解析失败给明确错误 |
| requirements.txt 未锁精确版本 | 无法精确匹配 | 提示用户先锁定版本（pip freeze / pip-compile），MVP 不做依赖解析 |
| 漏洞记录缺 CVSS | 无法排序 | 标「未知」，不影响展示 |
| semver 范围判断失误 | 误判受影响 | 用成熟的版本比较库，写单测覆盖边界 |

## 附录：术语表

| 术语 | 含义 |
| --- | --- |
| SBOM | Software Bill of Materials，软件物料清单，列出软件包含的全部组件与版本 |
| CycloneDX | OWASP 维护的 SBOM 标准格式 |
| OSV | Open Source Vulnerabilities，Google 维护的开源漏洞数据库，按生态与包名组织 |
| lockfile | 锁定依赖精确版本的锁文件，如 package-lock.json、pnpm-lock.yaml、requirements.txt |
| 影响面 | 某个漏洞在多个项目中的分布：哪些项目、哪些组件版本、严重程度与升级目标 |
