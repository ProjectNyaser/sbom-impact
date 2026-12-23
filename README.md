# sbom-impact

基于 SBOM 的多项目依赖漏洞影响面分析系统（Go + MyGO 桌面应用）

## 这是什么

给多个本地项目做依赖安全体检：解析各项目的依赖声明生成统一的 SBOM（CycloneDX 格式），与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议。

## 核心闭环

接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议

## 技术栈

- 桌面端：Go 1.27+（纯 Go，无 cgo）+ MyGO（`github.com/egoist/mygo`）；默认原生 UI，`--webview` 可选 WebView 承载早期 Vue 前端
- 数据层：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- 漏洞数据：每个生态一个本地 OSV SQLite 文件（`data/osv/<id>.sqlite`）；`index update / list` 管理下载、同步与状态
- 生态：`desktop/internal/ecosystem` 组件注册表（`ID / Name / OSVName / MatchOSV / IndexFile / Lockfiles / Normalize / Compare / Parse / Purl`），新增生态只需注册组件
- 早期版本：`backend/`（Python FastAPI 参考实现）与 `frontend/`（Vue 3 + Vite 前端）保留，供 `--webview` 模式嵌入与结果对照，不再是主线

## 生态支持（16 个内置生态）

| id | OSV 名 | 解析文件 | 解析范围与限制 |
| --- | --- | --- | --- |
| `npm` | `npm` | `package-lock.json`、`pnpm-lock.yaml` | v1 / v3 package-lock 与 pnpm v6 / v9；跳过 link 依赖 |
| `pypi` | `PyPI` | `requirements.txt`、`uv.lock`、`pyproject.toml` | 只接受精确固定版本（`==`）；跳过 editable / virtual |
| `maven` | `Maven` | `pom.xml` | 只解析直接依赖（`groupId:artifactId`）；尽力解析 `${prop}`、parent 与 dependencyManagement；**不解析传递依赖与外部 BOM import** |
| `go` | `Go` | `go.mod` | `require`（含 `// indirect`）；不执行 `replace` 映射 |
| `crates.io` | `crates.io` | `Cargo.lock` | 所有 `[[package]]` 的 name / version |
| `rubygems` | `RubyGems` | `Gemfile.lock` | 只读 `GEM` 段的 specs 顶层 gem；跳过依赖行，去掉 `-x86_64-linux` 等平台后缀 |
| `packagist` | `Packagist` | `composer.lock` | `packages` 与 `packages-dev`；匹配 OSV 生态名时接受 `Packagist:<source>` 前缀 |
| `nuget` | `NuGet` | `packages.lock.json`、`packages.config` | 读取 resolved 版本；两个文件都存在时合并去重 |
| `hex` | `Hex` | `mix.lock` | 只取 `{:hex, :pkg, "version"}` 条目；git/path 依赖跳过 |
| `pub` | `Pub` | `pubspec.lock` | 只取 `source: hosted` 的包；path/git/sdk 跳过 |
| `swifturl` | `SwiftURL` | `Package.resolved` | 支持 v1 `object.pins` 与 v2/v3 `pins`；包名取仓库地址（如 `github.com/apple/swift-atomics`）；只有 revision、没有版本号的 pin 跳过 |
| `github-actions` | `GitHub Actions` | `.github/workflows/*.yml`、`*.yaml` | 解析 YAML 中的 `uses: owner/action@ref`；跳过 `./` 本地 action 与 `docker://`；`ref` 可以是 tag 或 commit SHA |
| `cran` | `CRAN` | `renv.lock` | 只取 `Source: Repository` 的 CRAN/镜像包；Local/GitHub/Bioconductor 跳过 |
| `hackage` | `Hackage` | `cabal.project.freeze` | 提取 `any.<pkg> ==<version>` 约束；其他非精确约束忽略 |
| `opam` | `opam` | `opam.locked`、`*.opam.locked`、`opam.lock` | 只提取 `"pkg" {= "version"}` 精确约束；其他 opam 约束形式忽略 |
| `julia` | `Julia` | `Manifest.toml` | 支持 `[[deps.Pkg]]` 与旧式 `[[Pkg]]`；无 `version` 的标准库/Artifact 条目跳过 |

版本比较：npm / Go / crates.io / Packagist / Hex / Pub / SwiftURL / GitHub Actions / Julia 等 semver 系复用 semver；PyPI 用 PEP 440；Maven 用 ComparableVersion 风格限定词顺序（`alpha < beta < milestone < rc < snapshot < release < sp < unknown`）；RubyGems 用分段预发布规则；NuGet 比较四段数字与预发布标签；CRAN 把 `.` / `-` / `+` 当分段分隔；opam 把 `~` 排在预发布最低位；Hackage 与无法解析的版本回退到通用 token 比较（数字段按大整数、字母段忽略大小写，数字大于字母）。

## 添加项目与生态自动识别

添加项目时可在「本地路径」旁点「选择文件夹…」，也可以直接输入或粘贴路径。选择文件夹或路径变化后，原生 UI 调用 `ecosystem.Detect` 自动识别生态（`internal/ecosystem/detect.go`），成功时切换生态下拉并显示如「已识别：npm（package-lock.json）」的提示（evidence 为相对项目根目录的命中文件）；无法识别时提示「未能识别生态，请手动选择」，当前生态保持不变。仍可手动修改生态下拉：同一路径不会重复识别覆盖手动选择，路径再次变化时重新识别。

识别顺序固定：先锁文件/状态文件，再清单文件；同一层内按下列顺序检查，命中即停，glob 命中按文件名排序取第一个：

1. 锁文件层：npm（`package-lock.json` → `pnpm-lock.yaml` → `yarn.lock`）→ pypi（`uv.lock`）→ crates.io（`Cargo.lock`）→ rubygems（`Gemfile.lock`）→ packagist（`composer.lock`）→ nuget（`packages.lock.json`）→ hex（`mix.lock`）→ pub（`pubspec.lock`）→ swifturl（`Package.resolved`）→ cran（`renv.lock`）→ hackage（`cabal.project.freeze`）→ opam（`opam.locked` → `*.opam.locked`）→ julia（`Manifest.toml`）。
2. 清单文件层：npm（`package.json`）→ pypi（`requirements.txt` → `requirements-*.txt` → `pyproject.toml` → `Pipfile`）→ maven（`pom.xml`）→ go（`go.mod`）→ crates.io（`Cargo.toml`）→ rubygems（`Gemfile`）→ packagist（`composer.json`）→ nuget（`packages.config` → `*.csproj`）→ hex（`mix.exs`）→ pub（`pubspec.yaml`）→ github-actions（`.github/workflows/*.yml` → `*.yaml`）→ hackage（`*.cabal`）→ opam（`*.opam`）→ julia（`Project.toml`）。

例如目录同时有 `pom.xml` 和 `Cargo.lock` 时识别为 crates.io（锁文件优先）；同时只有 `pom.xml` 和 `package.json` 时识别为 npm（同一层按固定顺序）。空目录、不存在的路径或传入文件路径返回未识别。

## 目录结构

```
sbom-impact/
├── AGENTS.md            # 给 AI 的项目说明书
├── README.md            # 项目简介与启动方式
├── docs/
│   ├── requirements.md  # 需求分析
│   └── design.md        # 系统设计：架构、表结构、API、OSV 单文件
├── paper/
├── desktop/             # Go + MyGO 桌面应用（主线，纯 Go，无 cgo）
│   ├── main.go          # 默认原生 UI；--webview 可选；index 子命令
│   ├── internal/
│   │   ├── ecosystem/   # 生态组件接口、注册表、16 个生态解析器、规范化、版本比较、PURL
│   │   ├── store/       # SQLite（projects / snapshots / vulnerability_hits，含旧 CHECK 迁移）
│   │   ├── sbom/        # 调用生态组件生成 CycloneDX components
│   │   ├── osv/         # OSV 单文件存储与匹配、严重级别、同步（集合同构 + 流式增量 + 周期全量 diff）
│   │   ├── report/      # 影响面聚合与排序
│   │   ├── service/     # 项目添加 / 扫描 / 删除
│   │   ├── nativeui/    # 原生 UI：项目、报告、快照历史、漏洞库
│   │   ├── api/         # /api/v1 七个接口（--webview 模式）
│   │   ├── osvindex/    # index 子命令逻辑（update / list）
│   │   ├── paths/       # 仓库根与数据路径解析
│   │   └── web/         # 嵌入前端静态资源（build.ps1 生成）
│   ├── cmd/osvindex/    # 独立 OSV 数据 CLI（与 exe index 等价）
│   └── scripts/build.ps1
├── backend/             # 早期版本：FastAPI 参考实现
├── frontend/            # 早期版本：Vue 3 前端（--webview 时嵌入）
└── data/                # SQLite 数据库与各生态 OSV 数据（不入库）
```

## 构建与运行

从源码构建依赖：Go 1.27+（在 PATH 中）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。直接运行已构建的 exe 不需要 Node.js 或 Python。

```powershell
# 1) 构建（前端资源 + exe，输出 desktop/dist/sbom-impact.exe）
pwsh -File desktop/scripts/build.ps1

# 2) 漏洞库数据准备（默认每个生态一个文件：data/osv/<id>.sqlite）
#    窗口版 exe 是 GUI 子系统程序，PowerShell 里要接管道才会等它结束并捕获输出
desktop\dist\sbom-impact.exe index update --ecosystem all | Out-String      # 首次下载 all.zip，之后默认增量（或逗号分隔 id）
desktop\dist\sbom-impact.exe index list | Out-String                       # 表格列出各生态状态 / 记录数 / 条目数 / 文件大小

# 3) 运行（默认原生 UI：不启动 WebView，不监听端口）
desktop\dist\sbom-impact.exe

#    可选：WebView 模式（嵌入早期 Vue 前端，静态资源走 mygo 方案，/api/v1 走 api 方案）
desktop\dist\sbom-impact.exe --webview

# 4) 测试
cd desktop
go test ./...
```

`desktop/dist/sbom-impact.exe` 是单个可执行文件，按 Windows GUI 子系统构建（`-ldflags "-H=windowsgui"`）：直接运行（或 `--webview`）打开原生窗口，不会带控制台窗口。带 `index …` 子命令时照常写继承的 stdout 并返回退出码，但 PowerShell 对 GUI 子系统程序默认不等待，所以命令行里要把输出接上管道，例如 `desktop\dist\sbom-impact.exe index list | Out-String`（或 `| Out-Host`），这样 PowerShell 会等它结束并拿到输出与 `$LASTEXITCODE`。

### index update 同步策略

- **单文件 schema（`format_version=3`）**：`meta(key, value)`、`records(id, modified)`、`vulns(pkg, osv_id, entry)` 与索引 `idx_vulns_osv_id`。不保存原始 OSV JSON，也不做额外压缩；不再存在独立快照目录、索引目录或 raw 表。
- **首次 / `--force` / `--full`**：先拉完整 `modified_id.csv`，再下载 `all.zip` 到临时文件逐个解压解析，在同一事务写 `records + vulns + meta`（`all.zip` 内所有记录都进 `records`，withdrawn 记录只写 `records`、不生成 `vulns` 行），最后做 `VACUUM` 并原子替换目标 SQLite。
- **集合同构的 CSV 对比**：`modified_id.csv` 的行就是 `records(id, modified)` 的投影，先插入临时表 `incoming`。轻量增量流式读取 CSV，遇到时间严格小于当前水位线（直接 `SELECT MAX(modified) FROM records`，不另存 `meta.watermark`）就停止并关闭响应；完整 diff（距上次 `full_diff_at` 满 7 天或 `--full-diff`）读取整份 CSV。两者之后走同一段逻辑：`incoming LEFT JOIN records` 得到新增/改动 ID 并拉取单条 `<ID>.json`，事务内 upsert `records` 并按 `osv_id` 删旧插新 `vulns`；完整 diff 额外删除 `records` 中有而 `incoming` 中没有的条目及其 `vulns` 行。
- **withdrawn**：非空 `withdrawn` 记录仍保存在 `records`，但 `vulns` 不保留其行，因此全量对比不会把它当作新条目反复拉取，也不会参与匹配。
- **重建代价**：本地不留原始 JSON；将来 schema 变更需要重建时，通过 `index update --force` 重新下载 `all.zip` 生成新文件。旧 `format_version=2` 文件按版本不匹配当作未准备，`index update` 会走全量重建。
- **输出**：增量输出 `incremental: added N, updated M, removed K in X s`；全量对比输出 `full_diff: ...`；首次输出 `full: N records ...`。
- `--ecosystem` 默认 `all`（全部 16 个内置生态），支持逗号分隔 id；`--data-dir` 可指定数据目录。

### 环境变量与数据位置

- 漏洞数据目录：默认 `data/osv/`，每个生态一个文件（`npm.sqlite`、`pypi.sqlite`、`maven.sqlite`、`crates.io.sqlite` 等）；`OSV_DATA_DIR` 环境变量或 `--data-dir` 可覆盖。
- 数据库：默认 `data/sbom_impact.db`，`DATABASE_URL=sqlite:///...` 可覆盖；旧的 `projects.ecosystem` CHECK 约束会在打开时自动迁移，旧 npm/pypi 数据保留。
- `SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 扫描时若该生态没有可读的 OSV 数据文件，扫描仍成功但带 `warning`：提示该生态漏洞库未准备，可到「漏洞库」页一键更新或运行 `index update`。
- 真实数据回归（npm/PyPI）：设置 `SBOM_IMPACT_REAL_DATA=1` 与 `SBOM_IMPACT_REAL_OSV_DATA`（指向 `data/osv`）后运行 `go test ./internal/api -run TestRealDataProjects -v`。

### 原生 UI 的「漏洞库」页

第四个页签「漏洞库」每行展示生态、OSV 名称、状态（就绪 / 未准备）、记录数、文件大小与「更新」操作；页头提供「一键更新」与「刷新状态」。更新在后台 goroutine 执行，显示进度文本，任务进行中禁用按钮，完成后自动刷新状态，出错显示错误信息；单行更新与「一键更新」都调用与 CLI 相同的 `osv.UpdateEcosystem`（有本地数据走轻量增量，首次或满 7 天走全量流程）。项目页在没有任何可用生态数据时显示「漏洞库未准备」提示与「前往漏洞库」跳转按钮。
