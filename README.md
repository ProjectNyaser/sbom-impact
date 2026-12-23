# sbom-impact

基于 SBOM 的多项目依赖漏洞影响面分析系统（Go + MyGO 桌面应用）

## 这是什么

给多个本地项目做依赖安全体检：解析各项目的依赖声明生成统一的 SBOM（CycloneDX 格式），与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议。

## 核心闭环

接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议

## 技术栈

- 桌面端：Go 1.27+（纯 Go，无 cgo）+ MyGO（`github.com/egoist/mygo`）；默认原生 UI，`--webview` 可选 WebView 承载早期 Vue 前端
- 数据层：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- 漏洞数据：本地 OSV 快照 + 按生态独立的紧凑 SQLite 索引（`data/osv-index/<id>.sqlite`）；`index fetch / build / update / list` 管理下载、建索引、增量同步与状态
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

## 目录结构

```
sbom-impact/
├── AGENTS.md            # 给 AI 的项目说明书
├── README.md            # 项目简介与启动方式
├── docs/
│   ├── requirements.md  # 需求分析
│   └── design.md        # 系统设计：架构、表结构、API、索引
├── paper/
├── desktop/             # Go + MyGO 桌面应用（主线，纯 Go，无 cgo）
│   ├── main.go          # 默认原生 UI；--webview 可选；index 子命令
│   ├── internal/
│   │   ├── ecosystem/   # 生态组件接口、注册表、16 个生态解析器、规范化、版本比较、PURL
│   │   ├── store/       # SQLite（projects / snapshots / vulnerability_hits，含旧 CHECK 迁移）
│   │   ├── sbom/        # 调用生态组件生成 CycloneDX components
│   │   ├── osv/         # OSV 匹配、严重级别、索引构建、fetch、update（流式增量 + 周期全量 diff）
│   │   ├── report/      # 影响面聚合与排序
│   │   ├── service/     # 项目添加 / 扫描 / 删除
│   │   ├── nativeui/    # 原生 UI：项目、报告、快照历史、漏洞库（数据/索引）
│   │   ├── api/         # /api/v1 七个接口（--webview 模式）
│   │   ├── osvindex/    # index 子命令逻辑（fetch / build / update / list）
│   │   ├── paths/       # 仓库根与数据路径解析
│   │   └── web/         # 嵌入前端静态资源（build.ps1 生成）
│   ├── cmd/osvindex/    # 独立索引 CLI（与 exe index 等价）
│   └── scripts/build.ps1
├── backend/             # 早期版本：FastAPI 参考实现
├── frontend/            # 早期版本：Vue 3 前端（--webview 时嵌入）
└── data/                # SQLite 数据库、OSV 快照与索引（不入库）
```

## 构建与运行

从源码构建依赖：Go 1.27+（在 PATH 中）、Node.js 20+ 与 pnpm（`build.ps1` 会重建嵌入的前端资源并编译 exe）。直接运行已构建的 exe 不需要 Node.js 或 Python。

```powershell
# 1) 构建（前端资源 + exe，输出 desktop/dist/sbom-impact.exe）
pwsh -File desktop/scripts/build.ps1

# 2) 漏洞库数据准备（OSV 快照默认 data/osv-snapshot/<OSVName>/，索引默认 data/osv-index/<id>.sqlite）
#    窗口版 exe 是 GUI 子系统程序，PowerShell 里要接管道才会等它结束并捕获输出
desktop\dist\sbom-impact.exe index fetch --ecosystem all | Out-String      # 下载全部内置生态 all.zip（或逗号分隔 id）
desktop\dist\sbom-impact.exe index build --ecosystem all | Out-String      # 为已有快照的生态建索引（缺快照跳过并提示 fetch）
desktop\dist\sbom-impact.exe index update --ecosystem all | Out-String     # 同步 OSV 数据并更新索引
desktop\dist\sbom-impact.exe index list | Out-String                       # 表格列出各生态快照/索引状态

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

- **首次 / `--force` / `--full`**：下载该生态 `all.zip` 全量解压并全量建索引；用完整 `modified_id.csv` 初始化索引内的 `file_state(id, modified)` 与 `meta.watermark`，并记录 `meta.full_diff_at`。
- **默认轻量增量**：流式读取 `modified_id.csv`（倒序），遇到时间严格小于 `watermark` 立即停止并关闭响应；对 `ts >= watermark` 的记录（相同时间戳也会再经手一次，幂等）下载单条 `<ID>.json`、写入快照、按 `osv_id` 删旧行插新行并更新 `file_state`；结束把 `watermark` 设为 CSV 第一行时间。已一致且本地文件存在的记录跳过。
- **周期全量对比**：距上次 `full_diff_at` 超过 7 天（或传 `--full-diff`）时下载完整 CSV 与 `file_state` 全量 diff：新增下载、改动替换、本地有而远端已无的 ID 删除本地 JSON 与索引行，最后整体替换 `file_state` 与 `watermark`。
- **withdrawn 过滤**：索引构建、原始快照回退与增量更新都跳过非空 `withdrawn` 记录，已有旧行会在更新/重建时移除。
- `--ecosystem` 支持逗号分隔 id；`index`（不带子命令或 `--ecosystem all`）与 `index fetch` 默认 all，`index build` 的 all 只构建已有快照的生态，`index update` 默认 all。
- 增量输出 `incremental: added N, updated M, removed K in X s`；全量对比输出 `full diff: ...`。

### 环境变量与数据位置

- 快照：默认 `data/osv-snapshot/<OSVName>/`（OSV 原名，保留大小写与空格，如 `Go`、`GitHub Actions`、`crates.io`）；`OSV_SNAPSHOT_DIR` 可覆盖。
- 索引：默认 `data/osv-index/<id>.sqlite`（`npm.sqlite`、`pypi.sqlite`、`maven.sqlite`、`crates.io.sqlite` 等）；`OSV_INDEX_DIR` 可覆盖。索引仍为 `meta + vulns`，`format_version=1`，新增 `file_state` 表与 `idx_vulns_osv_id` 索引。
- 数据库：默认 `data/sbom_impact.db`，`DATABASE_URL=sqlite:///...` 可覆盖；旧的 `projects.ecosystem` CHECK 约束会在打开时自动迁移，旧 npm/pypi 数据保留。
- `SBOM_IMPACT_ROOT` 可显式指定仓库根目录。
- 扫描时若该生态没有可读索引或原始快照，扫描仍成功但带 `warning`：提示该生态索引未准备，可运行 `index fetch` 下载并用 `index` 构建。
- 真实数据回归（npm/PyPI）：设置 `SBOM_IMPACT_REAL_DATA=1` 与 `SBOM_IMPACT_REAL_OSV_SNAPSHOT` 后运行 `go test ./internal/api -run TestRealDataProjects -v`。

### 原生 UI 的「漏洞库」页

第四个页签「漏洞库」列出全部内置生态的快照文件数、索引条数与大小、状态（就绪 / 缺索引 / 缺快照）；提供「下载快照」「构建索引」「一键更新」和「刷新状态」。下载、构建与更新在后台 goroutine 执行，显示进度文本，任务进行中禁用按钮，完成后自动刷新状态，出错显示错误信息；「一键更新」调用与 CLI 相同的 `osv.UpdateEcosystem`（有索引状态走轻量增量，首次或满 7 天走全量流程）。项目页在没有任何可用索引时显示明显提示与「前往漏洞库」跳转按钮。
