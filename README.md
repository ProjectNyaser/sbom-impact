# sbom-impact

基于 SBOM 的多项目依赖漏洞影响面分析系统（Go + MyGO 桌面应用）

## 这是什么

给多个本地项目做依赖安全体检：解析各项目的依赖声明生成统一的 SBOM（CycloneDX 格式），与本地缓存的 OSV 漏洞数据匹配，输出按项目、组件、漏洞三级汇总的影响面报告与最小升级建议。

## 核心闭环

接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议

## 技术栈

- 桌面端：Go 1.27+（纯 Go，无 cgo）+ MyGO（`github.com/egoist/mygo`）；界面由 MyGO 原生 UI 直接绘制，不监听端口
- 数据层：SQLite（`modernc.org/sqlite`，纯 Go 驱动）
- 漏洞数据：每个生态一个本地 OSV SQLite 文件（`data/osv/<id>.sqlite`）；`index update / list` 管理下载、同步与状态
- 生态：`internal/ecosystem` 组件注册表（`ID / Name / OSVName / MatchOSV / IndexFile / Lockfiles / Normalize / Compare / Parse / Purl`），新增生态只需注册组件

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

### MAL 恶意包

OpenSSF Malicious Packages 的报告以 `MAL-*` 的 ID 混在各生态 OSV feed 中（`affected.package.ecosystem` 仍是 npm / PyPI 等），不需要额外数据源。本项目把它和 CVE/GHSA 一同接入并单独归类：`osv.IsMaliciousID` 按 `MAL-` 前缀识别，匹配时严重级别记为 `malicious`（不冒充 CVSS），影响面报告里排在所有严重级别之前、用红色「恶意」徽标；修复版本显示「无修复版本（建议移除）」，详情标题为「恶意包详情」；严重级别筛选下拉含「恶意 (malicious)」，汇总栏会出现「恶意 N」。实测本地 npm 库 234,858 条 `vulns` 行中有 226,061 条为 MAL（PyPI 12,258 / 27,897，RubyGems 4,380 / 5,603，crates.io 33 / 3,804，Go 26 / 13,092，Packagist 1 / 8,304）；演示的 4 个项目无 MAL 命中。

## 添加项目与生态自动识别

添加项目时可在「本地路径」旁点「选择文件夹…」，也可以直接输入或粘贴路径。选择文件夹或路径变化后，原生 UI 调用 `ecosystem.DetectCandidates` 收集目录内所有命中的生态（`internal/ecosystem/detect.go`，evidence 为相对项目根目录的命中文件）：

- **按项目接入**：表单只读显示「将接入：<id>（<evidence>）、…」，添加时把检测到的全部生态一次性挂到同一个项目下，不再手动选择生态；
- **混合栈**：同一目录同时有多个受支持文件时，所有命中生态共享一个项目记录，项目卡片并排显示多个生态徽标；每个生态各自保存最近尝试/成功状态与指纹，命中按项目与生态归属；
- **零候选**：提示「未找到支持的依赖声明文件，无法扫描」并禁用「添加项目」；
- **路径唯一**：`projects.path` 唯一，同一路径只允许一个项目；重复添加提示「该项目路径已存在」。
- **持续发现**：添加后常驻服务每轮对账、以及手动扫描前都会重新调用 `DetectCandidates`；目录里新出现的受支持文件会追加到该项目并自动扫描。已接入生态的依赖文件消失时不自动删行，按现有失败语义记录错误并保留它上次成功结果。

识别只覆盖各生态解析器真正支持的入口文件，不再把 `package.json`、`yarn.lock`、`Pipfile`、`Cargo.toml`、`Gemfile`、`*.csproj` 等解析器读不了的文件当成可识别证据。跨生态按固定顺序收集候选（决定生态列表顺序）：

npm → pypi → crates.io → rubygems → packagist → nuget → hex → pub → swifturl → cran → hackage → opam → julia → maven → go → github-actions。

同一生态内按解析器读取顺序检查，只取第一个命中：npm 为 `package-lock.json` → `pnpm-lock.yaml`；pypi 为 `requirements.txt` → `uv.lock` → `pyproject.toml`；nuget 为 `packages.lock.json` → `packages.config`；opam 为 `opam.locked` → `*.opam.locked` → `opam.lock`；github-actions 为 `.github/workflows/*.yml` → `.github/workflows/*.yaml`；其余生态各只有一个入口文件。glob 命中按文件名排序取第一个，evidence 返回相对项目根的斜杠路径。

例如目录同时有 `pom.xml` 和 `Cargo.lock` 时，项目会同时接入 crates.io 与 maven 两个生态；只有 `package.json` 时零候选并禁止添加，因为 npm 解析器只读 `package-lock.json` 与 `pnpm-lock.yaml`。空目录、不存在的路径或传入文件路径返回空候选。

## 目录结构

```
sbom-impact/
├── AGENTS.md            # 给 AI 的项目说明书
├── README.md            # 项目简介与启动方式
├── go.mod               # module sbom-impact
├── cmd/sbom-impact/     # 主程序入口（package main）
│   ├── main.go          # 原生 UI 入口；常驻服务；日志/配置/托盘接线；index 子命令
│   ├── tray.go          # 系统托盘控制器（打开主窗口 / 退出）
│   ├── icon.go          # 内嵌应用/托盘图标 PNG（//go:embed）与尺寸校验
│   ├── assets/icon/     # 图标资源（icon-256.png、tray-32.png、icon.ico、app.rc）
│   ├── generate_windows.go # //go:generate：Windows 调用 tools/build 构建 bin/sbom-impact.exe（-H=windowsgui）
│   ├── generate_other.go   # //go:generate：其他平台输出 bin/sbom-impact
│   ├── singleinstance_windows.go # Windows 命名互斥体单实例锁，第二个实例唤起已有窗口
│   └── singleinstance_other.go   # 非 Windows 的临时锁文件单实例回退
├── docs/
│   ├── requirements.md  # 需求分析
│   ├── design.md        # 系统设计：架构、表结构、服务接口、OSV 单文件
│   └── defense-notes.md # 答辩演示脚本与预问预答
├── paper/
├── tools/build/         # Windows 构建辅助：在 obj/build-stage 暂存包、生成资源并编译 exe
├── internal/
│   ├── ecosystem/       # 生态组件接口、注册表、16 个生态解析器、规范化、版本比较、PURL、目录探测
│   ├── store/           # SQLite（projects / project_ecosystems / vulnerability_hits，含旧库迁移）
│   ├── sbom/            # 调用生态组件生成 CycloneDX components
│   ├── osv/             # OSV 单文件存储与匹配、严重级别、同步（集合同构 + 流式增量 + 周期全量 diff）
│   ├── report/          # 影响面聚合与排序
│   ├── service/         # 项目添加 / 持续发现 / 扫描；指纹（锁文件 sha256 + OSV 戳）
│   ├── automation/      # 常驻服务：启动对账、指纹轮询、变化才重扫、周期自动增量更新
│   ├── config/          # data/config.json + 环境变量覆盖（轮询间隔、自动更新开关与周期）
│   ├── nativeui/        # 原生 UI：项目、报告、漏洞库三个页签；项目批量选择/扫描/删除；页头常驻状态行与主题切换
│   ├── osvindex/        # index 子命令逻辑（update / list）
│   ├── paths/           # 数据根（环境变量 > exe 目录 > cwd）与 data/logs/app.log 轮转
├── obj/                 # 构建中间目录（不入库；暂存包与生成的资源）
└── bin/                 # 最终构建产物目录（不入库；go build -o 自动创建）
    ├── sbom-impact.exe  # 构建产物（拷到哪，data/ 就落在哪）
    └── data/            # SQLite 数据库、各生态 OSV 数据、config.json、logs/（不入库）
```

## 构建与运行

从源码构建需要 Go 1.27+（在 PATH 中），不需要 Node 或额外构建脚本；Windows 上还需要 MSYS2 的 `windres` 在 PATH 中。`go generate ./...` 调用 `tools/build`：把 `cmd/sbom-impact` 主包暂存到 `obj/build-stage`，在那里用 `windres` 把 `cmd/sbom-impact/assets/icon/app.rc` 编译成 `rsrc_windows_amd64.syso`，再编译输出 `bin/sbom-impact.exe`，结束后清理暂存目录；源码树不落构建产物。其他平台不需要 `windres`。直接运行已构建的 exe 不需要任何运行时；重画图标时替换 `cmd/sbom-impact/assets/icon/` 下的 PNG/ICO，构建时会自动重编资源。

数据目录规则：`SBOM_IMPACT_ROOT` > exe 所在目录 > 当前工作目录。开发时构建产物在 `bin/`，所以数据落在 `bin/data/`；发布时把 `sbom-impact.exe` 拷到哪，`data/` 就跟着落在哪，不看快捷方式的起始位置。

```powershell
# 1) 构建（执行 generate_*.go 里的 //go:generate，按当前 GOOS 选择：Windows 输出 bin/sbom-impact.exe，其他平台输出 bin/sbom-impact）
go generate ./...

# 2) 漏洞库数据准备（默认每个生态一个文件：data/osv/<id>.sqlite）
#    窗口版 exe 是 GUI 子系统程序，PowerShell 里要接管道才会等它结束并捕获输出
bin\sbom-impact.exe index update --ecosystem all | Out-String  # 首次下载 all.zip，之后默认增量（或逗号分隔 id）
bin\sbom-impact.exe index list | Out-String                   # 表格列出各生态状态 / 记录数 / 条目数 / 文件大小

# 3) 运行（原生 UI，不监听端口）
bin\sbom-impact.exe

# 4) 测试
go test ./...
```

`sbom-impact.exe` 是单个可执行文件，按 Windows GUI 子系统构建（`-ldflags "-H=windowsgui"`）：直接运行打开原生窗口，不会带控制台窗口。带 `index …` 子命令时照常写继承的 stdout 并返回退出码，但 PowerShell 对 GUI 子系统程序默认不等待，所以命令行里要把输出接上管道，例如 `bin\sbom-impact.exe index list | Out-String`（或 `| Out-Host`），这样 PowerShell 会等它结束并拿到输出与 `$LASTEXITCODE`。

### index update 同步策略

- **单文件 schema（`format_version=3`）**：`meta(key, value)`、`records(id, modified)`、`vulns(pkg, osv_id, entry)` 与索引 `idx_vulns_osv_id`。不保存原始 OSV JSON，也不做额外压缩；不再存在独立快照目录、索引目录或 raw 表。
- **首次 / `--force` / `--full`**：先拉完整 `modified_id.csv` 作为回退时间表，再下载 `all.zip` 到临时文件逐个解压解析；每条记录的 `modified` 优先取 `all.zip` JSON 里的字段，JSON 缺失时才回退 CSV 时间，避免用远端清单时间覆盖旧记录的真实修改时间。随后在同一事务写 `records + vulns + meta`（`all.zip` 内所有记录都进 `records`，withdrawn 记录只写 `records`、不生成 `vulns` 行），最后做 `VACUUM` 并原子替换目标 SQLite。全量响应不是条件请求，因此不写入 CSV 的 `ETag` / `Last-Modified`，旧校验值随旧文件一起替换掉。
- **条件请求（RSS 式刷新）**：增量同步成功后把响应的 `ETag` / `Last-Modified` 存入 `meta` 的 `csv_etag` / `csv_last_modified`；下次请求带 `If-None-Match` / `If-Modified-Since`，内容未变时服务器返回 `304 Not Modified`，不读正文也不拉任何记录，输出 `not modified (HTTP 304)`；只有同步成功才更新这两个校验值，失败时保留旧值以便下次重试。全量更新后的第一次增量从无条件请求开始，成功后建立校验值。
- **集合同构的 CSV 对比**：`modified_id.csv` 的行就是 `records(id, modified)` 的投影，先插入临时表 `incoming`。轻量增量流式读取 CSV，遇到时间严格小于当前水位线（直接 `SELECT MAX(modified) FROM records`，不另存 `meta.watermark`）就停止并关闭响应；完整 diff（距上次 `full_diff_at` 满 7 天或 `--full-diff`）读取整份 CSV。两者之后走同一段逻辑：`incoming LEFT JOIN records` 得到新增/改动 ID 并拉取单条 `<ID>.json`，事务内 upsert `records` 并按 `osv_id` 删旧插新 `vulns`；完整 diff 额外删除 `records` 中有而 `incoming` 中没有的条目及其 `vulns` 行。
- **withdrawn**：非空 `withdrawn` 记录仍保存在 `records`，但 `vulns` 不保留其行，因此全量对比不会把它当作新条目反复拉取，也不会参与匹配。
- **重建代价**：本地不留原始 JSON；将来 schema 变更需要重建时，通过 `index update --force` 重新下载 `all.zip` 生成新文件。旧 `format_version=2` 文件按版本不匹配当作未准备，`index update` 会走全量重建。
- **输出**：增量输出 `incremental: added N, updated M, removed K in X s`；全量对比输出 `full_diff: ...`；首次输出 `full: N records ...`。
- `--ecosystem` 默认 `all`（全部 16 个内置生态），支持逗号分隔 id；`--data-dir` 可指定数据目录。

### 环境变量与数据位置

- 数据根：`SBOM_IMPACT_ROOT` 可显式指定；否则取 exe 所在目录（exe 拿不到时回退当前工作目录）。
- 漏洞数据目录：默认 `data/osv/`（相对数据根；仓库内即 `bin/data/osv/`），每个生态一个文件（`npm.sqlite`、`pypi.sqlite`、`maven.sqlite`、`crates.io.sqlite` 等）；`OSV_DATA_DIR` 环境变量或 `--data-dir` 可覆盖。
- 数据库：默认 `data/sbom_impact.db`（相对数据根；仓库内即 `bin/data/sbom_impact.db`），`DATABASE_URL=sqlite:///...` 可覆盖；业务库有三张表：`projects`（项目，路径唯一）、`project_ecosystems`（每个生态各自的最近尝试/成功状态与指纹）、`vulnerability_hits`（当前有效命中，按项目与生态归属）。成功扫描只替换该生态的命中，失败只更新该生态的尝试状态并保留上次成功结果；旧库（早期单生态 `projects`、`snapshots` 历史、旧 `vulnerability_hits.snapshot_id`）会在打开时自动迁移并合并为项目 + 多生态。
- 日志：`data/logs/app.log`，超过 1 MiB 轮转为 `app.log.1`；启动信息、托盘不可用、自动化错误都写这里。
- 配置：可选 `data/config.json`，缺省 `{"poll_seconds": 60, "auto_update": true, "auto_update_hours": 6}`；文件里的字段覆盖默认值，环境变量再覆盖文件：`SBOM_IMPACT_AUTO_UPDATE=off`、`SBOM_IMPACT_POLL_SECONDS`、`SBOM_IMPACT_AUTO_UPDATE_HOURS`。非法 JSON 或非正数会在日志里报错并回退默认值。
- 扫描时若该生态没有可读的 OSV 数据文件，扫描仍成功但带 `warning`：提示该生态漏洞库未准备，可到「漏洞库」页一键更新或运行 `index update`。
- 真实数据回归（npm/PyPI）：设置 `SBOM_IMPACT_REAL_DATA=1` 与 `SBOM_IMPACT_REAL_OSV_DATA`（指向 `bin/data/osv`）后运行 `go test ./internal/service -run TestRealDataProjects -v`。

### 常驻自动监视

应用运行期间，同一进程内的 `internal/automation` 服务一直在跑：

- 启动先对账一次，之后每 `poll_seconds`（默认 60 秒）先重新探测各项目目录（新出现的受支持生态会追加进项目并参与本轮扫描），再逐项目、逐生态比对指纹（该生态锁文件内容 sha256 + 该生态 OSV 数据戳 `MAX(records.modified)|COUNT(*)`）与该生态最近一次尝试的 `source_hash` / `osv_stamp`，两者都没变就跳过，变了才重扫并替换该生态的当前结果；旧库迁移后没有指纹的生态会在启动后各补扫一次。
- 按需首次下载：项目使用某个生态而本地还没有该生态 OSV 库时，常驻服务只为这个生态下载 `all.zip`（添加项目后立即触发，启动时对已有项目补查；同一生态失败后至少隔 1 小时再重试），下载完自动扫描该项目；未使用的生态不会被自动下载。
- 每 `auto_update_hours`（默认 6 小时）对**已有本地数据库**的生态做一次增量更新（不自动更新未准备的生态），更新完自动重扫受影响项目；`auto_update: false` 或 `SBOM_IMPACT_AUTO_UPDATE=off` 关掉定时更新。
- 手动「扫描」按钮始终重新扫描项目的全部生态并替换各自当前结果；单个生态解析失败只更新该生态的最近尝试状态与错误，保留它上一次成功结果，其他生态不受影响。漏洞库页的手动更新与自动更新共用同一把互斥锁，不会同时写同一个文件。
- 页头状态行显示「自动监视中：每 60 秒 检查项目锁文件与漏洞库，每 6 小时 自动更新已就绪的漏洞库 · 上次检查 HH:MM:SS」，正在重扫/更新或最近错误也在这里。
- **单一实例**：GUI 模式启动时获取 Windows 命名互斥体 `Local\sbom-impact-single-instance`；已有实例时第二个进程唤起已有主窗口（最小化或藏在托盘也会恢复）后直接退出；`index` 子命令在获取锁之前处理，不受影响。
- **托盘常驻**：窗口可关闭时进程不退出，而是隐藏到系统托盘继续运行常驻服务；左键点击托盘或右键菜单「打开主窗口」恢复窗口，菜单「退出」才真正结束进程。托盘创建失败时记日志并退回「关窗即退出」。不做开机自启与系统服务。
- **自定义图标与版本信息**：窗口/任务栏、托盘与 exe 统一使用同一套图标：深墨圆角方块上的暖纸等距立方体包，被一道橙色闪电劈中（`cmd/sbom-impact/assets/icon/`，256 PNG 内嵌给窗口、32 PNG 内嵌给托盘、多尺寸 ICO 编入 exe）；exe 文件属性带 `FileVersion` / `ProductVersion` 1.0.0 与产品名称。

### 项目批量操作

项目页右上角的「添加项目」按钮用于展开/收起紧凑添加表单，默认收起，不占列表空间。项目列表卡片顶部内嵌批量操作栏：每张项目卡片标题左侧有方形选择框，可逐个勾选，也可用「全选 / 取消全选」；栏内实时显示「已选 N / M 个项目」，并提供「批量扫描」与「批量删除」。项目卡片采用两行紧凑布局：第一行是选择框、名称、全部已发现生态的徽标、单行路径（悬停看完整路径）与操作按钮，第二行内联显示最近扫描、状态、组件数与漏洞数，一屏可完整显示四条项目。

项目卡片第二行显示最近扫描时间、状态、组件数与漏洞数；最近一次扫描失败时额外显示最近成功时间与失败原因，组件数与漏洞数仍来自上一次成功结果。界面只保留项目、影响面报告、漏洞库三个一级页签，不提供快照历史视图。

- **批量扫描**：在单个后台 goroutine 中按项目列表顺序逐个扫描，卡片依次显示「扫描中…」与逐条结果，批量栏显示「正在扫描 i/n：项目名」进度，完成后自动刷新项目列表与影响面报告；选中状态保留。切到其他页签时批量任务继续在后台执行，进度与结果保留，回到项目页仍能看到。
- **批量删除**：点击后先展开红色确认条，列出将删除的项目数量与「当前扫描结果与漏洞命中会一并移除」的提示；「确认删除」才真正删除，「取消」保留选择。删除所选项目后清空选择并刷新页面。
- 批量任务进行中，选择框、全选、批量按钮与逐项目扫描/删除都会禁用，避免并发冲突；单项目扫描切页时仍丢弃界面回调（扫描继续写库，下次进入页面重新加载）。

### 原生 UI 的「影响面报告」页

报告页顶部汇总受影响项目、受影响组件、漏洞数与严重级别分布，汇总数字随筛选条件变化。下方筛选条由项目下拉、严重级别下拉、一个统一搜索框与「重置筛选」组成：搜索框不区分大小写，按子串匹配漏洞 ID、组件名、组件版本、生态、漏洞摘要与项目名，输入 300ms 防抖。漏洞列表按严重级别排序，详情原位展开。

### 原生 UI 的「漏洞库」页

第三个页签「漏洞库」每行展示生态、OSV 名称、状态（就绪 / 未准备）、记录数、文件大小与「更新」操作；页头提供「一键更新」与「刷新状态」。更新在后台 goroutine 执行，显示进度文本，任务进行中禁用按钮，完成后自动刷新状态，出错显示错误信息；单行更新与「一键更新」都调用与 CLI 相同的 `osv.UpdateEcosystem`（有本地数据走轻量增量，首次或满 7 天走全量流程），并与常驻服务的定时更新共用互斥锁。

首次安装（没有任何生态数据）时，项目页提示会说明「添加项目后会自动下载该项目生态的漏洞库」，并保留可选的「下载全部 16 个生态（约 320 MB）」按钮（点击切到漏洞库页并全量更新）；只添加一个 npm 项目就只会下载 npm 的库，下载完成后提示自动消失，即可离线使用。

### 原生 UI 主题

取自 Hana 的两套主题 token：「暖纸」（`warm-paper`：背景 `#F8F4ED`、卡面 `#FCFAF5`、正文 `#3B3D3F`、辅文 `#6B6F73`、暖棕半透明边线 `rgba(122, 96, 88, 0.18)`、印章青蓝 `#537D96`、Hana 全局 `--radius-md` 8px 圆角与 1px 边线）和「青夜」（`midnight`：深灰蓝底 `#383E43`、卡面 `#41484E`、文字 `#EBEEF0`、强调蓝 `#93BCD8`、8px 圆角）。页头右侧只有一个主题图标按钮，显示当前模式并按「跟随系统 → 浅色主题 → 深色主题 → 跟随系统」循环：显示器（跟随系统，默认）、太阳（浅色）、月亮（深色），悬停 tooltip 显示当前模式；跟随系统时由 `mygo.Theme.IsDark` 与 `OnUpdated` 决定并响应系统外观变化，显式选择浅色/深色时固定为对应主题，每次切换都通过 `mygo.Theme.SetSource` 同步窗口外观来源；颜色与边线随主题变化（两者共用 Hana 全局 8px 圆角）。
