# AGENTS.md

## 1. 项目简介

sbom-impact：基于 SBOM 的多项目依赖漏洞影响面分析系统。

核心闭环：接入项目 → 生成 SBOM 并匹配漏洞 → 查看影响面与升级建议。

## 2. 技术栈与目录约定

- 主线：纯 Go + MyGO 桌面应用（`github.com/egoist/mygo`，无 cgo）；界面由 MyGO 原生 UI 直接绘制，不监听端口
- 生态：`internal/ecosystem/` 组件注册表（`Register / Get / All`，All 按 id 排序）；`Ecosystem` 接口含 `ID / Name / OSVName / MatchOSV / IndexFile / Lockfiles / Normalize / Compare / Parse / Purl`；批量新增生态必须通过注册表，不写死字符串
- 数据库：SQLite（`modernc.org/sqlite`，纯 Go），`data/sbom_impact.db`（不入库）；业务库三张表：`projects`（项目，`path` 唯一）、`project_ecosystems`（每个生态各自的当前扫描状态与指纹）、`vulnerability_hits`（当前有效命中，按项目与生态归属）。旧版单生态 `projects`、`snapshots` 历史与旧 `vulnerability_hits.snapshot_id` 在 `store.Open` 中自动迁移：先折叠快照历史为单生态当前状态，再按路径把同路径多生态合并为一个项目 + 多条 `project_ecosystems`（保留状态、指纹与命中，重建外键并校验）
- 漏洞数据：每个生态一个本地 OSV SQLite 文件 `data/osv/<id>.sqlite`（`meta + records + vulns`，`format_version=3`，不存原始 JSON）；无独立快照目录、索引目录或 raw 表
- 形态：单进程桌面程序，无 HTTP 接口、无前端构建链；同一进程内运行 `internal/automation` 常驻服务（启动对账 + 每 `poll_seconds` 指纹轮询 + 每 `auto_update_hours` 对已就绪生态自动增量更新），托盘可用时关窗隐藏到托盘继续运行、菜单退出，托盘不可用则关窗即退出；早期 Python 实现、`--webview` 模式与 Vue 前端已移出仓库（历史提交可查）
- 需求与设计文档：`docs/requirements.md`、`docs/design.md`；答辩演示脚本与预问预答：`docs/defense-notes.md`
- 论文：`paper/paper.md`（纯 Markdown）

分层（仓库根）：

- `bin/` 构建产物目录（不入库，由 `go build -o` 自动创建；`bin/sbom-impact.exe` 与 `bin/data/` 同级，拷到哪数据就落在哪）
- `cmd/sbom-impact/main.go` 窗口入口（`ui.View(app.View)` 原生 UI；GUI 模式先获取单实例锁，重复启动唤起已有窗口后退出；`paths.OpenLog` 重定向日志、`config.Load` 读配置并驱动 automation 间隔、`setupTray` 托盘与关窗隐藏到托盘；`index` 子命令在锁之前处理）
- `cmd/sbom-impact/singleinstance_windows.go` / `singleinstance_other.go` GUI 单实例锁（Windows 命名互斥体 `Local\sbom-impact-single-instance` + `FindWindowW` 唤起已有主窗口；非 Windows 临时锁文件 flock 回退）
- `cmd/sbom-impact/tray.go` 系统托盘控制器（`setupTray(openWindow, quit)`，左键或菜单打开主窗口，菜单退出；创建失败记日志并退回关窗即退出）
- `cmd/sbom-impact/icon.go` 内嵌 `cmd/sbom-impact/assets/icon/icon-256.png`（窗口/任务栏）与 `tray-32.png`（托盘）并校验尺寸；`cmd/sbom-impact/assets/icon/` 保留图标 PNG/ICO 与 `app.rc`，`rsrc_windows_amd64.syso`（exe 图标与版本信息 1.0.0）由构建期 `tools/build` 在 `obj/build-stage` 暂存目录生成，源码树不落该文件
- `internal/ecosystem/` 注册表、16 个生态解析器（npm/pypi/maven/go/crates.io/rubygems/packagist/nuget/hex/pub/swifturl/github-actions/cran/hackage/opam/julia）、规范化、版本比较、PURL、目录探测 `Detect`（只检查各生态解析器支持的入口文件，顺序见 `detect.go`）
- `internal/nativeui/` 原生 UI 三个一级页签（项目、影响面报告、漏洞库），无快照历史视图；页头显示常驻服务状态行（每 2 秒轮询 `Status()`）与一个主题轮换图标按钮（跟随系统 → 浅色 → 深色循环，默认跟随系统，图标随当前模式切换；`theme.go` 经 `mygo.Theme.SetSource` 同步窗口外观）；项目页右上角「添加项目」按钮展开/收起紧凑添加表单（默认收起），项目卡片显示最近扫描/状态/组件数/漏洞数，失败时额外显示最近成功时间与失败原因；空库时项目页提示直接给「一键下载漏洞数据（约 320 MB）」并切到漏洞库页启动全量更新；自动重扫后经 `AutomationNotify` 回到 UI 线程刷新各页面的数据；项目列表支持多选（卡片选择框与全选/取消全选）及批量扫描、批量删除（二次确认，逐项目顺序扫描、进度显示、任务中禁用相关按钮）；项目/漏洞列表虚拟化，报告页统一搜索框 300ms 防抖（不区分大小写匹配漏洞 ID、组件、版本、生态、摘要、项目名），单项目扫描异步并在切页/关窗时丢弃回调，批量扫描改用根 context 在切页后继续并保留进度；添加项目支持「选择文件夹…」（`mygo.Dialog.Open` 在 goroutine 中调用，`c.Post` 回 UI 线程，弹窗期间禁用）与路径变化自动识别全部生态（`DetectCandidates`；表单只读显示「将接入：…」，添加时把全部命中生态挂到一个项目，项目卡片并排显示生态徽标；零候选禁用添加；同一路径只允许一个项目；选择/输入路径与识别规则见 README）；漏洞库页只有就绪/未准备两态，单行更新与一键更新异步执行、显示进度与错误、完成后刷新状态、任务中禁用按钮；无可用漏洞库时项目页给出提示与跳转
- `internal/service/` 项目添加/持续发现/扫描（原生 UI 与常驻服务直接调用）；`CreateProject` 自动接入全部检测到的生态；`SyncProjectEcosystems` 重新探测目录并把新出现的生态追加到项目；`ScanProject` 逐生态扫描并聚合，`ScanProjectEcosystem` 扫描单个生态；`Fingerprint(project, ecosystemID)` 计算该生态锁文件 sha256 与 OSV 戳
- `internal/automation/` 常驻服务：启动对账、每 `poll_seconds`（默认 60s）先重新探测各项目目录追加新生态，再逐项目逐生态轮询指纹（变化才重扫该生态）、每 `auto_update_hours`（默认 6h）对 `osv.DataAvailable` 的生态自动增量更新、`Status()` 供页头显示
- `internal/config/` `data/config.json` + 环境变量覆盖：`poll_seconds`、`auto_update`、`auto_update_hours`（`SBOM_IMPACT_AUTO_UPDATE` / `SBOM_IMPACT_POLL_SECONDS` / `SBOM_IMPACT_AUTO_UPDATE_HOURS`）；非法值报错并回退默认
- `internal/sbom/` 调用注册表生态组件生成 CycloneDX components
- `internal/osv/` 匹配、严重级别、MAL 恶意包识别（`IsMaliciousID` / `MaliciousSeverity`）、单文件 schema（`index.go`）、状态（`info.go`）、下载与集合同构同步（`fetch.go`、`update.go`）
- `internal/report/` 影响面聚合与排序（读取每个项目当前有效命中，即最近一次成功扫描的 hits；失败但上次成功的项目仍参与）；`MAL-*` 恶意包统一归为 `malicious` 分类并排在严重级别之前（旧库中存为 `unknown` 的在报告层归一化），无修复版本时界面提示移除
- `internal/osvindex/` CLI 逻辑（`index update / list`，由 `cmd/sbom-impact/main.go` 的 `index` 子命令调用）
- `internal/store/` 数据层（modernc.org/sqlite）：`projects` + `project_ecosystems` + `vulnerability_hits`，含 `AddProjectEcosystem` 追加生态与旧库迁移
- `internal/paths/` 数据根（`SBOM_IMPACT_ROOT` > exe 所在目录 > cwd，不嗅探开发标记）；`data/logs/app.log` 落盘与 1 MiB 轮转

## 3. 构建与运行命令

从源码构建依赖：Go 1.27+ 在 PATH 中（本机在 `E:\Dev\go\bin`），不需要 Node 或额外脚本。

数据准备与同步：

- `bin\sbom-impact.exe index update [--ecosystem all|id,id] [--force|--full] [--full-diff] [--data-dir dir]`：默认轻量增量（流式读 modified_id.csv，到 `MAX(records.modified)` 水位线停；带 `csv_etag` / `csv_last_modified` 条件请求，304 直接跳过）；首次/`--force` 走 all.zip 全量单事务（records.modified 优先取 all.zip JSON 的 modified，缺失才回退 CSV；全量不写 CSV 校验值，下一次增量重新建立 ETag）；距上次全量对比满 7 天或 `--full-diff` 走完整 CSV diff（含远端删除清理）
- `bin\sbom-impact.exe index list [--data-dir dir]`：表格列出各生态状态（就绪/未准备）、记录数、条目数、文件大小
- `OSV_DATA_DIR` 环境变量或 `--data-dir` 指定数据目录，默认 `data/osv`（相对数据根；仓库内为 `bin/data/osv`）
- exe 按 Windows GUI 子系统构建；PowerShell 对 GUI 子系统程序默认不等待，命令行中请把输出接到管道（如 `... | Out-String`），这样能等待并拿到 `$LASTEXITCODE`

构建与运行：

- 构建：`go generate ./...`（按当前 GOOS 执行 `generate_windows.go` 或 `generate_other.go` 里的 `//go:generate`：Windows 由 `cmd/sbom-impact/generate_windows.go` 里的 `go run ../../tools/build` 把 `cmd/sbom-impact` 主包暂存到 `obj/build-stage`，用 `windres` 在暂存目录生成 `rsrc_windows_amd64.syso`，再 `go build -trimpath -ldflags=-H=windowsgui -o bin/sbom-impact.exe ./obj/build-stage`，结束后删除暂存目录；其他平台为 `cmd/sbom-impact/generate_other.go` 里的 `go build -trimpath -o ../../bin/sbom-impact .`；产物只在 `bin/`；Windows 构建需要 MSYS2 的 `windres` 在 PATH 中；Windows 不带控制台窗口；`index` 子命令写继承的 stdout，PowerShell 下接管道可等待并取退出码）；exe 图标与 `VERSIONINFO` 1.0.0 来自构建期在 `obj/build-stage` 生成的 `rsrc_windows_amd64.syso`
- 运行：`bin\sbom-impact.exe`（数据根 = exe 所在目录；开发时就是 `bin/`，所以 `bin/data/` 落在 exe 旁边）
- 日志：`data/logs/app.log`（超 1 MiB 轮转）；配置：`data/config.json`（可选）与环境变量
- 测试：`go test ./...`；静态检查 `go vet ./...`

## 4. 红线与禁区

1. 严禁擅自增加「不做清单」里的功能（账号体系、自动提交 PR、运行时可达性分析、私有仓库扫描、模型调用）
2. 严禁把真实密钥写进代码或提交 `.env`
3. 修改接口或表结构前必须同步更新 `docs/design.md`
4. 依赖解析只支持注册表内的生态；新增生态必须注册组件，不在业务代码里写死生态名
5. 漏洞数据只读本地 OSV SQLite 文件，不在扫描/报告路径里实时访问外网（联网只发生在漏洞库同步：手动 `index update` / 漏洞库页，或常驻服务每 6 小时对已就绪生态的自动增量更新）

## 5. 设计约束

- 表名：`projects`、`project_ecosystems`、`vulnerability_hits`（不再有 `snapshots` 表，也没有 `components_json`）
- 核心字段：
  - `projects`：id, name, path（UNIQUE）, created_at
  - `project_ecosystems`：project_id（外键 projects.id，级联删除）, ecosystem（注册表 id）, last_attempt_at, last_status（'' / success / failed）, last_error, last_success_at, component_count（最近成功）, source_hash（最近尝试的锁文件内容 sha256）, osv_stamp（最近尝试的 `MAX(records.modified)|COUNT(*)`）；主键 `(project_id, ecosystem)`
  - `vulnerability_hits`：id, project_id（外键 projects.id，级联删除）, component_name, component_version, ecosystem（归属生态）, osv_id, summary, severity, fixed_version, osv_url；成功扫描单事务只替换该项目的该生态 hits，失败只更新该生态尝试列并保留其上次成功 hits
- OSV 数据 schema（`data/osv/<id>.sqlite`，`format_version=3`）：`meta(key,value)`、`records(id, modified)`、`vulns(pkg, osv_id, entry)`、索引 `idx_vulns_osv_id`
  - `meta`：`format_version`、`ecosystem`、`osv_ecosystem`、`record_count`、`entry_count`、`package_count`、`built_at`、`full_diff_at`、`csv_etag`、`csv_last_modified`（水位线由 `MAX(records.modified)` 派生，不存入 meta）
  - `records` 只做同步状态（id + modified），不存原始 JSON；withdrawn 记录仍写入 `records`，但不生成 `vulns` 行、不参与匹配；将来 schema 变更重建靠 `index update --force` 重下，旧 v2 文件按版本不匹配当作未准备并触发全量重建
  - `vulns.entry` 紧凑 JSON：`s/sev/u/r/v`
  - CSV 同步：请求带 `If-None-Match` / `If-Modified-Since`，304 直接返回未变更；200 时把 `modified_id.csv` 先插入临时表 `incoming(id, modified)`，再与 `records` 做集合差（轻量只读水位线以上，完整 diff 额外删除远端已无的 ID），成功后保存新的 `ETag` / `Last-Modified`；全量更新不保存校验值，避免把全量响应误当条件响应
- 现有兼容值：`npm` / `pypi` 的 `project_ecosystems.ecosystem` 存储值、数据文件名 `npm.sqlite` / `pypi.sqlite` 不变
- 核心服务接口（`internal/service`）：`CreateProject(st, CreateInput{Name, Path}) (store.Project, error)`（自动收集目录内全部生态并一次性接入）；`ScanProject(st, projectID) (ScanResult, error)` 逐生态扫描并聚合；`ScanProjectEcosystem(st, projectID, ecosystemID)` 扫描单个生态；`ScanResult` 含 `Status / ComponentCount / VulnCount / Error / Warning`
- 报告与数据访问：`report.ImpactReport(st, Filters{ProjectID, Severity, Query}) (Impact, error)`（`Query` 不区分大小写匹配漏洞 ID、组件、版本、生态、摘要、项目名）、`report.VulnDetail(st, osvID) (*Item, error)`；`store` 提供 `CreateProject(name,path,ecosystems)`、`AddProjectEcosystem(projectID, ecosystem)`、`ListProjects`、`GetProject`、`GetProjectByPath`、`ListProjectEcosystems`、`DeleteProject`、`SaveScanSuccess`、`SaveScanFailure`、`ProjectScanFingerprint(projectID, ecosystem)`、`HitsForProjects`
- 数据约定：时间统一 ISO 8601 UTC 字符串；严重级别缺失写 `unknown`；扫描结果与报告结构体带 JSON 标签
- 扫描：`warning` 非空时表示本次未做漏洞匹配（如该生态本地 OSV 漏洞库未准备，提示到「漏洞库」页一键更新或运行 `index update`）
- 常驻自动化：启动对账后在进程内单 goroutine 运行；每 `poll_seconds` 先调用 `service.SyncProjectEcosystems` 重新探测各项目目录并追加新出现的生态，再逐项目逐生态比对 `service.Fingerprint(project, ecosystemID)` 与该生态最近一次尝试（含失败）的 `source_hash`/`osv_stamp`，相同就跳过、不同才调 `service.ScanProjectEcosystem`（成功与失败都写尝试指纹）；手动「扫描」按钮始终重新扫描项目全部生态，单个生态失败只更新其尝试状态、保留其上次成功结果；按需首次下载：项目使用缺失的生态时只为该生态下载 `all.zip`（添加项目触发 `Trigger()`，启动时对已有项目补查；同一生态失败后至少隔 1 小时再试），下载后自动扫描；周期更新只对 `osv.DataAvailable(id)` 的生态调用 `UpdateEcosystem`，不批量下载未准备生态；手动更新与自动更新经 `App.UpdateIndex` 共用一把互斥锁；`Notify` 只在观察状态变化时回调，整轮无新错误完成才清空 `LastError`；`auto_update: false` 或 `SBOM_IMPACT_AUTO_UPDATE=off` 关闭周期自动更新
- 托盘与生命周期：`setupTray` 成功时关窗改为隐藏窗口并保持进程与常驻服务运行，托盘左键/菜单「打开主窗口」恢复窗口，菜单「退出」调 `mygo.App.Quit()`；托盘不可用时不拦截关窗，进程随窗口退出；GUI 单实例锁阻止多开，重复启动唤起已有窗口
- 数据根与配置：`paths.Root()` = `SBOM_IMPACT_ROOT` > exe 目录 > cwd（不嗅探 `AGENTS.md` 等开发标记；开发时 exe 建在 `bin/`）；`config.Load(root)` 默认 60s / true / 6h，`data/config.json` 覆盖默认，环境变量再覆盖；日志 `data/logs/app.log` 1 MiB 轮转
- 添加项目：路径可选文件夹或手输；路径变化时调用 `DetectCandidates` 按固定顺序收集全部候选（见 `internal/ecosystem/detect.go` 与 README），表单只读显示「将接入：<id>（<evidence>）、…」，不再提供生态下拉；零候选提示「未找到支持的依赖声明文件，无法扫描」并禁用添加；`service.CreateProject` 校验至少一个候选并可被解析，按 `projects.path` 唯一，重复路径返回「该项目路径已存在」；添加成功后全部候选作为同一项目的 `project_ecosystems` 一次写入；后续常驻服务每轮对账和手动扫描前都会调用 `service.SyncProjectEcosystems` 重新探测，新出现的受支持生态会追加进项目并扫描；已接入生态的文件消失时不删行，按失败语义记录错误并保留上次成功结果。
