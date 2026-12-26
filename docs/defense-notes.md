# 答辩演示脚本与预问预答

> 配套材料：`paper/paper.md`、`README.md`、`docs/design.md`。演示环境为本仓库（`bin\sbom-impact.exe`，`bin\data\` 已备好 16 个生态的 OSV 数据与 4 个真实项目：Files2Picture、OptioBackend、dshana、toys）。

## 1. 演示流程（约 3–4 分钟）

1. **打开程序**：双击 `bin\sbom-impact.exe`，原生 UI 默认跟随系统（系统浅色时为暖纸）；页头标题下的说明行并排显示常驻状态「自动监视中：每 60 秒 检查项目锁文件与漏洞库，每 6 小时 自动更新已就绪的漏洞库 · 上次检查 HH:MM:SS」；下方三个一级页签「项目」「影响面报告」「漏洞库」。
   - 讲解：纯 Go + MyGO 原生绘制，不监听端口、没有 WebView/前端构建链；数据目录 = exe 所在目录（`SBOM_IMPACT_ROOT` 可覆盖）。GUI 单实例运行，再次双击不会多开，只会唤起已有窗口（最小化或藏在托盘也会恢复）。
2. **项目列表**：4 张真实卡片：Files2Picture（npm，143 组件 / 25 漏洞）、OptioBackend（pip，requirements.txt 未锁定版本 → 最近一次扫描失败，卡片显示失败原因与「暂无成功结果」）、dshana（npm，640 组件 / 0 命中）、toys（npm，124 组件 / 3 命中，添加后由常驻服务自动扫描）。每张卡片第二行显示最近扫描、状态、组件数与漏洞数；失败时额外显示最近成功时间与失败原因，组件数和漏洞数仍来自上一次成功结果。添加表单默认收起，需要现场加项目时点右上角「添加项目」展开；卡片左侧有方形选择框，列表卡片顶部的批量栏提供「全选 / 取消全选」、已选计数、「批量扫描」与「批量删除」（红色确认条二次确认）；四张卡片一屏可见，可现场勾选两个项目演示批量扫描/取消删除，不改动演示数据也可以只讲。
3. **影响面报告**：切「影响面报告」，顶部汇总栏给出 2 个受影响项目 / 13 个组件 / 26 个漏洞（严重 1、高危 14、中危 9、低危 2；命中记录 28 条，汇总按 OSV ID 去重）；下方一行筛选工具条包含项目、严重级别两个下拉和一个统一搜索框（不区分大小写匹配漏洞 ID、组件名、版本、生态、摘要与项目名，输入 300ms 防抖），再下面是一张带细分隔线的漏洞列表卡；点第一条「详情」原位展开（vite 8.3.6 → 8.3.7，GHSA-p4f5-76q4-ffq7，严重），也可按严重级别或搜索筛选。
4. **失败语义与当前状态**：看 OptioBackend 卡片：最近一次尝试失败，显示失败原因；如果它之前成功过，卡片还会显示最近成功时间，组件数/漏洞数以及影响面报告仍保留上一次成功结果，不会被一次失败抹掉。说明数据库按项目 + 生态保存当前有效结果与最近一次尝试状态，不保留快照历史，也不存组件清单 JSON；一个生态成功扫描只替换该生态的命中，失败只影响该生态。
5. **常驻自动化演示**（可选，现场做）：在项目列表页对一个临时测试项目的 lockfile 改一行，等一轮轮询观察卡片「最近扫描」更新、页头显示最近自动重扫（默认 60 秒一轮，现场可临时把 `bin\data\config.json` 的 `poll_seconds` 设为 5 或直接跳过）；不改就不重扫。讲解每轮先重新探测项目目录，新出现的生态会自动追加进来；每个项目下每个生态各自计算指纹 = 锁文件内容 sha256 + 该生态 OSV 戳 `MAX(records.modified)|COUNT(*)`，两者不变就不扫；变化时只重扫该生态并替换它的当前结果；依赖文件消失按失败语义保留上次成功结果。
6. **漏洞库页**：16 个生态一行（就绪 / 未准备、记录数、文件大小）；副标题写明「添加项目时自动下载对应生态，首次全量下载全部 16 个约 320 MB，之后默认增量更新」；单行「更新」或「一键更新」走 `osv.UpdateEcosystem`。可点开说明单文件 v3 schema：`meta + records + vulns`，不存原始 JSON。
7. **主题切换**：页头只有一个主题图标按钮，显示当前模式：显示器 = 跟随系统（默认）、太阳 = 浅色（暖纸）、月亮 = 深色（青夜）。点击按 跟随系统 → 浅色 → 深色 → 跟随系统 轮换，悬停 tooltip 显示当前模式；从默认点两下到青夜，再点一下回跟随系统。配色、边线与窗框外观一起变（`mygo.Theme.SetSource`），圆角同为 Hana 全局的 8px；跟随系统会随桌面深浅色变化。
8. **托盘常驻**：点窗口关闭按钮 → 窗口隐藏、进程仍在、常驻服务继续；托盘左键或右键菜单「打开主窗口」恢复；菜单「退出」才真正结束。托盘图标是深墨圆角方块上的暖纸立方体包 + 橙色闪电，与窗口/任务栏、exe 图标一致；exe 文件属性带版本信息 1.0.0。
9. **首次安装**（若用一个空目录演示）：把 exe 拷到空目录双击 → `data/` 自动落在 exe 旁边，项目页提示「本地 OSV 漏洞库尚未准备」并说明添加项目后会自动下载对应生态；可以现场只添加一个 npm 项目，观察只下载 npm 的漏洞库后自动扫描，也可点「下载全部 16 个生态（约 320 MB）」。
10. **命令行能力**：`bin\sbom-impact.exe index list | Out-String`、`bin\sbom-impact.exe index update --ecosystem npm`（PowerShell 下接管道等待 GUI 子系统程序）。

## 2. 预问预答

**问：为什么用 Go + MyGO，不用 Electron / Python + Vue？**
答：最早确实有一版 Python FastAPI + Vue 的实现，后来整条主线切到纯 Go：单个 exe、无 cgo、无运行时依赖、不监听端口；MyGO 原生 UI 直接绘制，没有 WebView 也没有前端构建链。交付时拷一个 exe 即可，扫描与阅读报告全程离线（只有漏洞库同步联网）。

**问：这和 Dependabot 有什么区别？**
答：Dependabot 是 GitHub 平台上的修复执行器：盯单个仓库默认分支的依赖图，漏洞触发 alert、自动开 PR 改 manifest/lockfile，兼容性靠仓库 CI 验证，强在托管的生态（Docker、Terraform、Nix 等）和最后一公里。sbom-impact 是本机跨项目的体检与报告工具：任意多个本地目录一个视图，按项目 / 组件 / 漏洞三级聚合影响面、给最小修复版本与优先级、只保留每个项目的当前有效结果与最近尝试状态，回答现在哪些项目受影响、最近一次扫描是否失败；不绑定 GitHub 与账号、离线可用，覆盖 16 个 OSV 包管理生态（含 CRAN / Hackage / opam 等 Dependabot 清单里没有的）。弱在 不自动改代码 / 不开 PR、不做运行时可达性分析、解析深度更浅（Maven 只直接依赖、PyPI 只认精确固定版本）。一句话：Dependabot 解决「这个仓库怎么修」，sbom-impact 解决「我手上一堆项目先修哪个、修没修好」。

**问：常驻服务是什么形态？是系统服务吗？**
答：是**应用进程内的常驻服务**（`internal/automation`，单 goroutine）：启动对账一次，之后每 `poll_seconds`（默认 60 秒）比对指纹，变化才重扫；每 `auto_update_hours`（默认 6 小时）对已有本地数据库的生态做增量更新，更新后自动重扫；窗口关闭时若托盘可用则隐藏到托盘继续运行，托盘菜单可打开主窗口或退出；托盘不可用就关窗即退出。不做开机自启与系统服务、不做告警推送。配置在 `data/config.json`，环境变量可覆盖。

**问：扫描那么快，为什么还要指纹去重？为什么手动按钮还在？**
答：快正是自动化的前提，但没必要每轮都把同样的锁文件重新解析、重写命中。所以自动扫描只在「锁文件内容 sha256」或「该生态 OSV 数据戳」变化时重扫并替换当前结果；手动「扫描」按钮保留为强制重扫（不比较指纹，始终重新扫描并替换当前结果）。扫描失败只更新最近尝试状态与错误，保留上次成功结果，避免一次临时解析失败把报告清空。

**问：数据放在哪？**
答：都在数据根的 `data/` 下：业务库 `data/sbom_impact.db`（三张表：`projects` 项目、`project_ecosystems` 每个生态各自的最近尝试时间/状态/错误/指纹与最近成功时间/组件数、`vulnerability_hits` 按项目与生态归属的当前有效命中），漏洞库 `data/osv/<生态id>.sqlite`（16 个文件约 162 MB），日志 `data/logs/app.log`（1 MiB 轮转），可选配置 `data/config.json`。数据根规则：`SBOM_IMPACT_ROOT` > exe 所在目录 > 当前工作目录，不嗅探开发标记；exe 拷到哪，数据就落在哪。

**问：为什么漏洞原始数据不随包分发？**
答：OSV 天天更新，打进包第二天就过时；而且 all.zip 约 320 MB。扫描结果与索引都是可重建的派生数据，分发只发一个 30 MB 级的 exe。首次空库时添加项目只会自动下载对应生态的库（也可手动下载全部 16 个，约 320 MB）；离线场合把 `data/osv/` 拷过去即可。

**问：OSV 里的 MAL 恶意包是什么？和 CVE/GHSA 一起接了吗？**
答：OSSF Malicious Packages 的恶意包报告以 `MAL-*` 的 ID 混在各生态 OSV feed 里（`affected.package.ecosystem` 仍是 npm/PyPI 等），不是单独生态。本项目把它和 CVE/GHSA 一同接入了：匹配时按 `MAL-` 前缀识别并归为 `malicious` 分类（不冒充 CVSS 等级），报告里排在所有严重级别之前、用红色「恶意」徽标（与严重 / 高危 / 中危 / 低危 / 未知同为两字对齐），无修复版本时提示「无修复版本（建议移除）」，筛选下拉也有「恶意 (malicious)」。本地 npm 库 234,858 条 `vulns` 行中有 226,061 条是 MAL；演示的 4 个项目恰好没有 MAL 命中。

**问：OSV 数据怎么更新？为什么一个生态一个文件？**
答：每个生态一个 `format_version=3` 的 SQLite 单文件：`meta(key,value)`、`records(id, modified)`（同步台账，与 `modified_id.csv` 同构）、`vulns(pkg, osv_id, entry)`（按包聚合的紧凑漏洞行，不存原始 JSON、不压缩）。首次 / `--force` 下载 `all.zip` 在单事务写入并 `VACUUM` 原子替换，`records.modified` 优先取 `all.zip` 内 JSON 的 `modified`（缺失才回退 CSV 时间），全量不保存 CSV 校验值；之后 `modified_id.csv` 带 `ETag` / `Last-Modified` 条件请求，内容没变时 304 直接跳过（全量后的第一次增量会先无条件建立校验值）；需要同步时把 CSV 读入临时表 `incoming` 做集合差：轻量增量流式读到水位线 `MAX(records.modified)` 停，满 7 天或 `--full-diff` 走完整 CSV diff（含远端删除）；withdrawn 记录只写 `records` 不进 `vulns`、不参与匹配。单个文件对用户只有「就绪 / 未准备」两态。

**问：16 个生态解析准确吗？边界在哪？**
答：规则集中在 `internal/ecosystem` 注册表，每个生态一个组件（ID / OSVName / Lockfiles / Normalize / Compare / Parse / Purl）。npm 读 `package-lock.json` 与 `pnpm-lock.yaml`，PyPI 只接受精确固定版本（`==`），Maven 只解析 pom.xml 直接依赖（parent / dependencyManagement 尽力解析，不展开传递依赖与 BOM import），Go 读 `go.mod` require（不执行 replace），crates.io 读 `Cargo.lock`，其他同理（见 README 表）；添加项目时的自动识别也只认这些实际支持的入口文件，不会把 `package.json` 等解析器读不了的文件当成可识别证据。解析失败不崩：只把出错生态的最近尝试状态更新为 `failed` 并保留可读原因，例如 OptioBackend 的「requirements.txt 中没有 name==version 精确固定的依赖」，同时保留该生态上次成功结果，其他生态继续扫描。各生态版本比较器不同：semver、PEP 440、Maven ComparableVersion、RubyGems、NuGet、CRAN… 都有测试覆盖。

**问：跨平台呢？**
答：纯 Go + MyGO，交叉编译 Linux / darwin 已通过（`GOOS=linux go generate ./...`），`-H=windowsgui` 只在 Windows 生效，所以按 GOOS 拆了两条 `//go:generate` 指令；运行时只在 Windows 实机上验证过，论文里如实写明，Ubuntu 上可能还需要系统图形库，没打包票。

**问：为什么按项目建模，而不是一条“路径 + 生态”一条记录？**
答：项目才是用户管理的主实体。同一个目录下可能有 npm 与 pip 两套依赖，按项目添加一次就应把全部受支持生态都接进来，而不是让用户为同一目录反复添加、卡片上出现多个同名项目。库里 `projects.path` 唯一，`project_ecosystems` 保存每个生态自己的状态与指纹；成功/失败也按生态隔离，一个生态解析坏了不会影响另一个生态。添加后常驻对账与手动扫描前都会重新探测目录，之后新增的生态文件会自动追加；文件消失则不自动删行，按失败语义记录一次失败并保留它上次成功结果。

**问：桌面应用为什么搞这么复杂的卸载/迁移？**
答：旧库自动迁移到“项目 + 多生态”模型：早期 `projects.ecosystem` 的 CHECK 约束（只能 npm/pypi）在 `store.Open` 时重建表去掉 CHECK；旧 `snapshots` 历史折叠进单生态当前状态，每个项目取最近一次尝试写指纹/状态/错误，取最近成功快照写成功时间、组件数与命中，旧 `vulnerability_hits.snapshot_id` 重建为 `project_id` 并只保留最近成功命中，随后删除 `snapshots` 表；若库还是每条 `(path, ecosystem)` 一行，则按路径合并成一个项目 + 多条 `project_ecosystems`（保留原状态与指纹，命中归属迁到合并后的项目 ID，外键校验通过）。旧记录没有指纹的生态，升级后首次启动常驻服务会各补扫一次，之后稳定。

**问：重复双击 exe 会不会开出几个实例？**
答：不会。GUI 启动时先获取 Windows 命名互斥体 `Local\sbom-impact-single-instance`；第二个进程发现已有实例后，用 `FindWindowW` 找到标题为 `sbom-impact` 的主窗口，执行 `ShowWindow` 恢复（包括藏在托盘或最小化的情况）并 `SetForegroundWindow`，随后自己直接退出。`index update/list` 子命令在获取锁之前处理，仍可在 GUI 运行时执行。

**问：这个项目里你觉得最难的地方？**
答：三个。一是 OSV 数据规模：早期把原始 JSON 存进 SQLite 导致 npm 单文件 553 MB，改成只留同步台账与紧凑漏洞行后降到 69.5 MB，增量从 26.8 秒降到 0.6 秒（无变动时）；二是增量更新的一致性：`modified_id.csv` 与 `records` 集合同构，用临时表 `incoming` 做集合差，轻量、完整 diff、删除清理共用一套逻辑；三是自动化去重：用锁文件 sha256 与 OSV 数据戳双指纹决定是否重扫，避免每轮重复解析和写入。

**问：不做清单有哪些？**
答：账号体系与权限、自动提交修复 PR、运行时可达性分析、私有仓库/私有源扫描、模型调用与 AI 自动修复、告警推送；常驻服务不做开机自启与系统服务；Maven 传递依赖、PyPI 范围解析不做。

## 3. 口令卡

- 「exe 在哪，数据就在哪」——`SBOM_IMPACT_ROOT` > exe 目录 > cwd。
- 「变才扫，不变不扫」——锁文件 sha256 + OSV 戳 `MAX(modified)|COUNT(*)` 双指纹；失败不覆盖上次成功结果。
- 「一个生态一个文件」——`data/osv/<id>.sqlite`，`meta + records + vulns`，不存 raw。
- 「自动为主、手动兜底」——常驻服务按指纹变化重扫 + 手动「扫描」强制重扫并替换当前结果。
- 「Dependabot 管修，我们管排」——定位差异一句话。
