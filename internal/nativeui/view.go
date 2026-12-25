package nativeui

import (
	"fmt"
	"strconv"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/osv"
	"sbom-impact/internal/report"
	"sbom-impact/internal/store"
)

const filterDebounce = 300 * time.Millisecond

func ecosystemOptions() []string {
	return ecosystem.IDs()
}

func ecosystemDisplayName(id string) string {
	if eco := ecosystem.Get(id); eco != nil {
		return eco.Name()
	}
	return id
}

var (
	pageStyle    = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Background(s.Palette.Background))
	headerStyle  = s.Of(s.Width(s.Fill), s.Padding(12, 20, 6, 20), s.Gap(2))
	tabsStyle    = s.Of(s.Width(s.Fill), s.Padding(0, 16), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border))
	paneStyle    = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Padding(16), s.Gap(10))
	cardStyle    = s.Of(s.Width(s.Fill), s.Padding(12), s.Gap(8), s.Background(s.Palette.Surface), s.BorderWidth(themeBorderWidth), s.BorderColor(s.Palette.Border), s.Radius(themeRadius))
	listCard     = s.Of(cardStyle, s.Grow(1), s.MinHeight(0))
	statCard     = s.Of(s.Padding(10, 12), s.Gap(2), s.MinWidth(150), s.Grow(1), s.Background(s.Palette.Surface), s.BorderWidth(themeBorderWidth), s.BorderColor(s.Palette.Border), s.Radius(themeRadius))
	summaryStrip = s.Of(s.Width(s.Fill), s.Padding(12, 16), s.Background(s.Palette.Surface), s.BorderWidth(themeBorderWidth), s.BorderColor(s.Palette.Border), s.Radius(themeRadius))
	mutedStyle   = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	fieldStyle   = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	detailStyle  = s.Of(s.Width(s.Fill), s.Padding(10), s.Gap(4), s.Background(s.Palette.Background), s.Radius(themeRadius))
	tableHeadRow = s.Of(s.Width(s.Fill), s.Gap(8), s.Padding(0, 0, 4, 0), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border))
	pathText     = s.Of(s.Font("monospace"), s.FontSize(12), s.TextColor(s.Palette.TextMuted))
)

func field(label string, build func()) {
	ui.Column().Style(s.Gap(3)).Children(func() {
		ui.Text(label + "：").Style(fieldStyle)
		build()
	})
}

func filterControl(label string, build func()) {
	ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
		ui.Text(label).Style(fieldStyle)
		build()
	})
}

func paneHeading(title, subtitle string) {
	ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Wrap(true)).Children(func() {
		ui.Text(title).Style(s.FontSize(16), s.FontWeight(s.Semibold))
		ui.Text(subtitle).Style(mutedStyle)
	})
}

// View is the window's view: header, tabs and the chosen page.
func (a *App) View() {
	c := ui.Current()
	a.setUIContext(c)
	ui.OnCleanup(func() {
		a.closed = true
		a.cancelScans()
	})
	ui.Column().Style(pageStyle).Children(func() {
		ui.Themed(a.currentTheme).Style(pageStyle).Children(func() {
			ui.Column().Style(headerStyle).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Align(s.End), s.Gap(12)).Children(func() {
					ui.Column().Style(s.Gap(2)).Children(func() {
						ui.Text("sbom-impact").Style(s.FontSize(18), s.FontWeight(s.Bold))
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
							ui.Text("基于 SBOM 的多项目依赖漏洞影响面分析").Style(mutedStyle)
							ui.Show(func() bool { return a.autoStatus.Get() != "" }, func() {
								ui.Text("·").Style(mutedStyle)
								ui.Text(a.autoStatus).Style(mutedStyle)
							})
						})
					})
					ui.Spacer()
					ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
						themeModeButton(a)
					})
				})
			})
			ui.Watch(func() int { return a.mount.Get() }, func(_, _ int) {
				a.startAutomationPoll(c)
			})
			ui.Show(func() bool { return a.snapView.Get() }, func() {
				a.snapshotsPane()
			}, func() {
				ui.Column().Style(s.Grow(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(tabsStyle).Children(func() {
						ui.Tabs(a.tab, "项目", "影响面报告", "漏洞库")
					})
					ui.TabPanels(a.tab,
						func() { a.projectsPane(c) },
						func() { a.reportPane(c) },
						func() { a.indexPane(c) },
					)
				})
			})
		})
	})
}

// ---------- projects ----------

func (a *App) projectsPane(c *ui.Context) {
	ui.Column().Style(paneStyle).Children(func() {
		ui.OnCleanup(a.cancelScans)
		// Reload on entering the page so scans that finished while away show
		// their result; an in-flight batch also keeps its own progress state.
		ui.Watch(func() int { return a.mount.Get() }, func(_, _ int) { a.reloadProjects() })
		ui.Watch(func() string { return a.formPath.Get() }, func(next, _ string) { a.detectPath(next) })

		ui.Row().Style(s.Width(s.Fill), s.Align(s.End), s.Gap(12), s.Wrap(true)).Children(func() {
			ui.Row().Style(s.Grow(1), s.MinWidth(280), s.Gap(10), s.Align(s.Center), s.Wrap(true)).Children(func() {
				ui.Text("项目").Style(s.FontSize(16), s.FontWeight(s.Semibold))
				ui.Text("接入本地项目，扫描依赖生成 SBOM 并匹配本地漏洞库。").Style(mutedStyle)
			})
			ui.PrimaryButton(func() string {
				if a.addFormOpen.Get() {
					return "收起"
				}
				return "添加项目"
			}).Label("添加项目表单").OnClick(func() { a.addFormOpen.Set(!a.addFormOpen.Get()) })
		})

		ui.Show(func() bool { return a.indexReadyCount.Get() == 0 }, func() {
			ui.Column().Style(cardStyle).Children(func() {
				ui.Text("本地 OSV 漏洞库尚未准备").Style(s.FontWeight(s.Semibold))
				ui.Text("添加项目后会自动下载该项目生态的漏洞库；也可以一次性下载全部 16 个生态（约 320 MB），下载后可离线使用。").Style(mutedStyle)
				ui.Button("下载全部 16 个生态（约 320 MB）").
					Label("下载全部漏洞数据").
					Disabled(func() bool { return a.indexBusy.Get() }).
					OnClick(func() {
						a.tab.Set(2)
						a.startIndexUpdate(a.rootContext(c))
					})
			})
		})

		ui.Show(func() bool { return a.addFormOpen.Get() }, func() {
			ui.Column().Style(cardStyle).Children(func() {
				ui.Row().Style(s.Gap(10), s.Wrap(true), s.Align(s.End)).Children(func() {
					field("项目名称（可选）", func() {
						ui.TextInput(a.formName).Placeholder("留空则取目录名").Label("项目名称").Style(s.Width(180))
					})
					field("本地路径", func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
							ui.TextInput(a.formPath).
								Placeholder(`例如 E:\Projects\my-app`).
								OnSubmit(a.addProject).
								Label("本地路径").
								Style(s.Width(260))
							ui.Button(func() string {
								if a.pickBusy.Get() {
									return "选择中…"
								}
								return "选择文件夹…"
							}).
								Label("选择文件夹…").
								Disabled(func() bool { return a.pickBusy.Get() }).
								OnClick(func() { a.startPickDir(c) })
						})
					})
					field("生态", func() {
						ui.SelectNamed(a.formEcosystem, ecosystemOptions(), ecosystemDisplayName).Label("生态")
					})
					ui.PrimaryButton("添加项目").OnClick(a.addProject)
				})
				ui.Show(func() bool { return a.formDetectHint.Get() != "" }, func() {
					ui.Text(a.formDetectHint).Style(mutedStyle)
				})
				ui.Show(func() bool { return a.formError.Get() != "" }, func() {
					ui.Text(a.formError).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
				})
			})
		})

		ui.Show(func() bool { return a.projectsError.Get() != "" }, func() {
			ui.Text(a.projectsError).Style(s.TextColor(s.Palette.Danger))
		})

		ui.Show(func() bool { return len(a.projects.Get()) == 0 }, func() {
			ui.Column().Style(cardStyle).Children(func() {
				ui.Text("还没有接入任何项目").Style(s.FontWeight(s.Semibold))
				ui.Text("点击右上角「添加项目」展开表单，填写本地路径并选择生态；添加后点击卡片上的「扫描」即可生成 SBOM 并匹配本地漏洞库。").Style(mutedStyle)
			})
		}, func() {
			ui.Column().Style(listCard).Children(func() {
				a.batchBar(c)
				ui.List(a.projects,
					func(p store.ProjectSummary) int64 { return p.ID },
					func(p store.ProjectSummary, _ ui.ListRow) { a.projectCard(p, c) },
				).
					Style(s.Grow(1), s.MinHeight(0)).
					RowStyle(s.Of(s.Padding(0, 0, 8, 0))).
					EstimatedRowHeight(98).
					Label("项目列表")
			})
		})
	})
}

func (a *App) projectCard(p store.ProjectSummary, c *ui.Context) {
	ui.Column().Style(cardStyle).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			a.projectSelectButton(p)
			ui.Text(p.Name).Style(s.FontSize(14), s.FontWeight(s.Semibold))
			ui.Badge(p.Ecosystem)
			ui.Text(shortenMiddle(p.Path, 48)).
				Style(pathText, s.Grow(1), s.SingleLine(true)).
				Tooltip(p.Path)
			ui.PrimaryButton(func() string {
				if a.scanning.Get()[p.ID] {
					return "扫描中…"
				}
				return "扫描"
			}).Label("扫描 " + p.Name).Disabled(func() bool { return a.scanning.Get()[p.ID] || a.batchScanning.Get() }).OnClick(func() { a.startScan(p.ID, c) })
			ui.Button("查看快照").Label("查看快照 " + p.Name).OnClick(func() { a.showSnapshots(p.ID) })
			ui.Show(func() bool { return a.confirmDelete.Get() == p.ID }, func() {
				ui.Button("确认删除").
					Label("确认删除 "+p.Name).
					Style(s.Background(s.Palette.Danger), s.TextColor(s.Palette.AccentText)).
					Disabled(func() bool { return a.batchScanning.Get() }).
					OnClick(func() { a.deleteProject(p.ID) })
				ui.Button("取消").Label("取消删除 " + p.Name).Disabled(func() bool { return a.batchScanning.Get() }).OnClick(func() { a.confirmDelete.Set(0) })
			}, func() {
				ui.Button("删除").Label("删除 " + p.Name).Disabled(func() bool { return a.batchScanning.Get() }).OnClick(func() { a.confirmDelete.Set(p.ID) })
			})
		})
		ui.Row().Style(s.Gap(16), s.Wrap(true), s.Align(s.Center)).Children(func() {
			inlineStat("最近扫描", lastScanText(p.LastScanAt), nil)
			statusColorValue := statusColor(p.LastStatus)
			inlineStat("状态", statusLabel(p.LastStatus), &statusColorValue)
			inlineStat("组件数", strconv.Itoa(p.ComponentCount), nil)
			if p.VulnCount > 0 {
				danger := s.Palette.Danger
				inlineStat("漏洞数", strconv.Itoa(p.VulnCount), &danger)
			} else {
				inlineStat("漏洞数", strconv.Itoa(p.VulnCount), nil)
			}
			ui.Show(func() bool { return a.scanMessages.Get()[p.ID] != "" }, func() {
				ui.Text(func() string { return a.scanMessages.Get()[p.ID] }).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
			})
		})
		ui.Show(func() bool { return a.confirmDelete.Get() == p.ID }, func() {
			ui.Text("删除后该项目的全部快照与漏洞命中会一并移除，无法恢复。").Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
		})
	})
}

func inlineStat(label, value string, color *s.Color) {
	ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
		ui.Text(label).Style(fieldStyle)
		if color == nil {
			ui.Text(value).Style(s.FontSize(12))
		} else {
			ui.Text(value).Style(s.FontSize(12), s.TextColor(*color))
		}
	})
}

// ---------- impact report ----------

func (a *App) reportPane(c *ui.Context) {
	ui.Column().Style(paneStyle).Children(func() {
		var cancelText func()
		disposed := false
		cancelPending := func() {
			if cancelText != nil {
				cancelText()
				cancelText = nil
			}
		}
		// Project and severity apply at once; the two text filters wait 300 ms
		// after the last keystroke.
		ui.Watch(func() filterKey {
			return filterKey{project: a.filterProject.Get(), severity: a.filterSeverity.Get()}
		}, func(_, _ filterKey) {
			if disposed {
				return
			}
			cancelPending()
			a.reloadReport(a.currentFilters())
		})
		ui.Watch(func() filterKey {
			return filterKey{osv: a.filterOSV.Get(), component: a.filterComponent.Get()}
		}, func(_, _ filterKey) {
			if disposed {
				return
			}
			cancelPending()
			cancelText = c.After(filterDebounce, func() {
				cancelText = nil
				if disposed {
					return
				}
				a.reloadReport(a.currentFilters())
			})
		})
		ui.OnCleanup(func() {
			disposed = true
			cancelPending()
		})

		paneHeading("影响面报告", "汇总各项目最近一次成功快照中的漏洞命中，按严重级别排序；汇总数字随筛选条件变化。")

		ui.Column().Style(summaryStrip).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Gap(24), s.Wrap(true), s.Align(s.Start)).Children(func() {
				summaryMetric("受影响项目", func() string { return strconv.Itoa(a.reportData.Get().Summary.Projects) }, "最近一次成功快照中有漏洞命中的项目")
				summaryMetric("受影响组件", func() string { return strconv.Itoa(a.reportData.Get().Summary.Components) }, "有漏洞命中的去重组件（项目 + 名称 + 版本）")
				summaryMetric("漏洞数", func() string { return strconv.Itoa(a.reportData.Get().Summary.Vulnerabilities) }, "按 OSV ID 去重")
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(220)).Children(func() {
					ui.Text("按严重级别").Style(fieldStyle)
					ui.Row().Style(s.Gap(12), s.Wrap(true), s.Align(s.Center), s.MinHeight(26)).Children(func() {
						ui.For(func() []severityCount {
							return severityBreakdown(a.reportData.Get().Summary.BySeverity)
						}, func(sc severityCount) string { return sc.Key }, func(sc severityCount) {
							ui.Text(fmt.Sprintf("%s %d", severityLabel(sc.Key), sc.Count)).
								Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(severityColor(sc.Key)))
						})
					})
					ui.Text("严重 → 低危的漏洞数").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				})
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Wrap(true), s.Align(s.Center)).Children(func() {
			filterControl("项目：", func() {
				ui.SelectNamed(a.filterProject, a.projectIDOptions, a.projectNameByID).Label("项目筛选").Style(s.Width(130), s.Height(32))
			})
			filterControl("严重级别：", func() {
				ui.SelectNamed(a.filterSeverity, severityOptions(), severityOptionName).Label("严重级别").Style(s.Width(140), s.Height(32))
			})
			filterControl("漏洞 ID：", func() {
				ui.TextInput(a.filterOSV).Placeholder("精确匹配，如 GHSA-xxxx").Label("漏洞 ID").Style(s.Width(210), s.Height(32))
			})
			filterControl("组件名：", func() {
				ui.TextInput(a.filterComponent).Placeholder("精确匹配，如 vue").Label("组件名").Style(s.Width(170), s.Height(32))
			})
			ui.Spacer()
			ui.Button("重置筛选").Style(s.Height(32)).OnClick(a.resetFilters)
		})

		ui.Show(func() bool { return a.reportError.Get() != "" }, func() {
			ui.Text(a.reportError).Style(s.TextColor(s.Palette.Danger))
		})

		ui.Show(func() bool { return len(a.reportData.Get().Items) == 0 }, func() {
			ui.Column().Style(cardStyle).Children(func() {
				ui.Text("当前筛选条件下没有漏洞记录").Style(s.FontWeight(s.Semibold))
				ui.Text("请调整筛选条件；若尚未扫描，请先在项目列表页添加项目并点击「扫描」。").Style(mutedStyle)
			})
		}, func() {
			ui.Column().Style(listCard).Children(func() {
				ui.List(func() []report.Item { return a.reportData.Get().Items },
					func(item report.Item) string { return item.OsvID },
					func(item report.Item, _ ui.ListRow) { a.vulnCard(item) },
				).
					Style(s.Grow(1), s.MinHeight(0)).
					RowStyle(s.Of(s.Padding(0, 0, 0, 0))).
					EstimatedRowHeight(72).
					Label("漏洞列表")
			})
		})
	})
}

func summaryMetric(label string, value func() string, hint string) {
	ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(150)).Children(func() {
		ui.Text(label).Style(fieldStyle)
		ui.Text(value).Style(s.FontSize(22), s.FontWeight(s.Bold))
		ui.Text(hint).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	})
}

func (a *App) vulnCard(item report.Item) {
	expanded := func() bool { return a.expanded.Get() == item.OsvID }
	ui.Column().Style(
		s.Width(s.Fill), s.Padding(8, 4), s.Gap(4),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
			ui.Badge(severityLabel(deref(item.Severity))).
				Style(s.Background(s.Palette.Background), s.TextColor(severityColor(deref(item.Severity))))
			ui.Text(item.OsvID).Style(s.FontWeight(s.Semibold))
			ui.Text(summaryText(item.Summary)).Style(s.Grow(1), s.SingleLine(true))
			ui.Text(fixedTextFor(item.OsvID, item.FixedVersion)).Style(mutedStyle)
			ui.Button(func() string {
				if expanded() {
					return "收起"
				}
				return "详情"
			}).OnClick(func() { a.toggleExpanded(item.OsvID) })
		})
		ui.Row().Style(s.Gap(12), s.Wrap(true), s.Align(s.Center)).Children(func() {
			ui.Text(fmt.Sprintf("受影响（%d）", len(item.Affected))).Style(mutedStyle)
			for _, aff := range item.Affected {
				ui.Text(fmt.Sprintf("%s · %s %s", aff.ProjectName, aff.Component, aff.Version)).Style(s.FontSize(12))
			}
			if item.OsvURL != nil && *item.OsvURL != "" {
				ui.Link(shortenMiddle(*item.OsvURL, 56), *item.OsvURL).Style(s.FontSize(12)).Tooltip(*item.OsvURL)
			} else {
				ui.Text("暂无漏洞详情链接").Style(mutedStyle)
			}
		})
		ui.Show(expanded, func() {
			detail := item
			ui.Column().Style(detailStyle).Children(func() {
				heading := "漏洞详情（全部项目最近一次成功快照）"
				if osv.IsMaliciousID(detail.OsvID) {
					heading = "恶意包详情（全部项目最近一次成功快照）"
				}
				ui.Text(heading).Style(s.FontWeight(s.Semibold))
				detailRow("OSV ID", detail.OsvID)
				detailRow("严重级别", severityLabel(deref(detail.Severity)))
				detailRow("修复版本", fixedVersionValueFor(detail.OsvID, detail.FixedVersion))
				ui.Row().Style(s.Gap(8)).Children(func() {
					ui.Text("详情链接").Style(fieldStyle, s.Width(72))
					if detail.OsvURL != nil && *detail.OsvURL != "" {
						ui.Link(*detail.OsvURL, *detail.OsvURL).Style(s.FontSize(12))
					} else {
						ui.Text("暂无").Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					}
				})
				detailRow("摘要", summaryText(detail.Summary))
				ui.Text(fmt.Sprintf("受影响项目（%d）", len(detail.Affected))).Style(fieldStyle)
				showAffectedFix := false
				for _, aff := range detail.Affected {
					if !sameFixedVersion(aff.FixedVersion, detail.FixedVersion) {
						showAffectedFix = true
						break
					}
				}
				for _, aff := range detail.Affected {
					line := fmt.Sprintf("%s · %s %s", aff.ProjectName, aff.Component, aff.Version)
					if showAffectedFix {
						if aff.FixedVersion != nil && *aff.FixedVersion != "" {
							line += " · 修复版本 " + *aff.FixedVersion
						} else {
							line += " · 无修复版本"
						}
					}
					ui.Text(line).Style(s.FontSize(12))
				}
			})
		})
	})
}

func detailRow(label, value string) {
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Text(label).Style(fieldStyle, s.Width(72))
		ui.Text(value).Style(s.FontSize(12))
	})
}

func sameFixedVersion(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ---------- snapshot history ----------

func (a *App) snapshotsPane() {
	ui.Column().Style(paneStyle).Children(func() {
		ui.Watch(func() string { return a.snapProject.Get() }, func(_, _ string) {
			a.reloadSnapshots()
		})
		ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.End), s.Wrap(true)).Children(func() {
			ui.Button("← 返回项目列表").Label("返回项目列表").OnClick(func() {
				a.snapView.Set(false)
				a.tab.Set(0)
			})
			ui.Row().Style(s.Grow(1), s.MinWidth(240), s.Gap(10), s.Align(s.Center), s.Wrap(true)).Children(func() {
				ui.Text("快照历史").Style(s.FontSize(16), s.FontWeight(s.Semibold))
				ui.Text("每次扫描追加一条快照，可回看组件数与漏洞命中数的变化。").Style(mutedStyle)
			})
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true)).Children(func() {
				ui.Text("项目").Style(fieldStyle)
				ui.SelectNamed(a.snapProject, a.projectIDOptions, a.projectNameByID).Label("快照项目")
				ui.Button("刷新").OnClick(a.reloadSnapshots)
			})
		})

		ui.Show(func() bool { return a.snapProject.Get() != "" && a.snapMissing.Get() }, func() {
			ui.Column().Style(cardStyle).Children(func() {
				ui.Text("项目不存在或已被删除").Style(s.FontWeight(s.Semibold))
				ui.Text("请返回项目列表重新选择。").Style(mutedStyle)
			})
		}, func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.Text(func() string { return a.snapProjectName() }).Style(s.FontSize(14), s.FontWeight(s.Semibold))
				ui.Show(func() bool { return a.snapProjectEcosystem() != "" }, func() {
					ui.Badge(func() string { return a.snapProjectEcosystem() })
				})
				ui.Show(func() bool { return a.snapProjectPath() != "" }, func() {
					ui.Text(func() string { return shortenMiddle(a.snapProjectPath(), 90) }).
						Style(pathText, s.Grow(1), s.SingleLine(true)).
						Tooltip(func() string { return a.snapProjectPath() })
				})
			})
			ui.Show(func() bool { return a.snapError.Get() != "" }, func() {
				ui.Text(a.snapError).Style(s.TextColor(s.Palette.Danger))
			})
			ui.Show(func() bool { return len(a.snapshots.Get()) == 0 && a.snapError.Get() == "" }, func() {
				ui.Column().Style(cardStyle).Children(func() {
					ui.Text(func() string {
						if a.snapProject.Get() == "" {
							return "还没有任何扫描记录"
						}
						return "该项目还没有扫描记录"
					}).Style(s.FontWeight(s.Semibold))
					ui.Text("返回项目列表点击「扫描」即可生成第一条快照。").Style(mutedStyle)
				})
			}, func() {
				ui.Show(func() bool { return len(a.snapshots.Get()) > 0 }, func() {
					ui.Column().Style(listCard).Children(func() {
						ui.Row().Style(tableHeadRow).Children(func() {
							ui.Text("扫描时间").Style(s.Width(150), s.FontWeight(s.Semibold), s.FontSize(12))
							ui.Show(func() bool { return a.snapProject.Get() == "" }, func() {
								ui.Text("项目").Style(s.Width(160), s.FontWeight(s.Semibold), s.FontSize(12))
							})
							ui.Text("状态").Style(s.Width(80), s.FontWeight(s.Semibold), s.FontSize(12))
							ui.Text("组件数").Style(s.Width(70), s.FontWeight(s.Semibold), s.FontSize(12))
							ui.Text("漏洞数").Style(s.Width(70), s.FontWeight(s.Semibold), s.FontSize(12))
							ui.Text("失败原因").Style(s.Grow(1), s.FontWeight(s.Semibold), s.FontSize(12))
						})
						ui.List(a.snapshots,
							func(sn store.SnapshotSummary) int64 { return sn.ID },
							func(sn store.SnapshotSummary, _ ui.ListRow) { a.snapshotRow(sn) },
						).
							Style(s.Grow(1), s.MinHeight(0)).
							RowStyle(s.Of(s.Padding(0, 0, 4, 0))).
							EstimatedRowHeight(28).
							Label("快照列表")
					})
				})
			})
		})
	})
}

func (a *App) snapshotRow(sn store.SnapshotSummary) {
	ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
		ui.Text(formatTime(sn.ScannedAt)).Style(s.Width(150), s.FontSize(12))
		ui.Show(func() bool { return a.snapProject.Get() == "" }, func() {
			ui.Text(a.projectNameByID(projectIDString(sn.ProjectID))).
				Style(s.Width(160), s.FontSize(12), s.SingleLine(true))
		})
		ui.Text(statusLabel(&sn.Status)).Style(s.Width(80), s.FontSize(12), s.TextColor(statusColor(&sn.Status)))
		ui.Text(strconv.Itoa(sn.ComponentCount)).Style(s.Width(70), s.FontSize(12))
		ui.Text(strconv.Itoa(sn.VulnCount)).Style(s.Width(70), s.FontSize(12),
			s.When(sn.VulnCount > 0, s.TextColor(s.Palette.Danger)))
		errText := "—"
		if sn.Error != nil && *sn.Error != "" {
			errText = *sn.Error
		}
		ui.Text(errText).Style(s.Grow(1), s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	})
}
