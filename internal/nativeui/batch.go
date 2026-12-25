package nativeui

import (
	"fmt"
	"maps"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/store"
)

type projectTarget struct {
	id   int64
	name string
}

var checkIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>`))

func collectSelected(projects []store.ProjectSummary, selected map[int64]bool) []projectTarget {
	out := make([]projectTarget, 0, len(selected))
	for _, p := range projects {
		if selected[p.ID] {
			out = append(out, projectTarget{id: p.ID, name: p.Name})
		}
	}
	return out
}

// selectedCountGet reads both signals and is meant to be called inside a
// reactive binding (text, Disabled, Show).
func (a *App) selectedCountGet() int {
	return len(collectSelected(a.projects.Get(), a.selectedProjects.Get()))
}

// selectedTargetsPeek is for click handlers and background work, where reading
// signals outside a binding would be wrong.
func (a *App) selectedTargetsPeek() []projectTarget {
	return collectSelected(a.projects.Peek(), a.selectedProjects.Peek())
}

func (a *App) allProjectsSelected() bool {
	projects := a.projects.Get()
	selected := a.selectedProjects.Get()
	return len(projects) > 0 && len(collectSelected(projects, selected)) == len(projects)
}

func (a *App) pruneProjectSelection(items []store.ProjectSummary) {
	selected := a.selectedProjects.Peek()
	if len(selected) == 0 {
		if a.confirmBatchDelete.Peek() {
			a.confirmBatchDelete.Set(false)
		}
		return
	}
	valid := make(map[int64]bool, len(items))
	for _, p := range items {
		valid[p.ID] = true
	}
	next := make(map[int64]bool, len(selected))
	for id := range selected {
		if valid[id] {
			next[id] = true
		}
	}
	if !maps.Equal(selected, next) {
		a.selectedProjects.Set(next)
		a.confirmBatchDelete.Set(false)
	}
}

func (a *App) toggleProjectSelected(id int64) {
	if a.batchScanning.Peek() {
		return
	}
	next := maps.Clone(a.selectedProjects.Peek())
	if next == nil {
		next = map[int64]bool{}
	}
	if next[id] {
		delete(next, id)
	} else {
		next[id] = true
	}
	a.selectedProjects.Set(next)
	a.confirmBatchDelete.Set(false)
}

func (a *App) toggleSelectAll() {
	if a.batchScanning.Peek() {
		return
	}
	projects := a.projects.Peek()
	if len(projects) > 0 && len(collectSelected(projects, a.selectedProjects.Peek())) == len(projects) {
		a.selectedProjects.Set(map[int64]bool{})
	} else {
		next := make(map[int64]bool, len(projects))
		for _, p := range projects {
			next[p.ID] = true
		}
		a.selectedProjects.Set(next)
	}
	a.confirmBatchDelete.Set(false)
}

// startBatchScan scans the selected projects one after another on a single
// goroutine, posting progress and per-project results back to the window.
func (a *App) startBatchScan(c *ui.Context) {
	if a.closed || a.batchScanning.Peek() {
		return
	}
	targets := a.selectedTargetsPeek()
	if len(targets) == 0 {
		return
	}
	ctx := a.rootContext(c)
	a.batchGen++
	gen := a.batchGen
	a.batchScanning.Set(true)
	a.batchProgress.Set(fmt.Sprintf("准备批量扫描 %d 个项目…", len(targets)))
	go func() {
		for i, target := range targets {
			id, name := target.id, target.name
			index := i
			ctx.Post(func() {
				if a.closed || a.batchGen != gen {
					return
				}
				a.setScanning(id, true)
				a.setScanMessage(id, "")
				a.batchProgress.Set(fmt.Sprintf("正在扫描 %d/%d：%s", index+1, len(targets), name))
			})
			result, err := a.scanFn(id)
			ctx.Post(func() {
				if a.closed || a.batchGen != gen {
					return
				}
				a.setScanning(id, false)
				if err != nil {
					a.setScanMessage(id, err.Error())
				} else {
					a.setScanMessage(id, scanMessage(result))
				}
				a.reloadProjects()
				a.reloadReport(a.currentFilters())
				if a.snapView.Peek() && a.snapProject.Peek() == projectIDString(id) {
					a.reloadSnapshots()
				}
			})
		}
		ctx.Post(func() {
			if a.closed || a.batchGen != gen {
				return
			}
			a.batchScanning.Set(false)
			a.batchProgress.Set("")
			a.reloadProjects()
			a.reloadReport(a.currentFilters())
			ui.Current().Toast(fmt.Sprintf("批量扫描完成（%d 个项目）", len(targets)))
		})
	}()
}

func (a *App) deleteSelectedProjects() {
	if a.batchScanning.Peek() {
		return
	}
	targets := a.selectedTargetsPeek()
	if len(targets) == 0 {
		return
	}
	deleted := 0
	var firstErr error
	for _, target := range targets {
		ok, err := a.st.DeleteProject(target.id)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !ok {
			continue
		}
		deleted++
		if a.filterProject.Peek() == projectIDString(target.id) {
			a.filterProject.Set("")
		}
		if a.snapProject.Peek() == projectIDString(target.id) {
			a.snapProject.Set("")
		}
	}
	a.confirmBatchDelete.Set(false)
	a.selectedProjects.Set(map[int64]bool{})
	a.reloadProjects()
	a.reloadReport(a.currentFilters())
	a.reloadSnapshots()
	if firstErr != nil {
		a.projectsError.Set(firstErr.Error())
		return
	}
	if deleted > 0 {
		ui.Current().Toast(fmt.Sprintf("已删除 %d 个项目", deleted))
	}
}

func (a *App) projectSelectButton(p store.ProjectSummary) {
	ui.ButtonBase().
		Label("选择 "+p.Name).
		Checked(func() bool { return a.selectedProjects.Get()[p.ID] }).
		Disabled(func() bool { return a.batchScanning.Get() }).
		Style(
			s.Width(20), s.Height(20), s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.Center), s.Radius(4),
			s.Dynamic(func() s.Attr {
				if a.selectedProjects.Get()[p.ID] {
					return s.Of(s.Background(s.Palette.Accent), s.BorderWidth(1), s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.AccentText))
				}
				return s.Of(s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border), s.TextColor(s.Palette.TextMuted))
			}),
		).
		OnClick(func() { a.toggleProjectSelected(p.ID) }).
		Children(func() {
			ui.Show(func() bool { return a.selectedProjects.Get()[p.ID] }, func() {
				ui.Icon(checkIcon).Style(s.Width(12), s.Height(12))
			})
		})
}

func (a *App) batchBar(c *ui.Context) {
	ui.Column().Style(
		s.Width(s.Fill), s.Gap(6), s.Padding(0, 0, 8, 0),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Row().Style(s.Gap(8), s.Wrap(true), s.Align(s.Center)).Children(func() {
			ui.Button(func() string {
				if a.allProjectsSelected() {
					return "取消全选"
				}
				return "全选"
			}).Label("全选项目").
				Disabled(func() bool { return a.batchScanning.Get() }).
				OnClick(a.toggleSelectAll)
			ui.Text(func() string {
				return fmt.Sprintf("已选 %d / %d 个项目", a.selectedCountGet(), len(a.projects.Get()))
			}).Style(mutedStyle)
			ui.PrimaryButton(func() string {
				return fmt.Sprintf("批量扫描（%d）", a.selectedCountGet())
			}).Label("批量扫描").
				Disabled(func() bool {
					return a.selectedCountGet() == 0 || a.batchScanning.Get() || len(a.scanning.Get()) > 0
				}).
				OnClick(func() { a.startBatchScan(c) })
			ui.Show(func() bool { return a.confirmBatchDelete.Get() }, func() {
				ui.Text("删除所选项目的全部快照与漏洞命中，无法恢复。").Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
				ui.Button(func() string {
					return fmt.Sprintf("确认删除（%d）", a.selectedCountGet())
				}).Label("确认批量删除").
					Style(s.Background(s.Palette.Danger), s.TextColor(s.Palette.AccentText)).
					Disabled(func() bool { return a.batchScanning.Get() || a.selectedCountGet() == 0 }).
					OnClick(a.deleteSelectedProjects)
				ui.Button("取消").Label("取消批量删除").
					Disabled(func() bool { return a.batchScanning.Get() }).
					OnClick(func() { a.confirmBatchDelete.Set(false) })
			}, func() {
				ui.Button(func() string {
					return fmt.Sprintf("批量删除（%d）", a.selectedCountGet())
				}).Label("批量删除").
					Disabled(func() bool {
						return a.selectedCountGet() == 0 || a.batchScanning.Get() || len(a.scanning.Get()) > 0
					}).
					OnClick(func() { a.confirmBatchDelete.Set(true) })
			})
		})
		ui.Show(func() bool { return a.batchProgress.Get() != "" }, func() {
			ui.Text(a.batchProgress).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
		})
		ui.Show(func() bool { return a.batchScanning.Get() }, func() {
			ui.Text("批量任务进行中，完成后自动刷新项目与报告。").Style(mutedStyle)
		})
	})
}
