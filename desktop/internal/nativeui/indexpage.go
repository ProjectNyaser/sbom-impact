package nativeui

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/osv"
	"sbom-impact/desktop/internal/paths"
)

// IndexRow is one ecosystem's snapshot/index state shown on the 漏洞库 page.
type IndexRow struct {
	ID             string
	OSVName        string
	SnapshotExists bool
	SnapshotFiles  int
	IndexExists    bool
	IndexReadable  bool
	IndexRecords   int
	IndexSize      int64
	Status         string
}

func (a *App) initIndexHooks() {
	a.fetchFn = func(id string, report func(string)) error {
		_, err := osv.FetchEcosystem(id, osv.FetchOptions{
			SnapshotDir: paths.SnapshotRoot(),
			Progress: func(done, total int64) {
				if total > 0 {
					report(fmt.Sprintf("正在下载 %s … %.1f/%.1f MB", id, float64(done)/(1024*1024), float64(total)/(1024*1024)))
				} else {
					report(fmt.Sprintf("正在下载 %s … %.1f MB", id, float64(done)/(1024*1024)))
				}
			},
		})
		return err
	}
	a.buildFn = func(id string, force bool) error {
		_, err := osv.BuildIndex(id, paths.SnapshotRoot(), osv.IndexPath(id), force)
		return err
	}
	a.updateFn = func(id string, report func(string)) error {
		_, err := osv.UpdateEcosystem(id, osv.UpdateOptions{
			SnapshotDir: paths.SnapshotRoot(),
			IndexPath:   osv.IndexPath(id),
			Out:         &indexLineWriter{report: report},
		})
		return err
	}
}

type indexLineWriter struct {
	report func(string)
	buf    strings.Builder
}

func (w *indexLineWriter) Write(p []byte) (int, error) {
	w.buf.Write(p)
	s := w.buf.String()
	for {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimSpace(s[:i])
		s = s[i+1:]
		if line != "" {
			w.report(line)
		}
	}
	w.buf.Reset()
	w.buf.WriteString(s)
	return len(p), nil
}

// reloadIndex reads snapshot/index status for every registered ecosystem.
func (a *App) reloadIndex() {
	rows := make([]IndexRow, 0, len(ecosystem.All()))
	ready := 0
	for _, eco := range ecosystem.All() {
		id := eco.ID()
		snap := osv.SnapshotStatusFor(id)
		idx := osv.IndexStatusFor(id)
		status := "缺快照"
		if idx.Readable {
			status = "就绪"
			ready++
		} else if snap.Exists && snap.Files > 0 {
			status = "缺索引"
		}
		rows = append(rows, IndexRow{
			ID:             id,
			OSVName:        eco.OSVName(),
			SnapshotExists: snap.Exists,
			SnapshotFiles:  snap.Files,
			IndexExists:    idx.Exists,
			IndexReadable:  idx.Readable,
			IndexRecords:   idx.Records,
			IndexSize:      idx.SizeBytes,
			Status:         status,
		})
	}
	a.indexRows.Set(rows)
	a.indexReadyCount.Set(ready)
}

func (a *App) startIndexFetch(id string, c *ui.Context) {
	a.startIndexOp(c, "正在下载 "+id+" …", func(report func(string)) error {
		return a.fetchFn(id, report)
	})
}

func (a *App) startIndexBuild(id string, force bool, c *ui.Context) {
	a.startIndexOp(c, "正在构建 "+id+" 索引…", func(report func(string)) error {
		return a.buildFn(id, force)
	})
}

func (a *App) startIndexUpdate(c *ui.Context) {
	a.startIndexOp(c, "开始更新全部生态…", func(report func(string)) error {
		for _, eco := range ecosystem.All() {
			id := eco.ID()
			report("正在更新 " + id + " …")
			if err := a.updateFn(id, report); err != nil {
				return fmt.Errorf("%s 更新失败：%w", id, err)
			}
		}
		return nil
	})
}

// startIndexOp runs fetch/build work on a goroutine. Only one index job runs
// at a time; callbacks are dropped after the window closes or a newer job
// starts, and state refreshes automatically when the job succeeds.
func (a *App) startIndexOp(c *ui.Context, initial string, work func(report func(string)) error) {
	if a.closed || a.indexBusy.Peek() {
		return
	}
	a.indexGen++
	gen := a.indexGen
	a.indexBusy.Set(true)
	a.indexError.Set("")
	a.indexProgress.Set(initial)
	report := func(text string) {
		c.Post(func() {
			if a.closed || a.indexGen != gen {
				return
			}
			a.indexProgress.Set(text)
		})
	}
	go func() {
		err := work(report)
		c.Post(func() {
			if a.closed || a.indexGen != gen {
				return
			}
			a.indexBusy.Set(false)
			a.indexProgress.Set("")
			if err != nil {
				a.indexError.Set(err.Error())
				return
			}
			a.indexError.Set("")
			a.reloadIndex()
		})
	}()
}

func (a *App) indexPane(c *ui.Context) {
	ui.Watch(func() int { return 3 }, func(_, _ int) {
		if !a.indexBusy.Peek() {
			a.reloadIndex()
		}
	})
	ui.Column().Style(paneStyle).Children(func() {
		ui.Column().Style(s.Gap(2)).Children(func() {
			ui.Text("漏洞库").Style(s.FontSize(16), s.FontWeight(s.Semibold))
			ui.Text("所有内置生态的本地 OSV 快照与索引状态；默认全量，不提供勾选启用。").Style(mutedStyle)
		})

		ui.Column().Style(cardStyle).Children(func() {
			ui.Row().Style(s.Gap(10), s.Wrap(true), s.Align(s.Center)).Children(func() {
				ui.PrimaryButton("一键更新").Disabled(func() bool { return a.indexBusy.Get() }).OnClick(func() {
					a.startIndexUpdate(c)
				})
				ui.Button("刷新状态").Disabled(func() bool { return a.indexBusy.Get() }).OnClick(func() {
					a.reloadIndex()
				})
				ui.Show(func() bool { return a.indexProgress.Get() != "" }, func() {
					ui.Text(a.indexProgress).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
				})
			})
			ui.Show(func() bool { return a.indexError.Get() != "" }, func() {
				ui.Text(a.indexError).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
			})
			ui.Show(func() bool { return a.indexBusy.Get() }, func() {
				ui.Text("任务进行中，按钮已禁用；完成后会自动刷新状态。").Style(mutedStyle)
			})
		})

		ui.Column().Style(listCard).Children(func() {
			ui.Row().Style(tableHeadRow).Children(func() {
				ui.Text("生态").Style(s.Width(150), mutedStyle)
				ui.Text("快照").Style(s.Width(120), mutedStyle)
				ui.Text("索引").Style(s.Width(180), mutedStyle)
				ui.Text("状态").Style(s.Width(70), mutedStyle)
				ui.Text("操作").Style(s.Grow(1), mutedStyle)
			})
			ui.ScrollView().Style(s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Column().Style(s.Gap(6)).Children(func() {
					ui.For(a.indexRows, func(row IndexRow) string { return row.ID }, func(row IndexRow) {
						a.indexRow(row, c)
					})
				})
			})
		})
	})
}

func (a *App) indexRow(row IndexRow, c *ui.Context) {
	snapshotText := "未下载"
	if row.SnapshotExists {
		snapshotText = fmt.Sprintf("%d 个文件", row.SnapshotFiles)
	}
	indexText := "未构建"
	if row.IndexReadable {
		indexText = fmt.Sprintf("%d 条 · %.1f MB", row.IndexRecords, float64(row.IndexSize)/(1024*1024))
	} else if row.IndexExists {
		indexText = "不可读"
	}
	ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
		ui.Column().Style(s.Width(150), s.Gap(1)).Children(func() {
			ui.Text(row.ID).Style(s.FontWeight(s.Semibold), s.FontSize(13))
			ui.Text(row.OSVName).Style(mutedStyle)
		})
		ui.Text(snapshotText).Style(s.Width(120), s.FontSize(12))
		ui.Text(indexText).Style(s.Width(180), s.FontSize(12))
		ui.Badge(row.Status)
		ui.Row().Style(s.Grow(1), s.Gap(6)).Children(func() {
			ui.Button("下载快照 " + row.ID).
				Disabled(func() bool { return a.indexBusy.Get() }).
				OnClick(func() { a.startIndexFetch(row.ID, c) })
			ui.Button("构建索引 " + row.ID).
				Disabled(func() bool { return a.indexBusy.Get() }).
				OnClick(func() { a.startIndexBuild(row.ID, false, c) })
		})
	})
}
