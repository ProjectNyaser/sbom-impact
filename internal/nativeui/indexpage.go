package nativeui

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/osv"
	"sbom-impact/internal/paths"
)

// IndexRow is one ecosystem's OSV database state shown on the 漏洞库 page.
type IndexRow struct {
	ID      string
	OSVName string
	Ready   bool
	Records int
	Entries int
	Size    int64
	Status  string
	Path    string
}

func (a *App) initIndexHooks() {
	a.updateFn = func(id string, report func(string)) error {
		_, err := osv.UpdateEcosystem(id, osv.UpdateOptions{
			DataDir: paths.DataRoot(),
			Out:     &indexLineWriter{report: report},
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

// reloadIndex reads the single-file OSV database status for every ecosystem.
func (a *App) reloadIndex() {
	rows := make([]IndexRow, 0, len(ecosystem.All()))
	ready := 0
	for _, eco := range ecosystem.All() {
		id := eco.ID()
		status := osv.DataStatusFor(id)
		stateText := "未准备"
		if status.Readable {
			stateText = "就绪"
			ready++
		}
		rows = append(rows, IndexRow{
			ID:      id,
			OSVName: eco.OSVName(),
			Ready:   status.Readable,
			Records: status.Records,
			Entries: status.Entries,
			Size:    status.SizeBytes,
			Status:  stateText,
			Path:    status.Path,
		})
	}
	a.indexRows.Set(rows)
	a.indexReadyCount.Set(ready)
}

func (a *App) startIndexUpdateOne(id string, c *ui.Context) {
	a.startIndexOp(c, "开始更新 "+id+" …", func(report func(string)) error {
		return a.UpdateIndex(id, report)
	})
}

func (a *App) startIndexUpdate(c *ui.Context) {
	a.startIndexOp(c, "开始更新全部生态…", func(report func(string)) error {
		for _, eco := range ecosystem.All() {
			id := eco.ID()
			report("正在更新 " + id + " …")
			if err := a.UpdateIndex(id, report); err != nil {
				return fmt.Errorf("%s 更新失败：%w", id, err)
			}
		}
		return nil
	})
}

// startIndexOp runs update work on a goroutine. Only one index job runs at a
// time; callbacks are dropped after the window closes or a newer job starts,
// and state refreshes automatically when the job finishes.
func (a *App) startIndexOp(c *ui.Context, initial string, work func(report func(string)) error) {
	if a.closed || a.indexBusy.Peek() {
		return
	}
	ctx := a.rootContext(c)
	a.indexGen++
	gen := a.indexGen
	a.indexBusy.Set(true)
	a.indexError.Set("")
	a.indexProgress.Set(initial)
	report := func(text string) {
		ctx.Post(func() {
			if a.closed || a.indexGen != gen {
				return
			}
			a.indexProgress.Set(text)
		})
	}
	go func() {
		err := work(report)
		ctx.Post(func() {
			if a.closed || a.indexGen != gen {
				return
			}
			a.indexBusy.Set(false)
			a.indexProgress.Set("")
			a.reloadIndex()
			if err != nil {
				a.indexError.Set(err.Error())
				return
			}
			a.indexError.Set("")
		})
	}()
}

func (a *App) indexPane(c *ui.Context) {
	ui.Watch(func() int { return a.mount.Get() }, func(_, _ int) {
		if !a.indexBusy.Peek() {
			a.reloadIndex()
		}
	})
	ui.Column().Style(paneStyle).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Align(s.End), s.Wrap(true)).Children(func() {
			ui.Row().Style(s.Grow(1), s.MinWidth(320), s.Gap(10), s.Align(s.Center), s.Wrap(true)).Children(func() {
				ui.Text("漏洞库").Style(s.FontSize(16), s.FontWeight(s.Semibold))
				ui.Text("每个内置生态一个本地 OSV SQLite 文件；添加项目时自动下载对应生态，首次全量下载全部 16 个约 320 MB，之后默认增量更新，不提供勾选启用。").Style(mutedStyle)
			})
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.PrimaryButton("一键更新").Disabled(func() bool { return a.indexBusy.Get() }).OnClick(func() {
					a.startIndexUpdate(c)
				})
				ui.Button("刷新状态").Disabled(func() bool { return a.indexBusy.Get() }).OnClick(func() {
					a.reloadIndex()
				})
			})
		})

		ui.Column().Style(listCard).Children(func() {
			ui.Show(func() bool { return a.indexProgress.Get() != "" || a.indexError.Get() != "" || a.indexBusy.Get() }, func() {
				ui.Column().Style(s.Gap(4)).Children(func() {
					ui.Show(func() bool { return a.indexProgress.Get() != "" }, func() {
						ui.Text(a.indexProgress).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
					})
					ui.Show(func() bool { return a.indexError.Get() != "" }, func() {
						ui.Text(a.indexError).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
					})
					ui.Show(func() bool { return a.indexBusy.Get() }, func() {
						ui.Text("任务进行中，按钮已禁用；完成后会自动刷新状态。").Style(mutedStyle)
					})
				})
			})
			ui.Row().Style(tableHeadRow).Children(func() {
				ui.Text("生态").Style(s.Width(200), mutedStyle)
				ui.Text("OSV 名称").Style(s.Width(200), mutedStyle)
				ui.Text("状态").Style(s.Width(110), mutedStyle)
				ui.Text("记录数").Style(s.Width(150), mutedStyle)
				ui.Text("文件大小").Style(s.Width(150), mutedStyle)
				ui.Row().Style(s.Grow(1)).Children(func() {
					ui.Text("操作").Style(mutedStyle)
				})
			})
			ui.ScrollView().Style(s.Grow(1), s.MinHeight(0)).Children(func() {
				ui.Column().Style(s.Gap(4)).Children(func() {
					ui.For(a.indexRows, func(row IndexRow) string { return row.ID }, func(row IndexRow) {
						a.indexRow(row, c)
					})
				})
			})
		})
	})
}

func (a *App) indexRow(row IndexRow, c *ui.Context) {
	recordsText := "—"
	sizeText := "—"
	if row.Ready {
		recordsText = fmt.Sprint(row.Records)
		sizeText = fmt.Sprintf("%.1f MB", float64(row.Size)/(1024*1024))
	}
	ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center)).Children(func() {
		ui.Text(row.ID).Style(s.Width(200), s.FontWeight(s.Semibold), s.FontSize(13))
		ui.Text(row.OSVName).Style(s.Width(200), s.FontSize(12), s.TextColor(s.Palette.TextMuted))
		ui.Box().Style(s.Width(110)).Children(func() {
			if row.Ready {
				ui.Badge(row.Status).Style(s.Background(s.Palette.Background), s.TextColor(s.Palette.Success))
			} else {
				ui.Badge(row.Status).Style(s.Background(s.Palette.Background), s.TextColor(s.Palette.TextMuted))
			}
		})
		ui.Text(recordsText).Style(s.Width(150), s.FontSize(12))
		ui.Text(sizeText).Style(s.Width(150), s.FontSize(12))
		ui.Row().Style(s.Grow(1), s.Align(s.Center)).Children(func() {
			ui.Button("更新 " + row.ID).
				Disabled(func() bool { return a.indexBusy.Get() }).
				OnClick(func() { a.startIndexUpdateOne(row.ID, c) })
		})
	})
}
