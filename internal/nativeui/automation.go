package nativeui

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/automation"
)

// AttachAutomation connects the resident automation service so the header
// shows its state and its notifications refresh the visible data.
func (a *App) AttachAutomation(svc *automation.Service, interval, updateInterval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	a.autoMu.Lock()
	a.auto = svc
	a.autoInterval = interval
	a.autoUpdateInterval = updateInterval
	a.autoMu.Unlock()
}

// UpdateIndex syncs one ecosystem's OSV database while holding the index mutex
// shared with the 漏洞库 page, so manual and automatic updates never overlap.
func (a *App) UpdateIndex(id string, progress func(string)) error {
	a.indexMu.Lock()
	defer a.indexMu.Unlock()
	return a.updateFn(id, progress)
}

// AutomationNotify is the automation service's Notify hook. It may be called
// from the service goroutine and posts a refresh to the UI thread.
func (a *App) AutomationNotify() {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c == nil {
		return
	}
	c.Post(func() {
		if a.closed {
			return
		}
		a.reloadProjects()
		a.reloadReport(a.currentFilters())
		if a.snapView.Peek() {
			a.reloadSnapshots()
		}
		a.reloadIndex()
		a.refreshAutomationStatus()
	})
}

func (a *App) setUIContext(c *ui.Context) {
	a.ctxMu.Lock()
	a.uiCtx = c
	a.ctxMu.Unlock()
}

// refreshAutomationStatus copies the automation service status into the header
// signal. It must run on the UI thread.
func (a *App) refreshAutomationStatus() {
	a.autoMu.Lock()
	svc := a.auto
	interval := a.autoInterval
	updateInterval := a.autoUpdateInterval
	a.autoMu.Unlock()
	if svc == nil {
		a.autoStatus.Set("")
		return
	}
	a.autoStatus.Set(automationStatusText(svc.Status(), interval, updateInterval))
}

// startAutomationPoll keeps the header status fresh (last check time, current
// scan or update) without notifying the UI on every idle poll tick.
func (a *App) startAutomationPoll(c *ui.Context) {
	a.autoMu.Lock()
	if a.auto == nil || a.autoPollStarted {
		a.autoMu.Unlock()
		return
	}
	a.autoPollStarted = true
	a.autoMu.Unlock()
	var tick func()
	tick = func() {
		if a.closed {
			return
		}
		a.refreshAutomationStatus()
		c.After(2*time.Second, tick)
	}
	tick()
}

func automationStatusText(st automation.Status, interval, updateInterval time.Duration) string {
	var b strings.Builder
	b.WriteString("自动监视中：每 ")
	b.WriteString(shortDuration(interval))
	b.WriteString(" 检查项目锁文件与漏洞库")
	if updateInterval > 0 {
		b.WriteString("，每 ")
		b.WriteString(shortDuration(updateInterval))
		b.WriteString(" 自动更新已就绪的漏洞库")
	}
	if !st.LastCheck.IsZero() {
		b.WriteString(" · 上次检查 ")
		b.WriteString(st.LastCheck.Local().Format("15:04:05"))
	}
	if st.Updating {
		b.WriteString(" · 正在更新漏洞库…")
	}
	if st.Scanning && st.LastScanProject != "" {
		b.WriteString(" · 正在重扫 " + st.LastScanProject + "…")
	} else if st.LastScanProject != "" && !st.LastScanAt.IsZero() {
		b.WriteString(fmt.Sprintf(" · 最近自动重扫 %s（%s）", st.LastScanProject, st.LastScanAt.Local().Format("15:04:05")))
	}
	if st.LastError != "" {
		b.WriteString(" · 最近错误：" + st.LastError)
	}
	return b.String()
}

func shortDuration(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d 小时", int(d/time.Hour))
	case d >= time.Minute:
		return fmt.Sprintf("%d 分钟", int(d/time.Minute))
	default:
		return fmt.Sprintf("%d 秒", int(d/time.Second))
	}
}
