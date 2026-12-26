package nativeui

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/automation"
	"sbom-impact/internal/service"
)

func TestAutomationStatusText(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.Local)
	st := automation.Status{LastCheck: now, LastScanProject: "Files2Picture", LastScanAt: now}
	got := automationStatusText(st, 10*time.Second, 6*time.Hour)
	for _, want := range []string{"自动监视中", "10 秒", "6 小时", "上次检查 12:00:00", "最近自动重扫 Files2Picture（12:00:00）"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status %q missing %q", got, want)
		}
	}

	st.Scanning = true
	st.LastError = "boom"
	got = automationStatusText(st, 10*time.Second, 0)
	if strings.Contains(got, "自动更新") {
		t.Fatalf("disabled auto update should not be mentioned: %q", got)
	}
	if !strings.Contains(got, "正在重扫 Files2Picture…") || !strings.Contains(got, "最近错误：boom") {
		t.Fatalf("status %q", got)
	}

	st.Scanning = false
	st.Updating = true
	got = automationStatusText(st, 30*time.Second, 6*time.Hour)
	if !strings.Contains(got, "30 秒") || !strings.Contains(got, "正在更新漏洞库…") {
		t.Fatalf("status %q", got)
	}
}

func TestAutomationNotifyReloadsProjectsAndReport(t *testing.T) {
	app := setupNative(t)
	app.AttachAutomation(automation.New(app.st, automation.Options{}), 10*time.Second, 0)
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if got := len(app.projects.Peek()); got != 0 {
		t.Fatalf("initial projects = %d, want 0", got)
	}

	// A project scanned outside the UI shows up after the automation notify.
	project, err := service.CreateProject(app.st, service.CreateInput{Path: writeNativeNpmProject(t), Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ScanProject(app.st, project.ID); err != nil {
		t.Fatal(err)
	}
	app.AutomationNotify()
	waitFor(t, tt, "automation notification", func() bool {
		return len(app.projects.Peek()) == 1 && app.reportData.Peek().Summary.Vulnerabilities == 2
	})
	if app.autoStatus.Peek() == "" {
		t.Fatal("automation status not refreshed")
	}
}

func TestHeaderShowsAutomationStatus(t *testing.T) {
	app := setupNative(t)
	svc := automation.New(app.st, automation.Options{})
	app.AttachAutomation(svc, 10*time.Second, 6*time.Hour)
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	app.refreshAutomationStatus()
	tt.Frame()
	if !tt.HasText("自动监视中") || !tt.HasText("每 10 秒 检查项目锁文件与漏洞库") {
		t.Fatalf("header missing automation status: %q", tt.Texts())
	}
}
