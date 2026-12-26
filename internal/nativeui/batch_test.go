package nativeui

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/service"
	"sbom-impact/internal/store"
)

func projectSummaryStatus(t *testing.T, st *store.Store, id int64) string {
	t.Helper()
	items, err := st.ListProjects()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ID == id {
			return item.LastStatus
		}
	}
	return ""
}

func TestNativeBatchScanContinuesAcrossTabSwitch(t *testing.T) {
	app := setupNative(t)
	alpha, err := service.CreateProject(app.st, service.CreateInput{Name: "alpha", Path: writeNativeNpmProject(t)})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := service.CreateProject(app.st, service.CreateInput{Name: "beta", Path: writeNativeNpmProject(t)})
	if err != nil {
		t.Fatal(err)
	}
	app.reloadProjects()

	origScan := app.scanFn
	started := make(chan struct{})
	release := make(chan struct{})
	first := true
	app.scanFn = func(id int64) (service.ScanResult, error) {
		if first {
			first = false
			close(started)
			<-release
		}
		return origScan(id)
	}

	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if err := tt.Click("全选项目"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("批量扫描"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("batch scan did not start")
	}
	gen := app.batchGen
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !app.batchScanning.Peek() || app.batchGen != gen || app.batchProgress.Peek() == "" {
		t.Fatalf("batch state reset while away: busy=%v gen=%d/%d progress=%q", app.batchScanning.Peek(), app.batchGen, gen, app.batchProgress.Peek())
	}
	if err := tt.Click("项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("批量任务进行中，完成后自动刷新项目与报告。") {
		t.Fatalf("batch progress missing after returning: %q", tt.Texts())
	}

	close(release)
	waitFor(t, tt, "batch scan completion after tab switch", func() bool {
		if app.batchScanning.Peek() || app.batchProgress.Peek() != "" {
			return false
		}
		return projectSummaryStatus(t, app.st, alpha.ID) == "success" && projectSummaryStatus(t, app.st, beta.ID) == "success"
	})
}

func TestNativeBatchScanAndDelete(t *testing.T) {
	app := setupNative(t)
	alpha, err := service.CreateProject(app.st, service.CreateInput{Name: "alpha", Path: writeNativeNpmProject(t)})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := service.CreateProject(app.st, service.CreateInput{Name: "beta", Path: writeNativeNpmProject(t)})
	if err != nil {
		t.Fatal(err)
	}
	app.reloadProjects()
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if !tt.HasText("已选 0 / 2 个项目") || !tt.HasText("alpha") || !tt.HasText("beta") {
		t.Fatalf("initial batch bar: %q", tt.Texts())
	}

	if err := tt.Click("选择 alpha"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已选 1 / 2 个项目") {
		t.Fatalf("after selecting alpha: %q", tt.Texts())
	}
	if err := tt.Click("全选项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已选 2 / 2 个项目") || !tt.HasText("取消全选") {
		t.Fatalf("select all did not select both: %q", tt.Texts())
	}
	if err := tt.Click("全选项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已选 0 / 2 个项目") {
		t.Fatalf("select all did not clear: %q", tt.Texts())
	}
	if err := tt.Click("选择 alpha"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("选择 beta"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已选 2 / 2 个项目") {
		t.Fatalf("after selecting both: %q", tt.Texts())
	}

	if err := tt.Click("批量扫描"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "batch scan", func() bool {
		if app.batchScanning.Peek() {
			return false
		}
		return projectSummaryStatus(t, app.st, alpha.ID) == "success" &&
			projectSummaryStatus(t, app.st, beta.ID) == "success" &&
			tt.HasText("扫描完成：3 个组件，2 个漏洞命中")
	})
	if app.batchProgress.Peek() != "" {
		t.Fatalf("batch progress not cleared: %q", app.batchProgress.Peek())
	}

	if err := tt.Click("批量删除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("删除所选项目及其当前扫描结果与漏洞命中，无法恢复。") || !tt.HasText("确认删除（2）") {
		t.Fatalf("batch delete confirmation missing: %q", tt.Texts())
	}
	if err := tt.Click("取消批量删除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("删除所选项目及其当前扫描结果与漏洞命中，无法恢复。") || !tt.HasText("已选 2 / 2 个项目") {
		t.Fatalf("cancel batch delete: %q", tt.Texts())
	}
	if err := tt.Click("批量删除"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("确认批量删除"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "batch delete", func() bool {
		projects, _ := app.st.ListProjects()
		return len(projects) == 0 && tt.HasText("还没有接入任何项目")
	})
}
