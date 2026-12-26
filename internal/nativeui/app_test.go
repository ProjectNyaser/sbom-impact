package nativeui

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/service"
	"sbom-impact/internal/store"
)

func TestScanMessageOmitsDuplicateCounts(t *testing.T) {
	if got := scanMessage(service.ScanResult{Status: store.StatusSuccess, ComponentCount: 3, VulnCount: 2}); got != "扫描完成" {
		t.Fatalf("success message = %q, want 扫描完成", got)
	}
	warning := "该生态的漏洞库未准备"
	if got := scanMessage(service.ScanResult{Status: store.StatusSuccess, ComponentCount: 1, Warning: &warning}); got != warning {
		t.Fatalf("warning message = %q, want %q", got, warning)
	}
	errText := "broken"
	if got := scanMessage(service.ScanResult{Status: store.StatusFailed, ComponentCount: 1, Error: &errText}); got != "" {
		t.Fatalf("failed message = %q, want empty (card shows failure reason)", got)
	}
}

func writeNativeIndex(t *testing.T, path, ecosystem string, entries map[string]map[string]any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE records (id TEXT PRIMARY KEY, modified TEXT NOT NULL);
		CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
		CREATE INDEX idx_vulns_osv_id ON vulns(osv_id);
	`); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{
		"lodash": "GHSA-test-lodash",
		"vue":    "GHSA-test-vue",
		"flask":  "PYSEC-test-flask",
	}
	recordIDs := map[string]bool{}
	for pkg, entry := range entries {
		payload, _ := json.Marshal(entry)
		if _, err := db.Exec("INSERT INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", pkg, ids[pkg], string(payload)); err != nil {
			t.Fatal(err)
		}
		recordIDs[ids[pkg]] = true
	}
	for id := range recordIDs {
		if _, err := db.Exec("INSERT INTO records (id, modified) VALUES (?, ?)", id, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range map[string]string{
		"format_version": "3",
		"ecosystem":      ecosystem,
		"record_count":   fmt.Sprint(len(recordIDs)),
		"entry_count":    fmt.Sprint(len(entries)),
	} {
		if _, err := db.Exec("INSERT INTO meta (key, value) VALUES (?, ?)", key, value); err != nil {
			t.Fatal(err)
		}
	}
}

func setupNative(t *testing.T) *App {
	t.Helper()
	base := t.TempDir()
	dbPath := filepath.Join(base, "test.db")
	dataDir := filepath.Join(base, "osv")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "sqlite:///"+filepath.ToSlash(dbPath))
	t.Setenv("OSV_DATA_DIR", dataDir)
	writeNativeIndex(t, filepath.Join(dataDir, "npm.sqlite"), "npm", map[string]map[string]any{
		"lodash": {
			"s": "Prototype pollution in lodash", "sev": "high", "u": "https://github.com/advisories/GHSA-test-lodash",
			"r": []any{[]any{"SEMVER", []string{"i:0", "f:4.17.21"}}},
		},
		"vue": {
			"s": "XSS in vue server renderer", "sev": "moderate", "u": "https://github.com/advisories/GHSA-test-vue",
			"r": []any{[]any{"SEMVER", []string{"i:3.0.0", "f:3.5.42"}}},
			"v": []string{"3.5.41"},
		},
	})
	writeNativeIndex(t, filepath.Join(dataDir, "pypi.sqlite"), "pypi", map[string]map[string]any{
		"flask": {
			"s": "Flask issue", "sev": "critical", "u": "https://osv.dev/vulnerability/PYSEC-test-flask",
			"r": []any{[]any{"ECOSYSTEM", []string{"i:0", "f:3.1.0"}}},
		},
	})
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st)
}

func writeNativeNpmProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo-npm")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{
		"name":            "demo-npm",
		"version":         "1.0.0",
		"lockfileVersion": 3,
		"packages": map[string]any{
			"":                                  map[string]any{"name": "demo-npm", "version": "1.0.0"},
			"node_modules/lodash":               map[string]any{"version": "4.17.20"},
			"node_modules/vue":                  map[string]any{"version": "3.5.41"},
			"node_modules/@vue/server-renderer": map[string]any{"version": "3.5.41"},
		},
	}
	raw, _ := json.Marshal(lock)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeNativePypiProject(t *testing.T, content string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo-pypi")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// waitFor drives the tester until cond holds. Scans run on a goroutine, so
// their result arrives through the window's posted callbacks in real time.
func waitFor(t *testing.T, tt *ui.Tester, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		tt.Frame()
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; texts: %q", what, tt.Texts())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitProjectSummary(t *testing.T, tt *ui.Tester, st *store.Store, name string, components, vulns int) {
	t.Helper()
	waitFor(t, tt, name+" scan summary", func() bool {
		projects, err := st.ListProjects()
		if err != nil {
			return false
		}
		for _, p := range projects {
			if p.Name == name && p.LastStatus == store.StatusSuccess && p.ComponentCount == components && p.VulnCount == vulns {
				return true
			}
		}
		return false
	})
}

func openAddForm(t *testing.T, tt *ui.Tester) {
	t.Helper()
	if tt.HasText("选择文件夹…") {
		return
	}
	if err := tt.Click("添加项目表单"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
}

func TestNativeAddScanReportDelete(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	tt := ui.NewTester(app.View, 1280, 820)

	if !tt.HasText("还没有接入任何项目") {
		t.Fatalf("initial texts: %q", tt.Texts())
	}
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("demo-npm") || !tt.HasText("尚未扫描") {
		t.Fatalf("after add: %q", tt.Texts())
	}
	if err := tt.Click("扫描"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "scan result", func() bool {
		return tt.HasText("扫描完成")
	})

	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("GHSA-test-lodash") || !tt.HasText("GHSA-test-vue") {
		t.Fatalf("report: %q", tt.Texts())
	}
	if !tt.HasText("高危") || !tt.HasText("中危") {
		t.Fatalf("severity labels: %q", tt.Texts())
	}

	// Filter with the unified search box (debounced 300 ms).
	if err := tt.Focus("搜索"); err != nil {
		t.Fatal(err)
	}
	tt.Type("vue")
	tt.Frame()
	if !tt.HasText("GHSA-test-lodash") {
		t.Fatalf("filter applied before the 300ms debounce: %q", tt.Texts())
	}
	tt.Advance(filterDebounce)
	tt.Frame()
	if tt.HasText("GHSA-test-lodash") || !tt.HasText("GHSA-test-vue") {
		t.Fatalf("component filter: %q", tt.Texts())
	}

	// Expand the remaining item's detail.
	if err := tt.Click("详情"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("漏洞详情（全部项目最近一次成功扫描）") {
		t.Fatalf("detail: %q", tt.Texts())
	}
	if !tt.HasText("XSS in vue server renderer") || !tt.HasText("受影响项目（1）") {
		t.Fatalf("detail summary: %q", tt.Texts())
	}

	// Reset filters brings the lodash hit back (after the text debounce).
	if err := tt.Click("重置筛选"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(filterDebounce)
	tt.Frame()
	if !tt.HasText("GHSA-test-lodash") {
		t.Fatalf("after reset: %q", tt.Texts())
	}

	// Back on the projects page the card shows the current result; there is no
	// snapshot history entry to open.
	if err := tt.Click("项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("查看快照") || tt.HasText("快照历史") || tt.HasText("返回项目列表") {
		t.Fatalf("snapshot history entry still shown: %q", tt.Texts())
	}
	if !tt.HasText("成功") || !tt.HasText("影响面报告") {
		t.Fatalf("projects page after report: %q", tt.Texts())
	}

	// Delete with confirmation.
	if err := tt.Click("删除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("确认删除"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("还没有接入任何项目") {
		t.Fatalf("after delete: %q", tt.Texts())
	}
	if untracked := tt.Untracked(); len(untracked) > 0 {
		t.Fatalf("untracked reads: %v", untracked)
	}
}

func TestNativeFailedScanShowsAggregateState(t *testing.T) {
	app := setupNative(t)
	pypiDir := writeNativePypiProject(t, "flask>=3.0\n")
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)

	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(pypiDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "failed scan", func() bool {
		return tt.HasText("失败原因：requirements.txt 中没有 name==version 精确固定的依赖")
	})
	// The project card shows the failed attempt and no successful result yet.
	if !tt.HasText("失败") || !tt.HasText("暂无成功结果") || !tt.HasText("失败原因：") {
		t.Fatalf("failed state not visible: %q", tt.Texts())
	}
}

func TestNativeReportSeverityAndProjectFilters(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	pypiDir := writeNativePypiProject(t, "flask==3.0.3\n")
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)

	// Add both projects; each path auto-detects its ecosystem.
	for _, item := range []struct{ path, ecosystem string }{{npmDir, "npm"}, {pypiDir, "pypi"}} {
		if err := tt.Focus("本地路径"); err != nil {
			t.Fatal(err)
		}
		tt.Type(item.path)
		if err := tt.Click("添加项目"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
	}
	// Scan both: each button is labeled with its project name.
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	waitProjectSummary(t, tt, app.st, "demo-npm", 3, 2)
	if err := tt.Click("扫描 demo-pypi"); err != nil {
		t.Fatal(err)
	}
	waitProjectSummary(t, tt, app.st, "demo-pypi", 1, 1)

	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("PYSEC-test-flask") || !tt.HasText("GHSA-test-lodash") {
		t.Fatalf("report: %q", tt.Texts())
	}

	// Severity filter: high only.
	if err := tt.Click("全部级别"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("高危 (high)"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("PYSEC-test-flask") || tt.HasText("GHSA-test-vue") || !tt.HasText("GHSA-test-lodash") {
		t.Fatalf("severity filter: %q", tt.Texts())
	}

	// Reset, then filter by project.
	if err := tt.Click("重置筛选"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("全部项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("demo-pypi"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("PYSEC-test-flask") || tt.HasText("GHSA-test-lodash") {
		t.Fatalf("project filter: %q", tt.Texts())
	}
	if !tt.HasText("demo-pypi · flask 3.0.3") {
		t.Fatalf("affected row: %q", tt.Texts())
	}

	// Unified search matches component names and summaries with one input.
	if err := tt.Click("重置筛选"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Focus("搜索"); err != nil {
		t.Fatal(err)
	}
	tt.Type("flask")
	waitFor(t, tt, "unified component search", func() bool {
		return tt.HasText("PYSEC-test-flask") && !tt.HasText("GHSA-test-lodash") && !tt.HasText("GHSA-test-vue")
	})
	if err := tt.Click("重置筛选"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Focus("搜索"); err != nil {
		t.Fatal(err)
	}
	tt.Type("prototype")
	waitFor(t, tt, "unified summary search", func() bool {
		return tt.HasText("GHSA-test-lodash") && !tt.HasText("GHSA-test-vue") && !tt.HasText("PYSEC-test-flask")
	})
	if untracked := tt.Untracked(); len(untracked) > 0 {
		t.Fatalf("untracked reads: %v", untracked)
	}
}

func TestNativeScanLoadingState(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	started := make(chan struct{})
	release := make(chan struct{})
	app.scanFn = func(id int64) (service.ScanResult, error) {
		close(started)
		<-release
		return service.ScanProject(app.st, id)
	}
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not start")
	}
	tt.Frame()
	if !tt.HasText("扫描中…") {
		t.Fatalf("loading label missing: %q", tt.Texts())
	}
	close(release)
	waitFor(t, tt, "scan completion", func() bool {
		return tt.HasText("扫描完成")
	})
	if tt.HasText("扫描中…") {
		t.Fatalf("loading label still shown: %q", tt.Texts())
	}
}

func TestNativeReportListVirtualizes(t *testing.T) {
	const total = 1500
	app := setupNative(t)
	dataDir := os.Getenv("OSV_DATA_DIR")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare("INSERT INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		payload, _ := json.Marshal(map[string]any{
			"s": fmt.Sprintf("bulk advisory %04d", i), "sev": "high", "u": fmt.Sprintf("https://example.com/%04d", i),
			"r": []any{[]any{"SEMVER", []string{"i:0", "f:2.0.0"}}},
		})
		if _, err := stmt.Exec("many", fmt.Sprintf("GHSA-many-%04d", i), string(payload)); err != nil {
			t.Fatal(err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	db.Close()

	dir := filepath.Join(t.TempDir(), "many-npm")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]any{
			"":                  map[string]any{"name": "many-npm", "version": "1.0.0"},
			"node_modules/many": map[string]any{"version": "1.0.0"},
		},
	}
	raw, _ := json.Marshal(lock)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(dir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描 many-npm"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "bulk scan", func() bool {
		return tt.HasText("扫描完成")
	})
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("GHSA-many-0000") {
		t.Fatalf("first row missing: %q", tt.Texts()[:20])
	}
	if tt.HasText(fmt.Sprintf("GHSA-many-%04d", total-1)) {
		t.Fatalf("last row built while offscreen; list is not virtualized")
	}
	if !tt.HasText("1500") {
		t.Fatalf("summary count missing: %q", tt.Texts())
	}
}

func TestNativeProjectsListVirtualizes(t *testing.T) {
	app := setupNative(t)
	const total = 400
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("proj-%04d", i)
		if _, err := app.st.CreateProject(name, `C:\virtual\`+name, []string{"npm"}); err != nil {
			t.Fatal(err)
		}
	}
	app.reloadProjects()
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if !tt.HasText("proj-0000") {
		t.Fatalf("first project missing: %q", tt.Texts()[:20])
	}
	if tt.HasText(fmt.Sprintf("proj-%04d", total-1)) {
		t.Fatalf("last project built while offscreen; list is not virtualized")
	}
}

func TestNativeScanCancelledOnTabSwitch(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	app.scanFn = func(id int64) (service.ScanResult, error) {
		close(started)
		<-release
		defer close(finished)
		return service.ScanResult{Status: "success", ComponentCount: 9, VulnCount: 9}, nil
	}
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not start")
	}
	tt.Frame()
	if !tt.HasText("扫描中…") {
		t.Fatalf("loading label missing: %q", tt.Texts())
	}
	// Switching tabs disposes the projects page and cancels its pending callback.
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	close(release)
	<-finished
	time.Sleep(20 * time.Millisecond)
	tt.Frame()
	if err := tt.Click("项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("扫描中…") || tt.HasText("扫描完成") {
		t.Fatalf("cancelled scan changed state: %q", tt.Texts())
	}
	if !tt.HasText("尚未扫描") {
		t.Fatalf("project should stay unscanned: %q", tt.Texts())
	}
}

func TestNativeScanAfterCloseDoesNotPanicOrMutate(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	app.scanFn = func(id int64) (service.ScanResult, error) {
		close(started)
		<-release
		defer close(finished)
		return service.ScanResult{Status: "success", ComponentCount: 9, VulnCount: 9}, nil
	}
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not start")
	}
	tt.Close()
	close(release)
	<-finished
	time.Sleep(20 * time.Millisecond)
	if !app.closed {
		t.Fatal("window close did not mark the app closed")
	}
	if len(app.scanning.Peek()) != 0 || len(app.scanMessages.Peek()) != 0 {
		t.Fatalf("state changed after close: scanning=%v messages=%v", app.scanning.Peek(), app.scanMessages.Peek())
	}
}

func TestNativeMaliciousPackageReport(t *testing.T) {
	app := setupNative(t)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(os.Getenv("OSV_DATA_DIR"), "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)",
		"evil-pkg", "MAL-test-evil-pkg", `{"s":"Malicious code in evil-pkg (npm)","sev":"unknown","u":"https://example.test/mal/evil-pkg","v":["1.0.0"]}`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	dir := filepath.Join(t.TempDir(), "evil-demo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{
		"name": "evil-demo", "version": "1.0.0", "lockfileVersion": 3,
		"packages": map[string]any{
			"":                      map[string]any{"name": "evil-demo", "version": "1.0.0"},
			"node_modules/evil-pkg": map[string]any{"version": "1.0.0"},
		},
	}
	raw, _ := json.Marshal(lock)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := service.CreateProject(app.st, service.CreateInput{Name: "evil-demo", Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ScanProject(app.st, p.ID); err != nil {
		t.Fatal(err)
	}
	app.reloadReport(app.currentFilters())

	tt := ui.NewTester(app.View, 1280, 820)
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "malicious package report", func() bool {
		return tt.HasText("MAL-test-evil-pkg") &&
			tt.HasText("恶意") &&
			tt.HasText("恶意 1") &&
			tt.HasText("无修复版本（建议移除）")
	})
	if err := tt.Click("详情"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "malicious package detail", func() bool {
		return tt.HasText("恶意包详情（全部项目最近一次成功扫描）")
	})
}

func TestNativeFailedScanKeepsCurrentResult(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "first scan", func() bool {
		return tt.HasText("扫描完成")
	})
	if tt.HasText("查看快照") || tt.HasText("快照历史") {
		t.Fatalf("snapshot history entry shown: %q", tt.Texts())
	}

	// Break the lockfile: the next scan fails but the current result stays.
	if err := os.WriteFile(filepath.Join(npmDir, "package-lock.json"), []byte(`{not json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("扫描 demo-npm"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "failed scan", func() bool {
		return tt.HasText("失败原因：")
	})
	if !tt.HasText("失败") || !tt.HasText("最近成功") || !tt.HasText("3") {
		t.Fatalf("failed attempt not shown: %q", tt.Texts())
	}
	if tt.HasText("暂无成功结果") {
		t.Fatalf("last successful result was lost: %q", tt.Texts())
	}
	projects, err := app.st.ListProjects()
	if err != nil || len(projects) != 1 {
		t.Fatalf("projects: %+v %v", projects, err)
	}
	if projects[0].LastStatus != store.StatusFailed || projects[0].ComponentCount != 3 || projects[0].VulnCount != 2 {
		t.Fatalf("current result lost after failure: %+v", projects[0])
	}

	// The report still shows the current valid hits.
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("GHSA-test-lodash") || !tt.HasText("GHSA-test-vue") {
		t.Fatalf("report after failed rescan: %q", tt.Texts())
	}
	if untracked := tt.Untracked(); len(untracked) > 0 {
		t.Fatalf("untracked reads: %v", untracked)
	}
}

func TestNativeAddFormToggle(t *testing.T) {
	app := setupNative(t)
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if tt.HasText("选择文件夹…") {
		t.Fatalf("add form should start collapsed: %q", tt.Texts())
	}
	if err := tt.Click("添加项目表单"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("选择文件夹…") || !tt.HasText("收起") {
		t.Fatalf("add form did not expand: %q", tt.Texts())
	}
	if err := tt.Click("添加项目表单"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("选择文件夹…") {
		t.Fatalf("add form did not collapse: %q", tt.Texts())
	}
}

func TestShortenMiddle(t *testing.T) {
	short := `E:\a\b`
	if got := shortenMiddle(short, 96); got != short {
		t.Fatalf("short path changed: %q", got)
	}
	long := `E:\Hanako\Workspace\Projects\sbom-impact\.hana\worktrees\rewrite-sbom-impact-in\internal\nativeui`
	got := shortenMiddle(long, 40)
	if utf8.RuneCountInString(got) != 40 {
		t.Fatalf("length %d: %q", utf8.RuneCountInString(got), got)
	}
	if !strings.HasPrefix(got, `E:\Hanako`) || !strings.HasSuffix(got, `nativeui`) || !strings.Contains(got, "…") {
		t.Fatalf("middle ellipsis: %q", got)
	}
	if got := shortenMiddle(long, 4); got != long {
		t.Fatalf("tiny max changed path: %q", got)
	}
}
