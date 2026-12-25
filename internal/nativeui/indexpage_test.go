package nativeui

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/paths"
)

func TestNativeProjectEmptyDataHintJumpsToLibrary(t *testing.T) {
	app := setupNative(t)
	_ = os.RemoveAll(paths.DataRoot())
	app.reloadIndex()

	release := make(chan struct{})
	var mu sync.Mutex
	var calls []string
	app.updateFn = func(id string, report func(string)) error {
		mu.Lock()
		calls = append(calls, "update:"+id)
		first := len(calls) == 1
		mu.Unlock()
		if first {
			report("正在下载 " + id + " … 10.0/320.0 MB")
			<-release
		}
		if id == "cran" {
			if err := os.MkdirAll(paths.DataRoot(), 0o755); err != nil {
				return err
			}
			writeNativeIndex(t, filepath.Join(paths.DataRoot(), "cran.sqlite"), "cran", map[string]map[string]any{
				"lodash": {"s": "CRAN test", "sev": "high", "u": "https://example.com/cran", "r": []any{[]any{"ECOSYSTEM", []string{"i:0", "f:2.0-1"}}}},
			})
		}
		return nil
	}
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if !tt.HasText("本地 OSV 漏洞库尚未准备") || !tt.HasText("添加项目后会自动下载该项目生态的漏洞库") || !tt.HasText("下载全部 16 个生态（约 320 MB）") {
		t.Fatalf("empty data hint missing: %q", tt.Texts())
	}
	if err := tt.Click("下载全部漏洞数据"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.tab.Peek() != 2 {
		t.Fatalf("tab = %d, want library page", app.tab.Peek())
	}
	if !tt.HasText("一键更新") || !tt.HasText("未准备") {
		t.Fatalf("jump to library page failed: %q", tt.Texts())
	}
	waitFor(t, tt, "progress text", func() bool {
		return tt.HasText("10.0/320.0 MB")
	})
	if !tt.HasText("任务进行中，按钮已禁用；完成后会自动刷新状态。") {
		t.Fatalf("busy hint missing: %q", tt.Texts())
	}
	// A second click while busy is ignored by startIndexOp even if the tester
	// can reach the disabled button.
	_ = tt.Click("一键更新")
	close(release)
	waitFor(t, tt, "update finished", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(calls) == len(ecosystem.All()) && !app.indexBusy.Peek()
	})
	mu.Lock()
	got := append([]string(nil), calls...)
	mu.Unlock()
	if len(got) != len(ecosystem.All()) {
		t.Fatalf("update calls = %v", got)
	}
	seen := map[string]int{}
	for _, c := range got {
		seen[c]++
	}
	if seen["update:cran"] != 1 {
		t.Fatalf("update calls = %v", got)
	}
	for _, eco := range ecosystem.All() {
		if seen["update:"+eco.ID()] != 1 {
			t.Fatalf("ecosystem %s updated %d times: %v", eco.ID(), seen["update:"+eco.ID()], got)
		}
	}
	if app.indexReadyCount.Peek() == 0 {
		t.Fatalf("ready count not refreshed after bootstrap update")
	}
	if err := tt.Click("项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("本地 OSV 漏洞库尚未准备") {
		t.Fatalf("empty data hint still shown after update: %q", tt.Texts())
	}
}

func TestNativeIndexPageStatesAndRefresh(t *testing.T) {
	app := setupNative(t)
	app.reloadIndex()

	rows := app.indexRows.Get()
	if len(rows) != len(ecosystem.All()) || len(rows) != 16 {
		t.Fatalf("index rows = %d", len(rows))
	}
	byID := map[string]IndexRow{}
	for _, row := range rows {
		byID[row.ID] = row
	}
	if byID["npm"].Status != "就绪" || byID["pypi"].Status != "就绪" || byID["go"].Status != "未准备" || byID["cran"].Status != "未准备" {
		t.Fatalf("initial statuses: npm=%+v pypi=%+v go=%+v cran=%+v", byID["npm"], byID["pypi"], byID["go"], byID["cran"])
	}
	if byID["npm"].Records != 2 || byID["npm"].Entries != 2 || !byID["npm"].Ready {
		t.Fatalf("npm row: %+v", byID["npm"])
	}

	tt := ui.NewTester(app.View, 1280, 820)
	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	for _, want := range []string{"漏洞库", "一键更新", "OSV 名称", "记录数", "文件大小", "更新 cran", "未准备", "就绪"} {
		if !tt.HasText(want) {
			t.Fatalf("index page missing %q; texts: %q", want, tt.Texts())
		}
	}
	if tt.HasText("下载快照") || tt.HasText("构建索引") || tt.HasText("缺快照") || tt.HasText("缺索引") {
		t.Fatalf("old two-layer wording should be gone: %q", tt.Texts())
	}

	var mu sync.Mutex
	var calls []string
	app.updateFn = func(id string, report func(string)) error {
		mu.Lock()
		calls = append(calls, id)
		mu.Unlock()
		if id == "cran" {
			report("正在下载 cran …")
			writeNativeIndex(t, filepath.Join(paths.DataRoot(), "cran.sqlite"), "cran", map[string]map[string]any{
				"demo": {"s": "CRAN test", "sev": "high", "u": "https://example.com/cran", "r": []any{[]any{"ECOSYSTEM", []string{"i:0", "f:2.0-1"}}}},
			})
		}
		return nil
	}
	if err := tt.Click("更新 cran"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "cran data ready", func() bool {
		for _, row := range app.indexRows.Get() {
			if row.ID == "cran" {
				return row.Status == "就绪" && row.Records == 1 && row.Ready && row.Entries == 1
			}
		}
		return false
	})
	if !tt.HasText("1.0 MB") && !tt.HasText("0.0 MB") && !tt.HasText("1") {
		// size is small; at least the refreshed row should be present
		t.Fatalf("refreshed index row not shown; texts: %q", tt.Texts())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0] != "cran" {
		t.Fatalf("update calls = %v", calls)
	}
}

func TestNativeIndexUpdateFailureAcrossTabsRefreshesState(t *testing.T) {
	app := setupNative(t)
	tt := ui.NewTester(app.View, 1280, 820)
	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	app.updateFn = func(id string, report func(string)) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			// Data changes even though the job reports an error: failure must
			// still reload index rows and clear the busy flag.
			if err := os.MkdirAll(paths.DataRoot(), 0o755); err != nil {
				return err
			}
			writeNativeIndex(t, filepath.Join(paths.DataRoot(), id+".sqlite"), id, map[string]map[string]any{
				"demo": {"s": "test", "sev": "high", "r": []any{[]any{"ECOSYSTEM", []string{"i:0", "f:2.0-1"}}}},
			})
			return os.ErrPermission
		}
		return nil
	}
	if err := tt.Click("更新 cran"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("index update did not start")
	}
	if err := tt.Click("影响面报告"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	close(release)
	waitFor(t, tt, "failed index update across tabs", func() bool {
		return !app.indexBusy.Peek() && app.indexError.Peek() != ""
	})
	if !strings.Contains(app.indexError.Peek(), "permission denied") {
		t.Fatalf("index error = %q", app.indexError.Peek())
	}
	foundReady := false
	for _, row := range app.indexRows.Peek() {
		if row.ID == "cran" {
			foundReady = row.Ready && row.Records == 1
		}
	}
	if !foundReady {
		t.Fatalf("index rows not reloaded after failure: %+v", app.indexRows.Peek())
	}

	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("permission denied") {
		t.Fatalf("error missing on return to library tab: %q", tt.Texts())
	}
	// Buttons are usable again after the failed update.
	if err := tt.Click("更新 cran"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "retry index update", func() bool { return calls.Load() == 2 && !app.indexBusy.Peek() })
	if app.indexError.Peek() != "" {
		t.Fatalf("index error not cleared after successful retry: %q", app.indexError.Peek())
	}
}

func TestNativeIndexUpdateProgressAndError(t *testing.T) {
	app := setupNative(t)
	tt := ui.NewTester(app.View, 1280, 820)
	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	release := make(chan struct{})
	var mu sync.Mutex
	var calls []string
	app.updateFn = func(id string, report func(string)) error {
		mu.Lock()
		calls = append(calls, "update:"+id)
		first := len(calls) == 1
		mu.Unlock()
		if first {
			report("正在下载 " + id + " … 120.0/226.0 MB")
			<-release
		}
		return nil
	}
	if err := tt.Click("一键更新"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "progress text", func() bool {
		return tt.HasText("120.0/226.0 MB")
	})
	// A second click while busy is ignored by startIndexOp even if the tester
	// can reach the disabled button.
	_ = tt.Click("一键更新")
	close(release)
	waitFor(t, tt, "update finished", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(calls) == len(ecosystem.All())
	})
	mu.Lock()
	first := append([]string(nil), calls...)
	mu.Unlock()
	if len(first) == 0 || first[0] != "update:cran" {
		t.Fatalf("update order: %v", first)
	}
	countCran := 0
	for _, c := range first {
		if c == "update:cran" {
			countCran++
		}
	}
	if countCran != 1 {
		t.Fatalf("disabled button re-entered: %v", first)
	}

	app.updateFn = func(id string, report func(string)) error {
		report("正在更新 " + id + " …")
		return os.ErrPermission
	}
	if err := tt.Click("更新 cran"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "error shown", func() bool {
		return tt.HasText("permission denied")
	})
	if app.indexBusy.Peek() {
		t.Fatal("busy should clear after error")
	}
}
