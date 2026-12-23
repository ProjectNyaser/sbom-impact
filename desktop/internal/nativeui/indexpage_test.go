package nativeui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/egoist/mygo/ui"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/osv"
	"sbom-impact/desktop/internal/paths"
)

func writeRawCRANSnapshot(t *testing.T) {
	t.Helper()
	dir := filepath.Join(paths.SnapshotRoot(), "CRAN")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	record := map[string]any{
		"id":      "GHSA-cran-test",
		"summary": "CRAN test issue",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "CRAN", "name": "demo"},
				"ranges": []any{
					map[string]any{"type": "ECOSYSTEM", "events": []any{
						map[string]any{"introduced": "0"},
						map[string]any{"fixed": "2.0-1"},
					}},
				},
			},
		},
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "GHSA-cran-test.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNativeProjectEmptyDataHintJumpsToLibrary(t *testing.T) {
	app := setupNative(t)
	_ = os.RemoveAll(paths.IndexRoot())
	app.reloadIndex()
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if !tt.HasText("本地 OSV 漏洞库尚未准备") || !tt.HasText("前往漏洞库") {
		t.Fatalf("empty data hint missing: %q", tt.Texts())
	}
	if err := tt.Click("前往漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("一键更新") || !tt.HasText("缺快照") {
		t.Fatalf("jump to library page failed: %q", tt.Texts())
	}
}

func TestNativeIndexPageStatesAndRefresh(t *testing.T) {
	app := setupNative(t)
	writeRawCRANSnapshot(t)
	app.reloadIndex()

	rows := app.indexRows.Get()
	if len(rows) != len(ecosystem.All()) || len(rows) != 16 {
		t.Fatalf("index rows = %d", len(rows))
	}
	byID := map[string]IndexRow{}
	for _, row := range rows {
		byID[row.ID] = row
	}
	if byID["cran"].Status != "缺索引" || byID["npm"].Status != "就绪" || byID["pypi"].Status != "就绪" || byID["go"].Status != "缺快照" {
		t.Fatalf("initial statuses: cran=%+v npm=%+v pypi=%+v go=%+v", byID["cran"], byID["npm"], byID["pypi"], byID["go"])
	}

	tt := ui.NewTester(app.View, 1280, 820)
	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	for _, want := range []string{"漏洞库", "一键更新", "下载快照 cran", "构建索引 cran", "缺索引", "就绪", "未下载"} {
		if !tt.HasText(want) {
			t.Fatalf("index page missing %q; texts: %q", want, tt.Texts())
		}
	}

	var mu sync.Mutex
	var calls []string
	app.buildFn = func(id string, force bool) error {
		mu.Lock()
		calls = append(calls, id)
		mu.Unlock()
		_, err := osv.BuildIndex(id, paths.SnapshotRoot(), osv.IndexPath(id), force)
		return err
	}
	if err := tt.Click("构建索引 cran"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "cran index ready", func() bool {
		for _, row := range app.indexRows.Get() {
			if row.ID == "cran" {
				return row.Status == "就绪" && row.IndexRecords == 1 && row.IndexReadable
			}
		}
		return false
	})
	if !tt.HasText("1 条") {
		t.Fatalf("refreshed index row not shown; texts: %q", tt.Texts())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0] != "cran" {
		t.Fatalf("build calls = %v", calls)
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

	app.fetchFn = func(id string, report func(string)) error {
		report("正在下载 " + id + " …")
		return os.ErrPermission
	}
	if err := tt.Click("下载快照 cran"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "error shown", func() bool {
		return tt.HasText("permission denied")
	})
	if app.indexBusy.Peek() {
		t.Fatal("busy should clear after error")
	}
}
