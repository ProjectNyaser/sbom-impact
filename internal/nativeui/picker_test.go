package nativeui

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

func TestNativePickFolderDetectsEcosystem(t *testing.T) {
	cases := []struct {
		name     string
		id       string
		evidence string
		dir      func(*testing.T) string
	}{
		{"npm", "npm", "package-lock.json", writeNativeNpmProject},
		{"pypi", "pypi", "requirements.txt", func(t *testing.T) string {
			return writeNativePypiProject(t, "flask==3.0.3\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := setupNative(t)
			dir := tc.dir(t)
			app.pickDirFn = func() (string, error) { return dir, nil }
			tt := ui.NewTester(app.View, 1280, 820)
			tt.Frame()
			openAddForm(t, tt)
			if err := tt.Click("选择文件夹…"); err != nil {
				t.Fatal(err)
			}
			wantHint := "已识别：" + tc.id + "（" + tc.evidence + "）"
			waitFor(t, tt, "picked folder detection", func() bool {
				return !app.pickBusy.Peek() &&
					app.formPath.Get() == dir &&
					app.formEcosystem.Get() == tc.id &&
					app.formDetectHint.Get() == wantHint
			})
			if !tt.HasText(wantHint) {
				t.Fatalf("hint missing from UI: %q", tt.Texts())
			}
			if app.formError.Get() != "" {
				t.Fatalf("unexpected form error: %q", app.formError.Get())
			}
		})
	}
}

func TestNativePickFolderCancelKeepsForm(t *testing.T) {
	app := setupNative(t)
	dir := writeNativeNpmProject(t)
	app.formPath.Set(dir)
	app.pickDirFn = func() (string, error) { return "", nil }
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	openAddForm(t, tt)
	if app.formEcosystem.Get() != "npm" {
		t.Fatalf("initial detection failed: %q", app.formEcosystem.Get())
	}
	hint := app.formDetectHint.Get()
	if err := tt.Click("选择文件夹…"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "cancel clears busy", func() bool { return !app.pickBusy.Peek() })
	if app.formPath.Get() != dir || app.formEcosystem.Get() != "npm" ||
		app.formDetectHint.Get() != hint || app.formError.Get() != "" {
		t.Fatalf("cancel changed form: path=%q ecosystem=%q hint=%q error=%q",
			app.formPath.Get(), app.formEcosystem.Get(), app.formDetectHint.Get(), app.formError.Get())
	}
}

func TestNativePickFolderErrorShowsFormError(t *testing.T) {
	app := setupNative(t)
	app.pickDirFn = func() (string, error) { return "", os.ErrPermission }
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	openAddForm(t, tt)
	if err := tt.Click("选择文件夹…"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "picker error", func() bool {
		return !app.pickBusy.Peek() && app.formError.Get() != ""
	})
	if !tt.HasText(app.formError.Get()) {
		t.Fatalf("error not shown: %q", tt.Texts())
	}
	if app.formPath.Get() != "" {
		t.Fatalf("path changed on error: %q", app.formPath.Get())
	}
}

func TestNativePickFolderDisablesButtonWhileOpen(t *testing.T) {
	app := setupNative(t)
	dir := writeNativeNpmProject(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var calls atomic.Int32
	app.pickDirFn = func() (string, error) {
		calls.Add(1)
		once.Do(func() { close(started) })
		<-release
		return dir, nil
	}
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	openAddForm(t, tt)
	if err := tt.Click("选择文件夹…"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("dialog did not start")
	}
	tt.Frame()
	if !app.pickBusy.Peek() {
		t.Fatal("busy should be set while dialog is open")
	}
	if !tt.HasText("选择中…") {
		t.Fatalf("busy button text missing: %q", tt.Texts())
	}
	_ = tt.Click("选择文件夹…")
	close(release)
	waitFor(t, tt, "dialog finished", func() bool {
		return !app.pickBusy.Peek() && app.formPath.Get() == dir
	})
	if got := calls.Load(); got != 1 {
		t.Fatalf("picker opened %d times, want 1", got)
	}
}

func TestNativeTypingDetectsAndManualOverrideSticks(t *testing.T) {
	app := setupNative(t)
	npmDir := writeNativeNpmProject(t)
	mavenDir := filepath.Join(t.TempDir(), "demo-maven")
	if err := os.MkdirAll(mavenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mavenDir, "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(npmDir)
	tt.Frame()
	if app.formEcosystem.Get() != "npm" || !tt.HasText("已识别：npm（package-lock.json）") {
		t.Fatalf("typing detection failed: ecosystem=%q texts=%q", app.formEcosystem.Get(), tt.Texts())
	}

	// Manually override the ecosystem; the path has not changed, so detection
	// must not overwrite this choice when the page is revisited.
	if err := tt.Click("npm"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("pip"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.formEcosystem.Get() != "pypi" {
		t.Fatalf("manual selection failed: %q", app.formEcosystem.Get())
	}
	if err := tt.Click("漏洞库"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.formEcosystem.Get() != "pypi" {
		t.Fatalf("manual override overwritten on page revisit: %q", app.formEcosystem.Get())
	}

	// Editing the path detects again and replaces the manual choice.
	app.formPath.Set(mavenDir)
	tt.Frame()
	if app.formEcosystem.Get() != "maven" || !tt.HasText("已识别：maven（pom.xml）") {
		t.Fatalf("changed path not re-detected: ecosystem=%q texts=%q", app.formEcosystem.Get(), tt.Texts())
	}
}

func TestNativeDetectUnknownPathShowsHint(t *testing.T) {
	app := setupNative(t)
	unknown := t.TempDir()
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	openAddForm(t, tt)
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(unknown)
	tt.Frame()
	if app.formEcosystem.Get() != "npm" {
		t.Fatalf("failed detection should keep current ecosystem, got %q", app.formEcosystem.Get())
	}
	if app.formDetectHint.Get() != "未能识别生态，请手动选择" || !tt.HasText("未能识别生态，请手动选择") {
		t.Fatalf("unknown path hint missing: %q", app.formDetectHint.Get())
	}
}
