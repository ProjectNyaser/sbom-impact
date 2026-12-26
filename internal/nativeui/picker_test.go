package nativeui

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/ecosystem"
)

func writeMultiCandidateProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"package-lock.json": `{"lockfileVersion":3}`,
		"requirements.txt":  "flask==3.0.3\n",
		"package.json":      `{"name":"unsupported-alone"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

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
			// Single candidate is read-only text rather than a select trigger.
			if err := tt.Click(tc.id); err == nil {
				t.Fatalf("single candidate %q should not render a select trigger", tc.id)
			}
		})
	}
}

func TestNativeSingleCandidateReadOnlyDisplay(t *testing.T) {
	app := setupNative(t)
	dir := writeNativeNpmProject(t)
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	app.formPath.Set(dir)
	tt.Frame()
	if !tt.HasText("npm（npm）") {
		t.Fatalf("read-only ecosystem name/id missing: %q", tt.Texts())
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

func TestNativeMultiCandidateChoiceSticksAndPathChangeResets(t *testing.T) {
	app := setupNative(t)
	multiDir := writeMultiCandidateProject(t)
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
	if app.formEcosystem.Get() != "" || len(app.formCandidates.Peek()) != 0 {
		t.Fatalf("initial form not empty: eco=%q candidates=%v", app.formEcosystem.Peek(), app.formCandidates.Peek())
	}
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(multiDir)
	tt.Frame()
	if app.formEcosystem.Get() != "npm" || !strings.HasPrefix(app.formDetectHint.Get(), "检测到多个生态，请选择") {
		t.Fatalf("multi detection failed: eco=%q hint=%q", app.formEcosystem.Get(), app.formDetectHint.Get())
	}
	if !tt.HasText("检测到多个生态，请选择：npm（package-lock.json）、pypi（requirements.txt）。同一路径可按不同生态分别添加") {
		t.Fatalf("multi hint missing candidates: %q", tt.Texts())
	}

	// Only candidate options are selectable: npm and pypi (pip), not maven.
	if err := tt.Click("npm"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("maven"); err == nil {
		t.Fatal("non-candidate maven appeared in dropdown")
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
		t.Fatalf("candidate choice overwritten on page revisit: %q", app.formEcosystem.Get())
	}

	// Editing the path detects again and resets to the first candidate.
	app.formPath.Set(mavenDir)
	tt.Frame()
	if app.formEcosystem.Get() != "maven" || !tt.HasText("已识别：maven（pom.xml）") {
		t.Fatalf("changed path not re-detected: ecosystem=%q texts=%q", app.formEcosystem.Get(), tt.Texts())
	}

	// Clearing the path clears candidates, selection and hint.
	app.formPath.Set("")
	tt.Frame()
	if app.formEcosystem.Get() != "" || len(app.formCandidates.Peek()) != 0 || app.formDetectHint.Get() != "" {
		t.Fatalf("clear path did not reset form: eco=%q candidates=%v hint=%q",
			app.formEcosystem.Get(), app.formCandidates.Peek(), app.formDetectHint.Get())
	}
}

func TestNativeMixedPathAddsTwoEcosystems(t *testing.T) {
	app := setupNative(t)
	dir := writeMultiCandidateProject(t)
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	app.formPath.Set(dir)
	tt.Frame()
	// First candidate npm is selected by default.
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	projects, err := app.st.ListProjects()
	if err != nil || len(projects) != 1 || projects[0].Ecosystem != "npm" {
		t.Fatalf("after first add = %+v, err=%v", projects, err)
	}

	// Re-enter the same path, switch among candidates to pip and add again.
	app.formPath.Set(dir)
	tt.Frame()
	if err := tt.Click("npm"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("pip"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	projects, err = app.st.ListProjects()
	if err != nil || len(projects) != 2 || projects[0].Ecosystem != "npm" ||
		projects[1].Ecosystem != "pypi" || projects[0].Path != projects[1].Path {
		t.Fatalf("mixed path projects = %+v, err=%v", projects, err)
	}
}

func TestNativeDetectUnknownPathCannotAdd(t *testing.T) {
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
	wantHint := "未找到支持的依赖声明文件，无法扫描"
	if app.formEcosystem.Get() != "" || len(app.formCandidates.Peek()) != 0 {
		t.Fatalf("failed detection kept candidates/ecosystem: %q %v", app.formEcosystem.Get(), app.formCandidates.Peek())
	}
	if app.formDetectHint.Get() != wantHint || !tt.HasText(wantHint) {
		t.Fatalf("unknown path hint missing: %q", app.formDetectHint.Get())
	}

	// UI button is disabled and the method guard rejects direct invocation too.
	_ = tt.Click("添加项目")
	tt.Frame()
	projects, err := app.st.ListProjects()
	if err != nil || len(projects) != 0 {
		t.Fatalf("disabled button added projects: %+v %v", projects, err)
	}
	app.addProject()
	if app.formError.Get() != wantHint {
		t.Fatalf("addProject guard error = %q, want %q", app.formError.Get(), wantHint)
	}
	app.formPath.Set(unknown + string(filepath.Separator) + "missing")
	tt.Frame()
	// Also reject stale candidate state with an unselected ecosystem.
	app.formCandidates.Set([]ecosystem.Detection{{ID: "npm", Evidence: "package-lock.json"}})
	app.formEcosystem.Set("")
	app.addProject()
	if app.formError.Get() != wantHint {
		t.Fatalf("empty ecosystem guard error = %q", app.formError.Get())
	}
}

func TestCandidateOptionsOnlyCandidates(t *testing.T) {
	got := candidateOptions([]ecosystem.Detection{{ID: "go", Evidence: "go.mod"}, {ID: "npm", Evidence: "package-lock.json"}})
	if !reflect.DeepEqual(got, []string{"go", "npm"}) {
		t.Fatalf("candidateOptions = %v", got)
	}
}
