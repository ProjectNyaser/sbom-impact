package nativeui

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/service"
)

func writeMultiCandidateProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"package-lock.json": `{"name":"mixed","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`,
		"requirements.txt":  "flask==3.0.3\n",
		"package.json":      `{"name":"unsupported-alone"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNativePickFolderDetectsAndPreviewsWithoutSelect(t *testing.T) {
	cases := []struct {
		name string
		dir  func(*testing.T) string
		want string
	}{
		{"npm", writeNativeNpmProject, "将接入：npm（package-lock.json）"},
		{"pypi", func(t *testing.T) string { return writeNativePypiProject(t, "flask==3.0.3\n") }, "将接入：pypi（requirements.txt）"},
		{"mixed", writeMultiCandidateProject, "将接入：npm（package-lock.json）、pypi（requirements.txt）"},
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
			waitFor(t, tt, "picked folder detection", func() bool {
				return !app.pickBusy.Peek() && app.formPath.Get() == dir && app.formDetectHint.Peek() == tc.want
			})
			if !tt.HasText(tc.want) {
				t.Fatalf("hint missing from UI: %q", tt.Texts())
			}
			// Read-only preview: clicking a candidate id does not open a select menu.
			_ = tt.Click("pip")
			tt.Frame()
			if tt.HasText("PyPI") {
				t.Fatalf("unexpected ecosystem dropdown option: %q", tt.Texts())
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
	if len(app.formCandidates.Peek()) != 1 || app.formCandidates.Peek()[0].ID != "npm" {
		t.Fatalf("initial detection failed: %v", app.formCandidates.Peek())
	}
	hint := app.formDetectHint.Get()
	if err := tt.Click("选择文件夹…"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "cancel clears busy", func() bool { return !app.pickBusy.Peek() })
	if app.formPath.Get() != dir || app.formDetectHint.Get() != hint || app.formError.Get() != "" {
		t.Fatalf("cancel changed form: path=%q hint=%q error=%q", app.formPath.Get(), app.formDetectHint.Get(), app.formError.Get())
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
	if !tt.HasText(app.formError.Get()) || app.formPath.Get() != "" {
		t.Fatalf("picker error state wrong: path=%q texts=%q", app.formPath.Get(), tt.Texts())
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
	if !app.pickBusy.Peek() || !tt.HasText("选择中…") {
		t.Fatalf("busy state missing: %q", tt.Texts())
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

func TestNativeMultiCandidatePathResetsOnEditAndClear(t *testing.T) {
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
	if err := tt.Focus("本地路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type(multiDir)
	tt.Frame()
	wantMulti := "将接入：npm（package-lock.json）、pypi（requirements.txt）"
	if app.formDetectHint.Get() != wantMulti || !tt.HasText(wantMulti) {
		t.Fatalf("multi hint = %q, texts=%q", app.formDetectHint.Get(), tt.Texts())
	}

	app.formPath.Set(mavenDir)
	tt.Frame()
	if app.formDetectHint.Get() != "将接入：maven（pom.xml）" || !tt.HasText("将接入：maven（pom.xml）") {
		t.Fatalf("changed path hint = %q", app.formDetectHint.Get())
	}

	app.formPath.Set("")
	tt.Frame()
	if len(app.formCandidates.Peek()) != 0 || app.formDetectHint.Get() != "" {
		t.Fatalf("clear path did not reset form: %v %q", app.formCandidates.Peek(), app.formDetectHint.Get())
	}
}

func TestNativeMixedPathAddsOneProjectWithAllEcosystems(t *testing.T) {
	app := setupNative(t)
	dir := writeMultiCandidateProject(t)
	tt := ui.NewTester(app.View, 1280, 820)
	openAddForm(t, tt)
	app.formPath.Set(dir)
	tt.Frame()

	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	projects, err := app.st.ListProjects()
	if err != nil || len(projects) != 1 || len(projects[0].Ecosystems) != 2 ||
		projects[0].Ecosystems[0] != "npm" || projects[0].Ecosystems[1] != "pypi" {
		t.Fatalf("after add projects = %+v, err=%v", projects, err)
	}

	// Re-entering the same path shows duplicate error and never splits cards.
	app.formPath.Set(dir)
	tt.Frame()
	if err := tt.Click("添加项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.formError.Get() != "该项目路径已存在" {
		t.Fatalf("duplicate path form error = %q", app.formError.Get())
	}
	projects, _ = app.st.ListProjects()
	if len(projects) != 1 {
		t.Fatalf("duplicate path created extra project rows: %+v", projects)
	}
}

func TestNativeMixedProjectCardShowsBadgesAndAggregateScan(t *testing.T) {
	app := setupNative(t)
	dir := writeMultiCandidateProject(t)
	project, err := service.CreateProject(app.st, service.CreateInput{Name: "mixed-card", Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	app.reloadProjects()
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if !tt.HasText("mixed-card") || !tt.HasText("npm") || !tt.HasText("pypi") {
		t.Fatalf("card missing ecosystem badges: %q", tt.Texts())
	}

	// Scan the whole project: npm (1 component, 1 hit) and pypi (1 component, 1 hit).
	if err := tt.Click("扫描 mixed-card"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "mixed project scan", func() bool {
		return tt.HasText("扫描完成：2 个组件，2 个漏洞命中")
	})
	states, err := app.st.ListProjectEcosystems(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range states {
		if state.LastStatus != "success" {
			t.Fatalf("ecosystem %s not scanned by card scan: %+v", state.Ecosystem, state)
		}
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
	if len(app.formCandidates.Peek()) != 0 || app.formDetectHint.Get() != wantHint || !tt.HasText(wantHint) {
		t.Fatalf("unknown path hint/candidates wrong: %q %q %v", app.formDetectHint.Get(), wantHint, tt.Texts())
	}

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

	app.formPath.Set("")
	tt.Frame()
	app.addProject()
	if app.formError.Get() != "请填写本地项目路径" {
		t.Fatalf("empty path guard error = %q", app.formError.Get())
	}
}
