package service

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"sbom-impact/internal/store"
)

func openCreateTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "create.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestCreateProjectRejectsPathsWithoutCandidates(t *testing.T) {
	st := openCreateTestStore(t)
	if _, err := CreateProject(st, CreateInput{Path: t.TempDir()}); err == nil ||
		!strings.Contains(err.Error(), "未找到支持的依赖声明文件") {
		t.Fatalf("empty dir error = %v", err)
	}
	unsupportedOnly := t.TempDir()
	if err := os.WriteFile(filepath.Join(unsupportedOnly, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateProject(st, CreateInput{Path: unsupportedOnly}); err == nil {
		t.Fatal("package.json alone must not be accepted")
	}
	if _, err := CreateProject(st, CreateInput{Path: "   "}); !errors.Is(err, ErrPathMissing) {
		t.Fatalf("blank path error = %v", err)
	}
	projects, err := st.ListProjects()
	if err != nil || len(projects) != 0 {
		t.Fatalf("rejected creates persisted projects: %+v, %v", projects, err)
	}
}

func TestCreateProjectAutoDiscoversAllCandidatesAndRejectsDuplicatePath(t *testing.T) {
	st := openCreateTestStore(t)
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"lockfileVersion":3}`)
	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")
	writeLockfile(t, dir, "package.json", `{"name":"ignored"}`)

	project, err := CreateProject(st, CreateInput{Name: " custom ", Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.Abs(dir)
	if project.Path != resolved || project.Name != "custom" {
		t.Fatalf("created = %+v, want resolved=%q", project, resolved)
	}
	states, err := st.ListProjectEcosystems(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(states))
	for _, state := range states {
		ids = append(ids, state.Ecosystem)
	}
	if !reflect.DeepEqual(ids, []string{"npm", "pypi"}) {
		t.Fatalf("auto-discovered ecosystems = %v, want [npm pypi]", ids)
	}

	// Duplicate path is rejected regardless of ecosystem; nothing extra is added.
	if _, err := CreateProject(st, CreateInput{Path: dir + string(filepath.Separator)}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate path error = %v, want ErrDuplicatePath", err)
	}
	if _, err := CreateProject(st, CreateInput{Path: dir}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("second duplicate error = %v, want ErrDuplicatePath", err)
	}
	projects, err := st.ListProjects()
	if err != nil || len(projects) != 1 || !reflect.DeepEqual(projects[0].Ecosystems, []string{"npm", "pypi"}) {
		t.Fatalf("projects = %+v, err=%v", projects, err)
	}

	// Default name is the directory name.
	goDir := t.TempDir()
	writeLockfile(t, goDir, "go.mod", "module example.com/demo\n\ngo 1.22\n")
	defaultNamed, err := CreateProject(st, CreateInput{Path: goDir})
	if err != nil || defaultNamed.Name != filepath.Base(goDir) {
		t.Fatalf("default-named project = %+v, err=%v", defaultNamed, err)
	}
}
