package service

import (
	"errors"
	"os"
	"path/filepath"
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

func TestCreateProjectRejectsUnsupportedAndMismatchedEcosystem(t *testing.T) {
	st := openCreateTestStore(t)
	emptyDir := t.TempDir()
	if _, err := CreateProject(st, CreateInput{Path: emptyDir, Ecosystem: "npm"}); err == nil ||
		!strings.Contains(err.Error(), "未找到支持的依赖声明文件") {
		t.Fatalf("unsupported dir error = %v", err)
	}
	unsupportedOnly := t.TempDir()
	if err := os.WriteFile(filepath.Join(unsupportedOnly, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateProject(st, CreateInput{Path: unsupportedOnly, Ecosystem: "npm"}); err == nil {
		t.Fatal("package.json alone must not be accepted")
	}

	pypiDir := t.TempDir()
	writeLockfile(t, pypiDir, "requirements.txt", "flask==3.0.3\n")
	if _, err := CreateProject(st, CreateInput{Path: pypiDir, Ecosystem: "npm"}); err == nil ||
		!strings.Contains(err.Error(), "生态 npm 未找到受支持的依赖声明文件") {
		t.Fatalf("mismatched ecosystem error = %v", err)
	}
	projects, err := st.ListProjects()
	if err != nil || len(projects) != 0 {
		t.Fatalf("rejected creates persisted projects: %+v, %v", projects, err)
	}
}

func TestCreateProjectMixedDirectoryPerEcosystem(t *testing.T) {
	st := openCreateTestStore(t)
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"lockfileVersion":3}`)
	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")

	if _, err := CreateProject(st, CreateInput{Path: dir, Ecosystem: "go"}); err == nil {
		t.Fatal("non-candidate ecosystem must be rejected in multi-candidate dir")
	}
	pypiProject, err := CreateProject(st, CreateInput{Path: dir + string(filepath.Separator), Ecosystem: "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.Abs(dir)
	if pypiProject.Path != resolved || pypiProject.Ecosystem != "pypi" || pypiProject.Name != filepath.Base(dir) {
		t.Fatalf("created = %+v, want resolved=%q default name", pypiProject, resolved)
	}
	npmProject, err := CreateProject(st, CreateInput{Name: " custom ", Path: dir, Ecosystem: "npm"})
	if err != nil || npmProject.Ecosystem != "npm" || npmProject.Name != "custom" || npmProject.Path != pypiProject.Path {
		t.Fatalf("same path npm: %+v, err=%v", npmProject, err)
	}
	if npmProject.ID == pypiProject.ID {
		t.Fatalf("same ecosystem record reused: %+v", npmProject)
	}
	if _, err := CreateProject(st, CreateInput{Path: dir, Ecosystem: "npm"}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate path+ecosystem error = %v, want ErrDuplicatePath", err)
	}
	if _, err := CreateProject(st, CreateInput{Path: dir, Ecosystem: "pypi"}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate pypi error = %v, want ErrDuplicatePath", err)
	}
	byPair, err := st.GetProjectByPathEcosystem(resolved, "npm")
	if err != nil || byPair == nil || byPair.ID != npmProject.ID {
		t.Fatalf("GetProjectByPathEcosystem = %+v, err=%v", byPair, err)
	}
	projects, err := st.ListProjects()
	if err != nil || len(projects) != 2 {
		t.Fatalf("projects = %+v, err=%v", projects, err)
	}
}
