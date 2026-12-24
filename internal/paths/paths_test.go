package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeMarker(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindDevRootRequiresBothMarkers(t *testing.T) {
	root := t.TempDir()
	writeMarker(t, root, "AGENTS.md")
	if got := findDevRoot(root); got != "" {
		t.Fatalf("findDevRoot with only AGENTS.md = %q, want empty", got)
	}
	if got := resolveRoot(root); got != filepath.Clean(root) {
		t.Fatalf("resolveRoot with only AGENTS.md = %q, want %q", got, filepath.Clean(root))
	}
}

func TestFindDevRootBothMarkers(t *testing.T) {
	root := t.TempDir()
	writeMarker(t, root, "AGENTS.md")
	writeMarker(t, root, "go.mod")
	if got := findDevRoot(root); got != filepath.Clean(root) {
		t.Fatalf("findDevRoot = %q, want %q", got, filepath.Clean(root))
	}
}

func TestFindDevRootNearestWins(t *testing.T) {
	outer := t.TempDir()
	writeMarker(t, outer, "AGENTS.md")
	writeMarker(t, outer, "go.mod")
	inner := filepath.Join(outer, "nested", "repo")
	writeMarker(t, inner, "AGENTS.md")
	writeMarker(t, inner, "go.mod")
	leaf := filepath.Join(inner, "cmd", "app")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := findDevRoot(leaf); got != filepath.Clean(inner) {
		t.Fatalf("findDevRoot = %q, want nearest %q", got, filepath.Clean(inner))
	}
}

func TestResolveRootFallsBackToStart(t *testing.T) {
	dir := t.TempDir()
	leaf := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := findDevRoot(leaf); got != "" {
		t.Fatalf("findDevRoot = %q, want empty", got)
	}
	if got := resolveRoot(leaf); got != filepath.Clean(leaf) {
		t.Fatalf("resolveRoot = %q, want %q", got, filepath.Clean(leaf))
	}
}

func TestRootEnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SBOM_IMPACT_ROOT", dir)
	if got := Root(); got != filepath.Clean(dir) {
		t.Fatalf("Root() = %q, want %q", got, filepath.Clean(dir))
	}
	sub := "relative-root"
	t.Setenv("SBOM_IMPACT_ROOT", sub)
	want, err := filepath.Abs(sub)
	if err != nil {
		t.Fatal(err)
	}
	if got := Root(); got != want {
		t.Fatalf("Root() with relative env = %q, want %q", got, want)
	}
}

func TestDataAndDBPathsUnderRoot(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SBOM_IMPACT_ROOT", dir)
	t.Setenv("OSV_DATA_DIR", "")
	t.Setenv("DATABASE_URL", "")
	if got, want := DataRoot(), filepath.Join(dir, "data", "osv"); got != want {
		t.Fatalf("DataRoot() = %q, want %q", got, want)
	}
	if got, want := DBPath(), filepath.Join(dir, "data", "sbom_impact.db"); got != want {
		t.Fatalf("DBPath() = %q, want %q", got, want)
	}
	t.Setenv("OSV_DATA_DIR", "custom/osv")
	if got, want := DataRoot(), filepath.Join(dir, "custom", "osv"); got != want {
		t.Fatalf("DataRoot() with relative env = %q, want %q", got, want)
	}
	t.Setenv("DATABASE_URL", "sqlite:///data/custom.db")
	if got, want := DBPath(), filepath.Join(dir, "data", "custom.db"); got != want {
		t.Fatalf("DBPath() with sqlite url = %q, want %q", got, want)
	}
}

func TestLogDirAndPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SBOM_IMPACT_ROOT", dir)
	if got, want := LogDir(), filepath.Join(dir, "data", "logs"); got != want {
		t.Fatalf("LogDir() = %q, want %q", got, want)
	}
	if got, want := LogPath(), filepath.Join(dir, "data", "logs", "app.log"); got != want {
		t.Fatalf("LogPath() = %q, want %q", got, want)
	}
}

func TestOpenLogCreatesAndWrites(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SBOM_IMPACT_ROOT", dir)
	w, err := OpenLog()
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if _, err := w.Write([]byte("hello\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "data", "logs", "app.log"))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if string(data) != "hello\n" {
		t.Fatalf("log content = %q, want %q", data, "hello\n")
	}
	// Reopening appends rather than truncating.
	w2, err := OpenLog()
	if err != nil {
		t.Fatalf("OpenLog second: %v", err)
	}
	if _, err := w2.Write([]byte("again\n")); err != nil {
		t.Fatalf("write second: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("close second: %v", err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "data", "logs", "app.log"))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if string(data) != "hello\nagain\n" {
		t.Fatalf("log content = %q, want appended", data)
	}
}

func TestOpenLogRotatesLargeFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SBOM_IMPACT_ROOT", dir)
	logPath := filepath.Join(dir, "data", "logs", "app.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse write past the threshold, then a marker at the start.
	if err := f.Truncate(LogRotateBytes + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("old"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// Pre-existing backup must be replaced.
	backup := logPath + ".1"
	if err := os.WriteFile(backup, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	w, err := OpenLog()
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	if _, err := w.Write([]byte("new\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	info, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Size() != LogRotateBytes+1 {
		t.Fatalf("backup size = %d, want %d", info.Size(), LogRotateBytes+1)
	}
	old, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(old), "old") {
		t.Fatalf("backup content does not start with old marker")
	}
	fresh, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read fresh log: %v", err)
	}
	if string(fresh) != "new\n" {
		t.Fatalf("fresh log content = %q, want %q", fresh, "new\n")
	}
}
