// Package paths resolves the data locations shared with the Python backend:
// repository root, SQLite database, OSV snapshot directory and OSV index.
package paths

import (
	"os"
	"path/filepath"
	"strings"
)

// Root returns the repository root. SBOM_IMPACT_ROOT overrides discovery; otherwise
// the directory is found by walking up from the executable, then from the working
// directory, looking for AGENTS.md.
func Root() string {
	if raw := strings.TrimSpace(os.Getenv("SBOM_IMPACT_ROOT")); raw != "" {
		if filepath.IsAbs(raw) {
			return filepath.Clean(raw)
		}
		if abs, err := filepath.Abs(raw); err == nil {
			return abs
		}
		return filepath.Clean(raw)
	}
	if exe, err := os.Executable(); err == nil {
		if root := findRoot(filepath.Dir(exe)); root != "" {
			return root
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if root := findRoot(cwd); root != "" {
			return root
		}
		return cwd
	}
	return "."
}

func findRoot(start string) string {
	dir := filepath.Clean(start)
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func resolveFromRoot(raw string) string {
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	return filepath.Join(Root(), raw)
}

// SnapshotRoot returns OSV_SNAPSHOT_DIR (relative paths resolve against the
// repository root) or <root>/data/osv-snapshot.
func SnapshotRoot() string {
	if raw := strings.TrimSpace(os.Getenv("OSV_SNAPSHOT_DIR")); raw != "" {
		return resolveFromRoot(raw)
	}
	return filepath.Join(Root(), "data", "osv-snapshot")
}

// IndexRoot returns OSV_INDEX_DIR or the "osv-index" directory next to the
// snapshot directory.
func IndexRoot() string {
	if raw := strings.TrimSpace(os.Getenv("OSV_INDEX_DIR")); raw != "" {
		return resolveFromRoot(raw)
	}
	return filepath.Join(filepath.Dir(SnapshotRoot()), "osv-index")
}

// DBPath returns DATABASE_URL when it is a sqlite:/// URL, else
// <root>/data/sbom_impact.db.
func DBPath() string {
	url := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if strings.HasPrefix(url, "sqlite:///") {
		return resolveFromRoot(strings.TrimPrefix(url, "sqlite:///"))
	}
	return filepath.Join(Root(), "data", "sbom_impact.db")
}
