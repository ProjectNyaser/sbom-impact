// Package paths resolves the runtime data locations: the application root,
// SQLite database, OSV data directory and log files.
//
// Resolution order for Root:
//  1. SBOM_IMPACT_ROOT (absolute, or a relative path resolved against the
//     working directory).
//  2. Walking up (at most 8 levels) from the executable's directory looking for
//     a development repository root, i.e. a directory containing both AGENTS.md
//     and go.mod. The nearest match wins.
//  3. The executable's own directory (installed/portable mode: data/ lands next
//     to the binary regardless of the shortcut's working directory).
//  4. The current working directory when os.Executable fails.
package paths

import (
	"os"
	"path/filepath"
	"strings"
)

// Root returns the application root used to resolve data paths.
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
		return resolveRoot(filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		return filepath.Clean(cwd)
	}
	return "."
}

// resolveRoot returns the development repository root found at or above start,
// or start itself (installed/portable mode) when no dev root is found.
func resolveRoot(start string) string {
	dir := filepath.Clean(start)
	if root := findDevRoot(dir); root != "" {
		return root
	}
	return dir
}

// findDevRoot walks up from start (inclusive) at most 8 levels and returns the
// nearest directory containing both AGENTS.md and go.mod, or "" when none is
// found.
func findDevRoot(start string) string {
	dir := filepath.Clean(start)
	for i := 0; i < 8; i++ {
		if hasFile(filepath.Join(dir, "AGENTS.md")) && hasFile(filepath.Join(dir, "go.mod")) {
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

func hasFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveFromRoot(raw string) string {
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	return filepath.Join(Root(), raw)
}

// DataRoot returns OSV_DATA_DIR (relative paths resolve against the repository
// root) or <root>/data/osv. Each ecosystem stores one SQLite file there.
func DataRoot() string {
	if raw := strings.TrimSpace(os.Getenv("OSV_DATA_DIR")); raw != "" {
		return resolveFromRoot(raw)
	}
	return filepath.Join(Root(), "data", "osv")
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
