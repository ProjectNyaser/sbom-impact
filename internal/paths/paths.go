// Package paths resolves the runtime data locations: the application root,
// SQLite database, OSV data directory and log files.
//
// Root resolution order:
//  1. SBOM_IMPACT_ROOT (absolute, or a relative path resolved against the
//     working directory).
//  2. The executable's own directory (installed/portable mode: data/ lands next
//     to the binary regardless of the shortcut's working directory). In a
//     development checkout the build output sits in the repository root, so the
//     same rule resolves to the repo root there.
//  3. The current working directory when os.Executable fails.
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
		return filepath.Clean(filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		return filepath.Clean(cwd)
	}
	return "."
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
