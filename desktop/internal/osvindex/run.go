// Package osvindex is the CLI that compiles the raw OSV snapshot directory
// into compact SQLite indexes, matching backend/scripts/build_osv_index.py.
package osvindex

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"sbom-impact/desktop/internal/osv"
	"sbom-impact/desktop/internal/paths"
)

func Run(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index", flag.ContinueOnError)
	fs.SetOutput(stdout)
	ecosystem := fs.String("ecosystem", "all", "npm, pypi or all")
	snapshotDir := fs.String("snapshot-dir", "", "OSV snapshot directory (default OSV_SNAPSHOT_DIR or <repo>/data/osv-snapshot)")
	indexDir := fs.String("index-dir", "", "output directory (default OSV_INDEX_DIR or the snapshot directory's sibling osv-index)")
	force := fs.Bool("force", false, "rebuild even if a current index exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	snapshot := *snapshotDir
	if snapshot == "" {
		snapshot = paths.SnapshotRoot()
	} else if !filepath.IsAbs(snapshot) {
		if abs, err := filepath.Abs(snapshot); err == nil {
			snapshot = abs
		}
	}

	outDir := *indexDir
	if outDir == "" {
		if raw := os.Getenv("OSV_INDEX_DIR"); raw != "" {
			outDir = paths.IndexRoot()
		} else {
			outDir = filepath.Join(filepath.Dir(snapshot), "osv-index")
		}
	} else if !filepath.IsAbs(outDir) {
		if abs, err := filepath.Abs(outDir); err == nil {
			outDir = abs
		}
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}

	var ecosystems []string
	switch *ecosystem {
	case "all":
		ecosystems = []string{"npm", "pypi"}
	case "npm", "pypi":
		ecosystems = []string{*ecosystem}
	default:
		fmt.Fprintf(stdout, "error: unsupported ecosystem %q (use npm, pypi or all)\n", *ecosystem)
		return 2
	}

	for _, eco := range ecosystems {
		outPath := filepath.Join(outDir, osv.IndexFile(eco))
		stats, err := osv.BuildIndex(eco, snapshot, outPath, *force)
		if err != nil {
			fmt.Fprintln(stdout, "error:", err)
			return 1
		}
		if stats.Skipped {
			fmt.Fprintf(stdout, "[%s] index is already current: %s\n", eco, outPath)
			continue
		}
		sizeMB := 0.0
		if info, err := os.Stat(outPath); err == nil {
			sizeMB = float64(info.Size()) / (1024 * 1024)
		}
		fmt.Fprintf(stdout, "[%s] %d records, %d entries, %d packages in %.1fs, %.1f MB -> %s\n",
			eco, stats.Records, stats.Entries, stats.Packages, stats.Seconds, sizeMB, outPath)
	}
	return 0
}
