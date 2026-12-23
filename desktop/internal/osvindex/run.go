// Package osvindex is the CLI that fetches OSV snapshots, lists ecosystem
// snapshot/index status and compiles raw OSV snapshot directories into compact
// SQLite indexes.
package osvindex

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/osv"
	"sbom-impact/desktop/internal/paths"
)

func Run(args []string, stdout io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "fetch":
			return runFetch(args[1:], stdout)
		case "update":
			return runUpdate(args[1:], stdout)
		case "list":
			return runList(args[1:], stdout)
		case "build":
			return runBuild(args[1:], stdout)
		}
	}
	return runBuild(args, stdout)
}

func resolveSnapshotDir(raw string) string {
	if raw == "" {
		return paths.SnapshotRoot()
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	if abs, err := filepath.Abs(raw); err == nil {
		return abs
	}
	return raw
}

func resolveIndexDir(raw, snapshotDir string) string {
	if raw != "" {
		if filepath.IsAbs(raw) {
			return filepath.Clean(raw)
		}
		if abs, err := filepath.Abs(raw); err == nil {
			return abs
		}
		return raw
	}
	if os.Getenv("OSV_INDEX_DIR") != "" {
		return paths.IndexRoot()
	}
	return filepath.Join(filepath.Dir(snapshotDir), "osv-index")
}

func parseEcosystemList(raw string) ([]string, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "all" {
		return nil, true, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		id := strings.TrimSpace(part)
		if id == "" {
			continue
		}
		if id == "all" {
			return nil, true, nil
		}
		if ecosystem.Get(id) == nil {
			return nil, false, fmt.Errorf("unknown ecosystem %q (supported: %s)", id, strings.Join(ecosystem.IDs(), ", "))
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, false, fmt.Errorf("no ecosystem specified")
	}
	return out, false, nil
}

func runBuild(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index", flag.ContinueOnError)
	fs.SetOutput(stdout)
	ecosystemFlag := fs.String("ecosystem", "all", "ecosystem id(s), comma separated, or all")
	snapshotDir := fs.String("snapshot-dir", "", "OSV snapshot directory (default OSV_SNAPSHOT_DIR or <repo>/data/osv-snapshot)")
	indexDir := fs.String("index-dir", "", "output directory (default OSV_INDEX_DIR or the snapshot directory's sibling osv-index)")
	force := fs.Bool("force", false, "rebuild even if a current index exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	snapshot := resolveSnapshotDir(*snapshotDir)
	outDir := resolveIndexDir(*indexDir, snapshot)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}

	ids, all, err := parseEcosystemList(*ecosystemFlag)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 2
	}
	if all {
		for _, eco := range ecosystem.All() {
			id := eco.ID()
			if resolveSnapshotDirFor(snapshot, id) == "" {
				fmt.Fprintf(stdout, "[%s] skip: snapshot not found; run \"sbom-impact.exe index fetch --ecosystem %s\" first\n", id, id)
				continue
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			fmt.Fprintln(stdout, "no OSV snapshots found; run \"sbom-impact.exe index fetch\" first")
			return 0
		}
	}

	for _, id := range ids {
		outPath := filepath.Join(outDir, osv.IndexFile(id))
		stats, err := osv.BuildIndex(id, snapshot, outPath, *force)
		if err != nil {
			if all {
				fmt.Fprintf(stdout, "error: [%s] %v; run \"sbom-impact.exe index fetch --ecosystem %s\" first\n", id, err, id)
			} else {
				fmt.Fprintf(stdout, "error: [%s] %v\n", id, err)
			}
			return 1
		}
		if stats.Skipped {
			fmt.Fprintf(stdout, "[%s] index is already current: %s\n", id, outPath)
			continue
		}
		sizeMB := 0.0
		if info, err := os.Stat(outPath); err == nil {
			sizeMB = float64(info.Size()) / (1024 * 1024)
		}
		fmt.Fprintf(stdout, "[%s] %d records, %d entries, %d packages in %.1fs, %.1f MB -> %s\n",
			id, stats.Records, stats.Entries, stats.Packages, stats.Seconds, sizeMB, outPath)
	}
	return 0
}

// resolveSnapshotDirFor checks whether the raw JSON snapshot directory of an
// ecosystem exists at the resolved snapshot root, without depending on the
// process OSV_SNAPSHOT_DIR.
func resolveSnapshotDirFor(snapshotRoot, ecosystemID string) string {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return ""
	}
	entries, err := os.ReadDir(snapshotRoot)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.EqualFold(entry.Name(), eco.OSVName()) {
			continue
		}
		dir := filepath.Join(snapshotRoot, entry.Name())
		matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err == nil && len(matches) > 0 {
			return dir
		}
	}
	return ""
}

func runFetch(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index fetch", flag.ContinueOnError)
	fs.SetOutput(stdout)
	ecosystemFlag := fs.String("ecosystem", "all", "ecosystem id(s), comma separated, or all")
	snapshotDir := fs.String("snapshot-dir", "", "OSV snapshot directory (default OSV_SNAPSHOT_DIR or <repo>/data/osv-snapshot)")
	baseURL := fs.String("base-url", "", "OSV download base URL (default https://osv-vulnerabilities.storage.googleapis.com)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ids, all, err := parseEcosystemList(*ecosystemFlag)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 2
	}
	if all {
		for _, eco := range ecosystem.All() {
			ids = append(ids, eco.ID())
		}
	}
	snapshot := resolveSnapshotDir(*snapshotDir)
	client := &http.Client{}
	fetched := 0
	for _, id := range ids {
		if _, err := osv.FetchEcosystem(id, osv.FetchOptions{
			SnapshotDir: snapshot,
			BaseURL:     *baseURL,
			Client:      client,
			Out:         stdout,
		}); err != nil {
			fmt.Fprintf(stdout, "error: [%s] %v\n", id, err)
			return 1
		}
		fetched++
	}
	fmt.Fprintf(stdout, "fetched %d ecosystem snapshot(s) into %s\n", fetched, snapshot)
	return 0
}

func runUpdate(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index update", flag.ContinueOnError)
	fs.SetOutput(stdout)
	ecosystemFlag := fs.String("ecosystem", "all", "ecosystem id(s), comma separated, or all")
	snapshotDir := fs.String("snapshot-dir", "", "OSV snapshot directory (default OSV_SNAPSHOT_DIR or <repo>/data/osv-snapshot)")
	indexDir := fs.String("index-dir", "", "output directory (default OSV_INDEX_DIR or the snapshot directory's sibling osv-index)")
	force := fs.Bool("force", false, "full all.zip fetch and rebuild even if index state exists")
	full := fs.Bool("full", false, "full all.zip fetch and rebuild even if index state exists")
	fullDiff := fs.Bool("full-diff", false, "force a complete modified_id.csv diff")
	baseURL := fs.String("base-url", "", "OSV download/metadata base URL (default official OSV endpoints)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ids, all, err := parseEcosystemList(*ecosystemFlag)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 2
	}
	if all {
		for _, eco := range ecosystem.All() {
			ids = append(ids, eco.ID())
		}
	}
	snapshot := resolveSnapshotDir(*snapshotDir)
	outDir := resolveIndexDir(*indexDir, snapshot)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	client := &http.Client{}
	for _, id := range ids {
		if _, err := osv.UpdateEcosystem(id, osv.UpdateOptions{
			SnapshotDir: snapshot,
			IndexPath:   filepath.Join(outDir, osv.IndexFile(id)),
			BaseURL:     *baseURL,
			Client:      client,
			Out:         stdout,
			Force:       *force || *full,
			ForceDiff:   *fullDiff,
		}); err != nil {
			fmt.Fprintf(stdout, "error: [%s] %v\n", id, err)
			return 1
		}
	}
	return 0
}

func runList(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index list", flag.ContinueOnError)
	fs.SetOutput(stdout)
	snapshotDir := fs.String("snapshot-dir", "", "OSV snapshot directory (default OSV_SNAPSHOT_DIR or <repo>/data/osv-snapshot)")
	indexDir := fs.String("index-dir", "", "index directory (default OSV_INDEX_DIR or the snapshot directory's sibling osv-index)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *snapshotDir != "" {
		old, had := os.LookupEnv("OSV_SNAPSHOT_DIR")
		_ = os.Setenv("OSV_SNAPSHOT_DIR", resolveSnapshotDir(*snapshotDir))
		defer func() {
			if had {
				_ = os.Setenv("OSV_SNAPSHOT_DIR", old)
			} else {
				_ = os.Unsetenv("OSV_SNAPSHOT_DIR")
			}
		}()
	}
	if *indexDir != "" {
		old, had := os.LookupEnv("OSV_INDEX_DIR")
		_ = os.Setenv("OSV_INDEX_DIR", resolveIndexDir(*indexDir, *snapshotDir))
		defer func() {
			if had {
				_ = os.Setenv("OSV_INDEX_DIR", old)
			} else {
				_ = os.Unsetenv("OSV_INDEX_DIR")
			}
		}()
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tOSV 名称\t快照\t索引\t状态")
	for _, eco := range ecosystem.All() {
		id := eco.ID()
		snap := osv.SnapshotStatusFor(id)
		idx := osv.IndexStatusFor(id)
		snapshotCell := "-"
		if snap.Exists {
			snapshotCell = fmt.Sprintf("%d files", snap.Files)
		}
		indexCell := "-"
		if idx.Readable {
			indexCell = fmt.Sprintf("可读, %d 条, %.1f MB", idx.Records, float64(idx.SizeBytes)/(1024*1024))
		} else if idx.Exists {
			indexCell = "不可读"
		}
		status := "就绪"
		if !idx.Readable {
			if snap.Exists && snap.Files > 0 {
				status = "缺索引"
			} else {
				status = "缺快照"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", id, eco.OSVName(), snapshotCell, indexCell, status)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	return 0
}
