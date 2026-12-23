// Package osvindex is the CLI that updates single-file OSV databases and lists
// their status.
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

const usage = `usage: sbom-impact index <command> [flags]
commands:
  update   download/update each ecosystem's OSV SQLite database
  list     show status of each ecosystem's OSV database`

func Run(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return 2
	}
	switch args[0] {
	case "update":
		return runUpdate(args[1:], stdout)
	case "list":
		return runList(args[1:], stdout)
	default:
		fmt.Fprintf(stdout, "unknown index command %q\n%s\n", args[0], usage)
		return 2
	}
}

func resolveDataDir(raw string) string {
	if raw == "" {
		return paths.DataRoot()
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw)
	}
	if abs, err := filepath.Abs(raw); err == nil {
		return abs
	}
	return raw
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

func runUpdate(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("index update", flag.ContinueOnError)
	fs.SetOutput(stdout)
	ecosystemFlag := fs.String("ecosystem", "all", "ecosystem id(s), comma separated, or all")
	dataDir := fs.String("data-dir", "", "OSV data directory (default OSV_DATA_DIR or <repo>/data/osv)")
	force := fs.Bool("force", false, "full all.zip rebuild even if local data exists")
	full := fs.Bool("full", false, "full all.zip rebuild even if local data exists")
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
	dir := resolveDataDir(*dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	client := &http.Client{}
	for _, id := range ids {
		if _, err := osv.UpdateEcosystem(id, osv.UpdateOptions{
			DataDir:   dir,
			BaseURL:   *baseURL,
			Client:    client,
			Out:       stdout,
			Force:     *force || *full,
			ForceDiff: *fullDiff,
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
	dataDir := fs.String("data-dir", "", "OSV data directory (default OSV_DATA_DIR or <repo>/data/osv)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dataDir != "" {
		old, had := os.LookupEnv("OSV_DATA_DIR")
		_ = os.Setenv("OSV_DATA_DIR", resolveDataDir(*dataDir))
		defer func() {
			if had {
				_ = os.Setenv("OSV_DATA_DIR", old)
			} else {
				_ = os.Unsetenv("OSV_DATA_DIR")
			}
		}()
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "生态\tOSV 名称\t状态\t记录数\t条目数\t文件大小")
	for _, eco := range ecosystem.All() {
		id := eco.ID()
		status := osv.DataStatusFor(id)
		stateText := "未准备"
		records := "-"
		entries := "-"
		size := "-"
		if status.Readable {
			stateText = "就绪"
			records = fmt.Sprint(status.Records)
			entries = fmt.Sprint(status.Entries)
			size = fmt.Sprintf("%.1f MB", float64(status.SizeBytes)/(1024*1024))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", id, eco.OSVName(), stateText, records, entries, size)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	return 0
}
