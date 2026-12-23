package osvindex

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sbom-impact/desktop/internal/osv"
)

func writeIndexRecord(t *testing.T, snapshot, osvDir, filename, ecosystem, pkg string, events ...string) {
	t.Helper()
	dir := filepath.Join(snapshot, osvDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rawEvents := make([]any, 0, len(events))
	for _, ev := range events {
		kind, value, _ := strings.Cut(ev, ":")
		key := map[string]string{"i": "introduced", "f": "fixed", "l": "last_affected", "m": "limit"}[kind]
		rawEvents = append(rawEvents, map[string]any{key: value})
	}
	record := map[string]any{
		"id":      filename,
		"summary": "test " + pkg,
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": ecosystem, "name": pkg},
				"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": rawEvents}},
			},
		},
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildDefaultsToAllWithSnapshotsAndSkipsMissing(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "snapshot")
	indexDir := filepath.Join(base, "index")
	writeIndexRecord(t, snapshot, "npm", "GHSA-npm", "npm", "lodash", "i:0", "f:4.17.21")
	writeIndexRecord(t, snapshot, "Maven", "GHSA-maven", "Maven", "org.example:demo", "i:0", "f:2.0")

	var out bytes.Buffer
	code := Run([]string{"--snapshot-dir", snapshot, "--index-dir", indexDir}, &out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, name := range []string{"npm.sqlite", "maven.sqlite"} {
		if _, err := os.Stat(filepath.Join(indexDir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	text := out.String()
	if !strings.Contains(text, "[pypi] skip") || !strings.Contains(text, "index fetch") {
		t.Fatalf("missing skip hint: %s", text)
	}
	if strings.Contains(text, "records") && strings.Contains(text, "[go]") && strings.Contains(text, "[go] 1") {
		t.Fatalf("unexpected go build: %s", text)
	}
}

func TestBuildExplicitEcosystemMissingSnapshotErrors(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "snapshot")
	writeIndexRecord(t, snapshot, "npm", "GHSA-npm", "npm", "lodash", "i:0")
	var out bytes.Buffer
	code := Run([]string{"build", "--ecosystem", "go", "--snapshot-dir", snapshot, "--index-dir", filepath.Join(base, "index")}, &out)
	if code != 1 || !strings.Contains(out.String(), "error") {
		t.Fatalf("exit %d output %s", code, out.String())
	}
	code = Run([]string{"build", "--ecosystem", "cargo", "--snapshot-dir", snapshot, "--index-dir", filepath.Join(base, "index")}, &out)
	if code != 2 || !strings.Contains(out.String(), "unknown ecosystem") {
		t.Fatalf("unknown exit %d output %s", code, out.String())
	}
}

func TestUpdateFetchesThenBuilds(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("GHSA-maven-test.json")
	_, _ = w.Write([]byte(`{"id":"GHSA-maven-test","summary":"Maven test","affected":[{"package":{"ecosystem":"Maven","name":"org.example:demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`))
	_ = zw.Close()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Maven/modified_id.csv":
			_, _ = w.Write([]byte("2026-01-01T00:00:00Z,GHSA-maven-test\n"))
		case "/Maven/all.zip":
			requests++
			_, _ = w.Write(zipBuf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	base := t.TempDir()
	snapshot := filepath.Join(base, "snapshot")
	indexDir := filepath.Join(base, "index")
	t.Setenv("OSV_INDEX_DIR", indexDir)
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	var out bytes.Buffer
	code := Run([]string{
		"update", "--ecosystem", "maven",
		"--snapshot-dir", snapshot,
		"--index-dir", indexDir,
		"--base-url", server.URL,
	}, &out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if requests != 1 {
		t.Fatalf("requests = %d", requests)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-maven-test.json")); err != nil {
		t.Fatal(err)
	}
	if info := osv.IndexStatusFor("maven"); !info.Readable {
		t.Fatalf("maven index not readable: %+v", info)
	}
	text := out.String()
	if !strings.Contains(text, "downloading") || !strings.Contains(text, "records") {
		t.Fatalf("output missing progress/build info: %s", text)
	}
}

func TestListShowsReadyMissingIndexAndMissingSnapshot(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "snapshot")
	indexDir := filepath.Join(base, "index")
	writeIndexRecord(t, snapshot, "npm", "GHSA-npm", "npm", "lodash", "i:0")
	writeIndexRecord(t, snapshot, "CRAN", "GHSA-cran", "CRAN", "demo", "i:0")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := osv.BuildIndex("npm", snapshot, filepath.Join(indexDir, "npm.sqlite"), true); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	code := Run([]string{"list", "--snapshot-dir", snapshot, "--index-dir", indexDir}, &out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{"ID", "OSV 名称", "npm", "可读, 1 条", "就绪", "cran", "缺索引", "maven", "缺快照"} {
		if !strings.Contains(text, want) {
			t.Fatalf("list missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "85") && !strings.Contains(text, "CRAN") {
		t.Fatalf("OSV names missing: %s", text)
	}
}
