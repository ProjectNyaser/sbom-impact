package osvindex

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sbom-impact/desktop/internal/osv"
)

func makeMavenServer(t *testing.T) *httptest.Server {
	t.Helper()
	record := `{"id":"GHSA-maven-test","summary":"Maven test","affected":[{"package":{"ecosystem":"Maven","name":"org.example:demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("GHSA-maven-test.json")
	_, _ = w.Write([]byte(record))
	_ = zw.Close()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/modified_id.csv"):
			_, _ = w.Write([]byte("2026-01-01T00:00:00Z,GHSA-maven-test\n"))
		case strings.HasSuffix(r.URL.Path, "/all.zip"):
			_, _ = w.Write(zipBuf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestRunRequiresUpdateOrList(t *testing.T) {
	for _, args := range [][]string{{}, {"fetch"}, {"build"}} {
		var out bytes.Buffer
		if code := Run(args, &out); code != 2 {
			t.Fatalf("args %v: exit %d (%s)", args, code, out.String())
		}
		if !strings.Contains(out.String(), "update") || !strings.Contains(out.String(), "list") {
			t.Fatalf("usage missing: %s", out.String())
		}
	}
}

func TestUpdateWritesSingleFileDatabase(t *testing.T) {
	server := makeMavenServer(t)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	var out bytes.Buffer
	code := Run([]string{"update", "--ecosystem", "maven", "--data-dir", dir, "--base-url", server.URL}, &out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	path := filepath.Join(dir, "maven.sqlite")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("missing single file: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("only one file should exist in data dir, got %d", len(entries))
	}
	info := osv.DataStatusFor("maven")
	if !info.Readable || info.Records != 1 || info.Entries != 1 || info.Path != path {
		t.Fatalf("status: %+v", info)
	}
	text := out.String()
	if !strings.Contains(text, "downloading") || !strings.Contains(text, "full: 1 records") {
		t.Fatalf("output missing progress/full info: %s", text)
	}
}

func TestUpdateRejectsUnknownEcosystem(t *testing.T) {
	var out bytes.Buffer
	code := Run([]string{"update", "--ecosystem", "cargo", "--data-dir", t.TempDir()}, &out)
	if code != 2 || !strings.Contains(out.String(), "unknown ecosystem") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestListShowsReadyAndUnprepared(t *testing.T) {
	server := makeMavenServer(t)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	if _, err := osv.UpdateEcosystem("maven", osv.UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
	// Add an old-format database that must show as 未准备 instead of being read.
	if err := os.WriteFile(filepath.Join(dir, "npm.sqlite"), []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	code := Run([]string{"list", "--data-dir", dir}, &out)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{"生态", "OSV 名称", "状态", "记录数", "条目数", "文件大小", "maven", "Maven", "就绪", "未准备"} {
		if !strings.Contains(text, want) {
			t.Fatalf("list missing %q:\n%s", want, text)
		}
	}
	var mavenLine string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "maven") {
			mavenLine = line
			break
		}
	}
	if !strings.Contains(mavenLine, "就绪") || !strings.Contains(mavenLine, "1") || !strings.Contains(mavenLine, "MB") {
		t.Fatalf("maven line: %q", mavenLine)
	}
	var npmLine string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "npm") {
			npmLine = line
			break
		}
	}
	if strings.Contains(npmLine, "未准备") == false || strings.Contains(npmLine, "就绪") {
		t.Fatalf("npm line: %q", npmLine)
	}
}
