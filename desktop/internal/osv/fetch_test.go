package osv

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func makeZipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchURLUsesEscapedOSVName(t *testing.T) {
	u, err := FetchURL("https://example.test/", "github-actions")
	if err != nil {
		t.Fatal(err)
	}
	if u != "https://example.test/GitHub%20Actions/all.zip" {
		t.Fatalf("url = %q", u)
	}
	if _, err := FetchURL("", "cargo"); err == nil || !strings.Contains(err.Error(), "unsupported ecosystem") {
		t.Fatalf("unknown ecosystem: %v", err)
	}
}

func TestFetchEcosystemDownloadsExtractsAndReplaces(t *testing.T) {
	first := makeZipBytes(t, map[string]string{
		"GHSA-a.json":     `{"id":"GHSA-a"}`,
		"sub/GHSA-b.json": `{"id":"GHSA-b"}`,
		"README.txt":      "ignored",
	})
	second := makeZipBytes(t, map[string]string{"GHSA-c.json": `{"id":"GHSA-c"}`})
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Maven/all.zip" {
			http.NotFound(w, r)
			return
		}
		requests++
		body := first
		if requests > 1 {
			body = second
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()

	snapshot := filepath.Join(t.TempDir(), "osv-snapshot")
	var out bytes.Buffer
	stats, err := FetchEcosystem("maven", FetchOptions{
		SnapshotDir: snapshot,
		BaseURL:     server.URL,
		Client:      server.Client(),
		Out:         &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 2 || stats.Bytes != int64(len(first)) || stats.Dir != filepath.Join(snapshot, "Maven") {
		t.Fatalf("stats: %+v", stats)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-a.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "sub", "GHSA-b.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "README.txt")); err == nil {
		t.Fatal("non-json entry should not be extracted")
	}
	if !strings.Contains(out.String(), "downloading") || !strings.Contains(out.String(), "MB") {
		t.Fatalf("progress output missing size: %q", out.String())
	}

	stats, err = FetchEcosystem("maven", FetchOptions{
		SnapshotDir: snapshot,
		BaseURL:     server.URL,
		Client:      server.Client(),
		Out:         &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 1 {
		t.Fatalf("second fetch files = %d", stats.Files)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-a.json")); err == nil {
		t.Fatal("old snapshot files should be replaced")
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-c.json")); err != nil {
		t.Fatal(err)
	}
}

func TestFetchEcosystemRejectsUnsafeZipEntries(t *testing.T) {
	cases := []string{
		"../evil.json",
		"/abs.json",
		`C:\evil.json`,
		`..\evil.json`,
		"a/../../evil.json",
	}
	for _, entry := range cases {
		payload := makeZipBytes(t, map[string]string{
			entry:             `{"id":"evil"}`,
			"GHSA-valid.json": `{"id":"valid"}`,
		})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(payload)
		}))
		base := t.TempDir()
		snapshot := filepath.Join(base, "osv-snapshot")
		_, err := FetchEcosystem("npm", FetchOptions{
			SnapshotDir: snapshot,
			BaseURL:     server.URL,
			Client:      server.Client(),
			Out:         &bytes.Buffer{},
		})
		server.Close()
		if err == nil || !strings.Contains(err.Error(), "unsafe zip entry") {
			t.Fatalf("entry %q: expected unsafe zip entry error, got %v", entry, err)
		}
		if _, err := os.Stat(filepath.Join(snapshot, "npm")); err == nil {
			t.Fatalf("entry %q: target directory should not be created", entry)
		}
		if _, err := os.Stat(filepath.Join(base, "evil.json")); err == nil {
			t.Fatalf("entry %q: escaped file was written", entry)
		}
	}
}

func TestFetchEcosystemHTTPError(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	_, err := FetchEcosystem("npm", FetchOptions{
		SnapshotDir: t.TempDir(),
		BaseURL:     server.URL,
		Client:      server.Client(),
		Out:         &bytes.Buffer{},
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("err = %v", err)
	}
}
