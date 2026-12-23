package osv

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sbom-impact/desktop/internal/sbom"
)

func mavenRecordJSON(t *testing.T, id, fixed, withdrawn string) []byte {
	t.Helper()
	record := map[string]any{
		"id":      id,
		"summary": "issue " + id,
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
				"ranges": []any{
					map[string]any{"type": "ECOSYSTEM", "events": []any{
						map[string]any{"introduced": "0"},
						map[string]any{"fixed": fixed},
					}},
				},
			},
		},
	}
	if withdrawn != "" {
		record["withdrawn"] = withdrawn
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type updateServerState struct {
	mu             sync.Mutex
	csv            string
	records        map[string][]byte
	allZip         []byte
	allHits        int
	recordRequests map[string]int
}

func (s *updateServerState) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/modified_id.csv"):
		_, _ = w.Write([]byte(s.csv))
	case strings.HasSuffix(r.URL.Path, "/all.zip"):
		s.allHits++
		_, _ = w.Write(s.allZip)
	case strings.HasSuffix(r.URL.Path, ".json"):
		name := filepath.Base(r.URL.Path)
		id := strings.TrimSuffix(name, ".json")
		if s.recordRequests == nil {
			s.recordRequests = map[string]int{}
		}
		s.recordRequests[id]++
		raw, ok := s.records[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(raw)
	default:
		http.NotFound(w, r)
	}
}

func (s *updateServerState) set(records map[string][]byte, csv string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = records
	s.csv = csv
}

func (s *updateServerState) allCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allHits
}

func (s *updateServerState) recordHits(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordRequests[id]
}

func TestUpdateEcosystemFullThenLightIncrementalAndFullDiff(t *testing.T) {
	initial := map[string][]byte{
		"GHSA-a": mavenRecordJSON(t, "GHSA-a", "2.0", ""),
	}
	allZip := makeZipBytes(t, map[string]string{"GHSA-a.json": string(initial["GHSA-a"])})
	state := &updateServerState{
		// GHSA-ghost is older than the watermark and not in all.zip; the light
		// incremental must stop before it, and the periodic full diff catches it.
		csv:     "2026-01-02T00:00:00Z,GHSA-a\n2026-01-01T00:00:00Z,GHSA-ghost\n",
		records: initial,
		allZip:  allZip,
	}
	server := httptest.NewServer(state)
	defer server.Close()

	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	indexPath := filepath.Join(base, "osv-index", "maven.sqlite")
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", filepath.Dir(indexPath))
	opts := UpdateOptions{
		SnapshotDir: snapshot,
		IndexPath:   indexPath,
		BaseURL:     server.URL,
		Client:      server.Client(),
		Out:         &bytes.Buffer{},
	}

	// First sync: full all.zip + index build, file_state from snapshot files +
	// CSV timestamps, watermark = first CSV row.
	full, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if full.Mode != "full" || full.Records != 1 || state.allCount() != 1 {
		t.Fatalf("full result: %+v all=%d", full, state.allCount())
	}
	if got := readIndexMeta(indexPath, WatermarkKey); got != "2026-01-02T00:00:00Z" {
		t.Fatalf("watermark = %q", got)
	}
	if readIndexMeta(indexPath, FullDiffKey) == "" {
		t.Fatal("full_diff_at not recorded")
	}
	fileState, ok := readFileState(indexPath)
	if !ok || len(fileState) != 1 || fileState["GHSA-a"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("file_state after full: %+v ok=%v", fileState, ok)
	}
	if _, exists := fileState["GHSA-ghost"]; exists {
		t.Fatal("GHSA-ghost is not in all.zip and must not be marked synced")
	}

	// Light incremental: stream CSV from head until ts < watermark. New,
	// modified and same-timestamp boundary records are processed; GHSA-ghost
	// (older than watermark) must not be requested.
	state.set(map[string][]byte{
		"GHSA-new":  mavenRecordJSON(t, "GHSA-new", "2.5", ""),
		"GHSA-edge": mavenRecordJSON(t, "GHSA-edge", "2.9", ""),
		"GHSA-a":    mavenRecordJSON(t, "GHSA-a", "2.2", ""),
	}, "2026-01-03T00:00:00Z,GHSA-new\n2026-01-02T12:00:00Z,GHSA-a\n2026-01-02T00:00:00Z,GHSA-edge\n2026-01-01T00:00:00Z,GHSA-ghost\n")
	out := &bytes.Buffer{}
	opts.Out = out
	inc, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if inc.Mode != "incremental" || inc.Added != 2 || inc.Updated != 1 || inc.Removed != 0 {
		t.Fatalf("light incremental result: %+v", inc)
	}
	if state.allCount() != 1 {
		t.Fatalf("incremental should not fetch all.zip; all hits = %d", state.allCount())
	}
	if state.recordHits("GHSA-ghost") != 0 {
		t.Fatalf("GHSA-ghost is older than watermark and must not be fetched: %d", state.recordHits("GHSA-ghost"))
	}
	if !strings.Contains(out.String(), "incremental: added 2, updated 1, removed 0") || !strings.Contains(out.String(), "in 0.") {
		t.Fatalf("incremental output: %s", out.String())
	}
	for _, id := range []string{"GHSA-new", "GHSA-edge", "GHSA-a"} {
		if _, err := os.Stat(filepath.Join(snapshot, "Maven", id+".json")); err != nil {
			t.Fatal(err)
		}
	}
	if got := readIndexMeta(indexPath, WatermarkKey); got != "2026-01-03T00:00:00Z" {
		t.Fatalf("watermark after incremental = %q", got)
	}
	fileState, _ = readFileState(indexPath)
	if fileState["GHSA-new"] != "2026-01-03T00:00:00Z" || fileState["GHSA-edge"] != "2026-01-02T00:00:00Z" || fileState["GHSA-a"] != "2026-01-02T12:00:00Z" {
		t.Fatalf("file_state after incremental: %+v", fileState)
	}
	hits, err := MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "2.1", Ecosystem: "maven"}})
	if err != nil {
		t.Fatal(err)
	}
	gotFixes := map[string]string{}
	for _, hit := range hits {
		if hit.FixedVersion != nil {
			gotFixes[hit.OsvID] = *hit.FixedVersion
		}
	}
	if len(hits) != 3 || gotFixes["GHSA-a"] != "2.2" || gotFixes["GHSA-new"] != "2.5" || gotFixes["GHSA-edge"] != "2.9" {
		t.Fatalf("hits after incremental: %+v", hits)
	}

	// No-op light incremental: boundary row is already consistent locally, so
	// nothing is downloaded and counts stay zero.
	beforeNew := state.recordHits("GHSA-new")
	noop, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if noop.Mode != "incremental" || noop.Added != 0 || noop.Updated != 0 || noop.Removed != 0 {
		t.Fatalf("no-op result: %+v", noop)
	}
	if state.recordHits("GHSA-new") != beforeNew {
		t.Fatal("consistent boundary record should be skipped")
	}

	// Periodic full diff after 7 days: catches GHSA-ghost (missing locally,
	// older than watermark) and removes GHSA-a (gone from CSV) including its
	// local JSON and index rows.
	state.set(map[string][]byte{
		"GHSA-ghost": mavenRecordJSON(t, "GHSA-ghost", "2.7", ""),
	}, "2026-01-03T00:00:00Z,GHSA-new\n2026-01-02T00:00:00Z,GHSA-edge\n2026-01-01T00:00:00Z,GHSA-ghost\n")
	later := time.Now().Add(8 * 24 * time.Hour)
	opts.Now = func() time.Time { return later }
	diff, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Mode != "full_diff" || diff.Added != 1 || diff.Updated != 0 || diff.Removed != 1 {
		t.Fatalf("full diff result: %+v", diff)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-a.json")); !os.IsNotExist(err) {
		t.Fatalf("removed record JSON should be deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snapshot, "Maven", "GHSA-ghost.json")); err != nil {
		t.Fatalf("full diff should download GHSA-ghost: %v", err)
	}
	fileState, _ = readFileState(indexPath)
	if _, exists := fileState["GHSA-a"]; exists {
		t.Fatalf("file_state still has removed GHSA-a: %+v", fileState)
	}
	if fileState["GHSA-ghost"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("file_state ghost: %+v", fileState)
	}

	// Light incremental after full diff: a modified record becoming withdrawn
	// removes its index rows.
	state.set(map[string][]byte{
		"GHSA-edge": mavenRecordJSON(t, "GHSA-edge", "2.9", "2026-01-05T00:00:00Z"),
	}, "2026-01-05T00:00:00Z,GHSA-edge\n2026-01-03T00:00:00Z,GHSA-new\n2026-01-01T00:00:00Z,GHSA-ghost\n")
	wd, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if wd.Mode != "incremental" || wd.Removed != 1 || wd.Updated != 0 || wd.Added != 0 {
		t.Fatalf("withdrawn result: %+v", wd)
	}
	hits, err = MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "2.1", Ecosystem: "maven"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits after withdrawn: %+v", hits)
	}

	// --force still downloads all.zip, rebuilds and reinitializes file_state.
	opts.Force = true
	state.set(map[string][]byte{}, "2026-01-06T00:00:00Z,GHSA-a\n")
	forced, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if forced.Mode != "full" || state.allCount() != 2 || forced.Records != 1 {
		t.Fatalf("forced result: %+v all=%d", forced, state.allCount())
	}
	fileState, _ = readFileState(indexPath)
	if len(fileState) != 1 || fileState["GHSA-a"] != "2026-01-06T00:00:00Z" {
		t.Fatalf("file_state after force: %+v", fileState)
	}
	if got := readIndexMeta(indexPath, WatermarkKey); got != "2026-01-06T00:00:00Z" {
		t.Fatalf("watermark after force = %q", got)
	}
}

func TestLightIncrementalStopsReadingCSVAtWatermark(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	indexDir := filepath.Join(base, "osv-index")
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", indexDir)
	writeRawRecord(t, snapshot, "Maven", "GHSA-a.json", map[string]any{
		"id":      "GHSA-a",
		"summary": "a",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
				"ranges": []any{
					map[string]any{
						"type":   "ECOSYSTEM",
						"events": []any{map[string]any{"introduced": "0"}},
					},
				},
			},
		},
	})
	if _, err := BuildIndex("maven", snapshot, IndexPath("maven"), true); err != nil {
		t.Fatal(err)
	}
	// Seed file_state and watermark as if a previous light incremental ran.
	db, err := openWritableIndex(IndexPath("maven"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO file_state (id, modified) VALUES ('GHSA-a', '2026-01-02T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", WatermarkKey, "2026-01-02T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// The CSV is large after the watermark line. The client must close the body
	// early instead of downloading the whole file.
	tailLine := "2026-01-01T00:00:00Z,GHSA-tail-000000\n"
	tailCount := 120000 // several MB
	tailBytes := len(tailLine) * tailCount
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/modified_id.csv") {
			_, _ = w.Write([]byte("2026-01-02T00:00:00Z,GHSA-a\n"))
			for i := 0; i < tailCount; i++ {
				if _, err := w.Write([]byte(tailLine)); err != nil {
					return
				}
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	var readBytes int64
	transport := &countingTransport{base: server.Client().Transport, read: &readBytes}
	client := &http.Client{Transport: transport}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = UpdateEcosystem("maven", UpdateOptions{
			SnapshotDir: snapshot,
			IndexPath:   IndexPath("maven"),
			BaseURL:     server.URL,
			Client:      client,
			Out:         &bytes.Buffer{},
		})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("update did not finish; it may have downloaded the full CSV")
	}
	if readBytes >= int64(tailBytes)/2 {
		t.Fatalf("read %d bytes of a ~%d byte CSV; stream was not closed early", readBytes, tailBytes+len("2026-01-02T00:00:00Z,GHSA-a\n"))
	}
	if readBytes == 0 {
		t.Fatal("no CSV bytes read")
	}
}

type countingReadCloser struct {
	r io.Reader
	c io.Closer
	n *int64
}

func (r *countingReadCloser) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	*r.n += int64(n)
	return n, err
}

func (r *countingReadCloser) Close() error { return r.c.Close() }

type countingTransport struct {
	base http.RoundTripper
	read *int64
}

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(req.URL.Path, "/modified_id.csv") {
		resp.Body = &countingReadCloser{r: resp.Body, c: resp.Body, n: t.read}
	}
	return resp, nil
}

func TestWithdrawnSkippedInBuildAndRawFallback(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	indexDir := filepath.Join(base, "osv-index")
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", indexDir)
	writeRawRecord(t, snapshot, "Maven", "GHSA-live.json", map[string]any{
		"id":      "GHSA-live",
		"summary": "live",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{
					map[string]any{"introduced": "0"},
					map[string]any{"fixed": "2.0"},
				}}},
			},
		},
	})
	writeRawRecord(t, snapshot, "Maven", "GHSA-dead.json", map[string]any{
		"id":        "GHSA-dead",
		"summary":   "withdrawn",
		"withdrawn": "2026-01-01T00:00:00Z",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{
					map[string]any{"introduced": "0"},
					map[string]any{"fixed": "3.0"},
				}}},
			},
		},
	})
	hits, err := MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "1.5", Ecosystem: "maven"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].OsvID != "GHSA-live" {
		t.Fatalf("raw fallback hits: %+v", hits)
	}
	stats, err := BuildIndex("maven", snapshot, IndexPath("maven"), true)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Records != 1 || stats.Entries != 1 {
		t.Fatalf("build stats: %+v", stats)
	}
	hits, err = MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "1.5", Ecosystem: "maven"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].OsvID != "GHSA-live" {
		t.Fatalf("index hits: %+v", hits)
	}
}
