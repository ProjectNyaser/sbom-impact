package osv

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sbom-impact/internal/sbom"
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

type updateServerState struct {
	mu             sync.Mutex
	csv            string
	etag           string
	records        map[string][]byte
	allZip         []byte
	allHits        int
	recordRequests map[string]int
	csvHits        int
	lastIfNoneTag  string
}

func (s *updateServerState) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/modified_id.csv"):
		s.csvHits++
		s.lastIfNoneTag = r.Header.Get("If-None-Match")
		if s.etag != "" {
			w.Header().Set("ETag", s.etag)
			if r.Header.Get("If-None-Match") == s.etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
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

func (s *updateServerState) setFeed(records map[string][]byte, csv, etag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = records
	s.csv = csv
	s.etag = etag
}

func (s *updateServerState) csvStats() (hits int, ifNoneMatch string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.csvHits, s.lastIfNoneTag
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

func dataRecords(t *testing.T, dir, ecosystemID string) map[string]string {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(filepath.Join(dir, ecosystemID+".sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT id, modified FROM records")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, modified string
		if err := rows.Scan(&id, &modified); err != nil {
			t.Fatal(err)
		}
		out[id] = modified
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func dataOsvIDs(t *testing.T, dir, ecosystemID string) map[string]int {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(filepath.Join(dir, ecosystemID+".sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT osv_id, COUNT(*) FROM vulns GROUP BY osv_id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		out[id] = n
	}
	return out
}

func TestUpdateFullWritesRecordsVulnsMetaAndStoresWithdrawn(t *testing.T) {
	live := mavenRecordJSON(t, "GHSA-live", "2.0", "")
	dead := mavenRecordJSON(t, "GHSA-dead", "3.0", "2026-01-01T00:00:00Z")
	foreign := []byte(`{"id":"GHSA-foreign","affected":[{"package":{"ecosystem":"PyPI","name":"flask"}}]}`)
	zipBytes := makeZipBytes(t, map[string]string{
		"GHSA-live.json":    string(live),
		"GHSA-dead.json":    string(dead),
		"GHSA-foreign.json": string(foreign),
		"README.txt":        "ignored",
	})
	state := &updateServerState{
		csv:     "2026-01-03T00:00:00Z,GHSA-live\n2026-01-02T00:00:00Z,GHSA-dead\n2026-01-01T00:00:00Z,GHSA-foreign\n",
		records: map[string][]byte{"GHSA-live": live, "GHSA-dead": dead, "GHSA-foreign": foreign},
		allZip:  zipBytes,
	}
	server := httptest.NewServer(state)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	var out bytes.Buffer
	res, err := UpdateEcosystem("maven", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != "full" || res.Records != 3 || state.allCount() != 1 {
		t.Fatalf("result: %+v state=%d", res, state.allCount())
	}
	if !strings.Contains(out.String(), "downloading") || !strings.Contains(out.String(), "3 records") {
		t.Fatalf("output: %s", out.String())
	}
	if status := DataStatusFor("maven"); !status.Readable || status.Records != 3 || status.Entries != 1 || status.SizeBytes <= 0 {
		t.Fatalf("status: %+v", status)
	}
	records := dataRecords(t, dir, "maven")
	if len(records) != 3 || records["GHSA-live"] != "2026-01-03T00:00:00Z" || records["GHSA-dead"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("records: %+v", records)
	}
	if vulns := dataOsvIDs(t, dir, "maven"); len(vulns) != 1 || vulns["GHSA-live"] != 1 {
		t.Fatalf("vulns: %+v", vulns)
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(filepath.Join(dir, "maven.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM meta WHERE key = 'watermark'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("watermark must not be stored in meta")
	}
	var osvEco string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'osv_ecosystem'").Scan(&osvEco); err != nil || osvEco != "Maven" {
		t.Fatalf("osv_ecosystem=%q err=%v", osvEco, err)
	}
	db.Close()
	if hits, err := MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "1.5", Ecosystem: "maven"}}); err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-live" {
		t.Fatalf("hits=%+v err=%v", hits, err)
	}
}

func TestUpdateConditionalFeedReturns304(t *testing.T) {
	a := mavenRecordJSON(t, "GHSA-a", "2.0", "")
	allZip := makeZipBytes(t, map[string]string{"GHSA-a.json": string(a)})
	state := &updateServerState{
		csv:     "2026-01-02T00:00:00Z,GHSA-a\n",
		etag:    `"v1"`,
		records: map[string][]byte{"GHSA-a": a},
		allZip:  allZip,
	}
	server := httptest.NewServer(state)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	out := &bytes.Buffer{}
	opts := UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: out}
	full, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if full.Mode != "full" || full.Records != 1 {
		t.Fatalf("full result: %+v", full)
	}
	if got := readMeta(DataPath("maven"), CSVETagKey); got != "" {
		t.Fatalf("full update must not store csv etag, got %q", got)
	}

	before, _ := state.csvStats()
	out.Reset()
	inc, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if inc.Mode != "incremental" || inc.Added != 0 || inc.Updated != 0 || inc.Removed != 0 {
		t.Fatalf("first incremental result: %+v", inc)
	}
	after, sent := state.csvStats()
	if after != before+1 || sent != "" {
		t.Fatalf("first incremental must be unconditional: hits=%d sent=%q", after-before, sent)
	}
	if got := readMeta(DataPath("maven"), CSVETagKey); got != `"v1"` {
		t.Fatalf("stored etag after incremental = %q, want \"v1\"", got)
	}

	before = after
	out.Reset()
	cached, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if cached.Mode != "incremental" || cached.Added != 0 || cached.Updated != 0 || cached.Removed != 0 {
		t.Fatalf("304 result: %+v", cached)
	}
	after, sent = state.csvStats()
	if after != before+1 || sent != `"v1"` {
		t.Fatalf("conditional headers: hits=%d sent=%q", after-before, sent)
	}
	if !strings.Contains(out.String(), "not modified (HTTP 304)") {
		t.Fatalf("304 output: %s", out.String())
	}
	if state.allCount() != 1 {
		t.Fatalf("304 must not download all.zip; hits=%d", state.allCount())
	}

	b := mavenRecordJSON(t, "GHSA-b", "3.0", "")
	state.setFeed(map[string][]byte{"GHSA-b": b}, "2026-01-03T00:00:00Z,GHSA-b\n2026-01-02T00:00:00Z,GHSA-a\n", `"v2"`)
	out.Reset()
	upd, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if upd.Mode != "incremental" || upd.Added != 1 || upd.Updated != 0 {
		t.Fatalf("changed feed result: %+v", upd)
	}
	if got := readMeta(DataPath("maven"), CSVETagKey); got != `"v2"` {
		t.Fatalf("updated etag = %q, want \"v2\"", got)
	}
	_, sent = state.csvStats()
	if sent != `"v1"` {
		t.Fatalf("changed feed request should carry old etag, got %q", sent)
	}
}

func TestUpdateFullUsesJSONModifiedAndClearsCSVValidators(t *testing.T) {
	withoutModified := mavenRecordJSON(t, "GHSA-live", "2.0", "")
	fallbackOnly := mavenRecordJSON(t, "GHSA-fallback", "2.0", "")
	withModified := []byte(`{"id":"GHSA-live","modified":"2026-01-05T04:05:06Z","summary":"issue GHSA-live","affected":[{"package":{"ecosystem":"Maven","name":"org.example:demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`)
	state := &updateServerState{
		csv:     "2026-01-03T00:00:00Z,GHSA-live\n2026-01-02T00:00:00Z,GHSA-fallback\n",
		etag:    `"v1"`,
		records: map[string][]byte{"GHSA-live": withModified, "GHSA-fallback": fallbackOnly},
		allZip: makeZipBytes(t, map[string]string{
			"GHSA-live.json":     string(withoutModified),
			"GHSA-fallback.json": string(fallbackOnly),
		}),
	}
	server := httptest.NewServer(state)
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	opts := UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}}
	if _, err := UpdateEcosystem("maven", opts); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", sqliteWritableDSN(DataPath("maven")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?), (?, ?)", CSVETagKey, `"stale"`, CSVLastModifiedKey, "old-date"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	state.mu.Lock()
	state.allZip = makeZipBytes(t, map[string]string{
		"GHSA-live.json":     string(withModified),
		"GHSA-fallback.json": string(fallbackOnly),
	})
	state.mu.Unlock()
	opts.Force = true
	if _, err := UpdateEcosystem("maven", opts); err != nil {
		t.Fatal(err)
	}
	opts.Force = false
	records := dataRecords(t, dir, "maven")
	if records["GHSA-live"] != "2026-01-05T04:05:06Z" || records["GHSA-fallback"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("full modified values: %+v", records)
	}
	if got := readMeta(DataPath("maven"), CSVETagKey); got != "" {
		t.Fatalf("csv_etag after full = %q, want empty", got)
	}
	if got := readMeta(DataPath("maven"), CSVLastModifiedKey); got != "" {
		t.Fatalf("csv_last_modified after full = %q, want empty", got)
	}

	// Align the feed timestamp with the stored record so the first incremental
	// only verifies validator acquisition, then serves 304 for the same ETag.
	state.set(map[string][]byte{"GHSA-live": withModified, "GHSA-fallback": fallbackOnly}, "2026-01-05T04:05:06Z,GHSA-live\n2026-01-02T00:00:00Z,GHSA-fallback\n")
	out := &bytes.Buffer{}
	opts.Out = out
	first, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.Mode != "incremental" || strings.Contains(out.String(), "304") {
		t.Fatalf("first incremental should return 200: %+v output=%s", first, out.String())
	}
	_, sent := state.csvStats()
	if sent != "" {
		t.Fatalf("first incremental sent If-None-Match %q", sent)
	}
	if got := readMeta(DataPath("maven"), CSVETagKey); got != `"v1"` {
		t.Fatalf("incremental etag = %q, want \"v1\"", got)
	}

	out.Reset()
	before, _ := state.csvStats()
	second, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	after, sent := state.csvStats()
	if second.Mode != "incremental" || after != before+1 || sent != `"v1"` || !strings.Contains(out.String(), "HTTP 304") {
		t.Fatalf("second incremental should be 304: %+v sent=%q output=%s", second, sent, out.String())
	}
}

func TestDefaultUpdateHTTPClientTimeouts(t *testing.T) {
	client := defaultUpdateHTTPClient()
	if client.Timeout < 5*time.Minute {
		t.Fatalf("client timeout too short for all.zip: %v", client.Timeout)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.ResponseHeaderTimeout <= 0 {
		t.Fatalf("expected ResponseHeaderTimeout on http.Transport, got %#v", client.Transport)
	}
}

func TestUpdateFullThenLightIncrementalAndFullDiff(t *testing.T) {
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

	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	opts := UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}}

	full, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if full.Mode != "full" || full.Records != 1 || state.allCount() != 1 {
		t.Fatalf("full result: %+v all=%d", full, state.allCount())
	}
	if got, ok := maxModified(DataPath("maven")); !ok || got != "2026-01-02T00:00:00Z" {
		t.Fatalf("derived watermark = %q ok=%v", got, ok)
	}
	if readMeta(DataPath("maven"), FullDiffKey) == "" {
		t.Fatal("full_diff_at not recorded")
	}
	records := dataRecords(t, dir, "maven")
	if len(records) != 1 || records["GHSA-a"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("records after full: %+v", records)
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
	if !strings.Contains(out.String(), "incremental: added 2, updated 1, removed 0") {
		t.Fatalf("incremental output: %s", out.String())
	}
	records = dataRecords(t, dir, "maven")
	if len(records) != 3 || records["GHSA-a"] != "2026-01-02T12:00:00Z" || records["GHSA-new"] != "2026-01-03T00:00:00Z" || records["GHSA-edge"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("records after incremental: %+v", records)
	}
	vulns := dataOsvIDs(t, dir, "maven")
	if len(vulns) != 3 || vulns["GHSA-a"] != 1 || vulns["GHSA-new"] != 1 || vulns["GHSA-edge"] != 1 {
		t.Fatalf("vulns after incremental: %+v", vulns)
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
	// older than watermark) and removes GHSA-a (gone from CSV).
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
	records = dataRecords(t, dir, "maven")
	if _, exists := records["GHSA-a"]; exists {
		t.Fatalf("removed record still present: %+v", records)
	}
	if records["GHSA-ghost"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("ghost record: %+v", records)
	}
	if vulns := dataOsvIDs(t, dir, "maven"); vulns["GHSA-a"] != 0 || vulns["GHSA-ghost"] != 1 {
		t.Fatalf("vulns after full diff: %+v", vulns)
	}

	// Light incremental after full diff: a modified record becoming withdrawn
	// stays in records but its vuln rows are removed.
	state.set(map[string][]byte{
		"GHSA-edge": mavenRecordJSON(t, "GHSA-edge", "2.9", "2026-01-05T00:00:00Z"),
	}, "2026-01-05T00:00:00Z,GHSA-edge\n2026-01-03T00:00:00Z,GHSA-new\n2026-01-01T00:00:00Z,GHSA-ghost\n")
	wd, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if wd.Mode != "incremental" || wd.Updated != 1 || wd.Removed != 0 || wd.Added != 0 {
		t.Fatalf("withdrawn result: %+v", wd)
	}
	records = dataRecords(t, dir, "maven")
	if records["GHSA-edge"] != "2026-01-05T00:00:00Z" {
		t.Fatalf("withdrawn record should stay in records: %+v", records)
	}
	if vulns := dataOsvIDs(t, dir, "maven"); vulns["GHSA-edge"] != 0 {
		t.Fatalf("withdrawn vuln rows should be removed: %+v", vulns)
	}
	hits, err = MatchComponents([]sbom.Component{{Name: "org.example:demo", Version: "2.1", Ecosystem: "maven"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits after withdrawn: %+v", hits)
	}

	// --force still downloads all.zip and rebuilds the database.
	state.set(map[string][]byte{
		"GHSA-a": mavenRecordJSON(t, "GHSA-a", "2.0", ""),
	}, "2026-01-06T00:00:00Z,GHSA-a\n")
	state.mu.Lock()
	state.allZip = makeZipBytes(t, map[string]string{"GHSA-a.json": string(state.records["GHSA-a"])})
	state.mu.Unlock()
	opts.Force = true
	forced, err := UpdateEcosystem("maven", opts)
	if err != nil {
		t.Fatal(err)
	}
	if forced.Mode != "full" || state.allCount() != 2 || forced.Records != 1 {
		t.Fatalf("forced result: %+v all=%d", forced, state.allCount())
	}
	records = dataRecords(t, dir, "maven")
	if len(records) != 1 || records["GHSA-a"] != "2026-01-06T00:00:00Z" {
		t.Fatalf("records after force: %+v", records)
	}
	if got, _ := maxModified(DataPath("maven")); got != "2026-01-06T00:00:00Z" {
		t.Fatalf("derived watermark after force = %q", got)
	}
}

func TestLightIncrementalStopsReadingCSVAtWatermark(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	writeTestData(t, "maven", DataPath("maven"), []map[string]any{{
		"id": "GHSA-a",
		"affected": []any{map[string]any{
			"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}}}},
		}},
	}})
	db, err := sql.Open("sqlite", sqliteWritableDSN(DataPath("maven")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE records SET modified = '2026-01-02T00:00:00Z' WHERE id = 'GHSA-a'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	tailLine := "2026-01-01T00:00:00Z,GHSA-tail-000000\n"
	tailCount := 120000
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
		_, _ = UpdateEcosystem("maven", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: client, Out: &bytes.Buffer{}})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("update did not finish; it may have downloaded the full CSV")
	}
	if readBytes >= int64(tailBytes)/2 {
		t.Fatalf("read %d bytes of a ~%d byte CSV; stream was not closed early", readBytes, tailBytes)
	}
	if readBytes == 0 {
		t.Fatal("no CSV bytes read")
	}
}

func TestFullDiffAndLightIncrementalReachSameRecordSet(t *testing.T) {
	initial := map[string][]byte{
		"GHSA-a": mavenRecordJSON(t, "GHSA-a", "2.0", ""),
		"GHSA-b": mavenRecordJSON(t, "GHSA-b", "3.0", ""),
	}
	initZip := makeZipBytes(t, map[string]string{
		"GHSA-a.json": string(initial["GHSA-a"]),
		"GHSA-b.json": string(initial["GHSA-b"]),
	})
	initCSV := "2026-01-02T00:00:00Z,GHSA-a\n2026-01-01T00:00:00Z,GHSA-b\n"
	updatedA := mavenRecordJSON(t, "GHSA-a", "2.4", "")
	newC := mavenRecordJSON(t, "GHSA-c", "4.0", "")
	newCSV := "2026-01-03T00:00:00Z,GHSA-c\n2026-01-02T12:00:00Z,GHSA-a\n2026-01-01T00:00:00Z,GHSA-b\n"

	run := func(fullDiff bool) string {
		state := &updateServerState{
			csv:     initCSV,
			records: initial,
			allZip:  initZip,
		}
		server := httptest.NewServer(state)
		defer server.Close()
		dir := t.TempDir()
		if _, err := UpdateEcosystem("maven", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}}); err != nil {
			t.Fatal(err)
		}
		state.set(map[string][]byte{
			"GHSA-a": updatedA,
			"GHSA-b": initial["GHSA-b"],
			"GHSA-c": newC,
		}, newCSV)
		res, err := UpdateEcosystem("maven", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}, ForceDiff: fullDiff})
		if err != nil {
			t.Fatal(err)
		}
		wantMode := "incremental"
		if fullDiff {
			wantMode = "full_diff"
		}
		if res.Mode != wantMode || res.Added != 1 || res.Updated != 1 || res.Removed != 0 {
			t.Fatalf("%s result: %+v", wantMode, res)
		}
		db, err := sql.Open("sqlite", sqliteReadOnlyDSN(filepath.Join(dir, "maven.sqlite")))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		rows, err := db.Query("SELECT id, modified FROM records ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for rows.Next() {
			var id, modified string
			if err := rows.Scan(&id, &modified); err != nil {
				t.Fatal(err)
			}
			b.WriteString(id + "=" + modified + ";")
		}
		rows.Close()
		vrows, err := db.Query("SELECT pkg, osv_id, entry FROM vulns ORDER BY pkg, osv_id, entry")
		if err != nil {
			t.Fatal(err)
		}
		for vrows.Next() {
			var pkg, id, entry string
			if err := vrows.Scan(&pkg, &id, &entry); err != nil {
				t.Fatal(err)
			}
			b.WriteString(pkg + "|" + id + "|" + entry + ";")
		}
		vrows.Close()
		return b.String()
	}
	light := run(false)
	full := run(true)
	if light != full {
		t.Fatalf("record/vuln sets differ\nlight: %s\nfull:  %s", light, full)
	}
}

func TestFullUpdateRejectsUnsafeZipAndHTTPErrors(t *testing.T) {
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
			if strings.HasSuffix(r.URL.Path, "/modified_id.csv") {
				_, _ = w.Write([]byte("2026-01-01T00:00:00Z,GHSA-valid\n"))
				return
			}
			_, _ = w.Write(payload)
		}))
		dir := t.TempDir()
		_, err := UpdateEcosystem("npm", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}})
		server.Close()
		if err == nil || !strings.Contains(err.Error(), "unsafe zip entry") {
			t.Fatalf("entry %q: expected unsafe zip entry error, got %v", entry, err)
		}
		matches, _ := filepath.Glob(filepath.Join(dir, "*.sqlite"))
		if len(matches) > 0 {
			t.Fatalf("entry %q: database should not be written: %v", entry, matches)
		}
	}

	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	_, err := UpdateEcosystem("npm", UpdateOptions{DataDir: t.TempDir(), BaseURL: notFound.URL, Client: notFound.Client(), Out: &bytes.Buffer{}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("err = %v", err)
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

func TestVersion2FileIsUnpreparedAndUpdateRebuildsV3(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	path := filepath.Join(dir, "maven.sqlite")
	db, err := sql.Open("sqlite", sqliteWritableDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE records (id TEXT PRIMARY KEY, modified TEXT NOT NULL, raw BLOB NOT NULL);
		CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
		INSERT INTO meta (key, value) VALUES ('format_version', '2'), ('record_count', '1');
		INSERT INTO records (id, modified, raw) VALUES ('GHSA-old', '2026-01-01T00:00:00Z', '{}');
	`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if DataAvailable("maven") {
		t.Fatal("format_version=2 file must be treated as unprepared")
	}
	if status := DataStatusFor("maven"); status.Readable {
		t.Fatalf("v2 status should not be readable: %+v", status)
	}

	record := mavenRecordJSON(t, "GHSA-new", "2.0", "")
	zip := makeZipBytes(t, map[string]string{"GHSA-new.json": string(record)})
	state := &updateServerState{
		csv:     "2026-01-02T00:00:00Z,GHSA-new\n",
		records: map[string][]byte{"GHSA-new": record},
		allZip:  zip,
	}
	server := httptest.NewServer(state)
	defer server.Close()
	res, err := UpdateEcosystem("maven", UpdateOptions{DataDir: dir, BaseURL: server.URL, Client: server.Client(), Out: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != "full" || res.Records != 1 || state.allCount() != 1 {
		t.Fatalf("v2 should trigger full rebuild: %+v all=%d", res, state.allCount())
	}
	if !DataAvailable("maven") {
		t.Fatal("rebuilt file should be v3 and available")
	}
	records := dataRecords(t, dir, "maven")
	if len(records) != 1 || records["GHSA-new"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("rebuilt records: %+v", records)
	}
	check, err := sql.Open("sqlite", sqliteReadOnlyDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var version string
	if err := check.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&version); err != nil || version != "3" {
		t.Fatalf("format_version=%q err=%v", version, err)
	}
}
