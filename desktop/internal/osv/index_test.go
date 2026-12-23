package osv

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sbom-impact/desktop/internal/sbom"
)

func TestBuildIndexLayoutAndReadableByMatcher(t *testing.T) {
	fixture := writeSnapshot(t)
	indexDir := t.TempDir()
	npmOut := filepath.Join(indexDir, "npm.sqlite")
	pypiOut := filepath.Join(indexDir, "pypi.sqlite")

	stats, err := BuildIndex("npm", fixture.snapshotDir, npmOut, true)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Records != 3 || stats.Entries != 3 || stats.Packages != 3 || stats.Files != 3 || stats.Skipped {
		t.Fatalf("npm stats: %+v", stats)
	}
	pypiStats, err := BuildIndex("pypi", fixture.snapshotDir, pypiOut, true)
	if err != nil {
		t.Fatal(err)
	}
	if pypiStats.Records != 2 || pypiStats.Entries != 2 || pypiStats.Packages != 2 || pypiStats.Files != 2 {
		t.Fatalf("pypi stats: %+v", pypiStats)
	}

	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(npmOut)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	meta := map[string]string{}
	rows, err := db.Query("SELECT key, value FROM meta")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		meta[k] = v
	}
	rows.Close()
	for key, want := range map[string]string{
		"format_version": "1",
		"ecosystem":      "npm",
		"osv_ecosystem":  "npm",
		"record_count":   "3",
		"entry_count":    "3",
		"package_count":  "3",
	} {
		if meta[key] != want {
			t.Fatalf("meta[%s] = %q, want %q (all: %v)", key, meta[key], want, meta)
		}
	}
	pkgs := map[string]bool{}
	rows, err = db.Query("SELECT DISTINCT pkg FROM vulns")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var pkg string
		if err := rows.Scan(&pkg); err != nil {
			t.Fatal(err)
		}
		pkgs[pkg] = true
	}
	rows.Close()
	for _, pkg := range []string{"lodash", "vue", "left-pad"} {
		if !pkgs[pkg] {
			t.Fatalf("missing pkg %s in %v", pkg, pkgs)
		}
	}

	var payload string
	if err := db.QueryRow("SELECT entry FROM vulns WHERE pkg = 'lodash' AND osv_id = 'GHSA-test-lodash'").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var entry struct {
		S   string `json:"s"`
		Sev string `json:"sev"`
		U   string `json:"u"`
		R   []any  `json:"r"`
		V   []any  `json:"v"`
	}
	if err := json.Unmarshal([]byte(payload), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.S != "Prototype pollution in lodash" || entry.Sev != "high" || entry.U != "https://github.com/advisories/GHSA-test-lodash" {
		t.Fatalf("entry: %+v", entry)
	}
	if len(entry.R) != 1 || len(entry.V) != 0 {
		t.Fatalf("entry ranges/versions: %s", payload)
	}
	db.Close()

	// The built index alone must satisfy matching, without the raw snapshot.
	t.Setenv("OSV_SNAPSHOT_DIR", filepath.Join(t.TempDir(), "gone"))
	t.Setenv("OSV_INDEX_DIR", indexDir)
	hits, err := MatchComponents([]sbom.Component{
		{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"},
		{Name: "vue", Version: "3.5.41", Ecosystem: "npm"},
		{Name: "flask", Version: "3.0.3", Ecosystem: "pypi"},
		{Name: "left-pad", Version: "1.2.0", Ecosystem: "npm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[hitKey(h)] = true
	}
	want := []string{
		"lodash@4.17.20@GHSA-test-lodash",
		"vue@3.5.41@GHSA-test-vue",
		"flask@3.0.3@PYSEC-test-flask",
		"left-pad@1.2.0@GHSA-test-last-affected",
	}
	if len(got) != len(want) {
		t.Fatalf("hits: %v", got)
	}
	for _, key := range want {
		if !got[key] {
			t.Fatalf("missing hit %s in %v", key, got)
		}
	}
}

func TestBuildIndexSkipsForeignEcosystemRecords(t *testing.T) {
	snapshot := filepath.Join(t.TempDir(), "snap")
	npmDir := filepath.Join(snapshot, "npm")
	if err := os.MkdirAll(npmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	record := map[string]any{
		"id": "GHSA-foreign",
		"affected": []any{
			map[string]any{"package": map[string]any{"ecosystem": "PyPI", "name": "flask"}, "ranges": []any{}},
			map[string]any{
				"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
				"ranges": []any{
					map[string]any{"type": "SEMVER", "events": []any{map[string]any{"introduced": "0"}}},
				},
			},
		},
	}
	raw, _ := json.Marshal(record)
	if err := os.WriteFile(filepath.Join(npmDir, "GHSA-foreign.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "index", "npm.sqlite")
	stats, err := BuildIndex("npm", snapshot, out, true)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Records != 1 || stats.Entries != 1 || stats.Packages != 1 {
		t.Fatalf("stats: %+v", stats)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(out)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pkg string
	if err := db.QueryRow("SELECT pkg FROM vulns").Scan(&pkg); err != nil {
		t.Fatal(err)
	}
	if pkg != "lodash" {
		t.Fatalf("pkg = %s", pkg)
	}
}

func TestBuildIndexIdempotentWithoutForceAndForceRebuilds(t *testing.T) {
	fixture := writeSnapshot(t)
	out := filepath.Join(t.TempDir(), "index", "npm.sqlite")
	first, err := BuildIndex("npm", fixture.snapshotDir, out, false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Records != 3 || first.Skipped {
		t.Fatalf("first: %+v", first)
	}
	second, err := BuildIndex("npm", fixture.snapshotDir, out, false)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Skipped || second.Records != 0 {
		t.Fatalf("second: %+v", second)
	}
	third, err := BuildIndex("npm", fixture.snapshotDir, out, true)
	if err != nil {
		t.Fatal(err)
	}
	if third.Skipped || third.Records != 3 {
		t.Fatalf("third: %+v", third)
	}
}

func TestBuildIndexErrors(t *testing.T) {
	base := t.TempDir()
	if _, err := BuildIndex("npm", filepath.Join(base, "missing"), filepath.Join(base, "out.sqlite"), true); err == nil || !strings.Contains(err.Error(), "OSV snapshot directory not found") {
		t.Fatalf("missing dir: %v", err)
	}
	empty := filepath.Join(base, "empty")
	if err := os.MkdirAll(filepath.Join(empty, "npm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex("npm", empty, filepath.Join(base, "out.sqlite"), true); err == nil || !strings.Contains(err.Error(), "No OSV JSON files") {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := BuildIndex("cargo", base, filepath.Join(base, "out.sqlite"), true); err == nil || !strings.Contains(err.Error(), "unsupported ecosystem") {
		t.Fatalf("ecosystem: %v", err)
	}
}
