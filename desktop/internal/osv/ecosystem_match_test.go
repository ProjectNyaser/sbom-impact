package osv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sbom-impact/desktop/internal/sbom"
)

func writeRawRecord(t *testing.T, snapshotDir, osvDir, filename string, record map[string]any) {
	t.Helper()
	dir := filepath.Join(snapshotDir, osvDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPackagistPrefixedRecordBuildAndMatch(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	indexDir := filepath.Join(base, "osv-index")
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", indexDir)
	record := map[string]any{
		"id":      "GHSA-drupal-test",
		"summary": "Drupal core issue",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Packagist:https://packages.drupal.org/8", "name": "Drupal/Core"},
				"ranges": []any{
					map[string]any{"type": "ECOSYSTEM", "events": []any{
						map[string]any{"introduced": "0"},
						map[string]any{"fixed": "9.5.1"},
					}},
				},
			},
		},
	}
	writeRawRecord(t, snapshot, "Packagist", "GHSA-drupal-test.json", record)

	stats, err := BuildIndex("packagist", snapshot, IndexPath("packagist"), true)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Records != 1 || stats.Entries != 1 {
		t.Fatalf("stats: %+v", stats)
	}
	info := IndexStatusFor("packagist")
	if !info.Readable || info.Records != 1 || info.Entries != 1 {
		t.Fatalf("index status: %+v", info)
	}
	db := OpenIndexForRead("packagist")
	if db == nil {
		t.Fatal("index should open")
	}
	var osvEco string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'osv_ecosystem'").Scan(&osvEco); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if osvEco != "Packagist" {
		t.Fatalf("osv_ecosystem = %q", osvEco)
	}

	hits, err := MatchComponents([]sbom.Component{{Name: "drupal/core", Version: "9.5.0", Ecosystem: "packagist"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].OsvID != "GHSA-drupal-test" || hits[0].FixedVersion == nil || *hits[0].FixedVersion != "9.5.1" {
		t.Fatalf("hits: %+v", hits)
	}
}

func TestMavenMatchingUsesEcosystemComparator(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	indexDir := filepath.Join(base, "osv-index")
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", indexDir)
	record := map[string]any{
		"id":      "GHSA-maven-test",
		"summary": "Maven issue",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "org.example:demo"},
				"ranges": []any{
					map[string]any{"type": "ECOSYSTEM", "events": []any{
						map[string]any{"introduced": "1.0-alpha"},
						map[string]any{"fixed": "1.0"},
					}},
				},
			},
		},
	}
	writeRawRecord(t, snapshot, "Maven", "GHSA-maven-test.json", record)
	if _, err := BuildIndex("maven", snapshot, IndexPath("maven"), true); err != nil {
		t.Fatal(err)
	}
	hits, err := MatchComponents([]sbom.Component{
		{Name: "org.example:demo", Version: "1.0-rc", Ecosystem: "maven"},
		{Name: "org.example:demo", Version: "1.0", Ecosystem: "maven"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].ComponentVersion != "1.0-rc" || hits[0].FixedVersion == nil || *hits[0].FixedVersion != "1.0" {
		t.Fatalf("hits: %+v", hits)
	}
}
