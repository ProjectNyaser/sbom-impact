package osv

import (
	"database/sql"
	"testing"

	"sbom-impact/desktop/internal/sbom"
)

func TestPackagistPrefixedRecordMatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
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
	writeTestData(t, "packagist", DataPath("packagist"), []map[string]any{record})

	status := DataStatusFor("packagist")
	if !status.Readable || status.Records != 1 || status.Entries != 1 {
		t.Fatalf("data status: %+v", status)
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(DataPath("packagist")))
	if err != nil {
		t.Fatal(err)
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
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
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
	writeTestData(t, "maven", DataPath("maven"), []map[string]any{record})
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
