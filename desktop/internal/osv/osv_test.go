package osv

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/sbom"
)

func lodashRecord() map[string]any {
	return map[string]any{
		"schema_version": "1.6.0",
		"id":             "GHSA-test-lodash",
		"summary":        "Prototype pollution in lodash",
		"severity": []any{
			map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"},
		},
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
				"ranges": []any{
					map[string]any{
						"type": "SEMVER",
						"events": []any{
							map[string]any{"introduced": "0"},
							map[string]any{"fixed": "4.17.21"},
						},
					},
				},
			},
		},
		"references":        []any{map[string]any{"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-test-lodash"}},
		"database_specific": map[string]any{"severity": "HIGH"},
	}
}

func vueRecord() map[string]any {
	return map[string]any{
		"id":      "GHSA-test-vue",
		"summary": "XSS in vue server renderer",
		"affected": []any{
			map[string]any{
				"package":  map[string]any{"ecosystem": "npm", "name": "vue"},
				"versions": []any{"3.5.41"},
				"ranges": []any{
					map[string]any{
						"type": "SEMVER",
						"events": []any{
							map[string]any{"introduced": "3.0.0"},
							map[string]any{"fixed": "3.5.42"},
						},
					},
				},
			},
		},
		"references":        []any{map[string]any{"type": "WEB", "url": "https://github.com/advisories/GHSA-test-vue"}},
		"database_specific": map[string]any{"severity": "MODERATE"},
	}
}

func lastAffectedRecord() map[string]any {
	return map[string]any{
		"id":      "GHSA-test-last-affected",
		"summary": "Open range with last_affected",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "npm", "name": "left-pad"},
				"ranges": []any{
					map[string]any{
						"type": "SEMVER",
						"events": []any{
							map[string]any{"introduced": "1.0.0"},
							map[string]any{"last_affected": "1.2.0"},
						},
					},
				},
			},
		},
		"references": []any{},
	}
}

func flaskRecord() map[string]any {
	return map[string]any{
		"id":      "PYSEC-test-flask",
		"summary": "Flask issue",
		"severity": []any{
			map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		},
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "PyPI", "name": "flask"},
				"ranges": []any{
					map[string]any{
						"type": "ECOSYSTEM",
						"events": []any{
							map[string]any{"introduced": "0"},
							map[string]any{"fixed": "3.1.0"},
						},
					},
				},
			},
		},
		"references": []any{map[string]any{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/PYSEC-test-flask"}},
	}
}

func requestsGitRecord() map[string]any {
	return map[string]any{
		"id":      "PYSEC-test-git-range",
		"summary": "Only a GIT range should never match versions",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "PyPI", "name": "requests"},
				"ranges": []any{
					map[string]any{
						"type": "GIT",
						"events": []any{
							map[string]any{"introduced": "0"},
							map[string]any{"fixed": "abcdef1234567890abcdef1234567890abcdef12"},
						},
					},
				},
			},
		},
	}
}

type osvFixture struct {
	snapshotDir string
	indexDir    string
}

func writeSnapshot(t *testing.T) osvFixture {
	t.Helper()
	base := t.TempDir()
	snapshot := filepath.Join(base, "osv-snapshot")
	index := filepath.Join(base, "osv-index")
	dirs := map[string][]map[string]any{
		"npm":  {lodashRecord(), vueRecord(), lastAffectedRecord()},
		"PyPI": {flaskRecord(), requestsGitRecord()},
	}
	for eco, records := range dirs {
		dir := filepath.Join(snapshot, eco)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			raw, _ := json.Marshal(record)
			if err := os.WriteFile(filepath.Join(dir, record["id"].(string)+".json"), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(index, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OSV_SNAPSHOT_DIR", snapshot)
	t.Setenv("OSV_INDEX_DIR", index)
	return osvFixture{snapshotDir: snapshot, indexDir: index}
}

func writeIndex(t *testing.T, fixture osvFixture) {
	t.Helper()
	records := map[string][]map[string]any{
		"npm":  {lodashRecord(), vueRecord(), lastAffectedRecord()},
		"pypi": {flaskRecord(), requestsGitRecord()},
	}
	for ecosystem, list := range records {
		buildTestIndex(t, ecosystem, list, IndexPath(ecosystem))
	}
}

// buildTestIndex writes the same meta + vulns layout as the Python
// build_osv_index.py script.
func buildTestIndex(t *testing.T, ecosystemID string, records []map[string]any, outPath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(outPath))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
	`); err != nil {
		t.Fatal(err)
	}
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		t.Fatalf("unknown ecosystem %s", ecosystemID)
	}
	osvEco := eco.OSVName()
	for _, record := range records {
		id, _ := record["id"].(string)
		summary, _ := record["summary"].(string)
		severity := SeverityFromRecord(record)
		url := "https://osv.dev/vulnerability/" + id
		if refs, ok := record["references"].([]any); ok {
			for _, rawRef := range refs {
				if ref, ok := rawRef.(map[string]any); ok {
					if u, ok := ref["url"].(string); ok && u != "" {
						url = u
						break
					}
				}
			}
		}
		grouped := map[string]map[string][]any{}
		if affectedList, ok := record["affected"].([]any); ok {
			for _, rawAffected := range affectedList {
				affected, ok := rawAffected.(map[string]any)
				if !ok {
					continue
				}
				pkg, _ := affected["package"].(map[string]any)
				if pkg == nil {
					continue
				}
				ecoName, _ := pkg["ecosystem"].(string)
				if !eco.MatchOSV(ecoName) {
					continue
				}
				name, _ := pkg["name"].(string)
				name = eco.Normalize(name)
				if name == "" {
					continue
				}
				slot := grouped[name]
				if slot == nil {
					slot = map[string][]any{"r": {}, "v": {}}
					grouped[name] = slot
				}
				if ranges, ok := affected["ranges"].([]any); ok {
					for _, rawRange := range ranges {
						rng, ok := rawRange.(map[string]any)
						if !ok {
							continue
						}
						var events []string
						if rawEvents, ok := rng["events"].([]any); ok {
							for _, rawEvent := range rawEvents {
								event, ok := rawEvent.(map[string]any)
								if !ok {
									continue
								}
								if v, ok := event["introduced"]; ok {
									events = append(events, "i:"+v.(string))
								} else if v, ok := event["fixed"]; ok {
									events = append(events, "f:"+v.(string))
								} else if v, ok := event["last_affected"]; ok {
									events = append(events, "l:"+v.(string))
								} else if v, ok := event["limit"]; ok {
									events = append(events, "m:"+v.(string))
								}
							}
						}
						if len(events) > 0 {
							typ, _ := rng["type"].(string)
							if typ == "" {
								typ = "ECOSYSTEM"
							}
							slot["r"] = append(slot["r"], []any{typ, events})
						}
					}
				}
				if versions, ok := affected["versions"].([]any); ok {
					for _, v := range versions {
						slot["v"] = append(slot["v"], v)
					}
				}
			}
		}
		for name, slot := range grouped {
			entry := map[string]any{"s": summary, "sev": severity, "u": url}
			if len(slot["r"]) > 0 {
				entry["r"] = slot["r"]
			}
			if len(slot["v"]) > 0 {
				entry["v"] = slot["v"]
			}
			payload, _ := json.Marshal(entry)
			if _, err := db.Exec("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", name, id, string(payload)); err != nil {
				t.Fatal(err)
			}
		}
	}
	meta := map[string]string{
		"format_version": IndexFormatVersion,
		"ecosystem":      ecosystemID,
		"osv_ecosystem":  osvEco,
	}
	for key, value := range meta {
		if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, value); err != nil {
			t.Fatal(err)
		}
	}
}

func hitKey(h Hit) string {
	return h.ComponentName + "@" + h.ComponentVersion + "@" + h.OsvID
}

func TestMatchUsesIndex(t *testing.T) {
	fixture := writeSnapshot(t)
	writeIndex(t, fixture)

	hits, err := MatchComponents([]sbom.Component{
		{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"},
		{Name: "vue", Version: "3.5.41", Ecosystem: "npm"},
		{Name: "vue", Version: "3.5.42", Ecosystem: "npm"},
		{Name: "flask", Version: "3.0.3", Ecosystem: "pypi"},
		{Name: "Flask", Version: "3.1.0", Ecosystem: "pypi"},
		{Name: "typing_extensions", Version: "4.5.0", Ecosystem: "pypi"},
		{Name: "requests", Version: "2.31.0", Ecosystem: "pypi"},
	})
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]Hit{}
	for _, h := range hits {
		byKey[hitKey(h)] = h
	}
	want := []string{
		"lodash@4.17.20@GHSA-test-lodash",
		"vue@3.5.41@GHSA-test-vue",
		"flask@3.0.3@PYSEC-test-flask",
	}
	if len(byKey) != len(want) {
		t.Fatalf("got %v", byKey)
	}
	for _, key := range want {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing %s in %v", key, byKey)
		}
	}

	lodash := byKey["lodash@4.17.20@GHSA-test-lodash"]
	if lodash.Severity != "high" || lodash.FixedVersion == nil || *lodash.FixedVersion != "4.17.21" {
		t.Fatalf("lodash hit: %+v", lodash)
	}
	if lodash.OsvURL == nil || *lodash.OsvURL != "https://github.com/advisories/GHSA-test-lodash" {
		t.Fatalf("lodash url: %v", lodash.OsvURL)
	}
	vue := byKey["vue@3.5.41@GHSA-test-vue"]
	if vue.Severity != "moderate" || vue.FixedVersion == nil || *vue.FixedVersion != "3.5.42" {
		t.Fatalf("vue hit: %+v", vue)
	}
	flask := byKey["flask@3.0.3@PYSEC-test-flask"]
	if flask.Severity != "critical" || flask.FixedVersion == nil || *flask.FixedVersion != "3.1.0" {
		t.Fatalf("flask hit: %+v", flask)
	}
}

func TestMatchFallsBackToRawSnapshot(t *testing.T) {
	writeSnapshot(t)
	if _, err := os.Stat(IndexPath("npm")); err == nil {
		t.Fatal("index should not exist")
	}
	hits, err := MatchComponents([]sbom.Component{
		{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"},
		{Name: "left-pad", Version: "1.2.0", Ecosystem: "npm"},
		{Name: "left-pad", Version: "1.2.1", Ecosystem: "npm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[hitKey(h)] = true
	}
	want := map[string]bool{
		"lodash@4.17.20@GHSA-test-lodash":        true,
		"left-pad@1.2.0@GHSA-test-last-affected": true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for key := range want {
		if !got[key] {
			t.Fatalf("missing %s in %v", key, got)
		}
	}
}

func TestStaleIndexFormatIsIgnored(t *testing.T) {
	fixture := writeSnapshot(t)
	writeIndex(t, fixture)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(IndexPath("npm")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE meta SET value = '0' WHERE key = 'format_version'"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	hits, err := MatchComponents([]sbom.Component{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].OsvID != "GHSA-test-lodash" {
		t.Fatalf("got %+v", hits)
	}
}

func TestSnapshotAvailableRequiresReadableIndexOrRawDir(t *testing.T) {
	fixture := writeSnapshot(t)
	writeIndex(t, fixture)
	if !SnapshotAvailable("npm") {
		t.Fatal("npm should be available from index")
	}
	gone := filepath.Join(t.TempDir(), "gone")
	t.Setenv("OSV_SNAPSHOT_DIR", gone)
	t.Setenv("OSV_INDEX_DIR", fixture.indexDir)
	if !SnapshotAvailable("npm") || !SnapshotAvailable("pypi") {
		t.Fatal("index alone should make both available")
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(IndexPath("npm")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE meta SET value = '0' WHERE key = 'format_version'"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if SnapshotAvailable("npm") {
		t.Fatal("stale npm index should not count as available")
	}
	if !SnapshotAvailable("pypi") {
		t.Fatal("pypi should still be available")
	}
}

func TestMissingSnapshotAndIndexReturnsNoHits(t *testing.T) {
	base := t.TempDir()
	t.Setenv("OSV_SNAPSHOT_DIR", filepath.Join(base, "missing"))
	t.Setenv("OSV_INDEX_DIR", filepath.Join(base, "missing-index"))
	hits, err := MatchComponents([]sbom.Component{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("got %+v", hits)
	}
}

func TestPyPINameNormalization(t *testing.T) {
	cases := map[string][2]string{
		"pypi": {"Typing_Extensions", "typing-extensions"},
		"npm":  {"@Vue/Core", "@vue/core"},
	}
	for eco, pair := range cases {
		if got := NormalizeName(eco, pair[0]); got != pair[1] {
			t.Fatalf("%s %s: got %s", eco, pair[0], got)
		}
	}
	if got := NormalizeName("pypi", "zope.interface"); got != "zope-interface" {
		t.Fatalf("zope: %s", got)
	}
	if got := NormalizeName("pypi", "a__b..c"); got != "a-b-c" {
		t.Fatalf("a__b..c: %s", got)
	}
}

func fixedValue(fixed *string) string {
	if fixed == nil {
		return "<nil>"
	}
	return *fixed
}

func TestSemverRangeBoundaries(t *testing.T) {
	ranges := []Range{{Type: "SEMVER", Events: []string{"i:0", "f:1.0.0"}}}
	cases := []struct {
		version  string
		affected bool
		fixed    string
	}{
		{"0.9.9", true, "1.0.0"},
		{"1.0.0-rc.1", true, "1.0.0"},
		{"1.0.0", false, "<nil>"},
		{"1.0.1", false, "<nil>"},
	}
	for _, tc := range cases {
		affected, fixed := Match(tc.version, "npm", ranges, nil)
		if affected != tc.affected || fixedValue(fixed) != tc.fixed {
			t.Fatalf("%s: got (%v, %s), want (%v, %s)", tc.version, affected, fixedValue(fixed), tc.affected, tc.fixed)
		}
	}
}

func TestMultipleSpansPickNearestFix(t *testing.T) {
	ranges := []Range{{Type: "SEMVER", Events: []string{"i:1.0.0", "f:1.2.0", "i:2.0.0", "f:2.1.0"}}}
	cases := []struct {
		version  string
		affected bool
		fixed    string
	}{
		{"1.1.0", true, "1.2.0"},
		{"1.2.0", false, "<nil>"},
		{"2.0.5", true, "2.1.0"},
		{"2.2.0", false, "<nil>"},
		{"0.9.0", false, "<nil>"},
	}
	for _, tc := range cases {
		affected, fixed := Match(tc.version, "npm", ranges, nil)
		if affected != tc.affected || fixedValue(fixed) != tc.fixed {
			t.Fatalf("%s: got (%v, %s), want (%v, %s)", tc.version, affected, fixedValue(fixed), tc.affected, tc.fixed)
		}
	}
}

func TestOpenEndedRangeHasNoFix(t *testing.T) {
	ranges := []Range{{Type: "ECOSYSTEM", Events: []string{"i:2.0.0"}}}
	if affected, fixed := Match("2.5.0", "pypi", ranges, nil); !affected || fixed != nil {
		t.Fatalf("2.5.0: %v %v", affected, fixed)
	}
	if affected, fixed := Match("1.9.9", "pypi", ranges, nil); affected || fixed != nil {
		t.Fatalf("1.9.9: %v %v", affected, fixed)
	}
}

func TestLastAffectedIsInclusiveAndGitRangesAreSkipped(t *testing.T) {
	lastRanges := []Range{{Type: "SEMVER", Events: []string{"i:1.0.0", "l:1.2.0"}}}
	if affected, fixed := Match("1.2.0", "npm", lastRanges, nil); !affected || fixed != nil {
		t.Fatalf("1.2.0: %v %v", affected, fixed)
	}
	if affected, fixed := Match("1.2.1", "npm", lastRanges, nil); affected || fixed != nil {
		t.Fatalf("1.2.1: %v %v", affected, fixed)
	}
	gitRanges := []Range{{Type: "GIT", Events: []string{"i:0", "f:deadbeef"}}}
	if affected, fixed := Match("2.31.0", "pypi", gitRanges, nil); affected || fixed != nil {
		t.Fatalf("git: %v %v", affected, fixed)
	}
}

func TestLimitIsExclusiveUpperBound(t *testing.T) {
	ranges := []Range{{Type: "ECOSYSTEM", Events: []string{"i:1.0.0", "m:2.0.0"}}}
	if affected, fixed := Match("1.5.0", "pypi", ranges, nil); !affected || fixed != nil {
		t.Fatalf("1.5.0: %v %v", affected, fixed)
	}
	if affected, fixed := Match("2.0.0", "pypi", ranges, nil); affected || fixed != nil {
		t.Fatalf("2.0.0: %v %v", affected, fixed)
	}
}

func TestVersionsListMatchesAndStillReportsFix(t *testing.T) {
	ranges := []Range{{Type: "SEMVER", Events: []string{"i:1.0.0", "f:1.5.0"}}}
	affected, fixed := Match("1.2.0", "npm", ranges, []string{"1.2.0"})
	if !affected || fixedValue(fixed) != "1.5.0" {
		t.Fatalf("got %v %s", affected, fixedValue(fixed))
	}
	affected, fixed = Match("1.6.0", "npm", nil, []string{"1.2.0"})
	if affected || fixed != nil {
		t.Fatalf("got %v %v", affected, fixed)
	}
}

func TestPyPIPEP440PrereleaseOrdering(t *testing.T) {
	ranges := []Range{{Type: "ECOSYSTEM", Events: []string{"i:1.0.0", "f:1.0.1"}}}
	affected, fixed := Match("1.0.1rc1", "pypi", ranges, nil)
	if !affected || fixedValue(fixed) != "1.0.1" {
		t.Fatalf("got %v %s", affected, fixedValue(fixed))
	}
}

func TestSeverityPrefersDatabaseSpecificThenCVSS(t *testing.T) {
	if got := SeverityFromRecord(map[string]any{"database_specific": map[string]any{"severity": "MODERATE"}}); got != "moderate" {
		t.Fatalf("db specific: %s", got)
	}
	if got := SeverityFromRecord(map[string]any{
		"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
	}); got != "critical" {
		t.Fatalf("v3: %s", got)
	}
	if got := SeverityFromRecord(map[string]any{
		"severity": []any{map[string]any{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}},
	}); got != "high" {
		t.Fatalf("v4: %s", got)
	}
	if got := SeverityFromRecord(map[string]any{
		"severity": []any{map[string]any{"type": "CVSS_V3", "score": "not-a-vector"}},
	}); got != "unknown" {
		t.Fatalf("invalid: %s", got)
	}
	if got := SeverityFromRecord(map[string]any{}); got != "unknown" {
		t.Fatalf("empty: %s", got)
	}
	if got := SeverityFromRecord(map[string]any{
		"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}},
	}); got != "unknown" {
		t.Fatalf("none: %s", got)
	}
}
