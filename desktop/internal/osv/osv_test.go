package osv

import (
	"database/sql"
	"fmt"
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

func writeTestData(t *testing.T, ecosystemID, outPath string, records []map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(outPath))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(dataSchema); err != nil {
		t.Fatal(err)
	}
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		t.Fatalf("unknown ecosystem %s", ecosystemID)
	}
	entryCount := 0
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, record := range records {
		id, _ := record["id"].(string)
		if _, err := tx.Exec("INSERT INTO records (id, modified) VALUES (?, ?)", id, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		rows, err := recordRows(ecosystemID, record, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if _, err := tx.Exec("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", row[0], row[1], row[2]); err != nil {
				t.Fatal(err)
			}
			entryCount++
		}
	}
	meta := map[string]string{
		"format_version": IndexFormatVersion,
		"ecosystem":      ecosystemID,
		"osv_ecosystem":  eco.OSVName(),
		"record_count":   fmt.Sprint(len(records)),
		"entry_count":    fmt.Sprint(entryCount),
	}
	for key, value := range meta {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func writeTestDataDir(t *testing.T) {
	t.Helper()
	base := t.TempDir()
	t.Setenv("OSV_DATA_DIR", base)
	writeTestData(t, "npm", DataPath("npm"), []map[string]any{lodashRecord(), vueRecord(), lastAffectedRecord()})
	writeTestData(t, "pypi", DataPath("pypi"), []map[string]any{flaskRecord(), requestsGitRecord()})
}
func hitKey(h Hit) string {
	return h.ComponentName + "@" + h.ComponentVersion + "@" + h.OsvID
}

func TestMatchUsesIndex(t *testing.T) {
	writeTestDataDir(t)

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

func TestStaleDataFormatIsIgnored(t *testing.T) {
	writeTestDataDir(t)
	db, err := sql.Open("sqlite", sqliteWritableDSN(DataPath("npm")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE meta SET value = '1' WHERE key = 'format_version'"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	hits, err := MatchComponents([]sbom.Component{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("stale format should be ignored, got %+v", hits)
	}
}

func TestDataAvailableRequiresReadableDatabase(t *testing.T) {
	writeTestDataDir(t)
	if !DataAvailable("npm") {
		t.Fatal("npm should be available")
	}
	db, err := sql.Open("sqlite", sqliteWritableDSN(DataPath("npm")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE meta SET value = '1' WHERE key = 'format_version'"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if DataAvailable("npm") {
		t.Fatal("stale npm database should not count as available")
	}
	if !DataAvailable("pypi") {
		t.Fatal("pypi should still be available")
	}
}

func TestMissingDataReturnsNoHits(t *testing.T) {
	base := t.TempDir()
	t.Setenv("OSV_DATA_DIR", filepath.Join(base, "missing"))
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
