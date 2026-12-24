package osv

import (
	"testing"

	"sbom-impact/internal/sbom"
)

func maliciousVersionRecord() map[string]any {
	return map[string]any{
		"id":      "MAL-test-evil-pkg",
		"summary": "Malicious code in evil-pkg (npm)",
		"affected": []any{
			map[string]any{
				"package":  map[string]any{"ecosystem": "npm", "name": "evil-pkg"},
				"versions": []any{"1.0.0"},
			},
		},
		"references": []any{map[string]any{"type": "WEB", "url": "https://example.test/mal/evil-pkg"}},
		"database_specific": map[string]any{
			"malicious-packages-origins": []any{map[string]any{"source": "test"}},
		},
	}
}

func maliciousRangeRecord() map[string]any {
	return map[string]any{
		"id":      "MAL-test-evil-all",
		"summary": "Malicious code in evil-all (npm)",
		"affected": []any{
			map[string]any{
				"package": map[string]any{"ecosystem": "npm", "name": "evil-all"},
				"ranges": []any{
					map[string]any{
						"type":   "SEMVER",
						"events": []any{map[string]any{"introduced": "0"}},
					},
				},
			},
		},
	}
}

func TestMatchMarksMaliciousRecords(t *testing.T) {
	base := t.TempDir()
	t.Setenv("OSV_DATA_DIR", base)
	writeTestData(t, "npm", DataPath("npm"), []map[string]any{maliciousVersionRecord(), maliciousRangeRecord()})

	hits, err := MatchComponents([]sbom.Component{
		{Name: "evil-pkg", Version: "1.0.0", Ecosystem: "npm"},
		{Name: "evil-pkg", Version: "1.0.1", Ecosystem: "npm"},
		{Name: "evil-all", Version: "9.9.9", Ecosystem: "npm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]Hit{}
	for _, hit := range hits {
		byKey[hitKey(hit)] = hit
	}
	if len(byKey) != 2 {
		t.Fatalf("got %d hits, want 2: %+v", len(byKey), hits)
	}
	for _, key := range []string{
		"evil-pkg@1.0.0@MAL-test-evil-pkg",
		"evil-all@9.9.9@MAL-test-evil-all",
	} {
		hit, ok := byKey[key]
		if !ok {
			t.Fatalf("missing %s in %v", key, byKey)
		}
		if hit.Severity != MaliciousSeverity {
			t.Fatalf("%s severity = %q, want %q", key, hit.Severity, MaliciousSeverity)
		}
		if hit.FixedVersion != nil {
			t.Fatalf("%s fixed = %v, want nil", key, *hit.FixedVersion)
		}
	}
}

func TestIsMaliciousID(t *testing.T) {
	if !IsMaliciousID("MAL-2026-1") {
		t.Fatal("MAL- id should be malicious")
	}
	if IsMaliciousID("GHSA-xxxx-yyyy-zzzz") || IsMaliciousID("CVE-2026-1") {
		t.Fatal("vulnerability ids should not be malicious")
	}
}
