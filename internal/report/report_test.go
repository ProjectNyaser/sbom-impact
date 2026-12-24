package report

import (
	"path/filepath"
	"testing"

	"sbom-impact/internal/store"
)

func strPtr(v string) *string { return &v }

func TestImpactReportSeparatesMaliciousPackages(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p, err := st.CreateProject("demo", `C:\demo`, "npm")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.CreateSnapshot(p.ID, "success", []byte("[]"), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	high := "high"
	unknown := "unknown"
	if _, err := st.AddHits(snap.ID, []store.HitInput{
		{
			ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm",
			OsvID: "GHSA-test-lodash", Summary: strPtr("Prototype pollution in lodash"),
			Severity: &high,
		},
		{
			ComponentName: "evil-pkg", ComponentVersion: "1.0.0", Ecosystem: "npm",
			OsvID: "MAL-test-evil-pkg", Summary: strPtr("Malicious code in evil-pkg (npm)"),
			Severity: &unknown,
		},
	}); err != nil {
		t.Fatal(err)
	}

	impact, err := ImpactReport(st, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if impact.Summary.Vulnerabilities != 2 {
		t.Fatalf("vulnerabilities = %d, want 2", impact.Summary.Vulnerabilities)
	}
	if len(impact.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(impact.Items))
	}
	first := impact.Items[0]
	if first.OsvID != "MAL-test-evil-pkg" || first.Severity == nil || *first.Severity != "malicious" {
		t.Fatalf("first item = %+v, want MAL item with malicious severity", first)
	}
	if impact.Summary.BySeverity["malicious"] != 1 || impact.Summary.BySeverity["high"] != 1 {
		t.Fatalf("by severity = %v", impact.Summary.BySeverity)
	}

	malFilter := "malicious"
	onlyMal, err := ImpactReport(st, Filters{Severity: &malFilter})
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyMal.Items) != 1 || onlyMal.Items[0].OsvID != "MAL-test-evil-pkg" {
		t.Fatalf("malicious filter items = %+v", onlyMal.Items)
	}

	highFilter := "high"
	onlyHigh, err := ImpactReport(st, Filters{Severity: &highFilter})
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyHigh.Items) != 1 || onlyHigh.Items[0].OsvID != "GHSA-test-lodash" {
		t.Fatalf("high filter items = %+v", onlyHigh.Items)
	}
}
