package report

import (
	"path/filepath"
	"testing"

	"sbom-impact/internal/store"
)

func strPtr(v string) *string { return &v }

func TestImpactReportKeepsLastSuccessfulSnapshotAfterFailure(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "failed-latest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p, err := st.CreateProject("demo", `C:\demo-failed`, "npm")
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	if _, err := st.SaveSnapshotWithHits(p.ID, "success", []byte("[]"), 1, nil, "h1", "s1", []store.HitInput{{
		ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-kept", Severity: &sev,
	}}); err != nil {
		t.Fatal(err)
	}
	msg := "parse failed"
	failed, err := st.CreateSnapshot(p.ID, "failed", []byte("[]"), 0, &msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddHits(failed.ID, []store.HitInput{{
		ComponentName: "stale", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-failed-only",
	}}); err != nil {
		t.Fatal(err)
	}

	impact, err := ImpactReport(st, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Items) != 1 || impact.Items[0].OsvID != "GHSA-kept" || impact.Summary.Projects != 1 {
		t.Fatalf("impact after failed scan = %+v, want last successful hit only", impact)
	}
	detail, err := VulnDetail(st, "GHSA-kept")
	if err != nil || detail == nil || len(detail.Affected) != 1 {
		t.Fatalf("vuln detail after failed scan = %+v err=%v", detail, err)
	}
}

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

func TestImpactReportKeepsPerAffectedFixedVersions(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "per-aff-fixed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p, err := st.CreateProject("multi", `C:\multi`, "npm")
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	fixA := "2.0.1"
	fixB := "3.1.0"
	if _, err := st.SaveSnapshotWithHits(p.ID, "success", []byte("[]"), 2, nil, "h", "s", []store.HitInput{
		{ComponentName: "pkg-a", ComponentVersion: "2.0.0", Ecosystem: "npm", OsvID: "GHSA-shared", Severity: &sev, FixedVersion: &fixA},
		{ComponentName: "pkg-b", ComponentVersion: "3.0.0", Ecosystem: "npm", OsvID: "GHSA-shared", Severity: &sev, FixedVersion: &fixB},
	}); err != nil {
		t.Fatal(err)
	}
	impact, err := ImpactReport(st, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Items) != 1 || len(impact.Items[0].Affected) != 2 {
		t.Fatalf("impact = %+v", impact)
	}
	item := impact.Items[0]
	if item.FixedVersion == nil || *item.FixedVersion != fixA {
		t.Fatalf("item fixed = %v, want first non-nil %q", item.FixedVersion, fixA)
	}
	if item.Affected[0].FixedVersion == nil || *item.Affected[0].FixedVersion != fixA {
		t.Fatalf("affected[0] fixed = %v, want %q", item.Affected[0].FixedVersion, fixA)
	}
	if item.Affected[1].FixedVersion == nil || *item.Affected[1].FixedVersion != fixB {
		t.Fatalf("affected[1] fixed = %v, want %q", item.Affected[1].FixedVersion, fixB)
	}
}
