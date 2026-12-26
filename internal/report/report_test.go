package report

import (
	"path/filepath"
	"testing"

	"sbom-impact/internal/store"
)

func strPtr(v string) *string { return &v }

func openTestStore(t *testing.T, name string) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestImpactReportKeepsLastSuccessfulResultAfterFailure(t *testing.T) {
	st := openTestStore(t, "failed-latest.db")
	p, err := st.CreateProject("demo", `C:\demo-failed`, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	if err := st.SaveScanSuccess(p.ID, "npm", 1, "h1", "s1", []store.HitInput{{
		ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-kept", Severity: &sev,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanFailure(p.ID, "npm", "parse failed", "h2", "s2"); err != nil {
		t.Fatal(err)
	}
	// A project that only ever failed has no current result.
	never, err := st.CreateProject("never", `C:\never`, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanFailure(never.ID, "npm", "first scan failed", "h3", "s3"); err != nil {
		t.Fatal(err)
	}

	impact, err := ImpactReport(st, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Items) != 1 || impact.Items[0].OsvID != "GHSA-kept" || impact.Summary.Projects != 1 {
		t.Fatalf("impact after failed scan = %+v, want last successful hit only", impact)
	}
	if len(impact.Items[0].Affected) != 1 || impact.Items[0].Affected[0].ProjectID != p.ID {
		t.Fatalf("affected after failed scan = %+v", impact.Items[0].Affected)
	}
	detail, err := VulnDetail(st, "GHSA-kept")
	if err != nil || detail == nil || len(detail.Affected) != 1 {
		t.Fatalf("vuln detail after failed scan = %+v err=%v", detail, err)
	}
	// The project that never succeeded contributes nothing, even when filtered to it.
	onlyNever, err := ImpactReport(st, Filters{ProjectID: &never.ID})
	if err != nil || len(onlyNever.Items) != 0 || onlyNever.Summary.Projects != 0 {
		t.Fatalf("failed-only project report = %+v err=%v", onlyNever, err)
	}
}

func TestImpactReportReadsOnlyCurrentProjectHits(t *testing.T) {
	st := openTestStore(t, "current-hits.db")
	alpha, err := st.CreateProject("alpha", `C:\alpha`, []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := st.CreateProject("beta", `C:\beta`, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	if err := st.SaveScanSuccess(alpha.ID, "npm", 2, "ha-1", "s1", []store.HitInput{
		{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-old", Severity: &sev},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(beta.ID, "npm", 1, "hb-1", "s1", []store.HitInput{
		{ComponentName: "vue", ComponentVersion: "3.5.41", Ecosystem: "npm", OsvID: "GHSA-beta", Severity: &sev},
	}); err != nil {
		t.Fatal(err)
	}
	// alpha's npm is rescanned: only npm's old hit is replaced, and alpha's
	// pypi hits belong to the same single project card.
	if err := st.SaveScanSuccess(alpha.ID, "npm", 1, "ha-2", "s1", []store.HitInput{
		{ComponentName: "axios", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-current", Severity: &sev},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(alpha.ID, "pypi", 1, "ha-py", "s1", []store.HitInput{
		{ComponentName: "flask", ComponentVersion: "3.0.0", Ecosystem: "pypi", OsvID: "GHSA-alpha-pypi", Severity: &sev},
	}); err != nil {
		t.Fatal(err)
	}
	// beta's latest attempt fails: its current result stays in the report.
	if err := st.SaveScanFailure(beta.ID, "npm", "parse failed", "hb-2", "s2"); err != nil {
		t.Fatal(err)
	}

	impact, err := ImpactReport(st, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if impact.Summary.Vulnerabilities != 3 || impact.Summary.Projects != 2 {
		t.Fatalf("summary = %+v, want 3 vulnerabilities in 2 projects", impact.Summary)
	}
	got := map[string]int64{}
	for _, item := range impact.Items {
		if len(item.Affected) != 1 {
			t.Fatalf("item %s affected = %+v", item.OsvID, item.Affected)
		}
		got[item.OsvID] = item.Affected[0].ProjectID
	}
	if got["GHSA-current"] != alpha.ID || got["GHSA-beta"] != beta.ID || got["GHSA-alpha-pypi"] != alpha.ID {
		t.Fatalf("report items = %v, want current hit of alpha and kept hit of beta", got)
	}
	if _, ok := got["GHSA-old"]; ok {
		t.Fatalf("replaced hit still reported: %v", got)
	}

	onlyAlpha, err := ImpactReport(st, Filters{ProjectID: &alpha.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyAlpha.Items) != 2 || onlyAlpha.Summary.Projects != 1 {
		t.Fatalf("alpha report = %+v", onlyAlpha.Items)
	}
	onlyBeta, err := ImpactReport(st, Filters{ProjectID: &beta.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyBeta.Items) != 1 || onlyBeta.Items[0].OsvID != "GHSA-beta" {
		t.Fatalf("beta report = %+v", onlyBeta.Items)
	}
}

func TestImpactReportSeparatesMaliciousPackages(t *testing.T) {
	st := openTestStore(t, "test.db")
	p, err := st.CreateProject("demo", `C:\demo`, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	high := "high"
	unknown := "unknown"
	if err := st.SaveScanSuccess(p.ID, "npm", 0, "h", "s", []store.HitInput{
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

func TestImpactReportUnifiedQueryMatchesIdComponentProjectAndSummary(t *testing.T) {
	st := openTestStore(t, "query.db")
	alpha, err := st.CreateProject("Alpha App", `C:\alpha`, []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	high := "high"
	if err := st.SaveScanSuccess(alpha.ID, "npm", 1, "h", "s", []store.HitInput{
		{
			ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm",
			OsvID: "GHSA-test-lodash", Summary: strPtr("Prototype pollution in lodash"),
			Severity: &high,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(alpha.ID, "pypi", 1, "h2", "s", []store.HitInput{
		{
			ComponentName: "flask", ComponentVersion: "3.0.3", Ecosystem: "pypi",
			OsvID: "PYSEC-test-flask", Summary: strPtr("Flask issue"), Severity: &high,
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		query string
		want  []string
	}{
		{"LODASH", []string{"GHSA-test-lodash"}},
		{"ghsa-", []string{"GHSA-test-lodash"}},
		{"alpha app", []string{"GHSA-test-lodash", "PYSEC-test-flask"}},
		{"prototype", []string{"GHSA-test-lodash"}},
		{"flask", []string{"PYSEC-test-flask"}},
		{"no-such-vuln", []string{}},
	}
	for _, tc := range cases {
		impact, err := ImpactReport(st, Filters{Query: tc.query})
		if err != nil {
			t.Fatal(err)
		}
		if len(impact.Items) != len(tc.want) {
			t.Fatalf("query %q items = %+v, want %v", tc.query, impact.Items, tc.want)
		}
		for i, id := range tc.want {
			if impact.Items[i].OsvID != id {
				t.Fatalf("query %q item %d = %s, want %s", tc.query, i, impact.Items[i].OsvID, id)
			}
		}
	}
}

func TestImpactReportKeepsPerAffectedFixedVersions(t *testing.T) {
	st := openTestStore(t, "per-aff-fixed.db")
	p, err := st.CreateProject("multi", `C:\multi`, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	fixA := "2.0.1"
	fixB := "3.1.0"
	if err := st.SaveScanSuccess(p.ID, "npm", 2, "h", "s", []store.HitInput{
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
