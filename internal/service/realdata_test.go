package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sbom-impact/internal/report"
	"sbom-impact/internal/store"
)

// TestRealDataProjects scans local projects against the real OSV databases. It
// is opt-in because it needs the OSV data directory and the local projects:
//
//	$env:SBOM_IMPACT_REAL_DATA = '1'
//	$env:SBOM_IMPACT_REAL_OSV_DATA = 'E:\Hanako\Workspace\Projects\sbom-impact\data\osv'
//	$env:SBOM_IMPACT_REAL_OUT = 'out\report.json'   # optional
//	go test ./internal/service -run TestRealDataProjects -v
func TestRealDataProjects(t *testing.T) {
	if os.Getenv("SBOM_IMPACT_REAL_DATA") == "" {
		t.Skip("set SBOM_IMPACT_REAL_DATA=1 to scan local projects against the real OSV databases")
	}
	osvData := os.Getenv("SBOM_IMPACT_REAL_OSV_DATA")
	if osvData == "" {
		t.Fatal("SBOM_IMPACT_REAL_OSV_DATA must point to data/osv")
	}
	t.Setenv("OSV_DATA_DIR", osvData)

	files2Picture := os.Getenv("SBOM_IMPACT_REAL_FILES2PICTURE")
	if files2Picture == "" {
		files2Picture = `E:\Hanako\Workspace\Projects\Files2Picture`
	}
	optioBackend := os.Getenv("SBOM_IMPACT_REAL_OPTIO_BACKEND")
	if optioBackend == "" {
		optioBackend = `E:\Hanako\Workspace\Projects\VoteMiniApp\OptioBackend`
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "real.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	npmProject, err := CreateProject(st, CreateInput{Path: files2Picture, Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	npmScan, err := ScanProject(st, npmProject.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Files2Picture scan: %+v", npmScan)
	if npmScan.Status != "success" || npmScan.ComponentCount != 143 || npmScan.VulnCount != 25 {
		t.Fatalf("Files2Picture scan: %+v", npmScan)
	}

	pypiProject, err := CreateProject(st, CreateInput{Path: optioBackend, Ecosystem: "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	pypiScan, err := ScanProject(st, pypiProject.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("OptioBackend scan: %+v", pypiScan)
	if pypiScan.Status != "failed" || pypiScan.ComponentCount != 0 || pypiScan.VulnCount != 0 {
		t.Fatalf("OptioBackend scan: %+v", pypiScan)
	}
	if pypiScan.Error == nil || !strings.Contains(*pypiScan.Error, "name==version") {
		t.Fatalf("OptioBackend error: %v", pypiScan.Error)
	}

	impact, err := report.ImpactReport(st, report.Filters{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("report summary: %+v", impact.Summary)
	if out := os.Getenv("SBOM_IMPACT_REAL_OUT"); out != "" {
		raw, err := json.MarshalIndent(impact, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
