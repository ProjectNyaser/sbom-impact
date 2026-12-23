package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sbom-impact/desktop/internal/store"
)

// TestRealDataProjects scans local projects against the real OSV index. It is
// opt-in because it needs the OSV snapshot directory and the local projects:
//
//	$env:SBOM_IMPACT_REAL_DATA = '1'
//	$env:SBOM_IMPACT_REAL_OSV_SNAPSHOT = 'E:\Hanako\Workspace\Projects\sbom-impact\data\osv-snapshot'
//	$env:SBOM_IMPACT_REAL_OUT = 'out\report.json'   # optional
//	go test ./internal/api -run TestRealDataProjects -v
func TestRealDataProjects(t *testing.T) {
	if os.Getenv("SBOM_IMPACT_REAL_DATA") == "" {
		t.Skip("set SBOM_IMPACT_REAL_DATA=1 to scan local projects against the real OSV index")
	}
	osvSnapshot := os.Getenv("SBOM_IMPACT_REAL_OSV_SNAPSHOT")
	if osvSnapshot == "" {
		t.Fatal("SBOM_IMPACT_REAL_OSV_SNAPSHOT must point to data/osv-snapshot")
	}
	t.Setenv("OSV_SNAPSHOT_DIR", osvSnapshot)
	t.Setenv("OSV_INDEX_DIR", "")

	files2Picture := os.Getenv("SBOM_IMPACT_REAL_FILES2PICTURE")
	if files2Picture == "" {
		files2Picture = `E:\Hanako\Workspace\Projects\Files2Picture`
	}
	optioBackend := os.Getenv("SBOM_IMPACT_REAL_OPTIO_BACKEND")
	if optioBackend == "" {
		optioBackend = `E:\Hanako\Workspace\Projects\VoteMiniApp\OptioBackend`
	}

	dbPath := filepath.Join(t.TempDir(), "real.db")
	t.Setenv("DATABASE_URL", "sqlite:///"+filepath.ToSlash(dbPath))
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(st))
	defer func() {
		server.Close()
		st.Close()
	}()
	c := &testClient{t: t, base: server.URL, http: server.Client()}

	_, npmProject := c.addProject(files2Picture, "npm", "")
	npmScan := c.scan(npmProject["id"].(float64))
	t.Logf("Files2Picture scan: %v", npmScan)
	if npmScan["status"] != "success" || npmScan["component_count"] != float64(143) || npmScan["vuln_count"] != float64(24) {
		t.Fatalf("Files2Picture scan: %v", npmScan)
	}

	_, pypiProject := c.addProject(optioBackend, "pypi", "")
	pypiScan := c.scan(pypiProject["id"].(float64))
	t.Logf("OptioBackend scan: %v", pypiScan)
	if pypiScan["status"] != "failed" || pypiScan["component_count"] != float64(0) || pypiScan["vuln_count"] != float64(0) {
		t.Fatalf("OptioBackend scan: %v", pypiScan)
	}
	if message, _ := pypiScan["error"].(string); !strings.Contains(message, "name==version") {
		t.Fatalf("OptioBackend error: %v", pypiScan["error"])
	}

	status, reportRaw := c.request(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	if status != 200 {
		t.Fatalf("report status %d", status)
	}
	if out := os.Getenv("SBOM_IMPACT_REAL_OUT"); out != "" {
		var parsed any
		if err := json.Unmarshal(reportRaw, &parsed); err != nil {
			t.Fatal(err)
		}
		pretty, err := json.MarshalIndent(parsed, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, pretty, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var report struct {
		Summary map[string]any `json:"summary"`
	}
	if err := json.Unmarshal(reportRaw, &report); err != nil {
		t.Fatal(err)
	}
	t.Logf("report summary: %v", report.Summary)
}
