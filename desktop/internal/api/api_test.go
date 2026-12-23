package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"sbom-impact/desktop/internal/store"
)

type testClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c *testClient) request(method, path string, query url.Values, body any) (int, []byte) {
	c.t.Helper()
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp.StatusCode, payload
}

func (c *testClient) jsonBody(method, path string, query url.Values, body any) (int, map[string]any) {
	c.t.Helper()
	status, payload := c.request(method, path, query, body)
	if len(payload) == 0 {
		return status, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		c.t.Fatalf("%s %s: decode %q: %v", method, path, string(payload), err)
	}
	return status, decoded
}

func (c *testClient) addProject(path, ecosystem, name string) (int, map[string]any) {
	payload := map[string]any{"path": path, "ecosystem": ecosystem}
	if name != "" {
		payload["name"] = name
	}
	return c.jsonBody(http.MethodPost, "/api/v1/projects", nil, payload)
}

func (c *testClient) scan(projectID float64) map[string]any {
	c.t.Helper()
	status, body := c.jsonBody(http.MethodPost, "/api/v1/projects/"+itoa(projectID)+"/scan", nil, nil)
	if status != 200 {
		c.t.Fatalf("scan status %d: %v", status, body)
	}
	return body
}

func itoa(id float64) string {
	return strconv.FormatInt(int64(id), 10)
}

// setupAPI creates a temp database and a temp OSV index with the same fixture
// records as backend/tests/conftest.py.
func setupAPI(t *testing.T) *testClient {
	t.Helper()
	base := t.TempDir()
	dbPath := filepath.Join(base, "test.db")
	dataDir := filepath.Join(base, "osv")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "sqlite:///"+filepath.ToSlash(dbPath))
	t.Setenv("OSV_DATA_DIR", dataDir)

	writeFixtureIndex(t, filepath.Join(dataDir, "npm.sqlite"), "npm", map[string]map[string]any{
		"lodash": {
			"s": "Prototype pollution in lodash", "sev": "high", "u": "https://github.com/advisories/GHSA-test-lodash",
			"r": []any{[]any{"SEMVER", []string{"i:0", "f:4.17.21"}}},
		},
		"vue": {
			"s": "XSS in vue server renderer", "sev": "moderate", "u": "https://github.com/advisories/GHSA-test-vue",
			"r": []any{[]any{"SEMVER", []string{"i:3.0.0", "f:3.5.42"}}},
			"v": []string{"3.5.41"},
		},
		"left-pad": {
			"s": "Open range with last_affected", "sev": "unknown", "u": "https://osv.dev/vulnerability/GHSA-test-last-affected",
			"r": []any{[]any{"SEMVER", []string{"i:1.0.0", "l:1.2.0"}}},
		},
	})
	writeFixtureIndex(t, filepath.Join(dataDir, "pypi.sqlite"), "pypi", map[string]map[string]any{
		"flask": {
			"s": "Flask issue", "sev": "critical", "u": "https://osv.dev/vulnerability/PYSEC-test-flask",
			"r": []any{[]any{"ECOSYSTEM", []string{"i:0", "f:3.1.0"}}},
		},
	})

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(New(st))
	t.Cleanup(func() {
		server.Close()
		st.Close()
	})
	return &testClient{t: t, base: server.URL, http: server.Client()}
}

func writeFixtureIndex(t *testing.T, path, ecosystem string, entries map[string]map[string]any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		CREATE TABLE records (id TEXT PRIMARY KEY, modified TEXT NOT NULL, raw BLOB NOT NULL);
		CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
		CREATE INDEX idx_vulns_osv_id ON vulns(osv_id);
	`); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{
		"lodash":   "GHSA-test-lodash",
		"vue":      "GHSA-test-vue",
		"left-pad": "GHSA-test-last-affected",
		"flask":    "PYSEC-test-flask",
	}
	recordIDs := map[string]bool{}
	for pkg, entry := range entries {
		payload, _ := json.Marshal(entry)
		if _, err := db.Exec("INSERT INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", pkg, ids[pkg], string(payload)); err != nil {
			t.Fatal(err)
		}
		recordIDs[ids[pkg]] = true
	}
	for id := range recordIDs {
		if _, err := db.Exec("INSERT INTO records (id, modified, raw) VALUES (?, ?, ?)", id, "2026-01-01T00:00:00Z", []byte(`{"id":"`+id+`"}`)); err != nil {
			t.Fatal(err)
		}
	}
	metaValues := map[string]string{
		"format_version": "2",
		"ecosystem":      ecosystem,
		"osv_ecosystem":  map[string]string{"npm": "npm", "pypi": "PyPI"}[ecosystem],
		"record_count":   strconv.Itoa(len(recordIDs)),
		"entry_count":    strconv.Itoa(len(entries)),
	}
	for key, value := range metaValues {
		if _, err := db.Exec("INSERT INTO meta (key, value) VALUES (?, ?)", key, value); err != nil {
			t.Fatal(err)
		}
	}
}

func writeNpmProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo-npm")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{
		"name":            "demo-npm",
		"version":         "1.0.0",
		"lockfileVersion": 3,
		"packages": map[string]any{
			"":                                  map[string]any{"name": "demo-npm", "version": "1.0.0"},
			"node_modules/lodash":               map[string]any{"version": "4.17.20"},
			"node_modules/vue":                  map[string]any{"version": "3.5.41"},
			"node_modules/@vue/server-renderer": map[string]any{"version": "3.5.41"},
			"node_modules/linked":               map[string]any{"link": true, "resolved": "../linked"},
		},
	}
	raw, _ := json.Marshal(lock)
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writePypiProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo-pypi")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "# pinned\ntyping_extensions==4.5.0\nFlask==3.0.3\nrequests==2.31.0\n-r extra.txt\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func resolvedPath(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

func TestCreateListAndDuplicateProject(t *testing.T) {
	c := setupAPI(t)
	npm := writeNpmProject(t)

	status, project := c.addProject(npm, "npm", "")
	if status != 201 {
		t.Fatalf("status %d: %v", status, project)
	}
	if project["name"] != "demo-npm" || project["ecosystem"] != "npm" {
		t.Fatalf("project: %v", project)
	}
	if !strings.HasSuffix(project["created_at"].(string), "Z") {
		t.Fatalf("created_at: %v", project["created_at"])
	}
	if project["path"] != resolvedPath(t, npm) {
		t.Fatalf("path: %v != %v", project["path"], resolvedPath(t, npm))
	}

	status, duplicate := c.addProject(npm, "npm", "")
	if status != 409 || duplicate["detail"] == "" {
		t.Fatalf("duplicate: %d %v", status, duplicate)
	}
	status, trailing := c.addProject(npm+string(os.PathSeparator), "npm", "")
	if status != 409 {
		t.Fatalf("trailing: %d %v", status, trailing)
	}

	status, listing := c.jsonBody(http.MethodGet, "/api/v1/projects", nil, nil)
	if status != 200 {
		t.Fatalf("list: %d", status)
	}
	items := listing["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items: %v", items)
	}
	item := items[0].(map[string]any)
	if item["last_scan_at"] != nil || item["last_status"] != nil || item["component_count"] != float64(0) || item["vuln_count"] != float64(0) {
		t.Fatalf("item: %v", item)
	}
}

func TestCreateProjectValidation(t *testing.T) {
	c := setupAPI(t)
	tmp := t.TempDir()

	status, body := c.addProject(filepath.Join(tmp, "does-not-exist"), "npm", "")
	if status != 400 || body["detail"] == nil {
		t.Fatalf("missing: %d %v", status, body)
	}
	filePath := filepath.Join(tmp, "package.json")
	if err := os.WriteFile(filePath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, body = c.addProject(filePath, "npm", "")
	if status != 400 || !strings.Contains(body["detail"].(string), "目录") {
		t.Fatalf("not dir: %d %v", status, body)
	}
	status, _ = c.addProject(tmp, "cargo", "")
	if status != 422 {
		t.Fatalf("bad eco: %d", status)
	}
}

func TestScanSuccessAndReportFilters(t *testing.T) {
	c := setupAPI(t)
	npmDir := writeNpmProject(t)
	pypiDir := writePypiProject(t)

	_, npm := c.addProject(npmDir, "npm", "")
	_, pypi := c.addProject(pypiDir, "pypi", "Demo PyPI")
	npmID, pypiID := npm["id"].(float64), pypi["id"].(float64)

	result := c.scan(npmID)
	if result["status"] != "success" || result["component_count"] != float64(3) || result["vuln_count"] != float64(2) || result["error"] != nil {
		t.Fatalf("npm scan: %v", result)
	}
	pypiResult := c.scan(pypiID)
	if pypiResult["status"] != "success" || pypiResult["component_count"] != float64(3) || pypiResult["vuln_count"] != float64(1) {
		t.Fatalf("pypi scan: %v", pypiResult)
	}

	_, listing := c.jsonBody(http.MethodGet, "/api/v1/projects", nil, nil)
	byID := map[float64]map[string]any{}
	for _, raw := range listing["items"].([]any) {
		item := raw.(map[string]any)
		byID[item["id"].(float64)] = item
	}
	if byID[npmID]["last_status"] != "success" || byID[npmID]["component_count"] != float64(3) || byID[npmID]["vuln_count"] != float64(2) {
		t.Fatalf("npm summary: %v", byID[npmID])
	}
	if !strings.HasSuffix(byID[npmID]["last_scan_at"].(string), "Z") {
		t.Fatalf("last_scan_at: %v", byID[npmID]["last_scan_at"])
	}

	_, report := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	summary := report["summary"].(map[string]any)
	if summary["projects"] != float64(2) || summary["components"] != float64(3) || summary["vulnerabilities"] != float64(3) {
		t.Fatalf("summary: %v", summary)
	}
	bySev := summary["by_severity"].(map[string]any)
	if bySev["high"] != float64(1) || bySev["moderate"] != float64(1) || bySev["critical"] != float64(1) || len(bySev) != 3 {
		t.Fatalf("by_severity: %v", bySev)
	}
	items := report["items"].([]any)
	severities := []string{}
	for _, raw := range items {
		severities = append(severities, raw.(map[string]any)["severity"].(string))
	}
	if strings.Join(severities, ",") != "critical,high,moderate" {
		t.Fatalf("severities: %v", severities)
	}

	_, high := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{"severity": {"high"}}, nil)
	if high["summary"].(map[string]any)["vulnerabilities"] != float64(1) || high["items"].([]any)[0].(map[string]any)["osv_id"] != "GHSA-test-lodash" {
		t.Fatalf("high filter: %v", high)
	}
	_, byProject := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{"project_id": {itoa(pypiID)}}, nil)
	if byProject["summary"].(map[string]any)["vulnerabilities"] != float64(1) {
		t.Fatalf("project filter: %v", byProject)
	}
	first := byProject["items"].([]any)[0].(map[string]any)
	if first["osv_id"] != "PYSEC-test-flask" || first["affected"].([]any)[0].(map[string]any)["project_name"] != "Demo PyPI" {
		t.Fatalf("project filter item: %v", first)
	}
	_, byComponent := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{"component": {"vue"}}, nil)
	if items := byComponent["items"].([]any); len(items) != 1 || items[0].(map[string]any)["osv_id"] != "GHSA-test-vue" {
		t.Fatalf("component filter: %v", byComponent)
	}
	_, byOsv := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{"osv_id": {"GHSA-test-lodash"}}, nil)
	if byOsv["summary"].(map[string]any)["vulnerabilities"] != float64(1) {
		t.Fatalf("osv filter: %v", byOsv)
	}

	status, detail := c.jsonBody(http.MethodGet, "/api/v1/reports/vulns/GHSA-test-lodash", nil, nil)
	if status != 200 || detail["fixed_version"] != "4.17.21" {
		t.Fatalf("detail: %d %v", status, detail)
	}
	affected := detail["affected"].([]any)
	if len(affected) != 1 {
		t.Fatalf("affected: %v", affected)
	}
	aff := affected[0].(map[string]any)
	if aff["project_id"] != npmID || aff["project_name"] != "demo-npm" || aff["component"] != "lodash" || aff["version"] != "4.17.20" {
		t.Fatalf("affected item: %v", aff)
	}

	status, missing := c.jsonBody(http.MethodGet, "/api/v1/reports/vulns/NOPE-0000", nil, nil)
	if status != 404 || missing["detail"] == nil {
		t.Fatalf("missing detail: %d %v", status, missing)
	}
}

func TestScanFailedRecordsSnapshotAndError(t *testing.T) {
	c := setupAPI(t)
	projectDir := filepath.Join(t.TempDir(), "unpinned")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "requirements.txt"), []byte("flask>=3.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, project := c.addProject(projectDir, "pypi", "")
	body := c.scan(project["id"].(float64))
	if body["status"] != "failed" || body["component_count"] != float64(0) || body["vuln_count"] != float64(0) {
		t.Fatalf("scan: %v", body)
	}
	if !strings.Contains(body["error"].(string), "name==version") {
		t.Fatalf("error: %v", body["error"])
	}

	_, snapshots := c.jsonBody(http.MethodGet, "/api/v1/projects/"+itoa(project["id"].(float64))+"/snapshots", nil, nil)
	items := snapshots["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("snapshots: %v", items)
	}
	snap := items[0].(map[string]any)
	if snap["status"] != "failed" || snap["component_count"] != float64(0) || snap["vuln_count"] != float64(0) || snap["error"] == nil {
		t.Fatalf("snapshot: %v", snap)
	}

	_, report := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	if report["summary"].(map[string]any)["vulnerabilities"] != float64(0) || len(report["items"].([]any)) != 0 {
		t.Fatalf("report: %v", report)
	}
}

func TestRepeatedScansKeepHistoryAndReportUsesLatest(t *testing.T) {
	c := setupAPI(t)
	_, project := c.addProject(writeNpmProject(t), "npm", "")
	first := c.scan(project["id"].(float64))
	second := c.scan(project["id"].(float64))
	if first["snapshot_id"] == second["snapshot_id"] {
		t.Fatalf("snapshot ids equal: %v", first["snapshot_id"])
	}

	_, snapshots := c.jsonBody(http.MethodGet, "/api/v1/projects/"+itoa(project["id"].(float64))+"/snapshots", nil, nil)
	items := snapshots["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("snapshots: %v", items)
	}
	if items[0].(map[string]any)["id"] != second["snapshot_id"] || items[1].(map[string]any)["id"] != first["snapshot_id"] {
		t.Fatalf("snapshot order: %v", items)
	}
	for _, raw := range items {
		if raw.(map[string]any)["vuln_count"] != float64(2) {
			t.Fatalf("vuln_count: %v", raw)
		}
	}

	_, report := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	summary := report["summary"].(map[string]any)
	if summary["vulnerabilities"] != float64(2) || summary["components"] != float64(2) {
		t.Fatalf("summary: %v", summary)
	}
	for _, raw := range report["items"].([]any) {
		item := raw.(map[string]any)
		if item["osv_id"] == "GHSA-test-lodash" && len(item["affected"].([]any)) != 1 {
			t.Fatalf("lodash affected: %v", item["affected"])
		}
	}
}

func TestScanWithoutOSVSnapshotWarns(t *testing.T) {
	c := setupAPI(t)
	base := t.TempDir()
	t.Setenv("OSV_DATA_DIR", filepath.Join(base, "no-data"))
	_, project := c.addProject(writeNpmProject(t), "npm", "")
	result := c.scan(project["id"].(float64))
	if result["status"] != "success" || result["component_count"] != float64(3) || result["vuln_count"] != float64(0) || result["error"] != nil {
		t.Fatalf("scan: %v", result)
	}
	if !strings.Contains(result["warning"].(string), "漏洞库未准备") {
		t.Fatalf("warning: %v", result["warning"])
	}
	_, report := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	if report["summary"].(map[string]any)["vulnerabilities"] != float64(0) {
		t.Fatalf("report: %v", report)
	}
}

func TestReportCombinedFiltersAndUnknownProject(t *testing.T) {
	c := setupAPI(t)
	_, npm := c.addProject(writeNpmProject(t), "npm", "")
	_, pypi := c.addProject(writePypiProject(t), "pypi", "")
	c.scan(npm["id"].(float64))
	c.scan(pypi["id"].(float64))

	_, combo := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{
		"project_id": {itoa(npm["id"].(float64))},
		"severity":   {"HIGH"},
	}, nil)
	items := combo["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["osv_id"] != "GHSA-test-lodash" {
		t.Fatalf("combo: %v", combo)
	}
	summary := combo["summary"].(map[string]any)
	if summary["projects"] != float64(1) || summary["components"] != float64(1) || summary["vulnerabilities"] != float64(1) {
		t.Fatalf("summary: %v", summary)
	}
	if bySev := summary["by_severity"].(map[string]any); len(bySev) != 1 || bySev["high"] != float64(1) {
		t.Fatalf("by_severity: %v", bySev)
	}

	status, unknown := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", url.Values{"project_id": {"9999"}}, nil)
	if status != 200 {
		t.Fatalf("unknown project status: %d", status)
	}
	unknownSummary := unknown["summary"].(map[string]any)
	if unknownSummary["projects"] != float64(0) || unknownSummary["components"] != float64(0) || unknownSummary["vulnerabilities"] != float64(0) || len(unknownSummary["by_severity"].(map[string]any)) != 0 || len(unknown["items"].([]any)) != 0 {
		t.Fatalf("unknown project: %v", unknown)
	}
}

func TestListProjectsSummaryUsesLatestSnapshotInIDOrder(t *testing.T) {
	c := setupAPI(t)
	npmDir := writeNpmProject(t)
	secondDir := filepath.Join(t.TempDir(), "second-npm")
	if err := os.MkdirAll(secondDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lockBytes, err := os.ReadFile(filepath.Join(npmDir, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secondDir, "package-lock.json"), lockBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	unpinned := filepath.Join(t.TempDir(), "unpinned")
	if err := os.MkdirAll(unpinned, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unpinned, "requirements.txt"), []byte("flask>=3.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, first := c.addProject(npmDir, "npm", "")
	_, second := c.addProject(unpinned, "pypi", "")
	_, third := c.addProject(secondDir, "npm", "Second NPM")
	firstID, secondID, thirdID := first["id"].(float64), second["id"].(float64), third["id"].(float64)

	c.scan(firstID)
	c.scan(firstID)
	c.scan(secondID)
	c.scan(thirdID)

	status, raw := c.request(http.MethodGet, "/api/v1/projects", nil, nil)
	if status != 200 {
		t.Fatalf("list status %d", status)
	}
	var listing struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		t.Fatal(err)
	}
	if len(listing.Items) != 3 {
		t.Fatalf("items: %s", string(raw))
	}
	var items []map[string]any
	for _, rawItem := range listing.Items {
		var item map[string]any
		if err := json.Unmarshal(rawItem, &item); err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	if items[0]["id"] != firstID || items[1]["id"] != secondID || items[2]["id"] != thirdID {
		t.Fatalf("order: %v", items)
	}
	keys := objectKeys(t, listing.Items[0])
	wantKeys := []string{"id", "name", "path", "ecosystem", "created_at", "last_scan_at", "last_status", "component_count", "vuln_count"}
	if strings.Join(keys, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("keys: %v", keys)
	}

	_, snapshots := c.jsonBody(http.MethodGet, "/api/v1/projects/"+itoa(firstID)+"/snapshots", nil, nil)
	latest := snapshots["items"].([]any)[0].(map[string]any)
	if items[0]["last_scan_at"] != latest["scanned_at"] || items[0]["last_status"] != "success" || items[0]["component_count"] != float64(3) || items[0]["vuln_count"] != float64(2) {
		t.Fatalf("first item: %v", items[0])
	}
	if items[1]["last_status"] != "failed" || items[1]["last_scan_at"] == nil || items[1]["component_count"] != float64(0) || items[1]["vuln_count"] != float64(0) {
		t.Fatalf("second item: %v", items[1])
	}
	if items[2]["name"] != "Second NPM" || items[2]["last_status"] != "success" || items[2]["component_count"] != float64(3) || items[2]["vuln_count"] != float64(2) {
		t.Fatalf("third item: %v", items[2])
	}
}

func objectKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func TestScanAfterProjectDirRemovedRecordsFailure(t *testing.T) {
	c := setupAPI(t)
	npmDir := writeNpmProject(t)
	_, project := c.addProject(npmDir, "npm", "")
	entries, err := os.ReadDir(npmDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(npmDir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(npmDir); err != nil {
		t.Fatal(err)
	}

	body := c.scan(project["id"].(float64))
	if body["status"] != "failed" || body["error"] != "路径不存在" || body["warning"] != nil {
		t.Fatalf("scan: %v", body)
	}
	_, snapshots := c.jsonBody(http.MethodGet, "/api/v1/projects/"+itoa(project["id"].(float64))+"/snapshots", nil, nil)
	items := snapshots["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["status"] != "failed" {
		t.Fatalf("snapshots: %v", items)
	}
}

func TestCreateProjectBlankNameFallsBackToDirectory(t *testing.T) {
	c := setupAPI(t)
	npmDir := writeNpmProject(t)
	status, project := c.addProject(npmDir, "npm", "   ")
	if status != 201 || project["name"] != filepath.Base(npmDir) {
		t.Fatalf("blank name: %d %v", status, project)
	}
}

func TestScanAndSnapshots404(t *testing.T) {
	c := setupAPI(t)
	if status, _ := c.jsonBody(http.MethodPost, "/api/v1/projects/999/scan", nil, nil); status != 404 {
		t.Fatalf("scan 404: %d", status)
	}
	if status, _ := c.jsonBody(http.MethodGet, "/api/v1/projects/999/snapshots", nil, nil); status != 404 {
		t.Fatalf("snapshots 404: %d", status)
	}
}

func TestDeleteProjectCascades(t *testing.T) {
	c := setupAPI(t)
	_, project := c.addProject(writeNpmProject(t), "npm", "")
	id := itoa(project["id"].(float64))
	c.scan(project["id"].(float64))

	status, _ := c.request(http.MethodDelete, "/api/v1/projects/"+id, nil, nil)
	if status != 204 {
		t.Fatalf("delete status %d", status)
	}
	_, listing := c.jsonBody(http.MethodGet, "/api/v1/projects", nil, nil)
	if len(listing["items"].([]any)) != 0 {
		t.Fatalf("listing: %v", listing)
	}
	_, report := c.jsonBody(http.MethodGet, "/api/v1/reports/impact", nil, nil)
	if report["summary"].(map[string]any)["vulnerabilities"] != float64(0) {
		t.Fatalf("report: %v", report)
	}
	if status, _ := c.request(http.MethodDelete, "/api/v1/projects/"+id, nil, nil); status != 404 {
		t.Fatalf("second delete: %d", status)
	}
}

func TestHealth(t *testing.T) {
	c := setupAPI(t)
	status, body := c.jsonBody(http.MethodGet, "/api/v1/health", nil, nil)
	if status != 200 || body["status"] != "ok" {
		t.Fatalf("health: %d %v", status, body)
	}
}
