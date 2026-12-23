package osv

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestDataStatusReportsSingleFileCounts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	status := DataStatusFor("npm")
	if status.Readable || status.Exists || status.Path != filepath.Join(dir, "npm.sqlite") {
		t.Fatalf("missing status: %+v", status)
	}
	writeTestData(t, "npm", filepath.Join(dir, "npm.sqlite"), []map[string]any{lodashRecord(), vueRecord()})
	status = DataStatusFor("npm")
	if !status.Exists || !status.Readable || status.Records != 2 || status.Entries != 2 || status.SizeBytes <= 0 {
		t.Fatalf("ready status: %+v", status)
	}
	if !DataAvailable("npm") || DataAvailable("pypi") {
		t.Fatalf("availability: npm=%v pypi=%v", DataAvailable("npm"), DataAvailable("pypi"))
	}
}

func TestDataSchemaVersion2AndNoWatermarkMeta(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", dir)
	writeTestData(t, "npm", filepath.Join(dir, "npm.sqlite"), []map[string]any{lodashRecord()})
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(filepath.Join(dir, "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tables := map[string]bool{}
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables[name] = true
	}
	rows.Close()
	for _, want := range []string{"meta", "records", "vulns"} {
		if !tables[want] {
			t.Fatalf("missing table %s in %v", want, tables)
		}
	}
	if tables["file_state"] {
		t.Fatalf("old file_state table should not exist: %v", tables)
	}
	var version string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != "2" || IndexFormatVersion != "2" {
		t.Fatalf("format_version = %q", version)
	}
	var watermark int
	if err := db.QueryRow("SELECT COUNT(*) FROM meta WHERE key = 'watermark'").Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if watermark != 0 {
		t.Fatal("watermark must be derived from records, not stored in meta")
	}
	var indexCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_vulns_osv_id'").Scan(&indexCount); err != nil {
		t.Fatal(err)
	}
	if indexCount != 1 {
		t.Fatal("idx_vulns_osv_id missing")
	}
}

func TestAllZipURLUsesEscapedOSVName(t *testing.T) {
	u, err := allZipURL("https://example.test/", "github-actions")
	if err != nil {
		t.Fatal(err)
	}
	if u != "https://example.test/GitHub%20Actions/all.zip" {
		t.Fatalf("url = %q", u)
	}
	if _, err := allZipURL("", "cargo"); err == nil || !strings.Contains(err.Error(), "unsupported ecosystem") {
		t.Fatalf("unknown ecosystem: %v", err)
	}
}
