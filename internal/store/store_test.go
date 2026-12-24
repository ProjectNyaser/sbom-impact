package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestOpenMigratesLegacyProjectsCheckConstraint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
CREATE TABLE projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    ecosystem TEXT NOT NULL CHECK (ecosystem IN ('npm', 'pypi')),
    created_at TEXT NOT NULL
);
CREATE TABLE snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scanned_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    component_count INTEGER NOT NULL DEFAULT 0,
    components_json TEXT NOT NULL DEFAULT '[]',
    error TEXT
);
CREATE TABLE vulnerability_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    component_name TEXT NOT NULL,
    component_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    osv_id TEXT NOT NULL,
    summary TEXT,
    severity TEXT,
    fixed_version TEXT,
    osv_url TEXT
);
INSERT INTO projects (id, name, path, ecosystem, created_at) VALUES (7, 'Files2Picture', 'E:\Projects\Files2Picture', 'npm', '2026-12-22T02:00:00Z');
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json) VALUES (11, 7, '2026-12-22T02:05:00Z', 'success', 143, '[]');
INSERT INTO vulnerability_hits (id, snapshot_id, component_name, component_version, ecosystem, osv_id) VALUES (3, 11, 'lodash', '4.17.20', 'npm', 'GHSA-test-lodash');
`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	project, err := st.GetProject(7)
	if err != nil || project == nil {
		t.Fatalf("legacy project: %+v %v", project, err)
	}
	if project.Name != "Files2Picture" || project.Ecosystem != "npm" {
		t.Fatalf("legacy project changed: %+v", project)
	}
	snapshots, err := st.ListSnapshots(7)
	if err != nil || len(snapshots) != 1 || snapshots[0].ID != 11 || snapshots[0].ComponentCount != 143 || snapshots[0].VulnCount != 1 {
		t.Fatalf("legacy snapshots: %+v %v", snapshots, err)
	}
	// New ecosystem values are now accepted.
	created, err := st.CreateProject("Optio", "E:/Projects/Optio", "maven")
	if err != nil {
		t.Fatal(err)
	}
	if created.Ecosystem != "maven" {
		t.Fatalf("created: %+v", created)
	}

	// The rebuilt table still has no CHECK, and foreign keys still enforce
	// cascade deletes for legacy rows.
	var tableSQL string
	if err := st.db.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'projects'").Scan(&tableSQL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(tableSQL), "CHECK") {
		t.Fatalf("projects still has CHECK: %s", tableSQL)
	}
	deleted, err := st.DeleteProject(7)
	if err != nil || !deleted {
		t.Fatalf("delete legacy: %v %v", deleted, err)
	}
	var snapshotCount, hitCount int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM snapshots WHERE project_id = 7").Scan(&snapshotCount); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT COUNT(*) FROM vulnerability_hits WHERE snapshot_id = 11").Scan(&hitCount); err != nil {
		t.Fatal(err)
	}
	if snapshotCount != 0 || hitCount != 0 {
		t.Fatalf("cascade delete failed: snapshots=%d hits=%d", snapshotCount, hitCount)
	}
}

func TestOpenFreshSchemaAcceptsRegisteredEcosystems(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i, eco := range []string{"crates.io", "go", "packagist", "nuget"} {
		if _, err := st.CreateProject(fmt.Sprintf("p%d", i), fmt.Sprintf("E:/Projects/p%d", i), eco); err != nil {
			t.Fatalf("create %s: %v", eco, err)
		}
	}
}
