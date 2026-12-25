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

func TestOpenMigratesLegacySnapshotsFingerprintColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-fingerprint.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	// The snapshots table has the pre-fingerprint shape (no source_hash /
	// osv_stamp columns); projects has no CHECK so only the snapshots
	// migration is exercised.
	if _, err := db.Exec(`
CREATE TABLE projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    ecosystem TEXT NOT NULL,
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
INSERT INTO projects (id, name, path, ecosystem, created_at) VALUES (5, 'Legacy', 'E:/Projects/Legacy', 'npm', '2026-12-01T00:00:00Z');
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json, error) VALUES (9, 5, '2026-12-01T00:05:00Z', 'failed', 0, '[]', 'legacy error');
INSERT INTO vulnerability_hits (id, snapshot_id, component_name, component_version, ecosystem, osv_id) VALUES (2, 9, 'lodash', '4.17.20', 'npm', 'GHSA-legacy');
`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rows, err := st.db.Query("PRAGMA table_info(snapshots)")
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		columns[name] = true
	}
	rows.Close()
	if !columns["source_hash"] || !columns["osv_stamp"] {
		t.Fatalf("fingerprint columns missing: %v", columns)
	}

	// The legacy row survives with empty fingerprints.
	snapshots, err := st.ListSnapshots(5)
	if err != nil || len(snapshots) != 1 || snapshots[0].ID != 9 || snapshots[0].Status != "failed" || snapshots[0].VulnCount != 1 {
		t.Fatalf("legacy snapshots: %+v %v", snapshots, err)
	}
	if snapshots[0].Error == nil || *snapshots[0].Error != "legacy error" {
		t.Fatalf("legacy snapshot error: %+v", snapshots[0].Error)
	}
	sourceHash, osvStamp, ok, err := st.LatestSnapshotFingerprints(5)
	if err != nil || !ok || sourceHash != "" || osvStamp != "" {
		t.Fatalf("legacy fingerprints: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}

	// New snapshots can store fingerprints and become the latest.
	if _, err := st.CreateSnapshotWithFingerprint(5, "success", []byte("[]"), 0, nil, "hash-1", "stamp-1"); err != nil {
		t.Fatal(err)
	}
	sourceHash, osvStamp, ok, err = st.LatestSnapshotFingerprints(5)
	if err != nil || !ok || sourceHash != "hash-1" || osvStamp != "stamp-1" {
		t.Fatalf("new fingerprints: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}
}

func TestCreateSnapshotWithFingerprintRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "fingerprint.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	project, err := st.CreateProject("p", "E:/Projects/p", "npm")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := st.CreateSnapshotWithFingerprint(project.ID, "success", []byte(`[{"name":"a"}]`), 1, nil, "source-abc", "2026-01-01T00:00:00Z|3")
	if err != nil {
		t.Fatal(err)
	}
	if snap.SourceHash != "source-abc" || snap.OsvStamp != "2026-01-01T00:00:00Z|3" || snap.ComponentCount != 1 || snap.Status != "success" {
		t.Fatalf("snapshot: %+v", snap)
	}
	sourceHash, osvStamp, ok, err := st.LatestSnapshotFingerprints(project.ID)
	if err != nil || !ok || sourceHash != "source-abc" || osvStamp != "2026-01-01T00:00:00Z|3" {
		t.Fatalf("latest: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}

	// CreateSnapshot keeps working and stores empty fingerprints; being the
	// newest snapshot it becomes the latest.
	msg := "boom"
	legacy, err := st.CreateSnapshot(project.ID, "failed", []byte("[]"), 0, &msg)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.SourceHash != "" || legacy.OsvStamp != "" {
		t.Fatalf("legacy snapshot fingerprints: %+v", legacy)
	}
	sourceHash, osvStamp, ok, err = st.LatestSnapshotFingerprints(project.ID)
	if err != nil || !ok || sourceHash != "" || osvStamp != "" {
		t.Fatalf("latest after legacy: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}
}

func TestLatestSuccessfulSnapshotsAndAtomicSaveWithHits(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "hits.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	project, err := st.CreateProject("p", "E:/Projects/atomic", "npm")
	if err != nil {
		t.Fatal(err)
	}
	hit := HitInput{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-ok"}
	snap, err := st.SaveSnapshotWithHits(project.ID, "success", []byte(`[{"name":"lodash"}]`), 1, nil, "hash-1", "stamp-1", []HitInput{hit})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateSnapshotWithFingerprint(project.ID, "failed", []byte("[]"), 0, nil, "hash-2", "stamp-2"); err != nil {
		t.Fatal(err)
	}
	ids, err := st.LatestSnapshotIDs(&project.ID)
	if err != nil || ids[project.ID] != snap.ID {
		t.Fatalf("latest successful IDs = %v err=%v, want snapshot %d", ids, err, snap.ID)
	}
	hash, _, ok, err := st.LatestSnapshotFingerprints(project.ID)
	if err != nil || !ok || hash != "hash-2" {
		t.Fatalf("latest attempt fingerprint = %q ok=%v err=%v, want failed attempt", hash, ok, err)
	}

	if _, err := st.db.Exec(`CREATE TRIGGER fail_hit_insert BEFORE INSERT ON vulnerability_hits BEGIN SELECT RAISE(ABORT, 'forced hit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveSnapshotWithHits(project.ID, "success", []byte("[]"), 0, nil, "hash-3", "stamp-3", []HitInput{hit}); err == nil {
		t.Fatal("expected hit insert failure")
	}
	snaps, err := st.ListSnapshots(project.ID)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("failed transaction left a snapshot: len=%d err=%v", len(snaps), err)
	}
}

func TestLatestSnapshotFingerprintsWithoutSnapshots(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	project, err := st.CreateProject("p", "E:/Projects/p", "npm")
	if err != nil {
		t.Fatal(err)
	}
	sourceHash, osvStamp, ok, err := st.LatestSnapshotFingerprints(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok || sourceHash != "" || osvStamp != "" {
		t.Fatalf("expected no snapshot: %q %q ok=%v", sourceHash, osvStamp, ok)
	}
}
