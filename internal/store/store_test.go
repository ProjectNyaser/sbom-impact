package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func strPtr(v string) *string { return &v }

func openLegacyDB(t *testing.T, path, fixture string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func tableExists(t *testing.T, st *Store, name string) bool {
	t.Helper()
	_, exists, err := tableColumns(st.db, name)
	if err != nil {
		t.Fatal(err)
	}
	return exists
}

func tableColumnSet(t *testing.T, st *Store, table string) map[string]bool {
	t.Helper()
	columns, _, err := tableColumns(st.db, table)
	if err != nil {
		t.Fatal(err)
	}
	return columns
}

func countRows(t *testing.T, st *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func indexExists(t *testing.T, st *Store, name string) bool {
	t.Helper()
	return countRows(t, st, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name) > 0
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestOpenMigratesLegacyProjectsCheckConstraint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	openLegacyDB(t, path, `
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
CREATE INDEX idx_snapshots_project ON snapshots(project_id);
CREATE INDEX idx_hits_snapshot ON vulnerability_hits(snapshot_id);
CREATE INDEX idx_hits_osv ON vulnerability_hits(osv_id);
INSERT INTO projects (id, name, path, ecosystem, created_at) VALUES (7, 'Files2Picture', 'E:\Projects\Files2Picture', 'npm', '2026-12-22T02:00:00Z');
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json) VALUES (11, 7, '2026-12-22T02:05:00Z', 'success', 143, '[]');
INSERT INTO vulnerability_hits (id, snapshot_id, component_name, component_version, ecosystem, osv_id) VALUES (3, 11, 'lodash', '4.17.20', 'npm', 'GHSA-test-lodash');
`)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	project, err := st.GetProject(7)
	if err != nil || project == nil {
		t.Fatalf("legacy project: %+v %v", project, err)
	}
	if project.Name != "Files2Picture" || project.Ecosystem != "npm" {
		t.Fatalf("legacy project changed: %+v", project)
	}
	if project.LastAttemptAt != "2026-12-22T02:05:00Z" || project.LastStatus != StatusSuccess || project.LastError != nil {
		t.Fatalf("legacy attempt state: %+v", project)
	}
	if project.LastSuccessAt != "2026-12-22T02:05:00Z" || project.ComponentCount != 143 {
		t.Fatalf("legacy success state: %+v", project)
	}
	if project.SourceHash != "" || project.OsvStamp != "" {
		t.Fatalf("legacy fingerprints should be empty: %+v", project)
	}
	if tableExists(t, st, "snapshots") {
		t.Fatal("snapshots table survived the migration")
	}
	hits, err := st.HitsForProjects(nil)
	if err != nil || len(hits) != 1 {
		t.Fatalf("legacy hits: %+v %v", hits, err)
	}
	if hits[0].ProjectID != 7 || hits[0].ComponentName != "lodash" || hits[0].OsvID != "GHSA-test-lodash" {
		t.Fatalf("legacy hit content: %+v", hits[0])
	}
	if !indexExists(t, st, "idx_hits_project") || !indexExists(t, st, "idx_hits_osv") {
		t.Fatal("hit indexes missing after migration")
	}
	if indexExists(t, st, "idx_hits_snapshot") || indexExists(t, st, "idx_snapshots_project") {
		t.Fatal("legacy indexes survived the migration")
	}

	// New ecosystem values are now accepted.
	created, err := st.CreateProject("Optio", "E:/Projects/Optio", "maven")
	if err != nil {
		t.Fatal(err)
	}
	if created.Ecosystem != "maven" {
		t.Fatalf("created: %+v", created)
	}

	// The rebuilt table still has no CHECK.
	var tableSQL string
	if err := st.db.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'projects'").Scan(&tableSQL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(tableSQL), "CHECK") {
		t.Fatalf("projects still has CHECK: %s", tableSQL)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening is a no-op: state and hits survive.
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reopened, err := st.GetProject(7)
	if err != nil || reopened == nil || reopened.LastSuccessAt != "2026-12-22T02:05:00Z" || reopened.ComponentCount != 143 || reopened.LastStatus != StatusSuccess {
		t.Fatalf("state after reopen: %+v %v", reopened, err)
	}
	hits, err = st.HitsForProjects(nil)
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-test-lodash" {
		t.Fatalf("hits after reopen: %+v %v", hits, err)
	}

	// Deleting the project still cascades to its hits.
	deleted, err := st.DeleteProject(7)
	if err != nil || !deleted {
		t.Fatalf("delete legacy: %v %v", deleted, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = 7"); n != 0 {
		t.Fatalf("cascade delete left %d hits", n)
	}
}

func TestOpenFreshSchemaAcceptsRegisteredEcosystems(t *testing.T) {
	st := openTestStore(t)
	for i, eco := range []string{"crates.io", "go", "packagist", "nuget"} {
		if _, err := st.CreateProject(fmt.Sprintf("p%d", i), fmt.Sprintf("E:/Projects/p%d", i), eco); err != nil {
			t.Fatalf("create %s: %v", eco, err)
		}
	}
}

func TestOpenFreshSchemaShape(t *testing.T) {
	st := openTestStore(t)
	if tableExists(t, st, "snapshots") {
		t.Fatal("fresh database has a snapshots table")
	}
	projectColumns := tableColumnSet(t, st, "projects")
	for _, name := range []string{"last_attempt_at", "last_status", "last_error", "last_success_at", "component_count", "source_hash", "osv_stamp"} {
		if !projectColumns[name] {
			t.Fatalf("projects.%s missing: %v", name, projectColumns)
		}
	}
	hitColumns := tableColumnSet(t, st, "vulnerability_hits")
	if !hitColumns["project_id"] || hitColumns["snapshot_id"] {
		t.Fatalf("vulnerability_hits columns: %v", hitColumns)
	}
	if !indexExists(t, st, "idx_hits_project") || !indexExists(t, st, "idx_hits_osv") {
		t.Fatal("hit indexes missing")
	}

	created, err := st.CreateProject("p", "E:/Projects/p", "npm")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetProject(created.ID)
	if err != nil || got == nil {
		t.Fatalf("get project: %+v %v", got, err)
	}
	if got.LastAttemptAt != "" || got.LastStatus != "" || got.LastError != nil || got.LastSuccessAt != "" || got.ComponentCount != 0 || got.SourceHash != "" || got.OsvStamp != "" {
		t.Fatalf("new project state: %+v", got)
	}
}

func TestOpenMigratesLegacySnapshotsWithoutFingerprintColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-fingerprint.db")
	// The snapshots table has the pre-fingerprint shape (no source_hash /
	// osv_stamp columns); projects has no CHECK so only the snapshot history
	// migration is exercised. The only snapshot failed, so its hits are not
	// carried over.
	openLegacyDB(t, path, `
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
`)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if tableExists(t, st, "snapshots") {
		t.Fatal("snapshots table survived the migration")
	}
	project, err := st.GetProject(5)
	if err != nil || project == nil {
		t.Fatalf("legacy project: %+v %v", project, err)
	}
	if project.LastAttemptAt != "2026-12-01T00:05:00Z" || project.LastStatus != StatusFailed {
		t.Fatalf("legacy attempt state: %+v", project)
	}
	if project.LastError == nil || *project.LastError != "legacy error" {
		t.Fatalf("legacy error: %+v", project.LastError)
	}
	if project.LastSuccessAt != "" || project.ComponentCount != 0 {
		t.Fatalf("project without a successful snapshot has a result: %+v", project)
	}
	if project.SourceHash != "" || project.OsvStamp != "" {
		t.Fatalf("legacy fingerprints should be empty: %+v", project)
	}
	hits, err := st.HitsForProjects(nil)
	if err != nil || len(hits) != 0 {
		t.Fatalf("hits of a failed snapshot were carried over: %+v %v", hits, err)
	}
	sourceHash, osvStamp, ok, err := st.ProjectScanFingerprint(5)
	if err != nil || !ok || sourceHash != "" || osvStamp != "" {
		t.Fatalf("legacy fingerprints: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}

	// A new successful scan stores fingerprints and clears the error.
	if err := st.SaveScanSuccess(5, 0, "hash-1", "stamp-1", nil); err != nil {
		t.Fatal(err)
	}
	project, err = st.GetProject(5)
	if err != nil || project == nil {
		t.Fatalf("project after scan: %+v %v", project, err)
	}
	if project.LastStatus != StatusSuccess || project.LastError != nil || project.LastSuccessAt == "" {
		t.Fatalf("project after successful scan: %+v", project)
	}
	sourceHash, osvStamp, ok, err = st.ProjectScanFingerprint(5)
	if err != nil || !ok || sourceHash != "hash-1" || osvStamp != "stamp-1" {
		t.Fatalf("new fingerprints: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}
}

func TestOpenMigratesLegacySnapshotHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-history.db")
	openLegacyDB(t, path, `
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
    error TEXT,
    source_hash TEXT NOT NULL DEFAULT '',
    osv_stamp TEXT NOT NULL DEFAULT ''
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
CREATE INDEX idx_snapshots_project ON snapshots(project_id);
CREATE INDEX idx_hits_snapshot ON vulnerability_hits(snapshot_id);
CREATE INDEX idx_hits_osv ON vulnerability_hits(osv_id);
INSERT INTO projects (id, name, path, ecosystem, created_at) VALUES
    (1, 'alpha', 'E:/alpha', 'npm', '2026-12-01T00:00:00Z'),
    (2, 'beta', 'E:/beta', 'pypi', '2026-12-01T00:00:00Z'),
    (3, 'gamma', 'E:/gamma', 'npm', '2026-12-01T00:00:00Z');
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json, error, source_hash, osv_stamp) VALUES
    (10, 1, '2026-12-01T00:10:00Z', 'success', 2, '[]', NULL, 'hash-1', 'stamp-1'),
    (11, 1, '2026-12-02T00:10:00Z', 'success', 3, '[]', NULL, 'hash-2', 'stamp-2'),
    (12, 1, '2026-12-03T00:10:00Z', 'failed', 0, '[]', 'parse boom', 'hash-3', 'stamp-3'),
    (13, 2, '2026-12-04T00:10:00Z', 'failed', 0, '[]', 'first fail', 'hash-4', 'stamp-4');
INSERT INTO vulnerability_hits (id, snapshot_id, component_name, component_version, ecosystem, osv_id) VALUES
    (1, 10, 'lodash', '4.17.20', 'npm', 'GHSA-old-a'),
    (2, 10, 'vue', '3.5.41', 'npm', 'GHSA-old-b'),
    (3, 11, 'axios', '1.0.0', 'npm', 'GHSA-current'),
    (4, 12, 'stale', '1.0.0', 'npm', 'GHSA-failed-attempt'),
    (5, 13, 'never', '1.0.0', 'pypi', 'PYSEC-never');
`)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	alpha, err := st.GetProject(1)
	if err != nil || alpha == nil {
		t.Fatalf("alpha: %+v %v", alpha, err)
	}
	if alpha.LastAttemptAt != "2026-12-03T00:10:00Z" || alpha.LastStatus != StatusFailed {
		t.Fatalf("alpha latest attempt: %+v", alpha)
	}
	if alpha.LastError == nil || *alpha.LastError != "parse boom" {
		t.Fatalf("alpha last error: %+v", alpha.LastError)
	}
	if alpha.SourceHash != "hash-3" || alpha.OsvStamp != "stamp-3" {
		t.Fatalf("alpha fingerprints: %+v", alpha)
	}
	if alpha.LastSuccessAt != "2026-12-02T00:10:00Z" || alpha.ComponentCount != 3 {
		t.Fatalf("alpha latest success: %+v", alpha)
	}

	beta, err := st.GetProject(2)
	if err != nil || beta == nil {
		t.Fatalf("beta: %+v %v", beta, err)
	}
	if beta.LastAttemptAt != "2026-12-04T00:10:00Z" || beta.LastStatus != StatusFailed {
		t.Fatalf("beta latest attempt: %+v", beta)
	}
	if beta.LastError == nil || *beta.LastError != "first fail" {
		t.Fatalf("beta last error: %+v", beta.LastError)
	}
	if beta.SourceHash != "hash-4" || beta.OsvStamp != "stamp-4" {
		t.Fatalf("beta fingerprints: %+v", beta)
	}
	if beta.LastSuccessAt != "" || beta.ComponentCount != 0 {
		t.Fatalf("beta never succeeded: %+v", beta)
	}

	gamma, err := st.GetProject(3)
	if err != nil || gamma == nil {
		t.Fatalf("gamma: %+v %v", gamma, err)
	}
	if gamma.LastAttemptAt != "" || gamma.LastStatus != "" || gamma.LastError != nil || gamma.LastSuccessAt != "" || gamma.ComponentCount != 0 || gamma.SourceHash != "" || gamma.OsvStamp != "" {
		t.Fatalf("gamma without snapshots: %+v", gamma)
	}
	if _, _, ok, err := st.ProjectScanFingerprint(3); err != nil || ok {
		t.Fatalf("gamma fingerprint ok=%v err=%v", ok, err)
	}

	// Only the latest successful snapshot's hits survive.
	hits, err := st.HitsForProjects(nil)
	if err != nil || len(hits) != 1 {
		t.Fatalf("migrated hits: %+v %v", hits, err)
	}
	if hits[0].ProjectID != 1 || hits[0].OsvID != "GHSA-current" || hits[0].ComponentName != "axios" {
		t.Fatalf("migrated hit: %+v", hits[0])
	}
	if tableExists(t, st, "snapshots") {
		t.Fatal("snapshots table survived the migration")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits"); n != 1 {
		t.Fatalf("vulnerability_hits rows = %d, want 1", n)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening keeps the migrated state unchanged.
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	alpha, err = st.GetProject(1)
	if err != nil || alpha == nil {
		t.Fatalf("alpha after reopen: %+v %v", alpha, err)
	}
	if alpha.LastAttemptAt != "2026-12-03T00:10:00Z" || alpha.LastStatus != StatusFailed || alpha.LastSuccessAt != "2026-12-02T00:10:00Z" || alpha.ComponentCount != 3 || alpha.SourceHash != "hash-3" || alpha.OsvStamp != "stamp-3" {
		t.Fatalf("alpha state changed on reopen: %+v", alpha)
	}
	hits, err = st.HitsForProjects(nil)
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-current" {
		t.Fatalf("hits after reopen: %+v %v", hits, err)
	}
}

func TestSaveScanSuccessReplacesHits(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/atomic", "npm")
	if err != nil {
		t.Fatal(err)
	}
	severity := "high"
	first := []HitInput{
		{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-one", Severity: &severity},
		{ComponentName: "vue", ComponentVersion: "3.5.41", Ecosystem: "npm", OsvID: "GHSA-two"},
	}
	if err := st.SaveScanSuccess(project.ID, 2, "hash-1", "stamp-1", first); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetProject(project.ID)
	if err != nil || got == nil {
		t.Fatalf("project: %+v %v", got, err)
	}
	if got.LastStatus != StatusSuccess || got.LastError != nil {
		t.Fatalf("success status: %+v", got)
	}
	if got.LastAttemptAt == "" || got.LastSuccessAt != got.LastAttemptAt {
		t.Fatalf("success timestamps: %+v", got)
	}
	if got.ComponentCount != 2 || got.SourceHash != "hash-1" || got.OsvStamp != "stamp-1" {
		t.Fatalf("success result: %+v", got)
	}
	hits, err := st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 2 {
		t.Fatalf("hits after first scan: %+v %v", hits, err)
	}
	if hits[0].ProjectID != project.ID || hits[0].OsvID != "GHSA-one" || hits[1].OsvID != "GHSA-two" {
		t.Fatalf("first hits: %+v", hits)
	}
	summaries, err := st.ListProjects()
	if err != nil || len(summaries) != 1 {
		t.Fatalf("summaries: %+v %v", summaries, err)
	}
	summary := summaries[0]
	if summary.LastAttemptAt != got.LastAttemptAt || summary.LastStatus != StatusSuccess || summary.LastError != nil ||
		summary.LastSuccessAt != got.LastSuccessAt || summary.ComponentCount != 2 || summary.VulnCount != 2 {
		t.Fatalf("summary: %+v", summary)
	}

	// A second successful scan replaces the hits and the counts.
	if err := st.SaveScanSuccess(project.ID, 1, "hash-2", "stamp-2", []HitInput{
		{ComponentName: "axios", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-three"},
	}); err != nil {
		t.Fatal(err)
	}
	hits, err = st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-three" {
		t.Fatalf("hits after rescan: %+v %v", hits, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", project.ID); n != 1 {
		t.Fatalf("old hits were not replaced: %d rows", n)
	}
	got, err = st.GetProject(project.ID)
	if err != nil || got == nil {
		t.Fatalf("project after rescan: %+v %v", got, err)
	}
	if got.ComponentCount != 1 || got.SourceHash != "hash-2" || got.OsvStamp != "stamp-2" {
		t.Fatalf("state after rescan: %+v", got)
	}
	sourceHash, osvStamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil || !ok || sourceHash != "hash-2" || osvStamp != "stamp-2" {
		t.Fatalf("fingerprint after rescan: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}

	// A successful scan with no hits clears the previous ones.
	if err := st.SaveScanSuccess(project.ID, 0, "hash-3", "stamp-3", nil); err != nil {
		t.Fatal(err)
	}
	hits, err = st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 0 {
		t.Fatalf("hits after clean rescan: %+v %v", hits, err)
	}
	summaries, err = st.ListProjects()
	if err != nil || len(summaries) != 1 || summaries[0].VulnCount != 0 || summaries[0].ComponentCount != 0 {
		t.Fatalf("summary after clean rescan: %+v %v", summaries, err)
	}
}

func TestSaveScanSuccessRollsBackOnHitInsertFailure(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/rollback", "npm")
	if err != nil {
		t.Fatal(err)
	}
	hit := HitInput{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-keep"}
	if err := st.SaveScanSuccess(project.ID, 1, "hash-1", "stamp-1", []HitInput{hit}); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetProject(project.ID)
	if err != nil || before == nil {
		t.Fatalf("project before: %+v %v", before, err)
	}
	if _, err := st.db.Exec(`CREATE TRIGGER fail_hit_insert BEFORE INSERT ON vulnerability_hits BEGIN SELECT RAISE(ABORT, 'forced hit failure'); END`); err != nil {
		t.Fatal(err)
	}
	err = st.SaveScanSuccess(project.ID, 5, "hash-2", "stamp-2", []HitInput{
		{ComponentName: "axios", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-new"},
	})
	if err == nil {
		t.Fatal("expected hit insert failure")
	}
	after, err := st.GetProject(project.ID)
	if err != nil || after == nil {
		t.Fatalf("project after: %+v %v", after, err)
	}
	if after.LastAttemptAt != before.LastAttemptAt || after.LastSuccessAt != before.LastSuccessAt ||
		after.LastStatus != before.LastStatus || after.ComponentCount != before.ComponentCount ||
		after.SourceHash != before.SourceHash || after.OsvStamp != before.OsvStamp {
		t.Fatalf("failed transaction changed project state: before=%+v after=%+v", before, after)
	}
	hits, err := st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-keep" {
		t.Fatalf("failed transaction changed hits: %+v %v", hits, err)
	}

	if _, err := st.db.Exec("DROP TRIGGER fail_hit_insert"); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(project.ID, 1, "hash-3", "stamp-3", []HitInput{
		{ComponentName: "axios", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-new"},
	}); err != nil {
		t.Fatal(err)
	}
	hits, err = st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-new" {
		t.Fatalf("hits after retry: %+v %v", hits, err)
	}
}

func TestSaveScanFailureKeepsLastSuccess(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/failed", "npm")
	if err != nil {
		t.Fatal(err)
	}
	hits := []HitInput{
		{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-kept"},
		{ComponentName: "vue", ComponentVersion: "3.5.41", Ecosystem: "npm", OsvID: "GHSA-kept-2"},
	}
	if err := st.SaveScanSuccess(project.ID, 5, "hash-1", "stamp-1", hits); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetProject(project.ID)
	if err != nil || before == nil {
		t.Fatalf("project before: %+v %v", before, err)
	}

	if err := st.SaveScanFailure(project.ID, "parse failed", "hash-2", "stamp-2"); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetProject(project.ID)
	if err != nil || got == nil {
		t.Fatalf("project after failure: %+v %v", got, err)
	}
	if got.LastStatus != StatusFailed {
		t.Fatalf("status after failure: %+v", got)
	}
	if got.LastError == nil || *got.LastError != "parse failed" {
		t.Fatalf("error after failure: %+v", got.LastError)
	}
	if got.LastAttemptAt == "" {
		t.Fatalf("attempt time not recorded: %+v", got)
	}
	if got.LastSuccessAt != before.LastSuccessAt || got.ComponentCount != 5 {
		t.Fatalf("failure changed the current result: before=%+v after=%+v", before, got)
	}
	if got.SourceHash != "hash-2" || got.OsvStamp != "stamp-2" {
		t.Fatalf("failure did not store the attempt fingerprints: %+v", got)
	}
	kept, err := st.HitsForProjects(&project.ID)
	if err != nil || len(kept) != 2 {
		t.Fatalf("failure changed the stored hits: %+v %v", kept, err)
	}
	summaries, err := st.ListProjects()
	if err != nil || len(summaries) != 1 {
		t.Fatalf("summaries: %+v %v", summaries, err)
	}
	if summaries[0].LastStatus != StatusFailed || summaries[0].LastError == nil || *summaries[0].LastError != "parse failed" ||
		summaries[0].ComponentCount != 5 || summaries[0].VulnCount != 2 || summaries[0].LastSuccessAt != before.LastSuccessAt {
		t.Fatalf("summary after failure: %+v", summaries[0])
	}
	sourceHash, osvStamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil || !ok || sourceHash != "hash-2" || osvStamp != "stamp-2" {
		t.Fatalf("fingerprint after failure: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}

	// A later successful scan clears the error and replaces the result.
	if err := st.SaveScanSuccess(project.ID, 6, "hash-3", "stamp-3", []HitInput{
		{ComponentName: "axios", ComponentVersion: "1.0.0", Ecosystem: "npm", OsvID: "GHSA-new"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err = st.GetProject(project.ID)
	if err != nil || got == nil {
		t.Fatalf("project after recovery: %+v %v", got, err)
	}
	if got.LastStatus != StatusSuccess || got.LastError != nil || got.ComponentCount != 6 || got.LastSuccessAt == "" {
		t.Fatalf("state after recovery: %+v", got)
	}
	kept, err = st.HitsForProjects(&project.ID)
	if err != nil || len(kept) != 1 || kept[0].OsvID != "GHSA-new" {
		t.Fatalf("hits after recovery: %+v %v", kept, err)
	}
}

func TestSaveScanFailureWithoutPriorSuccess(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/first-fail", "npm")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanFailure(project.ID, "bad lockfile", "hash-1", "stamp-1"); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetProject(project.ID)
	if err != nil || got == nil {
		t.Fatalf("project: %+v %v", got, err)
	}
	if got.LastStatus != StatusFailed || got.LastError == nil || *got.LastError != "bad lockfile" {
		t.Fatalf("attempt state: %+v", got)
	}
	if got.LastAttemptAt == "" || got.LastSuccessAt != "" || got.ComponentCount != 0 {
		t.Fatalf("first failure result state: %+v", got)
	}
	if got.SourceHash != "hash-1" || got.OsvStamp != "stamp-1" {
		t.Fatalf("attempt fingerprints: %+v", got)
	}
	hits, err := st.HitsForProjects(nil)
	if err != nil || len(hits) != 0 {
		t.Fatalf("first failure produced hits: %+v %v", hits, err)
	}
	summaries, err := st.ListProjects()
	if err != nil || len(summaries) != 1 {
		t.Fatalf("summaries: %+v %v", summaries, err)
	}
	if summaries[0].LastStatus != StatusFailed || summaries[0].ComponentCount != 0 || summaries[0].VulnCount != 0 {
		t.Fatalf("summary: %+v", summaries[0])
	}
	sourceHash, osvStamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil || !ok || sourceHash != "hash-1" || osvStamp != "stamp-1" {
		t.Fatalf("fingerprint: %q %q %v %v", sourceHash, osvStamp, ok, err)
	}
}

func TestSaveScanUnknownProject(t *testing.T) {
	st := openTestStore(t)
	if err := st.SaveScanFailure(999, "x", "hash", "stamp"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("SaveScanFailure on unknown project: %v", err)
	}
	if err := st.SaveScanSuccess(999, 0, "hash", "stamp", nil); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("SaveScanSuccess on unknown project: %v", err)
	}
}

func TestDeleteProjectCascadesHits(t *testing.T) {
	st := openTestStore(t)
	alpha, err := st.CreateProject("alpha", "E:/Projects/alpha", "npm")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := st.CreateProject("beta", "E:/Projects/beta", "npm")
	if err != nil {
		t.Fatal(err)
	}
	gamma, err := st.CreateProject("gamma", "E:/Projects/gamma", "npm")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(alpha.ID, 1, "hash-a", "stamp", []HitInput{
		{ComponentName: "lodash", ComponentVersion: "4.17.20", Ecosystem: "npm", OsvID: "GHSA-alpha"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(beta.ID, 1, "hash-b", "stamp", []HitInput{
		{ComponentName: "vue", ComponentVersion: "3.5.41", Ecosystem: "npm", OsvID: "GHSA-beta"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanFailure(gamma.ID, "never succeeded", "hash-g", "stamp"); err != nil {
		t.Fatal(err)
	}

	all, err := st.HitsForProjects(nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("all hits: %+v %v", all, err)
	}
	onlyAlpha, err := st.HitsForProjects(&alpha.ID)
	if err != nil || len(onlyAlpha) != 1 || onlyAlpha[0].OsvID != "GHSA-alpha" || onlyAlpha[0].ProjectID != alpha.ID {
		t.Fatalf("alpha hits: %+v %v", onlyAlpha, err)
	}
	onlyGamma, err := st.HitsForProjects(&gamma.ID)
	if err != nil || len(onlyGamma) != 0 {
		t.Fatalf("gamma hits: %+v %v", onlyGamma, err)
	}

	deleted, err := st.DeleteProject(alpha.ID)
	if err != nil || !deleted {
		t.Fatalf("delete alpha: %v %v", deleted, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", alpha.ID); n != 0 {
		t.Fatalf("cascade delete left %d hits", n)
	}
	all, err = st.HitsForProjects(nil)
	if err != nil || len(all) != 1 || all[0].OsvID != "GHSA-beta" || all[0].ProjectID != beta.ID {
		t.Fatalf("hits after delete: %+v %v", all, err)
	}
	deleted, err = st.DeleteProject(999)
	if err != nil || deleted {
		t.Fatalf("delete unknown project: %v %v", deleted, err)
	}
}

func TestProjectScanFingerprintWithoutAttempts(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/p", "npm")
	if err != nil {
		t.Fatal(err)
	}
	sourceHash, osvStamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok || sourceHash != "" || osvStamp != "" {
		t.Fatalf("expected no attempt: %q %q ok=%v", sourceHash, osvStamp, ok)
	}
	if _, _, ok, err := st.ProjectScanFingerprint(999); err != nil || ok {
		t.Fatalf("unknown project fingerprint ok=%v err=%v", ok, err)
	}
}

func TestSamePathDifferentEcosystemAllowedAndCascadeIsPerRecord(t *testing.T) {
	st := openTestStore(t)
	npm, err := st.CreateProject("demo", "E:/Projects/mixed", "npm")
	if err != nil {
		t.Fatal(err)
	}
	pypi, err := st.CreateProject("demo", "E:/Projects/mixed", "pypi")
	if err != nil || pypi.ID == npm.ID {
		t.Fatalf("same path pypi: %+v, err=%v", pypi, err)
	}
	if _, err := st.CreateProject("again", "E:/Projects/mixed", "npm"); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate (path, ecosystem) error = %v, want ErrDuplicatePath", err)
	}
	if got, err := st.GetProjectByPathEcosystem("E:/Projects/mixed", "pypi"); err != nil || got == nil || got.ID != pypi.ID {
		t.Fatalf("GetProjectByPathEcosystem pypi = %+v, %v", got, err)
	}
	if err := st.SaveScanSuccess(npm.ID, 1, "h-npm", "s-npm", []HitInput{{ComponentName: "lodash", ComponentVersion: "1", Ecosystem: "npm", OsvID: "GHSA-npm"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(pypi.ID, 1, "h-pypi", "s-pypi", []HitInput{{ComponentName: "flask", ComponentVersion: "1", Ecosystem: "pypi", OsvID: "GHSA-pypi"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.DeleteProject(npm.ID); err != nil || !ok {
		t.Fatalf("delete npm: %v %v", ok, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", npm.ID); n != 0 {
		t.Fatalf("deleted npm left %d hits", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", pypi.ID); n != 1 {
		t.Fatalf("pypi hits affected by npm delete: %d", n)
	}
}

func TestOpenMigratesSinglePathUniqueAndPreservesStateHitsAndCascade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "path-unique.db")
	openLegacyDB(t, path, `
CREATE TABLE projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    ecosystem TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_attempt_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    last_error TEXT,
    last_success_at TEXT NOT NULL DEFAULT '',
    component_count INTEGER NOT NULL DEFAULT 0,
    source_hash TEXT NOT NULL DEFAULT '',
    osv_stamp TEXT NOT NULL DEFAULT ''
);
CREATE TABLE vulnerability_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    component_name TEXT NOT NULL,
    component_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    osv_id TEXT NOT NULL,
    summary TEXT,
    severity TEXT,
    fixed_version TEXT,
    osv_url TEXT
);
CREATE INDEX idx_hits_project ON vulnerability_hits(project_id);
CREATE INDEX idx_hits_osv ON vulnerability_hits(osv_id);
INSERT INTO projects (id, name, path, ecosystem, created_at, last_attempt_at, last_status, last_success_at, component_count, source_hash, osv_stamp)
VALUES (7, 'mixed', 'E:/Projects/mixed', 'npm', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', 'success', '2026-12-21T00:00:00Z', 3, 'hash-7', 'stamp-7');
INSERT INTO vulnerability_hits (project_id, component_name, component_version, ecosystem, osv_id) VALUES (7, 'lodash', '4.17.20', 'npm', 'GHSA-npm');
`)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pnpm, err := st.GetProject(7)
	if err != nil || pnpm == nil || pnpm.SourceHash != "hash-7" || pnpm.OsvStamp != "stamp-7" || pnpm.ComponentCount != 3 {
		t.Fatalf("migrated project state = %+v, err=%v", pnpm, err)
	}
	pypi, err := st.CreateProject("mixed", "E:/Projects/mixed", "pypi")
	if err != nil || pypi.ID == 7 {
		t.Fatalf("create pypi after migration: %+v, err=%v", pypi, err)
	}
	if _, err := st.CreateProject("dup", "E:/Projects/mixed", "npm"); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate npm after migration = %v, want ErrDuplicatePath", err)
	}
	if err := st.SaveScanSuccess(pypi.ID, 1, "h-p", "s-p", []HitInput{{ComponentName: "flask", ComponentVersion: "3", Ecosystem: "pypi", OsvID: "GHSA-pypi"}}); err != nil {
		t.Fatal(err)
	}
	var fkEnabled int
	if err := st.db.QueryRow("PRAGMA foreign_keys").Scan(&fkEnabled); err != nil || fkEnabled != 1 {
		t.Fatalf("foreign_keys pragma = %d, err=%v", fkEnabled, err)
	}
	rows, err := st.db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		rows.Close()
		t.Fatal("foreign_key_check reported violations")
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatalf("idempotent reopen: %v", err)
	}

	if ok, err := st.DeleteProject(7); err != nil || !ok {
		t.Fatalf("delete migrated npm: %v %v", ok, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = 7"); n != 0 {
		t.Fatalf("cascade left old npm hits: %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", pypi.ID); n != 1 {
		t.Fatalf("pypi hits lost after deleting npm: %d", n)
	}
}
