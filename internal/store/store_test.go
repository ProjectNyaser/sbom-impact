package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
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

func assertForeignKeysClean(t *testing.T, st *Store) {
	t.Helper()
	var enabled int
	if err := st.db.QueryRow("PRAGMA foreign_keys").Scan(&enabled); err != nil || enabled != 1 {
		t.Fatalf("foreign_keys = %d, err=%v", enabled, err)
	}
	rows, err := st.db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("foreign_key_check reported a violation")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func ecosystemStates(t *testing.T, st *Store, projectID int64) []ProjectEcosystem {
	t.Helper()
	items, err := st.ListProjectEcosystems(projectID)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func stateByID(t *testing.T, st *Store, projectID int64, eco string) ProjectEcosystem {
	t.Helper()
	for _, state := range ecosystemStates(t, st, projectID) {
		if state.Ecosystem == eco {
			return state
		}
	}
	t.Fatalf("ecosystem %s not found for project %d", eco, projectID)
	return ProjectEcosystem{}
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

func TestOpenFreshSchemaShapeAndCreateProject(t *testing.T) {
	st := openTestStore(t)
	if tableExists(t, st, "snapshots") {
		t.Fatal("fresh database has snapshots")
	}
	projectColumns := tableColumnSet(t, st, "projects")
	wantProject := []string{"id", "name", "path", "created_at"}
	if len(projectColumns) != len(wantProject) {
		t.Fatalf("projects columns = %v", projectColumns)
	}
	for _, name := range wantProject {
		if !projectColumns[name] {
			t.Fatalf("projects.%s missing", name)
		}
	}
	childColumns := tableColumnSet(t, st, "project_ecosystems")
	for _, name := range []string{"project_id", "ecosystem", "last_attempt_at", "last_status", "last_error", "last_success_at", "component_count", "source_hash", "osv_stamp"} {
		if !childColumns[name] {
			t.Fatalf("project_ecosystems.%s missing", name)
		}
	}
	hitColumns := tableColumnSet(t, st, "vulnerability_hits")
	if !hitColumns["project_id"] || hitColumns["snapshot_id"] {
		t.Fatalf("vulnerability_hits columns: %v", hitColumns)
	}
	if !indexExists(t, st, "idx_hits_project") || !indexExists(t, st, "idx_hits_osv") {
		t.Fatal("hit indexes missing")
	}

	created, err := st.CreateProject("p", "E:/Projects/p", []string{"npm", "pypi", "npm"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetProject(created.ID)
	if err != nil || got == nil || got.Name != "p" || got.Path != "E:/Projects/p" {
		t.Fatalf("get project: %+v %v", got, err)
	}
	states := ecosystemStates(t, st, created.ID)
	if len(states) != 2 || states[0].Ecosystem != "npm" || states[1].Ecosystem != "pypi" {
		t.Fatalf("ecosystem order/content = %+v", states)
	}
	if states[0].LastAttemptAt != "" || states[0].LastStatus != "" || states[0].LastError != nil || states[0].SourceHash != "" {
		t.Fatalf("new ecosystem state not empty: %+v", states[0])
	}
	if _, err := st.CreateProject("other", "E:/Projects/p", []string{"go"}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate path error = %v, want ErrDuplicatePath", err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM projects"); n != 1 {
		t.Fatalf("duplicate path inserted project: %d rows", n)
	}
	for _, eco := range []string{"crates.io", "go", "packagist", "nuget"} {
		if _, err := st.CreateProject(eco, "E:/Projects/"+eco, []string{eco}); err != nil {
			t.Fatalf("create %s: %v", eco, err)
		}
	}
	assertForeignKeysClean(t, st)
}

func TestAddProjectEcosystemIsIdempotentAndChecksProject(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/p", []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	added, err := st.AddProjectEcosystem(project.ID, "pypi")
	if err != nil || !added {
		t.Fatalf("add pypi: added=%v err=%v", added, err)
	}
	added, err = st.AddProjectEcosystem(project.ID, "pypi")
	if err != nil || added {
		t.Fatalf("duplicate add pypi: added=%v err=%v", added, err)
	}
	states := ecosystemStates(t, st, project.ID)
	if len(states) != 2 || states[0].Ecosystem != "npm" || states[1].Ecosystem != "pypi" {
		t.Fatalf("states after add = %+v", states)
	}
	if states[1].LastAttemptAt != "" || states[1].LastStatus != "" {
		t.Fatalf("new ecosystem should start empty: %+v", states[1])
	}
	if _, err := st.AddProjectEcosystem(9999, "npm"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("unknown project error = %v, want ErrProjectNotFound", err)
	}
}

func TestSaveScanPerEcosystemAndAggregateListProjects(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("mixed", "E:/Projects/mixed", []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(project.ID, "npm", 2, "h-npm-1", "s-1", []HitInput{
		{ComponentName: "lodash", ComponentVersion: "1", OsvID: "GHSA-npm-1"},
		{ComponentName: "vue", ComponentVersion: "3", OsvID: "GHSA-npm-2"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(project.ID, "pypi", 4, "h-pypi-1", "s-1", []HitInput{
		{ComponentName: "flask", ComponentVersion: "3", OsvID: "PYSEC-pypi-1"},
	}); err != nil {
		t.Fatal(err)
	}
	npmBefore := stateByID(t, st, project.ID, "npm")
	pypiBefore := stateByID(t, st, project.ID, "pypi")

	// Failing npm only changes npm's attempt fields and fingerprint.
	if err := st.SaveScanFailure(project.ID, "npm", "npm broken", "h-npm-2", "s-2"); err != nil {
		t.Fatal(err)
	}
	npmAfter := stateByID(t, st, project.ID, "npm")
	pypiAfter := stateByID(t, st, project.ID, "pypi")
	if npmAfter.LastStatus != StatusFailed || npmAfter.LastError == nil || *npmAfter.LastError != "npm broken" ||
		npmAfter.SourceHash != "h-npm-2" || npmAfter.OsvStamp != "s-2" {
		t.Fatalf("npm failure state: %+v", npmAfter)
	}
	if npmAfter.LastSuccessAt != npmBefore.LastSuccessAt || npmAfter.ComponentCount != 2 {
		t.Fatalf("npm failure lost last success: %+v", npmAfter)
	}
	if pypiAfter != pypiBefore {
		t.Fatalf("pypi state changed by npm failure: before=%+v after=%+v", pypiBefore, pypiAfter)
	}

	summaries, err := st.ListProjects()
	if err != nil || len(summaries) != 1 {
		t.Fatalf("summaries = %+v, err=%v", summaries, err)
	}
	s := summaries[0]
	if !reflect.DeepEqual(s.Ecosystems, []string{"npm", "pypi"}) || s.LastStatus != StatusFailed ||
		s.LastError == nil || !strings.Contains(*s.LastError, "npm broken") ||
		s.ComponentCount != 6 || s.VulnCount != 3 || s.LastSuccessAt != npmBefore.LastSuccessAt {
		t.Fatalf("aggregate after npm failure: %+v", s)
	}

	hash, stamp, ok, err := st.ProjectScanFingerprint(project.ID, "npm")
	if err != nil || !ok || hash != "h-npm-2" || stamp != "s-2" {
		t.Fatalf("npm fingerprint = %q %q %v %v", hash, stamp, ok, err)
	}
	hash, _, ok, err = st.ProjectScanFingerprint(project.ID, "pypi")
	if err != nil || !ok || hash != "h-pypi-1" {
		t.Fatalf("pypi fingerprint = %q %v %v", hash, ok, err)
	}

	// Rescanning npm replaces only npm hits; pypi hits survive.
	if err := st.SaveScanSuccess(project.ID, "npm", 1, "h-npm-3", "s-3", []HitInput{
		{ComponentName: "axios", ComponentVersion: "1", OsvID: "GHSA-npm-new"},
	}); err != nil {
		t.Fatal(err)
	}
	hits, err := st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 2 {
		t.Fatalf("hits after npm rescan: %+v %v", hits, err)
	}
	found := map[string]bool{}
	for _, h := range hits {
		found[h.OsvID] = true
	}
	if !found["GHSA-npm-new"] || !found["PYSEC-pypi-1"] {
		t.Fatalf("wrong hits retained: %+v", hits)
	}
	summaries, _ = st.ListProjects()
	if summaries[0].LastStatus != StatusSuccess || summaries[0].LastError != nil || summaries[0].ComponentCount != 5 {
		t.Fatalf("summary after npm recovery: %+v", summaries[0])
	}

	// A clean npm scan clears only npm hits.
	if err := st.SaveScanSuccess(project.ID, "npm", 0, "h-npm-4", "s-4", nil); err != nil {
		t.Fatal(err)
	}
	hits, _ = st.HitsForProjects(&project.ID)
	if len(hits) != 1 || hits[0].OsvID != "PYSEC-pypi-1" {
		t.Fatalf("clean npm scan touched pypi hits: %+v", hits)
	}
	allHits, err := st.HitsForProjects(nil)
	if err != nil || len(allHits) != 1 {
		t.Fatalf("HitsForProjects(nil): %+v %v", allHits, err)
	}
}

func TestSaveScanSuccessRollsBackAtomicallyAndUnknownTarget(t *testing.T) {
	st := openTestStore(t)
	project, err := st.CreateProject("p", "E:/Projects/atomic", []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanSuccess(project.ID, "npm", 1, "h1", "s1", []HitInput{
		{ComponentName: "lodash", ComponentVersion: "1", OsvID: "GHSA-keep"},
	}); err != nil {
		t.Fatal(err)
	}
	before := stateByID(t, st, project.ID, "npm")
	if _, err := st.db.Exec(`CREATE TRIGGER fail_hit_insert BEFORE INSERT ON vulnerability_hits BEGIN SELECT RAISE(ABORT, 'forced hit failure'); END`); err != nil {
		t.Fatal(err)
	}
	err = st.SaveScanSuccess(project.ID, "npm", 5, "h2", "s2", []HitInput{
		{ComponentName: "axios", ComponentVersion: "2", OsvID: "GHSA-new"},
	})
	if err == nil {
		t.Fatal("expected hit insert failure")
	}
	after := stateByID(t, st, project.ID, "npm")
	if after != before {
		t.Fatalf("rolled back transaction changed state: before=%+v after=%+v", before, after)
	}
	hits, _ := st.HitsForProjects(&project.ID)
	if len(hits) != 1 || hits[0].OsvID != "GHSA-keep" {
		t.Fatalf("rolled back transaction changed hits: %+v", hits)
	}

	if err := st.SaveScanFailure(999, "npm", "x", "h", "s"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("SaveScanFailure unknown project: %v", err)
	}
	if err := st.SaveScanSuccess(999, "npm", 0, "h", "s", nil); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("SaveScanSuccess unknown project: %v", err)
	}
	if err := st.SaveScanFailure(project.ID, "go", "x", "h", "s"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("SaveScanFailure missing ecosystem: %v", err)
	}
	if _, _, ok, err := st.ProjectScanFingerprint(project.ID, "go"); err != nil || ok {
		t.Fatalf("missing ecosystem fingerprint ok=%v err=%v", ok, err)
	}
}

func TestDeleteProjectCascadesEcosystemsAndAllEcosystemHits(t *testing.T) {
	st := openTestStore(t)
	alpha, err := st.CreateProject("alpha", "E:/a", []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := st.CreateProject("beta", "E:/b", []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []Project{alpha, beta} {
		for _, eco := range []string{"npm", "pypi"} {
			if err := st.SaveScanSuccess(p.ID, eco, 1, "h", "s", []HitInput{
				{ComponentName: eco + "-pkg", ComponentVersion: "1", OsvID: "GHSA-" + fmt.Sprint(p.ID) + "-" + eco},
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ok, err := st.DeleteProject(alpha.ID); err != nil || !ok {
		t.Fatalf("delete alpha: %v %v", ok, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM project_ecosystems WHERE project_id = ?", alpha.ID); n != 0 {
		t.Fatalf("alpha ecosystems left: %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", alpha.ID); n != 0 {
		t.Fatalf("alpha hits left: %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM project_ecosystems WHERE project_id = ?", beta.ID); n != 2 {
		t.Fatalf("beta ecosystems lost: %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = ?", beta.ID); n != 2 {
		t.Fatalf("beta hits lost: %d", n)
	}
	assertForeignKeysClean(t, st)
}

func TestOpenMigratesLegacyCheckSnapshotsAndReopenIsIdempotent(t *testing.T) {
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
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json, error) VALUES
    (10, 7, '2026-12-22T02:05:00Z', 'success', 143, '[]', NULL),
    (11, 7, '2026-12-22T03:05:00Z', 'failed', 0, '[]', 'parse failed');
INSERT INTO vulnerability_hits (id, snapshot_id, component_name, component_version, ecosystem, osv_id) VALUES
    (2, 10, 'old-pkg', '1.0.0', 'npm', 'GHSA-old'),
    (3, 11, 'lodash', '4.17.20', 'npm', 'GHSA-test-lodash');
`)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	project, err := st.GetProject(7)
	if err != nil || project == nil || project.Name != "Files2Picture" {
		t.Fatalf("legacy project: %+v %v", project, err)
	}
	states := ecosystemStates(t, st, 7)
	if len(states) != 1 || states[0].Ecosystem != "npm" {
		t.Fatalf("legacy states: %+v", states)
	}
	state := states[0]
	if state.LastAttemptAt != "2026-12-22T03:05:00Z" || state.LastStatus != StatusFailed ||
		state.LastError == nil || *state.LastError != "parse failed" || state.LastSuccessAt != "2026-12-22T02:05:00Z" || state.ComponentCount != 143 {
		t.Fatalf("legacy attempt/success state: %+v", state)
	}
	if tableExists(t, st, "snapshots") || indexExists(t, st, "idx_hits_snapshot") || indexExists(t, st, "idx_snapshots_project") {
		t.Fatal("legacy snapshot tables/indexes survived")
	}
	hits, err := st.HitsForProjects(nil)
	// migrateSnapshotHistory copies only the latest successful snapshot's hits;
	// here the latest snapshot is failed so snapshot 10 is the latest success.
	if err != nil || len(hits) != 1 || hits[0].OsvID != "GHSA-old" || hits[0].ProjectID != 7 {
		t.Fatalf("legacy hits: %+v %v", hits, err)
	}
	created, err := st.CreateProject("Optio", "E:/Projects/Optio", []string{"maven"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ecosystemStates(t, st, created.ID)) != 1 {
		t.Fatal("new project missing child ecosystem")
	}
	var tableSQL string
	if err := st.db.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'projects'").Scan(&tableSQL); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(tableSQL), "CHECK") {
		t.Fatalf("projects still has CHECK: %s", tableSQL)
	}
	assertForeignKeysClean(t, st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := ecosystemStates(t, st, 7); len(got) != 1 || got[0].ComponentCount != 143 || got[0].LastStatus != StatusFailed {
		t.Fatalf("state changed on reopen: %+v", got)
	}
	if ok, err := st.DeleteProject(7); err != nil || !ok {
		t.Fatalf("delete legacy: %v %v", ok, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits WHERE project_id = 7"); n != 0 {
		t.Fatalf("cascade left %d hits", n)
	}
}

func TestOpenMigratesLegacySnapshotsWithoutFingerprintColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-fp.db")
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
INSERT INTO projects (id, name, path, ecosystem, created_at) VALUES (5, 'Legacy', 'E:/Legacy', 'npm', '2026-12-01T00:00:00Z');
INSERT INTO snapshots (id, project_id, scanned_at, status, component_count, components_json, error) VALUES (9, 5, '2026-12-01T00:05:00Z', 'failed', 0, '[]', 'legacy error');
`)
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	state := stateByID(t, st, 5, "npm")
	if state.LastStatus != StatusFailed || state.LastError == nil || *state.LastError != "legacy error" || state.LastSuccessAt != "" {
		t.Fatalf("legacy failed state: %+v", state)
	}
	hash, stamp, ok, err := st.ProjectScanFingerprint(5, "npm")
	if err != nil || !ok || hash != "" || stamp != "" {
		t.Fatalf("legacy fingerprints: %q %q %v %v", hash, stamp, ok, err)
	}
	if err := st.SaveScanSuccess(5, "npm", 0, "hash-1", "stamp-1", nil); err != nil {
		t.Fatal(err)
	}
	state = stateByID(t, st, 5, "npm")
	if state.LastStatus != StatusSuccess || state.LastError != nil || state.LastSuccessAt == "" {
		t.Fatalf("state after success: %+v", state)
	}
}

func TestOpenMigratesSinglePathUniqueAndPreservesStateHits(t *testing.T) {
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
VALUES (7, 'single', 'E:/Projects/single', 'npm', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', 'success', '2026-12-21T00:00:00Z', 3, 'hash-7', 'stamp-7');
INSERT INTO vulnerability_hits (project_id, component_name, component_version, ecosystem, osv_id) VALUES (7, 'lodash', '4.17.20', 'npm', 'GHSA-npm');
`)
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	state := stateByID(t, st, 7, "npm")
	if state.SourceHash != "hash-7" || state.OsvStamp != "stamp-7" || state.ComponentCount != 3 || state.LastStatus != StatusSuccess {
		t.Fatalf("migrated single state: %+v", state)
	}
	if _, err := st.CreateProject("dup", "E:/Projects/single", []string{"pypi"}); !errors.Is(err, ErrDuplicatePath) {
		t.Fatalf("duplicate path error = %v", err)
	}
	assertForeignKeysClean(t, st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if len(ecosystemStates(t, st, 7)) != 1 {
		t.Fatal("reopen duplicated ecosystem rows")
	}
}

func TestOpenMigratesMixedStackPerPathRowsMergesIntoOneProject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.db")
	openLegacyDB(t, path, `
CREATE TABLE projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_attempt_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    last_error TEXT,
    last_success_at TEXT NOT NULL DEFAULT '',
    component_count INTEGER NOT NULL DEFAULT 0,
    source_hash TEXT NOT NULL DEFAULT '',
    osv_stamp TEXT NOT NULL DEFAULT '',
    UNIQUE (path, ecosystem)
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
INSERT INTO projects (id, name, path, ecosystem, created_at, last_attempt_at, last_status, last_error, last_success_at, component_count, source_hash, osv_stamp) VALUES
    (11, 'mixed-npm', 'E:/Projects/mixed', 'npm', '2026-12-20T00:00:00Z', '2026-12-23T01:00:00Z', 'success', NULL, '2026-12-23T01:00:00Z', 8, 'hash-npm', 'stamp-npm'),
    (6, 'mixed-pypi', 'E:/Projects/mixed', 'pypi', '2026-12-19T00:00:00Z', '2026-12-23T02:00:00Z', 'failed', 'pypi parse error', '2026-12-22T02:00:00Z', 5, 'hash-pypi-fail', 'stamp-pypi'),
    (3, 'go-only', 'E:/Projects/go-only', 'go', '2026-12-18T00:00:00Z', '', '', NULL, '', 0, '', '');
INSERT INTO vulnerability_hits (id, project_id, component_name, component_version, ecosystem, osv_id) VALUES
    (1, 11, 'lodash', '4.17.20', 'npm', 'GHSA-npm'),
    (2, 6, 'flask', '3.0.3', 'pypi', 'PYSEC-pypi'),
    (3, 3, 'chi', '1.0', 'go', 'GHSA-go');
`)
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	// Canonical id is min(11, 6) = 6; child order follows old row id order.
	p, err := st.GetProject(6)
	if err != nil || p == nil || p.Path != "E:/Projects/mixed" || p.Name != "mixed-pypi" {
		t.Fatalf("canonical project = %+v, err=%v", p, err)
	}
	if old, err := st.GetProject(11); err != nil || old != nil {
		t.Fatalf("old non-canonical row survived: %+v %v", old, err)
	}
	states := ecosystemStates(t, st, 6)
	if len(states) != 2 || states[0].Ecosystem != "pypi" || states[1].Ecosystem != "npm" {
		t.Fatalf("merged ecosystems order = %+v", states)
	}
	if states[0].LastStatus != StatusFailed || states[0].SourceHash != "hash-pypi-fail" || states[0].ComponentCount != 5 ||
		states[1].SourceHash != "hash-npm" || states[1].ComponentCount != 8 {
		t.Fatalf("merged ecosystem states lost data: %+v", states)
	}
	summaries, err := st.ListProjects()
	if err != nil || len(summaries) != 2 {
		t.Fatalf("ListProjects = %+v %v", summaries, err)
	}
	var mixedSummary *ProjectSummary
	for i := range summaries {
		if summaries[i].ID == 6 {
			mixedSummary = &summaries[i]
		}
	}
	if mixedSummary == nil || !reflect.DeepEqual(mixedSummary.Ecosystems, []string{"pypi", "npm"}) ||
		mixedSummary.LastStatus != StatusFailed || mixedSummary.LastAttemptAt != "2026-12-23T02:00:00Z" ||
		mixedSummary.LastSuccessAt != "2026-12-23T01:00:00Z" || mixedSummary.ComponentCount != 13 || mixedSummary.VulnCount != 2 {
		t.Fatalf("mixed summary = %+v", mixedSummary)
	}
	hits, err := st.HitsForProjects(mixedID(6))
	if err != nil || len(hits) != 2 || hits[0].ProjectID != 6 || hits[1].ProjectID != 6 {
		t.Fatalf("merged hits not re-pointed: %+v %v", hits, err)
	}
	assertForeignKeysClean(t, st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n := countRows(t, st, "SELECT COUNT(*) FROM projects"); n != 2 {
		t.Fatalf("reopen project count = %d", n)
	}
	if len(ecosystemStates(t, st, 6)) != 2 {
		t.Fatal("reopen duplicated child rows")
	}
	if ok, err := st.DeleteProject(6); err != nil || !ok {
		t.Fatalf("delete canonical: %v %v", ok, err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM project_ecosystems WHERE project_id = 6"); n != 0 {
		t.Fatalf("child rows left after cascade: %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM vulnerability_hits"); n != 1 {
		t.Fatalf("unrelated hits deleted: %d", n)
	}
	assertForeignKeysClean(t, st)
}

func mixedID(v int64) *int64 { return &v }
