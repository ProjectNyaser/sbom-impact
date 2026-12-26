package service

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"sbom-impact/internal/osv"
	"sbom-impact/internal/store"
)

func writeOsvFixture(t *testing.T, dir, ecoID string) {
	t.Helper()
	path := filepath.Join(dir, ecoID+".sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE records (id TEXT PRIMARY KEY, modified TEXT NOT NULL);
CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
INSERT INTO meta (key, value) VALUES ('format_version', '3');
INSERT INTO records (id, modified) VALUES ('GHSA-test-lodash', '2026-01-01T00:00:00Z');
`); err != nil {
		t.Fatal(err)
	}
}

func writeLockfile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintPerEcosystemTracksOnlyItsLockfiles(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")

	project := store.Project{ID: 1, Name: "demo", Path: dir}
	npmHash, stamp := Fingerprint(project, "npm")
	pypiHash, pypiStamp := Fingerprint(project, "pypi")
	if len(npmHash) != 64 || len(pypiHash) != 64 || npmHash == pypiHash {
		t.Fatalf("unexpected ecosystem hashes: npm=%q pypi=%q", npmHash, pypiHash)
	}
	if stamp != "" || pypiStamp != "" {
		t.Fatalf("expected empty OSV stamps without data: %q %q", stamp, pypiStamp)
	}

	// Editing npm's lockfile changes npm's hash but not pypi hash.
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`)
	changedNpm, _ := Fingerprint(project, "npm")
	changedPypi, _ := Fingerprint(project, "pypi")
	if changedNpm == npmHash || changedPypi != pypiHash {
		t.Fatalf("cross-ecosystem hash interference: npm %q->%q pypi %q->%q", npmHash, changedNpm, pypiHash, changedPypi)
	}
}

func TestFingerprintGlobbedLockfilesAndOsvStamp(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")
	dir := t.TempDir()
	writeLockfile(t, dir, ".github/workflows/ci.yml", "on: push\n")
	project := store.Project{ID: 1, Name: "gha", Path: dir}
	if hash := LockfileHash(project, "github-actions"); len(hash) != 64 {
		t.Fatalf("github-actions hash = %q", hash)
	}
	writeLockfile(t, dir, "package-lock.json", `{"lockfileVersion":3}`)
	_, stamp := Fingerprint(project, "npm")
	if stamp == "" || stamp != osv.DataStamp("npm") {
		t.Fatalf("npm osv stamp = %q, want %q", stamp, osv.DataStamp("npm"))
	}
	if hash := LockfileHash(project, "unknown"); hash != "" {
		t.Fatalf("unknown ecosystem hash = %q", hash)
	}
}

func TestScanProjectAggregatesAndContinuesAfterEcosystemFailure(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")
	writeOsvFixture(t, osvDir, "pypi")

	for _, spec := range []struct{ file, table, pkg, osvID string }{
		{"npm", "vulns", "lodash", "GHSA-test-lodash"},
		{"pypi", "vulns", "flask", "PYSEC-test-flask"},
	} {
		db, err := sql.Open("sqlite", filepath.Join(osvDir, spec.file+".sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		entry := `{"s":"test","sev":"high","r":[["ECOSYSTEM",["i:0","f:5.0"]]]}`
		if _, err := db.Exec(`INSERT INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)`, spec.pkg, spec.osvID, entry); err != nil {
			db.Close()
			t.Fatal(err)
		}
		db.Close()
	}

	st := openCreateTestStore(t)
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")
	project, err := CreateProject(st, CreateInput{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	first, err := ScanProject(st, project.ID)
	if err != nil || first.Status != store.StatusSuccess || first.ComponentCount != 2 || first.VulnCount != 2 {
		t.Fatalf("first scan = %+v, err=%v", first, err)
	}
	npmHashBefore, _, _, err := st.ProjectScanFingerprint(project.ID, "npm")
	if err != nil {
		t.Fatal(err)
	}

	// Break only pypi; npm changes slightly too and still scans successfully.
	writeLockfile(t, dir, "requirements.txt", "flask>=3.0\n")
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.19"}}}`)
	res, err := ScanProject(st, project.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != store.StatusFailed || res.Error == nil || !strings.Contains(*res.Error, "name==version") {
		t.Fatalf("aggregate partial failure = %+v", res)
	}
	// Only npm's new scan counts toward this run's successful component sum.
	if res.ComponentCount != 1 {
		t.Fatalf("aggregate successful component count = %d, want 1", res.ComponentCount)
	}

	npmHashAfter, _, okNpm, _ := st.ProjectScanFingerprint(project.ID, "npm")
	_, _, okPypi, _ := st.ProjectScanFingerprint(project.ID, "pypi")
	if !okNpm || !okPypi || npmHashAfter == npmHashBefore {
		t.Fatalf("expected updated npm fingerprint and existing pypi fingerprint: before=%q after=%q", npmHashBefore, npmHashAfter)
	}

	pypiState := findState(t, st, project.ID, "pypi")
	if pypiState.LastStatus != store.StatusFailed || pypiState.LastSuccessAt == "" || pypiState.ComponentCount != 1 {
		t.Fatalf("pypi failure lost prior success state: %+v", pypiState)
	}
	hits, err := st.HitsForProjects(&project.ID)
	if err != nil || len(hits) != 2 {
		t.Fatalf("hits after partial failure = %+v, err=%v", hits, err)
	}
	found := map[string]bool{}
	for _, h := range hits {
		found[h.OsvID] = true
	}
	if !found["GHSA-test-lodash"] || !found["PYSEC-test-flask"] {
		t.Fatalf("expected npm current and pypi last-success hits: %+v", hits)
	}
	// npm's fingerprint changed from its first scan? It was rescanned with new hash;
	// verify stored npm hash matches LockfileHash of current package-lock.
	wantNpmHash := LockfileHash(*mustProject(t, st, project.ID), "npm")
	if npmHashAfter != wantNpmHash {
		t.Fatalf("npm hash = %q, want %q", npmHashAfter, wantNpmHash)
	}
}

func TestScanProjectDiscoversNewEcosystemBeforeScanning(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := openCreateTestStore(t)
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	project, err := CreateProject(st, CreateInput{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")
	res, err := ScanProject(st, project.ID)
	if err != nil || res.Status != store.StatusSuccess || res.ComponentCount != 2 {
		t.Fatalf("scan after new ecosystem = %+v, err=%v", res, err)
	}
	states, err := st.ListProjectEcosystems(project.ID)
	if err != nil || len(states) != 2 || states[0].Ecosystem != "npm" || states[1].Ecosystem != "pypi" {
		t.Fatalf("states after scan = %+v err=%v", states, err)
	}
	if states[0].LastStatus != store.StatusSuccess || states[1].LastStatus != store.StatusSuccess ||
		states[1].ComponentCount != 1 || res.VulnCount != 0 {
		t.Fatalf("discovered pypi was not scanned: states=%+v res=%+v", states, res)
	}
}

func TestScanProjectEcosystemScansOnlyTargetAndFingerprintPerEcosystem(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := openCreateTestStore(t)
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	writeLockfile(t, dir, "requirements.txt", "flask==3.0.3\n")
	project, err := CreateProject(st, CreateInput{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	res, err := ScanProjectEcosystem(st, project.ID, "npm")
	if err != nil || res.Status != store.StatusSuccess || res.Warning == nil {
		t.Fatalf("ScanProjectEcosystem npm = %+v, err=%v", res, err)
	}
	pypiState := findState(t, st, project.ID, "pypi")
	if pypiState.LastAttemptAt != "" || pypiState.LastStatus != "" {
		t.Fatalf("unrequested pypi was scanned: %+v", pypiState)
	}
	_, _, ok, err := st.ProjectScanFingerprint(project.ID, "pypi")
	if err != nil || ok {
		t.Fatalf("pypi fingerprint should be absent: ok=%v err=%v", ok, err)
	}
	_, _, ok, err = st.ProjectScanFingerprint(project.ID, "npm")
	if err != nil || !ok {
		t.Fatalf("npm fingerprint missing: ok=%v err=%v", ok, err)
	}

	if _, err := ScanProjectEcosystem(st, 9999, "npm"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("unknown project ecosystem scan error = %v", err)
	}
	if _, err := ScanProject(st, 9999); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("unknown project ScanProject error = %v", err)
	}
}

func TestScanProjectEcosystemRollsBackOnHitInsertFailure(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")
	osvDB, err := sql.Open("sqlite", filepath.Join(osvDir, "npm.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = osvDB.Exec(`INSERT INTO vulns (pkg, osv_id, entry) VALUES ('lodash', 'GHSA-test-lodash', '{"s":"test","sev":"high","r":[["ECOSYSTEM",["i:0","f:5.0"]]]}')`)
	osvDB.Close()
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "rollback.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	project, err := CreateProject(st, CreateInput{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	external, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = external.Exec(`CREATE TRIGGER fail_scan_hits BEFORE INSERT ON vulnerability_hits BEGIN SELECT RAISE(ABORT, 'forced hit failure'); END`)
	external.Close()
	if err != nil {
		t.Fatal(err)
	}
	res, scanErr := ScanProjectEcosystem(st, project.ID, "npm")
	if scanErr == nil {
		t.Fatalf("expected hit insert error, result=%+v", res)
	}
	state := findState(t, st, project.ID, "npm")
	if state.LastAttemptAt != "" || state.LastStatus != "" || state.LastSuccessAt != "" {
		t.Fatalf("rolled back scan changed ecosystem state: %+v", state)
	}
}

func findState(t *testing.T, st *store.Store, projectID int64, eco string) store.ProjectEcosystem {
	t.Helper()
	states, err := st.ListProjectEcosystems(projectID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range states {
		if state.Ecosystem == eco {
			return state
		}
	}
	t.Fatalf("state for %s not found", eco)
	return store.ProjectEcosystem{}
}

func mustProject(t *testing.T, st *store.Store, id int64) *store.Project {
	t.Helper()
	p, err := st.GetProject(id)
	if err != nil || p == nil {
		t.Fatalf("GetProject(%d): %+v %v", id, p, err)
	}
	return p
}
