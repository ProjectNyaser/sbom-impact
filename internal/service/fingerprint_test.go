package service

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"sbom-impact/internal/osv"
	"sbom-impact/internal/store"
)

// writeOsvFixture creates a minimal readable single-file OSV database
// (format_version 3) for one ecosystem in dir.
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

func TestFingerprintHashIsStableAndTracksLockfileContent(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)

	project := store.Project{ID: 1, Name: "demo", Path: dir, Ecosystem: "npm"}
	hash, stamp := Fingerprint(project)
	if hash == "" || len(hash) != 64 {
		t.Fatalf("sourceHash = %q, want a 64-char sha256 hex digest", hash)
	}
	if stamp != "" {
		t.Fatalf("osvStamp = %q, want empty without OSV data", stamp)
	}
	again, _ := Fingerprint(project)
	if again != hash {
		t.Fatalf("hash is not stable: %q vs %q", hash, again)
	}

	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`)
	changed, _ := Fingerprint(project)
	if changed == "" || changed == hash {
		t.Fatalf("hash did not change after lockfile edit: %q -> %q", hash, changed)
	}
	if changedAgain, _ := Fingerprint(project); changedAgain != changed {
		t.Fatalf("changed hash is not stable: %q vs %q", changed, changedAgain)
	}
}

func TestFingerprintEmptyDirectoryIsEmpty(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	project := store.Project{ID: 1, Name: "empty", Path: t.TempDir(), Ecosystem: "npm"}
	hash, stamp := Fingerprint(project)
	if hash != "" || stamp != "" {
		t.Fatalf("empty project fingerprint = %q, %q; want empty", hash, stamp)
	}
	// Unknown ecosystem yields empty fingerprints too.
	hash, stamp = Fingerprint(store.Project{ID: 2, Path: t.TempDir(), Ecosystem: "unknown"})
	if hash != "" || stamp != "" {
		t.Fatalf("unknown ecosystem fingerprint = %q, %q; want empty", hash, stamp)
	}
}

func TestFingerprintUsesGlobbedLockfilesAndOsvStamp(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	dir := t.TempDir()
	writeLockfile(t, dir, ".github/workflows/ci.yml", "on: push\n")
	writeLockfile(t, dir, ".github/workflows/release.yaml", "on: tag\n")

	project := store.Project{ID: 1, Name: "gha", Path: dir, Ecosystem: "github-actions"}
	hash, stamp := Fingerprint(project)
	if hash == "" || len(hash) != 64 {
		t.Fatalf("github-actions sourceHash = %q", hash)
	}
	if stamp != "" {
		t.Fatalf("osvStamp = %q, want empty without OSV data", stamp)
	}
	// Adding another workflow changes the hash.
	writeLockfile(t, dir, ".github/workflows/lint.yml", "on: pull_request\n")
	changed, _ := Fingerprint(project)
	if changed == "" || changed == hash {
		t.Fatalf("globbed hash did not change: %q -> %q", hash, changed)
	}
}

func TestFingerprintOsvStampMatchesDataStamp(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")

	dir := t.TempDir()
	writeLockfile(t, dir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{}}`)
	project := store.Project{ID: 1, Name: "demo", Path: dir, Ecosystem: "npm"}

	_, stamp := Fingerprint(project)
	want := osv.DataStamp("npm")
	if want == "" || stamp != want {
		t.Fatalf("osvStamp = %q, want osv.DataStamp = %q", stamp, want)
	}
}

func TestScanProjectRollsBackSnapshotWhenHitInsertFails(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")
	osvDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(osvDir, "npm.sqlite")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = osvDB.Exec(`INSERT INTO vulns (pkg, osv_id, entry) VALUES ('lodash', 'GHSA-test-lodash', '{"s":"test","sev":"high","r":[["ECOSYSTEM",["i:0","f:5.0"]]]}')`)
	osvDB.Close()
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "scan-atomic.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	projectDir := t.TempDir()
	writeLockfile(t, projectDir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	project, err := CreateProject(st, CreateInput{Path: projectDir, Ecosystem: "npm"})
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

	res, scanErr := ScanProject(st, project.ID)
	if scanErr == nil {
		t.Fatalf("expected hit insert error from ScanProject, result=%+v", res)
	}
	snapshots, err := st.ListSnapshots(project.ID)
	if err != nil || len(snapshots) != 0 {
		t.Fatalf("snapshots after rolled-back scan = %+v err=%v, want none", snapshots, err)
	}
}

func TestScanProjectStoresFingerprintsForSuccessAndFailure(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvFixture(t, osvDir, "npm")

	st, err := store.Open(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	goodDir := t.TempDir()
	writeLockfile(t, goodDir, "package-lock.json", `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`)
	good, err := CreateProject(st, CreateInput{Path: goodDir, Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	wantHash, wantStamp := Fingerprint(good)
	if wantHash == "" || wantStamp == "" {
		t.Fatalf("expected non-empty fingerprints: %q %q", wantHash, wantStamp)
	}
	if _, err := ScanProject(st, good.ID); err != nil {
		t.Fatal(err)
	}
	hash, stamp, ok, err := st.LatestSnapshotFingerprints(good.ID)
	if err != nil || !ok || hash != wantHash || stamp != wantStamp {
		t.Fatalf("success fingerprints = %q %q ok=%v err=%v; want %q %q", hash, stamp, ok, err, wantHash, wantStamp)
	}

	// A project whose lockfile cannot be parsed still stores its fingerprints
	// on the failed snapshot.
	badDir := t.TempDir()
	writeLockfile(t, badDir, "package-lock.json", `{not json`)
	bad, err := CreateProject(st, CreateInput{Path: badDir, Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	badHash, badStamp := Fingerprint(bad)
	if badHash == "" || badStamp == "" {
		t.Fatalf("expected non-empty fingerprints for bad lockfile: %q %q", badHash, badStamp)
	}
	result, err := ScanProject(st, bad.ID)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "failed" {
		t.Fatalf("scan result = %+v, want failed", result)
	}
	hash, stamp, ok, err = st.LatestSnapshotFingerprints(bad.ID)
	if err != nil || !ok || hash != badHash || stamp != badStamp {
		t.Fatalf("failed fingerprints = %q %q ok=%v err=%v; want %q %q", hash, stamp, ok, err, badHash, badStamp)
	}
}
