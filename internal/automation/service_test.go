package automation

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"sbom-impact/internal/service"
	"sbom-impact/internal/store"
)

// ---------- test helpers ----------

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeState struct {
	mu        sync.Mutex
	scans     map[string]int
	updates   []string
	updateErr error
	scanErr   map[int64]error
	notifies  int
	logs      []string
}

func newFakeState() *fakeState {
	return &fakeState{scans: map[string]int{}, scanErr: map[int64]error{}}
}

func scanKey(id int64, eco string) string { return fmt.Sprintf("%d/%s", id, eco) }

func (f *fakeState) scan(st *store.Store) func(int64, string) (service.ScanResult, error) {
	return func(id int64, eco string) (service.ScanResult, error) {
		f.mu.Lock()
		f.scans[scanKey(id, eco)]++
		err := f.scanErr[id]
		f.mu.Unlock()
		if err != nil {
			return service.ScanResult{}, err
		}
		project, err := st.GetProject(id)
		if err != nil {
			return service.ScanResult{}, err
		}
		if project == nil {
			return service.ScanResult{}, fmt.Errorf("project %d not found", id)
		}
		sourceHash, osvStamp := service.Fingerprint(*project, eco)
		if err := st.SaveScanSuccess(id, eco, 0, sourceHash, osvStamp, nil); err != nil {
			return service.ScanResult{}, err
		}
		return service.ScanResult{Status: "success"}, nil
	}
}

func (f *fakeState) update(id string, progress func(string)) error {
	f.mu.Lock()
	f.updates = append(f.updates, id)
	err := f.updateErr
	f.mu.Unlock()
	return err
}

func (f *fakeState) notify() {
	f.mu.Lock()
	f.notifies++
	f.mu.Unlock()
}

func (f *fakeState) logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

// scanCount returns scans for one ecosystem, or all ecosystems of the project
// when eco is omitted.
func (f *fakeState) scanCount(id int64, eco ...string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(eco) > 0 {
		return f.scans[scanKey(id, eco[0])]
	}
	total := 0
	prefix := fmt.Sprintf("%d/", id)
	for key, n := range f.scans {
		if strings.HasPrefix(key, prefix) {
			total += n
		}
	}
	return total
}

func (f *fakeState) totalScans() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, n := range f.scans {
		total += n
	}
	return total
}

func (f *fakeState) notifyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notifies
}

func (f *fakeState) updateIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.updates...)
}

func (f *fakeState) logText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.logs, "\n")
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "automation.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newNpmProject(t *testing.T, st *store.Store, name, lockContent string) store.Project {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockContent), 0o644); err != nil {
		t.Fatal(err)
	}
	project, err := st.CreateProject(name, dir, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func projectEcoState(t *testing.T, st *store.Store, id int64, eco string) store.ProjectEcosystem {
	t.Helper()
	states, err := st.ListProjectEcosystems(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range states {
		if state.Ecosystem == eco {
			return state
		}
	}
	t.Fatalf("ecosystem %s missing for project %d", eco, id)
	return store.ProjectEcosystem{}
}

func lockContent(version string) string {
	return `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"` + version + `"}}}`
}

func writeOsvDataErr(dir, ecoID string) error {
	path := filepath.Join(dir, ecoID+".sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE records (id TEXT PRIMARY KEY, modified TEXT NOT NULL);
CREATE TABLE vulns (pkg TEXT NOT NULL, osv_id TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (pkg, osv_id)) WITHOUT ROWID;
INSERT INTO meta (key, value) VALUES ('format_version', '3');
INSERT INTO records (id, modified) VALUES ('GHSA-test', '2026-01-01T00:00:00Z');
`)
	return err
}

func writeOsvData(t *testing.T, dir, ecoID string) {
	t.Helper()
	if err := writeOsvDataErr(dir, ecoID); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func settle(interval time.Duration) {
	time.Sleep(10 * interval)
}

const testInterval = 4 * time.Millisecond

// ---------- tests ----------

func TestServiceScansOnlyWhenFingerprintChanges(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()

	a := newNpmProject(t, st, "a", lockContent("4.17.20"))
	b := newNpmProject(t, st, "b", lockContent("4.17.20"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval,
		Scan:     fake.scan(st),
		Update:   fake.update,
		Notify:   fake.notify,
		Now:      clock.Now,
		Logf:     fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "initial scans", func() bool { return fake.scanCount(a.ID) == 1 && fake.scanCount(b.ID) == 1 })
	waitFor(t, "initial notifies", func() bool { return fake.notifyCount() >= 2 })
	if got := fake.notifyCount(); got != 2 {
		t.Fatalf("notifies after first reconcile = %d, want 2", got)
	}

	settle(testInterval)
	if fake.scanCount(a.ID) != 1 || fake.scanCount(b.ID) != 1 || fake.totalScans() != 2 {
		t.Fatalf("unchanged projects were rescanned: a=%d b=%d", fake.scanCount(a.ID), fake.scanCount(b.ID))
	}
	if fake.notifyCount() != 2 {
		t.Fatalf("unchanged ticks should not notify: %d", fake.notifyCount())
	}

	if err := os.WriteFile(filepath.Join(a.Path, "package-lock.json"), []byte(lockContent("4.17.21")), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rescan of changed project", func() bool {
		return fake.scanCount(a.ID) == 2 && fake.notifyCount() == 3
	})
	settle(testInterval)
	if fake.scanCount(a.ID) != 2 || fake.scanCount(b.ID) != 1 {
		t.Fatalf("after edit: a=%d b=%d, want a=2 b=1", fake.scanCount(a.ID), fake.scanCount(b.ID))
	}
	if fake.notifyCount() != 3 {
		t.Fatalf("notifies after edit = %d, want 3", fake.notifyCount())
	}

	status := svc.Status()
	if status.Scanning || status.Updating || status.LastCheck.IsZero() || status.LastScanAt.IsZero() ||
		status.LastScanProjectID != a.ID || status.LastScanProject != "a" || status.LastError != "" {
		t.Fatalf("unexpected idle status: %+v", status)
	}
}

func TestServiceRescansEcosystemWithEmptyFingerprintAttemptOnce(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()

	project := newNpmProject(t, st, "legacy", lockContent("4.17.20"))
	if err := st.SaveScanSuccess(project.ID, "npm", 0, "", "", nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval,
		Scan:     fake.scan(st),
		Update:   fake.update,
		Notify:   fake.notify,
		Now:      clock.Now,
		Logf:     fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "rescan of empty-fingerprint ecosystem", func() bool { return fake.scanCount(project.ID, "npm") == 1 })
	settle(testInterval)
	if fake.scanCount(project.ID, "npm") != 1 {
		t.Fatalf("ecosystem was rescanned %d times, want exactly 1", fake.scanCount(project.ID, "npm"))
	}
	hash, stamp, ok, err := st.ProjectScanFingerprint(project.ID, "npm")
	if err != nil || !ok || hash == "" || stamp != "" {
		t.Fatalf("latest fingerprints = %q %q ok=%v err=%v", hash, stamp, ok, err)
	}
}

func TestServiceDoesNotRescanAfterFailedScan(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()

	project := newNpmProject(t, st, "broken", `{not json`)
	var mu sync.Mutex
	scans := 0
	scan := func(id int64, eco string) (service.ScanResult, error) {
		mu.Lock()
		scans++
		mu.Unlock()
		return service.ScanProjectEcosystem(st, id, eco)
	}
	scanCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return scans
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval,
		Scan:     scan,
		Update:   fake.update,
		Notify:   fake.notify,
		Now:      clock.Now,
		Logf:     fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "first failed scan", func() bool {
		return scanCount() == 1 && projectEcoState(t, st, project.ID, "npm").LastStatus == store.StatusFailed
	})
	settle(testInterval)
	if got := scanCount(); got != 1 {
		t.Fatalf("failing ecosystem was rescanned %d times, want exactly 1", got)
	}
	hash, stamp, ok, err := st.ProjectScanFingerprint(project.ID, "npm")
	if err != nil || !ok || hash == "" || stamp != "" {
		t.Fatalf("failed attempt fingerprints = %q %q ok=%v err=%v", hash, stamp, ok, err)
	}
	state := projectEcoState(t, st, project.ID, "npm")
	if state.LastError == nil || state.LastSuccessAt != "" || state.ComponentCount != 0 {
		t.Fatalf("first failed attempt state: %+v", state)
	}

	if err := os.WriteFile(filepath.Join(project.Path, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rescan after lockfile fix", func() bool {
		return scanCount() == 2 && projectEcoState(t, st, project.ID, "npm").LastStatus == store.StatusSuccess
	})
	settle(testInterval)
	if got := scanCount(); got != 2 {
		t.Fatalf("scans after lockfile fix = %d, want 2", got)
	}
}

func TestServiceReconcilesMultiEcosystemProjectIndependently(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	project, err := st.CreateProject("mixed", dir, []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}

	// Count per-ecosystem calls around the real per-ecosystem scan.
	var mu sync.Mutex
	counts := map[string]int{}
	scan := func(id int64, eco string) (service.ScanResult, error) {
		mu.Lock()
		counts[eco]++
		mu.Unlock()
		return service.ScanProjectEcosystem(st, id, eco)
	}
	countOf := func(eco string) int {
		mu.Lock()
		defer mu.Unlock()
		return counts[eco]
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{Interval: testInterval, Scan: scan, Update: func(string, func(string)) error { return nil }})
	svc.Start(ctx)

	waitFor(t, "initial npm+pypi scans", func() bool { return countOf("npm") == 1 && countOf("pypi") == 1 })
	settle(testInterval)
	if countOf("npm") != 1 || countOf("pypi") != 1 {
		t.Fatalf("unexpected rescans while idle: npm=%d pypi=%d", countOf("npm"), countOf("pypi"))
	}

	// Only requirements.txt changes: only pypi rescans.
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pypi-only rescan", func() bool { return countOf("pypi") == 2 })
	settle(testInterval)
	if countOf("npm") != 1 {
		t.Fatalf("npm rescanned after pypi-only change: %d", countOf("npm"))
	}
	pypiSuccessBefore := projectEcoState(t, st, project.ID, "pypi").LastSuccessAt

	// Break npm: npm fails and records its failed fingerprint, pypi is untouched
	// and npm is not retried on subsequent polls.
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{broken`), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "npm failure recorded", func() bool {
		return countOf("npm") == 2 && projectEcoState(t, st, project.ID, "npm").LastStatus == store.StatusFailed
	})
	settle(testInterval)
	if countOf("npm") != 2 || countOf("pypi") != 2 {
		t.Fatalf("unchanged failed npm was retried: npm=%d pypi=%d", countOf("npm"), countOf("pypi"))
	}
	pypiState := projectEcoState(t, st, project.ID, "pypi")
	if pypiState.LastStatus != store.StatusSuccess || pypiState.LastSuccessAt != pypiSuccessBefore {
		t.Fatalf("pypi success state changed by npm failure: %+v", pypiState)
	}
	summaries, _ := st.ListProjects()
	if len(summaries) != 1 || summaries[0].LastStatus != store.StatusFailed {
		t.Fatalf("aggregate project status should be failed: %+v", summaries)
	}
}

func TestServiceDiscoversNewEcosystemAndMarksMissingFileFailed(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644); err != nil {
		t.Fatal(err)
	}
	project, err := st.CreateProject("dynamic", dir, []string{"npm"})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	counts := map[string]int{}
	scan := func(id int64, eco string) (service.ScanResult, error) {
		mu.Lock()
		counts[eco]++
		mu.Unlock()
		return service.ScanProjectEcosystem(st, id, eco)
	}
	countOf := func(eco string) int {
		mu.Lock()
		defer mu.Unlock()
		return counts[eco]
	}
	hasEcosystem := func(eco string) bool {
		projects, err := st.ListProjects()
		if err != nil || len(projects) != 1 {
			return false
		}
		for _, id := range projects[0].Ecosystems {
			if id == eco {
				return true
			}
		}
		return false
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval,
		Scan:     scan,
		Update:   func(string, func(string)) error { return nil },
		Logf:     func(string, ...any) {},
	})
	svc.Start(ctx)

	waitFor(t, "initial npm scan", func() bool { return countOf("npm") == 1 })
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pypi discovery and scan", func() bool {
		return hasEcosystem("pypi") && countOf("pypi") == 1 &&
			projectEcoState(t, st, project.ID, "pypi").LastStatus == store.StatusSuccess
	})
	settle(testInterval)
	if countOf("npm") != 1 || countOf("pypi") != 1 {
		t.Fatalf("unexpected rescans after discovery: npm=%d pypi=%d", countOf("npm"), countOf("pypi"))
	}
	pypiBefore := projectEcoState(t, st, project.ID, "pypi")
	if pypiBefore.ComponentCount != 1 || pypiBefore.LastSuccessAt == "" {
		t.Fatalf("discovered pypi state = %+v", pypiBefore)
	}

	if err := os.Remove(filepath.Join(dir, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pypi failure after file removal", func() bool {
		state := projectEcoState(t, st, project.ID, "pypi")
		return countOf("pypi") == 2 && state.LastStatus == store.StatusFailed && state.LastError != nil
	})
	settle(testInterval)
	if countOf("npm") != 1 || countOf("pypi") != 2 {
		t.Fatalf("missing pypi file was rescanned repeatedly: npm=%d pypi=%d", countOf("npm"), countOf("pypi"))
	}
	pypiAfter := projectEcoState(t, st, project.ID, "pypi")
	if pypiAfter.LastSuccessAt != pypiBefore.LastSuccessAt || pypiAfter.ComponentCount != 1 {
		t.Fatalf("pypi failure lost last success: before=%+v after=%+v", pypiBefore, pypiAfter)
	}
	if !hasEcosystem("pypi") {
		t.Fatal("pypi row was removed instead of marked failed")
	}
}

func TestServiceAutoUpdateOnlyForAvailableEcosystems(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvData(t, osvDir, "npm")
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	project := newNpmProject(t, st, "a", lockContent("4.17.20"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval:       testInterval,
		UpdateInterval: time.Hour,
		Scan:           fake.scan(st),
		Update:         fake.update,
		Notify:         fake.notify,
		Now:            clock.Now,
		Logf:           fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "initial scan", func() bool { return fake.scanCount(project.ID) == 1 })
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 0 {
		t.Fatalf("update ran before the interval elapsed: %v", got)
	}

	clock.Advance(2 * time.Hour)
	waitFor(t, "automatic update", func() bool { return len(fake.updateIDs()) >= 1 })
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 1 || got[0] != "npm" {
		t.Fatalf("updated ecosystems = %v, want [npm]", got)
	}
	if fake.scanCount(project.ID) != 1 {
		t.Fatalf("project was rescanned after a no-op update: %d", fake.scanCount(project.ID))
	}
	if status := svc.Status(); status.Updating {
		t.Fatalf("Updating still true: %+v", status)
	}
}

func TestServiceAutoUpdateDisabled(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvData(t, osvDir, "npm")
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	project := newNpmProject(t, st, "a", lockContent("4.17.20"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval, UpdateInterval: 0, Scan: fake.scan(st),
		Update: fake.update, Notify: fake.notify, Now: clock.Now, Logf: fake.logf,
	})
	svc.Start(ctx)
	waitFor(t, "initial scan", func() bool { return fake.scanCount(project.ID) == 1 })
	clock.Advance(48 * time.Hour)
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 0 {
		t.Fatalf("disabled update interval still ran updates: %v", got)
	}
}

func TestServiceUpdateErrorIsRecordedAndLoopContinues(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvData(t, osvDir, "npm")
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	fake.updateErr = fmt.Errorf("update boom")
	project := newNpmProject(t, st, "a", lockContent("4.17.20"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval, UpdateInterval: time.Hour, Scan: fake.scan(st),
		Update: fake.update, Notify: fake.notify, Now: clock.Now, Logf: fake.logf,
	})
	svc.Start(ctx)
	waitFor(t, "initial scan", func() bool { return fake.scanCount(project.ID) == 1 })
	clock.Advance(2 * time.Hour)
	waitFor(t, "failing update attempt", func() bool { return len(fake.updateIDs()) >= 1 })
	waitFor(t, "error recorded", func() bool { return svc.Status().LastError == "update boom" })
	if !strings.Contains(fake.logText(), "update npm failed: update boom") {
		t.Fatalf("update error was not logged: %s", fake.logText())
	}
	if err := os.WriteFile(filepath.Join(project.Path, "package-lock.json"), []byte(lockContent("4.17.99")), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rescan after failed update", func() bool { return fake.scanCount(project.ID) == 2 })
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 1 {
		t.Fatalf("update pass repeated without clock advance: %v", got)
	}
}

func TestServiceScanErrorContinuesWithNextEcosystem(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	cleanFake := newFakeState()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mixed, err := st.CreateProject("mixed", dir, []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}

	// Inject failure for only npm while pypi succeeds.
	scanErrByEco := map[string]error{"npm": fmt.Errorf("npm boom")}
	scan := func(id int64, eco string) (service.ScanResult, error) {
		if err := scanErrByEco[eco]; err != nil {
			return service.ScanResult{}, err
		}
		return cleanFake.scan(st)(id, eco)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{Interval: testInterval, Scan: scan, Update: cleanFake.update, Now: clock.Now, Logf: cleanFake.logf})
	svc.Start(ctx)

	waitFor(t, "pypi scan despite npm error", func() bool { return cleanFake.scanCount(mixed.ID, "pypi") == 1 })
	waitFor(t, "scan error recorded", func() bool { return svc.Status().LastError == "npm boom" })
	if !strings.Contains(cleanFake.logText(), "scan project") || !strings.Contains(cleanFake.logText(), "npm boom") {
		t.Fatalf("scan error was not logged: %s", cleanFake.logText())
	}
	settle(testInterval)
	if cleanFake.scanCount(mixed.ID, "pypi") != 1 {
		t.Fatalf("healthy ecosystem was rescanned: %d", cleanFake.scanCount(mixed.ID, "pypi"))
	}
}

func TestServiceDownloadsOnlyUsedEcosystemsOnDemand(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	npm := newNpmProject(t, st, "a", lockContent("4.17.20"))

	var mu sync.Mutex
	var updates []string
	update := func(id string, progress func(string)) error {
		mu.Lock()
		updates = append(updates, id)
		mu.Unlock()
		return writeOsvDataErr(osvDir, id)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: time.Hour, UpdateInterval: time.Hour, Scan: fake.scan(st),
		Update: update, Notify: fake.notify, Now: clock.Now, Logf: fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "npm download and scan", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(updates) == 1 && updates[0] == "npm" && fake.scanCount(npm.ID) == 1
	})
	settle(testInterval)
	mu.Lock()
	if len(updates) != 1 || updates[0] != "npm" {
		mu.Unlock()
		t.Fatalf("initial downloads = %v, want only npm", updates)
	}
	mu.Unlock()

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644)
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.3\n"), 0o644)
	mixed, err := st.CreateProject("mixed-app", dir, []string{"npm", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	svc.Trigger()
	waitFor(t, "pypi download from mixed project's ecosystems", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(updates) == 2 && updates[1] == "pypi" && fake.scanCount(mixed.ID, "pypi") == 1
	})
	settle(testInterval)
	mu.Lock()
	got := append([]string(nil), updates...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "npm" || got[1] != "pypi" {
		t.Fatalf("on-demand downloads = %v, want [npm pypi]", got)
	}
}

func TestServiceNotifyOnlyOnObservedChange(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	fake := newFakeState()
	newNpmProject(t, st, "a", lockContent("4.17.20"))

	scanErrText := "scan boom"
	var notifyCount int
	svc := New(st, Options{
		Interval: time.Hour,
		Scan: func(id int64, eco string) (service.ScanResult, error) {
			if scanErrText != "" {
				return service.ScanResult{}, fmt.Errorf("%s", scanErrText)
			}
			return fake.scan(st)(id, eco)
		},
		Update: fake.update, Notify: func() { notifyCount++ }, Now: newFakeClock().Now, Logf: fake.logf,
	})
	ctx := context.Background()
	svc.tick(ctx)
	if notifyCount != 1 {
		t.Fatalf("notifies after first failing tick = %d, want 1", notifyCount)
	}
	for i := 0; i < 3; i++ {
		svc.tick(ctx)
	}
	if notifyCount != 1 {
		t.Fatalf("identical failing ticks triggered %d notifies, want 1", notifyCount)
	}

	scanErrText = "different scan boom"
	svc.tick(ctx)
	if notifyCount != 2 {
		t.Fatalf("changed error notifies = %d, want 2", notifyCount)
	}

	scanErrText = ""
	svc.tick(ctx)
	if svc.Status().LastError != "" {
		t.Fatalf("LastError not cleared after clean cycle: %q", svc.Status().LastError)
	}
	if notifyCount <= 2 {
		t.Fatalf("state recovery did not notify: %d", notifyCount)
	}
}

func TestServiceUpdateCycleKeepsFailureUntilCleanCycle(t *testing.T) {
	osvDir := t.TempDir()
	t.Setenv("OSV_DATA_DIR", osvDir)
	writeOsvData(t, osvDir, "npm")
	writeOsvData(t, osvDir, "pypi")
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	newNpmProject(t, st, "a", lockContent("4.17.20"))

	failNpm := true
	update := func(id string, progress func(string)) error {
		if id == "npm" && failNpm {
			return fmt.Errorf("npm update failed")
		}
		return nil
	}
	svc := New(st, Options{
		Interval: time.Hour, UpdateInterval: time.Hour, Scan: fake.scan(st),
		Update: update, Now: clock.Now, Logf: fake.logf,
	})
	svc.lastUpdate = clock.Now()
	ctx := context.Background()
	clock.Advance(2 * time.Hour)
	svc.tick(ctx)
	if got := svc.Status().LastError; got != "npm update failed" {
		t.Fatalf("LastError after one failed ecosystem = %q", got)
	}

	failNpm = false
	clock.Advance(2 * time.Hour)
	svc.tick(ctx)
	if got := svc.Status().LastError; got != "" {
		t.Fatalf("LastError after clean update cycle = %q, want empty", got)
	}
}

func TestStartReturnsImmediatelyAndStopsOnCancel(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	project := newNpmProject(t, st, "a", lockContent("4.17.20"))

	release := make(chan struct{})
	started := make(chan struct{}, 1)
	scan := fake.scan(st)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := New(st, Options{
		Interval: testInterval,
		Scan: func(id int64, eco string) (service.ScanResult, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return scan(id, eco)
		},
		Update: fake.update, Notify: fake.notify, Now: clock.Now, Logf: fake.logf,
	})

	returned := make(chan struct{})
	go func() {
		svc.Start(ctx)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Start blocked until the first scan finished")
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("loop did not start scanning")
	}

	cancel()
	close(release)
	waitFor(t, "first scan and notify", func() bool {
		return fake.scanCount(project.ID) == 1 && fake.notifyCount() == 1
	})

	settle(testInterval)
	scansAfterCancel := fake.totalScans()
	notifiesAfterCancel := fake.notifyCount()
	if scansAfterCancel != 1 || notifiesAfterCancel != 1 {
		t.Fatalf("after cancel: scans=%d notifies=%d, want 1 and 1", scansAfterCancel, notifiesAfterCancel)
	}
	settle(testInterval)
	if fake.totalScans() != scansAfterCancel || fake.notifyCount() != notifiesAfterCancel {
		t.Fatalf("loop kept running after cancel: scans %d -> %d, notifies %d -> %d",
			scansAfterCancel, fake.totalScans(), notifiesAfterCancel, fake.notifyCount())
	}
}
