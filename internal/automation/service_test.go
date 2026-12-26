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

// fakeState records what the service asked for and emulates the real scan
// side effect (storing a successful result with the current fingerprints).
type fakeState struct {
	mu        sync.Mutex
	scans     map[int64]int
	updates   []string
	updateErr error
	scanErr   map[int64]error
	notifies  int
	logs      []string
}

func newFakeState() *fakeState {
	return &fakeState{scans: map[int64]int{}, scanErr: map[int64]error{}}
}

func (f *fakeState) scan(st *store.Store) func(int64) (service.ScanResult, error) {
	return func(id int64) (service.ScanResult, error) {
		f.mu.Lock()
		f.scans[id]++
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
		sourceHash, osvStamp := service.Fingerprint(*project)
		if err := st.SaveScanSuccess(id, 0, sourceHash, osvStamp, nil); err != nil {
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

func (f *fakeState) scanCount(id int64) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scans[id]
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
	project, err := st.CreateProject(name, dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func lockContent(version string) string {
	return `{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"` + version + `"}}}`
}

// writeOsvData creates a minimal readable single-file OSV database
// (format_version 3) for one ecosystem in dir.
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

// settle waits a few poll intervals so extra ticks can run.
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

	// First reconcile scans each project once and notifies.
	waitFor(t, "initial scans", func() bool { return fake.scanCount(a.ID) == 1 && fake.scanCount(b.ID) == 1 })
	waitFor(t, "initial notifies", func() bool { return fake.notifyCount() >= 2 })
	if got := fake.notifyCount(); got != 2 {
		t.Fatalf("notifies after first reconcile = %d, want 2", got)
	}

	// Later ticks see equal fingerprints and scan nothing.
	settle(testInterval)
	if fake.scanCount(a.ID) != 1 || fake.scanCount(b.ID) != 1 || fake.totalScans() != 2 {
		t.Fatalf("unchanged projects were rescanned: a=%d b=%d", fake.scanCount(a.ID), fake.scanCount(b.ID))
	}
	if fake.notifyCount() != 2 {
		t.Fatalf("unchanged ticks should not notify: %d", fake.notifyCount())
	}

	// Modifying one lockfile triggers a rescan of that project only.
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
	if status.Scanning || status.Updating {
		t.Fatalf("idle status still busy: %+v", status)
	}
	if status.LastCheck.IsZero() || status.LastScanAt.IsZero() {
		t.Fatalf("timestamps not recorded: %+v", status)
	}
	if status.LastScanProjectID != a.ID || status.LastScanProject != "a" {
		t.Fatalf("last scanned project = %d/%q, want %d/%q", status.LastScanProjectID, status.LastScanProject, a.ID, a.Name)
	}
	if status.LastError != "" {
		t.Fatalf("unexpected last error: %q", status.LastError)
	}
}

func TestServiceRescansProjectWithEmptyFingerprintAttemptOnce(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()

	project := newNpmProject(t, st, "legacy", lockContent("4.17.20"))
	// A result written before fingerprints existed (empty fingerprints).
	if err := st.SaveScanSuccess(project.ID, 0, "", "", nil); err != nil {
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

	waitFor(t, "rescan of empty-fingerprint project", func() bool { return fake.scanCount(project.ID) == 1 })
	settle(testInterval)
	if fake.scanCount(project.ID) != 1 {
		t.Fatalf("project was rescanned %d times, want exactly 1", fake.scanCount(project.ID))
	}
	hash, stamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil || !ok || hash == "" || stamp != "" {
		t.Fatalf("latest fingerprints = %q %q ok=%v err=%v", hash, stamp, ok, err)
	}
}

func TestServiceDoesNotRescanAfterFailedScan(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()

	// A lockfile that cannot be parsed: the real ScanProject stores a failed
	// attempt with its fingerprints and returns a failed result, not an error.
	project := newNpmProject(t, st, "broken", `{not json`)

	var mu sync.Mutex
	scans := 0
	scan := func(id int64) (service.ScanResult, error) {
		mu.Lock()
		scans++
		mu.Unlock()
		return service.ScanProject(st, id)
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
		if scanCount() != 1 {
			return false
		}
		p, err := st.GetProject(project.ID)
		return err == nil && p != nil && p.LastStatus == store.StatusFailed
	})
	// The failed attempt stored its fingerprints, so later ticks see an
	// unchanged project and do not rescan it.
	settle(testInterval)
	if got := scanCount(); got != 1 {
		t.Fatalf("failing project was rescanned %d times, want exactly 1", got)
	}
	hash, stamp, ok, err := st.ProjectScanFingerprint(project.ID)
	if err != nil || !ok || hash == "" || stamp != "" {
		t.Fatalf("failed attempt fingerprints = %q %q ok=%v err=%v", hash, stamp, ok, err)
	}
	state, err := st.GetProject(project.ID)
	if err != nil || state == nil {
		t.Fatalf("project: %+v %v", state, err)
	}
	if state.LastError == nil || state.LastSuccessAt != "" || state.ComponentCount != 0 {
		t.Fatalf("first failed attempt state: %+v", state)
	}
	hits, err := st.HitsForProjects(nil)
	if err != nil || len(hits) != 0 {
		t.Fatalf("failed scan produced hits: %+v %v", hits, err)
	}

	// Fixing the lockfile changes the fingerprint and triggers a rescan.
	if err := os.WriteFile(filepath.Join(project.Path, "package-lock.json"), []byte(lockContent("4.17.20")), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rescan after lockfile fix", func() bool {
		if scanCount() != 2 {
			return false
		}
		p, err := st.GetProject(project.ID)
		return err == nil && p != nil && p.LastStatus == store.StatusSuccess
	})
	settle(testInterval)
	if got := scanCount(); got != 2 {
		t.Fatalf("scans after lockfile fix = %d, want 2", got)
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

	// Advancing the fake clock past UpdateInterval triggers exactly one update
	// pass, and only for the ecosystem that has local data.
	clock.Advance(2 * time.Hour)
	waitFor(t, "automatic update", func() bool { return len(fake.updateIDs()) >= 1 })
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 1 || got[0] != "npm" {
		t.Fatalf("updated ecosystems = %v, want [npm]", got)
	}
	// The OSV database did not change, so the reconcile after the update must
	// not rescan the project.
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
		Interval:       testInterval,
		UpdateInterval: 0,
		Scan:           fake.scan(st),
		Update:         fake.update,
		Notify:         fake.notify,
		Now:            clock.Now,
		Logf:           fake.logf,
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
	clock.Advance(2 * time.Hour)
	waitFor(t, "failing update attempt", func() bool { return len(fake.updateIDs()) >= 1 })
	waitFor(t, "error recorded", func() bool { return svc.Status().LastError == "update boom" })
	if !strings.Contains(fake.logText(), "update npm failed: update boom") {
		t.Fatalf("update error was not logged: %s", fake.logText())
	}

	// The loop keeps running: a lockfile change still triggers a rescan and
	// the update pass is not repeated until the interval elapses again.
	if err := os.WriteFile(filepath.Join(project.Path, "package-lock.json"), []byte(lockContent("4.17.99")), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rescan after failed update", func() bool { return fake.scanCount(project.ID) == 2 })
	settle(testInterval)
	if got := fake.updateIDs(); len(got) != 1 {
		t.Fatalf("update pass repeated without clock advance: %v", got)
	}
}

func TestServiceScanErrorContinuesWithNextProject(t *testing.T) {
	t.Setenv("OSV_DATA_DIR", t.TempDir())
	st := newTestStore(t)
	clock := newFakeClock()
	fake := newFakeState()
	a := newNpmProject(t, st, "a", lockContent("4.17.20"))
	b := newNpmProject(t, st, "b", lockContent("4.17.20"))
	fake.scanErr[a.ID] = fmt.Errorf("scan boom")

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

	waitFor(t, "scan of second project", func() bool { return fake.scanCount(b.ID) == 1 })
	waitFor(t, "scan error recorded", func() bool { return svc.Status().LastError == "scan boom" })
	if !strings.Contains(fake.logText(), "scan project") || !strings.Contains(fake.logText(), "scan boom") {
		t.Fatalf("scan error was not logged: %s", fake.logText())
	}
	// The failing project has no stored fingerprint, so it is retried on later
	// ticks; the healthy project is not rescanned.
	settle(testInterval)
	if fake.scanCount(b.ID) != 1 {
		t.Fatalf("healthy project was rescanned: %d", fake.scanCount(b.ID))
	}
	if fake.scanCount(a.ID) < 1 {
		t.Fatalf("failing project was never attempted: %d", fake.scanCount(a.ID))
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
		Interval:       time.Hour,
		UpdateInterval: time.Hour,
		Scan:           fake.scan(st),
		Update:         update,
		Notify:         fake.notify,
		Now:            clock.Now,
		Logf:           fake.logf,
	})
	svc.Start(ctx)

	waitFor(t, "npm download and scan", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(updates) == 1 && updates[0] == "npm" && fake.scanCount(npm.ID) == 1
	})
	settle(testInterval)
	mu.Lock()
	got := append([]string(nil), updates...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "npm" {
		t.Fatalf("initial downloads = %v, want only npm", got)
	}

	// Adding a project of another ecosystem and nudging the service downloads
	// only that ecosystem, not all 16.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pypi, err := st.CreateProject("pypi-app", dir, "pypi")
	if err != nil {
		t.Fatal(err)
	}
	svc.Trigger()
	waitFor(t, "pypi download and scan", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(updates) == 2 && updates[1] == "pypi" && fake.scanCount(pypi.ID) == 1
	})
	settle(testInterval)
	mu.Lock()
	got = append([]string(nil), updates...)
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
		Scan: func(id int64) (service.ScanResult, error) {
			if scanErrText != "" {
				return service.ScanResult{}, fmt.Errorf("%s", scanErrText)
			}
			return fake.scan(st)(id)
		},
		Update: fake.update,
		Notify: func() { notifyCount++ },
		Now:    newFakeClock().Now,
		Logf:   fake.logf,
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

	// A later cycle with no errors writes a result and clears LastError.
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
		Interval:       time.Hour,
		UpdateInterval: time.Hour,
		Scan:           fake.scan(st),
		Update:         update,
		Now:            clock.Now,
		Logf:           fake.logf,
	})
	svc.lastUpdate = clock.Now()
	ctx := context.Background()
	clock.Advance(2 * time.Hour)
	svc.tick(ctx)
	// pypi runs after npm and succeeds, but must not erase npm's error.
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
		Scan: func(id int64) (service.ScanResult, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return scan(id)
		},
		Update: fake.update,
		Notify: fake.notify,
		Now:    clock.Now,
		Logf:   fake.logf,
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

	// Cancel while the first scan is still blocked; once the scan returns, the
	// loop must observe the cancellation and exit instead of ticking again.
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
