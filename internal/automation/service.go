// Package automation runs the resident background service that watches project
// lockfiles and the local OSV databases and rescans a project only when one of
// its fingerprints changed.
package automation

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/osv"
	"sbom-impact/internal/service"
	"sbom-impact/internal/store"
)

// Options configures a Service. Zero values pick the production defaults.
type Options struct {
	// Interval is the poll interval; <= 0 means 60s.
	Interval time.Duration
	// UpdateInterval is the automatic OSV update period; <= 0 disables it.
	UpdateInterval time.Duration
	// Scan rescans one ecosystem of a project; nil means service.ScanProjectEcosystem.
	Scan func(id int64, ecosystemID string) (service.ScanResult, error)
	// Update syncs one ecosystem's OSV database; nil means
	// osv.UpdateEcosystem(id, osv.UpdateOptions{Progress: ...}).
	Update func(id string, progress func(string)) error
	// Notify is called from the service goroutine after state changes or scans
	// are stored (UI reload hook).
	Notify func()
	// Now overrides time.Now (tests).
	Now func() time.Time
	// Logf overrides log.Printf.
	Logf func(format string, args ...any)
}

// Status is a snapshot of the service state, safe to read from any goroutine.
type Status struct {
	LastCheck         time.Time
	LastScanProjectID int64
	LastScanProject   string
	LastScanAt        time.Time
	Scanning          bool
	Updating          bool
	LastError         string
}

// Service polls project fingerprints and rescans changed projects. All work
// runs sequentially in one goroutine started by Start.
type Service struct {
	st   *store.Store
	opts Options

	mu             sync.Mutex
	status         Status
	errSeq         uint64
	projectCount   int
	scanChanges    uint64
	updateChanges  uint64
	lastNotifyKey  notifyKey
	lastNotifySent bool
	// lastUpdate and initialAttempts are only touched by the loop goroutine.
	lastUpdate      time.Time
	initialAttempts map[string]time.Time
	wake            chan struct{}
}

type notifyKey struct {
	projectCount  int
	scanning      bool
	updating      bool
	lastError     string
	scanChanges   uint64
	updateChanges uint64
}

// New builds a Service with defaults filled in. Call Start to run it.
func New(st *store.Store, opts Options) *Service {
	if opts.Interval <= 0 {
		opts.Interval = 60 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.Scan == nil {
		opts.Scan = func(id int64, ecosystemID string) (service.ScanResult, error) {
			return service.ScanProjectEcosystem(st, id, ecosystemID)
		}
	}
	if opts.Update == nil {
		opts.Update = func(id string, progress func(string)) error {
			_, err := osv.UpdateEcosystem(id, osv.UpdateOptions{
				Progress: func(downloaded, total int64) {
					if progress != nil {
						progress(fmt.Sprintf("%d/%d", downloaded, total))
					}
				},
			})
			return err
		}
	}
	return &Service{
		st:              st,
		opts:            opts,
		initialAttempts: map[string]time.Time{},
		wake:            make(chan struct{}, 1),
	}
}

// Trigger asks the loop to check projects and ecosystems soon instead of
// waiting for the next poll tick. It is safe to call from any goroutine.
func (s *Service) Trigger() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Start launches the loop goroutine and returns immediately. The loop stops
// when ctx is done.
func (s *Service) Start(ctx context.Context) {
	go s.loop(ctx)
}

// Status returns a copy of the current service status.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *Service) loop(ctx context.Context) {
	s.lastUpdate = s.opts.Now()
	s.runCycle(ctx, false)
	ticker := time.NewTicker(s.opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			s.tick(ctx)
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

func (s *Service) tick(ctx context.Context) {
	s.runCycle(ctx, true)
}

func (s *Service) runCycle(ctx context.Context, checkUpdate bool) {
	if ctx.Err() != nil {
		return
	}
	startErrSeq := s.errorSeqValue()
	now := s.opts.Now()
	if checkUpdate && s.opts.UpdateInterval > 0 && now.Sub(s.lastUpdate) >= s.opts.UpdateInterval {
		s.updateAll(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	s.discoverEcosystems(ctx)
	if ctx.Err() != nil {
		return
	}
	s.ensureUsedEcosystems(ctx)
	if ctx.Err() != nil {
		return
	}
	s.reconcile(ctx)
	if ctx.Err() == nil {
		s.clearLastErrorIfUnchanged(startErrSeq)
		s.notify()
	}
}

// discoverEcosystems re-checks each project directory and attaches supported
// ecosystems that appeared since the project was added. Existing rows are
// kept even when their dependency file disappears; reconcile then records the
// failed scan while preserving their last successful results.
func (s *Service) discoverEcosystems(ctx context.Context) {
	projects, err := s.st.ListProjects()
	if err != nil {
		s.opts.Logf("automation: list projects for ecosystem discovery: %v", err)
		s.recordError(err.Error())
		return
	}
	for _, p := range projects {
		if ctx.Err() != nil {
			return
		}
		added, err := service.SyncProjectEcosystems(s.st, p.ID)
		if err != nil {
			s.opts.Logf("automation: discover ecosystems for project %d (%s): %v", p.ID, p.Name, err)
			s.recordError(err.Error())
			continue
		}
		if len(added) > 0 {
			s.opts.Logf("automation: project %d (%s) discovered ecosystems %v", p.ID, p.Name, added)
		}
	}
}

// ensureUsedEcosystems downloads the OSV database for an ecosystem the first
// time a project using it exists. Missing ecosystems are attempted at most once
// per hour so a failed download does not hammer the network on every tick.
func (s *Service) ensureUsedEcosystems(ctx context.Context) {
	projects, err := s.st.ListProjects()
	if err != nil {
		s.opts.Logf("automation: list projects for initial download: %v", err)
		s.recordError(err.Error())
		return
	}
	now := s.opts.Now()
	seen := map[string]bool{}
	for _, p := range projects {
		if ctx.Err() != nil {
			return
		}
		for _, id := range p.Ecosystems {
			if ctx.Err() != nil {
				return
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			if osv.DataAvailable(id) {
				continue
			}
			if last, ok := s.initialAttempts[id]; ok && now.Sub(last) < time.Hour {
				continue
			}
			s.initialAttempts[id] = now
			s.mu.Lock()
			s.status.Updating = true
			s.mu.Unlock()
			updateErr := s.opts.Update(id, nil)
			s.mu.Lock()
			s.status.Updating = false
			if updateErr != nil {
				s.status.LastError = updateErr.Error()
				s.errSeq++
			}
			s.mu.Unlock()
			if updateErr != nil {
				s.opts.Logf("automation: initial download %s failed: %v", id, updateErr)
			}
		}
	}
}

// updateAll syncs every ecosystem that already has a readable local OSV
// database. Ecosystems without local data are never downloaded automatically.
func (s *Service) updateAll(ctx context.Context) {
	s.lastUpdate = s.opts.Now()
	s.mu.Lock()
	s.status.Updating = true
	s.mu.Unlock()
	changed := false
	for _, id := range ecosystem.IDs() {
		if ctx.Err() != nil {
			break
		}
		if !osv.DataAvailable(id) {
			continue
		}
		changed = true
		if err := s.opts.Update(id, nil); err != nil {
			s.opts.Logf("automation: update %s failed: %v", id, err)
			s.recordError(err.Error())
		}
	}
	s.mu.Lock()
	s.status.Updating = false
	if changed {
		s.updateChanges++
	}
	s.mu.Unlock()
	if changed {
		s.notify()
	}
}

// reconcile rescans every ecosystem whose lockfile hash or OSV data stamp
// differs from its latest scan attempt. Failed scans store their fingerprints
// per ecosystem, so unchanged failing ecosystems are not retried every tick.
func (s *Service) reconcile(ctx context.Context) {
	projects, err := s.st.ListProjects()
	if err != nil {
		s.opts.Logf("automation: list projects: %v", err)
		s.recordError(err.Error())
		s.notify()
		return
	}
	s.mu.Lock()
	s.status.LastCheck = s.opts.Now()
	s.projectCount = len(projects)
	s.mu.Unlock()
	stamps := map[string]string{}
	for _, p := range projects {
		if ctx.Err() != nil {
			return
		}
		project := store.Project{ID: p.ID, Name: p.Name, Path: p.Path, CreatedAt: p.CreatedAt}
		states, err := s.st.ListProjectEcosystems(p.ID)
		if err != nil {
			s.opts.Logf("automation: list ecosystems for project %d: %v", p.ID, err)
			s.recordError(err.Error())
			continue
		}
		for _, state := range states {
			if ctx.Err() != nil {
				return
			}
			ecosystemID := state.Ecosystem
			osvStamp, cached := stamps[ecosystemID]
			if !cached {
				osvStamp = osv.DataStamp(ecosystemID)
				stamps[ecosystemID] = osvStamp
			}
			sourceHash := service.LockfileHash(project, ecosystemID)
			latestSource, latestOsv, ok, err := s.st.ProjectScanFingerprint(project.ID, ecosystemID)
			if err != nil {
				s.opts.Logf("automation: read fingerprints for project %d (%s): %v", project.ID, ecosystemID, err)
				s.recordError(err.Error())
				s.notify()
				continue
			}
			if ok && latestSource == sourceHash && latestOsv == osvStamp {
				continue
			}
			s.mu.Lock()
			s.status.Scanning = true
			s.status.LastScanProjectID = project.ID
			s.status.LastScanProject = project.Name
			s.mu.Unlock()
			_, scanErr := s.opts.Scan(project.ID, ecosystemID)
			s.mu.Lock()
			s.status.Scanning = false
			s.status.LastScanAt = s.opts.Now()
			if scanErr != nil {
				s.status.LastError = scanErr.Error()
				s.errSeq++
			} else {
				s.scanChanges++
			}
			s.mu.Unlock()
			if scanErr != nil {
				s.opts.Logf("automation: scan project %d (%s) ecosystem %s failed: %v", project.ID, project.Name, ecosystemID, scanErr)
			}
			s.notify()
		}
	}
}

func (s *Service) recordError(message string) {
	s.mu.Lock()
	s.status.LastError = message
	s.errSeq++
	s.mu.Unlock()
}

func (s *Service) errorSeqValue() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.errSeq
}

func (s *Service) clearLastErrorIfUnchanged(seq uint64) {
	s.mu.Lock()
	if s.errSeq == seq {
		s.status.LastError = ""
	}
	s.mu.Unlock()
}

func (s *Service) notify() {
	s.mu.Lock()
	key := notifyKey{
		projectCount:  s.projectCount,
		scanning:      s.status.Scanning,
		updating:      s.status.Updating,
		lastError:     s.status.LastError,
		scanChanges:   s.scanChanges,
		updateChanges: s.updateChanges,
	}
	if s.lastNotifySent && key == s.lastNotifyKey {
		s.mu.Unlock()
		return
	}
	s.lastNotifyKey = key
	s.lastNotifySent = true
	fn := s.opts.Notify
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}
