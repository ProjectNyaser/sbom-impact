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
	// Scan rescans one project; nil means service.ScanProject(st, id).
	Scan func(id int64) (service.ScanResult, error)
	// Update syncs one ecosystem's OSV database; nil means
	// osv.UpdateEcosystem(id, osv.UpdateOptions{Progress: ...}).
	Update func(id string, progress func(string)) error
	// Notify is called from the service goroutine after state changes or
	// snapshots are written (UI reload hook).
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

	mu     sync.Mutex
	status Status
	// lastUpdate is only touched by the loop goroutine.
	lastUpdate time.Time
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
		opts.Scan = func(id int64) (service.ScanResult, error) {
			return service.ScanProject(st, id)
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
	return &Service{st: st, opts: opts}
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
	s.reconcile(ctx)
	ticker := time.NewTicker(s.opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

func (s *Service) tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := s.opts.Now()
	if s.opts.UpdateInterval > 0 && now.Sub(s.lastUpdate) >= s.opts.UpdateInterval {
		s.updateAll(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	s.reconcile(ctx)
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
			s.mu.Lock()
			s.status.LastError = err.Error()
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	s.status.Updating = false
	s.mu.Unlock()
	if changed {
		s.notify()
	}
}

// reconcile rescans every project whose lockfile hash or OSV data stamp differs
// from its latest snapshot.
func (s *Service) reconcile(ctx context.Context) {
	projects, err := s.st.ListProjects()
	if err != nil {
		s.opts.Logf("automation: list projects: %v", err)
		s.mu.Lock()
		s.status.LastError = err.Error()
		s.mu.Unlock()
		s.notify()
		return
	}
	s.mu.Lock()
	s.status.LastCheck = s.opts.Now()
	s.mu.Unlock()
	stamps := map[string]string{}
	for _, p := range projects {
		if ctx.Err() != nil {
			return
		}
		project := store.Project{ID: p.ID, Name: p.Name, Path: p.Path, Ecosystem: p.Ecosystem, CreatedAt: p.CreatedAt}
		osvStamp, cached := stamps[project.Ecosystem]
		if !cached {
			osvStamp = osv.DataStamp(project.Ecosystem)
			stamps[project.Ecosystem] = osvStamp
		}
		sourceHash := service.LockfileHash(project)
		latestSource, latestOsv, ok, err := s.st.LatestSnapshotFingerprints(project.ID)
		if err != nil {
			s.opts.Logf("automation: read fingerprints for project %d: %v", project.ID, err)
			s.mu.Lock()
			s.status.LastError = err.Error()
			s.mu.Unlock()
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
		_, scanErr := s.opts.Scan(project.ID)
		s.mu.Lock()
		s.status.Scanning = false
		s.status.LastScanAt = s.opts.Now()
		if scanErr != nil {
			s.status.LastError = scanErr.Error()
		}
		s.mu.Unlock()
		if scanErr != nil {
			s.opts.Logf("automation: scan project %d (%s) failed: %v", project.ID, project.Name, scanErr)
		}
		s.notify()
	}
}

func (s *Service) notify() {
	if s.opts.Notify != nil {
		s.opts.Notify()
	}
}
