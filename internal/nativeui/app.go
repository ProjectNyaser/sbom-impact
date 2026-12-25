// Package nativeui is the MyGO native UI of sbom-impact: the four pages
// (projects, impact report, snapshot history, vulnerability library) drawn by
// package ui.
package nativeui

import (
	"fmt"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/automation"
	"sbom-impact/internal/report"
	"sbom-impact/internal/service"
	"sbom-impact/internal/store"
)

type App struct {
	st     *store.Store
	scanFn func(id int64) (service.ScanResult, error)

	closed   bool
	scanGen  uint64
	scanJobs map[int64]uint64

	tab *ui.Signal[int]

	// mount is a constant signal used to run a Watch once on mount without
	// depending on any changing state.
	mount *ui.Signal[int]

	themeMode     *ui.Signal[string]
	systemDark    *ui.Signal[bool]
	themeIsDark   func() bool
	themeSourceFn func(string)

	projects       *ui.Signal[[]store.ProjectSummary]
	projectsError  *ui.Signal[string]
	formName       *ui.Signal[string]
	formPath       *ui.Signal[string]
	formEcosystem  *ui.Signal[string]
	formError      *ui.Signal[string]
	formDetectHint *ui.Signal[string]
	pickBusy       *ui.Signal[bool]
	pickDirFn      func() (string, error)
	detectFn       func(root string) (id string, evidence string, ok bool)
	lastDetectPath string
	scanMessages   *ui.Signal[map[int64]string]
	scanning       *ui.Signal[map[int64]bool]
	confirmDelete  *ui.Signal[int64]

	selectedProjects   *ui.Signal[map[int64]bool]
	confirmBatchDelete *ui.Signal[bool]
	batchScanning      *ui.Signal[bool]
	batchProgress      *ui.Signal[string]
	batchGen           uint64

	reportSeq       uint64
	reportData      *ui.Signal[report.Impact]
	reportError     *ui.Signal[string]
	filterProject   *ui.Signal[string]
	filterSeverity  *ui.Signal[string]
	filterOSV       *ui.Signal[string]
	filterComponent *ui.Signal[string]
	expanded        *ui.Signal[string]

	snapProject *ui.Signal[string]
	snapView    *ui.Signal[bool]
	snapshots   *ui.Signal[[]store.SnapshotSummary]
	snapError   *ui.Signal[string]
	snapMissing *ui.Signal[bool]
	addFormOpen *ui.Signal[bool]

	indexGen        uint64
	indexRows       *ui.Signal[[]IndexRow]
	indexReadyCount *ui.Signal[int]
	indexBusy       *ui.Signal[bool]
	indexProgress   *ui.Signal[string]
	indexError      *ui.Signal[string]
	updateFn        func(id string, report func(string)) error
	indexMu         sync.Mutex

	autoStatus         *ui.Signal[string]
	autoMu             sync.Mutex
	auto               *automation.Service
	autoInterval       time.Duration
	autoUpdateInterval time.Duration
	autoPollStarted    bool
	ctxMu              sync.Mutex
	uiCtx              *ui.Context
}

// rootContext returns the window's root UI context captured by View, falling
// back to the caller's context when View has not run yet (as in tests that
// only exercise helpers). Updates started from a pane use it so their
// progress callbacks keep reaching the window after the pane unmounts.
func (a *App) rootContext(fallback *ui.Context) *ui.Context {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c == nil {
		return fallback
	}
	return c
}

func New(st *store.Store) *App {
	a := &App{
		st:                 st,
		scanJobs:           map[int64]uint64{},
		tab:                ui.NewSignal(0),
		mount:              ui.NewSignal(0),
		themeMode:          ui.NewSignal(themeModeSystem),
		systemDark:         ui.NewSignal(false),
		projects:           ui.NewSignalFunc([]store.ProjectSummary{}, nil),
		projectsError:      ui.NewSignal(""),
		formName:           ui.NewSignal(""),
		formPath:           ui.NewSignal(""),
		formEcosystem:      ui.NewSignal("npm"),
		formError:          ui.NewSignal(""),
		formDetectHint:     ui.NewSignal(""),
		pickBusy:           ui.NewSignal(false),
		scanMessages:       ui.NewSignalFunc(map[int64]string{}, maps.Equal),
		scanning:           ui.NewSignalFunc(map[int64]bool{}, maps.Equal),
		confirmDelete:      ui.NewSignal(int64(0)),
		selectedProjects:   ui.NewSignalFunc(map[int64]bool{}, maps.Equal),
		confirmBatchDelete: ui.NewSignal(false),
		batchScanning:      ui.NewSignal(false),
		batchProgress:      ui.NewSignal(""),
		reportData:         ui.NewSignalFunc(report.Impact{}, func(a, b report.Impact) bool { return reflect.DeepEqual(a, b) }),
		reportError:        ui.NewSignal(""),
		filterProject:      ui.NewSignal(""),
		filterSeverity:     ui.NewSignal(""),
		filterOSV:          ui.NewSignal(""),
		filterComponent:    ui.NewSignal(""),
		expanded:           ui.NewSignal(""),
		snapProject:        ui.NewSignal(""),
		snapView:           ui.NewSignal(false),
		snapshots:          ui.NewSignalFunc([]store.SnapshotSummary{}, nil),
		snapError:          ui.NewSignal(""),
		snapMissing:        ui.NewSignal(false),
		addFormOpen:        ui.NewSignal(false),
		indexRows:          ui.NewSignalFunc([]IndexRow{}, nil),
		indexReadyCount:    ui.NewSignal(0),
		indexBusy:          ui.NewSignal(false),
		indexProgress:      ui.NewSignal(""),
		indexError:         ui.NewSignal(""),
		autoStatus:         ui.NewSignal(""),
	}
	a.reloadProjects()
	a.reloadReport(a.currentFilters())
	a.reloadSnapshots()
	a.initIndexHooks()
	a.reloadIndex()
	a.initPickerHooks()
	a.scanFn = func(id int64) (service.ScanResult, error) {
		return service.ScanProject(a.st, id)
	}
	return a
}

type filterKey struct {
	project   string
	severity  string
	osv       string
	component string
}

func filtersFromKey(k filterKey) report.Filters {
	filters := report.Filters{}
	if k.project != "" {
		if id, err := strconv.ParseInt(k.project, 10, 64); err == nil {
			filters.ProjectID = &id
		}
	}
	if k.severity != "" {
		severity := k.severity
		filters.Severity = &severity
	}
	if osv := strings.TrimSpace(k.osv); osv != "" {
		filters.OsvID = &osv
	}
	if component := strings.TrimSpace(k.component); component != "" {
		filters.Component = &component
	}
	return filters
}

func (a *App) currentFilters() report.Filters {
	return filtersFromKey(filterKey{
		project:   a.filterProject.Peek(),
		severity:  a.filterSeverity.Peek(),
		osv:       a.filterOSV.Peek(),
		component: a.filterComponent.Peek(),
	})
}

func (a *App) reloadProjects() {
	items, err := a.st.ListProjects()
	if err != nil {
		message := err.Error()
		if message == "" {
			message = "加载项目列表失败"
		}
		a.projectsError.Set(message)
		return
	}
	a.projectsError.Set("")
	a.projects.Set(items)
	a.pruneProjectSelection(items)
}

// reloadReport applies only the newest request, so an older result never
// overwrites a newer filter's result.
func (a *App) reloadReport(filters report.Filters) {
	a.reportSeq++
	seq := a.reportSeq
	impact, err := report.ImpactReport(a.st, filters)
	if seq != a.reportSeq {
		return
	}
	if err != nil {
		message := err.Error()
		if message == "" {
			message = "加载影响面报告失败"
		}
		a.reportError.Set(message)
		return
	}
	a.reportError.Set("")
	a.reportData.Set(impact)
}

func (a *App) reloadSnapshots() {
	a.snapMissing.Set(false)
	idStr := a.snapProject.Peek()
	if idStr == "" {
		items, err := a.st.ListAllSnapshots()
		if err != nil {
			message := err.Error()
			if message == "" {
				message = "加载快照失败"
			}
			a.snapError.Set(message)
			return
		}
		a.snapError.Set("")
		a.snapshots.Set(items)
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		a.snapshots.Set([]store.SnapshotSummary{})
		a.snapError.Set("")
		a.snapMissing.Set(true)
		return
	}
	project, err := a.st.GetProject(id)
	if err != nil {
		message := err.Error()
		if message == "" {
			message = "加载快照失败"
		}
		a.snapError.Set(message)
		return
	}
	if project == nil {
		a.snapshots.Set([]store.SnapshotSummary{})
		a.snapError.Set("")
		a.snapMissing.Set(true)
		return
	}
	items, err := a.st.ListSnapshots(id)
	if err != nil {
		message := err.Error()
		if message == "" {
			message = "加载快照失败"
		}
		a.snapError.Set(message)
		return
	}
	a.snapError.Set("")
	a.snapshots.Set(items)
}

func (a *App) setScanMessage(id int64, message string) {
	next := maps.Clone(a.scanMessages.Peek())
	if next == nil {
		next = map[int64]string{}
	}
	if message == "" {
		delete(next, id)
	} else {
		next[id] = message
	}
	a.scanMessages.Set(next)
}

func (a *App) addProject() {
	path := strings.TrimSpace(a.formPath.Peek())
	if path == "" {
		a.formError.Set("请填写本地项目路径")
		return
	}
	_, err := service.CreateProject(a.st, service.CreateInput{
		Name:      a.formName.Peek(),
		Path:      path,
		Ecosystem: a.formEcosystem.Peek(),
	})
	if err != nil {
		a.formError.Set(err.Error())
		return
	}
	a.formError.Set("")
	a.formName.Set("")
	a.formPath.Set("")
	a.formDetectHint.Set("")
	a.reloadProjects()
	a.reloadReport(a.currentFilters())
	a.autoMu.Lock()
	svc := a.auto
	a.autoMu.Unlock()
	if svc != nil {
		svc.Trigger()
	}
	ui.Current().Toast("已添加项目")
}

func (a *App) setScanning(id int64, scanning bool) {
	next := maps.Clone(a.scanning.Peek())
	if next == nil {
		next = map[int64]bool{}
	}
	if scanning {
		next[id] = true
	} else {
		delete(next, id)
	}
	a.scanning.Set(next)
}

func scanMessage(result service.ScanResult) string {
	if result.Status == "failed" {
		return "扫描失败：" + deref(result.Error)
	}
	message := fmt.Sprintf("扫描完成：%d 个组件，%d 个漏洞命中", result.ComponentCount, result.VulnCount)
	if result.Warning != nil && *result.Warning != "" {
		message += "；" + *result.Warning
	}
	return message
}

// startScan runs the scan off the main thread and posts its result back to the
// window, so the UI keeps drawing while lockfiles are parsed and matched.
func (a *App) startScan(id int64, c *ui.Context) {
	if a.closed || a.scanning.Peek()[id] {
		return
	}
	a.scanGen++
	gen := a.scanGen
	a.scanJobs[id] = gen
	a.setScanning(id, true)
	a.setScanMessage(id, "")
	go func() {
		result, err := a.scanFn(id)
		c.Post(func() {
			// The window closed or the projects page went away: leave state
			// alone, the next visit reloads it from the database.
			if a.closed || a.scanJobs[id] != gen {
				return
			}
			delete(a.scanJobs, id)
			a.setScanning(id, false)
			if err != nil {
				a.setScanMessage(id, err.Error())
				return
			}
			a.setScanMessage(id, scanMessage(result))
			a.reloadProjects()
			a.reloadReport(a.currentFilters())
			if a.snapProject.Peek() == projectIDString(id) {
				a.reloadSnapshots()
			}
		})
	}()
}

// cancelScans drops the callbacks of scans in flight when the projects page
// goes away or the window closes. The scans themselves finish writing to the
// database; the next visit reloads the result from it.
func (a *App) cancelScans() {
	a.batchGen++
	a.batchScanning.Set(false)
	a.batchProgress.Set("")
	a.confirmBatchDelete.Set(false)
	if len(a.scanJobs) == 0 && len(a.scanning.Peek()) == 0 {
		return
	}
	clear(a.scanJobs)
	a.scanning.Set(map[int64]bool{})
	a.scanMessages.Set(map[int64]string{})
}

func (a *App) deleteProject(id int64) {
	deleted, err := a.st.DeleteProject(id)
	if err != nil {
		a.setScanMessage(id, err.Error())
		return
	}
	if !deleted {
		a.setScanMessage(id, "项目不存在")
		return
	}
	a.confirmDelete.Set(0)
	if a.filterProject.Peek() == projectIDString(id) {
		a.filterProject.Set("")
	}
	if a.snapProject.Peek() == projectIDString(id) {
		a.snapProject.Set("")
	}
	a.reloadProjects()
	a.reloadReport(a.currentFilters())
	a.reloadSnapshots()
	ui.Current().Toast("已删除项目")
}

func (a *App) showSnapshots(id int64) {
	a.snapProject.Set(projectIDString(id))
	a.reloadSnapshots()
	a.tab.Set(0)
	a.snapView.Set(true)
}

func (a *App) toggleExpanded(osvID string) {
	if a.expanded.Peek() == osvID {
		a.expanded.Set("")
		return
	}
	a.expanded.Set(osvID)
}

func (a *App) resetFilters() {
	a.filterProject.Set("")
	a.filterSeverity.Set("")
	a.filterOSV.Set("")
	a.filterComponent.Set("")
}

// projectIDOptions returns "" (all projects) and each project ID as a string.
func (a *App) projectIDOptions() []string {
	projects := a.projects.Get()
	out := make([]string, 0, len(projects)+1)
	out = append(out, "")
	for _, project := range projects {
		out = append(out, projectIDString(project.ID))
	}
	return out
}

func (a *App) projectNameByID(idStr string) string {
	if idStr == "" {
		return "全部项目"
	}
	// Called while building select/row labels outside a reactive binding.
	for _, project := range a.projects.Peek() {
		if projectIDString(project.ID) == idStr {
			return project.Name
		}
	}
	return "项目 #" + idStr
}

func (a *App) findProject(idStr string) *store.ProjectSummary {
	if idStr == "" {
		return nil
	}
	for _, project := range a.projects.Get() {
		if projectIDString(project.ID) == idStr {
			cp := project
			return &cp
		}
	}
	return nil
}

func (a *App) snapProjectName() string {
	idStr := a.snapProject.Get()
	if idStr == "" {
		return "全部项目"
	}
	if project := a.findProject(idStr); project != nil {
		return project.Name
	}
	return "项目 #" + idStr
}

func (a *App) snapProjectEcosystem() string {
	if project := a.findProject(a.snapProject.Get()); project != nil {
		return project.Ecosystem
	}
	return ""
}

func (a *App) snapProjectPath() string {
	if project := a.findProject(a.snapProject.Get()); project != nil {
		return project.Path
	}
	return ""
}
