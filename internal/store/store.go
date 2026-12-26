// Package store is the SQLite data layer: projects holds one row per local
// project, project_ecosystems holds per-ecosystem scan state and fingerprints,
// and vulnerability_hits holds the current successful hits.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const projectsTable = `
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
)`

const legacyProjectsTable = `
CREATE TABLE IF NOT EXISTS projects (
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
)`

const projectEcosystemsTable = `
CREATE TABLE IF NOT EXISTS project_ecosystems (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,
    last_attempt_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    last_error TEXT,
    last_success_at TEXT NOT NULL DEFAULT '',
    component_count INTEGER NOT NULL DEFAULT 0,
    source_hash TEXT NOT NULL DEFAULT '',
    osv_stamp TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (project_id, ecosystem)
)`

const hitsTable = `
CREATE TABLE IF NOT EXISTS vulnerability_hits (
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
)`

const hitsIndexes = `
CREATE INDEX IF NOT EXISTS idx_hits_project ON vulnerability_hits(project_id);
CREATE INDEX IF NOT EXISTS idx_hits_osv ON vulnerability_hits(osv_id);
`

const (
	StatusSuccess = "success"
	StatusFailed  = "failed"
)

// ErrDuplicatePath reports a UNIQUE constraint violation on projects.path.
var ErrDuplicatePath = errors.New("project path already exists")

// ErrProjectNotFound reports an operation on a missing project or ecosystem row.
var ErrProjectNotFound = errors.New("project not found")

type Project struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	CreatedAt string `json:"created_at"`
}

// ProjectEcosystem is one ecosystem's latest attempt and latest successful
// result for a project. Rows are returned in insertion order.
type ProjectEcosystem struct {
	ProjectID      int64   `json:"project_id"`
	Ecosystem      string  `json:"ecosystem"`
	LastAttemptAt  string  `json:"last_attempt_at"`
	LastStatus     string  `json:"last_status"`
	LastError      *string `json:"last_error"`
	LastSuccessAt  string  `json:"last_success_at"`
	ComponentCount int     `json:"component_count"`
	SourceHash     string  `json:"source_hash"`
	OsvStamp       string  `json:"osv_stamp"`
}

type ProjectSummary struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Path           string   `json:"path"`
	CreatedAt      string   `json:"created_at"`
	Ecosystems     []string `json:"ecosystems"`
	LastAttemptAt  string   `json:"last_attempt_at"`
	LastStatus     string   `json:"last_status"`
	LastError      *string  `json:"last_error"`
	LastSuccessAt  string   `json:"last_success_at"`
	ComponentCount int      `json:"component_count"`
	VulnCount      int      `json:"vuln_count"`
}

type Hit struct {
	ID               int64
	ProjectID        int64
	ComponentName    string
	ComponentVersion string
	Ecosystem        string
	OsvID            string
	Summary          *string
	Severity         *string
	FixedVersion     *string
	OsvURL           *string
}

type HitInput struct {
	ComponentName    string
	ComponentVersion string
	Ecosystem        string
	OsvID            string
	Summary          *string
	Severity         *string
	FixedVersion     *string
	OsvURL           *string
}

type Store struct {
	db *sql.DB
}

func Now() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// migrate first normalizes legacy databases (CHECK constraints, snapshots
// history and single-column path UNIQUE) to the per-(path, ecosystem) 12-column
// shape, then folds same-path rows into one project and project_ecosystems.
func migrate(db *sql.DB) error {
	columns, exists, err := tableColumns(db, "projects")
	if err != nil {
		return err
	}
	if !exists || !columns["ecosystem"] {
		if _, err := db.Exec(projectsTable); err != nil {
			return fmt.Errorf("init projects table: %w", err)
		}
		if _, err := db.Exec(projectEcosystemsTable); err != nil {
			return fmt.Errorf("init project_ecosystems table: %w", err)
		}
		if _, err := db.Exec(hitsTable); err != nil {
			return fmt.Errorf("init vulnerability_hits table: %w", err)
		}
		if err := ensureHitsProjectColumn(db); err != nil {
			return fmt.Errorf("migrate vulnerability_hits: %w", err)
		}
		if _, err := db.Exec(hitsIndexes); err != nil {
			return fmt.Errorf("init indexes: %w", err)
		}
		return nil
	}

	if _, err := db.Exec(legacyProjectsTable); err != nil {
		return fmt.Errorf("init legacy projects table: %w", err)
	}
	if err := migrateProjectsEcosystem(db); err != nil {
		return fmt.Errorf("migrate projects.ecosystem: %w", err)
	}
	if err := ensureProjectStateColumns(db); err != nil {
		return fmt.Errorf("migrate projects state columns: %w", err)
	}
	if err := migrateSnapshotHistory(db); err != nil {
		return fmt.Errorf("migrate snapshot history: %w", err)
	}
	if _, err := db.Exec(hitsTable); err != nil {
		return fmt.Errorf("init vulnerability_hits table: %w", err)
	}
	if err := ensureHitsProjectColumn(db); err != nil {
		return fmt.Errorf("migrate vulnerability_hits: %w", err)
	}
	if _, err := db.Exec(hitsIndexes); err != nil {
		return fmt.Errorf("init indexes: %w", err)
	}
	if err := migrateProjectsPathEcosystemUnique(db); err != nil {
		return fmt.Errorf("migrate projects (path, ecosystem) unique: %w", err)
	}
	if err := migrateProjectEcosystems(db); err != nil {
		return fmt.Errorf("migrate project ecosystems: %w", err)
	}
	return nil
}

type columnDDL struct{ name, ddl string }

var projectStateColumns = []columnDDL{
	{"last_attempt_at", "last_attempt_at TEXT NOT NULL DEFAULT ''"},
	{"last_status", "last_status TEXT NOT NULL DEFAULT ''"},
	{"last_error", "last_error TEXT"},
	{"last_success_at", "last_success_at TEXT NOT NULL DEFAULT ''"},
	{"component_count", "component_count INTEGER NOT NULL DEFAULT 0"},
	{"source_hash", "source_hash TEXT NOT NULL DEFAULT ''"},
	{"osv_stamp", "osv_stamp TEXT NOT NULL DEFAULT ''"},
}

func tableColumns(db *sql.DB, table string) (columns map[string]bool, exists bool, err error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	columns = map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, false, err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return columns, len(columns) > 0, nil
}

func ensureColumns(db *sql.DB, table string, columns []columnDDL) error {
	existing, exists, err := tableColumns(db, table)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("table %s does not exist", table)
	}
	for _, column := range columns {
		if existing[column.name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column.ddl); err != nil {
			return err
		}
	}
	return nil
}

func ensureProjectStateColumns(db *sql.DB) error {
	return ensureColumns(db, "projects", projectStateColumns)
}

func ensureHitsProjectColumn(db *sql.DB) error {
	columns, exists, err := tableColumns(db, "vulnerability_hits")
	if err != nil {
		return err
	}
	if !exists || columns["project_id"] {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DROP TABLE vulnerability_hits"); err != nil {
		return err
	}
	if _, err := tx.Exec(hitsTable); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateSnapshotHistory(db *sql.DB) error {
	_, hasSnapshots, err := tableColumns(db, "snapshots")
	if err != nil {
		return err
	}
	if !hasSnapshots {
		return nil
	}
	if err := ensureColumns(db, "snapshots", []columnDDL{
		{"source_hash", "source_hash TEXT NOT NULL DEFAULT ''"},
		{"osv_stamp", "osv_stamp TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	hitColumns, hasHits, err := tableColumns(db, "vulnerability_hits")
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
UPDATE projects SET
    last_attempt_at = (SELECT s.scanned_at FROM snapshots s WHERE s.project_id = projects.id ORDER BY s.id DESC LIMIT 1),
    last_status = (SELECT s.status FROM snapshots s WHERE s.project_id = projects.id ORDER BY s.id DESC LIMIT 1),
    last_error = (SELECT s.error FROM snapshots s WHERE s.project_id = projects.id ORDER BY s.id DESC LIMIT 1),
    source_hash = (SELECT s.source_hash FROM snapshots s WHERE s.project_id = projects.id ORDER BY s.id DESC LIMIT 1),
    osv_stamp = (SELECT s.osv_stamp FROM snapshots s WHERE s.project_id = projects.id ORDER BY s.id DESC LIMIT 1),
    last_success_at = COALESCE((SELECT s.scanned_at FROM snapshots s WHERE s.project_id = projects.id AND s.status = 'success' ORDER BY s.id DESC LIMIT 1), ''),
    component_count = COALESCE((SELECT s.component_count FROM snapshots s WHERE s.project_id = projects.id AND s.status = 'success' ORDER BY s.id DESC LIMIT 1), 0)
WHERE EXISTS (SELECT 1 FROM snapshots s WHERE s.project_id = projects.id)`); err != nil {
		return err
	}
	if hasHits && !hitColumns["project_id"] {
		if _, err := tx.Exec("DROP TABLE IF EXISTS vulnerability_hits_new"); err != nil {
			return err
		}
		if _, err := tx.Exec(`
CREATE TABLE vulnerability_hits_new (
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
)`); err != nil {
			return err
		}
		if hitColumns["snapshot_id"] {
			if _, err := tx.Exec(`
INSERT INTO vulnerability_hits_new (project_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url)
SELECT s.project_id, h.component_name, h.component_version, h.ecosystem, h.osv_id, h.summary, h.severity, h.fixed_version, h.osv_url
FROM vulnerability_hits h
JOIN snapshots s ON s.id = h.snapshot_id
WHERE s.status = 'success'
  AND s.id = (SELECT MAX(s2.id) FROM snapshots s2 WHERE s2.project_id = s.project_id AND s2.status = 'success')
ORDER BY h.id`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("DROP TABLE vulnerability_hits"); err != nil {
			return err
		}
		if _, err := tx.Exec("ALTER TABLE vulnerability_hits_new RENAME TO vulnerability_hits"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DROP TABLE snapshots"); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateProjectsEcosystem(db *sql.DB) error {
	var tableSQL string
	if err := db.QueryRow("SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = 'projects'").Scan(&tableSQL); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if !strings.Contains(strings.ToUpper(tableSQL), "CHECK") || !strings.Contains(strings.ToLower(tableSQL), "ecosystem") {
		return nil
	}
	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		return err
	}
	defer func() { _, _ = db.Exec("PRAGMA foreign_keys = ON") }()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE projects_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    ecosystem TEXT NOT NULL,
    created_at TEXT NOT NULL
)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO projects_new (id, name, path, ecosystem, created_at)
SELECT id, name, path, ecosystem, created_at FROM projects`); err != nil {
		return err
	}
	if _, err := tx.Exec("DROP TABLE projects"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE projects_new RENAME TO projects"); err != nil {
		return err
	}
	return tx.Commit()
}

func migrateProjectsPathEcosystemUnique(db *sql.DB) error {
	legacy, err := hasSingleColumnPathUnique(db)
	if err != nil || !legacy {
		return err
	}
	return rebuildLegacyProjects(db)
}

func rebuildLegacyProjects(db *sql.DB) error {
	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		return err
	}
	defer func() { _, _ = db.Exec("PRAGMA foreign_keys = ON") }()

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ddl := strings.Replace(legacyProjectsTable, "CREATE TABLE IF NOT EXISTS projects", "CREATE TABLE projects_new", 1)
	if _, err := tx.Exec(ddl); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO projects_new (" + legacyProjectColumns + ") SELECT " + legacyProjectColumns + " FROM projects"); err != nil {
		return err
	}
	if _, err := tx.Exec("DROP TABLE projects"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE projects_new RENAME TO projects"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return err
	}
	return checkForeignKeys(db)
}

func checkForeignKeys(db *sql.DB) error {
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	var violations []string
	for rows.Next() {
		var table, parent string
		var rowID sql.NullInt64
		var fkID int
		if err := rows.Scan(&table, &rowID, &parent, &fkID); err != nil {
			return err
		}
		violations = append(violations, fmt.Sprintf("%s row %v -> %s", table, rowID.Int64, parent))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(violations) > 0 {
		return fmt.Errorf("foreign key violation after migration: %s", strings.Join(violations, "; "))
	}
	return nil
}

func hasSingleColumnPathUnique(db *sql.DB) (bool, error) {
	rows, err := db.Query("PRAGMA index_list(projects)")
	if err != nil {
		return false, err
	}
	var uniqueIndexes []string
	for rows.Next() {
		var seq, unique, partial int
		var name, origin string
		if err := rows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			rows.Close()
			return false, err
		}
		if unique == 1 {
			uniqueIndexes = append(uniqueIndexes, name)
		}
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, index := range uniqueIndexes {
		quoted := strings.ReplaceAll(index, `"`, `""`)
		info, err := db.Query(`PRAGMA index_info("` + quoted + `")`)
		if err != nil {
			return false, err
		}
		var columns []string
		for info.Next() {
			var seqno, cid int
			var column string
			if err := info.Scan(&seqno, &cid, &column); err != nil {
				info.Close()
				return false, err
			}
			columns = append(columns, column)
		}
		if err := info.Close(); err != nil {
			return false, err
		}
		if len(columns) == 1 && columns[0] == "path" {
			return true, nil
		}
	}
	return false, nil
}

// legacyProjectRow is the normalized 12-column row read before grouping.
type legacyProjectRow struct {
	id             int64
	name           string
	path           string
	ecosystem      string
	createdAt      string
	lastAttemptAt  string
	lastStatus     string
	lastError      sql.NullString
	lastSuccessAt  string
	componentCount int
	sourceHash     string
	osvStamp       string
}

// migrateProjectEcosystems folds per-(path, ecosystem) rows into one project per
// path (smallest legacy id as canonical id) plus child ecosystem state rows.
// Foreign keys are disabled only outside the transaction and checked after it.
func migrateProjectEcosystems(db *sql.DB) error {
	_, childExists, err := tableColumns(db, "project_ecosystems")
	if err != nil || childExists {
		return err
	}
	rows, err := db.Query("SELECT " + legacyProjectColumns + " FROM projects ORDER BY id")
	if err != nil {
		return err
	}
	var legacyRows []legacyProjectRow
	for rows.Next() {
		var r legacyProjectRow
		if err := rows.Scan(&r.id, &r.name, &r.path, &r.ecosystem, &r.createdAt,
			&r.lastAttemptAt, &r.lastStatus, &r.lastError, &r.lastSuccessAt,
			&r.componentCount, &r.sourceHash, &r.osvStamp); err != nil {
			rows.Close()
			return err
		}
		legacyRows = append(legacyRows, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}

	type projectGroup struct {
		canonical legacyProjectRow
		children  []legacyProjectRow
	}
	var groups []*projectGroup
	groupByPath := map[string]*projectGroup{}
	canonicalID := map[int64]int64{}
	for _, r := range legacyRows {
		g := groupByPath[r.path]
		if g == nil {
			g = &projectGroup{canonical: r}
			groupByPath[r.path] = g
			groups = append(groups, g)
		}
		g.children = append(g.children, r)
		canonicalID[r.id] = g.canonical.id
	}

	if _, err := db.Exec("PRAGMA foreign_keys = OFF"); err != nil {
		return err
	}
	defer func() { _, _ = db.Exec("PRAGMA foreign_keys = ON") }()

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ddl := strings.Replace(projectsTable, "CREATE TABLE IF NOT EXISTS projects", "CREATE TABLE projects_new", 1)
	if _, err := tx.Exec(ddl); err != nil {
		return err
	}
	if _, err := tx.Exec(projectEcosystemsTable); err != nil {
		return err
	}
	for _, g := range groups {
		if _, err := tx.Exec("INSERT INTO projects_new (id, name, path, created_at) VALUES (?, ?, ?, ?)",
			g.canonical.id, g.canonical.name, g.canonical.path, g.canonical.createdAt); err != nil {
			return err
		}
		for _, child := range g.children {
			if _, err := tx.Exec(`INSERT INTO project_ecosystems
				(project_id, ecosystem, last_attempt_at, last_status, last_error, last_success_at, component_count, source_hash, osv_stamp)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				g.canonical.id, child.ecosystem, child.lastAttemptAt, child.lastStatus, nullable(nullString(child.lastError)),
				child.lastSuccessAt, child.componentCount, child.sourceHash, child.osvStamp); err != nil {
				return err
			}
		}
	}
	for oldID, newID := range canonicalID {
		if oldID == newID {
			continue
		}
		if _, err := tx.Exec("UPDATE vulnerability_hits SET project_id = ? WHERE project_id = ?", newID, oldID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DROP TABLE projects"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE projects_new RENAME TO projects"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return err
	}
	return checkForeignKeys(db)
}

func (s *Store) Close() error { return s.db.Close() }

// ---------- projects ----------

const legacyProjectColumns = `id, name, path, ecosystem, created_at,
	last_attempt_at, last_status, last_error, last_success_at, component_count, source_hash, osv_stamp`

const projectColumns = `id, name, path, created_at`

const projectEcosystemColumns = `project_id, ecosystem, last_attempt_at, last_status, last_error,
	last_success_at, component_count, source_hash, osv_stamp`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProject(row rowScanner) (*Project, error) {
	var p Project
	if err := row.Scan(&p.ID, &p.Name, &p.Path, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

func scanProjectEcosystem(row rowScanner) (ProjectEcosystem, error) {
	var e ProjectEcosystem
	var lastError sql.NullString
	if err := row.Scan(&e.ProjectID, &e.Ecosystem, &e.LastAttemptAt, &e.LastStatus, &lastError,
		&e.LastSuccessAt, &e.ComponentCount, &e.SourceHash, &e.OsvStamp); err != nil {
		return ProjectEcosystem{}, err
	}
	e.LastError = nullString(lastError)
	return e, nil
}

// CreateProject inserts one project and all of its ecosystems in one
// transaction. Duplicate paths return ErrDuplicatePath and insert nothing.
func (s *Store) CreateProject(name, path string, ecosystems []string) (Project, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Project{}, err
	}
	defer tx.Rollback()
	created := Now()
	res, err := tx.Exec("INSERT INTO projects (name, path, created_at) VALUES (?, ?, ?)", name, path, created)
	if err != nil {
		if isUniqueViolation(err) {
			return Project{}, ErrDuplicatePath
		}
		return Project{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Project{}, err
	}
	seen := map[string]bool{}
	for _, eco := range ecosystems {
		if seen[eco] {
			continue
		}
		seen[eco] = true
		if _, err := tx.Exec("INSERT INTO project_ecosystems (project_id, ecosystem) VALUES (?, ?)", id, eco); err != nil {
			return Project{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return Project{}, ErrDuplicatePath
		}
		return Project{}, err
	}
	return Project{ID: id, Name: name, Path: path, CreatedAt: created}, nil
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(err.Error()), "UNIQUE CONSTRAINT FAILED")
}

func (s *Store) GetProject(id int64) (*Project, error) {
	p, err := scanProject(s.db.QueryRow("SELECT "+projectColumns+" FROM projects WHERE id = ?", id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

func (s *Store) GetProjectByPath(path string) (*Project, error) {
	p, err := scanProject(s.db.QueryRow("SELECT "+projectColumns+" FROM projects WHERE path = ?", path))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

// ListProjectEcosystems returns a project's ecosystem rows in insertion order.
func (s *Store) ListProjectEcosystems(projectID int64) ([]ProjectEcosystem, error) {
	rows, err := s.db.Query("SELECT "+projectEcosystemColumns+" FROM project_ecosystems WHERE project_id = ? ORDER BY rowid", projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ProjectEcosystem{}
	for rows.Next() {
		e, err := scanProjectEcosystem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

// AddProjectEcosystem attaches one ecosystem to an existing project when it is
// not present yet. It reports whether a new row was inserted.
func (s *Store) AddProjectEcosystem(projectID int64, ecosystem string) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO project_ecosystems (project_id, ecosystem)
		SELECT id, ? FROM projects WHERE id = ?`, ecosystem, projectID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var exists int
	err = s.db.QueryRow("SELECT 1 FROM projects WHERE id = ?", projectID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrProjectNotFound
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

// ListProjects returns one summary row per project, aggregating all of its
// ecosystem scan states and counting its current vulnerability hits.
func (s *Store) ListProjects() ([]ProjectSummary, error) {
	rows, err := s.db.Query("SELECT " + projectColumns + " FROM projects ORDER BY id")
	if err != nil {
		return nil, err
	}
	projects := []Project{}
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		projects = append(projects, *p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	stateRows, err := s.db.Query("SELECT " + projectEcosystemColumns + " FROM project_ecosystems ORDER BY rowid")
	if err != nil {
		return nil, err
	}
	statesByProject := map[int64][]ProjectEcosystem{}
	for stateRows.Next() {
		e, err := scanProjectEcosystem(stateRows)
		if err != nil {
			stateRows.Close()
			return nil, err
		}
		statesByProject[e.ProjectID] = append(statesByProject[e.ProjectID], e)
	}
	if err := stateRows.Close(); err != nil {
		return nil, err
	}

	vulnCounts := map[int64]int{}
	countRows, err := s.db.Query("SELECT project_id, COUNT(*) FROM vulnerability_hits GROUP BY project_id")
	if err != nil {
		return nil, err
	}
	for countRows.Next() {
		var id int64
		var n int
		if err := countRows.Scan(&id, &n); err != nil {
			countRows.Close()
			return nil, err
		}
		vulnCounts[id] = n
	}
	if err := countRows.Close(); err != nil {
		return nil, err
	}

	items := make([]ProjectSummary, 0, len(projects))
	for _, p := range projects {
		states := statesByProject[p.ID]
		summary := ProjectSummary{
			ID:         p.ID,
			Name:       p.Name,
			Path:       p.Path,
			CreatedAt:  p.CreatedAt,
			Ecosystems: make([]string, 0, len(states)),
			VulnCount:  vulnCounts[p.ID],
			LastStatus: "",
		}
		var errs []string
		for _, state := range states {
			summary.Ecosystems = append(summary.Ecosystems, state.Ecosystem)
			if state.LastAttemptAt > summary.LastAttemptAt {
				summary.LastAttemptAt = state.LastAttemptAt
			}
			if state.LastSuccessAt > summary.LastSuccessAt {
				summary.LastSuccessAt = state.LastSuccessAt
			}
			if state.LastSuccessAt != "" {
				summary.ComponentCount += state.ComponentCount
			}
			if state.LastStatus == StatusFailed {
				summary.LastStatus = StatusFailed
				if state.LastError != nil && *state.LastError != "" {
					errs = append(errs, *state.LastError)
				}
			} else if state.LastStatus == StatusSuccess && summary.LastStatus != StatusFailed {
				summary.LastStatus = StatusSuccess
			}
		}
		if len(errs) > 0 {
			message := strings.Join(errs, "; ")
			summary.LastError = &message
		}
		items = append(items, summary)
	}
	return items, nil
}

func (s *Store) DeleteProject(id int64) (bool, error) {
	res, err := s.db.Exec("DELETE FROM projects WHERE id = ?", id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ---------- scan state ----------

// SaveScanSuccess updates one ecosystem's success state and replaces only that
// ecosystem's hits for the project in one transaction.
func (s *Store) SaveScanSuccess(projectID int64, ecosystem string, componentCount int, sourceHash, osvStamp string, hits []HitInput) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	res, err := tx.Exec(`
		UPDATE project_ecosystems SET
		    last_attempt_at = ?, last_status = ?, last_error = NULL,
		    last_success_at = ?, component_count = ?, source_hash = ?, osv_stamp = ?
		WHERE project_id = ? AND ecosystem = ?`,
		now, StatusSuccess, now, componentCount, sourceHash, osvStamp, projectID, ecosystem)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrProjectNotFound
	}
	if _, err := tx.Exec("DELETE FROM vulnerability_hits WHERE project_id = ? AND ecosystem = ?", projectID, ecosystem); err != nil {
		return err
	}
	if err := insertHits(tx, projectID, ecosystem, hits); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveScanFailure records one ecosystem's failed attempt and fingerprints while
// keeping its last_success_at, component_count and stored hits untouched.
func (s *Store) SaveScanFailure(projectID int64, ecosystem, errMsg, sourceHash, osvStamp string) error {
	res, err := s.db.Exec(`
		UPDATE project_ecosystems SET
		    last_attempt_at = ?, last_status = ?, last_error = ?,
		    source_hash = ?, osv_stamp = ?
		WHERE project_id = ? AND ecosystem = ?`,
		Now(), StatusFailed, errMsg, sourceHash, osvStamp, projectID, ecosystem)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrProjectNotFound
	}
	return nil
}

func (s *Store) ProjectScanFingerprint(projectID int64, ecosystem string) (sourceHash, osvStamp string, ok bool, err error) {
	var attemptAt string
	err = s.db.QueryRow(
		"SELECT last_attempt_at, source_hash, osv_stamp FROM project_ecosystems WHERE project_id = ? AND ecosystem = ?",
		projectID, ecosystem,
	).Scan(&attemptAt, &sourceHash, &osvStamp)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	return sourceHash, osvStamp, attemptAt != "", nil
}

// ---------- vulnerability hits ----------

func (s *Store) HitsForProjects(projectID *int64) ([]Hit, error) {
	query := `SELECT h.id, h.project_id, h.component_name, h.component_version, h.ecosystem, h.osv_id,
		h.summary, h.severity, h.fixed_version, h.osv_url
		FROM vulnerability_hits h
		JOIN projects p ON p.id = h.project_id`
	args := []any{}
	if projectID != nil {
		query += " WHERE h.project_id = ?"
		args = append(args, *projectID)
	}
	query += " ORDER BY h.id"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := []Hit{}
	for rows.Next() {
		var h Hit
		var summary, severity, fixed, url sql.NullString
		if err := rows.Scan(&h.ID, &h.ProjectID, &h.ComponentName, &h.ComponentVersion, &h.Ecosystem, &h.OsvID,
			&summary, &severity, &fixed, &url); err != nil {
			return nil, err
		}
		h.Summary = nullString(summary)
		h.Severity = nullString(severity)
		h.FixedVersion = nullString(fixed)
		h.OsvURL = nullString(url)
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

func insertHits(tx *sql.Tx, projectID int64, ecosystem string, hits []HitInput) error {
	if len(hits) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(`INSERT INTO vulnerability_hits
		(project_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, hit := range hits {
		if _, err := stmt.Exec(
			projectID, hit.ComponentName, hit.ComponentVersion, ecosystem, hit.OsvID,
			nullable(hit.Summary), nullable(hit.Severity), nullable(hit.FixedVersion), nullable(hit.OsvURL),
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ProjectNames() (map[int64]string, error) {
	rows, err := s.db.Query("SELECT id, name FROM projects")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		names[id] = name
	}
	return names, rows.Err()
}

func nullString(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func nullable(v *string) any {
	if v == nil {
		return nil
	}
	return *v
}
