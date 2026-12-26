// Package store is the SQLite data layer: each project row carries its
// current scan state (latest attempt and latest successful result) and
// vulnerability_hits holds the hits of that result.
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

// Values of projects.last_status. The empty string means the project has never
// been scanned.
const (
	StatusSuccess = "success"
	StatusFailed  = "failed"
)

// ErrDuplicatePath reports a UNIQUE constraint violation on (path, ecosystem).
var ErrDuplicatePath = errors.New("project path and ecosystem already exist")

// ErrProjectNotFound reports an operation on a project id that does not exist.
var ErrProjectNotFound = errors.New("project not found")

type Project struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Path           string  `json:"path"`
	Ecosystem      string  `json:"ecosystem"`
	CreatedAt      string  `json:"created_at"`
	LastAttemptAt  string  `json:"last_attempt_at"`
	LastStatus     string  `json:"last_status"`
	LastError      *string `json:"last_error"`
	LastSuccessAt  string  `json:"last_success_at"`
	ComponentCount int     `json:"component_count"`
	SourceHash     string  `json:"source_hash"`
	OsvStamp       string  `json:"osv_stamp"`
}

type ProjectSummary struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Path           string  `json:"path"`
	Ecosystem      string  `json:"ecosystem"`
	CreatedAt      string  `json:"created_at"`
	LastAttemptAt  string  `json:"last_attempt_at"`
	LastStatus     string  `json:"last_status"`
	LastError      *string `json:"last_error"`
	LastSuccessAt  string  `json:"last_success_at"`
	ComponentCount int     `json:"component_count"`
	VulnCount      int     `json:"vuln_count"`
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

// migrate brings any database to the current schema. A fresh database only
// gets the table definitions; a database written by an older version is
// converted in place and keeps its projects, current result and fingerprints.
func migrate(db *sql.DB) error {
	if _, err := db.Exec(projectsTable); err != nil {
		return fmt.Errorf("init projects table: %w", err)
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
	return nil
}

type columnDDL struct{ name, ddl string }

// projectStateColumns are the per-project scan state columns added on top of
// the original five project columns.
var projectStateColumns = []columnDDL{
	{"last_attempt_at", "last_attempt_at TEXT NOT NULL DEFAULT ''"},
	{"last_status", "last_status TEXT NOT NULL DEFAULT ''"},
	{"last_error", "last_error TEXT"},
	{"last_success_at", "last_success_at TEXT NOT NULL DEFAULT ''"},
	{"component_count", "component_count INTEGER NOT NULL DEFAULT 0"},
	{"source_hash", "source_hash TEXT NOT NULL DEFAULT ''"},
	{"osv_stamp", "osv_stamp TEXT NOT NULL DEFAULT ''"},
}

// tableColumns returns the column names of table; exists is false when the
// table is not in the database.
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

// ensureHitsProjectColumn rebuilds a vulnerability_hits table that still uses
// the removed snapshot_id shape when no snapshots table is left to migrate
// from. Those rows belong to no current result and are dropped.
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

// migrateSnapshotHistory folds a legacy snapshot history into the
// current-state schema. The newest attempt (highest snapshots.id) supplies the
// attempt state and fingerprints; the newest successful snapshot supplies the
// current result (last_success_at, component_count and its vulnerability
// hits). Snapshots rows are dropped afterwards, so a second Open is a no-op.
func migrateSnapshotHistory(db *sql.DB) error {
	_, hasSnapshots, err := tableColumns(db, "snapshots")
	if err != nil {
		return err
	}
	if !hasSnapshots {
		return nil
	}
	// Legacy snapshots tables from before fingerprints existed lack these
	// columns; adding them keeps the queries below uniform.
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
		// The old hits reference snapshots, so the table is rebuilt with
		// project_id before snapshots is dropped; with foreign keys on, dropping
		// snapshots while old hits still referenced it would cascade them away.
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

// migrateProjectsEcosystem rebuilds a legacy projects table whose CHECK
// constraint only allowed npm and pypi. Newer databases have no CHECK so the
// registry can be extended without a schema change; existing rows and ids are
// preserved, including vulnerability hits that reference projects.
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
	defer db.Exec("PRAGMA foreign_keys = ON")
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

// migrateProjectsPathEcosystemUnique rebuilds a projects table that still has a
// single-column UNIQUE constraint on path. The 12-column shape, ids, scan state
// and fingerprints are preserved; vulnerability_hits foreign keys stay intact
// because foreign_keys is disabled outside the rebuild transaction.
func migrateProjectsPathEcosystemUnique(db *sql.DB) error {
	legacy, err := hasSingleColumnPathUnique(db)
	if err != nil || !legacy {
		return err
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
	if _, err := tx.Exec("INSERT INTO projects_new (" + projectColumns + ") SELECT " + projectColumns + " FROM projects"); err != nil {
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
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("foreign key violation after projects migration")
	}
	return rows.Err()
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

func (s *Store) Close() error { return s.db.Close() }

// ---------- projects ----------

const projectColumns = `id, name, path, ecosystem, created_at,
	last_attempt_at, last_status, last_error, last_success_at, component_count, source_hash, osv_stamp`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProject(row rowScanner) (*Project, error) {
	var p Project
	var lastError sql.NullString
	if err := row.Scan(
		&p.ID, &p.Name, &p.Path, &p.Ecosystem, &p.CreatedAt,
		&p.LastAttemptAt, &p.LastStatus, &lastError, &p.LastSuccessAt, &p.ComponentCount, &p.SourceHash, &p.OsvStamp,
	); err != nil {
		return nil, err
	}
	p.LastError = nullString(lastError)
	return &p, nil
}

func (s *Store) CreateProject(name, path, ecosystem string) (Project, error) {
	created := Now()
	res, err := s.db.Exec(
		"INSERT INTO projects (name, path, ecosystem, created_at) VALUES (?, ?, ?, ?)",
		name, path, ecosystem, created,
	)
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
	return Project{ID: id, Name: name, Path: path, Ecosystem: ecosystem, CreatedAt: created}, nil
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

func (s *Store) GetProjectByPathEcosystem(path, ecosystem string) (*Project, error) {
	p, err := scanProject(s.db.QueryRow("SELECT "+projectColumns+" FROM projects WHERE path = ? AND ecosystem = ?", path, ecosystem))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

// ListProjects returns every project with its current state: the latest
// attempt (time, status, error) and the latest successful result (time,
// component count, hit count).
func (s *Store) ListProjects() ([]ProjectSummary, error) {
	rows, err := s.db.Query(`
		SELECT p.id, p.name, p.path, p.ecosystem, p.created_at,
		       p.last_attempt_at, p.last_status, p.last_error, p.last_success_at,
		       p.component_count,
		       COALESCE((SELECT COUNT(*) FROM vulnerability_hits h WHERE h.project_id = p.id), 0) AS vuln_count
		FROM projects p
		ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ProjectSummary{}
	for rows.Next() {
		var item ProjectSummary
		var lastError sql.NullString
		if err := rows.Scan(
			&item.ID, &item.Name, &item.Path, &item.Ecosystem, &item.CreatedAt,
			&item.LastAttemptAt, &item.LastStatus, &lastError, &item.LastSuccessAt,
			&item.ComponentCount, &item.VulnCount,
		); err != nil {
			return nil, err
		}
		item.LastError = nullString(lastError)
		items = append(items, item)
	}
	return items, rows.Err()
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

// SaveScanSuccess replaces the project's current result in one transaction:
// the attempt and success state is updated and the project's previous hits
// are replaced by hits. Any failure rolls back both the state and the hits.
func (s *Store) SaveScanSuccess(projectID int64, componentCount int, sourceHash, osvStamp string, hits []HitInput) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	res, err := tx.Exec(`
		UPDATE projects SET
		    last_attempt_at = ?, last_status = ?, last_error = NULL,
		    last_success_at = ?, component_count = ?, source_hash = ?, osv_stamp = ?
		WHERE id = ?`,
		now, StatusSuccess, now, componentCount, sourceHash, osvStamp, projectID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrProjectNotFound
	}
	if _, err := tx.Exec("DELETE FROM vulnerability_hits WHERE project_id = ?", projectID); err != nil {
		return err
	}
	if err := insertHits(tx, projectID, hits); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveScanFailure records a failed attempt and its fingerprints without
// touching the project's current result: last_success_at, component_count and
// the stored hits stay as the last successful scan left them.
func (s *Store) SaveScanFailure(projectID int64, errMsg, sourceHash, osvStamp string) error {
	res, err := s.db.Exec(`
		UPDATE projects SET
		    last_attempt_at = ?, last_status = ?, last_error = ?,
		    source_hash = ?, osv_stamp = ?
		WHERE id = ?`,
		Now(), StatusFailed, errMsg, sourceHash, osvStamp, projectID)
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

// ProjectScanFingerprint returns the fingerprints stored by the project's
// latest scan attempt. ok is false when the project has never been scanned.
func (s *Store) ProjectScanFingerprint(projectID int64) (sourceHash, osvStamp string, ok bool, err error) {
	var attemptAt string
	err = s.db.QueryRow(
		"SELECT last_attempt_at, source_hash, osv_stamp FROM projects WHERE id = ?",
		projectID,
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

// HitsForProjects returns the current vulnerability hits of every project with
// a successful scan, or of one project when projectID is set. A project whose
// latest attempt failed still reports the hits of its last successful scan.
func (s *Store) HitsForProjects(projectID *int64) ([]Hit, error) {
	query := `SELECT h.id, h.project_id, h.component_name, h.component_version, h.ecosystem, h.osv_id,
		h.summary, h.severity, h.fixed_version, h.osv_url
		FROM vulnerability_hits h
		JOIN projects p ON p.id = h.project_id
		WHERE p.last_success_at <> ''`
	args := []any{}
	if projectID != nil {
		query += " AND h.project_id = ?"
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

func insertHits(tx *sql.Tx, projectID int64, hits []HitInput) error {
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
			projectID, hit.ComponentName, hit.ComponentVersion, hit.Ecosystem, hit.OsvID,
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
