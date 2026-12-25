// Package store is the SQLite data layer: projects, snapshots and vulnerability
// hits. The schema mirrors docs/design.md.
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

const schema = `
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    ecosystem TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scanned_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    component_count INTEGER NOT NULL DEFAULT 0,
    components_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    source_hash TEXT NOT NULL DEFAULT '',
    osv_stamp TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vulnerability_hits (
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

CREATE INDEX IF NOT EXISTS idx_snapshots_project ON snapshots(project_id);
CREATE INDEX IF NOT EXISTS idx_hits_snapshot ON vulnerability_hits(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_hits_osv ON vulnerability_hits(osv_id);
`

// ErrDuplicatePath reports a UNIQUE constraint violation on projects.path.
var ErrDuplicatePath = errors.New("project path already exists")

type Project struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem"`
	CreatedAt string `json:"created_at"`
}

type ProjectSummary struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Path           string  `json:"path"`
	Ecosystem      string  `json:"ecosystem"`
	CreatedAt      string  `json:"created_at"`
	LastScanAt     *string `json:"last_scan_at"`
	LastStatus     *string `json:"last_status"`
	ComponentCount int     `json:"component_count"`
	VulnCount      int     `json:"vuln_count"`
}

type Snapshot struct {
	ID             int64
	ProjectID      int64
	ScannedAt      string
	Status         string
	ComponentCount int
	ComponentsJSON string
	Error          *string
	SourceHash     string
	OsvStamp       string
}

type SnapshotSummary struct {
	ID             int64   `json:"id"`
	ProjectID      int64   `json:"project_id"`
	ScannedAt      string  `json:"scanned_at"`
	Status         string  `json:"status"`
	ComponentCount int     `json:"component_count"`
	Error          *string `json:"error"`
	VulnCount      int     `json:"vuln_count"`
}

type Hit struct {
	ID               int64
	SnapshotID       int64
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
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := migrateProjectsEcosystem(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate projects.ecosystem: %w", err)
	}
	if err := migrateSnapshotsFingerprint(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate snapshots fingerprint columns: %w", err)
	}
	return &Store{db: db}, nil
}

// migrateSnapshotsFingerprint adds the fingerprint columns (source_hash,
// osv_stamp) to a legacy snapshots table. Existing rows are preserved and get
// empty fingerprints, so they are treated as unscanned by the automation
// service.
func migrateSnapshotsFingerprint(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(snapshots)")
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, column := range []struct{ name, ddl string }{
		{"source_hash", "source_hash TEXT NOT NULL DEFAULT ''"},
		{"osv_stamp", "osv_stamp TEXT NOT NULL DEFAULT ''"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := db.Exec("ALTER TABLE snapshots ADD COLUMN " + column.ddl); err != nil {
			return err
		}
	}
	return nil
}

// migrateProjectsEcosystem rebuilds a legacy projects table whose CHECK
// constraint only allowed npm and pypi. Newer databases have no CHECK so the
// registry can be extended without a schema change; existing rows and ids are
// preserved, including snapshots that reference projects.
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

func (s *Store) Close() error { return s.db.Close() }

// ---------- projects ----------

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
	row := s.db.QueryRow("SELECT id, name, path, ecosystem, created_at FROM projects WHERE id = ?", id)
	var p Project
	if err := row.Scan(&p.ID, &p.Name, &p.Path, &p.Ecosystem, &p.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

func (s *Store) GetProjectByPath(path string) (*Project, error) {
	row := s.db.QueryRow("SELECT id, name, path, ecosystem, created_at FROM projects WHERE path = ?", path)
	var p Project
	if err := row.Scan(&p.ID, &p.Name, &p.Path, &p.Ecosystem, &p.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListProjects() ([]ProjectSummary, error) {
	rows, err := s.db.Query(`
		SELECT p.id, p.name, p.path, p.ecosystem, p.created_at,
		       s.scanned_at AS last_scan_at,
		       s.status AS last_status,
		       COALESCE(s.component_count, 0) AS component_count,
		       COALESCE((SELECT COUNT(*) FROM vulnerability_hits h WHERE h.snapshot_id = s.id), 0) AS vuln_count
		FROM projects p
		LEFT JOIN snapshots s ON s.id = (
			SELECT MAX(id) FROM snapshots WHERE project_id = p.id
		)
		ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ProjectSummary{}
	for rows.Next() {
		var item ProjectSummary
		var lastScan, lastStatus sql.NullString
		if err := rows.Scan(
			&item.ID, &item.Name, &item.Path, &item.Ecosystem, &item.CreatedAt,
			&lastScan, &lastStatus, &item.ComponentCount, &item.VulnCount,
		); err != nil {
			return nil, err
		}
		item.LastScanAt = nullString(lastScan)
		item.LastStatus = nullString(lastStatus)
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

// ---------- snapshots ----------

// CreateSnapshot stores one scan result. componentsJSON is the CycloneDX
// components array, already marshaled; count is len(components).
func (s *Store) CreateSnapshot(projectID int64, status string, componentsJSON []byte, count int, errMsg *string) (Snapshot, error) {
	return s.CreateSnapshotWithFingerprint(projectID, status, componentsJSON, count, errMsg, "", "")
}

// CreateSnapshotWithFingerprint stores one scan result together with the
// fingerprints (lockfile hash and OSV data stamp) observed before the scan, so
// the automation service can tell whether a rescan is needed.
func (s *Store) CreateSnapshotWithFingerprint(projectID int64, status string, componentsJSON []byte, count int, errMsg *string, sourceHash, osvStamp string) (Snapshot, error) {
	return insertSnapshot(s.db, projectID, status, componentsJSON, count, errMsg, sourceHash, osvStamp)
}

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func insertSnapshot(exec sqlExecer, projectID int64, status string, componentsJSON []byte, count int, errMsg *string, sourceHash, osvStamp string) (Snapshot, error) {
	if len(componentsJSON) == 0 {
		componentsJSON = []byte("[]")
	}
	scannedAt := Now()
	var errValue any
	if errMsg != nil {
		errValue = *errMsg
	}
	res, err := exec.Exec(
		"INSERT INTO snapshots (project_id, scanned_at, status, component_count, components_json, error, source_hash, osv_stamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		projectID, scannedAt, status, count, string(componentsJSON), errValue, sourceHash, osvStamp,
	)
	if err != nil {
		return Snapshot{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		ID:             id,
		ProjectID:      projectID,
		ScannedAt:      scannedAt,
		Status:         status,
		ComponentCount: count,
		ComponentsJSON: string(componentsJSON),
		Error:          errMsg,
		SourceHash:     sourceHash,
		OsvStamp:       osvStamp,
	}, nil
}

// SaveSnapshotWithHits inserts a snapshot and its vulnerability hits in one
// transaction; any insert failure rolls back both.
func (s *Store) SaveSnapshotWithHits(projectID int64, status string, componentsJSON []byte, count int, errMsg *string, sourceHash, osvStamp string, hits []HitInput) (Snapshot, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	snapshot, err := insertSnapshot(tx, projectID, status, componentsJSON, count, errMsg, sourceHash, osvStamp)
	if err != nil {
		return Snapshot{}, err
	}
	if err := insertHits(tx, snapshot.ID, hits); err != nil {
		return Snapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

// LatestSnapshotFingerprints returns the fingerprints stored with the project's
// newest snapshot. ok is false when the project has no snapshot yet.
func (s *Store) LatestSnapshotFingerprints(projectID int64) (sourceHash, osvStamp string, ok bool, err error) {
	row := s.db.QueryRow(
		"SELECT source_hash, osv_stamp FROM snapshots WHERE project_id = ? ORDER BY id DESC LIMIT 1",
		projectID,
	)
	if err := row.Scan(&sourceHash, &osvStamp); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	return sourceHash, osvStamp, true, nil
}

func (s *Store) ListSnapshots(projectID int64) ([]SnapshotSummary, error) {
	return s.listSnapshots(`
		SELECT s.id, s.project_id, s.scanned_at, s.status, s.component_count, s.error,
		       (SELECT COUNT(*) FROM vulnerability_hits h WHERE h.snapshot_id = s.id) AS vuln_count
		FROM snapshots s WHERE s.project_id = ? ORDER BY s.id DESC`, projectID)
}

// ListAllSnapshots returns every project's snapshots, newest first.
func (s *Store) ListAllSnapshots() ([]SnapshotSummary, error) {
	return s.listSnapshots(`
		SELECT s.id, s.project_id, s.scanned_at, s.status, s.component_count, s.error,
		       (SELECT COUNT(*) FROM vulnerability_hits h WHERE h.snapshot_id = s.id) AS vuln_count
		FROM snapshots s ORDER BY s.id DESC`)
}

func (s *Store) listSnapshots(query string, args ...any) ([]SnapshotSummary, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []SnapshotSummary{}
	for rows.Next() {
		var item SnapshotSummary
		var errText sql.NullString
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.ScannedAt, &item.Status, &item.ComponentCount, &errText, &item.VulnCount); err != nil {
			return nil, err
		}
		item.Error = nullString(errText)
		items = append(items, item)
	}
	return items, rows.Err()
}

// ---------- vulnerability hits ----------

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

func (s *Store) AddHits(snapshotID int64, hits []HitInput) (int, error) {
	if len(hits) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := insertHits(tx, snapshotID, hits); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(hits), nil
}

func insertHits(tx *sql.Tx, snapshotID int64, hits []HitInput) error {
	if len(hits) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(`INSERT INTO vulnerability_hits
		(snapshot_id, component_name, component_version, ecosystem, osv_id, summary, severity, fixed_version, osv_url)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, hit := range hits {
		if _, err := stmt.Exec(
			snapshotID, hit.ComponentName, hit.ComponentVersion, hit.Ecosystem, hit.OsvID,
			nullable(hit.Summary), nullable(hit.Severity), nullable(hit.FixedVersion), nullable(hit.OsvURL),
		); err != nil {
			return err
		}
	}
	return nil
}

// LatestSnapshotIDs returns each project's newest successful snapshot ID.
func (s *Store) LatestSnapshotIDs(projectID *int64) (map[int64]int64, error) {
	rows, err := s.db.Query(`
		SELECT s.project_id, MAX(s.id) AS sid FROM snapshots s
		JOIN projects p ON p.id = s.project_id
		WHERE s.status = 'success'
		GROUP BY s.project_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	mapping := map[int64]int64{}
	for rows.Next() {
		var pid, sid int64
		if err := rows.Scan(&pid, &sid); err != nil {
			return nil, err
		}
		mapping[pid] = sid
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if projectID != nil {
		if sid, ok := mapping[*projectID]; ok {
			return map[int64]int64{*projectID: sid}, nil
		}
		return map[int64]int64{}, nil
	}
	return mapping, nil
}

func (s *Store) HitsForSnapshots(snapshotIDs []int64) ([]Hit, error) {
	if len(snapshotIDs) == 0 {
		return []Hit{}, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(snapshotIDs)), ",")
	args := make([]any, len(snapshotIDs))
	for i, id := range snapshotIDs {
		args[i] = id
	}
	rows, err := s.db.Query(`SELECT id, snapshot_id, component_name, component_version, ecosystem, osv_id,
		summary, severity, fixed_version, osv_url FROM vulnerability_hits
		WHERE snapshot_id IN (`+placeholders+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := []Hit{}
	for rows.Next() {
		var h Hit
		var summary, severity, fixed, url sql.NullString
		if err := rows.Scan(&h.ID, &h.SnapshotID, &h.ComponentName, &h.ComponentVersion, &h.Ecosystem, &h.OsvID,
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

func (s *Store) SnapshotProjectMap(snapshotIDs []int64) (map[int64]int64, error) {
	if len(snapshotIDs) == 0 {
		return map[int64]int64{}, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(snapshotIDs)), ",")
	args := make([]any, len(snapshotIDs))
	for i, id := range snapshotIDs {
		args[i] = id
	}
	rows, err := s.db.Query("SELECT id, project_id FROM snapshots WHERE id IN ("+placeholders+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	mapping := map[int64]int64{}
	for rows.Next() {
		var id, pid int64
		if err := rows.Scan(&id, &pid); err != nil {
			return nil, err
		}
		mapping[id] = pid
	}
	return mapping, rows.Err()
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
