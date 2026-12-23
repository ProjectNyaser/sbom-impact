package osv

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
)

// SnapshotStatus describes the raw OSV snapshot directory of an ecosystem.
type SnapshotStatus struct {
	Dir    string
	Exists bool
	Files  int
}

// IndexStatus describes one compact index file.
type IndexStatus struct {
	Path      string
	Exists    bool
	Readable  bool
	Records   int
	Entries   int
	SizeBytes int64
}

// SnapshotStatusFor reports whether raw *.json files exist for the ecosystem
// and where they live (resolved case-insensitively against OSV_NAME).
func SnapshotStatusFor(ecosystemID string) SnapshotStatus {
	dir := ecosystemDir(ecosystemID)
	status := SnapshotStatus{Dir: dir}
	if dir == "" {
		return status
	}
	status.Exists = true
	matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err == nil {
		status.Files = len(matches)
	}
	return status
}

// HasSnapshot reports whether a raw OSV snapshot directory with JSON files
// exists for the ecosystem.
func HasSnapshot(ecosystemID string) bool {
	status := SnapshotStatusFor(ecosystemID)
	return status.Exists && status.Files > 0
}

// IndexStatusFor inspects the compact index of an ecosystem: existence,
// readable format_version, record/entry counts, and byte size.
func IndexStatusFor(ecosystemID string) IndexStatus {
	path := IndexPath(ecosystemID)
	status := IndexStatus{Path: path}
	if info, err := os.Stat(path); err == nil {
		status.Exists = true
		status.SizeBytes = info.Size()
	}
	conn := openIndex(ecosystemID)
	if conn == nil {
		return status
	}
	defer conn.Close()
	status.Readable = true
	var recordsRaw string
	if err := conn.QueryRow("SELECT value FROM meta WHERE key = 'record_count'").Scan(&recordsRaw); err == nil {
		if n, err := strconv.Atoi(recordsRaw); err == nil {
			status.Records = n
		}
	}
	if err := conn.QueryRow("SELECT COUNT(*) FROM vulns").Scan(&status.Entries); err != nil {
		status.Entries = 0
	}
	if status.Records == 0 && status.Entries > 0 {
		status.Records = status.Entries
	}
	return status
}

// OpenIndexForRead is a small helper for tests and CLI inspection; callers
// must Close the returned connection. It returns nil when the index is
// missing, stale, or has an unsupported format.
func OpenIndexForRead(ecosystemID string) *sql.DB {
	return openIndex(ecosystemID)
}
