package osv

import (
	"fmt"
	"os"
	"strconv"
)

// DataStatus describes one ecosystem's single-file OSV database.
type DataStatus struct {
	Path      string
	Exists    bool
	Readable  bool
	Records   int
	Entries   int
	SizeBytes int64
}

// DataStatusFor inspects the ecosystem's combined OSV SQLite file: existence,
// readable format version, record/entry counts and byte size.
func DataStatusFor(ecosystemID string) DataStatus {
	path := DataPath(ecosystemID)
	status := DataStatus{Path: path}
	if info, err := os.Stat(path); err == nil {
		status.Exists = true
		status.SizeBytes = info.Size()
	}
	conn := openData(ecosystemID)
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
	return status
}

// DataStamp returns a stable stamp of the ecosystem's single-file OSV
// database that changes whenever records change: "<max modified>|<record
// count>". It returns "" when the database is missing or unreadable.
func DataStamp(ecosystemID string) string {
	conn := openData(ecosystemID)
	if conn == nil {
		return ""
	}
	defer conn.Close()
	var maxModified string
	var count int
	if err := conn.QueryRow("SELECT COALESCE(MAX(modified), ''), COUNT(*) FROM records").Scan(&maxModified, &count); err != nil {
		return ""
	}
	return fmt.Sprintf("%s|%d", maxModified, count)
}
