package osv

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"sbom-impact/desktop/internal/ecosystem"
)

// IndexFile returns the SQLite file name of an ecosystem's compact index.
func IndexFile(ecosystemID string) string {
	if eco := ecosystem.Get(ecosystemID); eco != nil {
		return eco.IndexFile()
	}
	return ""
}

type IndexStats struct {
	Records  int
	Entries  int
	Packages int
	Files    int
	Seconds  float64
	// Skipped is true when the index was already current and force was false.
	Skipped bool
}

const indexSchema = `
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE vulns (
    pkg TEXT NOT NULL,
    osv_id TEXT NOT NULL,
    entry TEXT NOT NULL,
    PRIMARY KEY (pkg, osv_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_vulns_osv_id ON vulns(osv_id);

CREATE TABLE file_state (
    id TEXT PRIMARY KEY,
    modified TEXT
);
`

// ResolveEcosystemDir finds the snapshot directory of an ecosystem, matching
// its OSV name case-insensitively (npm / PyPI / Go / crates.io ...).
func ResolveEcosystemDir(snapshotDir, ecosystemID string) (string, error) {
	wanted := ecosystemID
	if eco := ecosystem.Get(ecosystemID); eco != nil {
		wanted = eco.OSVName()
	}
	direct := filepath.Join(snapshotDir, wanted)
	if info, err := os.Stat(direct); err == nil && info.IsDir() {
		return direct, nil
	}
	if entries, err := os.ReadDir(snapshotDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() && strings.EqualFold(entry.Name(), wanted) {
				return filepath.Join(snapshotDir, entry.Name()), nil
			}
		}
	}
	return "", fmt.Errorf("OSV snapshot directory not found: %s", direct)
}

type indexEntry struct {
	S   string   `json:"s"`
	Sev string   `json:"sev"`
	U   string   `json:"u"`
	R   [][]any  `json:"r,omitempty"`
	V   []string `json:"v,omitempty"`
}

type indexSlot struct {
	ranges   [][]any
	versions []string
	seen     map[string]bool
}

// recordRows turns one OSV record into (package, osv_id, entry_json) rows,
// mirroring backend/app/services/osv_index.py:record_rows.
func recordRows(ecosystemID string, record map[string]any, osvID string) ([][3]string, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return nil, fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	if recordWithdrawn(record) {
		return nil, nil
	}
	summary, _ := record["summary"].(string)
	summary = strings.TrimSpace(summary)
	severity := SeverityFromRecord(record)
	url := indexURL(record, osvID)

	var order []string
	grouped := map[string]*indexSlot{}
	if affectedList, ok := record["affected"].([]any); ok {
		for _, rawAffected := range affectedList {
			affected, ok := rawAffected.(map[string]any)
			if !ok {
				continue
			}
			pkg, _ := affected["package"].(map[string]any)
			if pkg == nil {
				continue
			}
			ecoName, _ := pkg["ecosystem"].(string)
			if !eco.MatchOSV(ecoName) {
				continue
			}
			pkgName, _ := pkg["name"].(string)
			name := eco.Normalize(pkgName)
			if name == "" {
				continue
			}
			slot := grouped[name]
			if slot == nil {
				slot = &indexSlot{seen: map[string]bool{}}
				grouped[name] = slot
				order = append(order, name)
			}
			if ranges, ok := affected["ranges"].([]any); ok {
				for _, rawRange := range ranges {
					rng, ok := rawRange.(map[string]any)
					if !ok {
						continue
					}
					var events []string
					if rawEvents, ok := rng["events"].([]any); ok {
						for _, rawEvent := range rawEvents {
							event, ok := rawEvent.(map[string]any)
							if !ok {
								continue
							}
							switch {
							case hasKey(event, "introduced"):
								events = append(events, "i:"+stringValue(event["introduced"]))
							case hasKey(event, "fixed"):
								events = append(events, "f:"+stringValue(event["fixed"]))
							case hasKey(event, "last_affected"):
								events = append(events, "l:"+stringValue(event["last_affected"]))
							case hasKey(event, "limit"):
								events = append(events, "m:"+stringValue(event["limit"]))
							}
						}
					}
					if len(events) > 0 {
						typ, _ := rng["type"].(string)
						if typ == "" {
							typ = "ECOSYSTEM"
						}
						slot.ranges = append(slot.ranges, []any{typ, events})
					}
				}
			}
			if versions, ok := affected["versions"].([]any); ok {
				for _, version := range versions {
					text := stringValue(version)
					if !slot.seen[text] {
						slot.seen[text] = true
						slot.versions = append(slot.versions, text)
					}
				}
			}
		}
	}

	rows := make([][3]string, 0, len(order))
	for _, name := range order {
		slot := grouped[name]
		entry := indexEntry{S: summary, Sev: severity, U: url, R: slot.ranges, V: slot.versions}
		payload, err := encodeIndexEntry(entry)
		if err != nil {
			return nil, err
		}
		rows = append(rows, [3]string{name, osvID, payload})
	}
	return rows, nil
}

func hasKey(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

func stringValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// recordWithdrawn reports whether an OSV record has a non-empty withdrawn
// timestamp; such records must never be indexed or matched.
func recordWithdrawn(record map[string]any) bool {
	value, ok := record["withdrawn"]
	if !ok || value == nil {
		return false
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) != ""
	}
	return strings.TrimSpace(stringValue(value)) != ""
}

func indexURL(record map[string]any, osvID string) string {
	if refs, ok := record["references"].([]any); ok {
		for _, rawRef := range refs {
			if ref, ok := rawRef.(map[string]any); ok {
				if url, ok := ref["url"].(string); ok && url != "" {
					return url
				}
			}
		}
	}
	return "https://osv.dev/vulnerability/" + osvID
}

func encodeIndexEntry(entry indexEntry) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(entry); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func indexIsCurrent(path string) bool {
	if _, err := os.Stat(path); err != nil {
		return false
	}
	dsn := "file:" + strings.NewReplacer("?", "%3F", "#", "%23").Replace(filepath.ToSlash(path)) + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return false
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var value string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&value); err != nil {
		return false
	}
	return value == IndexFormatVersion
}

// BuildIndex compiles one ecosystem's OSV JSON files into the compact SQLite
// index (meta + vulns), mirroring backend/scripts/build_osv_index.py.
func BuildIndex(ecosystemID, snapshotDir, outPath string, force bool) (IndexStats, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return IndexStats{}, fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	directory, err := ResolveEcosystemDir(snapshotDir, ecosystemID)
	if err != nil {
		return IndexStats{}, err
	}
	files, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return IndexStats{}, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return IndexStats{}, fmt.Errorf("No OSV JSON files in %s", directory)
	}
	if !force && indexIsCurrent(outPath) {
		return IndexStats{Skipped: true}, nil
	}

	tmpPath := outPath + ".tmp"
	_ = os.Remove(tmpPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return IndexStats{}, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(tmpPath))
	if err != nil {
		return IndexStats{}, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(indexSchema); err != nil {
		db.Close()
		return IndexStats{}, err
	}

	started := time.Now()
	recordCount, entryCount := 0, 0
	packages := map[string]bool{}
	batch := make([][3]string, 0, 2000)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		stmt, err := tx.Prepare("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)")
		if err != nil {
			tx.Rollback()
			return err
		}
		for _, row := range batch {
			if _, err := stmt.Exec(row[0], row[1], row[2]); err != nil {
				stmt.Close()
				tx.Rollback()
				return err
			}
		}
		stmt.Close()
		if err := tx.Commit(); err != nil {
			return err
		}
		entryCount += len(batch)
		batch = batch[:0]
		return nil
	}

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil || record == nil {
			continue
		}
		if recordWithdrawn(record) {
			continue
		}
		osvID, _ := record["id"].(string)
		if osvID == "" {
			osvID = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		rows, err := recordRows(ecosystemID, record, osvID)
		if err != nil {
			db.Close()
			_ = os.Remove(tmpPath)
			return IndexStats{}, err
		}
		if len(rows) > 0 {
			recordCount++
			for _, row := range rows {
				batch = append(batch, row)
				packages[row[0]] = true
			}
		}
		if len(batch) >= 2000 {
			if err := flush(); err != nil {
				db.Close()
				_ = os.Remove(tmpPath)
				return IndexStats{}, err
			}
		}
	}
	if err := flush(); err != nil {
		db.Close()
		_ = os.Remove(tmpPath)
		return IndexStats{}, err
	}

	meta := [][2]string{
		{"format_version", IndexFormatVersion},
		{"ecosystem", ecosystemID},
		{"osv_ecosystem", eco.OSVName()},
		{"source_dir", directory},
		{"built_at", time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		{"record_count", fmt.Sprint(recordCount)},
		{"entry_count", fmt.Sprint(entryCount)},
		{"package_count", fmt.Sprint(len(packages))},
	}
	for _, kv := range meta {
		if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", kv[0], kv[1]); err != nil {
			db.Close()
			_ = os.Remove(tmpPath)
			return IndexStats{}, err
		}
	}
	if _, err := db.Exec("VACUUM"); err != nil {
		db.Close()
		_ = os.Remove(tmpPath)
		return IndexStats{}, err
	}
	if err := db.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return IndexStats{}, err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return IndexStats{}, err
	}
	seconds := math.Round(time.Since(started).Seconds()*10) / 10
	return IndexStats{
		Records:  recordCount,
		Entries:  entryCount,
		Packages: len(packages),
		Files:    len(files),
		Seconds:  seconds,
	}, nil
}
