package osv

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"sbom-impact/desktop/internal/ecosystem"
)

// OSVStorageBase is the official per-ecosystem metadata/record host.
const OSVStorageBase = "https://storage.googleapis.com/osv-vulnerabilities"

const (
	// WatermarkKey stores the max processed modified timestamp in index meta.
	WatermarkKey = "watermark"
	// FullDiffKey stores when the last complete manifest diff/full rebuild ran.
	FullDiffKey = "full_diff_at"
	// FullDiffInterval is the periodic fallback interval for a full CSV diff.
	FullDiffInterval = 7 * 24 * time.Hour
)

// UpdateOptions configures one update of an ecosystem.
//
// Default: stream modified_id.csv from newest until timestamp < watermark and
// only fetch those records. When the last full diff is older than
// FullDiffInterval (or ForceDiff is set), a complete CSV diff catches
// additions/changes/deletions that streaming can miss. Force (or a missing
// index/state) downloads all.zip and rebuilds the whole index.
type UpdateOptions struct {
	SnapshotDir string
	IndexPath   string
	// BaseURL overrides the OSV archive, metadata CSV and record endpoints;
	// empty uses the official hosts. Useful for tests with an httptest server.
	BaseURL   string
	Client    *http.Client
	Out       io.Writer
	Force     bool
	ForceDiff bool
	// Now, when set, overrides time.Now for periodic full-diff checks (tests).
	Now func() time.Time
}

// UpdateResult summarizes one update.
type UpdateResult struct {
	Mode    string // "full", "full_diff" or "incremental"
	Added   int
	Updated int
	Removed int
	Records int
	Seconds float64
}

type modifiedEntry struct {
	rawTime string
	when    time.Time
	id      string
}

type downloadedRecord struct {
	csvID   string
	existed bool
	raw     []byte
	record  map[string]any
}

// UpdateEcosystem syncs one ecosystem with OSV.
func UpdateEcosystem(ecosystemID string, opts UpdateOptions) (UpdateResult, error) {
	started := time.Now()
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return UpdateResult{}, fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	snapshotDir := opts.SnapshotDir
	if snapshotDir == "" {
		snapshotDir = SnapshotRoot()
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	indexPath := opts.IndexPath
	if indexPath == "" {
		indexPath = IndexPath(ecosystemID)
	}
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}

	state, stateOK := readFileState(indexPath)
	snapDir, snapOK := snapshotDirIn(snapshotDir, ecosystemID)
	watermark := readIndexMeta(indexPath, WatermarkKey)
	full := opts.Force || !stateOK || len(state) == 0 || !snapOK || countJSONFiles(snapDir) == 0
	if full {
		return fullUpdate(ecosystemID, snapshotDir, indexPath, state, opts, out, client, now, started)
	}
	if opts.ForceDiff || fullDiffDue(indexPath, now) {
		return fullDiffUpdate(ecosystemID, snapshotDir, indexDirOf(indexPath), indexPath, state, opts, out, client, now, started)
	}
	return lightIncremental(ecosystemID, snapDir, indexPath, state, watermark, opts, out, client, now, started)
}

func indexDirOf(indexPath string) string { return filepath.Dir(indexPath) }

func roundSeconds(d time.Duration) float64 {
	return math.Round(d.Seconds()*10) / 10
}

func storageBase(override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimRight(override, "/")
	}
	return OSVStorageBase
}

func modifiedCSVURL(ecosystemID, baseURL string) (string, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return "", fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	return storageBase(baseURL) + "/" + url.PathEscape(eco.OSVName()) + "/modified_id.csv", nil
}

func recordURL(ecosystemID, id, baseURL string) (string, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return "", fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	return storageBase(baseURL) + "/" + url.PathEscape(eco.OSVName()) + "/" + url.PathEscape(id) + ".json", nil
}

func parseModifiedLine(line string) (modifiedEntry, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return modifiedEntry{}, false
	}
	timeText, id, ok := strings.Cut(line, ",")
	if !ok {
		return modifiedEntry{}, false
	}
	timeText = strings.TrimSpace(timeText)
	id = strings.TrimSpace(id)
	if timeText == "" || id == "" {
		return modifiedEntry{}, false
	}
	when, err := parseCSVTime(timeText)
	if err != nil {
		return modifiedEntry{}, false
	}
	return modifiedEntry{rawTime: timeText, when: when, id: id}, true
}

func parseCSVTime(text string) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(layout, text); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", text)
}

// streamModifiedCSV opens modified_id.csv and invokes handle for each valid
// line until handle returns stop=true; the body is then closed immediately so
// the caller never downloads the whole file when only the head is needed.
func streamModifiedCSV(ecosystemID, baseURL string, client *http.Client, handle func(modifiedEntry) (stop bool, err error)) error {
	target, err := modifiedCSVURL(ecosystemID, baseURL)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "sbom-impact")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch modified_id.csv for %s: %w", ecosystemID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch modified_id.csv for %s: HTTP %d", ecosystemID, resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		entry, ok := parseModifiedLine(scanner.Text())
		if !ok {
			continue
		}
		stop, err := handle(entry)
		if err != nil {
			return err
		}
		if stop {
			break
		}
	}
	return scanner.Err()
}

// fetchCompleteCSV downloads the entire modified_id.csv and returns unique IDs
// in file order plus id -> modified map (first/newest occurrence wins).
func fetchCompleteCSV(ecosystemID, baseURL string, client *http.Client) ([]modifiedEntry, map[string]string, error) {
	entries := make([]modifiedEntry, 0)
	remote := map[string]string{}
	err := streamModifiedCSV(ecosystemID, baseURL, client, func(entry modifiedEntry) (bool, error) {
		if _, seen := remote[entry.id]; seen {
			return false, nil
		}
		remote[entry.id] = entry.rawTime
		entries = append(entries, entry)
		return false, nil
	})
	if err != nil {
		return nil, nil, err
	}
	return entries, remote, nil
}

func fetchHeadCSV(ecosystemID, baseURL string, client *http.Client) (string, error) {
	head := ""
	err := streamModifiedCSV(ecosystemID, baseURL, client, func(entry modifiedEntry) (bool, error) {
		head = entry.rawTime
		return true, nil
	})
	return head, err
}

func fetchRecord(ecosystemID, id, baseURL string, client *http.Client) ([]byte, map[string]any, error) {
	target, err := recordURL(ecosystemID, id, baseURL)
	if err != nil {
		return nil, nil, err
	}
	raw, err := httpGetBytes(client, target)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch %s/%s: %w", ecosystemID, id, err)
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil || record == nil {
		return nil, nil, fmt.Errorf("decode %s/%s: invalid JSON", ecosystemID, id)
	}
	return raw, record, nil
}

func httpGetBytes(client *http.Client, target string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sbom-impact")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", target, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func snapshotDirIn(root, ecosystemID string) (string, bool) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return "", false
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.EqualFold(entry.Name(), eco.OSVName()) {
			return filepath.Join(root, entry.Name()), true
		}
	}
	return "", false
}

func countJSONFiles(dir string) int {
	matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return 0
	}
	return len(matches)
}

func safeRecordID(id string) bool {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "..") {
		return false
	}
	if strings.ContainsAny(id, `/\`+"\x00") {
		return false
	}
	return filepath.Base(id) == id
}

func writeSnapshotRecord(dir, id string, raw []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".osv-record-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	target := filepath.Join(dir, id+".json")
	_ = os.Remove(target)
	return renameWithRetry(tmpPath, target)
}

func sqliteReadOnlyDSN(path string) string {
	return "file:" + strings.NewReplacer("?", "%3F", "#", "%23").Replace(filepath.ToSlash(path)) + "?mode=ro"
}

// ---------- index state/meta helpers ----------

func readFileState(indexPath string) (map[string]string, bool) {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(indexPath))
	if err != nil {
		return nil, false
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var format string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&format); err != nil || format != IndexFormatVersion {
		return nil, false
	}
	rows, err := db.Query("SELECT id, modified FROM file_state")
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	state := map[string]string{}
	for rows.Next() {
		var id, modified string
		if err := rows.Scan(&id, &modified); err != nil {
			return nil, false
		}
		state[id] = modified
	}
	if err := rows.Err(); err != nil {
		return nil, false
	}
	return state, true
}

func readIndexMeta(indexPath, key string) string {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(indexPath))
	if err != nil {
		return ""
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var value string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&value); err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

func fullDiffDue(indexPath string, now time.Time) bool {
	raw := readIndexMeta(indexPath, FullDiffKey)
	if raw == "" {
		return true
	}
	last, err := parseCSVTime(raw)
	if err != nil {
		return true
	}
	return now.Sub(last) >= FullDiffInterval
}

func ensureFileStateTable(db *sql.DB) error {
	_, err := db.Exec("CREATE TABLE IF NOT EXISTS file_state (id TEXT PRIMARY KEY, modified TEXT)")
	return err
}

func initializeFileState(indexPath, snapshotDir string, remote map[string]string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(indexPath))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := ensureFileStateTable(db); err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(snapshotDir, "*.json"))
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM file_state"); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT OR REPLACE INTO file_state (id, modified) VALUES (?, ?)")
	if err != nil {
		return err
	}
	for _, path := range files {
		id := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		if id == "" {
			continue
		}
		if _, err := stmt.Exec(id, remote[id]); err != nil {
			stmt.Close()
			return err
		}
	}
	stmt.Close()
	return tx.Commit()
}

func indexRecordCount(indexPath string) (int, error) {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(indexPath))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var records int
	err = db.QueryRow("SELECT COUNT(DISTINCT osv_id) FROM vulns").Scan(&records)
	return records, err
}

func touchFullDiffMeta(indexPath string, now time.Time) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(indexPath))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, now.UTC().Format(time.RFC3339))
	return err
}

// ---------- full update (all.zip) ----------

func fullUpdate(ecosystemID, snapshotDir, indexPath string, _ map[string]string, opts UpdateOptions, out io.Writer, client *http.Client, now time.Time, started time.Time) (UpdateResult, error) {
	// Read the complete CSV before all.zip so file_state/watermark can be
	// initialized from it after the build.
	entries, remote, err := fetchCompleteCSV(ecosystemID, opts.BaseURL, client)
	if err != nil {
		return UpdateResult{}, err
	}
	head := ""
	if len(entries) > 0 {
		head = entries[0].rawTime
	}
	if opts.Force {
		fmt.Fprintf(out, "[%s] full update (force)\n", ecosystemID)
	} else {
		fmt.Fprintf(out, "[%s] full update (no index state or snapshot)\n", ecosystemID)
	}
	if _, err := FetchEcosystem(ecosystemID, FetchOptions{
		SnapshotDir: snapshotDir,
		BaseURL:     opts.BaseURL,
		Client:      opts.Client,
		Out:         opts.Out,
	}); err != nil {
		return UpdateResult{}, err
	}
	stats, err := BuildIndex(ecosystemID, snapshotDir, indexPath, true)
	if err != nil {
		return UpdateResult{}, err
	}
	eco := ecosystem.Get(ecosystemID)
	extractedDir := filepath.Join(snapshotDir, eco.OSVName())
	if err := initializeFileState(indexPath, extractedDir, remote); err != nil {
		return UpdateResult{}, err
	}
	if err := touchFullDiffMeta(indexPath, now); err != nil {
		return UpdateResult{}, err
	}
	if head != "" {
		if err := writeMetaKey(indexPath, WatermarkKey, head); err != nil {
			return UpdateResult{}, err
		}
	}
	res := UpdateResult{
		Mode:    "full",
		Records: stats.Records,
		Seconds: roundSeconds(time.Since(started)),
	}
	fmt.Fprintf(out, "[%s] full: %d records in %.1fs\n", ecosystemID, res.Records, res.Seconds)
	return res, nil
}

func writeMetaKey(indexPath, key, value string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(indexPath))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, value)
	return err
}

// ---------- full CSV diff ----------

func fullDiffUpdate(ecosystemID, snapshotDir, _, indexPath string, state map[string]string, opts UpdateOptions, out io.Writer, client *http.Client, now time.Time, started time.Time) (UpdateResult, error) {
	entries, remote, err := fetchCompleteCSV(ecosystemID, opts.BaseURL, client)
	if err != nil {
		return UpdateResult{}, err
	}
	head := ""
	if len(entries) > 0 {
		head = entries[0].rawTime
	}
	snapDir, _ := snapshotDirIn(snapshotDir, ecosystemID)

	changed := make([]modifiedEntry, 0)
	for _, entry := range entries {
		old, exists := state[entry.id]
		missingFile := false
		if exists {
			if _, statErr := os.Stat(filepath.Join(snapDir, entry.id+".json")); statErr != nil {
				missingFile = true
			}
		}
		if !exists || old != entry.rawTime || missingFile {
			changed = append(changed, entry)
		}
	}
	removedIDs := make([]string, 0)
	for id := range state {
		if _, exists := remote[id]; !exists {
			removedIDs = append(removedIDs, id)
		}
	}
	sort.Strings(removedIDs)

	if len(changed) == 0 && len(removedIDs) == 0 {
		if head != "" {
			_ = writeMetaKey(indexPath, WatermarkKey, head)
		}
		_ = touchFullDiffMeta(indexPath, now)
		records, _ := indexRecordCount(indexPath)
		res := UpdateResult{Mode: "full_diff", Records: records, Seconds: roundSeconds(time.Since(started))}
		fmt.Fprintf(out, "[%s] full diff: added 0, updated 0, removed 0 in %.1fs\n", ecosystemID, res.Seconds)
		return res, nil
	}

	downloaded := make([]downloadedRecord, 0, len(changed))
	for _, entry := range changed {
		if !safeRecordID(entry.id) {
			return UpdateResult{}, fmt.Errorf("unsafe OSV record id: %q", entry.id)
		}
		raw, record, err := fetchRecord(ecosystemID, entry.id, opts.BaseURL, client)
		if err != nil {
			return UpdateResult{}, err
		}
		if err := writeSnapshotRecord(snapDir, entry.id, raw); err != nil {
			return UpdateResult{}, err
		}
		_, existed := state[entry.id]
		downloaded = append(downloaded, downloadedRecord{csvID: entry.id, existed: existed, raw: raw, record: record})
	}
	for _, id := range removedIDs {
		if !safeRecordID(id) {
			return UpdateResult{}, fmt.Errorf("unsafe OSV record id: %q", id)
		}
		if err := os.Remove(filepath.Join(snapDir, id+".json")); err != nil && !os.IsNotExist(err) {
			return UpdateResult{}, err
		}
	}

	added, updated, removed, records, err := applyIndexDiff(ecosystemID, indexPath, downloaded, removedIDs, entries, remote, head, now)
	if err != nil {
		return UpdateResult{}, err
	}
	res := UpdateResult{Mode: "full_diff", Added: added, Updated: updated, Removed: removed, Records: records, Seconds: roundSeconds(time.Since(started))}
	fmt.Fprintf(out, "[%s] full diff: added %d, updated %d, removed %d in %.1fs\n", ecosystemID, res.Added, res.Updated, res.Removed, res.Seconds)
	return res, nil
}

// ---------- light incremental (streaming CSV, early stop) ----------

func lightIncremental(ecosystemID, snapDir, indexPath string, state map[string]string, watermark string, opts UpdateOptions, out io.Writer, client *http.Client, now time.Time, started time.Time) (UpdateResult, error) {
	var wmTime time.Time
	hasWM := watermark != ""
	if hasWM {
		var err error
		wmTime, err = parseCSVTime(watermark)
		if err != nil {
			// A malformed watermark falls back to a full CSV diff.
			return fullDiffUpdate(ecosystemID, filepath.Dir(snapDir), "", indexPath, state, opts, out, client, now, started)
		}
	}
	head := ""
	changed := make([]modifiedEntry, 0)
	seen := map[string]bool{}
	err := streamModifiedCSV(ecosystemID, opts.BaseURL, client, func(entry modifiedEntry) (bool, error) {
		if head == "" {
			head = entry.rawTime
		}
		if hasWM && entry.when.Before(wmTime) {
			return true, nil
		}
		if seen[entry.id] {
			return false, nil
		}
		seen[entry.id] = true
		// Already consistent at this timestamp and present locally: skip.
		if old, ok := state[entry.id]; ok && old == entry.rawTime {
			if _, err := os.Stat(filepath.Join(snapDir, entry.id+".json")); err == nil {
				return false, nil
			}
		}
		changed = append(changed, entry)
		return false, nil
	})
	if err != nil {
		return UpdateResult{}, err
	}

	if len(changed) == 0 {
		if head != "" && head != watermark {
			if err := writeMetaKey(indexPath, WatermarkKey, head); err != nil {
				return UpdateResult{}, err
			}
		}
		records, _ := indexRecordCount(indexPath)
		res := UpdateResult{Mode: "incremental", Records: records, Seconds: roundSeconds(time.Since(started))}
		fmt.Fprintf(out, "[%s] incremental: added 0, updated 0, removed 0 in %.1fs\n", ecosystemID, res.Seconds)
		return res, nil
	}

	downloaded := make([]downloadedRecord, 0, len(changed))
	for _, entry := range changed {
		if !safeRecordID(entry.id) {
			return UpdateResult{}, fmt.Errorf("unsafe OSV record id: %q", entry.id)
		}
		raw, record, fetchErr := fetchRecord(ecosystemID, entry.id, opts.BaseURL, client)
		if fetchErr != nil {
			return UpdateResult{}, fetchErr
		}
		if err := writeSnapshotRecord(snapDir, entry.id, raw); err != nil {
			return UpdateResult{}, err
		}
		_, existed := state[entry.id]
		downloaded = append(downloaded, downloadedRecord{csvID: entry.id, existed: existed, raw: raw, record: record})
	}

	added, updated, removed, records, err := applyIndexLight(ecosystemID, indexPath, downloaded, changed, head)
	if err != nil {
		return UpdateResult{}, err
	}
	res := UpdateResult{Mode: "incremental", Added: added, Updated: updated, Removed: removed, Records: records, Seconds: roundSeconds(time.Since(started))}
	fmt.Fprintf(out, "[%s] incremental: added %d, updated %d, removed %d in %.1fs\n", ecosystemID, res.Added, res.Updated, res.Removed, res.Seconds)
	return res, nil
}

// ---------- shared index application ----------

func openWritableIndex(indexPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(indexPath))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := ensureFileStateTable(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_vulns_osv_id ON vulns(osv_id)"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func replaceRecordRows(tx *sql.Tx, ecosystemID string, item downloadedRecord) (counted bool, kind string, err error) {
	osvID, _ := item.record["id"].(string)
	if osvID == "" {
		osvID = item.csvID
	}
	var existedRows int
	if err := tx.QueryRow("SELECT COUNT(*) FROM vulns WHERE osv_id = ?", osvID).Scan(&existedRows); err != nil {
		return false, "", err
	}
	if _, err := tx.Exec("DELETE FROM vulns WHERE osv_id = ?", osvID); err != nil {
		return false, "", err
	}
	if recordWithdrawn(item.record) {
		if item.existed || existedRows > 0 {
			return true, "removed", nil
		}
		return false, "", nil
	}
	rows, err := recordRows(ecosystemID, item.record, osvID)
	if err != nil {
		return false, "", err
	}
	if len(rows) == 0 {
		if item.existed || existedRows > 0 {
			return true, "removed", nil
		}
		return false, "", nil
	}
	for _, row := range rows {
		if _, err := tx.Exec("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", row[0], row[1], row[2]); err != nil {
			return false, "", err
		}
	}
	if item.existed {
		return true, "updated", nil
	}
	return true, "added", nil
}

func updateMetaCounts(tx *sql.Tx) (records int, err error) {
	if err := tx.QueryRow("SELECT COUNT(DISTINCT osv_id) FROM vulns").Scan(&records); err != nil {
		return 0, err
	}
	var entriesCount, packagesCount int
	if err := tx.QueryRow("SELECT COUNT(*) FROM vulns").Scan(&entriesCount); err != nil {
		return 0, err
	}
	if err := tx.QueryRow("SELECT COUNT(DISTINCT pkg) FROM vulns").Scan(&packagesCount); err != nil {
		return 0, err
	}
	meta := [][2]string{
		{"record_count", strconv.Itoa(records)},
		{"entry_count", strconv.Itoa(entriesCount)},
		{"package_count", strconv.Itoa(packagesCount)},
		{"built_at", time.Now().UTC().Format("2006-01-02T15:04:05Z")},
	}
	for _, kv := range meta {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", kv[0], kv[1]); err != nil {
			return 0, err
		}
	}
	return records, nil
}

func applyIndexDiff(ecosystemID, indexPath string, downloaded []downloadedRecord, removedIDs []string, entries []modifiedEntry, remote map[string]string, watermark string, now time.Time) (added, updated, removed, records int, err error) {
	db, err := openWritableIndex(indexPath)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer tx.Rollback()

	for _, item := range downloaded {
		counted, kind, err := replaceRecordRows(tx, ecosystemID, item)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		if counted {
			switch kind {
			case "added":
				added++
			case "updated":
				updated++
			case "removed":
				removed++
			}
		}
	}
	for _, id := range removedIDs {
		if _, err := tx.Exec("DELETE FROM vulns WHERE osv_id = ?", id); err != nil {
			return 0, 0, 0, 0, err
		}
		removed++
	}
	if _, err := tx.Exec("DELETE FROM file_state"); err != nil {
		return 0, 0, 0, 0, err
	}
	stmt, err := tx.Prepare("INSERT OR REPLACE INTO file_state (id, modified) VALUES (?, ?)")
	if err != nil {
		return 0, 0, 0, 0, err
	}
	for _, entry := range entries {
		modified := remote[entry.id]
		if modified == "" {
			modified = entry.rawTime
		}
		if _, err := stmt.Exec(entry.id, modified); err != nil {
			stmt.Close()
			return 0, 0, 0, 0, err
		}
	}
	stmt.Close()
	records, err = updateMetaCounts(tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if watermark != "" {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", WatermarkKey, watermark); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, now.UTC().Format(time.RFC3339)); err != nil {
		return 0, 0, 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, err
	}
	return added, updated, removed, records, nil
}

func applyIndexLight(ecosystemID, indexPath string, downloaded []downloadedRecord, updates []modifiedEntry, watermark string) (added, updated, removed, records int, err error) {
	db, err := openWritableIndex(indexPath)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer tx.Rollback()

	for _, item := range downloaded {
		counted, kind, err := replaceRecordRows(tx, ecosystemID, item)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		if counted {
			switch kind {
			case "added":
				added++
			case "updated":
				updated++
			case "removed":
				removed++
			}
		}
	}
	stmt, err := tx.Prepare("INSERT OR REPLACE INTO file_state (id, modified) VALUES (?, ?)")
	if err != nil {
		return 0, 0, 0, 0, err
	}
	for _, entry := range updates {
		if _, err := stmt.Exec(entry.id, entry.rawTime); err != nil {
			stmt.Close()
			return 0, 0, 0, 0, err
		}
	}
	stmt.Close()
	records, err = updateMetaCounts(tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if watermark != "" {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", WatermarkKey, watermark); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, err
	}
	return added, updated, removed, records, nil
}
