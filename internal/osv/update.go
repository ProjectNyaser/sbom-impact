package osv

import (
	"archive/zip"
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"sbom-impact/internal/ecosystem"
)

// OSVStorageBase is the official per-ecosystem metadata/record host.
const OSVStorageBase = "https://storage.googleapis.com/osv-vulnerabilities"

const (
	// FullDiffKey stores when the last complete manifest diff/full rebuild ran.
	FullDiffKey = "full_diff_at"
	// CSVETagKey / CSVLastModifiedKey cache the feed validators returned with
	// modified_id.csv, so an unchanged feed can answer 304 like an RSS reader.
	CSVETagKey         = "csv_etag"
	CSVLastModifiedKey = "csv_last_modified"
	// FullDiffInterval is the periodic fallback interval for a full CSV diff.
	FullDiffInterval = 7 * 24 * time.Hour
)

// UpdateOptions configures one update of an ecosystem's single OSV database.
//
// Default: stream modified_id.csv from newest until timestamp < the derived
// watermark (MAX(records.modified)) and only fetch those records. When the
// last full diff is older than FullDiffInterval (or ForceDiff is set), a
// complete CSV diff catches additions/changes/deletions that streaming can
// miss. Force (or missing local data) downloads all.zip and writes the whole
// database in one transaction.
type UpdateOptions struct {
	DataDir   string
	BaseURL   string
	Client    *http.Client
	Out       io.Writer
	Progress  func(downloaded, total int64)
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
	csvID    string
	modified string
	existed  bool
	raw      []byte
	record   map[string]any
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
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	dataPath := DataPath(ecosystemID)
	if opts.DataDir != "" {
		dataPath = filepath.Join(opts.DataDir, eco.IndexFile())
	}
	client := opts.Client
	if client == nil {
		client = defaultUpdateHTTPClient()
	}

	if opts.Force || !dataUsable(dataPath) {
		return fullUpdate(ecosystemID, dataPath, opts, out, client, now, started)
	}
	fullDiff := opts.ForceDiff || fullDiffDue(dataPath, now)
	if !fullDiff {
		if _, ok := maxModified(dataPath); !ok {
			fullDiff = true
		}
	}
	return syncFromCSV(ecosystemID, dataPath, fullDiff, opts, out, client, now, started)
}

func defaultUpdateHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 2 * time.Minute
	return &http.Client{Transport: transport, Timeout: 30 * time.Minute}
}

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

type csvStreamResult struct {
	NotModified  bool
	ETag         string
	LastModified string
}

// streamModifiedCSV opens modified_id.csv and invokes handle for each valid
// line until handle returns stop=true; the body is then closed immediately so
// the caller never downloads the whole file when only the head is needed.
// Like an RSS reader it sends If-None-Match / If-Modified-Since from the last
// successful fetch and treats 304 as "nothing new".
func streamModifiedCSV(ecosystemID, baseURL string, client *http.Client, etag, lastModified string, handle func(modifiedEntry) (stop bool, err error)) (csvStreamResult, error) {
	target, err := modifiedCSVURL(ecosystemID, baseURL)
	if err != nil {
		return csvStreamResult{}, err
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return csvStreamResult{}, err
	}
	req.Header.Set("User-Agent", "sbom-impact")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return csvStreamResult{}, fmt.Errorf("fetch modified_id.csv for %s: %w", ecosystemID, err)
	}
	defer resp.Body.Close()
	res := csvStreamResult{
		ETag:         strings.TrimSpace(resp.Header.Get("ETag")),
		LastModified: strings.TrimSpace(resp.Header.Get("Last-Modified")),
	}
	if resp.StatusCode == http.StatusNotModified {
		res.NotModified = true
		return res, nil
	}
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("fetch modified_id.csv for %s: HTTP %d", ecosystemID, resp.StatusCode)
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
			return res, err
		}
		if stop {
			break
		}
	}
	return res, scanner.Err()
}

func saveCSVValidators(db *sql.DB, res csvStreamResult) error {
	for key, value := range map[string]string{
		CSVETagKey:         res.ETag,
		CSVLastModifiedKey: res.LastModified,
	} {
		if value == "" {
			continue
		}
		if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, value); err != nil {
			return err
		}
	}
	return nil
}

// fetchCompleteCSV downloads the entire modified_id.csv and returns unique IDs
// in file order plus id -> modified map (first/newest occurrence wins).
func fetchCompleteCSV(ecosystemID, baseURL string, client *http.Client) ([]modifiedEntry, map[string]string, csvStreamResult, error) {
	entries := make([]modifiedEntry, 0)
	remote := map[string]string{}
	res, err := streamModifiedCSV(ecosystemID, baseURL, client, "", "", func(entry modifiedEntry) (bool, error) {
		if _, seen := remote[entry.id]; seen {
			return false, nil
		}
		remote[entry.id] = entry.rawTime
		entries = append(entries, entry)
		return false, nil
	})
	if err != nil {
		return nil, nil, res, err
	}
	return entries, remote, res, nil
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

func safeRecordID(id string) bool {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "..") {
		return false
	}
	if strings.ContainsAny(id, `/\`+"\x00") {
		return false
	}
	return filepath.Base(id) == id
}

func sqliteReadOnlyDSN(path string) string {
	return "file:" + strings.NewReplacer("?", "%3F", "#", "%23").Replace(filepath.ToSlash(path)) + "?mode=ro"
}

func sqliteWritableDSN(path string) string {
	return "file:" + strings.NewReplacer("?", "%3F", "#", "%23").Replace(filepath.ToSlash(path))
}

// ---------- meta/state helpers ----------

func dataUsable(dataPath string) bool {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(dataPath))
	if err != nil {
		return false
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var format string
	if err := db.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&format); err != nil || format != IndexFormatVersion {
		return false
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM records").Scan(&count); err != nil {
		return false
	}
	return count > 0
}

func maxModified(dataPath string) (string, bool) {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(dataPath))
	if err != nil {
		return "", false
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var raw sql.NullString
	if err := db.QueryRow("SELECT MAX(modified) FROM records").Scan(&raw); err != nil || !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return "", false
	}
	wm := strings.TrimSpace(raw.String)
	if _, err := parseCSVTime(wm); err != nil {
		return "", false
	}
	return wm, true
}

func readMeta(dataPath, key string) string {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(dataPath))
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

func fullDiffDue(dataPath string, now time.Time) bool {
	raw := readMeta(dataPath, FullDiffKey)
	if raw == "" {
		return true
	}
	last, err := parseCSVTime(raw)
	if err != nil {
		return true
	}
	return now.Sub(last) >= FullDiffInterval
}

// ---------- full update (all.zip into one transaction) ----------

func fullUpdate(ecosystemID, dataPath string, opts UpdateOptions, out io.Writer, client *http.Client, now time.Time, started time.Time) (UpdateResult, error) {
	eco := ecosystem.Get(ecosystemID)
	_, remote, _, err := fetchCompleteCSV(ecosystemID, opts.BaseURL, client)
	if err != nil {
		return UpdateResult{}, err
	}
	if opts.Force {
		fmt.Fprintf(out, "[%s] full update (force)\n", ecosystemID)
	} else {
		fmt.Fprintf(out, "[%s] full update (no local data)\n", ecosystemID)
	}
	zipPath, zipBytes, err := downloadAllZip(ecosystemID, opts.BaseURL, client, out, opts.Progress)
	if err != nil {
		return UpdateResult{}, err
	}
	defer os.Remove(zipPath)

	if err := os.MkdirAll(filepath.Dir(dataPath), 0o755); err != nil {
		return UpdateResult{}, err
	}
	tmpPath := dataPath + ".tmp"
	_ = os.Remove(tmpPath)
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}
	db, err := sql.Open("sqlite", sqliteWritableDSN(tmpPath))
	if err != nil {
		return UpdateResult{}, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=OFF"); err != nil {
		db.Close()
		cleanup()
		return UpdateResult{}, err
	}
	if _, err := db.Exec(dataSchema); err != nil {
		db.Close()
		cleanup()
		return UpdateResult{}, err
	}

	buildMeta := func(records, entryCount, packages int) [][2]string {
		meta := [][2]string{
			{"format_version", IndexFormatVersion},
			{"ecosystem", ecosystemID},
			{"osv_ecosystem", eco.OSVName()},
			{"built_at", now.UTC().Format("2006-01-02T15:04:05Z")},
			{"record_count", strconv.Itoa(records)},
			{"entry_count", strconv.Itoa(entryCount)},
			{"package_count", strconv.Itoa(packages)},
			{FullDiffKey, now.UTC().Format(time.RFC3339)},
		}
		return meta
	}
	records, _, _, files, err := importAllZip(db, ecosystemID, zipPath, remote, buildMeta)
	if err != nil {
		db.Close()
		cleanup()
		return UpdateResult{}, err
	}
	if _, err := db.Exec("VACUUM"); err != nil {
		db.Close()
		cleanup()
		return UpdateResult{}, err
	}
	if err := db.Close(); err != nil {
		cleanup()
		return UpdateResult{}, err
	}
	if err := os.Rename(tmpPath, dataPath); err != nil {
		cleanup()
		return UpdateResult{}, err
	}
	res := UpdateResult{Mode: "full", Records: records, Seconds: roundSeconds(time.Since(started))}
	fmt.Fprintf(out, "[%s] full: %d records from %d files (%.1f MB) in %.1fs\n", ecosystemID, records, files, float64(zipBytes)/(1024*1024), res.Seconds)
	return res, nil
}

func execMeta(tx *sql.Tx, meta [][2]string) error {
	for _, kv := range meta {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// importAllZip reads every .json entry of all.zip and writes records + vulns
// (and meta) in one SQLite transaction. Withdrawn records are stored in
// records with no vuln rows.
func importAllZip(db *sql.DB, ecosystemID, zipPath string, remote map[string]string, buildMeta func(records, entries, packages int) [][2]string) (records, entries, packages, files int, err error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	tx, err := db.Begin()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer tx.Rollback()
	recStmt, err := tx.Prepare("INSERT OR REPLACE INTO records (id, modified) VALUES (?, ?)")
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer recStmt.Close()
	vulnStmt, err := tx.Prepare("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)")
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer vulnStmt.Close()

	pkgSet := map[string]bool{}
	for _, f := range zr.File {
		rel, pathErr := safeZipPath(f.Name)
		if pathErr != nil {
			return 0, 0, 0, 0, pathErr
		}
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(rel), ".json") {
			continue
		}
		rc, openErr := f.Open()
		if openErr != nil {
			return 0, 0, 0, 0, openErr
		}
		raw, readErr := io.ReadAll(rc)
		rc.Close()
		if readErr != nil {
			return 0, 0, 0, 0, readErr
		}
		var record map[string]any
		if json.Unmarshal(raw, &record) != nil || record == nil {
			continue
		}
		osvID, _ := record["id"].(string)
		if osvID == "" {
			osvID = strings.TrimSuffix(path.Base(rel), path.Ext(rel))
		}
		rows, rowsErr := recordRows(ecosystemID, record, osvID)
		if rowsErr != nil {
			return 0, 0, 0, 0, rowsErr
		}
		modified, _ := record["modified"].(string)
		if strings.TrimSpace(modified) == "" {
			modified = remote[osvID]
		} else {
			modified = strings.TrimSpace(modified)
		}
		if _, err := recStmt.Exec(osvID, modified); err != nil {
			return 0, 0, 0, 0, err
		}
		records++
		files++
		for _, row := range rows {
			if _, err := vulnStmt.Exec(row[0], row[1], row[2]); err != nil {
				return 0, 0, 0, 0, err
			}
			entries++
			pkgSet[row[0]] = true
		}
	}
	if err := execMeta(tx, buildMeta(records, entries, len(pkgSet))); err != nil {
		return 0, 0, 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, err
	}
	return records, entries, len(pkgSet), files, nil
}

// ---------- CSV diff (shared by light incremental and periodic full diff) ----------

// syncFromCSV loads modified_id.csv into the temp table incoming and applies
// the set difference against records. fullDiff reads the whole CSV and also
// removes records absent remotely; otherwise reading stops below the current
// watermark (MAX(records.modified)) and no deletions are inferred.
func syncFromCSV(ecosystemID, dataPath string, fullDiff bool, opts UpdateOptions, out io.Writer, client *http.Client, now time.Time, started time.Time) (UpdateResult, error) {
	db, err := sql.Open("sqlite", sqliteWritableDSN(dataPath))
	if err != nil {
		return UpdateResult{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TEMP TABLE incoming (id TEXT PRIMARY KEY, modified TEXT NOT NULL)"); err != nil {
		return UpdateResult{}, err
	}
	if _, err := db.Exec("DELETE FROM incoming"); err != nil {
		return UpdateResult{}, err
	}
	insertStmt, err := db.Prepare("INSERT OR IGNORE INTO incoming (id, modified) VALUES (?, ?)")
	if err != nil {
		return UpdateResult{}, err
	}

	var wmTime time.Time
	hasWM := false
	if !fullDiff {
		wmText, ok := maxModified(dataPath)
		if !ok {
			insertStmt.Close()
			return UpdateResult{}, fmt.Errorf("cannot derive watermark for %s", ecosystemID)
		}
		wmTime, err = parseCSVTime(wmText)
		if err != nil {
			insertStmt.Close()
			return UpdateResult{}, err
		}
		hasWM = true
	}
	streamRes, err := streamModifiedCSV(ecosystemID, opts.BaseURL, client, readMeta(dataPath, CSVETagKey), readMeta(dataPath, CSVLastModifiedKey), func(entry modifiedEntry) (bool, error) {
		if hasWM && entry.when.Before(wmTime) {
			return true, nil
		}
		if _, err := insertStmt.Exec(entry.id, entry.rawTime); err != nil {
			return false, err
		}
		return false, nil
	})
	insertStmt.Close()
	if err != nil {
		return UpdateResult{}, err
	}
	mode := "incremental"
	if fullDiff {
		mode = "full_diff"
	}
	if streamRes.NotModified {
		if fullDiff {
			if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, now.UTC().Format(time.RFC3339)); err != nil {
				return UpdateResult{}, err
			}
		}
		var records int
		if err := db.QueryRow("SELECT COUNT(*) FROM records").Scan(&records); err != nil {
			return UpdateResult{}, err
		}
		res := UpdateResult{Mode: mode, Records: records, Seconds: roundSeconds(time.Since(started))}
		fmt.Fprintf(out, "[%s] %s: not modified (HTTP 304) in %.1fs\n", ecosystemID, mode, res.Seconds)
		return res, nil
	}

	type changedEntry struct {
		id       string
		modified string
		existed  bool
	}
	rows, err := db.Query(`
		SELECT i.id, i.modified, CASE WHEN r.id IS NULL THEN 0 ELSE 1 END
		FROM incoming i LEFT JOIN records r ON r.id = i.id
		WHERE r.id IS NULL OR r.modified != i.modified
		ORDER BY i.rowid`)
	if err != nil {
		return UpdateResult{}, err
	}
	changed := make([]changedEntry, 0)
	for rows.Next() {
		var item changedEntry
		var existed int
		if err := rows.Scan(&item.id, &item.modified, &existed); err != nil {
			rows.Close()
			return UpdateResult{}, err
		}
		item.existed = existed == 1
		changed = append(changed, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return UpdateResult{}, err
	}
	rows.Close()

	removedIDs := make([]string, 0)
	if fullDiff {
		rrows, err := db.Query(`
			SELECT r.id FROM records r LEFT JOIN incoming i ON i.id = r.id
			WHERE i.id IS NULL ORDER BY r.id`)
		if err != nil {
			return UpdateResult{}, err
		}
		for rrows.Next() {
			var id string
			if err := rrows.Scan(&id); err != nil {
				rrows.Close()
				return UpdateResult{}, err
			}
			removedIDs = append(removedIDs, id)
		}
		if err := rrows.Err(); err != nil {
			rrows.Close()
			return UpdateResult{}, err
		}
		rrows.Close()
	}

	if len(changed) == 0 && len(removedIDs) == 0 {
		if fullDiff {
			if _, err := db.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, now.UTC().Format(time.RFC3339)); err != nil {
				return UpdateResult{}, err
			}
		}
		if err := saveCSVValidators(db, streamRes); err != nil {
			return UpdateResult{}, err
		}
		records, _ := recordCount(dataPath)
		res := UpdateResult{Mode: mode, Records: records, Seconds: roundSeconds(time.Since(started))}
		fmt.Fprintf(out, "[%s] %s: added 0, updated 0, removed 0 in %.1fs\n", ecosystemID, mode, res.Seconds)
		return res, nil
	}

	downloaded := make([]downloadedRecord, 0, len(changed))
	for _, item := range changed {
		if !safeRecordID(item.id) {
			return UpdateResult{}, fmt.Errorf("unsafe OSV record id: %q", item.id)
		}
		raw, record, fetchErr := fetchRecord(ecosystemID, item.id, opts.BaseURL, client)
		if fetchErr != nil {
			return UpdateResult{}, fetchErr
		}
		downloaded = append(downloaded, downloadedRecord{
			csvID: item.id, modified: item.modified, existed: item.existed, raw: raw, record: record,
		})
	}
	sort.SliceStable(downloaded, func(i, j int) bool { return downloaded[i].csvID < downloaded[j].csvID })

	added, updated, removed, records, err := applyChanges(db, ecosystemID, downloaded, removedIDs, fullDiff, now)
	if err != nil {
		return UpdateResult{}, err
	}
	if err := saveCSVValidators(db, streamRes); err != nil {
		return UpdateResult{}, err
	}
	res := UpdateResult{Mode: mode, Added: added, Updated: updated, Removed: removed, Records: records, Seconds: roundSeconds(time.Since(started))}
	fmt.Fprintf(out, "[%s] %s: added %d, updated %d, removed %d in %.1fs\n", ecosystemID, mode, res.Added, res.Updated, res.Removed, res.Seconds)
	return res, nil
}

// ---------- shared data application ----------

func recordCount(dataPath string) (int, error) {
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(dataPath))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var records int
	err = db.QueryRow("SELECT COUNT(*) FROM records").Scan(&records)
	return records, err
}

func applyChanges(db *sql.DB, ecosystemID string, downloaded []downloadedRecord, removedIDs []string, fullDiff bool, now time.Time) (added, updated, removed, records int, err error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer tx.Rollback()

	for _, item := range downloaded {
		kind, err := upsertRecord(tx, ecosystemID, item)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		switch kind {
		case "added":
			added++
		case "updated":
			updated++
		}
	}
	for _, id := range removedIDs {
		if _, err := tx.Exec("DELETE FROM records WHERE id = ?", id); err != nil {
			return 0, 0, 0, 0, err
		}
		if _, err := tx.Exec("DELETE FROM vulns WHERE osv_id = ?", id); err != nil {
			return 0, 0, 0, 0, err
		}
		removed++
	}
	records, err = updateMetaCounts(tx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if fullDiff {
		if _, err := tx.Exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", FullDiffKey, now.UTC().Format(time.RFC3339)); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, err
	}
	return added, updated, removed, records, nil
}

// upsertRecord stores the record (even when withdrawn) in records, replaces
// its vuln rows for non-withdrawn records, and reports whether the record is
// new. Raw JSON is not kept.
func upsertRecord(tx *sql.Tx, ecosystemID string, item downloadedRecord) (kind string, err error) {
	osvID, _ := item.record["id"].(string)
	if osvID == "" {
		osvID = item.csvID
	}
	rows, err := recordRows(ecosystemID, item.record, osvID)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO records (id, modified) VALUES (?, ?)", item.csvID, item.modified); err != nil {
		return "", err
	}
	if _, err := tx.Exec("DELETE FROM vulns WHERE osv_id IN (?, ?)", osvID, item.csvID); err != nil {
		return "", err
	}
	for _, row := range rows {
		if _, err := tx.Exec("INSERT OR REPLACE INTO vulns (pkg, osv_id, entry) VALUES (?, ?, ?)", row[0], row[1], row[2]); err != nil {
			return "", err
		}
	}
	if item.existed {
		return "updated", nil
	}
	return "added", nil
}

func updateMetaCounts(tx *sql.Tx) (records int, err error) {
	if err := tx.QueryRow("SELECT COUNT(*) FROM records").Scan(&records); err != nil {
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
	if err := execMeta(tx, meta); err != nil {
		return 0, err
	}
	return records, nil
}
