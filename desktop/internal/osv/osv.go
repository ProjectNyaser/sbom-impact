// Package osv matches SBOM components against a local OSV snapshot. Matching
// reads the compact SQLite index when present and falls back to the raw JSON
// snapshot directory otherwise.
package osv

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
	_ "modernc.org/sqlite"

	"sbom-impact/desktop/internal/paths"
	"sbom-impact/desktop/internal/sbom"
)

const IndexFormatVersion = "1"

var (
	osvEcosystem = map[string]string{"npm": "npm", "pypi": "PyPI"}
	dirNames     = map[string]string{"npm": "npm", "pypi": "PyPI"}
	indexFiles   = map[string]string{"npm": "npm.sqlite", "pypi": "pypi.sqlite"}
)

func SnapshotRoot() string { return paths.SnapshotRoot() }
func IndexRoot() string    { return paths.IndexRoot() }

func IndexPath(ecosystem string) string {
	return filepath.Join(IndexRoot(), indexFiles[ecosystem])
}

type Range struct {
	Type   string
	Events []string
}

type Entry struct {
	OsvID    string
	Summary  string
	Severity string
	URL      *string
	Ranges   []Range
	Versions []string
}

type Hit struct {
	ComponentName    string
	ComponentVersion string
	Ecosystem        string
	OsvID            string
	Summary          string
	Severity         string
	FixedVersion     *string
	OsvURL           *string
}

// NormalizeName normalizes a package name for lookup: PyPI names are
// case-insensitive with `-_.` runs treated as one `-` (PEP 503); npm names
// are lowercase.
func NormalizeName(ecosystem, name string) string {
	cleaned := strings.TrimSpace(name)
	if ecosystem == "pypi" {
		return strings.ToLower(pypiSepRe.ReplaceAllString(cleaned, "-"))
	}
	return strings.ToLower(cleaned)
}

var pypiSepRe = regexp.MustCompile(`[-_.]+`)

// SnapshotAvailable reports whether a readable index or raw snapshot directory
// for the ecosystem exists.
func SnapshotAvailable(ecosystem string) bool {
	if _, ok := indexFiles[ecosystem]; !ok {
		return false
	}
	conn := openIndex(ecosystem)
	if conn != nil {
		conn.Close()
		return true
	}
	dir := ecosystemDir(ecosystem)
	if dir == "" {
		return false
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.json"))
	return err == nil && len(matches) > 0
}

func ecosystemDir(ecosystem string) string {
	root := SnapshotRoot()
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return ""
	}
	wanted := dirNames[ecosystem]
	if wanted == "" {
		wanted = ecosystem
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.EqualFold(entry.Name(), wanted) {
			return filepath.Join(root, entry.Name())
		}
	}
	return ""
}

// ---------- index reading ----------

func openIndex(ecosystem string) *sql.DB {
	path := IndexPath(ecosystem)
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	dsn := "file:" + strings.NewReplacer("?", "%3F", "#", "%23").Replace(filepath.ToSlash(path)) + "?mode=ro"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Printf("osv: index %s is unreadable: %v", path, err)
		return nil
	}
	conn.SetMaxOpenConns(1)
	var value string
	if err := conn.QueryRow("SELECT value FROM meta WHERE key = 'format_version'").Scan(&value); err != nil {
		log.Printf("osv: index %s is unreadable: %v", path, err)
		conn.Close()
		return nil
	}
	if value != IndexFormatVersion {
		log.Printf("osv: index %s has an unsupported format, rebuild it", path)
		conn.Close()
		return nil
	}
	return conn
}

type entryJSON struct {
	S   string            `json:"s"`
	Sev string            `json:"sev"`
	U   *string           `json:"u"`
	R   []json.RawMessage `json:"r"`
	V   []json.RawMessage `json:"v"`
}

func decodeEntry(osvID, payload string) Entry {
	var data entryJSON
	if err := json.Unmarshal([]byte(payload), &data); err != nil {
		return Entry{OsvID: osvID, Severity: "unknown"}
	}
	entry := Entry{
		OsvID:    osvID,
		Summary:  data.S,
		Severity: data.Sev,
		URL:      data.U,
	}
	if entry.Severity == "" {
		entry.Severity = "unknown"
	}
	for _, rawRange := range data.R {
		var pair [2]json.RawMessage
		if err := json.Unmarshal(rawRange, &pair); err != nil {
			continue
		}
		var typ string
		if err := json.Unmarshal(pair[0], &typ); err != nil {
			continue
		}
		var events []string
		if err := json.Unmarshal(pair[1], &events); err != nil {
			events = nil
		}
		entry.Ranges = append(entry.Ranges, Range{Type: typ, Events: events})
	}
	for _, rawVersion := range data.V {
		var v string
		if err := json.Unmarshal(rawVersion, &v); err != nil {
			var anyValue any
			if json.Unmarshal(rawVersion, &anyValue) == nil {
				v = fmt.Sprint(anyValue)
			}
		}
		if v != "" {
			entry.Versions = append(entry.Versions, v)
		}
	}
	return entry
}

func lookupIndex(conn *sql.DB, pkg string) ([]Entry, error) {
	rows, err := conn.Query("SELECT osv_id, entry FROM vulns WHERE pkg = ?", pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []Entry{}
	for rows.Next() {
		var osvID, payload string
		if err := rows.Scan(&osvID, &payload); err != nil {
			return nil, err
		}
		entries = append(entries, decodeEntry(osvID, payload))
	}
	return entries, rows.Err()
}

// ---------- fallback: raw snapshot directory ----------

var rawCache sync.Map // directory -> map[string][]Entry

func loadDirIndex(ecosystem, directory string) map[string][]Entry {
	if cached, ok := rawCache.Load(directory); ok {
		return cached.(map[string][]Entry)
	}
	index := map[string][]Entry{}
	osvEco := osvEcosystem[ecosystem]
	if osvEco == "" {
		osvEco = ecosystem
	}
	entries, err := os.ReadDir(directory)
	if err == nil {
		for _, dirEntry := range entries {
			if dirEntry.IsDir() || !strings.HasSuffix(strings.ToLower(dirEntry.Name()), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(directory, dirEntry.Name()))
			if err != nil {
				continue
			}
			var record map[string]any
			if err := json.Unmarshal(raw, &record); err != nil || record == nil {
				continue
			}
			osvID, _ := record["id"].(string)
			if osvID == "" {
				continue
			}
			summary, _ := record["summary"].(string)
			severity := SeverityFromRecord(record)
			url := firstReference(record)
			affectedList, _ := record["affected"].([]any)
			for _, rawAffected := range affectedList {
				affected, ok := rawAffected.(map[string]any)
				if !ok {
					continue
				}
				pkg, _ := affected["package"].(map[string]any)
				if pkg == nil {
					continue
				}
				eco, _ := pkg["ecosystem"].(string)
				if eco != osvEco {
					continue
				}
				pkgName, _ := pkg["name"].(string)
				name := NormalizeName(ecosystem, pkgName)
				if name == "" {
					continue
				}
				var ranges []Range
				rawRanges, _ := affected["ranges"].([]any)
				for _, rawRange := range rawRanges {
					rng, ok := rawRange.(map[string]any)
					if !ok {
						continue
					}
					var events []string
					rawEvents, _ := rng["events"].([]any)
					for _, rawEvent := range rawEvents {
						event, ok := rawEvent.(map[string]any)
						if !ok {
							continue
						}
						if v, ok := event["introduced"]; ok {
							events = append(events, "i:"+fmt.Sprint(v))
						} else if v, ok := event["fixed"]; ok {
							events = append(events, "f:"+fmt.Sprint(v))
						} else if v, ok := event["last_affected"]; ok {
							events = append(events, "l:"+fmt.Sprint(v))
						} else if v, ok := event["limit"]; ok {
							events = append(events, "m:"+fmt.Sprint(v))
						}
					}
					if len(events) > 0 {
						typ, _ := rng["type"].(string)
						if typ == "" {
							typ = "ECOSYSTEM"
						}
						ranges = append(ranges, Range{Type: typ, Events: events})
					}
				}
				var versions []string
				if rawVersions, ok := affected["versions"].([]any); ok {
					for _, v := range rawVersions {
						versions = append(versions, fmt.Sprint(v))
					}
				}
				index[name] = append(index[name], Entry{
					OsvID:    osvID,
					Summary:  summary,
					Severity: severity,
					URL:      url,
					Ranges:   ranges,
					Versions: versions,
				})
			}
		}
	}
	rawCache.Store(directory, index)
	return index
}

func firstReference(record map[string]any) *string {
	refs, _ := record["references"].([]any)
	for _, rawRef := range refs {
		ref, ok := rawRef.(map[string]any)
		if !ok {
			continue
		}
		if url, ok := ref["url"].(string); ok && url != "" {
			return &url
		}
	}
	return nil
}

func fallbackEntries(ecosystem, pkg string) []Entry {
	dir := ecosystemDir(ecosystem)
	if dir == "" {
		return nil
	}
	return loadDirIndex(ecosystem, dir)[pkg]
}

// ---------- matching ----------

// MatchComponents matches SBOM components against the local OSV snapshot.
func MatchComponents(components []sbom.Component) ([]Hit, error) {
	hits := []Hit{}
	seen := map[[4]string]bool{}
	connections := map[string]*sql.DB{}
	defer func() {
		for _, conn := range connections {
			if conn != nil {
				conn.Close()
			}
		}
	}()
	for _, comp := range components {
		name, version, ecosystem := comp.Name, comp.Version, comp.Ecosystem
		if name == "" || version == "" || (ecosystem != "npm" && ecosystem != "pypi") {
			continue
		}
		conn, opened := connections[ecosystem]
		if !opened {
			conn = openIndex(ecosystem)
			connections[ecosystem] = conn
		}
		pkg := NormalizeName(ecosystem, name)
		var entries []Entry
		var err error
		if conn != nil {
			entries, err = lookupIndex(conn, pkg)
			if err != nil {
				return nil, err
			}
		} else {
			entries = fallbackEntries(ecosystem, pkg)
		}
		for _, entry := range entries {
			affected, fixed := Match(version, ecosystem, entry.Ranges, entry.Versions)
			if !affected {
				continue
			}
			key := [4]string{name, version, ecosystem, entry.OsvID}
			if seen[key] {
				continue
			}
			seen[key] = true
			url := entry.URL
			hits = append(hits, Hit{
				ComponentName:    name,
				ComponentVersion: version,
				Ecosystem:        ecosystem,
				OsvID:            entry.OsvID,
				Summary:          entry.Summary,
				Severity:         entry.Severity,
				FixedVersion:     fixed,
				OsvURL:           url,
			})
		}
	}
	return hits, nil
}

// Compare compares two versions in the ecosystem; ok is false when either
// version cannot be parsed.
func Compare(ecosystem, a, b string) (int, bool) {
	if ecosystem == "npm" {
		return compareNpm(a, b)
	}
	va, errA := pep440.Parse(a)
	vb, errB := pep440.Parse(b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return va.Compare(vb), true
}

func compareNpm(a, b string) (int, bool) {
	va, errA := semver.NewVersion(a)
	vb, errB := semver.NewVersion(b)
	if errA == nil && errB == nil {
		return va.Compare(vb), true
	}
	// Fall back to PEP 440 ordering, like the Python backend falls back to
	// packaging.version.Version.
	pa, errA := pep440.Parse(a)
	pb, errB := pep440.Parse(b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return pa.Compare(pb), true
}

// Match returns whether version is affected and the smallest fixed version
// above it.
func Match(version, ecosystem string, ranges []Range, versions []string) (bool, *string) {
	affected := false
	if len(versions) > 0 {
		for _, v := range versions {
			if v == version {
				affected = true
				break
			}
		}
	}
	var fixedCandidates []string

	for _, rng := range ranges {
		if rng.Type == "GIT" {
			continue
		}
		introduced := ""
		hasIntroduced := false
		for _, rawEvent := range rng.Events {
			idx := strings.Index(rawEvent, ":")
			if idx < 0 {
				continue
			}
			kind, value := rawEvent[:idx], rawEvent[idx+1:]
			switch kind {
			case "i":
				introduced = value
				hasIntroduced = true
			case "f", "l", "m":
				if hasIntroduced {
					lowOK := false
					if introduced == "0" {
						lowOK = true
					} else if c, ok := Compare(ecosystem, version, introduced); ok && c >= 0 {
						lowOK = true
					}
					if lowOK {
						high, ok := Compare(ecosystem, version, value)
						switch kind {
						case "f":
							if ok && high < 0 {
								affected = true
								fixedCandidates = append(fixedCandidates, value)
							}
						case "l":
							if ok && high <= 0 {
								affected = true
							}
						case "m":
							if ok && high < 0 {
								affected = true
							}
						}
					}
				}
				introduced = ""
				hasIntroduced = false
			}
		}
		if hasIntroduced {
			if introduced == "0" {
				affected = true
			} else if c, ok := Compare(ecosystem, version, introduced); ok && c >= 0 {
				affected = true
			}
		}
	}

	var fixed *string
	if affected && len(fixedCandidates) > 0 {
		var greater []string
		for _, v := range fixedCandidates {
			c, ok := Compare(ecosystem, v, version)
			if !ok {
				c = 0
			}
			if c > 0 {
				greater = append(greater, v)
			}
		}
		if len(greater) > 0 {
			chosen := greater[0]
			for _, candidate := range greater[1:] {
				c, ok := Compare(ecosystem, candidate, chosen)
				if !ok {
					c = 0
				}
				if c < 0 {
					chosen = candidate
				}
			}
			fixed = &chosen
		}
	}
	return affected, fixed
}
