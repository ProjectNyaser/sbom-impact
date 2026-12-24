// Package osv matches SBOM components against the local per-ecosystem OSV
// SQLite databases.
package osv

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/paths"
	"sbom-impact/internal/sbom"
)

const IndexFormatVersion = "3"

func DataRoot() string { return paths.DataRoot() }

func DataPath(ecosystemID string) string {
	name := ecosystemID + ".sqlite"
	if eco := ecosystem.Get(ecosystemID); eco != nil {
		name = eco.IndexFile()
	}
	return filepath.Join(DataRoot(), name)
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

// MaliciousSeverity is the report category used for OSV malicious-package
// records (MAL-* ids from OpenSSF Malicious Packages), which carry no CVSS
// severity and no fixed version.
const MaliciousSeverity = "malicious"

// IsMaliciousID reports whether an OSV id belongs to the malicious-package
// feed (MAL-*) rather than a CVE/GHSA-style vulnerability.
func IsMaliciousID(id string) bool {
	return strings.HasPrefix(id, "MAL-")
}

// NormalizeName normalizes a package name for lookup using the ecosystem
// component (npm lowercase, PyPI PEP 503, and so on).
func NormalizeName(ecosystemID, name string) string {
	if eco := ecosystem.Get(ecosystemID); eco != nil {
		return eco.Normalize(name)
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// DataAvailable reports whether a readable single-file OSV database for the
// ecosystem exists.
func DataAvailable(ecosystemID string) bool {
	if ecosystem.Get(ecosystemID) == nil {
		return false
	}
	conn := openData(ecosystemID)
	if conn == nil {
		return false
	}
	conn.Close()
	return true
}

// ---------- index reading ----------

func openData(ecosystem string) *sql.DB {
	path := DataPath(ecosystem)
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
		name, version, ecosystemID := comp.Name, comp.Version, comp.Ecosystem
		if name == "" || version == "" || ecosystem.Get(ecosystemID) == nil {
			continue
		}
		conn, opened := connections[ecosystemID]
		if !opened {
			conn = openData(ecosystemID)
			connections[ecosystemID] = conn
		}
		pkg := NormalizeName(ecosystemID, name)
		var entries []Entry
		var err error
		if conn == nil {
			continue
		}
		entries, err = lookupIndex(conn, pkg)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			affected, fixed := Match(version, ecosystemID, entry.Ranges, entry.Versions)
			if !affected {
				continue
			}
			key := [4]string{name, version, ecosystemID, entry.OsvID}
			if seen[key] {
				continue
			}
			seen[key] = true
			url := entry.URL
			severity := entry.Severity
			if IsMaliciousID(entry.OsvID) {
				severity = MaliciousSeverity
			}
			hits = append(hits, Hit{
				ComponentName:    name,
				ComponentVersion: version,
				Ecosystem:        ecosystemID,
				OsvID:            entry.OsvID,
				Summary:          entry.Summary,
				Severity:         severity,
				FixedVersion:     fixed,
				OsvURL:           url,
			})
		}
	}
	return hits, nil
}

// Compare compares two versions in the ecosystem; ok is false when either
// version cannot be parsed by that ecosystem's comparator.
func Compare(ecosystemID, a, b string) (int, bool) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return 0, false
	}
	return eco.Compare(a, b)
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
