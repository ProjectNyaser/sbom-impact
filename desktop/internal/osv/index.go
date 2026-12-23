package osv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"sbom-impact/desktop/internal/ecosystem"
)

// IndexFile returns the SQLite file name of an ecosystem's OSV database.
func IndexFile(ecosystemID string) string {
	if eco := ecosystem.Get(ecosystemID); eco != nil {
		return eco.IndexFile()
	}
	return ""
}

const dataSchema = `
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE records (
    id TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    raw BLOB NOT NULL
);

CREATE TABLE vulns (
    pkg TEXT NOT NULL,
    osv_id TEXT NOT NULL,
    entry TEXT NOT NULL,
    PRIMARY KEY (pkg, osv_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_vulns_osv_id ON vulns(osv_id);
`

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

// recordRows turns one OSV record into (package, osv_id, entry_json) rows.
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
// timestamp; such records must never be stored or matched.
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
