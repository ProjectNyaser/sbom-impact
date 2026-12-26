// Package report aggregates vulnerability hits into the impact report.
package report

import (
	"sort"
	"strings"

	"sbom-impact/internal/osv"
	"sbom-impact/internal/store"
)

var severityOrder = map[string]int{
	"malicious": -1,
	"critical":  0,
	"high":      1,
	"moderate":  2,
	"medium":    2,
	"low":       3,
	"unknown":   4,
}

type Affected struct {
	ProjectID    int64   `json:"project_id"`
	ProjectName  string  `json:"project_name"`
	Component    string  `json:"component"`
	Version      string  `json:"version"`
	FixedVersion *string `json:"fixed_version"`
}

type Item struct {
	OsvID        string     `json:"osv_id"`
	Summary      *string    `json:"summary"`
	Severity     *string    `json:"severity"`
	FixedVersion *string    `json:"fixed_version"`
	OsvURL       *string    `json:"osv_url"`
	Affected     []Affected `json:"affected"`
}

type Summary struct {
	Projects        int            `json:"projects"`
	Components      int            `json:"components"`
	Vulnerabilities int            `json:"vulnerabilities"`
	BySeverity      map[string]int `json:"by_severity"`
}

type Impact struct {
	Summary Summary `json:"summary"`
	Items   []Item  `json:"items"`
}

type Filters struct {
	ProjectID *int64
	Severity  *string
	// Query is matched case-insensitively as a substring against each hit's
	// OSV ID, component, version, ecosystem, summary and project name.
	Query string
}

func severityOf(v *string) string {
	if v == nil || *v == "" {
		return "unknown"
	}
	return strings.ToLower(*v)
}

// hitSeverity keeps MAL-* records out of the ordinary severity scale: they are
// malicious packages, which have no CVSS rating, and hits that stored them as
// "unknown" are normalized the same way here.
func hitSeverity(hit store.Hit) *string {
	if osv.IsMaliciousID(hit.OsvID) {
		sev := osv.MaliciousSeverity
		return &sev
	}
	return hit.Severity
}

// collect reads each project's current valid hits: the hits of its latest
// successful scan. A project whose latest attempt failed keeps those hits, so
// it still contributes to the report.
func collect(st *store.Store, filters Filters) ([]Item, error) {
	hits, err := st.HitsForProjects(filters.ProjectID)
	if err != nil {
		return nil, err
	}
	projectNames, err := st.ProjectNames()
	if err != nil {
		return nil, err
	}

	severityFilter := ""
	if filters.Severity != nil {
		severityFilter = strings.ToLower(*filters.Severity)
	}
	query := strings.ToLower(strings.TrimSpace(filters.Query))
	type dedupeKey struct {
		projectID int64
		component string
		version   string
		osvID     string
	}
	seen := map[dedupeKey]bool{}
	var items []Item
	indexByOsv := map[string]int{}
	for _, hit := range hits {
		sev := hitSeverity(hit)
		if severityFilter != "" && severityOf(sev) != severityFilter {
			continue
		}
		if !hitMatchesQuery(hit, projectNames[hit.ProjectID], query) {
			continue
		}
		pid := hit.ProjectID
		key := dedupeKey{pid, hit.ComponentName, hit.ComponentVersion, hit.OsvID}
		if seen[key] {
			continue
		}
		seen[key] = true
		idx, exists := indexByOsv[hit.OsvID]
		if !exists {
			items = append(items, Item{
				OsvID:        hit.OsvID,
				Summary:      hit.Summary,
				Severity:     sev,
				FixedVersion: hit.FixedVersion,
				OsvURL:       hit.OsvURL,
				Affected:     []Affected{},
			})
			idx = len(items) - 1
			indexByOsv[hit.OsvID] = idx
		}
		if items[idx].FixedVersion == nil && hit.FixedVersion != nil {
			items[idx].FixedVersion = hit.FixedVersion
		}
		items[idx].Affected = append(items[idx].Affected, Affected{
			ProjectID:    pid,
			ProjectName:  projectNames[pid],
			Component:    hit.ComponentName,
			Version:      hit.ComponentVersion,
			FixedVersion: hit.FixedVersion,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		si, sj := severityOrder[severityOf(items[i].Severity)], severityOrder[severityOf(items[j].Severity)]
		if si != sj {
			return si < sj
		}
		return items[i].OsvID < items[j].OsvID
	})
	return items, nil
}

func hitMatchesQuery(hit store.Hit, projectName, query string) bool {
	if query == "" {
		return true
	}
	fields := []string{hit.OsvID, hit.ComponentName, hit.ComponentVersion, hit.Ecosystem, projectName}
	if hit.Summary != nil {
		fields = append(fields, *hit.Summary)
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

func ImpactReport(st *store.Store, filters Filters) (Impact, error) {
	items, err := collect(st, filters)
	if err != nil {
		return Impact{}, err
	}
	bySeverity := map[string]int{}
	projects := map[int64]bool{}
	type compKey struct {
		projectID int64
		component string
		version   string
	}
	components := map[compKey]bool{}
	for _, item := range items {
		sev := severityOf(item.Severity)
		bySeverity[sev]++
		for _, aff := range item.Affected {
			projects[aff.ProjectID] = true
			components[compKey{aff.ProjectID, aff.Component, aff.Version}] = true
		}
	}
	if items == nil {
		items = []Item{}
	}
	return Impact{
		Summary: Summary{
			Projects:        len(projects),
			Components:      len(components),
			Vulnerabilities: len(items),
			BySeverity:      bySeverity,
		},
		Items: items,
	}, nil
}

func VulnDetail(st *store.Store, osvID string) (*Item, error) {
	items, err := collect(st, Filters{Query: osvID})
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].OsvID == osvID {
			return &items[i], nil
		}
	}
	return nil, nil
}
