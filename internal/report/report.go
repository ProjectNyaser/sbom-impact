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
	OsvID     *string
	Component *string
}

func severityOf(v *string) string {
	if v == nil || *v == "" {
		return "unknown"
	}
	return strings.ToLower(*v)
}

// hitSeverity keeps MAL-* records out of the ordinary severity scale: they are
// malicious packages, which have no CVSS rating, and old snapshots that stored
// them as "unknown" are normalized the same way here.
func hitSeverity(hit store.Hit) *string {
	if osv.IsMaliciousID(hit.OsvID) {
		sev := osv.MaliciousSeverity
		return &sev
	}
	return hit.Severity
}

func collect(st *store.Store, filters Filters) ([]Item, error) {
	snapshotIDs, err := st.LatestSnapshotIDs(filters.ProjectID)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(snapshotIDs))
	for _, sid := range snapshotIDs {
		ids = append(ids, sid)
	}
	hits, err := st.HitsForSnapshots(ids)
	if err != nil {
		return nil, err
	}
	snapProject, err := st.SnapshotProjectMap(ids)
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
		if filters.OsvID != nil && *filters.OsvID != "" && hit.OsvID != *filters.OsvID {
			continue
		}
		if filters.Component != nil && *filters.Component != "" && hit.ComponentName != *filters.Component {
			continue
		}
		pid, ok := snapProject[hit.SnapshotID]
		if !ok {
			continue
		}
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
	items, err := collect(st, Filters{OsvID: &osvID})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	return &items[0], nil
}
