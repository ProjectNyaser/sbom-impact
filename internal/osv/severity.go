package osv

import (
	"strings"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

var ratingMap = map[string]string{
	// CVSS 0.0 ("none") is not one of the five report levels; fold it into unknown.
	"none":     "unknown",
	"low":      "low",
	"medium":   "moderate",
	"moderate": "moderate",
	"high":     "high",
	"critical": "critical",
}

func normalizeLabel(label string) string {
	lower := strings.ToLower(strings.TrimSpace(label))
	if mapped, ok := ratingMap[lower]; ok {
		return mapped
	}
	return lower
}

// SeverityFromRecord returns critical/high/moderate/low/unknown for an OSV
// record.
func SeverityFromRecord(record map[string]any) string {
	if dbSpecific, ok := record["database_specific"].(map[string]any); ok {
		if label, ok := dbSpecific["severity"].(string); ok && strings.TrimSpace(label) != "" {
			return normalizeLabel(label)
		}
	}
	if derived := severityFromVectors(record["severity"]); derived != "" {
		return derived
	}
	if affectedList, ok := record["affected"].([]any); ok {
		for _, rawAffected := range affectedList {
			if affected, ok := rawAffected.(map[string]any); ok {
				if derived := severityFromVectors(affected["severity"]); derived != "" {
					return derived
				}
			}
		}
	}
	return "unknown"
}

func severityFromVectors(raw any) string {
	list, ok := raw.([]any)
	if !ok {
		return ""
	}
	vectors := map[string]string{}
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := entry["type"].(string)
		score, _ := entry["score"].(string)
		if typ == "" || score == "" {
			continue
		}
		if _, exists := vectors[typ]; !exists {
			vectors[typ] = score
		}
	}
	for _, typ := range []string{"CVSS_V3", "CVSS_V4", "CVSS_V2"} {
		vector := vectors[typ]
		if vector == "" {
			continue
		}
		if rating := ratingFromVector(typ, vector); rating != "" {
			return normalizeLabel(rating)
		}
	}
	return ""
}

func ratingFromVector(typ, vector string) string {
	switch typ {
	case "CVSS_V3":
		normalized := vector
		if strings.HasPrefix(normalized, "CVSS:3.0/") {
			normalized = "CVSS:3.1/" + strings.TrimPrefix(normalized, "CVSS:3.0/")
		}
		parsed, err := gocvss31.ParseVector(normalized)
		if err != nil {
			return ""
		}
		rating, err := gocvss31.Rating(parsed.BaseScore())
		if err != nil {
			return ""
		}
		return rating
	case "CVSS_V4":
		parsed, err := gocvss40.ParseVector(vector)
		if err != nil {
			return ""
		}
		rating, err := gocvss40.Rating(parsed.Score())
		if err != nil {
			return ""
		}
		return rating
	case "CVSS_V2":
		parsed, err := gocvss20.ParseVector(vector)
		if err != nil {
			return ""
		}
		score := parsed.BaseScore()
		switch {
		case score >= 7.0:
			return "HIGH"
		case score >= 4.0:
			return "MEDIUM"
		default:
			return "LOW"
		}
	}
	return ""
}
