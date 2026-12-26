package nativeui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"

	"sbom-impact/internal/osv"
)

func severityKey(v string) string {
	key := strings.ToLower(strings.TrimSpace(v))
	if key == "" {
		return "unknown"
	}
	if key == "medium" {
		return "moderate"
	}
	return key
}

func severityLabel(v string) string {
	switch severityKey(v) {
	case "malicious":
		return "恶意"
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "moderate":
		return "中危"
	case "low":
		return "低危"
	default:
		return "未知"
	}
}

func severityColor(v string) s.Color {
	switch severityKey(v) {
	case "malicious", "critical", "high":
		return s.Palette.Danger
	case "moderate":
		return s.Palette.Warning
	case "low":
		return s.Palette.Success
	default:
		return s.Palette.TextMuted
	}
}

// statusLabel names a project's latest attempt status; the empty string means
// the project has never been scanned.
func statusLabel(v string) string {
	switch v {
	case "":
		return "未扫描"
	case "success":
		return "成功"
	case "failed":
		return "失败"
	default:
		return v
	}
}

func statusColor(v string) s.Color {
	switch v {
	case "success":
		return s.Palette.Success
	case "failed":
		return s.Palette.Danger
	default:
		return s.Palette.TextMuted
	}
}

func formatTime(iso string) string {
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return iso
	}
	return t.Local().Format("2006-01-02 15:04")
}

func lastScanText(iso string) string {
	if iso == "" {
		return "尚未扫描"
	}
	return formatTime(iso)
}

func lastSuccessText(iso string) string {
	if iso == "" {
		return "暂无成功结果"
	}
	return formatTime(iso)
}

func fixedText(v *string) string {
	if v == nil || *v == "" {
		return "暂无修复版本"
	}
	return "修复版本 " + *v
}

func fixedVersionValue(v *string) string {
	if v == nil || *v == "" {
		return "暂无修复版本"
	}
	return *v
}

func fixedTextFor(id string, v *string) string {
	if osv.IsMaliciousID(id) && (v == nil || *v == "") {
		return "无修复版本（建议移除）"
	}
	return fixedText(v)
}

func fixedVersionValueFor(id string, v *string) string {
	if osv.IsMaliciousID(id) && (v == nil || *v == "") {
		return "无修复版本（建议移除）"
	}
	return fixedVersionValue(v)
}

func summaryText(v *string) string {
	if v == nil || *v == "" {
		return "（无摘要）"
	}
	return *v
}

func deref(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

type severityCount struct {
	Key   string
	Count int
}

func severityBreakdown(by map[string]int) []severityCount {
	counts := map[string]int{}
	for key, value := range by {
		counts[severityKey(key)] += value
	}
	order := []string{"malicious", "critical", "high", "moderate", "low", "unknown"}
	seen := map[string]bool{}
	out := make([]severityCount, 0, len(counts))
	for _, key := range order {
		if count, ok := counts[key]; ok {
			out = append(out, severityCount{Key: key, Count: count})
			seen[key] = true
		}
	}
	extras := make([]string, 0)
	for key := range counts {
		if !seen[key] {
			extras = append(extras, key)
		}
	}
	sort.Strings(extras)
	for _, key := range extras {
		out = append(out, severityCount{Key: key, Count: counts[key]})
	}
	return out
}

func severityOptions() []string {
	return []string{"", "malicious", "critical", "high", "moderate", "low", "unknown"}
}

func severityOptionName(v string) string {
	if v == "" {
		return "全部级别"
	}
	return fmt.Sprintf("%s (%s)", severityLabel(v), v)
}

func projectIDString(id int64) string {
	return strconv.FormatInt(id, 10)
}

// shortenMiddle keeps the head and tail of a long path with an ellipsis in the
// middle, so the drive and the last directories stay visible.
func shortenMiddle(text string, maxRunes int) string {
	runes := []rune(text)
	if maxRunes < 8 || len(runes) <= maxRunes {
		return text
	}
	head := maxRunes/2 - 1
	tail := maxRunes - head - 1
	return string(runes[:head]) + "…" + string(runes[len(runes)-tail:])
}
