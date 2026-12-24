package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	juliaHeaderRe  = regexp.MustCompile(`^\[\[(?:deps\.)?([^\]]+)\]\]\s*$`)
	juliaVersionRe = regexp.MustCompile(`^version\s*=\s*"([^"]+)"\s*$`)
)

// parseJulia reads versioned package entries from Manifest.toml. Both the
// Julia 1.x `[[Package]]` and 1.7+/2.0 `[[deps.Package]]` entry styles are
// supported; standard-library entries without version are skipped.
func parseJulia(root string) ([]Item, error) {
	path := filepath.Join(root, "Manifest.toml")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 Manifest.toml")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Manifest.toml 读取失败：%v", err)
	}
	components := newCollector()
	current := ""
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if match := juliaHeaderRe.FindStringSubmatch(line); match != nil {
			name := strings.Trim(strings.TrimSpace(match[1]), `"`)
			if name == "deps" || name == "extensions" || strings.HasPrefix(name, "deps.") && strings.Contains(name, "\"") {
				current = ""
			} else {
				current = name
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			current = ""
			continue
		}
		if current == "" {
			continue
		}
		if match := juliaVersionRe.FindStringSubmatch(line); match != nil {
			components.add(current, match[1])
			current = ""
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("Manifest.toml 中没有解析到带版本号的依赖")
	}
	return components.list(), nil
}
