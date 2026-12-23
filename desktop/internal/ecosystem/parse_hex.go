package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// mix.lock entry: "phoenix": {:hex, :phoenix, "1.7.10", "sha256", ...}
// Git/path dependencies are not hex tuples and are skipped.
var mixHexRe = regexp.MustCompile(`"([^"]+)"\s*:\s*\{\s*:hex\s*,\s*:[^,\s]+\s*,\s*"([^"]+)"`)

// parseHex reads hex packages from mix.lock (Elixir).
func parseHex(root string) ([]Item, error) {
	path := filepath.Join(root, "mix.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 mix.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("mix.lock 读取失败：%v", err)
	}
	components := newCollector()
	for _, match := range mixHexRe.FindAllStringSubmatch(string(raw), -1) {
		components.add(strings.TrimSpace(match[1]), strings.TrimSpace(match[2]))
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("mix.lock 中没有解析到 hex 依赖")
	}
	return components.list(), nil
}
