package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var hackageConstraintRe = regexp.MustCompile(`any\.([A-Za-z0-9][A-Za-z0-9-]*)\s*==\s*([^\s,]+)`)

// parseHackage reads `any.<pkg> ==<version>` constraints from
// cabal.project.freeze.
func parseHackage(root string) ([]Item, error) {
	path := filepath.Join(root, "cabal.project.freeze")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 cabal.project.freeze")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cabal.project.freeze 读取失败：%v", err)
	}
	components := newCollector()
	for _, match := range hackageConstraintRe.FindAllStringSubmatch(string(raw), -1) {
		version := strings.TrimSpace(match[2])
		version = strings.TrimSuffix(version, ",")
		components.add(match[1], version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("cabal.project.freeze 中没有解析到 exact 依赖")
	}
	return components.list(), nil
}
