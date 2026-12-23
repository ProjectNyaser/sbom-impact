package ecosystem

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// parseGoMod reads require entries from go.mod, including indirect ones.
// replace directives are not applied; the required module version is used.
func parseGoMod(root string) ([]Item, error) {
	path := filepath.Join(root, "go.mod")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 go.mod")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("go.mod 解析失败：%v", err)
	}
	defer file.Close()

	components := newCollector()
	inRequire := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				components.add(fields[0], fields[1])
			}
			continue
		}
		if strings.HasPrefix(line, "require (") || strings.HasPrefix(line, "require(") {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				components.add(fields[0], fields[1])
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("go.mod 解析失败：%v", err)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("go.mod 中没有解析到 require 依赖")
	}
	return components.list(), nil
}
