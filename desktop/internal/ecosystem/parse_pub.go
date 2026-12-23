package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

type pubspecLock struct {
	Packages map[string]struct {
		Source  string `yaml:"source"`
		Version string `yaml:"version"`
	} `yaml:"packages"`
}

// parsePub reads hosted packages from pubspec.lock (Dart). Path/git/sdk
// entries are skipped because they are not pub.dev packages.
func parsePub(root string) ([]Item, error) {
	path := filepath.Join(root, "pubspec.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 pubspec.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pubspec.lock 读取失败：%v", err)
	}
	var lock pubspecLock
	if err := yaml.Unmarshal(raw, &lock); err != nil {
		return nil, fmt.Errorf("pubspec.lock 解析失败：%v", err)
	}
	names := make([]string, 0, len(lock.Packages))
	for name := range lock.Packages {
		names = append(names, name)
	}
	sort.Strings(names)
	components := newCollector()
	for _, name := range names {
		pkg := lock.Packages[name]
		if pkg.Source != "" && pkg.Source != "hosted" {
			continue
		}
		components.add(name, pkg.Version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("pubspec.lock 中没有解析到 hosted 依赖")
	}
	return components.list(), nil
}
