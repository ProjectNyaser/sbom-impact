package ecosystem

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type composerLockFile struct {
	Packages    []composerPackage `json:"packages"`
	PackagesDev []composerPackage `json:"packages-dev"`
}

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// parseComposerLock reads production and dev packages from composer.lock.
func parseComposerLock(root string) ([]Item, error) {
	path := filepath.Join(root, "composer.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 composer.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("composer.lock 读取失败：%v", err)
	}
	var lock composerLockFile
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, fmt.Errorf("composer.lock 解析失败：%v", err)
	}
	components := newCollector()
	for _, pkg := range lock.Packages {
		components.add(pkg.Name, pkg.Version)
	}
	for _, pkg := range lock.PackagesDev {
		components.add(pkg.Name, pkg.Version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("composer.lock 中没有解析到依赖")
	}
	return components.list(), nil
}
