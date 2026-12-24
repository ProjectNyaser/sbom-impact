package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

type cargoLockFile struct {
	Package []struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
	} `toml:"package"`
}

// parseCargoLock reads [[package]] name/version entries from Cargo.lock.
func parseCargoLock(root string) ([]Item, error) {
	path := filepath.Join(root, "Cargo.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 Cargo.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Cargo.lock 读取失败：%v", err)
	}
	var lock cargoLockFile
	if _, err := toml.Decode(string(raw), &lock); err != nil {
		return nil, fmt.Errorf("Cargo.lock 解析失败：%v", err)
	}
	components := newCollector()
	for _, pkg := range lock.Package {
		components.add(pkg.Name, pkg.Version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("Cargo.lock 中没有解析到依赖")
	}
	return components.list(), nil
}
