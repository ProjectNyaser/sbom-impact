package ecosystem

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type nugetLockFile struct {
	Dependencies map[string]map[string]struct {
		Type     string `json:"type"`
		Resolved string `json:"resolved"`
	} `json:"dependencies"`
}

type nugetPackagesConfig struct {
	Packages []struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	} `xml:"package"`
}

// parseNuGet reads resolved versions from packages.lock.json and/or
// packages.config. Both files are parsed when present.
func parseNuGet(root string) ([]Item, error) {
	components := newCollector()
	foundFile := false

	lockPath := filepath.Join(root, "packages.lock.json")
	if fileExists(lockPath) {
		foundFile = true
		raw, err := os.ReadFile(lockPath)
		if err != nil {
			return nil, fmt.Errorf("packages.lock.json 读取失败：%v", err)
		}
		var lock nugetLockFile
		if err := json.Unmarshal(raw, &lock); err != nil {
			return nil, fmt.Errorf("packages.lock.json 解析失败：%v", err)
		}
		frameworks := make([]string, 0, len(lock.Dependencies))
		for fw := range lock.Dependencies {
			frameworks = append(frameworks, fw)
		}
		sort.Strings(frameworks)
		for _, fw := range frameworks {
			packages := lock.Dependencies[fw]
			names := make([]string, 0, len(packages))
			for name := range packages {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				components.add(name, packages[name].Resolved)
			}
		}
	}

	configPath := filepath.Join(root, "packages.config")
	if fileExists(configPath) {
		foundFile = true
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return nil, fmt.Errorf("packages.config 读取失败：%v", err)
		}
		var config nugetPackagesConfig
		if err := xml.Unmarshal(raw, &config); err != nil {
			return nil, fmt.Errorf("packages.config 解析失败：%v", err)
		}
		for _, pkg := range config.Packages {
			components.add(pkg.ID, pkg.Version)
		}
	}

	if !foundFile {
		return nil, fmt.Errorf("未找到 packages.lock.json 或 packages.config")
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("packages.lock.json 或 packages.config 中没有解析到依赖")
	}
	return components.list(), nil
}
