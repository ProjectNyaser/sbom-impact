package ecosystem

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type renvPackage struct {
	Package    string `json:"Package"`
	Version    string `json:"Version"`
	Source     string `json:"Source"`
	Repository string `json:"Repository"`
}

// parseCRAN reads Packages from renv.lock. Source "Repository" (including
// CRAN/RSPM mirrors) is included; Local/GitHub/Bioconductor entries are skipped.
func parseCRAN(root string) ([]Item, error) {
	path := filepath.Join(root, "renv.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 renv.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("renv.lock 读取失败：%v", err)
	}
	var doc struct {
		Packages map[string]renvPackage `json:"Packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("renv.lock 解析失败：%v", err)
	}
	names := make([]string, 0, len(doc.Packages))
	for name := range doc.Packages {
		names = append(names, name)
	}
	sort.Strings(names)
	components := newCollector()
	for _, key := range names {
		pkg := doc.Packages[key]
		if pkg.Source != "" && pkg.Source != "Repository" {
			continue
		}
		name := pkg.Package
		if name == "" {
			name = key
		}
		components.add(name, pkg.Version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("renv.lock 中没有解析到 CRAN 依赖")
	}
	return components.list(), nil
}
