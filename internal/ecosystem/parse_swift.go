package ecosystem

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type swiftPin struct {
	Identity      string `json:"identity"`
	Package       string `json:"package"`
	Location      string `json:"location"`
	RepositoryURL string `json:"repositoryURL"`
	State         struct {
		Version  string `json:"version"`
		Revision string `json:"revision"`
	} `json:"state"`
}

type swiftResolved struct {
	Pins   []swiftPin `json:"pins"`
	Object struct {
		Pins []swiftPin `json:"pins"`
	} `json:"object"`
}

func normalizeSwiftName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"https://", "http://", "ssh://", "git://"} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimPrefix(s, prefix)
			break
		}
	}
	if strings.HasPrefix(s, "git@") {
		s = strings.TrimPrefix(s, "git@")
		s = strings.Replace(s, ":", "/", 1)
	}
	s = strings.TrimSuffix(strings.TrimRight(s, "/"), ".git")
	return s
}

// parseSwift reads pins from Package.resolved (SwiftPM v1 object.pins and v2/v3
// top-level pins). Pins without a version (revision-only) are skipped. Package
// names use the repository location normalized like github.com/owner/repo,
// matching OSV SwiftURL names; identity is used only when location is missing.
func parseSwift(root string) ([]Item, error) {
	path := filepath.Join(root, "Package.resolved")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 Package.resolved")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Package.resolved 读取失败：%v", err)
	}
	var doc swiftResolved
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("Package.resolved 解析失败：%v", err)
	}
	pins := doc.Pins
	if len(pins) == 0 {
		pins = doc.Object.Pins
	}
	components := newCollector()
	for _, pin := range pins {
		version := strings.TrimSpace(pin.State.Version)
		if version == "" {
			continue
		}
		name := pin.Location
		if name == "" {
			name = pin.RepositoryURL
		}
		if name == "" {
			name = pin.Identity
		}
		if name == "" {
			name = pin.Package
		}
		name = normalizeSwiftName(name)
		if name != "" {
			components.add(name, version)
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("Package.resolved 中没有解析到带版本号的依赖")
	}
	return components.list(), nil
}
