// Package sbom parses dependency manifests into a CycloneDX component list.
// The per-ecosystem parsing, naming and version rules live in internal/ecosystem.
package sbom

import (
	"fmt"
	"os"

	"sbom-impact/desktop/internal/ecosystem"
)

// Error is raised when a project's dependency files cannot be parsed.
type Error struct {
	Msg string
}

func (e *Error) Error() string { return e.Msg }

func sbomErr(format string, args ...any) error {
	return &Error{Msg: fmt.Sprintf(format, args...)}
}

type Component struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	PURL      string `json:"purl"`
}

// ParseComponents looks up the registered ecosystem and converts its parsed
// items into CycloneDX components.
func ParseComponents(projectPath, ecosystemID string) ([]Component, error) {
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return nil, sbomErr("路径不存在")
	}
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return nil, sbomErr("不支持的生态：%s", ecosystemID)
	}
	items, err := eco.Parse(projectPath)
	if err != nil {
		return nil, err
	}
	components := make([]Component, 0, len(items))
	for _, item := range items {
		if item.Name == "" || item.Version == "" {
			continue
		}
		components = append(components, Component{
			Type:      "library",
			Name:      item.Name,
			Version:   item.Version,
			Ecosystem: eco.ID(),
			PURL:      eco.Purl(item.Name, item.Version),
		})
	}
	if len(components) == 0 {
		return nil, sbomErr("没有解析到依赖")
	}
	return components, nil
}

// IsError reports whether err is a parse error from this package.
func IsError(err error) bool {
	_, ok := err.(*Error)
	return ok
}
