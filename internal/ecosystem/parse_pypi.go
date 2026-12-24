package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

var reqPinRe = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)`)

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func parsePypi(root string) ([]Item, error) {
	if req := filepath.Join(root, "requirements.txt"); fileExists(req) {
		return parseRequirements(req)
	}
	if uvLock := filepath.Join(root, "uv.lock"); fileExists(uvLock) {
		return parseUVLock(uvLock)
	}
	if pyproject := filepath.Join(root, "pyproject.toml"); fileExists(pyproject) {
		return parsePyproject(pyproject)
	}
	return nil, fmt.Errorf("未找到 requirements.txt（需 name==version 精确固定版本）、uv.lock 或 pyproject.toml")
}

func parseRequirements(path string) ([]Item, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("requirements.txt 读取失败：%v", err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	components := newCollector()
	for _, rawLine := range strings.Split(text, "\n") {
		line := rawLine
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "git+") || strings.Contains(line, "://") {
			continue
		}
		match := reqPinRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		components.add(match[1], match[2])
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("requirements.txt 中没有 name==version 精确固定的依赖")
	}
	return components.list(), nil
}

type uvLockFile struct {
	Package []struct {
		Name    string         `toml:"name"`
		Version string         `toml:"version"`
		Source  map[string]any `toml:"source"`
	} `toml:"package"`
}

func parseUVLock(path string) ([]Item, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("uv.lock 解析失败：%v", err)
	}
	var doc uvLockFile
	if _, err := toml.Decode(string(raw), &doc); err != nil {
		return nil, fmt.Errorf("uv.lock 解析失败：%v", err)
	}
	components := newCollector()
	for _, pkg := range doc.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		if truthy(pkg.Source["editable"]) || truthy(pkg.Source["virtual"]) {
			continue
		}
		components.add(pkg.Name, pkg.Version)
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("uv.lock 中没有解析到依赖")
	}
	return components.list(), nil
}

func parsePyproject(path string) ([]Item, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pyproject.toml 解析失败：%v", err)
	}
	var data map[string]any
	if _, err := toml.Decode(string(raw), &data); err != nil {
		return nil, fmt.Errorf("pyproject.toml 解析失败：%v", err)
	}
	var rawDeps []string
	if project, ok := data["project"].(map[string]any); ok {
		if deps, ok := project["dependencies"].([]any); ok {
			for _, dep := range deps {
				if s, ok := dep.(string); ok {
					rawDeps = append(rawDeps, s)
				} else {
					rawDeps = append(rawDeps, fmt.Sprint(dep))
				}
			}
		}
	}
	if tool, ok := data["tool"].(map[string]any); ok {
		if poetry, ok := tool["poetry"].(map[string]any); ok {
			if pdeps, ok := poetry["dependencies"].(map[string]any); ok {
				names := make([]string, 0, len(pdeps))
				for name := range pdeps {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					if strings.EqualFold(name, "python") {
						continue
					}
					switch spec := pdeps[name].(type) {
					case string:
						if strings.HasPrefix(spec, "==") {
							rawDeps = append(rawDeps, name+spec)
						}
					case map[string]any:
						if version, ok := spec["version"].(string); ok && strings.HasPrefix(version, "==") {
							rawDeps = append(rawDeps, name+version)
						}
					}
				}
			}
		}
	}

	components := newCollector()
	for _, dep := range rawDeps {
		match := reqPinRe.FindStringSubmatch(dep)
		if match == nil {
			continue
		}
		components.add(match[1], match[2])
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("pyproject.toml 中没有 name==version 精确固定的依赖")
	}
	return components.list(), nil
}
