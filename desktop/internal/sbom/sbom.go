// Package sbom parses dependency manifests into a CycloneDX component list.
package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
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

func component(name, version, ecosystem string) Component {
	purlType := "pypi"
	if ecosystem == "npm" {
		purlType = "npm"
	}
	return Component{
		Type:      "library",
		Name:      name,
		Version:   version,
		Ecosystem: ecosystem,
		PURL:      fmt.Sprintf("pkg:%s/%s@%s", purlType, name, version),
	}
}

// collector keeps first-seen order, like the Python dict keyed by (name, version).
type collector struct {
	order []string
	byKey map[string]Component
}

func newCollector() *collector {
	return &collector{byKey: map[string]Component{}}
}

func (c *collector) add(name, version, ecosystem string) {
	key := name + "\x00" + version
	if _, ok := c.byKey[key]; !ok {
		c.order = append(c.order, key)
	}
	c.byKey[key] = component(name, version, ecosystem)
}

func (c *collector) list() []Component {
	out := make([]Component, 0, len(c.order))
	for _, key := range c.order {
		out = append(out, c.byKey[key])
	}
	return out
}

func ParseComponents(projectPath, ecosystem string) ([]Component, error) {
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return nil, sbomErr("路径不存在")
	}
	switch ecosystem {
	case "npm":
		return parseNpm(projectPath)
	case "pypi":
		return parsePypi(projectPath)
	default:
		return nil, sbomErr("不支持的生态：%s", ecosystem)
	}
}

// ---------- npm ----------

func parseNpm(root string) ([]Component, error) {
	lock := filepath.Join(root, "package-lock.json")
	if fileExists(lock) {
		return parsePackageLock(lock)
	}
	pnpm := filepath.Join(root, "pnpm-lock.yaml")
	if fileExists(pnpm) {
		return parsePnpmLock(pnpm)
	}
	return nil, sbomErr("未找到 package-lock.json 或 pnpm-lock.yaml")
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

type orderedObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func parseOrderedObject(raw json.RawMessage) (*orderedObject, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if _, err := dec.Token(); err != nil { // opening '{'
		return nil, false
	}
	obj := &orderedObject{values: map[string]json.RawMessage{}}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := tok.(string)
		if !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		if _, seen := obj.values[key]; !seen {
			obj.keys = append(obj.keys, key)
		}
		obj.values[key] = value
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, false
	}
	return obj, true
}

func parsePackageLock(path string) ([]Component, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sbomErr("package-lock.json 解析失败：%v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, sbomErr("package-lock.json 解析失败：%v", err)
	}
	components := newCollector()

	if rawPackages, ok := top["packages"]; ok {
		if packages, ok := parseOrderedObject(rawPackages); ok {
			for _, key := range packages.keys {
				if key == "" {
					continue
				}
				meta := decodeMeta(packages.values[key])
				if meta == nil {
					continue
				}
				version, _ := meta["version"].(string)
				if version == "" || truthy(meta["link"]) {
					continue
				}
				name := key
				if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
					name = key[idx+len("node_modules/"):]
				}
				if name == "" {
					continue
				}
				components.add(name, version, "npm")
			}
			return components.list(), nil
		}
	}

	// lockfileVersion 1: nested "dependencies"
	var walk func(raw json.RawMessage)
	walk = func(raw json.RawMessage) {
		deps, ok := parseOrderedObject(raw)
		if !ok {
			return
		}
		for _, name := range deps.keys {
			var meta map[string]json.RawMessage
			if err := json.Unmarshal(deps.values[name], &meta); err != nil {
				continue
			}
			var version string
			if rawVersion, ok := meta["version"]; ok {
				_ = json.Unmarshal(rawVersion, &version)
			}
			if version != "" {
				components.add(name, version, "npm")
			}
			if nested, ok := meta["dependencies"]; ok {
				walk(nested)
			}
		}
	}
	if rawDeps, ok := top["dependencies"]; ok {
		walk(rawDeps)
	}
	return components.list(), nil
}

func decodeMeta(raw json.RawMessage) map[string]any {
	var meta map[string]any
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil
	}
	return meta
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case int64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return true
	}
}

// splitPnpmKey splits pnpm lock keys in both `name@version` and v6
// `/name/version` forms.
func splitPnpmKey(key string) (string, string, bool) {
	key = strings.TrimLeft(key, "/")
	if idx := strings.Index(key, "("); idx >= 0 {
		key = key[:idx]
	}
	if key == "" {
		return "", "", false
	}
	if strings.HasPrefix(key, "@") {
		if idx := strings.Index(key[1:], "@"); idx >= 0 {
			idx++
			return key[:idx], key[idx+1:], true
		}
		if idx := strings.LastIndex(key, "/"); idx > 0 && idx < len(key)-1 {
			return key[:idx], key[idx+1:], true
		}
		return "", "", false
	}
	if idx := strings.Index(key, "@"); idx > 0 {
		return key[:idx], key[idx+1:], true
	}
	if idx := strings.LastIndex(key, "/"); idx > 0 && idx < len(key)-1 {
		return key[:idx], key[idx+1:], true
	}
	return "", "", false
}

func parsePnpmLock(path string) ([]Component, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sbomErr("pnpm-lock.yaml 解析失败：%v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, sbomErr("pnpm-lock.yaml 解析失败：%v", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, sbomErr("pnpm-lock.yaml 解析失败：内容为空")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, sbomErr("pnpm-lock.yaml 解析失败：内容为空")
	}

	components := newCollector()
	for i := 0; i+1 < len(root.Content); i += 2 {
		section := root.Content[i].Value
		if section != "packages" && section != "snapshots" {
			continue
		}
		entries := root.Content[i+1]
		if entries.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(entries.Content); j += 2 {
			name, version, ok := splitPnpmKey(entries.Content[j].Value)
			if !ok {
				continue
			}
			key := name + "\x00" + version
			if _, seen := components.byKey[key]; !seen {
				components.add(name, version, "npm")
			}
		}
	}
	if len(components.order) == 0 {
		return nil, sbomErr("pnpm-lock.yaml 中没有解析到依赖")
	}
	return components.list(), nil
}

// ---------- pypi ----------

var reqPinRe = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)`)

func parsePypi(root string) ([]Component, error) {
	req := filepath.Join(root, "requirements.txt")
	if fileExists(req) {
		return parseRequirements(req)
	}
	uvLock := filepath.Join(root, "uv.lock")
	if fileExists(uvLock) {
		return parseUVLock(uvLock)
	}
	pyproject := filepath.Join(root, "pyproject.toml")
	if fileExists(pyproject) {
		return parsePyproject(pyproject)
	}
	return nil, sbomErr("未找到 requirements.txt（需 name==version 精确固定版本）、uv.lock 或 pyproject.toml")
}

func parseRequirements(path string) ([]Component, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sbomErr("requirements.txt 读取失败：%v", err)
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
		components.add(match[1], match[2], "pypi")
	}
	if len(components.order) == 0 {
		return nil, sbomErr("requirements.txt 中没有 name==version 精确固定的依赖")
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

func parseUVLock(path string) ([]Component, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sbomErr("uv.lock 解析失败：%v", err)
	}
	var doc uvLockFile
	if _, err := toml.Decode(string(raw), &doc); err != nil {
		return nil, sbomErr("uv.lock 解析失败：%v", err)
	}
	components := newCollector()
	for _, pkg := range doc.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		if truthy(pkg.Source["editable"]) || truthy(pkg.Source["virtual"]) {
			continue
		}
		components.add(pkg.Name, pkg.Version, "pypi")
	}
	if len(components.order) == 0 {
		return nil, sbomErr("uv.lock 中没有解析到依赖")
	}
	return components.list(), nil
}

func parsePyproject(path string) ([]Component, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, sbomErr("pyproject.toml 解析失败：%v", err)
	}
	var data map[string]any
	if _, err := toml.Decode(string(raw), &data); err != nil {
		return nil, sbomErr("pyproject.toml 解析失败：%v", err)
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
		components.add(match[1], match[2], "pypi")
	}
	if len(components.order) == 0 {
		return nil, sbomErr("pyproject.toml 中没有 name==version 精确固定的依赖")
	}
	return components.list(), nil
}

// IsError reports whether err is a parse error from this package.
func IsError(err error) bool {
	var target *Error
	return errors.As(err, &target)
}
