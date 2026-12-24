package ecosystem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func parseNpm(root string) ([]Item, error) {
	lock := filepath.Join(root, "package-lock.json")
	if fileExists(lock) {
		return parsePackageLock(lock)
	}
	pnpm := filepath.Join(root, "pnpm-lock.yaml")
	if fileExists(pnpm) {
		return parsePnpmLock(pnpm)
	}
	return nil, fmt.Errorf("未找到 package-lock.json 或 pnpm-lock.yaml")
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

func parsePackageLock(path string) ([]Item, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("package-lock.json 解析失败：%v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("package-lock.json 解析失败：%v", err)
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
				components.add(name, version)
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
				components.add(name, version)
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

func parsePnpmLock(path string) ([]Item, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("pnpm-lock.yaml 解析失败：%v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("pnpm-lock.yaml 解析失败：%v", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, fmt.Errorf("pnpm-lock.yaml 解析失败：内容为空")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("pnpm-lock.yaml 解析失败：内容为空")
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
			components.add(name, version)
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("pnpm-lock.yaml 中没有解析到依赖")
	}
	return components.list(), nil
}
