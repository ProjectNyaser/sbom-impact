package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func collectUses(node *yaml.Node, out *[]string) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Value == "uses" && value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
				*out = append(*out, strings.TrimSpace(value.Value))
			}
			collectUses(value, out)
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, child := range node.Content {
			collectUses(child, out)
		}
	}
}

// parseGitHubActions reads `uses: owner/action@ref` entries from all workflow
// files under .github/workflows. Local (./) and docker:// actions are skipped.
func parseGitHubActions(root string) ([]Item, error) {
	dir := filepath.Join(root, ".github", "workflows")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("未找到 .github/workflows 目录")
	}
	var files []string
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		files = append(files, matches...)
	}
	sort.Strings(files)
	components := newCollector()
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("workflow 读取失败：%v", err)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("%s 解析失败：%v", filepath.Base(path), err)
		}
		var uses []string
		collectUses(&doc, &uses)
		for _, value := range uses {
			value = strings.TrimSpace(strings.Trim(value, `"'`))
			if value == "" || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "docker://") {
				continue
			}
			name, ref, ok := strings.Cut(value, "@")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			ref = strings.TrimSpace(ref)
			if !strings.Contains(name, "/") || ref == "" {
				continue
			}
			components.add(name, ref)
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("workflows 中没有解析到 uses: owner/action@ref 依赖")
	}
	return components.list(), nil
}
