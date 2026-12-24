package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

var opamPinnedRe = regexp.MustCompile(`"([^"]+)"\s*\{\s*=\s*"([^"]+)"`)

// parseOpam reads pinned dependencies from opam lock files (opam.locked,
// *.opam.locked or opam.lock). It extracts `"pkg" {= "version"}` constraints
// from depends blocks; other constraint forms are not resolvable to one version.
func parseOpam(root string) ([]Item, error) {
	var files []string
	for _, name := range []string{"opam.locked", "opam.lock"} {
		path := filepath.Join(root, name)
		if fileExists(path) {
			files = append(files, path)
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(root, "*.opam.locked")); len(matches) > 0 {
		files = append(files, matches...)
	}
	sort.Strings(files)
	files = uniqueStrings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("未找到 opam.locked / opam.lock / *.opam.locked")
	}
	components := newCollector()
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s 读取失败：%v", filepath.Base(path), err)
		}
		for _, match := range opamPinnedRe.FindAllStringSubmatch(string(raw), -1) {
			components.add(match[1], match[2])
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("opam lock 文件中没有解析到精确固定（{= \"version\"}）的依赖")
	}
	return components.list(), nil
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
