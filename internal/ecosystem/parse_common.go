package ecosystem

import (
	"os"
	"path/filepath"
	"strings"
)

// collector keeps first-seen order and deduplicates by name + version.
type collector struct {
	order []string
	byKey map[string]Item
}

func newCollector() *collector {
	return &collector{byKey: map[string]Item{}}
}

func (c *collector) add(name, version string) {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" || version == "" {
		return
	}
	key := name + "\x00" + version
	if _, ok := c.byKey[key]; !ok {
		c.order = append(c.order, key)
	}
	c.byKey[key] = Item{Name: name, Version: version}
}

func (c *collector) list() []Item {
	out := make([]Item, 0, len(c.order))
	for _, key := range c.order {
		out = append(out, c.byKey[key])
	}
	return out
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func firstExisting(root string, names ...string) string {
	for _, name := range names {
		path := filepath.Join(root, name)
		if fileExists(path) {
			return path
		}
	}
	return ""
}
