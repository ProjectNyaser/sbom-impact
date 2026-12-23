package ecosystem

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	gemSpecRe       = regexp.MustCompile(`^    ([^\s(]+) \(([^)]+)\)\s*$`)
	gemPlatformRe   = regexp.MustCompile(`-(?:x86_64|arm64|aarch64|universal|x64|i386|i686|java|jruby|mingw|mswin|darwin|linux|freebsd|powerpc|ppc64|s390x|riscv64)[0-9A-Za-z_.-]*$`)
	gemPlatformTail = regexp.MustCompile(`-(?:java|jruby|mingw32|mswin32|x64-mingw-ucrt|x86_64-linux|x86_64-linux-gnu|x86_64-darwin|arm64-darwin|aarch64-linux)$`)
)

// parseGemfileLock reads top-level specs from GEM sections of Gemfile.lock.
// Dependency lines under a spec are skipped, and platform suffixes such as
// -x86_64-linux are stripped from the recorded version.
func parseGemfileLock(root string) ([]Item, error) {
	path := filepath.Join(root, "Gemfile.lock")
	if !fileExists(path) {
		return nil, fmt.Errorf("未找到 Gemfile.lock")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Gemfile.lock 读取失败：%v", err)
	}
	components := newCollector()
	section := ""
	inSpecs := false
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			section = strings.TrimSpace(line)
			inSpecs = false
			continue
		}
		if section != "GEM" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs {
			continue
		}
		if !strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "      ") {
			continue
		}
		match := gemSpecRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		version := cleanGemVersion(match[2])
		if version != "" {
			components.add(match[1], version)
		}
	}
	if len(components.order) == 0 {
		return nil, fmt.Errorf("Gemfile.lock 中没有解析到 GEM 依赖")
	}
	return components.list(), nil
}

func cleanGemVersion(version string) string {
	version = strings.TrimSpace(version)
	if idx := strings.Index(version, "-"); idx > 0 {
		rest := version[idx:]
		if gemPlatformRe.MatchString(rest) || gemPlatformTail.MatchString(rest) {
			return version[:idx]
		}
	}
	return version
}
