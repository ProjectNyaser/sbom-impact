package ecosystem

import (
	"os"
	"path/filepath"
	"sort"
)

type detectRule struct {
	id      string
	pattern string
}

// Detection runs in two phases: lock/state files first, manifest files second.
// Within each phase the rules are checked in the fixed order below; the first
// matching file wins. Glob matches are sorted before choosing, so the result
// is deterministic.
var detectLockRules = []detectRule{
	{"npm", "package-lock.json"},
	{"npm", "pnpm-lock.yaml"},
	{"npm", "yarn.lock"},
	{"pypi", "uv.lock"},
	{"crates.io", "Cargo.lock"},
	{"rubygems", "Gemfile.lock"},
	{"packagist", "composer.lock"},
	{"nuget", "packages.lock.json"},
	{"hex", "mix.lock"},
	{"pub", "pubspec.lock"},
	{"swifturl", "Package.resolved"},
	{"cran", "renv.lock"},
	{"hackage", "cabal.project.freeze"},
	{"opam", "opam.locked"},
	{"opam", "*.opam.locked"},
	{"julia", "Manifest.toml"},
}

var detectManifestRules = []detectRule{
	{"npm", "package.json"},
	{"pypi", "requirements.txt"},
	{"pypi", "requirements-*.txt"},
	{"pypi", "pyproject.toml"},
	{"pypi", "Pipfile"},
	{"maven", "pom.xml"},
	{"go", "go.mod"},
	{"crates.io", "Cargo.toml"},
	{"rubygems", "Gemfile"},
	{"packagist", "composer.json"},
	{"nuget", "packages.config"},
	{"nuget", "*.csproj"},
	{"hex", "mix.exs"},
	{"pub", "pubspec.yaml"},
	{"github-actions", ".github/workflows/*.yml"},
	{"github-actions", ".github/workflows/*.yaml"},
	{"hackage", "*.cabal"},
	{"opam", "*.opam"},
	{"julia", "Project.toml"},
}

// Detect guesses the ecosystem of a project directory from its files. It
// returns the registered ecosystem id, the matched file name relative to root
// (slash-separated), and whether anything matched. Lock files take precedence
// over manifests; see detectLockRules and detectManifestRules for the order.
func Detect(root string) (id string, evidence string, ok bool) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return "", "", false
	}
	for _, rules := range [][]detectRule{detectLockRules, detectManifestRules} {
		for _, rule := range rules {
			matches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(rule.pattern)))
			if err != nil || len(matches) == 0 {
				continue
			}
			sort.Strings(matches)
			for _, match := range matches {
				fileInfo, err := os.Stat(match)
				if err != nil || fileInfo.IsDir() {
					continue
				}
				rel, err := filepath.Rel(root, match)
				if err != nil {
					rel = filepath.Base(match)
				}
				return rule.id, filepath.ToSlash(rel), true
			}
		}
	}
	return "", "", false
}
