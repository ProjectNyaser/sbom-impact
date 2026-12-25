package ecosystem

import (
	"os"
	"path/filepath"
	"sort"
)

// detectOrder fixes cross-ecosystem precedence for supported files: npm/pypi
// and the other lockfile ecosystems come first, then the manifest-only ones.
// Within one ecosystem, files follow its descriptor Lockfiles() order so
// detection matches parser priority. Glob matches are sorted before choosing,
// and evidence is returned relative to root with slash separators.
var detectOrder = []string{
	"npm", "pypi", "crates.io", "rubygems", "packagist", "nuget",
	"hex", "pub", "swifturl", "cran", "hackage", "opam", "julia",
	"maven", "go", "github-actions",
}

// Detect guesses the ecosystem of a project directory from supported lockfiles.
// It returns the registered ecosystem id, the matched file relative to root,
// and whether anything matched.
func Detect(root string) (id string, evidence string, ok bool) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return "", "", false
	}
	for _, id := range detectOrder {
		eco := Get(id)
		if eco == nil {
			continue
		}
		for _, pattern := range eco.Lockfiles() {
			matches, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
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
				return eco.ID(), filepath.ToSlash(rel), true
			}
		}
	}
	return "", "", false
}
