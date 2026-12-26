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

// Detection describes one ecosystem detected from a supported file in root.
type Detection struct {
	ID       string
	Evidence string
}

// DetectCandidates returns every ecosystem with a supported file in root, in
// detectOrder. Each ecosystem appears once, using its first matching file in
// Lockfiles() and sorted glob order, relative to root with slash separators.
func DetectCandidates(root string) []Detection {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil
	}
	var candidates []Detection
	for _, id := range detectOrder {
		eco := Get(id)
		if eco == nil {
			continue
		}
		found := false
		for _, pattern := range eco.Lockfiles() {
			if found {
				break
			}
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
				candidates = append(candidates, Detection{ID: eco.ID(), Evidence: filepath.ToSlash(rel)})
				found = true
				break
			}
		}
	}
	return candidates
}

// Detect guesses the ecosystem of a project directory from supported lockfiles.
// It returns the first DetectCandidates result.
func Detect(root string) (id string, evidence string, ok bool) {
	candidates := DetectCandidates(root)
	if len(candidates) == 0 {
		return "", "", false
	}
	return candidates[0].ID, candidates[0].Evidence, true
}
