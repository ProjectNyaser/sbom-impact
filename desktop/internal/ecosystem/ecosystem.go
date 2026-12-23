// Package ecosystem holds the dependency ecosystem components: registry,
// parsing, name normalization, version comparison and PURL generation.
// Built-in ecosystems can be extended with Register; Get and All read the
// registry, and All is sorted by ID.
package ecosystem

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Item is a dependency component parsed from a project manifest.
type Item struct {
	Name    string
	Version string
}

// Ecosystem describes one dependency ecosystem.
type Ecosystem interface {
	ID() string
	Name() string
	OSVName() string
	MatchOSV(eco string) bool
	IndexFile() string
	Lockfiles() []string
	Normalize(name string) string
	Compare(a, b string) (int, bool)
	Parse(root string) ([]Item, error)
	Purl(name, version string) string
}

var (
	mu       sync.RWMutex
	registry = map[string]Ecosystem{}
)

// Register adds or replaces an ecosystem in the registry.
func Register(e Ecosystem) {
	if e == nil || strings.TrimSpace(e.ID()) == "" {
		return
	}
	mu.Lock()
	registry[e.ID()] = e
	mu.Unlock()
}

// Get returns the ecosystem with the given ID, or nil when it is unknown.
func Get(id string) Ecosystem {
	mu.RLock()
	e := registry[id]
	mu.RUnlock()
	return e
}

// All returns every registered ecosystem sorted by ID.
func All() []Ecosystem {
	mu.RLock()
	out := make([]Ecosystem, 0, len(registry))
	for _, e := range registry {
		out = append(out, e)
	}
	mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// IDs returns the registered ecosystem IDs sorted by ID.
func IDs() []string {
	all := All()
	out := make([]string, 0, len(all))
	for _, e := range all {
		out = append(out, e.ID())
	}
	return out
}

type descriptor struct {
	id          string
	name        string
	osvName     string
	purlType    string
	lockfiles   []string
	matchOSV    func(string) bool
	normalize   func(string) string
	compare     func(string, string) (int, bool)
	parse       func(string) ([]Item, error)
	purlBuilder func(string, string) string
}

func (d *descriptor) ID() string        { return d.id }
func (d *descriptor) Name() string      { return d.name }
func (d *descriptor) OSVName() string   { return d.osvName }
func (d *descriptor) IndexFile() string { return d.id + ".sqlite" }
func (d *descriptor) Lockfiles() []string {
	return append([]string(nil), d.lockfiles...)
}
func (d *descriptor) MatchOSV(eco string) bool {
	if d.matchOSV != nil {
		return d.matchOSV(eco)
	}
	return eco == d.osvName
}
func (d *descriptor) Normalize(name string) string {
	if d.normalize != nil {
		return d.normalize(name)
	}
	return strings.TrimSpace(name)
}
func (d *descriptor) Compare(a, b string) (int, bool) {
	if d.compare != nil {
		return d.compare(a, b)
	}
	return compareGeneric(a, b)
}
func (d *descriptor) Parse(root string) ([]Item, error) {
	if d.parse != nil {
		return d.parse(root)
	}
	return nil, fmt.Errorf("生态 %s 的依赖解析暂未实现", d.id)
}
func (d *descriptor) Purl(name, version string) string {
	if d.purlBuilder != nil {
		return d.purlBuilder(name, version)
	}
	return fmt.Sprintf("pkg:%s/%s@%s", d.purlType, name, version)
}

var pypiSepRe = regexp.MustCompile(`[-_.]+`)

func init() {
	registerBuiltins()
}

func registerBuiltins() {
	packagistMatch := func(eco string) bool {
		return eco == "Packagist" || strings.HasPrefix(eco, "Packagist:")
	}
	mavenPurl := func(name, version string) string {
		if group, artifact, ok := strings.Cut(name, ":"); ok && group != "" && artifact != "" {
			return fmt.Sprintf("pkg:maven/%s/%s@%s", group, artifact, version)
		}
		return fmt.Sprintf("pkg:maven/%s@%s", name, version)
	}

	Register(&descriptor{
		id: "npm", name: "npm", osvName: "npm", purlType: "npm",
		lockfiles: []string{"package-lock.json", "pnpm-lock.yaml"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareNpm,
		parse:     parseNpm,
	})
	Register(&descriptor{
		id: "pypi", name: "pip", osvName: "PyPI", purlType: "pypi",
		lockfiles: []string{"requirements.txt", "uv.lock", "pyproject.toml"},
		normalize: func(s string) string {
			return strings.ToLower(pypiSepRe.ReplaceAllString(strings.TrimSpace(s), "-"))
		},
		compare: comparePEP440,
		parse:   parsePypi,
	})
	Register(&descriptor{
		id: "maven", name: "Maven", osvName: "Maven", purlType: "maven",
		lockfiles:   []string{"pom.xml"},
		compare:     compareMaven,
		parse:       parseMaven,
		purlBuilder: mavenPurl,
	})
	Register(&descriptor{
		id: "go", name: "Go", osvName: "Go", purlType: "golang",
		lockfiles: []string{"go.mod"},
		normalize: func(s string) string { return strings.TrimSpace(s) },
		compare:   compareSemverLoose,
		parse:     parseGoMod,
	})
	Register(&descriptor{
		id: "crates.io", name: "crates.io", osvName: "crates.io", purlType: "cargo",
		lockfiles: []string{"Cargo.lock"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareSemverLoose,
		parse:     parseCargoLock,
	})
	Register(&descriptor{
		id: "rubygems", name: "RubyGems", osvName: "RubyGems", purlType: "gem",
		lockfiles: []string{"Gemfile.lock"},
		normalize: func(s string) string { return strings.TrimSpace(s) },
		compare:   compareRubyGems,
		parse:     parseGemfileLock,
	})
	Register(&descriptor{
		id: "packagist", name: "Packagist", osvName: "Packagist", purlType: "composer",
		lockfiles: []string{"composer.lock"},
		matchOSV:  packagistMatch,
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareSemverLoose,
		parse:     parseComposerLock,
	})
	Register(&descriptor{
		id: "nuget", name: "NuGet", osvName: "NuGet", purlType: "nuget",
		lockfiles: []string{"packages.lock.json", "packages.config"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareNuGet,
		parse:     parseNuGet,
	})
	// 批 2 生态：批 1 完成后补齐解析器与锁文件支持。
	Register(&descriptor{
		id: "hex", name: "Hex", osvName: "Hex", purlType: "hex",
		lockfiles: []string{"mix.lock"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareSemverLoose,
		parse:     parseHex,
	})
	Register(&descriptor{
		id: "pub", name: "Pub", osvName: "Pub", purlType: "pub",
		lockfiles: []string{"pubspec.lock"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareSemverLoose,
		parse:     parsePub,
	})
	Register(&descriptor{
		id: "swifturl", name: "SwiftURL", osvName: "SwiftURL", purlType: "swift",
		lockfiles: []string{"Package.resolved"},
		normalize: normalizeSwiftName,
		compare:   compareSemverLoose,
		parse:     parseSwift,
	})
	Register(&descriptor{
		id: "github-actions", name: "GitHub Actions", osvName: "GitHub Actions", purlType: "githubactions",
		lockfiles: []string{".github/workflows/*.yml", ".github/workflows/*.yaml"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareSemverLoose,
		parse:     parseGitHubActions,
	})
	Register(&descriptor{
		id: "cran", name: "CRAN", osvName: "CRAN", purlType: "cran",
		lockfiles: []string{"renv.lock"},
		compare:   compareCRAN,
		parse:     parseCRAN,
	})
	Register(&descriptor{
		id: "hackage", name: "Hackage", osvName: "Hackage", purlType: "hackage",
		lockfiles: []string{"cabal.project.freeze"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareGeneric,
		parse:     parseHackage,
	})
	Register(&descriptor{
		id: "opam", name: "opam", osvName: "opam", purlType: "opam",
		lockfiles: []string{"opam.locked", "*.opam.locked", "opam.lock"},
		normalize: func(s string) string { return strings.ToLower(strings.TrimSpace(s)) },
		compare:   compareOpam,
		parse:     parseOpam,
	})
	Register(&descriptor{
		id: "julia", name: "Julia", osvName: "Julia", purlType: "julia",
		lockfiles: []string{"Manifest.toml"},
		compare:   compareSemverLoose,
		parse:     parseJulia,
	})
}
