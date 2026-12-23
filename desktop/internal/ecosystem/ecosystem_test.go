package ecosystem

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRegistryBuiltinsSortedAndMetadata(t *testing.T) {
	want := []struct {
		id      string
		osvName string
		index   string
	}{
		{"cran", "CRAN", "cran.sqlite"},
		{"crates.io", "crates.io", "crates.io.sqlite"},
		{"github-actions", "GitHub Actions", "github-actions.sqlite"},
		{"go", "Go", "go.sqlite"},
		{"hackage", "Hackage", "hackage.sqlite"},
		{"hex", "Hex", "hex.sqlite"},
		{"julia", "Julia", "julia.sqlite"},
		{"maven", "Maven", "maven.sqlite"},
		{"npm", "npm", "npm.sqlite"},
		{"nuget", "NuGet", "nuget.sqlite"},
		{"opam", "opam", "opam.sqlite"},
		{"packagist", "Packagist", "packagist.sqlite"},
		{"pub", "Pub", "pub.sqlite"},
		{"pypi", "PyPI", "pypi.sqlite"},
		{"rubygems", "RubyGems", "rubygems.sqlite"},
		{"swifturl", "SwiftURL", "swifturl.sqlite"},
	}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("got %d ecosystems, want %d: %v", len(all), len(want), IDs())
	}
	for i, eco := range all {
		if eco.ID() != want[i].id || eco.OSVName() != want[i].osvName || eco.IndexFile() != want[i].index {
			t.Fatalf("ecosystem %d: %s %s %s, want %+v", i, eco.ID(), eco.OSVName(), eco.IndexFile(), want[i])
		}
		if eco.Name() == "" || len(eco.Lockfiles()) == 0 {
			t.Fatalf("%s missing display name or lockfiles", eco.ID())
		}
		if Get(eco.ID()) != eco {
			t.Fatalf("Get(%s) did not return registered component", eco.ID())
		}
	}
	if Get("cargo") != nil {
		t.Fatal("cargo should not be a built-in id; crates.io is")
	}
	if !Get("packagist").MatchOSV("Packagist") || !Get("packagist").MatchOSV("Packagist:https://packages.drupal.org/8") {
		t.Fatal("packagist should match Packagist and Packagist:<source>")
	}
	if Get("packagist").MatchOSV("PackagistOther") {
		t.Fatal("packagist should not match unrelated prefixes")
	}
	if !Get("npm").MatchOSV("npm") || Get("npm").MatchOSV("NPM") {
		t.Fatal("default MatchOSV should be exact")
	}
}

type testEco struct{ id string }

func (e testEco) ID() string                        { return e.id }
func (e testEco) Name() string                      { return "Test" }
func (e testEco) OSVName() string                   { return "Test" }
func (e testEco) MatchOSV(eco string) bool          { return eco == "Test" }
func (e testEco) IndexFile() string                 { return e.id + ".sqlite" }
func (e testEco) Lockfiles() []string               { return []string{"test.lock"} }
func (e testEco) Normalize(name string) string      { return name }
func (e testEco) Compare(a, b string) (int, bool)   { return compareGeneric(a, b) }
func (e testEco) Parse(root string) ([]Item, error) { return nil, nil }
func (e testEco) Purl(name, version string) string  { return "pkg:test/" + name + "@" + version }

func TestRegisterIsExtensibleAndAllRemainsSorted(t *testing.T) {
	Register(testEco{id: "zz-test-eco"})
	defer func() {
		mu.Lock()
		delete(registry, "zz-test-eco")
		mu.Unlock()
	}()
	if Get("zz-test-eco") == nil {
		t.Fatal("registered ecosystem not found")
	}
	all := All()
	for i := 1; i < len(all); i++ {
		if all[i-1].ID() > all[i].ID() {
			t.Fatalf("All not sorted: %s before %s", all[i-1].ID(), all[i].ID())
		}
	}
	found := false
	for _, eco := range all {
		if eco.ID() == "zz-test-eco" {
			found = true
		}
	}
	if !found {
		t.Fatal("registered ecosystem missing from All")
	}
}

func TestNormalizeAndPurl(t *testing.T) {
	if got := Get("npm").Normalize(" @Vue/Core "); got != "@vue/core" {
		t.Fatalf("npm normalize: %q", got)
	}
	if got := Get("pypi").Normalize("Typing_Extensions"); got != "typing-extensions" {
		t.Fatalf("pypi normalize: %q", got)
	}
	if got := Get("pypi").Normalize("a__b..c"); got != "a-b-c" {
		t.Fatalf("pypi normalize: %q", got)
	}
	if got := Get("packagist").Normalize("Drupal/Core"); got != "drupal/core" {
		t.Fatalf("packagist normalize: %q", got)
	}
	if got := Get("nuget").Normalize("Newtonsoft.Json"); got != "newtonsoft.json" {
		t.Fatalf("nuget normalize: %q", got)
	}
	if got := Get("go").Normalize(" GitHub.com/Foo/Bar "); got != "GitHub.com/Foo/Bar" {
		t.Fatalf("go normalize should preserve module case: %q", got)
	}
	cases := map[string]string{
		"npm":       "pkg:npm/lodash@4.17.21",
		"pypi":      "pkg:pypi/flask@3.0.3",
		"maven":     "pkg:maven/org.example/demo@1.2.3",
		"go":        "pkg:golang/golang.org/x/text@v0.3.0",
		"crates.io": "pkg:cargo/serde@1.0.0",
		"rubygems":  "pkg:gem/rake@13.0.6",
		"packagist": "pkg:composer/monolog/monolog@3.5.0",
		"nuget":     "pkg:nuget/Newtonsoft.Json@13.0.3",
	}
	for id, want := range cases {
		name, version := "x", "1.0.0"
		switch id {
		case "npm":
			name, version = "lodash", "4.17.21"
		case "pypi":
			name, version = "flask", "3.0.3"
		case "maven":
			name, version = "org.example:demo", "1.2.3"
		case "go":
			name, version = "golang.org/x/text", "v0.3.0"
		case "crates.io":
			name, version = "serde", "1.0.0"
		case "rubygems":
			name, version = "rake", "13.0.6"
		case "packagist":
			name, version = "monolog/monolog", "3.5.0"
		case "nuget":
			name, version = "Newtonsoft.Json", "13.0.3"
		}
		if got := Get(id).Purl(name, version); got != want {
			t.Fatalf("%s purl: %q, want %q", id, got, want)
		}
	}
}

func TestVersionComparisons(t *testing.T) {
	type pair struct {
		eco  string
		a, b string
		want int // sign: -1, 0, 1
	}
	cases := []pair{
		// npm semver
		{"npm", "1.0.0-alpha", "1.0.0", -1},
		{"npm", "1.0.0", "1.0.1", -1},
		{"npm", "1.0.0+build1", "1.0.0+build2", 0},
		// PyPI PEP 440
		{"pypi", "1.0.1rc1", "1.0.1", -1},
		{"pypi", "1.0.post1", "1.0", 1},
		{"pypi", "2.0", "1.0", 1},
		// Maven ComparableVersion qualifiers and numeric segments
		{"maven", "1.0-alpha", "1.0-beta", -1},
		{"maven", "1.0-beta", "1.0-milestone", -1},
		{"maven", "1.0-milestone", "1.0-rc", -1},
		{"maven", "1.0-rc", "1.0-snapshot", -1},
		{"maven", "1.0-snapshot", "1.0", -1},
		{"maven", "1.0", "1.0-sp", -1},
		{"maven", "1.0-sp", "1.0-foo", -1},
		{"maven", "1.0.0", "1.0", 0},
		{"maven", "1.0.10", "1.0.2", 1},
		{"maven", "1.0.0-rc1", "1.0.0", -1},
		{"maven", "1.0-a", "1.0-b", -1},
		{"maven", "1.0-cr", "1.0-rc", 0},
		{"maven", "1.0-ga", "1.0", 0},
		{"maven", "2.0", "10.0", -1},
		// Go semver with pseudo versions
		{"go", "v1.2.3", "v1.2.4", -1},
		{"go", "v1.2.3-rc.1", "v1.2.3", -1},
		{"go", "v0.0.0-20260101000000-abcdef123456", "v0.0.0-20260102000000-abcdef123456", -1},
		// crates.io semver
		{"crates.io", "1.0.0-alpha", "1.0.0", -1},
		{"crates.io", "0.10.0", "0.9.1", 1},
		// RubyGems
		{"rubygems", "1.0.pre", "1.0", -1},
		{"rubygems", "1.0.0", "1.0", 0},
		{"rubygems", "1.0.10", "1.0.2", 1},
		{"rubygems", "1.0.a", "1.0.b", -1},
		{"rubygems", "1.0.rc1", "1.0", -1},
		// Packagist / Composer
		{"packagist", "v1.2.3", "1.2.3", 0},
		{"packagist", "1.2.3-beta", "1.2.3", -1},
		{"packagist", "1.10.0", "1.9.9", 1},
		// NuGet four-part versions and prerelease labels
		{"nuget", "1.0.0.0", "1.0", 0},
		{"nuget", "1.0.0.1", "1.0.0", 1},
		{"nuget", "1.0.0-alpha", "1.0.0", -1},
		{"nuget", "1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"nuget", "1.0.0-alpha", "1.0.0-1", 1},
		{"nuget", "1.0.0-BETA", "1.0.0-beta", 0},
		{"nuget", "1.0.0+abc", "1.0.0", 0},
		// CRAN and opam separators
		{"cran", "1.0-1", "1.0.1", 0},
		{"cran", "1.0+1", "1.0.1", 0},
		{"cran", "1.0.10", "1.0.2", 1},
		{"cran", "1.0-2", "1.0-1", 1},
		{"opam", "1.0+1", "1.0", 1},
		{"opam", "1.0-1", "1.0.1", 0},
		{"opam", "1.0~rc1", "1.0", -1},
		// Generic fallback through a registered descriptor
		{"hex", "1.0.0-rc.1", "1.0.0", -1},
	}
	for _, tc := range cases {
		got, ok := Get(tc.eco).Compare(tc.a, tc.b)
		if !ok {
			t.Fatalf("%s Compare(%q, %q) failed", tc.eco, tc.a, tc.b)
		}
		sign := 0
		if got < 0 {
			sign = -1
		} else if got > 0 {
			sign = 1
		}
		if sign != tc.want {
			t.Fatalf("%s Compare(%q, %q) = %d, want sign %d", tc.eco, tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseErrorsForMissingAndUnsupported(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"maven", "go", "crates.io", "rubygems", "packagist", "nuget"} {
		if _, err := Get(id).Parse(root); err == nil {
			t.Fatalf("%s should fail without its manifest", id)
		}
	}
	if _, err := Get("hex").Parse(root); err == nil {
		t.Fatal("batch 2 ecosystem without parser should return a clear error")
	}
}

func writeTestFile(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if dir := filepath.Dir(path); dir != root {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func names(items []Item) map[string]bool {
	out := map[string]bool{}
	for _, it := range items {
		out[it.Name+"@"+it.Version] = true
	}
	return out
}

func TestParseMaven(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "pom.xml", `<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.1.0</version>
  </parent>
  <artifactId>demo</artifactId>
  <properties>
    <spring.version>6.1.4</spring.version>
    <jackson.version>2.16.1</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>managed</artifactId>
        <version>${project.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>managed</artifactId>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>unresolved</artifactId>
      <version>${missing.prop}</version>
    </dependency>
  </dependencies>
</project>`)
	items, err := Get("maven").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"org.springframework:spring-core@6.1.4":              true,
		"com.fasterxml.jackson.core:jackson-databind@2.16.1": true,
		"org.example:managed@2.1.0":                          true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseGoModIncludesIndirect(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", `module example.com/demo

go 1.27

require github.com/egoist/mygo v1.0.0-beta.15

require (
	github.com/BurntSushi/toml v1.4.0 // indirect
	golang.org/x/text v0.3.0
)

replace golang.org/x/text => example.com/text v0.0.1
`)
	items, err := Get("go").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"github.com/egoist/mygo@v1.0.0-beta.15": true,
		"github.com/BurntSushi/toml@v1.4.0":     true,
		"golang.org/x/text@v0.3.0":              true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseCargoLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "Cargo.lock", `version = 4

[[package]]
name = "demo"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "libc"
version = "0.2.159"
`)
	items, err := Get("crates.io").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	for _, key := range []string{"demo@0.1.0", "serde@1.0.210", "libc@0.2.159"} {
		if !got[key] {
			t.Fatalf("missing %s in %v", key, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
}

func TestParseGemfileLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.3)
      rack (>= 2.2.4)
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    rake (13.0.6)
    pre-release (2.0.0.pre)

PATH
  remote: .
  specs:
    local-gem (0.1.0)

PLATFORMS
  ruby
  x86_64-linux

BUNDLED WITH
   2.5.6
`)
	items, err := Get("rubygems").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"actionpack@7.1.3":      true,
		"nokogiri@1.16.0":       true,
		"rake@13.0.6":           true,
		"pre-release@2.0.0.pre": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseComposerLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "composer.lock", `{
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0"},
    {"name": "symfony/http-foundation", "version": "v6.4.3"}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "10.5.10"}
  ]
}`)
	items, err := Get("packagist").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"monolog/monolog@3.5.0":          true,
		"symfony/http-foundation@v6.4.3": true,
		"phpunit/phpunit@10.5.10":        true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseNuGetLockAndConfig(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "packages.lock.json", `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3"},
      "System.Text.Json": {"type": "Transitive", "resolved": "8.0.0"}
    },
    "net472": {
      "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.3"}
    }
  }
}`)
	writeTestFile(t, root, "packages.config", `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Serilog" version="3.1.1" targetFramework="net472" />
</packages>`)
	items, err := Get("nuget").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	for _, key := range []string{
		"Newtonsoft.Json@13.0.3", "System.Text.Json@8.0.0", "Newtonsoft.Json@12.0.3", "Serilog@3.1.1",
	} {
		if !got[key] {
			t.Fatalf("missing %s in %v", key, got)
		}
	}
}
