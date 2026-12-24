package ecosystem

import (
	"reflect"
	"testing"
)

func TestParseHexMixLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "mix.lock", `%{
  "phoenix": {:hex, :phoenix, "1.7.10", "sha256-phoenix", [:mix], [{:plug, "~> 1.14", [hex: :plug, repo: "hexpm", optional: false]}], "hexpm", "sha256"},
  "plug": {:hex, :plug, "1.15.3", "sha256-plug", [:mix], [], "hexpm", "sha256"},
  "local_dep": {:git, "https://example.com/repo.git", "deadbeef", [branch: "main"]},
  "path_dep": {:path, "../path"},
}
`)
	items, err := Get("hex").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{"phoenix@1.7.10": true, "plug@1.15.3": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParsePubspecLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "pubspec.lock", `packages:
  async:
    dependency: transitive
    description:
      name: async
      sha256: "abc"
      url: "https://pub.dev"
    source: hosted
    version: "2.11.0"
  local_pkg:
    dependency: "direct main"
    description:
      path: "../local"
      relative: true
    source: path
    version: "1.0.0"
  git_pkg:
    dependency: transitive
    description:
      path: "."
      ref: main
      resolved-ref: "abc"
      url: "https://github.com/example/git_pkg.git"
    source: git
    version: "0.1.0"
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "def"
      url: "https://pub.dev"
    source: hosted
    version: "1.2.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
`)
	items, err := Get("pub").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{"async@2.11.0": true, "http@1.2.0": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseSwiftPackageResolved(t *testing.T) {
	t.Run("v2 pins use location", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "Package.resolved", `{
  "pins": [
    {"identity":"eventsource","kind":"remoteSourceControl","location":"https://github.com/mattt/eventsource.git","state":{"revision":"abc","version":"1.4.1"}},
    {"identity":"cua","kind":"remoteSourceControl","location":"https://github.com/trycua/cua.git","state":{"revision":"deadbeef"}}
  ],
  "version": 2
}`)
		items, err := Get("swifturl").Parse(root)
		if err != nil {
			t.Fatal(err)
		}
		got := names(items)
		want := map[string]bool{"github.com/mattt/eventsource@1.4.1": true}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("v1 object pins use repositoryURL", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "Package.resolved", `{
  "object": {"pins": [
    {"package":"Alamofire","repositoryURL":"https://github.com/Alamofire/Alamofire.git","state":{"branch":null,"revision":"abc","version":"5.8.1"}}
  ]},
  "version": 1
}`)
		items, err := Get("swifturl").Parse(root)
		if err != nil {
			t.Fatal(err)
		}
		got := names(items)
		want := map[string]bool{"github.com/alamofire/alamofire@5.8.1": true}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestParseGitHubActionsWorkflows(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/build.yml", `name: Build
on: [push]
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - name: run
        run: 'echo "uses: fake/action@v1"'
`)
	writeTestFile(t, root, ".github/workflows/pages.yaml", `name: Pages
jobs:
  deploy:
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/upload-pages-artifact@v5
`)
	items, err := Get("github-actions").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"actions/checkout@v4": true,
		"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1": true,
		"actions/setup-node@v4":            true,
		"actions/upload-pages-artifact@v5": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseCRANRenvLock(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "renv.lock", `{
  "R": {"Version": "4.3.1"},
  "Packages": {
    "ggplot2": {"Package": "ggplot2", "Version": "3.4.4", "Source": "Repository", "Repository": "CRAN"},
    "localpkg": {"Package": "localpkg", "Version": "0.1.0", "Source": "Local"},
    "ghpkg": {"Package": "ghpkg", "Version": "1.0.0", "Source": "GitHub", "RemoteUsername": "u", "RemoteRepo": "r"}
  }
}`)
	items, err := Get("cran").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{"ggplot2@3.4.4": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseHackageFreeze(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "cabal.project.freeze", `active-repositories: hackage.haskell.org:merge
constraints: any.Cabal ==3.10.3.0,
             any.aeson ==2.2.1.0,
             any.bytestring ==0.11.5.3,
             any.pandoc ==3.1.5,
             base -bytestring,
             any.directory ==1.3.8.5
`)
	items, err := Get("hackage").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{
		"Cabal@3.10.3.0":      true,
		"aeson@2.2.1.0":       true,
		"bytestring@0.11.5.3": true,
		"pandoc@3.1.5":        true,
		"directory@1.3.8.5":   true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseOpamLocked(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "demo.opam.locked", `opam-version: "2.0"
name: "demo"
version: "0.1.0"
depends: [
  "dune" {= "3.6.1"}
  "lwt" {= "5.6.1"}
  "ocaml" {= "4.14.0" & >= "4.14"}
]
`)
	items, err := Get("opam").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{"dune@3.6.1": true, "lwt@5.6.1": true, "ocaml@4.14.0": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseJuliaManifest(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "Manifest.toml", `# This file is machine-generated - editing it directly is not advised
julia_version = "1.10.0"
manifest_format = "2.0"

[[deps.AbstractTrees]]
git-tree-sha1 = "abc"
uuid = "1111"
version = "0.2.4"

[[deps.Artifacts]]
uuid = "2222"

[[deps.JSON]]
git-tree-sha1 = "def"
uuid = "3333"
version = "0.21.4"

[[LegacyPkg]]
deps = ["JSON"]
uuid = "4444"
version = "1.0.0"
`)
	items, err := Get("julia").Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	got := names(items)
	want := map[string]bool{"AbstractTrees@0.2.4": true, "JSON@0.21.4": true, "LegacyPkg@1.0.0": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBatch2NormalizeAndCompare(t *testing.T) {
	if got := Get("swifturl").Normalize("https://GitHub.com/Apple/Swift-Atomics.git"); got != "github.com/apple/swift-atomics" {
		t.Fatalf("swift normalize: %q", got)
	}
	if got := Get("hex").Normalize(" Phoenix "); got != "phoenix" {
		t.Fatalf("hex normalize: %q", got)
	}
	if got := Get("pub").Normalize("Async"); got != "async" {
		t.Fatalf("pub normalize: %q", got)
	}
	if got := Get("github-actions").Normalize("Actions/Checkout"); got != "actions/checkout" {
		t.Fatalf("github-actions normalize: %q", got)
	}
	if got := Get("julia").Normalize("AbstractTrees"); got != "AbstractTrees" {
		t.Fatalf("julia normalize should preserve case: %q", got)
	}
	cases := []struct {
		eco  string
		a, b string
		want int
	}{
		{"hex", "1.0.0-rc.1", "1.0.0", -1},
		{"pub", "2.11.0", "2.9.0", 1},
		{"swifturl", "1.3.0", "1.10.0", -1},
		{"github-actions", "v0.3.86", "0.3.87", -1},
		{"github-actions", "v4", "v4.1.0", -1},
		{"cran", "1.0-1", "1.0.1", 0},
		{"hackage", "2.10", "2.9", 1},
		{"hackage", "1.0", "1.0.0", 0},
		{"julia", "1.10.0", "1.9.9", 1},
		{"julia", "1.0.0-rc1", "1.0.0", -1},
	}
	for _, tc := range cases {
		got, ok := Get(tc.eco).Compare(tc.a, tc.b)
		if !ok {
			t.Fatalf("%s Compare(%q,%q) failed", tc.eco, tc.a, tc.b)
		}
		sign := 0
		if got < 0 {
			sign = -1
		} else if got > 0 {
			sign = 1
		}
		if sign != tc.want {
			t.Fatalf("%s Compare(%q,%q)=%d want sign %d", tc.eco, tc.a, tc.b, got, tc.want)
		}
	}
}
