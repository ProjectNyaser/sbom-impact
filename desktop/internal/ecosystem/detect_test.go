package ecosystem

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectEcosystems(t *testing.T) {
	cases := []struct {
		id       string
		file     string
		evidence string
	}{
		{"npm", "package-lock.json", "package-lock.json"},
		{"pypi", "requirements.txt", "requirements.txt"},
		{"maven", "pom.xml", "pom.xml"},
		{"go", "go.mod", "go.mod"},
		{"crates.io", "Cargo.lock", "Cargo.lock"},
		{"rubygems", "Gemfile.lock", "Gemfile.lock"},
		{"packagist", "composer.lock", "composer.lock"},
		{"nuget", "packages.lock.json", "packages.lock.json"},
		{"hex", "mix.lock", "mix.lock"},
		{"pub", "pubspec.lock", "pubspec.lock"},
		{"swifturl", "Package.resolved", "Package.resolved"},
		{"github-actions", ".github/workflows/ci.yml", ".github/workflows/ci.yml"},
		{"cran", "renv.lock", "renv.lock"},
		{"hackage", "cabal.project.freeze", "cabal.project.freeze"},
		{"opam", "opam.locked", "opam.locked"},
		{"julia", "Manifest.toml", "Manifest.toml"},
	}
	for _, tc := range cases {
		root := t.TempDir()
		path := filepath.Join(root, filepath.FromSlash(tc.file))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		id, evidence, ok := Detect(root)
		if !ok || id != tc.id || evidence != tc.evidence {
			t.Fatalf("%s: got (%q, %q, %v), want (%q, %q, true)", tc.file, id, evidence, ok, tc.id, tc.evidence)
		}
	}
}

func TestDetectManifestFallbacksAndGlobs(t *testing.T) {
	cases := []struct {
		id       string
		files    []string
		evidence string
	}{
		{"npm", []string{"package.json"}, "package.json"},
		{"pypi", []string{"requirements-dev.txt"}, "requirements-dev.txt"},
		{"pypi", []string{"pyproject.toml"}, "pyproject.toml"},
		{"pypi", []string{"Pipfile"}, "Pipfile"},
		{"crates.io", []string{"Cargo.toml"}, "Cargo.toml"},
		{"rubygems", []string{"Gemfile"}, "Gemfile"},
		{"packagist", []string{"composer.json"}, "composer.json"},
		{"nuget", []string{"App.csproj"}, "App.csproj"},
		{"hex", []string{"mix.exs"}, "mix.exs"},
		{"pub", []string{"pubspec.yaml"}, "pubspec.yaml"},
		{"github-actions", []string{".github/workflows/release.yaml"}, ".github/workflows/release.yaml"},
		{"hackage", []string{"demo.cabal"}, "demo.cabal"},
		{"opam", []string{"demo.opam"}, "demo.opam"},
		{"julia", []string{"Project.toml"}, "Project.toml"},
	}
	for _, tc := range cases {
		root := t.TempDir()
		for _, name := range tc.files {
			path := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		id, evidence, ok := Detect(root)
		if !ok || id != tc.id || evidence != tc.evidence {
			t.Fatalf("%v: got (%q, %q, %v), want (%q, %q, true)", tc.files, id, evidence, ok, tc.id, tc.evidence)
		}
	}
}

func TestDetectPriority(t *testing.T) {
	cases := []struct {
		name     string
		files    []string
		id       string
		evidence string
	}{
		{
			name:  "lock file beats manifest in another ecosystem",
			files: []string{"pom.xml", "Cargo.lock"},
			id:    "crates.io", evidence: "Cargo.lock",
		},
		{
			name:  "lock file beats pypi requirement manifest",
			files: []string{"requirements.txt", "uv.lock"},
			id:    "pypi", evidence: "uv.lock",
		},
		{
			name:  "manifest order: npm before maven",
			files: []string{"pom.xml", "package.json"},
			id:    "npm", evidence: "package.json",
		},
		{
			name:  "npm lock file order",
			files: []string{"yarn.lock", "pnpm-lock.yaml", "package-lock.json"},
			id:    "npm", evidence: "package-lock.json",
		},
		{
			name:  "glob evidence is relative",
			files: []string{"demo.cabal", "pom.xml"},
			id:    "maven", evidence: "pom.xml",
		},
		{
			name:  "only hackage cabal",
			files: []string{"demo.cabal"},
			id:    "hackage", evidence: "demo.cabal",
		},
	}
	for _, tc := range cases {
		root := t.TempDir()
		for _, name := range tc.files {
			path := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		id, evidence, ok := Detect(root)
		if !ok || id != tc.id || evidence != tc.evidence {
			t.Fatalf("%s: got (%q, %q, %v), want (%q, %q, true)", tc.name, id, evidence, ok, tc.id, tc.evidence)
		}
	}
}

func TestDetectEmptyMissingAndNotDirectory(t *testing.T) {
	if id, evidence, ok := Detect(t.TempDir()); ok || id != "" || evidence != "" {
		t.Fatalf("empty dir: %q %q %v", id, evidence, ok)
	}
	if id, evidence, ok := Detect(filepath.Join(t.TempDir(), "missing")); ok || id != "" || evidence != "" {
		t.Fatalf("missing dir: %q %q %v", id, evidence, ok)
	}
	file := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if id, evidence, ok := Detect(file); ok || id != "" || evidence != "" {
		t.Fatalf("file path: %q %q %v", id, evidence, ok)
	}
}
