package ecosystem

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDetectCandidatesMultiAndOrder(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"pom.xml", "requirements.txt", "package.json", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := []Detection{
		{ID: "npm", Evidence: "package-lock.json"},
		{ID: "pypi", Evidence: "requirements.txt"},
		{ID: "maven", Evidence: "pom.xml"},
	}
	if got := DetectCandidates(root); !reflect.DeepEqual(got, want) {
		t.Fatalf("DetectCandidates = %+v, want %+v", got, want)
	}
	if id, evidence, ok := Detect(root); !ok || id != want[0].ID || evidence != want[0].Evidence {
		t.Fatalf("Detect = (%q, %q, %v), want first candidate", id, evidence, ok)
	}
}

func TestDetectCandidatesSingleAndEmpty(t *testing.T) {
	root := t.TempDir()
	write := func(name string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json") // unsupported manifest only
	if got := DetectCandidates(root); len(got) != 0 {
		t.Fatalf("unsupported-only candidates = %+v", got)
	}
	write("Cargo.lock")
	if got := DetectCandidates(root); !reflect.DeepEqual(got, []Detection{{ID: "crates.io", Evidence: "Cargo.lock"}}) {
		t.Fatalf("single candidate = %+v", got)
	}
	if got := DetectCandidates(filepath.Join(root, "missing")); len(got) != 0 {
		t.Fatalf("missing dir candidates = %+v", got)
	}
	if got := DetectCandidates(filepath.Join(root, "Cargo.lock")); len(got) != 0 {
		t.Fatalf("file root candidates = %+v", got)
	}
}

func TestDetectCandidatesGlobOrderAndDirectoryBoundary(t *testing.T) {
	root := t.TempDir()
	// A directory matching the glob is skipped; the sorted first regular file
	// matching *.opam.locked is chosen, and nested non-matches stay ignored.
	for _, dir := range []string{"a.opam.locked", ".github/workflows/nested"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"z.opam.locked", "b.opam.locked", ".github/workflows/nested/deep.yml", "ci.yml"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Workflows globs are non-recursive: nested deep.yml and root ci.yml do not match.
	want := []Detection{{ID: "opam", Evidence: "b.opam.locked"}}
	got := DetectCandidates(root)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DetectCandidates = %+v, want %+v", got, want)
	}
	if err := os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = DetectCandidates(root)
	if !reflect.DeepEqual(got, []Detection{{ID: "opam", Evidence: "b.opam.locked"}, {ID: "github-actions", Evidence: ".github/workflows/ci.yml"}}) {
		t.Fatalf("workflow glob candidates = %+v", got)
	}
}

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

func TestDetectSupportedSecondaryFilesAndGlobs(t *testing.T) {
	cases := []struct {
		id       string
		files    []string
		evidence string
	}{
		{"npm", []string{"pnpm-lock.yaml"}, "pnpm-lock.yaml"},
		{"pypi", []string{"pyproject.toml"}, "pyproject.toml"},
		{"nuget", []string{"packages.config"}, "packages.config"},
		{"github-actions", []string{".github/workflows/release.yaml"}, ".github/workflows/release.yaml"},
		{"opam", []string{"opam.lock"}, "opam.lock"},
		{"opam", []string{"demo.opam.locked"}, "demo.opam.locked"},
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

func TestDetectIgnoresUnsupportedFiles(t *testing.T) {
	unsupported := []string{
		"package.json", "yarn.lock", "requirements-dev.txt", "Pipfile", "Cargo.toml",
		"Gemfile", "composer.json", "App.csproj", "mix.exs", "pubspec.yaml",
		"demo.cabal", "demo.opam", "Project.toml",
	}
	for _, name := range unsupported {
		root := t.TempDir()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if id, evidence, ok := Detect(root); ok {
			t.Fatalf("unsupported %s detected as (%q, %q)", name, id, evidence)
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
			name:  "pypi requirements before uv.lock and pyproject.toml",
			files: []string{"pyproject.toml", "uv.lock", "requirements.txt"},
			id:    "pypi", evidence: "requirements.txt",
		},
		{
			name:  "pypi uv.lock before pyproject.toml",
			files: []string{"pyproject.toml", "uv.lock"},
			id:    "pypi", evidence: "uv.lock",
		},
		{
			name:  "unsupported manifest ignored in favor of supported lockfile",
			files: []string{"package.json", "Cargo.lock"},
			id:    "crates.io", evidence: "Cargo.lock",
		},
		{
			name:  "npm lock file order",
			files: []string{"yarn.lock", "pnpm-lock.yaml", "package-lock.json"},
			id:    "npm", evidence: "package-lock.json",
		},
		{
			name:  "opam descriptor order",
			files: []string{"opam.lock", "pkg.opam.locked", "opam.locked"},
			id:    "opam", evidence: "opam.locked",
		},
		{
			name:  "glob evidence is relative",
			files: []string{".github/workflows/release.yaml", "Cargo.toml"},
			id:    "github-actions", evidence: ".github/workflows/release.yaml",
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
