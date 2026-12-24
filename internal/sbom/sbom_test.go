package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func names(components []Component) map[string]bool {
	out := map[string]bool{}
	for _, c := range components {
		out[c.Name+"@"+c.Version] = true
	}
	return out
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPackageLockV3ReadsPackagesAndSkipsLinks(t *testing.T) {
	dir := t.TempDir()
	lock := map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]any{
			"":                                  map[string]any{"name": "root", "version": "1.0.0"},
			"node_modules/lodash":               map[string]any{"version": "4.17.21"},
			"node_modules/@vue/server-renderer": map[string]any{"version": "3.5.41"},
			"node_modules/a/node_modules/b":     map[string]any{"version": "2.0.0"},
			"node_modules/local":                map[string]any{"link": true},
		},
	}
	raw, _ := json.Marshal(lock)
	writeFile(t, dir, "package-lock.json", string(raw))

	components, err := ParseComponents(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	want := map[string]bool{
		"lodash@4.17.21":              true,
		"@vue/server-renderer@3.5.41": true,
		"b@2.0.0":                     true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("missing %s in %v", k, got)
		}
	}
	for _, c := range components {
		if c.Name == "lodash" {
			if c.Ecosystem != "npm" || c.PURL != "pkg:npm/lodash@4.17.21" || c.Type != "library" {
				t.Fatalf("unexpected component: %+v", c)
			}
		}
	}
}

func TestPackageLockV1WalksNestedDependencies(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{
		"lockfileVersion": 1,
		"dependencies": {
			"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
			"c": {"version": "3.0.0"}
		}
	}`)
	components, err := ParseComponents(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	for _, key := range []string{"a@1.0.0", "b@2.0.0", "c@3.0.0"} {
		if !got[key] {
			t.Fatalf("missing %s in %v", key, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
}

func TestPnpmLockV9SnapshotsWithPeerSuffix(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pnpm-lock.yaml", `lockfileVersion: '9.0'
packages:
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-x}
  lodash@4.17.21:
    resolution: {integrity: sha512-y}
snapshots:
  '@babel/core@7.24.0':
    dependencies:
      lodash: 4.17.21
  '@vue/server-renderer@3.5.41(vue@3.5.41)':
    dependencies:
      vue: 3.5.41
`)
	components, err := ParseComponents(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	want := []string{"@babel/core@7.24.0", "lodash@4.17.21", "@vue/server-renderer@3.5.41"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, key := range want {
		if !got[key] {
			t.Fatalf("missing %s in %v", key, got)
		}
	}
}

func TestPnpmLockV6SlashKeys(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pnpm-lock.yaml", `lockfileVersion: 6.0
packages:
  /@babel/core/7.24.0:
    resolution: {integrity: sha512-x}
  /lodash/4.17.21:
    resolution: {integrity: sha512-y}
`)
	components, err := ParseComponents(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	if !got["@babel/core@7.24.0"] || !got["lodash@4.17.21"] || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestPnpmLockWithoutEntriesRaises(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	_, err := ParseComponents(dir, "npm")
	if err == nil || !strings.Contains(err.Error(), "pnpm-lock.yaml") {
		t.Fatalf("expected pnpm-lock.yaml error, got %v", err)
	}
}

func TestRequirementsKeepsOnlyExactPins(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", strings.Join([]string{
		"# comment",
		"flask==3.0.3",
		"requests>=2.31",
		"uvicorn[standard]==0.30.1  # inline comment",
		"click==8.1.7; python_version >= '3.8'",
		"-r base.txt",
		"git+https://example.com/repo.git",
		"pkg @ https://example.com/pkg.whl",
	}, "\n"))
	components, err := ParseComponents(dir, "pypi")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	if len(got) != 3 || !got["flask@3.0.3"] || !got["uvicorn@0.30.1"] || !got["click@8.1.7"] {
		t.Fatalf("got %v", got)
	}
	for _, c := range components {
		if c.Ecosystem != "pypi" || !strings.HasPrefix(c.PURL, "pkg:pypi/") {
			t.Fatalf("unexpected component: %+v", c)
		}
	}
}

func TestUnpinnedRequirementsRaiseClearError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", "flask>=3.0\nflask-cors>=4.0\n")
	_, err := ParseComponents(dir, "pypi")
	if err == nil || !strings.Contains(err.Error(), "name==version") {
		t.Fatalf("expected name==version error, got %v", err)
	}
}

func TestUVLockSkipsEditableAndVirtual(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "uv.lock", `version = 1
[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "fastapi"
version = "0.115.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "local-pkg"
version = "0.2.0"
source = { editable = "." }
`)
	components, err := ParseComponents(dir, "pypi")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	if len(got) != 1 || !got["fastapi@0.115.0"] {
		t.Fatalf("got %v", got)
	}
}

func TestPyprojectReadsExactPinsOnly(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pyproject.toml", `[project]
name = "demo"
version = "0.1.0"
dependencies = [
  "fastapi==0.115.0",
  "uvicorn>=0.30",
  "pydantic[email]==2.9.0",
]

[tool.poetry.dependencies]
python = "^3.11"
requests = "==2.31.0"
`)
	components, err := ParseComponents(dir, "pypi")
	if err != nil {
		t.Fatal(err)
	}
	got := names(components)
	if len(got) != 3 || !got["fastapi@0.115.0"] || !got["pydantic@2.9.0"] || !got["requests@2.31.0"] {
		t.Fatalf("got %v", got)
	}
}

func TestMissingFilesAndMissingPath(t *testing.T) {
	dir := t.TempDir()
	if _, err := ParseComponents(dir, "npm"); err == nil || !strings.Contains(err.Error(), "未找到") {
		t.Fatalf("npm: %v", err)
	}
	if _, err := ParseComponents(dir, "pypi"); err == nil || !strings.Contains(err.Error(), "未找到") {
		t.Fatalf("pypi: %v", err)
	}
	if _, err := ParseComponents(filepath.Join(dir, "nope"), "npm"); err == nil || !strings.Contains(err.Error(), "路径不存在") {
		t.Fatalf("missing path: %v", err)
	}
	if _, err := ParseComponents(dir, "cargo"); err == nil || !strings.Contains(err.Error(), "不支持的生态") {
		t.Fatalf("ecosystem: %v", err)
	}
}

func TestBrokenJSONRaisesParseError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", "{not json")
	_, err := ParseComponents(dir, "npm")
	if err == nil || !strings.Contains(err.Error(), "package-lock.json 解析失败") {
		t.Fatalf("got %v", err)
	}
}
