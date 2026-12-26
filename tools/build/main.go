// Command build builds the Windows GUI executable in bin/.
//
// The main package under cmd/sbom-impact is staged under obj/build-stage so
// windres can emit the resource object next to the package without writing
// generated files into the source tree. The staging directory is removed after
// the build.
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := findRoot()
	if err != nil {
		return err
	}
	packageDir := filepath.Join(root, "cmd", "sbom-impact")
	stage := filepath.Join(root, "obj", "build-stage")
	if err := os.RemoveAll(stage); err != nil {
		return err
	}
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	entries, err := os.ReadDir(packageDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "generate_") {
			continue
		}
		if err := copyFile(filepath.Join(packageDir, name), filepath.Join(stage, name)); err != nil {
			return err
		}
	}
	for _, name := range []string{"icon-256.png", "tray-32.png"} {
		src := filepath.Join(packageDir, "assets", "icon", name)
		dst := filepath.Join(stage, "assets", "icon", name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}
	}

	if err := runCommand(root, "windres",
		"-i", filepath.Join("cmd", "sbom-impact", "assets", "icon", "app.rc"),
		"-O", "coff",
		"-o", filepath.Join(stage, "rsrc_windows_amd64.syso"),
	); err != nil {
		return fmt.Errorf("windres: %w", err)
	}

	exe := filepath.Join(root, "bin", "sbom-impact.exe")
	if err := runCommand(root, "go", "build",
		"-trimpath",
		"-ldflags=-H=windowsgui",
		"-o", exe,
		"./obj/build-stage",
	); err != nil {
		return fmt.Errorf("go build: %w", err)
	}
	return nil
}

// findRoot walks up from the working directory (cmd/sbom-impact when invoked
// through go generate) to the module root.
func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", dir)
		}
		dir = parent
	}
}

func runCommand(dir string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
