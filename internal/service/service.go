// Package service holds the project operations shared by the HTTP API and the
// native UI: add a project, scan it, delete it.
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sbom-impact/internal/ecosystem"
	"sbom-impact/internal/osv"
	"sbom-impact/internal/sbom"
	"sbom-impact/internal/store"
)

var (
	ErrPathMissing     = errors.New("路径不存在")
	ErrNotDir          = errors.New("路径不是目录")
	ErrDuplicatePath   = errors.New("该路径与生态已存在")
	ErrProjectNotFound = errors.New("项目不存在")
)

const MissingOSVWarning = "该生态的漏洞库未准备，请到「漏洞库」页一键更新或运行 index update；本次未执行漏洞匹配"

type CreateInput struct {
	Name      string
	Path      string
	Ecosystem string
}

// CreateProject validates the local path, resolves it, rejects duplicates and
// inserts the project.
func CreateProject(st *store.Store, in CreateInput) (store.Project, error) {
	if ecosystem.Get(in.Ecosystem) == nil {
		return store.Project{}, fmt.Errorf("不支持的生态：%s", in.Ecosystem)
	}
	rawPath := strings.TrimSpace(in.Path)
	if rawPath == "" {
		return store.Project{}, ErrPathMissing
	}
	info, err := os.Stat(rawPath)
	if err != nil {
		return store.Project{}, ErrPathMissing
	}
	if !info.IsDir() {
		return store.Project{}, ErrNotDir
	}
	resolved, err := filepath.Abs(rawPath)
	if err != nil {
		resolved = rawPath
	}
	if real, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = real
	}
	existing, err := st.GetProjectByPathEcosystem(resolved, in.Ecosystem)
	if err != nil {
		return store.Project{}, err
	}
	if existing != nil {
		return store.Project{}, ErrDuplicatePath
	}
	candidates := ecosystem.DetectCandidates(resolved)
	if len(candidates) == 0 {
		return store.Project{}, errors.New("未找到支持的依赖声明文件，无法扫描")
	}
	matched := false
	for _, candidate := range candidates {
		if candidate.ID == in.Ecosystem {
			matched = true
			break
		}
	}
	if !matched {
		return store.Project{}, fmt.Errorf("生态 %s 未找到受支持的依赖声明文件", in.Ecosystem)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		base := filepath.Base(filepath.Clean(rawPath))
		if base == "." || base == "" || base == string(filepath.Separator) {
			name = resolved
		} else {
			name = base
		}
	}
	project, err := st.CreateProject(name, resolved, in.Ecosystem)
	if errors.Is(err, store.ErrDuplicatePath) {
		return store.Project{}, ErrDuplicatePath
	}
	return project, err
}

type ScanResult struct {
	Status         string
	ComponentCount int
	VulnCount      int
	Error          *string
	Warning        *string
}

// Fingerprint returns the change-detection fingerprint of a project: a sha256
// hex digest over its existing lockfiles and the stamp of its ecosystem's OSV
// database. sourceHash is "" when the ecosystem is unknown or no lockfile
// exists; osvStamp is "" when the OSV database is missing or unreadable.
func Fingerprint(project store.Project) (sourceHash, osvStamp string) {
	return LockfileHash(project), osv.DataStamp(project.Ecosystem)
}

// LockfileHash returns just the source half of Fingerprint: the sha256 over
// the ecosystem lockfiles. Automation pairs it with one cached DataStamp per
// ecosystem instead of reopening each OSV database for every project.
func LockfileHash(project store.Project) string {
	return lockfilesHash(project)
}

func lockfilesHash(project store.Project) string {
	eco := ecosystem.Get(project.Ecosystem)
	if eco == nil || strings.TrimSpace(project.Path) == "" {
		return ""
	}
	type lockfile struct {
		rel  string
		full string
	}
	seen := map[string]bool{}
	files := []lockfile{}
	for _, pattern := range eco.Lockfiles() {
		full := filepath.Join(project.Path, filepath.FromSlash(pattern))
		matches := []string{}
		if strings.ContainsAny(pattern, "*?[") {
			globbed, err := filepath.Glob(full)
			if err != nil {
				return ""
			}
			matches = globbed
		} else if _, err := os.Stat(full); err == nil {
			matches = []string{full}
		}
		for _, match := range matches {
			info, err := os.Stat(match)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			rel, err := filepath.Rel(project.Path, match)
			if err != nil {
				continue
			}
			rel = filepath.ToSlash(rel)
			if seen[rel] {
				continue
			}
			seen[rel] = true
			files = append(files, lockfile{rel: rel, full: match})
		}
	}
	if len(files) == 0 {
		return ""
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	hashed := 0
	for _, file := range files {
		raw, err := os.ReadFile(file.full)
		if err != nil {
			continue
		}
		h.Write([]byte(file.rel))
		h.Write([]byte{0})
		h.Write(raw)
		h.Write([]byte{0})
		hashed++
	}
	if hashed == 0 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ScanProject parses the project's lockfile, matches components against the
// local per-ecosystem OSV databases and stores the result as the project's
// current state. A successful scan replaces the stored hits; a parse failure
// only records the failed attempt and keeps the previous result.
func ScanProject(st *store.Store, projectID int64) (ScanResult, error) {
	project, err := st.GetProject(projectID)
	if err != nil {
		return ScanResult{}, err
	}
	if project == nil {
		return ScanResult{}, ErrProjectNotFound
	}
	sourceHash, osvStamp := Fingerprint(*project)
	components, parseErr := sbom.ParseComponents(project.Path, project.Ecosystem)
	if parseErr != nil {
		message := parseErr.Error()
		if err := st.SaveScanFailure(project.ID, message, sourceHash, osvStamp); err != nil {
			return ScanResult{}, err
		}
		return ScanResult{Status: store.StatusFailed, Error: &message}, nil
	}

	var warning *string
	hits := []osv.Hit{}
	if osv.DataAvailable(project.Ecosystem) {
		hits, err = osv.MatchComponents(components)
		if err != nil {
			return ScanResult{}, err
		}
	} else {
		text := MissingOSVWarning
		warning = &text
	}

	hitInputs := make([]store.HitInput, 0, len(hits))
	for _, hit := range hits {
		summary := hit.Summary
		severity := hit.Severity
		hitInputs = append(hitInputs, store.HitInput{
			ComponentName:    hit.ComponentName,
			ComponentVersion: hit.ComponentVersion,
			Ecosystem:        hit.Ecosystem,
			OsvID:            hit.OsvID,
			Summary:          &summary,
			Severity:         &severity,
			FixedVersion:     hit.FixedVersion,
			OsvURL:           hit.OsvURL,
		})
	}
	if err := st.SaveScanSuccess(project.ID, len(components), sourceHash, osvStamp, hitInputs); err != nil {
		return ScanResult{}, err
	}
	return ScanResult{
		Status:         store.StatusSuccess,
		ComponentCount: len(components),
		VulnCount:      len(hits),
		Warning:        warning,
	}, nil
}
