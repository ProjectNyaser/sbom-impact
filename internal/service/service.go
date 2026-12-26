// Package service holds the project operations shared by the native UI and
// the resident automation service: add a project, scan it, scan one ecosystem.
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
	ErrDuplicatePath   = errors.New("该项目路径已存在")
	ErrProjectNotFound = errors.New("项目不存在")
)

const MissingOSVWarning = "该生态的漏洞库未准备，请到「漏洞库」页一键更新或运行 index update；本次未执行漏洞匹配"

type CreateInput struct {
	Name string
	Path string
}

// CreateProject validates and resolves the local directory, detects all
// supported ecosystems and inserts one project with every detected ecosystem.
func CreateProject(st *store.Store, in CreateInput) (store.Project, error) {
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
	existing, err := st.GetProjectByPath(resolved)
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
	ecosystemIDs := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		ecosystemIDs = append(ecosystemIDs, candidate.ID)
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
	project, err := st.CreateProject(name, resolved, ecosystemIDs)
	if errors.Is(err, store.ErrDuplicatePath) {
		return store.Project{}, ErrDuplicatePath
	}
	return project, err
}

// SyncProjectEcosystems detects supported ecosystems in the project directory
// and attaches any ecosystem that is not recorded yet. Existing ecosystems are
// left untouched, including ones whose dependency file disappeared, so their
// last successful results stay available until a scan records the failure.
func SyncProjectEcosystems(st *store.Store, projectID int64) ([]string, error) {
	project, err := st.GetProject(projectID)
	if err != nil {
		return nil, err
	}
	if project == nil {
		return nil, ErrProjectNotFound
	}
	candidates := ecosystem.DetectCandidates(project.Path)
	if len(candidates) == 0 {
		return nil, nil
	}
	states, err := st.ListProjectEcosystems(project.ID)
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(states))
	for _, state := range states {
		have[state.Ecosystem] = true
	}
	added := []string{}
	for _, candidate := range candidates {
		if have[candidate.ID] {
			continue
		}
		inserted, err := st.AddProjectEcosystem(project.ID, candidate.ID)
		if err != nil {
			return added, err
		}
		if inserted {
			have[candidate.ID] = true
			added = append(added, candidate.ID)
		}
	}
	return added, nil
}

type ScanResult struct {
	Status         string  `json:"status"`
	ComponentCount int     `json:"component_count"`
	VulnCount      int     `json:"vuln_count"`
	Error          *string `json:"error"`
	Warning        *string `json:"warning"`
}

// Fingerprint returns the source lockfile hash and the ecosystem's OSV stamp.
func Fingerprint(project store.Project, ecosystemID string) (sourceHash, osvStamp string) {
	return LockfileHash(project, ecosystemID), osv.DataStamp(ecosystemID)
}

// LockfileHash computes the sha256 over the ecosystem's lockfiles in project.
func LockfileHash(project store.Project, ecosystemID string) string {
	return lockfilesHash(project.Path, ecosystemID)
}

func lockfilesHash(root, ecosystemID string) string {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil || strings.TrimSpace(root) == "" {
		return ""
	}
	type lockfile struct {
		rel  string
		full string
	}
	seen := map[string]bool{}
	files := []lockfile{}
	for _, pattern := range eco.Lockfiles() {
		full := filepath.Join(root, filepath.FromSlash(pattern))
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
			rel, err := filepath.Rel(root, match)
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

// ScanProject scans every ecosystem attached to the project independently and
// aggregates their results. A failure in one ecosystem does not stop the rest.
func ScanProject(st *store.Store, projectID int64) (ScanResult, error) {
	project, err := st.GetProject(projectID)
	if err != nil {
		return ScanResult{}, err
	}
	if project == nil {
		return ScanResult{}, ErrProjectNotFound
	}
	if _, err := SyncProjectEcosystems(st, projectID); err != nil {
		return ScanResult{}, err
	}
	states, err := st.ListProjectEcosystems(projectID)
	if err != nil {
		return ScanResult{}, err
	}
	result := ScanResult{Status: store.StatusSuccess}
	var failures []string
	warningSet := map[string]bool{}
	var warnings []string
	for _, state := range states {
		ecoResult, scanErr := ScanProjectEcosystem(st, projectID, state.Ecosystem)
		if scanErr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", state.Ecosystem, scanErr))
			result.Status = store.StatusFailed
			continue
		}
		if ecoResult.Status == store.StatusFailed {
			result.Status = store.StatusFailed
			if ecoResult.Error != nil && *ecoResult.Error != "" {
				failures = append(failures, *ecoResult.Error)
			}
			continue
		}
		result.ComponentCount += ecoResult.ComponentCount
		result.VulnCount += ecoResult.VulnCount
		if ecoResult.Warning != nil && *ecoResult.Warning != "" && !warningSet[*ecoResult.Warning] {
			warningSet[*ecoResult.Warning] = true
			warnings = append(warnings, *ecoResult.Warning)
		}
	}
	if len(failures) > 0 {
		message := strings.Join(failures, "; ")
		result.Error = &message
	}
	if len(warnings) > 0 {
		warning := strings.Join(warnings, "；")
		result.Warning = &warning
	}
	return result, nil
}

// ScanProjectEcosystem scans one ecosystem of a project. A failed parse stores
// only that ecosystem's failure state and fingerprints, keeping its last
// successful hits and all other ecosystems' hits intact.
func ScanProjectEcosystem(st *store.Store, projectID int64, ecosystemID string) (ScanResult, error) {
	project, err := st.GetProject(projectID)
	if err != nil {
		return ScanResult{}, err
	}
	if project == nil {
		return ScanResult{}, ErrProjectNotFound
	}
	if ecosystem.Get(ecosystemID) == nil {
		message := fmt.Sprintf("不支持的生态：%s", ecosystemID)
		return ScanResult{Status: store.StatusFailed, Error: &message}, fmt.Errorf("%s", message)
	}
	sourceHash, osvStamp := Fingerprint(*project, ecosystemID)
	components, parseErr := sbom.ParseComponents(project.Path, ecosystemID)
	if parseErr != nil {
		message := parseErr.Error()
		if err := st.SaveScanFailure(project.ID, ecosystemID, message, sourceHash, osvStamp); err != nil {
			return ScanResult{}, err
		}
		return ScanResult{Status: store.StatusFailed, Error: &message}, nil
	}

	var warning *string
	hits := []osv.Hit{}
	if osv.DataAvailable(ecosystemID) {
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
	if err := st.SaveScanSuccess(project.ID, ecosystemID, len(components), sourceHash, osvStamp, hitInputs); err != nil {
		return ScanResult{}, err
	}
	return ScanResult{
		Status:         store.StatusSuccess,
		ComponentCount: len(components),
		VulnCount:      len(hits),
		Warning:        warning,
	}, nil
}
