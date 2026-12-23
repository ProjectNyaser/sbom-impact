// Package service holds the project operations shared by the HTTP API and the
// native UI: add a project, scan it, delete it.
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/osv"
	"sbom-impact/desktop/internal/sbom"
	"sbom-impact/desktop/internal/store"
)

var (
	ErrPathMissing     = errors.New("路径不存在")
	ErrNotDir          = errors.New("路径不是目录")
	ErrDuplicatePath   = errors.New("该项目路径已存在")
	ErrProjectNotFound = errors.New("项目不存在")
)

const MissingOSVWarning = "该生态的本地 OSV 快照/索引未准备，请运行 index fetch 下载快照并用 index 构建索引；本次未执行漏洞匹配"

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
	existing, err := st.GetProjectByPath(resolved)
	if err != nil {
		return store.Project{}, err
	}
	if existing != nil {
		return store.Project{}, ErrDuplicatePath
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
	SnapshotID     int64
	Status         string
	ComponentCount int
	VulnCount      int
	Error          *string
	Warning        *string
}

// ScanProject parses the project's lockfile, matches components against the
// local OSV snapshot and stores a new snapshot with its hits.
func ScanProject(st *store.Store, projectID int64) (ScanResult, error) {
	project, err := st.GetProject(projectID)
	if err != nil {
		return ScanResult{}, err
	}
	if project == nil {
		return ScanResult{}, ErrProjectNotFound
	}
	components, parseErr := sbom.ParseComponents(project.Path, project.Ecosystem)
	if parseErr != nil {
		message := parseErr.Error()
		snapshot, err := st.CreateSnapshot(project.ID, "failed", []byte("[]"), 0, &message)
		if err != nil {
			return ScanResult{}, err
		}
		return ScanResult{SnapshotID: snapshot.ID, Status: "failed", Error: &message}, nil
	}

	var warning *string
	hits := []osv.Hit{}
	if osv.SnapshotAvailable(project.Ecosystem) {
		hits, err = osv.MatchComponents(components)
		if err != nil {
			return ScanResult{}, err
		}
	} else {
		text := MissingOSVWarning
		warning = &text
	}

	payload, err := json.Marshal(components)
	if err != nil {
		return ScanResult{}, err
	}
	snapshot, err := st.CreateSnapshot(project.ID, "success", payload, len(components), nil)
	if err != nil {
		return ScanResult{}, err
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
	if _, err := st.AddHits(snapshot.ID, hitInputs); err != nil {
		return ScanResult{}, err
	}
	return ScanResult{
		SnapshotID:     snapshot.ID,
		Status:         "success",
		ComponentCount: len(components),
		VulnCount:      len(hits),
		Warning:        warning,
	}, nil
}
