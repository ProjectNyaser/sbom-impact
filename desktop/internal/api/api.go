// Package api serves the /api/v1 endpoints with the same JSON contract as the
// Python FastAPI backend.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"sbom-impact/desktop/internal/ecosystem"
	"sbom-impact/desktop/internal/report"
	"sbom-impact/desktop/internal/service"
	"sbom-impact/desktop/internal/store"
)

type Server struct {
	st *store.Store
}

func New(st *store.Store) *Server {
	return &Server{st: st}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeDetail(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

type validationError struct {
	Loc  []any  `json:"loc"`
	Msg  string `json:"msg"`
	Type string `json:"type"`
}

func writeValidation(w http.ResponseWriter, loc []any, msg, typ string) {
	writeJSON(w, 422, map[string]any{
		"detail": []validationError{{Loc: loc, Msg: msg, Type: typ}},
	})
}

func writeInternal(w http.ResponseWriter, err error) {
	writeDetail(w, http.StatusInternalServerError, err.Error())
}

func methodNotAllowed(w http.ResponseWriter) {
	writeDetail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/v1") {
		writeDetail(w, http.StatusNotFound, "Not Found")
		return
	}
	rest := strings.TrimPrefix(path, "/api/v1")

	switch {
	case rest == "/health":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	case rest == "/projects":
		switch r.Method {
		case http.MethodGet:
			s.listProjects(w)
		case http.MethodPost:
			s.createProject(w, r)
		default:
			methodNotAllowed(w)
		}

	case strings.HasPrefix(rest, "/projects/"):
		s.routeProject(w, r, strings.TrimPrefix(rest, "/projects/"))

	case rest == "/reports/impact":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s.impactReport(w, r)

	case strings.HasPrefix(rest, "/reports/vulns/"):
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		osvID := strings.TrimPrefix(rest, "/reports/vulns/")
		if osvID == "" || strings.Contains(osvID, "/") {
			writeDetail(w, http.StatusNotFound, "Not Found")
			return
		}
		s.vulnDetail(w, osvID)

	default:
		writeDetail(w, http.StatusNotFound, "Not Found")
	}
}

func parsePathID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

func (s *Server) routeProject(w http.ResponseWriter, r *http.Request, tail string) {
	if tail == "" || strings.HasSuffix(tail, "/") {
		writeDetail(w, http.StatusNotFound, "Not Found")
		return
	}
	segments := strings.Split(tail, "/")
	if len(segments) == 1 {
		id, ok := parsePathID(segments[0])
		if !ok {
			writeValidation(w, []any{"path", "project_id"}, "Input should be a valid integer", "int_parsing")
			return
		}
		if r.Method != http.MethodDelete {
			methodNotAllowed(w)
			return
		}
		s.deleteProject(w, id)
		return
	}
	if len(segments) == 2 {
		id, ok := parsePathID(segments[0])
		if !ok {
			writeValidation(w, []any{"path", "project_id"}, "Input should be a valid integer", "int_parsing")
			return
		}
		switch segments[1] {
		case "scan":
			if r.Method != http.MethodPost {
				methodNotAllowed(w)
				return
			}
			s.scanProject(w, id)
		case "snapshots":
			if r.Method != http.MethodGet {
				methodNotAllowed(w)
				return
			}
			s.listSnapshots(w, id)
		default:
			writeDetail(w, http.StatusNotFound, "Not Found")
		}
		return
	}
	writeDetail(w, http.StatusNotFound, "Not Found")
}

type projectCreate struct {
	Name      *string `json:"name"`
	Path      *string `json:"path"`
	Ecosystem *string `json:"ecosystem"`
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeValidation(w, []any{"body"}, "JSON decode error", "json_invalid")
		return
	}
	var payload projectCreate
	if err := json.Unmarshal(body, &payload); err != nil {
		writeValidation(w, []any{"body"}, "JSON decode error", "json_invalid")
		return
	}
	if payload.Path == nil {
		writeValidation(w, []any{"body", "path"}, "Field required", "missing")
		return
	}
	if payload.Ecosystem == nil {
		writeValidation(w, []any{"body", "ecosystem"}, "Field required", "missing")
		return
	}
	if *payload.Ecosystem == "" || ecosystem.Get(*payload.Ecosystem) == nil {
		writeValidation(w, []any{"body", "ecosystem"}, "不支持的生态："+*payload.Ecosystem, "literal_error")
		return
	}

	name := ""
	if payload.Name != nil {
		name = *payload.Name
	}
	project, err := service.CreateProject(s.st, service.CreateInput{
		Name:      name,
		Path:      *payload.Path,
		Ecosystem: *payload.Ecosystem,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrPathMissing):
			writeDetail(w, http.StatusBadRequest, "路径不存在")
		case errors.Is(err, service.ErrNotDir):
			writeDetail(w, http.StatusBadRequest, "路径不是目录")
		case errors.Is(err, service.ErrDuplicatePath):
			writeDetail(w, http.StatusConflict, "该项目路径已存在")
		default:
			writeInternal(w, err)
		}
		return
	}
	writeJSON(w, http.StatusCreated, project)
}

func (s *Server) listProjects(w http.ResponseWriter) {
	items, err := s.st.ListProjects()
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) deleteProject(w http.ResponseWriter, id int64) {
	deleted, err := s.st.DeleteProject(id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if !deleted {
		writeDetail(w, http.StatusNotFound, "项目不存在")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type scanResult struct {
	SnapshotID     int64   `json:"snapshot_id"`
	Status         string  `json:"status"`
	ComponentCount int     `json:"component_count"`
	VulnCount      int     `json:"vuln_count"`
	Error          *string `json:"error"`
	Warning        *string `json:"warning"`
}

func (s *Server) scanProject(w http.ResponseWriter, id int64) {
	result, err := service.ScanProject(s.st, id)
	if err != nil {
		if errors.Is(err, service.ErrProjectNotFound) {
			writeDetail(w, http.StatusNotFound, "项目不存在")
			return
		}
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, scanResult{
		SnapshotID:     result.SnapshotID,
		Status:         result.Status,
		ComponentCount: result.ComponentCount,
		VulnCount:      result.VulnCount,
		Error:          result.Error,
		Warning:        result.Warning,
	})
}

func (s *Server) listSnapshots(w http.ResponseWriter, id int64) {
	project, err := s.st.GetProject(id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if project == nil {
		writeDetail(w, http.StatusNotFound, "项目不存在")
		return
	}
	items, err := s.st.ListSnapshots(id)
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func optionalQuery(r *http.Request, key string) *string {
	values, ok := r.URL.Query()[key]
	if !ok || len(values) == 0 {
		return nil
	}
	value := values[0]
	if value == "" {
		return nil
	}
	return &value
}

func (s *Server) impactReport(w http.ResponseWriter, r *http.Request) {
	filters := report.Filters{
		Severity:  optionalQuery(r, "severity"),
		OsvID:     optionalQuery(r, "osv_id"),
		Component: optionalQuery(r, "component"),
	}
	if values, ok := r.URL.Query()["project_id"]; ok {
		raw := ""
		if len(values) > 0 {
			raw = values[0]
		}
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeValidation(w, []any{"query", "project_id"}, "Input should be a valid integer", "int_parsing")
			return
		}
		filters.ProjectID = &parsed
	}
	result, err := report.ImpactReport(s.st, filters)
	if err != nil {
		writeInternal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) vulnDetail(w http.ResponseWriter, osvID string) {
	detail, err := report.VulnDetail(s.st, osvID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if detail == nil {
		writeDetail(w, http.StatusNotFound, "漏洞不存在")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}
