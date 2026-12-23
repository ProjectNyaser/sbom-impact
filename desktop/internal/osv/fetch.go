package osv

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"sbom-impact/desktop/internal/ecosystem"
)

// OSVDownloadBase is the public OSV per-ecosystem archive bucket.
const OSVDownloadBase = "https://osv-vulnerabilities.storage.googleapis.com"

// FetchOptions configures downloading one ecosystem's all.zip.
type FetchOptions struct {
	SnapshotDir string
	BaseURL     string
	Client      *http.Client
	Out         io.Writer
	// Progress, when set, is called periodically with downloaded and total
	// bytes (total is -1 when Content-Length is unknown).
	Progress func(downloaded, total int64)
}

// FetchStats reports one completed fetch.
type FetchStats struct {
	Ecosystem string
	URL       string
	Dir       string
	Files     int
	Bytes     int64
}

// FetchURL returns the OSV all.zip URL of an ecosystem.
func FetchURL(baseURL, ecosystemID string) (string, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return "", fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	base := strings.TrimRight(baseURL, "/")
	if base == "" {
		base = OSVDownloadBase
	}
	return base + "/" + url.PathEscape(eco.OSVName()) + "/all.zip", nil
}

// FetchEcosystem downloads all.zip into a temporary file, extracts its .json
// entries safely into <SnapshotDir>/<OSVName>/ and replaces any old snapshot
// directory after the extraction succeeded.
func FetchEcosystem(ecosystemID string, opts FetchOptions) (FetchStats, error) {
	eco := ecosystem.Get(ecosystemID)
	if eco == nil {
		return FetchStats{}, fmt.Errorf("unsupported ecosystem: %s", ecosystemID)
	}
	fetchURL, err := FetchURL(opts.BaseURL, ecosystemID)
	if err != nil {
		return FetchStats{}, err
	}
	snapshotDir := opts.SnapshotDir
	if snapshotDir == "" {
		snapshotDir = SnapshotRoot()
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	client := opts.Client
	if client == nil {
		client = http.DefaultClient
	}

	fmt.Fprintf(out, "[%s] downloading %s\n", ecosystemID, fetchURL)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fetchURL, nil)
	if err != nil {
		return FetchStats{}, err
	}
	req.Header.Set("User-Agent", "sbom-impact")
	resp, err := client.Do(req)
	if err != nil {
		return FetchStats{}, fmt.Errorf("download %s: %w", fetchURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FetchStats{}, fmt.Errorf("download %s: HTTP %d", fetchURL, resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "sbom-impact-osv-*.zip")
	if err != nil {
		return FetchStats{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	pw := &progressWriter{out: out, eco: ecosystemID, total: resp.ContentLength, progress: opts.Progress}
	written, copyErr := io.Copy(io.MultiWriter(tmp, pw), resp.Body)
	closeErr := tmp.Close()
	if copyErr != nil {
		return FetchStats{}, fmt.Errorf("download %s: %w", fetchURL, copyErr)
	}
	if closeErr != nil {
		return FetchStats{}, closeErr
	}
	pw.finish(written)

	files, err := extractOSVZip(tmpPath, snapshotDir, eco.OSVName())
	if err != nil {
		return FetchStats{}, err
	}
	dir := filepath.Join(snapshotDir, eco.OSVName())
	fmt.Fprintf(out, "[%s] %d files, %.1f MB -> %s\n", ecosystemID, files, float64(written)/(1024*1024), dir)
	return FetchStats{Ecosystem: ecosystemID, URL: fetchURL, Dir: dir, Files: files, Bytes: written}, nil
}

type progressWriter struct {
	out            io.Writer
	eco            string
	total          int64
	written        int64
	nextPrint      int64
	progress       func(downloaded, total int64)
	nextProgressAt int64
	printedTotal   bool
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n := len(b)
	p.written += int64(n)
	if p.nextPrint == 0 {
		p.nextPrint = 1
	}
	step := int64(1 << 20)
	if p.total > 0 {
		if part := p.total / 10; part > step {
			step = part
		}
	}
	if p.nextProgressAt == 0 {
		p.nextProgressAt = step
	}
	if p.progress != nil && p.written >= p.nextProgressAt {
		p.progress(p.written, p.total)
		p.nextProgressAt = p.written + step
	}
	threshold := p.nextPrint
	if p.total > 0 {
		// Report at every 10% step (at least 64 KiB apart).
		step = p.total / 10
		if step < 64*1024 {
			step = 64 * 1024
		}
		if p.written >= threshold && (p.written-threshold >= step || p.written >= p.total) {
			fmt.Fprintf(p.out, "[%s] %3.0f%% %.1f / %.1f MB\n", p.eco, 100*float64(p.written)/float64(p.total), float64(p.written)/(1024*1024), float64(p.total)/(1024*1024))
			p.nextPrint = p.written + 1
			if p.written >= p.total {
				p.printedTotal = true
			}
		}
	} else if p.written >= threshold {
		fmt.Fprintf(p.out, "[%s] %.1f MB\n", p.eco, float64(p.written)/(1024*1024))
		p.nextPrint = p.written + 10*1024*1024
	}
	return n, nil
}

func (p *progressWriter) finish(written int64) {
	if p.total > 0 && !p.printedTotal {
		fmt.Fprintf(p.out, "[%s] %3.0f%% %.1f / %.1f MB\n", p.eco, 100.0, float64(written)/(1024*1024), float64(p.total)/(1024*1024))
	}
	if p.progress != nil {
		p.progress(written, p.total)
	}
}

// extractOSVZip validates every zip entry name, extracts .json files into a
// staging directory and swaps it into <snapshotDir>/<osvName>.
func extractOSVZip(zipPath, snapshotDir, osvName string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	type entry struct {
		file *zip.File
		rel  string
	}
	entries := make([]entry, 0, len(zr.File))
	for _, f := range zr.File {
		rel, err := safeZipPath(f.Name)
		if err != nil {
			return 0, err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(rel), ".json") {
			continue
		}
		entries = append(entries, entry{file: f, rel: rel})
	}
	if len(entries) == 0 {
		return 0, fmt.Errorf("zip contains no .json files")
	}
	if err := os.MkdirAll(snapshotDir, 0o755); err != nil {
		return 0, err
	}
	staging, err := os.MkdirTemp(snapshotDir, ".osv-fetch-*")
	if err != nil {
		return 0, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(staging)
		}
	}()

	written := 0
	for _, e := range entries {
		target := filepath.Join(staging, filepath.FromSlash(e.rel))
		within, err := isWithin(staging, target)
		if err != nil || !within {
			return 0, fmt.Errorf("unsafe zip entry: %s", e.file.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return 0, err
		}
		rc, err := e.file.Open()
		if err != nil {
			return 0, err
		}
		dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return 0, err
		}
		_, copyErr := io.Copy(dst, rc)
		rc.Close()
		closeErr := dst.Close()
		if copyErr != nil {
			return 0, copyErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		written++
	}

	targetDir := filepath.Join(snapshotDir, osvName)
	if err := os.RemoveAll(targetDir); err != nil {
		return 0, err
	}
	if err := renameWithRetry(staging, targetDir); err != nil {
		return 0, err
	}
	keep = true
	return written, nil
}

// renameWithRetry copes with transient Windows sharing violations right after
// files inside the staging directory were closed (antivirus/indexer scans).
func renameWithRetry(oldPath, newPath string) error {
	var err error
	for i := 0; i < 8; i++ {
		if err = os.Rename(oldPath, newPath); err == nil {
			return nil
		}
		time.Sleep(time.Duration(20*(i+1)) * time.Millisecond)
	}
	return err
}

// safeZipPath rejects absolute paths, drive-qualified paths, backslash
// traversal and any path containing a ".." segment.
func safeZipPath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("unsafe zip entry: %q", name)
	}
	normalized := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(normalized, "/") || path.IsAbs(normalized) || filepath.IsAbs(name) {
		return "", fmt.Errorf("unsafe zip entry: %s", name)
	}
	if len(normalized) >= 2 && normalized[1] == ':' {
		return "", fmt.Errorf("unsafe zip entry: %s", name)
	}
	for _, segment := range strings.Split(normalized, "/") {
		if segment == ".." {
			return "", fmt.Errorf("unsafe zip entry: %s", name)
		}
	}
	cleaned := path.Clean(normalized)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("unsafe zip entry: %s", name)
	}
	return cleaned, nil
}

func isWithin(base, target string) (bool, error) {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false, err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false, nil
	}
	return true, nil
}
