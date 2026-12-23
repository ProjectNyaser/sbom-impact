package osv

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"sbom-impact/desktop/internal/ecosystem"
)

// OSVDownloadBase is the public OSV per-ecosystem archive bucket.
const OSVDownloadBase = "https://osv-vulnerabilities.storage.googleapis.com"

func allZipURL(baseURL, ecosystemID string) (string, error) {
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

// downloadAllZip streams one ecosystem's all.zip into a temporary file and
// reports progress. The caller removes the returned path.
func downloadAllZip(ecosystemID, baseURL string, client *http.Client, out io.Writer, progress func(downloaded, total int64)) (string, int64, error) {
	fetchURL, err := allZipURL(baseURL, ecosystemID)
	if err != nil {
		return "", 0, err
	}
	if out == nil {
		out = io.Discard
	}
	if client == nil {
		client = http.DefaultClient
	}
	fmt.Fprintf(out, "[%s] downloading %s\n", ecosystemID, fetchURL)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fetchURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "sbom-impact")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("download %s: %w", fetchURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download %s: HTTP %d", fetchURL, resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "sbom-impact-osv-*.zip")
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	pw := &progressWriter{out: out, eco: ecosystemID, total: resp.ContentLength, progress: progress}
	written, copyErr := io.Copy(io.MultiWriter(tmp, pw), resp.Body)
	closeErr := tmp.Close()
	if copyErr != nil {
		return "", 0, fmt.Errorf("download %s: %w", fetchURL, copyErr)
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	pw.finish(written)
	keep = true
	return tmpPath, written, nil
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
