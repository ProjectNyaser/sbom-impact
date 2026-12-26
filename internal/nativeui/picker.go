package nativeui

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/ecosystem"
)

func (a *App) initPickerHooks() {
	a.pickDirFn = defaultPickDir
	a.detectFn = ecosystem.DetectCandidates
}

func defaultPickDir() (string, error) {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Directory:   true,
		Title:       "选择项目文件夹",
		ButtonLabel: "选择",
	})
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", nil
	}
	return paths[0], nil
}

// startPickDir opens the folder dialog off the UI thread. While it is open the
// button stays disabled; cancelling leaves the form untouched.
func (a *App) startPickDir(c *ui.Context) {
	if a.closed || a.pickBusy.Peek() {
		return
	}
	a.pickBusy.Set(true)
	go func() {
		path, err := a.pickDirFn()
		c.Post(func() {
			if a.closed {
				return
			}
			a.pickBusy.Set(false)
			if err != nil {
				a.formError.Set(err.Error())
				return
			}
			path = strings.TrimSpace(path)
			if path == "" {
				return
			}
			a.formError.Set("")
			a.lastDetectPath = ""
			a.formPath.Set(path)
			a.detectPath(path)
		})
	}()
}

// detectPath updates the read-only ecosystem preview when the trimmed path
// changes. Every candidate is attached when the project is added.
func (a *App) detectPath(raw string) {
	path := strings.TrimSpace(raw)
	if path == a.lastDetectPath {
		return
	}
	a.lastDetectPath = path
	if path == "" {
		a.formCandidates.Set(nil)
		a.formDetectHint.Set("")
		return
	}
	candidates := a.detectFn(path)
	a.formCandidates.Set(candidates)
	if len(candidates) == 0 {
		a.formDetectHint.Set("未找到支持的依赖声明文件，无法扫描")
		return
	}
	parts := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		parts = append(parts, fmt.Sprintf("%s（%s）", candidate.ID, candidate.Evidence))
	}
	a.formDetectHint.Set("将接入：" + strings.Join(parts, "、"))
}
