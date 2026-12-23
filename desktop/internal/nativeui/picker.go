package nativeui

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"sbom-impact/desktop/internal/ecosystem"
)

func (a *App) initPickerHooks() {
	a.pickDirFn = defaultPickDir
	a.detectFn = ecosystem.Detect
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
			// A folder choice is an explicit action: detect again even when
			// the same path is already in the box.
			a.lastDetectPath = ""
			a.formPath.Set(path)
			a.detectPath(path)
		})
	}()
}

// detectPath updates the form from the current path. It only runs when the
// trimmed path actually changes, so a manual ecosystem override stays in place
// until the user edits the path again.
func (a *App) detectPath(raw string) {
	path := strings.TrimSpace(raw)
	if path == a.lastDetectPath {
		return
	}
	a.lastDetectPath = path
	if path == "" {
		a.formDetectHint.Set("")
		return
	}
	id, evidence, ok := a.detectFn(path)
	if !ok {
		a.formDetectHint.Set("未能识别生态，请手动选择")
		return
	}
	a.formEcosystem.Set(id)
	a.formDetectHint.Set(fmt.Sprintf("已识别：%s（%s）", id, evidence))
}
