package main

import (
	"errors"
	"sync"

	"github.com/egoist/mygo"

	"sbom-impact/assets"
)

const (
	trayID        = "sbom-impact"
	trayTitle     = "sbom-impact"
	trayToolTip   = "sbom-impact · 自动监视中"
	trayOpenLabel = "打开主窗口"
	trayQuitLabel = "退出"
)

// trayHandle owns the notification-area icon and the listeners that keep it
// alive. Close removes the icon and is safe to call more than once.
type trayHandle struct {
	tray      *mygo.Tray
	offClick  func()
	closeOnce sync.Once
}

// setupTray adds a notification-area icon with a "打开主窗口" / "退出" menu.
// It must be called once MyGO is ready (from mygo.App.WhenReady); before
// that it returns an error instead of letting NewTray panic. Any failure is
// returned so the caller can log it and keep running without a tray.
//
// openWindow runs on the main thread when the user picks 打开主窗口 or clicks
// the icon; quit runs on the main thread when the user picks 退出.
func setupTray(openWindow func(), quit func()) (*trayHandle, error) {
	if openWindow == nil {
		openWindow = func() {}
	}
	if quit == nil {
		quit = func() {}
	}
	if !mygo.App.IsReady() {
		return nil, errors.New("tray: application is not ready; call setupTray from mygo.App.WhenReady")
	}
	icon, err := assets.TrayIconPNG()
	if err != nil {
		return nil, err
	}
	tray, err := mygo.NewTray(mygo.TrayOptions{
		ID:      trayID,
		Icon:    icon,
		Title:   trayTitle,
		ToolTip: trayToolTip,
		Menu:    newTrayMenu(openWindow, quit),
	})
	if err != nil {
		return nil, err
	}
	h := &trayHandle{tray: tray}
	// A menu takes the click on macOS, while on Windows and Linux the icon
	// reports left clicks separately (Windows opens the menu on right-click),
	// so a plain click also brings the main window back.
	h.offClick = tray.OnClick(openWindow)
	return h, nil
}

// Close removes the icon from the notification area. A nil handle is a no-op.
func (h *trayHandle) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		if h.offClick != nil {
			h.offClick()
			h.offClick = nil
		}
		if h.tray != nil {
			h.tray.Destroy()
			h.tray = nil
		}
	})
}

func newTrayMenu(openWindow, quit func()) *mygo.Menu {
	if openWindow == nil {
		openWindow = func() {}
	}
	if quit == nil {
		quit = func() {}
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{ID: "open-window", Label: trayOpenLabel, Click: func(*mygo.MenuItem, *mygo.Window) { openWindow() }},
		mygo.Separator(),
		{ID: "quit", Label: trayQuitLabel, Click: func(*mygo.MenuItem, *mygo.Window) { quit() }},
	})
}
