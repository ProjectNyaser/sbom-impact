package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"

	"github.com/egoist/mygo"
)

const (
	trayID        = "sbom-impact"
	trayTitle     = "sbom-impact"
	trayToolTip   = "sbom-impact · 自动监视中"
	trayOpenLabel = "打开主窗口"
	trayQuitLabel = "退出"

	trayIconSize = 32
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
	icon, err := trayIconPNG()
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

// trayIconPNG draws a small blue disc with a white check mark: MyGO takes a
// PNG for the icon and Windows keeps the icon in the notification area.
func trayIconPNG() ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, trayIconSize, trayIconSize))
	const center = (trayIconSize - 1) / 2.0
	const radius = trayIconSize/2.0 - 2
	for y := 0; y < trayIconSize; y++ {
		for x := 0; x < trayIconSize; x++ {
			dx, dy := float64(x)-center, float64(y)-center
			if dx*dx+dy*dy > radius*radius {
				continue
			}
			c := color.NRGBA{R: 0x2f, G: 0x81, B: 0xf7, A: 0xff}
			if onCheckMark(float64(x), float64(y)) {
				c = color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
			}
			img.SetNRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// onCheckMark reports whether (x, y) lies on the two strokes of the check mark.
func onCheckMark(x, y float64) bool {
	const stroke = 2.2
	return distToSegment(x, y, 8, 16, 14, 23) <= stroke ||
		distToSegment(x, y, 14, 23, 24, 10) <= stroke
}

func distToSegment(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	if dx == 0 && dy == 0 {
		return math.Hypot(px-ax, py-ay)
	}
	t := ((px-ax)*dx + (py-ay)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}
