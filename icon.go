package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"image/png"
)

const (
	appIconSize  = 256
	trayIconSize = 32
)

//go:embed assets/icon/icon-256.png
var appIconData []byte

//go:embed assets/icon/tray-32.png
var trayIconData []byte

// appIconPNG returns the window/taskbar icon (PNG) embedded at build time.
func appIconPNG() ([]byte, error) {
	return checkedIconPNG(appIconData, appIconSize, "app icon")
}

// trayIconPNG returns the notification-area icon (PNG) embedded at build time.
func trayIconPNG() ([]byte, error) {
	return checkedIconPNG(trayIconData, trayIconSize, "tray icon")
}

// checkedIconPNG validates the embedded PNG and its declared edge length so a
// stale or misplaced asset fails loudly instead of drawing a blank icon.
func checkedIconPNG(data []byte, size int, name string) ([]byte, error) {
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if cfg.Width != size || cfg.Height != size {
		return nil, fmt.Errorf("%s: %dx%d, want %dx%d", name, cfg.Width, cfg.Height, size, size)
	}
	return data, nil
}
