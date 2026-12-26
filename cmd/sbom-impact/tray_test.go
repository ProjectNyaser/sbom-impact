package main

import (
	"bytes"
	"image/png"
	"testing"

	"github.com/egoist/mygo"

	"sbom-impact/assets"
)

func TestTrayMenu(t *testing.T) {
	opened, quit := 0, 0
	menu := newTrayMenu(func() { opened++ }, func() { quit++ })
	items := menu.Items()
	if len(items) != 3 {
		t.Fatalf("tray menu has %d items, want 3", len(items))
	}
	if items[0].Label != trayOpenLabel || items[0].Type != mygo.MenuItemNormal {
		t.Fatalf("first item = %+v, want %q", items[0].Label, trayOpenLabel)
	}
	if items[1].Type != mygo.MenuItemSeparator {
		t.Fatalf("middle item type = %q, want separator", items[1].Type)
	}
	if items[2].Label != trayQuitLabel || items[2].Type != mygo.MenuItemNormal {
		t.Fatalf("last item = %+v, want %q", items[2].Label, trayQuitLabel)
	}
	items[0].Click(items[0], nil)
	if opened != 1 || quit != 0 {
		t.Fatalf("after open: opened=%d quit=%d, want 1/0", opened, quit)
	}
	items[2].Click(items[2], nil)
	if opened != 1 || quit != 1 {
		t.Fatalf("after quit: opened=%d quit=%d, want 1/1", opened, quit)
	}
}

func TestTrayMenuNilCallbacks(t *testing.T) {
	items := newTrayMenu(nil, nil).Items()
	if len(items) != 3 {
		t.Fatalf("tray menu has %d items, want 3", len(items))
	}
	items[0].Click(items[0], nil)
	items[2].Click(items[2], nil)
}

func TestTrayIconPNG(t *testing.T) {
	data, err := assets.TrayIconPNG()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("tray icon is not a PNG: %v", err)
	}
	if cfg.Width != assets.TrayIconSize || cfg.Height != assets.TrayIconSize {
		t.Fatalf("tray icon is %dx%d, want %dx%d", cfg.Width, cfg.Height, assets.TrayIconSize, assets.TrayIconSize)
	}
}

func TestTrayHandleNilClose(t *testing.T) {
	var h *trayHandle
	h.Close()
}
