package main

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
	"testing"
)

func TestAppIconPNG(t *testing.T) {
	data, err := appIconPNG()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("app icon is not a PNG: %v", err)
	}
	if cfg.Width != appIconSize || cfg.Height != appIconSize {
		t.Fatalf("app icon is %dx%d, want %dx%d", cfg.Width, cfg.Height, appIconSize, appIconSize)
	}
}

func TestIconAssetsAreNotBlank(t *testing.T) {
	for name, load := range map[string]func() ([]byte, error){
		"app":  appIconPNG,
		"tray": trayIconPNG,
	} {
		data, err := load()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b := img.Bounds()
		opaque, total := 0, 0
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				total++
				if _, _, _, a := img.At(x, y).RGBA(); a > 0 {
					opaque++
				}
			}
		}
		if opaque*2 < total {
			t.Fatalf("%s icon covers only %d/%d pixels", name, opaque, total)
		}
		if _, _, _, a := img.At(b.Min.X, b.Min.Y).RGBA(); a != 0 {
			t.Fatalf("%s icon corner alpha = %d, want transparent", name, a)
		}
	}
}

func TestWindowsIconResource(t *testing.T) {
	ico, err := os.ReadFile("assets/icon/icon.ico")
	if err != nil {
		t.Fatal(err)
	}
	if len(ico) < 6 {
		t.Fatalf("icon.ico is too short: %d bytes", len(ico))
	}
	if typ := binary.LittleEndian.Uint16(ico[2:4]); typ != 1 {
		t.Fatalf("icon.ico type = %d, want 1", typ)
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count < 4 {
		t.Fatalf("icon.ico has %d images, want at least 4 sizes", count)
	}
	rc, err := os.ReadFile("assets/icon/app.rc")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rc, []byte(`1 ICON "icon.ico"`)) || !bytes.Contains(rc, []byte("VERSIONINFO")) {
		t.Fatal("app.rc must declare icon and version info resources")
	}
}
