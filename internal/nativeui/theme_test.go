package nativeui

import (
	"testing"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func TestThemesCopyHanaPalettes(t *testing.T) {
	warm := buildWarmPaperTheme()
	if warm.Dark {
		t.Fatal("warm paper must be a light theme")
	}
	if warm.Background != s.Hex("#F8F4ED") || warm.Surface != s.Hex("#FCFAF5") ||
		warm.Text != s.Hex("#3B3D3F") || warm.TextMuted != s.Hex("#6B6F73") ||
		warm.Border != s.RGBA(122, 96, 88, 0.18) || warm.Accent != s.Hex("#537D96") ||
		warm.AccentHover != s.Hex("#456A80") || warm.Danger != s.Hex("#8B3A3A") ||
		warm.Success != s.Hex("#7BAE7F") || warm.Radius != 8 {
		t.Fatalf("warm paper tokens do not match Hana: %+v", warm)
	}

	night := buildMidnightTheme()
	if !night.Dark {
		t.Fatal("midnight must be a dark theme")
	}
	if night.Background != s.Hex("#383E43") || night.Surface != s.Hex("#41484E") ||
		night.Text != s.Hex("#EBEEF0") || night.TextMuted != s.Hex("#C5CACE") ||
		night.Accent != s.Hex("#93BCD8") || night.AccentText != s.Hex("#1E2A31") ||
		night.Danger != s.Hex("#C77070") || night.Success != s.Hex("#8CC790") ||
		night.Radius != 8 {
		t.Fatalf("midnight tokens do not match Hana: %+v", night)
	}
}

func TestNativeThemeToggle(t *testing.T) {
	app := setupNative(t)
	tt := ui.NewTester(app.View, 1280, 820)
	tt.Frame()
	if app.currentTheme() != warmPaperTheme || !tt.HasText("青夜") {
		t.Fatalf("default theme should be warm paper with a midnight switch: %q", tt.Texts())
	}
	if p := tt.Image().RGBAAt(5, 5); p.R != 0xF8 || p.G != 0xF4 || p.B != 0xED {
		t.Fatalf("warm paper background pixel = %#v", p)
	}
	if err := tt.Click("切换主题"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !app.darkTheme.Get() || app.currentTheme() != midnightTheme || !tt.HasText("暖纸") {
		t.Fatalf("theme did not switch to midnight: %q", tt.Texts())
	}
	if p := tt.Image().RGBAAt(5, 5); p.R != 0x38 || p.G != 0x3E || p.B != 0x43 {
		t.Fatalf("midnight background pixel = %#v", p)
	}
	if err := tt.Click("切换主题"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.currentTheme() != warmPaperTheme || !tt.HasText("青夜") {
		t.Fatalf("theme did not switch back to warm paper: %q", tt.Texts())
	}
}
