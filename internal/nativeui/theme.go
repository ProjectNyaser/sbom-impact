package nativeui

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// The palettes mirror Hana's "暖纸" (warm-paper) and "青夜" (midnight) themes:
// a soft warm-paper background with ink text, warm translucent borders and a
// seal-blue accent, plus a neutral deep blue-gray night theme.
var (
	warmPaperTheme = buildWarmPaperTheme()
	midnightTheme  = buildMidnightTheme()
)

func buildWarmPaperTheme() *ui.Theme {
	t := *ui.LightTheme()
	t.Dark = false
	// Hana Warm Paper tokens: --bg, --bg-card, --sidebar-bg, --border, --text,
	// --text-muted, --accent / --accent-hover and --green / --danger.
	t.Background = s.Hex("#F8F4ED")
	t.Surface = s.Hex("#FCFAF5")
	t.SurfaceHover = s.Hex("#F4F0EA")
	t.SurfacePressed = s.Hex("#EDE8DF")
	t.Border = s.RGBA(122, 96, 88, 0.18)
	t.BorderStrong = s.RGBA(122, 96, 88, 0.34)
	t.Text = s.Hex("#3B3D3F")
	t.TextMuted = s.Hex("#6B6F73")
	t.Accent = s.Hex("#537D96")
	t.AccentHover = s.Hex("#456A80")
	t.AccentPressed = s.Hex("#3A5C70")
	t.AccentText = s.Hex("#FCFAF5")
	t.Danger = s.Hex("#8B3A3A")
	t.Warning = s.Hex("#9A6B2F")
	t.Success = s.Hex("#7BAE7F")
	t.Selection = s.RGBA(83, 125, 150, 0.10)
	t.Focus = s.Hex("#537D96")
	t.Scrollbar = s.RGBA(107, 111, 115, 0.32)
	t.Inverse = s.Hex("#2B3A4E")
	t.InverseText = s.Hex("#FCFAF5")
	// Hana's global --radius-md (cards / list blocks); new-warm-paper is the
	// theme that overrides it to 3px.
	t.Radius = 8
	return &t
}

func buildMidnightTheme() *ui.Theme {
	t := *ui.DarkTheme()
	t.Dark = true
	t.Background = s.Hex("#383E43")
	t.Surface = s.Hex("#41484E")
	t.SurfaceHover = s.Hex("#4A5157")
	t.SurfacePressed = s.Hex("#535B62")
	t.Border = s.RGBA(225, 234, 240, 0.18)
	t.BorderStrong = s.RGBA(225, 234, 240, 0.30)
	t.Text = s.Hex("#EBEEF0")
	t.TextMuted = s.Hex("#C5CACE")
	t.Accent = s.Hex("#93BCD8")
	t.AccentHover = s.Hex("#A6C8DF")
	t.AccentPressed = s.Hex("#7FAAD0")
	t.AccentText = s.Hex("#1E2A31")
	t.Danger = s.Hex("#C77070")
	t.Warning = s.Hex("#E0CF8E")
	t.Success = s.Hex("#8CC790")
	t.Selection = s.RGBA(147, 188, 216, 0.22)
	t.Focus = s.Hex("#93BCD8")
	t.Scrollbar = s.RGBA(225, 234, 240, 0.25)
	t.Inverse = s.Hex("#EBEEF0")
	t.InverseText = s.Hex("#383E43")
	t.Radius = 8
	return &t
}

func (a *App) currentTheme() *ui.Theme {
	if a.darkTheme.Get() {
		return midnightTheme
	}
	return warmPaperTheme
}

func themeRadius() float32 {
	return ui.Current().Theme().Radius
}

func themeBorderWidth() float32 {
	return 1
}
