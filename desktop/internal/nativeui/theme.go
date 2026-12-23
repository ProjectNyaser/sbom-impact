package nativeui

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// The palettes mirror Hana's "新暖纸" (warm-paper) and "青夜" (midnight)
// themes: warm paper background with ink text and a seal-blue accent, and a
// neutral deep blue-gray night theme with an Evergarden accent.
var (
	warmPaperTheme = buildWarmPaperTheme()
	midnightTheme  = buildMidnightTheme()
)

func buildWarmPaperTheme() *ui.Theme {
	t := *ui.LightTheme()
	t.Dark = false
	t.Background = s.Hex("#F5EFE4")
	t.Surface = s.Hex("#FBF7EE")
	t.SurfaceHover = s.Hex("#F2EBDD")
	t.SurfacePressed = s.Hex("#E9E1D3")
	t.Border = s.Hex("#D8CFBE")
	t.BorderStrong = s.Hex("#8F867B")
	t.Text = s.Hex("#2A2622")
	t.TextMuted = s.Hex("#4A433C")
	t.Accent = s.Hex("#537D96")
	t.AccentHover = s.Hex("#3F6179")
	t.AccentPressed = s.Hex("#335063")
	t.AccentText = s.Hex("#FBF7EE")
	t.Danger = s.Hex("#8B2C1F")
	t.Warning = s.Hex("#9A6B2F")
	t.Success = s.Hex("#4A6B4A")
	t.Selection = s.RGBA(83, 125, 150, 0.18)
	t.Focus = s.Hex("#537D96")
	t.Scrollbar = s.RGBA(74, 67, 60, 0.28)
	t.Inverse = s.Hex("#2A2622")
	t.InverseText = s.Hex("#FBF7EE")
	t.Radius = 3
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
	t.Radius = 6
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
	if ui.Current().Theme().Dark {
		return 1
	}
	return 0.5
}
