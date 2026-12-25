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

const (
	themeModeLight  = "light"
	themeModeDark   = "dark"
	themeModeSystem = "system"
)

func (a *App) effectiveDark() bool {
	switch a.themeMode.Get() {
	case themeModeLight:
		return false
	case themeModeDark:
		return true
	default:
		return a.systemDark.Get()
	}
}

func (a *App) currentTheme() *ui.Theme {
	if a.effectiveDark() {
		return midnightTheme
	}
	return warmPaperTheme
}

// BindSystemTheme connects MyGO's appearance module so the follow-system mode
// tracks the desktop and the explicit modes also steer the window chrome.
func (a *App) BindSystemTheme(isDark func() bool, onUpdated func(func()) func(), setSource func(string)) {
	a.themeSourceFn = setSource
	a.themeIsDark = isDark
	if isDark != nil {
		a.systemDark.Set(isDark())
	}
	if onUpdated != nil {
		onUpdated(func() {
			if isDark != nil {
				a.systemDark.Set(isDark())
			}
		})
	}
	if setSource != nil {
		setSource(a.themeMode.Peek())
	}
}

func (a *App) setThemeMode(mode string) {
	switch mode {
	case themeModeLight, themeModeDark, themeModeSystem:
	default:
		return
	}
	a.themeMode.Set(mode)
	if a.themeSourceFn != nil {
		a.themeSourceFn(mode)
	}
	if mode == themeModeSystem && a.themeIsDark != nil {
		a.systemDark.Set(a.themeIsDark())
	}
}

var (
	sunIcon    = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>`))
	moonIcon   = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`))
	systemIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>`))
)

func (a *App) cycleThemeMode() {
	switch a.themeMode.Peek() {
	case themeModeLight:
		a.setThemeMode(themeModeDark)
	case themeModeDark:
		a.setThemeMode(themeModeSystem)
	default:
		a.setThemeMode(themeModeLight)
	}
}

func themeModeLabel(mode string) string {
	switch mode {
	case themeModeLight:
		return "浅色主题"
	case themeModeDark:
		return "深色主题"
	default:
		return "跟随系统"
	}
}

func themeModeIcon(mode string) *ui.SVG {
	switch mode {
	case themeModeLight:
		return sunIcon
	case themeModeDark:
		return moonIcon
	default:
		return systemIcon
	}
}

func themeModeButton(a *App) {
	ui.ButtonBase().
		Label(func() string { return "切换主题：" + themeModeLabel(a.themeMode.Get()) }).
		Tooltip(func() string { return "当前：" + themeModeLabel(a.themeMode.Get()) + "（点击切换）" }).
		Style(
			s.Direction(s.Horizontal), s.Align(s.Center), s.Padding(5, 6), s.Radius(5),
			s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border), s.TextColor(s.Palette.TextMuted),
		).
		OnClick(func() { a.cycleThemeMode() }).
		Children(func() {
			ui.Dynamic(func() {
				ui.Icon(themeModeIcon(a.themeMode.Get())).Style(s.Width(15), s.Height(15))
			})
		})
}

func themeRadius() float32 {
	return ui.Current().Theme().Radius
}

func themeBorderWidth() float32 {
	return 1
}
