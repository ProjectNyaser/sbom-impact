// Command sbom-impact is the MyGO desktop app. It opens a window drawn by
// MyGO's native ui package (no webview, no listening port) and runs the
// resident automation service; closing the window keeps the process alive in
// the notification area when a tray is available. The `index` subcommand
// updates the per-ecosystem OSV SQLite databases.
//
// Runtime data lives next to the executable (or under SBOM_IMPACT_ROOT):
// data/sbom_impact.db, data/osv/<id>.sqlite, data/logs/app.log and the
// optional data/config.json. The executable is built for the Windows GUI
// subsystem so the window never brings a console along. The index subcommands
// still write to the inherited stdout and return an exit code; when the caller
// pipes their output (for example `sbom-impact.exe index list | Out-String` in
// PowerShell) the shell waits for them and captures both.
package main

import (
	"context"
	"io"
	"log"
	"os"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/automation"
	"sbom-impact/internal/config"
	"sbom-impact/internal/nativeui"
	"sbom-impact/internal/osvindex"
	"sbom-impact/internal/paths"
	"sbom-impact/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "index" {
		os.Exit(osvindex.Run(os.Args[2:], os.Stdout))
	}

	releaseSingleInstance, primary := acquireSingleInstance()
	if !primary {
		return
	}
	defer releaseSingleInstance()

	root := paths.Root()
	if w, err := paths.OpenLog(); err == nil {
		defer w.Close()
		log.SetOutput(io.MultiWriter(w, os.Stderr))
	} else {
		log.Printf("open log %s: %v", paths.LogPath(), err)
	}
	log.Printf("starting: root=%s log=%s", root, paths.LogPath())

	cfg, err := config.Load(root)
	if err != nil {
		log.Printf("config: %v (using defaults)", err)
		cfg = config.Default()
	}

	dbPath := paths.DBPath()
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open database %s: %v", dbPath, err)
	}
	defer st.Close()
	log.Printf("database: %s", dbPath)

	mygo.App.SetName("sbom-impact")

	app := nativeui.New(st)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poll, updateInterval := cfg.PollInterval(), cfg.UpdateInterval()
	auto := automation.New(st, automation.Options{
		Interval:       poll,
		UpdateInterval: updateInterval,
		Update:         app.UpdateIndex,
		Notify:         app.AutomationNotify,
	})
	app.AttachAutomation(auto, poll, updateInterval)
	auto.Start(ctx)

	var (
		mainWindow *mygo.Window
		tray       *trayHandle
		trayActive bool
	)
	openMainWindow := func() {
		if mainWindow != nil {
			mainWindow.Show()
			return
		}
		w := mygo.NewWindow(mygo.WindowOptions{
			Title:     "sbom-impact",
			Width:     1280,
			Height:    820,
			MinWidth:  960,
			MinHeight: 600,
			Content:   ui.View(app.View),
		})
		if png, err := appIconPNG(); err != nil {
			log.Printf("window icon: %v", err)
		} else if err := w.SetIcon(png); err != nil {
			log.Printf("window icon: %v", err)
		}
		w.OnClose(func(e *mygo.CloseEvent) {
			if e.Quitting || !trayActive {
				return
			}
			e.PreventDefault()
			w.Hide()
		})
		mainWindow = w
	}

	mygo.App.WhenReady(func() {
		app.BindSystemTheme(
			func() bool { return mygo.Theme.IsDark() },
			func(fn func()) func() { return mygo.Theme.OnUpdated(fn) },
			func(mode string) { mygo.Theme.SetSource(mygo.ThemeSource(mode)) },
		)
		if h, err := setupTray(openMainWindow, func() { mygo.App.Quit() }); err != nil {
			log.Printf("tray unavailable: %v", err)
		} else {
			tray = h
			trayActive = true
			mygo.App.OnWindowAllClosed(func() {})
		}
		openMainWindow()
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
	if tray != nil {
		tray.Close()
	}
	log.Printf("exit")
}
