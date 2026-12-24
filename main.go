// Command sbom-impact is the MyGO desktop app. It opens a window drawn by
// MyGO's native ui package (no webview, no listening port) and runs the
// resident automation service while the window is open. The `index`
// subcommand updates the per-ecosystem OSV SQLite databases.
//
// The executable is built for the Windows GUI subsystem so the window never
// brings a console along. The index subcommands still write to the inherited
// stdout and return an exit code; when the caller pipes their output (for
// example `sbom-impact.exe index list | Out-String` in PowerShell) the shell
// waits for them and captures both.
package main

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/automation"
	"sbom-impact/internal/nativeui"
	"sbom-impact/internal/osvindex"
	"sbom-impact/internal/paths"
	"sbom-impact/internal/store"
)

const (
	autoInterval       = 10 * time.Second
	autoUpdateInterval = 6 * time.Hour
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "index" {
		os.Exit(osvindex.Run(os.Args[2:], os.Stdout))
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

	// SBOM_IMPACT_AUTO_UPDATE=off keeps the watcher (rescan on lockfile or
	// local OSV changes) but stops the periodic network sync.
	updateInterval := autoUpdateInterval
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SBOM_IMPACT_AUTO_UPDATE")), "off") {
		updateInterval = 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auto := automation.New(st, automation.Options{
		Interval:       autoInterval,
		UpdateInterval: updateInterval,
		Update:         app.UpdateIndex,
		Notify:         app.AutomationNotify,
	})
	app.AttachAutomation(auto, autoInterval, updateInterval)
	auto.Start(ctx)

	mygo.App.WhenReady(func() {
		mygo.NewWindow(mygo.WindowOptions{
			Title:     "sbom-impact",
			Width:     1280,
			Height:    820,
			MinWidth:  960,
			MinHeight: 600,
			Content:   ui.View(app.View),
		})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
