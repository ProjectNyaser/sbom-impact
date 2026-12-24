//go:generate go build -trimpath -ldflags=-H=windowsgui -o dist/sbom-impact.exe .

// Command sbom-impact is the MyGO desktop app. It opens a window drawn by
// MyGO's native ui package (no webview, no listening port). The `index`
// subcommand updates the per-ecosystem OSV SQLite databases.
//
// The executable is built for the Windows GUI subsystem so the window never
// brings a console along. The index subcommands still write to the inherited
// stdout and return an exit code; when the caller pipes their output (for
// example `sbom-impact.exe index list | Out-String` in PowerShell) the shell
// waits for them and captures both.
package main

import (
	"log"
	"os"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"sbom-impact/internal/nativeui"
	"sbom-impact/internal/osvindex"
	"sbom-impact/internal/paths"
	"sbom-impact/internal/store"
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
