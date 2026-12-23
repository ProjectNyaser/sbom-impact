// Command sbom-impact is the MyGO desktop app. By default it opens a window
// drawn by MyGO's native ui package (no webview, no listening port). With
// -webview it embeds the early Vue frontend, serves it over the mygo scheme
// and serves /api/v1 over the api scheme. The `index` subcommand fetches OSV
// snapshots and builds the compact SQLite index.
//
// One console-subsystem executable serves both: the index subcommands print
// and return exit codes like any CLI tool, while the window mode hides the
// console window Windows created when the process was started without a
// terminal (for example a double-click in Explorer) and leaves a terminal's
// own console alone.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/protocol"
	"github.com/egoist/mygo/ui"

	"sbom-impact/desktop/internal/api"
	"sbom-impact/desktop/internal/nativeui"
	"sbom-impact/desktop/internal/osvindex"
	"sbom-impact/desktop/internal/paths"
	"sbom-impact/desktop/internal/store"
	"sbom-impact/desktop/internal/web"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "index" {
		os.Exit(osvindex.Run(os.Args[2:], os.Stdout))
	}
	hideOwnConsole()
	webviewMode := flag.Bool("webview", false, "show the embedded web frontend in a webview instead of the native UI")
	flag.Parse()

	dbPath := paths.DBPath()
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open database %s: %v", dbPath, err)
	}
	defer st.Close()
	log.Printf("database: %s", dbPath)

	mygo.App.SetName("sbom-impact")

	if !*webviewMode {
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
		return
	}

	if !web.HasIndex() {
		log.Printf("frontend assets are not embedded; run desktop/scripts/build.ps1 to build frontend/dist into desktop/internal/web/static")
	}
	mygo.SetFrontend(web.FS())

	handler := api.New(st)
	if err := protocol.HandleFunc("api", func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}); err != nil {
		log.Fatalf("register api scheme: %v", err)
	}

	mygo.App.WhenReady(func() {
		mygo.NewWindow(mygo.WindowOptions{
			Title:           "sbom-impact",
			URL:             "/",
			Width:           1280,
			Height:          820,
			MinWidth:        960,
			MinHeight:       600,
			BackgroundColor: "#f5f6f8",
		})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
