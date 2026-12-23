// Command sbom-impact is the MyGO desktop shell. By default it embeds the
// built Vue frontend, serves /api/v1 over the custom api:// scheme, and opens
// one webview window; it listens on no port. With -native it opens a window
// drawn by MyGO's native ui package instead. The `index` subcommand builds the
// compact OSV SQLite index.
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
	nativeMode := flag.Bool("native", false, "use the MyGO native UI instead of the webview")
	flag.Parse()

	dbPath := paths.DBPath()
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open database %s: %v", dbPath, err)
	}
	defer st.Close()
	log.Printf("database: %s", dbPath)

	mygo.App.SetName("sbom-impact")

	if *nativeMode {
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
