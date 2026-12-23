// Command sbom-impact is the MyGO desktop shell: it embeds the built Vue
// frontend, serves /api/v1 over the custom api:// scheme, and opens one window.
// It listens on no port.
package main

import (
	"log"
	"net/http"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/protocol"

	"sbom-impact/desktop/internal/api"
	"sbom-impact/desktop/internal/paths"
	"sbom-impact/desktop/internal/store"
	"sbom-impact/desktop/internal/web"
)

func main() {
	dbPath := paths.DBPath()
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open database %s: %v", dbPath, err)
	}
	defer st.Close()
	log.Printf("database: %s", dbPath)

	if !web.HasIndex() {
		log.Printf("frontend assets are not embedded; run desktop/scripts/build.ps1 to build frontend/dist into desktop/internal/web/static")
	}
	mygo.SetFrontend(web.FS())
	mygo.App.SetName("sbom-impact")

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
