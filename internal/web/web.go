// Package web embeds the built Vue frontend (frontend/dist copied into
// static/ by scripts/build.ps1).
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var staticFS embed.FS

// FS returns the embedded frontend files.
func FS() fs.FS {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

// HasIndex reports whether the built frontend (index.html) is embedded.
func HasIndex() bool {
	_, err := fs.Stat(FS(), "index.html")
	return err == nil
}
