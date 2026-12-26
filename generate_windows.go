//go:build windows

//go:generate windres -i assets/icon/app.rc -O coff -o rsrc_windows_amd64.syso
//go:generate go build -trimpath -ldflags=-H=windowsgui -o bin/sbom-impact.exe .

package main
