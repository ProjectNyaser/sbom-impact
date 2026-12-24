//go:build windows

//go:generate go build -trimpath -ldflags=-H=windowsgui -o dist/sbom-impact.exe .

package main
