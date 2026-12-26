//go:build windows

//go:generate go build -trimpath -ldflags=-H=windowsgui -o bin/sbom-impact.exe .

package main
