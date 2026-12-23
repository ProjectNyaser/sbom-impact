// Command osvindex compiles the raw OSV snapshot directory into the compact
// SQLite index (meta + vulns). The desktop executable exposes the same command
// as `sbom-impact.exe index`.
package main

import (
	"os"

	"sbom-impact/desktop/internal/osvindex"
)

func main() {
	os.Exit(osvindex.Run(os.Args[1:], os.Stdout))
}
