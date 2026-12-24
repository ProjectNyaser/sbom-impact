# Build the sbom-impact executable into dist/sbom-impact.exe.
# Usage: pwsh -File scripts/build.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $root 'dist'

if (-not (Get-Command go -ErrorAction SilentlyContinue) -and (Test-Path 'E:\Dev\go\bin\go.exe')) {
    $env:Path = "E:\Dev\go\bin;$env:Path"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Push-Location $root
try {
    go build -trimpath -ldflags "-H=windowsgui" -o (Join-Path $outDir 'sbom-impact.exe') .
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
    Pop-Location
}

Write-Output "built: $(Join-Path $outDir 'sbom-impact.exe')"
