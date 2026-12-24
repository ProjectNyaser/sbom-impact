# Build the sbom-impact executable into dist/sbom-impact.exe.
# Usage: pwsh -File scripts/build.ps1              # Go only (native UI)
#        pwsh -File scripts/build.ps1 -WithWebview # also rebuild the Vue frontend embedded for --webview
param([switch]$WithWebview)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$frontend = Join-Path $root 'frontend'
$static = Join-Path $root 'internal\web\static'
$outDir = Join-Path $root 'dist'

$profilePath = 'E:\Hanako\Workspace\.agents\agent-profile.ps1'
if ($WithWebview -and -not (Get-Command pnpm -ErrorAction SilentlyContinue) -and (Test-Path $profilePath)) {
    . $profilePath
}
if (-not (Get-Command go -ErrorAction SilentlyContinue) -and (Test-Path 'E:\Dev\go\bin\go.exe')) {
    $env:Path = "E:\Dev\go\bin;$env:Path"
}

if ($WithWebview) {
    Push-Location $frontend
    try {
        if (-not (Test-Path (Join-Path $frontend 'node_modules'))) {
            pnpm install
        }
        pnpm build
    } finally {
        Pop-Location
    }

    New-Item -ItemType Directory -Force -Path $static | Out-Null
    Get-ChildItem -LiteralPath $static -Force |
        Where-Object { $_.Name -ne '.gitkeep' } |
        Remove-Item -Recurse -Force
    Copy-Item -Path (Join-Path $frontend 'dist\*') -Destination $static -Recurse -Force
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
