# Build the Vue frontend and embed it into the Go desktop executable.
# Usage: pwsh -File desktop/scripts/build.ps1
$ErrorActionPreference = 'Stop'

$desktop = Split-Path -Parent $PSScriptRoot
$root = Split-Path -Parent $desktop
$frontend = Join-Path $root 'frontend'
$static = Join-Path $desktop 'internal\web\static'
$outDir = Join-Path $desktop 'dist'

$profilePath = 'E:\Hanako\Workspace\.agents\agent-profile.ps1'
if (-not (Get-Command pnpm -ErrorAction SilentlyContinue) -and (Test-Path $profilePath)) {
    . $profilePath
}
if (-not (Get-Command go -ErrorAction SilentlyContinue) -and (Test-Path 'E:\Dev\go\bin\go.exe')) {
    $env:Path = "E:\Dev\go\bin;$env:Path"
}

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

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Push-Location $desktop
try {
    go build -trimpath -ldflags "-H=windowsgui" -o (Join-Path $outDir 'sbom-impact.exe') .
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    go build -trimpath -o (Join-Path $outDir 'sbom-impact-cli.exe') .
    if ($LASTEXITCODE -ne 0) { throw "go build (cli) failed" }
} finally {
    Pop-Location
}

Write-Output "built: $(Join-Path $outDir 'sbom-impact.exe') (windowed)"
Write-Output "built: $(Join-Path $outDir 'sbom-impact-cli.exe') (console, index subcommands)"
