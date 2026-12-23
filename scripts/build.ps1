param(
    [string]$Version = "1.0.0",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$targets = @(
    @{ GOOS = "windows"; GOARCH = "amd64"; Output = "agy-auth-windows-amd64.exe" },
    @{ GOOS = "linux";   GOARCH = "amd64"; Output = "agy-auth-linux-amd64" },
    @{ GOOS = "linux";   GOARCH = "arm64"; Output = "agy-auth-linux-arm64" }
)

$ldflags = "-s -w -X main.version=$Version"

foreach ($t in $targets) {
    $env:CGO_ENABLED = "0"
    $env:GOOS = $t.GOOS
    $env:GOARCH = $t.GOARCH
    $outPath = Join-Path $OutDir $t.Output
    Write-Host "Building $outPath ($($t.GOOS)/$($t.GOARCH))..."
    go build -trimpath -ldflags $ldflags -o $outPath .
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed for $($t.GOOS)/$($t.GOARCH)"
    }
}

Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
Get-ChildItem $OutDir | Format-Table Name, Length, LastWriteTime -AutoSize
