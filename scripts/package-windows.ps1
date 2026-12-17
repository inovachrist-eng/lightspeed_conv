#Requires -Version 5.1
<#
.SYNOPSIS
    Package a self-contained portable Windows x86_64 ZIP distribution of LightSpeed.
.DESCRIPTION
    Assembles LightSpeed-Windows/ with lightspeed.exe, optional lightspeed-gui.exe,
    WinDivert.dll, WinDivert64.sys, config/, logs/application/, logs/network/, data/,
    VERSION.txt, README.md, CHANGELOG.md, LICENSE, and generates SHA256SUMS.txt.
#>
param(
    [string]$OutputDir = "dist-windows",
    [string]$TargetDir = "target\release"
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

# Read version from workspace Cargo.toml
$CargoToml = Get-Content -Raw "Cargo.toml"
if ($CargoToml -match 'version\s*=\s*"([^"]+)"') {
    $Version = $Matches[1]
} else {
    $Version = "0.0.0-dev"
}

$CommitSha = (git rev-parse --short HEAD 2>$null)
if (-not $CommitSha) { $CommitSha = "unknown" }
$BuildDateUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$StageRoot = Join-Path $RepoRoot $OutputDir
$PkgDir = Join-Path $StageRoot "stage\LightSpeed-Windows"
$LiveDir = Join-Path $StageRoot "LightSpeed-Windows"
$ZipName = "LightSpeed-Windows-v$Version-x86_64.zip"
$ZipPath = Join-Path $StageRoot $ZipName
$ShaPath = Join-Path $StageRoot "SHA256SUMS.txt"

if (Test-Path $PkgDir) { Remove-Item -Recurse -Force $PkgDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $PkgDir | Out-Null

# Create portable directory structure (preserves config/ and logs/ across upgrades)
New-Item -ItemType Directory -Force -Path (Join-Path $PkgDir "config") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PkgDir "logs\application") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PkgDir "logs\network") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PkgDir "data") | Out-Null

# Copy compiled binaries
$ClientExe = Join-Path $TargetDir "lightspeed.exe"
if (-not (Test-Path $ClientExe)) {
    throw "Missing compiled binary: $ClientExe. Run 'cargo build --release -p lightspeed-client --features quic,windivert-redirect' first."
}
Copy-Item $ClientExe (Join-Path $PkgDir "lightspeed.exe")

$GuiExe = Join-Path $TargetDir "lightspeed-gui.exe"
if (Test-Path $GuiExe) {
    Copy-Item $GuiExe (Join-Path $PkgDir "lightspeed-gui.exe")
}

# Copy WinDivert runtime + signed kernel driver
$WinDivertDir = "client\windivert"
foreach ($f in @("WinDivert.dll", "WinDivert64.sys", "LICENSE.windivert")) {
    $src = Join-Path $WinDivertDir $f
    if (-not (Test-Path $src)) {
        throw "Missing WinDivert runtime file: $src"
    }
    Copy-Item $src (Join-Path $PkgDir $f)
}

# Copy example config and root documentation
if (Test-Path "client\lightspeed.example.toml") {
    Copy-Item "client\lightspeed.example.toml" (Join-Path $PkgDir "config\lightspeed.example.toml")
}
foreach ($doc in @("README.md", "CHANGELOG.md", "LICENSE")) {
    if (Test-Path $doc) {
        Copy-Item $doc (Join-Path $PkgDir $doc)
    }
}

# Keep empty directories in ZIP
"" | Set-Content -NoNewline (Join-Path $PkgDir "logs\application\.gitkeep")
"" | Set-Content -NoNewline (Join-Path $PkgDir "logs\network\.gitkeep")
"" | Set-Content -NoNewline (Join-Path $PkgDir "data\.gitkeep")

# Write VERSION.txt metadata
@"
version=$Version
commit=$CommitSha
built_utc=$BuildDateUtc
target=x86_64-pc-windows-msvc
"@ | Set-Content -Encoding UTF8 (Join-Path $PkgDir "VERSION.txt")

# Compress portable ZIP
Compress-Archive -Path $PkgDir -DestinationPath $ZipPath -CompressionLevel Optimal

# Update live local folder in-place (preserves config/, logs/, and loaded WinDivert64.sys)
New-Item -ItemType Directory -Force -Path $LiveDir | Out-Null
Copy-Item (Join-Path $PkgDir "lightspeed.exe") (Join-Path $LiveDir "lightspeed.exe") -Force
Copy-Item (Join-Path $PkgDir "VERSION.txt") (Join-Path $LiveDir "VERSION.txt") -Force

# Generate SHA-256 checksum
$Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$Hash  $ZipName" | Set-Content -Encoding ASCII $ShaPath

Write-Output "Packaged: $ZipPath"
Write-Output "SHA-256 : $Hash"
