# Builds YubiVault-<version>-win-x64.msi from the published app and CLI, with WiX 6 (a .NET tool).
# Usage: packaging/windows/package.ps1 <version> <app publish dir> <cli publish dir> <output folder>
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$AppDir,
    [Parameter(Mandatory)][string]$CliDir,
    [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = "Stop"

$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$app = (Resolve-Path $AppDir).Path
$cli = (Resolve-Path $CliDir).Path
New-Item -ItemType Directory -Force $OutDir | Out-Null
$msi = Join-Path (Resolve-Path $OutDir).Path "YubiVault-$Version-win-x64.msi"

if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    # Pinned: WiX 7 refuses to build until its maintenance-fee EULA (OSMF) is accepted by hand.
    dotnet tool install --global wix --version 6.0.2
    if ($LASTEXITCODE -ne 0) { throw "Could not install WiX." }
    $env:PATH += ";$env:USERPROFILE\.dotnet\tools"
}
wix build "$PSScriptRoot\YubiVault.wxs" -arch x64 -d "Version=$Version" -d "Root=$root" -d "AppDir=$app" -d "CliDir=$cli" -o $msi
if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)." }
# The debug database WiX writes next to the .msi is not for users.
Remove-Item ([IO.Path]::ChangeExtension($msi, ".wixpdb")) -ErrorAction SilentlyContinue
Write-Output $msi
