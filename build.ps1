param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [switch]$PackagePortable,
    [switch]$BuildSiblings
)
$ErrorActionPreference = "Stop"

$cargoArgs = @("build")
if ($Configuration -eq "Release") {
    $cargoArgs += "--release"
}

if ($BuildSiblings) {
    Write-Host "[STEP] Building sibling starcy..." -ForegroundColor Cyan
    Push-Location (Join-Path $PSScriptRoot "..\starcy")
    try {
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) { throw "starcy build failed" }
    } finally { Pop-Location }

    Write-Host "[STEP] Building sibling dimic..." -ForegroundColor Cyan
    Push-Location (Join-Path $PSScriptRoot "..\dimic")
    try {
        & powershell -ExecutionPolicy Bypass -File .\build.ps1 -Configuration $Configuration -Locked -PackagePortable
        if ($LASTEXITCODE -ne 0) { throw "dimic build failed" }
    } finally { Pop-Location }
}

Write-Host "[STEP] Building combined ($Configuration)..." -ForegroundColor Cyan
& cargo @cargoArgs
if ($LASTEXITCODE -ne 0) { throw "combined build failed" }

$profileDir = if ($Configuration -eq "Release") { "release" } else { "debug" }
$combinedExe = Join-Path $PSScriptRoot "target\$profileDir\combined.exe"
Write-Host "[OK] Built $combinedExe" -ForegroundColor Green

if ($PackagePortable) {
    $dist = Join-Path $PSScriptRoot "dist\combined-portable"
    if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
    New-Item -ItemType Directory -Path $dist | Out-Null

    Copy-Item $combinedExe (Join-Path $dist "combined.exe")
    $starcyExe = Join-Path $PSScriptRoot "..\starcy\target\$profileDir\starcy.exe"
    if (Test-Path $starcyExe) { Copy-Item $starcyExe (Join-Path $dist "starcy.exe") }
    $dimicExe = Join-Path $PSScriptRoot "..\dimic\target\$profileDir\android-dynamic-analyzer.exe"
    if (Test-Path $dimicExe) { Copy-Item $dimicExe (Join-Path $dist "android-dynamic-analyzer.exe") }

    $starcyRules = Join-Path $PSScriptRoot "..\starcy\rules"
    if (Test-Path $starcyRules) { Copy-Item -Recurse $starcyRules (Join-Path $dist "rules") }
    $starcyLock = Join-Path $PSScriptRoot "..\starcy\tools.lock.toml"
    if (Test-Path $starcyLock) { Copy-Item $starcyLock (Join-Path $dist "tools.lock.toml") }
    $dimicData = Join-Path $PSScriptRoot "..\dimic\data"
    if (Test-Path $dimicData) { Copy-Item -Recurse $dimicData (Join-Path $dist "data") }

    $sums = @()
    Get-ChildItem -Path $dist -File | Sort-Object Name | ForEach-Object {
        $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
        $sums += "$h  $($_.Name)"
    }
    $sums | Set-Content -Path (Join-Path $dist "SHA256SUMS.txt") -Encoding ASCII
    Write-Host "[OK] Portable package created at $dist" -ForegroundColor Green
}
