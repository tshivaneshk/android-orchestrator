param(
    [switch]$SkipStarcySetup
)
$ErrorActionPreference = "Stop"

Write-Host "=== Combined Android Security Analyzer Setup ===" -ForegroundColor Cyan

function Check-Tool($name, $cmd, $arg = "--version") {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) {
        $ver = (& $cmd $arg 2>&1 | Select-Object -First 1)
        Write-Host "[OK] $name : $ver" -ForegroundColor Green
        return $true
    }
    Write-Host "[WARN] $name not found on PATH" -ForegroundColor Yellow
    return $false
}

function Ensure-CargoBuild($name, $dir, $exeName, [switch]$Locked) {
    if (-not (Test-Path (Join-Path $dir "Cargo.toml"))) {
        Write-Host "[WARN] $name workspace not found at $dir (skipping)" -ForegroundColor Yellow
        return
    }
    $bin = Join-Path $dir "target\release\$exeName"
    if (Test-Path $bin) {
        Write-Host "[OK] $name already built: $bin" -ForegroundColor Green
        return
    }
    Write-Host "[STEP] Building $name (release)..." -ForegroundColor Cyan
    Push-Location $dir
    try {
        if ($Locked -and (Test-Path "Cargo.lock")) {
            cargo build --release --locked
        } else {
            cargo build --release
        }
        if ($LASTEXITCODE -ne 0) {
            throw "$name build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    Write-Host "[OK] Built $bin" -ForegroundColor Green
}

Check-Tool "Rust cargo" "cargo" "--version" | Out-Null
Check-Tool "ADB" "adb" "version" | Out-Null
Check-Tool "Java" "java" "-version" | Out-Null
Check-Tool "Python" "python" "--version" | Out-Null
Check-Tool "Node.js" "node" "--version" | Out-Null

if (-not $env:ANDROID_HOME -and -not $env:ANDROID_SDK_ROOT) {
    $localSdk = Join-Path $env:LOCALAPPDATA "Android\Sdk"
    if (Test-Path $localSdk) {
        Write-Host "[OK] Detected Android SDK at $localSdk" -ForegroundColor Green
        $env:ANDROID_HOME = $localSdk
        $env:ANDROID_SDK_ROOT = $localSdk
    } else {
        Write-Host "[WARN] ANDROID_HOME not set. Install Android SDK Build-Tools (e.g. sdkmanager 'build-tools;35.0.0')." -ForegroundColor Yellow
    }
} else {
    Write-Host "[OK] ANDROID_HOME=$($env:ANDROID_HOME)$($env:ANDROID_SDK_ROOT)" -ForegroundColor Green
}

$parentDir = Split-Path -Parent $PSScriptRoot
$starcyDir = Join-Path $parentDir "starcy"
$dimicDir = Join-Path $parentDir "dimic"

Ensure-CargoBuild "starcy" $starcyDir "starcy.exe"
Ensure-CargoBuild "dimic" $dimicDir "android-dynamic-analyzer.exe" -Locked
Ensure-CargoBuild "combined" $PSScriptRoot "combined.exe"

$starcySetup = Join-Path $starcyDir "setup.ps1"
if (-not $SkipStarcySetup -and (Test-Path $starcySetup)) {
    Write-Host "[STEP] Running starcy setup.ps1 to verify pinned external tools..." -ForegroundColor Cyan
    & powershell -ExecutionPolicy Bypass -File $starcySetup
}

$combinedExe = Join-Path $PSScriptRoot "target\release\combined.exe"
if (Test-Path $combinedExe) {
    Write-Host "[STEP] Running combined doctor..." -ForegroundColor Cyan
    & $combinedExe doctor --fix
}
