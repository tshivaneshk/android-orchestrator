# android-orchestrator

Rust-based Android static and dynamic security scanner combining [Starcy](https://github.com/tshivaneshk/starcy) (static analysis) and [Dimic](https://github.com/tshivaneshk/dimic) (Frida dynamic analysis) in a single terminal interface.

It works from any directory without hardcoded paths. Sibling `starcy` and `dimic` binaries are discovered automatically from environment variables, parent directories relative to the executable or working directory, or `PATH`.

## What it does

Launching `combined` opens a persistent terminal menu with two modes:

- Complete Phone Mode pulls all third-party apps from a connected ADB device (base and split APKs), runs parallel static scans, prints evidence-gated dynamic hints, optionally runs dynamic analysis on a rooted device, deletes pulled APKs after scanning, and writes a unified report.
- Selected Application Mode scans either an app chosen from a connected ADB device or a local `.apk`, `.xapk`, `.apks`, or split-APK folder. After static analysis finishes, it prints hints and asks whether to install the APK on a rooted ADB device and run Frida dynamic analysis.

Only ADB-connected devices and running emulators are shown. Offline AVDs are not listed.

## Setup

One command checks prerequisites, clones `starcy` and `dimic` alongside this folder if they are missing, and builds any release binary that does not exist yet.

Windows (PowerShell):

```powershell
.\setup.ps1
```

Linux or macOS (or Git Bash):

```bash
chmod +x setup.sh
./setup.sh
```

If `starcy`, `dimic`, or `combined` already has a release binary in `target/release/`, setup skips rebuilding it. You can also run `combined` directly: if `starcy` or `dimic` is missing from a sibling workspace, a live build screen runs `cargo build --release` before opening the menu.

## Requirements

- Rust stable toolchain (`cargo`, `rustfmt`, `clippy`)
- `adb` on `PATH` and Android SDK (`ANDROID_HOME` or `ANDROID_SDK_ROOT`)
- Java 17+, Python 3.10+, and Node.js 18+ for the underlying analysis tools
- A rooted physical device or rooted Android emulator for dynamic analysis (static analysis works without a device)

## Usage

Interactive TUI (stays open until you press `q`, `Esc`, or `Ctrl+C`):

```powershell
.\target\release\combined.exe
```

You can pick a static scan profile (`fast`, `quick`, `standard`, or `deep`) with estimated run times before each scan. A live dashboard displays active workers, the tool currently running, completed stages with timings, and elapsed time.

Common CLI subcommands:

```powershell
combined devices
combined apps --serial emulator-5554
combined local .\app.apk --profile quick
combined scan --mode selected-app --serial emulator-5554 --package com.example.app --profile standard
combined scan --mode complete-phone --serial emulator-5554 --profile fast
combined pull --serial emulator-5554 --package com.example.app --out .\pulled-apks
combined doctor
combined verify --dir .\combined-reports\emulator-5554
```

## Output layout

```text
combined-reports/
  <device-serial>/
    phone_report.html          # Light-themed summary with top findings and links
    phone_report.json
    phone_report.sarif.json
    vex.cdx.json               # CycloneDX 1.5 VEX
    state.json                 # Resume state
    manifest.json              # SHA-256 integrity manifest
    <package-name>/
      static/report.html       # Full Starcy static report
      dynamic/                 # Dimic Frida session and unified_report.html
```

Local scans write to `combined-reports/local/<app-name>/static/` (and `dynamic/` if you run dynamic analysis after the prompt). Pulled APKs are deleted once scanning and any cross-device install finish; SHA-256 digests stay in `state.json` and the report's chain of custody table.

The combined HTML report keeps things compact by showing up to 5 top dynamic and 5 top static findings per app, with links to the full static and dynamic HTML reports for raw evidence.

## Static tools

By default `combined` skips redundant or slow tools (`apkleaks`, `osv-scanner`, `lief`, `aapt2`, `apksigner`, `dex2jar`, `baksmali`) and passes the rest to Starcy: `jadx`, `apktool`, `ghidra` (deep), `rizin` (deep), `stage0.intake`, `stage1.manifest`, `stage1.framework`, `stage1.signing`, `dex_meta`, `apkid`, `secrets_native`, `gitleaks`, `yara-x`, `semgrep`, `starcy-rules`, `androguard`, `quark`, `flowdroid` (deep), `checksec`, `blutter`, `hermes`, `unity`, `hybrid.config`, `lib_fingerprint`, `syft`, `stage5.intel`, `stage4.correlate`, and `stage6.score`.

## Environment variables

- `COMBINED_STARCY` overrides the path to the `starcy` binary.
- `COMBINED_DIMIC` overrides the path to the `android-dynamic-analyzer` binary.
- `ANDROID_HOME` or `ANDROID_SDK_ROOT` points to the Android SDK root.

## Build and test

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Configuration Release -PackagePortable
```
