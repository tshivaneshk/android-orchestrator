use crate::security::{discover_android_home, discover_dimic_binary, discover_starcy_binary};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolHandshake {
    pub name: String,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicTargetProbe {
    pub serial: String,
    pub model: String,
    pub abi: String,
    pub android_release: String,
    pub sdk_int: u32,
    pub root_ok: bool,
    pub root_mode: String,
    pub frida_version: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub adb_ok: bool,
    pub adb_detail: String,
    pub android_home: Option<PathBuf>,
    pub starcy: ToolHandshake,
    pub dimic: ToolHandshake,
    pub available_avds: Vec<String>,
    pub target_probe: Option<DynamicTargetProbe>,
    pub notes: Vec<String>,
}

pub fn handshake_starcy(explicit: Option<&Path>) -> ToolHandshake {
    let Some(bin) = discover_starcy_binary(explicit) else {
        return ToolHandshake {
            name: "starcy".to_string(),
            path: None,
            version: None,
            ok: false,
            detail: "not found (set COMBINED_STARCY or pass --starcy-bin)".to_string(),
        };
    };
    let out = Command::new(&bin)
        .stdin(Stdio::null())
        .arg("--version-json")
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if let Ok(v) = serde_json::from_str::<Value>(&stdout) {
                let ver = v
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                ToolHandshake {
                    name: "starcy".to_string(),
                    path: Some(bin),
                    version: Some(ver.clone()),
                    ok: true,
                    detail: format!("protocol v1 ready ({ver})"),
                }
            } else {
                ToolHandshake {
                    name: "starcy".to_string(),
                    path: Some(bin),
                    version: None,
                    ok: true,
                    detail: "found (legacy version flag)".to_string(),
                }
            }
        }
        Ok(o) => ToolHandshake {
            name: "starcy".to_string(),
            path: Some(bin),
            version: None,
            ok: false,
            detail: format!("exited with {}", o.status),
        },
        Err(e) => ToolHandshake {
            name: "starcy".to_string(),
            path: Some(bin),
            version: None,
            ok: false,
            detail: format!("failed to launch: {e}"),
        },
    }
}

pub fn handshake_dimic(explicit: Option<&Path>) -> ToolHandshake {
    let Some(bin) = discover_dimic_binary(explicit) else {
        return ToolHandshake {
            name: "dimic".to_string(),
            path: None,
            version: None,
            ok: false,
            detail: "not found (set COMBINED_DIMIC or pass --dimic-bin)".to_string(),
        };
    };
    let out = Command::new(&bin)
        .stdin(Stdio::null())
        .arg("--version-json")
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if let Ok(v) = serde_json::from_str::<Value>(&stdout) {
                let ver = v
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                ToolHandshake {
                    name: "dimic".to_string(),
                    path: Some(bin),
                    version: Some(ver.clone()),
                    ok: true,
                    detail: format!("protocol v1 ready ({ver})"),
                }
            } else {
                ToolHandshake {
                    name: "dimic".to_string(),
                    path: Some(bin),
                    version: None,
                    ok: true,
                    detail: "found (legacy version flag)".to_string(),
                }
            }
        }
        Ok(o) => ToolHandshake {
            name: "dimic".to_string(),
            path: Some(bin),
            version: None,
            ok: false,
            detail: format!("exited with {}", o.status),
        },
        Err(e) => ToolHandshake {
            name: "dimic".to_string(),
            path: Some(bin),
            version: None,
            ok: false,
            detail: format!("failed to launch: {e}"),
        },
    }
}

/// Calls `android-dynamic-analyzer doctor --serial <S> --json` to probe root/Frida readiness up front.
pub fn probe_dynamic_target(dimic_bin: &Path, serial: &str) -> Option<DynamicTargetProbe> {
    let out = Command::new(dimic_bin)
        .stdin(Stdio::null())
        .args(["doctor", "--serial", serial, "--json"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(&stdout).ok()?;
    let frida_version = val
        .get("frida_version")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_string();
    let dev = val.get("device")?;
    if dev.is_null() {
        return None;
    }
    Some(DynamicTargetProbe {
        serial: dev
            .get("serial")
            .and_then(Value::as_str)
            .unwrap_or(serial)
            .to_string(),
        model: dev
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("Android")
            .to_string(),
        abi: dev
            .get("abi")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        android_release: dev
            .get("android_release")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string(),
        sdk_int: dev.get("sdk_int").and_then(Value::as_u64).unwrap_or(0) as u32,
        root_ok: dev.get("root_ok").and_then(Value::as_bool).unwrap_or(false),
        root_mode: dev
            .get("root_mode")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string(),
        frida_version,
        error: dev.get("error").and_then(Value::as_str).map(str::to_string),
    })
}

pub fn list_available_avds(android_home: Option<&Path>) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(sdk) = android_home {
        let name = if cfg!(windows) {
            "emulator.exe"
        } else {
            "emulator"
        };
        candidates.push(sdk.join("emulator").join(name));
    }
    candidates.push(PathBuf::from("emulator"));
    for bin in candidates {
        if let Ok(out) = Command::new(&bin)
            .stdin(Stdio::null())
            .arg("-list-avds")
            .output()
        {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                return raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("INFO"))
                    .map(str::to_string)
                    .collect();
            }
        }
    }
    Vec::new()
}

pub fn run_preflight(
    starcy_explicit: Option<&Path>,
    dimic_explicit: Option<&Path>,
    target_serial: Option<&str>,
) -> PreflightReport {
    let adb_out = Command::new("adb")
        .stdin(Stdio::null())
        .arg("version")
        .output();
    let (adb_ok, adb_detail) = match adb_out {
        Ok(o) if o.status.success() => {
            let line = String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("ok")
                .trim()
                .to_string();
            (true, line)
        }
        Ok(o) => (false, format!("adb exited with {}", o.status)),
        Err(e) => (false, format!("adb not found: {e}")),
    };

    let android_home = discover_android_home();
    let starcy = handshake_starcy(starcy_explicit);
    let dimic = handshake_dimic(dimic_explicit);
    let available_avds = Vec::new();
    let target_probe = match (dimic.path.as_deref(), target_serial) {
        (Some(bin), Some(serial)) => probe_dynamic_target(bin, serial),
        _ => None,
    };

    let mut notes = Vec::new();
    if android_home.is_none() {
        notes.push(
            "ANDROID_HOME not detected; native APK manifest/signature parsers will be used in fast profile."
                .to_string(),
        );
    }
    if let Some(ref probe) = target_probe {
        if !probe.root_ok {
            notes.push(format!(
                "Target {} is unrooted; dynamic analysis requires a rooted ADB-connected device or running emulator.",
                probe.serial
            ));
        }
    }

    PreflightReport {
        adb_ok,
        adb_detail,
        android_home,
        starcy,
        dimic,
        available_avds,
        target_probe,
        notes,
    }
}

pub fn print_preflight_summary(report: &PreflightReport, show_fix: bool) {
    println!("=== Combined Android Security Analyzer -- Preflight ===");
    println!(
        "[{}] adb: {}",
        if report.adb_ok { "OK" } else { "FAIL" },
        report.adb_detail
    );
    println!(
        "[{}] ANDROID_HOME: {}",
        if report.android_home.is_some() {
            "OK"
        } else {
            "WARN"
        },
        report
            .android_home
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not set".to_string())
    );
    println!(
        "[{}] starcy: {} ({})",
        if report.starcy.ok { "OK" } else { "FAIL" },
        report
            .starcy
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".to_string()),
        report.starcy.detail
    );
    println!(
        "[{}] dimic:  {} ({})",
        if report.dimic.ok { "OK" } else { "FAIL" },
        report
            .dimic
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".to_string()),
        report.dimic.detail
    );
    if let Some(ref probe) = report.target_probe {
        println!(
            "[{}] Dynamic target {}: {} | Android {} (API {}) | {} | root={} ({}) | frida={}",
            if probe.root_ok { "OK" } else { "WARN" },
            probe.serial,
            probe.model,
            probe.android_release,
            probe.sdk_int,
            probe.abi,
            if probe.root_ok { "yes" } else { "no" },
            probe.root_mode,
            probe.frida_version
        );
    }
    for n in &report.notes {
        println!("[NOTE] {n}");
    }
    if show_fix {
        if !report.adb_ok {
            println!("  fix: Install Android SDK Platform-Tools and add adb to PATH.");
        }
        if !report.starcy.ok {
            println!("  fix: Run `cargo build --release` in ../starcy or set COMBINED_STARCY.");
        }
        if !report.dimic.ok {
            println!("  fix: Run `cargo build --release` in ../dimic or set COMBINED_DIMIC.");
        }
        if report.android_home.is_none() {
            println!("  fix: Run `powershell -ExecutionPolicy Bypass -File .\\setup.ps1`.");
        }
    }
}
