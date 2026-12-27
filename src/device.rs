use crate::model::{AcquisitionMetadata, SplitDigest};
use crate::security::{
    atomic_write_str, sha256_file, validate_apk_filename, validate_package_name, validate_serial,
    CombinedError, Result, MAX_APK_BYTES, MAX_BUNDLE_BYTES,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedDevice {
    pub serial: String,
    pub model: String,
    pub android_release: String,
    pub sdk_int: u32,
    pub abi: String,
    pub is_emulator: bool,
    pub root_available: bool,
    pub root_method: String,
}

impl ConnectedDevice {
    pub fn kind_label(&self) -> &'static str {
        if self.is_emulator {
            "Emulator"
        } else {
            "Physical Phone"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppCategory {
    UserThirdParty,
    OemPreload,
    GoogleApp,
}

impl AppCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::UserThirdParty => "User",
            Self::OemPreload => "OEM",
            Self::GoogleApp => "Google",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub package_name: String,
    #[serde(default)]
    pub version_name: Option<String>,
    #[serde(default)]
    pub version_code: Option<u64>,
    #[serde(default)]
    pub installer: Option<String>,
    pub category: AppCategory,
    #[serde(default)]
    pub apk_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PulledApkSet {
    pub apk_files: Vec<PathBuf>,
    pub splits: Vec<SplitDigest>,
    pub metadata: AcquisitionMetadata,
}

#[derive(Debug, Clone)]
pub struct AdbClient {
    bin: PathBuf,
}

impl Default for AdbClient {
    fn default() -> Self {
        Self {
            bin: PathBuf::from("adb"),
        }
    }
}

fn build_install_multiple_args(
    target_serial: &str,
    allow_downgrade: bool,
    grant_permissions: bool,
) -> Vec<&str> {
    let mut args = vec!["-s", target_serial, "install-multiple", "-r"];
    if allow_downgrade {
        args.push("-d");
    }
    if grant_permissions {
        args.push("-g");
    }
    args
}

fn kill_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("pkill")
            .args(["-TERM", "-P", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn default_timeout_for_args(args: &[&str]) -> std::time::Duration {
    if args.first() == Some(&"pull") {
        std::time::Duration::from_secs(300)
    } else {
        std::time::Duration::from_secs(60)
    }
}

impl AdbClient {
    pub fn run(&self, serial: Option<&str>, args: &[&str]) -> Result<String> {
        self.run_with_timeout(serial, args, default_timeout_for_args(args))
    }

    pub fn run_with_timeout(
        &self,
        serial: Option<&str>,
        args: &[&str],
        timeout: std::time::Duration,
    ) -> Result<String> {
        let mut cmd = Command::new(&self.bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(s) = serial {
            validate_serial(s)?;
            cmd.args(["-s", s]);
        }
        cmd.args(args);
        let mut child = cmd
            .spawn()
            .map_err(|e| CombinedError::Adb(format!("failed running adb: {e}")))?;
        let pid = child.id();

        // Drain stdout and stderr concurrently to avoid pipe-buffer deadlocks.
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = std::io::Read::read_to_end(&mut out, &mut buf);
            }
            buf
        });
        let stderr_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = std::io::Read::read_to_end(&mut err, &mut buf);
            }
            buf
        });

        let start = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        kill_process_tree(pid);
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(CombinedError::Adb(format!(
                            "adb {:?} timed out after {:?}",
                            args, timeout
                        )));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e) => {
                    kill_process_tree(pid);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CombinedError::Adb(format!("failed waiting for adb: {e}")));
                }
            }
        };
        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();
        if !status.success() {
            let stderr_s = String::from_utf8_lossy(&stderr);
            let stdout_s = String::from_utf8_lossy(&stdout);
            return Err(CombinedError::Adb(format!(
                "adb {:?} failed: {} {}",
                args,
                stderr_s.trim(),
                stdout_s.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }

    /// Detects all authorized Android devices and emulators via `adb devices -l`.
    pub fn list_devices(&self) -> Result<Vec<ConnectedDevice>> {
        let raw = self.run(None, &["devices", "-l"])?;
        let mut devices = Vec::new();
        for line in raw.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let state = parts[1];
            if state == "unauthorized" || state == "offline" {
                eprintln!(
                    "[WARN] Device '{}' is '{state}' -- unlock and approve USB debugging if needed.",
                    parts[0]
                );
                continue;
            }
            if state != "device" {
                continue;
            }
            let serial = parts[0].to_string();
            if validate_serial(&serial).is_err() {
                continue;
            }
            let mut model = parts
                .iter()
                .find_map(|p| p.strip_prefix("model:"))
                .map(|m| m.replace('_', " "))
                .unwrap_or_else(|| "Android Device".to_string());
            if model.is_empty() {
                model = self
                    .run(Some(&serial), &["shell", "getprop", "ro.product.model"])
                    .unwrap_or_default()
                    .trim()
                    .to_string();
            }
            let android_release = self
                .run(
                    Some(&serial),
                    &["shell", "getprop", "ro.build.version.release"],
                )
                .unwrap_or_default()
                .trim()
                .to_string();
            let sdk_int: u32 = self
                .run(Some(&serial), &["shell", "getprop", "ro.build.version.sdk"])
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(0);
            let abi = self
                .run(Some(&serial), &["shell", "getprop", "ro.product.cpu.abi"])
                .unwrap_or_default()
                .trim()
                .to_string();
            let qemu_prop = self
                .run(Some(&serial), &["shell", "getprop", "ro.kernel.qemu"])
                .unwrap_or_default();
            let is_emulator = serial.starts_with("emulator-")
                || qemu_prop.trim() == "1"
                || model.to_ascii_lowercase().contains("sdk_gphone");
            let (root_available, root_method) = self.probe_root(&serial);

            devices.push(ConnectedDevice {
                serial,
                model,
                android_release: if android_release.is_empty() {
                    "?".into()
                } else {
                    android_release
                },
                sdk_int,
                abi: if abi.is_empty() {
                    "unknown".into()
                } else {
                    abi
                },
                is_emulator,
                root_available,
                root_method,
            });
        }
        Ok(devices)
    }

    fn probe_root(&self, serial: &str) -> (bool, String) {
        if let Ok(id) = self.run(Some(serial), &["shell", "id"]) {
            if id.contains("uid=0(") {
                return (true, "shell-root".to_string());
            }
        }
        if let Ok(id) = self.run(Some(serial), &["shell", "su", "0", "id"]) {
            if id.contains("uid=0(") {
                return (true, "su-0".to_string());
            }
        }
        if let Ok(id) = self.run(Some(serial), &["shell", "su", "-c", "id"]) {
            if id.contains("uid=0(") {
                return (true, "su".to_string());
            }
        }
        (false, "none".to_string())
    }

    /// Lists installed third-party packages with versionCode, installer attribution,
    /// and category filtering (`include_oem = false` hides Samsung/OEM/Google preloads).
    pub fn list_apps(&self, serial: &str, include_oem: bool) -> Result<Vec<InstalledApp>> {
        validate_serial(serial)?;
        let raw_system = self
            .run(Some(serial), &["shell", "pm", "list", "packages", "-s"])
            .unwrap_or_default();
        let system_pkgs: BTreeSet<String> = parse_package_list(&raw_system).into_iter().collect();

        // Rich metadata listing (`-i` installer, `--show-versioncode` versionCode)
        let raw_third_meta = self
            .run(
                Some(serial),
                &[
                    "shell",
                    "pm",
                    "list",
                    "packages",
                    "-3",
                    "-i",
                    "--show-versioncode",
                ],
            )
            .or_else(|_| self.run(Some(serial), &["shell", "pm", "list", "packages", "-3"]))?;

        let meta_map = parse_rich_package_lines(&raw_third_meta);
        let mut apps = Vec::new();
        for (pkg, (ver_code, installer)) in meta_map {
            if system_pkgs.contains(&pkg) || validate_package_name(&pkg).is_err() {
                continue;
            }
            let category = classify_app(&pkg);
            if !include_oem && category == AppCategory::OemPreload {
                continue;
            }
            apps.push(InstalledApp {
                package_name: pkg,
                version_name: None,
                version_code: ver_code,
                installer,
                category,
                apk_paths: Vec::new(),
            });
        }
        Ok(apps)
    }

    /// Backwards-compatible helper listing all third-party packages.
    pub fn list_third_party_apps(&self, serial: &str) -> Result<Vec<InstalledApp>> {
        self.list_apps(serial, true)
    }

    pub fn get_apk_paths(&self, serial: &str, package: &str) -> Result<Vec<String>> {
        validate_serial(serial)?;
        validate_package_name(package)?;
        let raw = self.run(Some(serial), &["shell", "pm", "path", package])?;
        let mut paths = Vec::new();
        for line in raw.lines() {
            if let Some(p) = line.trim().strip_prefix("package:") {
                let trimmed = p.trim();
                if trimmed.starts_with('/') && trimmed.ends_with(".apk") && !trimmed.contains("..")
                {
                    paths.push(trimmed.to_string());
                }
            }
        }
        if paths.is_empty() {
            return Err(CombinedError::Adb(format!(
                "no APK paths returned for '{package}' on '{serial}'"
            )));
        }
        Ok(paths)
    }

    pub fn query_package_metadata(&self, serial: &str, package: &str) -> AcquisitionMetadata {
        let mut meta = AcquisitionMetadata {
            package_name: package.to_string(),
            category: classify_app(package).label().to_string(),
            source_serial: serial.to_string(),
            pulled_at: Utc::now().to_rfc3339(),
            ..AcquisitionMetadata::default()
        };
        if let Ok(dump) = self.run(Some(serial), &["shell", "dumpsys", "package", package]) {
            for line in dump.lines() {
                let t = line.trim();
                if meta.version_name.is_none() {
                    if let Some(v) = t.strip_prefix("versionName=") {
                        let s = v.trim();
                        if !s.is_empty() {
                            meta.version_name = Some(s.to_string());
                        }
                    }
                }
                if meta.version_code.is_none() {
                    if let Some(v) = t.strip_prefix("versionCode=") {
                        let tok = v.split_whitespace().next().unwrap_or("");
                        if let Ok(code) = tok.parse::<u64>() {
                            meta.version_code = Some(code);
                        }
                    }
                }
                if meta.installer.is_none() {
                    if let Some(v) = t.strip_prefix("installerPackageName=") {
                        let s = v.trim();
                        if !s.is_empty() && s != "null" {
                            meta.installer = Some(format_installer(s));
                        }
                    }
                }
                if meta.first_install_time.is_none() {
                    if let Some(v) = t.strip_prefix("firstInstallTime=") {
                        let s = v.trim();
                        if !s.is_empty() {
                            meta.first_install_time = Some(s.to_string());
                        }
                    }
                }
                if meta.last_update_time.is_none() {
                    if let Some(v) = t.strip_prefix("lastUpdateTime=") {
                        let s = v.trim();
                        if !s.is_empty() {
                            meta.last_update_time = Some(s.to_string());
                        }
                    }
                }
            }
        }
        meta
    }

    /// Safely pulls ALL base and split APKs with per-file and total size caps,
    /// retains every SHA-256 digest, and writes `metadata.json` for chain of custody.
    pub fn pull_app_apks(
        &self,
        serial: &str,
        package: &str,
        dest_dir: &Path,
    ) -> Result<PulledApkSet> {
        validate_serial(serial)?;
        validate_package_name(package)?;
        let remote_paths = self.get_apk_paths(serial, package)?;
        fs::create_dir_all(dest_dir)?;

        let mut apk_files = Vec::with_capacity(remote_paths.len());
        let mut splits = Vec::with_capacity(remote_paths.len());
        let mut total_bytes: u64 = 0;

        for remote in remote_paths {
            let file_name = Path::new(&remote)
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    CombinedError::Validation(format!("invalid remote APK path '{remote}'"))
                })?;
            validate_apk_filename(file_name)?;
            let local_path = dest_dir.join(file_name);
            let local_str = local_path.to_str().ok_or_else(|| {
                CombinedError::Validation("non-UTF8 local APK destination path".into())
            })?;
            self.run(Some(serial), &["pull", &remote, local_str])?;
            let meta = fs::metadata(&local_path)?;
            let size = meta.len();
            if size == 0 || size > MAX_APK_BYTES {
                let _ = fs::remove_file(&local_path);
                return Err(CombinedError::Validation(format!(
                    "pulled APK '{file_name}' size {size} exceeds allowed bounds"
                )));
            }
            total_bytes = total_bytes.saturating_add(size);
            if total_bytes > MAX_BUNDLE_BYTES {
                let _ = fs::remove_file(&local_path);
                return Err(CombinedError::Validation(format!(
                    "total APK bundle for '{package}' exceeds {MAX_BUNDLE_BYTES} bytes"
                )));
            }
            let sha256 = sha256_file(&local_path)?;
            splits.push(SplitDigest {
                filename: file_name.to_string(),
                size_bytes: size,
                sha256,
            });
            apk_files.push(local_path);
        }

        let mut metadata = self.query_package_metadata(serial, package);
        metadata.splits = splits.clone();
        let _ = atomic_write_str(
            &dest_dir.join("metadata.json"),
            &serde_json::to_string_pretty(&metadata)?,
        );

        Ok(PulledApkSet {
            apk_files,
            splits,
            metadata,
        })
    }

    /// Phone-to-Emulator bridge installer with ABI mismatch checks and plain-English error messages.
    pub fn install_apks_on_target(
        &self,
        target_serial: &str,
        apks: &[PathBuf],
        package: Option<&str>,
    ) -> Result<()> {
        validate_serial(target_serial)?;
        if apks.is_empty() {
            return Err(CombinedError::Validation(
                "no APK files provided for install".into(),
            ));
        }

        // Pre-warn on obvious ABI mismatch (arm64-only split on x86_64 emulator)
        if let Ok(target_abi) = self.run(
            Some(target_serial),
            &["shell", "getprop", "ro.product.cpu.abi"],
        ) {
            let tabi = target_abi.trim();
            let has_arm64_split = apks.iter().any(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains("arm64"))
            });
            let has_x86_split = apks.iter().any(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains("x86"))
            });
            if tabi.contains("x86") && has_arm64_split && !has_x86_split {
                eprintln!(
                    "[WARN] Target '{target_serial}' ABI is '{tabi}' while APK set only contains arm64 splits. Native translation (libhoudini/ndk_translation) is required."
                );
            }
        }

        let mut cmd = Command::new(&self.bin);
        cmd.stdin(Stdio::null())
            .args(build_install_multiple_args(target_serial, false, false));
        for apk in apks {
            cmd.arg(apk);
        }
        let output = cmd
            .output()
            .map_err(|e| CombinedError::Adb(format!("failed running adb install-multiple: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let combined = format!("{} {}", stderr.trim(), stdout.trim());
            let hint = if combined.contains("INSTALL_FAILED_NO_MATCHING_ABIS") {
                " (Hint: target emulator ABI does not match app native libraries; use an ARM64 or native-translation AVD)"
            } else if combined.contains("INSTALL_FAILED_OLDER_SDK") {
                " (Hint: app minSdkVersion is higher than target device API level)"
            } else if combined.contains("INSTALL_FAILED_UPDATE_INCOMPATIBLE") {
                " (Hint: existing install on target uses a different signing key; uninstall it first)"
            } else {
                ""
            };
            return Err(CombinedError::Adb(format!(
                "adb install-multiple failed: {combined}{hint}"
            )));
        }

        if let Some(pkg) = package {
            let meta = self.query_package_metadata(target_serial, pkg);
            println!(
                "[OK] Verified on {target_serial}: {pkg} (versionName={}, versionCode={})",
                meta.version_name.as_deref().unwrap_or("?"),
                meta.version_code
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".to_string())
            );
        }
        Ok(())
    }
}

pub fn classify_app(pkg: &str) -> AppCategory {
    let l = pkg.to_ascii_lowercase();
    if l.starts_with("com.samsung.")
        || l.starts_with("com.sec.android.")
        || l.starts_with("com.android.samsung.")
        || l == "com.google.android.contactkeys"
        || l == "com.google.android.safetycore"
    {
        AppCategory::OemPreload
    } else if l.starts_with("com.google.") {
        AppCategory::GoogleApp
    } else {
        AppCategory::UserThirdParty
    }
}

fn format_installer(raw: &str) -> String {
    match raw.trim() {
        "com.android.vending" => "Play Store".to_string(),
        "com.sec.android.app.samsungapps" => "Galaxy Store".to_string(),
        "com.amazon.venezia" => "Amazon Appstore".to_string(),
        "null" | "" => "Sideload/ADB".to_string(),
        other => other.to_string(),
    }
}

pub fn parse_package_list(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|line| line.trim().strip_prefix("package:"))
        .map(|s| s.split_whitespace().next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_rich_package_lines(raw: &str) -> BTreeMap<String, (Option<u64>, Option<String>)> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("package:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(pkg) = parts.next() else {
            continue;
        };
        let mut version_code = None;
        let mut installer = None;
        for tok in parts {
            if let Some(vc) = tok.strip_prefix("versionCode:") {
                version_code = vc.parse::<u64>().ok();
            } else if let Some(inst) = tok.strip_prefix("installer=") {
                installer = Some(format_installer(inst));
            }
        }
        map.insert(pkg.to_string(), (version_code, installer));
    }
    map
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod rel03_install_flag_tests {
    use super::*;

    #[test]
    fn default_install_flags_omit_grant_and_downgrade() {
        let args = build_install_multiple_args("emulator-5554", false, false);
        assert!(args.contains(&"-r"));
        assert!(!args.contains(&"-g"));
        assert!(!args.contains(&"-d"));
    }

    #[test]
    fn pull_uses_extended_timeout() {
        assert_eq!(
            default_timeout_for_args(&["pull", "/data/app/base.apk", "base.apk"]),
            std::time::Duration::from_secs(300)
        );
        assert_eq!(
            default_timeout_for_args(&["devices", "-l"]),
            std::time::Duration::from_secs(60)
        );
    }

    #[test]
    fn adb_large_output_does_not_deadlock() {
        #[cfg(windows)]
        let (client, args) = (
            AdbClient {
                bin: PathBuf::from("powershell"),
            },
            [
                "-NoProfile",
                "-Command",
                "$s='A'*300000; [Console]::Out.Write($s); [Console]::Error.Write($s)",
            ],
        );
        #[cfg(not(windows))]
        let (client, args) = (
            AdbClient {
                bin: PathBuf::from("sh"),
            },
            [
                "-c",
                "head -c 300000 /dev/zero | tr '\\0' A; head -c 300000 /dev/zero | tr '\\0' B >&2",
                "_",
            ],
        );
        let out = client
            .run_with_timeout(None, &args, std::time::Duration::from_secs(5))
            .expect("must not deadlock or time out on large stdout/stderr");
        assert!(out.len() >= 256 * 1024, "got {} bytes", out.len());
    }
}
