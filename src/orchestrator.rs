use crate::correlate::{
    correlate_static_and_dynamic, parse_dimic_session_full, parse_starcy_report_full,
};
use crate::device::{AdbClient, ConnectedDevice, InstalledApp};
use crate::hints::{
    extract_hints_from_starcy_json, parse_selection_tokens, print_dynamic_hints_table,
    AppDynamicHints,
};
use crate::model::{
    AcquisitionMetadata, AppAssessmentResult, CoverageSummaryView, ScanMode, ScanProfileChoice,
    SplitDigest,
};
use crate::preflight::{print_preflight_summary, probe_dynamic_target, run_preflight};
use crate::report::{write_report_bundle, ReportBundle};
use crate::security::{
    atomic_write_str, discover_android_home, discover_dimic_binary, discover_starcy_binary,
    sanitize_segment, sha256_file, validate_package_name, CombinedError, Result,
};
use crate::state::{AppJobPhase, AppJobRecord, RunState};
use chrono::Utc;
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Instant;

pub struct OrchestratorConfig {
    pub mode: ScanMode,
    pub profile: ScanProfileChoice,
    pub serial: Option<String>,
    pub dynamic_target_serial: Option<String>,
    pub package: Option<String>,
    pub packages: Vec<String>,
    pub include_oem: bool,
    pub dynamic_packages: Vec<String>,
    pub run_dynamic: Option<bool>,
    pub dynamic_duration_secs: u64,
    pub jobs: Option<usize>,
    pub offline: bool,
    pub no_tui: bool,
    pub output_dir: PathBuf,
    pub starcy_bin: Option<PathBuf>,
    pub dimic_bin: Option<PathBuf>,
    pub non_interactive: bool,
}

#[derive(Debug, Clone)]
pub struct WorkerSlotStatus {
    pub worker_id: usize,
    pub package: Option<String>,
    pub stage: String,
    pub active_tools: Vec<String>,
    pub started_at: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct StageProgressRecord {
    pub stage: String,
    pub status: String,
    pub duration_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct LiveDashboardState {
    pub title: String,
    pub profile: String,
    pub total_apps: usize,
    pub completed: usize,
    pub failed: usize,
    pub started_at: Instant,
    pub workers: Vec<WorkerSlotStatus>,
    pub completed_stages: VecDeque<StageProgressRecord>,
    pub logs: VecDeque<String>,
}

impl LiveDashboardState {
    pub fn new(total_apps: usize, worker_count: usize) -> Self {
        Self::new_with_meta("Static Analysis", "fast", total_apps, worker_count)
    }

    pub fn new_with_meta(
        title: impl Into<String>,
        profile: impl Into<String>,
        total_apps: usize,
        worker_count: usize,
    ) -> Self {
        let workers = (0..worker_count)
            .map(|i| WorkerSlotStatus {
                worker_id: i + 1,
                package: None,
                stage: "idle".to_string(),
                active_tools: Vec::new(),
                started_at: None,
            })
            .collect();
        Self {
            title: title.into(),
            profile: profile.into(),
            total_apps,
            completed: 0,
            failed: 0,
            started_at: Instant::now(),
            workers,
            completed_stages: VecDeque::with_capacity(64),
            logs: VecDeque::with_capacity(64),
        }
    }

    pub fn push_stage_done(&mut self, rec: StageProgressRecord) {
        if self.completed_stages.len() >= 64 {
            self.completed_stages.pop_front();
        }
        self.completed_stages.push_back(rec);
    }

    pub fn push_log(&mut self, msg: String) {
        if self.logs.len() >= 64 {
            self.logs.pop_front();
        }
        self.logs.push_back(msg);
    }
}

pub fn compute_default_jobs() -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    (cores / 4).clamp(1, 3)
}

fn per_worker_threads(jobs: usize) -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    crate::scheduler::compute_worker_budget(8192, cores, jobs).threads_per_worker
}

fn per_worker_jvm_xmx_mb(jobs: usize) -> u32 {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    crate::scheduler::compute_worker_budget(8192, cores, jobs).jvm_xmx_mb as u32
}

/// PERF-04: Returns the existing `static/report.json` path when the app's
/// `versionCode` and split SHA-256 digests match the previously scanned snapshot.
pub fn try_reuse_unchanged_static_report(
    static_dir: &Path,
    current_version_code: Option<u64>,
    current_splits: &[crate::model::SplitDigest],
) -> Option<PathBuf> {
    let report_json = static_dir.join("report.json");
    if !report_json.is_file() {
        return None;
    }
    let meta_dir = static_dir.parent()?.join("apks");
    let prev = load_acquisition_metadata(&meta_dir)?;
    if should_skip_unchanged_app(current_version_code, current_splits, &prev) {
        Some(report_json)
    } else {
        None
    }
}

/// Installs a one-time cooperative Ctrl+C handler returning the shared cancel flag.
pub fn install_cancel_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let flag_cb = Arc::clone(&flag);
    let _ = ctrlc::set_handler(move || {
        if flag_cb.swap(true, Ordering::SeqCst) {
            eprintln!("\n[WARN] Second Ctrl+C received; terminating.");
            std::process::exit(130);
        } else {
            eprintln!(
                "\n[WARN] Ctrl+C received -- stopping new jobs, finishing current work, and writing partial report..."
            );
        }
    });
    flag
}

pub fn run_orchestrator(cfg: OrchestratorConfig) -> Result<PathBuf> {
    let cancel = install_cancel_flag();
    let adb = AdbClient::default();
    let devices = adb.list_devices()?;
    if devices.is_empty() {
        return Err(CombinedError::Adb(
            "no authorized Android devices or emulators detected via `adb devices -l`".into(),
        ));
    }

    let source_device = pick_device(
        "Select SOURCE device (apps to pull/scan)",
        &devices,
        cfg.serial.as_deref(),
        cfg.non_interactive,
    )?;
    println!(
        "[OK] Source device: [{}] {} ({}, Android {}, {}, root={})",
        source_device.kind_label(),
        source_device.serial,
        source_device.model,
        source_device.android_release,
        source_device.abi,
        if source_device.root_available {
            "yes"
        } else {
            "no"
        }
    );

    let starcy_exe = discover_starcy_binary(cfg.starcy_bin.as_deref()).ok_or_else(|| {
        CombinedError::Tool(
            "starcy executable not found (set COMBINED_STARCY or pass --starcy-bin)".into(),
        )
    })?;
    let dimic_exe = discover_dimic_binary(cfg.dimic_bin.as_deref());

    // Up-front dynamic readiness gate BEFORE starting any static scans (fixes W1).
    let mut resolved_dyn_target: Option<ConnectedDevice> = None;
    let wants_dynamic = cfg.run_dynamic != Some(false);
    if wants_dynamic {
        let candidate_serial = cfg
            .dynamic_target_serial
            .as_deref()
            .unwrap_or(&source_device.serial);
        let pre = run_preflight(
            Some(&starcy_exe),
            dimic_exe.as_deref(),
            Some(candidate_serial),
        );
        if cfg.run_dynamic == Some(true) || !cfg.non_interactive {
            let root_ok = pre
                .target_probe
                .as_ref()
                .map(|p| p.root_ok)
                .unwrap_or_else(|| {
                    devices
                        .iter()
                        .find(|d| d.serial == candidate_serial)
                        .is_some_and(|d| d.root_available)
                });
            if root_ok {
                resolved_dyn_target = devices
                    .iter()
                    .find(|d| d.serial == candidate_serial)
                    .cloned();
            } else if cfg.run_dynamic == Some(true) && cfg.non_interactive {
                return Err(CombinedError::Adb(format!(
                    "dynamic target '{candidate_serial}' is unrooted; provide a rooted --dynamic-target-serial or AVD"
                )));
            } else if !cfg.non_interactive {
                println!(
                    "\n[WARN] Dynamic target '{candidate_serial}' is unrooted (cannot attach Frida directly)."
                );
                let rooted_alts: Vec<&ConnectedDevice> =
                    devices.iter().filter(|d| d.root_available).collect();
                if !rooted_alts.is_empty() {
                    println!("  Connected rooted targets available for APK bridge-install:");
                    for (i, d) in rooted_alts.iter().enumerate() {
                        println!(
                            "    {}. [{}] {} ({}, Android {}, {})",
                            i + 1,
                            d.kind_label(),
                            d.serial,
                            d.model,
                            d.android_release,
                            d.abi
                        );
                    }
                    print!(
                        "  Choose rooted target number, 's' for static-only, or 'q' to abort [s]: "
                    );
                    io::stdout().flush()?;
                    let mut ans = String::new();
                    io::stdin().read_line(&mut ans)?;
                    let t = ans.trim().to_ascii_lowercase();
                    if t == "q" {
                        return Err(CombinedError::Validation("aborted by user".into()));
                    } else if let Ok(n) = t.parse::<usize>() {
                        if n >= 1 && n <= rooted_alts.len() {
                            resolved_dyn_target = Some(rooted_alts[n - 1].clone());
                        }
                    }
                } else {
                    print!("  Continue in STATIC-ONLY mode? [Y/n]: ");
                    io::stdout().flush()?;
                    let mut ans = String::new();
                    io::stdin().read_line(&mut ans)?;
                    let t = ans.trim().to_ascii_lowercase();
                    if t == "n" || t == "no" {
                        return Err(CombinedError::Validation("aborted by user".into()));
                    }
                }
            }
        }
    }

    let apps = adb.list_apps(&source_device.serial, cfg.include_oem)?;
    if apps.is_empty() {
        return Err(CombinedError::Adb(format!(
            "no matching third-party apps found on '{}' (try --include-oem)",
            source_device.serial
        )));
    }

    let target_apps = if !cfg.packages.is_empty() {
        let mut out = Vec::new();
        for p in &cfg.packages {
            validate_package_name(p)?;
            out.push(
                apps.iter()
                    .find(|a| &a.package_name == p)
                    .cloned()
                    .unwrap_or(InstalledApp {
                        package_name: p.clone(),
                        version_name: None,
                        version_code: None,
                        installer: None,
                        category: crate::device::classify_app(p),
                        apk_paths: Vec::new(),
                    }),
            );
        }
        out
    } else {
        match cfg.mode {
            ScanMode::CompletePhone => {
                println!(
                    "[STEP] Complete Phone mode: {} apps selected (OEM preloads {}).",
                    apps.len(),
                    if cfg.include_oem {
                        "included"
                    } else {
                        "filtered out"
                    }
                );
                apps
            }
            ScanMode::SelectedApp => {
                let app = pick_single_app(&apps, cfg.package.as_deref(), cfg.non_interactive)?;
                vec![app]
            }
            ScanMode::LocalArtifact => {
                return Err(CombinedError::Validation(
                    "local artifact mode must call run_local_scan".into(),
                ));
            }
        }
    };

    let safe_serial = sanitize_segment(&source_device.serial)?;
    let run_id = format!("{}-{}", safe_serial, Utc::now().format("%Y%m%d-%H%M%S"));
    let run_dir = cfg.output_dir.join(&safe_serial);
    fs::create_dir_all(&run_dir)?;

    let mut job_records = Vec::with_capacity(target_apps.len());
    for app in &target_apps {
        let safe_pkg = sanitize_segment(&app.package_name)?;
        let app_dir = run_dir.join(&safe_pkg);
        job_records.push(AppJobRecord {
            package_name: app.package_name.clone(),
            phase: AppJobPhase::Pending,
            apk_dir: app_dir.join("apks"),
            static_dir: app_dir.join("static"),
            dynamic_session_dir: None,
            splits: Vec::new(),
            duration_ms: 0,
            error: None,
        });
    }

    let mut run_state = RunState::new(
        run_id.clone(),
        cfg.mode,
        cfg.profile,
        Some(source_device.serial.clone()),
        resolved_dyn_target.as_ref().map(|d| d.serial.clone()),
        job_records,
    );
    run_state.save_atomic(&run_dir)?;

    let jobs = cfg
        .jobs
        .unwrap_or_else(compute_default_jobs)
        .clamp(1, target_apps.len().clamp(1, 8));
    println!(
        "[STEP] Starting pipelined acquisition + {} parallel static worker(s) (profile={})...",
        jobs,
        cfg.profile.as_str()
    );

    let state_arc = Arc::new(Mutex::new(run_state));
    let title = match cfg.mode {
        ScanMode::CompletePhone => format!("Complete Phone Scan: {}", source_device.serial),
        ScanMode::SelectedApp => format!("Selected App Scan: {}", source_device.serial),
        ScanMode::LocalArtifact => "Local Static Scan".to_string(),
    };
    let dash = Arc::new(Mutex::new(LiveDashboardState::new_with_meta(
        title,
        cfg.profile.as_str(),
        target_apps.len(),
        jobs,
    )));
    let use_live_tui = !cfg.no_tui && io::stdout().is_terminal();
    let cleanup_after_static = resolved_dyn_target
        .as_ref()
        .is_none_or(|dt| dt.serial == source_device.serial);
    let results = if use_live_tui {
        let serial_bg = source_device.serial.clone();
        let apps_bg = target_apps.clone();
        let run_dir_bg = run_dir.clone();
        let starcy_bg = starcy_exe.clone();
        let cancel_bg = Arc::clone(&cancel);
        let state_bg = Arc::clone(&state_arc);
        let dash_bg = Arc::clone(&dash);
        let profile_bg = cfg.profile;
        let offline_bg = cfg.offline;
        crate::tui::run_with_live_tui(dash, move || {
            execute_pipelined_static_scan(
                &serial_bg,
                &apps_bg,
                &run_dir_bg,
                &starcy_bg,
                profile_bg,
                jobs,
                offline_bg,
                &cancel_bg,
                state_bg,
                dash_bg,
                true,
                cleanup_after_static,
            )
        })?
    } else {
        execute_pipelined_static_scan(
            &source_device.serial,
            &target_apps,
            &run_dir,
            &starcy_exe,
            cfg.profile,
            jobs,
            cfg.offline,
            &cancel,
            Arc::clone(&state_arc),
            Arc::clone(&dash),
            false,
            cleanup_after_static,
        )?
    };

    let mut final_results = results;
    let all_hints: Vec<AppDynamicHints> = final_results.iter().map(|r| r.hints.clone()).collect();
    print_dynamic_hints_table(&all_hints);

    // Only offer/run dynamic analysis when a capable (rooted/AVD) target is resolved.
    if let Some(ref dyn_target) = resolved_dyn_target {
        if !cancel.load(Ordering::Relaxed) {
            let selected = match cfg.mode {
                ScanMode::CompletePhone => select_dynamic_apps_multi(&final_results, &cfg)?,
                ScanMode::SelectedApp => select_dynamic_app_single(&final_results, &cfg)?,
                ScanMode::LocalArtifact => Vec::new(),
            };
            if !selected.is_empty() {
                if let Some(ref dimic_path) = dimic_exe {
                    let bridge_needed = dyn_target.serial != source_device.serial;
                    for pkg in selected {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let safe_pkg = sanitize_segment(&pkg)?;
                        let app_dir = run_dir.join(&safe_pkg);
                        let apk_dir = app_dir.join("apks");
                        let static_dir = app_dir.join("static");
                        let dyn_out = app_dir.join("dynamic");
                        if bridge_needed {
                            let apks = collect_apk_files(&apk_dir);
                            println!(
                                "[STEP] Bridging {pkg} ({} APK split(s)) onto {}...",
                                apks.len(),
                                dyn_target.serial
                            );
                            if let Err(e) =
                                adb.install_apks_on_target(&dyn_target.serial, &apks, Some(&pkg))
                            {
                                eprintln!("[WARN] Bridge install failed for {pkg}: {e}");
                                if let Some(r) =
                                    final_results.iter_mut().find(|x| x.package_name == pkg)
                                {
                                    r.errors.push(format!("bridge install failed: {e}"));
                                }
                                continue;
                            }
                        }

                        let hints_file = static_dir.join("combined_hints.json");
                        let hints_opt = hints_file.is_file().then_some(hints_file.as_path());
                        println!(
                            "[STEP] Launching Dimic dynamic analysis for {pkg} on {}...",
                            dyn_target.serial
                        );
                        match run_dimic_scan(
                            dimic_path,
                            &dyn_target.serial,
                            &pkg,
                            &dyn_out,
                            cfg.dynamic_duration_secs,
                            cfg.offline,
                            cfg.no_tui,
                            hints_opt,
                        ) {
                            Ok(session_dir) => {
                                if let Ok(mut st) = state_arc.lock() {
                                    if let Some(rec) =
                                        st.apps.iter_mut().find(|a| a.package_name == pkg)
                                    {
                                        rec.phase = AppJobPhase::DynamicCompleted;
                                        rec.dynamic_session_dir = Some(session_dir.clone());
                                    }
                                    let _ = st.save_atomic(&run_dir);
                                }
                                merge_dynamic_into_result(
                                    &mut final_results,
                                    &pkg,
                                    &static_dir,
                                    &session_dir,
                                );
                            }
                            Err(e) => {
                                eprintln!("[WARN] Dynamic scan failed for {pkg}: {e}");
                                if let Ok(mut st) = state_arc.lock() {
                                    st.update_phase(
                                        &pkg,
                                        AppJobPhase::DynamicFailed,
                                        Some(e.to_string()),
                                        None,
                                    );
                                    let _ = st.save_atomic(&run_dir);
                                }
                                if let Some(r) =
                                    final_results.iter_mut().find(|x| x.package_name == pkg)
                                {
                                    r.errors.push(e.to_string());
                                }
                            }
                        }
                    }
                } else {
                    eprintln!("[WARN] dimic executable not found; skipping dynamic analysis.");
                }
            }
        }
    } else if cfg.mode == ScanMode::SelectedApp {
        println!("[INFO] Static-only run -- emitting static overall report.");
    }

    if cancel.load(Ordering::Relaxed) {
        if let Ok(mut st) = state_arc.lock() {
            st.interrupted = true;
            let _ = st.save_atomic(&run_dir);
        }
    }

    // Delete pulled APKs after static/dynamic analysis completes to save disk space.
    for app in &target_apps {
        if let Ok(safe_pkg) = sanitize_segment(&app.package_name) {
            cleanup_pulled_apks(&run_dir.join(safe_pkg).join("apks"));
        }
    }

    let bundle = ReportBundle::from_results_with_target(
        run_id,
        cfg.mode,
        source_device,
        resolved_dyn_target,
        final_results,
    );
    let html_path = write_report_bundle(&run_dir, &bundle)?;
    println!(
        "\n[OK] Report ({}) written to: {}",
        bundle.report_kind,
        html_path.display()
    );
    Ok(html_path)
}

/// Scans a local `.apk`, `.apks`, `.xapk`, `.apkm`, or directory of split APKs without any phone.
pub fn run_local_scan(
    target_path: &Path,
    output_dir: &Path,
    profile: ScanProfileChoice,
    offline: bool,
    starcy_bin: Option<&Path>,
) -> Result<PathBuf> {
    run_local_scan_with_dash(target_path, output_dir, profile, offline, starcy_bin, None)
}

/// Scans a local artifact while optionally updating a live `ratatui` dashboard.
pub fn run_local_scan_with_dash(
    target_path: &Path,
    output_dir: &Path,
    profile: ScanProfileChoice,
    offline: bool,
    starcy_bin: Option<&Path>,
    dash: Option<Arc<Mutex<LiveDashboardState>>>,
) -> Result<PathBuf> {
    if !target_path.exists() {
        return Err(CombinedError::Validation(format!(
            "local artifact '{}' does not exist",
            target_path.display()
        )));
    }
    let starcy_exe = discover_starcy_binary(starcy_bin).ok_or_else(|| {
        CombinedError::Tool("starcy executable not found (set COMBINED_STARCY)".into())
    })?;
    let apk_files = if target_path.is_dir() {
        collect_apk_files(target_path)
    } else {
        vec![target_path.to_path_buf()]
    };
    if apk_files.is_empty() {
        return Err(CombinedError::Validation(format!(
            "no APK files found in '{}'",
            target_path.display()
        )));
    }

    let pkg_label = target_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("local_app")
        .to_string();
    let safe_pkg = sanitize_segment(&pkg_label)?;
    let run_id = format!("local-{}", Utc::now().format("%Y%m%d-%H%M%S"));
    let run_dir = output_dir.join("local");
    let static_dir = run_dir.join(&safe_pkg).join("static");
    fs::create_dir_all(&static_dir)?;

    let mut splits = Vec::new();
    for apk in &apk_files {
        if let (Ok(meta), Ok(hash)) = (fs::metadata(apk), sha256_file(apk)) {
            splits.push(SplitDigest {
                filename: apk
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("app.apk")
                    .to_string(),
                size_bytes: meta.len(),
                sha256: hash,
            });
        }
    }

    if let Some(ref d) = dash {
        if let Ok(mut guard) = d.lock() {
            if let Some(slot) = guard.workers.get_mut(0) {
                slot.package = Some(pkg_label.clone());
                slot.stage = "stage0.intake".to_string();
                slot.started_at = Some(Instant::now());
            }
            guard.push_log(format!(
                "Launching starcy ({}) on {}",
                profile.as_str(),
                pkg_label
            ));
        }
    }

    let report_json = run_starcy_scan_with_progress(
        &starcy_exe,
        &apk_files,
        &static_dir,
        profile,
        per_worker_threads(1),
        per_worker_jvm_xmx_mb(1),
        offline,
        dash.as_ref().map(|d| (0, Arc::clone(d))),
    )?;

    if let Some(ref d) = dash {
        if let Ok(mut guard) = d.lock() {
            guard.completed = 1;
            if let Some(slot) = guard.workers.get_mut(0) {
                slot.stage = "done".to_string();
                slot.active_tools.clear();
            }
        }
    }

    let mut res = build_result_from_static(&pkg_label, &report_json, None);
    res.acquisition = Some(AcquisitionMetadata {
        package_name: pkg_label.clone(),
        category: "Local".to_string(),
        source_serial: "local-file".to_string(),
        pulled_at: Utc::now().to_rfc3339(),
        splits,
        signer_sha256: res
            .acquisition
            .as_ref()
            .and_then(|a| a.signer_sha256.clone()),
        ..AcquisitionMetadata::default()
    });

    let fake_device = ConnectedDevice {
        serial: "local-artifact".to_string(),
        model: "Local File Scan".to_string(),
        android_release: "n/a".to_string(),
        sdk_int: 0,
        abi: "multi".to_string(),
        is_emulator: false,
        root_available: false,
        root_method: "none".to_string(),
    };
    let bundle =
        ReportBundle::from_results(run_id, ScanMode::LocalArtifact, fake_device, vec![res]);
    let html_path = write_report_bundle(&run_dir, &bundle)?;
    println!("[OK] Local scan report written to: {}", html_path.display());
    Ok(html_path)
}

/// After a local static scan completes, displays evidence-gated hints and prompts `[y/N]`
/// to install the APK(s) on a rooted ADB device/emulator and run Dimic dynamic analysis.
pub fn prompt_and_run_dynamic_for_local(
    target_path: &Path,
    output_dir: &Path,
    dimic_bin: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let pkg_label = target_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("local_app")
        .to_string();
    let safe_pkg = sanitize_segment(&pkg_label)?;
    let run_dir = output_dir.join("local");
    let app_dir = run_dir.join(&safe_pkg);
    let static_dir = app_dir.join("static");
    let report_json = static_dir.join("report.json");
    if !report_json.is_file() {
        return Ok(None);
    }

    let real_pkg = fs::read_to_string(&report_json)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| {
            v.get("metadata")
                .and_then(|m| m.get("package_name"))
                .and_then(Value::as_str)
                .filter(|p| !p.trim().is_empty())
                .map(|p| p.trim().to_string())
        })
        .unwrap_or_else(|| pkg_label.clone());

    let res = build_result_from_static(&real_pkg, &report_json, None);
    print_dynamic_hints_table(std::slice::from_ref(&res.hints));

    print!("Run dynamic analysis for '{real_pkg}' now? [y/N]: ");
    io::stdout().flush()?;
    let mut ans = String::new();
    io::stdin().read_line(&mut ans)?;
    if !matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(None);
    }

    let adb = AdbClient::default();
    let devices = adb.list_devices()?;
    let rooted: Vec<ConnectedDevice> = devices.into_iter().filter(|d| d.root_available).collect();
    let target_device = match rooted.len() {
        0 => {
            println!(
                "[WARN] No rooted ADB device or emulator connected. Skipping dynamic analysis."
            );
            return Ok(None);
        }
        1 => rooted[0].clone(),
        _ => {
            println!("\nRooted ADB devices available for dynamic analysis:");
            for (i, d) in rooted.iter().enumerate() {
                println!(
                    "  {}. [{}] {} | {} | Android {} | {}",
                    i + 1,
                    d.kind_label(),
                    d.serial,
                    d.model,
                    d.android_release,
                    d.abi
                );
            }
            print!("Select target device [1-{}]: ", rooted.len());
            io::stdout().flush()?;
            let mut choice = String::new();
            io::stdin().read_line(&mut choice)?;
            let idx = choice.trim().parse::<usize>().unwrap_or(0);
            if idx == 0 || idx > rooted.len() {
                println!("[INFO] Cancelled dynamic analysis.");
                return Ok(None);
            }
            rooted[idx - 1].clone()
        }
    };

    let dimic_exe = discover_dimic_binary(dimic_bin).ok_or_else(|| {
        CombinedError::Tool("dimic executable not found (set COMBINED_DIMIC)".into())
    })?;
    let apk_files = if target_path.is_dir() {
        collect_apk_files(target_path)
    } else {
        vec![target_path.to_path_buf()]
    };
    println!(
        "[STEP] Installing {} APK file(s) for {real_pkg} onto {}...",
        apk_files.len(),
        target_device.serial
    );
    adb.install_apks_on_target(&target_device.serial, &apk_files, Some(&real_pkg))?;

    let dyn_out = app_dir.join("dynamic");
    let hints_file = static_dir.join("combined_hints.json");
    let hints_opt = hints_file.is_file().then_some(hints_file.as_path());
    println!(
        "[STEP] Launching Dimic dynamic analysis for {real_pkg} on {}...",
        target_device.serial
    );
    let session_dir = run_dimic_scan(
        &dimic_exe,
        &target_device.serial,
        &real_pkg,
        &dyn_out,
        0,
        false,
        false,
        hints_opt,
    )?;

    let mut results = vec![res];
    merge_dynamic_into_result(&mut results, &real_pkg, &static_dir, &session_dir);
    let run_id = format!("local-unified-{}", Utc::now().format("%Y%m%d-%H%M%S"));
    let bundle = ReportBundle::from_results_with_target(
        run_id,
        ScanMode::SelectedApp,
        target_device.clone(),
        Some(target_device),
        results,
    );
    let unified_html = write_report_bundle(&run_dir, &bundle)?;
    println!(
        "[OK] Unified report (static + dynamic) written to: {}",
        unified_html.display()
    );
    Ok(Some(unified_html))
}

/// Acquisition-only mode: pulls all base + split APKs and writes `metadata.json` with SHA-256 digests.
pub fn run_pull_only(
    serial: &str,
    packages: &[String],
    pull_all: bool,
    include_oem: bool,
    out_dir: &Path,
) -> Result<usize> {
    let adb = AdbClient::default();
    let targets: Vec<String> = if pull_all || packages.is_empty() {
        adb.list_apps(serial, include_oem)?
            .into_iter()
            .map(|a| a.package_name)
            .collect()
    } else {
        packages.to_vec()
    };
    fs::create_dir_all(out_dir)?;
    let mut pulled_count = 0usize;
    for pkg in targets {
        let safe_pkg = sanitize_segment(&pkg)?;
        let dest = out_dir.join(&safe_pkg);
        println!("[STEP] Pulling {pkg} -> {}...", dest.display());
        match adb.pull_app_apks(serial, &pkg, &dest) {
            Ok(set) => {
                println!(
                    "[OK] Pulled {} split(s) for {pkg} (versionCode={})",
                    set.splits.len(),
                    set.metadata
                        .version_code
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".to_string())
                );
                pulled_count += 1;
            }
            Err(e) => eprintln!("[WARN] Failed pulling {pkg}: {e}"),
        }
    }
    Ok(pulled_count)
}

/// Resumes an interrupted or partial run directory, skipping completed static jobs.
pub fn run_resume(
    run_dir: &Path,
    jobs_override: Option<usize>,
    offline: bool,
    starcy_bin: Option<&Path>,
) -> Result<PathBuf> {
    let cancel = install_cancel_flag();
    let mut state = RunState::load(run_dir)?;
    let starcy_exe = discover_starcy_binary(starcy_bin).ok_or_else(|| {
        CombinedError::Tool("starcy executable not found (set COMBINED_STARCY)".into())
    })?;
    let source_serial = state
        .source_serial
        .clone()
        .unwrap_or_else(|| "unknown".to_string());

    let pending: Vec<InstalledApp> = state
        .apps
        .iter()
        .filter(|a| {
            !matches!(
                a.phase,
                AppJobPhase::StaticCompleted
                    | AppJobPhase::DynamicCompleted
                    | AppJobPhase::DynamicFailed
            )
        })
        .map(|a| InstalledApp {
            package_name: a.package_name.clone(),
            version_name: None,
            version_code: None,
            installer: None,
            category: crate::device::classify_app(&a.package_name),
            apk_paths: Vec::new(),
        })
        .collect();

    if !pending.is_empty() {
        let jobs = jobs_override
            .unwrap_or_else(compute_default_jobs)
            .clamp(1, pending.len().clamp(1, 8));
        println!(
            "[STEP] Resuming {} remaining app(s) with {} worker(s)...",
            pending.len(),
            jobs
        );
        state.interrupted = false;
        let state_arc = Arc::new(Mutex::new(state.clone()));
        let dash = Arc::new(Mutex::new(LiveDashboardState::new(pending.len(), jobs)));
        let _ = execute_pipelined_static_scan(
            &source_serial,
            &pending,
            run_dir,
            &starcy_exe,
            state.profile,
            jobs,
            offline,
            &cancel,
            state_arc,
            dash,
            false,
            true,
        )?;
    }

    rerender_report(run_dir)
}

/// Re-renders the unified HTML/JSON/SARIF/VEX report bundle from `state.json` and on-disk outputs.
pub fn rerender_report(run_dir: &Path) -> Result<PathBuf> {
    let state = RunState::load(run_dir)?;
    let mut results = Vec::new();
    for rec in &state.apps {
        let report_json = rec.static_dir.join("report.json");
        let acq = load_acquisition_metadata(&rec.apk_dir);
        let mut res = if report_json.is_file() {
            build_result_from_static(&rec.package_name, &report_json, acq)
        } else {
            AppAssessmentResult {
                package_name: rec.package_name.clone(),
                static_performed: false,
                dynamic_performed: false,
                static_report_path: None,
                dynamic_session_dir: None,
                acquisition: acq,
                coverage: CoverageSummaryView::default(),
                posture_score: None,
                posture_grade: "Not scanned".to_string(),
                score_withheld: true,
                hints: AppDynamicHints {
                    package_name: rec.package_name.clone(),
                    ..AppDynamicHints::default()
                },
                findings: Vec::new(),
                refuted_findings: Vec::new(),
                sbom_components: Vec::new(),
                runtime_dependencies: Vec::new(),
                errors: rec.error.clone().into_iter().collect(),
            }
        };
        if let Some(ref dyn_dir) = rec.dynamic_session_dir {
            if dyn_dir.is_dir() {
                res.dynamic_performed = true;
                res.dynamic_session_dir = Some(dyn_dir.display().to_string());
                match parse_dimic_session_full(&rec.package_name, dyn_dir) {
                    Ok(dy) => {
                        let st = parse_starcy_report_full(&rec.package_name, &report_json).ok();
                        let corr = correlate_static_and_dynamic(&rec.package_name, st, Some(dy));
                        res.findings = corr.findings;
                        res.refuted_findings = corr.refuted_findings;
                        res.coverage = corr.coverage;
                        res.runtime_dependencies = corr.runtime_dependencies;
                    }
                    Err(e) => {
                        res.coverage.coverage_gaps.push(e.to_string());
                        res.errors.push(e.to_string());
                    }
                }
            }
        }
        results.push(res);
    }

    let device = ConnectedDevice {
        serial: state.source_serial.unwrap_or_else(|| "unknown".to_string()),
        model: "Android Device".to_string(),
        android_release: "?".to_string(),
        sdk_int: 0,
        abi: "unknown".to_string(),
        is_emulator: false,
        root_available: false,
        root_method: "none".to_string(),
    };
    let bundle = ReportBundle::from_results(state.run_id, state.mode, device, results);
    write_report_bundle(run_dir, &bundle)
}

#[allow(clippy::too_many_arguments)]
fn cleanup_pulled_apks(apk_dir: &Path) {
    if apk_dir.is_dir() {
        let _ = fs::remove_dir_all(apk_dir);
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_pipelined_static_scan(
    source_serial: &str,
    target_apps: &[InstalledApp],
    run_dir: &Path,
    starcy_exe: &Path,
    profile: ScanProfileChoice,
    jobs: usize,
    offline: bool,
    cancel: &Arc<AtomicBool>,
    state_arc: Arc<Mutex<RunState>>,
    dash: Arc<Mutex<LiveDashboardState>>,
    quiet_stdout: bool,
    cleanup_after_static: bool,
) -> Result<Vec<AppAssessmentResult>> {
    struct StaticJob {
        pkg: String,
        apks: Vec<PathBuf>,
        static_dir: PathBuf,
        acquisition: AcquisitionMetadata,
    }

    let (tx, rx) = mpsc::sync_channel::<StaticJob>(jobs.saturating_mul(2).max(2));
    let rx = Arc::new(Mutex::new(rx));
    let results_arc: Arc<Mutex<Vec<AppAssessmentResult>>> = Arc::new(Mutex::new(Vec::new()));

    // Serial ADB pull producer thread overlaps pulling app k+1 with scanning app k.
    let apps_owned = target_apps.to_vec();
    let serial_owned = source_serial.to_string();
    let run_dir_prod = run_dir.to_path_buf();
    let cancel_prod = Arc::clone(cancel);
    let state_prod = Arc::clone(&state_arc);
    let dash_prod = Arc::clone(&dash);
    let results_prod = Arc::clone(&results_arc);

    let producer = thread::spawn(move || {
        let adb = AdbClient::default();
        for app in apps_owned {
            if cancel_prod.load(Ordering::Relaxed) {
                break;
            }
            let pkg = app.package_name;
            let Ok(safe_pkg) = sanitize_segment(&pkg) else {
                continue;
            };
            let app_dir = run_dir_prod.join(&safe_pkg);
            let apk_dir = app_dir.join("apks");
            let static_dir = app_dir.join("static");

            // Reuse already-pulled APKs when resuming only if metadata and SHA-256 digests verify.
            let existing = collect_apk_files(&apk_dir);
            let verified_meta = if !existing.is_empty() {
                verify_pulled_apks_on_resume(&apk_dir, &existing)
            } else {
                None
            };
            let pulled_res = if let Some(meta) = verified_meta {
                Ok((existing, meta))
            } else {
                if !existing.is_empty() {
                    let _ = fs::remove_dir_all(&apk_dir);
                }
                if let Ok(mut st) = state_prod.lock() {
                    st.update_phase(&pkg, AppJobPhase::Pulling, None, None);
                    let _ = st.save_atomic(&run_dir_prod);
                }
                if let Ok(mut d) = dash_prod.lock() {
                    d.push_log(format!("[PULL] {pkg}"));
                }
                if !quiet_stdout {
                    println!("[STEP] Pulling APK split(s) for {pkg}...");
                }
                let tmp_apk_dir = app_dir.join("apks.tmp");
                let _ = fs::remove_dir_all(&tmp_apk_dir);
                adb.pull_app_apks(&serial_owned, &pkg, &tmp_apk_dir)
                    .and_then(|s| {
                        let meta_path = tmp_apk_dir.join("metadata.json");
                        if !meta_path.is_file() {
                            if let Ok(mj) = serde_json::to_string_pretty(&s.metadata) {
                                let _ = atomic_write_str(&meta_path, &mj);
                            }
                        }
                        let _ = fs::remove_dir_all(&apk_dir);
                        fs::rename(&tmp_apk_dir, &apk_dir)?;
                        let renamed: Vec<PathBuf> = s
                            .apk_files
                            .into_iter()
                            .filter_map(|p| p.file_name().map(|n| apk_dir.join(n)))
                            .collect();
                        Ok((renamed, s.metadata))
                    })
            };

            match pulled_res {
                Ok((apks, acq)) => {
                    if let Ok(mut st) = state_prod.lock() {
                        if let Some(rec) = st.apps.iter_mut().find(|a| a.package_name == pkg) {
                            rec.phase = AppJobPhase::Pulled;
                            rec.splits = acq.splits.clone();
                        }
                        let _ = st.save_atomic(&run_dir_prod);
                    }
                    let job = StaticJob {
                        pkg,
                        apks,
                        static_dir,
                        acquisition: acq,
                    };
                    if tx.send(job).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if !quiet_stdout {
                        eprintln!("[WARN] Failed pulling {pkg}: {e}");
                    }
                    if let Ok(mut st) = state_prod.lock() {
                        st.update_phase(&pkg, AppJobPhase::StaticFailed, Some(e.to_string()), None);
                        let _ = st.save_atomic(&run_dir_prod);
                    }
                    if let Ok(mut res_v) = results_prod.lock() {
                        res_v.push(AppAssessmentResult {
                            package_name: pkg.clone(),
                            static_performed: false,
                            dynamic_performed: false,
                            static_report_path: None,
                            dynamic_session_dir: None,
                            acquisition: None,
                            coverage: CoverageSummaryView {
                                coverage_gaps: vec![format!("APK pull failed: {e}")],
                                ..CoverageSummaryView::default()
                            },
                            posture_score: None,
                            posture_grade: "Pull failed".to_string(),
                            score_withheld: true,
                            hints: AppDynamicHints {
                                package_name: pkg,
                                ..AppDynamicHints::default()
                            },
                            findings: Vec::new(),
                            refuted_findings: Vec::new(),
                            sbom_components: Vec::new(),
                            runtime_dependencies: Vec::new(),
                            errors: vec![e.to_string()],
                        });
                    }
                }
            }
        }
        drop(tx);
    });

    let inner_threads = per_worker_threads(jobs);
    let jvm_xmx = per_worker_jvm_xmx_mb(jobs);
    let mut workers = Vec::with_capacity(jobs);
    for w_idx in 0..jobs {
        let rx_w = Arc::clone(&rx);
        let starcy_w = starcy_exe.to_path_buf();
        let run_dir_w = run_dir.to_path_buf();
        let state_w = Arc::clone(&state_arc);
        let dash_w = Arc::clone(&dash);
        let results_w = Arc::clone(&results_arc);
        let cancel_w = Arc::clone(cancel);

        workers.push(thread::spawn(move || loop {
            if cancel_w.load(Ordering::Relaxed) {
                break;
            }
            let job = {
                let Ok(guard) = rx_w.lock() else {
                    break;
                };
                match guard.recv() {
                    Ok(j) => j,
                    Err(_) => break,
                }
            };
            let started = Instant::now();
            if let Ok(mut st) = state_w.lock() {
                st.update_phase(&job.pkg, AppJobPhase::StaticRunning, None, None);
                let _ = st.save_atomic(&run_dir_w);
            }
            if let Ok(mut d) = dash_w.lock() {
                if let Some(slot) = d.workers.get_mut(w_idx) {
                    slot.package = Some(job.pkg.clone());
                    slot.stage = "starting".to_string();
                    slot.started_at = Some(started);
                }
                d.push_log(format!(
                    "[W{}] Scanning {} ({} split(s))",
                    w_idx + 1,
                    job.pkg,
                    job.apks.len()
                ));
            }
            if !quiet_stdout {
                println!(
                    "[W{}] Scanning {} ({} split(s), profile={})...",
                    w_idx + 1,
                    job.pkg,
                    job.apks.len(),
                    profile.as_str()
                );
            }

            let scan_res = if let Some(cached_report) = try_reuse_unchanged_static_report(
                &job.static_dir,
                job.acquisition.version_code,
                &job.acquisition.splits,
            ) {
                if !quiet_stdout {
                    println!(
                        "[W{}] Skipping unchanged {} (reusing existing report)",
                        w_idx + 1,
                        job.pkg
                    );
                }
                Ok(cached_report)
            } else {
                run_starcy_scan_with_progress(
                    &starcy_w,
                    &job.apks,
                    &job.static_dir,
                    profile,
                    inner_threads,
                    jvm_xmx,
                    offline,
                    Some((w_idx, Arc::clone(&dash_w))),
                )
            };
            let elapsed_ms = started.elapsed().as_millis() as u64;

            if cleanup_after_static {
                if let Some(apk_dir) = job.static_dir.parent().map(|p| p.join("apks")) {
                    cleanup_pulled_apks(&apk_dir);
                }
            }

            let app_res = match scan_res {
                Ok(report_json) => {
                    if let Ok(mut st) = state_w.lock() {
                        st.update_phase(
                            &job.pkg,
                            AppJobPhase::StaticCompleted,
                            None,
                            Some(elapsed_ms),
                        );
                        let _ = st.save_atomic(&run_dir_w);
                    }
                    if let Ok(mut d) = dash_w.lock() {
                        d.completed += 1;
                        d.push_log(format!(
                            "[W{}] Done {} ({}ms)",
                            w_idx + 1,
                            job.pkg,
                            elapsed_ms
                        ));
                    }
                    if !quiet_stdout {
                        println!(
                            "[W{}] Done {} in {:.1}s",
                            w_idx + 1,
                            job.pkg,
                            elapsed_ms as f64 / 1000.0
                        );
                    }
                    build_result_from_static(&job.pkg, &report_json, Some(job.acquisition))
                }
                Err(e) => {
                    if !quiet_stdout {
                        eprintln!("[W{}] Static scan failed for {}: {e}", w_idx + 1, job.pkg);
                    }
                    if let Ok(mut st) = state_w.lock() {
                        st.update_phase(
                            &job.pkg,
                            AppJobPhase::StaticFailed,
                            Some(e.to_string()),
                            Some(elapsed_ms),
                        );
                        let _ = st.save_atomic(&run_dir_w);
                    }
                    if let Ok(mut d) = dash_w.lock() {
                        d.failed += 1;
                        d.push_log(format!("[W{}] FAIL {}: {e}", w_idx + 1, job.pkg));
                    }
                    AppAssessmentResult {
                        package_name: job.pkg.clone(),
                        static_performed: false,
                        dynamic_performed: false,
                        static_report_path: None,
                        dynamic_session_dir: None,
                        acquisition: Some(job.acquisition),
                        coverage: CoverageSummaryView {
                            coverage_gaps: vec![format!("static scan failed: {e}")],
                            ..CoverageSummaryView::default()
                        },
                        posture_score: None,
                        posture_grade: "Scan failed".to_string(),
                        score_withheld: true,
                        hints: AppDynamicHints {
                            package_name: job.pkg,
                            ..AppDynamicHints::default()
                        },
                        findings: Vec::new(),
                        refuted_findings: Vec::new(),
                        sbom_components: Vec::new(),
                        runtime_dependencies: Vec::new(),
                        errors: vec![e.to_string()],
                    }
                }
            };

            if let Ok(mut d) = dash_w.lock() {
                if let Some(slot) = d.workers.get_mut(w_idx) {
                    slot.package = None;
                    slot.stage = "idle".to_string();
                    slot.started_at = None;
                }
            }
            if let Ok(mut res_v) = results_w.lock() {
                res_v.push(app_res);
            }
        }));
    }

    let _ = producer.join();
    for w in workers {
        let _ = w.join();
    }

    let mut out = results_arc.lock().map(|g| g.clone()).unwrap_or_default();
    out.sort_by(|a, b| a.package_name.cmp(&b.package_name));
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn run_starcy_scan_with_progress(
    starcy_exe: &Path,
    apk_paths: &[PathBuf],
    out_dir: &Path,
    profile: ScanProfileChoice,
    threads: usize,
    jvm_xmx_mb: u32,
    offline: bool,
    dash_slot: Option<(usize, Arc<Mutex<LiveDashboardState>>)>,
) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let primary = apk_paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("base.apk"))
        .unwrap_or(&apk_paths[0]);

    let mut cmd = Command::new(starcy_exe);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("scan")
        .arg(primary)
        .arg("--out")
        .arg(out_dir)
        .arg("--no-timestamp-dir")
        .arg("--profile")
        .arg(profile.as_str())
        .arg("--threads")
        .arg(threads.to_string())
        .arg("--jvm-xmx-mb")
        .arg(jvm_xmx_mb.to_string())
        .arg("--skip")
        .arg("apkleaks,osv-scanner,lief,aapt2,dex2jar,baksmali")
        .arg("--json-progress");
    if apk_paths.len() > 1 {
        cmd.arg("--apk-set");
        for p in apk_paths {
            cmd.arg(p);
        }
    }
    if offline {
        cmd.arg("--offline");
    }
    if let Some(sdk) = discover_android_home() {
        cmd.env("ANDROID_HOME", &sdk);
        cmd.env("ANDROID_SDK_ROOT", &sdk);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| CombinedError::Tool(format!("failed launching starcy: {e}")))?;

    let stderr_handle = child.stderr.take().map(|stderr| {
        thread::spawn(move || {
            let mut lines = Vec::new();
            for line in BufReader::new(stderr).lines().map_while(|l| l.ok()) {
                lines.push(line);
            }
            lines
        })
    });

    let mut log_file = File::create(out_dir.join("starcy.log")).ok();
    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(|l| l.ok()) {
            if let Some(lf) = log_file.as_mut() {
                let _ = writeln!(lf, "{line}");
            }
            if let Some((slot_idx, ref dash)) = dash_slot {
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    let ev = val.get("event").and_then(Value::as_str).unwrap_or("");
                    match ev {
                        "stage_started" => {
                            if let Some(stage) = val.get("stage").and_then(Value::as_str) {
                                if let Ok(mut d) = dash.lock() {
                                    if let Some(slot) = d.workers.get_mut(slot_idx) {
                                        slot.stage = stage.to_string();
                                        if !slot.active_tools.iter().any(|t| t == stage) {
                                            slot.active_tools.push(stage.to_string());
                                        }
                                    }
                                    d.push_log(format!("[START] {stage}"));
                                }
                            }
                        }
                        "stage_completed" => {
                            let stage = val
                                .get("stage")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_string();
                            let status = val
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("ok")
                                .to_string();
                            let duration_ms =
                                val.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                            let message = val
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if let Ok(mut d) = dash.lock() {
                                if let Some(slot) = d.workers.get_mut(slot_idx) {
                                    slot.active_tools.retain(|t| t != &stage);
                                    if let Some(next) = slot.active_tools.last() {
                                        slot.stage = next.clone();
                                    }
                                }
                                d.push_log(format!(
                                    "[{}] {} ({:.1}s)",
                                    status.to_ascii_uppercase(),
                                    stage,
                                    duration_ms as f64 / 1000.0
                                ));
                                d.push_stage_done(StageProgressRecord {
                                    stage,
                                    status,
                                    duration_ms,
                                    message,
                                });
                            }
                        }
                        "scan_started" => {
                            if let Ok(mut d) = dash.lock() {
                                d.push_log("Starcy scan started".to_string());
                            }
                        }
                        "scan_completed" => {
                            if let Ok(mut d) = dash.lock() {
                                d.push_log("Starcy scan completed".to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| CombinedError::Tool(format!("failed waiting on starcy: {e}")))?;
    if let Some(h) = stderr_handle {
        if let Ok(err_lines) = h.join() {
            if let Some(lf) = log_file.as_mut() {
                for l in err_lines {
                    let _ = writeln!(lf, "[stderr] {l}");
                }
            }
        }
    }
    if !status.success() {
        return Err(CombinedError::Tool(format!(
            "starcy exited with status {status} (see {})",
            out_dir.join("starcy.log").display()
        )));
    }
    let report_json = out_dir.join("report.json");
    if report_json.is_file() {
        return Ok(report_json);
    }
    Err(CombinedError::Tool(format!(
        "starcy did not emit report.json in '{}'",
        out_dir.display()
    )))
}

fn verify_pulled_apks_on_resume(
    apk_dir: &Path,
    existing: &[PathBuf],
) -> Option<AcquisitionMetadata> {
    let meta = load_acquisition_metadata(apk_dir)?;
    if meta.splits.is_empty() || meta.splits.len() != existing.len() {
        return None;
    }
    for sp in &meta.splits {
        let p = apk_dir.join(&sp.filename);
        if !p.is_file() {
            return None;
        }
        let actual_sha = crate::security::sha256_file(&p).ok()?;
        if actual_sha != sp.sha256 {
            return None;
        }
    }
    Some(meta)
}

/// PERF-04: Returns `true` when an app's `versionCode` and sorted split SHA-256
/// digests match a previously completed acquisition metadata record.
pub fn should_skip_unchanged_app(
    current_version_code: Option<u64>,
    current_splits: &[crate::model::SplitDigest],
    previous: &AcquisitionMetadata,
) -> bool {
    if current_version_code.is_none() || current_version_code != previous.version_code {
        return false;
    }
    if current_splits.is_empty() || current_splits.len() != previous.splits.len() {
        return false;
    }
    let mut a: Vec<(&str, &str)> = current_splits
        .iter()
        .map(|s| (s.filename.as_str(), s.sha256.as_str()))
        .collect();
    let mut b: Vec<(&str, &str)> = previous
        .splits
        .iter()
        .map(|s| (s.filename.as_str(), s.sha256.as_str()))
        .collect();
    a.sort();
    b.sort();
    a == b
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod perf04_incremental_tests {
    use super::*;

    #[test]
    fn skips_only_when_version_code_and_split_digests_match() {
        let split = crate::model::SplitDigest {
            filename: "base.apk".to_string(),
            size_bytes: 100,
            sha256: "deadbeef".to_string(),
        };
        let prev = AcquisitionMetadata {
            version_code: Some(42),
            splits: vec![split.clone()],
            ..AcquisitionMetadata::default()
        };
        assert!(should_skip_unchanged_app(
            Some(42),
            std::slice::from_ref(&split),
            &prev
        ));
        assert!(!should_skip_unchanged_app(
            Some(43),
            std::slice::from_ref(&split),
            &prev
        ));
        assert!(!should_skip_unchanged_app(
            None,
            std::slice::from_ref(&split),
            &prev
        ));
        let changed = crate::model::SplitDigest {
            filename: "base.apk".to_string(),
            size_bytes: 100,
            sha256: "cafebabe".to_string(),
        };
        assert!(!should_skip_unchanged_app(Some(42), &[changed], &prev));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod rel04_resume_integrity_tests {
    use super::*;

    #[test]
    fn tampered_apk_on_disk_fails_resume_verification() {
        let dir = std::env::temp_dir().join(format!(
            "combined-rel04-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let apk = dir.join("base.apk");
        fs::write(&apk, b"original-bytes").unwrap();
        let good_sha = crate::security::sha256_file(&apk).unwrap();
        let meta = AcquisitionMetadata {
            package_name: "com.example.app".to_string(),
            source_serial: "emulator-5554".to_string(),
            splits: vec![crate::model::SplitDigest {
                filename: "base.apk".to_string(),
                size_bytes: 14,
                sha256: good_sha,
            }],
            ..AcquisitionMetadata::default()
        };
        let meta_json = serde_json::to_string_pretty(&meta).unwrap();
        fs::write(dir.join("metadata.json"), meta_json).unwrap();

        assert!(verify_pulled_apks_on_resume(&dir, std::slice::from_ref(&apk)).is_some());

        // Tamper with the APK on disk
        fs::write(&apk, b"tampered-bytes").unwrap();
        assert!(verify_pulled_apks_on_resume(&dir, std::slice::from_ref(&apk)).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_dimic_scan(
    dimic_exe: &Path,
    serial: &str,
    package: &str,
    out_dir: &Path,
    duration_secs: u64,
    offline: bool,
    no_tui: bool,
    hints_path: Option<&Path>,
) -> Result<PathBuf> {
    run_dimic_scan_with_probe_apk(
        dimic_exe,
        serial,
        package,
        out_dir,
        duration_secs,
        offline,
        no_tui,
        hints_path,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_dimic_scan_with_probe_apk(
    dimic_exe: &Path,
    serial: &str,
    package: &str,
    out_dir: &Path,
    duration_secs: u64,
    offline: bool,
    no_tui: bool,
    hints_path: Option<&Path>,
    probe_apk_path: Option<&Path>,
) -> Result<PathBuf> {
    validate_package_name(package)?;
    fs::create_dir_all(out_dir)?;
    let mut cmd = Command::new(dimic_exe);
    cmd.arg("analyze")
        .arg("--serial")
        .arg(serial)
        .arg("--package")
        .arg(package)
        .arg("--mode")
        .arg("spawn")
        .arg("--duration")
        .arg(duration_secs.to_string())
        .arg("--output-dir")
        .arg(out_dir);
    if let Some(hp) = hints_path {
        cmd.arg("--hints").arg(hp);
    }
    if let Some(pa) = probe_apk_path {
        cmd.arg("--probe-apk").arg(pa);
    }
    if offline {
        cmd.arg("--offline");
    }
    if no_tui {
        cmd.arg("--no-tui");
    }
    let existing_sessions: std::collections::BTreeSet<PathBuf> = fs::read_dir(out_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|ent| ent.path())
        .filter(|p| p.is_dir())
        .collect();

    let status = cmd
        .status()
        .map_err(|e| CombinedError::Tool(format!("failed launching dimic: {e}")))?;

    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    if let Ok(entries) = fs::read_dir(out_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if existing_sessions.contains(&p) {
                continue;
            }
            if p.is_dir() && p.join("findings.json").is_file() {
                let mtime = ent
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().is_none_or(|(t, _)| mtime > *t) {
                    newest = Some((mtime, p));
                }
            }
        }
    }
    if !status.success() {
        if let Some((_, session_dir)) = newest {
            eprintln!(
                "[WARN] dimic exited with {status}, but new partial findings were produced in '{}'",
                session_dir.display()
            );
            return Ok(session_dir);
        }
        return Err(CombinedError::Tool(format!(
            "dimic exited with status {status} and produced no new findings.json"
        )));
    }
    if let Some((_, session_dir)) = newest {
        return Ok(session_dir);
    }
    Err(CombinedError::Tool(format!(
        "dimic exited with status {status} and produced no new findings.json"
    )))
}

fn build_result_from_static(
    pkg: &str,
    report_json: &Path,
    mut acquisition: Option<AcquisitionMetadata>,
) -> AppAssessmentResult {
    match parse_starcy_report_full(pkg, report_json) {
        Ok(parsed) => {
            if let Some(static_dir) = report_json.parent() {
                let _ = atomic_write_str(
                    &static_dir.join("combined_hints.json"),
                    &serde_json::to_string_pretty(&parsed.hints).unwrap_or_default(),
                );
            }
            if let Some(ref mut acq) = acquisition {
                acq.signer_sha256 = parsed.signer_sha256.clone();
                acq.signing_schemes = parsed.signing_schemes.clone();
            }
            AppAssessmentResult {
                package_name: pkg.to_string(),
                static_performed: true,
                dynamic_performed: false,
                static_report_path: Some(report_json.display().to_string()),
                dynamic_session_dir: None,
                acquisition,
                coverage: parsed.coverage,
                posture_score: parsed.posture_score,
                posture_grade: parsed.posture_grade,
                score_withheld: parsed.score_withheld,
                hints: parsed.hints,
                findings: parsed.findings,
                refuted_findings: Vec::new(),
                sbom_components: parsed.sbom_components,
                runtime_dependencies: Vec::new(),
                errors: Vec::new(),
            }
        }
        Err(e) => {
            let hints = fs::read_to_string(report_json)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .map(|j| extract_hints_from_starcy_json(pkg, &j))
                .unwrap_or_else(|| AppDynamicHints {
                    package_name: pkg.to_string(),
                    ..AppDynamicHints::default()
                });
            AppAssessmentResult {
                package_name: pkg.to_string(),
                static_performed: false,
                dynamic_performed: false,
                static_report_path: Some(report_json.display().to_string()),
                dynamic_session_dir: None,
                acquisition,
                coverage: CoverageSummaryView {
                    low_confidence: true,
                    coverage_gaps: vec![e.to_string()],
                    ..CoverageSummaryView::default()
                },
                posture_score: None,
                posture_grade: "Parse error".to_string(),
                score_withheld: true,
                hints,
                findings: Vec::new(),
                refuted_findings: Vec::new(),
                sbom_components: Vec::new(),
                runtime_dependencies: Vec::new(),
                errors: vec![e.to_string()],
            }
        }
    }
}

fn merge_dynamic_into_result(
    results: &mut [AppAssessmentResult],
    pkg: &str,
    static_dir: &Path,
    session_dir: &Path,
) {
    let Some(res) = results.iter_mut().find(|r| r.package_name == pkg) else {
        return;
    };
    res.dynamic_performed = true;
    res.dynamic_session_dir = Some(session_dir.display().to_string());
    let static_rep = parse_starcy_report_full(pkg, &static_dir.join("report.json")).ok();
    match parse_dimic_session_full(pkg, session_dir) {
        Ok(dy) => {
            let corr = correlate_static_and_dynamic(pkg, static_rep, Some(dy));
            res.findings = corr.findings;
            res.refuted_findings = corr.refuted_findings;
            res.coverage = corr.coverage;
            res.runtime_dependencies = corr.runtime_dependencies;
        }
        Err(e) => {
            res.coverage.coverage_gaps.push(e.to_string());
            res.errors.push(e.to_string());
        }
    }
}

fn collect_apk_files(dir: &Path) -> Vec<PathBuf> {
    let mut apks: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
        })
        .collect();
    apks.sort();
    apks
}

fn load_acquisition_metadata(apk_dir: &Path) -> Option<AcquisitionMetadata> {
    let p = apk_dir.join("metadata.json");
    let raw = fs::read_to_string(p).ok()?;
    serde_json::from_str(&raw).ok()
}

fn pick_device(
    label: &str,
    devices: &[ConnectedDevice],
    explicit: Option<&str>,
    non_interactive: bool,
) -> Result<ConnectedDevice> {
    if let Some(s) = explicit {
        return devices
            .iter()
            .find(|d| d.serial == s)
            .cloned()
            .ok_or_else(|| {
                CombinedError::Adb(format!("device '{s}' is not connected/authorized"))
            });
    }
    if non_interactive || devices.len() == 1 {
        return Ok(devices[0].clone());
    }
    println!("\nConnected Android Devices:");
    for (i, d) in devices.iter().enumerate() {
        println!(
            "  {:>2}. [{}] {} | {} | Android {} | {} | root={} ({})",
            i + 1,
            d.kind_label(),
            d.serial,
            d.model,
            d.android_release,
            d.abi,
            if d.root_available { "yes" } else { "no" },
            d.root_method
        );
    }
    let idx = prompt_index(label, devices.len())?;
    Ok(devices[idx].clone())
}

fn pick_single_app(
    apps: &[InstalledApp],
    explicit: Option<&str>,
    non_interactive: bool,
) -> Result<InstalledApp> {
    if let Some(pkg) = explicit {
        validate_package_name(pkg)?;
        return Ok(apps
            .iter()
            .find(|a| a.package_name == pkg)
            .cloned()
            .unwrap_or(InstalledApp {
                package_name: pkg.to_string(),
                version_name: None,
                version_code: None,
                installer: None,
                category: crate::device::classify_app(pkg),
                apk_paths: Vec::new(),
            }));
    }
    if non_interactive {
        return Err(CombinedError::Validation(
            "selected-app mode requires --package when --non-interactive is set".into(),
        ));
    }
    println!("\nInstalled Applications ({}):", apps.len());
    for (i, app) in apps.iter().enumerate() {
        println!(
            "  {:>3}. [{}] {} (vc={}, {})",
            i + 1,
            app.category.label(),
            app.package_name,
            app.version_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".to_string()),
            app.installer.as_deref().unwrap_or("unknown")
        );
    }
    let idx = prompt_index("Select application number", apps.len())?;
    Ok(apps[idx].clone())
}

fn select_dynamic_apps_multi(
    results: &[AppAssessmentResult],
    cfg: &OrchestratorConfig,
) -> Result<Vec<String>> {
    if !cfg.dynamic_packages.is_empty() {
        let mut out = Vec::new();
        for p in &cfg.dynamic_packages {
            validate_package_name(p)?;
            if results.iter().any(|r| &r.package_name == p) {
                out.push(p.clone());
            } else {
                eprintln!("[WARN] --dynamic-packages entry '{p}' was not part of the static scan.");
            }
        }
        return Ok(out);
    }
    if cfg.run_dynamic == Some(false) || cfg.non_interactive {
        return Ok(Vec::new());
    }
    loop {
        print!(
            "Enter app numbers/ranges (e.g. 1-3,5 or 'all') for dynamic analysis (blank=skip): "
        );
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        match parse_selection_tokens(&line, results.len()) {
            Ok(indices) => {
                return Ok(indices
                    .into_iter()
                    .map(|i| results[i].package_name.clone())
                    .collect());
            }
            Err(e) => println!("[WARN] {e}"),
        }
    }
}

fn select_dynamic_app_single(
    results: &[AppAssessmentResult],
    cfg: &OrchestratorConfig,
) -> Result<Vec<String>> {
    let Some(first) = results.first() else {
        return Ok(Vec::new());
    };
    if let Some(flag) = cfg.run_dynamic {
        return Ok(if flag {
            vec![first.package_name.clone()]
        } else {
            Vec::new()
        });
    }
    if cfg.non_interactive {
        return Ok(Vec::new());
    }
    print!(
        "Run dynamic analysis for '{}' now? [y/N]: ",
        first.package_name
    );
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(vec![first.package_name.clone()])
    } else {
        Ok(Vec::new())
    }
}

fn prompt_index(prompt: &str, max: usize) -> Result<usize> {
    loop {
        print!("{prompt} [1-{max}]: ");
        io::stdout().flush()?;
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        if let Ok(n) = buf.trim().parse::<usize>() {
            if n >= 1 && n <= max {
                return Ok(n - 1);
            }
        }
        println!("Please enter a number between 1 and {max}.");
    }
}

/// Prints preflight diagnostics helper re-used by CLI doctor command.
pub fn run_doctor_command(
    starcy_bin: Option<&Path>,
    dimic_bin: Option<&Path>,
    serial: Option<&str>,
    show_fix: bool,
    json_out: bool,
) -> Result<()> {
    let report = run_preflight(starcy_bin, dimic_bin, serial);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_preflight_summary(&report, show_fix);
    }
    let _ = probe_dynamic_target;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod cor03_tests {
    use super::*;

    #[test]
    fn cor03_failed_dimic_run_does_not_reuse_stale_session() {
        let out_dir = std::env::temp_dir().join(format!(
            "combined-cor03-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let stale = out_dir.join("stale-session");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("findings.json"), "{}").unwrap();

        #[cfg(windows)]
        let stub = {
            let p = out_dir.join("fail_dimic.cmd");
            fs::write(&p, "@exit /b 1\r\n").unwrap();
            p
        };
        #[cfg(not(windows))]
        let stub = PathBuf::from("/usr/bin/false");

        let res = run_dimic_scan(
            &stub,
            "emulator-5554",
            "com.example.app",
            &out_dir,
            5,
            true,
            true,
            None,
        );
        let _ = fs::remove_dir_all(&out_dir);
        assert!(res.is_err(), "stale session must not be reused on failure");
    }
}
