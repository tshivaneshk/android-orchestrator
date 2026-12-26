use clap::{Parser, Subcommand, ValueEnum};
use combined_android_analyzer::device::AdbClient;
use combined_android_analyzer::model::{ScanMode, ScanProfileChoice};
use combined_android_analyzer::orchestrator::{
    prompt_and_run_dynamic_for_local, rerender_report, run_dimic_scan, run_doctor_command,
    run_local_scan, run_local_scan_with_dash, run_orchestrator, run_pull_only, run_resume,
    LiveDashboardState, OrchestratorConfig,
};
use combined_android_analyzer::preflight::run_preflight;
use combined_android_analyzer::security::{
    discover_dimic_binary, discover_sibling_workspace, discover_starcy_binary, verify_manifest,
    CombinedError, Result,
};
use combined_android_analyzer::tui::{
    pick_apps_tui, pick_profile_tui, pick_selected_source_tui, run_build_splash_tui,
    run_main_menu_tui, run_with_live_tui, MainMenuAction, SelectedAppSource,
};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(
    name = "combined",
    version,
    about = "Security-hardened Android static + dynamic analyzer orchestrator"
)]
struct Cli {
    /// Print version and protocol capability JSON and exit
    #[arg(long)]
    version_json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    CompletePhone,
    SelectedApp,
}

#[derive(Clone, Copy, ValueEnum, Default)]
enum ProfileArg {
    #[default]
    Fast,
    Quick,
    Standard,
    Deep,
}

impl From<ProfileArg> for ScanProfileChoice {
    fn from(v: ProfileArg) -> Self {
        match v {
            ProfileArg::Fast => Self::Fast,
            ProfileArg::Quick => Self::Quick,
            ProfileArg::Standard => Self::Standard,
            ProfileArg::Deep => Self::Deep,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Detect all connected Android phones and emulators via ADB
    Devices {
        #[arg(long)]
        json: bool,
    },
    /// List installed third-party applications with versionCode and installer
    Apps {
        #[arg(long)]
        serial: String,
        /// Include OEM/Samsung preloaded updatable apps
        #[arg(long)]
        include_oem: bool,
        #[arg(long)]
        json: bool,
    },
    /// Acquisition-only: pull all base + split APKs with SHA-256 chain-of-custody metadata.json
    Pull {
        #[arg(long)]
        serial: String,
        #[arg(long)]
        all: bool,
        #[arg(long, value_delimiter = ',')]
        package: Vec<String>,
        #[arg(long)]
        include_oem: bool,
        #[arg(long, default_value = "pulled-apks")]
        out: PathBuf,
    },
    /// Bridge-install a pulled APK split set onto a rooted phone or emulator AVD
    Install {
        #[arg(long)]
        target: String,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        package: Option<String>,
    },
    /// Run static analysis on a local APK, XAPK, APKS, or directory of split APKs (no device needed)
    Local {
        /// Path to APK/XAPK/APKS file or split APK directory
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = ProfileArg::Fast)]
        profile: ProfileArg,
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value = "combined-reports")]
        output_dir: PathBuf,
        #[arg(long)]
        starcy_bin: Option<PathBuf>,
    },
    /// Run static analysis, show evidence-gated hints, optionally run dynamic analysis, and emit report
    Scan {
        #[arg(long, value_enum)]
        mode: ModeArg,
        #[arg(long, value_enum, default_value_t = ProfileArg::Fast)]
        profile: ProfileArg,
        #[arg(long)]
        serial: Option<String>,
        /// Optional rooted device / emulator serial to bridge APKs onto for dynamic analysis
        #[arg(long)]
        dynamic_target_serial: Option<String>,
        /// Package name for selected-app mode
        #[arg(long)]
        package: Option<String>,
        /// Include OEM/Samsung preloaded apps in phone mode
        #[arg(long)]
        include_oem: bool,
        /// Comma-separated package names for dynamic analysis in complete-phone mode
        #[arg(long, value_delimiter = ',')]
        dynamic_packages: Vec<String>,
        /// Force dynamic analysis on/off (true/false); omit to prompt after hints
        #[arg(long)]
        dynamic: Option<bool>,
        /// Dynamic session duration in seconds (0 = manual until Ctrl+C)
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Number of parallel static analysis workers (default: auto 1..=3)
        #[arg(long)]
        jobs: Option<usize>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        no_tui: bool,
        #[arg(long, default_value = "combined-reports")]
        output_dir: PathBuf,
        #[arg(long)]
        starcy_bin: Option<PathBuf>,
        #[arg(long)]
        dimic_bin: Option<PathBuf>,
        #[arg(long)]
        non_interactive: bool,
    },
    /// Run Dimic dynamic analysis directly on a target device
    Dynamic {
        #[arg(long)]
        target: String,
        #[arg(long)]
        package: String,
        #[arg(long)]
        hints: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        duration: u64,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        no_tui: bool,
        #[arg(long, default_value = "combined-dynamic")]
        output_dir: PathBuf,
        #[arg(long)]
        dimic_bin: Option<PathBuf>,
    },
    /// Resume an interrupted or partial run directory using state.json
    Resume {
        run_dir: PathBuf,
        #[arg(long)]
        jobs: Option<usize>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        starcy_bin: Option<PathBuf>,
    },
    /// Re-render unified HTML/JSON/SARIF/VEX report bundle from an existing run directory
    Report { run_dir: PathBuf },
    /// Verify SHA-256 manifest.json integrity for a completed report directory
    Verify {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Check ADB, ANDROID_HOME, devices, AVDs, starcy binary, and dimic binary health
    Doctor {
        #[arg(long)]
        serial: Option<String>,
        #[arg(long)]
        starcy_bin: Option<PathBuf>,
        #[arg(long)]
        dimic_bin: Option<PathBuf>,
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    if cli.version_json {
        println!(
            "{{\"name\":\"combined\",\"version\":\"{}\",\"protocol_version\":1}}",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if let Err(e) = dispatch(cli) {
        eprintln!("[ERROR] {e}");
        std::process::exit(1);
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    let Some(cmd) = cli.command else {
        return interactive_launcher();
    };
    match cmd {
        Commands::Devices { json } => {
            let adb = AdbClient::default();
            let devices = adb.list_devices()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&devices)?);
                return Ok(());
            }
            if devices.is_empty() {
                println!("No authorized Android devices or emulators connected.");
                return Ok(());
            }
            for (i, d) in devices.iter().enumerate() {
                println!(
                    "{:>2}. [{}] {} | {} | Android {} (API {}) | {} | root={} ({})",
                    i + 1,
                    d.kind_label(),
                    d.serial,
                    d.model,
                    d.android_release,
                    d.sdk_int,
                    d.abi,
                    if d.root_available { "yes" } else { "no" },
                    d.root_method
                );
            }
            Ok(())
        }
        Commands::Apps {
            serial,
            include_oem,
            json,
        } => {
            let adb = AdbClient::default();
            let apps = adb.list_apps(&serial, include_oem)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&apps)?);
                return Ok(());
            }
            println!(
                "Applications on {serial} (OEM {}): {}",
                if include_oem { "included" } else { "filtered" },
                apps.len()
            );
            for (i, a) in apps.iter().enumerate() {
                println!(
                    "{:>3}. [{}] {} (vc={}, {})",
                    i + 1,
                    a.category.label(),
                    a.package_name,
                    a.version_code
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".to_string()),
                    a.installer.as_deref().unwrap_or("unknown")
                );
            }
            Ok(())
        }
        Commands::Pull {
            serial,
            all,
            package,
            include_oem,
            out,
        } => {
            let count = run_pull_only(&serial, &package, all, include_oem, &out)?;
            println!(
                "[OK] Pulled {count} application bundle(s) into {}",
                out.display()
            );
            Ok(())
        }
        Commands::Install {
            target,
            from,
            package,
        } => {
            let apks: Vec<PathBuf> = if from.is_dir() {
                std::fs::read_dir(&from)?
                    .filter_map(|e| e.ok().map(|x| x.path()))
                    .filter(|p| {
                        p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
                    })
                    .collect()
            } else {
                vec![from]
            };
            AdbClient::default().install_apks_on_target(&target, &apks, package.as_deref())
        }
        Commands::Local {
            path,
            profile,
            offline,
            output_dir,
            starcy_bin,
        } => {
            let _ = run_local_scan(
                &path,
                &output_dir,
                profile.into(),
                offline,
                starcy_bin.as_deref(),
            )?;
            Ok(())
        }
        Commands::Scan {
            mode,
            profile,
            serial,
            dynamic_target_serial,
            package,
            include_oem,
            dynamic_packages,
            dynamic,
            duration,
            jobs,
            offline,
            no_tui,
            output_dir,
            starcy_bin,
            dimic_bin,
            non_interactive,
        } => {
            let _ = run_orchestrator(OrchestratorConfig {
                mode: match mode {
                    ModeArg::CompletePhone => ScanMode::CompletePhone,
                    ModeArg::SelectedApp => ScanMode::SelectedApp,
                },
                profile: profile.into(),
                serial,
                dynamic_target_serial,
                package,
                packages: Vec::new(),
                include_oem,
                dynamic_packages,
                run_dynamic: dynamic,
                dynamic_duration_secs: duration,
                jobs,
                offline,
                no_tui,
                output_dir,
                starcy_bin,
                dimic_bin,
                non_interactive,
            })?;
            Ok(())
        }
        Commands::Dynamic {
            target,
            package,
            hints,
            duration,
            offline,
            no_tui,
            output_dir,
            dimic_bin,
        } => {
            let dimic_exe = discover_dimic_binary(dimic_bin.as_deref()).ok_or_else(|| {
                CombinedError::Tool("dimic executable not found (set COMBINED_DIMIC)".into())
            })?;
            let dir = run_dimic_scan(
                &dimic_exe,
                &target,
                &package,
                &output_dir,
                duration,
                offline,
                no_tui,
                hints.as_deref(),
            )?;
            println!("[OK] Dynamic session saved to {}", dir.display());
            Ok(())
        }
        Commands::Resume {
            run_dir,
            jobs,
            offline,
            starcy_bin,
        } => {
            let html = run_resume(&run_dir, jobs, offline, starcy_bin.as_deref())?;
            println!("[OK] Resumed report written to {}", html.display());
            Ok(())
        }
        Commands::Report { run_dir } => {
            let html = rerender_report(&run_dir)?;
            println!("[OK] Report re-rendered at {}", html.display());
            Ok(())
        }
        Commands::Verify { dir } => {
            let (run_id, count) = verify_manifest(&dir)?;
            println!("[OK] Manifest verified for {run_id} ({count} artifacts intact)");
            Ok(())
        }
        Commands::Doctor {
            serial,
            starcy_bin,
            dimic_bin,
            fix,
            json,
        } => run_doctor_command(
            starcy_bin.as_deref(),
            dimic_bin.as_deref(),
            serial.as_deref(),
            fix,
            json,
        ),
    }
}

fn ensure_sibling_binaries_built() -> Option<String> {
    let mut built_notes = Vec::new();
    if discover_starcy_binary(None).is_none() {
        if let Some(ws) = discover_sibling_workspace("starcy") {
            match run_build_splash_tui("starcy", &ws, false) {
                Ok(true) => built_notes.push("Built starcy (release).".to_string()),
                Ok(false) => built_notes.push("Failed building starcy.".to_string()),
                Err(e) => built_notes.push(format!("Starcy build error: {e}")),
            }
        }
    }
    if discover_dimic_binary(None).is_none() {
        if let Some(ws) = discover_sibling_workspace("dimic") {
            match run_build_splash_tui("dimic", &ws, true) {
                Ok(true) => built_notes.push("Built dimic (release).".to_string()),
                Ok(false) => built_notes.push("Failed building dimic.".to_string()),
                Err(e) => built_notes.push(format!("Dimic build error: {e}")),
            }
        }
    }
    (!built_notes.is_empty()).then(|| built_notes.join(" "))
}

fn interactive_launcher() -> Result<()> {
    let mut last_status: Option<String> = ensure_sibling_binaries_built();
    loop {
        let adb = AdbClient::default();
        let devices = adb.list_devices().unwrap_or_default();
        let preflight = run_preflight(None, None, None);

        let action = if io::stdout().is_terminal() {
            run_main_menu_tui(&preflight, &devices, last_status.as_deref())?
        } else {
            println!(
                "\n=== Combined Android Security Analyzer v{} ===",
                env!("CARGO_PKG_VERSION")
            );
            println!("Connected ADB devices: {}", devices.len());
            for (i, d) in devices.iter().enumerate() {
                println!(
                    "  {}. [{}] {} | {} | Android {} | {} | root={} ({})",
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
            println!("\nModes:");
            println!("  1. Complete Phone Mode");
            println!("  2. Selected Application");
            print!("Select mode [1-2, r=refresh, q=quit]: ");
            io::stdout().flush()?;
            let mut choice = String::new();
            io::stdin().read_line(&mut choice)?;
            match choice.trim().to_ascii_lowercase().as_str() {
                "1" => MainMenuAction::CompletePhone,
                "2" => MainMenuAction::SelectedApp,
                "r" | "refresh" => MainMenuAction::Refresh,
                "q" | "quit" | "exit" | "" => MainMenuAction::Quit,
                _ => {
                    println!("Invalid choice. Enter 1, 2, r, or q.");
                    continue;
                }
            }
        };

        match action {
            MainMenuAction::Quit => break,
            MainMenuAction::Refresh => {
                last_status = Some("Refreshed connected ADB devices.".to_string());
                continue;
            }
            MainMenuAction::CompletePhone => {
                let profile = if io::stdout().is_terminal() {
                    match pick_profile_tui()? {
                        Some(p) => p,
                        None => continue,
                    }
                } else {
                    ScanProfileChoice::Fast
                };
                match run_orchestrator(OrchestratorConfig {
                    mode: ScanMode::CompletePhone,
                    profile,
                    serial: None,
                    dynamic_target_serial: None,
                    package: None,
                    packages: Vec::new(),
                    include_oem: false,
                    dynamic_packages: Vec::new(),
                    run_dynamic: None,
                    dynamic_duration_secs: 0,
                    jobs: None,
                    offline: false,
                    no_tui: false,
                    output_dir: PathBuf::from("combined-reports"),
                    starcy_bin: None,
                    dimic_bin: None,
                    non_interactive: false,
                }) {
                    Ok(report_path) => {
                        last_status = Some(format!("Phone report: {}", report_path.display()));
                    }
                    Err(e) => {
                        last_status = Some(format!("Complete Phone Mode error: {e}"));
                    }
                }
            }
            MainMenuAction::SelectedApp => {
                let source = if io::stdout().is_terminal() {
                    pick_selected_source_tui()?
                } else {
                    println!("  1. Select app from connected ADB device");
                    println!("  2. Provide local APK / XAPK / APKS / split folder path");
                    print!("Select source [1-2, b=back]: ");
                    io::stdout().flush()?;
                    let mut src_line = String::new();
                    io::stdin().read_line(&mut src_line)?;
                    match src_line.trim().to_ascii_lowercase().as_str() {
                        "1" => SelectedAppSource::FromPhone,
                        "2" => SelectedAppSource::FromLocalPath,
                        _ => SelectedAppSource::Back,
                    }
                };

                match source {
                    SelectedAppSource::Back => continue,
                    SelectedAppSource::FromLocalPath => {
                        print!("Enter local APK / XAPK / APKS / split directory path: ");
                        io::stdout().flush()?;
                        let mut p = String::new();
                        io::stdin().read_line(&mut p)?;
                        let trimmed = p.trim().trim_matches('"');
                        if trimmed.is_empty() {
                            continue;
                        }
                        let path = PathBuf::from(trimmed);
                        let profile = if io::stdout().is_terminal() {
                            match pick_profile_tui()? {
                                Some(p) => p,
                                None => continue,
                            }
                        } else {
                            ScanProfileChoice::Fast
                        };
                        let label = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("local artifact")
                            .to_string();
                        let dash = Arc::new(Mutex::new(LiveDashboardState::new_with_meta(
                            format!("Local Static Scan: {label}"),
                            profile.as_str(),
                            1,
                            1,
                        )));
                        let dash_bg = Arc::clone(&dash);
                        let out_dir = PathBuf::from("combined-reports");
                        let path_for_dyn = path.clone();
                        let out_dir_for_dyn = out_dir.clone();
                        match run_with_live_tui(dash, move || {
                            run_local_scan_with_dash(
                                &path,
                                &out_dir,
                                profile,
                                false,
                                None,
                                Some(dash_bg),
                            )
                        }) {
                            Ok(report_path) => {
                                let final_path = match prompt_and_run_dynamic_for_local(
                                    &path_for_dyn,
                                    &out_dir_for_dyn,
                                    None,
                                ) {
                                    Ok(Some(unified)) => unified,
                                    Ok(None) => report_path,
                                    Err(e) => {
                                        eprintln!("[WARN] Dynamic analysis error: {e}");
                                        report_path
                                    }
                                };
                                last_status = Some(format!("App report: {}", final_path.display()));
                            }
                            Err(e) => {
                                last_status = Some(format!("Local scan error: {e}"));
                            }
                        }
                    }
                    SelectedAppSource::FromPhone => {
                        if devices.is_empty() {
                            last_status = Some(
                                "No ADB-connected devices found. Connect a device and press 'r'."
                                    .to_string(),
                            );
                            continue;
                        }
                        let target_serial = if devices.len() == 1 {
                            Some(devices[0].serial.clone())
                        } else {
                            None
                        };
                        let picked = if let Some(ref s) = target_serial {
                            if io::stdout().is_terminal() {
                                let apps = adb.list_apps(s, true)?;
                                match pick_apps_tui(&apps, false)? {
                                    Some(list) if !list.is_empty() => list,
                                    _ => continue,
                                }
                            } else {
                                Vec::new()
                            }
                        } else {
                            Vec::new()
                        };
                        let profile = if io::stdout().is_terminal() {
                            match pick_profile_tui()? {
                                Some(p) => p,
                                None => continue,
                            }
                        } else {
                            ScanProfileChoice::Fast
                        };
                        match run_orchestrator(OrchestratorConfig {
                            mode: ScanMode::SelectedApp,
                            profile,
                            serial: target_serial,
                            dynamic_target_serial: None,
                            package: (picked.len() == 1).then(|| picked[0].clone()),
                            packages: picked,
                            include_oem: false,
                            dynamic_packages: Vec::new(),
                            run_dynamic: None,
                            dynamic_duration_secs: 0,
                            jobs: None,
                            offline: false,
                            no_tui: false,
                            output_dir: PathBuf::from("combined-reports"),
                            starcy_bin: None,
                            dimic_bin: None,
                            non_interactive: false,
                        }) {
                            Ok(report_path) => {
                                last_status =
                                    Some(format!("App report: {}", report_path.display()));
                            }
                            Err(e) => {
                                last_status = Some(format!("Selected App error: {e}"));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
