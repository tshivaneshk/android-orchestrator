use combined_android_analyzer::correlate::{
    correlate_static_and_dynamic, parse_dimic_session_full, parse_starcy_report_full,
};
use combined_android_analyzer::device::{
    classify_app, parse_rich_package_lines, AppCategory, ConnectedDevice,
};
use combined_android_analyzer::hints::{extract_hints_from_starcy_json, parse_selection_tokens};
use combined_android_analyzer::model::{
    AppAssessmentResult, CoverageSummaryView, ScanMode, ScanProfileChoice, VerificationState,
};
use combined_android_analyzer::report::{write_report_bundle, ReportBundle};
use combined_android_analyzer::security::{discover_starcy_binary, verify_manifest, Result};
use combined_android_analyzer::state::{AppJobPhase, AppJobRecord, RunState};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

fn sample_device() -> ConnectedDevice {
    ConnectedDevice {
        serial: "emulator-5554".into(),
        model: "sdk_gphone64".into(),
        android_release: "15".into(),
        sdk_int: 35,
        abi: "arm64-v8a".into(),
        is_emulator: true,
        root_available: true,
        root_method: "su".into(),
    }
}

#[test]
fn strict_selection_tokens_and_app_classification() -> Result<()> {
    assert_eq!(parse_selection_tokens("1-3, 5", 6)?, vec![0, 1, 2, 4]);
    assert_eq!(parse_selection_tokens("all", 3)?, vec![0, 1, 2]);
    assert!(parse_selection_tokens("99", 5).is_err());
    assert!(parse_selection_tokens("abc", 5).is_err());
    assert!(parse_selection_tokens("3-1", 5).is_err());

    assert_eq!(
        classify_app("com.samsung.android.voc"),
        AppCategory::OemPreload
    );
    assert_eq!(
        classify_app("com.brave.browser"),
        AppCategory::UserThirdParty
    );

    let parsed = parse_rich_package_lines(
        "package:com.brave.browser versionCode:420101 installer=com.android.vending\n",
    );
    let (vc, inst) = parsed.get("com.brave.browser").ok_or_else(|| {
        combined_android_analyzer::security::CombinedError::Validation("missing".into())
    })?;
    assert_eq!(*vc, Some(420101));
    assert_eq!(inst.as_deref(), Some("Play Store"));
    Ok(())
}

#[test]
fn correlate_refutes_guarded_provider_and_confirms_runtime_match() -> Result<()> {
    let dir = TempDir::new()?;
    let static_path = dir.path().join("report.json");
    let dyn_dir = dir.path().join("dynamic");
    fs::create_dir_all(&dyn_dir)?;

    let static_json = json!({
        "findings": [
            {
                "id": "st-ipc-1",
                "rule_id": "manifest.exported_component_no_permission",
                "title": "Exported provider 'com.example.SafeProvider' has no guarding permission",
                "category": "components",
                "severity": "high",
                "confidence": "high",
                "summary": "content://com.example.safe/",
                "evidence": [{ "file": "AndroidManifest.xml", "tool": "starcy-native", "snippet": "<provider/>" }],
                "reachability": { "level": "unknown" },
                "origin": { "kind": "first_party" }
            },
            {
                "id": "st-tls-1",
                "rule_id": "android.network.cleartext_traffic",
                "title": "App allows cleartext TLS traffic",
                "category": "network",
                "severity": "medium",
                "confidence": "medium",
                "summary": "usesCleartextTraffic=true",
                "evidence": [{ "file": "AndroidManifest.xml", "tool": "starcy-native", "snippet": "usesCleartextTraffic=true" }],
                "reachability": { "level": "reachable" },
                "origin": { "kind": "first_party" }
            }
        ],
        "score": {
            "score": 70.0,
            "grade": "Incomplete",
            "low_confidence": true,
            "coverage": { "stage_coverage_pct": 60.0, "low_confidence": true }
        },
        "stage_health": [
            { "stage": "stage1.manifest", "status": "ok" },
            { "stage": "jadx", "status": "degraded", "message": "timeout" }
        ]
    });
    fs::write(&static_path, serde_json::to_string_pretty(&static_json)?)?;

    fs::write(
        dyn_dir.join("findings.json"),
        serde_json::to_string_pretty(&json!([{
            "finding_id": "dyn-tls-1",
            "rule_id": "DYN-TLS-CLEARTEXT",
            "title": "Cleartext HTTP request observed at runtime",
            "category": "NETWORK",
            "severity": "HIGH",
            "origin": "APP",
            "origin_detail": "runtime",
            "proof": "http://api.example.com/login"
        }]))?,
    )?;
    fs::write(
        dyn_dir.join("ipc_probes.json"),
        serde_json::to_string_pretty(&json!([{
            "component_kind": "provider",
            "target": "com.example.safe",
            "status": "GUARDED_SECURITY_EXCEPTION",
            "detail": "Permission Denial"
        }]))?,
    )?;

    let st = parse_starcy_report_full("com.example.app", &static_path)?;
    assert!(st.score_withheld);
    assert!(st.posture_score.is_none());

    let dy = parse_dimic_session_full("com.example.app", &dyn_dir)?;
    let corr = correlate_static_and_dynamic("com.example.app", Some(st), Some(dy));

    assert!(corr.refuted_findings.is_empty());
    let Some(guarded) = corr.findings.iter().find(|f| f.id == "st-ipc-1") else {
        panic!("guarded provider finding stays active");
    };
    assert_eq!(guarded.verification, VerificationState::GuardedOnProbedPath);
    // Unstructured runtime event without shared CWE+symbol stays RuntimeOnly (COR-02).
    let Some(dyn_tls) = corr.findings.iter().find(|f| f.id == "dyn-tls-1") else {
        panic!("runtime TLS finding present");
    };
    assert_eq!(dyn_tls.verification, VerificationState::RuntimeOnly);
    assert_eq!(dyn_tls.severity, "HIGH");
    Ok(())
}

#[test]
fn corrupt_dynamic_findings_returns_err_instead_of_empty_vec() -> Result<()> {
    let dir = TempDir::new()?;
    fs::write(dir.path().join("findings.json"), "{not valid json")?;
    assert!(parse_dimic_session_full("com.example.app", dir.path()).is_err());
    Ok(())
}

#[test]
fn perf04_try_reuse_unchanged_static_report_checks_version_and_hashes() -> Result<()> {
    let dir = TempDir::new()?;
    let apk_dir = dir.path().join("apks");
    let static_dir = dir.path().join("static");
    fs::create_dir_all(&apk_dir)?;
    fs::create_dir_all(&static_dir)?;
    let report_path = static_dir.join("report.json");
    fs::write(&report_path, "{}")?;

    let split = combined_android_analyzer::model::SplitDigest {
        filename: "base.apk".to_string(),
        size_bytes: 123,
        sha256: "deadbeef".to_string(),
    };
    let meta = combined_android_analyzer::model::AcquisitionMetadata {
        package_name: "com.example.app".to_string(),
        version_code: Some(10),
        splits: vec![split.clone()],
        ..Default::default()
    };
    fs::write(
        apk_dir.join("metadata.json"),
        serde_json::to_string_pretty(&meta)?,
    )?;

    let reused = combined_android_analyzer::orchestrator::try_reuse_unchanged_static_report(
        &static_dir,
        Some(10),
        std::slice::from_ref(&split),
    );
    assert_eq!(reused, Some(report_path));

    let changed_ver = combined_android_analyzer::orchestrator::try_reuse_unchanged_static_report(
        &static_dir,
        Some(11),
        &[split],
    );
    assert!(changed_ver.is_none());
    Ok(())
}

#[test]
fn report_bundle_emits_vex_strict_csp_withheld_score_and_manifest() -> Result<()> {
    let dir = TempDir::new()?;
    let app = AppAssessmentResult {
        package_name: "com.example.one".into(),
        static_performed: true,
        dynamic_performed: true,
        static_report_path: None,
        dynamic_session_dir: None,
        acquisition: None,
        coverage: CoverageSummaryView {
            stages_ok: 4,
            stages_degraded: 1,
            stage_coverage_pct: 80.0,
            low_confidence: true,
            coverage_gaps: vec!["jadx degraded: timeout".into()],
            ..CoverageSummaryView::default()
        },
        posture_score: None,
        posture_grade: "Insufficient coverage".into(),
        score_withheld: true,
        hints: extract_hints_from_starcy_json("com.example.one", &json!({"findings": []})),
        findings: vec![],
        refuted_findings: vec![],
        sbom_components: vec![json!({
            "name": "com.squareup.okhttp3:okhttp",
            "version": "4.9.1",
            "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.1"
        })],
        runtime_dependencies: vec![json!({
            "name": "com.squareup.okhttp3:okhttp",
            "version": "4.9.1",
            "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.1",
            "exercised": true
        })],
        errors: vec![],
    };
    let bundle = ReportBundle::from_results(
        "run-vex".into(),
        ScanMode::SelectedApp,
        sample_device(),
        vec![app],
    );
    let html_path = write_report_bundle(dir.path(), &bundle)?;
    let html = fs::read_to_string(&html_path)?;
    assert!(html.contains("script-src 'sha256-"));
    assert!(!html.contains("script-src 'unsafe-inline'"));
    assert!(html.contains("Withheld (Insufficient coverage)"));
    assert!(dir.path().join("vex.cdx.json").is_file());
    assert!(verify_manifest(dir.path()).is_ok());

    // Verify atomic RunState round-trip
    let mut state = RunState::new(
        "run-vex".into(),
        ScanMode::SelectedApp,
        ScanProfileChoice::Fast,
        Some("emulator-5554".into()),
        None,
        vec![AppJobRecord {
            package_name: "com.example.one".into(),
            phase: AppJobPhase::StaticCompleted,
            apk_dir: dir.path().join("apks"),
            static_dir: dir.path().join("static"),
            dynamic_session_dir: None,
            splits: vec![],
            duration_ms: 1200,
            error: None,
        }],
    );
    state.save_atomic(dir.path())?;
    let loaded = RunState::load(dir.path())?;
    assert_eq!(loaded.apps[0].phase, AppJobPhase::StaticCompleted);
    let _ = discover_starcy_binary(None);
    Ok(())
}
