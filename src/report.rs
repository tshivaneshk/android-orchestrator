use crate::device::ConnectedDevice;
use crate::model::{AppAssessmentResult, ScanMode, VerificationState};
use crate::security::{
    atomic_write_str, csp_script_hash, generate_manifest, html_escape, sha256_hex_bytes, Result,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportBundle {
    pub run_id: String,
    pub mode: ScanMode,
    pub report_kind: String, // "unified_phone" | "unified_app" | "static_only_app" | "local_artifact"
    pub generated_at: String,
    pub device: ConnectedDevice,
    #[serde(default)]
    pub dynamic_target: Option<ConnectedDevice>,
    pub apps: Vec<AppAssessmentResult>,
    pub severity_totals: BTreeMap<String, usize>,
    pub shared_library_findings: Vec<SharedLibraryGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedLibraryGroup {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub affected_apps: Vec<String>,
}

impl ReportBundle {
    pub fn from_results(
        run_id: String,
        mode: ScanMode,
        device: ConnectedDevice,
        apps: Vec<AppAssessmentResult>,
    ) -> Self {
        Self::from_results_with_target(run_id, mode, device, None, apps)
    }

    pub fn from_results_with_target(
        run_id: String,
        mode: ScanMode,
        device: ConnectedDevice,
        dynamic_target: Option<ConnectedDevice>,
        apps: Vec<AppAssessmentResult>,
    ) -> Self {
        let any_dynamic = apps.iter().any(|a| a.dynamic_performed);
        let report_kind = match mode {
            ScanMode::CompletePhone => "unified_phone".to_string(),
            ScanMode::LocalArtifact => "local_artifact".to_string(),
            ScanMode::SelectedApp => {
                if any_dynamic {
                    "unified_app".to_string()
                } else {
                    "static_only_app".to_string()
                }
            }
        };
        let mut severity_totals = BTreeMap::new();
        let mut lib_groups: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
        for app in &apps {
            for f in &app.findings {
                if f.verification == VerificationState::RefutedAtRuntime {
                    continue;
                }
                *severity_totals.entry(f.severity.clone()).or_insert(0) += 1;
                if f.origin == "library" || f.category.eq_ignore_ascii_case("supply_chain") {
                    lib_groups
                        .entry((f.rule_id.clone(), f.title.clone(), f.severity.clone()))
                        .or_default()
                        .insert(app.package_name.clone());
                }
            }
        }
        let shared_library_findings = lib_groups
            .into_iter()
            .filter(|(_, pkgs)| pkgs.len() >= 2)
            .map(|((rule_id, title, severity), pkgs)| SharedLibraryGroup {
                rule_id,
                title,
                severity,
                affected_apps: pkgs.into_iter().collect(),
            })
            .collect();

        Self {
            run_id,
            mode,
            report_kind,
            generated_at: Utc::now().to_rfc3339(),
            device,
            dynamic_target,
            apps,
            severity_totals,
            shared_library_findings,
        }
    }
}

/// Emits the final report bundle:
/// - Complete Phone -> `phone_report.{html,json,sarif.json}` + `vex.cdx.json` + `manifest.json`
/// - Selected App (static + dynamic) -> `unified_report.{html,json,sarif.json}` + `vex.cdx.json` + `manifest.json`
/// - Selected App / Local (static only) -> `static_report.{html,json,sarif.json}` + `vex.cdx.json` + `manifest.json`
pub fn write_report_bundle(out_dir: &Path, bundle: &ReportBundle) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let stem = match bundle.report_kind.as_str() {
        "unified_phone" => "phone_report",
        "unified_app" => "unified_report",
        _ => "static_report",
    };

    let json_path = out_dir.join(format!("{stem}.json"));
    let sarif_path = out_dir.join(format!("{stem}.sarif.json"));
    let vex_path = out_dir.join("vex.cdx.json");
    let html_path = out_dir.join(format!("{stem}.html"));

    atomic_write_str(&json_path, &serde_json::to_string_pretty(bundle)?)?;
    atomic_write_str(
        &sarif_path,
        &serde_json::to_string_pretty(&build_sarif(bundle))?,
    )?;
    atomic_write_str(
        &vex_path,
        &serde_json::to_string_pretty(&build_cyclonedx_vex(bundle))?,
    )?;
    atomic_write_str(&html_path, &render_html_with_base(bundle, Some(out_dir)))?;
    let _ = generate_manifest(out_dir, &bundle.run_id)?;
    Ok(html_path)
}

pub fn build_sarif(bundle: &ReportBundle) -> Value {
    let mut results = Vec::new();
    for app in &bundle.apps {
        for f in &app.findings {
            let level = match f.severity.as_str() {
                "CRITICAL" | "HIGH" => "error",
                "MEDIUM" => "warning",
                _ => "note",
            };
            let first_ev = f.evidence.first();
            let loc = first_ev.map(|e| e.file.as_str()).unwrap_or("apk");
            let fp_input = format!(
                "{}:{}:{}:{}",
                f.verification.label(),
                f.package_name,
                f.rule_id,
                loc
            );
            let fp = sha256_hex_bytes(fp_input.as_bytes());
            let mut region = json!({});
            if let Some(line) = first_ev.and_then(|e| e.line) {
                region["startLine"] = json!(line);
            }
            results.push(json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": format!("[{}] {} -- {}", f.verification.label(), f.package_name, f.title) },
                "partialFingerprints": { "combinedKey/v1": fp },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": loc },
                        "region": region
                    }
                }],
                "properties": {
                    "verification": f.verification.label(),
                    "confidence": f.confidence,
                    "origin": f.origin,
                    "reachability": f.reachability,
                    "package": f.package_name,
                    "severity": f.severity,
                    "category": f.category,
                    "masvs": f.masvs,
                    "cwe": f.cwe
                }
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "combined-android-analyzer",
                    "version": env!("CARGO_PKG_VERSION")
                }
            },
            "results": results
        }]
    })
}

/// Builds a CycloneDX 1.5 VEX document merging Starcy SBOM components with Dimic runtime
/// exercised dependencies and CVE/KEV/EPSS findings.
pub fn build_cyclonedx_vex(bundle: &ReportBundle) -> Value {
    let mut components = Vec::new();
    let mut seen_purls = BTreeSet::new();
    let mut exercised_purls = BTreeSet::new();
    let mut vulnerabilities = Vec::new();

    for app in &bundle.apps {
        for dep in &app.runtime_dependencies {
            if dep
                .get("exercised")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                if let Some(purl) = dep.get("purl").and_then(Value::as_str) {
                    exercised_purls.insert(purl.to_string());
                }
            }
            if let Some(purl) = dep.get("purl").and_then(Value::as_str) {
                if seen_purls.insert(purl.to_string()) {
                    components.push(json!({
                        "type": "library",
                        "bom-ref": purl,
                        "name": dep.get("name").and_then(Value::as_str).unwrap_or(purl),
                        "version": dep.get("version").and_then(Value::as_str).unwrap_or("unknown"),
                        "purl": purl,
                        "properties": [
                            { "name": "combined:runtime_exercised", "value": dep.get("exercised").and_then(Value::as_bool).unwrap_or(false).to_string() },
                            { "name": "combined:app", "value": app.package_name }
                        ]
                    }));
                }
            }
        }
        for comp in &app.sbom_components {
            let purl = comp
                .get("purl")
                .and_then(Value::as_str)
                .or_else(|| comp.get("name").and_then(Value::as_str))
                .unwrap_or("unknown");
            if seen_purls.insert(purl.to_string()) {
                components.push(json!({
                    "type": "library",
                    "bom-ref": purl,
                    "name": comp.get("name").and_then(Value::as_str).unwrap_or(purl),
                    "version": comp.get("version").and_then(Value::as_str).unwrap_or("unknown"),
                    "purl": comp.get("purl").and_then(Value::as_str).unwrap_or(""),
                    "properties": [
                        { "name": "combined:app", "value": app.package_name },
                        { "name": "combined:runtime_exercised", "value": exercised_purls.contains(purl).to_string() }
                    ]
                }));
            }
        }
        for f in &app.findings {
            for cve in &f.cves {
                let state = if exercised_purls.iter().any(|p| f.title.contains(p))
                    || f.verification == VerificationState::RuntimeConfirmed
                {
                    "exploitable"
                } else {
                    "in_triage"
                };
                vulnerabilities.push(json!({
                    "id": cve.id,
                    "source": { "name": cve.source },
                    "ratings": [{
                        "score": cve.cvss,
                        "severity": f.severity.to_ascii_lowercase()
                    }],
                    "analysis": {
                        "state": state,
                        "detail": format!("{} ({})", f.title, f.verification.label())
                    }
                }));
            }
        }
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": bundle.generated_at,
            "tools": [{
                "name": "combined-android-analyzer",
                "version": env!("CARGO_PKG_VERSION")
            }]
        },
        "components": components,
        "vulnerabilities": vulnerabilities
    })
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

fn verification_rank(v: VerificationState) -> u8 {
    match v {
        VerificationState::RuntimeConfirmed => 0,
        VerificationState::RuntimeOnly => 1,
        VerificationState::StaticOnly => 2,
        VerificationState::GuardedOnProbedPath => 2,
        VerificationState::RefutedAtRuntime => 3,
    }
}

fn relative_report_href(base_dir: Option<&Path>, candidate: &Path) -> Option<String> {
    if !candidate.is_file() {
        return None;
    }
    let rel = if let Some(base) = base_dir {
        candidate.strip_prefix(base).unwrap_or(candidate)
    } else {
        candidate
    };
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn find_static_html_href(base_dir: Option<&Path>, app: &AppAssessmentResult) -> Option<String> {
    let report_json = Path::new(app.static_report_path.as_deref()?);
    let html = report_json.parent()?.join("report.html");
    relative_report_href(base_dir, &html)
}

fn find_dynamic_html_href(base_dir: Option<&Path>, app: &AppAssessmentResult) -> Option<String> {
    let dyn_dir = Path::new(app.dynamic_session_dir.as_deref()?);
    for name in ["unified_report.html", "report.html", "dynamic_report.html"] {
        let p = dyn_dir.join(name);
        if let Some(href) = relative_report_href(base_dir, &p) {
            return Some(href);
        }
    }
    None
}

pub fn render_html(bundle: &ReportBundle) -> String {
    render_html_with_base(bundle, None)
}

pub fn render_html_with_base(bundle: &ReportBundle, base_dir: Option<&Path>) -> String {
    const MAX_TOP_STATIC: usize = 5;
    const MAX_TOP_DYNAMIC: usize = 5;
    const FILTER_SCRIPT: &str = r##"(function(){var q=document.getElementById('flt-q');var s=document.getElementById('flt-sev');var v=document.getElementById('flt-ver');var o=document.getElementById('flt-ori');function apply(){var qv=q?q.value.toLowerCase():'';var sv=s?s.value:'';var vv=v?v.value:'';var ov=o?o.value:'';document.querySelectorAll('tr.frow').forEach(function(r){var okS=!sv||r.getAttribute('data-sev')===sv;var okV=!vv||r.getAttribute('data-ver')===vv;var okO=!ov||r.getAttribute('data-ori')===ov;var okQ=!qv||r.textContent.toLowerCase().indexOf(qv)!==-1;r.style.display=(okS&&okV&&okO&&okQ)?'':'none';});}if(q)q.addEventListener('input',apply);if(s)s.addEventListener('change',apply);if(v)v.addEventListener('change',apply);if(o)o.addEventListener('change',apply);})();"##;
    let script_hash = csp_script_hash(FILTER_SCRIPT);
    let title = match bundle.report_kind.as_str() {
        "unified_phone" => "Unified Complete-Phone Security Report",
        "unified_app" => "Unified Application Security Report (Static + Dynamic)",
        "local_artifact" => "Local Android Artifact Security Report",
        _ => "Static Overall Application Security Report",
    };

    let mut h = String::with_capacity(16 * 1024);
    let _ = write!(
        h,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src {script_hash}; img-src data:\"><title>{}</title>",
        html_escape(title)
    );
    h.push_str("<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:24px;background:#f8fafc;color:#0f172a;line-height:1.45}main{max-width:1280px;margin:0 auto}.card{background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 20px;margin-bottom:16px;box-shadow:0 1px 2px rgba(15,23,42,.04)}h1{margin:0 0 6px;font-size:1.45rem;color:#0f172a}h2{margin:0 0 12px;font-size:1.08rem;color:#1d4ed8}.meta{color:#475569;font-size:.86rem}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}.kpi{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}.kl{font-size:.72rem;color:#64748b;text-transform:uppercase;letter-spacing:.03em}.kv{font-size:1.35rem;font-weight:700;color:#0f172a}.warn-box{background:#fffbeb;border:1px solid #f59e0b;color:#92400e;border-radius:8px;padding:10px 12px;margin-top:10px;font-size:.86rem}.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}.toolbar input,.toolbar select{background:#ffffff;color:#0f172a;border:1px solid #cbd5e1;border-radius:6px;padding:6px 10px;font-size:.84rem}table{width:100%;border-collapse:collapse;font-size:.85rem}th,td{padding:9px 8px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}th{background:#f1f5f9;color:#334155;font-weight:600}code{background:#f1f5f9;color:#0f172a;padding:1px 5px;border-radius:4px;font-size:.82em}a{color:#2563eb;text-decoration:none;font-weight:600}a:hover{text-decoration:underline}.sev-badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.72rem;font-weight:700}.sev-CRITICAL{color:#b91c1c;background:#fee2e2}.sev-HIGH{color:#c2410c;background:#ffedd5}.sev-MEDIUM{color:#a16207;background:#fef9c3}.sev-LOW{color:#1d4ed8;background:#dbeafe}.sev-INFO{color:#475569;background:#f1f5f9}.kpi .kv{background:transparent!important}.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.72rem;background:#f1f5f9;color:#334155;margin-right:4px;margin-top:2px;font-weight:600}.pill-CONFIRMED{background:#d1fae5;color:#065f46}.pill-RUNTIME{background:#dbeafe;color:#1e40af}.pill-STATIC{background:#f1f5f9;color:#334155}.pill-REFUTED{background:#e2e8f0;color:#475569}.kev{background:#fee2e2;color:#991b1b}.rlink{display:inline-block;padding:3px 9px;border-radius:6px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-size:.76rem;margin-right:6px;margin-bottom:2px}.rlink:hover{background:#dbeafe;text-decoration:none}.note{color:#64748b;font-size:.8rem;margin-top:8px}</style></head><body><main>");

    let target_line = if let Some(ref dt) = bundle.dynamic_target {
        format!(
            " | Dynamic Target: {} (<code>{}</code>, root={})",
            html_escape(&dt.model),
            html_escape(&dt.serial),
            html_escape(&dt.root_method)
        )
    } else {
        String::new()
    };

    let _ = write!(
        h,
        "<section class=\"card\"><h1>{}</h1><div class=\"meta\">Run: <code>{}</code> | Source: {} (<code>{}</code>, {}, Android {}, {}){} | Generated: {}</div></section>",
        html_escape(title),
        html_escape(&bundle.run_id),
        html_escape(&bundle.device.model),
        html_escape(&bundle.device.serial),
        html_escape(bundle.device.kind_label()),
        html_escape(&bundle.device.android_release),
        html_escape(&bundle.device.abi),
        target_line,
        html_escape(&bundle.generated_at)
    );

    // Coverage & Tool Health section SHOWN FIRST (before Posture Score!)
    h.push_str("<section class=\"card\"><h2>Coverage &amp; Detailed Reports</h2><table><thead><tr><th>Package</th><th>Stages (OK/Deg/Fail/Skip)</th><th>Splits</th><th>Dynamic Hooks / IPC Probes</th><th>Score</th><th>Detailed Reports</th><th>Coverage Gaps</th></tr></thead><tbody>");
    for app in &bundle.apps {
        let score_txt = if app.score_withheld {
            "Withheld (Insufficient coverage)".to_string()
        } else if let Some(s) = app.posture_score {
            format!("{s:.1}/100 ({})", html_escape(&app.posture_grade))
        } else {
            html_escape(&app.posture_grade)
        };
        let mut links = String::new();
        if let Some(href) = find_static_html_href(base_dir, app) {
            let _ = write!(
                links,
                "<a class=\"rlink\" href=\"{}\">Static HTML</a>",
                html_escape(&href)
            );
        }
        if let Some(href) = find_dynamic_html_href(base_dir, app) {
            let _ = write!(
                links,
                "<a class=\"rlink\" href=\"{}\">Dynamic HTML</a>",
                html_escape(&href)
            );
        }
        if links.is_empty() {
            links.push_str("<span class=\"meta\">None</span>");
        }
        let gap_html = if app.coverage.coverage_gaps.is_empty() && app.errors.is_empty() {
            "None".to_string()
        } else {
            app.coverage
                .coverage_gaps
                .iter()
                .chain(app.errors.iter())
                .take(4)
                .map(|g| html_escape(g))
                .collect::<Vec<_>>()
                .join("<br>")
        };
        let _ = write!(
            h,
            "<tr><td><code>{}</code></td><td>{}/{}/{}/{} ({:.0}%)</td><td>{}</td><td>{} / {} ({}s)</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&app.package_name),
            app.coverage.stages_ok,
            app.coverage.stages_degraded,
            app.coverage.stages_failed,
            app.coverage.stages_skipped,
            app.coverage.stage_coverage_pct,
            app.coverage.splits_scanned,
            app.coverage.dynamic_hooks_attached,
            app.coverage.ipc_probes_executed,
            app.coverage.dynamic_duration_secs,
            score_txt,
            links,
            gap_html
        );
    }
    h.push_str("</tbody></table>");
    if bundle.apps.iter().any(|a| a.score_withheld) {
        h.push_str("<div class=\"warn-box\">One or more core analysis stages were degraded. Numeric posture scores are withheld to prevent misleading grades.</div>");
    }
    h.push_str("</section>");

    // Severity KPIs
    h.push_str("<section class=\"card\"><h2>Active Finding Summary</h2><div class=\"kpis\">");
    let _ = write!(
        h,
        "<div class=\"kpi\"><div class=\"kl\">Apps</div><div class=\"kv\">{}</div></div>",
        bundle.apps.len()
    );
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
        let count = bundle.severity_totals.get(sev).copied().unwrap_or(0);
        let _ = write!(
            h,
            "<div class=\"kpi\"><div class=\"kl\">{sev}</div><div class=\"kv sev-{sev}\">{count}</div></div>"
        );
    }
    h.push_str("</div></section>");

    // Chain of custody
    h.push_str("<section class=\"card\"><h2>Chain of Custody</h2><table><thead><tr><th>Package</th><th>Version</th><th>Installer</th><th>Signer SHA-256</th><th>Split Digests</th></tr></thead><tbody>");
    for app in &bundle.apps {
        let (ver, inst, signer, split_html) = if let Some(ref acq) = app.acquisition {
            let v = format!(
                "{} ({})",
                acq.version_name.as_deref().unwrap_or("?"),
                acq.version_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".to_string())
            );
            let i = acq.installer.as_deref().unwrap_or("Unknown").to_string();
            let sig = acq
                .signer_sha256
                .as_deref()
                .map(|s| s.chars().take(16).collect::<String>() + "...")
                .unwrap_or_else(|| "n/a".to_string());
            let sp = acq
                .splits
                .iter()
                .map(|d| {
                    format!(
                        "<code>{}</code> ({:.1} MB, {}...)",
                        html_escape(&d.filename),
                        d.size_bytes as f64 / (1024.0 * 1024.0),
                        html_escape(&d.sha256.chars().take(12).collect::<String>())
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>");
            (v, i, sig, sp)
        } else {
            (
                "?".to_string(),
                "local".to_string(),
                "n/a".to_string(),
                format!("{} split(s)", app.coverage.splits_scanned),
            )
        };
        let _ = write!(
            h,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(&app.package_name),
            html_escape(&ver),
            html_escape(&inst),
            html_escape(&signer),
            split_html
        );
    }
    h.push_str("</tbody></table></section>");

    // Cross-app SDK deduplication
    if !bundle.shared_library_findings.is_empty() {
        h.push_str("<section class=\"card\"><h2>Shared Third-Party Library Findings (Deduplicated)</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Affected Apps</th></tr></thead><tbody>");
        for g in &bundle.shared_library_findings {
            let _ = write!(
                h,
                "<tr><td class=\"sev-{}\">{}</td><td><code>{}</code></td><td>{}</td><td>{} apps ({})</td></tr>",
                html_escape(&g.severity),
                html_escape(&g.severity),
                html_escape(&g.rule_id),
                html_escape(&g.title),
                g.affected_apps.len(),
                html_escape(&g.affected_apps.join(", "))
            );
        }
        h.push_str("</tbody></table></section>");
    }

    // Top Findings table (capped to top static + top dynamic per app) with href links to detailed reports
    h.push_str("<section class=\"card\"><h2>Top Findings (Static &amp; Dynamic)</h2><div class=\"toolbar\"><input id=\"flt-q\" type=\"search\" placeholder=\"Search findings...\"><select id=\"flt-sev\"><option value=\"\">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select><select id=\"flt-ver\"><option value=\"\">All verification</option><option value=\"CONFIRMED\">Runtime Confirmed</option><option value=\"STATIC\">Static Only</option><option value=\"RUNTIME\">Runtime Only</option></select><select id=\"flt-ori\"><option value=\"\">All origins</option><option value=\"first_party\">First-party</option><option value=\"library\">Library</option><option value=\"unknown\">Unknown</option></select></div><table><thead><tr><th>Verify</th><th>Severity</th><th>Origin</th><th>Package</th><th>Finding Summary &amp; Report Link</th></tr></thead><tbody>");
    let mut shown_total = 0usize;
    let mut active_total = 0usize;
    for app in &bundle.apps {
        let mut static_top: Vec<_> = app
            .findings
            .iter()
            .filter(|f| f.verification == VerificationState::StaticOnly)
            .collect();
        static_top.sort_by_key(|f| {
            (
                severity_rank(&f.severity),
                verification_rank(f.verification),
            )
        });

        let mut dyn_top: Vec<_> = app
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.verification,
                    VerificationState::RuntimeConfirmed | VerificationState::RuntimeOnly
                )
            })
            .collect();
        dyn_top.sort_by_key(|f| {
            (
                severity_rank(&f.severity),
                verification_rank(f.verification),
            )
        });

        active_total += static_top.len() + dyn_top.len();
        let static_href = find_static_html_href(base_dir, app);
        let dyn_href = find_dynamic_html_href(base_dir, app);

        let selected: Vec<_> = dyn_top
            .into_iter()
            .take(MAX_TOP_DYNAMIC)
            .chain(static_top.into_iter().take(MAX_TOP_STATIC))
            .collect();
        shown_total += selected.len();

        for f in selected {
            let ver_lbl = f.verification.label();
            let mut badges = String::new();
            for m in f.masvs.iter().take(2) {
                let _ = write!(badges, "<span class=\"pill\">{}</span>", html_escape(m));
            }
            for c in f.cwe.iter().take(2) {
                let _ = write!(badges, "<span class=\"pill\">{}</span>", html_escape(c));
            }
            if f.cves.iter().any(|c| c.kev) {
                badges.push_str("<span class=\"pill kev\">CISA KEV</span>");
            }
            let detail_link = match f.verification {
                VerificationState::RuntimeConfirmed | VerificationState::RuntimeOnly => dyn_href
                    .as_deref()
                    .or(static_href.as_deref())
                    .map(|href| {
                        format!(
                            " <a class=\"rlink\" href=\"{}\">View full report &rarr;</a>",
                            html_escape(href)
                        )
                    })
                    .unwrap_or_default(),
                _ => static_href
                    .as_deref()
                    .map(|href| {
                        format!(
                            " <a class=\"rlink\" href=\"{}\">View full report &rarr;</a>",
                            html_escape(href)
                        )
                    })
                    .unwrap_or_default(),
            };
            let _ = write!(
                h,
                "<tr class=\"frow\" data-sev=\"{}\" data-ver=\"{ver_lbl}\" data-ori=\"{}\"><td><span class=\"pill pill-{ver_lbl}\">{ver_lbl}</span></td><td><span class=\"sev-badge sev-{}\">{}</span></td><td>{}</td><td><code>{}</code></td><td><strong>{}</strong>{detail_link}<div class=\"meta\" style=\"margin-top:3px\">{}</div><div style=\"margin-top:3px\">{badges}</div></td></tr>",
                html_escape(&f.severity),
                html_escape(&f.origin),
                html_escape(&f.severity),
                html_escape(&f.severity),
                html_escape(&f.origin),
                html_escape(&f.package_name),
                html_escape(&f.title),
                html_escape(&f.summary)
            );
        }
    }
    h.push_str("</tbody></table>");
    if active_total > shown_total {
        let _ = write!(
            h,
            "<div class=\"note\">Showing top {shown_total} of {active_total} active findings (up to {MAX_TOP_DYNAMIC} dynamic + {MAX_TOP_STATIC} static per app). Open each app's linked Static/Dynamic HTML report for complete evidence.</div>"
        );
    }
    h.push_str("</section>");

    // Refuted / Runtime-Guarded Appendix
    let refuted_total: usize = bundle.apps.iter().map(|a| a.refuted_findings.len()).sum();
    if refuted_total > 0 {
        h.push_str("<section class=\"card\"><h2>Refuted / Runtime-Guarded Appendix</h2><table><thead><tr><th>Package</th><th>Rule</th><th>Title</th><th>Probe Result</th></tr></thead><tbody>");
        for app in &bundle.apps {
            for f in &app.refuted_findings {
                let detail = f
                    .evidence
                    .last()
                    .map(|e| e.snippet.as_str())
                    .unwrap_or("Guarded at runtime");
                let _ = write!(
                    h,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    html_escape(&f.package_name),
                    html_escape(&f.rule_id),
                    html_escape(&f.title),
                    html_escape(detail)
                );
            }
        }
        h.push_str("</tbody></table></section>");
    }

    let _ = write!(h, "</main><script>{FILTER_SCRIPT}</script></body></html>");
    h
}
