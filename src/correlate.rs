use crate::hints::{extract_hints_from_starcy_json, AppDynamicHints};
use crate::model::{
    severity_rank, CoverageSummaryView, UnifiedCve, UnifiedEvidence, UnifiedFinding,
    VerificationState,
};
use crate::security::{redact_secrets, sha256_hex_bytes, CombinedError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ParsedStarcyReport {
    pub findings: Vec<UnifiedFinding>,
    pub hints: AppDynamicHints,
    pub coverage: CoverageSummaryView,
    pub posture_score: Option<f32>,
    pub posture_grade: String,
    pub score_withheld: bool,
    pub signer_sha256: Option<String>,
    pub signing_schemes: Vec<String>,
    pub sbom_components: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IpcProbeRecord {
    pub component_kind: String,
    pub target: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ParsedDimicSession {
    pub findings: Vec<UnifiedFinding>,
    pub ipc_probes: Vec<IpcProbeRecord>,
    pub runtime_dependencies: Vec<Value>,
    pub hooks_attached: usize,
    pub duration_secs: u64,
    pub coverage_gaps: Vec<String>,
}

pub struct CorrelatedApp {
    pub findings: Vec<UnifiedFinding>,
    pub refuted_findings: Vec<UnifiedFinding>,
    pub coverage: CoverageSummaryView,
    pub hints: AppDynamicHints,
    pub posture_score: Option<f32>,
    pub posture_grade: String,
    pub score_withheld: bool,
    pub signer_sha256: Option<String>,
    pub signing_schemes: Vec<String>,
    pub sbom_components: Vec<Value>,
    pub runtime_dependencies: Vec<Value>,
}

/// Parses a Starcy `report.json` with full evidence, standards, CVE/KEV/EPSS,
/// coverage, and score-gating fidelity. Returns `Err` on missing or corrupt JSON.
pub fn parse_starcy_report_full(
    package_name: &str,
    report_path: &Path,
) -> Result<ParsedStarcyReport> {
    let raw = fs::read_to_string(report_path).map_err(|e| {
        CombinedError::Tool(format!(
            "failed reading static report '{}': {e}",
            report_path.display()
        ))
    })?;
    let json: Value = serde_json::from_str(&raw).map_err(|e| {
        CombinedError::Tool(format!(
            "corrupt static report JSON '{}': {e}",
            report_path.display()
        ))
    })?;

    let hints = extract_hints_from_starcy_json(package_name, &json);
    let mut coverage = CoverageSummaryView::default();
    let mut gaps = Vec::new();
    if let Some(sh_arr) = json.get("stage_health").and_then(Value::as_array) {
        for sh in sh_arr {
            let stage = sh.get("stage").and_then(Value::as_str).unwrap_or("unknown");
            let status = sh
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            match status.as_str() {
                "ok" => coverage.stages_ok += 1,
                "degraded" => {
                    coverage.stages_degraded += 1;
                    let msg = sh.get("message").and_then(Value::as_str).unwrap_or("");
                    gaps.push(format!("{stage} degraded: {msg}"));
                }
                "failed" => {
                    coverage.stages_failed += 1;
                    let msg = sh.get("message").and_then(Value::as_str).unwrap_or("");
                    gaps.push(format!("{stage} failed: {msg}"));
                }
                "skipped" => coverage.stages_skipped += 1,
                _ => {}
            }
        }
    }
    if let Some(cov) = json.get("score").and_then(|s| s.get("coverage")) {
        coverage.stage_coverage_pct = cov
            .get("stage_coverage_pct")
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32;
        coverage.low_confidence = cov
            .get("low_confidence")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        coverage.low_confidence_reason = cov
            .get("low_confidence_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
    } else {
        let applicable = coverage.stages_ok + coverage.stages_degraded + coverage.stages_failed;
        coverage.stage_coverage_pct = if applicable == 0 {
            0.0
        } else {
            (coverage.stages_ok as f32 / applicable as f32) * 100.0
        };
    }
    coverage.splits_scanned = json
        .get("splits")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(1)
        .max(1);
    coverage.coverage_gaps = gaps;

    let score_obj = json.get("score");
    let low_conf = score_obj
        .and_then(|s| s.get("low_confidence"))
        .and_then(Value::as_bool)
        .unwrap_or(coverage.low_confidence);
    let score_withheld = low_conf;
    let posture_score = if score_withheld {
        None
    } else {
        score_obj
            .and_then(|s| s.get("score"))
            .and_then(Value::as_f64)
            .map(|v| v as f32)
    };
    let posture_grade = if score_withheld {
        "Insufficient coverage".to_string()
    } else {
        score_obj
            .and_then(|s| s.get("grade"))
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_string()
    };

    let signer_sha256 = json
        .get("signing")
        .and_then(|s| s.get("certificates"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("sha256_fingerprint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut signing_schemes = Vec::new();
    if let Some(sig) = json.get("signing") {
        for (k, label) in [
            ("v1", "v1"),
            ("v2", "v2"),
            ("v3", "v3"),
            ("v3_1", "v3.1"),
            ("v4", "v4"),
        ] {
            if sig.get(k).and_then(Value::as_bool).unwrap_or(false) {
                signing_schemes.push(label.to_string());
            }
        }
    }

    let sbom_components = json
        .get("sbom")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let arr = json
        .get("findings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut findings = Vec::with_capacity(arr.len());
    for f in arr {
        let rule_id = f
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("STATIC-UNKNOWN")
            .to_string();
        let title = redact_secrets(
            f.get("title")
                .and_then(Value::as_str)
                .unwrap_or("Static finding"),
        );
        let severity = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("INFO")
            .to_ascii_uppercase();
        let confidence = f
            .get("confidence")
            .and_then(Value::as_str)
            .unwrap_or("medium")
            .to_ascii_lowercase();
        let category = f
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("STATIC")
            .to_string();
        let origin = f
            .get("origin")
            .and_then(|o| o.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let reachability = f
            .get("reachability")
            .and_then(|r| r.get("level"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let summary = redact_secrets(f.get("summary").and_then(Value::as_str).unwrap_or(""));
        let impact = redact_secrets(f.get("impact").and_then(Value::as_str).unwrap_or(""));
        let remediation = redact_secrets(
            f.get("remediation")
                .and_then(|r| r.get("summary"))
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let standards = f.get("standards");
        let masvs = str_array(standards.and_then(|s| s.get("masvs")));
        let mastg = str_array(standards.and_then(|s| s.get("mastg")));
        let cwe = str_array(standards.and_then(|s| s.get("cwe")));
        let cvss_score = standards
            .and_then(|s| s.get("cvss_score"))
            .and_then(Value::as_f64)
            .map(|v| v as f32);

        let cves = f
            .get("cves")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|c| UnifiedCve {
                        id: c
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        cvss: c.get("cvss").and_then(Value::as_f64).map(|v| v as f32),
                        epss: c.get("epss").and_then(Value::as_f64).map(|v| v as f32),
                        kev: c.get("kev").and_then(Value::as_bool).unwrap_or(false),
                        fixed_in: c
                            .get("fixed_in")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        source: c
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let evidence = f
            .get("evidence")
            .and_then(Value::as_array)
            .map(|ev_arr| {
                ev_arr
                    .iter()
                    .map(|ev| UnifiedEvidence {
                        tool: ev
                            .get("tool")
                            .and_then(Value::as_str)
                            .unwrap_or("starcy")
                            .to_string(),
                        kind: "static".to_string(),
                        split: ev.get("split").and_then(Value::as_str).map(str::to_string),
                        file: ev
                            .get("file")
                            .and_then(Value::as_str)
                            .unwrap_or("apk")
                            .to_string(),
                        line: ev
                            .get("line_range")
                            .and_then(|lr| lr.get("start"))
                            .and_then(Value::as_u64)
                            .map(|v| v as u32),
                        snippet: redact_secrets(
                            ev.get("snippet").and_then(Value::as_str).unwrap_or(""),
                        ),
                        stack_frames: Vec::new(),
                        timestamp: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let id = f
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                sha256_hex_bytes(format!("static:{package_name}:{rule_id}:{title}").as_bytes())
                    .chars()
                    .take(16)
                    .collect()
            });

        findings.push(UnifiedFinding {
            id,
            package_name: package_name.to_string(),
            rule_id,
            title,
            severity,
            confidence,
            verification: VerificationState::StaticOnly,
            category,
            origin,
            reachability,
            summary,
            impact,
            remediation,
            masvs,
            mastg,
            cwe,
            cvss_score,
            cves,
            evidence,
        });
    }

    Ok(ParsedStarcyReport {
        findings,
        hints,
        coverage,
        posture_score,
        posture_grade,
        score_withheld,
        signer_sha256,
        signing_schemes,
        sbom_components,
    })
}

/// Parses a Dimic session directory (`findings.json`, `ipc_probes.json`, `dependencies.json`, `summary.json`).
/// Returns `Err` if `findings.json` is missing or corrupt -- NEVER silently returns an empty list.
pub fn parse_dimic_session_full(
    package_name: &str,
    session_dir: &Path,
) -> Result<ParsedDimicSession> {
    let findings_path = session_dir.join("findings.json");
    let raw = fs::read_to_string(&findings_path).map_err(|e| {
        CombinedError::Tool(format!(
            "failed reading dynamic findings '{}': {e}",
            findings_path.display()
        ))
    })?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| {
        CombinedError::Tool(format!(
            "corrupt dynamic findings JSON '{}': {e}",
            findings_path.display()
        ))
    })?;
    let arr = val.as_array().ok_or_else(|| {
        CombinedError::Tool(format!(
            "dynamic findings '{}' is not a JSON array",
            findings_path.display()
        ))
    })?;

    let mut findings = Vec::with_capacity(arr.len());
    for f in arr {
        let rule_id = f
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("DYN-UNKNOWN")
            .to_string();
        let title = redact_secrets(
            f.get("title")
                .and_then(Value::as_str)
                .unwrap_or("Dynamic finding"),
        );
        let severity = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("INFO")
            .to_ascii_uppercase();
        let category = f
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("DYNAMIC")
            .to_string();
        let origin = match f.get("origin").and_then(Value::as_str).unwrap_or("UNKNOWN") {
            "APP" => "first_party",
            "THIRD_PARTY_SDK" => "library",
            "ANDROID_FRAMEWORK" => "engine",
            _ => "unknown",
        }
        .to_string();
        let summary = redact_secrets(f.get("description").and_then(Value::as_str).unwrap_or(""));
        let proof = redact_secrets(f.get("proof").and_then(Value::as_str).unwrap_or(""));
        let impact = redact_secrets(f.get("impact").and_then(Value::as_str).unwrap_or(""));
        let remediation =
            redact_secrets(f.get("remediation").and_then(Value::as_str).unwrap_or(""));
        let masvs = str_array(f.get("masvs_ids"));
        let cwe = str_array(f.get("cwe_ids"));
        let cvss_score = f
            .get("cvss_score")
            .and_then(Value::as_f64)
            .map(|v| v as f32);
        let location = f
            .get("origin_detail")
            .and_then(Value::as_str)
            .unwrap_or("runtime")
            .to_string();
        let stack_frames = str_array(f.get("stack_frames"));
        let timestamp = f
            .get("first_seen")
            .and_then(Value::as_str)
            .map(str::to_string);
        let id = f
            .get("finding_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                sha256_hex_bytes(format!("dyn:{package_name}:{rule_id}:{location}").as_bytes())
                    .chars()
                    .take(16)
                    .collect()
            });

        findings.push(UnifiedFinding {
            id,
            package_name: package_name.to_string(),
            rule_id,
            title,
            severity,
            confidence: "confirmed".to_string(),
            verification: VerificationState::RuntimeOnly,
            category,
            origin,
            reachability: "reachable".to_string(),
            summary,
            impact,
            remediation,
            masvs,
            mastg: Vec::new(),
            cwe,
            cvss_score,
            cves: Vec::new(),
            evidence: vec![UnifiedEvidence {
                tool: "dimic".to_string(),
                kind: "runtime".to_string(),
                split: None,
                file: location,
                line: None,
                snippet: proof,
                stack_frames,
                timestamp,
            }],
        });
    }

    let mut coverage_gaps = Vec::new();
    let ipc_probes = {
        let p = session_dir.join("ipc_probes.json");
        if p.is_file() {
            match fs::read_to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<IpcProbeRecord>>(&s).ok())
            {
                Some(list) => list,
                None => {
                    coverage_gaps.push("failed parsing ipc_probes.json".to_string());
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        }
    };

    let runtime_dependencies = {
        let p = session_dir.join("dependencies.json");
        if p.is_file() {
            fs::read_to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    };

    let mut hooks_attached = 0usize;
    let mut duration_secs = 0u64;
    let sum_path = session_dir.join("summary.json");
    if sum_path.is_file() {
        if let Ok(sraw) = fs::read_to_string(&sum_path) {
            if let Ok(sval) = serde_json::from_str::<Value>(&sraw) {
                hooks_attached = sval
                    .get("hooks_installed")
                    .or_else(|| sval.get("hook_coverage_count"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                duration_secs = sval
                    .get("duration_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
        }
    }

    Ok(ParsedDimicSession {
        findings,
        ipc_probes,
        runtime_dependencies,
        hooks_attached,
        duration_secs,
        coverage_gaps,
    })
}

/// Correlates static and dynamic findings:
/// - Matching domain -> upgrades static finding to `RuntimeConfirmed` with merged evidence.
/// - `ipc_probes.json` `GUARDED_SECURITY_EXCEPTION` -> moves static exported provider finding to `RefutedAtRuntime`.
/// - Unmatched dynamic finding -> kept as `RuntimeOnly` (`confirmed`).
pub fn correlate_static_and_dynamic(
    package_name: &str,
    static_rep: Option<ParsedStarcyReport>,
    dynamic_rep: Option<ParsedDimicSession>,
) -> CorrelatedApp {
    let mut coverage = static_rep
        .as_ref()
        .map(|r| r.coverage.clone())
        .unwrap_or_default();
    let hints = static_rep
        .as_ref()
        .map(|r| r.hints.clone())
        .unwrap_or_else(|| AppDynamicHints {
            package_name: package_name.to_string(),
            ..AppDynamicHints::default()
        });
    let posture_score = static_rep.as_ref().and_then(|r| r.posture_score);
    let posture_grade = static_rep
        .as_ref()
        .map(|r| r.posture_grade.clone())
        .unwrap_or_else(|| "Not scanned".to_string());
    let score_withheld = static_rep.as_ref().is_some_and(|r| r.score_withheld);
    let signer_sha256 = static_rep.as_ref().and_then(|r| r.signer_sha256.clone());
    let signing_schemes = static_rep
        .as_ref()
        .map(|r| r.signing_schemes.clone())
        .unwrap_or_default();
    let sbom_components = static_rep
        .as_ref()
        .map(|r| r.sbom_components.clone())
        .unwrap_or_default();

    let mut active: Vec<UnifiedFinding> = static_rep.map(|r| r.findings).unwrap_or_default();
    let mut refuted: Vec<UnifiedFinding> = Vec::new();
    let mut runtime_dependencies = Vec::new();

    if let Some(dy) = dynamic_rep {
        coverage.dynamic_hooks_attached = dy.hooks_attached;
        coverage.ipc_probes_executed = dy.ipc_probes.len();
        coverage.dynamic_duration_secs = dy.duration_secs;
        coverage.coverage_gaps.extend(dy.coverage_gaps);
        runtime_dependencies = dy.runtime_dependencies;

        // 1. Record IPC probes on matching static provider findings.
        //    - Shell-only `GUARDED_SECURITY_EXCEPTION` (uid=2000, root `/` query only) NEVER refutes;
        //      it marks the finding `GuardedOnProbedPath` while keeping original severity in `active`.
        //    - Only `PROBE_APK_ALL_PATHS_DENIED` (zero-permission probe APK covering all declared
        //      paths and operations) may move a finding to `RefutedAtRuntime`.
        for probe in &dy.ipc_probes {
            let target_lc = probe.target.to_ascii_lowercase();
            if probe.status == "PROBE_APK_ALL_PATHS_DENIED" {
                let mut i = 0;
                while i < active.len() {
                    let is_match = (active[i].rule_id.contains("exported")
                        || active[i].rule_id.contains("provider"))
                        && (text_contains_exact_authority(&active[i].title, &target_lc)
                            || text_contains_exact_authority(&active[i].summary, &target_lc)
                            || active[i]
                                .evidence
                                .iter()
                                .any(|e| text_contains_exact_authority(&e.file, &target_lc)));
                    if is_match {
                        let mut f = active.remove(i);
                        f.verification = VerificationState::RefutedAtRuntime;
                        f.evidence.push(UnifiedEvidence {
                            tool: "zero-perm-probe-apk".to_string(),
                            kind: "ipc_probe".to_string(),
                            split: None,
                            file: format!("content://{}/", probe.target),
                            line: None,
                            snippet: format!(
                                "caller=zero_perm_probe_apk status=PROBE_APK_ALL_PATHS_DENIED {}",
                                probe.detail
                            ),
                            stack_frames: Vec::new(),
                            timestamp: None,
                        });
                        refuted.push(f);
                    } else {
                        i += 1;
                    }
                }
            } else if probe.status == "GUARDED_SECURITY_EXCEPTION" {
                for f in &mut active {
                    let is_match = (f.rule_id.contains("exported")
                        || f.rule_id.contains("provider"))
                        && (text_contains_exact_authority(&f.title, &target_lc)
                            || text_contains_exact_authority(&f.summary, &target_lc)
                            || f.evidence
                                .iter()
                                .any(|e| text_contains_exact_authority(&e.file, &target_lc)));
                    if is_match {
                        f.verification = VerificationState::GuardedOnProbedPath;
                        f.evidence.push(UnifiedEvidence {
                            tool: "dimic-ipc-probe".to_string(),
                            kind: "ipc_probe".to_string(),
                            split: None,
                            file: format!("content://{}/", probe.target),
                            line: None,
                            snippet: format!(
                                "operation=query caller=shell(uid=2000) status=GUARDED_SECURITY_EXCEPTION {}",
                                probe.detail
                            ),
                            stack_frames: Vec::new(),
                            timestamp: None,
                        });
                    }
                }
            }
        }

        // 2. Merge runtime findings into matching static findings using structured keys only:
        //    (a) shared CWE + matching class/method symbol between runtime stack/file and static finding, OR
        //    (b) exact component/authority match.
        //    Family-only similarity never confirms a static finding; unmatched events stay RuntimeOnly.
        for dyn_f in dy.findings {
            let dyn_cwes: std::collections::BTreeSet<String> =
                dyn_f.cwe.iter().map(|c| c.to_ascii_uppercase()).collect();
            let dyn_symbols = extract_structured_symbols(&dyn_f);
            let dyn_authority = dyn_f
                .evidence
                .iter()
                .find(|e| e.kind == "ipc_probe")
                .map(|e| e.file.to_ascii_lowercase());

            if let Some(st_f) = active.iter_mut().find(|sf| {
                if let Some(ref auth) = dyn_authority {
                    let bare = auth.trim_start_matches("content://").trim_end_matches('/');
                    if !bare.is_empty()
                        && (text_contains_exact_authority(&sf.title, bare)
                            || text_contains_exact_authority(&sf.summary, bare)
                            || sf
                                .evidence
                                .iter()
                                .any(|e| text_contains_exact_authority(&e.file, bare)))
                    {
                        return true;
                    }
                }
                let shares_cwe = !dyn_cwes.is_empty()
                    && sf
                        .cwe
                        .iter()
                        .any(|c| dyn_cwes.contains(&c.to_ascii_uppercase()));
                if !shares_cwe {
                    return false;
                }
                let sf_symbols = extract_structured_symbols(sf);
                !dyn_symbols.is_empty() && dyn_symbols.iter().any(|sym| sf_symbols.contains(sym))
            }) {
                st_f.verification = VerificationState::RuntimeConfirmed;
                st_f.confidence = "confirmed".to_string();
                st_f.reachability = "reachable".to_string();
                if severity_rank(&dyn_f.severity) > severity_rank(&st_f.severity) {
                    st_f.severity = dyn_f.severity.clone();
                }
                st_f.evidence.extend(dyn_f.evidence);
            } else {
                active.push(dyn_f);
            }
        }
    }

    // Deterministic sorting: RuntimeConfirmed/High severity first, then id.
    active.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.verification.cmp(&b.verification))
            .then_with(|| a.id.cmp(&b.id))
    });

    CorrelatedApp {
        findings: active,
        refuted_findings: refuted,
        coverage,
        hints,
        posture_score,
        posture_grade,
        score_withheld,
        signer_sha256,
        signing_schemes,
        sbom_components,
        runtime_dependencies,
    }
}

fn text_contains_exact_authority(text: &str, authority_lc: &str) -> bool {
    if authority_lc.is_empty() {
        return false;
    }
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .any(|tok| !tok.is_empty() && tok.eq_ignore_ascii_case(authority_lc))
}

fn extract_structured_symbols(f: &UnifiedFinding) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for ev in &f.evidence {
        let file = ev.file.trim();
        if !file.is_empty() && !file.eq_ignore_ascii_case("runtime") {
            let norm = file
                .replace(['/', '\\'], ".")
                .trim_end_matches(".java")
                .trim_end_matches(".kt")
                .to_ascii_lowercase();
            if norm.contains('.') {
                out.insert(norm);
            }
        }
        for frame in &ev.stack_frames {
            let cleaned = frame
                .trim()
                .trim_start_matches("at ")
                .split('(')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if cleaned.contains('.') {
                if let Some((cls, _method)) = cleaned.rsplit_once('.') {
                    if cls.contains('.') {
                        out.insert(cls.to_string());
                    }
                }
                out.insert(cleaned);
            }
        }
    }
    out
}

#[allow(dead_code)]
fn finding_domain_family(f: &UnifiedFinding) -> &'static str {
    let text = format!("{} {} {}", f.rule_id, f.category, f.title).to_ascii_lowercase();
    if text.contains("provider") || text.contains("exported") || text.contains("ipc") {
        "ipc"
    } else if text.contains("cleartext")
        || text.contains("trustmanager")
        || text.contains("hostname")
        || text.contains("tls")
        || text.contains("ssl")
    {
        "tls"
    } else if text.contains("webview") || text.contains("javascript") {
        "webview"
    } else if text.contains("crypto")
        || text.contains("cipher")
        || text.contains("ecb")
        || text.contains("static_iv")
        || text.contains("static-iv")
    {
        "crypto"
    } else if text.contains("secret") || text.contains("token") || text.contains("api_key") {
        "secrets"
    } else {
        "other"
    }
}

fn str_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::model::{UnifiedEvidence, UnifiedFinding, VerificationState};

    fn base_static_finding(
        id: &str,
        rule_id: &str,
        title: &str,
        cwe: &[&str],
        file: &str,
    ) -> UnifiedFinding {
        UnifiedFinding {
            id: id.to_string(),
            package_name: "com.example.app".to_string(),
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            severity: "high".to_string(),
            confidence: "medium".to_string(),
            verification: VerificationState::StaticOnly,
            category: "ipc".to_string(),
            origin: "first_party".to_string(),
            reachability: "unknown".to_string(),
            summary: format!("finding in {title}"),
            impact: String::new(),
            remediation: String::new(),
            masvs: Vec::new(),
            mastg: Vec::new(),
            cwe: cwe.iter().map(|s| s.to_string()).collect(),
            cvss_score: None,
            cves: Vec::new(),
            evidence: vec![UnifiedEvidence {
                tool: "starcy".to_string(),
                kind: "static".to_string(),
                split: None,
                file: file.to_string(),
                line: Some(10),
                snippet: String::new(),
                stack_frames: Vec::new(),
                timestamp: None,
            }],
        }
    }

    #[test]
    fn cor01_guarded_root_probe_keeps_provider_finding_active() {
        let st = ParsedStarcyReport {
            findings: vec![base_static_finding(
                "st-1",
                "android.exported.provider",
                "Exported provider com.example.app.MyProvider",
                &["CWE-926"],
                "AndroidManifest.xml",
            )],
            hints: AppDynamicHints::default(),
            coverage: CoverageSummaryView::default(),
            posture_score: None,
            posture_grade: String::new(),
            score_withheld: false,
            signer_sha256: None,
            signing_schemes: Vec::new(),
            sbom_components: Vec::new(),
        };
        let dy = ParsedDimicSession {
            findings: Vec::new(),
            ipc_probes: vec![IpcProbeRecord {
                component_kind: "provider".to_string(),
                target: "com.example.app.MyProvider".to_string(),
                status: "GUARDED_SECURITY_EXCEPTION".to_string(),
                detail: "denied".to_string(),
            }],
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let correlated = correlate_static_and_dynamic("com.example.app", Some(st), Some(dy));
        assert!(correlated.refuted_findings.is_empty());
        assert_eq!(correlated.findings.len(), 1);
        assert_eq!(
            correlated.findings[0].verification,
            VerificationState::GuardedOnProbedPath
        );
        assert_eq!(correlated.findings[0].severity, "high");
        assert!(correlated.findings[0]
            .evidence
            .iter()
            .any(|e| e.kind == "ipc_probe" && e.snippet.contains("uid=2000")));
    }

    #[test]
    fn det03_probe_apk_all_paths_denied_refutes_finding() {
        let st = ParsedStarcyReport {
            findings: vec![base_static_finding(
                "st-2",
                "android.exported.provider",
                "Exported provider com.example.app.LockedProvider",
                &["CWE-926"],
                "AndroidManifest.xml",
            )],
            hints: AppDynamicHints::default(),
            coverage: CoverageSummaryView::default(),
            posture_score: None,
            posture_grade: String::new(),
            score_withheld: false,
            signer_sha256: None,
            signing_schemes: Vec::new(),
            sbom_components: Vec::new(),
        };
        let dy = ParsedDimicSession {
            findings: Vec::new(),
            ipc_probes: vec![IpcProbeRecord {
                component_kind: "provider".to_string(),
                target: "com.example.app.LockedProvider".to_string(),
                status: "PROBE_APK_ALL_PATHS_DENIED".to_string(),
                detail: "all 6 operations denied on all declared paths".to_string(),
            }],
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let correlated = correlate_static_and_dynamic("com.example.app", Some(st), Some(dy));
        assert!(correlated.findings.is_empty());
        assert_eq!(correlated.refuted_findings.len(), 1);
        assert_eq!(
            correlated.refuted_findings[0].verification,
            VerificationState::RefutedAtRuntime
        );
    }

    #[test]
    fn cor01_exact_authority_match_does_not_match_prefix_substring() {
        let mk_static = || ParsedStarcyReport {
            findings: vec![base_static_finding(
                "st-auth",
                "android.exported.provider",
                "Exported provider 'com.app.auth'",
                &["CWE-926"],
                "content://com.app.auth/",
            )],
            hints: AppDynamicHints::default(),
            coverage: CoverageSummaryView::default(),
            posture_score: None,
            posture_grade: String::new(),
            score_withheld: false,
            signer_sha256: None,
            signing_schemes: Vec::new(),
            sbom_components: Vec::new(),
        };

        // Prefix substring `com.app.a` must NOT match `com.app.auth` (guarded or refuted).
        let dy_prefix_guarded = ParsedDimicSession {
            findings: Vec::new(),
            ipc_probes: vec![IpcProbeRecord {
                component_kind: "provider".to_string(),
                target: "com.app.a".to_string(),
                status: "GUARDED_SECURITY_EXCEPTION".to_string(),
                detail: "denied".to_string(),
            }],
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let c1 =
            correlate_static_and_dynamic("com.app", Some(mk_static()), Some(dy_prefix_guarded));
        assert_eq!(c1.findings.len(), 1);
        assert_eq!(c1.findings[0].verification, VerificationState::StaticOnly);

        let dy_prefix_refuted = ParsedDimicSession {
            findings: Vec::new(),
            ipc_probes: vec![IpcProbeRecord {
                component_kind: "provider".to_string(),
                target: "com.app.a".to_string(),
                status: "PROBE_APK_ALL_PATHS_DENIED".to_string(),
                detail: "denied".to_string(),
            }],
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let c2 =
            correlate_static_and_dynamic("com.app", Some(mk_static()), Some(dy_prefix_refuted));
        assert!(c2.refuted_findings.is_empty());
        assert_eq!(c2.findings.len(), 1);
        assert_eq!(c2.findings[0].verification, VerificationState::StaticOnly);

        // Exact authority `com.app.auth` MUST match.
        let dy_exact = ParsedDimicSession {
            findings: Vec::new(),
            ipc_probes: vec![IpcProbeRecord {
                component_kind: "provider".to_string(),
                target: "com.app.auth".to_string(),
                status: "GUARDED_SECURITY_EXCEPTION".to_string(),
                detail: "denied".to_string(),
            }],
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let c3 = correlate_static_and_dynamic("com.app", Some(mk_static()), Some(dy_exact));
        assert_eq!(c3.findings.len(), 1);
        assert_eq!(
            c3.findings[0].verification,
            VerificationState::GuardedOnProbedPath
        );
    }

    #[test]
    fn cor02_sdk_tls_event_does_not_confirm_app_trustmanager_finding() {
        let st = ParsedStarcyReport {
            findings: vec![base_static_finding(
                "st-tls",
                "android.tls.trustmanager",
                "Custom TrustManager in com.app.MyTrustManager",
                &["CWE-295"],
                "com/app/MyTrustManager.java",
            )],
            hints: AppDynamicHints::default(),
            coverage: CoverageSummaryView::default(),
            posture_score: None,
            posture_grade: String::new(),
            score_withheld: false,
            signer_sha256: None,
            signing_schemes: Vec::new(),
            sbom_components: Vec::new(),
        };
        let mut dyn_f = base_static_finding(
            "dy-tls",
            "DYN-TLS-TRUST",
            "Runtime TLS bypass in com.sdk.NetClient",
            &["CWE-295"],
            "runtime",
        );
        dyn_f.verification = VerificationState::RuntimeOnly;
        dyn_f.evidence[0].kind = "runtime".to_string();
        dyn_f.evidence[0].stack_frames =
            vec!["com.sdk.NetClient.verify(NetClient.java:42)".to_string()];

        let dy = ParsedDimicSession {
            findings: vec![dyn_f],
            ipc_probes: Vec::new(),
            runtime_dependencies: Vec::new(),
            hooks_attached: 1,
            duration_secs: 5,
            coverage_gaps: Vec::new(),
        };
        let correlated = correlate_static_and_dynamic("com.example.app", Some(st), Some(dy));
        assert_eq!(correlated.findings.len(), 2);
        let static_f = correlated
            .findings
            .iter()
            .find(|f| f.id == "st-tls")
            .unwrap();
        assert_eq!(static_f.verification, VerificationState::StaticOnly);
        let dyn_out = correlated
            .findings
            .iter()
            .find(|f| f.id == "dy-tls")
            .unwrap();
        assert_eq!(dyn_out.verification, VerificationState::RuntimeOnly);
    }
}
