use crate::security::{redact_secrets, validate_authority, CombinedError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppDynamicHints {
    pub package_name: String,
    pub total_static_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub cleartext_or_tls_hotspots: usize,
    pub webview_hotspots: usize,
    pub crypto_storage_hotspots: usize,
    pub secret_hotspots: usize,
    pub ipc_exported_hotspots: usize,
    pub native_or_resilience_hotspots: usize,
    pub focus_areas: Vec<String>,
    pub sample_highlights: Vec<String>,
    #[serde(default)]
    pub exported_providers: Vec<String>,
    #[serde(default)]
    pub exported_components: Vec<Value>,
    pub priority_score: u32,
}

impl AppDynamicHints {
    pub fn recommendation(&self) -> &'static str {
        if self.critical_count > 0 || self.priority_score >= 40 {
            "HIGH PRIORITY"
        } else if self.high_count > 0 || self.priority_score >= 15 {
            "RECOMMENDED"
        } else if self.total_static_findings > 0 {
            "OPTIONAL"
        } else {
            "LOW"
        }
    }
}

/// Extracts evidence-gated dynamic-analysis hints from a Starcy JSON report (`report.json`).
/// Degraded-tool errors, `CodeQuality` notes, and unreachable/low-confidence library items
/// are down-weighted so analysts focus on real, reachable first-party risk.
pub fn extract_hints_from_starcy_json(package_name: &str, json: &Value) -> AppDynamicHints {
    let mut hints = AppDynamicHints {
        package_name: package_name.to_string(),
        ..AppDynamicHints::default()
    };
    let mut focus = BTreeSet::new();
    let mut samples = Vec::new();
    let mut providers = BTreeSet::new();

    // Extract declared exported providers/components from metadata for dimic IPC probes.
    if let Some(comps) = json
        .get("metadata")
        .and_then(|m| m.get("components"))
        .and_then(Value::as_array)
    {
        for comp in comps {
            let exported = comp
                .get("exported")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !exported {
                continue;
            }
            let kind = comp
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let name = comp.get("name").and_then(Value::as_str).unwrap_or("");
            let mut auths_out = Vec::new();
            if kind.eq_ignore_ascii_case("provider") {
                if let Some(auths) = comp.get("authorities").and_then(Value::as_array) {
                    for a in auths {
                        if let Some(s) = a.as_str() {
                            if validate_authority(s).is_ok() {
                                providers.insert(s.to_string());
                                auths_out.push(s.to_string());
                            }
                        }
                    }
                }
            }
            hints.exported_components.push(serde_json::json!({
                "kind": kind,
                "name": name,
                "authorities": auths_out,
            }));
        }
    }

    let findings = json
        .get("findings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    for f in findings {
        let rule_id = f.get("rule_id").and_then(Value::as_str).unwrap_or("");
        let category = f.get("category").and_then(Value::as_str).unwrap_or("");
        // Never inflate dynamic hints with tool-degradation or code-quality info notes.
        if rule_id.starts_with("android.analysis.") || category.eq_ignore_ascii_case("code_quality")
        {
            continue;
        }
        hints.total_static_findings += 1;
        let sev = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("INFO")
            .to_ascii_uppercase();
        let reachability = f
            .get("reachability")
            .and_then(|r| r.get("level"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let origin_kind = f
            .get("origin")
            .and_then(|o| o.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();

        let base_weight: u32 = match sev.as_str() {
            "CRITICAL" => {
                hints.critical_count += 1;
                15
            }
            "HIGH" => {
                hints.high_count += 1;
                8
            }
            "MEDIUM" => {
                hints.medium_count += 1;
                3
            }
            "LOW" => {
                hints.low_count += 1;
                1
            }
            _ => {
                hints.info_count += 1;
                0
            }
        };
        let mult_num: u32 = if reachability == "unreachable" || origin_kind == "engine" {
            1
        } else if origin_kind == "library" {
            2
        } else if reachability == "reachable" {
            6
        } else {
            4
        };
        hints.priority_score = hints
            .priority_score
            .saturating_add((base_weight * mult_num) / 4);

        let title = f.get("title").and_then(Value::as_str).unwrap_or("");
        let combined = format!("{rule_id} {category} {title}").to_ascii_lowercase();

        if combined.contains("tls")
            || combined.contains("ssl")
            || combined.contains("cleartext")
            || combined.contains("trust")
            || combined.contains("hostname")
            || combined.contains("network")
            || combined.contains("nsc")
        {
            hints.cleartext_or_tls_hotspots += 1;
            focus.insert("TLS/Cleartext & Pinning".to_string());
        }
        if combined.contains("webview") || combined.contains("javascript") {
            hints.webview_hotspots += 1;
            focus.insert("WebView JS/Mixed-Content".to_string());
        }
        if combined.contains("crypto")
            || combined.contains("cipher")
            || combined.contains("static-iv")
            || combined.contains("hardcoded-key")
            || combined.contains("storage")
            || combined.contains("sharedpref")
            || combined.contains("sqlite")
        {
            hints.crypto_storage_hotspots += 1;
            focus.insert("Crypto & At-Rest Storage".to_string());
        }
        if combined.contains("secret") || combined.contains("token") || combined.contains("key") {
            hints.secret_hotspots += 1;
            focus.insert("Runtime Secret Exposure".to_string());
        }
        if combined.contains("exported")
            || combined.contains("intent")
            || combined.contains("deeplink")
            || combined.contains("applink")
            || combined.contains("strandhogg")
            || combined.contains("provider")
            || combined.contains("pending-intent")
            || combined.contains("ipc")
        {
            hints.ipc_exported_hotspots += 1;
            focus.insert("IPC / Exported Components".to_string());
        }
        if combined.contains("native")
            || combined.contains("jni")
            || combined.contains("root")
            || combined.contains("debug")
            || combined.contains("tapjacking")
            || combined.contains("integrity")
        {
            hints.native_or_resilience_hotspots += 1;
            focus.insert("Native / Resilience".to_string());
        }

        if (sev == "CRITICAL" || sev == "HIGH")
            && reachability != "unreachable"
            && samples.len() < 4
            && !title.is_empty()
        {
            samples.push(redact_secrets(&format!("[{sev}] {title}")));
        }
    }

    hints.exported_providers = providers.into_iter().collect();
    hints.focus_areas = focus.into_iter().collect();
    hints.sample_highlights = samples;
    hints
}

/// Strict parser for user multi-select tokens (`all`, `1-5, 8`). Rejects invalid tokens explicitly.
pub fn parse_selection_tokens(input: &str, max: usize) -> Result<Vec<usize>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok((0..max).collect());
    }
    let mut picked = Vec::new();
    for raw_tok in trimmed.split(',') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            return Err(CombinedError::Validation(
                "empty token in selection list".into(),
            ));
        }
        if let Some((a_str, b_str)) = tok.split_once('-') {
            let a: usize = a_str.trim().parse().map_err(|_| {
                CombinedError::Validation(format!("invalid range start '{a_str}' in '{tok}'"))
            })?;
            let b: usize = b_str.trim().parse().map_err(|_| {
                CombinedError::Validation(format!("invalid range end '{b_str}' in '{tok}'"))
            })?;
            if a < 1 || b > max || a > b {
                return Err(CombinedError::Validation(format!(
                    "range '{tok}' is out of bounds (expected 1-{max})"
                )));
            }
            for n in a..=b {
                let idx = n - 1;
                if !picked.contains(&idx) {
                    picked.push(idx);
                }
            }
        } else {
            let n: usize = tok.parse().map_err(|_| {
                CombinedError::Validation(format!(
                    "invalid selection token '{tok}' (expected number 1-{max}, range like 1-5, or 'all')"
                ))
            })?;
            if n < 1 || n > max {
                return Err(CombinedError::Validation(format!(
                    "selection {n} is out of bounds (expected 1-{max})"
                )));
            }
            let idx = n - 1;
            if !picked.contains(&idx) {
                picked.push(idx);
            }
        }
    }
    Ok(picked)
}

/// Prints an ASCII-safe CLI table of evidence-gated dynamic hints.
pub fn print_dynamic_hints_table(hints: &[AppDynamicHints]) {
    println!("\n=== Dynamic Analysis Hints (evidence-gated from Static Scan) ===");
    println!(
        "{:<4} {:<36} {:>4} {:>4} {:>4} {:<14} Focus Areas",
        "#", "Package", "CRIT", "HIGH", "MED", "Priority"
    );
    println!("{}", "-".repeat(108));
    for (idx, h) in hints.iter().enumerate() {
        let areas = if h.focus_areas.is_empty() {
            "General baseline hooks".to_string()
        } else {
            h.focus_areas.join(", ")
        };
        println!(
            "{:<4} {:<36} {:>4} {:>4} {:>4} {:<14} {}",
            idx + 1,
            truncate(&h.package_name, 36),
            h.critical_count,
            h.high_count,
            h.medium_count,
            h.recommendation(),
            areas
        );
        for s in &h.sample_highlights {
            println!("       -> {s}");
        }
    }
    println!();
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{head}...")
    }
}
