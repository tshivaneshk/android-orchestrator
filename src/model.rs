use crate::hints::AppDynamicHints;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfileChoice {
    #[default]
    Fast,
    Quick,
    Standard,
    Deep,
}

impl ScanProfileChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    CompletePhone,
    SelectedApp,
    LocalArtifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationState {
    RuntimeConfirmed,
    StaticOnly,
    GuardedOnProbedPath,
    RuntimeOnly,
    RefutedAtRuntime,
}

impl VerificationState {
    pub fn label(self) -> &'static str {
        match self {
            Self::RuntimeConfirmed => "CONFIRMED",
            Self::StaticOnly => "STATIC",
            Self::GuardedOnProbedPath => "GUARDED_ON_PROBED_PATH",
            Self::RuntimeOnly => "RUNTIME",
            Self::RefutedAtRuntime => "REFUTED",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnifiedCve {
    pub id: String,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub epss: Option<f32>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub fixed_in: Option<String>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnifiedEvidence {
    pub tool: String,
    /// `"static"` | `"runtime"` | `"ipc_probe"`
    pub kind: String,
    #[serde(default)]
    pub split: Option<String>,
    pub file: String,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub stack_frames: Vec<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedFinding {
    pub id: String,
    pub package_name: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub verification: VerificationState,
    pub category: String,
    /// `"first_party"` | `"library"` | `"engine"` | `"unknown"`
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub reachability: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub masvs: Vec<String>,
    #[serde(default)]
    pub mastg: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub cves: Vec<UnifiedCve>,
    #[serde(default)]
    pub evidence: Vec<UnifiedEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitDigest {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcquisitionMetadata {
    pub package_name: String,
    #[serde(default)]
    pub version_name: Option<String>,
    #[serde(default)]
    pub version_code: Option<u64>,
    #[serde(default)]
    pub installer: Option<String>,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub first_install_time: Option<String>,
    #[serde(default)]
    pub last_update_time: Option<String>,
    #[serde(default)]
    pub source_serial: String,
    #[serde(default)]
    pub pulled_at: String,
    #[serde(default)]
    pub splits: Vec<SplitDigest>,
    #[serde(default)]
    pub signer_sha256: Option<String>,
    #[serde(default)]
    pub signing_schemes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageSummaryView {
    pub stages_ok: usize,
    pub stages_degraded: usize,
    pub stages_skipped: usize,
    pub stages_failed: usize,
    pub stage_coverage_pct: f32,
    pub low_confidence: bool,
    #[serde(default)]
    pub low_confidence_reason: Option<String>,
    pub splits_scanned: usize,
    pub classes_analyzed: usize,
    pub dynamic_hooks_attached: usize,
    pub ipc_probes_executed: usize,
    pub dynamic_duration_secs: u64,
    #[serde(default)]
    pub coverage_gaps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAssessmentResult {
    pub package_name: String,
    pub static_performed: bool,
    pub dynamic_performed: bool,
    pub static_report_path: Option<String>,
    pub dynamic_session_dir: Option<String>,
    #[serde(default)]
    pub acquisition: Option<AcquisitionMetadata>,
    #[serde(default)]
    pub coverage: CoverageSummaryView,
    #[serde(default)]
    pub posture_score: Option<f32>,
    #[serde(default)]
    pub posture_grade: String,
    #[serde(default)]
    pub score_withheld: bool,
    pub hints: AppDynamicHints,
    #[serde(default)]
    pub findings: Vec<UnifiedFinding>,
    #[serde(default)]
    pub refuted_findings: Vec<UnifiedFinding>,
    #[serde(default)]
    pub sbom_components: Vec<Value>,
    #[serde(default)]
    pub runtime_dependencies: Vec<Value>,
    #[serde(default)]
    pub errors: Vec<String>,
}

pub fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}
