use crate::model::{ScanMode, ScanProfileChoice, SplitDigest};
use crate::security::{atomic_write_str, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppJobPhase {
    Pending,
    Pulling,
    Pulled,
    StaticRunning,
    StaticCompleted,
    StaticFailed,
    DynamicRunning,
    DynamicCompleted,
    DynamicFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppJobRecord {
    pub package_name: String,
    pub phase: AppJobPhase,
    pub apk_dir: PathBuf,
    pub static_dir: PathBuf,
    #[serde(default)]
    pub dynamic_session_dir: Option<PathBuf>,
    #[serde(default)]
    pub splits: Vec<SplitDigest>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunState {
    pub schema_version: String,
    pub run_id: String,
    pub mode: ScanMode,
    pub profile: ScanProfileChoice,
    #[serde(default)]
    pub source_serial: Option<String>,
    #[serde(default)]
    pub dynamic_target_serial: Option<String>,
    pub started_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub interrupted: bool,
    pub apps: Vec<AppJobRecord>,
}

impl RunState {
    pub fn new(
        run_id: String,
        mode: ScanMode,
        profile: ScanProfileChoice,
        source_serial: Option<String>,
        dynamic_target_serial: Option<String>,
        apps: Vec<AppJobRecord>,
    ) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            schema_version: "2.0".to_string(),
            run_id,
            mode,
            profile,
            source_serial,
            dynamic_target_serial,
            started_at: now.clone(),
            updated_at: now,
            interrupted: false,
            apps,
        }
    }

    pub fn save_atomic(&mut self, run_dir: &Path) -> Result<()> {
        self.updated_at = Utc::now().to_rfc3339();
        let json = serde_json::to_string_pretty(self)?;
        atomic_write_str(&run_dir.join("state.json"), &json)
    }

    pub fn load(run_dir: &Path) -> Result<Self> {
        let raw = fs::read_to_string(run_dir.join("state.json"))?;
        let state: Self = serde_json::from_str(&raw)?;
        Ok(state)
    }

    pub fn update_phase(
        &mut self,
        package: &str,
        phase: AppJobPhase,
        error: Option<String>,
        duration_ms: Option<u64>,
    ) {
        if let Some(app) = self.apps.iter_mut().find(|a| a.package_name == package) {
            app.phase = phase;
            if let Some(err) = error {
                app.error = Some(err);
            }
            if let Some(ms) = duration_ms {
                app.duration_ms = ms;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn updates_phase_and_persists_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "combined-state-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let app = AppJobRecord {
            package_name: "com.example.app".to_string(),
            phase: AppJobPhase::Pending,
            apk_dir: dir.join("apks"),
            static_dir: dir.join("static"),
            dynamic_session_dir: None,
            splits: Vec::new(),
            duration_ms: 0,
            error: None,
        };
        let mut st = RunState::new(
            "run-1".to_string(),
            ScanMode::SelectedApp,
            ScanProfileChoice::Standard,
            None,
            None,
            vec![app],
        );
        st.update_phase(
            "com.example.app",
            AppJobPhase::StaticCompleted,
            None,
            Some(1234),
        );
        st.save_atomic(&dir).unwrap();
        let loaded = RunState::load(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(loaded.apps.len(), 1);
        assert_eq!(loaded.apps[0].phase, AppJobPhase::StaticCompleted);
        assert_eq!(loaded.apps[0].duration_ms, 1234);
    }
}
