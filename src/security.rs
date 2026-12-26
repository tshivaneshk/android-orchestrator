use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// Maximum single APK pull size (512 MiB) to prevent disk exhaustion from hostile devices.
pub const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum total bundle size per application (1 GiB).
pub const MAX_BUNDLE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
pub enum CombinedError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Validation(String),
    Adb(String),
    Tool(String),
    Integrity(String),
}

impl fmt::Display for CombinedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Validation(m) => write!(f, "Validation error: {m}"),
            Self::Adb(m) => write!(f, "ADB error: {m}"),
            Self::Tool(m) => write!(f, "Tool execution error: {m}"),
            Self::Integrity(m) => write!(f, "Integrity error: {m}"),
        }
    }
}

impl std::error::Error for CombinedError {}

impl From<std::io::Error> for CombinedError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for CombinedError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

pub type Result<T> = std::result::Result<T, CombinedError>;

/// Strict Android package name validation (prevents command injection & path traversal).
pub fn validate_package_name(pkg: &str) -> Result<()> {
    static PKG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = PKG_RE
        .get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$").ok())
        .as_ref()
        .ok_or_else(|| CombinedError::Validation("package regex initialization failed".into()))?;
    if pkg.len() > 256 || !re.is_match(pkg) {
        return Err(CombinedError::Validation(format!(
            "invalid Android package name '{pkg}'"
        )));
    }
    Ok(())
}

/// Strict ContentProvider authority validation.
pub fn validate_authority(auth: &str) -> Result<()> {
    if auth.is_empty()
        || auth.len() > 128
        || !auth
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CombinedError::Validation(format!(
            "invalid ContentProvider authority '{auth}'"
        )));
    }
    Ok(())
}

/// Strict ADB serial validation (allows USB serials, emulator-5554, host:port, mDNS IDs).
pub fn validate_serial(serial: &str) -> Result<()> {
    if serial.is_empty()
        || serial.len() > 128
        || !serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(CombinedError::Validation(format!(
            "invalid ADB device serial '{serial}'"
        )));
    }
    Ok(())
}

/// Validates a relative filename/path segment against traversal (`..`, absolute paths, backslashes).
pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\\') || rel.starts_with('/') {
        return false;
    }
    let mut has_normal = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal
}

/// Converts a package name or session identifier into a safe single path segment.
pub fn sanitize_segment(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        return Err(CombinedError::Validation(format!(
            "unsafe filename segment '{raw}'"
        )));
    }
    Ok(cleaned)
}

/// Validates that a pulled APK filename is a safe `.apk` basename.
pub fn validate_apk_filename(name: &str) -> Result<()> {
    if !is_safe_rel_path(name) || name.contains('/') || !name.to_ascii_lowercase().ends_with(".apk")
    {
        return Err(CombinedError::Validation(format!(
            "unsafe APK filename '{name}'"
        )));
    }
    Ok(())
}

/// Writes UTF-8 text atomically via a temporary sibling file and rename.
pub fn atomic_write_str(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact")
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Computes SHA-256 hex digest for a file without loading it completely into RAM.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Pure-Rust base64 encoder for CSP `'sha256-...'` script hashes.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Returns a strict CSP `'sha256-...'` token for an inline `<script>` body (never `'unsafe-inline'`).
pub fn csp_script_hash(script_body: &str) -> String {
    format!(
        "'sha256-{}'",
        base64_encode(&Sha256::digest(script_body.as_bytes()))
    )
}

/// Escapes untrusted text for safe insertion into HTML element bodies and quoted attributes.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Masks common secrets and PII in combined reports and CLI hints.
pub fn redact_secrets(input: &str) -> String {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    let regexes = PATS.get_or_init(|| {
        let raw = [
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            r"\bAIza[0-9A-Za-z\-_]{35}\b",
            r"\b(?:ghp|gho|ghu)_[A-Za-z0-9]{20,}\b",
            r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b",
            r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}",
            r"(?i)\b(?:password|passwd|secret|token|api_key|apikey|otp|pin)\s*=\s*[^\s&,;]+",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ];
        raw.iter().filter_map(|p| Regex::new(p).ok()).collect()
    });
    let mut s = input.to_string();
    for re in regexes {
        s = re.replace_all(&s, "[REDACTED]").into_owned();
    }
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunManifest {
    pub schema_version: String,
    pub run_id: String,
    pub generated_at: String,
    pub algorithm: String,
    pub files: Vec<ManifestEntry>,
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let path = ent.path();
        let ft = ent.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| CombinedError::Integrity(format!("strip prefix failed: {e}")))?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if rel != "manifest.json" && !rel.ends_with(".tmp") {
                out.push(rel);
            }
        }
    }
    Ok(())
}

/// Generates `manifest.json` covering every artifact in `dir` (excluding symlinks and `.tmp`).
pub fn generate_manifest(dir: &Path, run_id: &str) -> Result<RunManifest> {
    let mut rels = Vec::new();
    collect_files(dir, dir, &mut rels)?;
    rels.sort();
    let mut files = Vec::with_capacity(rels.len());
    for rel in rels {
        let target = dir.join(&rel);
        let meta = fs::metadata(&target)?;
        files.push(ManifestEntry {
            relative_path: rel,
            size_bytes: meta.len(),
            sha256: sha256_file(&target)?,
        });
    }
    let manifest = RunManifest {
        schema_version: "1.0".to_string(),
        run_id: run_id.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        algorithm: "sha256".to_string(),
        files,
    };
    atomic_write_str(
        &dir.join("manifest.json"),
        &serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

/// Verifies every file listed in `manifest.json` for safe path, exact size, exact SHA-256, and no unlisted extras.
pub fn verify_manifest(dir: &Path) -> Result<(String, usize)> {
    let raw = fs::read_to_string(dir.join("manifest.json"))?;
    let manifest: RunManifest = serde_json::from_str(&raw)?;
    let mut expected = BTreeSet::new();
    for entry in &manifest.files {
        if !is_safe_rel_path(&entry.relative_path) {
            return Err(CombinedError::Integrity(format!(
                "unsafe path '{}' in manifest.json",
                entry.relative_path
            )));
        }
        expected.insert(entry.relative_path.clone());
        let target = dir.join(&entry.relative_path);
        if !target.is_file() {
            return Err(CombinedError::Integrity(format!(
                "missing artifact '{}'",
                entry.relative_path
            )));
        }
        let actual_size = fs::metadata(&target)?.len();
        if actual_size != entry.size_bytes {
            return Err(CombinedError::Integrity(format!(
                "size mismatch for '{}': expected {}, got {}",
                entry.relative_path, entry.size_bytes, actual_size
            )));
        }
        let actual_hash = sha256_file(&target)?;
        if actual_hash != entry.sha256 {
            return Err(CombinedError::Integrity(format!(
                "SHA-256 mismatch for '{}': expected {}, got {}",
                entry.relative_path, entry.sha256, actual_hash
            )));
        }
    }
    let mut disk = Vec::new();
    collect_files(dir, dir, &mut disk)?;
    for rel in disk {
        if !expected.contains(&rel) {
            return Err(CombinedError::Integrity(format!(
                "unlisted extra artifact '{rel}' found in output directory"
            )));
        }
    }
    Ok((manifest.run_id, manifest.files.len()))
}

/// Resolves an executable path safely from an explicit override or sibling/workspace candidates.
pub fn resolve_binary(explicit: Option<&Path>, candidates: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
        return None;
    }
    for c in candidates {
        if c.is_file() {
            return Some(c.clone());
        }
    }
    None
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn discover_tool_binary(
    explicit: Option<&Path>,
    env_var: &str,
    exe_names: &[&str],
    sibling_workspace: &str,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    if let Some(val) = std::env::var_os(env_var) {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut seeds = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in exe_names {
                let sibling = dir.join(name);
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
            seeds.push(dir.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        seeds.push(cwd);
    }
    for seed in seeds {
        let mut cursor = Some(seed.as_path());
        for _ in 0..5 {
            let Some(dir) = cursor else {
                break;
            };
            for name in exe_names {
                let rel_release = dir
                    .join(sibling_workspace)
                    .join("target")
                    .join("release")
                    .join(name);
                if rel_release.is_file() {
                    return Some(rel_release);
                }
                let direct = dir.join(sibling_workspace).join(name);
                if direct.is_file() {
                    return Some(direct);
                }
            }
            cursor = dir.parent();
        }
    }
    find_in_path(exe_names)
}

/// Discovers a sibling Rust workspace directory (e.g. `starcy` or `dimic`) path-independently.
pub fn discover_sibling_workspace(sibling_workspace: &str) -> Option<PathBuf> {
    let mut seeds = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            seeds.push(dir.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        seeds.push(cwd);
    }
    for seed in seeds {
        let mut cursor = Some(seed.as_path());
        for _ in 0..6 {
            let Some(dir) = cursor else {
                break;
            };
            let cand = dir.join(sibling_workspace);
            if cand.join("Cargo.toml").is_file() {
                return Some(cand);
            }
            cursor = dir.parent();
        }
    }
    None
}

/// Discovers `starcy` without hardcoded machine-specific paths.
pub fn discover_starcy_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["starcy.exe", "starcy"]
    } else {
        &["starcy"]
    };
    discover_tool_binary(explicit, "COMBINED_STARCY", names, "starcy")
}

/// Discovers `android-dynamic-analyzer` (dimic) without hardcoded machine-specific paths.
pub fn discover_dimic_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["android-dynamic-analyzer.exe", "android-dynamic-analyzer"]
    } else {
        &["android-dynamic-analyzer"]
    };
    discover_tool_binary(explicit, "COMBINED_DIMIC", names, "dimic")
}

/// Discovers Android SDK root from env vars or standard OS install locations.
pub fn discover_android_home() -> Option<PathBuf> {
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local_app).join("Android").join("Sdk");
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let base = PathBuf::from(home);
        for rel in ["Android/Sdk", "Library/Android/sdk"] {
            let p = base.join(rel);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}
