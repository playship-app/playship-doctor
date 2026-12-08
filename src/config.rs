use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::inspect::ArtifactInspection;
use crate::rules::flag_sensitive_permissions;

pub const DEFAULT_CONFIG_FILENAME: &str = ".playship-doctor.toml";
pub const DEFAULT_MIN_TARGET_SDK: u32 = 35;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizeConfig {
    #[serde(default = "default_max_delta_percent")]
    pub max_delta_percent: f64,
    #[serde(default = "default_max_delta_mb")]
    pub max_delta_mb: f64,
    #[serde(default = "default_min_delta_mb_for_percent")]
    pub min_delta_mb_for_percent: f64,
}

fn default_max_delta_percent() -> f64 {
    15.0
}

fn default_max_delta_mb() -> f64 {
    10.0
}

fn default_min_delta_mb_for_percent() -> f64 {
    2.0
}

impl Default for SizeConfig {
    fn default() -> Self {
        Self {
            max_delta_percent: default_max_delta_percent(),
            max_delta_mb: default_max_delta_mb(),
            min_delta_mb_for_percent: default_min_delta_mb_for_percent(),
        }
    }
}

fn default_min_target_sdk() -> u32 {
    DEFAULT_MIN_TARGET_SDK
}

/// Configuration loaded from `.playship-doctor.toml`.
/// Field names intentionally mirror PlayShip Desktop's `ProjectProfile` schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorConfig {
    #[serde(default)]
    pub expected_package_name: Option<String>,
    #[serde(default)]
    pub expected_upload_key_sha256: Option<String>,
    #[serde(default = "default_min_target_sdk")]
    pub min_target_sdk: u32,
    #[serde(default)]
    pub acknowledged_permissions: Vec<String>,
    #[serde(default)]
    pub size: SizeConfig,
    #[serde(default)]
    pub privacy_policy_url: Option<String>,
}

impl Default for DoctorConfig {
    fn default() -> Self {
        Self {
            expected_package_name: None,
            expected_upload_key_sha256: None,
            min_target_sdk: DEFAULT_MIN_TARGET_SDK,
            acknowledged_permissions: Vec::new(),
            size: SizeConfig::default(),
            privacy_policy_url: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    NotFound(String),
    IoError { path: String, detail: String },
    ParseError { path: String, detail: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::NotFound(p) => write!(f, "Config file not found: {p}"),
            ConfigError::IoError { path, detail } => {
                write!(f, "Failed to read config '{path}': {detail}")
            }
            ConfigError::ParseError { path, detail } => {
                write!(f, "Invalid TOML in config '{path}': {detail}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Loads `.playship-doctor.toml` from `explicit_path` (if provided) or auto-discovers
/// `./.playship-doctor.toml` in the current directory.
pub fn load_config(
    explicit_path: Option<&Path>,
) -> Result<(DoctorConfig, Option<PathBuf>), ConfigError> {
    let target = match explicit_path {
        Some(p) => {
            if !p.exists() {
                return Err(ConfigError::NotFound(p.display().to_string()));
            }
            p.to_path_buf()
        }
        None => {
            let default_path = PathBuf::from(DEFAULT_CONFIG_FILENAME);
            if !default_path.exists() {
                return Ok((DoctorConfig::default(), None));
            }
            default_path
        }
    };

    let raw = fs::read_to_string(&target).map_err(|err| ConfigError::IoError {
        path: target.display().to_string(),
        detail: err.to_string(),
    })?;

    let config: DoctorConfig = toml::from_str(&raw).map_err(|err| ConfigError::ParseError {
        path: target.display().to_string(),
        detail: err.to_string(),
    })?;

    Ok((config, Some(target)))
}

/// Renders a `.playship-doctor.toml` template, optionally pre-populated from an inspected artifact.
pub fn render_init_template(inspection: Option<&ArtifactInspection>) -> String {
    let pkg = inspection
        .and_then(|i| i.manifest.as_ref())
        .and_then(|m| m.package_name.as_deref());
    let sha256 = inspection.and_then(|i| i.upload_key_sha256.as_deref());
    let sensitive = inspection
        .and_then(|i| i.manifest.as_ref())
        .map(|m| flag_sensitive_permissions(&m.permissions))
        .unwrap_or_default();

    let mut out = String::new();
    out.push_str("# playship-doctor configuration\n\n");

    if let Some(p) = pkg {
        out.push_str("# Guard against uploading the wrong flavor / applicationId\n");
        out.push_str(&format!("expected_package_name = \"{p}\"\n\n"));
    } else {
        out.push_str("# Optional: guard against uploading the wrong flavor / applicationId\n");
        out.push_str("# expected_package_name = \"com.example.app\"\n\n");
    }

    if let Some(fp) = sha256 {
        out.push_str("# Pin your Google Play Upload Key certificate SHA-256\n");
        out.push_str(&format!("expected_upload_key_sha256 = \"{fp}\"\n\n"));
    } else {
        out.push_str("# Optional: pin your Google Play Upload Key certificate SHA-256\n");
        out.push_str("# expected_upload_key_sha256 = \"AA:BB:CC:...\"\n\n");
    }

    out.push_str("# Minimum required targetSdkVersion (Google Play default: 35)\n");
    out.push_str(&format!("min_target_sdk = {DEFAULT_MIN_TARGET_SDK}\n\n"));

    out.push_str("# Restricted permissions already declared in Google Play Console\n");
    if sensitive.is_empty() {
        out.push_str("acknowledged_permissions = [\n");
        out.push_str("  # \"android.permission.SCHEDULE_EXACT_ALARM\",\n");
        out.push_str("]\n\n");
    } else {
        out.push_str("# Detected restricted permissions in your artifact — uncomment only those already declared in Play Console:\n");
        out.push_str("acknowledged_permissions = [\n");
        for perm in &sensitive {
            out.push_str(&format!("  # \"{perm}\",\n"));
        }
        out.push_str("]\n\n");
    }

    out.push_str(
        "# Optional: offline HTTPS & public-host validation for your privacy policy URL\n",
    );
    out.push_str("# privacy_policy_url = \"https://example.com/privacy\"\n\n");

    out.push_str("# Bundle bloat warning thresholds for `playship-doctor diff`\n");
    out.push_str("[size]\n");
    out.push_str("max_delta_percent = 15.0\n");
    out.push_str("max_delta_mb = 10.0\n");

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_toml_with_defaults() {
        let cfg: DoctorConfig = toml::from_str(
            r#"
            expected_package_name = "com.example.demo"
            acknowledged_permissions = ["android.permission.CAMERA"]
            "#,
        )
        .expect("valid toml");

        assert_eq!(
            cfg.expected_package_name.as_deref(),
            Some("com.example.demo")
        );
        assert_eq!(cfg.min_target_sdk, 35);
        assert_eq!(cfg.size.max_delta_percent, 15.0);
        assert_eq!(cfg.size.max_delta_mb, 10.0);
    }
}
