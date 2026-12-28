use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

pub const CONFIG_FORMAT_VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    pub format_version: u16,
    pub operation: OperationConfig,
    pub state: StateConfig,
    pub controller: ControllerConfig,
}

impl PlatformConfig {
    /// Parse and semantically validate platform TOML.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the TOML is malformed or any required
    /// platform invariant is violated.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Validate platform configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the format, offline policy, state path, or
    /// controller limits are invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.format_version != CONFIG_FORMAT_VERSION {
            return Err(ConfigError::UnsupportedFormat {
                actual: self.format_version,
            });
        }
        if !self.operation.offline_by_default {
            return Err(ConfigError::OfflineDefaultRequired);
        }
        if self.operation.automatic_cloud_fallback {
            return Err(ConfigError::CloudFallbackForbidden);
        }
        if self.state.directory.as_os_str().is_empty() {
            return Err(ConfigError::EmptyStateDirectory);
        }
        if !self.state.directory.is_absolute() || self.state.directory.parent().is_none() {
            return Err(ConfigError::InvalidStateDirectory);
        }
        if !(1..=60_000).contains(&self.controller.sqlite_busy_timeout_ms) {
            return Err(ConfigError::InvalidBusyTimeout);
        }
        if !(1_024..=16 * 1024 * 1024).contains(&self.controller.max_event_json_bytes) {
            return Err(ConfigError::InvalidEventLimit);
        }
        if self.controller.max_evidence_bytes < self.controller.max_event_json_bytes as u64 {
            return Err(ConfigError::InvalidEvidenceLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationConfig {
    pub offline_by_default: bool,
    pub automatic_cloud_fallback: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    pub directory: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub sqlite_busy_timeout_ms: u64,
    pub max_event_json_bytes: usize,
    pub max_evidence_bytes: u64,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("TOML configuration is invalid: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("configuration format {actual} is unsupported")]
    UnsupportedFormat { actual: u16 },
    #[error("normal operation must be offline by default")]
    OfflineDefaultRequired,
    #[error("automatic cloud-model fallback is forbidden")]
    CloudFallbackForbidden,
    #[error("state directory cannot be empty")]
    EmptyStateDirectory,
    #[error("state directory must be an absolute, non-root path")]
    InvalidStateDirectory,
    #[error("SQLite busy timeout must be between 1 and 60000 milliseconds")]
    InvalidBusyTimeout,
    #[error("event JSON limit must be between 1 KiB and 16 MiB")]
    InvalidEventLimit,
    #[error("evidence limit must not be smaller than the event JSON limit")]
    InvalidEvidenceLimit,
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, PlatformConfig};

    #[cfg(windows)]
    const STATE_DIRECTORY: &str = "C:/Users/local-ai/AppData/Local/LocalAI";
    #[cfg(not(windows))]
    const STATE_DIRECTORY: &str = "/home/local-ai/.local/state/local-ai";

    const VALID: &str = r#"
format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = "STATE_DIRECTORY"

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1099511627776
"#;

    fn valid() -> String {
        VALID.replace("STATE_DIRECTORY", STATE_DIRECTORY)
    }

    #[test]
    fn valid_configuration_parses() {
        let config = PlatformConfig::from_toml(&valid()).expect("parse valid configuration");
        assert_eq!(config.format_version, 1);
        assert!(config.operation.offline_by_default);
    }

    #[test]
    fn unknown_fields_and_cloud_fallback_are_rejected() {
        let unknown = valid().replace("format_version = 1", "format_version = 1\nmagic = true");
        assert!(matches!(
            PlatformConfig::from_toml(&unknown),
            Err(ConfigError::Toml(_))
        ));
        let cloud = valid().replace(
            "automatic_cloud_fallback = false",
            "automatic_cloud_fallback = true",
        );
        assert!(matches!(
            PlatformConfig::from_toml(&cloud),
            Err(ConfigError::CloudFallbackForbidden)
        ));
    }

    #[test]
    fn limits_are_semantically_checked() {
        let tiny_event =
            valid().replace("max_event_json_bytes = 1048576", "max_event_json_bytes = 1");
        assert!(matches!(
            PlatformConfig::from_toml(&tiny_event),
            Err(ConfigError::InvalidEventLimit)
        ));
    }

    #[test]
    fn state_directory_must_be_absolute_and_cannot_be_root() {
        let relative = valid().replace(STATE_DIRECTORY, "var/local-ai");
        assert!(matches!(
            PlatformConfig::from_toml(&relative),
            Err(ConfigError::InvalidStateDirectory)
        ));
        let root = valid().replace(STATE_DIRECTORY, "/");
        assert!(matches!(
            PlatformConfig::from_toml(&root),
            Err(ConfigError::InvalidStateDirectory)
        ));
        #[cfg(windows)]
        for path in ["C:/", "C:", "//server/share/"] {
            let root = valid().replace(STATE_DIRECTORY, path);
            assert!(
                matches!(
                    PlatformConfig::from_toml(&root),
                    Err(ConfigError::InvalidStateDirectory)
                ),
                "accepted root or drive-relative path {path}"
            );
        }
    }
}
