//! Retained identities/streams and native Windows request shape.
use crate::{QualificationState, ToolHealth, ToolVersion};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedExecutable {
    pub name: String,
    pub path: PathBuf,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedRuntimeTree {
    pub root: PathBuf,
    pub sha256: Sha256Digest,
    pub file_count: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub total_file_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessStreamOutput {
    pub head_text: String,
    pub tail_text: String,
    pub total_bytes: u64,
    pub retained_bytes: u64,
    pub truncated: bool,
    pub retained_sha256: Sha256Digest,
    pub retained_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAccessMode {
    Limited,
    Full,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsShell {
    Powershell,
    Cmd,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsProcessRequest {
    pub shell: WindowsShell,
    pub command: String,
    #[serde(default = "default_working_directory")]
    pub working_directory: String,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

fn default_timeout() -> u64 {
    local_ai_core::process_timeout::DEFAULT_PROCESS_TIMEOUT_MS
}

fn default_working_directory() -> String { ".".into() }

pub(crate) fn valid_project_working_directory(value: &str) -> bool {
    value == "." || (!value.is_empty() && value.len() <= 4096
        && !value.starts_with(['/', '\\']) && !value.contains([':', '\0'])
        && value.split(['/', '\\']).all(|segment| !segment.is_empty() && !matches!(segment, "." | "..")))
}

impl WindowsProcessRequest {
    pub fn validate(&self, maximum_timeout_ms: u64) -> Result<(), String> {
        if self.command.is_empty()
            || self.command.contains('\0')
            || self.command.encode_utf16().count() > 1_048_576
            || !valid_project_working_directory(&self.working_directory)
            || self.timeout_ms == 0
            || self.timeout_ms > maximum_timeout_ms
            || maximum_timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
        {
            return Err("Use shell=powershell or cmd, command without NUL, an optional project-relative working_directory (default .), and a positive timeout within the selected profile. Omit timeout_ms for 60000. Absolute paths and traversal are not working-directory selectors; commands retain normal host permissions.".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn native_windows_request_defaults_and_rejections_do_not_depend_on_inference_os() {
        let good =
            json!({"shell":"powershell","command":"Write-Output hi","working_directory":"."});
        let request: WindowsProcessRequest = serde_json::from_value(good.clone()).unwrap();
        assert_eq!(request.timeout_ms, 60_000);
        request.validate(60_000).unwrap();
        for (key, value) in [
            ("shell", json!("bash")),
            ("timeout_ms", json!("13")),
            ("timeout_ms", serde_json::Value::Null),
            ("program", json!("powershell")),
            ("host", json!("wsl")),
            ("mode", json!("full")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(serde_json::from_value::<WindowsProcessRequest>(bad).is_err());
        }
        for (key, value) in [
            ("command", json!("")),
            ("command", json!("bad\0text")),
            ("timeout_ms", json!(0)),
            ("working_directory", json!("..")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(
                serde_json::from_value::<WindowsProcessRequest>(bad)
                    .unwrap()
                    .validate(60_000)
                    .is_err()
            );
        }
    }

    #[test]
    fn project_subdirectory_is_supported_without_traversal_or_drive_paths() {
        for directory in [".", "Assets/Audio", r"Assets\Audio", "résumé/subdir"] {
            assert!(valid_project_working_directory(directory), "{directory}");
        }
        for directory in ["", "..", "a/../b", r"a\..\b", "C:/outside", "C:relative", "/outside", r"\outside", r"\\server\share", "a//b"] {
            assert!(!valid_project_working_directory(directory), "{directory}");
        }
        let request: WindowsProcessRequest = serde_json::from_value(json!({"shell":"cmd","command":"echo ok"})).unwrap();
        assert_eq!(request.working_directory, ".");
        request.validate(60000).unwrap();
    }
}
