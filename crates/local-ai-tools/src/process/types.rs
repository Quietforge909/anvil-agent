use local_ai_core::Sha256Digest;
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;

pub use crate::process::PinnedExecutable;

pub use crate::process::PinnedRuntimeTree;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessSandboxProfile {
    pub version: u32,
    pub bubblewrap: PinnedExecutable,
    pub sandbox_helper: PinnedExecutable,
    pub programs: BTreeMap<String, PinnedExecutable>,
    pub pinned_runtime_trees: Vec<PinnedRuntimeTree>,
    pub workspace_root: PathBuf,
    pub read_only_roots: Vec<PathBuf>,
    pub additional_writable_roots: Vec<PathBuf>,
    pub root_symlinks: BTreeMap<PathBuf, PathBuf>,
    pub fixed_environment: BTreeMap<String, String>,
    pub landlock_abi: LandlockAbi,
    pub seccomp_profile: SeccompProfile,
    pub maximum_timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_stdout_bytes: usize,
    pub maximum_stderr_bytes: usize,
}

pub use crate::process::ProcessRunRequest;

pub use crate::process::ProcessStreamOutput;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRunOutput {
    pub program: String,
    pub program_path: PathBuf,
    pub program_sha256: Sha256Digest,
    pub bubblewrap_sha256: Sha256Digest,
    pub sandbox_helper_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    /// Present when the controller ran this command against a materialized
    /// open-draft workspace instead of the unchanged candidate root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_overlay_sha256: Option<Sha256Digest>,
    pub working_directory: PathBuf,
    pub elapsed_ms: u64,
    pub termination: String,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub process_group_kill_delivered: bool,
    pub process_group_kill_error: Option<String>,
    pub stdout: ProcessStreamOutput,
    pub stderr: ProcessStreamOutput,
}

#[derive(Debug, Error)]
pub enum ProcessRunnerError {
    #[error("invalid process profile: {0}")]
    InvalidProfile(&'static str),
    #[error("unknown or unavailable pinned program: {0}")]
    UnknownProgram(String),
    #[error("pinned executable identity changed: {0}")]
    ExecutableIdentityChanged(String),
    #[error("pinned runtime tree failed verification: {0}")]
    RuntimeTree(#[from] super::RuntimeTreeError),
    #[error("working directory is invalid or escaped the candidate workspace")]
    InvalidWorkingDirectory,
    #[error("process environment is invalid or exceeds its bound")]
    InvalidEnvironment,
    #[error("process request exceeds the admitted profile limits")]
    LimitExceeded,
    #[error("process isolation or execution failed: {0}")]
    Isolation(#[from] local_ai_isolation::BoundedCommandError),
    #[error("interactive terminal isolation or execution failed: {0}")]
    TerminalIsolation(#[from] local_ai_isolation::BoundedPtyError),
    #[error("process evidence retention failed: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error("process policy JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("process runner I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
