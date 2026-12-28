#[cfg(windows)]
use super::git_windows::WindowsGitProcessOutput as GitProcessOutput;
use crate::PinnedExecutable;
#[cfg(target_os = "linux")]
use crate::ProcessRunOutput as GitProcessOutput;
use local_ai_core::{ActionId, Sha256Digest};
#[cfg(target_os = "linux")]
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(windows, derive(Deserialize))]
#[serde(deny_unknown_fields)]
pub struct GitWorkspaceProfile {
    pub version: u32,
    pub git: PinnedExecutable,
    pub git_version: String,
    #[cfg(windows)]
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub runtime_tree: Option<crate::process::PinnedRuntimeTree>,
    #[cfg(windows)]
    pub mode: crate::process::WindowsAccessMode,
    #[cfg(target_os = "linux")]
    pub bubblewrap: PinnedExecutable,
    #[cfg(target_os = "linux")]
    pub sandbox_helper: PinnedExecutable,
    pub repository_root: PathBuf,
    pub candidates_root: PathBuf,
    #[cfg(target_os = "linux")]
    pub runtime_read_only_roots: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    pub root_symlinks: BTreeMap<PathBuf, PathBuf>,
    pub fixed_environment: BTreeMap<String, String>,
    #[cfg(target_os = "linux")]
    pub landlock_abi: LandlockAbi,
    #[cfg(target_os = "linux")]
    pub seccomp_profile: SeccompProfile,
    pub setup_timeout_ms: u64,
    pub materialization_timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_output_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCommandReceipt {
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_execution_evidence_sha256: Option<Sha256Digest>,
    pub arguments: Vec<String>,
    pub elapsed_ms: u64,
    pub exit_code: i32,
    pub stdout_bytes: u64,
    pub stdout_sha256: Sha256Digest,
    pub stdout_evidence_sha256: Sha256Digest,
    pub stderr_bytes: u64,
    pub stderr_sha256: Sha256Digest,
    pub stderr_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCandidateReceipt {
    pub version: u32,
    pub candidate_id: ActionId,
    pub requested_revision: String,
    pub base_commit: String,
    pub base_tree: String,
    pub repository_root: PathBuf,
    pub git_common_directory: PathBuf,
    pub candidate_path: PathBuf,
    pub git_admin_path: PathBuf,
    pub git_sha256: Sha256Digest,
    pub git_version: String,
    pub workspace_profile_sha256: Sha256Digest,
    pub materialization_isolation_sha256: Sha256Digest,
    pub resolved_at_ms: i64,
    pub commit_resolution: GitCommandReceipt,
    pub tree_resolution: GitCommandReceipt,
    pub worktree_add: GitCommandReceipt,
    pub materialization: GitProcessOutput,
    pub clean_status: GitProcessOutput,
}

/// Controller-issued proof that a previously created candidate is still the
/// same locked detached worktree and can be used as an execution root.
///
/// The creation receipt records materialization. This receipt is deliberately
/// separate: it re-resolves live Git/worktree identity immediately before a
/// runtime is rebound to the candidate, so a retained path alone is never
/// treated as execution authority.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCandidateExecutionReceipt {
    pub version: u32,
    pub candidate_id: ActionId,
    pub base_commit: String,
    pub base_tree: String,
    pub repository_root: PathBuf,
    pub git_common_directory: PathBuf,
    pub candidate_path: PathBuf,
    pub git_admin_path: PathBuf,
    pub git_sha256: Sha256Digest,
    pub git_version: String,
    pub workspace_profile_sha256: Sha256Digest,
    pub materialization_isolation_sha256: Sha256Digest,
    pub creation_receipt_sha256: Sha256Digest,
    pub head_commit_evidence_sha256: Sha256Digest,
    pub head_tree_evidence_sha256: Sha256Digest,
    pub worktree_list_evidence_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCandidateSealReceipt {
    pub version: u32,
    pub candidate_id: ActionId,
    pub base_commit: String,
    pub base_tree: String,
    pub candidate_tree: String,
    pub candidate_commit: String,
    pub candidate_path: PathBuf,
    pub git_admin_path: PathBuf,
    pub private_object_directory: PathBuf,
    pub git_sha256: Sha256Digest,
    pub git_version: String,
    pub workspace_profile_sha256: Sha256Digest,
    pub snapshot_isolation_sha256: Sha256Digest,
    pub sealed_at_ms: i64,
    pub index_update: GitProcessOutput,
    pub tree_write: GitProcessOutput,
    pub commit_write: GitProcessOutput,
    pub working_tree_check: GitProcessOutput,
    pub untracked_check: GitProcessOutput,
    pub binary_diff: GitProcessOutput,
    pub binary_diff_bytes: u64,
    pub binary_diff_sha256: Sha256Digest,
    pub binary_diff_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCandidateAttestationReceipt {
    pub version: u32,
    pub candidate_id: ActionId,
    pub base_commit: String,
    pub base_tree: String,
    pub candidate_tree: String,
    pub candidate_commit: String,
    pub candidate_path: PathBuf,
    pub git_admin_path: PathBuf,
    pub private_object_directory: PathBuf,
    pub git_sha256: Sha256Digest,
    pub git_version: String,
    pub workspace_profile_sha256: Sha256Digest,
    pub attestation_isolation_sha256: Sha256Digest,
    pub attested_at_ms: i64,
    pub head_commit_resolution: GitProcessOutput,
    pub head_tree_resolution: GitProcessOutput,
    pub sealed_tree_resolution: GitProcessOutput,
    pub sealed_parent_resolution: GitProcessOutput,
    pub index_update: GitProcessOutput,
    pub tree_write: GitProcessOutput,
    pub working_tree_check: GitProcessOutput,
    pub untracked_check: GitProcessOutput,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCandidatePromotionReceipt {
    pub version: u32,
    pub candidate_id: ActionId,
    pub base_commit: String,
    pub base_tree: String,
    pub candidate_tree: String,
    pub candidate_commit: String,
    pub verification_bundle_sha256: Sha256Digest,
    pub published_ref: String,
    pub object_format: String,
    pub transfer_repository: PathBuf,
    pub transfer_bundle: PathBuf,
    pub bundle_bytes: u64,
    pub bundle_sha256: Sha256Digest,
    pub bundle_evidence_sha256: Sha256Digest,
    pub promoted_at_ms: i64,
    pub final_attestation: GitCandidateAttestationReceipt,
    pub transfer_repository_init: GitProcessOutput,
    pub transfer_ref_create: GitProcessOutput,
    pub bundle_create: GitProcessOutput,
    pub bundle_verify: GitCommandReceipt,
    pub bundle_unbundle: GitCommandReceipt,
    pub imported_commit_resolution: GitCommandReceipt,
    pub imported_tree_resolution: GitCommandReceipt,
    pub imported_parent_resolution: GitCommandReceipt,
    pub published_ref_create: GitCommandReceipt,
    pub published_ref_resolution: GitCommandReceipt,
}

#[derive(Debug, Error)]
pub enum GitWorkspaceError {
    #[error("selected directory is not a Git repository: {root}")]
    NotRepository { root: PathBuf, discovery_evidence_sha256: Sha256Digest },
    #[error("Git repository binding changed; assemble and pin a fresh runtime before retrying: {root}")]
    RepositoryBindingChanged { root: PathBuf, discovery_evidence_sha256: Sha256Digest },
    #[error("invalid Git workspace profile: {0}")]
    InvalidProfile(&'static str),
    #[error("requested Git revision is invalid")]
    InvalidRevision,
    #[error("candidate path already exists")]
    CandidateExists,
    #[error("pinned Git command failed: {summary}")]
    GitCommandFailed { summary: String },
    #[error("Git command output was malformed or exceeded its bound")]
    MalformedGitOutput,
    #[error("linked worktree administration path escaped the Git common directory")]
    InvalidGitAdminPath,
    #[error("isolated candidate materialization failed: {summary}")]
    MaterializationFailed { summary: String },
    #[error("new candidate is not clean at its exact base commit: {summary}")]
    CandidateNotClean { summary: String },
    #[error("candidate identity does not match its creation receipt")]
    CandidateIdentityMismatch,
    #[error("candidate source changed while its exact snapshot was being sealed")]
    CandidateChangedDuringSeal,
    #[error("candidate source no longer matches its sealed tree")]
    CandidateChangedAfterSeal,
    #[error("candidate snapshot or private object directory is invalid")]
    InvalidCandidateSnapshot,
    #[error("candidate verification bundle is invalid or no longer current")]
    InvalidVerificationBundle,
    #[error("candidate promotion workspace already exists and requires reconciliation")]
    PromotionAlreadyStarted,
    #[error("published candidate identity does not match the verified snapshot")]
    PublishedIdentityMismatch,
    #[error("isolated candidate snapshot command failed: {summary}")]
    SnapshotFailed { summary: String },
    #[error("pinned executable verification failed: {0}")]
    #[cfg(target_os = "linux")]
    Process(#[from] crate::ProcessRunnerError),
    #[cfg(windows)]
    #[error("native pinned Git verification failed: {0}")]
    Process(#[from] crate::process::native_windows::WindowsProcessError),
    #[error("bounded Git command failed: {0}")]
    Bounded(#[from] local_ai_isolation::BoundedCommandError),
    #[error("Git evidence retention failed: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error("Git receipt JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Git workspace I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
