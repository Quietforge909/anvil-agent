use std::collections::BTreeMap;

use local_ai_core::{ActionId, ProjectId, Sha256Digest};
use serde::{Deserialize, Serialize};

pub const PROJECT_INDEX_SCHEMA: &str = "local-ai-project-intelligence-v1";
pub const PORTABLE_EXTRACTOR_SET: &str = "tree-sitter-portable-v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectIndexLimits {
    pub max_discovered_files: usize,
    pub max_indexed_files: usize,
    pub max_text_file_bytes: u64,
    pub max_opaque_file_bytes: u64,
    pub max_total_text_bytes: u64,
    pub max_instruction_bytes: u64,
    pub max_scip_bytes: u64,
    pub max_symbols: usize,
    pub max_references: usize,
}

impl Default for ProjectIndexLimits {
    fn default() -> Self {
        Self {
            max_discovered_files: 50_000,
            max_indexed_files: 20_000,
            max_text_file_bytes: 2 * 1024 * 1024,
            max_opaque_file_bytes: 512 * 1024 * 1024,
            max_total_text_bytes: 256 * 1024 * 1024,
            max_instruction_bytes: 1024 * 1024,
            max_scip_bytes: 128 * 1024 * 1024,
            max_symbols: 1_000_000,
            max_references: 4_000_000,
        }
    }
}

impl ProjectIndexLimits {
    pub(crate) fn validate(self) -> Result<Self, &'static str> {
        if self.max_discovered_files == 0
            || self.max_indexed_files == 0
            || self.max_indexed_files > self.max_discovered_files
            || self.max_text_file_bytes == 0
            || self.max_opaque_file_bytes == 0
            || self.max_total_text_bytes < self.max_text_file_bytes
            || self.max_instruction_bytes == 0
            || self.max_instruction_bytes > self.max_text_file_bytes
            || self.max_scip_bytes == 0
            || self.max_symbols == 0
            || self.max_references == 0
        {
            return Err("invalid project-index resource limits");
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileReadability {
    Text,
    OpaqueMetadata,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectFile {
    pub path: String,
    pub size_bytes: u64,
    pub content_sha256: Sha256Digest,
    pub language: Option<String>,
    pub line_count: Option<u64>,
    pub readability: FileReadability,
    pub artifact_format: Option<String>,
    pub identity: FileIdentity,
}

/// Exact source observation retained while one admitted snapshot file is
/// streamed into an isolated candidate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectFileMaterializationReceipt {
    pub path: String,
    pub size_bytes: u64,
    pub content_sha256: Sha256Digest,
    pub source_mode: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestRole {
    Build,
    DependencyLock,
    TestConfiguration,
    HardwareProject,
    Documentation,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildManifest {
    pub path: String,
    pub ecosystem: String,
    pub role: ManifestRole,
    pub source_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan {
    pub start_byte: u64,
    pub end_byte: u64,
    pub start_line: u64,
    pub end_line: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolDefinition {
    pub symbol_id: Sha256Digest,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub path: String,
    pub language: String,
    pub span: SourceSpan,
    pub provider_id: String,
    pub provider_version: String,
    pub confidence_millionths: u32,
    pub workspace_revision: Sha256Digest,
    pub source_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Call,
    Import,
    Include,
    Instantiate,
    Use,
    Implements,
    Inherits,
    Lexical,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceResolution {
    Exact,
    Ambiguous,
    Unresolved,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectReference {
    pub reference_id: Sha256Digest,
    pub name: String,
    pub kind: ReferenceKind,
    pub path: String,
    pub language: String,
    pub span: SourceSpan,
    pub resolution: ReferenceResolution,
    pub target_symbol_ids: Vec<Sha256Digest>,
    pub provider_id: String,
    pub provider_version: String,
    pub confidence_millionths: u32,
    pub workspace_revision: Sha256Digest,
    pub source_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderHealth {
    Healthy,
    Unavailable,
    Degraded,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCapability {
    pub languages: Vec<String>,
    pub relationships: Vec<ReferenceKind>,
    pub compiler_precise: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectProvider {
    pub provider_id: String,
    pub provider_version: String,
    pub health: ProviderHealth,
    pub detail: String,
    pub capability: ProviderCapability,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    Generated,
    Ignored,
    Symlink,
    SpecialFile,
    Unsupported,
    Oversized,
    TotalByteLimit,
    FileCountLimit,
    NonUtf8,
    SecretPath,
    SecretContent,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectExclusion {
    /// Secret exclusions deliberately omit the path. Other exclusions retain a
    /// normalized project-relative path for operator diagnosis.
    pub path: Option<String>,
    pub path_sha256: Sha256Digest,
    pub reason: ExclusionReason,
    pub secret_category: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitObservation {
    pub head: Option<String>,
    pub branch: Option<String>,
    pub dirty: Option<bool>,
    pub observation_error: Option<String>,
}

impl GitObservation {
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            head: None,
            branch: None,
            dirty: None,
            observation_error: Some("controller_git_observation_not_supplied".into()),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.head.as_deref().is_some_and(|head| {
            !matches!(head.len(), 40 | 64) || !head.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            return Err("Git HEAD must be a 40- or 64-character hexadecimal object ID");
        }
        if self.branch.as_deref().is_some_and(|branch| {
            branch.is_empty()
                || branch.len() > 255
                || branch.bytes().any(|byte| byte.is_ascii_control())
        }) {
            return Err("Git branch observation is empty, oversized, or contains control bytes");
        }
        if self.observation_error.as_deref().is_some_and(|error| {
            error.is_empty()
                || error.len() > 128
                || !error
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }) {
            return Err("Git observation error must be a bounded controller category");
        }
        if self.observation_error.is_none() && (self.head.is_none() || self.dirty.is_none()) {
            return Err("successful Git observation requires HEAD and dirty state");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSummary {
    pub indexed_files: usize,
    pub indexed_text_bytes: u64,
    pub indexed_symbols: usize,
    pub indexed_references: usize,
    pub opaque_files: usize,
    pub excluded_files: usize,
    pub discovery_truncated: bool,
    pub readable_coverage_millionths: u32,
    pub languages: BTreeMap<String, usize>,
    pub entry_points: Vec<String>,
    pub build_files: Vec<String>,
    pub test_files: Vec<String>,
    pub documentation_files: Vec<String>,
    pub source_roots: Vec<String>,
    pub unknowns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSnapshot {
    pub schema: String,
    pub project_id: ProjectId,
    pub snapshot_sha256: Sha256Digest,
    pub predecessor_sha256: Option<Sha256Digest>,
    pub workspace_revision: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub ignore_policy_sha256: Sha256Digest,
    pub extractor_set: String,
    pub observed_at: String,
    pub git: Option<GitObservation>,
    pub files: Vec<ProjectFile>,
    pub manifests: Vec<BuildManifest>,
    pub symbols: Vec<SymbolDefinition>,
    pub references: Vec<ProjectReference>,
    pub providers: Vec<ProjectProvider>,
    pub exclusions: Vec<ProjectExclusion>,
    pub summary: ProjectSummary,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IncrementalRefreshReport {
    pub previous_snapshot_sha256: Option<Sha256Digest>,
    pub current_snapshot_sha256: Sha256Digest,
    pub previous_workspace_revision: Option<Sha256Digest>,
    pub current_workspace_revision: Sha256Digest,
    pub reused_files: usize,
    pub reparsed_files: usize,
    pub created_paths: Vec<String>,
    pub changed_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    pub unchanged: bool,
    pub project_context_current: bool,
}

/// Exact path-level delta between one retained project snapshot and the
/// current catalog head. The catalog already retains both immutable
/// snapshots, so resume callers can invalidate only changed source instead of
/// asking a model to rediscover the complete project.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSnapshotDelta {
    pub previous_snapshot_sha256: Sha256Digest,
    pub current_snapshot_sha256: Sha256Digest,
    pub previous_workspace_revision: Sha256Digest,
    pub current_workspace_revision: Sha256Digest,
    pub created_paths: Vec<String>,
    pub changed_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    pub unchanged: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectMutationStatus {
    Prepared,
    PublishedPendingRefresh,
    Refreshed,
    Canceled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectMutationTicket {
    pub action_id: ActionId,
    pub ticket_sha256: Sha256Digest,
    pub project_id: ProjectId,
    pub path: String,
    pub prior_snapshot_sha256: Sha256Digest,
    pub prior_workspace_revision: Sha256Digest,
    pub prior_path_sha256: Option<Sha256Digest>,
    pub prior_path_bytes: Option<u64>,
    pub status: ProjectMutationStatus,
    pub prepared_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectMutationReceipt {
    pub ticket: ProjectMutationTicket,
    pub workspace_mutated: bool,
    pub project_context_current: bool,
    pub reconciled_after_interruption: bool,
    pub current_snapshot_sha256: Option<Sha256Digest>,
    pub current_workspace_revision: Option<Sha256Digest>,
    pub current_manifest_sha256: Option<Sha256Digest>,
    pub created_paths: Vec<String>,
    pub changed_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
    /// Controller category only. It never includes source text or suspected secrets.
    pub refresh_error: Option<String>,
    pub settled_at: String,
}
