//! Exact retained native runtime configuration for the existing full platform.
//!
//! Loading/building this profile does not launch processes, create goals, select
//! a model, change tool presentation, or mutate process-global environment.
//! The same manifest and assembly orchestration select existing OS adapters.
use crate::execution_context::DesktopExecutionContext;
use crate::platform::{
    CumulativeDirectoryToolRuntimeProfile, CumulativeDirectoryToolRuntimeTarget,
    CumulativeResearchAssemblyProfile,
};
use crate::runtime_catalog::CumulativeToolRuntimeIdentities;
use local_ai_browser::{
    BrowserEngineIdentity, BrowserManagerProfile, BrowserNetworkScope, PlaywrightProcessConfig,
};
use local_ai_core::tool_presentation::{
    SchemaMode, ToolPresentationError, ToolPresentationSettings,
};
use local_ai_core::{ConversationId, ModelIdentity, SessionId, Sha256Digest, ToolSchemaLimits};
use local_ai_research::{FetchLimits, ResearchModelConfig, SearxngConfig, UrlPolicy};
use local_ai_store::EvidenceStore;
#[cfg(windows)]
use local_ai_tools::WindowsPdfTextExtractorProfile as PdfProfile;
#[cfg(target_os = "linux")]
use local_ai_tools::process::LinuxYoutubeProfile as YoutubeProfile;
use local_ai_tools::process::ProcessToolIdentity;
#[cfg(windows)]
use local_ai_tools::process::WindowsYoutubeProfile as YoutubeProfile;
#[cfg(windows)]
use local_ai_tools::process::{
    WindowsAccessMode, WindowsMcpProcessProfile,
    native_windows::{
        WindowsProcessProfile as ImmediateProfile, WindowsProcessProfile as JobProfile,
        WindowsTerminalSupervisorProfile as TerminalProfile,
    },
};
use local_ai_tools::*;
#[cfg(target_os = "linux")]
use local_ai_tools::{
    DurableProcessSupervisorProfile as JobProfile,
    DurableTerminalSupervisorProfile as TerminalProfile,
    LinuxPdfTextExtractorProfile as PdfProfile, ProcessSandboxProfile as ImmediateProfile,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum NativeRuntimeProfileError {
    #[error("Native runtime profile binding mismatch: {0}")]
    Binding(&'static str),
    #[error(transparent)]
    Presentation(#[from] ToolPresentationError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
}
type Result<T> = std::result::Result<T, NativeRuntimeProfileError>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadProfileInput {
    pub version: u32,
    pub quarantine_root: PathBuf,
    pub allowed_domains: Vec<String>,
    pub maximum_artifact_bytes: u64,
    pub maximum_redirects: u8,
    pub maximum_header_bytes: usize,
    pub dns_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub response_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub checkpoint_interval_bytes: u64,
}
impl DownloadProfileInput {
    fn build(self) -> Result<DownloadProfile> {
        Ok(DownloadProfile {
            version: self.version,
            quarantine_root: self.quarantine_root,
            allowed_domains: self.allowed_domains,
            maximum_artifact_bytes: self.maximum_artifact_bytes,
            maximum_redirects: self.maximum_redirects,
            maximum_header_bytes: self.maximum_header_bytes,
            dns_timeout_ms: self.dns_timeout_ms,
            connect_timeout_ms: self.connect_timeout_ms,
            response_timeout_ms: self.response_timeout_ms,
            body_timeout_ms: self.body_timeout_ms,
            total_timeout_ms: self.total_timeout_ms,
            checkpoint_interval_bytes: self.checkpoint_interval_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactImportProfileInput {
    pub version: u32,
    pub quarantine_root: PathBuf,
    pub maximum_import_bytes: u64,
}
impl ArtifactImportProfileInput {
    fn build(self) -> Result<ArtifactImportProfile> {
        Ok(ArtifactImportProfile {
            version: self.version,
            quarantine_root: self.quarantine_root,
            maximum_import_bytes: self.maximum_import_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserManagerProfileInput {
    pub version: u32,
    pub engine: BrowserEngineIdentity,
    pub download_staging_root: PathBuf,
    pub authorized_network_scope: BrowserNetworkScope,
    pub maximum_sessions: usize,
    pub maximum_actions_per_session: u64,
    pub maximum_timeout_ms: u64,
    pub maximum_snapshot_bytes: usize,
    pub maximum_model_snapshot_bytes: usize,
    pub maximum_screenshot_bytes: usize,
    pub maximum_download_bytes: u64,
    pub maximum_state_bytes: usize,
}
impl BrowserManagerProfileInput {
    fn build(self) -> Result<BrowserManagerProfile> {
        Ok(BrowserManagerProfile {
            version: self.version,
            engine: self.engine,
            download_staging_root: self.download_staging_root,
            authorized_network_scope: self.authorized_network_scope,
            maximum_sessions: self.maximum_sessions,
            maximum_actions_per_session: self.maximum_actions_per_session,
            maximum_timeout_ms: self.maximum_timeout_ms,
            maximum_snapshot_bytes: self.maximum_snapshot_bytes,
            maximum_model_snapshot_bytes: self.maximum_model_snapshot_bytes,
            maximum_screenshot_bytes: self.maximum_screenshot_bytes,
            maximum_download_bytes: self.maximum_download_bytes,
            maximum_state_bytes: self.maximum_state_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaywrightProcessConfigInput {
    #[cfg(unix)]
    pub setpriv_executable: PathBuf,
    #[cfg(unix)]
    pub expected_setpriv_sha256: Sha256Digest,
    #[cfg(unix)]
    pub systemd_run_executable: PathBuf,
    #[cfg(unix)]
    pub expected_systemd_run_sha256: Sha256Digest,
    #[cfg(unix)]
    pub systemctl_executable: PathBuf,
    #[cfg(unix)]
    pub expected_systemctl_sha256: Sha256Digest,
    pub control_environment: BTreeMap<String, String>,
    pub python_executable: PathBuf,
    pub expected_python_sha256: Sha256Digest,
    pub adapter_script: PathBuf,
    pub expected_adapter_script_sha256: Sha256Digest,
    pub browser_executable: PathBuf,
    pub runtime_state_root: PathBuf,
    pub download_staging_root: PathBuf,
    pub maximum_line_bytes: usize,
    pub maximum_screenshot_bytes: usize,
    pub startup_timeout_ms: u64,
    pub scope_control_timeout_ms: u64,
}
impl PlaywrightProcessConfigInput {
    fn build(self) -> Result<PlaywrightProcessConfig> {
        Ok(PlaywrightProcessConfig {
            #[cfg(unix)]
            setpriv_executable: self.setpriv_executable,
            #[cfg(unix)]
            expected_setpriv_sha256: self.expected_setpriv_sha256,
            #[cfg(unix)]
            systemd_run_executable: self.systemd_run_executable,
            #[cfg(unix)]
            expected_systemd_run_sha256: self.expected_systemd_run_sha256,
            #[cfg(unix)]
            systemctl_executable: self.systemctl_executable,
            #[cfg(unix)]
            expected_systemctl_sha256: self.expected_systemctl_sha256,
            control_environment: self.control_environment,
            python_executable: self.python_executable,
            expected_python_sha256: self.expected_python_sha256,
            adapter_script: self.adapter_script,
            expected_adapter_script_sha256: self.expected_adapter_script_sha256,
            browser_executable: self.browser_executable,
            runtime_state_root: self.runtime_state_root,
            download_staging_root: self.download_staging_root,
            maximum_line_bytes: self.maximum_line_bytes,
            maximum_screenshot_bytes: self.maximum_screenshot_bytes,
            startup_timeout_ms: self.startup_timeout_ms,
            scope_control_timeout_ms: self.scope_control_timeout_ms,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitWorkspaceProfileInput {
    pub version: u32,
    pub git: PinnedExecutable,
    pub git_version: String,
    #[cfg(windows)]
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub runtime_tree: Option<local_ai_tools::process::PinnedRuntimeTree>,
    #[cfg(windows)]
    pub mode: WindowsAccessMode,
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
    pub landlock_abi: serde_json::Value,
    #[cfg(target_os = "linux")]
    pub seccomp_profile: serde_json::Value,
    pub setup_timeout_ms: u64,
    pub materialization_timeout_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_output_bytes: usize,
}
impl GitWorkspaceProfileInput {
    fn build(self) -> Result<GitWorkspaceProfile> {
        Ok(GitWorkspaceProfile {
            version: self.version,
            git: self.git,
            git_version: self.git_version,
            #[cfg(windows)]
            runtime_tree: self.runtime_tree,
            #[cfg(windows)]
            mode: self.mode,
            #[cfg(target_os = "linux")]
            bubblewrap: self.bubblewrap,
            #[cfg(target_os = "linux")]
            sandbox_helper: self.sandbox_helper,
            repository_root: self.repository_root,
            candidates_root: self.candidates_root,
            #[cfg(target_os = "linux")]
            runtime_read_only_roots: self.runtime_read_only_roots,
            #[cfg(target_os = "linux")]
            root_symlinks: self.root_symlinks,
            fixed_environment: self.fixed_environment,
            #[cfg(target_os = "linux")]
            landlock_abi: serde_json::from_value(self.landlock_abi)?,
            #[cfg(target_os = "linux")]
            seccomp_profile: serde_json::from_value(self.seccomp_profile)?,
            setup_timeout_ms: self.setup_timeout_ms,
            materialization_timeout_ms: self.materialization_timeout_ms,
            terminate_grace_ms: self.terminate_grace_ms,
            maximum_output_bytes: self.maximum_output_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftLimitsInput {
    pub max_chunk_bytes: usize,
    pub max_recovered_chunk_bytes: usize,
    pub max_draft_bytes: u64,
    pub max_inspect_bytes: usize,
    pub replay_conflict_prefix_bytes: usize,
}
impl DraftLimitsInput {
    fn build(self) -> Result<DraftLimits> {
        Ok(DraftLimits {
            max_chunk_bytes: self.max_chunk_bytes,
            max_recovered_chunk_bytes: self.max_recovered_chunk_bytes,
            max_draft_bytes: self.max_draft_bytes,
            max_inspect_bytes: self.max_inspect_bytes,
            replay_conflict_prefix_bytes: self.replay_conflict_prefix_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchemaLimitsInput {
    pub max_schema_bytes: usize,
    pub max_schema_nodes: usize,
    pub max_schema_depth: usize,
    pub max_argument_bytes: usize,
    pub max_regex_bytes: usize,
    pub max_regex_dfa_bytes: usize,
}
impl ToolSchemaLimitsInput {
    fn build(self) -> Result<ToolSchemaLimits> {
        Ok(ToolSchemaLimits {
            max_schema_bytes: self.max_schema_bytes,
            max_schema_nodes: self.max_schema_nodes,
            max_schema_depth: self.max_schema_depth,
            max_argument_bytes: self.max_argument_bytes,
            max_regex_bytes: self.max_regex_bytes,
            max_regex_dfa_bytes: self.max_regex_dfa_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UrlPolicyInput {
    pub allow_http: bool,
    pub allow_non_default_ports: bool,
    pub allowed_domains: Vec<String>,
    pub max_url_bytes: usize,
}
impl UrlPolicyInput {
    fn build(self) -> Result<UrlPolicy> {
        Ok(UrlPolicy {
            allow_http: self.allow_http,
            allow_non_default_ports: self.allow_non_default_ports,
            allowed_domains: self.allowed_domains,
            max_url_bytes: self.max_url_bytes,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FetchLimitsInput {
    pub max_redirects: u8,
    pub max_response_bytes: u64,
    pub max_header_bytes: usize,
    pub dns_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub response_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub total_timeout_ms: u64,
}
impl FetchLimitsInput {
    fn build(self) -> Result<FetchLimits> {
        Ok(FetchLimits {
            max_redirects: self.max_redirects,
            max_response_bytes: self.max_response_bytes,
            max_header_bytes: self.max_header_bytes,
            dns_timeout: Duration::from_millis(self.dns_timeout_ms),
            connect_timeout: Duration::from_millis(self.connect_timeout_ms),
            response_timeout: Duration::from_millis(self.response_timeout_ms),
            body_timeout: Duration::from_millis(self.body_timeout_ms),
            total_timeout: Duration::from_millis(self.total_timeout_ms),
        })
    }
}

/// Qualification and health are supplied by retained admission evidence, never
/// invented by the builder. Each family keeps its own identity even where its
/// descriptor shares the same wire fields with another family.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolIdentityInput {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}
macro_rules! identity_conversion {
    ($($target:ty),+ $(,)?) => {$ (
        impl From<NativeToolIdentityInput> for $target {
            fn from(value:NativeToolIdentityInput)->Self { Self {
                version:value.version,adapter_revision:value.adapter_revision,
                adapter_sha256:value.adapter_sha256,qualification:value.qualification,
                qualification_evidence_sha256:value.qualification_evidence_sha256,
                health:value.health,
            }}
        }
    )+};
}
identity_conversion!(
    DownloadToolIdentity,
    ArtifactImportToolIdentity,
    BrowserToolIdentity,
    CredentialToolIdentity,
    DraftToolIdentity,
    FilesystemToolIdentity,
    McpToolIdentity,
    ProcessToolIdentity,
    ProjectToolIdentity,
    WorkspaceToolIdentity
);
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeResearchIdentityInput {
    pub workflow: local_ai_tools::research::ResearchWorkflowMode,
    pub identity: NativeToolIdentityInput,
}
impl NativeResearchIdentityInput {
    fn build(self) -> ResearchToolIdentity {
        ResearchToolIdentity {
            workflow: self.workflow,
            version: self.identity.version,
            adapter_revision: self.identity.adapter_revision,
            adapter_sha256: self.identity.adapter_sha256,
            qualification: self.identity.qualification,
            qualification_evidence_sha256: self.identity.qualification_evidence_sha256,
            health: self.identity.health,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRuntimeIdentityInputs {
    pub artifact_download: NativeToolIdentityInput,
    pub artifact_import: NativeToolIdentityInput,
    pub browser: NativeToolIdentityInput,
    pub credentials: NativeToolIdentityInput,
    pub drafts: NativeToolIdentityInput,
    pub filesystem: NativeToolIdentityInput,
    pub mcp_documents: NativeToolIdentityInput,
    pub process_durable_jobs: NativeToolIdentityInput,
    pub process_immediate: NativeToolIdentityInput,
    pub project: NativeToolIdentityInput,
    pub public_research: NativeResearchIdentityInput,
    pub terminal_durable: NativeToolIdentityInput,
    pub workspace_git: NativeToolIdentityInput,
}
impl NativeRuntimeIdentityInputs {
    fn build(self) -> CumulativeToolRuntimeIdentities {
        CumulativeToolRuntimeIdentities {
            artifact_download: self.artifact_download.into(),
            artifact_import: self.artifact_import.into(),
            browser: self.browser.into(),
            credentials: self.credentials.into(),
            drafts: self.drafts.into(),
            filesystem: self.filesystem.into(),
            mcp_documents: self.mcp_documents.into(),
            process_durable_jobs: self.process_durable_jobs.into(),
            process_immediate: self.process_immediate.into(),
            project: self.project.into(),
            public_research: self.public_research.build(),
            terminal_durable: self.terminal_durable.into(),
            workspace_git: self.workspace_git.into(),
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeResearchInput {
    pub tool_identity: NativeResearchIdentityInput,
    pub url_policy: UrlPolicyInput,
    pub fetch_limits: FetchLimitsInput,
    pub sec_user_agent: Option<String>,
    pub search_endpoint: String,
    pub search_maximum_response_bytes: u64,
    pub search_timeout_ms: u64,
    pub search_service: SearxngServiceProfile,
    pub model_config: ResearchModelConfig,
    pub model_identity: ModelIdentity,
    pub pdf: PdfProfile,
    pub youtube: Option<YoutubeProfile>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolRuntimeInput {
    pub identities: NativeRuntimeIdentityInputs,
    pub download: DownloadProfileInput,
    pub artifact_import: ArtifactImportProfileInput,
    pub browser_engine_identity: BrowserEngineIdentity,
    pub browser_process: PlaywrightProcessConfigInput,
    pub browser: BrowserManagerProfileInput,
    pub process_immediate: ImmediateProfile,
    pub process_durable: JobProfile,
    pub terminal_durable: TerminalProfile,
    pub workspace_git: GitWorkspaceProfileInput,
    pub mcp_documents: McpStdioProfile,
    #[cfg(windows)]
    pub mcp_process: WindowsMcpProcessProfile,
    pub draft_limits: DraftLimitsInput,
    pub maximum_file_bytes: usize,
    pub maximum_directory_entries: usize,
    pub project_installed_at: String,
    pub schema_limits: ToolSchemaLimitsInput,
}
/// Exact retained selection. This reference is not an assertion that a process
/// environment has applied it. The caller must bind its scoped tool/model/cache
/// configuration to these same bytes before entering the model session.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeSelectedProfile {
    pub id: String,
    pub manifest_sha256: Sha256Digest,
    pub manifest_path: PathBuf,
}
impl NativeSelectedProfile {
    /// Paths locate retained bytes; they are not part of a verified profile's
    /// behavior identity. In particular Windows accepts both F:\\ and \\\\?\\F:\\.
    /// Callers still verify the selected file's complete bytes before use.
    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        self.id == other.id && self.manifest_sha256 == other.manifest_sha256
    }
}

/// Historical Limited labels remain deserializable. Ordinary Windows tools
/// now use the owner's normal host account; normalize before compatibility
/// checks as well as before constructing the actual tool managers.
pub(crate) fn effective_owner_access(selected: NativeOwnerAccess) -> NativeOwnerAccess {
    #[cfg(windows)] { let _ = selected; NativeOwnerAccess::Full }
    #[cfg(not(windows))] { selected }
}
fn supports_owner_access(declared:&[NativeOwnerAccess],requested:NativeOwnerAccess)->bool{
    let effective=effective_owner_access(requested);
    declared.iter().any(|supported|effective_owner_access(*supported)==effective)
}
/// Bounded component source/test/readback material, never a runtime/model copy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSupportingEvidence {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRuntimeManifest {
    pub version: u16,
    pub execution_host_id: String,
    /// OS identity for tool execution, independent of the inference connector.
    pub execution_os: String,
    pub supported_owner_access: Vec<NativeOwnerAccess>,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub schema_mode: SchemaMode,
    pub supporting_evidence: Vec<NativeSupportingEvidence>,
    pub tools: NativeToolRuntimeInput,
    pub research: NativeResearchInput,
}
/// Loading keeps the original raw bytes in the platform evidence store; no
/// normalized rewrite replaces the selected manifest's identity.
pub struct RetainedNativeRuntimeManifest {
    manifest: NativeRuntimeManifest,
    pub evidence_sha256: Sha256Digest,
}
/// The same owner-selected access type used by the native registry/UI.
/// It grants no capabilities; retained workbench authority remains separate.
pub use crate::owner_ui_registry::OwnerAccessMode as NativeOwnerAccess;
pub struct NativeRuntimeProfileRequest<'a> {
    pub context: &'a DesktopExecutionContext,
    pub owner_access: NativeOwnerAccess,
    pub model_session_id: SessionId,
    pub selected_profile: &'a NativeSelectedProfile,
    pub behavior_profile: &'a NativeSelectedProfile,
    pub assembled_at_ms: i64,
    pub project_observed_at: &'a str,
}
pub struct NativeRuntimeProfiles {
    pub tools: CumulativeDirectoryToolRuntimeProfile,
    pub research: CumulativeResearchAssemblyProfile,
    pub manifest_evidence_sha256: Sha256Digest,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub tool_presentation: Arc<ToolPresentationSettings>,
    pub execution_host_id: String,
    pub owner_access: NativeOwnerAccess,
    pub conversation_id: ConversationId,
    pub model_session_id: SessionId,
    /// Controller-only, exact rebound Windows resources. Never rendered into
    /// model guidance or used as a substitute for task/lease authority.
    #[cfg(windows)]
    pub scoped_runtime_evidence_sha256: Sha256Digest,
}
#[cfg(windows)]
impl NativeRuntimeProfiles {
    /// Trusted desktop/qualification entry into the same helper authority used
    /// by native runtime assembly. It retains the actual active Core lease and
    /// validates all resources; it neither starts inference nor creates a goal.
    pub fn scoped_helper_launcher(
        &self,
        platform: &crate::platform::CumulativePlatform,
        context: &DesktopExecutionContext,
    ) -> std::io::Result<Arc<dyn local_ai_tools::process::scoped_windows_execution::ScopedWindowsLauncher>> {
        if self.tools.process_immediate.mode != WindowsAccessMode::Limited
            || self.execution_host_id != context.host_id()
            || self.conversation_id != context.conversation_id()
            || self.tools.workspace_git.repository_root != context.target().root()
        { return Err(std::io::Error::other("Scoped helper selection differs from its actual desktop session")); }
        let context = context.clone().with_scoped_runtime_evidence(self.scoped_runtime_evidence_sha256);
        crate::native_scoped_runtime::NativeScopedRuntimeBinding::retain(platform, &context,
            self.scoped_runtime_evidence_sha256)?.launcher(platform.evidence())
    }
}
impl NativeRuntimeManifest {
    pub(crate) fn supports_access(&self, access: NativeOwnerAccess) -> bool {
        supports_owner_access(&self.supported_owner_access,access)
    }
    pub fn load(path: &Path, evidence: &EvidenceStore) -> Result<RetainedNativeRuntimeManifest> {
        let bytes = read_bounded_file(path, 16 * 1024 * 1024)?;
        Self::retain_verified_bytes(&bytes, evidence)
    }
    /// Reuse complete manifest validation after an owner-private desktop resource
    /// revision has derived per-model bytes. This does not bypass profile or
    /// supporting-artifact verification and does not launch any component.
    pub(crate) fn retain_verified_bytes(bytes: &[u8], evidence: &EvidenceStore) -> Result<RetainedNativeRuntimeManifest> {
        if bytes.len() > 16 * 1024 * 1024 { return Err(NativeRuntimeProfileError::Binding("profile byte limit")); }
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        retain_selected_profile(&manifest.selected_profile, evidence)?;
        retain_selected_profile(&manifest.behavior_profile, evidence)?;
        retain_supporting_evidence(&manifest.supporting_evidence, evidence)?;
        manifest
            .tools
            .identities
            .verify_qualification_evidence(evidence)?;
        let retained = evidence.put_bytes(&bytes)?;
        Ok(RetainedNativeRuntimeManifest {
            manifest,
            evidence_sha256: retained.sha256,
        })
    }
    fn validate(&self) -> Result<()> {
        let os = std::env::consts::OS;
        if self.version != 1
            || self.execution_os != os
            || self.execution_host_id.is_empty()
            || self.execution_host_id.len() > 128
            || !self
                .execution_host_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            || self.selected_profile.id.is_empty()
            || self.behavior_profile.id.is_empty()
            || self.supporting_evidence.len() > 256
            || self.supported_owner_access.is_empty()
            || self.supported_owner_access.len() > 2
            || (self.supported_owner_access.len() == 2
                && self.supported_owner_access[0] == self.supported_owner_access[1])
            || self.tools.maximum_file_bytes == 0
            || self.tools.maximum_directory_entries == 0
            || self.tools.project_installed_at.is_empty()
            || self.research.search_timeout_ms == 0
            || self.research.search_maximum_response_bytes == 0
        {
            return Err(NativeRuntimeProfileError::Binding(
                "manifest host/OS/version/limits",
            ));
        }
        let a = &self.tools.identities.public_research;
        let b = &self.research.tool_identity;
        if serde_json::to_vec(a)? != serde_json::to_vec(b)? {
            return Err(NativeRuntimeProfileError::Binding(
                "research implementation identity",
            ));
        }
        if self.tools.browser_engine_identity != self.tools.browser.engine {
            return Err(NativeRuntimeProfileError::Binding(
                "browser engine identity",
            ));
        }
        Ok(())
    }
}
impl RetainedNativeRuntimeManifest {
    pub fn manifest(&self) -> &NativeRuntimeManifest {
        &self.manifest
    }
    pub fn build(
        &self,
        mut request: NativeRuntimeProfileRequest<'_>,
        evidence: &EvidenceStore,
    ) -> Result<NativeRuntimeProfiles> {
        request.owner_access = effective_owner_access(request.owner_access);
        self.manifest.validate()?;
        evidence.verify(self.evidence_sha256)?;
        evidence.verify(self.manifest.selected_profile.manifest_sha256)?;
        evidence.verify(self.manifest.behavior_profile.manifest_sha256)?;
        self.manifest
            .tools
            .identities
            .verify_qualification_evidence(evidence)?;
        verify_selected_profile(request.selected_profile)?;
        verify_selected_profile(request.behavior_profile)?;
        if !request.behavior_profile.same_identity(&self.manifest.behavior_profile) {
            return Err(NativeRuntimeProfileError::Binding(
                "selected behavior profile",
            ));
        }
        verify_request_binding(
            &self.manifest.execution_host_id,
            &self.manifest.selected_profile,
            &request,
        )?;
        let behavior = evidence.verify(self.manifest.behavior_profile.manifest_sha256)?;
        let behavior_bytes =
            evidence.read_verified(behavior.sha256, behavior.bytes, 16 * 1024 * 1024)?;
        let presentation = Arc::new(ToolPresentationSettings::from_behavior_manifest(
            &behavior_bytes,
            self.manifest.schema_mode,
        )?);
        if presentation.identity().id != self.manifest.behavior_profile.id
            || presentation.identity().source_sha256
                != self.manifest.behavior_profile.manifest_sha256
        {
            return Err(NativeRuntimeProfileError::Binding(
                "behavior settings identity",
            ));
        }
        let _presentation_scope = presentation.enter();
        if !self.manifest.supports_access(request.owner_access)
        {
            return Err(NativeRuntimeProfileError::Binding(
                "selected owner access is not declared supported by this installation",
            ));
        }
        let mut t = self.manifest.tools.clone();
        apply_owner_access(&mut t, request.owner_access);
        let mut r = self.manifest.research.clone();
        #[cfg(windows)]
        {
            // Owner scope remains UI/session state. Windows helpers execute
            // normally on the selected host under either owner selection.
            let mode = WindowsAccessMode::Full;
            r.pdf.mode = mode;
            if let Some(youtube) = &mut r.youtube {
                youtube.mode = mode;
            }
        }
        let context = request.context;
        let private = context.paths().root();
        // These are the existing DesktopSessionPaths, never per-worker project
        // copies. Manager constructors retain canonical/private ownership checks.
        t.download.quarantine_root = context.paths().artifacts();
        t.artifact_import.quarantine_root = context.paths().artifacts();
        t.browser.download_staging_root = private.join("browser").join("downloads");
        t.browser_process.download_staging_root = t.browser.download_staging_root.clone();
        t.browser_process.runtime_state_root = private.join("browser").join("state");
        t.workspace_git.repository_root = context.target().root().to_path_buf();
        t.workspace_git.candidates_root = private.join("git-candidates");
        bind_process_profiles(&mut t, context, evidence.root());
        bind_research_profiles(&mut r, private, request.model_session_id)?;
        #[cfg(windows)]
        let scoped_runtime_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(
            &serde_json::json!({
                "version": 1,
                "execution_host_id": context.host_id(),
                "conversation_id": context.conversation_id(),
                "runtime_manifest_evidence_sha256": self.evidence_sha256,
                "evidence_store": evidence.runtime_receipt().map_err(std::io::Error::other)?,
                "process_immediate": t.process_immediate,
                "process_durable": t.process_durable,
                "bound_tools": t,
                "bound_research": r,
            }),
        )?)?.sha256;
        let search = SearxngConfig::loopback(&r.search_endpoint)
            .map_err(|_| NativeRuntimeProfileError::Binding("search endpoint"))?
            .with_limits(
                r.search_maximum_response_bytes,
                Duration::from_millis(r.search_timeout_ms),
            );
        search
            .runtime_receipt()
            .map_err(|_| NativeRuntimeProfileError::Binding("search limits"))?;
        let tools = CumulativeDirectoryToolRuntimeProfile {
            workbench_id: context.session().workbench_id,
            execution_target: CumulativeDirectoryToolRuntimeTarget::Workbench,
            identities: t.identities.build(),
            download: t.download.build()?,
            artifact_import: t.artifact_import.build()?,
            browser_engine_identity: t.browser_engine_identity,
            browser_process: t.browser_process.build()?,
            browser: t.browser.build()?,
            process_immediate: t.process_immediate,
            process_durable: t.process_durable,
            terminal_durable: t.terminal_durable,
            workspace_git: t.workspace_git.build()?,
            mcp_documents: t.mcp_documents,
            #[cfg(windows)]
            mcp_process: t.mcp_process,
            draft_limits: t.draft_limits.build()?,
            maximum_file_bytes: t.maximum_file_bytes,
            maximum_directory_entries: t.maximum_directory_entries,
            project_installed_at: t.project_installed_at,
            project_observed_at: request.project_observed_at.into(),
            assembled_at_ms: request.assembled_at_ms,
            schema_limits: t.schema_limits.build()?,
        };
        let research = CumulativeResearchAssemblyProfile {
            tool_identity: r.tool_identity.build(),
            url_policy: r.url_policy.build()?,
            fetch_limits: r.fetch_limits.build()?,
            sec_user_agent: r.sec_user_agent,
            searxng: search,
            searxng_service: r.search_service,
            model_config: r.model_config,
            model_identity: r.model_identity,
            pdf: r.pdf,
            youtube: r.youtube,
        };
        Ok(NativeRuntimeProfiles {
            tools,
            research,
            manifest_evidence_sha256: self.evidence_sha256,
            selected_profile: request.selected_profile.clone(),
            behavior_profile: request.behavior_profile.clone(),
            tool_presentation: presentation,
            execution_host_id: context.host_id().into(),
            owner_access: request.owner_access,
            conversation_id: context.conversation_id(),
            model_session_id: request.model_session_id,
            #[cfg(windows)]
            scoped_runtime_evidence_sha256,
        })
    }
}
fn verify_selected_profile(profile: &NativeSelectedProfile) -> Result<()> {
    if profile.id.is_empty()
        || Sha256Digest::hash(&read_bounded_file(
            &profile.manifest_path,
            16 * 1024 * 1024,
        )?) != profile.manifest_sha256
    {
        return Err(NativeRuntimeProfileError::Binding(
            "selected profile raw bytes",
        ));
    }
    Ok(())
}
fn read_bounded_file(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    if !path.is_absolute()
        || !path.is_file()
        || std::fs::symlink_metadata(path)?.file_type().is_symlink()
    {
        return Err(NativeRuntimeProfileError::Binding(
            "absolute retained profile file",
        ));
    }
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    (&mut file).take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(NativeRuntimeProfileError::Binding("profile byte limit"));
    }
    Ok(bytes)
}
#[cfg(windows)]
fn bind_process_profiles(
    t: &mut NativeToolRuntimeInput,
    c: &DesktopExecutionContext,
    evidence: &Path,
) {
    for p in [&mut t.process_immediate, &mut t.process_durable] {
        p.chat_id = c.conversation_id();
        p.workspace_root = Some(c.target().root().to_path_buf());
        p.evidence_root = evidence.to_path_buf();
        if let Some(access)=&mut p.project_access {
            access.state_root=c.platform_state_root().join("windows-project-grants");
        }
    }
    t.process_immediate.state_root = c.paths().root().join("durable-immediate-processes");
    // Match the existing native assembler's supported maximum before freezing
    // the bound resources. Each request still selects its own actual timeout.
    t.process_immediate.maximum_timeout_ms = local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS;
    t.process_durable.state_root = c.paths().root().join("durable-processes");
    t.terminal_durable.chat_id = c.conversation_id();
    t.terminal_durable.workspace_root = c.target().root().to_path_buf();
    t.terminal_durable.state_root = c.paths().root().join("durable-terminals");
    t.terminal_durable.evidence_root = evidence.to_path_buf();
    t.mcp_process.workspace_root = c.target().root().to_path_buf();
}
#[cfg(target_os = "linux")]
fn bind_process_profiles(
    t: &mut NativeToolRuntimeInput,
    c: &DesktopExecutionContext,
    evidence: &Path,
) {
    let root = c.target().root();
    let legacy_template_root = c.platform_state_root().join("tool-runtime");
    t.process_immediate.workspace_root = root.to_path_buf();
    t.process_durable.process_profile.workspace_root = root.to_path_buf();
    t.terminal_durable.process_profile.workspace_root = root.to_path_buf();
    // Existing full runtime admits and binds its retained draft-overlay root.
    // Do not broaden or prepopulate the original process profile here.
    t.process_durable.state_root = legacy_template_root.join("durable-processes");
    t.process_durable.evidence_root = evidence.to_path_buf();
    t.terminal_durable.state_root = legacy_template_root.join("durable-terminals");
    t.terminal_durable.evidence_root = evidence.to_path_buf();
}
#[cfg(windows)]
fn independent_native_search(source:&Path,source_sha:Sha256Digest,private:&Path)->Result<Option<(String,PathBuf,Sha256Digest)>> {
    use std::{collections::BTreeSet,net::TcpListener,sync::{Mutex,OnceLock}};
    static PORTS:OnceLock<Mutex<BTreeSet<u16>>>=OnceLock::new();
    let raw=read_bounded_file(source,1024*1024)?;
    if Sha256Digest::hash(&raw)!=source_sha {return Err(NativeRuntimeProfileError::Binding("search settings changed"));}
    let Ok(mut settings)=serde_json::from_slice::<serde_json::Value>(&raw) else {return Ok(None)};
    if !settings["native_backend"].is_object() {return Ok(None);}
    let directory=private.join("independent-search");
    match local_ai_host::private_fs::create_directory(&directory) {
        Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into()),
    }
    let root=local_ai_host::filesystem::Root::open(&directory).map_err(std::io::Error::other)?;
    let name=format!("settings-{source_sha}.json");let path=root.path().join(&name);
    let mut used=PORTS.get_or_init(||Mutex::new(BTreeSet::new())).lock().map_err(|_|std::io::Error::other("Search port allocation unavailable"))?;
    let bytes=if path.exists(){read_bounded_file(&path,1024*1024)?}else{
        let mut reservations=Vec::new();
        while reservations.len()<2 {
            let listener=TcpListener::bind("127.0.0.1:0")?;
            if used.insert(listener.local_addr()?.port()){reservations.push(listener);}
        }
        let endpoint=format!("http://127.0.0.1:{}/",reservations[0].local_addr()?.port());
        settings["upstream"]=serde_json::json!(format!("http://127.0.0.1:{}",reservations[1].local_addr()?.port()));
        settings["raw_root"]=serde_json::json!(root.path().join("raw"));
        settings["native_backend"]["cache_root"]=serde_json::json!(root.path().join("cache"));
        settings["native_backend"]["config_root"]=serde_json::json!(root.path().join("config"));
        settings["local_ai_instance"]=serde_json::json!({"version":1,"source_sha256":source_sha,"endpoint":endpoint});
        let bytes=serde_json::to_vec(&settings)?;
        crate::private_state::atomic_new(&root,&name,&bytes)?;bytes
    };
    let saved:serde_json::Value=serde_json::from_slice(&bytes)?;
    let endpoint=saved["local_ai_instance"]["endpoint"].as_str().ok_or(NativeRuntimeProfileError::Binding("search instance endpoint"))?.to_owned();
    if saved["local_ai_instance"]["source_sha256"]!=serde_json::json!(source_sha){return Err(NativeRuntimeProfileError::Binding("search instance source"));}
    for address in [&endpoint,saved["upstream"].as_str().ok_or(NativeRuntimeProfileError::Binding("search upstream"))?] {
        let address:std::net::SocketAddr=address.trim_start_matches("http://").trim_end_matches('/').parse().map_err(|_|NativeRuntimeProfileError::Binding("search loopback address"))?;
        if !address.ip().is_loopback()||address.port()==0{return Err(NativeRuntimeProfileError::Binding("search loopback address"));}
        used.insert(address.port());
    }
    Ok(Some((endpoint,path,Sha256Digest::hash(&bytes))))
}

fn bind_research_profiles(r: &mut NativeResearchInput, private: &Path, session: SessionId) -> Result<()> {
    #[cfg(windows)]
    if let Some((endpoint,path,sha))=independent_native_search(&r.search_service.settings_path,r.search_service.settings_sha256,private)? {
        r.search_endpoint=endpoint.clone();r.search_service.endpoint=endpoint;
        r.search_service.settings_path=path;r.search_service.settings_sha256=sha;
    }
    r.model_config.session_id = session;
    r.pdf.scratch_root_or_native_bind(private);
    if let Some(youtube) = &mut r.youtube {
        youtube.scratch_root = private.join("youtube-scratch");
    }
    Ok(())
}
trait BindPdfScratch {
    fn scratch_root_or_native_bind(&mut self, private: &Path);
}
#[cfg(windows)]
impl BindPdfScratch for PdfProfile {
    fn scratch_root_or_native_bind(&mut self, private: &Path) {
        self.scratch_root = private.join("pdf-scratch");
    }
}
#[cfg(target_os = "linux")]
impl BindPdfScratch for PdfProfile {
    fn scratch_root_or_native_bind(&mut self, _private: &Path) {
        // Linux Poppler's process profile/runtime root are the retained adapter
        // identity, not a native Windows scratch directory. Preserve it exactly.
    }
}

fn verify_request_binding(
    host: &str,
    selected: &NativeSelectedProfile,
    request: &NativeRuntimeProfileRequest<'_>,
) -> Result<()> {
    if !request.selected_profile.same_identity(selected)
        || request.context.host_id() != host
        || !request.model_session_id.is_v7()
        || request.assembled_at_ms < 0
        || request.project_observed_at.is_empty()
    {
        return Err(NativeRuntimeProfileError::Binding(
            "selected host/chat/profile",
        ));
    }
    request
        .context
        .verify_roots()
        .map_err(|_| NativeRuntimeProfileError::Binding("selected execution roots"))?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cumulative_agent_session::CumulativeAgentSessionScope,
        execution_context::DesktopProjectTarget,
    };
    use local_ai_core::{OwnerId, PlanId, PlanNodeId, ProjectId, TaskId, WorkbenchId};
    use serde_json::json;
    #[test]
    fn serializable_mirrors_keep_download_and_draft_contract_bytes() {
        let draft = DraftLimits {
            max_chunk_bytes: 120,
            max_recovered_chunk_bytes: 130,
            max_draft_bytes: 1000,
            max_inspect_bytes: 99,
            replay_conflict_prefix_bytes: 12,
        };
        let bytes = serde_json::to_vec(&draft).unwrap();
        let rebuilt: DraftLimitsInput = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&rebuilt.build().unwrap()).unwrap(),
            bytes
        );
        let download = DownloadProfile {
            version: 1,
            quarantine_root: PathBuf::from("quarantine"),
            allowed_domains: vec!["example.com".into()],
            maximum_artifact_bytes: 900,
            maximum_redirects: 2,
            maximum_header_bytes: 70,
            dns_timeout_ms: 11,
            connect_timeout_ms: 12,
            response_timeout_ms: 13,
            body_timeout_ms: 14,
            total_timeout_ms: 15,
            checkpoint_interval_bytes: 40,
        };
        let bytes = serde_json::to_vec(&download).unwrap();
        let rebuilt: DownloadProfileInput = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&rebuilt.build().unwrap()).unwrap(),
            bytes
        );
        let mut unknown = serde_json::to_value(&download).unwrap();
        unknown["silent_new_behavior"] = json!(true);
        assert!(serde_json::from_value::<DownloadProfileInput>(unknown).is_err());
    }
    #[test]
    fn mirrors_preserve_browser_config_and_os_specific_fields() {
        let pin = Sha256Digest::hash(b"fixture pin; no launch");
        let value = json!({"control_environment":{},"python_executable":"python","expected_python_sha256":pin,"adapter_script":"adapter.py","expected_adapter_script_sha256":pin,"browser_executable":"chromium","runtime_state_root":"browser/state","download_staging_root":"browser/downloads","maximum_line_bytes":123,"maximum_screenshot_bytes":321,"startup_timeout_ms":100,"scope_control_timeout_ms":20});
        #[cfg(target_os = "linux")]
        let value = {
            let mut value = value;
            for name in ["setpriv", "systemd_run", "systemctl"] {
                value[format!("{name}_executable")] = json!(name);
                value[format!("expected_{name}_sha256")] = json!(pin);
            }
            value
        };
        let input: PlaywrightProcessConfigInput = serde_json::from_value(value).unwrap();
        let actual = input.clone().build().unwrap();
        assert_eq!(
            serde_json::to_vec(&input).unwrap(),
            serde_json::to_vec(&actual).unwrap()
        );
        #[cfg(windows)]
        assert!(
            serde_json::to_value(&input)
                .unwrap()
                .get("setpriv_executable")
                .is_none()
        );
    }
    #[test]
    fn selected_profile_hash_is_checked_without_rewriting_and_rejects_changed_bytes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("selected.json");
        let bytes = b"{ \"id\": \"accepted\", \"cache\": \"adaptive\" }\n";
        std::fs::write(&path, bytes).unwrap();
        let selected = NativeSelectedProfile {
            id: "accepted".into(),
            manifest_sha256: Sha256Digest::hash(bytes),
            manifest_path: path.clone(),
        };
        verify_selected_profile(&selected).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::write(path, b"changed").unwrap();
        assert!(verify_selected_profile(&selected).is_err());
    }
    #[test]
    fn wrong_execution_host_is_rejected_and_semantic_ids_may_share_uuid_bytes() {
        let state = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let cid = ConversationId::new();
        let session: CumulativeAgentSessionScope = CumulativeAgentSessionScope {
            owner_id: OwnerId::new(),
            workbench_id: WorkbenchId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
        };
        let context = DesktopExecutionContext::new(
            "owner-host".into(),
            "D1".into(),
            cid,
            session,
            DesktopProjectTarget::General {
                index_id: ProjectId::new(),
                working_directory: project.path().to_path_buf(),
            },
            state.path(),
        )
        .unwrap();
        let selected = NativeSelectedProfile {
            id: "accepted".into(),
            manifest_sha256: Sha256Digest::hash(b"selected"),
            manifest_path: state.path().join("selected.json"),
        };
        let model_session_id: SessionId = serde_json::from_value(json!(cid)).unwrap();
        let request = NativeRuntimeProfileRequest {
            context: &context,
            owner_access: NativeOwnerAccess::Full,
            model_session_id,
            selected_profile: &selected,
            behavior_profile: &selected,
            assembled_at_ms: 1,
            project_observed_at: "2026-12-02",
        };
        verify_request_binding("owner-host", &selected, &request).unwrap();
        assert!(verify_request_binding("inference-pod", &selected, &request).is_err());
        assert!(!context.paths().root().exists());
        assert_eq!(std::fs::read_dir(project.path()).unwrap().count(), 0);
    }
    #[test]
    fn profile_read_has_a_real_byte_bound() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("profile.json");
        std::fs::write(&file, b"12345").unwrap();
        assert!(read_bounded_file(&file, 4).is_err());
        assert_eq!(read_bounded_file(&file, 5).unwrap(), b"12345");
        assert!(read_bounded_file(root.path(), 5).is_err());
    }
}

fn retain_selected_profile(
    profile: &NativeSelectedProfile,
    evidence: &EvidenceStore,
) -> Result<()> {
    verify_selected_profile(profile)?;
    let bytes = read_bounded_file(&profile.manifest_path, 16 * 1024 * 1024)?;
    if evidence.put_bytes(&bytes)?.sha256 != profile.manifest_sha256 {
        return Err(NativeRuntimeProfileError::Binding(
            "profile changed while retaining",
        ));
    }
    Ok(())
}
pub(crate) fn supporting_evidence_bytes(
    proof: &NativeSupportingEvidence,
    evidence: &EvidenceStore,
) -> Result<Vec<u8>> {
    // Supporting source/tests are historical evidence, not executable inputs.
    // Once published, read the immutable content-addressed snapshot rather than
    // tying accepted evidence to a mutable development checkout. Executable,
    // template, model and selected-profile pins retain their separate live checks.
    match std::fs::symlink_metadata(evidence.object_path(proof.sha256)) {
        Ok(metadata) => Ok(evidence.read_verified(proof.sha256, metadata.len(), 16 * 1024 * 1024)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let bytes = read_bounded_file(&proof.path, 16 * 1024 * 1024)?;
            if Sha256Digest::hash(&bytes) != proof.sha256 {
                return Err(NativeRuntimeProfileError::Binding("supporting evidence bytes"));
            }
            evidence.put_bytes(&bytes)?;
            Ok(bytes)
        }
        Err(error) => Err(error.into()),
    }
}
fn retain_supporting_evidence(
    proofs: &[NativeSupportingEvidence],
    evidence: &EvidenceStore,
) -> Result<()> {
    if proofs.len() > 256 {
        return Err(NativeRuntimeProfileError::Binding(
            "supporting evidence count",
        ));
    }
    let mut total = 0_u64;
    for proof in proofs {
        let bytes = supporting_evidence_bytes(proof, evidence)?;
        total += bytes.len() as u64;
        if total > 64 * 1024 * 1024 {
            return Err(NativeRuntimeProfileError::Binding(
                "supporting evidence total bytes",
            ));
        }
    }
    Ok(())
}
impl NativeRuntimeIdentityInputs {
    /// This verifies real retained material exists, not that its presence alone
    /// proves full qualification. Its exact component scope remains readable.
    fn verify_qualification_evidence(&self, evidence: &EvidenceStore) -> Result<()> {
        for identity in [
            &self.artifact_download,
            &self.artifact_import,
            &self.browser,
            &self.credentials,
            &self.drafts,
            &self.filesystem,
            &self.mcp_documents,
            &self.process_durable_jobs,
            &self.process_immediate,
            &self.project,
            &self.public_research.identity,
            &self.terminal_durable,
            &self.workspace_git,
        ] {
            if identity.qualification == QualificationState::Qualified {
                let sha = identity.qualification_evidence_sha256.ok_or(
                    NativeRuntimeProfileError::Binding("qualified component evidence absent"),
                )?;
                evidence.verify(sha)?;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod provenance_tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn independent_search_bindings_keep_ports_and_browser_state_separate() {
        let temp=tempfile::tempdir().unwrap();let base=temp.path().canonicalize().unwrap();
        let source=base.join("search.json");
        std::fs::write(&source,br#"{"native_backend":{"browser_root":"shared-read-only-browser"},"upstream":"http://127.0.0.1:64706","raw_root":"original"}"#).unwrap();
        let sha=Sha256Digest::hash(&std::fs::read(&source).unwrap());
        let mut ports=std::collections::BTreeSet::new();let mut instances=Vec::new();
        for id in ["M4","W4","W5"] {
            let chat=base.join(id);local_ai_host::private_fs::create_directory(&chat).unwrap();
            let first=independent_native_search(&source,sha,&chat).unwrap().unwrap();
            assert_eq!(Some(first.clone()),independent_native_search(&source,sha,&chat).unwrap());
            let saved:serde_json::Value=serde_json::from_slice(&std::fs::read(&first.1).unwrap()).unwrap();
            for endpoint in [&first.0,saved["upstream"].as_str().unwrap()] {
                let address:std::net::SocketAddr=endpoint.trim_start_matches("http://").trim_end_matches('/').parse().unwrap();
                assert!(ports.insert(address.port()));
                // Preparing an instance starts neither listener nor browser.
                assert!(std::net::TcpListener::bind(address).is_ok());
            }
            let cache=Path::new(saved["native_backend"]["cache_root"].as_str().unwrap());
            assert!(cache.starts_with(&chat));assert!(!cache.exists());
            assert_eq!(saved["native_backend"]["browser_root"],"shared-read-only-browser");
            instances.push(first.1);
        }
        assert_eq!(ports.len(),6);assert_eq!(instances.len(),3);
    }
    #[test]
    fn profile_identity_ignores_locator_but_still_checks_real_bytes_and_id(){
        let temp=tempfile::tempdir().unwrap();let first=temp.path().join("behavior.json");let copy=temp.path().join("copy.json");
        std::fs::write(&first,b"accepted behavior").unwrap();std::fs::write(&copy,b"accepted behavior").unwrap();
        let a=NativeSelectedProfile{id:"stable".into(),manifest_sha256:Sha256Digest::hash(b"accepted behavior"),manifest_path:first};
        let mut b=a.clone();b.manifest_path=copy;
        assert_ne!(a,b,"Location remains serialized provenance");assert!(a.same_identity(&b));
        verify_selected_profile(&a).unwrap();verify_selected_profile(&b).unwrap();
        std::fs::write(&b.manifest_path,b"different behavior").unwrap();assert!(verify_selected_profile(&b).is_err());
        b.manifest_sha256=Sha256Digest::hash(b"different behavior");assert!(!a.same_identity(&b));
        b.manifest_sha256=a.manifest_sha256;b.id="other".into();assert!(!a.same_identity(&b));
    }
    #[cfg(windows)]
    #[test]
    fn saved_limited_label_uses_full_before_supported_access_check(){
        assert_eq!(effective_owner_access(NativeOwnerAccess::Limited),NativeOwnerAccess::Full);
        assert!(supports_owner_access(&[NativeOwnerAccess::Full],NativeOwnerAccess::Limited));
        assert!(supports_owner_access(&[NativeOwnerAccess::Limited],NativeOwnerAccess::Full));
        let historical:NativeOwnerAccess=serde_json::from_str("\"limited\"").unwrap();assert_eq!(historical,NativeOwnerAccess::Limited);
    }
    #[test]
    fn supporting_proof_freezes_history_without_accepting_changed_first_import() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let path = temp.path().join("component-result.json");
        let bytes =
            br#"{"scope":"component only","result":"passed","full_platform_qualified":false}"#;
        std::fs::write(&path, bytes).unwrap();
        let sha = Sha256Digest::hash(bytes);
        let proof = NativeSupportingEvidence {
            path: path.clone(),
            sha256: sha,
        };
        retain_supporting_evidence(&[proof.clone()], &evidence).unwrap();
        let retained = evidence.verify(sha).unwrap();
        assert_eq!(
            evidence.read_verified(sha, retained.bytes, 1024).unwrap(),
            bytes
        );
        std::fs::write(path, b"changed").unwrap();
        retain_supporting_evidence(&[proof.clone()], &evidence).unwrap();
        let fresh = EvidenceStore::open(temp.path().join("fresh-evidence")).unwrap();
        assert!(retain_supporting_evidence(&[proof.clone()], &fresh).is_err());
        std::fs::write(evidence.object_path(sha), b"corrupt retained evidence").unwrap();
        assert!(retain_supporting_evidence(&[proof], &evidence).is_err());
        std::fs::write(evidence.object_path(sha), bytes).unwrap();
        assert_eq!(
            evidence.read_verified(sha, retained.bytes, 1024).unwrap(),
            bytes
        );
    }
    #[test]
    fn model_and_behavior_pins_remain_independent_and_both_retained() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let model = temp.path().join("model.json");
        let behavior = temp.path().join("behavior.json");
        std::fs::write(&model, b"model artifact/profile").unwrap();
        std::fs::write(&behavior, b"accepted compact/cache profile").unwrap();
        let model = NativeSelectedProfile {
            id: "model".into(),
            manifest_sha256: Sha256Digest::hash(b"model artifact/profile"),
            manifest_path: model,
        };
        let behavior = NativeSelectedProfile {
            id: "behavior".into(),
            manifest_sha256: Sha256Digest::hash(b"accepted compact/cache profile"),
            manifest_path: behavior,
        };
        retain_selected_profile(&model, &evidence).unwrap();
        retain_selected_profile(&behavior, &evidence).unwrap();
        evidence.verify(model.manifest_sha256).unwrap();
        evidence.verify(behavior.manifest_sha256).unwrap();
        assert_ne!(model.manifest_sha256, behavior.manifest_sha256);
        std::fs::write(&behavior.manifest_path, b"changed cache").unwrap();
        verify_selected_profile(&model).unwrap();
        assert!(verify_selected_profile(&behavior).is_err());
    }
}

#[cfg(windows)]
fn apply_owner_access(tools: &mut NativeToolRuntimeInput, _selected: NativeOwnerAccess) {
    // Saved access labels are compatibility state, not OS sandbox selection.
    // Preserve them separately; existing file-tool contracts are unchanged.
    let mode = WindowsAccessMode::Full;
    tools.process_immediate.mode = mode;
    tools.process_durable.mode = mode;
    tools.terminal_durable.mode = mode;
    tools.mcp_process.mode = mode;
    tools.workspace_git.mode = mode;
}
#[cfg(target_os = "linux")]
fn apply_owner_access(_tools: &mut NativeToolRuntimeInput, _selected: NativeOwnerAccess) {
    // No Windows access field is added to original Linux profiles. Existing
    // retained workbench grants and sandbox configuration remain authoritative.
}
