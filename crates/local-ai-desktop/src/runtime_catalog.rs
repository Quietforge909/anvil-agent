//! Exact, fail-closed tool inventory for the cumulative production platform.

use local_ai_browser::{BrowserEngine, BrowserSessionManager, PlaywrightProcessEngine};
use local_ai_controller::{ActionObservation, ActionProposal, ActionReconciler, ToolExecutor};
use local_ai_core::{
    ActionAttemptId, ActionId, CapabilityGrant, FinishReason, IncompleteToolCall,
    Sha256Digest, ToolCallProposal, ToolSchemaLimits,
};
use local_ai_project::{
    ProjectCatalog, ProjectCatalogError, ProjectRetriever, ProjectSourceError, RetrievalError,
    TaskProjectMap, TaskProjectPathState,
};
use local_ai_research::{
    AddressResolver, ResearchArtifactGroundingSource, ResearchSessionCapability,
};
use local_ai_store::{DraftRecord, EvidenceStore};
use local_ai_tools::{
    ArtifactImportManager, ArtifactImportToolExecutor, ArtifactImportToolIdentity,
    BROWSER_ACTION_TOOL, BROWSER_CAPTURE_TOOL, BROWSER_CLICK_TOOL, BROWSER_NAVIGATE_TOOL,
    BROWSER_SESSION_CLOSE_TOOL, BROWSER_SESSION_START_TOOL, BrowserActionToolExecutor,
    BrowserCloseToolExecutor, BrowserSemanticToolExecutor, BrowserStartToolExecutor,
    BrowserToolExecutorError, BrowserToolIdentity, CredentialToolExecutor,
    CredentialToolIdentity, DownloadManager, DownloadToolExecutor, DownloadToolIdentity,
    DownloadTransport, DraftManager, DraftManagerError, DraftToolExecutor, DraftToolExecutorError,
    DraftToolIdentity, FilesystemToolExecutor,
    FilesystemToolExecutorError, FilesystemToolIdentity, GitWorkspaceManager,
    NativeMcpStdioClient, NativeProjectFilesystem as RuntimeProjectFilesystem, McpStdioProfile, McpToolExecutor, McpToolIdentity,
    PinnedToolAttempt, ProjectPath,
    ProjectToolExecutor, ProjectToolIdentity, ResearchToolExecutor,
    ResearchToolIdentity, ResearchToolService, ToolCatalog, ToolName,
    ToolRegistration, ValidatedCandidateBundle, WORKSPACE_CANDIDATE_ATTEST_TOOL,
    WORKSPACE_CANDIDATE_CREATE_TOOL, WORKSPACE_CANDIDATE_PROMOTE_TOOL,
    WORKSPACE_CANDIDATE_SEAL_TOOL, WorkspaceAttestToolExecutor, WorkspacePromoteToolExecutor,
    WorkspaceSealToolExecutor, WorkspaceToolExecutor, WorkspaceToolExecutorError,
    WorkspaceToolIdentity, artifact_import_tool_registration, browser_tool_registrations,
    credential_tool_registrations, download_tool_registration, draft_tool_registrations,
    filesystem_tool_registrations, project_tool_registrations,
    research_tool_registrations, workspace_attest_tool_registration,
    workspace_promote_tool_registration, workspace_seal_tool_registration,
    workspace_tool_registration,
};
use local_ai_tools::process::ProcessToolIdentity;
#[cfg(target_os = "linux")]
use local_ai_tools::{LinuxProcessRunner, ProcessSandboxProfile,
    LinuxDurableProcessManager as RuntimeProcessManager,
    LinuxDurableTerminalManager as RuntimeTerminalManager,
    DurableProcessRunToolExecutor as RuntimeProcessRunToolExecutor,
    durable_process_job_tool_registrations,durable_terminal_tool_registrations,process_tool_registration};
#[cfg(windows)]
use local_ai_tools::process::native_windows::{WindowsProcessManager as RuntimeProcessManager,
    WindowsDurableTerminalManager as RuntimeTerminalManager,
    tools::NativeProcessToolExecutor as RuntimeProcessRunToolExecutor};
#[cfg(windows)]
#[path = "runtime_catalog_windows.rs"]
mod windows;
#[cfg(windows)]
use windows::{durable_process_job_tool_registrations,durable_terminal_tool_registrations,process_tool_registration};

#[cfg(test)]
use local_ai_core::{CapabilityName, RetrySafety};
#[cfg(test)]
use local_ai_tools::{CatalogError, EffectClass, QualificationState, ToolHealthState};
use local_ai_vault::CredentialVault;
pub use crate::cumulative_catalog::{MCP_DOCUMENT_TOOLS, validate_policy, REQUIRED_FAMILIES, CumulativeToolFamily, CumulativeCapabilityArea, CumulativeToolCapabilityEntry, CumulativeToolCatalogPolicy, CumulativeToolFamilyRegistration, CumulativeRuntimeComponentBinding, CumulativeToolRuntimeBindings, CumulativeToolCatalogReceipt, CumulativeToolCatalog, CumulativeToolActionContract, CumulativeToolCatalogError, build_cumulative_tool_catalog, preferred_entry_action_names, controller_owned_model_hidden_action, expected_names};
#[cfg(test)]
trait CumulativeCatalogTestRecommendations {
    fn recommended_plan_actions(&self, area:CumulativeCapabilityArea, outcome:&str, maximum:usize)
        -> Result<Vec<ToolName>,CumulativeToolCatalogError>;
}
#[cfg(test)]
impl CumulativeCatalogTestRecommendations for CumulativeToolCatalog {
    fn recommended_plan_actions(
        &self,
        area: CumulativeCapabilityArea,
        outcome: &str,
        maximum: usize,
    ) -> Result<Vec<ToolName>, CumulativeToolCatalogError> {
        if outcome.trim().is_empty() || maximum == 0 || maximum > 2 {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "plan action recommendation bounds",
            ));
        }
        // The cumulative coding architecture is a durable draft transaction:
        // no draft -> begin, open draft -> append/commit. Keep that multi-turn
        // route stable instead of letting generic text relevance rank abandon
        // or rebase ahead of productive actions.
        if area == CumulativeCapabilityArea::Code {
            let names = preferred_entry_action_names(area)
                .iter()
                .filter_map(|raw| ToolName::parse(*raw).ok())
                .filter(|name| self.receipt().capability_index.contains_key(name))
                .take(maximum)
                .collect::<Vec<_>>();
            if !names.is_empty() {
                return Ok(names);
            }
        }
        // A plan route is resolved before a process handle exists. Prefer
        // entry actions for `run`; status and cancellation remain qualified
        // actions, but selecting either without a retained handle is an
        // impossible first move. Immediate execution is the ordinary coding
        // check, while a durable job is the resumable long-running option.
        if matches!(
            area,
            CumulativeCapabilityArea::Run | CumulativeCapabilityArea::Git
        ) {
            let names = preferred_entry_action_names(area)
                .iter()
                .filter_map(|raw| ToolName::parse(*raw).ok())
                .filter(|name| self.receipt().capability_index.contains_key(name))
                .take(maximum)
                .collect::<Vec<_>>();
            if !names.is_empty() {
                return Ok(names);
            }
        }
        let request = local_ai_tools::ToolSearchRequest {
            query: outcome.into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };
        let mut names = self
            .catalog()
            .search_matching_names(&request, |name| {
                self.receipt()
                    .capability_index
                    .get(name)
                    .is_some_and(|entry| entry.area == area)
            })?
            .matches
            .into_iter()
            .map(|matched| matched.tool.descriptor.name)
            .take(maximum)
            .collect::<Vec<_>>();
        if names.is_empty() {
            names.extend(
                self.receipt()
                    .capability_index
                    .iter()
                    .filter(|(_, entry)| entry.area == area)
                    .map(|(name, _)| name.clone())
                    .take(maximum),
            );
        }
        Ok(names)
    }
}

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

fn session_task_project_map(
    project: &ProjectCatalog,
    observed_at: &str,
    query: &str,
    token_budget: usize,
    max_entries: usize,
    path_states: &[TaskProjectPathState],
    expected_paths: &[String],
) -> Result<(TaskProjectMap, String), RetrievalError> {
    // A running job/terminal can mutate files after its start receipt. Refresh
    // at the next model-turn boundary, without certifying a completed action.
    let mut live = ProjectCatalog::open(
        project.state_path(),
        project.project_id(),
        project.project_root(),
        project.limits(),
        observed_at,
    )?;
    for attempt in 0..3 {
        let outcome = (|| {
            {
                let _timer = crate::cumulative_phase_timing::PhaseTimer::new(
                    "project_catalog_refresh", project.project_id(),
                );
                live.refresh(observed_at)?;
            }
            let _timer = crate::cumulative_phase_timing::PhaseTimer::new(
                "project_task_map", project.project_id(),
            );
            ProjectRetriever::new(&live).compile_observed_task_project_map(
                query,
                token_budget,
                max_entries,
                path_states,
                expected_paths,
            )
        })();
        match outcome {
            Err(RetrievalError::Catalog(ProjectCatalogError::Source(
                ProjectSourceError::RevisionChanged { .. } | ProjectSourceError::UnstableWorkspace,
            ))) if attempt < 2 => {}
            other => return other,
        }
    }
    Err(ProjectCatalogError::ContextStale.into())
}
// Reopen only the observation store; preserve the concrete project/root binding.
fn refresh_project_observation(
    project: &ProjectCatalog,
    observed_at: &str,
) -> Result<(), ProjectCatalogError> {
    let mut live = ProjectCatalog::open(
        project.state_path(), project.project_id(), project.project_root(),
        project.limits(), observed_at,
    )?;
    live.refresh(observed_at)?;
    Ok(())
}

const DRAFT_OVERLAY_RECEIPT: &str = "draft-overlay.json";

pub(crate) use local_ai_tools::process::execution_overlay::DraftExecutionOverlayReceipt as CumulativeDraftOverlayReceipt;

/// Exact qualified identities supplied by the concrete production runtimes.
#[derive(Clone)]
pub struct CumulativeToolRuntimeIdentities {
    pub artifact_download: DownloadToolIdentity,
    pub artifact_import: ArtifactImportToolIdentity,
    pub browser: BrowserToolIdentity,
    pub credentials: CredentialToolIdentity,
    pub drafts: DraftToolIdentity,
    pub filesystem: FilesystemToolIdentity,
    pub mcp_documents: McpToolIdentity,
    pub process_durable_jobs: ProcessToolIdentity,
    pub process_immediate: ProcessToolIdentity,
    pub project: ProjectToolIdentity,
    pub public_research: ResearchToolIdentity,
    pub terminal_durable: ProcessToolIdentity,
    pub workspace_git: WorkspaceToolIdentity,
}

/// Complete live manager set behind one cumulative runtime session.
///
/// Even families whose schema is independent of manager configuration are
/// mandatory here. This prevents a complete-looking catalog from being built
/// while its credential, draft, filesystem, project, or research executor is
/// absent. Mutable managers remain exclusively borrowed for the full session.
pub struct CumulativeToolRuntimeSources<'a, 'state, R, T, E, S: ?Sized> {
    pub artifact_download: &'a DownloadManager<R, T>,
    pub artifact_import: &'a ArtifactImportManager<'state>,
    pub browser: &'a mut BrowserSessionManager<'state, E>,
    pub credentials: &'a mut CredentialVault,
    pub drafts: &'a mut DraftManager<'state>,
    pub filesystem: &'a RuntimeProjectFilesystem,
    pub process_durable_jobs: &'a RuntimeProcessManager,
    #[cfg(target_os = "linux")]
    pub process_immediate: &'a LinuxProcessRunner<'state>,
    #[cfg(windows)]
    pub process_immediate: &'a RuntimeProcessManager,
    pub process_immediate_durable: &'a RuntimeProcessManager,
    pub project: &'a ProjectCatalog,
    pub public_research: &'a S,
    pub terminal_durable: &'a RuntimeTerminalManager,
    pub workspace_git: &'a GitWorkspaceManager<'state>,
    pub mcp_documents: &'a NativeMcpStdioClient,
}

/// A complete catalog and the concrete executors that make every advertised
/// operation live. The session, not a detached catalog, is the production unit
/// passed toward model selection and action dispatch.
pub struct CumulativeToolRuntimeSession<'a, 'state, R, T, E, S: ?Sized> {
    catalog: CumulativeToolCatalog,
    runtime_profile_evidence_sha256: Sha256Digest,
    identities: Box<CumulativeToolRuntimeIdentities>,
    schema_limits: ToolSchemaLimits,
    bindings: CumulativeToolRuntimeBindings,
    sources: CumulativeToolRuntimeSources<'a, 'state, R, T, E, S>,
    attachment_inputs: AttachmentInputs,
    source_discovery: local_ai_tools::source_discovery::SourceDiscoveryBinding,
    document_references: local_ai_research::DocumentReferenceBinding,
}

/// Explicit native sessions never consult another chat's attachment settings.
/// The environment variant exists only for unchanged legacy runner bootstrap.
#[derive(Clone, Debug)]
pub enum AttachmentInputs {
    LegacyEnvironment,
    Disabled,
    SelectedRoot(PathBuf),
}

fn observe_browser_resources(
    browsers: Vec<local_ai_browser::BrowserSessionAvailability>,
    availability: &mut local_ai_core::tool_owned_state::ToolResourceAvailability,
    workers: &mut Vec<(String, Value)>,
) {
    use serde_json::json;
    let ids = browsers
        .iter()
        .map(|s| s.browser_session_id.to_string())
        .collect::<Vec<_>>();
    let ready = browsers
        .iter()
        .filter(|s| !s.requires_reconciliation)
        .map(|s| s.browser_session_id.to_string())
        .collect::<Vec<_>>();
    for tool in ["browser.action", "browser.session.close"] {
        availability.targets(
            tool,
            "browser_session_id",
            ids.clone(),
            "Start a browser session first.",
        );
    }
    for tool in ["browser.capture", "browser.navigate"] {
        availability.targets(tool, "browser_session_id", ready.clone(),
        "No browser is ready for this action. Observe a recoverable session with browser.action command.kind=observe, or close it.");
    }
    let clickable = browsers.iter()
        .filter(|s| !s.requires_reconciliation && !s.refresh_requested && s.has_element_refs)
        .map(|s| s.browser_session_id.to_string()).collect();
    availability.targets("browser.click", "browser_session_id", clickable,
        "No current browser snapshot has usable element references. Navigate a blank page, or use browser.action command.kind=observe for fresh references.");
    for session in browsers {
        if !session.requires_reconciliation && !session.refresh_requested {
            availability.browser_snapshots.insert(session.browser_session_id.to_string(),session.current_snapshot_sha256);
        }
        let visible_alternative = session.headless && session.visible_mode_configured == Some(true)
            && session.access.as_ref().is_some_and(|access| matches!(access.state,
                local_ai_core::web_access::WebAccessState::AccessDenied | local_ai_core::web_access::WebAccessState::Challenge));
        if visible_alternative {
            for tool in ["browser.session.start", "browser.session.close"] {
                if !availability.recovery_tools.iter().any(|known|known==tool) { availability.recovery_tools.push(tool.into()); }
            }
        }
        let state = if session.refresh_requested && !session.requires_reconciliation {
            "observation_recommended"
        } else if !session.requires_reconciliation {
            "ready"
        } else if session.observation_recovery_allowed {
            "requires_observation"
        } else {
            "close_required"
        };
        workers.push((format!("browser:{}", session.browser_session_id), json!({
        "state":state, "recovery_action":if state=="ready" { None } else if matches!(state,"requires_observation"|"observation_recommended") { Some("observe") } else { Some("close") },
        "current_url":session.current_url, "page_id":session.page_id,
        "snapshot_sha256":session.current_snapshot_sha256,
        "has_element_refs":session.has_element_refs, "access":session.access,
        "headless":session.headless,"visible_mode_configured":session.visible_mode_configured,
        "mode_recovery_hint":if visible_alternative {Some("This headless session was blocked. A separate visible session (browser.session.start headless=false) is available as an alternative.")} else {None},
        })));
        if session.requires_reconciliation || session.refresh_requested {
            if (session.observation_recovery_allowed
                || (!session.requires_reconciliation && session.refresh_requested))
                && !availability
                    .recovery_tools
                    .iter()
                    .any(|s| s == "browser.action")
            {
                availability.recovery_tools.push("browser.action".into());
            }
            if !availability
                .recovery_tools
                .iter()
                .any(|s| s == "browser.session.close")
            {
                availability
                    .recovery_tools
                    .push("browser.session.close".into());
            }
        }
    }
}

pub(crate) struct CumulativeResourceObservation {
    pub availability: local_ai_core::tool_owned_state::ToolResourceAvailability,
    pub workers: Vec<(String, Value)>,
}

/// Mutation executor that owns a second checked connection to the exact
/// project catalog. The runtime's primary catalog remains immutably borrowed
/// by the draft revision provider, while this connection performs the
/// filesystem mutation ticket and refresh transaction against the same state.
pub(crate) struct CumulativeFilesystemMutationExecutor<'a> {
    draft_read: Box<dyn Fn(&serde_json::Value)->Result<serde_json::Value,String>+'a>,
    filesystem: &'a RuntimeProjectFilesystem,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    project: ProjectCatalog,
    observed_at: String,
    attachment_inputs: AttachmentInputs,
}

/// Draft executor that keeps the exact live task manager and a checked second
/// project-catalog connection behind the cumulative controller facade.
pub(crate) struct CumulativeDraftExecutor<'session, 'state> {
    manager: &'session mut DraftManager<'state>,
    evidence: &'session EvidenceStore,
    catalog: &'session ToolCatalog,
    attempt: PinnedToolAttempt,
    occurred_at_ms: i64,
    project: Option<ProjectCatalog>,
    observed_at: String,
    research_grounding_sources: Vec<ResearchArtifactGroundingSource>,
    research_audit_only: bool,
}

/// Exact browser executor selected from the still-live cumulative manager.
/// Keeping every operation behind one enum lets the controller use one
/// dispatch path without exposing the browser manager or credential vault.
pub(crate) enum CumulativeBrowserExecutor<'session, 'state, E> {
    Start(BrowserStartToolExecutor<'session, 'state, E>),
    Action(BrowserActionToolExecutor<'session, 'state, E>),
    Navigate(BrowserSemanticToolExecutor<'session, 'state, E>),
    Capture(BrowserSemanticToolExecutor<'session, 'state, E>),
    Click(BrowserSemanticToolExecutor<'session, 'state, E>),
    Close(BrowserCloseToolExecutor<'session, 'state, E>),
}

impl<E: BrowserEngine> ToolExecutor for CumulativeBrowserExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        match self {
            Self::Start(executor) => executor.execute(proposal),
            Self::Action(executor) => executor.execute(proposal),
            Self::Navigate(executor) | Self::Click(executor) | Self::Capture(executor) => {
                executor.execute(proposal)
            }
            Self::Close(executor) => executor.execute(proposal),
        }
    }
}

impl<E: BrowserEngine> ActionReconciler for CumulativeBrowserExecutor<'_, '_, E> {
    type Error = BrowserToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        match self {
            Self::Start(executor) => executor.reconcile(proposal),
            Self::Action(executor) => executor.reconcile(proposal),
            Self::Navigate(executor) | Self::Click(executor) | Self::Capture(executor) => {
                executor.reconcile(proposal)
            }
            Self::Close(executor) => executor.reconcile(proposal),
        }
    }
}

/// Exact Git-candidate executor selected from the still-live cumulative
/// manager. Promotion additionally carries the controller-validated evidence
/// bundle supplied by the platform boundary.
pub(crate) enum CumulativeWorkspaceGitExecutor<'session> {
    Create(WorkspaceToolExecutor<'session>),
    Seal(WorkspaceSealToolExecutor<'session>),
    Attest(WorkspaceAttestToolExecutor<'session>),
    Promote(WorkspacePromoteToolExecutor<'session>),
}

impl ToolExecutor for CumulativeWorkspaceGitExecutor<'_> {
    type Error = WorkspaceToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        match self {
            Self::Create(executor) => executor.execute(proposal),
            Self::Seal(executor) => executor.execute(proposal),
            Self::Attest(executor) => executor.execute(proposal),
            Self::Promote(executor) => executor.execute(proposal),
        }
    }
}

impl ToolExecutor for CumulativeDraftExecutor<'_, '_> {
    type Error = DraftToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if let Some(project) = &mut self.project {
            DraftToolExecutor::new_with_project_catalog(
                self.manager,
                self.evidence,
                self.catalog,
                self.attempt.clone(),
                self.occurred_at_ms,
                project,
                &self.observed_at,
            )
            .with_research_grounding_sources(&self.research_grounding_sources)
            .with_research_audit_only(self.research_audit_only)
            .execute(proposal)
        } else {
            DraftToolExecutor::new(
                self.manager,
                self.evidence,
                self.catalog,
                self.attempt.clone(),
                self.occurred_at_ms,
            )
            .with_research_grounding_sources(&self.research_grounding_sources)
            .with_research_audit_only(self.research_audit_only)
            .execute(proposal)
        }
    }
}

impl ActionReconciler for CumulativeDraftExecutor<'_, '_> {
    type Error = DraftToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if let Some(project) = &mut self.project {
            DraftToolExecutor::new_with_project_catalog(
                self.manager,
                self.evidence,
                self.catalog,
                self.attempt.clone(),
                self.occurred_at_ms,
                project,
                &self.observed_at,
            )
            .with_research_grounding_sources(&self.research_grounding_sources)
            .with_research_audit_only(self.research_audit_only)
            .reconcile(proposal)
        } else {
            DraftToolExecutor::new(
                self.manager,
                self.evidence,
                self.catalog,
                self.attempt.clone(),
                self.occurred_at_ms,
            )
            .with_research_grounding_sources(&self.research_grounding_sources)
            .with_research_audit_only(self.research_audit_only)
            .reconcile(proposal)
        }
    }
}

impl ToolExecutor for CumulativeFilesystemMutationExecutor<'_> {
    type Error = FilesystemToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if proposal.action_kind=="file.read" && proposal.input.get("write_id").is_some() {
            if proposal.action_id!=self.attempt.action_id || self.attempt.tool.descriptor.name.as_str()!="file.read" || !self.attempt.required_grants.contains(&proposal.required_grant){return Err(FilesystemToolExecutorError::AttemptMismatch)}
            self.catalog.validate_pinned_arguments(&self.attempt,&proposal.input)?;
            let (status,output)=match (self.draft_read)(&proposal.input){Ok(v)=>{self.catalog.validate_output(&self.attempt,&v)?;(local_ai_controller::ActionStatus::Passed,v)},Err(e)=>(local_ai_controller::ActionStatus::Failed,serde_json::json!({"error_code":"draft_read_failed","message":e,"workspace_mutated":false}))};
            let receipt=self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
            return Ok(ActionObservation{action_id:proposal.action_id,status,summary:"Read chat-scoped draft; no workspace changes".into(),output,evidence_sha256:Some(receipt.sha256)});
        }
        let read_path = match proposal.action_kind.as_str() {
            "file.read" => proposal.input["path"].as_str(),
            "file.list" => proposal.input["directory"].as_str(),
            _ => None,
        };
        if read_path.is_some_and(|path| {
            path.strip_prefix("attachments/")
                .and_then(|path| path.split('/').next())
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        }) {
            let root = match &self.attachment_inputs {
                AttachmentInputs::Disabled => None,
                AttachmentInputs::SelectedRoot(root) => Some(root.clone()),
                AttachmentInputs::LegacyEnvironment => {
                    if std::env::var("LOCAL_AI_DESKTOP_ATTACHMENTS").as_deref() == Ok("1") {
                        let run_root = std::env::var_os("LOCAL_AI_CUMULATIVE_GATE4_RUN_ROOT")
                            .map(PathBuf::from)
                            .ok_or(FilesystemToolExecutorError::AttemptMismatch)?;
                        let session = run_root.parent().filter(|path|path.is_absolute())
                            .ok_or(FilesystemToolExecutorError::AttemptMismatch)?;
                        let root = session.join("owner-inputs");
                        root.join("attachments").is_dir().then_some(root)
                    } else { None }
                }
            };
            if let Some(root) = root {
                let inputs = RuntimeProjectFilesystem::open(&root, 64 * 1024 * 1024, 64)?;
                // Uploaded inputs are outside the project mutation and refresh path.
                return FilesystemToolExecutor::new(
                    &inputs, self.evidence, self.catalog, self.attempt.clone(),
                ).execute(proposal);
            }
        }
        FilesystemToolExecutor::new_with_project_catalog(
            self.filesystem,
            self.evidence,
            self.catalog,
            self.attempt.clone(),
            &mut self.project,
            &self.observed_at,
        )
        .execute(proposal)
    }
}

impl ActionReconciler for CumulativeFilesystemMutationExecutor<'_> {
    type Error = FilesystemToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        FilesystemToolExecutor::new_with_project_catalog(
            self.filesystem,
            self.evidence,
            self.catalog,
            self.attempt.clone(),
            &mut self.project,
            &self.observed_at,
        )
        .reconcile(proposal)
    }
}

impl<'state, R, T, E, S: ?Sized> CumulativeToolRuntimeSession<'_, 'state, R, T, E, S> {
    pub fn with_document_references(mut self,binding:local_ai_research::DocumentReferenceBinding)->Self {
        self.document_references=binding;self
    }

    pub fn with_source_discovery(mut self, binding: local_ai_tools::source_discovery::SourceDiscoveryBinding) -> Self {
        self.source_discovery = binding;
        self
    }

    /// Bind this chat's already selected owner-inputs directory. None explicitly
    /// disables uploaded inputs; it does not restore legacy environment lookup.
    pub fn with_attachment_inputs(mut self, root: Option<PathBuf>) -> Result<Self, CumulativeToolCatalogError> {
        self.attachment_inputs = match root {
            Some(root) => {
                if !root.is_absolute() || !local_ai_host::is_canonical_path(&root)
                    .map_err(|_|CumulativeToolCatalogError::RuntimeWorkspaceMismatch)? {
                    return Err(CumulativeToolCatalogError::RuntimeWorkspaceMismatch);
                }
                AttachmentInputs::SelectedRoot(root)
            }
            None => AttachmentInputs::Disabled,
        };
        Ok(self)
    }

    #[must_use]
    pub const fn catalog(&self) -> &CumulativeToolCatalog {
        &self.catalog
    }

    #[must_use]
    pub const fn runtime_profile_evidence_sha256(&self) -> Sha256Digest {
        self.runtime_profile_evidence_sha256
    }

    /// Rebuild the dynamic catalog from the same still-borrowed concrete
    /// managers with a fresh health observation. The immutable runtime-profile
    /// receipt stays unchanged because no manager configuration, isolation
    /// boundary, or executor binding changes. This lets one work phase retain
    /// browser and MCP process state without weakening the catalog freshness
    /// gate between slow model turns.
    pub fn reobserve_catalog(
        &mut self,
        observed_at_ms: i64,
    ) -> Result<(), CumulativeToolCatalogError>
    where
        R: AddressResolver,
        T: DownloadTransport,
        E: BrowserEngine,
        S: ResearchToolService,
    {
        if observed_at_ms < self.catalog.receipt().assembled_at_ms {
            return Err(CumulativeToolCatalogError::InvalidAssemblyTime);
        }
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut identities = self.identities.as_ref().clone();
        reobserve_runtime_identities(&mut identities, observed_at_ms);
        let mut catalog = build_cumulative_tool_catalog_from_runtimes(
            &policy,
            &identities,
            &self.sources,
            observed_at_ms,
            self.schema_limits,
        )?;
        catalog.bind_runtime_profile_evidence(self.runtime_profile_evidence_sha256)?;
        *self.identities = identities;
        self.catalog = catalog;
        Ok(())
    }

    /// Return the live isolated document MCP process identity without exposing
    /// its executor or permitting dispatch outside the cumulative controller.
    #[must_use]
    pub fn mcp_documents_process_id(&self) -> u32 {
        self.sources.mcp_documents.process_id()
    }

    /// Return the exact normalized profiles needed to restart the admitted
    /// document MCP service after an independently observed process loss.
    /// Callers must not reconstruct the process profile because its workspace
    /// and draft-overlay bindings are controller-owned runtime state.
    #[must_use]
    #[cfg(target_os = "linux")]
    pub fn mcp_documents_restart_profiles(&self) -> (&ProcessSandboxProfile, &McpStdioProfile) {
        (
            self.sources.process_immediate.profile(),
            self.sources.mcp_documents.profile(),
        )
    }

    #[cfg(windows)]
    #[must_use]
    pub fn mcp_documents_restart_profiles(&self) -> (&local_ai_tools::process::WindowsMcpProcessProfile, &McpStdioProfile) {
        (self.sources.mcp_documents.native_process_profile(),self.sources.mcp_documents.profile())
    }

    /// Preserve the native Limited authority/scratch binding; profile data
    /// alone must never be interpreted as a new scoped launch capability.
    #[cfg(windows)]
    pub fn mcp_documents_restart_runner(&self)->Result<(local_ai_tools::process::WindowsMcpProcessRunner,McpStdioProfile),local_ai_tools::process::McpBridgeError> {
        Ok((self.sources.mcp_documents.native_process_runner()?,self.sources.mcp_documents.profile().clone()))
    }

    /// Borrow the complete catalog, public-research descriptor, and credential
    /// vault together for the controller-owned launched-parent research path.
    /// No individual accessor exposes the vault beyond this live runtime.
    pub(crate) fn hosted_research_parts(
        &mut self,
    ) -> (
        &CumulativeToolCatalog,
        &mut CredentialVault,
        &S,
        CumulativeRuntimeComponentBinding,
    ) {
        (
            &self.catalog,
            &mut *self.sources.credentials,
            self.sources.public_research,
            self.bindings.public_research,
        )
    }

    /// Borrow the complete catalog and public-research descriptor without
    /// exposing the credential vault. This is the locality-safe composition
    /// boundary for a resident/offline research model.
    pub(crate) fn research_parts(
        &self,
    ) -> (
        &CumulativeToolCatalog,
        &S,
        CumulativeRuntimeComponentBinding,
    ) {
        (
            &self.catalog,
            self.sources.public_research,
            self.bindings.public_research,
        )
    }

    /// Pin one action to both its exact tool contract and the complete live
    /// runtime profile. Calling the underlying schema catalog directly creates
    /// only a component pin and is not accepted by cumulative dispatch.
    pub fn pin_attempt(
        &self,
        name: &ToolName,
        action_id: ActionId,
        arguments: &Value,
        required_grants: Vec<CapabilityGrant>,
    ) -> Result<PinnedToolAttempt, CumulativeToolCatalogError> {
        let binding = self
            .bindings
            .for_tool(name)
            .ok_or(CumulativeToolCatalogError::RuntimeProfileMismatch)?;
        let mut attempt = self.catalog.catalog().pin_attempt(
            self.catalog.receipt().catalog_revision,
            name,
            action_id,
            arguments,
            required_grants,
            binding.configuration_sha256,
            binding.isolation_profile_sha256,
        )?;
        attempt.runtime_profile_evidence_sha256 = Some(self.runtime_profile_evidence_sha256);
        Ok(attempt)
    }

    /// Reject a detached/component-only pin before it reaches an executor.
    pub fn verify_attempt_runtime(
        &self,
        attempt: &PinnedToolAttempt,
    ) -> Result<(), CumulativeToolCatalogError> {
        let binding = self
            .bindings
            .for_tool(&attempt.tool.descriptor.name)
            .ok_or(CumulativeToolCatalogError::RuntimeProfileMismatch)?;
        if attempt.runtime_profile_evidence_sha256 != Some(self.runtime_profile_evidence_sha256)
            || attempt.catalog_revision != self.catalog.receipt().catalog_revision
            || attempt.configuration_sha256 != binding.configuration_sha256
            || attempt.isolation_profile_sha256 != binding.isolation_profile_sha256
        {
            return Err(CumulativeToolCatalogError::RuntimeProfileMismatch);
        }
        Ok(())
    }

    /// Project the task bound to the live draft manager without exposing a
    /// manager that could bypass the cumulative controller boundary.
    #[must_use]
    pub const fn draft_task_id(&self) -> local_ai_core::TaskId {
        self.sources.drafts.task_id()
    }

    #[must_use]
    pub(crate) fn draft_root(&self) -> &std::path::Path {
        self.sources.drafts.filesystem_root()
    }

    pub(crate) fn open_drafts(&self) -> Result<Vec<DraftRecord>, DraftManagerError> {
        self.sources.drafts.open_drafts()
    }

    pub(crate) fn draft_editor_content(
        &self,
        draft: &DraftRecord,
        maximum_bytes: usize,
    ) -> Result<Option<String>, DraftManagerError> {
        if draft.accepted_bytes == 0 || maximum_bytes == 0 {
            return Ok(None);
        }
        let text = self.sources.drafts.read_open_draft_text(draft.draft_id)?;
        if text.len() <= maximum_bytes {
            return Ok(Some(text));
        }
        let mut start = text.len().saturating_sub(maximum_bytes);
        while start < text.len() && !text.is_char_boundary(start) {
            start = start.saturating_add(1);
        }
        Ok(Some(text[start..].to_owned()))
    }

    /// Materialize the current indexed candidate plus every open draft into
    /// one action-specific execution workspace. The original candidate is
    /// never changed. A replay reuses only the exact retained identity for the
    /// same action attempt; different process calls never share mutable bytes.
    #[allow(clippy::too_many_lines)] // Keep snapshot, draft, publication, and replay checks in one ordered boundary.
    pub(crate) fn materialize_draft_overlay(
        &self,
        evidence: &EvidenceStore,
        overlays_root: &Path,
        action_attempt_id: ActionAttemptId,
        created_at_ms: i64,
    ) -> Result<Option<(CumulativeDraftOverlayReceipt, Sha256Digest)>, CumulativeToolCatalogError>
    {
        let mut drafts = self.sources.drafts.open_drafts()?;
        if drafts.is_empty() {
            return Ok(None);
        }
        if created_at_ms < 0 || !action_attempt_id.is_v7() {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        drafts.sort_by_key(|draft| (draft.path.clone(), draft.draft_id));
        if drafts.windows(2).any(|pair| pair[0].path == pair[1].path) {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        let snapshot = self
            .sources
            .project
            .current_snapshot()?
            .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
        validate_overlay_draft_preimages(
            self.sources.filesystem,
            &drafts,
            self.sources.drafts.task_id(),
        )?;
        let overlay_identity_sha256 = digest_json(&(
            "local-ai-draft-overlay-v1",
            action_attempt_id,
            snapshot.snapshot_sha256,
            snapshot.workspace_revision,
            &drafts,
        ))?;
        validate_overlay_root(overlays_root)?;
        let entry = overlays_root.join(action_attempt_id.to_string());
        if entry.exists() {
            let receipt = read_draft_overlay_receipt(&entry)?;
            if receipt.version != 1
                || receipt.created_at_ms < 0
                || receipt.action_attempt_id != action_attempt_id
                || receipt.project_snapshot_sha256 != snapshot.snapshot_sha256
                || receipt.workspace_revision != snapshot.workspace_revision
                || receipt.drafts != drafts
                || receipt.overlay_identity_sha256 != overlay_identity_sha256
                || receipt.workspace_root != entry.join("workspace")
            {
                return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
            }
            let retained = evidence.put_bytes(&serde_json::to_vec(&receipt)?)?;
            return Ok(Some((receipt, retained.sha256)));
        }

        let staging = tempfile::Builder::new()
            .prefix(".draft-overlay-staging-")
            .tempdir_in(overlays_root)?;
        #[cfg(target_os = "linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        let workspace = staging.path().join("workspace");
        fs::create_dir(&workspace)?;
        #[cfg(target_os = "linux")]
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(&workspace)?;
        for file in &snapshot.files {
            let relative = ProjectPath::parse(file.path.clone())?;
            let target = workspace.join(relative.as_str());
            create_overlay_parents(&workspace, &target)?;
            #[cfg(target_os = "linux")]
            let mut output = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&target)?;
            #[cfg(windows)]
            let mut output=windows::create_overlay_file(&target)?;
            let copied = self
                .sources
                .project
                .copy_verified_file_to(file, &mut output)?;
            output.sync_all()?;
            #[cfg(target_os = "linux")]
            {
            let mode = if copied.source_mode & 0o111 != 0 {
                0o700
            } else {
                0o600
            };
            fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
            }
            #[cfg(windows)]
            let _ = copied;
        }
        for draft in &drafts {
            let relative = ProjectPath::parse(draft.path.clone())?;
            let target = workspace.join(relative.as_str());
            create_overlay_parents(&workspace, &target)?;
            if target.exists() && !fs::symlink_metadata(&target)?.is_file() {
                return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
            }
            let content = self.sources.drafts.read_open_draft_text(draft.draft_id)?;
            if Sha256Digest::hash(content.as_bytes()) != draft.content_sha256
                || u64::try_from(content.len()).unwrap_or(u64::MAX) != draft.accepted_bytes
            {
                return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
            }
            #[cfg(target_os = "linux")]
            let existing_mode = fs::metadata(&target)
                .map_or(0o600, |metadata| metadata.permissions().mode() & 0o777);
            #[cfg(target_os = "linux")]
            let mut output = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&target)?;
            #[cfg(windows)]
            let mut output=windows::overwrite_overlay_file(&workspace,&target)?;
            output.write_all(content.as_bytes())?;
            output.sync_all()?;
            #[cfg(target_os = "linux")]
            fs::set_permissions(&target, fs::Permissions::from_mode(existing_mode))?;
        }
        let current = self
            .sources
            .project
            .current_snapshot()?
            .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
        let mut current_drafts = self.sources.drafts.open_drafts()?;
        current_drafts.sort_by_key(|draft| (draft.path.clone(), draft.draft_id));
        if current.snapshot_sha256 != snapshot.snapshot_sha256 || current_drafts != drafts {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        validate_overlay_draft_preimages(
            self.sources.filesystem,
            &drafts,
            self.sources.drafts.task_id(),
        )?;
        let receipt = CumulativeDraftOverlayReceipt {
            version: 1,
            action_attempt_id,
            project_snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            drafts,
            overlay_identity_sha256,
            workspace_root: entry.join("workspace"),
            created_at_ms,
        };
        #[cfg(target_os = "linux")]
        let mut receipt_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(staging.path().join(DRAFT_OVERLAY_RECEIPT))?;
        #[cfg(windows)]
        let mut receipt_file=windows::create_overlay_file(&staging.path().join(DRAFT_OVERLAY_RECEIPT))?;
        receipt_file.write_all(&serde_json::to_vec(&receipt)?)?;
        receipt_file.sync_all()?;
        sync_overlay_directories(&workspace)?;
        #[cfg(target_os = "linux")]
        File::open(staging.path())?.sync_all()?;
        #[cfg(windows)]
        windows::sync_overlay_directory(staging.path())?;
        publish_draft_overlay(staging, receipt_file, &entry)?;
        #[cfg(target_os = "linux")]
        File::open(overlays_root)?.sync_all()?;
        #[cfg(windows)]
        windows::sync_overlay_directory(overlays_root)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&receipt)?)?;
        Ok(Some((receipt, retained.sha256)))
    }

    /// Convert one output-limited `draft.append` fragment into the bounded,
    /// schema-valid call admitted by the draft manager without changing draft
    /// or workspace state. Only the cumulative controller may execute it.
    pub(crate) fn prepare_output_limited_write(
        &self,
        finish_reason: FinishReason,
        fragments: &[IncompleteToolCall],
    ) -> Result<ToolCallProposal, DraftManagerError> {
        if fragments.first().is_some_and(|fragment| {
            matches!(
                fragment.name.as_str(),
                local_ai_tools::FILE_WRITE_TOOL | "file"
            )
        }) {
            return local_ai_tools::prepare_output_limited_file_write(finish_reason, fragments);
        }
        self.sources
            .drafts
            .prepare_output_limited_append(finish_reason, fragments)
            .map(|prepared| prepared.tool_call())
    }

    pub(crate) fn draft_executor<'session>(
        &'session mut self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
        refresh_project_after_commit: bool,
        observed_at: &str,
        research_grounding_sources: Vec<ResearchArtifactGroundingSource>,
        research_audit_only: bool,
    ) -> Result<CumulativeDraftExecutor<'session, 'state>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        let project = refresh_project_after_commit
            .then(|| self.open_project_refresh_catalog(observed_at))
            .transpose()?;
        Ok(CumulativeDraftExecutor {
            manager: self.sources.drafts,
            evidence,
            catalog: self.catalog.catalog(),
            attempt,
            occurred_at_ms,
            project,
            observed_at: observed_at.into(),
            research_grounding_sources,
            research_audit_only,
        })
    }

    pub(crate) fn credential_executor<'session>(
        &'session mut self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
    ) -> Result<CredentialToolExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        let binding = self.bindings.credentials;
        Ok(CredentialToolExecutor::new(
            self.sources.credentials,
            evidence,
            self.catalog.catalog(),
            attempt,
            binding.configuration_sha256,
            binding.isolation_profile_sha256,
            occurred_at_ms,
        ))
    }

    #[must_use]
    pub(crate) fn artifact_import_root(&self) -> &std::path::Path {
        self.sources.artifact_import.filesystem_root()
    }

    pub(crate) fn artifact_import_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        imported_at_ms: i64,
    ) -> Result<ArtifactImportToolExecutor<'session, 'state>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        Ok(ArtifactImportToolExecutor::new(
            self.sources.artifact_import,
            evidence,
            self.catalog.catalog(),
            attempt,
            imported_at_ms,
        ))
    }

    pub(crate) fn artifact_download_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        retrieved_at_ms: i64,
        cancelled: &'session mut dyn FnMut() -> bool,
    ) -> Result<DownloadToolExecutor<'session, R, T>, CumulativeToolCatalogError>
    where
        R: AddressResolver,
        T: DownloadTransport,
    {
        self.verify_attempt_runtime(&attempt)?;
        Ok(DownloadToolExecutor::new(
            self.sources.artifact_download,
            evidence,
            self.catalog.catalog(),
            attempt,
            retrieved_at_ms,
            cancelled,
        ))
    }

    pub(crate) fn public_research_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        capability: &'session ResearchSessionCapability,
        now_unix_ms: u64,
    ) -> Result<ResearchToolExecutor<'session, S>, CumulativeToolCatalogError>
    where
        S: ResearchToolService,
    {
        self.verify_attempt_runtime(&attempt)?;
        let binding = self.bindings.public_research;
        Ok(ResearchToolExecutor::new(
            self.sources.public_research,
            capability,
            evidence,
            self.catalog.catalog(),
            attempt,
            binding.configuration_sha256,
            binding.isolation_profile_sha256,
            now_unix_ms,
        ).with_source_discovery(self.source_discovery.clone()).with_document_references(self.document_references.clone()))
    }

    pub(crate) fn browser_executor<'session>(
        &'session mut self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
    ) -> Result<CumulativeBrowserExecutor<'session, 'state, E>, CumulativeToolCatalogError>
    where
        E: BrowserEngine,
    {
        self.verify_attempt_runtime(&attempt)?;
        let isolation_profile_sha256 = self.bindings.browser.isolation_profile_sha256;
        let tool_name = attempt.tool.descriptor.name.as_str();
        let browser = &mut *self.sources.browser;
        let credentials = &mut *self.sources.credentials;
        let catalog = self.catalog.catalog();
        Ok(match tool_name {
            BROWSER_SESSION_START_TOOL => Self::browser_start_executor(
                browser,
                credentials,
                evidence,
                catalog,
                attempt,
                isolation_profile_sha256,
                occurred_at_ms,
            ),
            BROWSER_ACTION_TOOL => {
                CumulativeBrowserExecutor::Action(BrowserActionToolExecutor::new_with_vault(
                    browser,
                    credentials,
                    evidence,
                    catalog,
                    attempt,
                    isolation_profile_sha256,
                    occurred_at_ms,
                ))
            }
            BROWSER_NAVIGATE_TOOL => {
                CumulativeBrowserExecutor::Navigate(BrowserSemanticToolExecutor::navigate(
                    browser,
                    evidence,
                    catalog,
                    attempt,
                    isolation_profile_sha256,
                ))
            }
            BROWSER_CAPTURE_TOOL => {
                CumulativeBrowserExecutor::Capture(BrowserSemanticToolExecutor::capture(
                    browser,
                    evidence,
                    catalog,
                    attempt,
                    isolation_profile_sha256,
                ))
            }
            BROWSER_CLICK_TOOL => {
                CumulativeBrowserExecutor::Click(BrowserSemanticToolExecutor::click(
                    browser,
                    evidence,
                    catalog,
                    attempt,
                    isolation_profile_sha256,
                ))
            }
            BROWSER_SESSION_CLOSE_TOOL => {
                CumulativeBrowserExecutor::Close(BrowserCloseToolExecutor::new_with_vault(
                    browser,
                    credentials,
                    evidence,
                    catalog,
                    attempt,
                    isolation_profile_sha256,
                    occurred_at_ms,
                ))
            }
            _ => return Err(CumulativeToolCatalogError::RuntimeProfileMismatch),
        })
    }

    fn browser_start_executor<'session>(
        browser: &'session mut BrowserSessionManager<'state, E>,
        credentials: &'session mut CredentialVault,
        evidence: &'session EvidenceStore,
        catalog: &'session ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> CumulativeBrowserExecutor<'session, 'state, E>
    where
        E: BrowserEngine,
    {
        CumulativeBrowserExecutor::Start(BrowserStartToolExecutor::new_with_vault(
            browser,
            credentials,
            evidence,
            catalog,
            attempt,
            isolation_profile_sha256,
            occurred_at_ms,
        ))
    }

    #[must_use]
    /// Observe the exact execution root for this complete runtime without
    /// exposing a detached filesystem executor or granting additional access.
    pub fn filesystem_root(&self) -> &std::path::Path {
        self.sources.filesystem.root()
    }

    pub(crate) fn filesystem_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
    ) -> Result<CumulativeFilesystemMutationExecutor<'session>, CumulativeToolCatalogError> {
        self.filesystem_mutation_executor(evidence, attempt, "cumulative-file-inspection")
    }

    pub(crate) fn filesystem_mutation_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        observed_at: &str,
    ) -> Result<CumulativeFilesystemMutationExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        let project = self.open_project_refresh_catalog(observed_at)?;
        let drafts=&*self.sources.drafts;
        Ok(CumulativeFilesystemMutationExecutor {
            attachment_inputs:self.attachment_inputs.clone(),
            draft_read:Box::new(move |input| {
                let id=serde_json::from_value(input["write_id"].clone()).map_err(|e|format!("Invalid draft ID: {e}"))?;
                let (record,text)=drafts.read_text_for_tool(id).map_err(|e|e.to_string())?;
                if input.get("offset_bytes").is_some() || input.get("max_bytes").is_some(){
                    let offset=input["offset_bytes"].as_u64().unwrap_or(0) as usize;
                    let limit=input["max_bytes"].as_u64().unwrap_or(16384).min(16384) as usize;
                    if offset>text.len() || !text.is_char_boundary(offset){return Err("Use a UTF-8 boundary within the retained draft".into())}
                    let mut end=offset.saturating_add(limit).min(text.len());while end>offset&&!text.is_char_boundary(end){end-=1;}
                    if end==offset&&offset<text.len(){return Err("max_bytes is too small for the next UTF-8 character".into())}
                    let mut out=serde_json::json!({"path":record.path,"text":&text[offset..end],"bytes":text.len(),"sha256":local_ai_core::Sha256Digest::hash(text.as_bytes()).to_string(),"write_id":id,"source":"draft","next_offset":record.accepted_bytes,"offset_bytes":offset,"truncated":end<text.len()});
                    if end<text.len(){out["next_offset_bytes"]=serde_json::json!(end);}return Ok(out);
                }
                let start=input["start_line"].as_u64().unwrap_or(1) as usize;
                let end=input["end_line"].as_u64().map(|v|v as usize).unwrap_or(if input.get("start_line").is_some(){start}else{128});
                if start==0 || end<start{return Err("Use start_line >= 1 and end_line >= start_line".into())}
                let lines=text.lines().collect::<Vec<_>>();let begin=start.saturating_sub(1).min(lines.len());
                let stop=end.min(start.saturating_add(127)).min(lines.len()).max(begin);
                let selected=&lines[begin..stop];let content=selected.join("\n");
                if content.len()>16384{return Err("Draft range exceeds 16 KiB. Use fewer lines or offset_bytes/max_bytes for long lines.".into())}
                let more=stop<lines.len()&&(input.get("start_line").is_none()||stop<end);
                let mut out=serde_json::json!({"path":record.path,"text":content,"bytes":text.len(),"sha256":local_ai_core::Sha256Digest::hash(text.as_bytes()).to_string(),
                    "write_id":id,"source":"draft","next_offset":record.accepted_bytes,"start_line":start,"end_line":if selected.is_empty(){0}else{stop},"total_lines":lines.len(),"truncated":more});
                if input["line_numbers"]!=false {out["numbered_text"]=serde_json::json!(selected.iter().enumerate().map(|(i,line)|format!("{}: {}",start+i,line)).collect::<Vec<_>>().join("\n"));}
                if more{out["next_start_line"]=serde_json::json!(stop+1);}
                Ok(out)
            }),
            filesystem: self.sources.filesystem,
            evidence,
            catalog: self.catalog.catalog(),
            attempt,
            project,
            observed_at: observed_at.into(),
        })
    }

    pub(crate) fn open_project_refresh_catalog(
        &self,
        observed_at: &str,
    ) -> Result<ProjectCatalog, CumulativeToolCatalogError> {
        let live_project = self.sources.project;
        let project = ProjectCatalog::open(
            live_project.state_path(),
            live_project.project_id(),
            live_project.project_root(),
            live_project.limits(),
            observed_at,
        )?;
        if project.project_id() != live_project.project_id()
            || project.project_root() != live_project.project_root()
            || project.state_path() != live_project.state_path()
            || project.limits() != live_project.limits()
        {
            return Err(CumulativeToolCatalogError::RuntimeProfileMismatch);
        }
        Ok(project)
    }

    #[must_use]
    pub(crate) fn process_immediate_root(&self) -> &std::path::Path {
        #[cfg(target_os = "linux")]
        { &self.sources.process_immediate.profile().workspace_root }
        #[cfg(windows)]
        { self.sources.filesystem.root() }
    }

    pub(crate) fn process_durable_manager(&self) -> &RuntimeProcessManager {
        self.sources.process_durable_jobs
    }

    /// Return the exact durable manager backing synchronous `process.run`.
    ///
    /// Recovery fixtures and controller-owned adoption paths must reuse this
    /// instance rather than reconstructing a profile that can drift from the
    /// active runtime's normalized workspace and draft-overlay bindings.
    #[must_use]
    pub fn process_immediate_durable_manager(&self) -> &RuntimeProcessManager {
        self.sources.process_immediate_durable
    }

    /// Return the exact normalized terminal manager used by execution. Status
    /// and recovery diagnostics must not reconstruct a stale workspace profile.
    #[must_use]
    pub fn terminal_durable_manager(&self) -> &RuntimeTerminalManager {
        self.sources.terminal_durable
    }

    /// Observe the same managers used by execution. This never starts or
    /// cancels a worker, and reports uncertainty without imposing recovery gates.
    pub(crate) fn observe_tool_resources(
        &self,
        handles: &[String],
        finished: &BTreeMap<String, Value>,
        observed_at_ms: i64,
    ) -> CumulativeResourceObservation
    where E: BrowserEngine {
        use local_ai_core::{JobId, TerminalSessionId, tool_owned_state::ToolResourceAvailability};
        use serde_json::json;
        let mut availability = ToolResourceAvailability::default();
        if local_ai_store::short_references::enabled("file-drafts") {
            availability.short_write_handles = true;
            if let Ok(drafts) = self.sources.drafts.retained_drafts() {
                let ids = drafts.iter().map(|draft|draft.draft_id.to_string()).collect::<Vec<_>>();
                // Readable closed drafts retain their identity; mutations still
                // pass the manager's original status and preimage checks.
                for tool in ["file.read","file.write"] {
                    availability.allowed_targets.entry(tool.into()).or_default().insert("write_id".into(), ids.clone());
                }
            }
        }
        let mut workers = Vec::new();
        let mut terminals = Vec::new();
        let mut writable = Vec::new();
        let mut jobs = Vec::new();
        let mut handles = handles.to_vec();
        let mut worker_names = BTreeMap::new();
        #[cfg(target_os = "linux")]
        for (prefix, root, hash) in [
            ("terminal", &self.sources.terminal_durable.profile().state_root, self.sources.terminal_durable.configuration_sha256()),
            ("job", &self.sources.process_durable_jobs.profile().state_root, self.sources.process_durable_jobs.configuration_sha256()),
        ] {
            if let Ok(names) = local_ai_tools::unified::names(root, hash) {
                for (id, name) in names {
                    let handle = format!("{prefix}:{id}");
                    handles.push(handle.clone()); worker_names.insert(handle, name);
                }
            }
        }
        #[cfg(windows)]
        for (handle,name) in windows::named_workers(self.sources.process_durable_jobs,self.sources.terminal_durable) {
            handles.push(handle.clone());worker_names.insert(handle,name);
        }
        for handle in handles.iter().collect::<std::collections::BTreeSet<_>>() {
            let result = if let Some(id) = handle.strip_prefix("terminal:") {
                if let Some(receipt) = finished.get(handle.as_str()) { Ok(receipt.clone()) } else {
                    serde_json::from_value::<TerminalSessionId>(json!(id)).map_err(|error| (error.to_string(), true))
                        .and_then(|id| self.sources.terminal_durable.reconcile(id, observed_at_ms)
                            .map_err(|error| terminal_observation_error(&error)))
                        .and_then(|receipt| serde_json::to_value(receipt).map_err(|error| (error.to_string(), false)))
                }
            } else if let Some(id) = handle.strip_prefix("job:") {
                if let Some(receipt) = finished.get(handle.as_str()) { Ok(receipt.clone()) }
                else {
                    #[cfg(target_os = "linux")]
                    {
                        if let Some(result) = local_ai_tools::unified::windows_job_observation(id) {result.map_err(|e|(e,false))}
                        else {
                            serde_json::from_value::<JobId>(json!(id)).map_err(|error|(error.to_string(),true))
                                .and_then(|id|self.sources.process_durable_jobs.reconcile(id,observed_at_ms).map_err(|error|job_observation_error(&error)))
                                .and_then(|receipt|serde_json::to_value(receipt).map_err(|error|(error.to_string(),false)))
                        }
                    }
                    #[cfg(windows)]
                    { windows::observe_job(self.sources.process_durable_jobs,id) }
                }
            } else { continue; };
            record_worker_observation(handle, result, &mut terminals, &mut writable, &mut jobs, &mut workers);
        }
        for (handle, receipt) in &mut workers {
            #[cfg(target_os = "linux")]
            {
            if let Some(id)=handle.strip_prefix("job:")
                && serde_json::from_value::<local_ai_core::JobId>(json!(id)).is_ok() {
                let path=self.sources.process_durable_jobs.profile().state_root.join(id).join("progress.json");
                if let Ok(meta)=std::fs::symlink_metadata(&path)
                    && meta.is_file() && meta.len()<=8*1024*1024
                    && let Ok(bytes)=std::fs::read(&path)
                    && let Ok(progress)=serde_json::from_slice::<Value>(&bytes)
                    && progress["job_id"].as_str()==Some(id)
                    && progress["receipt"]["configuration_sha256"]==json!(self.sources.process_durable_jobs.configuration_sha256()) {
                    receipt["live_progress"]=json!({"stdout":progress["stdout_tail"],"stderr":progress["stderr_tail"]});
                }
            }
            }
            if let Some(name) = worker_names.get(handle) { receipt["name"] = json!(name); }
        }
        let active_jobs = workers.iter().filter(|(h,r)|h.starts_with("job:") && matches!(r["state"].as_str(),Some("prepared"|"running"|"cancellation_requested"|"unknown")))
            .map(|(h,_)|h.trim_start_matches("job:").to_owned()).collect::<Vec<_>>();
        availability.allowed_targets.insert(local_ai_tools::process::names::TERMINAL.into(), BTreeMap::from([("cancel".into(),writable.clone())]));
        availability.allowed_targets.insert(local_ai_tools::process::names::JOB.into(), BTreeMap::from([("cancel".into(),active_jobs)]));
        for (tool, prefix) in [(local_ai_tools::process::names::TERMINAL, "terminal:"), (local_ai_tools::process::names::JOB, "job:")] {
            let mut targets = workers.iter().filter(|(handle, _)| handle.starts_with(prefix))
                .flat_map(|(handle, receipt)| std::iter::once(handle.trim_start_matches(prefix).to_owned())
                    .chain(receipt.get("name").and_then(Value::as_str).map(str::to_owned)))
                .collect::<Vec<_>>();
            targets.sort();
            targets.dedup();
            if tool == local_ai_tools::process::names::JOB {
                availability.allowed_targets.entry(tool.into()).or_default().insert("job_id".into(), targets.clone());
                let cancellable = availability.allowed_targets[tool]["cancel"].clone();
                availability.allowed_targets.entry(tool.into()).or_default().insert("job_ids".into(), cancellable);
            }
            availability.allowed_targets.entry(tool.into()).or_default().insert("target".into(), targets);
        }
        availability.targets("terminal.session.observe", "terminal_session_id", terminals, "Start a terminal before observing it.");
        for tool in ["terminal.session.write", "terminal.session.resize", "terminal.session.cancel"] {
            availability.targets(tool, "terminal_session_id", writable.clone(), "No terminal is running. Observe its retained result or start another process.");
        }
        for tool in ["process.job.status", "process.job.cancel"] {
            availability.targets(tool, "job_id", jobs.clone(), "Start a background job before observing or cancelling it.");
        }
        observe_browser_resources(self.sources.browser.session_availability(), &mut availability, &mut workers);
        if let Ok(credentials) = self.sources.credentials.list() {
            if local_ai_store::short_references::enabled("credentials") {
                availability.short_credential_handles = true;
                let ids=credentials.iter().map(|record|record.credential_id.to_string()).collect::<Vec<_>>();
                for tool in ["credential.handle.issue","credential.revoke"] {
                    availability.allowed_targets.entry(tool.into()).or_default().insert("credential_id".into(),ids.clone());
                }
                let handles=self.sources.credentials.known_handle_ids().iter().map(ToString::to_string).collect::<Vec<_>>();
                for (tool,field) in [("credential.handle.revoke","handle_id"),("browser.action","handle_id"),("browser.session.start","state_handle_id")] {
                    availability.allowed_targets.entry(tool.into()).or_default().insert(field.into(),handles.clone());
                }
            }
            if !credentials.iter().any(|record| record.status == local_ai_vault::CredentialStatus::Active) {
                for tool in ["credential.handle.issue", "credential.revoke"] {
                    availability.unavailable_tools.insert(tool.into(), "No active credential exists; credential.list or credential.generate remains available.".into());
                }
            }
        }
        if let Ok(objects)=self.sources.artifact_import.quarantined_objects() {
            for (reference,object) in objects {
                workers.push((format!("artifact:{reference}"),json!({"artifact_ref":reference,"bytes":object.bytes,"sha256":object.sha256})));
                availability.artifacts.insert(reference,object);
            }
            if local_ai_store::short_references::enabled("artifacts") {
                let mut ids=availability.artifacts.iter().flat_map(|(reference,object)|
                    [reference.clone(),format!("artifact-{}",object.sha256)]).collect::<Vec<_>>();
                ids.sort();ids.dedup();
                availability.allowed_targets.entry("artifact.import".into()).or_default().insert("artifact_ref".into(),ids);
            }
        }
        // Verified empty quarantine has no possible import target. A retained
        // object is sufficient; no fresh-download workflow is required.
        if matches!(self.sources.artifact_import.has_quarantined_objects(), Ok(false)) {
            availability.unavailable_tools.insert("artifact.import".into(), "No quarantined artifact object is available to import.".into());
        }
        if !self.sources.credentials.has_known_handles() {
            availability.unavailable_tools.insert("credential.handle.revoke".into(), "No credential handle has been issued in this runtime.".into());
        }
        CumulativeResourceObservation { availability, workers }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_immediate_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        action_attempt_id: local_ai_core::ActionAttemptId,
        attempt_prepared_at_ms: i64,
        observed_at_ms: i64,
        execution_workspace_root: Option<PathBuf>,
        draft_overlay_sha256: Option<Sha256Digest>,
        cancelled: &'session mut dyn FnMut() -> bool,
    ) -> Result<RuntimeProcessRunToolExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        #[cfg(target_os = "linux")]
        { Ok(RuntimeProcessRunToolExecutor::new(
            self.sources.process_immediate_durable,
            evidence,
            self.catalog.catalog(),
            attempt,
            action_attempt_id,
            attempt_prepared_at_ms,
            observed_at_ms,
            execution_workspace_root,
            draft_overlay_sha256,
            cancelled,
        )) }
        #[cfg(windows)]
        {
            let _ = observed_at_ms;
            crate::native_activity::notify_process_binding(action_attempt_id, attempt.action_id,
                self.sources.process_immediate_durable.profile().clone(),
                execution_workspace_root.clone(), draft_overlay_sha256);
            Ok(RuntimeProcessRunToolExecutor {manager:self.sources.process_immediate_durable,evidence,catalog:self.catalog.catalog(),attempt,
                action_attempt_id,prepared_at_ms:attempt_prepared_at_ms,cancelled,execution_workspace_root,draft_overlay_sha256})
        }

    }

    #[must_use]
    pub(crate) fn workspace_git_repository_root(&self) -> &std::path::Path {
        &self.sources.workspace_git.profile().repository_root
    }

    pub(crate) fn workspace_git_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
        validated_bundle: Option<&'session ValidatedCandidateBundle>,
    ) -> Result<CumulativeWorkspaceGitExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        let manager = self.sources.workspace_git;
        let catalog = self.catalog.catalog();
        Ok(match attempt.tool.descriptor.name.as_str() {
            WORKSPACE_CANDIDATE_CREATE_TOOL => CumulativeWorkspaceGitExecutor::Create(
                WorkspaceToolExecutor::new(manager, evidence, catalog, attempt, occurred_at_ms),
            ),
            WORKSPACE_CANDIDATE_SEAL_TOOL => CumulativeWorkspaceGitExecutor::Seal(
                WorkspaceSealToolExecutor::new(manager, evidence, catalog, attempt, occurred_at_ms),
            ),
            WORKSPACE_CANDIDATE_ATTEST_TOOL => {
                CumulativeWorkspaceGitExecutor::Attest(WorkspaceAttestToolExecutor::new(
                    manager,
                    evidence,
                    catalog,
                    attempt,
                    occurred_at_ms,
                ))
            }
            WORKSPACE_CANDIDATE_PROMOTE_TOOL => {
                CumulativeWorkspaceGitExecutor::Promote(WorkspacePromoteToolExecutor::new(
                    manager,
                    validated_bundle.ok_or(CumulativeToolCatalogError::RuntimeProfileMismatch)?,
                    evidence,
                    catalog,
                    attempt,
                    occurred_at_ms,
                ))
            }
            _ => return Err(CumulativeToolCatalogError::RuntimeProfileMismatch),
        })
    }

    #[must_use]
    pub(crate) fn mcp_documents_root(&self) -> &std::path::Path {
        #[cfg(target_os = "linux")]
        { &self.sources.process_immediate.profile().workspace_root }
        #[cfg(windows)]
        { self.sources.filesystem.root() }
    }

    #[must_use]
    pub(crate) fn is_mcp_document_tool(&self, tool: &str) -> bool {
        MCP_DOCUMENT_TOOLS.contains(&tool)
            && self
                .sources
                .mcp_documents
                .tools()
                .iter()
                .any(|imported| imported.catalog_name.as_str() == tool)
    }

    pub(crate) fn mcp_document_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
    ) -> Result<McpToolExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        if !self.is_mcp_document_tool(attempt.tool.descriptor.name.as_str()) {
            return Err(CumulativeToolCatalogError::McpProviderMismatch);
        }
        Ok(McpToolExecutor::new(
            self.sources.mcp_documents,
            evidence,
            self.catalog.catalog(),
            attempt,
        ))
    }

    #[must_use]
    pub(crate) fn project_root(&self) -> &std::path::Path {
        self.sources.project.project_root()
    }

    /// Return only the current project revision and observation time without
    /// exposing the project manager behind the cumulative runtime boundary.
    pub fn project_snapshot_identity(
        &self,
    ) -> Result<Option<(Sha256Digest, String)>, ProjectCatalogError> {
        Ok(self
            .sources
            .project
            .current_snapshot()?
            .map(|snapshot| (snapshot.workspace_revision, snapshot.observed_at)))
    }

    /// Reconcile a failed pre-publication scan before consumers require a
    /// current snapshot again. No model request, command or tool is replayed.
    pub fn refresh_project_observation(
        &self,
        observed_at: &str,
    ) -> Result<(), ProjectCatalogError> {
        refresh_project_observation(self.sources.project, observed_at)
    }

    pub(crate) fn session_task_project_map(
        &self,
        observed_at: &str,
        query: &str,
        token_budget: usize,
        max_entries: usize,
        path_states: &[TaskProjectPathState],
        expected_paths: &[String],
    ) -> Result<(TaskProjectMap, String), RetrievalError> {
        session_task_project_map(
            self.sources.project,
            observed_at,
            query,
            token_budget,
            max_entries,
            path_states,
            expected_paths,
        )
    }

    pub(crate) fn project_executor<'session>(
        &'session self,
        evidence: &'session EvidenceStore,
        attempt: PinnedToolAttempt,
        context_created_at: &'session str,
    ) -> Result<ProjectToolExecutor<'session>, CumulativeToolCatalogError> {
        self.verify_attempt_runtime(&attempt)?;
        Ok(ProjectToolExecutor::new(
            self.sources.project,
            evidence,
            self.catalog.catalog(),
            attempt,
            context_created_at,
        ).with_source_discovery(self.source_discovery.clone()))
    }
}

impl<R, T, S: ?Sized> CumulativeToolRuntimeSession<'_, '_, R, T, PlaywrightProcessEngine, S> {
    /// Return the process identity of the browser adapter owned by this exact
    /// complete runtime. This does not expose a detached browser executor.
    #[must_use]
    pub fn browser_supervisor_process_id(&self) -> Option<u32> {
        self.sources.browser.supervised_process_id()
    }

    /// Observe whether the runtime-owned browser adapter remains live.
    pub fn browser_supervisor_process_is_live(&mut self) -> bool {
        self.sources.browser.supervised_process_is_live()
    }
}

// Publishing another file advances the workspace revision without changing
// these drafts' targets. Bind the overlay to the current indexed snapshot and
// verify each target preimage, rather than requiring the whole draft batch to
// retain its original revision. This neither rebases nor publishes any draft.
fn validate_overlay_draft_preimages(
    filesystem: &RuntimeProjectFilesystem,
    drafts: &[DraftRecord],
    task_id: local_ai_core::TaskId,
) -> Result<(), CumulativeToolCatalogError> {
    for draft in drafts {
        if draft.task_id != task_id
            || filesystem.current_digest(&ProjectPath::parse(draft.path.clone())?)?
                != draft.preimage_sha256
        {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
    }
    Ok(())
}

fn validate_overlay_root(root: &Path) -> Result<(), CumulativeToolCatalogError> {
    if !root.is_absolute()
        || root == Path::new("/")
        || root.canonicalize()? != root
        || !fs::symlink_metadata(root)?.is_dir()
    {
        return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_overlay_parents(
    workspace: &Path,
    target: &Path,
) -> Result<(), CumulativeToolCatalogError> {
    let parent = target
        .parent()
        .ok_or(CumulativeToolCatalogError::DraftOverlayInvalid)?;
    if !parent.starts_with(workspace) {
        return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
    }
    fs::create_dir_all(parent)?;
    let mut current = workspace.to_path_buf();
    for component in parent
        .strip_prefix(workspace)
        .map_err(|_| CumulativeToolCatalogError::DraftOverlayInvalid)?
        .components()
    {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
        }
        fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
fn create_overlay_parents(workspace:&Path,target:&Path)->Result<(),CumulativeToolCatalogError> {
    windows::create_overlay_parents(workspace,target)
}

fn sync_overlay_directories(root: &Path) -> Result<(), CumulativeToolCatalogError> {
    let mut directories = vec![root.to_path_buf()];
    let mut index = 0;
    while index < directories.len() {
        let current = directories[index].clone();
        index += 1;
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let metadata = entry.file_type()?;
            if metadata.is_symlink() {
                return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
            }
            if metadata.is_dir() {
                directories.push(entry.path());
            }
        }
    }
    for directory in directories.iter().rev() {
        #[cfg(target_os = "linux")]
        File::open(directory)?.sync_all()?;
        #[cfg(windows)]
        windows::sync_overlay_directory(directory)?;
    }
    Ok(())
}

fn read_draft_overlay_receipt(
    entry: &Path,
) -> Result<CumulativeDraftOverlayReceipt, CumulativeToolCatalogError> {
    let metadata = fs::symlink_metadata(entry)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
    }
    let path = entry.join(DRAFT_OVERLAY_RECEIPT);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        return Err(CumulativeToolCatalogError::DraftOverlayInvalid);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    OpenOptions::new()
        .read(true)
        .open(path)?
        .read_to_end(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Derive every accepted registration from its concrete live manager, then
/// pass the result through the same exact-inventory gate used by main tests.
/// The restart-adoptable process and terminal backends are mandatory here.
pub fn build_cumulative_tool_catalog_from_runtimes<R, T, E, S>(
    policy: &CumulativeToolCatalogPolicy,
    identities: &CumulativeToolRuntimeIdentities,
    sources: &CumulativeToolRuntimeSources<'_, '_, R, T, E, S>,
    assembled_at_ms: i64,
    schema_limits: ToolSchemaLimits,
) -> Result<CumulativeToolCatalog, CumulativeToolCatalogError>
where
    R: AddressResolver,
    T: DownloadTransport,
    E: BrowserEngine,
    S: ResearchToolService + ?Sized,
{
    validate_policy(policy)?;
    if sources.mcp_documents.profile().server_name.as_str() != policy.mcp_document_provider {
        return Err(CumulativeToolCatalogError::McpProviderMismatch);
    }
    validate_cumulative_runtime_sources(sources)?;

    let artifact_lifecycle = vec![
        download_tool_registration(&identities.artifact_download, sources.artifact_download)?,
        artifact_import_tool_registration(&identities.artifact_import, sources.artifact_import)?,
    ];
    let workspace_git = vec![
        workspace_tool_registration(&identities.workspace_git, sources.workspace_git)?,
        workspace_seal_tool_registration(&identities.workspace_git, sources.workspace_git)?,
        workspace_attest_tool_registration(&identities.workspace_git, sources.workspace_git)?,
        workspace_promote_tool_registration(&identities.workspace_git, sources.workspace_git)?,
    ];
    let supplied = vec![
        family(CumulativeToolFamily::ArtifactLifecycle, artifact_lifecycle),
        family(
            CumulativeToolFamily::BrowserSessions,
            browser_tool_registrations(&identities.browser, sources.browser)?,
        ),
        family(
            CumulativeToolFamily::CredentialVault,
            credential_tool_registrations(&identities.credentials)?,
        ),
        family(
            CumulativeToolFamily::Drafts,
            draft_tool_registrations(&identities.drafts)?,
        ),
        family(
            CumulativeToolFamily::Filesystem,
            filesystem_tool_registrations(&identities.filesystem)?,
        ),
        family(
            CumulativeToolFamily::McpDocuments,
            sources
                .mcp_documents
                .registrations(&identities.mcp_documents)?,
        ),
        family(
            CumulativeToolFamily::ProcessDurableJobs,
            durable_process_job_tool_registrations(
                &identities.process_durable_jobs,
                sources.process_durable_jobs,
            )?,
        ),
        family(
            CumulativeToolFamily::ProcessImmediate,
            vec![process_tool_registration(
                &identities.process_immediate,
                sources.process_immediate,
            )?],
        ),
        family(
            CumulativeToolFamily::ProjectIntelligence,
            project_tool_registrations(&identities.project)?,
        ),
        family(
            CumulativeToolFamily::PublicResearch,
            research_tool_registrations(&identities.public_research)?,
        ),
        family(
            CumulativeToolFamily::TerminalSessions,
            durable_terminal_tool_registrations(
                &identities.terminal_durable,
                sources.terminal_durable,
            )?,
        ),
        family(CumulativeToolFamily::WorkspaceGit, workspace_git),
    ];
    build_cumulative_tool_catalog(policy, supplied, assembled_at_ms, schema_limits)
}

/// Assemble the catalog only while all corresponding executor managers are
/// alive, then retain their exclusive borrows beside it. Dropping any required
/// manager before the catalog is no longer possible through this boundary.
pub fn open_cumulative_tool_runtime_session<'a, 'state, R, T, E, S>(
    policy: &CumulativeToolCatalogPolicy,
    identities: &CumulativeToolRuntimeIdentities,
    sources: CumulativeToolRuntimeSources<'a, 'state, R, T, E, S>,
    bindings: CumulativeToolRuntimeBindings,
    runtime_profile_evidence_sha256: Sha256Digest,
    assembled_at_ms: i64,
    schema_limits: ToolSchemaLimits,
) -> Result<CumulativeToolRuntimeSession<'a, 'state, R, T, E, S>, CumulativeToolCatalogError>
where
    R: AddressResolver,
    T: DownloadTransport,
    E: BrowserEngine,
    S: ResearchToolService + ?Sized,
{
    let mut catalog = build_cumulative_tool_catalog_from_runtimes(
        policy,
        identities,
        &sources,
        assembled_at_ms,
        schema_limits,
    )?;
    catalog.bind_runtime_profile_evidence(runtime_profile_evidence_sha256)?;
    Ok(CumulativeToolRuntimeSession {
        catalog,
        runtime_profile_evidence_sha256,
        identities: Box::new(identities.clone()),
        schema_limits,
        bindings,
        sources,
        attachment_inputs:AttachmentInputs::LegacyEnvironment,
        source_discovery:local_ai_tools::source_discovery::SourceDiscoveryBinding::LegacyEnvironment,
        document_references: local_ai_research::DocumentReferenceBinding::LegacyEnvironment,
    })
}

#[cfg(windows)]
fn validate_cumulative_runtime_sources<R,T,E,S>(sources:&CumulativeToolRuntimeSources<'_,'_,R,T,E,S>)->Result<(),CumulativeToolCatalogError>
where R:AddressResolver,T:DownloadTransport,E:BrowserEngine,S:ResearchToolService+?Sized {
    let immediate=sources.process_immediate.profile().workspace_root.as_deref().ok_or(CumulativeToolCatalogError::RuntimeWorkspaceMismatch)?;
    let durable=sources.process_durable_jobs.profile().workspace_root.as_deref().ok_or(CumulativeToolCatalogError::RuntimeWorkspaceMismatch)?;
    let immediate_durable=sources.process_immediate_durable.profile().workspace_root.as_deref().ok_or(CumulativeToolCatalogError::RuntimeWorkspaceMismatch)?;
    validate_runtime_workspace_roots(sources.filesystem.root(),&[
        sources.artifact_import.filesystem_root(),sources.drafts.filesystem_root(),immediate,durable,immediate_durable,
        sources.project.project_root(),&sources.terminal_durable.profile().workspace_root,
        &sources.mcp_documents.native_process_profile().workspace_root,
    ])?;
    if sources.process_immediate.configuration_sha256().map_err(windows::native_error)?!=sources.process_immediate_durable.configuration_sha256().map_err(windows::native_error)?
        || sources.process_immediate.isolation_sha256().map_err(windows::native_error)?!=sources.process_immediate_durable.isolation_sha256().map_err(windows::native_error)? {
        return Err(CumulativeToolCatalogError::RuntimeProfileMismatch);
    }
    Ok(())
}

pub(crate) fn reobserve_runtime_identities(
    identities: &mut CumulativeToolRuntimeIdentities,
    observed_at_ms: i64,
) {
    for health in [
        &mut identities.artifact_download.health,
        &mut identities.artifact_import.health,
        &mut identities.browser.health,
        &mut identities.credentials.health,
        &mut identities.drafts.health,
        &mut identities.filesystem.health,
        &mut identities.mcp_documents.health,
        &mut identities.process_durable_jobs.health,
        &mut identities.process_immediate.health,
        &mut identities.project.health,
        &mut identities.public_research.health,
        &mut identities.terminal_durable.health,
        &mut identities.workspace_git.health,
    ] {
        health.checked_at_ms = observed_at_ms;
    }
}

fn family(
    family: CumulativeToolFamily,
    registrations: Vec<ToolRegistration>,
) -> CumulativeToolFamilyRegistration {
    CumulativeToolFamilyRegistration {
        family,
        registrations,
    }
}

fn validate_runtime_workspace_roots(
    expected: &std::path::Path,
    actual: &[&std::path::Path],
) -> Result<(), CumulativeToolCatalogError> {
    if actual.iter().any(|root| *root != expected) {
        return Err(CumulativeToolCatalogError::RuntimeWorkspaceMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_cumulative_runtime_sources<R, T, E, S>(
    sources: &CumulativeToolRuntimeSources<'_, '_, R, T, E, S>,
) -> Result<(), CumulativeToolCatalogError>
where
    R: AddressResolver,
    T: DownloadTransport,
    E: BrowserEngine,
    S: ResearchToolService + ?Sized,
{
    validate_runtime_workspace_roots(
        sources.filesystem.root(),
        &[
            sources.artifact_import.filesystem_root(),
            sources.drafts.filesystem_root(),
            &sources.process_immediate.profile().workspace_root,
            &sources
                .process_durable_jobs
                .profile()
                .process_profile
                .workspace_root,
            &sources
                .process_immediate_durable
                .profile()
                .process_profile
                .workspace_root,
            sources.project.project_root(),
            &sources
                .terminal_durable
                .profile()
                .process_profile
                .workspace_root,
        ],
    )?;
    if sources.process_immediate.configuration_sha256()
        != sources
            .process_immediate_durable
            .process_configuration_sha256()
        || sources.process_immediate.isolation_profile_sha256()
            != sources.process_immediate_durable.isolation_profile_sha256()
    {
        return Err(CumulativeToolCatalogError::RuntimeProfileMismatch);
    }
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[cfg(test)]
pub(crate) fn full_catalog_stress_fixture() -> CumulativeToolCatalog {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    build_cumulative_tool_catalog(
        &policy,
        tests::semantic_broker_families(&policy),
        1_788_836_400_000,
        local_ai_core::ToolSchemaLimits::default(),
    )
    .unwrap()
}

// Reservations are retained for exact recovery, but a backend-confirmed
// unknown identity has never become an observable or writable worker.
fn terminal_observation_error(error: &local_ai_tools::DurableTerminalError) -> (String, bool) {
    (error.to_string(), matches!(error, local_ai_tools::DurableTerminalError::UnknownSession))
}
#[cfg(target_os = "linux")]
fn job_observation_error(error: &local_ai_tools::DurableProcessError) -> (String, bool) {
    (error.to_string(), matches!(error, local_ai_tools::DurableProcessError::UnknownJob))
}
fn record_worker_observation(
    handle: &str,
    result: Result<Value, (String, bool)>,
    terminals: &mut Vec<String>,
    writable: &mut Vec<String>,
    jobs: &mut Vec<String>,
    workers: &mut Vec<(String, Value)>,
) {
    let not_created = result.as_ref().err().is_some_and(|(_, absent)| *absent);
    if !not_created {
        if let Some(id) = handle.strip_prefix("terminal:") {
            terminals.push(id.to_owned());
            // Uncertainty is not proof of closure. Known uncreated identities
            // above are different from a transient observation/control error.
            if result.as_ref().map_or(true, |receipt| receipt["state"] == "running") {
                writable.push(id.to_owned());
            }
        } else if let Some(id) = handle.strip_prefix("job:") { jobs.push(id.to_owned()); }
    }
    workers.push((handle.into(), result.unwrap_or_else(|(error, absent)| serde_json::json!({
        "state":if absent {"not_registered"} else {"unknown"}, "observation_error":error
    }))));
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn uncreated_worker_reservations_are_not_advertised_but_uncertainty_stays_recoverable() {
        let mut terminals=Vec::new();let mut writable=Vec::new();let mut jobs=Vec::new();let mut workers=Vec::new();
        for (handle,error) in [
            ("terminal:rejected-start",super::terminal_observation_error(&local_ai_tools::DurableTerminalError::UnknownSession)),
            ("job:rejected-start",super::job_observation_error(&local_ai_tools::DurableProcessError::UnknownJob)),
        ] {super::record_worker_observation(handle,Err(error),&mut terminals,&mut writable,&mut jobs,&mut workers);}
        assert!(terminals.is_empty() && writable.is_empty() && jobs.is_empty());
        assert!(workers.iter().all(|(_,receipt)|receipt["state"]=="not_registered"));
        super::record_worker_observation("terminal:retained",Err(super::terminal_observation_error(
            &local_ai_tools::DurableTerminalError::ControlCommandFailed("observation unavailable"))),
            &mut terminals,&mut writable,&mut jobs,&mut workers);
        assert_eq!(terminals,["retained"]);assert_eq!(writable,["retained"]);
        super::record_worker_observation("terminal:finished",Ok(serde_json::json!({"state":"completed","result":{}})),
            &mut terminals,&mut writable,&mut jobs,&mut workers);
        assert!(terminals.iter().any(|id|id=="finished"));assert!(!writable.iter().any(|id|id=="finished"));
    }

    use super::CumulativeCatalogTestRecommendations;
    use super::{
        CumulativeCapabilityArea, CumulativeRuntimeComponentBinding, CumulativeToolCatalogError,
        CumulativeToolCatalogPolicy, CumulativeToolFamily, CumulativeToolFamilyRegistration,
        CumulativeToolRuntimeBindings, REQUIRED_FAMILIES, build_cumulative_tool_catalog,
        controller_owned_model_hidden_action, credential_tool_registrations,
        draft_tool_registrations, expected_names, filesystem_tool_registrations,
        project_tool_registrations, research_tool_registrations, validate_runtime_workspace_roots,
    };
    use crate::cumulative_action_meta::controller_action_binding;
    use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest, ToolSchemaLimits};
    use local_ai_tools::{
        CredentialToolIdentity, DRAFT_APPEND_TOOL, DRAFT_BEGIN_TOOL, DRAFT_INSPECT_TOOL,
        DraftToolIdentity, EffectClass, FilesystemToolIdentity, ProjectToolIdentity,
        QualificationState, ResearchToolIdentity, ToolDescriptor, ToolHealth, ToolHealthState,
        ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
    };
    use serde_json::json;

    const NOW_MS: i64 = 1_788_836_400_000;

    #[test]
    fn draft_overlay_accepts_unrelated_publication_and_rejects_target_conflicts() {
        use local_ai_core::{ActionId, DraftId, TaskId};
        use local_ai_store::{DraftRecord, DraftStatus};
        use super::RuntimeProjectFilesystem as LinuxProjectFilesystem;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("target.py"), "original\n").unwrap();
        let filesystem = LinuxProjectFilesystem::open(root.path(), 4096, 64).unwrap();
        let task_id = TaskId::new();
        let draft = DraftRecord {
            draft_id: DraftId::new(),
            task_id,
            path: "target.py".into(),
            base_workspace_revision: Sha256Digest::hash(b"before-other-file-publication"),
            preimage_sha256: Some(Sha256Digest::hash(b"original\n")),
            content_sha256: Sha256Digest::hash(b"draft\n"),
            accepted_bytes: 6,
            append_count: 1,
            version: 2,
            status: DraftStatus::Open,
            created_by_action_id: ActionId::new(),
            updated_by_action_id: ActionId::new(),
            created_at_ms: NOW_MS,
            updated_at_ms: NOW_MS,
        };
        std::fs::write(root.path().join("another.py"), "published\n").unwrap();
        super::validate_overlay_draft_preimages(&filesystem, &[draft.clone()], task_id).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.path().join("target.py")).unwrap(),
            "original\n"
        );
        let mut new_file = draft.clone();
        new_file.path = "new.py".into();
        new_file.preimage_sha256 = None;
        super::validate_overlay_draft_preimages(&filesystem, &[new_file.clone()], task_id).unwrap();
        std::fs::write(root.path().join("new.py"), "unexpected publication\n").unwrap();
        assert!(
            super::validate_overlay_draft_preimages(&filesystem, &[new_file], task_id).is_err()
        );
        std::fs::write(root.path().join("target.py"), "changed\n").unwrap();
        assert!(
            super::validate_overlay_draft_preimages(&filesystem, &[draft.clone()], task_id)
                .is_err()
        );
        std::fs::write(root.path().join("target.py"), "original\n").unwrap();
        assert!(
            super::validate_overlay_draft_preimages(&filesystem, &[draft.clone()], TaskId::new())
                .is_err()
        );
        std::fs::remove_file(root.path().join("target.py")).unwrap();
        assert!(
            super::validate_overlay_draft_preimages(&filesystem, &[draft.clone()], task_id)
                .is_err()
        );
        #[cfg(target_os = "linux")]
        {
            std::os::unix::fs::symlink("another.py", root.path().join("target.py")).unwrap();
            assert!(super::validate_overlay_draft_preimages(&filesystem, &[draft], task_id).is_err());
        }
    }

    // One integration cell retains the full catalog and crosses three independently opened executors.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn full_catalog_filesystem_executor_retains_range_view_across_connections() {
        use local_ai_controller::{ActionProposal, ActionStatus, ToolExecutor};
        use local_ai_core::{
            ActionId, CapabilityGrant, CorrelationId, GrantBudget, IdempotencyKey, ProjectId,
            ResourceScope, RetrySafety, SessionId,
        };
        use local_ai_project::{ProjectCatalog, ProjectIndexLimits};
        use local_ai_store::EvidenceStore;
        use super::RuntimeProjectFilesystem as LinuxProjectFilesystem;
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("app.py"), "prefix\nvalue=1\nlast\n").unwrap();
        let filesystem = LinuxProjectFilesystem::open(&workspace, 4096, 64).unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let full = super::full_catalog_stress_fixture();
        assert_eq!(full.receipt().family_tools.len(), REQUIRED_FAMILIES.len());
        let db = root.path().join("project.db");
        let project_id = ProjectId::new();
        let mut project = ProjectCatalog::open(
            &db,
            project_id,
            &workspace,
            ProjectIndexLimits::default(),
            "setup",
        )
        .unwrap();
        let attachment_path="attachments/00000000-0000-0000-0000-000000000001/input.txt";
        for (directory,text) in [("inputs-a","private chat A\n"),("inputs-b","private chat B\n"),("workspace","project decoy\n")] {
            let path=root.path().join(directory).join(attachment_path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path,text).unwrap();
        }
        project.refresh("setup").unwrap();
        drop(project);
        for (index, tool, input, expected) in [
            (
                0,
                "file.read",
                json!({"path":"app.py","start_line":2,"end_line":2}),
                "value=1\n",
            ),
            (
                1,
                "file.patch",
                json!({"path":"app.py","ranges":[{"start_line":2,"end_line":2,"new_lines":["value=2","inserted"]}]}),
                "",
            ),
            (
                2,
                "file.patch",
                json!({"path":"app.py","edits":[{"start_line":3,"end_line":3,"old":"inserted","new":"verified"}]}),
                "",
            ),
            (3,"file.read",json!({"path":attachment_path,"start_line":1,"end_line":1}),"private chat A\n"),
            (4,"file.read",json!({"path":attachment_path,"start_line":1,"end_line":1}),"private chat B\n"),
            (5,"file.read",json!({"path":attachment_path,"start_line":1,"end_line":1}),"project decoy\n"),
        ] {
            let name = ToolName::parse(tool).unwrap();
            let grant = CapabilityGrant {
                name: CapabilityName::parse(if tool == "file.read" {
                    "file.read"
                } else {
                    "file.write"
                })
                .unwrap(),
                scope: ResourceScope::Any,
                budget: GrantBudget::default(),
            };
            let action_id = ActionId::new();
            let attempt = full
                .catalog()
                .pin_attempt(
                    full.catalog().revision(),
                    &name,
                    action_id,
                    &input,
                    vec![grant.clone()],
                    Sha256Digest::hash(b"full-runtime-test"),
                    Sha256Digest::hash(b"workspace"),
                )
                .unwrap();
            let proposal = ActionProposal {
                action_id,
                correlation_id: CorrelationId::new(),
                idempotency_key: IdempotencyKey::new(),
                session_id: SessionId::new(),
                action_kind: tool.into(),
                input,
                required_grant: grant,
                retry_safety: if tool == "file.read" {
                    RetrySafety::Idempotent
                } else {
                    RetrySafety::RequiresReconciliation
                },
            };
            let mut executor = super::CumulativeFilesystemMutationExecutor {
                attachment_inputs:match index {
                    3=>super::AttachmentInputs::SelectedRoot(root.path().join("inputs-a")),
                    4=>super::AttachmentInputs::SelectedRoot(root.path().join("inputs-b")),
                    _=>super::AttachmentInputs::Disabled,
                },
                draft_read:Box::new(|_|Err("Fixture has no draft read request".into())),
                filesystem: &filesystem,
                evidence: &evidence,
                catalog: full.catalog(),
                attempt,
                project: ProjectCatalog::open(
                    &db,
                    project_id,
                    &workspace,
                    ProjectIndexLimits::default(),
                    "next",
                )
                .unwrap(),
                observed_at: "next".into(),
            };
            let result = executor.execute(&proposal).unwrap();
            assert_eq!(result.status, ActionStatus::Passed, "case {index}: {:?}", result.output);
            if tool == "file.read" {
                assert_eq!(result.output["text"], expected);
            } else {
                assert!(result.output["previews"].is_array());
            }
        }
        assert_eq!(
            std::fs::read_to_string(workspace.join("app.py")).unwrap(),
            "prefix\nvalue=2\nverified\nlast\n"
        );
    }

    #[test]
    fn session_project_map_refreshes_runtime_changes_without_losing_source() {
        use local_ai_core::ProjectId;
        use local_ai_project::{ProjectCatalog, ProjectCatalogError, ProjectIndexLimits};
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(workspace.join(".runtime")).unwrap();
        std::fs::write(workspace.join("app.py"), "def main():\n    return 1\n").unwrap();
        std::fs::write(workspace.join(".runtime/server.log"), "").unwrap();
        let mut project = ProjectCatalog::open(
            root.path().join("project.sqlite3"),
            ProjectId::new(),
            &workspace,
            ProjectIndexLimits::default(),
            "before-terminal",
        )
        .unwrap();
        project.refresh("before-terminal").unwrap();
        let old = project.current_snapshot().unwrap().unwrap();
        // A failed stable scan leaves this durable stale flag. Recovery must
        // clear it through a real refresh before the next model preparation.
        project.mark_context_stale("failed-background-scan").unwrap();
        assert!(matches!(project.current_snapshot(), Err(ProjectCatalogError::ContextStale)));
        super::refresh_project_observation(&project, "recovered-background-scan").unwrap();
        assert_eq!(project.current_snapshot().unwrap().unwrap().workspace_revision, old.workspace_revision);

        std::fs::remove_file(workspace.join(".runtime/server.log")).unwrap();
        let (map, observed_at) = super::session_task_project_map(
            &project,
            "next-model-turn",
            "implement main in app.py",
            1024,
            16,
            &[],
            &[],
        )
        .unwrap();
        assert_ne!(map.workspace_revision, old.workspace_revision);
        assert_eq!(observed_at, "next-model-turn");
        assert!(map.entries.iter().any(|entry| entry.path == "app.py"));
        assert_eq!(
            map.workspace_revision,
            project
                .current_snapshot()
                .unwrap()
                .unwrap()
                .workspace_revision
        );
        assert!(project.require_snapshot(old.workspace_revision).is_err());
        std::fs::write(workspace.join("app.py"), "def main():\n    return 2\n").unwrap();
        let (changed, _) = super::session_task_project_map(
            &project,
            "later-model-turn",
            "implement main in app.py",
            1024,
            16,
            &[],
            &[],
        )
        .unwrap();
        assert_ne!(changed.workspace_revision, map.workspace_revision);
    }

    #[test]
    fn complete_retained_catalog_contains_every_exact_tool_once() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut families = complete_families(&policy);
        families
            .iter_mut()
            .flat_map(|family| family.registrations.iter_mut())
            .find(|registration| registration.descriptor.name.as_str() == "process.run")
            .expect("process.run fixture")
            .descriptor
            .effects = vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl];
        let built =
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
                .expect("complete catalog");

        let required_inventory = policy.required_inventory().expect("required inventory");
        let required_tool_count = required_inventory.values().map(Vec::len).sum::<usize>();
        assert_eq!(built.receipt().tool_count, required_tool_count);
        assert_eq!(built.receipt().tools.len(), required_tool_count);
        assert_eq!(built.catalog().registrations().len(), required_tool_count);
        assert_eq!(built.receipt().family_tools, required_inventory);
        assert_eq!(built.receipt().catalog_revision, built.catalog().revision());
        assert_eq!(built.receipt().runtime_profile_evidence_sha256, None);
        assert_eq!(
            built
                .action_contract(&ToolName::parse("file.read").expect("file.read"))
                .expect("file.read contract")
                .effects,
            vec![EffectClass::ReadOnly]
        );
        assert_eq!(
            built
                .action_contract(&ToolName::parse("file.patch").expect("file.patch"))
                .expect("file.patch contract")
                .effects,
            vec![EffectClass::WorkspaceMutation]
        );
        assert_eq!(
            built
                .action_contract(&ToolName::parse("process.run").expect("process.run"))
                .expect("process.run contract")
                .effects,
            vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl]
        );
        let arguments_sha256 = Sha256Digest::hash(b"catalog-wide-action-binding");
        for name in &built.receipt().tools {
            let contract = built
                .action_contract(name)
                .expect("catalog action contract");
            let binding =
                controller_action_binding(name.as_str(), &contract.effects, arguments_sha256);
            assert_eq!(binding.tool, name.as_str());
            assert_eq!(binding.effects, contract.effects);
            assert_eq!(binding.arguments_sha256, arguments_sha256);
        }
        let code_route = built
            .recommended_plan_actions(
                CumulativeCapabilityArea::Code,
                "implement source through a durable draft",
                2,
            )
            .expect("resolve compact code area");
        assert!(!code_route.is_empty());
        assert!(code_route.len() <= 2);
        assert!(code_route.iter().all(|name| {
            built
                .capability_entry(name)
                .is_ok_and(|entry| entry.area == CumulativeCapabilityArea::Code)
        }));
        assert_eq!(code_route, vec![ToolName::parse("file.write").unwrap()]);
        assert_eq!(
            built
                .recommended_plan_actions(
                    CumulativeCapabilityArea::Run,
                    "compile and exercise the project",
                    1,
                )
                .expect("resolve compact run area"),
            vec![ToolName::parse("process.run").unwrap()]
        );
        assert_eq!(
            built
                .recommended_plan_actions(
                    CumulativeCapabilityArea::Run,
                    "run a potentially long-lived project process",
                    2,
                )
                .expect("resolve the bounded run entry route"),
            vec![
                ToolName::parse("process.run").unwrap(),
                ToolName::parse("process.job").unwrap(),
            ]
        );
        built.verify(&policy).expect("receipt integrity");
    }

    #[test]
    fn git_plan_route_exposes_only_controller_safe_entry_actions() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("complete catalog");

        assert_eq!(
            built
                .recommended_plan_actions(
                    CumulativeCapabilityArea::Git,
                    "import a pinned public source repository",
                    2,
                )
                .expect("resolve controller-safe Git work route"),
            vec![
                ToolName::parse("artifact.download").unwrap(),
                ToolName::parse("process.run").unwrap(),
            ]
        );
    }

    #[test]
    fn version_fifteen_git_history_upgrades_without_leaking_or_restarting_hidden_actions() {
        use crate::cumulative_tool_surface::{
            CUMULATIVE_TOOL_SURFACE_STATE_VERSION, CumulativeModelToolSurface,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("complete catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"legacy-git-plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Retained version-fifteen surface".into(),
        };
        let mut historical_state = CumulativeModelToolSurface::open(&built, scope.clone(), &focus)
            .expect("open current surface")
            .state();
        historical_state.version = 15;
        let mut historical =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &historical_state)
                .expect("restore historical surface");
        let loaded = historical
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: "catalog.load".into(),
                arguments: json!({
                    "catalog_revision": built.receipt().catalog_revision,
                    "name": "workspace.candidate.seal",
                }),
            })
            .expect("historical surface permits its exact old schema");
        assert!(matches!(
            loaded,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
        ));
        assert!(
            historical
                .historical_tool_names()
                .iter()
                .any(|name| name == "workspace.candidate.seal")
        );

        historical.upgrade_model_interface();
        assert_eq!(
            historical.state().version,
            CUMULATIVE_TOOL_SURFACE_STATE_VERSION
        );
        assert!(
            historical
                .historical_tool_names()
                .iter()
                .all(|name| { !controller_owned_model_hidden_action(name) })
        );
        assert!(
            historical
                .state()
                .dynamic_catalog
                .active_tools
                .iter()
                .all(|name| { !controller_owned_model_hidden_action(name.as_str()) })
        );
        CumulativeModelToolSurface::restore(&built, scope, &focus, &historical.state())
            .expect("upgraded historical surface restarts under the current admission boundary");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn full_model_surface_discovers_all_tools_without_granting_execution() {
        use crate::cumulative_tool_surface::{
            ADAPTIVE_TOOL_BROKER_STATE_VERSION, CumulativeModelToolSurface,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceError,
            CumulativeToolSurfaceScope, ModelWorkArea, TacticalPlanToolMode, WORK_SELECT_TOOL,
            model_work_area_accepts,
        };
        use local_ai_core::{
            MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallConstraint, ToolCallProposal,
        };
        use local_ai_memory::PlanToolFocus;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut families = complete_families(&policy);
        families
            .iter_mut()
            .flat_map(|family| family.registrations.iter_mut())
            .find(|registration| registration.descriptor.name.as_str() == DRAFT_BEGIN_TOOL)
            .expect("draft.begin fixture")
            .descriptor
            .keywords
            .extend(["scaffold".into(), "package".into(), "module".into()]);
        let built =
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
                .unwrap();
        let work_areas = [
            ModelWorkArea::Inspect,
            ModelWorkArea::Code,
            ModelWorkArea::Run,
            ModelWorkArea::Research,
            ModelWorkArea::Browser,
            ModelWorkArea::Git,
            ModelWorkArea::Docs,
            ModelWorkArea::Secrets,
            ModelWorkArea::Artifacts,
        ];
        for registration in built.catalog().registrations() {
            let name = &registration.descriptor.name;
            let capability = built
                .capability_entry(name)
                .expect("admitted action capability index");
            assert_eq!(
                work_areas
                    .iter()
                    .filter(|area| model_work_area_accepts(**area, Some(capability)))
                    .count(),
                1,
                "every retained action must belong to exactly one compact work area: {name}"
            );
            assert!(!capability.purpose_tags.is_empty());
            assert!(capability.purpose_tags.len() <= 2);
            assert_eq!(
                capability.qualification_evidence_sha256,
                registration
                    .descriptor
                    .qualification_evidence_sha256
                    .expect("qualified action evidence")
            );
        }
        assert_eq!(
            built
                .capability_entry(&ToolName::parse("file.edit").unwrap())
                .unwrap()
                .area,
            CumulativeCapabilityArea::Code
        );
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"active-plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec![
                "file.read".into(),
                "file.replace".into(),
                "process.run".into(),
            ],
            allow_additional_tool_requests: true,
            reason: "Initial coding tools; all accepted families remain discoverable".into(),
        };
        let legacy_git_focus = PlanToolFocus {
            preferred_tools: vec![
                "workspace.candidate.create".into(),
                "workspace.candidate.seal".into(),
            ],
            allow_additional_tool_requests: true,
            reason: "Retained pre-migration Git publication route".into(),
        };
        let mut migrated_git_surface =
            CumulativeModelToolSurface::open(&built, scope.clone(), &legacy_git_focus)
                .expect("migrate controller-owned Git focus before the first model turn");
        let mut retained = migrated_git_surface.state();
        retained.version = 21;
        migrated_git_surface = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &legacy_git_focus,
            &retained,
        )
        .unwrap();
        migrated_git_surface.synchronize_tactical_plan(true, true, false, true);
        assert_eq!(
            migrated_git_surface.selected_tools(),
            vec![
                ToolName::parse("catalog.search").unwrap(),
                ToolName::parse("artifact.download").unwrap(),
                ToolName::parse("process.run").unwrap(),
            ]
        );
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        let mut retained = surface.state();
        retained.version = 21;
        surface =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &retained).unwrap();
        let call = |name: &str, arguments| ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments,
        };
        assert_eq!(
            surface.selected_tools(),
            vec![ToolName::parse("strategy.set").unwrap()]
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.update")
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.read")
        );
        assert!(!surface.tactical_plan_is_executing());
        surface.synchronize_tactical_plan(true, false, false, false);
        assert_eq!(
            surface.selected_tools(),
            vec![ToolName::parse("plan.set").unwrap()]
        );
        surface.synchronize_tactical_plan(true, true, false, true);
        assert!(surface.tactical_plan_is_executing());
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.set")
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.update")
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.read")
        );
        surface.synchronize_tactical_plan(true, true, false, false);
        assert!(surface.tactical_plan_is_executing());
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.update")
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.read")
        );
        surface.synchronize_tactical_plan(true, true, true, false);
        assert_eq!(
            surface.selected_tools(),
            vec![ToolName::parse("strategy.advance").unwrap()]
        );
        assert!(!surface.tactical_plan_is_executing());
        surface.synchronize_tactical_plan(true, true, false, true);
        let act_state = surface.state();
        assert_eq!(
            act_state.version, 21,
            "pending historical surface stays exact"
        );
        assert_eq!(act_state.tactical_plan_tool_mode, TacticalPlanToolMode::Act);
        let restored_act = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &serde_json::from_slice(&serde_json::to_vec(&act_state).unwrap()).unwrap(),
        )
        .expect("restore exact act phase");
        assert!(
            restored_act
                .selected_tools()
                .iter()
                .all(|tool| !tool.as_str().starts_with("plan."))
        );
        surface.synchronize_tactical_plan(true, false, false, false);
        let constrained_call = call("project.map", json!({"path":"."}));
        let constraint = ToolCallConstraint {
            name: constrained_call.name.clone(),
            arguments: constrained_call.arguments.clone(),
        };
        let prior_constrained_state = surface.state();
        assert!(matches!(
            surface
                .propose_controller_constrained(&constrained_call, &constraint)
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "project.map"
                    && proposal.arguments == json!({"path":"."})
                    && proposal.catalog_revision == built.receipt().catalog_revision
        ));
        assert_eq!(surface.state(), prior_constrained_state);
        let controller_git_call = call(
            "workspace.candidate.create",
            json!({"base_revision":"HEAD"}),
        );
        let controller_git_constraint = ToolCallConstraint {
            name: controller_git_call.name.clone(),
            arguments: controller_git_call.arguments.clone(),
        };
        assert!(matches!(
            surface.propose_controller_constrained(
                &controller_git_call,
                &controller_git_constraint,
            ),
            Ok(CumulativeToolProposalDisposition::ActionProposal { proposal })
                if proposal.name.as_str() == "workspace.candidate.create"
                    && proposal.arguments == json!({"base_revision":"HEAD"})
        ));
        assert_eq!(surface.state(), prior_constrained_state);
        let mismatched_constraint = ToolCallConstraint {
            arguments: json!({"path":"different"}),
            ..constraint
        };
        assert!(matches!(
            surface.propose_controller_constrained(&constrained_call, &mismatched_constraint),
            Err(CumulativeToolSurfaceError::ControllerConstraintMismatch)
        ));
        // The remainder of this large test preserves the exact adaptive-broker
        // interface and its restart semantics. Current sessions use the
        // separate model-directed discovery test below. Pinning the version
        // here prevents historical work.select assertions from silently
        // becoming assertions about the new interface.
        let adaptive_broker_surface =
            |surface: CumulativeModelToolSurface, route_focus: &PlanToolFocus| {
                let mut state = surface.state();
                state.version = ADAPTIVE_TOOL_BROKER_STATE_VERSION;
                CumulativeModelToolSurface::restore(&built, scope.clone(), route_focus, &state)
                    .expect("restore exact adaptive-broker interface")
            };
        let mut no_open_draft_surface = adaptive_broker_surface(
            CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap(),
            &focus,
        );
        no_open_draft_surface.synchronize_tactical_plan(true, true, false, true);
        no_open_draft_surface.bind_draft_append_ready(false).unwrap();
        let no_open_draft_route = no_open_draft_surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "code",
                    "outcome": "Use draft.append to write generated code to the staged file",
                }),
            ))
            .expect("route code work against authoritative empty draft state");
        let CumulativeToolProposalDisposition::ControllerResult {
            result: no_open_draft_result,
        } = no_open_draft_route
        else {
            panic!("work selection must settle as a controller result");
        };
        let no_open_draft_actions = no_open_draft_result["selected_actions"]
            .as_array()
            .expect("selected action array");
        assert_eq!(no_open_draft_result["status"], "passed");
        assert!(!no_open_draft_actions.is_empty());
        assert!(
            no_open_draft_actions
                .iter()
                .all(|tool| tool != "draft.append"),
            "append without an open draft: {no_open_draft_actions:?}"
        );
        assert!(
            no_open_draft_actions
                .iter()
                .any(|tool| tool == "draft.begin"),
            "missing executable draft start: {no_open_draft_actions:?}"
        );
        let stale_draft_focus = PlanToolFocus {
            preferred_tools: vec![DRAFT_APPEND_TOOL.into(), DRAFT_INSPECT_TOOL.into()],
            allow_additional_tool_requests: true,
            reason: "A prior draft route must not outlive authoritative draft state".into(),
        };
        let mut stale_draft_surface = adaptive_broker_surface(
            CumulativeModelToolSurface::open(&built, scope.clone(), &stale_draft_focus).unwrap(),
            &stale_draft_focus,
        );
        stale_draft_surface.synchronize_tactical_plan(true, true, false, true);
        stale_draft_surface.bind_draft_append_ready(false).unwrap();
        assert!(
            stale_draft_surface
                .selected_tools()
                .iter()
                .all(|tool| !matches!(tool.as_str(), DRAFT_APPEND_TOOL | DRAFT_INSPECT_TOOL)),
            "draft-only actions leaked without an open draft: {:?}",
            stale_draft_surface.selected_tools()
        );
        assert!(
            stale_draft_surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == WORK_SELECT_TOOL)
        );
        surface = adaptive_broker_surface(surface, &focus);
        surface.synchronize_tactical_plan(true, true, false, true);
        let routed = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "inspect",
                    "outcome": "use file.read to read the exact source file",
                }),
            ))
            .expect("controller routes one compact work selection");
        assert!(matches!(
            routed,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["area"] == "inspect"
                    && result["selected_actions"][0] == "file.read"
                    && result["selected_actions"].as_array().is_some_and(|tools| {
                        (2..=3).contains(&tools.len())
                    })
        ));
        let routed_tools = surface.selected_tools();
        assert!((2..=3).contains(&routed_tools.len()));
        assert_eq!(routed_tools[0], ToolName::parse("file.read").unwrap());
        assert!(
            routed_tools
                .iter()
                .all(|tool| tool.as_str() != WORK_SELECT_TOOL)
        );
        let mut historical_revisable_state = surface.state();
        historical_revisable_state.version = 13;
        historical_revisable_state.routed_tools.truncate(2);
        historical_revisable_state.routed_work_area = None;
        historical_revisable_state.routed_action_consumed = false;
        let historical_revisable_route = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &historical_revisable_state,
        )
        .expect("restore exact version-thirteen selected route");
        assert!(
            historical_revisable_route
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == WORK_SELECT_TOOL),
            "version-thirteen replay lost its revisable route"
        );
        let mut historical_one_turn_state = surface.state();
        historical_one_turn_state.version = 14;
        historical_one_turn_state.routed_tools.truncate(2);
        historical_one_turn_state.routed_work_area = None;
        historical_one_turn_state.routed_action_consumed = false;
        let mut historical_one_turn_route = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &historical_one_turn_state,
        )
        .expect("restore exact version-fourteen selected route");
        assert!(matches!(
            historical_one_turn_route
                .propose(&call("file.read", json!({})))
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        assert!(
            !historical_one_turn_route.has_pending_or_leased_action_route(),
            "version-fourteen replay did not consume its one-turn route"
        );
        assert!(surface.has_pending_or_leased_action_route());
        // An empty-draft default is applied only when no exact one-turn
        // controller promise is pending. This mirrors fresh session staging
        // and prevents the route exposed by work.select from disappearing.
        if !surface.has_pending_or_leased_action_route() {
            surface
                .focus_planned_tools(&["draft.append".into()])
                .expect("bind empty-draft continuation");
        }
        assert_eq!(surface.selected_tools(), routed_tools);
        assert!(
            matches!(
                routed_tools[1].as_str(),
                "file.list"
                    | "project.context"
                    | "project.explore"
                    | "project.instructions"
                    | "project.map"
                    | "project.navigate"
                    | "project.search"
            ),
            "unexpected inspect route: {routed_tools:?}"
        );
        assert!(matches!(
            surface.propose(&call("file.read", json!({}))).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        assert!(surface.has_pending_or_leased_action_route());
        assert_eq!(
            surface.state().routed_work_area,
            Some(ModelWorkArea::Inspect)
        );
        assert!(surface.state().routed_action_consumed);
        let leased_inspect_tools = surface.selected_tools();
        assert!(
            leased_inspect_tools
                .iter()
                .any(|tool| tool.as_str() == "file.read")
        );
        assert!(
            leased_inspect_tools
                .iter()
                .any(|tool| tool.as_str() == WORK_SELECT_TOOL),
            "leased inspect route did not expose an explicit area switch"
        );
        let mut git_surface = adaptive_broker_surface(
            CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap(),
            &focus,
        );
        git_surface.synchronize_tactical_plan(true, true, false, true);
        let git_route = git_surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "git",
                    "outcome": "clone and pin the official public source repository",
                }),
            ))
            .expect("route ordinary Git work without candidate identities");
        assert!(matches!(
            git_route,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["selected_actions"] == json!([
                        "artifact.download",
                        "process.run",
                        "artifact.import"
                    ])
        ));
        assert!(
            git_surface
                .selected_tools()
                .iter()
                .all(|tool| { !controller_owned_model_hidden_action(tool.as_str()) })
        );
        let leased_state = surface.state();
        let mut historical_leased_state = leased_state.clone();
        historical_leased_state.version = 15;
        historical_leased_state.routed_tools.truncate(2);
        let historical_lease = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &historical_leased_state,
        )
        .expect("restore exact version-fifteen information lease");
        assert_eq!(historical_lease.state(), historical_leased_state);
        let mut restored_lease = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &serde_json::from_slice(&serde_json::to_vec(&leased_state).unwrap()).unwrap(),
        )
        .expect("restore a consumed information-route lease");
        restored_lease.synchronize_tactical_plan(true, true, false, false);
        let restored_lease_tools = restored_lease.selected_tools();
        for expected in ["file.read", WORK_SELECT_TOOL, "plan.update"] {
            assert!(
                restored_lease_tools
                    .iter()
                    .any(|tool| tool.as_str() == expected),
                "restored information lease missed {expected}: {restored_lease_tools:?}"
            );
        }
        assert!(matches!(
            restored_lease
                .propose(&call("file.read", json!({})))
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        let mut historical_state_with_lease = leased_state.clone();
        historical_state_with_lease.version = 14;
        assert!(matches!(
            CumulativeModelToolSurface::restore(
                &built,
                scope.clone(),
                &focus,
                &historical_state_with_lease,
            ),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        let mut lease_without_area = leased_state.clone();
        lease_without_area.routed_work_area = None;
        assert!(matches!(
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &lease_without_area,),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        let mut consumed_mutation_route = leased_state.clone();
        consumed_mutation_route.routed_work_area = Some(ModelWorkArea::Code);
        assert!(matches!(
            CumulativeModelToolSurface::restore(
                &built,
                scope.clone(),
                &focus,
                &consumed_mutation_route,
            ),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        let mut mislabeled_information_route = leased_state.clone();
        mislabeled_information_route.routed_work_area = Some(ModelWorkArea::Research);
        mislabeled_information_route.routed_action_consumed = false;
        assert!(matches!(
            CumulativeModelToolSurface::restore(
                &built,
                scope.clone(),
                &focus,
                &mislabeled_information_route,
            ),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        assert!(matches!(
            surface.propose(&call("file.read", json!({}))).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        assert!(surface.state().routed_action_consumed);

        let temporary_code_route = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "code",
                    "outcome": "create one source file in the durable draft workspace",
                }),
            ))
            .expect("route temporary code work");
        assert!(matches!(
            temporary_code_route,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
        ));
        let selected_code_action = surface
            .selected_tools()
            .into_iter()
            .next()
            .expect("temporary code route action");
        assert_ne!(selected_code_action.as_str(), WORK_SELECT_TOOL);
        assert!(matches!(
            surface
                .propose(&call(selected_code_action.as_str(), json!({})))
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == WORK_SELECT_TOOL),
            "selector did not return after the routed action was proposed"
        );
        let revised_to_inspection = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "inspect",
                    "outcome": "read the exact source before changing it",
                }),
            ))
            .expect("revise a temporary mutation route back to safe inspection");
        assert!(matches!(
            revised_to_inspection,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["selected_actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "file.read")
                    })
        ));
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "file.read")
        );
        let mut rejected_plan_recovery =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &surface.state())
                .expect("restore temporary inspection lease");
        rejected_plan_recovery.reconcile_tactical_plan_result("plan.update", Some("failed"));
        assert!(
            !rejected_plan_recovery.has_controller_action_route(),
            "a rejected plan update must clear the stale temporary lease"
        );
        rejected_plan_recovery
            .focus_planned_tools(&["code".into()])
            .expect("rebind the unchanged active step's code route");
        assert_eq!(
            rejected_plan_recovery.selected_tools(),
            vec![ToolName::parse(WORK_SELECT_TOOL).unwrap()],
            "the next turn must expose the authoritative active-step route, not old inspection tools"
        );
        let read_call = call("file.read", json!({}));
        assert!(matches!(
            surface.propose(&read_call).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        let no_match = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "code",
                    "outcome": "calculate astronomy ephemeris orbital elements",
                }),
            ))
            .expect("weak in-category selection settles without guessing");
        assert!(matches!(
            no_match,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "failed"
                    && result["error_code"] == "no_applicable_work_action"
                    && result["selected_actions"].as_array().is_some_and(Vec::is_empty)
        ));
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == WORK_SELECT_TOOL)
        );
        let mut research_surface = adaptive_broker_surface(
            CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap(),
            &focus,
        );
        research_surface.synchronize_tactical_plan(true, true, false, true);
        let research_route = research_surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "research",
                    "outcome": "Definitively determine the pcileech-fpga license (name + LICENSE file path) from the official GitHub repo.",
                }),
            ))
            .expect("explicit research area routes its sole adaptive action");
        assert!(matches!(
            research_route,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["selected_actions"][0] == "research.select"
        ));
        let mut scaffold_surface = adaptive_broker_surface(
            CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap(),
            &focus,
        );
        scaffold_surface.synchronize_tactical_plan(true, true, false, true);
        scaffold_surface.bind_draft_append_ready(false).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {
            result: scaffold_result,
        } = scaffold_surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area":"code",
                    "outcome":"Scaffold a package with module entry points and command line parsing",
                }),
            ))
            .unwrap()
        else {
            panic!("scaffold selection must settle as a controller result");
        };
        assert_eq!(scaffold_result["status"], "passed", "{scaffold_result:#}");
        assert!(
            scaffold_result["selected_actions"]
                .as_array()
                .is_some_and(|actions| { actions.iter().any(|action| action == DRAFT_BEGIN_TOOL) }),
            "scaffold route missed durable draft start: {scaffold_result:#}"
        );
        assert!(
            scaffold_surface
                .selected_tools()
                .iter()
                .all(|tool| tool.as_str() != WORK_SELECT_TOOL),
            "selector leaked beside its promised scaffold action"
        );
        let leave_information_lease = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area": "code",
                    "outcome": "use file.edit to change one exact source region",
                }),
            ))
            .expect("leave the leased inspection route explicitly");
        assert!(matches!(
            leave_information_lease,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["selected_actions"][0] == "file.edit"
        ));
        assert!(matches!(
            surface.propose(&call("file.edit", json!({}))).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.edit"
        ));
        let discovery = surface
            .propose(&call(
                "catalog.search",
                json!({
                    "query": "file.read",
                    "required_capabilities": [],
                    "max_results": 8,
                }),
            ))
            .expect("find exact suggested inspection tool");
        let CumulativeToolProposalDisposition::ControllerResult {
            result: discovery_result,
        } = discovery
        else {
            panic!("catalog search must settle in the controller")
        };
        assert_eq!(discovery_result["status"], "passed");
        assert!(
            discovery_result["instruction"]
                .as_str()
                .is_some_and(|instruction| instruction.contains("catalog.load"))
        );
        let deferred_name = discovery_result["deferred_tools"]
            .as_array()
            .and_then(|tools| tools.first())
            .and_then(serde_json::Value::as_str)
            .map(ToolName::parse)
            .transpose()
            .expect("valid deferred tool name")
            .expect("broad search retains a deferred alternative");
        assert_eq!(
            surface.selected_tools(),
            vec![
                ToolName::parse("file.read").unwrap(),
                ToolName::parse("catalog.load").unwrap(),
            ]
        );
        assert_eq!(
            surface.state().post_discovery_tool,
            Some(ToolName::parse("file.read").unwrap())
        );
        let pending_state = surface.state();
        let mut invalid_current_controller_handoff = pending_state.clone();
        invalid_current_controller_handoff.post_discovery_tool =
            Some(ToolName::parse("workspace.candidate.seal").unwrap());
        assert!(matches!(
            CumulativeModelToolSurface::restore(
                &built,
                scope.clone(),
                &focus,
                &invalid_current_controller_handoff,
            ),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        let mut version_five_pending_state = pending_state.clone();
        version_five_pending_state.version = 5;
        let mut version_five_pending = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &version_five_pending_state,
        )
        .expect("version-five pending turn remains exactly replayable");
        assert_eq!(
            version_five_pending.selected_tools(),
            vec![
                ToolName::parse("file.read").unwrap(),
                ToolName::parse("catalog.load").unwrap(),
            ]
        );
        version_five_pending.upgrade_model_interface();
        assert_eq!(
            version_five_pending.selected_tools(),
            vec![
                ToolName::parse("file.read").unwrap(),
                ToolName::parse("catalog.load").unwrap(),
            ]
        );
        let mut rejected_alternate =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &pending_state)
                .expect("restore search handoff before a rejected alternate");
        let rejected_load = rejected_alternate
            .propose(&call(
                "catalog.load",
                json!({
                    "catalog_revision": built.receipt().catalog_revision,
                    "name": "missing.tool",
                }),
            ))
            .expect("a rejected alternate remains a typed controller result");
        assert!(matches!(
            rejected_load,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "failed"
        ));
        assert_eq!(rejected_alternate.state(), pending_state);
        let mut alternate_pending =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &pending_state)
                .expect("restore search handoff with a deferred alternative");
        let alternate_load = alternate_pending
            .propose(&call(
                "catalog.load",
                json!({
                    "catalog_revision": built.receipt().catalog_revision,
                    "name": deferred_name,
                }),
            ))
            .expect("load the exact deferred alternative instead of the top result");
        assert!(matches!(
            alternate_load,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed" && result["loaded"] == deferred_name.as_str()
        ));
        assert_eq!(
            alternate_pending.selected_tools(),
            vec![deferred_name.clone()]
        );
        assert!(matches!(
            alternate_pending
                .propose(&call(deferred_name.as_str(), json!({})))
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name == deferred_name
        ));
        let mut redirected_pending =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &pending_state)
                .expect("restore handoff for output-limit redirection");
        assert!(
            redirected_pending
                .redirect_incomplete_post_discovery_tool("file.read", "draft.begin")
                .expect("redirect one attempted handoff")
        );
        assert_eq!(
            redirected_pending.selected_tools(),
            vec![ToolName::parse("draft.begin").unwrap()]
        );
        assert_eq!(
            redirected_pending.state().post_discovery_tool,
            Some(ToolName::parse("draft.begin").unwrap())
        );
        assert!(
            !redirected_pending
                .redirect_incomplete_post_discovery_tool("file.read", "draft.append")
                .expect("mismatched attempted handoff has no effect")
        );
        let mut restored_pending = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &serde_json::from_slice(&serde_json::to_vec(&pending_state).unwrap()).unwrap(),
        )
        .expect("restore exact post-discovery handoff");
        assert_eq!(restored_pending.state(), pending_state);
        assert!(matches!(
            restored_pending.propose(&call("catalog.search", json!({}))),
            Err(CumulativeToolSurfaceError::PostDiscoveryToolMismatch { .. })
        ));
        let read_call = call("file.read", json!({}));
        assert!(matches!(
            restored_pending.propose(&read_call).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        assert_eq!(restored_pending.state().post_discovery_tool, None);
        restored_pending
            .focus_exact_tool("draft.append")
            .expect("controller focuses the state-required successor");
        assert_eq!(
            restored_pending.selected_tools(),
            vec![ToolName::parse("draft.append").unwrap()]
        );
        restored_pending
            .focus_exact_tool("draft.append")
            .expect("repeating the same controller focus is idempotent");
        restored_pending.bind_draft_append_ready(false).unwrap();
        restored_pending
            .focus_planned_tools(&["draft.append".into(), "process.run".into()])
            .expect("activate the plan-bound route and adapt it to runtime draft state");
        assert_eq!(
            restored_pending.selected_tools(),
            vec![
                ToolName::parse("draft.begin").unwrap(),
                ToolName::parse("process.run").unwrap(),
                ToolName::parse("work.select").unwrap(),
            ]
        );
        restored_pending.synchronize_tactical_plan(true, true, false, false);
        assert_eq!(
            restored_pending.selected_tools().last(),
            Some(&ToolName::parse("plan.update").unwrap())
        );
        let mut historical_route_state = restored_pending.state();
        historical_route_state.version = 6;
        let historical_route = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &historical_route_state,
        )
        .expect("restore exact version-six plan route");
        assert!(
            historical_route
                .selected_tools()
                .iter()
                .all(|tool| tool.as_str() != WORK_SELECT_TOOL)
        );
        let adaptive_route_state = restored_pending.state();
        let mut historical_hard_route_state = adaptive_route_state.clone();
        historical_hard_route_state.version = 10;
        let mut historical_hard_route = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &historical_hard_route_state,
        )
        .expect("restore the exact historical hard plan route");
        let before_mismatch = historical_hard_route.state();
        assert!(matches!(
            historical_hard_route
                .propose(&call(
                    WORK_SELECT_TOOL,
                    json!({"area":"inspect", "outcome":"read one project file"}),
                ))
                .unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["error_code"] == "plan_area_mismatch"
        ));
        assert_eq!(historical_hard_route.state(), before_mismatch);
        assert!(matches!(
            restored_pending
                .propose(&call(
                    WORK_SELECT_TOOL,
                    json!({"area":"inspect", "outcome":"read fixtures/sample.jsonl to diagnose a failed replay check"}),
                ))
                .unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["plan_route_behavior"] == "temporary_adaptive_override"
                    && result["plan_objective_unchanged"] == true
                    && result["selected_actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "file.read")
                    })
                    && result["instruction"].as_str().is_some_and(|instruction| {
                        instruction.contains("temporary adaptive route")
                            && instruction.contains("plan.update only if")
                    })
        ));
        assert!(!restored_pending.state().plan_bound_route);
        assert!(
            restored_pending
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "file.read")
        );

        let mut run_override = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &adaptive_route_state,
        )
        .expect("restore current advisory route for a run override");
        run_override
            .focus_planned_tools(&["draft.begin".into()])
            .expect("activate the code-only plan route seen by the live model");
        let run_selection = run_override
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({
                    "area":"run",
                    "outcome":"Import-check supplychain_siege.resolve and confirm models/validate interfaces it uses",
                }),
            ))
            .unwrap();
        assert!(
            matches!(
                &run_selection,
                CumulativeToolProposalDisposition::ControllerResult { result }
                    if result["status"] == "passed"
                        && result["plan_route_behavior"] == "temporary_adaptive_override"
                        && result["selected_actions"].as_array().is_some_and(|actions| {
                            actions.first().is_some_and(|action| action == "process.run")
                        })
            ),
            "unexpected run work selection: {run_selection:?}"
        );
        assert_eq!(
            run_override.selected_tools().first(),
            Some(&ToolName::parse("process.run").unwrap())
        );

        let mut same_area_route = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &adaptive_route_state,
        )
        .expect("restore current advisory plan route");
        same_area_route.bind_draft_append_ready(false).unwrap();
        assert!(matches!(
            same_area_route
                .propose(&call(
                    WORK_SELECT_TOOL,
                    json!({"area":"code", "outcome":"begin a durable draft for project source"}),
                ))
                .unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["plan_route_behavior"] == "refined_or_unbound"
                    && result["plan_objective_unchanged"] == true
        ));
        assert_eq!(
            same_area_route.selected_tools(),
            vec![ToolName::parse(DRAFT_BEGIN_TOOL).unwrap()]
        );
        restored_pending.clear_planned_route();
        assert!(!restored_pending.state().plan_bound_route);
        restored_pending
            .focus_planned_tools(&["project.map".into()])
            .expect("activate a narrow inspect route");
        assert!(matches!(
            restored_pending
                .propose(&call(
                    WORK_SELECT_TOOL,
                    json!({"area":"inspect", "outcome":"read fixtures/sample.jsonl exact contents"}),
                ))
                .unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["selected_actions"].as_array().is_some_and(|actions| {
                        actions.iter().any(|action| action == "file.read")
                    })
        ));
        assert!(!restored_pending.state().plan_bound_route);
        assert!(
            restored_pending
                .selected_tools()
                .iter()
                .all(|tool| tool.as_str() != WORK_SELECT_TOOL)
        );
        restored_pending.clear_planned_route();
        assert!(matches!(
            restored_pending.focus_exact_tool("plan.update"),
            Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)
        ));
        let read_call = call("file.read", json!({}));
        assert!(matches!(
            surface.propose(&read_call).unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));
        assert_eq!(surface.state().post_discovery_tool, None);
        assert!(matches!(
            surface.propose(&call("project.map", json!({}))).unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["error_code"] == "tool_not_loaded"
        ));
        let mut model_visible_tool_count = 0_usize;
        for tool in built.catalog().registrations() {
            let name = tool.descriptor.name;
            let loaded = surface
                .propose(&call(
                    "catalog.load",
                    json!({
                        "catalog_revision": built.receipt().catalog_revision,
                        "name": name,
                    }),
                ))
                .unwrap();
            if controller_owned_model_hidden_action(name.as_str()) {
                assert!(matches!(
                    loaded,
                    CumulativeToolProposalDisposition::ControllerResult { result }
                        if result["status"] == "failed"
                            && result["error_code"] == "workflow_phase_mismatch"
                            && result["rejected_tool"] == name.as_str()
                ));
                assert!(
                    surface
                        .selected_tools()
                        .iter()
                        .all(|selected| selected != &name)
                );
                continue;
            }
            model_visible_tool_count += 1;
            assert!(
                matches!(loaded, CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"),
                "catalog.load did not load {name}"
            );
            assert_eq!(surface.selected_tools(), vec![name.clone()]);
            assert_eq!(surface.state().post_discovery_tool, Some(name.clone()));
            let action_call = call(name.as_str(), json!({}));
            assert!(matches!(
                surface.propose(&action_call).unwrap(),
                CumulativeToolProposalDisposition::ActionProposal { proposal }
                    if proposal.name == name
                        && proposal.call_id == action_call.call_id
                        && proposal.arguments == action_call.arguments
                        && proposal.catalog_revision == built.receipt().catalog_revision
            ));
            assert_eq!(surface.state().post_discovery_tool, None);
            assert!(surface.selected_tools().len() <= 9);
        }
        let expected_model_visible_count = built
            .receipt()
            .tools
            .iter()
            .filter(|name| !controller_owned_model_hidden_action(name.as_str()))
            .count();
        assert_eq!(model_visible_tool_count, expected_model_visible_count);
        assert_eq!(
            surface.historical_tool_names().len(),
            expected_model_visible_count
        );
        assert!(surface.reobserve(&built, &scope).unwrap().is_empty());
        surface.synchronize_tactical_plan(true, true, false, false);
        let restart_bytes = serde_json::to_vec(&surface.state()).unwrap();
        assert!(!String::from_utf8_lossy(&restart_bytes).contains("input_schema"));
        let restart_state = serde_json::from_slice(&restart_bytes).unwrap();
        let restored =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &restart_state)
                .unwrap();
        assert_eq!(restored.state(), surface.state());
        assert_eq!(restored.receipt(), surface.receipt());
        assert!(
            !restored
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.set")
        );
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.update")
        );
        assert!(
            !restored
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.read" || tool.as_str() == "catalog.load")
        );
        let mut version_five_state = surface.state();
        version_five_state.version = 5;
        let version_five =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &version_five_state)
                .expect("version-five fresh surface remains historically selectable");
        assert!(
            version_five
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.read")
        );
        assert!(
            version_five
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "catalog.load")
        );
        let mut version_three_state = surface.state();
        version_three_state.version = 3;
        version_three_state.tactical_plan_tool_mode = TacticalPlanToolMode::Act;
        CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &version_three_state)
            .expect("version-three act state remains replayable");
        let mut prior_version_state = surface.state();
        prior_version_state.version = 2;
        prior_version_state.tactical_plan_tool_mode = TacticalPlanToolMode::Update;
        CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &prior_version_state)
            .expect("version-two state remains replayable");
        prior_version_state.tactical_plan_tool_mode = TacticalPlanToolMode::Act;
        assert!(matches!(
            CumulativeModelToolSurface::restore(
                &built,
                scope.clone(),
                &focus,
                &prior_version_state
            ),
            Err(CumulativeToolSurfaceError::InvalidRestartState)
        ));
        let mut legacy_state = serde_json::to_value(surface.state()).unwrap();
        legacy_state["version"] = json!(1);
        legacy_state
            .as_object_mut()
            .unwrap()
            .remove("tactical_plan_tool_mode");
        let legacy_state = serde_json::from_value(legacy_state).unwrap();
        let legacy =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &legacy_state)
                .unwrap();
        assert!(
            legacy
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.set")
        );
        assert!(
            legacy
                .selected_tools()
                .iter()
                .any(|tool| tool.as_str() == "plan.update")
        );
        let prior = surface.receipt();
        let mut foreign_scope = scope.clone();
        foreign_scope.task_id = TaskId::new();
        assert!(matches!(
            surface.reobserve(&built, &foreign_scope),
            Err(CumulativeToolSurfaceError::ChangedPlanScope)
        ));
        assert_eq!(surface.receipt(), prior);
        assert!(matches!(
            surface.propose(&call("catalog.load", json!({"name": "file.read"}))).unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["loaded"] == "file.read"
                    && result["catalog_revision"] == built.receipt().catalog_revision
                    && result["requested_catalog_revision"].is_null()
                    && result["catalog_revision_normalized"] == false
        ));
    }

    #[test]
    fn current_catalog_discovery_offers_executable_entries_without_controller_identities() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::CATALOG_SEARCH_TOOL;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build complete route-audit catalog");
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into(), "process.run".into()],
            allow_additional_tool_requests: true,
            reason: "Audit every compact work-area entry".into(),
        };
        let cases = [
            ("inspect", "read the exact project file", "file.read"),
            ("code", "create a new source file", "file.write"),
            ("run", "compile and test the project", "process.run"),
            (
                "research",
                "research current official documentation",
                "research.select",
            ),
            (
                "browser",
                "start a browser session and open the application",
                "browser.session.start",
            ),
            (
                "git",
                "download and pin a public source repository",
                "artifact.download",
            ),
            (
                "docs",
                "create a LibreOffice document",
                "mcp.libreoffice.document_2ecreate",
            ),
            (
                "secrets",
                "generate a new scoped credential",
                "credential.generate",
            ),
            (
                "artifacts",
                "download a public artifact into quarantine",
                "artifact.download",
            ),
        ];

        for (area, outcome, expected_entry) in cases {
            let scope = CumulativeToolSurfaceScope {
                owner_id: OwnerId::new(),
                task_id: TaskId::new(),
                plan_id: PlanId::new(),
                plan_revision: 1,
                plan_integrity_sha256: Sha256Digest::hash(area.as_bytes()),
                node_id: PlanNodeId::new(),
            };
            let mut surface =
                CumulativeModelToolSurface::open(&built, scope, &focus).expect("open route audit");
            surface.synchronize_tactical_plan(true, true, false, true);
            surface.bind_draft_append_ready(false).unwrap();
            let result = surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_SEARCH_TOOL.into(),
                    arguments: json!({
                        "query": format!("{expected_entry} {outcome}"),
                        "required_capabilities": [],
                        "max_results": 8,
                    }),
                })
                .expect("search one current work area");
            let CumulativeToolProposalDisposition::ControllerResult { result } = result else {
                panic!("catalog.search did not settle for {area}");
            };
            assert_eq!(
                result["status"], "passed",
                "route failed for {area}: {result:#}"
            );
            let selected = surface.selected_tools();
            assert!(
                selected
                    .iter()
                    .any(|action| action.as_str() == expected_entry),
                "{area} route missed executable entry {expected_entry}: {selected:?}"
            );
            assert!(
                selected
                    .iter()
                    .all(|action| { !controller_owned_model_hidden_action(action.as_str()) })
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn current_surface_uses_model_directed_discovery_and_persists_loaded_tools() {
        use crate::cumulative_stage_issue::{STAGE_ISSUE_TOOL, STAGE_ISSUE_UPDATE_TOOL};
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceScope, WORK_SELECT_TOOL,
        };
        use local_ai_core::{
            MessageId, OwnerId, PlanId, PlanNodeId, StageIssueId, TaskId, ToolCallProposal,
        };
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::CATALOG_SEARCH_TOOL;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build complete cumulative catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"model-directed-plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec![
                "file.read".into(),
                "file.replace".into(),
                "process.run".into(),
            ],
            allow_additional_tool_requests: true,
            reason: "Recommendations remain advisory while the complete catalog is searchable"
                .into(),
        };
        let call = |name: &str, arguments| ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments,
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus)
            .expect("open current model-directed surface");
        let mut retained = surface.state();
        retained.version = 21;
        surface =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &retained).unwrap();
        surface.synchronize_tactical_plan(true, true, false, true);
        surface.bind_draft_append_ready(false).unwrap();

        let initial = surface.selected_tools();
        assert_eq!(surface.state().version, 21,);
        assert!(
            initial
                .iter()
                .any(|name| name.as_str() == CATALOG_SEARCH_TOOL)
        );
        assert!(initial.iter().any(|name| name.as_str() == "file.read"));
        assert!(initial.iter().all(|name| name.as_str() != WORK_SELECT_TOOL));
        assert!(
            initial
                .iter()
                .all(|name| name.as_str() != DRAFT_APPEND_TOOL)
        );

        let retired = surface
            .propose(&call(
                WORK_SELECT_TOOL,
                json!({"area":"inspect", "outcome":"read the source"}),
            ))
            .expect("a stale selector receives a typed migration result");
        assert!(matches!(
            retired,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "failed"
                    && result["error_code"] == "work_selection_retired"
                    && result["recoverable"] == true
        ));

        surface
            .focus_planned_tools(&["project.map".into()])
            .expect("bind one advisory recommendation");
        let planned = surface.selected_tools();
        assert!(planned.iter().any(|name| name.as_str() == "project.map"));
        assert!(
            planned
                .iter()
                .any(|name| name.as_str() == CATALOG_SEARCH_TOOL)
        );
        assert!(planned.iter().all(|name| name.as_str() != WORK_SELECT_TOOL));

        let searched = surface
            .propose(&call(
                CATALOG_SEARCH_TOOL,
                json!({
                    "query": "file.read exact source contents",
                    "required_capabilities": [],
                    "max_results": 8,
                }),
            ))
            .expect("search outside the advisory recommendation");
        assert!(matches!(
            searched,
            CumulativeToolProposalDisposition::ControllerResult { ref result }
                if result["status"] == "passed"
                    && (result["activated_tools"].as_array().is_some_and(|tools| {
                        tools.iter().any(|name| name == "file.read")
                    }) || result["already_active_tools"].as_array().is_some_and(|tools| {
                        tools.iter().any(|name| name == "file.read")
                    }))
        ));
        let CumulativeToolProposalDisposition::ControllerResult {
            result: first_search_result,
        } = &searched
        else {
            unreachable!("catalog.search settled as a controller result")
        };
        assert_eq!(first_search_result["effective_max_results"], 1);
        assert_eq!(
            first_search_result["result"]["matches"]
                .as_array()
                .expect("one visible recommendation")
                .len(),
            1
        );
        assert!(
            first_search_result["deferred_tools"]
                .as_array()
                .is_some_and(Vec::is_empty)
        );
        assert!(!surface.state().plan_bound_route);
        assert_eq!(
            surface.selected_tools(),
            vec![
                ToolName::parse("file.read").unwrap(),
                ToolName::parse(CATALOG_SEARCH_TOOL).unwrap(),
            ]
        );

        let refreshed = surface
            .propose(&call(
                CATALOG_SEARCH_TOOL,
                json!({
                    "query": "process.run compile and test the project",
                    "required_capabilities": [],
                    "max_results": 8,
                }),
            ))
            .expect("replace an unused recommendation with a clearer search");
        assert!(matches!(
            refreshed,
            CumulativeToolProposalDisposition::ControllerResult { ref result }
                if result["status"] == "passed"
                    && result["result"]["matches"][0]["tool"]["descriptor"]["name"]
                        == "process.run"
        ));
        assert_eq!(
            surface.selected_tools(),
            vec![
                ToolName::parse("process.run").unwrap(),
                ToolName::parse(CATALOG_SEARCH_TOOL).unwrap(),
            ]
        );

        surface
            .propose(&call(
                CATALOG_SEARCH_TOOL,
                json!({
                    "query": "file.read exact source contents",
                    "required_capabilities": [],
                    "max_results": 8,
                }),
            ))
            .expect("return to the exact read recommendation without an effect");
        assert!(matches!(
            surface
                .propose(&call("file.read", json!({"path":"src/lib.rs"})))
                .expect("model chooses the activated exact action"),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));

        let after_action = surface.selected_tools();
        assert!(
            after_action
                .iter()
                .any(|name| name.as_str() == CATALOG_SEARCH_TOOL)
        );
        assert!(after_action.iter().any(|name| name.as_str() == "file.read"));
        assert!(
            after_action
                .iter()
                .all(|name| name.as_str() != WORK_SELECT_TOOL)
        );

        let issue_id = StageIssueId::new();
        surface
            .bind_stage_issue(issue_id)
            .expect("bind the exact durable issue");
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == STAGE_ISSUE_TOOL)
        );
        surface
            .focus_exact_tool(DRAFT_BEGIN_TOOL)
            .expect("focus one recovery action while the issue remains pullable");
        assert_eq!(
            surface.selected_tools(),
            vec![
                ToolName::parse(DRAFT_BEGIN_TOOL).unwrap(),
                ToolName::parse(STAGE_ISSUE_TOOL).unwrap(),
            ]
        );
        surface
            .focus_exact_tool("file.read")
            .expect("restore the prior exact action while retaining the issue control");
        assert!(matches!(
            surface
                .propose(&call("file.read", json!({"path":"src/lib.rs"})))
                .expect("consume the restored exact action"),
            CumulativeToolProposalDisposition::ActionProposal { proposal }
                if proposal.name.as_str() == "file.read"
        ));

        let state = surface.state();
        let mut restored = CumulativeModelToolSurface::restore(
            &built,
            scope.clone(),
            &focus,
            &serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap(),
        )
        .expect("restore model-selected active schemas");
        restored.bind_draft_append_ready(false).unwrap();
        assert_eq!(restored.state(), state);
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == CATALOG_SEARCH_TOOL)
        );
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "file.read")
        );
        assert_eq!(restored.pending_stage_issue_id(), Some(issue_id));
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == STAGE_ISSUE_TOOL)
        );
        restored
            .mark_stage_issue_inspected(issue_id)
            .expect("advance the issue surface after its body was read");
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == STAGE_ISSUE_UPDATE_TOOL)
        );
        assert!(
            restored
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == STAGE_ISSUE_TOOL)
        );
        restored.clear_stage_issue(issue_id);
        assert_eq!(restored.pending_stage_issue_id(), None);
        assert!(
            restored
                .selected_tools()
                .iter()
                .all(|name| name.as_str() != STAGE_ISSUE_UPDATE_TOOL)
        );

        let unavailable_draft = restored
            .propose(&call(
                CATALOG_SEARCH_TOOL,
                json!({
                    "query": "draft.append",
                    "required_capabilities": [],
                    "max_results": 8,
                }),
            ))
            .expect("search respects authoritative no-open-draft state");
        assert!(matches!(
            unavailable_draft,
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["activated_tools"].as_array().is_some_and(|tools| {
                        tools.iter().all(|name| name != DRAFT_APPEND_TOOL)
                    })
        ));
        assert!(
            restored
                .selected_tools()
                .iter()
                .all(|name| name.as_str() != DRAFT_APPEND_TOOL)
        );
    }

    #[test]
    fn version_eighteen_search_handoff_replays_exactly() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceError, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::{CATALOG_LOAD_TOOL, CATALOG_SEARCH_TOOL};

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build replay catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"version-eighteen-replay"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Replay the R63.18 discovery handoff".into(),
        };
        let mut state = CumulativeModelToolSurface::open(&built, scope.clone(), &focus)
            .expect("open current surface")
            .state();
        state.version = 18;
        let mut surface = CumulativeModelToolSurface::restore(&built, scope, &focus, &state)
            .expect("restore version eighteen surface");
        surface.synchronize_tactical_plan(true, true, false, true);
        surface.bind_draft_append_ready(false).unwrap();
        let search = ToolCallProposal {
            call_id: MessageId::new(),
            name: CATALOG_SEARCH_TOOL.into(),
            arguments: json!({
                "query": "file.read exact source contents",
                "required_capabilities": [],
                "max_results": 8,
            }),
        };
        assert!(matches!(
            surface.propose(&search).expect("replay search"),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
                    && result["deferred_tools"].as_array().is_some_and(|tools| !tools.is_empty())
        ));
        assert_eq!(
            surface.selected_tools(),
            vec![
                ToolName::parse("file.read").unwrap(),
                ToolName::parse(CATALOG_LOAD_TOOL).unwrap(),
            ]
        );
        assert!(matches!(
            surface.propose(&search),
            Err(CumulativeToolSurfaceError::PostDiscoveryToolMismatch { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn adaptive_broker_independent_oracle_stress_exceeds_one_hundred_decisions() {
        use crate::cumulative_tool_surface::{
            ADAPTIVE_TOOL_BROKER_STATE_VERSION, CumulativeModelToolSurface,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope, WORK_SELECT_TOOL,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;

        // These labels are a frozen independent oracle: they are not produced
        // from catalog scores, search results, or the broker response. The
        // semantic descriptors come from the production registration
        // constructors for the deliberately high-confusion inspect, code,
        // secret, and research families.
        let cases = [
            (
                "inspect",
                "project.map",
                "inspect the structural architecture map and symbols",
            ),
            (
                "inspect",
                "project.search",
                "search project text paths symbols and references",
            ),
            (
                "inspect",
                "project.context",
                "compile bounded project context excerpts with provenance",
            ),
            (
                "inspect",
                "project.explore",
                "explore unseen repository source files as a useful batch",
            ),
            (
                "inspect",
                "project.navigate",
                "navigate symbol definitions callers callees and dependencies",
            ),
            (
                "inspect",
                "project.instructions",
                "resolve repository instructions rules for a target path",
            ),
            (
                "inspect",
                "file.list",
                "list entries in one project directory",
            ),
            (
                "inspect",
                "file.read",
                "read one exact project text source file",
            ),
            (
                "code",
                "file.replace",
                "create one complete small project file",
            ),
            (
                "code",
                "file.edit",
                "make a targeted exact old and new text repair",
            ),
            (
                "code",
                "file.patch",
                "inspect and apply a targeted contextual source patch",
            ),
            (
                "code",
                "draft.begin",
                "begin a staged large whole-file draft",
            ),
            (
                "code",
                "draft.append",
                "append continuation bytes to the open draft",
            ),
            (
                "code",
                "draft.inspect",
                "inspect the retained draft tail range and offset",
            ),
            (
                "code",
                "draft.rebase",
                "rebase a stale draft onto the current workspace revision",
            ),
            (
                "code",
                "draft.commit",
                "commit and atomically publish the staged draft",
            ),
            (
                "code",
                "draft.abandon",
                "abandon and close the open staged draft",
            ),
            (
                "secrets",
                "credential.generate",
                "generate and encrypt a new account password in the vault",
            ),
            (
                "secrets",
                "credential.list",
                "list credential metadata without revealing secret fields",
            ),
            (
                "secrets",
                "credential.handle.issue",
                "issue a scoped ephemeral credential handle",
            ),
            (
                "secrets",
                "credential.revoke",
                "revoke the current encrypted credential account",
            ),
            (
                "secrets",
                "credential.handle.revoke",
                "revoke only the ephemeral credential handle",
            ),
            (
                "research",
                "research.select",
                "research a current public question with cited sources",
            ),
        ];
        let perturbations = [
            "{base}",
            "Immediate outcome: {base}",
            "Without unrelated changes, {base}",
            "Continue the current objective and {base}",
            "Use the narrowest qualified action to {base}",
            "After checking retained state, {base}",
            "Do not browse or run unrelated commands; {base}",
        ];
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            semantic_broker_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build semantic broker benchmark catalog");
        let focus = PlanToolFocus {
            preferred_tools: vec!["project.map".into(), "file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Independent adaptive broker stress".into(),
        };
        let mut decisions = 0_u64;
        let mut top_one_hits = 0_u64;
        let mut top_three_hits = 0_u64;
        let mut loaded_schemas = 0_u64;
        let mut sequence_decisions = 0_u64;

        for (area, expected, base) in cases {
            for template in perturbations {
                decisions += 1;
                let outcome = template.replace("{base}", base);
                let scope = CumulativeToolSurfaceScope {
                    owner_id: OwnerId::new(),
                    task_id: TaskId::new(),
                    plan_id: PlanId::new(),
                    plan_revision: 1,
                    plan_integrity_sha256: Sha256Digest::hash(outcome.as_bytes()),
                    node_id: PlanNodeId::new(),
                };
                let opened = CumulativeModelToolSurface::open(&built, scope.clone(), &focus)
                    .expect("open independent broker decision");
                let mut historical_state = opened.state();
                historical_state.version = ADAPTIVE_TOOL_BROKER_STATE_VERSION;
                let mut surface =
                    CumulativeModelToolSurface::restore(&built, scope, &focus, &historical_state)
                        .expect("restore retained v17 adaptive broker");
                surface.synchronize_tactical_plan(true, true, false, true);
                surface.bind_draft_append_ready(expected != DRAFT_BEGIN_TOOL).unwrap();
                let CumulativeToolProposalDisposition::ControllerResult { result } = surface
                    .propose(&ToolCallProposal {
                        call_id: MessageId::new(),
                        name: WORK_SELECT_TOOL.into(),
                        arguments: json!({"area": area, "outcome": outcome}),
                    })
                    .expect("score independent broker decision")
                else {
                    panic!("work.select must settle inside the controller");
                };
                assert_eq!(
                    result["status"], "passed",
                    "broker decision failed: {result:#}"
                );
                let selected = result["selected_actions"]
                    .as_array()
                    .expect("bounded selected actions");
                assert!(
                    (1..=3).contains(&selected.len()),
                    "schema bound failed: {result:#}"
                );
                loaded_schemas += u64::try_from(selected.len()).expect("selected schema count");
                assert!(
                    selected.iter().all(|action| {
                        action.as_str().is_some_and(|name| {
                            !controller_owned_model_hidden_action(name)
                                && built
                                    .capability_entry(
                                        &ToolName::parse(name).expect("selected name"),
                                    )
                                    .is_ok_and(|entry| {
                                        entry.area
                                            == match area {
                                                "inspect" => CumulativeCapabilityArea::Inspect,
                                                "code" => CumulativeCapabilityArea::Code,
                                                "research" => CumulativeCapabilityArea::Research,
                                                "secrets" => CumulativeCapabilityArea::Secrets,
                                                _ => unreachable!("frozen oracle area"),
                                            }
                                    })
                        })
                    }),
                    "broker exposed an invalid action: {result:#}"
                );
                if selected.first().is_some_and(|action| action == expected) {
                    top_one_hits += 1;
                }
                if selected.iter().any(|action| action == expected) {
                    top_three_hits += 1;
                }
                if template == "{base}" && area == "inspect" {
                    assert!(matches!(
                        surface
                            .propose(&ToolCallProposal {
                                call_id: MessageId::new(),
                                name: expected.into(),
                                arguments: json!({}),
                            })
                            .expect("admit frozen-oracle inspect action"),
                        CumulativeToolProposalDisposition::ActionProposal { .. }
                    ));
                    surface
                        .record_settled_tool_outcome(expected, true)
                        .expect("retain successful sequence outcome");
                    let CumulativeToolProposalDisposition::ControllerResult { result } = surface
                        .propose(&ToolCallProposal {
                            call_id: MessageId::new(),
                            name: WORK_SELECT_TOOL.into(),
                            arguments: json!({"area": area, "outcome": base}),
                        })
                        .expect("rerank successful sequence action")
                    else {
                        panic!("sequence work.select must settle in controller");
                    };
                    sequence_decisions += 1;
                    assert_ne!(
                        result["selected_actions"][0], expected,
                        "successful settled action was not de-prioritized: {result:#}"
                    );
                }
            }
        }

        assert!(decisions >= 150, "benchmark became too small: {decisions}");
        assert_eq!(top_three_hits, decisions, "top-3 oracle recall regressed");
        assert!(
            top_one_hits * 100 >= decisions * 90,
            "top-1 oracle accuracy below 90%: {top_one_hits}/{decisions}"
        );
        assert!(
            loaded_schemas <= decisions * 3,
            "average schema load exceeded the three-schema budget"
        );
        eprintln!(
            "adaptive_broker_metrics oracle_decisions={decisions} sequence_decisions={sequence_decisions} top1={top_one_hits} top3={top_three_hits} invalid_exposures=0 loaded_schemas={loaded_schemas}"
        );
    }

    #[test]
    fn adaptive_plan_area_defers_schema_loading_and_reranks_after_use() {
        use crate::cumulative_tool_surface::{
            ADAPTIVE_TOOL_BROKER_STATE_VERSION, CumulativeModelToolSurface,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope, ModelWorkArea,
            WORK_SELECT_TOOL,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build adaptive broker catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"adaptive broker plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["project.map".into(), "file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Exercise model-directed deferred tool loading".into(),
        };
        let opened = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        let mut historical_state = opened.state();
        historical_state.version = ADAPTIVE_TOOL_BROKER_STATE_VERSION;
        let mut surface =
            CumulativeModelToolSurface::restore(&built, scope, &focus, &historical_state).unwrap();
        surface.synchronize_tactical_plan(true, true, false, true);
        surface
            .focus_planned_tools(&["inspect".into()])
            .expect("bind semantic plan area");
        assert_eq!(
            surface.selected_tools(),
            vec![ToolName::parse(WORK_SELECT_TOOL).unwrap()]
        );
        assert_eq!(
            surface.state().plan_bound_work_areas,
            vec![ModelWorkArea::Inspect]
        );

        let query = "explore and understand a large project repository through unseen source files";
        let CumulativeToolProposalDisposition::ControllerResult { result } = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: WORK_SELECT_TOOL.into(),
                arguments: json!({"area":"inspect", "outcome":query}),
            })
            .expect("search the qualified inspect catalog")
        else {
            panic!("work.select must return a controller result");
        };
        assert_eq!(result["status"], "passed");
        assert_eq!(result["selected_actions"][0], "project.explore");
        assert_eq!(
            result["recommendation_basis"]["policy"],
            "qualified_query_relevance_with_state_preconditions_and_settled_outcome_novelty_v1"
        );
        let initial_route = surface.selected_tools();
        assert!((1..=3).contains(&initial_route.len()));
        assert!(surface.state().plan_bound_work_areas.is_empty());

        assert!(matches!(
            surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "project.explore".into(),
                    arguments: json!({}),
                })
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
        surface
            .record_settled_tool_outcome("project.explore", true)
            .expect("retain settled adaptive action");
        let CumulativeToolProposalDisposition::ControllerResult { result } = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: WORK_SELECT_TOOL.into(),
                arguments: json!({"area":"inspect", "outcome":query}),
            })
            .expect("rerank an already-consumed information route")
        else {
            panic!("reselection must return a controller result");
        };
        let next = result["selected_actions"]
            .as_array()
            .and_then(|actions| actions.first())
            .and_then(serde_json::Value::as_str)
            .expect("one reranked inspect action");
        assert!(
            next != "project.explore",
            "settled-action novelty did not advance beyond project.explore: {result:#}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    #[cfg(target_os = "linux")]
    fn every_current_model_action_is_reachable_by_exact_catalog_search() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::CATALOG_SEARCH_TOOL;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            semantic_broker_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build complete reachability-audit catalog");
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Audit every current model action".into(),
        };

        for registration in built.catalog().registrations() {
            let name = registration.descriptor.name;
            if controller_owned_model_hidden_action(name.as_str())
                || crate::cumulative_tool_surface::legacy_writer_name(name.as_str())
            {
                continue;
            }
            built.capability_entry(&name).expect("capability entry");
            let scope = CumulativeToolSurfaceScope {
                owner_id: OwnerId::new(),
                task_id: TaskId::new(),
                plan_id: PlanId::new(),
                plan_revision: 1,
                plan_integrity_sha256: Sha256Digest::hash(name.as_str().as_bytes()),
                node_id: PlanNodeId::new(),
            };
            let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus)
                .expect("open route audit");
            surface.synchronize_tactical_plan(true, true, false, true);
            surface.bind_draft_append_ready(name.as_str() != DRAFT_BEGIN_TOOL).unwrap();
            let result = surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_SEARCH_TOOL.into(),
                    arguments: json!({
                        "query": name.as_str(),
                        "required_capabilities": [],
                        "max_results": 8,
                    }),
                })
                .expect("search exact current action");
            let CumulativeToolProposalDisposition::ControllerResult { result } = result else {
                panic!("catalog.search did not settle for {name}");
            };
            assert_eq!(result["status"], "passed", "route failed for {name}");
            assert!(
                surface
                    .selected_tools()
                    .iter()
                    .any(|action| action == &name),
                "exact current action {name} is disconnected: {result:#}"
            );
            let selected = surface.selected_tools();
            let native = crate::platform::selected_model_tools(&built, &selected)
                .expect("compile discovered native schemas");
            let actual = native
                .iter()
                .find(|definition| definition.name == name.as_str())
                .expect("discovered action reaches native model input");
            let current = built
                .catalog()
                .tool_definition(built.catalog().revision(), &name)
                .expect("current registered definition");
            assert_eq!(actual, &current, "stale native definition for {name}");
            let mut restored =
                CumulativeModelToolSurface::restore(&built, scope, &focus, &surface.state())
                    .expect("restore discovered tool surface");
            restored.bind_draft_append_ready(name.as_str() != DRAFT_BEGIN_TOOL).unwrap();
            assert_eq!(
                crate::platform::selected_model_tools(&built, &restored.selected_tools())
                    .expect("compile restored native schemas"),
                native,
                "restart changed discovered definitions for {name}"
            );
        }
    }

    #[test]
    fn unified_writer_retires_old_search_load_and_plan_routes() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        let catalog = super::full_catalog_stress_fixture();
        let focus = PlanToolFocus {
            preferred_tools: vec!["draft.begin".into(), "file.replace".into()],
            allow_additional_tool_requests: true,
            reason: "Migrate retained plan suggestions".into(),
        };
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"writer retirement"),
            node_id: PlanNodeId::new(),
        };
        let mut surface = CumulativeModelToolSurface::open(&catalog, scope, &focus).unwrap();
        surface.synchronize_tactical_plan(true, true, false, true);
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "file.write")
        );
        assert!(
            !surface
                .selected_tools()
                .iter()
                .any(|name| crate::cumulative_tool_surface::legacy_writer_name(name.as_str()))
        );
        for name in [
            "file.replace",
            "draft.begin",
            "draft.append",
            "draft.inspect",
            "draft.rebase",
            "draft.commit",
            "draft.abandon",
        ] {
            let searched = surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "catalog.search".into(),
                    arguments: json!({"query":name,"required_capabilities":[],"max_results":8}),
                })
                .unwrap();
            assert!(matches!(
                searched,
                CumulativeToolProposalDisposition::ControllerResult { .. }
            ));
            assert!(
                !surface
                    .selected_tools()
                    .iter()
                    .any(|tool| crate::cumulative_tool_surface::legacy_writer_name(tool.as_str()))
            );
            let loaded = surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "catalog.load".into(),
                    arguments: json!({"name":name}),
                })
                .unwrap();
            assert!(
                matches!(loaded,CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="failed")
            );
            // The underlying old action still exists for retained replay.
            assert!(
                catalog
                    .action_contract(&ToolName::parse(name).unwrap())
                    .is_ok()
            );
        }
        surface
            .focus_planned_tools(&["draft.append".into(), "draft.commit".into()])
            .unwrap();
        assert_eq!(
            surface.reasoning_focus_tools(),
            vec![ToolName::parse("file.write").unwrap()]
        );
    }

    #[test]
    fn semantic_catalog_router_is_bounded_to_the_current_shortlist() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeSemanticToolCandidate,
            CumulativeSemanticToolSelection, CumulativeSemanticToolSelector,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::{FILE_PATCH_TOOL, FILE_READ_TOOL};

        struct ReadSelector {
            calls: usize,
        }

        impl CumulativeSemanticToolSelector for ReadSelector {
            fn select_tool(
                &mut self,
                catalog_revision: u64,
                query: &str,
                candidates: &[CumulativeSemanticToolCandidate],
                observed_at_ms: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                self.calls += 1;
                assert!(catalog_revision > 0);
                assert_eq!(observed_at_ms, NOW_MS);
                assert!(query.starts_with("Read the exact current contents"));
                assert!(candidates.iter().any(|candidate| {
                    candidate.name.as_str() == FILE_READ_TOOL
                        && candidate.effects == vec![EffectClass::ReadOnly]
                }));
                assert!(
                    candidates
                        .iter()
                        .any(|candidate| candidate.name.as_str() == FILE_PATCH_TOOL)
                );
                Ok(Some(CumulativeSemanticToolSelection {
                    tool: ToolName::parse(FILE_READ_TOOL).expect("fixed file.read ID"),
                    additional_tools: Vec::new(),
                    evidence_sha256: Sha256Digest::hash(b"bounded semantic selection"),
                }))
            }
        }

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build semantic-router catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"semantic router plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["project.map".into()],
            allow_additional_tool_requests: true,
            reason: "Exercise bounded semantic catalog routing".into(),
        };
        let mut surface =
            CumulativeModelToolSurface::open(&built, scope, &focus).expect("open tool surface");
        surface.synchronize_tactical_plan(true, true, false, true);
        let mut selector = ReadSelector { calls: 0 };
        let result = surface
            .propose_with_semantic_selector(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL.into(),
                    arguments: json!({
                        "query": "Read the exact current contents of an existing file at lease_ledger/core.py to get precise lines for patching",
                        "required_capabilities": [],
                        "max_results": 8,
                    }),
                },
                Some(&mut selector),
                NOW_MS,
            )
            .expect("route semantic search");
        let CumulativeToolProposalDisposition::ControllerResult { result } = result else {
            panic!("catalog.search must settle inside the controller");
        };
        assert_eq!(selector.calls, 1);
        assert_eq!(result["status"], "passed");
        assert_eq!(result["semantic_router"]["mode"], "small_model");
        assert_eq!(result["semantic_router"]["selected_tool"], FILE_READ_TOOL);
        assert_eq!(result["activated_tools"][0], FILE_READ_TOOL);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn automatic_and_manual_discovery_share_catalog_without_controlling_actions() {
        use crate::cumulative_tool_surface::*;
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        struct Selector(usize);
        impl CumulativeSemanticToolSelector for Selector {
            fn select_tool(
                &mut self,
                _: u64,
                _: &str,
                candidates: &[CumulativeSemanticToolCandidate],
                _: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                self.0 += 1;
                assert!(
                    candidates
                        .iter()
                        .any(|candidate| candidate.name.as_str() == "file.read")
                );
                Ok(Some(CumulativeSemanticToolSelection {
                    tool: ToolName::parse("file.read").unwrap(),
                    additional_tools: Vec::new(),
                    evidence_sha256: Sha256Digest::hash(b"retained router selection"),
                }))
            }
        }
        let built = super::full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.patch".into()],
            allow_additional_tool_requests: true,
            reason: "Test advisory discovery".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        surface.synchronize_tactical_plan(true, true, false, true);
        let query =
            "Read the exact current contents of an existing source file to get lines for patching";
        let mut selector = Selector(0);
        surface
            .prepare_automatic_discovery(query, &mut selector, NOW_MS)
            .unwrap();
        assert_eq!(selector.0, 1);
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "file.read")
        );
        let cached_state = surface.state();
        assert_eq!(
            surface.reasoning_focus_tools(),
            vec![ToolName::parse("file.read").unwrap()]
        );
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "file.patch")
        );
        surface
            .prepare_automatic_discovery(query, &mut selector, NOW_MS)
            .unwrap();
        assert_eq!(
            selector.0, 1,
            "unchanged intent must reuse prepared schemas"
        );
        let mut restored =
            CumulativeModelToolSurface::restore(&built, scope, &focus, &cached_state).unwrap();
        assert_eq!(restored.state(), cached_state);
        let disposition = restored
            .propose_with_semantic_selector(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "catalog.search".into(),
                    arguments: json!({"query":query,"required_capabilities":[],"max_results":8}),
                },
                Some(&mut selector),
                NOW_MS,
            )
            .unwrap();
        assert_eq!(
            selector.0, 1,
            "manual search must not invoke the small model"
        );
        let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
            panic!("search executed an action")
        };
        assert_eq!(result["discovery_mode"], "manual");
        assert!(
            result["result"]["matches"].as_array().unwrap().len() > 1,
            "manual search retains choices"
        );
        restored
            .prepare_automatic_discovery("execute a command", &mut selector, NOW_MS)
            .unwrap();
        assert_eq!(selector.0, 1, "explicit manual handoff takes precedence");
        assert_eq!(
            restored.reasoning_focus_tools(),
            vec![
                restored
                    .state()
                    .post_discovery_tool
                    .clone()
                    .expect("manual recommendation")
            ],
            "manual intent overrides the retained automatic recommendation for effort too",
        );
        for name in [
            "catalog.search",
            "catalog.auto_search",
            "catalog.load",
            "file.read",
        ] {
            assert!(
                restored
                    .selected_tools()
                    .iter()
                    .any(|tool| tool.as_str() == name),
                "missing {name}"
            );
        }
        assert!(matches!(
            restored
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "file.read".into(),
                    arguments: json!({"path":"core.py"})
                })
                .unwrap(),
            CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ranked_automatic_choices_preserve_cache_restart_and_manual_override() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeSemanticToolCandidate,
            CumulativeSemanticToolSelection, CumulativeSemanticToolSelector,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        struct Ranked(usize);
        impl CumulativeSemanticToolSelector for Ranked {
            fn select_tool(
                &mut self,
                _: u64,
                _: &str,
                _: &[CumulativeSemanticToolCandidate],
                _: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                panic!("ranked method required")
            }
            fn select_tools(
                &mut self,
                _: u64,
                _: &str,
                candidates: &[CumulativeSemanticToolCandidate],
                limit: usize,
                _: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                self.0 += 1;
                let names = [
                    "file.read",
                    "file.edit",
                    "file.patch",
                    "file.write",
                    "file.list",
                ];
                assert!(
                    names[..limit]
                        .iter()
                        .all(|name| candidates.iter().any(|c| c.name.as_str() == *name))
                );
                Ok(Some(CumulativeSemanticToolSelection {
                    tool: ToolName::parse(names[0]).unwrap(),
                    additional_tools: names[1..limit]
                        .iter()
                        .map(|name| ToolName::parse(*name).unwrap())
                        .collect(),
                    evidence_sha256: Sha256Digest::hash(b"ranked selection"),
                }))
            }
        }
        let built = super::full_catalog_stress_fixture();
        for (limit, explicit) in [3, 4, 5]
            .into_iter()
            .flat_map(|limit| [(limit, false), (limit, true)])
        {
            let scope = CumulativeToolSurfaceScope {
                owner_id: OwnerId::new(),
                task_id: TaskId::new(),
                plan_id: PlanId::new(),
                plan_revision: 1,
                plan_integrity_sha256: Sha256Digest::hash(b"ranked tools"),
                node_id: PlanNodeId::new(),
            };
            let focus = PlanToolFocus {
                preferred_tools: vec!["file.read".into(), "file.patch".into()],
                allow_additional_tool_requests: true,
                reason: "ranked recommendations".into(),
            };
            let mut surface =
                CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
            surface.synchronize_tactical_plan(true, true, false, true);
            surface.bind_automatic_recommendation_limit(limit).unwrap();
            let query = "Read edit patch replace list contents of a source file";
            let mut selector = Ranked(0);
            if explicit {
                surface
                    .propose_with_semantic_selector(
                        &ToolCallProposal {
                            call_id: MessageId::new(),
                            name: "catalog.auto_search".into(),
                            arguments: json!({"query":query,"required_capabilities":[],"max_results":8}),
                        },
                        Some(&mut selector),
                        NOW_MS,
                    )
                    .unwrap();
            } else {
                surface
                    .prepare_automatic_discovery(query, &mut selector, NOW_MS)
                    .unwrap();
            }
            assert_eq!(selector.0, 1);
            let chosen =
                &surface.automatic_discovery().unwrap().result["semantic_router"]["selected_tools"];
            assert_eq!(chosen.as_array().unwrap().len(), limit);
            assert!(
                surface.state().post_discovery_tool.is_none(),
                "recommendations must not pin the first choice"
            );
            for name in [
                "file.read",
                "file.edit",
                "file.patch",
                "file.write",
                "file.list",
            ]
            .into_iter()
            .take(limit)
            {
                assert!(
                    surface
                        .selected_tools()
                        .iter()
                        .any(|tool| tool.as_str() == name),
                    "cache evicted {name}"
                );
            }
            assert_eq!(
                surface.reasoning_focus_tools(),
                [
                    "file.read",
                    "file.edit",
                    "file.patch",
                    "file.write",
                    "file.list"
                ]
                .into_iter()
                .take(limit)
                .map(|name| ToolName::parse(name).unwrap())
                .collect::<Vec<_>>(),
                "advisory choices classify effort together without pinning the first rank"
            );
            let state = surface.state();
            let mut restored =
                CumulativeModelToolSurface::restore(&built, scope, &focus, &state).unwrap();
            assert_eq!(restored.state(), state);
            assert_eq!(restored.selected_tools(), surface.selected_tools());
            restored.bind_automatic_recommendation_limit(limit).unwrap();
            restored.bind_open_external_handles(&[]);
            restored
                .prepare_automatic_discovery(query, &mut selector, NOW_MS)
                .unwrap();
            assert_eq!(
                selector.0, 1,
                "fresh restart binding must preserve a valid ranked cache"
            );
            // An alternative action, rather than the first recommendation, is admitted.
            assert!(matches!(
                restored
                    .propose(&ToolCallProposal {
                        call_id: MessageId::new(),
                        name: "file.edit".into(),
                        arguments: json!({"path":"core.py","old_text":"a","new_text":"b"})
                    })
                    .unwrap(),
                CumulativeToolProposalDisposition::ActionProposal { .. }
            ));
            surface
                .prepare_automatic_discovery(query, &mut selector, NOW_MS)
                .unwrap();
            assert_eq!(
                selector.0, 1,
                "unchanged intent reuses the ranked recommendation"
            );
            surface.propose_with_semantic_selector(&ToolCallProposal { call_id:MessageId::new(),name:"catalog.search".into(),
                arguments:json!({"query":"file.read","required_capabilities":[],"max_results":1}) }, Some(&mut selector), NOW_MS).unwrap();
            surface
                .prepare_automatic_discovery("run commands", &mut selector, NOW_MS)
                .unwrap();
            assert_eq!(
                selector.0, 1,
                "manual search retains precedence and bypasses the helper"
            );
        }
    }

    #[test]
    fn absent_handles_exclude_unusable_automatic_choices_without_retiring_tools() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{OwnerId, PlanId, PlanNodeId, TaskId};
        use local_ai_memory::PlanToolFocus;
        let built = super::full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"handles"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "handles".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope, &focus).unwrap();
        surface.bind_open_external_handles(&[]);
        assert!(
            !surface.automatic_recommendation_ready(
                &ToolName::parse("terminal.session.write").unwrap()
            )
        );
        assert!(
            surface.automatic_recommendation_ready(
                &ToolName::parse("terminal.session.start").unwrap()
            )
        );
        surface
            .bind_open_external_handles(&["terminal:019fa310-9f8b-7d10-8a4d-834140211e58".into()]);
        assert!(
            surface.automatic_recommendation_ready(
                &ToolName::parse("terminal.session.write").unwrap()
            )
        );
        assert_eq!(built.catalog().registrations().len(), 50);
    }

    #[test]
    fn owner_monitored_surface_allows_actions_before_plans_and_preserves_restart_choices() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{OwnerId, PlanId, PlanNodeId, TaskId};
        use local_ai_memory::PlanToolFocus;
        let built = super::full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"owner monitored"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into(), "process.run".into()],
            allow_additional_tool_requests: true,
            reason: "owner monitored".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        surface.upgrade_model_interface();
        surface.synchronize_tactical_plan(false, false, false, false);
        assert_eq!(
            surface
                .selected_tools()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["strategy.set"]
        );
        surface.bind_owner_monitoring(true);
        let names = surface
            .selected_tools()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        for expected in [
            "file.read",
            "process.run",
            "catalog.search",
            "catalog.auto_search",
            "checklist",
            "plan.set",
            "plan.read",
        ] {
            assert!(
                names.iter().any(|name| name == expected),
                "missing {expected}"
            );
        }
        assert!(!names.iter().any(|name| name == "plan.update"));
        let restored =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &surface.state())
                .unwrap();
        assert_eq!(restored.selected_tools(), surface.selected_tools());
        assert!(restored.state().owner_monitored);
        assert!(!names.iter().any(|name| name.starts_with("strategy.")));
        let mut legacy = surface.state();
        legacy.version = 27;
        let legacy = CumulativeModelToolSurface::restore(&built, scope, &focus, &legacy).unwrap();
        assert!(
            legacy
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "strategy.set")
        );
        assert!(
            legacy
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "strategy.advance")
        );
        assert!(
            !legacy
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "checklist")
        );

        assert!(matches!(
            surface
                .propose(&local_ai_core::ToolCallProposal {
                    call_id: local_ai_core::MessageId::new(),
                    name: "file.read".into(),
                    arguments: json!({"path":"core.py"}),
                })
                .unwrap(),
            crate::cumulative_tool_surface::CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
        surface.synchronize_tactical_plan(false, true, false, true);
        assert!(surface.selected_tools().iter().any(|name| name.as_str() == "plan.update"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn owner_can_pause_checklist_without_requiring_stages_or_steps() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{OwnerId, PlanId, PlanNodeId, TaskId};
        use local_ai_memory::PlanToolFocus;
        let built = super::full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"owner monitored"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into(), "process.run".into()],
            allow_additional_tool_requests: true,
            reason: "owner monitored".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        surface.upgrade_model_interface();
        surface.synchronize_tactical_plan(false, false, false, false);
        surface.bind_owner_monitoring(true);
        let mut paused = surface;
        paused.bind_checklist_enabled(false);
        let paused_names = paused.selected_tools();
        assert!(!paused.uses_checklist());
        assert!(!paused_names.iter().any(|name| name.as_str() == "checklist"));
        for expected in [
            "strategy.set",
            "strategy.advance",
            "plan.set",
            "plan.read",
            "file.read",
            "process.run",
            "catalog.auto_search",
        ] {
            assert!(
                paused_names.iter().any(|name| name.as_str() == expected),
                "missing {expected}"
            );
        }
        let definitions = crate::platform::selected_model_tools(&built, &paused_names).unwrap();
        for definition in definitions.iter().filter(|definition| {
            definition.name.starts_with("strategy.") || definition.name.starts_with("plan.")
        }) {
            assert!(
                definition.description.contains("optional")
                    || definition.description.contains("does not require")
            );
            assert!(!definition.description.contains("checklist"));
        }
        let mut paused =
            CumulativeModelToolSurface::restore(&built, scope.clone(), &focus, &paused.state())
                .unwrap();
        assert!(paused.state().checklist_disabled);
        assert!(!paused_names.iter().any(|name| name.as_str() == "plan.update"));
        assert_eq!(paused.selected_tools(), paused_names);
        // No strategy or step exists: work still executes directly.
        assert!(matches!(
            paused
                .propose(&local_ai_core::ToolCallProposal {
                    call_id: local_ai_core::MessageId::new(),
                    name: "file.read".into(),
                    arguments: json!({"path":"core.py"}),
                })
                .unwrap(),
            crate::cumulative_tool_surface::CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
        paused.bind_checklist_enabled(true);
        assert!(paused.uses_checklist());
        assert!(!paused.state().checklist_disabled);
    }

    #[test]
    fn exact_catalog_id_bypasses_semantic_inference() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeSemanticToolCandidate,
            CumulativeSemanticToolSelection, CumulativeSemanticToolSelector,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::FILE_READ_TOOL;

        struct MustNotRun(usize);

        impl CumulativeSemanticToolSelector for MustNotRun {
            fn select_tool(
                &mut self,
                _catalog_revision: u64,
                _query: &str,
                _candidates: &[CumulativeSemanticToolCandidate],
                _observed_at_ms: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                self.0 += 1;
                Err("exact-name search incorrectly reached semantic inference".into())
            }
        }

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build exact-name catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"exact-name router bypass"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["project.map".into()],
            allow_additional_tool_requests: true,
            reason: "Exact tool IDs do not require inference".into(),
        };
        let mut surface =
            CumulativeModelToolSurface::open(&built, scope, &focus).expect("open tool surface");
        surface.synchronize_tactical_plan(true, true, false, true);
        let mut selector = MustNotRun(0);
        let result = surface
            .propose_with_semantic_selector(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL.into(),
                    arguments: json!({
                        "query": FILE_READ_TOOL,
                        "required_capabilities": [],
                        "max_results": 8,
                    }),
                },
                Some(&mut selector),
                NOW_MS,
            )
            .expect("route exact-name search");
        let CumulativeToolProposalDisposition::ControllerResult { result } = result else {
            panic!("catalog.search must settle inside the controller");
        };
        assert_eq!(selector.0, 0);
        assert_eq!(result["status"], "passed");
        assert_eq!(result["semantic_router"]["mode"], "exact_name");
        assert_eq!(result["activated_tools"][0], FILE_READ_TOOL);
    }

    #[test]
    fn semantic_router_failure_preserves_the_lexical_fallback() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeSemanticToolCandidate,
            CumulativeSemanticToolSelection, CumulativeSemanticToolSelector,
            CumulativeToolProposalDisposition, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;
        use local_ai_tools::FILE_READ_TOOL;

        struct UnavailableSelector;

        impl CumulativeSemanticToolSelector for UnavailableSelector {
            fn select_tool(
                &mut self,
                _catalog_revision: u64,
                _query: &str,
                _candidates: &[CumulativeSemanticToolCandidate],
                _observed_at_ms: i64,
            ) -> Result<Option<CumulativeSemanticToolSelection>, String> {
                Err("bounded router unavailable".into())
            }
        }

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("build fallback catalog");
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"semantic fallback"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["project.map".into()],
            allow_additional_tool_requests: true,
            reason: "Router degradation must preserve the baseline".into(),
        };
        let mut surface =
            CumulativeModelToolSurface::open(&built, scope, &focus).expect("open tool surface");
        surface.synchronize_tactical_plan(true, true, false, true);
        let mut selector = UnavailableSelector;
        let result = surface
            .propose_with_semantic_selector(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL.into(),
                    arguments: json!({
                        "query": "Read the exact current contents of an existing file at lease_ledger/core.py to get precise lines for patching",
                        "required_capabilities": [],
                        "max_results": 8,
                    }),
                },
                Some(&mut selector),
                NOW_MS,
            )
            .expect("fall back to lexical routing");
        let CumulativeToolProposalDisposition::ControllerResult { result } = result else {
            panic!("catalog.search must settle inside the controller");
        };
        assert_eq!(result["status"], "passed");
        assert_eq!(result["semantic_router"]["mode"], "lexical_fallback");
        assert_eq!(result["semantic_router"]["status"], "router_failed");
        assert_eq!(result["activated_tools"][0], FILE_READ_TOOL);
    }

    #[test]
    fn model_surface_evicts_changed_schema_even_when_rebuilt_revision_number_matches() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolProposalDisposition,
            CumulativeToolSurfaceScope,
        };
        use local_ai_core::{MessageId, OwnerId, PlanId, PlanNodeId, TaskId, ToolCallProposal};
        use local_ai_memory::PlanToolFocus;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .unwrap();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: false,
            reason: "Read current candidate".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&built, scope.clone(), &focus).unwrap();
        assert!(matches!(
            surface
                .propose(&ToolCallProposal {
                    call_id: MessageId::new(),
                    name: "catalog.load".into(),
                    arguments: json!({
                        "catalog_revision": built.receipt().catalog_revision,
                        "name": "file.read",
                    }),
                })
                .unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["status"] == "passed"
        ));
        assert_eq!(
            surface.state().post_discovery_tool,
            Some(ToolName::parse("file.read").unwrap())
        );
        let mut changed_families = complete_families(&policy);
        for family in &mut changed_families {
            for registration in &mut family.registrations {
                if registration.descriptor.name.as_str() == "file.read" {
                    registration.input_schema = json!({"type": "object",
                        "properties": {"new_required_field": {"type": "string"}},
                        "required": ["new_required_field"], "additionalProperties": false});
                }
            }
        }
        let changed = build_cumulative_tool_catalog(
            &policy,
            changed_families,
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .unwrap();
        assert_eq!(
            built.receipt().catalog_revision,
            changed.receipt().catalog_revision
        );
        let restart_state = surface.state();
        assert!(matches!(
            CumulativeModelToolSurface::restore(&changed, scope.clone(), &focus, &restart_state),
            Err(
                crate::cumulative_tool_surface::CumulativeToolSurfaceError::Discovery(
                    local_ai_tools::DynamicCatalogEnvironmentError::State(_)
                )
            )
        ));
        let fresh = CumulativeModelToolSurface::restore_for_fresh_turn(
            &changed, scope.clone(), &focus, &restart_state,
        ).unwrap();
        assert_eq!(fresh.selected_tools(), surface.selected_tools());
        assert_eq!(fresh.historical_tool_names(), surface.historical_tool_names());
        assert_ne!(fresh.state().dynamic_catalog.presented_tools,
            restart_state.dynamic_catalog.presented_tools);
        assert_eq!(surface.state(), restart_state, "historical request remains immutable");
        let mut foreign_scope = scope.clone();
        foreign_scope.task_id = TaskId::new();
        assert!(CumulativeModelToolSurface::restore_for_fresh_turn(
            &changed, foreign_scope, &focus, &restart_state,
        ).is_err());
        assert_eq!(
            surface.reobserve(&changed, &scope).unwrap(),
            vec![ToolName::parse("file.read").unwrap()]
        );
        assert_eq!(surface.state().post_discovery_tool, None);
        assert!(
            matches!(surface.propose(&ToolCallProposal { call_id: MessageId::new(),
            name: "file.read".into(), arguments: json!({}) }).unwrap(),
            CumulativeToolProposalDisposition::ControllerResult { result }
                if result["error_code"] == "tool_not_loaded")
        );
        assert_eq!(surface.historical_tool_names(), vec!["file.read"]);
    }

    #[test]
    fn live_catalog_receipt_binds_runtime_profile_evidence() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut built = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("complete catalog");
        let previous_integrity = built.receipt().integrity_sha256;
        let runtime_profile = Sha256Digest::hash(b"exact-live-runtime-profile");

        built
            .bind_runtime_profile_evidence(runtime_profile)
            .expect("bind live runtime profile");

        assert_eq!(
            built.receipt().runtime_profile_evidence_sha256,
            Some(runtime_profile)
        );
        assert_ne!(built.receipt().integrity_sha256, previous_integrity);
        built.verify(&policy).expect("bound receipt integrity");
        assert!(matches!(
            built.bind_runtime_profile_evidence(super::zero_digest()),
            Err(CumulativeToolCatalogError::MissingRuntimeProfileEvidence)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn semantic_catalog_identity_ignores_only_observation_time() {
        use crate::cumulative_tool_surface::{
            CumulativeModelToolSurface, CumulativeToolSurfaceScope,
        };
        use local_ai_core::{OwnerId, PlanId, PlanNodeId, TaskId};
        use local_ai_memory::PlanToolFocus;

        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let runtime_profile = Sha256Digest::hash(b"stable-runtime-profile");
        let mut first = build_cumulative_tool_catalog(
            &policy,
            complete_families(&policy),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .expect("first catalog");
        first
            .bind_runtime_profile_evidence(runtime_profile)
            .expect("bind first runtime");
        let mut refreshed_families = complete_families(&policy);
        for registration in refreshed_families
            .iter_mut()
            .flat_map(|family| family.registrations.iter_mut())
        {
            registration.descriptor.health.checked_at_ms = NOW_MS + 1_000;
        }
        let mut refreshed = build_cumulative_tool_catalog(
            &policy,
            refreshed_families,
            NOW_MS + 1_000,
            ToolSchemaLimits::default(),
        )
        .expect("refreshed catalog");
        refreshed
            .bind_runtime_profile_evidence(runtime_profile)
            .expect("bind refreshed runtime");

        assert_ne!(
            first.receipt().integrity_sha256,
            refreshed.receipt().integrity_sha256
        );
        assert_eq!(
            first.semantic_integrity_sha256().expect("first semantic"),
            refreshed
                .semantic_integrity_sha256()
                .expect("refreshed semantic")
        );
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"recovery-plan"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "Recovery fixture".into(),
        };
        let original = CumulativeModelToolSurface::open(&first, scope.clone(), &focus)
            .expect("open original surface")
            .state();
        let first_semantic = first.semantic_integrity_sha256().expect("first semantic");
        let restored = CumulativeModelToolSurface::restore_after_preflight_recovery(
            &refreshed,
            scope.clone(),
            &focus,
            &original,
            first_semantic,
            runtime_profile,
        )
        .expect("restore through timestamp-only catalog refresh")
        .state();
        let mut expected = original;
        expected.catalog_integrity_sha256 = refreshed.receipt().integrity_sha256;
        assert_eq!(restored, expected);

        let mut changed_families = complete_families(&policy);
        changed_families
            .iter_mut()
            .flat_map(|family| family.registrations.iter_mut())
            .find(|registration| registration.descriptor.name.as_str() == "file.read")
            .expect("file.read registration")
            .input_schema = json!({
            "type": "object",
            "properties": {"changed": {"type": "string"}},
            "required": ["changed"],
            "additionalProperties": false
        });
        let mut changed = build_cumulative_tool_catalog(
            &policy,
            changed_families,
            NOW_MS + 1_000,
            ToolSchemaLimits::default(),
        )
        .expect("changed catalog");
        changed
            .bind_runtime_profile_evidence(runtime_profile)
            .expect("bind changed runtime");
        assert_ne!(
            first_semantic,
            changed
                .semantic_integrity_sha256()
                .expect("changed semantic")
        );
        assert!(matches!(
            CumulativeModelToolSurface::restore_after_preflight_recovery(
                &changed,
                scope,
                &focus,
                &expected,
                first_semantic,
                runtime_profile,
            ),
            Err(crate::cumulative_tool_surface::CumulativeToolSurfaceError::InvalidRestartState)
        ));
    }

    #[test]
    fn completed_turn_replay_preserves_contracts_across_runtime_reobservation() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut original = build_cumulative_tool_catalog(&policy, complete_families(&policy),
            NOW_MS, ToolSchemaLimits::default()).unwrap();
        original.bind_runtime_profile_evidence(Sha256Digest::hash(b"old-runtime")).unwrap();
        let refresh = |change: u8| {
            let mut families = complete_families(&policy);
            for registration in families.iter_mut().flat_map(|family| &mut family.registrations) {
                registration.descriptor.health.checked_at_ms = NOW_MS + 1_000;
                if registration.descriptor.name.as_str() == "file.read" {
                    match change {
                        1 => registration.input_schema = json!({"type":"object","properties":{"changed":{"type":"string"}},"additionalProperties":false}),
                        2 => registration.descriptor.health.detail.push_str(" changed"),
                        3 => registration.descriptor.summary.push_str(" changed"),
                        _ => {},
                    }
                }
            }
            let mut catalog = build_cumulative_tool_catalog(&policy, families, NOW_MS + 1_000,
                ToolSchemaLimits::default()).unwrap();
            catalog.bind_runtime_profile_evidence(Sha256Digest::hash(b"replacement-runtime")).unwrap();
            catalog
        };
        let current = refresh(0);
        assert_ne!(original.receipt().integrity_sha256, current.receipt().integrity_sha256);
        assert_ne!(original.semantic_integrity_sha256().unwrap(), current.semantic_integrity_sha256().unwrap());
        current.verify_completed_turn_contract(original.receipt()).unwrap();
        assert!(refresh(1).verify_completed_turn_contract(original.receipt()).is_err(),
            "changed input schema must never replay an old response");
        for change in 2..=3 {
            refresh(change).verify_completed_turn_contract(original.receipt()).unwrap();
        }
        for field in 0..5 {
            let mut corrupt = original.receipt().clone();
            match field {
                0 => corrupt.policy_sha256 = Sha256Digest::hash(b"different policy"),
                1 => corrupt.catalog_revision += 1,
                2 => corrupt.tools.pop().map(|_| ()).unwrap(),
                3 => corrupt.capability_index.clear(),
                _ => corrupt.integrity_sha256 = Sha256Digest::hash(b"forged receipt"),
            }
            assert!(current.verify_completed_turn_contract(&corrupt).is_err());
        }
    }

    #[test]
    fn every_retained_tool_resolves_to_one_exact_runtime_component() {
        fn component(label: &'static [u8]) -> CumulativeRuntimeComponentBinding {
            CumulativeRuntimeComponentBinding {
                configuration_sha256: Sha256Digest::hash(label),
                isolation_profile_sha256: Sha256Digest::hash(label),
            }
        }
        let bindings = CumulativeToolRuntimeBindings {
            artifact_download: component(b"artifact-download"),
            artifact_import: component(b"artifact-import"),
            browser: component(b"browser"),
            credentials: component(b"credentials"),
            drafts: component(b"drafts"),
            filesystem: component(b"filesystem"),
            mcp_documents: component(b"mcp-documents"),
            process_durable_jobs: component(b"process-durable-jobs"),
            process_immediate: component(b"process-immediate"),
            project: component(b"project"),
            public_research: component(b"public-research"),
            terminal_durable: component(b"terminal-durable"),
            workspace_git: component(b"workspace-git"),
        };
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        for family in REQUIRED_FAMILIES {
            for name in expected_names(*family, &policy) {
                let expected = match (family, name.as_str()) {
                    (CumulativeToolFamily::ArtifactLifecycle, "artifact.download") => {
                        bindings.artifact_download
                    }
                    (CumulativeToolFamily::ArtifactLifecycle, "artifact.import") => {
                        bindings.artifact_import
                    }
                    (CumulativeToolFamily::BrowserSessions, _) => bindings.browser,
                    (CumulativeToolFamily::CredentialVault, _) => bindings.credentials,
                    (CumulativeToolFamily::Drafts, _) => bindings.drafts,
                    (CumulativeToolFamily::Filesystem, _) => bindings.filesystem,
                    (CumulativeToolFamily::McpDocuments, _) => bindings.mcp_documents,
                    (CumulativeToolFamily::ProcessDurableJobs, _) => bindings.process_durable_jobs,
                    (CumulativeToolFamily::ProcessImmediate, _) => bindings.process_immediate,
                    (CumulativeToolFamily::ProjectIntelligence, _) => bindings.project,
                    (CumulativeToolFamily::PublicResearch, _) => bindings.public_research,
                    (CumulativeToolFamily::TerminalSessions, _) => bindings.terminal_durable,
                    (CumulativeToolFamily::WorkspaceGit, _) => bindings.workspace_git,
                    _ => panic!("unexpected retained tool family mapping"),
                };
                assert_eq!(bindings.for_tool(&name), Some(expected), "{name}");
            }
        }
        assert_eq!(
            bindings.for_tool(&ToolName::parse("unaccepted.tool").unwrap()),
            None
        );
    }

    #[test]
    fn missing_family_is_rejected_before_catalog_creation() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut families = complete_families(&policy);
        families.retain(|family| family.family != CumulativeToolFamily::PublicResearch);

        let error =
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
                .err()
                .expect("missing family must fail");
        assert!(matches!(
            error,
            CumulativeToolCatalogError::MissingFamily(CumulativeToolFamily::PublicResearch)
        ));
    }

    #[test]
    fn narrowed_or_substituted_family_is_rejected() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut families = complete_families(&policy);
        let filesystem = families
            .iter_mut()
            .find(|family| family.family == CumulativeToolFamily::Filesystem)
            .expect("filesystem family");
        filesystem.registrations.pop();
        filesystem
            .registrations
            .push(registration(ToolName::parse("file.unaccepted").unwrap()));

        let error =
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
                .err()
                .expect("substitution must fail");
        assert!(matches!(
            error,
            CumulativeToolCatalogError::ToolSetMismatch {
                family: CumulativeToolFamily::Filesystem,
                ..
            }
        ));
    }

    #[test]
    fn changed_mcp_snapshot_or_policy_is_rejected() {
        let mut policy = CumulativeToolCatalogPolicy::retained_stage5();
        policy.mcp_document_tools.pop();
        let error = build_cumulative_tool_catalog(
            &policy,
            complete_families(&CumulativeToolCatalogPolicy::retained_stage5()),
            NOW_MS,
            ToolSchemaLimits::default(),
        )
        .err()
        .expect("changed policy must fail");
        assert!(matches!(error, CumulativeToolCatalogError::PolicyMismatch));
    }

    #[test]
    fn stale_or_unqualified_runtime_is_rejected() {
        let policy = CumulativeToolCatalogPolicy::retained_stage5();
        let mut families = complete_families(&policy);
        let research = families
            .iter_mut()
            .find(|family| family.family == CumulativeToolFamily::PublicResearch)
            .expect("research family");
        research.registrations[0].descriptor.health.checked_at_ms =
            NOW_MS - policy.maximum_health_age_ms - 1;
        assert!(matches!(
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default(),)
                .err()
                .expect("stale tool must fail"),
            CumulativeToolCatalogError::StaleHealth(_)
        ));

        let mut families = complete_families(&policy);
        families[0].registrations[0].descriptor.qualification = QualificationState::Candidate;
        families[0].registrations[0]
            .descriptor
            .qualification_evidence_sha256 = None;
        assert!(matches!(
            build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default(),)
                .err()
                .expect("candidate tool must fail"),
            CumulativeToolCatalogError::ToolNotQualified(_)
        ));
    }

    #[test]
    fn cumulative_runtime_rejects_one_manager_on_another_workspace() {
        let expected = std::path::Path::new("/runtime/workbench-a");
        validate_runtime_workspace_roots(
            expected,
            &[expected, expected, expected, expected, expected, expected],
        )
        .expect("one workspace");
        assert!(matches!(
            validate_runtime_workspace_roots(
                expected,
                &[
                    expected,
                    expected,
                    std::path::Path::new("/runtime/workbench-b"),
                    expected,
                    expected,
                    expected,
                ],
            ),
            Err(CumulativeToolCatalogError::RuntimeWorkspaceMismatch)
        ));
    }

    pub(super) fn semantic_broker_families(
        policy: &CumulativeToolCatalogPolicy,
    ) -> Vec<CumulativeToolFamilyRegistration> {
        let version = ToolVersion::parse("1.0.0").expect("semantic fixture version");
        let evidence = Some(Sha256Digest::hash(b"semantic broker qualification"));
        let health = ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: NOW_MS,
            detail: "semantic broker fixture available".into(),
        };
        let mut families = complete_families(policy);
        let replacements = [
            (
                CumulativeToolFamily::ProjectIntelligence,
                project_tool_registrations(&ProjectToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-project-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic project adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("project semantic registrations"),
            ),
            (
                CumulativeToolFamily::Filesystem,
                filesystem_tool_registrations(&FilesystemToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-filesystem-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic filesystem adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("filesystem semantic registrations"),
            ),
            (
                CumulativeToolFamily::Drafts,
                draft_tool_registrations(&DraftToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-draft-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic draft adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("draft semantic registrations"),
            ),
            (
                CumulativeToolFamily::CredentialVault,
                credential_tool_registrations(&CredentialToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-credential-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic credential adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("credential semantic registrations"),
            ),
            (
                CumulativeToolFamily::PublicResearch,
                research_tool_registrations(&ResearchToolIdentity {
                    workflow: local_ai_tools::ResearchWorkflowMode::default(),
                    version,
                    adapter_revision: "semantic-research-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic research adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health,
                })
                .expect("research semantic registrations"),
            ),
        ];
        for (family, registrations) in replacements {
            families
                .iter_mut()
                .find(|entry| entry.family == family)
                .expect("required semantic family")
                .registrations = registrations;
        }
        families
    }

    pub(super) fn complete_families(
        policy: &CumulativeToolCatalogPolicy,
    ) -> Vec<CumulativeToolFamilyRegistration> {
        REQUIRED_FAMILIES
            .iter()
            .map(|family| CumulativeToolFamilyRegistration {
                family: *family,
                registrations: expected_names(*family, policy)
                    .into_iter()
                    .map(registration)
                    .collect(),
            })
            .collect()
    }

    fn registration(name: ToolName) -> ToolRegistration {
        let effects = if matches!(name.as_str(), "file.edit" | "file.patch" | "file.replace") {
            vec![EffectClass::WorkspaceMutation]
        } else {
            vec![EffectClass::ReadOnly]
        };
        ToolRegistration {
            descriptor: ToolDescriptor {
                name,
                version: ToolVersion::parse("1.0.0").unwrap(),
                title: "Qualified fixture".into(),
                summary: "Qualified fixture for the exact cumulative catalog inventory.".into(),
                keywords: vec!["fixture".into()],
                effects,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
                resource_cost: ToolResourceCost::default(),
                adapter_revision: "fixture-v1".into(),
                adapter_sha256: Sha256Digest::hash(b"fixture-adapter"),
                runtime_sha256: Some(Sha256Digest::hash(b"fixture-runtime")),
                health: ToolHealth {
                    state: ToolHealthState::Available,
                    checked_at_ms: NOW_MS,
                    detail: "fixture runtime checked".into(),
                },
                qualification: QualificationState::Qualified,
                qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture evidence")),
            },
            input_schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            output_schema: Some(json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {},
                "additionalProperties": false
            })),
        }
    }
}

#[cfg(test)]
mod browser_resource_recovery_tests {
    use super::*;
    use local_ai_browser::BrowserSessionAvailability;
    use local_ai_core::{BrowserSessionId, tool_owned_state::ToolResourceAvailability};
    #[test]
    fn a_blocked_headless_session_offers_visible_mode_only_when_configured() {
        for (headless,configured) in [(true,true),(true,false),(false,true)] {
            let mut available=ToolResourceAvailability::default();let mut workers=Vec::new();
            observe_browser_resources(vec![BrowserSessionAvailability {
                browser_session_id:BrowserSessionId::new(),headless,visible_mode_configured:Some(configured),
                requires_reconciliation:false,observation_recovery_allowed:false,refresh_requested:false,
                has_element_refs:true,current_snapshot_sha256:Sha256Digest::hash(b"denied"),current_url:"https://example.com/".into(),page_id:"page1".into(),
                access:Some(local_ai_core::web_access::WebAccess::from_response(403,false)),
            }],&mut available,&mut workers);
            assert_eq!(available.recovery_tools.iter().any(|name|name=="browser.session.start"),headless&&configured);
            assert_eq!(workers[0].1["mode_recovery_hint"].is_string(),headless&&configured);
            assert_eq!(workers[0].1["headless"],headless);
        }
    }

    #[test]
    fn blank_and_argument_stale_browsers_keep_navigation_but_not_click_targets() {
        let id = BrowserSessionId::new();
        for (refs, refresh, reconciliation) in [(false,false,false),(true,true,false),(true,false,false),(true,true,true)] {
            let mut availability = ToolResourceAvailability::default();
            let mut workers = Vec::new();
            observe_browser_resources(vec![BrowserSessionAvailability {
                headless:true, visible_mode_configured:None,
                browser_session_id:id, requires_reconciliation:reconciliation, observation_recovery_allowed:false,
                refresh_requested:refresh, has_element_refs:refs, current_snapshot_sha256:Sha256Digest::hash(b"page"),
                current_url:if refs { "https://example.com/" } else { "about:blank" }.into(), page_id:"page1".into(), access:None,
            }], &mut availability, &mut workers);
            assert_eq!(availability.allows("browser.click"), refs && !refresh && !reconciliation);
            assert_eq!(availability.allows("browser.navigate"),!reconciliation);
            assert_eq!(availability.allows("browser.capture"),!reconciliation);
            assert_eq!(availability.recovery_tools.iter().any(|s|s=="browser.action"),refresh && !reconciliation);
            assert_eq!(workers[0].1["snapshot_sha256"], serde_json::json!(Sha256Digest::hash(b"page")));
            assert_eq!(workers[0].1["has_element_refs"], refs);
        }
    }

    #[test]
    fn recovery_targets_do_not_disable_a_second_healthy_browser() {
        let first = BrowserSessionId::new();
        let second = BrowserSessionId::new();
        let states = |recovering| vec![
            BrowserSessionAvailability { headless:true, visible_mode_configured:None, browser_session_id:first, requires_reconciliation:recovering, observation_recovery_allowed:recovering, refresh_requested:false, has_element_refs:true, current_snapshot_sha256:Sha256Digest::hash(b"first"), current_url:"https://first.example/".into(), page_id:"first".into(), access:None },
            BrowserSessionAvailability { headless:true, visible_mode_configured:None, browser_session_id:second, requires_reconciliation:false, observation_recovery_allowed:false, refresh_requested:false, has_element_refs:true, current_snapshot_sha256:Sha256Digest::hash(b"second"), current_url:"https://second.example/".into(), page_id:"second".into(), access:None },
        ];
        let mut available = ToolResourceAvailability::default();
        let mut workers = Vec::new();
        observe_browser_resources(states(true), &mut available, &mut workers);
        assert_eq!(available.allowed_targets["browser.click"]["browser_session_id"], vec![second.to_string()]);
        assert_eq!(available.allowed_targets["browser.action"]["browser_session_id"].len(), 2);
        assert!(available.recovery_tools.iter().any(|name|name=="browser.action"));
        assert!(available.recovery_tools.iter().any(|name|name=="browser.session.close"));
        assert!(workers.iter().any(|(_,r)|r["state"]=="requires_observation"));
        let mut observed = ToolResourceAvailability::default();
        observe_browser_resources(states(false), &mut observed, &mut Vec::new());
        assert_eq!(observed.allowed_targets["browser.click"]["browser_session_id"].len(), 2);
        assert!(observed.recovery_tools.is_empty());
    }
}

// Windows rejects renaming a directory with an open child file, even when
// that file shares delete access. Close the durable receipt before publish.
// Keep TempDir custody until rename succeeds so errors do not orphan staging.
fn publish_draft_overlay(staging: tempfile::TempDir, receipt: File, target: &Path) -> std::io::Result<()> {
    drop(receipt);
    fs::rename(staging.path(), target)?;
    drop(staging);
    Ok(())
}
