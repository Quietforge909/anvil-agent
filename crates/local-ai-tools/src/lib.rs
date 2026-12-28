//! Dynamic, versioned tool discovery and exact action-attempt pinning.

mod arguments;
pub use arguments::ToolArgumentError;
pub(crate) use arguments::{decode_tool_arguments,recover_tool_argument_result};

pub mod browser;
pub mod catalog;
pub mod credential;
pub mod download;
pub mod draft;
pub mod filesystem;
#[cfg(target_os = "linux")]
pub mod host_telemetry;
pub mod office;
pub mod process;
pub mod scoped_attempt;
pub mod project;
pub mod source_discovery;
pub mod workspace_names;
pub mod qualification;
pub mod repository;
pub mod research;
pub mod searxng_activation;
#[cfg(target_os = "linux")]
pub mod storage_inventory;
pub mod workspace;

#[cfg(unix)]
mod termination;

pub use browser::{
    BROWSER_ACTION_TOOL, BROWSER_CAPTURE_TOOL, BROWSER_CLICK_TOOL, BROWSER_NAVIGATE_TOOL,
    BROWSER_SESSION_CLOSE_TOOL, BROWSER_SESSION_START_TOOL, BrowserActionToolExecutor,
    BrowserCloseToolExecutor, BrowserSemanticToolExecutor, BrowserStartToolExecutor,
    BrowserToolExecutorError, BrowserToolIdentity, browser_tool_registrations,
};
pub use catalog::{
    CatalogError, CatalogSearchResult, CatalogTool, EffectClass, PinnedToolAttempt,
    ProviderToolDelta, QualificationState, ToolCatalog, ToolDescriptor, ToolHealth,
    ToolHealthState, ToolIdentityError, ToolName, ToolRegistration, ToolRequest, ToolResourceCost,
    ToolSearchError, ToolSearchRequest, ToolSearchResult, ToolVersion,
};
pub use credential::{
    CREDENTIAL_GENERATE_TOOL, CREDENTIAL_HANDLE_ISSUE_TOOL, CREDENTIAL_HANDLE_REVOKE_TOOL,
    CREDENTIAL_LIST_TOOL, CREDENTIAL_REVOKE_TOOL, CredentialGenerateReceipt,
    CredentialGenerateRequest, CredentialHandleIssueRequest, CredentialHandleRevocationReceipt,
    CredentialHandleRevokeRequest, CredentialListReceipt, CredentialListRequest,
    CredentialRandomPassword, CredentialRevocationReceipt, CredentialRevokeRequest,
    CredentialToolExecutor, CredentialToolExecutorError, CredentialToolIdentity,
    credential_tool_registrations, generate_credential_once, retained_generated_credential,
};
pub use download::{
    ARTIFACT_DOWNLOAD_TOOL, ARTIFACT_IMPORT_PROFILE_VERSION, ARTIFACT_IMPORT_RECEIPT_VERSION,
    ARTIFACT_IMPORT_TOOL, ArtifactImportError, ArtifactImportManager, ArtifactImportProfile,
    ArtifactImportReceipt, ArtifactImportRequest, ArtifactImportToolExecutor,
    ArtifactImportToolExecutorError, ArtifactImportToolIdentity, DownloadError, DownloadManager,
    DownloadProfile, DownloadReceipt, DownloadRedirect, DownloadRequest, DownloadToolExecutor,
    DownloadToolExecutorError, DownloadToolIdentity, DownloadTransport, DownloadTransportRequest,
    DownloadTransportResponse, SystemResolver, UreqDownloadTransport,
    artifact_import_tool_registration, download_tool_registration,
};
pub use draft::{
    DRAFT_ABANDON_TOOL, DRAFT_APPEND_TOOL, DRAFT_BEGIN_TOOL, DRAFT_COMMIT_TOOL, DRAFT_INSPECT_TOOL,
    DRAFT_REBASE_TOOL, DraftInspectionReceipt, DraftLimits, DraftManager, DraftManagerError,
    DraftMutationReceipt, DraftRecoveryEvidence, DraftToolExecutor, DraftToolExecutorError,
    DraftToolIdentity, FILE_WRITE_TOOL, PreparedDraftRecovery, WorkspaceRevisionProvider,
    draft_tool_registrations, file_write_argument_hint, prepare_output_limited_file_write,
};
pub use filesystem::{
    FILE_EDIT_TOOL, FILE_LIST_TOOL, FILE_PATCH_TOOL, FILE_READ_TOOL, FILE_REPLACE_TOOL,
    FileArtifact, FileBytes, FileEntry, FileImportRequest, FileKind, FileRead, FileWriteReceipt,
    FileWriteRequest, FilesystemError, FilesystemToolIdentity, ProjectPath,
    filesystem_tool_registrations,
};
pub use filesystem::{FilesystemToolExecutor, FilesystemToolExecutorError, NativeProjectFilesystem};
#[cfg(target_os = "linux")]
pub use filesystem::LinuxProjectFilesystem;
#[cfg(target_os = "linux")]
pub use host_telemetry::{
    GuardedCommandFailureReceipt, GuardedCommandOutcome, GuardedCommandReceipt,
    GuardedCommandRequest, HostTelemetryError, HostTelemetryPolicy, HostTelemetrySample,
    PartialFileEvidence, collect_host_telemetry_sample, load_host_telemetry_policy,
    run_guarded_command, verify_guarded_command_evidence, verify_guarded_failure_evidence,
};
pub use office::{
    MAXIMUM_OFFICE_RENDER_BYTES, MAXIMUM_OFFICE_RENDER_PAGES, OFFICE_RENDER_MANIFEST_VERSION,
    OFFICE_SPEC_VERSION, OFFICE_VISUAL_APPROVAL_VERSION, OfficeArtifactFormat, OfficeQaError,
    OfficeRenderFile, OfficeRenderManifest, OfficeRenderedPage, OfficeVisualApproval,
    OfficeVisualApprovalRequest, OfficeVisualDecision, VerifiedOfficeRender,
    verify_office_render_evidence,
};
#[cfg(target_os = "linux")]
pub use process::unified;
#[cfg(target_os = "linux")]
pub use process::{
    DurableProcessError, DurableProcessJobToolExecutor, DurableProcessJobToolExecutorError,
    DurableProcessReceipt, DurableProcessRebootAbsence, DurableProcessRunToolExecutor, DurableProcessStartRequest,
    DurableProcessState, DurableProcessSupervisorProfile, DurableSupervisorFailure,
    DurableSupervisorOutcome, DurableSupervisorResult, DurableTerminalReceipt,
    DurableTerminalSupervisorProfile, DurableTerminalToolExecutor,
    DurableTerminalToolExecutorError, DurableUnitObservation,
    LINUX_PDF_TEXT_EXECUTION_RECEIPT_VERSION, LINUX_PDF_TEXT_EXTRACTOR_PROFILE_VERSION,
    LINUX_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION, LedgerBoundDurableProcessJobToolExecutor,
    LedgerBoundDurableTerminalToolExecutor, LinuxBackgroundJobManager, LinuxDurableProcessManager,
    LinuxDurableTerminalManager, LinuxMcpStdioClient, LinuxPdfTextExecutionReceipt,
    LinuxPdfTextExtractor, LinuxPdfTextExtractorError, LinuxPdfTextExtractorProfile,
    LinuxPdfTextExtractorRuntimeReceipt, LinuxProcessRunner, LinuxTerminalSessionManager,
    PROCESS_JOB_CANCEL_TOOL,
    PROCESS_JOB_START_TOOL, PROCESS_JOB_STATUS_TOOL, PROCESS_RUN_TOOL, PdfCgroupLimits,
    ProcessJobCancelRequest, ProcessJobFailure,
    ProcessJobManagerError, ProcessJobStartReceipt, ProcessJobStartRequest, ProcessJobState,
    ProcessJobStatusReceipt, ProcessJobStatusRequest, ProcessJobToolExecutor,
    ProcessJobToolExecutorError, ProcessRunOutput, ProcessRunnerError,
    ProcessSandboxProfile, ProcessStreamOutput, ProcessToolExecutor, ProcessToolExecutorError,
    ProcessToolIdentity, TERMINAL_SESSION_CANCEL_TOOL,
    TERMINAL_SESSION_OBSERVE_TOOL, TERMINAL_SESSION_RESIZE_TOOL, TERMINAL_SESSION_START_TOOL,
    TERMINAL_SESSION_WRITE_TOOL, TerminalSessionManagerError, TerminalSessionObservation,
    TerminalSessionObserveRequest, TerminalSessionResizeRequest, TerminalSessionStartReceipt,
    TerminalSessionStartRequest, TerminalSessionState, TerminalSessionToolExecutor,
    TerminalSessionToolExecutorError, TerminalSessionWriteRequest,
    durable_process_job_tool_registrations, durable_terminal_tool_registrations,
    process_job_tool_registrations, process_tool_registration,
    run_durable_process_supervisor, run_durable_terminal_supervisor,
    terminal_session_tool_registrations, verify_pinned_executable,
};
pub use project::{
    PROJECT_CONTEXT_TOOL, PROJECT_EXPLORE_TOOL, PROJECT_INSTRUCTIONS_TOOL, PROJECT_MAP_TOOL,
    PROJECT_NAVIGATE_TOOL, PROJECT_SEARCH_TOOL, ProjectToolExecutor, ProjectToolExecutorError,
    ProjectToolIdentity, project_tool_registrations,
};
pub use qualification::{
    CATALOG_LOAD_TOOL, CATALOG_REQUEST_TOOL, CATALOG_SEARCH_TOOL, DYNAMIC_CATALOG_STATE_VERSION,
    DynamicCatalogEnvironment, DynamicCatalogEnvironmentError, DynamicCatalogPresentedToolState,
    DynamicCatalogState, MAX_DYNAMIC_ACTIVE_DEFINITION_BYTES, MAX_DYNAMIC_ACTIVE_TOOLS,
    MAX_DYNAMIC_RECORDED_TOOL_REQUESTS, MAX_DYNAMIC_SEARCH_ACTIVATIONS, MAX_DYNAMIC_SEARCH_RESULTS,
    QualificationToolRuntime, catalog_control_definitions,
};
pub use research::{research_argument_hint,
    research_request_uses_nested_inference,
    BoundResearchToolService, RESEARCH_SELECT_TOOL, RESEARCH_TOOL_SERVICE_RUNTIME_RECEIPT_VERSION,
    RESEARCH_WEB_TOOL, ResearchRuntimeComponentBinding, ResearchToolExecutor,
    ResearchToolExecutorError, ResearchToolIdentity, ResearchToolService, ResearchWorkflowMode,
    ResearchToolServiceRuntimeProfile, ResearchToolServiceRuntimeReceipt,
    ResearchToolServiceRuntimeReceiptError, is_public_research_tool, research_tool_registration,
    research_tool_registrations,
};
pub use searxng_activation::{
    AUTO_ACTIVATING_SEARXNG_RUNTIME_RECEIPT_VERSION, AutoActivatingSearxngRuntimeReceipt,
    AutoActivatingSearxngSearchProvider, SEARXNG_SERVICE_PROFILE_VERSION,
    SEARXNG_SERVICE_RUNTIME_RECEIPT_VERSION, SearxngActivationReceipt, SearxngServiceError,
    SearxngServiceProfile, SearxngServiceRuntimeReceipt,
};
#[cfg(target_os = "linux")]
pub use storage_inventory::{
    STORAGE_INVENTORY_SCHEMA, StorageClass, StorageInventoryError, StorageInventoryLimits,
    StorageInventoryReport, StorageInventoryRoot, StorageRootReport, StorageTotals,
    inspect_storage_roots,
};
#[cfg(unix)]
pub use termination::TerminationFlag;
pub use workspace::{
    DesktopWorkflowRequest, DesktopWorkflowSource, DesktopRootIdentity,
    DesktopWorkflowDispatchReceipt, DesktopWorkflowDispatchView, WorkbenchStorageKind,
    DesktopWorkflowCheckpoint, DesktopWorkflowCheckpointReceipt,
    DESKTOP_WORKFLOW_RECEIPT_FILE,
    AgentCandidateCheckpoint, AgentCandidateSnapshot, AgentCandidateSnapshotDirectory,
    AgentCandidateSnapshotFile, AgentFrozenCandidateMaterial, AgentGoalPlanApproval,
    AgentGoalPlanProposal, AgentGoalPlanStartReceipt, AgentGoalPlanStartRequest,
    AgentPlanNodeBindings, AgentPlanNodeProposal, AgentValidationCheckResult,
    AgentWorkflowActionEvidence, AgentWorkflowActionSettlement,
    AgentWorkflowAuditSettlementReceipt, AgentWorkflowAuditSettlementRequest,
    AgentWorkflowCannotExecuteRequest, AgentWorkflowDispatchReceipt, AgentWorkflowDispatchView,
    AgentWorkflowError, AgentWorkflowEvidenceMaterialQueryResult, AgentWorkflowEvidenceRecord,
    AgentWorkflowFailureReceipt, AgentWorkflowFailureRequest, AgentWorkflowFilesystem,
    AgentWorkflowManager, AgentWorkflowModelView, AgentWorkflowProcessRunner, AgentWorkflowProfile,
    AgentWorkflowPromotionApproval, AgentWorkflowPromotionReceipt, AgentWorkflowPromotionRequest,
    AgentWorkflowQualificationEvidence, AgentWorkflowQualificationReceipt,
    AgentWorkflowQualificationRequest, AgentWorkflowRejectRequest, AgentWorkflowReplanReceipt,
    AgentWorkflowReplanRequest, AgentWorkflowSubmissionEvidence, AgentWorkflowSubmissionReceipt,
    AgentWorkflowSubmissionRequest, AgentWorkflowTerminalReceipt, AgentWorkflowToolAccess,
    AgentWorkflowToolBinding, AgentWorkflowVerificationReceipt, AgentWorkflowVerificationRequest,
    AttachmentAgentWorkflowRequest, CandidateVerificationBundle, CandidateVerificationError,
    CandidateVerificationManager, CandidateVerificationReceipt, DirectoryAgentWorkflowRequest,
    GitCandidateAttestationReceipt, GitCandidateExecutionReceipt, GitCandidatePromotionReceipt,
    GitCandidateReceipt, GitCandidateSealReceipt, GitCommandReceipt, GitWorkspaceError,
    GitWorkspaceManager, GitWorkspaceProfile, OwnerExecutionApproval, OwnerExecutionDecision,
    OwnerFollowup, OwnerFollowupClassification, OwnerFollowupClassificationReceipt,
    OwnerFollowupClassificationRequest, OwnerFollowupDispositionKind, OwnerFollowupError,
    OwnerFollowupIntegrity, OwnerFollowupManager, OwnerFollowupReceipt, OwnerFollowupRequest,
    OwnerPlanRevisionDecision, OwnerPlanRevisionDecisionKind, OwnerPlanRevisionDecisionReceipt,
    OwnerPlanRevisionDecisionRequest, OwnerPlanRevisionDecisionSettlement, OwnerPlanRevisionError,
    OwnerPlanRevisionIntegrity, OwnerPlanRevisionManager, OwnerPlanRevisionProposal,
    OwnerPlanRevisionProposalReceipt, OwnerPlanRevisionProposalRequest, OwnerTaskDecision,
    OwnerTaskDecisionKind, OwnerTaskDecisionReceipt, OwnerTaskDecisionRequest,
    OwnerTaskDecisionSettlement, OwnerTaskIntakeError, OwnerTaskIntakeIntegrity,
    OwnerTaskIntakeManager, OwnerTaskProposal, OwnerTaskProposalReceipt, OwnerTaskProposalRequest,
    ShadowCandidateFile, ShadowCandidateReceipt, ShadowCandidateSource, ShadowWorkspaceError,
    ShadowWorkspaceManager, ShadowWorkspaceProfile, ValidatedCandidateBundle,
    VerificationActionExpectation, VerifiedActionReceipt, WORKSPACE_CANDIDATE_ATTEST_TOOL,
    WORKSPACE_CANDIDATE_CREATE_TOOL, WORKSPACE_CANDIDATE_PROMOTE_TOOL,
    WORKSPACE_CANDIDATE_SEAL_TOOL, WorkspaceAttestToolExecutor, WorkspacePromoteToolExecutor,
    WorkspacePromotionReconciliationError, WorkspacePromotionReconciliationIntent,
    WorkspacePromotionReconciliationManager, WorkspacePromotionReconciliationProfile,
    WorkspacePromotionReconciliationReceipt, WorkspacePromotionReconciliationRequest,
    WorkspacePublicationError, WorkspacePublicationIntent, WorkspacePublicationManager,
    WorkspacePublicationPreparation, WorkspacePublicationPrepared, WorkspacePublicationProfile,
    WorkspacePublicationReceipt, WorkspacePublicationRequest, WorkspacePublicationSnapshotRef,
    WorkspaceRollbackPolicy, WorkspaceSealToolExecutor, WorkspaceToolExecutor,
    WorkspaceToolExecutorError, WorkspaceToolIdentity, workspace_attest_tool_registration,
    workspace_promote_tool_registration, workspace_seal_tool_registration,
    workspace_tool_registration,
};

/// Shared presentation-only tool result outcomes.
pub mod outcome;

pub use process::{NativeMcpStdioClient,McpBridgeError,McpCallReceipt,McpImportedTool,McpInvocation,McpLifecycle,McpStdioProfile,McpToolExecutor,McpToolExecutorError,McpToolIdentity};

pub use process::{PinnedExecutable,ProcessRunRequest};

pub use process::{PinnedRuntimeTree,RuntimeTreeError,RuntimeTreeLimits,measure_runtime_tree,verify_runtime_tree};
#[cfg(windows)]
pub use process::verify_pinned_executable;


pub use process::{DurableTerminalStartRequest,DurableTerminalCommandKind,DurableTerminalCommand,DurableTerminalState,DurableTerminalProjection,DurableTerminalExit,DurableTerminalFailure,DurableTerminalOutcome,DurableTerminalResult,DurableTerminalInputBudget,DurableTerminalError};

#[cfg(windows)]
pub use process::pdf_windows::{
    WindowsPdfTextExtractor, WindowsPdfTextExtractorProfile,
    WindowsPdfTextExtractorRuntimeReceipt, WindowsPdfTextExecutionReceipt,
    WindowsPdfTextExtractorError, WindowsPdfProcessReceipt,
    WINDOWS_PDF_TEXT_EXTRACTOR_PROFILE_VERSION,
    WINDOWS_PDF_TEXT_EXTRACTOR_RUNTIME_RECEIPT_VERSION,
    WINDOWS_PDF_TEXT_EXECUTION_RECEIPT_VERSION,
};

pub mod vector_connector;

pub mod native_vector_index;
