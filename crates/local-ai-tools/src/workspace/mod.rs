mod agent;
mod git;
#[cfg(windows)]
mod git_windows;
#[cfg(windows)]
mod git_scoped;
#[cfg(windows)]
mod git_preparation;
#[cfg(windows)]
pub use git_preparation::{NativeGitPreparation, NativeGitPreparationPhase};
#[cfg(windows)]
pub use git_scoped::WindowsGitScopedBinding;
#[cfg(windows)]
pub use git_windows::WindowsGitProcessOutput;
mod owner_followup;
mod owner_intake;
mod owner_plan_revision;
mod publication;
mod reconciliation;
mod shadow;
mod tools;
mod types;
mod verification;

pub use agent::{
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
    AttachmentAgentWorkflowRequest, DirectoryAgentWorkflowRequest, OwnerExecutionApproval,
    OwnerExecutionDecision,
};
pub use git::GitWorkspaceManager;
pub use owner_followup::{
    OwnerFollowup, OwnerFollowupClassification, OwnerFollowupClassificationReceipt,
    OwnerFollowupClassificationRequest, OwnerFollowupDispositionKind, OwnerFollowupError,
    OwnerFollowupIntegrity, OwnerFollowupManager, OwnerFollowupReceipt, OwnerFollowupRequest,
};
pub use owner_intake::{
    OwnerTaskDecision, OwnerTaskDecisionKind, OwnerTaskDecisionReceipt, OwnerTaskDecisionRequest,
    OwnerTaskDecisionSettlement, OwnerTaskIntakeError, OwnerTaskIntakeIntegrity,
    OwnerTaskIntakeManager, OwnerTaskProposal, OwnerTaskProposalReceipt, OwnerTaskProposalRequest,
};
pub use owner_plan_revision::{
    OwnerPlanRevisionDecision, OwnerPlanRevisionDecisionKind, OwnerPlanRevisionDecisionReceipt,
    OwnerPlanRevisionDecisionRequest, OwnerPlanRevisionDecisionSettlement, OwnerPlanRevisionError,
    OwnerPlanRevisionIntegrity, OwnerPlanRevisionManager, OwnerPlanRevisionProposal,
    OwnerPlanRevisionProposalReceipt, OwnerPlanRevisionProposalRequest,
};
pub use publication::{
    WorkspacePublicationError, WorkspacePublicationIntent, WorkspacePublicationManager,
    WorkspacePublicationPreparation, WorkspacePublicationPrepared, WorkspacePublicationProfile,
    WorkspacePublicationReceipt, WorkspacePublicationRequest, WorkspacePublicationSnapshotRef,
    WorkspaceRollbackPolicy,
};
pub use reconciliation::{
    WorkspacePromotionReconciliationError, WorkspacePromotionReconciliationIntent,
    WorkspacePromotionReconciliationManager, WorkspacePromotionReconciliationProfile,
    WorkspacePromotionReconciliationReceipt, WorkspacePromotionReconciliationRequest,
};
pub use shadow::{
    ShadowCandidateFile, ShadowCandidateReceipt, ShadowCandidateSource, ShadowWorkspaceError,
    ShadowWorkspaceManager, ShadowWorkspaceProfile,
};
pub use tools::{
    WORKSPACE_CANDIDATE_ATTEST_TOOL, WORKSPACE_CANDIDATE_CREATE_TOOL,
    WORKSPACE_CANDIDATE_PROMOTE_TOOL, WORKSPACE_CANDIDATE_SEAL_TOOL, WorkspaceAttestToolExecutor,
    WorkspacePromoteToolExecutor, WorkspaceSealToolExecutor, WorkspaceToolExecutor,
    WorkspaceToolExecutorError, WorkspaceToolIdentity, workspace_attest_tool_registration,
    workspace_promote_tool_registration, workspace_seal_tool_registration,
    workspace_tool_registration,
};
pub use types::{
    GitCandidateAttestationReceipt, GitCandidateExecutionReceipt, GitCandidatePromotionReceipt,
    GitCandidateReceipt, GitCandidateSealReceipt, GitCommandReceipt, GitWorkspaceError,
    GitWorkspaceProfile,
};
pub use verification::{
    CandidateVerificationBundle, CandidateVerificationError, CandidateVerificationManager,
    CandidateVerificationReceipt, ValidatedCandidateBundle, VerificationActionExpectation,
    VerifiedActionReceipt,
};

#[cfg(windows)]
mod native_io;

mod desktop;
pub use desktop::{DesktopWorkflowRequest,DesktopWorkflowSource,DesktopRootIdentity,
    DesktopWorkflowCheckpoint,DesktopWorkflowCheckpointReceipt,
    DesktopWorkflowDispatchReceipt,DesktopWorkflowDispatchView,WorkbenchStorageKind,
    DESKTOP_WORKFLOW_RECEIPT_FILE};
