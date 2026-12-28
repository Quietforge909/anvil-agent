use super::shadow::{capture_complete, is_controller_metadata_path};
use super::{
    ShadowCandidateReceipt, ShadowCandidateSource, ShadowWorkspaceError, ShadowWorkspaceManager,
    ShadowWorkspaceProfile, WorkspacePublicationError, WorkspacePublicationManager,
    WorkspacePublicationPreparation, WorkspacePublicationReceipt, WorkspacePublicationRequest,
    WorkspaceRollbackPolicy,
};
#[cfg(target_os="linux")]
use crate::process::{LinuxProcessRunner, ProcessRunnerError, ProcessSandboxProfile};
#[cfg(windows)]
use crate::process::native_windows::{WindowsProcessManager,WindowsProcessProfile as ProcessSandboxProfile,WindowsProcessError as ProcessRunnerError};
use crate::{FilesystemError, NativeProjectFilesystem, ProjectPath};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionStatus, AdmittedValidationPlan, FailureRelation,
    PersistentWorkbench, ProjectValidationProposal, RepositoryArtifact, RepositorySnapshot,
    RepositorySnapshotLimits, ValidationCheckKind, ValidationRequirement,
    WorkbenchAuditDisposition, WorkbenchDefinitionDraft, WorkbenchError, WorkbenchEvidenceClass,
    WorkbenchEvidenceQueryResult, WorkbenchEvidenceRef, WorkbenchFailureObservation,
    WorkbenchFailureObservationDraft, WorkbenchModelView, WorkbenchRouteReplan, WorkbenchStatus,
    admit_validation_plan,
};
use local_ai_core::{
    ActionId, AttachmentId, BranchId, CapabilityGrant, CapabilityName, CapabilitySet,
    CompletionCandidateId, ConversationId, DispositionId, EventId, FailureObservationId, GoalId,
    GrantBudget, InboxEntryId, MessageId, OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId,
    RepairAttemptId, RepairProblemId, ResourceId, ResourceScope, Sha256Digest, TaskId, WorkbenchId,
    WorkspaceGrantId,
};
use local_ai_memory::{
    BoundCompletionAuditGenerationTurnPreparation,
    BoundCompletionAuditGenerationTurnPreparationReceipt, BoundCompletionAuditPreparation,
    BoundCompletionAuditPreparationReceipt, CompletionAuditDisposition, CompletionAuditPreparation,
    CompletionAuditPreparationReceipt, CompletionAuditResult, CompletionAuditSettlement,
    CompletionCandidate, CompletionCandidateDraft, CompletionVerification,
    CompletionVerificationDraft, ContextScope, ConversationCreate, Disposition, DispositionKind,
    DurableGoalDraft, GoalPlanStart, GoalPlanStartReceipt, MemoryStore, MemoryStoreError,
    MessageRole, NewMessage, PlanNodeDefinition, PlanNodeKind, PlanNodeStatus, PlanNodeTransition,
    PlanRevisionDraft, PlanToolFocus,
};
use local_ai_project::{
    ProjectCatalog, WorkspaceGrantError, WorkspaceGrantStatus, WorkspaceGrantStore,
};
use local_ai_store::{EvidenceError, EvidenceStore};
#[cfg(target_os="linux")]
use rustix::fs::{
    CWD, FileType, Mode, OFlags, RenameFlags, ResolveFlags, fstat, openat2, renameat_with,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Component, Path, PathBuf},
};
#[cfg(target_os="linux")]
use std::os::unix::fs::{DirBuilderExt as _,FileTypeExt as _,MetadataExt as _,OpenOptionsExt as _,PermissionsExt as _};
use thiserror::Error;

const WORKFLOW_VERSION: u16 = 1;
pub(super) const RECEIPT_FILE: &str = "dispatch.json";
const WORKBENCH_DIRECTORY: &str = "workbench";
const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_APPROVAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LINKED_EVIDENCE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_GOAL_PLAN_NODES: usize = 256;
const MAX_GOAL_PLAN_ITEMS: usize = 128;
const MAX_GOAL_TEXT_BYTES: usize = 16 * 1024;
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowProfile {
    pub version: u16,
    pub state_root: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerExecutionDecision {
    Approved,
}

/// Exact, human-reviewable owner authorization for one current goal/plan node.
///
/// Authentication of `authorization_event_id` belongs to the owner-message
/// intake boundary. This object must already exist in the immutable evidence
/// store before a dispatch can be prepared.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerExecutionApproval {
    pub version: u16,
    pub decision: OwnerExecutionDecision,
    pub authorization_event_id: EventId,
    pub owner_id: OwnerId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub immutable_objective: String,
    pub success_criteria: Vec<String>,
    pub constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub node_objective: String,
    pub editable_scope: Vec<String>,
    pub expected_artifacts: Vec<String>,
    pub verification_keys: Vec<String>,
    pub capability_requirements: Vec<String>,
    pub tool_focus: Option<PlanToolFocus>,
    pub resource_requirements: Vec<String>,
    pub verifier_identity_sha256: Sha256Digest,
    pub approved_at_ms: i64,
}

/// Model/owner-facing semantic proposal for one plan node. Opaque controller
/// identities are deliberately absent; local labels are rebound exactly once
/// when the owner approves the complete goal and plan.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPlanNodeProposal {
    pub label: String,
    pub parent_label: Option<String>,
    pub dependency_labels: Vec<String>,
    pub kind: PlanNodeKind,
    pub objective: String,
    pub editable_scope: Vec<String>,
    pub expected_artifacts: Vec<String>,
    pub verification_keys: Vec<String>,
    pub capability_requirements: Vec<String>,
    pub tool_focus: Option<PlanToolFocus>,
    pub resource_requirements: Vec<String>,
}

/// Semantic universal-goal then plan proposal presented for owner review.
/// Creating this value grants no execution or mutation authority.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGoalPlanProposal {
    pub immutable_objective: String,
    pub success_criteria: Vec<String>,
    pub constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub plan_reason: String,
    pub nodes: Vec<AgentPlanNodeProposal>,
}

/// Exact owner authorization for one semantic universal goal and initial plan.
/// The proposal and prompt hashes prevent a controller or model from changing
/// either after review. This approval does not itself grant a tool capability.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGoalPlanApproval {
    pub version: u16,
    pub decision: OwnerExecutionDecision,
    pub authorization_event_id: EventId,
    pub owner_id: OwnerId,
    pub owner_prompt_sha256: Sha256Digest,
    pub proposal_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub approved_at_ms: i64,
}

/// Controller-private opaque bindings for the semantic node labels accepted by
/// the owner. The labels, not these IDs, are the model-facing plan ancestry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPlanNodeBindings {
    pub by_label: BTreeMap<String, PlanNodeId>,
}

/// Controller-private, restart-replayable intake for one owner prompt and its
/// exact approved universal goal -> initial plan transition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGoalPlanStartRequest {
    pub conversation_id: ConversationId,
    pub initial_branch_id: BranchId,
    pub source_message_id: MessageId,
    pub inbox_entry_id: InboxEntryId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub plan_id: PlanId,
    pub disposition_id: DispositionId,
    pub plan_event_id: EventId,
    pub profile_id: Option<ProfileId>,
    pub project_id: Option<ProjectId>,
    pub owner_prompt: String,
    pub proposal: AgentGoalPlanProposal,
    pub node_bindings: AgentPlanNodeBindings,
    pub approval: AgentGoalPlanApproval,
    pub approval_evidence_sha256: Sha256Digest,
    pub owner_iana_zone: String,
    pub session_started_at_ms: i64,
    pub prompt_occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGoalPlanStartReceipt {
    pub start: GoalPlanStartReceipt,
    pub node_bindings: AgentPlanNodeBindings,
    pub approval_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryAgentWorkflowRequest {
    pub workbench_id: WorkbenchId,
    pub candidate_id: ActionId,
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub grant_id: WorkspaceGrantId,
    pub expected_workspace_revision: Sha256Digest,
    pub approval: OwnerExecutionApproval,
    pub approval_evidence_sha256: Sha256Digest,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentAgentWorkflowRequest {
    pub workbench_id: WorkbenchId,
    pub candidate_id: ActionId,
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub attachment_id: AttachmentId,
    pub relative_path: String,
    pub object_sha256: Sha256Digest,
    pub executable: bool,
    pub approval: OwnerExecutionApproval,
    pub approval_evidence_sha256: Sha256Digest,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
enum AgentWorkflowRequestIdentity {
    Directory {
        workbench_id: WorkbenchId,
        candidate_id: ActionId,
        task_id: TaskId,
        node_id: PlanNodeId,
        grant_id: WorkspaceGrantId,
        expected_workspace_revision: Sha256Digest,
        approval_evidence_sha256: Sha256Digest,
        created_at_ms: i64,
    },
    Attachment {
        workbench_id: WorkbenchId,
        candidate_id: ActionId,
        task_id: TaskId,
        node_id: PlanNodeId,
        attachment_id: AttachmentId,
        relative_path: String,
        object_sha256: Sha256Digest,
        executable: bool,
        approval_evidence_sha256: Sha256Digest,
        created_at_ms: i64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowDispatchReceipt {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub candidate_id: ActionId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub request_sha256: Sha256Digest,
    pub approval_evidence_sha256: Sha256Digest,
    pub shadow_receipt_integrity_sha256: Sha256Digest,
    pub source_snapshot_sha256: Sha256Digest,
    pub workspace_revision: String,
    pub entry_path: PathBuf,
    pub workbench_path: PathBuf,
    pub workspace_path: PathBuf,
    pub workbench_definition_sha256: Sha256Digest,
    pub goal_plan_evidence_sha256: Sha256Digest,
    pub source_evidence_sha256: Sha256Digest,
    pub start_event_id: EventId,
    pub created_at_ms: i64,
    pub profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCandidateSnapshotFile {
    pub path: String,
    pub size_bytes: u64,
    pub content_sha256: Sha256Digest,
    pub mode: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCandidateSnapshotDirectory {
    pub path: String,
    pub mode: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCandidateSnapshot {
    pub version: u16,
    pub candidate_id: ActionId,
    pub source_snapshot_sha256: Sha256Digest,
    pub directories: Vec<AgentCandidateSnapshotDirectory>,
    pub files: Vec<AgentCandidateSnapshotFile>,
    pub total_bytes: u64,
    pub candidate_revision_sha256: Sha256Digest,
    pub observed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCandidateCheckpoint {
    pub snapshot: AgentCandidateSnapshot,
    pub evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowActionEvidence {
    pub version: u16,
    /// Owner-monitored actions retain exact calls/results without observing
    /// or certifying a workspace postimage. Revision fields identify only
    /// the last retained snapshot namespace in this mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner_monitored: bool,
    pub workbench_id: WorkbenchId,
    pub action: ActionProposal,
    pub observation: ActionObservation,
    pub prior_candidate_revision_sha256: Sha256Digest,
    pub resulting_candidate_revision_sha256: Sha256Digest,
    pub observed_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowActionSettlement {
    pub action_evidence_sha256: Sha256Digest,
    pub checkpoint: Option<AgentCandidateCheckpoint>,
}

/// Controller-private binding for one model diagnosis. The adapter allocates
/// the opaque observation identity and binds retained evidence; the model only
/// sees semantic `failure-N` labels in `AgentWorkflowModelView`.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowFailureRequest {
    pub observation_id: FailureObservationId,
    pub parent_observation_id: Option<FailureObservationId>,
    pub relation: FailureRelation,
    pub route_label: String,
    pub diagnosis: String,
    pub evidence_sha256: Sha256Digest,
    pub discriminating_check_sha256: Option<Sha256Digest>,
    pub observed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowFailureReceipt {
    pub observation: WorkbenchFailureObservation,
    pub model: AgentWorkflowModelView,
    pub status: WorkbenchStatus,
}

/// Controller-private route update. `rationale_sha256` must already identify
/// retained evidence; no model-authored evidence handle grants authority.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowReplanRequest {
    pub prior_route_label: String,
    pub new_route_label: String,
    pub rationale_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowReplanReceipt {
    pub replan: WorkbenchRouteReplan,
    pub model: AgentWorkflowModelView,
    pub status: WorkbenchStatus,
}

/// Controller-private settlement for an explicit worker rejection. The model
/// supplies the semantic reason; the adapter owns the durable transition ID.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowRejectRequest {
    pub transition_event_id: EventId,
    pub expected_plan_status: PlanNodeStatus,
    pub reason: String,
    pub occurred_at_ms: i64,
}

/// Controller-private settlement for a fail-closed inability to obtain a
/// trustworthy execution observation. Ordinary nonzero tool exits do not use
/// this path.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowCannotExecuteRequest {
    pub transition_event_id: EventId,
    pub expected_plan_status: PlanNodeStatus,
    pub boundary: String,
    pub evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowTerminalReceipt {
    pub model: AgentWorkflowModelView,
    pub workbench_status: WorkbenchStatus,
    pub plan_status: PlanNodeStatus,
}

/// Controller-generated identities and already-retained completion inputs for
/// one model `submit` decision. Candidate identity and material hashes are
/// reconstructed from the exact workbench rather than copied by the model.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowSubmissionRequest {
    pub completion_candidate_id: CompletionCandidateId,
    pub verifying_transition_event_id: EventId,
    pub requirements_sha256: Sha256Digest,
    pub artifact_diff_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub audit_packet_sha256: Sha256Digest,
    pub repair_problem_id: Option<RepairProblemId>,
    pub repair_attempt_id: Option<RepairAttemptId>,
    pub submitted_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFrozenCandidateMaterial {
    pub version: u16,
    pub candidate_id: ActionId,
    pub source_snapshot_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub directories: Vec<AgentCandidateSnapshotDirectory>,
    pub files: Vec<AgentCandidateSnapshotFile>,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowSubmissionEvidence {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub request: AgentWorkflowSubmissionRequest,
    pub candidate: CompletionCandidateDraft,
    pub snapshot_evidence_sha256: Sha256Digest,
    pub frozen_material_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowSubmissionReceipt {
    pub candidate: CompletionCandidateDraft,
    pub snapshot: AgentCandidateSnapshot,
    pub snapshot_evidence_sha256: Sha256Digest,
    pub frozen_material_sha256: Sha256Digest,
    pub submission_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentValidationCheckResult {
    pub check_label: String,
    pub authorized_check_key: String,
    pub passed: bool,
    pub evidence_sha256: Sha256Digest,
    pub observed_at_ms: i64,
}

/// Controller-private settlement input for the deterministic checks which run
/// after a worker submits. The model proposes the validation shape, while the
/// controller derives the minimum requirements and admits only registered
/// check keys. The final verifier is present in the proposal but cannot run
/// through this pre-audit method.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowQualificationRequest {
    pub completion_candidate_id: CompletionCandidateId,
    pub proposal: ProjectValidationProposal,
    pub results: Vec<AgentValidationCheckResult>,
    pub return_to_work_event_id: EventId,
    pub settled_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowQualificationEvidence {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub candidate: CompletionCandidateDraft,
    pub requirements: Vec<ValidationRequirement>,
    pub admitted_plan: AdmittedValidationPlan,
    pub results: Vec<AgentValidationCheckResult>,
    pub passed: bool,
    pub settled_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowQualificationReceipt {
    pub admitted_plan: AdmittedValidationPlan,
    pub passed: bool,
    pub evidence_sha256: Sha256Digest,
    pub status: WorkbenchStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowAuditSettlementRequest {
    pub settlement: CompletionAuditSettlement,
    pub transition_event_id: EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowAuditSettlementReceipt {
    pub result: CompletionAuditResult,
    pub status: WorkbenchStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowVerificationRequest {
    pub verification: CompletionVerificationDraft,
    pub transition_event_id: EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowVerificationReceipt {
    pub verification: CompletionVerification,
    pub status: WorkbenchStatus,
}

/// Exact final owner authorization to publish one independently verified
/// frozen candidate into its original directory. Authentication of the event
/// identity belongs to the owner-message boundary.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowPromotionApproval {
    pub version: u16,
    pub decision: OwnerExecutionDecision,
    pub authorization_event_id: EventId,
    pub publication_id: ActionId,
    pub owner_id: OwnerId,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub completion_candidate_id: CompletionCandidateId,
    pub source_snapshot_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub candidate_material_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub source_grant_id: WorkspaceGrantId,
    pub replacement_grant_id: WorkspaceGrantId,
    pub rollback_policy: WorkspaceRollbackPolicy,
    pub destination: PathBuf,
    pub preimage_snapshot_sha256: Sha256Digest,
    pub postimage_snapshot_sha256: Sha256Digest,
    pub approved_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowPromotionRequest {
    pub approval: AgentWorkflowPromotionApproval,
    pub approval_evidence_sha256: Sha256Digest,
    pub published_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowPromotionReceipt {
    pub publication: WorkspacePublicationReceipt,
    pub publication_evidence_sha256: Sha256Digest,
    pub status: WorkbenchStatus,
}

/// Identity-free projection supplied to a worker model. Controller IDs,
/// hashes, evidence handles, leases, and filesystem roots stay out of it.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowModelView {
    pub goal: String,
    pub success_criteria: Vec<String>,
    pub constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub plan_reason: String,
    pub node_label: String,
    pub node_objective: String,
    pub editable_scope: Vec<String>,
    pub expected_artifacts: Vec<String>,
    pub verification_keys: Vec<String>,
    pub capability_requirements: Vec<String>,
    pub resource_requirements: Vec<String>,
    pub workspace_label: String,
    pub workbench: WorkbenchModelView,
}

/// One controller-verified immutable evidence object returned to an authorized
/// owner-facing query. The descriptive record and exact bytes remain paired;
/// neither grants tool or mutation authority.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowEvidenceRecord {
    pub reference: WorkbenchEvidenceRef,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
pub enum AgentWorkflowEvidenceMaterialQueryResult {
    Found {
        records: Vec<AgentWorkflowEvidenceRecord>,
    },
    Unknown {
        reason: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkflowDispatchView {
    pub receipt: AgentWorkflowDispatchReceipt,
    pub model: AgentWorkflowModelView,
    pub status: WorkbenchStatus,
}

/// Controller-private capability projection for the exact isolated
/// workbench. It is deliberately separate from `AgentWorkflowModelView` so a
/// model never has to reproduce its resource identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentWorkflowToolAccess {
    workbench_id: WorkbenchId,
    workspace_resource: ResourceId,
    grants: Vec<CapabilityGrant>,
}

impl AgentWorkflowToolAccess {
    #[must_use]
    pub const fn workbench_id(&self) -> WorkbenchId {
        self.workbench_id
    }

    #[must_use]
    pub fn workspace_resource(&self) -> &ResourceId {
        &self.workspace_resource
    }

    #[must_use]
    pub fn grants(&self) -> &[CapabilityGrant] {
        &self.grants
    }

    #[must_use]
    pub fn capability_set(&self) -> CapabilitySet {
        CapabilitySet::new(self.grants.clone())
    }
}

/// Controller-private binding between one durable workflow and the candidate
/// state against which a tool action is authorized. The mutable candidate
/// digest is the last controller-trusted snapshot, while `workspace_path` is
/// reconstructed from the durable workbench receipt rather than accepted from
/// a model or runtime adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentWorkflowToolBinding {
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub source_project_id: Option<ProjectId>,
    pub source_root: Option<PathBuf>,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub workspace_path: PathBuf,
    pub status: WorkbenchStatus,
    pub(super) editable_scope: Vec<String>,
    pub(super) access: AgentWorkflowToolAccess,
}

impl AgentWorkflowToolBinding {
    #[must_use]
    pub const fn access(&self) -> &AgentWorkflowToolAccess {
        &self.access
    }

    /// Exact owner-approved candidate paths that an execution runtime may
    /// make writable. `.` denotes the complete candidate; all other entries
    /// are normalized project-relative paths.
    #[must_use]
    pub fn editable_scope(&self) -> &[String] {
        &self.editable_scope
    }
}

pub struct AgentWorkflowFilesystem {
    filesystem: NativeProjectFilesystem,
    access: AgentWorkflowToolAccess,
}

impl AgentWorkflowFilesystem {
    #[must_use]
    pub const fn filesystem(&self) -> &NativeProjectFilesystem {
        &self.filesystem
    }

    #[must_use]
    pub const fn access(&self) -> &AgentWorkflowToolAccess {
        &self.access
    }
}

/// A process runner whose writable workspace and capability are reconstructed
/// by the controller from one exact approved workbench. The caller supplies
/// runtime identities and limits, but cannot substitute a different workspace
/// or add another writable root.
pub struct AgentWorkflowProcessRunner<'a> {
    #[cfg(target_os="linux")]
    runner: LinuxProcessRunner<'a>,
    #[cfg(windows)]
    runner: WindowsProcessManager,
    #[cfg(windows)]
    _evidence:std::marker::PhantomData<&'a EvidenceStore>,
    access: AgentWorkflowToolAccess,
}

impl<'a> AgentWorkflowProcessRunner<'a> {
    #[must_use]
    #[cfg(target_os="linux")]
    pub const fn runner(&self) -> &LinuxProcessRunner<'a> {
        &self.runner
    }

    #[cfg(windows)]
    #[must_use]
    pub const fn runner(&self)->&WindowsProcessManager {&self.runner}

    #[must_use]
    pub const fn access(&self) -> &AgentWorkflowToolAccess {
        &self.access
    }
}

pub struct AgentWorkflowManager {
    pub(super) profile: AgentWorkflowProfile,
    pub(super) profile_sha256: Sha256Digest,
    pub(super) entries_root: PathBuf,
    pub(super) owner_monitored: bool,
}

#[derive(Clone)]
pub(super) struct ActiveBinding {
    pub(super) active: GoalPlanStartReceipt,
    pub(super) node: PlanNodeDefinition,
    pub(super) node_attempt_count: u32,
    pub(super) material_scope_sha256: Sha256Digest,
    pub(super) architecture_sha256: Sha256Digest,
    pub(super) dependencies_sha256: Sha256Digest,
    pub(super) acceptance_sha256: Sha256Digest,
    pub(super) verifier_identity_sha256: Sha256Digest,
}

struct BoundWorkflowState {
    receipt: AgentWorkflowDispatchReceipt,
    shadow_receipt: ShadowCandidateReceipt,
    approval: OwnerExecutionApproval,
    binding: ActiveBinding,
    workbench: PersistentWorkbench,
}

struct DirectoryPromotionContext {
    state: BoundWorkflowState,
    candidate: CompletionCandidate,
    verification: CompletionVerification,
    preimage: RepositorySnapshot,
    postimage: RepositorySnapshot,
    destination: PathBuf,
}

#[derive(Clone, Copy)]
enum RequiredSourceAuthority<'a> {
    Directory(&'a WorkspaceGrantStore),
    Attachment,
}

impl AgentWorkflowManager {
    pub fn open(mut profile: AgentWorkflowProfile) -> Result<Self, AgentWorkflowError> {
        if profile.version != WORKFLOW_VERSION
            || !profile.state_root.is_absolute()
            || profile.state_root == Path::new("/")
        {
            return Err(AgentWorkflowError::InvalidProfile);
        }
        create_private_directory(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        validate_private_directory(&profile.state_root)?;
        let entries_root = profile.state_root.join("dispatches");
        create_private_directory(&entries_root)?;
        validate_private_directory(&entries_root)?;
        let profile_sha256 = digest_json(&profile)?;
        Ok(Self {
            profile,
            profile_sha256,
            entries_root,
            owner_monitored: false,
        })
    }

    /// Keep workspace authority and evidence while the owner, rather than a
    /// checkpoint comparison, supervises changes in the isolated candidate.
    #[must_use]
    pub const fn with_owner_monitoring(mut self, enabled: bool) -> Self {
        self.owner_monitored = enabled;
        self
    }

    #[must_use]
    pub const fn profile(&self) -> &AgentWorkflowProfile {
        &self.profile
    }

    #[must_use]
    pub const fn profile_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    /// Construct the exact universal-goal and initial-plan approval document
    /// for owner review. Constructing it grants no execution authority.
    pub fn goal_plan_approval_proposal(
        owner_id: OwnerId,
        owner_prompt: &str,
        proposal: &AgentGoalPlanProposal,
        authorization_event_id: EventId,
        verifier_identity_sha256: Sha256Digest,
        approved_at_ms: i64,
    ) -> Result<AgentGoalPlanApproval, AgentWorkflowError> {
        validate_goal_plan_proposal(proposal)?;
        if !owner_id.is_v7()
            || !authorization_event_id.is_v7()
            || !valid_goal_objective(owner_prompt)
            || verifier_identity_sha256 == zero_digest()
            || approved_at_ms < 0
        {
            return Err(AgentWorkflowError::InvalidGoalPlan);
        }
        Ok(AgentGoalPlanApproval {
            version: WORKFLOW_VERSION,
            decision: OwnerExecutionDecision::Approved,
            authorization_event_id,
            owner_id,
            owner_prompt_sha256: Sha256Digest::hash(owner_prompt.as_bytes()),
            proposal_sha256: digest_json(proposal)?,
            verifier_identity_sha256,
            approved_at_ms,
        })
    }

    /// Validate the existing exact intake contract without mutating its
    /// conversation, inbox or task. Native intake journals use this same
    /// validator before retaining an intent for crash recovery.
    pub fn validate_goal_plan_start(
        request: &AgentGoalPlanStartRequest,
        evidence: &EvidenceStore,
    ) -> Result<(), AgentWorkflowError> {
        validate_goal_plan_start_request(request, evidence)
    }

    /// Persist an exact owner prompt, its approved universal goal, and its
    /// initial semantic plan before any workbench can execute. Every write is
    /// exact-replay safe, so a controller restart between the three durable
    /// boundaries reuses rather than duplicates the owner's request.
    pub fn start_approved_goal_plan(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        request: &AgentGoalPlanStartRequest,
    ) -> Result<AgentGoalPlanStartReceipt, AgentWorkflowError> {
        validate_goal_plan_start_request(request, evidence)?;
        let scope = ContextScope {
            owner_id: request.approval.owner_id,
            profile_id: request.profile_id,
            project_id: request.project_id,
            conversation_id: Some(request.conversation_id),
        };
        memory.create_conversation(&ConversationCreate {
            conversation_id: request.conversation_id,
            initial_branch_id: request.initial_branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: request.prompt_occurred_at_ms,
        })?;
        let (_, inbox, _) = memory.enqueue_owner_message(
            &NewMessage {
                message_id: request.source_message_id,
                conversation_id: request.conversation_id,
                branch_id: request.initial_branch_id,
                role: MessageRole::Owner,
                content: request.owner_prompt.clone(),
                occurred_at_ms: request.prompt_occurred_at_ms,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            request.inbox_entry_id,
            &request.owner_iana_zone,
            request.session_started_at_ms,
        )?;
        if inbox.inbox_entry_id != request.inbox_entry_id
            || inbox.source_message_id != request.source_message_id
        {
            return Err(AgentWorkflowError::InvalidGoalPlan);
        }
        let start = memory.start_durable_goal(&bound_goal_plan_start(request)?)?;
        Ok(AgentGoalPlanStartReceipt {
            start,
            node_bindings: request.node_bindings.clone(),
            approval_evidence_sha256: request.approval_evidence_sha256,
        })
    }

    /// Construct the exact approval document that the owner must review and
    /// authorize before mutation. Constructing it grants no authority.
    pub fn approval_proposal(
        memory: &MemoryStore,
        task_id: TaskId,
        node_id: PlanNodeId,
        authorization_event_id: EventId,
        verifier_identity_sha256: Sha256Digest,
        approved_at_ms: i64,
    ) -> Result<OwnerExecutionApproval, AgentWorkflowError> {
        let active = memory.active_goal_plan(task_id)?;
        let node = active
            .plan
            .nodes
            .iter()
            .find(|candidate| candidate.node_id == node_id)
            .cloned()
            .ok_or(AgentWorkflowError::PlanNodeMismatch)?;
        if !authorization_event_id.is_v7()
            || approved_at_ms < active.plan.created_at_ms
            || verifier_identity_sha256 == zero_digest()
            || !node.completion_audit_required
        {
            return Err(AgentWorkflowError::InvalidApproval);
        }
        Ok(OwnerExecutionApproval {
            version: WORKFLOW_VERSION,
            decision: OwnerExecutionDecision::Approved,
            authorization_event_id,
            owner_id: active.goal.owner_id,
            task_id,
            goal_id: active.goal.goal_id,
            goal_integrity_sha256: active.goal.integrity_sha256,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            node_id,
            immutable_objective: active.goal.immutable_objective,
            success_criteria: active.goal.success_criteria,
            constraints: active.goal.constraints,
            non_goals: active.goal.non_goals,
            node_objective: node.objective,
            editable_scope: node.editable_scope,
            expected_artifacts: node.expected_artifacts,
            verification_keys: node.verification_keys,
            capability_requirements: node.capability_requirements,
            tool_focus: node.tool_focus,
            resource_requirements: node.resource_requirements,
            verifier_identity_sha256,
            approved_at_ms,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        catalog: &ProjectCatalog,
        request: &DirectoryAgentWorkflowRequest,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        if !request.workbench_id.is_v7()
            || !request.candidate_id.is_v7()
            || !request.task_id.is_v7()
            || !request.node_id.is_v7()
            || !request.grant_id.is_v7()
            || request.created_at_ms < 0
            || request.expected_workspace_revision == zero_digest()
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        validate_approval_evidence(
            evidence,
            &request.approval,
            request.approval_evidence_sha256,
        )?;
        let request_identity = AgentWorkflowRequestIdentity::Directory {
            workbench_id: request.workbench_id,
            candidate_id: request.candidate_id,
            task_id: request.task_id,
            node_id: request.node_id,
            grant_id: request.grant_id,
            expected_workspace_revision: request.expected_workspace_revision,
            approval_evidence_sha256: request.approval_evidence_sha256,
            created_at_ms: request.created_at_ms,
        };
        let request_sha256 = digest_json(&request_identity)?;
        if path_entry_exists(&self.entry_path(request.workbench_id))? {
            let view =
                self.resume_directory(memory, evidence, shadow, grants, request.workbench_id)?;
            if view.receipt.request_sha256 != request_sha256 {
                return Err(AgentWorkflowError::DispatchIdentityConflict);
            }
            return Ok(view);
        }
        let binding = validate_active_binding(
            memory,
            evidence,
            request.task_id,
            request.node_id,
            &request.approval,
            request.approval_evidence_sha256,
            request.created_at_ms,
            false,
            false,
        )?;
        let profile_id = binding
            .active
            .goal
            .profile_id
            .ok_or(AgentWorkflowError::ScopeMismatch)?;
        if binding.active.goal.project_id != Some(catalog.project_id()) {
            return Err(AgentWorkflowError::ScopeMismatch);
        }
        let shadow_receipt = shadow.create_from_directory_grant(
            grants,
            catalog,
            request.candidate_id,
            request.grant_id,
            binding.active.goal.owner_id,
            profile_id,
            binding.active.goal.conversation_id,
            request.expected_workspace_revision,
            request.created_at_ms,
        )?;
        let view = self.publish_dispatch(
            memory,
            evidence,
            shadow,
            &binding,
            request.workbench_id,
            request.candidate_id,
            request_sha256,
            request.approval_evidence_sha256,
            &shadow_receipt,
            request.created_at_ms,
            RequiredSourceAuthority::Directory(grants),
        )?;
        Ok(view)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_attachment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        request: &AttachmentAgentWorkflowRequest,
        payload: &[u8],
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        if !request.workbench_id.is_v7()
            || !request.candidate_id.is_v7()
            || !request.task_id.is_v7()
            || !request.node_id.is_v7()
            || !request.attachment_id.is_v7()
            || request.created_at_ms < 0
            || Sha256Digest::hash(payload) != request.object_sha256
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        validate_approval_evidence(
            evidence,
            &request.approval,
            request.approval_evidence_sha256,
        )?;
        let request_identity = AgentWorkflowRequestIdentity::Attachment {
            workbench_id: request.workbench_id,
            candidate_id: request.candidate_id,
            task_id: request.task_id,
            node_id: request.node_id,
            attachment_id: request.attachment_id,
            relative_path: request.relative_path.clone(),
            object_sha256: request.object_sha256,
            executable: request.executable,
            approval_evidence_sha256: request.approval_evidence_sha256,
            created_at_ms: request.created_at_ms,
        };
        let request_sha256 = digest_json(&request_identity)?;
        if path_entry_exists(&self.entry_path(request.workbench_id))? {
            let view = self.resume_attachment(memory, evidence, shadow, request.workbench_id)?;
            if view.receipt.request_sha256 != request_sha256 {
                return Err(AgentWorkflowError::DispatchIdentityConflict);
            }
            return Ok(view);
        }
        let binding = validate_active_binding(
            memory,
            evidence,
            request.task_id,
            request.node_id,
            &request.approval,
            request.approval_evidence_sha256,
            request.created_at_ms,
            false,
            false,
        )?;
        let shadow_receipt = shadow.create_from_attachment(
            request.candidate_id,
            request.attachment_id,
            &request.relative_path,
            payload,
            request.object_sha256,
            request.executable,
            request.created_at_ms,
        )?;
        self.publish_dispatch(
            memory,
            evidence,
            shadow,
            &binding,
            request.workbench_id,
            request.candidate_id,
            request_sha256,
            request.approval_evidence_sha256,
            &shadow_receipt,
            request.created_at_ms,
            RequiredSourceAuthority::Attachment,
        )
    }

    pub fn resume_directory(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        let (view, _) = self.open_and_reconcile(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        Ok(view)
    }

    pub fn resume_attachment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        let (view, _) = self.open_and_reconcile(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Attachment,
        )?;
        Ok(view)
    }

    /// Freeze an exact directory candidate only while its owner grant, goal,
    /// plan, approval, and active workbench binding are still current.
    #[allow(clippy::too_many_arguments)]
    pub fn checkpoint_directory_candidate(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        reason: &str,
        observed_at_ms: i64,
    ) -> Result<AgentCandidateCheckpoint, AgentWorkflowError> {
        self.checkpoint_bound_candidate(
            memory,
            evidence,
            shadow,
            workbench_id,
            reason,
            observed_at_ms,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Freeze an exact attachment candidate while its owner-approved durable
    /// goal and plan node remain current.
    pub fn checkpoint_attachment_candidate(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        reason: &str,
        observed_at_ms: i64,
    ) -> Result<AgentCandidateCheckpoint, AgentWorkflowError> {
        self.checkpoint_bound_candidate(
            memory,
            evidence,
            shadow,
            workbench_id,
            reason,
            observed_at_ms,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Retain the exact current checkpoint's bytes for an audit input without
    /// submitting work. Scope, no-symlink reads and a second snapshot prevent
    /// a stale or foreign checkpoint from becoming candidate evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn retain_directory_checkpoint_material(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        checkpoint: &AgentCandidateCheckpoint,
    ) -> Result<Sha256Digest, AgentWorkflowError> {
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        evidence.verify(checkpoint.evidence_sha256)?;
        if state.workbench.last_checkpoint_sha256() != Some(checkpoint.evidence_sha256)
            || digest_json(&checkpoint.snapshot)? != checkpoint.evidence_sha256
            || checkpoint.snapshot.candidate_id != state.receipt.candidate_id
            || checkpoint.snapshot.source_snapshot_sha256 != state.receipt.source_snapshot_sha256
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        retain_frozen_candidate_material_with_runtime_sockets(
            evidence,
            &state.receipt,
            shadow.profile(),
            &checkpoint.snapshot,
            self.owner_monitored,
        )
    }

    /// Project exact initial and current source bytes for a completion audit.
    /// Deleted and unchanged files remain represented; submission is separate.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn retain_directory_completion_audit_source(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        checkpoint: &AgentCandidateCheckpoint,
    ) -> Result<
        (
            local_ai_controller::CodingSlicedAuditSource,
            Sha256Digest,
            Sha256Digest,
        ),
        AgentWorkflowError,
    > {
        let material = self.retain_directory_checkpoint_material(
            memory,
            evidence,
            shadow,
            grants,
            workbench_id,
            checkpoint,
        )?;
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        // Import the immutable initial bytes, never a later read of owner files.
        source_repository_snapshot(evidence, shadow, &state.shadow_receipt)?;
        let before = state
            .shadow_receipt
            .files
            .iter()
            .map(|file| (file.path.clone(), file))
            .collect::<BTreeMap<_, _>>();
        let after = checkpoint
            .snapshot
            .files
            .iter()
            .map(|file| (file.path.clone(), file))
            .collect::<BTreeMap<_, _>>();
        let paths = before
            .keys()
            .chain(after.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        let read = |digest, bytes| -> Result<(Option<String>, bool), AgentWorkflowError> {
            let raw = evidence.read_verified(digest, bytes, 64 * 1024 * 1024)?;
            Ok(match String::from_utf8(raw) {
                Ok(text) => (Some(text), false),
                Err(_) => (None, true),
            })
        };
        let mut files = Vec::new();
        for path in paths {
            let original = before.get(&path);
            let current = after.get(&path);
            let (before_content, before_binary) = original
                .map(|file| read(file.content_sha256, file.size_bytes))
                .transpose()?
                .unwrap_or((None, false));
            let (after_content, after_binary) = current
                .map(|file| read(file.content_sha256, file.size_bytes))
                .transpose()?
                .unwrap_or((None, false));
            files.push(local_ai_controller::CodingAuditSourceFile {
                generated: Path::new(&path)
                    .extension()
                    .is_some_and(|extension| extension == "pyc"),
                path,
                prior_path: None,
                before_content,
                after_content,
                before_sha256: original.map(|file| file.content_sha256),
                after_sha256: current.map(|file| file.content_sha256),
                before_bytes: original.map(|file| file.size_bytes),
                after_bytes: current.map(|file| file.size_bytes),
                // Compare the initial isolated file mode; isolation's own
                // permission normalization is not an owner-code change.
                before_mode: original.map(|file| file.candidate_mode),
                after_mode: current.map(|file| file.mode),
                binary: before_binary || after_binary,
            });
        }
        let source = local_ai_controller::CodingSlicedAuditSource::new(
            checkpoint.snapshot.candidate_revision_sha256,
            checkpoint.snapshot.source_snapshot_sha256,
            true,
            files,
        );
        source
            .sha256()
            .map_err(|_| AgentWorkflowError::InvalidRequest)?;
        state.shadow_receipt.verify_source_identity()?;
        let initial_receipt = evidence
            .put_bytes(&serde_json::to_vec(&state.shadow_receipt)?)?
            .sha256;
        Ok((source, material, initial_receipt))
    }

    /// Freeze and submit the exact directory candidate while preserving every
    /// file as content-addressed evidence. Qualification remains separate.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_directory_candidate(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowSubmissionRequest,
    ) -> Result<AgentWorkflowSubmissionReceipt, AgentWorkflowError> {
        self.submit_bound_candidate(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `submit_directory_candidate`.
    pub fn submit_attachment_candidate(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowSubmissionRequest,
    ) -> Result<AgentWorkflowSubmissionReceipt, AgentWorkflowError> {
        self.submit_bound_candidate(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_directory_qualification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowQualificationRequest,
    ) -> Result<AgentWorkflowQualificationReceipt, AgentWorkflowError> {
        self.settle_bound_qualification(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    pub fn settle_attachment_qualification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowQualificationRequest,
    ) -> Result<AgentWorkflowQualificationReceipt, AgentWorkflowError> {
        self.settle_bound_qualification(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Atomically freeze the already-submitted exact candidate, its first
    /// bounded auditor turn, and its one audit request in durable memory.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        preparation: &CompletionAuditPreparation,
    ) -> Result<CompletionAuditPreparationReceipt, AgentWorkflowError> {
        self.prepare_bound_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            preparation,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    pub fn prepare_attachment_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        preparation: &CompletionAuditPreparation,
    ) -> Result<CompletionAuditPreparationReceipt, AgentWorkflowError> {
        self.prepare_bound_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            preparation,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Directory equivalent of `prepare_directory_completion_audit` whose
    /// reviewer turn is atomically joined to its cumulative model-input and
    /// complete tool-catalog binding.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory_bound_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        preparation: &BoundCompletionAuditPreparation,
    ) -> Result<BoundCompletionAuditPreparationReceipt, AgentWorkflowError> {
        self.prepare_bound_cumulative_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            preparation,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `prepare_directory_bound_completion_audit`.
    pub fn prepare_attachment_bound_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        preparation: &BoundCompletionAuditPreparation,
    ) -> Result<BoundCompletionAuditPreparationReceipt, AgentWorkflowError> {
        self.prepare_bound_cumulative_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            preparation,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Continue the same qualified directory audit with one input-bound slice
    /// or reconciliation turn. Reopening rechecks the frozen candidate.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory_bound_completion_audit_generation_turn(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        audit: &BoundCompletionAuditPreparationReceipt,
        preparation: &BoundCompletionAuditGenerationTurnPreparation,
    ) -> Result<BoundCompletionAuditGenerationTurnPreparationReceipt, AgentWorkflowError> {
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::QualificationRequired)?;
        let (_, submission) =
            find_submission_evidence(evidence, &state.workbench, audit.candidate.candidate_id)?
                .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let replay = memory
            .completion_audit_replay_state(
                audit.candidate.plan_id,
                audit.candidate.plan_revision,
                audit.candidate.node_id,
                audit.candidate.node_attempt_count,
                audit.candidate.candidate_revision_sha256,
            )?
            .ok_or(AgentWorkflowError::AuditBindingMismatch)?;
        if state.workbench.status() != WorkbenchStatus::Auditing
            || memory
                .plan_node_head(
                    state.receipt.plan_id,
                    state.receipt.plan_revision,
                    state.receipt.node_id,
                )?
                .status
                != PlanNodeStatus::Verifying
            || !completion_candidate_matches_draft(&audit.candidate, &submission.candidate)
            || qualification.candidate_revision_sha256 != audit.candidate.candidate_revision_sha256
            || replay.candidate != audit.candidate
            || replay.request.as_ref() != Some(&audit.request)
            || replay.result.is_some()
            || replay.verification.is_some()
            || preparation.generation.generation_turn.audit_id != audit.request.audit_id
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        let snapshot = latest_submission_snapshot(evidence, &state.receipt, &state.workbench)?
            .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        if retain_frozen_candidate_material(evidence, &state.receipt, shadow.profile(), &snapshot)?
            != audit.candidate.candidate_material_sha256
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        Ok(memory.prepare_bound_completion_audit_generation_turn(preparation, evidence)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_directory_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowAuditSettlementRequest,
    ) -> Result<AgentWorkflowAuditSettlementReceipt, AgentWorkflowError> {
        self.settle_bound_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    pub fn settle_attachment_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowAuditSettlementRequest,
    ) -> Result<AgentWorkflowAuditSettlementReceipt, AgentWorkflowError> {
        self.settle_bound_completion_audit(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_directory_verification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowVerificationRequest,
    ) -> Result<AgentWorkflowVerificationReceipt, AgentWorkflowError> {
        self.settle_bound_verification(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    pub fn settle_attachment_verification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowVerificationRequest,
    ) -> Result<AgentWorkflowVerificationReceipt, AgentWorkflowError> {
        self.settle_bound_verification(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Construct the exact final directory-promotion document for owner
    /// review. Constructing and retaining this proposal grants no authority.
    #[allow(clippy::too_many_arguments)]
    pub fn directory_promotion_approval_proposal(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        publication_id: ActionId,
        authorization_event_id: EventId,
        approved_at_ms: i64,
    ) -> Result<AgentWorkflowPromotionApproval, AgentWorkflowError> {
        if !publication_id.is_v7() || !authorization_event_id.is_v7() || approved_at_ms < 0 {
            return Err(AgentWorkflowError::InvalidPromotionApproval);
        }
        let context =
            self.directory_promotion_context(memory, evidence, shadow, grants, workbench_id)?;
        if context.state.workbench.status() != WorkbenchStatus::AwaitingOwnerPromotion
            || approved_at_ms < context.verification.verified_at_ms
            || approved_at_ms
                < context
                    .state
                    .workbench
                    .last_occurred_at_ms()
                    .unwrap_or(context.state.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        let ShadowCandidateSource::DirectoryGrant { grant_id, .. } =
            &context.state.shadow_receipt.source
        else {
            return Err(AgentWorkflowError::SourceKindMismatch);
        };
        let replacement_grant_id = WorkspaceGrantId::from_uuid(publication_id.as_uuid());
        if replacement_grant_id == *grant_id {
            return Err(AgentWorkflowError::InvalidPromotionApproval);
        }
        Ok(promotion_approval(
            &context,
            publication_id,
            authorization_event_id,
            approved_at_ms,
        ))
    }

    /// Durably validate the exact owner decision and stage the verified
    /// complete postimage without exchanging the live directory yet.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory_promotion(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowPromotionRequest,
    ) -> Result<WorkspacePublicationPreparation, AgentWorkflowError> {
        let (_, preparation) = self.prepare_bound_directory_promotion(
            memory,
            evidence,
            shadow,
            grants,
            publisher,
            workbench_id,
            request,
        )?;
        Ok(preparation)
    }

    /// Publish the exact owner-approved snapshot and record the workbench
    /// promotion. Reopening after either durable step resumes without a second
    /// exchange or duplicate workbench event.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_directory_candidate(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowPromotionRequest,
    ) -> Result<AgentWorkflowPromotionReceipt, AgentWorkflowError> {
        let (mut context, _) = self.prepare_bound_directory_promotion(
            memory,
            evidence,
            shadow,
            grants,
            publisher,
            workbench_id,
            request,
        )?;
        let publication = publisher.publish(
            evidence,
            request.approval.publication_id,
            request.published_at_ms,
        )?;
        if publication.workbench_id != workbench_id
            || publication.completion_candidate_id != context.candidate.candidate_id
            || publication.candidate_revision_sha256 != context.candidate.candidate_revision_sha256
            || publication.verification_evidence_sha256
                != context.verification.verification_evidence_sha256
            || publication.owner_approval_sha256 != request.approval_evidence_sha256
            || publication.rollback_policy != request.approval.rollback_policy
            || publication.destination != context.destination
            || publication.preimage.snapshot_sha256 != context.preimage.sha256()
            || publication.postimage.snapshot_sha256 != context.postimage.sha256()
        {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        let publication_bytes = serde_json::to_vec(&publication)?;
        if publication_bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        let retained = evidence.put_bytes(&publication_bytes)?;
        ensure_workbench_evidence(
            &mut context.state.workbench,
            WorkbenchEvidenceClass::Action,
            "owner-authorized complete workspace publication",
            retained.sha256,
            publication.published_at_ms,
        )?;
        context.state.workbench.record_owner_promotion(
            request.approval_evidence_sha256,
            publication.postimage.snapshot_sha256,
            publication.published_at_ms,
        )?;
        context.state.workbench.integrity_check()?;
        if context.state.workbench.status() != WorkbenchStatus::Completed {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        Ok(AgentWorkflowPromotionReceipt {
            publication,
            publication_evidence_sha256: retained.sha256,
            status: WorkbenchStatus::Completed,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_bound_directory_promotion(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        publisher: &WorkspacePublicationManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowPromotionRequest,
    ) -> Result<(DirectoryPromotionContext, WorkspacePublicationPreparation), AgentWorkflowError>
    {
        validate_promotion_approval_evidence(
            evidence,
            &request.approval,
            request.approval_evidence_sha256,
        )?;
        if request.published_at_ms < request.approval.approved_at_ms {
            return Err(AgentWorkflowError::InvalidPromotionApproval);
        }
        let context =
            self.directory_promotion_context(memory, evidence, shadow, grants, workbench_id)?;
        let expected = promotion_approval(
            &context,
            request.approval.publication_id,
            request.approval.authorization_event_id,
            request.approval.approved_at_ms,
        );
        if request.approval != expected
            || request.approval.approved_at_ms < context.verification.verified_at_ms
        {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        match context.state.workbench.status() {
            WorkbenchStatus::AwaitingOwnerPromotion => {
                if context.state.workbench.promotion_pin().is_some()
                    || request.approval.approved_at_ms
                        < context
                            .state
                            .workbench
                            .last_occurred_at_ms()
                            .unwrap_or(context.state.receipt.created_at_ms)
                {
                    return Err(AgentWorkflowError::PromotionBindingMismatch);
                }
            }
            WorkbenchStatus::Completed => {
                let pin = context
                    .state
                    .workbench
                    .promotion_pin()
                    .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
                if pin.owner_approval_sha256 != request.approval_evidence_sha256
                    || pin.promoted_artifact_sha256 != context.postimage.sha256()
                {
                    return Err(AgentWorkflowError::PromotionBindingMismatch);
                }
            }
            _ => return Err(AgentWorkflowError::PromotionBindingMismatch),
        }
        let publication_request = WorkspacePublicationRequest {
            publication_id: request.approval.publication_id,
            workbench_id,
            completion_candidate_id: context.candidate.candidate_id,
            candidate_revision_sha256: context.candidate.candidate_revision_sha256,
            verification_evidence_sha256: context.verification.verification_evidence_sha256,
            owner_approval_sha256: request.approval_evidence_sha256,
            rollback_policy: request.approval.rollback_policy,
            destination: context.destination.clone(),
            prepared_at_ms: request.approval.approved_at_ms,
        };
        let preparation = publisher.prepare(
            evidence,
            &publication_request,
            &context.preimage,
            &context.postimage,
        )?;
        Ok((context, preparation))
    }

    fn directory_promotion_context(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
    ) -> Result<DirectoryPromotionContext, AgentWorkflowError> {
        let state = self.open_bound_state_allow_settled(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        if !matches!(
            state.workbench.status(),
            WorkbenchStatus::AwaitingOwnerPromotion | WorkbenchStatus::Completed
        ) {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        let submission_pin = state
            .workbench
            .submission_pin()
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let replay = memory
            .completion_audit_replay_state(
                state.receipt.plan_id,
                state.receipt.plan_revision,
                state.receipt.node_id,
                state.receipt.node_attempt_count,
                submission_pin.candidate_revision_sha256,
            )?
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let result = replay
            .result
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let verification = replay
            .verification
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let candidate = replay.candidate;
        let (_, submission) =
            find_submission_evidence(evidence, &state.workbench, candidate.candidate_id)?
                .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let snapshot = latest_submission_snapshot(evidence, &state.receipt, &state.workbench)?
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
        if result.candidate_id != candidate.candidate_id
            || result.disposition != CompletionAuditDisposition::NoIssueFound
            || !verification.passed
            || verification.candidate_id != candidate.candidate_id
            || verification.verifier_identity_sha256 != candidate.verifier_identity_sha256
            || candidate.verifier_identity_sha256 != state.binding.verifier_identity_sha256
            || candidate.candidate_revision_sha256 != submission_pin.candidate_revision_sha256
            || candidate.candidate_revision_sha256 != qualification.candidate_revision_sha256
            || !completion_candidate_matches_draft(&candidate, &submission.candidate)
            || submission.frozen_material_sha256 != candidate.candidate_material_sha256
            || snapshot.candidate_revision_sha256 != candidate.candidate_revision_sha256
            || snapshot.source_snapshot_sha256 != state.receipt.source_snapshot_sha256
            || !workbench_has_evidence(
                &state.workbench,
                WorkbenchEvidenceClass::Verifier,
                verification.verification_evidence_sha256,
            )
        {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        verify_frozen_candidate_material(evidence, &snapshot, submission.frozen_material_sha256)?;
        let destination = match &state.shadow_receipt.source {
            ShadowCandidateSource::DirectoryGrant { canonical_root, .. } => canonical_root.clone(),
            ShadowCandidateSource::Attachment { .. } => {
                return Err(AgentWorkflowError::SourceKindMismatch);
            }
        };
        let preimage = source_repository_snapshot(evidence, shadow, &state.shadow_receipt)?;
        let postimage = candidate_repository_snapshot(shadow.profile(), &snapshot, &preimage)?;
        Ok(DirectoryPromotionContext {
            state,
            candidate,
            verification,
            preimage,
            postimage,
            destination,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn submit_bound_candidate(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowSubmissionRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowSubmissionReceipt, AgentWorkflowError> {
        validate_submission_request(request)?;
        for digest in [
            request.requirements_sha256,
            request.artifact_diff_sha256,
            request.unresolved_observations_sha256,
            request.deterministic_checks_sha256,
            request.audit_packet_sha256,
        ] {
            evidence.verify(digest)?;
        }
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        if request.submitted_at_ms
            < state
                .workbench
                .last_occurred_at_ms()
                .unwrap_or(state.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if !matches!(
            head.status,
            PlanNodeStatus::InProgress | PlanNodeStatus::Verifying
        ) || head.attempt_count != state.receipt.node_attempt_count
        {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        let prior = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        let snapshot = observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            request.submitted_at_ms,
        )?;
        if observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            request.submitted_at_ms,
        )? != snapshot
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        validate_candidate_scope(&prior, &snapshot, &state.approval.editable_scope)?;
        let snapshot_receipt = evidence.put_bytes(&serde_json::to_vec(&snapshot)?)?;
        let frozen_material_sha256 = retain_frozen_candidate_material(
            evidence,
            &state.receipt,
            shadow.profile(),
            &snapshot,
        )?;
        let candidate = CompletionCandidateDraft {
            candidate_id: request.completion_candidate_id,
            task_id: state.receipt.task_id,
            goal_id: state.receipt.goal_id,
            plan_id: state.receipt.plan_id,
            plan_revision: state.receipt.plan_revision,
            plan_integrity_sha256: state.receipt.plan_integrity_sha256,
            node_id: state.receipt.node_id,
            node_attempt_count: state.receipt.node_attempt_count,
            workspace_revision: state.receipt.workspace_revision.clone(),
            candidate_revision_sha256: snapshot.candidate_revision_sha256,
            requirements_sha256: request.requirements_sha256,
            artifact_manifest_sha256: frozen_material_sha256,
            candidate_material_sha256: frozen_material_sha256,
            unresolved_observations_sha256: request.unresolved_observations_sha256,
            deterministic_checks_sha256: request.deterministic_checks_sha256,
            audit_packet_sha256: request.audit_packet_sha256,
            verifier_identity_sha256: state.binding.verifier_identity_sha256,
            repair_problem_id: request.repair_problem_id,
            repair_attempt_id: request.repair_attempt_id,
            frozen_at_ms: request.submitted_at_ms,
        };
        let mut submission = AgentWorkflowSubmissionEvidence {
            version: WORKFLOW_VERSION,
            workbench_id,
            request: request.clone(),
            candidate: candidate.clone(),
            snapshot_evidence_sha256: snapshot_receipt.sha256,
            frozen_material_sha256,
            integrity_sha256: zero_digest(),
        };
        submission.integrity_sha256 = digest_json(&submission)?;
        let submission_bytes = serde_json::to_vec(&submission)?;
        if submission_bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        let retained_submission = evidence.put_bytes(&submission_bytes)?;
        if let Some((prior_sha256, prior_submission)) =
            find_submission_evidence(evidence, &state.workbench, request.completion_candidate_id)?
        {
            if prior_sha256 != retained_submission.sha256 || prior_submission != submission {
                return Err(AgentWorkflowError::SubmissionMismatch);
            }
        } else {
            if state.workbench.status() != WorkbenchStatus::Working
                || head.status != PlanNodeStatus::InProgress
            {
                return Err(AgentWorkflowError::PlanNodeNotReady);
            }
            for (class, label, sha256) in [
                (
                    WorkbenchEvidenceClass::SourceSnapshot,
                    "submitted candidate snapshot",
                    snapshot_receipt.sha256,
                ),
                (
                    WorkbenchEvidenceClass::SourceSnapshot,
                    "content-addressed frozen candidate material",
                    frozen_material_sha256,
                ),
                (
                    WorkbenchEvidenceClass::GoalPlan,
                    "submitted completion requirements",
                    request.requirements_sha256,
                ),
                (
                    WorkbenchEvidenceClass::Diff,
                    "submitted artifact diff",
                    request.artifact_diff_sha256,
                ),
                (
                    WorkbenchEvidenceClass::Failure,
                    "submitted unresolved observations",
                    request.unresolved_observations_sha256,
                ),
                (
                    WorkbenchEvidenceClass::Check,
                    "submitted deterministic checks",
                    request.deterministic_checks_sha256,
                ),
                (
                    WorkbenchEvidenceClass::Audit,
                    "frozen pre-completion audit packet",
                    request.audit_packet_sha256,
                ),
                (
                    WorkbenchEvidenceClass::Diff,
                    "completion submission packet",
                    retained_submission.sha256,
                ),
            ] {
                ensure_workbench_evidence(
                    &mut state.workbench,
                    class,
                    label,
                    sha256,
                    request.submitted_at_ms,
                )?;
            }
            state.workbench.submit(
                snapshot.candidate_revision_sha256,
                request.requirements_sha256,
                request.artifact_diff_sha256,
                request.unresolved_observations_sha256,
                request.deterministic_checks_sha256,
                request.submitted_at_ms,
            )?;
        }
        let expected_pin = local_ai_controller::WorkbenchSubmissionPin {
            candidate_revision_sha256: snapshot.candidate_revision_sha256,
            requirements_sha256: request.requirements_sha256,
            artifact_diff_sha256: request.artifact_diff_sha256,
            unresolved_observations_sha256: request.unresolved_observations_sha256,
            deterministic_checks_sha256: request.deterministic_checks_sha256,
        };
        if state.workbench.submission_pin() != Some(expected_pin) {
            return Err(AgentWorkflowError::SubmissionMismatch);
        }
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if head.status == PlanNodeStatus::InProgress {
            memory.transition_plan_node(
                &PlanNodeTransition {
                    event_id: request.verifying_transition_event_id,
                    plan_id: state.receipt.plan_id,
                    plan_revision: state.receipt.plan_revision,
                    node_id: state.receipt.node_id,
                    expected_status: PlanNodeStatus::InProgress,
                    status: PlanNodeStatus::Verifying,
                    occurred_at_ms: request.submitted_at_ms,
                    workspace_revision: Some(state.receipt.workspace_revision.clone()),
                    evidence: Vec::new(),
                    rationale: "freeze owner-approved candidate for deterministic qualification"
                        .to_owned(),
                },
                evidence,
            )?;
        } else if head.status != PlanNodeStatus::Verifying {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        verify_frozen_candidate_material(evidence, &snapshot, frozen_material_sha256)?;
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowSubmissionReceipt {
            candidate,
            snapshot,
            snapshot_evidence_sha256: snapshot_receipt.sha256,
            frozen_material_sha256,
            submission_evidence_sha256: retained_submission.sha256,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn settle_bound_qualification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowQualificationRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowQualificationReceipt, AgentWorkflowError> {
        if !request.completion_candidate_id.is_v7()
            || !request.return_to_work_event_id.is_v7()
            || request.settled_at_ms < 0
            || request.results.is_empty()
        {
            return Err(AgentWorkflowError::InvalidQualification);
        }
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let (_, submission) =
            find_submission_evidence(evidence, &state.workbench, request.completion_candidate_id)?
                .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let submission_pin = state
            .workbench
            .submission_pin()
            .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        if submission.candidate.candidate_revision_sha256
            != submission_pin.candidate_revision_sha256
            || request.settled_at_ms < submission.request.submitted_at_ms
        {
            return Err(AgentWorkflowError::SubmissionMismatch);
        }
        let requirements = validation_requirements(&state.binding)?;
        let authorized_check_keys = state
            .binding
            .node
            .verification_keys
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let admitted_plan = admit_validation_plan(
            request.proposal.clone(),
            &requirements,
            &authorized_check_keys,
        )?;
        let passed = validate_qualification_results(
            &admitted_plan,
            &request.results,
            submission.request.submitted_at_ms,
            request.settled_at_ms,
            evidence,
        )?;
        let mut settlement = AgentWorkflowQualificationEvidence {
            version: WORKFLOW_VERSION,
            workbench_id,
            candidate: submission.candidate.clone(),
            requirements,
            admitted_plan: admitted_plan.clone(),
            results: request.results.clone(),
            passed,
            settled_at_ms: request.settled_at_ms,
            integrity_sha256: zero_digest(),
        };
        settlement.integrity_sha256 = digest_json(&settlement)?;
        let settlement_bytes = serde_json::to_vec(&settlement)?;
        if settlement_bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        let retained = evidence.put_bytes(&settlement_bytes)?;
        if let Some(existing) = state.workbench.qualification_pin() {
            let prior = load_qualification_evidence(evidence, existing.evidence_sha256)?;
            if existing.candidate_revision_sha256 != submission.candidate.candidate_revision_sha256
                || existing.passed != passed
                || existing.evidence_sha256 != retained.sha256
                || prior != settlement
            {
                return Err(AgentWorkflowError::QualificationMismatch);
            }
            return Ok(AgentWorkflowQualificationReceipt {
                admitted_plan,
                passed,
                evidence_sha256: retained.sha256,
                status: state.workbench.status(),
            });
        }
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if state.workbench.status() != WorkbenchStatus::Submitted
            || head.status != PlanNodeStatus::Verifying
            || head.attempt_count != state.receipt.node_attempt_count
        {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Check,
            "deterministic qualification settlement",
            retained.sha256,
            request.settled_at_ms,
        )?;
        if !passed {
            memory.transition_plan_node(
                &PlanNodeTransition {
                    event_id: request.return_to_work_event_id,
                    plan_id: state.receipt.plan_id,
                    plan_revision: state.receipt.plan_revision,
                    node_id: state.receipt.node_id,
                    expected_status: PlanNodeStatus::Verifying,
                    status: PlanNodeStatus::InProgress,
                    occurred_at_ms: request.settled_at_ms,
                    workspace_revision: Some(state.receipt.workspace_revision.clone()),
                    evidence: Vec::new(),
                    rationale:
                        "deterministic qualification returned the same assignment for repair"
                            .to_owned(),
                },
                evidence,
            )?;
        }
        state.workbench.settle_qualification(
            submission.candidate.candidate_revision_sha256,
            passed,
            retained.sha256,
            request.settled_at_ms,
        )?;
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowQualificationReceipt {
            admitted_plan,
            passed,
            evidence_sha256: retained.sha256,
            status: state.workbench.status(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_bound_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        preparation: &CompletionAuditPreparation,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<CompletionAuditPreparationReceipt, AgentWorkflowError> {
        let state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::QualificationRequired)?;
        let (_, submission) = find_submission_evidence(
            evidence,
            &state.workbench,
            preparation.candidate.candidate_id,
        )?
        .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if state.workbench.status() != WorkbenchStatus::Auditing
            || head.status != PlanNodeStatus::Verifying
            || qualification.candidate_revision_sha256
                != submission.candidate.candidate_revision_sha256
            || preparation.candidate != submission.candidate
            || preparation.request.candidate_id != preparation.candidate.candidate_id
            || preparation.request.request_sha256 != preparation.candidate.audit_packet_sha256
            || preparation.request.model_identity_sha256
                == preparation.candidate.verifier_identity_sha256
            || preparation.request.runtime_identity_sha256
                == preparation.candidate.verifier_identity_sha256
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        let receipt = memory.prepare_completion_audit(preparation, evidence)?;
        if !completion_candidate_matches_draft(&receipt.candidate, &submission.candidate)
            || receipt.request.candidate_id != receipt.candidate.candidate_id
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_bound_cumulative_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        preparation: &BoundCompletionAuditPreparation,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<BoundCompletionAuditPreparationReceipt, AgentWorkflowError> {
        let completion = &preparation.completion;
        let state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::QualificationRequired)?;
        let (_, submission) = find_submission_evidence(
            evidence,
            &state.workbench,
            completion.candidate.candidate_id,
        )?
        .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if state.workbench.status() != WorkbenchStatus::Auditing
            || head.status != PlanNodeStatus::Verifying
            || qualification.candidate_revision_sha256
                != submission.candidate.candidate_revision_sha256
            || completion.candidate != submission.candidate
            || completion.request.candidate_id != completion.candidate.candidate_id
            || completion.request.request_sha256 != completion.candidate.audit_packet_sha256
            || completion.request.model_identity_sha256
                == completion.candidate.verifier_identity_sha256
            || completion.request.runtime_identity_sha256
                == completion.candidate.verifier_identity_sha256
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        let receipt = memory.prepare_bound_completion_audit(preparation, evidence)?;
        if !completion_candidate_matches_draft(&receipt.candidate, &submission.candidate)
            || receipt.request.candidate_id != receipt.candidate.candidate_id
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    fn settle_bound_completion_audit(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowAuditSettlementRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowAuditSettlementReceipt, AgentWorkflowError> {
        if !request.transition_event_id.is_v7() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        // An already-applied Abort leaves the node Failed. Reopen that exact
        // terminal state so the identity/disposition checks below can replay
        // the result without treating it as permission to start new work.
        let mut state =
            self.open_bound_state_allow_settled(memory, evidence, shadow, workbench_id, authority)?;
        let candidate = memory.completion_candidate(request.settlement.candidate_id)?;
        let (_, submission) =
            find_submission_evidence(evidence, &state.workbench, request.settlement.candidate_id)?
                .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::QualificationRequired)?;
        if !completion_candidate_matches_draft(&candidate, &submission.candidate)
            || qualification.candidate_revision_sha256 != candidate.candidate_revision_sha256
            || request.settlement.settled_at_ms
                < state
                    .workbench
                    .last_occurred_at_ms()
                    .unwrap_or(state.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        let result = memory.settle_completion_audit(&request.settlement, evidence)?;
        let desired_plan_status = match result.disposition {
            CompletionAuditDisposition::NoIssueFound => PlanNodeStatus::Verifying,
            CompletionAuditDisposition::RepairRequired => PlanNodeStatus::InProgress,
            CompletionAuditDisposition::Abort => PlanNodeStatus::Failed,
        };
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if head.status != desired_plan_status {
            if head.status != PlanNodeStatus::Verifying
                || desired_plan_status == PlanNodeStatus::Verifying
            {
                return Err(AgentWorkflowError::PlanNodeNotReady);
            }
            memory.transition_plan_node(
                &PlanNodeTransition {
                    event_id: request.transition_event_id,
                    plan_id: state.receipt.plan_id,
                    plan_revision: state.receipt.plan_revision,
                    node_id: state.receipt.node_id,
                    expected_status: PlanNodeStatus::Verifying,
                    status: desired_plan_status,
                    occurred_at_ms: request.settlement.settled_at_ms,
                    workspace_revision: Some(state.receipt.workspace_revision.clone()),
                    evidence: Vec::new(),
                    rationale: match result.disposition {
                        CompletionAuditDisposition::RepairRequired => {
                            "typed audit finding returned the same assignment for repair"
                        }
                        CompletionAuditDisposition::Abort => {
                            "typed audit abort rejected the frozen candidate"
                        }
                        CompletionAuditDisposition::NoIssueFound => unreachable!(),
                    }
                    .to_owned(),
                },
                evidence,
            )?;
        }
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Audit,
            "typed pre-completion audit result",
            result.result_sha256,
            request.settlement.settled_at_ms,
        )?;
        let disposition = match result.disposition {
            CompletionAuditDisposition::NoIssueFound => WorkbenchAuditDisposition::NoIssueFound,
            CompletionAuditDisposition::RepairRequired => WorkbenchAuditDisposition::RepairRequired,
            CompletionAuditDisposition::Abort => WorkbenchAuditDisposition::Abort,
        };
        if state.workbench.status() == WorkbenchStatus::Auditing {
            state.workbench.settle_audit(
                candidate.candidate_revision_sha256,
                disposition,
                result.result_sha256,
                request.settlement.settled_at_ms,
            )?;
        } else if state.workbench.status() != workbench_status_after_audit(result.disposition)
            || !workbench_has_evidence(
                &state.workbench,
                WorkbenchEvidenceClass::Audit,
                result.result_sha256,
            )
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowAuditSettlementReceipt {
            result,
            status: state.workbench.status(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn settle_bound_verification(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowVerificationRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowVerificationReceipt, AgentWorkflowError> {
        if !request.transition_event_id.is_v7() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let candidate = memory.completion_candidate(request.verification.candidate_id)?;
        let (_, submission) = find_submission_evidence(
            evidence,
            &state.workbench,
            request.verification.candidate_id,
        )?
        .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        if !completion_candidate_matches_draft(&candidate, &submission.candidate)
            || request.verification.verified_at_ms
                < state
                    .workbench
                    .last_occurred_at_ms()
                    .unwrap_or(state.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::VerificationBindingMismatch);
        }
        let verification =
            memory.record_completion_verification(&request.verification, evidence)?;
        let desired_plan_status = if verification.passed {
            PlanNodeStatus::Completed
        } else {
            PlanNodeStatus::InProgress
        };
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if head.status != desired_plan_status {
            if head.status != PlanNodeStatus::Verifying {
                return Err(AgentWorkflowError::PlanNodeNotReady);
            }
            memory.transition_plan_node(
                &PlanNodeTransition {
                    event_id: request.transition_event_id,
                    plan_id: state.receipt.plan_id,
                    plan_revision: state.receipt.plan_revision,
                    node_id: state.receipt.node_id,
                    expected_status: PlanNodeStatus::Verifying,
                    status: desired_plan_status,
                    occurred_at_ms: verification.verified_at_ms,
                    workspace_revision: Some(state.receipt.workspace_revision.clone()),
                    evidence: if verification.passed {
                        verification.evidence.clone()
                    } else {
                        Vec::new()
                    },
                    rationale: if verification.passed {
                        "unchanged independent verifier accepted the exact audited candidate"
                    } else {
                        "unchanged independent verifier returned the same assignment for repair"
                    }
                    .to_owned(),
                },
                evidence,
            )?;
        }
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Verifier,
            "unchanged independent completion verification",
            verification.verification_evidence_sha256,
            verification.verified_at_ms,
        )?;
        if state.workbench.status() == WorkbenchStatus::Verifying {
            state.workbench.settle_verification(
                candidate.candidate_revision_sha256,
                verification.verifier_identity_sha256,
                verification.passed,
                verification.verification_evidence_sha256,
                verification.verified_at_ms,
            )?;
        } else {
            let expected = if verification.passed {
                WorkbenchStatus::AwaitingOwnerPromotion
            } else {
                WorkbenchStatus::Working
            };
            if state.workbench.status() != expected
                || !workbench_has_evidence(
                    &state.workbench,
                    WorkbenchEvidenceClass::Verifier,
                    verification.verification_evidence_sha256,
                )
            {
                return Err(AgentWorkflowError::VerificationBindingMismatch);
            }
        }
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowVerificationReceipt {
            verification,
            status: state.workbench.status(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn checkpoint_bound_candidate(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        reason: &str,
        observed_at_ms: i64,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentCandidateCheckpoint, AgentWorkflowError> {
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if head.status != PlanNodeStatus::InProgress
            || state.workbench.status() != WorkbenchStatus::Working
            || observed_at_ms
                < state
                    .workbench
                    .last_occurred_at_ms()
                    .unwrap_or(state.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        let prior = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        let snapshot = observe_candidate_with_runtime_sockets(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            observed_at_ms,
            self.owner_monitored,
        )?;
        if observe_candidate_with_runtime_sockets(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            observed_at_ms,
            self.owner_monitored,
        )? != snapshot
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        validate_candidate_scope(&prior, &snapshot, &state.approval.editable_scope)?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&snapshot)?)?;
        state.workbench.record_evidence(
            WorkbenchEvidenceClass::Checkpoint,
            "mutable candidate checkpoint",
            retained.sha256,
            observed_at_ms,
        )?;
        state
            .workbench
            .checkpoint(retained.sha256, reason, observed_at_ms)?;
        state.workbench.integrity_check()?;
        Ok(AgentCandidateCheckpoint {
            snapshot,
            evidence_sha256: retained.sha256,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn continue_directory(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        resumed_at_ms: i64,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        let view = self.resume_directory(memory, evidence, shadow, grants, workbench_id)?;
        self.continue_verified(
            memory,
            evidence,
            shadow,
            view,
            resumed_at_ms,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    pub fn continue_attachment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        resumed_at_ms: i64,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        let view = self.resume_attachment(memory, evidence, shadow, workbench_id)?;
        self.continue_verified(
            memory,
            evidence,
            shadow,
            view,
            resumed_at_ms,
            RequiredSourceAuthority::Attachment,
        )
    }

    pub fn query_evidence(
        &self,
        workbench_id: WorkbenchId,
        class: Option<WorkbenchEvidenceClass>,
    ) -> Result<WorkbenchEvidenceQueryResult, AgentWorkflowError> {
        // A conflicting native receipt is never interpreted as legacy authority.
        if self.workbench_storage_kind(workbench_id)? == Some(super::desktop::WorkbenchStorageKind::DesktopShared) {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let receipt = self.load_receipt(workbench_id)?;
        let workbench = PersistentWorkbench::open(&receipt.workbench_path)?;
        if workbench.definition().integrity_sha256 != receipt.workbench_definition_sha256 {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(workbench.query_evidence(class))
    }

    /// Return exact, bounded, single-pass-verified evidence bytes for an
    /// owner-facing explanation. Missing classes are typed `unknown`; a
    /// missing, corrupt, or oversized retained object fails closed rather than
    /// returning a descriptive reference as if its content were available.
    pub fn query_evidence_material(
        &self,
        evidence: &EvidenceStore,
        workbench_id: WorkbenchId,
        class: Option<WorkbenchEvidenceClass>,
        maximum_total_bytes: u64,
    ) -> Result<AgentWorkflowEvidenceMaterialQueryResult, AgentWorkflowError> {
        if maximum_total_bytes == 0 || maximum_total_bytes > MAX_LINKED_EVIDENCE_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        // A conflicting native receipt is never interpreted as legacy authority.
        if self.workbench_storage_kind(workbench_id)? == Some(super::desktop::WorkbenchStorageKind::DesktopShared) {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let receipt = self.load_receipt(workbench_id)?;
        let workbench = PersistentWorkbench::open(&receipt.workbench_path)?;
        if workbench.definition().integrity_sha256 != receipt.workbench_definition_sha256 {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        query_workbench_evidence_material(&workbench, evidence, class, maximum_total_bytes)
    }

    /// Reopen and verify the exact directory workbench, then construct its
    /// descriptor-rooted filesystem and controller-private capability set.
    /// The caller cannot substitute the owner source directory.
    #[allow(clippy::too_many_arguments)]
    pub fn open_directory_filesystem(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        maximum_file_bytes: usize,
        maximum_directory_entries: usize,
    ) -> Result<AgentWorkflowFilesystem, AgentWorkflowError> {
        let view = self.resume_directory(memory, evidence, shadow, grants, workbench_id)?;
        Self::filesystem_for_view(&view, maximum_file_bytes, maximum_directory_entries)
    }

    /// Reopen and verify an exact attachment workbench before constructing its
    /// bounded filesystem and capability set.
    pub fn open_attachment_filesystem(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        maximum_file_bytes: usize,
        maximum_directory_entries: usize,
    ) -> Result<AgentWorkflowFilesystem, AgentWorkflowError> {
        let view = self.resume_attachment(memory, evidence, shadow, workbench_id)?;
        Self::filesystem_for_view(&view, maximum_file_bytes, maximum_directory_entries)
    }

    /// Reconstruct the exact directory workbench and bind a pinned process
    /// profile to its isolated candidate. Additional writable roots are never
    /// accepted through this owner-facing workflow.
    #[allow(clippy::too_many_arguments)]
    pub fn open_directory_process_runner<'a>(
        &self,
        memory: &mut MemoryStore,
        evidence: &'a EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        profile: ProcessSandboxProfile,
    ) -> Result<AgentWorkflowProcessRunner<'a>, AgentWorkflowError> {
        let view = self.resume_directory(memory, evidence, shadow, grants, workbench_id)?;
        Self::process_runner_for_view(&view, profile, evidence)
    }

    /// Attachment equivalent of `open_directory_process_runner`.
    pub fn open_attachment_process_runner<'a>(
        &self,
        memory: &mut MemoryStore,
        evidence: &'a EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        profile: ProcessSandboxProfile,
    ) -> Result<AgentWorkflowProcessRunner<'a>, AgentWorkflowError> {
        let view = self.resume_attachment(memory, evidence, shadow, workbench_id)?;
        Self::process_runner_for_view(&view, profile, evidence)
    }

    /// Reconstruct a directory workbench and require its mutable candidate to
    /// equal the last controller-trusted snapshot before a new external effect
    /// may start.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_directory_tool_binding(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        if self.owner_monitored {
            return self.recover_directory_tool_binding(
                memory,
                evidence,
                shadow,
                grants,
                workbench_id,
            );
        }
        let (view, shadow_receipt) = self.open_and_reconcile(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        Self::tool_binding_for_view(&view, &shadow_receipt, evidence, shadow, true)
    }

    /// Reconstruct the immutable directory-workbench authority while an exact
    /// external handle may still be mutating the isolated candidate. Candidate
    /// drift is settled only from that handle's terminal observation.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_directory_tool_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        let view = AgentWorkflowDispatchView {
            receipt: state.receipt,
            model: model_view(&state.binding, state.workbench.model_view()),
            status: state.workbench.status(),
        };
        Self::tool_binding_for_view(&view, &state.shadow_receipt, evidence, shadow, false)
    }

    /// Reconstruct the exact frozen directory candidate while its qualified
    /// completion audit is still collecting bounded reviewer slices. This is
    /// deliberately separate from `recover_directory_tool_binding`: an
    /// Auditing/Verifying workbench may assemble the reviewer runtime, but it
    /// must never make ordinary work actions executable again.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_directory_completion_audit_tool_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Directory(grants),
        )?;
        let submission_pin = state
            .workbench
            .submission_pin()
            .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let qualification = state
            .workbench
            .qualification_pin()
            .filter(|pin| pin.passed)
            .ok_or(AgentWorkflowError::QualificationRequired)?;
        let replay = memory
            .completion_audit_replay_state(
                state.receipt.plan_id,
                state.receipt.plan_revision,
                state.receipt.node_id,
                state.receipt.node_attempt_count,
                submission_pin.candidate_revision_sha256,
            )?
            .ok_or(AgentWorkflowError::AuditBindingMismatch)?;
        let (_, submission) =
            find_submission_evidence(evidence, &state.workbench, replay.candidate.candidate_id)?
                .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let snapshot = latest_submission_snapshot(evidence, &state.receipt, &state.workbench)?
            .ok_or(AgentWorkflowError::SubmissionMismatch)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if state.workbench.status() != WorkbenchStatus::Auditing
            || head.status != PlanNodeStatus::Verifying
            || replay.request.is_none()
            || replay.result.is_some()
            || replay.verification.is_some()
            || replay.candidate.candidate_revision_sha256
                != submission_pin.candidate_revision_sha256
            || replay.candidate.candidate_revision_sha256 != qualification.candidate_revision_sha256
            || replay.candidate.candidate_revision_sha256 != snapshot.candidate_revision_sha256
            || replay.candidate.candidate_material_sha256 != submission.frozen_material_sha256
            || !completion_candidate_matches_draft(&replay.candidate, &submission.candidate)
        {
            return Err(AgentWorkflowError::AuditBindingMismatch);
        }
        if retain_frozen_candidate_material(evidence, &state.receipt, shadow.profile(), &snapshot)?
            != replay.candidate.candidate_material_sha256
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        let view = AgentWorkflowDispatchView {
            receipt: state.receipt,
            model: model_view(&state.binding, state.workbench.model_view()),
            status: state.workbench.status(),
        };
        Self::build_tool_binding_for_view(&view, &state.shadow_receipt, evidence, shadow, true)
    }

    /// Attachment equivalent of `prepare_directory_tool_binding`.
    pub fn prepare_attachment_tool_binding(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        if self.owner_monitored {
            return self.recover_attachment_tool_binding(memory, evidence, shadow, workbench_id);
        }
        let (view, shadow_receipt) = self.open_and_reconcile(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Attachment,
        )?;
        Self::tool_binding_for_view(&view, &shadow_receipt, evidence, shadow, true)
    }

    /// Attachment equivalent of `recover_directory_tool_binding`.
    pub fn recover_attachment_tool_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        let state = self.open_bound_state(
            memory,
            evidence,
            shadow,
            workbench_id,
            RequiredSourceAuthority::Attachment,
        )?;
        let view = AgentWorkflowDispatchView {
            receipt: state.receipt,
            model: model_view(&state.binding, state.workbench.model_view()),
            status: state.workbench.status(),
        };
        Self::tool_binding_for_view(&view, &state.shadow_receipt, evidence, shadow, false)
    }

    /// Bind a settled controller action to the exact directory workbench,
    /// retain its complete observation, reject out-of-scope source changes,
    /// and checkpoint only when authoritative candidate content changed.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_directory_action(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        observation: &ActionObservation,
        observed_at_ms: i64,
    ) -> Result<AgentWorkflowActionSettlement, AgentWorkflowError> {
        self.settle_bound_action(
            memory,
            evidence,
            shadow,
            workbench_id,
            action,
            observation,
            observed_at_ms,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `settle_directory_action`.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_attachment_action(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        observation: &ActionObservation,
        observed_at_ms: i64,
    ) -> Result<AgentWorkflowActionSettlement, AgentWorkflowError> {
        self.settle_bound_action(
            memory,
            evidence,
            shadow,
            workbench_id,
            action,
            observation,
            observed_at_ms,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Prove that a directory action already recorded by the workbench is the
    /// exact transition from an attempt's original candidate revision to the
    /// controller's current trusted revision. This is the only safe exception
    /// to the normal rule that a tool attempt must name the current revision.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_directory_action_replay_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        prior_candidate_revision_sha256: Sha256Digest,
        current_candidate_revision_sha256: Sha256Digest,
    ) -> Result<(), AgentWorkflowError> {
        self.validate_bound_action_replay_binding(
            memory,
            evidence,
            shadow,
            workbench_id,
            action,
            prior_candidate_revision_sha256,
            current_candidate_revision_sha256,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `validate_directory_action_replay_binding`.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_attachment_action_replay_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        prior_candidate_revision_sha256: Sha256Digest,
        current_candidate_revision_sha256: Sha256Digest,
    ) -> Result<(), AgentWorkflowError> {
        self.validate_bound_action_replay_binding(
            memory,
            evidence,
            shadow,
            workbench_id,
            action,
            prior_candidate_revision_sha256,
            current_candidate_revision_sha256,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Retain one controller-bound diagnosis for a directory workbench. The
    /// exact candidate and evidence handles are reconstructed outside the
    /// model-facing view, and an exact replay returns the original observation.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_directory_failure(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowFailureRequest,
    ) -> Result<AgentWorkflowFailureReceipt, AgentWorkflowError> {
        self.observe_bound_failure(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `observe_directory_failure`.
    pub fn observe_attachment_failure(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowFailureRequest,
    ) -> Result<AgentWorkflowFailureReceipt, AgentWorkflowError> {
        self.observe_bound_failure(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Retain one semantic route revision after a diagnosed observation. The
    /// rationale must already exist in the evidence store, and exact replay is
    /// idempotent across controller restart.
    #[allow(clippy::too_many_arguments)]
    pub fn replan_directory_route(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowReplanRequest,
    ) -> Result<AgentWorkflowReplanReceipt, AgentWorkflowError> {
        self.replan_bound_route(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `replan_directory_route`.
    pub fn replan_attachment_route(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowReplanRequest,
    ) -> Result<AgentWorkflowReplanReceipt, AgentWorkflowError> {
        self.replan_bound_route(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Settle an explicit directory-worker rejection in both the append-only
    /// workbench and the durable plan node. No candidate is promoted.
    #[allow(clippy::too_many_arguments)]
    pub fn reject_directory_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowRejectRequest,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        self.reject_bound_assignment(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `reject_directory_assignment`.
    pub fn reject_attachment_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowRejectRequest,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        self.reject_bound_assignment(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    /// Settle a fail-closed directory execution boundary. A normal compiler,
    /// test, tool, or program nonzero exit is an observation and must not call
    /// this method.
    #[allow(clippy::too_many_arguments)]
    pub fn cannot_execute_directory_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowCannotExecuteRequest,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        self.cannot_execute_bound_assignment(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Directory(grants),
        )
    }

    /// Attachment equivalent of `cannot_execute_directory_assignment`.
    pub fn cannot_execute_attachment_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowCannotExecuteRequest,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        self.cannot_execute_bound_assignment(
            memory,
            evidence,
            shadow,
            workbench_id,
            request,
            RequiredSourceAuthority::Attachment,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_bound_failure(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowFailureRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowFailureReceipt, AgentWorkflowError> {
        self.open_and_reconcile(memory, evidence, shadow, workbench_id, authority)?;
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let candidate = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        evidence.verify(request.evidence_sha256)?;
        if let Some(sha256) = request.discriminating_check_sha256 {
            evidence.verify(sha256)?;
        }
        let observation = state
            .workbench
            .observe_failure(WorkbenchFailureObservationDraft {
                observation_id: request.observation_id,
                parent_observation_id: request.parent_observation_id,
                relation: request.relation,
                candidate_revision_sha256: candidate.candidate_revision_sha256,
                route_label: request.route_label.clone(),
                diagnosis: request.diagnosis.clone(),
                evidence_sha256: request.evidence_sha256,
                discriminating_check_sha256: request.discriminating_check_sha256,
                observed_at_ms: request.observed_at_ms,
            })?;
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Failure,
            "causal failure observation",
            request.evidence_sha256,
            request.observed_at_ms,
        )?;
        state.workbench.integrity_check()?;
        let status = state.workbench.status();
        Ok(AgentWorkflowFailureReceipt {
            observation,
            model: model_view(&state.binding, state.workbench.model_view()),
            status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn replan_bound_route(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowReplanRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowReplanReceipt, AgentWorkflowError> {
        self.open_and_reconcile(memory, evidence, shadow, workbench_id, authority)?;
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        evidence.verify(request.rationale_sha256)?;
        let replan = WorkbenchRouteReplan {
            prior_route_label: request.prior_route_label.clone(),
            new_route_label: request.new_route_label.clone(),
            rationale_sha256: request.rationale_sha256,
            occurred_at_ms: request.occurred_at_ms,
        };
        let exact_replay = state.workbench.route_replans().contains(&replan);
        if !exact_replay && !route_label_is_current(&state.workbench, &request.prior_route_label) {
            return Err(WorkbenchError::InvalidFailureObservation.into());
        }
        state.workbench.replan_route(
            &request.prior_route_label,
            &request.new_route_label,
            request.rationale_sha256,
            request.occurred_at_ms,
        )?;
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Failure,
            "route replan rationale",
            request.rationale_sha256,
            request.occurred_at_ms,
        )?;
        state.workbench.integrity_check()?;
        let status = state.workbench.status();
        Ok(AgentWorkflowReplanReceipt {
            replan,
            model: model_view(&state.binding, state.workbench.model_view()),
            status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reject_bound_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowRejectRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        if !request.transition_event_id.is_v7()
            || !matches!(
                request.expected_plan_status,
                PlanNodeStatus::InProgress | PlanNodeStatus::Verifying
            )
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let mut state =
            self.open_bound_state_allow_settled(memory, evidence, shadow, workbench_id, authority)?;
        verify_bound_candidate_unchanged(evidence, shadow, &state)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if !matches!(head.status, PlanNodeStatus::Failed)
            && head.status != request.expected_plan_status
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        state
            .workbench
            .reject(&request.reason, request.occurred_at_ms)?;
        let transition = PlanNodeTransition {
            event_id: request.transition_event_id,
            plan_id: state.receipt.plan_id,
            plan_revision: state.receipt.plan_revision,
            node_id: state.receipt.node_id,
            expected_status: request.expected_plan_status,
            status: PlanNodeStatus::Failed,
            occurred_at_ms: request.occurred_at_ms,
            workspace_revision: Some(state.receipt.workspace_revision.clone()),
            evidence: Vec::new(),
            rationale: request.reason.clone(),
        };
        let settled = memory.transition_plan_node(&transition, evidence)?;
        if settled.head.status != PlanNodeStatus::Failed
            || state.workbench.status() != WorkbenchStatus::Rejected
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowTerminalReceipt {
            model: model_view(&state.binding, state.workbench.model_view()),
            workbench_status: state.workbench.status(),
            plan_status: settled.head.status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn cannot_execute_bound_assignment(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        request: &AgentWorkflowCannotExecuteRequest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowTerminalReceipt, AgentWorkflowError> {
        if !request.transition_event_id.is_v7()
            || !matches!(
                request.expected_plan_status,
                PlanNodeStatus::InProgress | PlanNodeStatus::Verifying
            )
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        evidence.verify(request.evidence_sha256)?;
        let mut state =
            self.open_bound_state_allow_settled(memory, evidence, shadow, workbench_id, authority)?;
        verify_bound_candidate_unchanged(evidence, shadow, &state)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if !matches!(head.status, PlanNodeStatus::Blocked)
            && head.status != request.expected_plan_status
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        state.workbench.cannot_execute(
            &request.boundary,
            request.evidence_sha256,
            request.occurred_at_ms,
        )?;
        let transition = PlanNodeTransition {
            event_id: request.transition_event_id,
            plan_id: state.receipt.plan_id,
            plan_revision: state.receipt.plan_revision,
            node_id: state.receipt.node_id,
            expected_status: request.expected_plan_status,
            status: PlanNodeStatus::Blocked,
            occurred_at_ms: request.occurred_at_ms,
            workspace_revision: Some(state.receipt.workspace_revision.clone()),
            evidence: Vec::new(),
            rationale: request.boundary.clone(),
        };
        let settled = memory.transition_plan_node(&transition, evidence)?;
        if settled.head.status != PlanNodeStatus::Blocked
            || state.workbench.status() != WorkbenchStatus::CannotExecute
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowTerminalReceipt {
            model: model_view(&state.binding, state.workbench.model_view()),
            workbench_status: state.workbench.status(),
            plan_status: settled.head.status,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn settle_bound_action(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        observation: &ActionObservation,
        observed_at_ms: i64,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowActionSettlement, AgentWorkflowError> {
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if head.status != PlanNodeStatus::InProgress
            || !matches!(
                state.workbench.status(),
                WorkbenchStatus::Working | WorkbenchStatus::Checkpointed
            )
            || observed_at_ms
                < state
                    .workbench
                    .last_occurred_at_ms()
                    .unwrap_or(state.receipt.created_at_ms)
            || action.action_id != observation.action_id
        {
            return Err(AgentWorkflowError::ActionBindingMismatch);
        }
        let access = tool_access(&state.receipt, &state.binding.node.capability_requirements)?;
        if !access.capability_set().permits(&action.required_grant)
            || !action_capability_matches(&action.action_kind, action.required_grant.name.as_str())
        {
            return Err(AgentWorkflowError::ActionBindingMismatch);
        }
        match (observation.status, observation.evidence_sha256) {
            (ActionStatus::Denied, None) => {}
            (_, Some(sha256)) => {
                evidence.verify(sha256)?;
            }
            _ => return Err(AgentWorkflowError::ActionEvidenceMissing),
        }
        if self.owner_monitored {
            let prior = trusted_candidate_state(
                evidence,
                &state.receipt,
                &state.shadow_receipt,
                &state.workbench,
            )?;
            let mut retained = AgentWorkflowActionEvidence {
                version: WORKFLOW_VERSION,
                owner_monitored: true,
                workbench_id,
                action: action.clone(),
                observation: observation.clone(),
                prior_candidate_revision_sha256: prior.candidate_revision_sha256,
                resulting_candidate_revision_sha256: prior.candidate_revision_sha256,
                observed_at_ms,
                integrity_sha256: zero_digest(),
            };
            retained.integrity_sha256 = digest_json(&retained)?;
            if let Some((sha256, existing)) =
                find_action_evidence(evidence, &state.workbench, action.action_id)?
            {
                if !existing.owner_monitored
                    || existing.workbench_id != workbench_id
                    || existing.action != *action
                    || existing.observation != *observation
                    || existing.observed_at_ms != observed_at_ms
                {
                    return Err(AgentWorkflowError::ActionBindingMismatch);
                }
                return Ok(AgentWorkflowActionSettlement {
                    action_evidence_sha256: sha256,
                    checkpoint: None,
                });
            }
            let bytes = serde_json::to_vec(&retained)?;
            if bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
                return Err(AgentWorkflowError::LimitExceeded);
            }
            let receipt = evidence.put_bytes(&bytes)?;
            ensure_workbench_evidence(
                &mut state.workbench,
                WorkbenchEvidenceClass::Action,
                "owner-monitored tool observation; no workspace postimage certification",
                receipt.sha256,
                observed_at_ms,
            )?;
            state.workbench.integrity_check()?;
            return Ok(AgentWorkflowActionSettlement {
                action_evidence_sha256: receipt.sha256,
                checkpoint: None,
            });
        }
        if let Some((evidence_sha256, prior_action)) =
            find_action_evidence(evidence, &state.workbench, action.action_id)?
        {
            if prior_action.workbench_id != workbench_id
                || prior_action.action != *action
                || prior_action.observation != *observation
                || prior_action.observed_at_ms != observed_at_ms
            {
                return Err(AgentWorkflowError::ActionBindingMismatch);
            }
            let snapshot = observe_candidate(
                &state.receipt,
                shadow.profile(),
                state.receipt.source_snapshot_sha256,
                prior_action.observed_at_ms,
            )?;
            if observe_candidate(
                &state.receipt,
                shadow.profile(),
                state.receipt.source_snapshot_sha256,
                prior_action.observed_at_ms,
            )? != snapshot
                || snapshot.candidate_revision_sha256
                    != prior_action.resulting_candidate_revision_sha256
            {
                return Err(AgentWorkflowError::CandidateChanged);
            }
            let checkpoint = if prior_action.prior_candidate_revision_sha256
                == prior_action.resulting_candidate_revision_sha256
            {
                None
            } else {
                let retained_snapshot = evidence.put_bytes(&serde_json::to_vec(&snapshot)?)?;
                ensure_workbench_evidence(
                    &mut state.workbench,
                    WorkbenchEvidenceClass::Checkpoint,
                    "action candidate checkpoint",
                    retained_snapshot.sha256,
                    observed_at_ms,
                )?;
                let already_checkpointed =
                    state
                        .workbench
                        .last_checkpoint_sha256()
                        .is_some_and(|sha256| {
                            load_candidate_checkpoint(
                                evidence,
                                &state.receipt,
                                sha256,
                                &state.workbench,
                            )
                            .is_ok_and(|retained| {
                                retained.candidate_revision_sha256
                                    == snapshot.candidate_revision_sha256
                            })
                        });
                if !already_checkpointed {
                    if state.workbench.status() != WorkbenchStatus::Working {
                        return Err(AgentWorkflowError::ActionBindingMismatch);
                    }
                    state.workbench.checkpoint(
                        retained_snapshot.sha256,
                        "controller-settled action changed the candidate",
                        observed_at_ms,
                    )?;
                }
                Some(AgentCandidateCheckpoint {
                    snapshot,
                    evidence_sha256: retained_snapshot.sha256,
                })
            };
            state.workbench.integrity_check()?;
            return Ok(AgentWorkflowActionSettlement {
                action_evidence_sha256: evidence_sha256,
                checkpoint,
            });
        }
        let prior = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        let snapshot = observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            observed_at_ms,
        )?;
        if observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            observed_at_ms,
        )? != snapshot
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        validate_candidate_scope(&prior, &snapshot, &state.approval.editable_scope)?;
        let mut action_evidence = AgentWorkflowActionEvidence {
            version: WORKFLOW_VERSION,
            owner_monitored: false,
            workbench_id,
            action: action.clone(),
            observation: observation.clone(),
            prior_candidate_revision_sha256: prior.candidate_revision_sha256,
            resulting_candidate_revision_sha256: snapshot.candidate_revision_sha256,
            observed_at_ms,
            integrity_sha256: zero_digest(),
        };
        action_evidence.integrity_sha256 = digest_json(&action_evidence)?;
        let action_bytes = serde_json::to_vec(&action_evidence)?;
        if action_bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        let retained_action = evidence.put_bytes(&action_bytes)?;
        ensure_workbench_evidence(
            &mut state.workbench,
            WorkbenchEvidenceClass::Action,
            "controller-settled workbench action",
            retained_action.sha256,
            observed_at_ms,
        )?;
        let checkpoint = if snapshot.candidate_revision_sha256 == prior.candidate_revision_sha256 {
            if state.workbench.status() != WorkbenchStatus::Working {
                return Err(AgentWorkflowError::ActionBindingMismatch);
            }
            None
        } else {
            let retained_snapshot = evidence.put_bytes(&serde_json::to_vec(&snapshot)?)?;
            ensure_workbench_evidence(
                &mut state.workbench,
                WorkbenchEvidenceClass::Checkpoint,
                "action candidate checkpoint",
                retained_snapshot.sha256,
                observed_at_ms,
            )?;
            match state.workbench.status() {
                WorkbenchStatus::Working => state.workbench.checkpoint(
                    retained_snapshot.sha256,
                    "controller-settled action changed the candidate",
                    observed_at_ms,
                )?,
                WorkbenchStatus::Checkpointed
                    if state.workbench.last_checkpoint_sha256()
                        == Some(retained_snapshot.sha256) => {}
                _ => return Err(AgentWorkflowError::ActionBindingMismatch),
            }
            Some(AgentCandidateCheckpoint {
                snapshot,
                evidence_sha256: retained_snapshot.sha256,
            })
        };
        state.workbench.integrity_check()?;
        Ok(AgentWorkflowActionSettlement {
            action_evidence_sha256: retained_action.sha256,
            checkpoint,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_bound_action_replay_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        action: &ActionProposal,
        prior_candidate_revision_sha256: Sha256Digest,
        current_candidate_revision_sha256: Sha256Digest,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<(), AgentWorkflowError> {
        if prior_candidate_revision_sha256 == current_candidate_revision_sha256 {
            return Err(AgentWorkflowError::ActionBindingMismatch);
        }
        let state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let trusted = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        let (_, retained_action) =
            find_action_evidence(evidence, &state.workbench, action.action_id)?
                .ok_or(AgentWorkflowError::ActionBindingMismatch)?;
        if retained_action.workbench_id != workbench_id
            || retained_action.action != *action
            || retained_action.prior_candidate_revision_sha256 != prior_candidate_revision_sha256
            || retained_action.resulting_candidate_revision_sha256
                != current_candidate_revision_sha256
            || trusted.candidate_revision_sha256 != current_candidate_revision_sha256
        {
            return Err(AgentWorkflowError::ActionBindingMismatch);
        }
        match (
            retained_action.observation.status,
            retained_action.observation.evidence_sha256,
        ) {
            (ActionStatus::Denied, None) => {}
            (_, Some(sha256)) => {
                evidence.verify(sha256)?;
            }
            _ => return Err(AgentWorkflowError::ActionEvidenceMissing),
        }
        let observed = observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            retained_action.observed_at_ms,
        )?;
        if observed != trusted
            || observe_candidate(
                &state.receipt,
                shadow.profile(),
                state.receipt.source_snapshot_sha256,
                retained_action.observed_at_ms,
            )? != observed
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        Ok(())
    }

    fn filesystem_for_view(
        view: &AgentWorkflowDispatchView,
        maximum_file_bytes: usize,
        maximum_directory_entries: usize,
    ) -> Result<AgentWorkflowFilesystem, AgentWorkflowError> {
        if view.status != WorkbenchStatus::Working {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        let access = tool_access(&view.receipt, &view.model.capability_requirements)?;
        let can_write = access
            .grants
            .iter()
            .any(|grant| grant.name.as_str() == "file.write");
        let (whole_candidate, write_paths) = editable_scope_paths(&view.model.editable_scope)?;
        let filesystem = if can_write && whole_candidate {
            NativeProjectFilesystem::open(
                &view.receipt.workspace_path,
                maximum_file_bytes,
                maximum_directory_entries,
            )?
        } else if can_write {
            NativeProjectFilesystem::open_scoped(
                &view.receipt.workspace_path,
                maximum_file_bytes,
                maximum_directory_entries,
                write_paths,
            )?
        } else {
            NativeProjectFilesystem::open_read_only(
                &view.receipt.workspace_path,
                maximum_file_bytes,
                maximum_directory_entries,
            )?
        };
        if filesystem.root() != view.receipt.workspace_path {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(AgentWorkflowFilesystem { filesystem, access })
    }

    #[cfg(target_os="linux")]
    fn process_runner_for_view<'a>(
        view: &AgentWorkflowDispatchView,
        mut profile: ProcessSandboxProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<AgentWorkflowProcessRunner<'a>, AgentWorkflowError> {
        if view.status != WorkbenchStatus::Working {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        let access = tool_access(&view.receipt, &view.model.capability_requirements)?;
        if !access
            .grants
            .iter()
            .any(|grant| grant.name.as_str() == "process.run")
        {
            return Err(AgentWorkflowError::ProcessCapabilityNotApproved);
        }
        if !profile.additional_writable_roots.is_empty() {
            return Err(AgentWorkflowError::ProcessWorkspaceMismatch);
        }
        profile
            .workspace_root
            .clone_from(&view.receipt.workspace_path);
        let runner = LinuxProcessRunner::new(profile, evidence)?;
        if runner.profile().workspace_root != view.receipt.workspace_path
            || !runner.profile().additional_writable_roots.is_empty()
        {
            return Err(AgentWorkflowError::ProcessWorkspaceMismatch);
        }
        Ok(AgentWorkflowProcessRunner { runner, access })
    }

    #[cfg(windows)]
    fn process_runner_for_view<'a>(view:&AgentWorkflowDispatchView,mut profile:ProcessSandboxProfile,_evidence:&'a EvidenceStore)->Result<AgentWorkflowProcessRunner<'a>,AgentWorkflowError> {
        if view.status!=WorkbenchStatus::Working {return Err(AgentWorkflowError::PlanNodeNotReady);}
        let access=tool_access(&view.receipt,&view.model.capability_requirements)?;
        if !access.grants.iter().any(|g|g.name.as_str()=="process.run") {return Err(AgentWorkflowError::ProcessCapabilityNotApproved);}
        profile.workspace_root=Some(view.receipt.workspace_path.clone());
        let runner=WindowsProcessManager::new(profile)?;
        if runner.profile().workspace_root.as_ref()!=Some(&view.receipt.workspace_path) {return Err(AgentWorkflowError::ProcessWorkspaceMismatch);}
        Ok(AgentWorkflowProcessRunner{runner,access,_evidence:std::marker::PhantomData})
    }

    fn tool_binding_for_view(
        view: &AgentWorkflowDispatchView,
        shadow_receipt: &ShadowCandidateReceipt,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        require_unchanged_candidate: bool,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        if !matches!(
            view.status,
            WorkbenchStatus::Working | WorkbenchStatus::Checkpointed
        ) {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        Self::build_tool_binding_for_view(
            view,
            shadow_receipt,
            evidence,
            shadow,
            require_unchanged_candidate,
        )
    }

    fn build_tool_binding_for_view(
        view: &AgentWorkflowDispatchView,
        shadow_receipt: &ShadowCandidateReceipt,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        require_unchanged_candidate: bool,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        let workbench = PersistentWorkbench::open(&view.receipt.workbench_path)?;
        let trusted = trusted_candidate_state(evidence, &view.receipt, shadow_receipt, &workbench)?;
        if require_unchanged_candidate {
            let observed = observe_candidate(
                &view.receipt,
                shadow.profile(),
                view.receipt.source_snapshot_sha256,
                trusted.observed_at_ms,
            )?;
            if observed != trusted
                || observe_candidate(
                    &view.receipt,
                    shadow.profile(),
                    view.receipt.source_snapshot_sha256,
                    trusted.observed_at_ms,
                )? != observed
            {
                return Err(AgentWorkflowError::CandidateChanged);
            }
        }
        let access = tool_access(&view.receipt, &view.model.capability_requirements)?;
        let (source_project_id, source_root) = match &shadow_receipt.source {
            ShadowCandidateSource::DirectoryGrant {
                project_id,
                canonical_root,
                ..
            } => (Some(*project_id), Some(canonical_root.clone())),
            ShadowCandidateSource::Attachment { .. } => (None, None),
        };
        Ok(AgentWorkflowToolBinding {
            workbench_id: view.receipt.workbench_id,
            task_id: view.receipt.task_id,
            source_project_id,
            source_root,
            plan_id: view.receipt.plan_id,
            plan_revision: view.receipt.plan_revision,
            plan_integrity_sha256: view.receipt.plan_integrity_sha256,
            node_id: view.receipt.node_id,
            node_attempt_count: view.receipt.node_attempt_count,
            workspace_revision: view.receipt.workspace_revision.clone(),
            workspace_state_sha256: trusted.candidate_revision_sha256,
            workspace_path: view.receipt.workspace_path.clone(),
            status: view.status,
            editable_scope: view.model.editable_scope.clone(),
            access,
        })
    }

    fn continue_verified(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        view: AgentWorkflowDispatchView,
        resumed_at_ms: i64,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        if view.status == WorkbenchStatus::Working {
            return Ok(view);
        }
        if view.status != WorkbenchStatus::Checkpointed {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        let mut workbench = PersistentWorkbench::open(&view.receipt.workbench_path)?;
        let checkpoint = workbench
            .last_checkpoint_sha256()
            .ok_or(AgentWorkflowError::DispatchMismatch)?;
        if resumed_at_ms
            < workbench
                .last_occurred_at_ms()
                .unwrap_or(view.receipt.created_at_ms)
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        workbench.resume(checkpoint, resumed_at_ms)?;
        workbench.integrity_check()?;
        let (view, _) = self.open_and_reconcile(
            memory,
            evidence,
            shadow,
            view.receipt.workbench_id,
            authority,
        )?;
        Ok(view)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn publish_dispatch(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        binding: &ActiveBinding,
        workbench_id: WorkbenchId,
        candidate_id: ActionId,
        request_sha256: Sha256Digest,
        approval_evidence_sha256: Sha256Digest,
        shadow_receipt: &ShadowCandidateReceipt,
        created_at_ms: i64,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<AgentWorkflowDispatchView, AgentWorkflowError> {
        let goal_plan_evidence = evidence.put_bytes(&serde_json::to_vec(&binding.active)?)?;
        let source_evidence = evidence.put_bytes(&serde_json::to_vec(shadow_receipt)?)?;
        let workspace_revision = format!("shadow:{}", shadow_receipt.candidate_revision_sha256);
        let final_entry = self.entry_path(workbench_id);
        let final_workbench = final_entry.join(WORKBENCH_DIRECTORY);
        let staging = tempfile::Builder::new()
            .prefix(".agent-dispatch-staging-")
            .tempdir_in(&self.entries_root)?;
        #[cfg(target_os="linux")]
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(staging.path())?;
        let mut workbench=create_bound_workbench(&staging.path().join(WORKBENCH_DIRECTORY),binding,workbench_id,
            workspace_revision.clone(),shadow_receipt.candidate_revision_sha256,approval_evidence_sha256,created_at_ms)?;
        workbench.record_evidence(
            WorkbenchEvidenceClass::GoalPlan,
            "approved universal goal and current plan",
            goal_plan_evidence.sha256,
            created_at_ms,
        )?;
        workbench.record_evidence(
            WorkbenchEvidenceClass::GoalPlan,
            "owner execution approval",
            approval_evidence_sha256,
            created_at_ms,
        )?;
        workbench.record_evidence(
            WorkbenchEvidenceClass::SourceSnapshot,
            "isolated source snapshot",
            source_evidence.sha256,
            created_at_ms,
        )?;
        let start_event_id = EventId::new();
        let mut receipt = AgentWorkflowDispatchReceipt {
            version: WORKFLOW_VERSION,
            workbench_id,
            candidate_id,
            task_id: binding.active.goal.task_id,
            goal_id: binding.active.goal.goal_id,
            goal_integrity_sha256: binding.active.goal.integrity_sha256,
            plan_id: binding.active.plan.plan_id,
            plan_revision: binding.active.plan.revision,
            plan_integrity_sha256: binding.active.plan.integrity_sha256,
            node_id: binding.node.node_id,
            node_attempt_count: binding.node_attempt_count,
            request_sha256,
            approval_evidence_sha256,
            shadow_receipt_integrity_sha256: shadow_receipt.integrity_sha256,
            source_snapshot_sha256: shadow_receipt.candidate_revision_sha256,
            workspace_revision,
            entry_path: final_entry.clone(),
            workbench_path: final_workbench,
            workspace_path: shadow_receipt.workspace_path.clone(),
            workbench_definition_sha256: workbench.definition().integrity_sha256,
            goal_plan_evidence_sha256: goal_plan_evidence.sha256,
            source_evidence_sha256: source_evidence.sha256,
            start_event_id,
            created_at_ms,
            profile_sha256: self.profile_sha256,
            integrity_sha256: zero_digest(),
        };
        receipt.integrity_sha256 = receipt_digest(&receipt)?;
        let mut bytes = serde_json::to_vec(&receipt)?;
        if bytes.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        bytes.push(b'\n');
        #[cfg(target_os="linux")]
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(staging.path().join(RECEIPT_FILE))?;
        #[cfg(windows)]
        let mut output=super::native_io::create_file(&staging.path().join(RECEIPT_FILE))?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        sync_directory_tree(staging.path())?;
        let staging_path = staging.path().to_path_buf();
        #[cfg(target_os="linux")]
        let publication=renameat_with(CWD,&staging_path,CWD,&final_entry,RenameFlags::NOREPLACE).map_err(std::io::Error::from);
        #[cfg(windows)]
        let publication=super::native_io::rename_no_replace(&staging_path,&final_entry);
        match publication {
            Ok(()) => {
                let _ = staging.keep();
            }
            Err(error) => {
                let error = std::io::Error::from(error);
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    let (view, _) =
                        self.open_and_reconcile(memory, evidence, shadow, workbench_id, authority)?;
                    if view.receipt.request_sha256 != request_sha256 {
                        return Err(AgentWorkflowError::DispatchIdentityConflict);
                    }
                    return Ok(view);
                }
                return Err(error.into());
            }
        }
        sync_directory(&self.entries_root)?;
        let (view, _) =
            self.open_and_reconcile(memory, evidence, shadow, workbench_id, authority)?;
        Ok(view)
    }

    fn open_and_reconcile(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<(AgentWorkflowDispatchView, ShadowCandidateReceipt), AgentWorkflowError> {
        let mut state = self.open_bound_state(memory, evidence, shadow, workbench_id, authority)?;
        let has_controller_baseline = state.workbench.last_checkpoint_sha256().is_some()
            || state.workbench.submission_pin().is_some();
        let trusted = trusted_candidate_state(
            evidence,
            &state.receipt,
            &state.shadow_receipt,
            &state.workbench,
        )?;
        let observed = observe_candidate_with_runtime_sockets(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            trusted.observed_at_ms,
            self.owner_monitored,
        )?;
        if observed != trusted && !self.owner_monitored {
            return if has_controller_baseline {
                Err(AgentWorkflowError::CandidateChanged)
            } else {
                // Before the first controller checkpoint, resume preserves the
                // shadow workspace's typed tamper result. Later drift is typed
                // against the controller-owned checkpoint/submission baseline.
                Err(ShadowWorkspaceError::CandidateChanged.into())
            };
        }
        let transition = PlanNodeTransition {
            event_id: state.receipt.start_event_id,
            plan_id: state.receipt.plan_id,
            plan_revision: state.receipt.plan_revision,
            node_id: state.receipt.node_id,
            expected_status: PlanNodeStatus::Ready,
            status: PlanNodeStatus::InProgress,
            occurred_at_ms: state.receipt.created_at_ms,
            workspace_revision: Some(state.receipt.workspace_revision.clone()),
            evidence: Vec::new(),
            rationale: "start owner-approved isolated workbench".to_owned(),
        };
        memory.transition_plan_node(&transition, evidence)?;
        let current_head = memory.plan_node_head(
            state.receipt.plan_id,
            state.receipt.plan_revision,
            state.receipt.node_id,
        )?;
        if current_head.attempt_count != state.receipt.node_attempt_count
            || current_head.workspace_revision.as_deref()
                != Some(state.receipt.workspace_revision.as_str())
            || !matches!(
                current_head.status,
                PlanNodeStatus::InProgress | PlanNodeStatus::Verifying | PlanNodeStatus::Completed
            )
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        if state.workbench.status() == WorkbenchStatus::Ready {
            state.workbench.start(state.receipt.created_at_ms)?;
        }
        state.workbench.integrity_check()?;
        let status = state.workbench.status();
        let model = model_view(&state.binding, state.workbench.model_view());
        Ok((
            AgentWorkflowDispatchView {
                receipt: state.receipt,
                model,
                status,
            },
            state.shadow_receipt,
        ))
    }

    fn open_bound_state(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<BoundWorkflowState, AgentWorkflowError> {
        self.open_bound_state_inner(memory, evidence, shadow, workbench_id, authority, false)
    }

    fn open_bound_state_allow_settled(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        authority: RequiredSourceAuthority<'_>,
    ) -> Result<BoundWorkflowState, AgentWorkflowError> {
        self.open_bound_state_inner(memory, evidence, shadow, workbench_id, authority, true)
    }

    fn open_bound_state_inner(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        shadow: &ShadowWorkspaceManager,
        workbench_id: WorkbenchId,
        authority: RequiredSourceAuthority<'_>,
        allow_settled: bool,
    ) -> Result<BoundWorkflowState, AgentWorkflowError> {
        let receipt = self.load_receipt(workbench_id)?;
        let shadow_receipt = shadow.intake_receipt(receipt.candidate_id)?;
        if shadow_receipt.integrity_sha256 != receipt.shadow_receipt_integrity_sha256
            || shadow_receipt.candidate_revision_sha256 != receipt.source_snapshot_sha256
            || shadow_receipt.workspace_path != receipt.workspace_path
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        match authority {
            RequiredSourceAuthority::Directory(grants) => {
                validate_directory_authority(grants, &receipt, &shadow_receipt)?;
            }
            RequiredSourceAuthority::Attachment => {
                if !matches!(
                    shadow_receipt.source,
                    ShadowCandidateSource::Attachment { .. }
                ) {
                    return Err(AgentWorkflowError::SourceKindMismatch);
                }
            }
        }
        let approval = load_approval(evidence, receipt.approval_evidence_sha256)?;
        let binding = validate_active_binding(
            memory,
            evidence,
            receipt.task_id,
            receipt.node_id,
            &approval,
            receipt.approval_evidence_sha256,
            receipt.created_at_ms,
            true,
            allow_settled,
        )?;
        if binding.active.goal.goal_id != receipt.goal_id
            || binding.active.goal.integrity_sha256 != receipt.goal_integrity_sha256
            || binding.active.plan.plan_id != receipt.plan_id
            || binding.active.plan.revision != receipt.plan_revision
            || binding.active.plan.integrity_sha256 != receipt.plan_integrity_sha256
            || binding.node_attempt_count != receipt.node_attempt_count
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        validate_json_evidence(evidence, receipt.goal_plan_evidence_sha256, &binding.active)?;
        validate_json_evidence(evidence, receipt.source_evidence_sha256, &shadow_receipt)?;
        let workbench = PersistentWorkbench::open(&receipt.workbench_path)?;
        validate_workbench_definition(&workbench, &receipt, &binding, &approval)?;
        workbench.integrity_check()?;
        Ok(BoundWorkflowState {
            receipt,
            shadow_receipt,
            approval,
            binding,
            workbench,
        })
    }

    pub(super) fn load_receipt(
        &self,
        workbench_id: WorkbenchId,
    ) -> Result<AgentWorkflowDispatchReceipt, AgentWorkflowError> {
        if !workbench_id.is_v7() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let entry = self.entry_path(workbench_id);
        validate_private_directory(&entry)?;
        let path = entry.join(RECEIPT_FILE);
        validate_private_file(&path)?;
        let bytes = read_bounded(&path, MAX_RECEIPT_BYTES)?;
        let receipt: AgentWorkflowDispatchReceipt = serde_json::from_slice(&bytes)?;
        if receipt.version != WORKFLOW_VERSION
            || receipt.workbench_id != workbench_id
            || !receipt.candidate_id.is_v7()
            || !receipt.task_id.is_v7()
            || !receipt.goal_id.is_v7()
            || !receipt.plan_id.is_v7()
            || !receipt.node_id.is_v7()
            || !receipt.start_event_id.is_v7()
            || receipt.plan_revision == 0
            || receipt.node_attempt_count == 0
            || receipt.created_at_ms < 0
            || receipt.request_sha256 == zero_digest()
            || receipt.approval_evidence_sha256 == zero_digest()
            || receipt.shadow_receipt_integrity_sha256 == zero_digest()
            || receipt.source_snapshot_sha256 == zero_digest()
            || receipt.workbench_definition_sha256 == zero_digest()
            || receipt.goal_plan_evidence_sha256 == zero_digest()
            || receipt.source_evidence_sha256 == zero_digest()
            || receipt.entry_path != entry
            || receipt.workbench_path != entry.join(WORKBENCH_DIRECTORY)
            || receipt.profile_sha256 != self.profile_sha256
            || receipt.integrity_sha256 != receipt_digest(&receipt)?
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(receipt)
    }

    fn entry_path(&self, workbench_id: WorkbenchId) -> PathBuf {
        self.entries_root.join(format!("workbench-{workbench_id}"))
    }
}

pub(super) fn create_bound_workbench(path:&Path,binding:&ActiveBinding,workbench_id:WorkbenchId,
    workspace_revision:String,source_snapshot_sha256:Sha256Digest,approval_evidence_sha256:Sha256Digest,
    created_at_ms:i64)->Result<PersistentWorkbench,AgentWorkflowError> {
    Ok(PersistentWorkbench::create(path,
WorkbenchDefinitionDraft {
                workbench_id,
                task_id: binding.active.goal.task_id,
                goal_id: binding.active.goal.goal_id,
                goal_integrity_sha256: binding.active.goal.integrity_sha256,
                plan_id: binding.active.plan.plan_id,
                plan_revision: binding.active.plan.revision,
                plan_integrity_sha256: binding.active.plan.integrity_sha256,
                node_id: binding.node.node_id,
                node_attempt_count: binding.node_attempt_count,
                node_label: "current-plan-step".to_owned(),
                workspace_revision,
                source_snapshot_sha256,
                owner_approval_sha256: approval_evidence_sha256,
                material_scope_sha256: binding.material_scope_sha256,
                architecture_sha256: binding.architecture_sha256,
                dependencies_sha256: binding.dependencies_sha256,
                acceptance_sha256: binding.acceptance_sha256,
                verifier_identity_sha256: binding.verifier_identity_sha256,
                created_at_ms,
            })?)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_active_binding(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    task_id: TaskId,
    node_id: PlanNodeId,
    approval: &OwnerExecutionApproval,
    approval_evidence_sha256: Sha256Digest,
    created_at_ms: i64,
    allow_started: bool,
    allow_settled: bool,
) -> Result<ActiveBinding, AgentWorkflowError> {
    if !task_id.is_v7()
        || !node_id.is_v7()
        || created_at_ms < 0
        || approval.approved_at_ms > created_at_ms
    {
        return Err(AgentWorkflowError::InvalidRequest);
    }
    validate_approval_evidence(evidence, approval, approval_evidence_sha256)?;
    let active = memory.active_goal_plan(task_id)?;
    let node = active
        .plan
        .nodes
        .iter()
        .find(|candidate| candidate.node_id == node_id)
        .cloned()
        .ok_or(AgentWorkflowError::PlanNodeMismatch)?;
    editable_scope_paths(&node.editable_scope)?;
    let head = memory.plan_node_head(active.plan.plan_id, active.plan.revision, node_id)?;
    if !node.completion_audit_required
        || (!allow_started && !allow_settled && head.status != PlanNodeStatus::Ready)
        || (allow_started
            && !allow_settled
            && !matches!(
                head.status,
                PlanNodeStatus::Ready
                    | PlanNodeStatus::InProgress
                    | PlanNodeStatus::Verifying
                    | PlanNodeStatus::Completed
            ))
        || (allow_settled
            && !matches!(
                head.status,
                PlanNodeStatus::Ready
                    | PlanNodeStatus::InProgress
                    | PlanNodeStatus::Blocked
                    | PlanNodeStatus::Verifying
                    | PlanNodeStatus::Completed
                    | PlanNodeStatus::Failed
                    | PlanNodeStatus::Cancelled
            ))
    {
        return Err(AgentWorkflowError::PlanNodeNotReady);
    }
    validate_approval_matches(approval, &active, &node)?;
    let node_attempt_count = if head.status == PlanNodeStatus::Ready {
        head.attempt_count
            .checked_add(1)
            .ok_or(AgentWorkflowError::LimitExceeded)?
    } else {
        head.attempt_count
    };
    let material_scope_sha256 = digest_json(&(
        "material-scope-v1",
        &node.editable_scope,
        &node.expected_artifacts,
    ))?;
    let architecture_sha256 = digest_json(&(
        "architecture-v1",
        &active.goal.constraints,
        &node.objective,
        &node.tool_focus,
    ))?;
    let dependencies_sha256 = digest_json(&(
        "dependencies-v1",
        &node.dependencies,
        &node.capability_requirements,
        &node.resource_requirements,
    ))?;
    let acceptance_sha256 = digest_json(&(
        "acceptance-v1",
        &active.goal.success_criteria,
        &node.expected_artifacts,
        &node.verification_keys,
        node.completion_audit_required,
        approval.verifier_identity_sha256,
    ))?;
    Ok(ActiveBinding {
        active,
        node,
        node_attempt_count,
        material_scope_sha256,
        architecture_sha256,
        dependencies_sha256,
        acceptance_sha256,
        verifier_identity_sha256: approval.verifier_identity_sha256,
    })
}

fn validate_approval_matches(
    approval: &OwnerExecutionApproval,
    active: &GoalPlanStartReceipt,
    node: &PlanNodeDefinition,
) -> Result<(), AgentWorkflowError> {
    if approval.version != WORKFLOW_VERSION
        || approval.decision != OwnerExecutionDecision::Approved
        || !approval.authorization_event_id.is_v7()
        || approval.owner_id != active.goal.owner_id
        || approval.task_id != active.goal.task_id
        || approval.goal_id != active.goal.goal_id
        || approval.goal_integrity_sha256 != active.goal.integrity_sha256
        || approval.plan_id != active.plan.plan_id
        || approval.plan_revision != active.plan.revision
        || approval.plan_integrity_sha256 != active.plan.integrity_sha256
        || approval.node_id != node.node_id
        || approval.immutable_objective != active.goal.immutable_objective
        || approval.success_criteria != active.goal.success_criteria
        || approval.constraints != active.goal.constraints
        || approval.non_goals != active.goal.non_goals
        || approval.node_objective != node.objective
        || approval.editable_scope != node.editable_scope
        || approval.expected_artifacts != node.expected_artifacts
        || approval.verification_keys != node.verification_keys
        || approval.capability_requirements != node.capability_requirements
        || approval.tool_focus != node.tool_focus
        || approval.resource_requirements != node.resource_requirements
        || approval.verifier_identity_sha256 == zero_digest()
        || approval.approved_at_ms < active.plan.created_at_ms
    {
        return Err(AgentWorkflowError::InvalidApproval);
    }
    Ok(())
}

pub(super) fn validate_approval_evidence(
    evidence: &EvidenceStore,
    approval: &OwnerExecutionApproval,
    expected_sha256: Sha256Digest,
) -> Result<(), AgentWorkflowError> {
    let expected = serde_json::to_vec(approval)?;
    if expected.len() as u64 > MAX_APPROVAL_BYTES
        || Sha256Digest::hash(&expected) != expected_sha256
    {
        return Err(AgentWorkflowError::InvalidApproval);
    }
    let receipt = evidence.verify(expected_sha256)?;
    if receipt.bytes != expected.len() as u64
        || evidence.read_verified(expected_sha256, receipt.bytes, MAX_APPROVAL_BYTES)? != expected
    {
        return Err(AgentWorkflowError::InvalidApproval);
    }
    Ok(())
}

pub(super) fn load_approval(
    evidence: &EvidenceStore,
    sha256: Sha256Digest,
) -> Result<OwnerExecutionApproval, AgentWorkflowError> {
    let receipt = evidence.verify(sha256)?;
    let bytes = evidence.read_verified(sha256, receipt.bytes, MAX_APPROVAL_BYTES)?;
    let approval: OwnerExecutionApproval = serde_json::from_slice(&bytes)?;
    validate_approval_evidence(evidence, &approval, sha256)?;
    Ok(approval)
}

pub(super) fn validate_json_evidence(
    evidence: &EvidenceStore,
    sha256: Sha256Digest,
    expected: &impl Serialize,
) -> Result<(), AgentWorkflowError> {
    let expected = serde_json::to_vec(expected)?;
    if expected.len() as u64 > MAX_LINKED_EVIDENCE_BYTES || Sha256Digest::hash(&expected) != sha256
    {
        return Err(AgentWorkflowError::DispatchMismatch);
    }
    let receipt = evidence.verify(sha256)?;
    if receipt.bytes != expected.len() as u64
        || evidence.read_verified(sha256, receipt.bytes, MAX_LINKED_EVIDENCE_BYTES)? != expected
    {
        return Err(AgentWorkflowError::DispatchMismatch);
    }
    Ok(())
}

fn validate_workbench_definition(
    workbench: &PersistentWorkbench,
    receipt: &AgentWorkflowDispatchReceipt,
    binding: &ActiveBinding,
    approval: &OwnerExecutionApproval,
) -> Result<(), AgentWorkflowError> {
    let definition = workbench.definition();
    if definition.integrity_sha256 != receipt.workbench_definition_sha256
        || definition.workbench_id != receipt.workbench_id
        || definition.task_id != receipt.task_id
        || definition.goal_id != receipt.goal_id
        || definition.goal_integrity_sha256 != receipt.goal_integrity_sha256
        || definition.plan_id != receipt.plan_id
        || definition.plan_revision != receipt.plan_revision
        || definition.plan_integrity_sha256 != receipt.plan_integrity_sha256
        || definition.node_id != receipt.node_id
        || definition.node_attempt_count != receipt.node_attempt_count
        || definition.workspace_revision != receipt.workspace_revision
        || definition.source_snapshot_sha256 != receipt.source_snapshot_sha256
        || definition.owner_approval_sha256 != receipt.approval_evidence_sha256
        || definition.material_scope_sha256 != binding.material_scope_sha256
        || definition.architecture_sha256 != binding.architecture_sha256
        || definition.dependencies_sha256 != binding.dependencies_sha256
        || definition.acceptance_sha256 != binding.acceptance_sha256
        || definition.verifier_identity_sha256 != approval.verifier_identity_sha256
    {
        return Err(AgentWorkflowError::DispatchMismatch);
    }
    for (class, sha256) in [
        (
            WorkbenchEvidenceClass::GoalPlan,
            receipt.goal_plan_evidence_sha256,
        ),
        (
            WorkbenchEvidenceClass::GoalPlan,
            receipt.approval_evidence_sha256,
        ),
        (
            WorkbenchEvidenceClass::SourceSnapshot,
            receipt.source_evidence_sha256,
        ),
    ] {
        let WorkbenchEvidenceQueryResult::Found { records } = workbench.query_evidence(Some(class))
        else {
            return Err(AgentWorkflowError::DispatchMismatch);
        };
        if !records.iter().any(|record| {
            record.evidence_sha256 == sha256 && record.class == class && !record.grants_authority
        }) {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
    }
    Ok(())
}

fn validate_directory_authority(
    grants: &WorkspaceGrantStore,
    dispatch: &AgentWorkflowDispatchReceipt,
    shadow: &ShadowCandidateReceipt,
) -> Result<(), AgentWorkflowError> {
    grants.integrity_check()?;
    let ShadowCandidateSource::DirectoryGrant {
        grant_id,
        owner_id,
        profile_id,
        conversation_id,
        project_id,
        canonical_root,
        snapshot_sha256,
        workspace_revision,
        manifest_sha256,
        ..
    } = &shadow.source
    else {
        return Err(AgentWorkflowError::SourceKindMismatch);
    };
    let view = grants.get(*grant_id)?;
    let index = view
        .index_receipt
        .as_ref()
        .ok_or(AgentWorkflowError::AuthorizationChanged)?;
    if view.status != WorkspaceGrantStatus::Active
        || view.definition.owner_id != *owner_id
        || view.definition.profile_id != *profile_id
        || view.definition.project_id != *project_id
        || view.definition.canonical_root != *canonical_root
        || !view.attached_conversations.contains(conversation_id)
        || index.snapshot_sha256 != *snapshot_sha256
        || index.workspace_revision != *workspace_revision
        || index.manifest_sha256 != *manifest_sha256
        || dispatch.source_snapshot_sha256 != shadow.candidate_revision_sha256
    {
        return Err(AgentWorkflowError::AuthorizationChanged);
    }
    Ok(())
}

pub(super) fn model_view(binding: &ActiveBinding, workbench: WorkbenchModelView) -> AgentWorkflowModelView {
    AgentWorkflowModelView {
        goal: binding.active.goal.immutable_objective.clone(),
        success_criteria: binding.active.goal.success_criteria.clone(),
        constraints: binding.active.goal.constraints.clone(),
        non_goals: binding.active.goal.non_goals.clone(),
        plan_reason: binding.active.plan.reason.clone(),
        node_label: "current-plan-step".to_owned(),
        node_objective: binding.node.objective.clone(),
        editable_scope: binding.node.editable_scope.clone(),
        expected_artifacts: binding.node.expected_artifacts.clone(),
        verification_keys: binding.node.verification_keys.clone(),
        capability_requirements: binding.node.capability_requirements.clone(),
        resource_requirements: binding.node.resource_requirements.clone(),
        workspace_label: "isolated-candidate".to_owned(),
        workbench,
    }
}

fn validate_goal_plan_start_request(
    request: &AgentGoalPlanStartRequest,
    evidence: &EvidenceStore,
) -> Result<(), AgentWorkflowError> {
    validate_goal_plan_proposal(&request.proposal)?;
    if !request.conversation_id.is_v7()
        || !request.initial_branch_id.is_v7()
        || !request.source_message_id.is_v7()
        || !request.inbox_entry_id.is_v7()
        || !request.task_id.is_v7()
        || !request.goal_id.is_v7()
        || !request.plan_id.is_v7()
        || !request.disposition_id.is_v7()
        || !request.plan_event_id.is_v7()
        || request.profile_id.is_some_and(|value| !value.is_v7())
        || request.project_id.is_some_and(|value| !value.is_v7())
        || !valid_goal_objective(&request.owner_prompt)
        || request.owner_iana_zone.is_empty()
        || request.owner_iana_zone.len() > 255
        || request.session_started_at_ms < 0
        || request.prompt_occurred_at_ms < request.session_started_at_ms
        || request.approval.version != WORKFLOW_VERSION
        || request.approval.decision != OwnerExecutionDecision::Approved
        || !request.approval.authorization_event_id.is_v7()
        || !request.approval.owner_id.is_v7()
        || request.approval.approved_at_ms < request.prompt_occurred_at_ms
        || request.approval.owner_prompt_sha256
            != Sha256Digest::hash(request.owner_prompt.as_bytes())
        || request.approval.proposal_sha256 != digest_json(&request.proposal)?
        || request.approval.verifier_identity_sha256 == zero_digest()
        || request.approval_evidence_sha256 == zero_digest()
    {
        return Err(AgentWorkflowError::InvalidGoalPlan);
    }
    validate_json_evidence(
        evidence,
        request.approval_evidence_sha256,
        &request.approval,
    )?;
    MemoryStore::validate_conversation_create(&ConversationCreate {
        conversation_id: request.conversation_id,
        initial_branch_id: request.initial_branch_id,
        scope: ContextScope {
            owner_id: request.approval.owner_id,
            profile_id: request.profile_id,
            project_id: request.project_id,
            conversation_id: Some(request.conversation_id),
        },
        temporary: false,
        contribution_enabled: true,
        created_at_ms: request.prompt_occurred_at_ms,
    })?;
    MemoryStore::validate_goal_plan_start(&bound_goal_plan_start(request)?)?;
    Ok(())
}

/// One exact construction shared by preflight and actual commit. Keep native
/// recovery intake from advertising an approval that the core cannot accept.
fn bound_goal_plan_start(request: &AgentGoalPlanStartRequest) -> Result<GoalPlanStart, AgentWorkflowError> {
    Ok(GoalPlanStart {
        scope: ContextScope {
            owner_id: request.approval.owner_id,
            profile_id: request.profile_id,
            project_id: request.project_id,
            conversation_id: Some(request.conversation_id),
        },
        disposition: Disposition {
            disposition_id: request.disposition_id,
            inbox_entry_id: request.inbox_entry_id,
            kind: DispositionKind::AmendActive,
            goal_id: Some(request.goal_id),
            plan_id: Some(request.plan_id),
            plan_revision: Some(1),
            occurred_at_ms: request.approval.approved_at_ms,
            rationale: "owner approved the exact universal goal and initial plan".to_owned(),
        },
        goal: DurableGoalDraft {
            goal_id: request.goal_id,
            owner_id: request.approval.owner_id,
            profile_id: request.profile_id,
            project_id: request.project_id,
            conversation_id: request.conversation_id,
            task_id: request.task_id,
            source_message_id: request.source_message_id,
            immutable_objective: request.proposal.immutable_objective.clone(),
            success_criteria: request.proposal.success_criteria.clone(),
            constraints: request.proposal.constraints.clone(),
            non_goals: request.proposal.non_goals.clone(),
            created_at_ms: request.approval.approved_at_ms,
        },
        plan: PlanRevisionDraft {
            plan_id: request.plan_id,
            goal_id: request.goal_id,
            revision: 1,
            previous_revision: None,
            previous_integrity_sha256: None,
            source_disposition_id: request.disposition_id,
            reason: request.proposal.plan_reason.clone(),
            // A resource episode is bounded; this value is a planning
            // declaration and never terminates the durable assignment.
            budgets: BTreeMap::from([("resource_episodes".to_owned(), 1)]),
            nodes: bind_plan_nodes(&request.proposal, &request.node_bindings)?,
            created_at_ms: request.approval.approved_at_ms,
        },
        event_id: request.plan_event_id,
    })
}

pub(super) fn validate_goal_plan_proposal(
    proposal: &AgentGoalPlanProposal,
) -> Result<(), AgentWorkflowError> {
    if !valid_goal_objective(&proposal.immutable_objective)
        || !valid_goal_text(&proposal.plan_reason)
        || !valid_goal_list(&proposal.success_criteria, false)
        || !valid_goal_list(&proposal.constraints, true)
        || !valid_goal_list(&proposal.non_goals, true)
        || proposal.nodes.is_empty()
        || proposal.nodes.len() > MAX_GOAL_PLAN_NODES
        || serde_json::to_vec(proposal)?.len() as u64 > MAX_APPROVAL_BYTES
    {
        return Err(AgentWorkflowError::InvalidGoalPlan);
    }
    let mut labels = BTreeSet::new();
    for node in &proposal.nodes {
        if !valid_goal_text(&node.label)
            || !valid_goal_objective(&node.objective)
            || !valid_goal_list(&node.editable_scope, false)
            // A verifier-bound task may discover its output layout dynamically.
            // Exact artifacts remain optional constraints rather than a schema
            // requirement that silently dictates the model's architecture.
            || !valid_goal_list(&node.expected_artifacts, true)
            || !valid_goal_list(&node.verification_keys, false)
            || !valid_goal_list(&node.capability_requirements, false)
            || !valid_goal_list(&node.resource_requirements, false)
            || node.dependency_labels.len() > MAX_GOAL_PLAN_ITEMS
            || !labels.insert(node.label.clone())
        {
            return Err(AgentWorkflowError::InvalidGoalPlan);
        }
        if let Some(parent) = &node.parent_label
            && !valid_goal_text(parent)
        {
            return Err(AgentWorkflowError::InvalidGoalPlan);
        }
        let mut dependencies = BTreeSet::new();
        if node
            .dependency_labels
            .iter()
            .any(|label| !valid_goal_text(label) || !dependencies.insert(label))
        {
            return Err(AgentWorkflowError::InvalidGoalPlan);
        }
    }
    if proposal.nodes.iter().any(|node| {
        node.parent_label
            .as_ref()
            .is_some_and(|label| label == &node.label || !labels.contains(label))
            || node
                .dependency_labels
                .iter()
                .any(|label| label == &node.label || !labels.contains(label))
    }) {
        return Err(AgentWorkflowError::InvalidGoalPlan);
    }
    Ok(())
}

pub(super) fn bind_plan_nodes(
    proposal: &AgentGoalPlanProposal,
    bindings: &AgentPlanNodeBindings,
) -> Result<Vec<PlanNodeDefinition>, AgentWorkflowError> {
    let proposal_labels = proposal
        .nodes
        .iter()
        .map(|node| node.label.as_str())
        .collect::<BTreeSet<_>>();
    if bindings.by_label.len() != proposal.nodes.len()
        || bindings
            .by_label
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            != proposal_labels
        || bindings.by_label.values().any(|node_id| !node_id.is_v7())
        || bindings.by_label.values().collect::<BTreeSet<_>>().len() != proposal.nodes.len()
    {
        return Err(AgentWorkflowError::InvalidGoalPlan);
    }
    proposal
        .nodes
        .iter()
        .map(|node| {
            Ok(PlanNodeDefinition {
                node_id: bindings.by_label[&node.label],
                parent_node_id: node
                    .parent_label
                    .as_ref()
                    .map(|label| bindings.by_label[label]),
                dependencies: node
                    .dependency_labels
                    .iter()
                    .map(|label| bindings.by_label[label])
                    .collect(),
                kind: node.kind,
                objective: node.objective.clone(),
                editable_scope: node.editable_scope.clone(),
                expected_artifacts: node.expected_artifacts.clone(),
                verification_keys: node.verification_keys.clone(),
                capability_requirements: node.capability_requirements.clone(),
                tool_focus: node.tool_focus.clone(),
                resource_requirements: node.resource_requirements.clone(),
                // Compatibility hint only. Design 0026 removed this field as
                // completion authority for ordinary development failures.
                attempt_limit: 1_000,
                completion_audit_required: true,
            })
        })
        .collect()
}

fn valid_goal_list(values: &[String], allow_empty: bool) -> bool {
    if values.len() > MAX_GOAL_PLAN_ITEMS || (!allow_empty && values.is_empty()) {
        return false;
    }
    let mut unique = BTreeSet::new();
    values
        .iter()
        .all(|value| valid_goal_text(value) && unique.insert(value.as_str()))
}

pub(super) fn valid_goal_text(value: &str) -> bool {
    valid_goal_text_limit(value,MAX_GOAL_TEXT_BYTES)
}
fn valid_goal_objective(value:&str)->bool {
    valid_goal_text_limit(value,local_ai_memory::MAX_OWNER_OBJECTIVE_BYTES)
}
fn valid_goal_text_limit(value:&str,limit:usize)->bool {
    !value.trim().is_empty()
        && value.len() <= limit
        && !value.contains('\0')
        && !value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

fn validation_requirements(
    binding: &ActiveBinding,
) -> Result<Vec<ValidationRequirement>, AgentWorkflowError> {
    if binding.active.goal.success_criteria.is_empty()
        || binding.node.verification_keys.is_empty()
        || binding.node.editable_scope.is_empty()
    {
        return Err(AgentWorkflowError::InvalidQualification);
    }
    let mut requirements = binding
        .active
        .goal
        .success_criteria
        .iter()
        .enumerate()
        .map(|(index, _)| ValidationRequirement {
            label: format!("success-criterion-{}", index.saturating_add(1)),
            affected_paths: binding.node.editable_scope.clone(),
            connected_integration_required: true,
        })
        .collect::<Vec<_>>();
    requirements.extend(
        binding
            .node
            .expected_artifacts
            .iter()
            .enumerate()
            .map(|(index, path)| ValidationRequirement {
                label: format!("expected-artifact-{}", index.saturating_add(1)),
                affected_paths: vec![path.clone()],
                connected_integration_required: true,
            }),
    );
    Ok(requirements)
}

fn validate_qualification_results(
    admitted: &AdmittedValidationPlan,
    results: &[AgentValidationCheckResult],
    submitted_at_ms: i64,
    settled_at_ms: i64,
    evidence: &EvidenceStore,
) -> Result<bool, AgentWorkflowError> {
    let deterministic = admitted
        .proposal
        .checks
        .iter()
        .filter(|check| check.kind != ValidationCheckKind::FinalVerifier)
        .map(|check| (check.label.as_str(), check))
        .collect::<BTreeMap<_, _>>();
    if deterministic.is_empty() || results.len() > deterministic.len() {
        return Err(AgentWorkflowError::InvalidQualification);
    }
    let mut observed = BTreeSet::new();
    let mut any_failure = false;
    for result in results {
        let Some(check) = deterministic.get(result.check_label.as_str()) else {
            return Err(AgentWorkflowError::InvalidQualification);
        };
        if !observed.insert(result.check_label.as_str())
            || result.authorized_check_key != check.authorized_check_key
            || result.evidence_sha256 == zero_digest()
            || result.observed_at_ms < submitted_at_ms
            || result.observed_at_ms > settled_at_ms
        {
            return Err(AgentWorkflowError::InvalidQualification);
        }
        evidence.verify(result.evidence_sha256)?;
        any_failure |= !result.passed;
    }
    if results.is_empty() || (!any_failure && observed.len() != deterministic.len()) {
        return Err(AgentWorkflowError::InvalidQualification);
    }
    Ok(!any_failure && observed.len() == deterministic.len())
}

fn load_qualification_evidence(
    evidence: &EvidenceStore,
    sha256: Sha256Digest,
) -> Result<AgentWorkflowQualificationEvidence, AgentWorkflowError> {
    let retained = evidence.verify(sha256)?;
    let bytes = evidence.read_verified(sha256, retained.bytes, MAX_LINKED_EVIDENCE_BYTES)?;
    let settlement: AgentWorkflowQualificationEvidence = serde_json::from_slice(&bytes)?;
    let mut identity = settlement.clone();
    identity.integrity_sha256 = zero_digest();
    if settlement.version != WORKFLOW_VERSION
        || settlement.integrity_sha256 != digest_json(&identity)?
        || Sha256Digest::hash(&bytes) != sha256
    {
        return Err(AgentWorkflowError::QualificationMismatch);
    }
    Ok(settlement)
}

fn completion_candidate_matches_draft(
    candidate: &CompletionCandidate,
    draft: &CompletionCandidateDraft,
) -> bool {
    candidate.candidate_id == draft.candidate_id
        && candidate.task_id == draft.task_id
        && candidate.goal_id == draft.goal_id
        && candidate.plan_id == draft.plan_id
        && candidate.plan_revision == draft.plan_revision
        && candidate.plan_integrity_sha256 == draft.plan_integrity_sha256
        && candidate.node_id == draft.node_id
        && candidate.node_attempt_count == draft.node_attempt_count
        && candidate.workspace_revision == draft.workspace_revision
        && candidate.candidate_revision_sha256 == draft.candidate_revision_sha256
        && candidate.requirements_sha256 == draft.requirements_sha256
        && candidate.artifact_manifest_sha256 == draft.artifact_manifest_sha256
        && candidate.candidate_material_sha256 == draft.candidate_material_sha256
        && candidate.unresolved_observations_sha256 == draft.unresolved_observations_sha256
        && candidate.deterministic_checks_sha256 == draft.deterministic_checks_sha256
        && candidate.audit_packet_sha256 == draft.audit_packet_sha256
        && candidate.verifier_identity_sha256 == draft.verifier_identity_sha256
        && candidate.repair_problem_id == draft.repair_problem_id
        && candidate.repair_attempt_id == draft.repair_attempt_id
        && candidate.frozen_at_ms == draft.frozen_at_ms
}

const fn workbench_status_after_audit(disposition: CompletionAuditDisposition) -> WorkbenchStatus {
    match disposition {
        CompletionAuditDisposition::NoIssueFound => WorkbenchStatus::Verifying,
        CompletionAuditDisposition::RepairRequired => WorkbenchStatus::Working,
        CompletionAuditDisposition::Abort => WorkbenchStatus::Rejected,
    }
}

fn workbench_has_evidence(
    workbench: &PersistentWorkbench,
    class: WorkbenchEvidenceClass,
    sha256: Sha256Digest,
) -> bool {
    matches!(
        workbench.query_evidence(Some(class)),
        WorkbenchEvidenceQueryResult::Found { records }
            if records.iter().any(|record| {
                record.class == class
                    && record.evidence_sha256 == sha256
                    && !record.grants_authority
            })
    )
}

fn route_label_is_current(workbench: &PersistentWorkbench, route_label: &str) -> bool {
    let failure = workbench.failure_observations().last();
    let replan = workbench.route_replans().last();
    match (failure, replan) {
        (Some(failure), Some(replan)) if failure.observed_at_ms > replan.occurred_at_ms => {
            failure.route_label == route_label
        }
        (Some(failure), Some(replan)) if failure.observed_at_ms == replan.occurred_at_ms => {
            failure.route_label == route_label || replan.new_route_label == route_label
        }
        (Some(_) | None, Some(replan)) => replan.new_route_label == route_label,
        (Some(failure), None) => failure.route_label == route_label,
        (None, None) => false,
    }
}

fn promotion_approval(
    context: &DirectoryPromotionContext,
    publication_id: ActionId,
    authorization_event_id: EventId,
    approved_at_ms: i64,
) -> AgentWorkflowPromotionApproval {
    let ShadowCandidateSource::DirectoryGrant { grant_id, .. } =
        &context.state.shadow_receipt.source
    else {
        unreachable!("directory promotion context always has directory authority");
    };
    AgentWorkflowPromotionApproval {
        version: WORKFLOW_VERSION,
        decision: OwnerExecutionDecision::Approved,
        authorization_event_id,
        publication_id,
        owner_id: context.state.approval.owner_id,
        workbench_id: context.state.receipt.workbench_id,
        task_id: context.state.receipt.task_id,
        goal_id: context.state.receipt.goal_id,
        goal_integrity_sha256: context.state.receipt.goal_integrity_sha256,
        plan_id: context.state.receipt.plan_id,
        plan_revision: context.state.receipt.plan_revision,
        plan_integrity_sha256: context.state.receipt.plan_integrity_sha256,
        node_id: context.state.receipt.node_id,
        completion_candidate_id: context.candidate.candidate_id,
        source_snapshot_sha256: context.state.receipt.source_snapshot_sha256,
        candidate_revision_sha256: context.candidate.candidate_revision_sha256,
        candidate_material_sha256: context.candidate.candidate_material_sha256,
        verifier_identity_sha256: context.verification.verifier_identity_sha256,
        verification_evidence_sha256: context.verification.verification_evidence_sha256,
        source_grant_id: *grant_id,
        replacement_grant_id: WorkspaceGrantId::from_uuid(publication_id.as_uuid()),
        rollback_policy: WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction,
        destination: context.destination.clone(),
        preimage_snapshot_sha256: context.preimage.sha256(),
        postimage_snapshot_sha256: context.postimage.sha256(),
        approved_at_ms,
    }
}

fn validate_promotion_approval_evidence(
    evidence: &EvidenceStore,
    approval: &AgentWorkflowPromotionApproval,
    approval_evidence_sha256: Sha256Digest,
) -> Result<(), AgentWorkflowError> {
    if approval.version != WORKFLOW_VERSION
        || approval.decision != OwnerExecutionDecision::Approved
        || !approval.authorization_event_id.is_v7()
        || !approval.publication_id.is_v7()
        || !approval.owner_id.is_v7()
        || !approval.workbench_id.is_v7()
        || !approval.task_id.is_v7()
        || !approval.goal_id.is_v7()
        || !approval.plan_id.is_v7()
        || approval.plan_revision == 0
        || !approval.node_id.is_v7()
        || !approval.completion_candidate_id.is_v7()
        || !approval.source_grant_id.is_v7()
        || !approval.replacement_grant_id.is_v7()
        || approval.source_grant_id == approval.replacement_grant_id
        || approval.approved_at_ms < 0
        || !approval.destination.is_absolute()
        || approval.destination == Path::new("/")
        || [
            approval.goal_integrity_sha256,
            approval.plan_integrity_sha256,
            approval.source_snapshot_sha256,
            approval.candidate_revision_sha256,
            approval.candidate_material_sha256,
            approval.verifier_identity_sha256,
            approval.verification_evidence_sha256,
            approval.preimage_snapshot_sha256,
            approval.postimage_snapshot_sha256,
            approval_evidence_sha256,
        ]
        .contains(&zero_digest())
    {
        return Err(AgentWorkflowError::InvalidPromotionApproval);
    }
    let expected = serde_json::to_vec(approval)?;
    if expected.len() as u64 > MAX_APPROVAL_BYTES
        || Sha256Digest::hash(&expected) != approval_evidence_sha256
    {
        return Err(AgentWorkflowError::InvalidPromotionApproval);
    }
    let retained = evidence.verify(approval_evidence_sha256)?;
    if retained.bytes != expected.len() as u64
        || evidence.read_verified(approval_evidence_sha256, retained.bytes, MAX_APPROVAL_BYTES)?
            != expected
    {
        return Err(AgentWorkflowError::InvalidPromotionApproval);
    }
    Ok(())
}

fn source_repository_snapshot(
    evidence: &EvidenceStore,
    shadow: &ShadowWorkspaceManager,
    receipt: &ShadowCandidateReceipt,
) -> Result<RepositorySnapshot, AgentWorkflowError> {
    let admitted_directories = receipt
        .directories
        .as_ref()
        .ok_or(AgentWorkflowError::PromotionBindingMismatch)?;
    if receipt.version != 2 || shadow.profile().version != 2 {
        return Err(AgentWorkflowError::PromotionBindingMismatch);
    }
    let canonical_root = match &receipt.source {
        ShadowCandidateSource::DirectoryGrant { canonical_root, .. } => canonical_root,
        ShadowCandidateSource::Attachment { .. } => {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
    };
    // Project bytes remain pinned to intake. Mutable VCS caches and refs are
    // captured immediately before promotion and carried through unchanged.
    let current = capture_complete(canonical_root, evidence, shadow.profile())?;
    let source_evidence =
        EvidenceStore::open(shadow.profile().state_root.join("complete-evidence"))?;
    let mut files = Vec::with_capacity(receipt.files.len() + receipt.protected_files.len());
    for file in &receipt.files {
        let source = source_evidence.verify(file.content_sha256)?;
        if source.bytes != file.size_bytes {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        let mut object = File::open(source.path)?;
        let retained = evidence.put_reader(&mut object)?;
        if retained.sha256 != file.content_sha256 || retained.bytes != file.size_bytes {
            return Err(AgentWorkflowError::PromotionBindingMismatch);
        }
        files.push(RepositoryArtifact {
            path: file.path.clone(),
            content_sha256: file.content_sha256,
            bytes: file.size_bytes,
            mode: file.source_mode,
            writable: true,
        });
    }
    files.extend(
        current
            .files()
            .iter()
            .filter(|file| is_controller_metadata_path(&file.path))
            .map(|file| RepositoryArtifact {
                path: file.path.clone(),
                content_sha256: file.content_sha256,
                bytes: file.bytes,
                mode: file.mode,
                writable: false,
            }),
    );
    let mut directories = admitted_directories.clone();
    directories.extend(
        current
            .directories()
            .iter()
            .filter(|(path, _)| is_controller_metadata_path(path))
            .map(|(path, mode)| (path.clone(), *mode)),
    );
    Ok(RepositorySnapshot::new(
        files,
        directories,
        repository_snapshot_limits(shadow.profile()),
    )?)
}

fn candidate_repository_snapshot(
    profile: &ShadowWorkspaceProfile,
    snapshot: &AgentCandidateSnapshot,
    preimage: &RepositorySnapshot,
) -> Result<RepositorySnapshot, AgentWorkflowError> {
    if snapshot
        .files
        .iter()
        .any(|file| is_controller_metadata_path(&file.path))
        || snapshot
            .directories
            .iter()
            .any(|directory| is_controller_metadata_path(&directory.path))
    {
        return Err(AgentWorkflowError::UnauthorizedCandidateChange);
    }
    let mut directories = snapshot
        .directories
        .iter()
        .map(|directory| (directory.path.clone(), directory.mode))
        .collect::<BTreeMap<_, _>>();
    if directories.len() != snapshot.directories.len() {
        return Err(AgentWorkflowError::PromotionBindingMismatch);
    }
    directories.extend(
        preimage
            .directories()
            .iter()
            .filter(|(path, _)| is_controller_metadata_path(path))
            .map(|(path, mode)| (path.clone(), *mode)),
    );
    let mut files = snapshot
        .files
        .iter()
        .map(|file| RepositoryArtifact {
            path: file.path.clone(),
            content_sha256: file.content_sha256,
            bytes: file.size_bytes,
            mode: 0o100_000 | file.mode,
            writable: true,
        })
        .collect::<Vec<_>>();
    files.extend(
        preimage
            .files()
            .iter()
            .filter(|file| is_controller_metadata_path(&file.path))
            .cloned(),
    );
    if files
        .iter()
        .any(|file| is_controller_metadata_path(&file.path) && file.writable)
    {
        return Err(AgentWorkflowError::PromotionBindingMismatch);
    }
    Ok(RepositorySnapshot::new(
        files,
        directories,
        repository_snapshot_limits(profile),
    )?)
}

const fn repository_snapshot_limits(profile: &ShadowWorkspaceProfile) -> RepositorySnapshotLimits {
    RepositorySnapshotLimits {
        max_files: profile.maximum_files,
        max_entries: profile.maximum_files.saturating_mul(2),
        max_file_bytes: profile.maximum_file_bytes,
        max_total_bytes: profile.maximum_total_bytes,
    }
}

fn verify_bound_candidate_unchanged(
    evidence: &EvidenceStore,
    shadow: &ShadowWorkspaceManager,
    state: &BoundWorkflowState,
) -> Result<(), AgentWorkflowError> {
    let trusted = trusted_candidate_state(
        evidence,
        &state.receipt,
        &state.shadow_receipt,
        &state.workbench,
    )?;
    let observed = observe_candidate(
        &state.receipt,
        shadow.profile(),
        state.receipt.source_snapshot_sha256,
        trusted.observed_at_ms,
    )?;
    if observed != trusted
        || observe_candidate(
            &state.receipt,
            shadow.profile(),
            state.receipt.source_snapshot_sha256,
            trusted.observed_at_ms,
        )? != observed
    {
        return Err(AgentWorkflowError::CandidateChanged);
    }
    Ok(())
}

// A combined tool has the same authority as the complete legacy lifecycle.
// A start-only or observe-only grant must not gain input/cancellation rights.
fn unified_worker_capability_approved(name: &str, approved: &[String]) -> bool {
    let legacy: &[&str] = match name {
        "process.job" => &["process.job.start", "process.job.status", "process.job.cancel"],
        "terminal.session" => &["terminal.session.start", "terminal.session.observe", "terminal.session.write", "terminal.session.resize", "terminal.session.cancel"],
        _ => return false,
    };
    legacy.iter().all(|name| approved.iter().any(|approved| approved == name))
}

fn tool_access(
    receipt: &AgentWorkflowDispatchReceipt,
    approved_capabilities: &[String],
) -> Result<AgentWorkflowToolAccess, AgentWorkflowError> {
    tool_access_for_workbench(receipt.workbench_id, approved_capabilities)
}

// Canonical optional workbench capability inventory. Both exact grant
// derivation and native owner bootstrap consume this one existing table.
const OPTIONAL_WORKBENCH_CAPABILITIES:&[&str]=&[
        "file.write",
        "artifact.import",
        "network.download",
        "browser.action",
        "browser.capture",
        "browser.click",
        "browser.navigate",
        "browser.session.close",
        "browser.session.start",
        "credential.generate",
        "credential.handle.issue",
        "credential.handle.revoke",
        "credential.list",
        "credential.revoke",
        "document.office.candidate",
        "process.run",
        "research.public",
        "process.job",
        "process.job.start",
        "process.job.status",
        "process.job.cancel",
        "terminal.session",
        "terminal.session.start",
        "terminal.session.observe",
        "terminal.session.write",
        "terminal.session.resize",
        "terminal.session.cancel",
        "workspace.candidate.create",
        "workspace.candidate.seal",
        "workspace.candidate.attest",
        "workspace.candidate.promote",
    ];

impl AgentWorkflowManager {
    /// Existing supported grant names, including the always-present read grant.
    /// This inventory grants no authority by itself; authenticated owner policy
    /// chooses a set and the existing approval/ToolAccess path still enforces it.
    pub fn supported_workbench_capabilities()->impl Iterator<Item=&'static str> {
        std::iter::once("file.read").chain(OPTIONAL_WORKBENCH_CAPABILITIES.iter().copied())
    }
}

pub(super) fn tool_access_for_workbench(
    workbench_id: WorkbenchId,
    approved_capabilities: &[String],
) -> Result<AgentWorkflowToolAccess, AgentWorkflowError> {
    let workspace_resource =
        ResourceId::parse(format!("workbench:workbench-{workbench_id}"))
            .map_err(|_| AgentWorkflowError::DispatchMismatch)?;
    let mut names = BTreeSet::from(["file.read"]);
    for &name in OPTIONAL_WORKBENCH_CAPABILITIES {
        if approved_capabilities
            .iter()
            .any(|approved| approved == name) || unified_worker_capability_approved(name, approved_capabilities)
        {
            names.insert(name);
        }
    }
    let grants = names
        .into_iter()
        .map(|name| {
            Ok(CapabilityGrant {
                name: CapabilityName::parse(name)
                    .map_err(|_| AgentWorkflowError::DispatchMismatch)?,
                // Public research is authorized per controller session rather
                // than against a filesystem workbench. Keep the parent grant
                // controller-private and derive one exact session grant for
                // each action; every other capability remains workbench-bound.
                scope: if name == "research.public" {
                    ResourceScope::Any
                } else {
                    ResourceScope::Exact(workspace_resource.clone())
                },
                budget: GrantBudget::default(),
            })
        })
        .collect::<Result<Vec<_>, AgentWorkflowError>>()?;
    Ok(AgentWorkflowToolAccess {
        workbench_id,
        workspace_resource,
        grants,
    })
}

fn action_capability_matches(action_kind: &str, capability: &str) -> bool {
    matches!(
        (action_kind, capability),
        ("file.list" | "file.read" | "draft.inspect", "file.read")
            | (
                "file.write"
                    | "file.replace"
                    | "file.edit"
                    | "file.patch"
                    | "draft.begin"
                    | "draft.append"
                    | "draft.rebase"
                    | "draft.commit"
                    | "draft.abandon",
                "file.write",
            )
            | ("artifact.import", "artifact.import")
            | ("artifact.download", "network.download")
            | ("browser.action", "browser.action")
            | ("browser.capture", "browser.capture")
            | ("browser.click", "browser.click")
            | ("browser.navigate", "browser.navigate")
            | ("browser.session.close", "browser.session.close")
            | ("browser.session.start", "browser.session.start")
            | ("credential.generate", "credential.generate")
            | ("credential.handle.issue", "credential.handle.issue")
            | ("credential.handle.revoke", "credential.handle.revoke")
            | ("credential.list", "credential.list")
            | ("credential.revoke", "credential.revoke")
            | ("process.run", "process.run")
            | ("research.select" | "research_web", "research.public")
            | ("process.job", "process.job")
            | ("process.job.start", "process.job.start")
            | ("process.job.status", "process.job.status")
            | ("process.job.cancel", "process.job.cancel")
            | ("terminal.session", "terminal.session")
            | ("terminal.session.start", "terminal.session.start")
            | ("terminal.session.observe", "terminal.session.observe")
            | ("terminal.session.write", "terminal.session.write")
            | ("terminal.session.resize", "terminal.session.resize")
            | ("terminal.session.cancel", "terminal.session.cancel")
            | ("workspace.candidate.create", "workspace.candidate.create")
            | ("workspace.candidate.seal", "workspace.candidate.seal")
            | ("workspace.candidate.attest", "workspace.candidate.attest")
            | ("workspace.candidate.promote", "workspace.candidate.promote")
            | (
                "mcp.libreoffice.artifact_2erender"
                    | "mcp.libreoffice.document_2ecreate"
                    | "mcp.libreoffice.presentation_2ecreate",
                "document.office.candidate",
            )
    )
}

fn ensure_workbench_evidence(
    workbench: &mut PersistentWorkbench,
    class: WorkbenchEvidenceClass,
    label: &str,
    evidence_sha256: Sha256Digest,
    recorded_at_ms: i64,
) -> Result<(), AgentWorkflowError> {
    let present = matches!(
        workbench.query_evidence(Some(class)),
        WorkbenchEvidenceQueryResult::Found { records }
            if records.iter().any(|record| {
                record.class == class
                    && record.evidence_sha256 == evidence_sha256
                    && !record.grants_authority
            })
    );
    if !present {
        workbench.record_evidence(class, label, evidence_sha256, recorded_at_ms)?;
    }
    Ok(())
}

fn find_action_evidence(
    evidence: &EvidenceStore,
    workbench: &PersistentWorkbench,
    action_id: ActionId,
) -> Result<Option<(Sha256Digest, AgentWorkflowActionEvidence)>, AgentWorkflowError> {
    let WorkbenchEvidenceQueryResult::Found { records } =
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Action))
    else {
        return Ok(None);
    };
    for record in records.iter().rev() {
        let retained = evidence.verify(record.evidence_sha256)?;
        let bytes = evidence.read_verified(
            record.evidence_sha256,
            retained.bytes,
            MAX_LINKED_EVIDENCE_BYTES,
        )?;
        let action: AgentWorkflowActionEvidence = serde_json::from_slice(&bytes)?;
        let mut identity = action.clone();
        identity.integrity_sha256 = zero_digest();
        if action.version != WORKFLOW_VERSION
            || action.integrity_sha256 != digest_json(&identity)?
            || Sha256Digest::hash(&bytes) != record.evidence_sha256
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        if action.action.action_id == action_id {
            return Ok(Some((record.evidence_sha256, action)));
        }
    }
    Ok(None)
}

fn validate_submission_request(
    request: &AgentWorkflowSubmissionRequest,
) -> Result<(), AgentWorkflowError> {
    if !request.completion_candidate_id.is_v7()
        || !request.verifying_transition_event_id.is_v7()
        || request.submitted_at_ms < 0
        || [
            request.requirements_sha256,
            request.artifact_diff_sha256,
            request.unresolved_observations_sha256,
            request.deterministic_checks_sha256,
            request.audit_packet_sha256,
        ]
        .contains(&zero_digest())
        || !matches!(
            (request.repair_problem_id, request.repair_attempt_id),
            (None, None) | (Some(_), Some(_))
        )
        || request
            .repair_problem_id
            .is_some_and(|value| !value.is_v7())
        || request
            .repair_attempt_id
            .is_some_and(|value| !value.is_v7())
    {
        return Err(AgentWorkflowError::InvalidRequest);
    }
    Ok(())
}

fn find_submission_evidence(
    evidence: &EvidenceStore,
    workbench: &PersistentWorkbench,
    candidate_id: CompletionCandidateId,
) -> Result<Option<(Sha256Digest, AgentWorkflowSubmissionEvidence)>, AgentWorkflowError> {
    let WorkbenchEvidenceQueryResult::Found { records } =
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Diff))
    else {
        return Ok(None);
    };
    for record in records
        .iter()
        .rev()
        .filter(|record| record.label == "completion submission packet")
    {
        let retained = evidence.verify(record.evidence_sha256)?;
        let bytes = evidence.read_verified(
            record.evidence_sha256,
            retained.bytes,
            MAX_LINKED_EVIDENCE_BYTES,
        )?;
        let submission: AgentWorkflowSubmissionEvidence = serde_json::from_slice(&bytes)?;
        let mut identity = submission.clone();
        identity.integrity_sha256 = zero_digest();
        if submission.version != WORKFLOW_VERSION
            || submission.integrity_sha256 != digest_json(&identity)?
            || Sha256Digest::hash(&bytes) != record.evidence_sha256
            || submission.workbench_id != workbench.definition().workbench_id
        {
            return Err(AgentWorkflowError::SubmissionMismatch);
        }
        if submission.candidate.candidate_id == candidate_id {
            return Ok(Some((record.evidence_sha256, submission)));
        }
    }
    Ok(None)
}

fn retain_frozen_candidate_material(
    evidence: &EvidenceStore,
    receipt: &AgentWorkflowDispatchReceipt,
    profile: &ShadowWorkspaceProfile,
    snapshot: &AgentCandidateSnapshot,
) -> Result<Sha256Digest, AgentWorkflowError> {
    retain_frozen_candidate_material_with_runtime_sockets(
        evidence, receipt, profile, snapshot, false,
    )
}

fn retain_frozen_candidate_material_with_runtime_sockets(
    evidence: &EvidenceStore,
    receipt: &AgentWorkflowDispatchReceipt,
    profile: &ShadowWorkspaceProfile,
    snapshot: &AgentCandidateSnapshot,
    allow_runtime_sockets: bool,
) -> Result<Sha256Digest, AgentWorkflowError> {
    validate_private_directory(&receipt.workspace_path)?;
    #[cfg(target_os="linux")]
    let root = File::open(&receipt.workspace_path)?;
    #[cfg(windows)]
    let root=local_ai_host::filesystem::Root::open(&receipt.workspace_path)?;
    for expected in &snapshot.files {
        #[cfg(target_os="linux")]
        let descriptor = openat2(
            &root,
            expected.path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
        )
        .map_err(std::io::Error::from)?;
        #[cfg(target_os="linux")]
        let mut file = File::from(descriptor);
        #[cfg(target_os="linux")]
        let before = fstat(&file).map_err(std::io::Error::from)?;
        #[cfg(windows)]
        let (mut file,before)=root.open_read(&expected.path).map_err(std::io::Error::other)?;
        let size_bytes =
            u64::try_from(snapshot_stat_size(&before)).map_err(|_| AgentWorkflowError::CandidateChanged)?;
        let mode = snapshot_stat_mode(&before) & 0o7777;
        if !snapshot_stat_regular(&before)
            || snapshot_stat_links(&before) != 1
            || mode != expected.mode
            || size_bytes != expected.size_bytes
            || size_bytes > profile.maximum_file_bytes
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        let retained = evidence.put_reader(&mut file)?;
        #[cfg(target_os="linux")]
        let after = fstat(&file).map_err(std::io::Error::from)?;
        #[cfg(windows)]
        let after=local_ai_host::filesystem::file_state(&file)?;
        if stat_fingerprint(&before) != stat_fingerprint(&after)
            || retained.bytes != expected.size_bytes
            || retained.sha256 != expected.content_sha256
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
    }
    let observed = observe_candidate_with_runtime_sockets(
        receipt,
        profile,
        snapshot.source_snapshot_sha256,
        snapshot.observed_at_ms,
        allow_runtime_sockets,
    )?;
    if &observed != snapshot {
        return Err(AgentWorkflowError::CandidateChanged);
    }
    let material = AgentFrozenCandidateMaterial {
        version: WORKFLOW_VERSION,
        candidate_id: snapshot.candidate_id,
        source_snapshot_sha256: snapshot.source_snapshot_sha256,
        candidate_revision_sha256: snapshot.candidate_revision_sha256,
        directories: snapshot.directories.clone(),
        files: snapshot.files.clone(),
        total_bytes: snapshot.total_bytes,
    };
    let bytes = serde_json::to_vec(&material)?;
    if bytes.len() as u64 > MAX_LINKED_EVIDENCE_BYTES {
        return Err(AgentWorkflowError::LimitExceeded);
    }
    Ok(evidence.put_bytes(&bytes)?.sha256)
}

fn verify_frozen_candidate_material(
    evidence: &EvidenceStore,
    snapshot: &AgentCandidateSnapshot,
    frozen_material_sha256: Sha256Digest,
) -> Result<(), AgentWorkflowError> {
    let retained = evidence.verify(frozen_material_sha256)?;
    let bytes = evidence.read_verified(
        frozen_material_sha256,
        retained.bytes,
        MAX_LINKED_EVIDENCE_BYTES,
    )?;
    let material: AgentFrozenCandidateMaterial = serde_json::from_slice(&bytes)?;
    if material.version != WORKFLOW_VERSION
        || material.candidate_id != snapshot.candidate_id
        || material.source_snapshot_sha256 != snapshot.source_snapshot_sha256
        || material.candidate_revision_sha256 != snapshot.candidate_revision_sha256
        || material.directories != snapshot.directories
        || material.files != snapshot.files
        || material.total_bytes != snapshot.total_bytes
    {
        return Err(AgentWorkflowError::SubmissionMismatch);
    }
    for file in &material.files {
        let retained_file = evidence.verify(file.content_sha256)?;
        if retained_file.bytes != file.size_bytes {
            return Err(AgentWorkflowError::SubmissionMismatch);
        }
    }
    Ok(())
}

fn load_candidate_checkpoint(
    evidence: &EvidenceStore,
    receipt: &AgentWorkflowDispatchReceipt,
    checkpoint_sha256: Sha256Digest,
    workbench: &PersistentWorkbench,
) -> Result<AgentCandidateSnapshot, AgentWorkflowError> {
    let retained = evidence.verify(checkpoint_sha256)?;
    let bytes =
        evidence.read_verified(checkpoint_sha256, retained.bytes, MAX_LINKED_EVIDENCE_BYTES)?;
    let expected: AgentCandidateSnapshot = serde_json::from_slice(&bytes)?;
    let expected_revision = digest_json(&(
        WORKFLOW_VERSION,
        receipt.candidate_id,
        receipt.source_snapshot_sha256,
        &expected.directories,
        &expected.files,
        expected.total_bytes,
    ))?;
    if expected.version != WORKFLOW_VERSION
        || expected.candidate_id != receipt.candidate_id
        || expected.source_snapshot_sha256 != receipt.source_snapshot_sha256
        || expected.candidate_revision_sha256 != expected_revision
        || expected.observed_at_ms < receipt.created_at_ms
    {
        return Err(AgentWorkflowError::DispatchMismatch);
    }
    let WorkbenchEvidenceQueryResult::Found { records } =
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Checkpoint))
    else {
        return Err(AgentWorkflowError::DispatchMismatch);
    };
    if !records.iter().any(|record| {
        record.evidence_sha256 == checkpoint_sha256
            && record.class == WorkbenchEvidenceClass::Checkpoint
            && !record.grants_authority
    }) {
        return Err(AgentWorkflowError::DispatchMismatch);
    }
    Ok(expected)
}

fn trusted_candidate_state(
    evidence: &EvidenceStore,
    receipt: &AgentWorkflowDispatchReceipt,
    intake: &ShadowCandidateReceipt,
    workbench: &PersistentWorkbench,
) -> Result<AgentCandidateSnapshot, AgentWorkflowError> {
    let checkpoint = workbench
        .last_checkpoint_sha256()
        .map(|sha256| load_candidate_checkpoint(evidence, receipt, sha256, workbench))
        .transpose()?;
    let submission = latest_submission_snapshot(evidence, receipt, workbench)?;
    match (checkpoint, submission) {
        (Some(checkpoint), Some(submission)) => {
            return Ok(if submission.observed_at_ms >= checkpoint.observed_at_ms {
                submission
            } else {
                checkpoint
            });
        }
        (Some(checkpoint), None) => return Ok(checkpoint),
        (None, Some(submission)) => return Ok(submission),
        (None, None) => {}
    }
    let files = intake
        .files
        .iter()
        .map(|file| AgentCandidateSnapshotFile {
            path: file.path.clone(),
            size_bytes: file.size_bytes,
            content_sha256: file.content_sha256,
            mode: file.candidate_mode,
        })
        .collect::<Vec<_>>();
    let mut directory_paths = BTreeSet::new();
    for file in &files {
        let mut parent = Path::new(&file.path).parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            let text = path
                .to_str()
                .ok_or(AgentWorkflowError::DispatchMismatch)?
                .to_owned();
            validate_relative_path(&text)?;
            directory_paths.insert(text);
            parent = path.parent();
        }
    }
    let directories = if let Some(directories) = &intake.directories {
        directories
            .iter()
            .map(|(path, mode)| AgentCandidateSnapshotDirectory {
                path: path.clone(),
                mode: *mode,
            })
            .collect::<Vec<_>>()
    } else {
        directory_paths
            .into_iter()
            .map(|path| AgentCandidateSnapshotDirectory { path, mode: 0o700 })
            .collect::<Vec<_>>()
    };
    let total_bytes = files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size_bytes)
            .ok_or(AgentWorkflowError::LimitExceeded)
    })?;
    let candidate_revision_sha256 = digest_json(&(
        WORKFLOW_VERSION,
        receipt.candidate_id,
        receipt.source_snapshot_sha256,
        &directories,
        &files,
        total_bytes,
    ))?;
    Ok(AgentCandidateSnapshot {
        version: WORKFLOW_VERSION,
        candidate_id: receipt.candidate_id,
        source_snapshot_sha256: receipt.source_snapshot_sha256,
        directories,
        files,
        total_bytes,
        candidate_revision_sha256,
        observed_at_ms: receipt.created_at_ms,
    })
}

fn latest_submission_snapshot(
    evidence: &EvidenceStore,
    receipt: &AgentWorkflowDispatchReceipt,
    workbench: &PersistentWorkbench,
) -> Result<Option<AgentCandidateSnapshot>, AgentWorkflowError> {
    let WorkbenchEvidenceQueryResult::Found { records } =
        workbench.query_evidence(Some(WorkbenchEvidenceClass::Diff))
    else {
        return Ok(None);
    };
    let Some(record) = records
        .iter()
        .rev()
        .find(|record| record.label == "completion submission packet")
    else {
        return Ok(None);
    };
    let retained = evidence.verify(record.evidence_sha256)?;
    let bytes = evidence.read_verified(
        record.evidence_sha256,
        retained.bytes,
        MAX_LINKED_EVIDENCE_BYTES,
    )?;
    let submission: AgentWorkflowSubmissionEvidence = serde_json::from_slice(&bytes)?;
    let mut identity = submission.clone();
    identity.integrity_sha256 = zero_digest();
    if submission.version != WORKFLOW_VERSION
        || submission.integrity_sha256 != digest_json(&identity)?
        || Sha256Digest::hash(&bytes) != record.evidence_sha256
        || submission.workbench_id != workbench.definition().workbench_id
        || submission.candidate.candidate_revision_sha256
            != workbench
                .submission_pin()
                .ok_or(AgentWorkflowError::SubmissionMismatch)?
                .candidate_revision_sha256
    {
        return Err(AgentWorkflowError::SubmissionMismatch);
    }
    let retained_snapshot = evidence.verify(submission.snapshot_evidence_sha256)?;
    let snapshot_bytes = evidence.read_verified(
        submission.snapshot_evidence_sha256,
        retained_snapshot.bytes,
        MAX_LINKED_EVIDENCE_BYTES,
    )?;
    let snapshot: AgentCandidateSnapshot = serde_json::from_slice(&snapshot_bytes)?;
    let expected_revision = digest_json(&(
        WORKFLOW_VERSION,
        receipt.candidate_id,
        receipt.source_snapshot_sha256,
        &snapshot.directories,
        &snapshot.files,
        snapshot.total_bytes,
    ))?;
    let WorkbenchEvidenceQueryResult::Found {
        records: source_records,
    } = workbench.query_evidence(Some(WorkbenchEvidenceClass::SourceSnapshot))
    else {
        return Err(AgentWorkflowError::SubmissionMismatch);
    };
    if snapshot.version != WORKFLOW_VERSION
        || snapshot.candidate_id != receipt.candidate_id
        || snapshot.source_snapshot_sha256 != receipt.source_snapshot_sha256
        || snapshot.candidate_revision_sha256 != expected_revision
        || snapshot.candidate_revision_sha256 != submission.candidate.candidate_revision_sha256
        || snapshot.observed_at_ms != submission.request.submitted_at_ms
        || !source_records.iter().any(|source_record| {
            source_record.label == "submitted candidate snapshot"
                && source_record.evidence_sha256 == submission.snapshot_evidence_sha256
                && source_record.recorded_at_ms == submission.request.submitted_at_ms
                && !source_record.grants_authority
        })
    {
        return Err(AgentWorkflowError::SubmissionMismatch);
    }
    Ok(Some(snapshot))
}

fn validate_candidate_scope(
    prior: &AgentCandidateSnapshot,
    current: &AgentCandidateSnapshot,
    editable_scope: &[String],
) -> Result<(), AgentWorkflowError> {
    if editable_scope.is_empty() {
        return Err(AgentWorkflowError::UnauthorizedCandidateChange);
    }
    let prior_files = prior
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let current_files = current
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let prior_directories = prior
        .directories
        .iter()
        .map(|directory| (directory.path.as_str(), directory))
        .collect::<BTreeMap<_, _>>();
    let current_directories = current
        .directories
        .iter()
        .map(|directory| (directory.path.as_str(), directory))
        .collect::<BTreeMap<_, _>>();
    let changed_files = prior_files
        .keys()
        .chain(current_files.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    let changed_directories = prior_directories
        .keys()
        .chain(current_directories.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    if changed_files.into_iter().any(|path| {
        prior_files.get(path) != current_files.get(path) && !path_in_scope(path, editable_scope)
    }) || changed_directories.into_iter().any(|path| {
        prior_directories.get(path) != current_directories.get(path)
            && !path_in_scope(path, editable_scope)
    }) {
        return Err(AgentWorkflowError::UnauthorizedCandidateChange);
    }
    Ok(())
}

fn editable_scope_paths(scopes: &[String]) -> Result<(bool, Vec<ProjectPath>), AgentWorkflowError> {
    if scopes.is_empty() {
        return Err(AgentWorkflowError::InvalidGoalPlan);
    }
    // Validate every non-root entry even when the root is approved as well.
    let paths = scopes
        .iter()
        .filter(|scope| scope.as_str() != ".")
        .cloned()
        .map(ProjectPath::parse)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((scopes.iter().any(|scope| scope == "."), paths))
}

fn path_in_scope(path: &str, editable_scope: &[String]) -> bool {
    editable_scope.iter().any(|scope| {
        scope == "."
            || path == scope
            || path
                .strip_prefix(scope)
                .is_some_and(|suffix| suffix.starts_with('/'))
    })
}

#[allow(clippy::too_many_lines)] // Descriptor-safe recursive observation is one atomic snapshot.
fn observe_candidate(
    receipt: &AgentWorkflowDispatchReceipt,
    profile: &ShadowWorkspaceProfile,
    source_snapshot_sha256: Sha256Digest,
    observed_at_ms: i64,
) -> Result<AgentCandidateSnapshot, AgentWorkflowError> {
    observe_candidate_with_runtime_sockets(
        receipt,
        profile,
        source_snapshot_sha256,
        observed_at_ms,
        false,
    )
}

#[allow(clippy::too_many_lines)] // Keep bounded no-follow traversal and stable file hashing together.
fn observe_candidate_with_runtime_sockets(
    receipt: &AgentWorkflowDispatchReceipt,
    profile: &ShadowWorkspaceProfile,
    source_snapshot_sha256: Sha256Digest,
    observed_at_ms: i64,
    allow_runtime_sockets: bool,
) -> Result<AgentCandidateSnapshot, AgentWorkflowError> {
    if observed_at_ms < receipt.created_at_ms {
        return Err(AgentWorkflowError::InvalidRequest);
    }
    validate_private_directory(&receipt.workspace_path)?;
    #[cfg(target_os="linux")]
    let root = File::open(&receipt.workspace_path)?;
    #[cfg(windows)]
    let root=local_ai_host::filesystem::Root::open(&receipt.workspace_path)?;
    let mut pending = vec![receipt.workspace_path.clone()];
    let mut directories = Vec::new();
    let mut paths = Vec::new();
    let maximum_entries = profile.maximum_files.saturating_mul(2).saturating_add(16);
    let mut observed_entries = 0_usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)? {
            observed_entries = observed_entries.saturating_add(1);
            if observed_entries > maximum_entries {
                return Err(AgentWorkflowError::LimitExceeded);
            }
            let entry = entry?;
            let path = entry.path();
            // Match the project index and evidence exporter: this exact
            // owner-run Cargo cache is rebuildable output, including hard
            // links and transient compiler files. Keep it in the workspace,
            // outside source snapshots; other runtime data stays observable.
            if allow_runtime_sockets
                && path.strip_prefix(&receipt.workspace_path)
                    .is_ok_and(|relative| relative == Path::new(".runtime/cargo-target"))
            {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)?;
            // Generated Python dependencies are runtime state, like the Cargo
            // cache above. Do not traverse their interpreter links in manual
            // owner-run source snapshots. Never follow a substituted root or
            // marker link; ordinary source links still fail below.
            if allow_runtime_sockets && metadata.file_type().is_dir()
                && path.strip_prefix(&receipt.workspace_path)
                    .is_ok_and(|relative| matches!(relative.to_str(), Some("venv" | ".venv")))
                && fs::symlink_metadata(path.join("pyvenv.cfg"))
                    .is_ok_and(|marker| marker.file_type().is_file())
            {
                continue;
            }
            if metadata.file_type().is_symlink() {
                return Err(AgentWorkflowError::CandidateChanged);
            }
            let relative = path
                .strip_prefix(&receipt.workspace_path)
                .map_err(|_| AgentWorkflowError::CandidateChanged)?;
            let relative = relative
                .to_str()
                .ok_or(AgentWorkflowError::CandidateChanged)?
                .to_owned();
            #[cfg(windows)]
            let relative=relative.replace('\\',"/");
            validate_relative_path(&relative)?;
            if is_controller_metadata_path(&relative) {
                return Err(AgentWorkflowError::UnauthorizedCandidateChange);
            }
            if metadata.file_type().is_dir() {
                #[cfg(target_os="linux")]
                let mode = metadata.mode() & 0o7777;
                #[cfg(windows)]
                let mode=super::native_io::identity(&path)?.mode & 0o7777;
                if mode & 0o7000 != 0 {
                    return Err(AgentWorkflowError::CandidateChanged);
                }
                directories.push(AgentCandidateSnapshotDirectory {
                    path: relative,
                    mode,
                });
                pending.push(path);
            } else if metadata.file_type().is_file() {
                paths.push(relative);
            } else if !allow_runtime_sockets || !runtime_socket(&metadata) {
                return Err(AgentWorkflowError::CandidateChanged);
            }
            // Manual-mode evidence contains regular source files and
            // directories. Live preview sockets are runtime endpoints,
            // not source bytes; leave them intact and outside the snapshot.
        }
    }
    if paths.len() > profile.maximum_files || directories.len() > profile.maximum_files {
        return Err(AgentWorkflowError::LimitExceeded);
    }
    directories.sort_by(|left, right| left.path.cmp(&right.path));
    paths.sort();
    let mut files = Vec::with_capacity(paths.len());
    let mut total_bytes = 0_u64;
    for relative in paths {
        #[cfg(target_os="linux")]
        let descriptor = openat2(
            &root,
            relative.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
        )
        .map_err(std::io::Error::from)?;
        #[cfg(target_os="linux")]
        let mut file = File::from(descriptor);
        #[cfg(target_os="linux")]
        let before = fstat(&file).map_err(std::io::Error::from)?;
        #[cfg(windows)]
        let (mut file,before)=root.open_read(&relative).map_err(std::io::Error::other)?;
        let size_bytes =
            u64::try_from(snapshot_stat_size(&before)).map_err(|_| AgentWorkflowError::CandidateChanged)?;
        let mode = snapshot_stat_mode(&before) & 0o7777;
        if !snapshot_stat_regular(&before)
            || snapshot_stat_links(&before) != 1
            || mode & 0o7000 != 0
            || size_bytes > profile.maximum_file_bytes
        {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        let mut hasher = Sha256::new();
        let mut observed = 0_u64;
        let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            observed = observed
                .checked_add(u64::try_from(read).map_err(|_| AgentWorkflowError::LimitExceeded)?)
                .ok_or(AgentWorkflowError::LimitExceeded)?;
            if observed > profile.maximum_file_bytes {
                return Err(AgentWorkflowError::LimitExceeded);
            }
            hasher.update(&buffer[..read]);
        }
        #[cfg(target_os="linux")]
        let after = fstat(&file).map_err(std::io::Error::from)?;
        #[cfg(windows)]
        let after=local_ai_host::filesystem::file_state(&file)?;
        if stat_fingerprint(&before) != stat_fingerprint(&after) || observed != size_bytes {
            return Err(AgentWorkflowError::CandidateChanged);
        }
        total_bytes = total_bytes
            .checked_add(size_bytes)
            .ok_or(AgentWorkflowError::LimitExceeded)?;
        if total_bytes > profile.maximum_total_bytes {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        files.push(AgentCandidateSnapshotFile {
            path: relative,
            size_bytes,
            content_sha256: Sha256Digest::from_bytes(hasher.finalize().into()),
            mode,
        });
    }
    let candidate_revision_sha256 = digest_json(&(
        WORKFLOW_VERSION,
        receipt.candidate_id,
        source_snapshot_sha256,
        &directories,
        &files,
        total_bytes,
    ))?;
    Ok(AgentCandidateSnapshot {
        version: WORKFLOW_VERSION,
        candidate_id: receipt.candidate_id,
        source_snapshot_sha256,
        directories,
        files,
        total_bytes,
        candidate_revision_sha256,
        observed_at_ms,
    })
}

#[cfg(target_os="linux")]
fn stat_fingerprint(stat: &rustix::fs::Stat) -> (u64, u64, u64, u32, u64, i64, u64, i64, u64) {
    (
        stat.st_dev,
        stat.st_ino,
        u64::try_from(stat.st_size).unwrap_or(u64::MAX),
        stat.st_mode,
        stat.st_nlink,
        stat.st_mtime,
        stat.st_mtime_nsec,
        stat.st_ctime,
        stat.st_ctime_nsec,
    )
}

fn validate_relative_path(path: &str) -> Result<(), AgentWorkflowError> {
    let path = Path::new(path);
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(AgentWorkflowError::CandidateChanged);
    }
    Ok(())
}

fn receipt_digest(
    receipt: &AgentWorkflowDispatchReceipt,
) -> Result<Sha256Digest, AgentWorkflowError> {
    let mut value = receipt.clone();
    value.integrity_sha256 = zero_digest();
    digest_json(&value)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, AgentWorkflowError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[cfg(target_os="linux")]
pub(super) fn create_private_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    match fs::symlink_metadata(path) {
        Ok(_) => return validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut builder = fs::DirBuilder::new();
    match builder.mode(0o700).create(path) {
        Ok(()) => validate_private_directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os="linux")]
pub(super) fn validate_private_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_dir()
        || metadata.mode() & 0o077 != 0
    {
        return Err(AgentWorkflowError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(target_os="linux")]
pub(super) fn validate_private_file(path: &Path) -> Result<(), AgentWorkflowError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(AgentWorkflowError::UnsafeStateObject);
    }
    Ok(())
}

pub(super) fn path_entry_exists(path: &Path) -> Result<bool, AgentWorkflowError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn read_bounded(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, AgentWorkflowError> {
    #[cfg(target_os="linux")]
    let mut file = File::open(path)?;
    #[cfg(windows)]
    let mut file=super::native_io::open_file(path)?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        return Err(AgentWorkflowError::LimitExceeded);
    }
    Ok(bytes)
}

pub(super) fn sync_directory_tree(root: &Path) -> Result<(), AgentWorkflowError> {
    let mut pending = vec![root.to_path_buf()];
    let mut directories = Vec::new();
    let mut observed = 0_usize;
    while let Some(directory) = pending.pop() {
        observed = observed.saturating_add(1);
        if observed > 128 {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
        directories.push(directory);
    }
    for directory in directories.into_iter().rev() {
        sync_directory(&directory)?;
    }
    Ok(())
}

#[cfg(target_os="linux")]
pub(super) fn sync_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum AgentWorkflowError {
    #[error("agent workflow profile is invalid")]
    InvalidProfile,
    #[error("agent workflow request is invalid")]
    InvalidRequest,
    #[error("owner execution approval is missing, stale, or mismatched")]
    InvalidApproval,
    #[error("owner prompt, universal goal, plan, or exact owner approval is invalid")]
    InvalidGoalPlan,
    #[error("the requested current plan node does not match durable state")]
    PlanNodeMismatch,
    #[error("the requested current plan node is not ready for execution")]
    PlanNodeNotReady,
    #[error("owner, profile, conversation, or project scope does not match")]
    ScopeMismatch,
    #[error("directory authorization was revoked or changed")]
    AuthorizationChanged,
    #[error("dispatch source kind does not match the requested resume path")]
    SourceKindMismatch,
    #[error("agent workflow dispatch identity was reused for another request")]
    DispatchIdentityConflict,
    #[error("agent workflow dispatch receipt or linked state differs")]
    DispatchMismatch,
    #[error("mutable candidate differs from its last controller checkpoint")]
    CandidateChanged,
    #[error("candidate mutation is outside the owner-approved editable scope")]
    UnauthorizedCandidateChange,
    #[error("controller action does not match the exact workbench capability binding")]
    ActionBindingMismatch,
    #[error("controller action observation lacks required retained evidence")]
    ActionEvidenceMissing,
    #[error("submitted candidate or retained completion packet does not match")]
    SubmissionMismatch,
    #[error("project-designed deterministic qualification is invalid or incomplete")]
    InvalidQualification,
    #[error("deterministic qualification replay differs from the retained settlement")]
    QualificationMismatch,
    #[error("the exact candidate has not passed deterministic qualification")]
    QualificationRequired,
    #[error("pre-completion audit is not bound to the exact qualified candidate")]
    AuditBindingMismatch,
    #[error("independent verification is not bound to the exact audited candidate")]
    VerificationBindingMismatch,
    #[error("final owner promotion approval is invalid")]
    InvalidPromotionApproval,
    #[error("final owner promotion is not bound to the exact verified candidate and source")]
    PromotionBindingMismatch,
    #[error("process execution was not approved for the current plan node")]
    ProcessCapabilityNotApproved,
    #[error("process profile attempted to substitute or broaden the writable workbench")]
    ProcessWorkspaceMismatch,
    #[error("agent workflow state contains an unsafe filesystem object")]
    UnsafeStateObject,
    #[error("agent workflow hard limit was exceeded")]
    LimitExceeded,
    #[error(transparent)]
    Workbench(#[from] WorkbenchError),
    #[error(transparent)]
    Memory(#[from] MemoryStoreError),
    #[error(transparent)]
    Shadow(#[from] ShadowWorkspaceError),
    #[error(transparent)]
    Grant(#[from] WorkspaceGrantError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Publication(#[from] WorkspacePublicationError),
    #[error(transparent)]
    RepositorySnapshot(#[from] local_ai_controller::RepositorySnapshotError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Filesystem(#[from] FilesystemError),
    #[error(transparent)]
    Process(#[from] ProcessRunnerError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::action_capability_matches;

    #[test]
    fn every_browser_operation_keeps_only_its_explicit_workbench_authority() {
        use super::{tool_access_for_workbench, WorkbenchId, ResourceScope};
        let names = ["browser.action", "browser.capture", "browser.click", "browser.navigate",
            "browser.session.close", "browser.session.start"];
        let workbench = WorkbenchId::new();
        for name in names {
            let approved = tool_access_for_workbench(workbench, &[name.to_owned()]).unwrap();
            let grant = approved.grants().iter().find(|g| g.name.as_str()==name)
                .unwrap_or_else(|| panic!("approved browser operation lost its grant: {name}"));
            assert_eq!(grant.scope,ResourceScope::Exact(approved.workspace_resource().clone()));
            assert!(action_capability_matches(name,name));
            let other = tool_access_for_workbench(WorkbenchId::new(), &[name.to_owned()]).unwrap();
            assert!(!other.capability_set().permits(grant));
            for absent in names.into_iter().filter(|other| *other!=name) {
                assert!(!approved.grants().iter().any(|g|g.name.as_str()==absent));
                assert!(!action_capability_matches(name,absent));
            }
        }
        let absent = tool_access_for_workbench(workbench,&[]).unwrap();
        assert!(!absent.grants().iter().any(|g|names.contains(&g.name.as_str())));
    }

    #[test]
    fn file_patch_uses_the_file_write_capability() {
        assert!(action_capability_matches("file.patch", "file.write"));
        assert!(!action_capability_matches("file.patch", "file.read"));
    }

    #[test]
    fn unified_workers_require_complete_legacy_authority_without_widening_partial_grants() {
        for (name,legacy) in [
            ("process.job",vec!["process.job.start","process.job.status","process.job.cancel"]),
            ("terminal.session",vec!["terminal.session.start","terminal.session.observe","terminal.session.write","terminal.session.resize","terminal.session.cancel"]),
        ] {
            let full:Vec<String>=legacy.iter().map(|s|(*s).to_owned()).collect();
            assert!(super::unified_worker_capability_approved(name,&full));
            for missing in 0..full.len() {
                let mut partial=full.clone(); partial.remove(missing);
                assert!(!super::unified_worker_capability_approved(name,&partial));
            }
            assert!(action_capability_matches(name,name));
            assert!(!action_capability_matches(name,"file.read"));
        }
    }

    #[test]
    fn unified_writer_uses_the_file_write_capability() {
        assert!(action_capability_matches("file.write", "file.write"));
        assert!(!action_capability_matches("file.write", "file.read"));
    }
}

#[cfg(windows)]
pub(super) fn create_private_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    super::native_io::create_directory(path)?;
    Ok(())
}
#[cfg(windows)]
pub(super) fn validate_private_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    super::native_io::directory(path).map_err(|_| AgentWorkflowError::UnsafeStateObject)
}
#[cfg(windows)]
pub(super) fn validate_private_file(path: &Path) -> Result<(), AgentWorkflowError> {
    super::native_io::private_file(path)
        .map(drop)
        .map_err(|_| AgentWorkflowError::UnsafeStateObject)
}
#[cfg(windows)]
pub(super) fn sync_directory(path: &Path) -> Result<(), AgentWorkflowError> {
    super::native_io::sync_directory(path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn snapshot_stat_size(s: &rustix::fs::Stat) -> i64 {
    s.st_size
}
#[cfg(target_os = "linux")]
fn snapshot_stat_mode(s: &rustix::fs::Stat) -> u32 {
    s.st_mode
}
#[cfg(target_os = "linux")]
fn snapshot_stat_links(s: &rustix::fs::Stat) -> u64 {
    s.st_nlink
}
#[cfg(target_os = "linux")]
fn snapshot_stat_regular(s: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(s.st_mode) == FileType::RegularFile
}
#[cfg(windows)]
fn snapshot_stat_size(s: &local_ai_host::filesystem::FileState) -> i64 {
    s.size
}
#[cfg(windows)]
fn snapshot_stat_mode(s: &local_ai_host::filesystem::FileState) -> u32 {
    s.mode
}
#[cfg(windows)]
fn snapshot_stat_links(s: &local_ai_host::filesystem::FileState) -> u64 {
    s.links
}
#[cfg(windows)]
fn snapshot_stat_regular(s: &local_ai_host::filesystem::FileState) -> bool {
    s.mode & 0o170000 == 0o100000
}
#[cfg(windows)]
fn stat_fingerprint(
    s: &local_ai_host::filesystem::FileState,
) -> local_ai_host::filesystem::FileState {
    *s
}
#[cfg(target_os = "linux")]
fn runtime_socket(m: &fs::Metadata) -> bool {
    m.file_type().is_socket()
}
#[cfg(windows)]
fn runtime_socket(_: &fs::Metadata) -> bool {
    false
} // Windows named pipes are outside ordinary project-directory traversal.

/// Identical bounded evidence materialization for both retained workbench kinds.
pub(super) fn query_workbench_evidence_material(
    workbench: &PersistentWorkbench,
    evidence: &EvidenceStore,
    class: Option<WorkbenchEvidenceClass>,
    maximum_total_bytes: u64,
) -> Result<AgentWorkflowEvidenceMaterialQueryResult, AgentWorkflowError> {
    if maximum_total_bytes == 0 || maximum_total_bytes > MAX_LINKED_EVIDENCE_BYTES {
        return Err(AgentWorkflowError::LimitExceeded);
    }
        let WorkbenchEvidenceQueryResult::Found { records } = workbench.query_evidence(class)
        else {
            return Ok(AgentWorkflowEvidenceMaterialQueryResult::Unknown {
                reason: "no retained evidence exists for the requested class".to_owned(),
            });
        };
        let mut total_bytes = 0_u64;
        let mut material = Vec::with_capacity(records.len());
        for reference in records {
            let retained = evidence.verify(reference.evidence_sha256)?;
            total_bytes = total_bytes
                .checked_add(retained.bytes)
                .ok_or(AgentWorkflowError::LimitExceeded)?;
            if total_bytes > maximum_total_bytes {
                return Err(AgentWorkflowError::LimitExceeded);
            }
            let bytes = evidence.read_verified(
                reference.evidence_sha256,
                retained.bytes,
                maximum_total_bytes,
            )?;
            material.push(AgentWorkflowEvidenceRecord { reference, bytes });
        }
        Ok(AgentWorkflowEvidenceMaterialQueryResult::Found { records: material })
}
