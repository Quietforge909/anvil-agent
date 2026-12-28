use crate::{
    ActionAttemptState, CompiledRoleSeparatedContext, ContextTurnKind, MemoryStore,
    MemoryStoreError, WorkerLane, WorkerLeaseStatus,
    attempt::{load_action_attempt, load_action_attempt_head},
    context::verify_compiled_role_separated_context,
    pressure::ensure_dispatch_allowed,
    worker::{load_worker_lease_head_optional, verify_head_plan_is_current},
};
use local_ai_core::{
    ActionAttemptId, CheckpointId, EgressPolicy, EventId, HostedModelRequestAdmission,
    HostedModelUsageEvidence, IdempotencyKey, JobId, Locality, MessageId, ModelIdentity,
    ModelInvocationKind, ModelRequest, ModelRequestPreflight, ModelResponse, ModelTurnId,
    NotificationId, OwnerId, PlanId, PlanNodeId, SessionId, Sha256Digest, TaskId, WorkerId,
    WorkerLeaseId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RATIONALE_BYTES: usize = 16 * 1024;
const MAX_CONSUMER_BYTES: usize = 128;
const MAX_QUEUE_WAIT_MS: i64 = 24 * 60 * 60 * 1_000;
const MAX_MODEL_RUNTIME_MS: u64 = 4 * 60 * 60 * 1_000;
const MAX_NOTIFICATION_PAGE: usize = 256;
const MAX_BOUND_MODEL_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_NESTED_MODEL_TURNS_PER_ACTION: u32 = 4_096;
const MAX_NESTED_OPERATION_ATTEMPTS: u8 = 3;

mod conversation;
pub(crate) mod maintenance;
pub(crate) mod tool_history;
pub use conversation::ModelTurnConversationBinding;
pub use maintenance::{
    ModelMemoryMaintenanceBinding, ModelMemoryMaintenanceExpiry,
    ModelMemoryMaintenanceExpiryReceipt, ModelMemoryMaintenanceKind,
};
pub use tool_history::{
    AutomaticToolLoadBinding, AutomaticToolCallDecoding,
    ControllerBoundActionEvidence, ControllerBoundAfterSuccessEvidence,
    LaterSuccessfulBackgroundModelActionQuery, RetainedControllerBindingEvidence,
    SuccessfulBackgroundModelActionQuery, decode_controller_binding_evidence,
};

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ModelTurnPriority {
    Foreground,
    Background,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTurnStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTurnEventKind {
    Queued,
    Dispatched,
    Settled,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTurnOutcome {
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnRequestDraft {
    pub turn_id: ModelTurnId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub worker_id: WorkerId,
    pub lease_id: WorkerLeaseId,
    pub lease_generation: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_sha256: Option<Sha256Digest>,
    pub priority: ModelTurnPriority,
    pub model_profile_sha256: Sha256Digest,
    pub context_sha256: Sha256Digest,
    pub queued_at_ms: i64,
    pub must_start_by_ms: i64,
    pub maximum_runtime_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnRequest {
    pub turn_id: ModelTurnId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub worker_id: WorkerId,
    pub lease_id: WorkerLeaseId,
    pub lease_generation: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_sha256: Option<Sha256Digest>,
    pub priority: ModelTurnPriority,
    pub model_profile_sha256: Sha256Digest,
    pub context_sha256: Sha256Digest,
    pub queued_at_ms: i64,
    pub must_start_by_ms: i64,
    pub maximum_runtime_ms: u64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnEvent {
    pub event_id: EventId,
    pub turn_id: ModelTurnId,
    pub event_kind: ModelTurnEventKind,
    pub prior_status: Option<ModelTurnStatus>,
    pub status: ModelTurnStatus,
    pub permit_generation: Option<u64>,
    pub permit_transition_count: Option<u64>,
    pub event_count: u64,
    pub occurred_at_ms: i64,
    pub dispatched_at_ms: Option<i64>,
    pub finish_deadline_at_ms: Option<i64>,
    pub outcome: Option<ModelTurnOutcome>,
    pub result_sha256: Option<Sha256Digest>,
    pub settlement_evidence_sha256: Option<Sha256Digest>,
    pub rationale: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnHead {
    pub turn_id: ModelTurnId,
    pub status: ModelTurnStatus,
    pub permit_generation: Option<u64>,
    pub event_count: u64,
    pub dispatched_at_ms: Option<i64>,
    pub finish_deadline_at_ms: Option<i64>,
    pub outcome: Option<ModelTurnOutcome>,
    pub result_sha256: Option<Sha256Digest>,
    pub settlement_evidence_sha256: Option<Sha256Digest>,
    pub last_event_id: EventId,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPermitHead {
    pub generation: u64,
    pub current_turn_id: Option<ModelTurnId>,
    pub transition_count: u64,
    pub updated_at_ms: i64,
    pub last_event_id: EventId,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnSubmission {
    pub event_id: EventId,
    pub request: ModelTurnRequestDraft,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnSubmissionReceipt {
    pub request: ModelTurnRequest,
    pub event: ModelTurnEvent,
    pub head: ModelTurnHead,
}

/// Immutable evidence binding for one normal production model turn.
///
/// The exact compiled context, final provider-neutral request, admitted local
/// model identity, and complete cumulative catalog receipt live in the
/// content-addressed evidence store. This row and the scheduler request are
/// committed in one transaction under one idempotency key.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnBindingDraft {
    pub idempotency_key: IdempotencyKey,
    pub intent_sha256: Sha256Digest,
    pub turn_id: ModelTurnId,
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub lane: WorkerLane,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub request_id: MessageId,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<ModelTurnConversationBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<ModelMemoryMaintenanceBinding>,
    pub model_identity_sha256: Sha256Digest,
    pub compiled_context_evidence_sha256: Sha256Digest,
    pub compiled_context_integrity_sha256: Sha256Digest,
    pub model_request_sha256: Sha256Digest,
    pub catalog_receipt_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub catalog_integrity_sha256: Sha256Digest,
    pub bound_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnBinding {
    pub idempotency_key: IdempotencyKey,
    pub intent_sha256: Sha256Digest,
    pub turn_id: ModelTurnId,
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub lane: WorkerLane,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub request_id: MessageId,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<ModelTurnConversationBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<ModelMemoryMaintenanceBinding>,
    pub model_identity_sha256: Sha256Digest,
    pub compiled_context_evidence_sha256: Sha256Digest,
    pub compiled_context_integrity_sha256: Sha256Digest,
    pub model_request_sha256: Sha256Digest,
    pub catalog_receipt_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub catalog_integrity_sha256: Sha256Digest,
    pub bound_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnPreparation {
    pub binding: ModelTurnBindingDraft,
    pub turn: ModelTurnSubmission,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnPreparationReceipt {
    pub binding: ModelTurnBinding,
    pub request: ModelTurnRequest,
    pub head: ModelTurnHead,
}

/// Immutable parent/child identity for one model generation nested inside a
/// durable action attempt.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NestedModelTurnBindingDraft {
    pub parent_action_attempt_id: ActionAttemptId,
    pub child_ordinal: u32,
    pub operation: ModelInvocationKind,
    pub operation_attempt: u8,
    pub turn_id: ModelTurnId,
    pub bound_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NestedModelTurnBinding {
    pub parent_action_attempt_id: ActionAttemptId,
    pub child_ordinal: u32,
    pub operation: ModelInvocationKind,
    pub operation_attempt: u8,
    pub turn_id: ModelTurnId,
    pub bound_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Atomic input for one normal cumulative turn and its parent-action lineage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NestedModelTurnPreparation {
    pub binding: NestedModelTurnBindingDraft,
    pub turn: ModelTurnPreparation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NestedModelTurnPreparationReceipt {
    pub binding: NestedModelTurnBinding,
    pub turn: ModelTurnPreparationReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatch {
    pub event_id: EventId,
    pub turn_id: ModelTurnId,
    pub expected_permit_generation: u64,
    pub expected_permit_transition_count: u64,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatchReceipt {
    pub request: ModelTurnRequest,
    pub event: ModelTurnEvent,
    pub head: ModelTurnHead,
    pub permit: ModelPermitHead,
}

/// Immutable controller admission binding for one exact model dispatch.
///
/// The input binding identifies the full cumulative context and tool catalog.
/// This second binding records the durable execution identity, live-runtime
/// readiness evidence, and either local exact preflight or hosted request/cost
/// admission that were admitted in the same transaction as the scheduler's
/// dispatched event.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatchBindingDraft {
    pub execution_id: JobId,
    pub turn_id: ModelTurnId,
    pub dispatch_event_id: EventId,
    pub request_id: MessageId,
    pub model_identity_sha256: Sha256Digest,
    pub model_request_sha256: Sha256Digest,
    pub catalog_receipt_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub catalog_integrity_sha256: Sha256Digest,
    pub runtime_readiness_evidence_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_preflight: Option<ModelRequestPreflight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_admission: Option<HostedModelRequestAdmission>,
    pub dispatched_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatchBinding {
    pub execution_id: JobId,
    pub turn_id: ModelTurnId,
    pub dispatch_event_id: EventId,
    pub request_id: MessageId,
    pub model_identity_sha256: Sha256Digest,
    pub model_request_sha256: Sha256Digest,
    pub catalog_receipt_sha256: Sha256Digest,
    pub catalog_revision: u64,
    pub catalog_integrity_sha256: Sha256Digest,
    pub runtime_readiness_evidence_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_preflight: Option<ModelRequestPreflight>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_admission: Option<HostedModelRequestAdmission>,
    pub dispatched_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatchPreparation {
    pub binding: ModelTurnDispatchBindingDraft,
    pub dispatch: ModelTurnDispatch,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnDispatchPreparationReceipt {
    pub binding: ModelTurnDispatchBinding,
    pub dispatch: ModelTurnDispatchReceipt,
}

/// Durable cost and in-flight exposure for one task-scoped hosted campaign.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostedCampaignCostReport {
    pub task_id: TaskId,
    pub campaign_budget_nano_usd: Option<u64>,
    pub known_cost_nano_usd: u64,
    pub active_reservation_nano_usd: u64,
    pub quarantined_reservation_nano_usd: u64,
    pub total_exposure_nano_usd: u64,
    pub request_count: u64,
    pub known_usage_count: u64,
    pub active_request_count: u64,
    pub quarantined_request_count: u64,
    pub terminal_without_usage_count: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRuntimeDisposition {
    Reusable,
    StoppedCleanly,
    Quarantined,
}

/// Worker-authored immutable terminal observation for one admitted execution.
/// Recording it does not release the scheduler permit or authorize tool use.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnTerminalResultDraft {
    pub execution_id: JobId,
    pub turn_id: ModelTurnId,
    pub request_id: MessageId,
    pub outcome: ModelTurnOutcome,
    pub response_evidence_sha256: Option<Sha256Digest>,
    pub failure_evidence_sha256: Option<Sha256Digest>,
    pub cleanup_evidence_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_usage_evidence_sha256: Option<Sha256Digest>,
    pub runtime_disposition: ModelRuntimeDisposition,
    pub completed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnTerminalResult {
    pub execution_id: JobId,
    pub turn_id: ModelTurnId,
    pub request_id: MessageId,
    pub outcome: ModelTurnOutcome,
    pub response_evidence_sha256: Option<Sha256Digest>,
    pub failure_evidence_sha256: Option<Sha256Digest>,
    pub cleanup_evidence_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_usage_evidence_sha256: Option<Sha256Digest>,
    pub runtime_disposition: ModelRuntimeDisposition,
    pub completed_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnTerminalSettlement {
    pub execution_id: JobId,
    pub event_id: EventId,
    pub notification_id: NotificationId,
    pub occurred_at_ms: i64,
    pub rationale: String,
}

/// Controller-owned proof that an execution retained in quarantine no longer
/// owns a live runtime.  The immutable terminal result remains quarantined;
/// this transition only settles that exact turn and releases its singleton
/// model permit after independently retained recovery evidence is available.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnQuarantineRecovery {
    pub execution_id: JobId,
    pub expected_terminal_result_sha256: Sha256Digest,
    pub recovery_evidence_sha256: Sha256Digest,
    pub event_id: EventId,
    pub notification_id: NotificationId,
    pub occurred_at_ms: i64,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnSettlement {
    pub event_id: EventId,
    pub notification_id: NotificationId,
    pub turn_id: ModelTurnId,
    pub expected_event_count: u64,
    pub expected_permit_generation: Option<u64>,
    pub expected_permit_transition_count: Option<u64>,
    pub outcome: ModelTurnOutcome,
    pub result_sha256: Option<Sha256Digest>,
    pub settlement_evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnSettlementReceipt {
    pub event: ModelTurnEvent,
    pub head: ModelTurnHead,
    pub permit: Option<ModelPermitHead>,
    pub notification: NotificationEnvelope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BoundTerminalSettlementMode {
    Ordinary,
    UndispatchedCancellation,
    TerminalResult,
    QuarantineRecovery,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    WorkSettled,
    WorkFailed,
    WorkCancelled,
    ApprovalRequired,
    ResourcePressure,
    WorkerLost,
    WorkerRecovered,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationEvent {
    pub notification_id: NotificationId,
    pub owner_id: OwnerId,
    pub kind: NotificationKind,
    pub severity: NotificationSeverity,
    pub source_event_id: EventId,
    pub subject_type: String,
    pub subject_id: String,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationEnvelope {
    pub notification_seq: u64,
    pub event: NotificationEvent,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationPage {
    pub notifications: Vec<NotificationEnvelope>,
    pub next_after_seq: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationAcknowledgement {
    pub event_id: EventId,
    pub owner_id: OwnerId,
    pub consumer_id: String,
    pub expected_notification_seq: u64,
    pub notification_seq: u64,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationAckEvent {
    pub event_id: EventId,
    pub owner_id: OwnerId,
    pub consumer_id: String,
    pub prior_notification_seq: u64,
    pub notification_seq: u64,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationDeliveryHead {
    pub owner_id: OwnerId,
    pub consumer_id: String,
    pub notification_seq: u64,
    pub updated_at_ms: i64,
    pub last_event_id: EventId,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SchedulerIntegrityCounts {
    pub turn_bindings: usize,
    pub nested_turn_bindings: usize,
    pub turn_dispatch_bindings: usize,
    pub turn_terminal_results: usize,
    pub turn_requests: usize,
    pub turn_events: usize,
    pub turn_heads: usize,
    pub permit_heads: usize,
    pub notification_events: usize,
    pub notification_ack_events: usize,
    pub notification_delivery_heads: usize,
}

impl MemoryStore {
    /// Atomically retain one exact model-input binding and queue its scheduler
    /// request. Evidence bytes are immutable before this transaction; an
    /// idempotent replay returns the current scheduler head without creating a
    /// replacement request or generation identity.
    pub fn prepare_bound_model_turn(
        &mut self,
        preparation: &ModelTurnPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnPreparationReceipt, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt =
            prepare_bound_model_turn_in_transaction(&transaction, preparation, evidence_store)?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Atomically retain one exact cumulative model turn and its immutable
    /// parent-action/child-ordinal lineage.
    ///
    /// This is the only queue boundary for generations nested inside a tool
    /// action. Replay returns the original identities; a changed operation,
    /// ordinal, request, parent, or scheduler input fails closed.
    pub fn prepare_nested_model_turn(
        &mut self,
        preparation: &NestedModelTurnPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<NestedModelTurnPreparationReceipt, MemoryStoreError> {
        validate_nested_model_turn_preparation(preparation)?;
        let expected = nested_model_turn_binding(&preparation.binding)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(binding) = load_nested_model_turn_binding_optional(
            &transaction,
            preparation.binding.parent_action_attempt_id,
            preparation.binding.child_ordinal,
        )? {
            if binding != expected {
                return Err(MemoryStoreError::StaleRevision);
            }
            let turn = prepare_bound_model_turn_in_transaction(
                &transaction,
                &preparation.turn,
                evidence_store,
            )?;
            verify_nested_model_turn_parent(&transaction, &binding, &turn, false)?;
            let receipt = NestedModelTurnPreparationReceipt { binding, turn };
            transaction.commit()?;
            return Ok(receipt);
        }
        if load_model_turn_binding_optional(&transaction, preparation.turn.binding.idempotency_key)?
            .is_some()
            || load_model_turn_binding_by_turn_optional(&transaction, preparation.binding.turn_id)?
                .is_some()
            || load_model_turn_request_optional(&transaction, preparation.binding.turn_id)?
                .is_some()
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let turn = prepare_bound_model_turn_in_transaction(
            &transaction,
            &preparation.turn,
            evidence_store,
        )?;
        verify_nested_model_turn_parent(&transaction, &expected, &turn, true)?;
        insert_nested_model_turn_binding(&transaction, &expected)?;
        transaction.commit()?;
        Ok(NestedModelTurnPreparationReceipt {
            binding: expected,
            turn,
        })
    }

    /// Resolve one integrity-checked nested model turn by its stable position
    /// inside the parent action.
    pub fn nested_model_turn(
        &self,
        parent_action_attempt_id: ActionAttemptId,
        child_ordinal: u32,
        evidence_store: &EvidenceStore,
    ) -> Result<Option<NestedModelTurnPreparationReceipt>, MemoryStoreError> {
        if !parent_action_attempt_id.is_v7()
            || child_ordinal == 0
            || child_ordinal > MAX_NESTED_MODEL_TURNS_PER_ACTION
        {
            return Err(MemoryStoreError::InvalidInput("nested model turn identity"));
        }
        let Some(binding) = load_nested_model_turn_binding_optional(
            &self.connection,
            parent_action_attempt_id,
            child_ordinal,
        )?
        else {
            return Ok(None);
        };
        let model_binding =
            load_model_turn_binding_by_turn_optional(&self.connection, binding.turn_id)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_model_turn_binding_evidence(&model_binding, evidence_store)?;
        let request = load_model_turn_request(&self.connection, binding.turn_id)?;
        verify_binding_request(&model_binding, &request)?;
        let head = load_model_turn_head(&self.connection, binding.turn_id)?;
        let turn = ModelTurnPreparationReceipt {
            binding: model_binding,
            request,
            head,
        };
        verify_nested_model_turn_parent(&self.connection, &binding, &turn, false)?;
        Ok(Some(NestedModelTurnPreparationReceipt { binding, turn }))
    }

    /// Resolve one integrity-verified binding by its stable idempotency key.
    pub fn bound_model_turn(
        &self,
        idempotency_key: IdempotencyKey,
        evidence_store: &EvidenceStore,
    ) -> Result<Option<ModelTurnPreparationReceipt>, MemoryStoreError> {
        if !idempotency_key.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model turn idempotency key"));
        }
        let Some(binding) = load_model_turn_binding_optional(&self.connection, idempotency_key)?
        else {
            return Ok(None);
        };
        verify_model_turn_binding_evidence(&binding, evidence_store)?;
        let request = load_model_turn_request(&self.connection, binding.turn_id)?;
        verify_binding_request(&binding, &request)?;
        let head = load_model_turn_head(&self.connection, binding.turn_id)?;
        conversation::verify_history(&self.connection, &binding, &head, evidence_store)?;
        Ok(Some(ModelTurnPreparationReceipt {
            binding,
            request,
            head,
        }))
    }

    /// Load and fully verify the immutable admission binding for one dispatch.
    pub fn bound_model_turn_by_id(
        &self,
        turn_id: ModelTurnId,
        evidence_store: &EvidenceStore,
    ) -> Result<Option<ModelTurnPreparationReceipt>, MemoryStoreError> {
        if !turn_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model turn ID"));
        }
        let Some(binding) = load_model_turn_binding_by_turn_optional(&self.connection, turn_id)?
        else {
            return Ok(None);
        };
        self.bound_model_turn(binding.idempotency_key, evidence_store)
    }

    /// Load and fully verify the immutable admission binding for one dispatch.
    pub fn bound_model_dispatch(
        &self,
        turn_id: ModelTurnId,
        evidence_store: &EvidenceStore,
    ) -> Result<Option<ModelTurnDispatchBinding>, MemoryStoreError> {
        if !turn_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model turn ID"));
        }
        let Some(binding) =
            load_model_turn_dispatch_binding_by_turn_optional(&self.connection, turn_id)?
        else {
            return Ok(None);
        };
        let request = load_model_turn_request(&self.connection, turn_id)?;
        let input = load_model_turn_binding_by_turn_optional(&self.connection, turn_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_dispatch_binding_against_input(&binding, &input, evidence_store)?;
        verify_dispatch_binding_input(&binding, &request, &self.connection)?;
        Ok(Some(binding))
    }

    /// Return integrity-verified hosted spend and reserved exposure for a task.
    ///
    /// Active requests and ambiguous quarantined outcomes retain their full
    /// admitted reservation. Provider-returned usage replaces the reservation
    /// with its observed cost, including when the provider response later fails
    /// another platform validation boundary.
    pub fn hosted_campaign_cost(
        &self,
        task_id: TaskId,
        evidence_store: &EvidenceStore,
    ) -> Result<HostedCampaignCostReport, MemoryStoreError> {
        if !task_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("task ID"));
        }
        calculate_hosted_campaign_cost(&self.connection, task_id, evidence_store)
    }

    /// Load one exact scheduler request independently of its current status.
    pub fn model_turn_request(
        &self,
        turn_id: ModelTurnId,
    ) -> Result<ModelTurnRequest, MemoryStoreError> {
        if !turn_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model turn ID"));
        }
        load_model_turn_request(&self.connection, turn_id)
    }

    /// Queue one checkpoint-bound local-model generation request.
    ///
    /// # Errors
    ///
    /// Rejects malformed or changed replay, stale worker/plan/checkpoint pins,
    /// unsafe bounds, and storage or integrity failures.
    pub fn submit_model_turn(
        &mut self,
        submission: &ModelTurnSubmission,
    ) -> Result<ModelTurnSubmissionReceipt, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt = prepare_model_turn_in_transaction(&transaction, submission)?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Return the deterministic next queued turn, with foreground priority.
    ///
    /// # Errors
    ///
    /// Returns an error for storage or integrity failures.
    pub fn next_model_turn(&self) -> Result<Option<ModelTurnRequest>, MemoryStoreError> {
        let turn_id: Option<String> = self
            .connection
            .query_row(
                "SELECT r.turn_id FROM model_turn_requests r
                 JOIN model_turn_heads h ON h.turn_id = r.turn_id
                 WHERE h.status = 'queued'
                 ORDER BY CASE r.priority WHEN 'foreground' THEN 0 ELSE 1 END,
                          r.queued_at_ms, r.turn_id
                 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let request = turn_id
            .map(|value| parse_model_turn_id(&value))
            .transpose()?
            .map(|turn_id| load_model_turn_request(&self.connection, turn_id))
            .transpose()?;
        if let Some(request) = request.as_ref() {
            match ensure_dispatch_allowed(&self.connection, request.lane) {
                Ok(()) => {}
                Err(MemoryStoreError::ResourceDispatchBlocked) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Ok(request)
    }

    /// Return the verified singleton model-permit projection, when initialized.
    pub fn model_permit_head(&self) -> Result<Option<ModelPermitHead>, MemoryStoreError> {
        load_model_permit_head_optional(&self.connection)
    }

    /// Load the integrity-verified scheduler head for one exact turn.
    pub fn model_turn_head(&self, turn_id: ModelTurnId) -> Result<ModelTurnHead, MemoryStoreError> {
        if !turn_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model turn identity"));
        }
        load_model_turn_head(&self.connection, turn_id)
    }

    /// Acquire the one model-generation permit for the exact next request.
    ///
    /// # Errors
    ///
    /// Rejects priority bypass, stale permit/worker/plan/checkpoint state,
    /// expired queue deadlines, changed replay, or integrity/storage failure.
    pub fn dispatch_model_turn(
        &mut self,
        dispatch: &ModelTurnDispatch,
    ) -> Result<ModelTurnDispatchReceipt, MemoryStoreError> {
        validate_dispatch(dispatch)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load_model_turn_binding_by_turn_optional(&transaction, dispatch.turn_id)?.is_some() {
            return Err(MemoryStoreError::InvalidInput(
                "bound model turn requires bound dispatch",
            ));
        }
        let receipt = dispatch_model_turn_in_transaction(&transaction, dispatch)?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Atomically admit and dispatch one fully bound cumulative model turn.
    ///
    /// The live-runtime evidence and exact provider-side token preflight are
    /// permanently joined to the scheduler transition and execution identity.
    /// A changed replay is rejected and a legacy dispatch cannot bypass this
    /// boundary for an input-bound turn.
    pub fn dispatch_bound_model_turn(
        &mut self,
        preparation: &ModelTurnDispatchPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnDispatchPreparationReceipt, MemoryStoreError> {
        validate_model_turn_dispatch_preparation(preparation, evidence_store)?;
        let expected_binding = model_turn_dispatch_binding(&preparation.binding)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(binding) = load_model_turn_dispatch_binding_by_turn_optional(
            &transaction,
            preparation.dispatch.turn_id,
        )? {
            if binding != expected_binding {
                return Err(MemoryStoreError::StaleRevision);
            }
            let event =
                load_model_turn_event_optional(&transaction, preparation.dispatch.event_id)?
                    .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if !dispatch_event_matches(&event, &preparation.dispatch) {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let request = load_model_turn_request(&transaction, event.turn_id)?;
            verify_dispatch_binding_input(&binding, &request, &transaction)?;
            return Ok(ModelTurnDispatchPreparationReceipt {
                binding,
                dispatch: ModelTurnDispatchReceipt {
                    request,
                    head: model_turn_head_from_event(&event)?,
                    permit: permit_head_from_dispatch_event(&event)?,
                    event,
                },
            });
        }
        let input_binding =
            load_model_turn_binding_by_turn_optional(&transaction, preparation.dispatch.turn_id)?
                .ok_or(MemoryStoreError::InvalidInput(
                "unbound model turn dispatch",
            ))?;
        verify_dispatch_binding_against_input(&expected_binding, &input_binding, evidence_store)?;
        verify_hosted_campaign_reservation(
            &transaction,
            &expected_binding,
            &input_binding,
            evidence_store,
        )?;
        let dispatch = dispatch_model_turn_in_transaction(&transaction, &preparation.dispatch)?;
        verify_dispatch_binding_input(&expected_binding, &dispatch.request, &transaction)?;
        insert_model_turn_dispatch_binding(&transaction, &expected_binding)?;
        transaction.commit()?;
        Ok(ModelTurnDispatchPreparationReceipt {
            binding: expected_binding,
            dispatch,
        })
    }

    /// Durably record a worker's terminal observation without releasing the
    /// model permit. The controller may reconcile this record after restart;
    /// absence of a record keeps the admitted execution in doubt.
    pub fn record_model_turn_terminal_result(
        &mut self,
        draft: &ModelTurnTerminalResultDraft,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnTerminalResult, MemoryStoreError> {
        validate_terminal_result_draft(draft)?;
        verify_terminal_result_evidence(draft, evidence_store)?;
        let expected = model_turn_terminal_result(draft)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored) =
            load_model_turn_terminal_result_optional(&transaction, draft.execution_id)?
        {
            if stored != expected {
                return Err(MemoryStoreError::StaleRevision);
            }
            verify_terminal_result_binding(&stored, &transaction, evidence_store)?;
            return Ok(stored);
        }
        let dispatch =
            load_model_turn_dispatch_binding_by_execution(&transaction, draft.execution_id)?;
        if dispatch.turn_id != draft.turn_id
            || dispatch.request_id != draft.request_id
            || draft.completed_at_ms < dispatch.dispatched_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        verify_terminal_result_binding(&expected, &transaction, evidence_store)?;
        insert_model_turn_terminal_result(&transaction, &expected)?;
        transaction.commit()?;
        Ok(expected)
    }

    /// Load and verify one immutable terminal observation by execution ID.
    pub fn model_turn_terminal_result(
        &self,
        execution_id: JobId,
        evidence_store: &EvidenceStore,
    ) -> Result<Option<ModelTurnTerminalResult>, MemoryStoreError> {
        if !execution_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("model execution ID"));
        }
        let result = load_model_turn_terminal_result_optional(&self.connection, execution_id)?;
        if let Some(result) = result.as_ref() {
            verify_terminal_result_binding(result, &self.connection, evidence_store)?;
        }
        Ok(result)
    }

    /// Settle a queued or running model turn and emit one durable notification.
    ///
    /// Model completion is only an inference settlement; it does not certify a
    /// plan node or task as complete.
    ///
    /// # Errors
    ///
    /// Rejects stale state/permit ownership, invalid outcome shapes, changed
    /// replay, missing evidence, late non-timeout settlement, and integrity or
    /// storage failures.
    pub fn settle_model_turn(
        &mut self,
        settlement: &ModelTurnSettlement,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnSettlementReceipt, MemoryStoreError> {
        self.settle_model_turn_internal(
            settlement,
            evidence_store,
            BoundTerminalSettlementMode::Ordinary,
        )
    }

    /// Cancel one exact prepared model turn before it has been dispatched.
    ///
    /// Bound turns ordinarily require an immutable worker terminal result so a
    /// response cannot bypass runtime cleanup or conversation projection.  A
    /// side-effect-free preflight failure is earlier than dispatch and has no
    /// execution or terminal result to reconcile, so this deliberately narrow
    /// transition accepts only a queued cancellation with no dispatch binding,
    /// permit, response, or result evidence.
    pub fn cancel_undispatched_bound_model_turn(
        &mut self,
        settlement: &ModelTurnSettlement,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnSettlementReceipt, MemoryStoreError> {
        if settlement.outcome != ModelTurnOutcome::Cancelled
            || settlement.result_sha256.is_some()
            || settlement.expected_permit_generation.is_some()
            || settlement.expected_permit_transition_count.is_some()
        {
            return Err(MemoryStoreError::InvalidInput(
                "undispatched bound model turn cancellation",
            ));
        }
        self.settle_model_turn_internal(
            settlement,
            evidence_store,
            BoundTerminalSettlementMode::UndispatchedCancellation,
        )
    }

    /// Reconcile one immutable terminal worker result and atomically release a
    /// reusable or cleanly stopped runtime's permit. Quarantined executions
    /// remain running with the permit held for a later owner-directed recovery.
    pub fn settle_model_turn_terminal_result(
        &mut self,
        request: &ModelTurnTerminalSettlement,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnSettlementReceipt, MemoryStoreError> {
        if !request.execution_id.is_v7()
            || !request.event_id.is_v7()
            || !request.notification_id.is_v7()
            || request.occurred_at_ms < 0
        {
            return Err(MemoryStoreError::InvalidInput("model terminal settlement"));
        }
        validate_text(&request.rationale, "model terminal settlement rationale")?;
        let terminal = self
            .model_turn_terminal_result(request.execution_id, evidence_store)?
            .ok_or(MemoryStoreError::NotFound)?;
        if terminal.runtime_disposition == ModelRuntimeDisposition::Quarantined
            || terminal.outcome == ModelTurnOutcome::Quarantined
        {
            return Err(MemoryStoreError::InvalidInput(
                "quarantined model execution requires recovery",
            ));
        }
        if request.occurred_at_ms != terminal.completed_at_ms {
            return Err(MemoryStoreError::StaleRevision);
        }
        let dispatch =
            load_model_turn_dispatch_binding_by_execution(&self.connection, terminal.execution_id)?;
        let dispatch_event = load_model_turn_event(&self.connection, dispatch.dispatch_event_id)?;
        let settlement_evidence_sha256 = terminal
            .response_evidence_sha256
            .or(terminal.failure_evidence_sha256)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let settlement = ModelTurnSettlement {
            event_id: request.event_id,
            notification_id: request.notification_id,
            turn_id: terminal.turn_id,
            expected_event_count: dispatch_event.event_count,
            expected_permit_generation: dispatch_event.permit_generation,
            expected_permit_transition_count: dispatch_event.permit_transition_count,
            outcome: terminal.outcome,
            result_sha256: terminal.response_evidence_sha256,
            settlement_evidence_sha256,
            occurred_at_ms: request.occurred_at_ms,
            rationale: request.rationale.clone(),
        };
        self.settle_model_turn_internal(
            &settlement,
            evidence_store,
            BoundTerminalSettlementMode::TerminalResult,
        )
    }

    /// Settle one exact quarantined execution after the controller has
    /// retained proof that its old runtime ownership is gone.  Unlike ordinary
    /// terminal settlement, recovery may happen after the original execution
    /// deadline; the immutable quarantine result and its failure evidence are
    /// preserved while the held model permit is atomically released.
    pub fn recover_quarantined_model_turn(
        &mut self,
        request: &ModelTurnQuarantineRecovery,
        evidence_store: &EvidenceStore,
    ) -> Result<ModelTurnSettlementReceipt, MemoryStoreError> {
        if !request.execution_id.is_v7()
            || request.expected_terminal_result_sha256 == zero_digest()
            || request.recovery_evidence_sha256 == zero_digest()
            || !request.event_id.is_v7()
            || !request.notification_id.is_v7()
            || request.occurred_at_ms < 0
        {
            return Err(MemoryStoreError::InvalidInput("model quarantine recovery"));
        }
        validate_text(&request.rationale, "model quarantine recovery rationale")?;
        evidence_store.verify(request.recovery_evidence_sha256)?;
        let terminal = self
            .model_turn_terminal_result(request.execution_id, evidence_store)?
            .ok_or(MemoryStoreError::NotFound)?;
        if terminal.integrity_sha256 != request.expected_terminal_result_sha256
            || terminal.outcome != ModelTurnOutcome::Quarantined
            || terminal.runtime_disposition != ModelRuntimeDisposition::Quarantined
            || request.occurred_at_ms < terminal.completed_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let dispatch =
            load_model_turn_dispatch_binding_by_execution(&self.connection, terminal.execution_id)?;
        let dispatch_event = load_model_turn_event(&self.connection, dispatch.dispatch_event_id)?;
        let settlement = ModelTurnSettlement {
            event_id: request.event_id,
            notification_id: request.notification_id,
            turn_id: terminal.turn_id,
            expected_event_count: dispatch_event.event_count,
            expected_permit_generation: dispatch_event.permit_generation,
            expected_permit_transition_count: dispatch_event.permit_transition_count,
            outcome: ModelTurnOutcome::Quarantined,
            result_sha256: None,
            settlement_evidence_sha256: request.recovery_evidence_sha256,
            occurred_at_ms: request.occurred_at_ms,
            rationale: request.rationale.clone(),
        };
        self.settle_model_turn_internal(
            &settlement,
            evidence_store,
            BoundTerminalSettlementMode::QuarantineRecovery,
        )
    }

    #[allow(clippy::too_many_lines)] // Settlement, permit release, and notification are atomic.
    fn settle_model_turn_internal(
        &mut self,
        settlement: &ModelTurnSettlement,
        evidence_store: &EvidenceStore,
        mode: BoundTerminalSettlementMode,
    ) -> Result<ModelTurnSettlementReceipt, MemoryStoreError> {
        validate_settlement(settlement)?;
        evidence_store.verify(settlement.settlement_evidence_sha256)?;
        if let Some(result) = settlement.result_sha256 {
            evidence_store.verify(result)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dispatch_binding =
            load_model_turn_dispatch_binding_by_turn_optional(&transaction, settlement.turn_id)?;
        let turn_binding =
            load_model_turn_binding_by_turn_optional(&transaction, settlement.turn_id)?;
        match mode {
            BoundTerminalSettlementMode::Ordinary
                if dispatch_binding.is_some()
                    || turn_binding
                        .as_ref()
                        .is_some_and(|binding| binding.conversation.is_some()) =>
            {
                return Err(MemoryStoreError::InvalidInput(
                    "bound model turn requires terminal settlement",
                ));
            }
            BoundTerminalSettlementMode::UndispatchedCancellation
                if dispatch_binding.is_some() || turn_binding.is_none() =>
            {
                return Err(MemoryStoreError::InvalidInput(
                    "undispatched bound model turn cancellation",
                ));
            }
            _ => {}
        }
        if let Some(event) = load_model_turn_event_optional(&transaction, settlement.event_id)? {
            let notification = load_notification_by_id(&transaction, settlement.notification_id)?;
            if !settlement_event_matches(&event, settlement)
                || notification.event.source_event_id != settlement.event_id
                || notification.event.subject_id != settlement.turn_id.to_string()
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            conversation::settle_history(&transaction, settlement, evidence_store, true)?;
            return Ok(ModelTurnSettlementReceipt {
                permit: permit_head_from_settlement_event(&event)?,
                head: model_turn_head_from_event(&event)?,
                event,
                notification,
            });
        }
        let request = load_model_turn_request(&transaction, settlement.turn_id)?;
        let prior = load_model_turn_head(&transaction, settlement.turn_id)?;
        if prior.event_count != settlement.expected_event_count
            || !matches!(
                prior.status,
                ModelTurnStatus::Queued | ModelTurnStatus::Running
            )
            || settlement.occurred_at_ms < prior.updated_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let (permit_generation, permit_transition_count, permit) =
            if prior.status == ModelTurnStatus::Running {
                let expected_generation = settlement
                    .expected_permit_generation
                    .ok_or(MemoryStoreError::InvalidInput("model permit generation"))?;
                let expected_transition = settlement
                    .expected_permit_transition_count
                    .ok_or(MemoryStoreError::InvalidInput("model permit transition"))?;
                let released_transition = expected_transition
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("model permit transition"))?;
                u64_to_i64(expected_generation)?;
                u64_to_i64(released_transition)?;
                let permit = load_model_permit_head(&transaction)?;
                if permit.current_turn_id != Some(settlement.turn_id)
                    || permit.generation != expected_generation
                    || permit.transition_count != expected_transition
                    || prior.permit_generation != Some(expected_generation)
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                if mode != BoundTerminalSettlementMode::QuarantineRecovery
                    && settlement.occurred_at_ms
                        > prior
                            .finish_deadline_at_ms
                            .ok_or(MemoryStoreError::IntegrityMismatch)?
                    && settlement.outcome != ModelTurnOutcome::TimedOut
                {
                    return Err(MemoryStoreError::StaleRevision);
                }
                (
                    Some(expected_generation),
                    Some(released_transition),
                    Some(permit),
                )
            } else {
                if settlement.expected_permit_generation.is_some()
                    || settlement.expected_permit_transition_count.is_some()
                    || !matches!(
                        settlement.outcome,
                        ModelTurnOutcome::Failed | ModelTurnOutcome::Cancelled
                    )
                {
                    return Err(MemoryStoreError::InvalidInput(
                        "queued model turn settlement",
                    ));
                }
                (None, None, None)
            };
        let status = status_from_outcome(settlement.outcome);
        let event = build_model_turn_event(
            settlement.event_id,
            settlement.turn_id,
            ModelTurnEventKind::Settled,
            Some(prior.status),
            status,
            permit_generation,
            permit_transition_count,
            prior.event_count + 1,
            settlement.occurred_at_ms,
            prior.dispatched_at_ms,
            prior.finish_deadline_at_ms,
            Some(settlement.outcome),
            settlement.result_sha256,
            Some(settlement.settlement_evidence_sha256),
            &settlement.rationale,
        )?;
        insert_model_turn_event(&transaction, &event)?;
        let head = model_turn_head_from_event(&event)?;
        replace_model_turn_head(&transaction, &prior, &head)?;
        let permit = permit
            .map(|prior_permit| {
                let released = model_permit_from_settlement(&prior_permit, &event)?;
                replace_model_permit_head(&transaction, Some(&prior_permit), &released)?;
                Ok::<_, MemoryStoreError>(released)
            })
            .transpose()?;
        let notification = insert_settlement_notification(
            &transaction,
            &request,
            settlement.notification_id,
            &event,
        )?;
        conversation::settle_history(&transaction, settlement, evidence_store, false)?;
        transaction.commit()?;
        Ok(ModelTurnSettlementReceipt {
            event,
            head,
            permit,
            notification,
        })
    }

    /// Read one bounded owner notification page without acknowledging it.
    ///
    /// # Errors
    ///
    /// Rejects invalid identities/bounds and malformed or corrupt records.
    pub fn notification_page(
        &self,
        owner_id: OwnerId,
        after_seq: u64,
        limit: usize,
    ) -> Result<NotificationPage, MemoryStoreError> {
        if !owner_id.is_v7() || limit == 0 || limit > MAX_NOTIFICATION_PAGE {
            return Err(MemoryStoreError::InvalidInput("notification page"));
        }
        let mut statement = self.connection.prepare(
            "SELECT notification_seq, record_json, integrity_sha256
             FROM notification_events
             WHERE owner_id = ?1 AND notification_seq > ?2
             ORDER BY notification_seq LIMIT ?3",
        )?;
        let mut rows = statement.query(params![
            owner_id.to_string(),
            u64_to_i64(after_seq)?,
            i64::try_from(limit)
                .map_err(|_| MemoryStoreError::InvalidInput("notification limit"))?,
        ])?;
        let mut notifications = Vec::new();
        while let Some(row) = rows.next()? {
            notifications.push(decode_notification_row(row, owner_id)?);
        }
        let next_after_seq = (notifications.len() == limit)
            .then(|| notifications.last().map(|item| item.notification_seq))
            .flatten();
        Ok(NotificationPage {
            notifications,
            next_after_seq,
        })
    }

    /// Advance one exact notification-delivery acknowledgement cursor.
    ///
    /// # Errors
    ///
    /// Rejects changed replay, stale cursors, cross-owner sequence targets,
    /// invalid consumers/times, and integrity/storage failure.
    pub fn acknowledge_notifications(
        &mut self,
        acknowledgement: &NotificationAcknowledgement,
    ) -> Result<NotificationDeliveryHead, MemoryStoreError> {
        validate_acknowledgement(acknowledgement)?;
        let event = notification_ack_event(acknowledgement)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored) =
            load_notification_ack_event_optional(&transaction, acknowledgement.event_id)?
        {
            if stored != event {
                return Err(MemoryStoreError::StaleRevision);
            }
            return notification_delivery_head_from_event(&stored);
        }
        if acknowledgement.notification_seq > 0 {
            let owns_target: bool = transaction
                .query_row(
                    "SELECT 1 FROM notification_events
                     WHERE notification_seq = ?1 AND owner_id = ?2",
                    params![
                        u64_to_i64(acknowledgement.notification_seq)?,
                        acknowledgement.owner_id.to_string(),
                    ],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if !owns_target {
                return Err(MemoryStoreError::StaleRevision);
            }
        }
        let current = load_notification_delivery_head_optional(
            &transaction,
            acknowledgement.owner_id,
            &acknowledgement.consumer_id,
        )?;
        match current {
            None if acknowledgement.expected_notification_seq == 0 => {}
            Some(head)
                if head.notification_seq == acknowledgement.expected_notification_seq
                    && acknowledgement.occurred_at_ms >= head.updated_at_ms => {}
            _ => return Err(MemoryStoreError::StaleRevision),
        }
        insert_notification_ack_event(&transaction, &event)?;
        let head = notification_delivery_head_from_event(&event)?;
        replace_notification_delivery_head(
            &transaction,
            acknowledgement.expected_notification_seq,
            &head,
        )?;
        transaction.commit()?;
        Ok(head)
    }
}

/// Prepare one queued turn inside a caller-owned immediate transaction.
///
/// Completion-audit intake uses this seam so the frozen candidate, scheduler
/// request, and audit request either all commit or all roll back.
pub(crate) fn prepare_model_turn_in_transaction(
    transaction: &Transaction<'_>,
    submission: &ModelTurnSubmission,
) -> Result<ModelTurnSubmissionReceipt, MemoryStoreError> {
    validate_submission(submission)?;
    let request = model_turn_request(&submission.request)?;
    if let Some(stored) = load_model_turn_request_optional(transaction, request.turn_id)? {
        let event = load_model_turn_event(transaction, submission.event_id)?;
        if stored != request || !queued_event_matches(&event, submission) {
            return Err(MemoryStoreError::StaleRevision);
        }
        return Ok(ModelTurnSubmissionReceipt {
            request: stored,
            head: model_turn_head_from_event(&event)?,
            event,
        });
    }
    verify_request_worker_pin(transaction, &request, request.queued_at_ms)?;
    insert_model_turn_request(transaction, &request)?;
    let event = build_model_turn_event(
        submission.event_id,
        request.turn_id,
        ModelTurnEventKind::Queued,
        None,
        ModelTurnStatus::Queued,
        None,
        None,
        1,
        request.queued_at_ms,
        None,
        None,
        None,
        None,
        None,
        "model turn queued",
    )?;
    insert_model_turn_event(transaction, &event)?;
    let head = model_turn_head_from_event(&event)?;
    insert_model_turn_head(transaction, &head)?;
    Ok(ModelTurnSubmissionReceipt {
        request,
        event,
        head,
    })
}

/// Prepare one fully input-bound model turn inside a caller-owned immediate
/// transaction. Completion-audit intake uses this seam so its candidate,
/// cumulative input binding, scheduler request, and audit request cannot be
/// separated by a controller crash.
pub(crate) fn prepare_bound_model_turn_in_transaction(
    transaction: &Transaction<'_>,
    preparation: &ModelTurnPreparation,
    evidence_store: &EvidenceStore,
) -> Result<ModelTurnPreparationReceipt, MemoryStoreError> {
    validate_model_turn_preparation(preparation, evidence_store)?;
    let expected_binding = model_turn_binding(&preparation.binding)?;
    conversation::verify_scope(transaction, &expected_binding)?;
    conversation::verify_owner_directed_scope(transaction,&expected_binding,evidence_store)?;
    if let Some(binding) =
        load_model_turn_binding_optional(transaction, preparation.binding.idempotency_key)?
    {
        if binding != expected_binding {
            return Err(MemoryStoreError::StaleRevision);
        }
        let request = load_model_turn_request(transaction, binding.turn_id)?;
        if request != model_turn_request(&preparation.turn.request)? {
            return Err(MemoryStoreError::StaleRevision);
        }
        let head = load_model_turn_head(transaction, binding.turn_id)?;
        conversation::verify_history(transaction, &binding, &head, evidence_store)?;
        return Ok(ModelTurnPreparationReceipt {
            binding,
            request,
            head,
        });
    }
    verify_bound_plan_node(transaction, &preparation.binding)?;
    conversation::ensure_message_slot_available(transaction, &expected_binding)?;
    let queued = prepare_model_turn_in_transaction(transaction, &preparation.turn)?;
    let binding = expected_binding;
    insert_model_turn_binding(transaction, &binding)?;
    Ok(ModelTurnPreparationReceipt {
        binding,
        request: queued.request,
        head: queued.head,
    })
}

fn dispatch_model_turn_in_transaction(
    transaction: &Transaction<'_>,
    dispatch: &ModelTurnDispatch,
) -> Result<ModelTurnDispatchReceipt, MemoryStoreError> {
    if let Some(event) = load_model_turn_event_optional(transaction, dispatch.event_id)? {
        if !dispatch_event_matches(&event, dispatch) {
            return Err(MemoryStoreError::StaleRevision);
        }
        let request = load_model_turn_request(transaction, event.turn_id)?;
        return Ok(ModelTurnDispatchReceipt {
            request,
            head: model_turn_head_from_event(&event)?,
            permit: permit_head_from_dispatch_event(&event)?,
            event,
        });
    }
    let next = next_queued_turn_id(transaction)?.ok_or(MemoryStoreError::NotFound)?;
    if next != dispatch.turn_id {
        return Err(MemoryStoreError::StaleRevision);
    }
    let request = load_model_turn_request(transaction, dispatch.turn_id)?;
    ensure_dispatch_allowed(transaction, request.lane)?;
    let prior_head = load_model_turn_head(transaction, dispatch.turn_id)?;
    if prior_head.status != ModelTurnStatus::Queued
        || prior_head.event_count != 1
        || dispatch.occurred_at_ms < request.queued_at_ms
        || dispatch.occurred_at_ms > request.must_start_by_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_request_worker_pin(transaction, &request, dispatch.occurred_at_ms)?;
    let prior_permit = load_model_permit_head_optional(transaction)?;
    verify_available_permit(prior_permit.as_ref(), dispatch)?;
    let generation = dispatch
        .expected_permit_generation
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidInput("model permit generation"))?;
    let permit_transition_count = dispatch
        .expected_permit_transition_count
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidInput("model permit transition"))?;
    u64_to_i64(generation)?;
    u64_to_i64(permit_transition_count)?;
    let finish_deadline_at_ms = dispatch
        .occurred_at_ms
        .checked_add(
            i64::try_from(request.maximum_runtime_ms)
                .map_err(|_| MemoryStoreError::InvalidInput("model turn maximum runtime"))?,
        )
        .ok_or(MemoryStoreError::InvalidInput("model turn deadline"))?;
    let event = build_model_turn_event(
        dispatch.event_id,
        dispatch.turn_id,
        ModelTurnEventKind::Dispatched,
        Some(ModelTurnStatus::Queued),
        ModelTurnStatus::Running,
        Some(generation),
        Some(permit_transition_count),
        2,
        dispatch.occurred_at_ms,
        Some(dispatch.occurred_at_ms),
        Some(finish_deadline_at_ms),
        None,
        None,
        None,
        "single local-model permit dispatched",
    )?;
    insert_model_turn_event(transaction, &event)?;
    let head = model_turn_head_from_event(&event)?;
    replace_model_turn_head(transaction, &prior_head, &head)?;
    let permit = model_permit_from_dispatch(&event, permit_transition_count)?;
    replace_model_permit_head(transaction, prior_permit.as_ref(), &permit)?;
    Ok(ModelTurnDispatchReceipt {
        request,
        event,
        head,
        permit,
    })
}

fn validate_submission(submission: &ModelTurnSubmission) -> Result<(), MemoryStoreError> {
    let request = &submission.request;
    if !submission.event_id.is_v7()
        || !request.turn_id.is_v7()
        || !request.task_id.is_v7()
        || !request.worker_id.is_v7()
        || !request.lease_id.is_v7()
        || request.lease_generation == 0
        || !request.plan_id.is_v7()
        || request.plan_revision == 0
        || request.checkpoint_id.is_some() != request.checkpoint_sha256.is_some()
        || request.queued_at_ms < 0
        || request.must_start_by_ms < request.queued_at_ms
        || request.must_start_by_ms - request.queued_at_ms > MAX_QUEUE_WAIT_MS
        || request.maximum_runtime_ms == 0
        || request.maximum_runtime_ms > MAX_MODEL_RUNTIME_MS
        || request.model_profile_sha256 == Sha256Digest::from_bytes([0; 32])
        || request.context_sha256 == Sha256Digest::from_bytes([0; 32])
        || !matches!(
            (request.lane, request.priority),
            (WorkerLane::Foreground, ModelTurnPriority::Foreground)
                | (WorkerLane::Background, ModelTurnPriority::Background)
        )
    {
        return Err(MemoryStoreError::InvalidInput("model turn submission"));
    }
    Ok(())
}

fn validate_dispatch(dispatch: &ModelTurnDispatch) -> Result<(), MemoryStoreError> {
    if !dispatch.event_id.is_v7() || !dispatch.turn_id.is_v7() || dispatch.occurred_at_ms < 0 {
        return Err(MemoryStoreError::InvalidInput("model turn dispatch"));
    }
    u64_to_i64(dispatch.expected_permit_generation)?;
    u64_to_i64(dispatch.expected_permit_transition_count)?;
    Ok(())
}

fn validate_model_turn_dispatch_preparation(
    preparation: &ModelTurnDispatchPreparation,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    validate_dispatch(&preparation.dispatch)?;
    let binding = &preparation.binding;
    if !binding.execution_id.is_v7()
        || binding.turn_id != preparation.dispatch.turn_id
        || binding.dispatch_event_id != preparation.dispatch.event_id
        || !binding.request_id.is_v7()
        || binding.model_identity_sha256 == zero_digest()
        || binding.model_request_sha256 == zero_digest()
        || binding.catalog_receipt_sha256 == zero_digest()
        || binding.catalog_revision == 0
        || binding.catalog_integrity_sha256 == zero_digest()
        || binding.runtime_readiness_evidence_sha256 == zero_digest()
        || validate_dispatch_admission(
            binding.exact_preflight.as_ref(),
            binding.hosted_admission.as_ref(),
        )
        .is_err()
        || binding.dispatched_at_ms != preparation.dispatch.occurred_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("bound model turn dispatch"));
    }
    evidence_store.verify(binding.runtime_readiness_evidence_sha256)?;
    if let Some(hosted) = binding.hosted_admission.as_ref() {
        evidence_store.verify(hosted.routing_profile_sha256)?;
        evidence_store.verify(hosted.provider_request_sha256)?;
    }
    Ok(())
}

fn validate_dispatch_admission(
    exact: Option<&ModelRequestPreflight>,
    hosted: Option<&HostedModelRequestAdmission>,
) -> Result<(), MemoryStoreError> {
    match (exact, hosted) {
        (Some(exact), None)
            if exact.input_tokens > 0
                && valid_hosted_field(&exact.counter_identity)
                && exact.counter_identity.len() <= 512 =>
        {
            Ok(())
        }
        (None, Some(hosted))
            if valid_hosted_field(&hosted.provider)
                && valid_hosted_field(&hosted.upstream_provider)
                && valid_hosted_field(&hosted.provider_model)
                && hosted.provider.len() <= 512
                && hosted.upstream_provider.len() <= 512
                && hosted.provider_model.len() <= 512
                && hosted.routing_profile_sha256 != zero_digest()
                && hosted.provider_request_sha256 != zero_digest()
                && hosted.request_budget_nano_usd <= hosted.campaign_budget_nano_usd =>
        {
            Ok(())
        }
        _ => Err(MemoryStoreError::InvalidInput(
            "model dispatch admission evidence",
        )),
    }
}

fn valid_hosted_field(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn validate_terminal_result_draft(
    draft: &ModelTurnTerminalResultDraft,
) -> Result<(), MemoryStoreError> {
    let completed = draft.outcome == ModelTurnOutcome::Completed;
    let quarantined = draft.outcome == ModelTurnOutcome::Quarantined;
    if !draft.execution_id.is_v7()
        || !draft.turn_id.is_v7()
        || !draft.request_id.is_v7()
        || draft.cleanup_evidence_sha256 == zero_digest()
        || draft
            .hosted_usage_evidence_sha256
            .is_some_and(|digest| digest == zero_digest())
        || draft.completed_at_ms < 0
        || completed != draft.response_evidence_sha256.is_some()
        || completed == draft.failure_evidence_sha256.is_some()
        || quarantined != (draft.runtime_disposition == ModelRuntimeDisposition::Quarantined)
    {
        return Err(MemoryStoreError::InvalidInput("model turn terminal result"));
    }
    Ok(())
}

fn verify_terminal_result_evidence(
    draft: &ModelTurnTerminalResultDraft,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    evidence_store.verify(draft.cleanup_evidence_sha256)?;
    if let Some(digest) = draft.failure_evidence_sha256 {
        evidence_store.verify(digest)?;
    }
    if let Some(digest) = draft.response_evidence_sha256 {
        evidence_store.verify(digest)?;
    }
    if let Some(digest) = draft.hosted_usage_evidence_sha256 {
        evidence_store.verify(digest)?;
    }
    Ok(())
}

fn validate_settlement(settlement: &ModelTurnSettlement) -> Result<(), MemoryStoreError> {
    if !settlement.event_id.is_v7()
        || !settlement.notification_id.is_v7()
        || !settlement.turn_id.is_v7()
        || settlement.expected_event_count == 0
        || settlement.occurred_at_ms < 0
        || settlement.expected_permit_generation.is_some()
            != settlement.expected_permit_transition_count.is_some()
        || (settlement.outcome == ModelTurnOutcome::Completed) != settlement.result_sha256.is_some()
    {
        return Err(MemoryStoreError::InvalidInput("model turn settlement"));
    }
    u64_to_i64(settlement.expected_event_count)?;
    if let Some(generation) = settlement.expected_permit_generation {
        u64_to_i64(generation)?;
    }
    if let Some(transition) = settlement.expected_permit_transition_count {
        u64_to_i64(transition)?;
    }
    validate_text(&settlement.rationale, "model turn settlement rationale")
}

fn validate_acknowledgement(
    acknowledgement: &NotificationAcknowledgement,
) -> Result<(), MemoryStoreError> {
    if !acknowledgement.event_id.is_v7()
        || !acknowledgement.owner_id.is_v7()
        || acknowledgement.notification_seq <= acknowledgement.expected_notification_seq
        || acknowledgement.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput(
            "notification acknowledgement",
        ));
    }
    validate_consumer_id(&acknowledgement.consumer_id)
}

fn model_turn_request(draft: &ModelTurnRequestDraft) -> Result<ModelTurnRequest, MemoryStoreError> {
    let mut request = ModelTurnRequest {
        turn_id: draft.turn_id,
        task_id: draft.task_id,
        lane: draft.lane,
        worker_id: draft.worker_id,
        lease_id: draft.lease_id,
        lease_generation: draft.lease_generation,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        checkpoint_id: draft.checkpoint_id,
        checkpoint_sha256: draft.checkpoint_sha256,
        priority: draft.priority,
        model_profile_sha256: draft.model_profile_sha256,
        context_sha256: draft.context_sha256,
        queued_at_ms: draft.queued_at_ms,
        must_start_by_ms: draft.must_start_by_ms,
        maximum_runtime_ms: draft.maximum_runtime_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    request.integrity_sha256 = digest_record(&request)?;
    Ok(request)
}

fn model_turn_binding(draft: &ModelTurnBindingDraft) -> Result<ModelTurnBinding, MemoryStoreError> {
    let mut binding = ModelTurnBinding {
        idempotency_key: draft.idempotency_key,
        intent_sha256: draft.intent_sha256,
        turn_id: draft.turn_id,
        task_id: draft.task_id,
        node_id: draft.node_id,
        lane: draft.lane,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        request_id: draft.request_id,
        session_id: draft.session_id,
        conversation: draft.conversation,
        maintenance: draft.maintenance,
        model_identity_sha256: draft.model_identity_sha256,
        compiled_context_evidence_sha256: draft.compiled_context_evidence_sha256,
        compiled_context_integrity_sha256: draft.compiled_context_integrity_sha256,
        model_request_sha256: draft.model_request_sha256,
        catalog_receipt_sha256: draft.catalog_receipt_sha256,
        catalog_revision: draft.catalog_revision,
        catalog_integrity_sha256: draft.catalog_integrity_sha256,
        bound_at_ms: draft.bound_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    binding.integrity_sha256 = digest_record(&binding)?;
    Ok(binding)
}

fn nested_model_turn_binding(
    draft: &NestedModelTurnBindingDraft,
) -> Result<NestedModelTurnBinding, MemoryStoreError> {
    let mut binding = NestedModelTurnBinding {
        parent_action_attempt_id: draft.parent_action_attempt_id,
        child_ordinal: draft.child_ordinal,
        operation: draft.operation,
        operation_attempt: draft.operation_attempt,
        turn_id: draft.turn_id,
        bound_at_ms: draft.bound_at_ms,
        integrity_sha256: zero_digest(),
    };
    binding.integrity_sha256 = digest_record(&binding)?;
    Ok(binding)
}

fn model_turn_terminal_result(
    draft: &ModelTurnTerminalResultDraft,
) -> Result<ModelTurnTerminalResult, MemoryStoreError> {
    let mut result = ModelTurnTerminalResult {
        execution_id: draft.execution_id,
        turn_id: draft.turn_id,
        request_id: draft.request_id,
        outcome: draft.outcome,
        response_evidence_sha256: draft.response_evidence_sha256,
        failure_evidence_sha256: draft.failure_evidence_sha256,
        cleanup_evidence_sha256: draft.cleanup_evidence_sha256,
        hosted_usage_evidence_sha256: draft.hosted_usage_evidence_sha256,
        runtime_disposition: draft.runtime_disposition,
        completed_at_ms: draft.completed_at_ms,
        integrity_sha256: zero_digest(),
    };
    result.integrity_sha256 = digest_record(&result)?;
    Ok(result)
}

fn model_turn_dispatch_binding(
    draft: &ModelTurnDispatchBindingDraft,
) -> Result<ModelTurnDispatchBinding, MemoryStoreError> {
    let mut binding = ModelTurnDispatchBinding {
        execution_id: draft.execution_id,
        turn_id: draft.turn_id,
        dispatch_event_id: draft.dispatch_event_id,
        request_id: draft.request_id,
        model_identity_sha256: draft.model_identity_sha256,
        model_request_sha256: draft.model_request_sha256,
        catalog_receipt_sha256: draft.catalog_receipt_sha256,
        catalog_revision: draft.catalog_revision,
        catalog_integrity_sha256: draft.catalog_integrity_sha256,
        runtime_readiness_evidence_sha256: draft.runtime_readiness_evidence_sha256,
        exact_preflight: draft.exact_preflight.clone(),
        hosted_admission: draft.hosted_admission.clone(),
        dispatched_at_ms: draft.dispatched_at_ms,
        integrity_sha256: zero_digest(),
    };
    binding.integrity_sha256 = digest_record(&binding)?;
    Ok(binding)
}

fn verify_dispatch_binding_against_input(
    dispatch: &ModelTurnDispatchBinding,
    input: &ModelTurnBinding,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    verify_model_turn_binding_evidence(input, evidence_store)?;
    evidence_store.verify(dispatch.runtime_readiness_evidence_sha256)?;
    let request: ModelRequest = read_bound_json(evidence_store, input.model_request_sha256)?;
    let identity: ModelIdentity = read_bound_json(evidence_store, input.model_identity_sha256)?;
    if dispatch.turn_id != input.turn_id
        || dispatch.request_id != input.request_id
        || dispatch.model_identity_sha256 != input.model_identity_sha256
        || dispatch.model_request_sha256 != input.model_request_sha256
        || dispatch.catalog_receipt_sha256 != input.catalog_receipt_sha256
        || dispatch.catalog_revision != input.catalog_revision
        || dispatch.catalog_integrity_sha256 != input.catalog_integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    match (
        dispatch.exact_preflight.as_ref(),
        dispatch.hosted_admission.as_ref(),
    ) {
        (Some(exact), None) => {
            if !identity.permits_resident_exact_preflight() {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let total_tokens = exact
                .input_tokens
                .checked_add(u64::from(request.max_output_tokens))
                .ok_or(MemoryStoreError::InvalidInput("model context token budget"))?;
            if total_tokens > u64::from(request.context_budget_tokens) {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        (None, Some(hosted)) => {
            evidence_store.verify(hosted.routing_profile_sha256)?;
            evidence_store.verify(hosted.provider_request_sha256)?;
            if identity.locality != Locality::Remote
                || identity.egress_policy == EgressPolicy::Offline
                || hosted.provider_model != identity.model
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        _ => return Err(MemoryStoreError::IntegrityMismatch),
    }
    Ok(())
}

fn verify_dispatch_binding_input(
    dispatch: &ModelTurnDispatchBinding,
    request: &ModelTurnRequest,
    connection: &Connection,
) -> Result<(), MemoryStoreError> {
    let input = load_model_turn_binding_by_turn_optional(connection, dispatch.turn_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    verify_binding_request(&input, request)?;
    let event = load_model_turn_event(connection, dispatch.dispatch_event_id)?;
    if dispatch.turn_id != request.turn_id
        || dispatch.request_id != input.request_id
        || dispatch.model_identity_sha256 != request.model_profile_sha256
        || dispatch.model_request_sha256 != request.context_sha256
        || dispatch.catalog_receipt_sha256 != input.catalog_receipt_sha256
        || dispatch.catalog_revision != input.catalog_revision
        || dispatch.catalog_integrity_sha256 != input.catalog_integrity_sha256
        || event.turn_id != dispatch.turn_id
        || event.event_kind != ModelTurnEventKind::Dispatched
        || event.status != ModelTurnStatus::Running
        || event.occurred_at_ms != dispatch.dispatched_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_hosted_campaign_reservation(
    connection: &Connection,
    candidate: &ModelTurnDispatchBinding,
    candidate_input: &ModelTurnBinding,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(candidate_admission) = candidate.hosted_admission.as_ref() else {
        return Ok(());
    };
    let report =
        calculate_hosted_campaign_cost(connection, candidate_input.task_id, evidence_store)?;
    if report
        .campaign_budget_nano_usd
        .is_some_and(|budget| budget != candidate_admission.campaign_budget_nano_usd)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let reserved = report
        .total_exposure_nano_usd
        .checked_add(candidate_admission.request_budget_nano_usd)
        .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
    if reserved > candidate_admission.campaign_budget_nano_usd {
        return Err(MemoryStoreError::InvalidInput(
            "hosted campaign budget exhausted",
        ));
    }
    Ok(())
}

fn calculate_hosted_campaign_cost(
    connection: &Connection,
    task_id: TaskId,
    evidence_store: &EvidenceStore,
) -> Result<HostedCampaignCostReport, MemoryStoreError> {
    let mut report = HostedCampaignCostReport {
        task_id,
        campaign_budget_nano_usd: None,
        known_cost_nano_usd: 0,
        active_reservation_nano_usd: 0,
        quarantined_reservation_nano_usd: 0,
        total_exposure_nano_usd: 0,
        request_count: 0,
        known_usage_count: 0,
        active_request_count: 0,
        quarantined_request_count: 0,
        terminal_without_usage_count: 0,
    };
    let mut statement = connection.prepare(
        "SELECT record_json, integrity_sha256
         FROM model_turn_dispatch_bindings ORDER BY execution_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let binding: ModelTurnDispatchBinding = decode_record(
            &row.get::<_, String>(0)?,
            &row.get::<_, Vec<u8>>(1)?,
            |_| true,
        )?;
        let Some(admission) = binding.hosted_admission.as_ref() else {
            continue;
        };
        let input = load_model_turn_binding_by_turn_optional(connection, binding.turn_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let request = load_model_turn_request(connection, binding.turn_id)?;
        verify_dispatch_binding_against_input(&binding, &input, evidence_store)?;
        verify_dispatch_binding_input(&binding, &request, connection)?;
        if input.task_id != task_id {
            continue;
        }
        if report
            .campaign_budget_nano_usd
            .is_some_and(|budget| budget != admission.campaign_budget_nano_usd)
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        report.campaign_budget_nano_usd = Some(admission.campaign_budget_nano_usd);
        report.request_count = report
            .request_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
        match load_model_turn_terminal_result_optional(connection, binding.execution_id)? {
            Some(result) if result.hosted_usage_evidence_sha256.is_some() => {
                let cost = hosted_terminal_exposure(&binding, &result, evidence_store)?;
                report.known_cost_nano_usd = report
                    .known_cost_nano_usd
                    .checked_add(cost)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
                report.known_usage_count = report
                    .known_usage_count
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
            }
            Some(result) if result.outcome == ModelTurnOutcome::Quarantined => {
                let reservation = hosted_terminal_exposure(&binding, &result, evidence_store)?;
                report.quarantined_reservation_nano_usd = report
                    .quarantined_reservation_nano_usd
                    .checked_add(reservation)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
                report.quarantined_request_count = report
                    .quarantined_request_count
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
            }
            Some(result) => {
                let cost = hosted_terminal_exposure(&binding, &result, evidence_store)?;
                debug_assert_eq!(cost, 0);
                report.terminal_without_usage_count = report
                    .terminal_without_usage_count
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
            }
            None => {
                report.active_reservation_nano_usd = report
                    .active_reservation_nano_usd
                    .checked_add(admission.request_budget_nano_usd)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
                report.active_request_count = report
                    .active_request_count
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
            }
        }
    }
    report.total_exposure_nano_usd = report
        .known_cost_nano_usd
        .checked_add(report.active_reservation_nano_usd)
        .and_then(|value| value.checked_add(report.quarantined_reservation_nano_usd))
        .ok_or(MemoryStoreError::InvalidInput("hosted campaign cost"))?;
    Ok(report)
}

fn hosted_terminal_exposure(
    binding: &ModelTurnDispatchBinding,
    result: &ModelTurnTerminalResult,
    evidence_store: &EvidenceStore,
) -> Result<u64, MemoryStoreError> {
    let admission = binding
        .hosted_admission
        .as_ref()
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if let Some(digest) = result.hosted_usage_evidence_sha256 {
        let usage: HostedModelUsageEvidence = read_bound_json(evidence_store, digest)?;
        verify_hosted_usage(&usage, admission, evidence_store)?;
        return Ok(usage.cost_nano_usd);
    }
    if result.outcome == ModelTurnOutcome::Quarantined {
        Ok(admission.request_budget_nano_usd)
    } else if matches!(
        result.outcome,
        ModelTurnOutcome::Failed | ModelTurnOutcome::Cancelled
    ) {
        Ok(0)
    } else {
        Err(MemoryStoreError::IntegrityMismatch)
    }
}

fn verify_hosted_usage(
    usage: &HostedModelUsageEvidence,
    admission: &HostedModelRequestAdmission,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    if !valid_hosted_field(&usage.provider)
        || !valid_hosted_field(&usage.upstream_provider)
        || !valid_hosted_field(&usage.requested_model)
        || !valid_hosted_field(&usage.returned_model)
        || !valid_hosted_field(&usage.generation_id)
        || usage.provider.len() > 512
        || usage.upstream_provider.len() > 512
        || usage.requested_model.len() > 512
        || usage.returned_model.len() > 512
        || usage.generation_id.len() > 512
        || usage.provider != admission.provider
        || usage.upstream_provider != admission.upstream_provider
        || usage.requested_model != admission.provider_model
        || usage.routing_profile_sha256 != admission.routing_profile_sha256
        || usage.provider_request_sha256 != admission.provider_request_sha256
        || usage.provider_response_sha256 == zero_digest()
        || usage
            .input_tokens
            .checked_add(usage.output_tokens)
            .is_none()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    evidence_store.verify(usage.provider_response_sha256)?;
    Ok(())
}

fn verify_terminal_result_binding(
    result: &ModelTurnTerminalResult,
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let dispatch = load_model_turn_dispatch_binding_by_execution(connection, result.execution_id)?;
    let request = load_model_turn_request(connection, result.turn_id)?;
    let head = load_model_turn_head(connection, result.turn_id)?;
    let terminal_evidence = result
        .response_evidence_sha256
        .or(result.failure_evidence_sha256)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let head_matches_terminal = head.status == status_from_outcome(result.outcome)
        && head.outcome == Some(result.outcome)
        && head.result_sha256 == result.response_evidence_sha256
        && head.settlement_evidence_sha256 == Some(terminal_evidence);
    // A quarantined worker result deliberately remains immutable after the
    // controller later proves that the fenced runtime is gone.  That recovery
    // settles the same turn with the independently retained cleanup/restart
    // proof, so the head no longer points at the original failure evidence.
    // The execution/turn binding below and the event-chain audit still bind
    // this recovered head to the one immutable terminal result.
    let head_matches_quarantine_recovery = result.outcome == ModelTurnOutcome::Quarantined
        && result.runtime_disposition == ModelRuntimeDisposition::Quarantined
        && head.status == ModelTurnStatus::Quarantined
        && head.outcome == Some(ModelTurnOutcome::Quarantined)
        && head.result_sha256.is_none()
        && head.settlement_evidence_sha256.is_some();
    if dispatch.turn_id != result.turn_id
        || dispatch.request_id != result.request_id
        || request.turn_id != result.turn_id
        || request.context_sha256 != dispatch.model_request_sha256
        || result.completed_at_ms < dispatch.dispatched_at_ms
        || !(head.status == ModelTurnStatus::Running
            || head_matches_terminal
            || head_matches_quarantine_recovery)
        || head.permit_generation.is_none()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if head_matches_quarantine_recovery {
        evidence_store.verify(
            head.settlement_evidence_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?,
        )?;
    }
    let draft = ModelTurnTerminalResultDraft {
        execution_id: result.execution_id,
        turn_id: result.turn_id,
        request_id: result.request_id,
        outcome: result.outcome,
        response_evidence_sha256: result.response_evidence_sha256,
        failure_evidence_sha256: result.failure_evidence_sha256,
        cleanup_evidence_sha256: result.cleanup_evidence_sha256,
        hosted_usage_evidence_sha256: result.hosted_usage_evidence_sha256,
        runtime_disposition: result.runtime_disposition,
        completed_at_ms: result.completed_at_ms,
    };
    validate_terminal_result_draft(&draft)?;
    verify_terminal_result_evidence(&draft, evidence_store)?;
    let hosted_usage = read_verified_hosted_terminal_usage(&dispatch, result, evidence_store)?;
    let finish_deadline_at_ms = head
        .finish_deadline_at_ms
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if (result.outcome == ModelTurnOutcome::TimedOut
        && result.completed_at_ms < finish_deadline_at_ms)
        || (!matches!(
            result.outcome,
            ModelTurnOutcome::TimedOut | ModelTurnOutcome::Quarantined
        ) && result.completed_at_ms > finish_deadline_at_ms)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    verify_terminal_response(result, &dispatch, hosted_usage.as_ref(), evidence_store)?;
    Ok(())
}

fn verify_terminal_response(
    result: &ModelTurnTerminalResult,
    dispatch: &ModelTurnDispatchBinding,
    hosted_usage: Option<&HostedModelUsageEvidence>,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(response_sha256) = result.response_evidence_sha256 else {
        return Ok(());
    };
    let response: ModelResponse = read_bound_json(evidence_store, response_sha256)?;
    let model_request: ModelRequest =
        read_bound_json(evidence_store, dispatch.model_request_sha256)?;
    let model_identity_sha256 = Sha256Digest::hash(checked_json(&response.model)?.as_bytes());
    let input_usage_matches = dispatch.exact_preflight.as_ref().map_or_else(
        || hosted_usage.is_some_and(|usage| usage.input_tokens == response.usage.input_tokens),
        |exact| exact.input_tokens == response.usage.input_tokens,
    );
    if response.request_id != result.request_id
        || model_identity_sha256 != dispatch.model_identity_sha256
        || !input_usage_matches
        || hosted_usage.is_some_and(|usage| usage.output_tokens != response.usage.output_tokens)
        || response.usage.output_tokens > u64::from(model_request.max_output_tokens)
        || matches!(
            response.finish_reason,
            local_ai_core::FinishReason::Cancelled | local_ai_core::FinishReason::RuntimeError
        )
        || response.message.role != local_ai_core::ModelRole::Assistant
        || response.incomplete_tool_calls.len() > 1
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if let Some(reasoning) = response.retained_reasoning_sha256 {
        evidence_store.verify(reasoning)?;
    }
    for part in &response.message.content {
        if let local_ai_core::ContentPart::Image {
            evidence_sha256, ..
        }
        | local_ai_core::ContentPart::Video {
            evidence_sha256, ..
        } = part
        {
            evidence_store.verify(*evidence_sha256)?;
        }
    }
    Ok(())
}

fn read_verified_hosted_terminal_usage(
    dispatch: &ModelTurnDispatchBinding,
    result: &ModelTurnTerminalResult,
    evidence_store: &EvidenceStore,
) -> Result<Option<HostedModelUsageEvidence>, MemoryStoreError> {
    let Some(admission) = dispatch.hosted_admission.as_ref() else {
        if result.hosted_usage_evidence_sha256.is_some() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        return Ok(None);
    };
    if (result.outcome == ModelTurnOutcome::Completed
        && result.hosted_usage_evidence_sha256.is_none())
        || (result.outcome == ModelTurnOutcome::Quarantined
            && result.hosted_usage_evidence_sha256.is_some())
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    result
        .hosted_usage_evidence_sha256
        .map(|digest| read_bound_json(evidence_store, digest))
        .transpose()?
        .map(|usage: HostedModelUsageEvidence| {
            verify_hosted_usage(&usage, admission, evidence_store)?;
            Ok::<_, MemoryStoreError>(usage)
        })
        .transpose()
}

fn validate_model_turn_preparation(
    preparation: &ModelTurnPreparation,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    validate_submission(&preparation.turn)?;
    let binding = &preparation.binding;
    let request = &preparation.turn.request;
    if !binding.idempotency_key.is_v7()
        || binding.intent_sha256 == zero_digest()
        || !binding.node_id.is_v7()
        || !binding.request_id.is_v7()
        || !binding.session_id.is_v7()
        || binding.model_identity_sha256 == zero_digest()
        || binding.compiled_context_evidence_sha256 == zero_digest()
        || binding.compiled_context_integrity_sha256 == zero_digest()
        || binding.model_request_sha256 == zero_digest()
        || binding.catalog_receipt_sha256 == zero_digest()
        || binding.catalog_revision == 0
        || binding.catalog_integrity_sha256 == zero_digest()
        || binding.bound_at_ms < 0
        || binding.turn_id != request.turn_id
        || binding.task_id != request.task_id
        || binding.lane != request.lane
        || binding.plan_id != request.plan_id
        || binding.plan_revision != request.plan_revision
        || binding.plan_integrity_sha256 != request.plan_integrity_sha256
        || binding.model_identity_sha256 != request.model_profile_sha256
        || binding.model_request_sha256 != request.context_sha256
        || binding.bound_at_ms != request.queued_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("bound model turn"));
    }
    verify_model_turn_binding_evidence(&model_turn_binding(binding)?, evidence_store)
}

fn validate_nested_model_turn_preparation(
    preparation: &NestedModelTurnPreparation,
) -> Result<(), MemoryStoreError> {
    let binding = &preparation.binding;
    if !binding.parent_action_attempt_id.is_v7()
        || preparation.turn.binding.conversation.is_some()
        || preparation.turn.binding.maintenance.is_some()
        || binding.child_ordinal == 0
        || binding.child_ordinal > MAX_NESTED_MODEL_TURNS_PER_ACTION
        || binding.operation_attempt == 0
        || binding.operation_attempt > MAX_NESTED_OPERATION_ATTEMPTS
        || !binding.turn_id.is_v7()
        || binding.bound_at_ms < 0
        || binding.turn_id != preparation.turn.binding.turn_id
        || binding.turn_id != preparation.turn.turn.request.turn_id
        || binding.bound_at_ms != preparation.turn.binding.bound_at_ms
        || binding.bound_at_ms != preparation.turn.turn.request.queued_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("nested model turn"));
    }
    Ok(())
}

fn verify_nested_model_turn_parent(
    connection: &Connection,
    binding: &NestedModelTurnBinding,
    turn: &ModelTurnPreparationReceipt,
    require_launched_head: bool,
) -> Result<(), MemoryStoreError> {
    let attempt = load_action_attempt(connection, binding.parent_action_attempt_id)?;
    let head = load_action_attempt_head(connection, binding.parent_action_attempt_id)?;
    let launch_at_ms = connection
        .query_row(
            "SELECT occurred_at_ms FROM action_attempt_events
             WHERE attempt_id = ?1 AND state = 'launched'",
            [binding.parent_action_attempt_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let runtime_ms = i64::try_from(turn.request.maximum_runtime_ms)
        .map_err(|_| MemoryStoreError::InvalidInput("nested model turn runtime"))?;
    let latest_finish_at_ms = turn
        .request
        .must_start_by_ms
        .checked_add(runtime_ms)
        .ok_or(MemoryStoreError::InvalidInput("nested model turn deadline"))?;
    if !matches!(
        attempt.tool_name.as_str(),
        "research.select" | "research_web"
    ) || turn.binding.maintenance.is_some()
        || turn.binding.conversation.is_some()
        || (require_launched_head && head.state != ActionAttemptState::Launched)
        || (!require_launched_head && head.state == ActionAttemptState::Prepared)
        || binding.turn_id != turn.binding.turn_id
        || binding.turn_id != turn.request.turn_id
        || binding.bound_at_ms != turn.binding.bound_at_ms
        || binding.bound_at_ms != turn.request.queued_at_ms
        || binding.bound_at_ms < launch_at_ms
        || binding.bound_at_ms > attempt.hard_deadline_at_ms
        || latest_finish_at_ms > attempt.hard_deadline_at_ms
        || attempt.task_id != turn.request.task_id
        || attempt.lane != turn.request.lane
        || attempt.worker_id != turn.request.worker_id
        || attempt.lease_id != turn.request.lease_id
        || attempt.lease_generation != turn.request.lease_generation
        || attempt.plan_id != turn.binding.plan_id
        || attempt.plan_id != turn.request.plan_id
        || attempt.plan_revision != turn.binding.plan_revision
        || attempt.plan_revision != turn.request.plan_revision
        || attempt.plan_integrity_sha256 != turn.binding.plan_integrity_sha256
        || attempt.plan_integrity_sha256 != turn.request.plan_integrity_sha256
        || attempt.node_id != turn.binding.node_id
        || attempt.checkpoint_id != turn.request.checkpoint_id
        || attempt.checkpoint_sha256 != turn.request.checkpoint_sha256
        || attempt.catalog_revision != turn.binding.catalog_revision
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_model_turn_binding_evidence(
    binding: &ModelTurnBinding,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    conversation::validate_binding(binding)?;
    let compiled: CompiledRoleSeparatedContext =
        read_bound_json(evidence_store, binding.compiled_context_evidence_sha256)?;
    verify_compiled_role_separated_context(&compiled)
        .map_err(|_| MemoryStoreError::InvalidInput("compiled model context"))?;
    let request: ModelRequest = read_bound_json(evidence_store, binding.model_request_sha256)?;
    maintenance::verify_evidence(binding, &request, evidence_store)?;
    let identity: ModelIdentity = read_bound_json(evidence_store, binding.model_identity_sha256)?;
    identity
        .validate()
        .map_err(|_| MemoryStoreError::InvalidInput("model identity"))?;
    evidence_store.verify(binding.catalog_receipt_sha256)?;
    let valid_local_identity = matches!(
        identity.locality,
        Locality::SameProcess | Locality::SameMachine
    ) && identity.egress_policy == EgressPolicy::Offline;
    let valid_hosted_identity = identity.locality == Locality::Remote
        && matches!(
            identity.egress_policy,
            EgressPolicy::OwnerAuthorizedSession | EgressPolicy::OwnerAuthorizedPersistent
        );
    if !(valid_local_identity || valid_hosted_identity)
        || compiled.integrity_sha256 != binding.compiled_context_integrity_sha256
        || request.request_id != binding.request_id
        || request.session_id != binding.session_id
        || request.messages != compiled.messages
        || request.context_budget_tokens != compiled.context_window_tokens
        || request.max_output_tokens != compiled.reserved_output_tokens
        || request.max_output_tokens == 0
        || request.context_budget_tokens == 0
        || matches!(
            (binding.lane, compiled.turn_kind),
            (
                WorkerLane::Foreground,
                ContextTurnKind::BackgroundContinuation
            )
        )
        || (binding.lane == WorkerLane::Background && compiled.turn_kind == ContextTurnKind::ForegroundOwner
            && binding.conversation.is_none())
        || request
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            != request.tools.len()
        || request
            .historical_tool_names
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .len()
            != request.historical_tool_names.len()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn read_bound_json<T: for<'de> Deserialize<'de>>(
    evidence_store: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<T, MemoryStoreError> {
    let receipt = evidence_store.verify(digest)?;
    let bytes =
        evidence_store.read_verified(digest, receipt.bytes, MAX_BOUND_MODEL_OBJECT_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn verify_bound_plan_node(
    transaction: &Transaction<'_>,
    binding: &ModelTurnBindingDraft,
) -> Result<(), MemoryStoreError> {
    let exists = transaction
        .query_row(
            "SELECT 1 FROM plan_nodes
             WHERE plan_id = ?1 AND plan_revision = ?2 AND node_id = ?3",
            params![
                binding.plan_id.to_string(),
                u64_to_i64(binding.plan_revision)?,
                binding.node_id.to_string(),
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_binding_request(
    binding: &ModelTurnBinding,
    request: &ModelTurnRequest,
) -> Result<(), MemoryStoreError> {
    if binding.turn_id != request.turn_id
        || binding.task_id != request.task_id
        || binding.lane != request.lane
        || binding.plan_id != request.plan_id
        || binding.plan_revision != request.plan_revision
        || binding.plan_integrity_sha256 != request.plan_integrity_sha256
        || binding.model_identity_sha256 != request.model_profile_sha256
        || binding.model_request_sha256 != request.context_sha256
        || binding.bound_at_ms != request.queued_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn insert_model_turn_binding(
    transaction: &Transaction<'_>,
    binding: &ModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_bindings(
            idempotency_key, turn_id, task_id, lane, plan_id, plan_revision,
            node_id, request_id, bound_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            binding.idempotency_key.to_string(),
            binding.turn_id.to_string(),
            binding.task_id.to_string(),
            encode_lane(binding.lane),
            binding.plan_id.to_string(),
            u64_to_i64(binding.plan_revision)?,
            binding.node_id.to_string(),
            binding.request_id.to_string(),
            binding.bound_at_ms,
            checked_json(binding)?,
            binding.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_nested_model_turn_binding(
    transaction: &Transaction<'_>,
    binding: &NestedModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO nested_model_turn_bindings(
            parent_action_attempt_id, child_ordinal, operation,
            operation_attempt, turn_id, bound_at_ms, record_json,
            integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            binding.parent_action_attempt_id.to_string(),
            i64::from(binding.child_ordinal),
            encode_model_invocation_kind(binding.operation),
            i64::from(binding.operation_attempt),
            binding.turn_id.to_string(),
            binding.bound_at_ms,
            checked_json(binding)?,
            binding.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_nested_model_turn_binding_optional(
    connection: &Connection,
    parent_action_attempt_id: ActionAttemptId,
    child_ordinal: u32,
) -> Result<Option<NestedModelTurnBinding>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM nested_model_turn_bindings
             WHERE parent_action_attempt_id = ?1 AND child_ordinal = ?2",
            params![
                parent_action_attempt_id.to_string(),
                i64::from(child_ordinal),
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &NestedModelTurnBinding| {
                record.parent_action_attempt_id == parent_action_attempt_id
                    && record.child_ordinal == child_ordinal
            })
        })
        .transpose()
}

fn load_model_turn_binding_optional(
    connection: &Connection,
    idempotency_key: IdempotencyKey,
) -> Result<Option<ModelTurnBinding>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_bindings
             WHERE idempotency_key = ?1",
            [idempotency_key.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnBinding| {
                record.idempotency_key == idempotency_key
            })
        })
        .transpose()
}

pub(crate) fn load_model_turn_binding_by_turn_optional(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<Option<ModelTurnBinding>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_bindings
             WHERE turn_id = ?1",
            [turn_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnBinding| {
                record.turn_id == turn_id
            })
        })
        .transpose()
}

fn insert_model_turn_dispatch_binding(
    transaction: &Transaction<'_>,
    binding: &ModelTurnDispatchBinding,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_dispatch_bindings(
            execution_id, turn_id, dispatch_event_id, request_id,
            dispatched_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            binding.execution_id.to_string(),
            binding.turn_id.to_string(),
            binding.dispatch_event_id.to_string(),
            binding.request_id.to_string(),
            binding.dispatched_at_ms,
            checked_json(binding)?,
            binding.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_model_turn_dispatch_binding_by_turn_optional(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<Option<ModelTurnDispatchBinding>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_dispatch_bindings
             WHERE turn_id = ?1",
            [turn_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnDispatchBinding| {
                record.turn_id == turn_id
            })
        })
        .transpose()
}

fn load_model_turn_dispatch_binding_by_execution(
    connection: &Connection,
    execution_id: JobId,
) -> Result<ModelTurnDispatchBinding, MemoryStoreError> {
    let (json, digest) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_dispatch_bindings
             WHERE execution_id = ?1",
            [execution_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    decode_record(&json, &digest, |record: &ModelTurnDispatchBinding| {
        record.execution_id == execution_id
    })
}

fn insert_model_turn_terminal_result(
    transaction: &Transaction<'_>,
    result: &ModelTurnTerminalResult,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_terminal_results(
            execution_id, turn_id, request_id, outcome, completed_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            result.execution_id.to_string(),
            result.turn_id.to_string(),
            result.request_id.to_string(),
            encode_outcome(result.outcome),
            result.completed_at_ms,
            checked_json(result)?,
            result.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_model_turn_terminal_result_optional(
    connection: &Connection,
    execution_id: JobId,
) -> Result<Option<ModelTurnTerminalResult>, MemoryStoreError> {
    let stored = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_terminal_results
             WHERE execution_id = ?1",
            [execution_id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnTerminalResult| {
                record.execution_id == execution_id
            })
        })
        .transpose()
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

fn verify_request_worker_pin(
    connection: &Connection,
    request: &ModelTurnRequest,
    observed_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let head = load_worker_lease_head_optional(connection, request.task_id, request.lane)?
        .ok_or(MemoryStoreError::NotFound)?;
    if head.status != WorkerLeaseStatus::Active
        || head.worker_id != request.worker_id
        || head.lease_id != request.lease_id
        || head.generation != request.lease_generation
        || head.plan_id != request.plan_id
        || head.plan_revision != request.plan_revision
        || head.plan_integrity_sha256 != request.plan_integrity_sha256
        || head.last_checkpoint_id != request.checkpoint_id
        || head.last_checkpoint_sha256 != request.checkpoint_sha256
        || observed_at_ms < request.queued_at_ms
        || observed_at_ms >= head.expires_at_ms
        || observed_at_ms
            .checked_add(
                i64::try_from(request.maximum_runtime_ms)
                    .map_err(|_| MemoryStoreError::InvalidInput("model turn maximum runtime"))?,
            )
            .is_none_or(|finish| finish > head.hard_deadline_at_ms)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_head_plan_is_current(connection, &head)
}

#[allow(clippy::too_many_arguments)] // Exact immutable event fields are explicit.
fn build_model_turn_event(
    event_id: EventId,
    turn_id: ModelTurnId,
    event_kind: ModelTurnEventKind,
    prior_status: Option<ModelTurnStatus>,
    status: ModelTurnStatus,
    permit_generation: Option<u64>,
    permit_transition_count: Option<u64>,
    event_count: u64,
    occurred_at_ms: i64,
    dispatched_at_ms: Option<i64>,
    finish_deadline_at_ms: Option<i64>,
    outcome: Option<ModelTurnOutcome>,
    result_sha256: Option<Sha256Digest>,
    settlement_evidence_sha256: Option<Sha256Digest>,
    rationale: &str,
) -> Result<ModelTurnEvent, MemoryStoreError> {
    let mut event = ModelTurnEvent {
        event_id,
        turn_id,
        event_kind,
        prior_status,
        status,
        permit_generation,
        permit_transition_count,
        event_count,
        occurred_at_ms,
        dispatched_at_ms,
        finish_deadline_at_ms,
        outcome,
        result_sha256,
        settlement_evidence_sha256,
        rationale: rationale.into(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn model_turn_head_from_event(event: &ModelTurnEvent) -> Result<ModelTurnHead, MemoryStoreError> {
    let mut head = ModelTurnHead {
        turn_id: event.turn_id,
        status: event.status,
        permit_generation: event.permit_generation,
        event_count: event.event_count,
        dispatched_at_ms: event.dispatched_at_ms,
        finish_deadline_at_ms: event.finish_deadline_at_ms,
        outcome: event.outcome,
        result_sha256: event.result_sha256,
        settlement_evidence_sha256: event.settlement_evidence_sha256,
        last_event_id: event.event_id,
        updated_at_ms: event.occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_record(&head)?;
    Ok(head)
}

fn model_permit_from_dispatch(
    event: &ModelTurnEvent,
    transition_count: u64,
) -> Result<ModelPermitHead, MemoryStoreError> {
    let mut permit = ModelPermitHead {
        generation: event
            .permit_generation
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
        current_turn_id: Some(event.turn_id),
        transition_count,
        updated_at_ms: event.occurred_at_ms,
        last_event_id: event.event_id,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    permit.integrity_sha256 = digest_record(&permit)?;
    Ok(permit)
}

fn permit_head_from_dispatch_event(
    event: &ModelTurnEvent,
) -> Result<ModelPermitHead, MemoryStoreError> {
    model_permit_from_dispatch(
        event,
        event
            .permit_transition_count
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )
}

fn model_permit_from_settlement(
    prior: &ModelPermitHead,
    event: &ModelTurnEvent,
) -> Result<ModelPermitHead, MemoryStoreError> {
    let mut permit = ModelPermitHead {
        generation: prior.generation,
        current_turn_id: None,
        transition_count: event
            .permit_transition_count
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
        updated_at_ms: event.occurred_at_ms,
        last_event_id: event.event_id,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    permit.integrity_sha256 = digest_record(&permit)?;
    Ok(permit)
}

fn permit_head_from_settlement_event(
    event: &ModelTurnEvent,
) -> Result<Option<ModelPermitHead>, MemoryStoreError> {
    match (event.permit_generation, event.permit_transition_count) {
        (None, None) => Ok(None),
        (Some(generation), Some(transition_count)) => {
            let mut permit = ModelPermitHead {
                generation,
                current_turn_id: None,
                transition_count,
                updated_at_ms: event.occurred_at_ms,
                last_event_id: event.event_id,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
            permit.integrity_sha256 = digest_record(&permit)?;
            Ok(Some(permit))
        }
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn verify_available_permit(
    permit: Option<&ModelPermitHead>,
    dispatch: &ModelTurnDispatch,
) -> Result<(), MemoryStoreError> {
    match permit {
        None if dispatch.expected_permit_generation == 0
            && dispatch.expected_permit_transition_count == 0 =>
        {
            Ok(())
        }
        Some(head)
            if head.current_turn_id.is_none()
                && head.generation == dispatch.expected_permit_generation
                && head.transition_count == dispatch.expected_permit_transition_count
                && dispatch.occurred_at_ms >= head.updated_at_ms =>
        {
            Ok(())
        }
        _ => Err(MemoryStoreError::StaleRevision),
    }
}

const fn status_from_outcome(outcome: ModelTurnOutcome) -> ModelTurnStatus {
    match outcome {
        ModelTurnOutcome::Completed => ModelTurnStatus::Completed,
        ModelTurnOutcome::Failed => ModelTurnStatus::Failed,
        ModelTurnOutcome::Cancelled => ModelTurnStatus::Cancelled,
        ModelTurnOutcome::TimedOut => ModelTurnStatus::TimedOut,
        ModelTurnOutcome::Quarantined => ModelTurnStatus::Quarantined,
    }
}

fn queued_event_matches(event: &ModelTurnEvent, submission: &ModelTurnSubmission) -> bool {
    event.event_id == submission.event_id
        && event.turn_id == submission.request.turn_id
        && event.event_kind == ModelTurnEventKind::Queued
        && event.status == ModelTurnStatus::Queued
        && event.event_count == 1
        && event.occurred_at_ms == submission.request.queued_at_ms
}

fn dispatch_event_matches(event: &ModelTurnEvent, dispatch: &ModelTurnDispatch) -> bool {
    event.event_id == dispatch.event_id
        && event.turn_id == dispatch.turn_id
        && event.event_kind == ModelTurnEventKind::Dispatched
        && event.status == ModelTurnStatus::Running
        && event.permit_generation == dispatch.expected_permit_generation.checked_add(1)
        && event.permit_transition_count == dispatch.expected_permit_transition_count.checked_add(1)
        && event.event_count == 2
        && event.occurred_at_ms == dispatch.occurred_at_ms
}

fn settlement_event_matches(event: &ModelTurnEvent, settlement: &ModelTurnSettlement) -> bool {
    event.event_id == settlement.event_id
        && event.turn_id == settlement.turn_id
        && event.event_kind == ModelTurnEventKind::Settled
        && event.status == status_from_outcome(settlement.outcome)
        && event.permit_generation == settlement.expected_permit_generation
        && event.permit_transition_count
            == settlement
                .expected_permit_transition_count
                .and_then(|value| value.checked_add(1))
        && event.event_count == settlement.expected_event_count + 1
        && event.occurred_at_ms == settlement.occurred_at_ms
        && event.outcome == Some(settlement.outcome)
        && event.result_sha256 == settlement.result_sha256
        && event.settlement_evidence_sha256 == Some(settlement.settlement_evidence_sha256)
        && event.rationale == settlement.rationale
}

fn insert_model_turn_request(
    transaction: &Transaction<'_>,
    request: &ModelTurnRequest,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_requests(
            turn_id, task_id, lane, worker_id, lease_id, lease_generation,
            plan_id, plan_revision, priority, queued_at_ms, must_start_by_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            request.turn_id.to_string(),
            request.task_id.to_string(),
            encode_lane(request.lane),
            request.worker_id.to_string(),
            request.lease_id.to_string(),
            u64_to_i64(request.lease_generation)?,
            request.plan_id.to_string(),
            u64_to_i64(request.plan_revision)?,
            encode_priority(request.priority),
            request.queued_at_ms,
            request.must_start_by_ms,
            checked_json(request)?,
            request.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_model_turn_request_optional(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<Option<ModelTurnRequest>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_requests WHERE turn_id = ?1",
            [turn_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnRequest| {
                record.turn_id == turn_id
            })
        })
        .transpose()
}

pub(crate) fn load_model_turn_request(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<ModelTurnRequest, MemoryStoreError> {
    load_model_turn_request_optional(connection, turn_id)?.ok_or(MemoryStoreError::NotFound)
}

fn insert_model_turn_event(
    transaction: &Transaction<'_>,
    event: &ModelTurnEvent,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_events(
            event_id, turn_id, event_kind, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event.event_id.to_string(),
            event.turn_id.to_string(),
            encode_turn_event_kind(event.event_kind),
            event.occurred_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_model_turn_event_optional(
    connection: &Connection,
    event_id: EventId,
) -> Result<Option<ModelTurnEvent>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_events WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ModelTurnEvent| {
                record.event_id == event_id
            })
        })
        .transpose()
}

fn load_model_turn_event(
    connection: &Connection,
    event_id: EventId,
) -> Result<ModelTurnEvent, MemoryStoreError> {
    load_model_turn_event_optional(connection, event_id)?.ok_or(MemoryStoreError::NotFound)
}

fn insert_model_turn_head(
    transaction: &Transaction<'_>,
    head: &ModelTurnHead,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO model_turn_heads(
            turn_id, status, event_count, last_event_id, updated_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            head.turn_id.to_string(),
            encode_turn_status(head.status),
            u64_to_i64(head.event_count)?,
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn replace_model_turn_head(
    transaction: &Transaction<'_>,
    prior: &ModelTurnHead,
    head: &ModelTurnHead,
) -> Result<(), MemoryStoreError> {
    let changed = transaction.execute(
        "UPDATE model_turn_heads SET status = ?2, event_count = ?3,
            last_event_id = ?4, updated_at_ms = ?5, record_json = ?6,
            integrity_sha256 = ?7
         WHERE turn_id = ?1 AND event_count = ?8 AND integrity_sha256 = ?9",
        params![
            head.turn_id.to_string(),
            encode_turn_status(head.status),
            u64_to_i64(head.event_count)?,
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
            u64_to_i64(prior.event_count)?,
            prior.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

pub(crate) fn load_model_turn_head(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<ModelTurnHead, MemoryStoreError> {
    let (json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_turn_heads WHERE turn_id = ?1",
            [turn_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    decode_record(&json, &digest, |record: &ModelTurnHead| {
        record.turn_id == turn_id
    })
}

fn next_queued_turn_id(connection: &Connection) -> Result<Option<ModelTurnId>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT r.turn_id FROM model_turn_requests r
             JOIN model_turn_heads h ON h.turn_id = r.turn_id
             WHERE h.status = 'queued'
             ORDER BY CASE r.priority WHEN 'foreground' THEN 0 ELSE 1 END,
                      r.queued_at_ms, r.turn_id
             LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|value| parse_model_turn_id(&value))
        .transpose()
}

fn load_model_permit_head_optional(
    connection: &Connection,
) -> Result<Option<ModelPermitHead>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM model_permit_head WHERE permit_key = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| decode_record(&json, &digest, |_| true))
        .transpose()
}

fn load_model_permit_head(connection: &Connection) -> Result<ModelPermitHead, MemoryStoreError> {
    load_model_permit_head_optional(connection)?.ok_or(MemoryStoreError::NotFound)
}

fn replace_model_permit_head(
    transaction: &Transaction<'_>,
    prior: Option<&ModelPermitHead>,
    head: &ModelPermitHead,
) -> Result<(), MemoryStoreError> {
    let changed = if let Some(prior) = prior {
        transaction.execute(
            "UPDATE model_permit_head SET generation = ?1, current_turn_id = ?2,
                transition_count = ?3, updated_at_ms = ?4, last_event_id = ?5,
                record_json = ?6, integrity_sha256 = ?7
             WHERE permit_key = 1 AND transition_count = ?8 AND integrity_sha256 = ?9",
            params![
                u64_to_i64(head.generation)?,
                head.current_turn_id.map(|value| value.to_string()),
                u64_to_i64(head.transition_count)?,
                head.updated_at_ms,
                head.last_event_id.to_string(),
                checked_json(head)?,
                head.integrity_sha256.as_bytes().as_slice(),
                u64_to_i64(prior.transition_count)?,
                prior.integrity_sha256.as_bytes().as_slice(),
            ],
        )?
    } else {
        transaction.execute(
            "INSERT INTO model_permit_head(
                permit_key, generation, current_turn_id, transition_count,
                updated_at_ms, last_event_id, record_json, integrity_sha256
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                u64_to_i64(head.generation)?,
                head.current_turn_id.map(|value| value.to_string()),
                u64_to_i64(head.transition_count)?,
                head.updated_at_ms,
                head.last_event_id.to_string(),
                checked_json(head)?,
                head.integrity_sha256.as_bytes().as_slice(),
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn insert_settlement_notification(
    transaction: &Transaction<'_>,
    request: &ModelTurnRequest,
    notification_id: NotificationId,
    source_event: &ModelTurnEvent,
) -> Result<NotificationEnvelope, MemoryStoreError> {
    let owner_id = owner_for_task(transaction, request.task_id)?;
    let outcome = source_event
        .outcome
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let (kind, severity) = match outcome {
        ModelTurnOutcome::Completed => (NotificationKind::WorkSettled, NotificationSeverity::Info),
        ModelTurnOutcome::Cancelled => (
            NotificationKind::WorkCancelled,
            NotificationSeverity::Warning,
        ),
        ModelTurnOutcome::Failed | ModelTurnOutcome::TimedOut | ModelTurnOutcome::Quarantined => {
            (NotificationKind::WorkFailed, NotificationSeverity::Error)
        }
    };
    let mut event = NotificationEvent {
        notification_id,
        owner_id,
        kind,
        severity,
        source_event_id: source_event.event_id,
        subject_type: "model_turn".into(),
        subject_id: request.turn_id.to_string(),
        created_at_ms: source_event.occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    event.integrity_sha256 = digest_record(&event)?;
    let sequence: i64 = transaction.query_row(
        "INSERT INTO notification_events(
            notification_id, owner_id, event_kind, severity, source_event_id,
            subject_type, subject_id, created_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         RETURNING notification_seq",
        params![
            event.notification_id.to_string(),
            event.owner_id.to_string(),
            encode_notification_kind(event.kind),
            encode_notification_severity(event.severity),
            event.source_event_id.to_string(),
            event.subject_type,
            event.subject_id,
            event.created_at_ms,
            checked_json(&event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
        |row| row.get(0),
    )?;
    Ok(NotificationEnvelope {
        notification_seq: i64_to_u64(sequence)?,
        event,
    })
}

fn load_notification_by_id(
    connection: &Connection,
    notification_id: NotificationId,
) -> Result<NotificationEnvelope, MemoryStoreError> {
    let (sequence, json, digest): (i64, String, Vec<u8>) = connection
        .query_row(
            "SELECT notification_seq, record_json, integrity_sha256
             FROM notification_events WHERE notification_id = ?1",
            [notification_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let event = decode_record(&json, &digest, |record: &NotificationEvent| {
        record.notification_id == notification_id
    })?;
    Ok(NotificationEnvelope {
        notification_seq: i64_to_u64(sequence)?,
        event,
    })
}

fn decode_notification_row(
    row: &rusqlite::Row<'_>,
    owner_id: OwnerId,
) -> Result<NotificationEnvelope, MemoryStoreError> {
    let sequence = i64_to_u64(row.get(0)?)?;
    let json: String = row.get(1)?;
    let digest: Vec<u8> = row.get(2)?;
    let event = decode_record(&json, &digest, |record: &NotificationEvent| {
        record.owner_id == owner_id
    })?;
    Ok(NotificationEnvelope {
        notification_seq: sequence,
        event,
    })
}

fn owner_for_task(connection: &Connection, task_id: TaskId) -> Result<OwnerId, MemoryStoreError> {
    let owner: String = connection
        .query_row(
            "SELECT g.owner_id FROM active_goal_heads a
             JOIN durable_goals g ON g.goal_id = a.goal_id
             WHERE a.task_id = ?1",
            [task_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    parse_owner_id(&owner)
}

fn notification_ack_event(
    acknowledgement: &NotificationAcknowledgement,
) -> Result<NotificationAckEvent, MemoryStoreError> {
    let mut event = NotificationAckEvent {
        event_id: acknowledgement.event_id,
        owner_id: acknowledgement.owner_id,
        consumer_id: acknowledgement.consumer_id.clone(),
        prior_notification_seq: acknowledgement.expected_notification_seq,
        notification_seq: acknowledgement.notification_seq,
        occurred_at_ms: acknowledgement.occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn notification_delivery_head_from_event(
    event: &NotificationAckEvent,
) -> Result<NotificationDeliveryHead, MemoryStoreError> {
    let mut head = NotificationDeliveryHead {
        owner_id: event.owner_id,
        consumer_id: event.consumer_id.clone(),
        notification_seq: event.notification_seq,
        updated_at_ms: event.occurred_at_ms,
        last_event_id: event.event_id,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_record(&head)?;
    Ok(head)
}

fn insert_notification_ack_event(
    transaction: &Transaction<'_>,
    event: &NotificationAckEvent,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO notification_ack_events(
            event_id, owner_id, consumer_id, prior_notification_seq,
            notification_seq, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.event_id.to_string(),
            event.owner_id.to_string(),
            event.consumer_id,
            u64_to_i64(event.prior_notification_seq)?,
            u64_to_i64(event.notification_seq)?,
            event.occurred_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_notification_ack_event_optional(
    connection: &Connection,
    event_id: EventId,
) -> Result<Option<NotificationAckEvent>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM notification_ack_events
             WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &NotificationAckEvent| {
                record.event_id == event_id
            })
        })
        .transpose()
}

fn replace_notification_delivery_head(
    transaction: &Transaction<'_>,
    expected_sequence: u64,
    head: &NotificationDeliveryHead,
) -> Result<(), MemoryStoreError> {
    let changed = if expected_sequence == 0 {
        transaction.execute(
            "INSERT INTO notification_delivery_heads(
                owner_id, consumer_id, notification_seq, updated_at_ms,
                last_event_id, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                head.owner_id.to_string(),
                head.consumer_id,
                u64_to_i64(head.notification_seq)?,
                head.updated_at_ms,
                head.last_event_id.to_string(),
                checked_json(head)?,
                head.integrity_sha256.as_bytes().as_slice(),
            ],
        )?
    } else {
        transaction.execute(
            "UPDATE notification_delivery_heads SET notification_seq = ?3,
                updated_at_ms = ?4, last_event_id = ?5, record_json = ?6,
                integrity_sha256 = ?7
             WHERE owner_id = ?1 AND consumer_id = ?2 AND notification_seq = ?8",
            params![
                head.owner_id.to_string(),
                head.consumer_id,
                u64_to_i64(head.notification_seq)?,
                head.updated_at_ms,
                head.last_event_id.to_string(),
                checked_json(head)?,
                head.integrity_sha256.as_bytes().as_slice(),
                u64_to_i64(expected_sequence)?,
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn load_notification_delivery_head_optional(
    connection: &Connection,
    owner_id: OwnerId,
    consumer_id: &str,
) -> Result<Option<NotificationDeliveryHead>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM notification_delivery_heads
             WHERE owner_id = ?1 AND consumer_id = ?2",
            params![owner_id.to_string(), consumer_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &NotificationDeliveryHead| {
                record.owner_id == owner_id && record.consumer_id == consumer_id
            })
        })
        .transpose()
}

fn digest_record<T>(record: &T) -> Result<Sha256Digest, MemoryStoreError>
where
    T: Clone + Serialize + IntegrityField,
{
    let mut canonical = record.clone();
    canonical.clear_integrity();
    Ok(Sha256Digest::hash(checked_json(&canonical)?.as_bytes()))
}

trait IntegrityField {
    fn clear_integrity(&mut self);
    fn integrity(&self) -> Sha256Digest;
}

macro_rules! integrity_field {
    ($($type:ty),+ $(,)?) => {$(
        impl IntegrityField for $type {
            fn clear_integrity(&mut self) {
                self.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
            }

            fn integrity(&self) -> Sha256Digest {
                self.integrity_sha256
            }
        }
    )+};
}

integrity_field!(
    ModelTurnBinding,
    NestedModelTurnBinding,
    ModelTurnDispatchBinding,
    ModelTurnTerminalResult,
    ModelTurnRequest,
    ModelTurnEvent,
    ModelTurnHead,
    ModelPermitHead,
    NotificationEvent,
    NotificationAckEvent,
    NotificationDeliveryHead,
);

fn decode_record<T>(
    json: &str,
    digest: &[u8],
    identity: impl FnOnce(&T) -> bool,
) -> Result<T, MemoryStoreError>
where
    T: Clone + for<'de> Deserialize<'de> + Serialize + IntegrityField,
{
    let record: T = serde_json::from_str(json)?;
    let stored = decode_digest(digest)?;
    if !identity(&record) || record.integrity() != stored || digest_record(&record)? != stored {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > 4 * 1024 * 1024 {
        return Err(MemoryStoreError::InvalidInput("scheduler record size"));
    }
    Ok(json)
}

fn validate_text(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > MAX_RATIONALE_BYTES
        || value.contains('\0')
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_consumer_id(value: &str) -> Result<(), MemoryStoreError> {
    if value.is_empty()
        || value.len() > MAX_CONSUMER_BYTES
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
    {
        return Err(MemoryStoreError::InvalidInput("notification consumer"));
    }
    Ok(())
}

fn parse_model_turn_id(value: &str) -> Result<ModelTurnId, MemoryStoreError> {
    parse_uuid(value, ModelTurnId::from_uuid, "model turn ID")
}

fn parse_owner_id(value: &str) -> Result<OwnerId, MemoryStoreError> {
    parse_uuid(value, OwnerId::from_uuid, "owner ID")
}

fn parse_uuid<T>(
    value: &str,
    constructor: impl FnOnce(uuid::Uuid) -> T,
    name: &'static str,
) -> Result<T, MemoryStoreError> {
    let uuid =
        uuid::Uuid::parse_str(value).map_err(|_| MemoryStoreError::InvalidStoredValue(name))?;
    if uuid.get_version() != Some(uuid::Version::SortRand) {
        return Err(MemoryStoreError::InvalidStoredValue(name));
    }
    Ok(constructor(uuid))
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn u64_to_i64(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("integer overflow"))
}

fn i64_to_u64(value: i64) -> Result<u64, MemoryStoreError> {
    u64::try_from(value).map_err(|_| MemoryStoreError::InvalidStoredValue("integer"))
}

const fn encode_lane(lane: WorkerLane) -> &'static str {
    match lane {
        WorkerLane::Foreground => "foreground",
        WorkerLane::Background => "background",
    }
}

const fn encode_priority(priority: ModelTurnPriority) -> &'static str {
    match priority {
        ModelTurnPriority::Foreground => "foreground",
        ModelTurnPriority::Background => "background",
    }
}

const fn encode_model_invocation_kind(kind: ModelInvocationKind) -> &'static str {
    match kind {
        ModelInvocationKind::ResearchPlan => "research_plan",
        ModelInvocationKind::ResearchRefine => "research_refine",
        ModelInvocationKind::ResearchCoveragePlan => "research_coverage_plan",
        ModelInvocationKind::ResearchCoverageAssess => "research_coverage_assess",
        ModelInvocationKind::ResearchScout => "research_scout",
        ModelInvocationKind::ResearchSynthesize => "research_synthesize",
        ModelInvocationKind::ResearchAssess => "research_assess",
        ModelInvocationKind::ResearchGroup => "research_group",
    }
}

const fn encode_turn_event_kind(kind: ModelTurnEventKind) -> &'static str {
    match kind {
        ModelTurnEventKind::Queued => "queued",
        ModelTurnEventKind::Dispatched => "dispatched",
        ModelTurnEventKind::Settled => "settled",
    }
}

const fn encode_turn_status(status: ModelTurnStatus) -> &'static str {
    match status {
        ModelTurnStatus::Queued => "queued",
        ModelTurnStatus::Running => "running",
        ModelTurnStatus::Completed => "completed",
        ModelTurnStatus::Failed => "failed",
        ModelTurnStatus::Cancelled => "cancelled",
        ModelTurnStatus::TimedOut => "timed_out",
        ModelTurnStatus::Quarantined => "quarantined",
    }
}

const fn encode_outcome(outcome: ModelTurnOutcome) -> &'static str {
    match outcome {
        ModelTurnOutcome::Completed => "completed",
        ModelTurnOutcome::Failed => "failed",
        ModelTurnOutcome::Cancelled => "cancelled",
        ModelTurnOutcome::TimedOut => "timed_out",
        ModelTurnOutcome::Quarantined => "quarantined",
    }
}

const fn encode_notification_kind(kind: NotificationKind) -> &'static str {
    match kind {
        NotificationKind::WorkSettled => "work_settled",
        NotificationKind::WorkFailed => "work_failed",
        NotificationKind::WorkCancelled => "work_cancelled",
        NotificationKind::ApprovalRequired => "approval_required",
        NotificationKind::ResourcePressure => "resource_pressure",
        NotificationKind::WorkerLost => "worker_lost",
        NotificationKind::WorkerRecovered => "worker_recovered",
    }
}

const fn encode_notification_severity(severity: NotificationSeverity) -> &'static str {
    match severity {
        NotificationSeverity::Info => "info",
        NotificationSeverity::Warning => "warning",
        NotificationSeverity::Error => "error",
        NotificationSeverity::Critical => "critical",
    }
}

pub(crate) fn audit_scheduler(
    store: &MemoryStore,
    evidence_store: &EvidenceStore,
) -> Result<SchedulerIntegrityCounts, MemoryStoreError> {
    let connection = &store.connection;
    let requests = audit_turn_requests(connection)?;
    let turn_bindings = audit_turn_bindings(connection, evidence_store, &requests)?;
    let nested_turn_bindings = audit_nested_turn_bindings(connection, &requests)?;
    let (events, ordered_events, turn_events) = audit_turn_events(connection, evidence_store)?;
    let turn_dispatch_bindings =
        audit_turn_dispatch_bindings(connection, evidence_store, &requests, &events, &turn_events)?;
    let turn_terminal_results =
        audit_turn_terminal_results(connection, evidence_store, &turn_events)?;
    if requests.len() != turn_events.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (turn_id, chain) in &turn_events {
        let request = requests
            .get(turn_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        audit_turn_event_chain(request, chain)?;
    }
    let turn_heads = audit_turn_heads(connection, &turn_events)?;
    let permit_heads = audit_model_permit(connection, &ordered_events)?;
    let notifications = audit_notifications(connection, &events)?;
    let (notification_ack_events, notification_delivery_heads) =
        audit_notification_acknowledgements(connection, &notifications)?;
    Ok(SchedulerIntegrityCounts {
        turn_bindings,
        nested_turn_bindings,
        turn_dispatch_bindings,
        turn_terminal_results,
        turn_requests: requests.len(),
        turn_events: events.len(),
        turn_heads,
        permit_heads,
        notification_events: notifications.len(),
        notification_ack_events,
        notification_delivery_heads,
    })
}

fn audit_nested_turn_bindings(
    connection: &Connection,
    requests: &BTreeMap<ModelTurnId, ModelTurnRequest>,
) -> Result<usize, MemoryStoreError> {
    let mut count = 0_usize;
    let mut statement = connection.prepare(
        "SELECT parent_action_attempt_id, child_ordinal, operation,
                operation_attempt, turn_id, bound_at_ms, record_json,
                integrity_sha256
         FROM nested_model_turn_bindings
         ORDER BY parent_action_attempt_id, child_ordinal",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let binding: NestedModelTurnBinding = decode_record(
            &row.get::<_, String>(6)?,
            &row.get::<_, Vec<u8>>(7)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != binding.parent_action_attempt_id.to_string()
            || i64_to_u64(row.get::<_, i64>(1)?)? != u64::from(binding.child_ordinal)
            || row.get::<_, String>(2)? != encode_model_invocation_kind(binding.operation)
            || i64_to_u64(row.get::<_, i64>(3)?)? != u64::from(binding.operation_attempt)
            || row.get::<_, String>(4)? != binding.turn_id.to_string()
            || row.get::<_, i64>(5)? != binding.bound_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let model_binding = load_model_turn_binding_by_turn_optional(connection, binding.turn_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let request = requests
            .get(&binding.turn_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?
            .clone();
        let head = load_model_turn_head(connection, binding.turn_id)?;
        verify_nested_model_turn_parent(
            connection,
            &binding,
            &ModelTurnPreparationReceipt {
                binding: model_binding,
                request,
                head,
            },
            false,
        )?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn audit_turn_terminal_results(
    connection: &Connection,
    evidence_store: &EvidenceStore,
    turn_events: &TurnChains,
) -> Result<usize, MemoryStoreError> {
    let mut terminal_turns = BTreeSet::new();
    let mut statement = connection.prepare(
        "SELECT execution_id, turn_id, request_id, outcome, completed_at_ms,
                record_json, integrity_sha256
         FROM model_turn_terminal_results ORDER BY execution_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let result: ModelTurnTerminalResult = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != result.execution_id.to_string()
            || row.get::<_, String>(1)? != result.turn_id.to_string()
            || row.get::<_, String>(2)? != result.request_id.to_string()
            || row.get::<_, String>(3)? != encode_outcome(result.outcome)
            || row.get::<_, i64>(4)? != result.completed_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        verify_terminal_result_binding(&result, connection, evidence_store)?;
        if !terminal_turns.insert(result.turn_id) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    let mut statement =
        connection.prepare("SELECT turn_id FROM model_turn_dispatch_bindings ORDER BY turn_id")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let turn_id = parse_model_turn_id(&row.get::<_, String>(0)?)?;
        let settled = turn_events.get(&turn_id).is_some_and(|chain| {
            chain
                .iter()
                .any(|event| event.event_kind == ModelTurnEventKind::Settled)
        });
        if settled && !terminal_turns.contains(&turn_id) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(terminal_turns.len())
}

fn audit_turn_dispatch_bindings(
    connection: &Connection,
    evidence_store: &EvidenceStore,
    requests: &BTreeMap<ModelTurnId, ModelTurnRequest>,
    events: &TurnEventMap,
    turn_events: &TurnChains,
) -> Result<usize, MemoryStoreError> {
    let mut bound_turns = BTreeSet::new();
    let mut statement = connection.prepare(
        "SELECT execution_id, turn_id, dispatch_event_id, request_id,
                dispatched_at_ms, record_json, integrity_sha256
         FROM model_turn_dispatch_bindings ORDER BY execution_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let binding: ModelTurnDispatchBinding = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != binding.execution_id.to_string()
            || row.get::<_, String>(1)? != binding.turn_id.to_string()
            || row.get::<_, String>(2)? != binding.dispatch_event_id.to_string()
            || row.get::<_, String>(3)? != binding.request_id.to_string()
            || row.get::<_, i64>(4)? != binding.dispatched_at_ms
            || !binding.execution_id.is_v7()
            || !binding.request_id.is_v7()
            || validate_dispatch_admission(
                binding.exact_preflight.as_ref(),
                binding.hosted_admission.as_ref(),
            )
            .is_err()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let request = requests
            .get(&binding.turn_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let input = load_model_turn_binding_by_turn_optional(connection, binding.turn_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_dispatch_binding_against_input(&binding, &input, evidence_store)?;
        verify_dispatch_binding_input(&binding, request, connection)?;
        if events.get(&binding.dispatch_event_id).is_none_or(|event| {
            event.turn_id != binding.turn_id
                || event.event_kind != ModelTurnEventKind::Dispatched
                || event.occurred_at_ms != binding.dispatched_at_ms
        }) || !bound_turns.insert(binding.turn_id)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    let input_bound_turns = collect_model_turn_binding_turns(connection)?;
    for turn_id in input_bound_turns {
        let was_dispatched = turn_events.get(&turn_id).is_some_and(|chain| {
            chain
                .iter()
                .any(|event| event.event_kind == ModelTurnEventKind::Dispatched)
        });
        if was_dispatched != bound_turns.contains(&turn_id) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(bound_turns.len())
}

fn collect_model_turn_binding_turns(
    connection: &Connection,
) -> Result<BTreeSet<ModelTurnId>, MemoryStoreError> {
    let mut statement =
        connection.prepare("SELECT turn_id FROM model_turn_bindings ORDER BY turn_id")?;
    statement
        .query_map([], |row| row.get::<_, String>(0))?
        .map(|value| parse_model_turn_id(&value?))
        .collect()
}

fn audit_turn_bindings(
    connection: &Connection,
    evidence_store: &EvidenceStore,
    requests: &BTreeMap<ModelTurnId, ModelTurnRequest>,
) -> Result<usize, MemoryStoreError> {
    let mut count = 0_usize;
    let mut statement = connection.prepare(
        "SELECT idempotency_key, turn_id, task_id, lane, plan_id, plan_revision,
                node_id, request_id, bound_at_ms, record_json, integrity_sha256
         FROM model_turn_bindings ORDER BY idempotency_key",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let binding: ModelTurnBinding = decode_record(
            &row.get::<_, String>(9)?,
            &row.get::<_, Vec<u8>>(10)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != binding.idempotency_key.to_string()
            || row.get::<_, String>(1)? != binding.turn_id.to_string()
            || row.get::<_, String>(2)? != binding.task_id.to_string()
            || row.get::<_, String>(3)? != encode_lane(binding.lane)
            || row.get::<_, String>(4)? != binding.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(5)?)? != binding.plan_revision
            || row.get::<_, String>(6)? != binding.node_id.to_string()
            || row.get::<_, String>(7)? != binding.request_id.to_string()
            || row.get::<_, i64>(8)? != binding.bound_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        verify_model_turn_binding_evidence(&binding, evidence_store)?;
        let request = requests
            .get(&binding.turn_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_binding_request(&binding, request)?;
        let head = load_model_turn_head(connection, binding.turn_id)?;
        conversation::verify_history(connection, &binding, &head, evidence_store)?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn audit_turn_requests(
    connection: &Connection,
) -> Result<BTreeMap<ModelTurnId, ModelTurnRequest>, MemoryStoreError> {
    let mut requests = BTreeMap::new();
    let mut statement = connection.prepare(
        "SELECT turn_id, task_id, lane, worker_id, lease_id, lease_generation,
                plan_id, plan_revision, priority, queued_at_ms, must_start_by_ms,
                record_json, integrity_sha256
         FROM model_turn_requests ORDER BY turn_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let request: ModelTurnRequest = decode_record(
            &row.get::<_, String>(11)?,
            &row.get::<_, Vec<u8>>(12)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != request.turn_id.to_string()
            || row.get::<_, String>(1)? != request.task_id.to_string()
            || row.get::<_, String>(2)? != encode_lane(request.lane)
            || row.get::<_, String>(3)? != request.worker_id.to_string()
            || row.get::<_, String>(4)? != request.lease_id.to_string()
            || i64_to_u64(row.get::<_, i64>(5)?)? != request.lease_generation
            || row.get::<_, String>(6)? != request.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(7)?)? != request.plan_revision
            || row.get::<_, String>(8)? != encode_priority(request.priority)
            || row.get::<_, i64>(9)? != request.queued_at_ms
            || row.get::<_, i64>(10)? != request.must_start_by_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_submission(&ModelTurnSubmission {
            event_id: EventId::new(),
            request: request_draft(&request),
        })?;
        let stored_plan: Vec<u8> = connection
            .query_row(
                "SELECT integrity_sha256 FROM plan_revisions
                 WHERE plan_id = ?1 AND revision = ?2",
                params![
                    request.plan_id.to_string(),
                    u64_to_i64(request.plan_revision)?,
                ],
                |plan_row| plan_row.get(0),
            )
            .optional()?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if decode_digest(&stored_plan)? != request.plan_integrity_sha256
            || requests.insert(request.turn_id, request).is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(requests)
}

fn request_draft(request: &ModelTurnRequest) -> ModelTurnRequestDraft {
    ModelTurnRequestDraft {
        turn_id: request.turn_id,
        task_id: request.task_id,
        lane: request.lane,
        worker_id: request.worker_id,
        lease_id: request.lease_id,
        lease_generation: request.lease_generation,
        plan_id: request.plan_id,
        plan_revision: request.plan_revision,
        plan_integrity_sha256: request.plan_integrity_sha256,
        checkpoint_id: request.checkpoint_id,
        checkpoint_sha256: request.checkpoint_sha256,
        priority: request.priority,
        model_profile_sha256: request.model_profile_sha256,
        context_sha256: request.context_sha256,
        queued_at_ms: request.queued_at_ms,
        must_start_by_ms: request.must_start_by_ms,
        maximum_runtime_ms: request.maximum_runtime_ms,
    }
}

type TurnEventMap = BTreeMap<EventId, ModelTurnEvent>;
type TurnChains = BTreeMap<ModelTurnId, Vec<ModelTurnEvent>>;

fn audit_turn_events(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<(TurnEventMap, Vec<ModelTurnEvent>, TurnChains), MemoryStoreError> {
    let mut events = BTreeMap::new();
    let mut ordered = Vec::new();
    let mut chains = BTreeMap::<ModelTurnId, Vec<ModelTurnEvent>>::new();
    let mut statement = connection.prepare(
        "SELECT event_id, turn_id, event_kind, occurred_at_ms, record_json,
                integrity_sha256
         FROM model_turn_events ORDER BY event_seq",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let event: ModelTurnEvent = decode_record(
            &row.get::<_, String>(4)?,
            &row.get::<_, Vec<u8>>(5)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != event.event_id.to_string()
            || row.get::<_, String>(1)? != event.turn_id.to_string()
            || row.get::<_, String>(2)? != encode_turn_event_kind(event.event_kind)
            || row.get::<_, i64>(3)? != event.occurred_at_ms
            || !event.event_id.is_v7()
            || !event.turn_id.is_v7()
            || event.event_count == 0
            || event.occurred_at_ms < 0
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_text(&event.rationale, "stored model turn rationale")?;
        if let Some(evidence) = event.settlement_evidence_sha256 {
            evidence_store.verify(evidence)?;
        }
        if let Some(result) = event.result_sha256 {
            evidence_store.verify(result)?;
        }
        if events.insert(event.event_id, event.clone()).is_some() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        chains.entry(event.turn_id).or_default().push(event.clone());
        ordered.push(event);
    }
    Ok((events, ordered, chains))
}

fn audit_turn_event_chain(
    request: &ModelTurnRequest,
    chain: &[ModelTurnEvent],
) -> Result<(), MemoryStoreError> {
    let Some(first) = chain.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    if first.turn_id != request.turn_id
        || first.event_kind != ModelTurnEventKind::Queued
        || first.prior_status.is_some()
        || first.status != ModelTurnStatus::Queued
        || first.permit_generation.is_some()
        || first.permit_transition_count.is_some()
        || first.event_count != 1
        || first.occurred_at_ms != request.queued_at_ms
        || first.dispatched_at_ms.is_some()
        || first.finish_deadline_at_ms.is_some()
        || first.outcome.is_some()
        || first.result_sha256.is_some()
        || first.settlement_evidence_sha256.is_some()
        || chain.len() > 3
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for pair in chain.windows(2) {
        let prior = &pair[0];
        let event = &pair[1];
        if event.turn_id != request.turn_id
            || event.event_count != prior.event_count + 1
            || event.prior_status != Some(prior.status)
            || event.occurred_at_ms < prior.occurred_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        match (prior.status, event.event_kind) {
            (ModelTurnStatus::Queued, ModelTurnEventKind::Dispatched) => {
                let runtime = i64::try_from(request.maximum_runtime_ms)
                    .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
                if event.status != ModelTurnStatus::Running
                    || event.permit_generation.is_none()
                    || event.permit_transition_count.is_none()
                    || event.dispatched_at_ms != Some(event.occurred_at_ms)
                    || event.finish_deadline_at_ms != event.occurred_at_ms.checked_add(runtime)
                    || event.occurred_at_ms > request.must_start_by_ms
                    || event.outcome.is_some()
                    || event.result_sha256.is_some()
                    || event.settlement_evidence_sha256.is_some()
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            (ModelTurnStatus::Queued, ModelTurnEventKind::Settled) => {
                if !matches!(
                    event.outcome,
                    Some(ModelTurnOutcome::Failed | ModelTurnOutcome::Cancelled)
                ) || event.status
                    != status_from_outcome(
                        event.outcome.ok_or(MemoryStoreError::IntegrityMismatch)?,
                    )
                    || event.permit_generation.is_some()
                    || event.permit_transition_count.is_some()
                    || event.dispatched_at_ms.is_some()
                    || event.finish_deadline_at_ms.is_some()
                    || event.result_sha256.is_some()
                    || event.settlement_evidence_sha256.is_none()
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            (ModelTurnStatus::Running, ModelTurnEventKind::Settled) => {
                let outcome = event.outcome.ok_or(MemoryStoreError::IntegrityMismatch)?;
                if event.status != status_from_outcome(outcome)
                    || event.permit_generation != prior.permit_generation
                    || event.permit_transition_count
                        != prior.permit_transition_count.map(|value| value + 1)
                    || event.dispatched_at_ms != prior.dispatched_at_ms
                    || event.finish_deadline_at_ms != prior.finish_deadline_at_ms
                    || (outcome == ModelTurnOutcome::Completed) != event.result_sha256.is_some()
                    || event.settlement_evidence_sha256.is_none()
                    || (event.occurred_at_ms
                        > prior
                            .finish_deadline_at_ms
                            .ok_or(MemoryStoreError::IntegrityMismatch)?
                        && !matches!(
                            outcome,
                            ModelTurnOutcome::TimedOut | ModelTurnOutcome::Quarantined
                        ))
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            _ => return Err(MemoryStoreError::IntegrityMismatch),
        }
    }
    if chain
        .last()
        .is_some_and(|event| event.status == ModelTurnStatus::Running)
        && chain.len() != 2
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn audit_turn_heads(
    connection: &Connection,
    chains: &TurnChains,
) -> Result<usize, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT turn_id, status, event_count, last_event_id, updated_at_ms,
                record_json, integrity_sha256
         FROM model_turn_heads ORDER BY turn_id",
    )?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let head: ModelTurnHead = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        let expected = chains
            .get(&head.turn_id)
            .and_then(|chain| chain.last())
            .ok_or(MemoryStoreError::IntegrityMismatch)
            .and_then(model_turn_head_from_event)?;
        if row.get::<_, String>(0)? != head.turn_id.to_string()
            || row.get::<_, String>(1)? != encode_turn_status(head.status)
            || i64_to_u64(row.get::<_, i64>(2)?)? != head.event_count
            || row.get::<_, String>(3)? != head.last_event_id.to_string()
            || row.get::<_, i64>(4)? != head.updated_at_ms
            || head != expected
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        count += 1;
    }
    if count != chains.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(count)
}

fn audit_model_permit(
    connection: &Connection,
    events: &[ModelTurnEvent],
) -> Result<usize, MemoryStoreError> {
    let mut expected: Option<ModelPermitHead> = None;
    for event in events {
        match event.event_kind {
            ModelTurnEventKind::Dispatched => {
                if expected.as_ref().is_some_and(|permit| {
                    permit.current_turn_id.is_some() || event.occurred_at_ms < permit.updated_at_ms
                }) {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                let expected_generation =
                    expected.as_ref().map_or(1, |permit| permit.generation + 1);
                let expected_transition = expected
                    .as_ref()
                    .map_or(1, |permit| permit.transition_count + 1);
                if event.permit_generation != Some(expected_generation)
                    || event.permit_transition_count != Some(expected_transition)
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                expected = Some(model_permit_from_dispatch(event, expected_transition)?);
            }
            ModelTurnEventKind::Settled if event.prior_status == Some(ModelTurnStatus::Running) => {
                let prior = expected.take().ok_or(MemoryStoreError::IntegrityMismatch)?;
                if prior.current_turn_id != Some(event.turn_id)
                    || event.permit_generation != Some(prior.generation)
                    || event.permit_transition_count != Some(prior.transition_count + 1)
                    || event.occurred_at_ms < prior.updated_at_ms
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                expected = Some(
                    permit_head_from_settlement_event(event)?
                        .ok_or(MemoryStoreError::IntegrityMismatch)?,
                );
            }
            _ => {}
        }
    }
    let stored = load_model_permit_head_optional(connection)?;
    if stored != expected {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(usize::from(stored.is_some()))
}

fn audit_notifications(
    connection: &Connection,
    turn_events: &TurnEventMap,
) -> Result<BTreeMap<u64, NotificationEvent>, MemoryStoreError> {
    let settled: BTreeSet<_> = turn_events
        .values()
        .filter(|event| event.event_kind == ModelTurnEventKind::Settled)
        .map(|event| event.event_id)
        .collect();
    let mut supported = BTreeSet::new();
    let mut notifications = BTreeMap::new();
    let mut statement = connection.prepare(
        "SELECT notification_seq, notification_id, owner_id, event_kind,
                severity, source_event_id, subject_type, subject_id,
                created_at_ms, record_json, integrity_sha256
         FROM notification_events ORDER BY notification_seq",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let sequence = i64_to_u64(row.get(0)?)?;
        let event: NotificationEvent = decode_record(
            &row.get::<_, String>(9)?,
            &row.get::<_, Vec<u8>>(10)?,
            |_| true,
        )?;
        let source = turn_events
            .get(&event.source_event_id)
            .filter(|source| source.event_kind == ModelTurnEventKind::Settled)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let expected_kind = match source.outcome.ok_or(MemoryStoreError::IntegrityMismatch)? {
            ModelTurnOutcome::Completed => NotificationKind::WorkSettled,
            ModelTurnOutcome::Cancelled => NotificationKind::WorkCancelled,
            _ => NotificationKind::WorkFailed,
        };
        let expected_severity = match expected_kind {
            NotificationKind::WorkSettled => NotificationSeverity::Info,
            NotificationKind::WorkCancelled => NotificationSeverity::Warning,
            _ => NotificationSeverity::Error,
        };
        if row.get::<_, String>(1)? != event.notification_id.to_string()
            || row.get::<_, String>(2)? != event.owner_id.to_string()
            || row.get::<_, String>(3)? != encode_notification_kind(event.kind)
            || row.get::<_, String>(4)? != encode_notification_severity(event.severity)
            || row.get::<_, String>(5)? != event.source_event_id.to_string()
            || row.get::<_, String>(6)? != event.subject_type
            || row.get::<_, String>(7)? != event.subject_id
            || row.get::<_, i64>(8)? != event.created_at_ms
            || !event.notification_id.is_v7()
            || !event.owner_id.is_v7()
            || event.kind != expected_kind
            || event.severity != expected_severity
            || event.subject_type != "model_turn"
            || event.subject_id != source.turn_id.to_string()
            || event.created_at_ms != source.occurred_at_ms
            || !supported.insert(event.source_event_id)
            || notifications.insert(sequence, event).is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if supported != settled {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(notifications)
}

fn audit_notification_acknowledgements(
    connection: &Connection,
    notifications: &BTreeMap<u64, NotificationEvent>,
) -> Result<(usize, usize), MemoryStoreError> {
    let mut chains = BTreeMap::<(OwnerId, String), Vec<NotificationAckEvent>>::new();
    let mut statement = connection.prepare(
        "SELECT event_id, owner_id, consumer_id, prior_notification_seq,
                notification_seq, occurred_at_ms, record_json, integrity_sha256
         FROM notification_ack_events ORDER BY event_seq",
    )?;
    let mut rows = statement.query([])?;
    let mut event_count = 0;
    while let Some(row) = rows.next()? {
        let event: NotificationAckEvent = decode_record(
            &row.get::<_, String>(6)?,
            &row.get::<_, Vec<u8>>(7)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != event.event_id.to_string()
            || row.get::<_, String>(1)? != event.owner_id.to_string()
            || row.get::<_, String>(2)? != event.consumer_id
            || i64_to_u64(row.get::<_, i64>(3)?)? != event.prior_notification_seq
            || i64_to_u64(row.get::<_, i64>(4)?)? != event.notification_seq
            || row.get::<_, i64>(5)? != event.occurred_at_ms
            || !event.event_id.is_v7()
            || !event.owner_id.is_v7()
            || event.notification_seq <= event.prior_notification_seq
            || (event.notification_seq > 0
                && notifications
                    .get(&event.notification_seq)
                    .is_none_or(|notification| notification.owner_id != event.owner_id))
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_consumer_id(&event.consumer_id)?;
        chains
            .entry((event.owner_id, event.consumer_id.clone()))
            .or_default()
            .push(event);
        event_count += 1;
    }
    drop(rows);
    drop(statement);
    for chain in chains.values() {
        let mut prior_sequence = 0;
        let mut prior_time = 0;
        for event in chain {
            if event.prior_notification_seq != prior_sequence || event.occurred_at_ms < prior_time {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            prior_sequence = event.notification_seq;
            prior_time = event.occurred_at_ms;
        }
    }

    let mut head_count = 0;
    let mut statement = connection.prepare(
        "SELECT owner_id, consumer_id, notification_seq, updated_at_ms,
                last_event_id, record_json, integrity_sha256
         FROM notification_delivery_heads ORDER BY owner_id, consumer_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let head: NotificationDeliveryHead = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        let expected = chains
            .get(&(head.owner_id, head.consumer_id.clone()))
            .and_then(|chain| chain.last())
            .ok_or(MemoryStoreError::IntegrityMismatch)
            .and_then(notification_delivery_head_from_event)?;
        if row.get::<_, String>(0)? != head.owner_id.to_string()
            || row.get::<_, String>(1)? != head.consumer_id
            || i64_to_u64(row.get::<_, i64>(2)?)? != head.notification_seq
            || row.get::<_, i64>(3)? != head.updated_at_ms
            || row.get::<_, String>(4)? != head.last_event_id.to_string()
            || head != expected
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        head_count += 1;
    }
    if head_count != chains.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((event_count, head_count))
}
