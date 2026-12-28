use crate::{
    ContextScope, Disposition, DispositionKind, InboxEntry, MemoryStore, MemoryStoreError,
    MessageRecord, MessageRole, NewMessage,
    completion::{ExhaustedRepairContext, load_exhausted_repair_context},
    store::{
        digest_inbox_entry as digest_store_inbox_entry, insert_message as insert_store_message,
    },
};
use local_ai_core::{
    CausalReplanId, CompletionCandidateId, DispositionId, EventId, GoalId, InboxEntryId, MessageId,
    OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, RepairAttemptId, RepairProblemId,
    Sha256Digest, TaskId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path};

const MAX_PLAN_NODES: usize = 256;
const MAX_LIST_ITEMS: usize = 128;
const MAX_TEXT_BYTES: usize = 16 * 1024;
/// Owner task objectives may contain the entire desktop-accepted request.
/// Auxiliary plan text keeps its existing smaller bound.
pub const MAX_OWNER_OBJECTIVE_BYTES: usize = 32 * 1024;
const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanNodeKind {
    Milestone,
    Task,
    Step,
}

/// Controller-owned compact tool surface for one exact plan-node revision.
///
/// This is routing metadata, not a capability grant. The preferred tools are
/// validated against the admitted catalog when the node is dispatched, and an
/// action attempt still pins the exact catalog/schema/grant/isolation identity
/// immediately before execution.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanToolFocus {
    /// Canonical model-facing tool names to expose initially. Full schemas are
    /// resolved only at the exact catalog revision used by the attempt.
    pub preferred_tools: Vec<String>,
    /// Whether the model may record a request for a capability outside this
    /// initial surface. A request never installs a tool or grants authority.
    pub allow_additional_tool_requests: bool,
    /// Controller-authored explanation of why this surface fits the node.
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableGoalDraft {
    pub goal_id: GoalId,
    pub owner_id: OwnerId,
    pub profile_id: Option<ProfileId>,
    pub project_id: Option<ProjectId>,
    pub conversation_id: local_ai_core::ConversationId,
    pub task_id: TaskId,
    pub source_message_id: MessageId,
    pub immutable_objective: String,
    pub success_criteria: Vec<String>,
    pub constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableGoal {
    pub goal_id: GoalId,
    pub owner_id: OwnerId,
    pub profile_id: Option<ProfileId>,
    pub project_id: Option<ProjectId>,
    pub conversation_id: local_ai_core::ConversationId,
    pub task_id: TaskId,
    pub source_message_id: MessageId,
    pub immutable_objective: String,
    pub success_criteria: Vec<String>,
    pub constraints: Vec<String>,
    pub non_goals: Vec<String>,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeDefinition {
    pub node_id: PlanNodeId,
    pub parent_node_id: Option<PlanNodeId>,
    pub dependencies: Vec<PlanNodeId>,
    pub kind: PlanNodeKind,
    pub objective: String,
    pub editable_scope: Vec<String>,
    pub expected_artifacts: Vec<String>,
    pub verification_keys: Vec<String>,
    pub capability_requirements: Vec<String>,
    /// Optional for legacy plans so their serialized identity remains stable.
    /// New production plans bind a compact initial tool surface here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_focus: Option<PlanToolFocus>,
    pub resource_requirements: Vec<String>,
    pub attempt_limit: u32,
    /// Require the durable one-pass audit and unchanged independent verifier
    /// before this node can transition from `verifying` to `completed`.
    ///
    /// The omitted legacy value is false so pre-Stage-6 plan digests remain
    /// byte-for-byte stable when older databases are reopened. New
    /// consequential plans are validated to set this true.
    #[serde(default, skip_serializing_if = "is_false")]
    pub completion_audit_required: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Serde skip_serializing_if requires a reference.
const fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRevisionDraft {
    pub plan_id: PlanId,
    pub goal_id: GoalId,
    pub revision: u64,
    pub previous_revision: Option<u64>,
    pub previous_integrity_sha256: Option<Sha256Digest>,
    pub source_disposition_id: DispositionId,
    pub reason: String,
    pub budgets: BTreeMap<String, u64>,
    pub nodes: Vec<PlanNodeDefinition>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRevision {
    pub plan_id: PlanId,
    pub goal_id: GoalId,
    pub revision: u64,
    pub previous_revision: Option<u64>,
    pub previous_integrity_sha256: Option<Sha256Digest>,
    pub source_disposition_id: DispositionId,
    pub reason: String,
    pub budgets: BTreeMap<String, u64>,
    pub nodes: Vec<PlanNodeDefinition>,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanHead {
    pub plan_id: PlanId,
    pub goal_id: GoalId,
    pub revision: u64,
    pub revision_integrity_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveGoalHead {
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalPlanStart {
    pub scope: ContextScope,
    pub disposition: Disposition,
    pub goal: DurableGoalDraft,
    pub plan: PlanRevisionDraft,
    pub event_id: EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalPlanStartReceipt {
    pub goal: DurableGoal,
    pub plan: PlanRevision,
    pub plan_head: PlanHead,
    pub active_goal_head: ActiveGoalHead,
    pub disposition_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanNodeStatus {
    Pending,
    Ready,
    InProgress,
    Blocked,
    Verifying,
    Completed,
    Failed,
    Cancelled,
    Superseded,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanVerificationEvidence {
    pub evidence_id: String,
    pub verification_key: Option<String>,
    pub artifact_path: Option<String>,
    pub sha256: Sha256Digest,
    pub workspace_revision: String,
    pub observed_at_ms: i64,
    pub passed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeHead {
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub node_id: PlanNodeId,
    pub status: PlanNodeStatus,
    pub attempt_count: u32,
    pub last_event_id: Option<EventId>,
    pub updated_at_ms: i64,
    pub workspace_revision: Option<String>,
    pub evidence: Vec<PlanVerificationEvidence>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeEvent {
    pub event_id: EventId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub node_id: PlanNodeId,
    pub prior_status: PlanNodeStatus,
    pub status: PlanNodeStatus,
    pub attempt_count: u32,
    pub occurred_at_ms: i64,
    pub workspace_revision: Option<String>,
    pub evidence: Vec<PlanVerificationEvidence>,
    pub rationale: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeTransition {
    pub event_id: EventId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub node_id: PlanNodeId,
    pub expected_status: PlanNodeStatus,
    pub status: PlanNodeStatus,
    pub occurred_at_ms: i64,
    pub workspace_revision: Option<String>,
    pub evidence: Vec<PlanVerificationEvidence>,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeTransitionReceipt {
    pub event: PlanNodeEvent,
    pub head: PlanNodeHead,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanAmendment {
    pub scope: ContextScope,
    pub disposition: Disposition,
    pub plan: PlanRevisionDraft,
    pub event_id: EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanAmendmentReceipt {
    pub plan: PlanRevision,
    pub plan_head: PlanHead,
    pub active_goal_head: ActiveGoalHead,
    pub disposition_sha256: Sha256Digest,
}

/// Controller-recognized ways in which a successor approach can be materially
/// different from an exhausted one. A prose rename is deliberately absent.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalMaterialChangeKind {
    Algorithm,
    Dependency,
    Tool,
    Decomposition,
    Interface,
    ModelRoute,
    ResearchedTechnique,
}

/// Evidence-bound proposal to reject one exhausted approach while preserving
/// its durable owner goal.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CausalReplanDraft {
    pub replan_id: CausalReplanId,
    pub goal_id: GoalId,
    pub exhausted_problem_id: RepairProblemId,
    pub exhausted_attempt_id: RepairAttemptId,
    pub exhausted_candidate_id: CompletionCandidateId,
    pub exhausted_lineage_sha256: Sha256Digest,
    pub prior_plan_id: PlanId,
    pub prior_plan_revision: u64,
    pub prior_plan_integrity_sha256: Sha256Digest,
    pub prior_node_id: PlanNodeId,
    pub failure_evidence_sha256: Sha256Digest,
    pub prior_hypothesis_sha256: Sha256Digest,
    pub new_hypothesis: String,
    pub new_hypothesis_sha256: Sha256Digest,
    pub material_change_kind: CausalMaterialChangeKind,
    pub material_change_summary: String,
    pub material_change_sha256: Sha256Digest,
    pub discriminating_check: String,
    pub discriminating_check_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub created_at_ms: i64,
}

/// Immutable accepted causal replan, including the exact successor plan pin.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CausalReplan {
    pub replan_id: CausalReplanId,
    pub goal_id: GoalId,
    pub exhausted_problem_id: RepairProblemId,
    pub exhausted_attempt_id: RepairAttemptId,
    pub exhausted_candidate_id: CompletionCandidateId,
    pub exhausted_lineage_sha256: Sha256Digest,
    pub prior_plan_id: PlanId,
    pub prior_plan_revision: u64,
    pub prior_plan_integrity_sha256: Sha256Digest,
    pub prior_node_id: PlanNodeId,
    pub failure_evidence_sha256: Sha256Digest,
    pub prior_hypothesis_sha256: Sha256Digest,
    pub new_hypothesis: String,
    pub new_hypothesis_sha256: Sha256Digest,
    pub material_change_kind: CausalMaterialChangeKind,
    pub material_change_summary: String,
    pub material_change_sha256: Sha256Digest,
    pub discriminating_check: String,
    pub discriminating_check_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub successor_plan_revision: u64,
    pub successor_plan_integrity_sha256: Sha256Digest,
    pub source_message_id: MessageId,
    pub inbox_entry_id: InboxEntryId,
    pub source_disposition_id: DispositionId,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Crash-atomic outer-loop transition from one exhausted causal lineage to one
/// materially different plan revision. The controller message is provenance,
/// not a fabricated owner turn.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CausalPlanAmendment {
    pub scope: ContextScope,
    pub controller_message_id: MessageId,
    pub controller_inbox_entry_id: InboxEntryId,
    pub rationale: String,
    pub replan: CausalReplanDraft,
    pub plan: PlanRevisionDraft,
    pub event_id: EventId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CausalPlanAmendmentReceipt {
    pub controller_message: MessageRecord,
    pub controller_inbox: InboxEntry,
    pub replan: CausalReplan,
    pub amendment: PlanAmendmentReceipt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CoordinationIntegrityCounts {
    pub durable_goals: usize,
    pub plan_revisions: usize,
    pub plan_nodes: usize,
    pub plan_node_dependencies: usize,
    pub plan_heads: usize,
    pub active_goal_heads: usize,
    pub plan_revision_events: usize,
    pub plan_node_heads: usize,
    pub plan_node_events: usize,
    pub causal_replans: usize,
}

impl MemoryStore {
    /// Validate the existing goal/plan contract without committing any heads.
    /// Composite owner intake uses the same validator before its first write.
    pub fn validate_goal_plan_start(request: &GoalPlanStart) -> Result<(), MemoryStoreError> {
        validate_start_request(request)
    }

    /// Atomically commit an owner prompt disposition, immutable goal, initial
    /// plan revision, node graph, and current heads.
    ///
    /// Exact replay returns the existing records. A changed replay, existing
    /// task head, invalid scope, or malformed/cyclic plan fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identities/content, stale state, missing
    /// inbox evidence, scope mismatch, integrity failure, or `SQLite` failure.
    #[allow(clippy::too_many_lines)] // The atomic write set stays visibly ordered.
    pub fn start_durable_goal(
        &mut self,
        request: &GoalPlanStart,
    ) -> Result<GoalPlanStartReceipt, MemoryStoreError> {
        validate_start_request(request)?;
        let disposition_json = checked_json(&request.disposition)?;
        let disposition_sha256 = Sha256Digest::hash(disposition_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(stored_json) = transaction
            .query_row(
                "SELECT record_json FROM dispositions WHERE disposition_id = ?1",
                [request.disposition.disposition_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if stored_json != disposition_json {
                return Err(MemoryStoreError::StaleRevision);
            }
            let receipt = load_start_receipt(
                &transaction,
                request.goal.goal_id,
                request.plan.plan_id,
                disposition_sha256,
            )?;
            if receipt.goal != goal_record(&request.goal)?
                || receipt.plan != plan_record(&request.plan)?
                || !plan_event_matches(
                    &transaction,
                    request.plan.plan_id,
                    request.plan.revision,
                    request.event_id,
                )?
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(receipt);
        }

        validate_inbox_scope(&transaction, request)?;
        let task_has_head: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM active_goal_heads WHERE task_id = ?1)",
            [request.goal.task_id.to_string()],
            |row| row.get(0),
        )?;
        if task_has_head {
            return Err(MemoryStoreError::StaleRevision);
        }

        transaction.execute(
            "INSERT INTO dispositions(
                disposition_id, inbox_entry_id, kind, goal_id, plan_id,
                plan_revision, occurred_at_ms, record_json, integrity_sha256
             ) VALUES (?1, ?2, 'amend_active', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                request.disposition.disposition_id.to_string(),
                request.disposition.inbox_entry_id.to_string(),
                request.goal.goal_id.to_string(),
                request.plan.plan_id.to_string(),
                u64_to_i64(request.plan.revision)?,
                request.disposition.occurred_at_ms,
                disposition_json,
                disposition_sha256.as_bytes().as_slice(),
            ],
        )?;

        let goal = goal_record(&request.goal)?;
        transaction.execute(
            "INSERT INTO durable_goals(
                goal_id, owner_id, profile_id, project_id, conversation_id,
                task_id, source_message_id, created_at_ms, record_json,
                integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                goal.goal_id.to_string(),
                goal.owner_id.to_string(),
                goal.profile_id.map(|value| value.to_string()),
                goal.project_id.map(|value| value.to_string()),
                goal.conversation_id.to_string(),
                goal.task_id.to_string(),
                goal.source_message_id.to_string(),
                goal.created_at_ms,
                checked_json(&goal)?,
                goal.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;

        let plan = plan_record(&request.plan)?;
        transaction.execute(
            "INSERT INTO plan_revisions(
                plan_id, revision, goal_id, previous_revision,
                previous_integrity_sha256, source_disposition_id, created_at_ms,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, ?6, ?7)",
            params![
                plan.plan_id.to_string(),
                u64_to_i64(plan.revision)?,
                plan.goal_id.to_string(),
                plan.source_disposition_id.to_string(),
                plan.created_at_ms,
                checked_json(&plan)?,
                plan.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        insert_plan_nodes(&transaction, &plan)?;
        initialize_plan_node_heads(&transaction, &plan)?;

        let plan_head = plan_head(&plan)?;
        transaction.execute(
            "INSERT INTO plan_heads(
                plan_id, goal_id, revision, revision_integrity_sha256,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                plan_head.plan_id.to_string(),
                plan_head.goal_id.to_string(),
                u64_to_i64(plan_head.revision)?,
                plan_head.revision_integrity_sha256.as_bytes().as_slice(),
                checked_json(&plan_head)?,
                plan_head.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        let active_goal_head = active_goal_head(&goal, &plan)?;
        transaction.execute(
            "INSERT INTO active_goal_heads(
                task_id, goal_id, plan_id, plan_revision,
                plan_integrity_sha256, updated_at_ms, record_json,
                integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                active_goal_head.task_id.to_string(),
                active_goal_head.goal_id.to_string(),
                active_goal_head.plan_id.to_string(),
                u64_to_i64(active_goal_head.plan_revision)?,
                active_goal_head.plan_integrity_sha256.as_bytes().as_slice(),
                active_goal_head.updated_at_ms,
                checked_json(&active_goal_head)?,
                active_goal_head.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        crate::delivery::insert_initial_delivery_profile(
            &transaction,
            goal.task_id,
            goal.owner_id,
            goal.created_at_ms,
        )?;
        transaction.execute(
            "INSERT INTO plan_revision_events(
                event_id, plan_id, revision, event_kind, occurred_at_ms,
                payload_json
             ) VALUES (?1, ?2, ?3, 'created', ?4, ?5)",
            params![
                request.event_id.to_string(),
                plan.plan_id.to_string(),
                u64_to_i64(plan.revision)?,
                request.plan.created_at_ms,
                checked_json(&serde_json::json!({
                    "goal_integrity_sha256": goal.integrity_sha256,
                    "plan_integrity_sha256": plan.integrity_sha256,
                    "source_disposition_id": request.disposition.disposition_id,
                }))?,
            ],
        )?;
        transaction.commit()?;
        Ok(GoalPlanStartReceipt {
            goal,
            plan,
            plan_head,
            active_goal_head,
            disposition_sha256,
        })
    }

    /// Atomically append a materially changed plan revision and advance its
    /// exact task/plan heads with compare-and-swap semantics.
    ///
    /// # Errors
    ///
    /// Rejects invalid or prose-only replans, stale parent revisions, changed
    /// idempotent replays, wrong owner scope, missing inbox evidence, or
    /// integrity/storage failures.
    #[allow(clippy::too_many_lines)] // The cross-record CAS write stays explicit.
    pub fn amend_durable_plan(
        &mut self,
        request: &PlanAmendment,
    ) -> Result<PlanAmendmentReceipt, MemoryStoreError> {
        validate_amendment_request(request)?;
        let disposition_json = checked_json(&request.disposition)?;
        let disposition_sha256 = Sha256Digest::hash(disposition_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored_json) = transaction
            .query_row(
                "SELECT record_json FROM dispositions WHERE disposition_id = ?1",
                [request.disposition.disposition_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if stored_json != disposition_json {
                return Err(MemoryStoreError::StaleRevision);
            }
            let receipt = load_amendment_receipt(
                &transaction,
                request.plan.plan_id,
                request.plan.revision,
                disposition_sha256,
            )?;
            if receipt.plan != plan_record(&request.plan)?
                || !plan_event_matches(
                    &transaction,
                    request.plan.plan_id,
                    request.plan.revision,
                    request.event_id,
                )?
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(receipt);
        }

        validate_disposition_inbox_scope(&transaction, &request.scope, &request.disposition)?;
        let goal = load_goal_for_update(&transaction, request.plan.goal_id)?;
        if goal.owner_id != request.scope.owner_id
            || goal.profile_id != request.scope.profile_id
            || goal.project_id != request.scope.project_id
            || request.scope.conversation_id != Some(goal.conversation_id)
        {
            return Err(MemoryStoreError::InvalidInput("plan amendment scope"));
        }
        let current = load_current_plan_for_update(&transaction, goal.task_id)?;
        if current.plan_id != request.plan.plan_id
            || current.goal_id != request.plan.goal_id
            || Some(current.revision) != request.plan.previous_revision
            || Some(current.integrity_sha256) != request.plan.previous_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        if !plan_route_changed(&current, &request.plan) {
            return Err(MemoryStoreError::InvalidInput("plan amendment route"));
        }

        let receipt = insert_plan_amendment_records(
            &transaction,
            request,
            &goal,
            &disposition_json,
            disposition_sha256,
        )?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Reject one exhausted causal approach and atomically continue its
    /// unchanged durable owner goal under a materially different plan.
    ///
    /// This is the outer supervisor boundary: the initial observation plus
    /// three failed repairs remain immutable, while one evidence-bound causal
    /// replan may advance the plan head. Exact replay is idempotent. A renamed
    /// candidate, repeated hypothesis, changed verifier, stale plan, or
    /// non-exhausted lineage fails closed.
    pub fn amend_after_exhausted_repair(
        &mut self,
        request: &CausalPlanAmendment,
        evidence_store: &EvidenceStore,
    ) -> Result<CausalPlanAmendmentReceipt, MemoryStoreError> {
        validate_causal_plan_amendment(request)?;
        verify_causal_replan_evidence(evidence_store, &request.replan)?;
        let disposition = causal_replan_disposition(request);
        let amendment = PlanAmendment {
            scope: request.scope.clone(),
            disposition: disposition.clone(),
            plan: request.plan.clone(),
            event_id: request.event_id,
        };
        validate_amendment_request(&amendment)?;
        let disposition_json = checked_json(&disposition)?;
        let disposition_sha256 = Sha256Digest::hash(disposition_json.as_bytes());
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(stored) = load_causal_replan_optional(&transaction, request.replan.replan_id)? {
            let successor = plan_record(&request.plan)?;
            let expected = causal_replan_record(request, &successor)?;
            if stored != expected
                || !plan_event_matches(
                    &transaction,
                    request.plan.plan_id,
                    request.plan.revision,
                    request.event_id,
                )?
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            let controller_message = load_controller_replan_message(
                &transaction,
                request.controller_message_id,
                &stored,
            )?;
            let controller_inbox = load_controller_replan_inbox(
                &transaction,
                request.controller_inbox_entry_id,
                &stored,
            )?;
            let amendment = load_amendment_receipt(
                &transaction,
                request.plan.plan_id,
                request.plan.revision,
                disposition_sha256,
            )?;
            transaction.commit()?;
            return Ok(CausalPlanAmendmentReceipt {
                controller_message,
                controller_inbox,
                replan: stored,
                amendment,
            });
        }

        ensure_causal_replan_identities_unused(&transaction, request, &disposition)?;
        let goal = load_goal_for_update(&transaction, request.replan.goal_id)?;
        validate_goal_scope(&goal, &request.scope, "causal replan scope")?;
        let current = load_current_plan_for_update(&transaction, goal.task_id)?;
        if current.plan_id != request.plan.plan_id
            || current.goal_id != request.plan.goal_id
            || Some(current.revision) != request.plan.previous_revision
            || Some(current.integrity_sha256) != request.plan.previous_integrity_sha256
            || current.plan_id != request.replan.prior_plan_id
            || current.revision != request.replan.prior_plan_revision
            || current.integrity_sha256 != request.replan.prior_plan_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        if !plan_route_changed(&current, &request.plan) {
            return Err(MemoryStoreError::InvalidInput("causal replan route"));
        }
        let exhausted =
            load_exhausted_repair_context(&transaction, request.replan.exhausted_problem_id)?;
        validate_exhausted_replan_context(&transaction, request, &goal, &current, &exhausted)?;
        reject_repeated_causal_route(&transaction, request)?;

        let source_branch_id = load_goal_source_branch(&transaction, &goal)?;
        let controller_message =
            insert_controller_replan_message(&transaction, request, &goal, source_branch_id)?;
        let controller_inbox =
            insert_controller_replan_inbox(&transaction, request, &controller_message)?;
        let amendment_receipt = insert_plan_amendment_records(
            &transaction,
            &amendment,
            &goal,
            &disposition_json,
            disposition_sha256,
        )?;
        let replan = causal_replan_record(request, &amendment_receipt.plan)?;
        insert_causal_replan(&transaction, &replan)?;
        transaction.commit()?;
        Ok(CausalPlanAmendmentReceipt {
            controller_message,
            controller_inbox,
            replan,
            amendment: amendment_receipt,
        })
    }

    /// Load one verified accepted causal replan for restart/resume.
    pub fn causal_replan(
        &self,
        replan_id: CausalReplanId,
    ) -> Result<CausalReplan, MemoryStoreError> {
        if !replan_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("causal replan ID"));
        }
        load_causal_replan_optional(&self.connection, replan_id)?.ok_or(MemoryStoreError::NotFound)
    }

    /// Return exhausted repair lineages that still require one causally novel
    /// successor plan. This is the durable outer-loop restart seam.
    pub fn exhausted_repairs_requiring_replan(
        &self,
        goal_id: GoalId,
    ) -> Result<Vec<RepairProblemId>, MemoryStoreError> {
        if !goal_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("goal ID"));
        }
        load_goal_for_update(&self.connection, goal_id)?;
        let mut statement = self.connection.prepare(
            "SELECT h.problem_id
             FROM repair_problem_heads h
             JOIN repair_problems p ON p.problem_id = h.problem_id
             LEFT JOIN causal_replans r ON r.exhausted_problem_id = h.problem_id
             WHERE p.goal_id = ?1 AND h.state = 'exhausted'
               AND r.replan_id IS NULL
             ORDER BY h.problem_id",
        )?;
        let ids = statement
            .query_map([goal_id.to_string()], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        ids.iter()
            .map(|id| {
                let problem_id = parse_uuid(id, RepairProblemId::from_uuid, "repair problem ID")?;
                load_exhausted_repair_context(&self.connection, problem_id)?;
                Ok(problem_id)
            })
            .collect()
    }

    /// Advance one node through the controller-owned state machine.
    ///
    /// Completion requires current-plan dependency/child completion, every
    /// declared verification key and expected artifact, and locally verified
    /// content-addressed evidence at the exact workspace revision.
    ///
    /// # Errors
    ///
    /// Rejects stale heads, illegal transitions, missing or corrupt evidence,
    /// incomplete dependencies, changed replays, and integrity/storage
    /// failures. `PlanNodeDefinition::attempt_limit` is retained as a durable
    /// planning hint for schema compatibility, but it is not completion
    /// authority: ordinary executable failures may be retried until the
    /// workbench submits, rejects, or reaches a typed hard boundary.
    #[allow(clippy::too_many_lines)] // State validation and CAS remain adjacent.
    pub fn transition_plan_node(
        &mut self,
        request: &PlanNodeTransition,
        evidence_store: &EvidenceStore,
    ) -> Result<PlanNodeTransitionReceipt, MemoryStoreError> {
        validate_node_transition_request(request)?;
        for evidence in &request.evidence {
            evidence_store.verify(evidence.sha256)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(record_json) = transaction
            .query_row(
                "SELECT record_json FROM plan_node_events WHERE event_id = ?1",
                [request.event_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            let event: PlanNodeEvent = serde_json::from_str(&record_json)?;
            verify_plan_node_event(&event)?;
            if !event_matches_request(&event, request) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(PlanNodeTransitionReceipt {
                head: head_from_event(&event)?,
                event,
            });
        }

        let active_revision: Option<(i64, Vec<u8>)> = transaction
            .query_row(
                "SELECT revision, revision_integrity_sha256
                 FROM plan_heads WHERE plan_id = ?1",
                [request.plan_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((active_revision, active_digest)) = active_revision else {
            return Err(MemoryStoreError::NotFound);
        };
        if i64_to_u64(active_revision)? != request.plan_revision {
            return Err(MemoryStoreError::StaleRevision);
        }
        let plan = load_plan_revision(&transaction, request.plan_id, request.plan_revision)?;
        if decode_digest(&active_digest)? != plan.integrity_sha256 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let definition = plan
            .nodes
            .iter()
            .find(|node| node.node_id == request.node_id)
            .ok_or(MemoryStoreError::NotFound)?;
        let prior = load_plan_node_head(
            &transaction,
            request.plan_id,
            request.plan_revision,
            request.node_id,
        )?;
        if prior.status != request.expected_status || request.occurred_at_ms < prior.updated_at_ms {
            return Err(MemoryStoreError::StaleRevision);
        }
        validate_node_state_change(&transaction, definition, &prior, request, &plan)?;
        // Entering execution from Ready starts a new assignment attempt.
        // Returning the same submitted assignment from Verifying to ordinary
        // development after a qualification/audit/verifier finding does not:
        // the owner-approved workbench, source, and plan-node binding remain
        // unchanged under Design 0026's persistent loop.
        let attempt_count = if prior.status == PlanNodeStatus::Ready
            && request.status == PlanNodeStatus::InProgress
        {
            prior
                .attempt_count
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("attempt count"))?
        } else {
            prior.attempt_count
        };
        let mut event = PlanNodeEvent {
            event_id: request.event_id,
            plan_id: request.plan_id,
            plan_revision: request.plan_revision,
            node_id: request.node_id,
            prior_status: request.expected_status,
            status: request.status,
            attempt_count,
            occurred_at_ms: request.occurred_at_ms,
            workspace_revision: request.workspace_revision.clone(),
            evidence: request.evidence.clone(),
            rationale: request.rationale.clone(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        event.integrity_sha256 = digest_plan_node_event(&event)?;
        transaction.execute(
            "INSERT INTO plan_node_events(
                event_id, plan_id, plan_revision, node_id, prior_status,
                status, attempt_count, occurred_at_ms, workspace_revision,
                record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                event.event_id.to_string(),
                event.plan_id.to_string(),
                u64_to_i64(event.plan_revision)?,
                event.node_id.to_string(),
                encode_plan_node_status(event.prior_status),
                encode_plan_node_status(event.status),
                i64::from(event.attempt_count),
                event.occurred_at_ms,
                event.workspace_revision,
                checked_json(&event)?,
                event.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        let head = head_from_event(&event)?;
        let changed = transaction.execute(
            "UPDATE plan_node_heads
             SET status = ?4, attempt_count = ?5, last_event_id = ?6,
                 updated_at_ms = ?7, workspace_revision = ?8,
                 record_json = ?9, integrity_sha256 = ?10
             WHERE plan_id = ?1 AND plan_revision = ?2 AND node_id = ?3
               AND status = ?11 AND attempt_count = ?12
               AND ((last_event_id IS NULL AND ?13 IS NULL) OR last_event_id = ?13)",
            params![
                head.plan_id.to_string(),
                u64_to_i64(head.plan_revision)?,
                head.node_id.to_string(),
                encode_plan_node_status(head.status),
                i64::from(head.attempt_count),
                head.last_event_id.map(|value| value.to_string()),
                head.updated_at_ms,
                head.workspace_revision,
                checked_json(&head)?,
                head.integrity_sha256.as_bytes().as_slice(),
                encode_plan_node_status(prior.status),
                i64::from(prior.attempt_count),
                prior.last_event_id.map(|value| value.to_string()),
            ],
        )?;
        if changed != 1 {
            return Err(MemoryStoreError::StaleRevision);
        }
        transaction.commit()?;
        Ok(PlanNodeTransitionReceipt { event, head })
    }

    /// Return the verified current projection for one exact plan node.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid IDs/revisions, missing state, malformed
    /// retained data, projection drift, or digest mismatch.
    pub fn plan_node_head(
        &self,
        plan_id: PlanId,
        plan_revision: u64,
        node_id: PlanNodeId,
    ) -> Result<PlanNodeHead, MemoryStoreError> {
        if !plan_id.is_v7() || !node_id.is_v7() || plan_revision == 0 {
            return Err(MemoryStoreError::InvalidInput("plan node identity"));
        }
        load_plan_node_head(&self.connection, plan_id, plan_revision, node_id)
    }

    /// Return every verified node head for one exact plan revision.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan is missing, retained IDs are malformed,
    /// or any node projection fails integrity validation.
    pub fn plan_node_heads(
        &self,
        plan_id: PlanId,
        plan_revision: u64,
    ) -> Result<Vec<PlanNodeHead>, MemoryStoreError> {
        if !plan_id.is_v7() || plan_revision == 0 {
            return Err(MemoryStoreError::InvalidInput("plan identity"));
        }
        load_plan_revision(&self.connection, plan_id, plan_revision)?;
        let mut statement = self.connection.prepare(
            "SELECT node_id FROM plan_node_heads
             WHERE plan_id = ?1 AND plan_revision = ?2 ORDER BY node_id",
        )?;
        let node_ids = statement
            .query_map(
                params![plan_id.to_string(), u64_to_i64(plan_revision)?],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        node_ids
            .iter()
            .map(|node_id| {
                load_plan_node_head(
                    &self.connection,
                    plan_id,
                    plan_revision,
                    parse_uuid(node_id, PlanNodeId::from_uuid, "node ID")?,
                )
            })
            .collect()
    }

    /// Load and verify the current immutable goal and plan for one task.
    ///
    /// # Errors
    ///
    /// Returns an error when the task has no active head or any retained record
    /// fails its digest or cross-record identity.
    pub fn active_goal_plan(
        &self,
        task_id: TaskId,
    ) -> Result<GoalPlanStartReceipt, MemoryStoreError> {
        if !task_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("task ID"));
        }
        let (goal_id, plan_id, disposition_sha256): (String, String, Vec<u8>) = self
            .connection
            .query_row(
                "SELECT a.goal_id, a.plan_id, d.integrity_sha256
                 FROM active_goal_heads a
                 JOIN plan_revisions p ON p.plan_id = a.plan_id
                    AND p.revision = a.plan_revision
                 JOIN dispositions d ON d.disposition_id = p.source_disposition_id
                 WHERE a.task_id = ?1",
                [task_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        load_active_receipt(
            &self.connection,
            parse_uuid(goal_id.as_str(), GoalId::from_uuid, "goal ID")?,
            parse_uuid(plan_id.as_str(), PlanId::from_uuid, "plan ID")?,
            decode_digest(&disposition_sha256)?,
        )
    }

    /// Load and verify one immutable durable goal, whether or not it is still
    /// the active task head.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid/unknown identity or a record whose
    /// retained digest does not match.
    pub fn durable_goal(&self, goal_id: GoalId) -> Result<DurableGoal, MemoryStoreError> {
        if !goal_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("goal ID"));
        }
        load_goal_for_update(&self.connection, goal_id)
    }

    /// Load and verify one immutable plan revision, including a historical
    /// revision that is no longer the active head.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid/unknown identity or revision, or a record
    /// whose retained digest does not match.
    pub fn durable_plan_revision(
        &self,
        plan_id: PlanId,
        revision: u64,
    ) -> Result<PlanRevision, MemoryStoreError> {
        if !plan_id.is_v7() || revision == 0 {
            return Err(MemoryStoreError::InvalidInput("plan identity"));
        }
        load_plan_revision(&self.connection, plan_id, revision)
    }

    /// Validate an exact successor plan against the current active task without
    /// granting authority or changing durable state.
    ///
    /// This is the proposal boundary used before an owner is asked to approve
    /// a material revision. The later amendment still rechecks every parent
    /// identity and route under its write transaction.
    ///
    /// # Errors
    ///
    /// Rejects malformed or prose-only plans, changed goal/scope, and stale
    /// parent revisions.
    pub fn validate_durable_plan_revision(
        &self,
        scope: &ContextScope,
        task_id: TaskId,
        plan: &PlanRevisionDraft,
    ) -> Result<(), MemoryStoreError> {
        validate_plan_revision_draft(plan)?;
        if !task_id.is_v7() || scope.conversation_id.is_none() {
            return Err(MemoryStoreError::InvalidInput("plan revision proposal"));
        }
        let goal = load_goal_for_update(&self.connection, plan.goal_id)?;
        if goal.task_id != task_id
            || goal.owner_id != scope.owner_id
            || goal.profile_id != scope.profile_id
            || goal.project_id != scope.project_id
            || Some(goal.conversation_id) != scope.conversation_id
        {
            return Err(MemoryStoreError::InvalidInput(
                "plan revision proposal scope",
            ));
        }
        let current = load_current_plan_for_update(&self.connection, task_id)?;
        if current.plan_id != plan.plan_id
            || current.goal_id != plan.goal_id
            || Some(current.revision) != plan.previous_revision
            || Some(current.integrity_sha256) != plan.previous_integrity_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        if !plan_route_changed(&current, plan) {
            return Err(MemoryStoreError::InvalidInput("plan amendment route"));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_lines)] // The crash-atomic CAS write set stays visibly ordered.
fn insert_plan_amendment_records(
    transaction: &Transaction<'_>,
    request: &PlanAmendment,
    goal: &DurableGoal,
    disposition_json: &str,
    disposition_sha256: Sha256Digest,
) -> Result<PlanAmendmentReceipt, MemoryStoreError> {
    transaction.execute(
        "INSERT INTO dispositions(
            disposition_id, inbox_entry_id, kind, goal_id, plan_id,
            plan_revision, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, 'amend_active', ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            request.disposition.disposition_id.to_string(),
            request.disposition.inbox_entry_id.to_string(),
            request.plan.goal_id.to_string(),
            request.plan.plan_id.to_string(),
            u64_to_i64(request.plan.revision)?,
            request.disposition.occurred_at_ms,
            disposition_json,
            disposition_sha256.as_bytes().as_slice(),
        ],
    )?;
    let plan = plan_record(&request.plan)?;
    transaction.execute(
        "INSERT INTO plan_revisions(
            plan_id, revision, goal_id, previous_revision,
            previous_integrity_sha256, source_disposition_id, created_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            plan.plan_id.to_string(),
            u64_to_i64(plan.revision)?,
            plan.goal_id.to_string(),
            plan.previous_revision.map(u64_to_i64).transpose()?,
            plan.previous_integrity_sha256
                .map(|digest| digest.as_bytes().to_vec()),
            plan.source_disposition_id.to_string(),
            plan.created_at_ms,
            checked_json(&plan)?,
            plan.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    insert_plan_nodes(transaction, &plan)?;
    initialize_plan_node_heads(transaction, &plan)?;

    let plan_head = plan_head(&plan)?;
    let changed = transaction.execute(
        "UPDATE plan_heads
         SET revision = ?2, revision_integrity_sha256 = ?3,
             record_json = ?4, integrity_sha256 = ?5
         WHERE plan_id = ?1 AND goal_id = ?6 AND revision = ?7
           AND revision_integrity_sha256 = ?8",
        params![
            plan.plan_id.to_string(),
            u64_to_i64(plan.revision)?,
            plan.integrity_sha256.as_bytes().as_slice(),
            checked_json(&plan_head)?,
            plan_head.integrity_sha256.as_bytes().as_slice(),
            plan.goal_id.to_string(),
            plan.previous_revision.map(u64_to_i64).transpose()?,
            plan.previous_integrity_sha256
                .map(|digest| digest.as_bytes().to_vec()),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    let active_goal_head = active_goal_head(goal, &plan)?;
    let changed = transaction.execute(
        "UPDATE active_goal_heads
         SET plan_revision = ?2, plan_integrity_sha256 = ?3,
             updated_at_ms = ?4, record_json = ?5, integrity_sha256 = ?6
         WHERE task_id = ?1 AND goal_id = ?7 AND plan_id = ?8
           AND plan_revision = ?9 AND plan_integrity_sha256 = ?10",
        params![
            active_goal_head.task_id.to_string(),
            u64_to_i64(active_goal_head.plan_revision)?,
            active_goal_head.plan_integrity_sha256.as_bytes().as_slice(),
            active_goal_head.updated_at_ms,
            checked_json(&active_goal_head)?,
            active_goal_head.integrity_sha256.as_bytes().as_slice(),
            active_goal_head.goal_id.to_string(),
            active_goal_head.plan_id.to_string(),
            plan.previous_revision.map(u64_to_i64).transpose()?,
            plan.previous_integrity_sha256
                .map(|digest| digest.as_bytes().to_vec()),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    transaction.execute(
        "INSERT INTO plan_revision_events(
            event_id, plan_id, revision, event_kind, occurred_at_ms,
            payload_json
         ) VALUES (?1, ?2, ?3, 'amended', ?4, ?5)",
        params![
            request.event_id.to_string(),
            plan.plan_id.to_string(),
            u64_to_i64(plan.revision)?,
            plan.created_at_ms,
            checked_json(&serde_json::json!({
                "plan_integrity_sha256": plan.integrity_sha256,
                "previous_integrity_sha256": plan.previous_integrity_sha256,
                "source_disposition_id": request.disposition.disposition_id,
            }))?,
        ],
    )?;
    Ok(PlanAmendmentReceipt {
        plan,
        plan_head,
        active_goal_head,
        disposition_sha256,
    })
}

fn validate_causal_plan_amendment(request: &CausalPlanAmendment) -> Result<(), MemoryStoreError> {
    let replan = &request.replan;
    if !request.controller_message_id.is_v7()
        || !request.controller_inbox_entry_id.is_v7()
        || !request.event_id.is_v7()
        || !replan.replan_id.is_v7()
        || !replan.goal_id.is_v7()
        || !replan.exhausted_problem_id.is_v7()
        || !replan.exhausted_attempt_id.is_v7()
        || !replan.exhausted_candidate_id.is_v7()
        || !replan.prior_plan_id.is_v7()
        || !replan.prior_node_id.is_v7()
        || replan.prior_plan_revision == 0
        || replan.created_at_ms < 0
        || request.scope.conversation_id.is_none()
        || request.plan.goal_id != replan.goal_id
        || request.plan.plan_id != replan.prior_plan_id
        || request.plan.previous_revision != Some(replan.prior_plan_revision)
        || request.plan.previous_integrity_sha256 != Some(replan.prior_plan_integrity_sha256)
        || replan.prior_plan_revision.checked_add(1) != Some(request.plan.revision)
        || request.plan.created_at_ms < replan.created_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("causal plan amendment"));
    }
    validate_text(&request.rationale, "causal replan rationale")?;
    validate_text(&replan.new_hypothesis, "causal new hypothesis")?;
    validate_text(
        &replan.material_change_summary,
        "causal material change summary",
    )?;
    validate_text(&replan.discriminating_check, "causal discriminating check")?;
    let zero = Sha256Digest::from_bytes([0; 32]);
    if [
        replan.exhausted_lineage_sha256,
        replan.prior_plan_integrity_sha256,
        replan.failure_evidence_sha256,
        replan.prior_hypothesis_sha256,
        replan.new_hypothesis_sha256,
        replan.material_change_sha256,
        replan.discriminating_check_sha256,
        replan.requirements_sha256,
        replan.verifier_identity_sha256,
    ]
    .contains(&zero)
        || replan.prior_hypothesis_sha256 == replan.new_hypothesis_sha256
        || Sha256Digest::hash(replan.new_hypothesis.as_bytes()) != replan.new_hypothesis_sha256
        || Sha256Digest::hash(replan.material_change_summary.as_bytes())
            != replan.material_change_sha256
        || Sha256Digest::hash(replan.discriminating_check.as_bytes())
            != replan.discriminating_check_sha256
    {
        return Err(MemoryStoreError::InvalidInput("causal replan evidence"));
    }
    Ok(())
}

fn verify_causal_replan_evidence(
    evidence_store: &EvidenceStore,
    replan: &CausalReplanDraft,
) -> Result<(), MemoryStoreError> {
    for digest in [
        replan.failure_evidence_sha256,
        replan.prior_hypothesis_sha256,
        replan.new_hypothesis_sha256,
        replan.material_change_sha256,
        replan.discriminating_check_sha256,
        replan.requirements_sha256,
    ] {
        evidence_store.verify(digest)?;
    }
    Ok(())
}

fn causal_replan_disposition(request: &CausalPlanAmendment) -> Disposition {
    Disposition {
        disposition_id: request.plan.source_disposition_id,
        inbox_entry_id: request.controller_inbox_entry_id,
        kind: DispositionKind::AmendActive,
        goal_id: Some(request.replan.goal_id),
        plan_id: Some(request.plan.plan_id),
        plan_revision: Some(request.plan.revision),
        occurred_at_ms: request.replan.created_at_ms,
        rationale: request.rationale.clone(),
    }
}

fn validate_goal_scope(
    goal: &DurableGoal,
    scope: &ContextScope,
    name: &'static str,
) -> Result<(), MemoryStoreError> {
    if goal.owner_id != scope.owner_id
        || goal.profile_id != scope.profile_id
        || goal.project_id != scope.project_id
        || scope.conversation_id != Some(goal.conversation_id)
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_exhausted_replan_context(
    connection: &Connection,
    request: &CausalPlanAmendment,
    goal: &DurableGoal,
    current: &PlanRevision,
    exhausted: &ExhaustedRepairContext,
) -> Result<(), MemoryStoreError> {
    let replan = &request.replan;
    let candidate = &exhausted.terminal_candidate;
    let node_head = load_plan_node_head(
        connection,
        candidate.plan_id,
        candidate.plan_revision,
        candidate.node_id,
    )?;
    if exhausted.problem.goal_id != goal.goal_id
        || exhausted.problem.normalized_lineage_sha256 != replan.exhausted_lineage_sha256
        || exhausted.terminal_attempt.attempt_id != replan.exhausted_attempt_id
        || candidate.candidate_id != replan.exhausted_candidate_id
        || candidate.goal_id != replan.goal_id
        || candidate.plan_id != replan.prior_plan_id
        || candidate.plan_revision != replan.prior_plan_revision
        || candidate.plan_integrity_sha256 != replan.prior_plan_integrity_sha256
        || candidate.node_id != replan.prior_node_id
        || candidate.requirements_sha256 != replan.requirements_sha256
        || candidate.verifier_identity_sha256 != replan.verifier_identity_sha256
        || exhausted.terminal_event.evidence_sha256 != replan.failure_evidence_sha256
        || Sha256Digest::hash(current.reason.as_bytes()) != replan.prior_hypothesis_sha256
        || replan.created_at_ms < exhausted.head.updated_at_ms
        || current.plan_id != candidate.plan_id
        || current.revision != candidate.plan_revision
        || current.integrity_sha256 != candidate.plan_integrity_sha256
        || node_head.status != PlanNodeStatus::Verifying
        || node_head.attempt_count != candidate.node_attempt_count
        || node_head.workspace_revision.as_deref() != Some(candidate.workspace_revision.as_str())
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn reject_repeated_causal_route(
    transaction: &Transaction<'_>,
    request: &CausalPlanAmendment,
) -> Result<(), MemoryStoreError> {
    let repeated: bool = transaction.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM causal_replans
             WHERE goal_id = ?1 AND (
                 new_hypothesis_sha256 = ?2 OR
                 (material_change_kind = ?3 AND material_change_sha256 = ?4
                  AND discriminating_check_sha256 = ?5)
             )
         )",
        params![
            request.replan.goal_id.to_string(),
            request.replan.new_hypothesis_sha256.as_bytes().as_slice(),
            encode_causal_material_change(request.replan.material_change_kind),
            request.replan.material_change_sha256.as_bytes().as_slice(),
            request
                .replan
                .discriminating_check_sha256
                .as_bytes()
                .as_slice(),
        ],
        |row| row.get(0),
    )?;
    if repeated {
        return Err(MemoryStoreError::CausalReplanNotNovel);
    }
    Ok(())
}

fn ensure_causal_replan_identities_unused(
    transaction: &Transaction<'_>,
    request: &CausalPlanAmendment,
    disposition: &Disposition,
) -> Result<(), MemoryStoreError> {
    let used: bool = transaction.query_row(
        "SELECT
             EXISTS(SELECT 1 FROM messages WHERE message_id = ?1) OR
             EXISTS(SELECT 1 FROM inbox WHERE inbox_entry_id = ?2) OR
             EXISTS(SELECT 1 FROM dispositions WHERE disposition_id = ?3) OR
             EXISTS(SELECT 1 FROM causal_replans WHERE exhausted_problem_id = ?4) OR
             EXISTS(SELECT 1 FROM causal_replans WHERE exhausted_attempt_id = ?5) OR
             EXISTS(SELECT 1 FROM causal_replans WHERE exhausted_candidate_id = ?6)",
        params![
            request.controller_message_id.to_string(),
            request.controller_inbox_entry_id.to_string(),
            disposition.disposition_id.to_string(),
            request.replan.exhausted_problem_id.to_string(),
            request.replan.exhausted_attempt_id.to_string(),
            request.replan.exhausted_candidate_id.to_string(),
        ],
        |row| row.get(0),
    )?;
    if used {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn load_goal_source_branch(
    connection: &Connection,
    goal: &DurableGoal,
) -> Result<local_ai_core::BranchId, MemoryStoreError> {
    let branch_id: String = connection
        .query_row(
            "SELECT branch_id FROM messages
             WHERE message_id = ?1 AND conversation_id = ?2 AND role = 'owner'",
            params![
                goal.source_message_id.to_string(),
                goal.conversation_id.to_string()
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    parse_uuid(
        &branch_id,
        local_ai_core::BranchId::from_uuid,
        "causal replan branch ID",
    )
}

fn insert_controller_replan_message(
    transaction: &Transaction<'_>,
    request: &CausalPlanAmendment,
    goal: &DurableGoal,
    branch_id: local_ai_core::BranchId,
) -> Result<MessageRecord, MemoryStoreError> {
    let message = NewMessage {
        message_id: request.controller_message_id,
        conversation_id: goal.conversation_id,
        branch_id,
        role: MessageRole::Controller,
        content: format!(
            "causal_replan:{} exhausted_problem:{} successor_plan_revision:{}",
            request.replan.replan_id, request.replan.exhausted_problem_id, request.plan.revision
        ),
        occurred_at_ms: request.replan.created_at_ms,
        parent_message_id: Some(goal.source_message_id),
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    insert_store_message(transaction, &message)
}

fn insert_controller_replan_inbox(
    transaction: &Transaction<'_>,
    request: &CausalPlanAmendment,
    message: &MessageRecord,
) -> Result<InboxEntry, MemoryStoreError> {
    let mut inbox = InboxEntry {
        inbox_entry_id: request.controller_inbox_entry_id,
        source_message_id: message.message_id,
        conversation_id: message.conversation_id,
        branch_id: message.branch_id,
        enqueued_at_ms: message.occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    inbox.integrity_sha256 = digest_store_inbox_entry(&inbox)?;
    transaction.execute(
        "INSERT INTO inbox(
            inbox_entry_id, source_message_id, conversation_id, branch_id,
            enqueued_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            inbox.inbox_entry_id.to_string(),
            inbox.source_message_id.to_string(),
            inbox.conversation_id.to_string(),
            inbox.branch_id.to_string(),
            inbox.enqueued_at_ms,
            checked_json(&inbox)?,
            inbox.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(inbox)
}

fn causal_replan_record(
    request: &CausalPlanAmendment,
    successor: &PlanRevision,
) -> Result<CausalReplan, MemoryStoreError> {
    let draft = &request.replan;
    let mut record = CausalReplan {
        replan_id: draft.replan_id,
        goal_id: draft.goal_id,
        exhausted_problem_id: draft.exhausted_problem_id,
        exhausted_attempt_id: draft.exhausted_attempt_id,
        exhausted_candidate_id: draft.exhausted_candidate_id,
        exhausted_lineage_sha256: draft.exhausted_lineage_sha256,
        prior_plan_id: draft.prior_plan_id,
        prior_plan_revision: draft.prior_plan_revision,
        prior_plan_integrity_sha256: draft.prior_plan_integrity_sha256,
        prior_node_id: draft.prior_node_id,
        failure_evidence_sha256: draft.failure_evidence_sha256,
        prior_hypothesis_sha256: draft.prior_hypothesis_sha256,
        new_hypothesis: draft.new_hypothesis.clone(),
        new_hypothesis_sha256: draft.new_hypothesis_sha256,
        material_change_kind: draft.material_change_kind,
        material_change_summary: draft.material_change_summary.clone(),
        material_change_sha256: draft.material_change_sha256,
        discriminating_check: draft.discriminating_check.clone(),
        discriminating_check_sha256: draft.discriminating_check_sha256,
        requirements_sha256: draft.requirements_sha256,
        verifier_identity_sha256: draft.verifier_identity_sha256,
        successor_plan_revision: successor.revision,
        successor_plan_integrity_sha256: successor.integrity_sha256,
        source_message_id: request.controller_message_id,
        inbox_entry_id: request.controller_inbox_entry_id,
        source_disposition_id: successor.source_disposition_id,
        created_at_ms: draft.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_causal_replan(&record)?;
    Ok(record)
}

fn digest_causal_replan(record: &CausalReplan) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        "local-ai-causal-replan-v1",
        (
            record.replan_id,
            record.goal_id,
            record.exhausted_problem_id,
            record.exhausted_attempt_id,
            record.exhausted_candidate_id,
            record.exhausted_lineage_sha256,
            record.prior_plan_id,
            record.prior_plan_revision,
            record.prior_plan_integrity_sha256,
            record.prior_node_id,
            record.failure_evidence_sha256,
            record.prior_hypothesis_sha256,
            &record.new_hypothesis,
            record.new_hypothesis_sha256,
        ),
        (
            record.material_change_kind,
            &record.material_change_summary,
            record.material_change_sha256,
            &record.discriminating_check,
            record.discriminating_check_sha256,
            record.requirements_sha256,
            record.verifier_identity_sha256,
            record.successor_plan_revision,
            record.successor_plan_integrity_sha256,
            record.source_message_id,
            record.inbox_entry_id,
            record.source_disposition_id,
            record.created_at_ms,
        ),
    ))
}

fn insert_causal_replan(
    transaction: &Transaction<'_>,
    record: &CausalReplan,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO causal_replans(
            replan_id, goal_id, exhausted_problem_id, exhausted_attempt_id,
            exhausted_candidate_id, exhausted_lineage_sha256, plan_id,
            prior_plan_revision, prior_plan_integrity_sha256, prior_node_id,
            failure_evidence_sha256, prior_hypothesis_sha256,
            new_hypothesis_sha256, material_change_kind,
            material_change_sha256, discriminating_check_sha256,
            requirements_sha256, verifier_identity_sha256,
            successor_plan_revision, successor_plan_integrity_sha256,
            source_message_id, inbox_entry_id, source_disposition_id,
            created_at_ms, record_json, integrity_sha256
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24,
            ?25, ?26
         )",
        params![
            record.replan_id.to_string(),
            record.goal_id.to_string(),
            record.exhausted_problem_id.to_string(),
            record.exhausted_attempt_id.to_string(),
            record.exhausted_candidate_id.to_string(),
            record.exhausted_lineage_sha256.as_bytes().as_slice(),
            record.prior_plan_id.to_string(),
            u64_to_i64(record.prior_plan_revision)?,
            record.prior_plan_integrity_sha256.as_bytes().as_slice(),
            record.prior_node_id.to_string(),
            record.failure_evidence_sha256.as_bytes().as_slice(),
            record.prior_hypothesis_sha256.as_bytes().as_slice(),
            record.new_hypothesis_sha256.as_bytes().as_slice(),
            encode_causal_material_change(record.material_change_kind),
            record.material_change_sha256.as_bytes().as_slice(),
            record.discriminating_check_sha256.as_bytes().as_slice(),
            record.requirements_sha256.as_bytes().as_slice(),
            record.verifier_identity_sha256.as_bytes().as_slice(),
            u64_to_i64(record.successor_plan_revision)?,
            record.successor_plan_integrity_sha256.as_bytes().as_slice(),
            record.source_message_id.to_string(),
            record.inbox_entry_id.to_string(),
            record.source_disposition_id.to_string(),
            record.created_at_ms,
            checked_json(record)?,
            record.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_causal_replan_optional(
    connection: &Connection,
    replan_id: CausalReplanId,
) -> Result<Option<CausalReplan>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM causal_replans WHERE replan_id = ?1",
            [replan_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            let record: CausalReplan = serde_json::from_str(&json)?;
            let digest = decode_digest(&digest)?;
            if record.replan_id != replan_id
                || record.integrity_sha256 != digest
                || digest_causal_replan(&record)? != digest
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(record)
        })
        .transpose()
}

fn load_controller_replan_message(
    connection: &Connection,
    message_id: MessageId,
    replan: &CausalReplan,
) -> Result<MessageRecord, MemoryStoreError> {
    let stored: (
        i64,
        String,
        String,
        String,
        String,
        i64,
        Option<String>,
        Vec<u8>,
    ) = connection
        .query_row(
            "SELECT seq, conversation_id, branch_id, role, content,
                    occurred_at_ms, parent_message_id, integrity_sha256
             FROM messages WHERE message_id = ?1",
            [message_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let conversation_id = parse_uuid(
        &stored.1,
        local_ai_core::ConversationId::from_uuid,
        "causal replan conversation ID",
    )?;
    let branch_id = parse_uuid(
        &stored.2,
        local_ai_core::BranchId::from_uuid,
        "causal replan branch ID",
    )?;
    let parent_message_id = stored
        .6
        .as_deref()
        .map(|value| {
            parse_uuid(
                value,
                MessageId::from_uuid,
                "causal replan parent message ID",
            )
        })
        .transpose()?;
    let record = MessageRecord {
        seq: i64_to_u64(stored.0)?,
        message_id,
        conversation_id,
        branch_id,
        role: MessageRole::Controller,
        content: stored.4,
        occurred_at_ms: stored.5,
        parent_message_id,
        retry_of_message_id: None,
        edit_of_message_id: None,
        integrity_sha256: decode_digest(&stored.7)?,
    };
    let draft = NewMessage {
        message_id: record.message_id,
        conversation_id: record.conversation_id,
        branch_id: record.branch_id,
        role: record.role,
        content: record.content.clone(),
        occurred_at_ms: record.occurred_at_ms,
        parent_message_id: record.parent_message_id,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    if replan.source_message_id != message_id
        || stored.3 != "controller"
        || record.occurred_at_ms != replan.created_at_ms
        || digest_json(&draft)? != record.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn load_controller_replan_inbox(
    connection: &Connection,
    inbox_entry_id: InboxEntryId,
    replan: &CausalReplan,
) -> Result<InboxEntry, MemoryStoreError> {
    let (json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM inbox WHERE inbox_entry_id = ?1",
            [inbox_entry_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: InboxEntry = serde_json::from_str(&json)?;
    let digest = decode_digest(&digest)?;
    if replan.inbox_entry_id != inbox_entry_id
        || record.inbox_entry_id != inbox_entry_id
        || record.source_message_id != replan.source_message_id
        || record.enqueued_at_ms != replan.created_at_ms
        || record.integrity_sha256 != digest
        || digest_store_inbox_entry(&record)? != digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

const fn encode_causal_material_change(value: CausalMaterialChangeKind) -> &'static str {
    match value {
        CausalMaterialChangeKind::Algorithm => "algorithm",
        CausalMaterialChangeKind::Dependency => "dependency",
        CausalMaterialChangeKind::Tool => "tool",
        CausalMaterialChangeKind::Decomposition => "decomposition",
        CausalMaterialChangeKind::Interface => "interface",
        CausalMaterialChangeKind::ModelRoute => "model_route",
        CausalMaterialChangeKind::ResearchedTechnique => "researched_technique",
    }
}

fn validate_start_request(request: &GoalPlanStart) -> Result<(), MemoryStoreError> {
    let goal = &request.goal;
    let plan = &request.plan;
    let disposition = &request.disposition;
    if !goal.goal_id.is_v7()
        || !goal.owner_id.is_v7()
        || !goal.conversation_id.is_v7()
        || !goal.task_id.is_v7()
        || !goal.source_message_id.is_v7()
        || !plan.plan_id.is_v7()
        || !plan.source_disposition_id.is_v7()
        || !disposition.disposition_id.is_v7()
        || !disposition.inbox_entry_id.is_v7()
        || !request.event_id.is_v7()
        || request.scope.owner_id != goal.owner_id
        || request.scope.profile_id != goal.profile_id
        || request.scope.project_id != goal.project_id
        || request.scope.conversation_id != Some(goal.conversation_id)
        || disposition.kind != DispositionKind::AmendActive
        || disposition.goal_id != Some(goal.goal_id)
        || disposition.plan_id != Some(plan.plan_id)
        || disposition.plan_revision != Some(1)
        || plan.goal_id != goal.goal_id
        || plan.revision != 1
        || plan.previous_revision.is_some()
        || plan.previous_integrity_sha256.is_some()
        || plan.source_disposition_id != disposition.disposition_id
        || goal.created_at_ms < 0
        || disposition.occurred_at_ms < 0
        || plan.created_at_ms < disposition.occurred_at_ms
        || plan.created_at_ms < goal.created_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("initial goal and plan"));
    }
    validate_objective(&goal.immutable_objective, "goal objective")?;
    validate_text(&disposition.rationale, "disposition rationale")?;
    validate_text_list(&goal.success_criteria, false, "success criteria")?;
    validate_text_list(&goal.constraints, true, "goal constraints")?;
    validate_text_list(&goal.non_goals, true, "goal non-goals")?;
    validate_text(&plan.reason, "plan reason")?;
    if plan.budgets.is_empty() || plan.budgets.len() > 64 {
        return Err(MemoryStoreError::InvalidInput("plan budgets"));
    }
    for (key, value) in &plan.budgets {
        validate_key(key, "plan budget key")?;
        if *value == 0 {
            return Err(MemoryStoreError::InvalidInput("plan budget value"));
        }
    }
    validate_nodes(&plan.nodes)?;
    validate_new_node_completion_policy(&plan.nodes)
}

fn validate_amendment_request(request: &PlanAmendment) -> Result<(), MemoryStoreError> {
    let plan = &request.plan;
    let disposition = &request.disposition;
    validate_plan_revision_draft(plan)?;
    if !disposition.disposition_id.is_v7()
        || !disposition.inbox_entry_id.is_v7()
        || !request.event_id.is_v7()
        || request.scope.conversation_id.is_none()
        || disposition.kind != DispositionKind::AmendActive
        || disposition.goal_id != Some(plan.goal_id)
        || disposition.plan_id != Some(plan.plan_id)
        || disposition.plan_revision != Some(plan.revision)
        || plan.source_disposition_id != disposition.disposition_id
        || disposition.occurred_at_ms < 0
        || plan.created_at_ms < disposition.occurred_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("plan amendment"));
    }
    validate_text(&disposition.rationale, "disposition rationale")?;
    Ok(())
}

fn validate_plan_revision_draft(plan: &PlanRevisionDraft) -> Result<(), MemoryStoreError> {
    if !plan.plan_id.is_v7()
        || !plan.goal_id.is_v7()
        || !plan.source_disposition_id.is_v7()
        || plan.revision <= 1
        || plan.previous_revision != Some(plan.revision - 1)
        || plan.previous_integrity_sha256.is_none()
        || plan.created_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("plan revision proposal"));
    }
    validate_text(&plan.reason, "plan reason")?;
    validate_plan_budgets(&plan.budgets)?;
    validate_nodes(&plan.nodes)?;
    validate_new_node_completion_policy(&plan.nodes)
}

fn validate_plan_budgets(budgets: &BTreeMap<String, u64>) -> Result<(), MemoryStoreError> {
    if budgets.is_empty() || budgets.len() > 64 {
        return Err(MemoryStoreError::InvalidInput("plan budgets"));
    }
    for (key, value) in budgets {
        validate_key(key, "plan budget key")?;
        if *value == 0 {
            return Err(MemoryStoreError::InvalidInput("plan budget value"));
        }
    }
    Ok(())
}

fn plan_route_changed(current: &PlanRevision, candidate: &PlanRevisionDraft) -> bool {
    if current.budgets != candidate.budgets || current.nodes.len() != candidate.nodes.len() {
        return true;
    }
    let current_nodes = current
        .nodes
        .iter()
        .map(|node| (node.node_id, node))
        .collect::<BTreeMap<_, _>>();
    candidate.nodes.iter().any(|candidate| {
        let Some(prior) = current_nodes.get(&candidate.node_id) else {
            return true;
        };
        prior.parent_node_id != candidate.parent_node_id
            || !same_set(&prior.dependencies, &candidate.dependencies)
            || prior.kind != candidate.kind
            || !same_set(&prior.editable_scope, &candidate.editable_scope)
            || !same_set(&prior.expected_artifacts, &candidate.expected_artifacts)
            || !same_set(&prior.verification_keys, &candidate.verification_keys)
            || !same_set(
                &prior.capability_requirements,
                &candidate.capability_requirements,
            )
            || prior.tool_focus != candidate.tool_focus
            || !same_set(
                &prior.resource_requirements,
                &candidate.resource_requirements,
            )
            || prior.attempt_limit != candidate.attempt_limit
            || prior.completion_audit_required != candidate.completion_audit_required
    })
}

fn validate_new_node_completion_policy(
    nodes: &[PlanNodeDefinition],
) -> Result<(), MemoryStoreError> {
    if nodes.iter().any(|node| {
        (!node.verification_keys.is_empty() || !node.expected_artifacts.is_empty())
            && !node.completion_audit_required
    }) {
        return Err(MemoryStoreError::InvalidInput(
            "consequential node completion audit",
        ));
    }
    Ok(())
}

fn same_set<T: Ord>(left: &[T], right: &[T]) -> bool {
    left.len() == right.len()
        && left.iter().collect::<BTreeSet<_>>() == right.iter().collect::<BTreeSet<_>>()
}

fn validate_node_transition_request(request: &PlanNodeTransition) -> Result<(), MemoryStoreError> {
    if !request.event_id.is_v7()
        || !request.plan_id.is_v7()
        || !request.node_id.is_v7()
        || request.plan_revision == 0
        || request.expected_status == request.status
        || request.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("plan node transition"));
    }
    validate_text(&request.rationale, "plan node transition rationale")?;
    if let Some(workspace_revision) = &request.workspace_revision {
        validate_workspace_revision(workspace_revision)?;
    }
    if request.evidence.len() > MAX_LIST_ITEMS {
        return Err(MemoryStoreError::InvalidInput("plan node evidence"));
    }
    let mut identities = BTreeSet::new();
    let mut requirements = BTreeSet::new();
    for evidence in &request.evidence {
        validate_text(&evidence.evidence_id, "plan evidence ID")?;
        validate_workspace_revision(&evidence.workspace_revision)?;
        if evidence.observed_at_ms < 0 || evidence.observed_at_ms > request.occurred_at_ms {
            return Err(MemoryStoreError::InvalidInput("plan evidence time"));
        }
        match (&evidence.verification_key, &evidence.artifact_path) {
            (Some(key), None) => validate_key(key, "plan evidence verification key")?,
            (None, Some(path)) => validate_paths(
                std::slice::from_ref(path),
                false,
                false,
                "plan evidence artifact path",
            )?,
            _ => return Err(MemoryStoreError::InvalidInput("plan evidence requirement")),
        }
        if !identities.insert(evidence.evidence_id.as_str())
            || !requirements.insert((
                evidence.verification_key.as_deref(),
                evidence.artifact_path.as_deref(),
            ))
        {
            return Err(MemoryStoreError::InvalidInput("duplicate plan evidence"));
        }
    }
    Ok(())
}

fn validate_workspace_revision(value: &str) -> Result<(), MemoryStoreError> {
    if value.trim() != value || value.is_empty() || value.len() > 1024 || value.contains('\0') {
        return Err(MemoryStoreError::InvalidInput("workspace revision"));
    }
    Ok(())
}

fn validate_nodes(nodes: &[PlanNodeDefinition]) -> Result<(), MemoryStoreError> {
    if nodes.is_empty() || nodes.len() > MAX_PLAN_NODES {
        return Err(MemoryStoreError::InvalidInput("plan node count"));
    }
    let ids = nodes
        .iter()
        .map(|node| node.node_id)
        .collect::<BTreeSet<_>>();
    if ids.len() != nodes.len() || ids.iter().any(|node_id| !node_id.is_v7()) {
        return Err(MemoryStoreError::InvalidInput("plan node identity"));
    }
    let mut incoming = BTreeMap::new();
    let mut outgoing = BTreeMap::<PlanNodeId, BTreeSet<PlanNodeId>>::new();
    for node in nodes {
        validate_objective(&node.objective, "plan node objective")?;
        validate_paths(&node.editable_scope, false, true, "editable scope")?;
        validate_paths(&node.expected_artifacts, true, false, "expected artifacts")?;
        validate_key_list(&node.verification_keys, false, "verification keys")?;
        validate_key_list(
            &node.capability_requirements,
            true,
            "capability requirements",
        )?;
        if let Some(focus) = &node.tool_focus {
            if focus.preferred_tools.is_empty() || focus.preferred_tools.len() > 3 {
                return Err(MemoryStoreError::InvalidInput("plan tool focus size"));
            }
            validate_key_list(&focus.preferred_tools, false, "plan preferred tools")?;
            validate_text(&focus.reason, "plan tool focus reason")?;
        }
        validate_key_list(&node.resource_requirements, true, "resource requirements")?;
        if node.attempt_limit == 0 || node.attempt_limit > 1_000 {
            return Err(MemoryStoreError::InvalidInput("attempt limit"));
        }
        let mut predecessors = BTreeSet::new();
        if let Some(parent) = node.parent_node_id {
            if !ids.contains(&parent) || parent == node.node_id {
                return Err(MemoryStoreError::InvalidInput("plan parent"));
            }
            predecessors.insert(parent);
        }
        for dependency in &node.dependencies {
            if !ids.contains(dependency) || *dependency == node.node_id {
                return Err(MemoryStoreError::InvalidInput("plan dependency"));
            }
            predecessors.insert(*dependency);
        }
        incoming.insert(node.node_id, predecessors.len());
        for predecessor in predecessors {
            outgoing
                .entry(predecessor)
                .or_default()
                .insert(node.node_id);
        }
    }
    let mut ready = incoming
        .iter()
        .filter_map(|(node_id, count)| (*count == 0).then_some(*node_id))
        .collect::<VecDeque<_>>();
    let mut visited = 0;
    while let Some(node_id) = ready.pop_front() {
        visited += 1;
        if let Some(children) = outgoing.get(&node_id) {
            for child in children {
                let count = incoming
                    .get_mut(child)
                    .ok_or(MemoryStoreError::InvalidInput("plan graph"))?;
                *count = count.saturating_sub(1);
                if *count == 0 {
                    ready.push_back(*child);
                }
            }
        }
    }
    if visited != nodes.len() {
        return Err(MemoryStoreError::InvalidInput("cyclic plan graph"));
    }
    Ok(())
}

fn validate_inbox_scope(
    transaction: &Transaction<'_>,
    request: &GoalPlanStart,
) -> Result<(), MemoryStoreError> {
    let stored: (
        String,
        String,
        String,
        i64,
        String,
        Option<String>,
        Option<String>,
        String,
    ) = transaction
        .query_row(
            "SELECT i.source_message_id, i.conversation_id, i.branch_id,
                        i.enqueued_at_ms, c.owner_id, c.profile_id, c.project_id,
                        m.role
                 FROM inbox i
                 JOIN conversations c ON c.conversation_id = i.conversation_id
                 JOIN messages m ON m.message_id = i.source_message_id
                 WHERE i.inbox_entry_id = ?1",
            [request.disposition.inbox_entry_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    if stored.0 != request.goal.source_message_id.to_string()
        || stored.1 != request.goal.conversation_id.to_string()
        || stored.4 != request.goal.owner_id.to_string()
        || stored.5 != request.goal.profile_id.map(|value| value.to_string())
        || stored.6 != request.goal.project_id.map(|value| value.to_string())
        || stored.7 != "owner"
        || request.disposition.occurred_at_ms < stored.3
        || request.goal.created_at_ms < stored.3
    {
        return Err(MemoryStoreError::InvalidInput("goal source scope"));
    }
    Ok(())
}

fn validate_disposition_inbox_scope(
    transaction: &Transaction<'_>,
    scope: &ContextScope,
    disposition: &Disposition,
) -> Result<(), MemoryStoreError> {
    let stored: (String, i64, String, Option<String>, Option<String>, String) = transaction
        .query_row(
            "SELECT i.conversation_id, i.enqueued_at_ms, c.owner_id,
                    c.profile_id, c.project_id, m.role
             FROM inbox i
             JOIN conversations c ON c.conversation_id = i.conversation_id
             JOIN messages m ON m.message_id = i.source_message_id
             WHERE i.inbox_entry_id = ?1",
            [disposition.inbox_entry_id.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    if Some(stored.0) != scope.conversation_id.map(|value| value.to_string())
        || stored.2 != scope.owner_id.to_string()
        || stored.3 != scope.profile_id.map(|value| value.to_string())
        || stored.4 != scope.project_id.map(|value| value.to_string())
        || stored.5 != "owner"
        || disposition.occurred_at_ms < stored.1
    {
        return Err(MemoryStoreError::InvalidInput("disposition inbox scope"));
    }
    Ok(())
}

fn initialize_plan_node_heads(
    transaction: &Transaction<'_>,
    plan: &PlanRevision,
) -> Result<(), MemoryStoreError> {
    for node in &plan.nodes {
        let status = if node.dependencies.is_empty() {
            PlanNodeStatus::Ready
        } else {
            PlanNodeStatus::Pending
        };
        let mut head = PlanNodeHead {
            plan_id: plan.plan_id,
            plan_revision: plan.revision,
            node_id: node.node_id,
            status,
            attempt_count: 0,
            last_event_id: None,
            updated_at_ms: plan.created_at_ms,
            workspace_revision: None,
            evidence: Vec::new(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        head.integrity_sha256 = digest_plan_node_head(&head)?;
        transaction.execute(
            "INSERT INTO plan_node_heads(
                plan_id, plan_revision, node_id, status, attempt_count,
                last_event_id, updated_at_ms, workspace_revision, record_json,
                integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, 0, NULL, ?5, NULL, ?6, ?7)",
            params![
                head.plan_id.to_string(),
                u64_to_i64(head.plan_revision)?,
                head.node_id.to_string(),
                encode_plan_node_status(head.status),
                head.updated_at_ms,
                checked_json(&head)?,
                head.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn backfill_plan_node_heads(
    transaction: &Transaction<'_>,
) -> Result<(), MemoryStoreError> {
    let records = {
        let mut statement = transaction
            .prepare("SELECT record_json FROM plan_revisions ORDER BY plan_id, revision")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for record_json in records {
        let plan: PlanRevision = serde_json::from_str(&record_json)?;
        if plan.integrity_sha256 != digest_plan(&plan)? {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        initialize_plan_node_heads(transaction, &plan)?;
    }
    Ok(())
}

fn insert_plan_nodes(
    transaction: &Transaction<'_>,
    plan: &PlanRevision,
) -> Result<(), MemoryStoreError> {
    let mut inserted = BTreeSet::new();
    while inserted.len() < plan.nodes.len() {
        let mut advanced = false;
        for node in &plan.nodes {
            if inserted.contains(&node.node_id)
                || node
                    .parent_node_id
                    .is_some_and(|parent| !inserted.contains(&parent))
            {
                continue;
            }
            let node_json = checked_json(node)?;
            let digest = Sha256Digest::hash(node_json.as_bytes());
            transaction.execute(
                "INSERT INTO plan_nodes(
                    plan_id, plan_revision, node_id, parent_node_id,
                    record_json, integrity_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    plan.plan_id.to_string(),
                    u64_to_i64(plan.revision)?,
                    node.node_id.to_string(),
                    node.parent_node_id.map(|value| value.to_string()),
                    node_json,
                    digest.as_bytes().as_slice(),
                ],
            )?;
            inserted.insert(node.node_id);
            advanced = true;
        }
        if !advanced {
            return Err(MemoryStoreError::InvalidInput("plan parent order"));
        }
    }
    for node in &plan.nodes {
        for dependency in &node.dependencies {
            transaction.execute(
                "INSERT INTO plan_node_dependencies(
                    plan_id, plan_revision, node_id, dependency_node_id
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    plan.plan_id.to_string(),
                    u64_to_i64(plan.revision)?,
                    node.node_id.to_string(),
                    dependency.to_string(),
                ],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn load_goal_for_update(
    connection: &Connection,
    goal_id: GoalId,
) -> Result<DurableGoal, MemoryStoreError> {
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM durable_goals WHERE goal_id = ?1",
            [goal_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let goal: DurableGoal = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if goal.goal_id != goal_id
        || goal.integrity_sha256 != stored_digest
        || digest_goal(&goal)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(goal)
}

fn load_current_plan_for_update(
    connection: &Connection,
    task_id: TaskId,
) -> Result<PlanRevision, MemoryStoreError> {
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT p.record_json, p.integrity_sha256
             FROM active_goal_heads a
             JOIN plan_revisions p ON p.plan_id = a.plan_id
                AND p.revision = a.plan_revision
             WHERE a.task_id = ?1",
            [task_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let plan: PlanRevision = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if plan.integrity_sha256 != stored_digest || digest_plan(&plan)? != stored_digest {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(plan)
}

pub(crate) fn load_plan_revision(
    connection: &Connection,
    plan_id: PlanId,
    revision: u64,
) -> Result<PlanRevision, MemoryStoreError> {
    let (record_json, stored_digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM plan_revisions
             WHERE plan_id = ?1 AND revision = ?2",
            params![plan_id.to_string(), u64_to_i64(revision)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let plan: PlanRevision = serde_json::from_str(&record_json)?;
    let stored_digest = decode_digest(&stored_digest)?;
    if plan.plan_id != plan_id
        || plan.revision != revision
        || plan.integrity_sha256 != stored_digest
        || digest_plan(&plan)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(plan)
}

pub(crate) fn load_plan_node_head(
    connection: &Connection,
    plan_id: PlanId,
    revision: u64,
    node_id: PlanNodeId,
) -> Result<PlanNodeHead, MemoryStoreError> {
    let stored: (
        String,
        i64,
        Option<String>,
        i64,
        Option<String>,
        String,
        Vec<u8>,
    ) = connection
        .query_row(
            "SELECT status, attempt_count, last_event_id, updated_at_ms,
                    workspace_revision, record_json, integrity_sha256
             FROM plan_node_heads
             WHERE plan_id = ?1 AND plan_revision = ?2 AND node_id = ?3",
            params![
                plan_id.to_string(),
                u64_to_i64(revision)?,
                node_id.to_string(),
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let head: PlanNodeHead = serde_json::from_str(&stored.5)?;
    let stored_digest = decode_digest(&stored.6)?;
    if head.plan_id != plan_id
        || head.plan_revision != revision
        || head.node_id != node_id
        || encode_plan_node_status(head.status) != stored.0
        || i64::from(head.attempt_count) != stored.1
        || head.last_event_id.map(|value| value.to_string()) != stored.2
        || head.updated_at_ms != stored.3
        || head.workspace_revision != stored.4
        || head.integrity_sha256 != stored_digest
        || digest_plan_node_head(&head)? != stored_digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(head)
}

fn load_amendment_receipt(
    connection: &Connection,
    plan_id: PlanId,
    revision: u64,
    disposition_sha256: Sha256Digest,
) -> Result<PlanAmendmentReceipt, MemoryStoreError> {
    let plan = load_plan_revision(connection, plan_id, revision)?;
    let goal = load_goal_for_update(connection, plan.goal_id)?;
    Ok(PlanAmendmentReceipt {
        plan_head: plan_head(&plan)?,
        active_goal_head: active_goal_head(&goal, &plan)?,
        plan,
        disposition_sha256,
    })
}

fn plan_event_matches(
    connection: &Connection,
    plan_id: PlanId,
    revision: u64,
    event_id: EventId,
) -> Result<bool, MemoryStoreError> {
    let stored: Option<String> = connection
        .query_row(
            "SELECT event_id FROM plan_revision_events
             WHERE plan_id = ?1 AND revision = ?2",
            params![plan_id.to_string(), u64_to_i64(revision)?],
            |row| row.get(0),
        )
        .optional()?;
    Ok(stored == Some(event_id.to_string()))
}

fn validate_node_state_change(
    connection: &Connection,
    definition: &PlanNodeDefinition,
    prior: &PlanNodeHead,
    request: &PlanNodeTransition,
    plan: &PlanRevision,
) -> Result<(), MemoryStoreError> {
    if !legal_node_state_change(prior.status, request.status) {
        return Err(MemoryStoreError::InvalidInput("plan node state transition"));
    }
    if matches!(
        request.status,
        PlanNodeStatus::Ready
            | PlanNodeStatus::InProgress
            | PlanNodeStatus::Verifying
            | PlanNodeStatus::Completed
    ) {
        require_completed_dependencies(connection, plan, definition)?;
    }
    if request.status == PlanNodeStatus::Completed {
        require_completed_children(connection, plan, definition)?;
        validate_completion_evidence(definition, request)?;
        crate::completion::require_audited_completion(
            connection, definition, prior, request, plan,
        )?;
    } else {
        validate_noncompletion_evidence(request)?;
    }
    if matches!(
        request.status,
        PlanNodeStatus::InProgress
            | PlanNodeStatus::Blocked
            | PlanNodeStatus::Verifying
            | PlanNodeStatus::Completed
            | PlanNodeStatus::Failed
    ) && request.workspace_revision.is_none()
    {
        return Err(MemoryStoreError::InvalidInput(
            "plan node workspace revision",
        ));
    }
    Ok(())
}

const fn legal_node_state_change(prior: PlanNodeStatus, next: PlanNodeStatus) -> bool {
    matches!(
        (prior, next),
        (
            PlanNodeStatus::Pending | PlanNodeStatus::Blocked | PlanNodeStatus::Failed,
            PlanNodeStatus::Ready
        ) | (
            PlanNodeStatus::Pending
                | PlanNodeStatus::Ready
                | PlanNodeStatus::InProgress
                | PlanNodeStatus::Blocked
                | PlanNodeStatus::Verifying,
            PlanNodeStatus::Cancelled
        ) | (
            PlanNodeStatus::Ready | PlanNodeStatus::Verifying,
            PlanNodeStatus::InProgress
        ) | (
            PlanNodeStatus::InProgress | PlanNodeStatus::Verifying,
            PlanNodeStatus::Blocked
        ) | (
            PlanNodeStatus::InProgress,
            PlanNodeStatus::Verifying | PlanNodeStatus::Failed
        ) | (
            PlanNodeStatus::Blocked | PlanNodeStatus::Verifying,
            PlanNodeStatus::Failed
        ) | (PlanNodeStatus::Verifying, PlanNodeStatus::Completed)
    )
}

fn require_completed_dependencies(
    connection: &Connection,
    plan: &PlanRevision,
    definition: &PlanNodeDefinition,
) -> Result<(), MemoryStoreError> {
    for dependency in &definition.dependencies {
        let head = load_plan_node_head(connection, plan.plan_id, plan.revision, *dependency)?;
        if head.status != PlanNodeStatus::Completed {
            return Err(MemoryStoreError::InvalidInput(
                "plan node dependency incomplete",
            ));
        }
    }
    Ok(())
}

fn require_completed_children(
    connection: &Connection,
    plan: &PlanRevision,
    definition: &PlanNodeDefinition,
) -> Result<(), MemoryStoreError> {
    for child in plan
        .nodes
        .iter()
        .filter(|node| node.parent_node_id == Some(definition.node_id))
    {
        let head = load_plan_node_head(connection, plan.plan_id, plan.revision, child.node_id)?;
        if head.status != PlanNodeStatus::Completed {
            return Err(MemoryStoreError::InvalidInput("plan node child incomplete"));
        }
    }
    Ok(())
}

fn validate_completion_evidence(
    definition: &PlanNodeDefinition,
    request: &PlanNodeTransition,
) -> Result<(), MemoryStoreError> {
    let workspace_revision =
        request
            .workspace_revision
            .as_deref()
            .ok_or(MemoryStoreError::InvalidInput(
                "completion workspace revision",
            ))?;
    let expected_keys = definition
        .verification_keys
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let expected_artifacts = definition
        .expected_artifacts
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let actual_keys = request
        .evidence
        .iter()
        .filter_map(|evidence| evidence.verification_key.as_deref())
        .collect::<BTreeSet<_>>();
    let actual_artifacts = request
        .evidence
        .iter()
        .filter_map(|evidence| evidence.artifact_path.as_deref())
        .collect::<BTreeSet<_>>();
    if actual_keys != expected_keys
        || actual_artifacts != expected_artifacts
        || request
            .evidence
            .iter()
            .any(|evidence| !evidence.passed || evidence.workspace_revision != workspace_revision)
    {
        return Err(MemoryStoreError::InvalidInput("completion evidence"));
    }
    Ok(())
}

fn validate_noncompletion_evidence(request: &PlanNodeTransition) -> Result<(), MemoryStoreError> {
    if request.evidence.is_empty() {
        return Ok(());
    }
    let Some(workspace_revision) = &request.workspace_revision else {
        return Err(MemoryStoreError::InvalidInput(
            "plan node evidence revision",
        ));
    };
    if request
        .evidence
        .iter()
        .any(|evidence| &evidence.workspace_revision != workspace_revision)
    {
        return Err(MemoryStoreError::InvalidInput(
            "plan node evidence revision",
        ));
    }
    Ok(())
}

fn load_start_receipt(
    connection: &rusqlite::Connection,
    goal_id: GoalId,
    plan_id: PlanId,
    disposition_sha256: Sha256Digest,
) -> Result<GoalPlanStartReceipt, MemoryStoreError> {
    let goal: DurableGoal = load_json(
        connection,
        "SELECT record_json FROM durable_goals WHERE goal_id = ?1",
        goal_id.to_string(),
    )?;
    let plan = load_plan_revision(connection, plan_id, 1)?;
    let plan_head = plan_head(&plan)?;
    let active_goal_head = active_goal_head(&goal, &plan)?;
    if goal.integrity_sha256 != digest_goal(&goal)?
        || plan.integrity_sha256 != digest_plan(&plan)?
        || plan_head.integrity_sha256 != digest_plan_head(&plan_head)?
        || active_goal_head.integrity_sha256 != digest_active_goal_head(&active_goal_head)?
        || plan.goal_id != goal.goal_id
        || plan.plan_id != plan_head.plan_id
        || plan.revision != plan_head.revision
        || plan.integrity_sha256 != plan_head.revision_integrity_sha256
        || active_goal_head.goal_id != goal.goal_id
        || active_goal_head.plan_id != plan.plan_id
        || active_goal_head.plan_revision != plan.revision
        || active_goal_head.plan_integrity_sha256 != plan.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(GoalPlanStartReceipt {
        goal,
        plan,
        plan_head,
        active_goal_head,
        disposition_sha256,
    })
}

fn load_active_receipt(
    connection: &Connection,
    goal_id: GoalId,
    plan_id: PlanId,
    disposition_sha256: Sha256Digest,
) -> Result<GoalPlanStartReceipt, MemoryStoreError> {
    let goal = load_goal_for_update(connection, goal_id)?;
    let plan = load_current_plan_for_update(connection, goal.task_id)?;
    let plan_head: PlanHead = load_json(
        connection,
        "SELECT record_json FROM plan_heads WHERE plan_id = ?1",
        plan_id.to_string(),
    )?;
    let active_goal_head: ActiveGoalHead = load_json(
        connection,
        "SELECT record_json FROM active_goal_heads WHERE task_id = ?1",
        goal.task_id.to_string(),
    )?;
    if plan.plan_id != plan_id
        || plan_head.integrity_sha256 != digest_plan_head(&plan_head)?
        || active_goal_head.integrity_sha256 != digest_active_goal_head(&active_goal_head)?
        || plan.goal_id != goal.goal_id
        || plan.plan_id != plan_head.plan_id
        || plan.revision != plan_head.revision
        || plan.integrity_sha256 != plan_head.revision_integrity_sha256
        || active_goal_head.goal_id != goal.goal_id
        || active_goal_head.plan_id != plan.plan_id
        || active_goal_head.plan_revision != plan.revision
        || active_goal_head.plan_integrity_sha256 != plan.integrity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(GoalPlanStartReceipt {
        goal,
        plan,
        plan_head,
        active_goal_head,
        disposition_sha256,
    })
}

fn load_json<T: for<'de> Deserialize<'de>>(
    connection: &rusqlite::Connection,
    sql: &str,
    key: String,
) -> Result<T, MemoryStoreError> {
    let json = connection
        .query_row(sql, [key], |row| row.get::<_, String>(0))
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    Ok(serde_json::from_str(&json)?)
}

fn goal_record(draft: &DurableGoalDraft) -> Result<DurableGoal, MemoryStoreError> {
    let mut record = DurableGoal {
        goal_id: draft.goal_id,
        owner_id: draft.owner_id,
        profile_id: draft.profile_id,
        project_id: draft.project_id,
        conversation_id: draft.conversation_id,
        task_id: draft.task_id,
        source_message_id: draft.source_message_id,
        immutable_objective: draft.immutable_objective.clone(),
        success_criteria: draft.success_criteria.clone(),
        constraints: draft.constraints.clone(),
        non_goals: draft.non_goals.clone(),
        created_at_ms: draft.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_goal(&record)?;
    Ok(record)
}

fn plan_record(draft: &PlanRevisionDraft) -> Result<PlanRevision, MemoryStoreError> {
    let mut record = PlanRevision {
        plan_id: draft.plan_id,
        goal_id: draft.goal_id,
        revision: draft.revision,
        previous_revision: draft.previous_revision,
        previous_integrity_sha256: draft.previous_integrity_sha256,
        source_disposition_id: draft.source_disposition_id,
        reason: draft.reason.clone(),
        budgets: draft.budgets.clone(),
        nodes: draft.nodes.clone(),
        created_at_ms: draft.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_plan(&record)?;
    Ok(record)
}

fn plan_head(plan: &PlanRevision) -> Result<PlanHead, MemoryStoreError> {
    let mut head = PlanHead {
        plan_id: plan.plan_id,
        goal_id: plan.goal_id,
        revision: plan.revision,
        revision_integrity_sha256: plan.integrity_sha256,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_plan_head(&head)?;
    Ok(head)
}

fn active_goal_head(
    goal: &DurableGoal,
    plan: &PlanRevision,
) -> Result<ActiveGoalHead, MemoryStoreError> {
    let mut head = ActiveGoalHead {
        task_id: goal.task_id,
        goal_id: goal.goal_id,
        plan_id: plan.plan_id,
        plan_revision: plan.revision,
        plan_integrity_sha256: plan.integrity_sha256,
        updated_at_ms: plan.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_active_goal_head(&head)?;
    Ok(head)
}

fn digest_goal(goal: &DurableGoal) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        goal.goal_id,
        goal.owner_id,
        goal.profile_id,
        goal.project_id,
        goal.conversation_id,
        goal.task_id,
        goal.source_message_id,
        &goal.immutable_objective,
        &goal.success_criteria,
        &goal.constraints,
        &goal.non_goals,
        goal.created_at_ms,
    ))
}

fn digest_plan(plan: &PlanRevision) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        plan.plan_id,
        plan.goal_id,
        plan.revision,
        plan.previous_revision,
        plan.previous_integrity_sha256,
        plan.source_disposition_id,
        &plan.reason,
        &plan.budgets,
        &plan.nodes,
        plan.created_at_ms,
    ))
}

fn digest_plan_head(head: &PlanHead) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        head.plan_id,
        head.goal_id,
        head.revision,
        head.revision_integrity_sha256,
    ))
}

fn digest_active_goal_head(head: &ActiveGoalHead) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        head.task_id,
        head.goal_id,
        head.plan_id,
        head.plan_revision,
        head.plan_integrity_sha256,
        head.updated_at_ms,
    ))
}

fn digest_plan_node_head(head: &PlanNodeHead) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        head.plan_id,
        head.plan_revision,
        head.node_id,
        head.status,
        head.attempt_count,
        head.last_event_id,
        head.updated_at_ms,
        &head.workspace_revision,
        &head.evidence,
    ))
}

fn digest_plan_node_event(event: &PlanNodeEvent) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        event.event_id,
        event.plan_id,
        event.plan_revision,
        event.node_id,
        event.prior_status,
        event.status,
        event.attempt_count,
        event.occurred_at_ms,
        &event.workspace_revision,
        &event.evidence,
        &event.rationale,
    ))
}

fn verify_plan_node_event(event: &PlanNodeEvent) -> Result<(), MemoryStoreError> {
    if !event.event_id.is_v7()
        || !event.plan_id.is_v7()
        || !event.node_id.is_v7()
        || event.plan_revision == 0
        || event.integrity_sha256 != digest_plan_node_event(event)?
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn event_matches_request(event: &PlanNodeEvent, request: &PlanNodeTransition) -> bool {
    event.event_id == request.event_id
        && event.plan_id == request.plan_id
        && event.plan_revision == request.plan_revision
        && event.node_id == request.node_id
        && event.prior_status == request.expected_status
        && event.status == request.status
        && event.occurred_at_ms == request.occurred_at_ms
        && event.workspace_revision == request.workspace_revision
        && event.evidence == request.evidence
        && event.rationale == request.rationale
}

fn head_from_event(event: &PlanNodeEvent) -> Result<PlanNodeHead, MemoryStoreError> {
    let mut head = PlanNodeHead {
        plan_id: event.plan_id,
        plan_revision: event.plan_revision,
        node_id: event.node_id,
        status: event.status,
        attempt_count: event.attempt_count,
        last_event_id: Some(event.event_id),
        updated_at_ms: event.occurred_at_ms,
        workspace_revision: event.workspace_revision.clone(),
        evidence: event.evidence.clone(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_plan_node_head(&head)?;
    Ok(head)
}

const fn encode_plan_node_status(status: PlanNodeStatus) -> &'static str {
    match status {
        PlanNodeStatus::Pending => "pending",
        PlanNodeStatus::Ready => "ready",
        PlanNodeStatus::InProgress => "in_progress",
        PlanNodeStatus::Blocked => "blocked",
        PlanNodeStatus::Verifying => "verifying",
        PlanNodeStatus::Completed => "completed",
        PlanNodeStatus::Failed => "failed",
        PlanNodeStatus::Cancelled => "cancelled",
        PlanNodeStatus::Superseded => "superseded",
    }
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, MemoryStoreError> {
    Ok(Sha256Digest::hash(checked_json(value)?.as_bytes()))
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > MAX_RECORD_BYTES {
        return Err(MemoryStoreError::InvalidInput("coordination record size"));
    }
    Ok(json)
}

fn validate_text(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    validate_text_limit(value,name,MAX_TEXT_BYTES)
}
fn validate_objective(value:&str,name:&'static str)->Result<(),MemoryStoreError> {
    validate_text_limit(value,name,MAX_OWNER_OBJECTIVE_BYTES)
}
fn validate_text_limit(value:&str,name:&'static str,limit:usize)->Result<(),MemoryStoreError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > limit
        || value.contains('\0')
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_text_list(
    values: &[String],
    allow_empty: bool,
    name: &'static str,
) -> Result<(), MemoryStoreError> {
    if (!allow_empty && values.is_empty()) || values.len() > MAX_LIST_ITEMS {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    let mut unique = BTreeSet::new();
    for value in values {
        validate_text(value, name)?;
        if !unique.insert(value) {
            return Err(MemoryStoreError::InvalidInput(name));
        }
    }
    Ok(())
}

fn validate_key(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-/".contains(&byte)
        })
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_key_list(
    values: &[String],
    allow_empty: bool,
    name: &'static str,
) -> Result<(), MemoryStoreError> {
    if (!allow_empty && values.is_empty()) || values.len() > MAX_LIST_ITEMS {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    let mut unique = BTreeSet::new();
    for value in values {
        validate_key(value, name)?;
        if !unique.insert(value) {
            return Err(MemoryStoreError::InvalidInput(name));
        }
    }
    Ok(())
}

fn validate_paths(
    values: &[String],
    allow_empty: bool,
    allow_root: bool,
    name: &'static str,
) -> Result<(), MemoryStoreError> {
    if (!allow_empty && values.is_empty()) || values.len() > MAX_LIST_ITEMS {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    let mut unique = BTreeSet::new();
    for value in values {
        if value.is_empty()
            || value.len() > 1024
            || Path::new(value).is_absolute()
            || !(allow_root && value == "."
                || Path::new(value)
                    .components()
                    .all(|component| matches!(component, Component::Normal(_))))
            || !unique.insert(value)
        {
            return Err(MemoryStoreError::InvalidInput(name));
        }
    }
    Ok(())
}

fn u64_to_i64(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("integer overflow"))
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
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

#[allow(clippy::too_many_lines)] // Cross-table checks stay visibly ordered.
pub(crate) fn audit_coordination(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<CoordinationIntegrityCounts, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT goal_id, owner_id, profile_id, project_id, conversation_id,
                task_id, source_message_id, created_at_ms, record_json,
                integrity_sha256
         FROM durable_goals ORDER BY goal_id",
    )?;
    let mut rows = statement.query([])?;
    let mut durable_goals = 0;
    while let Some(row) = rows.next()? {
        let goal: DurableGoal = serde_json::from_str(&row.get::<_, String>(8)?)?;
        let stored_digest = decode_digest(&row.get::<_, Vec<u8>>(9)?)?;
        if row.get::<_, String>(0)? != goal.goal_id.to_string()
            || row.get::<_, String>(1)? != goal.owner_id.to_string()
            || row.get::<_, Option<String>>(2)? != goal.profile_id.map(|value| value.to_string())
            || row.get::<_, Option<String>>(3)? != goal.project_id.map(|value| value.to_string())
            || row.get::<_, String>(4)? != goal.conversation_id.to_string()
            || row.get::<_, String>(5)? != goal.task_id.to_string()
            || row.get::<_, String>(6)? != goal.source_message_id.to_string()
            || row.get::<_, i64>(7)? != goal.created_at_ms
            || !goal.goal_id.is_v7()
            || !goal.owner_id.is_v7()
            || !goal.conversation_id.is_v7()
            || !goal.task_id.is_v7()
            || !goal.source_message_id.is_v7()
            || goal.integrity_sha256 != stored_digest
            || digest_goal(&goal)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        durable_goals += 1;
    }
    drop(rows);
    drop(statement);

    let mut statement = connection.prepare(
        "SELECT plan_id, revision, goal_id, previous_revision,
                previous_integrity_sha256, source_disposition_id, created_at_ms,
                record_json, integrity_sha256
         FROM plan_revisions ORDER BY plan_id, revision",
    )?;
    let mut rows = statement.query([])?;
    let mut plan_revisions = 0;
    while let Some(row) = rows.next()? {
        let plan: PlanRevision = serde_json::from_str(&row.get::<_, String>(7)?)?;
        let stored_digest = decode_digest(&row.get::<_, Vec<u8>>(8)?)?;
        let stored_previous_digest = row
            .get::<_, Option<Vec<u8>>>(4)?
            .as_deref()
            .map(decode_digest)
            .transpose()?;
        if row.get::<_, String>(0)? != plan.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(1)?)? != plan.revision
            || row.get::<_, String>(2)? != plan.goal_id.to_string()
            || row.get::<_, Option<i64>>(3)?.map(i64_to_u64).transpose()? != plan.previous_revision
            || stored_previous_digest != plan.previous_integrity_sha256
            || row.get::<_, String>(5)? != plan.source_disposition_id.to_string()
            || row.get::<_, i64>(6)? != plan.created_at_ms
            || !plan.plan_id.is_v7()
            || !plan.goal_id.is_v7()
            || !plan.source_disposition_id.is_v7()
            || plan.integrity_sha256 != stored_digest
            || digest_plan(&plan)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_text(&plan.reason, "stored plan reason")?;
        validate_nodes(&plan.nodes)?;
        verify_plan_node_projection(connection, &plan)?;
        plan_revisions += 1;
    }
    drop(rows);
    drop(statement);

    let plan_nodes = count_rows(connection, "plan_nodes")?;
    let plan_node_dependencies = count_rows(connection, "plan_node_dependencies")?;

    let mut statement = connection.prepare(
        "SELECT plan_id, goal_id, revision, revision_integrity_sha256,
                record_json, integrity_sha256
         FROM plan_heads ORDER BY plan_id",
    )?;
    let mut rows = statement.query([])?;
    let mut plan_heads = 0;
    while let Some(row) = rows.next()? {
        let head: PlanHead = serde_json::from_str(&row.get::<_, String>(4)?)?;
        let revision_digest = decode_digest(&row.get::<_, Vec<u8>>(3)?)?;
        let stored_digest = decode_digest(&row.get::<_, Vec<u8>>(5)?)?;
        if row.get::<_, String>(0)? != head.plan_id.to_string()
            || row.get::<_, String>(1)? != head.goal_id.to_string()
            || i64_to_u64(row.get::<_, i64>(2)?)? != head.revision
            || revision_digest != head.revision_integrity_sha256
            || stored_digest != head.integrity_sha256
            || digest_plan_head(&head)? != stored_digest
            || load_plan_digest(connection, head.plan_id, head.revision)? != revision_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        plan_heads += 1;
    }
    drop(rows);
    drop(statement);

    let mut statement = connection.prepare(
        "SELECT task_id, goal_id, plan_id, plan_revision,
                plan_integrity_sha256, updated_at_ms, record_json,
                integrity_sha256
         FROM active_goal_heads ORDER BY task_id",
    )?;
    let mut rows = statement.query([])?;
    let mut active_goal_heads = 0;
    while let Some(row) = rows.next()? {
        let head: ActiveGoalHead = serde_json::from_str(&row.get::<_, String>(6)?)?;
        let plan_digest = decode_digest(&row.get::<_, Vec<u8>>(4)?)?;
        let stored_digest = decode_digest(&row.get::<_, Vec<u8>>(7)?)?;
        if row.get::<_, String>(0)? != head.task_id.to_string()
            || row.get::<_, String>(1)? != head.goal_id.to_string()
            || row.get::<_, String>(2)? != head.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(3)?)? != head.plan_revision
            || plan_digest != head.plan_integrity_sha256
            || row.get::<_, i64>(5)? != head.updated_at_ms
            || stored_digest != head.integrity_sha256
            || digest_active_goal_head(&head)? != stored_digest
            || load_plan_digest(connection, head.plan_id, head.plan_revision)? != plan_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        active_goal_heads += 1;
    }
    drop(rows);
    drop(statement);

    let plan_revision_events = count_rows(connection, "plan_revision_events")?;
    if plan_revision_events != plan_revisions {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let (plan_node_heads, plan_node_events) = audit_plan_node_state(connection, evidence_store)?;
    if plan_node_heads != plan_nodes {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let causal_replans = audit_causal_replans(connection, evidence_store)?;
    Ok(CoordinationIntegrityCounts {
        durable_goals,
        plan_revisions,
        plan_nodes,
        plan_node_dependencies,
        plan_heads,
        active_goal_heads,
        plan_revision_events,
        plan_node_heads,
        plan_node_events,
        causal_replans,
    })
}

#[allow(clippy::too_many_lines)] // Exact cross-table causal pins remain auditable together.
fn audit_causal_replans(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let ids = {
        let mut statement =
            connection.prepare("SELECT replan_id FROM causal_replans ORDER BY replan_id")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for id in &ids {
        let replan_id = parse_uuid(id, CausalReplanId::from_uuid, "causal replan ID")?;
        let record = load_causal_replan_optional(connection, replan_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        validate_text(&record.new_hypothesis, "stored causal new hypothesis")?;
        validate_text(
            &record.material_change_summary,
            "stored causal material change summary",
        )?;
        validate_text(
            &record.discriminating_check,
            "stored causal discriminating check",
        )?;
        if Sha256Digest::hash(record.new_hypothesis.as_bytes()) != record.new_hypothesis_sha256
            || Sha256Digest::hash(record.material_change_summary.as_bytes())
                != record.material_change_sha256
            || Sha256Digest::hash(record.discriminating_check.as_bytes())
                != record.discriminating_check_sha256
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        for digest in [
            record.failure_evidence_sha256,
            record.prior_hypothesis_sha256,
            record.new_hypothesis_sha256,
            record.material_change_sha256,
            record.discriminating_check_sha256,
            record.requirements_sha256,
        ] {
            evidence_store.verify(digest)?;
        }
        let exhausted = load_exhausted_repair_context(connection, record.exhausted_problem_id)?;
        let prior =
            load_plan_revision(connection, record.prior_plan_id, record.prior_plan_revision)?;
        let successor = load_plan_revision(
            connection,
            record.prior_plan_id,
            record.successor_plan_revision,
        )?;
        let candidate = &exhausted.terminal_candidate;
        if record.goal_id != exhausted.problem.goal_id
            || record.exhausted_lineage_sha256 != exhausted.problem.normalized_lineage_sha256
            || record.exhausted_attempt_id != exhausted.terminal_attempt.attempt_id
            || record.exhausted_candidate_id != candidate.candidate_id
            || record.failure_evidence_sha256 != exhausted.terminal_event.evidence_sha256
            || record.prior_plan_integrity_sha256 != prior.integrity_sha256
            || record.prior_hypothesis_sha256 != Sha256Digest::hash(prior.reason.as_bytes())
            || record.prior_node_id != candidate.node_id
            || candidate.plan_id != record.prior_plan_id
            || candidate.plan_revision != record.prior_plan_revision
            || candidate.requirements_sha256 != record.requirements_sha256
            || candidate.verifier_identity_sha256 != record.verifier_identity_sha256
            || record.prior_plan_revision.checked_add(1) != Some(record.successor_plan_revision)
            || record.successor_plan_integrity_sha256 != successor.integrity_sha256
            || successor.previous_revision != Some(prior.revision)
            || successor.previous_integrity_sha256 != Some(prior.integrity_sha256)
            || successor.source_disposition_id != record.source_disposition_id
            || !plan_route_changed(
                &prior,
                &PlanRevisionDraft {
                    plan_id: successor.plan_id,
                    goal_id: successor.goal_id,
                    revision: successor.revision,
                    previous_revision: successor.previous_revision,
                    previous_integrity_sha256: successor.previous_integrity_sha256,
                    source_disposition_id: successor.source_disposition_id,
                    reason: successor.reason.clone(),
                    budgets: successor.budgets.clone(),
                    nodes: successor.nodes.clone(),
                    created_at_ms: successor.created_at_ms,
                },
            )
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let message =
            load_controller_replan_message(connection, record.source_message_id, &record)?;
        let inbox = load_controller_replan_inbox(connection, record.inbox_entry_id, &record)?;
        let goal = load_goal_for_update(connection, record.goal_id)?;
        if message.conversation_id != goal.conversation_id
            || message.parent_message_id != Some(goal.source_message_id)
            || inbox.conversation_id != goal.conversation_id
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let disposition: Disposition = load_json(
            connection,
            "SELECT record_json FROM dispositions WHERE disposition_id = ?1",
            record.source_disposition_id.to_string(),
        )?;
        if disposition.inbox_entry_id != record.inbox_entry_id
            || disposition.kind != DispositionKind::AmendActive
            || disposition.goal_id != Some(record.goal_id)
            || disposition.plan_id != Some(record.prior_plan_id)
            || disposition.plan_revision != Some(record.successor_plan_revision)
            || disposition.occurred_at_ms != record.created_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let projected: bool = connection.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM causal_replans
                 WHERE replan_id = ?1 AND goal_id = ?2
                   AND exhausted_problem_id = ?3 AND exhausted_attempt_id = ?4
                   AND exhausted_candidate_id = ?5
                   AND exhausted_lineage_sha256 = ?6 AND plan_id = ?7
                   AND prior_plan_revision = ?8
                   AND prior_plan_integrity_sha256 = ?9 AND prior_node_id = ?10
                   AND failure_evidence_sha256 = ?11
                   AND prior_hypothesis_sha256 = ?12
                   AND new_hypothesis_sha256 = ?13
                   AND material_change_kind = ?14
                   AND material_change_sha256 = ?15
                   AND discriminating_check_sha256 = ?16
                   AND requirements_sha256 = ?17
                   AND verifier_identity_sha256 = ?18
                   AND successor_plan_revision = ?19
                   AND successor_plan_integrity_sha256 = ?20
                   AND source_message_id = ?21 AND inbox_entry_id = ?22
                   AND source_disposition_id = ?23 AND created_at_ms = ?24
             )",
            params![
                record.replan_id.to_string(),
                record.goal_id.to_string(),
                record.exhausted_problem_id.to_string(),
                record.exhausted_attempt_id.to_string(),
                record.exhausted_candidate_id.to_string(),
                record.exhausted_lineage_sha256.as_bytes().as_slice(),
                record.prior_plan_id.to_string(),
                u64_to_i64(record.prior_plan_revision)?,
                record.prior_plan_integrity_sha256.as_bytes().as_slice(),
                record.prior_node_id.to_string(),
                record.failure_evidence_sha256.as_bytes().as_slice(),
                record.prior_hypothesis_sha256.as_bytes().as_slice(),
                record.new_hypothesis_sha256.as_bytes().as_slice(),
                encode_causal_material_change(record.material_change_kind),
                record.material_change_sha256.as_bytes().as_slice(),
                record.discriminating_check_sha256.as_bytes().as_slice(),
                record.requirements_sha256.as_bytes().as_slice(),
                record.verifier_identity_sha256.as_bytes().as_slice(),
                u64_to_i64(record.successor_plan_revision)?,
                record.successor_plan_integrity_sha256.as_bytes().as_slice(),
                record.source_message_id.to_string(),
                record.inbox_entry_id.to_string(),
                record.source_disposition_id.to_string(),
                record.created_at_ms,
            ],
            |row| row.get(0),
        )?;
        if !projected {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(ids.len())
}

#[allow(clippy::too_many_lines)] // Event-chain and head projection checks stay together.
fn audit_plan_node_state(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<(usize, usize), MemoryStoreError> {
    type NodeKey = (PlanId, u64, PlanNodeId);
    let mut events = BTreeMap::<NodeKey, Vec<PlanNodeEvent>>::new();
    let mut statement = connection.prepare(
        "SELECT event_id, plan_id, plan_revision, node_id, prior_status,
                status, attempt_count, occurred_at_ms, workspace_revision,
                record_json, integrity_sha256
         FROM plan_node_events
         ORDER BY plan_id, plan_revision, node_id, event_seq",
    )?;
    let mut rows = statement.query([])?;
    let mut event_count = 0;
    while let Some(row) = rows.next()? {
        let event: PlanNodeEvent = serde_json::from_str(&row.get::<_, String>(9)?)?;
        let stored_digest = decode_digest(&row.get::<_, Vec<u8>>(10)?)?;
        if row.get::<_, String>(0)? != event.event_id.to_string()
            || row.get::<_, String>(1)? != event.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(2)?)? != event.plan_revision
            || row.get::<_, String>(3)? != event.node_id.to_string()
            || row.get::<_, Option<String>>(4)?.as_deref()
                != Some(encode_plan_node_status(event.prior_status))
            || row.get::<_, String>(5)? != encode_plan_node_status(event.status)
            || row.get::<_, i64>(6)? != i64::from(event.attempt_count)
            || row.get::<_, i64>(7)? != event.occurred_at_ms
            || row.get::<_, Option<String>>(8)? != event.workspace_revision
            || stored_digest != event.integrity_sha256
            || digest_plan_node_event(&event)? != stored_digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        for evidence in &event.evidence {
            evidence_store.verify(evidence.sha256)?;
        }
        events
            .entry((event.plan_id, event.plan_revision, event.node_id))
            .or_default()
            .push(event);
        event_count += 1;
    }
    drop(rows);
    drop(statement);

    let mut statement = connection.prepare(
        "SELECT plan_id, plan_revision, node_id FROM plan_node_heads
         ORDER BY plan_id, plan_revision, node_id",
    )?;
    let keys = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(statement);
    for (plan_id, revision, node_id) in &keys {
        let plan_id = parse_uuid(plan_id, PlanId::from_uuid, "plan ID")?;
        let revision = i64_to_u64(*revision)?;
        let node_id = parse_uuid(node_id, PlanNodeId::from_uuid, "node ID")?;
        let plan = load_plan_revision(connection, plan_id, revision)?;
        let definition = plan
            .nodes
            .iter()
            .find(|node| node.node_id == node_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let mut expected = PlanNodeHead {
            plan_id,
            plan_revision: revision,
            node_id,
            status: if definition.dependencies.is_empty() {
                PlanNodeStatus::Ready
            } else {
                PlanNodeStatus::Pending
            },
            attempt_count: 0,
            last_event_id: None,
            updated_at_ms: plan.created_at_ms,
            workspace_revision: None,
            evidence: Vec::new(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        expected.integrity_sha256 = digest_plan_node_head(&expected)?;
        if let Some(node_events) = events.remove(&(plan_id, revision, node_id)) {
            for event in node_events {
                let replay_request = PlanNodeTransition {
                    event_id: event.event_id,
                    plan_id: event.plan_id,
                    plan_revision: event.plan_revision,
                    node_id: event.node_id,
                    expected_status: event.prior_status,
                    status: event.status,
                    occurred_at_ms: event.occurred_at_ms,
                    workspace_revision: event.workspace_revision.clone(),
                    evidence: event.evidence.clone(),
                    rationale: event.rationale.clone(),
                };
                if validate_node_transition_request(&replay_request).is_err()
                    || validate_node_state_change(
                        connection,
                        definition,
                        &expected,
                        &replay_request,
                        &plan,
                    )
                    .is_err()
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                let expected_attempt_count = if expected.status == PlanNodeStatus::Ready
                    && event.status == PlanNodeStatus::InProgress
                {
                    expected
                        .attempt_count
                        .checked_add(1)
                        .ok_or(MemoryStoreError::IntegrityMismatch)?
                } else {
                    expected.attempt_count
                };
                if event.prior_status != expected.status
                    || event.occurred_at_ms < expected.updated_at_ms
                    || event.attempt_count != expected_attempt_count
                {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
                expected = head_from_event(&event)?;
            }
        }
        let actual = load_plan_node_head(connection, plan_id, revision, node_id)?;
        if actual != expected {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if !events.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((keys.len(), event_count))
}

fn verify_plan_node_projection(
    connection: &Connection,
    plan: &PlanRevision,
) -> Result<(), MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT node_id, parent_node_id, record_json, integrity_sha256
         FROM plan_nodes WHERE plan_id = ?1 AND plan_revision = ?2
         ORDER BY node_id",
    )?;
    let revision = u64_to_i64(plan.revision)?;
    let mut rows = statement.query(params![plan.plan_id.to_string(), revision])?;
    let expected = plan
        .nodes
        .iter()
        .map(|node| (node.node_id, node))
        .collect::<BTreeMap<_, _>>();
    let mut observed = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let node: PlanNodeDefinition = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let digest = decode_digest(&row.get::<_, Vec<u8>>(3)?)?;
        if row.get::<_, String>(0)? != node.node_id.to_string()
            || row.get::<_, Option<String>>(1)?
                != node.parent_node_id.map(|value| value.to_string())
            || expected.get(&node.node_id).copied() != Some(&node)
            || Sha256Digest::hash(checked_json(&node)?.as_bytes()) != digest
            || !observed.insert(node.node_id)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if observed.len() != expected.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    drop(rows);
    drop(statement);
    let mut statement = connection.prepare(
        "SELECT node_id, dependency_node_id
         FROM plan_node_dependencies
         WHERE plan_id = ?1 AND plan_revision = ?2
         ORDER BY node_id, dependency_node_id",
    )?;
    let mut rows = statement.query(params![plan.plan_id.to_string(), revision])?;
    let mut observed_dependencies = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let node_id = parse_uuid(&row.get::<_, String>(0)?, PlanNodeId::from_uuid, "node ID")?;
        let dependency = parse_uuid(
            &row.get::<_, String>(1)?,
            PlanNodeId::from_uuid,
            "dependency node ID",
        )?;
        if !observed_dependencies.insert((node_id, dependency)) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    let expected_dependencies = plan
        .nodes
        .iter()
        .flat_map(|node| {
            node.dependencies
                .iter()
                .map(move |dependency| (node.node_id, *dependency))
        })
        .collect::<BTreeSet<_>>();
    if observed_dependencies != expected_dependencies {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn load_plan_digest(
    connection: &Connection,
    plan_id: PlanId,
    revision: u64,
) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes = connection
        .query_row(
            "SELECT integrity_sha256 FROM plan_revisions
             WHERE plan_id = ?1 AND revision = ?2",
            params![plan_id.to_string(), u64_to_i64(revision)?],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    decode_digest(&bytes)
}

fn count_rows(connection: &Connection, table: &str) -> Result<usize, MemoryStoreError> {
    let sql = match table {
        "plan_nodes" => "SELECT count(*) FROM plan_nodes",
        "plan_node_dependencies" => "SELECT count(*) FROM plan_node_dependencies",
        "plan_revision_events" => "SELECT count(*) FROM plan_revision_events",
        "plan_node_heads" => "SELECT count(*) FROM plan_node_heads",
        "plan_node_events" => "SELECT count(*) FROM plan_node_events",
        _ => return Err(MemoryStoreError::InvalidInput("coordination table")),
    };
    let count: i64 = connection.query_row(sql, [], |row| row.get(0))?;
    usize::try_from(count).map_err(|_| MemoryStoreError::InvalidStoredValue("row count"))
}

fn i64_to_u64(value: i64) -> Result<u64, MemoryStoreError> {
    u64::try_from(value).map_err(|_| MemoryStoreError::InvalidStoredValue("integer"))
}
