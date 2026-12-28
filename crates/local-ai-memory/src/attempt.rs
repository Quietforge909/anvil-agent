use crate::{
    MemoryStore, MemoryStoreError, PlanNodeStatus, WorkerLane, WorkerLeaseEvent, WorkerLeaseStatus,
    coordination::{load_plan_node_head, load_plan_revision},
    worker::{
        load_worker_checkpoint_optional, load_worker_lease_head_optional,
        verify_head_plan_is_current,
    },
};
use local_ai_core::{
    ActionAttemptId, ActionId, CheckpointId, EventId, MessageId, ModelTurnId, PlanId, PlanNodeId,
    RetrySafety, Sha256Digest, TaskId, WorkerId, WorkerLeaseId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_TOOL_NAME_BYTES: usize = 256;
const MAX_ITEMS: usize = 128;
const MAX_BUDGETS: usize = 64;
const MAX_ATTEMPT_DURATION_MS: i64 = 24 * 60 * 60 * 1_000;

pub type ActionAttemptRetrySafety = RetrySafety;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionResultEvidenceCursor {
    pub prepared_at_ms: i64,
    pub attempt_id: ActionAttemptId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionResultEvidencePage {
    pub result_evidence_sha256: Vec<Sha256Digest>,
    pub next: Option<ActionResultEvidenceCursor>,
}

/// Exact model call which requested this controller action. Output-limited
/// calls carry separate controller recovery evidence when a safe bounded tool
/// call was reconstructed from the retained fragment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptModelOrigin {
    pub model_turn_id: ModelTurnId,
    pub call_id: MessageId,
    /// Earlier origin records predate automatic conversation projections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_history_version: Option<u8>,
    /// Controller evidence binding a safely recovered output-limited call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_limited_recovery_evidence_sha256: Option<Sha256Digest>,
    /// Controller evidence binding a deliberately smaller model-facing call
    /// to the complete catalog arguments that were admitted and executed.
    /// This is used by state-bound editor tools: the model supplies content,
    /// while draft identity/version/offset remain controller-owned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_binding_evidence_sha256: Option<Sha256Digest>,
    /// Explicit controller proof for carrying this exact completed response
    /// into a later lease of the same worker, task, plan and capsule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_handoff_evidence_sha256: Option<Sha256Digest>,
}

/// A response is immutable even if its worker lease expires before action
/// preparation. This proof never grants execution; current lease, checkpoint,
/// runtime pin and capability admission remain mandatory.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelActionLeaseHandoff {
    pub version: u16,
    pub model_turn_id: ModelTurnId,
    pub call_id: MessageId,
    pub from_lease_id: WorkerLeaseId,
    pub from_generation: u64,
    pub to_lease_id: WorkerLeaseId,
    pub to_generation: u64,
    pub target_checkpoint_id: CheckpointId,
    pub source_checkpoint_sha256: Sha256Digest,
    pub model_request_sha256: Sha256Digest,
    pub model_response_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionAttemptState {
    Prepared,
    Launched,
    Observed,
    Verified,
    Settled,
    Failed,
    Cancelled,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptDraft {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_origin: Option<ActionAttemptModelOrigin>,
    pub attempt_id: ActionAttemptId,
    pub controller_action_id: ActionId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub worker_id: WorkerId,
    pub lease_id: WorkerLeaseId,
    pub lease_generation: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_sha256: Option<Sha256Digest>,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub tool_name: String,
    pub catalog_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub tool_descriptor_sha256: Sha256Digest,
    pub input_schema_sha256: Sha256Digest,
    pub arguments_sha256: Sha256Digest,
    pub capability_grants_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub retry_safety: ActionAttemptRetrySafety,
    pub expected_evidence_keys: Vec<String>,
    pub budgets: BTreeMap<String, u64>,
    pub prepared_at_ms: i64,
    pub hard_deadline_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttempt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_origin: Option<ActionAttemptModelOrigin>,
    pub attempt_id: ActionAttemptId,
    pub controller_action_id: ActionId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub worker_id: WorkerId,
    pub lease_id: WorkerLeaseId,
    pub lease_generation: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_sha256: Option<Sha256Digest>,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub tool_name: String,
    pub catalog_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub tool_descriptor_sha256: Sha256Digest,
    pub input_schema_sha256: Sha256Digest,
    pub arguments_sha256: Sha256Digest,
    pub capability_grants_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub retry_safety: ActionAttemptRetrySafety,
    pub expected_evidence_keys: Vec<String>,
    pub budgets: BTreeMap<String, u64>,
    pub prepared_at_ms: i64,
    pub hard_deadline_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptEvent {
    pub event_id: EventId,
    pub attempt_id: ActionAttemptId,
    pub prior_state: Option<ActionAttemptState>,
    pub state: ActionAttemptState,
    pub event_count: u64,
    pub occurred_at_ms: i64,
    pub result_sha256: Option<Sha256Digest>,
    pub evidence_sha256: Option<Sha256Digest>,
    pub rationale: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptHead {
    pub attempt_id: ActionAttemptId,
    pub state: ActionAttemptState,
    pub event_count: u64,
    pub result_sha256: Option<Sha256Digest>,
    pub last_evidence_sha256: Option<Sha256Digest>,
    pub last_event_id: EventId,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Exact controller/tool projection used to authorize one invocation against
/// an already prepared durable action-attempt record.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptExecutionPin {
    pub attempt_id: ActionAttemptId,
    pub controller_action_id: ActionId,
    pub tool_name: String,
    pub catalog_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub tool_descriptor_sha256: Sha256Digest,
    pub input_schema_sha256: Sha256Digest,
    pub arguments_sha256: Sha256Digest,
    pub capability_grants_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub retry_safety: ActionAttemptRetrySafety,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptExecutionAuthority {
    pub attempt: ActionAttempt,
    pub head: ActionAttemptHead,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptPreparation {
    pub event_id: EventId,
    pub attempt: ActionAttemptDraft,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptPreparationReceipt {
    pub attempt: ActionAttempt,
    pub event: ActionAttemptEvent,
    pub head: ActionAttemptHead,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptTransition {
    pub event_id: EventId,
    pub attempt_id: ActionAttemptId,
    pub expected_state: ActionAttemptState,
    pub expected_event_count: u64,
    pub state: ActionAttemptState,
    pub occurred_at_ms: i64,
    pub result_sha256: Option<Sha256Digest>,
    pub evidence_sha256: Sha256Digest,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionAttemptTransitionReceipt {
    pub event: ActionAttemptEvent,
    pub head: ActionAttemptHead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActionAttemptIntegrityCounts {
    pub attempts: usize,
    pub events: usize,
    pub heads: usize,
}

impl MemoryStore {
    /// Prepare one exact plan-, worker-, workspace-, and tool-bound action attempt.
    ///
    /// Preparing an attempt records intent only. It does not prove an external
    /// effect launched or that the plan step succeeded.
    ///
    /// # Errors
    ///
    /// Rejects malformed or changed replay, stale plan/node/worker/checkpoint
    /// state, unbounded fields, incompatible evidence keys/budgets, and
    /// storage or integrity failures.
    pub fn prepare_action_attempt(
        &mut self,
        preparation: &ActionAttemptPreparation,
    ) -> Result<ActionAttemptPreparationReceipt, MemoryStoreError> {
        self.prepare_action_attempt_inner(preparation, None)
    }

    /// Prepare an action, verifying any model origin against settled evidence.
    ///
    /// # Errors
    ///
    /// Rejects changed or incomplete model calls, mismatched action scope,
    /// duplicate call execution, stale authority, and missing/corrupt evidence.
    pub fn prepare_action_attempt_with_evidence(
        &mut self,
        preparation: &ActionAttemptPreparation,
        evidence: &EvidenceStore,
    ) -> Result<ActionAttemptPreparationReceipt, MemoryStoreError> {
        self.prepare_action_attempt_inner(preparation, Some(evidence))
    }

    fn prepare_action_attempt_inner(
        &mut self,
        preparation: &ActionAttemptPreparation,
        evidence: Option<&EvidenceStore>,
    ) -> Result<ActionAttemptPreparationReceipt, MemoryStoreError> {
        validate_preparation(preparation)?;
        let attempt = action_attempt(&preparation.attempt)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if attempt.model_origin.is_some() {
            crate::scheduler::tool_history::verify_model_origin(
                &transaction,
                &attempt,
                evidence.ok_or(MemoryStoreError::InvalidInput(
                    "model-origin action requires evidence-bound preparation",
                ))?,
            )?;
        }
        if let Some(stored) = load_action_attempt_optional(&transaction, attempt.attempt_id)? {
            let event = load_action_attempt_event(&transaction, preparation.event_id)?;
            if stored != attempt || !preparation_event_matches(&event, preparation) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(ActionAttemptPreparationReceipt {
                attempt: stored,
                head: action_attempt_head_from_event(&event)?,
                event,
            });
        }
        verify_attempt_preparation_pin(&transaction, &attempt)?;
        let conflicting_identity: bool = transaction
            .query_row(
                "SELECT 1 FROM action_attempts
                 WHERE controller_action_id = ?1
                 LIMIT 1",
                [attempt.controller_action_id.to_string()],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if conflicting_identity {
            return Err(MemoryStoreError::StaleRevision);
        }
        insert_action_attempt(&transaction, &attempt)?;
        let event = build_attempt_event(
            preparation.event_id,
            attempt.attempt_id,
            None,
            ActionAttemptState::Prepared,
            1,
            attempt.prepared_at_ms,
            None,
            None,
            "action attempt prepared; no external effect has launched",
        )?;
        insert_action_attempt_event(&transaction, &event)?;
        let head = action_attempt_head_from_event(&event)?;
        insert_action_attempt_head(&transaction, &head)?;
        transaction.commit()?;
        Ok(ActionAttemptPreparationReceipt {
            attempt,
            event,
            head,
        })
    }

    /// Advance one action attempt through an evidence-bound legal transition.
    ///
    /// Attempt settlement never completes a plan node; plan completion remains
    /// a separate revision- and verifier-evidence-bound controller operation.
    ///
    /// # Errors
    ///
    /// Rejects stale state, illegal transitions, missing/corrupt evidence,
    /// stale authority for launch/verification/settlement, changed replay,
    /// and storage or integrity failures.
    pub fn transition_action_attempt(
        &mut self,
        transition: &ActionAttemptTransition,
        evidence_store: &EvidenceStore,
    ) -> Result<ActionAttemptTransitionReceipt, MemoryStoreError> {
        validate_transition(transition)?;
        evidence_store.verify(transition.evidence_sha256)?;
        if let Some(result) = transition.result_sha256 {
            evidence_store.verify(result)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempt = load_action_attempt(&transaction, transition.attempt_id)?;
        let conversation = crate::scheduler::tool_history::verify_model_origin(
            &transaction,
            &attempt,
            evidence_store,
        )?;
        if let Some(event) = load_action_attempt_event_optional(&transaction, transition.event_id)?
        {
            if !transition_event_matches(&event, transition) {
                return Err(MemoryStoreError::StaleRevision);
            }
            crate::scheduler::tool_history::verify_history(
                &transaction,
                &attempt,
                &event,
                conversation,
                evidence_store,
            )?;
            return Ok(ActionAttemptTransitionReceipt {
                head: action_attempt_head_from_event(&event)?,
                event,
            });
        }
        let prior = load_action_attempt_head(&transaction, transition.attempt_id)?;
        if prior.state != transition.expected_state
            || prior.event_count != transition.expected_event_count
            || transition.occurred_at_ms < prior.updated_at_ms
            || !legal_transition(prior.state, transition.state)
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        verify_transition_shape(&attempt, &prior, transition)?;
        if transition.state == ActionAttemptState::Launched {
            let worker = verify_worker_pin(&transaction, &attempt)?;
            verify_checkpoint_names_attempt(&transaction, &attempt, &worker)?;
        } else if matches!(
            transition.state,
            ActionAttemptState::Verified | ActionAttemptState::Settled
        ) {
            verify_attempt_current_authority(&transaction, &attempt)?;
        }
        let event_count = prior
            .event_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("action attempt event count"))?;
        u64_to_i64(event_count)?;
        let event = build_attempt_event(
            transition.event_id,
            transition.attempt_id,
            Some(prior.state),
            transition.state,
            event_count,
            transition.occurred_at_ms,
            transition.result_sha256,
            Some(transition.evidence_sha256),
            &transition.rationale,
        )?;
        insert_action_attempt_event(&transaction, &event)?;
        let head = action_attempt_head_from_event(&event)?;
        replace_action_attempt_head(&transaction, &prior, &head)?;
        crate::scheduler::tool_history::settle_history(
            &transaction,
            &attempt,
            &event,
            conversation,
            evidence_store,
        )?;
        transaction.commit()?;
        Ok(ActionAttemptTransitionReceipt { event, head })
    }

    /// Return one verified immutable attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid ID, missing attempt, malformed record,
    /// or integrity mismatch.
    pub fn action_attempt(
        &self,
        attempt_id: ActionAttemptId,
    ) -> Result<ActionAttempt, MemoryStoreError> {
        if !attempt_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("action attempt ID"));
        }
        load_action_attempt(&self.connection, attempt_id)
    }

    /// Return the verified immutable attempt bound to one controller action.
    /// The controller action column is unique, so `None` is an authoritative
    /// absence rather than an ambiguous search result.
    pub fn action_attempt_for_controller_action(
        &self,
        action_id: ActionId,
    ) -> Result<Option<ActionAttempt>, MemoryStoreError> {
        if !action_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("controller action ID"));
        }
        let stored: Option<(String, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT record_json, integrity_sha256 FROM action_attempts
                 WHERE controller_action_id = ?1",
                [action_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        stored
            .map(|(json, digest)| {
                decode_record(&json, &digest, |record: &ActionAttempt| {
                    record.controller_action_id == action_id
                })
            })
            .transpose()
    }

    /// Return the verified current projection for one attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid ID, missing head, malformed record, or
    /// integrity mismatch.
    pub fn action_attempt_head(
        &self,
        attempt_id: ActionAttemptId,
    ) -> Result<ActionAttemptHead, MemoryStoreError> {
        if !attempt_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("action attempt ID"));
        }
        load_action_attempt_head(&self.connection, attempt_id)
    }

    /// Return the retained result objects for every successful invocation of
    /// one exact tool in a task, ordered by execution time. This is used by
    /// later controller boundaries to consume durable typed evidence (for
    /// example, citation-gated research) without relying on model context or
    /// process-local state after a restart.
    ///
    /// # Errors
    ///
    /// Rejects malformed scope, excessive history, corrupt attempts/heads, or
    /// missing and changed result evidence.
    pub fn successful_action_result_evidence_for_tool(
        &self,
        task_id: TaskId,
        tool_name: &str,
        observed_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<Vec<Sha256Digest>, MemoryStoreError> {
        let page = self.successful_action_result_evidence_for_tool_page(
            task_id,
            tool_name,
            observed_at_ms,
            None,
            64,
            evidence,
        )?;
        if page.next.is_some() {
            return Err(MemoryStoreError::InvalidInput("too many action results"));
        }
        Ok(page.result_evidence_sha256)
    }

    /// Read a bounded page without imposing a lifetime limit on a task's tool
    /// results. The cursor includes time and ID so equal timestamps neither
    /// skip nor duplicate records. Every result is checked against its head.
    pub fn successful_action_result_evidence_for_tool_page(
        &self,
        task_id: TaskId,
        tool_name: &str,
        observed_at_ms: i64,
        after: Option<ActionResultEvidenceCursor>,
        page_size: usize,
        evidence: &EvidenceStore,
    ) -> Result<ActionResultEvidencePage, MemoryStoreError> {
        if !task_id.is_v7()
            || tool_name.is_empty()
            || tool_name.len() > MAX_TOOL_NAME_BYTES
            || observed_at_ms < 0
            || !(1..=256).contains(&page_size)
            || after.is_some_and(|cursor| {
                cursor.prepared_at_ms < 0
                    || cursor.prepared_at_ms > observed_at_ms
                    || !cursor.attempt_id.is_v7()
            })
        {
            return Err(MemoryStoreError::InvalidInput(
                "action result evidence scope",
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT a.attempt_id, a.prepared_at_ms FROM action_attempts a
             JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
             WHERE a.task_id = ?1
               AND a.tool_name = ?2
               AND a.prepared_at_ms <= ?3 AND h.updated_at_ms <= ?3
               AND h.state IN ('observed', 'verified', 'settled')
               AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
               AND (a.prepared_at_ms > ?4 OR (a.prepared_at_ms = ?4 AND a.attempt_id > ?5))
             ORDER BY a.prepared_at_ms, a.attempt_id LIMIT ?6",
        )?;
        let limit = i64::try_from(page_size + 1)
            .map_err(|_| MemoryStoreError::InvalidInput("action result evidence limit"))?;
        let mut ids = statement
            .query_map(
                params![
                    task_id.to_string(),
                    tool_name,
                    observed_at_ms,
                    after.map_or(-1, |cursor| cursor.prepared_at_ms),
                    after
                        .map(|cursor| cursor.attempt_id.to_string())
                        .unwrap_or_default(),
                    limit
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let has_more = ids.len() > page_size;
        ids.truncate(page_size);
        let mut results = Vec::with_capacity(ids.len());
        let mut next = None;
        for (id, prepared_at_ms) in ids {
            let attempt_id: ActionAttemptId =
                serde_json::from_value(serde_json::Value::String(id))?;
            let attempt = self.action_attempt(attempt_id)?;
            let head = self.action_attempt_head(attempt_id)?;
            if attempt.task_id != task_id
                || attempt.tool_name != tool_name
                || attempt.prepared_at_ms > observed_at_ms
                || attempt.prepared_at_ms != prepared_at_ms
                || head.updated_at_ms > observed_at_ms
                || !matches!(
                    head.state,
                    ActionAttemptState::Observed
                        | ActionAttemptState::Verified
                        | ActionAttemptState::Settled
                )
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let result_sha256 = head
                .result_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            evidence.verify(result_sha256)?;
            results.push(result_sha256);
            if has_more {
                next = Some(ActionResultEvidenceCursor {
                    prepared_at_ms,
                    attempt_id,
                });
            }
        }
        Ok(ActionResultEvidencePage {
            result_evidence_sha256: results,
            next,
        })
    }

    /// Verify that a proposed controller/tool invocation exactly matches the
    /// canonical immutable action attempt and its current projection.
    ///
    /// # Errors
    ///
    /// Rejects a malformed/missing attempt, an integrity failure, or any
    /// changed action, tool, schema, arguments, grants, runtime configuration,
    /// isolation profile, or retry contract.
    pub fn authorize_action_attempt_execution(
        &self,
        pin: &ActionAttemptExecutionPin,
    ) -> Result<ActionAttemptExecutionAuthority, MemoryStoreError> {
        if !pin.attempt_id.is_v7()
            || !pin.controller_action_id.is_v7()
            || pin.catalog_revision == 0
            || digest_is_zero(pin.tool_descriptor_sha256)
            || digest_is_zero(pin.input_schema_sha256)
            || digest_is_zero(pin.arguments_sha256)
            || digest_is_zero(pin.capability_grants_sha256)
            || digest_is_zero(pin.configuration_sha256)
            || digest_is_zero(pin.isolation_profile_sha256)
            || pin
                .runtime_profile_evidence_sha256
                .is_some_and(digest_is_zero)
        {
            return Err(MemoryStoreError::InvalidInput(
                "action attempt execution pin",
            ));
        }
        validate_tool_name(&pin.tool_name)?;
        let attempt = load_action_attempt(&self.connection, pin.attempt_id)?;
        let head = load_action_attempt_head(&self.connection, pin.attempt_id)?;
        if attempt.controller_action_id != pin.controller_action_id
            || attempt.tool_name != pin.tool_name
            || attempt.catalog_revision != pin.catalog_revision
            || attempt.runtime_profile_evidence_sha256 != pin.runtime_profile_evidence_sha256
            || attempt.tool_descriptor_sha256 != pin.tool_descriptor_sha256
            || attempt.input_schema_sha256 != pin.input_schema_sha256
            || attempt.arguments_sha256 != pin.arguments_sha256
            || attempt.capability_grants_sha256 != pin.capability_grants_sha256
            || attempt.configuration_sha256 != pin.configuration_sha256
            || attempt.isolation_profile_sha256 != pin.isolation_profile_sha256
            || attempt.retry_safety != pin.retry_safety
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        Ok(ActionAttemptExecutionAuthority { attempt, head })
    }
}

fn validate_preparation(preparation: &ActionAttemptPreparation) -> Result<(), MemoryStoreError> {
    let draft = &preparation.attempt;
    if !preparation.event_id.is_v7()
        || !draft.attempt_id.is_v7()
        || !draft.controller_action_id.is_v7()
        || draft.model_origin.is_some_and(|origin| {
            !origin.model_turn_id.is_v7()
                || !origin.call_id.is_v7()
                || origin
                    .conversation_history_version
                    .is_some_and(|version| version != 1)
                || origin
                    .output_limited_recovery_evidence_sha256
                    .is_some_and(digest_is_zero)
                || origin.call_id.as_uuid() != draft.controller_action_id.as_uuid()
        })
        || !draft.task_id.is_v7()
        || !draft.worker_id.is_v7()
        || !draft.lease_id.is_v7()
        || draft.lease_generation == 0
        || !draft.plan_id.is_v7()
        || draft.plan_revision == 0
        || !draft.node_id.is_v7()
        || draft.node_attempt_count == 0
        || draft.checkpoint_id.is_none()
        || draft.checkpoint_sha256.is_none()
        || draft.catalog_revision == 0
        || draft
            .runtime_profile_evidence_sha256
            .is_some_and(digest_is_zero)
        || draft.prepared_at_ms < 0
        || draft.hard_deadline_at_ms < draft.prepared_at_ms
        || draft.hard_deadline_at_ms - draft.prepared_at_ms > MAX_ATTEMPT_DURATION_MS
        || digest_is_zero(draft.plan_integrity_sha256)
        || digest_is_zero(draft.workspace_state_sha256)
        || digest_is_zero(draft.tool_descriptor_sha256)
        || digest_is_zero(draft.input_schema_sha256)
        || digest_is_zero(draft.arguments_sha256)
        || digest_is_zero(draft.capability_grants_sha256)
        || digest_is_zero(draft.configuration_sha256)
        || digest_is_zero(draft.isolation_profile_sha256)
    {
        return Err(MemoryStoreError::InvalidInput("action attempt preparation"));
    }
    validate_text(&draft.workspace_revision, "workspace revision")?;
    validate_tool_name(&draft.tool_name)?;
    validate_unique_texts(&draft.expected_evidence_keys, "attempt evidence keys")?;
    validate_budgets(&draft.budgets)
}

fn validate_transition(transition: &ActionAttemptTransition) -> Result<(), MemoryStoreError> {
    if !transition.event_id.is_v7()
        || !transition.attempt_id.is_v7()
        || transition.expected_event_count == 0
        || transition.state == ActionAttemptState::Prepared
        || transition.occurred_at_ms < 0
        || digest_is_zero(transition.evidence_sha256)
    {
        return Err(MemoryStoreError::InvalidInput("action attempt transition"));
    }
    u64_to_i64(transition.expected_event_count)?;
    validate_text(&transition.rationale, "action attempt rationale")
}

fn action_attempt(draft: &ActionAttemptDraft) -> Result<ActionAttempt, MemoryStoreError> {
    let mut attempt = ActionAttempt {
        model_origin: draft.model_origin,
        attempt_id: draft.attempt_id,
        controller_action_id: draft.controller_action_id,
        task_id: draft.task_id,
        lane: draft.lane,
        worker_id: draft.worker_id,
        lease_id: draft.lease_id,
        lease_generation: draft.lease_generation,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        node_id: draft.node_id,
        node_attempt_count: draft.node_attempt_count,
        checkpoint_id: draft.checkpoint_id,
        checkpoint_sha256: draft.checkpoint_sha256,
        workspace_revision: draft.workspace_revision.clone(),
        workspace_state_sha256: draft.workspace_state_sha256,
        tool_name: draft.tool_name.clone(),
        catalog_revision: draft.catalog_revision,
        runtime_profile_evidence_sha256: draft.runtime_profile_evidence_sha256,
        tool_descriptor_sha256: draft.tool_descriptor_sha256,
        input_schema_sha256: draft.input_schema_sha256,
        arguments_sha256: draft.arguments_sha256,
        capability_grants_sha256: draft.capability_grants_sha256,
        configuration_sha256: draft.configuration_sha256,
        isolation_profile_sha256: draft.isolation_profile_sha256,
        retry_safety: draft.retry_safety,
        expected_evidence_keys: draft.expected_evidence_keys.clone(),
        budgets: draft.budgets.clone(),
        prepared_at_ms: draft.prepared_at_ms,
        hard_deadline_at_ms: draft.hard_deadline_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    attempt.integrity_sha256 = digest_record(&attempt)?;
    Ok(attempt)
}

fn verify_attempt_preparation_pin(
    connection: &Connection,
    attempt: &ActionAttempt,
) -> Result<(), MemoryStoreError> {
    let worker = verify_worker_pin(connection, attempt)?;
    if attempt.prepared_at_ms < worker.last_heartbeat_at_ms
        || attempt.prepared_at_ms > worker.expires_at_ms
        || attempt.hard_deadline_at_ms > worker.hard_deadline_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_checkpoint_names_attempt(connection, attempt, &worker)?;
    let plan = load_plan_revision(connection, attempt.plan_id, attempt.plan_revision)?;
    if plan.integrity_sha256 != attempt.plan_integrity_sha256 {
        return Err(MemoryStoreError::StaleRevision);
    }
    let node = plan
        .nodes
        .iter()
        .find(|node| node.node_id == attempt.node_id)
        .ok_or(MemoryStoreError::StaleRevision)?;
    if attempt
        .expected_evidence_keys
        .iter()
        .any(|key| !node.verification_keys.contains(key))
        || attempt
            .budgets
            .iter()
            .any(|(key, value)| plan.budgets.get(key).is_none_or(|limit| value > limit))
    {
        return Err(MemoryStoreError::InvalidInput(
            "attempt plan evidence or budget",
        ));
    }
    let node_head = load_plan_node_head(
        connection,
        attempt.plan_id,
        attempt.plan_revision,
        attempt.node_id,
    )?;
    if node_head.status != PlanNodeStatus::InProgress
        || node_head.attempt_count != attempt.node_attempt_count
        || node_head.workspace_revision.as_deref() != Some(&attempt.workspace_revision)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_attempt_current_authority(
    connection: &Connection,
    attempt: &ActionAttempt,
) -> Result<(), MemoryStoreError> {
    let worker = load_worker_lease_head_optional(connection, attempt.task_id, attempt.lane)?
        .ok_or(MemoryStoreError::NotFound)?;
    if worker.status != WorkerLeaseStatus::Active
        || worker.worker_id != attempt.worker_id
        || worker.lease_id != attempt.lease_id
        || worker.generation != attempt.lease_generation
        || worker.plan_id != attempt.plan_id
        || worker.plan_revision != attempt.plan_revision
        || worker.plan_integrity_sha256 != attempt.plan_integrity_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_head_plan_is_current(connection, &worker)?;
    verify_checkpoint_names_attempt(connection, attempt, &worker)?;
    let node_head = load_plan_node_head(
        connection,
        attempt.plan_id,
        attempt.plan_revision,
        attempt.node_id,
    )?;
    if !matches!(
        node_head.status,
        PlanNodeStatus::InProgress | PlanNodeStatus::Verifying
    ) || node_head.attempt_count != attempt.node_attempt_count
        || node_head.workspace_revision.as_deref() != Some(&attempt.workspace_revision)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_worker_pin(
    connection: &Connection,
    attempt: &ActionAttempt,
) -> Result<crate::WorkerLeaseHead, MemoryStoreError> {
    let worker = load_worker_lease_head_optional(connection, attempt.task_id, attempt.lane)?
        .ok_or(MemoryStoreError::NotFound)?;
    if worker.status != WorkerLeaseStatus::Active
        || worker.worker_id != attempt.worker_id
        || worker.lease_id != attempt.lease_id
        || worker.generation != attempt.lease_generation
        || worker.plan_id != attempt.plan_id
        || worker.plan_revision != attempt.plan_revision
        || worker.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || worker.last_checkpoint_id != attempt.checkpoint_id
        || worker.last_checkpoint_sha256 != attempt.checkpoint_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_head_plan_is_current(connection, &worker)?;
    Ok(worker)
}

fn verify_checkpoint_names_attempt(
    connection: &Connection,
    attempt: &ActionAttempt,
    worker: &crate::WorkerLeaseHead,
) -> Result<(), MemoryStoreError> {
    let checkpoint_id = worker
        .last_checkpoint_id
        .ok_or(MemoryStoreError::StaleRevision)?;
    let checkpoint = load_worker_checkpoint_optional(connection, checkpoint_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if worker.last_checkpoint_sha256 != Some(checkpoint.integrity_sha256)
        || checkpoint.lease_id != attempt.lease_id
        || checkpoint.worker_id != attempt.worker_id
        || checkpoint.task_id != attempt.task_id
        || checkpoint.lane != attempt.lane
        || checkpoint.generation != attempt.lease_generation
        || checkpoint.plan_id != attempt.plan_id
        || checkpoint.plan_revision != attempt.plan_revision
        || checkpoint.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || checkpoint.current_action_attempt_id != Some(attempt.attempt_id)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_transition_shape(
    attempt: &ActionAttempt,
    prior: &ActionAttemptHead,
    transition: &ActionAttemptTransition,
) -> Result<(), MemoryStoreError> {
    if transition.state == ActionAttemptState::Launched
        && (transition.result_sha256.is_some()
            || transition.occurred_at_ms > attempt.hard_deadline_at_ms)
    {
        return Err(MemoryStoreError::InvalidInput("attempt launch shape"));
    }
    if matches!(
        transition.state,
        ActionAttemptState::Observed | ActionAttemptState::Verified | ActionAttemptState::Settled
    ) && transition.result_sha256.is_none()
    {
        return Err(MemoryStoreError::InvalidInput("attempt result evidence"));
    }
    if matches!(
        transition.state,
        ActionAttemptState::Verified | ActionAttemptState::Settled
    ) && prior.result_sha256 != transition.result_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

const fn legal_transition(prior: ActionAttemptState, next: ActionAttemptState) -> bool {
    matches!(
        (prior, next),
        (
            ActionAttemptState::Prepared,
            ActionAttemptState::Launched
                | ActionAttemptState::Failed
                | ActionAttemptState::Cancelled
                | ActionAttemptState::Quarantined
        ) | (
            ActionAttemptState::Launched,
            ActionAttemptState::Observed
                | ActionAttemptState::Failed
                | ActionAttemptState::Cancelled
                | ActionAttemptState::TimedOut
                | ActionAttemptState::Quarantined
        ) | (
            ActionAttemptState::Observed,
            ActionAttemptState::Verified
                | ActionAttemptState::Failed
                | ActionAttemptState::Quarantined
        ) | (
            ActionAttemptState::Verified,
            ActionAttemptState::Settled | ActionAttemptState::Quarantined
        )
    )
}

#[allow(clippy::too_many_arguments)]
fn build_attempt_event(
    event_id: EventId,
    attempt_id: ActionAttemptId,
    prior_state: Option<ActionAttemptState>,
    state: ActionAttemptState,
    event_count: u64,
    occurred_at_ms: i64,
    result_sha256: Option<Sha256Digest>,
    evidence_sha256: Option<Sha256Digest>,
    rationale: &str,
) -> Result<ActionAttemptEvent, MemoryStoreError> {
    let mut event = ActionAttemptEvent {
        event_id,
        attempt_id,
        prior_state,
        state,
        event_count,
        occurred_at_ms,
        result_sha256,
        evidence_sha256,
        rationale: rationale.into(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn action_attempt_head_from_event(
    event: &ActionAttemptEvent,
) -> Result<ActionAttemptHead, MemoryStoreError> {
    let mut head = ActionAttemptHead {
        attempt_id: event.attempt_id,
        state: event.state,
        event_count: event.event_count,
        result_sha256: event.result_sha256,
        last_evidence_sha256: event.evidence_sha256,
        last_event_id: event.event_id,
        updated_at_ms: event.occurred_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_record(&head)?;
    Ok(head)
}

fn preparation_event_matches(
    event: &ActionAttemptEvent,
    preparation: &ActionAttemptPreparation,
) -> bool {
    event.event_id == preparation.event_id
        && event.attempt_id == preparation.attempt.attempt_id
        && event.prior_state.is_none()
        && event.state == ActionAttemptState::Prepared
        && event.event_count == 1
        && event.occurred_at_ms == preparation.attempt.prepared_at_ms
        && event.result_sha256.is_none()
        && event.evidence_sha256.is_none()
}

fn transition_event_matches(
    event: &ActionAttemptEvent,
    transition: &ActionAttemptTransition,
) -> bool {
    event.event_id == transition.event_id
        && event.attempt_id == transition.attempt_id
        && event.prior_state == Some(transition.expected_state)
        && event.state == transition.state
        && event.event_count == transition.expected_event_count.checked_add(1).unwrap_or(0)
        && event.occurred_at_ms == transition.occurred_at_ms
        && event.result_sha256 == transition.result_sha256
        && event.evidence_sha256 == Some(transition.evidence_sha256)
        && event.rationale == transition.rationale
}

fn insert_action_attempt(
    transaction: &Transaction<'_>,
    attempt: &ActionAttempt,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO action_attempts(
            attempt_id, controller_action_id, task_id, lane, worker_id,
            lease_id, lease_generation, plan_id, plan_revision, node_id,
            node_attempt_count, tool_name, catalog_revision, prepared_at_ms,
            hard_deadline_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                   ?13, ?14, ?15, ?16, ?17)",
        params![
            attempt.attempt_id.to_string(),
            attempt.controller_action_id.to_string(),
            attempt.task_id.to_string(),
            encode_lane(attempt.lane),
            attempt.worker_id.to_string(),
            attempt.lease_id.to_string(),
            u64_to_i64(attempt.lease_generation)?,
            attempt.plan_id.to_string(),
            u64_to_i64(attempt.plan_revision)?,
            attempt.node_id.to_string(),
            i64::from(attempt.node_attempt_count),
            attempt.tool_name,
            u64_to_i64(attempt.catalog_revision)?,
            attempt.prepared_at_ms,
            attempt.hard_deadline_at_ms,
            checked_json(attempt)?,
            attempt.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_action_attempt_event(
    transaction: &Transaction<'_>,
    event: &ActionAttemptEvent,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO action_attempt_events(
            event_id, attempt_id, state, event_count, occurred_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.event_id.to_string(),
            event.attempt_id.to_string(),
            encode_state(event.state),
            u64_to_i64(event.event_count)?,
            event.occurred_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_action_attempt_head(
    transaction: &Transaction<'_>,
    head: &ActionAttemptHead,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO action_attempt_heads(
            attempt_id, state, event_count, last_event_id, updated_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            head.attempt_id.to_string(),
            encode_state(head.state),
            u64_to_i64(head.event_count)?,
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn replace_action_attempt_head(
    transaction: &Transaction<'_>,
    prior: &ActionAttemptHead,
    head: &ActionAttemptHead,
) -> Result<(), MemoryStoreError> {
    let changed = transaction.execute(
        "UPDATE action_attempt_heads SET state = ?2, event_count = ?3,
            last_event_id = ?4, updated_at_ms = ?5, record_json = ?6,
            integrity_sha256 = ?7
         WHERE attempt_id = ?1 AND event_count = ?8 AND integrity_sha256 = ?9",
        params![
            head.attempt_id.to_string(),
            encode_state(head.state),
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

pub(crate) fn load_action_attempt(
    connection: &Connection,
    attempt_id: ActionAttemptId,
) -> Result<ActionAttempt, MemoryStoreError> {
    load_action_attempt_optional(connection, attempt_id)?.ok_or(MemoryStoreError::NotFound)
}

fn load_action_attempt_optional(
    connection: &Connection,
    attempt_id: ActionAttemptId,
) -> Result<Option<ActionAttempt>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM action_attempts WHERE attempt_id = ?1",
            [attempt_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ActionAttempt| {
                record.attempt_id == attempt_id
            })
        })
        .transpose()
}

fn load_action_attempt_event_optional(
    connection: &Connection,
    event_id: EventId,
) -> Result<Option<ActionAttemptEvent>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM action_attempt_events WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &ActionAttemptEvent| {
                record.event_id == event_id
            })
        })
        .transpose()
}

pub(crate) fn load_action_attempt_event(
    connection: &Connection,
    event_id: EventId,
) -> Result<ActionAttemptEvent, MemoryStoreError> {
    load_action_attempt_event_optional(connection, event_id)?.ok_or(MemoryStoreError::NotFound)
}

pub(crate) fn load_action_attempt_head(
    connection: &Connection,
    attempt_id: ActionAttemptId,
) -> Result<ActionAttemptHead, MemoryStoreError> {
    let (json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM action_attempt_heads WHERE attempt_id = ?1",
            [attempt_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    decode_record(&json, &digest, |record: &ActionAttemptHead| {
        record.attempt_id == attempt_id
    })
}

pub(crate) fn audit_action_attempts(
    store: &MemoryStore,
    evidence_store: &EvidenceStore,
) -> Result<ActionAttemptIntegrityCounts, MemoryStoreError> {
    let attempts = audit_attempt_records(&store.connection)?;
    let (events, chains) = audit_attempt_events(&store.connection, evidence_store)?;
    if attempts.len() != chains.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (attempt_id, attempt) in &attempts {
        let conversation = crate::scheduler::tool_history::verify_model_origin(
            &store.connection,
            attempt,
            evidence_store,
        )?;
        let chain = chains
            .get(attempt_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        audit_attempt_chain(attempt, chain)?;
        for event in chain {
            crate::scheduler::tool_history::verify_history(
                &store.connection,
                attempt,
                event,
                conversation,
                evidence_store,
            )?;
        }
    }
    let heads = audit_attempt_heads(&store.connection, &chains)?;
    Ok(ActionAttemptIntegrityCounts {
        attempts: attempts.len(),
        events,
        heads,
    })
}

fn audit_attempt_records(
    connection: &Connection,
) -> Result<BTreeMap<ActionAttemptId, ActionAttempt>, MemoryStoreError> {
    let mut attempts = BTreeMap::new();
    let mut statement = connection.prepare(
        "SELECT attempt_id, controller_action_id, task_id, lane, worker_id,
                lease_id, lease_generation, plan_id, plan_revision, node_id,
                node_attempt_count, tool_name, catalog_revision, prepared_at_ms,
                hard_deadline_at_ms, record_json, integrity_sha256
         FROM action_attempts ORDER BY attempt_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let attempt: ActionAttempt = decode_record(
            &row.get::<_, String>(15)?,
            &row.get::<_, Vec<u8>>(16)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != attempt.attempt_id.to_string()
            || row.get::<_, String>(1)? != attempt.controller_action_id.to_string()
            || row.get::<_, String>(2)? != attempt.task_id.to_string()
            || row.get::<_, String>(3)? != encode_lane(attempt.lane)
            || row.get::<_, String>(4)? != attempt.worker_id.to_string()
            || row.get::<_, String>(5)? != attempt.lease_id.to_string()
            || i64_to_u64(row.get::<_, i64>(6)?)? != attempt.lease_generation
            || row.get::<_, String>(7)? != attempt.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(8)?)? != attempt.plan_revision
            || row.get::<_, String>(9)? != attempt.node_id.to_string()
            || i64_to_u32(row.get::<_, i64>(10)?)? != attempt.node_attempt_count
            || row.get::<_, String>(11)? != attempt.tool_name
            || i64_to_u64(row.get::<_, i64>(12)?)? != attempt.catalog_revision
            || row.get::<_, i64>(13)? != attempt.prepared_at_ms
            || row.get::<_, i64>(14)? != attempt.hard_deadline_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_preparation(&ActionAttemptPreparation {
            event_id: EventId::new(),
            attempt: attempt_draft(&attempt),
        })?;
        audit_attempt_static_links(connection, &attempt)?;
        if attempts.insert(attempt.attempt_id, attempt).is_some() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(attempts)
}

fn audit_attempt_static_links(
    connection: &Connection,
    attempt: &ActionAttempt,
) -> Result<(), MemoryStoreError> {
    let plan = load_plan_revision(connection, attempt.plan_id, attempt.plan_revision)?;
    let node = plan
        .nodes
        .iter()
        .find(|node| node.node_id == attempt.node_id)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if plan.integrity_sha256 != attempt.plan_integrity_sha256
        || attempt
            .expected_evidence_keys
            .iter()
            .any(|key| !node.verification_keys.contains(key))
        || attempt
            .budgets
            .iter()
            .any(|(key, value)| plan.budgets.get(key).is_none_or(|limit| value > limit))
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let checkpoint_id = attempt.checkpoint_id.map(|value| value.to_string());
    let checkpoint_sha256 = attempt.checkpoint_sha256.map(|value| value.to_string());
    let lease_json: String = connection
        .query_row(
            "SELECT record_json FROM worker_lease_events
             WHERE lease_id = ?1 AND worker_id = ?2 AND task_id = ?3
               AND lane = ?4 AND generation = ?5 AND occurred_at_ms <= ?6
               AND json_extract(record_json, '$.checkpoint_id') IS ?7
               AND json_extract(record_json, '$.checkpoint_sha256') IS ?8
             ORDER BY event_seq DESC LIMIT 1",
            params![
                attempt.lease_id.to_string(),
                attempt.worker_id.to_string(),
                attempt.task_id.to_string(),
                encode_lane(attempt.lane),
                u64_to_i64(attempt.lease_generation)?,
                attempt.prepared_at_ms,
                checkpoint_id,
                checkpoint_sha256,
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let lease: WorkerLeaseEvent = serde_json::from_str(&lease_json)?;
    let lease_matches = lease.lease_id == attempt.lease_id
        && lease.worker_id == attempt.worker_id
        && lease.task_id == attempt.task_id
        && lease.lane == attempt.lane
        && lease.generation == attempt.lease_generation
        && lease.status == WorkerLeaseStatus::Active
        && lease.plan_id == attempt.plan_id
        && lease.plan_revision == attempt.plan_revision
        && lease.plan_integrity_sha256 == attempt.plan_integrity_sha256
        && lease.occurred_at_ms <= attempt.prepared_at_ms
        && attempt.prepared_at_ms <= lease.expires_at_ms
        && attempt.hard_deadline_at_ms <= lease.hard_deadline_at_ms
        && lease.checkpoint_id == attempt.checkpoint_id
        && lease.checkpoint_sha256 == attempt.checkpoint_sha256;
    let node_started: bool = connection
        .query_row(
            "SELECT 1 FROM plan_node_events
             WHERE plan_id = ?1 AND plan_revision = ?2 AND node_id = ?3
               AND status = 'in_progress' AND attempt_count = ?4
               AND workspace_revision = ?5 AND occurred_at_ms <= ?6 LIMIT 1",
            params![
                attempt.plan_id.to_string(),
                u64_to_i64(attempt.plan_revision)?,
                attempt.node_id.to_string(),
                i64::from(attempt.node_attempt_count),
                attempt.workspace_revision,
                attempt.prepared_at_ms,
            ],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !lease_matches || !node_started {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

type AttemptChains = BTreeMap<ActionAttemptId, Vec<ActionAttemptEvent>>;

fn audit_attempt_events(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<(usize, AttemptChains), MemoryStoreError> {
    let mut count = 0;
    let mut chains = BTreeMap::<ActionAttemptId, Vec<ActionAttemptEvent>>::new();
    let mut ids = BTreeSet::new();
    let mut statement = connection.prepare(
        "SELECT event_id, attempt_id, state, event_count, occurred_at_ms,
                record_json, integrity_sha256
         FROM action_attempt_events ORDER BY event_seq",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let event: ActionAttemptEvent = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        if row.get::<_, String>(0)? != event.event_id.to_string()
            || row.get::<_, String>(1)? != event.attempt_id.to_string()
            || row.get::<_, String>(2)? != encode_state(event.state)
            || i64_to_u64(row.get::<_, i64>(3)?)? != event.event_count
            || row.get::<_, i64>(4)? != event.occurred_at_ms
            || !event.event_id.is_v7()
            || !event.attempt_id.is_v7()
            || !ids.insert(event.event_id)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_text(&event.rationale, "stored attempt rationale")?;
        if let Some(evidence) = event.evidence_sha256 {
            evidence_store.verify(evidence)?;
        }
        if let Some(result) = event.result_sha256 {
            evidence_store.verify(result)?;
        }
        chains.entry(event.attempt_id).or_default().push(event);
        count += 1;
    }
    Ok((count, chains))
}

fn audit_attempt_chain(
    attempt: &ActionAttempt,
    chain: &[ActionAttemptEvent],
) -> Result<(), MemoryStoreError> {
    let Some(first) = chain.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    if first.attempt_id != attempt.attempt_id
        || first.prior_state.is_some()
        || first.state != ActionAttemptState::Prepared
        || first.event_count != 1
        || first.occurred_at_ms != attempt.prepared_at_ms
        || first.result_sha256.is_some()
        || first.evidence_sha256.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for pair in chain.windows(2) {
        let prior = &pair[0];
        let event = &pair[1];
        if event.attempt_id != attempt.attempt_id
            || event.prior_state != Some(prior.state)
            || event.event_count != prior.event_count + 1
            || event.occurred_at_ms < prior.occurred_at_ms
            || !legal_transition(prior.state, event.state)
            || event.evidence_sha256.is_none()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        verify_transition_shape(
            attempt,
            &action_attempt_head_from_event(prior)?,
            &ActionAttemptTransition {
                event_id: event.event_id,
                attempt_id: event.attempt_id,
                expected_state: prior.state,
                expected_event_count: prior.event_count,
                state: event.state,
                occurred_at_ms: event.occurred_at_ms,
                result_sha256: event.result_sha256,
                evidence_sha256: event
                    .evidence_sha256
                    .ok_or(MemoryStoreError::IntegrityMismatch)?,
                rationale: event.rationale.clone(),
            },
        )?;
    }
    Ok(())
}

fn audit_attempt_heads(
    connection: &Connection,
    chains: &AttemptChains,
) -> Result<usize, MemoryStoreError> {
    let mut count = 0;
    let mut statement = connection.prepare(
        "SELECT attempt_id, state, event_count, last_event_id, updated_at_ms,
                record_json, integrity_sha256
         FROM action_attempt_heads ORDER BY attempt_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let head: ActionAttemptHead = decode_record(
            &row.get::<_, String>(5)?,
            &row.get::<_, Vec<u8>>(6)?,
            |_| true,
        )?;
        let expected = chains
            .get(&head.attempt_id)
            .and_then(|chain| chain.last())
            .ok_or(MemoryStoreError::IntegrityMismatch)
            .and_then(action_attempt_head_from_event)?;
        if row.get::<_, String>(0)? != head.attempt_id.to_string()
            || row.get::<_, String>(1)? != encode_state(head.state)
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

fn attempt_draft(attempt: &ActionAttempt) -> ActionAttemptDraft {
    ActionAttemptDraft {
        model_origin: attempt.model_origin,
        attempt_id: attempt.attempt_id,
        controller_action_id: attempt.controller_action_id,
        task_id: attempt.task_id,
        lane: attempt.lane,
        worker_id: attempt.worker_id,
        lease_id: attempt.lease_id,
        lease_generation: attempt.lease_generation,
        plan_id: attempt.plan_id,
        plan_revision: attempt.plan_revision,
        plan_integrity_sha256: attempt.plan_integrity_sha256,
        node_id: attempt.node_id,
        node_attempt_count: attempt.node_attempt_count,
        checkpoint_id: attempt.checkpoint_id,
        checkpoint_sha256: attempt.checkpoint_sha256,
        workspace_revision: attempt.workspace_revision.clone(),
        workspace_state_sha256: attempt.workspace_state_sha256,
        tool_name: attempt.tool_name.clone(),
        catalog_revision: attempt.catalog_revision,
        runtime_profile_evidence_sha256: attempt.runtime_profile_evidence_sha256,
        tool_descriptor_sha256: attempt.tool_descriptor_sha256,
        input_schema_sha256: attempt.input_schema_sha256,
        arguments_sha256: attempt.arguments_sha256,
        capability_grants_sha256: attempt.capability_grants_sha256,
        configuration_sha256: attempt.configuration_sha256,
        isolation_profile_sha256: attempt.isolation_profile_sha256,
        retry_safety: attempt.retry_safety,
        expected_evidence_keys: attempt.expected_evidence_keys.clone(),
        budgets: attempt.budgets.clone(),
        prepared_at_ms: attempt.prepared_at_ms,
        hard_deadline_at_ms: attempt.hard_deadline_at_ms,
    }
}

fn validate_unique_texts(values: &[String], name: &'static str) -> Result<(), MemoryStoreError> {
    if values.is_empty() || values.len() > MAX_ITEMS {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    let mut seen = BTreeSet::new();
    for value in values {
        validate_identifier(value, name)?;
        if !seen.insert(value) {
            return Err(MemoryStoreError::InvalidInput(name));
        }
    }
    Ok(())
}

fn validate_budgets(budgets: &BTreeMap<String, u64>) -> Result<(), MemoryStoreError> {
    if budgets.is_empty()
        || budgets.len() > MAX_BUDGETS
        || budgets
            .iter()
            .any(|(key, value)| validate_identifier(key, "attempt budget").is_err() || *value == 0)
    {
        return Err(MemoryStoreError::InvalidInput("action attempt budgets"));
    }
    Ok(())
}

fn validate_text(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > MAX_TEXT_BYTES
        || value.contains('\0')
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_identifier(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')
        })
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_tool_name(value: &str) -> Result<(), MemoryStoreError> {
    if value.len() > MAX_TOOL_NAME_BYTES {
        return Err(MemoryStoreError::InvalidInput("action attempt tool"));
    }
    validate_identifier(value, "action attempt tool")
}

fn digest_is_zero(value: Sha256Digest) -> bool {
    value == Sha256Digest::from_bytes([0; 32])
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
    ($($type:ty),+ $(,)?) => {$ (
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

integrity_field!(ActionAttempt, ActionAttemptEvent, ActionAttemptHead);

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
        return Err(MemoryStoreError::InvalidInput("action attempt record size"));
    }
    Ok(json)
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

fn i64_to_u32(value: i64) -> Result<u32, MemoryStoreError> {
    u32::try_from(value).map_err(|_| MemoryStoreError::InvalidStoredValue("integer"))
}

const fn encode_lane(lane: WorkerLane) -> &'static str {
    match lane {
        WorkerLane::Foreground => "foreground",
        WorkerLane::Background => "background",
    }
}

const fn encode_state(state: ActionAttemptState) -> &'static str {
    match state {
        ActionAttemptState::Prepared => "prepared",
        ActionAttemptState::Launched => "launched",
        ActionAttemptState::Observed => "observed",
        ActionAttemptState::Verified => "verified",
        ActionAttemptState::Settled => "settled",
        ActionAttemptState::Failed => "failed",
        ActionAttemptState::Cancelled => "cancelled",
        ActionAttemptState::TimedOut => "timed_out",
        ActionAttemptState::Quarantined => "quarantined",
    }
}
