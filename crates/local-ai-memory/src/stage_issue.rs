//! Pull-based, event-sourced issue records for an active execution stage.
//!
//! The controller retains reported implementation findings here. Historical
//! action failures and controller rejections remain readable. Records are not
//! part of the ordinary context pack. A model or owner must request one exact
//! issue through the controller-facing issue tool.

use crate::{
    MemoryStore, MemoryStoreError, attempt::load_action_attempt, coordination::load_plan_revision,
};
use local_ai_core::{
    ActionAttemptId, EventId, MessageId, ModelTurnId, PlanId, PlanNodeId, Sha256Digest,
    StageIssueId, TaskId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

const MAX_TOOL_BYTES: usize = 256;
const MAX_ERROR_CODE_BYTES: usize = 128;
const MAX_SUMMARY_BYTES: usize = 512;
const MAX_NOTE_BYTES: usize = 512;
const MAX_WORKSPACE_REVISION_BYTES: usize = 16 * 1024;

/// Origin of a controller-recorded stage issue.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueSourceKind {
    ActionFailure,
    ControllerRejection,
    ImplementationFinding,
}

/// Four owner-requested lifecycle phases. Verification truth is retained
/// separately so a dismissed observation remains an audited verification.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssuePhase {
    Recorded,
    AiVerified,
    PartiallyFixed,
    FullyFixed,
}

/// Model verification of whether the recorded observation is a real issue.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueVerification {
    Unverified,
    True,
    False,
}

/// Diagnosis recorded only after inspecting retained evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueClassification {
    Unknown,
    Implementation,
    Wiring,
    Schema,
    Transport,
    Runtime,
    ModelBehavior,
    OwnerInput,
}

/// Best known external/workspace effect of the failed operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueEffect {
    Unknown,
    None,
    Partial,
    Committed,
}

/// Immutable event kind in an issue history.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueEventKind {
    Recorded,
    Verified,
    Progressed,
    Resolved,
}

/// Controller-owned input for recording one new issue observation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueDraft {
    pub issue_id: StageIssueId,
    /// Stable semantic identity used to deduplicate only currently open issues.
    pub fingerprint_sha256: Sha256Digest,
    pub task_id: TaskId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub source_kind: StageIssueSourceKind,
    pub action_attempt_id: Option<ActionAttemptId>,
    pub model_turn_id: Option<ModelTurnId>,
    pub call_id: Option<MessageId>,
    pub tool: String,
    pub error_code: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub initial_evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

/// Immutable root record for one issue lineage.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssue {
    pub issue_id: StageIssueId,
    pub fingerprint_sha256: Sha256Digest,
    pub task_id: TaskId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub source_kind: StageIssueSourceKind,
    pub action_attempt_id: Option<ActionAttemptId>,
    pub model_turn_id: Option<ModelTurnId>,
    pub call_id: Option<MessageId>,
    pub tool: String,
    pub error_code: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub initial_evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// One append-only issue transition.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueEvent {
    pub event_id: EventId,
    pub issue_id: StageIssueId,
    pub event_kind: StageIssueEventKind,
    pub prior_phase: Option<StageIssuePhase>,
    pub phase: StageIssuePhase,
    pub event_count: u64,
    pub verification: StageIssueVerification,
    pub classification: StageIssueClassification,
    pub effect: StageIssueEffect,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub note: String,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Mutable projection of the latest verified event.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueHead {
    pub issue_id: StageIssueId,
    pub phase: StageIssuePhase,
    pub event_count: u64,
    pub verification: StageIssueVerification,
    pub classification: StageIssueClassification,
    pub effect: StageIssueEffect,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub last_evidence_sha256: Sha256Digest,
    pub last_event_id: EventId,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

impl StageIssueHead {
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.phase == StageIssuePhase::FullyFixed
            || (self.phase == StageIssuePhase::AiVerified
                && self.verification == StageIssueVerification::False)
    }
}

/// Optimistic, generation-bound transition request.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueTransition {
    pub expected_event_count: u64,
    pub phase: StageIssuePhase,
    pub verification: StageIssueVerification,
    pub classification: StageIssueClassification,
    pub effect: StageIssueEffect,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub workspace_revision: String,
    pub workspace_state_sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub note: String,
    pub occurred_at_ms: i64,
}

/// Exact issue state returned by a pull request.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueSnapshot {
    pub issue: StageIssue,
    pub head: StageIssueHead,
}

/// Result of idempotent automatic recording.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageIssueReceipt {
    pub snapshot: StageIssueSnapshot,
    pub created: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StageIssueAuditCounts {
    pub issues: usize,
    pub events: usize,
    pub heads: usize,
}

impl MemoryStore {
    /// Read the task's implementation-problem ledger in one consistent snapshot.
    /// Platform/action failures remain in their original diagnostic ledgers.
    pub fn implementation_problems(
        &self,
        task_id: TaskId,
        evidence: &EvidenceStore,
    ) -> Result<Vec<StageIssueSnapshot>, MemoryStoreError> {
        if !task_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("problem task scope"));
        }
        let transaction = self.connection.unchecked_transaction()?;
        let ids = {
            let mut statement = transaction.prepare(
                "SELECT issue_id FROM stage_issues WHERE task_id = ?1
                 AND source_kind = 'implementation_finding'
                 ORDER BY occurred_at_ms, issue_id",
            )?;
            statement
                .query_map([task_id.to_string()], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut problems = Vec::with_capacity(ids.len());
        for id in ids {
            let snapshot = load_issue_snapshot(&transaction, parse_issue_id(&id)?)?;
            verify_snapshot_evidence(&snapshot, evidence)?;
            problems.push(snapshot);
        }
        transaction.commit()?;
        Ok(problems)
    }

    /// Record a failure without putting its body in the model context. An
    /// equivalent currently open issue is reused; a terminal history never
    /// suppresses a genuinely new occurrence.
    pub fn record_stage_issue(
        &mut self,
        draft: &StageIssueDraft,
        evidence: &EvidenceStore,
    ) -> Result<StageIssueReceipt, MemoryStoreError> {
        validate_stage_issue_draft(draft)?;
        evidence.verify(draft.initial_evidence_sha256)?;
        verify_issue_plan_binding(&self.connection, draft)?;
        if let Some(attempt_id) = draft.action_attempt_id {
            let attempt = load_action_attempt(&self.connection, attempt_id)?;
            if draft.source_kind != StageIssueSourceKind::ActionFailure
                || attempt.task_id != draft.task_id
                || attempt.plan_id != draft.plan_id
                || attempt.plan_revision != draft.plan_revision
                || attempt.plan_integrity_sha256 != draft.plan_integrity_sha256
                || attempt.node_id != draft.node_id
                || attempt.node_attempt_count != draft.node_attempt_count
                || attempt.tool_name != draft.tool
            {
                return Err(MemoryStoreError::StaleRevision);
            }
        } else if draft.source_kind == StageIssueSourceKind::ActionFailure {
            return Err(MemoryStoreError::InvalidInput("stage issue action origin"));
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(snapshot) = load_open_issue_by_fingerprint(
            &transaction,
            draft.task_id,
            draft.node_id,
            draft.fingerprint_sha256,
        )? {
            transaction.commit()?;
            return Ok(StageIssueReceipt {
                snapshot,
                created: false,
            });
        }

        let issue = stage_issue_from_draft(draft)?;
        let event = initial_event(&issue)?;
        let head = head_from_event(&event)?;
        insert_issue(&transaction, &issue)?;
        insert_event(&transaction, &event)?;
        insert_head(&transaction, &head)?;
        transaction.commit()?;
        Ok(StageIssueReceipt {
            snapshot: StageIssueSnapshot { issue, head },
            created: true,
        })
    }

    /// Pull one exact issue and verify its complete retained identity.
    pub fn stage_issue(
        &self,
        issue_id: StageIssueId,
        evidence: &EvidenceStore,
    ) -> Result<StageIssueSnapshot, MemoryStoreError> {
        let snapshot = load_issue_snapshot(&self.connection, issue_id)?;
        verify_snapshot_evidence(&snapshot, evidence)?;
        Ok(snapshot)
    }

    /// Find the issue associated with one failed action. This is used only to
    /// render the one-turn failure notification, never to inject the body.
    pub fn stage_issue_for_action_attempt(
        &self,
        attempt_id: ActionAttemptId,
        evidence: &EvidenceStore,
    ) -> Result<Option<StageIssueSnapshot>, MemoryStoreError> {
        let issue_id = self
            .connection
            .query_row(
                "SELECT issue_id FROM stage_issues
                 WHERE action_attempt_id = ?1
                 ORDER BY occurred_at_ms DESC, issue_id DESC LIMIT 1",
                [attempt_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|raw| parse_issue_id(&raw))
            .transpose()?;
        issue_id
            .map(|id| self.stage_issue(id, evidence))
            .transpose()
    }

    /// Apply one append-only lifecycle transition using optimistic event-count
    /// concurrency and the current durable plan generation.
    pub fn transition_stage_issue(
        &mut self,
        issue_id: StageIssueId,
        transition: &StageIssueTransition,
        evidence: &EvidenceStore,
    ) -> Result<StageIssueSnapshot, MemoryStoreError> {
        self.transition_stage_issue_batch(issue_id, std::slice::from_ref(transition), evidence)
    }

    /// Apply a model assessment and its supported repair status atomically.
    /// Each ordinary lifecycle event remains independently retained and audited.
    pub fn transition_stage_issue_batch(
        &mut self,
        issue_id: StageIssueId,
        transitions: &[StageIssueTransition],
        evidence: &EvidenceStore,
    ) -> Result<StageIssueSnapshot, MemoryStoreError> {
        if transitions.is_empty() || transitions.len() > 2 {
            return Err(MemoryStoreError::InvalidInput(
                "stage issue transition batch",
            ));
        }
        for transition in transitions {
            validate_transition(transition)?;
            evidence.verify(transition.evidence_sha256)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let issue = load_issue(&transaction, issue_id)?;
        let mut prior = load_issue_head(&transaction, issue_id)?;
        for transition in transitions {
            verify_transition_plan_is_current(&transaction, issue_id, transition)?;
            if transition.expected_event_count != prior.event_count {
                return Err(MemoryStoreError::StaleRevision);
            }
            verify_transition_shape(&issue, &prior, transition)?;
            let event = transition_event(issue_id, &prior, transition)?;
            let head = head_from_event(&event)?;
            insert_event(&transaction, &event)?;
            update_head(&transaction, &prior, &head)?;
            prior = head;
        }
        transaction.commit()?;
        Ok(StageIssueSnapshot { issue, head: prior })
    }
}

pub(crate) fn audit_stage_issues(
    store: &MemoryStore,
    evidence: &EvidenceStore,
) -> Result<StageIssueAuditCounts, MemoryStoreError> {
    let mut issue_statement = store
        .connection
        .prepare("SELECT issue_id FROM stage_issues ORDER BY issue_id")?;
    let issue_ids = issue_statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut event_count = 0_usize;
    for raw in &issue_ids {
        let issue_id = parse_issue_id(raw)?;
        let snapshot = store.stage_issue(issue_id, evidence)?;
        verify_issue_plan_binding(&store.connection, &issue_draft(&snapshot.issue))?;
        if let Some(attempt_id) = snapshot.issue.action_attempt_id {
            let attempt = load_action_attempt(&store.connection, attempt_id)?;
            if attempt.task_id != snapshot.issue.task_id
                || attempt.node_id != snapshot.issue.node_id
                || attempt.tool_name != snapshot.issue.tool
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        let events = load_issue_events(&store.connection, issue_id)?;
        if events.is_empty() || events.len() as u64 != snapshot.head.event_count {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let mut prior: Option<&StageIssueEvent> = None;
        for event in &events {
            evidence.verify(event.evidence_sha256)?;
            if event.issue_id != issue_id
                || usize::try_from(event.event_count)
                    .map_or(true, |count| count != event_count_for(prior))
                || event.prior_phase != prior.map(|value| value.phase)
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            prior = Some(event);
        }
        let Some(last) = prior else {
            return Err(MemoryStoreError::IntegrityMismatch);
        };
        if snapshot.head != head_from_event(last)? {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        event_count = event_count.saturating_add(events.len());
    }
    let head_count: i64 =
        store
            .connection
            .query_row("SELECT COUNT(*) FROM stage_issue_heads", [], |row| {
                row.get(0)
            })?;
    let head_count =
        usize::try_from(head_count).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    if head_count != issue_ids.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(StageIssueAuditCounts {
        issues: issue_ids.len(),
        events: event_count,
        heads: head_count,
    })
}

fn validate_stage_issue_draft(draft: &StageIssueDraft) -> Result<(), MemoryStoreError> {
    if !draft.issue_id.is_v7()
        || !draft.task_id.is_v7()
        || !draft.plan_id.is_v7()
        || draft.plan_revision == 0
        || digest_is_zero(draft.plan_integrity_sha256)
        || !draft.node_id.is_v7()
        || draft.node_attempt_count == 0
        || draft.workspace_revision.is_empty()
        || draft.workspace_revision.len() > MAX_WORKSPACE_REVISION_BYTES
        || digest_is_zero(draft.workspace_state_sha256)
        || draft.action_attempt_id.is_some_and(|id| !id.is_v7())
        || draft.model_turn_id.is_some_and(|id| !id.is_v7())
        || draft.call_id.is_some_and(|id| !id.is_v7())
        || !valid_bounded_line(&draft.tool, MAX_TOOL_BYTES)
        || draft
            .error_code
            .as_deref()
            .is_some_and(|value| !valid_bounded_line(value, MAX_ERROR_CODE_BYTES))
        || !valid_bounded_line(&draft.summary, MAX_SUMMARY_BYTES)
        || draft.file_path.as_deref().is_some_and(|path| {
            !valid_bounded_line(path, 4096)
                || path.starts_with('/')
                || path.contains('\\')
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        })
        || digest_is_zero(draft.fingerprint_sha256)
        || digest_is_zero(draft.initial_evidence_sha256)
        || draft.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("stage issue draft"));
    }
    Ok(())
}

fn validate_transition(transition: &StageIssueTransition) -> Result<(), MemoryStoreError> {
    if transition.expected_event_count == 0
        || transition.phase == StageIssuePhase::Recorded
        || transition.verification == StageIssueVerification::Unverified
        || !transition.plan_id.is_v7()
        || transition.plan_revision == 0
        || digest_is_zero(transition.plan_integrity_sha256)
        || transition.workspace_revision.is_empty()
        || transition.workspace_revision.len() > MAX_WORKSPACE_REVISION_BYTES
        || digest_is_zero(transition.workspace_state_sha256)
        || digest_is_zero(transition.evidence_sha256)
        || !valid_bounded_line(&transition.note, MAX_NOTE_BYTES)
        || transition.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("stage issue transition"));
    }
    if transition.verification == StageIssueVerification::False
        && transition.phase != StageIssuePhase::AiVerified
    {
        return Err(MemoryStoreError::InvalidInput(
            "stage issue false verification",
        ));
    }
    Ok(())
}

fn verify_issue_plan_binding(
    connection: &Connection,
    draft: &StageIssueDraft,
) -> Result<(), MemoryStoreError> {
    let plan = load_plan_revision(connection, draft.plan_id, draft.plan_revision)?;
    if plan.integrity_sha256 != draft.plan_integrity_sha256
        || !plan.nodes.iter().any(|node| node.node_id == draft.node_id)
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let task_id: String = connection.query_row(
        "SELECT g.task_id FROM plan_revisions p
         JOIN durable_goals g ON g.goal_id = p.goal_id
         WHERE p.plan_id = ?1 AND p.revision = ?2",
        params![draft.plan_id.to_string(), u64_to_i64(draft.plan_revision)?],
        |row| row.get(0),
    )?;
    if task_id != draft.task_id.to_string() {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_transition_plan_is_current(
    connection: &Connection,
    issue_id: StageIssueId,
    transition: &StageIssueTransition,
) -> Result<(), MemoryStoreError> {
    let issue = load_issue(connection, issue_id)?;
    let plan = load_plan_revision(connection, transition.plan_id, transition.plan_revision)?;
    let active: (String, i64, Vec<u8>) = connection.query_row(
        "SELECT plan_id, plan_revision, plan_integrity_sha256
         FROM active_goal_heads WHERE task_id = ?1",
        [issue.task_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if active.0 != transition.plan_id.to_string()
        || active.1 != u64_to_i64(transition.plan_revision)?
        || decode_digest(&active.2)? != transition.plan_integrity_sha256
        || plan.integrity_sha256 != transition.plan_integrity_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn verify_transition_shape(
    issue: &StageIssue,
    prior: &StageIssueHead,
    transition: &StageIssueTransition,
) -> Result<(), MemoryStoreError> {
    if prior.is_terminal() || transition.occurred_at_ms < prior.updated_at_ms {
        return Err(MemoryStoreError::StaleRevision);
    }
    let allowed = matches!(
        (prior.phase, transition.phase),
        (
            StageIssuePhase::Recorded | StageIssuePhase::AiVerified,
            StageIssuePhase::AiVerified
        ) | (
            StageIssuePhase::AiVerified | StageIssuePhase::PartiallyFixed,
            StageIssuePhase::PartiallyFixed | StageIssuePhase::FullyFixed
        )
    );
    if !allowed
        || transition.phase != StageIssuePhase::AiVerified
            && transition.verification != StageIssueVerification::True
        || transition.phase == StageIssuePhase::AiVerified
            && transition.verification == StageIssueVerification::True
            && transition.classification == StageIssueClassification::Unknown
        || transition.phase == StageIssuePhase::FullyFixed
            && transition.effect == StageIssueEffect::Unknown
        || transition.phase == StageIssuePhase::FullyFixed
            && transition.workspace_state_sha256 == issue.workspace_state_sha256
            && transition.effect != StageIssueEffect::None
    {
        return Err(MemoryStoreError::InvalidInput(
            "stage issue transition shape",
        ));
    }
    Ok(())
}

fn stage_issue_from_draft(draft: &StageIssueDraft) -> Result<StageIssue, MemoryStoreError> {
    let mut issue = StageIssue {
        issue_id: draft.issue_id,
        fingerprint_sha256: draft.fingerprint_sha256,
        task_id: draft.task_id,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        node_id: draft.node_id,
        node_attempt_count: draft.node_attempt_count,
        workspace_revision: draft.workspace_revision.clone(),
        workspace_state_sha256: draft.workspace_state_sha256,
        source_kind: draft.source_kind,
        action_attempt_id: draft.action_attempt_id,
        model_turn_id: draft.model_turn_id,
        call_id: draft.call_id,
        tool: draft.tool.clone(),
        error_code: draft.error_code.clone(),
        summary: draft.summary.clone(),
        file_path: draft.file_path.clone(),
        initial_evidence_sha256: draft.initial_evidence_sha256,
        occurred_at_ms: draft.occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    issue.integrity_sha256 = digest_record(&issue)?;
    Ok(issue)
}

fn initial_event(issue: &StageIssue) -> Result<StageIssueEvent, MemoryStoreError> {
    let mut event = StageIssueEvent {
        event_id: EventId::new(),
        issue_id: issue.issue_id,
        event_kind: StageIssueEventKind::Recorded,
        prior_phase: None,
        phase: StageIssuePhase::Recorded,
        event_count: 1,
        verification: StageIssueVerification::Unverified,
        classification: StageIssueClassification::Unknown,
        effect: match issue.source_kind {
            StageIssueSourceKind::ActionFailure | StageIssueSourceKind::ImplementationFinding => {
                StageIssueEffect::Unknown
            }
            StageIssueSourceKind::ControllerRejection => StageIssueEffect::None,
        },
        plan_id: issue.plan_id,
        plan_revision: issue.plan_revision,
        plan_integrity_sha256: issue.plan_integrity_sha256,
        workspace_revision: issue.workspace_revision.clone(),
        workspace_state_sha256: issue.workspace_state_sha256,
        evidence_sha256: issue.initial_evidence_sha256,
        note: issue.summary.clone(),
        occurred_at_ms: issue.occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn transition_event(
    issue_id: StageIssueId,
    prior: &StageIssueHead,
    transition: &StageIssueTransition,
) -> Result<StageIssueEvent, MemoryStoreError> {
    let event_kind = match transition.phase {
        StageIssuePhase::Recorded => unreachable!("recorded transition was rejected"),
        StageIssuePhase::AiVerified => StageIssueEventKind::Verified,
        StageIssuePhase::PartiallyFixed => StageIssueEventKind::Progressed,
        StageIssuePhase::FullyFixed => StageIssueEventKind::Resolved,
    };
    let mut event = StageIssueEvent {
        event_id: EventId::new(),
        issue_id,
        event_kind,
        prior_phase: Some(prior.phase),
        phase: transition.phase,
        event_count: prior.event_count.saturating_add(1),
        verification: transition.verification,
        classification: transition.classification,
        effect: transition.effect,
        plan_id: transition.plan_id,
        plan_revision: transition.plan_revision,
        plan_integrity_sha256: transition.plan_integrity_sha256,
        workspace_revision: transition.workspace_revision.clone(),
        workspace_state_sha256: transition.workspace_state_sha256,
        evidence_sha256: transition.evidence_sha256,
        note: transition.note.clone(),
        occurred_at_ms: transition.occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn head_from_event(event: &StageIssueEvent) -> Result<StageIssueHead, MemoryStoreError> {
    let mut head = StageIssueHead {
        issue_id: event.issue_id,
        phase: event.phase,
        event_count: event.event_count,
        verification: event.verification,
        classification: event.classification,
        effect: event.effect,
        plan_id: event.plan_id,
        plan_revision: event.plan_revision,
        plan_integrity_sha256: event.plan_integrity_sha256,
        workspace_revision: event.workspace_revision.clone(),
        workspace_state_sha256: event.workspace_state_sha256,
        last_evidence_sha256: event.evidence_sha256,
        last_event_id: event.event_id,
        updated_at_ms: event.occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    head.integrity_sha256 = digest_record(&head)?;
    Ok(head)
}

fn insert_issue(connection: &Connection, issue: &StageIssue) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO stage_issues(
             issue_id, fingerprint_sha256, task_id, plan_id, plan_revision,
             node_id, node_attempt_count, source_kind, action_attempt_id,
             tool, error_code, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            issue.issue_id.to_string(),
            issue.fingerprint_sha256.as_bytes().as_slice(),
            issue.task_id.to_string(),
            issue.plan_id.to_string(),
            u64_to_i64(issue.plan_revision)?,
            issue.node_id.to_string(),
            i64::from(issue.node_attempt_count),
            encode_source_kind(issue.source_kind),
            issue.action_attempt_id.map(|id| id.to_string()),
            issue.tool,
            issue.error_code,
            issue.occurred_at_ms,
            serde_json::to_string(issue)?,
            issue.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_event(connection: &Connection, event: &StageIssueEvent) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO stage_issue_events(
             event_id, issue_id, event_kind, phase, event_count, occurred_at_ms,
             record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.event_id.to_string(),
            event.issue_id.to_string(),
            encode_event_kind(event.event_kind),
            encode_phase(event.phase),
            u64_to_i64(event.event_count)?,
            event.occurred_at_ms,
            serde_json::to_string(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_head(connection: &Connection, head: &StageIssueHead) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO stage_issue_heads(
             issue_id, phase, event_count, verification, last_event_id,
             updated_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            head.issue_id.to_string(),
            encode_phase(head.phase),
            u64_to_i64(head.event_count)?,
            encode_verification(head.verification),
            head.last_event_id.to_string(),
            head.updated_at_ms,
            serde_json::to_string(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn update_head(
    connection: &Connection,
    prior: &StageIssueHead,
    head: &StageIssueHead,
) -> Result<(), MemoryStoreError> {
    let changed = connection.execute(
        "UPDATE stage_issue_heads SET
             phase = ?1, event_count = ?2, verification = ?3,
             last_event_id = ?4, updated_at_ms = ?5, record_json = ?6,
             integrity_sha256 = ?7
         WHERE issue_id = ?8 AND event_count = ?9 AND integrity_sha256 = ?10",
        params![
            encode_phase(head.phase),
            u64_to_i64(head.event_count)?,
            encode_verification(head.verification),
            head.last_event_id.to_string(),
            head.updated_at_ms,
            serde_json::to_string(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
            head.issue_id.to_string(),
            u64_to_i64(prior.event_count)?,
            prior.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn load_open_issue_by_fingerprint(
    connection: &Connection,
    task_id: TaskId,
    node_id: PlanNodeId,
    fingerprint: Sha256Digest,
) -> Result<Option<StageIssueSnapshot>, MemoryStoreError> {
    let candidates = {
        let mut statement = connection.prepare(
            "SELECT i.issue_id FROM stage_issues i
             JOIN stage_issue_heads h ON h.issue_id = i.issue_id
             WHERE i.task_id = ?1 AND i.node_id = ?2 AND i.fingerprint_sha256 = ?3
             ORDER BY i.occurred_at_ms DESC, i.issue_id DESC",
        )?;
        statement
            .query_map(
                params![
                    task_id.to_string(),
                    node_id.to_string(),
                    fingerprint.as_bytes().as_slice(),
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?
    };
    for raw in candidates {
        let snapshot = load_issue_snapshot(connection, parse_issue_id(&raw)?)?;
        if !snapshot.head.is_terminal() {
            return Ok(Some(snapshot));
        }
    }
    Ok(None)
}

fn load_issue_snapshot(
    connection: &Connection,
    issue_id: StageIssueId,
) -> Result<StageIssueSnapshot, MemoryStoreError> {
    Ok(StageIssueSnapshot {
        issue: load_issue(connection, issue_id)?,
        head: load_issue_head(connection, issue_id)?,
    })
}

fn load_issue(
    connection: &Connection,
    issue_id: StageIssueId,
) -> Result<StageIssue, MemoryStoreError> {
    let (json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM stage_issues WHERE issue_id = ?1",
            [issue_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    decode_record(&json, &digest, |record: &StageIssue| {
        record.issue_id == issue_id
    })
}

fn load_issue_head(
    connection: &Connection,
    issue_id: StageIssueId,
) -> Result<StageIssueHead, MemoryStoreError> {
    let (json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM stage_issue_heads WHERE issue_id = ?1",
            [issue_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    decode_record(&json, &digest, |record: &StageIssueHead| {
        record.issue_id == issue_id
    })
}

fn load_issue_events(
    connection: &Connection,
    issue_id: StageIssueId,
) -> Result<Vec<StageIssueEvent>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT record_json, integrity_sha256 FROM stage_issue_events
         WHERE issue_id = ?1 ORDER BY event_count",
    )?;
    statement
        .query_map([issue_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .map(|row| {
            let (json, digest) = row?;
            decode_record(&json, &digest, |record: &StageIssueEvent| {
                record.issue_id == issue_id
            })
        })
        .collect()
}

fn verify_snapshot_evidence(
    snapshot: &StageIssueSnapshot,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    evidence.verify(snapshot.issue.initial_evidence_sha256)?;
    evidence.verify(snapshot.head.last_evidence_sha256)?;
    Ok(())
}

fn issue_draft(issue: &StageIssue) -> StageIssueDraft {
    StageIssueDraft {
        issue_id: issue.issue_id,
        fingerprint_sha256: issue.fingerprint_sha256,
        task_id: issue.task_id,
        plan_id: issue.plan_id,
        plan_revision: issue.plan_revision,
        plan_integrity_sha256: issue.plan_integrity_sha256,
        node_id: issue.node_id,
        node_attempt_count: issue.node_attempt_count,
        workspace_revision: issue.workspace_revision.clone(),
        workspace_state_sha256: issue.workspace_state_sha256,
        source_kind: issue.source_kind,
        action_attempt_id: issue.action_attempt_id,
        model_turn_id: issue.model_turn_id,
        call_id: issue.call_id,
        tool: issue.tool.clone(),
        error_code: issue.error_code.clone(),
        summary: issue.summary.clone(),
        file_path: issue.file_path.clone(),
        initial_evidence_sha256: issue.initial_evidence_sha256,
        occurred_at_ms: issue.occurred_at_ms,
    }
}

fn digest_record<T>(record: &T) -> Result<Sha256Digest, MemoryStoreError>
where
    T: Serialize + Clone,
{
    let value = serde_json::to_value(record)?;
    let mut object = value
        .as_object()
        .cloned()
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    object.insert(
        "integrity_sha256".into(),
        serde_json::to_value(zero_digest())?,
    );
    Ok(Sha256Digest::hash(&serde_json::to_vec(&object)?))
}

fn decode_record<T, F>(json: &str, digest: &[u8], key_matches: F) -> Result<T, MemoryStoreError>
where
    T: DeserializeOwned + Serialize + Clone,
    F: FnOnce(&T) -> bool,
{
    let record: T = serde_json::from_str(json)?;
    let stored = decode_digest(digest)?;
    let value = serde_json::to_value(&record)?;
    let embedded: Sha256Digest = serde_json::from_value(
        value
            .get("integrity_sha256")
            .cloned()
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?;
    if !key_matches(&record) || embedded != stored || digest_record(&record)? != stored {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn event_count_for(prior: Option<&StageIssueEvent>) -> usize {
    prior.map_or(1, |event| {
        usize::try_from(event.event_count.saturating_add(1)).unwrap_or(usize::MAX)
    })
}

fn valid_bounded_line(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.len() <= max_bytes
        && !value.contains(['\n', '\r', '\0'])
}

fn digest_is_zero(value: Sha256Digest) -> bool {
    value.as_bytes() == &[0; 32]
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let value: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    Ok(Sha256Digest::from_bytes(value))
}

fn parse_issue_id(raw: &str) -> Result<StageIssueId, MemoryStoreError> {
    let uuid = Uuid::parse_str(raw).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
    let id = StageIssueId::from_uuid(uuid);
    if !id.is_v7() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(id)
}

fn u64_to_i64(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("integer overflow"))
}

const fn encode_source_kind(value: StageIssueSourceKind) -> &'static str {
    match value {
        StageIssueSourceKind::ActionFailure => "action_failure",
        StageIssueSourceKind::ControllerRejection => "controller_rejection",
        StageIssueSourceKind::ImplementationFinding => "implementation_finding",
    }
}

const fn encode_phase(value: StageIssuePhase) -> &'static str {
    match value {
        StageIssuePhase::Recorded => "recorded",
        StageIssuePhase::AiVerified => "ai_verified",
        StageIssuePhase::PartiallyFixed => "partially_fixed",
        StageIssuePhase::FullyFixed => "fully_fixed",
    }
}

const fn encode_verification(value: StageIssueVerification) -> &'static str {
    match value {
        StageIssueVerification::Unverified => "unverified",
        StageIssueVerification::True => "true",
        StageIssueVerification::False => "false",
    }
}

const fn encode_event_kind(value: StageIssueEventKind) -> &'static str {
    match value {
        StageIssueEventKind::Recorded => "recorded",
        StageIssueEventKind::Verified => "verified",
        StageIssueEventKind::Progressed => "progressed",
        StageIssueEventKind::Resolved => "resolved",
    }
}
