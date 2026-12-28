//! Content-addressed restart journal for one cumulative local-agent session.

use crate::cumulative_action_meta::{
    CumulativeActiveNote, validate_active_notes, validate_focus_register,
};
use crate::cumulative_stage_issue::is_stage_issue_tool;
use crate::session_scope::PLAN_READ_TOOL;
use crate::cumulative_task_finished_report::CumulativeTaskFinishedReport;
use crate::tool_surface_state::CumulativeModelToolSurfaceState;
use local_ai_controller::CompactPlanStepPhase;
use local_ai_core::{
    ActionAttemptId, ContentPart, EventId, FinishReason, IdempotencyKey, MessageId, ModelResponse,
    ModelTurnId, OwnerId, PlanId, PlanNodeId, Sha256Digest, StageIssueId, TaskId, WorkbenchId,
};
use local_ai_memory::ModelTurnOutcome;
use local_ai_store::{EvidenceError, EvidenceStore};
use local_ai_tools::ToolName;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use tempfile::NamedTempFile;
use thiserror::Error;

const STORE_VERSION: u16 = 1;
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const MAX_CONTROLLER_RESULT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_OUTPUT_LIMIT_RESPONSE_BYTES: u64 = 5 * 1024 * 1024;
const MAX_HISTORY_RECORDS: usize = 100_000;
const MAX_RECENT_CORRECTION_HISTORY_RECORDS: usize = 16;
/// This is a protocol/non-progress bound, not an ordinary code-repair budget.
/// The third occurrence of one no-progress route, either consecutively or in
/// a two-route cycle, proves that the model ignored two complete correction
/// observations without producing any intervening durable effect.
pub const MAX_IDENTICAL_CONTROLLER_CORRECTIONS: u16 = 3;
pub const MAX_OUTPUT_LIMIT_CONTINUITY_TAIL_BYTES: usize = 4 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAgentSessionScope {
    pub owner_id: OwnerId,
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAgentSessionCorrection {
    pub signature_sha256: Sha256Digest,
    pub occurrence: u16,
    pub replan_required: bool,
}

/// Result of a model-declared execution-step transition that the controller
/// evaluated only after the paired work action reached an authoritative
/// settlement. Verification remains outside this transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAfterSuccessPlanTransition {
    pub requested_status: CompactPlanStepPhase,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_evidence_sha256: Option<Sha256Digest>,
    /// Exact controller-bound plan call that proposed final-stage review.
    /// The work action and its settlement remain separately retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_review_call_id: Option<MessageId>,
}

/// Controller-owned, evidence-linked redirection after successful actions
/// repeatedly returned the same semantic state. The action remains a passing
/// observation; only the next presented route changes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeSettledProgressRedirect {
    pub repeated_tool: ToolName,
    pub semantic_state_sha256: Sha256Digest,
    pub occurrences: u16,
    pub next_tool: ToolName,
    pub evidence_sha256: Sha256Digest,
}

/// Bounded, explicitly unverified work recovered from a model response that
/// exhausted its output allowance before it emitted a valid action. The full
/// response and reasoning remain content-addressed audit evidence; only the
/// recent tails are replayed once as ordinary data so the next turn need not
/// reconstruct the same design from the beginning.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeOutputLimitContinuity {
    pub response_evidence_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_evidence_sha256: Option<Sha256Digest>,
    pub output_tokens: u64,
    pub reasoning_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tail: Option<String>,
    pub assistant_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assistant_tail: Option<String>,
}

/// The only non-action information needed to resume the next ordinary turn.
/// External tool observations remain authoritative in the action-attempt store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CumulativeAgentSessionStep {
    ControllerResult {
        model_turn_id: ModelTurnId,
        call_id: MessageId,
        tool: ToolName,
        result_evidence_sha256: Sha256Digest,
        /// Present only when the controller result is a recoverable rejection
        /// or an inherently read-only no-progress route. The store derives
        /// this from the retained exchange.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correction: Option<CumulativeAgentSessionCorrection>,
    },
    ToolSettled {
        model_turn_id: ModelTurnId,
        call_id: MessageId,
        tool: ToolName,
        action_attempt_id: ActionAttemptId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_success_plan_transition: Option<CumulativeAfterSuccessPlanTransition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        progress_redirect: Option<CumulativeSettledProgressRedirect>,
        /// A successful report publication submits this candidate independently of plan status.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        completion_report: Option<CumulativeTaskFinishedReport>,
    },
    CompletionProposed {
        model_turn_id: ModelTurnId,
        text: String,
    },
    /// A model-authored compact-plan transition declared every retained step
    /// implemented and handed the candidate to the existing read-only
    /// direct/sliced debug-review lifecycle. This remains only a proposal.
    /// An accepted checklist update marked every outcome complete and retained its final answer.
    ChecklistSubmitted {
        model_turn_id: ModelTurnId,
        call_id: MessageId,
        tool: ToolName,
        result_evidence_sha256: Sha256Digest,
    },
    DebugReviewProposed {
        model_turn_id: ModelTurnId,
        call_id: MessageId,
        tool: ToolName,
        result_evidence_sha256: Sha256Digest,
    },
    CompletionResolved {
        model_turn_id: ModelTurnId,
        disposition: CumulativeAgentSessionCompletionDisposition,
        completion_evidence_sha256: Sha256Digest,
        feedback: Option<String>,
    },
    ContinueRequired {
        model_turn_id: ModelTurnId,
        feedback: String,
        /// Present only for a no-action output-limit settlement. This is
        /// advisory continuity, never authoritative workspace or plan state.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_limit_continuity: Option<CumulativeOutputLimitContinuity>,
        /// Absent only in legacy records and in an unclassified settlement
        /// request. The store derives and retains this state.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correction: Option<CumulativeAgentSessionCorrection>,
    },
    RepeatedCorrectionFailure {
        model_turn_id: ModelTurnId,
        correction_signature_sha256: Sha256Digest,
        occurrences: u16,
        failure_evidence_sha256: Sha256Digest,
    },
    ModelTerminal {
        model_turn_id: ModelTurnId,
        outcome: ModelTurnOutcome,
        failure_evidence_sha256: Option<Sha256Digest>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeAgentSessionCompletionDisposition {
    ReturnedToWork,
    Verified,
    Aborted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAgentSessionPendingTurn {
    pub idempotency_key: IdempotencyKey,
    pub intent_evidence_sha256: Sha256Digest,
    /// Controller-generated identity for a readiness-only preflight recovery.
    /// Initial pending turns omit it and retain the historical wire shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_event_id: Option<EventId>,
}

impl CumulativeAgentSessionStep {
    #[must_use]
    pub fn proposes_completion(&self) -> bool {
        matches!(
            self,
            Self::CompletionProposed { .. }
                | Self::DebugReviewProposed { .. }
                | Self::ChecklistSubmitted { .. }
                | Self::ToolSettled {
                    completion_report: Some(_),
                    ..
                }
        ) || matches!(
            self,
            Self::ToolSettled {
                after_success_plan_transition: Some(CumulativeAfterSuccessPlanTransition {
                    applied: true,
                    completion_review_call_id: Some(_),
                    ..
                }),
                ..
            }
        )
    }

    #[must_use]
    pub const fn model_turn_id(&self) -> ModelTurnId {
        match self {
            Self::ControllerResult { model_turn_id, .. }
            | Self::ToolSettled { model_turn_id, .. }
            | Self::CompletionProposed { model_turn_id, .. }
            | Self::DebugReviewProposed { model_turn_id, .. }
            | Self::ChecklistSubmitted { model_turn_id, .. }
            | Self::CompletionResolved { model_turn_id, .. }
            | Self::ContinueRequired { model_turn_id, .. }
            | Self::RepeatedCorrectionFailure { model_turn_id, .. }
            | Self::ModelTerminal { model_turn_id, .. } => *model_turn_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAgentSessionCompletionRepair {
    pub model_turn_id: ModelTurnId,
    pub completion_evidence_sha256: Sha256Digest,
    pub feedback: String,
}

impl CumulativeAgentSessionCompletionRepair {
    fn from_step(step: &CumulativeAgentSessionStep) -> Option<Self> {
        match step {
            CumulativeAgentSessionStep::CompletionResolved {
                model_turn_id,
                disposition: CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                completion_evidence_sha256,
                feedback: Some(feedback),
            } => Some(Self {
                model_turn_id: *model_turn_id,
                completion_evidence_sha256: *completion_evidence_sha256,
                feedback: feedback.clone(),
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeAgentSessionRecord {
    pub version: u16,
    pub event_id: EventId,
    pub scope: CumulativeAgentSessionScope,
    pub revision: u64,
    pub surface: CumulativeModelToolSurfaceState,
    pub last_step: Option<CumulativeAgentSessionStep>,
    pub pending_turn: Option<CumulativeAgentSessionPendingTurn>,
    pub settled_turn_idempotency_key: Option<IdempotencyKey>,
    /// Compatibility storage for the single source-bound focus register.
    /// Historical records may contain several v1 notes; the next v2 action
    /// deterministically compacts them to at most one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_notes: Vec<CumulativeActiveNote>,
    /// A returned completion finding remains open across ordinary actions,
    /// corrections and restarts. Only another controller completion resolution
    /// replaces or clears it; a passing tool or model note cannot do so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_repair: Option<CumulativeAgentSessionCompletionRepair>,
    /// A distinct metadata event reopens an unqueued preparation without
    /// inventing another model settlement or reusing its event identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preparation_recovery_evidence_sha256: Option<Sha256Digest>,
    pub previous_record_sha256: Option<Sha256Digest>,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

impl CumulativeAgentSessionRecord {
    /// Also supports a legacy `ReturnedToWork` head without the optional field.
    #[must_use]
    pub fn unresolved_completion_repair(&self) -> Option<CumulativeAgentSessionCompletionRepair> {
        self.completion_repair.clone().or_else(|| {
            self.last_step
                .as_ref()
                .and_then(CumulativeAgentSessionCompletionRepair::from_step)
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CumulativeAgentSessionReceipt {
    pub record: CumulativeAgentSessionRecord,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bytes: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HeadPointer {
    version: u16,
    record_sha256: Sha256Digest,
    record_bytes: u64,
}

pub struct CumulativeAgentSessionStore {
    root: PathBuf,
    owner_monitored: bool,
    #[cfg(windows)]
    native_root: local_ai_host::filesystem::Root,
}

impl CumulativeAgentSessionStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CumulativeAgentSessionError> {
        let root = root.as_ref().to_path_buf();
        if !root.is_absolute() || root.parent().is_none() {
            return Err(CumulativeAgentSessionError::InvalidRoot);
        }
        match fs::symlink_metadata(&root) {
            Ok(_) => validate_private_directory(&root)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                local_ai_host::private_fs::create_directory(&root)?;
                sync_directory(
                    root.parent()
                        .ok_or(CumulativeAgentSessionError::InvalidRoot)?,
                )?;
                validate_private_directory(&root)?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            #[cfg(windows)]
            native_root: local_ai_host::filesystem::Root::open(&root)?,
            root: root.canonicalize()?,
            owner_monitored: false,
        })
    }

    pub const fn with_owner_monitoring(mut self, enabled: bool) -> Self {
        self.owner_monitored = enabled;
        self
    }

    pub fn load(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
    ) -> Result<Option<CumulativeAgentSessionReceipt>, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        let path = self.head_path(scope);
        let pointer = match fs::symlink_metadata(&path) {
            Ok(_) => {
                validate_private_file(&path)?;
                serde_json::from_slice::<HeadPointer>(&read_bounded(&path, MAX_RECORD_BYTES)?)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        validate_pointer(&pointer)?;
        let record = read_record(evidence, &pointer)?;
        validate_record(&record, scope)?;
        validate_record_evidence(evidence, &record)?;
        validate_immediate_predecessor(evidence, &record)?;
        Ok(Some(CumulativeAgentSessionReceipt {
            record,
            evidence_sha256: pointer.record_sha256,
            evidence_bytes: pointer.record_bytes,
        }))
    }

    /// Issue metadata has no workspace effect. Recover the immediately
    /// preceding work across only that metadata, never across failed work,
    /// text-only turns, another issue, or another session generation.
    pub fn work_before_issue_metadata(
        evidence: &EvidenceStore,
        head: &CumulativeAgentSessionReceipt,
        issue_id: StageIssueId,
        issue_occurred_at_ms: i64,
    ) -> Result<Option<CumulativeAgentSessionReceipt>, CumulativeAgentSessionError> {
        let mut current = head.clone();
        for _ in 0..MAX_RECENT_CORRECTION_HISTORY_RECORDS {
            if current.record.occurred_at_ms < issue_occurred_at_ms
                || current.record.surface.pending_stage_issue_id != Some(issue_id)
            {
                return Ok(None);
            }
            let Some(CumulativeAgentSessionStep::ControllerResult {
                model_turn_id,
                call_id,
                tool,
                result_evidence_sha256,
                ..
            }) = &current.record.last_step
            else {
                return Ok(Some(current));
            };
            if !is_stage_issue_tool(tool.as_str()) {
                return Ok(Some(current));
            }
            let receipt = evidence.verify(*result_evidence_sha256)?;
            let exchange: serde_json::Value = serde_json::from_slice(&evidence.read_verified(
                receipt.sha256,
                receipt.bytes,
                MAX_CONTROLLER_RESULT_BYTES,
            )?)?;
            if exchange["model_turn_id"] != serde_json::to_value(model_turn_id)?
                || exchange["model_proposal"]["call_id"] != serde_json::to_value(call_id)?
                || exchange["model_proposal"]["name"] != tool.as_str()
                || exchange["disposition"]["kind"] != "controller_result"
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            let Some(previous) = read_immediate_predecessor(evidence, &current.record)? else {
                return Ok(None);
            };
            current = previous;
        }
        Ok(None)
    }

    /// Follow the immutable predecessor of a failed inference, including its
    /// prepared intent. The caller verifies the exact terminal model outcome.
    pub(crate) fn before_failed_model_preparation(
        evidence: &EvidenceStore, head: &CumulativeAgentSessionReceipt,
        failed_key: IdempotencyKey,
    ) -> Result<Option<CumulativeAgentSessionReceipt>, CumulativeAgentSessionError> {
        let Some(mut previous)=read_immediate_predecessor(evidence,&head.record)? else {return Ok(None)};
        if let Some(pending)=previous.record.pending_turn {
            if pending.idempotency_key!=failed_key {return Err(CumulativeAgentSessionError::IntegrityMismatch)}
            let Some(settled)=read_immediate_predecessor(evidence,&previous.record)? else {return Ok(None)};
            previous=settled;
        }
        Ok(Some(previous))
    }

    pub fn stage_turn(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        surface: CumulativeModelToolSurfaceState,
        pending_turn: CumulativeAgentSessionPendingTurn,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        if pending_turn.recovery_event_id.is_some() {
            return Err(CumulativeAgentSessionError::InvalidRecord);
        }
        let current = self.load(evidence, scope)?;
        // A recovered preflight adds a controller-owned recovery event to the
        // pending record.  The ordinary replay caller is intentionally not
        // allowed to manufacture that event, so compare the immutable turn
        // identity and intent rather than requiring its unstamped request to
        // equal the controller-stamped stored value byte-for-byte.
        if let Some(current) = &current
            && let Some(stored) = current.record.pending_turn
            && stored.idempotency_key == pending_turn.idempotency_key
            && stored.intent_evidence_sha256 == pending_turn.intent_evidence_sha256
            && current.record.surface == surface
        {
            return Ok(current.clone());
        }
        if current.as_ref().is_some_and(|receipt| {
            matches!(
                receipt.record.last_step,
                Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure { .. })
            )
        }) {
            return Err(CumulativeAgentSessionError::SessionTerminal);
        }
        if current.as_ref().is_some_and(|receipt| {
            receipt.record.settled_turn_idempotency_key == Some(pending_turn.idempotency_key)
        }) {
            return Err(CumulativeAgentSessionError::TurnAlreadySettled);
        }
        if current
            .as_ref()
            .is_some_and(|receipt| receipt.record.pending_turn.is_some())
        {
            return Err(CumulativeAgentSessionError::PendingTurnConflict);
        }
        let event_id = EventId::from_uuid(pending_turn.idempotency_key.as_uuid());
        let last_step = current
            .as_ref()
            .and_then(|receipt| receipt.record.last_step.clone());
        self.commit_record(
            evidence,
            scope,
            current.as_ref(),
            event_id,
            surface,
            last_step,
            Some(pending_turn),
            None,
            None,
            occurred_at_ms,
        )
    }

    /// Replace the logical identity of a pending turn after its exact queued
    /// model turn was cancelled before dispatch. A side-effect-free preflight
    /// failure must not reuse that old idempotency key with refreshed runtime
    /// readiness, queue timing, or catalog evidence: those bytes are a new
    /// model-turn intent. The prior settled agent step and dynamic surface stay
    /// unchanged so the replacement resumes from the last successful work.
    pub fn replace_pending_turn_after_preflight_cancellation(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        expected: CumulativeAgentSessionPendingTurn,
        replacement_idempotency_key: IdempotencyKey,
        replacement_intent_evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        if !replacement_idempotency_key.is_v7()
            || replacement_idempotency_key == expected.idempotency_key
            || replacement_intent_evidence_sha256 == zero_digest()
        {
            return Err(CumulativeAgentSessionError::InvalidRecord);
        }
        evidence.verify(replacement_intent_evidence_sha256)?;
        let current = self
            .load(evidence, scope)?
            .ok_or(CumulativeAgentSessionError::PendingTurnConflict)?;
        if current.record.pending_turn != Some(expected) {
            return Err(CumulativeAgentSessionError::PendingTurnConflict);
        }
        let recovery_event_id = EventId::new();
        let replacement = CumulativeAgentSessionPendingTurn {
            idempotency_key: replacement_idempotency_key,
            intent_evidence_sha256: replacement_intent_evidence_sha256,
            recovery_event_id: Some(recovery_event_id),
        };
        self.commit_record(
            evidence,
            scope,
            Some(&current),
            recovery_event_id,
            current.record.surface.clone(),
            current.record.last_step.clone(),
            Some(replacement),
            None,
            None,
            occurred_at_ms,
        )
    }

    /// Atomically replace the intent and exact retained tool surface after a
    /// controller-authorized, side-effect-free preflight recovery. The first
    /// readiness rebind stamps `recovery_event_id`; without that proof an
    /// ordinary caller cannot move a pending turn onto another catalog.
    pub fn rebind_recovered_pending_turn_surface(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        expected: CumulativeAgentSessionPendingTurn,
        replacement_intent_evidence_sha256: Sha256Digest,
        replacement_surface: CumulativeModelToolSurfaceState,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        if expected.recovery_event_id.is_none()
            || replacement_intent_evidence_sha256 == zero_digest()
        {
            return Err(CumulativeAgentSessionError::InvalidRecord);
        }
        evidence.verify(replacement_intent_evidence_sha256)?;
        let current = self
            .load(evidence, scope)?
            .ok_or(CumulativeAgentSessionError::PendingTurnConflict)?;
        if current.record.pending_turn != Some(expected) {
            return Err(CumulativeAgentSessionError::PendingTurnConflict);
        }
        let replacement = CumulativeAgentSessionPendingTurn {
            idempotency_key: expected.idempotency_key,
            intent_evidence_sha256: replacement_intent_evidence_sha256,
            recovery_event_id: Some(EventId::new()),
        };
        self.commit_record(
            evidence,
            scope,
            Some(&current),
            replacement
                .recovery_event_id
                .expect("replacement recovery event is present"),
            replacement_surface,
            current.record.last_step.clone(),
            Some(replacement),
            None,
            None,
            occurred_at_ms,
        )
    }

    /// Reopen the last settled boundary after a preparation never entered the
    /// model queue. The platform caller must prove that no bound turn exists.
    pub fn abandon_unbound_preparation(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        expected: CumulativeAgentSessionPendingTurn,
        recovery_evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        self.restore_settled_preparation(evidence,scope,expected,recovery_evidence_sha256,occurred_at_ms)
    }

    /// The platform must first prove and durably cancel the exact queue entry
    /// without any dispatch. Preserve the cancelled intent as history, then
    /// reopen the same last settled step for the successor worker episode.
    pub(crate) fn restore_after_undispatched_cancellation(
        &self, evidence: &EvidenceStore, scope: &CumulativeAgentSessionScope,
        expected: CumulativeAgentSessionPendingTurn, recovery_evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        self.restore_settled_preparation(evidence,scope,expected,recovery_evidence_sha256,occurred_at_ms)
    }

    fn restore_settled_preparation(
        &self, evidence: &EvidenceStore, scope: &CumulativeAgentSessionScope,
        expected: CumulativeAgentSessionPendingTurn, recovery_evidence_sha256: Sha256Digest,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        evidence.verify(recovery_evidence_sha256)?;
        let current=self.load(evidence,scope)?.ok_or(CumulativeAgentSessionError::PendingTurnConflict)?;
        if current.record.pending_turn!=Some(expected) || current.record.last_step.is_none() {
            return Err(CumulativeAgentSessionError::PendingTurnConflict);
        }
        self.commit_record_with_recovery(evidence,scope,Some(&current),EventId::new(),
            current.record.surface.clone(),current.record.last_step.clone(),None,None,None,
            Some(recovery_evidence_sha256),occurred_at_ms)
    }

    pub fn settle_turn(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        surface: CumulativeModelToolSurfaceState,
        expected_pending_idempotency_key: Option<IdempotencyKey>,
        last_step: CumulativeAgentSessionStep,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        self.settle_turn_with_active_notes(
            evidence,
            scope,
            surface,
            expected_pending_idempotency_key,
            last_step,
            None,
            occurred_at_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_turn_with_active_notes(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        surface: CumulativeModelToolSurfaceState,
        expected_pending_idempotency_key: Option<IdempotencyKey>,
        last_step: CumulativeAgentSessionStep,
        active_notes: Option<Vec<CumulativeActiveNote>>,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        if let Some(notes) = &active_notes {
            validate_focus_register(notes)
                .map_err(|_| CumulativeAgentSessionError::InvalidRecord)?;
        }
        let current = self.load(evidence, scope)?;
        let event_id = EventId::from_uuid(last_step.model_turn_id().as_uuid());
        if let Some(current) = &current
            && current.record.event_id == event_id
        {
            if current.record.surface == surface
                && same_settlement_request(evidence, current.record.last_step.as_ref(), &last_step)?
                && active_notes
                    .as_ref()
                    .is_none_or(|notes| *notes == current.record.active_notes)
                && current.record.pending_turn.is_none()
            {
                return Ok(current.clone());
            }
            return Err(CumulativeAgentSessionError::IdentityConflict);
        }
        match (
            expected_pending_idempotency_key,
            current
                .as_ref()
                .and_then(|receipt| receipt.record.pending_turn),
        ) {
            (Some(expected), Some(pending)) if pending.idempotency_key == expected => {}
            (None, None) => {}
            _ => return Err(CumulativeAgentSessionError::PendingTurnConflict),
        }
        let last_step = if self.owner_monitored {
            last_step
        } else {
            classify_correction_step(evidence, scope, current.as_ref(), last_step)?
        };
        self.commit_record(
            evidence,
            scope,
            current.as_ref(),
            event_id,
            surface,
            Some(last_step),
            None,
            expected_pending_idempotency_key,
            active_notes,
            occurred_at_ms,
        )
    }

    /// Bind the controller-owned completion lifecycle back into the ordinary
    /// session. This is the only path that can reopen work after a completion
    /// proposal or make that session terminal after independent verification.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_completion(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        event_id: EventId,
        expected_model_turn_id: ModelTurnId,
        disposition: CumulativeAgentSessionCompletionDisposition,
        completion_evidence_sha256: Sha256Digest,
        feedback: Option<String>,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        validate_scope(scope)?;
        if !event_id.is_v7()
            || !expected_model_turn_id.is_v7()
            || completion_evidence_sha256 == zero_digest()
        {
            return Err(CumulativeAgentSessionError::InvalidRecord);
        }
        evidence.verify(completion_evidence_sha256)?;
        let current = self
            .load(evidence, scope)?
            .ok_or(CumulativeAgentSessionError::CompletionNotProposed)?;
        let resolved = CumulativeAgentSessionStep::CompletionResolved {
            model_turn_id: expected_model_turn_id,
            disposition,
            completion_evidence_sha256,
            feedback,
        };
        if current.record.last_step.as_ref() == Some(&resolved)
            && current.record.pending_turn.is_none()
        {
            return Ok(current);
        }
        if current.record.pending_turn.is_some()
            || !current.record.last_step.as_ref().is_some_and(|step| {
                step.proposes_completion() && step.model_turn_id() == expected_model_turn_id
            })
        {
            return Err(CumulativeAgentSessionError::CompletionNotProposed);
        }
        self.commit_record(
            evidence,
            scope,
            Some(&current),
            event_id,
            current.record.surface.clone(),
            Some(resolved),
            None,
            None,
            None,
            occurred_at_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_record(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        current: Option<&CumulativeAgentSessionReceipt>,
        event_id: EventId,
        surface: CumulativeModelToolSurfaceState,
        last_step: Option<CumulativeAgentSessionStep>,
        pending_turn: Option<CumulativeAgentSessionPendingTurn>,
        settled_turn_idempotency_key: Option<IdempotencyKey>,
        active_notes: Option<Vec<CumulativeActiveNote>>,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        self.commit_record_with_recovery(evidence,scope,current,event_id,surface,last_step,
            pending_turn,settled_turn_idempotency_key,active_notes,None,occurred_at_ms)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_record_with_recovery(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeAgentSessionScope,
        current: Option<&CumulativeAgentSessionReceipt>,
        event_id: EventId,
        surface: CumulativeModelToolSurfaceState,
        last_step: Option<CumulativeAgentSessionStep>,
        pending_turn: Option<CumulativeAgentSessionPendingTurn>,
        settled_turn_idempotency_key: Option<IdempotencyKey>,
        active_notes: Option<Vec<CumulativeActiveNote>>,
        preparation_recovery_evidence_sha256: Option<Sha256Digest>,
        occurred_at_ms: i64,
    ) -> Result<CumulativeAgentSessionReceipt, CumulativeAgentSessionError> {
        if occurred_at_ms < 0
            || current.is_some_and(|receipt| occurred_at_ms < receipt.record.occurred_at_ms)
        {
            return Err(CumulativeAgentSessionError::StaleRevision);
        }
        let revision = current.map_or(1, |receipt| receipt.record.revision.saturating_add(1));
        if revision == 0 || current.is_some_and(|receipt| receipt.record.revision == u64::MAX) {
            return Err(CumulativeAgentSessionError::RevisionOverflow);
        }
        let completion_repair = match last_step.as_ref() {
            Some(CumulativeAgentSessionStep::CompletionResolved { .. }) => last_step
                .as_ref()
                .and_then(CumulativeAgentSessionCompletionRepair::from_step),
            _ => current.and_then(|receipt| receipt.record.unresolved_completion_repair()),
        };
        let mut record = CumulativeAgentSessionRecord {
            version: STORE_VERSION,
            event_id,
            scope: scope.clone(),
            revision,
            surface,
            last_step,
            pending_turn,
            settled_turn_idempotency_key,
            active_notes: active_notes.unwrap_or_else(|| {
                current.map_or_else(Vec::new, |receipt| receipt.record.active_notes.clone())
            }),
            completion_repair,
            preparation_recovery_evidence_sha256,
            previous_record_sha256: current.map(|receipt| receipt.evidence_sha256),
            occurred_at_ms,
            integrity_sha256: zero_digest(),
        };
        record.integrity_sha256 = record_digest(&record)?;
        validate_record(&record, scope)?;
        validate_record_evidence(evidence, &record)?;
        let bytes = serde_json::to_vec(&record)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(CumulativeAgentSessionError::RecordTooLarge);
        }
        let retained = evidence.put_bytes(&bytes)?;
        if retained.bytes != bytes.len() as u64 {
            return Err(CumulativeAgentSessionError::IntegrityMismatch);
        }
        let pointer = HeadPointer {
            version: STORE_VERSION,
            record_sha256: retained.sha256,
            record_bytes: retained.bytes,
        };
        if record.preparation_recovery_evidence_sha256.is_some() {
            // Validate the complete event chain before publishing a recovery.
            validate_history(evidence,&record,retained.sha256)?;
        }
        self.write_head(scope, &pointer)?;
        Ok(CumulativeAgentSessionReceipt {
            record,
            evidence_sha256: retained.sha256,
            evidence_bytes: retained.bytes,
        })
    }

    pub fn integrity_check(
        &self,
        evidence: &EvidenceStore,
    ) -> Result<usize, CumulativeAgentSessionError> {
        let mut count = 0_usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with('.') && entry.file_type()?.is_file()
            {
                continue;
            }
            if !entry.file_type()?.is_file() {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            validate_private_file(&entry.path())?;
            let pointer: HeadPointer =
                serde_json::from_slice(&read_bounded(&entry.path(), MAX_RECORD_BYTES)?)?;
            validate_pointer(&pointer)?;
            let record = read_record(evidence, &pointer)?;
            validate_record(&record, &record.scope)?;
            validate_record_evidence(evidence, &record)?;
            if entry.path() != self.head_path(&record.scope) {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            validate_history(evidence, &record, pointer.record_sha256)?;
            count = count.saturating_add(1);
        }
        Ok(count)
    }

    fn head_path(&self, scope: &CumulativeAgentSessionScope) -> PathBuf {
        self.root.join(format!(
            "session-{}-{}-{}-{}-{}.json",
            scope.workbench_id, scope.task_id, scope.plan_id, scope.plan_revision, scope.node_id
        ))
    }

    fn write_head(
        &self,
        scope: &CumulativeAgentSessionScope,
        pointer: &HeadPointer,
    ) -> Result<(), CumulativeAgentSessionError> {
        let mut bytes = serde_json::to_vec(pointer)?;
        bytes.push(b'\n');
        #[cfg(unix)]
        {
        let mut staging = NamedTempFile::new_in(&self.root)?;
        staging.as_file_mut().write_all(&bytes)?;
        staging.as_file_mut().sync_all()?;
        staging
            .persist(self.head_path(scope))
            .map_err(|error| error.error)?;
        }
        #[cfg(windows)]
        crate::private_state::atomic_pointer(&self.native_root,
            self.head_path(scope).file_name().and_then(|name| name.to_str())
                .ok_or(CumulativeAgentSessionError::InvalidRoot)?, &bytes)?;
        sync_directory(&self.root)?;
        validate_private_file(&self.head_path(scope))
    }
}

fn validate_scope(scope: &CumulativeAgentSessionScope) -> Result<(), CumulativeAgentSessionError> {
    if !scope.owner_id.is_v7()
        || !scope.workbench_id.is_v7()
        || !scope.task_id.is_v7()
        || !scope.plan_id.is_v7()
        || scope.plan_revision == 0
        || scope.plan_integrity_sha256 == zero_digest()
        || !scope.node_id.is_v7()
    {
        return Err(CumulativeAgentSessionError::InvalidRecord);
    }
    Ok(())
}

fn validate_record(
    record: &CumulativeAgentSessionRecord,
    scope: &CumulativeAgentSessionScope,
) -> Result<(), CumulativeAgentSessionError> {
    let surface_scope = &record.surface.scope;
    if record.version != STORE_VERSION
        || !record.event_id.is_v7()
        || &record.scope != scope
        || record.revision == 0
        || record.occurred_at_ms < 0
        || record.integrity_sha256 != record_digest(record)?
        || surface_scope.owner_id != scope.owner_id
        || surface_scope.task_id != scope.task_id
        || surface_scope.plan_id != scope.plan_id
        || surface_scope.plan_revision != scope.plan_revision
        || surface_scope.plan_integrity_sha256 != scope.plan_integrity_sha256
        || surface_scope.node_id != scope.node_id
        || (record.last_step.is_none() && record.pending_turn.is_none())
        || record
            .last_step
            .as_ref()
            .is_some_and(|step| !valid_step(step))
        || record.pending_turn.is_some_and(|pending| {
            !pending.idempotency_key.is_v7()
                || pending.intent_evidence_sha256 == zero_digest()
                || pending
                    .recovery_event_id
                    .is_some_and(|event_id| !event_id.is_v7())
        })
        || record
            .settled_turn_idempotency_key
            .is_some_and(|key| !key.is_v7())
        || validate_active_notes(&record.active_notes).is_err()
        || record.completion_repair.as_ref().is_some_and(|repair| {
            !repair.model_turn_id.is_v7()
                || repair.completion_evidence_sha256 == zero_digest()
                || repair.feedback.trim().is_empty()
                || repair.feedback.len() > 4 * 1024
                || matches!(
                    record.last_step,
                    Some(CumulativeAgentSessionStep::CompletionResolved {
                        disposition: CumulativeAgentSessionCompletionDisposition::Verified
                            | CumulativeAgentSessionCompletionDisposition::Aborted,
                        ..
                    })
                )
                || matches!(
                    record.last_step,
                    Some(CumulativeAgentSessionStep::CompletionResolved { .. })
                ) && record
                    .last_step
                    .as_ref()
                    .and_then(CumulativeAgentSessionCompletionRepair::from_step)
                    .as_ref()
                    != Some(repair)
        })
        || record.preparation_recovery_evidence_sha256.is_some_and(|digest|
            digest==zero_digest() || record.pending_turn.is_some()
                || record.settled_turn_idempotency_key.is_some()
                || record.last_step.as_ref().is_none_or(|step|step.model_turn_id().as_uuid()==record.event_id.as_uuid()))
        || (record.pending_turn.is_some() && record.settled_turn_idempotency_key.is_some())
        || match record.pending_turn {
            Some(pending) => {
                pending
                    .recovery_event_id
                    .unwrap_or_else(|| EventId::from_uuid(pending.idempotency_key.as_uuid()))
                    != record.event_id
            }
            None => record.last_step.as_ref().is_none_or(|step| {
                record.preparation_recovery_evidence_sha256.is_none()
                    && !matches!(step, CumulativeAgentSessionStep::CompletionResolved { .. })
                    && step.model_turn_id().as_uuid() != record.event_id.as_uuid()
            }),
        }
    {
        return Err(CumulativeAgentSessionError::IntegrityMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn valid_step(step: &CumulativeAgentSessionStep) -> bool {
    if !step.model_turn_id().is_v7() {
        return false;
    }
    match step {
        CumulativeAgentSessionStep::ControllerResult {
            call_id,
            result_evidence_sha256,
            correction,
            ..
        } => {
            call_id.is_v7()
                && *result_evidence_sha256 != zero_digest()
                && valid_correction(*correction)
        }
        CumulativeAgentSessionStep::ToolSettled {
            call_id,
            action_attempt_id,
            after_success_plan_transition,
            progress_redirect,
            completion_report,
            tool,
            ..
        } => {
            call_id.is_v7()
                && (completion_report.is_none() || tool.as_str() == "file.write")
                && completion_report
                    .as_ref()
                    .is_none_or(CumulativeTaskFinishedReport::valid)
                && action_attempt_id.is_v7()
                && after_success_plan_transition.is_none_or(|transition| {
                    matches!(
                        transition.requested_status,
                        CompactPlanStepPhase::Completed | CompactPlanStepPhase::Implemented
                    ) && (!transition.applied || transition.result_evidence_sha256.is_some())
                        && transition.completion_review_call_id.is_none_or(|call_id| {
                            call_id.is_v7()
                                && transition.applied
                                && transition
                                    .result_evidence_sha256
                                    .is_some_and(|digest| digest != zero_digest())
                        })
                })
                && progress_redirect.as_ref().is_none_or(|redirect| {
                    redirect.occurrences >= 3
                        && redirect.occurrences <= 8
                        && redirect.repeated_tool != redirect.next_tool
                        && redirect.semantic_state_sha256 != zero_digest()
                        && redirect.evidence_sha256 != zero_digest()
                })
        }
        CumulativeAgentSessionStep::CompletionProposed { text, .. } => {
            !text.trim().is_empty() && text.len() <= 128
        }
        CumulativeAgentSessionStep::DebugReviewProposed {
            call_id,
            result_evidence_sha256,
            ..
        }
        | CumulativeAgentSessionStep::ChecklistSubmitted {
            call_id,
            result_evidence_sha256,
            ..
        } => call_id.is_v7() && *result_evidence_sha256 != zero_digest(),
        CumulativeAgentSessionStep::CompletionResolved {
            disposition,
            completion_evidence_sha256,
            feedback,
            ..
        } => {
            *completion_evidence_sha256 != zero_digest()
                && match disposition {
                    CumulativeAgentSessionCompletionDisposition::ReturnedToWork => feedback
                        .as_ref()
                        .is_some_and(|text| !text.trim().is_empty() && text.len() <= 4 * 1024),
                    CumulativeAgentSessionCompletionDisposition::Verified
                    | CumulativeAgentSessionCompletionDisposition::Aborted => feedback
                        .as_ref()
                        .is_none_or(|text| !text.trim().is_empty() && text.len() <= 4 * 1024),
                }
        }
        CumulativeAgentSessionStep::ContinueRequired {
            feedback,
            output_limit_continuity,
            correction,
            ..
        } => {
            !feedback.trim().is_empty()
                && feedback.len() <= 512
                && output_limit_continuity
                    .as_ref()
                    .is_none_or(valid_output_limit_continuity)
                && valid_correction(*correction)
                && correction.is_none_or(|correction| {
                    correction.signature_sha256 == Sha256Digest::hash(feedback.as_bytes())
                })
        }
        CumulativeAgentSessionStep::RepeatedCorrectionFailure {
            correction_signature_sha256,
            occurrences,
            failure_evidence_sha256,
            ..
        } => {
            *correction_signature_sha256 != zero_digest()
                && *occurrences == MAX_IDENTICAL_CONTROLLER_CORRECTIONS
                && *failure_evidence_sha256 != zero_digest()
        }
        CumulativeAgentSessionStep::ModelTerminal {
            failure_evidence_sha256,
            ..
        } => failure_evidence_sha256.is_none_or(|digest| digest != zero_digest()),
    }
}

fn valid_output_limit_continuity(continuity: &CumulativeOutputLimitContinuity) -> bool {
    fn valid_tail(source_bytes: u64, tail: Option<&str>) -> bool {
        match tail {
            Some(tail) => {
                !tail.is_empty()
                    && tail.len() <= MAX_OUTPUT_LIMIT_CONTINUITY_TAIL_BYTES
                    && source_bytes >= u64::try_from(tail.len()).unwrap_or(u64::MAX)
            }
            None => source_bytes == 0,
        }
    }

    continuity.response_evidence_sha256 != zero_digest()
        && continuity.output_tokens > 0
        && valid_tail(
            continuity.reasoning_bytes,
            continuity.reasoning_tail.as_deref(),
        )
        && valid_tail(
            continuity.assistant_bytes,
            continuity.assistant_tail.as_deref(),
        )
        && (continuity.reasoning_tail.is_some() || continuity.assistant_tail.is_some())
        && match (
            continuity.reasoning_bytes,
            continuity.reasoning_evidence_sha256,
        ) {
            (0, None) => true,
            (bytes, Some(digest)) => bytes > 0 && digest != zero_digest(),
            _ => false,
        }
}

fn validate_output_limit_continuity_evidence(
    evidence: &EvidenceStore,
    continuity: &CumulativeOutputLimitContinuity,
) -> Result<(), CumulativeAgentSessionError> {
    let response_receipt = evidence.verify(continuity.response_evidence_sha256)?;
    if response_receipt.bytes == 0 || response_receipt.bytes > MAX_OUTPUT_LIMIT_RESPONSE_BYTES {
        return Err(CumulativeAgentSessionError::RecordTooLarge);
    }
    let response_bytes = evidence.read_verified(
        continuity.response_evidence_sha256,
        response_receipt.bytes,
        MAX_OUTPUT_LIMIT_RESPONSE_BYTES,
    )?;
    let response: ModelResponse = serde_json::from_slice(&response_bytes)?;
    if response.finish_reason != FinishReason::OutputLimit
        || !response.message.tool_calls.is_empty()
        || response.usage.output_tokens != continuity.output_tokens
        || response.retained_reasoning_sha256 != continuity.reasoning_evidence_sha256
    {
        return Err(CumulativeAgentSessionError::IntegrityMismatch);
    }

    // The producer retains a single interrupted tool fragment as unexecuted
    // work. Verify its separate evidence instead of rejecting the continuity
    // merely because the output allowance ended inside tool arguments.
    match response.incomplete_tool_calls.as_slice() {
        [] => {}
        [fragment]
            if !fragment.name.trim().is_empty()
                && fragment.arguments_bytes > 0
                && fragment.arguments_bytes <= 16 * 1024 * 1024
                && fragment.arguments_sha256 != zero_digest() =>
        {
            let retained = evidence.verify(fragment.arguments_sha256)?;
            if retained.bytes != fragment.arguments_bytes {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            let _ = evidence.read_verified(
                fragment.arguments_sha256,
                fragment.arguments_bytes,
                16 * 1024 * 1024,
            )?;
        }
        _ => return Err(CumulativeAgentSessionError::IntegrityMismatch),
    }

    let reasoning = response
        .message
        .reasoning_content
        .as_deref()
        .filter(|text| !text.is_empty());
    match (
        reasoning,
        continuity.reasoning_evidence_sha256,
        continuity.reasoning_tail.as_deref(),
    ) {
        (None, None, None) if continuity.reasoning_bytes == 0 => {}
        (Some(reasoning), Some(reasoning_sha256), Some(tail))
            if u64::try_from(reasoning.len()).ok() == Some(continuity.reasoning_bytes)
                && reasoning.ends_with(tail) =>
        {
            let retained = evidence.verify(reasoning_sha256)?;
            if retained.bytes != continuity.reasoning_bytes
                || retained.bytes > MAX_OUTPUT_LIMIT_RESPONSE_BYTES
                || evidence.read_verified(
                    reasoning_sha256,
                    retained.bytes,
                    MAX_OUTPUT_LIMIT_RESPONSE_BYTES,
                )? != reasoning.as_bytes()
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
        }
        _ => return Err(CumulativeAgentSessionError::IntegrityMismatch),
    }

    let assistant = response
        .message
        .content
        .iter()
        .filter_map(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()),
            ContentPart::Image { .. }
            | ContentPart::Video { .. }
            | ContentPart::ToolResult { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    match continuity.assistant_tail.as_deref() {
        None if assistant.is_empty() && continuity.assistant_bytes == 0 => {}
        Some(tail)
            if u64::try_from(assistant.len()).ok() == Some(continuity.assistant_bytes)
                && assistant.ends_with(tail) => {}
        _ => return Err(CumulativeAgentSessionError::IntegrityMismatch),
    }
    Ok(())
}

fn valid_correction(correction: Option<CumulativeAgentSessionCorrection>) -> bool {
    correction.is_none_or(|correction| {
        correction.signature_sha256 != zero_digest()
            && (1..MAX_IDENTICAL_CONTROLLER_CORRECTIONS).contains(&correction.occurrence)
            && correction.replan_required == (correction.occurrence > 1)
    })
}

fn controller_result_correction_signature(
    evidence: &EvidenceStore,
    result_evidence_sha256: Sha256Digest,
) -> Result<Option<Sha256Digest>, CumulativeAgentSessionError> {
    let receipt = evidence.verify(result_evidence_sha256)?;
    if receipt.bytes == 0 || receipt.bytes > MAX_CONTROLLER_RESULT_BYTES {
        return Err(CumulativeAgentSessionError::RecordTooLarge);
    }
    let bytes = evidence.read_verified(
        result_evidence_sha256,
        receipt.bytes,
        MAX_CONTROLLER_RESULT_BYTES,
    )?;
    let Ok(retained) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(None);
    };
    let disposition = &retained["disposition"];
    let result = &disposition["result"];
    if disposition["kind"] != "controller_result" {
        return Ok(None);
    }
    let proposal = &retained["model_proposal"];
    if !proposal["name"].is_string() || !proposal["arguments"].is_object() {
        return Ok(None);
    }
    let stable = if result["status"] == "failed" && result["recoverable"] == true {
        serde_json::json!({
            "classification": "recoverable_controller_rejection",
            "tool": proposal["name"],
            "arguments": proposal["arguments"],
            "status": result["status"],
            "recoverable": result["recoverable"],
            "error_code": result["error_code"],
            "detail": result["detail"],
        })
    } else if proposal["name"] == PLAN_READ_TOOL && result["status"] == "settled" {
        serde_json::json!({
            "classification": "read_only_controller_no_progress",
            "tool": proposal["name"],
            "arguments": proposal["arguments"],
            "result": result,
        })
    } else {
        return Ok(None);
    };
    Ok(Some(Sha256Digest::hash(&serde_json::to_vec(&stable)?)))
}

pub fn final_stage_completion_result_ready(result: &serde_json::Value) -> bool {
    let plan = &result["plan"];
    let strategy = &plan["strategy"];
    let Some(stages) = strategy["stages"].as_array() else {
        return false;
    };
    let Some((last, previous)) = stages.split_last() else {
        return false;
    };
    result["status"] == "settled"
        && result["final_stage_completion_ready"] == true
        && last["stable_id"].as_str().is_some_and(|id| !id.is_empty())
        && last["stable_id"] == strategy["active_stage_id"]
        && last["stable_id"] == plan["execution_stage_id"]
        && last["phase"] == "in_progress"
        && previous.iter().all(|stage| stage["phase"] == "completed")
        && plan["steps"].as_array().is_some_and(|steps| {
            !steps.is_empty()
                && steps.iter().any(|step| step["status"] != "rejected")
                && steps.iter().all(|step| {
                    matches!(
                        step["status"].as_str(),
                        Some("completed" | "implemented_unverified" | "verified" | "rejected")
                    )
                })
        })
}

fn validate_debug_review_result(
    evidence: &EvidenceStore,
    model_turn_id: ModelTurnId,
    call_id: MessageId,
    tool: &ToolName,
    result_evidence_sha256: Sha256Digest,
) -> Result<(), CumulativeAgentSessionError> {
    let receipt = evidence.verify(result_evidence_sha256)?;
    if receipt.bytes == 0 || receipt.bytes > MAX_CONTROLLER_RESULT_BYTES {
        return Err(CumulativeAgentSessionError::RecordTooLarge);
    }
    let bytes = evidence.read_verified(
        result_evidence_sha256,
        receipt.bytes,
        MAX_CONTROLLER_RESULT_BYTES,
    )?;
    let retained: serde_json::Value = serde_json::from_slice(&bytes)?;
    let result = &retained["disposition"]["result"];
    let ready = tool.as_str() == "plan.update"
        && retained["model_turn_id"] == serde_json::to_value(model_turn_id)?
        && retained["model_proposal"]["call_id"] == serde_json::to_value(call_id)?
        && retained["model_proposal"]["name"] == tool.as_str()
        && retained["disposition"]["kind"] == "controller_result"
        && result["status"] == "settled"
        && (final_stage_completion_result_ready(result)
            || (result["handoff_note"]["status"] == "implemented_unverified"
                && result["plan"]["steps"].as_array().is_some_and(|steps| {
                    !steps.is_empty()
                        && steps.iter().all(|step| {
                            matches!(
                                step["status"].as_str(),
                                Some("implemented_unverified" | "rejected")
                            )
                        })
                })));
    if !ready {
        return Err(CumulativeAgentSessionError::IntegrityMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_record_evidence(
    evidence: &EvidenceStore,
    record: &CumulativeAgentSessionRecord,
) -> Result<(), CumulativeAgentSessionError> {
    if let Some(digest)=record.preparation_recovery_evidence_sha256 {
        let receipt=evidence.verify(digest)?;
        let proof:serde_json::Value=serde_json::from_slice(&evidence.read_verified(digest,receipt.bytes,MAX_RECORD_BYTES)?)?;
        let previous=read_immediate_predecessor(evidence,record)?.ok_or(CumulativeAgentSessionError::IntegrityMismatch)?;
        let recovery_kind_ok=if proof["kind"]=="unbound_preparation_abandoned_before_model_queue" {
            proof["bound_model_turn_exists"]==false
        } else if proof["kind"]=="undispatched_preflight_resource_handoff" {
            let sha:Sha256Digest=serde_json::from_value(proof["queue_cancellation_evidence_sha256"].clone())?;
            let receipt=evidence.verify(sha)?;
            let cancelled:serde_json::Value=serde_json::from_slice(&evidence.read_verified(sha,receipt.bytes,MAX_RECORD_BYTES)?)?;
            cancelled["kind"]=="agent_preflight_queued_turn_cancellation"
                && cancelled["turn_id"]==proof["queued_turn_id"]
                && cancelled["idempotency_key"]==proof["pending"]["idempotency_key"]
        } else {false};
        if !recovery_kind_ok
            || proof["scope"]!=serde_json::to_value(&record.scope)?
            || proof["prior_session_evidence_sha256"]!=serde_json::to_value(previous.evidence_sha256)?
            || previous.record.pending_turn.is_none()
            || proof["pending"]!=serde_json::to_value(previous.record.pending_turn)?
            || proof["provider_inference_dispatched"]!=false
            || record.last_step!=previous.record.last_step || record.surface!=previous.record.surface
            || record.active_notes!=previous.record.active_notes || record.completion_repair!=previous.record.completion_repair
        { return Err(CumulativeAgentSessionError::IntegrityMismatch); }
    }
    if let Some(repair) = &record.completion_repair {
        evidence.verify(repair.completion_evidence_sha256)?;
    }
    for note in &record.active_notes {
        evidence.verify(note.source_evidence_sha256)?;
    }
    if let Some(pending) = record.pending_turn {
        evidence.verify(pending.intent_evidence_sha256)?;
    }
    let Some(step) = &record.last_step else {
        return Ok(());
    };
    match step {
        CumulativeAgentSessionStep::ControllerResult {
            result_evidence_sha256,
            correction,
            ..
        } => {
            evidence.verify(*result_evidence_sha256)?;
            if let Some(correction) = correction
                && controller_result_correction_signature(evidence, *result_evidence_sha256)?
                    != Some(correction.signature_sha256)
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
        }
        CumulativeAgentSessionStep::ChecklistSubmitted {
            model_turn_id,
            call_id,
            tool,
            result_evidence_sha256,
        } => {
            let receipt = evidence.verify(*result_evidence_sha256)?;
            let exchange: serde_json::Value = serde_json::from_slice(&evidence.read_verified(
                receipt.sha256,
                receipt.bytes,
                MAX_CONTROLLER_RESULT_BYTES,
            )?)?;
            if exchange["model_turn_id"] != serde_json::to_value(model_turn_id)?
                || exchange["model_proposal"]["call_id"] != serde_json::to_value(call_id)?
                || exchange["model_proposal"]["name"] != tool.as_str()
                || exchange["disposition"]["kind"] != "controller_result"
                || !crate::cumulative_checklist::submitted_result(
                    tool.as_str(),
                    &exchange["disposition"]["result"],
                )
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            let state_sha: Sha256Digest =
                serde_json::from_value(exchange["disposition"]["result"]["record_sha256"].clone())?;
            let state_receipt = evidence.verify(state_sha)?;
            let checklist_record: crate::cumulative_checklist::ChecklistRecord =
                serde_json::from_slice(&evidence.read_verified(
                    state_sha,
                    state_receipt.bytes,
                    MAX_RECORD_BYTES,
                )?)?;
            crate::cumulative_checklist::validate_record(
                &checklist_record,
                &checklist_record.scope,
            )
            .map_err(|_| CumulativeAgentSessionError::IntegrityMismatch)?;
            if exchange["disposition"]["result"]["counts"] != checklist_record.state.summary()
                || checklist_record.origin.as_ref().is_none_or(|origin| {
                    origin.arguments_sha256
                        != Sha256Digest::hash(
                            &serde_json::to_vec(&exchange["model_proposal"]["arguments"])
                                .unwrap_or_default(),
                        )
                })
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
            if checklist_record.scope.task_id != record.scope.task_id
                || checklist_record.scope.workbench_id != record.scope.workbench_id
                || checklist_record.state.remaining != 0
                || checklist_record.origin.as_ref().is_none_or(|origin| {
                    origin.call_id != *call_id || origin.model_turn_id != Some(*model_turn_id)
                })
                || exchange["disposition"]["result"]["final_answer"]
                    != serde_json::to_value(&checklist_record.state.final_answer)?
            {
                return Err(CumulativeAgentSessionError::IntegrityMismatch);
            }
        }
        CumulativeAgentSessionStep::DebugReviewProposed {
            model_turn_id,
            call_id,
            tool,
            result_evidence_sha256,
        } => {
            validate_debug_review_result(
                evidence,
                *model_turn_id,
                *call_id,
                tool,
                *result_evidence_sha256,
            )?;
        }
        CumulativeAgentSessionStep::ModelTerminal {
            failure_evidence_sha256: Some(digest),
            ..
        } => {
            evidence.verify(*digest)?;
        }
        CumulativeAgentSessionStep::CompletionResolved {
            completion_evidence_sha256,
            ..
        } => {
            evidence.verify(*completion_evidence_sha256)?;
        }
        CumulativeAgentSessionStep::RepeatedCorrectionFailure {
            failure_evidence_sha256,
            ..
        } => {
            evidence.verify(*failure_evidence_sha256)?;
        }
        CumulativeAgentSessionStep::ToolSettled {
            model_turn_id,
            after_success_plan_transition,
            progress_redirect,
            completion_report,
            ..
        } => {
            if let Some(report) = completion_report {
                evidence.verify(report.observation_evidence_sha256)?;
            }
            if let Some(transition) = after_success_plan_transition
                && let Some(digest) = transition.result_evidence_sha256
            {
                evidence.verify(digest)?;
                if let Some(call_id) = transition.completion_review_call_id {
                    validate_debug_review_result(
                        evidence,
                        *model_turn_id,
                        call_id,
                        &ToolName::parse("plan.update").expect("static tool"),
                        digest,
                    )?;
                }
            }
            if let Some(redirect) = progress_redirect {
                evidence.verify(redirect.evidence_sha256)?;
            }
        }
        CumulativeAgentSessionStep::ContinueRequired {
            output_limit_continuity,
            ..
        } => {
            if let Some(continuity) = output_limit_continuity {
                validate_output_limit_continuity_evidence(evidence, continuity)?;
            }
        }
        CumulativeAgentSessionStep::CompletionProposed { .. }
        | CumulativeAgentSessionStep::ModelTerminal {
            failure_evidence_sha256: None,
            ..
        } => {}
    }
    Ok(())
}

fn same_settlement_request(
    evidence: &EvidenceStore,
    retained: Option<&CumulativeAgentSessionStep>,
    requested: &CumulativeAgentSessionStep,
) -> Result<bool, CumulativeAgentSessionError> {
    if retained == Some(requested) {
        return Ok(true);
    }
    let (model_turn_id, signature_sha256) = match requested {
        CumulativeAgentSessionStep::ContinueRequired {
            model_turn_id,
            feedback,
            correction: None,
            ..
        } => (*model_turn_id, Sha256Digest::hash(feedback.as_bytes())),
        CumulativeAgentSessionStep::ControllerResult {
            model_turn_id,
            result_evidence_sha256,
            correction: None,
            ..
        } => {
            let Some(signature) =
                controller_result_correction_signature(evidence, *result_evidence_sha256)?
            else {
                return Ok(false);
            };
            (*model_turn_id, signature)
        }
        _ => return Ok(false),
    };
    Ok(match retained {
        Some(CumulativeAgentSessionStep::ContinueRequired {
            model_turn_id: retained_turn,
            feedback: retained_feedback,
            output_limit_continuity: retained_continuity,
            correction: Some(correction),
        }) => {
            matches!(
                requested,
                CumulativeAgentSessionStep::ContinueRequired {
                    feedback,
                    output_limit_continuity,
                    ..
                } if feedback == retained_feedback
                    && output_limit_continuity == retained_continuity
            ) && *retained_turn == model_turn_id
                && correction.signature_sha256 == signature_sha256
        }
        Some(CumulativeAgentSessionStep::ControllerResult {
            model_turn_id: retained_turn,
            result_evidence_sha256: retained_evidence,
            correction: Some(correction),
            ..
        }) => {
            matches!(
                requested,
                CumulativeAgentSessionStep::ControllerResult {
                    result_evidence_sha256,
                    ..
                } if result_evidence_sha256 == retained_evidence
            ) && *retained_turn == model_turn_id
                && correction.signature_sha256 == signature_sha256
        }
        Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
            model_turn_id: retained_turn,
            correction_signature_sha256,
            occurrences,
            ..
        }) => {
            *retained_turn == model_turn_id
                && *correction_signature_sha256 == signature_sha256
                && *occurrences == MAX_IDENTICAL_CONTROLLER_CORRECTIONS
        }
        _ => false,
    })
}

fn classify_correction_step(
    evidence: &EvidenceStore,
    scope: &CumulativeAgentSessionScope,
    current: Option<&CumulativeAgentSessionReceipt>,
    step: CumulativeAgentSessionStep,
) -> Result<CumulativeAgentSessionStep, CumulativeAgentSessionError> {
    let (model_turn_id, signature_sha256) = match &step {
        CumulativeAgentSessionStep::ContinueRequired {
            model_turn_id,
            feedback,
            correction: None,
            ..
        } => {
            let signature = Sha256Digest::hash(feedback.as_bytes());
            (*model_turn_id, signature)
        }
        CumulativeAgentSessionStep::ControllerResult {
            model_turn_id,
            result_evidence_sha256,
            correction: None,
            ..
        } => {
            let Some(signature) =
                controller_result_correction_signature(evidence, *result_evidence_sha256)?
            else {
                return Ok(step);
            };
            (*model_turn_id, signature)
        }
        _ => return Ok(step),
    };
    let prior_occurrence =
        recent_correction_occurrence(evidence, scope, current, signature_sha256)?;
    let occurrence = prior_occurrence
        .checked_add(1)
        .ok_or(CumulativeAgentSessionError::RevisionOverflow)?;
    if occurrence < MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
        let correction = Some(CumulativeAgentSessionCorrection {
            signature_sha256,
            occurrence,
            replan_required: occurrence > 1,
        });
        return Ok(match step {
            CumulativeAgentSessionStep::ContinueRequired {
                model_turn_id,
                feedback,
                output_limit_continuity,
                ..
            } => CumulativeAgentSessionStep::ContinueRequired {
                model_turn_id,
                feedback,
                output_limit_continuity,
                correction,
            },
            CumulativeAgentSessionStep::ControllerResult {
                model_turn_id,
                call_id,
                tool,
                result_evidence_sha256,
                ..
            } => CumulativeAgentSessionStep::ControllerResult {
                model_turn_id,
                call_id,
                tool,
                result_evidence_sha256,
                correction,
            },
            _ => unreachable!("correction candidate was matched"),
        });
    }
    let failure = evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
        "schema": "local-ai.controller-no-progress-cycle-failure.v1",
        "scope": scope,
        "model_turn_id": model_turn_id,
        "correction_signature_sha256": signature_sha256,
        "occurrences": occurrence,
        "last_step": step,
        "classification": "model returned to one no-progress controller route three times without an intervening durable effect",
    }))?)?;
    Ok(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
        model_turn_id,
        correction_signature_sha256: signature_sha256,
        occurrences: occurrence,
        failure_evidence_sha256: failure.sha256,
    })
}

fn recent_correction_occurrence(
    evidence: &EvidenceStore,
    scope: &CumulativeAgentSessionScope,
    current: Option<&CumulativeAgentSessionReceipt>,
    candidate_signature: Sha256Digest,
) -> Result<u16, CumulativeAgentSessionError> {
    let Some(current) = current else {
        return Ok(0);
    };
    let mut record = current.record.clone();
    let mut record_sha256 = current.evidence_sha256;
    let mut seen_records = BTreeSet::new();
    let mut previous_step_turn = None;
    let mut route_signatures = BTreeSet::from([candidate_signature]);
    let mut occurrence = 0_u16;

    for _ in 0..MAX_RECENT_CORRECTION_HISTORY_RECORDS {
        if !seen_records.insert(record_sha256) {
            return Err(CumulativeAgentSessionError::IntegrityMismatch);
        }
        if let Some(last_step) = &record.last_step {
            let model_turn_id = last_step.model_turn_id();
            if previous_step_turn != Some(model_turn_id) {
                previous_step_turn = Some(model_turn_id);
                let Some(retained_signature) = correction_signature(last_step) else {
                    break;
                };
                if !route_signatures.contains(&retained_signature) {
                    if route_signatures.len() == 2 {
                        break;
                    }
                    route_signatures.insert(retained_signature);
                }
                if retained_signature == candidate_signature {
                    occurrence = occurrence
                        .checked_add(1)
                        .ok_or(CumulativeAgentSessionError::RevisionOverflow)?;
                    if occurrence >= MAX_IDENTICAL_CONTROLLER_CORRECTIONS - 1 {
                        return Ok(occurrence);
                    }
                }
            }
        }

        let Some(previous_sha256) = record.previous_record_sha256 else {
            break;
        };
        let receipt = evidence.verify(previous_sha256)?;
        if receipt.bytes == 0 || receipt.bytes > MAX_RECORD_BYTES {
            return Err(CumulativeAgentSessionError::RecordTooLarge);
        }
        let pointer = HeadPointer {
            version: STORE_VERSION,
            record_sha256: previous_sha256,
            record_bytes: receipt.bytes,
        };
        let previous = read_record(evidence, &pointer)?;
        validate_record(&previous, scope)?;
        validate_record_evidence(evidence, &previous)?;
        if previous.revision.checked_add(1) != Some(record.revision)
            || previous.occurred_at_ms > record.occurred_at_ms
        {
            return Err(CumulativeAgentSessionError::IntegrityMismatch);
        }
        record = previous;
        record_sha256 = previous_sha256;
    }
    Ok(occurrence)
}

fn correction_signature(step: &CumulativeAgentSessionStep) -> Option<Sha256Digest> {
    match step {
        CumulativeAgentSessionStep::ControllerResult {
            correction: Some(correction),
            ..
        }
        | CumulativeAgentSessionStep::ContinueRequired {
            correction: Some(correction),
            ..
        } => Some(correction.signature_sha256),
        CumulativeAgentSessionStep::RepeatedCorrectionFailure {
            correction_signature_sha256,
            ..
        } => Some(*correction_signature_sha256),
        _ => None,
    }
}

fn read_record(
    evidence: &EvidenceStore,
    pointer: &HeadPointer,
) -> Result<CumulativeAgentSessionRecord, CumulativeAgentSessionError> {
    let bytes = evidence.read_verified(
        pointer.record_sha256,
        pointer.record_bytes,
        MAX_RECORD_BYTES,
    )?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn validate_history(
    evidence: &EvidenceStore,
    head: &CumulativeAgentSessionRecord,
    head_sha256: Sha256Digest,
) -> Result<(), CumulativeAgentSessionError> {
    let scope = &head.scope;
    let mut current = head.clone();
    let mut current_sha256 = head_sha256;
    let mut seen = BTreeSet::new();
    let mut seen_events = BTreeSet::new();
    for _ in 0..MAX_HISTORY_RECORDS {
        if !seen.insert(current_sha256) || !seen_events.insert(current.event_id) {
            return Err(CumulativeAgentSessionError::IntegrityMismatch);
        }
        let Some(previous_sha256) = current.previous_record_sha256 else {
            return if current.revision == 1 {
                Ok(())
            } else {
                Err(CumulativeAgentSessionError::IntegrityMismatch)
            };
        };
        let receipt = evidence.verify(previous_sha256)?;
        if receipt.bytes == 0 || receipt.bytes > MAX_RECORD_BYTES {
            return Err(CumulativeAgentSessionError::RecordTooLarge);
        }
        let pointer = HeadPointer {
            version: STORE_VERSION,
            record_sha256: previous_sha256,
            record_bytes: receipt.bytes,
        };
        let previous = read_record(evidence, &pointer)?;
        validate_record(&previous, scope)?;
        validate_record_evidence(evidence, &previous)?;
        if previous.revision.checked_add(1) != Some(current.revision)
            || previous.occurred_at_ms > current.occurred_at_ms
        {
            return Err(CumulativeAgentSessionError::IntegrityMismatch);
        }
        current = previous;
        current_sha256 = previous_sha256;
    }
    Err(CumulativeAgentSessionError::HistoryTooLong)
}

fn validate_immediate_predecessor(
    evidence: &EvidenceStore,
    current: &CumulativeAgentSessionRecord,
) -> Result<(), CumulativeAgentSessionError> {
    read_immediate_predecessor(evidence, current).map(|_| ())
}

fn read_immediate_predecessor(
    evidence: &EvidenceStore,
    current: &CumulativeAgentSessionRecord,
) -> Result<Option<CumulativeAgentSessionReceipt>, CumulativeAgentSessionError> {
    let Some(previous_sha256) = current.previous_record_sha256 else {
        return if current.revision == 1 {
            Ok(None)
        } else {
            Err(CumulativeAgentSessionError::IntegrityMismatch)
        };
    };
    let receipt = evidence.verify(previous_sha256)?;
    if receipt.bytes == 0 || receipt.bytes > MAX_RECORD_BYTES {
        return Err(CumulativeAgentSessionError::RecordTooLarge);
    }
    let pointer = HeadPointer {
        version: STORE_VERSION,
        record_sha256: previous_sha256,
        record_bytes: receipt.bytes,
    };
    let previous = read_record(evidence, &pointer)?;
    validate_record(&previous, &current.scope)?;
    validate_record_evidence(evidence, &previous)?;
    if previous.revision.checked_add(1) != Some(current.revision)
        || previous.occurred_at_ms > current.occurred_at_ms
    {
        return Err(CumulativeAgentSessionError::IntegrityMismatch);
    }
    Ok(Some(CumulativeAgentSessionReceipt {
        record: previous,
        evidence_sha256: previous_sha256,
        evidence_bytes: receipt.bytes,
    }))
}

fn record_digest(record: &CumulativeAgentSessionRecord) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = record.clone();
    unsigned.integrity_sha256 = zero_digest();
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}

fn validate_pointer(pointer: &HeadPointer) -> Result<(), CumulativeAgentSessionError> {
    if pointer.version != STORE_VERSION
        || pointer.record_sha256 == zero_digest()
        || pointer.record_bytes == 0
        || pointer.record_bytes > MAX_RECORD_BYTES
    {
        return Err(CumulativeAgentSessionError::IntegrityMismatch);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_directory(path: &Path) -> Result<(), CumulativeAgentSessionError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(CumulativeAgentSessionError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_private_file(path: &Path) -> Result<(), CumulativeAgentSessionError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(CumulativeAgentSessionError::UnsafeStateObject);
    }
    Ok(())
}

#[cfg(windows)]
fn validate_private_directory(path: &Path) -> Result<(), CumulativeAgentSessionError> {
    if !std::fs::symlink_metadata(path)?.is_dir()
        || !local_ai_host::private_fs::is_owner_private(path)? {
        return Err(CumulativeAgentSessionError::UnsafeStateObject);
    }
    local_ai_host::filesystem::Root::open(path)?;
    Ok(())
}
#[cfg(windows)]
fn validate_private_file(path: &Path) -> Result<(), CumulativeAgentSessionError> {
    crate::private_state::open_read(path)
        .map_err(|_| CumulativeAgentSessionError::UnsafeStateObject)?;
    Ok(())
}

fn read_bounded(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, CumulativeAgentSessionError> {
    let mut bytes = Vec::new();
    #[cfg(unix)]
    let file = File::open(path)?;
    #[cfg(windows)]
    let file = crate::private_state::open_read(path)?;
    file.take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        return Err(CumulativeAgentSessionError::RecordTooLarge);
    }
    Ok(bytes)
}

fn sync_directory(path: &Path) -> Result<(), CumulativeAgentSessionError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum CumulativeAgentSessionError {
    #[error("agent-session store root is invalid")]
    InvalidRoot,
    #[error("agent-session record is invalid")]
    InvalidRecord,
    #[error("agent-session revision is stale")]
    StaleRevision,
    #[error("agent-session revision overflowed")]
    RevisionOverflow,
    #[error("agent-session model-turn identity was reused for different state")]
    IdentityConflict,
    #[error("agent-session pending turn does not match the requested transition")]
    PendingTurnConflict,
    #[error("agent-session turn was already settled")]
    TurnAlreadySettled,
    #[error("agent-session completion was not proposed by the expected model turn")]
    CompletionNotProposed,
    #[error("agent-session ended after repeated identical no-progress controller calls")]
    SessionTerminal,
    #[error("agent-session state failed integrity verification")]
    IntegrityMismatch,
    #[error("agent-session record exceeds its hard size bound")]
    RecordTooLarge,
    #[error("agent-session history exceeds its hard record-count bound")]
    HistoryTooLong,
    #[error("agent-session state object is not a private regular file or directory")]
    UnsafeStateObject,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cumulative_action_meta::{CumulativeActiveNoteKind, CumulativeActiveNoteSource};
    use crate::tool_surface_state::{
        CUMULATIVE_TOOL_SURFACE_STATE_VERSION, CumulativeToolSurfaceScope, TacticalPlanToolMode,
    };
    use local_ai_core::{
        EgressPolicy, InferenceMode, Locality, ModelIdentity, ModelMessage, ModelRole, TokenUsage,
    };
    use local_ai_tools::{
        CATALOG_SEARCH_TOOL, DYNAMIC_CATALOG_STATE_VERSION, DynamicCatalogPresentedToolState,
        DynamicCatalogState,
    };

    fn fixture() -> (CumulativeAgentSessionScope, CumulativeModelToolSurfaceState) {
        let owner_id = OwnerId::new();
        let task_id = TaskId::new();
        let plan_id = PlanId::new();
        let node_id = PlanNodeId::new();
        let plan_integrity_sha256 = Sha256Digest::hash(b"session plan");
        let scope = CumulativeAgentSessionScope {
            owner_id,
            workbench_id: WorkbenchId::new(),
            task_id,
            plan_id,
            plan_revision: 1,
            plan_integrity_sha256,
            node_id,
        };
        let surface = CumulativeModelToolSurfaceState {
            worker_lifecycle_events: Vec::new(),
            repeated_action: None,
            goal_availability: None,
            resource_availability: None,
            observed_worker_results: Default::default(),
            finished_worker_receipts: Default::default(),
            requested_tool_schemas: None,
            single_tool_slot: None,
            owner_monitored: false,
            checklist_disabled: false,
            execution_plan_ready: None,
            version: CUMULATIVE_TOOL_SURFACE_STATE_VERSION,
            scope: CumulativeToolSurfaceScope {
                owner_id,
                task_id,
                plan_id,
                plan_revision: 1,
                plan_integrity_sha256,
                node_id,
            },
            catalog_integrity_sha256: Sha256Digest::hash(b"catalog"),
            dynamic_catalog: DynamicCatalogState {
                version: DYNAMIC_CATALOG_STATE_VERSION,
                catalog_revision: 41,
                active_plan_node_id: Some(node_id.to_string()),
                allow_additional_tool_requests: true,
                presented_tools: vec![DynamicCatalogPresentedToolState {
                    name: ToolName::parse("file.read").expect("tool"),
                    definition_sha256: Sha256Digest::hash(b"file.read definition"),
                }],
                active_tools: vec![ToolName::parse("file.read").expect("tool")],
                requests: Vec::new(),
            },
            tactical_plan_tool_mode: TacticalPlanToolMode::Set,
            controller_replan_required: false,
            post_discovery_tool: None,
            post_discovery_allows_load: false,
            routed_tools: Vec::new(),
            routed_work_area: None,
            routed_action_consumed: false,
            plan_bound_route: false,
            plan_bound_work_areas: Vec::new(),
            recent_settled_tool_outcomes: Vec::new(),
            pending_stage_issue_id: None,
            inspected_stage_issue_id: None,
            automatic_discovery: None,
        };
        (scope, surface)
    }

    #[test]
    #[ignore = "requires retained owner summary response and exact digest"]
    fn retained_owner_summary_settles_and_survives_journal_restart() {
        let path = std::env::var_os("LOCAL_AI_RETAINED_OWNER_COMPLETION_RESPONSE").unwrap();
        let expected_sha: Sha256Digest = std::env::var("LOCAL_AI_RETAINED_OWNER_COMPLETION_SHA256")
            .unwrap().parse().unwrap();
        let bytes = fs::read(path).unwrap();
        assert_eq!(Sha256Digest::hash(&bytes), expected_sha);
        let response: ModelResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(response.message.tool_calls.is_empty());
        assert!(response.incomplete_tool_calls.is_empty());
        let summary = response.message.content.iter().filter_map(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()), _ => None,
        }).collect::<Vec<_>>().join("\n");
        assert!(summary.len() > 128, "exercise the real journal boundary");
        let marker = crate::cumulative_task_finished_report::completion_control_text(
            &summary, "DONE", &response.finish_reason, true).unwrap();
        assert_eq!(marker, "DONE");

        let directory = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(directory.path().join("evidence")).unwrap();
        let response_receipt = evidence.put_bytes(&bytes).unwrap();
        assert_eq!(response_receipt.sha256, expected_sha);
        let root = directory.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&root).unwrap().with_owner_monitoring(true);
        let (scope, mut surface) = fixture();
        surface.owner_monitored = true;
        let key = IdempotencyKey::new();
        let model_turn_id = ModelTurnId::new();
        let intent = evidence.put_bytes(b"completion response journal replay").unwrap();
        store.stage_turn(&evidence, &scope, surface.clone(), CumulativeAgentSessionPendingTurn {
            idempotency_key:key, intent_evidence_sha256:intent.sha256, recovery_event_id:None,
        }, 1).unwrap();
        // Preserve the original journal bound and prove rejection leaves its
        // prior pending head intact; the producer must normalize the marker.
        assert!(matches!(store.settle_turn(&evidence, &scope, surface.clone(), Some(key),
            CumulativeAgentSessionStep::CompletionProposed { model_turn_id, text:summary.clone() }, 2),
            Err(CumulativeAgentSessionError::IntegrityMismatch)));
        assert_eq!(store.load(&evidence, &scope).unwrap().unwrap().record.revision, 1);
        let settled = store.settle_turn(&evidence, &scope, surface, Some(key),
            CumulativeAgentSessionStep::CompletionProposed { model_turn_id, text:marker }, 2).unwrap();
        drop(store);
        let reopened = CumulativeAgentSessionStore::open(root).unwrap().with_owner_monitoring(true);
        let loaded = reopened.load(&evidence, &scope).unwrap().unwrap();
        assert_eq!(loaded, settled);
        assert!(matches!(loaded.record.last_step,
            Some(CumulativeAgentSessionStep::CompletionProposed { ref text, .. }) if text == "DONE"));
        assert!(loaded.record.pending_turn.is_none());
        assert_eq!(reopened.integrity_check(&evidence).unwrap(), 1);
        assert_eq!(evidence.read_verified(expected_sha, response_receipt.bytes,
            MAX_OUTPUT_LIMIT_RESPONSE_BYTES).unwrap(), bytes);
        assert!(summary.ends_with("DONE"));
    }

    #[test]
    fn finished_report_submission_survives_restart_without_plan_completion() {
        let directory = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(directory.path().join("evidence")).unwrap();
        let root = directory.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&root).unwrap();
        let (scope, surface) = fixture();
        let retained = evidence
            .put_bytes(b"successful file.write publication")
            .unwrap();
        let report = CumulativeTaskFinishedReport {
            path: "tasks_finished_report_20261004T030000Z.md".into(),
            bytes: 30,
            content_sha256: Sha256Digest::hash(b"Implemented and checked ledger."),
            observation_evidence_sha256: retained.sha256,
        };
        let turn = ModelTurnId::new();
        let step = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: turn,
            call_id: MessageId::new(),
            tool: ToolName::parse("file.write").unwrap(),
            action_attempt_id: ActionAttemptId::new(),
            after_success_plan_transition: None,
            progress_redirect: None,
            completion_report: Some(report),
        };
        assert!(step.proposes_completion());
        store
            .settle_turn(&evidence, &scope, surface, None, step.clone(), 10)
            .unwrap();
        drop(store);
        let reopened = CumulativeAgentSessionStore::open(&root).unwrap();
        let head = reopened.load(&evidence, &scope).unwrap().unwrap();
        assert_eq!(head.record.last_step, Some(step.clone()));
        assert!(head.record.last_step.unwrap().proposes_completion());
        let finding = evidence
            .put_bytes(b"submission evaluated separately")
            .unwrap();
        reopened
            .resolve_completion(
                &evidence,
                &scope,
                EventId::new(),
                turn,
                CumulativeAgentSessionCompletionDisposition::Aborted,
                finding.sha256,
                Some("submitted candidate did not pass".into()),
                20,
            )
            .unwrap();
        assert!(matches!(
            reopened
                .load(&evidence, &scope)
                .unwrap()
                .unwrap()
                .record
                .last_step,
            Some(CumulativeAgentSessionStep::CompletionResolved {
                disposition: CumulativeAgentSessionCompletionDisposition::Aborted,
                ..
            })
        ));
        let mut ordinary = step;
        if let CumulativeAgentSessionStep::ToolSettled {
            completion_report, ..
        } = &mut ordinary
        {
            *completion_report = None;
        }
        assert!(!ordinary.proposes_completion());
        let legacy = serde_json::to_value(&ordinary).unwrap();
        assert!(legacy.get("completion_report").is_none());
        assert_eq!(
            serde_json::from_value::<CumulativeAgentSessionStep>(legacy).unwrap(),
            ordinary
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_metadata_preserves_only_the_latest_work_across_restart() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store_root = root.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&store_root).unwrap();
        let (scope, mut surface) = fixture();
        let issue_id = StageIssueId::new();
        surface.pending_stage_issue_id = Some(issue_id);
        surface.inspected_stage_issue_id = Some(issue_id);
        let work = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: ModelTurnId::new(),
            call_id: MessageId::new(),
            tool: ToolName::parse("process.run").unwrap(),
            action_attempt_id: ActionAttemptId::new(),
            after_success_plan_transition: None,
            progress_redirect: None,
            completion_report: None,
        };
        let initial = store
            .settle_turn(&evidence, &scope, surface.clone(), None, work.clone(), 10)
            .unwrap();
        let turn = ModelTurnId::new();
        let call_id = MessageId::new();
        let result = evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
            "model_turn_id": turn,
            "model_proposal": {"call_id": call_id, "name": "stage.issue.update"},
            "disposition": {"kind": "controller_result", "result": {
                "status": "failed", "error_code": "stage_issue_assessment_required", "recoverable": true
            }}
        })).unwrap()).unwrap();
        store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                None,
                CumulativeAgentSessionStep::ControllerResult {
                    model_turn_id: turn,
                    call_id,
                    tool: ToolName::parse("stage.issue.update").unwrap(),
                    result_evidence_sha256: result.sha256,
                    correction: None,
                },
                20,
            )
            .unwrap();
        // A dispatched correction stages another record with the same last step.
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"correction intent").unwrap();
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                30,
            )
            .unwrap();
        drop(store);
        let store = CumulativeAgentSessionStore::open(store_root).unwrap();
        let head = store.load(&evidence, &scope).unwrap().unwrap();
        assert_eq!(
            CumulativeAgentSessionStore::work_before_issue_metadata(&evidence, &head, issue_id, 5)
                .unwrap(),
            Some(initial.clone())
        );
        assert!(
            CumulativeAgentSessionStore::work_before_issue_metadata(
                &evidence,
                &head,
                StageIssueId::new(),
                5
            )
            .unwrap()
            .is_none()
        );
        assert!(
            CumulativeAgentSessionStore::work_before_issue_metadata(&evidence, &head, issue_id, 11)
                .unwrap()
                .is_none(),
            "pre-issue work is not repair proof"
        );
        assert_eq!(store.integrity_check(&evidence).unwrap(), 1);

        // A newer failed work action must be selected instead of the older pass;
        // its actual status is checked by the platform's observation lookup.
        let mut newer_work = work;
        if let CumulativeAgentSessionStep::ToolSettled {
            model_turn_id,
            action_attempt_id,
            ..
        } = &mut newer_work
        {
            *model_turn_id = ModelTurnId::new();
            *action_attempt_id = ActionAttemptId::new();
        }
        let failed_work = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                Some(key),
                newer_work,
                40,
            )
            .unwrap();
        let later_turn = ModelTurnId::new();
        let later_call = MessageId::new();
        let later_result = evidence
            .put_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "model_turn_id": later_turn,
                    "model_proposal": {"call_id": later_call, "name": "stage.issue.update"},
                    "disposition": {"kind": "controller_result", "result": {"status": "settled"}}
                }))
                .unwrap(),
            )
            .unwrap();
        let later = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                None,
                CumulativeAgentSessionStep::ControllerResult {
                    model_turn_id: later_turn,
                    call_id: later_call,
                    tool: ToolName::parse("stage.issue.update").unwrap(),
                    result_evidence_sha256: later_result.sha256,
                    correction: None,
                },
                50,
            )
            .unwrap();
        assert_eq!(
            CumulativeAgentSessionStore::work_before_issue_metadata(&evidence, &later, issue_id, 5)
                .unwrap(),
            Some(failed_work)
        );

        // Evidence loss is an integrity error, never permission to use older work.
        let missing = Sha256Digest::hash(b"missing historical record");
        let mut corrupt_head = head;
        corrupt_head.record.previous_record_sha256 = Some(missing);
        assert!(
            CumulativeAgentSessionStore::work_before_issue_metadata(
                &evidence,
                &corrupt_head,
                issue_id,
                5
            )
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn final_action_completion_preserves_action_and_reopens_repair_after_restart() {
        let root = tempfile::tempdir().expect("root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&store_root).expect("sessions");
        let (scope, surface) = fixture();
        let turn = ModelTurnId::new();
        let call_id = MessageId::new();
        let work_call_id = MessageId::new();
        let action_attempt_id = ActionAttemptId::new();
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"final action intent").expect("intent");
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                5,
            )
            .expect("stage action");
        let exchange = evidence
            .put_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "model_turn_id":turn,
                    "model_proposal":{"call_id":call_id,"name":"plan.update","arguments":{
                        "step_id":"check","status":"completed"
                    }},
                    "disposition":{"kind":"controller_result","result":{
                        "status":"settled","final_stage_completion_ready":true,
                        "plan":{"execution_stage_id":"finalize","strategy":{
                            "active_stage_id":"finalize","stages":[
                                {"stable_id":"build","phase":"completed"},
                                {"stable_id":"finalize","phase":"in_progress"}
                            ]},"steps":[{"status":"completed"}]}
                    }}
                }))
                .expect("encode exchange"),
            )
            .expect("retain exchange");
        let step = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: turn,
            call_id: work_call_id,
            tool: ToolName::parse("process.run").expect("tool"),
            action_attempt_id,
            after_success_plan_transition: Some(CumulativeAfterSuccessPlanTransition {
                requested_status: CompactPlanStepPhase::Completed,
                applied: true,
                result_evidence_sha256: Some(exchange.sha256),
                completion_review_call_id: Some(call_id),
            }),
            progress_redirect: None,
            completion_report: None,
        };
        let mut wrong_call = step.clone();
        if let CumulativeAgentSessionStep::ToolSettled {
            after_success_plan_transition: Some(transition),
            ..
        } = &mut wrong_call
        {
            transition.completion_review_call_id = Some(MessageId::new());
        }
        assert!(
            store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    wrong_call,
                    10
                )
                .is_err()
        );
        let proposed = store
            .settle_turn(&evidence, &scope, surface, Some(key), step.clone(), 10)
            .expect("settle");
        assert_eq!(proposed.record.last_step, Some(step.clone()));
        drop(store);
        let reopened = CumulativeAgentSessionStore::open(&store_root).expect("restart");
        let retained = reopened
            .load(&evidence, &scope)
            .expect("load")
            .expect("session");
        assert_eq!(retained.record.last_step, Some(step));
        assert!(
            retained
                .record
                .last_step
                .as_ref()
                .expect("step")
                .proposes_completion()
        );
        let finding = evidence
            .put_bytes(b"independent verifier failed")
            .expect("finding");
        let resolve = |event_id| {
            reopened.resolve_completion(
                &evidence,
                &scope,
                event_id,
                turn,
                CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                finding.sha256,
                Some("Repair the exact verifier finding.".into()),
                15,
            )
        };
        let returned = resolve(EventId::new()).expect("return to repair");
        assert_eq!(
            resolve(EventId::new()).expect("idempotent resolution"),
            returned
        );
        assert!(
            !returned
                .record
                .last_step
                .as_ref()
                .expect("resolved")
                .proposes_completion()
        );
        assert!(returned.record.completion_repair.is_some());
        assert_eq!(reopened.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    fn result_gated_transition_receipt_is_bounded_to_work_completion_phases() {
        let base = |transition| CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: ModelTurnId::new(),
            call_id: MessageId::new(),
            tool: ToolName::parse("file.edit").expect("tool"),
            action_attempt_id: ActionAttemptId::new(),
            after_success_plan_transition: Some(transition),
            progress_redirect: None,
            completion_report: None,
        };
        assert!(valid_step(&base(CumulativeAfterSuccessPlanTransition {
            requested_status: CompactPlanStepPhase::Implemented,
            applied: true,
            result_evidence_sha256: Some(Sha256Digest::hash(b"plan result")),
            completion_review_call_id: None,
        })));
        assert!(!valid_step(&base(CumulativeAfterSuccessPlanTransition {
            requested_status: CompactPlanStepPhase::InProgress,
            applied: false,
            result_evidence_sha256: None,
            completion_review_call_id: None,
        })));
        assert!(!valid_step(&base(CumulativeAfterSuccessPlanTransition {
            requested_status: CompactPlanStepPhase::Completed,
            applied: true,
            result_evidence_sha256: None,
            completion_review_call_id: None,
        })));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn output_limit_continuity_is_evidence_linked_and_survives_restart() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&store_root).expect("store");
        let (scope, surface) = fixture();
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"output limit intent").expect("intent");
        let assistant = "partial implementation\nrecent partial implementation";
        let reasoning_text = "retained complete reasoning\nrecent reasoning";
        let reasoning = evidence
            .put_bytes(reasoning_text.as_bytes())
            .expect("reasoning evidence");
        let model_response = ModelResponse {
            request_id: MessageId::new(),
            model: ModelIdentity {
                model: "continuity-fixture".into(),
                model_revision: "r1".into(),
                artifact_sha256: Sha256Digest::hash(b"continuity weights"),
                quantization: "fixture".into(),
                runtime: "fixture runtime".into(),
                runtime_revision: "fixture-runtime-r1".into(),
                hardware_profile: "fixture".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(assistant.into())],
                reasoning_content: Some(reasoning_text.into()),
                tool_calls: Vec::new(),
            },
            usage: TokenUsage {
                input_tokens: 512,
                output_tokens: 20_480,
            },
            finish_reason: FinishReason::OutputLimit,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: Some(reasoning.sha256),
        };
        let response = evidence
            .put_bytes(&serde_json::to_vec(&model_response).expect("encode response"))
            .expect("response evidence");
        let turn = ModelTurnId::new();
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                1,
            )
            .expect("stage output-limited turn");
        let continuity = CumulativeOutputLimitContinuity {
            response_evidence_sha256: response.sha256,
            reasoning_evidence_sha256: Some(reasoning.sha256),
            output_tokens: 20_480,
            reasoning_bytes: reasoning_text.len() as u64,
            reasoning_tail: Some("recent reasoning".into()),
            assistant_bytes: assistant.len() as u64,
            assistant_tail: Some("recent partial implementation".into()),
        };
        for changed_field in [
            "reasoning_tail",
            "assistant_tail",
            "reasoning_bytes",
            "output_tokens",
        ] {
            let mut mismatched = continuity.clone();
            match changed_field {
                "reasoning_tail" => mismatched.reasoning_tail = Some("invented reasoning".into()),
                "assistant_tail" => {
                    mismatched.assistant_tail = Some("invented implementation".into());
                }
                "reasoning_bytes" => mismatched.reasoning_bytes += 1,
                "output_tokens" => mismatched.output_tokens += 1,
                _ => unreachable!(),
            }
            assert!(valid_output_limit_continuity(&mismatched));
            assert!(
                matches!(
                    validate_output_limit_continuity_evidence(&evidence, &mismatched),
                    Err(CumulativeAgentSessionError::IntegrityMismatch)
                ),
                "retained evidence must reject substituted {changed_field}"
            );
        }
        let settled = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                Some(key),
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: turn,
                    feedback: "Output limit; continue from retained tails.".into(),
                    output_limit_continuity: Some(continuity.clone()),
                    correction: None,
                },
                2,
            )
            .expect("settle output-limited turn");
        assert!(matches!(
            settled.record.last_step,
            Some(CumulativeAgentSessionStep::ContinueRequired {
                output_limit_continuity: Some(ref retained),
                ..
            }) if retained == &continuity
        ));
        let retried = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                None,
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: turn,
                    feedback: "Output limit; continue from retained tails.".into(),
                    output_limit_continuity: Some(continuity.clone()),
                    correction: None,
                },
                3,
            )
            .expect("idempotent continuity retry");
        assert_eq!(retried, settled);
        let mut substituted = continuity.clone();
        substituted.assistant_tail = Some("different retained tail".into());
        assert!(matches!(
            store.settle_turn(
                &evidence,
                &scope,
                surface,
                None,
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: turn,
                    feedback: "Output limit; continue from retained tails.".into(),
                    output_limit_continuity: Some(substituted),
                    correction: None,
                },
                4,
            ),
            Err(CumulativeAgentSessionError::IdentityConflict)
        ));
        drop(store);
        let reopened = CumulativeAgentSessionStore::open(&store_root).expect("reopen store");
        let current = reopened
            .load(&evidence, &scope)
            .expect("read current")
            .expect("current session");
        assert_eq!(current, settled);
        assert_eq!(reopened.integrity_check(&evidence).expect("integrity"), 1);
        let next = reopened
            .settle_turn(
                &evidence,
                &scope,
                current.record.surface.clone(),
                None,
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: ModelTurnId::new(),
                    feedback: "Continue the next action from authoritative state.".into(),
                    output_limit_continuity: None,
                    correction: None,
                },
                5,
            )
            .expect("settle the next turn");
        assert!(matches!(
            next.record.last_step,
            Some(CumulativeAgentSessionStep::ContinueRequired {
                output_limit_continuity: None,
                ..
            })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn session_head_survives_reopen_and_verifies_predecessor_chain() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();
        let first_turn = ModelTurnId::new();
        let first_key = IdempotencyKey::new();
        let first_intent = evidence
            .put_bytes(b"first intent")
            .expect("intent evidence");
        let staged = store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: first_key,
                    intent_evidence_sha256: first_intent.sha256,
                    recovery_event_id: None,
                },
                5,
            )
            .expect("stage first turn");
        assert_eq!(staged.record.revision, 1);
        assert!(staged.record.last_step.is_none());
        let first = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                Some(first_key),
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: first_turn,
                    feedback: "continue from durable controller state".into(),
                    output_limit_continuity: None,
                    correction: None,
                },
                10,
            )
            .expect("first commit");
        assert_eq!(first.record.revision, 2);
        let second_key = IdempotencyKey::new();
        let second_intent = evidence
            .put_bytes(b"second intent")
            .expect("intent evidence");
        let staged_second = store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: second_key,
                    intent_evidence_sha256: second_intent.sha256,
                    recovery_event_id: None,
                },
                15,
            )
            .expect("stage second turn");
        assert_eq!(staged_second.record.revision, 3);
        assert_eq!(staged_second.record.last_step, first.record.last_step);
        let result = evidence.put_bytes(b"result").expect("result evidence");
        let mut discovered_surface = surface.clone();
        discovered_surface.post_discovery_tool =
            Some(ToolName::parse("file.read").expect("post-discovery tool"));
        let second = store
            .settle_turn(
                &evidence,
                &scope,
                discovered_surface.clone(),
                Some(second_key),
                CumulativeAgentSessionStep::ControllerResult {
                    model_turn_id: ModelTurnId::new(),
                    call_id: MessageId::new(),
                    tool: ToolName::parse("catalog.search").expect("tool"),
                    result_evidence_sha256: result.sha256,
                    correction: None,
                },
                20,
            )
            .expect("second commit");
        assert_eq!(second.record.revision, 4);
        assert_eq!(
            second.record.previous_record_sha256,
            Some(staged_second.evidence_sha256)
        );
        drop(store);

        let reopened =
            CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("reopen");
        let loaded = reopened
            .load(&evidence, &scope)
            .expect("load")
            .expect("session head");
        assert_eq!(loaded, second);
        assert_eq!(loaded.record.surface, discovered_surface);
        assert_eq!(reopened.integrity_check(&evidence).expect("integrity"), 1);

        assert_eq!(loaded.record.settled_turn_idempotency_key, Some(second_key));
        let replay = reopened
            .settle_turn(
                &evidence,
                &scope,
                discovered_surface,
                Some(second_key),
                loaded.record.last_step.clone().expect("last step"),
                30,
            )
            .expect("idempotent replay");
        assert_eq!(replay, loaded);
        assert_eq!(replay.record.occurred_at_ms, 20);
        assert!(matches!(
            reopened.stage_turn(
                &evidence,
                &scope,
                replay.record.surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: second_key,
                    intent_evidence_sha256: second_intent.sha256,
                    recovery_event_id: None,
                },
                30,
            ),
            Err(CumulativeAgentSessionError::TurnAlreadySettled)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preflight_recovery_replaces_identity_then_rebinds_catalog_surface() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();
        let key = IdempotencyKey::new();
        let replacement_key = IdempotencyKey::new();
        let original_intent = evidence.put_bytes(b"original intent").expect("intent");
        let original = CumulativeAgentSessionPendingTurn {
            idempotency_key: key,
            intent_evidence_sha256: original_intent.sha256,
            recovery_event_id: None,
        };
        let staged = store
            .stage_turn(&evidence, &scope, surface.clone(), original, 5)
            .expect("stage pending turn");
        let replacement_intent = evidence.put_bytes(b"replacement intent").expect("intent");
        let mut replacement_surface = surface.clone();
        replacement_surface.catalog_integrity_sha256 =
            Sha256Digest::hash(b"fresh exact catalog receipt");
        assert!(matches!(
            store.rebind_recovered_pending_turn_surface(
                &evidence,
                &scope,
                original,
                replacement_intent.sha256,
                replacement_surface.clone(),
                6,
            ),
            Err(CumulativeAgentSessionError::InvalidRecord)
        ));
        let rebound = store
            .replace_pending_turn_after_preflight_cancellation(
                &evidence,
                &scope,
                original,
                replacement_key,
                replacement_intent.sha256,
                6,
            )
            .expect("replace cancelled pending intent");

        assert_eq!(rebound.record.revision, staged.record.revision + 1);
        assert_eq!(
            rebound.record.previous_record_sha256,
            Some(staged.evidence_sha256)
        );
        assert_eq!(rebound.record.last_step, staged.record.last_step);
        assert_eq!(rebound.record.surface, surface);
        let rebound_pending = rebound.record.pending_turn.expect("pending rebound turn");
        assert_eq!(rebound_pending.idempotency_key, replacement_key);
        assert_ne!(rebound_pending.idempotency_key, key);
        assert_eq!(
            rebound_pending.intent_evidence_sha256,
            replacement_intent.sha256
        );
        assert!(rebound_pending.recovery_event_id.is_some());
        let catalog_intent = evidence
            .put_bytes(b"catalog rebound intent")
            .expect("intent");
        let catalog_rebound = store
            .rebind_recovered_pending_turn_surface(
                &evidence,
                &scope,
                rebound_pending,
                catalog_intent.sha256,
                replacement_surface.clone(),
                7,
            )
            .expect("rebind recovered catalog surface");
        assert_eq!(catalog_rebound.record.revision, rebound.record.revision + 1);
        assert_eq!(catalog_rebound.record.surface, replacement_surface);
        let catalog_pending = catalog_rebound
            .record
            .pending_turn
            .expect("catalog rebound pending turn");
        assert_eq!(catalog_pending.idempotency_key, replacement_key);
        assert_eq!(
            catalog_pending.intent_evidence_sha256,
            catalog_intent.sha256
        );
        assert!(catalog_pending.recovery_event_id.is_some());
        let replay = store
            .stage_turn(
                &evidence,
                &scope,
                replacement_surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: replacement_key,
                    intent_evidence_sha256: catalog_intent.sha256,
                    recovery_event_id: None,
                },
                8,
            )
            .expect("replay controller-stamped pending intent");
        assert_eq!(replay, catalog_rebound);
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
        assert!(matches!(
            store.replace_pending_turn_after_preflight_cancellation(
                &evidence,
                &scope,
                original,
                IdempotencyKey::new(),
                replacement_intent.sha256,
                9,
            ),
            Err(CumulativeAgentSessionError::PendingTurnConflict)
        ));
        let settled = store
            .settle_turn(
                &evidence,
                &scope,
                catalog_rebound.record.surface.clone(),
                Some(replacement_key),
                CumulativeAgentSessionStep::ContinueRequired {
                    model_turn_id: ModelTurnId::new(),
                    feedback: "continue after replacement readiness".into(),
                    output_limit_continuity: None,
                    correction: None,
                },
                10,
            )
            .expect("settle rebound turn");
        assert!(settled.record.pending_turn.is_none());
        assert_eq!(
            settled.record.settled_turn_idempotency_key,
            Some(replacement_key)
        );
    }

    #[test]
    fn cancelled_undispatched_handoff_retains_settled_work_and_original_intent() {
        let root=tempfile::tempdir().unwrap();
        let evidence=EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store=CumulativeAgentSessionStore::open(root.path().join("sessions")).unwrap();
        let (scope,surface)=fixture();
        let key=IdempotencyKey::new();
        let first=CumulativeAgentSessionPendingTurn {idempotency_key:key,
            intent_evidence_sha256:evidence.put_bytes(b"first intent").unwrap().sha256,recovery_event_id:None};
        store.stage_turn(&evidence,&scope,surface.clone(),first,5).unwrap();
        let settled=store.settle_turn(&evidence,&scope,surface.clone(),Some(key),
            CumulativeAgentSessionStep::ContinueRequired {model_turn_id:ModelTurnId::new(),
                feedback:"continue retained owner work".into(),output_limit_continuity:None,correction:None},10).unwrap();
        let pending=CumulativeAgentSessionPendingTurn {idempotency_key:IdempotencyKey::new(),
            intent_evidence_sha256:evidence.put_bytes(b"exact cancelled preparation").unwrap().sha256,recovery_event_id:None};
        let staged=store.stage_turn(&evidence,&scope,surface.clone(),pending,15).unwrap();
        let turn=ModelTurnId::new();
        let cancelled=evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
            "kind":"agent_preflight_queued_turn_cancellation","turn_id":turn,"idempotency_key":pending.idempotency_key})).unwrap()).unwrap().sha256;
        let proof=evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
            "kind":"undispatched_preflight_resource_handoff","scope":scope,
            "prior_session_evidence_sha256":staged.evidence_sha256,"pending":pending,
            "queued_turn_id":turn,"queue_cancellation_evidence_sha256":cancelled,
            "provider_inference_dispatched":false})).unwrap()).unwrap().sha256;
        let restored=store.restore_after_undispatched_cancellation(&evidence,&scope,pending,proof,20).unwrap();
        assert!(restored.record.pending_turn.is_none());
        assert_eq!(restored.record.last_step,settled.record.last_step);
        assert_eq!(restored.record.surface,surface);
        assert_eq!(restored.record.previous_record_sha256,Some(staged.evidence_sha256));
        evidence.verify(pending.intent_evidence_sha256).unwrap();
        assert!(store.restore_after_undispatched_cancellation(&evidence,&scope,pending,proof,21).is_err(),
            "an already reconciled intent cannot be cleared twice");
        let failed_key=IdempotencyKey::new();
        let failed_pending=CumulativeAgentSessionPendingTurn {idempotency_key:failed_key,
            intent_evidence_sha256:evidence.put_bytes(b"later failed model intent").unwrap().sha256,recovery_event_id:None};
        store.stage_turn(&evidence,&scope,restored.record.surface.clone(),failed_pending,25).unwrap();
        let failed=store.settle_turn(&evidence,&scope,restored.record.surface.clone(),Some(failed_key),
            CumulativeAgentSessionStep::ModelTerminal {model_turn_id:ModelTurnId::new(),
                outcome:ModelTurnOutcome::Failed,failure_evidence_sha256:Some(evidence.put_bytes(b"transport failure").unwrap().sha256)},30).unwrap();
        let prior=CumulativeAgentSessionStore::before_failed_model_preparation(&evidence,&failed,failed_key).unwrap().unwrap();
        assert_eq!(prior.evidence_sha256,restored.evidence_sha256);
        assert_eq!(prior.record.last_step,settled.record.last_step);
        assert!(CumulativeAgentSessionStore::before_failed_model_preparation(&evidence,&failed,IdempotencyKey::new()).is_err());
        store.integrity_check(&evidence).unwrap();
    }

    #[test]
    fn cancelled_preflight_turn_receives_a_fresh_pending_identity() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();
        let original_key = IdempotencyKey::new();
        let replacement_key = IdempotencyKey::new();
        let original_intent = evidence.put_bytes(b"original intent").expect("intent");
        let original = CumulativeAgentSessionPendingTurn {
            idempotency_key: original_key,
            intent_evidence_sha256: original_intent.sha256,
            recovery_event_id: None,
        };
        let staged = store
            .stage_turn(&evidence, &scope, surface.clone(), original, 5)
            .expect("stage original pending turn");
        let replacement_intent = evidence
            .put_bytes(b"replacement runtime intent")
            .expect("replacement intent");

        let replaced = store
            .replace_pending_turn_after_preflight_cancellation(
                &evidence,
                &scope,
                original,
                replacement_key,
                replacement_intent.sha256,
                6,
            )
            .expect("replace cancelled preflight turn");
        let pending = replaced
            .record
            .pending_turn
            .expect("replacement pending turn");
        assert_eq!(pending.idempotency_key, replacement_key);
        assert_ne!(pending.idempotency_key, original_key);
        assert_eq!(pending.intent_evidence_sha256, replacement_intent.sha256);
        assert!(pending.recovery_event_id.is_some());
        assert_eq!(replaced.record.surface, surface);
        assert_eq!(replaced.record.last_step, staged.record.last_step);
        assert_eq!(
            replaced.record.previous_record_sha256,
            Some(staged.evidence_sha256)
        );
        assert!(matches!(
            store.replace_pending_turn_after_preflight_cancellation(
                &evidence,
                &scope,
                original,
                IdempotencyKey::new(),
                replacement_intent.sha256,
                7,
            ),
            Err(CumulativeAgentSessionError::PendingTurnConflict)
        ));
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    fn active_notes_are_source_verified_and_survive_stage_restart() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"turn intent").expect("intent");
        let source = evidence
            .put_bytes(b"file.read observation")
            .expect("source");
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                1,
            )
            .expect("stage");
        let turn_id = ModelTurnId::new();
        let note = CumulativeActiveNote {
            key: "focus".into(),
            kind: CumulativeActiveNoteKind::ObservedFact,
            text: "src/lib.rs is a facade over sibling modules.".into(),
            source: CumulativeActiveNoteSource::LastObservation,
            source_evidence_sha256: source.sha256,
            workspace_state_sha256: Sha256Digest::hash(b"workspace revision"),
            updated_turn_id: turn_id,
        };
        let settled = store
            .settle_turn_with_active_notes(
                &evidence,
                &scope,
                surface.clone(),
                Some(key),
                CumulativeAgentSessionStep::ToolSettled {
                    model_turn_id: turn_id,
                    call_id: MessageId::new(),
                    tool: ToolName::parse("file.read").expect("tool"),
                    action_attempt_id: ActionAttemptId::new(),
                    after_success_plan_transition: None,
                    progress_redirect: None,
                    completion_report: None,
                },
                Some(vec![note.clone()]),
                2,
            )
            .expect("settle with note");
        assert_eq!(settled.record.active_notes, vec![note.clone()]);

        let next_key = IdempotencyKey::new();
        let next_intent = evidence.put_bytes(b"next intent").expect("next intent");
        let staged = store
            .stage_turn(
                &evidence,
                &scope,
                surface,
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: next_key,
                    intent_evidence_sha256: next_intent.sha256,
                    recovery_event_id: None,
                },
                3,
            )
            .expect("stage next");
        assert_eq!(staged.record.active_notes, vec![note]);
        drop(store);

        let reopened =
            CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("reopen");
        let loaded = reopened
            .load(&evidence, &scope)
            .expect("load")
            .expect("head");
        assert_eq!(loaded, staged);
        assert_eq!(reopened.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    fn note_only_corrections_retain_focus_without_resetting_no_progress_guard() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let mut store = CumulativeAgentSessionStore::open(&store_root).expect("store");
        let (scope, surface) = fixture();
        let source = evidence
            .put_bytes(b"prior fixture observation")
            .expect("source evidence");
        let feedback = "Active note instruction was durably recorded, but no project action ran.";

        for occurrence in 1..=MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
            let key = IdempotencyKey::new();
            let intent = evidence
                .put_bytes(format!("note-only intent {occurrence}").as_bytes())
                .expect("intent evidence");
            let turn_id = ModelTurnId::new();
            store
                .stage_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    CumulativeAgentSessionPendingTurn {
                        idempotency_key: key,
                        intent_evidence_sha256: intent.sha256,
                        recovery_event_id: None,
                    },
                    i64::from(occurrence) * 10,
                )
                .expect("stage note-only turn");
            let note = CumulativeActiveNote {
                key: "focus".into(),
                kind: CumulativeActiveNoteKind::ObservedFact,
                text: "Implement the parser next; fixture has one duplicate.".into(),
                source: CumulativeActiveNoteSource::LastObservation,
                source_evidence_sha256: source.sha256,
                workspace_state_sha256: Sha256Digest::hash(b"workspace revision"),
                updated_turn_id: turn_id,
            };
            let settled = store
                .settle_turn_with_active_notes(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    CumulativeAgentSessionStep::ContinueRequired {
                        model_turn_id: turn_id,
                        feedback: feedback.into(),
                        output_limit_continuity: None,
                        correction: None,
                    },
                    Some(vec![note.clone()]),
                    i64::from(occurrence) * 10 + 1,
                )
                .expect("settle note-only correction");
            assert_eq!(settled.record.active_notes, vec![note]);
            if occurrence < MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
                assert!(matches!(
                    settled.record.last_step,
                    Some(CumulativeAgentSessionStep::ContinueRequired {
                        correction: Some(CumulativeAgentSessionCorrection {
                            occurrence: retained_occurrence,
                            ..
                        }),
                        ..
                    }) if retained_occurrence == occurrence
                ));
            } else {
                assert!(matches!(
                    settled.record.last_step,
                    Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
                        occurrences: MAX_IDENTICAL_CONTROLLER_CORRECTIONS,
                        ..
                    })
                ));
            }
            if occurrence == 2 {
                drop(store);
                store = CumulativeAgentSessionStore::open(&store_root).expect("reopen store");
            }
        }
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    fn semantic_progress_redirect_is_evidence_linked_and_survives_restart() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let store = CumulativeAgentSessionStore::open(&store_root).expect("store");
        let (scope, surface) = fixture();
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"project map turn").expect("intent");
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                1,
            )
            .expect("stage");
        let redirect_evidence = evidence
            .put_bytes(b"three unchanged semantic project maps")
            .expect("redirect evidence");
        let redirect = CumulativeSettledProgressRedirect {
            repeated_tool: ToolName::parse("project.map").expect("tool"),
            semantic_state_sha256: Sha256Digest::hash(b"same project state"),
            occurrences: 3,
            next_tool: ToolName::parse("file.read").expect("tool"),
            evidence_sha256: redirect_evidence.sha256,
        };
        let settled = store
            .settle_turn(
                &evidence,
                &scope,
                surface,
                Some(key),
                CumulativeAgentSessionStep::ToolSettled {
                    model_turn_id: ModelTurnId::new(),
                    call_id: MessageId::new(),
                    tool: ToolName::parse("project.map").expect("tool"),
                    action_attempt_id: ActionAttemptId::new(),
                    after_success_plan_transition: None,
                    progress_redirect: Some(redirect.clone()),
                    completion_report: None,
                },
                2,
            )
            .expect("settle redirected turn");
        assert!(matches!(
            settled.record.last_step,
            Some(CumulativeAgentSessionStep::ToolSettled {
                progress_redirect: Some(ref retained),
                ..
            }) if retained == &redirect
        ));
        drop(store);

        let reopened = CumulativeAgentSessionStore::open(&store_root).expect("reopen");
        let loaded = reopened
            .load(&evidence, &scope)
            .expect("load")
            .expect("head");
        assert_eq!(loaded, settled);
        assert_eq!(reopened.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn identical_controller_corrections_force_replan_then_end_with_durable_evidence() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let mut store = CumulativeAgentSessionStore::open(&store_root).expect("store");
        let (scope, surface) = fixture();
        let feedback = "The controller rejected the unchanged no-effect route.";

        for occurrence in 1..=MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
            let key = IdempotencyKey::new();
            let intent = evidence
                .put_bytes(format!("correction intent {occurrence}").as_bytes())
                .expect("intent evidence");
            let turn = ModelTurnId::new();
            store
                .stage_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    CumulativeAgentSessionPendingTurn {
                        idempotency_key: key,
                        intent_evidence_sha256: intent.sha256,
                        recovery_event_id: None,
                    },
                    i64::from(occurrence) * 10,
                )
                .expect("stage correction turn");
            let requested = CumulativeAgentSessionStep::ContinueRequired {
                model_turn_id: turn,
                feedback: feedback.into(),
                output_limit_continuity: None,
                correction: None,
            };
            let settled = store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    requested.clone(),
                    i64::from(occurrence) * 10 + 1,
                )
                .expect("settle correction turn");
            if occurrence < MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
                assert!(matches!(
                    settled.record.last_step,
                    Some(CumulativeAgentSessionStep::ContinueRequired {
                        correction: Some(CumulativeAgentSessionCorrection {
                            occurrence: retained_occurrence,
                            replan_required,
                            ..
                        }),
                        ..
                    }) if retained_occurrence == occurrence
                        && replan_required == (occurrence > 1)
                ));
            } else {
                let failure_evidence_sha256 = match settled.record.last_step {
                    Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
                        occurrences,
                        failure_evidence_sha256,
                        ..
                    }) => {
                        assert_eq!(occurrences, MAX_IDENTICAL_CONTROLLER_CORRECTIONS);
                        failure_evidence_sha256
                    }
                    other => panic!("unexpected terminal correction state: {other:?}"),
                };
                evidence
                    .verify(failure_evidence_sha256)
                    .expect("terminal failure evidence");
                let replay = store
                    .settle_turn(
                        &evidence,
                        &scope,
                        surface.clone(),
                        Some(key),
                        requested,
                        i64::from(occurrence) * 10 + 2,
                    )
                    .expect("terminal settlement replay");
                assert_eq!(replay, settled);
                let later_intent = evidence.put_bytes(b"later intent").expect("later intent");
                assert!(matches!(
                    store.stage_turn(
                        &evidence,
                        &scope,
                        surface.clone(),
                        CumulativeAgentSessionPendingTurn {
                            idempotency_key: IdempotencyKey::new(),
                            intent_evidence_sha256: later_intent.sha256,
                            recovery_event_id: None,
                        },
                        40,
                    ),
                    Err(CumulativeAgentSessionError::SessionTerminal)
                ));
            }
            if occurrence == 2 {
                drop(store);
                store = CumulativeAgentSessionStore::open(&store_root).expect("reopen store");
            }
        }
    }

    #[test]
    fn owner_monitored_corrections_stay_visible_and_do_not_stop_the_session() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store_root = root.path().join("sessions");
        let (scope, surface) = fixture();
        for occurrence in 1..=6 {
            let store = CumulativeAgentSessionStore::open(&store_root)
                .unwrap()
                .with_owner_monitoring(true);
            let requested = CumulativeAgentSessionStep::ContinueRequired {
                model_turn_id: ModelTurnId::new(),
                feedback: "Tool failed; exact output retained for owner review.".into(),
                output_limit_continuity: None,
                correction: None,
            };
            let settled = store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    None,
                    requested.clone(),
                    occurrence,
                )
                .unwrap();
            assert_eq!(settled.record.last_step, Some(requested));
            assert!(store.integrity_check(&evidence).is_ok());
        }
        let reopened = CumulativeAgentSessionStore::open(&store_root)
            .unwrap()
            .with_owner_monitoring(true);
        let head = reopened.load(&evidence, &scope).unwrap().unwrap();
        assert_eq!(head.record.revision, 6);
        assert!(matches!(
            head.record.last_step,
            Some(CumulativeAgentSessionStep::ContinueRequired {
                correction: None,
                ..
            })
        ));
    }

    #[test]
    fn alternating_controller_corrections_end_with_durable_evidence() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store_root = root.path().join("sessions");
        let mut store = CumulativeAgentSessionStore::open(&store_root).expect("store");
        let (scope, surface) = fixture();
        let feedback = [
            "duplicate passed process",
            "read-only plan route",
            "duplicate passed process",
            "read-only plan route",
            "duplicate passed process",
        ];
        let expected_occurrence = [Some(1), Some(1), Some(2), Some(2), None];

        for (index, (feedback, expected_occurrence)) in
            feedback.into_iter().zip(expected_occurrence).enumerate()
        {
            let key = IdempotencyKey::new();
            let intent = evidence
                .put_bytes(format!("alternating correction intent {index}").as_bytes())
                .expect("intent evidence");
            store
                .stage_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    CumulativeAgentSessionPendingTurn {
                        idempotency_key: key,
                        intent_evidence_sha256: intent.sha256,
                        recovery_event_id: None,
                    },
                    i64::try_from(index * 10).expect("stage time"),
                )
                .expect("stage alternating correction turn");
            let settled = store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    CumulativeAgentSessionStep::ContinueRequired {
                        model_turn_id: ModelTurnId::new(),
                        feedback: feedback.into(),
                        output_limit_continuity: None,
                        correction: None,
                    },
                    i64::try_from(index * 10 + 1).expect("settle time"),
                )
                .expect("settle alternating correction turn");
            match expected_occurrence {
                Some(expected) => assert!(matches!(
                    settled.record.last_step,
                    Some(CumulativeAgentSessionStep::ContinueRequired {
                        correction: Some(CumulativeAgentSessionCorrection {
                            occurrence,
                            replan_required,
                            ..
                        }),
                        ..
                    }) if occurrence == expected && replan_required == (expected > 1)
                )),
                None => assert!(matches!(
                    settled.record.last_step,
                    Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
                        occurrences: MAX_IDENTICAL_CONTROLLER_CORRECTIONS,
                        ..
                    })
                )),
            }
            if index == 2 {
                drop(store);
                store = CumulativeAgentSessionStore::open(&store_root).expect("reopen store");
            }
        }
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn identical_failed_or_read_only_controller_results_share_the_durable_breaker() {
        let cases = [
            (
                "plan.update",
                serde_json::json!({
                    "step_id": "inspect",
                    "status": "implemented",
                    "next_action": "write the package",
                }),
                serde_json::json!({
                    "status": "failed",
                    "recoverable": true,
                    "error_code": "invalid_compact_plan_update",
                    "detail": "compact coding plan step transition is not legal",
                }),
            ),
            (
                PLAN_READ_TOOL,
                serde_json::json!({}),
                serde_json::json!({
                    "status": "settled",
                    "plan": {"revision": 0, "steps": []},
                    "handoff_note": null,
                }),
            ),
        ];
        for (case_index, (tool, arguments, result)) in cases.into_iter().enumerate() {
            let root = tempfile::tempdir().expect("temporary root");
            let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
            let store_root = root.path().join("sessions");
            let mut store = CumulativeAgentSessionStore::open(&store_root).expect("store");
            let (scope, surface) = fixture();

            for occurrence in 1..=MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
                let key = IdempotencyKey::new();
                let intent = evidence
                    .put_bytes(
                        format!("controller no-progress intent {case_index} {occurrence}")
                            .as_bytes(),
                    )
                    .expect("intent evidence");
                let turn = ModelTurnId::new();
                let call_id = MessageId::new();
                store
                    .stage_turn(
                        &evidence,
                        &scope,
                        surface.clone(),
                        CumulativeAgentSessionPendingTurn {
                            idempotency_key: key,
                            intent_evidence_sha256: intent.sha256,
                            recovery_event_id: None,
                        },
                        i64::from(occurrence) * 10,
                    )
                    .expect("stage controller turn");
                let exchange = evidence
                    .put_bytes(
                        &serde_json::to_vec(&serde_json::json!({
                            "model_turn_id": turn,
                            "model_proposal": {
                                "name": tool,
                                "call_id": call_id,
                                "arguments": arguments,
                            },
                            "disposition": {
                                "kind": "controller_result",
                                "result": result,
                            },
                        }))
                        .expect("encode controller exchange"),
                    )
                    .expect("retain controller exchange");
                let requested = CumulativeAgentSessionStep::ControllerResult {
                    model_turn_id: turn,
                    call_id,
                    tool: ToolName::parse(tool).expect("tool"),
                    result_evidence_sha256: exchange.sha256,
                    correction: None,
                };
                let settled = store
                    .settle_turn(
                        &evidence,
                        &scope,
                        surface.clone(),
                        Some(key),
                        requested.clone(),
                        i64::from(occurrence) * 10 + 1,
                    )
                    .expect("settle controller turn");
                if occurrence < MAX_IDENTICAL_CONTROLLER_CORRECTIONS {
                    assert!(matches!(
                        settled.record.last_step,
                        Some(CumulativeAgentSessionStep::ControllerResult {
                            result_evidence_sha256,
                            correction: Some(CumulativeAgentSessionCorrection {
                                occurrence: retained_occurrence,
                                replan_required,
                                ..
                            }),
                            ..
                        }) if result_evidence_sha256 == exchange.sha256
                            && retained_occurrence == occurrence
                            && replan_required == (occurrence > 1)
                    ));
                } else {
                    assert!(matches!(
                        settled.record.last_step,
                        Some(CumulativeAgentSessionStep::RepeatedCorrectionFailure {
                            occurrences,
                            ..
                        }) if occurrences == MAX_IDENTICAL_CONTROLLER_CORRECTIONS
                    ));
                    let replayed = store
                        .settle_turn(
                            &evidence,
                            &scope,
                            surface.clone(),
                            Some(key),
                            requested,
                            i64::from(occurrence) * 10 + 2,
                        )
                        .expect("terminal controller-call replay");
                    assert_eq!(replayed, settled);
                }
                if occurrence == 2 {
                    drop(store);
                    store = CumulativeAgentSessionStore::open(&store_root).expect("reopen store");
                }
            }
            assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
        }
    }

    #[test]
    fn successful_discovery_transition_is_progress_not_a_correction() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path()).expect("evidence");
        for (tool, result) in [
            (
                CATALOG_SEARCH_TOOL,
                serde_json::json!({
                    "status": "passed",
                    "result": {"catalog_revision": 41, "matches": []},
                    "activated_tools": ["file.read"],
                    "deferred_tools": [],
                }),
            ),
            (
                "work.select",
                serde_json::json!({
                    "status": "passed",
                    "selected_actions": ["file.read"],
                }),
            ),
        ] {
            let retained = evidence
                .put_bytes(
                    &serde_json::to_vec(&serde_json::json!({
                        "model_turn_id": ModelTurnId::new(),
                        "model_proposal": {
                            "name": tool,
                            "call_id": MessageId::new(),
                            "arguments": {},
                        },
                        "disposition": {
                            "kind": "controller_result",
                            "result": result,
                        },
                    }))
                    .expect("encode discovery exchange"),
                )
                .expect("retain discovery exchange");
            assert_eq!(
                controller_result_correction_signature(&evidence, retained.sha256)
                    .expect("classify controller transition"),
                None,
                "successful {tool} transition must not trigger correction machinery"
            );
        }
    }

    #[test]
    fn a_different_controller_correction_resets_the_exact_streak() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();

        for (index, feedback) in ["first correction", "different correction"]
            .into_iter()
            .enumerate()
        {
            let key = IdempotencyKey::new();
            let intent = evidence
                .put_bytes(format!("intent {index}").as_bytes())
                .expect("intent");
            store
                .stage_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    CumulativeAgentSessionPendingTurn {
                        idempotency_key: key,
                        intent_evidence_sha256: intent.sha256,
                        recovery_event_id: None,
                    },
                    i64::try_from(index * 10).expect("time"),
                )
                .expect("stage turn");
            let settled = store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    CumulativeAgentSessionStep::ContinueRequired {
                        model_turn_id: ModelTurnId::new(),
                        feedback: feedback.into(),
                        output_limit_continuity: None,
                        correction: None,
                    },
                    i64::try_from(index * 10 + 1).expect("time"),
                )
                .expect("settle turn");
            assert!(matches!(
                settled.record.last_step,
                Some(CumulativeAgentSessionStep::ContinueRequired {
                    correction: Some(CumulativeAgentSessionCorrection {
                        occurrence: 1,
                        replan_required: false,
                        ..
                    }),
                    ..
                })
            ));
        }
    }

    #[test]
    fn checklist_submission_stops_the_session_and_restarts_with_bound_final_answer() {
        use crate::cumulative_checklist::{
            ChecklistOrigin, ChecklistRequest, ChecklistStatus, ChecklistStore,
        };
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions"))
            .unwrap()
            .with_owner_monitoring(true);
        let (scope, surface) = fixture();
        let checklist_scope = crate::session_scope::CumulativeTacticalPlanScope {
            workbench_id: scope.workbench_id,
            task_id: scope.task_id,
            plan_id: scope.plan_id,
            plan_revision: scope.plan_revision,
            plan_integrity_sha256: scope.plan_integrity_sha256,
            node_id: scope.node_id,
            task_sha256: Sha256Digest::hash(b"owner task"),
        };
        let checklist = ChecklistStore::open(root.path().join("checklists")).unwrap();
        checklist.ensure(&evidence, &checklist_scope, 1).unwrap();
        let turn = ModelTurnId::new();
        let call_id = MessageId::new();
        let args = serde_json::json!({"operation":"update","ids":[1],"status":"completed","final_answer":"Results, supporting evidence, and limitations."});
        let state = checklist
            .update(
                &evidence,
                &checklist_scope,
                &ChecklistRequest::Update {
                    ids: vec![1],
                    status: ChecklistStatus::Completed,
                    note: None,
                    final_answer: Some("Results, supporting evidence, and limitations.".into()),
                },
                ChecklistOrigin {
                    call_id,
                    model_turn_id: Some(turn),
                    arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(&args).unwrap()),
                },
                2,
            )
            .unwrap();
        let result = serde_json::json!({"status":"settled","counts":state.record.state.summary(),"record_sha256":state.sha256,"task_completed":true,"final_answer":state.record.state.final_answer});
        let exchange = evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({"model_turn_id":turn,"model_proposal":{"name":"checklist","call_id":call_id,"arguments":args},"disposition":{"kind":"controller_result","result":result}})).unwrap()).unwrap();
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"checklist intent").unwrap();
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                3,
            )
            .unwrap();
        let step = CumulativeAgentSessionStep::ChecklistSubmitted {
            model_turn_id: turn,
            call_id,
            tool: ToolName::parse("checklist").unwrap(),
            result_evidence_sha256: exchange.sha256,
        };
        assert!(step.proposes_completion());
        let settled = store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                Some(key),
                step.clone(),
                4,
            )
            .unwrap();
        let replay = store
            .settle_turn(&evidence, &scope, surface, Some(key), step, 4)
            .unwrap();
        assert_eq!(settled.evidence_sha256, replay.evidence_sha256);
        drop(store);
        let reopened = CumulativeAgentSessionStore::open(root.path().join("sessions"))
            .unwrap()
            .with_owner_monitoring(true);
        assert!(
            reopened
                .load(&evidence, &scope)
                .unwrap()
                .unwrap()
                .record
                .last_step
                .unwrap()
                .proposes_completion()
        );
        reopened.integrity_check(&evidence).unwrap();
    }

    #[test]
    fn implemented_plan_debug_review_handoff_is_evidence_bound_and_repairable() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, mut surface) = fixture();
        surface.tactical_plan_tool_mode = TacticalPlanToolMode::Update;
        let key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"debug review intent").expect("intent");
        let turn = ModelTurnId::new();
        let call_id = MessageId::new();
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                5,
            )
            .expect("stage debug review handoff");
        let exchange = evidence
            .put_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "model_turn_id": turn,
                    "model_proposal": {
                        "name": "plan.update",
                        "call_id": call_id,
                        "arguments": {"step_id":"verify","status":"implemented"},
                    },
                    "disposition": {
                        "kind": "controller_result",
                        "result": {
                            "status": "settled",
                            "handoff_note": {"status":"implemented_unverified"},
                            "plan": {"steps":[
                                {"status":"implemented_unverified"},
                                {"status":"rejected"}
                            ]},
                        },
                    },
                }))
                .expect("encode debug review exchange"),
            )
            .expect("retain debug review exchange");
        let proposed = store
            .settle_turn(
                &evidence,
                &scope,
                surface,
                Some(key),
                CumulativeAgentSessionStep::DebugReviewProposed {
                    model_turn_id: turn,
                    call_id,
                    tool: ToolName::parse("plan.update").expect("tool"),
                    result_evidence_sha256: exchange.sha256,
                },
                10,
            )
            .expect("settle debug review proposal");
        assert!(matches!(
            proposed.record.last_step,
            Some(CumulativeAgentSessionStep::DebugReviewProposed { .. })
        ));
        let finding = evidence
            .put_bytes(b"source-bound finding")
            .expect("finding");
        let returned = store
            .resolve_completion(
                &evidence,
                &scope,
                EventId::new(),
                turn,
                CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                finding.sha256,
                Some("Repair the exact debug-review finding.".into()),
                15,
            )
            .expect("return finding to builder");
        assert!(matches!(
            returned.record.last_step,
            Some(CumulativeAgentSessionStep::CompletionResolved {
                disposition: CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                ..
            })
        ));
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn completion_resolution_reopens_repair_work_and_can_end_verified() {
        let root = tempfile::tempdir().expect("temporary root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let store = CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("store");
        let (scope, surface) = fixture();
        let completion_turn = ModelTurnId::new();
        let completion_key = IdempotencyKey::new();
        let intent = evidence.put_bytes(b"completion intent").expect("intent");
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: completion_key,
                    intent_evidence_sha256: intent.sha256,
                    recovery_event_id: None,
                },
                5,
            )
            .expect("stage completion turn");
        store
            .settle_turn(
                &evidence,
                &scope,
                surface.clone(),
                Some(completion_key),
                CumulativeAgentSessionStep::CompletionProposed {
                    model_turn_id: completion_turn,
                    text: "DONE".into(),
                },
                10,
            )
            .expect("record completion proposal");
        let failed_check = evidence.put_bytes(b"failed check").expect("failed check");
        let returned = store
            .resolve_completion(
                &evidence,
                &scope,
                EventId::new(),
                completion_turn,
                CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                failed_check.sha256,
                Some("Repair the exact failed completion check.".into()),
                15,
            )
            .expect("return completion to work");
        assert!(matches!(
            returned.record.last_step,
            Some(CumulativeAgentSessionStep::CompletionResolved {
                disposition: CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
                ..
            })
        ));

        // Ordinary successful/failed tool settlements must not erase a still
        // unresolved completion finding, even after reopening the store.
        let mut legacy = returned.record.clone();
        legacy.completion_repair = None;
        legacy.integrity_sha256 = record_digest(&legacy).expect("legacy seal");
        let legacy_bytes = serde_json::to_vec(&legacy).expect("legacy wire shape");
        assert!(!String::from_utf8_lossy(&legacy_bytes).contains("completion_repair"));
        let retained_legacy = evidence
            .put_bytes(&legacy_bytes)
            .expect("retain legacy head");
        store
            .write_head(
                &scope,
                &HeadPointer {
                    version: STORE_VERSION,
                    record_sha256: retained_legacy.sha256,
                    record_bytes: retained_legacy.bytes,
                },
            )
            .expect("restore legacy returned-to-work head");
        assert!(
            store
                .load(&evidence, &scope)
                .expect("legacy read")
                .expect("head")
                .record
                .unresolved_completion_repair()
                .is_some()
        );
        for index in 0..6_i64 {
            let key = IdempotencyKey::new();
            let intent = evidence.put_bytes(b"repair action intent").expect("intent");
            store
                .stage_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    CumulativeAgentSessionPendingTurn {
                        idempotency_key: key,
                        intent_evidence_sha256: intent.sha256,
                        recovery_event_id: None,
                    },
                    20 + index * 2,
                )
                .expect("stage repair action");
            let settled = store
                .settle_turn(
                    &evidence,
                    &scope,
                    surface.clone(),
                    Some(key),
                    CumulativeAgentSessionStep::ToolSettled {
                        model_turn_id: ModelTurnId::new(),
                        call_id: MessageId::new(),
                        tool: ToolName::parse("file.patch").expect("tool"),
                        action_attempt_id: ActionAttemptId::new(),
                        after_success_plan_transition: None,
                        progress_redirect: None,
                        completion_report: None,
                    },
                    21 + index * 2,
                )
                .expect("settle repair action");
            let value = serde_json::to_value(&settled.record).expect("encode");
            assert_eq!(
                value["completion_repair"]["completion_evidence_sha256"],
                failed_check.sha256.to_string()
            );
            assert_eq!(
                value["completion_repair"]["feedback"],
                "Repair the exact failed completion check."
            );
            let reopened =
                CumulativeAgentSessionStore::open(root.path().join("sessions")).expect("reopen");
            assert_eq!(
                reopened
                    .load(&evidence, &scope)
                    .expect("load")
                    .expect("head"),
                settled
            );
        }

        let retry_turn = ModelTurnId::new();
        let retry_key = IdempotencyKey::new();
        let retry_intent = evidence.put_bytes(b"retry intent").expect("retry intent");
        store
            .stage_turn(
                &evidence,
                &scope,
                surface.clone(),
                CumulativeAgentSessionPendingTurn {
                    idempotency_key: retry_key,
                    intent_evidence_sha256: retry_intent.sha256,
                    recovery_event_id: None,
                },
                50,
            )
            .expect("stage repaired turn");
        store
            .settle_turn(
                &evidence,
                &scope,
                surface,
                Some(retry_key),
                CumulativeAgentSessionStep::CompletionProposed {
                    model_turn_id: retry_turn,
                    text: "DONE".into(),
                },
                55,
            )
            .expect("record repaired completion proposal");
        let verification = evidence
            .put_bytes(b"independent verification")
            .expect("verification");
        let verified = store
            .resolve_completion(
                &evidence,
                &scope,
                EventId::new(),
                retry_turn,
                CumulativeAgentSessionCompletionDisposition::Verified,
                verification.sha256,
                None,
                60,
            )
            .expect("finish verified session");
        assert!(matches!(
            verified.record.last_step,
            Some(CumulativeAgentSessionStep::CompletionResolved {
                disposition: CumulativeAgentSessionCompletionDisposition::Verified,
                ..
            })
        ));
        assert!(
            serde_json::to_value(&verified.record)
                .expect("encode")
                .get("completion_repair")
                .is_none()
        );
        assert_eq!(store.integrity_check(&evidence).expect("integrity"), 1);
    }
}

#[cfg(test)]
#[test]
fn retained_rx7900xt_session_roundtrip_diagnostic() {
    let bytes = include_bytes!("fixtures/rx7900xt-pending-session-r1.json");
    let record: CumulativeAgentSessionRecord = serde_json::from_slice(bytes).unwrap();
    let serialized = serde_json::to_vec(&record).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(bytes).unwrap(),
        serde_json::from_slice::<serde_json::Value>(&serialized).unwrap(),
        "serialized record changed"
    );
    assert_eq!(
        record.integrity_sha256,
        record_digest(&record).unwrap(),
        "digest changed after deserialize"
    );
    validate_record(&record, &record.scope).unwrap();
}

#[cfg(test)]
#[test]
fn retained_partial_file_output_limit_continuity_survives_settle_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let wire = include_bytes!("fixtures/rx7900xt-output-limit-partial-file-r1.json");
    let response: ModelResponse = serde_json::from_slice(wire).unwrap();
    let retained = evidence.put_bytes(wire).unwrap();
    evidence
        .put_bytes(include_bytes!("fixtures/rx7900xt-partial-reasoning-r1.txt"))
        .unwrap();
    evidence
        .put_bytes(include_bytes!("fixtures/rx7900xt-partial-fragment-r1.txt"))
        .unwrap();
    let reasoning = response.message.reasoning_content.clone().unwrap();
    let assistant = response
        .message
        .content
        .iter()
        .filter_map(|p| match p {
            ContentPart::Text(s) => Some(s.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let continuity = CumulativeOutputLimitContinuity {
        response_evidence_sha256: retained.sha256,
        reasoning_evidence_sha256: response.retained_reasoning_sha256,
        output_tokens: response.usage.output_tokens,
        reasoning_bytes: reasoning.len() as u64,
        reasoning_tail: Some(reasoning),
        assistant_bytes: assistant.len() as u64,
        assistant_tail: Some(assistant),
    };
    validate_output_limit_continuity_evidence(&evidence, &continuity)
        .expect("retained incomplete action is unexecuted continuity");
    let record: CumulativeAgentSessionRecord =
        serde_json::from_slice(include_bytes!("fixtures/rx7900xt-pending-session-r1.json"))
            .unwrap();
    let store = CumulativeAgentSessionStore::open(root.path().join("sessions"))
        .unwrap()
        .with_owner_monitoring(true);
    let settled = store
        .settle_turn(
            &evidence,
            &record.scope,
            record.surface.clone(),
            None,
            CumulativeAgentSessionStep::ContinueRequired {
                model_turn_id: ModelTurnId::new(),
                feedback: "No incomplete action ran; continue with complete arguments.".into(),
                output_limit_continuity: Some(continuity.clone()),
                correction: None,
            },
            1,
        )
        .unwrap();
    drop(store);
    let reopened = CumulativeAgentSessionStore::open(root.path().join("sessions")).unwrap();
    assert_eq!(
        reopened.load(&evidence, &record.scope).unwrap().unwrap(),
        settled
    );
    let mut corrupt: serde_json::Value = serde_json::from_slice(wire).unwrap();
    corrupt["incomplete_tool_calls"][0]["arguments_bytes"] = serde_json::json!(999);
    let bad = evidence
        .put_bytes(&serde_json::to_vec(&corrupt).unwrap())
        .unwrap();
    let mut altered = continuity;
    altered.response_evidence_sha256 = bad.sha256;
    assert!(validate_output_limit_continuity_evidence(&evidence, &altered).is_err());
}
