use crate::{
    MemoryStore, MemoryStoreError, PlanNodeDefinition, PlanNodeHead, PlanNodeStatus,
    PlanNodeTransition, PlanRevision, PlanVerificationEvidence, WorkerLane,
    coordination::{load_plan_node_head, load_plan_revision},
    scheduler::{
        ModelTurnBindingDraft, ModelTurnPreparation, ModelTurnPreparationReceipt, ModelTurnStatus,
        ModelTurnSubmission, ModelTurnSubmissionReceipt, load_model_turn_binding_by_turn_optional,
        load_model_turn_head, load_model_turn_request, maintenance::ensure_not_maintenance,
        prepare_bound_model_turn_in_transaction, prepare_model_turn_in_transaction,
    },
};
use local_ai_core::{
    CompletionAuditId, CompletionCandidateId, CompletionVerificationId, EventId, GoalId, MessageId,
    ModelRequest, ModelTurnId, PlanId, PlanNodeId, RepairAttemptId, RepairProblemId, Sha256Digest,
    TaskId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
// Retained only to verify repair chains written before Design 0026. New
// development never emits `Exhausted` from an ordinary audit/verifier finding.
const LEGACY_REPAIR_ATTEMPT_LIMIT: u64 = 3;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionCandidateDraft {
    pub candidate_id: CompletionCandidateId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub artifact_manifest_sha256: Sha256Digest,
    pub candidate_material_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub audit_packet_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub repair_problem_id: Option<RepairProblemId>,
    pub repair_attempt_id: Option<RepairAttemptId>,
    pub frozen_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionCandidate {
    pub candidate_id: CompletionCandidateId,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub artifact_manifest_sha256: Sha256Digest,
    pub candidate_material_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub audit_packet_sha256: Sha256Digest,
    pub verifier_identity_sha256: Sha256Digest,
    pub repair_problem_id: Option<RepairProblemId>,
    pub repair_attempt_id: Option<RepairAttemptId>,
    pub frozen_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionAuditDisposition {
    NoIssueFound,
    RepairRequired,
    Abort,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditRequestDraft {
    pub audit_id: CompletionAuditId,
    pub candidate_id: CompletionCandidateId,
    pub model_turn_id: ModelTurnId,
    pub model_identity_sha256: Sha256Digest,
    pub runtime_identity_sha256: Sha256Digest,
    pub request_sha256: Sha256Digest,
    pub requested_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditRequest {
    pub audit_id: CompletionAuditId,
    pub candidate_id: CompletionCandidateId,
    pub model_turn_id: ModelTurnId,
    pub model_identity_sha256: Sha256Digest,
    pub runtime_identity_sha256: Sha256Digest,
    pub request_sha256: Sha256Digest,
    pub requested_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Immutable linkage for one bounded model turn after the first request in a
/// single sliced pre-completion audit generation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditGenerationTurnDraft {
    pub audit_id: CompletionAuditId,
    pub generation_ordinal: u16,
    pub model_turn_id: ModelTurnId,
    pub request_id: MessageId,
    pub request_sha256: Sha256Digest,
    pub turn_kind_sha256: Sha256Digest,
    pub session_before_sha256: Sha256Digest,
    pub requested_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditGenerationTurn {
    pub audit_id: CompletionAuditId,
    pub generation_ordinal: u16,
    pub model_turn_id: ModelTurnId,
    pub request_id: MessageId,
    pub request_sha256: Sha256Digest,
    pub turn_kind_sha256: Sha256Digest,
    pub session_before_sha256: Sha256Digest,
    pub requested_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditGenerationTurnPreparation {
    pub generation_turn: CompletionAuditGenerationTurnDraft,
    pub turn: ModelTurnSubmission,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditGenerationTurnPreparationReceipt {
    pub generation_turn: CompletionAuditGenerationTurn,
    pub turn: ModelTurnSubmissionReceipt,
}

/// A later turn of the same audit, atomically joined to Main's exact input.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundCompletionAuditGenerationTurnPreparation {
    pub generation: CompletionAuditGenerationTurnPreparation,
    pub input_binding: ModelTurnBindingDraft,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundCompletionAuditGenerationTurnPreparationReceipt {
    pub generation_turn: CompletionAuditGenerationTurn,
    pub turn: ModelTurnPreparationReceipt,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairProblemKind {
    Bug,
    Syntax,
    TypeMismatch,
    ApiMismatch,
    MissingFunction,
    DisconnectedFunction,
    IncompleteRequirement,
    UnsupportedClaim,
    IntegrationGap,
    UntestedEdge,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairProblemDraft {
    pub problem_id: RepairProblemId,
    pub goal_id: GoalId,
    pub normalized_lineage_sha256: Sha256Digest,
    pub kind: RepairProblemKind,
    pub initial_observation_sha256: Sha256Digest,
    pub opened_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairProblem {
    pub problem_id: RepairProblemId,
    pub goal_id: GoalId,
    pub normalized_lineage_sha256: Sha256Digest,
    pub kind: RepairProblemKind,
    pub initial_observation_sha256: Sha256Digest,
    pub opened_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairProblemState {
    Open,
    Resolved,
    Aborted,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairEventKind {
    Observed,
    AttemptStarted,
    AttemptFailed,
    Resolved,
    Aborted,
    Exhausted,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairAttempt {
    pub attempt_id: RepairAttemptId,
    pub problem_id: RepairProblemId,
    pub candidate_id: CompletionCandidateId,
    pub ordinal: u64,
    pub started_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairProblemEvent {
    pub event_id: EventId,
    pub problem_id: RepairProblemId,
    pub event_kind: RepairEventKind,
    pub prior_state: Option<RepairProblemState>,
    pub state: RepairProblemState,
    pub event_count: u64,
    pub failed_repairs: u64,
    pub attempt_id: Option<RepairAttemptId>,
    pub evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairProblemHead {
    pub problem_id: RepairProblemId,
    pub state: RepairProblemState,
    pub event_count: u64,
    pub failed_repairs: u64,
    pub current_attempt_id: Option<RepairAttemptId>,
    pub last_event_id: EventId,
    pub updated_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditSettlement {
    pub audit_id: CompletionAuditId,
    pub candidate_id: CompletionCandidateId,
    pub disposition: CompletionAuditDisposition,
    pub result_sha256: Sha256Digest,
    pub repair_problem: Option<RepairProblemDraft>,
    pub settled_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditResult {
    pub audit_id: CompletionAuditId,
    pub candidate_id: CompletionCandidateId,
    pub disposition: CompletionAuditDisposition,
    pub result_sha256: Sha256Digest,
    pub repair_problem_id: Option<RepairProblemId>,
    pub settled_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionVerificationDraft {
    pub verification_id: CompletionVerificationId,
    pub candidate_id: CompletionCandidateId,
    pub audit_id: CompletionAuditId,
    pub verifier_identity_sha256: Sha256Digest,
    pub passed: bool,
    pub evidence: Vec<PlanVerificationEvidence>,
    pub summary_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub repair_problem: Option<RepairProblemDraft>,
    pub verified_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionVerification {
    pub verification_id: CompletionVerificationId,
    pub candidate_id: CompletionCandidateId,
    pub audit_id: CompletionAuditId,
    pub verifier_identity_sha256: Sha256Digest,
    pub passed: bool,
    pub evidence: Vec<PlanVerificationEvidence>,
    pub summary_sha256: Sha256Digest,
    pub verification_evidence_sha256: Sha256Digest,
    pub repair_problem_id: Option<RepairProblemId>,
    pub verified_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// Verified durable state for one exact candidate revision.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditReplayState {
    pub candidate: CompletionCandidate,
    pub request: Option<CompletionAuditRequest>,
    pub result: Option<CompletionAuditResult>,
    pub verification: Option<CompletionVerification>,
}

/// One crash-atomic pre-completion audit intake.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditPreparation {
    pub candidate: CompletionCandidateDraft,
    pub turn: ModelTurnSubmission,
    pub request: CompletionAuditRequestDraft,
}

/// Exact records committed by [`MemoryStore::prepare_completion_audit`].
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionAuditPreparationReceipt {
    pub candidate: CompletionCandidate,
    pub turn: ModelTurnSubmissionReceipt,
    pub request: CompletionAuditRequest,
}

/// One crash-atomic pre-completion audit intake whose reviewer turn carries
/// the complete cumulative model-input and tool-catalog binding.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundCompletionAuditPreparation {
    pub completion: CompletionAuditPreparation,
    pub input_binding: ModelTurnBindingDraft,
}

/// Exact records committed by [`MemoryStore::prepare_bound_completion_audit`].
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundCompletionAuditPreparationReceipt {
    pub candidate: CompletionCandidate,
    pub turn: ModelTurnPreparationReceipt,
    pub request: CompletionAuditRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CompletionIntegrityCounts {
    pub candidates: usize,
    pub audit_requests: usize,
    pub audit_generation_turns: usize,
    pub audit_results: usize,
    pub repair_problems: usize,
    pub repair_attempts: usize,
    pub repair_events: usize,
    pub repair_heads: usize,
    pub verifications: usize,
}

/// Fully verified terminal context for one exhausted causal repair lineage.
///
/// The outer goal supervisor consumes this immutable packet when it rejects an
/// exhausted approach and considers a materially different plan. Keeping the
/// lookup here prevents the coordination layer from trusting raw repair-table
/// projections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExhaustedRepairContext {
    pub problem: RepairProblem,
    pub head: RepairProblemHead,
    pub terminal_event: RepairProblemEvent,
    pub terminal_attempt: RepairAttempt,
    pub terminal_candidate: CompletionCandidate,
}

impl MemoryStore {
    /// Freeze one exact, evidence-backed completion candidate.
    ///
    /// A repair candidate atomically advances the causal diagnostic lineage.
    /// Ordinary repair findings do not consume a terminal retry budget.
    pub fn freeze_completion_candidate(
        &mut self,
        draft: &CompletionCandidateDraft,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionCandidate, MemoryStoreError> {
        validate_candidate_draft(draft)?;
        verify_candidate_evidence(draft, evidence_store)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let candidate = freeze_candidate_in_transaction(&transaction, draft)?;
        transaction.commit()?;
        Ok(candidate)
    }

    /// Persist the exact audit request before any reviewer generation occurs.
    pub fn record_completion_audit_request(
        &mut self,
        draft: &CompletionAuditRequestDraft,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionAuditRequest, MemoryStoreError> {
        validate_audit_request_draft(draft)?;
        evidence_store.verify(draft.request_sha256)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let request = record_audit_request_in_transaction(&transaction, draft)?;
        transaction.commit()?;
        Ok(request)
    }

    /// Atomically freeze the candidate, queue exactly one reviewer turn, and
    /// retain the exact audit request before reviewer inference can begin.
    pub fn prepare_completion_audit(
        &mut self,
        preparation: &CompletionAuditPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionAuditPreparationReceipt, MemoryStoreError> {
        validate_completion_audit_preparation(preparation, evidence_store)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let candidate = freeze_candidate_in_transaction(&transaction, &preparation.candidate)?;
        let turn = prepare_model_turn_in_transaction(&transaction, &preparation.turn)?;
        let request = record_audit_request_in_transaction(&transaction, &preparation.request)?;
        transaction.commit()?;
        Ok(CompletionAuditPreparationReceipt {
            candidate,
            turn,
            request,
        })
    }

    /// Atomically freeze the candidate, retain its complete cumulative input
    /// binding, queue exactly one reviewer turn, and retain the audit request.
    pub fn prepare_bound_completion_audit(
        &mut self,
        preparation: &BoundCompletionAuditPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<BoundCompletionAuditPreparationReceipt, MemoryStoreError> {
        validate_completion_audit_preparation(&preparation.completion, evidence_store)?;
        if preparation.input_binding.turn_id != preparation.completion.turn.request.turn_id
            || preparation.input_binding.conversation.is_some()
            || preparation.input_binding.maintenance.is_some()
            || preparation.input_binding.task_id != preparation.completion.candidate.task_id
            || preparation.input_binding.node_id != preparation.completion.candidate.node_id
            || preparation.input_binding.plan_id != preparation.completion.candidate.plan_id
            || preparation.input_binding.plan_revision
                != preparation.completion.candidate.plan_revision
            || preparation.input_binding.plan_integrity_sha256
                != preparation.completion.candidate.plan_integrity_sha256
            || preparation.input_binding.model_identity_sha256
                != preparation.completion.request.model_identity_sha256
            || preparation.input_binding.model_request_sha256
                != preparation.completion.request.request_sha256
            || preparation.input_binding.bound_at_ms
                != preparation.completion.request.requested_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let model_preparation = ModelTurnPreparation {
            binding: preparation.input_binding.clone(),
            turn: preparation.completion.turn.clone(),
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let candidate =
            freeze_candidate_in_transaction(&transaction, &preparation.completion.candidate)?;
        let turn = prepare_bound_model_turn_in_transaction(
            &transaction,
            &model_preparation,
            evidence_store,
        )?;
        let request =
            record_audit_request_in_transaction(&transaction, &preparation.completion.request)?;
        transaction.commit()?;
        Ok(BoundCompletionAuditPreparationReceipt {
            candidate,
            turn,
            request,
        })
    }

    /// Atomically queue and link one subsequent bounded turn in an existing
    /// sliced completion-audit generation.
    pub fn prepare_completion_audit_generation_turn(
        &mut self,
        preparation: &CompletionAuditGenerationTurnPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionAuditGenerationTurnPreparationReceipt, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let receipt = prepare_audit_generation_turn_in_transaction(
            &transaction,
            preparation,
            evidence_store,
        )?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Commit a subsequent audit turn, its complete input binding and its
    /// generation link together. The first audit remains the authority; this
    /// cannot start another audit, change the model or acquire tool authority.
    pub fn prepare_bound_completion_audit_generation_turn(
        &mut self,
        preparation: &BoundCompletionAuditGenerationTurnPreparation,
        evidence_store: &EvidenceStore,
    ) -> Result<BoundCompletionAuditGenerationTurnPreparationReceipt, MemoryStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate_bound_audit_generation(&transaction, preparation, evidence_store)?;
        let generation = prepare_audit_generation_turn_in_transaction(
            &transaction,
            &preparation.generation,
            evidence_store,
        )?;
        // Binding validation can still fail here. The enclosing transaction
        // also rolls back the scheduler request and generation link.
        let turn = prepare_bound_model_turn_in_transaction(
            &transaction,
            &ModelTurnPreparation {
                binding: preparation.input_binding.clone(),
                turn: preparation.generation.turn.clone(),
            },
            evidence_store,
        )?;
        transaction.commit()?;
        Ok(BoundCompletionAuditGenerationTurnPreparationReceipt {
            generation_turn: generation.generation_turn,
            turn,
        })
    }

    /// Load the exact ordered subsequent turns of one sliced audit generation.
    pub fn completion_audit_generation_turns(
        &self,
        audit_id: CompletionAuditId,
    ) -> Result<Vec<CompletionAuditGenerationTurn>, MemoryStoreError> {
        if !audit_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput(
                "completion audit generation identity",
            ));
        }
        load_audit_request(&self.connection, audit_id)?;
        load_generation_turns(&self.connection, audit_id)
    }

    /// Settle one typed audit result. A repair finding opens or advances only
    /// the candidate's normalized causal lineage; abort never becomes retryable.
    pub fn settle_completion_audit(
        &mut self,
        settlement: &CompletionAuditSettlement,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionAuditResult, MemoryStoreError> {
        validate_audit_settlement(settlement)?;
        evidence_store.verify(settlement.result_sha256)?;
        if let Some(problem) = &settlement.repair_problem {
            evidence_store.verify(problem.initial_observation_sha256)?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored) = load_audit_result_optional(&transaction, settlement.audit_id)? {
            if audit_result_matches_settlement(&stored, settlement) {
                return Ok(stored);
            }
            return Err(MemoryStoreError::StaleRevision);
        }
        let request = load_audit_request(&transaction, settlement.audit_id)?;
        let candidate = load_candidate(&transaction, settlement.candidate_id)?;
        let first_turn = load_model_turn_head(&transaction, request.model_turn_id)?;
        if request.candidate_id != candidate.candidate_id
            || settlement.settled_at_ms < request.requested_at_ms
            || first_turn.status != ModelTurnStatus::Completed
            || first_turn.event_count != 3
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        for generation_turn in load_generation_turns(&transaction, request.audit_id)? {
            let head = load_model_turn_head(&transaction, generation_turn.model_turn_id)?;
            if head.status != ModelTurnStatus::Completed || head.event_count != 3 {
                return Err(MemoryStoreError::StaleRevision);
            }
        }
        let repair_problem_id = match settlement.disposition {
            CompletionAuditDisposition::NoIssueFound => None,
            CompletionAuditDisposition::RepairRequired => {
                let problem = settlement
                    .repair_problem
                    .as_ref()
                    .ok_or(MemoryStoreError::InvalidInput("repair problem"))?;
                apply_repair_failure(
                    &transaction,
                    &candidate,
                    problem,
                    settlement.result_sha256,
                    settlement.settled_at_ms,
                )?;
                Some(problem.problem_id)
            }
            CompletionAuditDisposition::Abort => {
                if let Some(problem_id) = candidate.repair_problem_id {
                    abort_repair_problem(
                        &transaction,
                        problem_id,
                        settlement.result_sha256,
                        settlement.settled_at_ms,
                    )?;
                }
                None
            }
        };
        let mut result = CompletionAuditResult {
            audit_id: settlement.audit_id,
            candidate_id: settlement.candidate_id,
            disposition: settlement.disposition,
            result_sha256: settlement.result_sha256,
            repair_problem_id,
            settled_at_ms: settlement.settled_at_ms,
            integrity_sha256: zero_digest(),
        };
        result.integrity_sha256 = digest_record(&result)?;
        insert_audit_result(&transaction, &result)?;
        transaction.commit()?;
        Ok(result)
    }

    /// Record the unchanged independent verifier result for a no-issue audit.
    /// Only a passing exact verifier projection can later authorize plan-node
    /// completion.
    pub fn record_completion_verification(
        &mut self,
        draft: &CompletionVerificationDraft,
        evidence_store: &EvidenceStore,
    ) -> Result<CompletionVerification, MemoryStoreError> {
        validate_verification_draft(draft)?;
        evidence_store.verify(draft.summary_sha256)?;
        evidence_store.verify(draft.verification_evidence_sha256)?;
        for evidence in &draft.evidence {
            evidence_store.verify(evidence.sha256)?;
        }
        if let Some(problem) = &draft.repair_problem {
            evidence_store.verify(problem.initial_observation_sha256)?;
        }
        let verification = completion_verification(draft)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored) = load_verification_optional(&transaction, draft.verification_id)? {
            if stored != verification {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(stored);
        }
        if load_verification_by_candidate_optional(&transaction, draft.candidate_id)?.is_some() {
            return Err(MemoryStoreError::StaleRevision);
        }
        let candidate = load_candidate(&transaction, draft.candidate_id)?;
        let request = load_audit_request(&transaction, draft.audit_id)?;
        let audit = load_audit_result(&transaction, draft.audit_id)?;
        if request.candidate_id != candidate.candidate_id
            || audit.candidate_id != candidate.candidate_id
            || audit.disposition != CompletionAuditDisposition::NoIssueFound
            || draft.verifier_identity_sha256 != candidate.verifier_identity_sha256
            || draft.verifier_identity_sha256 == request.model_identity_sha256
            || draft.verifier_identity_sha256 == request.runtime_identity_sha256
            || draft.verified_at_ms < audit.settled_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let plan = load_plan_revision(&transaction, candidate.plan_id, candidate.plan_revision)?;
        let definition = plan
            .nodes
            .iter()
            .find(|node| node.node_id == candidate.node_id)
            .ok_or(MemoryStoreError::NotFound)?;
        if draft.passed {
            validate_exact_verifier_evidence(definition, &candidate, &draft.evidence)?;
            if draft.repair_problem.is_some() {
                return Err(MemoryStoreError::InvalidInput(
                    "passing verification repair problem",
                ));
            }
            if let Some(problem_id) = candidate.repair_problem_id {
                resolve_repair_problem(
                    &transaction,
                    problem_id,
                    draft.verification_evidence_sha256,
                    draft.verified_at_ms,
                )?;
            }
        } else {
            validate_failed_verifier_evidence(&candidate, &draft.evidence)?;
            let problem = draft
                .repair_problem
                .as_ref()
                .ok_or(MemoryStoreError::InvalidInput("repair problem"))?;
            apply_repair_failure(
                &transaction,
                &candidate,
                problem,
                draft.verification_evidence_sha256,
                draft.verified_at_ms,
            )?;
        }
        insert_verification(&transaction, &verification)?;
        transaction.commit()?;
        Ok(verification)
    }

    pub fn completion_candidate(
        &self,
        candidate_id: CompletionCandidateId,
    ) -> Result<CompletionCandidate, MemoryStoreError> {
        load_candidate(&self.connection, candidate_id)
    }

    pub fn repair_problem_head(
        &self,
        problem_id: RepairProblemId,
    ) -> Result<RepairProblemHead, MemoryStoreError> {
        load_repair_head(&self.connection, problem_id)
    }

    /// Load one verified immutable repair problem.
    pub fn repair_problem(
        &self,
        problem_id: RepairProblemId,
    ) -> Result<RepairProblem, MemoryStoreError> {
        load_repair_problem(&self.connection, problem_id)
    }

    /// Load the verified audit chain for one exact candidate revision.
    ///
    /// This is the durable restart seam used to reuse a settled audit without
    /// authorizing a second generation. A frozen candidate with no request is
    /// returned as such; a request with no result remains visibly pending.
    pub fn completion_audit_replay_state(
        &self,
        plan_id: PlanId,
        plan_revision: u64,
        node_id: PlanNodeId,
        node_attempt_count: u32,
        candidate_revision_sha256: Sha256Digest,
    ) -> Result<Option<CompletionAuditReplayState>, MemoryStoreError> {
        if !plan_id.is_v7()
            || plan_revision == 0
            || !node_id.is_v7()
            || node_attempt_count == 0
            || digest_is_zero(candidate_revision_sha256)
        {
            return Err(MemoryStoreError::InvalidInput(
                "completion candidate identity",
            ));
        }
        let Some(candidate) = load_candidate_by_revision_optional(
            &self.connection,
            plan_id,
            plan_revision,
            node_id,
            node_attempt_count,
            candidate_revision_sha256,
        )?
        else {
            return Ok(None);
        };
        let request =
            load_audit_request_by_candidate_optional(&self.connection, candidate.candidate_id)?;
        let result = request
            .as_ref()
            .map(|request| load_audit_result_optional(&self.connection, request.audit_id))
            .transpose()?
            .flatten();
        let verification =
            load_verification_by_candidate_optional(&self.connection, candidate.candidate_id)?;
        if result.is_some() && request.is_none() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(Some(CompletionAuditReplayState {
            candidate,
            request,
            result,
            verification,
        }))
    }
}

pub(crate) fn require_audited_completion(
    connection: &Connection,
    definition: &PlanNodeDefinition,
    prior: &PlanNodeHead,
    request: &PlanNodeTransition,
    plan: &PlanRevision,
) -> Result<(), MemoryStoreError> {
    if !definition.completion_audit_required {
        return Ok(());
    }
    let workspace = request
        .workspace_revision
        .as_deref()
        .ok_or(MemoryStoreError::InvalidInput(
            "completion workspace revision",
        ))?;
    let mut statement = connection.prepare(
        "SELECT v.record_json, v.integrity_sha256
         FROM completion_verifications v
         JOIN completion_candidates c ON c.candidate_id = v.candidate_id
         WHERE c.plan_id = ?1 AND c.plan_revision = ?2 AND c.node_id = ?3
           AND c.node_attempt_count = ?4 AND c.workspace_revision = ?5
           AND v.passed = 1
         ORDER BY v.verification_id",
    )?;
    let rows = statement
        .query_map(
            params![
                plan.plan_id.to_string(),
                u64_to_i64(plan.revision)?,
                definition.node_id.to_string(),
                i64::from(prior.attempt_count),
                workspace,
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.len() != 1 {
        return Err(MemoryStoreError::InvalidInput(
            "independent completion verification",
        ));
    }
    let verification: CompletionVerification = decode_record(&rows[0].0, &rows[0].1, |_| true)?;
    if verification.evidence != request.evidence {
        return Err(MemoryStoreError::InvalidInput(
            "independent completion verification",
        ));
    }
    let candidate = load_candidate(connection, verification.candidate_id)?;
    let audit = load_audit_result(connection, verification.audit_id)?;
    let audit_request = load_audit_request(connection, verification.audit_id)?;
    if !verification.passed
        || audit.disposition != CompletionAuditDisposition::NoIssueFound
        || audit.candidate_id != candidate.candidate_id
        || audit_request.candidate_id != candidate.candidate_id
        || candidate.plan_id != plan.plan_id
        || candidate.plan_revision != plan.revision
        || candidate.plan_integrity_sha256 != plan.integrity_sha256
        || candidate.node_id != definition.node_id
        || candidate.node_attempt_count != prior.attempt_count
        || candidate.workspace_revision != workspace
        || candidate.verifier_identity_sha256 != verification.verifier_identity_sha256
        || verification.verifier_identity_sha256 == audit_request.model_identity_sha256
        || verification.verifier_identity_sha256 == audit_request.runtime_identity_sha256
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn freeze_candidate_in_transaction(
    transaction: &Transaction<'_>,
    draft: &CompletionCandidateDraft,
) -> Result<CompletionCandidate, MemoryStoreError> {
    validate_candidate_draft(draft)?;
    let candidate = completion_candidate(draft)?;
    if let Some(stored) = load_candidate_optional(transaction, draft.candidate_id)? {
        if stored != candidate {
            return Err(MemoryStoreError::StaleRevision);
        }
        return Ok(stored);
    }
    if load_candidate_by_revision_optional(
        transaction,
        draft.plan_id,
        draft.plan_revision,
        draft.node_id,
        draft.node_attempt_count,
        draft.candidate_revision_sha256,
    )?
    .is_some()
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let already_accepted: bool = transaction.query_row(
        "SELECT EXISTS(
             SELECT 1
             FROM completion_verifications v
             JOIN completion_candidates c ON c.candidate_id = v.candidate_id
             WHERE c.plan_id = ?1 AND c.plan_revision = ?2 AND c.node_id = ?3
               AND c.node_attempt_count = ?4 AND v.passed = 1
         )",
        params![
            draft.plan_id.to_string(),
            u64_to_i64(draft.plan_revision)?,
            draft.node_id.to_string(),
            i64::from(draft.node_attempt_count),
        ],
        |row| row.get(0),
    )?;
    if already_accepted {
        return Err(MemoryStoreError::StaleRevision);
    }
    verify_candidate_plan_pin(transaction, &candidate)?;
    insert_candidate(transaction, &candidate)?;
    if let (Some(problem_id), Some(attempt_id)) =
        (candidate.repair_problem_id, candidate.repair_attempt_id)
    {
        start_repair_attempt(
            transaction,
            problem_id,
            attempt_id,
            candidate.candidate_id,
            candidate.frozen_at_ms,
            candidate.audit_packet_sha256,
        )?;
    }
    Ok(candidate)
}

fn record_audit_request_in_transaction(
    transaction: &Transaction<'_>,
    draft: &CompletionAuditRequestDraft,
) -> Result<CompletionAuditRequest, MemoryStoreError> {
    ensure_not_maintenance(transaction, draft.model_turn_id)?;
    validate_audit_request_draft(draft)?;
    let request = completion_audit_request(draft)?;
    if let Some(stored) = load_audit_request_optional(transaction, draft.audit_id)? {
        if stored != request {
            return Err(MemoryStoreError::StaleRevision);
        }
        return Ok(stored);
    }
    if load_audit_request_by_candidate_optional(transaction, draft.candidate_id)?.is_some() {
        return Err(MemoryStoreError::StaleRevision);
    }
    let candidate = load_candidate(transaction, draft.candidate_id)?;
    let turn = load_model_turn_request(transaction, draft.model_turn_id)?;
    if turn.task_id != candidate.task_id
        || turn.plan_id != candidate.plan_id
        || turn.plan_revision != candidate.plan_revision
        || turn.plan_integrity_sha256 != candidate.plan_integrity_sha256
        || turn.model_profile_sha256 != draft.model_identity_sha256
        || turn.context_sha256 != draft.request_sha256
        || draft.requested_at_ms < candidate.frozen_at_ms
        || draft.requested_at_ms < turn.queued_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    insert_audit_request(transaction, &request)?;
    Ok(request)
}

fn validate_completion_audit_preparation(
    preparation: &CompletionAuditPreparation,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    validate_candidate_draft(&preparation.candidate)?;
    verify_candidate_evidence(&preparation.candidate, evidence_store)?;
    validate_audit_request_draft(&preparation.request)?;
    evidence_store.verify(preparation.request.request_sha256)?;
    if preparation.request.candidate_id != preparation.candidate.candidate_id
        || preparation.request.model_turn_id != preparation.turn.request.turn_id
        || preparation.turn.request.task_id != preparation.candidate.task_id
        || preparation.turn.request.plan_id != preparation.candidate.plan_id
        || preparation.turn.request.plan_revision != preparation.candidate.plan_revision
        || preparation.turn.request.plan_integrity_sha256
            != preparation.candidate.plan_integrity_sha256
        || preparation.turn.request.model_profile_sha256
            != preparation.request.model_identity_sha256
        || preparation.turn.request.context_sha256 != preparation.request.request_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn validate_candidate_draft(draft: &CompletionCandidateDraft) -> Result<(), MemoryStoreError> {
    if !draft.candidate_id.is_v7()
        || !draft.task_id.is_v7()
        || !draft.goal_id.is_v7()
        || !draft.plan_id.is_v7()
        || !draft.node_id.is_v7()
        || draft.plan_revision == 0
        || draft.node_attempt_count == 0
        || draft.frozen_at_ms < 0
        || digest_is_zero(draft.plan_integrity_sha256)
        || digest_is_zero(draft.candidate_revision_sha256)
        || digest_is_zero(draft.requirements_sha256)
        || digest_is_zero(draft.artifact_manifest_sha256)
        || digest_is_zero(draft.candidate_material_sha256)
        || digest_is_zero(draft.unresolved_observations_sha256)
        || digest_is_zero(draft.deterministic_checks_sha256)
        || digest_is_zero(draft.audit_packet_sha256)
        || digest_is_zero(draft.verifier_identity_sha256)
        || !matches!(
            (draft.repair_problem_id, draft.repair_attempt_id),
            (None, None) | (Some(_), Some(_))
        )
        || draft.repair_problem_id.is_some_and(|value| !value.is_v7())
        || draft.repair_attempt_id.is_some_and(|value| !value.is_v7())
    {
        return Err(MemoryStoreError::InvalidInput("completion candidate"));
    }
    validate_workspace_revision(&draft.workspace_revision)
}

fn verify_candidate_evidence(
    draft: &CompletionCandidateDraft,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    for digest in [
        draft.requirements_sha256,
        draft.artifact_manifest_sha256,
        draft.candidate_material_sha256,
        draft.unresolved_observations_sha256,
        draft.deterministic_checks_sha256,
        draft.audit_packet_sha256,
    ] {
        evidence_store.verify(digest)?;
    }
    Ok(())
}

fn completion_candidate(
    draft: &CompletionCandidateDraft,
) -> Result<CompletionCandidate, MemoryStoreError> {
    let mut candidate = CompletionCandidate {
        candidate_id: draft.candidate_id,
        task_id: draft.task_id,
        goal_id: draft.goal_id,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        node_id: draft.node_id,
        node_attempt_count: draft.node_attempt_count,
        workspace_revision: draft.workspace_revision.clone(),
        candidate_revision_sha256: draft.candidate_revision_sha256,
        requirements_sha256: draft.requirements_sha256,
        artifact_manifest_sha256: draft.artifact_manifest_sha256,
        candidate_material_sha256: draft.candidate_material_sha256,
        unresolved_observations_sha256: draft.unresolved_observations_sha256,
        deterministic_checks_sha256: draft.deterministic_checks_sha256,
        audit_packet_sha256: draft.audit_packet_sha256,
        verifier_identity_sha256: draft.verifier_identity_sha256,
        repair_problem_id: draft.repair_problem_id,
        repair_attempt_id: draft.repair_attempt_id,
        frozen_at_ms: draft.frozen_at_ms,
        integrity_sha256: zero_digest(),
    };
    candidate.integrity_sha256 = digest_record(&candidate)?;
    Ok(candidate)
}

fn validate_audit_request_draft(
    draft: &CompletionAuditRequestDraft,
) -> Result<(), MemoryStoreError> {
    if !draft.audit_id.is_v7()
        || !draft.candidate_id.is_v7()
        || !draft.model_turn_id.is_v7()
        || draft.requested_at_ms < 0
        || digest_is_zero(draft.model_identity_sha256)
        || digest_is_zero(draft.runtime_identity_sha256)
        || digest_is_zero(draft.request_sha256)
    {
        return Err(MemoryStoreError::InvalidInput("completion audit request"));
    }
    Ok(())
}

fn completion_audit_request(
    draft: &CompletionAuditRequestDraft,
) -> Result<CompletionAuditRequest, MemoryStoreError> {
    let mut request = CompletionAuditRequest {
        audit_id: draft.audit_id,
        candidate_id: draft.candidate_id,
        model_turn_id: draft.model_turn_id,
        model_identity_sha256: draft.model_identity_sha256,
        runtime_identity_sha256: draft.runtime_identity_sha256,
        request_sha256: draft.request_sha256,
        requested_at_ms: draft.requested_at_ms,
        integrity_sha256: zero_digest(),
    };
    request.integrity_sha256 = digest_record(&request)?;
    Ok(request)
}

fn prepare_audit_generation_turn_in_transaction(
    transaction: &Transaction<'_>,
    preparation: &CompletionAuditGenerationTurnPreparation,
    evidence_store: &EvidenceStore,
) -> Result<CompletionAuditGenerationTurnPreparationReceipt, MemoryStoreError> {
    validate_generation_turn_draft(&preparation.generation_turn)?;
    for digest in [
        preparation.generation_turn.request_sha256,
        preparation.generation_turn.turn_kind_sha256,
        preparation.generation_turn.session_before_sha256,
    ] {
        evidence_store.verify(digest)?;
    }
    if preparation.generation_turn.model_turn_id != preparation.turn.request.turn_id
        || preparation.generation_turn.request_sha256 != preparation.turn.request.context_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let audit = load_audit_request(transaction, preparation.generation_turn.audit_id)?;
    let first_request = read_audit_model_request(evidence_store, audit.request_sha256)?;
    let request =
        read_audit_model_request(evidence_store, preparation.generation_turn.request_sha256)?;
    if preparation.generation_turn.model_turn_id == audit.model_turn_id
        || preparation.generation_turn.request_id == first_request.request_id
        || preparation.generation_turn.request_id != request.request_id
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    ensure_not_maintenance(transaction, preparation.generation_turn.model_turn_id)?;
    if load_audit_result_optional(transaction, audit.audit_id)?.is_some() {
        return Err(MemoryStoreError::StaleRevision);
    }
    let candidate = load_candidate(transaction, audit.candidate_id)?;
    if preparation.turn.request.task_id != candidate.task_id
        || preparation.turn.request.plan_id != candidate.plan_id
        || preparation.turn.request.plan_revision != candidate.plan_revision
        || preparation.turn.request.plan_integrity_sha256 != candidate.plan_integrity_sha256
        || preparation.turn.request.model_profile_sha256 != audit.model_identity_sha256
        || preparation.generation_turn.requested_at_ms < audit.requested_at_ms
        || preparation.generation_turn.requested_at_ms < preparation.turn.request.queued_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let prior_turn_id = if preparation.generation_turn.generation_ordinal == 1 {
        audit.model_turn_id
    } else {
        load_generation_turn(
            transaction,
            audit.audit_id,
            preparation.generation_turn.generation_ordinal - 1,
        )?
        .model_turn_id
    };
    let prior_head = load_model_turn_head(transaction, prior_turn_id)?;
    if prior_head.status != ModelTurnStatus::Completed
        || prior_head.event_count != 3
        || preparation.generation_turn.requested_at_ms < prior_head.updated_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let generation_turn = completion_generation_turn(&preparation.generation_turn)?;
    if let Some(stored) = load_generation_turn_optional(
        transaction,
        generation_turn.audit_id,
        generation_turn.generation_ordinal,
    )? {
        if stored != generation_turn {
            return Err(MemoryStoreError::StaleRevision);
        }
    } else {
        let turn = prepare_model_turn_in_transaction(transaction, &preparation.turn)?;
        insert_generation_turn(transaction, &generation_turn)?;
        return Ok(CompletionAuditGenerationTurnPreparationReceipt {
            generation_turn,
            turn,
        });
    }
    let turn = prepare_model_turn_in_transaction(transaction, &preparation.turn)?;
    Ok(CompletionAuditGenerationTurnPreparationReceipt {
        generation_turn,
        turn,
    })
}

fn read_audit_model_request(
    evidence: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<ModelRequest, MemoryStoreError> {
    let receipt = evidence.verify(digest)?;
    Ok(serde_json::from_slice(&evidence.read_verified(
        digest,
        receipt.bytes,
        MAX_RECORD_BYTES as u64,
    )?)?)
}

fn validate_bound_audit_generation(
    connection: &Connection,
    preparation: &BoundCompletionAuditGenerationTurnPreparation,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let generation = &preparation.generation.generation_turn;
    let binding = &preparation.input_binding;
    let audit = load_audit_request(connection, generation.audit_id)?;
    let candidate = load_candidate(connection, audit.candidate_id)?;
    let first = load_model_turn_binding_by_turn_optional(connection, audit.model_turn_id)?
        .ok_or(MemoryStoreError::StaleRevision)?;
    let original = read_audit_model_request(evidence, audit.request_sha256)?;
    let request = read_audit_model_request(evidence, generation.request_sha256)?;
    if first.model_request_sha256 != audit.request_sha256
        || first.model_identity_sha256 != audit.model_identity_sha256
        || first.conversation.is_some()
        || first.maintenance.is_some()
        || first.lane != WorkerLane::Background
        || binding.turn_id != generation.model_turn_id
        || binding.request_id != generation.request_id
        || binding.model_request_sha256 != generation.request_sha256
        || binding.bound_at_ms != generation.requested_at_ms
        || binding.task_id != candidate.task_id
        || binding.node_id != candidate.node_id
        || binding.plan_id != candidate.plan_id
        || binding.plan_revision != candidate.plan_revision
        || binding.plan_integrity_sha256 != candidate.plan_integrity_sha256
        || binding.model_identity_sha256 != audit.model_identity_sha256
        || binding.session_id != first.session_id
        || binding.lane != WorkerLane::Background
        || binding.conversation.is_some()
        || binding.maintenance.is_some()
        || request.request_id != generation.request_id
        || request.session_id != original.session_id
        || request.reasoning_effort != original.reasoning_effort
        || !audit_generation_budget_is_within(
            original.max_reasoning_tokens,
            request.max_reasoning_tokens,
        )
        || request.sampling != original.sampling
        || !request.tools.is_empty()
        || !request.historical_tool_names.is_empty()
        || request.tool_call_constraint.is_some()
        || !original.tools.is_empty()
        || !original.historical_tool_names.is_empty()
        || original.tool_call_constraint.is_some()
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

/// A generation may consume less than the first turn's declared ceiling, but
/// cannot raise or remove it. The sliced protocol independently binds each
/// exact derived review/reconciliation cap before inference and replay.
fn audit_generation_budget_is_within(first: Option<u32>, next: Option<u32>) -> bool {
    match (first, next) {
        (None, None) => true,
        (Some(ceiling), Some(budget)) => budget <= ceiling,
        _ => false,
    }
}

#[cfg(test)]
mod audit_generation_budget_tests {
    use super::audit_generation_budget_is_within;

    #[test]
    fn generation_budget_can_decrease_but_never_expand_or_drop_its_ceiling() {
        assert!(audit_generation_budget_is_within(Some(4096), Some(2048)));
        assert!(audit_generation_budget_is_within(Some(4096), Some(4096)));
        assert!(audit_generation_budget_is_within(None, None));
        assert!(!audit_generation_budget_is_within(Some(4096), Some(4097)));
        assert!(!audit_generation_budget_is_within(Some(4096), None));
        assert!(!audit_generation_budget_is_within(None, Some(2048)));
    }
}

fn validate_generation_turn_draft(
    draft: &CompletionAuditGenerationTurnDraft,
) -> Result<(), MemoryStoreError> {
    if !draft.audit_id.is_v7()
        || draft.generation_ordinal == 0
        || !draft.model_turn_id.is_v7()
        || !draft.request_id.is_v7()
        || draft.requested_at_ms < 0
        || digest_is_zero(draft.request_sha256)
        || digest_is_zero(draft.turn_kind_sha256)
        || digest_is_zero(draft.session_before_sha256)
    {
        return Err(MemoryStoreError::InvalidInput(
            "completion audit generation turn",
        ));
    }
    Ok(())
}

fn completion_generation_turn(
    draft: &CompletionAuditGenerationTurnDraft,
) -> Result<CompletionAuditGenerationTurn, MemoryStoreError> {
    let mut turn = CompletionAuditGenerationTurn {
        audit_id: draft.audit_id,
        generation_ordinal: draft.generation_ordinal,
        model_turn_id: draft.model_turn_id,
        request_id: draft.request_id,
        request_sha256: draft.request_sha256,
        turn_kind_sha256: draft.turn_kind_sha256,
        session_before_sha256: draft.session_before_sha256,
        requested_at_ms: draft.requested_at_ms,
        integrity_sha256: zero_digest(),
    };
    turn.integrity_sha256 = digest_record(&turn)?;
    Ok(turn)
}

fn validate_audit_settlement(
    settlement: &CompletionAuditSettlement,
) -> Result<(), MemoryStoreError> {
    if !settlement.audit_id.is_v7()
        || !settlement.candidate_id.is_v7()
        || settlement.settled_at_ms < 0
        || digest_is_zero(settlement.result_sha256)
        || matches!(
            (settlement.disposition, &settlement.repair_problem),
            (CompletionAuditDisposition::RepairRequired, None)
        )
        || (!matches!(
            settlement.disposition,
            CompletionAuditDisposition::RepairRequired
        ) && settlement.repair_problem.is_some())
    {
        return Err(MemoryStoreError::InvalidInput(
            "completion audit settlement",
        ));
    }
    if let Some(problem) = &settlement.repair_problem {
        validate_repair_problem_draft(problem)?;
    }
    Ok(())
}

fn validate_repair_problem_draft(draft: &RepairProblemDraft) -> Result<(), MemoryStoreError> {
    if !draft.problem_id.is_v7()
        || !draft.goal_id.is_v7()
        || draft.opened_at_ms < 0
        || digest_is_zero(draft.normalized_lineage_sha256)
        || digest_is_zero(draft.initial_observation_sha256)
    {
        return Err(MemoryStoreError::InvalidInput("repair problem"));
    }
    Ok(())
}

fn validate_verification_draft(
    draft: &CompletionVerificationDraft,
) -> Result<(), MemoryStoreError> {
    if !draft.verification_id.is_v7()
        || !draft.candidate_id.is_v7()
        || !draft.audit_id.is_v7()
        || draft.verified_at_ms < 0
        || draft.evidence.len() > 128
        || digest_is_zero(draft.verifier_identity_sha256)
        || digest_is_zero(draft.summary_sha256)
        || digest_is_zero(draft.verification_evidence_sha256)
        || (draft.passed && draft.repair_problem.is_some())
        || (!draft.passed && draft.repair_problem.is_none())
    {
        return Err(MemoryStoreError::InvalidInput("completion verification"));
    }
    if let Some(problem) = &draft.repair_problem {
        validate_repair_problem_draft(problem)?;
    }
    validate_verification_evidence_shape(&draft.evidence, draft.verified_at_ms)
}

fn completion_verification(
    draft: &CompletionVerificationDraft,
) -> Result<CompletionVerification, MemoryStoreError> {
    let mut verification = CompletionVerification {
        verification_id: draft.verification_id,
        candidate_id: draft.candidate_id,
        audit_id: draft.audit_id,
        verifier_identity_sha256: draft.verifier_identity_sha256,
        passed: draft.passed,
        evidence: draft.evidence.clone(),
        summary_sha256: draft.summary_sha256,
        verification_evidence_sha256: draft.verification_evidence_sha256,
        repair_problem_id: draft.repair_problem.as_ref().map(|value| value.problem_id),
        verified_at_ms: draft.verified_at_ms,
        integrity_sha256: zero_digest(),
    };
    verification.integrity_sha256 = digest_record(&verification)?;
    Ok(verification)
}

fn validate_verification_evidence_shape(
    evidence: &[PlanVerificationEvidence],
    verified_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let mut ids = BTreeSet::new();
    let mut requirements = BTreeSet::new();
    for item in evidence {
        if item.evidence_id.trim() != item.evidence_id
            || item.evidence_id.is_empty()
            || item.evidence_id.len() > 16 * 1024
            || item.observed_at_ms < 0
            || item.observed_at_ms > verified_at_ms
            || validate_workspace_revision(&item.workspace_revision).is_err()
            || !ids.insert(item.evidence_id.as_str())
        {
            return Err(MemoryStoreError::InvalidInput("verification evidence"));
        }
        let requirement = match (&item.verification_key, &item.artifact_path) {
            (Some(key), None) if valid_key(key) => (Some(key.as_str()), None),
            (None, Some(path)) if valid_relative_path(path) => (None, Some(path.as_str())),
            _ => return Err(MemoryStoreError::InvalidInput("verification evidence")),
        };
        if !requirements.insert(requirement) {
            return Err(MemoryStoreError::InvalidInput("verification evidence"));
        }
    }
    Ok(())
}

fn validate_exact_verifier_evidence(
    definition: &PlanNodeDefinition,
    candidate: &CompletionCandidate,
    evidence: &[PlanVerificationEvidence],
) -> Result<(), MemoryStoreError> {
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
    let actual_keys = evidence
        .iter()
        .filter_map(|item| item.verification_key.as_deref())
        .collect::<BTreeSet<_>>();
    let actual_artifacts = evidence
        .iter()
        .filter_map(|item| item.artifact_path.as_deref())
        .collect::<BTreeSet<_>>();
    if actual_keys != expected_keys
        || actual_artifacts != expected_artifacts
        || evidence
            .iter()
            .any(|item| !item.passed || item.workspace_revision != candidate.workspace_revision)
    {
        return Err(MemoryStoreError::InvalidInput(
            "completion verification evidence",
        ));
    }
    Ok(())
}

fn validate_failed_verifier_evidence(
    candidate: &CompletionCandidate,
    evidence: &[PlanVerificationEvidence],
) -> Result<(), MemoryStoreError> {
    if evidence.is_empty()
        || evidence.iter().all(|item| item.passed)
        || evidence
            .iter()
            .any(|item| item.workspace_revision != candidate.workspace_revision)
    {
        return Err(MemoryStoreError::InvalidInput(
            "failed completion verification evidence",
        ));
    }
    Ok(())
}

fn verify_candidate_plan_pin(
    connection: &Connection,
    candidate: &CompletionCandidate,
) -> Result<(), MemoryStoreError> {
    let plan = load_plan_revision(connection, candidate.plan_id, candidate.plan_revision)?;
    let head = load_plan_node_head(
        connection,
        candidate.plan_id,
        candidate.plan_revision,
        candidate.node_id,
    )?;
    let task_id: String = connection
        .query_row(
            "SELECT task_id FROM durable_goals WHERE goal_id = ?1",
            [candidate.goal_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let active: Option<(i64, Vec<u8>)> = connection
        .query_row(
            "SELECT revision, revision_integrity_sha256 FROM plan_heads WHERE plan_id = ?1",
            [candidate.plan_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((active_revision, active_digest)) = active else {
        return Err(MemoryStoreError::NotFound);
    };
    let causal_pin: Option<(Vec<u8>, Vec<u8>)> = connection
        .query_row(
            "SELECT requirements_sha256, verifier_identity_sha256
             FROM causal_replans
             WHERE plan_id = ?1 AND successor_plan_revision = ?2",
            params![
                candidate.plan_id.to_string(),
                u64_to_i64(candidate.plan_revision)?
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let causal_pin = causal_pin
        .map(|(requirements, verifier)| {
            Ok::<(Sha256Digest, Sha256Digest), MemoryStoreError>((
                decode_digest(&requirements)?,
                decode_digest(&verifier)?,
            ))
        })
        .transpose()?;
    if plan.goal_id != candidate.goal_id
        || plan.integrity_sha256 != candidate.plan_integrity_sha256
        || i64_to_u64(active_revision)? != candidate.plan_revision
        || decode_digest(&active_digest)? != plan.integrity_sha256
        || task_id != candidate.task_id.to_string()
        || head.status != PlanNodeStatus::Verifying
        || head.attempt_count != candidate.node_attempt_count
        || head.workspace_revision.as_deref() != Some(candidate.workspace_revision.as_str())
        || !plan
            .nodes
            .iter()
            .any(|node| node.node_id == candidate.node_id && node.completion_audit_required)
        || causal_pin.is_some_and(|(requirements, verifier)| {
            requirements != candidate.requirements_sha256
                || verifier != candidate.verifier_identity_sha256
        })
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn start_repair_attempt(
    transaction: &Transaction<'_>,
    problem_id: RepairProblemId,
    attempt_id: RepairAttemptId,
    candidate_id: CompletionCandidateId,
    occurred_at_ms: i64,
    evidence_sha256: Sha256Digest,
) -> Result<(), MemoryStoreError> {
    let _problem = load_repair_problem(transaction, problem_id)?;
    let prior = load_repair_head(transaction, problem_id)?;
    if prior.state != RepairProblemState::Open
        || prior.current_attempt_id.is_some()
        || occurred_at_ms < prior.updated_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    let ordinal = prior
        .failed_repairs
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidInput("repair attempt ordinal"))?;
    let mut attempt = RepairAttempt {
        attempt_id,
        problem_id,
        candidate_id,
        ordinal,
        started_at_ms: occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    attempt.integrity_sha256 = digest_record(&attempt)?;
    insert_repair_attempt(transaction, &attempt)?;
    append_repair_event(
        transaction,
        &prior,
        RepairEventKind::AttemptStarted,
        RepairProblemState::Open,
        prior.failed_repairs,
        Some(attempt_id),
        evidence_sha256,
        occurred_at_ms,
        Some(attempt_id),
    )?;
    Ok(())
}

fn apply_repair_failure(
    transaction: &Transaction<'_>,
    candidate: &CompletionCandidate,
    draft: &RepairProblemDraft,
    evidence_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if draft.goal_id != candidate.goal_id || occurred_at_ms < candidate.frozen_at_ms {
        return Err(MemoryStoreError::StaleRevision);
    }
    match (candidate.repair_problem_id, candidate.repair_attempt_id) {
        (None, None) => open_repair_problem(
            transaction,
            draft,
            evidence_sha256,
            candidate.frozen_at_ms,
            occurred_at_ms,
        ),
        (Some(problem_id), Some(attempt_id)) => {
            if problem_id != draft.problem_id {
                return Err(MemoryStoreError::StaleRevision);
            }
            let stored = load_repair_problem(transaction, problem_id)?;
            if !repair_problem_matches_draft(&stored, draft) {
                return Err(MemoryStoreError::StaleRevision);
            }
            let attempt = load_repair_attempt(transaction, attempt_id)?;
            let prior = load_repair_head(transaction, problem_id)?;
            if attempt.problem_id != problem_id
                || attempt.candidate_id != candidate.candidate_id
                || prior.state != RepairProblemState::Open
                || prior.current_attempt_id != Some(attempt_id)
                || Some(attempt.ordinal) != prior.failed_repairs.checked_add(1)
                || occurred_at_ms < prior.updated_at_ms
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            append_repair_event(
                transaction,
                &prior,
                RepairEventKind::AttemptFailed,
                RepairProblemState::Open,
                attempt.ordinal,
                Some(attempt_id),
                evidence_sha256,
                occurred_at_ms,
                None,
            )?;
            Ok(())
        }
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn open_repair_problem(
    transaction: &Transaction<'_>,
    draft: &RepairProblemDraft,
    evidence_sha256: Sha256Digest,
    candidate_frozen_at_ms: i64,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    if draft.opened_at_ms < candidate_frozen_at_ms || draft.opened_at_ms > occurred_at_ms {
        return Err(MemoryStoreError::InvalidInput("repair problem time"));
    }
    if let Some(existing) = load_repair_problem_by_lineage_optional(
        transaction,
        draft.goal_id,
        draft.normalized_lineage_sha256,
    )? {
        if existing.problem_id != draft.problem_id
            || !repair_problem_matches_draft(&existing, draft)
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        return Err(MemoryStoreError::StaleRevision);
    }
    let mut problem = RepairProblem {
        problem_id: draft.problem_id,
        goal_id: draft.goal_id,
        normalized_lineage_sha256: draft.normalized_lineage_sha256,
        kind: draft.kind,
        initial_observation_sha256: draft.initial_observation_sha256,
        opened_at_ms: draft.opened_at_ms,
        integrity_sha256: zero_digest(),
    };
    problem.integrity_sha256 = digest_record(&problem)?;
    insert_repair_problem(transaction, &problem)?;
    let event = build_repair_event(
        EventId::new(),
        problem.problem_id,
        RepairEventKind::Observed,
        None,
        RepairProblemState::Open,
        1,
        0,
        None,
        evidence_sha256,
        occurred_at_ms,
    )?;
    insert_repair_event(transaction, &event)?;
    let head = repair_head_from_event(&event, None)?;
    insert_repair_head(transaction, &head)?;
    Ok(())
}

fn resolve_repair_problem(
    transaction: &Transaction<'_>,
    problem_id: RepairProblemId,
    evidence_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let prior = load_repair_head(transaction, problem_id)?;
    if prior.state != RepairProblemState::Open
        || prior.current_attempt_id.is_none()
        || occurred_at_ms < prior.updated_at_ms
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    append_repair_event(
        transaction,
        &prior,
        RepairEventKind::Resolved,
        RepairProblemState::Resolved,
        prior.failed_repairs,
        prior.current_attempt_id,
        evidence_sha256,
        occurred_at_ms,
        None,
    )?;
    Ok(())
}

fn abort_repair_problem(
    transaction: &Transaction<'_>,
    problem_id: RepairProblemId,
    evidence_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let prior = load_repair_head(transaction, problem_id)?;
    if prior.state != RepairProblemState::Open || occurred_at_ms < prior.updated_at_ms {
        return Err(MemoryStoreError::StaleRevision);
    }
    append_repair_event(
        transaction,
        &prior,
        RepairEventKind::Aborted,
        RepairProblemState::Aborted,
        prior.failed_repairs,
        prior.current_attempt_id,
        evidence_sha256,
        occurred_at_ms,
        None,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_repair_event(
    transaction: &Transaction<'_>,
    prior: &RepairProblemHead,
    event_kind: RepairEventKind,
    state: RepairProblemState,
    failed_repairs: u64,
    attempt_id: Option<RepairAttemptId>,
    evidence_sha256: Sha256Digest,
    occurred_at_ms: i64,
    current_attempt_id: Option<RepairAttemptId>,
) -> Result<RepairProblemEvent, MemoryStoreError> {
    let event_count = prior
        .event_count
        .checked_add(1)
        .ok_or(MemoryStoreError::InvalidInput("repair event count"))?;
    let event = build_repair_event(
        EventId::new(),
        prior.problem_id,
        event_kind,
        Some(prior.state),
        state,
        event_count,
        failed_repairs,
        attempt_id,
        evidence_sha256,
        occurred_at_ms,
    )?;
    insert_repair_event(transaction, &event)?;
    let next = repair_head_from_event(&event, current_attempt_id)?;
    replace_repair_head(transaction, prior, &next)?;
    Ok(event)
}

#[allow(clippy::too_many_arguments)]
fn build_repair_event(
    event_id: EventId,
    problem_id: RepairProblemId,
    event_kind: RepairEventKind,
    prior_state: Option<RepairProblemState>,
    state: RepairProblemState,
    event_count: u64,
    failed_repairs: u64,
    attempt_id: Option<RepairAttemptId>,
    evidence_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> Result<RepairProblemEvent, MemoryStoreError> {
    let mut event = RepairProblemEvent {
        event_id,
        problem_id,
        event_kind,
        prior_state,
        state,
        event_count,
        failed_repairs,
        attempt_id,
        evidence_sha256,
        occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    event.integrity_sha256 = digest_record(&event)?;
    Ok(event)
}

fn repair_head_from_event(
    event: &RepairProblemEvent,
    current_attempt_id: Option<RepairAttemptId>,
) -> Result<RepairProblemHead, MemoryStoreError> {
    let mut head = RepairProblemHead {
        problem_id: event.problem_id,
        state: event.state,
        event_count: event.event_count,
        failed_repairs: event.failed_repairs,
        current_attempt_id,
        last_event_id: event.event_id,
        updated_at_ms: event.occurred_at_ms,
        integrity_sha256: zero_digest(),
    };
    head.integrity_sha256 = digest_record(&head)?;
    Ok(head)
}

fn insert_candidate(
    transaction: &Transaction<'_>,
    candidate: &CompletionCandidate,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO completion_candidates(
            candidate_id, task_id, goal_id, plan_id, plan_revision, node_id,
            node_attempt_count, workspace_revision, candidate_revision_sha256,
            repair_problem_id, repair_attempt_id, frozen_at_ms, record_json,
            integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            candidate.candidate_id.to_string(),
            candidate.task_id.to_string(),
            candidate.goal_id.to_string(),
            candidate.plan_id.to_string(),
            u64_to_i64(candidate.plan_revision)?,
            candidate.node_id.to_string(),
            i64::from(candidate.node_attempt_count),
            candidate.workspace_revision,
            candidate.candidate_revision_sha256.as_bytes().as_slice(),
            candidate.repair_problem_id.map(|value| value.to_string()),
            candidate.repair_attempt_id.map(|value| value.to_string()),
            candidate.frozen_at_ms,
            checked_json(candidate)?,
            candidate.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_audit_request(
    transaction: &Transaction<'_>,
    request: &CompletionAuditRequest,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO completion_audit_requests(
            audit_id, candidate_id, model_turn_id, requested_at_ms, record_json,
            integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            request.audit_id.to_string(),
            request.candidate_id.to_string(),
            request.model_turn_id.to_string(),
            request.requested_at_ms,
            checked_json(request)?,
            request.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_generation_turn(
    transaction: &Transaction<'_>,
    turn: &CompletionAuditGenerationTurn,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO completion_audit_generation_turns(
            audit_id, generation_ordinal, model_turn_id, request_id,
            requested_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            turn.audit_id.to_string(),
            i64::from(turn.generation_ordinal),
            turn.model_turn_id.to_string(),
            turn.request_id.to_string(),
            turn.requested_at_ms,
            checked_json(turn)?,
            turn.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_audit_result(
    transaction: &Transaction<'_>,
    result: &CompletionAuditResult,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO completion_audit_results(
            audit_id, candidate_id, disposition, repair_problem_id,
            settled_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            result.audit_id.to_string(),
            result.candidate_id.to_string(),
            encode_audit_disposition(result.disposition),
            result.repair_problem_id.map(|value| value.to_string()),
            result.settled_at_ms,
            checked_json(result)?,
            result.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_repair_problem(
    transaction: &Transaction<'_>,
    problem: &RepairProblem,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO repair_problems(
            problem_id, goal_id, normalized_lineage_sha256, kind, opened_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            problem.problem_id.to_string(),
            problem.goal_id.to_string(),
            problem.normalized_lineage_sha256.as_bytes().as_slice(),
            encode_repair_kind(problem.kind),
            problem.opened_at_ms,
            checked_json(problem)?,
            problem.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_repair_attempt(
    transaction: &Transaction<'_>,
    attempt: &RepairAttempt,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO repair_attempts(
            attempt_id, problem_id, candidate_id, ordinal, started_at_ms,
            record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            attempt.attempt_id.to_string(),
            attempt.problem_id.to_string(),
            attempt.candidate_id.to_string(),
            u64_to_i64(attempt.ordinal)?,
            attempt.started_at_ms,
            checked_json(attempt)?,
            attempt.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_repair_event(
    transaction: &Transaction<'_>,
    event: &RepairProblemEvent,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO repair_problem_events(
            event_id, problem_id, event_kind, state, event_count,
            failed_repairs, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event.event_id.to_string(),
            event.problem_id.to_string(),
            encode_repair_event_kind(event.event_kind),
            encode_repair_state(event.state),
            u64_to_i64(event.event_count)?,
            u64_to_i64(event.failed_repairs)?,
            event.occurred_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn insert_repair_head(
    transaction: &Transaction<'_>,
    head: &RepairProblemHead,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO repair_problem_heads(
            problem_id, state, event_count, failed_repairs, current_attempt_id,
            last_event_id, updated_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            head.problem_id.to_string(),
            encode_repair_state(head.state),
            u64_to_i64(head.event_count)?,
            u64_to_i64(head.failed_repairs)?,
            head.current_attempt_id.map(|value| value.to_string()),
            head.last_event_id.to_string(),
            head.updated_at_ms,
            checked_json(head)?,
            head.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn replace_repair_head(
    transaction: &Transaction<'_>,
    prior: &RepairProblemHead,
    next: &RepairProblemHead,
) -> Result<(), MemoryStoreError> {
    let changed = transaction.execute(
        "UPDATE repair_problem_heads
         SET state = ?2, event_count = ?3, failed_repairs = ?4,
             current_attempt_id = ?5, last_event_id = ?6, updated_at_ms = ?7,
             record_json = ?8, integrity_sha256 = ?9
         WHERE problem_id = ?1 AND event_count = ?10 AND integrity_sha256 = ?11",
        params![
            next.problem_id.to_string(),
            encode_repair_state(next.state),
            u64_to_i64(next.event_count)?,
            u64_to_i64(next.failed_repairs)?,
            next.current_attempt_id.map(|value| value.to_string()),
            next.last_event_id.to_string(),
            next.updated_at_ms,
            checked_json(next)?,
            next.integrity_sha256.as_bytes().as_slice(),
            u64_to_i64(prior.event_count)?,
            prior.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn insert_verification(
    transaction: &Transaction<'_>,
    verification: &CompletionVerification,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO completion_verifications(
            verification_id, candidate_id, audit_id, passed, repair_problem_id,
            verified_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            verification.verification_id.to_string(),
            verification.candidate_id.to_string(),
            verification.audit_id.to_string(),
            verification.passed,
            verification
                .repair_problem_id
                .map(|value| value.to_string()),
            verification.verified_at_ms,
            checked_json(verification)?,
            verification.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_candidate(
    connection: &Connection,
    candidate_id: CompletionCandidateId,
) -> Result<CompletionCandidate, MemoryStoreError> {
    load_candidate_optional(connection, candidate_id)?.ok_or(MemoryStoreError::NotFound)
}

fn load_candidate_optional(
    connection: &Connection,
    candidate_id: CompletionCandidateId,
) -> Result<Option<CompletionCandidate>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_candidates WHERE candidate_id = ?1",
        &candidate_id.to_string(),
        |record: &CompletionCandidate| record.candidate_id == candidate_id,
    )
}

fn load_candidate_by_revision_optional(
    connection: &Connection,
    plan_id: PlanId,
    plan_revision: u64,
    node_id: PlanNodeId,
    node_attempt_count: u32,
    candidate_revision_sha256: Sha256Digest,
) -> Result<Option<CompletionCandidate>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM completion_candidates
             WHERE plan_id = ?1 AND plan_revision = ?2 AND node_id = ?3
               AND node_attempt_count = ?4 AND candidate_revision_sha256 = ?5",
            params![
                plan_id.to_string(),
                u64_to_i64(plan_revision)?,
                node_id.to_string(),
                i64::from(node_attempt_count),
                candidate_revision_sha256.as_bytes().as_slice(),
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &CompletionCandidate| {
                record.plan_id == plan_id
                    && record.plan_revision == plan_revision
                    && record.node_id == node_id
                    && record.node_attempt_count == node_attempt_count
                    && record.candidate_revision_sha256 == candidate_revision_sha256
            })
        })
        .transpose()
}

fn load_audit_request(
    connection: &Connection,
    audit_id: CompletionAuditId,
) -> Result<CompletionAuditRequest, MemoryStoreError> {
    load_audit_request_optional(connection, audit_id)?.ok_or(MemoryStoreError::NotFound)
}

fn load_audit_request_optional(
    connection: &Connection,
    audit_id: CompletionAuditId,
) -> Result<Option<CompletionAuditRequest>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_audit_requests WHERE audit_id = ?1",
        &audit_id.to_string(),
        |record: &CompletionAuditRequest| record.audit_id == audit_id,
    )
}

fn load_audit_request_by_candidate_optional(
    connection: &Connection,
    candidate_id: CompletionCandidateId,
) -> Result<Option<CompletionAuditRequest>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_audit_requests WHERE candidate_id = ?1",
        &candidate_id.to_string(),
        |record: &CompletionAuditRequest| record.candidate_id == candidate_id,
    )
}

fn load_generation_turn(
    connection: &Connection,
    audit_id: CompletionAuditId,
    generation_ordinal: u16,
) -> Result<CompletionAuditGenerationTurn, MemoryStoreError> {
    load_generation_turn_optional(connection, audit_id, generation_ordinal)?
        .ok_or(MemoryStoreError::NotFound)
}

fn load_generation_turn_optional(
    connection: &Connection,
    audit_id: CompletionAuditId,
    generation_ordinal: u16,
) -> Result<Option<CompletionAuditGenerationTurn>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256
             FROM completion_audit_generation_turns
             WHERE audit_id = ?1 AND generation_ordinal = ?2",
            params![audit_id.to_string(), i64::from(generation_ordinal)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &CompletionAuditGenerationTurn| {
                record.audit_id == audit_id && record.generation_ordinal == generation_ordinal
            })
        })
        .transpose()
}

fn load_generation_turns(
    connection: &Connection,
    audit_id: CompletionAuditId,
) -> Result<Vec<CompletionAuditGenerationTurn>, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT record_json, integrity_sha256
         FROM completion_audit_generation_turns
         WHERE audit_id = ?1 ORDER BY generation_ordinal",
    )?;
    let rows = statement.query_map([audit_id.to_string()], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut turns = Vec::new();
    for row in rows {
        let (json, digest) = row?;
        let expected_ordinal =
            u16::try_from(turns.len() + 1).map_err(|_| MemoryStoreError::IntegrityMismatch)?;
        turns.push(decode_record(
            &json,
            &digest,
            |record: &CompletionAuditGenerationTurn| {
                record.audit_id == audit_id && record.generation_ordinal == expected_ordinal
            },
        )?);
    }
    Ok(turns)
}

fn load_audit_result(
    connection: &Connection,
    audit_id: CompletionAuditId,
) -> Result<CompletionAuditResult, MemoryStoreError> {
    load_audit_result_optional(connection, audit_id)?.ok_or(MemoryStoreError::NotFound)
}

fn load_audit_result_optional(
    connection: &Connection,
    audit_id: CompletionAuditId,
) -> Result<Option<CompletionAuditResult>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_audit_results WHERE audit_id = ?1",
        &audit_id.to_string(),
        |record: &CompletionAuditResult| record.audit_id == audit_id,
    )
}

fn load_repair_problem(
    connection: &Connection,
    problem_id: RepairProblemId,
) -> Result<RepairProblem, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM repair_problems WHERE problem_id = ?1",
        &problem_id.to_string(),
        |record: &RepairProblem| record.problem_id == problem_id,
    )?
    .ok_or(MemoryStoreError::NotFound)
}

fn load_repair_problem_by_lineage_optional(
    connection: &Connection,
    goal_id: GoalId,
    lineage: Sha256Digest,
) -> Result<Option<RepairProblem>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM repair_problems
             WHERE goal_id = ?1 AND normalized_lineage_sha256 = ?2",
            params![goal_id.to_string(), lineage.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, digest)| {
            decode_record(&json, &digest, |record: &RepairProblem| {
                record.goal_id == goal_id && record.normalized_lineage_sha256 == lineage
            })
        })
        .transpose()
}

fn load_repair_attempt(
    connection: &Connection,
    attempt_id: RepairAttemptId,
) -> Result<RepairAttempt, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM repair_attempts WHERE attempt_id = ?1",
        &attempt_id.to_string(),
        |record: &RepairAttempt| record.attempt_id == attempt_id,
    )?
    .ok_or(MemoryStoreError::NotFound)
}

fn load_repair_head(
    connection: &Connection,
    problem_id: RepairProblemId,
) -> Result<RepairProblemHead, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM repair_problem_heads WHERE problem_id = ?1",
        &problem_id.to_string(),
        |record: &RepairProblemHead| record.problem_id == problem_id,
    )?
    .ok_or(MemoryStoreError::NotFound)
}

pub(crate) fn load_exhausted_repair_context(
    connection: &Connection,
    problem_id: RepairProblemId,
) -> Result<ExhaustedRepairContext, MemoryStoreError> {
    let problem = load_repair_problem(connection, problem_id)?;
    let head = load_repair_head(connection, problem_id)?;
    let terminal_event = load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM repair_problem_events WHERE event_id = ?1",
        &head.last_event_id.to_string(),
        |record: &RepairProblemEvent| {
            record.event_id == head.last_event_id && record.problem_id == problem_id
        },
    )?
    .ok_or(MemoryStoreError::NotFound)?;
    let terminal_attempt_id = terminal_event
        .attempt_id
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let terminal_attempt = load_repair_attempt(connection, terminal_attempt_id)?;
    let terminal_candidate = load_candidate(connection, terminal_attempt.candidate_id)?;
    if head.state != RepairProblemState::Exhausted
        || head.failed_repairs != LEGACY_REPAIR_ATTEMPT_LIMIT
        || head.current_attempt_id.is_some()
        || terminal_event.event_kind != RepairEventKind::Exhausted
        || terminal_event.state != RepairProblemState::Exhausted
        || terminal_event.failed_repairs != LEGACY_REPAIR_ATTEMPT_LIMIT
        || terminal_event.event_count != head.event_count
        || terminal_event.occurred_at_ms != head.updated_at_ms
        || terminal_attempt.problem_id != problem_id
        || terminal_attempt.ordinal != LEGACY_REPAIR_ATTEMPT_LIMIT
        || terminal_candidate.repair_problem_id != Some(problem_id)
        || terminal_candidate.repair_attempt_id != Some(terminal_attempt_id)
        || terminal_candidate.goal_id != problem.goal_id
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(ExhaustedRepairContext {
        problem,
        head,
        terminal_event,
        terminal_attempt,
        terminal_candidate,
    })
}

fn load_verification_optional(
    connection: &Connection,
    verification_id: CompletionVerificationId,
) -> Result<Option<CompletionVerification>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_verifications WHERE verification_id = ?1",
        &verification_id.to_string(),
        |record: &CompletionVerification| record.verification_id == verification_id,
    )
}

fn load_verification_by_candidate_optional(
    connection: &Connection,
    candidate_id: CompletionCandidateId,
) -> Result<Option<CompletionVerification>, MemoryStoreError> {
    load_record_optional(
        connection,
        "SELECT record_json, integrity_sha256 FROM completion_verifications WHERE candidate_id = ?1",
        &candidate_id.to_string(),
        |record: &CompletionVerification| record.candidate_id == candidate_id,
    )
}

fn load_record_optional<T>(
    connection: &Connection,
    sql: &str,
    identity: &str,
    validate_identity: impl FnOnce(&T) -> bool,
) -> Result<Option<T>, MemoryStoreError>
where
    T: Clone + for<'de> Deserialize<'de> + Serialize + IntegrityField,
{
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(sql, [identity], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    stored
        .map(|(json, digest)| decode_record(&json, &digest, validate_identity))
        .transpose()
}

fn audit_result_matches_settlement(
    result: &CompletionAuditResult,
    settlement: &CompletionAuditSettlement,
) -> bool {
    result.audit_id == settlement.audit_id
        && result.candidate_id == settlement.candidate_id
        && result.disposition == settlement.disposition
        && result.result_sha256 == settlement.result_sha256
        && result.repair_problem_id
            == settlement
                .repair_problem
                .as_ref()
                .map(|problem| problem.problem_id)
        && result.settled_at_ms == settlement.settled_at_ms
}

fn repair_problem_matches_draft(problem: &RepairProblem, draft: &RepairProblemDraft) -> bool {
    problem.problem_id == draft.problem_id
        && problem.goal_id == draft.goal_id
        && problem.normalized_lineage_sha256 == draft.normalized_lineage_sha256
        && problem.kind == draft.kind
        && problem.initial_observation_sha256 == draft.initial_observation_sha256
        && problem.opened_at_ms == draft.opened_at_ms
}

fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

fn valid_relative_path(value: &str) -> bool {
    if value.is_empty() || value.len() > 4096 || value.contains('\0') || value.contains('\\') {
        return false;
    }
    let path = std::path::Path::new(value);
    !path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
}

fn validate_workspace_revision(value: &str) -> Result<(), MemoryStoreError> {
    if value.trim() != value || value.is_empty() || value.len() > 1024 || value.contains('\0') {
        return Err(MemoryStoreError::InvalidInput("workspace revision"));
    }
    Ok(())
}

const fn encode_audit_disposition(value: CompletionAuditDisposition) -> &'static str {
    match value {
        CompletionAuditDisposition::NoIssueFound => "no_issue_found",
        CompletionAuditDisposition::RepairRequired => "repair_required",
        CompletionAuditDisposition::Abort => "abort",
    }
}

const fn encode_repair_kind(value: RepairProblemKind) -> &'static str {
    match value {
        RepairProblemKind::Bug => "bug",
        RepairProblemKind::Syntax => "syntax",
        RepairProblemKind::TypeMismatch => "type_mismatch",
        RepairProblemKind::ApiMismatch => "api_mismatch",
        RepairProblemKind::MissingFunction => "missing_function",
        RepairProblemKind::DisconnectedFunction => "disconnected_function",
        RepairProblemKind::IncompleteRequirement => "incomplete_requirement",
        RepairProblemKind::UnsupportedClaim => "unsupported_claim",
        RepairProblemKind::IntegrationGap => "integration_gap",
        RepairProblemKind::UntestedEdge => "untested_edge",
    }
}

const fn encode_repair_state(value: RepairProblemState) -> &'static str {
    match value {
        RepairProblemState::Open => "open",
        RepairProblemState::Resolved => "resolved",
        RepairProblemState::Aborted => "aborted",
        RepairProblemState::Exhausted => "exhausted",
    }
}

const fn encode_repair_event_kind(value: RepairEventKind) -> &'static str {
    match value {
        RepairEventKind::Observed => "observed",
        RepairEventKind::AttemptStarted => "attempt_started",
        RepairEventKind::AttemptFailed => "attempt_failed",
        RepairEventKind::Resolved => "resolved",
        RepairEventKind::Aborted => "aborted",
        RepairEventKind::Exhausted => "exhausted",
    }
}

fn digest_is_zero(value: Sha256Digest) -> bool {
    value == zero_digest()
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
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
                self.integrity_sha256 = zero_digest();
            }

            fn integrity(&self) -> Sha256Digest {
                self.integrity_sha256
            }
        }
    )+};
}

integrity_field!(
    CompletionCandidate,
    CompletionAuditRequest,
    CompletionAuditGenerationTurn,
    CompletionAuditResult,
    RepairProblem,
    RepairAttempt,
    RepairProblemEvent,
    RepairProblemHead,
    CompletionVerification,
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
    if json.len() > MAX_RECORD_BYTES {
        return Err(MemoryStoreError::InvalidInput("completion record size"));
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

pub(crate) fn audit_completion(
    store: &MemoryStore,
    evidence_store: &EvidenceStore,
) -> Result<CompletionIntegrityCounts, MemoryStoreError> {
    let candidates = audit_candidates(&store.connection, evidence_store)?;
    let audit_requests = audit_requests(&store.connection, evidence_store)?;
    let audit_generation_turns = audit_generation_turns(&store.connection, evidence_store)?;
    let audit_results = audit_results(&store.connection, evidence_store)?;
    let repair_problems = audit_repair_problems(&store.connection, evidence_store)?;
    let repair_attempts = audit_repair_attempts(&store.connection)?;
    let (repair_events, repair_heads) = audit_repair_chains(&store.connection, evidence_store)?;
    let verifications = audit_verifications(&store.connection, evidence_store)?;
    Ok(CompletionIntegrityCounts {
        candidates,
        audit_requests,
        audit_generation_turns,
        audit_results,
        repair_problems,
        repair_attempts,
        repair_events,
        repair_heads,
        verifications,
    })
}

fn audit_candidates(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT candidate_id, record_json, integrity_sha256
         FROM completion_candidates ORDER BY candidate_id",
    )?;
    for (key, json, digest) in &rows {
        let candidate: CompletionCandidate =
            decode_record(json, digest, |record: &CompletionCandidate| {
                key == &record.candidate_id.to_string()
            })?;
        validate_candidate_draft(&candidate_draft(&candidate))?;
        verify_candidate_evidence(&candidate_draft(&candidate), evidence_store)?;
        let plan = load_plan_revision(connection, candidate.plan_id, candidate.plan_revision)?;
        let task_id: String = connection.query_row(
            "SELECT task_id FROM durable_goals WHERE goal_id = ?1",
            [candidate.goal_id.to_string()],
            |row| row.get(0),
        )?;
        if plan.goal_id != candidate.goal_id
            || plan.integrity_sha256 != candidate.plan_integrity_sha256
            || task_id != candidate.task_id.to_string()
            || !plan
                .nodes
                .iter()
                .any(|node| node.node_id == candidate.node_id && node.completion_audit_required)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_requests(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT audit_id, record_json, integrity_sha256
         FROM completion_audit_requests ORDER BY audit_id",
    )?;
    let mut candidates = BTreeSet::new();
    let mut turns = BTreeSet::new();
    for (key, json, digest) in &rows {
        let request: CompletionAuditRequest =
            decode_record(json, digest, |record: &CompletionAuditRequest| {
                key == &record.audit_id.to_string()
            })?;
        evidence_store.verify(request.request_sha256)?;
        let candidate = load_candidate(connection, request.candidate_id)?;
        let turn = load_model_turn_request(connection, request.model_turn_id)?;
        ensure_not_maintenance(connection, request.model_turn_id)?;
        if !candidates.insert(request.candidate_id)
            || !turns.insert(request.model_turn_id)
            || turn.task_id != candidate.task_id
            || turn.plan_id != candidate.plan_id
            || turn.plan_revision != candidate.plan_revision
            || turn.plan_integrity_sha256 != candidate.plan_integrity_sha256
            || turn.model_profile_sha256 != request.model_identity_sha256
            || turn.context_sha256 != request.request_sha256
            || request.requested_at_ms < candidate.frozen_at_ms
            || request.requested_at_ms < turn.queued_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_generation_turns(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT audit_id, generation_ordinal, record_json, integrity_sha256
         FROM completion_audit_generation_turns
         ORDER BY audit_id, generation_ordinal",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })?;
    let mut expected = BTreeMap::<CompletionAuditId, u16>::new();
    let mut model_turns = BTreeSet::new();
    let mut request_ids = BTreeSet::new();
    let mut count = 0_usize;
    for row in rows {
        let (audit_key, ordinal_key, json, digest) = row?;
        let turn: CompletionAuditGenerationTurn =
            decode_record(&json, &digest, |record: &CompletionAuditGenerationTurn| {
                record.audit_id.to_string() == audit_key
                    && i64::from(record.generation_ordinal) == ordinal_key
            })?;
        validate_generation_turn_draft(&CompletionAuditGenerationTurnDraft {
            audit_id: turn.audit_id,
            generation_ordinal: turn.generation_ordinal,
            model_turn_id: turn.model_turn_id,
            request_id: turn.request_id,
            request_sha256: turn.request_sha256,
            turn_kind_sha256: turn.turn_kind_sha256,
            session_before_sha256: turn.session_before_sha256,
            requested_at_ms: turn.requested_at_ms,
        })?;
        let next = expected.entry(turn.audit_id).or_insert(1);
        let audit = load_audit_request(connection, turn.audit_id)?;
        let candidate = load_candidate(connection, audit.candidate_id)?;
        let scheduler_turn = load_model_turn_request(connection, turn.model_turn_id)?;
        ensure_not_maintenance(connection, turn.model_turn_id)?;
        let receipt = evidence_store.verify(turn.request_sha256)?;
        let request: ModelRequest = serde_json::from_slice(&evidence_store.read_verified(
            turn.request_sha256,
            receipt.bytes,
            MAX_RECORD_BYTES as u64,
        )?)?;
        evidence_store.verify(turn.turn_kind_sha256)?;
        evidence_store.verify(turn.session_before_sha256)?;
        let first_request = read_audit_model_request(evidence_store, audit.request_sha256)?;
        let predecessor_id = if turn.generation_ordinal == 1 {
            audit.model_turn_id
        } else {
            load_generation_turn(connection, turn.audit_id, turn.generation_ordinal - 1)?
                .model_turn_id
        };
        let predecessor = load_model_turn_head(connection, predecessor_id)?;
        if turn.generation_ordinal != *next
            || turn.model_turn_id == audit.model_turn_id
            || turn.request_id == first_request.request_id
            || predecessor.status != ModelTurnStatus::Completed
            || predecessor.event_count != 3
            || turn.requested_at_ms < predecessor.updated_at_ms
            || !model_turns.insert(turn.model_turn_id)
            || !request_ids.insert(turn.request_id)
            || request.request_id != turn.request_id
            || scheduler_turn.task_id != candidate.task_id
            || scheduler_turn.plan_id != candidate.plan_id
            || scheduler_turn.plan_revision != candidate.plan_revision
            || scheduler_turn.plan_integrity_sha256 != candidate.plan_integrity_sha256
            || scheduler_turn.model_profile_sha256 != audit.model_identity_sha256
            || scheduler_turn.context_sha256 != turn.request_sha256
            || turn.requested_at_ms < audit.requested_at_ms
            || turn.requested_at_ms < scheduler_turn.queued_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        *next = next.saturating_add(1);
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn audit_results(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT audit_id, record_json, integrity_sha256
         FROM completion_audit_results ORDER BY audit_id",
    )?;
    for (key, json, digest) in &rows {
        let result: CompletionAuditResult =
            decode_record(json, digest, |record: &CompletionAuditResult| {
                key == &record.audit_id.to_string()
            })?;
        evidence_store.verify(result.result_sha256)?;
        let request = load_audit_request(connection, result.audit_id)?;
        if request.candidate_id != result.candidate_id
            || result.settled_at_ms < request.requested_at_ms
            || (result.disposition == CompletionAuditDisposition::RepairRequired)
                != result.repair_problem_id.is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        if let Some(problem_id) = result.repair_problem_id {
            let problem = load_repair_problem(connection, problem_id)?;
            let candidate = load_candidate(connection, result.candidate_id)?;
            if problem.goal_id != candidate.goal_id {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
    }
    Ok(rows.len())
}

fn audit_repair_problems(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT problem_id, record_json, integrity_sha256
         FROM repair_problems ORDER BY problem_id",
    )?;
    let mut lineages = BTreeSet::new();
    for (key, json, digest) in &rows {
        let problem: RepairProblem = decode_record(json, digest, |record: &RepairProblem| {
            key == &record.problem_id.to_string()
        })?;
        evidence_store.verify(problem.initial_observation_sha256)?;
        if !lineages.insert((problem.goal_id, problem.normalized_lineage_sha256)) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_repair_attempts(connection: &Connection) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT attempt_id, record_json, integrity_sha256
         FROM repair_attempts ORDER BY problem_id, ordinal",
    )?;
    let mut ordinals = BTreeSet::new();
    let mut candidates = BTreeSet::new();
    for (key, json, digest) in &rows {
        let attempt: RepairAttempt = decode_record(json, digest, |record: &RepairAttempt| {
            key == &record.attempt_id.to_string()
        })?;
        let candidate = load_candidate(connection, attempt.candidate_id)?;
        let problem = load_repair_problem(connection, attempt.problem_id)?;
        if attempt.ordinal == 0
            || candidate.repair_problem_id != Some(attempt.problem_id)
            || candidate.repair_attempt_id != Some(attempt.attempt_id)
            || candidate.goal_id != problem.goal_id
            || attempt.started_at_ms != candidate.frozen_at_ms
            || !ordinals.insert((attempt.problem_id, attempt.ordinal))
            || !candidates.insert(attempt.candidate_id)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(rows.len())
}

fn audit_repair_chains(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<(usize, usize), MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT event_id, record_json, integrity_sha256
         FROM repair_problem_events ORDER BY event_seq",
    )?;
    let mut chains = std::collections::BTreeMap::<RepairProblemId, Vec<RepairProblemEvent>>::new();
    let mut started_attempts = BTreeSet::new();
    for (key, json, digest) in &rows {
        let event: RepairProblemEvent =
            decode_record(json, digest, |record: &RepairProblemEvent| {
                key == &record.event_id.to_string()
            })?;
        evidence_store.verify(event.evidence_sha256)?;
        if event.event_kind == RepairEventKind::AttemptStarted {
            let attempt_id = event
                .attempt_id
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let attempt = load_repair_attempt(connection, attempt_id)?;
            let candidate = load_candidate(connection, attempt.candidate_id)?;
            if attempt.problem_id != event.problem_id
                || Some(attempt.ordinal) != event.failed_repairs.checked_add(1)
                || attempt.started_at_ms != event.occurred_at_ms
                || candidate.audit_packet_sha256 != event.evidence_sha256
                || !started_attempts.insert(attempt_id)
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        chains.entry(event.problem_id).or_default().push(event);
    }
    let attempt_count: i64 =
        connection.query_row("SELECT COUNT(*) FROM repair_attempts", [], |row| row.get(0))?;
    if usize::try_from(attempt_count).map_err(|_| MemoryStoreError::IntegrityMismatch)?
        != started_attempts.len()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (problem_id, chain) in &chains {
        let _problem = load_repair_problem(connection, *problem_id)?;
        audit_repair_chain(chain)?;
    }
    let heads = keyed_rows(
        connection,
        "SELECT problem_id, record_json, integrity_sha256
         FROM repair_problem_heads ORDER BY problem_id",
    )?;
    for (key, json, digest) in &heads {
        let head: RepairProblemHead = decode_record(json, digest, |record: &RepairProblemHead| {
            key == &record.problem_id.to_string()
        })?;
        let last = chains
            .get(&head.problem_id)
            .and_then(|chain| chain.last())
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        let current = (last.event_kind == RepairEventKind::AttemptStarted)
            .then_some(last.attempt_id)
            .flatten();
        if repair_head_from_event(last, current)? != head {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    if heads.len() != chains.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok((rows.len(), heads.len()))
}

fn audit_repair_chain(chain: &[RepairProblemEvent]) -> Result<(), MemoryStoreError> {
    let Some(first) = chain.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    if first.event_kind != RepairEventKind::Observed
        || first.prior_state.is_some()
        || first.state != RepairProblemState::Open
        || first.event_count != 1
        || first.failed_repairs != 0
        || first.attempt_id.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for pair in chain.windows(2) {
        let prior = &pair[0];
        let next = &pair[1];
        if next.problem_id != prior.problem_id
            || next.prior_state != Some(prior.state)
            || next.event_count != prior.event_count + 1
            || next.occurred_at_ms < prior.occurred_at_ms
            || !legal_repair_event(prior, next)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn legal_repair_event(prior: &RepairProblemEvent, next: &RepairProblemEvent) -> bool {
    if prior.state != RepairProblemState::Open {
        return false;
    }
    match next.event_kind {
        RepairEventKind::AttemptStarted => {
            next.state == RepairProblemState::Open
                && next.failed_repairs == prior.failed_repairs
                && next.attempt_id.is_some()
                && !matches!(prior.event_kind, RepairEventKind::AttemptStarted)
        }
        RepairEventKind::AttemptFailed => {
            prior.event_kind == RepairEventKind::AttemptStarted
                && next.state == RepairProblemState::Open
                && Some(next.failed_repairs) == prior.failed_repairs.checked_add(1)
                && next.attempt_id == prior.attempt_id
        }
        RepairEventKind::Exhausted => {
            prior.event_kind == RepairEventKind::AttemptStarted
                && next.state == RepairProblemState::Exhausted
                && next.failed_repairs == LEGACY_REPAIR_ATTEMPT_LIMIT
                && Some(next.failed_repairs) == prior.failed_repairs.checked_add(1)
                && next.attempt_id == prior.attempt_id
        }
        RepairEventKind::Resolved => {
            prior.event_kind == RepairEventKind::AttemptStarted
                && next.state == RepairProblemState::Resolved
                && next.failed_repairs == prior.failed_repairs
                && next.attempt_id == prior.attempt_id
        }
        RepairEventKind::Aborted => {
            next.state == RepairProblemState::Aborted && next.failed_repairs == prior.failed_repairs
        }
        RepairEventKind::Observed => false,
    }
}

fn audit_verifications(
    connection: &Connection,
    evidence_store: &EvidenceStore,
) -> Result<usize, MemoryStoreError> {
    let rows = keyed_rows(
        connection,
        "SELECT verification_id, record_json, integrity_sha256
         FROM completion_verifications ORDER BY verification_id",
    )?;
    let mut candidates = BTreeSet::new();
    for (key, json, digest) in &rows {
        let verification: CompletionVerification =
            decode_record(json, digest, |record: &CompletionVerification| {
                key == &record.verification_id.to_string()
            })?;
        evidence_store.verify(verification.summary_sha256)?;
        evidence_store.verify(verification.verification_evidence_sha256)?;
        for item in &verification.evidence {
            evidence_store.verify(item.sha256)?;
        }
        let candidate = load_candidate(connection, verification.candidate_id)?;
        let request = load_audit_request(connection, verification.audit_id)?;
        let audit = load_audit_result(connection, verification.audit_id)?;
        if !candidates.insert(verification.candidate_id)
            || request.candidate_id != candidate.candidate_id
            || audit.candidate_id != candidate.candidate_id
            || audit.disposition != CompletionAuditDisposition::NoIssueFound
            || verification.verifier_identity_sha256 != candidate.verifier_identity_sha256
            || verification.verifier_identity_sha256 == request.model_identity_sha256
            || verification.verifier_identity_sha256 == request.runtime_identity_sha256
            || verification.verified_at_ms < audit.settled_at_ms
            || verification.passed == verification.repair_problem_id.is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        if verification.passed {
            let plan = load_plan_revision(connection, candidate.plan_id, candidate.plan_revision)?;
            let definition = plan
                .nodes
                .iter()
                .find(|node| node.node_id == candidate.node_id)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            validate_exact_verifier_evidence(definition, &candidate, &verification.evidence)?;
        } else {
            validate_failed_verifier_evidence(&candidate, &verification.evidence)?;
        }
    }
    Ok(rows.len())
}

fn keyed_rows(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<(String, String, Vec<u8>)>, MemoryStoreError> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn candidate_draft(candidate: &CompletionCandidate) -> CompletionCandidateDraft {
    CompletionCandidateDraft {
        candidate_id: candidate.candidate_id,
        task_id: candidate.task_id,
        goal_id: candidate.goal_id,
        plan_id: candidate.plan_id,
        plan_revision: candidate.plan_revision,
        plan_integrity_sha256: candidate.plan_integrity_sha256,
        node_id: candidate.node_id,
        node_attempt_count: candidate.node_attempt_count,
        workspace_revision: candidate.workspace_revision.clone(),
        candidate_revision_sha256: candidate.candidate_revision_sha256,
        requirements_sha256: candidate.requirements_sha256,
        artifact_manifest_sha256: candidate.artifact_manifest_sha256,
        candidate_material_sha256: candidate.candidate_material_sha256,
        unresolved_observations_sha256: candidate.unresolved_observations_sha256,
        deterministic_checks_sha256: candidate.deterministic_checks_sha256,
        audit_packet_sha256: candidate.audit_packet_sha256,
        verifier_identity_sha256: candidate.verifier_identity_sha256,
        repair_problem_id: candidate.repair_problem_id,
        repair_attempt_id: candidate.repair_attempt_id,
        frozen_at_ms: candidate.frozen_at_ms,
    }
}
