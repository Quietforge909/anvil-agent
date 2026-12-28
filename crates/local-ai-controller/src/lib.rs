//! Deterministic authorization, execution, and settlement loop.

pub mod coding_campaign;
pub mod coding_evidence;
pub mod coding_qualification;
pub mod compact_plan;
pub mod context_qualification;
pub mod model_qualification;
pub mod repository_snapshot;
pub mod sealed_repository;
pub mod sliced_audit;
pub mod workbench;

use local_ai_core::{
    ActionId, CapabilityGrant, CapabilitySet, CorrelationId, IdempotencyKey, ProducerIdentity,
    RetrySafety, SchemaVersion, SessionId, Sha256Digest,
};
use local_ai_store::{
    ActionPreparation, AppendEvent, AppendOutcome, EvidenceError, EvidenceStore, Ledger,
    LedgerError,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub use coding_campaign::{
    CodingCampaignDefinition, CodingCampaignDefinitionDraft, CodingCampaignError,
    CodingCampaignLedger, CodingCampaignRunRecord, CodingCampaignVerification,
    verify_coding_campaign,
};
pub use coding_evidence::{
    CodingEvidenceError, CodingEvidenceSnapshot, CodingEvidenceVerification,
    CrashSafeCodingEvidence, verify_coding_evidence,
};
pub use coding_qualification::{
    CodingActionMetrics, CodingCompletionVerification, CodingCompletionVerificationEvidence,
    CodingContextCheckpoint, CodingHandoffNoteDisposition, CodingNonProgressSignatureEvidence,
    CodingPreCompletionAuditEvidence, CodingPreCompletionAuditPacket,
    CodingPreCompletionAuditReplay, CodingPreCompletionAuditRequestEvidence,
    CodingPreCompletionAuditResult, CodingPreCompletionCandidate, CodingProgressUpdate,
    CodingQualificationBoundary, CodingQualificationBoundaryKind, CodingQualificationEnvironment,
    CodingQualificationFailure, CodingQualificationObserver, CodingQualificationReport,
    CodingQualificationScenario, CodingQualificationVerdict, CodingRecoveredPreCompletionAudit,
    CodingRecoveredPreCompletionAuditRequest, CodingRepairProblemEvidence,
    CodingRepairProblemObservation, CodingRequestPreflightDisposition,
    CodingRequestPreflightEvidence, CodingSlicedAuditModelConfig,
    CodingSlicedAuditResponseApplication, CodingSlicedAuditResponseRejectionEvidence,
    CodingSlicedAuditResponseRejectionKind, CodingSlicedAuditTurnAuthorization,
    CodingSlicedAuditTurnEvidence, CodingSlicedAuditTurnKind, CodingSlicedAuditTurnRequestEvidence,
    CodingSlicedPreCompletionAuditEvidence, CodingStaleToolRevision, CodingToolConcurrency,
    CodingTrajectoryIntegrityError, CodingTrajectoryMetrics, CodingVerifierStatus,
    apply_sliced_audit_response, build_sliced_audit_reconciliation_request,
    build_sliced_audit_review_request, qualify_coding_environment,
    qualify_coding_environment_with_observer, sliced_audit_completion_result,
    validate_pre_completion_audit_result,
};
pub use compact_plan::{
    COMPACT_PLAN_STEP_ID_PATTERN, CodingHandoffNote, CodingStepDisplayStatus, CompactCodingPlan,
    CompactCodingPlanError, CompactCodingPlanFacts, CompactCodingPlanStep,
    CompactCodingPlanStepDraft, CompactCodingPlanStepView, CompactCodingPlanView,
    CompactPlanActionEffect, CompactPlanArtifactState, CompactPlanCheckObservation,
    CompactPlanPassedCheck, CompactPlanStepPhase, CompactPlanVerification,
    CompactPlanVerificationStatus, CompactPlanWorkerStatus, MAX_CODING_HANDOFF_NOTE_BYTES,
    MAX_COMPACT_PLAN_ARTIFACT_PATH_BYTES, MAX_COMPACT_PLAN_BLOCKER_BYTES,
    MAX_COMPACT_PLAN_CHECK_LABEL_BYTES, MAX_COMPACT_PLAN_EXPECTED_ARTIFACTS,
    MAX_COMPACT_PLAN_NEXT_ACTION_BYTES, MAX_COMPACT_PLAN_OBJECTIVE_BYTES,
    MAX_COMPACT_PLAN_PASSED_CHECKS, MAX_COMPACT_PLAN_STEP_ID_BYTES, MAX_COMPACT_PLAN_STEPS,
    MAX_COMPACT_PLAN_TOOL_ROUTE, MAX_COMPACT_PLAN_VIEW_BYTES, MAX_STRATEGIC_PLAN_STAGES,
    MIN_COMPACT_PLAN_STEPS, StrategicPlanStage, StrategicPlanStageDraft, StrategicPlanStagePhase,
    StrategicPlanView,
};
pub use context_qualification::{
    CONTEXT_FIXTURE_VERSION, ContextProbeFailure, ContextProbeKind, ContextProbeReport,
    ContextProbeSpec, ContextProbeVerdict, ContextQualificationReport,
    ContextQualificationScenario, ContextQualificationVerdict, GeneratedContextFixture,
    generate_context_fixture, qualify_context, ruler_context_scenario_v1,
};
pub use local_ai_core::ModelAdapter;
pub use model_qualification::{
    ModelQualificationFailure, ModelQualificationLimits, ModelQualificationReport,
    ModelQualificationScenario, ModelQualificationVerdict, VirtualToolStep,
    qualify_model_with_virtual_tools, sealed_lookup_scenario_v1,
};
pub use repository_snapshot::{
    RepositoryArtifact, RepositorySnapshot, RepositorySnapshotError, RepositorySnapshotLimits,
    SnapshotContentError, SnapshotVerificationError,
};
pub use sealed_repository::{
    CandidateVerification, CandidateVerifier, REPOSITORY_EDIT_BATCH_TOOL, REPOSITORY_EDIT_TOOL,
    REPOSITORY_LIST_TOOL, REPOSITORY_READ_TOOL, REPOSITORY_REPLACE_TOOL, REPOSITORY_TEST_TOOL,
    REPOSITORY_TRANSACTION_TOOL, SealedRepositoryBuildError, SealedRepositoryCallError,
    SealedRepositoryEnvironment, SealedRepositoryExecutionError, SealedRepositoryFile,
    SealedRepositoryLimits, SealedRepositoryTextEdit, SealedRepositoryTransaction,
    SealedRepositoryTransactionOperation, SealedRepositoryTransactionProposal,
    SealedRepositoryTransactionProposalOperation,
};
pub use sliced_audit::{
    CodingAuditContextRequest, CodingAuditDependencyExcerpt, CodingAuditFinding,
    CodingAuditFindingCategory, CodingAuditFindingProposal, CodingAuditFindingReviewProposal,
    CodingAuditFindingSeverity, CodingAuditLanguage, CodingAuditOverlap,
    CodingAuditOverlapRelation, CodingAuditParserIdentity, CodingAuditReviewEvidence,
    CodingAuditSlice, CodingAuditSliceReview, CodingAuditSliceReviewProposal,
    CodingAuditSourceFile, CodingAuditSourceSpan, CodingSlicedAuditConfig, CodingSlicedAuditError,
    CodingSlicedAuditManifest, CodingSlicedAuditReconciliation,
    CodingSlicedAuditReconciliationProposal, CodingSlicedAuditSession,
    CodingSlicedAuditSessionStatus, CodingSlicedAuditSource, build_sliced_audit_manifest,
};
pub use workbench::{
    AdmittedValidationPlan, CodingChangeProfile, CodingContextRoute, CodingContextRoutePolicy,
    CodingEpisodeDisposition, FailureRelation, ModelPortfolioRole, ModelRoleAdmission,
    ModelRoleRegistry, PersistentWorkbench, ProjectValidationProposal, ProposedValidationCheck,
    SourceBoundLogicLedger, SourceBoundLogicNote, ValidationCheckKind, ValidationRequirement,
    WorkbenchAuditDisposition, WorkbenchDefinition, WorkbenchDefinitionDraft, WorkbenchError,
    WorkbenchEvidenceClass, WorkbenchEvidenceQueryResult, WorkbenchEvidenceRef,
    WorkbenchFailureObservation, WorkbenchFailureObservationDraft, WorkbenchModelFailure,
    WorkbenchModelView, WorkbenchPromotionPin, WorkbenchQualificationPin, WorkbenchRouteReplan,
    WorkbenchStatus, WorkbenchSubmissionPin, admit_validation_plan, classify_coding_episode,
    select_coding_context_route,
};

pub trait Clock {
    fn now_ms(&self) -> i64;
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposal {
    pub action_id: ActionId,
    pub session_id: SessionId,
    pub correlation_id: CorrelationId,
    pub idempotency_key: IdempotencyKey,
    pub retry_safety: RetrySafety,
    pub action_kind: String,
    pub required_grant: CapabilityGrant,
    pub input: Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Passed,
    Failed,
    Denied,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionObservation {
    pub action_id: ActionId,
    pub status: ActionStatus,
    pub summary: String,
    pub output: Value,
    pub evidence_sha256: Option<Sha256Digest>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetainedObservationReceipt {
    version: u32,
    sha256: Sha256Digest,
    bytes: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetainedActionObservation {
    action_id: ActionId,
    retained_observation: RetainedObservationReceipt,
}

impl ActionObservation {
    /// Decode an old inline settlement or verify and restore a large retained
    /// observation. The complete result remains available to live consumers
    /// and replay without copying it into a size-limited ledger event.
    ///
    /// # Errors
    ///
    /// Returns [`ControllerError`] for invalid JSON, a missing evidence store,
    /// an unsupported reference, corrupt evidence, or a changed action ID.
    pub fn from_ledger_payload(
        payload: Value,
        evidence: Option<&EvidenceStore>,
    ) -> Result<Self, ControllerError> {
        if payload.get("retained_observation").is_none() {
            return Ok(serde_json::from_value(payload)?);
        }
        let retained: RetainedActionObservation = serde_json::from_value(payload)?;
        if retained.retained_observation.version != 1 {
            return Err(ControllerError::InvalidObservationReference);
        }
        let evidence = evidence.ok_or(ControllerError::ObservationEvidenceUnavailable)?;
        let bytes = evidence.read_verified(
            retained.retained_observation.sha256,
            retained.retained_observation.bytes,
            evidence.max_object_bytes(),
        )?;
        let observation: Self = serde_json::from_slice(&bytes)?;
        if observation.action_id != retained.action_id {
            return Err(ControllerError::ObservationActionMismatch);
        }
        Ok(observation)
    }
}

pub trait ToolExecutor {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Execute an already-authorized action proposal.
    ///
    /// # Errors
    ///
    /// Returns the executor's error when the action cannot be completed and
    /// observed according to its tool contract.
    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error>;
}

/// Tool-specific inspection used to settle an interrupted non-idempotent
/// action without executing its effect again.
///
/// Implementations receive only the immutable proposal retained before the
/// original execution. They must inspect authoritative external state and
/// return an evidence-bearing observation. Model output and derived summaries
/// are not reconciliation evidence.
pub trait ActionReconciler {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Inspect the external state of one exact interrupted action.
    ///
    /// # Errors
    ///
    /// Returns an implementation error when the action's effect cannot be
    /// determined safely. An ambiguous result must be an error, not a guessed
    /// observation.
    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettledAction {
    pub observation: ActionObservation,
    pub append_outcome: AppendOutcome,
    pub executor_was_called: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciledAction {
    pub observation: ActionObservation,
    pub append_outcome: AppendOutcome,
    pub reconciler_was_called: bool,
}

pub struct Controller {
    ledger: Ledger,
    grants: CapabilitySet,
    producer: ProducerIdentity,
    observation_evidence: Option<EvidenceStore>,
}

impl Controller {
    #[must_use]
    pub fn new(ledger: Ledger, grants: CapabilitySet, producer: ProducerIdentity) -> Self {
        Self {
            ledger,
            grants,
            producer,
            observation_evidence: None,
        }
    }

    /// Use the existing evidence store for observations that exceed the
    /// ledger event bound. Small and historical settlements remain inline.
    #[must_use]
    pub fn with_observation_evidence(mut self, evidence: EvidenceStore) -> Self {
        self.observation_evidence = Some(evidence);
        self
    }

    fn settle_observation(
        &mut self,
        action_id: ActionId,
        observation: &ActionObservation,
        mut event: AppendEvent,
    ) -> Result<AppendOutcome, ControllerError> {
        match self.ledger.settle_action(action_id, &event) {
            Err(LedgerError::EventTooLarge { .. }) if self.observation_evidence.is_some() => {
                let evidence = self
                    .observation_evidence
                    .as_ref()
                    .ok_or(ControllerError::ObservationEvidenceUnavailable)?;
                // The cumulative executor already retains these exact bytes;
                // content addressing reuses that object rather than adding a
                // second copy. Publish before atomically linking the ledger.
                let receipt = evidence.put_bytes(&serde_json::to_vec(observation)?)?;
                event.payload = serde_json::to_value(RetainedActionObservation {
                    action_id,
                    retained_observation: RetainedObservationReceipt {
                        version: 1,
                        sha256: receipt.sha256,
                        bytes: receipt.bytes,
                    },
                })?;
                Ok(self.ledger.settle_action(action_id, &event)?)
            }
            result => Ok(result?),
        }
    }

    /// Authorize, execute, observe, and atomically settle one proposed action.
    ///
    /// # Errors
    ///
    /// Returns [`ControllerError`] when the proposal or observation is invalid,
    /// execution fails, recovery is required, or durable settlement fails.
    pub fn run<E: ToolExecutor>(
        &mut self,
        proposal: &ActionProposal,
        executor: &mut E,
        occurred_at_ms: i64,
    ) -> Result<SettledAction, ControllerError> {
        validate_action_kind(&proposal.action_kind)?;
        let request = serde_json::to_value(proposal)?;
        let request_bytes = serde_json::to_vec(&request)?;
        let request_sha256 = Sha256Digest::hash(&request_bytes);
        match self.ledger.prepare_action_with_request(
            proposal.action_id,
            proposal.idempotency_key,
            request_sha256,
            proposal.retry_safety,
            occurred_at_ms,
            &request,
        )? {
            ActionPreparation::Ready => {}
            ActionPreparation::Settled { event_seq } => {
                let stored = self
                    .ledger
                    .get(event_seq)?
                    .ok_or(ControllerError::SettledEventMissing { event_seq })?;
                let observation = ActionObservation::from_ledger_payload(
                    stored.payload,
                    self.observation_evidence.as_ref(),
                )?;
                if observation.action_id != proposal.action_id {
                    return Err(ControllerError::ObservationActionMismatch);
                }
                return Ok(SettledAction {
                    observation,
                    append_outcome: AppendOutcome::Replayed { event_seq },
                    executor_was_called: false,
                });
            }
            ActionPreparation::RecoveryRequired {
                retry_safety,
                attempt_count,
            } => {
                return Err(ControllerError::RecoveryRequired {
                    action_id: proposal.action_id,
                    retry_safety,
                    attempt_count,
                });
            }
        }
        let (observation, executor_was_called) = if self.grants.permits(&proposal.required_grant) {
            self.ledger
                .mark_action_running(proposal.action_id, occurred_at_ms)?;
            (
                executor
                    .execute(proposal)
                    .map_err(|error| ControllerError::Executor(Box::new(error)))?,
                true,
            )
        } else {
            (
                ActionObservation {
                    action_id: proposal.action_id,
                    status: ActionStatus::Denied,
                    summary: "required capability was not granted".to_owned(),
                    output: serde_json::json!({
                        "capability": proposal.required_grant.name.as_str(),
                        "scope": proposal.required_grant.scope,
                    }),
                    evidence_sha256: None,
                },
                false,
            )
        };
        if observation.action_id != proposal.action_id {
            return Err(ControllerError::ObservationActionMismatch);
        }

        let payload = serde_json::to_value(&observation)?;
        let event = AppendEvent {
            event_id: local_ai_core::EventId::new(),
            session_id: proposal.session_id,
            correlation_id: proposal.correlation_id,
            event_kind: "action.settled".to_owned(),
            schema: SchemaVersion::V1_0,
            occurred_at_ms,
            producer: self.producer.clone(),
            payload,
            evidence_sha256: observation.evidence_sha256,
            idempotency_key: proposal.idempotency_key,
            request_sha256,
        };
        let append_outcome = self.settle_observation(proposal.action_id, &observation, event)?;
        Ok(SettledAction {
            observation,
            append_outcome,
            executor_was_called,
        })
    }

    #[must_use]
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Explicitly prepare a retry-safe interrupted action for another attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ControllerError`] when the durable ledger rejects recovery or
    /// cannot perform the transition.
    pub fn recover_idempotent_action(
        &mut self,
        action_id: ActionId,
    ) -> Result<(), ControllerError> {
        self.ledger.recover_action(action_id)?;
        Ok(())
    }

    /// Settle one interrupted non-idempotent action from exact tool-specific
    /// reconciliation evidence without re-executing the original effect.
    ///
    /// An already settled action is replayed without invoking the reconciler.
    /// Otherwise the ledger must prove that the action is running, uses the
    /// `requires_reconciliation` contract, and has an immutable retained
    /// request. The reconciler's observation is atomically bound to that
    /// request's original idempotency key and digest.
    ///
    /// # Errors
    ///
    /// Returns [`ControllerError`] when retained state is invalid, the action
    /// is not eligible for reconciliation, external state is ambiguous, the
    /// observation refers to another action, or settlement fails.
    pub fn reconcile_action<R: ActionReconciler>(
        &mut self,
        action_id: ActionId,
        reconciler: &mut R,
        occurred_at_ms: i64,
    ) -> Result<ReconciledAction, ControllerError> {
        if let Some(stored) = self.ledger.settled_action_event(action_id)? {
            if stored.event_kind != "action.reconciled" {
                return Err(ControllerError::ActionWasNotReconciled { action_id });
            }
            let observation = ActionObservation::from_ledger_payload(
                stored.payload,
                self.observation_evidence.as_ref(),
            )?;
            if observation.action_id != action_id {
                return Err(ControllerError::ObservationActionMismatch);
            }
            return Ok(ReconciledAction {
                observation,
                append_outcome: AppendOutcome::Replayed {
                    event_seq: stored.event_seq,
                },
                reconciler_was_called: false,
            });
        }

        let retained = self.ledger.running_reconciliation_request(action_id)?;
        let proposal: ActionProposal = serde_json::from_value(retained.request)?;
        if proposal.action_id != action_id {
            return Err(ControllerError::RetainedActionMismatch { action_id });
        }
        if proposal.retry_safety != RetrySafety::RequiresReconciliation {
            return Err(ControllerError::RetainedRetrySafetyMismatch { action_id });
        }
        validate_action_kind(&proposal.action_kind)?;
        let observation = reconciler
            .reconcile(&proposal)
            .map_err(|error| ControllerError::Reconciler(Box::new(error)))?;
        if observation.action_id != action_id {
            return Err(ControllerError::ObservationActionMismatch);
        }
        if observation.status == ActionStatus::Denied {
            return Err(ControllerError::InvalidReconciliationStatus);
        }
        if observation.evidence_sha256.is_none() {
            return Err(ControllerError::ReconciliationEvidenceMissing);
        }
        let payload = serde_json::to_value(&observation)?;
        let event = AppendEvent {
            event_id: local_ai_core::EventId::new(),
            session_id: proposal.session_id,
            correlation_id: proposal.correlation_id,
            event_kind: "action.reconciled".to_owned(),
            schema: SchemaVersion::V1_0,
            occurred_at_ms,
            producer: self.producer.clone(),
            payload,
            evidence_sha256: observation.evidence_sha256,
            idempotency_key: proposal.idempotency_key,
            request_sha256: retained.request_sha256,
        };
        let append_outcome = self.settle_observation(action_id, &observation, event)?;
        Ok(ReconciledAction {
            observation,
            append_outcome,
            reconciler_was_called: true,
        })
    }
}

fn validate_action_kind(value: &str) -> Result<(), ControllerError> {
    if value.is_empty()
        || value.len() > 128
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    {
        return Err(ControllerError::InvalidActionKind);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum ControllerError {
    #[error("retained action observation has an unsupported reference version")]
    InvalidObservationReference,
    #[error("retained action observation requires its original evidence store")]
    ObservationEvidenceUnavailable,
    #[error("retained action observation evidence failed: {0}")]
    ObservationEvidence(#[from] EvidenceError),
    #[error("action kind is not canonical")]
    InvalidActionKind,
    #[error("executor returned an observation for another action")]
    ObservationActionMismatch,
    #[error("executor failed: {0}")]
    Executor(Box<dyn std::error::Error + Send + Sync>),
    #[error("action reconciler failed: {0}")]
    Reconciler(Box<dyn std::error::Error + Send + Sync>),
    #[error("retained request for action {action_id} refers to another action")]
    RetainedActionMismatch { action_id: ActionId },
    #[error("retained request for action {action_id} has the wrong retry contract")]
    RetainedRetrySafetyMismatch { action_id: ActionId },
    #[error("a reconciled running action cannot be settled as denied")]
    InvalidReconciliationStatus,
    #[error("a reconciled action must retain independent evidence")]
    ReconciliationEvidenceMissing,
    #[error("settled action {action_id} was not settled through reconciliation")]
    ActionWasNotReconciled { action_id: ActionId },
    #[error(
        "action {action_id} has an unsettled attempt ({attempt_count}, {retry_safety:?}); recovery is required"
    )]
    RecoveryRequired {
        action_id: ActionId,
        retry_safety: RetrySafety,
        attempt_count: u64,
    },
    #[error("settled event {event_seq} is missing")]
    SettledEventMissing { event_seq: i64 },
    #[error("settlement ledger failed: {0}")]
    Ledger(#[from] LedgerError),
    #[error("settlement JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        ActionObservation, ActionProposal, ActionReconciler, ActionStatus, Controller, ToolExecutor,
    };
    use local_ai_core::{
        ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
        GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
        RetrySafety, SessionId, Sha256Digest,
    };
    use local_ai_store::{EvidenceStore, Ledger, LedgerError};
    use std::convert::Infallible;
    use std::path::PathBuf;
    use tempfile::tempdir;

    struct CountingExecutor {
        calls: usize,
    }

    struct FailingExecutor {
        calls: usize,
    }

    struct EffectThenFailExecutor {
        calls: usize,
        effect_path: PathBuf,
    }

    struct ExactFileReconciler {
        calls: usize,
        effect_path: PathBuf,
        wrong_action_id: bool,
        retain_evidence: bool,
    }

    impl ToolExecutor for CountingExecutor {
        type Error = Infallible;

        fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
            self.calls += 1;
            Ok(ActionObservation {
                action_id: proposal.action_id,
                status: ActionStatus::Passed,
                summary: "fixture passed".to_owned(),
                output: serde_json::json!({"calls": self.calls}),
                evidence_sha256: None,
            })
        }
    }

    impl ToolExecutor for FailingExecutor {
        type Error = std::io::Error;

        fn execute(
            &mut self,
            _proposal: &ActionProposal,
        ) -> Result<ActionObservation, Self::Error> {
            self.calls += 1;
            Err(std::io::Error::other("fixture executor interrupted"))
        }
    }

    impl ToolExecutor for EffectThenFailExecutor {
        type Error = std::io::Error;

        fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
            self.calls += 1;
            let content = proposal.input["content"]
                .as_str()
                .ok_or_else(|| std::io::Error::other("missing exact content"))?;
            std::fs::write(&self.effect_path, content.as_bytes())?;
            Err(std::io::Error::other(
                "forced interruption after externally visible effect",
            ))
        }
    }

    impl ActionReconciler for ExactFileReconciler {
        type Error = std::io::Error;

        fn reconcile(
            &mut self,
            proposal: &ActionProposal,
        ) -> Result<ActionObservation, Self::Error> {
            self.calls += 1;
            let expected = proposal.input["content"]
                .as_str()
                .ok_or_else(|| std::io::Error::other("missing retained content"))?;
            let actual = std::fs::read(&self.effect_path)?;
            if actual != expected.as_bytes() {
                return Err(std::io::Error::other("external postimage is ambiguous"));
            }
            Ok(ActionObservation {
                action_id: if self.wrong_action_id {
                    ActionId::new()
                } else {
                    proposal.action_id
                },
                status: ActionStatus::Passed,
                summary: "exact external postimage reconciled".to_owned(),
                output: serde_json::json!({
                    "postimage_sha256": Sha256Digest::hash(&actual),
                }),
                evidence_sha256: self.retain_evidence.then(|| Sha256Digest::hash(&actual)),
            })
        }
    }

    fn proposal(scope: ResourceScope) -> ActionProposal {
        ActionProposal {
            action_id: ActionId::new(),
            session_id: SessionId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::Idempotent,
            action_kind: "file.write".to_owned(),
            required_grant: CapabilityGrant {
                name: CapabilityName::parse("file.write").expect("valid capability"),
                scope,
                budget: GrantBudget::default(),
            },
            input: serde_json::json!({"content": "fixture"}),
        }
    }

    fn controller(grants: CapabilitySet) -> (tempfile::TempDir, Controller) {
        let directory = tempdir().expect("temporary directory");
        let ledger = Ledger::open(directory.path().join("ledger.db"), 1).expect("open ledger");
        let controller = Controller::new(ledger, grants, producer());
        (directory, controller)
    }

    fn producer() -> ProducerIdentity {
        ProducerIdentity {
            adapter: "controller-test".to_owned(),
            implementation_version: "1".to_owned(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        }
    }

    struct LargeObservationReconciler {
        calls: usize,
    }

    impl ActionReconciler for LargeObservationReconciler {
        type Error = Infallible;

        fn reconcile(
            &mut self,
            proposal: &ActionProposal,
        ) -> Result<ActionObservation, Self::Error> {
            self.calls += 1;
            Ok(ActionObservation {
                action_id: proposal.action_id,
                status: ActionStatus::Passed,
                summary: "large retained reconciliation".into(),
                output: serde_json::json!({"text":"x".repeat(2*1024*1024)}),
                evidence_sha256: Some(Sha256Digest::hash(b"independent reconciliation evidence")),
            })
        }
    }

    #[test]
    fn large_reconciliation_reopens_exactly_without_reexecuting_or_reconciling() {
        let directory = tempdir().unwrap();
        let ledger_path = directory.path().join("ledger.db");
        let evidence_path = directory.path().join("evidence");
        let mut action = proposal(ResourceScope::Exact(
            ResourceId::parse("workspace:project/file").unwrap(),
        ));
        action.retry_safety = RetrySafety::RequiresReconciliation;
        let mut controller = Controller::new(
            Ledger::open(&ledger_path, 1).unwrap(),
            CapabilitySet::new([action.required_grant.clone()]),
            producer(),
        )
        .with_observation_evidence(
            EvidenceStore::open_with_limit(&evidence_path, 4 * 1024 * 1024).unwrap(),
        );
        let mut failed = FailingExecutor { calls: 0 };
        assert!(controller.run(&action, &mut failed, 10).is_err());
        let mut reconciler = LargeObservationReconciler { calls: 0 };
        let settlement = controller
            .reconcile_action(action.action_id, &mut reconciler, 11)
            .unwrap();
        let event = controller
            .ledger()
            .settled_action_event(action.action_id)
            .unwrap()
            .unwrap();
        assert!(serde_json::to_vec(&event.payload).unwrap().len() < 1024);
        assert_eq!(
            event.evidence_sha256,
            settlement.observation.evidence_sha256
        );
        assert!(matches!(
            ActionObservation::from_ledger_payload(event.payload.clone(), None),
            Err(super::ControllerError::ObservationEvidenceUnavailable)
        ));
        let store = EvidenceStore::open_with_limit(&evidence_path, 4 * 1024 * 1024).unwrap();
        let mut invalid = event.payload.clone();
        invalid["retained_observation"]["version"] = serde_json::json!(2);
        assert!(matches!(
            ActionObservation::from_ledger_payload(invalid, Some(&store)),
            Err(super::ControllerError::InvalidObservationReference)
        ));
        let mut mismatched = event.payload.clone();
        mismatched["action_id"] = serde_json::to_value(ActionId::new()).unwrap();
        assert!(matches!(
            ActionObservation::from_ledger_payload(mismatched, Some(&store)),
            Err(super::ControllerError::ObservationActionMismatch)
        ));
        let too_small = EvidenceStore::open_with_limit(&evidence_path, 1024).unwrap();
        assert!(matches!(
            ActionObservation::from_ledger_payload(event.payload, Some(&too_small)),
            Err(super::ControllerError::ObservationEvidence(_))
        ));
        drop(controller);
        let mut reopened = Controller::new(
            Ledger::open(&ledger_path, 12).unwrap(),
            CapabilitySet::new([action.required_grant.clone()]),
            producer(),
        )
        .with_observation_evidence(store);
        let replay = reopened
            .reconcile_action(action.action_id, &mut reconciler, 13)
            .unwrap();
        assert!(!replay.reconciler_was_called);
        assert_eq!(replay.observation, settlement.observation);
        let replay = reopened.run(&action, &mut failed, 14).unwrap();
        assert!(!replay.executor_was_called);
        assert_eq!(replay.observation, settlement.observation);
        assert_eq!(reconciler.calls, 1);
        assert_eq!(failed.calls, 1);
    }

    #[test]
    fn denied_action_is_settled_without_calling_executor() {
        let (_directory, mut controller) = controller(CapabilitySet::default());
        let action = proposal(ResourceScope::Exact(
            ResourceId::parse("workspace:project/file").expect("resource"),
        ));
        let mut executor = CountingExecutor { calls: 0 };
        let settled = controller
            .run(&action, &mut executor, 10)
            .expect("settle denial");
        assert_eq!(settled.observation.status, ActionStatus::Denied);
        assert!(!settled.executor_was_called);
        assert_eq!(executor.calls, 0);
        assert!(controller.ledger().get(1).expect("read event").is_some());
    }

    #[test]
    fn granted_action_executes_and_replay_does_not_duplicate_event() {
        let root = ResourceId::parse("workspace:project").expect("resource");
        let grant = CapabilityGrant {
            name: CapabilityName::parse("file.write").expect("capability"),
            scope: ResourceScope::Subtree(root),
            budget: GrantBudget::default(),
        };
        let (_directory, mut controller) = controller(CapabilitySet::new([grant]));
        let action = proposal(ResourceScope::Exact(
            ResourceId::parse("workspace:project/file").expect("resource"),
        ));
        let mut executor = CountingExecutor { calls: 0 };
        let first = controller
            .run(&action, &mut executor, 10)
            .expect("settle action");
        let replay = controller
            .run(&action, &mut executor, 10)
            .expect("replay action");
        assert_eq!(first.observation.status, ActionStatus::Passed);
        assert_eq!(replay.append_outcome.event_seq(), 1);
        assert!(!replay.executor_was_called);
        assert_eq!(executor.calls, 1);
        let retained = controller
            .ledger()
            .action_request(action.action_id)
            .expect("read retained action request")
            .expect("retained action request exists");
        assert_eq!(
            retained.request,
            serde_json::to_value(&action).expect("serialize expected action")
        );
        let settled_event = controller
            .ledger()
            .settled_action_event(action.action_id)
            .expect("read settled action")
            .expect("settled action exists");
        assert_eq!(settled_event.event_kind, "action.settled");
        let mut reconciler = ExactFileReconciler {
            calls: 0,
            effect_path: PathBuf::from("/nonexistent/already-settled-effect"),
            wrong_action_id: false,
            retain_evidence: true,
        };
        assert!(matches!(
            controller.reconcile_action(action.action_id, &mut reconciler, 11),
            Err(super::ControllerError::ActionWasNotReconciled { .. })
        ));
        assert_eq!(reconciler.calls, 0);
    }

    #[test]
    fn interrupted_executor_is_not_silently_retried() {
        let root = ResourceId::parse("workspace:project").expect("resource");
        let grant = CapabilityGrant {
            name: CapabilityName::parse("file.write").expect("capability"),
            scope: ResourceScope::Subtree(root),
            budget: GrantBudget::default(),
        };
        let (_directory, mut controller) = controller(CapabilitySet::new([grant]));
        let action = proposal(ResourceScope::Exact(
            ResourceId::parse("workspace:project/file").expect("resource"),
        ));
        let mut executor = FailingExecutor { calls: 0 };
        assert!(controller.run(&action, &mut executor, 10).is_err());
        assert!(matches!(
            controller.run(&action, &mut executor, 11),
            Err(super::ControllerError::RecoveryRequired { .. })
        ));
        assert_eq!(executor.calls, 1);

        let mut wrong_recovery = ExactFileReconciler {
            calls: 0,
            effect_path: PathBuf::from("/nonexistent/reconciliation-effect"),
            wrong_action_id: false,
            retain_evidence: true,
        };
        assert!(matches!(
            controller.reconcile_action(action.action_id, &mut wrong_recovery, 12),
            Err(super::ControllerError::Ledger(
                LedgerError::ActionDoesNotRequireReconciliation { .. }
            ))
        ));
        assert_eq!(wrong_recovery.calls, 0);

        controller
            .recover_idempotent_action(action.action_id)
            .expect("explicitly recover idempotent action");
        assert!(controller.run(&action, &mut executor, 12).is_err());
        assert_eq!(executor.calls, 2);
    }

    #[test]
    fn interrupted_non_idempotent_effect_reconciles_once_after_reopen() {
        let root = ResourceId::parse("workspace:project").expect("resource");
        let grant = CapabilityGrant {
            name: CapabilityName::parse("file.write").expect("capability"),
            scope: ResourceScope::Subtree(root),
            budget: GrantBudget::default(),
        };
        let (directory, mut controller) = controller(CapabilitySet::new([grant.clone()]));
        let ledger_path = directory.path().join("ledger.db");
        let effect_path = directory.path().join("external-effect.txt");
        let mut action = proposal(ResourceScope::Exact(
            ResourceId::parse("workspace:project/file").expect("resource"),
        ));
        action.retry_safety = RetrySafety::RequiresReconciliation;
        let mut executor = EffectThenFailExecutor {
            calls: 0,
            effect_path: effect_path.clone(),
        };
        assert!(matches!(
            controller.run(&action, &mut executor, 10),
            Err(super::ControllerError::Executor(_))
        ));
        assert_eq!(executor.calls, 1);
        assert_eq!(
            std::fs::read(&effect_path).expect("read externally visible effect"),
            b"fixture"
        );
        drop(controller);

        let ledger = Ledger::open(&ledger_path, 11).expect("reopen interrupted ledger");
        let mut controller = Controller::new(ledger, CapabilitySet::new([grant]), producer());
        let mut replay_executor = CountingExecutor { calls: 0 };
        assert!(matches!(
            controller.run(&action, &mut replay_executor, 12),
            Err(super::ControllerError::RecoveryRequired {
                retry_safety: RetrySafety::RequiresReconciliation,
                attempt_count: 1,
                ..
            })
        ));
        assert_eq!(replay_executor.calls, 0);

        let mut mismatched = ExactFileReconciler {
            calls: 0,
            effect_path: effect_path.clone(),
            wrong_action_id: true,
            retain_evidence: true,
        };
        assert!(matches!(
            controller.reconcile_action(action.action_id, &mut mismatched, 13),
            Err(super::ControllerError::ObservationActionMismatch)
        ));
        assert_eq!(mismatched.calls, 1);

        let mut no_evidence = ExactFileReconciler {
            calls: 0,
            effect_path: effect_path.clone(),
            wrong_action_id: false,
            retain_evidence: false,
        };
        assert!(matches!(
            controller.reconcile_action(action.action_id, &mut no_evidence, 14),
            Err(super::ControllerError::ReconciliationEvidenceMissing)
        ));
        assert_eq!(no_evidence.calls, 1);

        let mut reconciler = ExactFileReconciler {
            calls: 0,
            effect_path,
            wrong_action_id: false,
            retain_evidence: true,
        };
        let settlement = controller
            .reconcile_action(action.action_id, &mut reconciler, 15)
            .expect("settle exact reconciled action");
        assert!(settlement.reconciler_was_called);
        assert_eq!(settlement.observation.status, ActionStatus::Passed);
        assert_eq!(reconciler.calls, 1);
        let retained = controller
            .ledger()
            .settled_action_event(action.action_id)
            .expect("read reconciled settlement")
            .expect("reconciled event exists");
        assert_eq!(retained.event_kind, "action.reconciled");
        assert_eq!(
            retained.evidence_sha256,
            settlement.observation.evidence_sha256
        );

        let replay = controller
            .reconcile_action(action.action_id, &mut reconciler, 16)
            .expect("replay reconciled settlement");
        assert!(!replay.reconciler_was_called);
        assert_eq!(reconciler.calls, 1);
        assert_eq!(replay.observation, settlement.observation);

        let settled_replay = controller
            .run(&action, &mut replay_executor, 17)
            .expect("normal action replay observes reconciliation settlement");
        assert!(!settled_replay.executor_was_called);
        assert_eq!(replay_executor.calls, 0);
        assert_eq!(settled_replay.observation, settlement.observation);
    }
}
