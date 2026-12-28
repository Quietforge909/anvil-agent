use crate::{
    CompletionAuditDisposition, CompletionAuditGenerationTurnDraft,
    CompletionAuditGenerationTurnPreparation, CompletionAuditPreparation, CompletionAuditRequest,
    CompletionAuditRequestDraft, CompletionAuditResult, CompletionAuditSettlement,
    CompletionCandidate, CompletionCandidateDraft, CompletionVerification,
    CompletionVerificationDraft, MemoryStore, ModelTurnDispatch, ModelTurnOutcome,
    ModelTurnPriority, ModelTurnRequestDraft, ModelTurnSettlement, ModelTurnStatus,
    ModelTurnSubmission, PlanNodeStatus, PlanNodeTransition, PlanVerificationEvidence,
    RepairProblemDraft, RepairProblemKind, WorkerLane, coordination::load_plan_revision,
};
use local_ai_controller::{
    CodingPreCompletionAuditPacket, CodingPreCompletionAuditResult, CodingQualificationBoundary,
    CodingQualificationBoundaryKind, CodingQualificationObserver,
    CodingRecoveredPreCompletionAudit, CodingRecoveredPreCompletionAuditRequest,
    CodingSlicedAuditTurnAuthorization, CodingSlicedAuditTurnRequestEvidence,
    validate_pre_completion_audit_result,
};
use local_ai_core::{
    CompletionAuditId, CompletionCandidateId, CompletionVerificationId, ContentPart, EventId,
    FinishReason, GoalId, MessageId, ModelRequest, ModelResponse, ModelRole, ModelTurnId,
    NotificationId, PlanId, PlanNodeId, RepairAttemptId, RepairProblemId, Sha256Digest, TaskId,
    WorkerId, WorkerLeaseId,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MAX_BRIDGE_OBJECT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableCodingVerificationEnvelope {
    schema_version: u16,
    workspace_revision: String,
    observations: Vec<DurableCodingVerificationObservation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableCodingVerificationObservation {
    evidence_id: String,
    verification_key: Option<String>,
    artifact_path: Option<String>,
    sha256: Sha256Digest,
    observed_at_ms: i64,
    passed: bool,
}

/// Exact durable-coordinator pin for one consequential coding node.
#[derive(Clone, Debug)]
pub struct DurableCodingAuditConfig {
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub workspace_revision: String,
    pub worker_id: WorkerId,
    pub lease_id: WorkerLeaseId,
    pub lease_generation: u64,
    pub lane: WorkerLane,
    pub priority: ModelTurnPriority,
    pub verifier_identity_sha256: Sha256Digest,
    pub audit_runtime_identity_sha256: Sha256Digest,
    pub queue_grace_ms: u64,
    pub maximum_runtime_ms: u64,
    /// Exact prior causal problem when this run starts as a repair after a
    /// controller restart. Within one run the observer carries this forward.
    pub repair_problem: Option<RepairProblemDraft>,
}

struct ActiveAuditTurn {
    request_id: MessageId,
    turn_id: ModelTurnId,
    permit_generation: u64,
    permit_transition_count: u64,
}

/// Production bridge from settled coding-controller boundaries into the
/// Stage 6 plan, scheduler, audit, repair, verifier, and completion ledgers.
///
/// The observer acquires the single-model permit and persists the exact audit
/// request before the controller calls inference. It settles the model turn,
/// typed audit, repair lineage, and unchanged verifier from later boundaries.
/// The terminal passing boundary advances the pinned plan node only with the
/// exact verifier projection already accepted by the durable store.
pub struct DurableCodingQualificationObserver<'a, C>
where
    C: FnMut() -> i64,
{
    store: &'a mut MemoryStore,
    evidence_store: &'a EvidenceStore,
    config: DurableCodingAuditConfig,
    now_ms: C,
    audit_request_cursor: usize,
    audit_cursor: usize,
    verification_cursor: usize,
    active_turn: Option<ActiveAuditTurn>,
    pending_replay: Option<(Sha256Digest, Sha256Digest)>,
    active_candidate: Option<CompletionCandidate>,
    active_problem: Option<RepairProblemDraft>,
    last_verification: Option<CompletionVerification>,
}

impl<'a, C> DurableCodingQualificationObserver<'a, C>
where
    C: FnMut() -> i64,
{
    #[must_use]
    pub fn new(
        store: &'a mut MemoryStore,
        evidence_store: &'a EvidenceStore,
        config: DurableCodingAuditConfig,
        now_ms: C,
    ) -> Self {
        let active_problem = config.repair_problem.clone();
        Self {
            store,
            evidence_store,
            config,
            now_ms,
            audit_request_cursor: 0,
            audit_cursor: 0,
            verification_cursor: 0,
            active_turn: None,
            pending_replay: None,
            active_candidate: None,
            active_problem,
            last_verification: None,
        }
    }

    fn now(&mut self) -> Result<i64, String> {
        let now = (self.now_ms)();
        if now < 0 {
            return Err("durable coding audit clock returned a negative time".to_owned());
        }
        Ok(now)
    }

    fn put_json<T: Serialize>(&self, value: &T) -> Result<Sha256Digest, String> {
        let bytes = serde_json::to_vec(value).map_err(bridge_error)?;
        if u64::try_from(bytes.len()).map_err(bridge_error)? > MAX_BRIDGE_OBJECT_BYTES {
            return Err("durable coding audit object exceeded its hard limit".to_owned());
        }
        self.evidence_store
            .put_bytes(&bytes)
            .map(|receipt| receipt.sha256)
            .map_err(bridge_error)
    }

    fn read_json<T: serde::de::DeserializeOwned>(&self, digest: Sha256Digest) -> Result<T, String> {
        let receipt = self.evidence_store.verify(digest).map_err(bridge_error)?;
        let bytes = self
            .evidence_store
            .read_verified(digest, receipt.bytes, MAX_BRIDGE_OBJECT_BYTES)
            .map_err(bridge_error)?;
        serde_json::from_slice(&bytes).map_err(bridge_error)
    }

    #[allow(clippy::too_many_lines)]
    fn retain_audit_request(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), String> {
        if boundary.report.pre_completion_audit_requests.len()
            != self.audit_request_cursor.saturating_add(1)
        {
            return Err("pre-completion audit request cursor is discontinuous".to_owned());
        }
        let request = boundary
            .report
            .pre_completion_audit_requests
            .get(self.audit_request_cursor)
            .ok_or_else(|| "pre-completion audit request is missing".to_owned())?
            .clone();
        let pending_replay = self.pending_replay
            == Some((request.candidate_revision_sha256, request.request_sha256));
        if (self.active_turn.is_some() && !pending_replay)
            || request.packet_sha256 != self.put_json(&request.packet)?
            || request.request_sha256 != self.put_json(&request.request)?
            || request.candidate_revision_sha256
                != request.packet.candidate.candidate_revision_sha256
        {
            return Err("pre-completion audit request identity differs".to_owned());
        }
        let requirements_sha256 = self.put_json(&request.packet.acceptance_criteria)?;
        let artifact_manifest_sha256 =
            self.put_json(&request.packet.candidate.artifact_manifest)?;
        let candidate_material_sha256 =
            self.put_json(&request.packet.candidate.candidate_material)?;
        let unresolved_observations_sha256 =
            self.put_json(&request.packet.candidate.unresolved_observations)?;
        let deterministic_checks_sha256 =
            self.put_json(&request.packet.candidate.deterministic_checks)?;
        let model_identity_sha256 = self.put_json(&boundary.report.model)?;
        let now = self.now()?;

        let existing = self
            .store
            .completion_audit_replay_state(
                self.config.plan_id,
                self.config.plan_revision,
                self.config.node_id,
                self.config.node_attempt_count,
                request.candidate_revision_sha256,
            )
            .map_err(bridge_error)?;
        let (candidate_id, repair_problem_id, repair_attempt_id) = if let Some(state) = existing {
            if (state.request.is_some() && !pending_replay)
                || state.candidate.task_id != self.config.task_id
                || state.candidate.goal_id != self.config.goal_id
                || state.candidate.plan_integrity_sha256 != self.config.plan_integrity_sha256
                || state.candidate.workspace_revision != self.config.workspace_revision
                || state.candidate.requirements_sha256 != requirements_sha256
                || state.candidate.artifact_manifest_sha256 != artifact_manifest_sha256
                || state.candidate.candidate_material_sha256 != candidate_material_sha256
                || state.candidate.unresolved_observations_sha256 != unresolved_observations_sha256
                || state.candidate.deterministic_checks_sha256 != deterministic_checks_sha256
                || state.candidate.audit_packet_sha256 != request.packet_sha256
                || state.candidate.verifier_identity_sha256 != self.config.verifier_identity_sha256
            {
                return Err("existing completion candidate cannot authorize this audit".to_owned());
            }
            if pending_replay {
                let durable_request = state
                    .request
                    .ok_or_else(|| "pending audit replay lacks its durable request".to_owned())?;
                let authority_matches = if let Some(active) = self.active_turn.as_ref() {
                    durable_request.model_turn_id == active.turn_id
                } else if request.packet.sliced_audit_source_sha256.is_some() {
                    let head = self
                        .store
                        .model_turn_head(durable_request.model_turn_id)
                        .map_err(bridge_error)?;
                    head.status == ModelTurnStatus::Completed && head.event_count == 3
                } else {
                    false
                };
                if state.result.is_some()
                    || durable_request.candidate_id != state.candidate.candidate_id
                    || !authority_matches
                    || durable_request.model_identity_sha256 != model_identity_sha256
                    || durable_request.runtime_identity_sha256
                        != self.config.audit_runtime_identity_sha256
                    || durable_request.request_sha256 != request.request_sha256
                {
                    return Err("pending audit replay identity differs".to_owned());
                }
                self.active_candidate = Some(state.candidate);
                self.pending_replay = None;
                self.audit_request_cursor = self.audit_request_cursor.saturating_add(1);
                return Ok(());
            }
            (
                state.candidate.candidate_id,
                state.candidate.repair_problem_id,
                state.candidate.repair_attempt_id,
            )
        } else {
            let repair_problem_id = self.active_problem.as_ref().map(|value| value.problem_id);
            (
                CompletionCandidateId::new(),
                repair_problem_id,
                repair_problem_id.map(|_| RepairAttemptId::new()),
            )
        };

        let turn_id = ModelTurnId::new();
        let queue_grace = i64::try_from(self.config.queue_grace_ms).map_err(bridge_error)?;
        let must_start_by_ms = now
            .checked_add(queue_grace)
            .ok_or_else(|| "audit queue deadline overflowed".to_owned())?;
        let audit_id = CompletionAuditId::new();
        let prepared = self
            .store
            .prepare_completion_audit(
                &CompletionAuditPreparation {
                    candidate: CompletionCandidateDraft {
                        candidate_id,
                        task_id: self.config.task_id,
                        goal_id: self.config.goal_id,
                        plan_id: self.config.plan_id,
                        plan_revision: self.config.plan_revision,
                        plan_integrity_sha256: self.config.plan_integrity_sha256,
                        node_id: self.config.node_id,
                        node_attempt_count: self.config.node_attempt_count,
                        workspace_revision: self.config.workspace_revision.clone(),
                        candidate_revision_sha256: request.candidate_revision_sha256,
                        requirements_sha256,
                        artifact_manifest_sha256,
                        candidate_material_sha256,
                        unresolved_observations_sha256,
                        deterministic_checks_sha256,
                        audit_packet_sha256: request.packet_sha256,
                        verifier_identity_sha256: self.config.verifier_identity_sha256,
                        repair_problem_id,
                        repair_attempt_id,
                        frozen_at_ms: now,
                    },
                    turn: ModelTurnSubmission {
                        event_id: EventId::new(),
                        request: ModelTurnRequestDraft {
                            turn_id,
                            task_id: self.config.task_id,
                            lane: self.config.lane,
                            worker_id: self.config.worker_id,
                            lease_id: self.config.lease_id,
                            lease_generation: self.config.lease_generation,
                            plan_id: self.config.plan_id,
                            plan_revision: self.config.plan_revision,
                            plan_integrity_sha256: self.config.plan_integrity_sha256,
                            checkpoint_id: None,
                            checkpoint_sha256: None,
                            priority: self.config.priority,
                            model_profile_sha256: model_identity_sha256,
                            context_sha256: request.request_sha256,
                            queued_at_ms: now,
                            must_start_by_ms,
                            maximum_runtime_ms: self.config.maximum_runtime_ms,
                        },
                    },
                    request: CompletionAuditRequestDraft {
                        audit_id,
                        candidate_id,
                        model_turn_id: turn_id,
                        model_identity_sha256,
                        runtime_identity_sha256: self.config.audit_runtime_identity_sha256,
                        request_sha256: request.request_sha256,
                        requested_at_ms: now,
                    },
                },
                self.evidence_store,
            )
            .map_err(bridge_error)?;
        let permit = self.store.model_permit_head().map_err(bridge_error)?;
        let dispatch = self
            .store
            .dispatch_model_turn(&ModelTurnDispatch {
                event_id: EventId::new(),
                turn_id,
                expected_permit_generation: permit.as_ref().map_or(0, |value| value.generation),
                expected_permit_transition_count: permit
                    .as_ref()
                    .map_or(0, |value| value.transition_count),
                occurred_at_ms: now,
            })
            .map_err(bridge_error)?;
        self.active_turn = Some(ActiveAuditTurn {
            request_id: request.request.request_id,
            turn_id,
            permit_generation: dispatch.permit.generation,
            permit_transition_count: dispatch.permit.transition_count,
        });
        self.active_candidate = Some(prepared.candidate);
        self.audit_request_cursor = self.audit_request_cursor.saturating_add(1);
        Ok(())
    }

    fn settle_active_audit_turn(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), String> {
        let Some(active) = self.active_turn.as_ref() else {
            return Ok(());
        };
        let response = boundary
            .report
            .responses
            .last()
            .ok_or_else(|| "audit model response is missing".to_owned())?;
        if response.request_id != active.request_id {
            return Err("audit model response request identity differs".to_owned());
        }
        let response_sha256 = self.put_json(response)?;
        self.settle_active_response(response, response_sha256)
    }

    fn settle_active_response(
        &mut self,
        response: &ModelResponse,
        response_sha256: Sha256Digest,
    ) -> Result<(), String> {
        let active = self
            .active_turn
            .take()
            .ok_or_else(|| "sliced audit turn lacks active model authority".to_owned())?;
        if response.request_id != active.request_id || self.put_json(response)? != response_sha256 {
            self.active_turn = Some(active);
            return Err("audit model response identity differs".to_owned());
        }
        let now = self.now()?;
        self.store
            .settle_model_turn(
                &ModelTurnSettlement {
                    event_id: EventId::new(),
                    notification_id: NotificationId::new(),
                    turn_id: active.turn_id,
                    expected_event_count: 2,
                    expected_permit_generation: Some(active.permit_generation),
                    expected_permit_transition_count: Some(active.permit_transition_count),
                    outcome: ModelTurnOutcome::Completed,
                    result_sha256: Some(response_sha256),
                    settlement_evidence_sha256: response_sha256,
                    occurred_at_ms: now,
                    rationale: "bounded completion-audit generation turn settled".to_owned(),
                },
                self.evidence_store,
            )
            .map_err(bridge_error)?;
        Ok(())
    }

    fn dispatch_audit_turn(
        &mut self,
        request_id: MessageId,
        turn_id: ModelTurnId,
    ) -> Result<(), String> {
        if self.active_turn.is_some() {
            return Err("another audit model turn already owns authority".to_owned());
        }
        let now = self.now()?;
        let permit = self.store.model_permit_head().map_err(bridge_error)?;
        let dispatch = self
            .store
            .dispatch_model_turn(&ModelTurnDispatch {
                event_id: EventId::new(),
                turn_id,
                expected_permit_generation: permit.as_ref().map_or(0, |value| value.generation),
                expected_permit_transition_count: permit
                    .as_ref()
                    .map_or(0, |value| value.transition_count),
                occurred_at_ms: now,
            })
            .map_err(bridge_error)?;
        self.active_turn = Some(ActiveAuditTurn {
            request_id,
            turn_id,
            permit_generation: dispatch.permit.generation,
            permit_transition_count: dispatch.permit.transition_count,
        });
        Ok(())
    }

    fn recover_generation_response(
        &self,
        request: &ModelRequest,
        turn_id: ModelTurnId,
    ) -> Result<Option<ModelResponse>, String> {
        let head = self.store.model_turn_head(turn_id).map_err(bridge_error)?;
        match head.status {
            ModelTurnStatus::Completed if head.event_count == 3 => {
                let digest = head
                    .result_sha256
                    .ok_or_else(|| "completed sliced audit turn lacks response".to_owned())?;
                let response: ModelResponse = self.read_json(digest)?;
                if response.request_id != request.request_id {
                    return Err("completed sliced audit response identity differs".to_owned());
                }
                Ok(Some(response))
            }
            ModelTurnStatus::Queued if head.event_count == 1 => Ok(None),
            ModelTurnStatus::Running if head.event_count == 2 => {
                Err("the prior sliced audit turn is running or in doubt".to_owned())
            }
            _ => Err("the prior sliced audit turn is not resumable".to_owned()),
        }
    }

    fn authorize_existing_generation_turn(
        &mut self,
        request: ModelRequest,
        turn_id: ModelTurnId,
    ) -> Result<CodingSlicedAuditTurnAuthorization, String> {
        let head = self.store.model_turn_head(turn_id).map_err(bridge_error)?;
        match head.status {
            ModelTurnStatus::Completed if head.event_count == 3 => {
                let response = self
                    .recover_generation_response(&request, turn_id)?
                    .ok_or_else(|| "completed sliced audit response is missing".to_owned())?;
                Ok(CodingSlicedAuditTurnAuthorization::Recovered {
                    request,
                    response: Box::new(response),
                })
            }
            ModelTurnStatus::Queued if head.event_count == 1 => {
                self.dispatch_audit_turn(request.request_id, turn_id)?;
                Ok(CodingSlicedAuditTurnAuthorization::Execute { request })
            }
            ModelTurnStatus::Running if head.event_count == 2 => {
                if self.active_turn.as_ref().is_some_and(|active| {
                    active.turn_id == turn_id && active.request_id == request.request_id
                }) {
                    Ok(CodingSlicedAuditTurnAuthorization::Execute { request })
                } else {
                    Err("the prior sliced audit turn is running or in doubt".to_owned())
                }
            }
            _ => Err("the prior sliced audit turn is not resumable".to_owned()),
        }
    }

    #[allow(clippy::too_many_lines)] // Candidate, audit, repair, and verification settlement share one transaction-facing boundary.
    fn settle_new_audits(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), String> {
        while self.audit_cursor < boundary.report.pre_completion_audits.len() {
            let audit = boundary.report.pre_completion_audits[self.audit_cursor].clone();
            let state = self
                .store
                .completion_audit_replay_state(
                    self.config.plan_id,
                    self.config.plan_revision,
                    self.config.node_id,
                    self.config.node_attempt_count,
                    audit.packet.candidate.candidate_revision_sha256,
                )
                .map_err(bridge_error)?
                .ok_or_else(|| "audit result has no frozen durable candidate".to_owned())?;
            let request = state
                .request
                .ok_or_else(|| "audit result has no durable request".to_owned())?;
            if request.request_sha256 != audit.request_sha256
                || state.candidate.audit_packet_sha256 != audit.packet_sha256
                || self.put_json(&audit.result)? != audit.result_sha256
            {
                return Err("settled audit identity differs from durable request".to_owned());
            }
            if audit.packet.sliced_audit_source_sha256.is_some() && state.result.is_none() {
                let sliced = boundary
                    .report
                    .sliced_pre_completion_audits
                    .iter()
                    .find(|value| value.packet_sha256 == audit.packet_sha256)
                    .ok_or_else(|| "sliced audit result lacks its session evidence".to_owned())?;
                let durable_turns = self
                    .store
                    .completion_audit_generation_turns(request.audit_id)
                    .map_err(bridge_error)?;
                if sliced.requests.is_empty()
                    || sliced.requests.len() != sliced.turns.len()
                    || durable_turns.len().saturating_add(1) != sliced.requests.len()
                    || !matches!(
                        sliced.requests.last().map(|value| &value.turn),
                        Some(local_ai_controller::CodingSlicedAuditTurnKind::Reconciliation {})
                    )
                {
                    return Err("sliced audit generation evidence is incomplete".to_owned());
                }
                for (ordinal, (requested, settled)) in
                    sliced.requests.iter().zip(&sliced.turns).enumerate()
                {
                    if requested.generation_ordinal
                        != u16::try_from(ordinal).map_err(bridge_error)?
                        || requested.request.request_id != settled.request_id
                        || requested.request_sha256 != settled.request_sha256
                        || requested.turn != settled.turn
                    {
                        return Err("sliced audit generation evidence differs".to_owned());
                    }
                    let turn_id = if ordinal == 0 {
                        request.model_turn_id
                    } else {
                        let durable = &durable_turns[ordinal - 1];
                        if durable.generation_ordinal != requested.generation_ordinal
                            || durable.request_id != requested.request.request_id
                            || durable.request_sha256 != requested.request_sha256
                            || durable.turn_kind_sha256 != requested.turn_kind_sha256
                            || durable.session_before_sha256 != requested.session_before_sha256
                        {
                            return Err("durable sliced audit turn differs".to_owned());
                        }
                        durable.model_turn_id
                    };
                    let head = self.store.model_turn_head(turn_id).map_err(bridge_error)?;
                    if head.status != ModelTurnStatus::Completed || head.event_count != 3 {
                        return Err("sliced audit generation has an unsettled turn".to_owned());
                    }
                }
            }
            if let Some(result) = state.result {
                if result.result_sha256 != audit.result_sha256
                    || result.disposition != audit_disposition(&audit.result)
                {
                    return Err("recovered durable audit result differs".to_owned());
                }
                self.active_problem = result
                    .repair_problem_id
                    .map(|problem_id| self.store.repair_problem(problem_id))
                    .transpose()
                    .map_err(bridge_error)?
                    .map(|problem| repair_problem_draft(&problem));
                self.active_candidate = Some(state.candidate);
                self.audit_cursor = self.audit_cursor.saturating_add(1);
                continue;
            }
            let now = self.now()?;
            let repair_problem = match &audit.result {
                CodingPreCompletionAuditResult::RepairRequired {
                    affected_requirement,
                    ..
                } => {
                    if let Some(problem) = &self.active_problem {
                        Some(problem.clone())
                    } else {
                        let lineage = json!({
                            "kind": "pre_completion_audit_repair_v1",
                            "initial_candidate_revision_sha256": audit.packet.candidate.candidate_revision_sha256,
                            "affected_requirement": affected_requirement,
                        });
                        Some(RepairProblemDraft {
                            problem_id: RepairProblemId::new(),
                            goal_id: self.config.goal_id,
                            normalized_lineage_sha256: self.put_json(&lineage)?,
                            kind: RepairProblemKind::IntegrationGap,
                            initial_observation_sha256: audit.result_sha256,
                            opened_at_ms: now,
                        })
                    }
                }
                _ => None,
            };
            self.store
                .settle_completion_audit(
                    &CompletionAuditSettlement {
                        audit_id: request.audit_id,
                        candidate_id: state.candidate.candidate_id,
                        disposition: audit_disposition(&audit.result),
                        result_sha256: audit.result_sha256,
                        repair_problem: repair_problem.clone(),
                        settled_at_ms: now,
                    },
                    self.evidence_store,
                )
                .map_err(bridge_error)?;
            self.active_problem = repair_problem;
            self.active_candidate = Some(state.candidate);
            self.audit_cursor = self.audit_cursor.saturating_add(1);
        }
        Ok(())
    }

    fn settle_new_verifications(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), String> {
        while self.verification_cursor < boundary.report.completion_verifications.len() {
            let verification =
                boundary.report.completion_verifications[self.verification_cursor].clone();
            let state = self
                .store
                .completion_audit_replay_state(
                    self.config.plan_id,
                    self.config.plan_revision,
                    self.config.node_id,
                    self.config.node_attempt_count,
                    verification.candidate_revision_sha256,
                )
                .map_err(bridge_error)?
                .ok_or_else(|| "completion verifier has no durable candidate".to_owned())?;
            let request = state
                .request
                .ok_or_else(|| "completion verifier has no durable audit request".to_owned())?;
            if state
                .result
                .as_ref()
                .is_none_or(|result| result.disposition != CompletionAuditDisposition::NoIssueFound)
            {
                return Err("completion verifier lacks a durable no-issue audit".to_owned());
            }
            if state.verification.is_some() {
                return Err("candidate revision already has a durable verifier result".to_owned());
            }
            let repair_problem = if verification.passed {
                None
            } else if let Some(problem) = &self.active_problem {
                Some(problem.clone())
            } else if let Some(problem) = boundary.report.repair_problems.last() {
                if self.put_json(&problem.lineage)? != problem.lineage_sha256
                    || self.put_json(&problem.observation)? != problem.observation_sha256
                {
                    return Err("controller repair problem digest differs".to_owned());
                }
                Some(RepairProblemDraft {
                    problem_id: RepairProblemId::new(),
                    goal_id: self.config.goal_id,
                    normalized_lineage_sha256: problem.lineage_sha256,
                    kind: RepairProblemKind::IntegrationGap,
                    initial_observation_sha256: problem.observation_sha256,
                    opened_at_ms: self.now()?,
                })
            } else {
                let lineage = json!({
                    "kind": "independent_completion_verifier_v1",
                    "candidate_revision_sha256": verification.candidate_revision_sha256,
                    "verifier_identity_sha256": self.config.verifier_identity_sha256,
                });
                Some(RepairProblemDraft {
                    problem_id: RepairProblemId::new(),
                    goal_id: self.config.goal_id,
                    normalized_lineage_sha256: self.put_json(&lineage)?,
                    kind: RepairProblemKind::IntegrationGap,
                    initial_observation_sha256: verification.evidence_sha256,
                    opened_at_ms: self.now()?,
                })
            };
            let summary_receipt = self
                .evidence_store
                .put_bytes(verification.summary.as_bytes())
                .map_err(bridge_error)?;
            let evidence_sha256 = self.put_json(&verification.evidence)?;
            if summary_receipt.sha256 != verification.summary_sha256
                || evidence_sha256 != verification.evidence_sha256
            {
                return Err("completion verifier receipt digest differs".to_owned());
            }
            let evidence =
                self.verification_projection(&verification.evidence, verification.passed)?;
            let now = self.now()?;
            let durable = self
                .store
                .record_completion_verification(
                    &CompletionVerificationDraft {
                        verification_id: CompletionVerificationId::new(),
                        candidate_id: state.candidate.candidate_id,
                        audit_id: request.audit_id,
                        verifier_identity_sha256: self.config.verifier_identity_sha256,
                        passed: verification.passed,
                        evidence,
                        summary_sha256: verification.summary_sha256,
                        verification_evidence_sha256: evidence_sha256,
                        repair_problem: repair_problem.clone(),
                        verified_at_ms: now,
                    },
                    self.evidence_store,
                )
                .map_err(bridge_error)?;
            self.active_problem = repair_problem;
            self.active_candidate = Some(state.candidate);
            self.last_verification = Some(durable);
            self.verification_cursor = self.verification_cursor.saturating_add(1);
        }
        Ok(())
    }

    fn recover_completed_audit_result(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        candidate: &CompletionCandidate,
        request: &CompletionAuditRequest,
        model_request: &ModelRequest,
    ) -> Result<CompletionAuditResult, String> {
        let head = self
            .store
            .model_turn_head(request.model_turn_id)
            .map_err(bridge_error)?;
        if head.status != ModelTurnStatus::Completed || head.event_count != 3 {
            return Err("audit model turn is not durably completed".to_owned());
        }
        let response_sha256 = head
            .result_sha256
            .ok_or_else(|| "completed audit turn lacks its response digest".to_owned())?;
        let response: ModelResponse = self.read_json(response_sha256)?;
        if response.request_id != model_request.request_id
            || self.put_json(&response.model)? != request.model_identity_sha256
            || response.finish_reason != FinishReason::Stop
            || response.message.role != ModelRole::Assistant
            || !response.message.tool_calls.is_empty()
            || !response.incomplete_tool_calls.is_empty()
        {
            return Err("completed audit response identity differs".to_owned());
        }
        let mut text = String::new();
        for part in &response.message.content {
            let ContentPart::Text(fragment) = part else {
                return Err("completed audit response is not plain text".to_owned());
            };
            text.push_str(fragment);
            if text.len() > 64 * 1024 {
                return Err("completed audit response exceeded its byte limit".to_owned());
            }
        }
        let recovered_result: CodingPreCompletionAuditResult =
            serde_json::from_str(&text).map_err(bridge_error)?;
        validate_pre_completion_audit_result(&recovered_result)
            .map_err(|error| bridge_error(format!("{error:?}")))?;
        let result_sha256 = self.put_json(&recovered_result)?;
        let now = self.now()?;
        let repair_problem = match &recovered_result {
            CodingPreCompletionAuditResult::RepairRequired {
                affected_requirement,
                ..
            } => {
                if let Some(problem) = &self.active_problem {
                    Some(problem.clone())
                } else {
                    let lineage = json!({
                        "kind": "pre_completion_audit_repair_v1",
                        "initial_candidate_revision_sha256": packet.candidate.candidate_revision_sha256,
                        "affected_requirement": affected_requirement,
                    });
                    Some(RepairProblemDraft {
                        problem_id: RepairProblemId::new(),
                        goal_id: self.config.goal_id,
                        normalized_lineage_sha256: self.put_json(&lineage)?,
                        kind: RepairProblemKind::IntegrationGap,
                        initial_observation_sha256: result_sha256,
                        opened_at_ms: now,
                    })
                }
            }
            _ => None,
        };
        let result = self
            .store
            .settle_completion_audit(
                &CompletionAuditSettlement {
                    audit_id: request.audit_id,
                    candidate_id: candidate.candidate_id,
                    disposition: audit_disposition(&recovered_result),
                    result_sha256,
                    repair_problem: repair_problem.clone(),
                    settled_at_ms: now,
                },
                self.evidence_store,
            )
            .map_err(bridge_error)?;
        self.active_problem = repair_problem;
        Ok(result)
    }

    fn verification_projection(
        &self,
        raw: &Value,
        passed: bool,
    ) -> Result<Vec<PlanVerificationEvidence>, String> {
        let envelope: DurableCodingVerificationEnvelope =
            serde_json::from_value(raw.clone()).map_err(bridge_error)?;
        if envelope.schema_version != 1
            || envelope.workspace_revision != self.config.workspace_revision
            || envelope.observations.is_empty()
        {
            return Err("completion verifier evidence envelope differs".to_owned());
        }
        let plan = load_plan_revision(
            &self.store.connection,
            self.config.plan_id,
            self.config.plan_revision,
        )
        .map_err(bridge_error)?;
        if plan.integrity_sha256 != self.config.plan_integrity_sha256 {
            return Err("coding audit plan integrity changed".to_owned());
        }
        let definition = plan
            .nodes
            .iter()
            .find(|node| node.node_id == self.config.node_id)
            .ok_or_else(|| "coding audit plan node is missing".to_owned())?;
        let expected_keys = definition
            .verification_keys
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let expected_artifacts = definition
            .expected_artifacts
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut observed_keys = BTreeSet::new();
        let mut observed_artifacts = BTreeSet::new();
        let mut evidence_ids = BTreeSet::new();
        let mut projection = Vec::with_capacity(envelope.observations.len());
        for observation in envelope.observations {
            if observation.evidence_id.is_empty()
                || observation.evidence_id.len() > 512
                || observation.observed_at_ms < 0
                || observation.passed != passed
                || observation.sha256 == Sha256Digest::from_bytes([0; 32])
                || !evidence_ids.insert(observation.evidence_id.clone())
                || observation.verification_key.is_some() == observation.artifact_path.is_some()
            {
                return Err("completion verifier observation is invalid".to_owned());
            }
            if let Some(key) = &observation.verification_key
                && (!expected_keys.contains(key) || !observed_keys.insert(key.clone()))
            {
                return Err("completion verifier key set differs".to_owned());
            }
            if let Some(path) = &observation.artifact_path
                && (!expected_artifacts.contains(path) || !observed_artifacts.insert(path.clone()))
            {
                return Err("completion verifier artifact set differs".to_owned());
            }
            self.evidence_store
                .verify(observation.sha256)
                .map_err(bridge_error)?;
            projection.push(PlanVerificationEvidence {
                evidence_id: observation.evidence_id,
                verification_key: observation.verification_key,
                artifact_path: observation.artifact_path,
                sha256: observation.sha256,
                workspace_revision: envelope.workspace_revision.clone(),
                observed_at_ms: observation.observed_at_ms,
                passed: observation.passed,
            });
        }
        if observed_keys != expected_keys || observed_artifacts != expected_artifacts {
            return Err("completion verifier did not cover the exact plan evidence set".to_owned());
        }
        Ok(projection)
    }

    fn complete_passing_node(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), String> {
        if !boundary.report.passed() {
            return Ok(());
        }
        let head = self
            .store
            .plan_node_head(
                self.config.plan_id,
                self.config.plan_revision,
                self.config.node_id,
            )
            .map_err(bridge_error)?;
        if head.status == PlanNodeStatus::Completed {
            return Ok(());
        }
        let verification = self
            .last_verification
            .as_ref()
            .filter(|verification| verification.passed)
            .ok_or_else(|| "terminal pass lacks a durable passing verifier".to_owned())?
            .clone();
        let now = self.now()?;
        self.store
            .transition_plan_node(
                &PlanNodeTransition {
                    event_id: EventId::new(),
                    plan_id: self.config.plan_id,
                    plan_revision: self.config.plan_revision,
                    node_id: self.config.node_id,
                    expected_status: PlanNodeStatus::Verifying,
                    status: PlanNodeStatus::Completed,
                    occurred_at_ms: now,
                    workspace_revision: Some(self.config.workspace_revision.clone()),
                    evidence: verification.evidence,
                    rationale: "coding controller, one-pass audit, and unchanged verifier passed"
                        .to_owned(),
                },
                self.evidence_store,
            )
            .map_err(bridge_error)?;
        Ok(())
    }
}

impl<C> CodingQualificationObserver for DurableCodingQualificationObserver<'_, C>
where
    C: FnMut() -> i64,
{
    #[allow(clippy::too_many_lines)] // Exact restart replay and atomic queue authority stay adjacent.
    fn authorize_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
    ) -> Result<CodingSlicedAuditTurnAuthorization, String> {
        if self.put_json(&turn.request)? != turn.request_sha256
            || self.put_json(&turn.turn)? != turn.turn_kind_sha256
            || self.put_json(&turn.session_before)? != turn.session_before_sha256
            || turn.packet_sha256 == Sha256Digest::from_bytes([0; 32])
        {
            return Err("sliced audit turn checkpoint identity differs".to_owned());
        }
        let state = self
            .store
            .completion_audit_replay_state(
                self.config.plan_id,
                self.config.plan_revision,
                self.config.node_id,
                self.config.node_attempt_count,
                turn.candidate_revision_sha256,
            )
            .map_err(bridge_error)?
            .ok_or_else(|| "sliced audit turn lacks a durable candidate".to_owned())?;
        let audit = state
            .request
            .ok_or_else(|| "sliced audit turn lacks a durable audit request".to_owned())?;
        if state.result.is_some()
            || state.candidate.audit_packet_sha256 != turn.packet_sha256
            || self
                .active_candidate
                .as_ref()
                .is_some_and(|candidate| candidate.candidate_id != state.candidate.candidate_id)
        {
            return Err("sliced audit candidate authority differs".to_owned());
        }
        self.active_candidate = Some(state.candidate.clone());

        if turn.generation_ordinal == 0 {
            let request: ModelRequest = self.read_json(audit.request_sha256)?;
            if request != turn.request {
                return Err("first sliced audit request identity differs".to_owned());
            }
            return self.authorize_existing_generation_turn(request, audit.model_turn_id);
        }

        let durable_turns = self
            .store
            .completion_audit_generation_turns(audit.audit_id)
            .map_err(bridge_error)?;
        let index = usize::from(turn.generation_ordinal - 1);
        if let Some(existing) = durable_turns.get(index) {
            let request: ModelRequest = self.read_json(existing.request_sha256)?;
            if existing.generation_ordinal != turn.generation_ordinal
                || existing.request_sha256 != self.put_json(&request)?
                || existing.request_id != request.request_id
                || existing.turn_kind_sha256 != turn.turn_kind_sha256
                || existing.session_before_sha256 != turn.session_before_sha256
            {
                return Err("recovered sliced audit turn identity differs".to_owned());
            }
            return self.authorize_existing_generation_turn(request, existing.model_turn_id);
        }
        if durable_turns.len() != index || self.active_turn.is_some() {
            return Err("sliced audit generation ordinal is discontinuous".to_owned());
        }
        let request_sha256 = self.put_json(&turn.request)?;
        let now = self.now()?;
        let queue_grace = i64::try_from(self.config.queue_grace_ms).map_err(bridge_error)?;
        let must_start_by_ms = now
            .checked_add(queue_grace)
            .ok_or_else(|| "audit queue deadline overflowed".to_owned())?;
        let model_turn_id = ModelTurnId::new();
        self.store
            .prepare_completion_audit_generation_turn(
                &CompletionAuditGenerationTurnPreparation {
                    generation_turn: CompletionAuditGenerationTurnDraft {
                        audit_id: audit.audit_id,
                        generation_ordinal: turn.generation_ordinal,
                        model_turn_id,
                        request_id: turn.request.request_id,
                        request_sha256,
                        turn_kind_sha256: turn.turn_kind_sha256,
                        session_before_sha256: turn.session_before_sha256,
                        requested_at_ms: now,
                    },
                    turn: ModelTurnSubmission {
                        event_id: EventId::new(),
                        request: ModelTurnRequestDraft {
                            turn_id: model_turn_id,
                            task_id: self.config.task_id,
                            lane: self.config.lane,
                            worker_id: self.config.worker_id,
                            lease_id: self.config.lease_id,
                            lease_generation: self.config.lease_generation,
                            plan_id: self.config.plan_id,
                            plan_revision: self.config.plan_revision,
                            plan_integrity_sha256: self.config.plan_integrity_sha256,
                            checkpoint_id: None,
                            checkpoint_sha256: None,
                            priority: self.config.priority,
                            model_profile_sha256: audit.model_identity_sha256,
                            context_sha256: request_sha256,
                            queued_at_ms: now,
                            must_start_by_ms,
                            maximum_runtime_ms: self.config.maximum_runtime_ms,
                        },
                    },
                },
                self.evidence_store,
            )
            .map_err(bridge_error)?;
        self.dispatch_audit_turn(turn.request.request_id, model_turn_id)?;
        Ok(CodingSlicedAuditTurnAuthorization::Execute {
            request: turn.request.clone(),
        })
    }

    fn settle_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
        response: &ModelResponse,
        response_sha256: Sha256Digest,
    ) -> Result<(), String> {
        if response.request_id != turn.request.request_id {
            return Err("sliced audit response request identity differs".to_owned());
        }
        self.settle_active_response(response, response_sha256)
    }

    fn recover_pre_completion_audit(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAudit>, String> {
        let Some(state) = self
            .store
            .completion_audit_replay_state(
                self.config.plan_id,
                self.config.plan_revision,
                self.config.node_id,
                self.config.node_attempt_count,
                packet.candidate.candidate_revision_sha256,
            )
            .map_err(bridge_error)?
        else {
            return Ok(None);
        };
        let Some(request) = state.request else {
            return Ok(None);
        };
        let model_request: ModelRequest = self.read_json(request.request_sha256)?;
        let recovered_packet: CodingPreCompletionAuditPacket =
            self.read_json(state.candidate.audit_packet_sha256)?;
        if recovered_packet_digest(&recovered_packet)? != packet_sha256
            || recovered_packet != *packet
        {
            return Err("durable audit packet identity differs".to_owned());
        }
        let result = if let Some(result) = state.result {
            result
        } else {
            if packet.sliced_audit_source_sha256.is_some() {
                return Ok(None);
            }
            let head = self
                .store
                .model_turn_head(request.model_turn_id)
                .map_err(bridge_error)?;
            if head.status != ModelTurnStatus::Completed || head.event_count != 3 {
                return Ok(None);
            }
            self.recover_completed_audit_result(packet, &state.candidate, &request, &model_request)?
        };
        let recovered_result: CodingPreCompletionAuditResult =
            self.read_json(result.result_sha256)?;
        if audit_disposition(&recovered_result) != result.disposition {
            return Err("durable audit result disposition differs".to_owned());
        }
        self.active_candidate = Some(state.candidate);
        self.active_problem = result
            .repair_problem_id
            .map(|problem_id| self.store.repair_problem(problem_id))
            .transpose()
            .map_err(bridge_error)?
            .map(|problem| repair_problem_draft(&problem));
        Ok(Some(CodingRecoveredPreCompletionAudit {
            request_id: model_request.request_id,
            request_sha256: request.request_sha256,
            packet_sha256: recovered_packet_digest(&recovered_packet)?,
            result_sha256: result.result_sha256,
            packet: recovered_packet,
            result: recovered_result,
        }))
    }

    fn recover_pending_pre_completion_audit_request(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAuditRequest>, String> {
        let Some(state) = self
            .store
            .completion_audit_replay_state(
                self.config.plan_id,
                self.config.plan_revision,
                self.config.node_id,
                self.config.node_attempt_count,
                packet.candidate.candidate_revision_sha256,
            )
            .map_err(bridge_error)?
        else {
            return Ok(None);
        };
        let Some(request) = state.request else {
            return Ok(None);
        };
        if state.result.is_some() {
            return Ok(None);
        }
        let model_request: ModelRequest = self.read_json(request.request_sha256)?;
        let recovered_packet: CodingPreCompletionAuditPacket =
            self.read_json(state.candidate.audit_packet_sha256)?;
        if recovered_packet_digest(&recovered_packet)? != packet_sha256
            || recovered_packet != *packet
            || request.candidate_id != state.candidate.candidate_id
        {
            return Err("pending audit packet identity differs".to_owned());
        }
        let head = self
            .store
            .model_turn_head(request.model_turn_id)
            .map_err(bridge_error)?;
        match head.status {
            ModelTurnStatus::Queued
                if head.event_count == 1 && head.permit_generation.is_none() =>
            {
                self.dispatch_audit_turn(model_request.request_id, request.model_turn_id)?;
            }
            ModelTurnStatus::Completed
                if packet.sliced_audit_source_sha256.is_some()
                    && head.event_count == 3
                    && head.permit_generation.is_some() => {}
            _ => {
                return Err(
                    "the prior audit generation is running, settled without a typed result, or otherwise in doubt"
                        .to_owned(),
                );
            }
        }
        self.pending_replay = Some((
            packet.candidate.candidate_revision_sha256,
            request.request_sha256,
        ));
        self.active_candidate = Some(state.candidate);
        Ok(Some(CodingRecoveredPreCompletionAuditRequest {
            request_sha256: request.request_sha256,
            packet_sha256,
            candidate_revision_sha256: packet.candidate.candidate_revision_sha256,
            request: model_request,
            packet: recovered_packet,
        }))
    }

    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        if boundary.kind == CodingQualificationBoundaryKind::PreCompletionAuditRequested {
            self.retain_audit_request(boundary)?;
        }
        if boundary.kind == CodingQualificationBoundaryKind::ModelResponseAccepted
            && self.active_turn.is_some()
        {
            self.settle_active_audit_turn(boundary)?;
        }
        self.settle_new_audits(boundary)?;
        self.settle_new_verifications(boundary)?;
        if boundary.kind == CodingQualificationBoundaryKind::Terminal {
            self.complete_passing_node(boundary)?;
        }
        Ok(())
    }
}

fn audit_disposition(result: &CodingPreCompletionAuditResult) -> CompletionAuditDisposition {
    match result {
        CodingPreCompletionAuditResult::NoIssueFound {} => CompletionAuditDisposition::NoIssueFound,
        CodingPreCompletionAuditResult::RepairRequired { .. } => {
            CompletionAuditDisposition::RepairRequired
        }
        CodingPreCompletionAuditResult::Abort { .. } => CompletionAuditDisposition::Abort,
    }
}

fn repair_problem_draft(problem: &crate::RepairProblem) -> RepairProblemDraft {
    RepairProblemDraft {
        problem_id: problem.problem_id,
        goal_id: problem.goal_id,
        normalized_lineage_sha256: problem.normalized_lineage_sha256,
        kind: problem.kind,
        initial_observation_sha256: problem.initial_observation_sha256,
        opened_at_ms: problem.opened_at_ms,
    }
}

fn recovered_packet_digest(
    packet: &CodingPreCompletionAuditPacket,
) -> Result<Sha256Digest, String> {
    serde_json::to_vec(packet)
        .map(|bytes| Sha256Digest::hash(&bytes))
        .map_err(bridge_error)
}

fn bridge_error(error: impl std::fmt::Display) -> String {
    let detail = error.to_string();
    detail.chars().take(1_024).collect()
}
