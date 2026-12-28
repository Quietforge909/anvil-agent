//! Native sliced audit execution uses the retained controller protocol. Its
//! progress is rebuilt from exact bound requests and terminal responses.

use super::super::{
    CumulativeBackgroundContextRequest, CumulativeDirectoryToolControl,
    CumulativeModelTurnQueueIdentity, CumulativeModelTurnSettings, CumulativePlatform,
    CumulativePlatformError, CumulativeStagedCompletionAuditTurn, CumulativeToolCatalog,
    background_authority_boundary, background_context_items, model_turn_intent_sha256,
    stage_compiled_model_turn_parts, validate_initial_model_turn_settings,
};
use super::{CumulativeCompletionAuditApplicationReceipt, opinion_settlement};
use local_ai_controller::{
    CodingPreCompletionAuditPacket, CodingPreCompletionCandidate, CodingSlicedAuditConfig,
    CodingSlicedAuditModelConfig, CodingSlicedAuditResponseApplication,
    CodingSlicedAuditResponseRejectionKind, CodingSlicedAuditSession,
    CodingSlicedAuditSessionStatus, CodingSlicedAuditSource, CodingSlicedAuditTurnKind,
    apply_sliced_audit_response, build_sliced_audit_manifest,
    build_sliced_audit_reconciliation_request, build_sliced_audit_review_request,
    sliced_audit_completion_result,
};
use local_ai_core::{
    CompletionAuditId, ContentPart, MessageId, ModelMessage, ModelRequest, ModelRequestDraft,
    ModelResponse, ModelRole, OwnerId, SessionId, Sha256Digest, WorkbenchId,
};
use local_ai_memory::{
    BoundCompletionAuditPreparationReceipt, CompiledRoleSeparatedContext, ContextItem,
    ContextItemClass, ContextRepresentation, ContextTurnKind, ExactModelRequestTokenCounter,
    MemoryStore, ModelTurnOutcome, ModelTurnStatus, RoleSeparatedContextCompiler,
    RoleSeparatedContextPackRequest, TimeContextInput, WorkerLane, build_time_context,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    AgentCandidateCheckpoint, AgentCandidateSnapshot, AgentFrozenCandidateMaterial,
    ShadowCandidateReceipt,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const INPUT: &str = "native-sliced-audit-input";
const INSTRUCTION: &str = "native-sliced-audit-instruction";
const MAX_WORK_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeSlicedAuditWork {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub source_sha256: Sha256Digest,
    pub initial_shadow_receipt_sha256: Sha256Digest,
    pub candidate_material_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub config: CodingSlicedAuditConfig,
    pub model: CodingSlicedAuditModelConfig,
    pub packet: CodingPreCompletionAuditPacket,
    pub initial_session: CodingSlicedAuditSession,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeSlicedAuditState {
    pub work_evidence_sha256: Sha256Digest,
    pub session: CodingSlicedAuditSession,
    pub applied_turns: u16,
    pub response_corrections: u16,
    pub correction: Option<(u16, CodingSlicedAuditResponseRejectionKind)>,
    pub last_response_sha256: Option<Sha256Digest>,
    pub last_completed_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SlicedInput {
    work_evidence_sha256: Sha256Digest,
    generation_ordinal: u16,
    session_before_sha256: Sha256Digest,
    response_corrections: u16,
    correction: Option<(u16, CodingSlicedAuditResponseRejectionKind)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CumulativeStagedSlicedAuditTurn {
    pub staged: CumulativeStagedCompletionAuditTurn,
    pub input_evidence_sha256: Sha256Digest,
    pub generation_ordinal: u16,
    pub session_before_sha256: Sha256Digest,
    pub turn_kind_sha256: Sha256Digest,
}

fn invalid(detail: impl Into<String>) -> CumulativePlatformError {
    CumulativePlatformError::InvalidCompletionAuditResponse(detail.into())
}

fn protocol(error: impl std::fmt::Debug) -> CumulativePlatformError {
    invalid(format!("sliced audit protocol: {error:?}"))
}

fn put(
    evidence: &EvidenceStore,
    value: &impl Serialize,
) -> Result<Sha256Digest, CumulativePlatformError> {
    Ok(evidence.put_bytes(&serde_json::to_vec(value)?)?.sha256)
}

fn verified_json_sha(
    evidence: &EvidenceStore,
    value: &impl Serialize,
) -> Result<Sha256Digest, CumulativePlatformError> {
    let digest = Sha256Digest::hash(&serde_json::to_vec(value)?);
    evidence.verify(digest)?;
    Ok(digest)
}

fn read<T: serde::de::DeserializeOwned>(
    evidence: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<T, CumulativePlatformError> {
    let receipt = evidence.verify(digest)?;
    Ok(serde_json::from_slice(&evidence.read_verified(
        digest,
        receipt.bytes,
        MAX_WORK_BYTES,
    )?)?)
}

fn work(
    evidence: &EvidenceStore,
    digest: Sha256Digest,
) -> Result<CumulativeSlicedAuditWork, CumulativePlatformError> {
    let work: CumulativeSlicedAuditWork = read(evidence, digest)?;
    let source: CodingSlicedAuditSource = read(evidence, work.source_sha256)?;
    verify_source_material(evidence, &work, &source)?;
    let manifest = build_sliced_audit_manifest(
        &source,
        &work.packet.acceptance_criteria,
        &work.packet.candidate.deterministic_checks,
        &work.packet.candidate.unresolved_observations,
        work.config,
    )
    .map_err(protocol)?;
    if work.version != 1
        || source.sha256().map_err(protocol)? != work.source_sha256
        || work.packet.sliced_audit_source_sha256 != Some(work.source_sha256)
        || work.packet.candidate.candidate_revision_sha256 != source.candidate_revision_sha256
        || work.initial_session.manifest != manifest
        || !work.initial_session.reviews.is_empty()
        || work.initial_session.packet_sha256 != verified_json_sha(evidence, &work.packet)?
        || verified_json_sha(evidence, &work.packet.acceptance_criteria)?
            != work.requirements_sha256
        || verified_json_sha(evidence, &work.packet.candidate.deterministic_checks)?
            != work.deterministic_checks_sha256
        || verified_json_sha(evidence, &work.packet.candidate.unresolved_observations)?
            != work.unresolved_observations_sha256
    {
        return Err(invalid("sliced audit work or source identity differs"));
    }
    work.initial_session
        .validate_resume(work.config)
        .map_err(protocol)?;
    evidence.verify(work.candidate_material_sha256)?;
    Ok(work)
}

fn verify_source_material(
    evidence: &EvidenceStore,
    work: &CumulativeSlicedAuditWork,
    source: &CodingSlicedAuditSource,
) -> Result<(), CumulativePlatformError> {
    let initial: ShadowCandidateReceipt = read(evidence, work.initial_shadow_receipt_sha256)?;
    initial.verify_source_identity().map_err(protocol)?;
    let material: AgentFrozenCandidateMaterial = read(evidence, work.candidate_material_sha256)?;
    let checkpoint: AgentCandidateSnapshot =
        read(evidence, work.packet.completion_proposal_sha256)?;
    if initial.version != 2
        || initial.directories.is_none()
        || material.version != 1
        || initial.candidate_id != material.candidate_id
        || checkpoint.candidate_id != material.candidate_id
        || initial.candidate_revision_sha256 != material.source_snapshot_sha256
        || source.base_revision_sha256 != material.source_snapshot_sha256
        || checkpoint.source_snapshot_sha256 != material.source_snapshot_sha256
        || checkpoint.candidate_revision_sha256 != material.candidate_revision_sha256
        || source.candidate_revision_sha256 != material.candidate_revision_sha256
        || checkpoint.files != material.files
        || checkpoint.directories != material.directories
        || checkpoint.total_bytes != material.total_bytes
        || !source.consequential
        || work.packet.candidate.artifact_manifest != serde_json::to_value(&checkpoint)?
        || work.packet.candidate.candidate_material
            != json!({"candidate_material_sha256":work.candidate_material_sha256})
    {
        return Err(invalid(
            "sliced source does not match frozen material or initial source",
        ));
    }
    let before = initial
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<std::collections::BTreeMap<_, _>>();
    let after = material
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<std::collections::BTreeMap<_, _>>();
    let paths = before
        .keys()
        .chain(after.keys())
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if source.files.len() != paths.len() {
        return Err(invalid("sliced source omits a frozen file"));
    }
    for file in &source.files {
        let old = before.get(file.path.as_str());
        let new = after.get(file.path.as_str());
        if !paths.contains(file.path.as_str())
            || file.prior_path.is_some()
            || file.before_sha256 != old.map(|old| old.content_sha256)
            || file.before_bytes != old.map(|old| old.size_bytes)
            || file.before_mode != old.map(|old| old.candidate_mode)
            || file.after_sha256 != new.map(|new| new.content_sha256)
            || file.after_bytes != new.map(|new| new.size_bytes)
            || file.after_mode != new.map(|new| new.mode)
        {
            return Err(invalid(
                "sliced source file differs from frozen before/after identities",
            ));
        }
        for sha in [file.before_sha256, file.after_sha256]
            .into_iter()
            .flatten()
        {
            evidence.verify(sha)?;
        }
    }
    Ok(())
}

fn initial(work_sha: Sha256Digest, work: &CumulativeSlicedAuditWork) -> CumulativeSlicedAuditState {
    CumulativeSlicedAuditState {
        work_evidence_sha256: work_sha,
        session: work.initial_session.clone(),
        applied_turns: 0,
        response_corrections: 0,
        correction: None,
        last_response_sha256: None,
        last_completed_at_ms: None,
    }
}

fn turn_kind(
    session: &CodingSlicedAuditSession,
) -> Result<CodingSlicedAuditTurnKind, CumulativePlatformError> {
    if let Some(slice) = session.next_slice() {
        Ok(CodingSlicedAuditTurnKind::SliceReview {
            slice_ordinal: slice.ordinal,
            slice_id: slice.slice_id,
        })
    } else if session.status == CodingSlicedAuditSessionStatus::ReadyToReconcile {
        Ok(CodingSlicedAuditTurnKind::Reconciliation {})
    } else {
        Err(invalid(
            "the sliced audit has no next review or reconciliation",
        ))
    }
}

fn model_request(
    work: &CumulativeSlicedAuditWork,
    state: &CumulativeSlicedAuditState,
    request_id: MessageId,
    session_id: SessionId,
) -> Result<ModelRequest, CumulativePlatformError> {
    match turn_kind(&state.session)? {
        CodingSlicedAuditTurnKind::SliceReview { .. } => build_sliced_audit_review_request(
            &work.model,
            &work.packet,
            &state.session,
            request_id,
            session_id,
            state.correction,
        )
        .map_err(protocol),
        CodingSlicedAuditTurnKind::Reconciliation {} => build_sliced_audit_reconciliation_request(
            &work.model,
            &state.session,
            request_id,
            session_id,
            state.correction,
        )
        .map_err(protocol),
    }
}

fn text(message: &ModelMessage, role: ModelRole) -> Result<&str, CumulativePlatformError> {
    if message.role == role
        && message.tool_calls.is_empty()
        && let [ContentPart::Text(text)] = message.content.as_slice()
    {
        return Ok(text);
    }
    Err(invalid("unexpected shared audit packet shape"))
}

fn instruction_item(request: &ModelRequest) -> Result<ContextItem, CumulativePlatformError> {
    let boundary = background_authority_boundary(None);
    let mut sources = boundary.source_ids;
    sources.push("controller:retained-sliced-audit-v1".into());
    Ok(ContextItem::new(
        INSTRUCTION,
        ContextItemClass::ControllerBoundary,
        format!(
            "{}\n{}",
            boundary.content,
            text(&request.messages[0], ModelRole::System)?
        ),
        sources,
    ))
}

fn input_item(
    input: &SlicedInput,
    digest: Sha256Digest,
) -> Result<ContextItem, CumulativePlatformError> {
    Ok(ContextItem::new(
        INPUT,
        // This marker binds the exact audit session and generation being
        // dispatched.  It is protocol state, not optional recall evidence:
        // dropping it makes the retained response impossible to settle even
        // when the complete slice itself fits in the continuation.
        ContextItemClass::ActiveExecutionState,
        serde_json::to_string(input)?,
        vec![format!("sliced-input:{digest}")],
    ))
}

pub(super) fn has_sliced_input(context: &CompiledRoleSeparatedContext) -> bool {
    context.packed.iter().any(|item| item.stable_id == INPUT)
}

fn load_input(
    evidence: &EvidenceStore,
    context: &CompiledRoleSeparatedContext,
) -> Result<(SlicedInput, Sha256Digest), CumulativePlatformError> {
    let markers = context
        .packed
        .iter()
        .filter(|item| item.stable_id == INPUT)
        .collect::<Vec<_>>();
    let [marker] = markers.as_slice() else {
        return Err(invalid("missing unique sliced audit input"));
    };
    let [source] = marker.source_ids.as_slice() else {
        return Err(invalid("missing sliced input reference"));
    };
    let digest: Sha256Digest = serde_json::from_value(json!(
        source
            .strip_prefix("sliced-input:")
            .ok_or_else(|| invalid("invalid sliced input reference"))?
    ))?;
    let input: SlicedInput = read(evidence, digest)?;
    if marker.integrity_sha256 != input_item(&input, digest)?.integrity_sha256 {
        return Err(invalid("sliced input context identity differs"));
    }
    Ok((input, digest))
}

impl CumulativePlatform {
    /// Derive reviewable before/after source from the retained initial shadow
    /// and exact current checkpoint. This performs no model generation.
    #[allow(clippy::too_many_arguments)]
    pub fn create_sliced_completion_audit(
        &self,
        workbench_id: WorkbenchId,
        checkpoint: &AgentCandidateCheckpoint,
        audit_id: CompletionAuditId,
        requirements_sha256: Sha256Digest,
        deterministic_checks_sha256: Sha256Digest,
        unresolved_observations_sha256: Sha256Digest,
        config: CodingSlicedAuditConfig,
        model: CodingSlicedAuditModelConfig,
    ) -> Result<CumulativeSlicedAuditState, CumulativePlatformError> {
        let (source, candidate_material_sha256, initial_shadow_receipt_sha256) =
            self.retain_directory_completion_audit_source(workbench_id, checkpoint)?;
        let source_sha256 = put(&self.evidence, &source)?;
        let packet = CodingPreCompletionAuditPacket {
            schema_version: 1,
            scenario_name: "Main native directory completion".into(),
            acceptance_criteria: read(&self.evidence, requirements_sha256)?,
            completion_proposal_sha256: checkpoint.evidence_sha256,
            candidate: CodingPreCompletionCandidate {
                candidate_revision_sha256: source.candidate_revision_sha256,
                artifact_manifest: serde_json::to_value(&checkpoint.snapshot)?,
                candidate_material: json!({"candidate_material_sha256":candidate_material_sha256}),
                unresolved_observations: read(&self.evidence, unresolved_observations_sha256)?,
                deterministic_checks: read(&self.evidence, deterministic_checks_sha256)?,
            },
            sliced_audit_source_sha256: Some(source_sha256),
            context_route: None,
            bounded_audit_source: None,
        };
        let manifest = build_sliced_audit_manifest(
            &source,
            &packet.acceptance_criteria,
            &packet.candidate.deterministic_checks,
            &packet.candidate.unresolved_observations,
            config,
        )
        .map_err(protocol)?;
        let session = CodingSlicedAuditSession::new(
            MessageId::from_uuid(audit_id.as_uuid()),
            put(&self.evidence, &packet)?,
            manifest,
        )
        .map_err(protocol)?;
        let work = CumulativeSlicedAuditWork {
            version: 1,
            workbench_id,
            source_sha256,
            initial_shadow_receipt_sha256,
            candidate_material_sha256,
            requirements_sha256,
            deterministic_checks_sha256,
            unresolved_observations_sha256,
            config,
            model,
            packet,
            initial_session: session,
        };
        Ok(initial(put(&self.evidence, &work)?, &work))
    }

    pub fn sliced_completion_audit_progress(
        &self,
        audit: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeSlicedAuditState, CumulativePlatformError> {
        self.verify()?;
        progress(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            audit,
        )
    }

    pub fn stage_sliced_completion_audit_turn<C: ExactModelRequestTokenCounter>(
        &mut self,
        context: &CumulativeBackgroundContextRequest,
        state: &CumulativeSlicedAuditState,
        settings: &CumulativeModelTurnSettings,
        identity: CumulativeModelTurnQueueIdentity,
        catalog: &CumulativeToolCatalog,
        counter: &C,
    ) -> Result<CumulativeStagedSlicedAuditTurn, CumulativePlatformError> {
        self.verify()?;
        stage(
            &mut self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            context,
            state,
            settings,
            identity,
            catalog,
            counter,
        )
    }

    pub fn apply_generated_directory_sliced_completion_audit(
        &mut self,
        workbench_id: WorkbenchId,
        audit: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeCompletionAuditApplicationReceipt, CumulativePlatformError> {
        self.verify()?;
        let (opinion, response_evidence_sha256, request) = settlement(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            workbench_id,
            audit,
        )?;
        let settlement = self.settle_directory_task_completion_audit(workbench_id, &request)?;
        Ok(CumulativeCompletionAuditApplicationReceipt {
            opinion,
            response_evidence_sha256,
            settlement,
        })
    }
}

impl CumulativeDirectoryToolControl<'_> {
    pub fn sliced_completion_audit_progress(
        &self,
        audit: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeSlicedAuditState, CumulativePlatformError> {
        progress(self.memory, self.evidence, self.owner_id, audit)
    }

    pub fn stage_sliced_completion_audit_turn<C: ExactModelRequestTokenCounter>(
        &mut self,
        context: &CumulativeBackgroundContextRequest,
        state: &CumulativeSlicedAuditState,
        settings: &CumulativeModelTurnSettings,
        identity: CumulativeModelTurnQueueIdentity,
        catalog: &CumulativeToolCatalog,
        counter: &C,
    ) -> Result<CumulativeStagedSlicedAuditTurn, CumulativePlatformError> {
        stage(
            self.memory,
            self.evidence,
            self.owner_id,
            context,
            state,
            settings,
            identity,
            catalog,
            counter,
        )
    }

    pub fn apply_generated_directory_sliced_completion_audit(
        &mut self,
        workbench_id: WorkbenchId,
        audit: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeCompletionAuditApplicationReceipt, CumulativePlatformError> {
        let (opinion, response_evidence_sha256, request) = settlement(
            self.memory,
            self.evidence,
            self.owner_id,
            workbench_id,
            audit,
        )?;
        let settlement = self.settle_directory_task_completion_audit(workbench_id, &request)?;
        Ok(CumulativeCompletionAuditApplicationReceipt {
            opinion,
            response_evidence_sha256,
            settlement,
        })
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn stage<C: ExactModelRequestTokenCounter>(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    context: &CumulativeBackgroundContextRequest,
    state: &CumulativeSlicedAuditState,
    template: &CumulativeModelTurnSettings,
    identity: CumulativeModelTurnQueueIdentity,
    catalog: &CumulativeToolCatalog,
    counter: &C,
) -> Result<CumulativeStagedSlicedAuditTurn, CumulativePlatformError> {
    let work = work(evidence, state.work_evidence_sha256)?;
    state
        .session
        .validate_resume(work.config)
        .map_err(protocol)?;
    if state.session.manifest != work.initial_session.manifest
        || state.session.audit_id != work.initial_session.audit_id
        || state.session.packet_sha256 != work.initial_session.packet_sha256
        || (state.applied_turns == 0 && *state != initial(state.work_evidence_sha256, &work))
        || !template.selected_tools.is_empty()
        || !template.historical_tool_names.is_empty()
        || template.tool_call_constraint.is_some()
    {
        return Err(invalid("sliced audit staging identity differs"));
    }
    let active = memory.active_goal_plan(context.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let node = active
        .plan
        .nodes
        .iter()
        .find(|node| node.node_id == context.node_id)
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let head = memory.plan_node_head(active.plan.plan_id, active.plan.revision, context.node_id)?;
    let request = model_request(
        &work,
        state,
        identity.request_id,
        SessionId::from_uuid(active.goal.conversation_id.as_uuid()),
    )?;
    let mut settings = template.clone();
    // Bind the caller's declared controls to the frozen work first. The
    // protocol then derives a smaller per-turn cap for review/reconciliation;
    // comparing that derived cap with the declaration rejects valid audits.
    if settings.reasoning_effort != work.model.reasoning_effort
        || settings.max_reasoning_tokens != work.model.max_audit_reasoning_tokens_per_turn
        || settings.sampling != work.model.sampling
    {
        return Err(invalid("sliced audit model controls changed"));
    }
    settings.max_reasoning_tokens = request.max_reasoning_tokens;
    settings
        .output_constraint
        .clone_from(&request.output_constraint);
    validate_initial_model_turn_settings(&settings, catalog)?;
    let input = SlicedInput {
        work_evidence_sha256: state.work_evidence_sha256,
        generation_ordinal: state.applied_turns,
        session_before_sha256: put(evidence, &state.session)?,
        response_corrections: state.response_corrections,
        correction: state.correction,
    };
    let input_sha = put(evidence, &input)?;
    let mut context = context.clone();
    context.continuation = text(&request.messages[1], ModelRole::User)?.into();
    context.continuation_evidence_sha256 =
        evidence.put_bytes(context.continuation.as_bytes())?.sha256;
    context.context_window_tokens = request.context_budget_tokens;
    context.reserved_output_tokens = request.max_output_tokens;
    context.additional_items.clear();
    context.recent_tool_exchanges.clear();
    let time = build_time_context(&TimeContextInput {
        observed_utc_ms: context.observed_utc_ms,
        owner_iana_zone: context.owner_iana_zone.clone(),
        session_started_at_ms: context.session_started_at_ms,
        previous_owner_interaction_at_ms: context.previous_owner_interaction_at_ms,
    })
    .map_err(|_| CumulativePlatformError::InvalidBackgroundContext)?;
    let mut items = background_context_items(&context, &active, node, &head, &time)?;
    items.retain(|item| item.class != ContextItemClass::ControllerBoundary);
    items.push(instruction_item(&request)?);
    items.push(input_item(&input, input_sha)?);
    let exact = |messages: &[ModelMessage]| {
        counter.count_request_tokens(&ModelRequestDraft {
            session_id: request.session_id,
            messages: messages.to_vec(),
            tools: Vec::new(),
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: request.output_constraint.clone(),
            reasoning_effort: request.reasoning_effort,
            max_reasoning_tokens: request.max_reasoning_tokens,
            sampling: request.sampling,
            summary_reserve_tokens: 0,
            max_output_tokens: request.max_output_tokens,
            context_budget_tokens: request.context_budget_tokens,
        })
    };
    let compiled =
        RoleSeparatedContextCompiler::new(exact).compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation,
            delivery_profile: memory.delivery_profile(context.task_id)?.binding(),
            context_window_tokens: context.context_window_tokens,
            reserved_output_tokens: context.reserved_output_tokens,
            items,
        })?;
    if !compiled.packed.iter().any(|item| item.stable_id == INPUT) {
        return Err(invalid("sliced input omitted from context"));
    }
    let intent = model_turn_intent_sha256(
        WorkerLane::Background,
        &(input_sha, identity),
        &settings,
        catalog,
    )?;
    let staged = stage_compiled_model_turn_parts(
        memory,
        evidence,
        owner_id,
        context.task_id,
        context.node_id,
        active.goal.conversation_id,
        None,
        WorkerLane::Background,
        compiled,
        &settings,
        catalog,
        crate::platform::selected_model_tools(catalog, &settings.selected_tools)?,
        intent,
        identity,
    )?;
    Ok(CumulativeStagedSlicedAuditTurn {
        staged,
        input_evidence_sha256: input_sha,
        generation_ordinal: state.applied_turns,
        session_before_sha256: input.session_before_sha256,
        turn_kind_sha256: put(evidence, &turn_kind(&state.session)?)?,
    })
}

#[allow(clippy::too_many_lines)]
fn progress(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    audit: &BoundCompletionAuditPreparationReceipt,
) -> Result<CumulativeSlicedAuditState, CumulativePlatformError> {
    let active = memory.active_goal_plan(audit.candidate.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let replay = memory
        .completion_audit_replay_state(
            audit.candidate.plan_id,
            audit.candidate.plan_revision,
            audit.candidate.node_id,
            audit.candidate.node_attempt_count,
            audit.candidate.candidate_revision_sha256,
        )?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    if replay.candidate != audit.candidate || replay.request.as_ref() != Some(&audit.request) {
        return Err(invalid("sliced audit candidate or request changed"));
    }
    let first = memory
        .bound_model_turn(audit.turn.binding.idempotency_key, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    if first.binding != audit.turn.binding
        || first.request != audit.turn.request
        || first.binding.model_request_sha256 != audit.candidate.audit_packet_sha256
    {
        return Err(invalid("first sliced audit binding changed"));
    }
    let first_context: CompiledRoleSeparatedContext =
        read(evidence, first.binding.compiled_context_evidence_sha256)?;
    let (first_input, _) = load_input(evidence, &first_context)?;
    let work = work(evidence, first_input.work_evidence_sha256)?;
    if work.initial_session.audit_id.as_uuid() != audit.request.audit_id.as_uuid()
        || work.initial_session.manifest.candidate_revision_sha256
            != audit.candidate.candidate_revision_sha256
        || work.candidate_material_sha256 != audit.candidate.candidate_material_sha256
        || work.requirements_sha256 != audit.candidate.requirements_sha256
        || work.deterministic_checks_sha256 != audit.candidate.deterministic_checks_sha256
        || work.unresolved_observations_sha256 != audit.candidate.unresolved_observations_sha256
    {
        return Err(invalid(
            "sliced audit work does not describe the frozen candidate",
        ));
    }
    let mut state = initial(first_input.work_evidence_sha256, &work);
    let generations = memory.completion_audit_generation_turns(audit.request.audit_id)?;
    let turn_ids = std::iter::once(audit.request.model_turn_id)
        .chain(generations.iter().map(|turn| turn.model_turn_id))
        .collect::<Vec<_>>();
    for (index, turn_id) in turn_ids.iter().enumerate() {
        let bound = memory
            .bound_model_turn_by_id(*turn_id, evidence)?
            .ok_or(CumulativePlatformError::InvalidModelTurn)?;
        let request: ModelRequest = read(evidence, bound.binding.model_request_sha256)?;
        let compiled: CompiledRoleSeparatedContext =
            read(evidence, bound.binding.compiled_context_evidence_sha256)?;
        let (input, _) = load_input(evidence, &compiled)?;
        if input.work_evidence_sha256 != state.work_evidence_sha256
            || usize::from(input.generation_ordinal) != index
            || input.session_before_sha256 != verified_json_sha(evidence, &state.session)?
            || input.response_corrections != state.response_corrections
            || input.correction != state.correction
            || !request.tools.is_empty()
            || !request.historical_tool_names.is_empty()
            || request.tool_call_constraint.is_some()
            || bound.binding.conversation.is_some()
            || bound.binding.maintenance.is_some()
            || bound.binding.model_identity_sha256 != audit.request.model_identity_sha256
            || request.session_id != SessionId::from_uuid(active.goal.conversation_id.as_uuid())
        {
            return Err(invalid("sliced audit generation lineage differs"));
        }
        if index > 0 {
            let generation = &generations[index - 1];
            if generation.session_before_sha256 != input.session_before_sha256
                || generation.turn_kind_sha256
                    != verified_json_sha(evidence, &turn_kind(&state.session)?)?
            {
                return Err(invalid("sliced audit generation metadata differs"));
            }
        }
        let expected = model_request(&work, &state, request.request_id, request.session_id)?;
        let history = text(&expected.messages[1], ModelRole::User)?;
        let history_sha = Sha256Digest::hash(history.as_bytes());
        evidence.verify(history_sha)?;
        for expected_item in [
            instruction_item(&expected)?,
            ContextItem::new(
                "background-continuation",
                ContextItemClass::Continuation,
                history,
                vec![format!("continuation-evidence:{history_sha}")],
            )
            .with_semantic_key("task.current_continuation")
            .with_representation(ContextRepresentation::Summary),
        ] {
            if !compiled.packed.iter().any(|item| {
                item.stable_id == expected_item.stable_id
                    && item.integrity_sha256 == expected_item.integrity_sha256
            }) {
                return Err(invalid("exact sliced audit packet was not delivered"));
            }
        }
        if request.output_constraint != expected.output_constraint
            || request.reasoning_effort != expected.reasoning_effort
            || request.max_reasoning_tokens != expected.max_reasoning_tokens
            || request.sampling != expected.sampling
            || request.context_budget_tokens != expected.context_budget_tokens
            || request.max_output_tokens != expected.max_output_tokens
        {
            return Err(invalid("sliced audit request profile differs"));
        }
        if bound.head.status != ModelTurnStatus::Completed {
            if index + 1 != turn_ids.len()
                || !matches!(
                    bound.head.status,
                    ModelTurnStatus::Queued | ModelTurnStatus::Running
                )
            {
                return Err(invalid("sliced audit turn requires execution recovery"));
            }
            return Ok(state);
        }
        let dispatch = memory
            .bound_model_dispatch(*turn_id, evidence)?
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
        let terminal = memory
            .model_turn_terminal_result(dispatch.execution_id, evidence)?
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
        let response_sha = terminal
            .response_evidence_sha256
            .filter(|_| terminal.outcome == ModelTurnOutcome::Completed)
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
        let response: ModelResponse = read(evidence, response_sha)?;
        if response.request_id != request.request_id
            || response.model != read(evidence, audit.request.model_identity_sha256)?
        {
            return Err(invalid("sliced audit response identity differs"));
        }
        match apply_sliced_audit_response(&state.session, work.config, &response)
            .map_err(protocol)?
        {
            CodingSlicedAuditResponseApplication::Accepted { session } => {
                state.session = *session;
                state.correction = None;
            }
            CodingSlicedAuditResponseApplication::Rejected { reason } => {
                state.response_corrections = state.response_corrections.saturating_add(1);
                state.correction = Some((state.response_corrections, reason));
            }
        }
        state.applied_turns = state
            .applied_turns
            .checked_add(1)
            .ok_or_else(|| invalid("audit turn ordinal exhausted"))?;
        state.last_response_sha256 = Some(response_sha);
        state.last_completed_at_ms = Some(terminal.completed_at_ms);
        put(evidence, &state)?;
    }
    Ok(state)
}

fn settlement(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    workbench_id: WorkbenchId,
    audit: &BoundCompletionAuditPreparationReceipt,
) -> Result<
    (
        local_ai_controller::CodingPreCompletionAuditResult,
        Sha256Digest,
        local_ai_tools::AgentWorkflowAuditSettlementRequest,
    ),
    CumulativePlatformError,
> {
    let state = progress(memory, evidence, owner_id, audit)?;
    let work = work(evidence, state.work_evidence_sha256)?;
    if work.workbench_id != workbench_id
        || state.session.status != CodingSlicedAuditSessionStatus::Settled
    {
        return Err(invalid("complete sliced audit reconciliation is required"));
    }
    let opinion = sliced_audit_completion_result(&state.session, work.config).map_err(protocol)?;
    opinion_settlement(
        memory,
        evidence,
        audit,
        opinion,
        state
            .last_response_sha256
            .ok_or(CumulativePlatformError::InvalidModelTurn)?,
        state
            .last_completed_at_ms
            .ok_or(CumulativePlatformError::InvalidModelTurn)?,
    )
}

#[cfg(test)]
mod tests {
    use super::{INPUT, SlicedInput, input_item};
    use local_ai_core::{ModelMessage, Sha256Digest};
    use local_ai_memory::{
        ContextItem, ContextItemClass, ContextTurnKind, DeliveryProfileBinding,
        ModelDeliveryProfile, RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
    };
    use std::convert::Infallible;

    #[test]
    fn sliced_audit_input_survives_focused_optional_context_pruning() {
        let input = SlicedInput {
            work_evidence_sha256: Sha256Digest::hash(b"audit-work"),
            generation_ordinal: 0,
            session_before_sha256: Sha256Digest::hash(b"audit-session"),
            response_corrections: 0,
            correction: None,
        };
        let input_sha = Sha256Digest::hash(
            &serde_json::to_vec(&input).expect("serializable sliced audit input"),
        );
        let trigger = "checkpoint:sliced-audit".to_owned();
        let mut items = vec![
            ContextItem::new(
                "boundary",
                ContextItemClass::ControllerBoundary,
                "controller boundary",
                vec!["policy:sliced-audit".into()],
            ),
            ContextItem::new(
                "time",
                ContextItemClass::TrustedTime,
                "2026-09-27T22:00:00-07:00 America/Phoenix",
                vec![trigger.clone()],
            ),
            ContextItem::new(
                "goal",
                ContextItemClass::ActiveGoal,
                "audit the frozen candidate",
                vec!["goal:sliced-audit".into()],
            ),
            ContextItem::new(
                "step",
                ContextItemClass::ActiveStepInput,
                "review the current source slice",
                vec!["plan:sliced-audit".into()],
            ),
            ContextItem::new(
                "continuation",
                ContextItemClass::Continuation,
                "review this exact audit slice",
                vec![trigger],
            ),
            input_item(&input, input_sha).expect("sliced input marker"),
        ];
        items.push(ContextItem::new(
            "large-optional-evidence",
            ContextItemClass::CurrentEvidence,
            "x".repeat(12_000),
            vec!["evidence:optional".into()],
        ));

        let compiled = RoleSeparatedContextCompiler::new(
            |messages: &[ModelMessage]| -> Result<u32, Infallible> {
                Ok(u32::try_from(
                    serde_json::to_vec(messages)
                        .expect("serializable model messages")
                        .len(),
                )
                .unwrap_or(u32::MAX))
            },
        )
        .compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation,
            delivery_profile: DeliveryProfileBinding {
                profile: ModelDeliveryProfile::FocusedExecution,
                revision: 1,
                head_sha256: Sha256Digest::hash(b"focused-profile"),
            },
            context_window_tokens: 16 * 1024,
            reserved_output_tokens: 1024,
            items,
        })
        .expect("required audit marker fits while optional evidence is pruned");

        assert!(compiled.packed.iter().any(|item| item.stable_id == INPUT));
        assert!(
            compiled
                .omitted_item_ids
                .iter()
                .any(|item| item == "large-optional-evidence")
        );
    }
}
