//! Recovery of the immutable input for Main's native completion audit.

use super::{
    BoundCompletionAuditPreparationReceipt, CompiledRoleSeparatedContext,
    CumulativeDirectoryToolControl, CumulativePlatform, CumulativePlatformError,
    CumulativeQueuedModelTurnReceipt, CumulativeStagedCompletionAuditTurn, CumulativeToolCatalog,
    CumulativeToolCatalogPolicy, CumulativeToolCatalogReceipt, EvidenceStore, MemoryStore,
    ModelIdentity, ModelRequest, OwnerId, WorkerLane, read_evidence_json,
};
use local_ai_controller::{CodingPreCompletionAuditResult, validate_pre_completion_audit_result};
use local_ai_core::{
    ContentPart, EventId, FinishReason, ModelOutputConstraint, ModelResponse, ModelRole,
    RepairProblemId, Sha256Digest,
};
use local_ai_memory::{
    BoundCompletionAuditGenerationTurnPreparation,
    BoundCompletionAuditGenerationTurnPreparationReceipt, CompletionAuditDisposition,
    CompletionAuditSettlement, ModelTurnOutcome, ModelTurnStatus, RepairProblemDraft,
    RepairProblemKind,
};
use local_ai_tools::{AgentWorkflowAuditSettlementReceipt, AgentWorkflowAuditSettlementRequest};
use serde::{Deserialize, Serialize};

#[path = "cumulative_completion/sliced.rs"]
mod sliced;
pub use sliced::{
    CumulativeSlicedAuditState, CumulativeSlicedAuditWork, CumulativeStagedSlicedAuditTurn,
};

/// A parsed audit opinion and the durable transition it actually caused.
/// Independent verification is still required after `NoIssueFound`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CumulativeCompletionAuditApplicationReceipt {
    pub opinion: CodingPreCompletionAuditResult,
    pub response_evidence_sha256: Sha256Digest,
    pub settlement: AgentWorkflowAuditSettlementReceipt,
}

pub fn completion_audit_output_constraint() -> Result<ModelOutputConstraint, CumulativePlatformError>
{
    Ok(ModelOutputConstraint {
        json_schema: serde_json::to_value(schemars::schema_for!(CodingPreCompletionAuditResult))?,
    })
}

impl CumulativeDirectoryToolControl<'_> {
    pub fn prepare_directory_task_completion_audit_generation_turn(
        &mut self,
        workbench_id: local_ai_core::WorkbenchId,
        audit: &BoundCompletionAuditPreparationReceipt,
        preparation: &BoundCompletionAuditGenerationTurnPreparation,
        catalog: &CumulativeToolCatalog,
    ) -> Result<BoundCompletionAuditGenerationTurnPreparationReceipt, CumulativePlatformError> {
        super::validate_bound_audit_turn_catalog(
            self.evidence,
            &preparation.input_binding,
            preparation.generation.generation_turn.requested_at_ms,
            catalog,
        )?;
        Ok(self
            .agent_workflows
            .prepare_directory_bound_completion_audit_generation_turn(
                self.memory,
                self.evidence,
                self.shadow_workspaces,
                self.workspace_grants,
                workbench_id,
                audit,
                preparation,
            )?)
    }

    /// Parse the already-retained generation and apply its typed opinion. The
    /// model cannot supply scheduler, candidate, repair or transition identities.
    pub fn apply_generated_directory_completion_audit(
        &mut self,
        workbench_id: local_ai_core::WorkbenchId,
        prepared: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeCompletionAuditApplicationReceipt, CumulativePlatformError> {
        let (opinion, response_evidence_sha256, request) =
            generated_audit_settlement(self.memory, self.evidence, self.owner_id, prepared)?;
        let settlement = self.settle_directory_task_completion_audit(workbench_id, &request)?;
        Ok(CumulativeCompletionAuditApplicationReceipt {
            opinion,
            response_evidence_sha256,
            settlement,
        })
    }
}

impl CumulativePlatform {
    pub fn retain_directory_completion_audit_source(
        &self,
        workbench_id: local_ai_core::WorkbenchId,
        checkpoint: &local_ai_tools::AgentCandidateCheckpoint,
    ) -> Result<
        (
            local_ai_controller::CodingSlicedAuditSource,
            Sha256Digest,
            Sha256Digest,
        ),
        CumulativePlatformError,
    > {
        self.verify()?;
        Ok(self
            .agent_workflows
            .retain_directory_completion_audit_source(
                &self.memory,
                &self.evidence,
                &self.shadow_workspaces,
                &self.workspace_grants,
                workbench_id,
                checkpoint,
            )?)
    }

    /// Recover the exact current head of a later slice without creating a
    /// second audit or changing its historical input/catalog evidence.
    pub fn recover_completion_audit_generation_model_turn(
        &self,
        staged: &CumulativeStagedCompletionAuditTurn,
        audit: &BoundCompletionAuditPreparationReceipt,
        generation: &BoundCompletionAuditGenerationTurnPreparationReceipt,
        catalog: &CumulativeToolCatalog,
        model: &ModelIdentity,
    ) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
        self.verify()?;
        recover_completion_audit_generation_turn_parts(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            staged,
            audit,
            generation,
            catalog,
            model,
        )
    }

    pub fn prepare_directory_task_completion_audit_generation_turn(
        &mut self,
        workbench_id: local_ai_core::WorkbenchId,
        audit: &BoundCompletionAuditPreparationReceipt,
        preparation: &BoundCompletionAuditGenerationTurnPreparation,
        catalog: &CumulativeToolCatalog,
    ) -> Result<BoundCompletionAuditGenerationTurnPreparationReceipt, CumulativePlatformError> {
        self.verify()?;
        super::validate_bound_audit_turn_catalog(
            &self.evidence,
            &preparation.input_binding,
            preparation.generation.generation_turn.requested_at_ms,
            catalog,
        )?;
        Ok(self
            .agent_workflows
            .prepare_directory_bound_completion_audit_generation_turn(
                &mut self.memory,
                &self.evidence,
                &self.shadow_workspaces,
                &self.workspace_grants,
                workbench_id,
                audit,
                preparation,
            )?)
    }

    pub fn apply_generated_directory_completion_audit(
        &mut self,
        workbench_id: local_ai_core::WorkbenchId,
        prepared: &BoundCompletionAuditPreparationReceipt,
    ) -> Result<CumulativeCompletionAuditApplicationReceipt, CumulativePlatformError> {
        self.verify()?;
        let (opinion, response_evidence_sha256, request) = generated_audit_settlement(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            prepared,
        )?;
        let settlement = self.settle_directory_task_completion_audit(workbench_id, &request)?;
        Ok(CumulativeCompletionAuditApplicationReceipt {
            opinion,
            response_evidence_sha256,
            settlement,
        })
    }
    /// Resolve an unsettled, tool-free completion audit without queueing or
    /// dispatching another turn. The returned scheduler head is current; the
    /// candidate, request, model and original catalog binding stay immutable.
    pub fn recover_completion_audit_model_turn(
        &self,
        staged: &CumulativeStagedCompletionAuditTurn,
        prepared: &BoundCompletionAuditPreparationReceipt,
        catalog: &CumulativeToolCatalog,
        model: &ModelIdentity,
    ) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
        self.verify()?;
        recover_completion_audit_turn_parts(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            staged,
            prepared,
            catalog,
            model,
        )
    }
}

#[allow(clippy::too_many_lines)]
fn generated_audit_settlement(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    prepared: &BoundCompletionAuditPreparationReceipt,
) -> Result<
    (
        CodingPreCompletionAuditResult,
        Sha256Digest,
        AgentWorkflowAuditSettlementRequest,
    ),
    CumulativePlatformError,
> {
    let active = memory.active_goal_plan(prepared.candidate.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let replay = memory
        .completion_audit_replay_state(
            prepared.candidate.plan_id,
            prepared.candidate.plan_revision,
            prepared.candidate.node_id,
            prepared.candidate.node_attempt_count,
            prepared.candidate.candidate_revision_sha256,
        )?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let bound = memory
        .bound_model_turn(prepared.turn.binding.idempotency_key, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let compiled: CompiledRoleSeparatedContext =
        read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
    if replay.candidate != prepared.candidate
        || replay.request.as_ref() != Some(&prepared.request)
        || bound.binding != prepared.turn.binding
        || bound.request != prepared.turn.request
        || bound.head.status != ModelTurnStatus::Completed
        || bound.binding.turn_id != prepared.request.model_turn_id
        || bound.binding.model_request_sha256 != prepared.request.request_sha256
        || bound.binding.model_request_sha256 != prepared.candidate.audit_packet_sha256
        || bound.binding.conversation.is_some()
        || bound.binding.maintenance.is_some()
        || sliced::has_sliced_input(&compiled)
        || !memory
            .completion_audit_generation_turns(prepared.request.audit_id)?
            .is_empty()
    {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let dispatch = memory
        .bound_model_dispatch(bound.binding.turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
    let terminal = memory
        .model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
    let response_sha = terminal
        .response_evidence_sha256
        .filter(|_| terminal.outcome == ModelTurnOutcome::Completed)
        .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
    let response: ModelResponse = read_evidence_json(evidence, response_sha)?;
    let request: ModelRequest = read_evidence_json(evidence, bound.binding.model_request_sha256)?;
    let invalid =
        |detail: &str| CumulativePlatformError::InvalidCompletionAuditResponse(detail.into());
    if !request.tools.is_empty()
        || response.request_id != request.request_id
        || response.message.role != ModelRole::Assistant
        || response.finish_reason != FinishReason::Stop
        || !response.message.tool_calls.is_empty()
        || !response.incomplete_tool_calls.is_empty()
        || response.model
            != read_evidence_json::<ModelIdentity>(evidence, bound.binding.model_identity_sha256)?
    {
        return Err(invalid(
            "the exact audit must finish with plain text and no tool calls",
        ));
    }
    let mut text = String::new();
    for part in &response.message.content {
        let ContentPart::Text(part) = part else {
            return Err(invalid("non-text audit output"));
        };
        if text.len().saturating_add(part.len()) > 64 * 1024 {
            return Err(invalid("audit output exceeds 64 KiB"));
        }
        text.push_str(part);
    }
    let opinion: CodingPreCompletionAuditResult = serde_json::from_str(&text)
        .map_err(|_| invalid("expected one strict JSON audit disposition"))?;
    validate_pre_completion_audit_result(&opinion)
        .map_err(|_| invalid("audit disposition fields violate the bounded contract"))?;
    opinion_settlement(
        memory,
        evidence,
        prepared,
        opinion,
        response_sha,
        terminal.completed_at_ms,
    )
}

fn opinion_settlement(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    prepared: &BoundCompletionAuditPreparationReceipt,
    opinion: CodingPreCompletionAuditResult,
    response_sha: Sha256Digest,
    completed_at_ms: i64,
) -> Result<
    (
        CodingPreCompletionAuditResult,
        Sha256Digest,
        AgentWorkflowAuditSettlementRequest,
    ),
    CumulativePlatformError,
> {
    validate_pre_completion_audit_result(&opinion).map_err(|_| {
        CumulativePlatformError::InvalidCompletionAuditResponse(
            "audit result violates the bounded contract".into(),
        )
    })?;
    let result_sha = evidence.put_bytes(&serde_json::to_vec(&opinion)?)?.sha256;
    let (disposition, repair_problem) = match &opinion {
        CodingPreCompletionAuditResult::NoIssueFound {} => {
            (CompletionAuditDisposition::NoIssueFound, None)
        }
        CodingPreCompletionAuditResult::Abort { .. } => (CompletionAuditDisposition::Abort, None),
        CodingPreCompletionAuditResult::RepairRequired { .. } => {
            let problem = if let Some(id) = prepared.candidate.repair_problem_id {
                let original = memory.repair_problem(id)?;
                RepairProblemDraft {
                    problem_id: original.problem_id,
                    goal_id: original.goal_id,
                    normalized_lineage_sha256: original.normalized_lineage_sha256,
                    kind: original.kind,
                    initial_observation_sha256: original.initial_observation_sha256,
                    opened_at_ms: original.opened_at_ms,
                }
            } else {
                RepairProblemDraft {
                    problem_id: RepairProblemId::from_uuid(prepared.request.audit_id.as_uuid()),
                    goal_id: prepared.candidate.goal_id,
                    normalized_lineage_sha256: Sha256Digest::hash(&serde_json::to_vec(&(
                        "native-completion-repair-v1",
                        prepared.candidate.goal_id,
                        prepared.candidate.node_id,
                    ))?),
                    kind: RepairProblemKind::IntegrationGap,
                    initial_observation_sha256: result_sha,
                    opened_at_ms: completed_at_ms,
                }
            };
            (CompletionAuditDisposition::RepairRequired, Some(problem))
        }
    };
    Ok((
        opinion,
        response_sha,
        AgentWorkflowAuditSettlementRequest {
            settlement: CompletionAuditSettlement {
                audit_id: prepared.request.audit_id,
                candidate_id: prepared.candidate.candidate_id,
                disposition,
                result_sha256: result_sha,
                repair_problem,
                settled_at_ms: completed_at_ms,
            },
            // The audit ID is controller-generated and never an event ID elsewhere.
            // Reusing its UUID gives this one transition a stable restart identity.
            transition_event_id: EventId::from_uuid(prepared.request.audit_id.as_uuid()),
        },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recover_completion_audit_turn_parts(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    staged: &CumulativeStagedCompletionAuditTurn,
    prepared: &BoundCompletionAuditPreparationReceipt,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
    recover_audit_turn_parts(
        memory, evidence, owner_id, staged, prepared, None, catalog, model,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recover_completion_audit_generation_turn_parts(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    staged: &CumulativeStagedCompletionAuditTurn,
    prepared: &BoundCompletionAuditPreparationReceipt,
    generation: &BoundCompletionAuditGenerationTurnPreparationReceipt,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
    recover_audit_turn_parts(
        memory,
        evidence,
        owner_id,
        staged,
        prepared,
        Some(generation),
        catalog,
        model,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn recover_audit_turn_parts(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    staged: &CumulativeStagedCompletionAuditTurn,
    prepared: &BoundCompletionAuditPreparationReceipt,
    generation: Option<&BoundCompletionAuditGenerationTurnPreparationReceipt>,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
    catalog.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
    let active = memory.active_goal_plan(prepared.candidate.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let bound = memory
        .bound_model_turn(staged.preparation.binding.idempotency_key, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let expected_turn = generation.map_or(&prepared.turn, |generation| &generation.turn);
    let expected_request_sha = generation.map_or(prepared.request.request_sha256, |generation| {
        generation.generation_turn.request_sha256
    });
    if let Some(generation) = generation {
        let record = &generation.generation_turn;
        if record.audit_id != prepared.request.audit_id
            || record.model_turn_id != bound.binding.turn_id
            || record.request_id != bound.binding.request_id
            || record.requested_at_ms != bound.binding.bound_at_ms
            || !memory
                .completion_audit_generation_turns(prepared.request.audit_id)?
                .iter()
                .any(|stored| stored == record)
        {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
    }
    let replay = memory
        .completion_audit_replay_state(
            prepared.candidate.plan_id,
            prepared.candidate.plan_revision,
            prepared.candidate.node_id,
            prepared.candidate.node_attempt_count,
            prepared.candidate.candidate_revision_sha256,
        )?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let bound_identity: ModelIdentity =
        read_evidence_json(evidence, bound.binding.model_identity_sha256)?;
    let retained_request: ModelRequest =
        read_evidence_json(evidence, bound.binding.model_request_sha256)?;
    let retained_context: CompiledRoleSeparatedContext =
        read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
    let original_catalog: CumulativeToolCatalogReceipt =
        read_evidence_json(evidence, bound.binding.catalog_receipt_sha256)?;
    // This frozen audit exposes no tools. A new complete runtime may have a
    // different health receipt, while the original inventory/policy and exact
    // model input remain retained. Never rewrite the historical binding.
    if active.goal.task_id != prepared.candidate.task_id
        || active.plan.plan_id != prepared.candidate.plan_id
        || active.plan.revision != prepared.candidate.plan_revision
        || active.plan.integrity_sha256 != prepared.candidate.plan_integrity_sha256
        || model != &bound_identity
        || bound.binding != expected_turn.binding
        || bound.request != expected_turn.request
        || replay.candidate != prepared.candidate
        || replay.request.as_ref() != Some(&prepared.request)
        || replay.result.is_some()
        || replay.verification.is_some()
        || expected_turn.binding.turn_id != bound.binding.turn_id
        || prepared.request.model_identity_sha256 != bound.binding.model_identity_sha256
        || expected_request_sha != bound.binding.model_request_sha256
        || prepared.candidate.audit_packet_sha256 != prepared.request.request_sha256
        || original_catalog.version != catalog.receipt().version
        || original_catalog.tool_count != catalog.receipt().tool_count
        || original_catalog.policy_sha256 != catalog.receipt().policy_sha256
        || original_catalog.family_tools != catalog.receipt().family_tools
        || original_catalog.tools != catalog.receipt().tools
        || bound.binding.catalog_revision != original_catalog.catalog_revision
        || bound.binding.catalog_integrity_sha256 != original_catalog.integrity_sha256
        || retained_request != staged.model_request
        || retained_context != staged.compiled_context
        || !retained_request.tools.is_empty()
        || bound.binding.conversation.is_some()
        || bound.binding.maintenance.is_some()
        || bound.binding.lane != WorkerLane::Background
        || staged.preparation.binding.idempotency_key != bound.binding.idempotency_key
        || staged.preparation.binding.turn_id != bound.binding.turn_id
        || staged.preparation.binding.request_id != bound.binding.request_id
        || staged.preparation.binding.model_request_sha256 != bound.binding.model_request_sha256
        || staged.preparation.binding.compiled_context_evidence_sha256
            != bound.binding.compiled_context_evidence_sha256
        || !bound_identity.permits_resident_exact_preflight()
    {
        return Err(CumulativePlatformError::InvalidToolRuntimeProfile);
    }
    Ok(CumulativeQueuedModelTurnReceipt {
        compiled_context: retained_context,
        model_request: retained_request,
        turn: bound,
    })
}
