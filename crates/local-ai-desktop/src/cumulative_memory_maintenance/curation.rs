//! The retained owner-preference curator, bound to Main's durable model queue.

use super::{
    ContextCompileError, CumulativeBackgroundContextRequest, CumulativeDirectoryToolControl,
    CumulativeMemoryMaintenancePreparation, CumulativeModelTurnQueueIdentity,
    CumulativeModelTurnSettings, CumulativePlatform, CumulativePlatformError,
    CumulativeQueuedModelTurnReceipt, CumulativeToolCatalog, compile_internal_context, goal_scope,
    model_turn_intent_sha256, preflight, put_evidence_json, read_evidence_json,
    recover_internal_turn, replay_bound_model_turn_parts, stage_compiled_model_turn_parts,
    validate_background_context_request, validate_initial_model_turn_settings,
};
use local_ai_core::{
    ContentPart, CurationLeaseId, EventId, FinishReason, IdempotencyKey, MemoryTopicId, MessageId,
    ModelIdentity, ModelOutputConstraint, ModelResponse, ModelRole, ModelTurnId, OwnerId,
    Sha256Digest,
};
use local_ai_memory::{
    ClaimApplicability, ContextItem, ContextItemClass, ContextRepresentation, CurationLease,
    CurationLeaseInspection, CurationLeaseTerminalKind, CurationPolicy, CurationProposal,
    ExactModelMessageTokenCounter, MemoryKind, MemoryScope, MemoryStore, MemoryStoreError,
    MessageRole, ModelMemoryMaintenanceBinding, ModelMemoryMaintenanceKind,
    ModelTurnConversationBinding, ModelTurnOutcome, ModelTurnStatus, RoleSeparatedContextCompiler,
    WorkerLane,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

const CURATION_INSTRUCTION: &str = "Propose at most one durable profile preference supported by the supplied owner messages. Cite exact message IDs. One-time task instructions, questions, secrets, and requests not to remember must produce an empty proposal list. Memories are advisory. Return only JSON matching the supplied schema; use scope_kind profile and kind preference. Only owner_messages may support a proposal; goal and controller metadata do not supply evidence.";
const INSTRUCTION_SOURCE: &str = "controller:retained-owner-preference-curation-v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CurationWork {
    version: u16,
    anchor: ModelTurnConversationBinding,
    lease: CurationLease,
    policy: CurationPolicy,
    settled_event_id: EventId,
    released_event_id: EventId,
    policy_release_event_id: EventId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurationOutput {
    proposals: Vec<CurationProposal>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CumulativeCurationDisposition {
    Settled {
        topic_ids: Vec<MemoryTopicId>,
    },
    /// The completed proposal was rejected; its source batch was released.
    RejectedProposal,
    /// The claim ended elsewhere, the owner disabled proposals, or generation
    /// missed its lease deadline. This is separate from proposal rejection.
    NotApplied,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeCurationApplicationReceipt {
    pub turn_id: ModelTurnId,
    pub work_evidence_sha256: Sha256Digest,
    pub terminal_integrity_sha256: Sha256Digest,
    pub disposition: CumulativeCurationDisposition,
    pub evidence_sha256: Sha256Digest,
}

impl CumulativePlatform {
    /// Release an exact settled failure's claim after a crash between model
    /// settlement and lease cleanup. Queued or ambiguous running work is retained.
    pub fn recover_failed_conversation_curation(
        &mut self,
        key: IdempotencyKey,
    ) -> Result<(), CumulativePlatformError> {
        self.verify()?;
        release_failed_curation(
            &mut self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            key,
        )
    }

    /// Queue the existing bounded preference curator on the full Main catalog.
    /// The idempotency key also identifies the curation lease. If a crash left
    /// an unqueued claim, reuse its UUID as the key to recover that exact batch.
    pub fn queue_conversation_curation<C: ExactModelMessageTokenCounter>(
        &mut self,
        request: &CumulativeBackgroundContextRequest,
        settings: &CumulativeModelTurnSettings,
        catalog: &CumulativeToolCatalog,
        counter: C,
    ) -> Result<Option<CumulativeQueuedModelTurnReceipt>, CumulativePlatformError> {
        self.prepare_conversation_curation(request, settings, catalog, counter)?
            .into_queued()
    }

    /// Prepare optional curation. An oversized input is retained as capacity
    /// evidence and releases its unqueued lease without consuming sources.
    pub fn prepare_conversation_curation<C: ExactModelMessageTokenCounter>(
        &mut self,
        request: &CumulativeBackgroundContextRequest,
        settings: &CumulativeModelTurnSettings,
        catalog: &CumulativeToolCatalog,
        counter: C,
    ) -> Result<CumulativeMemoryMaintenancePreparation, CumulativePlatformError> {
        self.verify()?;
        prepare_curation_parts(
            &mut self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            request,
            settings,
            catalog,
            counter,
        )
    }

    pub fn recover_conversation_curation(
        &self,
        key: IdempotencyKey,
        catalog: &CumulativeToolCatalog,
        model: &ModelIdentity,
    ) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
        self.verify()?;
        recover_curation_parts(
            &self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            key,
            catalog,
            model,
        )
    }

    pub fn apply_conversation_curation(
        &mut self,
        key: IdempotencyKey,
    ) -> Result<CumulativeCurationApplicationReceipt, CumulativePlatformError> {
        self.verify()?;
        apply_curation_parts(
            &mut self.memory,
            &self.evidence,
            self.owner_authority.owner_id,
            key,
        )
    }
}

impl CumulativeDirectoryToolControl<'_> {
    pub fn queue_conversation_curation<C: ExactModelMessageTokenCounter>(
        &mut self,
        request: &CumulativeBackgroundContextRequest,
        settings: &CumulativeModelTurnSettings,
        catalog: &CumulativeToolCatalog,
        counter: C,
    ) -> Result<Option<CumulativeQueuedModelTurnReceipt>, CumulativePlatformError> {
        self.prepare_conversation_curation(request, settings, catalog, counter)?
            .into_queued()
    }

    /// Complete-runtime curation preparation with explicit input-capacity
    /// evidence. Other integrity, policy and counter errors remain errors.
    pub fn prepare_conversation_curation<C: ExactModelMessageTokenCounter>(
        &mut self,
        request: &CumulativeBackgroundContextRequest,
        settings: &CumulativeModelTurnSettings,
        catalog: &CumulativeToolCatalog,
        counter: C,
    ) -> Result<CumulativeMemoryMaintenancePreparation, CumulativePlatformError> {
        prepare_curation_parts(
            self.memory,
            self.evidence,
            self.owner_id,
            request,
            settings,
            catalog,
            counter,
        )
    }

    pub fn apply_conversation_curation(
        &mut self,
        key: IdempotencyKey,
    ) -> Result<CumulativeCurationApplicationReceipt, CumulativePlatformError> {
        apply_curation_parts(self.memory, self.evidence, self.owner_id, key)
    }
}

pub(super) fn curation_settings(
    template: &CumulativeModelTurnSettings,
) -> CumulativeModelTurnSettings {
    let mut settings = template.clone();
    settings.thinking_budget_percent = None;
    settings.selected_tools.clear();
    settings.historical_tool_names.clear();
    settings.tool_call_constraint = None;
    settings.output_constraint = Some(curation_output_constraint());
    settings
}

fn curation_output_constraint() -> ModelOutputConstraint {
    // Inline the retained bounded preference schema: no unbounded tool or
    // arbitrary memory authority is exposed by this internal request.
    ModelOutputConstraint {
        json_schema: json!({
            "type":"object", "additionalProperties":false, "required":["proposals"],
            "properties":{"proposals":{"type":"array", "maxItems":1, "items":{
                "type":"object", "additionalProperties":false,
                "required":["topic_key","relation","scope_kind","kind","content","source_message_ids","confidence_micros","importance_micros","confidence_reason"],
                "properties":{
                    "topic_key":{"type":"string","minLength":1,"maxLength":128},
                    "relation":{"type":"string","enum":["new","reinforce","update","dispute"]},
                    "scope_kind":{"type":"string","enum":["profile"]},
                    "kind":{"type":"string","enum":["preference"]},
                    "content":{"type":"string","minLength":1,"maxLength":6000},
                    "source_message_ids":{"type":"array","minItems":1,"maxItems":40,"items":{"type":"string"}},
                "confidence_micros":{"type":"integer","minimum":0,"maximum":1_000_000},
                "importance_micros":{"type":"integer","minimum":0,"maximum":1_000_000},
                    "confidence_reason":{"type":"string","minLength":1,"maxLength":1024}
                }
            }}}
        }),
    }
}

fn owner_history(lease: &CurationLease) -> Result<String, serde_json::Error> {
    serde_json::to_string(&json!({"owner_messages": lease.messages.iter()
        .filter(|message| message.role == MessageRole::Owner)
        .map(|message| json!({"message_id":message.message_id,"content":message.content}))
        .collect::<Vec<_>>() }))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_curation_parts<C: ExactModelMessageTokenCounter>(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    request: &CumulativeBackgroundContextRequest,
    template: &CumulativeModelTurnSettings,
    catalog: &CumulativeToolCatalog,
    counter: C,
) -> Result<CumulativeMemoryMaintenancePreparation, CumulativePlatformError> {
    validate_background_context_request(evidence, request)?;
    let settings = curation_settings(template);
    let intent = model_turn_intent_sha256(
        WorkerLane::Background,
        &("retained_owner_preference_curation_v1", request),
        template,
        catalog,
    )?;
    if let Some(replay) =
        replay_bound_model_turn_parts(memory, evidence, &settings, intent, catalog)?
    {
        verify_curation_work(memory, evidence, owner_id, &replay)?;
        return Ok(CumulativeMemoryMaintenancePreparation::Queued(Box::new(
            replay,
        )));
    }
    validate_initial_model_turn_settings(&settings, catalog)?;
    let active = memory.active_goal_plan(request.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let scope = goal_scope(&active);
    let policy = CurationPolicy::default();
    let lease_id = CurationLeaseId::from_uuid(settings.idempotency_key.as_uuid());
    let existing = memory.active_conversation_curation(&scope)?;
    let lease = if let Some(existing) =
        existing.filter(|value| value.lease.expires_at_ms > settings.queued_at_ms)
    {
        if existing.lease.lease_id != lease_id
            || existing.lease.claimed_at_ms > settings.queued_at_ms
        {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        existing.lease
    } else {
        let Some(lease) = memory.claim_conversation_owner_curation(
            &scope,
            lease_id,
            EventId::new(),
            settings.queued_at_ms,
            policy,
        )?
        else {
            return Ok(CumulativeMemoryMaintenancePreparation::NotDue);
        };
        lease
    };
    let source = memory.message(active.goal.source_message_id)?;
    let work = CurationWork {
        version: 1,
        anchor: ModelTurnConversationBinding {
            conversation_id: source.conversation_id,
            branch_id: source.branch_id,
            source_message_id: source.message_id,
        },
        lease,
        policy,
        settled_event_id: EventId::new(),
        released_event_id: EventId::new(),
        policy_release_event_id: EventId::new(),
    };
    let compiled = match compile_internal_context(
        memory,
        evidence,
        request,
        &active,
        owner_history(&work.lease)?,
        CURATION_INSTRUCTION,
        INSTRUCTION_SOURCE,
        &RoleSeparatedContextCompiler::new(counter),
    ) {
        Ok(compiled) => compiled,
        Err(CumulativePlatformError::Context(ContextCompileError::RequiredContextOverflow {
            stable_id,
            observed_tokens,
            maximum_tokens,
        })) => {
            let receipt = preflight::retain_input_capacity(
                evidence,
                owner_id,
                request,
                &settings,
                catalog,
                &active,
                ModelMemoryMaintenanceKind::Curation,
                &work,
                stable_id,
                observed_tokens,
                maximum_tokens,
            )?;
            memory.release_curation(
                work.lease.lease_id,
                work.released_event_id,
                settings.queued_at_ms,
            )?;
            return Ok(
                CumulativeMemoryMaintenancePreparation::InputCapacityExceeded(Box::new(receipt)),
            );
        }
        Err(error) => return Err(error),
    };
    let work_evidence = put_evidence_json(evidence, &work)?;
    let mut staged = stage_compiled_model_turn_parts(
        memory,
        evidence,
        owner_id,
        request.task_id,
        request.node_id,
        source.conversation_id,
        None,
        WorkerLane::Background,
        compiled,
        &settings,
        catalog,
        crate::platform::selected_model_tools(catalog, &settings.selected_tools)?,
        intent,
        CumulativeModelTurnQueueIdentity {
            request_id: MessageId::new(),
            turn_id: ModelTurnId::new(),
            queued_event_id: EventId::new(),
        },
    )?;
    staged.preparation.binding.maintenance = Some(ModelMemoryMaintenanceBinding {
        kind: ModelMemoryMaintenanceKind::Curation,
        anchor: work.anchor,
        work_evidence_sha256: work_evidence.sha256,
    });
    let turn = memory.prepare_bound_model_turn(&staged.preparation, evidence)?;
    Ok(CumulativeMemoryMaintenancePreparation::Queued(Box::new(
        CumulativeQueuedModelTurnReceipt {
            compiled_context: staged.compiled_context,
            model_request: staged.model_request,
            turn,
        },
    )))
}

pub(super) fn recover_curation_parts(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    key: IdempotencyKey,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) -> Result<CumulativeQueuedModelTurnReceipt, CumulativePlatformError> {
    let queued = recover_internal_turn(memory, evidence, key, catalog, model)?;
    verify_curation_work(memory, evidence, owner_id, &queued)?;
    Ok(queued)
}

pub(super) fn verify_curation_work(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    queued: &CumulativeQueuedModelTurnReceipt,
) -> Result<(CurationWork, CurationLeaseInspection), CumulativePlatformError> {
    let binding = &queued.turn.binding;
    let marker = binding
        .maintenance
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let active = memory.active_goal_plan(binding.task_id)?;
    if active.goal.owner_id != owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    let work: CurationWork = read_evidence_json(evidence, marker.work_evidence_sha256)?;
    if marker.kind != ModelMemoryMaintenanceKind::Curation
        || work.version != 1
        || work.anchor != marker.anchor
        || work.lease.scope != goal_scope(&active)
        || work.lease.conversation_id != marker.anchor.conversation_id
        || work.lease.lease_id.as_uuid() != binding.idempotency_key.as_uuid()
        || work.policy != CurationPolicy::default()
        || work.lease.claimed_at_ms > binding.bound_at_ms
        || work.lease.expires_at_ms <= binding.bound_at_ms
        || work
            .lease
            .messages
            .iter()
            .any(|message| message.occurred_at_ms > work.lease.claimed_at_ms)
        || !work.settled_event_id.is_v7()
        || !work.released_event_id.is_v7()
        || !work.policy_release_event_id.is_v7()
        || BTreeSet::from([
            work.settled_event_id,
            work.released_event_id,
            work.policy_release_event_id,
        ])
        .len()
            != 3
        || queued.model_request.output_constraint != Some(curation_output_constraint())
        || !queued.model_request.tools.is_empty()
        || !queued.model_request.historical_tool_names.is_empty()
        || queued.model_request.tool_call_constraint.is_some()
    {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let inspection =
        memory.inspect_conversation_curation(&work.lease.scope, work.lease.lease_id)?;
    if inspection.lease != work.lease {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let history = owner_history(&work.lease)?;
    let history_sha = Sha256Digest::hash(history.as_bytes());
    evidence.verify(history_sha)?;
    let expected = [
        ContextItem::new(
            "background-continuation",
            ContextItemClass::Continuation,
            history,
            vec![format!("continuation-evidence:{history_sha}")],
        )
        .with_semantic_key("task.current_continuation")
        .with_representation(ContextRepresentation::Summary),
        ContextItem::new(
            "memory-maintenance-instruction",
            ContextItemClass::ControllerBoundary,
            CURATION_INSTRUCTION,
            vec![INSTRUCTION_SOURCE.into()],
        ),
    ];
    for expected in expected {
        if queued
            .compiled_context
            .packed
            .iter()
            .find(|item| item.stable_id == expected.stable_id)
            .is_none_or(|item| item.integrity_sha256 != expected.integrity_sha256)
        {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
    }
    Ok((work, inspection))
}

pub(super) fn release_failed_curation(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    key: IdempotencyKey,
) -> Result<(), CumulativePlatformError> {
    let turn = memory
        .bound_model_turn(key, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let queued = CumulativeQueuedModelTurnReceipt {
        compiled_context: read_evidence_json(
            evidence,
            turn.binding.compiled_context_evidence_sha256,
        )?,
        model_request: read_evidence_json(evidence, turn.binding.model_request_sha256)?,
        turn,
    };
    let (work, inspection) = verify_curation_work(memory, evidence, owner_id, &queued)?;
    if !matches!(
        queued.turn.head.status,
        ModelTurnStatus::Failed | ModelTurnStatus::Cancelled | ModelTurnStatus::TimedOut
    ) {
        return Ok(());
    }
    let at = if let Some(dispatch) =
        memory.bound_model_dispatch(queued.turn.binding.turn_id, evidence)?
    {
        let terminal = memory
            .model_turn_terminal_result(dispatch.execution_id, evidence)?
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
        if !matches!(
            terminal.outcome,
            ModelTurnOutcome::Failed | ModelTurnOutcome::Cancelled | ModelTurnOutcome::TimedOut
        ) {
            return Err(CumulativePlatformError::InvalidModelDispatch);
        }
        terminal.completed_at_ms
    } else {
        // Verify and replay the retained scheduler cancellation before releasing
        // its claim. No dispatch, response or runtime-stop proof is invented.
        memory
            .expire_queued_memory_maintenance_turn(key, queued.turn.head.updated_at_ms, evidence)?
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?
            .expiry
            .observed_at_ms
    };
    if inspection.terminal.is_none() && at < work.lease.expires_at_ms {
        memory.release_curation(work.lease.lease_id, work.released_event_id, at)?;
    }
    Ok(())
}

fn proposed_preferences(
    work: &CurationWork,
    response: &ModelResponse,
) -> Result<Vec<CurationProposal>, ()> {
    if response.finish_reason != FinishReason::Stop
        || response.message.role != ModelRole::Assistant
        || !response.message.tool_calls.is_empty()
        || !response.incomplete_tool_calls.is_empty()
    {
        return Err(());
    }
    let [ContentPart::Text(text)] = response.message.content.as_slice() else {
        return Err(());
    };
    let output: CurationOutput = serde_json::from_str(text).map_err(|_| ())?;
    if output.proposals.len() > 1
        || output.proposals.iter().any(|proposal| {
            proposal.scope_kind != MemoryScope::Profile
                || proposal.kind != MemoryKind::Preference
                || proposal.content.trim().is_empty()
                || proposal.content.chars().count() > 6000
                || proposal.topic_key.chars().count() > 128
                || proposal.confidence_reason.trim().is_empty()
                || proposal.confidence_reason.chars().count() > 1024
                || proposal.source_message_ids.is_empty()
                || proposal.source_message_ids.len() > 40
                || proposal
                    .source_message_ids
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != proposal.source_message_ids.len()
                || proposal.source_message_ids.iter().any(|id| {
                    !work
                        .lease
                        .messages
                        .iter()
                        .any(|source| source.message_id == *id && source.role == MessageRole::Owner)
                })
                || proposal.confidence_micros > 1_000_000
                || proposal.importance_micros > 1_000_000
        })
    {
        return Err(());
    }
    Ok(output.proposals)
}

fn settle_preferences(
    memory: &mut MemoryStore,
    work: &CurationWork,
    inspection: &CurationLeaseInspection,
    response: &ModelResponse,
    completed_at_ms: i64,
) -> Result<CumulativeCurationDisposition, CumulativePlatformError> {
    if let Some(terminal) = &inspection.terminal {
        if terminal.kind == CurationLeaseTerminalKind::Released
            && terminal.event_id == work.released_event_id
        {
            return Ok(CumulativeCurationDisposition::RejectedProposal);
        }
        if terminal.kind != CurationLeaseTerminalKind::Settled
            || terminal.event_id != work.settled_event_id
        {
            return Ok(CumulativeCurationDisposition::NotApplied);
        }
    } else if completed_at_ms >= work.lease.expires_at_ms {
        return Ok(CumulativeCurationDisposition::NotApplied);
    }
    if let Ok(proposals) = proposed_preferences(work, response) {
        match memory.settle_curation(
            work.lease.lease_id,
            work.settled_event_id,
            &proposals,
            &ClaimApplicability::default(),
            completed_at_ms,
            work.policy,
        ) {
            Ok(topics) => {
                return Ok(CumulativeCurationDisposition::Settled {
                    topic_ids: topics.into_iter().map(|topic| topic.topic_id).collect(),
                });
            }
            Err(
                MemoryStoreError::InvalidInput(_)
                | MemoryStoreError::SuspectedSecret { .. }
                | MemoryStoreError::DispositionDoesNotAuthorizeMemory,
            ) => {}
            Err(MemoryStoreError::ContributionDisabled) => {
                memory.release_curation(
                    work.lease.lease_id,
                    work.policy_release_event_id,
                    completed_at_ms,
                )?;
                return Ok(CumulativeCurationDisposition::NotApplied);
            }
            Err(error) => return Err(error.into()),
        }
    }
    memory.release_curation(work.lease.lease_id, work.released_event_id, completed_at_ms)?;
    Ok(CumulativeCurationDisposition::RejectedProposal)
}

fn apply_curation_parts(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    key: IdempotencyKey,
) -> Result<CumulativeCurationApplicationReceipt, CumulativePlatformError> {
    let turn = memory
        .bound_model_turn(key, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    if turn.head.status != ModelTurnStatus::Completed {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let queued = CumulativeQueuedModelTurnReceipt {
        compiled_context: read_evidence_json(
            evidence,
            turn.binding.compiled_context_evidence_sha256,
        )?,
        model_request: read_evidence_json(evidence, turn.binding.model_request_sha256)?,
        turn,
    };
    let (work, inspection) = verify_curation_work(memory, evidence, owner_id, &queued)?;
    let dispatch = memory
        .bound_model_dispatch(queued.turn.binding.turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
    let terminal = memory
        .model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelDispatch)?;
    let response: ModelResponse = read_evidence_json(
        evidence,
        terminal
            .response_evidence_sha256
            .ok_or(CumulativePlatformError::InvalidModelDispatch)?,
    )?;
    let identity: ModelIdentity =
        read_evidence_json(evidence, queued.turn.binding.model_identity_sha256)?;
    if terminal.outcome != ModelTurnOutcome::Completed
        || response.request_id != queued.model_request.request_id
        || response.model != identity
    {
        return Err(CumulativePlatformError::InvalidModelDispatch);
    }
    let disposition = settle_preferences(
        memory,
        &work,
        &inspection,
        &response,
        terminal.completed_at_ms,
    )?;
    let work_evidence_sha256 = queued
        .turn
        .binding
        .maintenance
        .ok_or(CumulativePlatformError::InvalidModelTurn)?
        .work_evidence_sha256;
    let retained = put_evidence_json(
        evidence,
        &json!({
            "kind":"conversation_curation_application_v1", "turn_id":queued.turn.binding.turn_id,
            "work_evidence_sha256":work_evidence_sha256, "terminal_integrity_sha256":terminal.integrity_sha256,
            "disposition":disposition,
        }),
    )?;
    Ok(CumulativeCurationApplicationReceipt {
        turn_id: queued.turn.binding.turn_id,
        work_evidence_sha256,
        terminal_integrity_sha256: terminal.integrity_sha256,
        disposition,
        evidence_sha256: retained.sha256,
    })
}
