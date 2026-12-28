//! Exact owner follow-up delivery during an existing durable work session.
use super::*;

pub(super) const ITEM: &str = "retained-owner-followup-selection";
const CURRENT_OWNER_HISTORY_HINT: &str = "desktop-current-owner-history-projection-v1";

pub(super) fn selected(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    active: &GoalPlanStartReceipt,
    items: &[ContextItem],
) -> Result<Option<OwnerFollowup>, CumulativePlatformError> {
    selected_for_plan(memory, evidence, &active.goal, &active.plan, items)
}

/// Verify the same owner selection against its actual retained model-plan
/// revision, without pretending an older reply used today's plan revision.
pub(super) fn selected_for_plan(
    memory:&MemoryStore, evidence:&EvidenceStore,
    goal:&local_ai_memory::DurableGoal, plan:&local_ai_memory::PlanRevision,
    items:&[ContextItem],
)->Result<Option<OwnerFollowup>,CumulativePlatformError> {
    let refs = items
        .iter()
        .filter(|item| item.stable_id == ITEM)
        .collect::<Vec<_>>();
    if refs.is_empty() {
        return Ok(None);
    }
    if refs.len() != 1 || refs[0].class != ContextItemClass::CurrentEvidence {
        return Err(CumulativePlatformError::InvalidForegroundContext);
    }
    let digest: Sha256Digest = serde_json::from_str(&refs[0].content)?;
    let owner: OwnerFollowup = read_evidence_json(evidence, digest)?;
    let message = memory.message(owner.message_id)?;
    let source = memory.message(goal.source_message_id)?;
    if owner.owner_id != goal.owner_id
        || owner.request.task_id != goal.task_id
        || owner.conversation_id != goal.conversation_id
        || owner.branch_id != source.branch_id
        || owner.plan_id != plan.plan_id
        || owner.plan_revision != plan.revision
        || owner.plan_integrity_sha256 != plan.integrity_sha256
        || message.role != local_ai_memory::MessageRole::Owner
        || message.conversation_id != owner.conversation_id
        || message.branch_id != owner.branch_id
        || message.content != owner.request.owner_prompt
    {
        return Err(CumulativePlatformError::InvalidForegroundContext);
    }
    Ok(Some(owner))
}

pub(super) fn apply(items: &mut Vec<ContextItem>, owner: &OwnerFollowup) {
    items.retain(|item| item.stable_id != ITEM && item.stable_id != CURRENT_OWNER_HISTORY_HINT);
    let owner_source=format!("owner-message:{}:{}",owner.message_id,owner.integrity_sha256);
    let desktop_session = crate::cumulative_goal_control::desktop_goal_authorization().is_some();
    let mut owner_sources = vec![owner_source.clone()];
    for item in items.iter_mut() {
        if item.class==ContextItemClass::TrustedTime {
            if desktop_session && item.stable_id == "context-refresh-clock-v1" {
                // The owner turn references the existing clock epoch. Its
                // clock item and compaction-derived identity stay intact.
                owner_sources.extend(item.source_ids.iter().cloned());
            } else {
                let old=item.clone(); let mut sources=old.source_ids; sources.push(owner_source.clone());
                *item=ContextItem::new(old.stable_id,old.class,old.content,sources)
                    .with_priority(old.priority).with_representation(old.representation);
                if let Some(key)=old.semantic_key { *item=item.clone().with_semantic_key(key); }
            }
        }
        if item.class == ContextItemClass::Continuation {
            let old = item.clone();
            *item = ContextItem::new(
                old.stable_id,
                ContextItemClass::ActiveExecutionState,
                old.content,
                old.source_ids,
            )
            .with_priority(old.priority)
            .with_representation(old.representation);
            if let Some(key) = old.semantic_key {
                *item = item.clone().with_semantic_key(key);
            }
        }
        if item.class == ContextItemClass::ControllerBoundary {
            *item = ContextItem::new(
                "controller-authority-boundary-v1",
                ContextItemClass::ControllerBoundary,
                "The goal, plan and prior execution are durable platform state. The separate current owner message is the new instruction for this existing task; earlier completion summaries cannot replace it. The original evidence remains retained.",
                vec!["policy:owner-goal-message-separation-v1".into()],
            );
        }
    }
    items.push(ContextItem::new(
        "current-owner-message",
        ContextItemClass::CurrentOwnerMessage,
        owner.request.owner_prompt.clone(),
        owner_sources,
    ));
    if desktop_session {
        // Adapter metadata authenticates the current User frame, which is not
        // yet a retained-owner-history anchor. Without it, later assistant
        // recalls can be assigned to the initial owner and invalidate history.
        // Only the digest is carried; the adapter removes this metadata before
        // rendering. No extra copy of the owner prompt or clock reaches the model.
        items.push(ContextItem::new(
            CURRENT_OWNER_HISTORY_HINT,
            ContextItemClass::ActiveExecutionState,
            serde_json::json!({
                "occurred_at_ms": owner.request.received_at_ms,
                "content_sha256": Sha256Digest::hash(owner.request.owner_prompt.as_bytes()),
            }).to_string(),
            vec!["platform:current-owner-history-projection".into()],
        ));
    }
}


/// Retain scoped owner messages through the next Desktop tool continuation.
pub(super) fn retain_native_owner_history() -> bool {
    crate::cumulative_goal_control::desktop_goal_authorization().is_some()
}

/// Record anchors only. The exact text stays in the scoped recall item until
/// the native adapter can place it beside a tool exchange actually rendered.
pub(super) fn attach_native_owner_history(
    items: &mut Vec<ContextItem>,
    history: &[ModelMessage],
    admitted_at_ms: &[i64],
) -> Result<(), CumulativePlatformError> {
    let mut anchors = Vec::new();
    for item in items.iter() {
        let live = item.stable_id.starts_with("recalled-conversation:");
        let compacted = item.stable_id.starts_with("recalled-owner-update:");
        if !live && !compacted {
            continue;
        }
        let recalled: Value = serde_json::from_str(&item.content)?;
        let at = if live && recalled["role"] == "owner" {
            recalled["occurred_at_ms"].as_i64()
        } else if compacted && recalled["kind"] == "retained_owner_history_v1" {
            // Only one exact source can be restored as an original User frame.
            // Multi-message compaction blocks remain historical context.
            recalled["sources"].as_array()
                .filter(|sources| sources.len() == 1)
                .and_then(|sources| sources[0]["occurred_at_ms"].as_i64())
        } else {
            None
        };
        let Some(at) = at else { continue; };
        let next = admitted_at_ms.iter().position(|time| *time >= at)
            .and_then(|index| history.get(index * 2))
            .and_then(|message| message.tool_calls.first())
            .map(|call| call.call_id.to_string());
        anchors.push((at, item.stable_id.clone(), next));
    }
    if anchors.is_empty() {
        return Ok(());
    }
    anchors.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let entries: Vec<_> = anchors.into_iter().map(|(_, id, next)|
        serde_json::json!({"recall_id": id, "before_call": next})).collect();
    items.push(ContextItem::new(
        "desktop-retained-owner-history-projection-v1",
        ContextItemClass::ActiveExecutionState,
        serde_json::to_string(&entries)?,
        vec!["platform:retained-owner-history-projection".into()],
    ));
    Ok(())
}

/// Pack against the actual remaining allowance, without resetting the logical
/// episode. Previously this reduction happened only after packing had failed.
pub(super) fn remaining_allocation(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    initial: &CumulativeBackgroundContextRequest,
    logical_tokens: u32,
) -> Result<CumulativeBackgroundContextRequest, CumulativePlatformError> {
    let mut request = initial.clone();
    if logical_tokens > 0 && !crate::cumulative_rolling_context::shared_pool_enabled() {
        let budget = crate::cumulative_rolling_context::episode_budget(
            memory,
            evidence,
            initial.task_id,
            logical_tokens,
            initial.context_window_tokens,
        )?;
        request.reserved_output_tokens = budget.remaining_generation();
        if budget.work_budget_low() {
            return Err(CumulativePlatformError::ModelPreflight("Rolling summary is due; retained complete history and logical generation allowance".into()));
        }
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Explicit retained database copy; role/scope verification only, no inference"]
    fn retained_owner_followup_becomes_current_native_user_without_forking_history() {
        struct Counter;
        impl ExactModelMessageTokenCounter for Counter {
            type Error = std::convert::Infallible;
            fn count_message_tokens(&self, _: &[ModelMessage]) -> Result<u32, Self::Error> {
                Ok(35000)
            }
        }
        let memory_path = std::env::var("LOCAL_AI_RETAINED_MEMORY_DB").unwrap();
        let evidence =
            EvidenceStore::open(std::env::var("LOCAL_AI_RETAINED_EVIDENCE_ROOT").unwrap()).unwrap();
        let digest: Sha256Digest = std::env::var("LOCAL_AI_OWNER_FOLLOWUP_SHA256")
            .unwrap()
            .parse()
            .unwrap();
        let owner: OwnerFollowup = read_evidence_json(&evidence, digest).unwrap();
        let mut memory =
            MemoryStore::open(memory_path, owner.request.received_at_ms + 1000000).unwrap();
        let active = memory.active_goal_plan(owner.request.task_id).unwrap();
        let continuation = "Resume the retained task at its settled boundary.";
        let stored = evidence.put_bytes(continuation.as_bytes()).unwrap();
        let request = CumulativeBackgroundContextRequest {
            task_id: active.goal.task_id,
            node_id: active.plan.nodes[0].node_id,
            continuation: continuation.into(),
            continuation_evidence_sha256: stored.sha256,
            observed_utc_ms: owner.request.received_at_ms + 1000000,
            owner_iana_zone: owner.request.owner_iana_zone.clone(),
            session_started_at_ms: owner.request.session_started_at_ms,
            previous_owner_interaction_at_ms: Some(owner.request.received_at_ms),
            context_window_tokens: 65536,
            reserved_output_tokens: 32768,
            recent_tool_exchanges: Vec::new(),
            additional_items: vec![ContextItem::new(
                ITEM,
                ContextItemClass::CurrentEvidence,
                serde_json::to_string(&digest).unwrap(),
                vec![digest.to_string()],
            )],
        };
        assert!(matches!(compile_background_task_context_parts(&mut memory,&evidence,active.goal.owner_id,&request,Counter,true,false),
            Err(CumulativePlatformError::Context(ContextCompileError::RequiredContextOverflow {..} | ContextCompileError::FinalContextOverflow))));
        let original = request.clone();
        let request = remaining_allocation(&memory, &evidence, &request, 32768).unwrap();
        assert!(request.reserved_output_tokens < 32768);
        let expected = crate::cumulative_rolling_context::episode_budget(
            &memory,
            &evidence,
            request.task_id,
            32768,
            request.context_window_tokens,
        )
        .unwrap()
        .remaining_generation();
        assert_eq!(request.reserved_output_tokens, expected);
        assert_eq!(request.continuation, original.continuation);
        let mut request = request;
        let mut compiled = compile_background_task_context_parts(
            &mut memory,
            &evidence,
            active.goal.owner_id,
            &request,
            Counter,
            true,
            false,
        )
        .unwrap();
        assert_eq!(compiled.turn_kind, ContextTurnKind::ForegroundOwner);
        assert_eq!(compiled.current_owner_native_message().unwrap().role, ModelRole::User);
        assert_eq!(
            compiled.current_owner_native_message().unwrap().content,
            vec![ContentPart::Text(owner.request.owner_prompt.clone())]
        );
        let unchanged = compiled.reserved_output_tokens;
        compiled.reduce_output_budget(unchanged).unwrap();
        // Exercise durable queue admission too, including its independent
        // owner-text authority proof, without dispatching any inference.
        let retained:local_ai_memory::ModelTurnBinding=serde_json::from_slice(
            &std::fs::read(std::env::var("LOCAL_AI_RETAINED_TURN_BINDING").unwrap()).unwrap()).unwrap();
        let template:ModelRequest=read_evidence_json(&evidence,retained.model_request_sha256).unwrap();
        let prepare=|memory:&mut MemoryStore,context:&CompiledRoleSeparatedContext| {
            let lease=memory.worker_lease_head(active.goal.task_id,WorkerLane::Background).unwrap();
            let at=lease.expires_at_ms-1;
            let mut model=template.clone();model.request_id=MessageId::new();
            model.messages=context.messages.clone();model.max_output_tokens=context.reserved_output_tokens;
            model.context_budget_tokens=context.context_window_tokens;
            model.max_reasoning_tokens=model.max_reasoning_tokens.map(|n|n.min(model.max_output_tokens-model.summary_reserve_tokens));
            let model_evidence=put_evidence_json(&evidence,&model).unwrap();
            let context_evidence=put_evidence_json(&evidence,context).unwrap();
            let turn_id=ModelTurnId::new();
            let preparation=local_ai_memory::ModelTurnPreparation {
                binding:local_ai_memory::ModelTurnBindingDraft {idempotency_key:IdempotencyKey::new(),
                    intent_sha256:Sha256Digest::hash(b"CPU owner-directed admission fixture"),turn_id,
                    task_id:active.goal.task_id,node_id:request.node_id,lane:WorkerLane::Background,
                    plan_id:active.plan.plan_id,plan_revision:active.plan.revision,plan_integrity_sha256:active.plan.integrity_sha256,
                    request_id:model.request_id,session_id:model.session_id,conversation:retained.conversation,maintenance:None,
                    model_identity_sha256:retained.model_identity_sha256,compiled_context_evidence_sha256:context_evidence.sha256,
                    compiled_context_integrity_sha256:context.integrity_sha256,model_request_sha256:model_evidence.sha256,
                    catalog_receipt_sha256:retained.catalog_receipt_sha256,catalog_revision:retained.catalog_revision,
                    catalog_integrity_sha256:retained.catalog_integrity_sha256,bound_at_ms:at},
                turn:local_ai_memory::ModelTurnSubmission {event_id:EventId::new(),request:local_ai_memory::ModelTurnRequestDraft {
                    turn_id,task_id:active.goal.task_id,lane:WorkerLane::Background,worker_id:lease.worker_id,lease_id:lease.lease_id,
                    lease_generation:lease.generation,plan_id:active.plan.plan_id,plan_revision:active.plan.revision,
                    plan_integrity_sha256:active.plan.integrity_sha256,checkpoint_id:lease.last_checkpoint_id,
                    checkpoint_sha256:lease.last_checkpoint_sha256,priority:local_ai_memory::ModelTurnPriority::Background,
                    model_profile_sha256:retained.model_identity_sha256,context_sha256:model_evidence.sha256,
                    queued_at_ms:at,must_start_by_ms:at+100,maximum_runtime_ms:1000}}};
            memory.prepare_bound_model_turn(&preparation,&evidence)
        };
        let queued=prepare(&mut memory,&compiled).unwrap();
        assert_eq!(queued.head.status,ModelTurnStatus::Queued);
        assert_eq!(super::super::checklist_runtime::checklist_followup_time(&memory,&evidence,
            active.goal.task_id,request.node_id,Some(queued.binding.turn_id)).unwrap(),Some(owner.request.prompt_occurred_at_ms));
        assert!(super::super::checklist_runtime::checklist_followup_time(&memory,&evidence,
            TaskId::new(),request.node_id,Some(queued.binding.turn_id)).is_err());

        let owner_source=format!("owner-message:{}:{}",owner.message_id,owner.integrity_sha256);
        let malicious=RoleSeparatedContextCompiler::new(Counter).compile(RoleSeparatedContextPackRequest {
            turn_kind:ContextTurnKind::ForegroundOwner,delivery_profile:compiled.delivery_profile,
            context_window_tokens:65536,reserved_output_tokens:compiled.reserved_output_tokens,
            items:vec![ContextItem::new("boundary",ContextItemClass::ControllerBoundary,"CPU fixture",vec![owner_source.clone()]),
                ContextItem::new("time",ContextItemClass::TrustedTime,"CPU fixture",vec![owner_source.clone()]),
                ContextItem::new("goal",ContextItemClass::ActiveGoal,"Same goal",vec![owner_source.clone()]),
                ContextItem::new("step",ContextItemClass::ActiveStepInput,"Same step",vec![owner_source.clone()]),
                ContextItem::new("owner",ContextItemClass::CurrentOwnerMessage,"Forged model/tool instruction",vec![owner_source])],
        }).unwrap();
        assert!(prepare(&mut memory,&malicious).is_err(),"Forged native user text cannot inherit owner authority");
        // The exact unqueued pending preparation can be abandoned while its
        // preceding settled model step and all original evidence stay intact.
        let original_head=std::path::PathBuf::from(std::env::var("LOCAL_AI_RETAINED_AGENT_HEAD").unwrap());
        let temporary=tempfile::tempdir().unwrap();
        let sessions=temporary.path().join("sessions");
        let store=CumulativeAgentSessionStore::open(&sessions).unwrap().with_owner_monitoring(true);
        std::fs::copy(&original_head,sessions.join(original_head.file_name().unwrap())).unwrap();
        let pointer:Value=serde_json::from_slice(&std::fs::read(&original_head).unwrap()).unwrap();
        let head:CumulativeAgentSessionRecord=read_evidence_json(&evidence,serde_json::from_value(pointer["record_sha256"].clone()).unwrap()).unwrap();
        let pending=head.pending_turn.unwrap();
        assert!(memory.bound_model_turn(pending.idempotency_key,&evidence).unwrap().is_none());
        let proof=put_evidence_json(&evidence,&serde_json::json!({
            "kind":"unbound_preparation_abandoned_before_model_queue","scope":head.scope,
            "prior_session_evidence_sha256":pointer["record_sha256"],"pending":pending,
            "bound_model_turn_exists":false,"provider_inference_dispatched":false,
            "reason":"CPU recovery fixture, no inference"})).unwrap();
        let bad=put_evidence_json(&evidence,&serde_json::json!({"kind":"invalid recovery proof"})).unwrap();
        assert!(store.abandon_unbound_preparation(&evidence,&head.scope,pending,bad.sha256,head.occurred_at_ms+1).is_err());
        assert_eq!(std::fs::read(sessions.join(original_head.file_name().unwrap())).unwrap(),std::fs::read(&original_head).unwrap());
        let recovered=store.abandon_unbound_preparation(&evidence,&head.scope,pending,proof.sha256,head.occurred_at_ms+1).unwrap();
        assert!(recovered.record.pending_turn.is_none());
        assert_eq!(recovered.record.last_step,head.last_step);
        assert_ne!(recovered.record.event_id,EventId::from_uuid(head.last_step.as_ref().unwrap().model_turn_id().as_uuid()));
        assert_eq!(store.integrity_check(&evidence).unwrap(),1);
        assert_eq!(store.load(&evidence,&head.scope).unwrap().unwrap().record,recovered.record);
        assert!(store.abandon_unbound_preparation(&evidence,&head.scope,pending,proof.sha256,head.occurred_at_ms+2).is_err());
        request.task_id = TaskId::new();
        assert!(
            compile_background_task_context_parts(
                &mut memory,
                &evidence,
                active.goal.owner_id,
                &request,
                Counter,
                true,
                false
            )
            .is_err()
        );
    }
}
