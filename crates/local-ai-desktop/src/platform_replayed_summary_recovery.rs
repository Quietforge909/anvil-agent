//! Reconstruct a completed working turn for a tool-free summary after restart.
//! Original inference and actions remain settled; neither is dispatched again.

use super::{
    ActionAttemptState, ActionObservation, ActionStatus, CumulativeAgentSessionStep,
    CumulativeDirectoryToolControl, CumulativeModelTurnSettings, CumulativePlatformError,
    ModelIdentity, ModelRequest, ModelTurnOutcome, Sha256Digest,
    memory_maintenance::HeldWorkingBoundary, put_evidence_json, read_evidence_json,
    read_retained_model_response, recent_history_tool_call, rolling_covered_exchange_ids,
    summary_outcome_observation,
};

impl CumulativeDirectoryToolControl<'_> {
    pub(super) fn restore_replayed_summary_boundary(
        &mut self,
        settings: &CumulativeModelTurnSettings,
        fallback_generation_tokens: u32,
        observed_at_ms: i64,
    ) -> Result<bool, CumulativePlatformError> {
        if self.cpu_workers.has_held_boundary() {
            return Ok(false);
        }
        let Some(session) = self.current_agent_session()? else {
            return Ok(false);
        };
        let Some(boundary) = recover_boundary(
            self.memory,
            self.evidence,
            &session,
            settings,
            fallback_generation_tokens,
            observed_at_ms,
        )?
        else {
            return Ok(false);
        };
        self.cpu_workers.restore_summary_boundary(boundary);
        Ok(true)
    }
}

#[allow(clippy::too_many_lines)] // Keep one ordered evidence-validation/reconstruction transaction.
fn recover_boundary(
    memory: &super::MemoryStore,
    evidence: &super::EvidenceStore,
    session: &super::CumulativeAgentSessionReceipt,
    settings: &CumulativeModelTurnSettings,
    fallback_generation_tokens: u32,
    observed_at_ms: i64,
) -> Result<Option<HeldWorkingBoundary>, CumulativePlatformError> {
    if session.record.pending_turn.is_some() {
        return Ok(None);
    }
    if matches!(session.record.last_step,Some(CumulativeAgentSessionStep::ModelTerminal {..})) {
        // A failed transport has no new response/action to summarize. Keep
        // that failure in the session, but recover the prior genuine working
        // boundary so a nearly full chat can compact after restarting.
        let mut source=session.clone();
        let mut skipped=Vec::new();
        for _ in 0..64 {
            let Some(CumulativeAgentSessionStep::ModelTerminal {model_turn_id,outcome,failure_evidence_sha256})=source.record.last_step.as_ref() else {
                let Some(mut boundary)=recover_boundary(memory,evidence,&source,settings,fallback_generation_tokens,observed_at_ms)? else {return Ok(None)};
                let proof=put_evidence_json(evidence,&serde_json::json!({
                    "kind":"summary_source_before_failed_model_turns_v1",
                    "current_session_evidence_sha256":session.evidence_sha256,
                    "settled_source_session_evidence_sha256":source.evidence_sha256,
                    "source_recovery_evidence_sha256":boundary.recovery_evidence_sha256,
                    "failed_model_turns":skipped,"working_inference_repeated":false,"tool_reexecuted":false
                }))?;
                boundary.recovery_evidence_sha256=Some(proof.sha256);
                return Ok(Some(boundary));
            };
            if !matches!(outcome,ModelTurnOutcome::Failed|ModelTurnOutcome::TimedOut|ModelTurnOutcome::Cancelled) {return Ok(None)}
            let bound=memory.bound_model_turn_by_id(*model_turn_id,evidence)?
                .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
            let dispatch=memory.bound_model_dispatch(*model_turn_id,evidence)?
                .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
            let terminal=memory.model_turn_terminal_result(dispatch.execution_id,evidence)?
                .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
            if terminal.turn_id!=*model_turn_id || terminal.outcome!=*outcome
                || terminal.response_evidence_sha256.is_some()
                || terminal.failure_evidence_sha256!=*failure_evidence_sha256
                || bound.request.task_id!=session.record.scope.task_id {return Ok(None)}
            skipped.push(*model_turn_id);
            let Some(previous)=crate::cumulative_agent_session::CumulativeAgentSessionStore::before_failed_model_preparation(
                evidence,&source,bound.binding.idempotency_key)? else {return Ok(None)};
            source=previous;
        }
        return Ok(None);
    }
    if matches!(session.record.last_step, Some(CumulativeAgentSessionStep::CompletionResolved { .. })) {
        return recover_reply_boundary(memory, evidence, session, settings,
            fallback_generation_tokens, observed_at_ms);
    }
    if matches!(session.record.last_step, Some(CumulativeAgentSessionStep::ControllerResult {..})) {
        return recover_controller_boundary(memory, evidence, session, settings,
            fallback_generation_tokens, observed_at_ms);
    }
    let Some(CumulativeAgentSessionStep::ToolSettled {
        model_turn_id,
        call_id,
        tool,
        action_attempt_id,
        completion_report: None,
        ..
    }) = session.record.last_step.as_ref()
    else {
        return Ok(None);
    };
    let (covered, _) = rolling_covered_exchange_ids(memory, session.record.scope.task_id)?;
    if covered.contains(&model_turn_id.to_string()) {
        return Ok(None);
    }
    let bound = memory
        .bound_model_turn_by_id(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let dispatch = memory
        .bound_model_dispatch(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let terminal = memory
        .model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let attempt = memory.action_attempt(*action_attempt_id)?;
    let head = memory.action_attempt_head(*action_attempt_id)?;
    let response_sha = terminal
        .response_evidence_sha256
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let response = read_retained_model_response(evidence, response_sha)?;
    let (origin, call, arguments_sha256) = recent_history_tool_call(evidence, &response, &attempt)?;
    if origin.lease_handoff_evidence_sha256.is_some() {
        // Memory verifies the explicit source/target lease and capsule proof;
        // the presence of an arbitrary digest alone never permits replay.
        memory.action_attempt_model_conversation(attempt.attempt_id, evidence)?;
    }
    let parent: ModelRequest = read_evidence_json(evidence, bound.binding.model_request_sha256)?;
    let identity: ModelIdentity =
        read_evidence_json(evidence, bound.binding.model_identity_sha256)?;
    let packed: local_ai_memory::CompiledRoleSeparatedContext =
        read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
    let observation_sha = head
        .result_sha256
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let observation: ActionObservation = read_evidence_json(evidence, observation_sha)?;
    if terminal.outcome != ModelTurnOutcome::Completed
        || identity != settings.model_identity
        || response.model != identity
        || bound.request.task_id != session.record.scope.task_id
        || bound.request.lane != super::WorkerLane::Background
        || bound.request.worker_id != attempt.worker_id
        || (bound.request.lease_id != attempt.lease_id
            && origin.lease_handoff_evidence_sha256.is_none())
        || attempt.plan_id != session.record.scope.plan_id
        || attempt.plan_revision != session.record.scope.plan_revision
        || attempt.plan_integrity_sha256 != session.record.scope.plan_integrity_sha256
        || terminal.turn_id != *model_turn_id
        || attempt.tool_name != tool.as_str()
        || terminal.completed_at_ms > head.updated_at_ms
        || head.updated_at_ms > observed_at_ms
        || parent.summary_reserve_tokens == 0
        || parent.request_id != response.request_id
        || dispatch.request_id != response.request_id
        || packed.integrity_sha256 != bound.binding.compiled_context_integrity_sha256
        || parent.messages != packed.messages
        || attempt.task_id != session.record.scope.task_id
        || attempt.node_id != session.record.scope.node_id
        || origin.model_turn_id != *model_turn_id
        || origin.call_id != *call_id
        || call.call_id != *call_id
        || call.name != tool.as_str()
        || arguments_sha256 != attempt.arguments_sha256
        || observation.action_id != attempt.controller_action_id
        || !matches!(
            (head.state, observation.status),
            (
                ActionAttemptState::Observed
                    | ActionAttemptState::Verified
                    | ActionAttemptState::Settled,
                ActionStatus::Passed
            ) | (
                ActionAttemptState::Failed,
                ActionStatus::Failed | ActionStatus::Denied
            )
        )
    {
        return Ok(None);
    }
    let proof = put_evidence_json(
        evidence,
        &serde_json::json!({
            "kind":"settled_working_turn_summary_replay_v1",
            "session_evidence_sha256":session.evidence_sha256,
            "parent_request_sha256":bound.binding.model_request_sha256,
            "compiled_context_sha256":bound.binding.compiled_context_evidence_sha256,
            "response_sha256":response_sha,"observation_sha256":observation_sha,
            "action_attempt_id":action_attempt_id,"model_turn_id":model_turn_id,
            "model_identity_sha256":Sha256Digest::hash(&serde_json::to_vec(&identity)?),
            "working_inference_repeated":false,"tool_reexecuted":false,
            "native_kv_reused":false,"logical_source_context_replayed":true,
        }),
    )?;
    let outcome = local_ai_tools::outcome::model_observation(tool.as_str(), &summary_outcome_observation(tool.as_str(), &observation));
    let input_limit = packed.maximum_input_tokens;
    Ok(Some(HeldWorkingBoundary {
        task_id: session.record.scope.task_id,
        owner_id: session.record.scope.owner_id,
        observed_at_ms,
        tool_interface_v2: settings.tool_interface_v2,
        source_turn_id: *model_turn_id,
        bound_at_ms: bound.binding.bound_at_ms,
        parent,
        response,
        packed,
        outcome,
        raw_outcome: serde_json::json!({"observation":observation}),
        generation_tokens: if settings.generation_episode_tokens > 0 {
            settings.generation_episode_tokens
        } else {
            fallback_generation_tokens
        },
        input_limit,
        recovery_evidence_sha256: Some(proof.sha256),
    }))
}

/// A normal reply is also a settled working turn. A later owner message can
/// exceed the input budget before its first inference; summarize the previous
/// exact input/reply without consuming that new message or repeating any work.
fn recover_reply_boundary(
    memory: &super::MemoryStore, evidence: &super::EvidenceStore,
    session: &super::CumulativeAgentSessionReceipt, settings: &CumulativeModelTurnSettings,
    fallback_generation_tokens: u32, observed_at_ms: i64,
) -> Result<Option<HeldWorkingBoundary>, CumulativePlatformError> {
    let Some(CumulativeAgentSessionStep::CompletionResolved {
        model_turn_id, disposition: crate::cumulative_agent_session::CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
        completion_evidence_sha256, ..
    }) = session.record.last_step.as_ref() else { return Ok(None); };
    let (covered, _) = rolling_covered_exchange_ids(memory, session.record.scope.task_id)?;
    if covered.contains(&model_turn_id.to_string()) { return Ok(None); }
    let bound = memory.bound_model_turn_by_id(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let dispatch = memory.bound_model_dispatch(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let terminal = memory.model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    if terminal.outcome != ModelTurnOutcome::Completed { return Ok(None); }
    let Some(response_sha) = terminal.response_evidence_sha256 else { return Ok(None); };
    let response = read_retained_model_response(evidence, response_sha)?;
    let parent: ModelRequest = read_evidence_json(evidence, bound.binding.model_request_sha256)?;
    let identity: ModelIdentity = read_evidence_json(evidence, bound.binding.model_identity_sha256)?;
    let packed: local_ai_memory::CompiledRoleSeparatedContext =
        read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
    let continuation: serde_json::Value = read_evidence_json(evidence, *completion_evidence_sha256)?;
    if identity != settings.model_identity || response.model != identity
        || bound.binding.task_id != session.record.scope.task_id
        || bound.binding.node_id != session.record.scope.node_id
        || bound.binding.plan_id != session.record.scope.plan_id
        || bound.binding.plan_revision != session.record.scope.plan_revision
        || bound.binding.plan_integrity_sha256 != session.record.scope.plan_integrity_sha256
        || terminal.turn_id != *model_turn_id || terminal.completed_at_ms > observed_at_ms
        || parent.summary_reserve_tokens == 0 || parent.request_id != response.request_id
        || dispatch.request_id != response.request_id
        || packed.integrity_sha256 != bound.binding.compiled_context_integrity_sha256
        || parent.messages != packed.messages
        || response.message.role != local_ai_core::ModelRole::Assistant
        || response.finish_reason != local_ai_core::FinishReason::Stop
        || !response.message.tool_calls.is_empty() || !response.incomplete_tool_calls.is_empty()
        || continuation["schema"] != "local-ai.desktop-owner-continuation.v1"
        || continuation["previous_model_turn"] != serde_json::json!(model_turn_id)
    { return Ok(None); }
    let proof = put_evidence_json(evidence, &serde_json::json!({
        "kind":"settled_reply_summary_replay_v1",
        "session_evidence_sha256":session.evidence_sha256,
        "parent_request_sha256":bound.binding.model_request_sha256,
        "compiled_context_sha256":bound.binding.compiled_context_evidence_sha256,
        "response_sha256":response_sha,"completion_evidence_sha256":completion_evidence_sha256,
        "model_turn_id":model_turn_id,"working_inference_repeated":false,
        "tool_reexecuted":false,"new_owner_message_consumed":false,
        "native_kv_reused":false,"logical_source_context_replayed":true,
    }))?;
    let outcome = serde_json::json!({"status":"reply_saved","model_turn_id":model_turn_id});
    Ok(Some(HeldWorkingBoundary {
        task_id:session.record.scope.task_id,owner_id:session.record.scope.owner_id,
        observed_at_ms,tool_interface_v2:settings.tool_interface_v2,
        source_turn_id:*model_turn_id,bound_at_ms:bound.binding.bound_at_ms,
        input_limit:packed.maximum_input_tokens,parent,response,packed,
        raw_outcome:outcome.clone(),outcome,
        generation_tokens:if settings.generation_episode_tokens>0 {settings.generation_episode_tokens}
            else {fallback_generation_tokens},recovery_evidence_sha256:Some(proof.sha256),
    }))
}

/// Direct controls (including goal.finish) have a durable exchange but no
/// external action attempt. Reconstruct their exact completed input/response
/// for summary inference without repeating the control or its working turn.
fn recover_controller_boundary(
    memory: &super::MemoryStore, evidence: &super::EvidenceStore,
    session: &super::CumulativeAgentSessionReceipt, settings: &CumulativeModelTurnSettings,
    fallback_generation_tokens: u32, observed_at_ms: i64,
) -> Result<Option<HeldWorkingBoundary>, CumulativePlatformError> {
    let Some(CumulativeAgentSessionStep::ControllerResult {
        model_turn_id, call_id, tool, result_evidence_sha256, ..
    }) = session.record.last_step.as_ref() else { return Ok(None); };
    let (covered, _) = rolling_covered_exchange_ids(memory, session.record.scope.task_id)?;
    if covered.contains(&model_turn_id.to_string()) { return Ok(None); }
    let bound = memory.bound_model_turn_by_id(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let dispatch = memory.bound_model_dispatch(*model_turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let terminal = memory.model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let response_sha = terminal.response_evidence_sha256
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    let response = read_retained_model_response(evidence, response_sha)?;
    let parent: ModelRequest = read_evidence_json(evidence, bound.binding.model_request_sha256)?;
    let identity: ModelIdentity = read_evidence_json(evidence, bound.binding.model_identity_sha256)?;
    let packed: local_ai_memory::CompiledRoleSeparatedContext =
        read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
    let exchange: serde_json::Value = read_evidence_json(evidence, *result_evidence_sha256)?;
    let call: local_ai_core::ToolCallProposal = serde_json::from_value(exchange["model_proposal"].clone())?;
    let scope: super::CumulativeToolSurfaceScope = serde_json::from_value(exchange["surface"]["scope"].clone())?;
    if terminal.outcome != ModelTurnOutcome::Completed || terminal.turn_id != *model_turn_id
        || terminal.completed_at_ms > observed_at_ms || identity != settings.model_identity
        || response.model != identity || parent.request_id != response.request_id
        || dispatch.request_id != response.request_id || parent.summary_reserve_tokens == 0
        || parent.messages != packed.messages
        || packed.integrity_sha256 != bound.binding.compiled_context_integrity_sha256
        || bound.request.task_id != session.record.scope.task_id
        || bound.request.lane != super::WorkerLane::Background
        || bound.request.plan_id != session.record.scope.plan_id
        || bound.request.plan_revision != session.record.scope.plan_revision
        || bound.request.plan_integrity_sha256 != session.record.scope.plan_integrity_sha256
        || bound.binding.node_id != session.record.scope.node_id
        || scope.task_id != session.record.scope.task_id || scope.node_id != session.record.scope.node_id
        || scope.plan_id != session.record.scope.plan_id || scope.plan_revision != session.record.scope.plan_revision
        || scope.plan_integrity_sha256 != session.record.scope.plan_integrity_sha256
        || exchange["version"] != 1 || exchange["model_turn_id"] != serde_json::json!(model_turn_id)
        || exchange["disposition"]["kind"] != "controller_result"
        || call.call_id != *call_id || call.name != tool.as_str()
        || response.message.role != local_ai_core::ModelRole::Assistant
        || !response.incomplete_tool_calls.is_empty()
        || !response.message.tool_calls.first().is_some_and(|raw| response.message.tool_calls.len()==1
            && (raw == &call || local_ai_core::tool_interface::validate_binding(&parent.tools, raw, &call)))
    { return Ok(None); }
    let proof = put_evidence_json(evidence, &serde_json::json!({
        "kind":"settled_controller_turn_summary_replay_v1",
        "session_evidence_sha256":session.evidence_sha256,
        "parent_request_sha256":bound.binding.model_request_sha256,
        "compiled_context_sha256":bound.binding.compiled_context_evidence_sha256,
        "response_sha256":response_sha,"controller_exchange_sha256":result_evidence_sha256,
        "model_turn_id":model_turn_id,"working_inference_repeated":false,
        "control_reexecuted":false,"native_kv_reused":false,
        "logical_source_context_replayed":true,
    }))?;
    Ok(Some(HeldWorkingBoundary {
        task_id:session.record.scope.task_id,owner_id:session.record.scope.owner_id,
        observed_at_ms,tool_interface_v2:settings.tool_interface_v2,
        source_turn_id:*model_turn_id,bound_at_ms:bound.binding.bound_at_ms,
        input_limit:packed.maximum_input_tokens,parent,response,packed,
        outcome:exchange["disposition"]["result"].clone(),raw_outcome:exchange,
        generation_tokens:if settings.generation_episode_tokens>0 {settings.generation_episode_tokens}
            else {fallback_generation_tokens},recovery_evidence_sha256:Some(proof.sha256),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "owner-scoped completed-reply overflow fixture; no model inference or tool execution"]
    fn retained_completed_reply_restores_summary_boundary_without_consuming_followup() {
        use crate::cumulative_agent_session::{CumulativeAgentSessionRecord, CumulativeAgentSessionStore};
        use std::{fs, path::PathBuf, time::{SystemTime, UNIX_EPOCH}};
        let root=PathBuf::from(std::env::var_os("LOCAL_AI_RETAINED_RESTART_PROBE_ROOT").unwrap());
        let manifest=fs::read(root.join("gate4-run-resume.json")).unwrap();
        let platform=root.join("platform");
        let at=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let memory=super::super::MemoryStore::open(platform.join("memory.db"),at).unwrap();
        let evidence=super::super::EvidenceStore::open(platform.join("evidence")).unwrap();
        let directory=platform.join("workflow/agent-sessions");
        let pointer=fs::read_dir(&directory).unwrap().filter_map(Result::ok)
            .find(|p|p.file_name().to_string_lossy().starts_with("session-")).unwrap();
        let pointer:serde_json::Value=serde_json::from_slice(&fs::read(pointer.path()).unwrap()).unwrap();
        let record:CumulativeAgentSessionRecord=read_evidence_json(&evidence,serde_json::from_value(pointer["record_sha256"].clone()).unwrap()).unwrap();
        let session=CumulativeAgentSessionStore::open(directory).unwrap().load(&evidence,&record.scope).unwrap().unwrap();
        let CumulativeAgentSessionStep::CompletionResolved{model_turn_id,..}=record.last_step.clone().unwrap() else {panic!("ordinary completed reply fixture")};
        let bound=memory.bound_model_turn_by_id(model_turn_id,&evidence).unwrap().unwrap();
        let mut prior=record.clone();
        let mut original_pending=None;
        for _ in 0..64 {
            if let Some(pending)=prior.pending_turn.filter(|p|p.idempotency_key==bound.binding.idempotency_key) {original_pending=Some(pending);break;}
            prior=read_evidence_json(&evidence,prior.previous_record_sha256.unwrap()).unwrap();
        }
        let pending=original_pending.unwrap();
        let intent:serde_json::Value=read_evidence_json(&evidence,pending.intent_evidence_sha256).unwrap();
        let settings:CumulativeModelTurnSettings=serde_json::from_value(intent["settings"].clone()).unwrap();
        let permit=memory.model_permit_head().unwrap();
        let before=memory.active_goal_plan(record.scope.task_id).unwrap();
        let first=recover_boundary(&memory,&evidence,&session,&settings,32768,at).unwrap().expect("saved ordinary reply must be compactable");
        assert_eq!(first.parent.messages,first.packed.messages);
        assert!(first.response.message.tool_calls.is_empty());
        assert_eq!(first.outcome["status"],"reply_saved");
        assert_eq!(first.source_turn_id,model_turn_id);
        assert!(first.parent.summary_reserve_tokens>0);
        assert_eq!(recover_boundary(&memory,&evidence,&session,&settings,32768,at).unwrap().unwrap().recovery_evidence_sha256,first.recovery_evidence_sha256);
        let mut wrong=settings.clone();wrong.model_identity.artifact_sha256=Sha256Digest::hash(b"different model");
        assert!(recover_boundary(&memory,&evidence,&session,&wrong,32768,at).unwrap().is_none());
        let mut waiting=session.clone();waiting.record.pending_turn=Some(pending);
        assert!(recover_boundary(&memory,&evidence,&waiting,&settings,32768,at).unwrap().is_none());
        let mut wrong=session.clone();
        if let Some(CumulativeAgentSessionStep::CompletionResolved{disposition,..})=&mut wrong.record.last_step {
            *disposition=crate::cumulative_agent_session::CumulativeAgentSessionCompletionDisposition::Verified;
        }
        assert!(recover_boundary(&memory,&evidence,&wrong,&settings,32768,at).unwrap().is_none());
        assert!(recover_boundary(&memory,&evidence,&session,&settings,32768,0).unwrap().is_none());
        assert_eq!(memory.model_permit_head().unwrap(),permit);
        assert_eq!(memory.active_goal_plan(record.scope.task_id).unwrap(),before);
        assert_eq!(fs::read(root.join("gate4-run-resume.json")).unwrap(),manifest);
        fs::write(root.join("reply-boundary-recovery-proof.json"),serde_json::to_vec_pretty(&serde_json::json!({
            "recovery_evidence_sha256":first.recovery_evidence_sha256,"source_turn_id":model_turn_id,
            "same_parent_request":true,"no_new_owner_message_consumed":true,"no_work_inference_or_tools_replayed":true,
            "permit_unchanged":true,"task_unchanged":true,"manifest_unchanged":true,"idempotent":true,
        })).unwrap()).unwrap();
    }

    #[test]
    #[ignore = "owner-scoped retained restart probe; no inference, action dispatch or manifest publication"]
    fn retained_cold_summary_boundary_recovers_exact_context_without_mutating_action() {
        use crate::cumulative_agent_session::{
            CumulativeAgentSessionRecord, CumulativeAgentSessionStore,
        };
        use local_ai_memory::{MemoryStore, WorkerLane};
        use local_ai_store::EvidenceStore;
        use std::{
            fs,
            path::PathBuf,
            time::{SystemTime, UNIX_EPOCH},
        };

        let root = PathBuf::from(std::env::var_os("LOCAL_AI_RETAINED_RESTART_PROBE_ROOT").unwrap());
        let manifest = fs::read(root.join("gate4-run-resume.json")).unwrap();
        let platform = root.join("platform");
        let observed_at = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let memory = MemoryStore::open(platform.join("memory.db"), observed_at).unwrap();
        let evidence = EvidenceStore::open(platform.join("evidence")).unwrap();
        let sessions = platform.join("workflow/agent-sessions");
        let pointer = fs::read_dir(&sessions)
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy().starts_with("session-"))
            .unwrap();
        let pointer: serde_json::Value =
            serde_json::from_slice(&fs::read(pointer.path()).unwrap()).unwrap();
        let digest = serde_json::from_value(pointer["record_sha256"].clone()).unwrap();
        let record: CumulativeAgentSessionRecord = read_evidence_json(&evidence, digest).unwrap();
        let session = CumulativeAgentSessionStore::open(sessions)
            .unwrap()
            .load(&evidence, &record.scope)
            .unwrap()
            .unwrap();
        let prior: CumulativeAgentSessionRecord =
            read_evidence_json(&evidence, record.previous_record_sha256.unwrap()).unwrap();
        let intent: serde_json::Value = read_evidence_json(
            &evidence,
            prior.pending_turn.unwrap().intent_evidence_sha256,
        )
        .unwrap();
        let settings: CumulativeModelTurnSettings =
            serde_json::from_value(intent["settings"].clone()).unwrap();
        let action = match record.last_step.as_ref().unwrap() {
            CumulativeAgentSessionStep::ToolSettled { action_attempt_id, .. } => Some(*action_attempt_id),
            CumulativeAgentSessionStep::ControllerResult { .. } => None,
            _ => panic!("completed working fixture"),
        };
        let before = action.map(|id| memory.action_attempt_head(id).unwrap());
        let lease = memory
            .worker_lease_head(record.scope.task_id, WorkerLane::Background)
            .unwrap();
        let first = recover_boundary(&memory, &evidence, &session, &settings, 32768, observed_at)
            .unwrap()
            .unwrap();
        assert_eq!(first.parent.messages, first.packed.messages);
        assert_eq!(first.response.request_id, first.parent.request_id);
        assert!(first.parent.summary_reserve_tokens > 0);
        if let Some(action_attempt_id) = action {
            assert_eq!(first.raw_outcome["observation"]["action_id"],
                serde_json::to_value(memory.action_attempt(action_attempt_id).unwrap().controller_action_id).unwrap());
        } else {
            assert_eq!(first.raw_outcome["disposition"]["kind"], "controller_result");
            assert_eq!(first.outcome, first.raw_outcome["disposition"]["result"]);
        }
        assert!(first.outcome.get("status").is_some(), "actual settled outcome accompanies replay");
        assert!(first.recovery_evidence_sha256.is_some());
        assert_eq!(
            recover_boundary(&memory, &evidence, &session, &settings, 32768, observed_at)
                .unwrap()
                .unwrap()
                .recovery_evidence_sha256,
            first.recovery_evidence_sha256
        );
        let mut changed = settings.clone();
        changed.model_identity.artifact_sha256 = Sha256Digest::hash(b"different model");
        assert!(
            recover_boundary(&memory, &evidence, &session, &changed, 32768, observed_at)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            action.map(|id| memory.action_attempt_head(id).unwrap()),
            before
        );
        assert_eq!(
            memory
                .worker_lease_head(record.scope.task_id, WorkerLane::Background)
                .unwrap(),
            lease
        );
        assert_eq!(
            fs::read(root.join("gate4-run-resume.json")).unwrap(),
            manifest
        );
    }
}
