//! Recover a runner manifest that lagged an already settled durable action.
use super::{
    ActionAttemptState, ActionObservation, CumulativeAgentSessionScope, CumulativeAgentSessionStep,
    CumulativePlatform, CumulativePlatformError, ModelTurnOutcome, Sha256Digest, Value, WorkbenchId,
    WorkerCheckpoint, put_evidence_json, read_evidence_json, read_retained_model_response,
    recent_history_tool_call, ActionAttemptId, PROCESS_RUN_TOOL,
};

impl CumulativePlatform {
    /// Explicit owner maintenance only: retain an interrupted process as
    /// failed/unknown after its exact unit is observed stopped. Never replay it.
    pub fn reconcile_owner_interrupted_model_process(
        &mut self, workbench_id: WorkbenchId, id: ActionAttemptId,
        owner_observation: Sha256Digest, at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        self.verify_operation_boundary()?;
        let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
        let attempt = self.memory.action_attempt(id)?;
        let head = self.memory.action_attempt_head(id)?;
        let origin = attempt.model_origin.ok_or_else(invalid)?;
        let proof: Value = read_evidence_json(&self.evidence, owner_observation)?;
        if attempt.tool_name != PROCESS_RUN_TOOL || head.state != ActionAttemptState::Launched
            || at_ms < head.updated_at_ms
            || proof["kind"] != "owner_stopped_process_reconciliation_v1"
            || proof["attempt_id"] != id.to_string()
            || proof["unit_not_running"] != true
            || proof["outcome_unknown"] != true
            || proof["command_replayed"] != false
        { return Err(CumulativePlatformError::IncompleteAgentWork("owner process reconciliation: stopped observation or launched action mismatch".into())); }
        let binding = self.agent_workflows.recover_directory_tool_binding(
            &self.memory, &self.evidence, &self.shadow_workspaces, &self.workspace_grants, workbench_id)?;
        if binding.task_id != attempt.task_id || binding.node_id != attempt.node_id
            || binding.plan_id != attempt.plan_id || binding.plan_revision != attempt.plan_revision
            || binding.plan_integrity_sha256 != attempt.plan_integrity_sha256
        { return Err(CumulativePlatformError::IncompleteAgentWork("owner process reconciliation: workspace binding mismatch".into())); }
        let checkpoint = self.memory.worker_checkpoint_record(attempt.checkpoint_id.ok_or_else(invalid)?)?;
        if checkpoint.current_action_attempt_id != Some(id)
            || attempt.checkpoint_sha256 != Some(checkpoint.integrity_sha256)
            || !checkpoint.open_external_handles.is_empty()
        { return Err(CumulativePlatformError::IncompleteAgentWork("owner process reconciliation: action checkpoint mismatch".into())); }
        let scope = CumulativeAgentSessionScope { owner_id: self.owner_authority.owner_id,
            workbench_id, task_id: binding.task_id, plan_id: binding.plan_id,
            plan_revision: binding.plan_revision, plan_integrity_sha256: binding.plan_integrity_sha256,
            node_id: binding.node_id };
        let session = self.agent_sessions.load(&self.evidence, &scope)?.ok_or_else(invalid)?;
        let pending = session.record.pending_turn.ok_or_else(invalid)?;
        let bound = self.memory.bound_model_turn(pending.idempotency_key, &self.evidence)?.ok_or_else(invalid)?;
        if bound.binding.turn_id != origin.model_turn_id { return Err(CumulativePlatformError::IncompleteAgentWork("owner process reconciliation: pending model turn mismatch".into())); }
        let dispatch = self.memory.bound_model_dispatch(origin.model_turn_id, &self.evidence)?.ok_or_else(invalid)?;
        let terminal = self.memory.model_turn_terminal_result(dispatch.execution_id, &self.evidence)?.ok_or_else(invalid)?;
        if terminal.outcome != ModelTurnOutcome::Completed { return Err(invalid()); }
        let response_sha = terminal.response_evidence_sha256.ok_or_else(invalid)?;
        let response = read_retained_model_response(&self.evidence, response_sha)?;
        let (_,call,args) = recent_history_tool_call(&self.evidence, &response, &attempt)?;
        if call.call_id != origin.call_id || call.name != PROCESS_RUN_TOOL || args != attempt.arguments_sha256
        { return Err(CumulativePlatformError::IncompleteAgentWork("owner process reconciliation: retained call mismatch".into())); }
        let observation = ActionObservation { action_id: attempt.controller_action_id,
            status: local_ai_controller::ActionStatus::Failed,
            summary: "Interrupted process has no final receipt; outcome unknown; not replayed".into(),
            output: serde_json::json!({"error_code":"interrupted_process_outcome_unknown",
                "outcome_unknown":true,"command_replayed":false,
                "original_workspace_revision":attempt.workspace_revision,
                "observed_workspace_revision":binding.workspace_revision,
                "workspace_changed_since_attempt":binding.workspace_state_sha256 != attempt.workspace_state_sha256,
                "instruction":"Inspect current files/results before deciding any next action. Do not assume success or blindly repeat side effects."}),
            evidence_sha256: Some(owner_observation) };
        let retained = put_evidence_json(&self.evidence, &observation)?;
        self.memory.transition_action_attempt(&local_ai_memory::ActionAttemptTransition {
            event_id:local_ai_core::EventId::new(),attempt_id:id,
            expected_state:head.state,expected_event_count:head.event_count,
            state:ActionAttemptState::Failed,occurred_at_ms:at_ms,
            result_sha256:Some(retained.sha256),evidence_sha256:retained.sha256,
            rationale:"Owner reconciled stopped interrupted process as unknown without command replay".into(),
        }, &self.evidence)?;
        self.agent_sessions.settle_turn(&self.evidence,&scope,session.record.surface,
            Some(pending.idempotency_key),CumulativeAgentSessionStep::ToolSettled {
                model_turn_id:origin.model_turn_id,call_id:origin.call_id,
                tool:local_ai_tools::ToolName::parse(PROCESS_RUN_TOOL).map_err(|_|invalid())?,
                action_attempt_id:id,after_success_plan_transition:None,progress_redirect:None,completion_report:None,
            },at_ms)?;
        Ok(serde_json::json!({
            "turn":{"turn_id":origin.model_turn_id,"response_evidence_sha256":response_sha,
                "response_usage":response.usage,"finish_reason":response.finish_reason,"reconciled_unknown":true},
            "action":{"action_attempt_id":id,"tool":PROCESS_RUN_TOOL,"arguments_sha256":attempt.arguments_sha256,
                "status":"failed","output":observation.output,"evidence_sha256":owner_observation},
            "feedback":serde_json::to_string(&observation)?,
            "checkpoint":checkpoint,
        }))
    }
    /// Record an interrupted preparation as failed without launching its tool.
    /// The exact retained model call, adjacent checkpoint and pending session
    /// must still agree. This leaves a safe boundary for an ordinary restart.
    pub fn recover_directory_unlaunched_action_checkpoint(
        &mut self,
        workbench_id: WorkbenchId,
        published: &WorkerCheckpoint,
        preparation: &local_ai_memory::ActionAttemptPreparation,
        occurred_at_ms: i64,
    ) -> Result<Value, CumulativePlatformError> {
        self.verify_operation_boundary()?;
        let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
        let draft = &preparation.attempt;
        let current = self.memory.worker_checkpoint_record(draft.checkpoint_id.ok_or_else(invalid)?)?;
        // Abandoning an unlaunched action must preserve existing background
        // handles, just as observed-action recovery does. No handle may change.
        if !adjacent_observed_checkpoints(published, &current)
            || self.memory.worker_checkpoint_record(published.checkpoint_id)? != *published
            || draft.checkpoint_sha256 != Some(current.integrity_sha256)
            || draft.attempt_id != current.current_action_attempt_id.ok_or_else(invalid)?
        { return Err(invalid()); }
        let origin = draft.model_origin.ok_or_else(invalid)?;
        let bound = self.memory.bound_model_turn_by_id(origin.model_turn_id, &self.evidence)?
            .ok_or_else(invalid)?;
        let dispatch = self.memory.bound_model_dispatch(origin.model_turn_id, &self.evidence)?
            .ok_or_else(invalid)?;
        let terminal = self.memory.model_turn_terminal_result(dispatch.execution_id, &self.evidence)?
            .ok_or_else(invalid)?;
        if terminal.outcome != ModelTurnOutcome::Completed || occurred_at_ms < terminal.completed_at_ms {
            return Err(invalid());
        }
        let response_sha = terminal.response_evidence_sha256.ok_or_else(invalid)?;
        let response = read_retained_model_response(&self.evidence, response_sha)?;
        let binding = self.agent_workflows.recover_directory_tool_binding(
            &self.memory, &self.evidence, &self.shadow_workspaces, &self.workspace_grants, workbench_id,
        )?;
        if binding.task_id != current.task_id || binding.node_id != draft.node_id
            || binding.workspace_revision != draft.workspace_revision
            || binding.workspace_state_sha256 != draft.workspace_state_sha256
        { return Err(invalid()); }
        let scope = CumulativeAgentSessionScope {
            owner_id: self.owner_authority.owner_id, workbench_id, task_id: binding.task_id,
            plan_id: binding.plan_id, plan_revision: binding.plan_revision,
            plan_integrity_sha256: binding.plan_integrity_sha256, node_id: binding.node_id,
        };
        let session = self.agent_sessions.load(&self.evidence, &scope)?.ok_or_else(invalid)?;
        let key = bound.binding.idempotency_key;
        let step = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: origin.model_turn_id, call_id: origin.call_id,
            tool: local_ai_tools::ToolName::parse(&draft.tool_name).map_err(|_| invalid())?,
            action_attempt_id: draft.attempt_id, after_success_plan_transition: None,
            progress_redirect: None, completion_report: None,
        };
        if !session.record.pending_turn.is_some_and(|pending| pending.idempotency_key == key)
            && session.record.last_step.as_ref() != Some(&step)
        { return Err(invalid()); }
        // This typed preparation verifies the original completed response and
        // controller binding; it cannot substitute a different model action.
        self.prepare_tool_action_attempt(preparation)?;
        let head = self.memory.action_attempt_head(draft.attempt_id)?;
        let result_sha = if head.state == ActionAttemptState::Prepared {
            let proof = put_evidence_json(&self.evidence, &serde_json::json!({
                "kind":"unlaunched_action_preparation_recovery_v1", "attempt_id":draft.attempt_id,
                "model_response_sha256":response_sha, "published_checkpoint_sha256":published.integrity_sha256,
                "current_checkpoint_sha256":current.integrity_sha256,
                "tool_executed":false, "observed_at_ms":occurred_at_ms,
            }))?;
            let observation = ActionObservation {
                action_id: draft.controller_action_id, status: local_ai_controller::ActionStatus::Failed,
                summary: "Tool preparation was interrupted; the operation did not run".into(),
                output: serde_json::json!({"error_code":"interrupted_before_tool_launch", "operation_executed":false}),
                evidence_sha256: Some(proof.sha256),
            };
            let result = put_evidence_json(&self.evidence, &observation)?;
            self.memory.transition_action_attempt(&local_ai_memory::ActionAttemptTransition {
                event_id: local_ai_core::EventId::new(), attempt_id: draft.attempt_id,
                expected_state: ActionAttemptState::Prepared, expected_event_count: head.event_count,
                state: ActionAttemptState::Failed, occurred_at_ms,
                result_sha256: Some(result.sha256), evidence_sha256: proof.sha256,
                rationale: "Recover the exact unlaunched model action after preparation failure; no tool replay".into(),
            }, &self.evidence)?;
            result.sha256
        } else if head.state == ActionAttemptState::Failed {
            head.result_sha256.ok_or_else(invalid)?
        } else { return Err(invalid()); };
        let observation: ActionObservation = read_evidence_json(&self.evidence, result_sha)?;
        if observation.action_id != draft.controller_action_id
            || observation.status != local_ai_controller::ActionStatus::Failed
            || observation.output["error_code"] != "interrupted_before_tool_launch"
            || observation.output["operation_executed"] != false
        { return Err(invalid()); }
        let settled = self.agent_sessions.settle_turn(&self.evidence, &scope, session.record.surface,
            Some(key), step, occurred_at_ms)?;
        Ok(serde_json::json!({
            "turn":{"turn_id":origin.model_turn_id,"execution_id":dispatch.execution_id,
                "response_evidence_sha256":response_sha,"response_usage":response.usage,
                "finish_reason":response.finish_reason,"terminal_outcome":"completed",
                "runtime_disposition":terminal.runtime_disposition,"settled":true,
                "recovered_unlaunched_action":true,"agent_session_evidence_sha256":settled.evidence_sha256,
                "action_preparation_recovery_sha256":observation.evidence_sha256},
            "action":{"action_attempt_id":draft.attempt_id,"tool":draft.tool_name,
                "arguments_sha256":draft.arguments_sha256,"status":"failed",
                "evidence_sha256":observation.evidence_sha256,"output":observation.output,
                "recovered_unlaunched_action":true},
            "feedback":serde_json::json!({"tool":draft.tool_name,"status":"failed",
                "summary":observation.summary,"output":observation.output}).to_string(),
            "checkpoint":current,"lease_head":self.memory.worker_lease_head(draft.task_id,draft.lane)?,
            "tool_executed":false,"model_inference_replayed":false,
        }))
    }

    /// Reconstruct the missing runner receipt from immutable action, model and
    /// session evidence. This path neither dispatches a tool nor settles one.
    /// An incomplete action still needs its existing tool-specific recovery.
    #[allow(clippy::too_many_lines)]
    /// Reopen an adjacent checkpoint that published an exact pending action
    /// cursor before the action record could be inserted. No tool is executed.
    pub fn recover_directory_unprepared_pending_checkpoint(
        &self, workbench_id: WorkbenchId,
        published: &WorkerCheckpoint, current: &WorkerCheckpoint,
    ) -> Result<Option<Sha256Digest>, CumulativePlatformError> {
        if !adjacent_checkpoints(published,current)
            || self.memory.worker_checkpoint_record(published.checkpoint_id)? != *published
            || current.open_external_handles != published.open_external_handles
        {return Ok(None);}
        self.directory_pending_preparation_checkpoint(workbench_id,current)
    }

    /// Verify an unprepared pending cursor, including a faithful first
    /// checkpoint after lease takeover. This only proves restart state;
    /// execution still requires ordinary argument, grant and lease admission.
    pub fn directory_pending_preparation_checkpoint(
        &self, workbench_id: WorkbenchId, current: &WorkerCheckpoint,
    ) -> Result<Option<Sha256Digest>, CumulativePlatformError> {
        self.verify_operation_boundary()?;
        if self.memory.worker_checkpoint_record(current.checkpoint_id)? != *current {return Ok(None);}
        let Some(id)=current.current_action_attempt_id else {return Ok(None);};
        match self.memory.action_attempt(id) {
            Ok(_)=>return Ok(None),
            Err(local_ai_memory::MemoryStoreError::NotFound)=>{},
            Err(error)=>return Err(error.into()),
        }
        let binding=self.agent_workflows.recover_directory_tool_binding(
            &self.memory,&self.evidence,&self.shadow_workspaces,&self.workspace_grants,workbench_id)?;
        let scope=CumulativeAgentSessionScope {
            owner_id:self.owner_authority.owner_id,workbench_id,task_id:binding.task_id,
            plan_id:binding.plan_id,plan_revision:binding.plan_revision,
            plan_integrity_sha256:binding.plan_integrity_sha256,node_id:binding.node_id,
        };
        let Some(session)=self.agent_sessions.load(&self.evidence,&scope)? else {return Ok(None);};
        let Some(pending)=session.record.pending_turn else {return Ok(None);};
        let bound=self.memory.bound_model_turn(pending.idempotency_key,&self.evidence)?
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let dispatch=self.memory.bound_model_dispatch(bound.binding.turn_id,&self.evidence)?
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let terminal=self.memory.model_turn_terminal_result(dispatch.execution_id,&self.evidence)?
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let Some(response_sha)=terminal.response_evidence_sha256 else {return Ok(None);};
        let response=read_retained_model_response(&self.evidence,response_sha)?;
        // Output-limit recovery can publish the same pending cursor before
        // preparation is admitted. Reopen only its exact retained call ID;
        // the normal recovery executor still validates and stages the bytes.
        let call_id = match (response.message.tool_calls.as_slice(), response.incomplete_tool_calls.as_slice()) {
            ([call], []) => call.call_id,
            ([], [fragment]) if response.finish_reason == local_ai_core::FinishReason::OutputLimit
                && matches!(fragment.name.as_str(), "file.write" | "file" | "draft.append")
                && fragment.arguments_bytes > 0
                && self.evidence.verify(fragment.arguments_sha256)?.bytes == fragment.arguments_bytes
                => fragment.call_id,
            _ => return Ok(None),
        };
        let source=self.memory.worker_checkpoint_record(bound.request.checkpoint_id
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?)?;
        let cursor_identity=call_id.as_uuid()==current.checkpoint_id.as_uuid()
            || (current.previous_checkpoint_id.is_none() && current.generation>source.generation
                && current.lease_id!=source.lease_id);
        if terminal.outcome!=ModelTurnOutcome::Completed
            || call_id.as_uuid()!=id.as_uuid() || !cursor_identity
            || binding.task_id!=current.task_id || binding.plan_id!=current.plan_id
            || binding.plan_revision!=current.plan_revision
            || binding.plan_integrity_sha256!=current.plan_integrity_sha256
            || bound.request.worker_id!=current.worker_id || bound.request.task_id!=current.task_id
            || source.plan_integrity_sha256!=current.plan_integrity_sha256
            || source.capsule_id!=current.capsule_id
            || source.capsule_integrity_sha256!=current.capsule_integrity_sha256
            || terminal.completed_at_ms>current.created_at_ms
            || current.open_external_handles.iter().any(|handle|!source.open_external_handles.contains(handle))
            || current.remaining_budgets.iter().any(|(key,value)|source.remaining_budgets.get(key).is_none_or(|old|value>old))
        {return Ok(None);}
        let proof=put_evidence_json(&self.evidence,&serde_json::json!({
            "kind":"unprepared_pending_checkpoint_recovery_v2",
            "model_turn_id":bound.binding.turn_id,"call_id":call_id,
            "model_response_sha256":response_sha,"original_session_sha256":session.evidence_sha256,
            "source_checkpoint_sha256":source.integrity_sha256,
            "current_checkpoint_sha256":current.integrity_sha256,
            "action_record_exists":false,"tool_executed":false,"model_reinferred":false,
        }))?;
        Ok(Some(proof.sha256))
    }

    pub fn recover_directory_observed_action_checkpoint(
        &self,
        workbench_id: WorkbenchId,
        published: &WorkerCheckpoint,
        current: &WorkerCheckpoint,
    ) -> Result<Option<Value>, CumulativePlatformError> {
        self.verify_operation_boundary()?;
        if !adjacent_observed_checkpoints(published, current)
            || self
                .memory
                .worker_checkpoint_record(published.checkpoint_id)?
                != *published
            || self
                .memory
                .worker_checkpoint_record(current.checkpoint_id)?
                != *current
        {
            return Ok(None);
        }
        let Some(id) = current.current_action_attempt_id else {
            return Ok(None);
        };
        let attempt = match self.memory.action_attempt(id) {
            Ok(attempt)=>attempt,
            Err(local_ai_memory::MemoryStoreError::NotFound)=>return Ok(None),
            Err(error)=>return Err(error.into()),
        };
        let head = self.memory.action_attempt_head(id)?;
        if head.state != ActionAttemptState::Observed
            || attempt.task_id != current.task_id
            || attempt.worker_id != current.worker_id
            || attempt.lease_id != current.lease_id
            || attempt.lease_generation != current.generation
            || attempt.plan_id != current.plan_id
            || attempt.plan_revision != current.plan_revision
            || attempt.plan_integrity_sha256 != current.plan_integrity_sha256
            || attempt.checkpoint_id != Some(current.checkpoint_id)
            || attempt.checkpoint_sha256 != Some(current.integrity_sha256)
        {
            return Ok(None);
        }
        let Some(origin) = attempt.model_origin else {
            return Ok(None);
        };
        let binding = self.agent_workflows.recover_directory_tool_binding(
            &self.memory,
            &self.evidence,
            &self.shadow_workspaces,
            &self.workspace_grants,
            workbench_id,
        )?;
        if binding.task_id != current.task_id
            || binding.plan_id != current.plan_id
            || binding.plan_revision != current.plan_revision
            || binding.plan_integrity_sha256 != current.plan_integrity_sha256
            || binding.node_id != attempt.node_id
            || binding.workspace_revision != attempt.workspace_revision
            || binding.workspace_state_sha256 != attempt.workspace_state_sha256
        {
            return Ok(None);
        }
        let scope = CumulativeAgentSessionScope {
            owner_id: self.owner_authority.owner_id,
            workbench_id,
            task_id: binding.task_id,
            plan_id: binding.plan_id,
            plan_revision: binding.plan_revision,
            plan_integrity_sha256: binding.plan_integrity_sha256,
            node_id: binding.node_id,
        };
        let Some(session) = self.agent_sessions.load(&self.evidence, &scope)? else {
            return Ok(None);
        };
        if !matches!(session.record.last_step.as_ref(),
            Some(CumulativeAgentSessionStep::ToolSettled {
                model_turn_id, call_id, tool, action_attempt_id, ..
            }) if *model_turn_id == origin.model_turn_id && *call_id == origin.call_id
                && tool.as_str() == attempt.tool_name && *action_attempt_id == id)
        {
            return Ok(None);
        }
        let dispatch = self
            .memory
            .bound_model_dispatch(origin.model_turn_id, &self.evidence)?
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let terminal = self
            .memory
            .model_turn_terminal_result(dispatch.execution_id, &self.evidence)?
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        if terminal.outcome != ModelTurnOutcome::Completed {
            return Ok(None);
        }
        let response_sha = terminal
            .response_evidence_sha256
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let response = read_retained_model_response(&self.evidence, response_sha)?;
        let (retained_origin, call, arguments_sha) =
            recent_history_tool_call(&self.evidence, &response, &attempt)?;
        if retained_origin != origin
            || call.call_id != origin.call_id
            || call.name != attempt.tool_name
            || arguments_sha != attempt.arguments_sha256
            || response.request_id != dispatch.request_id
        {
            return Ok(None);
        }
        let observed_sha = head
            .result_sha256
            .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
        let observation: ActionObservation = read_evidence_json(&self.evidence, observed_sha)?;
        if observation.action_id != attempt.controller_action_id {
            return Ok(None);
        }
        let original_observed_at_ms = if let Some(digest) = head.last_evidence_sha256
            .filter(|digest| attempt.tool_name == PROCESS_RUN_TOOL && *digest != observed_sha)
        {
            let recovery: Value = read_evidence_json(&self.evidence, digest)?;
            recovered_process_observation_time(
                id, attempt.prepared_at_ms, head.updated_at_ms, &recovery,
            )?
        } else {
            head.updated_at_ms
        };
        let proof = put_evidence_json(
            &self.evidence,
            &serde_json::json!({
                "kind":"already_settled_action_checkpoint_recovery_v1", "attempt_id":id,
                "published_checkpoint_sha256":published.integrity_sha256,
                "current_checkpoint_sha256":current.integrity_sha256,
                "model_response_sha256":response_sha,"observation_sha256":observed_sha,
                "agent_session_sha256":session.evidence_sha256,
                "tool_reexecuted":false,"session_resettled":false,
                "feedback_policy":"reference-retained-observation-v1",
            }),
        )?;
        Ok(Some(serde_json::json!({
            "turn":{"turn_id":origin.model_turn_id,"response_evidence_sha256":response_sha,
                "response_usage":response.usage,"finish_reason":response.finish_reason,
                "recovered_observed_action":true,"recovery_evidence_sha256":proof.sha256},
            "action":{"action_attempt_id":id,"tool":attempt.tool_name,
                "arguments_sha256":attempt.arguments_sha256,"status":local_ai_tools::outcome::classify(attempt.tool_name.as_str(),observation.status,&observation.output).status,
                "execution_status":observation.status,
                "evidence_sha256":observation.evidence_sha256,"output":observation.output,
                "recovered_observed_action":true},
            "original_observed_at_ms":original_observed_at_ms,
            "feedback":serde_json::json!({"kind":"retained_tool_result_reference",
                "tool":attempt.tool_name,"status":local_ai_tools::outcome::classify(attempt.tool_name.as_str(),observation.status,&observation.output).status,"action_attempt_id":id,
                "observation_sha256":observed_sha,
                "instruction":"The exact result is retained in conversation tool history or its published rolling summary. Continue from that result; this reference does not repeat or re-execute the action."}).to_string(),
        })))
    }
}

fn adjacent_checkpoints(published: &WorkerCheckpoint, current: &WorkerCheckpoint) -> bool {
    adjacent_checkpoint_chain(published, current)
        && current.open_external_handles.is_empty()
        && published.open_external_handles.is_empty()
}

fn adjacent_observed_checkpoints(published: &WorkerCheckpoint, current: &WorkerCheckpoint) -> bool {
    // A settled synchronous tool can leave an unrelated background job open.
    // Preserve those exact handles; ordinary lease reconciliation still observes
    // them on reopen. Recovery must neither add nor drop a handle.
    adjacent_checkpoint_chain(published, current)
        && current.open_external_handles == published.open_external_handles
}

fn adjacent_checkpoint_chain(published: &WorkerCheckpoint, current: &WorkerCheckpoint) -> bool {
    current.previous_checkpoint_id == Some(published.checkpoint_id)
        && current.previous_checkpoint_sha256 == Some(published.integrity_sha256)
        && current.task_id == published.task_id
        && current.worker_id == published.worker_id
        && current.lease_id == published.lease_id
        && current.generation == published.generation
        && current.lane == published.lane
        && current.plan_id == published.plan_id
        && current.plan_revision == published.plan_revision
        && current.plan_integrity_sha256 == published.plan_integrity_sha256
        && current.capsule_id == published.capsule_id
        && current.capsule_integrity_sha256 == published.capsule_integrity_sha256
}

// A completed process can be adopted after a long offline interval, then the
// runner can stop again before publishing its manifest. Its Observed event is
// a recovery-time record; use the verified supervisor's original finish time.
fn recovered_process_observation_time(
    attempt_id: ActionAttemptId,
    prepared_at_ms: i64,
    observed_at_ms: i64,
    proof: &Value,
) -> Result<i64, CumulativePlatformError> {
    if proof["kind"] != "completed_process_checkpoint_recovery_v1" {
        return Ok(observed_at_ms);
    }
    let finished = proof["supervisor_result"]["finished_at_ms"]
        .as_i64().ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    if proof["attempt_id"] != serde_json::json!(attempt_id)
        || finished < prepared_at_ms || finished > observed_at_ms
        || (!proof["original_observed_at_ms"].is_null()
            && proof["original_observed_at_ms"] != serde_json::json!(finished))
    {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    Ok(finished)
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recovered_process_uses_original_finish_across_two_offline_gaps() {
        let id = ActionAttemptId::new();
        let legacy = json!({"kind":"completed_process_checkpoint_recovery_v1",
            "attempt_id":id,"supervisor_result":{"finished_at_ms":1400}});
        assert_eq!(recovered_process_observation_time(id, 1100, 901400, &legacy).unwrap(), 1400);
        let mut current = legacy;
        current["original_observed_at_ms"] = json!(1400);
        assert_eq!(recovered_process_observation_time(id, 1100, 1801400, &current).unwrap(), 1400);
    }

    #[test]
    fn normal_observed_action_retains_its_worker_timestamp() {
        let id = ActionAttemptId::new();
        assert_eq!(recovered_process_observation_time(id, 1100, 1400,
            &json!({"kind":"normal_tool_result"})).unwrap(), 1400);
    }

    #[test]
    fn unrelated_or_inconsistent_recovery_time_cannot_extend_active_clock() {
        let id = ActionAttemptId::new();
        let valid = json!({"kind":"completed_process_checkpoint_recovery_v1",
            "attempt_id":id,"supervisor_result":{"finished_at_ms":1400}});
        for invalid in [
            json!({"attempt_id":ActionAttemptId::new()}),
            json!({"supervisor_result":{"finished_at_ms":1099}}),
            json!({"supervisor_result":{"finished_at_ms":901401}}),
            json!({"supervisor_result":{}}),
            json!({"original_observed_at_ms":1801400}),
        ] {
            let mut proof=valid.clone();
            for (key,value) in invalid.as_object().unwrap() {proof[key]=value.clone();}
            assert!(recovered_process_observation_time(id, 1100, 901400, &proof).is_err());
        }
    }
}
