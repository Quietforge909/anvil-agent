//! Narrow non-replay recovery for one completed model's failed direct search.
use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeModelResearchFailureRecovery {
    pub event_id: EventId,
    pub workbench_id: WorkbenchId,
    pub attempt_id: ActionAttemptId,
    pub expected_action_head: local_ai_memory::ActionAttemptHead,
    pub expected_worker_head_sha256: Sha256Digest,
    pub source_checkpoint_id: CheckpointId,
    pub source_checkpoint_sha256: Sha256Digest,
    pub session_evidence_sha256: Sha256Digest,
    pub pending: CumulativeAgentSessionPendingTurn,
    pub model_terminal_integrity_sha256: Sha256Digest,
    pub model_response_sha256: Sha256Digest,
    pub launch_evidence_sha256: Sha256Digest,
    pub discovery_evidence_sha256: Sha256Digest,
    pub native_failure_evidence_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
}

impl CumulativePlatform {
    /// Owner-private repair. No executor, provider, or model is invoked. The
    /// retained discovery is incomplete provenance, never a passing tool result.
    pub fn reconcile_desktop_failed_model_research_read(
        &mut self,
        context: &DesktopExecutionContext,
        request: &CumulativeModelResearchFailureRecovery,
    ) -> Result<Value, CumulativePlatformError> {
        self.verify_operation_boundary()?;
        let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
        if !request.event_id.is_v7()
            || request.occurred_at_ms < 0
            || request.expected_action_head.attempt_id != request.attempt_id
            || request.expected_action_head.state != ActionAttemptState::Launched
            || request.expected_action_head.last_evidence_sha256
                != Some(request.launch_evidence_sha256)
            || context.session().workbench_id != request.workbench_id
        {
            return Err(invalid());
        }
        let binding = self.desktop_session_binding(context)?;
        let attempt = self.memory.action_attempt(request.attempt_id)?;
        let origin = attempt.model_origin.ok_or_else(invalid)?;
        let checkpoint = self
            .memory
            .worker_checkpoint_record(request.source_checkpoint_id)?;
        let worker = self
            .memory
            .worker_lease_head(attempt.task_id, attempt.lane)?;
        validate_action_checkpoint_worker(request, &attempt, &checkpoint, &worker)?;
        if attempt.task_id != binding.task_id
            || attempt.plan_id != binding.plan_id
            || attempt.plan_revision != binding.plan_revision
            || attempt.plan_integrity_sha256 != binding.plan_integrity_sha256
            || attempt.node_id != binding.node_id
            || attempt.workspace_revision != binding.workspace_revision
            || attempt.workspace_state_sha256 == zero_digest()
        {
            return Err(invalid());
        }
        let scope = CumulativeAgentSessionScope {
            owner_id: self.owner_authority.owner_id,
            workbench_id: binding.workbench_id,
            task_id: binding.task_id,
            plan_id: binding.plan_id,
            plan_revision: binding.plan_revision,
            plan_integrity_sha256: binding.plan_integrity_sha256,
            node_id: binding.node_id,
        };
        self.require_owner(scope.owner_id)?;
        let original: crate::cumulative_agent_session::CumulativeAgentSessionRecord =
            read_evidence_json(&self.evidence, request.session_evidence_sha256)?;
        if original.scope != scope || original.pending_turn != Some(request.pending) {
            return Err(invalid());
        }
        let intent: CumulativeLocalAgentTurnIntent =
            read_evidence_json(&self.evidence, request.pending.intent_evidence_sha256)?;
        if intent.settings.idempotency_key != request.pending.idempotency_key
            || intent.context_request.task_id != scope.task_id
            || intent.context_request.node_id != scope.node_id
            || intent.surface != original.surface
        {
            return Err(invalid());
        }
        let session = self
            .agent_sessions
            .load(&self.evidence, &scope)?
            .ok_or_else(invalid)?;
        let step = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: origin.model_turn_id,
            call_id: origin.call_id,
            tool: ToolName::parse("research.select").map_err(|_| invalid())?,
            action_attempt_id: attempt.attempt_id,
            after_success_plan_transition: None,
            progress_redirect: None,
            completion_report: None,
        };
        let initial_session = session.evidence_sha256 == request.session_evidence_sha256
            && session.record.pending_turn == Some(request.pending);
        let settled_session = session.record.pending_turn.is_none()
            && session.record.settled_turn_idempotency_key == Some(request.pending.idempotency_key)
            && session.record.last_step.as_ref() == Some(&step);
        if !initial_session && !settled_session {
            return Err(invalid());
        }
        let queued = self
            .memory
            .bound_model_turn(request.pending.idempotency_key, &self.evidence)?
            .ok_or_else(invalid)?;
        if queued.binding.turn_id != origin.model_turn_id
            || queued.binding.task_id != attempt.task_id
            || queued.request.plan_id != scope.plan_id
            || queued.request.plan_revision != scope.plan_revision
        {
            return Err(invalid());
        }
        let dispatch = self
            .memory
            .bound_model_dispatch(origin.model_turn_id, &self.evidence)?
            .ok_or_else(invalid)?;
        let terminal = self
            .memory
            .model_turn_terminal_result(dispatch.execution_id, &self.evidence)?
            .ok_or_else(invalid)?;
        if terminal.outcome != ModelTurnOutcome::Completed
            || terminal.integrity_sha256 != request.model_terminal_integrity_sha256
            || terminal.response_evidence_sha256 != Some(request.model_response_sha256)
        {
            return Err(invalid());
        }
        let model_head = self.memory.model_turn_head(origin.model_turn_id)?;
        if model_head.status != local_ai_memory::ModelTurnStatus::Completed
            || model_head.result_sha256 != Some(request.model_response_sha256)
        {
            return Err(invalid());
        }
        let response = read_retained_model_response(&self.evidence, request.model_response_sha256)?;
        let (_, call, arguments_sha) =
            recent_history_tool_call(&self.evidence, &response, &attempt)?;
        if call.call_id != origin.call_id
            || call.name != "research.select"
            || arguments_sha != attempt.arguments_sha256
            || call.arguments.get("operation").and_then(Value::as_str) != Some("search_web")
            || local_ai_tools::research_request_uses_nested_inference(&call.arguments)?
        {
            return Err(invalid());
        }
        let launch: Value = read_evidence_json(&self.evidence, request.launch_evidence_sha256)?;
        let runtime: Value = read_evidence_json(&self.evidence, attempt.runtime_profile_evidence_sha256.ok_or_else(invalid)?)?;
        if !historical_research_source_matches(&runtime, context, &attempt) {
            return Err(invalid());
        }
        let failure: crate::native_chat_worker::NativeWorkerStatus =
            read_evidence_json(&self.evidence, request.native_failure_evidence_sha256)?;
        let discovery: Value =
            read_evidence_json(&self.evidence, request.discovery_evidence_sha256)?;
        let published = failure.checkpoint.as_ref().ok_or_else(invalid)?;
        if self
            .memory
            .worker_checkpoint_record(published.checkpoint.checkpoint_id)?
            != published.checkpoint
        {
            return Err(invalid());
        }
        let launch_proposal: ActionProposal =
            serde_json::from_value(launch.get("proposal").cloned().ok_or_else(invalid)?)?;
        if launch.get("action_attempt_id") != Some(&serde_json::to_value(attempt.attempt_id)?)
            || launch.get("runtime_profile_evidence_sha256")
                != Some(&serde_json::to_value(
                    attempt.runtime_profile_evidence_sha256,
                )?)
            || launch_proposal.action_id != attempt.controller_action_id
            || launch_proposal.action_kind != attempt.tool_name
            || launch_proposal.session_id.as_uuid() != context.conversation_id().as_uuid()
            || digest_json(&launch_proposal.input)? != attempt.arguments_sha256
        {
            return Err(invalid());
        }
        let candidate_count = validate_failure_provenance(
            context,
            request,
            &attempt,
            &checkpoint,
            &call.arguments,
            &launch,
            &failure,
            &discovery,
        )?;
        for provider in discovery["provider_responses"]
            .as_array()
            .ok_or_else(invalid)?
        {
            let raw = provider.get("raw_response").ok_or_else(invalid)?;
            let sha: Sha256Digest =
                serde_json::from_value(raw.get("sha256").cloned().ok_or_else(invalid)?)?;
            let receipt = self.evidence.verify(sha)?;
            if raw.get("bytes").and_then(Value::as_u64) != Some(receipt.bytes) {
                return Err(invalid());
            }
        }
        finish_recovery_projection(
            &mut self.memory,
            &self.evidence,
            &self.agent_sessions,
            request,
            &attempt,
            &scope,
            &original,
            &step,
            candidate_count,
        )
    }
}

// Native shared workspaces retain their initial dispatch snapshot in the
// workbench. A later action carries the snapshot after legitimate file edits.
// Recovery does not execute against either tree: bind the immutable action to
// its original runtime's exact task, workbench and selected source instead.
fn historical_research_source_matches(runtime:&Value, context:&DesktopExecutionContext, attempt:&ActionAttempt)->bool {
    runtime.get("workbench_id") == Some(&serde_json::json!(context.session().workbench_id))
        && runtime.get("task_id") == Some(&serde_json::json!(attempt.task_id))
        && runtime.get("project_id") == Some(&serde_json::json!(context.target().index_id()))
        && runtime.get("source_root") == Some(&serde_json::json!(context.target().root()))
        && runtime.get("workspace_root") == Some(&serde_json::json!(context.target().root()))
        && runtime.pointer("/execution_target/host_id") == Some(&serde_json::json!(context.host_id()))
        && runtime.pointer("/execution_target/conversation_id") == Some(&serde_json::json!(context.conversation_id()))
        && runtime.pointer("/execution_target/kind").and_then(Value::as_str) == Some("desktop_shared")
}

fn validate_action_checkpoint_worker(
    request: &CumulativeModelResearchFailureRecovery,
    attempt: &local_ai_memory::ActionAttempt,
    checkpoint: &WorkerCheckpoint,
    worker: &WorkerLeaseHead,
) -> Result<(), CumulativePlatformError> {
    if attempt.tool_name != "research.select"
        || attempt.retry_safety != RetrySafety::Idempotent
        || attempt.model_origin.is_none()
        || attempt.attempt_id != request.attempt_id
        || attempt.checkpoint_id != Some(checkpoint.checkpoint_id)
        || attempt.checkpoint_sha256 != Some(checkpoint.integrity_sha256)
        || checkpoint.checkpoint_id != request.source_checkpoint_id
        || checkpoint.integrity_sha256 != request.source_checkpoint_sha256
        || checkpoint.current_action_attempt_id != Some(attempt.attempt_id)
        || checkpoint.task_id != attempt.task_id
        || checkpoint.worker_id != attempt.worker_id
        || checkpoint.lease_id != attempt.lease_id
        || checkpoint.generation != attempt.lease_generation
        || checkpoint.lane != attempt.lane
        || checkpoint.plan_id != attempt.plan_id
        || checkpoint.plan_revision != attempt.plan_revision
        || checkpoint.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || worker.integrity_sha256 != request.expected_worker_head_sha256
        || worker.task_id != attempt.task_id
        || worker.lane != attempt.lane
        || worker.lease_id != attempt.lease_id
        || worker.worker_id != attempt.worker_id
        || worker.generation != attempt.lease_generation
        || worker.plan_id != attempt.plan_id
        || worker.plan_revision != attempt.plan_revision
        || worker.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || worker.last_checkpoint_id != Some(checkpoint.checkpoint_id)
        || worker.last_checkpoint_sha256 != Some(checkpoint.integrity_sha256)
    {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    Ok(())
}

fn finish_recovery_projection(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    sessions: &crate::cumulative_agent_session::CumulativeAgentSessionStore,
    request: &CumulativeModelResearchFailureRecovery,
    attempt: &local_ai_memory::ActionAttempt,
    scope: &CumulativeAgentSessionScope,
    original: &crate::cumulative_agent_session::CumulativeAgentSessionRecord,
    step: &CumulativeAgentSessionStep,
    candidate_count: usize,
) -> Result<Value, CumulativePlatformError> {
    let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
    let session = sessions.load(evidence, scope)?.ok_or_else(invalid)?;
    let initial_session = session.evidence_sha256 == request.session_evidence_sha256
        && session.record.pending_turn == Some(request.pending);
    let settled_session = session.record.pending_turn.is_none()
        && session.record.settled_turn_idempotency_key == Some(request.pending.idempotency_key)
        && session.record.last_step.as_ref() == Some(step);
    if !initial_session && !settled_session {
        return Err(invalid());
    }
    let plan = recovery_evidence(request, attempt, candidate_count)?;
    project_action_failure(memory, evidence, request, attempt, initial_session, &plan)?;
    let settled = sessions.settle_turn(
        evidence,
        &scope,
        original.surface.clone(),
        Some(request.pending.idempotency_key),
        step.clone(),
        request.occurred_at_ms,
    )?;
    Ok(
        serde_json::json!({"action_attempt_id":attempt.attempt_id,"status":"failed",
        "observation":plan.observation,"recovery_evidence_sha256":plan.proof_sha,
        "session_evidence_sha256":settled.evidence_sha256,"pending_model_settled":true,
        "search_reexecuted":false,"model_reexecuted":false,"result_complete":false}),
    )
}

struct RecoveryEvidence {
    proof: Value,
    proof_sha: Sha256Digest,
    observation: ActionObservation,
    result_sha: Sha256Digest,
}
fn recovery_evidence(
    request: &CumulativeModelResearchFailureRecovery,
    attempt: &local_ai_memory::ActionAttempt,
    candidate_count: usize,
) -> Result<RecoveryEvidence, CumulativePlatformError> {
    // Immutable deterministic intent is retained BEFORE either mutable
    // projection. A retry must present the identical owner request/proofs.
    let proof = serde_json::json!({
        "kind":"model_direct_research_failure_reconciliation_v1","request":request,
        "candidate_count":candidate_count,"search_reexecuted":false,"model_reexecuted":false,
        "discovery_is_unverified_provenance":true,"result_complete":false});
    let proof_sha = Sha256Digest::hash(&serde_json::to_vec(&proof)?);
    let observation=ActionObservation {action_id:attempt.controller_action_id,status:ActionStatus::Failed,
        summary:"Direct search discovery was retained, but document-reference binding failed; incomplete result, request not replayed".into(),
        output:serde_json::json!({"error_code":"public_document_binding_failed_after_discovery",
        "request_replayed":false,"result_complete":false,"outcome_unknown":true,
        "known_discovery_evidence_sha256":request.discovery_evidence_sha256,
        "known_candidate_count":candidate_count,"discovery_is_unverified_provenance":true}),
        evidence_sha256:Some(proof_sha)};
    let result_sha = Sha256Digest::hash(&serde_json::to_vec(&observation)?);
    Ok(RecoveryEvidence {
        proof,
        proof_sha,
        observation,
        result_sha,
    })
}

fn project_action_failure(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    request: &CumulativeModelResearchFailureRecovery,
    attempt: &local_ai_memory::ActionAttempt,
    initial_session: bool,
    plan: &RecoveryEvidence,
) -> Result<(), CumulativePlatformError> {
    let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
    let head = memory.action_attempt_head(attempt.attempt_id)?;
    if head == request.expected_action_head {
        if !initial_session {
            return Err(invalid());
        }
        let proof = put_evidence_json(evidence, &plan.proof)?;
        let result = put_evidence_json(evidence, &plan.observation)?;
        if proof.sha256 != plan.proof_sha || result.sha256 != plan.result_sha {
            return Err(invalid());
        }
        memory.transition_action_attempt(&ActionAttemptTransition {event_id:request.event_id,
        attempt_id:attempt.attempt_id,expected_state:ActionAttemptState::Launched,
        expected_event_count:head.event_count,state:ActionAttemptState::Failed,
        occurred_at_ms:request.occurred_at_ms,result_sha256:Some(plan.result_sha),
        evidence_sha256:plan.proof_sha,rationale:"Retain proven incomplete direct-search failure without executor or model replay".into()},evidence)?;
    } else if head.state != ActionAttemptState::Failed
        || head.last_event_id != request.event_id
        || head.event_count != request.expected_action_head.event_count + 1
        || head.result_sha256 != Some(plan.result_sha)
        || head.last_evidence_sha256 != Some(plan.proof_sha)
    {
        return Err(invalid());
    }
    Ok(())
}

// A worker publishes its last settled checkpoint while an executor fails.
// Accept only the exact current checkpoint or the immutable immediate predecessor
// already named by it, never an arbitrary older task snapshot.
fn failure_checkpoint_matches(source: &WorkerCheckpoint, published: &WorkerCheckpoint) -> bool {
    let exact = source == published;
    let immediate = source.previous_checkpoint_id == Some(published.checkpoint_id)
        && source.previous_checkpoint_sha256 == Some(published.integrity_sha256)
        && source.task_id == published.task_id
        && source.worker_id == published.worker_id
        && source.lease_id == published.lease_id
        && source.generation == published.generation
        && source.lane == published.lane
        && source.plan_id == published.plan_id
        && source.plan_revision == published.plan_revision
        && source.plan_integrity_sha256 == published.plan_integrity_sha256
        && published.created_at_ms <= source.created_at_ms;
    exact || immediate
}

fn validate_failure_provenance(
    context: &DesktopExecutionContext,
    request: &CumulativeModelResearchFailureRecovery,
    attempt: &local_ai_memory::ActionAttempt,
    checkpoint: &WorkerCheckpoint,
    arguments: &Value,
    launch: &Value,
    failure: &crate::native_chat_worker::NativeWorkerStatus,
    discovery: &Value,
) -> Result<usize, CumulativePlatformError> {
    let invalid = || CumulativePlatformError::InvalidAgentSessionContinuation;
    if launch.get("kind").and_then(Value::as_str) != Some("cumulative-local-research-launch")
        || failure.phase != crate::native_chat_worker::NativeWorkerPhase::RecoverableFailure
        || failure.host_id != context.host_id()
        || failure.agent_id != context.agent_id()
        || failure.conversation_id != context.conversation_id()
        || failure.task_id != Some(attempt.task_id)
        || failure
            .checkpoint
            .as_ref()
            .is_none_or(|s| !failure_checkpoint_matches(checkpoint, &s.checkpoint))
        || failure.error.as_deref()
            != Some(
                "executor failed: retained public document access failed: invalid retained public document: owner reference library unavailable",
            )
        || failure.observed_at_ms < request.expected_action_head.updated_at_ms
        || request.occurred_at_ms < failure.observed_at_ms
        || discovery.get("schema").and_then(Value::as_str)
            != Some("local-ai.web-search-discovery.v2")
        || discovery.pointer("/query/purpose").and_then(Value::as_str) != Some("direct")
        || discovery.pointer("/query/query") != arguments.get("query")
        || discovery
            .get("retrieved_at_unix_ms")
            .and_then(Value::as_i64)
            != Some(request.expected_action_head.updated_at_ms)
    {
        return Err(invalid());
    }
    let candidates = discovery
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if candidates.is_empty() || candidates.len() > 128 {
        return Err(invalid());
    }
    let responses = discovery
        .get("provider_responses")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if responses.is_empty() || responses.len() > 32 {
        return Err(invalid());
    }
    Ok(candidates.len())
}

/// Owner-private invocation. This is never exposed in the model catalog.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeResearchFailureRecoveryCommand {
    pub version: u16,
    pub desktop_state_root: PathBuf,
    pub platform_config: PlatformConfig,
    pub chat: crate::owner_ui_registry::ChatRecord,
    pub recovery: CumulativeModelResearchFailureRecovery,
}

#[cfg(windows)]
pub fn run_native_research_failure_recovery_command(
    path: &Path,
    expected_sha256: Sha256Digest,
) -> Result<Value, CumulativePlatformError> {
    let command = read_recovery_command(path, expected_sha256)?;
    let core = validate_command_roots(&command)?;
    // The ordinary exclusive Core application lock denies a competing worker.
    // No startup factory, model connection, provider, or owner registry opens.
    let mut platform = CumulativePlatform::open_owner_monitored(
        &command.platform_config,
        command.recovery.occurred_at_ms,
    )?;
    if platform.profile.state_root != core {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    let original: crate::cumulative_agent_session::CumulativeAgentSessionRecord =
        read_evidence_json(
            platform.evidence(),
            command.recovery.session_evidence_sha256,
        )?;
    let binding = command
        .chat
        .core_binding
        .as_ref()
        .ok_or(CumulativePlatformError::InvalidAgentSessionContinuation)?;
    if binding.session.as_ref() != Some(&original.scope)
        || binding.conversation_id != command.chat.conversation_id
        || binding.source_project_id != command.chat.target.source_project_id()
    {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    let target = match &command.chat.target {
        crate::owner_ui_registry::ChatTarget::Project {
            source_project_id,
            root,
            ..
        } => DesktopProjectTarget::Project {
            project_id: *source_project_id,
            root: root.clone(),
        },
        crate::owner_ui_registry::ChatTarget::General {
            index_id,
            working_directory,
        } => DesktopProjectTarget::General {
            index_id: *index_id,
            working_directory: working_directory.clone(),
        },
    };
    let context = DesktopExecutionContext::for_owned_chat(
        command.chat.host_id.clone(),
        command.chat.agent_id.clone(),
        command.chat.conversation_id,
        original.scope,
        target,
        &command.desktop_state_root,
    )
    .map_err(|_| CumulativePlatformError::InvalidAgentSessionContinuation)?;
    platform.reconcile_desktop_failed_model_research_read(&context, &command.recovery)
}

#[cfg(windows)]
fn read_recovery_command(
    path: &Path,
    expected_sha256: Sha256Digest,
) -> Result<NativeResearchFailureRecoveryCommand, CumulativePlatformError> {
    if !path.is_absolute() || expected_sha256 == zero_digest() {
        return Err(CumulativePlatformError::UnsafeStateObject);
    }
    // One checked open supplies both digest and decoded input, avoiding a
    // separate hash/read path and rejecting links, reparse points and sharing.
    let file = crate::private_state::open_read(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IDENTITY_BYTES || Sha256Digest::hash(&bytes) != expected_sha256 {
        return Err(CumulativePlatformError::UnsafeStateObject);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(windows)]
fn validate_command_roots(
    command: &NativeResearchFailureRecoveryCommand,
) -> Result<PathBuf, CumulativePlatformError> {
    use crate::owner_ui_registry::RecordState;
    if command.version != 1
        || command.chat.state != RecordState::Active
        || command.chat.core_binding.is_none()
        || !command.desktop_state_root.is_absolute()
        || command.desktop_state_root.canonicalize()? != command.desktop_state_root
    {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    validate_private_directory(&command.desktop_state_root)?;
    let chat = command
        .desktop_state_root
        .join("tool-runtime/chats")
        .join(command.chat.conversation_id.to_string());
    validate_private_directory(&chat)?;
    let core = chat.join("core");
    validate_private_directory(&core)?;
    if core.canonicalize()? != core || command.platform_config.state.directory != core {
        return Err(CumulativePlatformError::InvalidAgentSessionContinuation);
    }
    // Reject absent or foreign roots before MemoryStore can create anything.
    validate_private_file(&core.join("memory.db"))?;
    validate_private_file(&core.join(IDENTITY_FILE))?;
    validate_private_file(&core.join(OWNER_AUTHORITY_FILE))?;
    command.platform_config.validate()?;
    Ok(core)
}

#[cfg(all(test, windows))]
#[path = "platform_research_failure_recovery_tests.rs"]
mod tests;
