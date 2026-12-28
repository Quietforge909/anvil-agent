use super::{
    ModelTurnConversationBinding, ModelTurnOutcome, ModelTurnStatus, conversation,
    load_model_turn_binding_by_turn_optional, load_model_turn_dispatch_binding_by_turn_optional,
    load_model_turn_head, load_model_turn_request, load_model_turn_terminal_result_optional,
    read_bound_json, verify_dispatch_binding_against_input, verify_dispatch_binding_input,
    verify_terminal_result_binding,
};
use crate::{
    ActionAttempt, ActionAttemptModelOrigin, ActionAttemptState, MemoryStore, MemoryStoreError,
    WorkerLane,
};
use local_ai_core::{
    ActionAttemptId, EventId, FinishReason, MessageId, ModelRequest, ModelResponse, ModelTurnId,
    PlanNodeId, Sha256Digest, TaskId, ToolCallProposal,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

mod projection;
mod automatic_load;
pub use automatic_load::{AutomaticToolLoadBinding, AutomaticToolCallDecoding};
pub(crate) use projection::{settle_history, verify_history};

const MAX_LATER_SUCCESSFUL_ACTIONS: usize = 4_096;

/// Exact durable identity used to find an already-successful model action.
/// Catalog revisions and display descriptors are intentionally excluded: they
/// can change when the dynamic surface is reloaded without changing execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuccessfulBackgroundModelActionQuery<'a> {
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub source_message_id: MessageId,
    pub observed_at_ms: i64,
    pub tool_name: &'a str,
    pub arguments_sha256: Sha256Digest,
    pub workspace_state_sha256: Sha256Digest,
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub input_schema_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
}

/// Durable scope used to prove that a later successful use of the same
/// adaptive information tool supersedes an earlier failed acquisition. The
/// controller decides which tools have this semantic; memory only proves the
/// exact ordering, goal scope, and retained successful action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaterSuccessfulBackgroundModelActionQuery<'a> {
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub source_message_id: MessageId,
    pub observed_at_ms: i64,
    pub tool_name: &'a str,
    pub after_prepared_at_ms: i64,
    pub after_attempt_id: ActionAttemptId,
}

#[derive(Deserialize)]
struct OutputLimitedActionRecoveryEvidence {
    version: u8,
    kind: String,
    model_turn_id: ModelTurnId,
    call_id: MessageId,
    source_arguments_sha256: Sha256Digest,
    source_arguments_bytes: u64,
    recovered_call: ToolCallProposal,
    #[serde(default)]
    numbered_tool: Option<local_ai_core::ToolDefinition>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerBoundActionEvidence {
    pub version: u8,
    pub kind: String,
    pub model_turn_id: ModelTurnId,
    pub raw_call: ToolCallProposal,
    pub bound_call: ToolCallProposal,
    /// Retained request facade for numbered or platform-owned arguments.
    /// The historical field name is retained for durable evidence compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numbered_tool: Option<local_ai_core::ToolDefinition>,
}

impl ControllerBoundActionEvidence {
    #[must_use]
    pub fn valid_unified_version(&self) -> bool {
        (self.version == 2 && self.kind == "unified_tool_interface_v2_binding")
            || (self.version == 3 && self.kind == "syntax_repaired_tool_binding")
    }

    #[must_use]
    pub fn matches_unified_call(&self) -> bool {
        if self.version == 3 {
            return self.valid_unified_version() && self.numbered_tool.as_ref().is_some_and(|tool| {
                local_ai_core::tool_syntax_recovery::recover(tool, &self.raw_call).is_some()
                    && local_ai_core::tool_interface::validate_binding(std::slice::from_ref(tool), &self.raw_call, &self.bound_call)
            });
        }
        match &self.numbered_tool {
            Some(tool) => local_ai_core::tool_syntax_recovery::recover(tool, &self.raw_call).is_none()
                && (local_ai_core::tool_numbered::is_numbered(tool) || local_ai_core::tool_owned_state::is_bound(tool))
                && local_ai_core::tool_interface::validate_binding(std::slice::from_ref(tool), &self.raw_call, &self.bound_call),
            None => local_ai_core::tool_interface::binding_matches(&self.raw_call, &self.bound_call),
        }
    }
    #[must_use]
    pub fn matches_request(&self, tools: &[local_ai_core::ToolDefinition]) -> bool {
        self.numbered_tool.as_ref().is_none_or(|tool| tools.iter().any(|loaded| loaded == tool))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerBoundAfterSuccessEvidence {
    pub version: u8,
    pub kind: String,
    pub model_turn_id: ModelTurnId,
    pub raw_call: ToolCallProposal,
    pub bound_call: ToolCallProposal,
    pub transition_call: Option<ToolCallProposal>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetainedControllerBindingEvidence {
    AutomaticLoad(AutomaticToolLoadBinding),
    DraftAppend(ControllerBoundActionEvidence),
    AfterSuccess(ControllerBoundAfterSuccessEvidence),
    UnifiedTool(ControllerBoundActionEvidence),
}

impl RetainedControllerBindingEvidence {
    #[must_use]
    pub const fn model_turn_id(&self) -> ModelTurnId {
        match self {
            Self::AutomaticLoad(binding) => binding.model_turn_id,
            Self::DraftAppend(binding) | Self::UnifiedTool(binding) => binding.model_turn_id,
            Self::AfterSuccess(binding) => binding.model_turn_id,
        }
    }

    #[must_use]
    pub const fn raw_call(&self) -> &ToolCallProposal {
        match self {
            Self::AutomaticLoad(binding) => &binding.raw_call,
            Self::DraftAppend(binding) | Self::UnifiedTool(binding) => &binding.raw_call,
            Self::AfterSuccess(binding) => &binding.raw_call,
        }
    }

    #[must_use]
    pub const fn bound_call(&self) -> &ToolCallProposal {
        match self {
            Self::AutomaticLoad(binding) => binding.bound_call(),
            Self::DraftAppend(binding) | Self::UnifiedTool(binding) => &binding.bound_call,
            Self::AfterSuccess(binding) => &binding.bound_call,
        }
    }
}

/// Decode one strict controller-owned model-call binding by its retained kind.
///
/// # Errors
///
/// Rejects unknown kinds, fields, or malformed call identities.
pub fn decode_controller_binding_evidence(
    retained: serde_json::Value,
) -> Result<RetainedControllerBindingEvidence, MemoryStoreError> {
    match retained.get("kind").and_then(serde_json::Value::as_str) {
        Some("automatic_tool_load_binding") => Ok(RetainedControllerBindingEvidence::AutomaticLoad(
            serde_json::from_value(retained)?,
        )),
        Some("draft_editor_append_binding") => Ok(RetainedControllerBindingEvidence::DraftAppend(
            serde_json::from_value(retained)?,
        )),
        Some("after_success_step_transition_binding") => Ok(
            RetainedControllerBindingEvidence::AfterSuccess(serde_json::from_value(retained)?),
        ),
        Some("unified_tool_interface_v2_binding" | "syntax_repaired_tool_binding") => {
            let binding: ControllerBoundActionEvidence = serde_json::from_value(retained)?;
            if !binding.valid_unified_version()
                || !binding.matches_unified_call()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(RetainedControllerBindingEvidence::UnifiedTool(binding))
        }
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn valid_after_success_binding(binding: &ControllerBoundAfterSuccessEvidence) -> bool {
    let Some(mut bound_arguments) = binding.raw_call.arguments.as_object().cloned() else {
        return false;
    };
    let Some(status) = bound_arguments
        .remove("after_success_step_status")
        .and_then(|value| value.as_str().map(str::to_owned))
    else {
        return false;
    };
    let calls_match = binding.kind == "after_success_step_transition_binding"
        && matches!(status.as_str(), "completed" | "implemented")
        && binding.raw_call.call_id == binding.bound_call.call_id
        && binding.raw_call.name == binding.bound_call.name
        && binding.bound_call.arguments == serde_json::Value::Object(bound_arguments);
    if !calls_match {
        return false;
    }
    let Some(transition) = &binding.transition_call else {
        // Version 2 retains an optional status hint without inventing a plan
        // or step. Version 1 always contains its original exact transition.
        return binding.version == 2;
    };
    let Some(transition_arguments) = transition.arguments.as_object() else {
        return false;
    };
    binding.version == 1
        && binding.raw_call.call_id == transition.call_id
        && transition.name == "plan.update"
        && transition_arguments
            .get("status")
            .and_then(serde_json::Value::as_str)
            == Some(status.as_str())
        && transition_arguments
            .get("step_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|step_id| !step_id.is_empty())
}

fn request_exposes_after_success_binding(
    request: &ModelRequest,
    binding: &ControllerBoundAfterSuccessEvidence,
) -> bool {
    request.tools.iter().any(|tool| {
        tool.name == binding.raw_call.name
            && schema_exposes_after_success_status(&tool.input_schema)
    }) && request.tools.iter().any(|tool| tool.name == "plan.update")
}

fn schema_exposes_after_success_status(schema: &serde_json::Value) -> bool {
    if schema["properties"]
        .as_object()
        .is_some_and(|properties| properties.contains_key("after_success_step_status"))
    {
        return true;
    }
    ["oneOf", "anyOf"].into_iter().any(|key| {
        schema[key].as_array().is_some_and(|branches| {
            !branches.is_empty() && branches.iter().all(schema_exposes_after_success_status)
        })
    })
}

fn controller_bound_draft_editor_request(request: &ModelRequest) -> bool {
    let [tool] = request.tools.as_slice() else {
        return false;
    };
    tool.name == "draft.append"
        && tool.input_schema
            == serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 65536,
                        "description": "Only the new UTF-8 code bytes beginning at the retained draft offset."
                    }
                },
                "required": ["text"],
                "additionalProperties": false
            })
}

fn verify_controller_bound_action_origin(
    origin: ActionAttemptModelOrigin,
    attempt: &ActionAttempt,
    response: &ModelResponse,
    model_request: &ModelRequest,
    evidence: &EvidenceStore,
    binding_sha256: Sha256Digest,
    turn_binding: &super::ModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    let binding = decode_controller_binding_evidence(read_bound_json(evidence, binding_sha256)?)?;
    let [raw_call] = response.message.tool_calls.as_slice() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let valid = match binding {
        RetainedControllerBindingEvidence::AutomaticLoad(binding) => {
            binding.model_turn_id == origin.model_turn_id && binding.raw_call == *raw_call
                && raw_call.call_id == origin.call_id && raw_call.name == attempt.tool_name
                && binding.bound_call().call_id == origin.call_id
                && binding.bound_call().name == attempt.tool_name
                && canonical_json_sha256(&binding.bound_call().arguments)? == attempt.arguments_sha256
                && binding.matches_attempt(attempt, model_request, turn_binding, evidence)?
        }
        RetainedControllerBindingEvidence::DraftAppend(binding) => {
            binding.version == 1
                && binding.kind == "draft_editor_append_binding"
                && binding.model_turn_id == origin.model_turn_id
                && binding.raw_call == *raw_call
                && binding.raw_call.call_id == origin.call_id
                && binding.raw_call.name == "draft.append"
                && binding.bound_call.call_id == origin.call_id
                && binding.bound_call.name == attempt.tool_name
                && binding
                    .raw_call
                    .arguments
                    .as_object()
                    .is_some_and(|_| local_ai_core::tool_interface::is_draft_editor_text_call(&binding.raw_call))
                && binding.raw_call.arguments["text"] == binding.bound_call.arguments["text"]
                && canonical_json_sha256(&binding.bound_call.arguments)? == attempt.arguments_sha256
                && controller_bound_draft_editor_request(model_request)
        }
        RetainedControllerBindingEvidence::UnifiedTool(binding) => {
            binding.valid_unified_version()
                && binding.model_turn_id == origin.model_turn_id
                && binding.raw_call == *raw_call
                && binding.raw_call.call_id == origin.call_id
                && binding.bound_call.name == attempt.tool_name
                && canonical_json_sha256(&binding.bound_call.arguments)? == attempt.arguments_sha256
                && binding.matches_request(&model_request.tools)
                && local_ai_core::tool_interface::validate_binding(
                    &model_request.tools,
                    &binding.raw_call,
                    &binding.bound_call,
                )
        }
        RetainedControllerBindingEvidence::AfterSuccess(binding) => {
            binding.model_turn_id == origin.model_turn_id
                && binding.raw_call == *raw_call
                && binding.raw_call.call_id == origin.call_id
                && binding.bound_call.call_id == origin.call_id
                && binding.bound_call.name == attempt.tool_name
                && canonical_json_sha256(&binding.bound_call.arguments)? == attempt.arguments_sha256
                && valid_after_success_binding(&binding)
                && request_exposes_after_success_binding(model_request, &binding)
        }
    };
    if !valid || !response.incomplete_tool_calls.is_empty() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_output_limited_action_origin(
    origin: ActionAttemptModelOrigin,
    attempt: &ActionAttempt,
    response: &ModelResponse,
    model_request: &ModelRequest,
    evidence: &EvidenceStore,
    recovery_sha256: Sha256Digest,
) -> Result<(), MemoryStoreError> {
    let recovery: OutputLimitedActionRecoveryEvidence = read_bound_json(evidence, recovery_sha256)?;
    let [fragment] = response.incomplete_tool_calls.as_slice() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let source = evidence.verify(fragment.arguments_sha256)?;
    let recovery_kind_matches = matches!(
        (fragment.name.as_str(), recovery.kind.as_str()),
        ("draft.append", "output_limited_draft_append_recovery")
            | ("file.write" | "file", "output_limited_file_write_recovery")
    );
    // The recovery executor owns the current write contract. Memory verifies
    // provenance and exact arguments, not a duplicate operation vocabulary.
    // Incomplete output cannot apply a result-gated step annotation.
    if recovery.version != 1
        || !recovery_kind_matches
        || recovery
            .recovered_call
            .arguments
            .get("after_success_step_status")
            .is_some()
        || recovery.numbered_tool.as_ref().is_some_and(|tool| {
            !local_ai_core::tool_numbered::is_numbered(tool)
                || !model_request.tools.iter().any(|loaded| loaded == tool && loaded.name == fragment.name)
                || local_ai_core::tool_numbered::unproject(tool).is_err()
        })
        || model_request.tools.iter().any(|tool| tool.name == fragment.name && local_ai_core::tool_numbered::is_numbered(tool)) != recovery.numbered_tool.is_some()
        || recovery.model_turn_id != origin.model_turn_id
        || recovery.call_id != origin.call_id
        || response.finish_reason != FinishReason::OutputLimit
        || !response.message.tool_calls.is_empty()
        || fragment.call_id != origin.call_id
        || !(fragment.name == attempt.tool_name
            || fragment.name == "file" && attempt.tool_name == "file.write")
        || fragment.arguments_sha256 != recovery.source_arguments_sha256
        || fragment.arguments_bytes != recovery.source_arguments_bytes
        || fragment.arguments_bytes == 0
        || source.bytes != fragment.arguments_bytes
        || recovery.recovered_call.call_id != origin.call_id
        || !(recovery.recovered_call.name == fragment.name
            || fragment.name == "file" && recovery.recovered_call.name == "file.write")
        || canonical_json_sha256(&recovery.recovered_call.arguments)? != attempt.arguments_sha256
        || !model_request
            .tools
            .iter()
            .any(|tool| tool.name == fragment.name)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

impl MemoryStore {
    /// Recover an earlier successful action with the same executable identity
    /// and unchanged workspace. This full-history lookup is a policy primitive,
    /// unlike the bounded recent-action window used to compile model context.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope and missing, mismatched, or corrupt bound evidence.
    pub fn successful_background_model_action(
        &self,
        query: &SuccessfulBackgroundModelActionQuery<'_>,
        evidence: &EvidenceStore,
    ) -> Result<Option<ActionAttempt>, MemoryStoreError> {
        let active = self.active_goal_plan(query.task_id)?;
        if query.observed_at_ms < 0
            || query.tool_name.is_empty()
            || active.goal.source_message_id != query.source_message_id
            || !active
                .plan
                .nodes
                .iter()
                .any(|node| node.node_id == query.node_id)
        {
            return Err(MemoryStoreError::InvalidInput(
                "successful model action scope",
            ));
        }
        let runtime_profile_evidence_sha256 = query
            .runtime_profile_evidence_sha256
            .map(|sha256| sha256.to_string());
        let id = self
            .connection
            .query_row(
                "SELECT a.attempt_id FROM action_attempts a
                 JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
                 JOIN model_turn_bindings m ON m.turn_id = json_extract(a.record_json, '$.model_origin.model_turn_id')
                 WHERE a.plan_id = ?1 AND a.task_id = ?2 AND a.node_id = ?3
                   AND a.lane = 'background'
                   AND json_extract(m.record_json, '$.conversation.source_message_id') = ?4
                   AND a.prepared_at_ms <= ?5 AND h.updated_at_ms <= ?5
                   AND a.tool_name = ?6
                   AND json_extract(a.record_json, '$.arguments_sha256') = ?7
                   AND json_extract(a.record_json, '$.workspace_state_sha256') = ?8
                   AND json_extract(a.record_json, '$.runtime_profile_evidence_sha256') IS ?9
                   AND json_extract(a.record_json, '$.input_schema_sha256') = ?10
                   AND json_extract(a.record_json, '$.configuration_sha256') = ?11
                   AND json_extract(a.record_json, '$.isolation_profile_sha256') = ?12
                   AND h.state IN ('observed', 'verified', 'settled')
                   AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
                 ORDER BY a.prepared_at_ms DESC, a.attempt_id DESC LIMIT 1",
                params![
                    active.plan.plan_id.to_string(),
                    query.task_id.to_string(),
                    query.node_id.to_string(),
                    query.source_message_id.to_string(),
                    query.observed_at_ms,
                    query.tool_name,
                    query.arguments_sha256.to_string(),
                    query.workspace_state_sha256.to_string(),
                    runtime_profile_evidence_sha256,
                    query.input_schema_sha256.to_string(),
                    query.configuration_sha256.to_string(),
                    query.isolation_profile_sha256.to_string(),
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(None);
        };
        let id: ActionAttemptId = serde_json::from_value(serde_json::Value::String(id))?;
        let attempt = self.action_attempt(id)?;
        let head = self.action_attempt_head(id)?;
        if attempt.task_id != query.task_id
            || attempt.node_id != query.node_id
            || attempt.lane != WorkerLane::Background
            || attempt.prepared_at_ms > query.observed_at_ms
            || head.updated_at_ms > query.observed_at_ms
            || attempt.tool_name != query.tool_name
            || attempt.arguments_sha256 != query.arguments_sha256
            || attempt.workspace_state_sha256 != query.workspace_state_sha256
            || attempt.runtime_profile_evidence_sha256 != query.runtime_profile_evidence_sha256
            || attempt.input_schema_sha256 != query.input_schema_sha256
            || attempt.configuration_sha256 != query.configuration_sha256
            || attempt.isolation_profile_sha256 != query.isolation_profile_sha256
            || !matches!(
                head.state,
                ActionAttemptState::Observed
                    | ActionAttemptState::Verified
                    | ActionAttemptState::Settled
            )
            || head.result_sha256.is_none()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let scope = verify_model_origin(&self.connection, &attempt, evidence)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_attempt_history(&self.connection, &attempt, Some(scope), evidence)?;
        if scope.source_message_id != query.source_message_id
            || scope.conversation_id != active.goal.conversation_id
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        evidence.verify(
            head.result_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?,
        )?;
        Ok(Some(attempt))
    }

    /// Recover a successful later action using the same tool anywhere in the
    /// current goal-step history. Unlike the eight-action context projection,
    /// this is a full-history policy proof and therefore cannot make a settled
    /// adaptive recovery reappear after unrelated later work.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope and missing, mismatched, or corrupt bound evidence.
    pub fn later_successful_background_model_action(
        &self,
        query: &LaterSuccessfulBackgroundModelActionQuery<'_>,
        evidence: &EvidenceStore,
    ) -> Result<Option<ActionAttempt>, MemoryStoreError> {
        let active = self.active_goal_plan(query.task_id)?;
        if query.observed_at_ms < 0
            || query.after_prepared_at_ms < 0
            || query.after_prepared_at_ms > query.observed_at_ms
            || query.tool_name.is_empty()
            || active.goal.source_message_id != query.source_message_id
            || !active
                .plan
                .nodes
                .iter()
                .any(|node| node.node_id == query.node_id)
        {
            return Err(MemoryStoreError::InvalidInput(
                "later successful model action scope",
            ));
        }
        let id = self
            .connection
            .query_row(
                "SELECT a.attempt_id FROM action_attempts a
                 JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
                 JOIN model_turn_bindings m ON m.turn_id = json_extract(a.record_json, '$.model_origin.model_turn_id')
                 WHERE a.plan_id = ?1 AND a.task_id = ?2 AND a.node_id = ?3
                   AND a.lane = 'background'
                   AND json_extract(m.record_json, '$.conversation.source_message_id') = ?4
                   AND a.prepared_at_ms <= ?5 AND h.updated_at_ms <= ?5
                   AND a.tool_name = ?6
                   AND (a.prepared_at_ms > ?7
                        OR (a.prepared_at_ms = ?7 AND a.attempt_id > ?8))
                   AND h.state IN ('observed', 'verified', 'settled')
                   AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
                 ORDER BY a.prepared_at_ms DESC, a.attempt_id DESC LIMIT 1",
                params![
                    active.plan.plan_id.to_string(),
                    query.task_id.to_string(),
                    query.node_id.to_string(),
                    query.source_message_id.to_string(),
                    query.observed_at_ms,
                    query.tool_name,
                    query.after_prepared_at_ms,
                    query.after_attempt_id.to_string(),
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(None);
        };
        let id: ActionAttemptId = serde_json::from_value(serde_json::Value::String(id))?;
        let attempt = self.action_attempt(id)?;
        let head = self.action_attempt_head(id)?;
        if attempt.task_id != query.task_id
            || attempt.node_id != query.node_id
            || attempt.lane != WorkerLane::Background
            || attempt.tool_name != query.tool_name
            || (attempt.prepared_at_ms, attempt.attempt_id)
                <= (query.after_prepared_at_ms, query.after_attempt_id)
            || attempt.prepared_at_ms > query.observed_at_ms
            || head.updated_at_ms > query.observed_at_ms
            || !matches!(
                head.state,
                ActionAttemptState::Observed
                    | ActionAttemptState::Verified
                    | ActionAttemptState::Settled
            )
            || head.result_sha256.is_none()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let scope = verify_model_origin(&self.connection, &attempt, evidence)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_attempt_history(&self.connection, &attempt, Some(scope), evidence)?;
        if scope.source_message_id != query.source_message_id
            || scope.conversation_id != active.goal.conversation_id
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        evidence.verify(
            head.result_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?,
        )?;
        Ok(Some(attempt))
    }

    /// Recover every later successful use of one tool in the current goal
    /// step. This is intentionally a controller-policy primitive rather than
    /// model context: callers use the complete, verified history to prove
    /// that a no-effect precondition failure was satisfied by a later action
    /// on the same resource.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope and missing, mismatched, or corrupt bound evidence.
    pub fn later_successful_background_model_actions(
        &self,
        query: &LaterSuccessfulBackgroundModelActionQuery<'_>,
        evidence: &EvidenceStore,
    ) -> Result<Vec<ActionAttempt>, MemoryStoreError> {
        let active = self.active_goal_plan(query.task_id)?;
        if query.observed_at_ms < 0
            || query.after_prepared_at_ms < 0
            || query.after_prepared_at_ms > query.observed_at_ms
            || query.tool_name.is_empty()
            || active.goal.source_message_id != query.source_message_id
            || !active
                .plan
                .nodes
                .iter()
                .any(|node| node.node_id == query.node_id)
        {
            return Err(MemoryStoreError::InvalidInput(
                "later successful model actions scope",
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT a.attempt_id FROM action_attempts a
             JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
             JOIN model_turn_bindings m ON m.turn_id = json_extract(a.record_json, '$.model_origin.model_turn_id')
             WHERE a.plan_id = ?1 AND a.task_id = ?2 AND a.node_id = ?3
               AND a.lane = 'background'
               AND json_extract(m.record_json, '$.conversation.source_message_id') = ?4
               AND a.prepared_at_ms <= ?5 AND h.updated_at_ms <= ?5
               AND a.tool_name = ?6
               AND (a.prepared_at_ms > ?7
                    OR (a.prepared_at_ms = ?7 AND a.attempt_id > ?8))
               AND h.state IN ('observed', 'verified', 'settled')
               AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
             ORDER BY a.prepared_at_ms ASC, a.attempt_id ASC
             LIMIT ?9",
        )?;
        let ids = statement
            .query_map(
                params![
                    active.plan.plan_id.to_string(),
                    query.task_id.to_string(),
                    query.node_id.to_string(),
                    query.source_message_id.to_string(),
                    query.observed_at_ms,
                    query.tool_name,
                    query.after_prepared_at_ms,
                    query.after_attempt_id.to_string(),
                    i64::try_from(MAX_LATER_SUCCESSFUL_ACTIONS + 1)
                        .map_err(|_| MemoryStoreError::InvalidInput("later action limit"))?,
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.len() > MAX_LATER_SUCCESSFUL_ACTIONS {
            return Err(MemoryStoreError::InvalidInput(
                "later successful model actions exceed bounded audit",
            ));
        }
        let mut attempts = Vec::with_capacity(ids.len());
        for id in ids {
            let id: ActionAttemptId = serde_json::from_value(serde_json::Value::String(id))?;
            let attempt = self.action_attempt(id)?;
            let head = self.action_attempt_head(id)?;
            let scope = verify_model_origin(&self.connection, &attempt, evidence)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            verify_attempt_history(&self.connection, &attempt, Some(scope), evidence)?;
            if attempt.task_id != query.task_id
                || attempt.node_id != query.node_id
                || attempt.lane != WorkerLane::Background
                || attempt.tool_name != query.tool_name
                || (attempt.prepared_at_ms, attempt.attempt_id)
                    <= (query.after_prepared_at_ms, query.after_attempt_id)
                || attempt.prepared_at_ms > query.observed_at_ms
                || head.updated_at_ms > query.observed_at_ms
                || !matches!(
                    head.state,
                    ActionAttemptState::Observed
                        | ActionAttemptState::Verified
                        | ActionAttemptState::Settled
                )
                || head.result_sha256.is_none()
                || scope.source_message_id != query.source_message_id
                || scope.conversation_id != active.goal.conversation_id
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            evidence.verify(
                head.result_sha256
                    .ok_or(MemoryStoreError::IntegrityMismatch)?,
            )?;
            attempts.push(attempt);
        }
        Ok(attempts)
    }

    /// Recover the newest direct model-tool failure that has not subsequently
    /// passed with the same tool and exact arguments. Unlike the bounded
    /// native-history window, this durable lookup keeps a repair obligation
    /// visible until the failed request itself succeeds.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope and missing, mismatched, or corrupt bound evidence.
    pub fn latest_unresolved_background_model_action_failure(
        &self,
        task_id: TaskId,
        node_id: PlanNodeId,
        source_message_id: MessageId,
        observed_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<Option<ActionAttempt>, MemoryStoreError> {
        let active = self.active_goal_plan(task_id)?;
        if observed_at_ms < 0
            || active.goal.source_message_id != source_message_id
            || !active.plan.nodes.iter().any(|node| node.node_id == node_id)
        {
            return Err(MemoryStoreError::InvalidInput("model action failure scope"));
        }
        let id = self
            .connection
            .query_row(
                "SELECT a.attempt_id FROM action_attempts a
                 JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
                 JOIN action_attempt_events last ON last.event_id = h.last_event_id
                 JOIN model_turn_bindings m ON m.turn_id = json_extract(a.record_json, '$.model_origin.model_turn_id')
                 WHERE a.plan_id = ?1 AND a.task_id = ?2 AND a.node_id = ?3
                   AND a.lane = 'background'
                   AND json_extract(m.record_json, '$.conversation.source_message_id') = ?4
                   AND a.prepared_at_ms <= ?5 AND h.updated_at_ms <= ?5
                   AND h.state = 'failed'
                   AND json_extract(last.record_json, '$.prior_state') IN ('prepared', 'launched')
                   AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM action_attempts later
                       JOIN action_attempt_heads later_head
                         ON later_head.attempt_id = later.attempt_id
                       JOIN model_turn_bindings later_turn
                         ON later_turn.turn_id = json_extract(later.record_json, '$.model_origin.model_turn_id')
                       WHERE later.plan_id = a.plan_id
                         AND later.task_id = a.task_id
                         AND later.node_id = a.node_id
                         AND later.lane = a.lane
                         AND later.tool_name = a.tool_name
                         AND json_extract(later.record_json, '$.arguments_sha256')
                             = json_extract(a.record_json, '$.arguments_sha256')
                         AND json_extract(later_turn.record_json, '$.conversation.source_message_id') = ?4
                         AND later.prepared_at_ms <= ?5
                         AND later_head.updated_at_ms <= ?5
                         AND later_head.state IN ('observed', 'verified', 'settled')
                         AND (later.prepared_at_ms > a.prepared_at_ms
                              OR (later.prepared_at_ms = a.prepared_at_ms
                                  AND later.attempt_id > a.attempt_id))
                   )
                 ORDER BY a.prepared_at_ms DESC, a.attempt_id DESC LIMIT 1",
                params![
                    active.plan.plan_id.to_string(),
                    task_id.to_string(),
                    node_id.to_string(),
                    source_message_id.to_string(),
                    observed_at_ms,
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(id) = id else {
            return Ok(None);
        };
        let id: ActionAttemptId = serde_json::from_value(serde_json::Value::String(id))?;
        let attempt = self.action_attempt(id)?;
        let head = self.action_attempt_head(id)?;
        let last = crate::attempt::load_action_attempt_event(&self.connection, head.last_event_id)?;
        if attempt.task_id != task_id
            || attempt.node_id != node_id
            || attempt.lane != WorkerLane::Background
            || attempt.prepared_at_ms > observed_at_ms
            || head.updated_at_ms > observed_at_ms
            || head.state != ActionAttemptState::Failed
            || !matches!(
                last.prior_state,
                Some(ActionAttemptState::Prepared | ActionAttemptState::Launched)
            )
            || head.result_sha256.is_none()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let scope = verify_model_origin(&self.connection, &attempt, evidence)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        verify_attempt_history(&self.connection, &attempt, Some(scope), evidence)?;
        if scope.source_message_id != source_message_id
            || scope.conversation_id != active.goal.conversation_id
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        evidence.verify(
            head.result_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?,
        )?;
        Ok(Some(attempt))
    }

    /// Recover the most recent eight observed model actions for this goal step.
    /// The immutable owner source pins the branch; old plan revisions remain
    /// historical evidence, while another goal, lane, or future result is excluded.
    /// A later verification failure remains a controller fact in conversation
    /// history; its report must not be decoded as a fresh tool observation.
    ///
    /// # Errors
    ///
    /// Rejects invalid scope and missing, mismatched, or corrupt bound evidence.
    pub fn recent_background_model_actions(
        &self,
        task_id: TaskId,
        node_id: PlanNodeId,
        source_message_id: MessageId,
        observed_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<Vec<ActionAttempt>, MemoryStoreError> {
        let active = self.active_goal_plan(task_id)?;
        if observed_at_ms < 0
            || active.goal.source_message_id != source_message_id
            || !active.plan.nodes.iter().any(|node| node.node_id == node_id)
        {
            return Err(MemoryStoreError::InvalidInput("model action history scope"));
        }
        let mut statement = self.connection.prepare(
            "SELECT a.attempt_id FROM action_attempts a
             JOIN action_attempt_heads h ON h.attempt_id = a.attempt_id
             JOIN action_attempt_events last ON last.event_id = h.last_event_id
             JOIN model_turn_bindings m ON m.turn_id = json_extract(a.record_json, '$.model_origin.model_turn_id')
             WHERE a.plan_id = ?1 AND a.task_id = ?2 AND a.node_id = ?3
               AND a.lane = 'background'
               AND json_extract(m.record_json, '$.conversation.source_message_id') = ?4
               AND a.prepared_at_ms <= ?5 AND h.updated_at_ms <= ?5
               AND h.state IN ('observed', 'verified', 'settled', 'failed')
               AND json_extract(h.record_json, '$.result_sha256') IS NOT NULL
               AND (h.state != 'failed'
                    OR json_extract(last.record_json, '$.prior_state') IN ('prepared', 'launched'))
             ORDER BY a.prepared_at_ms DESC, a.attempt_id DESC LIMIT 8",
        )?;
        let ids = statement
            .query_map(
                params![
                    active.plan.plan_id.to_string(),
                    task_id.to_string(),
                    node_id.to_string(),
                    source_message_id.to_string(),
                    observed_at_ms
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut attempts = Vec::with_capacity(ids.len());
        for id in ids.into_iter().rev() {
            let id: ActionAttemptId = serde_json::from_value(serde_json::Value::String(id))?;
            let attempt = self.action_attempt(id)?;
            let head = self.action_attempt_head(id)?;
            if head.state == ActionAttemptState::Failed {
                let last = crate::attempt::load_action_attempt_event(
                    &self.connection,
                    head.last_event_id,
                )?;
                if !matches!(
                    last.prior_state,
                    Some(ActionAttemptState::Prepared | ActionAttemptState::Launched)
                ) {
                    return Err(MemoryStoreError::IntegrityMismatch);
                }
            }
            let scope = verify_model_origin(&self.connection, &attempt, evidence)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            verify_attempt_history(&self.connection, &attempt, Some(scope), evidence)?;
            if attempt.task_id != task_id
                || attempt.node_id != node_id
                || attempt.lane != WorkerLane::Background
                || scope.source_message_id != source_message_id
                || scope.conversation_id != active.goal.conversation_id
                || attempt.prepared_at_ms > observed_at_ms
                || head.updated_at_ms > observed_at_ms
                || !matches!(
                    head.state,
                    ActionAttemptState::Observed
                        | ActionAttemptState::Verified
                        | ActionAttemptState::Settled
                        | ActionAttemptState::Failed
                )
                || head.result_sha256.is_none()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            evidence.verify(
                head.result_sha256
                    .ok_or(MemoryStoreError::IntegrityMismatch)?,
            )?;
            attempts.push(attempt);
        }
        Ok(attempts)
    }

    /// Verify the model call and conversation which requested an action.
    ///
    /// # Errors
    ///
    /// Rejects missing actions or inconsistent model, scope, and evidence links.
    pub fn action_attempt_model_conversation(
        &self,
        attempt_id: ActionAttemptId,
        evidence: &EvidenceStore,
    ) -> Result<Option<ModelTurnConversationBinding>, MemoryStoreError> {
        let attempt = self.action_attempt(attempt_id)?;
        let scope = verify_model_origin(&self.connection, &attempt, evidence)?;
        verify_attempt_history(&self.connection, &attempt, scope, evidence)?;
        Ok(scope)
    }
}

fn verify_attempt_history(
    connection: &Connection,
    attempt: &ActionAttempt,
    scope: Option<ModelTurnConversationBinding>,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    if attempt
        .model_origin
        .is_none_or(|origin| origin.conversation_history_version.is_none())
    {
        return Ok(());
    }
    let head = crate::attempt::load_action_attempt_head(connection, attempt.attempt_id)?;
    // The legal forward-only lifecycle has at most five events.
    let mut statement = connection.prepare(
        "SELECT event_id FROM action_attempt_events WHERE attempt_id = ?1 ORDER BY event_seq LIMIT 6",
    )?;
    let ids = statement
        .query_map([attempt.attempt_id.to_string()], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > 5 || u64::try_from(ids.len()).ok() != Some(head.event_count) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for id in ids {
        let id: EventId = serde_json::from_value(serde_json::Value::String(id))?;
        let event = crate::attempt::load_action_attempt_event(connection, id)?;
        verify_history(connection, attempt, &event, scope, evidence)?;
    }
    Ok(())
}

pub(crate) fn verify_model_origin(
    connection: &Connection,
    attempt: &ActionAttempt,
    evidence: &EvidenceStore,
) -> Result<Option<ModelTurnConversationBinding>, MemoryStoreError> {
    let Some(origin) = attempt.model_origin else {
        return Ok(None);
    };
    if origin
        .conversation_history_version
        .is_some_and(|version| version != 1)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let binding = load_model_turn_binding_by_turn_optional(connection, origin.model_turn_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let conversation = binding
        .conversation
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let dispatch =
        load_model_turn_dispatch_binding_by_turn_optional(connection, origin.model_turn_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let request = load_model_turn_request(connection, origin.model_turn_id)?;
    let head = load_model_turn_head(connection, origin.model_turn_id)?;
    let terminal = load_model_turn_terminal_result_optional(connection, dispatch.execution_id)?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    verify_dispatch_binding_against_input(&dispatch, &binding, evidence)?;
    verify_dispatch_binding_input(&dispatch, &request, connection)?;
    verify_terminal_result_binding(&terminal, connection, evidence)?;
    conversation::verify_history(connection, &binding, &head, evidence)?;
    let same_lease = request.lease_id == attempt.lease_id
        && request.lease_generation == attempt.lease_generation;
    if let Some(proof) = origin.lease_handoff_evidence_sha256 {
        verify_completed_action_lease_handoff(
            connection,
            origin,
            attempt,
            &request,
            binding.model_request_sha256,
            terminal.response_evidence_sha256,
            evidence,
            proof,
        )?;
    } else if !same_lease {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if head.status != ModelTurnStatus::Completed
        || terminal.outcome != ModelTurnOutcome::Completed
        || terminal.completed_at_ms > attempt.prepared_at_ms
        || head.updated_at_ms > attempt.prepared_at_ms
        || request.task_id != attempt.task_id
        || request.lane != attempt.lane
        || request.worker_id != attempt.worker_id
        || request.plan_id != attempt.plan_id
        || request.plan_revision != attempt.plan_revision
        || request.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || binding.node_id != attempt.node_id
        || binding.catalog_revision != attempt.catalog_revision
        || origin.call_id.as_uuid() != attempt.controller_action_id.as_uuid()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let response: ModelResponse = read_bound_json(
        evidence,
        terminal
            .response_evidence_sha256
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?;
    let model_request: ModelRequest = read_bound_json(evidence, binding.model_request_sha256)?;
    if origin.output_limited_recovery_evidence_sha256.is_some()
        && origin.controller_binding_evidence_sha256.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if let Some(recovery_sha256) = origin.output_limited_recovery_evidence_sha256 {
        verify_output_limited_action_origin(
            origin,
            attempt,
            &response,
            &model_request,
            evidence,
            recovery_sha256,
        )?;
    } else if let Some(binding_sha256) = origin.controller_binding_evidence_sha256 {
        verify_controller_bound_action_origin(
            origin,
            attempt,
            &response,
            &model_request,
            evidence,
            binding_sha256,
            &binding,
        )?;
    } else {
        let [call] = response.message.tool_calls.as_slice() else {
            return Err(MemoryStoreError::IntegrityMismatch);
        };
        if !response.incomplete_tool_calls.is_empty()
            || !model_request
                .tools
                .iter()
                .any(|tool| tool.name == call.name)
            || call.call_id != origin.call_id
            || call.name != attempt.tool_name
            || canonical_json_sha256(&call.arguments)? != attempt.arguments_sha256
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(Some(conversation))
}

#[allow(clippy::too_many_arguments)]
fn verify_completed_action_lease_handoff(
    connection: &Connection,
    origin: ActionAttemptModelOrigin,
    attempt: &ActionAttempt,
    request: &super::ModelTurnRequest,
    request_sha256: Sha256Digest,
    response_sha256: Option<Sha256Digest>,
    evidence: &EvidenceStore,
    proof_sha256: Sha256Digest,
) -> Result<(), MemoryStoreError> {
    let proof: crate::ModelActionLeaseHandoff = read_bound_json(evidence, proof_sha256)?;
    let invalid = || MemoryStoreError::IntegrityMismatch;
    let source_id = request.checkpoint_id.ok_or_else(invalid)?;
    let target_id = attempt.checkpoint_id.ok_or_else(invalid)?;
    let source = crate::worker::load_worker_checkpoint_optional(connection, source_id)?
        .ok_or_else(invalid)?;
    let target = crate::worker::load_worker_checkpoint_optional(connection, target_id)?
        .ok_or_else(invalid)?;
    if proof.version != 1
        || proof.model_turn_id != origin.model_turn_id
        || proof.call_id != origin.call_id
        || proof.from_lease_id != request.lease_id
        || proof.from_generation != request.lease_generation
        || proof.to_lease_id != attempt.lease_id
        || proof.to_generation != attempt.lease_generation
        || proof.from_lease_id == proof.to_lease_id
        || proof.from_generation >= proof.to_generation
        || proof.target_checkpoint_id != target_id
        || proof.model_request_sha256 != request_sha256
        || Some(proof.model_response_sha256) != response_sha256
        || Some(proof.source_checkpoint_sha256) != request.checkpoint_sha256
        || source.integrity_sha256 != proof.source_checkpoint_sha256
        || Some(target.integrity_sha256) != attempt.checkpoint_sha256
        || source.lease_id != request.lease_id
        || source.generation != request.lease_generation
        || target.lease_id != attempt.lease_id
        || target.generation != attempt.lease_generation
        || source.worker_id != target.worker_id
        || source.worker_id != attempt.worker_id
        || source.task_id != target.task_id
        || source.task_id != attempt.task_id
        || source.lane != target.lane
        || source.lane != attempt.lane
        || source.plan_id != target.plan_id
        || source.plan_id != attempt.plan_id
        || source.plan_revision != target.plan_revision
        || source.plan_revision != attempt.plan_revision
        || source.plan_integrity_sha256 != target.plan_integrity_sha256
        || source.plan_integrity_sha256 != attempt.plan_integrity_sha256
        || source.capsule_id != target.capsule_id
        || source.capsule_integrity_sha256 != target.capsule_integrity_sha256
        || target.current_action_attempt_id != Some(attempt.attempt_id)
        || target.created_at_ms > attempt.prepared_at_ms
    {
        return Err(invalid());
    }
    Ok(())
}

fn canonical_json_sha256(value: &serde_json::Value) -> Result<Sha256Digest, MemoryStoreError> {
    fn canonicalize(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Array(values) => {
                serde_json::Value::Array(values.iter().map(canonicalize).collect())
            }
            serde_json::Value::Object(values) => {
                let mut keys = values.keys().collect::<Vec<_>>();
                keys.sort_unstable();
                serde_json::Value::Object(
                    keys.into_iter()
                        .map(|key| (key.clone(), canonicalize(&values[key])))
                        .collect(),
                )
            }
            _ => value.clone(),
        }
    }
    Ok(Sha256Digest::hash(&serde_json::to_vec(&canonicalize(
        value,
    ))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the retained owner numbered-plan failure fixture; no inference"]
    fn retained_missing_array_closer_preserves_raw_call_and_replay_binding() {
        let path=std::env::var_os("LOCAL_AI_RETAINED_SYNTAX_CASE").expect("retained fixture");
        let case:serde_json::Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let tool:local_ai_core::ToolDefinition=serde_json::from_value(case["tool"].clone()).unwrap();
        let raw:ToolCallProposal=serde_json::from_value(case["raw_call"].clone()).unwrap();
        let before=raw.clone();
        let recovered=local_ai_core::tool_syntax_recovery::recover(&tool,&raw).expect("recorded missing bracket");
        assert_eq!(recovered.repairs.len(),1);assert_eq!(recovered.repairs[0].appended,"]");
        let bound=local_ai_core::tool_numbered::decode(&tool,&recovered.call).unwrap();
        assert_eq!(bound.name,"plan.set");assert_eq!(bound.arguments["steps"].as_array().unwrap().len(),3);
        let binding=ControllerBoundActionEvidence{version:3,kind:"syntax_repaired_tool_binding".into(),
            model_turn_id:ModelTurnId::new(),raw_call:raw.clone(),bound_call:bound,numbered_tool:Some(tool.clone())};
        assert!(binding.matches_unified_call());assert!(binding.matches_request(std::slice::from_ref(&tool)));
        let retained=serde_json::to_value(&binding).unwrap();
        let decoded=decode_controller_binding_evidence(retained).unwrap();
        assert_eq!(decoded.raw_call(),&before);assert_eq!(decoded.bound_call(),&binding.bound_call);
        let mut changed=binding.clone();changed.bound_call.arguments["steps"][0]["objective"]=serde_json::json!("different work");
        assert!(!changed.matches_unified_call());
        let mut unmarked=binding.clone();unmarked.version=2;unmarked.kind="unified_tool_interface_v2_binding".into();
        assert!(!unmarked.matches_unified_call(),"repair must have an explicit durable identity");
        assert!(decode_controller_binding_evidence(serde_json::to_value(unmarked).unwrap()).is_err());
        assert!(!binding.matches_request(&[]),"the original loaded schema remains necessary");
    }

    #[test]
    fn retained_controller_binding_decoder_accepts_both_strict_variants() {
        let model_turn_id = ModelTurnId::new();
        let call_id = MessageId::new();
        let draft = serde_json::json!({
            "version": 1,
            "kind": "draft_editor_append_binding",
            "model_turn_id": model_turn_id,
            "raw_call": {
                "call_id": call_id,
                "name": "draft.append",
                "arguments": {"text": "content"},
            },
            "bound_call": {
                "call_id": call_id,
                "name": "draft.append",
                "arguments": {"draft_id": MessageId::new(), "text": "content"},
            },
        });
        assert!(matches!(
            decode_controller_binding_evidence(draft),
            Ok(RetainedControllerBindingEvidence::DraftAppend(_))
        ));

        let after_success = serde_json::json!({
            "version": 1,
            "kind": "after_success_step_transition_binding",
            "model_turn_id": model_turn_id,
            "raw_call": {
                "call_id": call_id,
                "name": "file.read",
                "arguments": {
                    "after_success_step_status": "completed",
                    "path": "fixtures/requirements.json",
                },
            },
            "bound_call": {
                "call_id": call_id,
                "name": "file.read",
                "arguments": {"path": "fixtures/requirements.json"},
            },
            "transition_call": {
                "call_id": call_id,
                "name": "plan.update",
                "arguments": {"status": "completed", "step_id": "read_task"},
            },
        });
        let RetainedControllerBindingEvidence::AfterSuccess(binding) =
            decode_controller_binding_evidence(after_success.clone())
                .expect("decode after-success binding")
        else {
            panic!("wrong retained binding variant");
        };
        assert!(valid_after_success_binding(&binding));

        let mut optional_hint = after_success.clone();
        optional_hint["version"] = serde_json::json!(2);
        optional_hint["transition_call"] = serde_json::Value::Null;
        let RetainedControllerBindingEvidence::AfterSuccess(optional_binding) =
            decode_controller_binding_evidence(optional_hint.clone()).unwrap()
        else {
            panic!("wrong binding variant");
        };
        assert!(valid_after_success_binding(&optional_binding));
        optional_hint["version"] = serde_json::json!(1);
        let legacy_without_transition: ControllerBoundAfterSuccessEvidence =
            serde_json::from_value(optional_hint).unwrap();
        assert!(!valid_after_success_binding(&legacy_without_transition));
        let mut unknown_field = after_success;
        unknown_field["unexpected"] = serde_json::json!(true);
        assert!(decode_controller_binding_evidence(unknown_field).is_err());
    }
}
