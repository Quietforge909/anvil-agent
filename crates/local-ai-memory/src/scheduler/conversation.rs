use super::{
    ModelTurnBinding, ModelTurnHead, ModelTurnOutcome, ModelTurnSettlement, ModelTurnStatus,
    load_model_turn_binding_by_turn_optional, read_bound_json,
};
use crate::{
    MemoryStoreError, MessageRole, NewMessage, WorkerLane,
    coordination::{load_goal_for_update, load_plan_revision},
    store::{insert_message, load_message, validate_message, visible_branch_cutoffs},
};
use local_ai_core::{
    BranchId, ContentPart, ConversationId, MessageId, ModelResponse, Sha256Digest,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// A JSON-escaped preview stays within the conversation record limit even when
// every character needs escaping. The complete response remains in evidence.
const MAX_HISTORY_TEXT_BYTES: usize = 128 * 1024;

/// Explicit destination for an ordinary assistant reply. Internal research,
/// compaction, curation, and completion-audit turns omit this projection.
/// The durable assistant message ID is the turn UUID, so recovery never needs
/// to invent another identity or infer a branch from rendered prompt text.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTurnConversationBinding {
    pub conversation_id: ConversationId,
    pub branch_id: BranchId,
    pub source_message_id: MessageId,
}

pub(super) fn validate_binding(binding: &ModelTurnBinding) -> Result<(), MemoryStoreError> {
    super::maintenance::validate_binding(binding)?;
    let Some(conversation) = binding.conversation else {
        return Ok(());
    };
    if !conversation.conversation_id.is_v7()
        || !conversation.branch_id.is_v7()
        || !conversation.source_message_id.is_v7()
        || conversation.conversation_id.as_uuid() != binding.session_id.as_uuid()
        || conversation.source_message_id.as_uuid() == binding.turn_id.as_uuid()
    {
        return Err(MemoryStoreError::InvalidInput("model turn conversation"));
    }
    Ok(())
}

pub(super) fn verify_scope(
    connection: &Connection,
    binding: &ModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    super::maintenance::verify_scope(connection, binding)?;
    let Some(conversation) = binding.conversation else {
        return Ok(());
    };
    validate_binding(binding)?;
    let source = load_message(connection, conversation.source_message_id)?;
    let plan = load_plan_revision(connection, binding.plan_id, binding.plan_revision)?;
    let goal = load_goal_for_update(connection, plan.goal_id)?;
    if plan.integrity_sha256 != binding.plan_integrity_sha256
        || goal.task_id != binding.task_id
        || goal.conversation_id != conversation.conversation_id
        || source.conversation_id != conversation.conversation_id
        || source.branch_id != conversation.branch_id
        || source.role != MessageRole::Owner
        || source.occurred_at_ms > binding.bound_at_ms
        || (binding.lane == WorkerLane::Background && source.message_id != goal.source_message_id)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let goal_source = load_message(connection, goal.source_message_id)?;
    let visible = visible_branch_cutoffs(
        connection,
        conversation.conversation_id,
        conversation.branch_id,
        source.seq,
    )?;
    if !visible.iter().any(|(branch_id, cutoff)| {
        *branch_id == goal_source.branch_id && goal_source.seq <= *cutoff
    }) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

pub(super) fn verify_owner_directed_scope(
    connection:&Connection,binding:&ModelTurnBinding,evidence:&EvidenceStore,
)->Result<(),MemoryStoreError> {
    let Some(conversation)=binding.conversation else { return Ok(()); };
    let source=load_message(connection,conversation.source_message_id)?;
    // A running background worker may receive an explicit owner instruction
    // without changing its worker lease or the original task/branch anchor.
    // Independently prove that native owner text is an actual same-chat owner
    // message; a context label or model/tool output cannot supply authority.
    if binding.lane == WorkerLane::Background {
        let compiled: crate::CompiledRoleSeparatedContext =
            read_bound_json(evidence, binding.compiled_context_evidence_sha256)?;
        if compiled.turn_kind == crate::ContextTurnKind::ForegroundOwner {
            let owner = compiled.packed.iter()
                .find(|item| item.class == crate::ContextItemClass::CurrentOwnerMessage)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let source_id=owner.source_ids.iter().find_map(|id|id.strip_prefix("owner-message:"))
                .and_then(|id|id.split(':').next()).ok_or(MemoryStoreError::IntegrityMismatch)?;
            let message_id:MessageId=serde_json::from_value(serde_json::json!(source_id))
                .map_err(|_|MemoryStoreError::IntegrityMismatch)?;
            let current=load_message(connection,message_id)?;
            let native=compiled.current_owner_native_message().ok_or(MemoryStoreError::IntegrityMismatch)?;
            if current.role!=MessageRole::Owner
                || current.conversation_id!=conversation.conversation_id
                || current.branch_id!=conversation.branch_id
                || current.seq<=source.seq || current.occurred_at_ms>binding.bound_at_ms
                || native.role!=local_ai_core::ModelRole::User
                || native.content!=vec![ContentPart::Text(current.content)]
            { return Err(MemoryStoreError::IntegrityMismatch); }
        }
    }
    Ok(())
}

pub(super) fn ensure_message_slot_available(
    connection: &Connection,
    binding: &ModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    if binding.conversation.is_none() {
        return Ok(());
    }
    match load_message(connection, MessageId::from_uuid(binding.turn_id.as_uuid())) {
        Err(MemoryStoreError::NotFound) => Ok(()),
        Ok(_) => Err(MemoryStoreError::IntegrityMismatch),
        Err(error) => Err(error),
    }
}

pub(super) fn settle_history(
    transaction: &Transaction<'_>,
    settlement: &ModelTurnSettlement,
    evidence: &EvidenceStore,
    replay: bool,
) -> Result<(), MemoryStoreError> {
    let Some(binding) = load_model_turn_binding_by_turn_optional(transaction, settlement.turn_id)?
    else {
        return Ok(());
    };
    verify_scope(transaction, &binding)?;
    let Some(message) = expected_message(
        &binding,
        settlement.result_sha256,
        settlement.occurred_at_ms,
        evidence,
    )?
    else {
        return ensure_message_slot_available(transaction, &binding);
    };
    if settlement.outcome != ModelTurnOutcome::Completed {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    if replay {
        verify_message_projection(transaction, &message)
    } else {
        insert_message(transaction, &message)?;
        Ok(())
    }
}

pub(super) fn verify_history(
    connection: &Connection,
    binding: &ModelTurnBinding,
    head: &ModelTurnHead,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    verify_scope(connection, binding)?;
    verify_owner_directed_scope(connection,binding,evidence)?;
    if head.status != ModelTurnStatus::Completed {
        return ensure_message_slot_available(connection, binding);
    }
    if let Some(message) =
        expected_message(binding, head.result_sha256, head.updated_at_ms, evidence)?
    {
        verify_message_projection(connection, &message)?;
    }
    Ok(())
}

fn expected_message(
    binding: &ModelTurnBinding,
    response_sha256: Option<Sha256Digest>,
    occurred_at_ms: i64,
    evidence: &EvidenceStore,
) -> Result<Option<NewMessage>, MemoryStoreError> {
    let (Some(conversation), Some(response_sha256)) = (binding.conversation, response_sha256)
    else {
        return Ok(None);
    };
    let response: ModelResponse = read_bound_json(evidence, response_sha256)?;
    let mut text = response
        .message
        .content
        .iter()
        .filter_map(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let text_truncated = text.len() > MAX_HISTORY_TEXT_BYTES;
    if text_truncated {
        let mut end = MAX_HISTORY_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    let message = NewMessage {
        message_id: MessageId::from_uuid(binding.turn_id.as_uuid()),
        conversation_id: conversation.conversation_id,
        branch_id: conversation.branch_id,
        role: MessageRole::Assistant,
        content: serde_json::to_string(&serde_json::json!({
            "kind": "settled_model_response",
            "model_turn_id": binding.turn_id,
            "model_response_sha256": response_sha256,
            "text": text,
            "text_truncated": text_truncated,
            "finish_reason": response.finish_reason,
            "tool_call_count": response.message.tool_calls.len(),
            "incomplete_tool_call_count": response.incomplete_tool_calls.len(),
        }))?,
        occurred_at_ms,
        parent_message_id: Some(conversation.source_message_id),
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    validate_message(&message)?;
    Ok(Some(message))
}

pub(super) fn verify_message_projection(
    connection: &Connection,
    expected: &NewMessage,
) -> Result<(), MemoryStoreError> {
    let retained = load_message(connection, expected.message_id)?;
    if retained.integrity_sha256 != Sha256Digest::hash(&serde_json::to_vec(expected)?) {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}
