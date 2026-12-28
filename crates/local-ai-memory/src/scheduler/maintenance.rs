use super::{
    ModelTurnBinding, ModelTurnConversationBinding, ModelTurnPreparationReceipt, conversation,
};
use crate::{MemoryStore, MemoryStoreError, WorkerLane};
use local_ai_core::{IdempotencyKey, ModelRequest, ModelTurnId, Sha256Digest, TaskId};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

mod expiry;
pub use expiry::{ModelMemoryMaintenanceExpiry, ModelMemoryMaintenanceExpiryReceipt};

/// Internal generation purpose; neither kind grants tool or completion authority.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelMemoryMaintenanceKind {
    Compaction,
    Curation,
}

impl ModelMemoryMaintenanceKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Compaction => "compaction",
            Self::Curation => "curation",
        }
    }
}

/// Exact internal work envelope, independent of an ordinary assistant reply.
/// The anchor binds the task's owner source and branch. Curation may inspect
/// the conversation-wide owner batch under its separately verified lease.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelMemoryMaintenanceBinding {
    pub kind: ModelMemoryMaintenanceKind,
    pub anchor: ModelTurnConversationBinding,
    pub work_evidence_sha256: Sha256Digest,
}

impl MemoryStore {
    /// Resolve an exact scheduler turn only when it is internal memory work.
    /// Ordinary turns are left to their existing foreground/background runner.
    pub fn memory_maintenance_turn(
        &self,
        turn_id: ModelTurnId,
        evidence: &EvidenceStore,
    ) -> Result<Option<ModelTurnPreparationReceipt>, MemoryStoreError> {
        if !turn_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("memory maintenance turn"));
        }
        let Some(binding) =
            super::load_model_turn_binding_by_turn_optional(&self.connection, turn_id)?
        else {
            return Ok(None);
        };
        if binding.maintenance.is_none() {
            return Ok(None);
        }
        self.bound_model_turn(binding.idempotency_key, evidence)
    }

    /// Recover the latest internal maintenance generation for a task and kind.
    /// The result includes terminal state so recovery can apply an existing
    /// response without generating it again. It does not prove publication.
    ///
    /// # Errors
    ///
    /// Rejects invalid identities or time, and inconsistent scope, inputs,
    /// scheduler state, or evidence.
    pub fn latest_memory_maintenance_turn(
        &self,
        task_id: TaskId,
        kind: ModelMemoryMaintenanceKind,
        observed_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<Option<ModelTurnPreparationReceipt>, MemoryStoreError> {
        if !task_id.is_v7() || observed_at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput("memory maintenance lookup"));
        }
        let key: Option<String> = self
            .connection
            .query_row(
                "SELECT idempotency_key FROM model_turn_bindings
             WHERE task_id = ?1 AND bound_at_ms <= ?2
               AND json_extract(record_json, '$.maintenance.kind') = ?3
             ORDER BY bound_at_ms DESC, turn_id DESC LIMIT 1",
                params![task_id.to_string(), observed_at_ms, kind.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(key) = key else {
            return Ok(None);
        };
        let key: IdempotencyKey = serde_json::from_value(serde_json::Value::String(key))?;
        let retained = self
            .bound_model_turn(key, evidence)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if retained.binding.task_id != task_id
            || retained.binding.bound_at_ms > observed_at_ms
            || retained
                .binding
                .maintenance
                .is_none_or(|binding| binding.kind != kind)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(Some(retained))
    }
}

pub(super) fn validate_binding(binding: &ModelTurnBinding) -> Result<(), MemoryStoreError> {
    let Some(maintenance) = binding.maintenance else {
        return Ok(());
    };
    if binding.lane != WorkerLane::Background
        || binding.conversation.is_some()
        || !maintenance.anchor.conversation_id.is_v7()
        || !maintenance.anchor.branch_id.is_v7()
        || !maintenance.anchor.source_message_id.is_v7()
        || maintenance.anchor.conversation_id.as_uuid() != binding.session_id.as_uuid()
        || maintenance.anchor.source_message_id.as_uuid() == binding.turn_id.as_uuid()
        || maintenance.work_evidence_sha256 == Sha256Digest::from_bytes([0; 32])
    {
        return Err(MemoryStoreError::InvalidInput(
            "model memory maintenance binding",
        ));
    }
    Ok(())
}

pub(super) fn verify_scope(
    connection: &Connection,
    binding: &ModelTurnBinding,
) -> Result<(), MemoryStoreError> {
    let Some(maintenance) = binding.maintenance else {
        return Ok(());
    };
    validate_binding(binding)?;
    // Reuse the exact owner/goal/branch validator without enabling a reply
    // projection or recursively validating another maintenance marker.
    let mut scoped = binding.clone();
    scoped.maintenance = None;
    scoped.conversation = Some(maintenance.anchor);
    conversation::verify_scope(connection, &scoped)?;
    let conflicting_purpose: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM completion_audit_requests WHERE model_turn_id = ?1)
             OR EXISTS(SELECT 1 FROM completion_audit_generation_turns WHERE model_turn_id = ?1)
             OR EXISTS(SELECT 1 FROM nested_model_turn_bindings WHERE turn_id = ?1)",
        [binding.turn_id.to_string()],
        |row| row.get(0),
    )?;
    if conflicting_purpose {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

pub(crate) fn ensure_not_maintenance(
    connection: &Connection,
    turn_id: ModelTurnId,
) -> Result<(), MemoryStoreError> {
    if super::load_model_turn_binding_by_turn_optional(connection, turn_id)?
        .is_some_and(|binding| binding.maintenance.is_some())
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

pub(super) fn verify_evidence(
    binding: &ModelTurnBinding,
    request: &ModelRequest,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(maintenance) = binding.maintenance else {
        return Ok(());
    };
    validate_binding(binding)?;
    let work: serde_json::Value =
        super::read_bound_json(evidence, maintenance.work_evidence_sha256)?;
    if !work.is_object()
        || !request.tools.is_empty()
        || !request.historical_tool_names.is_empty()
        || request.tool_call_constraint.is_some()
        || request.output_constraint.is_none()
        || request
            .messages
            .iter()
            .any(|message| !message.tool_calls.is_empty())
    {
        return Err(MemoryStoreError::InvalidInput(
            "model memory maintenance request",
        ));
    }
    Ok(())
}
