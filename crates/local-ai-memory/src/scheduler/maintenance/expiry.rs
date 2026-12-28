//! A missed start deadline is a cancellation, with no invented model execution.

use super::{ModelMemoryMaintenanceKind, ModelTurnPreparationReceipt};
use crate::{
    MemoryStore, MemoryStoreError, ModelTurnOutcome, ModelTurnSettlement,
    ModelTurnSettlementReceipt, ModelTurnStatus,
};
use local_ai_core::{EventId, IdempotencyKey, ModelTurnId, NotificationId, Sha256Digest};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const RATIONALE: &str =
    "Internal memory maintenance was never dispatched and missed its retained start deadline.";

/// Controller evidence for one exact unstarted internal turn. The scheduler
/// retains this object in its settlement event, so restart reuses its identities.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelMemoryMaintenanceExpiry {
    pub version: u16,
    pub idempotency_key: IdempotencyKey,
    pub turn_id: ModelTurnId,
    pub kind: ModelMemoryMaintenanceKind,
    pub binding_integrity_sha256: Sha256Digest,
    pub request_integrity_sha256: Sha256Digest,
    pub work_evidence_sha256: Sha256Digest,
    pub must_start_by_ms: i64,
    pub observed_at_ms: i64,
    pub event_id: EventId,
    pub notification_id: NotificationId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelMemoryMaintenanceExpiryReceipt {
    pub expiry: ModelMemoryMaintenanceExpiry,
    pub evidence_sha256: Sha256Digest,
    pub settlement: ModelTurnSettlementReceipt,
}

impl MemoryStore {
    /// Cancel expired, never-dispatched maintenance, or replay its exact
    /// cancellation. Equality with the start deadline remains dispatchable.
    /// Running work, completed work and ordinary model turns are never cancelled.
    pub fn expire_queued_memory_maintenance_turn(
        &mut self,
        key: IdempotencyKey,
        observed_at_ms: i64,
        evidence: &EvidenceStore,
    ) -> Result<Option<ModelMemoryMaintenanceExpiryReceipt>, MemoryStoreError> {
        if observed_at_ms < 0 {
            return Err(MemoryStoreError::InvalidInput(
                "memory maintenance expiry time",
            ));
        }
        let turn = self
            .bound_model_turn(key, evidence)?
            .ok_or(MemoryStoreError::NotFound)?;
        let Some(marker) = turn.binding.maintenance else {
            return Ok(None);
        };
        if turn.head.dispatched_at_ms.is_some()
            || !matches!(
                turn.head.status,
                ModelTurnStatus::Queued | ModelTurnStatus::Cancelled
            )
            || observed_at_ms <= turn.request.must_start_by_ms
        {
            return Ok(None);
        }
        if self
            .bound_model_dispatch(turn.binding.turn_id, evidence)?
            .is_some()
            || self
                .model_permit_head()?
                .is_some_and(|permit| permit.current_turn_id == Some(turn.binding.turn_id))
            || turn.head.permit_generation.is_some()
            || turn.head.finish_deadline_at_ms.is_some()
            || turn.head.result_sha256.is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let (expiry, evidence_sha256) = if turn.head.status == ModelTurnStatus::Queued {
            if turn.head.event_count != 1 || turn.head.settlement_evidence_sha256.is_some() {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let expiry = ModelMemoryMaintenanceExpiry {
                version: 1,
                idempotency_key: key,
                turn_id: turn.binding.turn_id,
                kind: marker.kind,
                binding_integrity_sha256: turn.binding.integrity_sha256,
                request_integrity_sha256: turn.request.integrity_sha256,
                work_evidence_sha256: marker.work_evidence_sha256,
                must_start_by_ms: turn.request.must_start_by_ms,
                observed_at_ms,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
            };
            let object = evidence.put_bytes(&serde_json::to_vec(&expiry)?)?;
            (expiry, object.sha256)
        } else {
            let sha = turn
                .head
                .settlement_evidence_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let expiry = super::super::read_bound_json(evidence, sha)?;
            (expiry, sha)
        };
        verify_expiry(&turn, &expiry, observed_at_ms)?;
        let settlement = self.settle_model_turn(
            &ModelTurnSettlement {
                event_id: expiry.event_id,
                notification_id: expiry.notification_id,
                turn_id: expiry.turn_id,
                expected_event_count: 1,
                expected_permit_generation: None,
                expected_permit_transition_count: None,
                outcome: ModelTurnOutcome::Cancelled,
                result_sha256: None,
                settlement_evidence_sha256: evidence_sha256,
                occurred_at_ms: expiry.observed_at_ms,
                rationale: RATIONALE.into(),
            },
            evidence,
        )?;
        if turn.head.status == ModelTurnStatus::Cancelled && settlement.head != turn.head {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(Some(ModelMemoryMaintenanceExpiryReceipt {
            expiry,
            evidence_sha256,
            settlement,
        }))
    }
}

fn verify_expiry(
    turn: &ModelTurnPreparationReceipt,
    expiry: &ModelMemoryMaintenanceExpiry,
    observed_at_ms: i64,
) -> Result<(), MemoryStoreError> {
    let marker = turn
        .binding
        .maintenance
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if expiry.version != 1
        || expiry.idempotency_key != turn.binding.idempotency_key
        || expiry.turn_id != turn.binding.turn_id
        || expiry.kind != marker.kind
        || expiry.binding_integrity_sha256 != turn.binding.integrity_sha256
        || expiry.request_integrity_sha256 != turn.request.integrity_sha256
        || expiry.work_evidence_sha256 != marker.work_evidence_sha256
        || expiry.must_start_by_ms != turn.request.must_start_by_ms
        || expiry.observed_at_ms <= expiry.must_start_by_ms
        || expiry.observed_at_ms > observed_at_ms
        || !expiry.event_id.is_v7()
        || !expiry.notification_id.is_v7()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}
