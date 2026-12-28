use crate::{CapsuleHead, MemoryStore, MemoryStoreError};
use local_ai_core::{
    ActionAttemptId, CheckpointId, EventId, PlanId, Sha256Digest, TaskId, WorkerId, WorkerLeaseId,
};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_ITEMS: usize = 256;
const MAX_LEASE_DURATION_MS: i64 = 30 * 60 * 1_000;
const MAX_HARD_DEADLINE_MS: i64 = 24 * 60 * 60 * 1_000;

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkerLane {
    Foreground,
    Background,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerLeaseStatus {
    Active,
    Released,
    Expired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerLeaseEventKind {
    Acquired,
    Renewed,
    Checkpointed,
    Released,
    Expired,
    TakenOver,
    HandedOff,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalHandleOutcome {
    Absent,
    Stopped,
    Adopted,
    Quarantined,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRegistrationDraft {
    pub worker_id: WorkerId,
    pub controller_instance: String,
    pub executable_sha256: Sha256Digest,
    pub host_boot_sha256: Sha256Digest,
    pub registered_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRegistration {
    pub worker_id: WorkerId,
    pub controller_instance: String,
    pub executable_sha256: Sha256Digest,
    pub host_boot_sha256: Sha256Digest,
    pub registered_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalHandleReconciliation {
    pub handle: String,
    pub outcome: ExternalHandleOutcome,
    pub evidence_sha256: Sha256Digest,
    pub observed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseClaim {
    pub event_id: EventId,
    pub expiry_event_id: Option<EventId>,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub expected_generation: u64,
    pub claimed_at_ms: i64,
    pub expires_at_ms: i64,
    pub hard_deadline_at_ms: i64,
    pub reconciliation: Vec<ExternalHandleReconciliation>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseRenewal {
    pub event_id: EventId,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub generation: u64,
    pub expected_transition_count: u64,
    pub occurred_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseRelease {
    pub event_id: EventId,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub generation: u64,
    pub expected_transition_count: u64,
    pub occurred_at_ms: i64,
    pub reconciliation: Vec<ExternalHandleReconciliation>,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseHead {
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub generation: u64,
    pub status: WorkerLeaseStatus,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub acquired_at_ms: i64,
    pub last_heartbeat_at_ms: i64,
    pub expires_at_ms: i64,
    pub hard_deadline_at_ms: i64,
    pub transition_count: u64,
    pub last_event_id: EventId,
    pub last_checkpoint_id: Option<CheckpointId>,
    pub last_checkpoint_sha256: Option<Sha256Digest>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseEvent {
    pub event_id: EventId,
    pub event_kind: WorkerLeaseEventKind,
    pub prior_lease_id: Option<WorkerLeaseId>,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub generation: u64,
    pub prior_status: Option<WorkerLeaseStatus>,
    pub status: WorkerLeaseStatus,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub acquired_at_ms: i64,
    pub occurred_at_ms: i64,
    pub expires_at_ms: i64,
    pub hard_deadline_at_ms: i64,
    pub transition_count: u64,
    pub checkpoint_id: Option<CheckpointId>,
    pub checkpoint_sha256: Option<Sha256Digest>,
    pub reconciliation: Vec<ExternalHandleReconciliation>,
    pub rationale: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseReceipt {
    pub event: WorkerLeaseEvent,
    pub expiry_event: Option<WorkerLeaseEvent>,
    pub head: WorkerLeaseHead,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerCheckpointDraft {
    pub checkpoint_id: CheckpointId,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub generation: u64,
    pub expected_transition_count: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub capsule_id: local_ai_core::CapsuleId,
    pub capsule_integrity_sha256: Sha256Digest,
    pub expected_previous_checkpoint_id: Option<CheckpointId>,
    pub expected_previous_checkpoint_sha256: Option<Sha256Digest>,
    pub current_action_attempt_id: Option<ActionAttemptId>,
    pub open_external_handles: Vec<String>,
    pub remaining_budgets: BTreeMap<String, u64>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerCheckpoint {
    pub checkpoint_id: CheckpointId,
    pub lease_id: WorkerLeaseId,
    pub worker_id: WorkerId,
    pub task_id: TaskId,
    pub lane: WorkerLane,
    pub generation: u64,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub capsule_id: local_ai_core::CapsuleId,
    pub capsule_integrity_sha256: Sha256Digest,
    pub previous_checkpoint_id: Option<CheckpointId>,
    pub previous_checkpoint_sha256: Option<Sha256Digest>,
    pub current_action_attempt_id: Option<ActionAttemptId>,
    pub open_external_handles: Vec<String>,
    pub remaining_budgets: BTreeMap<String, u64>,
    pub pre_checkpoint_logical_state_sha256: Sha256Digest,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerCheckpointCommit {
    pub event_id: EventId,
    pub checkpoint: WorkerCheckpointDraft,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerCheckpointReceipt {
    pub checkpoint: WorkerCheckpoint,
    pub lease_event: WorkerLeaseEvent,
    pub lease_head: WorkerLeaseHead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkerIntegrityCounts {
    pub registrations: usize,
    pub lease_events: usize,
    pub lease_heads: usize,
    pub checkpoints: usize,
    pub checkpoint_heads: usize,
}

impl MemoryStore {
    /// Read an integrity-checked registration without changing its ownership.
    pub fn worker_registration_record(&self,worker_id:WorkerId)->Result<WorkerRegistration,MemoryStoreError> {
        load_worker_registration(&self.connection,worker_id)
    }
    /// Register one exact controller worker identity. Exact replay is allowed;
    /// changed reuse of the worker ID fails closed.
    ///
    /// # Errors
    ///
    /// Rejects malformed identities/times, conflicting replay, or storage and
    /// integrity failures.
    pub fn register_worker(
        &mut self,
        draft: &WorkerRegistrationDraft,
    ) -> Result<WorkerRegistration, MemoryStoreError> {
        validate_worker_registration(draft)?;
        let registration = worker_registration(draft)?;
        let record_json = checked_json(&registration)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored_json) = transaction
            .query_row(
                "SELECT record_json FROM worker_registrations WHERE worker_id = ?1",
                [registration.worker_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if stored_json != record_json {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(registration);
        }
        transaction.execute(
            "INSERT INTO worker_registrations(
                worker_id, registered_at_ms, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                registration.worker_id.to_string(),
                registration.registered_at_ms,
                record_json,
                registration.integrity_sha256.as_bytes().as_slice(),
            ],
        )?;
        transaction.commit()?;
        Ok(registration)
    }

    /// Claim a task/lane lease pinned to the exact active plan revision.
    ///
    /// A takeover of expired/released work increments the generation. If its
    /// latest checkpoint names external handles, each must have verified
    /// reconciliation evidence before the new lease becomes active.
    ///
    /// # Errors
    ///
    /// Rejects an active unexpired lease, stale generation or plan, missing
    /// reconciliation, changed replay, invalid bounds, or integrity/storage
    /// failure.
    #[allow(clippy::too_many_lines)] // Expiry and acquisition are one visible transaction.
    pub fn claim_worker_lease(
        &mut self,
        request: &WorkerLeaseClaim,
        evidence_store: &EvidenceStore,
    ) -> Result<WorkerLeaseReceipt, MemoryStoreError> {
        validate_lease_claim(request)?;
        verify_reconciliation_evidence(&request.reconciliation, evidence_store)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        load_worker_registration(&transaction, request.worker_id)?;
        if let Some(event) = load_worker_lease_event_optional(&transaction, request.event_id)? {
            let expiry_event = request
                .expiry_event_id
                .map(|event_id| load_worker_lease_event(&transaction, event_id))
                .transpose()?;
            if !claim_event_matches(&event, expiry_event.as_ref(), request) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(WorkerLeaseReceipt {
                head: worker_head_from_event(&event)?,
                event,
                expiry_event,
            });
        }
        verify_active_plan_pin(&transaction, request)?;

        let prior = load_worker_lease_head_optional(&transaction, request.task_id, request.lane)?;
        let (
            generation,
            event_kind,
            expiry_event,
            prior_transition_count,
            prior_lease_id,
            prior_status,
        ) = if let Some(prior) = prior {
            if prior.generation != request.expected_generation {
                return Err(MemoryStoreError::StaleRevision);
            }
            if prior.status == WorkerLeaseStatus::Active
                && request.claimed_at_ms < prior.expires_at_ms
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            require_reconciled_checkpoint_handles(&transaction, &prior, &request.reconciliation)?;
            let expiry_event = if prior.status == WorkerLeaseStatus::Active {
                let expiry_event_id = request
                    .expiry_event_id
                    .ok_or(MemoryStoreError::InvalidInput("expiry event ID"))?;
                Some(insert_expiry_event(
                    &transaction,
                    &prior,
                    expiry_event_id,
                    request.claimed_at_ms,
                )?)
            } else {
                if request.expiry_event_id.is_some() {
                    return Err(MemoryStoreError::InvalidInput("expiry event ID"));
                }
                None
            };
            let prior_transition_count = expiry_event
                .as_ref()
                .map_or(prior.transition_count, |event| event.transition_count);
            let predecessor_status = expiry_event
                .as_ref()
                .map_or(prior.status, |event| event.status);
            (
                prior
                    .generation
                    .checked_add(1)
                    .ok_or(MemoryStoreError::InvalidInput("worker generation"))?,
                WorkerLeaseEventKind::TakenOver,
                expiry_event,
                prior_transition_count,
                Some(prior.lease_id),
                Some(predecessor_status),
            )
        } else {
            if request.expected_generation != 0
                || request.expiry_event_id.is_some()
                || !request.reconciliation.is_empty()
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            (1, WorkerLeaseEventKind::Acquired, None, 0, None, None)
        };
        let transition_count = prior_transition_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("lease transition count"))?;
        let event = build_worker_lease_event(
            request.event_id,
            event_kind,
            prior_lease_id,
            request.task_id,
            request.lane,
            request.lease_id,
            request.worker_id,
            generation,
            prior_status,
            WorkerLeaseStatus::Active,
            request.plan_id,
            request.plan_revision,
            request.plan_integrity_sha256,
            request.claimed_at_ms,
            request.claimed_at_ms,
            request.expires_at_ms,
            request.hard_deadline_at_ms,
            transition_count,
            None,
            None,
            request.reconciliation.clone(),
            if event_kind == WorkerLeaseEventKind::Acquired {
                "initial worker lease acquisition"
            } else {
                "reconciled worker lease takeover"
            },
        )?;
        insert_worker_lease_event(&transaction, &event)?;
        let head = worker_head_from_event(&event)?;
        upsert_worker_lease_head(&transaction, &head, request.expected_generation)?;
        transaction.commit()?;
        Ok(WorkerLeaseReceipt {
            event,
            expiry_event,
            head,
        })
    }

    /// Return one exact verified lease head.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, missing state, or integrity and
    /// projection drift.
    pub fn worker_lease_head(
        &self,
        task_id: TaskId,
        lane: WorkerLane,
    ) -> Result<WorkerLeaseHead, MemoryStoreError> {
        if !task_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("task ID"));
        }
        load_worker_lease_head_optional(&self.connection, task_id, lane)?
            .ok_or(MemoryStoreError::NotFound)
    }

    /// Read the verified acquisition event, including the reconciled handles
    /// inherited when this lease replaced its predecessor.
    ///
    /// # Errors
    /// Rejects malformed identities, missing acquisition, or record drift.
    pub fn worker_lease_acquisition(
        &self,
        lease_id: WorkerLeaseId,
    ) -> Result<WorkerLeaseEvent, MemoryStoreError> {
        if !lease_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("lease ID"));
        }
        let event_id: String = self
            .connection
            .query_row(
                "SELECT event_id FROM worker_lease_events WHERE lease_id = ?1
             AND json_extract(record_json, '$.event_kind') IN ('acquired','taken_over','handed_off')
             ORDER BY event_seq ASC LIMIT 1",
                [lease_id.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        let event = load_worker_lease_event(
            &self.connection,
            serde_json::from_value(serde_json::Value::String(event_id))?,
        )?;
        if event.lease_id != lease_id
            || !matches!(
                event.event_kind,
                WorkerLeaseEventKind::Acquired | WorkerLeaseEventKind::TakenOver | WorkerLeaseEventKind::HandedOff
            )
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        Ok(event)
    }

    /// Return one immutable verified worker checkpoint by its opaque identity.
    ///
    /// # Errors
    ///
    /// Rejects malformed identities, missing checkpoints, or stored-record
    /// integrity drift.
    pub fn worker_checkpoint_record(
        &self,
        checkpoint_id: CheckpointId,
    ) -> Result<WorkerCheckpoint, MemoryStoreError> {
        if !checkpoint_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("checkpoint ID"));
        }
        load_worker_checkpoint_optional(&self.connection, checkpoint_id)?
            .ok_or(MemoryStoreError::NotFound)
    }
}

fn load_worker_registration(
    connection: &Connection,
    worker_id: WorkerId,
) -> Result<WorkerRegistration, MemoryStoreError> {
    let (record_json, digest): (String, Vec<u8>) = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM worker_registrations
             WHERE worker_id = ?1",
            [worker_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(MemoryStoreError::NotFound)?;
    let record: WorkerRegistration = serde_json::from_str(&record_json)?;
    let digest = decode_digest(&digest)?;
    if record.worker_id != worker_id
        || record.integrity_sha256 != digest
        || digest_worker_registration(&record)? != digest
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn verify_active_plan_pin(
    connection: &Connection,
    request: &WorkerLeaseClaim,
) -> Result<(), MemoryStoreError> {
    let stored: Option<(String, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT plan_id, plan_revision, plan_integrity_sha256
             FROM active_goal_heads WHERE task_id = ?1",
            [request.task_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((plan_id, revision, digest)) = stored else {
        return Err(MemoryStoreError::NotFound);
    };
    if plan_id != request.plan_id.to_string()
        || i64_to_u64(revision)? != request.plan_revision
        || decode_digest(&digest)? != request.plan_integrity_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

pub(crate) fn verify_head_plan_is_current(
    connection: &Connection,
    head: &WorkerLeaseHead,
) -> Result<(), MemoryStoreError> {
    let stored: Option<(String, i64, Vec<u8>)> = connection
        .query_row(
            "SELECT plan_id, plan_revision, plan_integrity_sha256
             FROM active_goal_heads WHERE task_id = ?1",
            [head.task_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((plan_id, revision, digest)) = stored else {
        return Err(MemoryStoreError::NotFound);
    };
    if plan_id != head.plan_id.to_string()
        || i64_to_u64(revision)? != head.plan_revision
        || decode_digest(&digest)? != head.plan_integrity_sha256
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn insert_worker_lease_event(
    transaction: &Transaction<'_>,
    event: &WorkerLeaseEvent,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO worker_lease_events(
            event_id, task_id, lane, lease_id, worker_id, generation,
            event_kind, occurred_at_ms, record_json, integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            event.event_id.to_string(),
            event.task_id.to_string(),
            encode_worker_lane(event.lane),
            event.lease_id.to_string(),
            event.worker_id.to_string(),
            u64_to_i64(event.generation)?,
            encode_worker_lease_event_kind(event.event_kind),
            event.occurred_at_ms,
            checked_json(event)?,
            event.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn load_worker_lease_event_optional(
    connection: &Connection,
    event_id: EventId,
) -> Result<Option<WorkerLeaseEvent>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM worker_lease_events
             WHERE event_id = ?1",
            [event_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(record_json, digest)| {
            let event: WorkerLeaseEvent = serde_json::from_str(&record_json)?;
            let digest = decode_digest(&digest)?;
            if event.event_id != event_id
                || event.integrity_sha256 != digest
                || digest_worker_lease_event(&event)? != digest
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(event)
        })
        .transpose()
}

fn load_worker_lease_event(
    connection: &Connection,
    event_id: EventId,
) -> Result<WorkerLeaseEvent, MemoryStoreError> {
    load_worker_lease_event_optional(connection, event_id)?.ok_or(MemoryStoreError::NotFound)
}

pub(crate) fn load_worker_lease_head_optional(
    connection: &Connection,
    task_id: TaskId,
    lane: WorkerLane,
) -> Result<Option<WorkerLeaseHead>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM worker_lease_heads
             WHERE task_id = ?1 AND lane = ?2",
            params![task_id.to_string(), encode_worker_lane(lane)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(record_json, digest)| {
            let head: WorkerLeaseHead = serde_json::from_str(&record_json)?;
            let digest = decode_digest(&digest)?;
            if head.task_id != task_id
                || head.lane != lane
                || head.integrity_sha256 != digest
                || digest_worker_lease_head(&head)? != digest
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let expected =
                worker_head_from_event(&load_worker_lease_event(connection, head.last_event_id)?)?;
            if head != expected {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(head)
        })
        .transpose()
}

fn require_owned_active_lease(
    connection: &Connection,
    task_id: TaskId,
    lane: WorkerLane,
    lease_id: WorkerLeaseId,
    worker_id: WorkerId,
    generation: u64,
    transition_count: u64,
) -> Result<WorkerLeaseHead, MemoryStoreError> {
    let head = load_worker_lease_head_optional(connection, task_id, lane)?
        .ok_or(MemoryStoreError::NotFound)?;
    if head.lease_id != lease_id
        || head.worker_id != worker_id
        || head.generation != generation
        || head.transition_count != transition_count
        || head.status != WorkerLeaseStatus::Active
    {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(head)
}

fn upsert_worker_lease_head(
    transaction: &Transaction<'_>,
    head: &WorkerLeaseHead,
    expected_generation: u64,
) -> Result<(), MemoryStoreError> {
    let record_json = checked_json(head)?;
    let changed = if expected_generation == 0 {
        transaction.execute(
            "INSERT INTO worker_lease_heads(
                task_id, lane, lease_id, worker_id, generation, status,
                plan_id, plan_revision, plan_integrity_sha256, acquired_at_ms,
                last_heartbeat_at_ms, expires_at_ms, hard_deadline_at_ms,
                transition_count, last_event_id, last_checkpoint_id,
                last_checkpoint_sha256, record_json, integrity_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                       ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            worker_head_params(head, &record_json)?,
        )?
    } else {
        transaction.execute(
            "UPDATE worker_lease_heads SET
                lease_id = ?3, worker_id = ?4, generation = ?5, status = ?6,
                plan_id = ?7, plan_revision = ?8,
                plan_integrity_sha256 = ?9, acquired_at_ms = ?10,
                last_heartbeat_at_ms = ?11, expires_at_ms = ?12,
                hard_deadline_at_ms = ?13, transition_count = ?14,
                last_event_id = ?15, last_checkpoint_id = ?16,
                last_checkpoint_sha256 = ?17, record_json = ?18,
                integrity_sha256 = ?19
             WHERE task_id = ?1 AND lane = ?2 AND generation = ?20",
            {
                let mut values = worker_head_values(head, &record_json)?;
                values.push(rusqlite::types::Value::Integer(u64_to_i64(
                    expected_generation,
                )?));
                rusqlite::params_from_iter(values)
            },
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn replace_worker_lease_head(
    transaction: &Transaction<'_>,
    prior: &WorkerLeaseHead,
    head: &WorkerLeaseHead,
) -> Result<(), MemoryStoreError> {
    let record_json = checked_json(head)?;
    let mut values = worker_head_values(head, &record_json)?;
    values.push(rusqlite::types::Value::Integer(u64_to_i64(
        prior.transition_count,
    )?));
    values.push(rusqlite::types::Value::Blob(
        prior.integrity_sha256.as_bytes().to_vec(),
    ));
    let changed = transaction.execute(
        "UPDATE worker_lease_heads SET
            lease_id = ?3, worker_id = ?4, generation = ?5, status = ?6,
            plan_id = ?7, plan_revision = ?8, plan_integrity_sha256 = ?9,
            acquired_at_ms = ?10, last_heartbeat_at_ms = ?11,
            expires_at_ms = ?12, hard_deadline_at_ms = ?13,
            transition_count = ?14, last_event_id = ?15,
            last_checkpoint_id = ?16, last_checkpoint_sha256 = ?17,
            record_json = ?18, integrity_sha256 = ?19
         WHERE task_id = ?1 AND lane = ?2 AND transition_count = ?20
           AND integrity_sha256 = ?21",
        rusqlite::params_from_iter(values),
    )?;
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn worker_head_values(
    head: &WorkerLeaseHead,
    record_json: &str,
) -> Result<Vec<rusqlite::types::Value>, MemoryStoreError> {
    use rusqlite::types::Value;
    Ok(vec![
        Value::Text(head.task_id.to_string()),
        Value::Text(encode_worker_lane(head.lane).into()),
        Value::Text(head.lease_id.to_string()),
        Value::Text(head.worker_id.to_string()),
        Value::Integer(u64_to_i64(head.generation)?),
        Value::Text(encode_worker_lease_status(head.status).into()),
        Value::Text(head.plan_id.to_string()),
        Value::Integer(u64_to_i64(head.plan_revision)?),
        Value::Blob(head.plan_integrity_sha256.as_bytes().to_vec()),
        Value::Integer(head.acquired_at_ms),
        Value::Integer(head.last_heartbeat_at_ms),
        Value::Integer(head.expires_at_ms),
        Value::Integer(head.hard_deadline_at_ms),
        Value::Integer(u64_to_i64(head.transition_count)?),
        Value::Text(head.last_event_id.to_string()),
        head.last_checkpoint_id
            .map_or(Value::Null, |value| Value::Text(value.to_string())),
        head.last_checkpoint_sha256.map_or(Value::Null, |digest| {
            Value::Blob(digest.as_bytes().to_vec())
        }),
        Value::Text(record_json.into()),
        Value::Blob(head.integrity_sha256.as_bytes().to_vec()),
    ])
}

fn worker_head_params<'a>(
    head: &WorkerLeaseHead,
    record_json: &'a str,
) -> Result<impl rusqlite::Params + 'a, MemoryStoreError> {
    Ok(rusqlite::params_from_iter(worker_head_values(
        head,
        record_json,
    )?))
}

fn insert_expiry_event(
    transaction: &Transaction<'_>,
    prior: &WorkerLeaseHead,
    event_id: EventId,
    occurred_at_ms: i64,
) -> Result<WorkerLeaseEvent, MemoryStoreError> {
    let event = build_worker_lease_event(
        event_id,
        WorkerLeaseEventKind::Expired,
        Some(prior.lease_id),
        prior.task_id,
        prior.lane,
        prior.lease_id,
        prior.worker_id,
        prior.generation,
        Some(prior.status),
        WorkerLeaseStatus::Expired,
        prior.plan_id,
        prior.plan_revision,
        prior.plan_integrity_sha256,
        prior.acquired_at_ms,
        occurred_at_ms,
        prior.expires_at_ms,
        prior.hard_deadline_at_ms,
        prior
            .transition_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("lease transition count"))?,
        prior.last_checkpoint_id,
        prior.last_checkpoint_sha256,
        Vec::new(),
        "lease expired before takeover",
    )?;
    insert_worker_lease_event(transaction, &event)?;
    Ok(event)
}

fn require_reconciled_checkpoint_handles(
    connection: &Connection,
    head: &WorkerLeaseHead,
    reconciliation: &[ExternalHandleReconciliation],
) -> Result<(), MemoryStoreError> {
    let expected = if let Some(checkpoint_id) = head.last_checkpoint_id {
        let checkpoint = load_worker_checkpoint_optional(connection, checkpoint_id)?
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if Some(checkpoint.integrity_sha256) != head.last_checkpoint_sha256 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        checkpoint
            .open_external_handles
            .into_iter()
            .collect::<BTreeSet<_>>()
    } else {
        BTreeSet::new()
    };
    let actual = reconciliation
        .iter()
        .map(|item| item.handle.clone())
        .collect::<BTreeSet<_>>();
    if expected != actual {
        return Err(MemoryStoreError::InvalidInput(
            "external handle reconciliation",
        ));
    }
    Ok(())
}

fn claim_event_matches(
    event: &WorkerLeaseEvent,
    expiry_event: Option<&WorkerLeaseEvent>,
    request: &WorkerLeaseClaim,
) -> bool {
    let common = event.event_id == request.event_id
        && event.task_id == request.task_id
        && event.lane == request.lane
        && event.lease_id == request.lease_id
        && event.worker_id == request.worker_id
        && event.generation == request.expected_generation + 1
        && event.status == WorkerLeaseStatus::Active
        && event.plan_id == request.plan_id
        && event.plan_revision == request.plan_revision
        && event.plan_integrity_sha256 == request.plan_integrity_sha256
        && event.acquired_at_ms == request.claimed_at_ms
        && event.occurred_at_ms == request.claimed_at_ms
        && event.expires_at_ms == request.expires_at_ms
        && event.hard_deadline_at_ms == request.hard_deadline_at_ms
        && event.reconciliation == request.reconciliation;
    if !common {
        return false;
    }
    if request.expected_generation == 0 {
        return event.event_kind == WorkerLeaseEventKind::Acquired
            && event.generation == 1
            && event.prior_lease_id.is_none()
            && event.prior_status.is_none()
            && event.transition_count == 1
            && expiry_event.is_none();
    }
    if event.event_kind != WorkerLeaseEventKind::TakenOver
        || event.prior_lease_id.is_none()
        || event.prior_status.is_none()
    {
        return false;
    }
    match expiry_event {
        Some(expiry) => {
            request.expiry_event_id == Some(expiry.event_id)
                && expiry.event_kind == WorkerLeaseEventKind::Expired
                && expiry.task_id == event.task_id
                && expiry.lane == event.lane
                && Some(expiry.lease_id) == event.prior_lease_id
                && expiry.generation == request.expected_generation
                && expiry.status == WorkerLeaseStatus::Expired
                && expiry.occurred_at_ms == request.claimed_at_ms
                && expiry.transition_count + 1 == event.transition_count
                && event.prior_status == Some(WorkerLeaseStatus::Expired)
        }
        None => {
            request.expiry_event_id.is_none()
                && event.prior_status == Some(WorkerLeaseStatus::Released)
        }
    }
}

fn renewal_event_matches(event: &WorkerLeaseEvent, request: &WorkerLeaseRenewal) -> bool {
    event.event_id == request.event_id
        && event.event_kind == WorkerLeaseEventKind::Renewed
        && event.task_id == request.task_id
        && event.lane == request.lane
        && event.lease_id == request.lease_id
        && event.worker_id == request.worker_id
        && event.generation == request.generation
        && event.transition_count == request.expected_transition_count + 1
        && event.occurred_at_ms == request.occurred_at_ms
        && event.expires_at_ms == request.expires_at_ms
}

fn release_event_matches(event: &WorkerLeaseEvent, request: &WorkerLeaseRelease) -> bool {
    event.event_id == request.event_id
        && event.event_kind == WorkerLeaseEventKind::Released
        && event.task_id == request.task_id
        && event.lane == request.lane
        && event.lease_id == request.lease_id
        && event.worker_id == request.worker_id
        && event.generation == request.generation
        && event.transition_count == request.expected_transition_count + 1
        && event.occurred_at_ms == request.occurred_at_ms
        && event.reconciliation == request.reconciliation
        && event.rationale == request.rationale
}

fn worker_checkpoint(
    draft: &WorkerCheckpointDraft,
    pre_checkpoint_logical_state_sha256: Sha256Digest,
) -> Result<WorkerCheckpoint, MemoryStoreError> {
    let mut checkpoint = WorkerCheckpoint {
        checkpoint_id: draft.checkpoint_id,
        lease_id: draft.lease_id,
        worker_id: draft.worker_id,
        task_id: draft.task_id,
        lane: draft.lane,
        generation: draft.generation,
        plan_id: draft.plan_id,
        plan_revision: draft.plan_revision,
        plan_integrity_sha256: draft.plan_integrity_sha256,
        capsule_id: draft.capsule_id,
        capsule_integrity_sha256: draft.capsule_integrity_sha256,
        previous_checkpoint_id: draft.expected_previous_checkpoint_id,
        previous_checkpoint_sha256: draft.expected_previous_checkpoint_sha256,
        current_action_attempt_id: draft.current_action_attempt_id,
        open_external_handles: draft.open_external_handles.clone(),
        remaining_budgets: draft.remaining_budgets.clone(),
        pre_checkpoint_logical_state_sha256,
        created_at_ms: draft.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    checkpoint.integrity_sha256 = digest_worker_checkpoint(&checkpoint)?;
    Ok(checkpoint)
}

fn digest_worker_checkpoint(
    checkpoint: &WorkerCheckpoint,
) -> Result<Sha256Digest, MemoryStoreError> {
    let mut canonical = checkpoint.clone();
    canonical.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    digest_json(&canonical)
}

fn insert_worker_checkpoint(
    transaction: &Transaction<'_>,
    checkpoint: &WorkerCheckpoint,
) -> Result<(), MemoryStoreError> {
    transaction.execute(
        "INSERT INTO worker_checkpoints(
            checkpoint_id, lease_id, worker_id, task_id, generation, plan_id,
            plan_revision, capsule_id, created_at_ms, record_json,
            integrity_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            checkpoint.checkpoint_id.to_string(),
            checkpoint.lease_id.to_string(),
            checkpoint.worker_id.to_string(),
            checkpoint.task_id.to_string(),
            u64_to_i64(checkpoint.generation)?,
            checkpoint.plan_id.to_string(),
            u64_to_i64(checkpoint.plan_revision)?,
            checkpoint.capsule_id.to_string(),
            checkpoint.created_at_ms,
            checked_json(checkpoint)?,
            checkpoint.integrity_sha256.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

pub(crate) fn load_worker_checkpoint_optional(
    connection: &Connection,
    checkpoint_id: CheckpointId,
) -> Result<Option<WorkerCheckpoint>, MemoryStoreError> {
    let stored: Option<(String, Vec<u8>)> = connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM worker_checkpoints
             WHERE checkpoint_id = ?1",
            [checkpoint_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(record_json, digest)| {
            let checkpoint: WorkerCheckpoint = serde_json::from_str(&record_json)?;
            let digest = decode_digest(&digest)?;
            if checkpoint.checkpoint_id != checkpoint_id
                || checkpoint.integrity_sha256 != digest
                || digest_worker_checkpoint(&checkpoint)? != digest
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(checkpoint)
        })
        .transpose()
}

fn checkpoint_matches_draft(checkpoint: &WorkerCheckpoint, draft: &WorkerCheckpointDraft) -> bool {
    checkpoint.checkpoint_id == draft.checkpoint_id
        && checkpoint.lease_id == draft.lease_id
        && checkpoint.worker_id == draft.worker_id
        && checkpoint.task_id == draft.task_id
        && checkpoint.lane == draft.lane
        && checkpoint.generation == draft.generation
        && checkpoint.plan_id == draft.plan_id
        && checkpoint.plan_revision == draft.plan_revision
        && checkpoint.plan_integrity_sha256 == draft.plan_integrity_sha256
        && checkpoint.capsule_id == draft.capsule_id
        && checkpoint.capsule_integrity_sha256 == draft.capsule_integrity_sha256
        && checkpoint.previous_checkpoint_id == draft.expected_previous_checkpoint_id
        && checkpoint.previous_checkpoint_sha256 == draft.expected_previous_checkpoint_sha256
        && checkpoint.current_action_attempt_id == draft.current_action_attempt_id
        && checkpoint.open_external_handles == draft.open_external_handles
        && checkpoint.remaining_budgets == draft.remaining_budgets
        && checkpoint.created_at_ms == draft.created_at_ms
}

fn checkpoint_event_matches(
    connection: &Connection,
    event_id: EventId,
    checkpoint: &WorkerCheckpoint,
    draft: &WorkerCheckpointDraft,
) -> Result<bool, MemoryStoreError> {
    let event = load_worker_lease_event(connection, event_id)?;
    Ok(event.event_kind == WorkerLeaseEventKind::Checkpointed
        && event.event_id == event_id
        && event.task_id == draft.task_id
        && event.lane == draft.lane
        && event.lease_id == draft.lease_id
        && event.worker_id == draft.worker_id
        && event.generation == draft.generation
        && event.plan_id == draft.plan_id
        && event.plan_revision == draft.plan_revision
        && event.plan_integrity_sha256 == draft.plan_integrity_sha256
        && event.transition_count == draft.expected_transition_count + 1
        && event.occurred_at_ms == draft.created_at_ms
        && event.checkpoint_id == Some(checkpoint.checkpoint_id)
        && event.checkpoint_sha256 == Some(checkpoint.integrity_sha256))
}

fn upsert_worker_checkpoint_head(
    transaction: &Transaction<'_>,
    checkpoint: &WorkerCheckpoint,
) -> Result<(), MemoryStoreError> {
    let changed = if let Some(previous_id) = checkpoint.previous_checkpoint_id {
        transaction.execute(
            "UPDATE worker_checkpoint_heads
             SET checkpoint_id = ?2, checkpoint_sha256 = ?3, updated_at_ms = ?4
             WHERE lease_id = ?1 AND checkpoint_id = ?5
               AND checkpoint_sha256 = ?6",
            params![
                checkpoint.lease_id.to_string(),
                checkpoint.checkpoint_id.to_string(),
                checkpoint.integrity_sha256.as_bytes().as_slice(),
                checkpoint.created_at_ms,
                previous_id.to_string(),
                checkpoint
                    .previous_checkpoint_sha256
                    .ok_or(MemoryStoreError::InvalidInput("previous checkpoint digest"))?
                    .as_bytes()
                    .as_slice(),
            ],
        )?
    } else {
        transaction.execute(
            "INSERT INTO worker_checkpoint_heads(
                lease_id, checkpoint_id, checkpoint_sha256, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                checkpoint.lease_id.to_string(),
                checkpoint.checkpoint_id.to_string(),
                checkpoint.integrity_sha256.as_bytes().as_slice(),
                checkpoint.created_at_ms,
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Cross-table worker audit is intentionally explicit.
pub(crate) fn audit_workers(
    store: &MemoryStore,
    evidence_store: &EvidenceStore,
) -> Result<WorkerIntegrityCounts, MemoryStoreError> {
    let connection = &store.connection;
    let mut statement = connection.prepare(
        "SELECT worker_id, registered_at_ms, record_json, integrity_sha256
         FROM worker_registrations ORDER BY worker_id",
    )?;
    let mut rows = statement.query([])?;
    let mut registrations = 0;
    while let Some(row) = rows.next()? {
        let record: WorkerRegistration = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let digest = decode_digest(&row.get::<_, Vec<u8>>(3)?)?;
        if row.get::<_, String>(0)? != record.worker_id.to_string()
            || row.get::<_, i64>(1)? != record.registered_at_ms
            || record.integrity_sha256 != digest
            || digest_worker_registration(&record)? != digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_worker_registration(&WorkerRegistrationDraft {
            worker_id: record.worker_id,
            controller_instance: record.controller_instance.clone(),
            executable_sha256: record.executable_sha256,
            host_boot_sha256: record.host_boot_sha256,
            registered_at_ms: record.registered_at_ms,
        })?;
        registrations += 1;
    }
    drop(rows);
    drop(statement);

    let mut checkpoints = BTreeMap::<CheckpointId, WorkerCheckpoint>::new();
    let mut statement = connection.prepare(
        "SELECT checkpoint_id, lease_id, worker_id, task_id, generation,
                plan_id, plan_revision, capsule_id, created_at_ms, record_json,
                integrity_sha256
         FROM worker_checkpoints ORDER BY lease_id, created_at_ms, checkpoint_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let checkpoint: WorkerCheckpoint = serde_json::from_str(&row.get::<_, String>(9)?)?;
        let digest = decode_digest(&row.get::<_, Vec<u8>>(10)?)?;
        if row.get::<_, String>(0)? != checkpoint.checkpoint_id.to_string()
            || row.get::<_, String>(1)? != checkpoint.lease_id.to_string()
            || row.get::<_, String>(2)? != checkpoint.worker_id.to_string()
            || row.get::<_, String>(3)? != checkpoint.task_id.to_string()
            || i64_to_u64(row.get::<_, i64>(4)?)? != checkpoint.generation
            || row.get::<_, String>(5)? != checkpoint.plan_id.to_string()
            || i64_to_u64(row.get::<_, i64>(6)?)? != checkpoint.plan_revision
            || row.get::<_, String>(7)? != checkpoint.capsule_id.to_string()
            || row.get::<_, i64>(8)? != checkpoint.created_at_ms
            || checkpoint.integrity_sha256 != digest
            || digest_worker_checkpoint(&checkpoint)? != digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_stored_checkpoint(&checkpoint)?;
        verify_checkpoint_capsule(store, &checkpoint, evidence_store)?;
        verify_worker_plan_digest(
            connection,
            checkpoint.plan_id,
            checkpoint.plan_revision,
            checkpoint.plan_integrity_sha256,
        )?;
        load_worker_registration(connection, checkpoint.worker_id)?;
        if checkpoints
            .insert(checkpoint.checkpoint_id, checkpoint)
            .is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    drop(rows);
    drop(statement);

    let mut events = BTreeMap::<(TaskId, WorkerLane), Vec<WorkerLeaseEvent>>::new();
    let mut checkpoint_events = BTreeMap::<CheckpointId, WorkerLeaseEvent>::new();
    let mut statement = connection.prepare(
        "SELECT event_id, task_id, lane, lease_id, worker_id, generation,
                event_kind, occurred_at_ms, record_json, integrity_sha256
         FROM worker_lease_events ORDER BY event_seq",
    )?;
    let mut rows = statement.query([])?;
    let mut lease_events = 0;
    while let Some(row) = rows.next()? {
        let event: WorkerLeaseEvent = serde_json::from_str(&row.get::<_, String>(8)?)?;
        let digest = decode_digest(&row.get::<_, Vec<u8>>(9)?)?;
        if row.get::<_, String>(0)? != event.event_id.to_string()
            || row.get::<_, String>(1)? != event.task_id.to_string()
            || row.get::<_, String>(2)? != encode_worker_lane(event.lane)
            || row.get::<_, String>(3)? != event.lease_id.to_string()
            || row.get::<_, String>(4)? != event.worker_id.to_string()
            || i64_to_u64(row.get::<_, i64>(5)?)? != event.generation
            || row.get::<_, String>(6)? != encode_worker_lease_event_kind(event.event_kind)
            || row.get::<_, i64>(7)? != event.occurred_at_ms
            || event.integrity_sha256 != digest
            || digest_worker_lease_event(&event)? != digest
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        validate_stored_lease_event(&event)?;
        verify_reconciliation_evidence(&event.reconciliation, evidence_store)?;
        verify_worker_plan_digest(
            connection,
            event.plan_id,
            event.plan_revision,
            event.plan_integrity_sha256,
        )?;
        let registration=load_worker_registration(connection, event.worker_id)?;
        if event.event_kind==WorkerLeaseEventKind::HandedOff {
            let predecessor=events.get(&(event.task_id,event.lane)).and_then(|chain|chain.last()).ok_or(MemoryStoreError::IntegrityMismatch)?;
            let previous_registration=load_worker_registration(connection,predecessor.worker_id)?;
            let source=checkpoints.get(&predecessor.checkpoint_id.ok_or(MemoryStoreError::IntegrityMismatch)?).ok_or(MemoryStoreError::IntegrityMismatch)?;
            handoff::verify_settled_source_action(connection,source,&worker_head_from_event(predecessor)?,event.occurred_at_ms,evidence_store)?;
            if registration.host_boot_sha256!=previous_registration.host_boot_sha256 || registration.controller_instance!=previous_registration.controller_instance {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        if matches!(event.event_kind, WorkerLeaseEventKind::Checkpointed | WorkerLeaseEventKind::HandedOff) {
            let checkpoint_id = event
                .checkpoint_id
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if checkpoint_events
                .insert(checkpoint_id, event.clone())
                .is_some()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        events
            .entry((event.task_id, event.lane))
            .or_default()
            .push(event);
        lease_events += 1;
    }
    drop(rows);
    drop(statement);

    for chain in events.values() {
        audit_worker_event_chain(chain, &checkpoints)?;
    }

    let mut lease_heads = 0;
    let mut statement = connection.prepare(
        "SELECT task_id, lane, record_json, integrity_sha256
         FROM worker_lease_heads ORDER BY task_id, lane",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let head: WorkerLeaseHead = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let digest = decode_digest(&row.get::<_, Vec<u8>>(3)?)?;
        let expected = events
            .get(&(head.task_id, head.lane))
            .and_then(|chain| chain.last())
            .ok_or(MemoryStoreError::IntegrityMismatch)
            .and_then(worker_head_from_event)?;
        if row.get::<_, String>(0)? != head.task_id.to_string()
            || row.get::<_, String>(1)? != encode_worker_lane(head.lane)
            || head.integrity_sha256 != digest
            || digest_worker_lease_head(&head)? != digest
            || head != expected
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        lease_heads += 1;
    }
    drop(rows);
    drop(statement);
    if lease_heads != events.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }

    let checkpoint_heads = audit_checkpoint_chains(connection, &checkpoints)?;
    if checkpoint_events.len() != checkpoints.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (checkpoint_id, checkpoint) in &checkpoints {
        let event = checkpoint_events
            .get(checkpoint_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if event.checkpoint_sha256 != Some(checkpoint.integrity_sha256)
            || event.lease_id != checkpoint.lease_id
            || event.worker_id != checkpoint.worker_id
            || event.task_id != checkpoint.task_id
            || event.generation != checkpoint.generation
            || event.plan_id != checkpoint.plan_id
            || event.plan_revision != checkpoint.plan_revision
            || event.plan_integrity_sha256 != checkpoint.plan_integrity_sha256
            || event.occurred_at_ms != checkpoint.created_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }

    Ok(WorkerIntegrityCounts {
        registrations,
        lease_events,
        lease_heads,
        checkpoints: checkpoints.len(),
        checkpoint_heads,
    })
}

fn validate_stored_checkpoint(checkpoint: &WorkerCheckpoint) -> Result<(), MemoryStoreError> {
    if !checkpoint.checkpoint_id.is_v7()
        || !checkpoint.lease_id.is_v7()
        || !checkpoint.worker_id.is_v7()
        || !checkpoint.task_id.is_v7()
        || checkpoint.generation == 0
        || !checkpoint.plan_id.is_v7()
        || checkpoint.plan_revision == 0
        || !checkpoint.capsule_id.is_v7()
        || checkpoint.created_at_ms < 0
        || checkpoint.previous_checkpoint_id.is_some()
            != checkpoint.previous_checkpoint_sha256.is_some()
        || checkpoint.open_external_handles.len() > MAX_ITEMS
        || checkpoint.remaining_budgets.is_empty()
        || checkpoint.remaining_budgets.len() > MAX_ITEMS
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let mut handles = BTreeSet::new();
    for handle in &checkpoint.open_external_handles {
        validate_text(handle, "stored external handle")?;
        if !handles.insert(handle) {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    for (key, value) in &checkpoint.remaining_budgets {
        validate_key(key, "stored checkpoint budget key")?;
        if *value == 0 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(())
}

fn verify_checkpoint_capsule(
    store: &MemoryStore,
    checkpoint: &WorkerCheckpoint,
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let loaded = store
        .load_capsule_revision(checkpoint.capsule_id, evidence_store)
        .map_err(|error| match error {
            MemoryStoreError::NotFound => MemoryStoreError::IntegrityMismatch,
            other => other,
        })?;
    if loaded.capsule_id != checkpoint.capsule_id
        || loaded.task_state.task_id != checkpoint.task_id
        || loaded.integrity_sha256 != checkpoint.capsule_integrity_sha256
        || loaded.task_state.active_plan_id != checkpoint.plan_id
        || loaded.task_state.plan_revision != checkpoint.plan_revision
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn verify_worker_plan_digest(
    connection: &Connection,
    plan_id: PlanId,
    plan_revision: u64,
    digest: Sha256Digest,
) -> Result<(), MemoryStoreError> {
    let stored: Vec<u8> = connection
        .query_row(
            "SELECT integrity_sha256 FROM plan_revisions
             WHERE plan_id = ?1 AND revision = ?2",
            params![plan_id.to_string(), u64_to_i64(plan_revision)?],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if decode_digest(&stored)? != digest {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}

fn validate_stored_lease_event(event: &WorkerLeaseEvent) -> Result<(), MemoryStoreError> {
    if !event.event_id.is_v7()
        || event.prior_lease_id.is_some_and(|value| !value.is_v7())
        || !event.task_id.is_v7()
        || !event.lease_id.is_v7()
        || !event.worker_id.is_v7()
        || event.generation == 0
        || !event.plan_id.is_v7()
        || event.plan_revision == 0
        || event.acquired_at_ms < 0
        || event.occurred_at_ms < event.acquired_at_ms
        || event.expires_at_ms <= event.acquired_at_ms
        || event.hard_deadline_at_ms < event.expires_at_ms
        || event.transition_count == 0
        || event.checkpoint_id.is_some() != event.checkpoint_sha256.is_some()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    validate_text(&event.rationale, "stored worker event rationale")?;
    validate_reconciliation(&event.reconciliation, event.occurred_at_ms)
}

fn audit_worker_event_chain(
    chain: &[WorkerLeaseEvent],
    checkpoints: &BTreeMap<CheckpointId, WorkerCheckpoint>,
) -> Result<(), MemoryStoreError> {
    let Some(first) = chain.first() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    if first.event_kind != WorkerLeaseEventKind::Acquired
        || first.generation != 1
        || first.status != WorkerLeaseStatus::Active
        || first.prior_lease_id.is_some()
        || first.prior_status.is_some()
        || first.acquired_at_ms != first.occurred_at_ms
        || first.transition_count != 1
        || first.checkpoint_id.is_some()
        || !first.reconciliation.is_empty()
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for pair in chain.windows(2) {
        validate_worker_event_transition(&pair[0], &pair[1], checkpoints)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Every legal event edge is checked explicitly.
fn validate_worker_event_transition(
    prior: &WorkerLeaseEvent,
    event: &WorkerLeaseEvent,
    checkpoints: &BTreeMap<CheckpointId, WorkerCheckpoint>,
) -> Result<(), MemoryStoreError> {
    if event.task_id != prior.task_id
        || event.lane != prior.lane
        || event.transition_count != prior.transition_count + 1
        || event.occurred_at_ms < prior.occurred_at_ms
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let same_lease = event.lease_id == prior.lease_id
        && event.worker_id == prior.worker_id
        && event.generation == prior.generation
        && event.prior_lease_id == Some(prior.lease_id)
        && event.prior_status == Some(prior.status)
        && event.plan_id == prior.plan_id
        && event.plan_revision == prior.plan_revision
        && event.plan_integrity_sha256 == prior.plan_integrity_sha256
        && event.acquired_at_ms == prior.acquired_at_ms
        && event.hard_deadline_at_ms == prior.hard_deadline_at_ms;
    match event.event_kind {
        WorkerLeaseEventKind::Acquired => return Err(MemoryStoreError::IntegrityMismatch),
        WorkerLeaseEventKind::Renewed => {
            if !same_lease
                || prior.status != WorkerLeaseStatus::Active
                || event.status != WorkerLeaseStatus::Active
                || event.expires_at_ms <= prior.expires_at_ms
                || event.checkpoint_id != prior.checkpoint_id
                || event.checkpoint_sha256 != prior.checkpoint_sha256
                || !event.reconciliation.is_empty()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        WorkerLeaseEventKind::Checkpointed => {
            let checkpoint_id = event
                .checkpoint_id
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let checkpoint = checkpoints
                .get(&checkpoint_id)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if !same_lease
                || prior.status != WorkerLeaseStatus::Active
                || event.status != WorkerLeaseStatus::Active
                || event.expires_at_ms != prior.expires_at_ms
                || event.checkpoint_sha256 != Some(checkpoint.integrity_sha256)
                || checkpoint.previous_checkpoint_id != prior.checkpoint_id
                || checkpoint.previous_checkpoint_sha256 != prior.checkpoint_sha256
                || !event.reconciliation.is_empty()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        WorkerLeaseEventKind::Released => {
            if !same_lease
                || prior.status != WorkerLeaseStatus::Active
                || event.status != WorkerLeaseStatus::Released
                || event.expires_at_ms != prior.expires_at_ms
                || event.occurred_at_ms >= prior.expires_at_ms
                || event.checkpoint_id != prior.checkpoint_id
                || event.checkpoint_sha256 != prior.checkpoint_sha256
                || event
                    .reconciliation
                    .iter()
                    .any(|item| item.outcome == ExternalHandleOutcome::Adopted)
                || reconciliation_handles(&event.reconciliation)
                    != checkpoint_handles(checkpoints, prior)?
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        WorkerLeaseEventKind::Expired => {
            if !same_lease
                || prior.status != WorkerLeaseStatus::Active
                || event.status != WorkerLeaseStatus::Expired
                || event.expires_at_ms != prior.expires_at_ms
                || event.occurred_at_ms < prior.expires_at_ms
                || event.checkpoint_id != prior.checkpoint_id
                || event.checkpoint_sha256 != prior.checkpoint_sha256
                || !event.reconciliation.is_empty()
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
        WorkerLeaseEventKind::HandedOff => handoff::audit_handoff(prior, event, checkpoints)?,
        WorkerLeaseEventKind::TakenOver => {
            if !matches!(
                prior.status,
                WorkerLeaseStatus::Released | WorkerLeaseStatus::Expired
            ) || event.status != WorkerLeaseStatus::Active
                || event.lease_id == prior.lease_id
                || event.generation != prior.generation + 1
                || event.prior_lease_id != Some(prior.lease_id)
                || event.prior_status != Some(prior.status)
                || event.acquired_at_ms != event.occurred_at_ms
                || event.checkpoint_id.is_some()
                || reconciliation_handles(&event.reconciliation)
                    != checkpoint_handles(checkpoints, prior)?
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
        }
    }
    Ok(())
}

fn reconciliation_handles(reconciliation: &[ExternalHandleReconciliation]) -> BTreeSet<String> {
    reconciliation
        .iter()
        .map(|item| item.handle.clone())
        .collect()
}

fn checkpoint_handles(
    checkpoints: &BTreeMap<CheckpointId, WorkerCheckpoint>,
    event: &WorkerLeaseEvent,
) -> Result<BTreeSet<String>, MemoryStoreError> {
    match (event.checkpoint_id, event.checkpoint_sha256) {
        (None, None) => Ok(BTreeSet::new()),
        (Some(checkpoint_id), Some(digest)) => {
            let checkpoint = checkpoints
                .get(&checkpoint_id)
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            if checkpoint.integrity_sha256 != digest {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            Ok(checkpoint.open_external_handles.iter().cloned().collect())
        }
        _ => Err(MemoryStoreError::IntegrityMismatch),
    }
}

fn audit_checkpoint_chains(
    connection: &Connection,
    checkpoints: &BTreeMap<CheckpointId, WorkerCheckpoint>,
) -> Result<usize, MemoryStoreError> {
    let mut by_lease = BTreeMap::<WorkerLeaseId, Vec<&WorkerCheckpoint>>::new();
    for checkpoint in checkpoints.values() {
        by_lease
            .entry(checkpoint.lease_id)
            .or_default()
            .push(checkpoint);
    }
    let mut heads = BTreeMap::<WorkerLeaseId, (CheckpointId, Sha256Digest, i64)>::new();
    let mut statement = connection.prepare(
        "SELECT lease_id, checkpoint_id, checkpoint_sha256, updated_at_ms
         FROM worker_checkpoint_heads ORDER BY lease_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let lease_id = parse_worker_lease_id(&row.get::<_, String>(0)?)?;
        let checkpoint_id = parse_checkpoint_id(&row.get::<_, String>(1)?)?;
        if heads
            .insert(
                lease_id,
                (
                    checkpoint_id,
                    decode_digest(&row.get::<_, Vec<u8>>(2)?)?,
                    row.get(3)?,
                ),
            )
            .is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    drop(rows);
    drop(statement);
    if heads.len() != by_lease.len() {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    for (lease_id, chain) in by_lease {
        let roots: Vec<_> = chain
            .iter()
            .copied()
            .filter(|checkpoint| checkpoint.previous_checkpoint_id.is_none())
            .collect();
        if roots.len() != 1 {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let mut current = roots[0];
        let mut traversed = 1;
        loop {
            let children: Vec<_> = chain
                .iter()
                .copied()
                .filter(|candidate| candidate.previous_checkpoint_id == Some(current.checkpoint_id))
                .collect();
            if children.is_empty() {
                break;
            }
            if children.len() != 1 {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            let next = children[0];
            if next.previous_checkpoint_sha256 != Some(current.integrity_sha256)
                || next.worker_id != current.worker_id
                || next.task_id != current.task_id
                || next.generation != current.generation
                || next.plan_id != current.plan_id
                || next.plan_revision != current.plan_revision
                || next.created_at_ms < current.created_at_ms
            {
                return Err(MemoryStoreError::IntegrityMismatch);
            }
            current = next;
            traversed += 1;
        }
        let (head_id, head_digest, updated_at_ms) = heads
            .get(&lease_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if traversed != chain.len()
            || *head_id != current.checkpoint_id
            || *head_digest != current.integrity_sha256
            || *updated_at_ms != current.created_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    Ok(heads.len())
}

fn parse_worker_lease_id(value: &str) -> Result<WorkerLeaseId, MemoryStoreError> {
    let uuid = uuid::Uuid::parse_str(value)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("worker lease ID"))?;
    if uuid.get_version() != Some(uuid::Version::SortRand) {
        return Err(MemoryStoreError::InvalidStoredValue("worker lease ID"));
    }
    Ok(WorkerLeaseId::from_uuid(uuid))
}

fn parse_checkpoint_id(value: &str) -> Result<CheckpointId, MemoryStoreError> {
    let uuid = uuid::Uuid::parse_str(value)
        .map_err(|_| MemoryStoreError::InvalidStoredValue("checkpoint ID"))?;
    if uuid.get_version() != Some(uuid::Version::SortRand) {
        return Err(MemoryStoreError::InvalidStoredValue("checkpoint ID"));
    }
    Ok(CheckpointId::from_uuid(uuid))
}

const fn encode_worker_lane(lane: WorkerLane) -> &'static str {
    match lane {
        WorkerLane::Foreground => "foreground",
        WorkerLane::Background => "background",
    }
}

const fn encode_worker_lease_status(status: WorkerLeaseStatus) -> &'static str {
    match status {
        WorkerLeaseStatus::Active => "active",
        WorkerLeaseStatus::Released => "released",
        WorkerLeaseStatus::Expired => "expired",
    }
}

const fn encode_worker_lease_event_kind(kind: WorkerLeaseEventKind) -> &'static str {
    match kind {
        WorkerLeaseEventKind::Acquired => "acquired",
        WorkerLeaseEventKind::Renewed => "renewed",
        WorkerLeaseEventKind::Checkpointed => "checkpointed",
        WorkerLeaseEventKind::Released => "released",
        WorkerLeaseEventKind::Expired => "expired",
        WorkerLeaseEventKind::TakenOver => "taken_over",
        WorkerLeaseEventKind::HandedOff => "handed_off",
    }
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn u64_to_i64(value: u64) -> Result<i64, MemoryStoreError> {
    i64::try_from(value).map_err(|_| MemoryStoreError::InvalidInput("integer overflow"))
}

fn i64_to_u64(value: i64) -> Result<u64, MemoryStoreError> {
    u64::try_from(value).map_err(|_| MemoryStoreError::InvalidStoredValue("integer"))
}

fn validate_worker_registration(draft: &WorkerRegistrationDraft) -> Result<(), MemoryStoreError> {
    if !draft.worker_id.is_v7() || draft.registered_at_ms < 0 {
        return Err(MemoryStoreError::InvalidInput("worker registration"));
    }
    validate_text(&draft.controller_instance, "controller instance")
}

fn validate_lease_claim(request: &WorkerLeaseClaim) -> Result<(), MemoryStoreError> {
    if !request.event_id.is_v7()
        || request
            .expiry_event_id
            .is_some_and(|event_id| !event_id.is_v7())
        || request.expiry_event_id == Some(request.event_id)
        || !request.lease_id.is_v7()
        || !request.worker_id.is_v7()
        || !request.task_id.is_v7()
        || !request.plan_id.is_v7()
        || request.plan_revision == 0
        || request.claimed_at_ms < 0
        || request.expires_at_ms <= request.claimed_at_ms
        || request.hard_deadline_at_ms < request.expires_at_ms
        || request.expires_at_ms - request.claimed_at_ms > MAX_LEASE_DURATION_MS
        || request.hard_deadline_at_ms - request.claimed_at_ms > MAX_HARD_DEADLINE_MS
    {
        return Err(MemoryStoreError::InvalidInput("worker lease claim"));
    }
    validate_reconciliation(&request.reconciliation, request.claimed_at_ms)
}

fn validate_lease_renewal(request: &WorkerLeaseRenewal) -> Result<(), MemoryStoreError> {
    if !request.event_id.is_v7()
        || !request.lease_id.is_v7()
        || !request.worker_id.is_v7()
        || !request.task_id.is_v7()
        || request.generation == 0
        || request.expected_transition_count == 0
        || request.occurred_at_ms < 0
        || request.expires_at_ms <= request.occurred_at_ms
    {
        return Err(MemoryStoreError::InvalidInput("worker lease renewal"));
    }
    Ok(())
}

fn validate_lease_release(request: &WorkerLeaseRelease) -> Result<(), MemoryStoreError> {
    if !request.event_id.is_v7()
        || !request.lease_id.is_v7()
        || !request.worker_id.is_v7()
        || !request.task_id.is_v7()
        || request.generation == 0
        || request.expected_transition_count == 0
        || request.occurred_at_ms < 0
    {
        return Err(MemoryStoreError::InvalidInput("worker lease release"));
    }
    validate_text(&request.rationale, "worker release rationale")?;
    validate_reconciliation(&request.reconciliation, request.occurred_at_ms)
}

fn validate_checkpoint_draft(request: &WorkerCheckpointCommit) -> Result<(), MemoryStoreError> {
    let draft = &request.checkpoint;
    if !request.event_id.is_v7()
        || !draft.checkpoint_id.is_v7()
        || !draft.lease_id.is_v7()
        || !draft.worker_id.is_v7()
        || !draft.task_id.is_v7()
        || draft.generation == 0
        || draft.expected_transition_count == 0
        || !draft.plan_id.is_v7()
        || draft.plan_revision == 0
        || !draft.capsule_id.is_v7()
        || draft
            .current_action_attempt_id
            .is_some_and(|attempt_id| !attempt_id.is_v7())
        || draft.created_at_ms < 0
        || draft.expected_previous_checkpoint_id.is_some()
            != draft.expected_previous_checkpoint_sha256.is_some()
        || draft.open_external_handles.len() > MAX_ITEMS
        || draft.remaining_budgets.is_empty()
        || draft.remaining_budgets.len() > MAX_ITEMS
    {
        return Err(MemoryStoreError::InvalidInput("worker checkpoint"));
    }
    let mut handles = BTreeSet::new();
    for handle in &draft.open_external_handles {
        validate_text(handle, "external handle")?;
        if !handles.insert(handle) {
            return Err(MemoryStoreError::InvalidInput("external handle"));
        }
    }
    for (key, value) in &draft.remaining_budgets {
        validate_key(key, "checkpoint budget key")?;
        if *value == 0 {
            return Err(MemoryStoreError::InvalidInput("checkpoint budget value"));
        }
    }
    Ok(())
}

fn validate_reconciliation(
    reconciliation: &[ExternalHandleReconciliation],
    upper_time_ms: i64,
) -> Result<(), MemoryStoreError> {
    if reconciliation.len() > MAX_ITEMS {
        return Err(MemoryStoreError::InvalidInput("external reconciliation"));
    }
    let mut handles = BTreeSet::new();
    for item in reconciliation {
        validate_text(&item.handle, "external handle")?;
        if item.observed_at_ms < 0
            || item.observed_at_ms > upper_time_ms
            || !handles.insert(item.handle.as_str())
        {
            return Err(MemoryStoreError::InvalidInput("external reconciliation"));
        }
    }
    Ok(())
}

fn validate_text(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > MAX_TEXT_BYTES
        || value.contains('\0')
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn validate_key(value: &str, name: &'static str) -> Result<(), MemoryStoreError> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-/".contains(&byte)
        })
    {
        return Err(MemoryStoreError::InvalidInput(name));
    }
    Ok(())
}

fn verify_reconciliation_evidence(
    reconciliation: &[ExternalHandleReconciliation],
    evidence_store: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    for item in reconciliation {
        evidence_store.verify(item.evidence_sha256)?;
    }
    Ok(())
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > 4 * 1024 * 1024 {
        return Err(MemoryStoreError::InvalidInput("worker record size"));
    }
    Ok(json)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, MemoryStoreError> {
    Ok(Sha256Digest::hash(checked_json(value)?.as_bytes()))
}

fn worker_registration(
    draft: &WorkerRegistrationDraft,
) -> Result<WorkerRegistration, MemoryStoreError> {
    let mut record = WorkerRegistration {
        worker_id: draft.worker_id,
        controller_instance: draft.controller_instance.clone(),
        executable_sha256: draft.executable_sha256,
        host_boot_sha256: draft.host_boot_sha256,
        registered_at_ms: draft.registered_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    record.integrity_sha256 = digest_worker_registration(&record)?;
    Ok(record)
}

fn digest_worker_registration(
    record: &WorkerRegistration,
) -> Result<Sha256Digest, MemoryStoreError> {
    digest_json(&(
        record.worker_id,
        &record.controller_instance,
        record.executable_sha256,
        record.host_boot_sha256,
        record.registered_at_ms,
    ))
}

#[allow(clippy::too_many_arguments)] // This constructs the exact durable event schema.
fn build_worker_lease_event(
    event_id: EventId,
    event_kind: WorkerLeaseEventKind,
    prior_lease_id: Option<WorkerLeaseId>,
    task_id: TaskId,
    lane: WorkerLane,
    lease_id: WorkerLeaseId,
    worker_id: WorkerId,
    generation: u64,
    prior_status: Option<WorkerLeaseStatus>,
    status: WorkerLeaseStatus,
    plan_id: PlanId,
    plan_revision: u64,
    plan_integrity_sha256: Sha256Digest,
    acquired_at_ms: i64,
    occurred_at_ms: i64,
    expires_at_ms: i64,
    hard_deadline_at_ms: i64,
    transition_count: u64,
    checkpoint_id: Option<CheckpointId>,
    checkpoint_sha256: Option<Sha256Digest>,
    reconciliation: Vec<ExternalHandleReconciliation>,
    rationale: &str,
) -> Result<WorkerLeaseEvent, MemoryStoreError> {
    let mut event = WorkerLeaseEvent {
        event_id,
        event_kind,
        prior_lease_id,
        task_id,
        lane,
        lease_id,
        worker_id,
        generation,
        prior_status,
        status,
        plan_id,
        plan_revision,
        plan_integrity_sha256,
        acquired_at_ms,
        occurred_at_ms,
        expires_at_ms,
        hard_deadline_at_ms,
        transition_count,
        checkpoint_id,
        checkpoint_sha256,
        reconciliation,
        rationale: rationale.into(),
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    event.integrity_sha256 = digest_worker_lease_event(&event)?;
    Ok(event)
}

fn digest_worker_lease_event(event: &WorkerLeaseEvent) -> Result<Sha256Digest, MemoryStoreError> {
    let mut canonical = event.clone();
    canonical.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    digest_json(&canonical)
}

fn worker_head_from_event(event: &WorkerLeaseEvent) -> Result<WorkerLeaseHead, MemoryStoreError> {
    let mut head = WorkerLeaseHead {
        task_id: event.task_id,
        lane: event.lane,
        lease_id: event.lease_id,
        worker_id: event.worker_id,
        generation: event.generation,
        status: event.status,
        plan_id: event.plan_id,
        plan_revision: event.plan_revision,
        plan_integrity_sha256: event.plan_integrity_sha256,
        acquired_at_ms: event.acquired_at_ms,
        last_heartbeat_at_ms: event.occurred_at_ms,
        expires_at_ms: event.expires_at_ms,
        hard_deadline_at_ms: event.hard_deadline_at_ms,
        transition_count: event.transition_count,
        last_event_id: event.event_id,
        last_checkpoint_id: event.checkpoint_id,
        last_checkpoint_sha256: event.checkpoint_sha256,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    head.integrity_sha256 = digest_worker_lease_head(&head)?;
    Ok(head)
}

fn digest_worker_lease_head(head: &WorkerLeaseHead) -> Result<Sha256Digest, MemoryStoreError> {
    let mut canonical = head.clone();
    canonical.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    digest_json(&canonical)
}

impl MemoryStore {
    /// Renew one live lease without claiming that durable progress changed.
    /// A checkpoint is a separate transition with its own digest.
    ///
    /// # Errors
    ///
    /// Rejects stale ownership/generation/count, late or excessive renewal,
    /// changed replay, and integrity/storage failure.
    pub fn renew_worker_lease(
        &mut self,
        request: &WorkerLeaseRenewal,
    ) -> Result<WorkerLeaseReceipt, MemoryStoreError> {
        validate_lease_renewal(request)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(event) = load_worker_lease_event_optional(&transaction, request.event_id)? {
            if !renewal_event_matches(&event, request) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(WorkerLeaseReceipt {
                head: worker_head_from_event(&event)?,
                event,
                expiry_event: None,
            });
        }
        let prior = require_owned_active_lease(
            &transaction,
            request.task_id,
            request.lane,
            request.lease_id,
            request.worker_id,
            request.generation,
            request.expected_transition_count,
        )?;
        verify_head_plan_is_current(&transaction, &prior)?;
        if request.occurred_at_ms < prior.last_heartbeat_at_ms
            || request.occurred_at_ms >= prior.expires_at_ms
            || request.expires_at_ms <= prior.expires_at_ms
            || request.expires_at_ms > prior.hard_deadline_at_ms
            || request.expires_at_ms - request.occurred_at_ms > MAX_LEASE_DURATION_MS
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let event = build_worker_lease_event(
            request.event_id,
            WorkerLeaseEventKind::Renewed,
            Some(prior.lease_id),
            prior.task_id,
            prior.lane,
            prior.lease_id,
            prior.worker_id,
            prior.generation,
            Some(prior.status),
            WorkerLeaseStatus::Active,
            prior.plan_id,
            prior.plan_revision,
            prior.plan_integrity_sha256,
            prior.acquired_at_ms,
            request.occurred_at_ms,
            request.expires_at_ms,
            prior.hard_deadline_at_ms,
            prior
                .transition_count
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("lease transition count"))?,
            prior.last_checkpoint_id,
            prior.last_checkpoint_sha256,
            Vec::new(),
            "worker heartbeat renewal",
        )?;
        insert_worker_lease_event(&transaction, &event)?;
        let head = worker_head_from_event(&event)?;
        replace_worker_lease_head(&transaction, &prior, &head)?;
        transaction.commit()?;
        Ok(WorkerLeaseReceipt {
            event,
            expiry_event: None,
            head,
        })
    }

    /// Release a live lease after reconciling every checkpointed external
    /// process/session handle.
    ///
    /// # Errors
    ///
    /// Rejects stale ownership, missing reconciliation, late release, changed
    /// replay, corrupt evidence, or integrity/storage failure.
    pub fn release_worker_lease(
        &mut self,
        request: &WorkerLeaseRelease,
        evidence_store: &EvidenceStore,
    ) -> Result<WorkerLeaseReceipt, MemoryStoreError> {
        validate_lease_release(request)?;
        verify_reconciliation_evidence(&request.reconciliation, evidence_store)?;
        if request
            .reconciliation
            .iter()
            .any(|item| item.outcome == ExternalHandleOutcome::Adopted)
        {
            return Err(MemoryStoreError::InvalidInput(
                "released lease cannot retain adopted handles",
            ));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(event) = load_worker_lease_event_optional(&transaction, request.event_id)? {
            if !release_event_matches(&event, request) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(WorkerLeaseReceipt {
                head: worker_head_from_event(&event)?,
                event,
                expiry_event: None,
            });
        }
        let prior = require_owned_active_lease(
            &transaction,
            request.task_id,
            request.lane,
            request.lease_id,
            request.worker_id,
            request.generation,
            request.expected_transition_count,
        )?;
        if request.occurred_at_ms < prior.last_heartbeat_at_ms
            || request.occurred_at_ms >= prior.expires_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        require_reconciled_checkpoint_handles(&transaction, &prior, &request.reconciliation)?;
        let event = build_worker_lease_event(
            request.event_id,
            WorkerLeaseEventKind::Released,
            Some(prior.lease_id),
            prior.task_id,
            prior.lane,
            prior.lease_id,
            prior.worker_id,
            prior.generation,
            Some(prior.status),
            WorkerLeaseStatus::Released,
            prior.plan_id,
            prior.plan_revision,
            prior.plan_integrity_sha256,
            prior.acquired_at_ms,
            request.occurred_at_ms,
            prior.expires_at_ms,
            prior.hard_deadline_at_ms,
            prior
                .transition_count
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("lease transition count"))?,
            prior.last_checkpoint_id,
            prior.last_checkpoint_sha256,
            request.reconciliation.clone(),
            &request.rationale,
        )?;
        insert_worker_lease_event(&transaction, &event)?;
        let head = worker_head_from_event(&event)?;
        replace_worker_lease_head(&transaction, &prior, &head)?;
        transaction.commit()?;
        Ok(WorkerLeaseReceipt {
            event,
            expiry_event: None,
            head,
        })
    }

    /// Commit an exact controller checkpoint and advance the lease heartbeat in
    /// one transaction.
    ///
    /// # Errors
    ///
    /// Rejects a stale lease/checkpoint/capsule/plan, invalid external handles
    /// or budgets, changed replay, expired ownership, and evidence, integrity,
    /// or storage failure.
    #[allow(clippy::too_many_lines)] // Capsule, checkpoint, event, and head are atomic.
    pub fn commit_worker_checkpoint(
        &mut self,
        request: &WorkerCheckpointCommit,
        evidence_store: &EvidenceStore,
    ) -> Result<WorkerCheckpointReceipt, MemoryStoreError> {
        validate_checkpoint_draft(request)?;
        let capsule_json: String = self
            .connection
            .query_row(
                "SELECT record_json FROM capsules WHERE capsule_id = ?1",
                [request.checkpoint.capsule_id.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(MemoryStoreError::NotFound)?;
        let capsule: CapsuleHead = serde_json::from_str(&capsule_json)?;
        let loaded_capsule = self.load_capsule(
            request.checkpoint.task_id,
            &capsule.scope,
            &capsule.task_state.workspace_revision,
            evidence_store,
        )?;
        if loaded_capsule.capsule_id != request.checkpoint.capsule_id
            || loaded_capsule.integrity_sha256 != request.checkpoint.capsule_integrity_sha256
            || loaded_capsule.task_state.active_plan_id != request.checkpoint.plan_id
            || loaded_capsule.task_state.plan_revision != request.checkpoint.plan_revision
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(checkpoint) =
            load_worker_checkpoint_optional(&transaction, request.checkpoint.checkpoint_id)?
        {
            if !checkpoint_matches_draft(&checkpoint, &request.checkpoint)
                || !checkpoint_event_matches(
                    &transaction,
                    request.event_id,
                    &checkpoint,
                    &request.checkpoint,
                )?
            {
                return Err(MemoryStoreError::StaleRevision);
            }
            let lease_event = load_worker_lease_event(&transaction, request.event_id)?;
            return Ok(WorkerCheckpointReceipt {
                lease_head: worker_head_from_event(&lease_event)?,
                checkpoint,
                lease_event,
            });
        }
        let prior = require_owned_active_lease(
            &transaction,
            request.checkpoint.task_id,
            request.checkpoint.lane,
            request.checkpoint.lease_id,
            request.checkpoint.worker_id,
            request.checkpoint.generation,
            request.checkpoint.expected_transition_count,
        )?;
        verify_head_plan_is_current(&transaction, &prior)?;
        if request.checkpoint.created_at_ms < prior.last_heartbeat_at_ms
            || request.checkpoint.created_at_ms >= prior.expires_at_ms
            || request.checkpoint.created_at_ms >= prior.hard_deadline_at_ms
            || prior.plan_id != request.checkpoint.plan_id
            || prior.plan_revision != request.checkpoint.plan_revision
            || prior.plan_integrity_sha256 != request.checkpoint.plan_integrity_sha256
            || prior.last_checkpoint_id != request.checkpoint.expected_previous_checkpoint_id
            || prior.last_checkpoint_sha256
                != request.checkpoint.expected_previous_checkpoint_sha256
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let pre_checkpoint_logical_state_sha256 = crate::store::logical_state_digest(&transaction)?;
        let checkpoint =
            worker_checkpoint(&request.checkpoint, pre_checkpoint_logical_state_sha256)?;
        insert_worker_checkpoint(&transaction, &checkpoint)?;
        let event = build_worker_lease_event(
            request.event_id,
            WorkerLeaseEventKind::Checkpointed,
            Some(prior.lease_id),
            prior.task_id,
            prior.lane,
            prior.lease_id,
            prior.worker_id,
            prior.generation,
            Some(prior.status),
            WorkerLeaseStatus::Active,
            prior.plan_id,
            prior.plan_revision,
            prior.plan_integrity_sha256,
            prior.acquired_at_ms,
            checkpoint.created_at_ms,
            prior.expires_at_ms,
            prior.hard_deadline_at_ms,
            prior
                .transition_count
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("lease transition count"))?,
            Some(checkpoint.checkpoint_id),
            Some(checkpoint.integrity_sha256),
            Vec::new(),
            "durable worker checkpoint",
        )?;
        insert_worker_lease_event(&transaction, &event)?;
        upsert_worker_checkpoint_head(&transaction, &checkpoint)?;
        let lease_head = worker_head_from_event(&event)?;
        replace_worker_lease_head(&transaction, &prior, &lease_head)?;
        transaction.commit()?;
        Ok(WorkerCheckpointReceipt {
            checkpoint,
            lease_event: event,
            lease_head,
        })
    }
}

impl MemoryStore {
    /// Read the existing integrity-checked worker registration without mutation.
    pub fn worker_registration(&self, worker_id: WorkerId) -> Result<WorkerRegistration, MemoryStoreError> {
        if !worker_id.is_v7() { return Err(MemoryStoreError::InvalidInput("worker ID")); }
        load_worker_registration(&self.connection, worker_id)
    }
}

#[path = "worker_handoff.rs"]
mod handoff;
pub use handoff::WorkerLeaseHandoff;
