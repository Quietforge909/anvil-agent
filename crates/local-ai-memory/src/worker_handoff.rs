//! Cooperative metadata-only transfer under the controller's existing exclusive Core lock.
//! This never starts/stops/adopts an OS process by PID. Native observers verify resources first.
use super::*;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLeaseHandoff {
    pub previous: WorkerLeaseHead,
    pub claim: WorkerLeaseClaim,
    pub checkpoint: WorkerCheckpointDraft,
}

impl MemoryStore {
    /// Atomically replace an unexpired controller episode, preserving verified running handles.
    /// The trusted controller must hold exclusive custody of this exact Core for the entire call.
    /// Ordinary claim/release intentionally cannot perform this transition.
    pub fn handoff_worker_lease(
        &mut self,
        request: &WorkerLeaseHandoff,
        evidence: &EvidenceStore,
    ) -> Result<WorkerCheckpointReceipt, MemoryStoreError> {
        let c = &request.claim;
        let d = &request.checkpoint;
        let old = &request.previous;
        validate_lease_claim(c)?;
        validate_checkpoint_draft(&WorkerCheckpointCommit {
            event_id: c.event_id,
            checkpoint: d.clone(),
        })?;
        verify_reconciliation_evidence(&c.reconciliation, evidence)?;
        if digest_worker_lease_head(old)? != old.integrity_sha256
            || c.expiry_event_id.is_some()
            || c.expected_generation != old.generation
            || c.task_id != old.task_id
            || c.lane != old.lane
            || c.lease_id == old.lease_id
            || c.worker_id == old.worker_id
            || old.status != WorkerLeaseStatus::Active
            || c.claimed_at_ms < old.last_heartbeat_at_ms
            || c.claimed_at_ms >= old.expires_at_ms
            || c.claimed_at_ms >= old.hard_deadline_at_ms
            || d.lease_id != c.lease_id
            || d.worker_id != c.worker_id
            || d.task_id != c.task_id
            || d.lane != c.lane
            || Some(d.generation) != old.generation.checked_add(1)
            || d.expected_transition_count != old.transition_count
            || d.created_at_ms != c.claimed_at_ms
            || d.plan_id != c.plan_id
            || d.plan_revision != c.plan_revision
            || d.plan_integrity_sha256 != c.plan_integrity_sha256
            || d.expected_previous_checkpoint_id.is_some()
            || d.expected_previous_checkpoint_sha256.is_some()
            || d.current_action_attempt_id.is_some()
            || c.reconciliation
                .iter()
                .any(|r| r.outcome == ExternalHandleOutcome::Quarantined)
            || !c
                .reconciliation
                .iter()
                .any(|r| r.outcome == ExternalHandleOutcome::Adopted)
        {
            return Err(MemoryStoreError::InvalidInput(
                "exact active worker handoff",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let historical = worker_head_from_event(&load_worker_lease_event(&tx, old.last_event_id)?)?;
        if historical != *old {
            return Err(MemoryStoreError::StaleRevision);
        }
        let source = load_worker_checkpoint_optional(
            &tx,
            old.last_checkpoint_id
                .ok_or(MemoryStoreError::StaleRevision)?,
        )?
        .ok_or(MemoryStoreError::StaleRevision)?;
        if Some(source.integrity_sha256) != old.last_checkpoint_sha256
            || d.capsule_id != source.capsule_id
            || d.capsule_integrity_sha256 != source.capsule_integrity_sha256
            || d.remaining_budgets != source.remaining_budgets
            || c.plan_id != old.plan_id
            || c.plan_revision != old.plan_revision
            || c.plan_integrity_sha256 != old.plan_integrity_sha256
            || d.open_external_handles
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                != adopted(&c.reconciliation)
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        require_reconciled_checkpoint_handles(&tx, old, &c.reconciliation)?;
        verify_settled_source_action(&tx, &source, old, c.claimed_at_ms, evidence)?;
        let prior_registration = load_worker_registration(&tx, old.worker_id)?;
        let registration = load_worker_registration(&tx, c.worker_id)?;
        if registration.host_boot_sha256 != prior_registration.host_boot_sha256
            || registration.controller_instance != prior_registration.controller_instance
        {
            return Err(MemoryStoreError::InvalidInput(
                "running handoff host/controller custody",
            ));
        }
        // Idempotent retry validates the full immutable event + checkpoint, not current-head ownership.
        if let Some(event) = load_worker_lease_event_optional(&tx, c.event_id)? {
            let checkpoint = load_worker_checkpoint_optional(&tx, d.checkpoint_id)?
                .ok_or(MemoryStoreError::IntegrityMismatch)?;
            let expected = handoff_event(request, &checkpoint)?;
            if event != expected || !checkpoint_matches_draft(&checkpoint, d) {
                return Err(MemoryStoreError::StaleRevision);
            }
            return Ok(WorkerCheckpointReceipt {
                checkpoint,
                lease_head: worker_head_from_event(&event)?,
                lease_event: event,
            });
        }
        if load_worker_lease_head_optional(&tx, old.task_id, old.lane)?.as_ref() != Some(old) {
            return Err(MemoryStoreError::StaleRevision);
        }
        verify_active_plan_pin(&tx, c)?;
        let checkpoint = worker_checkpoint(d, crate::store::logical_state_digest(&tx)?)?;
        insert_worker_checkpoint(&tx, &checkpoint)?;
        let event = handoff_event(request, &checkpoint)?;
        insert_worker_lease_event(&tx, &event)?;
        upsert_worker_checkpoint_head(&tx, &checkpoint)?;
        let head = worker_head_from_event(&event)?;
        replace_worker_lease_head(&tx, old, &head)?;
        #[cfg(test)]
        if FAIL_BEFORE_COMMIT.with(|v| v.replace(false)) {
            return Err(MemoryStoreError::InvalidInput(
                "synthetic handoff precommit interruption",
            ));
        }
        tx.commit()?;
        Ok(WorkerCheckpointReceipt {
            checkpoint,
            lease_event: event,
            lease_head: head,
        })
    }
}
fn adopted(reports: &[ExternalHandleReconciliation]) -> BTreeSet<String> {
    reports
        .iter()
        .filter(|r| r.outcome == ExternalHandleOutcome::Adopted)
        .map(|r| r.handle.clone())
        .collect()
}
fn handoff_event(
    r: &WorkerLeaseHandoff,
    cp: &WorkerCheckpoint,
) -> Result<WorkerLeaseEvent, MemoryStoreError> {
    let c = &r.claim;
    let p = &r.previous;
    build_worker_lease_event(
        c.event_id,
        WorkerLeaseEventKind::HandedOff,
        Some(p.lease_id),
        c.task_id,
        c.lane,
        c.lease_id,
        c.worker_id,
        cp.generation,
        Some(WorkerLeaseStatus::Active),
        WorkerLeaseStatus::Active,
        c.plan_id,
        c.plan_revision,
        c.plan_integrity_sha256,
        c.claimed_at_ms,
        c.claimed_at_ms,
        c.expires_at_ms,
        c.hard_deadline_at_ms,
        p.transition_count
            .checked_add(1)
            .ok_or(MemoryStoreError::InvalidInput("transition overflow"))?,
        Some(cp.checkpoint_id),
        Some(cp.integrity_sha256),
        c.reconciliation.clone(),
        "atomic cooperative controller resource handoff",
    )
}
pub(super) fn audit_handoff(
    p: &WorkerLeaseEvent,
    e: &WorkerLeaseEvent,
    cps: &BTreeMap<CheckpointId, WorkerCheckpoint>,
) -> Result<(), MemoryStoreError> {
    let source = cps
        .get(&p.checkpoint_id.ok_or(MemoryStoreError::IntegrityMismatch)?)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    let cp = cps
        .get(&e.checkpoint_id.ok_or(MemoryStoreError::IntegrityMismatch)?)
        .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if p.status != WorkerLeaseStatus::Active
        || e.status != WorkerLeaseStatus::Active
        || e.occurred_at_ms >= p.expires_at_ms
        || e.occurred_at_ms >= p.hard_deadline_at_ms
        || e.lease_id == p.lease_id
        || e.worker_id == p.worker_id
        || e.generation != p.generation + 1
        || e.prior_lease_id != Some(p.lease_id)
        || e.prior_status != Some(p.status)
        || e.acquired_at_ms != e.occurred_at_ms
        || Some(source.integrity_sha256) != p.checkpoint_sha256
        || Some(cp.integrity_sha256) != e.checkpoint_sha256
        || cp.previous_checkpoint_id.is_some()
        || cp.current_action_attempt_id.is_some()
        || cp.capsule_id != source.capsule_id
        || cp.capsule_integrity_sha256 != source.capsule_integrity_sha256
        || cp.remaining_budgets != source.remaining_budgets
        || e.plan_id != p.plan_id
        || e.plan_revision != p.plan_revision
        || e.plan_integrity_sha256 != p.plan_integrity_sha256
        || reconciliation_handles(&e.reconciliation) != checkpoint_handles(cps, p)?
        || adopted(&e.reconciliation).is_empty()
        || adopted(&e.reconciliation) != cp.open_external_handles.iter().cloned().collect()
        || e.reconciliation
            .iter()
            .any(|r| r.outcome == ExternalHandleOutcome::Quarantined)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(())
}
#[cfg(test)]
thread_local! {static FAIL_BEFORE_COMMIT:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}

/// A completed tool call and the lifetime of its external handles are separate.
/// Its old action pointer may be cleared only after exact retained result proof.
pub(super) fn verify_settled_source_action(
    connection: &Connection,
    source: &WorkerCheckpoint,
    old: &WorkerLeaseHead,
    at: i64,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(id) = source.current_action_attempt_id else {
        return Ok(());
    };
    let action = crate::attempt::load_action_attempt(connection, id)?;
    let head = crate::attempt::load_action_attempt_head(connection, id)?;
    let event = crate::attempt::load_action_attempt_event(connection, head.last_event_id)?;
    let recorded_result = if head.state==crate::ActionAttemptState::Observed {
        if let Some(result)=head.result_sha256 {
            let pin=evidence.verify(result)?;
            let value:serde_json::Value=serde_json::from_slice(&evidence.read_verified(result,pin.bytes,16*1024*1024)?)?;
            completed_source_observation(&action.controller_action_id.to_string(),&value)
        } else {false}
    } else {false};
    if action.task_id != old.task_id
        || action.lane != old.lane
        || action.worker_id != old.worker_id
        || action.lease_id != old.lease_id
        || action.lease_generation != old.generation
        || action.plan_id != old.plan_id
        || action.plan_revision != old.plan_revision
        || action.plan_integrity_sha256 != old.plan_integrity_sha256
        || !(recorded_result || matches!(
            head.state,
            crate::ActionAttemptState::Settled
                | crate::ActionAttemptState::Failed
                | crate::ActionAttemptState::Cancelled
                | crate::ActionAttemptState::TimedOut
        ))
        || head.updated_at_ms > at
        || event.attempt_id != id
        || event.state != head.state
        || event.event_count != head.event_count
        || event.occurred_at_ms != head.updated_at_ms
        || event.result_sha256 != head.result_sha256
        || event.evidence_sha256 != head.last_evidence_sha256
    {
        return Err(MemoryStoreError::InvalidInput(
            "source tool action requires exact terminal reconciliation before running handoff",
        ));
    }
    let pinned = load_worker_checkpoint_optional(
        connection,
        action
            .checkpoint_id
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?
    .ok_or(MemoryStoreError::IntegrityMismatch)?;
    if Some(pinned.integrity_sha256) != action.checkpoint_sha256
        || pinned.task_id != old.task_id
        || pinned.lease_id != old.lease_id
        || pinned.worker_id != old.worker_id
        || pinned.generation != old.generation
        || pinned.current_action_attempt_id != Some(id)
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    evidence.verify(
        head.last_evidence_sha256
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?;
    if let Some(result) = head.result_sha256 {
        evidence.verify(result)?;
    }
    Ok(())
}

// Manual monitoring retains successful observations without a separate verdict.
// External handles are reconciled independently before the handoff.
fn completed_source_observation(action: &str, value: &serde_json::Value) -> bool {
    value["action_id"].as_str() == Some(action)
        && value["status"] == "passed"
        && value["summary"].is_string()
        && value.get("output").is_some_and(|output| !output.is_null())
}
#[cfg(test)]
mod observed_action_handoff_tests {
    use super::*;
    #[test]
    fn accepts_a_completed_action_alongside_an_unrelated_running_handle() {
        let result=serde_json::json!({"action_id":"navigate-call","status":"passed","summary":"Navigated","output":{"browser_session_id":"browser","sequence":2}});
        assert!(completed_source_observation("navigate-call",&result));
        assert!(!completed_source_observation("different-call",&result));
        let mut failed=result.clone();failed["status"]=serde_json::json!("failed");
        assert!(!completed_source_observation("navigate-call",&failed));
        let mut incomplete=result;incomplete["output"]=serde_json::Value::Null;
        assert!(!completed_source_observation("navigate-call",&incomplete));
    }
}
