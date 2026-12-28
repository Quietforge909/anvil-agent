use crate::{MemoryStore, MemoryStoreError, WorkerLane};
use local_ai_core::{EventId, Sha256Digest};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_CONSECUTIVE_SAMPLES: u16 = 1_000;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureClass {
    Healthy,
    Degraded,
    Pause,
    HardStop,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureState {
    Healthy,
    Degraded,
    BackgroundPaused,
    Recovering,
    HardStopped,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureDispatchReason {
    NotConfigured,
    Healthy,
    Degraded,
    ForegroundReserved,
    BackgroundPaused,
    Recovering,
    HardStopped,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressurePolicy {
    pub degraded_memory_available_bytes: u64,
    pub pause_memory_available_bytes: u64,
    pub degraded_some_avg10_ppm: u64,
    pub pause_some_avg10_ppm: u64,
    pub pause_full_avg10_ppm: u64,
    pub consecutive_degraded_to_pause: u16,
    pub consecutive_healthy_to_resume: u16,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressureCounters {
    pub memory_some_avg10_ppm: u64,
    pub memory_full_avg10_ppm: u64,
    pub io_some_avg10_ppm: u64,
    pub io_full_avg10_ppm: u64,
    pub cpu_some_avg10_ppm: u64,
    pub memory_events_low: u64,
    pub memory_events_high: u64,
    pub memory_events_max: u64,
    pub memory_events_oom: u64,
    pub memory_events_oom_kill: u64,
    pub memory_events_oom_group_kill: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
// Retain each independent fail-closed signal instead of collapsing evidence into one status.
#[allow(clippy::struct_excessive_bools)]
pub struct PressureObservationDraft {
    pub observation_id: EventId,
    pub event_id: EventId,
    pub monitor_identity_sha256: Sha256Digest,
    pub cgroup_identity_sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub policy: PressurePolicy,
    pub observed_at_ms: i64,
    pub memory_available_bytes: u64,
    pub counters: PressureCounters,
    pub sensors_complete: bool,
    pub evidence_sink_healthy: bool,
    pub runtime_identity_valid: bool,
    pub isolation_valid: bool,
    pub authorization_valid: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
// The admitted record preserves the exact safety inputs used for classification.
#[allow(clippy::struct_excessive_bools)]
pub struct PressureObservation {
    pub observation_id: EventId,
    pub event_id: EventId,
    pub monitor_identity_sha256: Sha256Digest,
    pub cgroup_identity_sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
    pub policy: PressurePolicy,
    pub policy_sha256: Sha256Digest,
    pub observed_at_ms: i64,
    pub memory_available_bytes: u64,
    pub counters: PressureCounters,
    pub sensors_complete: bool,
    pub evidence_sink_healthy: bool,
    pub runtime_identity_valid: bool,
    pub isolation_valid: bool,
    pub authorization_valid: bool,
    pub classification: PressureClass,
    pub reason: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressureTransition {
    pub event_id: EventId,
    pub observation_id: EventId,
    pub prior_state: Option<PressureState>,
    pub state: PressureState,
    pub consecutive_degraded: u16,
    pub consecutive_healthy: u16,
    pub occurred_at_ms: i64,
    pub reason: String,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressureReceipt {
    pub observation: PressureObservation,
    pub transition: PressureTransition,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PressureDispatchDecision {
    pub permitted: bool,
    pub reason: PressureDispatchReason,
    pub state: Option<PressureState>,
    pub last_observation_id: Option<EventId>,
    pub updated_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PressureIntegrityCounts {
    pub observations: usize,
    pub events: usize,
    pub heads: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PressureHead {
    state: PressureState,
    consecutive_degraded: u16,
    consecutive_healthy: u16,
    monitor_identity_sha256: Sha256Digest,
    cgroup_identity_sha256: Sha256Digest,
    policy_sha256: Sha256Digest,
    counters: PressureCounters,
    last_observation_id: EventId,
    last_event_id: EventId,
    updated_at_ms: i64,
    integrity_sha256: Sha256Digest,
}

impl PressurePolicy {
    fn validate(&self) -> Result<(), MemoryStoreError> {
        if self.pause_memory_available_bytes == 0
            || self.pause_memory_available_bytes >= self.degraded_memory_available_bytes
            || self.degraded_some_avg10_ppm == 0
            || self.degraded_some_avg10_ppm >= self.pause_some_avg10_ppm
            || self.pause_some_avg10_ppm > 1_000_000
            || self.pause_full_avg10_ppm == 0
            || self.pause_full_avg10_ppm > 1_000_000
            || self.consecutive_degraded_to_pause == 0
            || self.consecutive_degraded_to_pause > MAX_CONSECUTIVE_SAMPLES
            || self.consecutive_healthy_to_resume == 0
            || self.consecutive_healthy_to_resume > MAX_CONSECUTIVE_SAMPLES
        {
            return Err(MemoryStoreError::InvalidInput("resource pressure policy"));
        }
        Ok(())
    }

    fn digest(&self) -> Result<Sha256Digest, MemoryStoreError> {
        Ok(Sha256Digest::hash(checked_json(self)?.as_bytes()))
    }
}

impl MemoryStore {
    /// Atomically retain one exact pressure sample and advance hysteresis state.
    pub fn observe_resource_pressure(
        &mut self,
        draft: &PressureObservationDraft,
        evidence: &EvidenceStore,
    ) -> Result<PressureReceipt, MemoryStoreError> {
        validate_draft(draft)?;
        evidence.verify(draft.evidence_sha256)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(observation) = load_observation_optional(&transaction, draft.observation_id)? {
            let transition = load_transition_by_observation(&transaction, draft.observation_id)?;
            if observation_matches_draft(&observation, draft)? {
                return Ok(PressureReceipt {
                    observation,
                    transition,
                });
            }
            return Err(MemoryStoreError::StaleRevision);
        }
        let prior = load_head_optional(&transaction)?;
        if let Some(prior) = prior.as_ref()
            && draft.observed_at_ms <= prior.updated_at_ms
        {
            return Err(MemoryStoreError::StaleRevision);
        }
        let policy_sha256 = draft.policy.digest()?;
        let (classification, reason) = classify(draft, prior.as_ref(), policy_sha256);
        let mut observation = PressureObservation {
            observation_id: draft.observation_id,
            event_id: draft.event_id,
            monitor_identity_sha256: draft.monitor_identity_sha256,
            cgroup_identity_sha256: draft.cgroup_identity_sha256,
            evidence_sha256: draft.evidence_sha256,
            policy: draft.policy.clone(),
            policy_sha256,
            observed_at_ms: draft.observed_at_ms,
            memory_available_bytes: draft.memory_available_bytes,
            counters: draft.counters,
            sensors_complete: draft.sensors_complete,
            evidence_sink_healthy: draft.evidence_sink_healthy,
            runtime_identity_valid: draft.runtime_identity_valid,
            isolation_valid: draft.isolation_valid,
            authorization_valid: draft.authorization_valid,
            classification,
            reason: reason.clone(),
            integrity_sha256: zero_digest(),
        };
        observation.integrity_sha256 = digest_record(&observation)?;
        let (state, degraded, healthy) = next_state(prior.as_ref(), classification, &draft.policy)?;
        let mut transition = PressureTransition {
            event_id: draft.event_id,
            observation_id: draft.observation_id,
            prior_state: prior.as_ref().map(|value| value.state),
            state,
            consecutive_degraded: degraded,
            consecutive_healthy: healthy,
            occurred_at_ms: draft.observed_at_ms,
            reason,
            integrity_sha256: zero_digest(),
        };
        transition.integrity_sha256 = digest_record(&transition)?;
        let mut head = PressureHead {
            state,
            consecutive_degraded: degraded,
            consecutive_healthy: healthy,
            monitor_identity_sha256: draft.monitor_identity_sha256,
            cgroup_identity_sha256: draft.cgroup_identity_sha256,
            policy_sha256,
            counters: draft.counters,
            last_observation_id: draft.observation_id,
            last_event_id: draft.event_id,
            updated_at_ms: draft.observed_at_ms,
            integrity_sha256: zero_digest(),
        };
        head.integrity_sha256 = digest_record(&head)?;
        insert_observation(&transaction, &observation)?;
        insert_transition(&transaction, &transition)?;
        replace_head(&transaction, prior.as_ref(), &head)?;
        transaction.commit()?;
        Ok(PressureReceipt {
            observation,
            transition,
        })
    }

    /// Return the current restart-safe dispatch decision for one lane.
    pub fn resource_pressure_dispatch(
        &self,
        lane: WorkerLane,
    ) -> Result<PressureDispatchDecision, MemoryStoreError> {
        dispatch_decision(&self.connection, lane)
    }
}

pub(crate) fn ensure_dispatch_allowed(
    connection: &Connection,
    lane: WorkerLane,
) -> Result<(), MemoryStoreError> {
    if dispatch_decision(connection, lane)?.permitted {
        Ok(())
    } else {
        Err(MemoryStoreError::ResourceDispatchBlocked)
    }
}

#[allow(clippy::too_many_lines)] // Keep the append-only chain reconstruction explicit.
pub(crate) fn audit_pressure(
    store: &MemoryStore,
    evidence: &EvidenceStore,
) -> Result<PressureIntegrityCounts, MemoryStoreError> {
    let connection = &store.connection;
    let mut observations = BTreeMap::new();
    let mut statement = connection.prepare(
        "SELECT observation_id, event_id, observed_at_ms, evidence_sha256,
                monitor_identity_sha256, cgroup_identity_sha256, policy_sha256,
                classification, record_json, integrity_sha256
         FROM resource_pressure_observations ORDER BY observation_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let observation_id = parse_event_id(&row.get::<_, String>(0)?, "pressure observation ID")?;
        let event_id = parse_event_id(&row.get::<_, String>(1)?, "pressure event ID")?;
        let observed_at_ms = row.get::<_, i64>(2)?;
        let evidence_sha256 = decode_digest(&row.get::<_, Vec<u8>>(3)?)?;
        let monitor_identity_sha256 = decode_digest(&row.get::<_, Vec<u8>>(4)?)?;
        let cgroup_identity_sha256 = decode_digest(&row.get::<_, Vec<u8>>(5)?)?;
        let policy_sha256 = decode_digest(&row.get::<_, Vec<u8>>(6)?)?;
        let classification = decode_class(&row.get::<_, String>(7)?)?;
        let json = row.get::<_, String>(8)?;
        let digest = row.get::<_, Vec<u8>>(9)?;
        let observation: PressureObservation =
            decode_record(&json, &digest, |value: &PressureObservation| {
                value.observation_id == observation_id
            })?;
        if observation.event_id != event_id
            || observation.observed_at_ms != observed_at_ms
            || observation.evidence_sha256 != evidence_sha256
            || observation.monitor_identity_sha256 != monitor_identity_sha256
            || observation.cgroup_identity_sha256 != cgroup_identity_sha256
            || observation.policy_sha256 != policy_sha256
            || observation.classification != classification
            || observation.policy.digest()? != policy_sha256
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let draft = draft_from_observation(&observation);
        validate_draft(&draft)?;
        evidence.verify(observation.evidence_sha256)?;
        if observations.insert(observation_id, observation).is_some() {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
    }
    drop(rows);
    drop(statement);

    let observation_count = observations.len();
    let mut event_count = 0_usize;
    let mut expected_head: Option<PressureHead> = None;
    let mut statement = connection.prepare(
        "SELECT event_id, observation_id, prior_state, state,
                consecutive_degraded, consecutive_healthy, occurred_at_ms,
                record_json, integrity_sha256
         FROM resource_pressure_events ORDER BY event_seq",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let event_id = parse_event_id(&row.get::<_, String>(0)?, "pressure event ID")?;
        let observation_id = parse_event_id(&row.get::<_, String>(1)?, "pressure observation ID")?;
        let prior_state = row
            .get::<_, Option<String>>(2)?
            .as_deref()
            .map(decode_state)
            .transpose()?;
        let state = decode_state(&row.get::<_, String>(3)?)?;
        let consecutive_degraded = u16::try_from(row.get::<_, i64>(4)?)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("pressure count"))?;
        let consecutive_healthy = u16::try_from(row.get::<_, i64>(5)?)
            .map_err(|_| MemoryStoreError::InvalidStoredValue("pressure count"))?;
        let occurred_at_ms = row.get::<_, i64>(6)?;
        let json = row.get::<_, String>(7)?;
        let digest = row.get::<_, Vec<u8>>(8)?;
        let transition: PressureTransition =
            decode_record(&json, &digest, |value: &PressureTransition| {
                value.event_id == event_id
            })?;
        if transition.observation_id != observation_id
            || transition.prior_state != prior_state
            || transition.state != state
            || transition.consecutive_degraded != consecutive_degraded
            || transition.consecutive_healthy != consecutive_healthy
            || transition.occurred_at_ms != occurred_at_ms
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let observation = observations
            .remove(&observation_id)
            .ok_or(MemoryStoreError::IntegrityMismatch)?;
        if observation.event_id != event_id
            || observation.observed_at_ms != occurred_at_ms
            || expected_head
                .as_ref()
                .is_some_and(|head| occurred_at_ms <= head.updated_at_ms)
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let expected_prior_state = expected_head.as_ref().map(|head| head.state);
        let (classification, reason) = classify(
            &draft_from_observation(&observation),
            expected_head.as_ref(),
            observation.policy_sha256,
        );
        let (expected_state, expected_degraded, expected_healthy) =
            next_state(expected_head.as_ref(), classification, &observation.policy)?;
        if observation.classification != classification
            || observation.reason != reason
            || transition.prior_state != expected_prior_state
            || transition.state != expected_state
            || transition.consecutive_degraded != expected_degraded
            || transition.consecutive_healthy != expected_healthy
            || transition.reason != reason
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let mut head = PressureHead {
            state: expected_state,
            consecutive_degraded: expected_degraded,
            consecutive_healthy: expected_healthy,
            monitor_identity_sha256: observation.monitor_identity_sha256,
            cgroup_identity_sha256: observation.cgroup_identity_sha256,
            policy_sha256: observation.policy_sha256,
            counters: observation.counters,
            last_observation_id: observation.observation_id,
            last_event_id: transition.event_id,
            updated_at_ms: observation.observed_at_ms,
            integrity_sha256: zero_digest(),
        };
        head.integrity_sha256 = digest_record(&head)?;
        expected_head = Some(head);
        event_count += 1;
    }
    if !observations.is_empty() || event_count != observation_count {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let observed_head = load_head_optional(connection)?;
    if observed_head != expected_head {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(PressureIntegrityCounts {
        observations: observation_count,
        events: event_count,
        heads: usize::from(observed_head.is_some()),
    })
}

fn draft_from_observation(observation: &PressureObservation) -> PressureObservationDraft {
    PressureObservationDraft {
        observation_id: observation.observation_id,
        event_id: observation.event_id,
        monitor_identity_sha256: observation.monitor_identity_sha256,
        cgroup_identity_sha256: observation.cgroup_identity_sha256,
        evidence_sha256: observation.evidence_sha256,
        policy: observation.policy.clone(),
        observed_at_ms: observation.observed_at_ms,
        memory_available_bytes: observation.memory_available_bytes,
        counters: observation.counters,
        sensors_complete: observation.sensors_complete,
        evidence_sink_healthy: observation.evidence_sink_healthy,
        runtime_identity_valid: observation.runtime_identity_valid,
        isolation_valid: observation.isolation_valid,
        authorization_valid: observation.authorization_valid,
    }
}

fn dispatch_decision(
    connection: &Connection,
    lane: WorkerLane,
) -> Result<PressureDispatchDecision, MemoryStoreError> {
    let Some(head) = load_head_optional(connection)? else {
        return Ok(PressureDispatchDecision {
            permitted: true,
            reason: PressureDispatchReason::NotConfigured,
            state: None,
            last_observation_id: None,
            updated_at_ms: None,
        });
    };
    let (permitted, reason) = match (head.state, lane) {
        (PressureState::HardStopped, _) => (false, PressureDispatchReason::HardStopped),
        (PressureState::Healthy, _) => (true, PressureDispatchReason::Healthy),
        (PressureState::Degraded, _) => (true, PressureDispatchReason::Degraded),
        (PressureState::BackgroundPaused | PressureState::Recovering, WorkerLane::Foreground) => {
            (true, PressureDispatchReason::ForegroundReserved)
        }
        (PressureState::BackgroundPaused, WorkerLane::Background) => {
            (false, PressureDispatchReason::BackgroundPaused)
        }
        (PressureState::Recovering, WorkerLane::Background) => {
            (false, PressureDispatchReason::Recovering)
        }
    };
    Ok(PressureDispatchDecision {
        permitted,
        reason,
        state: Some(head.state),
        last_observation_id: Some(head.last_observation_id),
        updated_at_ms: Some(head.updated_at_ms),
    })
}

fn validate_draft(draft: &PressureObservationDraft) -> Result<(), MemoryStoreError> {
    draft.policy.validate()?;
    if !draft.observation_id.is_v7()
        || !draft.event_id.is_v7()
        || draft.observation_id == draft.event_id
        || draft.observed_at_ms < 0
        || draft.monitor_identity_sha256 == zero_digest()
        || draft.cgroup_identity_sha256 == zero_digest()
        || draft.evidence_sha256 == zero_digest()
        || draft.memory_available_bytes == 0
        || max_pressure(&draft.counters) > 1_000_000
    {
        return Err(MemoryStoreError::InvalidInput(
            "resource pressure observation",
        ));
    }
    Ok(())
}

fn max_pressure(counters: &PressureCounters) -> u64 {
    [
        counters.memory_some_avg10_ppm,
        counters.memory_full_avg10_ppm,
        counters.io_some_avg10_ppm,
        counters.io_full_avg10_ppm,
        counters.cpu_some_avg10_ppm,
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
}

fn classify(
    draft: &PressureObservationDraft,
    prior: Option<&PressureHead>,
    policy_sha256: Sha256Digest,
) -> (PressureClass, String) {
    let hard_reason = if !draft.sensors_complete {
        Some("required sensor evidence is incomplete")
    } else if !draft.evidence_sink_healthy {
        Some("evidence sink is unhealthy")
    } else if !draft.runtime_identity_valid {
        Some("runtime identity is invalid")
    } else if !draft.isolation_valid {
        Some("runtime isolation is invalid")
    } else if !draft.authorization_valid {
        Some("runtime authorization is invalid")
    } else if let Some(prior) = prior {
        if prior.monitor_identity_sha256 != draft.monitor_identity_sha256 {
            Some("monitor identity changed")
        } else if prior.cgroup_identity_sha256 != draft.cgroup_identity_sha256 {
            Some("cgroup identity changed")
        } else if prior.policy_sha256 != policy_sha256 {
            Some("pressure policy identity changed")
        } else if counters_regressed(&prior.counters, &draft.counters) {
            Some("monotonic cgroup memory counters regressed")
        } else if oom_advanced(&prior.counters, &draft.counters) {
            Some("cgroup OOM counter advanced")
        } else {
            None
        }
    } else if draft.counters.memory_events_oom != 0
        || draft.counters.memory_events_oom_kill != 0
        || draft.counters.memory_events_oom_group_kill != 0
    {
        Some("initial cgroup OOM counters are nonzero")
    } else {
        None
    };
    if let Some(reason) = hard_reason {
        return (PressureClass::HardStop, reason.into());
    }
    if let Some(prior) = prior {
        if draft.counters.memory_events_max > prior.counters.memory_events_max {
            return (
                PressureClass::Pause,
                "cgroup memory.max counter advanced".into(),
            );
        }
        if draft.counters.memory_events_high > prior.counters.memory_events_high {
            return (
                PressureClass::Pause,
                "cgroup memory.high counter advanced".into(),
            );
        }
    }
    let some = draft
        .counters
        .memory_some_avg10_ppm
        .max(draft.counters.io_some_avg10_ppm)
        .max(draft.counters.cpu_some_avg10_ppm);
    let full = draft
        .counters
        .memory_full_avg10_ppm
        .max(draft.counters.io_full_avg10_ppm);
    if draft.memory_available_bytes <= draft.policy.pause_memory_available_bytes
        || some >= draft.policy.pause_some_avg10_ppm
        || full >= draft.policy.pause_full_avg10_ppm
    {
        return (PressureClass::Pause, "pause threshold reached".into());
    }
    if draft.memory_available_bytes <= draft.policy.degraded_memory_available_bytes
        || some >= draft.policy.degraded_some_avg10_ppm
    {
        return (PressureClass::Degraded, "degraded threshold reached".into());
    }
    (
        PressureClass::Healthy,
        "all pressure floors recovered".into(),
    )
}

fn next_state(
    prior: Option<&PressureHead>,
    class: PressureClass,
    policy: &PressurePolicy,
) -> Result<(PressureState, u16, u16), MemoryStoreError> {
    if prior.is_some_and(|value| value.state == PressureState::HardStopped)
        || class == PressureClass::HardStop
    {
        return Ok((PressureState::HardStopped, 0, 0));
    }
    let prior_state = prior.map_or(PressureState::Healthy, |value| value.state);
    let prior_degraded = prior.map_or(0, |value| value.consecutive_degraded);
    let prior_healthy = prior.map_or(0, |value| value.consecutive_healthy);
    match class {
        PressureClass::Pause => Ok((PressureState::BackgroundPaused, 0, 0)),
        PressureClass::Degraded => {
            let degraded = prior_degraded
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("pressure sample counter"))?;
            if degraded >= policy.consecutive_degraded_to_pause {
                Ok((PressureState::BackgroundPaused, degraded, 0))
            } else {
                Ok((PressureState::Degraded, degraded, 0))
            }
        }
        PressureClass::Healthy
            if matches!(
                prior_state,
                PressureState::BackgroundPaused | PressureState::Recovering
            ) =>
        {
            let healthy = prior_healthy
                .checked_add(1)
                .ok_or(MemoryStoreError::InvalidInput("pressure sample counter"))?;
            if healthy >= policy.consecutive_healthy_to_resume {
                Ok((PressureState::Healthy, 0, healthy))
            } else {
                Ok((PressureState::Recovering, 0, healthy))
            }
        }
        PressureClass::Healthy => Ok((PressureState::Healthy, 0, 0)),
        PressureClass::HardStop => Ok((PressureState::HardStopped, 0, 0)),
    }
}

fn counters_regressed(previous: &PressureCounters, current: &PressureCounters) -> bool {
    current.memory_events_low < previous.memory_events_low
        || current.memory_events_high < previous.memory_events_high
        || current.memory_events_max < previous.memory_events_max
        || current.memory_events_oom < previous.memory_events_oom
        || current.memory_events_oom_kill < previous.memory_events_oom_kill
        || current.memory_events_oom_group_kill < previous.memory_events_oom_group_kill
}

fn oom_advanced(previous: &PressureCounters, current: &PressureCounters) -> bool {
    current.memory_events_oom > previous.memory_events_oom
        || current.memory_events_oom_kill > previous.memory_events_oom_kill
        || current.memory_events_oom_group_kill > previous.memory_events_oom_group_kill
}

fn observation_matches_draft(
    observation: &PressureObservation,
    draft: &PressureObservationDraft,
) -> Result<bool, MemoryStoreError> {
    Ok(observation.observation_id == draft.observation_id
        && observation.event_id == draft.event_id
        && observation.monitor_identity_sha256 == draft.monitor_identity_sha256
        && observation.cgroup_identity_sha256 == draft.cgroup_identity_sha256
        && observation.evidence_sha256 == draft.evidence_sha256
        && observation.policy == draft.policy
        && observation.policy_sha256 == draft.policy.digest()?
        && observation.observed_at_ms == draft.observed_at_ms
        && observation.memory_available_bytes == draft.memory_available_bytes
        && observation.counters == draft.counters
        && observation.sensors_complete == draft.sensors_complete
        && observation.evidence_sink_healthy == draft.evidence_sink_healthy
        && observation.runtime_identity_valid == draft.runtime_identity_valid
        && observation.isolation_valid == draft.isolation_valid
        && observation.authorization_valid == draft.authorization_valid)
}

fn insert_observation(
    connection: &Connection,
    value: &PressureObservation,
) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO resource_pressure_observations(
            observation_id, event_id, observed_at_ms, evidence_sha256,
            monitor_identity_sha256, cgroup_identity_sha256, policy_sha256,
            classification, record_json, integrity_sha256)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            value.observation_id.to_string(),
            value.event_id.to_string(),
            value.observed_at_ms,
            value.evidence_sha256.as_bytes().to_vec(),
            value.monitor_identity_sha256.as_bytes().to_vec(),
            value.cgroup_identity_sha256.as_bytes().to_vec(),
            value.policy_sha256.as_bytes().to_vec(),
            encode_class(value.classification),
            checked_json(value)?,
            value.integrity_sha256.as_bytes().to_vec(),
        ],
    )?;
    Ok(())
}

fn insert_transition(
    connection: &Connection,
    value: &PressureTransition,
) -> Result<(), MemoryStoreError> {
    connection.execute(
        "INSERT INTO resource_pressure_events(
            event_id, observation_id, prior_state, state, consecutive_degraded,
            consecutive_healthy, occurred_at_ms, record_json, integrity_sha256)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            value.event_id.to_string(),
            value.observation_id.to_string(),
            value.prior_state.map(encode_state),
            encode_state(value.state),
            i64::from(value.consecutive_degraded),
            i64::from(value.consecutive_healthy),
            value.occurred_at_ms,
            checked_json(value)?,
            value.integrity_sha256.as_bytes().to_vec(),
        ],
    )?;
    Ok(())
}

fn replace_head(
    connection: &Connection,
    prior: Option<&PressureHead>,
    value: &PressureHead,
) -> Result<(), MemoryStoreError> {
    let changed = if let Some(prior) = prior {
        connection.execute(
            "UPDATE resource_pressure_head SET
                state = ?1, consecutive_degraded = ?2, consecutive_healthy = ?3,
                last_observation_id = ?4, last_event_id = ?5, updated_at_ms = ?6,
                record_json = ?7, integrity_sha256 = ?8
             WHERE singleton = 1 AND last_event_id = ?9 AND integrity_sha256 = ?10",
            params![
                encode_state(value.state),
                i64::from(value.consecutive_degraded),
                i64::from(value.consecutive_healthy),
                value.last_observation_id.to_string(),
                value.last_event_id.to_string(),
                value.updated_at_ms,
                checked_json(value)?,
                value.integrity_sha256.as_bytes().to_vec(),
                prior.last_event_id.to_string(),
                prior.integrity_sha256.as_bytes().to_vec(),
            ],
        )?
    } else {
        connection.execute(
            "INSERT INTO resource_pressure_head(
                singleton, state, consecutive_degraded, consecutive_healthy,
                last_observation_id, last_event_id, updated_at_ms, record_json,
                integrity_sha256)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                encode_state(value.state),
                i64::from(value.consecutive_degraded),
                i64::from(value.consecutive_healthy),
                value.last_observation_id.to_string(),
                value.last_event_id.to_string(),
                value.updated_at_ms,
                checked_json(value)?,
                value.integrity_sha256.as_bytes().to_vec(),
            ],
        )?
    };
    if changed != 1 {
        return Err(MemoryStoreError::StaleRevision);
    }
    Ok(())
}

fn load_observation_optional(
    connection: &Connection,
    id: EventId,
) -> Result<Option<PressureObservation>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT record_json, integrity_sha256 FROM resource_pressure_observations
             WHERE observation_id = ?1",
            [id.to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .map(|(json, digest)| {
            decode_record(&json, &digest, |value: &PressureObservation| {
                value.observation_id == id
            })
        })
        .transpose()
}

fn load_transition_by_observation(
    connection: &Connection,
    id: EventId,
) -> Result<PressureTransition, MemoryStoreError> {
    let (json, digest) = connection.query_row(
        "SELECT record_json, integrity_sha256 FROM resource_pressure_events
         WHERE observation_id = ?1",
        [id.to_string()],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
    )?;
    decode_record(&json, &digest, |value: &PressureTransition| {
        value.observation_id == id
    })
}

fn load_head_optional(connection: &Connection) -> Result<Option<PressureHead>, MemoryStoreError> {
    connection
        .query_row(
            "SELECT state, consecutive_degraded, consecutive_healthy,
                    last_observation_id, last_event_id, updated_at_ms,
                    record_json, integrity_sha256
             FROM resource_pressure_head WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            },
        )
        .optional()?
        .map(
            |(state, degraded, healthy, observation_id, event_id, updated, json, digest)| {
                let state = decode_state(&state)?;
                let degraded = u16::try_from(degraded)
                    .map_err(|_| MemoryStoreError::InvalidStoredValue("pressure count"))?;
                let healthy = u16::try_from(healthy)
                    .map_err(|_| MemoryStoreError::InvalidStoredValue("pressure count"))?;
                let observation_id =
                    EventId::from_uuid(Uuid::parse_str(&observation_id).map_err(|_| {
                        MemoryStoreError::InvalidStoredValue("pressure observation ID")
                    })?);
                let event_id = EventId::from_uuid(
                    Uuid::parse_str(&event_id)
                        .map_err(|_| MemoryStoreError::InvalidStoredValue("pressure event ID"))?,
                );
                decode_record(&json, &digest, |value: &PressureHead| {
                    value.state == state
                        && value.consecutive_degraded == degraded
                        && value.consecutive_healthy == healthy
                        && value.last_observation_id == observation_id
                        && value.last_event_id == event_id
                        && value.updated_at_ms == updated
                })
            },
        )
        .transpose()
}

trait IntegrityField {
    fn clear_integrity(&mut self);
    fn integrity(&self) -> Sha256Digest;
}

macro_rules! integrity_field {
    ($($type:ty),+ $(,)?) => {$ (
        impl IntegrityField for $type {
            fn clear_integrity(&mut self) {
                self.integrity_sha256 = zero_digest();
            }

            fn integrity(&self) -> Sha256Digest {
                self.integrity_sha256
            }
        }
    )+};
}

integrity_field!(PressureObservation, PressureTransition, PressureHead);

fn digest_record<T>(record: &T) -> Result<Sha256Digest, MemoryStoreError>
where
    T: Clone + Serialize + IntegrityField,
{
    let mut canonical = record.clone();
    canonical.clear_integrity();
    Ok(Sha256Digest::hash(checked_json(&canonical)?.as_bytes()))
}

fn decode_record<T>(
    json: &str,
    digest: &[u8],
    identity: impl FnOnce(&T) -> bool,
) -> Result<T, MemoryStoreError>
where
    T: Clone + for<'de> Deserialize<'de> + Serialize + IntegrityField,
{
    let record: T = serde_json::from_str(json)?;
    let stored = decode_digest(digest)?;
    if !identity(&record) || record.integrity() != stored || digest_record(&record)? != stored {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(record)
}

fn checked_json(value: &impl Serialize) -> Result<String, MemoryStoreError> {
    let json = serde_json::to_string(value)?;
    if json.len() > MAX_RECORD_BYTES {
        return Err(MemoryStoreError::InvalidInput(
            "resource pressure record size",
        ));
    }
    Ok(json)
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, MemoryStoreError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| MemoryStoreError::InvalidStoredValue("SHA-256"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn parse_event_id(value: &str, label: &'static str) -> Result<EventId, MemoryStoreError> {
    Ok(EventId::from_uuid(Uuid::parse_str(value).map_err(
        |_| MemoryStoreError::InvalidStoredValue(label),
    )?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

const fn encode_class(value: PressureClass) -> &'static str {
    match value {
        PressureClass::Healthy => "healthy",
        PressureClass::Degraded => "degraded",
        PressureClass::Pause => "pause",
        PressureClass::HardStop => "hard_stop",
    }
}

fn decode_class(value: &str) -> Result<PressureClass, MemoryStoreError> {
    match value {
        "healthy" => Ok(PressureClass::Healthy),
        "degraded" => Ok(PressureClass::Degraded),
        "pause" => Ok(PressureClass::Pause),
        "hard_stop" => Ok(PressureClass::HardStop),
        _ => Err(MemoryStoreError::InvalidStoredValue(
            "pressure classification",
        )),
    }
}

const fn encode_state(value: PressureState) -> &'static str {
    match value {
        PressureState::Healthy => "healthy",
        PressureState::Degraded => "degraded",
        PressureState::BackgroundPaused => "background_paused",
        PressureState::Recovering => "recovering",
        PressureState::HardStopped => "hard_stopped",
    }
}

fn decode_state(value: &str) -> Result<PressureState, MemoryStoreError> {
    match value {
        "healthy" => Ok(PressureState::Healthy),
        "degraded" => Ok(PressureState::Degraded),
        "background_paused" => Ok(PressureState::BackgroundPaused),
        "recovering" => Ok(PressureState::Recovering),
        "hard_stopped" => Ok(PressureState::HardStopped),
        _ => Err(MemoryStoreError::InvalidStoredValue("pressure state")),
    }
}
