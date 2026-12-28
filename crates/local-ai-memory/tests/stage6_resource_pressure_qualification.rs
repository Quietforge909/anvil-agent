use local_ai_core::{EventId, Sha256Digest};
use local_ai_memory::{
    MemoryStore, MemoryStoreError, PressureClass, PressureCounters, PressureDispatchReason,
    PressureObservationDraft, PressurePolicy, PressureState, WorkerLane,
};
use local_ai_store::EvidenceStore;
use rusqlite::Connection;
use tempfile::TempDir;

const BASE_MS: i64 = 1_820_000_000_000;

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    evidence_sha256: Sha256Digest,
    monitor: Sha256Digest,
    cgroup: Sha256Digest,
    policy: PressurePolicy,
}

impl Fixture {
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("pressure fixture root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let evidence_sha256 = evidence
            .put_bytes(b"exact controller pressure telemetry sample")
            .expect("pressure evidence")
            .sha256;
        let store = MemoryStore::open(&database, BASE_MS).expect("memory store");
        (
            Self {
                _root: root,
                database,
                evidence,
                evidence_sha256,
                monitor: Sha256Digest::hash(b"pressure-monitor-v1"),
                cgroup: Sha256Digest::hash(b"owned-cgroup-v1"),
                policy: PressurePolicy {
                    degraded_memory_available_bytes: 8 * 1024 * 1024 * 1024,
                    pause_memory_available_bytes: 4 * 1024 * 1024 * 1024,
                    degraded_some_avg10_ppm: 50_000,
                    pause_some_avg10_ppm: 100_000,
                    pause_full_avg10_ppm: 50_000,
                    consecutive_degraded_to_pause: 3,
                    consecutive_healthy_to_resume: 3,
                },
            },
            store,
        )
    }

    fn sample(
        &self,
        at_ms: i64,
        available: u64,
        some_ppm: u64,
        full_ppm: u64,
        memory_events_high: u64,
    ) -> PressureObservationDraft {
        PressureObservationDraft {
            observation_id: EventId::new(),
            event_id: EventId::new(),
            monitor_identity_sha256: self.monitor,
            cgroup_identity_sha256: self.cgroup,
            evidence_sha256: self.evidence_sha256,
            policy: self.policy.clone(),
            observed_at_ms: at_ms,
            memory_available_bytes: available,
            counters: PressureCounters {
                memory_some_avg10_ppm: some_ppm,
                memory_full_avg10_ppm: full_ppm,
                memory_events_high,
                ..PressureCounters::default()
            },
            sensors_complete: true,
            evidence_sink_healthy: true,
            runtime_identity_valid: true,
            isolation_valid: true,
            authorization_valid: true,
        }
    }
}

#[test]
fn hysteresis_foreground_reservation_and_restart_recovery_are_exact() {
    let (fixture, mut store) = Fixture::new();
    let unconfigured = store
        .resource_pressure_dispatch(WorkerLane::Background)
        .expect("unconfigured decision");
    assert!(unconfigured.permitted);
    assert_eq!(unconfigured.reason, PressureDispatchReason::NotConfigured);

    let healthy = fixture.sample(BASE_MS + 1, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    let first = store
        .observe_resource_pressure(&healthy, &fixture.evidence)
        .expect("healthy sample");
    assert_eq!(first.observation.classification, PressureClass::Healthy);
    assert_eq!(first.transition.state, PressureState::Healthy);
    assert_eq!(
        store
            .observe_resource_pressure(&healthy, &fixture.evidence)
            .expect("exact replay"),
        first
    );

    for ordinal in 0..2 {
        let sample = fixture.sample(BASE_MS + 2 + ordinal, 7 * 1024 * 1024 * 1024, 60_000, 0, 0);
        let receipt = store
            .observe_resource_pressure(&sample, &fixture.evidence)
            .expect("degraded sample");
        assert_eq!(receipt.transition.state, PressureState::Degraded);
    }
    drop(store);

    let mut store = MemoryStore::open(&fixture.database, BASE_MS + 4).expect("restart");
    let third = fixture.sample(BASE_MS + 4, 7 * 1024 * 1024 * 1024, 60_000, 0, 0);
    let paused = store
        .observe_resource_pressure(&third, &fixture.evidence)
        .expect("third degraded sample");
    assert_eq!(paused.transition.state, PressureState::BackgroundPaused);
    let background = store
        .resource_pressure_dispatch(WorkerLane::Background)
        .expect("background pause");
    assert!(!background.permitted);
    assert_eq!(background.reason, PressureDispatchReason::BackgroundPaused);
    let foreground = store
        .resource_pressure_dispatch(WorkerLane::Foreground)
        .expect("foreground reservation");
    assert!(foreground.permitted);
    assert_eq!(
        foreground.reason,
        PressureDispatchReason::ForegroundReserved
    );

    for ordinal in 0..2 {
        let sample = fixture.sample(BASE_MS + 5 + ordinal, 20 * 1024 * 1024 * 1024, 0, 0, 0);
        let recovering = store
            .observe_resource_pressure(&sample, &fixture.evidence)
            .expect("recovery sample");
        assert_eq!(recovering.transition.state, PressureState::Recovering);
        assert!(
            !store
                .resource_pressure_dispatch(WorkerLane::Background)
                .expect("recovering decision")
                .permitted
        );
    }
    drop(store);

    let mut store = MemoryStore::open(&fixture.database, BASE_MS + 7).expect("second restart");
    let final_healthy = fixture.sample(BASE_MS + 7, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    let recovered = store
        .observe_resource_pressure(&final_healthy, &fixture.evidence)
        .expect("completed recovery");
    assert_eq!(recovered.transition.state, PressureState::Healthy);
    assert!(
        store
            .resource_pressure_dispatch(WorkerLane::Background)
            .expect("background resumed")
            .permitted
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("pressure state participates in the whole-store audit");
    assert_eq!(integrity.resource_pressure_observations, 7);
    assert_eq!(integrity.resource_pressure_events, 7);
    assert_eq!(integrity.resource_pressure_heads, 1);
}

#[test]
fn pause_hard_stop_counter_regression_and_changed_replay_fail_closed() {
    let (fixture, mut store) = Fixture::new();
    let pause = fixture.sample(BASE_MS + 1, 3 * 1024 * 1024 * 1024, 0, 0, 4);
    let paused = store
        .observe_resource_pressure(&pause, &fixture.evidence)
        .expect("direct pause");
    assert_eq!(paused.observation.classification, PressureClass::Pause);
    assert_eq!(paused.transition.state, PressureState::BackgroundPaused);

    let mut changed_replay = pause.clone();
    changed_replay.memory_available_bytes += 1;
    assert!(matches!(
        store.observe_resource_pressure(&changed_replay, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));

    let regression = fixture.sample(BASE_MS + 2, 20 * 1024 * 1024 * 1024, 0, 0, 3);
    let stopped = store
        .observe_resource_pressure(&regression, &fixture.evidence)
        .expect("counter regression hard stop");
    assert_eq!(stopped.observation.classification, PressureClass::HardStop);
    assert_eq!(stopped.transition.state, PressureState::HardStopped);
    assert!(stopped.observation.reason.contains("regressed"));
    for lane in [WorkerLane::Foreground, WorkerLane::Background] {
        let decision = store
            .resource_pressure_dispatch(lane)
            .expect("hard stop decision");
        assert!(!decision.permitted);
        assert_eq!(decision.reason, PressureDispatchReason::HardStopped);
    }

    let after_stop = fixture.sample(BASE_MS + 3, 20 * 1024 * 1024 * 1024, 0, 0, 4);
    assert_eq!(
        store
            .observe_resource_pressure(&after_stop, &fixture.evidence)
            .expect("hard stop is sticky")
            .transition
            .state,
        PressureState::HardStopped
    );
}

#[test]
fn missing_evidence_identity_change_and_projection_tampering_are_rejected() {
    let (fixture, mut store) = Fixture::new();
    let first = fixture.sample(BASE_MS + 1, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    store
        .observe_resource_pressure(&first, &fixture.evidence)
        .expect("initial sample");

    let mut missing = fixture.sample(BASE_MS + 2, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    missing.evidence_sha256 = Sha256Digest::hash(b"absent pressure evidence");
    assert!(matches!(
        store.observe_resource_pressure(&missing, &fixture.evidence),
        Err(MemoryStoreError::Evidence(_))
    ));

    let mut identity_change = fixture.sample(BASE_MS + 2, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    identity_change.monitor_identity_sha256 = Sha256Digest::hash(b"changed monitor");
    assert_eq!(
        store
            .observe_resource_pressure(&identity_change, &fixture.evidence)
            .expect("identity change retained")
            .transition
            .state,
        PressureState::HardStopped
    );
    drop(store);

    let connection = Connection::open(&fixture.database).expect("raw pressure database");
    connection
        .execute("DROP TRIGGER resource_pressure_head_no_delete", [])
        .expect("drop irrelevant delete guard");
    connection
        .execute("UPDATE resource_pressure_head SET state = 'healthy'", [])
        .expect("tamper projection");
    drop(connection);
    let store = MemoryStore::open(&fixture.database, BASE_MS + 3).expect("reopen tampered store");
    assert!(matches!(
        store.resource_pressure_dispatch(WorkerLane::Foreground),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(matches!(
        store.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
fn an_advanced_oom_counter_is_retained_as_a_sticky_hard_stop() {
    let (fixture, mut store) = Fixture::new();
    let first = fixture.sample(BASE_MS + 1, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    store
        .observe_resource_pressure(&first, &fixture.evidence)
        .expect("initial sample");

    let mut oom = fixture.sample(BASE_MS + 2, 20 * 1024 * 1024 * 1024, 0, 0, 0);
    oom.counters.memory_events_oom = 1;
    let receipt = store
        .observe_resource_pressure(&oom, &fixture.evidence)
        .expect("OOM transition retained");
    assert_eq!(receipt.observation.classification, PressureClass::HardStop);
    assert_eq!(receipt.transition.state, PressureState::HardStopped);
    assert!(receipt.observation.reason.contains("OOM counter advanced"));
    assert!(
        !store
            .resource_pressure_dispatch(WorkerLane::Foreground)
            .expect("hard stop after OOM")
            .permitted
    );
}

#[test]
fn cgroup_high_and_max_counter_advances_pause_background_immediately() {
    for (counter, expected_reason) in [
        ("high", "memory.high counter advanced"),
        ("max", "memory.max counter advanced"),
    ] {
        let (fixture, mut store) = Fixture::new();
        let first = fixture.sample(BASE_MS + 1, 20 * 1024 * 1024 * 1024, 0, 0, 0);
        store
            .observe_resource_pressure(&first, &fixture.evidence)
            .expect("initial counter baseline");
        let mut advanced = fixture.sample(BASE_MS + 2, 20 * 1024 * 1024 * 1024, 0, 0, 0);
        match counter {
            "high" => advanced.counters.memory_events_high = 1,
            "max" => advanced.counters.memory_events_max = 1,
            _ => unreachable!("bounded counter case"),
        }
        let receipt = store
            .observe_resource_pressure(&advanced, &fixture.evidence)
            .expect("counter advance retained");
        assert_eq!(receipt.observation.classification, PressureClass::Pause);
        assert_eq!(receipt.transition.state, PressureState::BackgroundPaused);
        assert!(receipt.observation.reason.contains(expected_reason));
        assert!(
            !store
                .resource_pressure_dispatch(WorkerLane::Background)
                .expect("background counter pause")
                .permitted
        );
        assert!(
            store
                .resource_pressure_dispatch(WorkerLane::Foreground)
                .expect("foreground counter reservation")
                .permitted
        );
    }
}
