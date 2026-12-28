use super::*;
use local_ai_memory::{
    CurationLease, CurationLeaseTerminalKind, CurationPolicy, MemoryStore, ModelTurnSettlement,
};

#[test]
fn maintenance_expiry_leaves_ordinary_work_for_its_own_runner() {
    let mut fixture = fixture_with_history(0);
    let queued = fixture
        .platform
        .queue_background_model_turn(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap();
    assert!(
        fixture
            .platform
            .memory()
            .memory_maintenance_turn(queued.turn.binding.turn_id, fixture.platform.evidence(),)
            .unwrap()
            .is_none()
    );
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0).unwrap();
    assert!(
        memory
            .expire_queued_memory_maintenance_turn(
                fixture.settings.idempotency_key,
                fixture.settings.must_start_by_ms + 1,
                fixture.platform.evidence(),
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        memory.model_turn_head(queued.turn.binding.turn_id).unwrap(),
        queued.turn.head
    );
    assert_eq!(
        memory.next_model_turn().unwrap().unwrap().turn_id,
        queued.turn.binding.turn_id
    );
    drop(memory);
    fixture.platform.verify().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn main_expired_compaction_keeps_history_and_exactly_once_cancellation_across_restart() {
    let mut fixture = fixture();
    let key = fixture.settings.idempotency_key;
    let queued = fixture
        .platform
        .queue_conversation_compaction(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let before = fixture
        .platform
        .memory()
        .active_goal_plan(fixture.context.task_id)
        .unwrap();
    let history = fixture
        .platform
        .memory()
        .visible_message_page(
            before.goal.conversation_id,
            queued.turn.binding.maintenance.unwrap().anchor.branch_id,
            None,
            128,
        )
        .unwrap();
    let deadline = fixture.settings.must_start_by_ms;
    assert!(
        fixture
            .platform
            .recover_expired_memory_maintenance(key, -1)
            .is_err()
    );
    assert!(
        fixture
            .platform
            .recover_expired_memory_maintenance(key, deadline)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .model_turn_head(queued.turn.binding.turn_id)
            .unwrap(),
        queued.turn.head
    );

    // A newer same-kind binding must not hide the actual older scheduler choice.
    let mut next_settings = fixture.settings.clone();
    next_settings.idempotency_key = IdempotencyKey::new();
    next_settings.queued_at_ms += 1;
    next_settings.must_start_by_ms = deadline + 60_000;
    let next = fixture
        .platform
        .queue_conversation_compaction(
            &fixture.context,
            &next_settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let scheduled = fixture
        .platform
        .memory()
        .next_model_turn()
        .unwrap()
        .unwrap();
    assert_eq!(scheduled.turn_id, queued.turn.binding.turn_id);
    assert_eq!(
        fixture
            .platform
            .memory()
            .memory_maintenance_turn(scheduled.turn_id, fixture.platform.evidence(),)
            .unwrap()
            .unwrap(),
        queued.turn
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .latest_memory_maintenance_turn(
                fixture.context.task_id,
                ModelMemoryMaintenanceKind::Compaction,
                deadline,
                fixture.platform.evidence(),
            )
            .unwrap()
            .unwrap()
            .binding
            .turn_id,
        next.turn.binding.turn_id
    );

    let expiry = fixture
        .platform
        .recover_expired_memory_maintenance(key, deadline + 1)
        .unwrap()
        .unwrap();
    assert_eq!(expiry.expiry.must_start_by_ms, deadline);
    assert_eq!(expiry.settlement.head.status, ModelTurnStatus::Cancelled);
    assert_eq!(
        expiry.settlement.event.prior_status,
        Some(ModelTurnStatus::Queued)
    );
    assert_eq!(expiry.settlement.head.event_count, 2);
    assert!(expiry.settlement.head.dispatched_at_ms.is_none());
    assert!(expiry.settlement.head.result_sha256.is_none());
    assert!(
        fixture
            .platform
            .memory()
            .model_permit_head()
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .platform
            .memory()
            .bound_model_dispatch(queued.turn.binding.turn_id, fixture.platform.evidence())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .next_model_turn()
            .unwrap()
            .unwrap()
            .turn_id,
        next.turn.binding.turn_id
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .active_goal_plan(fixture.context.task_id)
            .unwrap(),
        before
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .visible_message_page(
                before.goal.conversation_id,
                queued.turn.binding.maintenance.unwrap().anchor.branch_id,
                None,
                128,
            )
            .unwrap(),
        history
    );
    let Fixture {
        _root,
        config,
        platform,
        context: _,
        settings,
        catalog: _,
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, deadline + 2).unwrap();
    let notifications = platform
        .memory()
        .notification_page(before.goal.owner_id, 0, 128)
        .unwrap();
    assert_eq!(
        platform
            .recover_expired_memory_maintenance(key, deadline + 3)
            .unwrap()
            .unwrap(),
        expiry
    );
    assert_eq!(
        platform
            .memory()
            .notification_page(before.goal.owner_id, 0, 128)
            .unwrap(),
        notifications
    );
    assert!(platform.apply_conversation_compaction(key).is_err());
    complete_fixture_turn(
        &mut platform,
        &next,
        &settings.model_identity,
        &serde_json::json!({"summary":"Later ideas remain recoverable; the approved goal stays active.","exact_facts":[]}),
        deadline + 4,
    );
    assert!(matches!(
        platform
            .apply_conversation_compaction(next_settings.idempotency_key)
            .unwrap()
            .disposition,
        CumulativeCompactionDisposition::Published { .. }
    ));
    assert!(
        platform
            .recover_expired_memory_maintenance(next_settings.idempotency_key, deadline + 120_000)
            .unwrap()
            .is_none()
    );
    platform.verify().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn main_curation_recovers_a_crash_between_unstarted_expiry_and_claim_release() {
    let mut fixture = curation::curation_fixture();
    let scope = curation::fixture_scope(&fixture);
    let queued = fixture
        .platform
        .queue_conversation_curation(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let lease: CurationLease =
        serde_json::from_value(work(&fixture.platform, &queued)["lease"].clone()).unwrap();
    let key = fixture.settings.idempotency_key;
    let deadline = fixture.settings.must_start_by_ms;
    let expiry = {
        let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0).unwrap();
        memory
            .expire_queued_memory_maintenance_turn(key, deadline + 1, fixture.platform.evidence())
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        fixture
            .platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap()
            .unwrap()
            .lease,
        lease
    );
    let Fixture {
        _root,
        config,
        platform,
        context,
        mut settings,
        catalog,
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, deadline + 2).unwrap();
    platform.recover_failed_conversation_curation(key).unwrap();
    let released = platform
        .memory()
        .inspect_conversation_curation(&scope, lease.lease_id)
        .unwrap();
    assert_eq!(
        released.terminal.as_ref().unwrap().kind,
        CurationLeaseTerminalKind::Released
    );
    assert_eq!(
        released.terminal.as_ref().unwrap().occurred_at_ms,
        deadline + 1
    );
    assert_eq!(
        platform
            .recover_expired_memory_maintenance(key, deadline + 3)
            .unwrap()
            .unwrap(),
        expiry
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = deadline + 4;
    settings.must_start_by_ms = deadline + 60_000;
    let next = platform
        .queue_conversation_curation(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let next_lease: CurationLease =
        serde_json::from_value(work(&platform, &next)["lease"].clone()).unwrap();
    assert_eq!(next_lease.messages, lease.messages);
    assert_ne!(next_lease.lease_id, lease.lease_id);
    platform.recover_failed_conversation_curation(key).unwrap();
    assert_eq!(
        platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap()
            .unwrap()
            .lease,
        next_lease
    );
    assert!(
        platform
            .memory()
            .bound_model_dispatch(queued.turn.binding.turn_id, platform.evidence())
            .unwrap()
            .is_none()
    );
    platform.verify().unwrap();
}

#[test]
fn main_expiry_never_releases_a_running_models_permit_or_curation_claim() {
    let mut fixture = curation::curation_fixture();
    let scope = curation::fixture_scope(&fixture);
    let queued = fixture
        .platform
        .queue_conversation_curation(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let diagnostic = fixture
        .platform
        .evidence()
        .put_bytes(b"Only deterministic preflight; no model invocation.")
        .unwrap();
    let mut adapter = ExactPreflightAdapter {
        identity: fixture.settings.model_identity.clone(),
        calls: 0,
        panic_on_call: false,
    };
    fixture
        .platform
        .admit_model_turn_dispatch(
            &CumulativeModelDispatchRequest {
                input_idempotency_key: fixture.settings.idempotency_key,
                expected_turn_id: queued.turn.binding.turn_id,
                execution_id: JobId::new(),
                dispatch_event_id: EventId::new(),
                runtime_readiness_evidence_sha256: diagnostic.sha256,
                occurred_at_ms: fixture.settings.queued_at_ms + 1,
            },
            &mut adapter,
            &mut || false,
        )
        .unwrap();
    let head = fixture
        .platform
        .memory()
        .model_turn_head(queued.turn.binding.turn_id)
        .unwrap();
    let permit = fixture.platform.memory().model_permit_head().unwrap();
    let claim = fixture
        .platform
        .memory()
        .active_conversation_curation(&scope)
        .unwrap();
    assert!(
        fixture
            .platform
            .recover_expired_memory_maintenance(
                fixture.settings.idempotency_key,
                fixture.settings.must_start_by_ms + 1,
            )
            .unwrap()
            .is_none()
    );
    fixture
        .platform
        .recover_failed_conversation_curation(fixture.settings.idempotency_key)
        .unwrap();
    assert_eq!(
        fixture
            .platform
            .memory()
            .model_turn_head(queued.turn.binding.turn_id)
            .unwrap(),
        head
    );
    assert_eq!(
        fixture.platform.memory().model_permit_head().unwrap(),
        permit
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap(),
        claim
    );
    assert_eq!(adapter.calls, 1);
    fixture.platform.verify().unwrap();
}

#[test]
fn main_curation_rejects_unproven_prestart_cleanup_and_retains_its_exact_claim() {
    let mut fixture = curation::curation_fixture();
    let scope = curation::fixture_scope(&fixture);
    let queued = fixture
        .platform
        .queue_conversation_curation(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let claim = fixture
        .platform
        .memory()
        .active_conversation_curation(&scope)
        .unwrap();
    let unproven = fixture.platform.evidence().put_bytes(b"{}").unwrap();
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0).unwrap();
    memory.settle_model_turn(&ModelTurnSettlement {
        event_id: EventId::new(), notification_id: NotificationId::new(),
        turn_id: queued.turn.binding.turn_id, expected_event_count: 1,
        expected_permit_generation: None, expected_permit_transition_count: None,
        outcome: ModelTurnOutcome::Cancelled, result_sha256: None,
        settlement_evidence_sha256: unproven.sha256,
        occurred_at_ms: fixture.settings.must_start_by_ms + 1,
        rationale: "Structurally valid scheduler cancellation without the required maintenance expiry proof.".into(),
    }, fixture.platform.evidence()).unwrap();
    drop(memory);
    assert!(
        fixture
            .platform
            .recover_failed_conversation_curation(fixture.settings.idempotency_key)
            .is_err()
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap(),
        claim
    );
    fixture.platform.verify().unwrap();
}

#[test]
fn main_expired_curation_lease_remains_reclaimable_without_skipping_sources() {
    let mut fixture = curation::curation_fixture();
    let scope = curation::fixture_scope(&fixture);
    let queued = fixture
        .platform
        .queue_conversation_curation(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap();
    let lease: CurationLease =
        serde_json::from_value(work(&fixture.platform, &queued)["lease"].clone()).unwrap();
    fixture
        .platform
        .recover_expired_memory_maintenance(fixture.settings.idempotency_key, lease.expires_at_ms)
        .unwrap()
        .unwrap();
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0).unwrap();
    let next = memory
        .claim_conversation_owner_curation(
            &scope,
            local_ai_core::CurationLeaseId::new(),
            EventId::new(),
            lease.expires_at_ms + 1,
            CurationPolicy::default(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(next.messages, lease.messages);
    assert_eq!(
        memory
            .inspect_conversation_curation(&scope, lease.lease_id)
            .unwrap()
            .terminal
            .unwrap()
            .kind,
        CurationLeaseTerminalKind::Expired
    );
    drop(memory);
    fixture
        .platform
        .recover_failed_conversation_curation(fixture.settings.idempotency_key)
        .unwrap();
    assert_eq!(
        fixture
            .platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap()
            .unwrap()
            .lease,
        next
    );
    fixture.platform.verify().unwrap();
}
