use super::*;
use local_ai_core::{CompactionBlockId, CompactionId};
use local_ai_memory::{
    CompactionBlockDraft, CompactionBlockKind, CompactionDraft, CompactionRevisionRef, MemoryStore,
};

fn scope(fixture: &Fixture) -> ContextScope {
    let goal = fixture
        .platform
        .memory()
        .active_goal_plan(fixture.context.task_id)
        .unwrap()
        .goal;
    ContextScope {
        owner_id: goal.owner_id,
        profile_id: goal.profile_id,
        project_id: goal.project_id,
        conversation_id: Some(goal.conversation_id),
    }
}

fn queue(fixture: &mut Fixture, at: i64) -> CumulativeQueuedModelTurnReceipt {
    fixture.settings.idempotency_key = IdempotencyKey::new();
    fixture.settings.queued_at_ms = at;
    fixture.context.observed_utc_ms = at;
    fixture
        .platform
        .queue_conversation_compaction(
            &fixture.context,
            &fixture.settings,
            &fixture.catalog,
            count_messages,
        )
        .unwrap()
        .unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn rejected_compaction_publication_does_not_poison_main_recovery_or_lose_the_prior_summary() {
    let mut fixture = fixture();
    let scope = scope(&fixture);
    let first = queue(&mut fixture, T0 + 1_000);
    let branch = first.turn.binding.maintenance.unwrap().anchor.branch_id;
    complete_fixture_turn(
        &mut fixture.platform,
        &first,
        &fixture.settings.model_identity,
        &serde_json::json!({"summary":"Preserve the approved goal and later ideas.","exact_facts":[]}),
        T0 + 1_010,
    );
    fixture
        .platform
        .apply_conversation_compaction(first.turn.binding.idempotency_key)
        .unwrap();
    let prior = fixture
        .platform
        .memory()
        .current_compaction(&scope, scope.conversation_id.unwrap(), branch)
        .unwrap();
    add_history(
        &mut fixture.platform,
        fixture.context.task_id,
        T0 + 1_020,
        32,
    );
    let rejected = queue(&mut fixture, T0 + 1_100);
    complete_fixture_turn(
        &mut fixture.platform,
        &rejected,
        &fixture.settings.model_identity,
        &serde_json::json!({"summary":"", "exact_facts":[]}),
        T0 + 1_110,
    );
    let receipt = fixture
        .platform
        .apply_conversation_compaction(rejected.turn.binding.idempotency_key)
        .expect("A rejected model summary must not become a permanent maintenance tick error.");
    assert!(matches!(
        receipt.disposition,
        CumulativeCompactionDisposition::RejectedProposal { .. }
    ));
    assert_eq!(
        fixture
            .platform
            .memory()
            .current_compaction(&scope, scope.conversation_id.unwrap(), branch)
            .unwrap(),
        prior
    );
    let raw = fixture
        .platform
        .memory()
        .visible_message_page(scope.conversation_id.unwrap(), branch, None, 128)
        .unwrap();
    assert_eq!(raw.messages.len(), 80);
    let Fixture {
        _root,
        config,
        platform,
        context,
        mut settings,
        catalog,
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 1_120).unwrap();
    assert_eq!(
        platform
            .apply_conversation_compaction(rejected.turn.binding.idempotency_key)
            .unwrap(),
        receipt
    );
    assert_eq!(
        platform
            .memory()
            .visible_message_page(scope.conversation_id.unwrap(), branch, None, 128)
            .unwrap(),
        raw
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_130;
    let next = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    assert_eq!(
        work(&platform, &next)["messages"],
        work(&platform, &rejected)["messages"]
    );
    complete_fixture_turn(
        &mut platform,
        &next,
        &settings.model_identity,
        &serde_json::json!({"summary":"Owner corrections and deferred ideas remain recoverable.","exact_facts":[]}),
        T0 + 1_140,
    );
    assert!(matches!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .unwrap()
            .disposition,
        CumulativeCompactionDisposition::Published { .. }
    ));
    assert_eq!(
        platform
            .apply_conversation_compaction(rejected.turn.binding.idempotency_key)
            .unwrap(),
        receipt
    );
    platform.verify().unwrap();
}

#[test]
fn full_compaction_capacity_retains_a_nonpublication_receipt_and_allows_ordinary_work() {
    qualify_capacity(
        128,
        "Retained advisory context.",
        "New owner notes remain authoritative and recoverable.",
        false,
    );
}

#[test]
fn full_compaction_content_capacity_counts_bytes_and_preserves_exact_history() {
    let mut content = "Retained advisory context. ".repeat(50_000);
    content.truncate(1024 * 1024 - 1024);
    qualify_capacity(4, &content, &"界".repeat(2_000), false);
}

#[test]
fn compaction_serialized_capacity_includes_source_metadata_and_allows_main_recovery() {
    let mut content = "Retained advisory context. ".repeat(50_000);
    content.truncate(1024 * 1024 - 2048);
    qualify_capacity(4, &content, "新しい所有者のメモを保持します。", true);
}

#[allow(clippy::too_many_lines)]
fn qualify_capacity(block_count: usize, content: &str, summary: &str, serialized: bool) {
    let mut fixture = fixture_with_history(48);
    let scope = scope(&fixture);
    let source = fixture
        .platform
        .memory()
        .message(
            fixture
                .platform
                .memory()
                .active_goal_plan(fixture.context.task_id)
                .unwrap()
                .goal
                .source_message_id,
        )
        .unwrap();
    // This is an accepted full-prefix revision at the actual store boundary,
    // not an invented malformed prior or a narrowed Main catalog.
    let prior = {
        let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0).unwrap();
        memory
            .publish_compaction(
                &CompactionDraft {
                    compaction_id: CompactionId::new(),
                    expected_previous: None,
                    scope: scope.clone(),
                    conversation_id: source.conversation_id,
                    branch_id: source.branch_id,
                    through_seq: source.seq,
                    created_at_ms: T0 + 500,
                    blocks: (0..block_count)
                        .map(|_| CompactionBlockDraft {
                            block_id: CompactionBlockId::new(),
                            kind: CompactionBlockKind::Conversation,
                            fidelity: CompactionFidelity::Derived,
                            content: content.into(),
                            source_message_ids: vec![source.message_id],
                        })
                        .collect(),
                },
                EventId::new(),
            )
            .unwrap()
    };
    let queued = queue(&mut fixture, T0 + 1_000);
    complete_fixture_turn(
        &mut fixture.platform,
        &queued,
        &fixture.settings.model_identity,
        &serde_json::json!({"summary":summary,"exact_facts":[]}),
        T0 + 1_010,
    );
    let receipt = fixture
        .platform
        .apply_conversation_compaction(queued.turn.binding.idempotency_key)
        .expect(
            "An exhausted compaction capacity must not become a permanent maintenance tick error.",
        );
    assert_eq!(
        serde_json::to_value(&receipt.disposition).unwrap()["status"],
        "capacity_exceeded"
    );
    assert_eq!(
        serde_json::to_value(&receipt.disposition).unwrap()["content_bytes"],
        block_count * content.len() + summary.len()
    );
    assert_eq!(
        serde_json::to_value(&receipt.disposition).unwrap()["block_count"],
        block_count + 1
    );
    let disposition = serde_json::to_value(&receipt.disposition).unwrap();
    assert_eq!(!disposition["serialized_bytes"].is_null(), serialized);
    if serialized {
        assert!(
            disposition["serialized_bytes"].as_u64().unwrap()
                > disposition["serialized_limit_bytes"].as_u64().unwrap()
        );
        assert!(
            disposition["content_bytes"].as_u64().unwrap()
                < disposition["content_limit_bytes"].as_u64().unwrap()
        );
    }
    assert_eq!(
        fixture
            .platform
            .memory()
            .current_compaction(&scope, source.conversation_id, source.branch_id)
            .unwrap(),
        prior
    );
    assert_eq!(
        fixture
            .platform
            .memory()
            .visible_message_page(source.conversation_id, source.branch_id, None, 128)
            .unwrap()
            .messages
            .len(),
        49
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
    let mut platform = CumulativePlatform::open(&config, T0 + 1_020).unwrap();
    assert_eq!(
        platform
            .apply_conversation_compaction(queued.turn.binding.idempotency_key)
            .unwrap(),
        receipt
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_030;
    let ordinary = platform
        .queue_background_model_turn(&context, &settings, &catalog, count_messages)
        .unwrap();
    assert!(ordinary.turn.binding.maintenance.is_none());
    complete_fixture_turn(
        &mut platform,
        &ordinary,
        &settings.model_identity,
        &serde_json::json!({"status":"ordinary model continuation completed; no project-completion claim"}),
        T0 + 1_040,
    );
    assert_eq!(
        platform
            .memory()
            .model_turn_head(ordinary.turn.binding.turn_id)
            .unwrap()
            .status,
        ModelTurnStatus::Completed
    );
    assert_eq!(
        platform
            .memory()
            .current_compaction(&scope, source.conversation_id, source.branch_id)
            .unwrap(),
        prior
    );
    // A later valid publication changes the head. Replaying the old capacity
    // result must still return its original receipt rather than fail stale.
    let replacement = {
        let mut memory = MemoryStore::open(&platform.layout().memory, T0 + 1_050).unwrap();
        memory
            .publish_compaction(
                &CompactionDraft {
                    compaction_id: CompactionId::new(),
                    expected_previous: Some(CompactionRevisionRef {
                        compaction_id: prior.compaction_id,
                        version: prior.version,
                        integrity_sha256: prior.integrity_sha256,
                    }),
                    scope: scope.clone(),
                    conversation_id: source.conversation_id,
                    branch_id: source.branch_id,
                    through_seq: prior.through_seq,
                    created_at_ms: T0 + 1_050,
                    blocks: vec![CompactionBlockDraft {
                        block_id: CompactionBlockId::new(),
                        kind: CompactionBlockKind::Goal,
                        fidelity: CompactionFidelity::Exact,
                        content: source.content.clone(),
                        source_message_ids: vec![source.message_id],
                    }],
                },
                EventId::new(),
            )
            .unwrap()
    };
    assert_eq!(
        platform
            .apply_conversation_compaction(queued.turn.binding.idempotency_key)
            .unwrap(),
        receipt
    );
    assert_eq!(
        platform
            .memory()
            .current_compaction(&scope, source.conversation_id, source.branch_id)
            .unwrap(),
        replacement
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_060;
    let next = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    complete_fixture_turn(
        &mut platform,
        &next,
        &settings.model_identity,
        &serde_json::json!({"summary":"Continue from the exact current owner goal and retained source notes.","exact_facts":[]}),
        T0 + 1_070,
    );
    assert!(matches!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .unwrap()
            .disposition,
        CumulativeCompactionDisposition::Published { .. }
    ));
    assert_eq!(
        platform
            .apply_conversation_compaction(queued.turn.binding.idempotency_key)
            .unwrap(),
        receipt
    );
    platform.verify().unwrap();
}

#[test]
fn compaction_publication_does_not_downgrade_evidence_damage_to_a_model_rejection() {
    let mut fixture = fixture();
    let queued = queue(&mut fixture, T0 + 1_000);
    complete_fixture_turn(
        &mut fixture.platform,
        &queued,
        &fixture.settings.model_identity,
        &serde_json::json!({"summary":"A valid bounded summary.","exact_facts":[]}),
        T0 + 1_010,
    );
    let work_sha = queued
        .turn
        .binding
        .maintenance
        .unwrap()
        .work_evidence_sha256;
    let path = fixture.platform.evidence().object_path(work_sha);
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"{}").unwrap();
    assert!(
        fixture
            .platform
            .apply_conversation_compaction(queued.turn.binding.idempotency_key)
            .is_err()
    );
    fs::write(&path, original).unwrap();
    assert!(matches!(
        fixture
            .platform
            .apply_conversation_compaction(queued.turn.binding.idempotency_key)
            .unwrap()
            .disposition,
        CumulativeCompactionDisposition::Published { .. }
    ));
    fixture.platform.verify().unwrap();
}
