use super::*;
use local_ai_cli::platform::CumulativeMemoryMaintenancePreparation;
use local_ai_memory::ContextCompileError;
use local_ai_memory::{CurationLease, CurationLeaseTerminalKind};

fn retained_json(platform: &CumulativePlatform, digest: Sha256Digest) -> serde_json::Value {
    let receipt = platform.evidence().verify(digest).unwrap();
    serde_json::from_slice(
        &platform
            .evidence()
            .read_verified(digest, receipt.bytes, 16 * 1024 * 1024)
            .unwrap(),
    )
    .unwrap()
}

// The counter measures serialized fixture bytes. This checks queue and source
// integrity on full Main; it is not a live-model context-size qualification.
#[test]
#[allow(clippy::too_many_lines)]
fn main_compaction_capacity_refusal_preserves_sources_and_ordinary_work_after_restart() {
    let original = format!("{OWNER_PROMPT}\nReference material: {}", "x".repeat(12_000));
    let Fixture {
        _root,
        config,
        mut platform,
        mut context,
        mut settings,
        catalog,
    } = fixture_with_prompt(47, &original);
    context.context_window_tokens = 1_024;
    context.reserved_output_tokens = 512;
    let active = platform.memory().active_goal_plan(context.task_id).unwrap();
    let source = platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    let CumulativeMemoryMaintenancePreparation::InputCapacityExceeded(receipt) = platform
        .prepare_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
    else {
        panic!(
            "a profile too small for one bounded source must produce explicit capacity evidence"
        );
    };
    assert!(receipt.observation.observed_tokens > receipt.observation.maximum_tokens);
    assert_eq!(
        receipt.observation.kind,
        ModelMemoryMaintenanceKind::Compaction
    );
    assert_eq!(
        retained_json(&platform, receipt.evidence_sha256),
        serde_json::to_value(&receipt.observation).unwrap(),
    );
    let retained_work = retained_json(&platform, receipt.observation.work_evidence_sha256);
    assert_eq!(retained_work["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        retained_work["messages"][0],
        serde_json::to_value(&source).unwrap()
    );
    assert!(retained_work["previous"].is_null());
    let scope: ContextScope = serde_json::from_value(retained_work["scope"].clone()).unwrap();
    let frozen_settings = retained_json(&platform, receipt.observation.settings_sha256);
    assert_eq!(
        frozen_settings["model_identity"],
        serde_json::to_value(&settings.model_identity).unwrap()
    );
    assert_eq!(
        frozen_settings["reasoning_effort"],
        serde_json::to_value(settings.reasoning_effort).unwrap()
    );
    assert_eq!(
        frozen_settings["max_reasoning_tokens"],
        serde_json::to_value(settings.max_reasoning_tokens).unwrap()
    );
    assert_eq!(
        retained_json(&platform, receipt.observation.catalog_receipt_sha256)["tool_count"],
        catalog.receipt().tool_count
    );
    assert_eq!(
        retained_json(&platform, receipt.observation.context_request_sha256),
        serde_json::to_value(&context).unwrap()
    );
    assert_eq!(
        retained_json(&platform, receipt.observation.goal_plan_sha256),
        serde_json::to_value(&active).unwrap()
    );
    assert!(platform.memory().next_model_turn().unwrap().is_none());
    assert!(platform.memory().model_permit_head().unwrap().is_none());
    assert!(
        platform
            .memory()
            .bound_model_turn(settings.idempotency_key, platform.evidence())
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        platform
            .memory()
            .current_compaction(&scope, source.conversation_id, source.branch_id),
        Err(MemoryStoreError::NotFound)
    ));
    // Existing explicit queue callers keep their strict failure contract.
    assert!(matches!(
        platform.queue_conversation_compaction(&context, &settings, &catalog, count_messages),
        Err(CumulativePlatformError::Context(
            ContextCompileError::RequiredContextOverflow { .. }
        ))
    ));
    drop(platform);

    let mut platform = CumulativePlatform::open(&config, T0 + 1_100).unwrap();
    assert_eq!(
        platform.memory().message(source.message_id).unwrap(),
        source
    );
    assert_eq!(
        retained_json(&platform, receipt.evidence_sha256),
        serde_json::to_value(&receipt.observation).unwrap()
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_100;
    context.observed_utc_ms = settings.queued_at_ms;
    context.context_window_tokens = 8_192;
    let ordinary = platform
        .queue_background_model_turn(&context, &settings, &catalog, count_messages)
        .expect("oversized maintenance input must not poison the ordinary queue");
    assert!(ordinary.turn.binding.maintenance.is_none());
    assert_eq!(
        platform
            .memory()
            .next_model_turn()
            .unwrap()
            .unwrap()
            .turn_id,
        ordinary.turn.binding.turn_id
    );

    // A later explicitly larger profile can still compact the same source.
    // The failed preparation consumed no generation or compaction boundary.
    context.context_window_tokens = 65_536;
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_101;
    context.observed_utc_ms = settings.queued_at_ms;
    let CumulativeMemoryMaintenancePreparation::Queued(queued) = platform
        .prepare_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
    else {
        panic!("capacity refusal must leave the source eligible for later compaction");
    };
    assert_eq!(
        work(&platform, &queued)["messages"][0],
        serde_json::to_value(&source).unwrap()
    );
    assert!(queued.model_request.tools.is_empty());
    platform.verify().unwrap();
}

#[test]
fn main_compaction_preflight_does_not_hide_counter_or_source_errors() {
    let Fixture {
        _root,
        mut platform,
        mut context,
        settings,
        catalog,
        ..
    } = fixture();
    let unavailable = |_messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        Err(std::io::Error::other("fixture counter unavailable"))
    };
    assert!(matches!(
        platform.prepare_conversation_compaction(&context, &settings, &catalog, unavailable),
        Err(CumulativePlatformError::Context(ContextCompileError::TokenCounter(detail)))
            if detail.contains("fixture counter unavailable")
    ));
    context
        .continuation
        .push_str(" changed without new evidence");
    assert!(
        platform
            .prepare_conversation_compaction(&context, &settings, &catalog, count_messages)
            .is_err()
    );
    assert!(platform.memory().next_model_turn().unwrap().is_none());
    platform.verify().unwrap();
}

#[test]
fn main_curation_capacity_refusal_releases_the_batch_without_consuming_sources() {
    let original = format!("{OWNER_PROMPT}\nReference material: {}", "x".repeat(12_000));
    let Fixture {
        _root,
        config,
        mut platform,
        mut context,
        mut settings,
        ..
    } = fixture_with_prompt(47, &original);
    context.context_window_tokens = 8_192;
    context.reserved_output_tokens = 512;
    context.observed_utc_ms = T0 + 130_000;
    settings.queued_at_ms = context.observed_utc_ms;
    settings.must_start_by_ms = T0 + 190_000;
    let catalog = complete_catalog(settings.queued_at_ms);
    let CumulativeMemoryMaintenancePreparation::InputCapacityExceeded(receipt) = platform
        .prepare_conversation_curation(&context, &settings, &catalog, count_messages)
        .unwrap()
    else {
        panic!("oversized owner sources must produce a curation capacity refusal");
    };
    assert_eq!(
        receipt.observation.kind,
        ModelMemoryMaintenanceKind::Curation
    );
    let input = retained_json(&platform, receipt.observation.work_evidence_sha256);
    let lease: CurationLease = serde_json::from_value(input["lease"].clone()).unwrap();
    let inspection = platform
        .memory()
        .inspect_conversation_curation(&lease.scope, lease.lease_id)
        .unwrap();
    assert_eq!(inspection.lease, lease);
    let terminal = inspection.terminal.unwrap();
    assert_eq!(terminal.kind, CurationLeaseTerminalKind::Released);
    assert_eq!(
        serde_json::to_value(terminal.event_id).unwrap(),
        input["released_event_id"]
    );
    assert!(
        platform
            .memory()
            .active_conversation_curation(&lease.scope)
            .unwrap()
            .is_none()
    );
    assert!(platform.memory().next_model_turn().unwrap().is_none());
    assert!(platform.memory().model_permit_head().unwrap().is_none());
    drop(platform);

    let mut platform = CumulativePlatform::open(&config, T0 + 130_001).unwrap();
    for message in &lease.messages {
        assert_eq!(
            platform.memory().message(message.message_id).unwrap(),
            *message
        );
    }
    context.observed_utc_ms = T0 + 130_001;
    context.context_window_tokens = 65_536;
    settings.queued_at_ms = context.observed_utc_ms;
    settings.idempotency_key = IdempotencyKey::new();
    let CumulativeMemoryMaintenancePreparation::Queued(queued) = platform
        .prepare_conversation_curation(&context, &settings, &catalog, count_messages)
        .unwrap()
    else {
        panic!("released owner sources must remain available for a later curator");
    };
    let next_lease: CurationLease =
        serde_json::from_value(work(&platform, &queued)["lease"].clone()).unwrap();
    assert_eq!(next_lease.messages, lease.messages);
    assert_ne!(next_lease.lease_id, lease.lease_id);
    assert!(queued.model_request.tools.is_empty());
    platform.verify().unwrap();
}
