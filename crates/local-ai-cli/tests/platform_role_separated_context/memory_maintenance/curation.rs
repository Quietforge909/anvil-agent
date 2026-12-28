use super::*;
use local_ai_cli::platform::CumulativeCurationDisposition;
use local_ai_core::CurationLeaseId;
use local_ai_memory::{
    CurationLease, CurationLeaseTerminalKind, CurationSourceSelection,
    ExternalContextExposureCreate, ExternalContextKind, MemoryAuthority, MemoryControlsUpdate,
    MemoryStore, MessageRole, NewMessage,
};

pub(super) fn curation_fixture() -> Fixture {
    let mut fixture = fixture_with_history(0);
    for (index, preference) in [
        "I prefer concise answers.",
        "Use short explanations for me.",
    ]
    .iter()
    .enumerate()
    {
        let at = T0 + 10 + i64::try_from(index).unwrap() * 2;
        let retained = fixture
            .platform
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: IdempotencyKey::new(),
                task_id: fixture.context.task_id,
                owner_prompt: (*preference).into(),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at,
                received_at_ms: at,
            })
            .unwrap();
        fixture
            .platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: retained.followup.request.idempotency_key,
                expected_followup_evidence_sha256: retained.evidence_sha256,
                kind: OwnerFollowupDispositionKind::AnswerOnly,
                rationale: "Acknowledge the preference without changing the plan.".into(),
                classified_at_ms: at + 1,
            })
            .unwrap();
    }
    fixture.context.observed_utc_ms = T0 + 130_000;
    fixture.settings.queued_at_ms = T0 + 130_000;
    fixture.settings.must_start_by_ms = T0 + 190_000;
    fixture.catalog = complete_catalog(T0 + 130_000);
    fixture
}

pub(super) fn fixture_scope(fixture: &Fixture) -> ContextScope {
    let active = fixture
        .platform
        .memory()
        .active_goal_plan(fixture.context.task_id)
        .unwrap();
    ContextScope {
        owner_id: active.goal.owner_id,
        profile_id: active.goal.profile_id,
        project_id: active.goal.project_id,
        conversation_id: Some(active.goal.conversation_id),
    }
}

fn set_proposals(fixture: &Fixture, enabled: bool, at: i64) {
    let scope = fixture_scope(fixture);
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, at).unwrap();
    let current = memory
        .memory_controls(scope.owner_id, scope.profile_id)
        .unwrap();
    memory
        .update_memory_controls(&MemoryControlsUpdate {
            event_id: EventId::new(),
            owner_id: scope.owner_id,
            profile_id: scope.profile_id,
            expected_version: current.version,
            expected_integrity_sha256: current.integrity_sha256,
            recall_enabled: current.recall_enabled,
            proposals_enabled: enabled,
            occurred_at_ms: at,
        })
        .unwrap();
}

#[test]
fn main_curation_recovers_a_legacy_claim_without_reinterpreting_its_sources() {
    let mut fixture = curation_fixture();
    let scope = fixture_scope(&fixture);
    let active = fixture
        .platform
        .memory()
        .active_goal_plan(fixture.context.task_id)
        .unwrap();
    let source = fixture
        .platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0 + 20).unwrap();
    let assistant = memory
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: source.conversation_id,
            branch_id: source.branch_id,
            role: MessageRole::Assistant,
            content: "LEGACY_ASSISTANT_CURATION_CANARY".into(),
            occurred_at_ms: T0 + 20,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .unwrap();
    let lease = memory
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::from_uuid(fixture.settings.idempotency_key.as_uuid()),
            EventId::new(),
            fixture.settings.queued_at_ms,
            local_ai_memory::CurationPolicy::default(),
        )
        .unwrap()
        .unwrap();
    assert!(lease.messages.contains(&assistant));
    assert_eq!(lease.source_selection, CurationSourceSelection::AllMessages);
    drop(memory);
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
    let retained = work(&fixture.platform, &queued);
    assert!(
        retained["lease"].get("source_selection").is_none(),
        "legacy serialized shape stays unchanged"
    );
    assert_eq!(
        serde_json::from_value::<CurationLease>(retained["lease"].clone()).unwrap(),
        lease
    );
    assert!(
        !serde_json::to_string(&queued.model_request.messages)
            .unwrap()
            .contains("LEGACY_ASSISTANT_CURATION_CANARY")
    );
    complete_fixture_turn(
        &mut fixture.platform,
        &queued,
        &fixture.settings.model_identity,
        &proposal(&lease),
        T0 + 130_010,
    );
    let Fixture {
        _root,
        config,
        platform,
        settings,
        ..
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_020).unwrap();
    let replay = platform
        .recover_conversation_curation(
            settings.idempotency_key,
            &complete_catalog(T0 + 130_020),
            &settings.model_identity,
        )
        .unwrap();
    assert_eq!(replay.turn.binding, queued.turn.binding);
    assert_eq!(replay.model_request, queued.model_request);
    assert!(matches!(
        platform
            .apply_conversation_curation(settings.idempotency_key)
            .unwrap()
            .disposition,
        CumulativeCurationDisposition::Settled { .. }
    ));
    platform.verify().unwrap();
}

fn proposal(lease: &CurationLease) -> serde_json::Value {
    serde_json::json!({"proposals":[{
        "topic_key":"response.concise", "relation":"new", "scope_kind":"profile", "kind":"preference",
        "content":"The owner prefers concise answers.",
        "source_message_ids":[lease.messages.iter().find(|message| message.content == "I prefer concise answers.").unwrap().message_id],
        "confidence_micros":900_000, "importance_micros":700_000,
        "confidence_reason":"An owner-authored message directly states this preference."
    }]})
}

#[test]
#[allow(clippy::too_many_lines)]
fn main_curation_recovers_claim_queue_and_settlement_without_repeating_generation() {
    let mut fixture = curation_fixture();
    let scope = fixture_scope(&fixture);
    let key = fixture.settings.idempotency_key;
    // A failed exact counter leaves a recoverable claim, with no queued turn.
    assert!(
        fixture
            .platform
            .queue_conversation_curation(
                &fixture.context,
                &fixture.settings,
                &fixture.catalog,
                |_: &[ModelMessage]| Err::<u32, _>(std::io::Error::other(
                    "counter interrupted before queue commit"
                ))
            )
            .is_err()
    );
    let original = fixture
        .platform
        .memory()
        .active_conversation_curation(&scope)
        .unwrap()
        .unwrap();
    assert_eq!(
        original.lease.lease_id,
        CurationLeaseId::from_uuid(key.as_uuid())
    );
    assert!(
        fixture
            .platform
            .memory()
            .bound_model_turn(key, fixture.platform.evidence())
            .unwrap()
            .is_none()
    );
    let Fixture {
        _root,
        config,
        platform,
        context,
        settings,
        catalog,
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_001).unwrap();
    let queued = platform
        .queue_conversation_curation(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let retained: CurationLease =
        serde_json::from_value(work(&platform, &queued)["lease"].clone()).unwrap();
    assert_eq!(retained, original.lease);
    assert_eq!(
        queued.turn.binding.maintenance.unwrap().kind,
        ModelMemoryMaintenanceKind::Curation
    );
    assert!(queued.turn.binding.conversation.is_none());
    assert!(queued.model_request.tools.is_empty());
    assert!(queued.model_request.historical_tool_names.is_empty());
    assert_eq!(
        queued.model_request.reasoning_effort,
        settings.reasoning_effort
    );
    assert_eq!(
        queued.model_request.max_reasoning_tokens,
        settings.max_reasoning_tokens
    );
    assert!(platform.apply_conversation_curation(key).is_err());
    assert!(
        platform
            .recover_conversation_compaction(key, &catalog, &settings.model_identity)
            .is_err()
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_005).unwrap();
    let recovered = platform
        .recover_conversation_curation(
            key,
            &complete_catalog(T0 + 130_005),
            &settings.model_identity,
        )
        .unwrap();
    assert_eq!(recovered.turn.binding, queued.turn.binding);
    assert_eq!(recovered.model_request, queued.model_request);
    let mut changed = settings.model_identity.clone();
    changed.artifact_sha256 = Sha256Digest::hash(b"different model artifact");
    assert!(
        platform
            .recover_conversation_curation(key, &catalog, &changed)
            .is_err()
    );
    complete_fixture_turn(
        &mut platform,
        &queued,
        &settings.model_identity,
        &proposal(&retained),
        T0 + 130_010,
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_020).unwrap();
    let application = platform.apply_conversation_curation(key).unwrap();
    let CumulativeCurationDisposition::Settled { topic_ids } = &application.disposition else {
        panic!("valid owner preference must settle")
    };
    assert_eq!(topic_ids.len(), 1);
    let topic = platform.memory().current_topic(topic_ids[0]).unwrap();
    assert!(!topic.explicit_owner);
    let memory = platform
        .memory()
        .current_memory(topic.current_memory.memory_id)
        .unwrap();
    assert_eq!(memory.authority, MemoryAuthority::ModelProposal);
    assert_eq!(memory.content, "The owner prefers concise answers.");
    assert!(
        platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap()
            .is_none()
    );
    let after = platform.verify().unwrap();
    let replay = platform
        .queue_conversation_curation(
            &context,
            &settings,
            &catalog,
            |_: &[ModelMessage]| -> Result<u32, Infallible> {
                panic!("settled replay must not retokenize")
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay.turn.binding, queued.turn.binding);
    assert_eq!(
        platform.apply_conversation_curation(key).unwrap(),
        application
    );
    assert_eq!(
        serde_json::to_value(platform.verify().unwrap()).unwrap(),
        serde_json::to_value(after).unwrap()
    );
    assert!(
        platform
            .memory()
            .visible_message_page(
                retained.conversation_id,
                retained.messages[0].branch_id,
                None,
                100
            )
            .unwrap()
            .messages
            .iter()
            .all(|message| message.role != MessageRole::Assistant)
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_030).unwrap();
    assert_eq!(
        platform.apply_conversation_curation(key).unwrap(),
        application
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep rejection, release and exact-source retry in one lifecycle.
fn main_curation_rejects_invalid_or_disabled_proposals_without_skipping_sources() {
    for rejection in ["foreign", "assistant", "secret", "disabled"] {
        let mut fixture = curation_fixture();
        let scope = fixture_scope(&fixture);
        let active = fixture
            .platform
            .memory()
            .active_goal_plan(fixture.context.task_id)
            .unwrap();
        let source = fixture
            .platform
            .memory()
            .message(active.goal.source_message_id)
            .unwrap();
        let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0 + 20).unwrap();
        let assistant = memory
            .append_message(&NewMessage {
                message_id: MessageId::new(),
                conversation_id: source.conversation_id,
                branch_id: source.branch_id,
                role: MessageRole::Assistant,
                content: "ASSISTANT_CURATOR_INPUT_CANARY".into(),
                occurred_at_ms: fixture.settings.queued_at_ms - 1,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            })
            .unwrap();
        drop(memory);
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
        assert!(
            !serde_json::to_string(&queued.model_request.messages)
                .unwrap()
                .contains("ASSISTANT_CURATOR_INPUT_CANARY")
        );
        let lease: CurationLease =
            serde_json::from_value(work(&fixture.platform, &queued)["lease"].clone()).unwrap();
        assert_eq!(
            lease.source_selection,
            CurationSourceSelection::OwnerMessages
        );
        assert!(!lease.messages.contains(&assistant));
        assert_eq!(
            fixture
                .platform
                .memory()
                .message(assistant.message_id)
                .unwrap(),
            assistant
        );
        let mut output = proposal(&lease);
        match rejection {
            "foreign" => {
                output["proposals"][0]["source_message_ids"] =
                    serde_json::json!([MessageId::new()]);
            }
            "assistant" => {
                output["proposals"][0]["source_message_ids"] =
                    serde_json::json!([assistant.message_id]);
            }
            "secret" => {
                output["proposals"][0]["content"] =
                    serde_json::json!("api_key = 'abcdefghijklmno'");
            }
            "disabled" => set_proposals(&fixture, false, T0 + 130_005),
            _ => unreachable!(),
        }
        complete_fixture_turn(
            &mut fixture.platform,
            &queued,
            &fixture.settings.model_identity,
            &output,
            T0 + 130_010,
        );
        let application = fixture
            .platform
            .apply_conversation_curation(fixture.settings.idempotency_key)
            .unwrap();
        assert_eq!(
            application.disposition,
            if rejection == "disabled" {
                CumulativeCurationDisposition::NotApplied
            } else {
                CumulativeCurationDisposition::RejectedProposal
            },
            "{rejection}"
        );
        let inspection = fixture
            .platform
            .memory()
            .inspect_conversation_curation(&scope, lease.lease_id)
            .unwrap();
        assert_eq!(
            inspection.terminal.unwrap().kind,
            CurationLeaseTerminalKind::Released
        );
        if rejection == "disabled" {
            set_proposals(&fixture, true, T0 + 130_050);
        }
        let mut settings = fixture.settings.clone();
        settings.idempotency_key = IdempotencyKey::new();
        settings.queued_at_ms += 100;
        let next = fixture
            .platform
            .queue_conversation_curation(
                &fixture.context,
                &settings,
                &fixture.catalog,
                count_messages,
            )
            .unwrap()
            .unwrap();
        let next_lease: CurationLease =
            serde_json::from_value(work(&fixture.platform, &next)["lease"].clone()).unwrap();
        assert_eq!(next_lease.messages, lease.messages);
        assert_eq!(next_lease.after_seq, lease.after_seq);
        assert_eq!(
            fixture
                .platform
                .apply_conversation_curation(fixture.settings.idempotency_key)
                .unwrap(),
            application
        );
        fixture.platform.verify().unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn main_curation_recovers_failed_generation_cleanup_after_restart() {
    let mut fixture = curation_fixture();
    let scope = fixture_scope(&fixture);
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
    fixture
        .platform
        .recover_failed_conversation_curation(key)
        .unwrap();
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
    let failure = fixture
        .platform
        .evidence()
        .put_bytes(b"Fixture inference failed after dispatch; no live model was used.")
        .unwrap();
    let dispatch = CumulativeModelDispatchRequest {
        input_idempotency_key: key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: failure.sha256,
        occurred_at_ms: T0 + 130_010,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: fixture.settings.model_identity.clone(),
        calls: 0,
        panic_on_call: false,
    };
    fixture
        .platform
        .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
        .unwrap();
    fixture
        .platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: dispatch.execution_id,
            turn_id: queued.turn.binding.turn_id,
            request_id: queued.model_request.request_id,
            outcome: ModelTurnOutcome::Failed,
            response_evidence_sha256: None,
            failure_evidence_sha256: Some(failure.sha256),
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: failure.sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: T0 + 130_011,
        })
        .unwrap();
    fixture
        .platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: dispatch.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 130_011,
            rationale: "Retain fixture failure before claim cleanup.".into(),
        })
        .unwrap();
    let Fixture {
        _root,
        config,
        platform,
        context,
        mut settings,
        catalog,
    } = fixture;
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 130_020).unwrap();
    assert!(platform.apply_conversation_curation(key).is_err());
    platform.recover_failed_conversation_curation(key).unwrap();
    assert!(
        platform
            .memory()
            .active_conversation_curation(&scope)
            .unwrap()
            .is_none()
    );
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 130_030;
    let next = platform
        .queue_conversation_curation(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let next_lease: CurationLease =
        serde_json::from_value(work(&platform, &next)["lease"].clone()).unwrap();
    assert_eq!(next_lease.messages, lease.messages);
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
    platform.verify().unwrap();
}

#[test]
fn main_curation_cannot_apply_a_completed_response_after_external_exposure_cancels_its_claim() {
    let mut fixture = curation_fixture();
    let scope = fixture_scope(&fixture);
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
    let mut memory = MemoryStore::open(&fixture.platform.layout().memory, T0 + 130_002).unwrap();
    memory
        .record_external_context_exposure(&ExternalContextExposureCreate {
            exposure_id: EventId::new(),
            authorizing_owner_id: scope.owner_id,
            conversation_id: lease.conversation_id,
            branch_id: lease.messages[0].branch_id,
            context_kind: ExternalContextKind::Browser,
            source_id: "browser-source".into(),
            source_sha256: Sha256Digest::hash(b"external source enters conversation"),
            observed_at_ms: T0 + 130_002,
            recorded_at_ms: T0 + 130_003,
        })
        .unwrap();
    drop(memory);
    complete_fixture_turn(
        &mut fixture.platform,
        &queued,
        &fixture.settings.model_identity,
        &proposal(&lease),
        T0 + 130_010,
    );
    let result = fixture
        .platform
        .apply_conversation_curation(fixture.settings.idempotency_key)
        .unwrap();
    assert_eq!(
        result.disposition,
        CumulativeCurationDisposition::NotApplied
    );
    assert_eq!(
        fixture
            .platform
            .apply_conversation_curation(fixture.settings.idempotency_key)
            .unwrap(),
        result
    );
    let settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        ..fixture.settings.clone()
    };
    assert!(
        fixture
            .platform
            .queue_conversation_curation(
                &fixture.context,
                &settings,
                &fixture.catalog,
                count_messages
            )
            .unwrap()
            .is_none()
    );
    fixture.platform.verify().unwrap();
}
