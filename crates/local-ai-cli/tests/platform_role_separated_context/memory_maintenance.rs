use super::*;
use local_ai_cli::platform::{CumulativeCompactionDisposition, CumulativeQueuedModelTurnReceipt};
use local_ai_core::MessageId;
use local_ai_memory::{
    CompactionFidelity, ContextScope, MemoryStoreError, ModelMemoryMaintenanceKind,
};

#[path = "memory_maintenance/curation.rs"]
mod curation;

#[path = "memory_maintenance/expiry.rs"]
mod expiry;

#[path = "memory_maintenance/publication.rs"]
mod publication;

#[path = "memory_maintenance/preflight.rs"]
mod preflight;

struct Fixture {
    _root: tempfile::TempDir,
    config: PlatformConfig,
    platform: CumulativePlatform,
    context: CumulativeBackgroundContextRequest,
    settings: CumulativeModelTurnSettings,
    catalog: CumulativeToolCatalog,
}

fn add_history(
    platform: &mut CumulativePlatform,
    task_id: local_ai_core::TaskId,
    first: i64,
    count: i64,
) {
    for index in 0..count {
        let at = first + index * 2;
        let retained = platform.ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: IdempotencyKey::new(), task_id,
            owner_prompt: format!("Later idea {index}: keep this note recoverable without changing the current goal. Correction: preserve the original source references."),
            owner_iana_zone: "America/Phoenix".into(), session_started_at_ms: T0,
            prompt_occurred_at_ms: at, received_at_ms: at,
        }).unwrap();
        platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: retained.followup.request.idempotency_key,
                expected_followup_evidence_sha256: retained.evidence_sha256,
                kind: OwnerFollowupDispositionKind::RetainLater,
                rationale: "Retain a later idea without amending the active goal.".into(),
                classified_at_ms: at + 1,
            })
            .unwrap();
    }
}

fn fixture() -> Fixture {
    fixture_with_history(47)
}

fn fixture_with_history(history_count: i64) -> Fixture {
    fixture_with_prompt(history_count, OWNER_PROMPT)
}

#[allow(clippy::too_many_lines)]
fn fixture_with_prompt(history_count: i64, owner_prompt: &str) -> Fixture {
    fixture_with_monitoring(history_count, owner_prompt, false)
}

#[allow(clippy::too_many_lines)]
fn fixture_with_monitoring(
    history_count: i64,
    owner_prompt: &str,
    owner_monitored: bool,
) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path().join("state"));
    let mut platform = if owner_monitored {
        CumulativePlatform::open_owner_monitored(&config, T0).unwrap()
    } else {
        CumulativePlatform::open(&config, T0).unwrap()
    };
    let key = IdempotencyKey::new();
    let mut request = proposal_request(key);
    request.owner_prompt = owner_prompt.into();
    let proposal = platform.propose_owner_task(&request).unwrap();
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposal.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .unwrap();
    let start = approved.settlement.start.unwrap();
    let node_id = start.node_bindings.by_label["compile-background-context"];
    let task_id = proposal.proposal.task_id;
    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "maintenance-main-fixture".into(),
            executable_sha256: Sha256Digest::hash(b"maintenance fixture executable"),
            host_boot_sha256: Sha256Digest::hash(b"maintenance fixture boot"),
            registered_at_ms: T0 + 4,
        })
        .unwrap();
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: WorkerLeaseId::new(),
            worker_id,
            task_id,
            lane: WorkerLane::Background,
            plan_id: start.start.plan.plan_id,
            plan_revision: start.start.plan.revision,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 5,
            expires_at_ms: T0 + 600_000,
            hard_deadline_at_ms: T0 + 1_200_000,
            reconciliation: Vec::new(),
        })
        .unwrap();
    add_history(&mut platform, task_id, T0 + 10, history_count);
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .unwrap();
    let context = CumulativeBackgroundContextRequest {
        task_id,
        node_id,
        continuation: CONTINUATION.into(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 1_000,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 102),
        context_window_tokens: 100_000,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: Vec::new(),
    };
    let settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: ModelIdentity {
            model: "maintenance-fixture".into(),
            model_revision: "r1".into(),
            artifact_sha256: Sha256Digest::hash(b"fixture only, no live inference"),
            quantization: "fixture".into(),
            runtime: "fixture-runtime".into(),
            runtime_revision: "r1".into(),
            hardware_profile: "cpu-only-test".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        selected_tools: vec![ToolName::parse("project.map").unwrap()],
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: Some(512),
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: T0 + 1_000,
        must_start_by_ms: T0 + 60_000,
        maximum_runtime_ms: 60_000,
    };
    Fixture {
        _root: root,
        config,
        platform,
        context,
        settings,
        catalog: complete_catalog(T0 + 1_000),
    }
}

fn work(
    platform: &CumulativePlatform,
    queued: &CumulativeQueuedModelTurnReceipt,
) -> serde_json::Value {
    let marker = queued.turn.binding.maintenance.unwrap();
    serde_json::from_slice(
        &platform
            .evidence()
            .read_verified(
                marker.work_evidence_sha256,
                platform
                    .evidence()
                    .verify(marker.work_evidence_sha256)
                    .unwrap()
                    .bytes,
                16 * 1024 * 1024,
            )
            .unwrap(),
    )
    .unwrap()
}

fn complete_fixture_turn(
    platform: &mut CumulativePlatform,
    queued: &CumulativeQueuedModelTurnReceipt,
    identity: &ModelIdentity,
    output: &serde_json::Value,
    at: i64,
) {
    let diagnostic = platform
        .evidence()
        .put_bytes(b"Deterministic Main fixture; no real inference or tools.")
        .unwrap();
    let dispatch = CumulativeModelDispatchRequest {
        input_idempotency_key: queued.turn.binding.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: diagnostic.sha256,
        occurred_at_ms: at,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: identity.clone(),
        calls: 0,
        panic_on_call: false,
    };
    platform
        .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
        .unwrap();
    let response = ModelResponse {
        request_id: queued.model_request.request_id,
        model: identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(output.to_string())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(queued.compiled_context.exact_input_tokens),
            output_tokens: 128,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_evidence = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).unwrap())
        .unwrap();
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: dispatch.execution_id,
            turn_id: queued.turn.binding.turn_id,
            request_id: queued.model_request.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_evidence.sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: diagnostic.sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: at + 1,
        })
        .unwrap();
    platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: dispatch.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: at + 1,
            rationale: "Settle one internal maintenance fixture.".into(),
        })
        .unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn owner_split_compaction_queues_recovers_and_merges_field_updates() {
    let Fixture {
        _root,
        config,
        mut platform,
        mut context,
        mut settings,
        catalog,
    } = fixture_with_monitoring(47, OWNER_PROMPT, true);
    let queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let envelope = work(&platform, &queued);
    assert_eq!(envelope["version"], 5);
    assert!(envelope["platform_facts"].is_object());
    assert!(envelope["semantic_messages"].is_array());
    assert!(queued.model_request.tools.is_empty());
    assert_eq!(
        queued.model_request.reasoning_effort,
        settings.reasoning_effort
    );
    let schema = &queued
        .model_request
        .output_constraint
        .as_ref()
        .unwrap()
        .json_schema;
    assert!(schema["properties"]["findings"].is_object());
    assert!(schema["properties"].get("summary").is_none());
    assert_eq!(schema["required"], serde_json::json!([]));
    let original_id: MessageId =
        serde_json::from_value(envelope["messages"][3]["message_id"].clone()).unwrap();
    let original = platform.memory().message(original_id).unwrap();
    drop(platform);
    let mut platform = CumulativePlatform::open_owner_monitored(&config, T0 + 1_005).unwrap();
    let recovered = platform
        .recover_conversation_compaction(
            settings.idempotency_key,
            &catalog,
            &settings.model_identity,
        )
        .unwrap();
    assert_eq!(recovered.turn.binding, queued.turn.binding);
    let replay = platform
        .queue_conversation_compaction(
            &context,
            &settings,
            &catalog,
            |_messages: &[ModelMessage]| -> Result<u32, Infallible> {
                panic!("restart must preserve the queued request");
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay.model_request, queued.model_request);
    complete_fixture_turn(
        &mut platform,
        &queued,
        &settings.model_identity,
        &serde_json::json!({
            "findings":"First interpretation needing revision",
            "decisions":"Keep source evidence",
            "uncertainties":"Repair is unverified",
            "next_action":"Inspect the negative case",
            "owner_changes":"Keep the original goal"
        }),
        T0 + 1_010,
    );
    let first = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    assert!(matches!(
        first.disposition,
        CumulativeCompactionDisposition::Published { .. }
    ));
    let first_key = settings.idempotency_key;
    add_history(&mut platform, context.task_id, T0 + 1_030, 32);
    context.observed_utc_ms = T0 + 1_200;
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_200;
    let second = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let rendered = serde_json::to_string(&second.model_request.messages).unwrap();
    assert!(rendered.contains("First interpretation needing revision"));
    assert!(rendered.contains("split_compaction_update_input_v5"));
    assert!(!rendered.contains("successful_reads"));
    complete_fixture_turn(
        &mut platform,
        &second,
        &settings.model_identity,
        &serde_json::json!({
            "findings":"Latest understanding after checking the source",
            "uncertainties":""
        }),
        T0 + 1_210,
    );
    let published = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    let CumulativeCompactionDisposition::Published { revision } = &published.disposition else {
        panic!("valid split response must publish");
    };
    assert_eq!(
        revision
            .blocks
            .iter()
            .filter(|block| block.content.starts_with("AI_UNDERSTANDING_V1\n"))
            .count(),
        1
    );
    let recalled = platform
        .compile_background_task_context(&context, count_messages)
        .unwrap();
    let rendered = serde_json::to_string(&recalled.messages).unwrap();
    assert!(rendered.contains("Latest understanding after checking the source"));
    assert!(!rendered.contains("First interpretation needing revision"));
    let snapshot = revision
        .blocks
        .iter()
        .find_map(|block| block.content.strip_prefix("AI_UNDERSTANDING_V1\n"))
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(snapshot).unwrap();
    assert_eq!(snapshot["decisions"], "Keep source evidence");
    assert_eq!(snapshot["next_action"], "Inspect the negative case");
    assert_eq!(snapshot["owner_changes"], "Keep the original goal");
    assert_eq!(snapshot["uncertainties"], "");
    drop(platform);
    let mut platform = CumulativePlatform::open_owner_monitored(&config, T0 + 1_300).unwrap();
    assert_eq!(platform.memory().message(original_id).unwrap(), original);
    assert_eq!(
        platform.apply_conversation_compaction(first_key).unwrap(),
        first
    );
    assert_eq!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .unwrap(),
        published
    );
    add_history(&mut platform, context.task_id, T0 + 1_400, 32);
    context.observed_utc_ms = T0 + 1_600;
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_600;
    let unchanged = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    complete_fixture_turn(
        &mut platform,
        &unchanged,
        &settings.model_identity,
        &serde_json::json!({}),
        T0 + 1_610,
    );
    let unchanged = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    let CumulativeCompactionDisposition::Published { revision } = unchanged.disposition else {
        panic!("empty update must preserve the previous snapshot");
    };
    let retained = revision
        .blocks
        .iter()
        .find_map(|block| block.content.strip_prefix("AI_UNDERSTANDING_V1\n"))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(retained).unwrap(),
        snapshot
    );
    platform.verify().unwrap();
}

#[test]
fn split_field_updates_require_initial_next_action_and_retain_raw_sources_on_rejection() {
    let Fixture {
        _root,
        mut platform,
        context,
        settings,
        catalog,
        ..
    } = fixture_with_monitoring(47, OWNER_PROMPT, true);
    let queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let envelope = work(&platform, &queued);
    let original_id: MessageId =
        serde_json::from_value(envelope["messages"][3]["message_id"].clone()).unwrap();
    let original = platform.memory().message(original_id).unwrap();
    complete_fixture_turn(
        &mut platform,
        &queued,
        &settings.model_identity,
        &serde_json::json!({"findings":"No next action supplied"}),
        T0 + 1_010,
    );
    let rejected = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    assert!(matches!(
        rejected.disposition,
        CumulativeCompactionDisposition::RejectedProposal { .. }
    ));
    assert_eq!(platform.memory().message(original_id).unwrap(), original);
    platform.verify().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn main_compaction_keeps_exact_sources_and_recovers_publication_after_restart() {
    let Fixture {
        _root,
        config,
        mut platform,
        mut context,
        mut settings,
        catalog,
    } = fixture();
    let queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    assert!(queued.model_request.tools.is_empty());
    assert_eq!(
        queued.model_request.reasoning_effort,
        settings.reasoning_effort
    );
    assert_eq!(
        queued.model_request.max_reasoning_tokens,
        settings.max_reasoning_tokens
    );
    assert!(queued.turn.binding.conversation.is_none());
    assert_eq!(
        queued.turn.binding.maintenance.unwrap().kind,
        ModelMemoryMaintenanceKind::Compaction
    );
    assert!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .is_err()
    );
    let envelope = work(&platform, &queued);
    let messages = envelope["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 32);
    let source_id: MessageId = serde_json::from_value(messages[3]["message_id"].clone()).unwrap();
    let original = platform.memory().message(source_id).unwrap();
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 1_005).unwrap();
    let recovered_pending = platform
        .recover_conversation_compaction(
            settings.idempotency_key,
            &complete_catalog(T0 + 1_005),
            &settings.model_identity,
        )
        .unwrap();
    assert_eq!(recovered_pending.turn.head.status, ModelTurnStatus::Queued);
    assert_eq!(recovered_pending.turn.binding, queued.turn.binding);
    complete_fixture_turn(
        &mut platform,
        &queued,
        &settings.model_identity,
        &serde_json::json!({
            "summary":"Later ideas remain recoverable. Preserve source references and the existing goal.",
            "exact_facts":[{"source_key":"S3","kind":"instruction"}]
        }),
        T0 + 1_010,
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 1_020).unwrap();
    let fresh_catalog = complete_catalog(T0 + 1_020);
    assert_ne!(
        fresh_catalog.receipt().integrity_sha256,
        catalog.receipt().integrity_sha256
    );
    let recovered = platform
        .recover_conversation_compaction(
            settings.idempotency_key,
            &fresh_catalog,
            &settings.model_identity,
        )
        .unwrap();
    assert_eq!(recovered.turn.binding, queued.turn.binding);
    let mut wrong_model = settings.model_identity.clone();
    wrong_model.model_revision = "unaccepted-revision".into();
    assert!(
        platform
            .recover_conversation_compaction(settings.idempotency_key, &fresh_catalog, &wrong_model)
            .is_err()
    );
    let replay = platform
        .queue_conversation_compaction(
            &context,
            &settings,
            &catalog,
            |_messages: &[ModelMessage]| -> Result<u32, Infallible> {
                panic!("restart must reuse the exact compiled request");
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay.turn.binding, queued.turn.binding);
    assert_eq!(replay.model_request, queued.model_request);
    let first = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    let CumulativeCompactionDisposition::Published { revision } = &first.disposition else {
        panic!("published")
    };
    assert_eq!(revision.blocks[0].content, original.content);
    assert_eq!(revision.blocks[0].fidelity, CompactionFidelity::Exact);
    assert_eq!(revision.blocks[1].fidelity, CompactionFidelity::Derived);
    assert_eq!(platform.memory().message(source_id).unwrap(), original);
    assert!(matches!(
        platform
            .memory()
            .message(MessageId::from_uuid(queued.turn.binding.turn_id.as_uuid())),
        Err(MemoryStoreError::NotFound)
    ));
    let first_key = settings.idempotency_key;
    add_history(&mut platform, context.task_id, T0 + 1_030, 32);
    context.observed_utc_ms = T0 + 1_200;
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 1_200;
    let second_queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    complete_fixture_turn(
        &mut platform,
        &second_queued,
        &settings.model_identity,
        &serde_json::json!({"summary":"Additional later ideas are retained.","exact_facts":[]}),
        T0 + 1_210,
    );
    let second = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    let CumulativeCompactionDisposition::Published { revision: newer } = &second.disposition else {
        panic!("published")
    };
    assert_eq!(newer.blocks[0].content, revision.blocks[0].content);
    assert_eq!(newer.blocks[1].content, revision.blocks[1].content);
    assert_eq!(
        platform.apply_conversation_compaction(first_key).unwrap(),
        first
    );
    assert_eq!(
        platform
            .memory()
            .current_compaction(&newer.scope, newer.conversation_id, newer.branch_id)
            .unwrap(),
        **newer
    );
    assert!(
        platform
            .queue_conversation_compaction(
                &context,
                &CumulativeModelTurnSettings {
                    owned_tool_state: None,
                    numbered_arguments: false, readable_arguments: false,
                    auto_thinking: false,
                    thinking_budget_percent: None,
                    tool_interface_v2: false,
                    idempotency_key: IdempotencyKey::new(),
                    ..settings.clone()
                },
                &catalog,
                count_messages
            )
            .unwrap()
            .is_none()
    );
    let recalled = platform
        .compile_background_task_context(&context, count_messages)
        .unwrap();
    assert!(
        serde_json::to_string(&recalled.messages)
            .unwrap()
            .contains("Additional later ideas are retained.")
    );
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 1_300).unwrap();
    assert_eq!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .unwrap(),
        second
    );
    assert_eq!(
        platform.apply_conversation_compaction(first_key).unwrap(),
        first
    );
    platform.verify().unwrap();
}

#[test]
fn main_compaction_rejects_a_foreign_citation_without_advancing_history() {
    let Fixture {
        _root,
        config,
        mut platform,
        context,
        settings,
        catalog,
    } = fixture();
    let active = platform.memory().active_goal_plan(context.task_id).unwrap();
    let source = platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    let scope = ContextScope {
        owner_id: active.goal.owner_id,
        profile_id: active.goal.profile_id,
        project_id: active.goal.project_id,
        conversation_id: Some(active.goal.conversation_id),
    };
    let queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    complete_fixture_turn(
        &mut platform,
        &queued,
        &settings.model_identity,
        &serde_json::json!({
            "summary":"Unsupported exact fact.", "exact_facts":[{"source_key":"S99","kind":"evidence"}]
        }),
        T0 + 1_010,
    );
    let receipt = platform
        .apply_conversation_compaction(settings.idempotency_key)
        .unwrap();
    assert!(matches!(
        receipt.disposition,
        CumulativeCompactionDisposition::RejectedProposal { .. }
    ));
    assert!(matches!(
        platform
            .memory()
            .current_compaction(&scope, source.conversation_id, source.branch_id),
        Err(MemoryStoreError::NotFound)
    ));
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 1_020).unwrap();
    assert_eq!(
        platform
            .apply_conversation_compaction(settings.idempotency_key)
            .unwrap(),
        receipt
    );
    assert_eq!(
        platform
            .memory()
            .visible_message_page(source.conversation_id, source.branch_id, None, 100)
            .unwrap()
            .messages
            .len(),
        48
    );
    platform.verify().unwrap();
}

#[test]
fn main_compaction_waits_losslessly_and_then_advances_by_a_full_batch() {
    let Fixture {
        _root,
        mut platform,
        context,
        settings,
        catalog,
        ..
    } = fixture_with_history(16);
    let visible = platform
        .compile_background_task_context(&context, count_messages)
        .unwrap();
    let visible_system = text(&visible.messages[0]);
    assert!(visible_system.contains("Later idea 0"));
    assert!(visible_system.contains("Later idea 15"));
    assert!(!visible_system.contains("bounded_uncompacted_conversation_gap_v1"));
    assert!(
        platform
            .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
            .unwrap()
            .is_none(),
        "a fully visible partial batch must not spend a model turn"
    );

    add_history(&mut platform, context.task_id, T0 + 100, 15);
    let queued = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .expect("a full old-message batch must compact");
    let retained_work = work(&platform, &queued);
    assert_eq!(retained_work["version"], 3);
    assert_eq!(retained_work["messages"].as_array().unwrap().len(), 16);
    let rendered = queued
        .model_request
        .messages
        .iter()
        .map(text)
        .collect::<String>();
    assert!(rendered.contains("compaction_source_history_v3"));
    assert!(rendered.contains("reloadable_from_retained_source"));
}

#[test]
fn main_compaction_shrinks_an_exact_overflowing_chunk_and_keeps_recent_history() {
    let Fixture {
        _root,
        mut platform,
        mut context,
        mut settings,
        catalog,
        ..
    } = fixture();
    let full = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    context.context_window_tokens =
        full.compiled_context.exact_input_tokens / 2 + context.reserved_output_tokens;
    settings.idempotency_key = IdempotencyKey::new();
    let bounded = platform
        .queue_conversation_compaction(&context, &settings, &catalog, count_messages)
        .unwrap()
        .unwrap();
    let count = work(&platform, &bounded)["messages"]
        .as_array()
        .unwrap()
        .len();
    assert!(count > 0 && count < 32);
    assert!(
        bounded.compiled_context.exact_input_tokens
            <= bounded.compiled_context.maximum_input_tokens
    );
    assert_ne!(bounded.turn.binding.turn_id, full.turn.binding.turn_id);
}
