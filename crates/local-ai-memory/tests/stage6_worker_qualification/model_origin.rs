use super::*;
use local_ai_controller::{ActionObservation, ActionStatus};
use local_ai_core::{
    ContentPart, FinishReason, IncompleteToolCall, JobId, ModelRequestPreflight, ModelResponse,
    ModelRole, TokenUsage, ToolCallProposal, ToolDefinition,
};
use local_ai_memory::{
    ActionAttemptModelOrigin, LaterSuccessfulBackgroundModelActionQuery, ModelRuntimeDisposition,
    ModelTurnConversationBinding, ModelTurnDispatchBindingDraft, ModelTurnDispatchPreparation,
    ModelTurnTerminalResultDraft, ModelTurnTerminalSettlement,
    SuccessfulBackgroundModelActionQuery,
};

#[path = "model_origin/lease_handoff_tests.rs"]
mod lease_handoff_tests;

#[path = "model_origin/projection_tests.rs"]
mod projection_tests;

#[path = "model_origin/writer_recovery_tests.rs"]
mod writer_recovery_tests;
#[path = "model_origin/automatic_load_tests.rs"]
mod automatic_load_tests;

#[test]
#[allow(clippy::too_many_lines)]
fn model_action_origin_rejects_unsettled_or_changed_calls_and_recovers_after_restart() {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(&mut store, worker_id, "model-origin-worker", BASE_MS + 10);
    store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "process.job.start".into(),
        arguments: serde_json::json!({"argv": ["true"], "environment": {"a": 1, "z": 2}}),
    };
    let (origin, settlement) = prepare_terminal_call(&fixture, &mut store, &call);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker_id,
        lease_id,
        attempt_id,
        BASE_MS + 400,
        "unit:model-origin",
    );
    let mut preparation = fixture.attempt_preparation(
        &store,
        attempt_id,
        ActionId::from_uuid(call.call_id.as_uuid()),
        BASE_MS + 450,
    );
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());
    assert!(matches!(
        store.prepare_action_attempt(&preparation),
        Err(MemoryStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&preparation, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(matches!(
        store.action_attempt(attempt_id),
        Err(MemoryStoreError::NotFound)
    ));
    assert_eq!(
        store.model_turn_head(origin.model_turn_id).unwrap().status,
        ModelTurnStatus::Running
    );

    store
        .settle_model_turn_terminal_result(&settlement, &fixture.evidence)
        .unwrap();
    let mut wrong = preparation.clone();
    wrong.attempt.arguments_sha256 = Sha256Digest::hash(b"a different command");
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&wrong, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    wrong = preparation.clone();
    wrong.attempt.tool_name = "process.job.status".into();
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&wrong, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    wrong = preparation.clone();
    wrong.attempt.catalog_revision += 1;
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&wrong, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    wrong = preparation.clone();
    wrong.attempt.model_origin.as_mut().unwrap().call_id = MessageId::new();
    wrong.attempt.controller_action_id =
        ActionId::from_uuid(wrong.attempt.model_origin.unwrap().call_id.as_uuid());
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&wrong, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(matches!(
        store.action_attempt(attempt_id),
        Err(MemoryStoreError::NotFound)
    ));

    let prepared = store
        .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
        .unwrap();
    assert_eq!(
        store
            .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
            .unwrap(),
        prepared
    );
    let evidence_sha256 = fixture.checkpoint_evidence.sha256;
    let launch = ActionAttemptTransition {
        event_id: EventId::new(),
        attempt_id,
        expected_state: ActionAttemptState::Prepared,
        expected_event_count: 1,
        state: ActionAttemptState::Launched,
        occurred_at_ms: BASE_MS + 451,
        result_sha256: None,
        evidence_sha256,
        rationale: "exact call launch".into(),
    };
    store
        .transition_action_attempt(&launch, &fixture.evidence)
        .unwrap();
    let observation = ActionObservation {
        action_id: preparation.attempt.controller_action_id,
        status: ActionStatus::Passed,
        summary: "command exited successfully".into(),
        output: serde_json::json!({"exit_code": 0}),
        evidence_sha256: Some(evidence_sha256),
    };
    let observed = ActionAttemptTransition {
        event_id: EventId::new(),
        expected_state: ActionAttemptState::Launched,
        expected_event_count: 2,
        state: ActionAttemptState::Observed,
        occurred_at_ms: BASE_MS + 452,
        result_sha256: Some(put_json(&fixture.evidence, &observation)),
        rationale: "exact command observation".into(),
        ..launch
    };
    let observed_receipt = store
        .transition_action_attempt(&observed, &fixture.evidence)
        .unwrap();
    drop(store);
    let mut store = MemoryStore::open(&fixture.database, BASE_MS + 500).unwrap();
    assert_eq!(
        store
            .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
            .unwrap(),
        prepared
    );
    assert_eq!(
        store
            .transition_action_attempt(&observed, &fixture.evidence)
            .unwrap(),
        observed_receipt
    );
    let recovered = store
        .recent_background_model_actions(
            fixture.task_id,
            fixture.start.plan.nodes[0].node_id,
            fixture.start.goal.source_message_id,
            BASE_MS + 500,
            &fixture.evidence,
        )
        .unwrap();
    assert_eq!(
        recovered,
        vec![prepared.attempt.clone()],
        "runner-owned references are unnecessary after restart"
    );
    let successful_query = SuccessfulBackgroundModelActionQuery {
        task_id: fixture.task_id,
        node_id: fixture.start.plan.nodes[0].node_id,
        source_message_id: fixture.start.goal.source_message_id,
        observed_at_ms: BASE_MS + 500,
        tool_name: &prepared.attempt.tool_name,
        arguments_sha256: prepared.attempt.arguments_sha256,
        workspace_state_sha256: prepared.attempt.workspace_state_sha256,
        runtime_profile_evidence_sha256: prepared.attempt.runtime_profile_evidence_sha256,
        input_schema_sha256: prepared.attempt.input_schema_sha256,
        configuration_sha256: prepared.attempt.configuration_sha256,
        isolation_profile_sha256: prepared.attempt.isolation_profile_sha256,
    };
    assert_eq!(
        store
            .successful_background_model_action(&successful_query, &fixture.evidence)
            .unwrap(),
        Some(prepared.attempt.clone())
    );
    assert_eq!(
        store
            .later_successful_background_model_action(
                &LaterSuccessfulBackgroundModelActionQuery {
                    task_id: fixture.task_id,
                    node_id: fixture.start.plan.nodes[0].node_id,
                    source_message_id: fixture.start.goal.source_message_id,
                    observed_at_ms: BASE_MS + 500,
                    tool_name: &prepared.attempt.tool_name,
                    after_prepared_at_ms: prepared.attempt.prepared_at_ms - 1,
                    after_attempt_id: ActionAttemptId::new(),
                },
                &fixture.evidence,
            )
            .unwrap(),
        Some(prepared.attempt.clone())
    );
    assert_eq!(
        store
            .later_successful_background_model_actions(
                &LaterSuccessfulBackgroundModelActionQuery {
                    task_id: fixture.task_id,
                    node_id: fixture.start.plan.nodes[0].node_id,
                    source_message_id: fixture.start.goal.source_message_id,
                    observed_at_ms: BASE_MS + 500,
                    tool_name: &prepared.attempt.tool_name,
                    after_prepared_at_ms: prepared.attempt.prepared_at_ms - 1,
                    after_attempt_id: ActionAttemptId::new(),
                },
                &fixture.evidence,
            )
            .unwrap(),
        vec![prepared.attempt.clone()]
    );
    assert!(
        store
            .later_successful_background_model_action(
                &LaterSuccessfulBackgroundModelActionQuery {
                    task_id: fixture.task_id,
                    node_id: fixture.start.plan.nodes[0].node_id,
                    source_message_id: fixture.start.goal.source_message_id,
                    observed_at_ms: BASE_MS + 500,
                    tool_name: &prepared.attempt.tool_name,
                    after_prepared_at_ms: prepared.attempt.prepared_at_ms,
                    after_attempt_id: prepared.attempt.attempt_id,
                },
                &fixture.evidence,
            )
            .unwrap()
            .is_none()
    );
    let mut changed_workspace_query = successful_query;
    changed_workspace_query.workspace_state_sha256 = Sha256Digest::hash(b"changed workspace");
    assert!(
        store
            .successful_background_model_action(&changed_workspace_query, &fixture.evidence)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .recent_background_model_actions(
                fixture.task_id,
                fixture.start.plan.nodes[0].node_id,
                fixture.start.goal.source_message_id,
                BASE_MS + 451,
                &fixture.evidence
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .recent_background_model_actions(
                fixture.task_id,
                fixture.start.plan.nodes[0].node_id,
                MessageId::new(),
                BASE_MS + 500,
                &fixture.evidence
            )
            .is_err()
    );
    assert_eq!(
        store
            .action_attempt_model_conversation(attempt_id, &fixture.evidence)
            .unwrap()
            .unwrap()
            .branch_id,
        fixture.branch_id
    );

    // A new controller attempt cannot execute the same immutable model call again.
    let duplicate_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker_id,
        lease_id,
        duplicate_id,
        BASE_MS + 600,
        "unit:duplicate-call",
    );
    let worker = store
        .worker_lease_head(fixture.task_id, WorkerLane::Background)
        .unwrap();
    let mut duplicate = preparation.clone();
    duplicate.event_id = EventId::new();
    duplicate.attempt.attempt_id = duplicate_id;
    duplicate.attempt.prepared_at_ms = BASE_MS + 650;
    duplicate.attempt.checkpoint_id = worker.last_checkpoint_id;
    duplicate.attempt.checkpoint_sha256 = worker.last_checkpoint_sha256;
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&duplicate, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert_eq!(
        store
            .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
            .unwrap(),
        prepared
    );
    store.logical_integrity_report(&fixture.evidence).unwrap();
}

#[test]
fn output_limited_draft_append_origin_is_bound_to_recovery_evidence() {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(
        &mut store,
        worker_id,
        "output-limited-origin-worker",
        BASE_MS + 10,
    );
    store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "draft.append".into(),
        arguments: serde_json::json!({
            "draft_id": MessageId::new(),
            "expected_version": 1,
            "expected_offset": 0,
            "text": "retained complete line\n",
        }),
    };
    let incomplete_arguments =
        r#"{"draft_id":"truncated","expected_version":1,"text":"retained complete line\n"#;
    let (origin, settlement) =
        prepare_terminal_call_inner(&fixture, &mut store, &call, Some(incomplete_arguments));
    store
        .settle_model_turn_terminal_result(&settlement, &fixture.evidence)
        .unwrap();

    let attempt_id = ActionAttemptId::from_uuid(call.call_id.as_uuid());
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker_id,
        lease_id,
        attempt_id,
        BASE_MS + 400,
        "unit:output-limited-model-origin",
    );
    let mut preparation = fixture.attempt_preparation(
        &store,
        attempt_id,
        ActionId::from_uuid(call.call_id.as_uuid()),
        BASE_MS + 450,
    );
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.tool_name.clone_from(&call.name);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());

    store
        .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
        .unwrap();
    assert_eq!(
        store
            .action_attempt_model_conversation(attempt_id, &fixture.evidence)
            .unwrap()
            .unwrap()
            .branch_id,
        fixture.branch_id
    );

    let mut changed = preparation;
    changed.attempt.arguments_sha256 = Sha256Digest::hash(b"changed recovered append");
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&changed, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    store.logical_integrity_report(&fixture.evidence).unwrap();
}

#[test]
fn controller_bound_draft_append_origin_preserves_raw_model_call() {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(
        &mut store,
        worker_id,
        "controller-bound-draft-worker",
        BASE_MS + 10,
    );
    store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let call_id = MessageId::new();
    let raw_call = ToolCallProposal {
        call_id,
        name: "draft.append".into(),
        arguments: serde_json::json!({"text": "fn main() {}\n"}),
    };
    let bound_call = ToolCallProposal {
        call_id,
        name: "draft.append".into(),
        arguments: serde_json::json!({
            "draft_id": MessageId::new(),
            "expected_version": 1,
            "expected_offset": 0,
            "expected_workspace_revision": Sha256Digest::hash(b"workspace"),
            "text": "fn main() {}\n",
        }),
    };
    let (origin, settlement) = prepare_terminal_call_with_response(
        &fixture,
        &mut store,
        &bound_call,
        &raw_call,
        None,
        true,
    );
    store
        .settle_model_turn_terminal_result(&settlement, &fixture.evidence)
        .unwrap();

    let attempt_id = ActionAttemptId::from_uuid(call_id.as_uuid());
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker_id,
        lease_id,
        attempt_id,
        BASE_MS + 400,
        "unit:controller-bound-draft-origin",
    );
    let mut preparation = fixture.attempt_preparation(
        &store,
        attempt_id,
        ActionId::from_uuid(call_id.as_uuid()),
        BASE_MS + 450,
    );
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.tool_name.clone_from(&bound_call.name);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&bound_call.arguments).unwrap());
    store
        .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
        .expect("controller-bound append origin");

    let mut changed = preparation;
    changed.attempt.arguments_sha256 = Sha256Digest::hash(b"changed controller binding");
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&changed, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    store.logical_integrity_report(&fixture.evidence).unwrap();
}

#[allow(clippy::too_many_lines)]
fn prepare_terminal_call(
    fixture: &Fixture,
    store: &mut MemoryStore,
    call: &ToolCallProposal,
) -> (ActionAttemptModelOrigin, ModelTurnTerminalSettlement) {
    prepare_terminal_call_inner(fixture, store, call, None)
}

#[allow(clippy::too_many_lines)]
fn prepare_terminal_call_inner(
    fixture: &Fixture,
    store: &mut MemoryStore,
    call: &ToolCallProposal,
    incomplete_arguments: Option<&str>,
) -> (ActionAttemptModelOrigin, ModelTurnTerminalSettlement) {
    prepare_terminal_call_with_response(fixture, store, call, call, incomplete_arguments, false)
}

#[allow(clippy::too_many_lines)]
fn prepare_terminal_call_with_response(
    fixture: &Fixture,
    store: &mut MemoryStore,
    call: &ToolCallProposal,
    response_call: &ToolCallProposal,
    incomplete_arguments: Option<&str>,
    controller_bound: bool,
) -> (ActionAttemptModelOrigin, ModelTurnTerminalSettlement) {
    prepare_terminal_call_with_contract(
        fixture,
        store,
        call,
        response_call,
        incomplete_arguments,
        controller_bound,
        None,
    )
}

#[allow(clippy::too_many_lines)]
fn prepare_terminal_call_with_contract(
    fixture: &Fixture,
    store: &mut MemoryStore,
    call: &ToolCallProposal,
    response_call: &ToolCallProposal,
    incomplete_arguments: Option<&str>,
    controller_bound: bool,
    tools: Option<Vec<ToolDefinition>>,
) -> (ActionAttemptModelOrigin, ModelTurnTerminalSettlement) {
    prepare_terminal_call_with_contract_and_intent(fixture, store, call, response_call,
        incomplete_arguments, controller_bound, tools, None)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_terminal_call_with_contract_and_intent(
    fixture: &Fixture, store: &mut MemoryStore, call: &ToolCallProposal,
    response_call: &ToolCallProposal, incomplete_arguments: Option<&str>,
    controller_bound: bool, tools: Option<Vec<ToolDefinition>>, intent: Option<&serde_json::Value>,
) -> (ActionAttemptModelOrigin, ModelTurnTerminalSettlement) {
    let compiled = RoleSeparatedContextCompiler::new(byte_count)
        .compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation,
            delivery_profile: store.delivery_profile(fixture.task_id).unwrap().binding(),
            context_window_tokens: 8192,
            reserved_output_tokens: 512,
            items: vec![
                ContextItem::new(
                    "boundary",
                    ContextItemClass::ControllerBoundary,
                    "CONTROLLER_BOUNDARY: exact tool origins",
                    vec!["controller:v1".into()],
                ),
                ContextItem::new(
                    "time",
                    ContextItemClass::TrustedTime,
                    "TRUSTED_TIME: fixture",
                    vec!["time:fixture".into()],
                ),
                ContextItem::new(
                    "goal",
                    ContextItemClass::ActiveGoal,
                    "PLATFORM_GOAL: recover tool exchanges",
                    vec![fixture.start.goal.goal_id.to_string()],
                ),
                ContextItem::new(
                    "step",
                    ContextItemClass::ActiveStepInput,
                    "CURRENT_PLAN_STEP: execute a bounded command",
                    vec![fixture.start.plan.nodes[0].node_id.to_string()],
                ),
                ContextItem::new(
                    "continuation",
                    ContextItemClass::Continuation,
                    "CONTINUATION: use process.job.start",
                    vec!["time:fixture".into()],
                ),
            ],
        })
        .unwrap();
    let identity = ModelIdentity {
        model: "model-origin-fixture".into(),
        model_revision: "r1".into(),
        artifact_sha256: Sha256Digest::hash(b"fixture-model"),
        quantization: "fixture".into(),
        runtime: "fixture-runtime".into(),
        runtime_revision: "r1".into(),
        hardware_profile: "cpu-deterministic".into(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    };
    let request = ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::from_uuid(fixture.start.goal.conversation_id.as_uuid()),
        messages: compiled.messages.clone(),
        tools: tools.unwrap_or_else(|| vec![ToolDefinition {
            name: call.name.clone(),
            description: "Run a bounded command".into(),
            input_schema: if controller_bound {
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 65536,
                            "description": "Only the new UTF-8 code bytes beginning at the retained draft offset."
                        }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                })
            } else {
                serde_json::json!({"type": "object"})
            },
        }]),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: compiled.reserved_output_tokens,
        context_budget_tokens: compiled.context_window_tokens,
    };
    let turn_id = ModelTurnId::new();
    let mut turn = fixture.submission(store, WorkerLane::Background, turn_id, BASE_MS + 300);
    turn.request.model_profile_sha256 = put_json(&fixture.evidence, &identity);
    turn.request.context_sha256 = put_json(&fixture.evidence, &request);
    let binding = ModelTurnBindingDraft {
        maintenance: None,
        idempotency_key: IdempotencyKey::new(),
        intent_sha256: intent.map_or_else(|| Sha256Digest::hash(b"exact-tool-intent"), |value| put_json(&fixture.evidence,value)),
        turn_id,
        task_id: fixture.task_id,
        node_id: fixture.start.plan.nodes[0].node_id,
        lane: WorkerLane::Background,
        plan_id: fixture.start.plan.plan_id,
        plan_revision: fixture.start.plan.revision,
        plan_integrity_sha256: fixture.start.plan.integrity_sha256,
        request_id: request.request_id,
        session_id: request.session_id,
        conversation: Some(ModelTurnConversationBinding {
            conversation_id: fixture.start.goal.conversation_id,
            branch_id: fixture.branch_id,
            source_message_id: fixture.start.goal.source_message_id,
        }),
        model_identity_sha256: turn.request.model_profile_sha256,
        compiled_context_evidence_sha256: put_json(&fixture.evidence, &compiled),
        compiled_context_integrity_sha256: compiled.integrity_sha256,
        model_request_sha256: turn.request.context_sha256,
        catalog_receipt_sha256: fixture.checkpoint_evidence.sha256,
        catalog_revision: 42,
        catalog_integrity_sha256: Sha256Digest::hash(b"catalog-42"),
        bound_at_ms: BASE_MS + 300,
    };
    store
        .prepare_bound_model_turn(
            &ModelTurnPreparation {
                binding: binding.clone(),
                turn,
            },
            &fixture.evidence,
        )
        .unwrap();
    let dispatch_event_id = EventId::new();
    let execution_id = JobId::new();
    store
        .dispatch_bound_model_turn(
            &ModelTurnDispatchPreparation {
                binding: ModelTurnDispatchBindingDraft {
                    execution_id,
                    turn_id,
                    dispatch_event_id,
                    request_id: request.request_id,
                    model_identity_sha256: binding.model_identity_sha256,
                    model_request_sha256: binding.model_request_sha256,
                    catalog_receipt_sha256: binding.catalog_receipt_sha256,
                    catalog_revision: binding.catalog_revision,
                    catalog_integrity_sha256: binding.catalog_integrity_sha256,
                    runtime_readiness_evidence_sha256: fixture.checkpoint_evidence.sha256,
                    exact_preflight: Some(ModelRequestPreflight {
                        input_tokens: u64::from(compiled.exact_input_tokens),
                        counter_identity: "fixture:exact".into(),
                    }),
                    hosted_admission: None,
                    dispatched_at_ms: BASE_MS + 350,
                },
                dispatch: ModelTurnDispatch {
                    event_id: dispatch_event_id,
                    turn_id,
                    expected_permit_generation: 0,
                    expected_permit_transition_count: 0,
                    occurred_at_ms: BASE_MS + 350,
                },
            },
            &fixture.evidence,
        )
        .unwrap();
    let incomplete_tool_calls = incomplete_arguments
        .map(|arguments| {
            fixture.evidence.put_bytes(arguments.as_bytes()).unwrap();
            vec![IncompleteToolCall {
                call_id: call.call_id,
                name: call.name.clone(),
                arguments_sha256: Sha256Digest::hash(arguments.as_bytes()),
                arguments_bytes: u64::try_from(arguments.len()).unwrap(),
                arguments: arguments.into(),
            }]
        })
        .unwrap_or_default();
    let response = ModelResponse {
        request_id: request.request_id,
        model: identity,
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text("Run the command.".into())],
            reasoning_content: None,
            tool_calls: if incomplete_arguments.is_some() {
                Vec::new()
            } else {
                vec![response_call.clone()]
            },
        },
        usage: TokenUsage {
            input_tokens: u64::from(compiled.exact_input_tokens),
            output_tokens: 8,
        },
        finish_reason: if incomplete_arguments.is_some() {
            FinishReason::OutputLimit
        } else {
            FinishReason::Stop
        },
        incomplete_tool_calls,
        retained_reasoning_sha256: None,
    };
    store
        .record_model_turn_terminal_result(
            &ModelTurnTerminalResultDraft {
                execution_id,
                turn_id,
                request_id: request.request_id,
                outcome: ModelTurnOutcome::Completed,
                response_evidence_sha256: Some(put_json(&fixture.evidence, &response)),
                failure_evidence_sha256: None,
                cleanup_evidence_sha256: fixture.checkpoint_evidence.sha256,
                hosted_usage_evidence_sha256: None,
                runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
                completed_at_ms: BASE_MS + 360,
            },
            &fixture.evidence,
        )
        .unwrap();
    let output_limited_recovery_evidence_sha256 = incomplete_arguments.map(|arguments| {
        put_json(
            &fixture.evidence,
            &serde_json::json!({
                "version": 1,
                "kind": if call.name == "file.write" { "output_limited_file_write_recovery" } else { "output_limited_draft_append_recovery" },
                "model_turn_id": turn_id,
                "call_id": call.call_id,
                "source_arguments_sha256": Sha256Digest::hash(arguments.as_bytes()),
                "source_arguments_bytes": arguments.len(),
                "recovered_call": call,
            }),
        )
    });
    let controller_binding_evidence_sha256 = controller_bound.then(|| {
        if let Some(status) = response_call.arguments.get("after_success_step_status") {
            return put_json(
                &fixture.evidence,
                &serde_json::json!({
                    "version": 1,
                    "kind": "after_success_step_transition_binding",
                    "model_turn_id": turn_id,
                    "raw_call": response_call,
                    "bound_call": call,
                    "transition_call": {
                        "call_id": call.call_id,
                        "name": "plan.update",
                        "arguments": {"step_id": "write_init", "status": status}
                    },
                }),
            );
        }
        put_json(
            &fixture.evidence,
            &serde_json::json!({
                "version": 1,
                "kind": "draft_editor_append_binding",
                "model_turn_id": turn_id,
                "raw_call": response_call,
                "bound_call": call,
            }),
        )
    });
    (
        ActionAttemptModelOrigin {
            lease_handoff_evidence_sha256: None,
            model_turn_id: turn_id,
            call_id: call.call_id,
            conversation_history_version: Some(1),
            output_limited_recovery_evidence_sha256,
            controller_binding_evidence_sha256,
        },
        ModelTurnTerminalSettlement {
            execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: BASE_MS + 360,
            rationale: "complete model origin fixture".into(),
        },
    )
}
