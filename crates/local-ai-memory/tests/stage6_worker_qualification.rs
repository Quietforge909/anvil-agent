use local_ai_core::{
    ActionAttemptId, ActionId, BranchId, CapsuleId, CheckpointId, ConversationId, DispositionId,
    EgressPolicy, EventId, GoalId, IdempotencyKey, InboxEntryId, InferenceMode, Locality,
    MessageId, ModelIdentity, ModelInvocationKind, ModelMessage, ModelRequest, ModelTurnId,
    NotificationId, OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, ReasoningEffort,
    SamplingParameters, SessionId, Sha256Digest, TaskId, WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    ActionAttemptDraft, ActionAttemptExecutionPin, ActionAttemptPreparation,
    ActionAttemptRetrySafety, ActionAttemptState, ActionAttemptTransition, ActiveTaskState,
    CapsuleDraft, CapsuleHead, ContextItem, ContextItemClass, ContextScope, ContextTurnKind,
    ConversationCreate, Disposition, DispositionKind, DurableGoalDraft, EvidenceReference,
    ExternalHandleOutcome, ExternalHandleReconciliation, GoalPlanStart, GoalPlanStartReceipt,
    MemoryStore, MemoryStoreError, MessageRole, ModelTurnBindingDraft, ModelTurnDispatch,
    ModelTurnOutcome, ModelTurnPreparation, ModelTurnPriority, ModelTurnRequestDraft,
    ModelTurnSettlement, ModelTurnStatus, ModelTurnSubmission, NestedModelTurnBindingDraft,
    NestedModelTurnPreparation, NewMessage, NotificationAcknowledgement, NotificationKind,
    PlanNodeDefinition, PlanNodeKind, PlanNodeStatus, PlanNodeTransition, PlanRevisionDraft,
    PressureCounters, PressureObservationDraft, PressurePolicy, PressureState, RevisionBoundFile,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest, WorkerCheckpointCommit,
    WorkerCheckpointDraft, WorkerLane, WorkerLeaseClaim, WorkerLeaseEventKind, WorkerLeaseRelease,
    WorkerLeaseRenewal, WorkerLeaseStatus, WorkerRegistrationDraft,
};
use local_ai_store::{EvidenceReceipt, EvidenceStore};
use rusqlite::Connection;
use std::{collections::BTreeMap, convert::Infallible};
use tempfile::TempDir;

const BASE_MS: i64 = 1_800_000_000_000;

#[path = "stage6_worker_qualification/model_origin.rs"]
mod model_origin;

#[allow(clippy::unnecessary_wraps)]
fn byte_count(messages: &[ModelMessage]) -> Result<u32, Infallible> {
    Ok(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
}

fn put_json(evidence: &EvidenceStore, value: &impl serde::Serialize) -> Sha256Digest {
    evidence
        .put_bytes(&serde_json::to_vec(value).unwrap())
        .unwrap()
        .sha256
}

struct Fixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    checkpoint_evidence: EvidenceReceipt,
    reconciliation_evidence: EvidenceReceipt,
    scope: ContextScope,
    branch_id: BranchId,
    task_id: TaskId,
    start: GoalPlanStartReceipt,
    capsule: CapsuleHead,
}

#[test]
#[allow(clippy::too_many_lines)] // One scenario proves pause, foreground service, restart, and resume.
fn pressure_pause_survives_restart_while_foreground_turns_remain_dispatchable() {
    let (fixture, mut store) = Fixture::new();
    let background_worker = WorkerId::new();
    Fixture::register(
        &mut store,
        background_worker,
        "pressure-background",
        BASE_MS + 10,
    );
    let background_lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(background_worker, background_lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("background lease");
    let background_turn = ModelTurnId::new();
    store
        .submit_model_turn(&fixture.submission(
            &store,
            WorkerLane::Background,
            background_turn,
            BASE_MS + 1_000,
        ))
        .expect("queued background turn");

    let policy = PressurePolicy {
        degraded_memory_available_bytes: 8 * 1024 * 1024 * 1024,
        pause_memory_available_bytes: 4 * 1024 * 1024 * 1024,
        degraded_some_avg10_ppm: 50_000,
        pause_some_avg10_ppm: 100_000,
        pause_full_avg10_ppm: 50_000,
        consecutive_degraded_to_pause: 3,
        consecutive_healthy_to_resume: 3,
    };
    let monitor_identity = Sha256Digest::hash(b"scheduler-pressure-monitor-v1");
    let cgroup_identity = Sha256Digest::hash(b"scheduler-owned-cgroup-v1");
    let sample = |at_ms, available| PressureObservationDraft {
        observation_id: EventId::new(),
        event_id: EventId::new(),
        monitor_identity_sha256: monitor_identity,
        cgroup_identity_sha256: cgroup_identity,
        evidence_sha256: fixture.checkpoint_evidence.sha256,
        policy: policy.clone(),
        observed_at_ms: at_ms,
        memory_available_bytes: available,
        counters: PressureCounters::default(),
        sensors_complete: true,
        evidence_sink_healthy: true,
        runtime_identity_valid: true,
        isolation_valid: true,
        authorization_valid: true,
    };
    assert_eq!(
        store
            .observe_resource_pressure(
                &sample(BASE_MS + 1_001, 3 * 1024 * 1024 * 1024),
                &fixture.evidence,
            )
            .expect("pause sample")
            .transition
            .state,
        PressureState::BackgroundPaused
    );
    assert!(
        store
            .next_model_turn()
            .expect("paused background queue")
            .is_none()
    );
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 1_050,
        }),
        Err(MemoryStoreError::ResourceDispatchBlocked)
    ));
    drop(store);

    let mut store = MemoryStore::open(&fixture.database, BASE_MS + 1_100).expect("restart");
    assert!(
        store
            .next_model_turn()
            .expect("pause survives restart")
            .is_none()
    );
    let foreground_worker = WorkerId::new();
    Fixture::register(
        &mut store,
        foreground_worker,
        "pressure-foreground",
        BASE_MS + 1_200,
    );
    let foreground_lease = WorkerLeaseId::new();
    let mut foreground_claim =
        fixture.claim(foreground_worker, foreground_lease, 0, BASE_MS + 1_210);
    foreground_claim.lane = WorkerLane::Foreground;
    store
        .claim_worker_lease(&foreground_claim, &fixture.evidence)
        .expect("foreground lease");
    let foreground_turn = ModelTurnId::new();
    store
        .submit_model_turn(&fixture.submission(
            &store,
            WorkerLane::Foreground,
            foreground_turn,
            BASE_MS + 1_300,
        ))
        .expect("foreground turn");
    assert_eq!(
        store
            .next_model_turn()
            .expect("foreground queue under pressure")
            .expect("foreground remains dispatchable")
            .turn_id,
        foreground_turn
    );
    let foreground_dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: foreground_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 1_400,
        })
        .expect("foreground dispatch under pressure");
    store
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id: foreground_turn,
                expected_event_count: 2,
                expected_permit_generation: Some(foreground_dispatch.permit.generation),
                expected_permit_transition_count: Some(foreground_dispatch.permit.transition_count),
                outcome: ModelTurnOutcome::Completed,
                result_sha256: Some(fixture.checkpoint_evidence.sha256),
                settlement_evidence_sha256: fixture.checkpoint_evidence.sha256,
                occurred_at_ms: BASE_MS + 1_500,
                rationale: "foreground owner turn completed while background stayed paused".into(),
            },
            &fixture.evidence,
        )
        .expect("foreground settlement");

    for ordinal in 0..3 {
        let receipt = store
            .observe_resource_pressure(
                &sample(BASE_MS + 1_600 + ordinal, 20 * 1024 * 1024 * 1024),
                &fixture.evidence,
            )
            .expect("healthy recovery sample");
        if ordinal < 2 {
            assert_eq!(receipt.transition.state, PressureState::Recovering);
            assert!(store.next_model_turn().expect("recovery queue").is_none());
        } else {
            assert_eq!(receipt.transition.state, PressureState::Healthy);
        }
    }
    assert_eq!(
        store
            .next_model_turn()
            .expect("resumed queue")
            .expect("background resumed")
            .turn_id,
        background_turn
    );
    store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 1,
            expected_permit_transition_count: 2,
            occurred_at_ms: BASE_MS + 1_900,
        })
        .expect("background dispatch after exact recovery");
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("integrated scheduler pressure audit");
    assert_eq!(report.resource_pressure_observations, 4);
    assert_eq!(report.resource_pressure_events, 4);
    assert_eq!(report.resource_pressure_heads, 1);
}

#[test]
#[allow(clippy::too_many_lines)] // One gate proves atomic lineage, replay, restart, and tamper closure.
fn nested_research_model_turn_is_parent_bound_atomic_and_restart_safe() {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(
        &mut store,
        worker_id,
        "nested-research-worker",
        BASE_MS + 10,
    );
    store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("research worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker_id,
        lease_id,
        attempt_id,
        BASE_MS + 250,
        "research:nested-model-turn",
    );
    let mut action =
        fixture.attempt_preparation(&store, attempt_id, ActionId::new(), BASE_MS + 300);
    action.attempt.tool_name = "research_web".into();
    action.attempt.catalog_revision = 42;
    action.attempt.retry_safety = ActionAttemptRetrySafety::Idempotent;
    store
        .prepare_action_attempt(&action)
        .expect("prepare research parent action");

    let compiled = RoleSeparatedContextCompiler::new(byte_count)
        .compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation,
            delivery_profile: store
                .delivery_profile(fixture.task_id)
                .expect("durable delivery profile")
                .binding(),
            context_window_tokens: 4_096,
            reserved_output_tokens: 256,
            items: vec![
                ContextItem::new(
                    "boundary",
                    ContextItemClass::ControllerBoundary,
                    "CONTROLLER_BOUNDARY: cumulative nested research turn",
                    vec!["controller:v1".into()],
                ),
                ContextItem::new(
                    "time",
                    ContextItemClass::TrustedTime,
                    "TRUSTED_TIME: deterministic qualification time",
                    vec!["time:nested-research".into()],
                ),
                ContextItem::new(
                    "goal",
                    ContextItemClass::ActiveGoal,
                    "PLATFORM_GOAL: retain exact child generation lineage",
                    vec![fixture.start.goal.goal_id.to_string()],
                ),
                ContextItem::new(
                    "step",
                    ContextItemClass::ActiveStepInput,
                    "CURRENT_PLAN_STEP: plan bounded public research",
                    vec![fixture.start.plan.nodes[0].node_id.to_string()],
                ),
                ContextItem::new(
                    "continuation",
                    ContextItemClass::Continuation,
                    "CONTINUATION: execute child ordinal one",
                    vec!["time:nested-research".into()],
                ),
            ],
        })
        .expect("compile nested model context");
    let identity = ModelIdentity {
        model: "nested-research-fixture".into(),
        model_revision: "r1".into(),
        artifact_sha256: Sha256Digest::hash(b"nested-research-model"),
        quantization: "fixture".into(),
        runtime: "fixture-runtime".into(),
        runtime_revision: "r1".into(),
        hardware_profile: "cpu-deterministic".into(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    };
    let conversation_id = fixture.scope.conversation_id.expect("conversation");
    let request = ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::from_uuid(conversation_id.as_uuid()),
        messages: compiled.messages.clone(),
        tools: Vec::new(),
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
    let identity_sha = put_json(&fixture.evidence, &identity);
    let context_sha = put_json(&fixture.evidence, &compiled);
    let request_sha = put_json(&fixture.evidence, &request);
    let catalog_sha = fixture
        .evidence
        .put_bytes(b"complete cumulative catalog revision 42")
        .expect("catalog evidence")
        .sha256;
    let worker = store
        .worker_lease_head(fixture.task_id, WorkerLane::Background)
        .expect("worker pin");
    let turn_id = ModelTurnId::new();
    let preparation = NestedModelTurnPreparation {
        binding: NestedModelTurnBindingDraft {
            parent_action_attempt_id: attempt_id,
            child_ordinal: 1,
            operation: ModelInvocationKind::ResearchCoveragePlan,
            operation_attempt: 1,
            turn_id,
            bound_at_ms: BASE_MS + 500,
        },
        turn: ModelTurnPreparation {
            binding: ModelTurnBindingDraft {
                maintenance: None,
                idempotency_key: IdempotencyKey::new(),
                intent_sha256: Sha256Digest::hash(b"nested-research-plan-intent"),
                turn_id,
                task_id: fixture.task_id,
                node_id: fixture.start.plan.nodes[0].node_id,
                lane: WorkerLane::Background,
                plan_id: fixture.start.plan.plan_id,
                plan_revision: fixture.start.plan.revision,
                plan_integrity_sha256: fixture.start.plan.integrity_sha256,
                request_id: request.request_id,
                session_id: request.session_id,
                conversation: None,
                model_identity_sha256: identity_sha,
                compiled_context_evidence_sha256: context_sha,
                compiled_context_integrity_sha256: compiled.integrity_sha256,
                model_request_sha256: request_sha,
                catalog_receipt_sha256: catalog_sha,
                catalog_revision: 42,
                catalog_integrity_sha256: Sha256Digest::hash(b"catalog-integrity-42"),
                bound_at_ms: BASE_MS + 500,
            },
            turn: ModelTurnSubmission {
                event_id: EventId::new(),
                request: ModelTurnRequestDraft {
                    turn_id,
                    task_id: fixture.task_id,
                    lane: WorkerLane::Background,
                    worker_id,
                    lease_id,
                    lease_generation: worker.generation,
                    plan_id: fixture.start.plan.plan_id,
                    plan_revision: fixture.start.plan.revision,
                    plan_integrity_sha256: fixture.start.plan.integrity_sha256,
                    checkpoint_id: worker.last_checkpoint_id,
                    checkpoint_sha256: worker.last_checkpoint_sha256,
                    priority: ModelTurnPriority::Background,
                    model_profile_sha256: identity_sha,
                    context_sha256: request_sha,
                    queued_at_ms: BASE_MS + 500,
                    must_start_by_ms: BASE_MS + 600,
                    maximum_runtime_ms: 1_000,
                },
            },
        },
    };

    assert!(matches!(
        store.prepare_nested_model_turn(&preparation, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert!(matches!(
        store.model_turn_request(turn_id),
        Err(MemoryStoreError::NotFound)
    ));
    assert_eq!(
        store
            .nested_model_turn(attempt_id, 1, &fixture.evidence)
            .expect("rolled-back lineage lookup"),
        None
    );

    let launch_evidence = fixture
        .evidence
        .put_bytes(b"research parent launch observation")
        .expect("launch evidence");
    store
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Prepared,
                expected_event_count: 1,
                state: ActionAttemptState::Launched,
                occurred_at_ms: BASE_MS + 400,
                result_sha256: None,
                evidence_sha256: launch_evidence.sha256,
                rationale: "controller observed the exact nested research parent launch".into(),
            },
            &fixture.evidence,
        )
        .expect("launch research parent");
    let first = store
        .prepare_nested_model_turn(&preparation, &fixture.evidence)
        .expect("prepare nested model turn");
    assert_eq!(first.binding.parent_action_attempt_id, attempt_id);
    assert_eq!(first.binding.child_ordinal, 1);
    assert_eq!(first.turn.head.status, ModelTurnStatus::Queued);
    assert_eq!(
        store
            .prepare_nested_model_turn(&preparation, &fixture.evidence)
            .expect("exact nested replay"),
        first
    );
    let mut changed = preparation.clone();
    changed.binding.operation = ModelInvocationKind::ResearchRefine;
    assert!(matches!(
        store.prepare_nested_model_turn(&changed, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut reused_turn = preparation.clone();
    reused_turn.binding.child_ordinal = 2;
    assert!(matches!(
        store.prepare_nested_model_turn(&reused_turn, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert_eq!(
        store
            .logical_integrity_report(&fixture.evidence)
            .expect("nested lineage audit")
            .nested_model_turn_bindings,
        1
    );

    let cancellation_evidence = fixture
        .evidence
        .put_bytes(b"nested model pre-dispatch admission failed")
        .expect("retain nested pre-dispatch failure");
    let cancellation = ModelTurnSettlement {
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        turn_id,
        expected_event_count: 1,
        expected_permit_generation: None,
        expected_permit_transition_count: None,
        outcome: ModelTurnOutcome::Cancelled,
        result_sha256: None,
        settlement_evidence_sha256: cancellation_evidence.sha256,
        occurred_at_ms: BASE_MS + 550,
        rationale: "cancel nested research after pre-dispatch admission failure".into(),
    };
    let cancelled = store
        .settle_model_turn(&cancellation, &fixture.evidence)
        .expect("cancel queued nested model turn");
    assert_eq!(cancelled.head.status, ModelTurnStatus::Cancelled);
    assert!(cancelled.permit.is_none());
    assert_eq!(
        store
            .settle_model_turn(&cancellation, &fixture.evidence)
            .expect("replay exact nested cancellation"),
        cancelled
    );
    let successor_turn_id = ModelTurnId::new();
    let successor = ModelTurnSubmission {
        event_id: EventId::new(),
        request: ModelTurnRequestDraft {
            turn_id: successor_turn_id,
            task_id: fixture.task_id,
            lane: WorkerLane::Background,
            worker_id,
            lease_id,
            lease_generation: worker.generation,
            plan_id: fixture.start.plan.plan_id,
            plan_revision: fixture.start.plan.revision,
            plan_integrity_sha256: fixture.start.plan.integrity_sha256,
            checkpoint_id: worker.last_checkpoint_id,
            checkpoint_sha256: worker.last_checkpoint_sha256,
            priority: ModelTurnPriority::Background,
            model_profile_sha256: identity_sha,
            context_sha256: request_sha,
            queued_at_ms: BASE_MS + 560,
            must_start_by_ms: BASE_MS + 660,
            maximum_runtime_ms: 1_000,
        },
    };
    store
        .submit_model_turn(&successor)
        .expect("queue successor after nested cancellation");
    assert_eq!(
        store
            .next_model_turn()
            .expect("select successor after nested cancellation")
            .expect("successor remains dispatchable")
            .turn_id,
        successor_turn_id
    );

    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 700).expect("restart");
    let restarted = reopened
        .nested_model_turn(attempt_id, 1, &fixture.evidence)
        .expect("restart nested lookup")
        .expect("restart nested binding");
    assert_eq!(restarted.binding, first.binding);
    assert_eq!(restarted.turn.binding, first.turn.binding);
    assert_eq!(restarted.turn.request, first.turn.request);
    assert_eq!(restarted.turn.head, cancelled.head);
    drop(reopened);
    let raw = Connection::open(&fixture.database).expect("tamper connection");
    raw.execute_batch(
        "DROP TRIGGER nested_model_turn_bindings_no_update;
         UPDATE nested_model_turn_bindings SET operation = 'research_group';",
    )
    .expect("tamper nested projection");
    drop(raw);
    let corrupted = MemoryStore::open(&fixture.database, BASE_MS + 800).expect("corrupt reopen");
    assert!(matches!(
        corrupted.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

impl Fixture {
    #[allow(clippy::too_many_lines)] // The exact cross-plane fixture stays visible in one place.
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("worker fixture root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let checkpoint_evidence = evidence
            .put_bytes(b"worker checkpoint verifier evidence")
            .expect("checkpoint evidence");
        let reconciliation_evidence = evidence
            .put_bytes(b"external process reconciliation evidence")
            .expect("reconciliation evidence");
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation_id),
        };
        let task_id = TaskId::new();
        let mut store = MemoryStore::open(&database, BASE_MS).expect("memory store");
        store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: BASE_MS,
            })
            .expect("conversation");
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Qualify durable worker takeover and restart recovery.".into(),
                    occurred_at_ms: BASE_MS + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                BASE_MS + 1,
            )
            .expect("owner message");
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let disposition_id = DispositionId::new();
        let start = store
            .start_durable_goal(&GoalPlanStart {
                scope: scope.clone(),
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: BASE_MS + 2,
                    rationale: "create exact Stage 6 worker goal".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id: scope.owner_id,
                    profile_id: scope.profile_id,
                    project_id: scope.project_id,
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Qualify durable worker takeover and restart recovery."
                        .into(),
                    success_criteria: vec![
                        "Lease and checkpoint evidence survives restart.".into(),
                    ],
                    constraints: vec!["External handles require reconciliation evidence.".into()],
                    non_goals: vec!["No hosted inference.".into()],
                    created_at_ms: BASE_MS + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "One exact worker qualification route.".into(),
                    budgets: BTreeMap::from([
                        ("attempts".into(), 8),
                        ("wall_seconds".into(), 3_600),
                    ]),
                    nodes: vec![PlanNodeDefinition {
                        node_id: PlanNodeId::new(),
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Exercise worker lease recovery.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: Vec::new(),
                        verification_keys: vec!["worker-recovery".into()],
                        capability_requirements: vec!["command.isolated".into()],
                        tool_focus: None,
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 4,
                        completion_audit_required: true,
                    }],
                    created_at_ms: BASE_MS + 3,
                },
                event_id: EventId::new(),
            })
            .expect("durable goal");
        let workspace_revision = "worker-fixture-revision-1".to_owned();
        let capsule = store
            .save_capsule(
                &CapsuleDraft {
                    capsule_id: CapsuleId::new(),
                    scope: scope.clone(),
                    conversation_id,
                    task_state: ActiveTaskState {
                        task_id,
                        goal_id,
                        immutable_goal: start.goal.immutable_objective.clone(),
                        active_plan_id: plan_id,
                        plan_revision: 1,
                        accepted_steps: vec!["durable goal accepted".into()],
                        pending_steps: vec!["worker recovery qualification".into()],
                        workspace_revision: workspace_revision.clone(),
                        important_files: vec![RevisionBoundFile {
                            relative_path: "crates/local-ai-memory/src/worker.rs".into(),
                            workspace_revision,
                            sha256: Sha256Digest::hash(b"worker fixture source"),
                        }],
                        evidence: vec![EvidenceReference {
                            evidence_id: "worker-checkpoint".into(),
                            sha256: checkpoint_evidence.sha256,
                            bytes: checkpoint_evidence.bytes,
                        }],
                        failed_checks: vec!["takeover not yet exercised".into()],
                        unresolved_actions: vec!["reconcile external handles".into()],
                        open_drafts: Vec::new(),
                        background_processes: vec!["pty:qualification".into()],
                        remaining_budgets: BTreeMap::from([("attempts".into(), 8)]),
                    },
                    expected_previous_capsule: None,
                    expected_previous_workspace_revision: None,
                    created_at_ms: BASE_MS + 4,
                },
                &evidence,
            )
            .expect("capsule");
        (
            Self {
                _root: root,
                database,
                evidence,
                checkpoint_evidence,
                reconciliation_evidence,
                scope,
                branch_id,
                task_id,
                start,
                capsule,
            },
            store,
        )
    }

    fn register(store: &mut MemoryStore, worker_id: WorkerId, label: &str, at_ms: i64) {
        let draft = WorkerRegistrationDraft {
            worker_id,
            controller_instance: label.into(),
            executable_sha256: Sha256Digest::hash(format!("executable:{label}").as_bytes()),
            host_boot_sha256: Sha256Digest::hash(b"boot-session-1"),
            registered_at_ms: at_ms,
        };
        let first = store.register_worker(&draft).expect("worker registration");
        assert_eq!(
            store.register_worker(&draft).expect("registration replay"),
            first
        );
    }

    fn claim(
        &self,
        worker_id: WorkerId,
        lease_id: WorkerLeaseId,
        expected_generation: u64,
        claimed_at_ms: i64,
    ) -> WorkerLeaseClaim {
        WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id,
            worker_id,
            task_id: self.task_id,
            lane: WorkerLane::Background,
            plan_id: self.start.plan.plan_id,
            plan_revision: self.start.plan.revision,
            plan_integrity_sha256: self.start.plan.integrity_sha256,
            expected_generation,
            claimed_at_ms,
            expires_at_ms: claimed_at_ms + 60_000,
            hard_deadline_at_ms: claimed_at_ms + 600_000,
            reconciliation: Vec::new(),
        }
    }

    fn checkpoint(
        &self,
        worker_id: WorkerId,
        lease_id: WorkerLeaseId,
        expected_transition_count: u64,
        at_ms: i64,
        handle: &str,
    ) -> WorkerCheckpointCommit {
        WorkerCheckpointCommit {
            event_id: EventId::new(),
            checkpoint: WorkerCheckpointDraft {
                checkpoint_id: CheckpointId::new(),
                lease_id,
                worker_id,
                task_id: self.task_id,
                lane: WorkerLane::Background,
                generation: 1,
                expected_transition_count,
                plan_id: self.start.plan.plan_id,
                plan_revision: self.start.plan.revision,
                plan_integrity_sha256: self.start.plan.integrity_sha256,
                capsule_id: self.capsule.capsule_id,
                capsule_integrity_sha256: self.capsule.integrity_sha256,
                expected_previous_checkpoint_id: None,
                expected_previous_checkpoint_sha256: None,
                current_action_attempt_id: Some(ActionAttemptId::new()),
                open_external_handles: vec![handle.into()],
                remaining_budgets: BTreeMap::from([
                    ("attempts".into(), 7),
                    ("wall_seconds".into(), 3_500),
                ]),
                created_at_ms: at_ms,
            },
        }
    }

    fn reconciliation(
        &self,
        handle: &str,
        outcome: ExternalHandleOutcome,
        at_ms: i64,
    ) -> ExternalHandleReconciliation {
        ExternalHandleReconciliation {
            handle: handle.into(),
            outcome,
            evidence_sha256: self.reconciliation_evidence.sha256,
            observed_at_ms: at_ms,
        }
    }

    fn submission(
        &self,
        store: &MemoryStore,
        lane: WorkerLane,
        turn_id: ModelTurnId,
        queued_at_ms: i64,
    ) -> ModelTurnSubmission {
        let head = store
            .worker_lease_head(self.task_id, lane)
            .expect("worker head for model turn");
        ModelTurnSubmission {
            event_id: EventId::new(),
            request: ModelTurnRequestDraft {
                turn_id,
                task_id: self.task_id,
                lane,
                worker_id: head.worker_id,
                lease_id: head.lease_id,
                lease_generation: head.generation,
                plan_id: head.plan_id,
                plan_revision: head.plan_revision,
                plan_integrity_sha256: head.plan_integrity_sha256,
                checkpoint_id: head.last_checkpoint_id,
                checkpoint_sha256: head.last_checkpoint_sha256,
                priority: match lane {
                    WorkerLane::Foreground => ModelTurnPriority::Foreground,
                    WorkerLane::Background => ModelTurnPriority::Background,
                },
                model_profile_sha256: Sha256Digest::hash(b"qualified-qwen-profile"),
                context_sha256: Sha256Digest::hash(format!("context:{turn_id}").as_bytes()),
                queued_at_ms,
                must_start_by_ms: queued_at_ms + 60_000,
                maximum_runtime_ms: 30_000,
            },
        }
    }

    fn start_plan_node(&self, store: &mut MemoryStore, at_ms: i64) {
        let receipt = store
            .transition_plan_node(
                &PlanNodeTransition {
                    event_id: EventId::new(),
                    plan_id: self.start.plan.plan_id,
                    plan_revision: self.start.plan.revision,
                    node_id: self.start.plan.nodes[0].node_id,
                    expected_status: PlanNodeStatus::Ready,
                    status: PlanNodeStatus::InProgress,
                    occurred_at_ms: at_ms,
                    workspace_revision: Some("worker-fixture-revision-1".into()),
                    evidence: Vec::new(),
                    rationale: "start exact action-attempt fixture node".into(),
                },
                &self.evidence,
            )
            .expect("start plan node");
        assert_eq!(receipt.head.attempt_count, 1);
    }

    fn attempt_preparation(
        &self,
        store: &MemoryStore,
        attempt_id: ActionAttemptId,
        controller_action_id: ActionId,
        prepared_at_ms: i64,
    ) -> ActionAttemptPreparation {
        let worker = store
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("worker head for action attempt");
        ActionAttemptPreparation {
            event_id: EventId::new(),
            attempt: ActionAttemptDraft {
                model_origin: None,
                attempt_id,
                controller_action_id,
                task_id: self.task_id,
                lane: WorkerLane::Background,
                worker_id: worker.worker_id,
                lease_id: worker.lease_id,
                lease_generation: worker.generation,
                plan_id: worker.plan_id,
                plan_revision: worker.plan_revision,
                plan_integrity_sha256: worker.plan_integrity_sha256,
                node_id: self.start.plan.nodes[0].node_id,
                node_attempt_count: 1,
                checkpoint_id: worker.last_checkpoint_id,
                checkpoint_sha256: worker.last_checkpoint_sha256,
                workspace_revision: "worker-fixture-revision-1".into(),
                workspace_state_sha256: Sha256Digest::hash(b"workspace-state-v1"),
                tool_name: "process.job.start".into(),
                catalog_revision: 7,
                runtime_profile_evidence_sha256: None,
                tool_descriptor_sha256: Sha256Digest::hash(b"process-job-tool-v1"),
                input_schema_sha256: Sha256Digest::hash(b"process-job-schema-v1"),
                arguments_sha256: Sha256Digest::hash(b"bounded-process-arguments"),
                capability_grants_sha256: Sha256Digest::hash(b"process-grants"),
                configuration_sha256: Sha256Digest::hash(b"process-configuration"),
                isolation_profile_sha256: Sha256Digest::hash(b"process-isolation"),
                retry_safety: ActionAttemptRetrySafety::RequiresReconciliation,
                expected_evidence_keys: vec!["worker-recovery".into()],
                budgets: BTreeMap::from([("attempts".into(), 1), ("wall_seconds".into(), 60)]),
                prepared_at_ms,
                hard_deadline_at_ms: prepared_at_ms + 30_000,
            },
        }
    }

    fn commit_attempt_checkpoint(
        &self,
        store: &mut MemoryStore,
        worker_id: WorkerId,
        lease_id: WorkerLeaseId,
        attempt_id: ActionAttemptId,
        at_ms: i64,
        handle: &str,
    ) {
        let head = store
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("worker head before attempt checkpoint");
        let mut checkpoint =
            self.checkpoint(worker_id, lease_id, head.transition_count, at_ms, handle);
        checkpoint.checkpoint.expected_previous_checkpoint_id = head.last_checkpoint_id;
        checkpoint.checkpoint.expected_previous_checkpoint_sha256 = head.last_checkpoint_sha256;
        checkpoint.checkpoint.current_action_attempt_id = Some(attempt_id);
        store
            .commit_worker_checkpoint(&checkpoint, &self.evidence)
            .expect("attempt checkpoint");
    }
}

#[test]
fn historical_worker_checkpoints_keep_their_exact_capsule_after_head_advances() {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(&mut store, worker_id, "capsule-chain-worker", BASE_MS + 10);
    let claimed = store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("claim capsule-chain lease");
    let first = store
        .commit_worker_checkpoint(
            &fixture.checkpoint(
                worker_id,
                lease_id,
                claimed.head.transition_count,
                BASE_MS + 200,
                "job:capsule-chain:first",
            ),
            &fixture.evidence,
        )
        .expect("first capsule checkpoint");

    let mut next_state = fixture.capsule.task_state.clone();
    next_state
        .accepted_steps
        .push("first checkpoint retained".into());
    let next_capsule = store
        .save_capsule(
            &CapsuleDraft {
                capsule_id: CapsuleId::new(),
                scope: fixture.scope.clone(),
                conversation_id: fixture.scope.conversation_id.expect("conversation"),
                task_state: next_state,
                expected_previous_capsule: Some(fixture.capsule.capsule_id),
                expected_previous_workspace_revision: Some(
                    fixture.capsule.task_state.workspace_revision.clone(),
                ),
                created_at_ms: BASE_MS + 300,
            },
            &fixture.evidence,
        )
        .expect("advance capsule head");
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("historical checkpoint still verifies against its exact capsule");

    let mut second_request = fixture.checkpoint(
        worker_id,
        lease_id,
        first.lease_head.transition_count,
        BASE_MS + 400,
        "job:capsule-chain:second",
    );
    second_request.checkpoint.capsule_id = next_capsule.capsule_id;
    second_request.checkpoint.capsule_integrity_sha256 = next_capsule.integrity_sha256;
    second_request.checkpoint.expected_previous_checkpoint_id =
        Some(first.checkpoint.checkpoint_id);
    second_request
        .checkpoint
        .expected_previous_checkpoint_sha256 = Some(first.checkpoint.integrity_sha256);
    store
        .commit_worker_checkpoint(&second_request, &fixture.evidence)
        .expect("second capsule checkpoint");
    let before = store
        .logical_integrity_report(&fixture.evidence)
        .expect("capsule/checkpoint chain integrity");
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 500).expect("restart chain");
    assert_eq!(
        reopened
            .logical_integrity_report(&fixture.evidence)
            .expect("restart capsule/checkpoint chain integrity"),
        before,
    );
}

#[test]
fn acquire_renew_release_takeover_and_restart_are_exact() {
    let (fixture, mut store) = Fixture::new();
    let worker_one = WorkerId::new();
    let worker_two = WorkerId::new();
    Fixture::register(&mut store, worker_one, "worker-one", BASE_MS + 10);
    Fixture::register(&mut store, worker_two, "worker-two", BASE_MS + 11);
    let lease_one = WorkerLeaseId::new();
    let claim_one = fixture.claim(worker_one, lease_one, 0, BASE_MS + 100);
    let acquired = store
        .claim_worker_lease(&claim_one, &fixture.evidence)
        .expect("initial claim");
    assert_eq!(acquired.event.event_kind, WorkerLeaseEventKind::Acquired);
    assert_eq!(
        store
            .claim_worker_lease(&claim_one, &fixture.evidence)
            .expect("claim replay"),
        acquired
    );

    let renewal = WorkerLeaseRenewal {
        event_id: EventId::new(),
        lease_id: lease_one,
        worker_id: worker_one,
        task_id: fixture.task_id,
        lane: WorkerLane::Background,
        generation: 1,
        expected_transition_count: 1,
        occurred_at_ms: BASE_MS + 10_000,
        expires_at_ms: BASE_MS + 100_000,
    };
    let renewed = store.renew_worker_lease(&renewal).expect("renewal");
    assert_eq!(renewed.head.transition_count, 2);
    let mut stale_renewal = renewal.clone();
    stale_renewal.event_id = EventId::new();
    assert!(matches!(
        store.renew_worker_lease(&stale_renewal),
        Err(MemoryStoreError::StaleRevision)
    ));

    let release = WorkerLeaseRelease {
        event_id: EventId::new(),
        lease_id: lease_one,
        worker_id: worker_one,
        task_id: fixture.task_id,
        lane: WorkerLane::Background,
        generation: 1,
        expected_transition_count: 2,
        occurred_at_ms: BASE_MS + 20_000,
        reconciliation: Vec::new(),
        rationale: "foreground work superseded this background lease".into(),
    };
    let released = store
        .release_worker_lease(&release, &fixture.evidence)
        .expect("release");
    assert_eq!(released.head.status, WorkerLeaseStatus::Released);

    let lease_two = WorkerLeaseId::new();
    let takeover = fixture.claim(worker_two, lease_two, 1, BASE_MS + 30_000);
    let taken = store
        .claim_worker_lease(&takeover, &fixture.evidence)
        .expect("released takeover");
    assert_eq!(taken.event.event_kind, WorkerLeaseEventKind::TakenOver);
    assert_eq!(taken.event.prior_status, Some(WorkerLeaseStatus::Released));
    assert_eq!(taken.head.generation, 2);
    assert!(matches!(
        store.renew_worker_lease(&WorkerLeaseRenewal {
            event_id: EventId::new(),
            lease_id: lease_one,
            worker_id: worker_one,
            task_id: fixture.task_id,
            lane: WorkerLane::Background,
            generation: 1,
            expected_transition_count: 3,
            occurred_at_ms: BASE_MS + 31_000,
            expires_at_ms: BASE_MS + 120_000,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    let before = store
        .logical_integrity_report(&fixture.evidence)
        .expect("pre-restart audit");
    assert_eq!(before.worker_registrations, 2);
    assert_eq!(before.worker_lease_events, 4);
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 40_000).expect("restart");
    let after = reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("post-restart audit");
    assert_eq!(before, after);
    assert_eq!(
        reopened
            .worker_lease_head(fixture.task_id, WorkerLane::Background)
            .expect("restarted head"),
        taken.head
    );
}

#[test]
fn checkpointed_external_handle_requires_evidence_before_expired_takeover() {
    let (fixture, mut store) = Fixture::new();
    let worker_one = WorkerId::new();
    let worker_two = WorkerId::new();
    Fixture::register(&mut store, worker_one, "checkpoint-owner", BASE_MS + 10);
    Fixture::register(&mut store, worker_two, "takeover-worker", BASE_MS + 11);
    let lease_one = WorkerLeaseId::new();
    let claim = fixture.claim(worker_one, lease_one, 0, BASE_MS + 100);
    store
        .claim_worker_lease(&claim, &fixture.evidence)
        .expect("claim");
    let checkpoint_request = fixture.checkpoint(
        worker_one,
        lease_one,
        1,
        BASE_MS + 1_000,
        "pty:qualification",
    );
    let checkpoint = store
        .commit_worker_checkpoint(&checkpoint_request, &fixture.evidence)
        .expect("checkpoint");
    assert_eq!(
        store
            .commit_worker_checkpoint(&checkpoint_request, &fixture.evidence)
            .expect("checkpoint replay"),
        checkpoint
    );
    let mut stale_checkpoint = fixture.checkpoint(
        worker_one,
        lease_one,
        1,
        BASE_MS + 2_000,
        "pty:qualification",
    );
    assert!(matches!(
        store.commit_worker_checkpoint(&stale_checkpoint, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    stale_checkpoint.checkpoint.expected_transition_count = 2;
    stale_checkpoint.checkpoint.expected_previous_checkpoint_id =
        Some(checkpoint.checkpoint.checkpoint_id);
    stale_checkpoint
        .checkpoint
        .expected_previous_checkpoint_sha256 = Some(checkpoint.checkpoint.integrity_sha256);

    let lease_two = WorkerLeaseId::new();
    let expiry_event_id = EventId::new();
    let mut no_reconciliation = fixture.claim(worker_two, lease_two, 1, BASE_MS + 61_000);
    no_reconciliation.expiry_event_id = Some(expiry_event_id);
    assert!(matches!(
        store.claim_worker_lease(&no_reconciliation, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput(
            "external handle reconciliation"
        ))
    ));
    let mut takeover = fixture.claim(worker_two, lease_two, 1, BASE_MS + 61_000);
    takeover.expiry_event_id = Some(expiry_event_id);
    takeover.reconciliation = vec![fixture.reconciliation(
        "pty:qualification",
        ExternalHandleOutcome::Stopped,
        BASE_MS + 60_500,
    )];
    let taken = store
        .claim_worker_lease(&takeover, &fixture.evidence)
        .expect("expired takeover");
    assert_eq!(
        taken.expiry_event.as_ref().map(|event| event.event_kind),
        Some(WorkerLeaseEventKind::Expired)
    );
    assert_eq!(taken.event.prior_status, Some(WorkerLeaseStatus::Expired));
    assert_eq!(taken.head.generation, 2);
    assert!(matches!(
        store.commit_worker_checkpoint(&stale_checkpoint, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("worker audit");
    assert_eq!(report.worker_checkpoints, 1);
    assert_eq!(report.worker_checkpoint_heads, 1);
    assert_eq!(report.worker_lease_events, 4);
}

#[test]
fn release_rejects_adopted_handle_and_audit_detects_projection_tampering() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "tamper-worker", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    let claim = fixture.claim(worker, lease, 0, BASE_MS + 100);
    store
        .claim_worker_lease(&claim, &fixture.evidence)
        .expect("claim");
    store
        .commit_worker_checkpoint(
            &fixture.checkpoint(worker, lease, 1, BASE_MS + 1_000, "job:background-1"),
            &fixture.evidence,
        )
        .expect("checkpoint");
    let adopted_release = WorkerLeaseRelease {
        event_id: EventId::new(),
        lease_id: lease,
        worker_id: worker,
        task_id: fixture.task_id,
        lane: WorkerLane::Background,
        generation: 1,
        expected_transition_count: 2,
        occurred_at_ms: BASE_MS + 2_000,
        reconciliation: vec![fixture.reconciliation(
            "job:background-1",
            ExternalHandleOutcome::Adopted,
            BASE_MS + 1_500,
        )],
        rationale: "release cannot leave adopted process ownership behind".into(),
    };
    assert!(matches!(
        store.release_worker_lease(&adopted_release, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput(
            "released lease cannot retain adopted handles"
        ))
    ));
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("clean worker audit");
    drop(store);

    let connection = Connection::open(&fixture.database).expect("tamper connection");
    assert!(
        connection
            .execute(
                "UPDATE worker_lease_events SET record_json = '{}'
                 WHERE event_kind = 'acquired'",
                [],
            )
            .is_err()
    );
    connection
        .execute(
            "UPDATE worker_lease_heads
             SET record_json = json_set(record_json, '$.generation', 99)",
            [],
        )
        .expect("corrupt mutable projection fixture");
    drop(connection);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 3_000).expect("reopen");
    assert!(matches!(
        reopened.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // The complete two-lane permit lifecycle stays visible.
fn foreground_priority_single_permit_notifications_and_restart_are_exact() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "scheduler-worker", BASE_MS + 10);
    let background_lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, background_lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("background lease");
    let foreground_lease = WorkerLeaseId::new();
    let mut foreground_claim = fixture.claim(worker, foreground_lease, 0, BASE_MS + 101);
    foreground_claim.lane = WorkerLane::Foreground;
    store
        .claim_worker_lease(&foreground_claim, &fixture.evidence)
        .expect("foreground lease");

    let background_turn = ModelTurnId::new();
    let foreground_turn = ModelTurnId::new();
    let background_submission = fixture.submission(
        &store,
        WorkerLane::Background,
        background_turn,
        BASE_MS + 1_000,
    );
    let foreground_submission = fixture.submission(
        &store,
        WorkerLane::Foreground,
        foreground_turn,
        BASE_MS + 2_000,
    );
    store
        .submit_model_turn(&background_submission)
        .expect("background queue");
    store
        .submit_model_turn(&foreground_submission)
        .expect("foreground queue");
    assert_eq!(
        store
            .next_model_turn()
            .expect("next turn")
            .map(|turn| turn.turn_id),
        Some(foreground_turn)
    );
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 3_000,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    let foreground_dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: foreground_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 3_000,
        })
        .expect("foreground dispatch");
    assert_eq!(foreground_dispatch.permit.generation, 1);
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 1,
            expected_permit_transition_count: 1,
            occurred_at_ms: BASE_MS + 3_500,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));

    let model_output = fixture
        .evidence
        .put_bytes(b"bounded foreground model response")
        .expect("model output evidence");
    let foreground_settlement = ModelTurnSettlement {
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        turn_id: foreground_turn,
        expected_event_count: 2,
        expected_permit_generation: Some(1),
        expected_permit_transition_count: Some(1),
        outcome: ModelTurnOutcome::Completed,
        result_sha256: Some(model_output.sha256),
        settlement_evidence_sha256: fixture.checkpoint_evidence.sha256,
        occurred_at_ms: BASE_MS + 4_000,
        rationale: "local model generation settled; task verification remains separate".into(),
    };
    let foreground_settled = store
        .settle_model_turn(&foreground_settlement, &fixture.evidence)
        .expect("foreground settlement");
    assert_eq!(foreground_settled.head.status, ModelTurnStatus::Completed);
    assert!(
        store
            .plan_node_heads(fixture.start.plan.plan_id, fixture.start.plan.revision)
            .expect("plan state remains independently controlled")
            .iter()
            .all(|head| head.status != PlanNodeStatus::Completed)
    );
    assert_eq!(
        foreground_settled.notification.event.kind,
        NotificationKind::WorkSettled
    );
    assert_eq!(
        foreground_settled
            .permit
            .as_ref()
            .map(|permit| permit.transition_count),
        Some(2)
    );
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 1,
            expected_permit_transition_count: 2,
            occurred_at_ms: BASE_MS + 3_500,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));

    let background_dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: background_turn,
            expected_permit_generation: 1,
            expected_permit_transition_count: 2,
            occurred_at_ms: BASE_MS + 5_000,
        })
        .expect("background dispatch");
    assert_eq!(background_dispatch.permit.generation, 2);
    assert_eq!(background_dispatch.permit.transition_count, 3);
    let background_settlement = ModelTurnSettlement {
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        turn_id: background_turn,
        expected_event_count: 2,
        expected_permit_generation: Some(2),
        expected_permit_transition_count: Some(3),
        outcome: ModelTurnOutcome::Failed,
        result_sha256: None,
        settlement_evidence_sha256: fixture.reconciliation_evidence.sha256,
        occurred_at_ms: BASE_MS + 6_000,
        rationale: "controller observed a failed background generation".into(),
    };
    store
        .settle_model_turn(&background_settlement, &fixture.evidence)
        .expect("background settlement");
    assert!(store.next_model_turn().expect("empty queue").is_none());
    assert_eq!(
        store
            .settle_model_turn(&foreground_settlement, &fixture.evidence)
            .expect("historical settlement replay")
            .permit
            .expect("historical permit")
            .transition_count,
        2
    );

    let page = store
        .notification_page(fixture.scope.owner_id, 0, 8)
        .expect("notification page");
    assert_eq!(page.notifications.len(), 2);
    let acknowledged_seq = page
        .notifications
        .first()
        .expect("first notification")
        .notification_seq;
    let pending_seq = page
        .notifications
        .last()
        .expect("pending notification")
        .notification_seq;
    let acknowledgement = NotificationAcknowledgement {
        event_id: EventId::new(),
        owner_id: fixture.scope.owner_id,
        consumer_id: "operator-ui".into(),
        expected_notification_seq: 0,
        notification_seq: acknowledged_seq,
        occurred_at_ms: BASE_MS + 7_000,
    };
    let cursor = store
        .acknowledge_notifications(&acknowledgement)
        .expect("notification acknowledgement");
    assert_eq!(
        store
            .acknowledge_notifications(&acknowledgement)
            .expect("acknowledgement replay"),
        cursor
    );
    let mut cross_owner = acknowledgement.clone();
    cross_owner.event_id = EventId::new();
    cross_owner.owner_id = OwnerId::new();
    assert!(matches!(
        store.acknowledge_notifications(&cross_owner),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut stale_cursor = acknowledgement.clone();
    stale_cursor.event_id = EventId::new();
    assert!(matches!(
        store.acknowledge_notifications(&stale_cursor),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut backward_time = acknowledgement.clone();
    backward_time.event_id = EventId::new();
    backward_time.expected_notification_seq = acknowledged_seq;
    backward_time.notification_seq = pending_seq;
    backward_time.occurred_at_ms = BASE_MS + 6_999;
    assert!(matches!(
        store.acknowledge_notifications(&backward_time),
        Err(MemoryStoreError::StaleRevision)
    ));
    let before = store
        .logical_integrity_report(&fixture.evidence)
        .expect("scheduler integrity");
    assert_eq!(before.model_turn_requests, 2);
    assert_eq!(before.model_turn_events, 6);
    assert_eq!(before.notification_events, 2);
    assert_eq!(before.notification_ack_events, 1);
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 8_000).expect("restart");
    assert_eq!(
        reopened
            .logical_integrity_report(&fixture.evidence)
            .expect("restart scheduler integrity"),
        before
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Checkpoint invalidation and heartbeat preservation are one case.
fn checkpoint_change_stales_queue_but_heartbeat_does_not_and_running_state_restarts() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "checkpoint-scheduler", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    let stale_turn = ModelTurnId::new();
    store
        .submit_model_turn(&fixture.submission(
            &store,
            WorkerLane::Background,
            stale_turn,
            BASE_MS + 1_000,
        ))
        .expect("queue before checkpoint");
    store
        .commit_worker_checkpoint(
            &fixture.checkpoint(worker, lease, 1, BASE_MS + 2_000, "job:scheduler"),
            &fixture.evidence,
        )
        .expect("progress checkpoint");
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: stale_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 3_000,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    store
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id: stale_turn,
                expected_event_count: 1,
                expected_permit_generation: None,
                expected_permit_transition_count: None,
                outcome: ModelTurnOutcome::Cancelled,
                result_sha256: None,
                settlement_evidence_sha256: fixture.checkpoint_evidence.sha256,
                occurred_at_ms: BASE_MS + 3_500,
                rationale: "checkpoint changed before dispatch".into(),
            },
            &fixture.evidence,
        )
        .expect("cancel stale queued turn");

    let current_turn = ModelTurnId::new();
    store
        .submit_model_turn(&fixture.submission(
            &store,
            WorkerLane::Background,
            current_turn,
            BASE_MS + 4_000,
        ))
        .expect("queue current checkpoint");
    store
        .renew_worker_lease(&WorkerLeaseRenewal {
            event_id: EventId::new(),
            lease_id: lease,
            worker_id: worker,
            task_id: fixture.task_id,
            lane: WorkerLane::Background,
            generation: 1,
            expected_transition_count: 2,
            occurred_at_ms: BASE_MS + 5_000,
            expires_at_ms: BASE_MS + 100_000,
        })
        .expect("heartbeat without progress change");
    let running = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: current_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 6_000,
        })
        .expect("dispatch after heartbeat");
    assert_eq!(running.head.status, ModelTurnStatus::Running);
    let before = store
        .logical_integrity_report(&fixture.evidence)
        .expect("running scheduler integrity");
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 7_000).expect("restart");
    assert_eq!(
        reopened
            .logical_integrity_report(&fixture.evidence)
            .expect("running restart integrity"),
        before
    );
    assert!(
        reopened
            .next_model_turn()
            .expect("no queued turn")
            .is_none()
    );
}

#[test]
fn scheduler_events_are_immutable_and_projection_corruption_fails_closed() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "scheduler-tamper", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    let turn_id = ModelTurnId::new();
    let queued = store
        .submit_model_turn(&fixture.submission(
            &store,
            WorkerLane::Background,
            turn_id,
            BASE_MS + 1_000,
        ))
        .expect("queued turn");
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("clean scheduler audit");

    let connection = Connection::open(&fixture.database).expect("tamper connection");
    let immutable = connection
        .execute(
            "UPDATE model_turn_events SET record_json = record_json WHERE event_id = ?1",
            [queued.event.event_id.to_string()],
        )
        .expect_err("scheduler events must be immutable");
    assert!(immutable.to_string().contains("append-only"));
    assert_eq!(
        connection
            .execute(
                "UPDATE model_turn_heads
                 SET record_json = json_set(record_json, '$.status', 'completed')
                 WHERE turn_id = ?1",
                [turn_id.to_string()],
            )
            .expect("corrupt mutable projection"),
        1
    );
    drop(connection);
    drop(store);

    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 2_000).expect("restart");
    assert!(matches!(
        reopened.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Queue and running deadlines share one permit lifecycle.
fn queue_and_runtime_deadlines_fail_closed_and_release_the_permit() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "scheduler-deadline", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");

    let expired_turn = ModelTurnId::new();
    let mut expired_submission = fixture.submission(
        &store,
        WorkerLane::Background,
        expired_turn,
        BASE_MS + 1_000,
    );
    expired_submission.request.must_start_by_ms = BASE_MS + 2_000;
    store
        .submit_model_turn(&expired_submission)
        .expect("queue deadline turn");
    assert!(matches!(
        store.dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: expired_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 2_001,
        }),
        Err(MemoryStoreError::StaleRevision)
    ));
    store
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id: expired_turn,
                expected_event_count: 1,
                expected_permit_generation: None,
                expected_permit_transition_count: None,
                outcome: ModelTurnOutcome::Cancelled,
                result_sha256: None,
                settlement_evidence_sha256: fixture.checkpoint_evidence.sha256,
                occurred_at_ms: BASE_MS + 2_100,
                rationale: "queue deadline expired before dispatch".into(),
            },
            &fixture.evidence,
        )
        .expect("cancel expired queued turn");

    let timed_turn = ModelTurnId::new();
    let mut timed_submission =
        fixture.submission(&store, WorkerLane::Background, timed_turn, BASE_MS + 3_000);
    timed_submission.request.maximum_runtime_ms = 1_000;
    store
        .submit_model_turn(&timed_submission)
        .expect("queue bounded turn");
    let dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: timed_turn,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: BASE_MS + 4_000,
        })
        .expect("dispatch bounded turn");
    let mut late_settlement = ModelTurnSettlement {
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        turn_id: timed_turn,
        expected_event_count: 2,
        expected_permit_generation: Some(dispatch.permit.generation),
        expected_permit_transition_count: Some(dispatch.permit.transition_count),
        outcome: ModelTurnOutcome::Failed,
        result_sha256: None,
        settlement_evidence_sha256: fixture.reconciliation_evidence.sha256,
        occurred_at_ms: BASE_MS + 5_001,
        rationale: "late non-timeout outcome must fail closed".into(),
    };
    assert!(matches!(
        store.settle_model_turn(&late_settlement, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    late_settlement.outcome = ModelTurnOutcome::TimedOut;
    late_settlement.rationale = "controller verified the runtime deadline expired".into();
    let timed_out = store
        .settle_model_turn(&late_settlement, &fixture.evidence)
        .expect("timeout settlement");
    assert_eq!(timed_out.head.status, ModelTurnStatus::TimedOut);
    assert_eq!(
        timed_out
            .permit
            .expect("released model permit")
            .current_turn_id,
        None
    );
    assert_eq!(
        timed_out.notification.event.kind,
        NotificationKind::WorkFailed
    );
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("deadline scheduler audit");
}

#[test]
#[allow(clippy::too_many_lines)] // Long-history replay includes exact restart and equal timestamps.
fn successful_tool_evidence_pages_cross_sixty_four_results_and_resume_equal_timestamps() {
    let (fixture, mut store)=Fixture::new();
    let worker=WorkerId::new();let lease=WorkerLeaseId::new();
    Fixture::register(&mut store,worker,"paged-evidence-worker",BASE_MS+10);
    store.claim_worker_lease(&fixture.claim(worker,lease,0,BASE_MS+100),&fixture.evidence).unwrap();
    fixture.start_plan_node(&mut store,BASE_MS+200);
    let mut expected=Vec::new();
    for index in 0..65 {
        let attempt_id=ActionAttemptId::new();
        fixture.commit_attempt_checkpoint(&mut store,worker,lease,attempt_id,BASE_MS+250,
            &format!("unit:page-{index}"));
        let mut preparation=fixture.attempt_preparation(&store,attempt_id,ActionId::new(),BASE_MS+300);
        preparation.attempt.tool_name="research.select".into();
        store.prepare_action_attempt(&preparation).unwrap();
        let result=fixture.evidence.put_bytes(format!("retained result {index}").as_bytes()).unwrap();
        let evidence=fixture.evidence.put_bytes(format!("observation {index}").as_bytes()).unwrap();
        for (count,from,to,time,body) in [
            (1,ActionAttemptState::Prepared,ActionAttemptState::Launched,BASE_MS+350,None),
            (2,ActionAttemptState::Launched,ActionAttemptState::Observed,BASE_MS+400,Some(result.sha256)),
        ] {
            store.transition_action_attempt(&ActionAttemptTransition {
                event_id:EventId::new(),attempt_id,expected_state:from,expected_event_count:count,
                state:to,occurred_at_ms:time,result_sha256:body,evidence_sha256:evidence.sha256,
                rationale:"exact paginated result fixture".into(),
            },&fixture.evidence).unwrap();
        }
        expected.push((attempt_id.to_string(),result.sha256));
    }
    expected.sort_by(|left,right|left.0.cmp(&right.0));
    assert!(store.successful_action_result_evidence_for_tool(fixture.task_id,"research.select",
        BASE_MS+500,&fixture.evidence).is_err(),"legacy bounded API remains explicit");
    let first=store.successful_action_result_evidence_for_tool_page(fixture.task_id,"research.select",
        BASE_MS+500,None,17,&fixture.evidence).unwrap();
    assert_eq!(first.result_evidence_sha256.len(),17);
    let mut actual=first.result_evidence_sha256;let mut after=first.next;
    drop(store);
    let reopened=MemoryStore::open(&fixture.database,BASE_MS+600).unwrap();
    while let Some(cursor)=after {
        let cursor=serde_json::from_slice(&serde_json::to_vec(&cursor).unwrap()).unwrap();
        let page=reopened.successful_action_result_evidence_for_tool_page(fixture.task_id,"research.select",
            BASE_MS+500,Some(cursor),17,&fixture.evidence).unwrap();
        assert!(!page.result_evidence_sha256.is_empty());
        actual.extend(page.result_evidence_sha256);after=page.next;
    }
    assert_eq!(actual,expected.into_iter().map(|(_,sha)|sha).collect::<Vec<_>>());
    assert!(reopened.successful_action_result_evidence_for_tool_page(fixture.task_id,"other.tool",
        BASE_MS+500,None,17,&fixture.evidence).unwrap().result_evidence_sha256.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)] // The complete attempt lifecycle is one causal test.
fn plan_bound_action_attempt_lifecycle_is_exact_restart_safe_and_not_completion() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "attempt-worker", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 250,
        "unit:attempt-lifecycle",
    );
    let mut preparation =
        fixture.attempt_preparation(&store, attempt_id, ActionId::new(), BASE_MS + 300);
    preparation.attempt.runtime_profile_evidence_sha256 =
        Some(Sha256Digest::hash(b"complete-live-runtime-profile"));
    let prepared = store
        .prepare_action_attempt(&preparation)
        .expect("prepare attempt");
    assert_eq!(prepared.head.state, ActionAttemptState::Prepared);
    assert_eq!(
        store
            .prepare_action_attempt(&preparation)
            .expect("preparation replay"),
        prepared
    );
    let mut changed_replay = preparation.clone();
    changed_replay.attempt.tool_name = "process.job.status".into();
    assert!(matches!(
        store.prepare_action_attempt(&changed_replay),
        Err(MemoryStoreError::StaleRevision)
    ));
    let execution_pin = ActionAttemptExecutionPin {
        attempt_id,
        controller_action_id: prepared.attempt.controller_action_id,
        tool_name: prepared.attempt.tool_name.clone(),
        catalog_revision: prepared.attempt.catalog_revision,
        runtime_profile_evidence_sha256: prepared.attempt.runtime_profile_evidence_sha256,
        tool_descriptor_sha256: prepared.attempt.tool_descriptor_sha256,
        input_schema_sha256: prepared.attempt.input_schema_sha256,
        arguments_sha256: prepared.attempt.arguments_sha256,
        capability_grants_sha256: prepared.attempt.capability_grants_sha256,
        configuration_sha256: prepared.attempt.configuration_sha256,
        isolation_profile_sha256: prepared.attempt.isolation_profile_sha256,
        retry_safety: prepared.attempt.retry_safety,
    };
    let authority = store
        .authorize_action_attempt_execution(&execution_pin)
        .expect("exact execution authority");
    assert_eq!(authority.attempt, prepared.attempt);
    assert_eq!(authority.head, prepared.head);
    let mut wrong_execution_pin = execution_pin.clone();
    wrong_execution_pin.arguments_sha256 = Sha256Digest::hash(b"changed arguments");
    assert!(matches!(
        store.authorize_action_attempt_execution(&wrong_execution_pin),
        Err(MemoryStoreError::StaleRevision)
    ));
    let mut wrong_runtime_pin = execution_pin;
    wrong_runtime_pin.runtime_profile_evidence_sha256 =
        Some(Sha256Digest::hash(b"substituted-live-runtime-profile"));
    assert!(matches!(
        store.authorize_action_attempt_execution(&wrong_runtime_pin),
        Err(MemoryStoreError::StaleRevision)
    ));

    let launch_evidence = fixture
        .evidence
        .put_bytes(b"systemd launch observation")
        .expect("launch evidence");
    let missing_evidence_launch = ActionAttemptTransition {
        event_id: EventId::new(),
        attempt_id,
        expected_state: ActionAttemptState::Prepared,
        expected_event_count: 1,
        state: ActionAttemptState::Launched,
        occurred_at_ms: BASE_MS + 350,
        result_sha256: None,
        evidence_sha256: Sha256Digest::hash(b"evidence-that-was-never-retained"),
        rationale: "missing evidence must fail before launch state changes".into(),
    };
    assert!(
        store
            .transition_action_attempt(&missing_evidence_launch, &fixture.evidence)
            .is_err()
    );
    assert_eq!(
        store
            .action_attempt_head(attempt_id)
            .expect("unchanged prepared attempt")
            .state,
        ActionAttemptState::Prepared
    );
    let launched = ActionAttemptTransition {
        event_id: EventId::new(),
        attempt_id,
        expected_state: ActionAttemptState::Prepared,
        expected_event_count: 1,
        state: ActionAttemptState::Launched,
        occurred_at_ms: BASE_MS + 400,
        result_sha256: None,
        evidence_sha256: launch_evidence.sha256,
        rationale: "controller observed the predetermined launch identity".into(),
    };
    let launched_receipt = store
        .transition_action_attempt(&launched, &fixture.evidence)
        .expect("launch attempt");
    assert_eq!(launched_receipt.head.state, ActionAttemptState::Launched);
    assert_eq!(
        store
            .transition_action_attempt(&launched, &fixture.evidence)
            .expect("launch replay"),
        launched_receipt
    );
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 450,
        "unit:attempt-lifecycle-after-launch",
    );

    let result = fixture
        .evidence
        .put_bytes(b"bounded action result")
        .expect("result evidence");
    let observation = fixture
        .evidence
        .put_bytes(b"controller process observation")
        .expect("observation evidence");
    let observed = store
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Launched,
                expected_event_count: 2,
                state: ActionAttemptState::Observed,
                occurred_at_ms: BASE_MS + 500,
                result_sha256: Some(result.sha256),
                evidence_sha256: observation.sha256,
                rationale: "controller retained the exact terminal result".into(),
            },
            &fixture.evidence,
        )
        .expect("observe attempt");
    assert_eq!(observed.head.state, ActionAttemptState::Observed);
    let verification = fixture
        .evidence
        .put_bytes(b"independent attempt verification")
        .expect("verification evidence");
    let verified = store
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Observed,
                expected_event_count: 3,
                state: ActionAttemptState::Verified,
                occurred_at_ms: BASE_MS + 600,
                result_sha256: Some(result.sha256),
                evidence_sha256: verification.sha256,
                rationale: "independent verifier accepted only the attempt result".into(),
            },
            &fixture.evidence,
        )
        .expect("verify attempt");
    assert_eq!(verified.head.state, ActionAttemptState::Verified);
    let settlement = fixture
        .evidence
        .put_bytes(b"controller attempt settlement")
        .expect("settlement evidence");
    let settled_transition = ActionAttemptTransition {
        event_id: EventId::new(),
        attempt_id,
        expected_state: ActionAttemptState::Verified,
        expected_event_count: 4,
        state: ActionAttemptState::Settled,
        occurred_at_ms: BASE_MS + 700,
        result_sha256: Some(result.sha256),
        evidence_sha256: settlement.sha256,
        rationale: "attempt settled without changing plan completion".into(),
    };
    let settled = store
        .transition_action_attempt(&settled_transition, &fixture.evidence)
        .expect("settle attempt");
    assert_eq!(settled.head.state, ActionAttemptState::Settled);
    assert_eq!(
        store.action_attempt(attempt_id).expect("immutable attempt"),
        prepared.attempt
    );
    assert_eq!(
        store.action_attempt_head(attempt_id).expect("attempt head"),
        settled.head
    );
    assert!(
        store
            .plan_node_heads(fixture.start.plan.plan_id, fixture.start.plan.revision)
            .expect("independent plan state")
            .iter()
            .all(|head| head.status != PlanNodeStatus::Completed)
    );
    let before = store
        .logical_integrity_report(&fixture.evidence)
        .expect("attempt logical audit");
    assert_eq!(before.action_attempts, 1);
    assert_eq!(before.action_attempt_events, 5);
    assert_eq!(before.action_attempt_heads, 1);
    assert_eq!(
        store
            .successful_action_result_evidence_for_tool(
                fixture.task_id,
                &prepared.attempt.tool_name,
                BASE_MS + 700,
                &fixture.evidence,
            )
            .expect("successful tool result evidence"),
        vec![result.sha256]
    );
    assert!(
        store
            .successful_action_result_evidence_for_tool(
                fixture.task_id,
                "research.select",
                BASE_MS + 700,
                &fixture.evidence,
            )
            .expect("unmatched tool result evidence")
            .is_empty()
    );
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 800).expect("restart");
    assert_eq!(
        reopened
            .logical_integrity_report(&fixture.evidence)
            .expect("restart attempt audit"),
        before
    );
    assert_eq!(
        reopened
            .successful_action_result_evidence_for_tool(
                fixture.task_id,
                &prepared.attempt.tool_name,
                BASE_MS + 800,
                &fixture.evidence,
            )
            .expect("restart-safe successful tool evidence"),
        vec![result.sha256]
    );
}

#[test]
fn attempt_audit_uses_exact_checkpoint_when_a_later_checkpoint_shares_its_timestamp() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(
        &mut store,
        worker,
        "same-time-checkpoint-worker",
        BASE_MS + 10,
    );
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);

    let first_attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        first_attempt_id,
        BASE_MS + 250,
        "unit:same-time-checkpoint-1",
    );
    store
        .prepare_action_attempt(&fixture.attempt_preparation(
            &store,
            first_attempt_id,
            ActionId::new(),
            BASE_MS + 300,
        ))
        .expect("first action attempt");

    let second_attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        second_attempt_id,
        BASE_MS + 300,
        "unit:same-time-checkpoint-2",
    );
    store
        .prepare_action_attempt(&fixture.attempt_preparation(
            &store,
            second_attempt_id,
            ActionId::new(),
            BASE_MS + 301,
        ))
        .expect("second action attempt");

    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("same-time checkpoint audit");
    assert_eq!(report.action_attempts, 2);
    assert_eq!(report.action_attempt_events, 2);
    assert_eq!(report.action_attempt_heads, 2);
}

#[test]
#[allow(clippy::too_many_lines)]
fn checkpoint_change_blocks_launch_while_sequential_node_actions_remain_exact() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "attempt-stale", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 250,
        "unit:attempt-stale-1",
    );
    let preparation =
        fixture.attempt_preparation(&store, attempt_id, ActionId::new(), BASE_MS + 300);
    store
        .prepare_action_attempt(&preparation)
        .expect("prepare attempt");
    let second_attempt_id = ActionAttemptId::new();
    let second_action_id = ActionId::new();
    let duplicate =
        fixture.attempt_preparation(&store, second_attempt_id, second_action_id, BASE_MS + 301);
    assert!(matches!(
        store.prepare_action_attempt(&duplicate),
        Err(MemoryStoreError::StaleRevision)
    ));
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        second_attempt_id,
        BASE_MS + 350,
        "unit:attempt-current-2",
    );
    store
        .prepare_action_attempt(&fixture.attempt_preparation(
            &store,
            second_attempt_id,
            second_action_id,
            BASE_MS + 360,
        ))
        .expect("prepare a sequential tool action in the same node attempt");
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 400,
        "unit:attempt-stale-2",
    );
    let launch_evidence = fixture
        .evidence
        .put_bytes(b"stale launch must not happen")
        .expect("launch evidence");
    assert!(matches!(
        store.transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Prepared,
                expected_event_count: 1,
                state: ActionAttemptState::Launched,
                occurred_at_ms: BASE_MS + 500,
                result_sha256: None,
                evidence_sha256: launch_evidence.sha256,
                rationale: "stale checkpoint cannot launch".into(),
            },
            &fixture.evidence,
        ),
        Err(MemoryStoreError::StaleRevision)
    ));
    let quarantine_evidence = fixture
        .evidence
        .put_bytes(b"stale prepared attempt quarantined")
        .expect("quarantine evidence");
    let quarantined = store
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Prepared,
                expected_event_count: 1,
                state: ActionAttemptState::Quarantined,
                occurred_at_ms: BASE_MS + 600,
                result_sha256: None,
                evidence_sha256: quarantine_evidence.sha256,
                rationale: "controller quarantined the stale launch intent".into(),
            },
            &fixture.evidence,
        )
        .expect("quarantine stale attempt");
    assert_eq!(quarantined.head.state, ActionAttemptState::Quarantined);
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("quarantine audit");
}

#[test]
fn multi_action_schema_rebuild_preserves_attempts_events_heads_and_integrity() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    let lease = WorkerLeaseId::new();
    Fixture::register(&mut store, worker, "attempt-migration", BASE_MS + 10);
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 250,
        "unit:attempt-migration",
    );
    let prepared = store
        .prepare_action_attempt(&fixture.attempt_preparation(
            &store,
            attempt_id,
            ActionId::new(),
            BASE_MS + 300,
        ))
        .expect("prepare retained migration attempt");
    drop(store);

    let connection = Connection::open(&fixture.database).expect("migration marker connection");
    worker_schema::restore_v27_worker_events(&connection);
    connection
        .execute_batch(
            "DROP TABLE stage_issue_heads;
             DROP TABLE stage_issue_events;
             DROP TABLE stage_issues;
             DROP TABLE delivery_profile_heads;
             DROP TABLE delivery_profile_events;
             DROP TABLE nested_model_turn_bindings;
             DELETE FROM schema_migrations WHERE version >= 22;
             PRAGMA user_version = 21;",
        )
        .expect("restore pre-migration marker");
    drop(connection);

    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 400).expect("migrate to current");
    assert_eq!(
        reopened
            .action_attempt(attempt_id)
            .expect("retained attempt"),
        prepared.attempt
    );
    assert_eq!(
        reopened
            .action_attempt_head(attempt_id)
            .expect("retained attempt head"),
        prepared.head
    );
    reopened
        .logical_integrity_report(&fixture.evidence)
        .expect("post-migration logical integrity");
    drop(reopened);

    let inspected = Connection::open(&fixture.database).expect("inspect migrated schema");
    let schema: String = inspected
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = 'action_attempts'",
            [],
            |row| row.get(0),
        )
        .expect("action-attempt schema");
    assert!(!schema.contains("UNIQUE(plan_id, plan_revision, node_id, node_attempt_count)"));
    let migration: i64 = inspected
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 22 AND name = 'multi-action-plan-node-attempts'",
            [],
            |row| row.get(0),
        )
        .expect("migration receipt");
    assert_eq!(migration, 1);
}

#[test]
fn attempt_events_are_immutable_and_projection_tampering_fails_closed() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    Fixture::register(&mut store, worker, "attempt-tamper", BASE_MS + 10);
    let lease = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, lease, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .expect("worker lease");
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let attempt_id = ActionAttemptId::new();
    fixture.commit_attempt_checkpoint(
        &mut store,
        worker,
        lease,
        attempt_id,
        BASE_MS + 250,
        "unit:attempt-tamper",
    );
    let prepared = store
        .prepare_action_attempt(&fixture.attempt_preparation(
            &store,
            attempt_id,
            ActionId::new(),
            BASE_MS + 300,
        ))
        .expect("prepare attempt");
    store
        .logical_integrity_report(&fixture.evidence)
        .expect("clean attempt audit");
    let connection = Connection::open(&fixture.database).expect("tamper connection");
    assert!(
        connection
            .execute(
                "UPDATE action_attempt_events SET record_json = record_json WHERE event_id = ?1",
                [prepared.event.event_id.to_string()],
            )
            .expect_err("attempt events are append-only")
            .to_string()
            .contains("append-only")
    );
    assert_eq!(
        connection
            .execute(
                "UPDATE action_attempt_heads
                 SET record_json = json_set(record_json, '$.state', 'settled')
                 WHERE attempt_id = ?1",
                [attempt_id.to_string()],
            )
            .expect("corrupt attempt projection"),
        1
    );
    drop(connection);
    drop(store);
    let reopened = MemoryStore::open(&fixture.database, BASE_MS + 400).expect("restart");
    assert!(matches!(
        reopened.logical_integrity_report(&fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Exact historical schema fixture stays auditable in one place.
fn worker_tables_survive_current_schema_upgrade_offline() {
    let (fixture, store) = Fixture::new();
    drop(store);
    let connection = Connection::open(&fixture.database).expect("schema connection");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user version");
    let migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 10 AND name = 'durable-worker-leases-and-checkpoints'",
            [],
            |row| row.get(0),
        )
        .expect("migration row");
    let scheduler_migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 11 AND name = 'model-turn-scheduler-and-notifications'",
            [],
            |row| row.get(0),
        )
        .expect("scheduler migration row");
    let attempt_migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 12 AND name = 'plan-bound-action-attempts'",
            [],
            |row| row.get(0),
        )
        .expect("attempt migration row");
    let multi_action_migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 22 AND name = 'multi-action-plan-node-attempts'",
            [],
            |row| row.get(0),
        )
        .expect("multi-action migration row");
    let nested_turn_migration: i64 = connection
        .query_row(
            "SELECT count(*) FROM schema_migrations
             WHERE version = 23 AND name = 'nested-model-turn-lineage'",
            [],
            |row| row.get(0),
        )
        .expect("nested model turn migration row");
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN (
                'worker_registrations', 'worker_lease_events', 'worker_lease_heads',
                'worker_checkpoints', 'worker_checkpoint_heads'
             )",
            [],
            |row| row.get(0),
        )
        .expect("worker tables");
    let scheduler_tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN (
                'model_turn_requests', 'model_turn_events', 'model_turn_heads',
                'model_permit_head', 'notification_events',
                'notification_ack_events', 'notification_delivery_heads',
                'nested_model_turn_bindings'
             )",
            [],
            |row| row.get(0),
        )
        .expect("scheduler tables");
    let attempt_tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN (
                'action_attempts', 'action_attempt_events', 'action_attempt_heads'
             )",
            [],
            |row| row.get(0),
        )
        .expect("attempt tables");
    assert_eq!(version, 28);
    assert_eq!(migration, 1);
    assert_eq!(scheduler_migration, 1);
    assert_eq!(attempt_migration, 1);
    assert_eq!(multi_action_migration, 1);
    assert_eq!(nested_turn_migration, 1);
    assert_eq!(tables, 5);
    assert_eq!(scheduler_tables, 8);
    assert_eq!(attempt_tables, 3);
    assert_ne!(
        fixture.checkpoint_evidence.sha256,
        Sha256Digest::from_bytes([0; 32])
    );
    assert!(fixture.scope.conversation_id.is_some());
    assert!(fixture.branch_id.is_v7());
    worker_schema::restore_v27_worker_events(&connection);
    connection
        .execute_batch(
            "DROP TABLE stage_issue_heads;
             DROP TABLE stage_issue_events;
             DROP TABLE stage_issues;
             DROP TABLE delivery_profile_heads;
             DROP TABLE delivery_profile_events;
             DROP TABLE resource_pressure_head;
             DROP TABLE resource_pressure_events;
             DROP TABLE resource_pressure_observations;
             DROP TABLE turn_attachments;
             DROP TABLE causal_replans;
             DROP TABLE completion_verifications;
             DROP TABLE completion_audit_results;
             DROP TABLE completion_audit_generation_turns;
             DROP TABLE repair_problem_heads;
             DROP TABLE repair_problem_events;
             DROP TABLE repair_attempts;
             DROP TABLE completion_audit_requests;
             DROP TABLE completion_candidates;
             DROP TABLE repair_problems;
             DROP TABLE nested_model_turn_bindings;
             DROP TABLE action_attempt_heads;
             DROP TABLE action_attempt_events;
             DROP TABLE action_attempts;
             DROP TABLE notification_delivery_heads;
             DROP TABLE notification_ack_events;
             DROP TABLE notification_events;
             DROP TABLE model_permit_head;
             DROP TABLE model_turn_heads;
             DROP TABLE model_turn_terminal_results;
             DROP TABLE model_turn_dispatch_bindings;
             DROP TABLE model_turn_events;
             DROP TABLE model_turn_bindings;
             DROP TABLE model_turn_requests;
             DELETE FROM schema_migrations WHERE version >= 11;
             PRAGMA user_version = 10;",
        )
        .expect("downgrade to schema ten");
    drop(connection);
    let upgraded = MemoryStore::open(&fixture.database, BASE_MS + 1).expect("schema ten upgrade");
    upgraded
        .logical_integrity_report(&fixture.evidence)
        .expect("upgraded scheduler audit");
}
#[test]
fn atomic_running_handoff_is_cas_idempotent_and_keeps_ordinary_guards() {
    use local_ai_memory::WorkerLeaseHandoff;
    let (fixture,mut store)=Fixture::new();let w1=WorkerId::new();let w2=WorkerId::new();
    Fixture::register(&mut store,w1,"same-owner",BASE_MS+10);Fixture::register(&mut store,w2,"same-owner",BASE_MS+11);
    let claim=fixture.claim(w1,WorkerLeaseId::new(),0,BASE_MS+100);store.claim_worker_lease(&claim,&fixture.evidence).unwrap();
    let mut cp=fixture.checkpoint(w1,claim.lease_id,1,BASE_MS+200,"job:running");cp.checkpoint.current_action_attempt_id=None;
    let old=store.commit_worker_checkpoint(&cp,&fixture.evidence).unwrap();
    let mut next=fixture.claim(w2,WorkerLeaseId::new(),1,BASE_MS+300);
    next.reconciliation=vec![fixture.reconciliation("job:running",ExternalHandleOutcome::Adopted,BASE_MS+250)];
    assert!(store.claim_worker_lease(&next,&fixture.evidence).is_err());
    let mut draft=cp.checkpoint.clone();draft.checkpoint_id=CheckpointId::new();draft.lease_id=next.lease_id;draft.worker_id=w2;draft.generation=2;
    draft.expected_transition_count=old.lease_head.transition_count;draft.created_at_ms=next.claimed_at_ms;
    let request=WorkerLeaseHandoff{previous:old.lease_head.clone(),claim:next,checkpoint:draft};
    let mut stale=request.clone();stale.previous.transition_count+=1;assert!(store.handoff_worker_lease(&stale,&fixture.evidence).is_err());
    let mut foreign=request.clone();foreign.checkpoint.remaining_budgets.insert("attempts".into(),99);assert!(store.handoff_worker_lease(&foreign,&fixture.evidence).is_err());
    let mut missing=request.clone();missing.claim.reconciliation.clear();assert!(store.handoff_worker_lease(&missing,&fixture.evidence).is_err());
    // An error after checkpoint insertion must rollback every projection and event.
    let inject=rusqlite::Connection::open(&fixture.database).unwrap();
    inject.execute_batch("CREATE TRIGGER fail_handoff BEFORE INSERT ON worker_lease_events WHEN NEW.event_kind='handed_off' BEGIN SELECT RAISE(ABORT,'synthetic partial transaction'); END;").unwrap();
    assert!(store.handoff_worker_lease(&request,&fixture.evidence).is_err());
    assert_eq!(store.worker_lease_head(fixture.task_id,WorkerLane::Background).unwrap(),old.lease_head);
    assert!(store.worker_checkpoint_record(request.checkpoint.checkpoint_id).is_err());
    inject.execute_batch("DROP TRIGGER fail_handoff").unwrap();drop(inject);
    let transferred=store.handoff_worker_lease(&request,&fixture.evidence).unwrap();
    assert_eq!(transferred.lease_event.event_kind,WorkerLeaseEventKind::HandedOff);
    assert_eq!(transferred.checkpoint.open_external_handles,vec!["job:running"]);
    assert_eq!(store.handoff_worker_lease(&request,&fixture.evidence).unwrap(),transferred);
    assert_eq!(store.worker_lease_acquisition(transferred.lease_head.lease_id).unwrap(),transferred.lease_event);
    let report=store.logical_integrity_report(&fixture.evidence).unwrap();assert_eq!(report.worker_checkpoints,2);
    drop(store);let mut reopened=MemoryStore::open(&fixture.database,BASE_MS+350).unwrap();
    assert_eq!(reopened.handoff_worker_lease(&request,&fixture.evidence).unwrap(),transferred);
    reopened.logical_integrity_report(&fixture.evidence).unwrap();
    let mut rival=request.clone();rival.claim.event_id=EventId::new();rival.claim.lease_id=WorkerLeaseId::new();rival.checkpoint.checkpoint_id=CheckpointId::new();rival.checkpoint.lease_id=rival.claim.lease_id;
    assert!(reopened.handoff_worker_lease(&rival,&fixture.evidence).is_err());
}
#[test]
fn running_handoff_reconciles_exact_settled_start_action_and_rejects_pending_action() {
    use local_ai_memory::WorkerLeaseHandoff;
    let (fixture,mut store)=Fixture::new();let worker=WorkerId::new();let successor=WorkerId::new();
    Fixture::register(&mut store,worker,"controller",BASE_MS+10);Fixture::register(&mut store,successor,"controller",BASE_MS+11);
    let lease=WorkerLeaseId::new();store.claim_worker_lease(&fixture.claim(worker,lease,0,BASE_MS+100),&fixture.evidence).unwrap();
    fixture.start_plan_node(&mut store,BASE_MS+200);
    let action=ActionAttemptId::new();fixture.commit_attempt_checkpoint(&mut store,worker,lease,action,BASE_MS+250,"job:running-start");
    let prepared=store.prepare_action_attempt(&fixture.attempt_preparation(&store,action,ActionId::new(),BASE_MS+300)).unwrap();
    let head=store.worker_lease_head(fixture.task_id,WorkerLane::Background).unwrap();
    let source=store.worker_checkpoint_record(head.last_checkpoint_id.unwrap()).unwrap();
    let mut claim=fixture.claim(successor,WorkerLeaseId::new(),head.generation,BASE_MS+800);
    claim.reconciliation=vec![fixture.reconciliation("job:running-start",ExternalHandleOutcome::Adopted,BASE_MS+750)];
    let draft=WorkerCheckpointDraft{checkpoint_id:CheckpointId::new(),lease_id:claim.lease_id,worker_id:successor,task_id:head.task_id,lane:head.lane,generation:head.generation+1,
        expected_transition_count:head.transition_count,plan_id:head.plan_id,plan_revision:head.plan_revision,plan_integrity_sha256:head.plan_integrity_sha256,
        capsule_id:source.capsule_id,capsule_integrity_sha256:source.capsule_integrity_sha256,expected_previous_checkpoint_id:None,expected_previous_checkpoint_sha256:None,
        current_action_attempt_id:None,open_external_handles:source.open_external_handles.clone(),remaining_budgets:source.remaining_budgets.clone(),created_at_ms:claim.claimed_at_ms};
    let request=WorkerLeaseHandoff{previous:head.clone(),claim,checkpoint:draft};
    assert!(store.handoff_worker_lease(&request,&fixture.evidence).is_err());
    assert_eq!(store.worker_lease_head(fixture.task_id,WorkerLane::Background).unwrap(),head);
    let proof=fixture.evidence.put_bytes(b"retained actual action state transition fixture").unwrap();
    let mut previous=prepared.head;
    for (i,state) in [ActionAttemptState::Launched,ActionAttemptState::Observed,ActionAttemptState::Verified,ActionAttemptState::Settled].into_iter().enumerate(){
        previous=store.transition_action_attempt(&ActionAttemptTransition{event_id:EventId::new(),attempt_id:action,expected_state:previous.state,expected_event_count:previous.event_count,
            state,occurred_at_ms:BASE_MS+400+i as i64*100,result_sha256:if i==0{None}else{Some(proof.sha256)},evidence_sha256:proof.sha256,rationale:"retained background-start action state; native resource remains running".into()},&fixture.evidence).unwrap().head;
    }
    let next=store.handoff_worker_lease(&request,&fixture.evidence).unwrap();assert_eq!(next.checkpoint.current_action_attempt_id,None);
    assert_eq!(store.worker_checkpoint_record(source.checkpoint_id).unwrap().current_action_attempt_id,Some(action));
    assert_eq!(store.action_attempt_head(action).unwrap(),previous);
    store.logical_integrity_report(&fixture.evidence).unwrap();
}

#[path="support/worker_schema.rs"] mod worker_schema;
#[test]
fn worker_handoff_schema28_upgrade_preserves_every_old_event_byte_and_projection() {
    let (fixture,mut store)=Fixture::new();let w=WorkerId::new();Fixture::register(&mut store,w,"old-controller",BASE_MS+10);
    let claim=fixture.claim(w,WorkerLeaseId::new(),0,BASE_MS+100);let old=store.claim_worker_lease(&claim,&fixture.evidence).unwrap();drop(store);
    let raw=Connection::open(&fixture.database).unwrap();
    let before:(i64,String,Vec<u8>)=raw.query_row("SELECT event_seq,record_json,integrity_sha256 FROM worker_lease_events",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    worker_schema::restore_v27_worker_events(&raw);
    raw.execute_batch("DELETE FROM schema_migrations WHERE version=28; PRAGMA user_version=27;").unwrap();drop(raw);
    let migrated=MemoryStore::open(&fixture.database,BASE_MS+200).unwrap();
    assert_eq!(migrated.worker_lease_head(fixture.task_id,WorkerLane::Background).unwrap(),old.head);
    migrated.logical_integrity_report(&fixture.evidence).unwrap();drop(migrated);
    let raw=Connection::open(&fixture.database).unwrap();
    let after:(i64,String,Vec<u8>)=raw.query_row("SELECT event_seq,record_json,integrity_sha256 FROM worker_lease_events",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();assert_eq!(after,before);
    assert_eq!(raw.pragma_query_value(None,"user_version",|r|r.get::<_,i64>(0)).unwrap(),28);
}
