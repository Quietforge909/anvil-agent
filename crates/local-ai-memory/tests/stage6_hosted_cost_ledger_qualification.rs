use local_ai_core::{
    BranchId, ContentPart, ConversationId, DispositionId, EgressPolicy, EventId, FinishReason,
    GoalId, HostedModelRequestAdmission, HostedModelUsageEvidence, IdempotencyKey, InboxEntryId,
    InferenceMode, JobId, Locality, MessageId, ModelIdentity, ModelMessage, ModelRequest,
    ModelResponse, ModelRole, ModelTurnId, NotificationId, OwnerId, PlanId, PlanNodeId, ProfileId,
    ProjectId, ReasoningEffort, SamplingParameters, SessionId, Sha256Digest, TaskId, TokenUsage,
    WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    ContextItem, ContextItemClass, ContextScope, ContextTurnKind, ConversationCreate, Disposition,
    DispositionKind, DurableGoalDraft, GoalPlanStart, MemoryStore, MemoryStoreError, MessageRole,
    ModelRuntimeDisposition, ModelTurnBindingDraft, ModelTurnDispatch,
    ModelTurnDispatchBindingDraft, ModelTurnDispatchPreparation, ModelTurnOutcome,
    ModelTurnPreparation, ModelTurnPreparationReceipt, ModelTurnPriority, ModelTurnRequestDraft,
    ModelTurnStatus, ModelTurnSubmission, ModelTurnTerminalResultDraft,
    ModelTurnTerminalSettlement, NewMessage, PlanNodeDefinition, PlanNodeKind, PlanRevisionDraft,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use std::{collections::BTreeMap, convert::Infallible, path::PathBuf};

const T0: i64 = 1_788_919_200_000;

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

struct HostedHarness {
    _root: tempfile::TempDir,
    database: PathBuf,
    evidence: EvidenceStore,
    store: MemoryStore,
    task_id: TaskId,
    node_id: PlanNodeId,
    plan_id: PlanId,
    plan_integrity_sha256: Sha256Digest,
    worker_id: WorkerId,
    lease_id: WorkerLeaseId,
    conversation_id: ConversationId,
    identity: ModelIdentity,
    identity_sha256: Sha256Digest,
    compiled: local_ai_memory::CompiledRoleSeparatedContext,
    compiled_sha256: Sha256Digest,
    catalog_receipt_sha256: Sha256Digest,
    catalog_integrity_sha256: Sha256Digest,
}

impl HostedHarness {
    #[allow(clippy::too_many_lines)]
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let mut store = MemoryStore::open(&database, T0).unwrap();
        let owner_id = OwnerId::new();
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let task_id = TaskId::new();
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let node_id = PlanNodeId::new();
        let profile_id = ProfileId::new();
        let project_id = ProjectId::new();
        let scope = ContextScope {
            owner_id,
            profile_id: Some(profile_id),
            project_id: Some(project_id),
            conversation_id: Some(conversation_id),
        };
        store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: T0,
            })
            .unwrap();
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Qualify bounded hosted inference without duplicate billing.".into(),
                    occurred_at_ms: T0 + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                T0,
            )
            .unwrap();
        let disposition_id = DispositionId::new();
        let started = store
            .start_durable_goal(&GoalPlanStart {
                scope,
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: T0 + 2,
                    rationale: "owner-authorized fixture hosted campaign".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id,
                    profile_id: Some(profile_id),
                    project_id: Some(project_id),
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Bound hosted requests to durable cost evidence.".into(),
                    success_criteria: vec![
                        "Unknown outcomes retain their full reservation after restart.".into(),
                    ],
                    constraints: vec!["Never retry an ambiguous dispatched request.".into()],
                    non_goals: vec!["No network call in this fixture qualification.".into()],
                    created_at_ms: T0 + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "Exercise known-cost and unknown-outcome paths.".into(),
                    budgets: BTreeMap::from([("hosted_nano_usd".into(), 1_000)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Qualify the hosted request ledger.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: vec!["hosted-cost-ledger".into()],
                        verification_keys: vec!["restart-and-quarantine".into()],
                        capability_requirements: Vec::new(),
                        tool_focus: None,
                        resource_requirements: vec!["network-fixture".into()],
                        attempt_limit: 4,
                        completion_audit_required: true,
                    }],
                    created_at_ms: T0 + 3,
                },
                event_id: EventId::new(),
            })
            .unwrap();
        let worker_id = WorkerId::new();
        let lease_id = WorkerLeaseId::new();
        store
            .register_worker(&WorkerRegistrationDraft {
                worker_id,
                controller_instance: "hosted-cost-ledger-test".into(),
                executable_sha256: Sha256Digest::hash(b"fixture-controller"),
                host_boot_sha256: Sha256Digest::hash(b"fixture-boot"),
                registered_at_ms: T0 + 4,
            })
            .unwrap();
        store
            .claim_worker_lease(
                &WorkerLeaseClaim {
                    event_id: EventId::new(),
                    expiry_event_id: None,
                    lease_id,
                    worker_id,
                    task_id,
                    lane: WorkerLane::Background,
                    plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: started.plan.integrity_sha256,
                    expected_generation: 0,
                    claimed_at_ms: T0 + 5,
                    expires_at_ms: T0 + 600_000,
                    hard_deadline_at_ms: T0 + 1_200_000,
                    reconciliation: Vec::new(),
                },
                &evidence,
            )
            .unwrap();
        let compiled = RoleSeparatedContextCompiler::new(byte_count)
            .compile(RoleSeparatedContextPackRequest {
                turn_kind: ContextTurnKind::BackgroundContinuation,
                delivery_profile: store.delivery_profile(task_id).unwrap().binding(),
                context_window_tokens: 8_192,
                reserved_output_tokens: 512,
                items: vec![
                    ContextItem::new(
                        "boundary",
                        ContextItemClass::ControllerBoundary,
                        "CONTROLLER_BOUNDARY: cumulative hosted fixture",
                        vec!["controller:v1".into()],
                    ),
                    ContextItem::new(
                        "time",
                        ContextItemClass::TrustedTime,
                        "TRUSTED_TIME: fixed qualification time",
                        vec!["time:fixture".into()],
                    ),
                    ContextItem::new(
                        "goal",
                        ContextItemClass::ActiveGoal,
                        "PLATFORM_GOAL: bounded hosted inference",
                        vec![goal_id.to_string()],
                    ),
                    ContextItem::new(
                        "step",
                        ContextItemClass::ActiveStepInput,
                        "CURRENT_PLAN_STEP: qualify durable cost ledger",
                        vec![node_id.to_string()],
                    ),
                    ContextItem::new(
                        "continue",
                        ContextItemClass::Continuation,
                        "CONTINUATION: run the next deterministic fixture",
                        vec!["time:fixture".into()],
                    ),
                ],
            })
            .unwrap();
        let identity = ModelIdentity {
            model: "qwen/qwen-fixture".into(),
            model_revision: "openrouter-catalog-fixture".into(),
            artifact_sha256: Sha256Digest::hash(b"remote-provider-artifact-fixture"),
            quantization: "provider-managed".into(),
            runtime: "openrouter-chat-completions".into(),
            runtime_revision: "v1".into(),
            hardware_profile: "remote-provider".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::Remote,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
            multimodal_enabled: false,
        };
        let identity_sha256 = put_json(&evidence, &identity);
        let compiled_sha256 = put_json(&evidence, &compiled);
        let catalog_receipt_sha256 = evidence
            .put_bytes(b"complete hosted fixture catalog")
            .unwrap()
            .sha256;
        Self {
            _root: root,
            database,
            evidence,
            store,
            task_id,
            node_id,
            plan_id,
            plan_integrity_sha256: started.plan.integrity_sha256,
            worker_id,
            lease_id,
            conversation_id,
            identity,
            identity_sha256,
            compiled,
            compiled_sha256,
            catalog_receipt_sha256,
            catalog_integrity_sha256: Sha256Digest::hash(b"hosted-fixture-catalog-integrity"),
        }
    }

    fn queue(&mut self, sequence: i64) -> (ModelTurnPreparationReceipt, ModelRequest) {
        let model_request = ModelRequest {
            request_id: MessageId::new(),
            session_id: SessionId::from_uuid(self.conversation_id.as_uuid()),
            messages: self.compiled.messages.clone(),
            tools: Vec::new(),
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: None,
            reasoning_effort: ReasoningEffort::Low,
            max_reasoning_tokens: None,
            sampling: SamplingParameters::greedy(),
            summary_reserve_tokens: 0,
            max_output_tokens: self.compiled.reserved_output_tokens,
            context_budget_tokens: self.compiled.context_window_tokens,
        };
        let request_sha256 = put_json(&self.evidence, &model_request);
        let turn_id = ModelTurnId::new();
        let at_ms = T0 + 100 + sequence * 10;
        let preparation = ModelTurnPreparation {
            binding: ModelTurnBindingDraft {
                maintenance: None,
                idempotency_key: IdempotencyKey::new(),
                intent_sha256: Sha256Digest::hash(format!("hosted-intent-{sequence}").as_bytes()),
                turn_id,
                task_id: self.task_id,
                node_id: self.node_id,
                lane: WorkerLane::Background,
                plan_id: self.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: self.plan_integrity_sha256,
                request_id: model_request.request_id,
                session_id: model_request.session_id,
                conversation: None,
                model_identity_sha256: self.identity_sha256,
                compiled_context_evidence_sha256: self.compiled_sha256,
                compiled_context_integrity_sha256: self.compiled.integrity_sha256,
                model_request_sha256: request_sha256,
                catalog_receipt_sha256: self.catalog_receipt_sha256,
                catalog_revision: 1,
                catalog_integrity_sha256: self.catalog_integrity_sha256,
                bound_at_ms: at_ms,
            },
            turn: ModelTurnSubmission {
                event_id: EventId::new(),
                request: ModelTurnRequestDraft {
                    turn_id,
                    task_id: self.task_id,
                    lane: WorkerLane::Background,
                    worker_id: self.worker_id,
                    lease_id: self.lease_id,
                    lease_generation: 1,
                    plan_id: self.plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: self.plan_integrity_sha256,
                    checkpoint_id: None,
                    checkpoint_sha256: None,
                    priority: ModelTurnPriority::Background,
                    model_profile_sha256: self.identity_sha256,
                    context_sha256: request_sha256,
                    queued_at_ms: at_ms,
                    must_start_by_ms: at_ms + 5_000,
                    maximum_runtime_ms: 1_000,
                },
            },
        };
        let receipt = self
            .store
            .prepare_bound_model_turn(&preparation, &self.evidence)
            .unwrap();
        (receipt, model_request)
    }

    fn dispatch_preparation(
        &self,
        queued: &ModelTurnPreparationReceipt,
        request_budget_nano_usd: u64,
        sequence: i64,
    ) -> ModelTurnDispatchPreparation {
        let (expected_permit_generation, expected_permit_transition_count) = self
            .store
            .model_permit_head()
            .unwrap()
            .map_or((0, 0), |permit| {
                (permit.generation, permit.transition_count)
            });
        let dispatch = ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id: queued.binding.turn_id,
            expected_permit_generation,
            expected_permit_transition_count,
            occurred_at_ms: T0 + 101 + sequence * 10,
        };
        let routing_profile_sha256 = self
            .evidence
            .put_bytes(b"openrouter fixture routing profile; no fallback; no data collection")
            .unwrap()
            .sha256;
        let provider_request_sha256 = self
            .evidence
            .put_bytes(
                format!("fixture rendered request for {}", queued.binding.request_id).as_bytes(),
            )
            .unwrap()
            .sha256;
        let runtime_readiness_evidence_sha256 = self
            .evidence
            .put_bytes(b"hosted adapter fixture ready; credential not accessed")
            .unwrap()
            .sha256;
        ModelTurnDispatchPreparation {
            binding: ModelTurnDispatchBindingDraft {
                execution_id: JobId::new(),
                turn_id: queued.binding.turn_id,
                dispatch_event_id: dispatch.event_id,
                request_id: queued.binding.request_id,
                model_identity_sha256: queued.binding.model_identity_sha256,
                model_request_sha256: queued.binding.model_request_sha256,
                catalog_receipt_sha256: queued.binding.catalog_receipt_sha256,
                catalog_revision: queued.binding.catalog_revision,
                catalog_integrity_sha256: queued.binding.catalog_integrity_sha256,
                runtime_readiness_evidence_sha256,
                exact_preflight: None,
                hosted_admission: Some(HostedModelRequestAdmission {
                    provider: "openrouter.ai".into(),
                    upstream_provider: "fixture-upstream".into(),
                    provider_model: self.identity.model.clone(),
                    routing_profile_sha256,
                    provider_request_sha256,
                    request_budget_nano_usd,
                    campaign_budget_nano_usd: 1_000,
                }),
                dispatched_at_ms: dispatch.occurred_at_ms,
            },
            dispatch,
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn hosted_cost_is_durable_and_unknown_outcome_retains_reservation() {
    let mut fixture = HostedHarness::new();
    let (first_queued, first_request) = fixture.queue(1);
    let first_preparation = fixture.dispatch_preparation(&first_queued, 600, 1);
    let first_dispatch = fixture
        .store
        .dispatch_bound_model_turn(&first_preparation, &fixture.evidence)
        .expect("reserve and dispatch first hosted request");
    assert_eq!(
        fixture
            .store
            .dispatch_bound_model_turn(&first_preparation, &fixture.evidence)
            .unwrap(),
        first_dispatch,
        "exact replay must not create another request or reservation",
    );
    let active = fixture
        .store
        .hosted_campaign_cost(fixture.task_id, &fixture.evidence)
        .unwrap();
    assert_eq!(active.active_reservation_nano_usd, 600);
    assert_eq!(active.total_exposure_nano_usd, 600);

    let response = ModelResponse {
        request_id: first_request.request_id,
        model: fixture.identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text("known hosted fixture response".into())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: 100,
            output_tokens: 10,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_evidence_sha256 = put_json(&fixture.evidence, &response);
    let provider_response_sha256 = fixture
        .evidence
        .put_bytes(b"raw fixture provider response with native usage")
        .unwrap()
        .sha256;
    let admission = first_dispatch.binding.hosted_admission.as_ref().unwrap();
    let mut usage = HostedModelUsageEvidence {
        provider: admission.provider.clone(),
        upstream_provider: admission.upstream_provider.clone(),
        requested_model: admission.provider_model.clone(),
        returned_model: admission.provider_model.clone(),
        generation_id: "gen-fixture-known".into(),
        routing_profile_sha256: admission.routing_profile_sha256,
        provider_request_sha256: admission.provider_request_sha256,
        provider_response_sha256,
        input_tokens: 100,
        output_tokens: 10,
        reasoning_tokens: 0,
        cached_input_tokens: 0,
        cost_nano_usd: 250,
        upstream_cost_nano_usd: Some(200),
        byok: Some(false),
    };
    usage.provider_request_sha256 = Sha256Digest::hash(b"wrong provider request");
    let tampered_usage_sha256 = put_json(&fixture.evidence, &usage);
    let cleanup_evidence_sha256 = fixture
        .evidence
        .put_bytes(b"fixture HTTP request completed and response body closed")
        .unwrap()
        .sha256;
    let mut terminal = ModelTurnTerminalResultDraft {
        execution_id: first_dispatch.binding.execution_id,
        turn_id: first_dispatch.binding.turn_id,
        request_id: first_dispatch.binding.request_id,
        outcome: ModelTurnOutcome::Completed,
        response_evidence_sha256: Some(response_evidence_sha256),
        failure_evidence_sha256: None,
        cleanup_evidence_sha256,
        hosted_usage_evidence_sha256: Some(tampered_usage_sha256),
        runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
        completed_at_ms: first_preparation.dispatch.occurred_at_ms + 1,
    };
    assert!(matches!(
        fixture
            .store
            .record_model_turn_terminal_result(&terminal, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    usage.provider_request_sha256 = admission.provider_request_sha256;
    terminal.hosted_usage_evidence_sha256 = Some(put_json(&fixture.evidence, &usage));
    fixture
        .store
        .record_model_turn_terminal_result(&terminal, &fixture.evidence)
        .expect("record exact provider usage");
    fixture
        .store
        .settle_model_turn_terminal_result(
            &ModelTurnTerminalSettlement {
                execution_id: first_dispatch.binding.execution_id,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                occurred_at_ms: terminal.completed_at_ms,
                rationale: "known usage retained after the provider response closed".into(),
            },
            &fixture.evidence,
        )
        .expect("settle first hosted turn");
    let known = fixture
        .store
        .hosted_campaign_cost(fixture.task_id, &fixture.evidence)
        .unwrap();
    assert_eq!(known.known_cost_nano_usd, 250);
    assert_eq!(known.active_reservation_nano_usd, 0);
    assert_eq!(known.total_exposure_nano_usd, 250);

    fixture.store = MemoryStore::open(&fixture.database, T0 + 200).unwrap();
    assert_eq!(
        fixture
            .store
            .hosted_campaign_cost(fixture.task_id, &fixture.evidence)
            .unwrap(),
        known,
        "restart must preserve exact known cost",
    );

    let (unknown_queued, _) = fixture.queue(2);
    let mut unknown_preparation = fixture.dispatch_preparation(&unknown_queued, 800, 2);
    assert!(matches!(
        fixture
            .store
            .dispatch_bound_model_turn(&unknown_preparation, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput(
            "hosted campaign budget exhausted"
        ))
    ));
    assert_eq!(
        fixture
            .store
            .model_turn_head(unknown_queued.binding.turn_id)
            .unwrap()
            .status,
        ModelTurnStatus::Queued,
        "a rejected reservation must not dispatch",
    );
    unknown_preparation
        .binding
        .hosted_admission
        .as_mut()
        .unwrap()
        .request_budget_nano_usd = 700;
    let unknown_dispatch = fixture
        .store
        .dispatch_bound_model_turn(&unknown_preparation, &fixture.evidence)
        .expect("reserve the remaining bounded campaign exposure");
    let mut changed_replay = unknown_preparation.clone();
    changed_replay
        .binding
        .hosted_admission
        .as_mut()
        .unwrap()
        .request_budget_nano_usd = 699;
    assert!(matches!(
        fixture
            .store
            .dispatch_bound_model_turn(&changed_replay, &fixture.evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let failure_evidence_sha256 = fixture
        .evidence
        .put_bytes(b"fixture connection ended after dispatch with no response identity")
        .unwrap()
        .sha256;
    let quarantine_cleanup_sha256 = fixture
        .evidence
        .put_bytes(b"remote request outcome unknown; retry prohibited")
        .unwrap()
        .sha256;
    let quarantine_terminal = ModelTurnTerminalResultDraft {
        execution_id: unknown_dispatch.binding.execution_id,
        turn_id: unknown_dispatch.binding.turn_id,
        request_id: unknown_dispatch.binding.request_id,
        outcome: ModelTurnOutcome::Quarantined,
        response_evidence_sha256: None,
        failure_evidence_sha256: Some(failure_evidence_sha256),
        cleanup_evidence_sha256: quarantine_cleanup_sha256,
        hosted_usage_evidence_sha256: None,
        runtime_disposition: ModelRuntimeDisposition::Quarantined,
        completed_at_ms: unknown_preparation.dispatch.occurred_at_ms + 1,
    };
    fixture
        .store
        .record_model_turn_terminal_result(&quarantine_terminal, &fixture.evidence)
        .expect("retain ambiguous provider outcome");
    assert!(matches!(
        fixture.store.settle_model_turn_terminal_result(
            &ModelTurnTerminalSettlement {
                execution_id: unknown_dispatch.binding.execution_id,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                occurred_at_ms: quarantine_terminal.completed_at_ms,
                rationale: "ambiguous remote billing cannot release the permit".into(),
            },
            &fixture.evidence,
        ),
        Err(MemoryStoreError::InvalidInput(
            "quarantined model execution requires recovery"
        ))
    ));
    let quarantined = fixture
        .store
        .hosted_campaign_cost(fixture.task_id, &fixture.evidence)
        .unwrap();
    assert_eq!(quarantined.known_cost_nano_usd, 250);
    assert_eq!(quarantined.quarantined_reservation_nano_usd, 700);
    assert_eq!(quarantined.total_exposure_nano_usd, 950);
    assert_eq!(quarantined.request_count, 2);

    fixture.store = MemoryStore::open(&fixture.database, T0 + 300).unwrap();
    assert_eq!(
        fixture
            .store
            .hosted_campaign_cost(fixture.task_id, &fixture.evidence)
            .unwrap(),
        quarantined,
        "restart must retain the worst-case cost of an unknown outcome",
    );
    assert_eq!(
        fixture
            .store
            .bound_model_dispatch(unknown_dispatch.binding.turn_id, &fixture.evidence)
            .unwrap(),
        Some(unknown_dispatch.binding.clone()),
    );
    assert_eq!(
        fixture
            .store
            .model_turn_terminal_result(unknown_dispatch.binding.execution_id, &fixture.evidence)
            .unwrap()
            .unwrap()
            .outcome,
        ModelTurnOutcome::Quarantined,
    );

    let (blocked_queued, _) = fixture.queue(3);
    let blocked_preparation = fixture.dispatch_preparation(&blocked_queued, 51, 3);
    assert!(matches!(
        fixture
            .store
            .dispatch_bound_model_turn(&blocked_preparation, &fixture.evidence),
        Err(MemoryStoreError::InvalidInput(
            "hosted campaign budget exhausted"
        ))
    ));
    let integrity = fixture
        .store
        .logical_integrity_report(&fixture.evidence)
        .expect("the complete hosted ledger must audit after restart");
    assert_eq!(integrity.model_turn_bindings, 3);
    assert_eq!(integrity.model_turn_dispatch_bindings, 2);
    assert_eq!(integrity.model_turn_terminal_results, 2);
}
