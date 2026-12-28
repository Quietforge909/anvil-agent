use local_ai_core::{
    BranchId, ContentPart, ConversationId, DispositionId, EgressPolicy, EventId, FinishReason,
    GoalId, IdempotencyKey, InboxEntryId, InferenceMode, JobId, Locality, MessageId, ModelIdentity,
    ModelMessage, ModelRequest, ModelRequestPreflight, ModelResponse, ModelRole, ModelTurnId,
    NotificationId, OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, ReasoningEffort,
    SamplingParameters, SessionId, Sha256Digest, TaskId, TokenUsage, WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    ContextItem, ContextItemClass, ContextScope, ContextTurnKind, ConversationCreate, Disposition,
    DispositionKind, DurableGoalDraft, GoalPlanStart, MemoryStore, MemoryStoreError, MessageRole,
    ModelMemoryMaintenanceBinding, ModelMemoryMaintenanceKind, ModelRuntimeDisposition,
    ModelTurnBinding, ModelTurnBindingDraft, ModelTurnConversationBinding, ModelTurnDispatch,
    ModelTurnDispatchBindingDraft, ModelTurnDispatchPreparation, ModelTurnOutcome,
    ModelTurnPreparation, ModelTurnPriority, ModelTurnQuarantineRecovery, ModelTurnRequestDraft,
    ModelTurnSettlement, ModelTurnStatus, ModelTurnSubmission, ModelTurnTerminalResultDraft,
    ModelTurnTerminalSettlement, NewMessage, PlanNodeDefinition, PlanNodeKind, PlanRevisionDraft,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use std::{collections::BTreeMap, convert::Infallible};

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

#[test]
fn exact_model_input_and_scheduler_request_commit_atomically_and_replay() {
    qualify_bound_turn(false, "terminal fixture response", None, false);
}

#[test]
fn owner_session_remote_resident_uses_exact_preflight_and_replays() {
    qualify_bound_turn(false, "remote resident fixture response", None, true);
}

#[test]
fn settled_assistant_history_is_scoped_atomic_and_replay_safe() {
    qualify_bound_turn(true, "terminal fixture response", None, false);
}

#[test]
fn oversized_assistant_history_keeps_complete_evidence_and_a_marked_utf8_preview() {
    qualify_bound_turn(true, &"\0🙂".repeat(40_000), None, false);
}

#[test]
fn compaction_generation_has_durable_scope_without_an_assistant_reply() {
    qualify_bound_turn(
        false,
        r#"{"summary":"fixture"}"#,
        Some(ModelMemoryMaintenanceKind::Compaction),
        false,
    );
}

#[test]
fn curation_generation_has_durable_scope_without_an_assistant_reply() {
    qualify_bound_turn(
        false,
        r#"{"proposals":[]}"#,
        Some(ModelMemoryMaintenanceKind::Curation),
        false,
    );
}

#[allow(clippy::too_many_lines)]
fn qualify_bound_turn(
    project_conversation: bool,
    response_text: &str,
    maintenance_kind: Option<ModelMemoryMaintenanceKind>,
    remote_resident: bool,
) {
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
                content: "Qualify an atomic model turn binding.".into(),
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
                rationale: "owner-authorized atomic binding qualification".into(),
            },
            goal: DurableGoalDraft {
                goal_id,
                owner_id,
                profile_id: Some(profile_id),
                project_id: Some(project_id),
                conversation_id,
                task_id,
                source_message_id,
                immutable_objective: "Queue only exact cumulative model inputs.".into(),
                success_criteria: vec!["Restart reuses the same turn identity.".into()],
                constraints: vec!["Inference remains local and offline.".into()],
                non_goals: vec!["No live inference in this deterministic gate.".into()],
                created_at_ms: T0 + 2,
            },
            plan: PlanRevisionDraft {
                plan_id,
                goal_id,
                revision: 1,
                previous_revision: None,
                previous_integrity_sha256: None,
                source_disposition_id: disposition_id,
                reason: "One bound background turn.".into(),
                budgets: BTreeMap::from([("turns".into(), 1)]),
                nodes: vec![PlanNodeDefinition {
                    node_id,
                    parent_node_id: None,
                    dependencies: Vec::new(),
                    kind: PlanNodeKind::Task,
                    objective: "Queue the exact background continuation.".into(),
                    editable_scope: vec!["crates/local-ai-memory".into()],
                    expected_artifacts: vec!["model-turn-binding".into()],
                    verification_keys: vec!["atomic-replay".into()],
                    capability_requirements: Vec::new(),
                    tool_focus: None,
                    resource_requirements: vec!["cpu".into()],
                    attempt_limit: 1,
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
            controller_instance: "atomic-model-input-test".into(),
            executable_sha256: Sha256Digest::hash(b"test-executable"),
            host_boot_sha256: Sha256Digest::hash(b"test-boot"),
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

    let time_source = "time:background-1".to_owned();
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
                    "CONTROLLER_BOUNDARY: local cumulative platform",
                    vec!["controller:v1".into()],
                ),
                ContextItem::new(
                    "time",
                    ContextItemClass::TrustedTime,
                    "TRUSTED_TIME: fixed qualification time",
                    vec![time_source.clone()],
                ),
                ContextItem::new(
                    "goal",
                    ContextItemClass::ActiveGoal,
                    "PLATFORM_GOAL: queue exact cumulative model inputs",
                    vec![goal_id.to_string()],
                ),
                ContextItem::new(
                    "step",
                    ContextItemClass::ActiveStepInput,
                    "CURRENT_PLAN_STEP: atomic queue binding",
                    vec![node_id.to_string()],
                ),
                ContextItem::new(
                    "continuation",
                    ContextItemClass::Continuation,
                    "CONTINUATION: continue the current step",
                    vec![time_source],
                ),
            ],
        })
        .unwrap();
    let identity = ModelIdentity {
        model: "qualified-fixture".into(),
        model_revision: "r1".into(),
        artifact_sha256: Sha256Digest::hash(b"model-artifact"),
        quantization: "fixture".into(),
        runtime: "fixture-runtime".into(),
        runtime_revision: "r1".into(),
        hardware_profile: if remote_resident {
            "remote-resident-deterministic"
        } else {
            "cpu-deterministic"
        }
        .into(),
        inference_mode: InferenceMode::Resident,
        locality: if remote_resident {
            Locality::Remote
        } else {
            Locality::SameMachine
        },
        egress_policy: if remote_resident {
            EgressPolicy::OwnerAuthorizedSession
        } else {
            EgressPolicy::Offline
        },
        multimodal_enabled: false,
    };
    let model_request = ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::from_uuid(conversation_id.as_uuid()),
        messages: compiled.messages.clone(),
        tools: Vec::new(),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: maintenance_kind.map(|_| local_ai_core::ModelOutputConstraint {
            json_schema: serde_json::json!({"type":"object"}),
        }),
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: compiled.reserved_output_tokens,
        context_budget_tokens: compiled.context_window_tokens,
    };
    let identity_sha = put_json(&evidence, &identity);
    let context_sha = put_json(&evidence, &compiled);
    let request_sha = put_json(&evidence, &model_request);
    let catalog_receipt_sha = evidence
        .put_bytes(b"complete-catalog-receipt")
        .unwrap()
        .sha256;
    let turn_id = ModelTurnId::new();
    let key = IdempotencyKey::new();
    let preparation = ModelTurnPreparation {
        binding: ModelTurnBindingDraft {
            maintenance: maintenance_kind.map(|kind| ModelMemoryMaintenanceBinding {
                kind,
                anchor: ModelTurnConversationBinding {
                    conversation_id,
                    branch_id,
                    source_message_id,
                },
                work_evidence_sha256: put_json(
                    &evidence,
                    &serde_json::json!({"kind":kind,"fixture":"maintenance binding only"}),
                ),
            }),
            idempotency_key: key,
            intent_sha256: Sha256Digest::hash(b"exact-intent"),
            turn_id,
            task_id,
            node_id,
            lane: WorkerLane::Background,
            plan_id,
            plan_revision: 1,
            plan_integrity_sha256: started.plan.integrity_sha256,
            request_id: model_request.request_id,
            session_id: model_request.session_id,
            conversation: project_conversation.then_some(ModelTurnConversationBinding {
                conversation_id,
                branch_id,
                source_message_id,
            }),
            model_identity_sha256: identity_sha,
            compiled_context_evidence_sha256: context_sha,
            compiled_context_integrity_sha256: compiled.integrity_sha256,
            model_request_sha256: request_sha,
            catalog_receipt_sha256: catalog_receipt_sha,
            catalog_revision: 42,
            catalog_integrity_sha256: Sha256Digest::hash(b"complete-catalog-integrity"),
            bound_at_ms: T0 + 10,
        },
        turn: ModelTurnSubmission {
            event_id: EventId::new(),
            request: ModelTurnRequestDraft {
                turn_id,
                task_id,
                lane: WorkerLane::Background,
                worker_id,
                lease_id,
                lease_generation: 1,
                plan_id,
                plan_revision: 1,
                plan_integrity_sha256: started.plan.integrity_sha256,
                checkpoint_id: None,
                checkpoint_sha256: None,
                priority: ModelTurnPriority::Background,
                model_profile_sha256: identity_sha,
                context_sha256: request_sha,
                queued_at_ms: T0 + 10,
                must_start_by_ms: T0 + 60_000,
                maximum_runtime_ms: 10,
            },
        },
    };

    if let Some(maintenance) = preparation.binding.maintenance {
        let mut invalid = preparation.clone();
        invalid
            .binding
            .maintenance
            .as_mut()
            .unwrap()
            .anchor
            .branch_id = BranchId::new();
        assert!(store.prepare_bound_model_turn(&invalid, &evidence).is_err());
        invalid = preparation.clone();
        invalid.binding.conversation = Some(maintenance.anchor);
        assert!(store.prepare_bound_model_turn(&invalid, &evidence).is_err());
        invalid = preparation.clone();
        invalid
            .binding
            .maintenance
            .as_mut()
            .unwrap()
            .work_evidence_sha256 = Sha256Digest::hash(b"missing work");
        assert!(store.prepare_bound_model_turn(&invalid, &evidence).is_err());
        let mut with_tool = model_request.clone();
        with_tool.tools.push(local_ai_core::ToolDefinition {
            name: "forbidden_maintenance_tool".into(),
            description: "Maintenance grants no tool authority.".into(),
            input_schema: serde_json::json!({"type":"object"}),
        });
        invalid = preparation.clone();
        invalid.binding.model_request_sha256 = put_json(&evidence, &with_tool);
        invalid.turn.request.context_sha256 = invalid.binding.model_request_sha256;
        assert!(store.prepare_bound_model_turn(&invalid, &evidence).is_err());
    }
    if project_conversation {
        for wrong_scope in [
            ModelTurnConversationBinding {
                conversation_id: ConversationId::new(),
                branch_id,
                source_message_id,
            },
            ModelTurnConversationBinding {
                conversation_id,
                branch_id: BranchId::new(),
                source_message_id,
            },
            ModelTurnConversationBinding {
                conversation_id,
                branch_id,
                source_message_id: MessageId::new(),
            },
        ] {
            let mut invalid = preparation.clone();
            invalid.binding.conversation = Some(wrong_scope);
            assert!(store.prepare_bound_model_turn(&invalid, &evidence).is_err());
            assert!(matches!(
                store.model_turn_request(turn_id),
                Err(MemoryStoreError::NotFound)
            ));
        }
    }
    let first = store
        .prepare_bound_model_turn(&preparation, &evidence)
        .unwrap();
    let binding_json = serde_json::to_value(&first.binding).unwrap();
    assert_eq!(
        binding_json.get("maintenance").is_some(),
        maintenance_kind.is_some()
    );
    assert_eq!(
        binding_json.get("conversation").is_some(),
        project_conversation
    );
    assert_eq!(
        serde_json::from_value::<ModelTurnBinding>(binding_json).unwrap(),
        first.binding,
        "legacy bindings omit the new field and retain their original digest"
    );
    assert_eq!(first.binding.turn_id, turn_id);
    assert_eq!(first.head.status, ModelTurnStatus::Queued);
    if let Some(kind) = maintenance_kind {
        assert!(
            store
                .latest_memory_maintenance_turn(task_id, kind, T0 + 9, &evidence)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .latest_memory_maintenance_turn(task_id, kind, T0 + 10, &evidence)
                .unwrap(),
            Some(first.clone())
        );
        assert!(
            store
                .latest_memory_maintenance_turn(TaskId::new(), kind, T0 + 10, &evidence)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store
            .prepare_bound_model_turn(&preparation, &evidence)
            .unwrap(),
        first
    );
    assert_eq!(
        store.bound_model_turn(key, &evidence).unwrap().unwrap(),
        first
    );
    if project_conversation {
        // Exercise the exact state used by side-effect-free remote preflight
        // recovery: the conversation-bound request is durable, but no worker
        // execution or model permit exists yet.
        drop(store);
        let cancellation_database = root.path().join("undispatched-cancellation.sqlite3");
        std::fs::copy(&database, &cancellation_database).unwrap();
        store = MemoryStore::open(&database, T0 + 100_000).unwrap();
        let mut cancellation_store =
            MemoryStore::open(&cancellation_database, T0 + 100_000).unwrap();
        let cancellation_evidence_sha256 = evidence
            .put_bytes(b"side-effect-free remote preflight failed before dispatch")
            .unwrap()
            .sha256;
        let cancellation = ModelTurnSettlement {
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            turn_id,
            expected_event_count: first.head.event_count,
            expected_permit_generation: None,
            expected_permit_transition_count: None,
            outcome: ModelTurnOutcome::Cancelled,
            result_sha256: None,
            settlement_evidence_sha256: cancellation_evidence_sha256,
            occurred_at_ms: T0 + 15,
            rationale: "cancel exact bound turn after side-effect-free preflight failure".into(),
        };
        assert!(matches!(
            cancellation_store.settle_model_turn(&cancellation, &evidence),
            Err(MemoryStoreError::InvalidInput(
                "bound model turn requires terminal settlement"
            ))
        ));
        let cancelled = cancellation_store
            .cancel_undispatched_bound_model_turn(&cancellation, &evidence)
            .unwrap();
        assert_eq!(cancelled.head.status, ModelTurnStatus::Cancelled);
        assert!(cancelled.permit.is_none());
        assert_eq!(
            cancellation_store
                .cancel_undispatched_bound_model_turn(&cancellation, &evidence)
                .unwrap(),
            cancelled,
            "the exact cancellation must replay without a second transition"
        );
        assert_eq!(
            cancellation_store
                .bound_model_dispatch(turn_id, &evidence)
                .unwrap(),
            None
        );
        assert!(matches!(
            cancellation_store.message(MessageId::from_uuid(turn_id.as_uuid())),
            Err(MemoryStoreError::NotFound)
        ));
        let mut invalid = cancellation.clone();
        invalid.event_id = EventId::new();
        invalid.notification_id = NotificationId::new();
        invalid.outcome = ModelTurnOutcome::Failed;
        assert!(matches!(
            cancellation_store.cancel_undispatched_bound_model_turn(&invalid, &evidence),
            Err(MemoryStoreError::InvalidInput(
                "undispatched bound model turn cancellation"
            ))
        ));
    }
    let dispatch = ModelTurnDispatch {
        event_id: EventId::new(),
        turn_id,
        expected_permit_generation: 0,
        expected_permit_transition_count: 0,
        occurred_at_ms: T0 + 20,
    };
    assert!(matches!(
        store.dispatch_model_turn(&dispatch),
        Err(MemoryStoreError::InvalidInput(
            "bound model turn requires bound dispatch"
        ))
    ));
    let readiness_sha = evidence
        .put_bytes(b"verified local runtime ready; deterministic CPU fixture")
        .unwrap()
        .sha256;
    let dispatch_preparation = ModelTurnDispatchPreparation {
        binding: ModelTurnDispatchBindingDraft {
            execution_id: JobId::new(),
            turn_id,
            dispatch_event_id: dispatch.event_id,
            request_id: model_request.request_id,
            model_identity_sha256: identity_sha,
            model_request_sha256: request_sha,
            catalog_receipt_sha256: catalog_receipt_sha,
            catalog_revision: 42,
            catalog_integrity_sha256: Sha256Digest::hash(b"complete-catalog-integrity"),
            runtime_readiness_evidence_sha256: readiness_sha,
            exact_preflight: Some(ModelRequestPreflight {
                input_tokens: u64::from(compiled.exact_input_tokens),
                counter_identity: "fixture-runtime:r1:exact-counter".into(),
            }),
            hosted_admission: None,
            dispatched_at_ms: dispatch.occurred_at_ms,
        },
        dispatch,
    };
    let mut overflowing = dispatch_preparation.clone();
    overflowing
        .binding
        .exact_preflight
        .as_mut()
        .expect("local fixture has exact preflight")
        .input_tokens = u64::from(model_request.context_budget_tokens);
    assert!(matches!(
        store.dispatch_bound_model_turn(&overflowing, &evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert_eq!(
        store.model_turn_head(turn_id).unwrap().status,
        ModelTurnStatus::Queued
    );
    assert_eq!(
        store.bound_model_dispatch(turn_id, &evidence).unwrap(),
        None
    );
    let dispatched = store
        .dispatch_bound_model_turn(&dispatch_preparation, &evidence)
        .unwrap();
    assert_eq!(dispatched.dispatch.head.status, ModelTurnStatus::Running);
    if project_conversation {
        let late_cancellation_evidence_sha256 = evidence
            .put_bytes(b"late cancellation must not bypass a dispatched execution")
            .unwrap()
            .sha256;
        assert!(matches!(
            store.cancel_undispatched_bound_model_turn(
                &ModelTurnSettlement {
                    event_id: EventId::new(),
                    notification_id: NotificationId::new(),
                    turn_id,
                    expected_event_count: dispatched.dispatch.head.event_count,
                    expected_permit_generation: None,
                    expected_permit_transition_count: None,
                    outcome: ModelTurnOutcome::Cancelled,
                    result_sha256: None,
                    settlement_evidence_sha256: late_cancellation_evidence_sha256,
                    occurred_at_ms: T0 + 21,
                    rationale: "reject preflight cancellation after exact dispatch".into(),
                },
                &evidence,
            ),
            Err(MemoryStoreError::InvalidInput(
                "undispatched bound model turn cancellation"
            ))
        ));
    }
    assert_eq!(
        store
            .dispatch_bound_model_turn(&dispatch_preparation, &evidence)
            .unwrap(),
        dispatched
    );
    assert_eq!(
        store.bound_model_dispatch(turn_id, &evidence).unwrap(),
        Some(dispatched.binding.clone())
    );
    let mut changed_dispatch = dispatch_preparation.clone();
    changed_dispatch.binding.execution_id = JobId::new();
    assert!(matches!(
        store.dispatch_bound_model_turn(&changed_dispatch, &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    let response = ModelResponse {
        request_id: model_request.request_id,
        model: identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(response_text.into())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(compiled.exact_input_tokens),
            output_tokens: 4,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_sha = put_json(&evidence, &response);
    let cleanup_sha = evidence
        .put_bytes(b"fixture runtime stopped cleanly")
        .unwrap()
        .sha256;
    let terminal_draft = ModelTurnTerminalResultDraft {
        execution_id: dispatched.binding.execution_id,
        turn_id,
        request_id: model_request.request_id,
        outcome: ModelTurnOutcome::Completed,
        response_evidence_sha256: Some(response_sha),
        failure_evidence_sha256: None,
        hosted_usage_evidence_sha256: None,
        cleanup_evidence_sha256: cleanup_sha,
        runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
        completed_at_ms: T0 + 30,
    };
    let terminal = store
        .record_model_turn_terminal_result(&terminal_draft, &evidence)
        .unwrap();
    assert_eq!(
        store
            .record_model_turn_terminal_result(&terminal_draft, &evidence)
            .unwrap(),
        terminal
    );
    assert_eq!(
        store
            .model_turn_terminal_result(dispatched.binding.execution_id, &evidence)
            .unwrap(),
        Some(terminal.clone())
    );
    drop(store);
    let mut store = MemoryStore::open(&database, T0 + 100_000).unwrap();
    assert_eq!(
        store
            .model_turn_terminal_result(dispatched.binding.execution_id, &evidence)
            .unwrap(),
        Some(terminal.clone()),
        "a controller restart must recover the terminal result without inference replay",
    );
    let legacy_settlement = ModelTurnSettlement {
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        turn_id,
        expected_event_count: 2,
        expected_permit_generation: dispatched.dispatch.head.permit_generation,
        expected_permit_transition_count: Some(dispatched.dispatch.permit.transition_count),
        outcome: ModelTurnOutcome::Completed,
        result_sha256: Some(response_sha),
        settlement_evidence_sha256: response_sha,
        occurred_at_ms: T0 + 31,
        rationale: "legacy settlement must not bypass the terminal binding".into(),
    };
    assert!(matches!(
        store.settle_model_turn(&legacy_settlement, &evidence),
        Err(MemoryStoreError::InvalidInput(
            "bound model turn requires terminal settlement"
        ))
    ));
    let read=local_ai_memory::ReadOnlyMemoryView::open(&database,std::time::Duration::from_secs(1)).unwrap();
    assert_eq!(read.settled_model_runtime(task_id,&evidence).unwrap().unwrap(),terminal);
    assert_eq!(read.model_permit_head().unwrap().unwrap().current_turn_id,Some(turn_id),"A verified terminal runtime is not permission to bypass its still-held scheduler permit");
    drop(read);
    let terminal_settlement = ModelTurnTerminalSettlement {
        execution_id: dispatched.binding.execution_id,
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        occurred_at_ms: T0 + 30,
        rationale: "verified terminal result settled after clean runtime stop".into(),
    };
    let history_message_id = MessageId::from_uuid(turn_id.as_uuid());
    assert!(matches!(
        store.message(history_message_id),
        Err(MemoryStoreError::NotFound)
    ));
    if project_conversation {
        // Snapshot only after closing SQLite, so all WAL changes reach the copy.
        drop(store);
        let collision_database = root.path().join("history-collision.sqlite3");
        std::fs::copy(&database, &collision_database).unwrap();
        let mut collision = MemoryStore::open(&collision_database, T0 + 100_000).unwrap();
        let occupied = collision
            .append_message(&NewMessage {
                message_id: history_message_id,
                conversation_id,
                branch_id,
                role: MessageRole::Controller,
                content: "A conflicting durable record must survive.".into(),
                occurred_at_ms: T0 + 25,
                parent_message_id: Some(source_message_id),
                retry_of_message_id: None,
                edit_of_message_id: None,
            })
            .unwrap();
        assert!(
            collision
                .settle_model_turn_terminal_result(&terminal_settlement, &evidence)
                .is_err()
        );
        assert_eq!(
            collision.model_turn_head(turn_id).unwrap(),
            dispatched.dispatch.head
        );
        assert_eq!(
            collision.model_permit_head().unwrap().unwrap(),
            dispatched.dispatch.permit
        );
        assert_eq!(collision.message(history_message_id).unwrap(), occupied);
        assert!(
            collision
                .notification_page(owner_id, 0, 100)
                .unwrap()
                .notifications
                .is_empty()
        );
        store = MemoryStore::open(&database, T0 + 100_000).unwrap();
    }
    let settled = store
        .settle_model_turn_terminal_result(&terminal_settlement, &evidence)
        .unwrap();
    assert_eq!(settled.head.status, ModelTurnStatus::Completed);
    assert_eq!(settled.permit.as_ref().unwrap().current_turn_id, None);
    assert_eq!(
        store
            .settle_model_turn_terminal_result(&terminal_settlement, &evidence)
            .unwrap(),
        settled
    );
    if project_conversation {
        let history = store.message(history_message_id).unwrap();
        assert_eq!(history.role, MessageRole::Assistant);
        assert_eq!(history.conversation_id, conversation_id);
        assert_eq!(history.branch_id, branch_id);
        assert_eq!(history.parent_message_id, Some(source_message_id));
        let content: serde_json::Value = serde_json::from_str(&history.content).unwrap();
        let preview = content["text"].as_str().unwrap();
        assert!(response_text.starts_with(preview));
        if response_text.len() < 1_000 {
            assert_eq!(preview, response_text);
        } else {
            assert!(preview.len() > 100_000 && preview.len() < response_text.len());
            assert!(history.content.len() < 1024 * 1024);
        }
        assert_eq!(
            content["text_truncated"],
            preview.len() < response_text.len()
        );
        assert_eq!(content["model_response_sha256"], response_sha.to_string());
        let retained: ModelResponse = serde_json::from_slice(
            &evidence
                .read_verified(
                    response_sha,
                    evidence.verify(response_sha).unwrap().bytes,
                    16 * 1024 * 1024,
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(retained, response);
        assert_eq!(
            store
                .visible_message_page(conversation_id, branch_id, None, 10)
                .unwrap()
                .messages
                .len(),
            2
        );
    } else {
        assert!(matches!(
            store.message(history_message_id),
            Err(MemoryStoreError::NotFound)
        ));
    }

    let quarantined_turn_id = ModelTurnId::new();
    let mut quarantined_request = model_request.clone();
    quarantined_request.request_id = MessageId::new();
    let quarantined_request_sha = put_json(&evidence, &quarantined_request);
    let mut quarantined_preparation = preparation.clone();
    quarantined_preparation.binding.idempotency_key = IdempotencyKey::new();
    quarantined_preparation.binding.intent_sha256 = Sha256Digest::hash(b"quarantine-intent");
    quarantined_preparation.binding.turn_id = quarantined_turn_id;
    quarantined_preparation.binding.request_id = quarantined_request.request_id;
    quarantined_preparation.binding.model_request_sha256 = quarantined_request_sha;
    quarantined_preparation.binding.bound_at_ms = T0 + 40;
    quarantined_preparation.turn.event_id = EventId::new();
    quarantined_preparation.turn.request.turn_id = quarantined_turn_id;
    quarantined_preparation.turn.request.context_sha256 = quarantined_request_sha;
    quarantined_preparation.turn.request.queued_at_ms = T0 + 40;
    quarantined_preparation.turn.request.must_start_by_ms = T0 + 60_000;
    store
        .prepare_bound_model_turn(&quarantined_preparation, &evidence)
        .unwrap();
    let released_permit = settled.permit.as_ref().unwrap();
    let quarantine_dispatch = ModelTurnDispatch {
        event_id: EventId::new(),
        turn_id: quarantined_turn_id,
        expected_permit_generation: released_permit.generation,
        expected_permit_transition_count: released_permit.transition_count,
        occurred_at_ms: T0 + 41,
    };
    let quarantine_dispatch_preparation = ModelTurnDispatchPreparation {
        binding: ModelTurnDispatchBindingDraft {
            execution_id: JobId::new(),
            turn_id: quarantined_turn_id,
            dispatch_event_id: quarantine_dispatch.event_id,
            request_id: quarantined_request.request_id,
            model_identity_sha256: identity_sha,
            model_request_sha256: quarantined_request_sha,
            catalog_receipt_sha256: catalog_receipt_sha,
            catalog_revision: 42,
            catalog_integrity_sha256: Sha256Digest::hash(b"complete-catalog-integrity"),
            runtime_readiness_evidence_sha256: readiness_sha,
            exact_preflight: Some(ModelRequestPreflight {
                input_tokens: u64::from(compiled.exact_input_tokens),
                counter_identity: "fixture-runtime:r1:exact-counter".into(),
            }),
            hosted_admission: None,
            dispatched_at_ms: quarantine_dispatch.occurred_at_ms,
        },
        dispatch: quarantine_dispatch,
    };
    let quarantine_dispatch_receipt = store
        .dispatch_bound_model_turn(&quarantine_dispatch_preparation, &evidence)
        .unwrap();
    let quarantine_failure_sha = evidence
        .put_bytes(b"fixture runtime cleanup ownership is ambiguous")
        .unwrap()
        .sha256;
    let quarantine_cleanup_sha = evidence
        .put_bytes(b"fixture runtime retained in quarantine")
        .unwrap()
        .sha256;
    let quarantine_terminal = ModelTurnTerminalResultDraft {
        execution_id: quarantine_dispatch_receipt.binding.execution_id,
        turn_id: quarantined_turn_id,
        request_id: quarantined_request.request_id,
        outcome: ModelTurnOutcome::Quarantined,
        response_evidence_sha256: None,
        failure_evidence_sha256: Some(quarantine_failure_sha),
        hosted_usage_evidence_sha256: None,
        cleanup_evidence_sha256: quarantine_cleanup_sha,
        runtime_disposition: ModelRuntimeDisposition::Quarantined,
        completed_at_ms: T0 + 42,
    };
    let retained_quarantine = store
        .record_model_turn_terminal_result(&quarantine_terminal, &evidence)
        .unwrap();
    assert!(matches!(
        store.settle_model_turn_terminal_result(
            &ModelTurnTerminalSettlement {
                execution_id: quarantine_dispatch_receipt.binding.execution_id,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                occurred_at_ms: T0 + 42,
                rationale: "quarantine must not release the model permit".into(),
            },
            &evidence,
        ),
        Err(MemoryStoreError::InvalidInput(
            "quarantined model execution requires recovery"
        ))
    ));
    assert_eq!(
        store.model_turn_head(quarantined_turn_id).unwrap().status,
        ModelTurnStatus::Running
    );
    assert_eq!(
        store.model_permit_head().unwrap().unwrap().current_turn_id,
        Some(quarantined_turn_id)
    );
    let read=local_ai_memory::ReadOnlyMemoryView::open(&database,std::time::Duration::from_secs(1)).unwrap();
    assert!(read.settled_model_runtime(task_id,&evidence).is_err(),"Unresolved actual held permit cannot authorize another chat");
    drop(read);
    let recovery_evidence_sha256 = evidence
        .put_bytes(b"fixture independently confirms the quarantined runtime is gone")
        .unwrap()
        .sha256;
    let recovery = ModelTurnQuarantineRecovery {
        execution_id: retained_quarantine.execution_id,
        expected_terminal_result_sha256: retained_quarantine.integrity_sha256,
        recovery_evidence_sha256,
        event_id: EventId::new(),
        notification_id: NotificationId::new(),
        occurred_at_ms: T0 + 80,
        rationale: "release the exact fenced permit after retained cleanup proof".into(),
    };
    let recovered = store
        .recover_quarantined_model_turn(&recovery, &evidence)
        .unwrap();
    assert_eq!(recovered.head.status, ModelTurnStatus::Quarantined);
    assert_eq!(recovered.head.outcome, Some(ModelTurnOutcome::Quarantined));
    assert_eq!(
        recovered.head.settlement_evidence_sha256,
        Some(recovery_evidence_sha256)
    );
    assert_eq!(recovered.permit.as_ref().unwrap().current_turn_id, None);
    assert_eq!(
        store
            .recover_quarantined_model_turn(&recovery, &evidence)
            .unwrap(),
        recovered
    );
    let read=local_ai_memory::ReadOnlyMemoryView::open(&database,std::time::Duration::from_secs(1)).unwrap();
    let terminal=read.settled_model_runtime(task_id,&evidence).unwrap().unwrap();
    assert_eq!(terminal.execution_id,retained_quarantine.execution_id);
    assert_eq!(terminal.runtime_disposition,ModelRuntimeDisposition::Quarantined,"Historical quarantine remains honest; verified recovery is sufficient without a persistent successor veto");
    assert!(read.settled_model_runtime(TaskId::new(),&evidence).is_err());
    drop(read);
    let logical = store.logical_integrity_report(&evidence).unwrap();
    assert_eq!(
        (
            logical.model_turn_bindings,
            logical.model_turn_dispatch_bindings,
            logical.model_turn_terminal_results,
        ),
        (2, 2, 2)
    );

    let mut conflict = preparation.clone();
    conflict.binding.intent_sha256 = Sha256Digest::hash(b"changed-intent");
    assert!(matches!(
        store.prepare_bound_model_turn(&conflict, &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));

    let missing_turn = ModelTurnId::new();
    let mut invalid_node = preparation.clone();
    let mut invalid_model_request = model_request.clone();
    invalid_model_request.request_id = MessageId::new();
    let invalid_request_sha = put_json(&evidence, &invalid_model_request);
    invalid_node.binding.idempotency_key = IdempotencyKey::new();
    invalid_node.binding.intent_sha256 = Sha256Digest::hash(b"second-intent");
    invalid_node.binding.turn_id = missing_turn;
    invalid_node.binding.node_id = PlanNodeId::new();
    invalid_node.binding.request_id = invalid_model_request.request_id;
    invalid_node.binding.model_request_sha256 = invalid_request_sha;
    invalid_node.turn.event_id = EventId::new();
    invalid_node.turn.request.turn_id = missing_turn;
    invalid_node.turn.request.context_sha256 = invalid_request_sha;
    assert!(matches!(
        store.prepare_bound_model_turn(&invalid_node, &evidence),
        Err(MemoryStoreError::StaleRevision)
    ));
    assert!(matches!(
        store.model_turn_request(missing_turn),
        Err(MemoryStoreError::NotFound)
    ));

    drop(store);
    let reopened = MemoryStore::open(&database, T0 + 100).unwrap();
    let replay = reopened.bound_model_turn(key, &evidence).unwrap().unwrap();
    if let Some(kind) = maintenance_kind {
        let latest = reopened
            .latest_memory_maintenance_turn(task_id, kind, T0 + 100_000, &evidence)
            .unwrap()
            .unwrap();
        assert_eq!(latest.binding.turn_id, quarantined_turn_id);
        assert_eq!(latest.head.status, ModelTurnStatus::Quarantined);
        assert!(matches!(
            reopened.message(MessageId::from_uuid(turn_id.as_uuid())),
            Err(MemoryStoreError::NotFound)
        ));
    }
    assert_eq!(replay.binding, first.binding);
    assert_eq!(
        replay.request.integrity_sha256,
        first.request.integrity_sha256
    );
    assert_eq!(
        reopened
            .logical_integrity_report(&evidence)
            .unwrap()
            .model_turn_dispatch_bindings,
        2
    );
    assert_eq!(
        reopened.bound_model_dispatch(turn_id, &evidence).unwrap(),
        Some(dispatched.binding)
    );
    assert_eq!(
        reopened
            .model_turn_terminal_result(terminal.execution_id, &evidence)
            .unwrap(),
        Some(terminal)
    );
    assert_eq!(
        reopened
            .model_turn_terminal_result(retained_quarantine.execution_id, &evidence)
            .unwrap(),
        Some(retained_quarantine)
    );
    assert_eq!(
        reopened
            .model_permit_head()
            .unwrap()
            .unwrap()
            .current_turn_id,
        None
    );
    assert_eq!(replay.request.context_sha256, request_sha);
    let request_receipt = evidence.verify(request_sha).unwrap();
    let retained: ModelRequest = serde_json::from_slice(
        &evidence
            .read_verified(request_sha, request_receipt.bytes, 16 * 1024 * 1024)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(retained.messages, compiled.messages);
    assert!(retained.messages.iter().all(|message| {
        message
            .content
            .iter()
            .all(|part| matches!(part, ContentPart::Text(_)))
    }));
    assert_eq!(retained.messages[1].role, ModelRole::User);

    drop(reopened);
    let raw = rusqlite::Connection::open(&database).unwrap();
    raw.execute_batch(
        "DROP TRIGGER model_turn_dispatch_bindings_no_update;
         UPDATE model_turn_dispatch_bindings SET dispatched_at_ms = dispatched_at_ms + 1;",
    )
    .unwrap();
    drop(raw);
    let corrupted = MemoryStore::open(&database, T0 + 200).unwrap();
    assert!(matches!(
        corrupted.logical_integrity_report(&evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
}
