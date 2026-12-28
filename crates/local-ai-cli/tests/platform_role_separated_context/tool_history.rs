use super::*;
use local_ai_controller::{ActionObservation, ActionStatus};
use local_ai_core::{
    ActionAttemptId, ActionId, CapsuleId, CheckpointId, IncompleteToolCall, MessageId, RetrySafety,
    ToolCallProposal,
};
use local_ai_memory::{
    ActionAttemptDraft, ActionAttemptModelOrigin, ActionAttemptPreparation, ActionAttemptState,
    ActionAttemptTransition, ActiveTaskState, CapsuleDraft, ContextScope, MemoryStore, MessageRole,
    PlanNodeStatus, PlanNodeTransition, WorkerCheckpointCommit, WorkerCheckpointDraft,
};
use local_ai_store::EvidenceStore;

#[test]
fn cumulative_context_recovers_successful_tool_history_without_caller_hints() {
    qualify_recovered_history(ActionStatus::Passed, false, false, false, false, None);
}

#[test]
fn cumulative_context_recovers_denied_tool_history_without_claiming_success() {
    qualify_recovered_history(ActionStatus::Denied, false, false, false, false, None);
}

#[test]
fn cumulative_context_keeps_later_verification_failure_distinct_from_tool_result() {
    qualify_recovered_history(ActionStatus::Passed, true, false, false, false, None);
}

#[test]
fn cumulative_context_prunes_presented_tools_from_history_metadata() {
    qualify_recovered_history(ActionStatus::Passed, false, true, false, false, None);
}

#[test]
fn cumulative_context_recovers_verified_output_limited_draft_append_history() {
    qualify_recovered_history(ActionStatus::Passed, false, false, true, false, None);
}

// This is a deterministic Main composition check. Its model response and tool
// observation are fixtures; it does not qualify inference or a concrete runtime.
#[allow(clippy::too_many_lines)]
fn qualify_recovered_history(
    status: ActionStatus,
    later_verification_failure: bool,
    include_presented_names: bool,
    output_limited_draft_append: bool,
    numbered: bool,
    owned_grouped: Option<bool>,
) {
    let parent = tempfile::tempdir().unwrap();
    let config = config(parent.path().join("state"));
    let mut platform = CumulativePlatform::open(&config, T0).unwrap();
    let key = IdempotencyKey::new();
    let mut owner_request = proposal_request(key);
    let node = &mut owner_request.proposal.nodes[0];
    node.capability_requirements = vec!["project.read".into()];
    node.tool_focus = Some(PlanToolFocus {
        preferred_tools: vec!["project.map".into()],
        allow_additional_tool_requests: true,
        reason: "Recover a completed map request across a tool-surface change.".into(),
    });
    let proposal = platform.propose_owner_task(&owner_request).unwrap();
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
    let active = platform
        .memory()
        .active_goal_plan(proposal.proposal.task_id)
        .unwrap();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "tool-history-composition-fixture".into(),
            executable_sha256: Sha256Digest::hash(b"tool-history-fixture-executable"),
            host_boot_sha256: Sha256Digest::hash(b"tool-history-fixture-boot"),
            registered_at_ms: T0 + 4,
        })
        .unwrap();
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id,
            worker_id,
            task_id: active.goal.task_id,
            lane: WorkerLane::Background,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 5,
            expires_at_ms: T0 + 600_000,
            hard_deadline_at_ms: T0 + 1_200_000,
            reconciliation: Vec::new(),
        })
        .unwrap();
    platform
        .transition_plan_node(&PlanNodeTransition {
            event_id: EventId::new(),
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            node_id,
            expected_status: PlanNodeStatus::Ready,
            status: PlanNodeStatus::InProgress,
            occurred_at_ms: T0 + 6,
            workspace_revision: Some("history-fixture-r1".into()),
            evidence: Vec::new(),
            rationale: "Start the fixture's current plan step.".into(),
        })
        .unwrap();
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .unwrap();
    let mut context = CumulativeBackgroundContextRequest {
        task_id: active.goal.task_id,
        node_id,
        continuation: CONTINUATION.into(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 10,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: Vec::new(),
    };
    let mut settings = CumulativeModelTurnSettings {
        owned_tool_state: owned_grouped.map(|_|local_ai_core::tool_owned_state::OwnedToolState {
            workspace_revision:Sha256Digest::hash(b"original-project-revision"),
            new_handle:IdempotencyKey::new().to_string(),open_handles:Vec::new(),
            open_write_ids: None,
            resources: None,
        }),
        numbered_arguments: numbered,
        readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: owned_grouped == Some(true),
        idempotency_key: IdempotencyKey::new(),
        model_identity: ModelIdentity {
            model: "tool-history-fixture".into(),
            model_revision: "r1".into(),
            artifact_sha256: Sha256Digest::hash(b"fixture-artifact-not-live-inference"),
            quantization: "fixture".into(),
            runtime: "fixture-runtime".into(),
            runtime_revision: "r1".into(),
            hardware_profile: "cpu-only-test".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        selected_tools: vec![
            ToolName::parse(if output_limited_draft_append {
                "draft.append"
            } else if numbered {"file.read"} else {
                "project.map"
            })
            .unwrap(),
        ],
        historical_tool_names: if include_presented_names {
            vec!["file.read".into(), "project.map".into()]
        } else {
            Vec::new()
        },
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: T0 + 10,
        must_start_by_ms: T0 + 60_000,
        maximum_runtime_ms: 60_000,
    };
    if owned_grouped.is_some() {
        context.additional_items.push(ContextItem::new(
            "platform-owned-tool-state-v1", ContextItemClass::ActiveExecutionState,
            "Workspace versions and new worker identities are supplied internally.",
            vec!["platform-owned-tool-state:v1".into()],
        ));
    }
    let catalog = if numbered || owned_grouped.is_some() {
        let policy=CumulativeToolCatalogPolicy::retained_stage5();
        let families=policy.required_inventory().unwrap().into_iter().map(|(family,names)|CumulativeToolFamilyRegistration {
            family,registrations:names.into_iter().map(|name| {
                let mut registration=qualified_registration(name,T0+10);
                if registration.descriptor.name.as_str()=="file.read" {
                    registration.input_schema=serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false});
                }
                if owned_grouped.is_some() && registration.descriptor.name.as_str()=="project.map" {
                    registration.input_schema=serde_json::json!({"type":"object","properties":{"expected_workspace_revision":{"type":"string"}},"required":["expected_workspace_revision"],"additionalProperties":false});
                }
                registration
            }).collect(),
        }).collect();
        build_cumulative_tool_catalog(&policy,families,T0+10,ToolSchemaLimits::default()).unwrap()
    } else {complete_catalog(T0+10)};
    let queued = platform
        .queue_background_model_turn(&context, &settings, &catalog, count_messages)
        .unwrap();
    assert!(queued.model_request.historical_tool_names.is_empty());
    let fixture_evidence = platform
        .evidence()
        .put_bytes(b"Deterministic composition fixture; no model or external tool was run.")
        .unwrap();
    let dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: fixture_evidence.sha256,
        occurred_at_ms: T0 + 20,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: settings.model_identity.clone(),
        calls: 0,
        panic_on_call: false,
    };
    platform
        .admit_model_turn_dispatch(&dispatch_request, &mut adapter, &mut || false)
        .unwrap();
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: if output_limited_draft_append {
            "draft.append".into()
        } else if numbered {"file.read".into()} else {
            "project.map".into()
        },
        arguments: if output_limited_draft_append {
            serde_json::json!({
                "draft_id": MessageId::new(),
                "expected_version": 1,
                "content": "bounded recovered source"
            })
        } else if owned_grouped.is_some() {serde_json::json!({"expected_workspace_revision":settings.owned_tool_state.as_ref().unwrap().workspace_revision})
        } else if numbered { serde_json::json!({"path":"src/lib.rs"}) } else {
            serde_json::json!({})
        },
    };
    let raw_call = if numbered {
        local_ai_core::tool_numbered::encode(&queued.model_request.tools[0],&call).unwrap()
    } else if let Some(grouped)=owned_grouped {
        let public=if grouped {local_ai_core::tool_interface::expose(&call).unwrap()} else {call.clone()};
        local_ai_core::tool_owned_state::encode(&queued.model_request.tools[0],&public).unwrap()
    } else {call.clone()};
    let binding_evidence_sha256 = (numbered || owned_grouped.is_some()).then(|| {
        platform.evidence().put_bytes(&serde_json::to_vec(&local_ai_memory::ControllerBoundActionEvidence {
            version:2, kind:"unified_tool_interface_v2_binding".into(),model_turn_id:queued.turn.binding.turn_id,
            raw_call:raw_call.clone(),bound_call:call.clone(),numbered_tool:Some(queued.model_request.tools[0].clone()),
        }).unwrap()).unwrap().sha256
    });
    let incomplete_arguments = serde_json::to_string(&call.arguments).unwrap();
    let incomplete_arguments_evidence = output_limited_draft_append.then(|| {
        platform
            .evidence()
            .put_bytes(incomplete_arguments.as_bytes())
            .unwrap()
    });
    let response = ModelResponse {
        request_id: queued.model_request.request_id,
        model: settings.model_identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: Vec::new(),
            reasoning_content: None,
            tool_calls: if output_limited_draft_append {
                Vec::new()
            } else {
                vec![raw_call.clone()]
            },
        },
        usage: TokenUsage {
            input_tokens: u64::from(queued.compiled_context.exact_input_tokens),
            output_tokens: 8,
        },
        finish_reason: if output_limited_draft_append {
            FinishReason::OutputLimit
        } else {
            FinishReason::ToolCalls
        },
        incomplete_tool_calls: incomplete_arguments_evidence
            .as_ref()
            .map(|receipt| {
                vec![IncompleteToolCall {
                    call_id: call.call_id,
                    name: call.name.clone(),
                    arguments_sha256: receipt.sha256,
                    arguments_bytes: receipt.bytes,
                    arguments: incomplete_arguments.clone(),
                }]
            })
            .unwrap_or_default(),
        retained_reasoning_sha256: None,
    };
    let response_evidence = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).unwrap())
        .unwrap();
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: dispatch_request.execution_id,
            turn_id: queued.turn.binding.turn_id,
            request_id: queued.model_request.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_evidence.sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: fixture_evidence.sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: T0 + 21,
        })
        .unwrap();
    platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: dispatch_request.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 21,
            rationale: "Settle the deterministic model-call fixture.".into(),
        })
        .unwrap();
    let output_limited_recovery_evidence_sha256 = output_limited_draft_append.then(|| {
        platform
            .evidence()
            .put_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "kind": "output_limited_draft_append_recovery",
                    "model_turn_id": queued.turn.binding.turn_id,
                    "call_id": call.call_id,
                    "source_arguments_sha256": incomplete_arguments_evidence
                        .as_ref()
                        .unwrap()
                        .sha256,
                    "source_arguments_bytes": incomplete_arguments_evidence
                        .as_ref()
                        .unwrap()
                        .bytes,
                    "recovered_call": call,
                }))
                .unwrap(),
            )
            .unwrap()
            .sha256
    });
    let capsule = platform
        .save_capsule(&CapsuleDraft {
            capsule_id: CapsuleId::new(),
            scope: ContextScope {
                owner_id: active.goal.owner_id,
                profile_id: active.goal.profile_id,
                project_id: active.goal.project_id,
                conversation_id: Some(active.goal.conversation_id),
            },
            conversation_id: active.goal.conversation_id,
            task_state: ActiveTaskState {
                task_id: active.goal.task_id,
                goal_id: active.goal.goal_id,
                immutable_goal: active.goal.immutable_objective.clone(),
                active_plan_id: active.plan.plan_id,
                plan_revision: active.plan.revision,
                accepted_steps: Vec::new(),
                pending_steps: vec!["Recover the exact tool outcome.".into()],
                workspace_revision: "history-fixture-r1".into(),
                important_files: Vec::new(),
                evidence: Vec::new(),
                failed_checks: Vec::new(),
                unresolved_actions: Vec::new(),
                open_drafts: Vec::new(),
                background_processes: Vec::new(),
                remaining_budgets: active.plan.budgets.clone(),
            },
            expected_previous_capsule: None,
            expected_previous_workspace_revision: None,
            created_at_ms: T0 + 30,
        })
        .unwrap();
    let lease = platform
        .memory()
        .worker_lease_head(active.goal.task_id, WorkerLane::Background)
        .unwrap();
    let attempt_id = ActionAttemptId::new();
    let checkpoint = platform
        .commit_worker_checkpoint(&WorkerCheckpointCommit {
            event_id: EventId::new(),
            checkpoint: WorkerCheckpointDraft {
                checkpoint_id: CheckpointId::new(),
                lease_id,
                worker_id,
                task_id: active.goal.task_id,
                lane: WorkerLane::Background,
                generation: lease.generation,
                expected_transition_count: lease.transition_count,
                plan_id: active.plan.plan_id,
                plan_revision: active.plan.revision,
                plan_integrity_sha256: active.plan.integrity_sha256,
                capsule_id: capsule.capsule_id,
                capsule_integrity_sha256: capsule.integrity_sha256,
                expected_previous_checkpoint_id: None,
                expected_previous_checkpoint_sha256: None,
                current_action_attempt_id: Some(attempt_id),
                open_external_handles: Vec::new(),
                remaining_budgets: active.plan.budgets.clone(),
                created_at_ms: T0 + 31,
            },
        })
        .unwrap();
    platform
        .prepare_tool_action_attempt(&ActionAttemptPreparation {
            event_id: EventId::new(),
            attempt: ActionAttemptDraft {
                model_origin: Some(ActionAttemptModelOrigin {
                    lease_handoff_evidence_sha256: None,
                    model_turn_id: queued.turn.binding.turn_id,
                    call_id: call.call_id,
                    conversation_history_version: Some(1),
                    output_limited_recovery_evidence_sha256,
                    controller_binding_evidence_sha256: binding_evidence_sha256,
                }),
                attempt_id,
                controller_action_id: ActionId::from_uuid(call.call_id.as_uuid()),
                task_id: active.goal.task_id,
                lane: WorkerLane::Background,
                worker_id,
                lease_id,
                lease_generation: lease.generation,
                plan_id: active.plan.plan_id,
                plan_revision: active.plan.revision,
                plan_integrity_sha256: active.plan.integrity_sha256,
                node_id,
                node_attempt_count: 1,
                checkpoint_id: Some(checkpoint.checkpoint.checkpoint_id),
                checkpoint_sha256: Some(checkpoint.checkpoint.integrity_sha256),
                workspace_revision: "history-fixture-r1".into(),
                workspace_state_sha256: fixture_evidence.sha256,
                tool_name: call.name.clone(),
                catalog_revision: catalog.receipt().catalog_revision,
                runtime_profile_evidence_sha256: None,
                tool_descriptor_sha256: fixture_evidence.sha256,
                input_schema_sha256: fixture_evidence.sha256,
                arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap()),
                capability_grants_sha256: fixture_evidence.sha256,
                configuration_sha256: fixture_evidence.sha256,
                isolation_profile_sha256: fixture_evidence.sha256,
                retry_safety: RetrySafety::Idempotent,
                expected_evidence_keys: vec!["background-owner-prompt-absent".into()],
                budgets: active.plan.budgets.clone(),
                prepared_at_ms: T0 + 32,
                hard_deadline_at_ms: T0 + 100_000,
            },
        })
        .unwrap();
    let observation = ActionObservation {
        action_id: ActionId::from_uuid(call.call_id.as_uuid()),
        status,
        summary: format!("Synthetic controller outcome: {status:?}"),
        output: serde_json::json!({"beacon": "exact-tool-history-fixture"}),
        evidence_sha256: Some(fixture_evidence.sha256),
    };
    let result_evidence = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&observation).unwrap())
        .unwrap();
    let layout = platform.layout().clone();
    drop(platform);
    // Seed the controller's typed outcome with only one writer open. Production
    // execution itself is qualified separately by the complete-runtime tests.
    let mut memory = MemoryStore::open(&layout.memory, T0 + 33).unwrap();
    let evidence = EvidenceStore::open(&layout.evidence).unwrap();
    memory
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: EventId::new(),
                attempt_id,
                expected_state: ActionAttemptState::Prepared,
                expected_event_count: 1,
                state: ActionAttemptState::Launched,
                occurred_at_ms: T0 + 33,
                result_sha256: None,
                evidence_sha256: fixture_evidence.sha256,
                rationale: "Synthetic controller launch record.".into(),
            },
            &evidence,
        )
        .unwrap();
    let terminal_event_id = EventId::new();
    memory
        .transition_action_attempt(
            &ActionAttemptTransition {
                event_id: terminal_event_id,
                attempt_id,
                expected_state: ActionAttemptState::Launched,
                expected_event_count: 2,
                state: if status == ActionStatus::Passed {
                    ActionAttemptState::Observed
                } else {
                    ActionAttemptState::Failed
                },
                occurred_at_ms: T0 + 34,
                result_sha256: Some(result_evidence.sha256),
                evidence_sha256: fixture_evidence.sha256,
                rationale: "Retain the exact typed outcome fixture.".into(),
            },
            &evidence,
        )
        .unwrap();
    if later_verification_failure {
        let verification = evidence
            .put_bytes(br#"{"verification":"later-verification-failure-beacon"}"#)
            .unwrap();
        memory
            .transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id,
                    expected_state: ActionAttemptState::Observed,
                    expected_event_count: 3,
                    state: ActionAttemptState::Failed,
                    occurred_at_ms: T0 + 35,
                    result_sha256: Some(verification.sha256),
                    evidence_sha256: verification.sha256,
                    rationale: "later-verification-failure-beacon: the tool returned, but verification failed".into(),
                },
                &evidence,
            )
            .unwrap();
    }
    drop(memory);
    let mut reopened = CumulativePlatform::open(&config, T0 + 50).unwrap();
    if owned_grouped.is_some() {
        let replay=reopened.queue_background_model_turn(&context,&settings,&catalog,count_messages).unwrap();
        assert_eq!(replay.model_request,queued.model_request,"restarting preserves the exact pending binding");
        settings.owned_tool_state.as_mut().unwrap().workspace_revision=Sha256Digest::hash(b"newer-project-revision");
    }
    assert_eq!(
        reopened
            .memory()
            .message(MessageId::from_uuid(terminal_event_id.as_uuid()))
            .unwrap()
            .role,
        MessageRole::Tool
    );
    context.observed_utc_ms = T0 + 60;
    let unresolved = reopened
        .memory()
        .latest_unresolved_background_model_action_failure(
            active.goal.task_id,
            node_id,
            active.goal.source_message_id,
            context.observed_utc_ms,
            reopened.evidence(),
        )
        .unwrap();
    if status == ActionStatus::Denied && !later_verification_failure {
        assert_eq!(
            unresolved.map(|attempt| attempt.attempt_id),
            Some(attempt_id),
            "a direct failed tool result remains a required repair obligation"
        );
    } else {
        assert!(
            unresolved.is_none(),
            "passing results and later verification failures are not direct unresolved tool failures"
        );
    }
    settings.idempotency_key = IdempotencyKey::new();
    settings.queued_at_ms = T0 + 60;
    settings.selected_tools = vec![ToolName::parse(if numbered {"project.map"} else {"file.read"}).unwrap()];
    assert!(context.recent_tool_exchanges.is_empty());
    assert_eq!(
        settings.historical_tool_names.is_empty(),
        !include_presented_names
    );
    let recovered = reopened
        .queue_background_model_turn(&context, &settings, &catalog, count_messages)
        .unwrap();
    assert!(
        recovered
            .model_request
            .tools
            .iter()
            .all(|tool| tool.name != call.name)
    );
    if later_verification_failure {
        let retained = recovered
            .model_request
            .messages
            .iter()
            .map(text)
            .collect::<String>();
        assert!(retained.contains("exact-tool-history-fixture"));
        assert!(retained.contains("later-verification-failure-beacon"));
        assert!(recovered.model_request.historical_tool_names.is_empty());
        assert!(
            recovered
                .model_request
                .messages
                .iter()
                .all(|message| message.tool_calls.is_empty())
        );
    } else {
        assert_eq!(
            recovered.model_request.historical_tool_names,
            vec![raw_call.name.clone()]
        );
        let pair = recovered
            .model_request
            .messages
            .windows(2)
            .find(|pair| pair[0].tool_calls == vec![raw_call.clone()])
            .expect("Main must recover the native pair without caller-supplied history");
        assert_eq!(pair[0].role, ModelRole::Assistant);
        assert_eq!(pair[1].role, ModelRole::Tool);
        assert_eq!(
            pair[1].content,
            vec![ContentPart::ToolResult {
                call_id: call.call_id,
                result: serde_json::to_value(&observation).unwrap(),
            }]
        );
    }
    let mut next_dispatch = dispatch_request;
    next_dispatch.input_idempotency_key = settings.idempotency_key;
    next_dispatch.expected_turn_id = recovered.turn.binding.turn_id;
    next_dispatch.execution_id = JobId::new();
    next_dispatch.dispatch_event_id = EventId::new();
    next_dispatch.occurred_at_ms = T0 + 61;
    reopened
        .admit_model_turn_dispatch(&next_dispatch, &mut adapter, &mut || false)
        .expect("Recovered native history must survive exact dispatch preflight.");
    assert_eq!(adapter.calls, 2);
    reopened.verify().unwrap();
}

#[test]
fn cumulative_context_recovers_numbered_call_and_exact_definition_across_restart() {
    qualify_recovered_history(ActionStatus::Passed,false,false,false,true,None);
}

#[test]
fn cumulative_context_recovers_platform_owned_native_arguments_across_restart() {
    qualify_recovered_history(ActionStatus::Passed,false,false,false,false,Some(false));
}

#[test]
fn cumulative_context_recovers_platform_owned_grouped_arguments_across_restart() {
    qualify_recovered_history(ActionStatus::Passed,false,false,false,false,Some(true));
}
