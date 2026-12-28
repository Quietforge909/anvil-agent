//! Exact scheduler/session recovery; synthetic attached endpoint, no inference.
use super::*;
use super::super::nested_research_queue_tests::{config,complete_catalog};
use local_ai_core::*;
use local_ai_memory::*;
use std::{net::TcpListener,io::ErrorKind};
const T0:i64=1_788_832_800_000;
const OWNER_PROMPT:&str="Preserve this owner request through recovery";
const GOAL:&str="Recover the same task without replaying inference or tools";
struct Fixture {
    _root:tempfile::TempDir,platform:CumulativePlatform,scope:CumulativeAgentSessionScope,
    catalog:CumulativeToolCatalog,adapter:LlamaCppResidentRuntime,listener:TcpListener,
    key:IdempotencyKey,turn:ModelTurnId,execution:JobId,
}
fn fixture()->Fixture {
        let root = tempfile::tempdir().unwrap();
        let configuration = config(root.path().join("state"));
        let mut platform = CumulativePlatform::open(&configuration, T0).unwrap();
        let owner_id = platform.owner_authority.owner_id;
        let conversation_id = ConversationId::new();
        let scope = ContextScope {
            owner_id,
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation_id),
        };
        let branch_id = BranchId::new();
        platform
            .memory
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
        let (_, inbox, _) = platform
            .memory
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: OWNER_PROMPT.into(),
                    occurred_at_ms: T0 + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                T0 + 1,
            )
            .unwrap();
        let task_id = TaskId::new();
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let node_id = PlanNodeId::new();
        let disposition_id = DispositionId::new();
        let started = platform
            .memory
            .start_durable_goal(&GoalPlanStart {
                scope: scope.clone(),
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: T0 + 2,
                    rationale: "authorize nested research qualification".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id,
                    profile_id: scope.profile_id,
                    project_id: scope.project_id,
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: GOAL.into(),
                    success_criteria: vec!["Child model turns replay exactly.".into()],
                    constraints: vec!["The owner prompt is not a background turn.".into()],
                    non_goals: vec!["No inference in this queue gate.".into()],
                    created_at_ms: T0 + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "Queue one nested research model child.".into(),
                    budgets: BTreeMap::from([("model_turns".into(), 3)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Perform bounded public research.".into(),
                        editable_scope: vec!["docs".into()],
                        expected_artifacts: vec!["research-report".into()],
                        verification_keys: vec!["nested-lineage".into()],
                        capability_requirements: vec!["research.public".into()],
                        tool_focus: Some(PlanToolFocus {preferred_tools:vec!["file.read".into()],allow_additional_tool_requests:true,reason:"Synthetic recovery fixture retains ordinary inspection schema".into()}),
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 1,
                        completion_audit_required: true,
                    }],
                    created_at_ms: T0 + 3,
                },
                event_id: EventId::new(),
            })
            .unwrap();
        let capsule = platform
            .memory
            .save_capsule(
                &CapsuleDraft {
                    capsule_id: CapsuleId::new(),
                    scope,
                    conversation_id,
                    task_state: ActiveTaskState {
                        task_id,
                        goal_id,
                        immutable_goal: GOAL.into(),
                        active_plan_id: plan_id,
                        plan_revision: 1,
                        accepted_steps: Vec::new(),
                        pending_steps: vec!["research".into()],
                        workspace_revision: "nested-research-fixture-r1".into(),
                        important_files: Vec::new(),
                        evidence: Vec::new(),
                        failed_checks: Vec::new(),
                        unresolved_actions: Vec::new(),
                        open_drafts: Vec::new(),
                        background_processes: Vec::new(),
                        remaining_budgets: BTreeMap::from([("model_turns".into(), 3)]),
                    },
                    expected_previous_capsule: None,
                    expected_previous_workspace_revision: None,
                    created_at_ms: T0 + 4,
                },
                &platform.evidence,
            )
            .unwrap();
        let worker_id = WorkerId::new();
        let lease_id = WorkerLeaseId::new();
        platform
            .memory
            .register_worker(&WorkerRegistrationDraft {
                worker_id,
                controller_instance: "nested-research-test".into(),
                executable_sha256: Sha256Digest::hash(b"test-executable"),
                host_boot_sha256: Sha256Digest::hash(b"test-boot"),
                registered_at_ms: T0 + 5,
            })
            .unwrap();
        let lease = platform
            .memory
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
                    claimed_at_ms: T0 + 10,
                    expires_at_ms: T0 + 600_000,
                    hard_deadline_at_ms: T0 + 1_200_000,
                    reconciliation: Vec::new(),
                },
                &platform.evidence,
            )
            .unwrap();
        platform
            .memory
            .transition_plan_node(
                &PlanNodeTransition {
                    event_id: EventId::new(),
                    plan_id,
                    plan_revision: 1,
                    node_id,
                    expected_status: PlanNodeStatus::Ready,
                    status: PlanNodeStatus::InProgress,
                    occurred_at_ms: T0 + 20,
                    workspace_revision: Some("nested-research-fixture-r1".into()),
                    evidence: Vec::new(),
                    rationale: "start nested research node".into(),
                },
                &platform.evidence,
            )
            .unwrap();

        let profile=crate::inference_runtime::tests::profile(root.path());
        let identity=profile.identity.clone();
        let runtime_profile=platform.evidence.put_bytes(br#"{"synthetic_complete_runtime_profile":true}"#).unwrap();
        let mut catalog=complete_catalog(T0+35);catalog.bind_runtime_profile_evidence(runtime_profile.sha256).unwrap();
        let continuation="Continue the exact retained task".to_owned();
        let context_request=CumulativeBackgroundContextRequest {
            task_id,node_id,continuation_evidence_sha256:platform.evidence.put_bytes(continuation.as_bytes()).unwrap().sha256,
            continuation,observed_utc_ms:T0+35,owner_iana_zone:"America/Phoenix".into(),
            session_started_at_ms:T0,previous_owner_interaction_at_ms:Some(T0+1),
            context_window_tokens:65536,reserved_output_tokens:4096,recent_tool_exchanges:vec![],additional_items:vec![],
        };
        let key=IdempotencyKey::new();
        let settings:CumulativeModelTurnSettings=serde_json::from_value(serde_json::json!({
            "idempotency_key":key,"model_identity":identity,"selected_tools":[],"historical_tool_names":[],
            "tool_call_constraint":null,"output_constraint":null,"reasoning_effort":"high","max_reasoning_tokens":null,
            "sampling":SamplingParameters::greedy(),"queued_at_ms":T0+35,"must_start_by_ms":T0+600000,"maximum_runtime_ms":120000
        })).unwrap();
        let queued=platform.queue_background_model_turn(&context_request,&settings,&catalog,
            |messages:&[ModelMessage]|Ok::<u32,std::convert::Infallible>(serde_json::to_vec(messages).unwrap().len() as u32)).unwrap();
        let (tool_scope,focus)=model_tool_surface_context(&platform.memory,owner_id,task_id,node_id).unwrap();
        let surface=CumulativeModelToolSurface::open(&catalog,tool_scope,&focus).unwrap().state();
        let scope=CumulativeAgentSessionScope {owner_id,workbench_id:WorkbenchId::new(),task_id,plan_id,plan_revision:1,
            plan_integrity_sha256:started.plan.integrity_sha256,node_id};
        let readiness=platform.evidence.put_bytes(b"synthetic exact attached readiness").unwrap();
        let policy:CumulativeLocalAgentStepPolicy=serde_json::from_value(serde_json::json!({
            "expected_completion_text":"DONE","remaining_attempts":10,"nested_research_queue_wait_ms":1000,
            "nested_research_maximum_runtime_ms":1000
        })).unwrap();
        let intent=CumulativeLocalAgentTurnIntent {version:1,runtime_profile_evidence_sha256:runtime_profile.sha256,
            runtime_readiness_evidence_sha256:readiness.sha256,catalog_semantic_integrity_sha256:Some(catalog.semantic_integrity_sha256().unwrap()),
            preflight_recovery_evidence_sha256:None,context_request,settings,policy,surface:surface.clone()};
        let intent_sha=put_evidence_json(&platform.evidence,&intent).unwrap().sha256;
        platform.agent_sessions.stage_turn(&platform.evidence,&scope,surface,CumulativeAgentSessionPendingTurn {
            idempotency_key:key,intent_evidence_sha256:intent_sha,recovery_event_id:None,
        },T0+35).unwrap();
        let execution=JobId::new();let turn=queued.turn.binding.turn_id;let event=EventId::new();
        platform.memory.dispatch_bound_model_turn(&ModelTurnDispatchPreparation {
            binding:ModelTurnDispatchBindingDraft {execution_id:execution,turn_id:turn,dispatch_event_id:event,
                request_id:queued.model_request.request_id,model_identity_sha256:queued.turn.binding.model_identity_sha256,
                model_request_sha256:queued.turn.binding.model_request_sha256,catalog_receipt_sha256:queued.turn.binding.catalog_receipt_sha256,
                catalog_revision:catalog.receipt().catalog_revision,catalog_integrity_sha256:catalog.receipt().integrity_sha256,
                runtime_readiness_evidence_sha256:readiness.sha256,exact_preflight:Some(ModelRequestPreflight {
                    input_tokens:100,counter_identity:"synthetic exact preflight; inference never called".into()}),
                hosted_admission:None,dispatched_at_ms:T0+45},
            dispatch:ModelTurnDispatch {event_id:event,turn_id:turn,expected_permit_generation:0,expected_permit_transition_count:0,occurred_at_ms:T0+45},
        },&platform.evidence).unwrap();
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();
        let binding=local_ai_model::LlamaCppAttachedBinding {version:1,identity:profile.identity.clone(),context_size:profile.context_size,
            system_fingerprint:profile.expected_system_fingerprint.clone(),runtime_generation:"synthetic-generation".into(),
            readiness_evidence_sha256:readiness.sha256,runtime_evidence_sha256:runtime_profile.sha256,inference_host_process_id:None};
        let adapter=LlamaCppResidentRuntime::attach(profile,listener.local_addr().unwrap(),&platform.evidence,binding).unwrap();
        Fixture {_root:root,platform,scope,catalog,adapter,listener,key,turn,execution}
}

#[test]
fn attached_orphan_settles_across_changed_full_catalog_and_each_crash_boundary_without_replay() {
    for crash_boundary in 0..3 {
        let mut f=fixture();
        let original=f.platform.agent_sessions.load(&f.platform.evidence,&f.scope).unwrap().unwrap();
        let request_before=f.platform.memory.bound_model_turn(f.key,&f.platform.evidence).unwrap().unwrap();
        let dispatch=f.platform.memory.bound_model_dispatch(f.turn,&f.platform.evidence).unwrap().unwrap();
        let binding_bytes=serde_json::to_vec(&request_before.binding).unwrap();
        let mut current=complete_catalog(T0+100);
        current.bind_runtime_profile_evidence(f.catalog.receipt().runtime_profile_evidence_sha256.unwrap()).unwrap();
        assert_ne!(current.receipt().integrity_sha256,original.record.surface.catalog_integrity_sha256);
        let sessions=&f.platform.agent_sessions;
        // Reopen the exact complete-platform gateway and ordinary session store.
        let receipt=f.platform.research_gateway_runtime_receipt().unwrap();
        let mut gateway=CumulativeResearchGatewayAccess::from_parts(&f.platform.profile,&f.platform.layout,&f.platform.identity,
            f.platform.owner_authority.owner_id,&mut f.platform.memory,&f.platform.evidence,&mut f.platform.fresh_hosted_dispatches,&receipt).unwrap();
        if crash_boundary>0 {
            let terminal=record_in_doubt_local_model_turn(&mut gateway,&mut f.adapter,&dispatch,T0+46).unwrap();
            if crash_boundary>1 {gateway.settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
                execution_id:f.execution,event_id:EventId::new(),notification_id:NotificationId::new(),occurred_at_ms:T0+46,
                rationale:"synthetic crash after exact terminal settlement, before session publication".into(),
            }).unwrap();}
            assert_eq!(terminal.outcome,ModelTurnOutcome::Failed);
        }
        let recovered=settle_orphaned_attached_turn(&mut gateway,sessions,&f.scope,&mut f.adapter,T0+47).unwrap().unwrap();
        assert!(recovered.session.pending_turn.is_none());assert_eq!(recovered.session.surface,original.record.surface);
        assert!(matches!(recovered.session.last_step,Some(CumulativeAgentSessionStep::ModelTerminal {outcome:ModelTurnOutcome::Failed,..})));
        assert!(recovered.step.turn.response.is_none());assert_eq!(recovered.step.turn.terminal.execution_id,f.execution);
        assert_eq!(gateway.memory.model_turn_head(f.turn).unwrap().status,ModelTurnStatus::Failed);
        assert_eq!(gateway.memory.model_permit_head().unwrap().unwrap().current_turn_id,None);
        assert_eq!(serde_json::to_vec(&gateway.memory.bound_model_turn(f.key,gateway.evidence).unwrap().unwrap().binding).unwrap(),binding_bytes);
        let settled_sha=recovered.session_evidence_sha256;
        assert!(settle_orphaned_attached_turn(&mut gateway,sessions,&f.scope,&mut f.adapter,T0+48).unwrap().is_none());
        assert_eq!(sessions.load(gateway.evidence,&f.scope).unwrap().unwrap().evidence_sha256,settled_sha);
        assert_eq!(f.listener.accept().unwrap_err().kind(),ErrorKind::WouldBlock,"No inference, cleanup request or tool action is sent");
        let (scope,focus)=model_tool_surface_context(gateway.memory,f.scope.owner_id,f.scope.task_id,f.scope.node_id).unwrap();
        CumulativeModelToolSurface::restore_for_fresh_turn(&current,scope,&focus,&recovered.session.surface).unwrap();
    }
}

#[test]
fn attached_orphan_rejects_changed_identity_and_preserves_retained_completed_response() {
    for completed in [false,true] {
        let mut f=fixture();
        let original=f.platform.agent_sessions.load(&f.platform.evidence,&f.scope).unwrap().unwrap();
        let dispatch=f.platform.memory.bound_model_dispatch(f.turn,&f.platform.evidence).unwrap().unwrap();
        let request:ModelRequest=read_evidence_json(&f.platform.evidence,dispatch.model_request_sha256).unwrap();
        if !completed {
            let mut profile=f.adapter.profile().clone();profile.identity.model_revision.push_str("-wrong");
            let mut binding=f.adapter.binding().clone();binding.identity=profile.identity.clone();
            f.adapter=LlamaCppResidentRuntime::attach(profile,f.listener.local_addr().unwrap(),&f.platform.evidence,binding).unwrap();
        }
        let sessions=&f.platform.agent_sessions;
        let receipt=f.platform.research_gateway_runtime_receipt().unwrap();
        let mut gateway=CumulativeResearchGatewayAccess::from_parts(&f.platform.profile,&f.platform.layout,&f.platform.identity,
            f.platform.owner_authority.owner_id,&mut f.platform.memory,&f.platform.evidence,&mut f.platform.fresh_hosted_dispatches,&receipt).unwrap();
        if completed {
            // Explicit synthetic completed evidence tests routing only. It is
            // never consumed as a real inference result or executed as a tool.
            let response=ModelResponse {request_id:request.request_id,model:f.adapter.profile().identity.clone(),
                message:ModelMessage {role:ModelRole::Assistant,content:vec![ContentPart::Text("synthetic complete response".into())],reasoning_content:None,tool_calls:vec![]},
                usage:TokenUsage {input_tokens:100,output_tokens:3},finish_reason:FinishReason::Stop,incomplete_tool_calls:vec![],retained_reasoning_sha256:None};
            let terminal=record_local_model_response(&mut gateway,&dispatch,&request,&response,T0+46,T0+100000).unwrap();
            assert!(settle_orphaned_attached_turn(&mut gateway,sessions,&f.scope,&mut f.adapter,T0+47).unwrap().is_none());
            assert_eq!(gateway.memory.model_turn_terminal_result(f.execution,gateway.evidence).unwrap().unwrap(),terminal);
        }else {
            assert!(matches!(settle_orphaned_attached_turn(&mut gateway,sessions,&f.scope,&mut f.adapter,T0+47),Err(CumulativePlatformError::InvalidAgentSessionContinuation)));
            assert!(gateway.memory.model_turn_terminal_result(f.execution,gateway.evidence).unwrap().is_none());
        }
        assert_eq!(sessions.load(gateway.evidence,&f.scope).unwrap().unwrap(),original);
        assert_eq!(gateway.memory.model_turn_head(f.turn).unwrap().status,ModelTurnStatus::Running);
        assert!(f.adapter.is_admitting_inference());
        assert_eq!(f.listener.accept().unwrap_err().kind(),ErrorKind::WouldBlock);
    }
}
