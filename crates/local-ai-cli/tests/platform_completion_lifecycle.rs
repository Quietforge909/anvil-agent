#![cfg(target_os = "linux")]

use local_ai_cli::cumulative_catalog::{
    CumulativeToolCatalog, CumulativeToolCatalogPolicy, CumulativeToolFamilyRegistration,
    build_cumulative_tool_catalog,
};
use local_ai_cli::platform::{
    CumulativeBackgroundContextRequest, CumulativeDirectoryActivationRequest,
    CumulativeForegroundContextRequest, CumulativeModelDispatchRequest,
    CumulativeModelTurnQueueIdentity, CumulativeModelTurnSettings, CumulativePlatform,
    CumulativePlatformError, CumulativeQueuedModelTurnReceipt, CumulativeStagedCompletionAuditTurn,
};
use local_ai_controller::{
    ProjectValidationProposal, ProposedValidationCheck, ValidationCheckKind, WorkbenchStatus,
};
use local_ai_core::{
    ActionId, BranchId, CapabilityName, CompletionAuditId, CompletionCandidateId,
    CompletionVerificationId, ContentPart, ControllerConfig, ConversationId, DispositionId,
    EgressPolicy, EventId, FinishReason, GoalId, IdempotencyKey, InboxEntryId, InferenceMode,
    JobId, Locality, MessageId, ModelAdapter, ModelIdentity, ModelMessage, ModelRequest,
    ModelRequestPreflight, ModelResponse, ModelRole, ModelTurnId, NotificationId, OperationConfig,
    PlanId, PlanNodeId, PlatformConfig, ProfileId, ProjectId, ReasoningEffort, RepairAttemptId,
    RepairProblemId, SamplingParameters, Sha256Digest, StateConfig, TaskId, TokenUsage,
    ToolSchemaLimits, WorkbenchId, WorkerId, WorkerLeaseId, WorkspaceGrantId,
};
use local_ai_memory::{
    BoundCompletionAuditPreparation, BoundCompletionAuditPreparationReceipt,
    CompletionAuditDisposition, CompletionAuditPreparation, CompletionAuditRequestDraft,
    CompletionAuditSettlement, CompletionVerificationDraft, ContextItem, ContextItemClass,
    ModelRuntimeDisposition, ModelTurnOutcome, ModelTurnStatus, ModelTurnTerminalResultDraft,
    ModelTurnTerminalSettlement, PlanNodeKind, PlanToolFocus, PlanVerificationEvidence,
    RepairProblemDraft, RepairProblemKind, RepairProblemState, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_project::{WorkspaceGrantIndexState, WorkspaceGrantRegistration};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentGoalPlanStartRequest, AgentPlanNodeBindings, AgentPlanNodeProposal,
    AgentValidationCheckResult, AgentWorkflowAuditSettlementRequest, AgentWorkflowManager,
    AgentWorkflowQualificationRequest, AgentWorkflowSubmissionReceipt,
    AgentWorkflowSubmissionRequest, AgentWorkflowVerificationRequest,
    DirectoryAgentWorkflowRequest, EffectClass, OwnerFollowupClassificationRequest,
    OwnerFollowupDispositionKind, OwnerFollowupRequest, QualificationState, ToolDescriptor,
    ToolHealth, ToolHealthState, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

const T0: i64 = 1_788_832_800_000;
const COMPLETION_REPAIR_SCHEDULE_IDENTITY: u64 = 0xc0a5_e6e6_5eed_0001;

#[path = "platform_completion_lifecycle/generation.rs"]
mod generation;
#[path = "platform_completion_lifecycle/sliced.rs"]
mod sliced;

struct ExactPreflightAdapter {
    identity: ModelIdentity,
    calls: usize,
}

impl ModelAdapter for ExactPreflightAdapter {
    type Error = Infallible;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        self.calls += 1;
        Ok(Some(ModelRequestPreflight {
            input_tokens: u64::from(count_messages(&request.messages).unwrap()),
            counter_identity: "completion-audit-fixture:r1:exact-counter".into(),
        }))
    }

    fn infer(
        &mut self,
        _request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        panic!("dispatch admission must not invoke inference")
    }
}

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

#[allow(clippy::unnecessary_wraps)]
fn count_messages(messages: &[ModelMessage]) -> Result<u32, Infallible> {
    Ok(u32::try_from(
        serde_json::to_vec(messages)
            .expect("serializable model messages")
            .len(),
    )
    .unwrap_or(u32::MAX))
}

fn complete_catalog(at_ms: i64) -> CumulativeToolCatalog {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let families = policy
        .required_inventory()
        .expect("retained inventory")
        .into_iter()
        .map(|(family, names)| CumulativeToolFamilyRegistration {
            family,
            registrations: names
                .into_iter()
                .map(|name| qualified_registration(name, at_ms))
                .collect(),
        })
        .collect();
    build_cumulative_tool_catalog(&policy, families, at_ms, ToolSchemaLimits::default())
        .expect("complete cumulative catalog")
}

fn qualified_registration(name: ToolName, at_ms: i64) -> ToolRegistration {
    ToolRegistration {
        descriptor: ToolDescriptor {
            name,
            version: ToolVersion::parse("1.0.0").unwrap(),
            title: "Qualified completion fixture".into(),
            summary: "Qualified cumulative completion-audit fixture.".into(),
            keywords: vec!["completion".into()],
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "fixture-r1".into(),
            adapter_sha256: Sha256Digest::hash(b"completion-fixture-adapter"),
            runtime_sha256: Some(Sha256Digest::hash(b"completion-fixture-runtime")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: at_ms,
                detail: "fixture available".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(
                b"completion-fixture-qualification",
            )),
        },
        input_schema: serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false
        }),
        output_schema: None,
    }
}

#[test]
fn cumulative_candidate_uses_bound_audit_turn_and_survives_restart_to_completion() {
    qualify_completion_lifecycle(None);
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AuditRecoveryCheckpoint {
    ReobservedCatalog,
    Dispatched,
    Completed,
    GeneratedRepair,
    GeneratedAbort,
    InvalidOutput,
    OutputLimit,
    Generation,
    SlicedClean,
    SlicedRepair,
    SlicedLarge,
    SlicedMaxBudget,
}

#[test]
fn cumulative_sliced_audit_covers_changed_and_deleted_sources_across_restart() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::SlicedClean));
}

#[test]
fn cumulative_sliced_audit_clamps_max_budget_without_losing_frozen_controls() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::SlicedMaxBudget));
}

#[test]
fn cumulative_sliced_audit_rejects_false_reconciliation_and_returns_to_repair() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::SlicedRepair));
}

#[test]
#[ignore = "explicit CPU-only large-source sliced-audit restart stress; run separately from the fast development suite"]
fn cumulative_sliced_audit_covers_source_larger_than_direct_packet_limit() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::SlicedLarge));
}

#[test]
fn cumulative_audit_generation_turns_are_atomic_and_restart_bound() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::Generation));
}

#[test]
fn cumulative_generated_audit_finding_returns_to_durable_repair() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::GeneratedRepair));
}

#[test]
fn cumulative_generated_audit_abort_cannot_complete_the_task() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::GeneratedAbort));
}

#[test]
fn cumulative_generated_audit_rejects_invented_disposition_fields() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::InvalidOutput));
}

#[test]
fn cumulative_generated_audit_rejects_truncated_completion_claims() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::OutputLimit));
}

#[test]
fn cumulative_native_audit_recovers_after_catalog_health_reobservation() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::ReobservedCatalog));
}

#[test]
fn cumulative_native_audit_recovers_after_dispatch_without_a_second_turn() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::Dispatched));
}

#[test]
fn cumulative_native_audit_recovers_completed_turn_before_typed_settlement() {
    qualify_completion_lifecycle(Some(AuditRecoveryCheckpoint::Completed));
}

#[allow(clippy::too_many_lines)]
fn qualify_completion_lifecycle(recovery: Option<AuditRecoveryCheckpoint>) {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let source = parent.path().join("owner-project");
    fs::create_dir(&source).expect("owner project");
    fs::create_dir(source.join("src")).expect("source directory");
    fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("owner source");
    let sliced_case = matches!(
        recovery,
        Some(
            AuditRecoveryCheckpoint::SlicedClean
                | AuditRecoveryCheckpoint::SlicedRepair
                | AuditRecoveryCheckpoint::SlicedLarge
                | AuditRecoveryCheckpoint::SlicedMaxBudget
        )
    );
    if sliced_case {
        fs::write(source.join("README.md"), "unchanged owner documentation\n").unwrap();
        fs::write(
            source.join("src/obsolete.rs"),
            "pub fn obsolete() -> u32 { 0 }\n",
        )
        .unwrap();
    }

    let config = config(state_root);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let owner_id = platform.owner_authority().owner_id;
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let task_id = TaskId::new();
    let node_id = PlanNodeId::new();
    let owner_prompt = "Change the project and accept it only after independent verification.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.to_owned(),
        success_criteria: vec!["The connected project verification passes.".to_owned()],
        constraints: vec!["Work only in the isolated candidate.".to_owned()],
        non_goals: vec!["Do not mutate the owner project before approval.".to_owned()],
        plan_reason: "Exercise the complete cumulative completion path.".to_owned(),
        nodes: vec![AgentPlanNodeProposal {
            label: "implement".to_owned(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Implement and verify the project change.".to_owned(),
            editable_scope: vec!["src".to_owned()],
            expected_artifacts: vec!["src/lib.rs".to_owned()],
            verification_keys: vec!["project-test".to_owned()],
            capability_requirements: vec!["file.read".to_owned(), "file.write".to_owned()],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec!["project.map".to_owned(), "file.read".to_owned()],
                allow_additional_tool_requests: true,
                reason: "Audit the exact candidate with connected tools.".to_owned(),
            }),
            resource_requirements: vec!["cpu".to_owned()],
        }],
    };
    let verifier_identity = Sha256Digest::hash(b"unchanged-completion-verifier-v1");
    let goal_approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("goal approval proposal");
    let goal_evidence = platform
        .retain_goal_plan_approval(&goal_approval)
        .expect("retain goal approval");
    let start_request = AgentGoalPlanStartRequest {
        conversation_id,
        initial_branch_id: BranchId::new(),
        source_message_id: MessageId::new(),
        inbox_entry_id: InboxEntryId::new(),
        task_id,
        goal_id: GoalId::new(),
        plan_id: PlanId::new(),
        disposition_id: DispositionId::new(),
        plan_event_id: EventId::new(),
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        owner_prompt: owner_prompt.to_owned(),
        proposal,
        node_bindings: AgentPlanNodeBindings {
            by_label: BTreeMap::from([("implement".to_owned(), node_id)]),
        },
        approval: goal_approval,
        approval_evidence_sha256: goal_evidence.sha256,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
    };
    let started = platform
        .start_owner_task(&start_request)
        .expect("start owner task");

    let grant_id = WorkspaceGrantId::new();
    let activation = platform
        .activate_directory(&CumulativeDirectoryActivationRequest {
            registration: WorkspaceGrantRegistration {
                grant_id,
                owner_id,
                profile_id,
                project_id,
                name: "completion fixture".to_owned(),
                root_path: source.clone(),
                registered_at: "2026-09-08T08:00:00Z".to_owned(),
            },
            conversation_id,
            catalog_installed_at: "2026-09-08T08:00:00Z".to_owned(),
            snapshot_observed_at: "2026-09-08T08:00:01Z".to_owned(),
            index_started_at: "2026-09-08T08:00:02Z".to_owned(),
            index_completed_at: "2026-09-08T08:00:03Z".to_owned(),
            attached_at: "2026-09-08T08:00:04Z".to_owned(),
        })
        .expect("activate directory");
    assert_eq!(
        activation.grant.index_state,
        WorkspaceGrantIndexState::Ready
    );
    let workspace_revision = activation
        .grant
        .index_receipt
        .as_ref()
        .expect("index receipt")
        .workspace_revision;
    let execution = platform
        .execution_approval_proposal(task_id, node_id, EventId::new(), verifier_identity, T0 + 3)
        .expect("execution approval");
    let execution_evidence = platform
        .retain_execution_approval(&execution)
        .expect("retain execution approval");
    let workbench_id = WorkbenchId::new();
    let prepared = platform
        .prepare_directory_task(&DirectoryAgentWorkflowRequest {
            workbench_id,
            candidate_id: ActionId::new(),
            task_id,
            node_id,
            grant_id,
            expected_workspace_revision: workspace_revision,
            approval: execution,
            approval_evidence_sha256: execution_evidence.sha256,
            created_at_ms: T0 + 4,
        })
        .expect("prepare workbench");
    fs::write(
        prepared.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("edit candidate");
    if sliced_case {
        fs::remove_file(prepared.receipt.workspace_path.join("src/obsolete.rs")).unwrap();
        fs::write(
            prepared.receipt.workspace_path.join("src/extra.rs"),
            "pub fn extra() -> u32 { 7 }\n",
        )
        .unwrap();
        if recovery == Some(AuditRecoveryCheckpoint::SlicedLarge) {
            for index in 0..34 {
                fs::write(
                    prepared
                        .receipt
                        .workspace_path
                        .join(format!("src/large_{index}.rs")),
                    format!(
                        "pub fn large_{index}() -> u32 {{\n/*{}*/\n7\n}}\n",
                        "retained source ".repeat(1_100)
                    ),
                )
                .unwrap();
            }
        }
    }
    let checkpoint = platform
        .checkpoint_directory_task(workbench_id, "freeze audit input revision", T0 + 5)
        .expect("checkpoint candidate");
    if recovery == Some(AuditRecoveryCheckpoint::ReobservedCatalog) {
        let material = platform
            .retain_directory_checkpoint_material(workbench_id, &checkpoint)
            .expect("retain exact source before staging the audit request");
        platform.evidence().verify(material).unwrap();
        for file in &checkpoint.snapshot.files {
            platform
                .evidence()
                .read_verified(file.content_sha256, file.size_bytes, 1024 * 1024)
                .unwrap();
        }
        let path = prepared.receipt.workspace_path.join("src/lib.rs");
        let original = fs::read(&path).unwrap();
        fs::write(&path, b"changed after the source checkpoint").unwrap();
        let changed = platform.retain_directory_checkpoint_material(workbench_id, &checkpoint);
        fs::write(&path, original).unwrap();
        assert!(
            changed.is_err(),
            "A source digest must not attest later file contents."
        );
        assert_eq!(
            platform
                .retain_directory_checkpoint_material(workbench_id, &checkpoint)
                .unwrap(),
            material
        );
    }
    platform
        .resume_directory_task(workbench_id, T0 + 6)
        .expect("resume frozen revision");

    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-completion-auditor".to_owned(),
            executable_sha256: Sha256Digest::hash(b"cumulative-completion-auditor"),
            host_boot_sha256: Sha256Digest::hash(b"completion-test-boot"),
            registered_at_ms: T0 + 6,
        })
        .expect("register audit worker");
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: WorkerLeaseId::new(),
            worker_id,
            task_id,
            lane: WorkerLane::Background,
            plan_id: started.start.plan.plan_id,
            plan_revision: started.start.plan.revision,
            plan_integrity_sha256: started.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 7,
            expires_at_ms: T0 + 120_000,
            hard_deadline_at_ms: T0 + 240_000,
            reconciliation: Vec::new(),
        })
        .expect("claim audit lease");

    let completion_candidate_id = CompletionCandidateId::new();
    let continuation = "Audit the exact frozen candidate once; report a typed result.";
    let continuation_evidence = platform
        .evidence()
        .put_bytes(continuation.as_bytes())
        .expect("retain audit continuation");
    let context_request = CumulativeBackgroundContextRequest {
        task_id,
        node_id,
        continuation: continuation.to_owned(),
        continuation_evidence_sha256: continuation_evidence.sha256,
        observed_utc_ms: T0 + 8,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            "frozen-completion-candidate",
            ContextItemClass::CurrentEvidence,
            format!(
                "nym:completion_candidate={} workbench={} revision={}",
                completion_candidate_id,
                workbench_id,
                checkpoint.snapshot.candidate_revision_sha256
            ),
            vec![format!("evidence:{}", checkpoint.evidence_sha256)],
        )],
    };
    let catalog = complete_catalog(T0 + 8);
    let model_identity = ModelIdentity {
        model: "qualified-local-auditor-fixture".into(),
        model_revision: "r1".into(),
        artifact_sha256: Sha256Digest::hash(b"completion-auditor-artifact"),
        quantization: "fixture".into(),
        runtime: "fixture-runtime".into(),
        runtime_revision: "r1".into(),
        hardware_profile: "cpu-only-test".into(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    };
    let mut settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: model_identity.clone(),
        selected_tools: if recovery.is_some() {
            Vec::new()
        } else {
            vec![ToolName::parse("project.map").unwrap()]
        },
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: T0 + 11,
        must_start_by_ms: T0 + 60_000,
        maximum_runtime_ms: 30_000,
    };
    let queue_identity = CumulativeModelTurnQueueIdentity {
        request_id: MessageId::new(),
        turn_id: ModelTurnId::new(),
        queued_event_id: EventId::new(),
    };
    if sliced_case {
        let output_tokens = if recovery == Some(AuditRecoveryCheckpoint::SlicedMaxBudget) {
            settings.reasoning_effort = ReasoningEffort::Max;
            settings.max_reasoning_tokens = Some(19_456);
            20_480
        } else {
            2_048
        };
        sliced::qualify(
            platform,
            &config,
            workbench_id,
            &checkpoint,
            &context_request,
            &settings,
            output_tokens,
            recovery == Some(AuditRecoveryCheckpoint::SlicedRepair),
        );
        return;
    }
    let staged = platform
        .stage_background_completion_audit_turn(
            &context_request,
            &settings,
            queue_identity,
            &catalog,
            count_messages,
        )
        .expect("stage exact cumulative audit input");
    assert!(staged.preparation.binding.conversation.is_none());
    let staged_replay = platform
        .stage_background_completion_audit_turn(
            &context_request,
            &settings,
            queue_identity,
            &catalog,
            count_messages,
        )
        .expect("reproduce staged input");
    assert_eq!(staged_replay, staged);
    assert_eq!(
        platform
            .verify()
            .expect("staging changes no scheduler state")
            .memory_logical_integrity
            .model_turn_bindings,
        0
    );

    let retain = |platform: &CumulativePlatform, label: &str| {
        platform
            .evidence()
            .put_bytes(label.as_bytes())
            .expect("retain completion input")
            .sha256
    };
    let submission = platform
        .submit_directory_task(
            workbench_id,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id,
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: retain(&platform, "frozen requirements"),
                artifact_diff_sha256: retain(&platform, "frozen artifact diff"),
                unresolved_observations_sha256: retain(&platform, "frozen unresolved observations"),
                deterministic_checks_sha256: retain(&platform, "frozen deterministic checks"),
                audit_packet_sha256: staged.preparation.binding.model_request_sha256,
                repair_problem_id: None,
                repair_attempt_id: None,
                submitted_at_ms: T0 + 9,
            },
        )
        .expect("submit exact candidate");
    assert_eq!(
        submission.candidate.candidate_revision_sha256,
        checkpoint.snapshot.candidate_revision_sha256
    );

    let check_evidence = retain(&platform, "connected project test passed");
    let qualification = platform
        .settle_directory_task_qualification(
            workbench_id,
            &AgentWorkflowQualificationRequest {
                completion_candidate_id,
                proposal: ProjectValidationProposal {
                    checks: vec![
                        ProposedValidationCheck {
                            label: "connected-project-test".to_owned(),
                            kind: ValidationCheckKind::Integration,
                            authorized_check_key: "project-test".to_owned(),
                            covers_requirements: vec![
                                "success-criterion-1".to_owned(),
                                "expected-artifact-1".to_owned(),
                            ],
                            exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
                        },
                        ProposedValidationCheck {
                            label: "unchanged-final-verifier".to_owned(),
                            kind: ValidationCheckKind::FinalVerifier,
                            authorized_check_key: "project-test".to_owned(),
                            covers_requirements: vec![
                                "success-criterion-1".to_owned(),
                                "expected-artifact-1".to_owned(),
                            ],
                            exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
                        },
                    ],
                    final_verifier_key: "project-test".to_owned(),
                    rationale: "Run the connected check before independent verification."
                        .to_owned(),
                },
                results: vec![AgentValidationCheckResult {
                    check_label: "connected-project-test".to_owned(),
                    authorized_check_key: "project-test".to_owned(),
                    passed: true,
                    evidence_sha256: check_evidence,
                    observed_at_ms: T0 + 10,
                }],
                return_to_work_event_id: EventId::new(),
                settled_at_ms: T0 + 10,
            },
        )
        .expect("qualify candidate");
    assert!(qualification.passed);
    assert_eq!(qualification.status, WorkbenchStatus::Auditing);

    let audit_id = CompletionAuditId::new();
    let bound_audit = BoundCompletionAuditPreparation {
        completion: CompletionAuditPreparation {
            candidate: submission.candidate.clone(),
            turn: staged.preparation.turn.clone(),
            request: CompletionAuditRequestDraft {
                audit_id,
                candidate_id: completion_candidate_id,
                model_turn_id: queue_identity.turn_id,
                model_identity_sha256: staged.preparation.binding.model_identity_sha256,
                runtime_identity_sha256: Sha256Digest::hash(b"audit-runtime-v1"),
                request_sha256: staged.preparation.binding.model_request_sha256,
                requested_at_ms: T0 + 11,
            },
        },
        input_binding: staged.preparation.binding.clone(),
    };
    let mut exposed_audit = bound_audit.clone();
    let active = platform
        .memory()
        .active_goal_plan(submission.candidate.task_id)
        .unwrap();
    let source = platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    exposed_audit.input_binding.conversation =
        Some(local_ai_memory::ModelTurnConversationBinding {
            conversation_id: source.conversation_id,
            branch_id: source.branch_id,
            source_message_id: source.message_id,
        });
    assert!(
        platform
            .prepare_directory_task_completion_audit(workbench_id, &exposed_audit, &catalog)
            .is_err()
    );
    let mut invalid_atomic_input = bound_audit.clone();
    invalid_atomic_input.input_binding.intent_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert!(
        platform
            .prepare_directory_task_completion_audit(workbench_id, &invalid_atomic_input, &catalog,)
            .is_err()
    );
    let rollback_health = platform
        .verify()
        .expect("invalid atomic input rolls back candidate and turn");
    assert_eq!(
        rollback_health.memory_logical_integrity.model_turn_bindings,
        0
    );
    assert_eq!(
        rollback_health
            .memory_logical_integrity
            .completion_candidates,
        0
    );
    assert_eq!(
        rollback_health
            .memory_logical_integrity
            .completion_audit_requests,
        0
    );
    let mut wrong_catalog_binding = bound_audit.clone();
    wrong_catalog_binding.input_binding.catalog_integrity_sha256 =
        Sha256Digest::hash(b"wrong-catalog");
    assert!(matches!(
        platform.prepare_directory_task_completion_audit(
            workbench_id,
            &wrong_catalog_binding,
            &catalog,
        ),
        Err(CumulativePlatformError::StaleCumulativeCatalog)
    ));
    let rejected_health = platform.verify().expect("rejected binding is atomic");
    assert_eq!(
        rejected_health.memory_logical_integrity.model_turn_bindings,
        0
    );
    assert_eq!(
        rejected_health
            .memory_logical_integrity
            .completion_candidates,
        0
    );
    assert_eq!(
        rejected_health
            .memory_logical_integrity
            .completion_audit_requests,
        0
    );
    let audit = platform
        .prepare_directory_task_completion_audit(workbench_id, &bound_audit, &catalog)
        .expect("atomically bind candidate, input, turn, and audit");
    assert_eq!(
        audit.turn.binding.idempotency_key,
        staged.preparation.binding.idempotency_key
    );
    assert_eq!(
        audit.turn.binding.turn_id,
        staged.preparation.binding.turn_id
    );
    assert_eq!(
        audit.turn.binding.catalog_integrity_sha256,
        staged.preparation.binding.catalog_integrity_sha256
    );
    assert_eq!(audit.request.audit_id, audit_id);
    if recovery == Some(AuditRecoveryCheckpoint::Generation) {
        generation::reject_unfinished_predecessor(
            &mut platform,
            workbench_id,
            &audit,
            &context_request,
            &settings,
        );
    }
    if recovery == Some(AuditRecoveryCheckpoint::ReobservedCatalog) {
        drop(platform);
        platform = CumulativePlatform::open(&config, T0 + 11).expect("restart queued audit");
        let fresh = complete_catalog(T0 + 11);
        assert_ne!(catalog.receipt(), fresh.receipt());
        assert_recovered_native_audit(&platform, &staged, &audit, &fresh, &model_identity);
        assert_recovery_rejects_changed_audit(&platform, &staged, &audit, &fresh, &model_identity);
    } else if recovery.is_none() {
        assert!(
            platform
                .recover_completion_audit_model_turn(&staged, &audit, &catalog, &model_identity)
                .is_err(),
            "An audit exposing a tool cannot enter the tool-free local audit runner."
        );
    }
    assert_eq!(
        platform
            .verify()
            .expect("verify bound audit")
            .memory_logical_integrity
            .model_turn_bindings,
        1
    );

    let readiness = retain(&platform, "local audit runtime ready");
    let dispatch = CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queue_identity.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness,
        occurred_at_ms: T0 + 12,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: model_identity.clone(),
        calls: 0,
    };
    let admitted = platform
        .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
        .expect("admit bound audit turn");
    assert_eq!(adapter.calls, 1);
    if recovery == Some(AuditRecoveryCheckpoint::Dispatched) {
        drop(platform);
        platform = CumulativePlatform::open(&config, T0 + 12).expect("restart dispatched audit");
        assert_recovered_native_audit(&platform, &staged, &audit, &catalog, &model_identity);
        let replay = platform
            .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
            .expect("recover the same admitted execution");
        assert_eq!(replay.binding, admitted.binding);
        assert_eq!(adapter.calls, 1);
        assert_eq!(replay.head.status, ModelTurnStatus::Running);
    }
    let response =
        ModelResponse {
            request_id: staged.model_request.request_id,
            model: model_identity.clone(),
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(match recovery {
                None => "no_issue_found".into(),
                Some(AuditRecoveryCheckpoint::GeneratedRepair) => serde_json::json!({
                    "disposition":"repair_required","affected_requirement":"project-test",
                    "evidence":{"path":"src/lib.rs","finding":"the required behavior is missing"},
                    "proposed_repair":"Implement and test the missing behavior."
                }).to_string(),
                Some(AuditRecoveryCheckpoint::GeneratedAbort) => serde_json::json!({
                    "disposition":"abort","reason":"The candidate cannot be reviewed."
                }).to_string(),
                Some(AuditRecoveryCheckpoint::InvalidOutput) => serde_json::json!({
                    "disposition":"no_issue_found","invented_verifier_pass":true
                }).to_string(),
                _ => "{\"disposition\":\"no_issue_found\"}".into(),
            })],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            usage: TokenUsage {
                input_tokens: u64::from(staged.compiled_context.exact_input_tokens),
                output_tokens: 3,
            },
            finish_reason: if recovery == Some(AuditRecoveryCheckpoint::OutputLimit) {
                FinishReason::OutputLimit
            } else {
                FinishReason::Stop
            },
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        };
    let response_sha256 = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).expect("encode audit response"))
        .expect("retain audit response")
        .sha256;
    let cleanup_sha256 = retain(&platform, "audit runtime stopped cleanly");
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: admitted.binding.execution_id,
            turn_id: queue_identity.turn_id,
            request_id: queue_identity.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: cleanup_sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: T0 + 13,
        })
        .expect("retain audit terminal result");
    let scheduler_settlement = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: admitted.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 13,
            rationale: "typed audit response retained after clean runtime teardown".to_owned(),
        })
        .expect("settle audit model turn");
    assert_eq!(scheduler_settlement.head.status, ModelTurnStatus::Completed);
    if recovery == Some(AuditRecoveryCheckpoint::Generation) {
        generation::qualify(
            platform,
            &config,
            workbench_id,
            &prepared.receipt.workspace_path,
            &audit,
            &context_request,
            &settings,
            readiness,
            &staged,
        );
        return;
    }
    if recovery == Some(AuditRecoveryCheckpoint::Completed) {
        drop(platform);
        platform = CumulativePlatform::open(&config, T0 + 13).expect("restart completed audit");
        assert_recovered_native_audit(&platform, &staged, &audit, &catalog, &model_identity);
        let replay = platform
            .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
            .expect("completed audit keeps its original execution");
        assert_eq!(replay.binding, admitted.binding);
        assert_eq!(adapter.calls, 1);
        assert_eq!(replay.head.status, ModelTurnStatus::Completed);
        assert_eq!(
            platform
                .memory()
                .model_turn_terminal_result(admitted.binding.execution_id, platform.evidence())
                .unwrap()
                .unwrap()
                .response_evidence_sha256,
            Some(response_sha256)
        );
    }

    if matches!(
        recovery,
        Some(AuditRecoveryCheckpoint::InvalidOutput | AuditRecoveryCheckpoint::OutputLimit)
    ) {
        for _ in 0..2 {
            assert!(matches!(
                platform.apply_generated_directory_completion_audit(workbench_id, &audit),
                Err(CumulativePlatformError::InvalidCompletionAuditResponse(_))
            ));
            let health = platform.verify().unwrap();
            assert_eq!(health.memory_logical_integrity.completion_audit_results, 0);
            assert_eq!(health.memory_logical_integrity.completion_verifications, 0);
            assert_eq!(health.memory_logical_integrity.model_turn_bindings, 1);
            drop(platform);
            platform = CumulativePlatform::open(&config, T0 + 14).unwrap();
        }
        return;
    }
    if matches!(
        recovery,
        Some(AuditRecoveryCheckpoint::GeneratedRepair | AuditRecoveryCheckpoint::GeneratedAbort)
    ) {
        let application = platform
            .apply_generated_directory_completion_audit(workbench_id, &audit)
            .unwrap();
        assert_eq!(application.response_evidence_sha256, response_sha256);
        assert_eq!(
            application.settlement.status,
            if recovery == Some(AuditRecoveryCheckpoint::GeneratedRepair) {
                WorkbenchStatus::Working
            } else {
                WorkbenchStatus::Rejected
            }
        );
        if let Some(id) = application.settlement.result.repair_problem_id {
            assert_eq!(
                platform.memory().repair_problem_head(id).unwrap().state,
                RepairProblemState::Open
            );
        }
        drop(platform);
        platform = CumulativePlatform::open(&config, T0 + 14).unwrap();
        assert_eq!(
            platform
                .apply_generated_directory_completion_audit(workbench_id, &audit)
                .unwrap(),
            application
        );
        let health = platform.verify().unwrap();
        assert_eq!(health.memory_logical_integrity.completion_audit_results, 1);
        assert_eq!(health.memory_logical_integrity.completion_verifications, 0);
        return;
    }

    let audit_result_sha256 = retain(&platform, "typed no-issue completion audit");
    let mut audit_settlement = AgentWorkflowAuditSettlementRequest {
        settlement: CompletionAuditSettlement {
            audit_id,
            candidate_id: completion_candidate_id,
            disposition: CompletionAuditDisposition::NoIssueFound,
            result_sha256: audit_result_sha256,
            repair_problem: None,
            settled_at_ms: T0 + 14,
        },
        transition_event_id: EventId::new(),
    };
    let settled_audit = if recovery.is_some() {
        let application = platform
            .apply_generated_directory_completion_audit(workbench_id, &audit)
            .expect("apply the exact retained native audit opinion");
        assert_eq!(application.response_evidence_sha256, response_sha256);
        audit_settlement.settlement.result_sha256 = application.settlement.result.result_sha256;
        audit_settlement.settlement.settled_at_ms = application.settlement.result.settled_at_ms;
        audit_settlement.transition_event_id = EventId::from_uuid(audit.request.audit_id.as_uuid());
        assert_eq!(
            platform
                .apply_generated_directory_completion_audit(workbench_id, &audit)
                .unwrap(),
            application
        );
        application.settlement
    } else {
        platform
            .settle_directory_task_completion_audit(workbench_id, &audit_settlement)
            .expect("settle typed completion audit")
    };
    assert_eq!(settled_audit.status, WorkbenchStatus::Verifying);
    drop(platform);

    let mut platform = CumulativePlatform::open(&config, T0 + 14)
        .expect("restart between audit settlement and independent verification");
    assert_eq!(
        platform
            .settle_directory_task_completion_audit(workbench_id, &audit_settlement)
            .expect("replay audit settlement after restart"),
        settled_audit
    );

    let verifier_check = retain(&platform, "unchanged verifier project check");
    let verifier_artifact = retain(&platform, "unchanged verifier artifact check");
    let summary_sha256 = retain(&platform, "unchanged verifier summary");
    let verification_evidence_sha256 = retain(&platform, "complete verifier record");
    let verification_request = AgentWorkflowVerificationRequest {
        verification: CompletionVerificationDraft {
            verification_id: CompletionVerificationId::new(),
            candidate_id: completion_candidate_id,
            audit_id,
            verifier_identity_sha256: verifier_identity,
            passed: true,
            evidence: vec![
                PlanVerificationEvidence {
                    evidence_id: "project-test-evidence".to_owned(),
                    verification_key: Some("project-test".to_owned()),
                    artifact_path: None,
                    sha256: verifier_check,
                    workspace_revision: submission.candidate.workspace_revision.clone(),
                    observed_at_ms: T0 + 15,
                    passed: true,
                },
                PlanVerificationEvidence {
                    evidence_id: "src-lib-artifact-evidence".to_owned(),
                    verification_key: None,
                    artifact_path: Some("src/lib.rs".to_owned()),
                    sha256: verifier_artifact,
                    workspace_revision: submission.candidate.workspace_revision.clone(),
                    observed_at_ms: T0 + 15,
                    passed: true,
                },
            ],
            summary_sha256,
            verification_evidence_sha256,
            repair_problem: None,
            verified_at_ms: T0 + 15,
        },
        transition_event_id: EventId::new(),
    };
    let verified = platform
        .settle_directory_task_verification(workbench_id, &verification_request)
        .expect("settle independent verification");
    assert_eq!(verified.status, WorkbenchStatus::AwaitingOwnerPromotion);
    drop(platform);

    let mut restarted =
        CumulativePlatform::open(&config, T0 + 20).expect("restart cumulative platform");
    assert_eq!(
        restarted
            .settle_directory_task_verification(workbench_id, &verification_request)
            .expect("replay verifier settlement after restart"),
        verified
    );
    let health = restarted.verify().expect("verify completed platform");
    assert_eq!(health.memory_logical_integrity.model_turn_bindings, 1);
    assert_eq!(
        health.memory_logical_integrity.model_turn_dispatch_bindings,
        1
    );
    assert_eq!(
        health.memory_logical_integrity.model_turn_terminal_results,
        1
    );
    assert_eq!(health.memory_logical_integrity.completion_candidates, 1);
    assert_eq!(health.memory_logical_integrity.completion_audit_requests, 1);
    assert_eq!(health.memory_logical_integrity.completion_audit_results, 1);
    assert_eq!(health.memory_logical_integrity.completion_verifications, 1);
}

fn assert_recovered_native_audit(
    platform: &CumulativePlatform,
    staged: &CumulativeStagedCompletionAuditTurn,
    audit: &BoundCompletionAuditPreparationReceipt,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) {
    let head = platform
        .memory()
        .model_turn_head(audit.turn.binding.turn_id)
        .unwrap();
    let permit = platform.memory().model_permit_head().unwrap();
    let recovered = platform
        .recover_completion_audit_model_turn(staged, audit, catalog, model)
        .expect("Recovery must use immutable audit identity and the current scheduler head.");
    assert_eq!(recovered.turn.binding, audit.turn.binding);
    assert_eq!(recovered.turn.request, audit.turn.request);
    assert_eq!(recovered.turn.head, head);
    assert_eq!(recovered.model_request, staged.model_request);
    assert_eq!(recovered.compiled_context, staged.compiled_context);
    assert_eq!(
        platform
            .recover_completion_audit_model_turn(staged, audit, catalog, model)
            .unwrap(),
        recovered
    );
    assert_eq!(platform.memory().model_permit_head().unwrap(), permit);
    let health = platform.verify().unwrap();
    assert_eq!(health.memory_logical_integrity.model_turn_bindings, 1);
    assert_eq!(health.memory_logical_integrity.completion_audit_requests, 1);
    assert_eq!(health.memory_logical_integrity.completion_audit_results, 0);
}

fn assert_recovery_rejects_changed_audit(
    platform: &CumulativePlatform,
    staged: &CumulativeStagedCompletionAuditTurn,
    audit: &BoundCompletionAuditPreparationReceipt,
    catalog: &CumulativeToolCatalog,
    model: &ModelIdentity,
) {
    let mut changed_model = model.clone();
    changed_model.artifact_sha256 = Sha256Digest::hash(b"another audit model artifact");
    assert!(
        platform
            .recover_completion_audit_model_turn(staged, audit, catalog, &changed_model)
            .is_err()
    );
    let mut changed = audit.clone();
    changed.candidate.candidate_revision_sha256 = Sha256Digest::hash(b"another candidate");
    assert!(
        platform
            .recover_completion_audit_model_turn(staged, &changed, catalog, model)
            .is_err()
    );
    let mut changed = audit.clone();
    changed.turn.request.maximum_runtime_ms += 1;
    assert!(
        platform
            .recover_completion_audit_model_turn(staged, &changed, catalog, model)
            .is_err()
    );
    let mut changed = staged.clone();
    changed.model_request.reasoning_effort = ReasoningEffort::High;
    assert!(
        platform
            .recover_completion_audit_model_turn(&changed, audit, catalog, model)
            .is_err()
    );
    let path = platform
        .evidence()
        .object_path(audit.turn.binding.model_request_sha256);
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"{}").unwrap();
    let damaged = platform.recover_completion_audit_model_turn(staged, audit, catalog, model);
    fs::write(&path, original).unwrap();
    assert!(
        damaged.is_err(),
        "Evidence damage must not become a regenerated audit request."
    );
    assert_recovered_native_audit(platform, staged, audit, catalog, model);
}

struct CompletionRepairLoadFixture {
    config: PlatformConfig,
    workspace_path: PathBuf,
    conversation_id: ConversationId,
    task_id: TaskId,
    goal_id: GoalId,
    node_id: PlanNodeId,
    workbench_id: WorkbenchId,
    verifier_identity: Sha256Digest,
    model_identity: ModelIdentity,
    catalog: CumulativeToolCatalog,
    continuation: String,
    continuation_sha256: Sha256Digest,
}

struct StagedCompletionRound {
    staged: CumulativeStagedCompletionAuditTurn,
    settings: CumulativeModelTurnSettings,
    queue_identity: CumulativeModelTurnQueueIdentity,
    audit_id: CompletionAuditId,
}

struct SettledCompletionRound {
    submission: AgentWorkflowSubmissionReceipt,
    audit_id: CompletionAuditId,
    staged_round: StagedCompletionRound,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CompletionRepairScheduleEntry {
    sequence: usize,
    round: usize,
    operation: String,
    occurred_at_ms: i64,
    candidate_revision_sha256: Option<Sha256Digest>,
}

fn push_completion_schedule(
    schedule: &mut Vec<CompletionRepairScheduleEntry>,
    round: usize,
    operation: &str,
    occurred_at_ms: i64,
    candidate_revision_sha256: Option<Sha256Digest>,
) {
    schedule.push(CompletionRepairScheduleEntry {
        sequence: schedule.len(),
        round,
        operation: operation.to_owned(),
        occurred_at_ms,
        candidate_revision_sha256,
    });
}

#[allow(clippy::too_many_lines)]
fn prepare_completion_repair_load(
    parent: &Path,
) -> (CumulativePlatform, CompletionRepairLoadFixture) {
    let state_root = parent.join("state");
    let source = parent.join("owner-project");
    fs::create_dir(&source).expect("owner project");
    fs::create_dir(source.join("src")).expect("source directory");
    fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("owner source");
    let config = config(state_root);
    let mut platform =
        CumulativePlatform::open(&config, T0).expect("open completion repair platform");
    let owner_id = platform.owner_authority().owner_id;
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let task_id = TaskId::new();
    let goal_id = GoalId::new();
    let node_id = PlanNodeId::new();
    let owner_prompt =
        "Repair the project persistently and complete only after unchanged verification.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.to_owned(),
        success_criteria: vec!["The connected project verification passes.".to_owned()],
        constraints: vec!["Work only in the isolated candidate.".to_owned()],
        non_goals: vec!["Do not stop after an arbitrary repair count.".to_owned()],
        plan_reason: "Stress cumulative completion and persistent repair.".to_owned(),
        nodes: vec![AgentPlanNodeProposal {
            label: "implement".to_owned(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Repair, requalify, audit, and verify the project.".to_owned(),
            editable_scope: vec!["src".to_owned()],
            expected_artifacts: vec!["src/lib.rs".to_owned()],
            verification_keys: vec!["project-test".to_owned()],
            capability_requirements: vec!["file.read".to_owned(), "file.write".to_owned()],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec!["project.map".to_owned(), "file.read".to_owned()],
                allow_additional_tool_requests: true,
                reason: "Keep the full admitted catalog available during repair.".to_owned(),
            }),
            resource_requirements: vec!["cpu".to_owned()],
        }],
    };
    let verifier_identity = Sha256Digest::hash(b"persistent-repair-verifier-v1");
    let goal_approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("completion repair goal approval");
    let approval_evidence = platform
        .retain_goal_plan_approval(&goal_approval)
        .expect("retain completion repair approval");
    let started = platform
        .start_owner_task(&AgentGoalPlanStartRequest {
            conversation_id,
            initial_branch_id: BranchId::new(),
            source_message_id: MessageId::new(),
            inbox_entry_id: InboxEntryId::new(),
            task_id,
            goal_id,
            plan_id: PlanId::new(),
            disposition_id: DispositionId::new(),
            plan_event_id: EventId::new(),
            profile_id: Some(profile_id),
            project_id: Some(project_id),
            owner_prompt: owner_prompt.to_owned(),
            proposal,
            node_bindings: AgentPlanNodeBindings {
                by_label: BTreeMap::from([("implement".to_owned(), node_id)]),
            },
            approval: goal_approval,
            approval_evidence_sha256: approval_evidence.sha256,
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 1,
        })
        .expect("start completion repair task");

    let grant_id = WorkspaceGrantId::new();
    let activation = platform
        .activate_directory(&CumulativeDirectoryActivationRequest {
            registration: WorkspaceGrantRegistration {
                grant_id,
                owner_id,
                profile_id,
                project_id,
                name: "completion repair fixture".to_owned(),
                root_path: source,
                registered_at: "2026-09-08T12:00:00Z".to_owned(),
            },
            conversation_id,
            catalog_installed_at: "2026-09-08T12:00:00Z".to_owned(),
            snapshot_observed_at: "2026-09-08T12:00:01Z".to_owned(),
            index_started_at: "2026-09-08T12:00:02Z".to_owned(),
            index_completed_at: "2026-09-08T12:00:03Z".to_owned(),
            attached_at: "2026-09-08T12:00:04Z".to_owned(),
        })
        .expect("activate completion repair directory");
    let workspace_revision = activation
        .grant
        .index_receipt
        .as_ref()
        .expect("completion repair index receipt")
        .workspace_revision;
    let execution = platform
        .execution_approval_proposal(task_id, node_id, EventId::new(), verifier_identity, T0 + 3)
        .expect("completion repair execution approval");
    let execution_evidence = platform
        .retain_execution_approval(&execution)
        .expect("retain completion repair execution approval");
    let workbench_id = WorkbenchId::new();
    let prepared = platform
        .prepare_directory_task(&DirectoryAgentWorkflowRequest {
            workbench_id,
            candidate_id: ActionId::new(),
            task_id,
            node_id,
            grant_id,
            expected_workspace_revision: workspace_revision,
            approval: execution,
            approval_evidence_sha256: execution_evidence.sha256,
            created_at_ms: T0 + 4,
        })
        .expect("prepare completion repair workbench");

    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "completion-repair-load-controller".to_owned(),
            executable_sha256: Sha256Digest::hash(b"completion-repair-load-controller-v1"),
            host_boot_sha256: Sha256Digest::hash(b"completion-repair-load-host-v1"),
            registered_at_ms: T0 + 5,
        })
        .expect("register completion repair worker");
    for (lane, at_ms) in [
        (WorkerLane::Background, T0 + 6),
        (WorkerLane::Foreground, T0 + 7),
    ] {
        platform
            .claim_worker_lease(&WorkerLeaseClaim {
                event_id: EventId::new(),
                expiry_event_id: None,
                lease_id: WorkerLeaseId::new(),
                worker_id,
                task_id,
                lane,
                plan_id: started.start.plan.plan_id,
                plan_revision: started.start.plan.revision,
                plan_integrity_sha256: started.start.plan.integrity_sha256,
                expected_generation: 0,
                claimed_at_ms: at_ms,
                expires_at_ms: T0 + 1_800_000,
                hard_deadline_at_ms: T0 + 20_000_000,
                reconciliation: Vec::new(),
            })
            .expect("claim completion repair worker lane");
    }
    let continuation =
        "Continue the same approved assignment until the unchanged verifier passes.".to_owned();
    let continuation_sha256 = platform
        .evidence()
        .put_bytes(continuation.as_bytes())
        .expect("retain completion repair continuation")
        .sha256;
    let model_identity = ModelIdentity {
        model: "qualified-local-repair-auditor-fixture".to_owned(),
        model_revision: "r1".to_owned(),
        artifact_sha256: Sha256Digest::hash(b"completion-repair-auditor-artifact"),
        quantization: "fixture".to_owned(),
        runtime: "fixture-runtime".to_owned(),
        runtime_revision: "r1".to_owned(),
        hardware_profile: "cpu-only-test".to_owned(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    };
    let catalog = complete_catalog(T0 + 8);
    (
        platform,
        CompletionRepairLoadFixture {
            config,
            workspace_path: prepared.receipt.workspace_path,
            conversation_id,
            task_id,
            goal_id,
            node_id,
            workbench_id,
            verifier_identity,
            model_identity,
            catalog,
            continuation,
            continuation_sha256,
        },
    )
}

fn retain_completion_label(platform: &CumulativePlatform, label: &str) -> Sha256Digest {
    platform
        .evidence()
        .put_bytes(label.as_bytes())
        .expect("retain completion repair evidence")
        .sha256
}

fn completion_model_settings(
    fixture: &CompletionRepairLoadFixture,
    tool_ordinal: usize,
    queued_at_ms: i64,
) -> CumulativeModelTurnSettings {
    CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: fixture.model_identity.clone(),
        selected_tools: vec![
            fixture.catalog.receipt().tools[tool_ordinal % fixture.catalog.receipt().tools.len()]
                .clone(),
        ],
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: Some(128),
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms,
        must_start_by_ms: queued_at_ms + 60_000,
        maximum_runtime_ms: 30_000,
    }
}

fn settle_completion_fixture_turn(
    platform: &mut CumulativePlatform,
    queued: &CumulativeQueuedModelTurnReceipt,
    settings: &CumulativeModelTurnSettings,
    occurred_at_ms: i64,
    response_text: &str,
) {
    let readiness_sha256 = retain_completion_label(
        platform,
        &format!(
            "CPU-only exact preflight ready for {}",
            queued.turn.binding.turn_id
        ),
    );
    let dispatch = CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness_sha256,
        occurred_at_ms,
    };
    let mut adapter = ExactPreflightAdapter {
        identity: settings.model_identity.clone(),
        calls: 0,
    };
    let admitted = platform
        .admit_model_turn_dispatch(&dispatch, &mut adapter, &mut || false)
        .expect("admit completion repair fixture turn");
    assert_eq!(adapter.calls, 1);
    let response = ModelResponse {
        request_id: queued.model_request.request_id,
        model: settings.model_identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(response_text.to_owned())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(queued.compiled_context.exact_input_tokens),
            output_tokens: 8,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_sha256 = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).expect("serialize fixture response"))
        .expect("retain completion repair fixture response")
        .sha256;
    let cleanup_sha256 = retain_completion_label(
        platform,
        &format!(
            "CPU-only fixture has no external runtime resources for {}",
            queued.turn.binding.turn_id
        ),
    );
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: admitted.binding.execution_id,
            turn_id: admitted.binding.turn_id,
            request_id: admitted.binding.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: cleanup_sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: occurred_at_ms + 1,
        })
        .expect("retain completion repair terminal result");
    let settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: admitted.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: occurred_at_ms + 1,
            rationale: "CPU-only fixture result retained after clean teardown".to_owned(),
        })
        .expect("settle completion repair fixture turn");
    assert_eq!(settled.head.status, ModelTurnStatus::Completed);
}

fn run_completion_foreground_load(
    platform: &mut CumulativePlatform,
    fixture: &CompletionRepairLoadFixture,
    round: usize,
    at_ms: i64,
) {
    let idempotency_key = IdempotencyKey::new();
    let followup = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key,
            task_id: fixture.task_id,
            owner_prompt: format!(
                "Foreground load round {round}: report status without changing the approved goal."
            ),
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: at_ms,
            received_at_ms: at_ms + 1,
        })
        .expect("ingest completion repair foreground load");
    let settings = completion_model_settings(fixture, round * 2, at_ms + 2);
    let queued = platform
        .queue_foreground_model_turn(
            &CumulativeForegroundContextRequest {
                idempotency_key,
                expected_followup_evidence_sha256: followup.evidence_sha256,
                node_id: fixture.node_id,
                context_window_tokens: 16_384,
                reserved_output_tokens: 1_024,
                additional_items: vec![ContextItem::new(
                    format!("completion-repair-round-{round}-foreground"),
                    ContextItemClass::CurrentEvidence,
                    format!("CURRENT_EVIDENCE: persistent repair round {round} remains active"),
                    vec![format!("completion-repair:foreground:{round}")],
                )],
            },
            &settings,
            &fixture.catalog,
            count_messages,
        )
        .expect("queue completion repair foreground load");
    assert_eq!(
        queued.turn.binding.catalog_integrity_sha256,
        fixture.catalog.receipt().integrity_sha256
    );
    settle_completion_fixture_turn(
        platform,
        &queued,
        &settings,
        at_ms + 3,
        "Status reported; continue the same durable repair assignment.",
    );
    platform
        .classify_owner_followup(&OwnerFollowupClassificationRequest {
            idempotency_key,
            expected_followup_evidence_sha256: followup.evidence_sha256,
            kind: OwnerFollowupDispositionKind::AnswerOnly,
            rationale: "fixture foreground response does not revise the durable goal".to_owned(),
            classified_at_ms: at_ms + 5,
        })
        .expect("classify completion repair foreground load");
}

fn stage_completion_round(
    platform: &mut CumulativePlatform,
    fixture: &CompletionRepairLoadFixture,
    round: usize,
    at_ms: i64,
) -> StagedCompletionRound {
    let previous_owner_interaction_at_ms = platform
        .memory()
        .latest_owner_message(fixture.conversation_id)
        .expect("latest completion repair owner interaction")
        .occurred_at_ms;
    let settings = completion_model_settings(fixture, round * 2 + 1, at_ms + 3);
    let queue_identity = CumulativeModelTurnQueueIdentity {
        request_id: MessageId::new(),
        turn_id: ModelTurnId::new(),
        queued_event_id: EventId::new(),
    };
    let context = CumulativeBackgroundContextRequest {
        task_id: fixture.task_id,
        node_id: fixture.node_id,
        continuation: fixture.continuation.clone(),
        continuation_evidence_sha256: fixture.continuation_sha256,
        observed_utc_ms: at_ms,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(previous_owner_interaction_at_ms),
        context_window_tokens: 16_384,
        reserved_output_tokens: 1_024,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            format!("completion-repair-round-{round}-audit"),
            ContextItemClass::CurrentEvidence,
            format!(
                "CURRENT_EVIDENCE: audit only frozen candidate revision for repair round {round}"
            ),
            vec![format!("completion-repair:audit:{round}")],
        )],
    };
    let staged = platform
        .stage_background_completion_audit_turn(
            &context,
            &settings,
            queue_identity,
            &fixture.catalog,
            count_messages,
        )
        .expect("stage completion repair audit turn");
    assert_eq!(
        platform
            .stage_background_completion_audit_turn(
                &context,
                &settings,
                queue_identity,
                &fixture.catalog,
                count_messages,
            )
            .expect("replay completion repair audit staging"),
        staged
    );
    assert_eq!(
        staged.preparation.binding.catalog_integrity_sha256,
        fixture.catalog.receipt().integrity_sha256
    );
    StagedCompletionRound {
        staged,
        settings,
        queue_identity,
        audit_id: CompletionAuditId::new(),
    }
}

fn completion_validation_proposal() -> ProjectValidationProposal {
    ProjectValidationProposal {
        checks: vec![
            ProposedValidationCheck {
                label: "connected-project-test".to_owned(),
                kind: ValidationCheckKind::Integration,
                authorized_check_key: "project-test".to_owned(),
                covers_requirements: vec![
                    "success-criterion-1".to_owned(),
                    "expected-artifact-1".to_owned(),
                ],
                exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
            },
            ProposedValidationCheck {
                label: "unchanged-final-verifier".to_owned(),
                kind: ValidationCheckKind::FinalVerifier,
                authorized_check_key: "project-test".to_owned(),
                covers_requirements: vec![
                    "success-criterion-1".to_owned(),
                    "expected-artifact-1".to_owned(),
                ],
                exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
            },
        ],
        final_verifier_key: "project-test".to_owned(),
        rationale: "Re-run the connected check for every changed repair candidate.".to_owned(),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_completion_candidate_round(
    platform: &mut CumulativePlatform,
    fixture: &CompletionRepairLoadFixture,
    round: usize,
    repair: Option<(RepairProblemId, RepairAttemptId)>,
    disposition: CompletionAuditDisposition,
    problem: &RepairProblemDraft,
    stale_round: Option<&StagedCompletionRound>,
    base_ms: i64,
) -> SettledCompletionRound {
    fs::write(
        fixture.workspace_path.join("src/lib.rs"),
        format!("pub fn answer() -> u32 {{ {} }}\n", 100 + round),
    )
    .expect("write changed completion repair candidate");
    let staged_round = stage_completion_round(platform, fixture, round, base_ms + 6);
    let completion_candidate_id = CompletionCandidateId::new();
    let submission = platform
        .submit_directory_task(
            fixture.workbench_id,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id,
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: retain_completion_label(
                    platform,
                    &format!("completion requirements round {round}"),
                ),
                artifact_diff_sha256: retain_completion_label(
                    platform,
                    &format!("completion artifact diff round {round}"),
                ),
                unresolved_observations_sha256: retain_completion_label(
                    platform,
                    &format!("completion unresolved observations round {round}"),
                ),
                deterministic_checks_sha256: retain_completion_label(
                    platform,
                    &format!("completion deterministic checks round {round}"),
                ),
                audit_packet_sha256: staged_round.staged.preparation.binding.model_request_sha256,
                repair_problem_id: repair.map(|value| value.0),
                repair_attempt_id: repair.map(|value| value.1),
                submitted_at_ms: base_ms + 7,
            },
        )
        .expect("submit changed completion repair candidate");
    let qualification_evidence = retain_completion_label(
        platform,
        &format!("connected project qualification passed round {round}"),
    );
    let qualification = platform
        .settle_directory_task_qualification(
            fixture.workbench_id,
            &AgentWorkflowQualificationRequest {
                completion_candidate_id,
                proposal: completion_validation_proposal(),
                results: vec![AgentValidationCheckResult {
                    check_label: "connected-project-test".to_owned(),
                    authorized_check_key: "project-test".to_owned(),
                    passed: true,
                    evidence_sha256: qualification_evidence,
                    observed_at_ms: base_ms + 8,
                }],
                return_to_work_event_id: EventId::new(),
                settled_at_ms: base_ms + 8,
            },
        )
        .expect("requalify changed completion repair candidate");
    assert!(qualification.passed);
    assert_eq!(qualification.status, WorkbenchStatus::Auditing);

    if let Some(stale) = stale_round {
        let stale_preparation = BoundCompletionAuditPreparation {
            completion: CompletionAuditPreparation {
                candidate: submission.candidate.clone(),
                turn: stale.staged.preparation.turn.clone(),
                request: CompletionAuditRequestDraft {
                    audit_id: CompletionAuditId::new(),
                    candidate_id: completion_candidate_id,
                    model_turn_id: stale.queue_identity.turn_id,
                    model_identity_sha256: stale.staged.preparation.binding.model_identity_sha256,
                    runtime_identity_sha256: Sha256Digest::hash(
                        b"completion-repair-audit-runtime-v1",
                    ),
                    request_sha256: stale.staged.preparation.binding.model_request_sha256,
                    requested_at_ms: stale.staged.preparation.binding.bound_at_ms,
                },
            },
            input_binding: stale.staged.preparation.binding.clone(),
        };
        let before = platform
            .verify()
            .expect("verify before stale candidate audit attempt");
        assert!(
            platform
                .prepare_directory_task_completion_audit(
                    fixture.workbench_id,
                    &stale_preparation,
                    &fixture.catalog,
                )
                .is_err()
        );
        let after = platform
            .verify()
            .expect("stale candidate audit rejection is atomic");
        assert_eq!(
            serde_json::to_vec(&after).expect("serialize stale-audit after state"),
            serde_json::to_vec(&before).expect("serialize stale-audit before state")
        );
    }

    let preparation = BoundCompletionAuditPreparation {
        completion: CompletionAuditPreparation {
            candidate: submission.candidate.clone(),
            turn: staged_round.staged.preparation.turn.clone(),
            request: CompletionAuditRequestDraft {
                audit_id: staged_round.audit_id,
                candidate_id: completion_candidate_id,
                model_turn_id: staged_round.queue_identity.turn_id,
                model_identity_sha256: staged_round
                    .staged
                    .preparation
                    .binding
                    .model_identity_sha256,
                runtime_identity_sha256: Sha256Digest::hash(b"completion-repair-audit-runtime-v1"),
                request_sha256: staged_round.staged.preparation.binding.model_request_sha256,
                requested_at_ms: staged_round.staged.preparation.binding.bound_at_ms,
            },
        },
        input_binding: staged_round.staged.preparation.binding.clone(),
    };
    let prepared = platform
        .prepare_directory_task_completion_audit(
            fixture.workbench_id,
            &preparation,
            &fixture.catalog,
        )
        .expect("atomically bind changed candidate and its audit turn");
    let queued = CumulativeQueuedModelTurnReceipt {
        compiled_context: staged_round.staged.compiled_context.clone(),
        model_request: staged_round.staged.model_request.clone(),
        turn: prepared.turn,
    };
    settle_completion_fixture_turn(
        platform,
        &queued,
        &staged_round.settings,
        base_ms + 10,
        match disposition {
            CompletionAuditDisposition::RepairRequired => "repair_required",
            CompletionAuditDisposition::NoIssueFound => "no_issue_found",
            CompletionAuditDisposition::Abort => "abort",
        },
    );
    let audit_result_sha256 = retain_completion_label(
        platform,
        &format!("typed completion audit {disposition:?} round {round}"),
    );
    let settlement = platform
        .settle_directory_task_completion_audit(
            fixture.workbench_id,
            &AgentWorkflowAuditSettlementRequest {
                settlement: CompletionAuditSettlement {
                    audit_id: staged_round.audit_id,
                    candidate_id: completion_candidate_id,
                    disposition,
                    result_sha256: audit_result_sha256,
                    repair_problem: (disposition == CompletionAuditDisposition::RepairRequired)
                        .then(|| problem.clone()),
                    settled_at_ms: base_ms + 12,
                },
                transition_event_id: EventId::new(),
            },
        )
        .expect("settle changed candidate completion audit");
    assert_eq!(
        settlement.status,
        match disposition {
            CompletionAuditDisposition::RepairRequired => WorkbenchStatus::Working,
            CompletionAuditDisposition::NoIssueFound => WorkbenchStatus::Verifying,
            CompletionAuditDisposition::Abort => WorkbenchStatus::Rejected,
        }
    );
    SettledCompletionRound {
        submission,
        audit_id: staged_round.audit_id,
        staged_round,
    }
}

fn completion_verification_request(
    platform: &CumulativePlatform,
    fixture: &CompletionRepairLoadFixture,
    round: usize,
    settled: &SettledCompletionRound,
    at_ms: i64,
) -> AgentWorkflowVerificationRequest {
    let project_check = retain_completion_label(
        platform,
        &format!("unchanged final project check round {round}"),
    );
    let artifact_check = retain_completion_label(
        platform,
        &format!("unchanged final artifact check round {round}"),
    );
    AgentWorkflowVerificationRequest {
        verification: CompletionVerificationDraft {
            verification_id: CompletionVerificationId::new(),
            candidate_id: settled.submission.candidate.candidate_id,
            audit_id: settled.audit_id,
            verifier_identity_sha256: fixture.verifier_identity,
            passed: true,
            evidence: vec![
                PlanVerificationEvidence {
                    evidence_id: format!("project-test-evidence-round-{round}"),
                    verification_key: Some("project-test".to_owned()),
                    artifact_path: None,
                    sha256: project_check,
                    workspace_revision: settled.submission.candidate.workspace_revision.clone(),
                    observed_at_ms: at_ms,
                    passed: true,
                },
                PlanVerificationEvidence {
                    evidence_id: format!("src-lib-artifact-evidence-round-{round}"),
                    verification_key: None,
                    artifact_path: Some("src/lib.rs".to_owned()),
                    sha256: artifact_check,
                    workspace_revision: settled.submission.candidate.workspace_revision.clone(),
                    observed_at_ms: at_ms,
                    passed: true,
                },
            ],
            summary_sha256: retain_completion_label(
                platform,
                &format!("unchanged verifier summary round {round}"),
            ),
            verification_evidence_sha256: retain_completion_label(
                platform,
                &format!("unchanged verifier complete record round {round}"),
            ),
            repair_problem: None,
            verified_at_ms: at_ms,
        },
        transition_event_id: EventId::new(),
    }
}

fn completion_percentile_micros(samples: &[u128], percentile: usize) -> u128 {
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    ordered[(ordered.len() - 1) * percentile / 100]
}

fn completion_tree_bytes(path: &Path) -> u64 {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return 0;
    };
    if metadata.is_file() {
        return metadata.len();
    }
    fs::read_dir(path)
        .expect("read completion repair state tree")
        .map(|entry| completion_tree_bytes(&entry.expect("completion repair state entry").path()))
        .sum()
}

fn completion_tree_manifest_sha256(root: &Path) -> Sha256Digest {
    fn visit(root: &Path, path: &Path, entries: &mut Vec<(String, u64, Sha256Digest)>) {
        let metadata = fs::symlink_metadata(path).expect("completion manifest metadata");
        if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .expect("completion manifest relative path")
                .to_string_lossy()
                .into_owned();
            let bytes = fs::read(path).expect("read completion manifest file");
            entries.push((relative, metadata.len(), Sha256Digest::hash(&bytes)));
            return;
        }
        let mut children = fs::read_dir(path)
            .expect("read completion manifest directory")
            .map(|entry| entry.expect("completion manifest entry").path())
            .collect::<Vec<_>>();
        children.sort();
        for child in children {
            visit(root, &child, entries);
        }
    }

    let mut entries = Vec::new();
    visit(root, root, &mut entries);
    Sha256Digest::hash(
        &serde_json::to_vec(&entries).expect("serialize completion evidence manifest"),
    )
}

fn completion_peak_rss_bytes() -> u64 {
    fs::read_to_string("/proc/self/status")
        .expect("read completion repair process status")
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:").and_then(|value| {
                value
                    .split_whitespace()
                    .next()
                    .and_then(|kib| kib.parse::<u64>().ok())
                    .map(|kib| kib * 1024)
            })
        })
        .expect("VmHWM in completion repair process status")
}

#[test]
#[ignore = "explicit CPU-only fresh-state cumulative completion and persistent-repair load gate"]
#[allow(clippy::too_many_lines)]
fn completion_and_persistent_repair_survive_cumulative_load_and_restart() {
    let started = Instant::now();
    let parent = tempfile::tempdir().expect("fresh completion repair load root");
    let (mut platform, fixture) = prepare_completion_repair_load(parent.path());
    let initial_observation_sha256 = retain_completion_label(
        &platform,
        "stable normalized integration gap observed by completion reviewer",
    );
    let first_base_ms = T0 + 1_000;
    let problem = RepairProblemDraft {
        problem_id: RepairProblemId::new(),
        goal_id: fixture.goal_id,
        normalized_lineage_sha256: Sha256Digest::hash(
            b"cumulative-completion-persistent-repair-lineage-v1",
        ),
        kind: RepairProblemKind::IntegrationGap,
        initial_observation_sha256,
        opened_at_ms: first_base_ms + 12,
    };
    let mut schedule = Vec::new();
    let mut round_latencies = Vec::new();
    let mut candidate_revisions = BTreeSet::new();
    let mut prior_staged_round = None;
    let mut restarts = 0_usize;
    let mut false_completion_rejections = 0_usize;

    for round in 0..=6 {
        let round_started = Instant::now();
        let base_ms = first_base_ms + i64::try_from(round).expect("small round") * 100;
        run_completion_foreground_load(&mut platform, &fixture, round, base_ms);
        push_completion_schedule(
            &mut schedule,
            round,
            "foreground_owner_turn_completed",
            base_ms + 5,
            None,
        );
        let repair = (round > 0).then(|| (problem.problem_id, RepairAttemptId::new()));
        let disposition = if round < 6 {
            CompletionAuditDisposition::RepairRequired
        } else {
            CompletionAuditDisposition::NoIssueFound
        };
        let settled = run_completion_candidate_round(
            &mut platform,
            &fixture,
            round,
            repair,
            disposition,
            &problem,
            (round == 1)
                .then_some(prior_staged_round.as_ref())
                .flatten(),
            base_ms,
        );
        let candidate_revision = settled.submission.candidate.candidate_revision_sha256;
        assert!(candidate_revisions.insert(candidate_revision));
        for (operation, occurred_at_ms) in [
            ("candidate_changed_and_audit_input_staged", base_ms + 6),
            ("candidate_submitted", base_ms + 7),
            ("deterministic_requalification_passed", base_ms + 8),
        ] {
            push_completion_schedule(
                &mut schedule,
                round,
                operation,
                occurred_at_ms,
                Some(candidate_revision),
            );
        }
        if round == 1 {
            push_completion_schedule(
                &mut schedule,
                round,
                "stale_candidate_audit_rejected",
                base_ms + 9,
                Some(candidate_revision),
            );
        }
        for (operation, occurred_at_ms) in [
            ("completion_audit_bound", base_ms + 9),
            ("completion_audit_model_turn_completed", base_ms + 11),
            ("typed_completion_audit_settled", base_ms + 12),
        ] {
            push_completion_schedule(
                &mut schedule,
                round,
                operation,
                occurred_at_ms,
                Some(candidate_revision),
            );
        }
        if disposition == CompletionAuditDisposition::RepairRequired {
            let head = platform
                .memory()
                .repair_problem_head(problem.problem_id)
                .expect("persistent repair head after audit finding");
            assert_eq!(head.state, RepairProblemState::Open);
            assert_eq!(
                head.failed_repairs,
                u64::try_from(round).expect("small repair ordinal")
            );
            let false_completion =
                completion_verification_request(&platform, &fixture, round, &settled, base_ms + 13);
            let before_rejection = platform
                .verify()
                .expect("verify before false completion attempt");
            assert!(
                platform
                    .settle_directory_task_verification(fixture.workbench_id, &false_completion,)
                    .is_err()
            );
            let after_rejection = platform
                .verify()
                .expect("false completion rejection leaves valid platform");
            assert_eq!(
                serde_json::to_vec(&after_rejection)
                    .expect("serialize false-completion after state"),
                serde_json::to_vec(&before_rejection)
                    .expect("serialize false-completion before state")
            );
            assert_eq!(
                after_rejection
                    .memory_logical_integrity
                    .completion_verifications,
                0
            );
            false_completion_rejections += 1;
            push_completion_schedule(
                &mut schedule,
                round,
                "false_completion_rejected",
                base_ms + 13,
                Some(candidate_revision),
            );
        } else {
            let verification =
                completion_verification_request(&platform, &fixture, round, &settled, base_ms + 13);
            let verified = platform
                .settle_directory_task_verification(fixture.workbench_id, &verification)
                .expect("unchanged verifier accepts final repaired candidate");
            assert_eq!(verified.status, WorkbenchStatus::AwaitingOwnerPromotion);
            let replay = platform
                .settle_directory_task_verification(fixture.workbench_id, &verification)
                .expect("replay final verifier settlement");
            assert_eq!(replay, verified);
            push_completion_schedule(
                &mut schedule,
                round,
                "unchanged_final_verifier_passed",
                base_ms + 13,
                Some(candidate_revision),
            );
        }

        prior_staged_round = Some(settled.staged_round);
        round_latencies.push(round_started.elapsed().as_micros());
        if matches!(round, 0 | 3 | 5) {
            let before = platform
                .verify()
                .expect("verify completion repair platform before restart");
            drop(platform);
            platform = CumulativePlatform::open(&fixture.config, base_ms + 20)
                .expect("reopen completion repair platform during lineage");
            let after = platform
                .verify()
                .expect("verify completion repair platform after restart");
            assert_eq!(
                serde_json::to_vec(&after).expect("serialize post-restart completion state"),
                serde_json::to_vec(&before).expect("serialize pre-restart completion state")
            );
            let head = platform
                .memory()
                .repair_problem_head(problem.problem_id)
                .expect("persistent repair head after platform reopen");
            assert_eq!(head.state, RepairProblemState::Open);
            assert_eq!(
                head.failed_repairs,
                u64::try_from(round).expect("small repair ordinal")
            );
            restarts += 1;
            push_completion_schedule(
                &mut schedule,
                round,
                "exact_platform_restart",
                base_ms + 20,
                Some(candidate_revision),
            );
        }
    }

    let repaired_head = platform
        .memory()
        .repair_problem_head(problem.problem_id)
        .expect("resolved persistent repair head");
    assert_eq!(repaired_head.state, RepairProblemState::Resolved);
    assert_eq!(repaired_head.failed_repairs, 5);
    assert!(repaired_head.current_attempt_id.is_none());
    let before_final_restart = platform
        .verify()
        .expect("verify completed repair platform before final restart");
    assert_eq!(candidate_revisions.len(), 7);
    assert_eq!(false_completion_rejections, 6);
    assert_eq!(before_final_restart.owner_followups.followups, 7);
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .model_turn_bindings,
        14
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .model_turn_dispatch_bindings,
        14
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .model_turn_terminal_results,
        14
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .completion_candidates,
        7
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .completion_audit_requests,
        7
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .completion_audit_results,
        7
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .repair_problems,
        1
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .repair_attempts,
        6
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .repair_problem_events,
        13
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .repair_problem_heads,
        1
    );
    assert_eq!(
        before_final_restart
            .memory_logical_integrity
            .completion_verifications,
        1
    );
    drop(platform);
    let reopened = CumulativePlatform::open(&fixture.config, first_base_ms + 1_000)
        .expect("final completion repair platform reopen");
    let after_final_restart = reopened
        .verify()
        .expect("verify final completion repair restart");
    assert_eq!(
        serde_json::to_vec(&after_final_restart).expect("serialize final reopened health"),
        serde_json::to_vec(&before_final_restart).expect("serialize final pre-reopen health")
    );
    let final_head = reopened
        .memory()
        .repair_problem_head(problem.problem_id)
        .expect("resolved repair head after final reopen");
    assert_eq!(final_head, repaired_head);
    let checkpoint = reopened
        .memory()
        .checkpoint_truncate()
        .expect("truncate completion repair WAL");
    assert_eq!(checkpoint.log_frames, checkpoint.checkpointed_frames);

    let schedule_bytes =
        serde_json::to_vec(&schedule).expect("serialize completion repair operation schedule");
    let schedule_evidence = reopened
        .evidence()
        .put_bytes(&schedule_bytes)
        .expect("retain completion repair operation schedule");
    let round_p50_micros = completion_percentile_micros(&round_latencies, 50);
    let round_p95_micros = completion_percentile_micros(&round_latencies, 95);
    let round_p99_micros = completion_percentile_micros(&round_latencies, 99);
    let database_bytes = fs::metadata(&reopened.layout().memory)
        .expect("completion repair database metadata")
        .len();
    let wal_path = PathBuf::from(format!("{}-wal", reopened.layout().memory.display()));
    let wal_bytes = fs::metadata(wal_path).map_or(0, |metadata| metadata.len());
    let evidence_bytes = completion_tree_bytes(&reopened.layout().evidence);
    let evidence_manifest_sha256 = completion_tree_manifest_sha256(&reopened.layout().evidence);
    let total_state_bytes = completion_tree_bytes(&fixture.config.state.directory);
    let peak_rss_bytes = completion_peak_rss_bytes();
    assert!(round_p99_micros < 30_000_000);
    assert!(total_state_bytes < 1024 * 1024 * 1024);
    assert!(peak_rss_bytes < 2 * 1024 * 1024 * 1024);

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "cumulative-completion-persistent-repair-load-v1",
            "schedule_identity": format!("0x{COMPLETION_REPAIR_SCHEDULE_IDENTITY:016x}"),
            "completion_candidates": 7,
            "changed_candidate_requalifications": 7,
            "completion_audits": 7,
            "repair_attempts": 6,
            "failed_repairs_before_success": 5,
            "repair_problem_events": 13,
            "false_completion_rejections": false_completion_rejections,
            "foreground_owner_turns": 7,
            "model_turns": 14,
            "full_catalog_tools": fixture.catalog.receipt().tool_count,
            "exact_restarts": restarts + 1,
            "operation_schedule_entries": schedule.len(),
            "operation_schedule_evidence_sha256": schedule_evidence.sha256,
            "operation_schedule_evidence_bytes": schedule_evidence.bytes,
            "operation_schedule": schedule,
            "logical_state_sha256": after_final_restart
                .memory_logical_integrity
                .logical_state_sha256,
            "round_latency_micros": {
                "p50": round_p50_micros,
                "p95": round_p95_micros,
                "p99": round_p99_micros,
            },
            "peak_rss_bytes": peak_rss_bytes,
            "database_bytes": database_bytes,
            "wal_bytes_after_truncate": wal_bytes,
            "evidence_bytes": evidence_bytes,
            "evidence_manifest_sha256": evidence_manifest_sha256,
            "total_state_bytes": total_state_bytes,
            "elapsed_millis": started.elapsed().as_millis(),
            "restart_exact": true,
            "stale_candidate_audit_rejected": true,
            "repair_lineage_resolved": true,
            "gpu_used": false,
            "network_used": false,
        }))
        .expect("serialize completion repair stress report")
    );
}
