#![cfg(target_os = "linux")]

use local_ai_cli::platform::{CumulativePlatform, CumulativePlatformError};
use local_ai_controller::WorkbenchStatus;
use local_ai_core::{
    ActionId, AttachmentId, ControllerConfig, EventId, IdempotencyKey, OperationConfig,
    PlatformConfig, ProfileId, ProjectId, Sha256Digest, StateConfig, WorkbenchId, WorkerId,
    WorkerLeaseId,
};
use local_ai_memory::{
    MemoryStoreError, PlanNodeDefinition, PlanNodeKind, PlanToolFocus, WorkerLane,
    WorkerLeaseClaim, WorkerLeaseRelease, WorkerLeaseRenewal, WorkerRegistrationDraft,
};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentPlanNodeProposal, AgentWorkflowError,
    AttachmentAgentWorkflowRequest, OwnerFollowupClassificationRequest,
    OwnerFollowupDispositionKind, OwnerFollowupRequest, OwnerPlanRevisionDecisionKind,
    OwnerPlanRevisionDecisionRequest, OwnerPlanRevisionError, OwnerPlanRevisionProposalRequest,
    OwnerTaskDecisionKind, OwnerTaskDecisionRequest, OwnerTaskProposalRequest,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const T0: i64 = 1_788_955_200_000;
const OWNER_PROMPT: &str = "Keep the full platform working while I am away.";
const PLATFORM_GOAL: &str =
    "Qualify the cumulative local platform without dropping accepted capability.";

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

fn write_json(path: &Path, value: &impl serde::Serialize) {
    fs::write(path, serde_json::to_vec_pretty(value).expect("encode JSON")).expect("write JSON");
}

fn run_cli_json(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args(arguments)
        .output()
        .expect("run cumulative CLI");
    assert!(
        output.status.success(),
        "command {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse cumulative CLI JSON")
}

fn task_request(
    key: IdempotencyKey,
    profile_id: ProfileId,
    project_id: ProjectId,
) -> OwnerTaskProposalRequest {
    OwnerTaskProposalRequest {
        idempotency_key: key,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        owner_prompt: OWNER_PROMPT.into(),
        proposal: AgentGoalPlanProposal {
            immutable_objective: PLATFORM_GOAL.into(),
            success_criteria: vec!["Every accepted gate remains connected.".into()],
            constraints: vec!["Use only local, offline execution.".into()],
            non_goals: vec!["Do not treat a proposal as owner approval.".into()],
            plan_reason: "Start with one exact cumulative integration step.".into(),
            nodes: vec![AgentPlanNodeProposal {
                label: "integrate".into(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: PlanNodeKind::Task,
                objective: "Integrate the current accepted platform boundary.".into(),
                editable_scope: vec!["input".into()],
                expected_artifacts: vec!["input/request.txt".into()],
                verification_keys: vec!["cumulative-regression".into()],
                capability_requirements: vec!["file.read".into(), "file.write".into()],
                tool_focus: Some(PlanToolFocus {
                    preferred_tools: vec!["file.read".into()],
                    allow_additional_tool_requests: true,
                    reason: "Inspect exact local evidence before editing.".into(),
                }),
                resource_requirements: vec!["cpu".into()],
            }],
        },
        verifier_identity_sha256: Sha256Digest::hash(b"plan-revision-verifier-v1"),
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
        proposed_at_ms: T0 + 2,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn exact_owner_plan_revision_stops_stale_work_and_continues_after_restart() {
    let root = tempfile::tempdir().expect("temporary revision root");
    let config = config(root.path().join("state"));
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let task_key = IdempotencyKey::new();
    let request = task_request(task_key, profile_id, project_id);
    let mut platform =
        CumulativePlatform::open_owner_monitored(&config, T0).expect("open cumulative platform");
    let proposed = platform
        .propose_owner_task(&request)
        .expect("propose initial task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve initial task");
    let initial = approved
        .settlement
        .start
        .as_ref()
        .expect("initial task settlement")
        .start
        .clone();
    let node_id = approved
        .settlement
        .start
        .as_ref()
        .expect("initial node bindings")
        .node_bindings
        .by_label["integrate"];

    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-plan-revision-test".into(),
            executable_sha256: Sha256Digest::hash(b"plan-revision-test-controller"),
            host_boot_sha256: Sha256Digest::hash(b"plan-revision-test-boot"),
            registered_at_ms: T0 + 4,
        })
        .expect("register live worker");
    let old_lease_id = WorkerLeaseId::new();
    let old_lease = platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: old_lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Foreground,
            plan_id: initial.plan.plan_id,
            plan_revision: initial.plan.revision,
            plan_integrity_sha256: initial.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 5,
            expires_at_ms: T0 + 120_000,
            hard_deadline_at_ms: T0 + 300_000,
            reconciliation: Vec::new(),
        })
        .expect("claim old-plan worker");

    let verifier_identity = request.verifier_identity_sha256;
    let execution = platform
        .execution_approval_proposal(
            proposed.proposal.task_id,
            node_id,
            EventId::new(),
            verifier_identity,
            T0 + 6,
        )
        .expect("old-plan execution approval");
    let execution_evidence = platform
        .retain_execution_approval(&execution)
        .expect("retain old-plan approval");
    let payload = b"owner input before a material plan revision\n";
    let old_workbench_id = WorkbenchId::new();
    platform
        .prepare_attachment_task(
            &AttachmentAgentWorkflowRequest {
                workbench_id: old_workbench_id,
                candidate_id: ActionId::new(),
                task_id: proposed.proposal.task_id,
                node_id,
                attachment_id: AttachmentId::new(),
                relative_path: "input/request.txt".into(),
                object_sha256: Sha256Digest::hash(payload),
                executable: false,
                approval: execution,
                approval_evidence_sha256: execution_evidence.sha256,
                created_at_ms: T0 + 7,
            },
            payload,
        )
        .expect("prepare old-plan workbench");
    platform
        .checkpoint_attachment_task(
            old_workbench_id,
            "freeze live work before owner revision",
            T0 + 8,
        )
        .expect("checkpoint old-plan workbench");

    let followup_key = IdempotencyKey::new();
    let followup = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: followup_key,
            task_id: proposed.proposal.task_id,
            owner_prompt:
                "Propose a material second step, but do not change the active plan until I approve."
                    .into(),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 10,
            received_at_ms: T0 + 11,
        })
        .expect("retain owner revision request");
    let classification = platform
        .classify_owner_followup(&OwnerFollowupClassificationRequest {
            idempotency_key: followup_key,
            expected_followup_evidence_sha256: followup.evidence_sha256,
            kind: OwnerFollowupDispositionKind::ProposeGoalRevision,
            rationale: "retain a proposal for a separately approved successor plan".into(),
            classified_at_ms: T0 + 12,
        })
        .expect("classify revision source");
    assert_eq!(
        platform
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("active plan before approval"),
        initial
    );

    let mut revised_nodes = initial.plan.nodes.clone();
    revised_nodes.push(PlanNodeDefinition {
        node_id: local_ai_core::PlanNodeId::new(),
        parent_node_id: None,
        dependencies: vec![node_id],
        kind: PlanNodeKind::Step,
        objective: "Run the difficult cumulative integration checks.".into(),
        editable_scope: vec!["input".into()],
        expected_artifacts: vec!["memory-strength-evidence.json".into()],
        verification_keys: vec!["memory-strength-gate".into()],
        capability_requirements: vec!["memory.read".into()],
        tool_focus: Some(PlanToolFocus {
            preferred_tools: vec!["memory.read".into()],
            allow_additional_tool_requests: true,
            reason: "Use the complete cumulative memory boundary.".into(),
        }),
        resource_requirements: vec!["cpu".into()],
        attempt_limit: 2,
        completion_audit_required: true,
    });

    let prose_only = OwnerPlanRevisionProposalRequest {
        idempotency_key: IdempotencyKey::new(),
        task_id: proposed.proposal.task_id,
        source_followup_idempotency_key: followup_key,
        expected_source_followup_evidence_sha256: followup.evidence_sha256,
        expected_source_classification_evidence_sha256: classification.evidence_sha256,
        reason: "Only rename the unchanged route.".into(),
        budgets: initial.plan.budgets.clone(),
        nodes: initial.plan.nodes.clone(),
        proposed_at_ms: T0 + 13,
    };
    assert!(matches!(
        platform.propose_owner_plan_revision(&prose_only),
        Err(CumulativePlatformError::OwnerPlanRevision(
            OwnerPlanRevisionError::Memory(MemoryStoreError::InvalidInput("plan amendment route"))
        ))
    ));

    let revision_key = IdempotencyKey::new();
    let revision_request = OwnerPlanRevisionProposalRequest {
        idempotency_key: revision_key,
        nodes: revised_nodes,
        reason: "Add a distinct difficult-integration step before qualification.".into(),
        ..prose_only
    };
    let revision = platform
        .propose_owner_plan_revision(&revision_request)
        .expect("retain exact successor-plan proposal");
    assert_eq!(
        platform
            .propose_owner_plan_revision(&revision_request)
            .expect("replay exact successor-plan proposal"),
        revision
    );
    let mut changed_replay = revision_request.clone();
    changed_replay.reason.push_str(" changed");
    assert!(matches!(
        platform.propose_owner_plan_revision(&changed_replay),
        Err(CumulativePlatformError::OwnerPlanRevision(
            OwnerPlanRevisionError::IdempotencyConflict
        ))
    ));
    assert_eq!(
        platform
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("proposal remains non-authorizing"),
        initial
    );

    let decision_request = OwnerPlanRevisionDecisionRequest {
        idempotency_key: revision_key,
        expected_proposal_evidence_sha256: revision.evidence_sha256,
        decision: OwnerPlanRevisionDecisionKind::Approve,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        decided_at_ms: T0 + 14,
    };
    let decision = platform
        .decide_owner_plan_revision(&decision_request)
        .expect("approve exact successor plan");
    let amendment = decision
        .settlement
        .amendment
        .as_ref()
        .expect("approved amendment");
    assert_eq!(amendment.plan.revision, 2);
    let active = platform
        .memory()
        .active_goal_plan(proposed.proposal.task_id)
        .expect("active approved plan");
    assert_eq!(active.goal, initial.goal);
    assert_eq!(active.plan, amendment.plan);
    assert_eq!(
        platform
            .memory()
            .durable_plan_revision(initial.plan.plan_id, 1)
            .expect("retained historical plan"),
        initial.plan
    );

    let stale_workbench = platform.resume_attachment_task(old_workbench_id, T0 + 15);
    assert!(
        matches!(
            stale_workbench,
            Err(CumulativePlatformError::AgentWorkflow(
                AgentWorkflowError::InvalidApproval
            ))
        ),
        "unexpected stale-workbench result: {stale_workbench:?}",
    );
    assert!(matches!(
        platform.renew_worker_lease(&WorkerLeaseRenewal {
            event_id: EventId::new(),
            lease_id: old_lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Foreground,
            generation: old_lease.head.generation,
            expected_transition_count: old_lease.head.transition_count,
            occurred_at_ms: T0 + 15,
            expires_at_ms: T0 + 180_000,
        }),
        Err(CumulativePlatformError::Memory(
            MemoryStoreError::StaleRevision
        ))
    ));
    let released = platform
        .release_worker_lease(&WorkerLeaseRelease {
            event_id: EventId::new(),
            lease_id: old_lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Foreground,
            generation: old_lease.head.generation,
            expected_transition_count: old_lease.head.transition_count,
            occurred_at_ms: T0 + 16,
            reconciliation: Vec::new(),
            rationale: "owner-approved successor plan stopped the prior worker route".into(),
        })
        .expect("release stale-plan worker");

    let new_lease_id = WorkerLeaseId::new();
    let continued_lease = platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: new_lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Foreground,
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            plan_integrity_sha256: active.plan.integrity_sha256,
            expected_generation: released.head.generation,
            claimed_at_ms: T0 + 17,
            expires_at_ms: T0 + 180_000,
            hard_deadline_at_ms: T0 + 300_000,
            reconciliation: Vec::new(),
        })
        .expect("continue worker on approved plan");
    assert_eq!(continued_lease.head.plan_revision, 2);

    let new_execution = platform
        .execution_approval_proposal(
            proposed.proposal.task_id,
            node_id,
            EventId::new(),
            verifier_identity,
            T0 + 18,
        )
        .expect("new-plan execution approval");
    let new_execution_evidence = platform
        .retain_execution_approval(&new_execution)
        .expect("retain new-plan approval");
    let new_workbench_id = WorkbenchId::new();
    let continued = platform
        .prepare_attachment_task(
            &AttachmentAgentWorkflowRequest {
                workbench_id: new_workbench_id,
                candidate_id: ActionId::new(),
                task_id: proposed.proposal.task_id,
                node_id,
                attachment_id: AttachmentId::new(),
                relative_path: "input/request.txt".into(),
                object_sha256: Sha256Digest::hash(payload),
                executable: false,
                approval: new_execution,
                approval_evidence_sha256: new_execution_evidence.sha256,
                created_at_ms: T0 + 19,
            },
            payload,
        )
        .expect("prepare work on approved plan");
    assert_eq!(continued.status, WorkbenchStatus::Working);
    drop(platform);

    let mut reopened = CumulativePlatform::open_owner_monitored(&config, T0 + 20)
        .expect("restart revised platform");
    assert_eq!(
        reopened
            .propose_owner_plan_revision(&revision_request)
            .expect("replay proposal after restart"),
        revision
    );
    assert_eq!(
        reopened
            .decide_owner_plan_revision(&decision_request)
            .expect("replay decision after restart"),
        decision
    );
    assert_eq!(
        reopened
            .resume_attachment_task(new_workbench_id, T0 + 21)
            .expect("resume current-plan workbench")
            .status,
        WorkbenchStatus::Working
    );
    let stale_after_restart = reopened.resume_attachment_task(old_workbench_id, T0 + 22);
    assert!(
        matches!(
            stale_after_restart,
            Err(CumulativePlatformError::AgentWorkflow(
                AgentWorkflowError::InvalidApproval
            ))
        ),
        "unexpected restarted stale-workbench result: {stale_after_restart:?}",
    );
    let rejected_source_key = IdempotencyKey::new();
    let rejected_source = reopened
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: rejected_source_key,
            task_id: proposed.proposal.task_id,
            owner_prompt: "Propose a larger runtime budget for review; do not apply it.".into(),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 30,
            received_at_ms: T0 + 31,
        })
        .expect("retain rejected revision source");
    let rejected_classification = reopened
        .classify_owner_followup(&OwnerFollowupClassificationRequest {
            idempotency_key: rejected_source_key,
            expected_followup_evidence_sha256: rejected_source.evidence_sha256,
            kind: OwnerFollowupDispositionKind::ProposeGoalRevision,
            rationale: "prepare a separate exact proposal for owner review".into(),
            classified_at_ms: T0 + 32,
        })
        .expect("classify rejected revision source");
    let before_rejection = reopened
        .memory()
        .active_goal_plan(proposed.proposal.task_id)
        .expect("active plan before rejection");
    let mut rejected_budgets = before_rejection.plan.budgets.clone();
    rejected_budgets.insert("owner_reviewed_runtime_increase".into(), 1);
    let rejected_key = IdempotencyKey::new();
    let rejected_proposal = reopened
        .propose_owner_plan_revision(&OwnerPlanRevisionProposalRequest {
            idempotency_key: rejected_key,
            task_id: proposed.proposal.task_id,
            source_followup_idempotency_key: rejected_source_key,
            expected_source_followup_evidence_sha256: rejected_source.evidence_sha256,
            expected_source_classification_evidence_sha256: rejected_classification.evidence_sha256,
            reason: "Increase the route budget without changing the immutable goal.".into(),
            budgets: rejected_budgets,
            nodes: before_rejection.plan.nodes.clone(),
            proposed_at_ms: T0 + 33,
        })
        .expect("retain proposal that owner will reject");
    let rejected_decision_request = OwnerPlanRevisionDecisionRequest {
        idempotency_key: rejected_key,
        expected_proposal_evidence_sha256: rejected_proposal.evidence_sha256,
        decision: OwnerPlanRevisionDecisionKind::Reject,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        decided_at_ms: T0 + 34,
    };
    let rejected_decision = reopened
        .decide_owner_plan_revision(&rejected_decision_request)
        .expect("reject exact successor plan");
    assert!(rejected_decision.settlement.amendment.is_none());
    assert_eq!(
        reopened
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("active plan after rejection"),
        before_rejection
    );
    drop(reopened);

    let mut final_reopen = CumulativePlatform::open_owner_monitored(&config, T0 + 40)
        .expect("reopen after plan rejection");
    assert_eq!(
        final_reopen
            .decide_owner_plan_revision(&rejected_decision_request)
            .expect("replay rejected decision"),
        rejected_decision
    );
    assert_eq!(
        final_reopen
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("final active plan"),
        before_rejection
    );
    let health = final_reopen
        .verify()
        .expect("verify revised cumulative platform");
    assert_eq!(health.owner_plan_revisions.proposals, 2);
    assert_eq!(health.owner_plan_revisions.pending, 0);
    assert_eq!(health.owner_plan_revisions.approved, 1);
    assert_eq!(health.owner_plan_revisions.rejected, 1);
    assert_eq!(health.owner_followups.revision_proposals, 2);
    let revision_journal = final_reopen.owner_plan_revisions().root().to_owned();
    drop(final_reopen);

    let rejected_settlement = revision_journal.join(format!("settlement-{rejected_key}.json"));
    let staged_rejected_settlement =
        revision_journal.join(format!(".settlement-{rejected_key}.json.staging"));
    fs::rename(&rejected_settlement, &staged_rejected_settlement)
        .expect("simulate interrupted settlement publication");
    let recovered = CumulativePlatform::open_owner_monitored(&config, T0 + 41)
        .expect("recover interrupted settlement publication");
    assert!(rejected_settlement.is_file());
    assert!(!staged_rejected_settlement.exists());
    assert_eq!(
        recovered
            .verify()
            .expect("verify recovered revision journal")
            .owner_plan_revisions
            .rejected,
        1
    );
    drop(recovered);

    let config_path = root.path().join("platform.toml");
    fs::write(
        &config_path,
        format!(
            r"format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = {:?}

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1073741824
",
            config.state.directory
        ),
    )
    .expect("write platform config");
    let revision_path = root.path().join("plan-revision-proposal.json");
    let decision_path = root.path().join("plan-revision-decision.json");
    write_json(&revision_path, &revision_request);
    write_json(&decision_path, &decision_request);
    let config_argument = config_path.to_str().expect("UTF-8 config path");
    assert_eq!(
        run_cli_json(&[
            "propose-owner-plan-revision",
            config_argument,
            revision_path.to_str().expect("UTF-8 proposal path"),
        ])["status"],
        "proposed"
    );
    assert_eq!(
        run_cli_json(&[
            "decide-owner-plan-revision",
            config_argument,
            decision_path.to_str().expect("UTF-8 decision path"),
        ])["status"],
        "decided"
    );

    let proposal_record = revision_journal.join(format!("proposal-{revision_key}.json"));
    let mut tampered: serde_json::Value = serde_json::from_slice(
        &fs::read(&proposal_record).expect("read retained proposal for tamper test"),
    )
    .expect("parse retained proposal for tamper test");
    tampered["request"]["reason"] = serde_json::Value::String("tampered after retention".into());
    write_json(&proposal_record, &tampered);
    assert!(matches!(
        CumulativePlatform::open_owner_monitored(&config, T0 + 42),
        Err(CumulativePlatformError::OwnerPlanRevision(
            OwnerPlanRevisionError::InvalidRecord | OwnerPlanRevisionError::EvidenceMismatch
        ))
    ));
}
