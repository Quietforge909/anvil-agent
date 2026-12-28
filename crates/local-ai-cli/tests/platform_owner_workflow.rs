#![cfg(target_os = "linux")]

use local_ai_cli::platform::{
    CumulativeDirectoryActivationRequest, CumulativePlatform, CumulativePlatformError,
};
use local_ai_controller::{FailureRelation, WorkbenchEvidenceQueryResult, WorkbenchStatus};
use local_ai_core::{
    ActionId, BranchId, ControllerConfig, ConversationId, DispositionId, EventId,
    FailureObservationId, GoalId, InboxEntryId, MessageId, OperationConfig, OwnerId, PlanId,
    PlanNodeId, PlatformConfig, ProfileId, ProjectId, Sha256Digest, StateConfig, TaskId,
    WorkbenchId, WorkspaceGrantId,
};
use local_ai_memory::{PlanNodeKind, PlanToolFocus};
use local_ai_project::{WorkspaceGrantIndexState, WorkspaceGrantRegistration};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentGoalPlanStartRequest, AgentPlanNodeBindings, AgentPlanNodeProposal,
    AgentWorkflowError, AgentWorkflowFailureRequest, AgentWorkflowManager,
    AgentWorkflowReplanRequest, AttachmentAgentWorkflowRequest, DirectoryAgentWorkflowRequest,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const T0: i64 = 1_788_832_800_000;
const ISO0: &str = "2026-09-08T08:00:00Z";
const ISO1: &str = "2026-09-08T08:00:01Z";
const ISO2: &str = "2026-09-08T08:00:02Z";
const ISO3: &str = "2026-09-08T08:00:03Z";
const ISO4: &str = "2026-09-08T08:00:04Z";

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

fn run_cli_json(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args(arguments)
        .output()
        .expect("run shipped cumulative command");
    assert!(
        output.status.success(),
        "command {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse shipped command JSON")
}

fn write_json(path: &Path, value: &impl serde::Serialize) {
    fs::write(path, serde_json::to_vec_pretty(value).expect("encode JSON")).expect("write JSON");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cumulative_owner_directory_task_is_exact_and_restart_resumable() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let source = parent.path().join("owner-project");
    fs::create_dir(&source).expect("owner project");
    fs::create_dir(source.join("src")).expect("source directory");
    fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").expect("owner source");

    let config = config(state_root);
    let mut platform =
        CumulativePlatform::open_owner_monitored(&config, T0).expect("open cumulative platform");
    let owner_id = platform.owner_authority().owner_id;
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let task_id = TaskId::new();
    let node_id = PlanNodeId::new();
    let owner_prompt = "Update the selected project and retain exact verification.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.to_owned(),
        success_criteria: vec!["The project passes its unchanged verification.".to_owned()],
        constraints: vec!["Work only in the isolated candidate.".to_owned()],
        non_goals: vec!["Do not mutate the owner project before approval.".to_owned()],
        plan_reason: "Complete and verify one exact owner-approved change.".to_owned(),
        nodes: vec![AgentPlanNodeProposal {
            label: "implement".to_owned(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Implement the approved project change.".to_owned(),
            editable_scope: vec!["src".to_owned()],
            expected_artifacts: vec!["src/lib.rs".to_owned()],
            verification_keys: vec!["project-test".to_owned()],
            capability_requirements: vec!["file.read".to_owned(), "file.write".to_owned()],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec!["file.read".to_owned(), "file.replace".to_owned()],
                allow_additional_tool_requests: true,
                reason: "The approved change is limited to project files.".to_owned(),
            }),
            resource_requirements: vec!["cpu".to_owned()],
        }],
    };
    let verifier_identity = Sha256Digest::hash(b"unchanged-independent-verifier-v1");
    let goal_approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("goal/plan approval proposal");
    let foreign_owner_approval = AgentWorkflowManager::goal_plan_approval_proposal(
        OwnerId::new(),
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("foreign-owner approval fixture");
    assert!(matches!(
        platform.retain_goal_plan_approval(&foreign_owner_approval),
        Err(CumulativePlatformError::OwnerIdentityMismatch)
    ));

    let goal_approval_evidence = platform
        .retain_goal_plan_approval(&goal_approval)
        .expect("retain goal/plan approval");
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
        approval_evidence_sha256: goal_approval_evidence.sha256,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
    };
    let started = platform
        .start_owner_task(&start_request)
        .expect("start approved owner task");
    assert_eq!(
        platform
            .start_owner_task(&start_request)
            .expect("replay exact owner task"),
        started
    );

    let grant_id = WorkspaceGrantId::new();
    let activation_request = CumulativeDirectoryActivationRequest {
        registration: WorkspaceGrantRegistration {
            grant_id,
            owner_id,
            profile_id,
            project_id,
            name: "owner-selected project".to_owned(),
            root_path: source.clone(),
            registered_at: ISO0.to_owned(),
        },
        conversation_id,
        catalog_installed_at: ISO0.to_owned(),
        snapshot_observed_at: ISO1.to_owned(),
        index_started_at: ISO2.to_owned(),
        index_completed_at: ISO3.to_owned(),
        attached_at: ISO4.to_owned(),
    };
    let activation = platform
        .activate_directory(&activation_request)
        .expect("activate owner directory");
    assert_eq!(
        activation.grant.index_state,
        WorkspaceGrantIndexState::Ready
    );
    assert_eq!(activation.grant.attached_conversations, [conversation_id]);
    let workspace_revision = activation
        .grant
        .index_receipt
        .as_ref()
        .expect("ready index receipt")
        .workspace_revision;

    let execution_approval = platform
        .execution_approval_proposal(task_id, node_id, EventId::new(), verifier_identity, T0 + 3)
        .expect("execution approval proposal");
    let execution_evidence = platform
        .retain_execution_approval(&execution_approval)
        .expect("retain execution approval");
    let workbench_id = WorkbenchId::new();
    let dispatch_request = DirectoryAgentWorkflowRequest {
        workbench_id,
        candidate_id: ActionId::new(),
        task_id,
        node_id,
        grant_id,
        expected_workspace_revision: workspace_revision,
        approval: execution_approval,
        approval_evidence_sha256: execution_evidence.sha256,
        created_at_ms: T0 + 4,
    };
    let dispatched = platform
        .prepare_directory_task(&dispatch_request)
        .expect("prepare cumulative directory task");
    assert_eq!(dispatched.status, WorkbenchStatus::Working);
    assert!(!dispatched.receipt.workspace_path.starts_with(&source));
    assert_eq!(
        fs::read(dispatched.receipt.workspace_path.join("src/lib.rs"))
            .expect("isolated source copy"),
        fs::read(source.join("src/lib.rs")).expect("owner source")
    );
    let mut changed_dispatch = dispatch_request.clone();
    changed_dispatch.candidate_id = ActionId::new();
    assert!(matches!(
        platform.prepare_directory_task(&changed_dispatch),
        Err(CumulativePlatformError::AgentWorkflow(
            AgentWorkflowError::DispatchIdentityConflict
        ))
    ));
    fs::write(
        dispatched.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("edit isolated candidate");
    let checkpoint = platform
        .checkpoint_directory_task(workbench_id, "owner pause before restart", T0 + 5)
        .expect("checkpoint exact directory candidate");
    assert_eq!(
        fs::read(dispatched.receipt.workspace_path.join("src/lib.rs"))
            .expect("checkpointed candidate source"),
        b"pub fn answer() -> u32 { 43 }\n"
    );
    assert_ne!(
        checkpoint.snapshot.candidate_revision_sha256,
        dispatched.receipt.source_snapshot_sha256
    );
    let evidence_before_restart = platform
        .query_task_evidence(workbench_id, None)
        .expect("query task evidence");
    assert!(matches!(
        evidence_before_restart,
        WorkbenchEvidenceQueryResult::Found { ref records } if !records.is_empty()
    ));
    drop(platform);

    let mut restarted = CumulativePlatform::open_owner_monitored(&config, T0 + 10)
        .expect("reopen cumulative platform");
    assert_eq!(
        restarted
            .start_owner_task(&start_request)
            .expect("replay task after restart"),
        started
    );
    let checkpointed = restarted
        .prepare_directory_task(&dispatch_request)
        .expect("replay checkpointed dispatch after restart");
    assert_eq!(checkpointed.status, WorkbenchStatus::Checkpointed);
    assert_eq!(checkpointed.receipt, dispatched.receipt);
    let resumed = restarted
        .resume_directory_task(workbench_id, T0 + 11)
        .expect("resume owner task after restart");
    assert_eq!(resumed.status, WorkbenchStatus::Working);
    assert_eq!(resumed.receipt, dispatched.receipt);
    assert_eq!(
        fs::read(resumed.receipt.workspace_path.join("src/lib.rs"))
            .expect("resumed candidate source"),
        b"pub fn answer() -> u32 { 43 }\n"
    );
    let diagnosis_evidence = restarted
        .evidence()
        .put_bytes(b"the first route did not cover a revision-sensitive call site")
        .expect("retain diagnosis evidence")
        .sha256;
    let failure_request = AgentWorkflowFailureRequest {
        observation_id: FailureObservationId::new(),
        parent_observation_id: None,
        relation: FailureRelation::Independent,
        route_label: "patch-local-definition".to_owned(),
        diagnosis: "The candidate needs a revision-sensitive connected-call-site check.".to_owned(),
        evidence_sha256: diagnosis_evidence,
        discriminating_check_sha256: None,
        observed_at_ms: T0 + 12,
    };
    let diagnosed = restarted
        .observe_directory_task_failure(workbench_id, &failure_request)
        .expect("retain diagnosis through cumulative platform");
    assert_eq!(diagnosed.status, WorkbenchStatus::Working);
    assert_eq!(
        restarted
            .observe_directory_task_failure(workbench_id, &failure_request)
            .expect("replay cumulative diagnosis"),
        diagnosed
    );
    let replan_evidence = restarted
        .evidence()
        .put_bytes(b"inspect the connected call site before changing the implementation")
        .expect("retain route rationale")
        .sha256;
    let replan_request = AgentWorkflowReplanRequest {
        prior_route_label: "patch-local-definition".to_owned(),
        new_route_label: "inspect-connected-call-site".to_owned(),
        rationale_sha256: replan_evidence,
        occurred_at_ms: T0 + 13,
    };
    let replanned = restarted
        .replan_directory_task(workbench_id, &replan_request)
        .expect("replan through cumulative platform");
    assert_eq!(replanned.status, WorkbenchStatus::Working);
    assert_eq!(
        restarted
            .replan_directory_task(workbench_id, &replan_request)
            .expect("replay cumulative route replan"),
        replanned
    );
    restarted.verify().expect("verify cumulative platform");
    drop(restarted);

    let config_path = parent.path().join("platform.toml");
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
    let goal_approval_path = parent.path().join("goal-approval.json");
    let start_path = parent.path().join("start.json");
    let activation_path = parent.path().join("activation.json");
    let execution_approval_path = parent.path().join("execution-approval.json");
    let dispatch_path = parent.path().join("dispatch.json");
    write_json(&goal_approval_path, &start_request.approval);
    write_json(&start_path, &start_request);
    write_json(&activation_path, &activation_request);
    write_json(&execution_approval_path, &dispatch_request.approval);
    write_json(&dispatch_path, &dispatch_request);
    let config_argument = config_path.to_str().expect("UTF-8 config path");
    let workbench_argument = workbench_id.to_string();

    assert_eq!(
        run_cli_json(&[
            "retain-goal-plan-approval",
            config_argument,
            goal_approval_path.to_str().expect("UTF-8 approval path"),
        ])["status"],
        "retained"
    );
    assert_eq!(
        run_cli_json(&[
            "start-owner-task",
            config_argument,
            start_path.to_str().expect("UTF-8 start path"),
        ])["receipt"]["approval_evidence_sha256"],
        start_request.approval_evidence_sha256.to_string()
    );
    assert!(
        run_cli_json(&[
            "activate-directory",
            config_argument,
            activation_path.to_str().expect("UTF-8 activation path"),
        ])["receipt"]["refresh"]["unchanged"]
            .as_bool()
            .expect("unchanged replay flag")
    );
    assert_eq!(
        run_cli_json(&[
            "retain-execution-approval",
            config_argument,
            execution_approval_path
                .to_str()
                .expect("UTF-8 execution approval path"),
        ])["status"],
        "retained"
    );
    assert_eq!(
        run_cli_json(&[
            "prepare-directory-task",
            config_argument,
            dispatch_path.to_str().expect("UTF-8 dispatch path"),
        ])["dispatch"]["receipt"]["workbench_id"],
        workbench_argument
    );
    assert_eq!(
        run_cli_json(&[
            "checkpoint-directory-task",
            config_argument,
            &workbench_argument,
            "separate-process pause",
            &(T0 + 14).to_string(),
        ])["status"],
        "checkpointed"
    );
    assert_eq!(
        run_cli_json(&[
            "resume-directory-task",
            config_argument,
            &workbench_argument,
            &(T0 + 15).to_string(),
        ])["dispatch"]["status"],
        "working"
    );
    assert_eq!(
        run_cli_json(&["query-task-evidence", config_argument, &workbench_argument,])["result"]["status"],
        "found"
    );
    assert_eq!(
        run_cli_json(&[
            "query-task-evidence",
            config_argument,
            &workbench_argument,
            "--class",
            "research",
        ])["result"]["status"],
        "unknown"
    );

    let platform = CumulativePlatform::open_owner_monitored(&config, T0 + 16)
        .expect("open for tamper fixture");
    let WorkbenchEvidenceQueryResult::Found { records } = platform
        .query_task_evidence(workbench_id, None)
        .expect("load evidence references")
    else {
        panic!("prepared workbench must retain evidence");
    };
    let retained = platform
        .evidence()
        .verify(records[0].evidence_sha256)
        .expect("locate retained evidence object");
    drop(platform);
    fs::write(&retained.path, b"tampered evidence").expect("tamper evidence fixture");
    let rejected = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args(["query-task-evidence", config_argument, &workbench_argument])
        .output()
        .expect("run tampered evidence query");
    assert!(!rejected.status.success());
}

#[test]
#[allow(clippy::too_many_lines)]
fn cumulative_owner_attachment_task_checkpoints_and_resumes_through_the_cli() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root);
    let mut platform =
        CumulativePlatform::open_owner_monitored(&config, T0).expect("open cumulative platform");
    let owner_id = platform.owner_authority().owner_id;
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let conversation_id = ConversationId::new();
    let task_id = TaskId::new();
    let node_id = PlanNodeId::new();
    let owner_prompt = "Review the attached request and produce the approved result.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.to_owned(),
        success_criteria: vec!["The isolated attachment result is retained exactly.".to_owned()],
        constraints: vec!["Do not modify the source attachment.".to_owned()],
        non_goals: Vec::new(),
        plan_reason: "Process one exact owner attachment in a durable workbench.".to_owned(),
        nodes: vec![AgentPlanNodeProposal {
            label: "process-attachment".to_owned(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Process and verify the attached request.".to_owned(),
            editable_scope: vec!["input".to_owned()],
            expected_artifacts: vec!["input/request.txt".to_owned()],
            verification_keys: vec!["attachment-check".to_owned()],
            capability_requirements: vec!["file.read".to_owned(), "file.write".to_owned()],
            tool_focus: None,
            resource_requirements: vec!["cpu".to_owned()],
        }],
    };
    let verifier_identity = Sha256Digest::hash(b"attachment-verifier-v1");
    let approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("attachment goal approval");
    let approval_evidence = platform
        .retain_goal_plan_approval(&approval)
        .expect("retain attachment goal approval");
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
            by_label: BTreeMap::from([("process-attachment".to_owned(), node_id)]),
        },
        approval,
        approval_evidence_sha256: approval_evidence.sha256,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
    };
    platform
        .start_owner_task(&start_request)
        .expect("start attachment task");
    let execution = platform
        .execution_approval_proposal(task_id, node_id, EventId::new(), verifier_identity, T0 + 3)
        .expect("attachment execution approval");
    let execution_evidence = platform
        .retain_execution_approval(&execution)
        .expect("retain attachment execution approval");
    let payload = b"owner attachment input\n";
    let workbench_id = WorkbenchId::new();
    let dispatch_request = AttachmentAgentWorkflowRequest {
        workbench_id,
        candidate_id: ActionId::new(),
        task_id,
        node_id,
        attachment_id: local_ai_core::AttachmentId::new(),
        relative_path: "input/request.txt".to_owned(),
        object_sha256: Sha256Digest::hash(payload),
        executable: false,
        approval: execution,
        approval_evidence_sha256: execution_evidence.sha256,
        created_at_ms: T0 + 4,
    };
    let prepared = platform
        .prepare_attachment_task(&dispatch_request, payload)
        .expect("prepare attachment workbench");
    assert_eq!(prepared.status, WorkbenchStatus::Working);
    assert_eq!(
        fs::read(prepared.receipt.workspace_path.join("input/request.txt"))
            .expect("isolated attachment"),
        payload
    );
    fs::write(
        prepared.receipt.workspace_path.join("input/request.txt"),
        b"verified attachment result\n",
    )
    .expect("edit isolated attachment");
    platform
        .checkpoint_attachment_task(workbench_id, "attachment pause", T0 + 5)
        .expect("checkpoint attachment");
    drop(platform);

    let mut restarted = CumulativePlatform::open_owner_monitored(&config, T0 + 6)
        .expect("restart cumulative platform");
    let replay = restarted
        .prepare_attachment_task(&dispatch_request, payload)
        .expect("replay attachment dispatch");
    assert_eq!(replay.status, WorkbenchStatus::Checkpointed);
    let resumed = restarted
        .resume_attachment_task(workbench_id, T0 + 7)
        .expect("resume attachment task");
    assert_eq!(resumed.status, WorkbenchStatus::Working);
    assert_eq!(
        fs::read(resumed.receipt.workspace_path.join("input/request.txt"))
            .expect("resumed attachment result"),
        b"verified attachment result\n"
    );
    drop(restarted);

    let config_path = parent.path().join("platform.toml");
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
    let request_path = parent.path().join("attachment-dispatch.json");
    let payload_path = parent.path().join("attachment.bin");
    write_json(&request_path, &dispatch_request);
    fs::write(&payload_path, payload).expect("write attachment payload");
    let config_argument = config_path.to_str().expect("UTF-8 config path");
    let workbench_argument = workbench_id.to_string();
    assert_eq!(
        run_cli_json(&[
            "prepare-attachment-task",
            config_argument,
            request_path.to_str().expect("UTF-8 request path"),
            payload_path.to_str().expect("UTF-8 payload path"),
        ])["dispatch"]["status"],
        "working"
    );
    assert_eq!(
        run_cli_json(&[
            "checkpoint-attachment-task",
            config_argument,
            &workbench_argument,
            "attachment CLI pause",
            &(T0 + 8).to_string(),
        ])["status"],
        "checkpointed"
    );
    assert_eq!(
        run_cli_json(&[
            "resume-attachment-task",
            config_argument,
            &workbench_argument,
            &(T0 + 9).to_string(),
        ])["dispatch"]["status"],
        "working"
    );
}
