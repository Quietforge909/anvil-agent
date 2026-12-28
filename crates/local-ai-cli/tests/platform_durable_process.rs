#![cfg(target_os = "linux")]

use local_ai_cli::cumulative_catalog::{
    CumulativeToolCatalog, CumulativeToolCatalogPolicy, CumulativeToolFamily,
    CumulativeToolFamilyRegistration, build_cumulative_tool_catalog,
};
use local_ai_cli::platform::{
    CumulativeDirectoryActivationRequest, CumulativePlatform, CumulativePlatformError,
    CumulativePreparedToolAction, CumulativeWorkbenchTarget,
};
use local_ai_controller::{ActionProposal, ActionStatus};
use local_ai_core::{
    ActionAttemptId, ActionId, BranchId, CapabilityGrant, CapabilityName, CapsuleId, CheckpointId,
    ControllerConfig, ConversationId, CorrelationId, DispositionId, EgressPolicy, EventId, GoalId,
    GrantBudget, IdempotencyKey, InboxEntryId, JobId, Locality, MessageId, OperationConfig, PlanId,
    PlanNodeId, PlatformConfig, ProfileId, ProjectId, ResourceId, ResourceScope, RetrySafety,
    SessionId, Sha256Digest, StateConfig, TaskId, ToolSchemaLimits, WorkbenchId, WorkerId,
    WorkerLeaseId, WorkspaceGrantId,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_memory::{
    ActionAttemptDraft, ActionAttemptPreparation, ActionAttemptState, ActiveTaskState,
    CapsuleDraft, ContextScope, EvidenceReference, PlanNodeKind, PlanToolFocus,
    WorkerCheckpointCommit, WorkerCheckpointDraft, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_project::{WorkspaceGrantIndexState, WorkspaceGrantRegistration};
use local_ai_store::AppendOutcome;
use local_ai_tools::{
    AgentGoalPlanProposal, AgentGoalPlanStartRequest, AgentPlanNodeBindings, AgentPlanNodeProposal,
    AgentWorkflowManager, DirectoryAgentWorkflowRequest, DurableProcessReceipt,
    DurableProcessState, DurableProcessSupervisorProfile, LinuxDurableProcessManager,
    PROCESS_JOB_CANCEL_TOOL, PROCESS_JOB_START_TOOL, PROCESS_JOB_STATUS_TOOL, PinnedExecutable,
    PinnedToolAttempt, ProcessSandboxProfile, ProcessToolIdentity, QualificationState,
    ToolDescriptor, ToolHealth, ToolHealthState, ToolName, ToolRegistration, ToolResourceCost,
    ToolVersion, durable_process_job_tool_registrations,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("time fits")
}

fn private_directory(path: &Path) {
    fs::create_dir(path).expect("create private directory");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .expect("private directory permissions");
}

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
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

fn process_profile(workspace: &Path, helper: &Path) -> ProcessSandboxProfile {
    let mut root_symlinks = BTreeMap::new();
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let destination = PathBuf::from(path);
        if let Ok(target) = fs::read_link(&destination) {
            root_symlinks.insert(destination, target);
        }
    }
    ProcessSandboxProfile {
        version: 1,
        bubblewrap: executable("bubblewrap", Path::new("/usr/bin/bwrap")),
        sandbox_helper: executable("local-ai-sandbox", helper),
        programs: BTreeMap::from([(
            "bash".into(),
            executable("bash", Path::new("/usr/bin/bash")),
        )]),
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize().expect("workspace"),
        read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        additional_writable_roots: Vec::new(),
        root_symlinks,
        fixed_environment: BTreeMap::from([
            ("HOME".into(), "/tmp/home".into()),
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("TMPDIR".into(), "/tmp".into()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 35_000,
        terminate_grace_ms: 200,
        maximum_stdout_bytes: 16 * 1024,
        maximum_stderr_bytes: 16 * 1024,
    }
}

fn control_environment() -> BTreeMap<String, String> {
    let mut values = BTreeMap::from([(
        "XDG_RUNTIME_DIR".into(),
        std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR"),
    )]);
    if let Ok(value) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        values.insert("DBUS_SESSION_BUS_ADDRESS".into(), value);
    }
    values
}

fn manager_profile(
    platform: &CumulativePlatform,
    workspace: &Path,
    helper: &Path,
    supervisor: &Path,
) -> DurableProcessSupervisorProfile {
    DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("local-ai-process-supervisor", supervisor),
        state_root: platform
            .layout()
            .tool_runtime
            .join("durable-processes")
            .canonicalize()
            .expect("platform process state"),
        evidence_root: platform
            .layout()
            .evidence
            .canonicalize()
            .expect("platform evidence"),
        process_profile: process_profile(workspace, helper),
        control_environment: control_environment(),
        control_timeout_ms: 5_000,
        stop_timeout_ms: 500,
        supervisor_startup_timeout_ms: 30_000,
        maximum_outer_runtime_ms: 65_200,
    }
}

fn process_identity(at_ms: i64, manager: &LinuxDurableProcessManager) -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "cumulative-linux-durable-process-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"cumulative durable process adapter v1"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(
            b"retained durable process qualification",
        )),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: at_ms,
            detail: format!("exact supervisor {}", manager.profile().supervisor.sha256),
        },
    }
}

fn fixture_registration(name: ToolName, at_ms: i64) -> ToolRegistration {
    ToolRegistration {
        descriptor: ToolDescriptor {
            name,
            version: ToolVersion::parse("1.0.0").expect("fixture version"),
            title: "Retained cumulative fixture".into(),
            summary: "Schema-only retained family fixture for a focused process-runtime test."
                .into(),
            keywords: vec!["cumulative".into()],
            effects: vec![local_ai_tools::EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "retained-fixture-v1".into(),
            adapter_sha256: Sha256Digest::hash(b"retained fixture adapter"),
            runtime_sha256: Some(Sha256Digest::hash(b"retained fixture runtime")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: at_ms,
                detail: "focused test fixture; not cumulative runtime evidence".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(
                b"retained fixture qualification",
            )),
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false
        }),
        output_schema: None,
    }
}

fn focused_catalog(
    manager: &LinuxDurableProcessManager,
    assembled_at_ms: i64,
) -> CumulativeToolCatalog {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let identities = process_identity(assembled_at_ms, manager);
    let families = policy
        .required_inventory()
        .expect("retained inventory")
        .into_iter()
        .map(|(family, names)| CumulativeToolFamilyRegistration {
            family,
            registrations: if family == CumulativeToolFamily::ProcessDurableJobs {
                durable_process_job_tool_registrations(&identities, manager)
                    .expect("concrete process registrations")
            } else {
                names
                    .into_iter()
                    .map(|name| fixture_registration(name, assembled_at_ms))
                    .collect()
            },
        })
        .collect();
    build_cumulative_tool_catalog(
        &policy,
        families,
        assembled_at_ms,
        ToolSchemaLimits::default(),
    )
    .expect("complete focused cumulative catalog")
}

fn grant(tool: &str, workbench_id: WorkbenchId) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(tool).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse(format!("workbench:workbench-{workbench_id}")).expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: None,
        },
    }
}

fn action_parts(
    catalog: &CumulativeToolCatalog,
    manager: &LinuxDurableProcessManager,
    workbench_id: WorkbenchId,
    tool: &str,
    input: Value,
) -> (ActionProposal, PinnedToolAttempt) {
    let required_grant = grant(tool, workbench_id);
    let action_id = ActionId::new();
    let search = catalog
        .catalog()
        .search(&local_ai_tools::ToolSearchRequest {
            query: tool.into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search cumulative catalog");
    let attempt = catalog
        .catalog()
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(tool).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin cumulative attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: if tool == PROCESS_JOB_STATUS_TOOL {
            RetrySafety::Idempotent
        } else {
            RetrySafety::RequiresReconciliation
        },
        action_kind: tool.into(),
        required_grant,
        input,
    };
    (proposal, attempt)
}

#[derive(Clone)]
struct DurableTask {
    task_id: TaskId,
    plan_id: PlanId,
    plan_sha256: Sha256Digest,
    worker_id: WorkerId,
    lease_id: WorkerLeaseId,
    capsule_id: CapsuleId,
    capsule_sha256: Sha256Digest,
    node_id: PlanNodeId,
    node_attempt_count: u32,
    workbench_id: WorkbenchId,
    workspace_path: PathBuf,
    workspace_revision: String,
    workspace_state_sha256: Sha256Digest,
}

#[allow(clippy::too_many_lines)]
fn start_durable_task(
    platform: &mut CumulativePlatform,
    source: &Path,
    base: i64,
    job_id: JobId,
) -> DurableTask {
    let owner_id = platform.owner_authority().owner_id;
    let conversation_id = ConversationId::new();
    let task_id = TaskId::new();
    let plan_id = PlanId::new();
    let node_id = PlanNodeId::new();
    let owner_prompt = "Run, adopt, observe, and cancel one exact background process.";
    let label = "durable-process-lifecycle";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.into(),
        success_criteria: vec![
            "One launch survives controller restart without duplication.".into(),
        ],
        constraints: vec!["Use the cumulative platform and exact offline runtime.".into()],
        non_goals: vec!["This focused test does not admit other runtime families.".into()],
        plan_reason: "Exercise the production durable-process facade across a restart.".into(),
        nodes: vec![AgentPlanNodeProposal {
            label: label.into(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Start, recover, observe, and cancel one exact durable process.".into(),
            editable_scope: vec![".".into()],
            expected_artifacts: vec!["launches.log".into(), "finished.txt".into()],
            verification_keys: vec!["durable-process-result".into()],
            capability_requirements: vec![
                PROCESS_JOB_START_TOOL.into(),
                PROCESS_JOB_STATUS_TOOL.into(),
                PROCESS_JOB_CANCEL_TOOL.into(),
            ],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec![
                    PROCESS_JOB_START_TOOL.into(),
                    PROCESS_JOB_STATUS_TOOL.into(),
                    PROCESS_JOB_CANCEL_TOOL.into(),
                ],
                allow_additional_tool_requests: false,
                reason: "The lifecycle is pinned to the durable-process family.".into(),
            }),
            resource_requirements: vec!["cpu".into()],
        }],
    };
    let verifier = Sha256Digest::hash(b"cumulative-durable-process-verifier-v1");
    let approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier,
        base + 2,
    )
    .expect("approval proposal");
    let approval_evidence = platform
        .retain_goal_plan_approval(&approval)
        .expect("retain approval");
    let start = platform
        .start_owner_task(&AgentGoalPlanStartRequest {
            conversation_id,
            initial_branch_id: BranchId::new(),
            source_message_id: MessageId::new(),
            inbox_entry_id: InboxEntryId::new(),
            task_id,
            goal_id: GoalId::new(),
            plan_id,
            disposition_id: DispositionId::new(),
            plan_event_id: EventId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            owner_prompt: owner_prompt.into(),
            proposal,
            node_bindings: AgentPlanNodeBindings {
                by_label: BTreeMap::from([(label.to_owned(), node_id)]),
            },
            approval,
            approval_evidence_sha256: approval_evidence.sha256,
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: base,
            prompt_occurred_at_ms: base + 1,
        })
        .expect("start cumulative owner task");
    let grant_id = WorkspaceGrantId::new();
    let activation = platform
        .activate_directory(&CumulativeDirectoryActivationRequest {
            registration: WorkspaceGrantRegistration {
                grant_id,
                owner_id,
                profile_id: start.start.goal.profile_id.expect("profile"),
                project_id: start.start.goal.project_id.expect("project"),
                name: "durable process source".into(),
                root_path: source.to_path_buf(),
                registered_at: "2026-09-08T08:00:00Z".into(),
            },
            conversation_id,
            catalog_installed_at: "2026-09-08T08:00:00Z".into(),
            snapshot_observed_at: "2026-09-08T08:00:01Z".into(),
            index_started_at: "2026-09-08T08:00:02Z".into(),
            index_completed_at: "2026-09-08T08:00:03Z".into(),
            attached_at: "2026-09-08T08:00:04Z".into(),
        })
        .expect("activate durable process source");
    assert_eq!(
        activation.grant.index_state,
        WorkspaceGrantIndexState::Ready
    );
    let expected_workspace_revision = activation
        .grant
        .index_receipt
        .as_ref()
        .expect("source revision")
        .workspace_revision;
    let execution = platform
        .execution_approval_proposal(task_id, node_id, EventId::new(), verifier, base + 3)
        .expect("durable process execution approval");
    let execution_evidence = platform
        .retain_execution_approval(&execution)
        .expect("retain durable process execution approval");
    let workbench_id = WorkbenchId::new();
    let dispatched = platform
        .prepare_directory_task(&DirectoryAgentWorkflowRequest {
            workbench_id,
            candidate_id: ActionId::new(),
            task_id,
            node_id,
            grant_id,
            expected_workspace_revision,
            approval: execution,
            approval_evidence_sha256: execution_evidence.sha256,
            created_at_ms: base + 4,
        })
        .expect("prepare durable process workbench");
    let candidate = platform
        .checkpoint_directory_task(workbench_id, "bind initial process candidate", base + 5)
        .expect("checkpoint initial process candidate");
    platform
        .resume_directory_task(workbench_id, base + 6)
        .expect("resume durable process workbench");
    let source_evidence = platform
        .evidence()
        .put_bytes(b"cumulative durable process source")
        .expect("source evidence");
    let capsule = platform
        .save_capsule(&CapsuleDraft {
            capsule_id: CapsuleId::new(),
            scope: ContextScope {
                owner_id,
                profile_id: start.start.goal.profile_id,
                project_id: start.start.goal.project_id,
                conversation_id: Some(conversation_id),
            },
            conversation_id,
            task_state: ActiveTaskState {
                task_id,
                goal_id: start.start.goal.goal_id,
                immutable_goal: start.start.goal.immutable_objective.clone(),
                active_plan_id: plan_id,
                plan_revision: 1,
                accepted_steps: vec!["exact process runtime selected".into()],
                pending_steps: vec!["adopt and cancel after restart".into()],
                workspace_revision: dispatched.receipt.workspace_revision.clone(),
                important_files: Vec::new(),
                evidence: vec![EvidenceReference {
                    evidence_id: "process-source".into(),
                    sha256: source_evidence.sha256,
                    bytes: source_evidence.bytes,
                }],
                failed_checks: Vec::new(),
                unresolved_actions: vec![format!("job:{job_id}")],
                open_drafts: Vec::new(),
                background_processes: vec![format!("job:{job_id}")],
                remaining_budgets: BTreeMap::from([("attempts".into(), 3)]),
            },
            expected_previous_capsule: None,
            expected_previous_workspace_revision: None,
            created_at_ms: base + 7,
        })
        .expect("save cumulative capsule");
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-durable-process-test".into(),
            executable_sha256: Sha256Digest::hash(b"cumulative process controller v1"),
            host_boot_sha256: Sha256Digest::hash(b"current qualified host boot"),
            registered_at_ms: base + 8,
        })
        .expect("register worker");
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id,
            worker_id,
            task_id,
            lane: WorkerLane::Background,
            plan_id,
            plan_revision: 1,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: base + 9,
            expires_at_ms: base + 300_000,
            hard_deadline_at_ms: base + 360_000,
            reconciliation: Vec::new(),
        })
        .expect("claim worker");
    DurableTask {
        task_id,
        plan_id,
        plan_sha256: start.start.plan.integrity_sha256,
        worker_id,
        lease_id,
        capsule_id: capsule.capsule_id,
        capsule_sha256: capsule.integrity_sha256,
        node_id,
        node_attempt_count: dispatched.receipt.node_attempt_count,
        workbench_id,
        workspace_path: dispatched.receipt.workspace_path,
        workspace_revision: dispatched.receipt.workspace_revision,
        workspace_state_sha256: candidate.snapshot.candidate_revision_sha256,
    }
}

fn json_sha256(value: &impl Serialize) -> Sha256Digest {
    Sha256Digest::hash(&serde_json::to_vec(value).expect("canonical JSON"))
}

#[allow(clippy::too_many_arguments)]
fn prepare_action(
    platform: &mut CumulativePlatform,
    task: &DurableTask,
    proposal: &ActionProposal,
    pinned: &PinnedToolAttempt,
    attempt_id: ActionAttemptId,
    job_id: JobId,
    prepared_at_ms: i64,
) {
    let lease = platform
        .memory()
        .worker_lease_head(task.task_id, WorkerLane::Background)
        .expect("worker lease head");
    let checkpoint = platform
        .commit_worker_checkpoint(&WorkerCheckpointCommit {
            event_id: EventId::new(),
            checkpoint: WorkerCheckpointDraft {
                checkpoint_id: CheckpointId::new(),
                lease_id: task.lease_id,
                worker_id: task.worker_id,
                task_id: task.task_id,
                lane: WorkerLane::Background,
                generation: lease.generation,
                expected_transition_count: lease.transition_count,
                plan_id: task.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: task.plan_sha256,
                capsule_id: task.capsule_id,
                capsule_integrity_sha256: task.capsule_sha256,
                expected_previous_checkpoint_id: lease.last_checkpoint_id,
                expected_previous_checkpoint_sha256: lease.last_checkpoint_sha256,
                current_action_attempt_id: Some(attempt_id),
                open_external_handles: vec![format!("job:{job_id}")],
                remaining_budgets: BTreeMap::from([("attempts".into(), 1)]),
                created_at_ms: prepared_at_ms - 1,
            },
        })
        .expect("commit cumulative action checkpoint");
    let prepared = platform
        .prepare_tool_action_attempt(&ActionAttemptPreparation {
            event_id: EventId::new(),
            attempt: ActionAttemptDraft {
                model_origin: None,
                attempt_id,
                controller_action_id: proposal.action_id,
                task_id: task.task_id,
                lane: WorkerLane::Background,
                worker_id: task.worker_id,
                lease_id: task.lease_id,
                lease_generation: checkpoint.lease_head.generation,
                plan_id: task.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: task.plan_sha256,
                node_id: task.node_id,
                node_attempt_count: task.node_attempt_count,
                checkpoint_id: Some(checkpoint.checkpoint.checkpoint_id),
                checkpoint_sha256: Some(checkpoint.checkpoint.integrity_sha256),
                workspace_revision: task.workspace_revision.clone(),
                workspace_state_sha256: task.workspace_state_sha256,
                tool_name: pinned.tool.descriptor.name.to_string(),
                catalog_revision: pinned.catalog_revision,
                runtime_profile_evidence_sha256: pinned.runtime_profile_evidence_sha256,
                tool_descriptor_sha256: json_sha256(&pinned.tool.descriptor),
                input_schema_sha256: pinned.tool.input_schema_sha256,
                arguments_sha256: pinned.arguments_sha256,
                capability_grants_sha256: json_sha256(&pinned.required_grants),
                configuration_sha256: pinned.configuration_sha256,
                isolation_profile_sha256: pinned.isolation_profile_sha256,
                retry_safety: proposal.retry_safety,
                expected_evidence_keys: vec!["durable-process-result".into()],
                budgets: BTreeMap::from([("resource_episodes".into(), 1)]),
                prepared_at_ms,
                hard_deadline_at_ms: prepared_at_ms + 120_000,
            },
        })
        .expect("prepare cumulative action attempt");
    assert_eq!(prepared.head.state, ActionAttemptState::Prepared);
}

fn receipt(value: &local_ai_controller::SettledAction) -> DurableProcessReceipt {
    serde_json::from_value(value.observation.output.clone()).expect("durable process receipt")
}

struct UnitCleanup(String);

impl Drop for UnitCleanup {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "stop", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "reset-failed", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[test]
#[ignore = "requires exact user-systemd, Bubblewrap, and freshly built supervisor/sandbox binaries"]
#[allow(clippy::too_many_lines)]
fn cumulative_platform_adopts_one_exact_process_without_relaunch_and_cancels_it() {
    let root = tempfile::tempdir().expect("root");
    let source = root.path().join("owner-source");
    private_directory(&source);
    fs::write(
        source.join("README.md"),
        b"owner source remains unchanged\n",
    )
    .expect("owner source marker");
    let platform_config = config(root.path().join("platform"));
    let helper = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("sandbox helper path"),
    );
    let supervisor = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_PROCESS_SUPERVISOR").expect("supervisor path"),
    );
    let base = now_ms() - 1_000;
    let job_id = JobId::new();
    let _cleanup = UnitCleanup(format!("local-ai-job-{job_id}.service"));
    let mut platform =
        CumulativePlatform::open(&platform_config, base).expect("open cumulative platform");
    let task = start_durable_task(&mut platform, &source, base, job_id);
    let profile = manager_profile(&platform, &source, &helper, &supervisor);
    let manager = platform
        .open_directory_durable_process_manager(task.workbench_id, profile.clone())
        .expect("workbench-bound process manager");
    assert_eq!(
        manager.profile().process_profile.workspace_root,
        task.workspace_path
    );
    assert_ne!(manager.profile().process_profile.workspace_root, source);
    let catalog = focused_catalog(&manager, now_ms());
    let (start_proposal, start_pin) = action_parts(
        &catalog,
        &manager,
        task.workbench_id,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": job_id,
            "process": {
                "program": "bash",
                "arguments": [
                    "-c",
                    "printf 'launch\\n' >> launches.log; sleep 30; printf 'finished\\n' > finished.txt"
                ],
                "working_directory": ".",
                "environment": {},
                "timeout_ms": 35000
            }
        }),
    );
    let start_attempt = ActionAttemptId::new();
    let start_at = now_ms();
    prepare_action(
        &mut platform,
        &task,
        &start_proposal,
        &start_pin,
        start_attempt,
        job_id,
        start_at,
    );
    let started = platform
        .run_durable_process_action(
            CumulativeWorkbenchTarget::directory(task.workbench_id),
            &manager,
            &catalog,
            &start_proposal,
            CumulativePreparedToolAction {
                pinned_attempt: start_pin,
                action_attempt_id: start_attempt,
                observed_at_ms: now_ms(),
            },
        )
        .expect("run through cumulative process facade");
    assert_eq!(started.observation.status, ActionStatus::Passed);
    let launched = receipt(&started);
    assert!(matches!(
        launched.state,
        DurableProcessState::Running | DurableProcessState::Finished
    ));
    let original_invocation = launched.unit.invocation_id.clone();
    let original_pid = launched.unit.main_pid;
    assert_eq!(
        platform
            .memory()
            .action_attempt_head(start_attempt)
            .expect("observed start attempt")
            .state,
        ActionAttemptState::Observed
    );
    drop(manager);
    drop(platform);

    let mut restarted =
        CumulativePlatform::open(&platform_config, now_ms()).expect("reopen cumulative platform");
    let restarted_manager = restarted
        .open_directory_durable_process_manager(task.workbench_id, profile.clone())
        .expect("reopen workbench-bound process manager");
    let (status_proposal, status_pin) = action_parts(
        &catalog,
        &restarted_manager,
        task.workbench_id,
        PROCESS_JOB_STATUS_TOOL,
        json!({"job_id": job_id}),
    );
    let status_attempt = ActionAttemptId::new();
    let status_at = now_ms();
    prepare_action(
        &mut restarted,
        &task,
        &status_proposal,
        &status_pin,
        status_attempt,
        job_id,
        status_at,
    );
    let observed = restarted
        .run_durable_process_action(
            CumulativeWorkbenchTarget::directory(task.workbench_id),
            &restarted_manager,
            &catalog,
            &status_proposal,
            CumulativePreparedToolAction {
                pinned_attempt: status_pin,
                action_attempt_id: status_attempt,
                observed_at_ms: now_ms(),
            },
        )
        .expect("observe adopted process through cumulative facade");
    let adopted = receipt(&observed);
    assert_eq!(observed.observation.status, ActionStatus::Passed);
    assert_eq!(adopted.unit.invocation_id, original_invocation);
    assert_eq!(adopted.unit.main_pid, original_pid);
    assert_eq!(adopted.unit.restart_count, 0);
    for _ in 0..800 {
        if task.workspace_path.join("launches.log").is_file() {
            break;
        }
        let current = restarted_manager
            .reconcile(job_id, now_ms())
            .expect("wait for adopted process launch");
        assert_eq!(current.unit.invocation_id, original_invocation);
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        fs::read_to_string(task.workspace_path.join("launches.log")).expect("launch marker"),
        "launch\n",
        "controller restart must not launch a duplicate"
    );

    let (cancel_proposal, cancel_pin) = action_parts(
        &catalog,
        &restarted_manager,
        task.workbench_id,
        PROCESS_JOB_CANCEL_TOOL,
        json!({"job_id": job_id}),
    );
    let cancel_attempt = ActionAttemptId::new();
    let cancel_at = now_ms();
    prepare_action(
        &mut restarted,
        &task,
        &cancel_proposal,
        &cancel_pin,
        cancel_attempt,
        job_id,
        cancel_at,
    );
    let cancel_pin_replay = cancel_pin.clone();
    let cancel_observed_at = now_ms();
    let cancelled = restarted
        .run_durable_process_action(
            CumulativeWorkbenchTarget::directory(task.workbench_id),
            &restarted_manager,
            &catalog,
            &cancel_proposal,
            CumulativePreparedToolAction {
                pinned_attempt: cancel_pin,
                action_attempt_id: cancel_attempt,
                observed_at_ms: cancel_observed_at,
            },
        )
        .expect("cancel adopted process through cumulative facade");
    assert_eq!(cancelled.observation.status, ActionStatus::Passed);
    let cancelled_receipt = receipt(&cancelled);
    assert_eq!(cancelled_receipt.state, DurableProcessState::Cancelled);
    let final_worker = restarted
        .memory()
        .worker_lease_head(task.task_id, WorkerLane::Background)
        .expect("final process worker head");
    let final_checkpoint_id = final_worker.last_checkpoint_id.expect("final checkpoint");
    let final_checkpoint = restarted
        .memory()
        .worker_checkpoint_record(final_checkpoint_id)
        .expect("final process checkpoint");
    assert!(final_checkpoint.open_external_handles.is_empty());
    assert_eq!(final_checkpoint.current_action_attempt_id, None);
    let replayed_cancel = restarted
        .run_durable_process_action(
            CumulativeWorkbenchTarget::directory(task.workbench_id),
            &restarted_manager,
            &catalog,
            &cancel_proposal,
            CumulativePreparedToolAction {
                pinned_attempt: cancel_pin_replay,
                action_attempt_id: cancel_attempt,
                observed_at_ms: cancel_observed_at,
            },
        )
        .expect("replay exact settled process cancellation");
    assert_eq!(replayed_cancel.observation, cancelled.observation);
    assert!(!replayed_cancel.executor_was_called);
    assert!(matches!(
        (cancelled.append_outcome, replayed_cancel.append_outcome),
        (
            AppendOutcome::Appended { event_seq },
            AppendOutcome::Replayed {
                event_seq: replayed_seq
            }
        ) if event_seq == replayed_seq
    ));
    assert_eq!(
        restarted
            .memory()
            .worker_lease_head(task.task_id, WorkerLane::Background)
            .expect("worker after cancel replay")
            .last_checkpoint_id,
        Some(final_checkpoint_id)
    );
    assert_eq!(
        fs::read(source.join("README.md")).expect("owner source marker"),
        b"owner source remains unchanged\n"
    );
    assert!(!source.join("launches.log").exists());
    assert_eq!(
        restarted
            .memory()
            .action_attempt_head(cancel_attempt)
            .expect("observed cancellation attempt")
            .state,
        ActionAttemptState::Observed
    );
    restarted_manager
        .release(job_id, now_ms())
        .expect("release cancelled process unit");
    let health = restarted.verify().expect("verify cumulative platform");
    println!(
        "CUMULATIVE_DURABLE_PROCESS_QUALIFICATION={}",
        serde_json::to_string(&json!({
            "version": 1,
            "test": "cumulative_platform_adopts_one_exact_process_without_relaunch_and_cancels_it",
            "platform_identity_sha256": health.identity.integrity_sha256,
            "catalog_sha256": catalog.receipt().catalog_sha256,
            "catalog_tool_count": catalog.receipt().tool_count,
            "process_configuration_sha256": restarted_manager.configuration_sha256(),
            "process_isolation_sha256": restarted_manager.isolation_profile_sha256(),
            "job_id": job_id,
            "unit_name": cancelled_receipt.unit.unit_name,
            "invocation_id": original_invocation,
            "main_pid": original_pid,
            "restart_count": adopted.unit.restart_count,
            "start_attempt_id": start_attempt,
            "status_attempt_id": status_attempt,
            "cancel_attempt_id": cancel_attempt,
            "start_evidence_sha256": started.observation.evidence_sha256,
            "status_evidence_sha256": observed.observation.evidence_sha256,
            "cancel_evidence_sha256": cancelled.observation.evidence_sha256,
            "launch_marker_sha256": Sha256Digest::hash(b"launch\n"),
            "final_state": cancelled_receipt.state,
            "duplicate_launches": 0,
            "gpu_used": false,
            "network_used": false
        }))
        .expect("serialize qualification")
    );
}

#[test]
fn cumulative_process_facade_rejects_a_manager_outside_its_runtime_root() {
    let root = tempfile::tempdir().expect("root");
    let workspace = root.path().join("workspace");
    private_directory(&workspace);
    let platform_config = config(root.path().join("platform"));
    let platform = CumulativePlatform::open(&platform_config, 1).expect("platform");
    let helper = PathBuf::from("/usr/bin/true");
    let foreign_state = root.path().join("foreign-state");
    private_directory(&foreign_state);
    let profile = DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("fixture-supervisor", &helper),
        state_root: foreign_state.canonicalize().expect("foreign state"),
        evidence_root: platform.layout().evidence.canonicalize().expect("evidence"),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        control_timeout_ms: 5_000,
        stop_timeout_ms: 500,
        supervisor_startup_timeout_ms: 30_000,
        maximum_outer_runtime_ms: 65_200,
    };
    let manager = LinuxDurableProcessManager::new(profile).expect("foreign manager");
    let catalog = focused_catalog(&manager, 1);
    let (proposal, pin) = action_parts(
        &catalog,
        &manager,
        WorkbenchId::new(),
        PROCESS_JOB_STATUS_TOOL,
        json!({"job_id": JobId::new()}),
    );
    let mut platform = platform;
    assert!(matches!(
        platform.run_durable_process_action(
            CumulativeWorkbenchTarget::directory(WorkbenchId::new()),
            &manager,
            &catalog,
            &proposal,
            CumulativePreparedToolAction {
                pinned_attempt: pin,
                action_attempt_id: ActionAttemptId::new(),
                observed_at_ms: 2,
            },
        ),
        Err(CumulativePlatformError::ChangedToolRuntimeBinding)
    ));
}
