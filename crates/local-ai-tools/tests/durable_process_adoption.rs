#![cfg(target_os = "linux")]

use local_ai_controller::{
    ActionProposal, ActionReconciler, ActionStatus, Controller, SettledAction, ToolExecutor,
};
use local_ai_core::{
    ActionAttemptId, ActionId, BranchId, CapabilityGrant, CapabilityName, CapabilitySet, CapsuleId,
    CheckpointId, ConversationId, CorrelationId, DispositionId, EgressPolicy, EventId, GoalId,
    GrantBudget, IdempotencyKey, InboxEntryId, JobId, Locality, MessageId, OwnerId, PlanId,
    PlanNodeId, ProducerIdentity, ProfileId, ProjectId, ResourceId, ResourceScope, RetrySafety,
    SessionId, Sha256Digest, TaskId, ToolSchemaLimits, WorkerId, WorkerLeaseId,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_memory::{
    ActionAttemptDraft, ActionAttemptPreparation, ActiveTaskState, CapsuleDraft, ContextScope,
    ConversationCreate, Disposition, DispositionKind, DurableGoalDraft, EvidenceReference,
    GoalPlanStart, MemoryStore, MessageRole, NewMessage, PlanNodeDefinition, PlanNodeKind,
    PlanNodeStatus, PlanNodeTransition, PlanRevisionDraft, RevisionBoundFile,
    WorkerCheckpointCommit, WorkerCheckpointDraft, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    DurableProcessError, DurableProcessJobToolExecutor, DurableProcessReceipt,
    DurableProcessStartRequest, DurableProcessState, DurableProcessSupervisorProfile,
    DurableSupervisorOutcome, LedgerBoundDurableProcessJobToolExecutor, LinuxDurableProcessManager,
    PROCESS_JOB_CANCEL_TOOL, PROCESS_JOB_START_TOOL, PROCESS_JOB_STATUS_TOOL, PinnedExecutable,
    PinnedToolAttempt, ProcessRunRequest, ProcessSandboxProfile, ProcessToolIdentity,
    QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName, ToolVersion,
    durable_process_job_tool_registrations,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn private_directory(path: &Path) {
    fs::create_dir(path).expect("create private directory");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .expect("private directory permissions");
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
        maximum_timeout_ms: 30_000,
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

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("time fits")
}

fn identity(manager: &LinuxDurableProcessManager) -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "linux-durable-process-job-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"durable process-job adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: now_ms(),
            detail: format!("fixture supervisor {}", manager.profile().supervisor.sha256),
        },
    }
}

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(name).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:durable-process-fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(100),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: None,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_operation(
    controller: &mut Controller,
    manager: &LinuxDurableProcessManager,
    evidence: &EvidenceStore,
    catalog: &ToolCatalog,
    tool: &str,
    input: Value,
    action_attempt_id: ActionAttemptId,
    prepared_at_ms: i64,
    observed_at_ms: i64,
) -> SettledAction {
    let (proposal, attempt) = operation_parts(manager, catalog, tool, input);
    let mut executor = DurableProcessJobToolExecutor::new(
        manager,
        evidence,
        catalog,
        attempt,
        action_attempt_id,
        prepared_at_ms,
        observed_at_ms,
    );
    controller
        .run(&proposal, &mut executor, observed_at_ms)
        .expect("settled durable process operation")
}

fn operation_parts(
    manager: &LinuxDurableProcessManager,
    catalog: &ToolCatalog,
    tool: &str,
    input: Value,
) -> (ActionProposal, PinnedToolAttempt) {
    let required_grant = grant(tool);
    let action_id = ActionId::new();
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: tool.into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    let attempt = catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(tool).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attempt");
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

fn receipt(settled: &SettledAction) -> DurableProcessReceipt {
    serde_json::from_value(settled.observation.output.clone()).expect("durable process receipt")
}

fn json_sha256(value: &impl serde::Serialize) -> Sha256Digest {
    Sha256Digest::hash(&serde_json::to_vec(value).expect("canonical JSON"))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_stage6_start_attempt(
    database: &Path,
    evidence: &EvidenceStore,
    proposal: &ActionProposal,
    pinned: &PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    job_id: JobId,
    prepared_at_ms: i64,
) -> MemoryStore {
    let base = prepared_at_ms - 1_000;
    let mut memory = MemoryStore::open(database, base).expect("Stage 6 memory store");
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let scope = ContextScope {
        owner_id: OwnerId::new(),
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        conversation_id: Some(conversation_id),
    };
    memory
        .create_conversation(&ConversationCreate {
            conversation_id,
            initial_branch_id: branch_id,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms: base,
        })
        .expect("Stage 6 conversation");
    let source_message_id = MessageId::new();
    let (_, inbox, _) = memory
        .enqueue_owner_message(
            &NewMessage {
                message_id: source_message_id,
                conversation_id,
                branch_id,
                role: MessageRole::Owner,
                content: "Run one restart-safe exact background process.".into(),
                occurred_at_ms: base + 10,
                parent_message_id: None,
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            base + 10,
        )
        .expect("Stage 6 owner message");
    let goal_id = GoalId::new();
    let plan_id = PlanId::new();
    let node_id = PlanNodeId::new();
    let task_id = TaskId::new();
    let disposition_id = DispositionId::new();
    let start = memory
        .start_durable_goal(&GoalPlanStart {
            scope: scope.clone(),
            disposition: Disposition {
                disposition_id,
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::AmendActive,
                goal_id: Some(goal_id),
                plan_id: Some(plan_id),
                plan_revision: Some(1),
                occurred_at_ms: base + 20,
                rationale: "bind the exact process action to an immutable owner goal".into(),
            },
            goal: DurableGoalDraft {
                goal_id,
                owner_id: scope.owner_id,
                profile_id: scope.profile_id,
                project_id: scope.project_id,
                conversation_id,
                task_id,
                source_message_id,
                immutable_objective: "Run one restart-safe exact background process.".into(),
                success_criteria: vec!["Independent evidence observes the exact process.".into()],
                constraints: vec!["Do not replay an ambiguous external effect.".into()],
                non_goals: vec!["No hosted inference.".into()],
                created_at_ms: base + 20,
            },
            plan: PlanRevisionDraft {
                plan_id,
                goal_id,
                revision: 1,
                previous_revision: None,
                previous_integrity_sha256: None,
                source_disposition_id: disposition_id,
                reason: "one evidence-bound process node".into(),
                budgets: BTreeMap::from([("attempts".into(), 2), ("wall_seconds".into(), 300)]),
                nodes: vec![PlanNodeDefinition {
                    node_id,
                    parent_node_id: None,
                    dependencies: Vec::new(),
                    kind: PlanNodeKind::Task,
                    objective: "Launch and reconcile the exact unit.".into(),
                    editable_scope: vec!["workspace".into()],
                    expected_artifacts: vec!["reconciled.txt".into()],
                    verification_keys: vec!["durable-process-result".into()],
                    capability_requirements: vec![PROCESS_JOB_START_TOOL.into()],
                    tool_focus: None,
                    resource_requirements: vec!["cpu".into()],
                    attempt_limit: 2,
                    completion_audit_required: true,
                }],
                created_at_ms: base + 30,
            },
            event_id: EventId::new(),
        })
        .expect("Stage 6 goal and plan");
    let capsule = memory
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
                    accepted_steps: vec!["exact process action accepted".into()],
                    pending_steps: vec!["independent verification".into()],
                    workspace_revision: "durable-process-live-revision-1".into(),
                    important_files: vec![RevisionBoundFile {
                        relative_path: "reconciled.txt".into(),
                        workspace_revision: "durable-process-live-revision-1".into(),
                        sha256: Sha256Digest::hash(b"expected-after-process"),
                    }],
                    evidence: vec![EvidenceReference {
                        evidence_id: "fixture-source".into(),
                        sha256: evidence
                            .put_bytes(b"Stage 6 durable process fixture")
                            .expect("fixture evidence")
                            .sha256,
                        bytes: 31,
                    }],
                    failed_checks: Vec::new(),
                    unresolved_actions: vec![format!("job:{job_id}")],
                    open_drafts: Vec::new(),
                    background_processes: vec![format!("job:{job_id}")],
                    remaining_budgets: BTreeMap::from([("attempts".into(), 2)]),
                },
                expected_previous_capsule: None,
                expected_previous_workspace_revision: None,
                created_at_ms: base + 40,
            },
            evidence,
        )
        .expect("Stage 6 capsule");
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    memory
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "durable-process-live-controller".into(),
            executable_sha256: Sha256Digest::hash(b"durable-process-live-controller-v1"),
            host_boot_sha256: Sha256Digest::hash(b"live-host-boot"),
            registered_at_ms: base + 50,
        })
        .expect("Stage 6 worker");
    memory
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
                plan_integrity_sha256: start.plan.integrity_sha256,
                expected_generation: 0,
                claimed_at_ms: base + 60,
                expires_at_ms: prepared_at_ms + 180_000,
                hard_deadline_at_ms: prepared_at_ms + 240_000,
                reconciliation: Vec::new(),
            },
            evidence,
        )
        .expect("Stage 6 worker lease");
    memory
        .transition_plan_node(
            &PlanNodeTransition {
                event_id: EventId::new(),
                plan_id,
                plan_revision: 1,
                node_id,
                expected_status: PlanNodeStatus::Ready,
                status: PlanNodeStatus::InProgress,
                occurred_at_ms: base + 70,
                workspace_revision: Some("durable-process-live-revision-1".into()),
                evidence: Vec::new(),
                rationale: "start exact durable process attempt".into(),
            },
            evidence,
        )
        .expect("Stage 6 active plan node");
    let lease = memory
        .worker_lease_head(task_id, WorkerLane::Background)
        .expect("Stage 6 worker head");
    let checkpoint = memory
        .commit_worker_checkpoint(
            &WorkerCheckpointCommit {
                event_id: EventId::new(),
                checkpoint: WorkerCheckpointDraft {
                    checkpoint_id: CheckpointId::new(),
                    lease_id,
                    worker_id,
                    task_id,
                    lane: WorkerLane::Background,
                    generation: 1,
                    expected_transition_count: lease.transition_count,
                    plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: start.plan.integrity_sha256,
                    capsule_id: capsule.capsule_id,
                    capsule_integrity_sha256: capsule.integrity_sha256,
                    expected_previous_checkpoint_id: lease.last_checkpoint_id,
                    expected_previous_checkpoint_sha256: lease.last_checkpoint_sha256,
                    current_action_attempt_id: Some(action_attempt_id),
                    open_external_handles: vec![format!("job:{job_id}")],
                    remaining_budgets: BTreeMap::from([
                        ("attempts".into(), 1),
                        ("wall_seconds".into(), 240),
                    ]),
                    created_at_ms: base + 80,
                },
            },
            evidence,
        )
        .expect("Stage 6 attempt checkpoint");
    memory
        .prepare_action_attempt(&ActionAttemptPreparation {
            event_id: EventId::new(),
            attempt: ActionAttemptDraft {
                model_origin: None,
                attempt_id: action_attempt_id,
                controller_action_id: proposal.action_id,
                task_id,
                lane: WorkerLane::Background,
                worker_id,
                lease_id,
                lease_generation: 1,
                plan_id,
                plan_revision: 1,
                plan_integrity_sha256: start.plan.integrity_sha256,
                node_id,
                node_attempt_count: 1,
                checkpoint_id: Some(checkpoint.checkpoint.checkpoint_id),
                checkpoint_sha256: Some(checkpoint.checkpoint.integrity_sha256),
                workspace_revision: "durable-process-live-revision-1".into(),
                workspace_state_sha256: Sha256Digest::hash(b"durable-process-live-state-v1"),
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
                budgets: BTreeMap::from([("attempts".into(), 1), ("wall_seconds".into(), 120)]),
                prepared_at_ms,
                hard_deadline_at_ms: prepared_at_ms + 120_000,
            },
        })
        .expect("canonical Stage 6 action attempt");
    memory
}

fn cgroup_pids(control_group: &str) -> Vec<u32> {
    let path = Path::new("/sys/fs/cgroup")
        .join(control_group.trim_start_matches('/'))
        .join("cgroup.procs");
    match fs::read_to_string(path) {
        Ok(value) => value
            .lines()
            .map(|line| line.parse().expect("numeric cgroup PID"))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read exact cgroup processes: {error}"),
    }
}

struct UnitCleanup(Vec<String>);

impl Drop for UnitCleanup {
    fn drop(&mut self) {
        for unit in &self.0 {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "stop", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "reset-failed", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[derive(Debug)]
struct SimulatedControllerCrash;

impl fmt::Display for SimulatedControllerCrash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("simulated controller interruption after external effect")
    }
}

impl Error for SimulatedControllerCrash {}

struct CrashAfterEffect<'a>(DurableProcessJobToolExecutor<'a>);

impl ToolExecutor for CrashAfterEffect<'_> {
    type Error = SimulatedControllerCrash;

    fn execute(
        &mut self,
        proposal: &ActionProposal,
    ) -> Result<local_ai_controller::ActionObservation, Self::Error> {
        self.0
            .execute(proposal)
            .expect("external effect completed before simulated crash");
        Err(SimulatedControllerCrash)
    }
}

#[test]
#[ignore = "requires exact user-systemd, Bubblewrap, and freshly built supervisor/sandbox binaries"]
#[allow(clippy::too_many_lines)]
fn controller_restart_adopts_exact_process_and_cancellation_removes_descendants() {
    let root = tempfile::tempdir().expect("root");
    let workspace = root.path().join("workspace");
    let state = root.path().join("state");
    let evidence_root = root.path().join("evidence");
    private_directory(&workspace);
    private_directory(&state);
    private_directory(&evidence_root);
    let evidence = EvidenceStore::open(&evidence_root).expect("evidence store");
    let helper = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("sandbox helper path"),
    );
    let supervisor = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_PROCESS_SUPERVISOR").expect("supervisor path"),
    );
    let profile = DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("local-ai-process-supervisor", &supervisor),
        state_root: state.canonicalize().expect("state"),
        evidence_root: evidence_root.canonicalize().expect("evidence"),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        control_timeout_ms: 5_000,
        stop_timeout_ms: 500,
        supervisor_startup_timeout_ms: 30_000,
        maximum_outer_runtime_ms: 65_200,
    };

    let completed_job = JobId::new();
    let failed_job = JobId::new();
    let recovery_job = JobId::new();
    let cancelled_job = JobId::new();
    let interrupted_launch_job = JobId::new();
    let completed_unit = format!("local-ai-job-{completed_job}.service");
    let failed_unit = format!("local-ai-job-{failed_job}.service");
    let recovery_unit = format!("local-ai-job-{recovery_job}.service");
    let cancelled_unit = format!("local-ai-job-{cancelled_job}.service");
    let interrupted_launch_unit = format!("local-ai-job-{interrupted_launch_job}.service");
    let _cleanup = UnitCleanup(vec![
        completed_unit,
        failed_unit,
        recovery_unit,
        cancelled_unit,
        interrupted_launch_unit,
    ]);
    let manager = LinuxDurableProcessManager::new(profile.clone()).expect("manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in durable_process_job_tool_registrations(&identity(&manager), &manager)
        .expect("registrations")
    {
        catalog.register(registration).expect("register");
    }
    let grants = [
        grant(PROCESS_JOB_START_TOOL),
        grant(PROCESS_JOB_STATUS_TOOL),
        grant(PROCESS_JOB_CANCEL_TOOL),
    ];
    let mut controller = Controller::new(
        Ledger::open(root.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new(grants),
        ProducerIdentity {
            adapter: "durable-process-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let completed_attempt = ActionAttemptId::new();
    let prepared_at = now_ms();
    let started = run_operation(
        &mut controller,
        &manager,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": completed_job,
            "process": {
                "program": "bash",
                "arguments": [
                    "-c",
                    "sleep 0.5; printf '%s\\n' \"$LOCAL_AI_DURABLE_MARKER\" > environment.txt; printf 'restart-safe\\n' > survived.txt; printf 'supervisor-ok\\n'"
                ],
                "working_directory": null,
                "environment": {"LOCAL_AI_DURABLE_MARKER": "restart-safe-env"},
                "timeout_ms": 5000
            }
        }),
        completed_attempt,
        prepared_at,
        now_ms(),
    );
    assert_eq!(started.observation.status, ActionStatus::Passed);
    evidence
        .verify(started.observation.evidence_sha256.expect("start evidence"))
        .expect("retained start observation");
    let launched = receipt(&started);
    assert_eq!(launched.action_attempt_id, completed_attempt);
    assert!(matches!(
        launched.state,
        DurableProcessState::Running | DurableProcessState::Finished
    ));
    drop(manager);

    let restarted = LinuxDurableProcessManager::new(profile.clone()).expect("restarted manager");
    let status_at = now_ms();
    let mut completed_status = run_operation(
        &mut controller,
        &restarted,
        &evidence,
        &catalog,
        PROCESS_JOB_STATUS_TOOL,
        json!({"job_id": completed_job}),
        ActionAttemptId::new(),
        status_at,
        status_at,
    );
    let mut completed = receipt(&completed_status);
    for _ in 0..100 {
        if completed.state == DurableProcessState::Finished {
            break;
        }
        thread::sleep(Duration::from_millis(25));
        let observed_at = now_ms();
        completed_status = run_operation(
            &mut controller,
            &restarted,
            &evidence,
            &catalog,
            PROCESS_JOB_STATUS_TOOL,
            json!({"job_id": completed_job}),
            ActionAttemptId::new(),
            observed_at,
            observed_at,
        );
        completed = receipt(&completed_status);
    }
    assert_eq!(completed.state, DurableProcessState::Finished);
    assert_eq!(completed_status.observation.status, ActionStatus::Passed);
    evidence
        .verify(
            completed_status
                .observation
                .evidence_sha256
                .expect("status evidence"),
        )
        .expect("retained status observation");
    let result = completed.result.as_ref().expect("terminal result");
    let DurableSupervisorOutcome::Process(output) = &result.outcome else {
        panic!("expected process output")
    };
    assert_eq!(output.exit_code, Some(0), "process output: {output:#?}");
    assert_eq!(output.termination, "completed");
    evidence
        .verify(output.stdout.retained_evidence_sha256)
        .expect("stdout evidence");
    assert_eq!(
        fs::read_to_string(workspace.join("survived.txt")).expect("survived file"),
        "restart-safe\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("environment.txt")).expect("environment file"),
        "restart-safe-env\n",
        "the immutable durable request must carry its bounded non-secret environment"
    );
    let released = restarted
        .release(completed_job, now_ms())
        .expect("release completed unit");
    assert!(!matches!(
        released.unit.active_state.as_str(),
        "active" | "activating" | "reloading"
    ));

    let failed_attempt = ActionAttemptId::new();
    let failed_prepared_at = now_ms();
    let failed_start = run_operation(
        &mut controller,
        &restarted,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": failed_job,
            "process": {
                "program": "bash",
                "arguments": [
                    "-c",
                    "sleep 0.5; printf 'attempt-one-failed\\n' > failed-attempt.txt; exit 23"
                ],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 5000
            }
        }),
        failed_attempt,
        failed_prepared_at,
        now_ms(),
    );
    assert_eq!(failed_start.observation.status, ActionStatus::Passed);
    let mut failed = receipt(&failed_start);
    assert_eq!(failed.action_attempt_id, failed_attempt);
    assert_eq!(failed.state, DurableProcessState::Running);
    let failed_invocation = failed.unit.invocation_id.clone();
    let failed_control_group = failed.unit.control_group.clone();
    let mut failed_status = None;
    for _ in 0..200 {
        thread::sleep(Duration::from_millis(25));
        let observed_at = now_ms();
        let status = run_operation(
            &mut controller,
            &restarted,
            &evidence,
            &catalog,
            PROCESS_JOB_STATUS_TOOL,
            json!({"job_id": failed_job}),
            ActionAttemptId::new(),
            observed_at,
            observed_at,
        );
        failed = receipt(&status);
        if failed.state == DurableProcessState::Failed {
            failed_status = Some(status);
            break;
        }
    }
    let failed_status = failed_status.expect("running process must settle as a retained failure");
    assert_eq!(
        failed_status.observation.status,
        ActionStatus::Passed,
        "the status observation succeeded even though the observed task failed"
    );
    assert_eq!(failed.action_attempt_id, failed_attempt);
    assert_eq!(failed.unit.invocation_id, failed_invocation);
    assert_eq!(failed.unit.restart_count, 0);
    evidence
        .verify(
            failed_status
                .observation
                .evidence_sha256
                .expect("failed status evidence"),
        )
        .expect("failed status evidence verifies");
    let failed_result = failed.result.as_ref().expect("failed process result");
    let DurableSupervisorOutcome::Process(failed_output) = &failed_result.outcome else {
        panic!("failed task must retain the exact process outcome")
    };
    assert_eq!(failed_output.termination, "completed");
    assert_eq!(failed_output.exit_code, Some(23));
    assert_eq!(failed_output.exit_signal, None);
    assert_eq!(
        fs::read_to_string(workspace.join("failed-attempt.txt")).expect("failed-attempt artifact"),
        "attempt-one-failed\n"
    );
    restarted
        .release(failed_job, now_ms())
        .expect("release failed unit");
    assert!(
        cgroup_pids(&failed_control_group).is_empty(),
        "failed attempt cgroup still owns processes"
    );

    let recovery_attempt = ActionAttemptId::new();
    assert_ne!(recovery_attempt, failed_attempt);
    let recovery_prepared_at = now_ms();
    let recovery_start = run_operation(
        &mut controller,
        &restarted,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": recovery_job,
            "process": {
                "program": "bash",
                "arguments": [
                    "-c",
                    "sleep 0.2; printf 'attempt-two-passed\\n' > recovered-attempt.txt; printf 'recovered\\n'"
                ],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 5000
            }
        }),
        recovery_attempt,
        recovery_prepared_at,
        now_ms(),
    );
    assert_eq!(recovery_start.observation.status, ActionStatus::Passed);
    let mut recovered_attempt_receipt = receipt(&recovery_start);
    assert_eq!(
        recovered_attempt_receipt.action_attempt_id,
        recovery_attempt
    );
    assert_eq!(
        recovered_attempt_receipt.state,
        DurableProcessState::Running
    );
    assert_ne!(
        recovered_attempt_receipt.unit.invocation_id,
        failed_invocation
    );
    let recovery_control_group = recovered_attempt_receipt.unit.control_group.clone();
    let mut recovery_status = None;
    for _ in 0..200 {
        thread::sleep(Duration::from_millis(25));
        let observed_at = now_ms();
        let status = run_operation(
            &mut controller,
            &restarted,
            &evidence,
            &catalog,
            PROCESS_JOB_STATUS_TOOL,
            json!({"job_id": recovery_job}),
            ActionAttemptId::new(),
            observed_at,
            observed_at,
        );
        recovered_attempt_receipt = receipt(&status);
        if recovered_attempt_receipt.state == DurableProcessState::Finished {
            recovery_status = Some(status);
            break;
        }
    }
    let recovery_status = recovery_status.expect("new authorized attempt must finish");
    assert_eq!(recovery_status.observation.status, ActionStatus::Passed);
    assert_eq!(
        recovered_attempt_receipt.action_attempt_id,
        recovery_attempt
    );
    assert_eq!(recovered_attempt_receipt.unit.restart_count, 0);
    let recovery_result = recovered_attempt_receipt
        .result
        .as_ref()
        .expect("recovery result");
    let DurableSupervisorOutcome::Process(recovery_output) = &recovery_result.outcome else {
        panic!("recovery task must retain the exact process outcome")
    };
    assert_eq!(recovery_output.termination, "completed");
    assert_eq!(recovery_output.exit_code, Some(0));
    assert_eq!(recovery_output.exit_signal, None);
    assert_eq!(
        fs::read_to_string(workspace.join("recovered-attempt.txt"))
            .expect("recovered-attempt artifact"),
        "attempt-two-passed\n"
    );
    restarted
        .release(recovery_job, now_ms())
        .expect("release recovery unit");
    assert!(
        cgroup_pids(&recovery_control_group).is_empty(),
        "recovery attempt cgroup still owns processes"
    );

    let cancellation_prepared_at = now_ms();
    let cancellation_started = run_operation(
        &mut controller,
        &restarted,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": cancelled_job,
            "process": {
                "program": "bash",
                "arguments": ["-c", "trap '' TERM; sleep 30 & wait"],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 30000
            }
        }),
        ActionAttemptId::new(),
        cancellation_prepared_at,
        now_ms(),
    );
    assert_eq!(
        cancellation_started.observation.status,
        ActionStatus::Passed
    );
    let mut running = receipt(&cancellation_started);
    let mut owned_pids = Vec::new();
    for _ in 0..400 {
        owned_pids = cgroup_pids(&running.unit.control_group);
        if running.state == DurableProcessState::Running && owned_pids.len() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(25));
        running = restarted
            .reconcile(cancelled_job, now_ms())
            .expect("poll cancellation job");
    }
    assert_eq!(running.state, DurableProcessState::Running);
    assert!(owned_pids.len() >= 2, "expected supervisor descendants");
    let control_group = running.unit.control_group.clone();
    let supervisor_pid = running.unit.main_pid;
    let cancelled_at = now_ms();
    let cancelled_action = run_operation(
        &mut controller,
        &restarted,
        &evidence,
        &catalog,
        PROCESS_JOB_CANCEL_TOOL,
        json!({"job_id": cancelled_job}),
        ActionAttemptId::new(),
        cancelled_at,
        cancelled_at,
    );
    assert_eq!(cancelled_action.observation.status, ActionStatus::Passed);
    let cancelled = receipt(&cancelled_action);
    assert_eq!(cancelled.state, DurableProcessState::Cancelled);
    assert!(!Path::new(&format!("/proc/{supervisor_pid}")).exists());
    assert!(
        cgroup_pids(&control_group).is_empty(),
        "exact unit cgroup still owns processes after cancellation"
    );
    restarted
        .release(cancelled_job, now_ms())
        .expect("release cancelled unit");

    let interrupted_attempt = ActionAttemptId::new();
    let interrupted_prepared_at = now_ms();
    let (interrupted_proposal, interrupted_pinned) = operation_parts(
        &restarted,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": interrupted_launch_job,
            "process": {
                "program": "bash",
                "arguments": [
                    "-c",
                    "sleep 0.2; printf 'interrupted-launch-safe\\n' > reconciled.txt"
                ],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 5000
            }
        }),
    );
    let interrupted_action_id = interrupted_proposal.action_id;
    let interrupted_reconciliation_pin = interrupted_pinned.clone();
    let attempt_database = root.path().join("stage6-process-attempt.sqlite3");
    let attempt_memory = prepare_stage6_start_attempt(
        &attempt_database,
        &evidence,
        &interrupted_proposal,
        &interrupted_pinned,
        interrupted_attempt,
        interrupted_launch_job,
        interrupted_prepared_at,
    );
    let interrupted_observed_at = now_ms();
    let interrupted_executor = DurableProcessJobToolExecutor::new(
        &restarted,
        &evidence,
        &catalog,
        interrupted_pinned,
        interrupted_attempt,
        interrupted_prepared_at,
        interrupted_observed_at,
    );
    let mut crashing_executor = CrashAfterEffect(interrupted_executor);
    assert!(
        controller
            .run(
                &interrupted_proposal,
                &mut crashing_executor,
                interrupted_observed_at,
            )
            .is_err(),
        "fixture must leave the controller action running after the effect"
    );
    let pre_restart_observation = restarted
        .reconcile(interrupted_launch_job, now_ms())
        .expect("observe interrupted external launch");
    assert_ne!(pre_restart_observation.state, DurableProcessState::Prepared);
    let pre_restart_invocation = pre_restart_observation.unit.invocation_id.clone();
    drop(attempt_memory);
    drop(controller);
    drop(restarted);

    let recovered = LinuxDurableProcessManager::new(profile.clone()).expect("recovered manager");
    let mut recovered_memory =
        MemoryStore::open(&attempt_database, now_ms()).expect("reopened Stage 6 attempt store");
    let mut recovered_controller = Controller::new(
        Ledger::open(root.path().join("ledger.db"), 1).expect("reopened ledger"),
        CapabilitySet::new([
            grant(PROCESS_JOB_START_TOOL),
            grant(PROCESS_JOB_STATUS_TOOL),
            grant(PROCESS_JOB_CANCEL_TOOL),
        ]),
        ProducerIdentity {
            adapter: "durable-process-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let reconciled_at = now_ms();
    let mut reconciler = LedgerBoundDurableProcessJobToolExecutor::new(
        &recovered,
        &evidence,
        &catalog,
        &mut recovered_memory,
        interrupted_reconciliation_pin,
        interrupted_attempt,
        reconciled_at,
    );
    let reconciled_action = recovered_controller
        .reconcile_action(interrupted_action_id, &mut reconciler, reconciled_at)
        .expect("reconcile interrupted launch without replay");
    assert_eq!(reconciled_action.observation.status, ActionStatus::Passed);
    let reconciled_receipt: DurableProcessReceipt =
        serde_json::from_value(reconciled_action.observation.output.clone())
            .expect("reconciled receipt");
    assert_eq!(reconciled_receipt.action_attempt_id, interrupted_attempt);
    assert_eq!(
        reconciled_receipt.unit.invocation_id, pre_restart_invocation,
        "reconciliation must adopt the original unit invocation"
    );
    assert_eq!(reconciled_receipt.unit.restart_count, 0);
    evidence
        .verify(
            reconciled_action
                .observation
                .evidence_sha256
                .expect("reconciliation evidence"),
        )
        .expect("retained reconciliation evidence");
    drop(reconciler);
    assert_eq!(
        recovered_memory
            .action_attempt_head(interrupted_attempt)
            .expect("ledger-bound process attempt head")
            .state,
        local_ai_memory::ActionAttemptState::Observed
    );
    let mut wrong_pin = operation_parts(
        &recovered,
        &catalog,
        PROCESS_JOB_START_TOOL,
        interrupted_proposal.input.clone(),
    )
    .1;
    wrong_pin.action_id = interrupted_action_id;
    wrong_pin.arguments_sha256 = Sha256Digest::hash(b"changed durable process arguments");
    let mut wrong_binding = LedgerBoundDurableProcessJobToolExecutor::new(
        &recovered,
        &evidence,
        &catalog,
        &mut recovered_memory,
        wrong_pin,
        interrupted_attempt,
        now_ms(),
    );
    assert!(
        wrong_binding.reconcile(&interrupted_proposal).is_err(),
        "a changed catalog pin must not reuse canonical attempt authority"
    );
    drop(wrong_binding);
    let mut reconciled_terminal = recovered
        .reconcile(interrupted_launch_job, now_ms())
        .expect("observe reconciled job");
    for _ in 0..100 {
        if reconciled_terminal.state == DurableProcessState::Finished {
            break;
        }
        thread::sleep(Duration::from_millis(25));
        reconciled_terminal = recovered
            .reconcile(interrupted_launch_job, now_ms())
            .expect("poll reconciled job");
    }
    assert_eq!(reconciled_terminal.state, DurableProcessState::Finished);
    recovered
        .release(interrupted_launch_job, now_ms())
        .expect("release reconciled unit");
    assert_eq!(
        fs::read_to_string(workspace.join("reconciled.txt")).expect("reconciled artifact"),
        "interrupted-launch-safe\n"
    );

    let interrupted_prepare_job = JobId::new();
    let interrupted_directory = state.join(interrupted_prepare_job.to_string());
    private_directory(&interrupted_directory);
    let interrupted_request = DurableProcessStartRequest {
        job_id: interrupted_prepare_job,
        action_attempt_id: ActionAttemptId::new(),
        process: ProcessRunRequest {
            program: "bash".into(),
            arguments: vec!["-c".into(), "printf 'prepared-only\\n'".into()],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 1_000,
        },
        execution_workspace_root: None,
    };
    let interrupted_at = now_ms();
    let recovered_prepare = recovered
        .prepare(&interrupted_request, interrupted_at)
        .expect("recover empty preparation directory");
    assert_eq!(recovered_prepare.state, DurableProcessState::Prepared);
    assert_eq!(
        recovered
            .prepare(&interrupted_request, interrupted_at)
            .expect("exact preparation replay"),
        recovered_prepare
    );
    let mut changed_replay = interrupted_request.clone();
    changed_replay.process.arguments.push("changed".into());
    assert!(matches!(
        recovered.prepare(&changed_replay, interrupted_at),
        Err(DurableProcessError::ChangedReplay)
    ));
    let mut environment_request = interrupted_request.clone();
    environment_request.job_id = JobId::new();
    environment_request
        .process
        .environment
        .insert("LOCAL_AI_TEST_MARKER".into(), "persisted-intent".into());
    let environment_prepared_at = now_ms();
    let environment_receipt = recovered
        .prepare(&environment_request, environment_prepared_at)
        .expect("prepare exact bounded environment");
    assert_eq!(environment_receipt.state, DurableProcessState::Prepared);
    assert_eq!(
        recovered
            .prepare(&environment_request, environment_prepared_at)
            .expect("exact environment preparation replay"),
        environment_receipt
    );
    environment_request
        .process
        .environment
        .insert("LOCAL_AI_TEST_MARKER".into(), "changed-intent".into());
    assert!(matches!(
        recovered.prepare(&environment_request, environment_prepared_at),
        Err(DurableProcessError::ChangedReplay)
    ));
    let request_path = interrupted_directory.join("request.json");
    let request_text = fs::read_to_string(&request_path).expect("prepared request");
    fs::write(
        &request_path,
        request_text.replacen("\"bash\"", "\"zash\"", 1),
    )
    .expect("tamper request fixture");
    assert!(matches!(
        recovered.reconcile(interrupted_prepare_job, now_ms()),
        Err(DurableProcessError::IntegrityMismatch)
    ));
}

#[test]
#[ignore = "requires exact user-systemd, Bubblewrap, and freshly built supervisor/sandbox binaries"]
fn background_progress_observes_exit_without_model_status_calls() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let state = root.path().join("state");
    let evidence = root.path().join("evidence");
    for p in [&workspace, &state, &evidence] {
        private_directory(p)
    }
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let supervisor = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_PROCESS_SUPERVISOR").unwrap());
    let profile = DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("local-ai-process-supervisor", &supervisor),
        state_root: state.canonicalize().unwrap(),
        evidence_root: evidence.canonicalize().unwrap(),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        control_timeout_ms: 5000,
        stop_timeout_ms: 500,
        supervisor_startup_timeout_ms: 30000,
        maximum_outer_runtime_ms: 65200,
    };
    let manager = LinuxDurableProcessManager::new(profile.clone()).unwrap();
    let id = JobId::new();
    let _cleanup = UnitCleanup(vec![format!("local-ai-job-{id}.service")]);
    let request = DurableProcessStartRequest {
        job_id: id,
        action_attempt_id: ActionAttemptId::new(),
        execution_workspace_root: None,
        process: ProcessRunRequest {
            program: "bash".into(),
            arguments: vec![
                "-c".into(),
                "printf 'training tick\\n'; sleep 7; printf 'training done\\n'; exit 3".into(),
            ],
            working_directory: Some(".".into()),
            environment: BTreeMap::new(),
            timeout_ms: 20000,
        },
    };
    manager.prepare(&request, now_ms()).unwrap();
    manager.launch(id, now_ms()).unwrap();
    let path = state.join(id.to_string()).join("progress.json");
    // Include supervisor startup/identity verification, then the bounded child runtime.
    let deadline = std::time::Instant::now() + Duration::from_secs(65);
    let mut saw_pending = false;
    loop {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(snapshot) = serde_json::from_slice::<Value>(&bytes)
        {
            assert_eq!(snapshot["requirements_verified"], false);
            if snapshot["outcome"] == "pending" {
                saw_pending = true;
            }
            if snapshot["outcome"] == "completion_observed" {
                assert!(
                    saw_pending,
                    "launch and completion must be distinct observations"
                );
                assert_eq!(snapshot["receipt"]["state"], "failed");
                assert_eq!(
                    snapshot["receipt"]["result"]["outcome"]["value"]["exit_code"],
                    3
                );
                assert!(
                    snapshot["stdout_tail"]
                        .as_str()
                        .unwrap()
                        .contains("training done")
                );
                break;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "background watcher never published terminal outcome: {:?}; files: {:?}",
            fs::read_to_string(&path),
            fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>()
        );
        thread::sleep(Duration::from_millis(100));
    }
    drop(manager);
    let restored = LinuxDurableProcessManager::new(profile).unwrap();
    assert_eq!(
        restored.reconcile(id, now_ms()).unwrap().state,
        DurableProcessState::Failed
    );
}
