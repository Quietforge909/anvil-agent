#![cfg(windows)]
//! Positive native ledger custody/recovery with actual process and ConPTY effects.
//! Component checks only; no model inference or full-platform qualification.
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{
    ActionAttemptId, ActionId, BranchId, CapabilityGrant, CapabilityName, CapsuleId, CheckpointId,
    ConversationId, CorrelationId, DispositionId, EventId, GoalId, GrantBudget, IdempotencyKey,
    InboxEntryId, MessageId, OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, ResourceId,
    ResourceScope, RetrySafety, SessionId, Sha256Digest, TaskId, TerminalSessionId,
    ToolSchemaLimits, WorkerId, WorkerLeaseId,
};
use local_ai_host::private_fs;
use local_ai_memory::{
    ActionAttemptDraft, ActionAttemptExecutionPin, ActionAttemptPreparation, ActionAttemptState,
    ActiveTaskState, CapsuleDraft, ContextScope, ConversationCreate, Disposition, DispositionKind,
    DurableGoalDraft, EvidenceReference, GoalPlanStart, MemoryStore, MessageRole, NewMessage,
    PlanNodeDefinition, PlanNodeKind, PlanNodeStatus, PlanNodeTransition, PlanRevisionDraft,
    RevisionBoundFile, WorkerCheckpointCommit, WorkerCheckpointDraft, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::process::native_windows::{
    WindowsDurableTerminalManager, WindowsProcessManager, WindowsProcessProfile,
    WindowsTerminalSupervisorProfile,
    process_ledger::LedgerBoundWindowsDurableProcessJobToolExecutor,
    terminal_tools::{
        self, LedgerBoundWindowsDurableTerminalToolExecutor, WindowsDurableTerminalToolExecutor,
    },
    tools::{self, NativeProcessToolExecutor},
};
use local_ai_tools::process::{PinnedExecutable, ProcessToolIdentity, WindowsAccessMode};
use local_ai_tools::{
    PinnedToolAttempt, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolVersion,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const PROCESS_SUPERVISOR: &str = env!("CARGO_BIN_EXE_local-ai-process-supervisor");
const TERMINAL_SUPERVISOR: &str = env!("CARGO_BIN_EXE_local-ai-terminal-supervisor");
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn json_sha256(value: &impl serde::Serialize) -> Sha256Digest {
    Sha256Digest::hash(&serde_json::to_vec(value).unwrap())
}
fn pin(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().unwrap();
    PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path).unwrap()),
        path,
    }
}
struct Fixture {
    process: WindowsProcessManager,
    terminal: WindowsDurableTerminalManager,
    evidence: EvidenceStore,
    work: PathBuf,
    runs: RefCell<Vec<ActionAttemptId>>,
    terminals: RefCell<Vec<TerminalSessionId>>,
    root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        private_fs::restrict(root.path()).unwrap();
        let work = root.path().join("shared native ledger project");
        private_fs::create_directory(&work).unwrap();
        let work = work.canonicalize().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let worker = PathBuf::from(
            std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_WORKER")
                .expect("explicit pinned native adapter fixture"),
        );
        let chat = ConversationId::new();
        let process = WindowsProcessManager::new(WindowsProcessProfile {
            version: 1,
            chat_id: chat,
            mode: WindowsAccessMode::Full,
            workspace_root: Some(work.clone()),
            state_root: root.path().join("process-state"),
            evidence_root: evidence.root().to_path_buf(),
            worker: pin("native-worker", &worker),
            supervisor: pin("process-supervisor", Path::new(PROCESS_SUPERVISOR)),
            shells: vec![],
            project_access: None,
            maximum_timeout_ms: 3600000,
        })
        .unwrap();
        let system = local_ai_host::windows_text::system_directory().unwrap();
        let powershell = system.join("WindowsPowerShell/v1.0/powershell.exe");
        let terminal = WindowsDurableTerminalManager::new(WindowsTerminalSupervisorProfile {
            version: 1,
            chat_id: chat,
            mode: WindowsAccessMode::Full,
            workspace_root: work.clone(),
            state_root: root.path().join("terminal-state"),
            evidence_root: evidence.root().to_path_buf(),
            supervisor: pin("terminal-supervisor", Path::new(TERMINAL_SUPERVISOR)),
            programs: BTreeMap::from([("powershell".into(), pin("powershell", &powershell))]),
            fixed_environment: BTreeMap::from([(
                "SystemRoot".into(),
                std::env::var("SystemRoot").unwrap(),
            )]),
            maximum_input_bytes: 1024 * 1024,
            maximum_output_bytes: 64 * 1024,
            terminate_grace_ms: 2000,
            control_timeout_ms: 60000,
        })
        .unwrap();
        Self {
            process,
            terminal,
            evidence,
            work,
            runs: RefCell::new(vec![]),
            terminals: RefCell::new(vec![]),
            root,
        }
    }
    fn catalog(&self, terminal: bool) -> ToolCatalog {
        let proof = self
            .evidence
            .put_bytes(b"native ledger component adapter identity; no inference qualification")
            .unwrap();
        let identity = ProcessToolIdentity {
            version: ToolVersion::parse("1.0.0").unwrap(),
            adapter_revision: "native-ledger-component".into(),
            adapter_sha256: proof.sha256,
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(proof.sha256),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: now(),
                detail: "actual native component fixture".into(),
            },
        };
        let registrations = if terminal {
            terminal_tools::windows_durable_terminal_tool_registrations(&identity, &self.terminal)
                .unwrap()
        } else {
            tools::registrations(&identity, &self.process).unwrap()
        };
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        for registration in registrations {
            catalog.register(registration).unwrap();
        }
        catalog
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Only identities allocated by this fixture are eligible for cleanup.
        for id in self.runs.borrow().iter().copied() {
            if self
                .process
                .observe(id)
                .is_ok_and(|r| r.output.is_none() && r.state != "interrupted")
            {
                let _ = self.process.cancel(id);
            }
        }
        for id in self.terminals.borrow().iter().copied() {
            if self
                .terminal
                .reconcile(id, now())
                .is_ok_and(|r| r.supervisor.running && r.result.is_none())
            {
                let _ = self.terminal.command(
                    id,
                    EventId::new(),
                    local_ai_tools::process::DurableTerminalCommandKind::Cancel,
                    now(),
                );
            }
        }
        if let Some(base) = std::env::var_os("LOCAL_AI_NATIVE_LEDGER_EVIDENCE_ROOT") {
            fn copy(source: &Path, target: &Path) -> std::io::Result<()> {
                private_fs::create_directory(target)?;
                for entry in fs::read_dir(source)? {
                    let entry = entry?;
                    let destination = target.join(entry.file_name());
                    if entry.file_type()?.is_dir() {
                        copy(&entry.path(), &destination)?
                    } else if entry.file_type()?.is_file() {
                        let bytes = fs::read(entry.path())?;
                        let mut file = private_fs::create_file(&destination, false)?;
                        std::io::Write::write_all(&mut file, &bytes)?;
                        file.sync_all()?;
                    } else {
                        return Err(std::io::Error::other(
                            "unexpected fixture filesystem object",
                        ));
                    }
                }
                Ok(())
            }
            let destination = PathBuf::from(base)
                .join(format!("native-ledger-{}", self.process.profile().chat_id));
            if let Err(error) = copy(self.root.path(), &destination) {
                assert!(
                    thread::panicking(),
                    "failed to retain native ledger fixture: {error}"
                );
            }
        }
    }
}
struct Attempt {
    proposal: ActionProposal,
    pin: PinnedToolAttempt,
    id: ActionAttemptId,
    at: i64,
    handle: String,
    terminal: Option<TerminalSessionId>,
}
fn attempt(f: &Fixture, c: &ToolCatalog, terminal: bool) -> Attempt {
    let action = ActionId::new();
    let id = ActionAttemptId::new();
    let at = now();
    let terminal_id = terminal.then(TerminalSessionId::new);
    if let Some(id) = terminal_id {
        f.terminals.borrow_mut().push(id)
    } else {
        f.runs.borrow_mut().push(id)
    }
    let script = "[IO.File]::AppendAllText('once.txt','once'+[Environment]::NewLine)";
    let (name, input, configuration, isolation, handle) = if let Some(session) = terminal_id {
        (
            "terminal.session.start",
            json!({"terminal_session_id":session,"process":{"program":"powershell","arguments":["-NoLogo","-NoProfile","-Command",script],"working_directory":".","environment":{},"timeout_ms":60000},"rows":24,"columns":80}),
            f.terminal.configuration_sha256(),
            f.terminal.isolation_profile_sha256().unwrap(),
            format!("terminal:{session}"),
        )
    } else {
        (
            "process.job",
            json!({"action":"start","name":"ledger-worker","wait_ms":0,"process":{"shell":"powershell","command":script,"working_directory":".","timeout_ms":60000}}),
            f.process.configuration_sha256().unwrap(),
            f.process.isolation_sha256().unwrap(),
            format!("job:{action}"),
        )
    };
    let grant = CapabilityGrant {
        name: CapabilityName::parse(name).unwrap(),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:native-ledger-component").unwrap(),
        ),
        budget: GrantBudget {
            max_calls: Some(10),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: None,
        },
    };
    let pinned = c
        .pin_attempt(
            c.revision(),
            &ToolName::parse(name).unwrap(),
            action,
            &input,
            vec![grant.clone()],
            configuration,
            isolation,
        )
        .unwrap();
    Attempt {
        proposal: ActionProposal {
            action_id: action,
            session_id: SessionId::from_uuid(f.process.profile().chat_id.as_uuid()),
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: name.into(),
            required_grant: grant,
            input,
        },
        pin: pinned,
        id,
        at,
        handle,
        terminal: terminal_id,
    }
}
fn authorize(memory: &MemoryStore, a: &Attempt) {
    memory
        .authorize_action_attempt_execution(&ActionAttemptExecutionPin {
            attempt_id: a.id,
            controller_action_id: a.proposal.action_id,
            tool_name: a.pin.tool.descriptor.name.to_string(),
            catalog_revision: a.pin.catalog_revision,
            runtime_profile_evidence_sha256: a.pin.runtime_profile_evidence_sha256,
            tool_descriptor_sha256: json_sha256(&a.pin.tool.descriptor),
            input_schema_sha256: a.pin.tool.input_schema_sha256,
            arguments_sha256: a.pin.arguments_sha256,
            capability_grants_sha256: json_sha256(&a.pin.required_grants),
            configuration_sha256: a.pin.configuration_sha256,
            isolation_profile_sha256: a.pin.isolation_profile_sha256,
            retry_safety: a.proposal.retry_safety,
        })
        .unwrap();
}
fn execute(
    f: &Fixture,
    c: &ToolCatalog,
    memory: &mut MemoryStore,
    a: &Attempt,
    recovering: bool,
) -> ActionObservation {
    if a.terminal.is_some() {
        let mut wrapper = LedgerBoundWindowsDurableTerminalToolExecutor::new(
            &f.terminal,
            &f.evidence,
            c,
            memory,
            a.pin.clone(),
            a.id,
            now(),
        );
        if recovering {
            wrapper.reconcile(&a.proposal).unwrap()
        } else {
            wrapper.execute(&a.proposal).unwrap()
        }
    } else {
        let mut wrapper = LedgerBoundWindowsDurableProcessJobToolExecutor::new(
            &f.process,
            &f.evidence,
            c,
            memory,
            a.pin.clone(),
            a.id,
            now(),
        );
        if recovering {
            wrapper.reconcile(&a.proposal).unwrap()
        } else {
            wrapper.execute(&a.proposal).unwrap()
        }
    }
}
fn raw_effect_before_observation(f: &Fixture, c: &ToolCatalog, memory: &MemoryStore, a: &Attempt) {
    authorize(memory, a);
    if a.terminal.is_some() {
        WindowsDurableTerminalToolExecutor::new(
            &f.terminal,
            &f.evidence,
            c,
            a.pin.clone(),
            a.id,
            a.at,
            now(),
        )
        .execute(&a.proposal)
        .unwrap();
    } else {
        let mut cancelled = || false;
        NativeProcessToolExecutor {
            manager: &f.process,
            evidence: &f.evidence,
            catalog: c,
            attempt: a.pin.clone(),
            action_attempt_id: a.id,
            prepared_at_ms: a.at,
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        }
        .execute(&a.proposal)
        .unwrap();
    }
    assert_eq!(
        memory.action_attempt_head(a.id).unwrap().state,
        ActionAttemptState::Prepared
    );
}
fn positive(terminal: bool, interrupted: bool) {
    let mut f = Fixture::new();
    let c = f.catalog(terminal);
    let a = attempt(&f, &c, terminal);
    let database = f.root.path().join("memory.db");
    let mut memory = authorized_memory(
        &database,
        &f.evidence,
        &a.proposal,
        &a.pin,
        a.id,
        &a.handle,
        f.process.profile().chat_id,
        a.at,
    );
    let initial = if interrupted {
        raw_effect_before_observation(&f, &c, &memory, &a);
        None
    } else {
        Some(execute(&f, &c, &mut memory, &a, false))
    };
    let deadline = Instant::now() + Duration::from_secs(70);
    loop {
        let done = if let Some(id) = a.terminal {
            f.terminal.reconcile(id, now()).unwrap().result.is_some()
        } else {
            f.process.observe(a.id).unwrap().output.is_some()
        };
        if done {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "native action did not retain completion"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        fs::read_to_string(f.work.join("once.txt")).unwrap(),
        "once\r\n"
    );
    drop(memory);
    let process = WindowsProcessManager::new(f.process.profile().clone()).unwrap();
    drop(std::mem::replace(&mut f.process, process));
    let native_terminal = WindowsDurableTerminalManager::new(f.terminal.profile().clone()).unwrap();
    drop(std::mem::replace(&mut f.terminal, native_terminal));
    let mut reopened = MemoryStore::open(&database, now()).unwrap();
    let observed = execute(&f, &c, &mut reopened, &a, true);
    assert_eq!(observed.status, ActionStatus::Passed);
    if let Some(initial) = initial {
        assert_eq!(observed, initial)
    }
    let head = reopened.action_attempt_head(a.id).unwrap();
    assert_eq!(head.state, ActionAttemptState::Observed);
    assert_eq!(head.event_count, 3);
    assert_eq!(head.result_sha256, Some(json_sha256(&observed)));
    assert_eq!(execute(&f, &c, &mut reopened, &a, true), observed);
    assert_eq!(reopened.action_attempt_head(a.id).unwrap(), head);
    assert_eq!(
        fs::read_to_string(f.work.join("once.txt")).unwrap(),
        "once\r\n"
    );
    reopened.logical_integrity_report(&f.evidence).unwrap();
}
#[test]
fn process_positive_authority_and_retained_reconcile_do_not_repeat_effect() {
    positive(false, false)
}
#[test]
fn process_real_effect_before_observation_recovers_once() {
    positive(false, true)
}
#[test]
fn terminal_positive_authority_and_retained_reconcile_do_not_repeat_effect() {
    positive(true, false)
}
#[test]
fn terminal_real_effect_before_observation_recovers_once() {
    positive(true, true)
}
#[test]
fn missing_process_and_terminal_authority_reject_before_effects() {
    let f = Fixture::new();
    let mut memory = MemoryStore::open(f.root.path().join("missing-authority.db"), now()).unwrap();
    for terminal in [false, true] {
        let c = f.catalog(terminal);
        let a = attempt(&f, &c, terminal);
        if terminal {
            let mut wrapper = LedgerBoundWindowsDurableTerminalToolExecutor::new(
                &f.terminal,
                &f.evidence,
                &c,
                &mut memory,
                a.pin.clone(),
                a.id,
                now(),
            );
            assert!(wrapper.execute(&a.proposal).is_err());
            assert!(wrapper.reconcile(&a.proposal).is_err());
            assert!(
                !f.terminal
                    .profile()
                    .state_root
                    .join(f.terminal.profile().chat_id.to_string())
                    .join("terminals")
                    .join(a.terminal.unwrap().to_string())
                    .exists()
            );
        } else {
            let mut wrapper = LedgerBoundWindowsDurableProcessJobToolExecutor::new(
                &f.process,
                &f.evidence,
                &c,
                &mut memory,
                a.pin.clone(),
                a.id,
                now(),
            );
            assert!(wrapper.execute(&a.proposal).is_err());
            assert!(wrapper.reconcile(&a.proposal).is_err());
            assert!(
                !f.process
                    .profile()
                    .state_root
                    .join(f.process.profile().chat_id.to_string())
                    .join(a.id.to_string())
                    .exists()
            );
            assert!(
                !f.process
                    .profile()
                    .state_root
                    .join(f.process.profile().chat_id.to_string())
                    .join("worker-names.sqlite")
                    .exists()
            );
        }
        assert!(!f.work.join("once.txt").exists());
    }
}

fn authorized_memory(
    database: &Path,
    evidence: &EvidenceStore,
    proposal: &ActionProposal,
    pinned: &PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    handle: &str,
    conversation_id: ConversationId,
    prepared_at_ms: i64,
) -> MemoryStore {
    let base = prepared_at_ms - 1_000;
    let mut memory = MemoryStore::open(database, base).expect("Stage 6 memory store");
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
                    verification_keys: vec!["native-ledger-component-result".into()],
                    capability_requirements: vec![proposal.action_kind.clone()],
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
                    unresolved_actions: vec![handle.to_owned()],
                    open_drafts: Vec::new(),
                    background_processes: vec![handle.to_owned()],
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
                    open_external_handles: vec![handle.to_owned()],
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
                expected_evidence_keys: vec!["native-ledger-component-result".into()],
                budgets: BTreeMap::from([("attempts".into(), 1), ("wall_seconds".into(), 120)]),
                prepared_at_ms,
                hard_deadline_at_ms: prepared_at_ms + 120_000,
            },
        })
        .expect("canonical Stage 6 action attempt");
    memory
}


/// CPU component fixture only. The parent test process deliberately inherits a
/// PS7 module path; only the pinned PS5 command initialization may normalize it.
#[test]
fn foreign_powershell_module_path_is_repaired_for_run_and_job_without_changing_cmd_or_explicit_script_env() {
    let foreign=std::env::var("LOCAL_AI_TEST_FOREIGN_PSMODULEPATH").expect("explicit inherited foreign module-path fixture");
    assert_eq!(std::env::var("PSModulePath").unwrap(),foreign);
    let sentinel=std::env::var("LOCAL_AI_ENV_SENTINEL").expect("explicit preserved environment fixture");
    let f=Fixture::new();let c=f.catalog(false);
    fs::write(f.work.join("artifact.txt"),b"environment-hash-fixture\n").unwrap();
    let expected=Sha256Digest::hash(b"environment-hash-fixture\n").to_string();
    fn call(f:&Fixture,c:&ToolCatalog,name:&str,input:Value)->Value {
        let action=ActionId::new();let id=ActionAttemptId::new();f.runs.borrow_mut().push(id);
        let grant=CapabilityGrant{name:CapabilityName::parse(name).unwrap(),scope:ResourceScope::Exact(ResourceId::parse("workspace:native-ledger-component").unwrap()),budget:GrantBudget{max_calls:Some(1),max_bytes:Some(1024*1024),expires_at_ms:None}};
        let pin=c.pin_attempt(c.revision(),&ToolName::parse(name).unwrap(),action,&input,vec![grant.clone()],f.process.configuration_sha256().unwrap(),f.process.isolation_sha256().unwrap()).unwrap();
        let proposal=ActionProposal{action_id:action,session_id:SessionId::from_uuid(f.process.profile().chat_id.as_uuid()),correlation_id:CorrelationId::new(),idempotency_key:IdempotencyKey::new(),retry_safety:RetrySafety::RequiresReconciliation,action_kind:name.into(),required_grant:grant,input};
        let mut cancelled=||false;
        let observed=NativeProcessToolExecutor{manager:&f.process,evidence:&f.evidence,catalog:c,attempt:pin,action_attempt_id:id,prepared_at_ms:now(),cancelled:&mut cancelled,execution_workspace_root:None,draft_overlay_sha256:None}.execute(&proposal).unwrap();
        assert_eq!(observed.status,local_ai_controller::ActionStatus::Passed,"{observed:?}");
        let started=Instant::now();
        loop {let current=f.process.observe(id).unwrap();if let Some(output)=current.output{return output;}assert!(started.elapsed()<Duration::from_secs(30),"owned environment fixture did not settle");thread::sleep(Duration::from_millis(20));}
    }
    let script="[Console]::WriteLine('HASH='+((Get-FileHash -LiteralPath artifact.txt -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()));[Console]::WriteLine('SENTINEL='+$env:LOCAL_AI_ENV_SENTINEL)";
    for background in [false,true] {
        let process=json!({"shell":"powershell","command":script,"working_directory":".","timeout_ms":30_000});
        let (name,input)=if background {("process.job",json!({"action":"start","process":process,"wait_ms":0}))} else {("process.run",process)};
        let out=call(&f,&c,name,input);
        assert_eq!(out["termination"],"completed","{out}");assert_eq!(out["exit_code"],0,"{out}");
        let stdout=out["stdout"]["head_text"].as_str().unwrap();assert!(stdout.contains(&format!("HASH={expected}")),"{out}");assert!(stdout.contains(&format!("SENTINEL={sentinel}")),"{out}");
    }
    let out=call(&f,&c,"process.run",json!({"shell":"cmd","command":"echo MODULEPATH=%PSModulePath%\r\necho SENTINEL=%LOCAL_AI_ENV_SENTINEL%\r\n","working_directory":".","timeout_ms":30_000}));
    assert_eq!(out["exit_code"],0,"{out}");let stdout=out["stdout"]["head_text"].as_str().unwrap();assert!(stdout.contains(&format!("MODULEPATH={foreign}")),"{out}");assert!(stdout.contains(&format!("SENTINEL={sentinel}")),"{out}");
    let custom=f.work.join("explicit modules");let module=custom.join("OwnedFixture");fs::create_dir_all(&module).unwrap();fs::write(module.join("OwnedFixture.psm1"),"function Get-LocalAIEnvironmentFixture { 'EXPLICIT-CUSTOM-OK' }\nExport-ModuleMember -Function Get-LocalAIEnvironmentFixture\n").unwrap();
    let path=local_ai_host::shell_path(&custom).unwrap().to_string_lossy().replace('\'',"''");
    let script=format!("$env:PSModulePath='{path}';[Console]::WriteLine('EXPLICIT-CUSTOM-OK='+((Get-Module -ListAvailable -Name OwnedFixture -ErrorAction Stop).Name));[Console]::WriteLine('SENTINEL='+$env:LOCAL_AI_ENV_SENTINEL)");
    let out=call(&f,&c,"process.run",json!({"shell":"powershell","command":script,"working_directory":".","timeout_ms":30_000}));
    assert_eq!(out["exit_code"],0,"{out}");assert!(out["stdout"]["head_text"].as_str().unwrap().contains("EXPLICIT-CUSTOM-OK=OwnedFixture"),"{out}");
    assert_eq!(std::env::var("PSModulePath").unwrap(),foreign,"Child normalization must not change the test/parent environment");
}
#[test]
fn original_background_job_attempt_keeps_live_head_across_observer_reopen() {
    use local_ai_tools::process::native_windows::observe_live_process;
    let f=Fixture::new();let c=f.catalog(false);let action=ActionId::new();let id=ActionAttemptId::new();f.runs.borrow_mut().push(id);
    let input=json!({"action":"start","name":"live-head-fixture","wait_ms":0,"process":{"shell":"powershell","command":"[Console]::WriteLine('job-before');[Console]::Out.Flush();Start-Sleep -Seconds 3;[Console]::WriteLine('job-after')","working_directory":".","timeout_ms":15000}});
    let grant=CapabilityGrant{name:CapabilityName::parse("process.job").unwrap(),scope:ResourceScope::Exact(ResourceId::parse("workspace:native-ledger-component").unwrap()),budget:GrantBudget{max_calls:Some(1),max_bytes:Some(1024*1024),expires_at_ms:None}};
    let pin=c.pin_attempt(c.revision(),&ToolName::parse("process.job").unwrap(),action,&input,vec![grant.clone()],f.process.configuration_sha256().unwrap(),f.process.isolation_sha256().unwrap()).unwrap();
    let proposal=ActionProposal{action_id:action,session_id:SessionId::from_uuid(f.process.profile().chat_id.as_uuid()),correlation_id:CorrelationId::new(),idempotency_key:IdempotencyKey::new(),retry_safety:RetrySafety::RequiresReconciliation,action_kind:"process.job".into(),required_grant:grant,input};let mut cancel=||false;
    let observed=NativeProcessToolExecutor{manager:&f.process,evidence:&f.evidence,catalog:&c,attempt:pin,action_attempt_id:id,prepared_at_ms:now(),cancelled:&mut cancel,execution_workspace_root:None,draft_overlay_sha256:None}.execute(&proposal).unwrap();assert_eq!(observed.status,local_ai_controller::ActionStatus::Passed);
    let profile=f.process.profile().clone();let begin=Instant::now();let live=loop {
        if let Some(v)=observe_live_process(&profile,id,None,None,None).unwrap(){if v.output["stdout"]["head_text"].as_str().is_some_and(|t|t.contains("job-before")){assert!(!v.finished);break v;}}
        assert!(begin.elapsed()<Duration::from_secs(12));thread::sleep(Duration::from_millis(30));
    };
    let reopened:local_ai_tools::process::native_windows::WindowsProcessProfile=serde_json::from_slice(&serde_json::to_vec(&profile).unwrap()).unwrap();
    assert_eq!(observe_live_process(&reopened,id,Some(live.request_sha256),None,None).unwrap().unwrap().action_attempt_id,id);
    assert!(observe_live_process(&reopened,ActionAttemptId::new(),None,None,None).unwrap().is_none());
    loop {let v=observe_live_process(&reopened,id,Some(live.request_sha256),None,None).unwrap().unwrap();if v.finished {assert!(v.output["stdout"]["head_text"].as_str().unwrap().contains("job-after"));break;}assert!(begin.elapsed()<Duration::from_secs(15));thread::sleep(Duration::from_millis(30));}
}
