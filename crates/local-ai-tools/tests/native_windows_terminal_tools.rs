#![cfg(windows)]
//! Canonical terminal tool/catalog/recovery checks with real native processes.
//! Component qualification only; complete UI/fleet qualification is separate.
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{
    ActionAttemptId, ActionId, CapabilityGrant, CapabilityName, ConversationId, CorrelationId,
    EventId, GrantBudget, IdempotencyKey, ResourceId, ResourceScope, RetrySafety, SessionId,
    Sha256Digest, TerminalSessionId, ToolSchemaLimits,
};
use local_ai_host::private_fs;
use local_ai_store::EvidenceStore;
use local_ai_tools::process::{
    DurableTerminalCommandKind, DurableTerminalStartRequest, PinnedExecutable, ProcessRunRequest,
    ProcessToolIdentity, WindowsAccessMode,
    native_windows::{
        WindowsDurableTerminalManager, WindowsDurableTerminalReceipt,
        WindowsTerminalSupervisorProfile, terminal_tools::*,
    },
};
use local_ai_tools::{
    PinnedToolAttempt, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolVersion,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const SUPERVISOR: &str = env!("CARGO_BIN_EXE_local-ai-terminal-supervisor");
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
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
    profile: WindowsTerminalSupervisorProfile,
    root: tempfile::TempDir,
    sessions: RefCell<Vec<TerminalSessionId>>,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("shared terminal project 惟");
        fs::create_dir(&work).unwrap();
        let state = root.path().join("state");
        let evidence = root.path().join("evidence");
        local_ai_store::EvidenceStore::open(&evidence).unwrap();
        let system = local_ai_host::windows_text::system_directory().unwrap();
        let mut programs = BTreeMap::new();
        for (name, path) in [
            (
                "powershell",
                system.join("WindowsPowerShell/v1.0/powershell.exe"),
            ),
            ("cmd", system.join("cmd.exe")),
        ] {
            if path.is_file() {
                programs.insert(name.into(), pin(name, &path));
            }
        }
        assert!(
            programs.contains_key("powershell"),
            "Windows PowerShell must be available for this explicit qualification"
        );
        let profile = WindowsTerminalSupervisorProfile {
            version: 1,
            chat_id: ConversationId::new(),
            mode: WindowsAccessMode::Full,
            workspace_root: work.canonicalize().unwrap(),
            state_root: state,
            evidence_root: evidence,
            supervisor: pin("terminal-supervisor", Path::new(SUPERVISOR)),
            programs,
            fixed_environment: BTreeMap::from([
                ("SystemRoot".into(), std::env::var("SystemRoot").unwrap()),
                ("LOCAL_AI_NATIVE_TERMINAL_TEST".into(), "value 馃専".into()),
            ]),
            maximum_input_bytes: 64 * 1024 * 1024,
            maximum_output_bytes: 64 * 1024,
            terminate_grace_ms: 2000,
            control_timeout_ms: 10000,
        };
        // Constructor normalizes durable locations. Retain precisely that profile.
        let manager = WindowsDurableTerminalManager::new(profile).unwrap();
        let profile = manager.profile().clone();
        drop(manager);
        Self {
            profile,
            root,
            sessions: RefCell::new(Vec::new()),
        }
    }
    fn manager(&self) -> WindowsDurableTerminalManager {
        WindowsDurableTerminalManager::new(self.profile.clone()).unwrap()
    }
    fn request(
        &self,
        program: &str,
        arguments: Vec<String>,
        timeout_ms: u64,
    ) -> DurableTerminalStartRequest {
        let request = DurableTerminalStartRequest {
            terminal_session_id: TerminalSessionId::new(),
            action_attempt_id: ActionAttemptId::new(),
            process: ProcessRunRequest {
                program: program.into(),
                arguments,
                working_directory: Some(".".into()),
                environment: BTreeMap::new(),
                timeout_ms,
            },
            rows: 24,
            columns: 80,
        };
        self.sessions.borrow_mut().push(request.terminal_session_id);
        request
    }
    fn powershell(&self, script: &str, timeout: u64) -> DurableTerminalStartRequest {
        self.request(
            "powershell",
            vec![
                "-NoLogo".into(),
                "-NoProfile".into(),
                "-Command".into(),
                script.into(),
            ],
            timeout,
        )
    }
    fn start(&self, request: &DurableTerminalStartRequest) -> i64 {
        let manager = self.manager();
        let at = now();
        manager.prepare(request, at).unwrap();
        manager.launch(request.terminal_session_id, now()).unwrap();
        at
    }
    fn wait(
        &self,
        id: TerminalSessionId,
        predicate: impl Fn(&WindowsDurableTerminalReceipt) -> bool,
    ) -> WindowsDurableTerminalReceipt {
        let manager = self.manager();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let receipt = manager.reconcile(id, now()).unwrap();
            if predicate(&receipt) {
                return receipt;
            }
            assert!(
                Instant::now() < deadline,
                "Terminal did not reach expected state: {receipt:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn output(&self, id: TerminalSessionId, needle: &str) -> WindowsDurableTerminalReceipt {
        self.wait(id, |r| {
            r.projection.as_ref().is_some_and(|p| {
                format!("{}{}", p.output.head_text, p.output.tail_text).contains(needle)
            })
        })
    }
    fn path(&self, id: TerminalSessionId) -> PathBuf {
        self.profile
            .state_root
            .join(self.profile.chat_id.to_string())
            .join("terminals")
            .join(id.to_string())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok(manager) = WindowsDurableTerminalManager::new(self.profile.clone()) {
            for id in self.sessions.borrow().iter().copied() {
                if manager
                    .reconcile(id, now())
                    .is_ok_and(|r| r.supervisor.running && r.result.is_none())
                {
                    let _ = manager.command(
                        id,
                        EventId::new(),
                        DurableTerminalCommandKind::Cancel,
                        now(),
                    );
                }
            }
        }
        if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_TERMINAL_EVIDENCE_ROOT") {
            let target = PathBuf::from(parent)
                .join(format!("native-terminal-tools-{}", self.profile.chat_id));
            fn copy(source: &Path, target: &Path) -> io::Result<()> {
                private_fs::create_directory(target)?;
                for entry in fs::read_dir(source)? {
                    let entry = entry?;
                    let destination = target.join(entry.file_name());
                    if entry.file_type()?.is_dir() {
                        copy(&entry.path(), &destination)?;
                    } else if entry.file_type()?.is_file() {
                        fs::copy(entry.path(), destination)?;
                    }
                }
                Ok(())
            }
            let result = (|| -> io::Result<()> {
                copy(self.root.path(), &target)?;
                fs::write(
                    target.join("fixture.json"),
                    serde_json::to_vec_pretty(
                        &serde_json::json!({"scope":"native persistent terminal component and real supervisor; not full UI/model qualification","test":thread::current().name(),"profile":self.profile,"inference_started":false,"installed_state_changed":false}),
                    )?,
                )?;
                Ok(())
            })();
            if let Err(error) = result {
                assert!(
                    thread::panicking(),
                    "Could not retain terminal evidence: {error}"
                );
            }
        }
    }
}

fn identity() -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").unwrap(),
        adapter_revision: "native-terminal-tools-fixture".into(),
        adapter_sha256: Sha256Digest::hash(b"native terminal tools component"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"component fixture only")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: now(),
            detail: "component fixture".into(),
        },
    }
}
fn catalog(f: &Fixture) -> ToolCatalog {
    let mut c = ToolCatalog::new(ToolSchemaLimits::default());
    for r in windows_durable_terminal_tool_registrations(&identity(), &f.manager()).unwrap() {
        c.register(r).unwrap();
    }
    c
}
struct Attempt {
    proposal: ActionProposal,
    pin: PinnedToolAttempt,
    id: ActionAttemptId,
    at: i64,
}
impl Attempt {
    fn new(f: &Fixture, c: &ToolCatalog, name: &str, input: Value) -> Self {
        let action_id = ActionId::new();
        let grant = CapabilityGrant {
            name: CapabilityName::parse(name).unwrap(),
            scope: ResourceScope::Exact(
                ResourceId::parse("workspace:native-terminal-tools").unwrap(),
            ),
            budget: GrantBudget {
                max_calls: Some(100),
                max_bytes: Some(4 * 1024 * 1024),
                expires_at_ms: None,
            },
        };
        let manager = f.manager();
        let pin = c
            .pin_attempt(
                c.revision(),
                &ToolName::parse(name).unwrap(),
                action_id,
                &input,
                vec![grant.clone()],
                manager.configuration_sha256(),
                manager.isolation_profile_sha256().unwrap(),
            )
            .unwrap();
        Self {
            proposal: ActionProposal {
                action_id,
                session_id: SessionId::new(),
                correlation_id: CorrelationId::new(),
                idempotency_key: IdempotencyKey::new(),
                retry_safety: RetrySafety::RequiresReconciliation,
                action_kind: name.into(),
                required_grant: grant,
                input,
            },
            pin,
            id: ActionAttemptId::new(),
            at: now(),
        }
    }
    fn run(&self, f: &Fixture, c: &ToolCatalog, recovery: bool) -> ActionObservation {
        let manager = f.manager();
        let evidence = EvidenceStore::open(&f.profile.evidence_root).unwrap();
        let mut executor = WindowsDurableTerminalToolExecutor::new(
            &manager,
            &evidence,
            c,
            self.pin.clone(),
            self.id,
            self.at,
            now(),
        );
        if recovery {
            executor.reconcile(&self.proposal).unwrap()
        } else {
            executor.execute(&self.proposal).unwrap()
        }
    }
}
fn start_attempt(f: &Fixture, c: &ToolCatalog, script: &str) -> (TerminalSessionId, Attempt) {
    let request = f.powershell(script, 180000);
    let id = request.terminal_session_id;
    let mut value = serde_json::to_value(request).unwrap();
    value.as_object_mut().unwrap().remove("action_attempt_id");
    (id, Attempt::new(f, c, TERMINAL_SESSION_START_TOOL, value))
}
fn assert_evidence(f: &Fixture, o: &ActionObservation) {
    let evidence = EvidenceStore::open(&f.profile.evidence_root).unwrap();
    let blob = evidence.verify(o.evidence_sha256.unwrap()).unwrap();
    assert_eq!(
        fs::read(blob.path).unwrap(),
        serde_json::to_vec(&o.output).unwrap()
    );
}
#[test]
fn native_registration_matches_actual_windows_contract_and_limited_is_not_advertised() {
    let f = Fixture::new();
    let registrations =
        windows_durable_terminal_tool_registrations(&identity(), &f.manager()).unwrap();
    assert_eq!(registrations.len(), 6);
    let start = &registrations[0];
    assert!(start.descriptor.summary.contains("PowerShell"));
    assert!(!start.descriptor.summary.contains("/tmp"));
    assert_eq!(
        start.input_schema["$defs"]["ProcessRunRequest"]["properties"]["program"]["enum"],
        json!(["cmd", "powershell"])
    );
    assert_eq!(
        start.input_schema["$defs"]["ProcessRunRequest"]["properties"]["timeout_ms"]["maximum"],
        local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
    );
    let c = catalog(&f);
    let (id, mut a) = start_attempt(&f, &c, "Write-Output READY; Start-Sleep -Seconds 60");
    a.proposal.input["process"] =
        json!({"command":"echo bad","working_directory":".","timeout_ms":60000});
    assert!(
        c.pin_attempt(
            c.revision(),
            &ToolName::parse(TERMINAL_SESSION_START_TOOL).unwrap(),
            a.proposal.action_id,
            &a.proposal.input,
            a.pin.required_grants.clone(),
            a.pin.configuration_sha256,
            a.pin.isolation_profile_sha256
        )
        .is_err()
    );
    assert!(!f.path(id).exists());
    let mut profile = f.profile.clone();
    profile.mode = WindowsAccessMode::Limited;
    let limited = WindowsDurableTerminalManager::new(profile).unwrap();
    assert!(windows_durable_terminal_tool_registrations(&identity(), &limited).unwrap().is_empty());
    let denied = f.powershell("Write-Output MUST_NOT_RUN", 30000);
    assert!(limited.prepare(&denied, now()).is_err());
    assert!(!f.path(denied.terminal_session_id).exists());
}
#[test]
fn canonical_tools_preserve_unicode_exact_adoption_command_ack_and_recovery() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, start) = start_attempt(
        &f,
        &c,
        "Write-Output READY; $v=[Console]::ReadLine(); [IO.File]::AppendAllText('once.txt',$v+[Environment]::NewLine,[Text.UTF8Encoding]::new($false)); Write-Output SAVED; Start-Sleep -Seconds 60",
    );
    let first = start.run(&f, &c, false);
    assert_eq!(first.status, ActionStatus::Passed);
    assert_evidence(&f, &first);
    f.output(id, "READY");
    let adopted = start.run(&f, &c, true);
    assert_eq!(adopted.status, ActionStatus::Passed);
    assert_eq!(
        first.output["projection"]["target_process_id"],
        adopted.output["projection"]["target_process_id"]
    );
    fs::write(
        f.root.path().join("first-tool-observation.json"),
        serde_json::to_vec_pretty(&first).unwrap(),
    )
    .unwrap();
    fs::write(
        f.root.path().join("adopted-tool-observation.json"),
        serde_json::to_vec_pretty(&adopted).unwrap(),
    )
    .unwrap();
    let resize = Attempt::new(
        &f,
        &c,
        TERMINAL_SESSION_RESIZE_TOOL,
        json!({"terminal_session_id":id,"rows":40,"columns":120}),
    );
    let resized = resize.run(&f, &c, false);
    assert_eq!(resized.status, ActionStatus::Passed);
    assert_eq!(resized.output["projection"]["rows"], 40);
    let write = Attempt::new(
        &f,
        &c,
        TERMINAL_SESSION_WRITE_TOOL,
        json!({"terminal_session_id":id,"input":"hello Ω🌟","submit":true}),
    );
    let sent = write.run(&f, &c, false);
    assert_eq!(sent.status, ActionStatus::Passed);
    assert_eq!(sent.output["projection"]["applied_sequence"], 2);
    f.output(id, "SAVED");
    let recovered = write.run(&f, &c, true);
    assert_eq!(recovered.status, ActionStatus::Passed);
    assert_evidence(&f, &recovered);
    assert_eq!(
        fs::read_to_string(f.profile.workspace_root.join("once.txt")).unwrap(),
        "hello Ω🌟\r\n"
    );
    assert_eq!(
        fs::read_dir(f.path(id).join("commands")).unwrap().count(),
        2
    );
    let observe = Attempt::new(
        &f,
        &c,
        TERMINAL_SESSION_OBSERVE_TOOL,
        json!({"terminal_session_id":id}),
    );
    assert_eq!(observe.run(&f, &c, false).status, ActionStatus::Passed);
    let cancel = Attempt::new(
        &f,
        &c,
        TERMINAL_SESSION_CANCEL_TOOL,
        json!({"terminal_session_id":id}),
    );
    let cancelled = cancel.run(&f, &c, false);
    assert_eq!(cancelled.status, ActionStatus::Passed);
    assert_eq!(cancelled.output["state"], "cancelled");
    let late = Attempt::new(
        &f,
        &c,
        TERMINAL_SESSION_WRITE_TOOL,
        json!({"terminal_session_id":id,"input":"late","submit":true}),
    );
    let failure = late.run(&f, &c, false);
    assert_eq!(failure.status, ActionStatus::Failed);
    assert_eq!(failure.output["error_code"], "session_not_running");
    assert!(failure.output["current_session"].is_object());
    assert_eq!(observe.run(&f, &c, false).status, ActionStatus::Passed);
}
#[test]
fn mutated_arguments_grants_attempt_profile_or_evidence_cannot_launch() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, a) = start_attempt(&f, &c, "[IO.File]::WriteAllText('unwanted.txt','BAD')");
    let manager = f.manager();
    let evidence = EvidenceStore::open(&f.profile.evidence_root).unwrap();
    for kind in 0..5 {
        let mut pin = a.pin.clone();
        let mut proposal = a.proposal.clone();
        let attempt = a.id;
        let observed = if kind == 4 { a.at - 1 } else { now() };
        match kind {
            0 => proposal.input["rows"] = json!(44),
            1 => {
                proposal.required_grant.name =
                    CapabilityName::parse(TERMINAL_SESSION_CANCEL_TOOL).unwrap()
            }
            2 => pin.configuration_sha256 = Sha256Digest::hash(b"other profile"),
            3 => pin.tool.descriptor.runtime_sha256 = Some(Sha256Digest::hash(b"other runtime")),
            _ => {}
        }
        let mut executor = WindowsDurableTerminalToolExecutor::new(
            &manager, &evidence, &c, pin, attempt, a.at, observed,
        );
        assert!(executor.execute(&proposal).is_err());
    }
    let other = tempfile::tempdir().unwrap();
    let wrong = EvidenceStore::open(other.path()).unwrap();
    let mut executor = WindowsDurableTerminalToolExecutor::new(
        &manager,
        &wrong,
        &c,
        a.pin.clone(),
        a.id,
        a.at,
        now(),
    );
    assert!(executor.execute(&a.proposal).is_err());
    assert!(!f.path(id).exists());
    assert!(!f.profile.workspace_root.join("unwanted.txt").exists());
}
#[test]
fn reconciliation_of_prepared_start_never_launches_or_accepts_changed_request() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, a) = start_attempt(&f, &c, "[IO.File]::WriteAllText('launch.txt','one')");
    let req: TerminalSessionStartRequest =
        serde_json::from_value(a.proposal.input.clone()).unwrap();
    f.manager()
        .prepare(
            &DurableTerminalStartRequest {
                terminal_session_id: id,
                action_attempt_id: a.id,
                process: req.process,
                rows: req.rows,
                columns: req.columns,
            },
            a.at,
        )
        .unwrap();
    let result = a.run(&f, &c, true);
    assert_eq!(result.status, ActionStatus::Failed);
    assert_eq!(result.output["state"], "prepared");
    assert!(!f.profile.workspace_root.join("launch.txt").exists());
    let mut input = a.proposal.input.clone();
    input["rows"] = json!(30);
    let changed = Attempt::new(&f, &c, TERMINAL_SESSION_START_TOOL, input);
    let result = changed.run(&f, &c, true);
    assert_eq!(result.status, ActionStatus::Failed);
    assert_eq!(result.output["error_code"], "changed_replay");
    assert!(!f.profile.workspace_root.join("launch.txt").exists());
}

#[test]
fn cmd_tool_retains_finite_result_and_reconciles_without_relaunch() {
    let f = Fixture::new();
    let c = catalog(&f);
    let request = f.request(
        "cmd",
        vec![
            "/d".into(),
            "/c".into(),
            "echo CMD_TOOL>cmd-tool.txt".into(),
        ],
        60000,
    );
    let id = request.terminal_session_id;
    let mut input = serde_json::to_value(request).unwrap();
    input.as_object_mut().unwrap().remove("action_attempt_id");
    let start = Attempt::new(&f, &c, TERMINAL_SESSION_START_TOOL, input);
    assert_eq!(start.run(&f, &c, false).status, ActionStatus::Passed);
    f.wait(id, |r| r.result.is_some());
    let observed = start.run(&f, &c, true);
    assert_eq!(observed.status, ActionStatus::Passed);
    assert_eq!(observed.output["state"], "completed");
    assert_evidence(&f, &observed);
    assert_eq!(
        fs::read_to_string(f.profile.workspace_root.join("cmd-tool.txt"))
            .unwrap()
            .trim(),
        "CMD_TOOL"
    );
}
#[test]
fn ledger_bound_executor_requires_real_authority_before_any_effect() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, start) = start_attempt(&f, &c, "[IO.File]::WriteAllText('unauthorized.txt','bad')");
    let manager = f.manager();
    let evidence = EvidenceStore::open(&f.profile.evidence_root).unwrap();
    let mut memory =
        local_ai_memory::MemoryStore::open(f.root.path().join("memory.db"), now()).unwrap();
    let mut executor = LedgerBoundWindowsDurableTerminalToolExecutor::new(
        &manager,
        &evidence,
        &c,
        &mut memory,
        start.pin.clone(),
        start.id,
        now(),
    );
    assert!(executor.execute(&start.proposal).is_err());
    assert!(executor.reconcile(&start.proposal).is_err());
    assert!(!f.path(id).exists());
    assert!(!f.profile.workspace_root.join("unauthorized.txt").exists());
}

fn compact_start(
    f: &Fixture,
    c: &ToolCatalog,
    script: &str,
    name: &str,
) -> (TerminalSessionId, Attempt) {
    let request = f.powershell(script, 180000);
    let a = Attempt::new(
        f,
        c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"start","name":name,
        "process":request.process,"wait_ms":0}),
    );
    let id = TerminalSessionId::from_uuid(a.proposal.action_id.as_uuid());
    f.sessions.borrow_mut().push(id);
    (id, a)
}
#[test]
fn compact_native_interface_shares_names_and_recovers_input_and_cancel_without_replay() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, start) = compact_start(
        &f,
        &c,
        "Write-Output READY; $a=[Console]::ReadLine(); $b=[Console]::ReadLine(); [IO.File]::WriteAllText('compact.txt',$a+'|'+$b,[Text.UTF8Encoding]::new($false)); Write-Output SAVED; Start-Sleep -Seconds 60",
        "pilot",
    );
    let first = start.run(&f, &c, false);
    assert_eq!(first.status, ActionStatus::Passed);
    f.output(id, "READY");
    let adopted = start.run(&f, &c, true);
    assert_eq!(adopted.status, ActionStatus::Passed);
    assert_eq!(
        first.output["results"][0]["receipt"]["projection"]["target_process_id"],
        adopted.output["results"][0]["receipt"]["projection"]["target_process_id"]
    );
    let enter = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"use","target":"pilot","input":"","submit":true,"wait_ms":0}),
    );
    assert_eq!(enter.run(&f, &c, false).status, ActionStatus::Passed);
    let send = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"use","target":"pilot","input":"compact Ω🌟","submit":true,"wait_ms":0}),
    );
    let sent = send.run(&f, &c, false);
    assert_eq!(sent.status, ActionStatus::Passed);
    f.output(id, "SAVED");
    assert_eq!(send.run(&f, &c, true).status, ActionStatus::Passed);
    let resize = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"use","target":"pilot","rows":41,"columns":121,"wait_ms":0}),
    );
    assert_eq!(resize.run(&f, &c, false).status, ActionStatus::Passed);
    let list = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"use"}),
    );
    let listed = list.run(&f, &c, false);
    assert_eq!(listed.output["workers"][0]["name"], "pilot");
    assert_eq!(
        local_ai_tools::process::terminal_facade::names(
            &f.profile.state_root,
            f.manager().configuration_sha256()
        )
        .unwrap(),
        vec![(id.to_string(), Some("pilot".into()))]
    );
    assert_eq!(
        fs::read_to_string(f.profile.workspace_root.join("compact.txt")).unwrap(),
        "|compact Ω🌟"
    );
    let cancel = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"cancel","cancel":["pilot"]}),
    );
    let stopped = cancel.run(&f, &c, false);
    assert_eq!(stopped.output["results"][0]["status"], "cancelled");
    let recovered = cancel.run(&f, &c, true);
    assert_eq!(recovered.output["results"][0]["status"], "cancelled");
    assert_eq!(
        fs::read_dir(f.path(id).join("commands")).unwrap().count(),
        4
    );
    let command: Value = serde_json::from_slice(
        &fs::read(f.path(id).join("commands/00000000000000000001.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        command["command"],
        json!({"kind":"write","input":"\r","submit":false})
    );
    let dbs = fs::read_dir(&f.profile.state_root)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name().to_string_lossy().starts_with("worker-names-")
                && e.path().extension().is_some_and(|e| e == "db")
        })
        .count();
    assert_eq!(dbs, 1);
    fs::write(
        f.root.path().join("compact-first-observation.json"),
        serde_json::to_vec_pretty(&first).unwrap(),
    )
    .unwrap();
    fs::write(
        f.root.path().join("compact-adopted-observation.json"),
        serde_json::to_vec_pretty(&adopted).unwrap(),
    )
    .unwrap();
}
#[test]
fn compact_cancel_recovery_with_no_prior_command_never_sends_new_cancel() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, start) = compact_start(
        &f,
        &c,
        "Write-Output READY; Start-Sleep -Seconds 60",
        "waiter",
    );
    start.run(&f, &c, false);
    f.output(id, "READY");
    let cancel = Attempt::new(
        &f,
        &c,
        local_ai_tools::process::names::TERMINAL,
        json!({"action":"cancel","cancel":["waiter"]}),
    );
    let observed = cancel.run(&f, &c, true);
    assert_eq!(observed.output["results"][0]["status"], "not_found");
    assert!(f.manager().reconcile(id, now()).unwrap().supervisor.running);
    assert_eq!(
        fs::read_dir(f.path(id).join("commands")).unwrap().count(),
        0
    );
}
#[test]
fn compact_changed_start_and_duplicate_name_fail_without_new_launch() {
    let f = Fixture::new();
    let c = catalog(&f);
    let (id, start) = compact_start(
        &f,
        &c,
        "Write-Output READY; Start-Sleep -Seconds 60",
        "stable",
    );
    start.run(&f, &c, false);
    f.output(id, "READY");
    let mut input = start.proposal.input.clone();
    input["rows"] = json!(30);
    input["columns"] = json!(120);
    let mut changed = Attempt::new(&f, &c, local_ai_tools::process::names::TERMINAL, input);
    changed.proposal.action_id = start.proposal.action_id;
    changed.id = start.id;
    changed.at = start.at;
    changed.pin = c
        .pin_attempt(
            c.revision(),
            &ToolName::parse(local_ai_tools::process::names::TERMINAL).unwrap(),
            changed.proposal.action_id,
            &changed.proposal.input,
            changed.pin.required_grants.clone(),
            changed.pin.configuration_sha256,
            changed.pin.isolation_profile_sha256,
        )
        .unwrap();
    assert_eq!(changed.run(&f, &c, true).status, ActionStatus::Failed);
    assert_eq!(
        f.manager()
            .reconcile(id, now())
            .unwrap()
            .projection
            .unwrap()
            .rows,
        24
    );
    let (other, duplicate) = compact_start(
        &f,
        &c,
        "[IO.File]::WriteAllText('duplicate.txt','bad')",
        "stable",
    );
    assert_eq!(duplicate.run(&f, &c, false).status, ActionStatus::Failed);
    assert!(!f.path(other).exists());
    assert!(!f.profile.workspace_root.join("duplicate.txt").exists());
}
