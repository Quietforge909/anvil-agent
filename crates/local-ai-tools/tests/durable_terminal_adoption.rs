#![cfg(target_os = "linux")]

use local_ai_core::{ActionAttemptId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    DurableTerminalCommandKind, DurableTerminalError, DurableTerminalOutcome,
    DurableTerminalReceipt, DurableTerminalStartRequest, DurableTerminalState,
    DurableTerminalSupervisorProfile, LinuxDurableTerminalManager, PinnedExecutable,
    ProcessRunRequest, ProcessSandboxProfile,
};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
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
        maximum_timeout_ms: 40_000,
        terminate_grace_ms: 200,
        maximum_stdout_bytes: 64 * 1024,
        maximum_stderr_bytes: 64 * 1024,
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

fn output_contains(receipt: &DurableTerminalReceipt, needle: &str) -> bool {
    receipt.projection.as_ref().is_some_and(|projection| {
        projection.output.head_text.contains(needle) || projection.output.tail_text.contains(needle)
    })
}

fn await_output(
    manager: &LinuxDurableTerminalManager,
    terminal_session_id: TerminalSessionId,
    needle: &str,
) -> DurableTerminalReceipt {
    for _ in 0..400 {
        let receipt = manager
            .reconcile(terminal_session_id, now_ms())
            .expect("reconcile terminal output");
        if output_contains(&receipt, needle) {
            return receipt;
        }
        assert_eq!(receipt.state, DurableTerminalState::Running);
        thread::sleep(Duration::from_millis(25));
    }
    panic!("terminal output never contained {needle:?}")
}

fn await_terminal(
    manager: &LinuxDurableTerminalManager,
    terminal_session_id: TerminalSessionId,
) -> DurableTerminalReceipt {
    for _ in 0..400 {
        let receipt = manager
            .reconcile(terminal_session_id, now_ms())
            .expect("reconcile terminal result");
        if receipt.result.is_some() {
            return receipt;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("terminal result was not retained")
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

#[test]
#[ignore = "requires exact user-systemd, Bubblewrap, and freshly built supervisor/sandbox binaries"]
#[allow(clippy::too_many_lines)]
fn controller_restart_adopts_exact_interactive_terminal_and_cancel_cleans_descendants() {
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
        std::env::var_os("LOCAL_AI_TEST_TERMINAL_SUPERVISOR").expect("terminal supervisor path"),
    );
    let mut profile = DurableTerminalSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("local-ai-terminal-supervisor", &supervisor),
        state_root: state.canonicalize().expect("state"),
        evidence_root: evidence_root.canonicalize().expect("evidence"),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        // Observation budget only: the current debug supervisor verifies a
        // 370 MB image and first publishes a projection after ~12.6 seconds.
        // The target's explicitly requested process timeout is unchanged.
        control_timeout_ms: 60_000,
        stop_timeout_ms: 500,
        maximum_outer_runtime_ms: 50_000,
        maximum_input_bytes: 16,
    };
    profile.process_profile.maximum_timeout_ms = 120_000;
    profile.maximum_outer_runtime_ms = 131_000;

    let terminal_session_id = TerminalSessionId::new();
    let unit_name = format!("local-ai-terminal-{terminal_session_id}.service");
    let mut cleanup = UnitCleanup(vec![unit_name.clone()]);
    let manager = LinuxDurableTerminalManager::new(profile.clone()).expect("manager");
    let request = DurableTerminalStartRequest {
        terminal_session_id,
        action_attempt_id: ActionAttemptId::new(),
        process: ProcessRunRequest {
            program: "bash".into(),
            arguments: vec![
                "-c".into(),
                concat!(
                    "printf 'READY\\n'; ",
                    "IFS= read -r first; printf 'FIRST=%s\\n' \"$first\" >> interaction.log; ",
                    "IFS= read -r second; printf 'SECOND=%s\\n' \"$second\" >> interaction.log; ",
                    "stty size > size.txt; printf 'DONE\\n'"
                )
                .into(),
            ],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 120_000,
        },
        rows: 24,
        columns: 80,
    };
    let prepared_at = now_ms();
    let mut invalid = request.clone();
    invalid.process.timeout_ms = 120_001;
    assert!(matches!(
        manager.prepare(&invalid, prepared_at),
        Err(DurableTerminalError::InvalidTimeout {
            requested_ms: 120_001,
            maximum_ms: 120_000,
        })
    ));
    assert_eq!(fs::read_dir(&state).expect("state entries").count(), 0);
    let prepared = manager.prepare(&request, prepared_at).expect("prepare");
    assert_eq!(prepared.state, DurableTerminalState::Prepared);
    let launched = manager
        .launch(terminal_session_id, now_ms())
        .expect("launch");
    assert!(matches!(
        launched.state,
        DurableTerminalState::Running | DurableTerminalState::Completed
    ));
    let ready = await_output(&manager, terminal_session_id, "READY");
    let original_projection = ready.projection.as_ref().expect("running projection");
    let original_broker_pid = original_projection.broker_process_id;
    let original_target_pid = original_projection.target_process_id;
    let original_invocation = ready.unit.invocation_id.clone();
    let original_cgroup = ready.unit.control_group.clone();
    assert_eq!(ready.unit.unit_name, unit_name);
    assert_eq!(ready.unit.main_pid, original_broker_pid);
    assert_eq!(ready.unit.restart_count, 0);
    assert!(Path::new(&format!("/proc/{original_broker_pid}")).exists());
    assert!(Path::new(&format!("/proc/{original_target_pid}")).exists());
    assert!(cgroup_pids(&original_cgroup).len() >= 2);

    let first_command_id = EventId::new();
    let first_requested_at = now_ms();
    let first_command = DurableTerminalCommandKind::Write {
        input: "alpha".into(),
        submit: true,
    };
    let controller_profile = root.path().join("interrupted-controller-profile.json");
    let mut profile_file = File::create(&controller_profile).expect("controller profile");
    profile_file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .expect("controller profile mode");
    profile_file
        .write_all(&serde_json::to_vec(&profile).expect("serialize controller profile"))
        .expect("write controller profile");
    profile_file.sync_all().expect("sync controller profile");
    let interrupted_controller_path = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_TERMINAL_CONTROLLER_FIXTURE")
            .expect("terminal controller fixture path"),
    );
    let mut interrupted_controller = Command::new(interrupted_controller_path)
        .arg(&controller_profile)
        .arg(terminal_session_id.to_string())
        .arg(first_command_id.to_string())
        .arg(first_requested_at.to_string())
        .arg("alpha")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interrupted controller");
    let mut publication = String::new();
    BufReader::new(
        interrupted_controller
            .stdout
            .take()
            .expect("interrupted controller stdout"),
    )
    .read_line(&mut publication)
    .expect("read command publication");
    let published: local_ai_tools::DurableTerminalCommand =
        serde_json::from_str(publication.trim()).expect("published command");
    assert_eq!(published.command_id, first_command_id);
    assert_eq!(published.sequence, 1);
    assert!(
        state
            .join(terminal_session_id.to_string())
            .join("commands/00000000000000000001.json")
            .is_file(),
        "command must be durable before controller interruption"
    );
    interrupted_controller
        .kill()
        .expect("SIGKILL interrupted controller");
    let interrupted_status = interrupted_controller
        .wait()
        .expect("wait interrupted controller");
    assert_eq!(interrupted_status.signal(), Some(9));
    drop(manager);

    let restarted = LinuxDurableTerminalManager::new(profile.clone()).expect("restarted manager");
    let adopted = restarted
        .reconcile(terminal_session_id, now_ms())
        .expect("adopt terminal");
    let adopted_projection = adopted.projection.as_ref().expect("adopted projection");
    assert_eq!(adopted.state, DurableTerminalState::Running);
    assert_eq!(adopted.unit.invocation_id, original_invocation);
    assert_eq!(adopted.unit.control_group, original_cgroup);
    assert_eq!(adopted.unit.restart_count, 0);
    assert_eq!(adopted_projection.broker_process_id, original_broker_pid);
    assert_eq!(adopted_projection.target_process_id, original_target_pid);

    let (recovered_command, recovered_receipt) = restarted
        .reconcile_command(
            terminal_session_id,
            first_command_id,
            &first_command,
            first_requested_at,
            now_ms(),
        )
        .expect("read-only command reconciliation");
    assert_eq!(recovered_command.command_id, first_command_id);
    assert_eq!(recovered_command.sequence, 1);
    assert_eq!(recovered_receipt.unit.invocation_id, original_invocation);
    let command_directory = state.join(terminal_session_id.to_string()).join("commands");
    let command_count = fs::read_dir(&command_directory)
        .expect("command directory")
        .count();
    assert!(matches!(
        restarted.reconcile_command(
            terminal_session_id,
            EventId::new(),
            &first_command,
            first_requested_at,
            now_ms(),
        ),
        Err(DurableTerminalError::UnknownCommand)
    ));
    assert_eq!(
        fs::read_dir(command_directory)
            .expect("command directory after unknown recovery")
            .count(),
        command_count,
        "read-only reconciliation must not publish a missing command"
    );

    let replay = restarted
        .command(
            terminal_session_id,
            first_command_id,
            first_command,
            first_requested_at,
        )
        .expect("exact command replay");
    assert!(
        replay
            .projection
            .as_ref()
            .is_some_and(|value| value.applied_sequence >= 1)
    );
    assert!(matches!(
        restarted.command(
            terminal_session_id,
            first_command_id,
            DurableTerminalCommandKind::Write {
                input: "changed".into(),
                submit: true,
            },
            first_requested_at,
        ),
        Err(DurableTerminalError::ChangedReplay)
    ));
    let resized = restarted
        .command(
            terminal_session_id,
            EventId::new(),
            DurableTerminalCommandKind::Resize {
                rows: 41,
                columns: 123,
            },
            now_ms(),
        )
        .expect("resize after restart");
    let resized_projection = resized.projection.as_ref().expect("resize projection");
    assert_eq!(
        (resized_projection.rows, resized_projection.columns),
        (41, 123)
    );
    assert_eq!(resized_projection.applied_sequence, 2);
    assert_eq!(resized.input_budget.as_ref().unwrap().remaining_bytes, 10);
    let oversized = restarted.command(
        terminal_session_id,
        EventId::new(),
        DurableTerminalCommandKind::Write { input: "0123456789".into(), submit: true },
        now_ms(),
    );
    assert!(matches!(oversized, Err(DurableTerminalError::InputBudgetExceeded {
        requested_bytes: 11, remaining_bytes: 10,
    })));
    assert!(!state.join(terminal_session_id.to_string())
        .join("commands/00000000000000000003.json").exists(),
        "an over-budget input must not poison the durable command chain");
    let still_running = restarted.reconcile(terminal_session_id, now_ms()).unwrap();
    assert_eq!(still_running.state, DurableTerminalState::Running);
    assert_eq!(still_running.unit.invocation_id, original_invocation);
    assert_eq!(still_running.projection.as_ref().unwrap().broker_process_id, original_broker_pid);
    restarted
        .command(
            terminal_session_id,
            EventId::new(),
            DurableTerminalCommandKind::Write {
                input: "omega".into(),
                submit: true,
            },
            now_ms(),
        )
        .expect("second terminal input");
    let completed = await_terminal(&restarted, terminal_session_id);
    assert_eq!(completed.state, DurableTerminalState::Completed);
    assert_eq!(completed.unit.invocation_id, original_invocation);
    assert_eq!(completed.unit.restart_count, 0);
    let result = completed.result.as_ref().expect("terminal result");
    let DurableTerminalOutcome::Terminal(exit) = &result.outcome else {
        panic!("expected terminal outcome")
    };
    assert_eq!(exit.exit_code, Some(0));
    assert_eq!(completed.input_budget.as_ref().unwrap().remaining_bytes, 4);
    assert_eq!(exit.applied_sequence, 3);
    assert_eq!((exit.rows, exit.columns), (41, 123));
    let output = evidence
        .read_verified(
            exit.output.retained_evidence_sha256,
            exit.output.retained_bytes,
            64 * 1024,
        )
        .expect("verified terminal output");
    assert!(String::from_utf8_lossy(&output).contains("DONE"));
    assert_eq!(
        fs::read_to_string(workspace.join("interaction.log")).expect("interaction log"),
        "FIRST=alpha\nSECOND=omega\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("size.txt")).expect("terminal dimensions"),
        "41 123\n"
    );
    let released = restarted
        .release(terminal_session_id, now_ms())
        .expect("release completed terminal");
    assert!(!matches!(
        released.unit.active_state.as_str(),
        "active" | "activating" | "reloading"
    ));

    for iteration in 0..8 {
        let cancelled_session_id = TerminalSessionId::new();
        cleanup
            .0
            .push(format!("local-ai-terminal-{cancelled_session_id}.service"));
        let cancellation = DurableTerminalStartRequest {
            terminal_session_id: cancelled_session_id,
            action_attempt_id: ActionAttemptId::new(),
            process: ProcessRunRequest {
                program: "bash".into(),
                arguments: vec!["-c".into(), "trap '' TERM; sleep 30 & wait".into()],
                working_directory: None,
                environment: BTreeMap::new(),
                timeout_ms: 35_000,
            },
            rows: 24,
            columns: 80,
        };
        restarted
            .prepare(&cancellation, now_ms())
            .expect("prepare cancellation terminal");
        let mut running = restarted
            .launch(cancelled_session_id, now_ms())
            .expect("launch cancellation terminal");
        let mut owned_pids = Vec::new();
        for _ in 0..400 {
            if running.state == DurableTerminalState::Running {
                owned_pids = cgroup_pids(&running.unit.control_group);
                if owned_pids.len() >= 2 {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
            running = restarted
                .reconcile(cancelled_session_id, now_ms())
                .expect("poll cancellation terminal");
        }
        assert!(owned_pids.len() >= 2, "expected broker descendants");
        let cancelled_cgroup = running.unit.control_group.clone();
        let cancelled = match restarted.command(
            cancelled_session_id,
            EventId::new(),
            DurableTerminalCommandKind::Cancel,
            now_ms(),
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                let observed = restarted.reconcile(cancelled_session_id, now_ms());
                let session_directory = state.join(cancelled_session_id.to_string());
                let projection =
                    fs::read_to_string(session_directory.join("terminal-projection.json"));
                let result = fs::read_to_string(session_directory.join("terminal-result.json"));
                let commands = fs::read_dir(session_directory.join("commands")).map(|entries| {
                    entries
                        .map(|entry| entry.map(|entry| entry.file_name()))
                        .collect::<Result<Vec<_>, _>>()
                });
                panic!(
                    "cancel terminal descendants iteration {iteration}: {error}; observed={observed:#?}; projection={projection:#?}; result={result:#?}; commands={commands:#?}"
                );
            }
        };
        assert_eq!(
            cancelled.state,
            DurableTerminalState::Cancelled,
            "cancel terminal descendants iteration {iteration}: {cancelled:#?}"
        );
        restarted
            .release(cancelled_session_id, now_ms())
            .expect("release cancelled terminal");
        assert!(
            cgroup_pids(&cancelled_cgroup).is_empty(),
            "exact terminal cgroup retained descendants"
        );
    }
}
// This component regression uses the same current catalog/executor and native
// Linux custody fixture as the retained adoption test above. No inference runs.
struct CompactLinuxEvidence {
    root: tempfile::TempDir,
}
impl Drop for CompactLinuxEvidence {
    fn drop(&mut self) {
        if let Some(parent) = std::env::var_os("LOCAL_AI_LINUX_COMPACT_TERMINAL_EVIDENCE_ROOT") {
            fn copy(source: &Path, target: &Path) -> std::io::Result<()> {
                fs::create_dir(target)?;
                fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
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
            let target = PathBuf::from(parent).join(format!(
                "linux-compact-terminal-{}",
                local_ai_core::EventId::new()
            ));
            if let Err(error) = copy(self.root.path(), &target) {
                assert!(
                    thread::panicking(),
                    "Could not retain Linux compact terminal evidence: {error}"
                );
                eprintln!("Evidence copy failed during test failure: {error}");
            }
        }
    }
}
struct CompactLinuxAttempt {
    proposal: local_ai_controller::ActionProposal,
    pin: local_ai_tools::PinnedToolAttempt,
    id: ActionAttemptId,
    prepared_at: i64,
}
impl CompactLinuxAttempt {
    fn new(
        manager: &LinuxDurableTerminalManager,
        catalog: &local_ai_tools::ToolCatalog,
        input: serde_json::Value,
    ) -> Self {
        use local_ai_core::{
            ActionId, CapabilityGrant, CapabilityName, CorrelationId, GrantBudget, IdempotencyKey,
            ResourceId, ResourceScope, RetrySafety, SessionId,
        };
        let action_id = ActionId::new();
        let grant = CapabilityGrant {
            name: CapabilityName::parse("terminal.session").unwrap(),
            scope: ResourceScope::Exact(
                ResourceId::parse("workspace:linux-compact-terminal").unwrap(),
            ),
            budget: GrantBudget {
                max_calls: Some(100),
                max_bytes: Some(4 * 1024 * 1024),
                expires_at_ms: None,
            },
        };
        let pin = catalog
            .pin_attempt(
                catalog.revision(),
                &local_ai_tools::ToolName::parse("terminal.session").unwrap(),
                action_id,
                &input,
                vec![grant.clone()],
                manager.configuration_sha256(),
                manager.isolation_profile_sha256(),
            )
            .unwrap();
        Self {
            proposal: local_ai_controller::ActionProposal {
                action_id,
                session_id: SessionId::new(),
                correlation_id: CorrelationId::new(),
                idempotency_key: IdempotencyKey::new(),
                retry_safety: RetrySafety::RequiresReconciliation,
                action_kind: "terminal.session".into(),
                required_grant: grant,
                input,
            },
            pin,
            id: ActionAttemptId::new(),
            prepared_at: now_ms(),
        }
    }
    fn run(
        &self,
        manager: &LinuxDurableTerminalManager,
        evidence: &EvidenceStore,
        catalog: &local_ai_tools::ToolCatalog,
        recovering: bool,
        root: &Path,
        label: &str,
    ) -> local_ai_controller::ActionObservation {
        use local_ai_controller::{ActionReconciler, ToolExecutor};
        let observed_at = now_ms();
        let mut executor = local_ai_tools::DurableTerminalToolExecutor::new(
            manager,
            evidence,
            catalog,
            self.pin.clone(),
            self.id,
            self.prepared_at,
            observed_at,
        );
        let observation = if recovering {
            executor.reconcile(&self.proposal)
        } else {
            executor.execute(&self.proposal)
        }
        .unwrap();
        let output_blob = evidence
            .verify(observation.evidence_sha256.expect("retained output"))
            .unwrap();
        assert_eq!(
            fs::read(output_blob.path).unwrap(),
            serde_json::to_vec(&observation.output).unwrap()
        );
        fs::write(root.join(format!("{label}.json")),serde_json::to_vec_pretty(&serde_json::json!({
            "recovery":recovering,"proposal":self.proposal,"pinned_attempt":self.pin,"action_attempt_id":self.id,
            "prepared_at_ms":self.prepared_at,"observed_at_ms":observed_at,"observation":observation
        })).unwrap()).unwrap();
        observation
    }
}
fn compact_linux_snapshot(
    root: &Path,
    label: &str,
    manager: &LinuxDurableTerminalManager,
    id: TerminalSessionId,
) -> DurableTerminalReceipt {
    let receipt = manager.reconcile(id, now_ms()).unwrap();
    fs::write(
        root.join(format!("{label}.json")),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .unwrap();
    receipt
}
#[test]
#[ignore = "requires exact user-systemd, Bubblewrap, and freshly built supervisor/sandbox binaries"]
#[allow(clippy::too_many_lines)]
fn compact_facade_linux_preserves_lf_identity_ack_and_no_replay() {
    use local_ai_controller::ActionStatus;
    use local_ai_core::ToolSchemaLimits;
    use local_ai_tools::{
        ProcessToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState,
        ToolVersion,
    };
    use serde_json::json;
    let fixture = CompactLinuxEvidence {
        root: tempfile::tempdir().unwrap(),
    };
    let root = fixture.root.path();
    let workspace = root.join("workspace");
    let state = root.join("state");
    let evidence_root = root.join("evidence");
    for path in [&workspace, &state, &evidence_root] {
        private_directory(path);
    }
    let evidence = EvidenceStore::open(&evidence_root).unwrap();
    let helper = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("sandbox helper path"),
    );
    let supervisor = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_TERMINAL_SUPERVISOR").expect("terminal supervisor path"),
    );
    let mut process = process_profile(&workspace, &helper);
    process.maximum_timeout_ms = 120000;
    let profile = DurableTerminalSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("local-ai-terminal-supervisor", &supervisor),
        state_root: state.canonicalize().unwrap(),
        evidence_root: evidence_root.canonicalize().unwrap(),
        process_profile: process,
        control_environment: control_environment(),
        control_timeout_ms: 60000,
        stop_timeout_ms: 500,
        maximum_outer_runtime_ms: 131000,
        maximum_input_bytes: 16,
    };
    let manager = LinuxDurableTerminalManager::new(profile.clone()).unwrap();
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    let identity = ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").unwrap(),
        adapter_revision: "linux-compact-terminal-component".into(),
        adapter_sha256: Sha256Digest::hash(b"linux compact terminal component"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(
            b"component fixture only, not full UI/model admission",
        )),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: now_ms(),
            detail: "actual compact terminal component".into(),
        },
    };
    let registrations =
        local_ai_tools::durable_terminal_tool_registrations(&identity, &manager).unwrap();
    fs::write(
        root.join("registrations.json"),
        serde_json::to_vec_pretty(&registrations).unwrap(),
    )
    .unwrap();
    for registration in registrations {
        catalog.register(registration).unwrap();
    }
    fs::write(root.join("fixture.json"),serde_json::to_vec_pretty(&json!({
        "scope":"actual Linux compact terminal catalog/executor component, not full UI/model qualification",
        "profile":manager.profile(),"configuration_sha256":manager.configuration_sha256(),"isolation_profile_sha256":manager.isolation_profile_sha256(),
        "source_commit":std::env::var("LOCAL_AI_SOURCE_COMMIT").ok(),"inference_started":false,"installed_state_changed":false,
        "source_sha256":{"test":Sha256Digest::hash(include_bytes!("durable_terminal_adoption.rs")),
            "terminal_facade":Sha256Digest::hash(include_bytes!("../src/process/terminal_facade.rs")),
            "unified_common":Sha256Digest::hash(include_bytes!("../src/process/unified_common.rs")),
            "linux_unified":Sha256Digest::hash(include_bytes!("../src/process/unified.rs"))}
    })).unwrap()).unwrap();
    let start = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"start","name":"pilot","wait_ms":0,
        "process":{"program":"bash","arguments":["-c",concat!(
            "printf 'READY\\n'; IFS= read -r first; IFS= read -r second; ",
            "printf '%s|%s' \"$first\" \"$second\" > compact.log; printf 'SAVED\\n'; ",
            "while :; do stty size > size.txt; sleep 0.05; done")],"working_directory":".","environment":{},"timeout_ms":120000}}),
    );
    let id = TerminalSessionId::from_uuid(start.proposal.action_id.as_uuid());
    let mut cleanup = UnitCleanup(vec![format!("local-ai-terminal-{id}.service")]);
    let first = start.run(
        &manager,
        &evidence,
        &catalog,
        false,
        root,
        "01-start-action",
    );
    assert_eq!(first.status, ActionStatus::Passed);
    await_output(&manager, id, "READY");
    let original = compact_linux_snapshot(root, "02-ready-receipt", &manager, id);
    drop(manager);
    let manager = LinuxDurableTerminalManager::new(profile.clone()).unwrap();
    let adopted = start.run(
        &manager,
        &evidence,
        &catalog,
        true,
        root,
        "03-recovered-start-action",
    );
    assert_eq!(adopted.status, ActionStatus::Passed);
    let reopened = compact_linux_snapshot(root, "04-adopted-receipt", &manager, id);
    assert_eq!(
        original.projection.as_ref().unwrap().broker_process_id,
        reopened.projection.as_ref().unwrap().broker_process_id
    );
    assert_eq!(
        original.projection.as_ref().unwrap().target_process_id,
        reopened.projection.as_ref().unwrap().target_process_id
    );
    assert_eq!(original.unit.invocation_id, reopened.unit.invocation_id);
    let absent = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"cancel","cancel":["pilot"]}),
    );
    let before = compact_linux_snapshot(root, "05-before-absent-cancel-recovery", &manager, id);
    let recovered = absent.run(
        &manager,
        &evidence,
        &catalog,
        true,
        root,
        "06-absent-cancel-recovery-action",
    );
    assert_eq!(recovered.output["results"][0]["status"], "not_found");
    let after = compact_linux_snapshot(root, "07-after-absent-cancel-recovery", &manager, id);
    assert_eq!(before.projection.unwrap().applied_sequence, 0);
    assert_eq!(after.projection.unwrap().applied_sequence, 0);
    assert_eq!(after.state, DurableTerminalState::Running);
    let commands = state.join(id.to_string()).join("commands");
    assert_eq!(fs::read_dir(&commands).unwrap().count(), 0);
    let enter = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"use","target":"pilot","input":"","submit":true,"wait_ms":0}),
    );
    assert_eq!(
        enter
            .run(
                &manager,
                &evidence,
                &catalog,
                false,
                root,
                "08-empty-enter-action"
            )
            .status,
        ActionStatus::Passed
    );
    let send = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"use","target":"pilot","input":"hi Ω🌟","submit":true,"wait_ms":0}),
    );
    assert_eq!(
        send.run(
            &manager,
            &evidence,
            &catalog,
            false,
            root,
            "09-unicode-input-action"
        )
        .status,
        ActionStatus::Passed
    );
    await_output(&manager, id, "SAVED");
    assert_eq!(
        send.run(
            &manager,
            &evidence,
            &catalog,
            true,
            root,
            "10-recovered-input-action"
        )
        .status,
        ActionStatus::Passed
    );
    assert_eq!(
        fs::read(workspace.join("compact.log")).unwrap(),
        "|hi Ω🌟".as_bytes()
    );
    let first_command: serde_json::Value =
        serde_json::from_slice(&fs::read(commands.join("00000000000000000001.json")).unwrap())
            .unwrap();
    assert_eq!(
        first_command["command"],
        json!({"kind":"write","input":"\n","submit":false})
    );
    let resize = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"use","target":"pilot","rows":40,"columns":120,"wait_ms":0}),
    );
    assert_eq!(
        resize
            .run(
                &manager,
                &evidence,
                &catalog,
                false,
                root,
                "11-resize-action"
            )
            .status,
        ActionStatus::Passed
    );
    for _ in 0..200 {
        if fs::read(workspace.join("size.txt")).is_ok_and(|b| b == b"40 120\n") {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fs::read(workspace.join("size.txt")).unwrap(), b"40 120\n");
    let listing = CompactLinuxAttempt::new(&manager, &catalog, json!({"action":"use"}));
    let listed = listing.run(&manager, &evidence, &catalog, false, root, "12-list-action");
    assert_eq!(listed.output["workers"][0]["name"], "pilot");
    assert_eq!(
        local_ai_tools::unified::names(&state, manager.configuration_sha256()).unwrap(),
        vec![(id.to_string(), Some("pilot".into()))]
    );
    let mut changed = CompactLinuxAttempt::new(&manager, &catalog, {
        let mut input = start.proposal.input.clone();
        input["rows"] = json!(30);
        input["columns"] = json!(120);
        input
    });
    changed.proposal.action_id = start.proposal.action_id;
    changed.id = start.id;
    changed.prepared_at = start.prepared_at;
    changed.pin = catalog
        .pin_attempt(
            catalog.revision(),
            &local_ai_tools::ToolName::parse("terminal.session").unwrap(),
            changed.proposal.action_id,
            &changed.proposal.input,
            changed.pin.required_grants.clone(),
            changed.pin.configuration_sha256,
            changed.pin.isolation_profile_sha256,
        )
        .unwrap();
    let changed_observation = changed.run(
        &manager,
        &evidence,
        &catalog,
        true,
        root,
        "13-changed-start-recovery-action",
    );
    assert_eq!(changed_observation.status, ActionStatus::Failed);
    assert!(
        changed_observation.output["message"]
            .as_str()
            .unwrap()
            .contains("replay changed")
    );
    let unchanged = compact_linux_snapshot(root, "14-after-changed-start-receipt", &manager, id);
    assert_eq!(unchanged.projection.unwrap().rows, 40);
    let duplicate = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"start","name":"pilot","wait_ms":0,
        "process":{"program":"bash","arguments":["-c","echo BAD > duplicate.log"],"working_directory":".","environment":{},"timeout_ms":120000}}),
    );
    let duplicate_id = TerminalSessionId::from_uuid(duplicate.proposal.action_id.as_uuid());
    cleanup
        .0
        .push(format!("local-ai-terminal-{duplicate_id}.service"));
    let duplicate_observation = duplicate.run(
        &manager,
        &evidence,
        &catalog,
        false,
        root,
        "15-duplicate-name-action",
    );
    assert_eq!(duplicate_observation.status, ActionStatus::Failed);
    assert!(
        duplicate_observation.output["message"]
            .as_str()
            .unwrap()
            .contains("worker name already used")
    );
    assert!(!state.join(duplicate_id.to_string()).exists());
    assert!(!workspace.join("duplicate.log").exists());
    let cancel = CompactLinuxAttempt::new(
        &manager,
        &catalog,
        json!({"action":"cancel","cancel":["pilot"]}),
    );
    let cancelled = cancel.run(
        &manager,
        &evidence,
        &catalog,
        false,
        root,
        "16-cancel-action",
    );
    assert_eq!(cancelled.output["results"][0]["status"], "cancelled");
    let recovered = cancel.run(
        &manager,
        &evidence,
        &catalog,
        true,
        root,
        "17-recovered-cancel-action",
    );
    assert_eq!(recovered.output["results"][0]["status"], "cancelled");
    let final_receipt = compact_linux_snapshot(root, "18-final-receipt", &manager, id);
    assert_eq!(final_receipt.state, DurableTerminalState::Cancelled);
    assert_eq!(fs::read_dir(&commands).unwrap().count(), 4);
    assert_eq!(final_receipt.projection.as_ref().unwrap().input_bytes, 11);
    let cgroup = final_receipt.unit.control_group.clone();
    let released = manager.release(id, now_ms()).unwrap();
    fs::write(
        root.join("19-released-receipt.json"),
        serde_json::to_vec_pretty(&released).unwrap(),
    )
    .unwrap();
    assert!(cgroup_pids(&cgroup).is_empty());
    fs::write(root.join("20-effect-verification.json"),serde_json::to_vec_pretty(&json!({
        "terminal_session_id":id,"duplicate_session_id":duplicate_id,"exact_input_hex":fs::read(workspace.join("compact.log")).unwrap().iter().map(|b|format!("{b:02x}")).collect::<String>(),
        "command_count":4,"final_input_bytes":11,"remaining_cgroup_pids":cgroup_pids(&cgroup),
        "duplicate_journal_exists":state.join(duplicate_id.to_string()).exists(),"duplicate_file_exists":workspace.join("duplicate.log").exists(),
        "absent_cancel_command_id":absent.proposal.action_id
    })).unwrap()).unwrap();
}
