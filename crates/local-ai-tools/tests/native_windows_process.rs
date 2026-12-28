#![cfg(windows)]
//! Real native adapter/supervisor checks on the complete current source tree.
//! These are component/entry-point results, not full desktop/model qualification.
use local_ai_core::{ActionAttemptId, ConversationId, Sha256Digest};
use local_ai_store::EvidenceStore;
use local_ai_tools::process::{
    PinnedExecutable, WindowsAccessMode, WindowsProcessRequest, WindowsShell,
    native_windows::{WindowsProcessManager, WindowsProcessObservation, WindowsProcessProfile},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const SUPERVISOR: &str = env!("CARGO_BIN_EXE_local-ai-process-supervisor");

struct Fixture {
    manager: WindowsProcessManager,
    evidence: EvidenceStore,
    work: PathBuf,
    temp: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(base) = std::env::var_os("LOCAL_AI_NATIVE_PROCESS_EVIDENCE_ROOT") {
            let retain = (|| -> std::io::Result<()> {
                let target = PathBuf::from(base).join(self.manager.profile().chat_id.to_string());
                fs::create_dir(&target)?;
                fn copy(source: &Path, target: &Path) -> std::io::Result<()> {
                    for entry in fs::read_dir(source)? {
                        let entry = entry?;
                        let kind = entry.file_type()?;
                        let destination = target.join(entry.file_name());
                        if kind.is_dir() {
                            fs::create_dir(&destination)?;
                            copy(&entry.path(), &destination)?;
                        } else if kind.is_file() {
                            fs::copy(entry.path(), destination)?;
                        }
                    }
                    Ok(())
                }
                copy(self.temp.path(), &target)?;
                fs::write(
                    target.join("fixture.json"),
                    serde_json::to_vec_pretty(&json!({
                        "test":thread::current().name(),"profile":self.manager.profile(),
                        "original_fixture_root":self.temp.path(),"read_only_retained_snapshot":true,
                        "adapter_appcontainer_profile":format!("LocalAI.Desktop.{}",self.manager.profile().chat_id.to_string().replace('-',"")),
                        "profile_cleanup":"Retain exact synthetic profile identity until qualification/stability is verified; never enumerate/remove unrelated owner chat profiles."
                    }))?,
                )?;
                Ok(())
            })();
            if let Err(error) = retain {
                assert!(
                    thread::panicking(),
                    "Could not retain native process fixture evidence: {error}"
                );
                eprintln!("Native fixture evidence retention failed during test failure: {error}");
            }
        }
    }
}
fn pin(name: &str, path: &Path) -> PinnedExecutable {
    PinnedExecutable {
        name: name.into(),
        path: path.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(path).unwrap()),
    }
}
fn fixture(mode: WindowsAccessMode, project: bool) -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path().join("native project café ☕");
    fs::create_dir(&work).unwrap();
    let worker = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_WINDOWS_WORKER")
            .expect("Explicit pinned native adapter fixture path"),
    );
    let profile = WindowsProcessProfile {
        version: 1,
        chat_id: ConversationId::new(),
        mode,
        workspace_root: project.then_some(work.clone()),
        state_root: temp.path().join("state"),
        evidence_root: temp.path().join("evidence"),
        worker: pin("native-windows-worker", &worker),
        supervisor: pin("native-process-supervisor", Path::new(SUPERVISOR)),
        shells: vec![],
            project_access: None,
        maximum_timeout_ms: 3_600_000,
    };
    let evidence = EvidenceStore::open(&profile.evidence_root).unwrap();
    let manager = WindowsProcessManager::new(profile).unwrap();
    Fixture {
        manager,
        evidence,
        work,
        temp,
    }
}
fn request(shell: WindowsShell, command: &str, timeout: u64) -> WindowsProcessRequest {
    WindowsProcessRequest {
        shell,
        command: command.into(),
        working_directory: ".".into(),
        timeout_ms: timeout,
    }
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn owner_lifecycle_stop_cancels_only_the_selected_chats_jobs_and_is_replay_safe() {
    use local_ai_tools::process::native_windows::cancel_chat_processes;
    let f=fixture(WindowsAccessMode::Full,true);
    let mut peer_profile=f.manager.profile().clone();
    peer_profile.chat_id=ConversationId::new();
    let peer=WindowsProcessManager::new(peer_profile).unwrap();
    let own=ActionAttemptId::new();let other=ActionAttemptId::new();
    f.manager.start(own,1,request(WindowsShell::Powershell,"Add-Content own-once.txt once; Write-Output READY; Start-Sleep -Seconds 60",90_000)).unwrap();
    peer.start(other,1,request(WindowsShell::Powershell,"Write-Output PEER; Start-Sleep -Seconds 60",90_000)).unwrap();
    let started=Instant::now();
    while !f.work.join("own-once.txt").exists() {
        assert!(started.elapsed()<Duration::from_secs(20),"fixture command did not become ready");
        thread::sleep(Duration::from_millis(25));
    }
    let receipt=cancel_chat_processes(&f.manager.profile().state_root,f.manager.profile().chat_id,10_000).unwrap();
    assert_eq!(receipt["complete"],true,"{receipt}");
    assert_eq!(done(&f.manager,own).output.unwrap()["termination"],"cancelled");
    assert!(peer.observe(other).unwrap().output.is_none(),"another agent's job was cancelled");
    let replay=cancel_chat_processes(&f.manager.profile().state_root,f.manager.profile().chat_id,100).unwrap();
    assert_eq!(replay["complete"],true);
    assert_eq!(fs::read_to_string(f.work.join("own-once.txt")).unwrap().lines().count(),1);
    let retained=f.manager.profile().state_root.join(f.manager.profile().chat_id.to_string()).join(own.to_string()).join("request.json");
    let original=fs::read(&retained).unwrap();
    let mut forged:Value=serde_json::from_slice(&original).unwrap();
    forged["profile"]["chat_id"]=json!(peer.profile().chat_id);
    fs::write(&retained,serde_json::to_vec(&forged).unwrap()).unwrap();
    let rejected=cancel_chat_processes(&f.manager.profile().state_root,f.manager.profile().chat_id,100).unwrap();
    assert_eq!(rejected["complete"],false);
    assert!(!rejected["errors"].as_array().unwrap().is_empty());
    assert!(peer.observe(other).unwrap().output.is_none());
    fs::write(retained,original).unwrap();
    peer.cancel(other).unwrap();done(&peer,other);
}
fn done(manager: &WindowsProcessManager, id: ActionAttemptId) -> WindowsProcessObservation {
    let start = Instant::now();
    loop {
        let observed = manager.observe(id).unwrap();
        if observed.output.is_some() {
            return observed;
        }
        assert!(
            start.elapsed() < Duration::from_secs(35),
            "Native fixture did not settle: {}",
            observed.state
        );
        thread::sleep(Duration::from_millis(30));
    }
}
fn output(manager: &WindowsProcessManager, process: WindowsProcessRequest) -> Value {
    let id = ActionAttemptId::new();
    manager.start(id, 1, process).unwrap();
    let observed = done(manager, id);
    let output = observed.output.unwrap();
    assert!(
        output.get("error").is_none(),
        "Native fixture failed: {output}"
    );
    output
}

#[test]
#[ignore = "Explicit native Windows adapter fixture"]
fn both_shells_run_in_the_requested_project_subdirectory() {
    let fixture=fixture(WindowsAccessMode::Full,true);
    let subdir=fixture.work.join("Assets/Audio");
    fs::create_dir_all(&subdir).unwrap();
    for (shell,command,file) in [
        (WindowsShell::Cmd,"echo native>cwd-cmd.txt","cwd-cmd.txt"),
        (WindowsShell::Powershell,"Set-Content -LiteralPath cwd-ps.txt -Value native","cwd-ps.txt"),
    ] {
        let mut process=request(shell,command,20000);
        process.working_directory=r"Assets\Audio".into();
        let result=output(&fixture.manager,process);
        assert_eq!(result["exit_code"],0,"{result}");
        assert_eq!(Path::new(result["working_directory"].as_str().unwrap()).canonicalize().unwrap(),subdir.canonicalize().unwrap());
        assert!(subdir.join(file).is_file());
        assert!(!fixture.work.join(file).exists());
    }
    let mut invalid=request(WindowsShell::Cmd,"echo should-not-run",20000);
    invalid.working_directory=r"Assets\..\..\outside".into();
    assert!(fixture.manager.start(ActionAttemptId::new(),1,invalid).is_err());
    let mut missing=request(WindowsShell::Cmd,"echo should-not-run",20000);
    missing.working_directory="missing/subdirectory".into();
    let attempt=ActionAttemptId::new();
    assert!(fixture.manager.start(attempt,1,missing).is_err());
    assert!(!fixture.manager.profile().state_root.join(fixture.manager.profile().chat_id.to_string()).join(attempt.to_string()).exists());
}

#[test]
#[ignore = "Explicit native Windows runtime and real command side effects in isolated fixtures"]
fn both_shells_use_the_bound_project_and_retain_raw_output_evidence() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    for (shell, command, file) in [
        (
            WindowsShell::Cmd,
            "echo native-cmd>cmd.txt & cd & echo cmd-ready",
            "cmd.txt",
        ),
        (
            WindowsShell::Powershell,
            "Set-Content -LiteralPath 'ps.txt' -Value 'native-ps'; Write-Output 'café ✓'; (Get-Location).Path",
            "ps.txt",
        ),
    ] {
        let result = output(&fixture.manager, request(shell, command, 20_000));
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["termination"], "completed");
        assert!(fixture.work.join(file).is_file());
        assert_eq!(
            Path::new(result["working_directory"].as_str().unwrap())
                .canonicalize()
                .unwrap(),
            fixture.work.canonicalize().unwrap()
        );
        let stdout = &result["stdout"];
        let sha: Sha256Digest =
            serde_json::from_value(stdout["retained_evidence_sha256"].clone()).unwrap();
        let bytes = fixture
            .evidence
            .read_verified(sha, stdout["retained_bytes"].as_u64().unwrap(), 8192)
            .unwrap();
        assert_eq!(Sha256Digest::hash(&bytes), sha);
        if shell == WindowsShell::Powershell {
            assert!(stdout["head_text"].as_str().unwrap().contains("café ✓"));
        }
    }
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn long_scripts_stage_without_command_line_limits_and_output_stays_bounded() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let script = format!(
        "{}\nSet-Content -LiteralPath 'staged.txt' -Value 'stage-ok'; Write-Output ('x' * 12000)",
        "# retained long script\n".repeat(400)
    );
    let result = output(
        &fixture.manager,
        request(WindowsShell::Powershell, &script, 20_000),
    );
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["stdout"]["retained_bytes"], 8192);
    assert_eq!(result["stdout"]["truncated"], true);
    assert!(result["stdout"]["total_bytes"].as_u64().unwrap() > 8192);
    assert!(fixture.work.join("staged.txt").is_file());
    let broken = output(
        &fixture.manager,
        request(WindowsShell::Powershell, "Write-Output (", 20_000),
    );
    assert_eq!(broken["exit_code"], 2);
    assert!(
        broken["stderr"]["head_text"]
            .as_str()
            .unwrap()
            .contains("syntax error")
    );
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn reopening_and_duplicate_supervisor_invocations_never_repeat_effects() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let id = ActionAttemptId::new();
    let process = request(
        WindowsShell::Powershell,
        "Add-Content -LiteralPath 'once.txt' -Value 'once'; Start-Sleep -Seconds 3; Write-Output done",
        20_000,
    );
    fixture.manager.start(id, 1, process.clone()).unwrap();
    let profile = fixture.manager.profile().clone();
    let reopened = WindowsProcessManager::new(profile.clone()).unwrap();
    reopened.start(id, 1, process.clone()).unwrap();
    let folder = profile
        .state_root
        .join(profile.chat_id.to_string())
        .join(id.to_string());
    let hash = Sha256Digest::hash(&fs::read(folder.join("request.json")).unwrap());
    for settled in [false, true] {
        if settled {
            assert_eq!(done(&reopened, id).output.unwrap()["exit_code"], 0);
        }
        assert!(
            local_ai_host::windows_job::spawn_hidden(
                Command::new(SUPERVISOR)
                    .arg("--request")
                    .arg(folder.join("request.json"))
                    .arg("--sha256")
                    .arg(hash.to_string())
            )
            .unwrap()
            .wait()
            .unwrap()
            .success()
        );
    }
    assert_eq!(
        fs::read_to_string(fixture.work.join("once.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let changed = request(WindowsShell::Cmd, "echo wrong>>once.txt", 20_000);
    assert!(reopened.start(id, 1, changed).is_err());
    assert_eq!(
        fs::read_to_string(fixture.work.join("once.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn cancellation_and_timeout_keep_partial_output_and_stop_descendants() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let timed = output(
        &fixture.manager,
        request(
            WindowsShell::Powershell,
            "Write-Output before-timeout; Start-Sleep -Seconds 10",
            800,
        ),
    );
    assert_eq!(timed["termination"], "timed_out");
    assert!(timed["exit_code"].is_null());
    let id = ActionAttemptId::new();
    fixture.manager.start(id,1,request(WindowsShell::Powershell,
        "Start-Process -FilePath $env:ComSpec -ArgumentList '/d','/c','ping -n 5 127.0.0.1 >nul & echo survived>child.txt' -WindowStyle Hidden; Write-Output child-ready; Start-Sleep -Seconds 15",25_000)).unwrap();
    let started = Instant::now();
    loop {
        let observed = fixture.manager.observe(id).unwrap();
        if observed.live_progress.as_ref().is_some_and(|p| {
            p["stdout"]["head_text"]
                .as_str()
                .is_some_and(|t| t.contains("child-ready"))
        }) {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(15));
        thread::sleep(Duration::from_millis(25));
    }
    fixture.manager.cancel(id).unwrap();
    let cancelled = done(&fixture.manager, id).output.unwrap();
    assert_eq!(cancelled["termination"], "cancelled");
    assert!(
        cancelled["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .contains("child-ready")
    );
    thread::sleep(Duration::from_secs(5));
    assert!(!fixture.work.join("child.txt").exists());
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn locked_live_snapshot_does_not_abort_or_replay_the_running_command() {
    use std::os::windows::fs::OpenOptionsExt;
    let fixture = fixture(WindowsAccessMode::Full, true);
    let id = ActionAttemptId::new();
    fixture.manager.start(id, 1, request(WindowsShell::Powershell,
        "Add-Content once.txt once; Write-Output READY; Start-Sleep -Seconds 4; Write-Output FINISHED", 20_000)).unwrap();
    let started = Instant::now();
    loop {
        let observed = fixture.manager.observe(id).unwrap();
        if observed.live_progress.as_ref().is_some_and(|v|
            v["stdout"]["head_text"].as_str().is_some_and(|s| s.contains("READY"))) {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(15), "No first live snapshot");
        thread::sleep(Duration::from_millis(20));
    }
    let progress = fixture.manager.profile().state_root
        .join(fixture.manager.profile().chat_id.to_string())
        .join(id.to_string()).join("progress.json");
    // Hold the previous progress snapshot without sharing deletion, as a
    // Windows observer can do. Only future snapshot replacement is denied;
    // the process itself and its separate final receipt remain writable.
    let _reader = fs::OpenOptions::new().read(true).share_mode(1 | 2).open(progress).unwrap();
    let result = done(&fixture.manager, id).output.unwrap();
    assert_eq!(result["termination"], "completed", "{result}");
    assert_eq!(result["exit_code"], 0, "{result}");
    assert!(result["stdout"]["head_text"].as_str().unwrap().contains("FINISHED"), "{result}");
    assert!(result["progress_recording_error"].as_str().unwrap().contains("live progress journal publication"), "{result}");
    assert_eq!(fs::read_to_string(fixture.work.join("once.txt")).unwrap().lines().count(), 1);
}

#[test]
#[ignore = "Explicit native Windows runtime"]
fn killed_supervisor_leaves_an_interrupted_attempt_without_automatic_replay() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let id = ActionAttemptId::new();
    let profile = fixture.manager.profile();
    let process = request(
        WindowsShell::Powershell,
        "Add-Content -LiteralPath 'crash.txt' -Value 'once'; Write-Output ready; Start-Sleep -Seconds 20",
        30_000,
    );
    let folder = profile
        .state_root
        .join(profile.chat_id.to_string())
        .join(id.to_string());
    local_ai_host::private_fs::create_directory(&folder).unwrap();
    let record =
        json!({"version":1,"attempt":id,"prepared_at_ms":1,"profile":profile,"process":process});
    let bytes = serde_json::to_vec(&record).unwrap();
    fs::write(folder.join("request.json"), &bytes).unwrap();
    fs::write(folder.join("supervisor.lock"), []).unwrap();
    let mut child = local_ai_host::windows_job::spawn_hidden(
        Command::new(SUPERVISOR)
            .arg("--request")
            .arg(folder.join("request.json"))
            .arg("--sha256")
            .arg(Sha256Digest::hash(&bytes).to_string()),
    )
    .unwrap();
    let start = Instant::now();
    while !fixture.work.join("crash.txt").is_file() {
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(30));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(fixture.manager.observe(id).unwrap().state, "interrupted");
    assert_eq!(
        fixture.manager.start(id, 1, process).unwrap().state,
        "interrupted"
    );
    assert_eq!(
        fs::read_to_string(fixture.work.join("crash.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
#[ignore = "Explicit native Windows runtime; preserve existing AppContainer isolation"]
fn limited_adapter_still_uses_its_private_workspace() {
    let fixture = fixture(WindowsAccessMode::Limited, false);
    let result = output(
        &fixture.manager,
        request(WindowsShell::Cmd, "echo limited-ready & cd", 20_000),
    );
    assert_eq!(result["exit_code"], 0);
    assert!(
        result["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .contains("limited-ready")
    );
    assert_ne!(
        result["working_directory"].as_str().unwrap(),
        fixture.work.to_str().unwrap()
    );
}

#[test]
#[ignore = "Explicit pinned adapter identity and retained native history"]
fn changed_runtime_cannot_launch_but_completed_history_remains_readable() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let id = ActionAttemptId::new();
    fixture
        .manager
        .start(
            id,
            1,
            request(WindowsShell::Cmd, "echo once>history.txt", 20_000),
        )
        .unwrap();
    assert_eq!(done(&fixture.manager, id).output.unwrap()["exit_code"], 0);
    let mut profile = fixture.manager.profile().clone();
    let isolated = fixture.temp.path().join("adapter-copy.exe");
    fs::copy(&profile.worker.path, &isolated).unwrap();
    profile.worker.path = isolated.clone();
    let copied = WindowsProcessManager::new(profile.clone()).unwrap();
    fs::write(&isolated, b"changed fixture image").unwrap();
    assert!(
        copied
            .start(
                ActionAttemptId::new(),
                1,
                request(WindowsShell::Cmd, "echo wrong>>history.txt", 20_000)
            )
            .is_err()
    );
    let reader = WindowsProcessManager::new(profile).unwrap();
    assert_eq!(reader.observe(id).unwrap().output.unwrap()["exit_code"], 0);
    assert_eq!(
        fs::read_to_string(fixture.work.join("history.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
#[ignore = "Explicit native shared-project execution with two independent actor stores"]
fn separate_agents_share_one_selected_project_without_private_project_copies() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let mut second_profile = fixture.manager.profile().clone();
    second_profile.chat_id = ConversationId::new();
    let second = WindowsProcessManager::new(second_profile).unwrap();
    let a = ActionAttemptId::new();
    let b = ActionAttemptId::new();
    fixture.manager.start(a,1,request(WindowsShell::Powershell,"Set-Content 'agent-a.txt' 'A'; $limit=[DateTime]::UtcNow.AddSeconds(12); while (!(Test-Path 'agent-b.txt') -and [DateTime]::UtcNow -lt $limit) {Start-Sleep -Milliseconds 25}; Get-Content 'agent-b.txt'",20_000)).unwrap();
    let ready = Instant::now();
    while !fixture.work.join("agent-a.txt").is_file() {
        assert!(ready.elapsed() < Duration::from_secs(15));
        thread::sleep(Duration::from_millis(20));
    }
    second
        .start(
            b,
            1,
            request(
                WindowsShell::Cmd,
                "echo B>agent-b.txt & type agent-a.txt",
                20_000,
            ),
        )
        .unwrap();
    let first = done(&fixture.manager, a).output.unwrap();
    let other = done(&second, b).output.unwrap();
    assert_eq!(first["exit_code"], 0);
    assert_eq!(other["exit_code"], 0);
    assert!(first["stdout"]["head_text"].as_str().unwrap().contains('B'));
    assert!(other["stdout"]["head_text"].as_str().unwrap().contains('A'));
    assert!(fixture.manager.observe(b).is_err());
    assert!(second.observe(a).is_err());
    assert!(fixture.work.join("agent-a.txt").is_file());
    assert!(fixture.work.join("agent-b.txt").is_file());
}

#[test]
#[ignore = "Explicit current catalog/action boundary with native Windows side effects"]
#[allow(clippy::too_many_lines)] // One replay/name/cancellation sequence across the retained five contracts.
fn catalog_executor_preserves_grants_job_names_and_reconciliation() {
    use local_ai_controller::{ActionProposal, ActionReconciler, ActionStatus, ToolExecutor};
    use local_ai_core::{
        ActionId, CapabilityGrant, CapabilityName, CorrelationId, GrantBudget, IdempotencyKey,
        ResourceId, ResourceScope, RetrySafety, SessionId, ToolSchemaLimits,
    };
    use local_ai_tools::process::{
        ProcessToolIdentity,
        native_windows::tools::{NativeProcessToolExecutor, registrations},
    };
    use local_ai_tools::{
        QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName, ToolVersion,
    };
    let fixture = fixture(WindowsAccessMode::Full, true);
    let identity = ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").unwrap(),
        adapter_revision: "native-component-fixture".into(),
        adapter_sha256: Sha256Digest::hash(b"isolated component fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(
            b"component evidence only; not model qualification",
        )),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 1,
            detail: "component fixture".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in registrations(&identity, &fixture.manager).unwrap() {
        catalog.register(registration).unwrap();
    }
    let invoke = |kind: &str,
                  input: Value,
                  replay: bool,
                  action_id: ActionId,
                  attempt_id: ActionAttemptId| {
        let grant = CapabilityGrant {
            name: CapabilityName::parse(kind).unwrap(),
            scope: ResourceScope::Exact(ResourceId::parse("workspace:native-fixture").unwrap()),
            budget: GrantBudget {
                max_calls: Some(1),
                max_bytes: None,
                expires_at_ms: None,
            },
        };
        let pin = catalog
            .pin_attempt(
                catalog.revision(),
                &ToolName::parse(kind).unwrap(),
                action_id,
                &input,
                vec![grant.clone()],
                fixture.manager.configuration_sha256().unwrap(),
                fixture.manager.isolation_sha256().unwrap(),
            )
            .unwrap();
        let proposal = ActionProposal {
            action_id,
            session_id: SessionId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: kind.into(),
            required_grant: grant,
            input,
        };
        let mut cancelled = || false;
        let mut executor = NativeProcessToolExecutor {
            manager: &fixture.manager,
            evidence: &fixture.evidence,
            catalog: &catalog,
            attempt: pin,
            action_attempt_id: attempt_id,
            prepared_at_ms: 1,
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        };
        if replay {
            executor.reconcile(&proposal).unwrap()
        } else {
            executor.execute(&proposal).unwrap()
        }
    };
    let id = ActionId::new();
    let attempt = ActionAttemptId::new();
    let input =
        json!({"shell":"cmd","command":"echo catalog-once>>catalog.txt","working_directory":"."});
    assert_eq!(
        invoke("process.run", input.clone(), false, id, attempt).status,
        ActionStatus::Passed
    );
    assert_eq!(
        invoke("process.run", input, true, id, attempt).status,
        ActionStatus::Passed
    );
    assert_eq!(
        fs::read_to_string(fixture.work.join("catalog.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    let job = ActionId::new();
    let job_attempt = ActionAttemptId::new();
    let started = invoke(
        "process.job",
        json!({"action":"start","name":"training","wait_ms":0,
        "process":{"shell":"powershell","command":"Write-Output started; Start-Sleep -Seconds 12","working_directory":"."}}),
        false,
        job,
        job_attempt,
    );
    assert_eq!(started.status, ActionStatus::Passed);
    assert_eq!(
        started.output["results"][0]["receipt"]["job_id"],
        job.to_string()
    );
    assert_eq!(
        started.output["results"][0]["receipt"]["action_attempt_id"],
        job_attempt.to_string()
    );
    let listed = invoke(
        "process.job",
        json!({"action":"use"}),
        false,
        ActionId::new(),
        ActionAttemptId::new(),
    );
    assert_eq!(listed.output["workers"][0]["name"], "training");
    let duplicate = invoke(
        "process.job",
        json!({"action":"start","name":"training","process":{"shell":"cmd","command":"echo wrong>>catalog.txt","working_directory":"."}}),
        false,
        ActionId::new(),
        ActionAttemptId::new(),
    );
    assert_eq!(duplicate.status, ActionStatus::Failed);
    assert_eq!(duplicate.output["recoverable"], true);
    let observed = invoke(
        "process.job.status",
        json!({"job_id":job.to_string()}),
        false,
        ActionId::new(),
        ActionAttemptId::new(),
    );
    assert_eq!(observed.status, ActionStatus::Passed);
    let cancelled = invoke(
        "process.job.cancel",
        json!({"job_id":job.to_string()}),
        false,
        ActionId::new(),
        ActionAttemptId::new(),
    );
    assert_eq!(cancelled.status, ActionStatus::Passed);
    assert_eq!(
        done(&fixture.manager, job_attempt).output.unwrap()["termination"],
        "cancelled"
    );
    let leaf_attempt = ActionAttemptId::new();
    let leaf = invoke(
        "process.job.start",
        json!({"process":{"shell":"cmd","command":"echo leaf-ready","working_directory":"."}}),
        false,
        ActionId::new(),
        leaf_attempt,
    );
    assert_eq!(leaf.status, ActionStatus::Passed);
    assert_eq!(
        done(&fixture.manager, leaf_attempt).output.unwrap()["exit_code"],
        0
    );
}

fn retained_overlay(fixture: &Fixture, attempt: ActionAttemptId) -> (PathBuf, Sha256Digest) {
    use local_ai_core::{ActionId, DraftId, TaskId};
    use local_ai_store::{DraftRecord, DraftStatus};
    use local_ai_tools::process::execution_overlay::DraftExecutionOverlayReceipt;
    use std::io::Write;
    fs::write(fixture.work.join("target.txt"), b"original target\n").unwrap();
    let overlays = fixture.temp.path().join("overlays");
    if !overlays.exists() {
        local_ai_host::private_fs::create_directory(&overlays).unwrap();
    }
    let entry = overlays.join(attempt.to_string());
    local_ai_host::private_fs::create_directory(&entry).unwrap();
    let workspace = entry.join("workspace");
    local_ai_host::private_fs::create_directory(&workspace).unwrap();
    let content = b"first accepted chunk\nsecond accepted chunk\n";
    let mut target =
        local_ai_host::private_fs::create_file(&workspace.join("target.txt"), false).unwrap();
    target.write_all(content).unwrap();
    target.sync_all().unwrap();
    drop(target);
    let draft = DraftRecord {
        draft_id: DraftId::new(),
        task_id: TaskId::new(),
        path: "target.txt".into(),
        base_workspace_revision: Sha256Digest::hash(b"fixture revision"),
        preimage_sha256: Some(Sha256Digest::hash(b"original target\n")),
        content_sha256: Sha256Digest::hash(content),
        accepted_bytes: content.len() as u64,
        append_count: 2,
        version: 3,
        status: DraftStatus::Open,
        created_by_action_id: ActionId::new(),
        updated_by_action_id: ActionId::new(),
        created_at_ms: 1,
        updated_at_ms: 2,
    };
    let mut receipt = DraftExecutionOverlayReceipt {
        version: 1,
        action_attempt_id: attempt,
        project_snapshot_sha256: Sha256Digest::hash(b"fixture snapshot"),
        workspace_revision: Sha256Digest::hash(b"fixture revision"),
        drafts: vec![draft],
        overlay_identity_sha256: Sha256Digest::from_bytes([0; 32]),
        workspace_root: workspace.canonicalize().unwrap(),
        created_at_ms: 3,
    };
    receipt.overlay_identity_sha256 = Sha256Digest::hash(
        &serde_json::to_vec(&(
            "local-ai-draft-overlay-v1",
            receipt.action_attempt_id,
            receipt.project_snapshot_sha256,
            receipt.workspace_revision,
            &receipt.drafts,
        ))
        .unwrap(),
    );
    let bytes = serde_json::to_vec(&receipt).unwrap();
    let mut file =
        local_ai_host::private_fs::create_file(&entry.join("draft-overlay.json"), false).unwrap();
    file.write_all(&bytes).unwrap();
    file.sync_all().unwrap();
    let sha = fixture.evidence.put_bytes(&bytes).unwrap().sha256;
    (receipt.workspace_root, sha)
}

#[test]
#[ignore = "Explicit native Windows runtime and isolated draft-overlay command effects"]
fn native_process_executes_full_accepted_overlay_and_recovers_without_replay() {
    let fixture = fixture(WindowsAccessMode::Full, true);
    let attempt = ActionAttemptId::new();
    let (workspace, sha) = retained_overlay(&fixture, attempt);
    let profile_sha = fixture.manager.configuration_sha256().unwrap();
    let process = request(
        WindowsShell::Powershell,
        "Get-Content -LiteralPath 'target.txt'; Add-Content -LiteralPath 'target.txt' -Value 'generated'; Add-Content -LiteralPath 'effect-count.txt' -Value 'once'; (Get-Location).Path",
        20000,
    );
    fixture
        .manager
        .start_with_execution_overlay(
            attempt,
            4,
            process.clone(),
            Some(workspace.clone()),
            Some(sha),
        )
        .unwrap();
    let observed = done(&fixture.manager, attempt);
    let result = observed.output.clone().unwrap();
    assert!(result.get("error").is_none(), "{result}");
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["draft_overlay_sha256"], json!(sha));
    assert_eq!(result["execution_workspace_root"], json!(workspace));
    assert_eq!(
        Path::new(result["working_directory"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        workspace
    );
    assert!(
        result["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .replace("\r\n", "\n")
            .contains("first accepted chunk\nsecond accepted chunk")
    );
    assert_eq!(
        fs::read(fixture.work.join("target.txt")).unwrap(),
        b"original target\n"
    );
    assert!(!fixture.work.join("effect-count.txt").exists());
    assert_eq!(
        fs::read_to_string(workspace.join("effect-count.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    assert_eq!(observed.configuration_sha256, profile_sha);
    let recovered = fixture
        .manager
        .start_with_execution_overlay(attempt, 4, process, Some(workspace.clone()), Some(sha))
        .unwrap();
    assert_eq!(recovered.request_sha256, observed.request_sha256);
    assert_eq!(recovered.output, observed.output);
    assert_eq!(
        fs::read_to_string(workspace.join("effect-count.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    fs::write(fixture.work.join("target.txt"), b"later owner change\n").unwrap();
    assert_eq!(
        fixture
            .manager
            .observe_with_execution_overlay(attempt, Some(&workspace), Some(sha))
            .unwrap()
            .output,
        observed.output
    );
    assert!(
        fixture
            .manager
            .observe_with_execution_overlay(attempt, None, None)
            .is_err()
    );
    assert_eq!(fixture.manager.configuration_sha256().unwrap(), profile_sha);
}

#[test]
#[ignore = "Explicit native Windows runtime; invalid overlays must have no process effects"]
fn native_process_rejects_unproven_overlay_root_changed_content_and_stale_preimage() {
    for failure in [
        "missing_hash",
        "wrong_hash",
        "changed_overlay",
        "stale_preimage",
        "arbitrary_root",
    ] {
        let fixture = fixture(WindowsAccessMode::Full, true);
        let attempt = ActionAttemptId::new();
        let (mut workspace, sha) = retained_overlay(&fixture, attempt);
        let mut supplied_sha = Some(sha);
        match failure {
            "missing_hash" => supplied_sha = None,
            "wrong_hash" => supplied_sha = Some(Sha256Digest::hash(b"unrelated proof")),
            "changed_overlay" => fs::write(
                workspace.join("target.txt"),
                b"only the last append fragment",
            )
            .unwrap(),
            "stale_preimage" => {
                fs::write(fixture.work.join("target.txt"), b"conflicting owner edit").unwrap()
            }
            _ => workspace = fixture.work.canonicalize().unwrap(),
        }
        let outcome = fixture.manager.start_with_execution_overlay(
            attempt,
            4,
            request(
                WindowsShell::Cmd,
                "echo must-not-run>forbidden-marker.txt",
                20000,
            ),
            Some(workspace.clone()),
            supplied_sha,
        );
        assert!(outcome.is_err(), "{failure} unexpectedly admitted");
        assert!(!workspace.join("forbidden-marker.txt").exists());
        assert!(!fixture.work.join("forbidden-marker.txt").exists());
        assert!(
            !fixture
                .manager
                .profile()
                .state_root
                .join(fixture.manager.profile().chat_id.to_string())
                .join(attempt.to_string())
                .exists()
        );
        assert!(
            local_ai_tools::process::native_windows::tools::named_jobs(&fixture.manager)
                .unwrap()
                .is_empty()
        );
        assert!(
            !fixture
                .manager
                .profile()
                .state_root
                .join(fixture.manager.profile().chat_id.to_string())
                .join("worker-names.sqlite")
                .exists()
        );
    }
}

#[test]
fn retained_completion_survives_lost_controller_and_old_timestamp_is_not_invented() {
    use local_ai_tools::process::native_windows::retained_process_completion;
    let f = fixture(WindowsAccessMode::Full, true);
    let id = ActionAttemptId::new();
    let profile = f.manager.profile().clone();
    // The existing EvidenceStore accepts normal inherited directory ACLs;
    // retained readback must use that contract without changing permissions.
    assert!(!local_ai_host::private_fs::is_owner_private(&profile.evidence_root).unwrap());
    let evidence_security = local_ai_host::private_fs::capture_security_descriptor(
        &local_ai_host::private_fs::open_security_file(&profile.evidence_root, false).unwrap(),
    ).unwrap();
    let owner = WindowsProcessManager::new(profile.clone()).unwrap();
    owner.start(id, 1, request(WindowsShell::Powershell,
        "[IO.File]::AppendAllText((Join-Path (Get-Location) 'recovered-once.txt'), 'once'); [Console]::WriteLine('retained café')", 60_000)).unwrap();
    drop(owner); // The supervisor must publish without a controller polling it.
    let started = Instant::now();
    let completion = loop {
        if let Some(done) = retained_process_completion(&profile.state_root, id).unwrap() {
            break done;
        }
        assert!(started.elapsed() < Duration::from_secs(40));
        thread::sleep(Duration::from_millis(25));
    };
    fs::write(f.temp.path().join("retained-completion-valid.json"), serde_json::to_vec_pretty(&json!({"request":completion.request,"request_sha256":completion.request_sha256,"configuration_sha256":completion.configuration_sha256,"output":completion.output,"finished_at_ms":completion.finished_at_ms,"completion_sha256":completion.completion_sha256,"result_record_sha256":completion.result_record_sha256,"evidence_directory_security_unchanged":true})).unwrap()).unwrap();
    assert_eq!(local_ai_host::private_fs::capture_security_descriptor(
        &local_ai_host::private_fs::open_security_file(&profile.evidence_root, false).unwrap(),
    ).unwrap(), evidence_security);
    assert!(completion.finished_at_ms.is_some_and(|at| at > 1));
    assert_eq!(completion.workspace_root, profile.workspace_root);
    assert_eq!(completion.evidence_root, profile.evidence_root);
    assert_eq!(completion.output["termination"], "completed");
    assert!(
        completion.output["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .contains("retained café")
    );
    assert_eq!(
        fs::read(f.work.join("recovered-once.txt")).unwrap(),
        b"once"
    );
    let chat = profile.state_root.join(profile.chat_id.to_string());
    let repeated = retained_process_completion(&chat, id).unwrap().unwrap();
    assert_eq!(repeated.request_sha256, completion.request_sha256);
    assert_eq!(repeated.finished_at_ms, completion.finished_at_ms);
    let result_path = chat.join(id.to_string()).join("result.json");
    let mut old: Value = serde_json::from_slice(&fs::read(&result_path).unwrap()).unwrap();
    old.as_object_mut().unwrap().remove("finished_at_ms");
    old.as_object_mut().unwrap().remove("completion_sha256");
    fs::write(&result_path, serde_json::to_vec(&old).unwrap()).unwrap();
    let old = retained_process_completion(&chat, id).unwrap().unwrap();
    assert_eq!(old.finished_at_ms, None);
    assert_eq!(old.output, completion.output);
    assert_eq!(
        fs::read(f.work.join("recovered-once.txt")).unwrap(),
        b"once"
    );
}

#[test]
fn retained_completion_rejects_changed_records_and_stream_evidence_without_effects() {
    use local_ai_tools::process::native_windows::retained_process_completion;
    let f = fixture(WindowsAccessMode::Full, true);
    let absent = f.temp.path().join("not-created-state");
    assert!(
        retained_process_completion(&absent, ActionAttemptId::new())
            .unwrap()
            .is_none()
    );
    assert!(!absent.exists());
    let id = ActionAttemptId::new();
    f.manager.start(id, 1, request(WindowsShell::Powershell,
        "[IO.File]::AppendAllText((Join-Path (Get-Location) 'tamper-once.txt'), 'once'); [Console]::WriteLine('evidence')", 60_000)).unwrap();
    done(&f.manager, id);
    let profile = f.manager.profile();
    let chat = profile.state_root.join(profile.chat_id.to_string());
    let directory = chat.join(id.to_string());
    let baseline = retained_process_completion(&chat, id).unwrap().unwrap();
    let request_path = directory.join("request.json");
    let original_request = fs::read(&request_path).unwrap();
    let mut changed: Value = serde_json::from_slice(&original_request).unwrap();
    changed["process"]["command"] = json!("throw 'must never run'");
    fs::write(&request_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(retained_process_completion(&chat, id).is_err());
    fs::write(&request_path, original_request).unwrap();
    let result_path = directory.join("result.json");
    let original_result = fs::read(&result_path).unwrap();
    let mut changed: Value = serde_json::from_slice(&original_result).unwrap();
    let original_stamp = changed["finished_at_ms"].as_i64().unwrap();
    changed["finished_at_ms"] = json!(original_stamp + 1);
    fs::write(&result_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(retained_process_completion(&chat, id).is_err());
    let mut changed: Value = serde_json::from_slice(&original_result).unwrap();
    changed.as_object_mut().unwrap().remove("completion_sha256");
    fs::write(&result_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(retained_process_completion(&chat, id).is_err());
    let mut changed: Value = serde_json::from_slice(&original_result).unwrap();
    // Rehash the changed output too: normalized text must still match its bytes.
    changed["output"]["stdout"]["head_text"] = json!("forged text");
    changed["output_sha256"] = json!(Sha256Digest::hash(
        &serde_json::to_vec(&changed["output"]).unwrap()
    ));
    changed["completion_sha256"] = json!(Sha256Digest::hash(
        &serde_json::to_vec(&(
            &changed["request_sha256"],
            &changed["output_sha256"],
            original_stamp,
        ))
        .unwrap()
    ));
    fs::write(&result_path, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(retained_process_completion(&chat, id).is_err());
    fs::write(&result_path, original_result).unwrap();
    let digest: Sha256Digest =
        serde_json::from_value(baseline.output["stdout"]["retained_evidence_sha256"].clone())
            .unwrap();
    let evidence_path = f.evidence.object_path(digest);
    let original_evidence = fs::read(&evidence_path).unwrap();
    fs::write(&evidence_path, b"tampered").unwrap();
    assert!(retained_process_completion(&chat, id).is_err());
    fs::write(&evidence_path, original_evidence).unwrap();
    assert_eq!(
        retained_process_completion(&chat, id)
            .unwrap()
            .unwrap()
            .output,
        baseline.output
    );
    assert_eq!(fs::read(f.work.join("tamper-once.txt")).unwrap(), b"once");
}
#[test]
#[ignore = "Explicit native worker CPU process live projection; not model qualification"]
fn live_process_head_is_verified_before_exit_after_reopen_and_on_truncation_cancel() {
    use local_ai_tools::process::native_windows::observe_live_process;
    let f=fixture(WindowsAccessMode::Full,true);
    let id=ActionAttemptId::new();
    f.manager.start(id,1,request(WindowsShell::Powershell,"[Console]::WriteLine('before-sleep'); [Console]::Out.Flush(); Start-Sleep -Seconds 3; [Console]::WriteLine('after-sleep')",15000)).unwrap();
    let profile=f.manager.profile().clone();
    let begin=Instant::now();
    let first=loop {
        if let Some(v)=observe_live_process(&profile,id,None,None,None).unwrap() {
            if v.output["stdout"]["head_text"].as_str().is_some_and(|s|s.contains("before-sleep")) {
                assert!(!v.finished,"Expected actual output while process still alive");break v;
            }
        }
        assert!(begin.elapsed()<Duration::from_secs(12));thread::sleep(Duration::from_millis(30));
    };
    // Read-only observer reconstructs no manager and works across desktop/store reopen.
    let again=observe_live_process(&profile,id,Some(first.request_sha256),None,None).unwrap().unwrap();
    assert_eq!(again.configuration_sha256,first.configuration_sha256);
    assert!(observe_live_process(&profile,id,Some(Sha256Digest::hash(b"wrong")),None,None).is_err());
    let mut wrong=profile.clone();wrong.workspace_root=Some(f.temp.path().to_path_buf());
    assert!(observe_live_process(&wrong,id,None,None,None).is_err());
    assert!(observe_live_process(&profile,id,None,Some(&f.work),None).is_err());
    done(&f.manager,id);
    let end=observe_live_process(&profile,id,Some(first.request_sha256),None,None).unwrap().unwrap();
    assert!(end.finished);assert!(end.output["stdout"]["head_text"].as_str().unwrap().contains("after-sleep"));
    let flood=ActionAttemptId::new();
    f.manager.start(flood,1,request(WindowsShell::Powershell,"[Console]::Write(('x' * 10000)); [Console]::Out.Flush(); Start-Sleep -Seconds 10",20000)).unwrap();
    let begin=Instant::now();
    let snapshot=loop {
        if let Some(v)=observe_live_process(&profile,flood,None,None,None).unwrap() {
            if v.output["stdout"]["total_bytes"].as_u64().unwrap_or(0)>=10000 {break v;}
        }
        assert!(begin.elapsed()<Duration::from_secs(12));thread::sleep(Duration::from_millis(30));
    };
    assert!(!snapshot.finished);assert_eq!(snapshot.output["stdout"]["retained_bytes"],8192);assert_eq!(snapshot.output["stdout"]["total_bytes"],10000);assert_eq!(snapshot.output["stdout"]["truncated"],true);assert_eq!(snapshot.output["stdout"]["tail_text"],"");
    f.manager.cancel(flood).unwrap();done(&f.manager,flood);
    let cancelled=observe_live_process(&profile,flood,Some(snapshot.request_sha256),None,None).unwrap().unwrap();assert_eq!(cancelled.output["termination"],"cancelled");
    let sha=cancelled.output["stdout"]["retained_evidence_sha256"].as_str().unwrap().parse().unwrap();
    fs::write(f.evidence.object_path(sha),b"tampered").unwrap();
    assert!(observe_live_process(&profile,flood,Some(snapshot.request_sha256),None,None).is_err());
}

#[test]
#[ignore = "Requires the explicitly pinned native worker; no commands are launched"]
fn modern_job_schema_matches_selected_manager_duration_and_shells() {
    use local_ai_tools::process::{ProcessToolIdentity,native_windows::tools::{registrations,JOB}};
    use local_ai_tools::{QualificationState,ToolHealth,ToolHealthState,ToolVersion};
    use local_ai_core::{ToolSchemaLimits,ToolSchemaValidator};
    let fixture=fixture(WindowsAccessMode::Full,true);
    let identity=ProcessToolIdentity{version:ToolVersion::parse("1.0.0").unwrap(),adapter_revision:"contract-regression".into(),adapter_sha256:Sha256Digest::hash(b"native-contract-check"),qualification:QualificationState::Qualified,qualification_evidence_sha256:Some(Sha256Digest::hash(b"component-only")),health:ToolHealth{state:ToolHealthState::Available,checked_at_ms:1,detail:"fixture".into()}};
    let registrations=registrations(&identity,&fixture.manager).unwrap();
    let schema=&registrations.iter().find(|r|r.descriptor.name.as_str()==JOB).unwrap().input_schema;
    let validator=ToolSchemaValidator::compile(schema,ToolSchemaLimits::default()).unwrap();
    let maximum=fixture.manager.profile().maximum_timeout_ms;
    let shell=fixture.manager.profile().shells[0].name.as_str();
    let foreground=json!({"action":"run","shell":shell,"command":"exit 0","working_directory":".","wait":maximum});
    assert!(validator.validate(&foreground).is_ok());
    let mut over=foreground.clone();over["wait"]=json!(maximum+1);assert!(validator.validate(&over).is_err());
    let process=WindowsProcessRequest{shell:if shell=="powershell"{WindowsShell::Powershell}else{WindowsShell::Cmd},command:"exit 0".into(),working_directory:".".into(),timeout_ms:maximum};
    assert!(process.validate(maximum).is_ok());
    let mut process=process;process.timeout_ms=maximum+1;assert!(process.validate(maximum).is_err());
    let background=json!({"action":"run","shell":shell,"command":"exit 0","working_directory":".","wait":"background","job_timeout_ms":maximum});
    assert!(validator.validate(&background).is_ok());
    let mut over=background;over["job_timeout_ms"]=json!(maximum+1);assert!(validator.validate(&over).is_err());
    let modern=&schema["anyOf"][1]["oneOf"];
    let expected=json!(fixture.manager.profile().shells.iter().map(|s|s.name.as_str()).collect::<Vec<_>>());
    assert_eq!(modern[0]["properties"]["shell"]["enum"],expected);
    assert_eq!(modern[1]["properties"]["shell"]["enum"],expected);
}
