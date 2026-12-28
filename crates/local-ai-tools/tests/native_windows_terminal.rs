#![cfg(windows)]
//! Native persistent terminal component/entry-point checks, not full desktop UI qualification.
use local_ai_core::{ActionAttemptId, ConversationId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_host::private_fs;
use local_ai_tools::process::{
    DurableTerminalCommandKind, DurableTerminalError, DurableTerminalStartRequest,
    DurableTerminalState, PinnedExecutable, ProcessRunRequest, WindowsAccessMode,
    native_windows::{
        WindowsDurableTerminalManager, WindowsDurableTerminalReceipt,
        WindowsTerminalSupervisorProfile,
    },
};
use std::os::windows::process::CommandExt as _;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const SUPERVISOR: &str = env!("CARGO_BIN_EXE_local-ai-terminal-supervisor");

#[test]
#[ignore = "Explicit native Windows runtime"]
fn owner_lifecycle_stop_cancels_retained_terminal_without_replaying_input() {
    use local_ai_tools::process::native_windows::terminal::cancel_chat_terminals;
    let f=Fixture::new();
    let req=f.powershell("Write-Output READY; $v=[Console]::ReadLine(); Write-Output $v",90_000);
    f.start(&req);
    f.wait(req.terminal_session_id,|r|r.supervisor.running);
    let receipt=cancel_chat_terminals(&f.profile.state_root,f.profile.chat_id,now()).unwrap();
    assert_eq!(receipt["complete"],true,"{receipt}");
    assert_eq!(f.manager().reconcile(req.terminal_session_id,now()).unwrap().state,DurableTerminalState::Cancelled);
    let replay=cancel_chat_terminals(&f.profile.state_root,f.profile.chat_id,now()).unwrap();
    assert_eq!(replay["complete"],true);
}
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
        let work = root.path().join("shared terminal project Ω");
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
                ("LOCAL_AI_NATIVE_TERMINAL_TEST".into(), "value 🌟".into()),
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
            let target =
                PathBuf::from(parent).join(format!("native-terminal-{}", self.profile.chat_id));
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
fn assert_descendant_exited(marker: &Path) {
    let pid = fs::read_to_string(marker).unwrap();
    let output = Command::new(
        local_ai_host::windows_text::system_directory()
            .unwrap()
            .join("tasklist.exe"),
    )
    .args([
        "/FI",
        &format!("PID eq {}", pid.trim()),
        "/FO",
        "CSV",
        "/NH",
    ])
    .creation_flags(0x08000000)
    .output()
    .unwrap();
    assert!(output.status.success());
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(&format!("\",\"{}\",", pid.trim())),
        "descendant remains active"
    );
}

#[test]
fn controller_restart_adopts_same_terminal_and_reconciles_input_once() {
    let fixture = Fixture::new();
    let script = r#"[IO.File]::AppendAllText('launch.log',"once`n"); Write-Output 'READY'; $line=[Console]::ReadLine(); [IO.File]::AppendAllText('input.log',$line+"`n"); Write-Output ('GOT:'+$line); Start-Sleep -Milliseconds 1000"#;
    let request = fixture.powershell(script, 30000);
    let id = request.terminal_session_id;
    fixture.start(&request);
    let first = fixture.output(id, "READY");
    fs::write(fixture.root.path().join("adoption-first-receipt.json"), serde_json::to_vec_pretty(&first).unwrap()).unwrap();
    let first_pid = first.projection.unwrap().target_process_id;
    // No manager owns the broker lifetime. Open a new one from the same state.
    let manager = fixture.manager();
    let adopted = manager.reconcile(id, now()).unwrap();
    fs::write(fixture.root.path().join("adoption-reopened-receipt.json"), serde_json::to_vec_pretty(&adopted).unwrap()).unwrap();
    assert_eq!(adopted.projection.unwrap().target_process_id, first_pid);
    let command = DurableTerminalCommandKind::Write {
        input: "hello 🌟".into(),
        submit: true,
    };
    let command_id = EventId::new();
    let at = now();
    manager
        .command(id, command_id, command.clone(), at)
        .unwrap();
    let (retained, receipt) = manager
        .reconcile_command(id, command_id, &command, at, now())
        .unwrap();
    assert_eq!(retained.sequence, 1);
    assert_eq!(receipt.request_sha256, first.request_sha256);
    let final_state = fixture.wait(id, |r| r.result.is_some());
    fs::write(fixture.root.path().join("adoption-final-receipt.json"), serde_json::to_vec_pretty(&final_state).unwrap()).unwrap();
    assert_eq!(final_state.state, DurableTerminalState::Completed);
    assert_eq!(
        fs::read_to_string(fixture.profile.workspace_root.join("launch.log")).unwrap(),
        "once\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.profile.workspace_root.join("input.log")).unwrap(),
        "hello 🌟\n"
    );
    let (_, again) = manager
        .reconcile_command(id, command_id, &command, at, now())
        .unwrap();
    assert_eq!(again.result, final_state.result);
    assert!(matches!(
        manager.prepare_command(id, EventId::new(), command, now()),
        Err(DurableTerminalError::SessionNotRunning)
    ));
    let value = serde_json::to_value(final_state).unwrap();
    assert!(value.get("unit").is_none());
    assert!(value.get("unit_name").is_none());
}
#[test]
fn duplicate_and_changed_input_commands_never_apply_twice() {
    let fixture = Fixture::new();
    let request=fixture.powershell("Write-Output 'READY'; $a=[Console]::ReadLine(); [IO.File]::AppendAllText('input.log',$a+\"`n\"); Write-Output 'WRITTEN'; Start-Sleep -Seconds 3",30000);
    let id = request.terminal_session_id;
    fixture.start(&request);
    fixture.output(id, "READY");
    let manager = fixture.manager();
    let event = EventId::new();
    let at = now();
    let command = DurableTerminalCommandKind::Write {
        input: "one".into(),
        submit: true,
    };
    manager.command(id, event, command.clone(), at).unwrap();
    manager.command(id, event, command.clone(), at).unwrap();
    assert!(matches!(
        manager.prepare_command(
            id,
            event,
            DurableTerminalCommandKind::Write {
                input: "changed".into(),
                submit: true
            },
            at
        ),
        Err(DurableTerminalError::ChangedReplay)
    ));
    fixture.output(id, "WRITTEN");
    assert_eq!(
        fs::read_to_string(fixture.profile.workspace_root.join("input.log")).unwrap(),
        "one\n"
    );
    manager
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Cancel,
            now(),
        )
        .unwrap();
}
#[test]
fn resize_unicode_project_and_environment_reach_real_shell() {
    let fixture = Fixture::new();
    let script = r#"[IO.File]::WriteAllText('context.txt',(Get-Location).Path+"`n"+$env:LOCAL_AI_NATIVE_TERMINAL_TEST); Write-Output 'READY'; $a=[Console]::ReadLine(); Write-Output ('SIZE:'+ [Console]::WindowHeight+' '+[Console]::WindowWidth); Write-Output ('GOT:'+$a)"#;
    let request = fixture.powershell(script, 30000);
    let id = request.terminal_session_id;
    fixture.start(&request);
    fixture.output(id, "READY");
    let manager = fixture.manager();
    manager
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Resize {
                rows: 40,
                columns: 120,
            },
            now(),
        )
        .unwrap();
    manager
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Write {
                input: "native Ω🌟".into(),
                submit: true,
            },
            now(),
        )
        .unwrap();
    let done = fixture.wait(id, |r| r.result.is_some());
    assert_eq!(done.state, DurableTerminalState::Completed);
    let output = done.projection.unwrap().output;
    let output = format!("{}{}", output.head_text, output.tail_text);
    assert!(output.contains("SIZE:40 120"), "{output}");
    assert!(output.contains("GOT:native Ω🌟"), "{output}");
    let data = fs::read_to_string(fixture.profile.workspace_root.join("context.txt")).unwrap();
    let (cwd, env) = data.split_once('\n').unwrap();
    assert_eq!(
        Path::new(cwd).canonicalize().unwrap(),
        fixture.profile.workspace_root
    );
    assert_eq!(env, "value 🌟");
}
#[test]
fn cmd_is_an_actual_supported_terminal_program() {
    let fixture = Fixture::new();
    if !fixture.profile.programs.contains_key("cmd") {
        return;
    }
    let request = fixture.request("cmd", vec!["/D".into(), "/Q".into()], 30000);
    let id = request.terminal_session_id;
    fixture.start(&request);
    let receipt = fixture.wait(id, |r| r.projection.is_some());
    assert!(receipt.supervisor.running);
    let manager = fixture.manager();
    manager
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Write {
                input: "echo cmd-complete>cmd-proof.txt".into(),
                submit: true,
            },
            now(),
        )
        .unwrap();
    manager
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Write {
                input: "exit /b 0".into(),
                submit: true,
            },
            now(),
        )
        .unwrap();
    let done = fixture.wait(id, |r| r.result.is_some());
    assert_eq!(done.state, DurableTerminalState::Completed);
    assert!(
        fs::read_to_string(fixture.profile.workspace_root.join("cmd-proof.txt"))
            .unwrap()
            .contains("cmd-complete")
    );
}
#[test]
fn requested_long_lifetime_is_retained_without_hidden_outer_clip() {
    let fixture = Fixture::new();
    let request = fixture.powershell(
        "Write-Output 'LONG_READY'; Start-Sleep -Seconds 60",
        172800123,
    );
    let id = request.terminal_session_id;
    fixture.start(&request);
    fixture.output(id, "LONG_READY");
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.path(id).join("terminal-request.json")).unwrap())
            .unwrap();
    assert_eq!(value["start"]["process"]["timeout_ms"], 172800123u64);
    assert!(value["profile"].get("maximum_outer_runtime_ms").is_none());
    fixture
        .manager()
        .command(
            id,
            EventId::new(),
            DurableTerminalCommandKind::Cancel,
            now(),
        )
        .unwrap();
}
#[test]
fn timeout_and_cancel_clean_owned_descendants() {
    for timeout in [true, false] {
        let fixture = Fixture::new();
        let script = r#"$p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60' -NoNewWindow -PassThru; [IO.File]::WriteAllText('descendant.pid',$p.Id.ToString()); Write-Output 'TREE_READY'; Start-Sleep -Seconds 60"#;
        let request = fixture.powershell(script, if timeout { 6000 } else { 30000 });
        let id = request.terminal_session_id;
        fixture.start(&request);
        fixture.output(id, "TREE_READY");
        if !timeout {
            fixture
                .manager()
                .command(
                    id,
                    EventId::new(),
                    DurableTerminalCommandKind::Cancel,
                    now(),
                )
                .unwrap();
        }
        let done = fixture.wait(id, |r| r.result.is_some());
        assert_eq!(
            done.state,
            if timeout {
                DurableTerminalState::TimedOut
            } else {
                DurableTerminalState::Cancelled
            }
        );
        assert_descendant_exited(&fixture.profile.workspace_root.join("descendant.pid"));
    }
}
#[test]
fn lost_broker_retains_ambiguity_and_never_relaunches_or_replays_input() {
    let fixture = Fixture::new();
    let request=fixture.powershell("[IO.File]::AppendAllText('launch.log',\"once`n\"); Write-Output 'READY'; Start-Sleep -Seconds 60",30000);
    let id = request.terminal_session_id;
    fixture.start(&request);
    let ready = fixture.output(id, "READY");
    let broker = ready.projection.unwrap().broker_process_id;
    let manager = fixture.manager();
    let event = EventId::new();
    let at = now();
    let command = DurableTerminalCommandKind::Write {
        input: "pending".into(),
        submit: true,
    };
    manager
        .prepare_command(id, event, command.clone(), at)
        .unwrap();
    let status = Command::new(
        local_ai_host::windows_text::system_directory()
            .unwrap()
            .join("taskkill.exe"),
    )
    .args(["/PID", &broker.to_string(), "/F"])
    .creation_flags(0x08000000)
    .status()
    .unwrap();
    assert!(status.success());
    let lost = fixture.wait(id, |r| r.supervisor.interrupted);
    assert!(lost.result.is_none());
    assert_eq!(lost.state, DurableTerminalState::Failed);
    let before = fs::read(fixture.profile.workspace_root.join("launch.log")).unwrap();
    let observed = manager.launch(id, now()).unwrap();
    assert!(observed.supervisor.interrupted);
    assert!(observed.result.is_none());
    let (_, same) = manager
        .reconcile_command(id, event, &command, at, now())
        .unwrap();
    assert!(same.supervisor.interrupted);
    assert_eq!(
        fs::read(fixture.profile.workspace_root.join("launch.log")).unwrap(),
        before
    );
}
#[test]
fn changed_launch_replay_and_limited_mode_do_not_start_a_new_process() {
    let fixture = Fixture::new();
    let request = fixture.powershell("Write-Output done", 30000);
    let at = now();
    let manager = fixture.manager();
    manager.prepare(&request, at).unwrap();
    let mut changed = request.clone();
    changed.process.timeout_ms += 1;
    assert!(matches!(
        manager.prepare(&changed, at),
        Err(DurableTerminalError::ChangedReplay)
    ));
    assert!(
        !fixture
            .path(request.terminal_session_id)
            .join("launch.claim")
            .exists()
    );
    let mut limited = fixture.profile.clone();
    limited.mode = WindowsAccessMode::Limited;
    let limited = WindowsDurableTerminalManager::new(limited).unwrap();
    let denied = fixture.powershell("Write-Output MUST_NOT_RUN", 30000);
    assert!(matches!(limited.prepare(&denied, now()), Err(DurableTerminalError::InvalidProfile)));
    assert!(!fixture.path(denied.terminal_session_id).exists());
    // A retained Full request cannot be adopted by a Limited configuration.
    assert!(matches!(limited.launch(request.terminal_session_id, now()), Err(DurableTerminalError::ConfigurationChanged)));
}

#[test]
fn plain_win32_pins_normalize_without_changing_the_selected_program_or_project() {
    let fixture = Fixture::new();
    let mut profile = fixture.profile.clone();
    profile.supervisor.path = local_ai_host::shell_path(&profile.supervisor.path).unwrap();
    for pin in profile.programs.values_mut() {
        pin.path = local_ai_host::shell_path(&pin.path).unwrap();
    }
    let manager = WindowsDurableTerminalManager::new(profile).unwrap();
    assert_eq!(manager.profile(), &fixture.profile);
    let request = fixture.request(
        "cmd",
        vec![
            "/D".into(),
            "/Q".into(),
            "/C".into(),
            "echo plain-profile>plain-profile.txt".into(),
        ],
        30000,
    );
    manager.prepare(&request, now()).unwrap();
    manager.launch(request.terminal_session_id, now()).unwrap();
    let finished = fixture.wait(request.terminal_session_id, |r| r.result.is_some());
    assert_eq!(finished.state, DurableTerminalState::Completed);
    assert!(
        fs::read_to_string(fixture.profile.workspace_root.join("plain-profile.txt"))
            .unwrap()
            .contains("plain-profile")
    );
}

#[test]
#[ignore = "explicit local ConPTY/.NET encoding diagnosis"]
fn native_console_input_encoding_probe() {
    let mut results = Vec::new();
    for (mode, prefix) in [
        ("baseline", ""),
        (
            "input_utf8",
            "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); ",
        ),
        (
            "both_utf8",
            "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ",
        ),
    ] {
        let fixture = Fixture::new();
        let script = format!(
            "{prefix}Write-Output ('ENCODING:'+ [Console]::InputEncoding.CodePage + '/' + [Console]::OutputEncoding.CodePage); Write-Output 'ENC_READY'; $line=[Console]::ReadLine(); [IO.File]::WriteAllText('encoding-input.txt',$line); Write-Output ('GOT:'+$line)"
        );
        let request = fixture.powershell(&script, 30000);
        let id = request.terminal_session_id;
        fixture.start(&request);
        fixture.output(id, "ENC_READY");
        fixture
            .manager()
            .command(
                id,
                EventId::new(),
                DurableTerminalCommandKind::Write {
                    input: "hello Ω🌟".into(),
                    submit: true,
                },
                now(),
            )
            .unwrap();
        let done = fixture.wait(id, |r| r.result.is_some());
        let input =
            fs::read_to_string(fixture.profile.workspace_root.join("encoding-input.txt")).unwrap();
        let output = done.projection.unwrap().output;
        let value = serde_json::json!({"mode":mode,"input":input,"output":format!("{}{}",output.head_text,output.tail_text)});
        println!("CONPTY_ENCODING_PROBE={}", value);
        if mode != "baseline" {
            assert_eq!(input, "hello Ω🌟");
        }
        results.push(value);
    }
    if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_TERMINAL_EVIDENCE_ROOT") {
        fs::write(
            PathBuf::from(parent).join(format!(
                "native-console-input-encoding-probe-{}.json",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            )),
            serde_json::to_vec_pretty(&results).unwrap(),
        )
        .unwrap();
    }
}
