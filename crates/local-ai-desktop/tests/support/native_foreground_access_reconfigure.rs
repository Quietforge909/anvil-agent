//! Full HTTP/native runtime access handoff, with only scripted loopback inference.
//! Both access modes are an explicit fixture declaration, not inherited admission.
use super::*;
use local_ai_desktop::{
    native_chat_startup::NativeStartupDesktop, native_chat_worker::NativeWorkerPhase,
};
const DESKTOP_STUB: &str = r#"using System;using System.IO;using System.Reflection;using System.Collections.Generic;using System.Web.Script.Serialization;
class Program {static void Main(){var j=new JavaScriptSerializer();var r=j.Deserialize<Dictionary<string,object>>(Console.In.ReadLine());var a=(string)r["action"];File.AppendAllText(Assembly.GetExecutingAssembly().Location+".calls",a+Environment.NewLine);if(a=="windows")Console.Write("{\"windows\":[]}");else Console.Write("{\"error\":\"CPU fixture refuses capture and desktop input\"}");}}"#;
fn desktop_stub(case: &Path) -> (PathBuf, Sha256Digest) {
    use std::os::windows::process::CommandExt;
    let source = case.join("access-desktop-stub.cs");
    fs::write(&source, DESKTOP_STUB).unwrap();
    let executable = local_ai_host::shell_path(case)
        .unwrap()
        .join("access-desktop-stub.exe");
    let compiler = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("Microsoft.NET/Framework64/v4.0.30319/csc.exe");
    let output = std::process::Command::new(compiler)
        .args(["/nologo", "/target:exe", "/r:System.Web.Extensions.dll"])
        .arg(format!("/out:{}", executable.display()))
        .arg(local_ai_host::shell_path(&source).unwrap())
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let executable = executable.canonicalize().unwrap();
    let sha = Sha256Digest::hash(&fs::read(&executable).unwrap());
    (executable, sha)
}
fn event(socket: &mut TcpStream, delta: Value, reason: &str) {
    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
    let event = json!({"id":"native-access-reconfigure-fixture","model":"fixture-model","system_fingerprint":"fixture-runtime","choices":[{"index":0,"delta":delta,"finish_reason":reason}],"usage":{"prompt_tokens":120,"completion_tokens":12,"total_tokens":132}});
    for bytes in [
        format!("data: {event}\n\n").into_bytes(),
        b"data: [DONE]\n\n".to_vec(),
    ] {
        write!(socket, "{:x}\r\n", bytes.len()).unwrap();
        socket.write_all(&bytes).unwrap();
        socket.write_all(b"\r\n").unwrap();
    }
    socket.write_all(b"0\r\n\r\n").unwrap();
}
#[test]
#[ignore = "Requires complete Windows runtime and native process adapter; CPU scripted inference only"]
fn waiting_owner_access_change_reconfigures_actual_worker_and_preserves_queued_input() {
    let (fixture, case) = prepare_fixture();
    let original = fs::read(&fixture.manifest_path).unwrap();
    let mut manifest: Value = serde_json::from_slice(&original).unwrap();
    manifest["supported_owner_access"] = json!(["full", "limited"]);
    save(&fixture.manifest_path, &manifest);
    save(
        &case.join("explicit-access-fixture-adaptation.json"),
        &json!({"scope":"only this component manifest admits both owner access modes; not an original full-only profile pass","previous_sha256":Sha256Digest::hash(&original),"current_sha256":Sha256Digest::hash(&fs::read(&fixture.manifest_path).unwrap())}),
    );
    let (desktop, desktop_sha) = desktop_stub(&case);
    let outside = case.join("outside-project-owner-sentinel.txt");
    fs::write(
        &outside,
        b"Private outside project sentinel must remain unchanged\n",
    )
    .unwrap();
    let outside_shell = local_ai_host::shell_path(&outside)
        .unwrap()
        .to_string_lossy()
        .replace("'", "''");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let traffic = Arc::new(Mutex::new(Vec::<Value>::new()));
    let server = thread::spawn({
        let stop = stop.clone();
        let traffic = traffic.clone();
        move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(30)))
                            .unwrap();
                        let (headers, bytes) = request_bytes(&mut socket);
                        let path = headers.lines().next().unwrap();
                        if path.contains("/input_tokens ") {
                            reply(&mut socket, json!({"input_tokens":120}));
                        } else if path.starts_with("POST /v1/chat/completions ") {
                            let index = {
                                let mut requests = traffic.lock().unwrap();
                                requests.push(serde_json::from_slice(&bytes).unwrap());
                                requests.len()
                            };
                            if index == 2 {
                                event(
                                    &mut socket,
                                    json!({"tool_calls":[{"index":0,"id":"limited-project-read","type":"function","function":{"name":"file.read","arguments":json!({"path":"owner.txt"}).to_string()}}]}),
                                    "tool_calls",
                                );
                            } else if index == 3 {
                                event(
                                    &mut socket,
                                    json!({"tool_calls":[{"index":0,"id":"limited-outside-read","type":"function","function":{"name":"process.run","arguments":json!({"shell":"powershell","command":format!("Get-Content -LiteralPath '{outside_shell}' -ErrorAction Stop"),"working_directory":".","timeout_ms":60000}).to_string()}}]}),
                                    "tool_calls",
                                );
                            } else {
                                assert!(
                                    index == 1 || index == 4,
                                    "No repeated inference after settled ordinary reply"
                                );
                                event(
                                    &mut socket,
                                    json!({"content":if index==1{"Initial Full owner reply."}else{"Queued Limited owner reply; existing files preserved."}}),
                                    "stop",
                                );
                            }
                        } else if path.starts_with("GET /slots?") {
                            reply(&mut socket, json!([]));
                        } else if path.starts_with("DELETE /v1/stream?") {
                            socket
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .unwrap();
                        } else {
                            panic!("Unexpected fixture route {path}")
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        }
    });
    let recipe = super::skill_comparisons::recipe(&fixture, &case, address);
    let mut service = HttpWorkerService::start_configured(
        &fixture,
        &case,
        &recipe,
        None,
        false,
        false,
        |startup| {
            startup.agents[0].resources.desktop = NativeStartupDesktop::PendingProvider;
        },
    );
    let first=service.call("POST","/api/messages",&json!({"chat_id":fixture.chat.id,"id":fixture.first.request_id,"text":fixture.first.text,"agent_id":"D1"}));
    assert_eq!(first.0, 200, "{first:?}");
    let deadline = std::time::Instant::now() + Duration::from_secs(1800);
    let old = loop {
        if let Some(h) = service.coordinator.handle(&fixture.chat).unwrap() {
            break h;
        }
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(100));
    };
    let first = wait_worker(&old, &case, "access-first-full", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner && s.last_model_turn.is_some()
    });
    assert_eq!(first.owner_access, Some(OwnerAccessMode::Full));
    assert!(old.reconfigure_requested());
    let queue_id = uuid::Uuid::new_v4().to_string();
    let queued=service.call("POST","/api/prompt-queue",&json!({"action":"add","chat_id":fixture.chat.id,"id":queue_id,"text":"QUEUED_DURING_ACCESS_CHANGE: inspect the owned project file, verify the outside read is refused, then reply."}));
    assert_eq!(queued.0, 200, "{queued:?}");
    assert_eq!(queued.1["accepted"], true);
    old.control.wake();
    assert!(
        old.reconfigure_requested(),
        "Ordinary wake never clears owner reconfiguration"
    );
    let old_boundary = wait_worker(&old, &case, "access-old-reconfigure-ready", |s| {
        s.phase == NativeWorkerPhase::ReconfigureReady
    });
    assert_eq!(old_boundary.task_id, first.task_id);
    wait_returned(&old);
    let successor = loop {
        if let Some(h) = service.coordinator.handle(&fixture.chat).unwrap() {
            if h.control.snapshot().generation != old.control.snapshot().generation {
                break h;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Access handoff did not start successor"
        );
        thread::sleep(Duration::from_millis(100));
    };
    let finished = wait_worker(&successor, &case, "access-limited-reply", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner
            && s.last_model_turn.is_some()
            && s.last_model_turn != first.last_model_turn
    });
    assert_eq!(finished.owner_access, Some(OwnerAccessMode::Limited));
    assert_eq!(finished.task_id, first.task_id);
    assert_eq!(finished.conversation_id, first.conversation_id);
    let requests = traffic.lock().unwrap().clone();
    assert_eq!(requests.len(), 4);
    assert!(
        requests[1]
            .to_string()
            .contains("QUEUED_DURING_ACCESS_CHANGE")
    );
    assert!(
        requests[2].to_string().contains("owner bytes remain"),
        "Actual Limited file.read completed on selected project"
    );
    let final_text = requests[3].to_string();
    assert!(
        final_text.contains("Limited access requires its isolated Windows workspace"),
        "Actual process authority denied execution: {final_text}"
    );
    assert!(!final_text.contains("Private outside project sentinel must remain unchanged"));
    assert_eq!(
        fs::read(&outside).unwrap(),
        b"Private outside project sentinel must remain unchanged\n"
    );
    assert_eq!(
        fs::read(fixture.source.join("owner.txt")).unwrap(),
        b"owner bytes remain\n"
    );
    save(&case.join("access-change-immediate.json"), &changed.1);
    save(&case.join("access-reconfigure-traffic.json"), &requests);
    let stopped = service.call("POST", "/api/stop", &json!({"chat_id":fixture.chat.id}));
    assert_eq!(stopped.0, 200);
    wait_returned(&successor);
    service.exit_join();
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    if desktop.with_extension("exe.calls").exists() {
        let calls = fs::read_to_string(desktop.with_extension("exe.calls")).unwrap();
        assert!(
            calls.lines().all(|s| s == "windows"),
            "No capture or desktop input allowed"
        );
    }
}
