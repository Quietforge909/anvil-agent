//! Full native Windows composition; only inference is scripted loopback.
use super::*;
#[test]
#[ignore = "Requires the retained complete Windows runtime manifest and CPU support adapters"]
fn explicit_goal_save_after_ordinary_reply_continues_same_native_task_once() {
    use local_ai_desktop::native_chat_worker::NativeWorkerPhase;
    let (fixture, case) = prepare_fixture();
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
                        } else if path.starts_with("POST /v1/chat/completions") {
                            let index = {
                                let mut retained = traffic.lock().unwrap();
                                retained.push(serde_json::from_slice(&bytes).unwrap());
                                retained.len()
                            };
                            if index == 1 {
                                stream(&mut socket);
                            } else {
                                assert_eq!(
                                    index, 2,
                                    "The settled goal must not trigger another inference"
                                );
                                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
                                let event = json!({"id":"goal-continuation-synthetic-finish","model":"fixture-model","system_fingerprint":"fixture-runtime","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"owner-goal-finish","type":"function","function":{"name":"goal.finish","arguments":json!({"result":"Synthetic continuation verified; owner project bytes preserved."}).to_string()}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":120,"completion_tokens":12,"total_tokens":132}});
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
                        } else if path.starts_with("GET /slots?") {
                            reply(&mut socket, json!([]));
                        } else if path.starts_with("DELETE /v1/stream?") {
                            socket
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .unwrap();
                        } else {
                            panic!("Unexpected synthetic route {path}")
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
    let mut service = HttpWorkerService::start(&fixture, &case, &recipe);
    let submitted=service.call("POST","/api/messages",&json!({"chat_id":fixture.chat.id,"id":fixture.first.request_id,"text":fixture.first.text,"create_goal":false,"agent_id":"D1"}));
    assert_eq!(submitted.0, 200, "{submitted:?}");
    let deadline = std::time::Instant::now() + Duration::from_secs(1800);
    let first_handle = loop {
        if let Some(handle) = service.coordinator.handle(&fixture.chat).unwrap() {
            break handle;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bootstrap did not settle"
        );
        thread::sleep(Duration::from_millis(100));
    };
    let first = wait_worker(&first_handle, &case, "goal-initial-ordinary", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner && s.last_model_turn.is_some()
    });
    assert_eq!(traffic.lock().unwrap().len(), 1);
    assert!(first.goal_state.is_none());
    let stopped = service.call("POST", "/api/stop", &json!({"chat_id":fixture.chat.id}));
    assert_eq!(stopped.0, 200, "{stopped:?}");
    wait_returned(&first_handle);
    let goal = json!({"chat_id":fixture.chat.id,"action":"create","objective":"Verify GOAL_CONTINUATION_SENTINEL in this same project","completion_criteria":["Keep owner bytes unchanged","Report the verified result"]});
    // A real publication I/O interruption after Core commit: this exact
    // fixture-owned directory blocks only the final owner receipt pointer.
    let owner = fixture
        .app
        .join("tool-runtime/chats")
        .join(fixture.chat.conversation_id.to_string())
        .join("owner");
    private(&owner);
    let blocked = owner.join("goal-edit.json");
    private(&blocked);
    let interrupted = service.call("POST", "/api/chat-goal", &goal);
    assert_eq!(interrupted.0, 409, "{interrupted:?}");
    assert!(
        owner.join("goal-edit-pending.json").is_file(),
        "Accepted owner intent is durable before Core.apply"
    );
    fs::remove_dir(&blocked).unwrap(); // only the empty, fixture-created blocker
    let before = service.call(
        "GET",
        &format!("/api/chat/{}", fixture.chat.id),
        &Value::Null,
    );
    assert_eq!(before.0, 200, "{before:?}");
    let started = before.1["durable_goal"]["created_at_ms"].clone();
    let again = service.call(
        "GET",
        &format!("/api/chat/{}", fixture.chat.id),
        &Value::Null,
    );
    assert_eq!(again.0, 200);
    assert_eq!(again.1["goal_timing"]["started_at_ms"], started);
    assert!(again.1["goal_timing"]["wall_ms"].as_u64().is_some());
    assert_eq!(
        traffic.lock().unwrap().len(),
        1,
        "Save never starts inference"
    );
    let resumed = service.call("POST", "/api/resume", &json!({"chat_id":fixture.chat.id}));
    assert_eq!(resumed.0, 200, "{resumed:?}");
    let handle = service.coordinator.handle(&fixture.chat).unwrap().unwrap();
    let second = wait_worker(&handle, &case, "goal-resumed", |s| {
        s.phase == NativeWorkerPhase::GoalTerminal
            && s.last_model_turn.is_some()
            && s.last_model_turn != first.last_model_turn
    });
    assert_eq!(second.task_id, first.task_id);
    assert_eq!(second.conversation_id, first.conversation_id);
    let requests = traffic.lock().unwrap().clone();
    assert_eq!(
        requests.len(),
        2,
        "Only one actual owner-goal continuation is admitted"
    );
    assert!(
        requests[1]
            .to_string()
            .contains("GOAL_CONTINUATION_SENTINEL")
    );
    assert!(
        !requests[0]
            .to_string()
            .contains("GOAL_CONTINUATION_SENTINEL")
    );
    let terminal = service.call(
        "GET",
        &format!("/api/chat/{}", fixture.chat.id),
        &Value::Null,
    );
    assert_eq!(terminal.0, 200, "{terminal:?}");
    assert_eq!(terminal.1["goal_timing"]["started_at_ms"], started);
    assert_eq!(terminal.1["goal_timing"]["running"], false);
    assert!(terminal.1["goal_timing"]["active_ms"].as_u64().is_some());
    assert!(terminal.1["goal_timing"]["wall_ms"].as_u64().is_some());
    save(
        &case.join("goal-continuation-http-interrupted-save.json"),
        &interrupted.1,
    );
    save(
        &case.join("goal-continuation-terminal-timing.json"),
        &terminal.1,
    );
    save(&case.join("goal-continuation-traffic.json"), &requests);
    assert_eq!(
        fs::read(fixture.source.join("owner.txt")).unwrap(),
        b"owner bytes remain\n"
    );
    let stopped = service.call("POST", "/api/stop", &json!({"chat_id":fixture.chat.id}));
    assert_eq!(stopped.0, 200);
    wait_returned(&handle);
    service.exit_join();
    stop.store(true, Ordering::Release);
    server.join().unwrap();
}
