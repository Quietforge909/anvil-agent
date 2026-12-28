//! Real local sockets and the production adapter, using synthetic protocol
//! replies. These checks do not measure model quality, throughput or KV reuse.
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters,
    SessionId, Sha256Digest,
};
use local_ai_model::{
    ConnectorSseClientConfig, LlamaCppAdapterError, LlamaCppExactTokenCache,
    LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat, LlamaCppReasoningSupport,
    LlamaCppServerAdapter, LlamaCppServerProfile, LlamaCppToolChoice, LlamaCppWireProtocol,
    ToolSchemaLimits, UnixSseClient, UnixSseError, UnixSseLimits,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn config(address: SocketAddr) -> ConnectorSseClientConfig {
    ConnectorSseClientConfig {
        address,
        request_timeout: Duration::from_secs(2),
        poll_interval: Duration::from_millis(10),
        limits: UnixSseLimits::default(),
    }
}

#[cfg(windows)]
#[test]
fn windows_control_uploads_and_delayed_replies_preserve_exact_bytes() {
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();
    let address=listener.local_addr().unwrap();
    let body=json!({"messages":[{"role":"user","content":"0123456789abcdef".repeat(196608)}]});
    let expected=serde_json::to_vec(&body).unwrap();
    let server=thread::spawn(move || {
        for i in 0..3 {
            let mut s=accept(&listener);
            // Simulate a busy SSH peer, then a delayed control response.
            thread::sleep(Duration::from_millis(250));
            let (head,received)=headers_and_body(&mut s);
            if i==0 {assert!(head.starts_with("POST "));assert!(received==expected,"upload bytes changed under backpressure");}
            thread::sleep(Duration::from_millis(150));
            if i==2 {s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();}
            else {reply_json(&mut s,200,&json!({"input_tokens":42}));}
        }
    });
    let mut settings=config(address);settings.request_timeout=Duration::from_secs(8);
    settings.poll_interval=Duration::from_millis(1);
    let client=UnixSseClient::new_connector(settings).unwrap();
    assert_eq!(client.post_json("/v1/chat/completions/input_tokens",&body,&mut ||false).unwrap().body["input_tokens"],42);
    assert_eq!(client.get_json("/slots",&mut ||false).unwrap().status_code,200);
    assert_eq!(client.delete_empty("/v1/stream?conv_id=fixture",&mut ||false).unwrap().status_code,204);
    server.join().unwrap();
}

fn retain(name: &str, bytes: &[u8]) {
    if let Some(root) = std::env::var_os("LOCAL_AI_NATIVE_CONNECTOR_EVIDENCE_ROOT") {
        let root = std::path::PathBuf::from(root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(name), bytes).unwrap();
    }
}
fn headers_and_body(stream: &mut impl Read) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
        assert!(bytes.len() < 65_536);
    }
    let head = String::from_utf8(bytes).unwrap();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .map_or(0, |s| s.parse::<usize>().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    (head, body)
}
fn reply_json(stream: &mut impl Write, status: u16, body: &Value) {
    let body = serde_json::to_vec(body).unwrap();
    write!(stream,"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
    stream.write_all(&body).unwrap();
}
fn chunk(stream: &mut impl Write, bytes: &[u8]) {
    write!(stream, "{:x}\r\n", bytes.len()).unwrap();
    stream.write_all(bytes).unwrap();
    stream.write_all(b"\r\n").unwrap();
    stream.flush().unwrap();
}
fn stream_reply(stream: &mut impl Write) {
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
    let event = json!({"id":"fixture-completion","model":"fixture-model","system_fingerprint":"fixture-runtime",
        "choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":120,"completion_tokens":2,"total_tokens":122},
        "timings":{"cache_n":80,"prompt_n":40,"predicted_n":2,"prompt_ms":10.0,"predicted_ms":20.0}});
    chunk(stream, format!("data: {event}\n\n").as_bytes());
    chunk(stream, b"data: [DONE]\n\n");
    stream.write_all(b"0\r\n\r\n").unwrap();
}
fn profile(root: &Path) -> LlamaCppServerProfile {
    LlamaCppServerProfile {
        wire_protocol: LlamaCppWireProtocol::LlamaCpp,
        bearer_token_file: None,
        identity: ModelIdentity {
            model: "fixture/native".into(),
            model_revision: "fixture".into(),
            artifact_sha256: Sha256Digest::hash(b"fixture-model"),
            quantization: "Q4_K_M".into(),
            runtime: "llama.cpp".into(),
            runtime_revision: "fixture-runtime".into(),
            hardware_profile: "fixture-host".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        socket_path: root.join("legacy-inference.sock"),
        model_alias: "fixture-model".into(),
        expected_system_fingerprint: "fixture-runtime".into(),
        context_size: 4096,
        request_timeout: Duration::from_secs(2),
        control_timeout: Duration::from_secs(1),
        cancellation_settle_timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(10),
        transport_limits: UnixSseLimits::default(),
        tool_schema_limits: ToolSchemaLimits::default(),
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        max_tool_calls: 1,
        tools_enabled: false,
        tool_choice: LlamaCppToolChoice::Auto,
        parallel_tool_calls: false,
        reasoning_support: LlamaCppReasoningSupport::Disabled,
        reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
        reasoning_format: LlamaCppReasoningFormat::None,
        chat_template_boolean_options: BTreeMap::new(),
    }
}
fn request() -> ModelRequest {
    ModelRequest {
        request_id: MessageId::new(),
        session_id: SessionId::new(),
        messages: vec![
            ModelMessage {
                role: ModelRole::System,
                content: vec![ContentPart::Text("Answer directly.".into())],
                reasoning_content: None,
                tool_calls: vec![],
            },
            ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text("Run the fixture.".into())],
                reasoning_content: None,
                tool_calls: vec![],
            },
        ],
        tools: vec![],
        historical_tool_names: vec![],
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        sampling: SamplingParameters::greedy(),
        summary_reserve_tokens: 0,
        max_output_tokens: 128,
        context_budget_tokens: 4096,
    }
}

#[test]
fn cold_summary_preserves_scoped_turn_routing_and_slot() {
    use local_ai_model::{LlamaCppTurnMetadata,LlamaCppTurnKind,LlamaCppInitialMessage,LlamaCppTurnProtocol,LlamaCppProjectionRuntime};
    use local_ai_core::tool_presentation::{SchemaMode,ToolPresentationSettings};
    let temp=tempfile::tempdir().unwrap();
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();
    let address=listener.local_addr().unwrap();
    let server=thread::spawn(move || {
        let mut wires=Vec::new();
        while wires.len()<4 {
            let mut stream=accept(&listener);
            let (head,body)=headers_and_body(&mut stream);
            if head.starts_with("GET /slots") {reply_json(&mut stream,200,&json!([]));continue;}
            if head.starts_with("DELETE ") {
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                continue;
            }
            let index=wires.len();
            wires.push(serde_json::from_slice::<Value>(&body).unwrap());
            if index==0 {stream_reply(&mut stream);}
            else if index==3 {
                // Healthy templating may outlast the old one-second control
                // profile. The count has its own deadline, not a generation.
                thread::sleep(Duration::from_millis(1200));
                reply_json(&mut stream,200,&json!({"input_tokens":120}));
            }
            // First two read-only counts end before response headers.
        }
        wires
    });
    let mut p=profile(temp.path());
    p.wire_protocol=LlamaCppWireProtocol::LlamaCppOpenAiV1;
    let mut warm=LlamaCppServerAdapter::new_on_connector(p.clone(),address).unwrap();
    let mut parent=request();
    parent.summary_reserve_tokens=32;
    parent.messages[0].content=vec![ContentPart::Text("contract\n[CONTROLLER_CONTEXT_V1]\n[]\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]".into())];
    let response=warm.infer(&parent,&mut ||false).unwrap();
    let mut summary=parent.clone();
    summary.request_id=MessageId::new();summary.summary_reserve_tokens=0;summary.max_output_tokens=96;
    summary.output_constraint=Some(local_ai_core::ModelOutputConstraint{json_schema:json!({"type":"object","properties":{"body":{"type":"string"}},"required":["body"],"additionalProperties":false})});
    summary.messages.push(response.message.clone());
    summary.messages.push(ModelMessage{role:ModelRole::User,content:vec![ContentPart::Text("Summarize settled work.".into())],reasoning_content:None,tool_calls:vec![]});
    let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(&serde_json::to_vec(&json!({"id":"cold-routing-regression","environment":{"LOCAL_AI_LIVE_CACHE_LAYOUT":"combined","LOCAL_AI_STABLE_STATE_FRAMES":"0"}})).unwrap(),SchemaMode::Current).unwrap());
    let _scope=settings.enter();
    let mut cold=LlamaCppServerAdapter::new_on_connector(p,address).unwrap();
    cold.enable_stable_platform_prefix();
    cold.bind_turn_metadata(LlamaCppTurnMetadata{kind:LlamaCppTurnKind::Ordinary,initial_message:LlamaCppInitialMessage::Chat,protocol:LlamaCppTurnProtocol::LlamaCppOpenAiV1,llama_cpp_slot:Some(2)}).unwrap();
    let journal=temp.path().join("model-stream.jsonl");
    cold.enable_stream_journal(journal.clone(),1024*1024).unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    // Exercise the actual projection adapter with a real pinned interpreter.
    let discovered=std::process::Command::new("python").args(["-c","import sys; print(sys.executable)"]).output().unwrap();
    assert!(discovered.status.success());
    let python=std::path::PathBuf::from(String::from_utf8(discovered.stdout).unwrap().trim()).canonicalize().unwrap();
    cold.bind_live_cache_projection(LlamaCppProjectionRuntime{version:1,conversation_id:local_ai_core::ConversationId::new(),python_sha256:Sha256Digest::hash(&std::fs::read(&python).unwrap()),python_executable:python,state_root:temp.path().canonicalize().unwrap(),model_stream_journal:journal.canonicalize().unwrap(),timeout_ms:1000,maximum_input_bytes:2*1024*1024,maximum_output_bytes:2*1024*1024}).unwrap();
    assert_eq!(cold.preflight_replayed_context_summary(&summary,&parent,&response,&mut ||false).unwrap().input_tokens,120);
    let wires=server.join().unwrap();
    assert_eq!(wires[1]["id_slot"],2);
    assert_eq!(wires[1]["tool_choice"],"none");
    assert_eq!(wires.len(),4,"One working inference and three read-only counts; never replay generation.");
    assert_eq!(wires[1],wires[2]);
    assert_eq!(wires[2],wires[3]);
    let records=std::fs::read_to_string(temp.path().join("model-count-retries.jsonl")).unwrap();
    let records:Vec<Value>=records.lines().map(|line|serde_json::from_str(line).unwrap()).collect();
    assert_eq!(records.last().unwrap()["attempt"],3);
    assert_eq!(records.last().unwrap()["retry_outcome"],"response_received");
    assert!(records.iter().all(|r|r["generation_dispatched"]==false));
}
fn accept(listener: &TcpListener) -> TcpStream {
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}

#[test]
fn invalid_targets_routes_and_limits_never_open_a_connection() {
    for address in ["192.0.2.1:80", "0.0.0.0:80", "[::]:80", "127.0.0.1:0"] {
        assert!(matches!(
            UnixSseClient::new_connector(config(address.parse().unwrap())),
            Err(UnixSseError::InvalidConfig(_))
        ));
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cfg = config(listener.local_addr().unwrap());
    cfg.limits.max_request_bytes = 4;
    let client = UnixSseClient::new_connector(cfg).unwrap();
    assert!(matches!(
        client.get_json("/bad\r\nInjected: true", &mut || false),
        Err(UnixSseError::InvalidRoute)
    ));
    assert!(matches!(
        client.post_json("/json", &json!({"too":"large"}), &mut || false),
        Err(UnixSseError::RequestTooLarge { .. })
    ));
    assert!(matches!(
        client.get_json("/json", &mut || true),
        Err(UnixSseError::Cancelled)
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn authentication_controls_and_live_observation_share_the_bounded_parser() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (observed, seen) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut first = accept(&listener);
        let (head, body) = headers_and_body(&mut first);
        assert!(head.starts_with("POST /count "));
        assert!(head.contains("Authorization: Bearer fixture-token\r\n"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"prompt":"exact"})
        );
        reply_json(&mut first, 503, &json!({"loading":true}));
        drop(first);
        let mut stream = accept(&listener);
        let (head, _) = headers_and_body(&mut stream);
        assert!(head.contains("X-Conversation-Id: owner-1\r\n"));
        assert!(head.contains("Authorization: Bearer fixture-token\r\n"));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let payload = "data: {\"text\":\"café\"}\n\n".as_bytes();
        for part in payload.chunks(3) {
            chunk(&mut stream, part);
        }
        seen.recv_timeout(Duration::from_secs(2)).unwrap();
        chunk(&mut stream, b"data: [DONE]\n\n");
        stream.write_all(b"0\r\n\r\n").unwrap();
        drop(stream);
        let mut control = accept(&listener);
        let (head, _) = headers_and_body(&mut control);
        assert!(head.starts_with("DELETE /stream?conv_id=owner-1 "));
        assert!(head.contains("Authorization: Bearer fixture-token\r\n"));
        control
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let mut client = UnixSseClient::new_connector(config(address)).unwrap();
    client.set_bearer_token("fixture-token".into()).unwrap();
    assert!(!format!("{client:?}").contains("fixture-token"));
    assert_eq!(
        client
            .post_json("/count", &json!({"prompt":"exact"}), &mut || false)
            .unwrap()
            .status_code,
        503
    );
    let mut events = Vec::new();
    let result = client
        .post_json_stream_with_conversation_id_observed(
            "/generate",
            &json!({}),
            "owner-1",
            &mut |text| {
                events.push(text.to_owned());
                observed.send(()).unwrap();
            },
            &mut || false,
        )
        .unwrap();
    assert_eq!(result.data_events, events);
    assert_eq!(events, vec!["{\"text\":\"café\"}"]);
    assert_eq!(
        client
            .delete_empty("/stream?conv_id=owner-1", &mut || false)
            .unwrap()
            .status_code,
        204
    );
    server.join().unwrap();
}

#[test]
fn silent_stream_cancellation_closes_the_socket_without_replay() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        headers_and_body(&mut stream);
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
    let client = UnixSseClient::new_connector(config(address)).unwrap();
    let started = Instant::now();
    assert!(matches!(
        client.post_json_stream("/generate", &json!({}), &mut || started.elapsed()
            > Duration::from_millis(100)),
        Err(UnixSseError::Cancelled)
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
    server.join().unwrap();
}

#[test]
fn malformed_or_oversized_connector_replies_fail_without_partial_success() {
    for payload in [
        b"data: {\"partial\":true}\n\n".as_slice(),
        b"data: [DONE]\n\ndata: {}\n\n",
        b"data: {\"error\":{\"code\":\"failed\"}}\n\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let payload = payload.to_vec();
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            headers_and_body(&mut stream);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .unwrap();
            stream.write_all(&payload).unwrap();
        });
        let client = UnixSseClient::new_connector(config(address)).unwrap();
        assert!(
            client
                .post_json_stream("/generate", &json!({}), &mut || false)
                .is_err()
        );
        server.join().unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        headers_and_body(&mut stream);
        reply_json(&mut stream, 200, &json!({"long":"reply"}));
    });
    let mut cfg = config(address);
    cfg.limits.max_body_bytes = 4;
    assert!(
        UnixSseClient::new_connector(cfg)
            .unwrap()
            .get_json("/json", &mut || false)
            .is_err()
    );
    server.join().unwrap();
}

#[test]
fn exact_count_cache_is_bound_to_the_selected_connector() {
    let temp = tempfile::tempdir().unwrap();
    let p = profile(temp.path());
    let cache = LlamaCppExactTokenCache::default();
    let req = request();
    let mut adapters = Vec::new();
    let mut servers = Vec::new();
    for count in [50, 51] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        servers.push(thread::spawn(move || {
            let mut stream = accept(&listener);
            let (head, _) = headers_and_body(&mut stream);
            assert!(head.starts_with("POST /v1/chat/completions/input_tokens "));
            reply_json(&mut stream, 200, &json!({"input_tokens":count}));
        }));
        let mut adapter = LlamaCppServerAdapter::new_on_connector(p.clone(), address).unwrap();
        adapter.enable_exact_token_cache(cache.clone());
        adapters.push(adapter);
    }
    assert_eq!(
        adapters[0].count_input_tokens(&req, &mut || false).unwrap(),
        50
    );
    assert_eq!(
        adapters[0].count_input_tokens(&req, &mut || false).unwrap(),
        50
    );
    assert_eq!(
        adapters[1].count_input_tokens(&req, &mut || false).unwrap(),
        51
    );
    for server in servers {
        server.join().unwrap();
    }
}

#[test]
fn native_adapter_retains_metrics_journal_and_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let p = profile(temp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (head, body) = headers_and_body(&mut stream);
        assert!(head.starts_with("POST /v1/chat/completions "));
        let wire: Value = serde_json::from_slice(&body).unwrap();
        stream_reply(&mut stream);
        drop(stream);
        let mut control = accept(&listener);
        let (head, _) = headers_and_body(&mut control);
        assert!(head.starts_with("DELETE /v1/stream?conv_id="));
        control
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        drop(control);
        let mut slots = accept(&listener);
        let (head, _) = headers_and_body(&mut slots);
        assert!(head.starts_with("GET /slots?fail_on_no_slot=1 "));
        reply_json(&mut slots, 200, &json!([]));
        wire
    });
    let mut adapter = LlamaCppServerAdapter::new_on_connector(p, address).unwrap();
    let journal = temp
        .path()
        .join("private journal café ☕")
        .join("stream.jsonl");
    adapter
        .enable_stream_journal(journal.clone(), 65_536)
        .unwrap();
    let req = request();
    let response = adapter.infer(&req, &mut || false).unwrap();
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert_eq!(response.usage.input_tokens, 120);
    assert_eq!(response.usage.output_tokens, 2);
    let timings = adapter.last_telemetry().unwrap().timings.unwrap();
    assert_eq!(timings.cache_tokens, 80);
    assert_eq!(timings.prompt_tokens, 40);
    let wire = server.join().unwrap();
    assert_eq!(wire["cache_prompt"], true);
    assert_eq!(wire["temperature"], 0.0);
    assert_eq!(wire["max_tokens"], 128);
    let rows = std::fs::read_to_string(&journal).unwrap();
    assert!(rows.contains("turn_start"));
    assert!(rows.contains("turn_end"));
    assert!(rows.contains("OK"));
    assert!(local_ai_host::private_fs::is_private(&journal).unwrap());
    retain(
        "native-generation-request.json",
        &serde_json::to_vec(&wire).unwrap(),
    );
    retain("native-stream.jsonl", rows.as_bytes());
}

#[cfg(unix)]
#[test]
fn connector_and_retained_unix_adapter_render_identical_request_bytes() {
    use std::os::unix::net::UnixListener;
    let temp = tempfile::tempdir().unwrap();
    let p = profile(temp.path());
    let req = request();
    let unix = UnixListener::bind(&p.socket_path).unwrap();
    let old = thread::spawn(move || {
        let (mut stream, _) = unix.accept().unwrap();
        let (_, body) = headers_and_body(&mut stream);
        reply_json(&mut stream, 200, &json!({"input_tokens":50}));
        body
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let new = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (_, body) = headers_and_body(&mut stream);
        reply_json(&mut stream, 200, &json!({"input_tokens":50}));
        body
    });
    assert_eq!(
        LlamaCppServerAdapter::new(p.clone())
            .unwrap()
            .count_input_tokens(&req, &mut || false)
            .unwrap(),
        50
    );
    assert_eq!(
        LlamaCppServerAdapter::new_on_connector(p, address)
            .unwrap()
            .count_input_tokens(&req, &mut || false)
            .unwrap(),
        50
    );
    let old = old.join().unwrap();
    let new = new.join().unwrap();
    assert_eq!(old, new);
    retain("retained-unix-request.json", &old);
    retain("native-connector-request.json", &new);
}

#[test]
fn native_vision_reauthenticates_evidence_before_using_cached_counts() {
    use base64::Engine as _;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("vision evidence café ☕");
    let store = local_ai_store::EvidenceStore::open(&root).unwrap();
    let png=base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a1ZkAAAAASUVORK5CYII=").unwrap();
    let digest = store.put_bytes(&png).unwrap().sha256;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (_, body) = headers_and_body(&mut stream);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(
            body["messages"][1]["content"][1]["image_url"]["url"]
                .as_str()
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
        retain("native-vision-request.json", &body.to_string().into_bytes());
        reply_json(&mut stream, 200, &json!({"input_tokens":60}));
    });
    let mut p = profile(temp.path());
    p.identity.multimodal_enabled = true;
    let mut adapter = LlamaCppServerAdapter::new_on_connector(p, address).unwrap();
    adapter.enable_exact_token_cache(LlamaCppExactTokenCache::default());
    adapter.enable_image_input(root).unwrap();
    let mut req = request();
    req.messages[1].content.push(ContentPart::Image {
        evidence_sha256: digest,
        media_type: "image/png".into(),
    });
    assert_eq!(adapter.count_input_tokens(&req, &mut || false).unwrap(), 60);
    server.join().unwrap();
    adapter
        .enable_image_input(temp.path().join("empty evidence"))
        .unwrap();
    assert!(adapter.count_input_tokens(&req, &mut || false).is_err());
}

// Exercise the production renderer and real native connector on both platforms.
// A compact family name is still a browser result; internal UUID expansion must
// not decide whether the model receives the retained screenshot.
fn compact_browser_vision_wire(generation: bool, newer_without_image: bool, vision: bool) -> Value {
    use base64::Engine as _;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("browser image evidence");
    let store = local_ai_store::EvidenceStore::open(&root).unwrap();
    let png = base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a1ZkAAAAASUVORK5CYII=").unwrap();
    let digest = store.put_bytes(&png).unwrap().sha256;
    let mut req = request();
    req.historical_tool_names = vec!["browser".into()];
    let call_id = MessageId::new();
    req.messages.push(ModelMessage {
        role: ModelRole::Assistant, content: vec![ContentPart::Text(String::new())],
        reasoning_content: None,
        tool_calls: vec![local_ai_core::ToolCallProposal {
            call_id, name: "browser".into(),
            arguments: json!({"action":"capture","browser_session_id":"b2"}),
        }],
    });
    req.messages.push(ModelMessage {
        role: ModelRole::Tool, reasoning_content: None, tool_calls: vec![],
        content: vec![ContentPart::ToolResult {call_id, result: json!({
            "status":"passed","output":{"snapshot":{
                "screenshot_sha256":digest,"screenshot_evidence_sha256":digest,
                "screenshot_bytes":png.len()
            }}
        })}],
    });
    if newer_without_image {
        let newer = MessageId::new();
        req.messages.push(ModelMessage {
            role: ModelRole::Assistant, content: vec![ContentPart::Text(String::new())],
            reasoning_content: None,
            tool_calls: vec![local_ai_core::ToolCallProposal {
                call_id: newer, name: "browser".into(),
                arguments: json!({"action":"close","browser_session_id":"b2"}),
            }],
        });
        req.messages.push(ModelMessage {
            role: ModelRole::Tool, reasoning_content: None, tool_calls: vec![],
            content: vec![ContentPart::ToolResult {call_id:newer,
                result:json!({"status":"failed","message":"Session unavailable"})}],
        });
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (_, body) = headers_and_body(&mut stream);
        let wire: Value = serde_json::from_slice(&body).unwrap();
        if generation {
            stream_reply(&mut stream);
            drop(stream);
            let mut control = accept(&listener);
            let (head, _) = headers_and_body(&mut control);
            assert!(head.starts_with("DELETE /v1/stream?conv_id="));
            control.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            drop(control);
            let mut slots = accept(&listener);
            let (head, _) = headers_and_body(&mut slots);
            assert!(head.starts_with("GET /slots?fail_on_no_slot=1 "));
            reply_json(&mut slots, 200, &json!([]));
        } else {
            reply_json(&mut stream, 200, &json!({"input_tokens":120}));
        }
        wire
    });
    let mut p = profile(temp.path());
    p.tools_enabled = true;
    p.identity.multimodal_enabled = vision;
    let mut adapter = LlamaCppServerAdapter::new_on_connector(p, address).unwrap();
    if vision { adapter.enable_image_input(root).unwrap(); }
    if generation { adapter.infer(&req, &mut ||false).unwrap(); }
    else { assert_eq!(adapter.count_input_tokens(&req, &mut ||false).unwrap(),120); }
    server.join().unwrap()
}

#[test]
fn compact_browser_capture_reaches_native_counter_and_generation_as_image() {
    let counter = compact_browser_vision_wire(false, false, true);
    let generation = compact_browser_vision_wire(true, false, true);
    assert_eq!(counter["messages"][4], generation["messages"][4]);
    for wire in [counter, generation] {
        assert_eq!(wire["messages"][3]["role"], "tool");
        assert_eq!(wire["messages"][4]["role"], "user");
        assert_eq!(wire["messages"][4]["content"][1]["type"], "image_url");
        assert!(wire["messages"][4]["content"][1]["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,iVBOR"));
        let args:Value = serde_json::from_str(wire["messages"][2]["tool_calls"][0]["function"]["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(args["browser_session_id"], "b2");
    }
}

#[test]
fn compact_browser_newer_failed_result_withholds_the_previous_screenshot() {
    let wire = compact_browser_vision_wire(false, true, true);
    assert_eq!(wire["messages"].as_array().unwrap().len(), 6);
    assert!(wire["messages"].as_array().unwrap().iter().all(|m|m["content"].as_array().is_none()));
}

#[test]
fn compact_browser_text_only_profile_does_not_gain_image_input() {
    let wire = compact_browser_vision_wire(false, false, false);
    assert_eq!(wire["messages"].as_array().unwrap().len(), 4);
}

#[test]
fn held_parent_cannot_be_restored_through_another_connector() {
    let temp = tempfile::tempdir().unwrap();
    let mut p = profile(temp.path());
    p.wire_protocol = LlamaCppWireProtocol::LlamaCppOpenAiV1;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        headers_and_body(&mut stream);
        stream_reply(&mut stream);
        drop(stream);
        let mut slots = accept(&listener);
        let (head, _) = headers_and_body(&mut slots);
        assert!(head.starts_with("GET /slots?fail_on_no_slot=1 "));
        reply_json(&mut slots, 200, &json!([]));
    });
    let mut first = LlamaCppServerAdapter::new_on_connector(p.clone(), address).unwrap();
    first.infer(&request(), &mut || false).unwrap();
    server.join().unwrap();
    let parent = first
        .preserve_parent_context(&mut || false)
        .unwrap()
        .unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let mut next = LlamaCppServerAdapter::new_on_connector(p, other.local_addr().unwrap()).unwrap();
    assert!(matches!(
        next.restore_parent_context(parent, &mut || false),
        Err(LlamaCppAdapterError::ContextContinuation(_))
    ));
    assert_eq!(
        other.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn native_stream_journal_rotates_without_losing_prior_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut adapter = LlamaCppServerAdapter::new_on_connector(
        profile(temp.path()),
        listener.local_addr().unwrap(),
    )
    .unwrap();
    let directory = temp.path().join("journal café ☕");
    std::fs::create_dir(&directory).unwrap();
    let journal = directory.join("stream.jsonl");
    let before = b"retained original bytes\n".repeat(4096);
    std::fs::write(&journal, &before).unwrap();
    adapter
        .enable_stream_journal(journal.clone(), 65_536)
        .unwrap();
    let archives = std::fs::read_dir(&directory)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|s| s == "gz"))
        .collect::<Vec<_>>();
    assert_eq!(archives.len(), 1);
    let mut restored = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&archives[0]).unwrap())
        .read_to_end(&mut restored)
        .unwrap();
    assert_eq!(restored, before);
    assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
    assert!(local_ai_host::private_fs::is_private(&archives[0]).unwrap());
    retain("journal-before-rotation.bin", &before);
    retain("journal-archive.gz", &std::fs::read(&archives[0]).unwrap());
}
