//! Actual attached-runtime transport with synthetic loopback replies; no model/GPU.
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, InferenceMode, Locality, MessageId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters,
    SessionId, Sha256Digest,
};
use local_ai_model::{
    LlamaCppAttachedBinding, LlamaCppAttachedError, LlamaCppAttachedRuntime,
    LlamaCppExactTokenCache, LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat,
    LlamaCppReasoningSupport, LlamaCppServerProfile, LlamaCppToolChoice, LlamaCppWireProtocol,
    ToolSchemaLimits, UnixSseLimits,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
    time::Duration,
};

use local_ai_store::EvidenceStore;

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

fn accept(listener: &TcpListener) -> TcpStream {
    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}

fn binding(profile: &LlamaCppServerProfile, store: &EvidenceStore) -> LlamaCppAttachedBinding {
    let ready = store.put_bytes(br#"{"fixture_readiness":true}"#).unwrap();
    let diagnostics = store
        .put_bytes(br#"{"fixture_host":"synthetic","mapped_objects":null}"#)
        .unwrap();
    LlamaCppAttachedBinding {
        version: 1,
        identity: profile.identity.clone(),
        context_size: profile.context_size,
        system_fingerprint: profile.expected_system_fingerprint.clone(),
        runtime_generation: "fixture-generation-1".into(),
        readiness_evidence_sha256: ready.sha256,
        runtime_evidence_sha256: diagnostics.sha256,
        inference_host_process_id: None,
    }
}

#[test]
fn binding_mismatch_and_missing_evidence_do_not_connect_or_invent_process_identity() {
    let temp = tempfile::tempdir().unwrap();
    let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let p = profile(temp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let b = binding(&p, &store);
    let mut bad = b.clone();
    bad.context_size += 1;
    assert!(matches!(
        LlamaCppAttachedRuntime::attach(p.clone(), address, &store, bad),
        Err(LlamaCppAttachedError::Binding)
    ));
    let mut bad = b.clone();
    bad.runtime_evidence_sha256 = Sha256Digest::hash(b"absent");
    assert!(matches!(
        LlamaCppAttachedRuntime::attach(p.clone(), address, &store, bad),
        Err(LlamaCppAttachedError::Evidence(_))
    ));
    let mut attached = LlamaCppAttachedRuntime::attach(p.clone(), address, &store, b).unwrap();
    assert_eq!(attached.profile(), &p);
    assert_eq!(attached.process_id(), None);
    let diagnostics = attached.mapped_objects_snapshot().unwrap();
    assert_eq!(diagnostics["live_snapshot"], false);
    assert_eq!(diagnostics["observation"]["fixture_host"], "synthetic");
    let mut changed = p;
    changed.context_size += 1;
    assert!(matches!(
        attached.fork_adapter(changed),
        Err(LlamaCppAttachedError::Binding)
    ));
    let receipt = attached.detach().unwrap();
    assert!(!receipt.remote_process_stopped && !receipt.remote_slot_cleanup_requested);
    assert!(!attached.is_admitting_inference());
    assert!(attached.detach().is_none());
    assert!(matches!(
        attached.infer(&request(), &mut || false),
        Err(LlamaCppAttachedError::NotRunning)
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn attached_count_stream_cache_prefix_metrics_and_maintenance_fork_use_actual_connector() {
    let temp = tempfile::tempdir().unwrap();
    let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let p = profile(temp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut count = accept(&listener);
        let (head, count_body) = headers_and_body(&mut count);
        assert!(head.starts_with("POST /v1/chat/completions/input_tokens "));
        reply_json(&mut count, 200, &json!({"input_tokens":120}));
        drop(count);
        let mut stream = accept(&listener);
        let (head, body) = headers_and_body(&mut stream);
        assert!(head.starts_with("POST /v1/chat/completions "));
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
        (
            serde_json::from_slice::<Value>(&count_body).unwrap(),
            serde_json::from_slice::<Value>(&body).unwrap(),
        )
    });
    let mut attached =
        LlamaCppAttachedRuntime::attach(p.clone(), address, &store, binding(&p, &store)).unwrap();
    attached.enable_stable_platform_prefix();
    attached.enable_exact_token_cache(LlamaCppExactTokenCache::default());
    let req = request();
    let first = attached.preflight(&req, &mut || false).unwrap().unwrap();
    assert_eq!(first.input_tokens, 120);
    assert_eq!(
        attached.preflight(&req, &mut || false).unwrap().unwrap(),
        first
    );
    let fork = attached.fork_adapter(p).unwrap();
    assert_eq!(fork.count_input_tokens(&req, &mut || false).unwrap(), 120);
    let journal = temp.path().join("journal").join("events.jsonl");
    attached
        .enable_stream_journal(journal.clone(), 65536)
        .unwrap();
    let response = attached.infer(&req, &mut || false).unwrap();
    assert_eq!(response.finish_reason, FinishReason::Stop);
    let timings = attached
        .working_telemetry(req.request_id)
        .unwrap()
        .timings
        .unwrap();
    assert_eq!(timings.cache_tokens, 80);
    assert_eq!(timings.prompt_tokens, 40);
    let (_, wire) = server.join().unwrap();
    assert_eq!(wire["cache_prompt"], true);
    assert!(std::fs::read_to_string(journal).unwrap().contains("OK"));
    assert!(attached.is_admitting_inference());
}

#[test]
fn uncertain_cleanup_records_exact_original_without_replay_and_allows_successor_request() {
    let temp = tempfile::tempdir().unwrap();
    let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let p = profile(temp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        let mut original = accept(&listener);
        let (head, body) = headers_and_body(&mut original);
        assert!(head.starts_with("POST /v1/chat/completions "));
        seen.push((head, body));
        stream_reply(&mut original);
        drop(original);
        let mut cleanup = accept(&listener);
        let (head, body) = headers_and_body(&mut cleanup);
        assert!(head.starts_with("DELETE /v1/stream?conv_id="));
        seen.push((head, body));
        reply_json(&mut cleanup, 503, &json!({"fixture":"cleanup unavailable"}));
        drop(cleanup);
        // No original request is replayed. The next POST is the distinct,
        // explicitly submitted successor, with a separate conversation ID.
        let mut successor = accept(&listener);
        let (head, body) = headers_and_body(&mut successor);
        assert!(head.starts_with("POST /v1/chat/completions "));
        seen.push((head, body));
        stream_reply(&mut successor);
        drop(successor);
        let mut cleanup = accept(&listener);
        let (head, body) = headers_and_body(&mut cleanup);
        assert!(head.starts_with("DELETE /v1/stream?conv_id="));
        seen.push((head, body));
        cleanup.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n").unwrap();
        drop(cleanup);
        let mut slots = accept(&listener);
        let (head, body) = headers_and_body(&mut slots);
        assert!(head.starts_with("GET /slots?fail_on_no_slot=1 "));
        seen.push((head, body));
        reply_json(&mut slots, 200, &json!([]));
        drop(slots);
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        seen
    });
    let mut runtime =
        LlamaCppAttachedRuntime::attach(p.clone(), address, &store, binding(&p, &store)).unwrap();
    let original = request();
    let error = runtime.infer(&original, &mut || false).unwrap_err();
    let LlamaCppAttachedError::CleanupUncertain(failure) = error else {
        panic!("expected actual cleanup failure");
    };
    assert_eq!(failure.request_id, original.request_id);
    assert_eq!(failure.inference_error, "completed response");
    assert!(failure.cleanup_error.contains("503"));
    assert!(!failure.remote_process_stopped && !failure.original_request_replayed);
    assert_eq!(
        runtime.last_failure().unwrap().request_id,
        original.request_id
    );
    assert!(runtime.is_admitting_inference());
    let mut successor = request();
    successor.messages[1].content = vec![ContentPart::Text("Independent successor work.".into())];
    assert_ne!(successor.request_id, original.request_id);
    let response = runtime.infer(&successor, &mut || false).unwrap();
    assert_eq!(response.request_id, successor.request_id);
    assert_eq!(response.finish_reason, FinishReason::Stop);
    let observed = server.join().unwrap();
    assert_eq!(observed.len(), 5);
    assert!(
        observed[0]
            .0
            .contains(&format!("X-Conversation-Id: {}\r\n", original.request_id))
    );
    assert!(
        observed[2]
            .0
            .contains(&format!("X-Conversation-Id: {}\r\n", successor.request_id))
    );
    assert!(!observed[2].0.contains(&original.request_id.to_string()));
    assert_ne!(observed[0].1, observed[2].1);
    let proof = json!({"schema":"local-ai.attached-fixture-cleanup-readback.v1",
        "failure":failure,"original_request_id":original.request_id,
        "successor_request_id":successor.request_id,"observed":observed,
        "successor_completed":true,"original_post_count":1,
        "remote_process_stopped":false});
    let retained = store
        .put_bytes(&serde_json::to_vec(&proof).unwrap())
        .unwrap();
    assert_eq!(store.verify(retained.sha256).unwrap().bytes, retained.bytes);
    if let Some(root) = std::env::var_os("LOCAL_AI_NATIVE_CONNECTOR_EVIDENCE_ROOT") {
        let root = std::path::PathBuf::from(root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("attached-cleanup-effects-readback.json"),
            serde_json::to_vec_pretty(&proof).unwrap(),
        )
        .unwrap();
    }
}

#[test]
#[ignore = "requires LOCAL_AI_TEST_PROJECTION_PYTHON actual pinned interpreter"]
fn projection_and_turn_bindings_survive_attached_maintenance_fork() {
    use local_ai_model::{LlamaCppProjectionRuntime, LlamaCppTurnMetadata,
        LlamaCppTurnKind, LlamaCppTurnProtocol, LlamaCppInitialMessage};
    let temp = tempfile::tempdir().unwrap();
    let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let p = profile(temp.path());
    let address = "127.0.0.1:1".parse().unwrap();
    let mut attached = LlamaCppAttachedRuntime::attach(p.clone(), address, &store, binding(&p,&store)).unwrap();
    let journal = temp.path().join("journal").join("actual-stream.jsonl");
    attached.enable_stream_journal(journal.clone(), 1024 * 1024).unwrap();
    let root = temp.path().join("private-projection");
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let python = std::fs::canonicalize(std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON").unwrap()).unwrap();
    let projection = LlamaCppProjectionRuntime {
        version:1, conversation_id:local_ai_core::ConversationId::new(),
        python_sha256:Sha256Digest::hash(&std::fs::read(&python).unwrap()), python_executable:python,
        state_root:root.canonicalize().unwrap(),model_stream_journal:journal.canonicalize().unwrap(),
        timeout_ms:10_000, maximum_input_bytes:1024*1024,maximum_output_bytes:1024*1024 };
    attached.bind_live_cache_projection(projection.clone()).unwrap();
    let turn=LlamaCppTurnMetadata {kind:LlamaCppTurnKind::DurableOwner,
        initial_message:LlamaCppInitialMessage::Chat,protocol:LlamaCppTurnProtocol::LlamaCppOpenAiV1,
        llama_cpp_slot:Some(3)};
    attached.bind_turn_metadata(turn.clone()).unwrap();
    let fork=attached.fork_adapter(p).unwrap();
    assert_eq!(fork.live_cache_projection_binding().unwrap().configuration_sha256().unwrap(),projection.configuration_sha256().unwrap());
    assert_eq!(fork.turn_metadata_binding(),Some(&turn));
    // A maintenance fork cannot redirect the authoritative captured stream.
    assert!(attached.enable_stream_journal(temp.path().join("other.jsonl"),1024).is_err());
    let fork=attached.fork_adapter(attached.profile().clone()).unwrap();
    assert_eq!(fork.live_cache_projection_binding().unwrap().model_stream_journal,projection.model_stream_journal);
}
