#![cfg(windows)]
//! Actual complete native tool composition plus explicitly synthetic main inference.
//! This qualifies lifecycle/transport wiring only; no real model, quality or speed claim.
use local_ai_core::tool_presentation::{SchemaMode, ToolPresentationSettings};
use local_ai_core::*;
use local_ai_desktop::{
    cumulative_context::PersistentMemoryBinding, native_activity::*, native_chat_dispatch::*,
    native_chat_session::*, native_foreground::*, native_model_session::*,
    native_runtime_profile::*, native_session_policy::NativeSessionPolicy,
    native_thinking_policy::NativeThinkingPolicy, owner_intent::DesktopOwnerIntent,
    owner_ui_registry::*, platform::*, skill_runtime_binding::*,
};
use local_ai_host::private_fs;
use local_ai_model::*;
use local_ai_tools::{AgentWorkflowManager, source_discovery::SourceDiscoveryBinding};
use local_ai_vault::VaultMasterKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
const ISO: &str = "2026-12-02T08:00:00Z";
fn now() -> i64 {
    observed_now_ms()
}
fn private(p: &Path) {
    if p.exists() {
        assert!(private_fs::is_owner_private(p).unwrap());
    } else {
        private_fs::create_directory(p).unwrap();
    }
}
fn save(p: &Path, v: &impl serde::Serialize) {
    fs::write(p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
}
fn profile(root: &Path) -> LlamaCppServerProfile {
    LlamaCppServerProfile {
        wire_protocol: LlamaCppWireProtocol::LlamaCppOpenAiV1,
        bearer_token_file: None,
        identity: ModelIdentity {
            model: "synthetic/native-foreground-transport".into(),
            model_revision: "fixture".into(),
            artifact_sha256: Sha256Digest::hash(b"fixture-model"),
            quantization: "synthetic-no-model".into(),
            runtime: "llama.cpp-compatible synthetic loopback fixture".into(),
            runtime_revision: "fixture-runtime".into(),
            hardware_profile: "synthetic-loopback-no-GPU".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        socket_path: root.join("legacy-inference.sock"),
        model_alias: "fixture-model".into(),
        expected_system_fingerprint: "fixture-runtime".into(),
        context_size: 32768,
        request_timeout: Duration::from_secs(30),
        control_timeout: Duration::from_secs(1),
        cancellation_settle_timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(10),
        transport_limits: UnixSseLimits::default(),
        tool_schema_limits: ToolSchemaLimits::default(),
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        max_tool_calls: 1,
        tools_enabled: true,
        tool_choice: LlamaCppToolChoice::Auto,
        parallel_tool_calls: false,
        reasoning_support: LlamaCppReasoningSupport::LowMediumAndXHigh,
        reasoning_budget_support: LlamaCppReasoningBudgetSupport::PerRequest,
        reasoning_format: LlamaCppReasoningFormat::Deepseek,
        chat_template_boolean_options: BTreeMap::from([
            ("enable_thinking".into(), true),
            ("preserve_thinking".into(), true),
        ]),
    }
}

fn request_bytes(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut h = vec![];
    while !h.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        s.read_exact(&mut b).unwrap();
        h.push(b[0]);
        assert!(h.len() < 65536);
    }
    let h = String::from_utf8(h).unwrap();
    let n = h
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(str::to_owned)
        })
        .map(|n| n.parse::<usize>().unwrap())
        .unwrap_or(0);
    assert!(n < 16 * 1024 * 1024);
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    (h, b)
}
fn reply(s: &mut TcpStream, v: Value) {
    let b = serde_json::to_vec(&v).unwrap();
    write!(s,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",b.len()).unwrap();
    s.write_all(&b).unwrap();
}
fn stream(s: &mut TcpStream) {
    s.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .unwrap();
    let e = json!({"id":"synthetic-native-foreground","model":"fixture-model","system_fingerprint":"fixture-runtime","choices":[{"index":0,"delta":{"content":"Synthetic transport fixture reply. Owner files were preserved."},"finish_reason":"stop"}],"usage":{"prompt_tokens":120,"completion_tokens":12,"total_tokens":132}});
    for b in [
        format!("data: {e}\n\n").into_bytes(),
        b"data: [DONE]\n\n".to_vec(),
    ] {
        write!(s, "{:x}\r\n", b.len()).unwrap();
        s.write_all(&b).unwrap();
        s.write_all(b"\r\n").unwrap();
    }
    s.write_all(b"0\r\n\r\n").unwrap();
}
#[path="support/native_peer_continuation_regression.rs"]
mod peer_continuation_regression;

struct Fixture {
    app: PathBuf,
    source: PathBuf,
    chat: ChatRecord,
    config: PlatformConfig,
    logical: ProfileId,
    selected: NativeSelectedProfile,
    behavior: NativeSelectedProfile,
    first: NativeFirstOwnerMessage,
    boot: Vec<u8>,
    manifest_path: PathBuf,
}
impl Fixture {
    fn open(&self, first: bool) -> NativeChatSession {
        self.open_access(first, OwnerAccessMode::Full)
    }
    fn open_access(&self, first: bool, owner_access: OwnerAccessMode) -> NativeChatSession {
        let caps = AgentWorkflowManager::supported_workbench_capabilities()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        NativeChatSession::open(NativeChatOpenRequest {
            desktop_state_root: &self.app,
            chat: &self.chat,
            config_template: &self.config,
            logical_profile_id: self.logical,
            selected_profile: &self.selected,
            behavior_profile: &self.behavior,
            owner_access,
            owner_intent: DesktopOwnerIntent::Ordinary,
            first_message: first.then_some(&self.first),
            host: NativeHostObservation {
                execution_host_id: &self.chat.host_id,
                boot_observation: &self.boot,
            },
            now_ms: now(),
            observed_at: ISO,
            remaining_attempts: u64::MAX,
            approved_capabilities: &caps,
        })
        .unwrap()
    }
    fn run(&self, signal: WorkerControl, address: std::net::SocketAddr, first: bool) -> Value {
        let mut chat = self.open(first);
        let before = json!({"intake":chat.intake,"conversation_id":chat.context.conversation_id(),"lease":chat.lease});
        let root = chat.context.paths().root().to_path_buf();
        let bootstrap: Value =
            serde_json::from_slice(&fs::read(root.join("native-chat-bootstrap.json")).unwrap())
                .unwrap();
        let activity = Arc::new(
            NativeActivityStore::open(
                &root,
                ActivityScope {
                    host_id: self.chat.host_id.clone(),
                    agent_id: self.chat.agent_id.clone(),
                    conversation_id: self.chat.conversation_id,
                    session_id: SessionId::from_uuid(self.chat.conversation_id.as_uuid()),
                    task_id: serde_json::from_value(bootstrap["request"]["task_id"].clone())
                        .unwrap(),
                    workbench_id: serde_json::from_value(bootstrap["workbench_id"].clone())
                        .unwrap(),
                },
                chat.platform.evidence(),
            )
            .unwrap(),
        );
        let _activity = activity.enter();
        let drafts = root.join("skill-drafts");
        private(&drafts);
        let published = self.app.join("published-skills");
        private(&published);
        let aliases = self.app.join("owner-memory");
        private(&aliases);
        let skills = SkillRuntimeResources::select(
            &PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_SKILL_LIBRARY").unwrap())
                .canonicalize()
                .unwrap(),
            Some(&drafts.canonicalize().unwrap()),
            Some(&published.canonicalize().unwrap()),
            true,
            true,
        )
        .unwrap()
        .with_alias_root(&aliases.canonicalize().unwrap())
        .unwrap();
        let context = chat
            .context
            .clone()
            .with_skill_resources(SkillRuntimeBinding::Selected(Arc::new(skills)))
            .with_session_policy(NativeSessionPolicy::accepted())
            .with_thinking_policy(NativeThinkingPolicy::inherited());
        let manifest =
            NativeRuntimeManifest::load(&self.manifest_path, chat.platform.evidence()).unwrap();
        let mut p = profile(&root);
        bind_retained_cache_layout(&mut p, &fs::read(&self.behavior.manifest_path).unwrap())
            .unwrap();
        let ready = chat
            .platform
            .evidence()
            .put_bytes(br#"{"scope":"synthetic loopback transport readiness; no real model"}"#)
            .unwrap();
        let diag = chat
            .platform
            .evidence()
            .put_bytes(br#"{"scope":"synthetic transport only; no GPU/process/model observed"}"#)
            .unwrap();
        let binding = LlamaCppAttachedBinding {
            version: 1,
            identity: p.identity.clone(),
            context_size: p.context_size,
            system_fingerprint: p.expected_system_fingerprint.clone(),
            runtime_generation: "synthetic-native-foreground-v1".into(),
            readiness_evidence_sha256: ready.sha256,
            runtime_evidence_sha256: diag.sha256,
            inference_host_process_id: None,
        };
        let projection = root.join("foreground-projection");
        private(&projection);
        let journal = root.join("foreground-model-stream.jsonl");
        if !journal.exists() {
            fs::write(&journal, b"").unwrap();
            private_fs::restrict(&journal).unwrap();
        }
        let python = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON").unwrap())
            .canonicalize()
            .unwrap();
        let projection = LlamaCppProjectionRuntime {
            version: 1,
            conversation_id: self.chat.conversation_id,
            python_sha256: Sha256Digest::hash(&fs::read(&python).unwrap()),
            python_executable: python,
            state_root: projection.canonicalize().unwrap(),
            model_stream_journal: journal.canonicalize().unwrap(),
            timeout_ms: 10000,
            maximum_input_bytes: 16 * 1024 * 1024,
            maximum_output_bytes: 16 * 1024 * 1024,
        };
        let presentation = Arc::new(
            ToolPresentationSettings::from_behavior_manifest(
                &fs::read(&self.behavior.manifest_path).unwrap(),
                SchemaMode::Requested,
            )
            .unwrap(),
        );
        let source=chat.platform.evidence().put_bytes(br#"{"scope":"explicit synthetic native foreground transport settings, not accepted real model inference"}"#).unwrap();
        let mut model = NativeModelSession::attach(
            NativeModelSessionRequest {
                profile: p.clone(),
                address,
                binding,
                selected_profile: self.selected.clone(),
                behavior_profile: self.behavior.clone(),
                presentation,
                settings: NativeModelAdapterSettings {
                    stable_platform_prefix: true,
                    historical_tool_recovery: true,
                    owner_tool_recovery: true,
                    exact_token_cache: Some(LlamaCppExactTokenCache::default()),
                    image_evidence_root: None,
                    diagnostic_prompt_cache: Some(true),
                    stream_journal: Some(NativeModelStreamJournal {
                        path: journal.canonicalize().unwrap(),
                        maximum_bytes: 16 * 1024 * 1024,
                    }),
                    projection: Some(projection),
                    turn: LlamaCppTurnMetadata {
                        kind: LlamaCppTurnKind::Ordinary,
                        initial_message: LlamaCppInitialMessage::Chat,
                        protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
                        llama_cpp_slot: Some(0),
                    },
                },
                settings_source_sha256: source.sha256,
                cancellation: signal.cancellation(),
            },
            chat.platform.evidence(),
        )
        .unwrap();
        let policy = CumulativeLocalAgentSessionPolicy {
            checklist_enabled: Some(false),
            initial_continuation: chat.initial_continuation.clone(),
            initial_continuation_evidence_sha256: chat.initial_continuation_evidence_sha256,
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: self.first.received_at_ms,
            previous_owner_interaction_at_ms: Some(self.first.received_at_ms),
            context_window_tokens: p.context_size,
            reserved_output_tokens: 4096,
            additional_items: vec![],
            model_identity: p.identity.clone(),
            reasoning_effort: ReasoningEffort::High,
            reasoning_profile: CumulativeAgentReasoningProfile::Auto,
            max_reasoning_tokens: None,
            planning_max_reasoning_tokens: None,
            action_max_reasoning_tokens: None,
            sampling: SamplingParameters::greedy(),
            maximum_queue_wait_ms: 30000,
            maximum_runtime_ms: 30000,
            step: CumulativeLocalAgentStepPolicy {
                expected_completion_text: "DONE".into(),
                remaining_attempts: u64::MAX,
                nested_research_queue_wait_ms: 30000,
                nested_research_maximum_runtime_ms: 30000,
                required_tool_call: None,
                checklist_max_reasoning: false,
                checklist_reasoning_effort: None,
                completion_trigger: CumulativeAgentCompletionTrigger::ExplicitTextOnly,
                action_meta_protocol:
                    local_ai_desktop::cumulative_action_meta::CumulativeActionMetaProtocol::Combined,
            },
        };
        let memory =
            local_ai_desktop::persistent_memory::Store::open_with_short_references(&aliases, true)
                .unwrap();
        let rank = |_: &str,
                    _: &str,
                    _: &[local_ai_desktop::semantic_finder::Document]|
         -> Result<local_ai_desktop::semantic_finder::Ranking, String> {
            Err("No embedding/model in transport component fixture".into())
        };
        let output=with_native_foreground(&mut chat.platform,&manifest,NativeRuntimeProfileRequest{context:&context,owner_access:OwnerAccessMode::Full,model_session_id:SessionId::from_uuid(self.chat.conversation_id.as_uuid()),selected_profile:&self.selected,behavior_profile:&self.behavior,assembled_at_ms:now(),project_observed_at:ISO},PersistentMemoryBinding::Selected{store:&memory,project:"Native foreground component",rank:&rank},SourceDiscoveryBinding::Disabled,if first{CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x72;32]))}else{CumulativeCredentialVaultOpening::Open(VaultMasterKey::from_bytes([0x72;32]))},&mut model,&signal,|fg|{
   let compactor_readiness=fg.main_compactor_readiness();
   assert!(fg.control().main_model_rolling_compaction_enabled(),"Native foreground must never silently use the legacy CPU byte-count compactor");
   if first {let receipt=fg.step(&policy)?.expect("owner did not cancel");assert!(receipt.session.pending_turn.is_none());assert!(!receipt.replayed_pending_turn);
                assert!(!receipt.step.turn.replayed);
                assert!(receipt.step.turn.settlement.is_some());
                let response=receipt.step.turn.response.as_ref().expect("canonical gateway returned actual synthetic response");
                assert!(serde_json::to_string(response).unwrap().contains("Synthetic transport fixture reply. Owner files were preserved."));
                let (turn,observed)=fg.control().current_agent_session_last_response()?.expect("verified settled response reader");
                assert_eq!(turn,receipt.session.last_step.as_ref().unwrap().model_turn_id());
                assert_eq!(&observed,response);
                assert_eq!(fg.control().current_agent_session_last_owner_followup()?,None);
                let peer_continuation=peer_continuation_regression::check(fg.control(),&root);
                let after_peer_continuation=fg.control().current_agent_session()?.expect("genuine post-peer session");
Ok(json!({"scope":"synthetic inference through complete native foreground","receipt":receipt,"compactor_readiness":compactor_readiness,"peer_continuation":peer_continuation,"after_peer_continuation":{"record":after_peer_continuation.record,"evidence_sha256":after_peer_continuation.evidence_sha256,"evidence_bytes":after_peer_continuation.evidence_bytes}}))}
   else {let retained=fg.control().current_agent_session()?.expect("same settled session retained");assert!(retained.record.pending_turn.is_none());
                let (turn,response)=fg.control().current_agent_session_last_response()?.expect("same verified reply after reopen");
                assert_eq!(turn,retained.record.last_step.as_ref().unwrap().model_turn_id());
                assert!(serde_json::to_string(&response).unwrap().contains("Synthetic transport fixture reply. Owner files were preserved."));
                assert_eq!(fg.control().current_agent_session_last_owner_followup()?,None);
Ok(json!({"scope":"samechat reopen without dispatch/replay","compactor_readiness":compactor_readiness,"retained":{"record":retained.record,"evidence_sha256":retained.evidence_sha256,"evidence_bytes":retained.evidence_bytes}}))}
 }).unwrap();
        let compactor_sha:Sha256Digest=serde_json::from_value(output["compactor_readiness"].clone()).unwrap();
        let retained=chat.platform.evidence().verify(compactor_sha).unwrap();
        let compactor:Value=serde_json::from_slice(&chat.platform.evidence().read_verified(compactor_sha,retained.bytes,1024*1024).unwrap()).unwrap();
        assert_eq!(compactor["schema"],"local-ai.main-attached-compactor-runtime.v1");
        assert_eq!(compactor["owns_runtime_process"],false);
        assert_eq!(compactor["scheduling"],"serialized_before_main_inference");
        assert_eq!(compactor["tools_enabled"],false);
        assert_eq!(
            fs::read(self.source.join("owner.txt")).unwrap(),
            b"owner bytes remain\n"
        );
        assert!(!self.source.join("TASK.md").exists());
        let db = rusqlite::Connection::open_with_flags(
            &chat.platform.layout().memory,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut counts = serde_json::Map::new();
        for table in [
            "messages",
            "model_turn_requests",
            "model_turn_bindings",
            "model_turn_terminal_results",
        ] {
            let count: i64 = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            counts.insert(table.into(), json!(count));
        }
        let owner_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE role='owner'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(owner_count, 1);
        assert_eq!(counts["model_turn_bindings"], 1);
        assert!(activity.last_error().is_none());
        let binding = CoreBinding {
            conversation_id: self.chat.conversation_id,
            source_project_id: self.chat.target.source_project_id(),
            session: Some(context.session().clone()),
        };
        let history = local_ai_desktop::native_chat_history::NativeChatHistory::open(
            context.platform_state_root(),
            &binding,
            chat.platform.evidence(),
        )
        .unwrap();
        let transcript = history
            .page(
                history.initial_branch_id().unwrap(),
                local_ai_memory::MessageWindowAnchor::Latest,
                100,
            )
            .unwrap();
        assert_eq!(transcript.messages.len(), 2);
        assert_eq!(transcript.messages[1].role, "assistant");
        assert_eq!(
            transcript.messages[1].text,
            "Synthetic transport fixture reply. Owner files were preserved."
        );

        json!({"before":before,"output":output,"counts":counts,"transcript":transcript,"activity":activity.history(None,100).unwrap(),"core_root":context.platform_state_root(),"tool_root":root,"model_configuration":model.configuration_evidence_sha256(),"real_model_invoked":false,"full_model_ui_qualification":false})
    }
}
#[test]
#[ignore = "actual installed complete Windows dependencies; synthetic loopback inference only"]
fn complete_native_foreground_settles_and_reopens_same_chat_without_replay() {
    let (fixture, case) = prepare_fixture();
    let host = fixture.chat.host_id.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let traffic = Arc::new(Mutex::new(vec![]));
    let server = {
        let stop = stop.clone();
        let traffic = traffic.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                        let (h, b) = request_bytes(&mut s);
                        let path = h.lines().next().unwrap().to_owned();
                        traffic.lock().unwrap().push(json!({"request_line":path,"body_sha256":Sha256Digest::hash(&b),"synthetic_request":if b.is_empty(){Value::Null}else{serde_json::from_slice::<Value>(&b).unwrap()}}));
                        if path.contains("/input_tokens ") {
                            reply(&mut s, json!({"input_tokens":120}));
                        } else if path.starts_with("POST /v1/chat/completions ") {
                            let body: Value = serde_json::from_slice(&b).unwrap();
                            assert!(
                                body["thinking_budget_tokens"]
                                    .as_u64()
                                    .is_some_and(|n| n > 0)
                            );
                            assert_eq!(body["chat_template_kwargs"]["enable_thinking"], true);
                            assert!(!body["tools"].as_array().unwrap().is_empty());
                            stream(&mut s);
                        } else if path.starts_with("DELETE /v1/stream?") {
                            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n").unwrap();
                        } else if path.starts_with("GET /slots?") {
                            reply(&mut s, json!([]));
                        } else {
                            panic!("Unexpected transport route {path}")
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
    };
    let dispatcher = NativeChatDispatcher::new(&host).unwrap();
    let binding = WorkerBinding {
        host_id: host,
        agent_id: "D1".into(),
        chat_id: fixture.chat.id.clone(),
        conversation_id: fixture.chat.conversation_id,
    };
    let mut outputs = vec![];
    let mut before_reopen = 0;
    for first in [true, false] {
        let f = fixture.clone();
        let (tx, rx) = mpsc::channel();
        let start = dispatcher
            .start(binding.clone(), move |signal| {
                let output = f.run(signal, addr, first);
                tx.send(output).unwrap();
                Ok(())
            })
            .unwrap();
        assert!(!start.reused);
        let output = rx.recv().unwrap();
        while !matches!(start.control.snapshot().thread_state, ThreadState::Returned) {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!start.control.snapshot().stop_requested);
        if first {
            before_reopen = traffic.lock().unwrap().len();
            assert!(before_reopen >= 2);
        } else {
            assert_eq!(traffic.lock().unwrap().len(), before_reopen);
        }
        outputs.push(output);
    }
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    save(&case.join("foreground-effects.json"), &outputs);
    assert_eq!(
        outputs[0]["before"]["intake"],
        outputs[1]["before"]["intake"]
    );
    // The explicit peer regression resolves the genuine completion once.
    // Keep the original model receipt unchanged; reopen must retain that
    // post-peer Core record rather than rewinding to the earlier receipt.
    assert_eq!(outputs[0]["output"]["receipt"]["session"]["last_step"]["kind"], "completion_proposed");
    assert_eq!(outputs[0]["output"]["after_peer_continuation"]["record"]["last_step"]["kind"], "completion_resolved");
    assert_eq!(outputs[0]["output"]["after_peer_continuation"]["record"]["last_step"]["disposition"], "returned_to_work");
    assert_eq!(outputs[0]["output"]["after_peer_continuation"]["record"]["revision"].as_u64(), outputs[0]["output"]["receipt"]["session"]["revision"].as_u64().map(|revision| revision+1));
    assert_eq!(outputs[0]["core_root"], outputs[1]["core_root"]);
    assert_eq!(outputs[0]["counts"], outputs[1]["counts"]);
    assert_eq!(
        outputs[0]["output"]["after_peer_continuation"]["record"],
        outputs[1]["output"]["retained"]["record"]
    );
    save(
        &case.join("synthetic-transport-traffic.json"),
        &*traffic.lock().unwrap(),
    );
    println!("retained_native_foreground={}", case.display());
}

fn prepare_fixture() -> (Arc<Fixture>, PathBuf) {
    let manifest=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST").expect("explicit retained complete native manifest"));
    prepare_fixture_from_manifest(&manifest)
}
fn prepare_fixture_from_manifest(manifest_input:&Path) -> (Arc<Fixture>, PathBuf) {
    let evidence = PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_VALIDATION_ROOT").unwrap());
    let case = evidence.join(format!("native-foreground-{}", now()));
    private(&case);
    let app = case.join("app");
    private(&app);
    let app = app.canonicalize().unwrap();
    let metadata = case.join("metadata");
    private(&metadata);
    let source = case.join("shared owner source");
    private(&source);
    let source = source.canonicalize().unwrap();
    fs::write(source.join("owner.txt"), b"owner bytes remain\n").unwrap();
    let mut m:Value=serde_json::from_slice(&fs::read(manifest_input).unwrap()).unwrap();
    let host = m["execution_host_id"].as_str().unwrap().to_owned();
    let selected_path = case.join("synthetic-model-profile.json");
    save(
        &selected_path,
        &json!({"id":"synthetic-native-foreground","scope":"synthetic loopback inference transport; no actual model/GPU/quality/speed claim"}),
    );
    let selected = NativeSelectedProfile {
        id: "synthetic-native-foreground".into(),
        manifest_sha256: Sha256Digest::hash(&fs::read(&selected_path).unwrap()),
        manifest_path: selected_path,
    };
    // Installation artifact pins remain exact. Only source-file pins advance
    // to this compiled cumulative base, with old/new identities retained.
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let mut source_refresh = vec![];
    for item in m["supporting_evidence"].as_array_mut().unwrap() {
        let path = PathBuf::from(item["path"].as_str().unwrap());
        let actual = Sha256Digest::hash(&fs::read(&path).unwrap());
        let expected: Sha256Digest = serde_json::from_value(item["sha256"].clone()).unwrap();
        if actual != expected {
            let canonical = path.canonicalize().unwrap();
            assert!(
                canonical.starts_with(&repo) && canonical.extension().is_some_and(|e| e == "rs"),
                "changed non-source supporting artifact: {}",
                path.display()
            );
            source_refresh.push(json!({"path":path,"previous_source_sha256":expected,"compiled_source_sha256":actual,"scope":"current source pin only; prior component evidence keeps its original qualification scope"}));
            item["sha256"] = serde_json::to_value(actual).unwrap();
        }
    }
    save(
        &case.join("current-source-pin-refresh.json"),
        &source_refresh,
    );
    // The unchanged cumulative parent/nested gateway requires one model
    // identity. This transport test binds BOTH roles explicitly to synthetic
    // inference; the accepted actual Daisy declaration remains provenance only.
    save(
        &case.join("research-identity-provenance.json"),
        &json!({"retained_actual_declaration":m["research"]["model_identity"],"retained_actual_model_invoked":false,"component_identity":profile(&case).identity,"reason":"canonical parent/nested gateway exact identity contract"}),
    );
    m["research"]["model_identity"] = serde_json::to_value(profile(&case).identity).unwrap();
    m["selected_profile"] = serde_json::to_value(&selected).unwrap();
    let behavior: NativeSelectedProfile =
        serde_json::from_value(m["behavior_profile"].clone()).unwrap();
    let manifest_path = case.join("complete-runtime-manifest.json");
    save(&manifest_path, &m);
    let mut reg = OwnerUiRegistry::open(&metadata, &app, &host).unwrap();
    let project = reg
        .create_project(NewProject {
            id: "foreground-project".into(),
            host_id: host.clone(),
            name: "Actual shared native foreground component".into(),
            root: source.clone(),
            source_project_id: None,
        })
        .unwrap();
    let t = now();
    let chat = reg
        .create_chat(NewChat {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Native foreground synthetic transport".into(),
            host_id: host.clone(),
            agent_id: "D1".into(),
            target: SelectTarget::Project(project.id),
            conversation_id: None,
            model: None,
            created_ms: t,
        })
        .unwrap();
    drop(reg);
    let fixture = Arc::new(Fixture {
        app: app.clone(),
        source,
        chat,
        config: PlatformConfig {
            format_version: 1,
            operation: OperationConfig {
                offline_by_default: true,
                automatic_cloud_fallback: false,
            },
            state: StateConfig { directory: app },
            controller: ControllerConfig {
                sqlite_busy_timeout_ms: 5000,
                max_event_json_bytes: 1024 * 1024,
                max_evidence_bytes: 1024 * 1024 * 1024,
            },
        },
        logical: ProfileId::new(),
        selected,
        behavior,
        first: NativeFirstOwnerMessage {
            request_id: uuid::Uuid::new_v4().to_string(),
            text: "Explain this selected project in one short reply without changing owner files."
                .into(),
            received_at_ms: t,
            owner_iana_zone: "America/Phoenix".into(),
            durable_authorized: false,
        },
        boot: local_ai_host::boot_identity::current_boot_identity()
            .unwrap()
            .evidence_bytes(),
        manifest_path,
    });

    (fixture, case)
}

fn worker_config(
    f: &Fixture,
    chat: &ChatRecord,
    queue: &Path,
    recipe: &NativeSupportingEvidence,
    first: bool,
) -> local_ai_desktop::native_chat_worker::NativeChatWorkerConfig {
    use local_ai_desktop::native_chat_worker::*;
    NativeChatWorkerConfig {
        desktop_state_root: f.app.clone(),
        chat: chat.clone(),
        execution_chat: None,
        launch_authority: None,
        platform_config: f.config.clone(),
        logical_profile_id: f.logical,
        selected_profile: f.selected.clone(),
        behavior_profile: f.behavior.clone(),
        owner_access: OwnerAccessMode::Full,
        owner_intent: DesktopOwnerIntent::Ordinary,
        first_message: first.then(|| f.first.clone()),
        initial_client_request_id: Some(f.first.request_id.clone()),
        queue_database: queue.to_path_buf(),
        runtime_manifest: NativeSupportingEvidence {
            path: f.manifest_path.clone(),
            sha256: Sha256Digest::hash(&fs::read(&f.manifest_path).unwrap()),
        },
        inference_recipe: recipe.clone(),
        approved_capabilities: AgentWorkflowManager::supported_workbench_capabilities()
            .map(str::to_owned)
            .collect(),
        owner_iana_zone: "America/Phoenix".into(),
        project_observed_at: ISO.into(),
        remaining_attempts: u64::MAX,
        resources: NativeWorkerResources {
            memory: NativeWorkerMemory::Selected {
                root: f.app.join("owner-memory"),
                project: "Actual complete worker fixture".into(),
                short_references: true,
                rank: local_ai_desktop::catalog_ranking_binding::CatalogRankingBinding::Disabled,
            },
            skills: NativeWorkerSkills::Selected {
                library: PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_SKILL_LIBRARY").unwrap())
                    .canonicalize()
                    .unwrap(),
                published: f.app.join("published-skills"),
                alias_root: f.app.join("owner-memory"),
                staged: true,
                extend_instructions: true,
            },
            communication: local_ai_desktop::communication::CommunicationBinding::Disabled,
            catalog_ranking:
                local_ai_desktop::catalog_ranking_binding::CatalogRankingBinding::Disabled,
            source_discovery: SourceDiscoveryBinding::Disabled,
            session_policy: NativeSessionPolicy::accepted(),
            thinking_policy: NativeThinkingPolicy::inherited(),
        },
        vault: Arc::new(|existing| {
            Ok(if existing {
                CumulativeCredentialVaultOpening::Open(VaultMasterKey::from_bytes([0x74; 32]))
            } else {
                CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x74; 32]))
            })
        }),
        idle_poll_interval: Duration::from_millis(100),
        takeover_reconciliation: vec![],
    }
}
fn wait_worker(
    handle: &local_ai_desktop::native_chat_worker::NativeChatWorkerHandle,
    case: &Path,
    stage: &str,
    predicate: impl Fn(&local_ai_desktop::native_chat_worker::NativeWorkerStatus) -> bool,
) -> local_ai_desktop::native_chat_worker::NativeWorkerStatus {
    use local_ai_desktop::native_chat_worker::NativeWorkerPhase;
    loop {
        let s = handle.snapshot();
        if matches!(
            s.phase,
            NativeWorkerPhase::RecoverableFailure | NativeWorkerPhase::NeedsReconciliation
        ) {
            save(&case.join(format!("{stage}-failure.json")), &s);
            panic!(
                "actual worker failed at {stage}: {:?}: {:?}",
                s.phase, s.error
            );
        }
        if predicate(&s) {
            save(&case.join(format!("{stage}-status.json")), &s);
            return s;
        }
        assert!(
            !matches!(
                handle.control.snapshot().thread_state,
                ThreadState::ReportedFailure | ThreadState::Panicked
            ),
            "actual native worker ended before {stage}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}
fn wait_returned(handle: &local_ai_desktop::native_chat_worker::NativeChatWorkerHandle) {
    while handle.control.snapshot().thread_state != ThreadState::Returned {
        assert!(!matches!(
            handle.control.snapshot().thread_state,
            ThreadState::Panicked | ThreadState::ReportedFailure
        ));
        thread::sleep(Duration::from_millis(25));
    }
}
#[test]
#[ignore = "actual installed complete native dependencies; production worker with explicitly synthetic inference"]
fn production_worker_delivers_queue_and_restarts_without_replaying_settled_work() {
    exercise_production_worker(false);
}
#[test]
#[ignore = "actual complete native runtime and HTTP production worker with explicitly synthetic inference"]
fn native_http_starts_production_worker_and_delivers_queue_without_replay() {
    exercise_production_worker(true);
}
fn exercise_production_worker(http: bool) {
    use local_ai_desktop::native_chat_worker::{NativeWorkerPhase, start_native_chat_worker};
    use local_ai_desktop::native_inference_recipe::*;
    use local_ai_desktop::native_prompt_inbox::{NativePromptInbox, enqueue_received};
    let (fixture, case) = prepare_fixture();
    let host = fixture.chat.host_id.clone();
    let chat_root = fixture
        .app
        .join("tool-runtime/chats")
        .join(fixture.chat.conversation_id.to_string());
    for p in [
        fixture.app.join("tool-runtime"),
        fixture.app.join("tool-runtime/chats"),
        chat_root.clone(),
    ] {
        private(&p);
    }
    let queue = if http {
        chat_root.join("owner-prompts.sqlite")
    } else {
        case.join("owner-prompts.sqlite")
    };
    if !http {
        enqueue_received(
            &queue,
            &chat_root,
            &fixture.chat,
            &fixture.first.request_id,
            json!({"text":fixture.first.text,"thinking_effort":"high","attachments":[]}),
            fixture.first.received_at_ms,
        )
        .unwrap();
    }
    assert!(
        !chat_root.join("core").exists(),
        "queue acceptance creates no Core/task/goal"
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let traffic = Arc::new(Mutex::new(vec![]));
    let server = {
        let stop = stop.clone();
        let traffic = traffic.clone();
        thread::spawn(move || {
            let mut generations = 0;
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        let (head, raw) = request_bytes(&mut socket);
                        let path = head.lines().next().unwrap().to_owned();
                        let body = if raw.is_empty() {
                            Value::Null
                        } else {
                            serde_json::from_slice::<Value>(&raw).unwrap()
                        };
                        traffic.lock().unwrap().push(json!({"request_line":path,"body_sha256":Sha256Digest::hash(&raw),"synthetic_request":body}));
                        if path.contains("/input_tokens ") {
                            reply(&mut socket, json!({"input_tokens":120}));
                        } else if path.starts_with("POST /v1/chat/completions ") {
                            generations += 1;
                            assert!(
                                body["thinking_budget_tokens"]
                                    .as_u64()
                                    .is_some_and(|n| n > 0)
                            );
                            assert!(!body["tools"].as_array().unwrap().is_empty());
                            if generations == 2 {
                                let newest = body["messages"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .rev()
                                    .find(|m| m["role"] == "user")
                                    .unwrap();
                                assert!(newest.to_string().contains("Follow-up owner request"));
                            }
                            assert!(
                                generations <= 2,
                                "no generation during settled ordinary wait/restart"
                            );
                            stream(&mut socket);
                        } else if path.starts_with("DELETE /v1/stream?") {
                            socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n").unwrap();
                        } else if path.starts_with("GET /slots?") {
                            reply(&mut socket, json!([]));
                        } else {
                            panic!("unexpected synthetic transport route {path}")
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
    };
    let profile = profile(&case);
    let readiness = case.join("synthetic-worker-readiness.json");
    let runtime = case.join("synthetic-worker-runtime.json");
    save(
        &readiness,
        &json!({"scope":"synthetic loopback readiness; no real model/GPU"}),
    );
    save(
        &runtime,
        &json!({"scope":"synthetic transport fixture; no actual process/accelerator/model observation"}),
    );
    let source = |p: &Path| NativeSupportingEvidence {
        path: p.to_path_buf(),
        sha256: Sha256Digest::hash(&fs::read(p).unwrap()),
    };
    let python = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON").unwrap())
        .canonicalize()
        .unwrap();
    let recipe = NativeInferenceRecipe {
        version: 1,
        selected_profile: fixture.selected.clone(),
        behavior_profile: fixture.behavior.clone(),
        schema_mode: SchemaMode::Requested,
        profile: profile.clone(),
        connector_address: address,
        attachment: LlamaCppAttachedBinding {
            version: 1,
            identity: profile.identity.clone(),
            context_size: profile.context_size,
            system_fingerprint: profile.expected_system_fingerprint.clone(),
            runtime_generation: "synthetic-production-worker-fixture".into(),
            readiness_evidence_sha256: source(&readiness).sha256,
            runtime_evidence_sha256: source(&runtime).sha256,
            inference_host_process_id: None,
        },
        readiness_source: source(&readiness),
        runtime_source: source(&runtime),
        adapter: NativeInferenceSwitches {
            stable_platform_prefix: true,
            historical_tool_recovery: true,
            owner_tool_recovery: true,
            exact_token_cache_enabled: true,
            image_input_enabled: false,
            diagnostic_prompt_cache: Some(true),
            stream_maximum_bytes: 16 * 1024 * 1024,
            projection: NativeProjectionRecipe {
                python_sha256: Sha256Digest::hash(&fs::read(&python).unwrap()),
                python_executable: python,
                timeout_ms: 10000,
                maximum_input_bytes: 16 * 1024 * 1024,
                maximum_output_bytes: 16 * 1024 * 1024,
            },
            protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
            llama_cpp_slot: Some(0),
        },
        generation: NativeGenerationTemplate {
            checklist_enabled: Some(false),
            reserved_output_tokens: 4096,
            reasoning_effort: ReasoningEffort::High,
            reasoning_profile: CumulativeAgentReasoningProfile::Auto,
            max_reasoning_tokens: None,
            planning_max_reasoning_tokens: None,
            action_max_reasoning_tokens: None,
            sampling: SamplingParameters::greedy(),
            maximum_queue_wait_ms: 30000,
            maximum_runtime_ms: 30000,
            step: CumulativeLocalAgentStepPolicy {
                expected_completion_text: "DONE".into(),
                remaining_attempts: u64::MAX,
                nested_research_queue_wait_ms: 30000,
                nested_research_maximum_runtime_ms: 30000,
                required_tool_call: None,
                checklist_max_reasoning: false,
                checklist_reasoning_effort: None,
                completion_trigger: CumulativeAgentCompletionTrigger::ExplicitTextOnly,
                action_meta_protocol:
                    local_ai_desktop::cumulative_action_meta::CumulativeActionMetaProtocol::Combined,
            },
        },
    };
    let recipe_path = case.join("synthetic-worker-recipe.json");
    save(&recipe_path, &recipe);
    let recipe_pin = source(&recipe_path);
    let dispatcher = NativeChatDispatcher::new(&host).unwrap();
    let mut http_service = http.then(|| HttpWorkerService::start(&fixture, &case, &recipe_pin));
    if let Some(service) = &http_service {
        let status = service.call("GET", "/api/native/status", &Value::Null);
        assert_eq!(status.0, 200, "{status:?}");
        let raw = fs::read(case.join("owner-chat-startup.json")).unwrap();
        assert_eq!(
            status.1["bindings"]["chat_startup_sha256"],
            serde_json::to_value(Sha256Digest::hash(&raw)).unwrap()
        );
        save(&case.join("http-startup-status.json"), &status.1);
    }
    let first_payload = json!({"chat_id":fixture.chat.id,"id":fixture.first.request_id,"text":fixture.first.text,"create_goal":false,"thinking_effort":"high","attachments":[]});
    let handle = if let Some(service) = &http_service {
        let accepted = service.call("POST", "/api/messages", &first_payload);
        assert_eq!(accepted.0, 200, "{accepted:?}");
        assert_eq!(accepted.1["accepted"], true);
        assert!(
            accepted.1.get("worker_start_error").is_none(),
            "{accepted:?}"
        );
        service
            .coordinator
            .handle(&fixture.chat)
            .unwrap()
            .expect("actual HTTP worker")
    } else {
        start_native_chat_worker(
            &dispatcher,
            worker_config(&fixture, &fixture.chat, &queue, &recipe_pin, true),
        )
        .unwrap()
    };
    let first = wait_worker(&handle, &case, "first-reply", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner && s.last_model_turn.is_some()
    });
    assert!(!first.task_success_verdict);
    assert!(handle.activity().is_some());
    assert_eq!(
        handle.activity().unwrap().scope().conversation_id,
        fixture.chat.conversation_id
    );
    let bound = if let Some(service) = &http_service {
        let state = service.call(
            "GET",
            &format!("/api/chat/{}", fixture.chat.id),
            &Value::Null,
        );
        assert_eq!(state.0, 200, "{state:?}");
        let registry =
            OwnerUiRegistry::open(&case.join("http-service/owner-ui"), &fixture.app, &host)
                .unwrap();
        let saved = registry.chat(&fixture.chat.id).unwrap();
        assert_eq!(
            saved.core_binding.as_ref().unwrap(),
            first.core_binding.as_ref().unwrap()
        );
        let before = traffic.lock().unwrap().len();
        let retry = service.call("POST", "/api/messages", &first_payload);
        assert_eq!(retry.0, 200, "{retry:?}");
        assert_eq!(retry.1["accepted"], true);
        assert_eq!(traffic.lock().unwrap().len(), before);
        assert_eq!(
            service
                .coordinator
                .handle(&saved)
                .unwrap()
                .unwrap()
                .control
                .snapshot()
                .generation,
            handle.control.snapshot().generation
        );
        saved
    } else {
        let mut registry =
            OwnerUiRegistry::open(&case.join("metadata"), &fixture.app, &host).unwrap();
        let saved = registry.chat(&fixture.chat.id).unwrap();
        registry
            .bind_existing_core(
                &saved.id,
                saved.revision,
                first.core_binding.clone().unwrap(),
            )
            .unwrap()
    };
    let followup_id = uuid::Uuid::new_v4().to_string();
    let followup_payload = json!({"action":"add","chat_id":bound.id,"id":followup_id,"text":"Follow-up owner request: give the next short reply without changing files.","thinking_effort":"high","attachments":[]});
    if let Some(service) = &http_service {
        let accepted = service.call("POST", "/api/prompt-queue", &followup_payload);
        assert_eq!(accepted.0, 200, "{accepted:?}");
        assert_eq!(accepted.1["accepted"], true);
    } else {
        enqueue_received(
            &queue,
            &chat_root,
            &bound,
            &followup_id,
            json!({"text":followup_payload["text"],"thinking_effort":"high","attachments":[]}),
            now(),
        )
        .unwrap();
        handle.control.wake();
    }
    let second = wait_worker(&handle, &case, "queued-reply", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner
            && s.last_model_turn.is_some()
            && s.last_model_turn != first.last_model_turn
    });
    assert_eq!(second.task_id, first.task_id);
    assert_eq!(second.conversation_id, first.conversation_id);
    let inbox = NativePromptInbox::open(
        &queue,
        &chat_root,
        &bound,
        second.task_id.unwrap(),
        "America/Phoenix",
        if http {
            let receipt: local_ai_desktop::native_owner_intake::NativeOwnerIntakeReceipt =
                serde_json::from_slice(
                    &fs::read(chat_root.join("native-owner-intake-settled.json")).unwrap(),
                )
                .unwrap();
            receipt.start.start.goal.created_at_ms
        } else {
            fixture.first.received_at_ms
        },
    )
    .unwrap();
    assert!(inbox.latest_unanswered().unwrap().is_none());
    if let Some(service) = &http_service {
        let state = service.call("GET", &format!("/api/chat/{}", bound.id), &Value::Null);
        assert_eq!(state.0, 200, "{state:?}");
        assert_eq!(state.1["messages"].as_array().unwrap().len(), 4);
        save(&case.join("http-chat-four-messages.json"), &state.1);
        let stopped = service.call("POST", "/api/stop", &json!({"chat_id":bound.id}));
        assert_eq!(stopped.0, 200, "{stopped:?}");
    } else {
        handle.control.request_stop();
    }
    let stopped = wait_worker(&handle, &case, "stopped", |s| {
        s.phase == NativeWorkerPhase::Stopped
    });
    wait_returned(&handle);
    assert_eq!(stopped.task_id, first.task_id);
    let before = traffic.lock().unwrap().len();
    let successor = if let Some(service) = &http_service {
        let old_retry = service.call("POST", "/api/messages", &first_payload);
        assert_eq!(old_retry.0, 200, "{old_retry:?}");
        assert_eq!(
            service
                .coordinator
                .handle(&bound)
                .unwrap()
                .unwrap()
                .control
                .snapshot()
                .generation,
            handle.control.snapshot().generation
        );
        let resumed = service.call("POST", "/api/resume", &json!({"chat_id":bound.id}));
        assert_eq!(resumed.0, 200, "{resumed:?}");
        service.coordinator.handle(&bound).unwrap().unwrap()
    } else {
        start_native_chat_worker(
            &dispatcher,
            worker_config(&fixture, &bound, &queue, &recipe_pin, false),
        )
        .unwrap()
    };
    let resumed = wait_worker(&successor, &case, "resumed", |s| {
        s.phase == NativeWorkerPhase::WaitingOwner && s.last_model_turn == second.last_model_turn
    });
    assert_eq!(resumed.task_id, first.task_id);
    assert_eq!(traffic.lock().unwrap().len(), before);
    successor.request_reconfigure();
    let reconfigured = wait_worker(&successor, &case, "reconfigure-boundary", |s| {
        s.phase == NativeWorkerPhase::ReconfigureReady
    });
    wait_returned(&successor);
    assert!(
        !successor.control.cancelled(),
        "safe setting handoff did not cancel a turn/tool"
    );
    assert_eq!(traffic.lock().unwrap().len(), before);
    if let Some(service) = &http_service {
        let state = service.call("GET", &format!("/api/chat/{}", bound.id), &Value::Null);
        assert_eq!(state.0, 200, "{state:?}");
        assert_eq!(state.1["messages"].as_array().unwrap().len(), 4);
        save(&case.join("http-chat-reopened.json"), &state.1);
    }
    if let Some(service) = &mut http_service {
        let accepted = service.call("POST", "/api/resume", &json!({"chat_id":bound.id}));
        assert_eq!(accepted.0, 200, "{accepted:?}");
        let final_worker = service.coordinator.handle(&bound).unwrap().unwrap();
        let final_idle = wait_worker(&final_worker, &case, "http-before-owner-exit", |s| {
            s.phase == NativeWorkerPhase::WaitingOwner
                && s.last_model_turn == second.last_model_turn
        });
        assert_eq!(final_idle.task_id, first.task_id);
        assert_eq!(traffic.lock().unwrap().len(), before);
        service.exit_join();
        wait_returned(&final_worker);
        assert!(
            final_worker.control.cancelled(),
            "explicit owner exit requests actual cancellation"
        );
        save(
            &case.join("http-owner-exit-status.json"),
            &final_worker.snapshot(),
        );
        assert_eq!(traffic.lock().unwrap().len(), before);
    }
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    let core = chat_root.join("core").canonicalize().unwrap();
    let evidence = local_ai_store::EvidenceStore::open(core.join("evidence")).unwrap();
    let history = local_ai_desktop::native_chat_history::NativeChatHistory::open(
        &core,
        resumed.core_binding.as_ref().unwrap(),
        &evidence,
    )
    .unwrap();
    let transcript = history
        .page(
            history.initial_branch_id().unwrap(),
            local_ai_memory::MessageWindowAnchor::Latest,
            100,
        )
        .unwrap();
    assert_eq!(transcript.messages.len(), 4);
    assert_eq!(
        transcript
            .messages
            .iter()
            .filter(|m| m.role == "user")
            .count(),
        2
    );
    assert_eq!(
        transcript
            .messages
            .iter()
            .filter(|m| m.role == "assistant")
            .count(),
        2
    );
    assert_eq!(
        fs::read(fixture.source.join("owner.txt")).unwrap(),
        b"owner bytes remain\n"
    );
    assert!(!fixture.source.join("TASK.md").exists());
    save(
        &case.join("production-worker-effects.json"),
        &json!({"scope":"actual full native production worker with explicitly synthetic inference only","first":first,"second":second,"stopped":stopped,"resumed":resumed,"reconfigured":reconfigured,"transcript":transcript,"core_root":core,"queue_database":queue,"actual_model_gpu_quality_ui_admission":false}),
    );
    save(
        &case.join("production-worker-traffic.json"),
        &*traffic.lock().unwrap(),
    );
    println!("retained_production_native_worker={}", case.display());
}

struct HttpWorkerService {
    address: std::net::SocketAddr,
    token: String,
    coordinator: Arc<local_ai_desktop::native_chat_coordinator::NativeChatCoordinator>,
    thread: Option<thread::JoinHandle<()>>,
}
impl HttpWorkerService {
    fn start(f: &Arc<Fixture>, case: &Path, recipe: &NativeSupportingEvidence) -> Self {
        Self::start_selected(f,case,recipe,None,false)
    }
    fn start_selected(f: &Arc<Fixture>, case: &Path, recipe: &NativeSupportingEvidence, library_override:Option<&Path>, comparisons:bool) -> Self {
        Self::start_configured(f,case,recipe,library_override,comparisons,false,|_|{})
    }
    fn start_configured(f: &Arc<Fixture>, case: &Path, recipe: &NativeSupportingEvidence, library_override:Option<&Path>, comparisons:bool, activations:bool, configure:impl FnOnce(&mut local_ai_desktop::native_chat_startup::NativeChatStartupManifest)) -> Self {
        Self::start_configured_service(f,case,recipe,library_override,comparisons,activations,configure,|service,_|service)
    }
    fn start_configured_service(f: &Arc<Fixture>, case: &Path, recipe: &NativeSupportingEvidence, library_override:Option<&Path>, comparisons:bool, activations:bool, configure:impl FnOnce(&mut local_ai_desktop::native_chat_startup::NativeChatStartupManifest),configure_service:impl FnOnce(local_ai_desktop::service::NativeService,&NativeSupportingEvidence)->local_ai_desktop::service::NativeService) -> Self {
        use local_ai_desktop::{
            native_chat_startup::*, native_worker_vault::NativeVaultSelection,
            service::NativeService,
        };
        for path in [f.app.join("owner-memory"), f.app.join("published-skills")] {
            private(&path);
        }
        let service_root = case.join("http-service");
        let service = NativeService::bind(&service_root, "127.0.0.1:0".parse().unwrap())
            .unwrap()
            .with_owner_registry(&f.app, &f.chat.host_id)
            .unwrap();
        let model = ModelProfileReference {
            profile_id: f.selected.id.clone(),
            context_tokens: 32768,
            manifest_sha256: Some(f.selected.manifest_sha256),
        };
        {
            let mut registry =
                OwnerUiRegistry::open(&service_root.join("owner-ui"), &f.app, &f.chat.host_id)
                    .unwrap();
            let project = registry
                .create_project(NewProject {
                    id: "foreground-project".into(),
                    host_id: f.chat.host_id.clone(),
                    name: "Actual shared native foreground component".into(),
                    root: f.source.clone(),
                    source_project_id: f.chat.target.source_project_id(),
                })
                .unwrap();
            registry
                .create_chat(NewChat {
                    id: f.chat.id.clone(),
                    name: f.chat.name.clone(),
                    host_id: f.chat.host_id.clone(),
                    agent_id: f.chat.agent_id.clone(),
                    target: SelectTarget::Project(project.id),
                    conversation_id: Some(f.chat.conversation_id),
                    model: Some(model.clone()),
                    created_ms: f.chat.created_ms,
                })
                .unwrap();
        }
        let config = worker_config(f, &f.chat, &f.app.join("unused-queue-path"), recipe, false);
        let (memory_root, memory_project, short_references) = match &config.resources.memory {
            local_ai_desktop::native_chat_worker::NativeWorkerMemory::Selected {
                root,
                project,
                short_references,
                rank: local_ai_desktop::catalog_ranking_binding::CatalogRankingBinding::Disabled,
            } => (root.clone(), project.clone(), *short_references),
            _ => panic!("preserve the exact selected component memory recipe"),
        };
        let skills = match &config.resources.skills {
            local_ai_desktop::native_chat_worker::NativeWorkerSkills::Selected {
                library,
                published,
                alias_root,
                staged,
                extend_instructions,
            } => NativeStartupSkills::Selected {
                library: library_override.map(Path::to_path_buf).unwrap_or_else(||library.clone()),
                published: published.clone(),
                alias_root: alias_root.clone(),
                staged: *staged,
                extend_instructions: *extend_instructions,
            },
            _ => panic!("preserve the actual accepted skill library"),
        };
        let mut startup = NativeChatStartupManifest {
            setup_only: false,
            agent_services:Default::default(),
            profile_catalog_sources:vec![],
            version: 1,
            execution_host_id: f.chat.host_id.clone(),
            platform_config: f.config.clone(),
            scope: NativeStartupScope::ComponentOnly,
            defaults: NativeChatStartupDefaults {
                initial_agent_id: f.chat.agent_id.clone(),
                initial_model: model,
                general_working_directory: f.source.clone(),
                owner_iana_zone: "America/Phoenix".into(),
                access: OwnerAccessMode::Full,
                thinking: OwnerThinkingEffort::High,
                connection_id: "synthetic-component-inference".into(),
            },
            agents: vec![NativeChatStartupAgent {
                agent_id: f.chat.agent_id.clone(),
                connection_id: None,
                launch_authority: None,
                logical_profile_id: f.logical,
                model: ModelProfileReference {
                    profile_id: f.selected.id.clone(),
                    context_tokens: 32768,
                    manifest_sha256: Some(f.selected.manifest_sha256),
                },
                selected_profile: f.selected.clone(),
                behavior_profile: f.behavior.clone(),
                runtime_manifest: config.runtime_manifest.clone(),
                inference_recipe: recipe.clone(),
                approved_capabilities: config.approved_capabilities.clone(),
                remaining_attempts: config.remaining_attempts,
                idle_poll_interval_ms: config.idle_poll_interval.as_millis().try_into().unwrap(),
                resources: NativeStartupResources {
                    memory: NativeStartupMemory::Selected {
                        root: memory_root,
                        scopes: vec![
                            NativeProjectScope {
                                source_project_id: f.chat.target.source_project_id(),
                                scope: memory_project,
                            },
                            NativeProjectScope {
                                source_project_id: None,
                                scope: "General".into(),
                            },
                        ],
                        short_references,
                        ranking: NativeStartupRanking::Disabled,
                    },
                    skills,
                    vector: None,
                    catalog_ranking: NativeStartupRanking::Disabled,
                    source_discovery: NativeStartupSources::Disabled,
                    communication: NativeStartupCommunication::Disabled,
                    session_policy: config.resources.session_policy,
                    thinking_preference: config.resources.thinking_policy.preference(),
                    thinking_shares: config.resources.thinking_policy.shares(),
                    desktop: NativeStartupDesktop::PendingProvider,
                },
                vault: NativeVaultSelection::OwnerPrivateFile {
                    platform_identity_sha256: Sha256Digest::hash(
                        f.app.as_os_str().as_encoded_bytes(),
                    ),
                    path: f.app.join("startup-owner-master-key"),
                },
            }],
        };
        configure(&mut startup);
        let startup_path = case.join("owner-chat-startup.json");
        let bytes = serde_json::to_vec_pretty(&startup).unwrap();
        let mut file = private_fs::create_file(&startup_path, false).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let pin = NativeSupportingEvidence {
            path: startup_path,
            sha256: Sha256Digest::hash(&bytes),
        };
        let ingress = load_native_chat_startup(&pin, &f.app, &f.chat.host_id).unwrap();
        let coordinator = ingress.coordinator.clone();
        assert!(coordinator.active().is_empty());
        assert!(
            !f.app
                .join("tool-runtime/chats")
                .join(f.chat.conversation_id.to_string())
                .join("core")
                .exists(),
            "loading startup creates no chat Core/goal/inference"
        );
        assert!(
            !f.app.join("startup-owner-master-key").exists(),
            "loading does not initialize vault secrets"
        );
        let service = service
            .with_chat_ingress(ingress)
            .unwrap()
            .with_chat_startup_identity(pin.sha256)
            .unwrap();
        let service=if comparisons {service.with_native_skill_comparisons().unwrap()}else{service};
        let service=if activations {service.with_native_agent_activations().unwrap()}else{service};
        let service=configure_service(service,&pin);
        let address = service.descriptor().address;
        let token = service.owner_token().to_owned();
        let thread = Some(thread::spawn(move || service.serve().unwrap()));
        Self {
            address,
            token,
            coordinator,
            thread,
        }
    }
    fn exit_join(&mut self) {
        if self.thread.is_none() {
            return;
        }
        let (code, body) = self.call("POST", "/api/native/exit", &json!({}));
        assert_eq!(code, 200, "{body}");
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
        assert!(self.coordinator.is_quiescent());
    }
    fn call(&self, method: &str, route: &str, body: &Value) -> (u16, Value) {
        let payload = if method == "GET" {
            vec![]
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let mut socket = TcpStream::connect(self.address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(300)))
            .unwrap();
        write!(socket,"{method} {route} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", self.address,self.token,payload.len()).unwrap();
        socket.write_all(&payload).unwrap();
        let mut raw = vec![];
        socket.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&raw[..split]).unwrap();
        let code = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, serde_json::from_slice(&raw[split + 4..]).unwrap())
    }
}
impl Drop for HttpWorkerService {
    fn drop(&mut self) {
        self.exit_join();
    }
}

#[path = "support/native_foreground_skill_comparisons.rs"]
mod skill_comparisons;

#[path = "support/native_foreground_goal_continuation.rs"]
mod goal_continuation;

#[path = "support/native_foreground_activation.rs"]
mod activation;

#[path = "support/native_foreground_access_reconfigure.rs"]
mod access_reconfigure;

#[path = "support/native_foreground_model_takeover.rs"]
mod model_takeover;

#[path = "support/native_scoped_helpers.rs"]
mod scoped_helpers;
#[path = "support/native_foreground_connector_qualification.rs"]
mod connector_qualification;
