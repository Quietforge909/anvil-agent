//! Explicit native attachment and exact packing/count client for one selected model.
//! The existing AttachedRuntime remains the sole inference implementation.
use crate::native_runtime_profile::NativeSelectedProfile;
use local_ai_core::{
    MessageId, ModelRequestDraft, Sha256Digest, tool_presentation::ToolPresentationSettings,
};
use local_ai_memory::ExactModelRequestTokenCounter;
use local_ai_model::{
    LlamaCppAdapterError, LlamaCppAttachedBinding, LlamaCppAttachedError, LlamaCppAttachedRuntime,
    LlamaCppExactTokenCache, LlamaCppProjectionRuntime, LlamaCppServerAdapter,
    LlamaCppServerProfile, LlamaCppTurnMetadata,
};
use local_ai_store::EvidenceStore;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
const MAX_PROFILE_BYTES: u64 = 16 * 1024 * 1024;
#[derive(Clone, Debug, Serialize)]
pub struct NativeModelStreamJournal {
    pub path: PathBuf,
    pub maximum_bytes: u64,
}
/// Every switch is an explicit caller selection. No environment lookup,
/// thinking/drafting/context override, model launch, or inferred default.
#[derive(Clone, Debug)]
pub struct NativeModelAdapterSettings {
    pub stable_platform_prefix: bool,
    pub historical_tool_recovery: bool,
    pub owner_tool_recovery: bool,
    pub exact_token_cache: Option<LlamaCppExactTokenCache>,
    pub image_evidence_root: Option<PathBuf>,
    pub diagnostic_prompt_cache: Option<bool>,
    pub stream_journal: Option<NativeModelStreamJournal>,
    pub projection: Option<LlamaCppProjectionRuntime>,
    pub turn: LlamaCppTurnMetadata,
}
pub struct NativeModelSessionRequest {
    pub profile: LlamaCppServerProfile,
    pub address: SocketAddr,
    pub binding: LlamaCppAttachedBinding,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub presentation: Arc<ToolPresentationSettings>,
    pub settings: NativeModelAdapterSettings,
    pub settings_source_sha256: Sha256Digest,
    pub cancellation: Arc<AtomicBool>,
}
#[derive(Debug, thiserror::Error)]
pub enum NativeModelSessionError {
    #[error("Native model configuration does not match the pinned owner selection")]
    Binding,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Attached(#[from] LlamaCppAttachedError),
    #[error(transparent)]
    Adapter(#[from] LlamaCppAdapterError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Presentation(#[from] local_ai_core::tool_presentation::ToolPresentationError),
    #[error("Exact token counter mutex was poisoned")]
    CounterPoisoned,
}
type Result<T> = std::result::Result<T, NativeModelSessionError>;
struct CounterState {
    adapter: Mutex<LlamaCppServerAdapter>,
    cancellation: Arc<AtomicBool>,
    presentation: Arc<ToolPresentationSettings>,
}
#[derive(Clone)]
pub struct NativeExactRequestTokenCounter {
    state: Arc<CounterState>,
}
impl ExactModelRequestTokenCounter for NativeExactRequestTokenCounter {
    type Error = NativeModelSessionError;
    fn count_request_tokens(&self, draft: &ModelRequestDraft) -> Result<u32> {
        let _scope = self.state.presentation.enter();
        let adapter = self
            .state
            .adapter
            .lock()
            .map_err(|_| NativeModelSessionError::CounterPoisoned)?;
        let cancellation = self.state.cancellation.clone();
        // Same provider-native count boundary used by the original resident counter.
        // Fresh request ID is transport bookkeeping, not an inference/model turn.
        Ok(
            adapter.count_input_tokens(&draft.clone().bind(MessageId::new()), &mut || {
                cancellation.load(Ordering::Acquire)
            })?,
        )
    }
}
pub struct NativeModelSession {
    runtime: LlamaCppAttachedRuntime,
    counter: NativeExactRequestTokenCounter,
    presentation: Arc<ToolPresentationSettings>,
    cancellation: Arc<AtomicBool>,
    configuration_evidence_sha256: Sha256Digest,
    exact_token_cache: Option<LlamaCppExactTokenCache>,
    turn: LlamaCppTurnMetadata,
}
impl NativeModelSession {
    pub fn attach(input: NativeModelSessionRequest, evidence: &EvidenceStore) -> Result<Self> {
        let model_bytes = retain_pin(&input.selected_profile, evidence)?;
        let behavior_bytes = retain_pin(&input.behavior_profile, evidence)?;
        let _ = model_bytes; // Raw selected profile retained; trusted typed profile is explicit.
        input.presentation.verify_source(&behavior_bytes)?;
        if input.presentation.identity().source_sha256 != input.behavior_profile.manifest_sha256
            || input.presentation.identity().id != input.behavior_profile.id
        {
            return Err(NativeModelSessionError::Binding);
        }
        let source = evidence.verify(input.settings_source_sha256)?;
        evidence.read_verified(
            input.settings_source_sha256,
            source.bytes,
            MAX_PROFILE_BYTES,
        )?;
        let _scope = input.presentation.enter();
        let profile_debug_sha256 = Sha256Digest::hash(format!("{:?}", input.profile).as_bytes());
        let original_profile = input.profile.clone();
        let mut runtime =
            LlamaCppAttachedRuntime::attach(input.profile, input.address, evidence, input.binding)?;
        if input.settings.stable_platform_prefix {
            runtime.enable_stable_platform_prefix();
        }
        if input.settings.historical_tool_recovery {
            runtime.enable_historical_tool_recovery();
        }
        if input.settings.owner_tool_recovery {
            runtime.enable_owner_tool_proposal_recovery();
        }
        if let Some(cache) = &input.settings.exact_token_cache {
            runtime.enable_exact_token_cache(cache.clone());
        }
        if let Some(root) = &input.settings.image_evidence_root {
            runtime.enable_image_input(root.clone())?;
        }
        runtime.set_diagnostic_prompt_cache(input.settings.diagnostic_prompt_cache);
        if let Some(stream) = &input.settings.stream_journal {
            runtime.enable_stream_journal(stream.path.clone(), stream.maximum_bytes)?;
        }
        if let Some(projection) = &input.settings.projection {
            runtime.bind_live_cache_projection(projection.clone())?;
        }
        runtime.bind_turn_metadata(input.settings.turn.clone())?;
        if runtime.profile() != &original_profile {
            return Err(NativeModelSessionError::Binding);
        }
        // This is deliberately a fork of the fully configured main runtime, never a
        // second constructor/default profile with a different endpoint or template.
        let adapter = runtime.fork_adapter(runtime.profile().clone())?;
        let counter = NativeExactRequestTokenCounter {
            state: Arc::new(CounterState {
                adapter: Mutex::new(adapter),
                cancellation: input.cancellation.clone(),
                presentation: input.presentation.clone(),
            }),
        };
        let receipt = json!({"schema":"local-ai.native-model-session.v1","selected_profile":input.selected_profile,"behavior_profile":input.behavior_profile,
   "presentation":input.presentation.identity(),"settings_source_sha256":input.settings_source_sha256,
   "actual_profile_debug_sha256":profile_debug_sha256,"actual_model_identity":runtime.profile().identity,
   "actual_context_size":runtime.profile().context_size,"attachment":runtime.binding(),"connector_address":runtime.connector_address(),
   "explicit_settings":settings_receipt(&input.settings),"owns_inference_process":false,"model_invoked":false,"exact_counter":"configured-main-fork/provider-native-input_tokens"});
        let configuration_evidence_sha256 =
            evidence.put_bytes(&serde_json::to_vec(&receipt)?)?.sha256;
        Ok(Self {
            runtime,
            counter,
            presentation: input.presentation,
            cancellation: input.cancellation,
            configuration_evidence_sha256,
            exact_token_cache: input.settings.exact_token_cache,
            turn: input.settings.turn,
        })
    }
    /// Keep accepted presentation on the same thread across canonical main,
    /// compaction/nested research and exact packing; no process-global mutation.
    pub fn with_runtime<O>(
        &mut self,
        operation: impl FnOnce(&mut LlamaCppAttachedRuntime, &NativeExactRequestTokenCounter) -> O,
    ) -> O {
        let _scope = self.presentation.enter();
        operation(&mut self.runtime, &self.counter)
    }
    pub fn counter(&self) -> NativeExactRequestTokenCounter {
        self.counter.clone()
    }
    pub fn cancellation(&self) -> Arc<AtomicBool> {
        self.cancellation.clone()
    }
    pub fn binding(&self) -> &LlamaCppAttachedBinding {
        self.runtime.binding()
    }
    pub(crate) fn observation_profile(&self)->&LlamaCppServerProfile {self.runtime.profile()}
    pub fn configuration_evidence_sha256(&self) -> Sha256Digest {
        self.configuration_evidence_sha256
    }
    /// A changed turn/slot must update the main and its existing Arc counter clones
    /// together. Call only at the canonical safe turn boundary.
    pub fn bind_turn_metadata(&mut self, turn: LlamaCppTurnMetadata) -> Result<()> {
        let _scope = self.presentation.enter();
        let mut adapter = self.runtime.fork_adapter(self.runtime.profile().clone())?;
        adapter.bind_turn_metadata(turn.clone())?;
        let mut counter = self
            .counter
            .state
            .adapter
            .lock()
            .map_err(|_| NativeModelSessionError::CounterPoisoned)?;
        self.runtime.bind_turn_metadata(turn.clone())?;
        if self.turn != turn {
            if let Some(cache) = &self.exact_token_cache {
                cache.clear();
            }
        }
        self.turn = turn;
        *counter = adapter;
        Ok(())
    }
}
fn settings_receipt(s: &NativeModelAdapterSettings) -> Value {
    json!({"stable_platform_prefix":s.stable_platform_prefix,"historical_tool_recovery":s.historical_tool_recovery,"owner_tool_recovery":s.owner_tool_recovery,
  "exact_token_cache":s.exact_token_cache.is_some(),"image_evidence_root":s.image_evidence_root,"diagnostic_prompt_cache":s.diagnostic_prompt_cache,
  "stream_journal":s.stream_journal,"projection":s.projection,"turn":s.turn})
}
fn retain_pin(pin: &NativeSelectedProfile, evidence: &EvidenceStore) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(&pin.manifest_path)?
        .take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PROFILE_BYTES || Sha256Digest::hash(&bytes) != pin.manifest_sha256 {
        return Err(NativeModelSessionError::Binding);
    }
    let receipt = evidence.put_bytes(&bytes)?;
    if receipt.sha256 != pin.manifest_sha256 {
        return Err(NativeModelSessionError::Binding);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{
        ContentPart, EgressPolicy, InferenceMode, Locality, ModelAdapter, ModelIdentity,
        ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters, SessionId,
        tool_presentation::SchemaMode,
    };
    use local_ai_model::{
        LlamaCppInitialMessage, LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat,
        LlamaCppReasoningSupport, LlamaCppToolChoice, LlamaCppTurnKind, LlamaCppTurnProtocol,
        LlamaCppWireProtocol, ToolSchemaLimits, UnixSseLimits,
    };
    use std::{
        collections::BTreeMap, io::Write, net::TcpListener, path::Path, thread, time::Duration,
    };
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

    fn draft() -> ModelRequestDraft {
        let r = request();
        ModelRequestDraft {
            session_id: r.session_id,
            messages: r.messages,
            tools: r.tools,
            historical_tool_names: r.historical_tool_names,
            tool_call_constraint: r.tool_call_constraint,
            output_constraint: r.output_constraint,
            reasoning_effort: r.reasoning_effort,
            max_reasoning_tokens: r.max_reasoning_tokens,
            sampling: r.sampling,
            summary_reserve_tokens: r.summary_reserve_tokens,
            max_output_tokens: r.max_output_tokens,
            context_budget_tokens: r.context_budget_tokens,
        }
    }
    fn headers_body(stream: &mut impl Read) -> (String, Value) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            stream.read_exact(&mut b).unwrap();
            head.push(b[0]);
            assert!(head.len() < 65536)
        }
        let head = String::from_utf8(head).unwrap();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!(length < 1024 * 1024);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        (head, serde_json::from_slice(&body).unwrap())
    }
    fn reply(stream: &mut impl Write, status: u16, value: Value) {
        let b = serde_json::to_vec(&value).unwrap();
        write!(stream,"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",b.len()).unwrap();
        stream.write_all(&b).unwrap();
    }
    fn accept(listener: &TcpListener) -> std::net::TcpStream {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
    }
    fn input(root: &Path, store: &EvidenceStore, address: SocketAddr) -> NativeModelSessionRequest {
        let model = root.join("model-profile.json");
        std::fs::write(&model,br#"{"id":"fixture-model","scope":"Synthetic transport fixture; no model/GPU invocation"}"#).unwrap();
        let behavior = root.join("behavior-profile.json");
        let raw = include_bytes!("../../../config/prompt-cache/stable-history-v1.json");
        std::fs::write(&behavior, raw).unwrap();
        let presentation = Arc::new(
            ToolPresentationSettings::from_behavior_manifest(raw, SchemaMode::Requested).unwrap(),
        );
        let p = profile(root);
        let b = binding(&p, store);
        let source = store
            .put_bytes(
                br#"{"scope":"Synthetic explicit adapter settings source; no actual model/GPU"}"#,
            )
            .unwrap();
        NativeModelSessionRequest {
            profile: p,
            address,
            binding: b,
            selected_profile: NativeSelectedProfile {
                id: "fixture-model".into(),
                manifest_path: model,
                manifest_sha256: Sha256Digest::hash(
                    &std::fs::read(root.join("model-profile.json")).unwrap(),
                ),
            },
            behavior_profile: NativeSelectedProfile {
                id: presentation.identity().id.clone(),
                manifest_path: behavior,
                manifest_sha256: Sha256Digest::hash(raw),
            },
            presentation,
            settings: NativeModelAdapterSettings {
                stable_platform_prefix: true,
                historical_tool_recovery: true,
                owner_tool_recovery: true,
                exact_token_cache: Some(LlamaCppExactTokenCache::default()),
                image_evidence_root: None,
                diagnostic_prompt_cache: Some(true),
                stream_journal: Some(NativeModelStreamJournal {
                    path: root.join("stream").join("model-stream.jsonl"),
                    maximum_bytes: 1024 * 1024,
                }),
                projection: None,
                turn: LlamaCppTurnMetadata {
                    kind: LlamaCppTurnKind::Ordinary,
                    initial_message: LlamaCppInitialMessage::Chat,
                    protocol: LlamaCppTurnProtocol::NativeHeldContext,
                    llama_cpp_slot: None,
                },
            },
            settings_source_sha256: source.sha256,
            cancellation: Arc::new(AtomicBool::new(false)),
        }
    }
    fn retained(evidence: &EvidenceStore, sha: Sha256Digest) -> Value {
        let r = evidence.verify(sha).unwrap();
        serde_json::from_slice(&evidence.read_verified(sha, r.bytes, 1024 * 1024).unwrap()).unwrap()
    }
    #[test]
    fn exact_counter_clones_and_main_share_the_actual_connector_profile_and_cache() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            let (head, body) = headers_body(&mut stream);
            assert!(head.starts_with("POST /v1/chat/completions/input_tokens "));
            reply(&mut stream, 200, json!({"input_tokens":73}));
            (listener, head, body)
        });
        let request = input(temp.path(), &store, address);
        let original = request.profile.clone();
        let mut session = NativeModelSession::attach(request, &store).unwrap();
        let a = session.counter();
        let b = a.clone();
        let d = draft();
        assert_eq!(a.count_request_tokens(&d).unwrap(), 73);
        assert_eq!(b.count_request_tokens(&d).unwrap(), 73);
        session.with_runtime(|main, _| {
            assert_eq!(main.profile(), &original);
            let counted = main
                .preflight(&d.clone().bind(MessageId::new()), &mut || false)
                .unwrap()
                .unwrap();
            assert_eq!(counted.input_tokens, 73);
        });
        let (listener, _, body) = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(body["model"], "fixture-model");
        let receipt = retained(&store, session.configuration_evidence_sha256());
        assert_eq!(receipt["actual_context_size"], 4096);
        assert_eq!(receipt["explicit_settings"]["stable_platform_prefix"], true);
        assert_eq!(
            receipt["explicit_settings"]["historical_tool_recovery"],
            true
        );
        assert_eq!(receipt["explicit_settings"]["owner_tool_recovery"], true);
        assert_eq!(receipt["owns_inference_process"], false);
    }
    #[test]
    fn shared_cancellation_never_estimates_or_poison_blocks_successor_count() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let request = input(temp.path(), &store, address);
        let cancel = request.cancellation.clone();
        let session = NativeModelSession::attach(request, &store).unwrap();
        cancel.store(true, Ordering::Release);
        assert!(session.counter().count_request_tokens(&draft()).is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        cancel.store(false, Ordering::Release);
        listener.set_nonblocking(false).unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            let observed = headers_body(&mut stream);
            reply(&mut stream, 200, json!({"input_tokens":91}));
            observed
        });
        assert_eq!(
            session.counter().count_request_tokens(&draft()).unwrap(),
            91
        );
        server.join().unwrap();
    }
    #[test]
    fn malformed_provider_count_is_an_error_and_never_cached_as_a_guess() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for value in [json!({"input_tokens":0}), json!({"input_tokens":107})] {
                let mut stream = accept(&listener);
                headers_body(&mut stream);
                reply(&mut stream, 200, value);
            }
        });
        let session =
            NativeModelSession::attach(input(temp.path(), &store, address), &store).unwrap();
        let counter = session.counter();
        let d = draft();
        assert!(counter.count_request_tokens(&d).is_err());
        assert_eq!(counter.count_request_tokens(&d).unwrap(), 107);
        server.join().unwrap();
    }
    #[test]
    fn changed_source_pins_or_attachment_identity_fail_before_any_network() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let mut bad = input(temp.path(), &store, address);
        bad.binding.context_size += 1;
        assert!(NativeModelSession::attach(bad, &store).is_err());
        let bad = input(temp.path(), &store, address);
        std::fs::write(&bad.selected_profile.manifest_path, b"changed").unwrap();
        assert!(matches!(
            NativeModelSession::attach(bad, &store),
            Err(NativeModelSessionError::Binding)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn turn_rebinding_updates_existing_counter_clones_without_changing_context_or_profile() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut session =
            NativeModelSession::attach(input(temp.path(), &store, address), &store).unwrap();
        let clone = session.counter();
        let turn = LlamaCppTurnMetadata {
            kind: LlamaCppTurnKind::DurableOwner,
            initial_message: LlamaCppInitialMessage::Chat,
            protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
            llama_cpp_slot: Some(2),
        };
        session.bind_turn_metadata(turn.clone()).unwrap();
        assert_eq!(
            clone.state.adapter.lock().unwrap().turn_metadata_binding(),
            Some(&turn)
        );
        session.with_runtime(|runtime, _| {
            assert_eq!(runtime.profile().context_size, 4096);
            let fork = runtime.fork_adapter(runtime.profile().clone()).unwrap();
            assert_eq!(fork.turn_metadata_binding(), Some(&turn));
        });
    }
    #[test]
    #[ignore = "requires actual pinned LOCAL_AI_TEST_PROJECTION_PYTHON; no model/GPU"]
    fn actual_projection_vision_stream_and_slot_settings_reach_main_and_exact_counter() {
        use base64::Engine;
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut request = input(temp.path(), &store, address);
        request.profile.identity.multimodal_enabled = true;
        request.profile.wire_protocol = LlamaCppWireProtocol::LlamaCppOpenAiV1;
        // Actual accepted template projections are explicit profile settings.
        // Without the suffix, the pinned Python intentionally passes through.
        request.profile.chat_template_boolean_options.insert("platform_history_before_fresh_state".into(),true);
        request.profile.chat_template_boolean_options.insert("platform_tools_before_fresh_state".into(),true);
        request.binding = binding(&request.profile, &store);
        request.settings.image_evidence_root = Some(store.root().to_path_buf());
        request.settings.turn.protocol = LlamaCppTurnProtocol::LlamaCppOpenAiV1;
        request.settings.turn.llama_cpp_slot = Some(3);
        let cache_root = temp.path().join("projection");
        local_ai_host::private_fs::create_directory(&cache_root).unwrap();
        let journal = request
            .settings
            .stream_journal
            .as_ref()
            .unwrap()
            .path
            .clone();
        // Stream creation occurs in the real adapter before projection validation.
        std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
        File::create(&journal).unwrap();
        local_ai_host::private_fs::restrict(&journal).unwrap();
        let python = std::fs::canonicalize(
            std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON")
                .expect("actual explicit interpreter"),
        )
        .unwrap();
        let projection = LlamaCppProjectionRuntime {
            version: 1,
            conversation_id: local_ai_core::ConversationId::new(),
            python_sha256: Sha256Digest::hash(&std::fs::read(&python).unwrap()),
            python_executable: python,
            state_root: cache_root.canonicalize().unwrap(),
            model_stream_journal: journal.canonicalize().unwrap(),
            timeout_ms: 10000,
            maximum_input_bytes: 1024 * 1024,
            maximum_output_bytes: 1024 * 1024,
        };
        request.settings.projection = Some(projection.clone());
        let image=base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6qXkAAAAASUVORK5CYII=").unwrap();
        let image = store.put_bytes(&image).unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            let (_, body) = headers_body(&mut stream);
            reply(&mut stream, 200, json!({"input_tokens":211}));
            body
        });
        let mut session = NativeModelSession::attach(request, &store).unwrap();
        let counter = session.counter();
        assert_eq!(
            counter
                .state
                .adapter
                .lock()
                .unwrap()
                .live_cache_projection_binding()
                .unwrap()
                .configuration_sha256()
                .unwrap(),
            projection.configuration_sha256().unwrap()
        );
        let mut d = draft();
        d.messages[0].content=vec![ContentPart::Text("Contract\n[CONTROLLER_CONTEXT_V1]\n[]\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]".into())];
        d.messages[1].content.push(ContentPart::Image {
            evidence_sha256: image.sha256,
            media_type: "image/png".into(),
        });
        assert_eq!(counter.count_request_tokens(&d).unwrap(), 211);
        let body = server.join().unwrap();
        assert!(body.to_string().contains("data:image/png;base64,"));
        assert_eq!(body["id_slot"], 3);
        assert!(
            projection
                .state_root
                .join("prompt-layout-ledger.json")
                .is_file()
        );
        assert!(projection.state_root.join("projection-evidence").join("sha256").is_dir());
        session.with_runtime(|runtime, _| {
            assert!(runtime.profile().identity.multimodal_enabled);
            let fork = runtime.fork_adapter(runtime.profile().clone()).unwrap();
            assert_eq!(
                fork.live_cache_projection_binding()
                    .unwrap()
                    .configuration_sha256()
                    .unwrap(),
                projection.configuration_sha256().unwrap()
            );
            assert_eq!(
                fork.turn_metadata_binding().unwrap().llama_cpp_slot,
                Some(3)
            );
        });
    }
    #[test]
    fn configured_fork_preserves_private_connector_auth_without_putting_credentials_in_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let auth = temp.path().join("private-auth");
        local_ai_host::private_fs::create_directory(&auth).unwrap();
        let token = auth.join("bearer.txt");
        std::fs::write(&token, b"synthetic-fixture-token\n").unwrap();
        local_ai_host::private_fs::restrict(&token).unwrap();
        let mut input = input(temp.path(), &store, address);
        input.profile.bearer_token_file = Some(token.canonicalize().unwrap());
        let server = thread::spawn(move || {
            let mut stream = accept(&listener);
            let (headers, body) = headers_body(&mut stream);
            assert!(headers.contains("Authorization: Bearer synthetic-fixture-token\r\n"));
            assert!(!body.to_string().contains("synthetic-fixture-token"));
            reply(&mut stream, 200, json!({"input_tokens":87}));
        });
        let session = NativeModelSession::attach(input, &store).unwrap();
        assert_eq!(
            session.counter().count_request_tokens(&draft()).unwrap(),
            87
        );
        server.join().unwrap();
        assert!(
            !retained(&store, session.configuration_evidence_sha256())
                .to_string()
                .contains("synthetic-fixture-token")
        );
    }
}
