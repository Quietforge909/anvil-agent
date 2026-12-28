//! Private presentation pointer to already retained genuine model configuration.
use super::*;
use local_ai_host::filesystem::{Root, file_state};
use local_ai_model::{LlamaCppLiveObservation, LlamaCppServerProfile};
use std::io::{Read, Seek, SeekFrom, Write};
const POINTER: &str = "native-live-model.json";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeLiveBinding {
    version: u16,
    pub scope: ActivityScope,
    pub configuration_sha256: Sha256Digest,
    pub profile: LlamaCppServerProfile,
    pub journal: PathBuf,
    pub registered_ms: i64,
    epoch: uuid::Uuid,
    journal_identity: (u64, u64),
    journal_start_offset: u64,
}
impl NativeLiveBinding {
    pub(crate) fn identity(&self) -> Result<Sha256Digest> {
        Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))
    }
}
impl NativeActivityStore {
    pub(crate) fn observe_model_binding(
        &self,
        sha: Sha256Digest,
        profile: &LlamaCppServerProfile,
    ) -> Option<Sha256Digest> {
        let result = (|| -> Result<Sha256Digest> {
            let config = self.read_json(sha)?;
            let journal: PathBuf = serde_json::from_value(
                config["explicit_settings"]["stream_journal"]["path"].clone(),
            )?;
            let journal_root = Root::open(journal.parent().ok_or("Missing journal root")?)?;
            let (_file, stamp) = journal_root.open_read("model-stream.jsonl")?;
            if stamp.links != 1 || stamp.size < 0 {
                return Err("Journal attachment custody changed".into());
            }
            let binding = NativeLiveBinding {
                version: 1,
                scope: self.scope.clone(),
                configuration_sha256: sha,
                profile: profile.clone(),
                journal,
                registered_ms: observed_now_ms(),
                epoch: uuid::Uuid::now_v7(),
                journal_identity: (stamp.device, stamp.inode),
                journal_start_offset: stamp.size as u64,
            };
            self.verify_model_binding(&binding)?;
            let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
            local_ai_host::private_fs::restrict(temp.path())?;
            temp.write_all(&serde_json::to_vec(&binding)?)?;
            temp.as_file().sync_all()?;
            temp.persist(self.root.join(POINTER)).map_err(|e| e.error)?;
            binding.identity()
        })();
        match result {
            Ok(identity) => Some(identity),
            Err(error) => {
                self.note_error(format!("Model presentation binding unavailable: {error}"));
                None
            }
        }
    }
    fn verify_model_binding(&self, b: &NativeLiveBinding) -> Result<()> {
        if b.version != 1 || b.scope != self.scope || b.registered_ms < 0 {
            return Err("Model observation scope changed".into());
        }
        let config = self.read_json(b.configuration_sha256)?;
        if config["schema"] != "local-ai.native-model-session.v1"
            || config["actual_model_identity"] != serde_json::to_value(&b.profile.identity)?
            || config["actual_context_size"] != b.profile.context_size
            || config["actual_profile_debug_sha256"]
                != serde_json::to_value(Sha256Digest::hash(format!("{:?}", b.profile).as_bytes()))?
        {
            return Err("Actual model configuration binding changed".into());
        }
        let source: Sha256Digest =
            serde_json::from_value(config["settings_source_sha256"].clone())?;
        let prep = self.read_json(source)?;
        if prep["schema"] != "local-ai.native-inference-preparation.v1"
            || prep["execution_host_id"] != b.scope.host_id
            || prep["agent_id"] != b.scope.agent_id
            || prep["conversation_id"] != serde_json::to_value(b.scope.conversation_id)?
            || prep["actual_context_tokens"] != b.profile.context_size
            || prep["selected_profile"] != config["selected_profile"]
            || prep["behavior_profile"] != config["behavior_profile"]
        {
            return Err("Model source preparation scope changed".into());
        }
        for path in [
            &config["explicit_settings"]["stream_journal"]["path"],
            &config["explicit_settings"]["projection"]["model_stream_journal"],
            &prep["derived_stream_journal"],
            &prep["derived_projection"]["model_stream_journal"],
        ] {
            if serde_json::from_value::<PathBuf>(path.clone())? != b.journal {
                return Err("Model journal sources differ".into());
            }
        }
        if b.journal != self.root.join("native-model").join("model-stream.jsonl") {
            return Err("Model journal is outside its retained chat".into());
        }
        if !local_ai_host::private_fs::is_owner_private(&b.journal)? {
            return Err("Model journal is not private".into());
        }
        Ok(())
    }
    pub(crate) fn model_observation_binding(&self) -> Result<Option<NativeLiveBinding>> {
        let root = Root::open(&self.root)?;
        if !self.root.join(POINTER).try_exists()? {
            return Ok(None);
        }
        let (mut file, before) = root.open_read(POINTER)?;
        if before.links != 1
            || before.size < 0
            || before.size > 128 * 1024
            || !local_ai_host::private_fs::is_owner_private(&self.root.join(POINTER))?
        {
            return Err("Model presentation pointer custody changed".into());
        }
        let mut bytes = Vec::new();
        (&mut file).take(128 * 1024 + 1).read_to_end(&mut bytes)?;
        if file_state(&file)? != before {
            return Err("Model presentation pointer changed while reading".into());
        }
        let b: NativeLiveBinding = serde_json::from_slice(&bytes)?;
        self.verify_model_binding(&b)?;
        Ok(Some(b))
    }
    pub(crate) fn last_saved_compaction(&self) -> Result<Value> {
        let db = self.connect()?;
        let indexed:Option<i64>=db.query_row("SELECT 1 FROM sqlite_master WHERE type='index' AND name='saved_compaction_activity'",[],|r|r.get(0)).optional()?;
        if indexed.is_none() {
            return Err(
                "Legacy compaction observation requires its existing writer migration".into(),
            );
        }
        let mut query=db.prepare("SELECT record FROM activity INDEXED BY saved_compaction_activity WHERE json_extract(record,'$.kind')='compaction' ORDER BY ordinal DESC LIMIT 32")?;
        let rows = query
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let bounded = rows.len() == 32;
        for raw in rows {
            let record: Record = serde_json::from_str(&raw)?;
            let (_, _, value, sha) = self.source(&record)?;
            if value["outcome"]["version"].as_u64().is_some() {
                return Ok(
                    json!({"version":value["outcome"]["version"],"source_sha256":sha,"observed_at_ms":value["observed_at_ms"],"ordinal":record.ordinal}),
                );
            }
        }
        if bounded {
            return Err("Saved compaction is outside the bounded current observation".into());
        }
        Ok(Value::Null)
    }
    pub(crate) fn model_selected_profile(&self, b: &NativeLiveBinding) -> Result<Value> {
        Ok(self.read_json(b.configuration_sha256)?["selected_profile"].clone())
    }
}
pub(crate) struct NativeLiveCursor {
    identity: (u64, u64),
    offset: u64,
    pending: Vec<u8>,
    discarding_row: bool,
    binding: Sha256Digest,
    observer: LlamaCppLiveObservation,
    request: Option<String>,
    started: Option<i64>,
    observed: Option<i64>,
    sequence: u64,
    ended: bool,
    error: Option<String>,
    last: Value,
    pub touched: std::time::Instant,
}
impl NativeLiveCursor {
    pub fn new(b: &NativeLiveBinding) -> Result<Self> {
        Ok(Self {
            identity: b.journal_identity,
            offset: b.journal_start_offset,
            pending: Vec::new(),
            discarding_row: false,
            binding: Sha256Digest::hash(&serde_json::to_vec(b)?),
            observer: LlamaCppLiveObservation::new(&b.profile),
            request: None,
            started: None,
            observed: None,
            sequence: 0,
            ended: false,
            error: None,
            last: Value::Null,
            touched: std::time::Instant::now(),
        })
    }
    pub fn poll(&mut self, b: &NativeLiveBinding) -> Result<Value> {
        let root = Root::open(b.journal.parent().ok_or("Missing journal parent")?)?;
        let (mut file, before) = root.open_read("model-stream.jsonl")?;
        if before.links != 1 || before.size < 0 {
            return Err("Journal custody changed".into());
        }
        let id = (before.device, before.inode);
        let hash = Sha256Digest::hash(&serde_json::to_vec(b)?);
        if self.identity != id || (before.size as u64) < self.offset || self.binding != hash {
            let last = if self.binding == hash {
                self.last.clone()
            } else {
                Value::Null
            };
            let same_binding = self.binding == hash;
            *self = Self::new(b)?;
            self.identity = id;
            // Preserve the exact attach cutoff on its recorded file. Actual
            // rotation/truncation starts at zero, separately from reattachment.
            if same_binding || id != b.journal_identity || (before.size as u64) < b.journal_start_offset {
                self.offset = 0;
            }
            self.last = last;
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut fresh = Vec::new();
        (&mut file).take(2 * 1024 * 1024).read_to_end(&mut fresh)?;
        self.offset += fresh.len() as u64;
        if self.discarding_row {
            if let Some(end) = fresh.iter().position(|v| *v == b'\n') {
                fresh.drain(..=end);
                self.discarding_row = false;
            } else {
                fresh.clear();
            }
        }
        self.pending.extend(fresh);
        let mut consumed = 0;
        while let Some(end) = self.pending[consumed..].iter().position(|v| *v == b'\n') {
            let end = consumed + end;
            if end - consumed > 2 * 1024 * 1024 {
                self.error = Some("Oversized model observation row withheld".into());
                consumed = end + 1;
                continue;
            }
            let line = self.pending[consumed..end].to_vec();
            consumed = end + 1;
            if self.consume(b, &line).is_err() {
                self.error = Some("Invalid or foreign model observation row withheld".into());
            }
        }
        self.pending.drain(..consumed);
        if self.pending.len() > 2 * 1024 * 1024 {
            self.error = Some("Oversized incomplete model observation row withheld".into());
            self.pending.clear();
            self.discarding_row = true;
        }
        let after = file_state(&file)?;
        if after.device != before.device
            || after.inode != before.inode
            || after.links != 1
            || after.size < self.offset as i64
        {
            return Err("Journal changed while reading".into());
        }
        self.touched = std::time::Instant::now();
        let state = self.observer.snapshot();
        Ok(
            json!({"request_id":self.request,"started_ms":self.started,"observed_ms":self.observed,"ended":self.ended,"state":state,"last":self.last,"error":self.error,"caught_up":self.offset>=after.size as u64,"generation":format!("{}:{}:{}",self.binding,self.identity.0,self.identity.1)}),
        )
    }
    fn consume(&mut self, b: &NativeLiveBinding, line: &[u8]) -> Result<()> {
        let row: Value = serde_json::from_slice(line)?;
        if row["version"] != 1 {
            return Err("Unknown model observation journal".into());
        }
        let at = row["observed_at_ms"]
            .as_i64()
            .ok_or("Journal timestamp missing")?;
        // Exact attach byte cutoff owns currentness; wall-clock corrections
        // never authorize or suppress a model event.
        let request = row["request_id"]
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or("Journal request identity missing")?;
        let sequence = row["sequence"].as_u64().ok_or("Journal sequence missing")?;
        if sequence <= self.sequence {
            return Err("Journal sequence regressed within generation".into());
        }
        self.sequence = sequence;
        match row["kind"].as_str() {
            Some("turn_start") => {
                self.observer = LlamaCppLiveObservation::new(&b.profile);
                self.request = Some(request.into());
                self.started = Some(at);
                self.observed = Some(at);
                self.ended = false;
                self.error = None;
            }
            Some("sse_data") => {
                if self.request.as_deref() != Some(request) || self.ended {
                    return Err("SSE observation belongs to another request".into());
                }
                if self.error.is_none() {
                    if self
                        .observer
                        .consume_event(row["data"].as_str().ok_or("SSE data missing")?)
                        .is_err()
                    {
                        self.error =
                            Some("Native stream observation could not be validated".into());
                    }
                }
                self.observed = Some(at);
            }
            Some("turn_end" | "turn_error") => {
                if self.request.as_deref() != Some(request) {
                    return Err("End observation belongs to another request".into());
                }
                self.ended = true;
                self.observed = Some(at);
                if row["kind"] == "turn_error" {
                    self.error = Some("Model transport ended with an error".into());
                }
                let state = self.observer.snapshot();
                if row["kind"] == "turn_end"
                    && self.error.is_none()
                    && state["finished"] == true
                    && state["usage_consistent"] == true
                {
                    self.last = state["counters"].clone();
                    self.last["request_id"] = json!(request);
                    self.last["configuration_sha256"] = json!(b.configuration_sha256);
                    self.last["observed_at_ms"] = json!(at);
                    self.last["journal_identity"] = json!([self.identity.0, self.identity.1]);
                }
            }
            Some("request_wire") => {}
            _ => {}
        }
        Ok(())
    }
}

// JSON presentation only: preserve generated file text while withholding values
// under the same sensitive-key policy as receipts, including unfinished strings.
pub(crate) fn safe_live_arguments(text: &str) -> String {
    struct Frame {
        object: bool,
        key: Option<String>,
        expect_key: bool,
        sensitive: bool,
    }
    fn sensitive(stack: &[Frame]) -> bool {
        stack.last().is_some_and(|f| {
            f.sensitive || f.key.as_ref().is_some_and(|k| sensitive_argument_key(k))
        })
    }
    let mut stack = Vec::<Frame>::new();
    let mut output = String::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'{' | b'[' => {
                let object = bytes[at] == b'{';
                let inherited = sensitive(&stack);
                stack.push(Frame {
                    object,
                    key: None,
                    expect_key: object,
                    sensitive: inherited,
                });
                output.push(bytes[at] as char);
                at += 1;
            }
            b'}' | b']' => {
                stack.pop();
                output.push(bytes[at] as char);
                at += 1;
            }
            b',' => {
                if let Some(f) = stack.last_mut() {
                    f.key = None;
                    f.expect_key = f.object;
                }
                output.push(',');
                at += 1;
            }
            b':' | b' ' | b'\n' | b'\r' | b'\t' => {
                output.push(bytes[at] as char);
                at += 1;
            }
            b'"' => {
                let start = at;
                at += 1;
                let mut escaped = false;
                let mut closed = false;
                while at < bytes.len() {
                    let ch = bytes[at];
                    at += 1;
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == b'"' {
                        closed = true;
                        break;
                    }
                }
                let raw = &text[start..at];
                let is_key = stack.last().is_some_and(|f| f.object && f.expect_key);
                let decoded = if closed {
                    serde_json::from_str::<String>(raw).ok()
                } else {
                    let mut end = raw.len();
                    let mut value = None;
                    for _ in 0..8 {
                        if raw.is_char_boundary(end) {
                            if let Ok(parsed) =
                                serde_json::from_str::<String>(&(raw[..end].to_owned() + "\""))
                            {
                                value = Some(parsed);
                                break;
                            }
                        }
                        if end == 0 {
                            break;
                        }
                        end -= 1;
                    }
                    value
                };
                if is_key {
                    if let Some(key) = decoded {
                        let mut rendered =
                            serde_json::to_string(&redacted_text(&key)).unwrap_or_default();
                        if !closed {
                            rendered.pop();
                        }
                        output.push_str(&rendered);
                        if let Some(f) = stack.last_mut() {
                            f.key = Some(key);
                            f.expect_key = false;
                        }
                    } else {
                        output.push_str("[incomplete key withheld]");
                        break;
                    }
                } else if sensitive(&stack) {
                    output.push_str("\"[redacted]\"");
                } else if let Some(value) = decoded {
                    let clean = redacted_text(&value);
                    let mut rendered = serde_json::to_string(&clean).unwrap_or_default();
                    if !closed {
                        rendered.pop();
                    }
                    output.push_str(&rendered);
                } else {
                    output.push_str("\"[incomplete value withheld]\"");
                }
            }
            _ => {
                let start = at;
                while at < bytes.len()
                    && !matches!(bytes[at], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
                {
                    at += 1;
                }
                let token = &text[start..at];
                if sensitive(&stack) {
                    output.push_str("\"[redacted]\"");
                } else if serde_json::from_str::<Value>(token)
                    .is_ok_and(|v| v.is_number() || v.is_boolean() || v.is_null())
                {
                    output.push_str(token);
                } else {
                    output.push_str("[incomplete value withheld]");
                }
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_model::{
        LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat, LlamaCppReasoningSupport,
        LlamaCppToolChoice, LlamaCppWireProtocol, ToolSchemaLimits, UnixSseLimits,
    };
    fn profile() -> LlamaCppServerProfile {
        use local_ai_core::{EgressPolicy, InferenceMode, Locality, ModelIdentity};
        LlamaCppServerProfile {
            wire_protocol: LlamaCppWireProtocol::LlamaCpp,
            bearer_token_file: None,
            identity: ModelIdentity {
                model: "fixture/model".into(),
                model_revision: "fixture".into(),
                artifact_sha256: Sha256Digest::hash(b"fixture"),
                quantization: "Q4".into(),
                runtime: "llama.cpp".into(),
                runtime_revision: "fixture".into(),
                hardware_profile: "CPU-component".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            socket_path: std::env::temp_dir().join("fixture.sock"),
            model_alias: "fixture".into(),
            expected_system_fingerprint: "fixture-fingerprint".into(),
            context_size: 65536,
            request_timeout: Duration::from_secs(10),
            control_timeout: Duration::from_secs(10),
            cancellation_settle_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(10),
            transport_limits: UnixSseLimits::default(),
            tool_schema_limits: ToolSchemaLimits::default(),
            max_output_bytes: 65536,
            max_reasoning_bytes: 65536,
            max_tool_calls: 8,
            tools_enabled: true,
            tool_choice: LlamaCppToolChoice::Auto,
            parallel_tool_calls: false,
            reasoning_support: LlamaCppReasoningSupport::LowMediumAndXHigh,
            reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
            reasoning_format: LlamaCppReasoningFormat::Deepseek,
            chat_template_boolean_options: BTreeMap::new(),
        }
    }

    fn fixture() -> (
        tempfile::TempDir,
        NativeActivityStore,
        EvidenceStore,
        LlamaCppServerProfile,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("chat");
        local_ai_host::private_fs::create_directory(&root).unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let scope = ActivityScope {
            host_id: "component-host".into(),
            agent_id: "D1".into(),
            conversation_id: ConversationId::new(),
            session_id: SessionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let store = NativeActivityStore::open(&root, scope, &evidence).unwrap();
        let native = root.join("native-model");
        local_ai_host::private_fs::create_directory(&native).unwrap();
        local_ai_host::private_fs::create_file(&native.join("model-stream.jsonl"), false).unwrap();
        (temp, store, evidence, profile())
    }
    fn chain(
        store: &NativeActivityStore,
        evidence: &EvidenceStore,
        profile: &LlamaCppServerProfile,
        conversation: ConversationId,
    ) -> Sha256Digest {
        let journal = store.root.join("native-model/model-stream.jsonl");
        let projection = json!({"model_stream_journal":journal});
        let selected = json!({"id":"fixture","manifest_sha256":Sha256Digest::hash(b"fixture"),"manifest_path":"component-only"});
        let prep = json!({"schema":"local-ai.native-inference-preparation.v1","execution_host_id":store.scope.host_id,"agent_id":store.scope.agent_id,"conversation_id":conversation,"actual_context_tokens":profile.context_size,"selected_profile":selected,"behavior_profile":selected,"derived_stream_journal":journal,"derived_projection":projection});
        let prep = evidence
            .put_bytes(&serde_json::to_vec(&prep).unwrap())
            .unwrap();
        let config = json!({"schema":"local-ai.native-model-session.v1","settings_source_sha256":prep.sha256,"actual_model_identity":profile.identity,"actual_context_size":profile.context_size,"actual_profile_debug_sha256":Sha256Digest::hash(format!("{:?}",profile).as_bytes()),"selected_profile":selected,"behavior_profile":selected,"explicit_settings":{"stream_journal":{"path":journal},"projection":projection}});
        evidence
            .put_bytes(&serde_json::to_vec(&config).unwrap())
            .unwrap()
            .sha256
    }
    #[test]
    fn model_observation_pointer_requires_exact_retained_receipt_chain_and_scope() {
        let (_temp, store, evidence, profile) = fixture();
        assert!(store.model_observation_binding().unwrap().is_none());
        let wrong = chain(&store, &evidence, &profile, ConversationId::new());
        store.observe_model_binding(wrong, &profile);
        assert!(store.model_observation_binding().unwrap().is_none());
        let correct = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(correct, &profile);
        let binding = store.model_observation_binding().unwrap().unwrap();
        assert_eq!(binding.configuration_sha256, correct);
        let mut foreign = binding.clone();
        foreign.scope.conversation_id = ConversationId::new();
        assert!(store.verify_model_binding(&foreign).is_err());
        let mut foreign = binding.clone();
        foreign.profile.context_size -= 1;
        assert!(store.verify_model_binding(&foreign).is_err());
        std::fs::write(store.evidence.object_path(correct), b"tampered").unwrap();
        assert!(store.model_observation_binding().is_err());
    }
    #[test]
    fn cursor_is_incremental_tolerates_partial_utf8_row_and_rejects_foreign_request() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let binding = store.model_observation_binding().unwrap().unwrap();
        let mut cursor = NativeLiveCursor::new(&binding).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&binding.journal)
            .unwrap();
        let row = |kind: &str, request: &str, sequence: u64, data: Option<String>| {
            json!({"version":1,"kind":kind,"request_id":request,"sequence":sequence,"observed_at_ms":binding.registered_ms,"data":data}).to_string()+"\n"
        };
        file.write_all(row("turn_start", "request", 1, None).as_bytes())
            .unwrap();
        let event=json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"delta":{"content":"actual UTF8 café"}}]}).to_string();
        let line = row("sse_data", "request", 2, Some(event));
        let split = line.as_bytes().iter().position(|b| *b == 0xc3).unwrap() + 1;
        file.write_all(&line.as_bytes()[..split]).unwrap();
        let first = cursor.poll(&binding).unwrap();
        assert_eq!(first["state"]["content"], "");
        let offset = cursor.offset;
        file.write_all(&line.as_bytes()[split..]).unwrap();
        let next = cursor.poll(&binding).unwrap();
        assert_eq!(next["state"]["content"], "actual UTF8 café");
        assert!(cursor.offset > offset);
        let stable = cursor.offset;
        cursor.poll(&binding).unwrap();
        assert_eq!(cursor.offset, stable);
        file.write_all(row("sse_data", "foreign", 3, Some("{}".into())).as_bytes())
            .unwrap();
        assert!(!cursor.poll(&binding).unwrap()["error"].is_null());
    }
    #[test]
    fn journal_rotation_keeps_last_measured_counters_for_same_configuration_only() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let binding = store.model_observation_binding().unwrap().unwrap();
        let mut cursor = NativeLiveCursor::new(&binding).unwrap();
        let row = |kind: &str, request: &str, sequence: u64, data: Option<String>| {
            json!({"version":1,"kind":kind,"request_id":request,"sequence":sequence,"observed_at_ms":binding.registered_ms,"data":data}).to_string()+"\n"
        };
        let end=json!({"id":"completion","model":profile.model_alias,"system_fingerprint":profile.expected_system_fingerprint,"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"timings":{"cache_n":800,"prompt_n":200,"predicted_n":50,"prompt_ms":100.0,"predicted_ms":1000.0}}).to_string();
        let text = row("turn_start", "first", 1, None)
            + &row("sse_data", "first", 2, Some(end))
            + &row("turn_end", "first", 3, None);
        std::fs::write(&binding.journal, text).unwrap();
        let frame = cursor.poll(&binding).unwrap();
        assert_eq!(frame["last"]["input"], 1000);
        std::fs::write(&binding.journal, row("turn_start", "next", 1, None)).unwrap();
        let frame = cursor.poll(&binding).unwrap();
        assert_eq!(frame["request_id"], "next");
        assert_eq!(frame["last"]["input"], 1000);
        assert_eq!(frame["last"]["request_id"], "first");
        let mut changed = binding.clone();
        changed.registered_ms += 1;
        let frame = cursor.poll(&changed).unwrap();
        assert!(frame["last"].is_null());
    }
    #[test]
    fn same_file_reattachment_preserves_cutoff_and_accepts_new_sequence_one() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let old = store.model_observation_binding().unwrap().unwrap();
        let row = |request: &str, sequence: u64| {
            json!({"version":1,"kind":"turn_start","request_id":request,"sequence":sequence,"observed_at_ms":old.registered_ms}).to_string()+"\n"
        };
        std::fs::write(&old.journal, row("old", 35123)).unwrap();
        let mut cursor = NativeLiveCursor::new(&old).unwrap();
        assert_eq!(cursor.poll(&old).unwrap()["request_id"], "old");
        store.observe_model_binding(sha, &profile);
        let fresh = store.model_observation_binding().unwrap().unwrap();
        assert!(fresh.journal_start_offset > 0);
        assert_eq!(fresh.journal_identity, old.journal_identity);
        let empty = cursor.poll(&fresh).unwrap();
        assert!(empty["request_id"].is_null());
        assert!(empty["last"].is_null());
        assert_eq!(cursor.offset, fresh.journal_start_offset);
        let mut file = std::fs::OpenOptions::new().append(true).open(&fresh.journal).unwrap();
        file.write_all(row("fresh", 1).as_bytes()).unwrap();
        let frame = cursor.poll(&fresh).unwrap();
        assert_eq!(frame["request_id"], "fresh");
        assert!(frame["error"].is_null());
        assert_eq!(cursor.sequence, 1);
    }

    #[test]
    fn reattachment_after_truncation_reads_replacement_rows_from_zero() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let old = store.model_observation_binding().unwrap().unwrap();
        let row = |request: &str, sequence: u64| {
            json!({"version":1,"kind":"turn_start","request_id":request,"sequence":sequence,"observed_at_ms":old.registered_ms}).to_string()+"\n"
        };
        std::fs::write(&old.journal, row("old-long-request", 35123).repeat(4)).unwrap();
        let mut cursor = NativeLiveCursor::new(&old).unwrap();
        store.observe_model_binding(sha, &profile);
        let fresh = store.model_observation_binding().unwrap().unwrap();
        std::fs::write(&fresh.journal, row("replacement", 1)).unwrap();
        let frame = cursor.poll(&fresh).unwrap();
        assert_eq!(frame["request_id"], "replacement");
        assert!(frame["error"].is_null());
        assert_eq!(cursor.sequence, 1);
    }

    #[test]
    fn complete_oversized_row_is_rejected_before_json_projection() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let binding = store.model_observation_binding().unwrap().unwrap();
        let mut cursor = NativeLiveCursor::new(&binding).unwrap();
        let text=json!({"version":1,"kind":"request_wire","request_id":"request","sequence":1,"observed_at_ms":binding.registered_ms,"data":"x".repeat(3*1024*1024)}).to_string()+"\n";
        std::fs::write(&binding.journal, text).unwrap();
        let _ = cursor.poll(&binding).unwrap();
        assert!(!cursor.poll(&binding).unwrap()["error"].is_null());
        assert!(cursor.request.is_none());
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&binding.journal)
            .unwrap();
        for _ in 0..4 {
            file.write_all(&vec![b'x'; 2 * 1024 * 1024]).unwrap();
            let _ = cursor.poll(&binding).unwrap();
            assert!(cursor.pending.len() <= 2 * 1024 * 1024);
        }
        let start=json!({"version":1,"kind":"turn_start","request_id":"recovered","sequence":99,"observed_at_ms":binding.registered_ms}).to_string();
        file.write_all(("\n".to_owned() + &start + "\n").as_bytes())
            .unwrap();
        let frame = cursor.poll(&binding).unwrap();
        assert!(cursor.pending.len() <= 2 * 1024 * 1024);
        assert_eq!(frame["request_id"], "recovered");
        assert!(frame["error"].is_null());
    }

    #[test]
    fn incomplete_argument_previews_reuse_sensitive_key_bearer_and_pem_redaction() {
        for raw in [
            r#"{"password":"sec"#,
            r#"{"env":{"Authorization":"Bearer token"#,
            r#"{"authorization":{"nested":"hidden"#,
        ] {
            let safe = safe_live_arguments(raw);
            assert!(!safe.contains("sec\""));
            assert!(!safe.contains("token"));
            assert!(!safe.contains("hidden"));
            assert!(safe.contains("redacted"));
        }
        let before = safe_live_arguments(r#"{"operation":"write","content":"alpha Bear"#);
        assert!(before.contains("alpha Bear"));
        let after =
            safe_live_arguments(r#"{"operation":"write","content":"alpha Bearer sk-split-token"#);
        assert!(!after.contains("sk-split-token"));
        assert!(after.contains("redacted"));
        let pem = safe_live_arguments(r#"{"command":"-----BEGIN RSA PRIVATE KEY-----SECRETBYTES"#);
        assert!(!pem.contains("SECRETBYTES"));
        assert!(
            safe_live_arguments(
                r#"{"operation":"write","writes":[{"path":"a.txt","content":"hello café"#
            )
            .contains("hello café")
        );
    }
    #[test]
    fn ordinary_file_character_preview_remains_append_only_while_its_string_grows() {
        let first = safe_live_arguments(r#"{"operation":"write","content":"hello"#);
        let next = safe_live_arguments(r#"{"operation":"write","content":"hello world"#);
        assert!(next.starts_with(&first));
    }
    #[test]
    fn transport_error_is_not_an_awaiting_successful_settlement() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        store.observe_model_binding(sha, &profile);
        let b = store.model_observation_binding().unwrap().unwrap();
        let mut cursor = NativeLiveCursor::new(&b).unwrap();
        let row = |kind: &str, sequence: u64| {
            serde_json::to_vec(&json!({"version":1,"kind":kind,"request_id":"request","sequence":sequence,"observed_at_ms":b.registered_ms})).unwrap()
        };
        cursor.consume(&b, &row("turn_start", 1)).unwrap();
        cursor.consume(&b, &row("turn_error", 2)).unwrap();
        assert!(cursor.ended);
        assert!(cursor.error.is_some());
        assert!(cursor.last.is_null());
    }
    #[test]
    fn fresh_attachment_cutoff_does_not_replay_old_unfinished_request_even_with_equal_clock() {
        let (_temp, store, evidence, profile) = fixture();
        let sha = chain(&store, &evidence, &profile, store.scope.conversation_id);
        let old=json!({"version":1,"kind":"turn_start","request_id":"old-unfinished","sequence":1,"observed_at_ms":observed_now_ms()+60000}).to_string()+"\n";
        std::fs::write(store.root.join("native-model/model-stream.jsonl"), old).unwrap();
        let identity = store.observe_model_binding(sha, &profile).unwrap();
        let b = store.model_observation_binding().unwrap().unwrap();
        assert_eq!(identity, b.identity().unwrap());
        let mut cursor = NativeLiveCursor::new(&b).unwrap();
        let empty = cursor.poll(&b).unwrap();
        assert!(empty["request_id"].is_null());
        assert_eq!(empty["state"]["content"], "");
        let fresh=json!({"version":1,"kind":"turn_start","request_id":"fresh","sequence":2,"observed_at_ms":b.registered_ms}).to_string()+"\n";
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&b.journal)
            .unwrap();
        file.write_all(fresh.as_bytes()).unwrap();
        assert_eq!(cursor.poll(&b).unwrap()["request_id"], "fresh");
    }
}
