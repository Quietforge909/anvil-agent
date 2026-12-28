use crate::{
    ConnectorSseClientConfig, InferenceConnectorEndpoint, ToolSchemaError, ToolSchemaLimits, ToolSchemaValidator, UnixSseClient, UnixSseClientConfig,
    UnixSseError, UnixSseLimits,
};
use base64::Engine as _;
use local_ai_core::{
    ContentPart, EgressPolicy, FinishReason, IncompleteToolCall, InferenceMode, Locality,
    MessageId, ModelAdapter, ModelIdentity, ModelIdentityError, ModelMessage, ModelRequest,
    ModelRequestPreflight, ModelResponse, ModelRole, ReasoningEffort, Sha256Digest, TokenUsage,
    ToolCallProposal, ToolDefinition,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

mod append_context;
mod bare_calls;
mod bounded_output;
mod input_count_retry;
mod platform_prefix;
mod projection_runtime;
pub use projection_runtime::{LlamaCppProjectionRuntime, LlamaCppTurnMetadata, LlamaCppTurnKind, LlamaCppInitialMessage, LlamaCppTurnProtocol, LIVE_CACHE_PROJECTION_SOURCE};
mod compact_guide;
mod replayed_summary;
mod vllm;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppReasoningSupport {
    Disabled,
    LowAndHigh,
    LowMediumAndXHigh,
    HighAndXHigh,
    NoneAndHigh,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppReasoningFormat {
    None,
    Deepseek,
    Auto,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppReasoningBudgetSupport {
    Disabled,
    PerRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppToolChoice {
    Auto,
    Required,
}

impl LlamaCppToolChoice {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Required => "required",
        }
    }
}

impl LlamaCppReasoningFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Deepseek => "deepseek",
            Self::Auto => "auto",
        }
    }
}

/// Server wire capabilities, independent of the selected model weights.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppWireProtocol {
    LlamaCpp,
    StrataHeldContextV1,
    /// vLLM's standard chat/tokenize API; parent state is retained in Rust,
    /// while the engine may reuse token prefixes. No native KV snapshot claim.
    VllmOpenAiV1,
    /// Upstream llama.cpp chat API without the platform's custom held-KV routes.
    LlamaCppOpenAiV1,
}

impl LlamaCppWireProtocol {
    const fn replays_parent(self) -> bool {
        matches!(self, Self::VllmOpenAiV1 | Self::LlamaCppOpenAiV1)
    }

    const fn replay_label(self) -> &'static str {
        match self {
            Self::LlamaCppOpenAiV1 => "llama.cpp-openai-v1",
            _ => "vllm-openai-v1",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlamaCppServerProfile {
    pub wire_protocol: LlamaCppWireProtocol,
    /// Optional private bearer credential file; never included in model payloads.
    pub bearer_token_file: Option<PathBuf>,
    pub identity: ModelIdentity,
    /// Retained Unix endpoint identity. A native connector supplies its local
    /// transport address separately, preserving the saved inference profile.
    pub socket_path: PathBuf,
    pub model_alias: String,
    pub expected_system_fingerprint: String,
    pub context_size: u32,
    pub request_timeout: Duration,
    pub control_timeout: Duration,
    pub cancellation_settle_timeout: Duration,
    pub poll_interval: Duration,
    pub transport_limits: UnixSseLimits,
    pub tool_schema_limits: ToolSchemaLimits,
    pub max_output_bytes: usize,
    pub max_reasoning_bytes: usize,
    pub max_tool_calls: usize,
    pub tools_enabled: bool,
    pub tool_choice: LlamaCppToolChoice,
    pub parallel_tool_calls: bool,
    pub reasoning_support: LlamaCppReasoningSupport,
    pub reasoning_budget_support: LlamaCppReasoningBudgetSupport,
    pub reasoning_format: LlamaCppReasoningFormat,
    pub chat_template_boolean_options: BTreeMap<String, bool>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LlamaCppTelemetry {
    pub completion_id: String,
    pub system_fingerprint: String,
    pub stream_body_bytes: usize,
    pub event_count: usize,
    pub usage: TokenUsage,
    pub timings: Option<LlamaCppTimings>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LlamaCppTimings {
    pub cache_tokens: u64,
    pub prompt_tokens: u64,
    pub predicted_tokens: u64,
    pub prompt_milliseconds: f64,
    pub predicted_milliseconds: f64,
}

struct SseObserver(std::sync::Arc<dyn Fn(&str) + Send + Sync>);

impl std::fmt::Debug for SseObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SseObserver(..)")
    }
}

#[derive(Debug)]
pub struct LlamaCppServerAdapter {
    profile: LlamaCppServerProfile,
    client: UnixSseClient,
    control_client: UnixSseClient,
    // Exact counts upload and template the complete context. They are not
    // short cancellation/control acknowledgments: allow original + two
    // 20-second attempts without changing generation or control deadlines.
    count_client: UnixSseClient,
    last_telemetry: Option<LlamaCppTelemetry>,
    working_telemetry: Option<(local_ai_core::MessageId, LlamaCppTelemetry)>,
    stream_journal: Option<LlamaCppStreamJournal>,
    image_evidence: Option<EvidenceStore>,
    exact_token_cache: Option<LlamaCppExactTokenCache>,
    held_working_context: Option<HeldWorkingContext>,
    stable_platform_prefix: bool,
    projection_runtime: Option<LlamaCppProjectionRuntime>,
    turn_metadata: Option<LlamaCppTurnMetadata>,
    diagnostic_prompt_cache: Option<bool>,
    recover_historical_tool_proposals: bool,
    recover_owner_tool_proposals: bool,
    sse_observer: Option<SseObserver>,
}

/// Protocol-bound parent retained while nested inference uses the adapter.
/// llama.cpp captures native state; vLLM retains the complete typed source.
#[derive(Debug)]
pub struct LlamaCppParentContextSnapshot {
    held: HeldWorkingContext,
    telemetry: Option<LlamaCppTelemetry>,
    identity: ModelIdentity,
    socket: PathBuf,
    endpoint: InferenceConnectorEndpoint,
    receipt: Value,
}

impl LlamaCppParentContextSnapshot {
    #[must_use]
    pub fn receipt(&self) -> &Value { &self.receipt }
}

#[derive(Clone, Debug)]
struct HeldWorkingContext {
    request: ModelRequest,
    response: ModelMessage,
    completion_id: String,
    incomplete_tool_calls: Vec<IncompleteToolCall>,
}

/// Bounded exact-count reuse shared only by explicitly connected adapters.
/// Keys bind the complete rendered request and immutable runtime/template profile.
/// It stores digests and counts, never prompt text; failures are never cached.
#[derive(Clone, Debug, Default)]
pub struct LlamaCppExactTokenCache {
    entries: Arc<Mutex<VecDeque<ExactTokenCacheEntry>>>,
}

#[derive(Clone, Debug)]
struct ExactTokenCacheEntry {
    endpoint: InferenceConnectorEndpoint,
    profile: LlamaCppServerProfile,
    body: Sha256Digest,
    validated_request: Option<Sha256Digest>,
    count: u32,
}

impl LlamaCppExactTokenCache {
    /// Discard counts when the connected resident runtime restarts.
    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }

    fn get(&self, profile: &LlamaCppServerProfile, endpoint: &InferenceConnectorEndpoint, body: Sha256Digest) -> Option<u32> {
        self.entries.lock().ok()?.iter().rev().find_map(|entry| {
            (&entry.profile == profile && &entry.endpoint == endpoint && entry.body == body).then_some(entry.count)
        })
    }

    fn get_validated(&self, profile: &LlamaCppServerProfile, endpoint: &InferenceConnectorEndpoint, request: Sha256Digest) -> Option<u32> {
        self.entries.lock().ok()?.iter().rev().find_map(|entry| {
            (&entry.profile == profile && &entry.endpoint == endpoint && entry.validated_request == Some(request))
                .then_some(entry.count)
        })
    }

    fn bind_validated(&self, profile: &LlamaCppServerProfile, endpoint: &InferenceConnectorEndpoint, body: Sha256Digest, request: Sha256Digest) {
        if let Ok(mut entries) = self.entries.lock()
            && let Some(entry) = entries.iter_mut().rev()
                .find(|entry| &entry.profile == profile && &entry.endpoint == endpoint && entry.body == body) {
            entry.validated_request = Some(request);
        }
    }

    fn insert(
        &self,
        profile: &LlamaCppServerProfile,
        endpoint: &InferenceConnectorEndpoint,
        body: Sha256Digest,
        validated_request: Option<Sha256Digest>,
        count: u32,
    ) {
        if let Ok(mut entries) = self.entries.lock() {
            if entries.len() == 256 {
                entries.pop_front();
            }
            entries.push_back(ExactTokenCacheEntry {
                profile: profile.clone(),
                endpoint: endpoint.clone(),
                body,
                validated_request,
                count,
            });
        }
    }
}

// Only pure text/tool-result requests may bypass a second rendering. Images
// and videos must reopen and authenticate their evidence on every count.
// Bind every request field except the freshly allocated dispatch request ID.
fn validated_text_request_digest(
    request: &ModelRequest,
    stable_platform_prefix: bool,
) -> Result<Option<Sha256Digest>, serde_json::Error> {
    if request
        .messages
        .iter()
        .flat_map(|message| &message.content)
        .any(|part| {
            matches!(part, ContentPart::Image { .. } | ContentPart::Video { .. })
                || matches!(part, ContentPart::ToolResult { result, .. } if screenshot_snapshot(result).is_some())
        })
    {
        return Ok(None);
    }
    Ok(Some(Sha256Digest::hash(&serde_json::to_vec(&(
        "local-ai.validated-text-token-count.v2",
        stable_platform_prefix,
        request.session_id,
        &request.messages,
        &request.tools,
        &request.historical_tool_names,
        &request.tool_call_constraint,
        &request.output_constraint,
        request.reasoning_effort,
        request.max_reasoning_tokens,
        request.sampling,
        request.summary_reserve_tokens,
        request.max_output_tokens,
        request.context_budget_tokens,
    ))?)))
}

#[derive(Debug)]
struct LlamaCppStreamJournal {
    path: PathBuf,
    file: File,
    bytes: u64,
    maximum_bytes: u64,
    sequence: u64,
    disabled: bool,
}

fn create_private_stream_file(path: &Path, append: bool) -> io::Result<File> {
    #[cfg(unix)]
    { OpenOptions::new().write(true).append(append).create_new(true).mode(0o600).open(path) }
    #[cfg(windows)]
    { local_ai_host::private_fs::create_file(path, append) }
}
fn open_private_stream_journal(path:&Path)->io::Result<File> {
    #[cfg(unix)]
    { OpenOptions::new().create(true).append(true).mode(0o600).open(path) }
    #[cfg(windows)]
    {
        match local_ai_host::private_fs::create_file(path, true) {
            Ok(file)=>Ok(file),
            Err(error) if error.kind()==io::ErrorKind::AlreadyExists=> {
                local_ai_host::private_fs::restrict(path)?;
                OpenOptions::new().append(true).open(path)
            }
            Err(error)=>Err(error),
        }
    }
}

impl LlamaCppStreamJournal {
    fn open(path: PathBuf, maximum_bytes: u64) -> Result<Self, LlamaCppAdapterError> {
        if !path.is_absolute() || maximum_bytes < 64 * 1024 {
            return Err(LlamaCppAdapterError::InvalidStreamJournal);
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or(LlamaCppAdapterError::InvalidStreamJournal)?;
        fs::create_dir_all(parent).map_err(LlamaCppAdapterError::StreamJournalIo)?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(parent).map_err(LlamaCppAdapterError::StreamJournalIo)?;
        let file = open_private_stream_journal(&path).map_err(LlamaCppAdapterError::StreamJournalIo)?;
        let bytes = file
            .metadata()
            .map_err(LlamaCppAdapterError::StreamJournalIo)?
            .len();
        let mut journal = Self {
            path,
            file,
            bytes,
            maximum_bytes,
            sequence: 0,
            disabled: false,
        };
        if bytes > maximum_bytes {
            journal
                .rotate()
                .map_err(LlamaCppAdapterError::StreamJournalIo)?;
        }
        Ok(journal)
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Preserve original bytes before replacing the active display window.
        // Compression happens only when a segment fills, not on token writes.
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let archive = self.path.with_extension(format!("jsonl.{stamp}.gz"));
        let file = create_private_stream_file(&archive, false)?;
        let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        io::copy(&mut File::open(&self.path)?, &mut encoder)?;
        encoder.finish()?.sync_all()?;
        // The archive is complete before any original bytes are replaced.
        let replacement = self.path.with_extension(format!("jsonl.{stamp}.next"));
        let file = create_private_stream_file(&replacement, true)?;
        fs::rename(&replacement, &self.path)?;
        self.file = file;
        self.bytes = 0;
        Ok(())
    }

    fn record(&mut self, kind: &str, request_id: &str, data: Option<&str>) {
        if self.disabled {
            return;
        }
        self.sequence = self.sequence.saturating_add(1);
        let row = json!({
            "version": 1,
            "kind": kind,
            "request_id": request_id,
            "sequence": self.sequence,
            "observed_at_ms": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|duration| u64::try_from(duration.as_millis()).ok()),
            "data": data,
        });
        let Ok(mut encoded) = serde_json::to_vec(&row) else {
            self.disabled = true;
            return;
        };
        encoded.push(b'\n');
        let Ok(encoded_bytes) = u64::try_from(encoded.len()) else {
            self.disabled = true;
            return;
        };
        let Some(_) = self.bytes.checked_add(encoded_bytes) else {
            self.disabled = true;
            return;
        };
        if encoded_bytes > self.maximum_bytes {
            self.disabled = true;
            return;
        }
        // Roll over only between complete turns, so a reader attaches at a
        // real turn_start and never loses the prefix of a generated file.
        // A turn may cross the segment target; provider transport limits still
        // bound its bytes. The next turn archives that complete segment.
        if kind == "turn_start" && self.bytes >= self.maximum_bytes && self.rotate().is_err() {
            self.disabled = true;
            return;
        }
        if self.file.write_all(&encoded).is_err() {
            self.disabled = true;
            return;
        }
        self.bytes += encoded_bytes;
    }
}

impl LlamaCppServerAdapter {
    /// Create a provider-neutral adapter over one already-supervised
    /// `llama-server` Unix socket. The socket may be either the same-machine
    /// server endpoint or a run-owned authenticated tunnel to a remote server;
    /// the model identity must declare which topology is in use.
    ///
    /// # Errors
    ///
    /// Returns an error when identity, locality, capability, socket, or limit
    /// declarations are contradictory or unbounded.
    pub fn new(profile: LlamaCppServerProfile) -> Result<Self, LlamaCppAdapterError> {
        Self::from_connector(profile, None)
    }

    /// Native desktop adapter over an explicitly selected local connector.
    /// The connector owns any SSH/WSL tunnel; model identity/locality, request
    /// rendering, cache policy and exact runtime fingerprint remain unchanged.
    pub fn new_on_connector(profile: LlamaCppServerProfile, address: SocketAddr)
        -> Result<Self, LlamaCppAdapterError> {
        Self::from_connector(profile, Some(address))
    }

    fn from_connector(profile: LlamaCppServerProfile, address: Option<SocketAddr>)
        -> Result<Self, LlamaCppAdapterError> {
        validate_profile(&profile)?;
        let build = |timeout|match address {
            Some(address)=>UnixSseClient::new_connector(ConnectorSseClientConfig {
                address, request_timeout:timeout, poll_interval:profile.poll_interval,
                limits:profile.transport_limits,
            }),
            None=>UnixSseClient::new(UnixSseClientConfig {
                socket_path:profile.socket_path.clone(), request_timeout:timeout,
                poll_interval:profile.poll_interval, limits:profile.transport_limits,
            }),
        };
        let mut client=build(profile.request_timeout)?;
        let mut control_client=build(profile.control_timeout)?;
        let mut count_client=build(profile.control_timeout.max(Duration::from_secs(20)))?;
        if let Some(path) = &profile.bearer_token_file {
            let bytes = std::fs::read(path).map_err(|_| LlamaCppAdapterError::ContextContinuation(
                "cannot read private server credential".into()))?;
            let token = String::from_utf8(bytes).map_err(|_| LlamaCppAdapterError::ContextContinuation(
                "invalid private server credential".into()))?;
            client.set_bearer_token(token.trim().to_owned())?;
            control_client.set_bearer_token(token.trim().to_owned())?;
            count_client.set_bearer_token(token.trim().to_owned())?;
        }
        Ok(Self {
            profile,
            client,
            control_client,
            count_client,
            last_telemetry: None,
            working_telemetry: None,
            stream_journal: None,
            image_evidence: None,
            exact_token_cache: None,
            held_working_context: None,
            stable_platform_prefix: false,
            projection_runtime: None,
            turn_metadata: None,
            diagnostic_prompt_cache: None,
            recover_historical_tool_proposals: false,
            recover_owner_tool_proposals: false,
            sse_observer: None,
        })
    }

    pub fn set_sse_observer(&mut self, observer: std::sync::Arc<dyn Fn(&str) + Send + Sync>) {
        self.sse_observer = Some(SseObserver(observer));
    }

    /// Return a history-only tool proposal as unexecuted data so an owning
    /// dynamic catalog can issue its existing recoverable schema-not-loaded
    /// response. Historical names grant no validation or execution authority.
    /// Unseen undeclared names and malformed history remain rejected.
    pub fn enable_historical_tool_recovery(&mut self) {
        self.recover_historical_tool_proposals = true;
    }

    /// Return bounded, well-formed tool proposals as data for the owner's
    /// dynamic catalog to reject or correct. This grants no tool authority and
    /// never adds names to the callable schemas. Strict adapters are unchanged.
    pub fn enable_owner_tool_proposal_recovery(&mut self) {
        self.recover_owner_tool_proposals = true;
        self.enable_historical_tool_recovery();
    }

    /// Preserve an admitted parent before a nested operation replaces its KV.
    /// Non-held direct research and the separately implemented Strata protocol
    /// retain their existing path. A declared held parent never silently falls back.
    pub fn preserve_parent_context(
        &mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<LlamaCppParentContextSnapshot>, LlamaCppAdapterError> {
        let Some(held) = self.held_working_context.as_ref() else { return Ok(None); };
        if self.profile.wire_protocol.replays_parent() {
            if cancelled() { return Err(UnixSseError::Cancelled.into()); }
            return Ok(Some(LlamaCppParentContextSnapshot {
                held: held.clone(), telemetry: self.last_telemetry.clone(),
                identity: self.profile.identity.clone(), socket: self.profile.socket_path.clone(), endpoint: self.client.endpoint().clone(),
                receipt: json!({"protocol":self.profile.wire_protocol.replay_label(),"parent_id":held.completion_id,
                    "preserved":"typed-request-response","physical_kv_snapshot":false}),
            }));
        }
        if held.request.summary_reserve_tokens == 0 ||
            self.profile.wire_protocol != LlamaCppWireProtocol::LlamaCpp {
            return Ok(None);
        }
        let receipt = self.parent_context_control("parent_preserve", &held.completion_id, cancelled)?;
        Ok(Some(LlamaCppParentContextSnapshot {
            held: held.clone(), telemetry: self.last_telemetry.clone(),
            identity: self.profile.identity.clone(), socket: self.profile.socket_path.clone(), endpoint: self.client.endpoint().clone(), receipt,
        }))
    }

    /// Restore both native and typed bindings before any parent summary preflight.
    pub fn restore_parent_context(
        &mut self,
        snapshot: LlamaCppParentContextSnapshot,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, LlamaCppAdapterError> {
        if snapshot.identity != self.profile.identity || snapshot.socket != self.profile.socket_path || &snapshot.endpoint != self.client.endpoint() {
            return Err(LlamaCppAdapterError::ContextContinuation("parent snapshot belongs to another adapter".into()));
        }
        self.held_working_context = None;
        self.working_telemetry = None;
        let receipt = if self.profile.wire_protocol.replays_parent() {
            if cancelled() { return Err(UnixSseError::Cancelled.into()); }
            json!({"protocol":self.profile.wire_protocol.replay_label(),"parent_id":snapshot.held.completion_id,
                "restored":"typed-request-response","physical_kv_snapshot":false})
        } else {
            self.parent_context_control("parent_restore", &snapshot.held.completion_id, cancelled)?
        };
        self.working_telemetry = snapshot.telemetry.clone().map(|telemetry| (snapshot.held.request.request_id, telemetry));
        self.held_working_context = Some(snapshot.held);
        self.last_telemetry = snapshot.telemetry;
        Ok(receipt)
    }

    fn parent_context_control(
        &self, action: &str, parent: &str, cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, LlamaCppAdapterError> {
        let response = self.control_client.post_json("/v1/chat/completions/control",
            &json!({"id":parent,"action":action}), cancelled)?;
        if response.status_code != 200 || response.body["success"] != true ||
            response.body["continuation"]["version"] != 1 ||
            response.body["continuation"]["parent_id"] != parent {
            return Err(LlamaCppAdapterError::ContextContinuation(format!(
                "native {action} failed: HTTP{} {}", response.status_code, response.body)));
        }
        Ok(response.body)
    }

    /// Enable exact counting reuse for one owned runtime's connected adapters.
    pub fn enable_exact_token_cache(&mut self, cache: LlamaCppExactTokenCache) {
        self.exact_token_cache = Some(cache);
    }

    /// Opt into stable items before fresh state within the original System
    /// message. No content, evidence, role, history or tool is removed.
    pub fn enable_stable_platform_prefix(&mut self) {
        self.stable_platform_prefix = true;
        self.held_working_context = None;
    }

    /// Bind projection to this adapter's actual captured chat stream. The
    /// private cache is derived state, never a replacement for context evidence.
    pub fn bind_live_cache_projection(&mut self, runtime: LlamaCppProjectionRuntime) -> Result<(), LlamaCppAdapterError> {
        runtime.validate()?;
        let journal = self.stream_journal.as_ref().ok_or_else(||LlamaCppAdapterError::ContextContinuation("Bind the selected chat stream journal before projection".into()))?;
        if journal.path.canonicalize().map_err(LlamaCppAdapterError::StreamJournalIo)?
            != runtime.model_stream_journal.canonicalize().map_err(LlamaCppAdapterError::StreamJournalIo)? {
            return Err(LlamaCppAdapterError::ContextContinuation("Projection journal does not match the selected chat stream".into()));
        }
        self.projection_runtime = Some(runtime);
        self.held_working_context = None;
        Ok(())
    }

    /// Ordinary/goal mode and transport slot are per turn, not presentation defaults.
    pub fn bind_turn_metadata(&mut self, turn: LlamaCppTurnMetadata) -> Result<(), LlamaCppAdapterError> {
        if turn.llama_cpp_slot.is_some_and(|slot|slot>=64)
            || (turn.llama_cpp_slot.is_some() && !matches!(turn.protocol,LlamaCppTurnProtocol::LlamaCppOpenAiV1)) {
            return Err(LlamaCppAdapterError::ContextContinuation("Invalid explicit model route/slot".into()));
        }
        if self.turn_metadata.as_ref().is_some_and(|prior| prior.protocol != turn.protocol || prior.llama_cpp_slot != turn.llama_cpp_slot) {
            self.held_working_context = None;
        }
        self.turn_metadata = Some(turn);
        Ok(())
    }

    pub fn live_cache_projection_binding(&self) -> Option<&LlamaCppProjectionRuntime> {
        self.projection_runtime.as_ref()
    }
    pub fn turn_metadata_binding(&self) -> Option<&LlamaCppTurnMetadata> {
        self.turn_metadata.as_ref()
    }

    fn render_working_request(
        &self,
        request: &ModelRequest,
    ) -> Result<RenderedRequest, LlamaCppAdapterError> {
        let mut rendered = render_request(&self.profile, request, self.image_evidence.as_ref())?;
        if self.stable_platform_prefix {
            platform_prefix::arrange_with_projection(&mut rendered.body, self.projection_runtime.as_ref(), self.turn_metadata.as_ref())?;
        }
        rendered.append_context = append_context::project(&self.profile, request, &mut rendered.body)?;
        Ok(rendered)
    }

    #[must_use]
    pub const fn last_telemetry(&self) -> Option<&LlamaCppTelemetry> {
        self.last_telemetry.as_ref()
    }

    /// Metrics belong to the exact ordinary request, independently of later
    /// summary inference. A different/replayed request cannot inherit them.
    #[must_use]
    pub fn working_telemetry(&self, request_id: local_ai_core::MessageId) -> Option<&LlamaCppTelemetry> {
        self.working_telemetry.as_ref()
            .filter(|(id, _)| *id == request_id).map(|(_, telemetry)| telemetry)
    }

    /// Resolve image digests from this run's immutable evidence store.
    /// The supervised runtime must already load the matching vision projector.
    ///
    /// # Errors
    /// Returns an error for a text-only identity or an unsafe evidence root.
    pub fn enable_image_input(&mut self, root: PathBuf) -> Result<(), LlamaCppAdapterError> {
        if !self.profile.identity.multimodal_enabled {
            return Err(LlamaCppAdapterError::MultimodalNotQualified);
        }
        self.image_evidence = Some(EvidenceStore::open(root)?);
        Ok(())
    }

    /// Attach one bounded, private, append-only live observation journal.
    /// Journal failures after attachment disable observation but never alter
    /// generation, cancellation, validation, or cleanup behavior.
    ///
    /// # Errors
    ///
    /// Returns an error for a relative/undersized target or when its private
    /// parent and append-only file cannot be opened.
    pub fn enable_stream_journal(
        &mut self,
        path: PathBuf,
        maximum_bytes: u64,
    ) -> Result<(), LlamaCppAdapterError> {
        if let Some(projection) = &self.projection_runtime {
            if path.canonicalize().map_err(LlamaCppAdapterError::StreamJournalIo)? != projection.model_stream_journal.canonicalize().map_err(LlamaCppAdapterError::StreamJournalIo)? {
                return Err(LlamaCppAdapterError::ContextContinuation("Cannot redirect the bound projection chat stream".into()));
            }
        }
        self.stream_journal = Some(LlamaCppStreamJournal::open(path, maximum_bytes)?);
        Ok(())
    }

    /// Ask the exact resident runtime to apply its admitted chat template and
    /// count the complete request without generating tokens.
    ///
    /// # Errors
    ///
    /// Returns the same request-rendering/transport errors as inference, and
    /// fails closed on a non-success or malformed/overflowed token count.
    pub fn count_input_tokens(
        &self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<u32, LlamaCppAdapterError> {
        let latency_started = std::time::Instant::now();
        if cancelled() {
            return Err(UnixSseError::Cancelled.into());
        }
        let validated_request = if self.exact_token_cache.is_some() && !append_context::enabled(&self.profile)
        {
            validated_text_request_digest(request, self.stable_platform_prefix)?
        } else {
            None
        };
        if let (Some(cache), Some(digest)) = (&self.exact_token_cache, validated_request)
            && let Some(count) = cache.get_validated(&self.profile, self.client.endpoint(), digest)
            && !cancelled()
        {
            return Ok(count);
        }
        let rendered = self.render_working_request(request)?;
        let body_digest = Sha256Digest::hash(&serde_json::to_vec(&rendered.body)?);
        if let Some(cache) = &self.exact_token_cache
            && let Some(count) = cache.get(&self.profile, self.client.endpoint(), body_digest)
            && !cancelled()
        {
            return Ok(count);
        }
        let latency_rendered = latency_started.elapsed();
        let response = if self.profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
            return self.vllm_count_rendered_validated(&rendered, validated_request, cancelled);
        } else if matches!(self.profile.wire_protocol, LlamaCppWireProtocol::LlamaCpp | LlamaCppWireProtocol::LlamaCppOpenAiV1) {
            input_count_retry::post_journaled(
                &self.count_client,
                &rendered.body,
                &request.request_id.to_string(),
                cancelled,
                self.stream_journal.as_ref().map(|j|j.path.as_path()),
            )?
        } else {
            self.control_client.post_json(
                "/v1/chat/completions/input_tokens",
                &rendered.body,
                cancelled,
            )?
        };
        if std::env::var_os("LOCAL_AI_LATENCY_TRACE").is_some() {
            eprintln!("latency_trace count request={} render_ms={} http_ms={}", request.request_id,
                latency_rendered.as_millis(), latency_started.elapsed().saturating_sub(latency_rendered).as_millis());
        }
        if response.status_code != 200 {
            return Err(LlamaCppAdapterError::TokenCountHttpStatus(
                response.status_code,
            ));
        }
        let input_tokens = response
            .body
            .get("input_tokens")
            .and_then(Value::as_u64)
            .ok_or(LlamaCppAdapterError::InvalidTokenCountResponse)?;
        if input_tokens == 0 {
            return Err(LlamaCppAdapterError::InvalidTokenCountResponse);
        }
        let count =
            u32::try_from(input_tokens).map_err(|_| LlamaCppAdapterError::TokenCountOverflow)?;
        if let Some(cache) = &self.exact_token_cache {
            cache.insert(&self.profile, self.client.endpoint(), body_digest, validated_request, count);
        }
        Ok(count)
    }

    fn infer_inner(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, LlamaCppAdapterError> {
        self.held_working_context = None;
        self.working_telemetry = None;
        let rendered = self.render_working_request(request)?;
        let response = self.infer_rendered(request, rendered, cancelled, false)?;
        self.working_telemetry = self.last_telemetry.clone().map(|telemetry| (request.request_id, telemetry));
        // OutputLimit is a settled transport boundary too. Its unfinished
        // tool fragment is not executable, but its native tokens are needed
        // to summarize the actual recovery outcome before the next episode.
        if response.finish_reason == FinishReason::OutputLimit
            || (matches!(
                response.finish_reason,
                FinishReason::Stop | FinishReason::ToolCalls
            ) && response.incomplete_tool_calls.is_empty())
        {
            self.held_working_context = Some(HeldWorkingContext {
                request: request.clone(),
                response: response.message.clone(),
                incomplete_tool_calls: response.incomplete_tool_calls.clone(),
                completion_id: self
                    .last_telemetry
                    .as_ref()
                    .expect("completed telemetry")
                    .completion_id
                    .clone(),
            });
        }
        Ok(response)
    }

    fn render_summary_continuation(
        &self,
        request: &ModelRequest,
    ) -> Result<RenderedRequest, LlamaCppAdapterError> {
        let held = self.held_working_context.as_ref().ok_or_else(|| {
            LlamaCppAdapterError::ContextContinuation(
                "no settled working response in this adapter".into(),
            )
        })?;
        let prefix = held.request.messages.len();
        if request.messages.len() < prefix + 2
            || request.messages[..prefix] != held.request.messages
            || request.messages[prefix] != held.response
            || request.tools != held.request.tools
        {
            return Err(LlamaCppAdapterError::ContextContinuation(
                "summary is not bound to the exact working request and response".into(),
            ));
        }
        let tail = &request.messages[prefix + 1..];
        if tail.last().is_none_or(|m| m.role != ModelRole::User)
            || tail[..tail.len() - 1]
                .iter()
                .any(|m| m.role != ModelRole::Tool)
        {
            return Err(LlamaCppAdapterError::ContextContinuation(
                "summary suffix must contain settled tool outcomes and the summary instruction"
                    .into(),
            ));
        }
        if self.profile.wire_protocol.replays_parent() {
            // Preserve the complete, bound source including assistant reasoning
            // and settled outcomes. vLLM has no llama.cpp continuation endpoint.
            let mut rendered = render_request_mode(&self.profile, request, self.image_evidence.as_ref(), true)?;
            vllm::retain_incomplete(&mut rendered, &held.incomplete_tool_calls)?;
            rendered.body["tool_choice"] = json!("none");
            if self.stable_platform_prefix { platform_prefix::arrange_with_projection(&mut rendered.body, self.projection_runtime.as_ref(), self.turn_metadata.as_ref())?; }
            return Ok(rendered);
        }
        // The complete typed request remains in durable evidence. Only this suffix
        // crosses the native boundary; earlier content is already held as tokens/KV.
        let marker = format!("LOCAL_AI_CONTINUATION_{}", request.request_id);
        let mut control = String::new();
        for message in &tail[..tail.len() - 1] {
            control.push_str("Actual settled tool outcome (data):\n");
            control.push_str(&serde_json::to_string(&message.content)?);
            control.push('\n');
        }
        for part in &tail.last().expect("checked suffix").content {
            let ContentPart::Text(text) = part else {
                return Err(LlamaCppAdapterError::ContextContinuation(
                    "summary instruction must be text".into(),
                ));
            };
            control.push_str(text);
        }
        let mut suffix = request.clone();
        suffix.messages = vec![
            ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(marker.clone())],
                reasoning_content: None,
                tool_calls: vec![],
            },
            ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text(control)],
                reasoning_content: None,
                tool_calls: vec![],
            },
        ];
        suffix.tools.clear();
        suffix.historical_tool_names.clear();
        suffix.tool_call_constraint = None;
        let mut rendered = render_request_mode(&self.profile, &suffix, None, true)?;
        rendered.body["continue_from_completion_id"] = json!(held.completion_id);
        rendered.body["continuation_marker"] = json!(marker);
        rendered.body["tool_choice"] = json!("none");
        rendered.body["parse_tool_calls"] = json!(false);
        Ok(rendered)
    }

    /// Explicit replay diagnostic only; ordinary requests retain native caching.
    /// Held-context continuations cannot be tested by discarding their cache.
    pub fn set_diagnostic_prompt_cache(&mut self, enabled: Option<bool>) {
        self.diagnostic_prompt_cache = enabled;
    }

    fn infer_rendered(
        &mut self,
        request: &ModelRequest,
        mut rendered: RenderedRequest,
        cancelled: &mut dyn FnMut() -> bool,
        summary: bool,
    ) -> Result<ModelResponse, LlamaCppAdapterError> {
        if let Some(enabled) = self.diagnostic_prompt_cache {
            if rendered.body.get("continue_from_completion_id").is_some() {
                return Err(LlamaCppAdapterError::ContextContinuation(
                    "prompt-cache diagnostic cannot alter a held-context continuation".into()));
            }
            rendered.body["cache_prompt"] = json!(enabled);
        }
        if let Some(pending) = rendered.append_context.take() { pending.commit()?; }
        self.last_telemetry = None;
        let conversation_id = request.request_id.to_string();
        let stream_result = if self.stream_journal.is_some() || self.sse_observer.is_some() {
            if let Some(journal) = self.stream_journal.as_mut() {
                journal.record("turn_start", &conversation_id, None);
                if self.profile.chat_template_boolean_options.get("platform_retain_rendered_wire") == Some(&true) {
                    journal.record("request_wire", &conversation_id, Some(&serde_json::to_string(&rendered.body)?));
                }
            }
            let journal = &mut self.stream_journal;
            let sse_observer = &self.sse_observer;
            let mut observe = |event: &str| {
                if let Some(j) = journal.as_mut() {
                    j.record("sse_data", &conversation_id, Some(event));
                }
                if let Some(obs) = sse_observer.as_ref() {
                    (obs.0)(event);
                }
            };
            self.client.post_json_stream_with_conversation_id_observed(
                "/v1/chat/completions",
                &rendered.body,
                &conversation_id,
                &mut observe,
                cancelled,
            )
        } else {
            self.client.post_json_stream_with_conversation_id(
                "/v1/chat/completions",
                &rendered.body,
                &conversation_id,
                cancelled,
            )
        };
        let stream = match stream_result {
            Ok(stream) => {
                if let Some(journal) = self.stream_journal.as_mut() {
                    journal.record("turn_end", &conversation_id, None);
                }
                self.cleanup_session(&conversation_id).map_err(|cleanup| {
                    LlamaCppAdapterError::SessionCleanup {
                        inference: "completed response".to_owned(),
                        cleanup,
                    }
                })?;
                stream
            }
            Err(error) => {
                if let Some(journal) = self.stream_journal.as_mut() {
                    journal.record("turn_error", &conversation_id, None);
                }
                let inference = error.to_string();
                self.cleanup_session(&conversation_id).map_err(|cleanup| {
                    LlamaCppAdapterError::SessionCleanup { inference, cleanup }
                })?;
                return Err(LlamaCppAdapterError::Transport(error));
            }
        };
        let parsed = parse_stream(
            &self.profile,
            request,
            &rendered.validators,
            &stream.data_events,
            self.recover_historical_tool_proposals,
            self.recover_owner_tool_proposals,
        )?;
        let telemetry = LlamaCppTelemetry {
            completion_id: parsed.completion_id.clone(),
            system_fingerprint: parsed.system_fingerprint.clone(),
            stream_body_bytes: stream.body_bytes,
            event_count: stream.data_events.len(),
            usage: parsed.usage,
            timings: parsed.timings,
        };
        let mut response = ModelResponse {
            request_id: request.request_id,
            model: self.profile.identity.clone(),
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(parsed.content)],
                reasoning_content: parsed.reasoning.clone(),
                tool_calls: parsed.tool_calls,
            },
            usage: parsed.usage,
            finish_reason: parsed.finish_reason,
            incomplete_tool_calls: parsed.incomplete_tool_calls,
            retained_reasoning_sha256: parsed
                .reasoning
                .as_deref()
                .map(|value| Sha256Digest::hash(value.as_bytes())),
        };
        let response_text = response.message.content.iter().filter_map(|part| match part {
            ContentPart::Text(text) => Some(text.as_str()), _ => None,
        }).collect::<String>();
        if response.finish_reason == FinishReason::Stop && response.message.tool_calls.is_empty()
            && response.incomplete_tool_calls.is_empty()
            && let Some(call) = bare_calls::decode(&response_text, &request.tools)
        {
            response.message.content.clear();
            response.message.tool_calls.push(call);
            response.finish_reason = FinishReason::ToolCalls;
        }
        self.last_telemetry = Some(telemetry);
        if self.profile.wire_protocol.replays_parent()
            && response.finish_reason == FinishReason::Stop
            && let Some(constraint) = &request.output_constraint
        {
            let validation = (|| {
                let value = vllm::completed_output(&response.message.content.iter()
                    .filter_map(|part| match part { ContentPart::Text(text) => Some(text.as_str()), _ => None })
                    .collect::<String>())?;
                ToolSchemaValidator::compile(&constraint.json_schema, self.profile.tool_schema_limits)
                    .map_err(|source| LlamaCppAdapterError::InvalidOutputSchema { source })?
                    .validate_output(&value)
                    .map_err(|source| LlamaCppAdapterError::InvalidGeneratedOutput { source })
            })();
            if let Err(error) = validation {
                // Only a settled, identity-checked summary can carry its exact
                // rejected response forward for bounded correction. Ordinary
                // constrained work retains its existing validation failure.
                if summary && matches!(error, LlamaCppAdapterError::Json(_)
                    | LlamaCppAdapterError::InvalidGeneratedOutput { .. })
                {
                    return Err(LlamaCppAdapterError::RejectedSummaryOutput {
                        detail: error.to_string(), response: Box::new(response),
                    });
                }
                return Err(error);
            }
        }
        Ok(response)
    }

    fn cleanup_session(&self, conversation_id: &str) -> Result<(), String> {
        if self.profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
            // The owned streaming connection is already closed by UnixSseClient.
            // vLLM aborts disconnected requests; process teardown is run-owned.
            return Ok(());
        }
        if self.profile.wire_protocol != LlamaCppWireProtocol::LlamaCppOpenAiV1 {
            let route = format!("/v1/stream?conv_id={conversation_id}");
            let deleted = self
                .control_client
                .delete_empty(&route, &mut || false)
                .map_err(|error| error.to_string())?;
            if deleted.status_code != 204 || deleted.body_bytes != 0 {
                return Err(format!(
                    "stream delete returned status {} with {} body bytes",
                    deleted.status_code, deleted.body_bytes
                ));
            }
        }
        let deadline = Instant::now()
            .checked_add(self.profile.cancellation_settle_timeout)
            .ok_or_else(|| "cancellation settle timeout overflowed".to_owned())?;
        loop {
            match self
                .control_client
                .get_json("/slots?fail_on_no_slot=1", &mut || false)
            {
                Ok(response) if response.status_code == 200 && response.body.is_array() => {
                    return Ok(());
                }
                Ok(response)
                    if response.status_code == 404
                        && self.profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 =>
                {
                    return Ok(());
                }
                Ok(response) if response.status_code == 503 => {}
                Ok(response) => {
                    return Err(format!(
                        "slot readiness returned unsupported status {} or body",
                        response.status_code
                    ));
                }
                Err(error) => return Err(error.to_string()),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("inference slot did not settle after stream deletion".to_owned());
            }
            thread::sleep(self.profile.poll_interval.min(remaining));
        }
    }
}

impl ModelAdapter for LlamaCppServerAdapter {
    type Error = LlamaCppAdapterError;

    fn identity(&self) -> &ModelIdentity {
        &self.profile.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        Ok(Some(ModelRequestPreflight {
            input_tokens: u64::from(self.count_input_tokens(request, cancelled)?),
            counter_identity: if self.profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
                "vllm:/tokenize:full-chat-template-v1"
            } else if self.stable_platform_prefix {
                "llama.cpp:/v1/chat/completions/input_tokens:stable-platform-prefix-v1"
            } else {
                "llama.cpp:/v1/chat/completions/input_tokens"
            }
            .to_owned(),
        }))
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.infer_inner(request, cancelled)
    }

    fn preflight_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        let mut rendered = self.render_summary_continuation(request)?;
        if self.profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
            return Ok(Some(ModelRequestPreflight {
                input_tokens: u64::from(self.vllm_count_rendered(&rendered, cancelled)?),
                counter_identity: "vllm:/tokenize:bound-summary-full-source-v1".into(),
            }));
        }
        if self.profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 {
            let counted = input_count_retry::post_journaled(
                &self.count_client, &rendered.body, &request.request_id.to_string(), cancelled,
                self.stream_journal.as_ref().map(|j|j.path.as_path()),
            )?;
            if counted.status_code != 200 {
                return Err(LlamaCppAdapterError::TokenCountHttpStatus(counted.status_code));
            }
            let input_tokens = counted.body["input_tokens"].as_u64().filter(|n| *n > 0)
                .ok_or(LlamaCppAdapterError::InvalidTokenCountResponse)?;
            return Ok(Some(ModelRequestPreflight {
                input_tokens,
                counter_identity: "llama.cpp:/v1/chat/completions/input_tokens:bound-summary-full-source-v1".into(),
            }));
        }
        rendered.body["action"] = json!("continuation_preflight");
        rendered.body["id"] = rendered.body["continue_from_completion_id"].clone();
        let response = self.control_client.post_json(
            "/v1/chat/completions/control",
            &rendered.body,
            cancelled,
        )?;
        if response.status_code != 200 {
            return Err(LlamaCppAdapterError::TokenCountHttpStatus(
                response.status_code,
            ));
        }
        // The native count route also returns exact bound counts when only
        // the proposed generation allowance exceeds capacity. Let the caller
        // use those counts to allocate/ defer before generation is admitted.
        // Never treat another continuation rejection as a usable count.
        let capacity_count = continuation_capacity_count(
            &response.body, rendered.body["max_tokens"].as_u64().unwrap_or(0),
            u64::from(self.profile.context_size),
        );
        if (response.body["success"] != true && !capacity_count)
            || response.body["continuation"]["version"] != 1
            || response.body["continuation"]["parent_id"]
                != rendered.body["continue_from_completion_id"]
        {
            return Err(LlamaCppAdapterError::ContextContinuation(format!(
                "native continuation preflight rejected: {}",
                response.body
            )));
        }
        let input_tokens = response.body["continuation"]
            .get("input_tokens")
            .and_then(Value::as_u64)
            .filter(|tokens| *tokens > 0)
            .ok_or(LlamaCppAdapterError::InvalidTokenCountResponse)?;
        Ok(Some(ModelRequestPreflight {
            input_tokens,
            counter_identity: "llama.cpp:held-context-append-v1:input_tokens".into(),
        }))
    }

    fn infer_context_summary(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        let rendered = self.render_summary_continuation(request)?;
        // Consume the previous binding before dispatch. A shortening request
        // may extend this new settled response, but replaying the same summary
        // request or replacing any part of its prefix remains invalid.
        self.held_working_context = None;
        let result = self.infer_rendered(request, rendered, cancelled, true);
        let response = match &result {
            Ok(response) => response,
            Err(LlamaCppAdapterError::RejectedSummaryOutput { response, .. }) => response.as_ref(),
            Err(_) => return result,
        };
        if matches!(response.finish_reason, FinishReason::Stop | FinishReason::OutputLimit)
            && response.incomplete_tool_calls.is_empty()
        {
            self.held_working_context = Some(HeldWorkingContext {
                request: request.clone(),
                response: response.message.clone(),
                incomplete_tool_calls: response.incomplete_tool_calls.clone(),
                completion_id: self.last_telemetry.as_ref()
                    .expect("completed telemetry").completion_id.clone(),
            });
        }
        result
    }
}

fn continuation_capacity_count(body: &Value, generation: u64, context: u64) -> bool {
    if body["success"] != false
        || body["message"] != "held context, suffix and generation exceed slot capacity"
    { return false; }
    let c=&body["continuation"];
    let (Some(input),Some(held),Some(cached),Some(suffix),Some(capacity))=(
        c["input_tokens"].as_u64(),c["held_tokens"].as_u64(),c["cached_tokens"].as_u64(),
        c["suffix_tokens"].as_u64(),c["context_tokens"].as_u64(),
    ) else {return false;};
    held>0 && held<=context && cached<=held && capacity==context && generation>0
        && held.checked_add(suffix)==Some(input)
        && input.checked_add(generation).is_some_and(|total|total>context)
}

#[cfg(test)]
mod continuation_count_tests {
    use super::*;
    #[test]
    fn capacity_counts_require_exact_arithmetic_and_known_failure() {
        let valid=json!({"success":false,"message":"held context, suffix and generation exceed slot capacity",
            "continuation":{"input_tokens":34010,"held_tokens":1834,"cached_tokens":1834,"suffix_tokens":32176,"context_tokens":65536}});
        assert!(continuation_capacity_count(&valid,32670,65536));
        assert!(!continuation_capacity_count(&valid,7000,65536));
        assert!(!continuation_capacity_count(&valid,32670,32768));
        for (key,value) in [("input_tokens",json!(34011)),("held_tokens",json!(0)),("cached_tokens",json!(1835)),("suffix_tokens",json!(u64::MAX))] {
            let mut invalid=valid.clone();invalid["continuation"][key]=value;
            assert!(!continuation_capacity_count(&invalid,32670,65536));
        }
        let mut invalid=valid.clone();invalid["message"]=json!("wrong parent");
        assert!(!continuation_capacity_count(&invalid,32670,65536));
    }
}

fn validate_profile(profile: &LlamaCppServerProfile) -> Result<(), LlamaCppAdapterError> {
    profile.identity.validate()?;
    let qualified_transport_identity = matches!(
        (profile.identity.locality, profile.identity.egress_policy,),
        (Locality::SameMachine, EgressPolicy::Offline)
            | (Locality::Remote, EgressPolicy::OwnerAuthorizedSession)
    );
    if !qualified_transport_identity || profile.identity.inference_mode != InferenceMode::Resident {
        return Err(LlamaCppAdapterError::UnsafeIdentity);
    }
    for (name, value) in [
        ("model alias", profile.model_alias.as_str()),
        (
            "expected system fingerprint",
            profile.expected_system_fingerprint.as_str(),
        ),
    ] {
        if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            return Err(LlamaCppAdapterError::InvalidProfileField(name));
        }
    }
    if profile.context_size == 0
        || profile.max_output_bytes == 0
        || profile.max_reasoning_bytes == 0
        || profile.max_tool_calls == 0
    {
        return Err(LlamaCppAdapterError::InvalidProfileField(
            "context and response limits must be nonzero",
        ));
    }
    if profile.request_timeout.is_zero()
        || profile.control_timeout.is_zero()
        || profile.cancellation_settle_timeout.is_zero()
        || profile.poll_interval.is_zero()
        || profile.control_timeout > profile.cancellation_settle_timeout
    {
        return Err(LlamaCppAdapterError::InvalidProfileField(
            "request, control, settle, and poll durations must be bounded",
        ));
    }
    if profile.parallel_tool_calls && !profile.tools_enabled {
        return Err(LlamaCppAdapterError::InvalidProfileField(
            "parallel tool calls require tools",
        ));
    }
    if profile.reasoning_budget_support == LlamaCppReasoningBudgetSupport::PerRequest
        && profile.reasoning_support == LlamaCppReasoningSupport::Disabled
    {
        return Err(LlamaCppAdapterError::InvalidProfileField(
            "reasoning budgets require qualified reasoning support",
        ));
    }
    for name in profile.chat_template_boolean_options.keys() {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(LlamaCppAdapterError::InvalidProfileField(
                "chat template option name",
            ));
        }
    }
    Ok(())
}

struct RenderedRequest {
    append_context: Option<append_context::Pending>,
    body: Value,
    validators: HashMap<String, ToolSchemaValidator>,
}

struct RenderedReasoningControls {
    effort: &'static str,
    budget: Option<u32>,
    chat_template_options: BTreeMap<String, bool>,
}

fn reasoning_effort_name(support: LlamaCppReasoningSupport, requested: ReasoningEffort, disabled: bool) -> Result<&'static str, LlamaCppAdapterError> {
    let effort = if disabled {
        if support == LlamaCppReasoningSupport::HighAndXHigh { "off" } else { "none" }
    } else {
        match (support, requested) {
            (
                LlamaCppReasoningSupport::Disabled | LlamaCppReasoningSupport::NoneAndHigh,
                ReasoningEffort::Low,
            ) => "none",
            (
                LlamaCppReasoningSupport::LowAndHigh | LlamaCppReasoningSupport::LowMediumAndXHigh,
                ReasoningEffort::Low,
            ) => "low",
            (LlamaCppReasoningSupport::HighAndXHigh, ReasoningEffort::Low) => "high",
            (LlamaCppReasoningSupport::LowMediumAndXHigh, ReasoningEffort::High) => "medium",
            (LlamaCppReasoningSupport::LowMediumAndXHigh | LlamaCppReasoningSupport::HighAndXHigh, ReasoningEffort::Max) => "xhigh",
            (
                LlamaCppReasoningSupport::LowAndHigh | LlamaCppReasoningSupport::NoneAndHigh | LlamaCppReasoningSupport::HighAndXHigh,
                ReasoningEffort::High,
            ) => "high",
            _ => return Err(LlamaCppAdapterError::UnsupportedReasoningEffort),
        }
    };
    Ok(effort)
}

fn render_reasoning_controls(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
) -> Result<RenderedReasoningControls, LlamaCppAdapterError> {
    let budget = qualified_reasoning_budget(profile, request)?;
    // A numeric zero does not reliably suppress a template-prefilled thinking
    // start. Bind it to llama.cpp's hard non-thinking controls as well.
    let disabled = budget == Some(0);
    let effort = reasoning_effort_name(profile.reasoning_support, request.reasoning_effort, disabled)?;
    let mut chat_template_options = profile.chat_template_boolean_options.clone();
    if disabled {
        chat_template_options.insert("enable_thinking".to_owned(), false);
    }
    Ok(RenderedReasoningControls {
        effort,
        budget,
        chat_template_options,
    })
}

fn render_request(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
    image_evidence: Option<&EvidenceStore>,
) -> Result<RenderedRequest, LlamaCppAdapterError> {
    render_request_mode(profile, request, image_evidence, false)
}

fn render_request_mode(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
    image_evidence: Option<&EvidenceStore>,
    summary: bool,
) -> Result<RenderedRequest, LlamaCppAdapterError> {
    request.sampling.validate()?;
    if request.messages.is_empty() {
        return Err(LlamaCppAdapterError::EmptyMessages);
    }
    if request.max_output_tokens == 0
        || request.context_budget_tokens == 0
        || request.context_budget_tokens > profile.context_size
        || request.max_output_tokens > request.context_budget_tokens
        || request.summary_reserve_tokens >= request.max_output_tokens
    {
        return Err(LlamaCppAdapterError::InvalidTokenBudget);
    }
    let reasoning = render_reasoning_controls(profile, request)?;
    if !profile.tools_enabled
        && (!request.tools.is_empty() || request.tool_call_constraint.is_some())
    {
        return Err(LlamaCppAdapterError::ToolsNotQualified);
    }
    let response_format = if summary {
        if request.output_constraint.is_none() {
            return Err(LlamaCppAdapterError::OutputConstraintWithToolsNotQualified);
        }
        let mut constrained = request.clone();
        constrained.tools.clear();
        constrained.tool_call_constraint = None;
        structured_output_format(profile, &constrained)?
    } else {
        structured_output_format(profile, request)?
    };
    let validators = compile_tools(&request.tools, profile.tool_schema_limits)?;
    let historical_tool_names =
        validate_historical_tool_names(&request.historical_tool_names, &request.messages)?;
    let messages = render_messages(
        profile,
        request,
        &validators,
        &historical_tool_names,
        image_evidence,
    )?;
    let (tools, exact_call_constrained) = render_generation_tools(request, &validators)?;
    let mut body = Map::new();
    body.insert("model".to_owned(), json!(profile.model_alias));
    body.insert("messages".to_owned(), Value::Array(messages));
    body.insert("stream".to_owned(), Value::Bool(true));
    body.insert("stream_options".to_owned(), json!({"include_usage": true}));
    // Upstream llama.cpp emits request-bound prompt observations on the same SSE.
    // Do not send this vendor option to vLLM, Strata, or legacy held-KV profiles.
    if profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 {
        body.insert("return_progress".to_owned(), Value::Bool(true));
    }
    body.insert("cache_prompt".to_owned(), Value::Bool(true));
    body.insert(
        "max_tokens".to_owned(),
        json!(request.max_output_tokens - request.summary_reserve_tokens),
    );
    body.insert(
        "temperature".to_owned(),
        json!(f64::from(request.sampling.temperature_milli) / 1000.0),
    );
    body.insert(
        "top_p".to_owned(),
        json!(f64::from(request.sampling.top_p_milli) / 1000.0),
    );
    body.insert("reasoning_effort".to_owned(), json!(reasoning.effort));
    if let Some(max_reasoning_tokens) = reasoning.budget {
        body.insert(
            if profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 { "thinking_budget_tokens" } else { "reasoning_budget_tokens" }.to_owned(),
            json!(max_reasoning_tokens),
        );
    }
    body.insert(
        "reasoning_format".to_owned(),
        json!(profile.reasoning_format.as_str()),
    );
    let bounded_output_thinking = profile.reasoning_format == LlamaCppReasoningFormat::Deepseek
        && reasoning.effort != "none"
        && reasoning.chat_template_options.get("enable_thinking") != Some(&false);
    if !reasoning.chat_template_options.is_empty() {
        body.insert(
            "chat_template_kwargs".to_owned(),
            serde_json::to_value(reasoning.chat_template_options)?,
        );
    }
    if profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 {
        body.insert("stream_options".into(), json!({"include_usage":true}));
    }
    if let Some(response_format) = response_format {
        if matches!(profile.wire_protocol, LlamaCppWireProtocol::StrataHeldContextV1 | LlamaCppWireProtocol::VllmOpenAiV1) {
            let schema=if profile.wire_protocol==LlamaCppWireProtocol::VllmOpenAiV1 {
                vllm::generation_schema(&response_format["schema"])
            } else {response_format["schema"].clone()};
            body.insert("response_format".to_owned(), json!({
                "type": "json_schema", "json_schema": {
                    "name": "platform_output", "strict": true, "schema": schema
                }
            }));
        } else if let Some(grammar) =
            bounded_output::grammar(&response_format["schema"], bounded_output_thinking)
        {
            body.insert("grammar".to_owned(), Value::String(grammar));
        } else {
            body.insert("response_format".to_owned(), response_format);
        }
    }
    if !tools.is_empty() {
        body.insert("tools".to_owned(), Value::Array(tools));
        body.insert(
            "tool_choice".to_owned(),
            Value::String(
                if summary {
                    LlamaCppToolChoice::Auto
                } else if exact_call_constrained {
                    LlamaCppToolChoice::Required
                } else {
                    profile.tool_choice
                }
                .as_str()
                .to_owned(),
            ),
        );
        if summary {
            body.insert("tool_choice".into(), Value::String("none".into()));
        }
        body.insert("parse_tool_calls".to_owned(), Value::Bool(!summary));
        body.insert(
            "parallel_tool_calls".to_owned(),
            Value::Bool(profile.parallel_tool_calls && !exact_call_constrained),
        );
    }
    if profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
        vllm::render_controls(&mut body);
        // An explicit, already-validated exact call keeps its const guidance.
        // Ordinary tools retain their complete schemas and use the selected
        // provider's Auto delivery; native validation stays authoritative.
        if exact_call_constrained && !summary
            && let Some(tools)=body.get_mut("tools").and_then(Value::as_array_mut) {
            for tool in tools { tool["function"]["strict"]=json!(true); }
        }
    }
    Ok(RenderedRequest {
        append_context: None,
        body: Value::Object(body),
        validators,
    })
}

fn qualified_reasoning_budget(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
) -> Result<Option<u32>, LlamaCppAdapterError> {
    let Some(max_reasoning_tokens) = request.max_reasoning_tokens else {
        return Ok(None);
    };
    if profile.reasoning_budget_support != LlamaCppReasoningBudgetSupport::PerRequest {
        return Err(LlamaCppAdapterError::UnsupportedReasoningBudget);
    }
    if max_reasoning_tokens > i32::MAX as u32
        || max_reasoning_tokens
            > request
                .max_output_tokens
                .saturating_sub(request.summary_reserve_tokens)
    {
        return Err(LlamaCppAdapterError::InvalidReasoningTokenBudget);
    }
    Ok(Some(max_reasoning_tokens))
}

fn structured_output_format(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
) -> Result<Option<Value>, LlamaCppAdapterError> {
    let Some(constraint) = &request.output_constraint else {
        return Ok(None);
    };
    if !request.tools.is_empty() || request.tool_call_constraint.is_some() {
        return Err(LlamaCppAdapterError::OutputConstraintWithToolsNotQualified);
    }
    ToolSchemaValidator::compile(&constraint.json_schema, profile.tool_schema_limits)
        .map_err(|source| LlamaCppAdapterError::InvalidOutputSchema { source })?;
    Ok(Some(json!({
        "type": "json_object",
        "schema": constraint.json_schema,
    })))
}

fn render_generation_tools(
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
) -> Result<(Vec<Value>, bool), LlamaCppAdapterError> {
    if let Some(constraint) = &request.tool_call_constraint {
        let definition = request
            .tools
            .iter()
            .find(|definition| definition.name == constraint.name)
            .ok_or_else(|| {
                LlamaCppAdapterError::InvalidToolCallConstraint(constraint.name.clone())
            })?;
        validators
            .get(&constraint.name)
            .ok_or_else(|| {
                LlamaCppAdapterError::InvalidToolCallConstraint(constraint.name.clone())
            })?
            .validate(&constraint.arguments)
            .map_err(|source| LlamaCppAdapterError::InvalidToolArguments {
                tool: constraint.name.clone(),
                source,
            })?;
        let description = format!(
            "{}\nController-evidenced exact next call; the const schema is the only admitted argument object for this generation.",
            definition.description
        );
        return Ok((
            vec![json!({
                "type": "function",
                "function": {
                    "name": definition.name,
                    "description": description,
                    "parameters": constraint.exact_input_schema(),
                }
            })],
            true,
        ));
    }
    Ok((
        request
            .tools
            .iter()
            .map(|tool| {
                let compact = local_ai_core::tool_presentation::var("LOCAL_AI_COMPACT_TOOL_SCHEMAS").as_deref() == Ok("1")
                    && !local_ai_core::tool_numbered::is_numbered(tool);
                let presentation = if compact {
                    local_ai_core::tool_compact::readable_definition(tool)
                } else {
                    tool.clone()
                };
                let schema = local_ai_core::tool_numbered::wire_schema(&presentation.input_schema);
                let schema = expose_xml_union_parameters(&schema);
                let schema = if compact {
                    local_ai_core::tool_compact::compact_schema(&schema)
                } else {
                    schema
                };
                json!({
                    "type": "function",
                    "function": {
                        "name": presentation.name,
                        "description": presentation.description,
                        "parameters": schema,
                    }
                })
            })
            .collect(),
        false,
    ))
}

// Qwen's XML parser enumerates root properties rather than object-union
// branches. Expose their union and common required fields on the wire while
// retaining every original branch and the canonical controller validator.
// Closed branches make these extra constraints redundant, not a new contract.
fn expose_xml_union_parameters(schema: &Value) -> Value {
    local_ai_core::tool_compact::expose_xml_parameters(schema)
}

fn compile_tools(
    tools: &[ToolDefinition],
    limits: ToolSchemaLimits,
) -> Result<HashMap<String, ToolSchemaValidator>, LlamaCppAdapterError> {
    let mut compiled = HashMap::with_capacity(tools.len());
    for tool in tools {
        if tool.name.is_empty()
            || tool.name.len() > 128
            || !tool
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            || tool.description.len() > 16 * 1024
        {
            return Err(LlamaCppAdapterError::InvalidToolDefinition(
                tool.name.clone(),
            ));
        }
        let validator =
            ToolSchemaValidator::compile(&tool.input_schema, limits).map_err(|source| {
                LlamaCppAdapterError::InvalidToolSchema {
                    tool: tool.name.clone(),
                    source,
                }
            })?;
        if compiled.insert(tool.name.clone(), validator).is_some() {
            return Err(LlamaCppAdapterError::DuplicateTool(tool.name.clone()));
        }
    }
    Ok(compiled)
}

fn render_messages(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    historical_tool_names: &HashSet<&str>,
    image_evidence: Option<&EvidenceStore>,
) -> Result<Vec<Value>, LlamaCppAdapterError> {
    let mut rendered = Vec::with_capacity(request.messages.len());
    let mut outstanding = HashSet::new();
    let latest_browser_result = latest_browser_result_index(request);
    for (index, message) in request.messages.iter().enumerate() {
        match message.role {
            ModelRole::System | ModelRole::User => {
                reject_metadata(message, index)?;
                rendered.push(json!({
                    "role": role_name(message.role),
                    "content": input_content(profile, image_evidence, message, index)?,
                }));
            }
            ModelRole::Assistant => {
                let content = text_content(message, index)?;
                if message.reasoning_content.is_some()
                    && profile.reasoning_support == LlamaCppReasoningSupport::Disabled
                {
                    return Err(LlamaCppAdapterError::UnsupportedReasoningHistory { index });
                }
                let mut value = Map::new();
                value.insert("role".to_owned(), Value::String("assistant".to_owned()));
                value.insert("content".to_owned(), Value::String(content));
                if let Some(reasoning) = &message.reasoning_content {
                    if reasoning.len() > profile.max_reasoning_bytes {
                        return Err(LlamaCppAdapterError::ReasoningTooLarge);
                    }
                    value.insert(
                        "reasoning_content".to_owned(),
                        Value::String(reasoning.clone()),
                    );
                }
                if !message.tool_calls.is_empty() {
                    if !profile.tools_enabled {
                        return Err(LlamaCppAdapterError::ToolsNotQualified);
                    }
                    if message.tool_calls.len() > profile.max_tool_calls {
                        return Err(LlamaCppAdapterError::TooManyToolCalls);
                    }
                    let mut calls = Vec::with_capacity(message.tool_calls.len());
                    for call in &message.tool_calls {
                        validate_historical_call(call, validators, historical_tool_names)?;
                        if !outstanding.insert(call.call_id) {
                            return Err(LlamaCppAdapterError::DuplicateCallId(call.call_id));
                        }
                        calls.push(json!({
                            "id": call.call_id.to_string(),
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": serde_json::to_string(&call.arguments)?,
                            }
                        }));
                    }
                    value.insert("tool_calls".to_owned(), Value::Array(calls));
                }
                rendered.push(Value::Object(value));
            }
            ModelRole::Tool => {
                if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
                    return Err(LlamaCppAdapterError::UnsupportedMessage { index });
                }
                let [ContentPart::ToolResult { call_id, result }] = message.content.as_slice()
                else {
                    return Err(LlamaCppAdapterError::UnsupportedMessage { index });
                };
                if !outstanding.remove(call_id) {
                    return Err(LlamaCppAdapterError::UnknownToolResult(*call_id));
                }
                rendered.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id.to_string(),
                    "content": serde_json::to_string(result)?,
                }));
                if profile.identity.multimodal_enabled
                    && latest_browser_result == Some(index)
                    && let Some(image) = browser_image_message(image_evidence, result)?
                {
                    rendered.push(image);
                }
            }
        }
    }
    if let Some(call_id) = outstanding.into_iter().next() {
        return Err(LlamaCppAdapterError::MissingToolResult(call_id));
    }
    Ok(rendered)
}

fn browser_image_message(
    evidence: Option<&EvidenceStore>,
    result: &Value,
) -> Result<Option<Value>, LlamaCppAdapterError> {
    if let Some(image) = result.pointer("/output/desktop_image").or_else(|| result.get("desktop_image")) {
        if image["source"] != "owner-authorized-desktop"
            || image["sha256"] != image["evidence_sha256"]
            || image["media_type"] != "image/jpeg"
        {return Err(LlamaCppAdapterError::InvalidImageEvidence)}
        let digest:Sha256Digest=serde_json::from_value(image["evidence_sha256"].clone())?;
        let pixels=image_content(evidence,digest,"image/jpeg")?;
        return Ok(Some(json!({"role":"user","content":[
            {"type":"text","text":format!("Authorized desktop screenshot from the preceding tool result (evidence {digest}).")},pixels
        ]})))
    }
    let Some(snapshot) = screenshot_snapshot(result) else {
        return Ok(None);
    };
    let Some(digest) = snapshot
        .get("screenshot_evidence_sha256")
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let digest: Sha256Digest = serde_json::from_value(digest.clone())?;
    if snapshot.get("screenshot_sha256") != snapshot.get("screenshot_evidence_sha256") {
        return Err(LlamaCppAdapterError::InvalidImageEvidence);
    }
    let image = image_content(evidence, digest, "image/png")?;
    Ok(Some(json!({"role":"user", "content":[
        {"type":"text", "text":format!("Screenshot from the preceding browser result (evidence {digest}).")},image
    ]})))
}

fn latest_browser_result_index(request: &ModelRequest) -> Option<usize> {
    let mut browser_calls = HashSet::new();
    let mut latest = None;
    for (index, message) in request.messages.iter().enumerate() {
        for call in &message.tool_calls {
            if matches!(
                call.name.as_str(),
                "browser"
                    | "browser.capture"
                    | "browser_capture"
                    | "browser.action"
                    | "browser_action"
                    | "browser.navigate"
                    | "browser_navigate"
                    | "browser.click"
                    | "browser_click"
                    | "browser.session.start"
                    | "browser_session_start"
                    | "browser.session.close"
                    | "browser_session_close"
            ) {
                browser_calls.insert(call.call_id);
            }
        }
        if message.role == ModelRole::Tool
            && let [ContentPart::ToolResult { call_id, .. }] = message.content.as_slice()
            && browser_calls.contains(call_id)
        {
            latest = Some(index);
        }
    }
    latest
}

fn screenshot_snapshot(result: &Value) -> Option<&Value> {
    if !matches!(result.get("status").and_then(Value::as_str), Some("passed" | "captured")) {
        return None;
    }
    result
        .pointer("/output/snapshot")
        .or_else(|| result.pointer("/output/initial_snapshot"))
}

fn input_content(
    profile: &LlamaCppServerProfile,
    evidence: Option<&EvidenceStore>,
    message: &ModelMessage,
    index: usize,
) -> Result<Value, LlamaCppAdapterError> {
    if !message
        .content
        .iter()
        .any(|part| matches!(part, ContentPart::Image { .. }))
    {
        return Ok(Value::String(text_content(message, index)?));
    }
    if !profile.identity.multimodal_enabled || message.role != ModelRole::User {
        return Err(LlamaCppAdapterError::MultimodalNotQualified);
    }
    message
        .content
        .iter()
        .map(|part| match part {
            ContentPart::Text(text) => Ok(json!({"type":"text", "text":text})),
            ContentPart::Image {
                evidence_sha256,
                media_type,
            } => image_content(evidence, *evidence_sha256, media_type),
            _ => Err(LlamaCppAdapterError::UnsupportedMessage { index }),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

fn image_content(
    evidence: Option<&EvidenceStore>,
    digest: Sha256Digest,
    media_type: &str,
) -> Result<Value, LlamaCppAdapterError> {
    let store = evidence.ok_or(LlamaCppAdapterError::MultimodalNotQualified)?;
    let receipt = store.verify(digest)?;
    let bytes = store.read_verified(digest, receipt.bytes, 16 * 1024 * 1024)?;
    let valid = match media_type {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        _ => false,
    };
    if !valid {
        return Err(LlamaCppAdapterError::InvalidImageEvidence);
    }
    Ok(
        json!({"type":"image_url", "image_url":{"url":format!("data:{media_type};base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes))}}),
    )
}

fn reject_metadata(message: &ModelMessage, index: usize) -> Result<(), LlamaCppAdapterError> {
    if message.reasoning_content.is_some() || !message.tool_calls.is_empty() {
        return Err(LlamaCppAdapterError::UnsupportedMessage { index });
    }
    Ok(())
}

fn text_content(message: &ModelMessage, index: usize) -> Result<String, LlamaCppAdapterError> {
    let mut text = String::new();
    for part in &message.content {
        match part {
            ContentPart::Text(value) => text.push_str(value),
            ContentPart::Image { .. } | ContentPart::Video { .. } => {
                return Err(LlamaCppAdapterError::MultimodalNotQualified);
            }
            ContentPart::ToolResult { .. } => {
                return Err(LlamaCppAdapterError::UnsupportedMessage { index });
            }
        }
    }
    Ok(text)
}

fn validate_historical_call(
    call: &ToolCallProposal,
    validators: &HashMap<String, ToolSchemaValidator>,
    historical_tool_names: &HashSet<&str>,
) -> Result<(), LlamaCppAdapterError> {
    if validators.contains_key(&call.name) || historical_tool_names.contains(call.name.as_str()) {
        Ok(())
    } else {
        Err(LlamaCppAdapterError::UndeclaredTool(call.name.clone()))
    }
}

fn validate_historical_tool_names<'a>(
    names: &'a [String],
    messages: &[ModelMessage],
) -> Result<HashSet<&'a str>, LlamaCppAdapterError> {
    if names.len() > 128 {
        return Err(LlamaCppAdapterError::TooManyHistoricalToolNames);
    }
    let mut validated = HashSet::with_capacity(names.len());
    for name in names {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(LlamaCppAdapterError::InvalidHistoricalToolName(
                name.clone(),
            ));
        }
        if !validated.insert(name.as_str()) {
            return Err(LlamaCppAdapterError::DuplicateHistoricalToolName(
                name.clone(),
            ));
        }
    }
    let present = messages
        .iter()
        .flat_map(|message| &message.tool_calls)
        .map(|call| call.name.as_str())
        .collect::<HashSet<_>>();
    for name in names {
        if !present.contains(name.as_str()) {
            return Err(LlamaCppAdapterError::HistoricalToolNameAbsent(name.clone()));
        }
    }
    Ok(validated)
}

const fn role_name(role: ModelRole) -> &'static str {
    match role {
        ModelRole::System => "system",
        ModelRole::User => "user",
        ModelRole::Assistant => "assistant",
        ModelRole::Tool => "tool",
    }
}

pub mod live_observation;

#[derive(Debug, Deserialize)]
struct StreamChunk {
    id: String,
    model: String,
    #[serde(default)]
    system_fingerprint: Option<String>,
    #[serde(default)]
    choices: Vec<StreamChoice>,
    #[serde(default)]
    usage: Option<StreamUsage>,
    #[serde(default)]
    timings: Option<StreamTimings>,
    #[serde(default, deserialize_with = "optional_prompt_progress")]
    prompt_progress: Option<PromptProgress>,
}

// Optional telemetry must never turn an otherwise valid response into a failure.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct PromptProgress {
    total: u64,
    cache: u64,
    processed: u64,
    time_ms: u64,
}
impl PromptProgress {
    fn valid(self) -> bool {
        self.total > 0 && self.cache <= self.processed && self.processed <= self.total
    }
}
fn optional_prompt_progress<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<PromptProgress>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(serde_json::from_value::<PromptProgress>(value).ok().filter(|p| p.valid()))
}

#[derive(Debug, Deserialize)]
struct StreamChoice {
    index: u32,
    #[serde(default)]
    finish_reason: Option<String>,
    #[serde(default)]
    delta: StreamDelta,
}

#[derive(Debug, Default, Deserialize)]
struct StreamDelta {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default, alias = "reasoning")]
    reasoning_content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<StreamToolCall>,
}

#[derive(Debug, Deserialize)]
struct StreamToolCall {
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    function: Option<StreamFunction>,
}

#[derive(Debug, Deserialize)]
struct StreamFunction {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
struct StreamUsage {
    prompt_tokens: u64,
    completion_tokens: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
struct StreamTimings {
    cache_n: u64,
    prompt_n: u64,
    predicted_n: u64,
    prompt_ms: f64,
    predicted_ms: f64,
}

#[derive(Default)]
struct ToolAccumulator {
    provider_id: Option<String>,
    name: String,
    arguments: String,
}

struct ParsedStream {
    completion_id: String,
    system_fingerprint: String,
    content: String,
    reasoning: Option<String>,
    tool_calls: Vec<ToolCallProposal>,
    incomplete_tool_calls: Vec<IncompleteToolCall>,
    usage: TokenUsage,
    timings: Option<LlamaCppTimings>,
    finish_reason: FinishReason,
}

#[derive(Default)]
struct StreamAccumulator {
    completion_id: Option<String>,
    fingerprint: Option<String>,
    content: String,
    reasoning: String,
    tool_calls: BTreeMap<usize, ToolAccumulator>,
    usage: Option<StreamUsage>,
    timings: Option<StreamTimings>,
    prompt_progress: Option<PromptProgress>,
    finish: Option<FinishReason>,
}

fn parse_stream(
    profile: &LlamaCppServerProfile,
    request: &ModelRequest,
    validators: &HashMap<String, ToolSchemaValidator>,
    events: &[String],
    recover_history: bool,
    recover_owner_proposals: bool,
) -> Result<ParsedStream, LlamaCppAdapterError> {
    let mut state = StreamAccumulator::default();
    for event in events {
        let value: Value = serde_json::from_str(event)?;
        if let Some(error) = value.get("error") {
            // OpenAI-compatible servers can report request/grammar errors
            // inside an HTTP-200 SSE stream. Surface the actual bounded error
            // rather than disguising it as a missing completion `id`.
            let message = error.get("message").and_then(Value::as_str)
                .or_else(|| error.as_str()).unwrap_or("unspecified provider error");
            return Err(LlamaCppAdapterError::ProviderStreamError(
                message.chars().take(2048).collect(),
            ));
        }
        let chunk: StreamChunk = serde_json::from_value(value)?;
        state.consume_chunk(profile, chunk)?;
    }
    state.finish(request, validators, recover_history, recover_owner_proposals)
}

impl StreamAccumulator {
    fn consume_chunk(
        &mut self,
        profile: &LlamaCppServerProfile,
        chunk: StreamChunk,
    ) -> Result<(), LlamaCppAdapterError> {
        if chunk.id.is_empty() || chunk.id.len() > 512 {
            return Err(LlamaCppAdapterError::InvalidCompletionId);
        }
        stable_field(&mut self.completion_id, chunk.id, "completion id")?;
        if chunk.model != profile.model_alias {
            return Err(LlamaCppAdapterError::ResponseModelMismatch {
                expected: profile.model_alias.clone(),
                observed: chunk.model,
            });
        }
        if let Some(observed) = chunk.system_fingerprint {
            if observed != profile.expected_system_fingerprint {
                return Err(LlamaCppAdapterError::SystemFingerprintMismatch {
                    expected: profile.expected_system_fingerprint.clone(),
                    observed,
                });
            }
            stable_field(&mut self.fingerprint, observed, "system fingerprint")?;
        } else if profile.wire_protocol != LlamaCppWireProtocol::VllmOpenAiV1 {
            return Err(LlamaCppAdapterError::MissingSystemFingerprint);
        }
        if profile.wire_protocol == LlamaCppWireProtocol::LlamaCppOpenAiV1 {
            if let Some(progress) = chunk.prompt_progress {
                let monotonic = self.prompt_progress.is_none_or(|previous|
                    previous.total == progress.total && previous.cache == progress.cache
                    && previous.processed <= progress.processed && previous.time_ms <= progress.time_ms);
                if progress.total <= u64::from(profile.context_size) && monotonic {
                    self.prompt_progress = Some(progress);
                }
            }
        }
        if let Some(observed) = chunk.usage {
            if profile.wire_protocol == LlamaCppWireProtocol::VllmOpenAiV1 {
                // HyperQwen streams cumulative usage. Require an unchanged
                // prompt and monotonic completion count, not fabricated timings.
                if self.usage.is_some_and(|previous|
                    previous.prompt_tokens != observed.prompt_tokens ||
                    previous.completion_tokens > observed.completion_tokens)
                {
                    return Err(LlamaCppAdapterError::ContextContinuation(
                        "vLLM cumulative usage changed prompt or regressed".into()));
                }
                self.usage = Some(observed);
            } else {
                set_once(&mut self.usage, observed, "usage")?;
            }
        }
        if let Some(observed) = chunk.timings {
            set_once(&mut self.timings, observed, "timings")?;
        }
        if chunk.choices.is_empty() {
            if chunk.usage.is_none() && chunk.timings.is_none() {
                return Err(LlamaCppAdapterError::EmptyChoiceChunk);
            }
            return Ok(());
        }
        let [choice] = chunk.choices.as_slice() else {
            return Err(LlamaCppAdapterError::MultipleChoices);
        };
        self.consume_choice(profile, choice)
    }

    fn consume_choice(
        &mut self,
        profile: &LlamaCppServerProfile,
        choice: &StreamChoice,
    ) -> Result<(), LlamaCppAdapterError> {
        if choice.index != 0 {
            return Err(LlamaCppAdapterError::UnexpectedChoiceIndex(choice.index));
        }
        if self.finish.is_some()
            && (choice.delta.role.is_some()
                || choice.delta.content.is_some()
                || choice.delta.reasoning_content.is_some()
                || !choice.delta.tool_calls.is_empty())
        {
            return Err(LlamaCppAdapterError::DataAfterFinish);
        }
        if let Some(role) = &choice.delta.role
            && role != "assistant"
        {
            return Err(LlamaCppAdapterError::UnexpectedDeltaRole(role.clone()));
        }
        if let Some(delta) = &choice.delta.content {
            append_bounded(
                &mut self.content,
                delta,
                profile.max_output_bytes,
                LlamaCppAdapterError::OutputTooLarge,
            )?;
        }
        if let Some(delta) = &choice.delta.reasoning_content {
            if profile.reasoning_support == LlamaCppReasoningSupport::Disabled {
                if !delta.trim().is_empty() {
                    return Err(LlamaCppAdapterError::UnexpectedReasoning);
                }
            } else {
                append_bounded(
                    &mut self.reasoning,
                    delta,
                    profile.max_reasoning_bytes,
                    LlamaCppAdapterError::ReasoningTooLarge,
                )?;
            }
        }
        for delta in &choice.delta.tool_calls {
            self.consume_tool_delta(profile, delta)?;
        }
        if let Some(reason) = &choice.finish_reason {
            let mapped = match reason.as_str() {
                "stop" => FinishReason::Stop,
                "tool_calls" => FinishReason::ToolCalls,
                "length" => FinishReason::OutputLimit,
                _ => {
                    return Err(LlamaCppAdapterError::UnsupportedFinishReason(
                        reason.clone(),
                    ));
                }
            };
            set_once(&mut self.finish, mapped, "finish reason")?;
        }
        Ok(())
    }

    fn consume_tool_delta(
        &mut self,
        profile: &LlamaCppServerProfile,
        delta: &StreamToolCall,
    ) -> Result<(), LlamaCppAdapterError> {
        if !profile.tools_enabled {
            return Err(LlamaCppAdapterError::ToolsNotQualified);
        }
        if delta.index >= profile.max_tool_calls {
            return Err(LlamaCppAdapterError::TooManyToolCalls);
        }
        if let Some(kind) = &delta.kind
            && kind != "function"
        {
            return Err(LlamaCppAdapterError::UnsupportedToolType(kind.clone()));
        }
        let state = self.tool_calls.entry(delta.index).or_default();
        if let Some(provider_id) = &delta.id {
            if provider_id.is_empty() || provider_id.len() > 512 {
                return Err(LlamaCppAdapterError::InvalidProviderCallId);
            }
            stable_field(
                &mut state.provider_id,
                provider_id.clone(),
                "provider call id",
            )?;
        }
        if let Some(function) = &delta.function {
            if let Some(name) = &function.name {
                append_bounded(
                    &mut state.name,
                    name,
                    128,
                    LlamaCppAdapterError::InvalidGeneratedToolName,
                )?;
            }
            if let Some(arguments) = &function.arguments {
                append_bounded(
                    &mut state.arguments,
                    arguments,
                    profile.tool_schema_limits.max_argument_bytes,
                    LlamaCppAdapterError::GeneratedArgumentsTooLarge,
                )?;
            }
        }
        Ok(())
    }

    fn finish(
        self,
        request: &ModelRequest,
        validators: &HashMap<String, ToolSchemaValidator>,
        recover_history: bool,
        recover_owner_proposals: bool,
    ) -> Result<ParsedStream, LlamaCppAdapterError> {
        let finish_reason = self
            .finish
            .ok_or(LlamaCppAdapterError::MissingFinishReason)?;
        let completion_id = self
            .completion_id
            .ok_or(LlamaCppAdapterError::MissingCompletionId)?;
        let system_fingerprint = self
            .fingerprint
            .ok_or(LlamaCppAdapterError::MissingSystemFingerprint)?;
        let usage = reconcile_usage(self.usage, self.timings, request)?;
        let (tool_calls, incomplete_tool_calls) =
            build_tool_calls(self.tool_calls, validators, finish_reason,
                if recover_history { &request.historical_tool_names } else { &[] },
                recover_owner_proposals)?;
        validate_finish_tools(finish_reason, &tool_calls)?;
        let timings = self.timings.map(llama_timings);
        Ok(ParsedStream {
            completion_id,
            system_fingerprint,
            content: self.content,
            reasoning: (!self.reasoning.is_empty()).then_some(self.reasoning),
            tool_calls,
            incomplete_tool_calls,
            usage,
            timings,
            finish_reason,
        })
    }
}

fn reconcile_usage(
    declared: Option<StreamUsage>,
    timings: Option<StreamTimings>,
    request: &ModelRequest,
) -> Result<TokenUsage, LlamaCppAdapterError> {
    let declared = declared.map(|value| TokenUsage {
        input_tokens: value.prompt_tokens,
        output_tokens: value.completion_tokens,
    });
    let timed = if let Some(value) = timings {
        Some(TokenUsage {
            input_tokens: value
                .cache_n
                .checked_add(value.prompt_n)
                .ok_or(LlamaCppAdapterError::UsageOverflow)?,
            output_tokens: value.predicted_n,
        })
    } else {
        None
    };
    let usage = match (declared, timed) {
        (Some(declared), Some(timed)) if declared != timed => {
            return Err(LlamaCppAdapterError::UsageMismatch { declared, timed });
        }
        (Some(declared), _) => declared,
        (None, Some(timed)) => timed,
        (None, None) => return Err(LlamaCppAdapterError::MissingUsage),
    };
    let total = usage
        .input_tokens
        .checked_add(usage.output_tokens)
        .ok_or(LlamaCppAdapterError::UsageOverflow)?;
    if usage.output_tokens
        > u64::from(
            request
                .max_output_tokens
                .saturating_sub(request.summary_reserve_tokens),
        )
        || total > u64::from(request.context_budget_tokens)
    {
        return Err(LlamaCppAdapterError::UsageExceedsBudget);
    }
    Ok(usage)
}

fn build_tool_calls(
    mut calls: BTreeMap<usize, ToolAccumulator>,
    validators: &HashMap<String, ToolSchemaValidator>,
    finish_reason: FinishReason,
    recoverable_history: &[String],
    recover_owner_proposals: bool,
) -> Result<(Vec<ToolCallProposal>, Vec<IncompleteToolCall>), LlamaCppAdapterError> {
    if finish_reason == FinishReason::OutputLimit && calls.len() == 1 {
        let call = calls
            .remove(&0)
            .ok_or(LlamaCppAdapterError::SparseToolCallIndexes)?;
        if call.name.is_empty() {
            return Err(LlamaCppAdapterError::InvalidGeneratedToolName);
        }
        if !validators.contains_key(&call.name) && !recoverable_history.contains(&call.name)
            && !(recover_owner_proposals && valid_recoverable_tool_name(&call.name)) {
            return Err(LlamaCppAdapterError::UndeclaredTool(call.name));
        }
        return match serde_json::from_str::<Value>(&call.arguments) {
            Ok(_) => Ok((Vec::new(), Vec::new())),
            Err(source) if source.is_eof() && !call.arguments.is_empty() => Ok((
                Vec::new(),
                vec![IncompleteToolCall {
                    call_id: MessageId::new(),
                    name: call.name,
                    arguments_sha256: Sha256Digest::hash(call.arguments.as_bytes()),
                    arguments_bytes: u64::try_from(call.arguments.len()).unwrap_or(u64::MAX),
                    arguments: call.arguments,
                }],
            )),
            Err(source) if source.is_eof() => Ok((Vec::new(), Vec::new())),
            Err(source) => Err(LlamaCppAdapterError::InvalidGeneratedArgumentsJson {
                tool: call.name,
                source,
            }),
        };
    }
    let mut proposals = Vec::with_capacity(calls.len());
    for expected_index in 0..calls.len() {
        let call = calls
            .remove(&expected_index)
            .ok_or(LlamaCppAdapterError::SparseToolCallIndexes)?;
        if call.name.is_empty() {
            return Err(LlamaCppAdapterError::InvalidGeneratedToolName);
        }
        if !validators.contains_key(&call.name) && !recoverable_history.contains(&call.name)
            && !(recover_owner_proposals && valid_recoverable_tool_name(&call.name)) {
            return Err(LlamaCppAdapterError::UndeclaredTool(call.name));
        }
        let arguments: Value = serde_json::from_str(&call.arguments).map_err(|source| {
            LlamaCppAdapterError::InvalidGeneratedArgumentsJson {
                tool: call.name.clone(),
                source,
            }
        })?;
        proposals.push(ToolCallProposal {
            call_id: MessageId::new(),
            name: call.name,
            arguments,
        });
    }
    Ok((proposals, Vec::new()))
}

fn valid_recoverable_tool_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn validate_finish_tools(
    finish_reason: FinishReason,
    proposals: &[ToolCallProposal],
) -> Result<(), LlamaCppAdapterError> {
    match finish_reason {
        FinishReason::ToolCalls if proposals.is_empty() => {
            return Err(LlamaCppAdapterError::FinishToolMismatch);
        }
        FinishReason::Stop | FinishReason::OutputLimit if !proposals.is_empty() => {
            return Err(LlamaCppAdapterError::FinishToolMismatch);
        }
        _ => {}
    }
    Ok(())
}

const fn llama_timings(value: StreamTimings) -> LlamaCppTimings {
    LlamaCppTimings {
        cache_tokens: value.cache_n,
        prompt_tokens: value.prompt_n,
        predicted_tokens: value.predicted_n,
        prompt_milliseconds: value.prompt_ms,
        predicted_milliseconds: value.predicted_ms,
    }
}

fn append_bounded(
    target: &mut String,
    value: &str,
    limit: usize,
    error: LlamaCppAdapterError,
) -> Result<(), LlamaCppAdapterError> {
    let Some(projected) = target.len().checked_add(value.len()) else {
        return Err(error);
    };
    if projected > limit {
        return Err(error);
    }
    target.push_str(value);
    Ok(())
}

fn stable_field(
    target: &mut Option<String>,
    value: String,
    field: &'static str,
) -> Result<(), LlamaCppAdapterError> {
    match target {
        Some(previous) if previous != &value => Err(LlamaCppAdapterError::UnstableStreamField {
            field,
            previous: previous.clone(),
            observed: value,
        }),
        Some(_) => Ok(()),
        None => {
            *target = Some(value);
            Ok(())
        }
    }
}

fn set_once<T: PartialEq + Copy>(
    target: &mut Option<T>,
    value: T,
    field: &'static str,
) -> Result<(), LlamaCppAdapterError> {
    if target.replace(value).is_some() {
        return Err(LlamaCppAdapterError::DuplicateStreamField(field));
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum LlamaCppAdapterError {
    #[error("held-context continuation failed: {0}")]
    ContextContinuation(String),
    #[error(transparent)]
    Identity(#[from] ModelIdentityError),
    #[error(
        "resident llama.cpp adapter requires same-machine/offline or remote/owner-authorized-session identity"
    )]
    UnsafeIdentity,
    #[error("multimodal inference is not qualified for this adapter")]
    MultimodalNotQualified,
    #[error("image evidence is missing, corrupt, or has an unsupported media type")]
    InvalidImageEvidence,
    #[error(transparent)]
    ImageEvidence(#[from] local_ai_store::EvidenceError),
    #[error("invalid llama.cpp profile field: {0}")]
    InvalidProfileField(&'static str),
    #[error(transparent)]
    Transport(#[from] UnixSseError),
    #[error("invalid live stream journal target or byte limit")]
    InvalidStreamJournal,
    #[error("inference provider rejected the streamed request: {0}")]
    ProviderStreamError(String),
    #[error("generated structured output violates the full native schema: {source}")]
    InvalidGeneratedOutput { source: ToolSchemaError },
    #[error("live stream journal I/O failed: {0}")]
    StreamJournalIo(std::io::Error),
    #[error("inference session cleanup failed after {inference}: {cleanup}")]
    SessionCleanup { inference: String, cleanup: String },
    #[error(transparent)]
    Sampling(#[from] local_ai_core::SamplingParametersError),
    #[error("model request has no messages")]
    EmptyMessages,
    #[error("invalid request output/context token budget")]
    InvalidTokenBudget,
    #[error("requested reasoning effort is not qualified by this profile")]
    UnsupportedReasoningEffort,
    #[error("requested reasoning budget is not qualified by this profile")]
    UnsupportedReasoningBudget,
    #[error("reasoning token budget exceeds the request or runtime bound")]
    InvalidReasoningTokenBudget,
    #[error("tools are not qualified by this profile")]
    ToolsNotQualified,
    #[error("invalid tool definition: {0}")]
    InvalidToolDefinition(String),
    #[error("duplicate tool definition: {0}")]
    DuplicateTool(String),
    #[error("exact tool-call constraint references undeclared tool: {0}")]
    InvalidToolCallConstraint(String),
    #[error("invalid schema for tool {tool}: {source}")]
    InvalidToolSchema {
        tool: String,
        #[source]
        source: ToolSchemaError,
    },
    #[error("invalid structured-output schema: {source}")]
    InvalidOutputSchema {
        #[source]
        source: ToolSchemaError,
    },
    #[error("structured text output and tool-call generation are not jointly qualified")]
    OutputConstraintWithToolsNotQualified,
    #[error("message {index} has content or metadata unsupported for its role")]
    UnsupportedMessage { index: usize },
    #[error("message {index} contains reasoning history unsupported by this profile")]
    UnsupportedReasoningHistory { index: usize },
    #[error("reasoning exceeds the profile byte limit")]
    ReasoningTooLarge,
    #[error("too many tool calls")]
    TooManyToolCalls,
    #[error("historical tool-name count exceeds the limit of 128")]
    TooManyHistoricalToolNames,
    #[error("historical tool name is invalid: {0}")]
    InvalidHistoricalToolName(String),
    #[error("historical tool name is duplicated: {0}")]
    DuplicateHistoricalToolName(String),
    #[error("historical tool name does not occur in retained assistant history: {0}")]
    HistoricalToolNameAbsent(String),
    #[error("duplicate historical tool-call id: {0}")]
    DuplicateCallId(MessageId),
    #[error("tool result references unknown call id: {0}")]
    UnknownToolResult(MessageId),
    #[error("historical tool call has no result: {0}")]
    MissingToolResult(MessageId),
    #[error("tool is not declared in this request: {0}")]
    UndeclaredTool(String),
    #[error("arguments for tool {tool} are invalid: {source}")]
    InvalidToolArguments {
        tool: String,
        #[source]
        source: ToolSchemaError,
    },
    #[error("settled summary output was rejected: {detail}")]
    RejectedSummaryOutput { detail: String, response: Box<ModelResponse> },
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("stream response model mismatch: expected {expected}, observed {observed}")]
    ResponseModelMismatch { expected: String, observed: String },
    #[error("stream response omitted the system fingerprint")]
    MissingSystemFingerprint,
    #[error("stream system fingerprint mismatch: expected {expected}, observed {observed}")]
    SystemFingerprintMismatch { expected: String, observed: String },
    #[error("stream chunk has no choice, usage, or timings")]
    EmptyChoiceChunk,
    #[error("stream returned more than one choice")]
    MultipleChoices,
    #[error("stream returned unexpected choice index {0}")]
    UnexpectedChoiceIndex(u32),
    #[error("stream returned delta data after finish")]
    DataAfterFinish,
    #[error("stream returned unexpected delta role: {0}")]
    UnexpectedDeltaRole(String),
    #[error("assistant output exceeds the profile byte limit")]
    OutputTooLarge,
    #[error("profile returned unqualified reasoning")]
    UnexpectedReasoning,
    #[error("stream returned unsupported tool type: {0}")]
    UnsupportedToolType(String),
    #[error("stream returned invalid provider tool-call id")]
    InvalidProviderCallId,
    #[error("stream returned an invalid generated tool name")]
    InvalidGeneratedToolName,
    #[error("streamed tool arguments exceed the profile byte limit")]
    GeneratedArgumentsTooLarge,
    #[error("stream returned unsupported finish reason: {0}")]
    UnsupportedFinishReason(String),
    #[error("stream omitted finish reason")]
    MissingFinishReason,
    #[error("stream omitted completion id")]
    MissingCompletionId,
    #[error("stream returned an empty or oversized completion id")]
    InvalidCompletionId,
    #[error("stream field {field} changed from {previous} to {observed}")]
    UnstableStreamField {
        field: &'static str,
        previous: String,
        observed: String,
    },
    #[error("stream returned duplicate singleton field: {0}")]
    DuplicateStreamField(&'static str),
    #[error("token usage overflow")]
    UsageOverflow,
    #[error("stream omitted token usage and timings")]
    MissingUsage,
    #[error("declared usage {declared:?} disagrees with timings {timed:?}")]
    UsageMismatch {
        declared: TokenUsage,
        timed: TokenUsage,
    },
    #[error("runtime token usage exceeds the admitted request budget")]
    UsageExceedsBudget,
    #[error("token-count endpoint returned HTTP status {0}")]
    TokenCountHttpStatus(u16),
    #[error("token-count endpoint returned no valid input token count")]
    InvalidTokenCountResponse,
    #[error("runtime input token count exceeds the controller integer range")]
    TokenCountOverflow,
    #[error("streamed tool calls use sparse indexes")]
    SparseToolCallIndexes,
    #[error("generated arguments for tool {tool} are not JSON: {source}")]
    InvalidGeneratedArgumentsJson {
        tool: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("finish reason and returned tool-call set disagree")]
    FinishToolMismatch,
}

#[cfg(test)]
mod qwen4_reasoning_mapping_tests {
    use super::*;
    #[test]
    fn explicit_high_xhigh_capability_does_not_change_legacy_mapping() {
        let support = LlamaCppReasoningSupport::HighAndXHigh;
        for (requested, expected) in [(ReasoningEffort::Low,"high"),(ReasoningEffort::High,"high"),(ReasoningEffort::Max,"xhigh")] {
            assert_eq!(reasoning_effort_name(support, requested, false).unwrap(), expected);
        }
        assert_eq!(reasoning_effort_name(support, ReasoningEffort::High, true).unwrap(), "off");
        assert_eq!(reasoning_effort_name(LlamaCppReasoningSupport::LowMediumAndXHigh, ReasoningEffort::High, false).unwrap(), "medium");
        assert_eq!(reasoning_effort_name(LlamaCppReasoningSupport::LowMediumAndXHigh, ReasoningEffort::High, true).unwrap(), "none");
        assert!(reasoning_effort_name(LlamaCppReasoningSupport::LowAndHigh, ReasoningEffort::Max, false).is_err());
        assert_eq!(serde_json::to_value(support).unwrap(), "high_and_x_high");
    }

    #[test]
    fn reasoning_format_auto_roundtrips_and_serializes_as_auto() {
        let fmt = LlamaCppReasoningFormat::Auto;
        assert_eq!(fmt.as_str(), "auto");
        assert_eq!(serde_json::to_value(fmt).unwrap(), "auto");
        assert_eq!(
            serde_json::from_value::<LlamaCppReasoningFormat>(json!("auto")).unwrap(),
            LlamaCppReasoningFormat::Auto
        );
        assert_eq!(LlamaCppReasoningFormat::None.as_str(), "none");
        assert_eq!(LlamaCppReasoningFormat::Deepseek.as_str(), "deepseek");
    }

    #[test]
    fn openai_v1_cleanup_tolerates_slots_404_while_legacy_rejects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let spawn_404 = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for stream in l.incoming().take(2) {
                    let Ok(mut s) = stream else { break };
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf);
                    if buf.starts_with(b"DELETE ") {
                        let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                    }
                }
            });
            addr
        };
        let base_profile = |wire_protocol| LlamaCppServerProfile {
            wire_protocol,
            bearer_token_file: None,
            identity: ModelIdentity {
                model: "m".into(),
                model_revision: "r".into(),
                artifact_sha256: Sha256Digest::hash(b"m"),
                quantization: "Q4_K_M".into(),
                runtime: "llama-server".into(),
                runtime_revision: "1".into(),
                hardware_profile: "cpu".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            socket_path: PathBuf::from("test"),
            model_alias: "m".into(),
            expected_system_fingerprint: "fp".into(),
            context_size: 4096,
            request_timeout: Duration::from_secs(5),
            control_timeout: Duration::from_secs(2),
            cancellation_settle_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(20),
            transport_limits: UnixSseLimits::default(),
            tool_schema_limits: ToolSchemaLimits::default(),
            max_output_bytes: 1024,
            max_reasoning_bytes: 1024,
            max_tool_calls: 1,
            tools_enabled: false,
            tool_choice: LlamaCppToolChoice::Auto,
            parallel_tool_calls: false,
            reasoning_support: LlamaCppReasoningSupport::Disabled,
            reasoning_budget_support: LlamaCppReasoningBudgetSupport::Disabled,
            reasoning_format: LlamaCppReasoningFormat::None,
            chat_template_boolean_options: BTreeMap::new(),
        };

        let addr1 = spawn_404();
        let openai = LlamaCppServerAdapter::new_on_connector(
            base_profile(LlamaCppWireProtocol::LlamaCppOpenAiV1),
            addr1,
        )
        .unwrap();
        assert!(openai.cleanup_session("c1").is_ok());

        let addr2 = spawn_404();
        let legacy = LlamaCppServerAdapter::new_on_connector(
            base_profile(LlamaCppWireProtocol::LlamaCpp),
            addr2,
        )
        .unwrap();
        assert!(legacy.cleanup_session("c1").is_err());
    }
}
