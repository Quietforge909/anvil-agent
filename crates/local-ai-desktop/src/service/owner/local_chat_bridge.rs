//! Lightweight direct chat bridge for managed local `llama-server` instances.
//!
//! Used automatically when no `--chat-startup` pin is attached, connecting Main
//! Chat directly to the live loopback endpoint via `LlamaCppServerAdapter::new_on_connector`
//! (`LlamaCppWireProtocol::LlamaCppOpenAiV1`). Desktop Use stays strictly denied
//! and no 13-family runtime manifest is required.

use super::OwnerApi;
use super::gguf_inspect::ThinkingCapability;
use super::local_bridge_tools::{
    BRIDGE_SYSTEM_PROMPT, BridgeToolContext, BridgeToolState, MAX_COMPACTION_RESERVE_PCT,
    MIN_COMPACTION_RESERVE_PCT, ToolEvent, active_tool_definitions, execute_tool_with_context,
    load_core_project_instructions, record_quarantined_attempt,
};
use super::local_models::ResolvedThinkingPlan;
use local_ai_core::{
    ContentPart, EgressPolicy, InferenceMode, Locality, MessageId, ModelAdapter, ModelIdentity,
    ModelMessage, ModelRequest, ModelRole, ReasoningEffort, SamplingParameters, SessionId,
    Sha256Digest, ToolCallProposal, ToolSchemaLimits, tool_interface::ThinkingShares,
};
use local_ai_model::{
    LlamaCppAdapterError, LlamaCppReasoningBudgetSupport, LlamaCppReasoningFormat,
    LlamaCppReasoningSupport, LlamaCppServerAdapter, LlamaCppServerProfile, LlamaCppToolChoice,
    LlamaCppWireProtocol, UnixSseLimits,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 4_096;
const MAX_CHAT_MESSAGES: usize = 256;
const MAX_PROMPT_BYTES: usize = 128 * 1024;
const MAX_DISCOVERY_ATTEMPTS: usize = 3;
const MAX_TOOL_STEPS: usize = 64;
const MAX_TOOL_EVENTS: usize = 100;
const COMPACTION_KEEP_TAIL_MESSAGES: usize = 4;

#[derive(Clone, Debug)]
pub(super) struct LocalManagedEndpoint {
    pub port: u16,
    pub model_path: String,
    pub model_name: String,
    pub quantization: String,
    pub architecture: String,
    pub backend: String,
    pub ctx_size: u32,
    pub thinking: ThinkingCapability,
    pub resolved_thinking: ResolvedThinkingPlan,
    pub observed_model_alias: Option<String>,
    pub observed_fingerprint: Option<String>,
}

impl LocalManagedEndpoint {
    pub fn thinking_shares(&self) -> ThinkingShares {
        ThinkingShares {
            medium: self.resolved_thinking.medium_pct,
            high: self.resolved_thinking.high_pct,
            max: self.resolved_thinking.max_pct,
        }
    }

    pub fn default_thinking_ui_value(&self) -> &'static str {
        match self.resolved_thinking.default_effort.as_str() {
            "off" => "off",
            "low" => "low",
            "medium" => "medium",
            "max" | "xhigh" => "xhigh",
            _ => "high",
        }
    }
}

pub(super) fn build_server_profile(ep: &LocalManagedEndpoint) -> LlamaCppServerProfile {
    let model_alias = ep
        .observed_model_alias
        .clone()
        .unwrap_or_else(|| sanitize_identity_token(&ep.model_name, "local-model"));
    let expected_system_fingerprint = ep
        .observed_fingerprint
        .clone()
        .unwrap_or_else(|| "local-managed".to_owned());

    let effective_mode = ep.resolved_thinking.effective_mode.as_str();
    let reasoning_format = if effective_mode == "none" {
        LlamaCppReasoningFormat::None
    } else {
        match ep.resolved_thinking.reasoning_format.to_ascii_lowercase().as_str() {
            "deepseek" => LlamaCppReasoningFormat::Deepseek,
            "auto" => LlamaCppReasoningFormat::Auto,
            _ => LlamaCppReasoningFormat::None,
        }
    };

    let (reasoning_support, reasoning_budget_support) =
        if effective_mode == "none" || reasoning_format == LlamaCppReasoningFormat::None {
            (
                LlamaCppReasoningSupport::Disabled,
                LlamaCppReasoningBudgetSupport::Disabled,
            )
        } else if ep.thinking.supports_reasoning_effort && !ep.thinking.supports_enable_thinking {
            (
                LlamaCppReasoningSupport::LowMediumAndXHigh,
                LlamaCppReasoningBudgetSupport::Disabled,
            )
        } else if ep.thinking.supports_budget {
            (
                LlamaCppReasoningSupport::LowMediumAndXHigh,
                LlamaCppReasoningBudgetSupport::PerRequest,
            )
        } else {
            (
                LlamaCppReasoningSupport::LowMediumAndXHigh,
                LlamaCppReasoningBudgetSupport::Disabled,
            )
        };

    let mut chat_template_boolean_options = BTreeMap::new();
    if ep.thinking.supports_enable_thinking {
        chat_template_boolean_options
            .insert("enable_thinking".to_owned(), effective_mode != "off");
    }
    if ep.thinking.supports_preserve_thinking {
        chat_template_boolean_options.insert("preserve_thinking".to_owned(), true);
    }

    let identity = ModelIdentity {
        model: sanitize_identity_token(&ep.model_name, "local-model"),
        model_revision: sanitize_identity_token(&ep.architecture, "local"),
        artifact_sha256: Sha256Digest::hash(format!("{}:{}", ep.model_path, ep.ctx_size).as_bytes()),
        quantization: sanitize_identity_token(&ep.quantization, "unknown"),
        runtime: "llama-server".to_owned(),
        runtime_revision: sanitize_identity_token(&ep.backend, "local"),
        hardware_profile: format!("local-{}", sanitize_identity_token(&ep.backend, "auto")),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    };

    LlamaCppServerProfile {
        wire_protocol: LlamaCppWireProtocol::LlamaCppOpenAiV1,
        bearer_token_file: None,
        identity,
        socket_path: PathBuf::from(format!("loopback-127-0-0-1-{}", ep.port)),
        model_alias,
        expected_system_fingerprint,
        context_size: ep.ctx_size.max(512),
        request_timeout: Duration::from_secs(600),
        control_timeout: Duration::from_secs(10),
        cancellation_settle_timeout: Duration::from_secs(15),
        poll_interval: Duration::from_millis(25),
        transport_limits: UnixSseLimits::default(),
        tool_schema_limits: ToolSchemaLimits::default(),
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        max_tool_calls: 4,
        tools_enabled: true,
        tool_choice: LlamaCppToolChoice::Auto,
        parallel_tool_calls: false,
        reasoning_support,
        reasoning_budget_support,
        reasoning_format,
        chat_template_boolean_options,
    }
}

fn sanitize_identity_token(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_owned();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

/// Maps UI `OwnerThinkingEffort` selections onto `ReasoningEffort` for
/// `LlamaCppReasoningSupport::LowMediumAndXHigh`.
///
/// NOTE: On `reasoning_effort`-only models (e.g. GPT-OSS / effort-only GGUFs), `apps/desktop/local-models.js`
/// renders the 3-slot dropdown as:
///   - `"Effort · Low"`    -> `"medium"` -> `ReasoningEffort::Low`  -> wire `"low"`
///   - `"Effort · Medium"` -> `"high"`   -> `ReasoningEffort::High` -> wire `"medium"`
///   - `"Effort · High"`   -> `"xhigh"`  -> `ReasoningEffort::Max`  -> wire `"xhigh"`
fn map_thinking_effort(
    ep: &LocalManagedEndpoint,
    requested: Option<&str>,
) -> (ReasoningEffort, Option<u32>) {
    if ep.resolved_thinking.effective_mode == "none"
        || ep.resolved_thinking.reasoning_format == "none"
    {
        return (ReasoningEffort::Low, None);
    }

    let choice = requested
        .unwrap_or(ep.resolved_thinking.default_effort.as_str())
        .to_ascii_lowercase();
    let supports_budget = ep.thinking.supports_budget
        && !(ep.thinking.supports_reasoning_effort && !ep.thinking.supports_enable_thinking);
    let shares = ep.thinking_shares();
    let budget_for_pct = |pct: u8| -> u32 {
        let ctx = u64::from(ep.ctx_size.max(512));
        ((ctx.saturating_mul(u64::from(pct))) / 100).clamp(64, ctx) as u32
    };

    match choice.as_str() {
        "off" | "none" => {
            if supports_budget {
                (ReasoningEffort::Low, Some(0))
            } else {
                (ReasoningEffort::Low, None)
            }
        }
        "low" => (ReasoningEffort::Low, None),
        "medium" => {
            let budget = supports_budget.then(|| budget_for_pct(shares.medium));
            (ReasoningEffort::Low, budget)
        }
        "max" | "xhigh" => {
            let budget = supports_budget.then(|| budget_for_pct(shares.max));
            (ReasoningEffort::Max, budget)
        }
        _ => {
            let budget = supports_budget.then(|| budget_for_pct(shares.high));
            (ReasoningEffort::High, budget)
        }
    }
}

#[derive(Clone, Debug)]
struct BridgeMessage {
    id: String,
    role: &'static str,
    text: String,
    reasoning_content: Option<String>,
    position: u64,
    created_ms: i64,
}

impl BridgeMessage {
    fn to_json(&self, chat_id: &str) -> Value {
        let mut obj = json!({
            "id": self.id,
            "chat_id": chat_id,
            "role": self.role,
            "text": self.text,
            "position": self.position,
            "created_ms": self.created_ms,
        });
        if let Some(ref rc) = self.reasoning_content {
            obj["reasoning_content"] = json!(rc);
        }
        obj
    }
}

struct BridgeChatState {
    id: String,
    name: String,
    project: String,
    session_id: SessionId,
    workspace_root: PathBuf,
    phase: String,
    active: bool,
    error: Option<String>,
    messages: Vec<BridgeMessage>,
    tool_events: Vec<ToolEvent>,
    next_tool_ordinal: u64,
    active_tool: Option<String>,
    tool_state: BridgeToolState,
    compaction_summary: Option<String>,
    compacted_before_position: u64,
    next_position: u64,
    created_ms: i64,
    last_activity_ms: i64,
    cancel: Option<Arc<AtomicBool>>,
    last_usage: Option<Value>,
    live_generating: bool,
    live_reply_id: Option<String>,
    live_reply_text: String,
    live_reply_started_ms: i64,
    live_reasoning_text: String,
    live_reasoning_truncated: bool,
    last_settled_message_id: Option<String>,
    context_tokens: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedBridgeMessage {
    id: String,
    role: String,
    text: String,
    #[serde(default)]
    reasoning_content: Option<String>,
    position: u64,
    created_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedBridgeChat {
    version: u32,
    id: String,
    name: String,
    #[serde(default = "default_general_project")]
    project: String,
    session_id: SessionId,
    workspace_root: PathBuf,
    messages: Vec<PersistedBridgeMessage>,
    #[serde(default)]
    tool_events: Vec<ToolEvent>,
    #[serde(default)]
    next_tool_ordinal: u64,
    #[serde(default)]
    tool_state: BridgeToolState,
    #[serde(default)]
    compaction_summary: Option<String>,
    #[serde(default)]
    compacted_before_position: u64,
    next_position: u64,
    #[serde(default)]
    created_ms: i64,
    last_activity_ms: i64,
    #[serde(default)]
    last_usage: Option<Value>,
}

fn default_general_project() -> String {
    "General".to_owned()
}

impl BridgeChatState {
    fn new(id: String, name: String, project: String, workspace_root: PathBuf, now_ms: i64) -> Self {
        Self {
            id,
            name,
            project,
            session_id: SessionId::new(),
            workspace_root,
            phase: "idle".to_owned(),
            active: false,
            error: None,
            messages: Vec::new(),
            tool_events: Vec::new(),
            next_tool_ordinal: 1,
            active_tool: None,
            tool_state: BridgeToolState::default(),
            compaction_summary: None,
            compacted_before_position: 0,
            next_position: 1,
            created_ms: now_ms,
            last_activity_ms: now_ms,
            cancel: None,
            last_usage: None,
            live_generating: false,
            live_reply_id: None,
            live_reply_text: String::new(),
            live_reply_started_ms: 0,
            live_reasoning_text: String::new(),
            live_reasoning_truncated: false,
            last_settled_message_id: None,
            context_tokens: 32_768,
        }
    }

    fn to_persisted(&self) -> PersistedBridgeChat {
        PersistedBridgeChat {
            version: 1,
            id: self.id.clone(),
            name: self.name.clone(),
            project: self.project.clone(),
            session_id: self.session_id,
            workspace_root: self.workspace_root.clone(),
            messages: self
                .messages
                .iter()
                .map(|m| PersistedBridgeMessage {
                    id: m.id.clone(),
                    role: m.role.to_owned(),
                    text: m.text.clone(),
                    reasoning_content: m.reasoning_content.clone(),
                    position: m.position,
                    created_ms: m.created_ms,
                })
                .collect(),
            tool_events: self.tool_events.clone(),
            next_tool_ordinal: self.next_tool_ordinal,
            tool_state: self.tool_state.clone(),
            compaction_summary: self.compaction_summary.clone(),
            compacted_before_position: self.compacted_before_position,
            next_position: self.next_position,
            created_ms: self.created_ms,
            last_activity_ms: self.last_activity_ms,
            last_usage: self.last_usage.clone(),
        }
    }

    fn from_persisted(p: PersistedBridgeChat) -> Option<Self> {
        if p.id.trim().is_empty() {
            return None;
        }
        let messages: Vec<BridgeMessage> = p
            .messages
            .into_iter()
            .map(|m| BridgeMessage {
                id: m.id,
                role: if m.role == "assistant" { "assistant" } else { "user" },
                text: m.text,
                reasoning_content: m.reasoning_content,
                position: m.position,
                created_ms: m.created_ms,
            })
            .collect();
        let created_ms = if p.created_ms > 0 {
            p.created_ms
        } else {
            messages.first().map_or(p.last_activity_ms, |m| m.created_ms)
        };
        let next_position = p
            .next_position
            .max(messages.iter().map(|m| m.position).max().unwrap_or(0).saturating_add(1));
        let mut tool_events = p.tool_events;
        let mut next_tool_ordinal = p
            .next_tool_ordinal
            .max(tool_events.iter().map(|e| e.ordinal).max().unwrap_or(0).saturating_add(1))
            .max(1);
        for ev in &mut tool_events {
            if ev.ordinal == 0 {
                ev.ordinal = next_tool_ordinal;
                next_tool_ordinal = next_tool_ordinal.saturating_add(1);
            }
        }
        Some(Self {
            id: p.id,
            name: if p.name.trim().is_empty() { "Local chat".to_owned() } else { p.name },
            project: if p.project.trim().is_empty() { "General".to_owned() } else { p.project },
            session_id: p.session_id,
            workspace_root: p.workspace_root,
            phase: "idle".to_owned(),
            active: false,
            error: None,
            messages,
            tool_events,
            next_tool_ordinal,
            active_tool: None,
            tool_state: p.tool_state,
            compaction_summary: p.compaction_summary,
            compacted_before_position: p.compacted_before_position,
            next_position,
            created_ms,
            last_activity_ms: p.last_activity_ms,
            cancel: None,
            last_usage: p.last_usage,
            live_generating: false,
            live_reply_id: None,
            live_reply_text: String::new(),
            live_reply_started_ms: 0,
            live_reasoning_text: String::new(),
            live_reasoning_truncated: false,
            last_settled_message_id: None,
            context_tokens: 32_768,
        })
    }

    fn record_tool_event(&mut self, mut event: ToolEvent) {
        if event.ordinal == 0 {
            event.ordinal = self.next_tool_ordinal.max(1);
            self.next_tool_ordinal = event.ordinal.saturating_add(1);
        } else {
            self.next_tool_ordinal = self.next_tool_ordinal.max(event.ordinal.saturating_add(1));
        }
        self.tool_events.push(event);
        if self.tool_events.len() > MAX_TOOL_EVENTS {
            let drain = self.tool_events.len() - MAX_TOOL_EVENTS;
            self.tool_events.drain(0..drain);
        }
    }

    fn snapshot(&self) -> Value {
        let msgs: Vec<Value> = self.messages.iter().map(|m| m.to_json(&self.id)).collect();
        let rev = Sha256Digest::hash(serde_json::to_string(&msgs).unwrap_or_default().as_bytes());
        let mut tool_counts: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &self.tool_events {
            *tool_counts.entry(ev.tool_name.clone()).or_insert(0) += 1;
        }
        let recent_tools: Vec<&ToolEvent> = self.tool_events.iter().rev().take(8).collect();
        let projected_activity: Vec<Value> = self
            .tool_events
            .iter()
            .map(|ev| {
                json!({
                    "ordinal": ev.ordinal,
                    "id": ev.id,
                    "kind": "tool",
                    "tool": ev.tool_name,
                    "status": if ev.ok { "completed" } else { "failed" },
                    "summary": ev.summary,
                    "created_ms": ev.timestamp_ms,
                })
            })
            .collect();
        json!({
            "id": self.id,
            "name": self.name,
            "workspace_root": self.workspace_root.to_string_lossy(),
            "native_desktop": true,
            "local_chat_bridge": true,
            "native_core_bound": false,
            "phase": self.phase,
            "active": self.active,
            "active_tool": self.active_tool,
            "worker_attached": true,
            "can_send": !self.active,
            "can_queue": false,
            "can_resume": false,
            "can_stop": self.active,
            "error": self.error,
            "messages": msgs,
            "tool_events": self.tool_events,
            "recent_tools": recent_tools,
            "tool_counts": tool_counts,
            "history_revision": rev,
            "history_cursor": Value::Null,
            "history_has_older": false,
            "history_has_newer": false,
            "activity": projected_activity,
            "activity_sequence": self.next_tool_ordinal.saturating_sub(1),
            "compaction_reserve_pct": self.tool_state.compaction_reserve_pct,
            "has_compaction": self.compaction_summary.is_some(),
            "loaded_tools": self.tool_state.loaded_tools,
            "durable_goal": self.tool_state.goal,
            "tactical_plan": self.tool_state.tactical_plan,
            "attachments_available": false,
            "windows_terminal": false,
            "desktop_use_available": false,
            "context_tokens": self.context_tokens,
            "usage": self.last_usage,
        })
    }

    fn live_sample(&self, debug_thinking: bool) -> Value {
        let reply = if self.live_generating && !self.live_reply_text.is_empty() {
            self.live_reply_id.as_ref().map(|id| {
                json!({
                    "id": id,
                    "text": self.live_reply_text,
                    "created_ms": self.live_reply_started_ms,
                })
            })
        } else {
            None
        };
        let debug_thinking_val = if debug_thinking && self.live_generating {
            self.live_reply_id.as_ref().map(|id| {
                json!({
                    "id": id,
                    "text": self.live_reasoning_text,
                    "truncated": self.live_reasoning_truncated,
                })
            })
        } else {
            None
        };
        let last_metrics = self.last_usage.as_ref().map(|u| {
            let mut obj = json!({
                "input": u["prompt_tokens"],
                "decoded": u["completion_tokens"],
                "source": "last",
            });
            if let Some(reused) = u.get("reused").filter(|v| !v.is_null()) {
                obj["reused"] = reused.clone();
            }
            if let Some(pr) = u.get("prefill_rate").filter(|v| !v.is_null()) {
                obj["prefill_rate"] = pr.clone();
            }
            if let Some(rt) = u.get("rate").filter(|v| !v.is_null()) {
                obj["rate"] = rt.clone();
            }
            obj
        });
        json!({
            "id": self.id,
            "active": self.active,
            "phase": self.phase,
            "generating": self.live_generating,
            "window": self.context_tokens,
            "reply": reply,
            "settled_message_id": self.last_settled_message_id,
            "debug_thinking": debug_thinking_val,
            "last": last_metrics,
            "work": [],
        })
    }

    fn history_page(&self) -> Value {
        let msgs: Vec<Value> = self.messages.iter().map(|m| m.to_json(&self.id)).collect();
        json!({
            "messages": msgs,
            "has_older": false,
            "has_newer": false,
            "raw_cursor": Value::Null,
        })
    }

    fn model_messages(&self) -> Vec<ModelMessage> {
        let mut out = Vec::with_capacity(self.messages.len() + 2);
        out.push(ModelMessage {
            role: ModelRole::System,
            content: vec![ContentPart::Text(BRIDGE_SYSTEM_PROMPT.to_owned())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        });
        if let Some(ref summary) = self.compaction_summary
            && !summary.trim().is_empty()
        {
            out.push(ModelMessage {
                role: ModelRole::User,
                content: vec![ContentPart::Text(format!(
                    "[Compacted earlier conversation summary]\n{summary}"
                ))],
                reasoning_content: None,
                tool_calls: Vec::new(),
            });
        }
        for m in &self.messages {
            if m.position < self.compacted_before_position {
                continue;
            }
            out.push(ModelMessage {
                role: if m.role == "assistant" {
                    ModelRole::Assistant
                } else {
                    ModelRole::User
                },
                content: vec![ContentPart::Text(m.text.clone())],
                reasoning_content: m.reasoning_content.clone(),
                tool_calls: Vec::new(),
            });
        }
        out
    }
}

fn estimate_message_tokens(msg: &ModelMessage) -> u32 {
    let mut bytes = 0usize;
    for part in &msg.content {
        match part {
            ContentPart::Text(t) => bytes = bytes.saturating_add(t.len()),
            ContentPart::ToolResult { result, .. } => {
                bytes = bytes.saturating_add(result.to_string().len());
            }
            _ => bytes = bytes.saturating_add(256),
        }
    }
    for tc in &msg.tool_calls {
        bytes = bytes
            .saturating_add(tc.name.len())
            .saturating_add(tc.arguments.to_string().len());
    }
    let est = (bytes / 3).saturating_add(12);
    u32::try_from(est).unwrap_or(u32::MAX)
}

fn should_trigger_compaction(
    observed_prompt_tokens: Option<u32>,
    delta_est_tokens: u32,
    ctx_size: u32,
    reserve_pct: u8,
    message_count: usize,
) -> bool {
    if message_count <= 6 || ctx_size == 0 {
        return false;
    }
    let clamped = reserve_pct.clamp(MIN_COMPACTION_RESERVE_PCT, MAX_COMPACTION_RESERVE_PCT);
    let active_pct = u64::from(100u8.saturating_sub(clamped));
    let threshold = (u64::from(ctx_size).saturating_mul(active_pct)) / 100;
    let est_total = u64::from(observed_prompt_tokens.unwrap_or(0))
        .saturating_add(u64::from(delta_est_tokens));
    est_total >= threshold
}

fn split_compaction_tail(messages: &[ModelMessage], keep_tail: usize) -> usize {
    if messages.len() <= 2 {
        return messages.len();
    }
    let mut idx = messages.len().saturating_sub(keep_tail).max(1);
    while idx > 1 && messages[idx].role == ModelRole::Tool {
        idx -= 1;
    }
    idx
}

fn bound_tool_result_preview(msg: &mut ModelMessage, max_chars: usize) {
    if max_chars < 64 {
        return;
    }
    let half = max_chars / 2;
    for part in &mut msg.content {
        if let ContentPart::ToolResult { result, .. } = part {
            let serialized = result.to_string();
            if serialized.len() > max_chars {
                let mut head_end = half;
                while head_end > 0 && !serialized.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let mut tail_start = serialized.len().saturating_sub(half);
                while tail_start < serialized.len() && !serialized.is_char_boundary(tail_start) {
                    tail_start += 1;
                }
                let preview = format!(
                    "{}\n...[trimmed for compaction ({} bytes total)]...\n{}",
                    &serialized[..head_end],
                    serialized.len(),
                    &serialized[tail_start..]
                );
                *result = json!({"ok": true, "trimmed_for_compaction": true, "preview": preview});
            }
        }
    }
}

fn format_messages_for_compaction(slice: &[ModelMessage]) -> String {
    let mut out = String::new();
    for msg in slice {
        let role = match msg.role {
            ModelRole::System => "system",
            ModelRole::User => "user",
            ModelRole::Assistant => "assistant",
            ModelRole::Tool => "tool",
        };
        out.push_str("## ");
        out.push_str(role);
        out.push('\n');
        for part in &msg.content {
            match part {
                ContentPart::Text(t) => {
                    out.push_str(t);
                    out.push('\n');
                }
                ContentPart::ToolResult { result, .. } => {
                    let s = result.to_string();
                    if s.len() > 1_200 {
                        let mut end = 1_200;
                        while end > 0 && !s.is_char_boundary(end) {
                            end -= 1;
                        }
                        out.push_str(&s[..end]);
                        out.push_str("...[truncated]\n");
                    } else {
                        out.push_str(&s);
                        out.push('\n');
                    }
                }
                _ => out.push_str("[media]\n"),
            }
        }
        for tc in &msg.tool_calls {
            out.push_str(&format!("tool_call: {} {}\n", tc.name, tc.arguments));
        }
        if out.len() > 32_000 {
            out.push_str("...[earlier transcript truncated]\n");
            break;
        }
    }
    out
}

pub(super) enum DeleteChatResult {
    Deleted,
    Active,
    Missing,
}

#[derive(Default)]
pub(super) struct LocalChatBridge {
    endpoint: Mutex<Option<LocalManagedEndpoint>>,
    chats: Mutex<BTreeMap<String, BridgeChatState>>,
    storage_dir: Option<PathBuf>,
}

fn chat_storage_stem(chat_id: &str) -> String {
    Sha256Digest::hash(chat_id.as_bytes()).to_string()
}

fn persist_bridge_chat(dir: &Path, data: &PersistedBridgeChat) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let stem = chat_storage_stem(&data.id);
    let final_path = dir.join(format!("{stem}.json"));
    let tmp_path = dir.join(format!("{stem}.tmp"));
    let bak_path = dir.join(format!("{stem}.bak"));
    let Ok(bytes) = serde_json::to_vec(data) else {
        return;
    };
    if std::fs::write(&tmp_path, bytes).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return;
    }
    let _ = std::fs::remove_file(&bak_path);
    let moved_old = final_path.exists() && std::fs::rename(&final_path, &bak_path).is_ok();
    if std::fs::rename(&tmp_path, &final_path).is_err() {
        if moved_old {
            let _ = std::fs::rename(&bak_path, &final_path);
        }
        let _ = std::fs::remove_file(&tmp_path);
        return;
    }
    if moved_old {
        let _ = std::fs::remove_file(&bak_path);
    }
}

impl LocalChatBridge {
    pub fn open(control_root: &Path) -> Self {
        let dir = control_root.join("bridge-chats");
        let mut chats = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut files: Vec<PathBuf> = Vec::new();
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("bak") {
                    let json_p = p.with_extension("json");
                    if !json_p.exists() {
                        let _ = std::fs::rename(&p, &json_p);
                    }
                }
            }
            if let Ok(entries2) = std::fs::read_dir(&dir) {
                for entry in entries2.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("json") {
                        files.push(p);
                    }
                }
            }
            for path in files {
                if let Ok(bytes) = std::fs::read(&path)
                    && let Ok(persisted) = serde_json::from_slice::<PersistedBridgeChat>(&bytes)
                    && let Some(state) = BridgeChatState::from_persisted(persisted)
                {
                    chats.insert(state.id.clone(), state);
                }
            }
        }
        Self {
            endpoint: Mutex::new(None),
            chats: Mutex::new(chats),
            storage_dir: Some(dir),
        }
    }

    pub fn connector_chat_rows(
        &self,
        host_id: &str,
        existing_ids: &BTreeSet<String>,
        deleted_ids: &BTreeSet<String>,
    ) -> Vec<Value> {
        let Ok(chats) = self.chats.lock() else {
            return Vec::new();
        };
        let mut rows: Vec<(i64, Value)> = chats
            .values()
            .filter(|c| !existing_ids.contains(&c.id) && !deleted_ids.contains(&c.id))
            .map(|c| {
                (
                    c.last_activity_ms,
                    json!({
                        "id": c.id,
                        "name": c.name,
                        "project": c.project,
                        "memory_project": c.project,
                        "execution_project_root": c.workspace_root.to_string_lossy(),
                        "execution_project_name": c.project,
                        "agent_id": "local",
                        "created_ms": c.created_ms,
                        "activity_ms": c.last_activity_ms,
                        "activity_sequence": c.next_position.saturating_sub(1),
                        "execution_host_id": host_id,
                        "running": c.active,
                        "local_chat_bridge": true,
                    }),
                )
            })
            .collect();
        rows.sort_by(|a, b| b.0.cmp(&a.0));
        rows.into_iter().map(|(_, v)| v).collect()
    }

    pub fn rename_chat(&self, id: &str, new_name: &str) -> bool {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return false;
        }
        let persisted = {
            let Ok(mut chats) = self.chats.lock() else {
                return false;
            };
            let Some(chat) = chats.get_mut(id) else {
                return false;
            };
            chat.name = trimmed.chars().take(80).collect();
            chat.to_persisted()
        };
        if let Some(ref dir) = self.storage_dir {
            persist_bridge_chat(dir, &persisted);
        }
        true
    }

    pub fn delete_chat_if_inactive(&self, id: &str) -> DeleteChatResult {
        let state = {
            let Ok(mut chats) = self.chats.lock() else {
                return DeleteChatResult::Active;
            };
            match chats.get(id) {
                Some(chat) if chat.active => return DeleteChatResult::Active,
                Some(_) => {
                    let removed = chats.remove(id);
                    if let Some(chat) = removed
                        && let Some(ref c) = chat.cancel
                    {
                        c.store(true, Ordering::Release);
                    }
                    true
                }
                None => false,
            }
        };
        let mut removed_file = false;
        if let Some(ref dir) = self.storage_dir {
            let stem = chat_storage_stem(id);
            for ext in ["json", "bak", "tmp"] {
                let p = dir.join(format!("{stem}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    removed_file = true;
                }
            }
        }
        if state || removed_file {
            DeleteChatResult::Deleted
        } else {
            DeleteChatResult::Missing
        }
    }

    pub fn delete_chat(&self, id: &str) -> bool {
        let existed = {
            let Ok(mut chats) = self.chats.lock() else {
                return false;
            };
            if let Some(chat) = chats.remove(id) {
                if let Some(ref c) = chat.cancel {
                    c.store(true, Ordering::Release);
                }
                true
            } else {
                false
            }
        };
        let mut removed_file = false;
        if let Some(ref dir) = self.storage_dir {
            let stem = chat_storage_stem(id);
            for ext in ["json", "bak", "tmp"] {
                let p = dir.join(format!("{stem}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    removed_file = true;
                }
            }
        }
        existed || removed_file
    }

    #[allow(dead_code)]
    pub fn has_active_chat(&self, id: &str) -> bool {
        self.chats
            .lock()
            .ok()
            .and_then(|chats| chats.get(id).map(|c| c.active))
            .unwrap_or(false)
    }

    fn persist_if_configured(&self, snapshot: Option<PersistedBridgeChat>) {
        if let (Some(dir), Some(data)) = (&self.storage_dir, snapshot) {
            persist_bridge_chat(dir, &data);
        }
    }

    pub fn set_endpoint(&self, endpoint: Option<LocalManagedEndpoint>) {
        if let Ok(mut slot) = self.endpoint.lock() {
            *slot = endpoint;
        }
    }

    pub fn endpoint(&self) -> Option<LocalManagedEndpoint> {
        self.endpoint.lock().ok().and_then(|s| s.clone())
    }

    pub fn endpoint_owned_by_pod(&self) -> bool {
        self.endpoint
            .lock()
            .ok()
            .and_then(|s| s.as_ref().map(|e| e.backend.starts_with("pod-")))
            .unwrap_or(false)
    }

    pub fn update_thinking(
        &self,
        model_path: &str,
        thinking: ThinkingCapability,
        resolved: ResolvedThinkingPlan,
    ) {
        if let Ok(mut slot) = self.endpoint.lock()
            && let Some(ep) = slot.as_mut()
            && ep.model_path == model_path
        {
            ep.thinking = thinking;
            ep.resolved_thinking = resolved;
        }
    }

    fn pin_observed_identity(
        &self,
        port: u16,
        model_alias: Option<String>,
        fingerprint: Option<String>,
    ) {
        if let Ok(mut slot) = self.endpoint.lock()
            && let Some(ep) = slot.as_mut()
            && ep.port == port
        {
            if ep.observed_model_alias.is_none() && model_alias.is_some() {
                ep.observed_model_alias = model_alias;
            }
            if ep.observed_fingerprint.is_none() && fingerprint.is_some() {
                ep.observed_fingerprint = fingerprint;
            }
        }
    }

    pub fn read_chat(&self, method: &str, route: &str) -> Option<(u16, Value)> {
        if method != "GET" {
            return None;
        }
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let rest = path.strip_prefix("/api/chat/")?;
        let mut parts = rest.split('/');
        let id = parts.next().filter(|s| !s.is_empty())?;
        let op = parts.next();
        let arg = parts.next();
        if parts.next().is_some()
            || !matches!(op, None | Some("history") | Some("live") | Some("activity"))
            || (op != Some("activity") && arg.is_some())
            || (op == Some("activity") && arg.is_none())
        {
            return None;
        }
        let chats = self.chats.lock().ok()?;
        let chat = chats.get(id)?;
        let value = match op {
            Some("history") => chat.history_page(),
            Some("live") => {
                let debug_thinking = query.split('&').any(|p| p == "debug_thinking=1");
                chat.live_sample(debug_thinking)
            }
            Some("activity") => {
                let raw = arg?;
                let Some(ordinal) = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n >= 1 && n.to_string() == raw)
                else {
                    return Some((400, json!({"error": "Invalid receipt ordinal"})));
                };
                let Some(ev) = chat.tool_events.iter().find(|ev| ev.ordinal == ordinal) else {
                    return Some((404, json!({"error": "Activity event not found"})));
                };
                let status = if ev.ok { "completed" } else { "failed" };
                json!({
                    "available": true,
                    "ordinal": ordinal,
                    "tool": ev.tool_name,
                    "status": status,
                    "fields": [
                        {"label": "Tool", "value": ev.tool_name},
                        {"label": "Status", "value": status},
                        {"label": "Summary", "value": ev.summary},
                    ],
                    "sources": [],
                    "excerpts": []
                })
            }
            _ => chat.snapshot(),
        };
        Some((200, value))
    }
}

fn valid_bridge_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw == raw.trim()
        && !raw.starts_with('.')
        && !raw.ends_with('.')
        && !raw.contains("..")
        && !raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '%'))
}

#[derive(Deserialize)]
struct BridgeMessageRequest {
    chat_id: String,
    id: String,
    #[serde(default)]
    name: Option<String>,
    text: String,
    #[serde(default)]
    thinking_effort: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    execution_host_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    create_goal: bool,
    #[serde(default)]
    #[allow(dead_code)]
    attachments: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    connection_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    agent_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    resume: bool,
    #[serde(default)]
    #[allow(dead_code)]
    action: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct BridgeChatCommand {
    chat_id: String,
}

fn run_inference_with_identity_pin(
    bridge: &LocalChatBridge,
    chat_id: &str,
    mut ep: LocalManagedEndpoint,
    request: &ModelRequest,
    observer: Arc<dyn Fn(&str) + Send + Sync>,
    cancel: &AtomicBool,
) -> Result<(local_ai_core::ModelResponse, Option<Value>, LlamaCppServerAdapter), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], ep.port));
    for _attempt in 0..MAX_DISCOVERY_ATTEMPTS {
        if let Ok(mut chats) = bridge.chats.lock()
            && let Some(chat) = chats.get_mut(chat_id)
        {
            chat.live_reply_text.clear();
            chat.live_reasoning_text.clear();
            chat.live_reasoning_truncated = false;
        }
        let profile = build_server_profile(&ep);
        let mut adapter = LlamaCppServerAdapter::new_on_connector(profile, addr)
            .map_err(|e| format!("Failed to initialize llama.cpp adapter: {e}"))?;
        adapter.set_sse_observer(observer.clone());
        let mut cancelled_fn = || cancel.load(Ordering::Acquire);
        match adapter.infer(request, &mut cancelled_fn) {
            Ok(resp) => {
                let usage = adapter.last_telemetry().map(|t| {
                    let mut obj = json!({
                        "prompt_tokens": t.usage.input_tokens,
                        "completion_tokens": t.usage.output_tokens,
                        "total_tokens": t.usage.input_tokens.saturating_add(t.usage.output_tokens),
                        "completion_id": t.completion_id,
                    });
                    if let Some(tm) = t.timings {
                        obj["reused"] = json!(tm.cache_tokens);
                        obj["prompt_eval_tokens"] = json!(tm.prompt_tokens);
                        if tm.prompt_milliseconds > 0.0 && tm.prompt_tokens > 0 {
                            let r = (tm.prompt_tokens as f64) / (tm.prompt_milliseconds / 1000.0);
                            if r.is_finite() {
                                obj["prefill_rate"] = json!(r);
                            }
                        }
                        if tm.predicted_milliseconds > 0.0 && tm.predicted_tokens > 0 {
                            let r = (tm.predicted_tokens as f64) / (tm.predicted_milliseconds / 1000.0);
                            if r.is_finite() {
                                obj["rate"] = json!(r);
                            }
                        }
                    }
                    obj
                });
                return Ok((resp, usage, adapter));
            }
            Err(LlamaCppAdapterError::ResponseModelMismatch { observed, .. })
                if ep.observed_model_alias.is_none() =>
            {
                ep.observed_model_alias = Some(observed.clone());
                bridge.pin_observed_identity(ep.port, Some(observed), None);
                continue;
            }
            Err(LlamaCppAdapterError::SystemFingerprintMismatch { observed, .. })
                if ep.observed_fingerprint.is_none() =>
            {
                ep.observed_fingerprint = Some(observed.clone());
                bridge.pin_observed_identity(ep.port, None, Some(observed));
                continue;
            }
            Err(e) => return Err(format!("Local model request failed: {e}")),
        }
    }
    Err("Local model identity changed repeatedly during handshake".to_owned())
}

impl OwnerApi {
    fn resolve_bridge_project_scope(&self, workspace_root: &Path) -> String {
        let ws_canon = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let matched_source = self.registry.lock().ok().and_then(|registry| {
            let projects = registry.projects(false).ok()?;
            projects.into_iter().find_map(|p| {
                let p_canon = p.root.canonicalize().ok()?;
                (p_canon == ws_canon).then_some(p.source_project_id)
            })
        });
        if let Some(source_id) = matched_source
            && let Some(scope) = self.memory_scope(Some(source_id))
        {
            return scope;
        }
        let fallback_canon = self
            .control_root
            .join("workspace")
            .canonicalize()
            .unwrap_or_else(|_| self.control_root.join("workspace"));
        if ws_canon == fallback_canon {
            return self.memory_scope(None).unwrap_or_else(|| "General".to_owned());
        }
        let digest = Sha256Digest::hash(ws_canon.to_string_lossy().as_bytes()).to_string();
        format!("workspace:{}", &digest[..16])
    }

    fn resolve_bridge_workspace(&self, req: &BridgeMessageRequest) -> (PathBuf, String) {
        if let Ok(registry) = self.registry.lock() {
            if let Some(pid) = req
                .project_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Ok(project) = registry.project(pid)
                && project.root.is_dir()
            {
                return (project.root, project.name);
            }
            if let Some(pname) = req
                .project
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("general"))
                && let Ok(projects) = registry.projects(false)
                && let Some(found) = projects.into_iter().find(|p| p.id == pname || p.name == pname)
                && found.root.is_dir()
            {
                return (found.root, found.name);
            }
        }
        let fallback = self.control_root.join("workspace");
        let _ = std::fs::create_dir_all(&fallback);
        (fallback, "General".to_owned())
    }

    pub(in crate::service) fn local_chat_bridge_read(
        &self,
        method: &str,
        route: &str,
    ) -> Option<(u16, Value)> {
        self.local_chat_bridge.read_chat(method, route)
    }

    pub(in crate::service) fn local_chat_bridge_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> (u16, Value) {
        if method != "POST" {
            return (405, json!({"error": "Use POST for chat controls"}));
        }
        match route {
            "/api/messages" => {
                let Some(ep) = self.local_chat_bridge.endpoint() else {
                    return (
                        409,
                        json!({"error": "Start a local model in Hardware → Local Models before chatting."}),
                    );
                };
                let Ok(req) = serde_json::from_slice::<BridgeMessageRequest>(body) else {
                    return (400, json!({"error": "Invalid message request JSON"}));
                };
                let text = req.text.trim().to_owned();
                if !valid_bridge_id(&req.chat_id)
                    || !valid_bridge_id(&req.id)
                    || text.is_empty()
                    || text.len() > MAX_PROMPT_BYTES
                {
                    return (422, json!({"error": "Invalid chat_id, id, or message text"}));
                }

                let now_ms = jiff::Timestamp::now().as_millisecond();
                let (workspace_root, project_name) = self.resolve_bridge_workspace(&req);
                let cancel = Arc::new(AtomicBool::new(false));
                let (mut model_messages, session_id, ws_root, mut tool_state, snapshot, user_persisted, latest_user_prompt) = {
                    let Ok(mut chats) = self.local_chat_bridge.chats.lock() else {
                        return (503, json!({"error": "Local chat bridge unavailable"}));
                    };
                    let chat = chats.entry(req.chat_id.clone()).or_insert_with(|| {
                        let name = req
                            .name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Local chat")
                            .chars()
                            .take(80)
                            .collect::<String>();
                        BridgeChatState::new(
                            req.chat_id.clone(),
                            name,
                            project_name.clone(),
                            workspace_root.clone(),
                            now_ms,
                        )
                    });
                    if chat.active {
                        return (
                            409,
                            json!({"error": "Wait for the current response or click Stop first."}),
                        );
                    }
                    if chat.messages.len() >= MAX_CHAT_MESSAGES {
                        return (422, json!({"error": "Chat reached the maximum message limit for this session"}));
                    }
                    let pos = chat.next_position;
                    let latest_user_prompt = text.clone();
                    chat.next_position = chat.next_position.saturating_add(1);
                    chat.messages.push(BridgeMessage {
                        id: req.id.clone(),
                        role: "user",
                        text,
                        reasoning_content: None,
                        position: pos,
                        created_ms: now_ms,
                    });
                    chat.phase = "thinking".to_owned();
                    chat.active = true;
                    chat.error = None;
                    chat.last_activity_ms = now_ms;
                    chat.cancel = Some(cancel.clone());
                    (
                        chat.model_messages(),
                        chat.session_id,
                        chat.workspace_root.clone(),
                        chat.tool_state.clone(),
                        chat.snapshot(),
                        chat.to_persisted(),
                        latest_user_prompt,
                    )
                };
                self.local_chat_bridge.persist_if_configured(Some(user_persisted));

                let (reasoning_effort, raw_max_reasoning) =
                    map_thinking_effort(&ep, req.thinking_effort.as_deref());
                let max_output_tokens = match raw_max_reasoning {
                    Some(b) if b > 0 => b
                        .saturating_add(DEFAULT_MAX_OUTPUT_TOKENS)
                        .min(ep.ctx_size.saturating_sub(512).max(256)),
                    _ => DEFAULT_MAX_OUTPUT_TOKENS.min(ep.ctx_size.saturating_div(2).max(256)),
                };
                let max_reasoning_tokens = raw_max_reasoning.map(|b| b.min(max_output_tokens));

                let memory_library_root = match self.library.lock() {
                    Ok(guard) if guard.is_none() => Some(self.platform_root.join("memory-library")),
                    Ok(guard) => {
                        drop(guard);
                        self.selected_library().ok().map(|b| b.root)
                    }
                    Err(_) => None,
                };
                let execution_memory_root = self.platform_root.join("execution-memory");
                let project_scope = self.resolve_bridge_project_scope(&ws_root);
                if let Some(ref mem_root) = memory_library_root
                    && let Some(core_rules) =
                        load_core_project_instructions(mem_root, &project_scope)
                    && let Some(sys_msg) = model_messages.first_mut()
                    && sys_msg.role == ModelRole::System
                    && let Some(ContentPart::Text(text)) = sys_msg.content.first_mut()
                {
                    text.push_str("\n\n");
                    text.push_str(&core_rules);
                }

                let bridge = self.local_chat_bridge.clone();
                let control_root = self.control_root.clone();
                let platform_root = self.platform_root.clone();
                let chat_id = req.chat_id.clone();
                let spawn_res = std::thread::Builder::new()
                    .name("local-chat-turn".to_owned())
                    .spawn(move || {
                        let mut last_usage: Option<Value> = None;
                        let mut last_prompt_tokens: Option<u32> = None;
                        let mut pending_delta_tokens: u32 = 0;
                        let mut compaction_cooldown: u8 = 0;
                        let mut last_adapter: Option<LlamaCppServerAdapter> = None;
                        let mut final_reply: Option<(String, Option<String>)> = None;
                        let mut failure_msg: Option<String> = None;

                        for _step in 0..MAX_TOOL_STEPS {
                            if cancel.load(Ordering::Acquire) {
                                break;
                            }
                            let tool_defs = active_tool_definitions(&tool_state);
                            let auto_compact = compaction_cooldown == 0
                                && last_prompt_tokens.is_some()
                                && should_trigger_compaction(
                                    last_prompt_tokens,
                                    pending_delta_tokens,
                                    ep.ctx_size,
                                    tool_state.compaction_reserve_pct,
                                    model_messages.len(),
                                );
                            if compaction_cooldown > 0 {
                                compaction_cooldown -= 1;
                            }
                            if tool_state.compact_now || auto_compact {
                                tool_state.compact_now = false;
                                compaction_cooldown = 2;
                                let split_idx = split_compaction_tail(
                                    &model_messages,
                                    COMPACTION_KEEP_TAIL_MESSAGES,
                                );
                                if split_idx > 1 {
                                    if let Ok(mut chats) = bridge.chats.lock()
                                        && let Some(chat) = chats.get_mut(&chat_id)
                                    {
                                        chat.phase = "compacting".to_owned();
                                        chat.active_tool = Some("context.compact".to_owned());
                                        chat.live_generating = false;
                                        chat.live_reply_text.clear();
                                        chat.live_reasoning_text.clear();
                                    }
                                    let mut prefix_msgs = model_messages.clone();
                                    prefix_msgs.push(ModelMessage {
                                        role: ModelRole::User,
                                        content: vec![ContentPart::Text(
                                            "Summarize our progress so far concisely for continuation: (1) user goal, (2) files inspected/modified, (3) key findings/errors/decisions, (4) remaining steps. Reply in plain text only, no tool calls.".to_owned(),
                                        )],
                                        reasoning_content: None,
                                        tool_calls: Vec::new(),
                                    });
                                    let prefix_compact_req = ModelRequest {
                                        request_id: MessageId::new(),
                                        session_id,
                                        messages: prefix_msgs,
                                        tools: tool_defs.clone(),
                                        historical_tool_names: Vec::new(),
                                        tool_call_constraint: None,
                                        output_constraint: None,
                                        reasoning_effort: ReasoningEffort::Low,
                                        max_reasoning_tokens: None,
                                        sampling: SamplingParameters {
                                            temperature_milli: 300,
                                            top_p_milli: 950,
                                        },
                                        summary_reserve_tokens: 0,
                                        max_output_tokens: 1_536,
                                        context_budget_tokens: ep.ctx_size.max(512),
                                    };
                                    let mut compact_res: Option<Result<local_ai_core::ModelResponse, String>> = None;
                                    if let Some(mut adapter) = last_adapter.take() {
                                        let mut cancelled_fn = || cancel.load(Ordering::Acquire);
                                        if let Ok(resp) = adapter.infer_context_summary(&prefix_compact_req, &mut cancelled_fn) {
                                            compact_res = Some(Ok(resp));
                                        }
                                    }
                                    if compact_res.is_none() {
                                        let transcript =
                                            format_messages_for_compaction(&model_messages[1..split_idx]);
                                        let fallback_req = ModelRequest {
                                            request_id: MessageId::new(),
                                            session_id,
                                            messages: vec![
                                                ModelMessage {
                                                    role: ModelRole::System,
                                                    content: vec![ContentPart::Text(
                                                        "Summarize the earlier conversation turns concisely for continuation. Include: (1) user goal, (2) files inspected/modified, (3) key findings/errors/decisions, (4) remaining steps. Be factual and compact.".to_owned(),
                                                    )],
                                                    reasoning_content: None,
                                                    tool_calls: Vec::new(),
                                                },
                                                ModelMessage {
                                                    role: ModelRole::User,
                                                    content: vec![ContentPart::Text(transcript)],
                                                    reasoning_content: None,
                                                    tool_calls: Vec::new(),
                                                },
                                            ],
                                            tools: Vec::new(),
                                            historical_tool_names: Vec::new(),
                                            tool_call_constraint: None,
                                            output_constraint: None,
                                            reasoning_effort: ReasoningEffort::Low,
                                            max_reasoning_tokens: None,
                                            sampling: SamplingParameters {
                                                temperature_milli: 300,
                                                top_p_milli: 950,
                                            },
                                            summary_reserve_tokens: 0,
                                            max_output_tokens: 1_536,
                                            context_budget_tokens: ep.ctx_size.max(512),
                                        };
                                        let noop_obs: Arc<dyn Fn(&str) + Send + Sync> =
                                            Arc::new(|_| {});
                                        compact_res = Some(
                                            run_inference_with_identity_pin(
                                                &bridge,
                                                &chat_id,
                                                ep.clone(),
                                                &fallback_req,
                                                noop_obs,
                                                &cancel,
                                            )
                                            .map(|(r, _, _)| r),
                                        );
                                    }
                                    let ev_ms = jiff::Timestamp::now().as_millisecond();
                                    match compact_res.unwrap_or_else(|| Err("Compaction skipped".to_owned())) {
                                        Ok(c_resp) => {
                                            let summary_text = c_resp
                                                .message
                                                .content
                                                .into_iter()
                                                .filter_map(|p| match p {
                                                    ContentPart::Text(t) => Some(t),
                                                    _ => None,
                                                })
                                                .collect::<Vec<_>>()
                                                .join("");
                                            if !summary_text.trim().is_empty() {
                                                let mut tail = model_messages[split_idx..].to_vec();
                                                for m in &mut tail {
                                                    bound_tool_result_preview(m, 2_000);
                                                }
                                                let mut next_msgs = Vec::with_capacity(tail.len() + 2);
                                                next_msgs.push(model_messages[0].clone());
                                                next_msgs.push(ModelMessage {
                                                    role: ModelRole::User,
                                                    content: vec![ContentPart::Text(format!(
                                                        "[Compacted earlier conversation summary]\n{summary_text}"
                                                    ))],
                                                    reasoning_content: None,
                                                    tool_calls: Vec::new(),
                                                });
                                                next_msgs.extend(tail);
                                                model_messages = next_msgs;
                                                last_prompt_tokens = None;
                                                pending_delta_tokens = model_messages
                                                    .iter()
                                                    .map(estimate_message_tokens)
                                                    .fold(0u32, u32::saturating_add);
                                                let ev_persisted = if let Ok(mut chats) =
                                                    bridge.chats.lock()
                                                    && let Some(chat) = chats.get_mut(&chat_id)
                                                {
                                                    chat.active_tool = None;
                                                    chat.compaction_summary = Some(summary_text);
                                                    chat.compacted_before_position =
                                                        chat.next_position;
                                                    chat.last_activity_ms = ev_ms;
                                                    chat.record_tool_event(ToolEvent {
                                                        ordinal: 0,
                                                        id: uuid::Uuid::now_v7().to_string(),
                                                        tool_name: "context.compact".to_owned(),
                                                        ok: true,
                                                        summary: format!(
                                                            "Compacted {} earlier turns (reserve {}%)",
                                                            split_idx.saturating_sub(1),
                                                            tool_state.compaction_reserve_pct
                                                        ),
                                                        timestamp_ms: ev_ms,
                                                    });
                                                    Some(chat.to_persisted())
                                                } else {
                                                    None
                                                };
                                                bridge.persist_if_configured(ev_persisted);
                                            }
                                        }
                                        Err(err) => {
                                            let ev_persisted = if let Ok(mut chats) =
                                                bridge.chats.lock()
                                                && let Some(chat) = chats.get_mut(&chat_id)
                                            {
                                                chat.active_tool = None;
                                                chat.last_activity_ms = ev_ms;
                                                chat.record_tool_event(ToolEvent {
                                                    ordinal: 0,
                                                    id: uuid::Uuid::now_v7().to_string(),
                                                    tool_name: "context.compact".to_owned(),
                                                    ok: false,
                                                    summary: format!("Compaction skipped: {err}"),
                                                    timestamp_ms: ev_ms,
                                                });
                                                Some(chat.to_persisted())
                                            } else {
                                                None
                                            };
                                            bridge.persist_if_configured(ev_persisted);
                                        }
                                    }
                                    if cancel.load(Ordering::Acquire) {
                                        break;
                                    }
                                }
                            }
                            let step_now_ms = jiff::Timestamp::now().as_millisecond();
                            let step_reply_id = uuid::Uuid::now_v7().to_string();
                            if let Ok(mut chats) = bridge.chats.lock()
                                && let Some(chat) = chats.get_mut(&chat_id)
                            {
                                chat.phase = "thinking".to_owned();
                                chat.context_tokens = ep.ctx_size;
                                chat.live_generating = true;
                                chat.live_reply_id = Some(step_reply_id.clone());
                                chat.live_reply_text.clear();
                                chat.live_reasoning_text.clear();
                                chat.live_reasoning_truncated = false;
                                chat.live_reply_started_ms = step_now_ms;
                                chat.last_settled_message_id = None;
                            }
                            let obs_bridge = bridge.clone();
                            let obs_chat_id = chat_id.clone();
                            let observer: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |raw: &str| {
                                let Ok(v) = serde_json::from_str::<Value>(raw) else {
                                    return;
                                };
                                let Some(delta) = v.get("choices").and_then(|c| c.get(0)).and_then(|c| c.get("delta")) else {
                                    return;
                                };
                                let content = delta.get("content").and_then(Value::as_str).filter(|s| !s.is_empty());
                                let reasoning = delta.get("reasoning_content").and_then(Value::as_str).filter(|s| !s.is_empty());
                                if content.is_none() && reasoning.is_none() {
                                    return;
                                }
                                if let Ok(mut chats) = obs_bridge.chats.lock()
                                    && let Some(chat) = chats.get_mut(&obs_chat_id)
                                {
                                    if let Some(c) = content
                                        && chat.live_reply_text.len() + c.len() <= 1024 * 1024
                                    {
                                        chat.live_reply_text.push_str(c);
                                        chat.phase = "working".to_owned();
                                    }
                                    if let Some(r) = reasoning {
                                        chat.live_reasoning_text.push_str(r);
                                        const MAX_REASONING_TAIL: usize = 64 * 1024;
                                        if chat.live_reasoning_text.len() > MAX_REASONING_TAIL {
                                            let mut cut = chat.live_reasoning_text.len() - MAX_REASONING_TAIL;
                                            while cut < chat.live_reasoning_text.len()
                                                && !chat.live_reasoning_text.is_char_boundary(cut)
                                            {
                                                cut += 1;
                                            }
                                            chat.live_reasoning_text.drain(..cut);
                                            chat.live_reasoning_truncated = true;
                                        }
                                    }
                                }
                            });
                            let request = ModelRequest {
                                request_id: MessageId::new(),
                                session_id,
                                messages: model_messages.clone(),
                                tools: tool_defs.clone(),
                                historical_tool_names: Vec::new(),
                                tool_call_constraint: None,
                                output_constraint: None,
                                reasoning_effort,
                                max_reasoning_tokens,
                                sampling: SamplingParameters {
                                    temperature_milli: 700,
                                    top_p_milli: 950,
                                },
                                summary_reserve_tokens: 0,
                                max_output_tokens,
                                context_budget_tokens: ep.ctx_size.max(512),
                            };
                            match run_inference_with_identity_pin(&bridge, &chat_id, ep.clone(), &request, observer, &cancel) {
                                Err(err) => {
                                    if !cancel.load(Ordering::Acquire) {
                                        failure_msg = Some(err);
                                    }
                                    break;
                                }
                                Ok((resp, usage, adapter)) => {
                                    last_adapter = Some(adapter);
                                    if let Some(ref u) = usage {
                                        if let Some(pt) =
                                            u.get("prompt_tokens").and_then(Value::as_u64)
                                        {
                                            last_prompt_tokens =
                                                Some(u32::try_from(pt).unwrap_or(u32::MAX));
                                            pending_delta_tokens = 0;
                                        }
                                        last_usage = Some(u.clone());
                                    }
                                    let calls: Vec<ToolCallProposal> = resp.message.tool_calls.clone();
                                    if calls.is_empty() {
                                        let reply_text: String = resp
                                            .message
                                            .content
                                            .into_iter()
                                            .filter_map(|p| match p {
                                                ContentPart::Text(t) => Some(t),
                                                _ => None,
                                            })
                                            .collect::<Vec<_>>()
                                            .join("");
                                        final_reply = Some((reply_text, resp.message.reasoning_content));
                                        break;
                                    }

                                    // Append assistant turn carrying tool_calls, execute each confined tool.
                                    pending_delta_tokens = pending_delta_tokens
                                        .saturating_add(estimate_message_tokens(&resp.message));
                                    model_messages.push(resp.message);
                                    if let Ok(mut chats) = bridge.chats.lock()
                                        && let Some(chat) = chats.get_mut(&chat_id)
                                    {
                                        chat.phase = "tool".to_owned();
                                        chat.live_generating = false;
                                        chat.live_reply_text.clear();
                                        chat.live_reasoning_text.clear();
                                    }
                                    for tc in calls {
                                        if cancel.load(Ordering::Acquire) {
                                            break;
                                        }
                                        if let Ok(mut chats) = bridge.chats.lock()
                                            && let Some(chat) = chats.get_mut(&chat_id)
                                        {
                                            chat.active_tool = Some(tc.name.clone());
                                            chat.phase = "tool".to_owned();
                                        }
                                        let tool_ctx = BridgeToolContext {
                                            workspace_root: &ws_root,
                                            platform_root: &platform_root,
                                            memory_library_root: memory_library_root.as_deref(),
                                            execution_memory_root: &execution_memory_root,
                                            chat_id: &chat_id,
                                            project_scope: &project_scope,
                                            latest_user_prompt: &latest_user_prompt,
                                        };
                                        let (ok, result_val, summary) = execute_tool_with_context(
                                            &tc.name,
                                            &tc.arguments,
                                            &ws_root,
                                            &control_root,
                                            &mut tool_state,
                                            &cancel,
                                            Some(&tool_ctx),
                                        );
                                        let ev_ms = jiff::Timestamp::now().as_millisecond();
                                        if !ok {
                                            let err_text = result_val["error"]
                                                .as_str()
                                                .unwrap_or(&summary);
                                            record_quarantined_attempt(
                                                &mut tool_state,
                                                &tc.name,
                                                err_text,
                                                ev_ms,
                                            );
                                        }
                                        let ev_persisted = if let Ok(mut chats) = bridge.chats.lock()
                                            && let Some(chat) = chats.get_mut(&chat_id)
                                        {
                                            chat.active_tool = None;
                                            chat.tool_state = tool_state.clone();
                                            chat.last_activity_ms = ev_ms;
                                            chat.record_tool_event(ToolEvent {
                                                ordinal: 0,
                                                id: tc.call_id.to_string(),
                                                tool_name: tc.name.clone(),
                                                ok,
                                                summary,
                                                timestamp_ms: ev_ms,
                                            });
                                            Some(chat.to_persisted())
                                        } else {
                                            None
                                        };
                                        bridge.persist_if_configured(ev_persisted);
                                        let tool_msg = ModelMessage {
                                            role: ModelRole::Tool,
                                            content: vec![ContentPart::ToolResult {
                                                call_id: tc.call_id,
                                                result: result_val,
                                            }],
                                            reasoning_content: None,
                                            tool_calls: Vec::new(),
                                        };
                                        pending_delta_tokens = pending_delta_tokens
                                            .saturating_add(estimate_message_tokens(&tool_msg));
                                        model_messages.push(tool_msg);
                                        if cancel.load(Ordering::Acquire) {
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        let done_ms = jiff::Timestamp::now().as_millisecond();
                        let done_persisted = {
                            let Ok(mut chats) = bridge.chats.lock() else {
                                return;
                            };
                            let Some(chat) = chats.get_mut(&chat_id) else {
                                return;
                            };
                            chat.active = false;
                            chat.active_tool = None;
                            chat.cancel = None;
                            chat.live_generating = false;
                            chat.live_reply_id = None;
                            chat.live_reply_text.clear();
                            chat.live_reasoning_text.clear();
                            chat.last_activity_ms = done_ms;
                            chat.tool_state = tool_state;
                            if cancel.load(Ordering::Acquire) {
                                chat.phase = "stopped".to_owned();
                            } else if let Some((reply_text, reasoning)) = final_reply {
                                let msg_id = uuid::Uuid::now_v7().to_string();
                                let pos = chat.next_position;
                                chat.next_position = chat.next_position.saturating_add(1);
                                chat.messages.push(BridgeMessage {
                                    id: msg_id.clone(),
                                    role: "assistant",
                                    text: reply_text,
                                    reasoning_content: reasoning,
                                    position: pos,
                                    created_ms: done_ms,
                                });
                                chat.last_settled_message_id = Some(msg_id);
                                chat.phase = "idle".to_owned();
                                chat.error = None;
                                chat.last_usage = last_usage;
                            } else if let Some(err) = failure_msg {
                                chat.phase = "failed".to_owned();
                                chat.error = Some(err);
                            } else {
                                chat.phase = "failed".to_owned();
                                chat.error = Some(format!("Reached maximum tool-calling steps ({MAX_TOOL_STEPS}) without a final response."));
                            }
                            Some(chat.to_persisted())
                        };
                        bridge.persist_if_configured(done_persisted);
                    });
                if let Err(e) = spawn_res {
                    if let Ok(mut chats) = self.local_chat_bridge.chats.lock()
                        && let Some(chat) = chats.get_mut(&req.chat_id)
                    {
                        chat.active = false;
                        chat.cancel = None;
                        chat.phase = "failed".to_owned();
                        chat.error = Some(format!("Failed to start local chat worker thread: {e}"));
                    }
                    return (503, json!({"error": format!("Failed to start chat worker: {e}")}));
                }
                (200, snapshot)
            }
            "/api/stop" => {
                let Ok(cmd) = serde_json::from_slice::<BridgeChatCommand>(body) else {
                    return (400, json!({"error": "Invalid stop request"}));
                };
                let Ok(mut chats) = self.local_chat_bridge.chats.lock() else {
                    return (503, json!({"error": "Local chat bridge unavailable"}));
                };
                let Some(chat) = chats.get_mut(&cmd.chat_id) else {
                    return (404, json!({"error": "Chat not found"}));
                };
                if let Some(cancel) = chat.cancel.as_ref() {
                    cancel.store(true, Ordering::Release);
                    chat.phase = "stopping".to_owned();
                }
                (200, chat.snapshot())
            }
            "/api/pause" | "/api/resume" | "/api/prompt-queue" => {
                (409, json!({"error": "Not supported in direct local-model chat mode"}))
            }
            _ => (404, json!({"error": "Unknown chat route"})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::gguf_inspect::detect_thinking_capability;

    fn sample_endpoint(mode: &str, format: &str, supports_budget: bool, supports_effort: bool, supports_enable: bool) -> LocalManagedEndpoint {
        LocalManagedEndpoint {
            port: 19_190,
            model_path: "/models/test-model.gguf".to_owned(),
            model_name: "Test-Model".to_owned(),
            quantization: "Q4_K_M".to_owned(),
            architecture: "qwen3".to_owned(),
            backend: "rocm".to_owned(),
            ctx_size: 32_768,
            thinking: ThinkingCapability {
                mode: mode.to_owned(),
                recommended_reasoning_format: format.to_owned(),
                supports_enable_thinking: supports_enable,
                supports_preserve_thinking: supports_enable,
                supports_reasoning_effort: supports_effort,
                supports_budget,
                detected_signals: Vec::new(),
            },
            resolved_thinking: ResolvedThinkingPlan {
                detected_mode: mode.to_owned(),
                effective_mode: if mode == "none" { "none" } else { "model_auto" }.to_owned(),
                reasoning_format: format.to_owned(),
                default_effort: if mode == "none" { "off" } else { "high" }.to_owned(),
                medium_pct: 15,
                high_pct: 35,
                max_pct: 55,
                supports_toggle_off: supports_enable || supports_budget,
                supports_enable_thinking: supports_enable,
                supports_preserve_thinking: supports_enable,
                supports_reasoning_effort: supports_effort,
            },
            observed_model_alias: None,
            observed_fingerprint: None,
        }
    }

    #[test]
    fn builds_openai_v1_profile_for_toggleable_effort_and_plain_models() {
        let qwen = sample_endpoint("toggleable_think", "deepseek", true, true, true);
        let qp = build_server_profile(&qwen);
        assert_eq!(qp.wire_protocol, LlamaCppWireProtocol::LlamaCppOpenAiV1);
        assert_eq!(qp.reasoning_format, LlamaCppReasoningFormat::Deepseek);
        assert_eq!(qp.reasoning_budget_support, LlamaCppReasoningBudgetSupport::PerRequest);
        assert_eq!(qp.chat_template_boolean_options.get("enable_thinking"), Some(&true));
        assert_eq!(qp.chat_template_boolean_options.get("preserve_thinking"), Some(&true));
        assert!(qp.tools_enabled);
        assert_eq!(qp.max_tool_calls, 4);
        assert!(!qp.identity.multimodal_enabled);
        assert_eq!(qp.identity.locality, Locality::SameMachine);
        assert_eq!(qp.identity.egress_policy, EgressPolicy::Offline);

        let muse = sample_endpoint("reasoning_effort", "auto", false, true, false);
        let mp = build_server_profile(&muse);
        assert_eq!(mp.reasoning_format, LlamaCppReasoningFormat::Auto);
        assert_eq!(mp.reasoning_support, LlamaCppReasoningSupport::LowMediumAndXHigh);
        assert_eq!(mp.reasoning_budget_support, LlamaCppReasoningBudgetSupport::Disabled);
        assert!(mp.chat_template_boolean_options.is_empty());

        let plain = sample_endpoint("none", "none", false, false, false);
        let pp = build_server_profile(&plain);
        assert_eq!(pp.reasoning_format, LlamaCppReasoningFormat::None);
        assert_eq!(pp.reasoning_support, LlamaCppReasoningSupport::Disabled);
        assert_eq!(pp.reasoning_budget_support, LlamaCppReasoningBudgetSupport::Disabled);
    }

    #[test]
    fn maps_thinking_shares_and_off_toggle_from_endpoint() {
        let qwen = sample_endpoint("toggleable_think", "deepseek", true, true, true);
        let (eff_m, bud_m) = map_thinking_effort(&qwen, Some("medium"));
        assert_eq!(eff_m, ReasoningEffort::Low);
        assert_eq!(bud_m, Some((32_768 * 15) / 100));

        let (eff_h, bud_h) = map_thinking_effort(&qwen, Some("high"));
        assert_eq!(eff_h, ReasoningEffort::High);
        assert_eq!(bud_h, Some((32_768 * 35) / 100));

        let (eff_x, bud_x) = map_thinking_effort(&qwen, Some("xhigh"));
        assert_eq!(eff_x, ReasoningEffort::Max);
        assert_eq!(bud_x, Some((32_768 * 55) / 100));

        let (_, bud_off) = map_thinking_effort(&qwen, Some("off"));
        assert_eq!(bud_off, Some(0));

        let muse = sample_endpoint("reasoning_effort", "auto", false, true, false);
        // Verified end-to-end against apps/desktop/local-models.js + llama_cpp_server.rs:
        // "Effort · Low" ("medium") -> Low (wire "low")
        // "Effort · Medium" ("high") -> High (wire "medium")
        // "Effort · High" ("xhigh") -> Max (wire "xhigh")
        assert_eq!(map_thinking_effort(&muse, Some("medium")), (ReasoningEffort::Low, None));
        assert_eq!(map_thinking_effort(&muse, Some("high")), (ReasoningEffort::High, None));
        assert_eq!(map_thinking_effort(&muse, Some("xhigh")), (ReasoningEffort::Max, None));

        let _cap = detect_thinking_capability(None, "", None);
    }

    #[test]
    fn bridge_read_returns_none_for_unknown_chat_and_exposes_desktop_use_denied() {
        let bridge = LocalChatBridge::default();
        assert!(bridge.read_chat("GET", "/api/chat/unknown-id").is_none());
        let mut chat = BridgeChatState::new("chat-1".to_owned(), "Hello".to_owned(), "General".to_owned(), PathBuf::from("."), 1000);
        chat.messages.push(BridgeMessage {
            id: "m1".to_owned(),
            role: "user",
            text: "hi".to_owned(),
            reasoning_content: None,
            position: 1,
            created_ms: 1000,
        });
        bridge.chats.lock().unwrap().insert("chat-1".to_owned(), chat);
        let (code, snap) = bridge.read_chat("GET", "/api/chat/chat-1").unwrap();
        assert_eq!(code, 200);
        assert_eq!(snap["desktop_use_available"], false);
        assert_eq!(snap["windows_terminal"], false);
        assert_eq!(snap["can_send"], true);
        assert_eq!(snap["messages"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn multi_step_tool_calling_roundtrip_writes_file_and_replies() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let call_id = MessageId::new().to_string();
        std::thread::spawn(move || {
            let mut turn = 0usize;
            for stream in listener.incoming().take(6) {
                let Ok(mut s) = stream else { break };
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                }
                if req_line.starts_with("GET /slots") {
                    let body = r#"[{"id":0,"is_processing":false}]"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_line.starts_with("POST /v1/chat/completions ") {
                    turn += 1;
                    let body = if turn == 1 {
                        let e1 = json!({
                            "id": "t1",
                            "model": "Test-Model",
                            "system_fingerprint": "fp-1",
                            "choices": [{
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [{
                                        "index": 0,
                                        "id": call_id,
                                        "type": "function",
                                        "function": {
                                            "name": "file.write",
                                            "arguments": r#"{"path":"note.txt","content":"hello tools"}"#
                                        }
                                    }]
                                },
                                "finish_reason": null
                            }]
                        });
                        let e2 = json!({
                            "id": "t1",
                            "model": "Test-Model",
                            "system_fingerprint": "fp-1",
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
                        });
                        format!("data: {e1}\n\ndata: {e2}\n\ndata: [DONE]\n\n")
                    } else {
                        let e1 = json!({
                            "id": "t2",
                            "model": "Test-Model",
                            "system_fingerprint": "fp-1",
                            "choices": [{
                                "index": 0,
                                "delta": {"role": "assistant", "content": "Done writing note.txt!"},
                                "finish_reason": null
                            }]
                        });
                        let e2 = json!({
                            "id": "t2",
                            "model": "Test-Model",
                            "system_fingerprint": "fp-1",
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 20, "completion_tokens": 6, "total_tokens": 26}
                        });
                        format!("data: {e1}\n\ndata: {e2}\n\ndata: [DONE]\n\n")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });

        let mut ep = sample_endpoint("none", "none", false, false, false);
        ep.port = port;
        ep.observed_model_alias = Some("Test-Model".to_owned());
        ep.observed_fingerprint = Some("fp-1".to_owned());
        api.local_chat_bridge.set_endpoint(Some(ep));

        let req = json!({
            "chat_id": "tool-chat-1",
            "id": "u1",
            "text": "Create note.txt",
            "project": "General",
            "create_goal": false,
            "attachments": []
        });
        let (code, _) = api.local_chat_bridge_control(
            "POST",
            "/api/messages",
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(code, 200);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut final_snap = Value::Null;
        while Instant::now() < deadline {
            let (_, snap) = api.local_chat_bridge_read("GET", "/api/chat/tool-chat-1").unwrap();
            if snap["active"] == false {
                final_snap = snap;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(final_snap["phase"], "idle", "snap={final_snap}");
        assert_eq!(final_snap["messages"][1]["text"], "Done writing note.txt!");
        assert_eq!(final_snap["tool_events"].as_array().unwrap().len(), 1);
        assert_eq!(final_snap["tool_events"][0]["tool_name"], "file.write");
        assert_eq!(final_snap["tool_events"][0]["ok"], true);
        assert_eq!(
            std::fs::read_to_string(api.control_root.join("workspace/note.txt")).unwrap(),
            "hello tools"
        );
    }

    #[test]
    fn persisted_bridge_chats_survive_reopen_and_respect_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().to_path_buf();
        {
            let bridge = LocalChatBridge::open(&control);
            let mut chat = BridgeChatState::new(
                "persist-1".to_owned(),
                "Initial Name".to_owned(),
                "General".to_owned(),
                control.join("workspace"),
                1_000,
            );
            chat.messages.push(BridgeMessage {
                id: "m1".to_owned(),
                role: "user",
                text: "Hello".to_owned(),
                reasoning_content: None,
                position: 1,
                created_ms: 1_001,
            });
            chat.messages.push(BridgeMessage {
                id: "m2".to_owned(),
                role: "assistant",
                text: "Hi there".to_owned(),
                reasoning_content: Some("thought".to_owned()),
                position: 2,
                created_ms: 1_002,
            });
            chat.next_position = 3;
            chat.tool_events.push(ToolEvent {
                ordinal: 1,
                id: "t1".to_owned(),
                tool_name: "file.read".to_owned(),
                ok: true,
                summary: "Read a.txt".to_owned(),
                timestamp_ms: 1_001,
            });
            chat.tool_state.checklist.push(super::super::local_bridge_tools::ChecklistItem {
                id: "1".to_owned(),
                text: "Check".to_owned(),
                status: "done".to_owned(),
            });
            chat.active = true; // Simulate crash mid-turn
            let p = chat.to_persisted();
            bridge.chats.lock().unwrap().insert("persist-1".to_owned(), chat);
            bridge.persist_if_configured(Some(p));
        }

        // Re-open from disk (simulating backend restart)
        let reopened = LocalChatBridge::open(&control);
        let (code, snap) = reopened.read_chat("GET", "/api/chat/persist-1").unwrap();
        assert_eq!(code, 200);
        assert_eq!(snap["active"], false);
        assert_eq!(snap["phase"], "idle");
        assert_eq!(snap["name"], "Initial Name");
        assert_eq!(snap["messages"].as_array().unwrap().len(), 2);
        assert_eq!(snap["messages"][1]["reasoning_content"], "thought");
        assert_eq!(snap["tool_events"].as_array().unwrap().len(), 1);

        let rows = reopened.connector_chat_rows("H1", &BTreeSet::new(), &BTreeSet::new());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "persist-1");
        assert_eq!(rows[0]["name"], "Initial Name");

        assert!(reopened.rename_chat("persist-1", "Renamed Chat"));
        let reopened2 = LocalChatBridge::open(&control);
        let (_, snap2) = reopened2.read_chat("GET", "/api/chat/persist-1").unwrap();
        assert_eq!(snap2["name"], "Renamed Chat");

        assert!(reopened2.delete_chat("persist-1"));
        let reopened3 = LocalChatBridge::open(&control);
        assert!(reopened3.read_chat("GET", "/api/chat/persist-1").is_none());
        assert!(reopened3.connector_chat_rows("H1", &BTreeSet::new(), &BTreeSet::new()).is_empty());
    }

    #[test]
    fn live_endpoint_streams_deltas_mid_turn_and_clears_on_settle() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let mut expected_total: Option<usize> = None;
                while let Ok(n) = s.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr_end = pos + 4;
                        let hdr_txt = String::from_utf8_lossy(&req_buf[..hdr_end]);
                        let cl = hdr_txt
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        expected_total = Some(hdr_end + cl);
                    }
                    if let Some(total) = expected_total
                        && req_buf.len() >= total
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&req_buf);
                if !head.contains("/v1/chat/completions") {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                    let _ = s.flush();
                    continue;
                }
                let c1 = json!({
                    "id": "s1",
                    "model": "Test-Model",
                    "system_fingerprint": "fp-1",
                    "choices": [{"index": 0, "delta": {"role": "assistant", "reasoning_content": "step1 "}, "finish_reason": null}]
                });
                let c2 = json!({
                    "id": "s1",
                    "model": "Test-Model",
                    "system_fingerprint": "fp-1",
                    "choices": [{"index": 0, "delta": {"content": "Hello "}, "finish_reason": null}]
                });
                let c3 = json!({
                    "id": "s1",
                    "model": "Test-Model",
                    "system_fingerprint": "fp-1",
                    "choices": [{"index": 0, "delta": {"content": "world!"}, "finish_reason": null}]
                });
                let c4 = json!({
                    "id": "s1",
                    "model": "Test-Model",
                    "system_fingerprint": "fp-1",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13}
                });
                let part1 = format!("data: {c1}\n\ndata: {c2}\n\n");
                let part2 = format!("data: {c3}\n\ndata: {c4}\n\ndata: [DONE]\n\n");
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(format!("{:x}\r\n{part1}\r\n", part1.len()).as_bytes());
                let _ = s.flush();
                std::thread::sleep(Duration::from_millis(250));
                let _ = s.write_all(format!("{:x}\r\n{part2}\r\n0\r\n\r\n", part2.len()).as_bytes());
                let _ = s.flush();
            }
        });

        let mut ep = sample_endpoint("toggleable_think", "deepseek", true, true, false);
        ep.port = port;
        ep.observed_model_alias = Some("Test-Model".to_owned());
        ep.observed_fingerprint = Some("fp-1".to_owned());
        api.local_chat_bridge.set_endpoint(Some(ep));

        let req = json!({
            "chat_id": "live-stream-1",
            "id": "u1",
            "text": "Say hello",
            "thinking_effort": "medium"
        });
        let (code, _) = api.local_chat_bridge_control("POST", "/api/messages", &serde_json::to_vec(&req).unwrap());
        assert_eq!(code, 200);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_mid_stream = false;
        while Instant::now() < deadline {
            let (lcode, live) = api
                .local_chat_bridge_read("GET", "/api/chat/live-stream-1/live?debug_thinking=1")
                .unwrap();
            assert_eq!(lcode, 200);
            if live["generating"] == true
                && live["reply"]["text"].as_str().is_some_and(|t| t.contains("Hello"))
            {
                assert_eq!(live["debug_thinking"]["text"], "step1 ");
                saw_mid_stream = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(saw_mid_stream, "Expected mid-stream /live delta before completion");

        while Instant::now() < deadline {
            let (_, snap) = api.local_chat_bridge_read("GET", "/api/chat/live-stream-1").unwrap();
            if snap["active"] == false {
                assert_eq!(snap["phase"], "idle", "snap={snap}");
                assert_eq!(snap["messages"][1]["text"], "Hello world!");
                let (_, live_done) = api
                    .local_chat_bridge_read("GET", "/api/chat/live-stream-1/live")
                    .unwrap();
                assert_eq!(live_done["generating"], false);
                assert!(live_done["reply"].is_null());
                assert!(live_done["settled_message_id"].as_str().is_some());
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Turn did not finish in time");
    }

    #[test]
    fn snapshot_projects_tool_events_into_work_activity_schema() {
        let mut chat = BridgeChatState::new(
            "chat-act".to_owned(),
            "Activity test".to_owned(),
            "General".to_owned(),
            PathBuf::from("."),
            1_000,
        );
        chat.active = true;
        chat.active_tool = Some("process.run".to_owned());
        chat.record_tool_event(ToolEvent {
            ordinal: 0,
            id: "c1".to_owned(),
            tool_name: "file.read".to_owned(),
            ok: true,
            summary: "Read release_tracker.py".to_owned(),
            timestamp_ms: 1_100,
        });
        chat.record_tool_event(ToolEvent {
            ordinal: 0,
            id: "c2".to_owned(),
            tool_name: "process.run".to_owned(),
            ok: false,
            summary: "Exit 1".to_owned(),
            timestamp_ms: 1_200,
        });

        let snap = chat.snapshot();
        assert_eq!(snap["active_tool"], "process.run");
        assert_eq!(snap["activity_sequence"], 2);
        assert_eq!(snap["activity"][0]["ordinal"], 1);
        assert_eq!(snap["activity"][0]["kind"], "tool");
        assert_eq!(snap["activity"][0]["tool"], "file.read");
        assert_eq!(snap["activity"][0]["status"], "completed");
        assert_eq!(snap["activity"][1]["ordinal"], 2);
        assert_eq!(snap["activity"][1]["tool"], "process.run");
        assert_eq!(snap["activity"][1]["status"], "failed");
    }

    #[test]
    fn should_trigger_compaction_respects_default_15_and_custom_reserve_pct() {
        assert!(!should_trigger_compaction(Some(8_000), 400, 10_000, 15, 8));
        assert!(should_trigger_compaction(Some(8_200), 300, 10_000, 15, 8));
        assert!(!should_trigger_compaction(Some(8_500), 0, 10_000, 15, 6));
        assert!(should_trigger_compaction(Some(7_000), 0, 10_000, 30, 8));
    }

    #[test]
    fn split_compaction_tail_never_orphans_tool_results() {
        let mk = |role: ModelRole| ModelMessage {
            role,
            content: vec![ContentPart::Text("x".to_owned())],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let msgs = vec![
            mk(ModelRole::System),
            mk(ModelRole::User),
            mk(ModelRole::Assistant),
            mk(ModelRole::Tool),
            mk(ModelRole::Tool),
            mk(ModelRole::Assistant),
            mk(ModelRole::Tool),
        ];
        let idx = split_compaction_tail(&msgs, 4);
        assert_eq!(idx, 2);
        assert_ne!(msgs[idx].role, ModelRole::Tool);
    }

    #[test]
    fn model_messages_injects_compaction_summary_and_preserves_ui_history() {
        let mut chat = BridgeChatState::new(
            "chat-cmp".to_owned(),
            "Compact test".to_owned(),
            "General".to_owned(),
            PathBuf::from("."),
            1_000,
        );
        for (pos, text) in [(1, "old user"), (2, "old reply"), (3, "new user")] {
            chat.messages.push(BridgeMessage {
                id: format!("m{pos}"),
                role: if pos == 2 { "assistant" } else { "user" },
                text: text.to_owned(),
                reasoning_content: None,
                position: pos,
                created_ms: 1_000,
            });
        }
        chat.compaction_summary = Some("Goal: fix bug.".to_owned());
        chat.compacted_before_position = 3;

        let model_msgs = chat.model_messages();
        assert_eq!(model_msgs.len(), 3);
        assert_eq!(model_msgs[0].role, ModelRole::System);
        assert!(matches!(&model_msgs[1].content[0], ContentPart::Text(t) if t.contains("Goal: fix bug.")));
        assert!(matches!(&model_msgs[2].content[0], ContentPart::Text(t) if t == "new user"));

        let snap = chat.snapshot();
        assert_eq!(snap["messages"].as_array().unwrap().len(), 3);
        assert_eq!(snap["compaction_reserve_pct"], 15);
        assert_eq!(snap["has_compaction"], true);
    }

    #[test]
    fn persisted_bridge_chat_roundtrips_compaction_fields() {
        let mut chat = BridgeChatState::new(
            "chat-pers".to_owned(),
            "Persist test".to_owned(),
            "General".to_owned(),
            PathBuf::from("."),
            1_000,
        );
        chat.tool_state.compaction_reserve_pct = 22;
        chat.compaction_summary = Some("Kept summary".to_owned());
        chat.compacted_before_position = 5;

        let raw = serde_json::to_string(&chat.to_persisted()).unwrap();
        let parsed: PersistedBridgeChat = serde_json::from_str(&raw).unwrap();
        let restored = BridgeChatState::from_persisted(parsed).unwrap();
        assert_eq!(restored.tool_state.compaction_reserve_pct, 22);
        assert_eq!(restored.compaction_summary.as_deref(), Some("Kept summary"));
        assert_eq!(restored.compacted_before_position, 5);
    }

    #[test]
    fn bound_tool_result_preview_trims_oversized_web_fetch_payload() {
        let big = "A".repeat(1_500) + &"B".repeat(1_500);
        let mut msg = ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: MessageId::new(),
                result: json!({"ok": true, "data": {"body": big}}),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        bound_tool_result_preview(&mut msg, 600);
        let ContentPart::ToolResult { result, .. } = &msg.content[0] else {
            panic!("expected tool result");
        };
        assert_eq!(result["trimmed_for_compaction"], true);
        let preview = result["preview"].as_str().unwrap();
        assert!(preview.contains("trimmed for compaction"));
        assert!(preview.len() < 900);
    }
}
