//! Phase 1 (`v0.1.2`) December 7th crate-backed tools for the direct local/pod chat bridge:
//! - Persistent memory (`memory.personal`, `memory.knowledge`, `project.instruction`)
//!   backed by `crate::persistent_memory::Store` (SQLite, outside workspace root).
//! - Quarantined execution memory (`memory.quarantine`) backed by
//!   `local_ai_memory::MemoryStore` (`Candidate -> Recallable` gates + CAS transitions).
//! - Durable per-chat goals (`goal.*`) and tactical plans (`plan.*`).
//!
//! All state fields stored on `BridgeToolState` use `#[serde(default)]` so older
//! saved `bridge-chats/*.json` files deserialize seamlessly.

use super::{BridgeToolState, MAX_READ_BYTES, resolve_confined_path, truncate_utf8};
use crate::persistent_memory::{Kind, Mode, Scope, Store};
use crate::persistent_memory_tools as pm_tools;
use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProjectId, Sha256Digest, ToolDefinition,
};
use local_ai_memory::{
    ClaimApplicability, ContextScope, ConversationCreate, Disposition, DispositionKind,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryScope, MemoryState, MemoryStore,
    MemoryTransition, MessageRole, NewMessage, RecordSource, RetentionPolicy, RetrievalQuery,
    SourceType,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub(super) const MAX_OBSERVED_SOURCES: usize = 512;
pub(super) const MAX_QUARANTINED_ATTEMPTS: usize = 50;
pub(super) const MAX_QUARANTINED_CANDIDATES: usize = 128;
const MAX_CORE_RULES_BYTES: usize = 4_096;
const MAX_GOAL_TEXT: usize = 4_096;
const MAX_GOAL_CRITERIA: usize = 32;
const MAX_PLAN_STEPS: usize = 16;
const MAX_PLAN_STEP_ID: usize = 32;
const MAX_PLAN_OBJECTIVE: usize = 384;
const MAX_PLAN_ARTIFACTS: usize = 16;
const MAX_PLAN_ARTIFACT_BYTES: usize = 256;
const DEFAULT_TOKEN_BUDGET: usize = 2_048;

pub(in crate::service::owner) struct BridgeToolContext<'a> {
    pub workspace_root: &'a Path,
    pub platform_root: &'a Path,
    pub memory_library_root: Option<&'a Path>,
    pub execution_memory_root: &'a Path,
    pub chat_id: &'a str,
    pub project_scope: &'a str,
    pub latest_user_prompt: &'a str,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(in crate::service::owner) struct BridgeGoalRecord {
    pub objective: String,
    pub completion_criteria: Vec<String>,
    /// `"working" | "paused" | "completed" | "cancelled"`
    pub state: String,
    pub revision: u64,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub result: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(in crate::service::owner) struct BridgePlanStep {
    pub stable_id: String,
    pub objective: String,
    /// `"pending" | "active" | "completed" | "blocked"`
    pub phase: String,
    #[serde(default)]
    pub expected_artifacts: Vec<String>,
    #[serde(default)]
    pub blocker: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(in crate::service::owner) struct BridgeTacticalPlan {
    pub active_step_id: String,
    pub revision: u64,
    pub steps: Vec<BridgePlanStep>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(in crate::service::owner) struct BridgeMemoryIds {
    pub owner_id: String,
    pub conversation_id: String,
    pub branch_id: String,
    pub project_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(in crate::service::owner) struct QuarantinedToolAttempt {
    pub tool_name: String,
    pub error: String,
    pub timestamp_ms: i64,
}

pub(super) fn is_phase1_tool(name: &str) -> bool {
    matches!(
        name,
        "memory.personal"
            | "memory.knowledge"
            | "project.instruction"
            | "memory.quarantine"
            | "goal.create"
            | "goal.status"
            | "goal.update"
            | "goal.pause"
            | "goal.resume"
            | "goal.finish"
            | "goal.cancel"
            | "plan.set"
            | "plan.read"
            | "plan.update"
    )
}

pub(super) fn phase1_tool_definitions() -> Vec<ToolDefinition> {
    let mut defs = pm_tools::declared_definitions();
    defs.push(ToolDefinition {
        name: "memory.quarantine".to_owned(),
        description: "Quarantined execution memory (local-ai-memory): propose unverified model candidates (stay quarantined until owner approval — cannot self-promote), list candidates, inspect failed tool retries, or recall owner-approved facts.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["propose", "list_candidates", "recall", "status"]
                },
                "content": { "type": "string", "minLength": 1, "maxLength": 4096 },
                "provenance": { "type": "string", "maxLength": 512 },
                "query": { "type": "string", "maxLength": 1024 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 32 }
            },
            "required": ["action"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.create".to_owned(),
        description: "Create a durable per-chat goal with concrete completion criteria.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "objective": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT },
                "completion_criteria": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_GOAL_CRITERIA,
                    "items": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT }
                }
            },
            "required": ["objective", "completion_criteria"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.status".to_owned(),
        description: "Inspect the current durable goal state for this chat.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.update".to_owned(),
        description: "Update the active durable goal's objective or completion criteria.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "objective": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT },
                "completion_criteria": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_GOAL_CRITERIA,
                    "items": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT }
                }
            },
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.pause".to_owned(),
        description: "Pause the working durable goal with a reason.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "reason": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT }
            },
            "required": ["reason"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.resume".to_owned(),
        description: "Resume a paused durable goal.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "reason": { "type": "string", "maxLength": MAX_GOAL_TEXT }
            },
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.finish".to_owned(),
        description: "Mark the active durable goal completed with a concise result summary.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "result": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT }
            },
            "required": ["result"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "goal.cancel".to_owned(),
        description: "Cancel the active durable goal with a reason.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "reason": { "type": "string", "minLength": 1, "maxLength": MAX_GOAL_TEXT }
            },
            "required": ["reason"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "plan.set".to_owned(),
        description: "Create or replace the durable tactical execution plan (1-16 steps with stable snake_case IDs).".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_PLAN_STEPS,
                    "items": {
                        "type": "object",
                        "properties": {
                            "stable_id": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_STEP_ID },
                            "objective": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_OBJECTIVE },
                            "expected_artifacts": {
                                "type": "array",
                                "maxItems": MAX_PLAN_ARTIFACTS,
                                "items": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_ARTIFACT_BYTES }
                            }
                        },
                        "required": ["stable_id", "objective"],
                        "additionalProperties": false
                    }
                },
                "active_step_id": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_STEP_ID }
            },
            "required": ["steps", "active_step_id"],
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "plan.read".to_owned(),
        description: "Read the current tactical execution plan for this chat.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
    });
    defs.push(ToolDefinition {
        name: "plan.update".to_owned(),
        description: "Update one tactical plan step's phase (pending/active/completed/blocked), optional blocker, and optional next_active_step_id.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "step_id": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_STEP_ID },
                "phase": { "type": "string", "enum": ["pending", "active", "completed", "blocked"] },
                "blocker": { "type": "string", "maxLength": MAX_PLAN_OBJECTIVE },
                "next_active_step_id": { "type": "string", "minLength": 1, "maxLength": MAX_PLAN_STEP_ID }
            },
            "required": ["step_id", "phase"],
            "additionalProperties": false
        }),
    });
    defs
}

pub(super) fn execute_phase1_tool(
    name: &str,
    args: &Value,
    state: &mut BridgeToolState,
    ctx: Option<&BridgeToolContext<'_>>,
) -> Result<(Value, String), String> {
    let now_ms = jiff::Timestamp::now().as_millisecond();
    match name {
        "goal.create" => tool_goal_create(state, args, now_ms),
        "goal.status" => tool_goal_status(state),
        "goal.update" => tool_goal_update(state, args, now_ms),
        "goal.pause" => tool_goal_pause(state, args, now_ms),
        "goal.resume" => tool_goal_resume(state, args, now_ms),
        "goal.finish" => tool_goal_finish(state, args, now_ms),
        "goal.cancel" => tool_goal_cancel(state, args, now_ms),
        "plan.set" => tool_plan_set(state, args),
        "plan.read" => tool_plan_read(state),
        "plan.update" => tool_plan_update(state, args),
        "memory.personal" | "memory.knowledge" | "project.instruction" => {
            let ctx = ctx.ok_or_else(|| {
                format!("{name} requires an attached private memory library context")
            })?;
            tool_persistent_memory(name, args, state, ctx, now_ms)
        }
        "memory.quarantine" => {
            let ctx = ctx.ok_or_else(|| {
                "memory.quarantine requires an attached private execution memory context"
                    .to_owned()
            })?;
            tool_memory_quarantine(args, state, ctx, now_ms)
        }
        _ => Err(format!("Unknown Phase 1 tool: {name}")),
    }
}

pub(super) fn normalize_source_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        return trimmed.to_owned();
    }
    let slashed = trimmed.replace('\\', "/");
    slashed
        .strip_prefix("./")
        .unwrap_or(&slashed)
        .trim_end_matches('/')
        .to_owned()
}

pub(super) fn record_observed_source(state: &mut BridgeToolState, raw: &str) {
    let norm = normalize_source_ref(raw);
    if norm.is_empty() || norm.len() > 1_000 {
        return;
    }
    if !local_ai_core::assess_secret_risk(&norm).is_clean() {
        return;
    }
    if state.observed_sources.contains(&norm) {
        return;
    }
    if state.observed_sources.len() >= MAX_OBSERVED_SOURCES
        && let Some(first) = state.observed_sources.first().cloned()
    {
        state.observed_sources.remove(&first);
    }
    state.observed_sources.insert(norm);
}

pub(in crate::service::owner) fn record_quarantined_attempt(
    state: &mut BridgeToolState,
    tool_name: &str,
    error: &str,
    timestamp_ms: i64,
) {
    if state.quarantined_attempts.len() >= MAX_QUARANTINED_ATTEMPTS {
        let drop_count = state.quarantined_attempts.len() - MAX_QUARANTINED_ATTEMPTS + 1;
        state.quarantined_attempts.drain(0..drop_count);
    }
    let safe_tool_name = if local_ai_core::assess_secret_risk(tool_name).is_clean() {
        truncate_utf8(tool_name, 64)
    } else {
        "[redacted_tool]".to_owned()
    };
    let safe_error = if local_ai_core::assess_secret_risk(error).is_clean() {
        truncate_utf8(error, 256)
    } else {
        "[redacted error containing credential-like material]".to_owned()
    };
    state.quarantined_attempts.push(QuarantinedToolAttempt {
        tool_name: safe_tool_name,
        error: safe_error,
        timestamp_ms,
    });
}

pub(super) fn ensure_private_root_outside_workspace(root: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    if !root.is_absolute()
        || root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Memory storage root must be an absolute path without '..'".to_owned());
    }
    let canon_ws = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;

    if root.exists() || std::fs::symlink_metadata(root).is_ok() {
        let meta = std::fs::symlink_metadata(root)
            .map_err(|e| format!("Failed to inspect memory root: {e}"))?;
        if meta.file_type().is_symlink()
            || !local_ai_host::is_canonical_path(root).unwrap_or(false)
        {
            return Err("Memory storage root cannot be or traverse a symlink".to_owned());
        }
        let canon_root = root
            .canonicalize()
            .map_err(|e| format!("Failed to canonicalize memory root: {e}"))?;
        if canon_ws.starts_with(&canon_root) || canon_root.starts_with(&canon_ws) {
            return Err("Memory storage must be outside the model-writable workspace".to_owned());
        }
        local_ai_host::private_fs::restrict(&canon_root)
            .map_err(|e| format!("Failed to restrict memory root permissions: {e}"))?;
        return Ok(canon_root);
    }

    // Walk up to nearest existing ancestor and verify non-overlap BEFORE creating anything.
    let mut tail_parts: Vec<&std::ffi::OsStr> = Vec::new();
    let mut ancestor = root;
    while std::fs::symlink_metadata(ancestor).is_err() {
        let Some(name) = ancestor.file_name() else {
            return Err("Memory storage root has no existing ancestor".to_owned());
        };
        tail_parts.push(name);
        let Some(parent) = ancestor.parent() else {
            return Err("Memory storage root has no existing ancestor".to_owned());
        };
        ancestor = parent;
    }
    if !local_ai_host::is_canonical_path(ancestor).unwrap_or(false) {
        return Err("Memory storage ancestor cannot traverse a symlink".to_owned());
    }
    let mut projected = ancestor
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize memory root ancestor: {e}"))?;
    for part in tail_parts.into_iter().rev() {
        projected.push(part);
    }
    if canon_ws.starts_with(&projected) || projected.starts_with(&canon_ws) {
        return Err("Memory storage must be outside the model-writable workspace".to_owned());
    }

    local_ai_host::private_fs::create_directory(root)
        .map_err(|e| format!("Failed to prepare private memory directory: {e}"))?;
    if !local_ai_host::is_canonical_path(root).unwrap_or(false) {
        return Err("Memory storage root cannot traverse a symlink".to_owned());
    }
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize memory root: {e}"))?;
    if canon_ws.starts_with(&canon_root) || canon_root.starts_with(&canon_ws) {
        return Err("Memory storage must be outside the model-writable workspace".to_owned());
    }
    local_ai_host::private_fs::restrict(&canon_root)
        .map_err(|e| format!("Failed to restrict memory root permissions: {e}"))?;
    Ok(canon_root)
}

pub(in crate::service::owner) fn load_core_project_instructions(
    memory_library_root: &Path,
    project_scope: &str,
) -> Option<String> {
    let db = memory_library_root.join("library.db");
    if !db.is_file() {
        return None;
    }
    let store = Store::open_with_short_references(memory_library_root, true).ok()?;
    let entries = store.list(project_scope, Some(&Kind::Core), false).ok()?;
    if entries.is_empty() {
        return None;
    }
    let mut out = String::from("[Core Project Instructions]\n");
    let mut count = 0usize;
    for entry in entries {
        let id = store.public_id(&entry).unwrap_or_else(|_| entry.id.clone());
        let line = format!("- [{id} r{}] {}\n", entry.revision, entry.text.trim());
        if out.len() + line.len() > MAX_CORE_RULES_BYTES {
            break;
        }
        out.push_str(&line);
        count += 1;
    }
    (count > 0).then_some(out)
}

fn collect_repo_instruction_files(workspace_root: &Path, target_path: &str) -> Vec<Value> {
    let Ok(ws_canon) = workspace_root.canonicalize() else {
        return Vec::new();
    };
    let target = resolve_confined_path(workspace_root, target_path, false).ok();
    let start_dir = match target {
        Some(p) if p.is_dir() => p,
        Some(p) => p.parent().map(Path::to_path_buf).unwrap_or_else(|| ws_canon.clone()),
        None => ws_canon.clone(),
    };
    let mut dirs = Vec::new();
    let mut cur = start_dir.as_path();
    while cur.starts_with(&ws_canon) {
        dirs.push(cur.to_path_buf());
        if cur == ws_canon {
            break;
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    dirs.reverse();

    let mut found = Vec::new();
    for dir in dirs {
        for filename in ["AGENTS.md", "PROJECT.md"] {
            let candidate = dir.join(filename);
            if let Ok(canon) = candidate.canonicalize()
                && canon.starts_with(&ws_canon)
                && canon.is_file()
                && let Ok(file) = std::fs::File::open(&canon)
            {
                use std::io::Read as _;
                let cap = MAX_READ_BYTES.min(8 * 1024);
                let mut buf = Vec::new();
                if file.take((cap + 1) as u64).read_to_end(&mut buf).is_ok() {
                    let raw = String::from_utf8_lossy(&buf);
                    let rel = canon
                        .strip_prefix(&ws_canon)
                        .unwrap_or(&canon)
                        .to_string_lossy()
                        .replace('\\', "/");
                    found.push(json!({
                        "path": rel,
                        "content": truncate_utf8(&raw, cap),
                    }));
                }
            }
        }
    }
    found
}

fn tool_persistent_memory(
    name: &str,
    args: &Value,
    state: &BridgeToolState,
    ctx: &BridgeToolContext<'_>,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let raw_mem_root = ctx
        .memory_library_root
        .ok_or_else(|| "Attached memory library failed validation".to_owned())?;
    let mem_root = ensure_private_root_outside_workspace(raw_mem_root, ctx.workspace_root)?;
    let store = Store::open_with_short_references(&mem_root, true)
        .map_err(|e| format!("Failed to open persistent memory store: {e}"))?;

    let is_rules = name == pm_tools::RULES;
    let obj = args
        .as_object()
        .ok_or_else(|| "Arguments must be a JSON object".to_owned())?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "action" | "query" | "id" | "text" | "mode" | "token_budget" | "target" | "target_path" | "sources"
        ) {
            return Err(format!("Unsupported field '{key}' for {name}"));
        }
        if !is_rules && matches!(key.as_str(), "target" | "target_path") {
            return Err(format!("Field '{key}' is only valid for project.instruction"));
        }
        if name != pm_tools::KNOWLEDGE && key == "sources" {
            return Err("Field 'sources' is only valid for memory.knowledge".to_owned());
        }
    }

    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or(if args.get("text").is_some() { "write" } else { "read" });
    let project_key = if name == pm_tools::PERSONAL {
        "General".to_owned()
    } else {
        ctx.project_scope.to_owned()
    };
    let scope = Scope {
        project: project_key.clone(),
        chat: ctx.chat_id.to_owned(),
        source: json!({"bridge": true, "chat_id": ctx.chat_id, "tool": name}),
    };

    let explicit_target = args.get("target").and_then(Value::as_str);
    let inferred_kind = if is_rules && explicit_target.is_none() {
        args.get("id")
            .and_then(Value::as_str)
            .and_then(|id| store.kind_for_id(&scope, id).ok().flatten())
            .filter(|k| matches!(k, Kind::Core | Kind::Project))
    } else {
        None
    };

    let kind = if let Some(k) = inferred_kind {
        k
    } else if is_rules {
        match explicit_target.unwrap_or("project") {
            "core" => Kind::Core,
            "project" => Kind::Project,
            other => return Err(format!("Invalid target '{other}'; expected 'core' or 'project'")),
        }
    } else if name == pm_tools::PERSONAL {
        Kind::Personal
    } else {
        Kind::Knowledge
    };

    let token_budget = match args.get("token_budget") {
        None => DEFAULT_TOKEN_BUDGET,
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=16_384).contains(n))
            .ok_or_else(|| "token_budget must be an integer between 1 and 16384".to_owned())?
            as usize,
    };

    match action {
        "write" => {
            let mode = match args.get("mode").and_then(Value::as_str).unwrap_or("add") {
                "add" => Mode::Add,
                "expand" => Mode::Expand,
                "replace" => Mode::Replace,
                "retire" => Mode::Retire,
                other => return Err(format!("Invalid mode '{other}'; expected add, expand, replace, or retire")),
            };
            let id = args.get("id").and_then(Value::as_str).map(str::trim);
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let sources: Vec<String> = args
                .get("sources")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            for src in &sources {
                if !local_ai_core::assess_secret_risk(src).is_clean() {
                    return Err("Source reference appears to contain credentials".to_owned());
                }
            }
            if kind == Kind::Knowledge && !matches!(mode, Mode::Retire) {
                if sources.is_empty() || sources.len() > 8 {
                    return Err(
                        "memory.knowledge requires 1-8 supporting source references observed in this chat"
                            .to_owned(),
                    );
                }
                for src in &sources {
                    let norm = normalize_source_ref(src);
                    if !state.observed_sources.contains(&norm) {
                        return Err(format!(
                            "Source '{src}' was not observed in this chat. Read it with file.read or web.fetch before saving."
                        ));
                    }
                }
            }

            let request_id = format!("bridge:{}:{}", ctx.chat_id, MessageId::new());
            let resp = store
                .write_selected(&scope, &request_id, kind.clone(), mode, id, text, &sources, now_ms)
                .map_err(|e| e.to_string())?;
            let presented = store
                .present_response(&scope, resp)
                .map_err(|e| e.to_string())?;
            let saved_id = presented["id"].as_str().unwrap_or("?");
            let summary = format!("Saved {name} ({saved_id})");
            Ok((presented, summary))
        }
        "read" => {
            if args.get("text").is_some() {
                return Err("read uses query, id, or target_path; omit text".to_owned());
            }
            let kind_filter = if is_rules && explicit_target.is_none() {
                None
            } else {
                Some(&kind)
            };
            let mut entries = if let Some(id) = args.get("id").and_then(Value::as_str) {
                store
                    .read(&scope, id)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .collect()
            } else if let Some(query) = args.get("query").and_then(Value::as_str) {
                store
                    .search(&scope, kind_filter, query, 16)
                    .map_err(|e| e.to_string())?
            } else {
                store
                    .list(&scope.project, kind_filter, false)
                    .map_err(|e| e.to_string())?
            };
            if is_rules && explicit_target.is_none() {
                entries.retain(|e| matches!(e.kind, Kind::Core | Kind::Project));
            }
            let mut out_entries = Vec::new();
            let mut omitted_ids = Vec::new();
            let mut used_tokens = 0usize;
            for entry in &entries {
                let pub_id = store.public_id(entry).unwrap_or_else(|_| entry.id.clone());
                let est = (entry.text.len() / 4).saturating_add(16);
                if used_tokens + est > token_budget && !out_entries.is_empty() {
                    omitted_ids.push(pub_id);
                    continue;
                }
                used_tokens += est;
                out_entries.push(pm_tools::public_entry(entry, pub_id));
            }
            let mut payload = json!({
                "status": "read",
                "entries": out_entries,
                "omitted_ids": omitted_ids,
                "token_budget": token_budget,
            });
            if is_rules && (args.get("target_path").is_some() || (args.get("id").is_none() && args.get("query").is_none())) {
                let target_path = args.get("target_path").and_then(Value::as_str).unwrap_or(".");
                payload["repo_instructions"] = json!(collect_repo_instruction_files(ctx.workspace_root, target_path));
            }
            let count = payload["entries"].as_array().map_or(0, Vec::len);
            Ok((payload, format!("Read {count} {name} record(s)")))
        }
        other => Err(format!("Invalid action '{other}'; expected 'read' or 'write'")),
    }
}

fn load_or_create_owner_id(exec_root: &Path) -> Result<OwnerId, String> {
    let path = exec_root.join("owner-id.txt");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(uuid) = uuid::Uuid::parse_str(raw.trim())
        && uuid.get_version() == Some(uuid::Version::SortRand)
    {
        return Ok(OwnerId::from_uuid(uuid));
    }
    let owner = OwnerId::new();
    std::fs::write(&path, owner.to_string())
        .map_err(|e| format!("Failed to persist execution memory owner id: {e}"))?;
    let _ = local_ai_host::private_fs::restrict(&path);
    Ok(owner)
}

pub(super) fn project_id_for_scope(project_scope: &str) -> ProjectId {
    let project_hash = Sha256Digest::hash(project_scope.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&project_hash.as_bytes()[..16]);
    // Set RFC 9562 v7 version and variant bits for deterministic per-scope ProjectId.
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    ProjectId::from_uuid(uuid::Uuid::from_bytes(bytes))
}

fn ensure_memory_ids(
    exec_root: &Path,
    state: &mut BridgeToolState,
    project_scope: &str,
) -> Result<(OwnerId, ConversationId, BranchId, ProjectId), String> {
    let expected_project = project_id_for_scope(project_scope);
    if let Some(ref ids) = state.memory_ids
        && let (Ok(o), Ok(c), Ok(b), Ok(p)) = (
            uuid::Uuid::parse_str(&ids.owner_id),
            uuid::Uuid::parse_str(&ids.conversation_id),
            uuid::Uuid::parse_str(&ids.branch_id),
            uuid::Uuid::parse_str(&ids.project_id),
        )
        && o.get_version() == Some(uuid::Version::SortRand)
        && c.get_version() == Some(uuid::Version::SortRand)
        && b.get_version() == Some(uuid::Version::SortRand)
        && p.get_version() == Some(uuid::Version::SortRand)
    {
        let cached_project = ProjectId::from_uuid(p);
        if cached_project != expected_project {
            return Err("Cached execution memory project_id does not match current project scope".to_owned());
        }
        return Ok((
            OwnerId::from_uuid(o),
            ConversationId::from_uuid(c),
            BranchId::from_uuid(b),
            cached_project,
        ));
    }
    let owner = load_or_create_owner_id(exec_root)?;
    let conv = ConversationId::new();
    let branch = BranchId::new();
    let project = expected_project;
    state.memory_ids = Some(BridgeMemoryIds {
        owner_id: owner.to_string(),
        conversation_id: conv.to_string(),
        branch_id: branch.to_string(),
        project_id: project.to_string(),
    });
    Ok((owner, conv, branch, project))
}

fn tool_memory_quarantine(
    args: &Value,
    state: &mut BridgeToolState,
    ctx: &BridgeToolContext<'_>,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    if action == "status" {
        let payload = json!({
            "quarantined_candidate_count": state.quarantined_candidate_ids.len(),
            "quarantined_failed_attempt_count": state.quarantined_attempts.len(),
            "recent_failed_attempts": state.quarantined_attempts.iter().rev().take(10).collect::<Vec<_>>(),
        });
        return Ok((
            payload,
            format!(
                "Quarantine: {} candidate(s), {} failed attempt(s)",
                state.quarantined_candidate_ids.len(),
                state.quarantined_attempts.len()
            ),
        ));
    }

    let exec_root =
        ensure_private_root_outside_workspace(ctx.execution_memory_root, ctx.workspace_root)?;
    let (owner_id, conv_id, branch_id, project_id) =
        ensure_memory_ids(&exec_root, state, ctx.project_scope)?;
    let db_path = exec_root.join("memory.sqlite3");
    let mut store = MemoryStore::open(&db_path, now_ms)
        .map_err(|e| format!("Failed to open execution memory store: {e}"))?;
    let profile_hash = Sha256Digest::hash(b"cinderstar:bridge-profile:v1");
    let mut profile_bytes = [0u8; 16];
    profile_bytes.copy_from_slice(&profile_hash.as_bytes()[..16]);
    profile_bytes[6] = (profile_bytes[6] & 0x0f) | 0x70;
    profile_bytes[8] = (profile_bytes[8] & 0x3f) | 0x80;
    let profile_id = local_ai_core::ProfileId::from_uuid(uuid::Uuid::from_bytes(profile_bytes));
    let conv_scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: Some(conv_id),
    };
    let proj_scope = ContextScope {
        owner_id,
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        conversation_id: None,
    };
    if store.conversation(conv_id).is_err() {
        store
            .create_conversation(&ConversationCreate {
                conversation_id: conv_id,
                initial_branch_id: branch_id,
                scope: conv_scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: now_ms,
            })
            .map_err(|e| format!("Failed to initialize memory conversation: {e}"))?;
    }

    match action {
        "propose" => {
            let content = args["content"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 4_096)
                .ok_or("content must be a non-empty string up to 4096 bytes")?;
            let provenance = args
                .get("provenance")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| truncate_utf8(s, 512))
                .unwrap_or_else(|| "model proposal retained in quarantine".to_owned());
            let owner_text = {
                let t = ctx.latest_user_prompt.trim();
                if t.is_empty() {
                    return Err("memory.quarantine propose requires an owner message in this turn".to_owned());
                }
                truncate_utf8(t, 4_096)
            };
            let (owner_msg, inbox_entry, _) = store
                .enqueue_owner_message(
                    &NewMessage {
                        message_id: MessageId::new(),
                        conversation_id: conv_id,
                        branch_id,
                        role: MessageRole::Owner,
                        content: owner_text,
                        occurred_at_ms: now_ms,
                        parent_message_id: None,
                        retry_of_message_id: None,
                        edit_of_message_id: None,
                    },
                    InboxEntryId::new(),
                    "UTC",
                    now_ms,
                )
                .map_err(|e| format!("Failed to record owner provenance message: {e}"))?;
            store
                .commit_disposition(
                    &Disposition {
                        disposition_id: DispositionId::new(),
                        inbox_entry_id: inbox_entry.inbox_entry_id,
                        kind: DispositionKind::Control,
                        goal_id: None,
                        plan_id: None,
                        plan_revision: None,
                        occurred_at_ms: now_ms,
                        rationale: "owner turn authorizing quarantined candidate proposal".to_owned(),
                    },
                    &conv_scope,
                )
                .map_err(|e| format!("Failed to commit owner prompt disposition: {e}"))?;
            let assistant_msg = store
                .append_message(&NewMessage {
                    message_id: MessageId::new(),
                    conversation_id: conv_id,
                    branch_id,
                    role: MessageRole::Assistant,
                    content: content.to_owned(),
                    occurred_at_ms: now_ms.saturating_add(1),
                    parent_message_id: Some(owner_msg.message_id),
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                })
                .map_err(|e| format!("Failed to record proposal message: {e}"))?;
            let memory_id = MemoryId::new();
            let draft = MemoryDraft {
                memory_id,
                expected_prior: None,
                scope_kind: MemoryScope::Project,
                scope: proj_scope,
                applicability: ClaimApplicability::default(),
                kind: MemoryKind::Hypothesis,
                content: content.to_owned(),
                sources: vec![RecordSource {
                    source_type: SourceType::ModelProposal,
                    source_id: assistant_msg.message_id.to_string(),
                    source_sha256: assistant_msg.integrity_sha256,
                    provenance: provenance.clone(),
                }],
                provenance,
                derivation: None,
                authority: MemoryAuthority::ModelProposal,
                created_at_ms: now_ms,
                observed_at_ms: now_ms,
                valid_from_ms: None,
                valid_until_ms: None,
                retention: RetentionPolicy {
                    expires_at_ms: None,
                    delete_when_all_sources_deleted: true,
                },
                supersedes: None,
                corrects: None,
            };
            let record = store
                .propose_memory(&draft, EventId::new())
                .map_err(|e| format!("Quarantine proposal rejected: {e}"))?;
            if state.quarantined_candidate_ids.len() >= MAX_QUARANTINED_CANDIDATES {
                state.quarantined_candidate_ids.remove(0);
            }
            state.quarantined_candidate_ids.push(memory_id.to_string());
            let payload = json!({
                "memory_id": memory_id.to_string(),
                "version": record.version,
                "integrity_sha256": record.integrity_sha256.to_string(),
                "state": "candidate",
                "admission": "candidate",
                "recallable": false,
            });
            Ok((payload, format!("Quarantined candidate {memory_id}")))
        }
        "list_candidates" => {
            let mut candidates = Vec::new();
            for raw_id in &state.quarantined_candidate_ids {
                if let Ok(uuid) = uuid::Uuid::parse_str(raw_id)
                    && let Ok(rec) = store.current_memory(MemoryId::from_uuid(uuid))
                {
                    candidates.push(json!({
                        "memory_id": rec.memory_id.to_string(),
                        "version": rec.version,
                        "integrity_sha256": rec.integrity_sha256.to_string(),
                        "content": rec.content,
                        "state": rec.state,
                        "recallable": rec.state == MemoryState::OWNER_APPROVED
                            || rec.state == MemoryState::CONTROLLER_VERIFIED,
                    }));
                }
            }
            let count = candidates.len();
            Ok((
                json!({"candidates": candidates}),
                format!("Listed {count} quarantined candidate(s)"),
            ))
        }
        "promote" => Err(
            "Candidates cannot be self-promoted by the model; owner approval is required"
                .to_owned(),
        ),
        "recall" => {
            let query = args["query"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 1_024)
                .ok_or("query must be a non-empty string up to 1024 bytes")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n.clamp(1, 32) as u32)
                .unwrap_or(10);
            let hits = store
                .retrieve(&RetrievalQuery {
                    scope: conv_scope,
                    applicability: ClaimApplicability::default(),
                    text: query.to_owned(),
                    limit,
                    applicable_at_ms: now_ms,
                    include_memory: true,
                    include_new_knowledge: true,
                })
                .map_err(|e| format!("Memory recall failed: {e}"))?;
            let out: Vec<Value> = hits
                .into_iter()
                .map(|h| {
                    json!({
                        "stable_id": h.stable_id,
                        "version": h.version,
                        "kind": h.kind,
                        "content": h.content,
                        "authority": h.authority,
                        "integrity_sha256": h.integrity_sha256.to_string(),
                    })
                })
                .collect();
            let count = out.len();
            Ok((
                json!({"hits": out}),
                format!("Recalled {count} verified memory hit(s)"),
            ))
        }
        other => Err(format!("Unsupported action '{other}' for memory.quarantine")),
    }
}

/// Owner-only promotion helper (never exposed to the model tool contract).
#[allow(dead_code)]
pub(in crate::service::owner) fn promote_quarantined_candidate(
    state: &mut BridgeToolState,
    ctx: &BridgeToolContext<'_>,
    raw_id: &str,
    expected_version: u64,
    expected_sha: &str,
    now_ms: i64,
) -> Result<Value, String> {
    if !state.quarantined_candidate_ids.iter().any(|id| id == raw_id) {
        return Err("Candidate ID is not in this chat's quarantine list".to_owned());
    }
    let uuid = uuid::Uuid::parse_str(raw_id).map_err(|_| "Invalid 'memory_id'")?;
    let memory_id = MemoryId::from_uuid(uuid);
    if expected_version < 1 {
        return Err("expected_version must be >= 1".to_owned());
    }
    let expected_sha: Sha256Digest = expected_sha
        .parse()
        .map_err(|_| "Invalid 'expected_integrity_sha256'")?;
    let exec_root =
        ensure_private_root_outside_workspace(ctx.execution_memory_root, ctx.workspace_root)?;
    let expected_project_id = project_id_for_scope(ctx.project_scope);
    let (owner_id, _conv_id, _branch_id, project_id) =
        ensure_memory_ids(&exec_root, state, ctx.project_scope)?;
    if project_id != expected_project_id {
        return Err("Candidate project scope mismatch".to_owned());
    }
    let db_path = exec_root.join("memory.sqlite3");
    let mut store = MemoryStore::open(&db_path, now_ms)
        .map_err(|e| format!("Failed to open execution memory store: {e}"))?;
    let current = store
        .current_memory(memory_id)
        .map_err(|e| format!("Candidate lookup failed: {e}"))?;
    if current.scope.project_id != Some(expected_project_id) {
        return Err("Candidate does not belong to this project scope".to_owned());
    }
    let updated = store
        .transition_memory(&MemoryTransition {
            memory_id,
            expected_version,
            expected_integrity_sha256: expected_sha,
            expected_state: MemoryState::MODEL_CANDIDATE,
            new_state: MemoryState::OWNER_APPROVED,
            authorizing_owner_id: owner_id,
            event_id: EventId::new(),
            occurred_at_ms: now_ms,
        })
        .map_err(|e| format!("Promotion rejected: {e}"))?;
    state.quarantined_candidate_ids.retain(|id| id != raw_id);
    Ok(json!({
        "memory_id": memory_id.to_string(),
        "version": updated.version,
        "integrity_sha256": updated.integrity_sha256.to_string(),
        "admission": "recallable",
        "recallable": true,
    }))
}

fn validate_nonempty_text(args: &Value, field: &str, max_bytes: usize) -> Result<String, String> {
    let val = args
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("'{field}' must be a non-empty string"))?;
    if val.len() > max_bytes {
        return Err(format!("'{field}' exceeds maximum length of {max_bytes} bytes"));
    }
    Ok(val.to_owned())
}

fn validate_criteria(args: &Value) -> Result<Vec<String>, String> {
    let arr = args
        .get("completion_criteria")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= MAX_GOAL_CRITERIA)
        .ok_or_else(|| format!("completion_criteria must contain 1..={MAX_GOAL_CRITERIA} strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_GOAL_TEXT)
            .ok_or_else(|| "Each completion criterion must be a non-empty string".to_owned())?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn tool_goal_create(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    if let Some(ref existing) = state.goal
        && matches!(existing.state.as_str(), "working" | "paused")
    {
        return Err(format!(
            "A goal is already {} (revision {}). Update, finish, or cancel it before creating a new one.",
            existing.state, existing.revision
        ));
    }
    let objective = validate_nonempty_text(args, "objective", MAX_GOAL_TEXT)?;
    let completion_criteria = validate_criteria(args)?;
    let rev = state.goal.as_ref().map_or(1, |g| g.revision.saturating_add(1));
    let record = BridgeGoalRecord {
        objective: objective.clone(),
        completion_criteria,
        state: "working".to_owned(),
        revision: rev,
        reason: None,
        result: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    state.goal = Some(record.clone());
    Ok((
        json!({"active": true, "goal": record}),
        format!("Created goal (r{rev}): {}", truncate_utf8(&objective, 80)),
    ))
}

fn tool_goal_status(state: &BridgeToolState) -> Result<(Value, String), String> {
    match &state.goal {
        Some(goal) => {
            let active = matches!(goal.state.as_str(), "working" | "paused");
            Ok((
                json!({"active": active, "goal": goal}),
                format!("Goal {} (r{})", goal.state, goal.revision),
            ))
        }
        None => Ok((json!({"active": false, "goal": Value::Null}), "No goal set".to_owned())),
    }
}

fn tool_goal_update(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let goal = state
        .goal
        .as_mut()
        .filter(|g| matches!(g.state.as_str(), "working" | "paused"))
        .ok_or("No active goal to update")?;
    let mut changed = false;
    if args.get("objective").is_some() {
        goal.objective = validate_nonempty_text(args, "objective", MAX_GOAL_TEXT)?;
        changed = true;
    }
    if args.get("completion_criteria").is_some() {
        goal.completion_criteria = validate_criteria(args)?;
        changed = true;
    }
    if !changed {
        return Err("Provide objective and/or completion_criteria to update".to_owned());
    }
    goal.revision = goal.revision.saturating_add(1);
    goal.updated_at_ms = now_ms;
    let snapshot = goal.clone();
    Ok((
        json!({"active": true, "goal": snapshot}),
        format!("Updated goal (r{})", snapshot.revision),
    ))
}

fn tool_goal_pause(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let goal = state
        .goal
        .as_mut()
        .filter(|g| g.state == "working")
        .ok_or("Only a working goal can be paused")?;
    goal.reason = Some(validate_nonempty_text(args, "reason", MAX_GOAL_TEXT)?);
    goal.state = "paused".to_owned();
    goal.revision = goal.revision.saturating_add(1);
    goal.updated_at_ms = now_ms;
    let snapshot = goal.clone();
    Ok((
        json!({"active": true, "goal": snapshot}),
        format!("Paused goal (r{})", snapshot.revision),
    ))
}

fn tool_goal_resume(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let goal = state
        .goal
        .as_mut()
        .filter(|g| g.state == "paused")
        .ok_or("Only a paused goal can be resumed")?;
    goal.reason = args
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8(s, MAX_GOAL_TEXT));
    goal.state = "working".to_owned();
    goal.revision = goal.revision.saturating_add(1);
    goal.updated_at_ms = now_ms;
    let snapshot = goal.clone();
    Ok((
        json!({"active": true, "goal": snapshot}),
        format!("Resumed goal (r{})", snapshot.revision),
    ))
}

fn tool_goal_finish(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let goal = state
        .goal
        .as_mut()
        .filter(|g| matches!(g.state.as_str(), "working" | "paused"))
        .ok_or("No active goal to finish")?;
    goal.result = Some(validate_nonempty_text(args, "result", MAX_GOAL_TEXT)?);
    goal.state = "completed".to_owned();
    goal.revision = goal.revision.saturating_add(1);
    goal.updated_at_ms = now_ms;
    let snapshot = goal.clone();
    Ok((
        json!({"active": false, "goal": snapshot}),
        format!("Completed goal (r{})", snapshot.revision),
    ))
}

fn tool_goal_cancel(
    state: &mut BridgeToolState,
    args: &Value,
    now_ms: i64,
) -> Result<(Value, String), String> {
    let goal = state
        .goal
        .as_mut()
        .filter(|g| matches!(g.state.as_str(), "working" | "paused"))
        .ok_or("No active goal to cancel")?;
    goal.reason = Some(validate_nonempty_text(args, "reason", MAX_GOAL_TEXT)?);
    goal.state = "cancelled".to_owned();
    goal.revision = goal.revision.saturating_add(1);
    goal.updated_at_ms = now_ms;
    let snapshot = goal.clone();
    Ok((
        json!({"active": false, "goal": snapshot}),
        format!("Cancelled goal (r{})", snapshot.revision),
    ))
}

fn valid_plan_step_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PLAN_STEP_ID {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_artifact_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_PLAN_ARTIFACT_BYTES
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.chars().any(char::is_control)
    {
        return false;
    }
    raw.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn tool_plan_set(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let raw_steps = args
        .get("steps")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= MAX_PLAN_STEPS)
        .ok_or_else(|| format!("steps must contain 1..={MAX_PLAN_STEPS} items"))?;
    let mut seen = BTreeSet::new();
    let mut steps = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        let id = item["stable_id"]
            .as_str()
            .filter(|s| valid_plan_step_id(s))
            .ok_or_else(|| {
                "Each step stable_id must match ^[a-z][a-z0-9_]*$ (1..=32 chars)".to_owned()
            })?;
        if !seen.insert(id.to_owned()) {
            return Err(format!("Duplicate step stable_id '{id}'"));
        }
        let objective = validate_nonempty_text(item, "objective", MAX_PLAN_OBJECTIVE)?;
        let expected_artifacts = match item.get("expected_artifacts") {
            None => Vec::new(),
            Some(v) => {
                let arr = v
                    .as_array()
                    .filter(|a| a.len() <= MAX_PLAN_ARTIFACTS)
                    .ok_or_else(|| format!("expected_artifacts max {MAX_PLAN_ARTIFACTS} items"))?;
                let mut paths = Vec::with_capacity(arr.len());
                for p in arr {
                    let s = p
                        .as_str()
                        .filter(|s| valid_artifact_path(s))
                        .ok_or_else(|| {
                            "expected_artifacts entries must be repo-relative file paths without traversal"
                                .to_owned()
                        })?;
                    paths.push(s.to_owned());
                }
                paths
            }
        };
        steps.push(BridgePlanStep {
            stable_id: id.to_owned(),
            objective,
            phase: "pending".to_owned(),
            expected_artifacts,
            blocker: None,
        });
    }
    let requested_active = args["active_step_id"].as_str().unwrap_or("");
    if !seen.contains(requested_active) {
        return Err(format!("Unknown active_step_id '{requested_active}'"));
    }
    let active_step_id = requested_active.to_owned();
    for step in &mut steps {
        if step.stable_id == active_step_id {
            step.phase = "active".to_owned();
        }
    }
    let revision = state.tactical_plan.as_ref().map_or(1, |p| p.revision.saturating_add(1));
    let plan = BridgeTacticalPlan {
        active_step_id: active_step_id.clone(),
        revision,
        steps,
    };
    state.tactical_plan = Some(plan.clone());
    Ok((
        json!({"active": true, "plan": plan}),
        format!("Set plan (r{revision}, {} steps, active={active_step_id})", plan.steps.len()),
    ))
}

fn tool_plan_read(state: &BridgeToolState) -> Result<(Value, String), String> {
    match &state.tactical_plan {
        Some(plan) => Ok((
            json!({"active": true, "plan": plan}),
            format!("Plan r{} ({} steps, active={})", plan.revision, plan.steps.len(), plan.active_step_id),
        )),
        None => Ok((json!({"active": false, "plan": Value::Null}), "No tactical plan set".to_owned())),
    }
}

fn tool_plan_update(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let plan = state
        .tactical_plan
        .as_mut()
        .ok_or("No tactical plan set; call plan.set first")?;
    let step_id = args["step_id"].as_str().ok_or("Missing 'step_id'")?;
    let phase = args["phase"]
        .as_str()
        .filter(|p| matches!(*p, "pending" | "active" | "completed" | "blocked"))
        .ok_or("phase must be pending, active, completed, or blocked")?;
    let blocker = args
        .get("blocker")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8(s, MAX_PLAN_OBJECTIVE));
    let next_active = args
        .get("next_active_step_id")
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(ref next_id) = next_active {
        if next_id == step_id && phase != "active" {
            return Err(
                "next_active_step_id cannot equal step_id when phase is not 'active'".to_owned(),
            );
        }
        if !plan.steps.iter().any(|s| s.stable_id == *next_id) {
            return Err(format!("Unknown next_active_step_id '{next_id}'"));
        }
    }
    let Some(target) = plan.steps.iter_mut().find(|s| s.stable_id == step_id) else {
        return Err(format!("Unknown step_id '{step_id}'"));
    };
    target.phase = phase.to_owned();
    target.blocker = if phase == "blocked" { blocker } else { None };
    if phase == "active" {
        plan.active_step_id = step_id.to_owned();
        for s in &mut plan.steps {
            if s.stable_id != step_id && s.phase == "active" {
                s.phase = "pending".to_owned();
            }
        }
    } else if let Some(next_id) = next_active {
        plan.active_step_id = next_id.clone();
        for s in &mut plan.steps {
            if s.stable_id == next_id {
                s.phase = "active".to_owned();
                s.blocker = None;
            } else if s.phase == "active" {
                s.phase = "pending".to_owned();
            }
        }
    }
    plan.revision = plan.revision.saturating_add(1);
    let snapshot = plan.clone();
    Ok((
        json!({"active": true, "plan": snapshot}),
        format!("Plan r{}: {step_id} -> {phase}", snapshot.revision),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::owner::local_bridge_tools::{
        CORE_TOOL_NAMES, active_tool_definitions, all_tool_definitions, execute_tool_with_context,
    };
    use std::sync::atomic::AtomicBool;

    fn test_ctx<'a>(
        ws: &'a Path,
        mem: &'a Path,
        exec_mem: &'a Path,
    ) -> BridgeToolContext<'a> {
        BridgeToolContext {
            workspace_root: ws,
            platform_root: mem.parent().unwrap_or(mem),
            memory_library_root: Some(mem),
            execution_memory_root: exec_mem,
            chat_id: "phase1-test-chat",
            project_scope: "workspace:test0123456789ab",
            latest_user_prompt: "Investigate compiler flags and record findings.",
        }
    }

    #[test]
    fn lazy_catalog_starts_lean_loads_on_demand_and_autoloads_direct_calls() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let all = all_tool_definitions();
        assert_eq!(all.len(), 42, "expected 10 core + 32 on-demand tools");
        assert_eq!(CORE_TOOL_NAMES.len(), 10);

        let initial = active_tool_definitions(&state);
        assert_eq!(initial.len(), 10);
        assert!(initial.iter().any(|t| t.name == "catalog.search"));
        assert!(initial.iter().any(|t| t.name == "catalog.load"));
        assert!(!initial.iter().any(|t| t.name == "memory.knowledge"));

        let (ok_s, res_s, _) = execute_tool_with_context(
            "catalog.search",
            &json!({"family": "memory"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_s, "res_s={res_s}");
        assert_eq!(res_s["data"]["matches"].as_array().unwrap().len(), 4);

        let (ok_l, res_l, _) = execute_tool_with_context(
            "catalog.load",
            &json!({"family": "memory"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_l, "res_l={res_l}");
        assert_eq!(active_tool_definitions(&state).len(), 14);
        assert!(active_tool_definitions(&state).iter().any(|t| t.name == "memory.quarantine"));

        // Direct call auto-loads without explicit catalog.load
        let (ok_g, _, _) = execute_tool_with_context(
            "goal.status",
            &json!({}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_g);
        assert!(state.loaded_tools.contains("goal.status"));
    }

    #[test]
    fn persistent_memory_tools_enforce_sources_secrets_scope_and_core_rules() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let ctrl = dir.path().join("ctrl");
        let mem = dir.path().join("mem");
        let exec_mem = dir.path().join("exec_mem");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&ctrl).unwrap();
        std::fs::write(ws.join("AGENTS.md"), "Always keep changes minimal.\n").unwrap();
        std::fs::write(ws.join("notes.txt"), "Latency target is 40ms.\n").unwrap();

        let ctx = test_ctx(&ws, &mem, &exec_mem);
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        // Reject memory root inside workspace
        let bad_mem = ws.join("inside-mem");
        let bad_ctx = test_ctx(&ws, &bad_mem, &exec_mem);
        let (ok_bad, _, _) = execute_tool_with_context(
            "memory.personal",
            &json!({"action": "write", "text": "Prefers Rust"}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&bad_ctx),
        );
        assert!(!ok_bad);
        assert!(!bad_mem.exists(), "must not create inside-workspace dir before rejecting");

        // Reject secret-looking error text in quarantined attempts
        record_quarantined_attempt(
            &mut state,
            "web.fetch",
            "Failed with api_key=sk-proj-1234567890abcdef1234567890",
            1,
        );
        assert!(
            state.quarantined_attempts.last().unwrap().error.contains("redacted"),
            "expected redacted error"
        );

        // Reject secret-looking text
        let (ok_sec, _, _) = execute_tool_with_context(
            "memory.personal",
            &json!({"action": "write", "text": "OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890"}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(!ok_sec);

        // Personal write/read/retire roundtrip with short P-prefixed ID
        let (ok_pw, pw, _) = execute_tool_with_context(
            "memory.personal",
            &json!({"action": "write", "text": "Prefers concise replies."}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_pw, "pw={pw}");
        let pid = pw["data"]["id"].as_str().unwrap().to_owned();
        assert!(pid.starts_with('P'), "expected short P id, got {pid}");

        let (ok_pr, pr, _) = execute_tool_with_context(
            "memory.personal",
            &json!({"action": "read", "id": pid}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_pr, "pr={pr}");
        assert_eq!(pr["data"]["entries"].as_array().unwrap().len(), 1);

        // Knowledge requires observed source read in this chat
        let (ok_unobs, unobs, _) = execute_tool_with_context(
            "memory.knowledge",
            &json!({"action": "write", "text": "Latency target is 40ms", "sources": ["notes.txt"]}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(!ok_unobs);
        assert!(unobs["error"].as_str().unwrap().contains("not observed"));

        // Observe via file.read, then knowledge save succeeds
        let (ok_rd, _, _) = execute_tool_with_context(
            "file.read",
            &json!({"path": "notes.txt"}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_rd);

        let (ok_kw, kw, _) = execute_tool_with_context(
            "memory.knowledge",
            &json!({"action": "write", "text": "Latency target is 40ms", "sources": ["notes.txt"]}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_kw, "kw={kw}");
        assert!(kw["data"]["id"].as_str().unwrap().starts_with('K'));

        // Core rule + repo AGENTS.md resolution
        let (ok_cw, cw, _) = execute_tool_with_context(
            "project.instruction",
            &json!({"action": "write", "target": "core", "text": "Run unit tests after every edit."}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_cw, "cw={cw}");
        let loaded_core = load_core_project_instructions(&mem, ctx.project_scope).unwrap();
        assert!(loaded_core.contains("Run unit tests after every edit."));

        let (ok_ir, ir, _) = execute_tool_with_context(
            "project.instruction",
            &json!({"action": "read", "target_path": "."}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_ir, "ir={ir}");
        assert_eq!(ir["data"]["repo_instructions"][0]["path"], "AGENTS.md");
    }

    #[test]
    fn memory_quarantine_isolates_candidates_until_cas_promotion() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let ctrl = dir.path().join("ctrl");
        let mem = dir.path().join("mem");
        let exec_mem = dir.path().join("exec_mem");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&ctrl).unwrap();
        let ctx = test_ctx(&ws, &mem, &exec_mem);
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok_p, prop, _) = execute_tool_with_context(
            "memory.quarantine",
            &json!({
                "action": "propose",
                "content": "cobaltfalcon compiler flag enables deterministic output",
                "provenance": "unverified retry observation"
            }),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_p, "prop={prop}");
        let mid = prop["data"]["memory_id"].as_str().unwrap().to_owned();
        let sha = prop["data"]["integrity_sha256"].as_str().unwrap().to_owned();
        let ver = prop["data"]["version"].as_u64().unwrap();
        assert_eq!(prop["data"]["recallable"], false);

        // Quarantined candidate MUST NOT appear in recall
        let (ok_r1, r1, _) = execute_tool_with_context(
            "memory.quarantine",
            &json!({"action": "recall", "query": "cobaltfalcon"}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_r1, "r1={r1}");
        assert!(r1["data"]["hits"].as_array().unwrap().is_empty());

        // Model CANNOT self-promote via memory.quarantine tool
        let (ok_self, self_err, _) = execute_tool_with_context(
            "memory.quarantine",
            &json!({
                "action": "promote",
                "memory_id": mid,
                "expected_version": ver,
                "expected_integrity_sha256": sha
            }),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(!ok_self);
        assert!(self_err["error"].as_str().unwrap().contains("owner approval"));

        // Owner-only helper rejects wrong CAS hash and wrong project scope (even with cached memory_ids!)
        let bad_sha = "0".repeat(64);
        assert!(promote_quarantined_candidate(&mut state, &ctx, &mid, ver, &bad_sha, 1).is_err());
        let mut wrong_scope_ctx = test_ctx(&ws, &mem, &exec_mem);
        wrong_scope_ctx.project_scope = "workspace:different0000000";
        wrong_scope_ctx.memory_library_root = Some(&mem);
        assert!(promote_quarantined_candidate(&mut state, &wrong_scope_ctx, &mid, ver, &sha, 1).is_err());

        // Valid CAS promotion via owner-only helper makes it recallable
        let prom = promote_quarantined_candidate(
            &mut state,
            &ctx,
            &mid,
            ver,
            &sha,
            jiff::Timestamp::now().as_millisecond(),
        )
        .expect("owner CAS promotion");
        assert_eq!(prom["recallable"], true);

        let (ok_r2, r2, _) = execute_tool_with_context(
            "memory.quarantine",
            &json!({"action": "recall", "query": "cobaltfalcon"}),
            &ws,
            &ctrl,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok_r2, "r2={r2}");
        assert_eq!(r2["data"]["hits"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn goal_and_plan_lifecycles_and_legacy_deserialization() {
        let legacy: BridgeToolState = serde_json::from_str(
            r#"{"checklist":[],"problems":[],"next_problem_id":0}"#,
        )
        .unwrap();
        assert!(legacy.loaded_tools.is_empty());
        assert!(legacy.goal.is_none());
        assert!(legacy.tactical_plan.is_none());

        let dir = tempfile::tempdir().unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok, g1, _) = execute_tool_with_context(
            "goal.create",
            &json!({"objective": "Ship Phase 1", "completion_criteria": ["Tests pass"]}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "g1={g1}");
        assert!(!execute_tool_with_context(
            "goal.create",
            &json!({"objective": "Dup", "completion_criteria": ["X"]}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        ).0);
        assert!(execute_tool_with_context("goal.pause", &json!({"reason": "waiting"}), dir.path(), dir.path(), &mut state, &cancel, None).0);
        assert!(execute_tool_with_context("goal.resume", &json!({}), dir.path(), dir.path(), &mut state, &cancel, None).0);
        assert!(execute_tool_with_context("goal.finish", &json!({"result": "Done"}), dir.path(), dir.path(), &mut state, &cancel, None).0);
        assert!(!execute_tool_with_context("goal.pause", &json!({"reason": "late"}), dir.path(), dir.path(), &mut state, &cancel, None).0);

        let (ok_ps, ps, _) = execute_tool_with_context(
            "plan.set",
            &json!({
                "steps": [
                    {"stable_id": "wire_tools", "objective": "Wire tools", "expected_artifacts": ["src/main.rs"]},
                    {"stable_id": "run_tests", "objective": "Run tests"}
                ],
                "active_step_id": "wire_tools"
            }),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_ps, "ps={ps}");
        assert_eq!(state.tactical_plan.as_ref().unwrap().active_step_id, "wire_tools");

        let (ok_pu, pu, _) = execute_tool_with_context(
            "plan.update",
            &json!({"step_id": "wire_tools", "phase": "completed", "next_active_step_id": "run_tests"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_pu, "pu={pu}");
        let plan = state.tactical_plan.as_ref().unwrap();
        assert_eq!(plan.active_step_id, "run_tests");
        assert_eq!(plan.steps[0].phase, "completed");
        assert_eq!(plan.steps[1].phase, "active");

        // Reject traversal in expected_artifacts
        assert!(!execute_tool_with_context(
            "plan.set",
            &json!({
                "steps": [{"stable_id": "bad", "objective": "Bad", "expected_artifacts": ["../secret"]}],
                "active_step_id": "bad"
            }),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        ).0);

        // Reject unknown active_step_id in plan.set
        assert!(!execute_tool_with_context(
            "plan.set",
            &json!({
                "steps": [{"stable_id": "alpha", "objective": "Alpha"}],
                "active_step_id": "nonexistent"
            }),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        ).0);

        // Reject next_active_step_id == step_id when phase != "active"
        assert!(!execute_tool_with_context(
            "plan.update",
            &json!({"step_id": "run_tests", "phase": "completed", "next_active_step_id": "run_tests"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        ).0);

        // Prefix family load (goal -> all 7 goal.* tools)
        let (ok_gl, gl, _) = execute_tool_with_context(
            "catalog.load",
            &json!({"family": "goal"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok_gl, "gl={gl}");
        assert_eq!(gl["data"]["loaded"].as_array().unwrap().len(), 7);
    }
}
