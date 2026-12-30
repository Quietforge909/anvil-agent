//! Confined v0.1 tool suite for the direct local/pod chat bridge.
//!
//! Every filesystem, git, and process operation is strictly confined to the
//! chat's canonical `workspace_root`. Sensitive custody files (`.dpapi`,
//! `native-service.key`, vault indexes, etc.) are always blocked, `web.fetch`
//! rejects loopback/private/link-local/unspecified IPs against SSRF, `skill`
//! only exposes `skills/skill-builder/SKILL.md`, and Desktop Use is absent.

#[path = "local_bridge_phase1.rs"]
mod phase1;
#[path = "local_bridge_phase2.rs"]
mod phase2;
pub(super) use phase1::{
    BridgeGoalRecord, BridgeMemoryIds, BridgeTacticalPlan, BridgeToolContext,
    QuarantinedToolAttempt, load_core_project_instructions, record_quarantined_attempt,
};

use local_ai_core::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const MAX_READ_BYTES: usize = 64 * 1024;
const MAX_WRITE_BYTES: usize = 512 * 1024;
const MAX_LIST_ENTRIES: usize = 200;
const MAX_SEARCH_MATCHES: usize = 100;
const MAX_PROCESS_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_JOB_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_JOB_TIMEOUT_SECS: u64 = 1_800;
const MAX_WEB_BYTES: usize = 32 * 1024;
const MAX_PROCESS_TIMEOUT_SECS: u64 = 30;
const MAX_SEARCH_LIMIT: usize = 10;
const WEB_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(windows)]
pub(super) const BRIDGE_SYSTEM_PROMPT: &str = "You are Local AI working inside the user's selected workspace folder. Host OS: Windows (process.run executes via cmd.exe /C; terminal.session provides persistent ConPTY shells). Core tools are loaded upfront; call catalog.search / catalog.load (or invoke directly to auto-load) for extra families: editing (file.edit, file.facts, project.map, git.commit), project (project.search, project.context, project.explore, project.navigate, project.instructions), terminal (terminal.session), jobs (process.job), web (web.fetch, web.search), browser (browser.session), memory (memory.personal, memory.knowledge, project.instruction, memory.quarantine), planning (goal.*, plan.*, checklist, problems), skills (skill). Read project instructions when starting work in a new area; only save sourced findings with memory.knowledge after reading the source; keep unverified proposals in memory.quarantine. Always keep changes minimal and verify your work. Desktop Use / screen control is disabled in this edition.";
#[cfg(not(windows))]
pub(super) const BRIDGE_SYSTEM_PROMPT: &str = "You are Local AI working inside the user's selected workspace folder. Host OS: Linux/Unix (process.run executes via sh -c; terminal.session provides persistent interactive shells). Core tools are loaded upfront; call catalog.search / catalog.load (or invoke directly to auto-load) for extra families: editing (file.edit, file.facts, project.map, git.commit), project (project.search, project.context, project.explore, project.navigate, project.instructions), terminal (terminal.session), jobs (process.job), web (web.fetch, web.search), browser (browser.session), memory (memory.personal, memory.knowledge, project.instruction, memory.quarantine), planning (goal.*, plan.*, checklist, problems), skills (skill). Read project instructions when starting work in a new area; only save sourced findings with memory.knowledge after reading the source; keep unverified proposals in memory.quarantine. Always keep changes minimal and verify your work. Desktop Use / screen control is disabled in this edition.";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ChecklistItem {
    pub id: String,
    pub text: String,
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ProblemItem {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub resolved: bool,
}

pub(super) const DEFAULT_COMPACTION_RESERVE_PCT: u8 = 15;
pub(super) const MIN_COMPACTION_RESERVE_PCT: u8 = 5;
pub(super) const MAX_COMPACTION_RESERVE_PCT: u8 = 50;

const fn default_compaction_reserve_pct() -> u8 {
    DEFAULT_COMPACTION_RESERVE_PCT
}

#[derive(Default)]
struct BridgeJobInner {
    command: String,
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<local_ai_host::windows_job::WindowsJob>,
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    finished: bool,
    cancelled: bool,
    timed_out: bool,
}

fn terminate_job_process(inner: &mut BridgeJobInner) {
    #[cfg(windows)]
    if let Some(job) = inner.job.take() {
        let _ = job.terminate(Duration::from_secs(2));
    }
    if let Some(mut child) = inner.child.take() {
        #[cfg(unix)]
        {
            let pid = child.id() as i32;
            if pid > 0 {
                let _ = Command::new("kill").args(["-KILL", &format!("-{pid}")]).status();
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[derive(Default)]
pub(super) struct BridgeJobRegistry {
    next_id: u32,
    jobs: BTreeMap<String, Arc<Mutex<BridgeJobInner>>>,
}

impl std::fmt::Debug for BridgeJobRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeJobRegistry")
            .field("next_id", &self.next_id)
            .field("jobs_count", &self.jobs.len())
            .finish()
    }
}

impl Drop for BridgeJobRegistry {
    fn drop(&mut self) {
        for job in self.jobs.values() {
            if let Ok(mut inner) = job.lock() {
                terminate_job_process(&mut inner);
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct BridgeToolState {
    pub checklist: Vec<ChecklistItem>,
    pub problems: Vec<ProblemItem>,
    next_problem_id: u32,
    #[serde(default = "default_compaction_reserve_pct")]
    pub compaction_reserve_pct: u8,
    #[serde(default)]
    pub loaded_tools: BTreeSet<String>,
    #[serde(default)]
    pub observed_sources: BTreeSet<String>,
    #[serde(default)]
    pub goal: Option<BridgeGoalRecord>,
    #[serde(default)]
    pub tactical_plan: Option<BridgeTacticalPlan>,
    #[serde(default)]
    pub memory_ids: Option<BridgeMemoryIds>,
    #[serde(default)]
    pub quarantined_candidate_ids: Vec<String>,
    #[serde(default)]
    pub quarantined_attempts: Vec<QuarantinedToolAttempt>,
    #[serde(skip)]
    pub compact_now: bool,
    #[serde(skip)]
    jobs: Arc<Mutex<BridgeJobRegistry>>,
    #[serde(skip)]
    pub(super) terminals: Arc<Mutex<phase2::BridgeTerminalRegistry>>,
    #[serde(skip)]
    pub(super) browsers: Arc<Mutex<phase2::BridgeBrowserRegistry>>,
}

impl Default for BridgeToolState {
    fn default() -> Self {
        Self {
            checklist: Vec::new(),
            problems: Vec::new(),
            next_problem_id: 0,
            compaction_reserve_pct: DEFAULT_COMPACTION_RESERVE_PCT,
            loaded_tools: BTreeSet::new(),
            observed_sources: BTreeSet::new(),
            goal: None,
            tactical_plan: None,
            memory_ids: None,
            quarantined_candidate_ids: Vec::new(),
            quarantined_attempts: Vec::new(),
            compact_now: false,
            jobs: Arc::new(Mutex::new(BridgeJobRegistry::default())),
            terminals: Arc::new(Mutex::new(phase2::BridgeTerminalRegistry::default())),
            browsers: Arc::new(Mutex::new(phase2::BridgeBrowserRegistry::default())),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ToolEvent {
    #[serde(default)]
    pub ordinal: u64,
    pub id: String,
    pub tool_name: String,
    pub ok: bool,
    pub summary: String,
    pub timestamp_ms: i64,
}

pub(super) fn dec7_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "file.read".to_owned(),
            description: "Read a UTF-8 file inside the workspace (max 64 KB).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative file path." },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.list".to_owned(),
            description: "List files and directories inside the workspace.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative directory path (default '.')." },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 4 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.search".to_owned(),
            description: "Search text across files inside the workspace (case-insensitive substring).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string" }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.write".to_owned(),
            description: "Create or overwrite a UTF-8 file inside the workspace (max 512 KB).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.edit".to_owned(),
            description: "Replace exact text inside a workspace file.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" }
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.patch".to_owned(),
            description: "Apply atomic multi-hunk edits or 1-based line-range replacements to a workspace file.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "ranges": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "start_line": { "type": "integer", "minimum": 1 },
                                "end_line": { "type": "integer", "minimum": 1 },
                                "new_lines": { "type": "array", "items": { "type": "string" } }
                            },
                            "required": ["start_line", "end_line", "new_lines"],
                            "additionalProperties": false
                        }
                    },
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old": { "type": "string" },
                                "new": { "type": "string" },
                                "replace_all": { "type": "boolean" }
                            },
                            "required": ["old", "new"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "file.facts".to_owned(),
            description: "Inspect language, line count, byte size, and top-level symbols of a workspace file.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "project.map".to_owned(),
            description: "Map workspace source files and extract function/symbol line ranges using tree-sitter (Rust, Python, C, C++, Verilog, VHDL).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "max_files": { "type": "integer", "minimum": 1, "maximum": 120 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "git.inspect".to_owned(),
            description: "Run read-only git inspection inside the workspace (status, diff, log).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "diff", "log"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "git.commit".to_owned(),
            description: "Stage confined workspace changes and create a git commit.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string", "minLength": 1, "maxLength": 500 },
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "all": { "type": "boolean" }
                },
                "required": ["message"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "process.run".to_owned(),
            description: if cfg!(windows) {
                "Run a Windows cmd.exe /C command inside the workspace with a bounded timeout (<= 30s)."
            } else {
                "Run a Linux/Unix sh -c command inside the workspace with a bounded timeout (<= 30s)."
            }
            .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30 }
                },
                "required": ["command"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "process.job".to_owned(),
            description: "Manage long-running background commands inside the workspace (start, poll, cancel, list; timeout up to 1800s).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "poll", "cancel", "list"] },
                    "command": { "type": "string" },
                    "working_directory": { "type": "string" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 1800 },
                    "job_id": { "type": "string" },
                    "wait_secs": { "type": "integer", "minimum": 0, "maximum": 15 }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "web.fetch".to_owned(),
            description: "Fetch a public HTTP/HTTPS URL and extract readable text (blocks local/private IPs).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string" }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "web.search".to_owned(),
            description: "Search the public web via DuckDuckGo HTML.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10 }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "checklist".to_owned(),
            description: "Track tasks for this chat (list, set, update).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "set", "update"] },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "text": { "type": "string" },
                                "status": { "type": "string" }
                            },
                            "required": ["id", "text", "status"]
                        }
                    },
                    "id": { "type": "string" },
                    "status": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "problems".to_owned(),
            description: "Track open issues or findings for this chat (list, add, resolve).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "add", "resolve"] },
                    "title": { "type": "string" },
                    "detail": { "type": "string" },
                    "id": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "skill".to_owned(),
            description: "List or read skills in ./skills/ (includes built-in skill-builder).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "read"] },
                    "name": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "context.compact".to_owned(),
            description: "Configure automatic context compaction reserve % (default 15%, triggering at 85% context used) or request immediate compaction of older turns.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "reserve_pct": { "type": "integer", "minimum": 5, "maximum": 50 },
                    "compact_now": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "catalog.search".to_owned(),
            description: "Search the on-demand tool catalog by keyword or family without loading full schemas.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "maxLength": 128 },
                    "family": { "type": "string", "maxLength": 64 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "catalog.load".to_owned(),
            description: "Load one or more on-demand tool schemas (by name, tools list, or family) into active context for subsequent steps.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "tools": { "type": "array", "items": { "type": "string" }, "maxItems": 32 },
                    "family": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "catalog.explore".to_owned(),
            description: "Inspect available tool families or retrieve full JSON input schemas and usage details for any tool.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "describe"] },
                    "tool": { "type": "string" },
                    "family": { "type": "string" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
    ]
}

const CORE_TOOL_NAMES: &[&str] = &[
    "file.read",
    "file.list",
    "file.search",
    "file.write",
    "file.patch",
    "process.run",
    "git.inspect",
    "catalog.search",
    "catalog.load",
    "context.compact",
];

fn tool_family(name: &str) -> &'static str {
    match name {
        "file.read" | "file.list" | "file.search" | "file.write" | "file.patch" | "process.run"
        | "git.inspect" | "context.compact" => "core",
        "catalog.search" | "catalog.load" | "catalog.explore" => "catalog",
        "file.edit" | "file.facts" | "project.map" | "git.commit" => "editing",
        "project.search" | "project.context" | "project.explore" | "project.navigate"
        | "project.instructions" => "project",
        "terminal.session" => "terminal",
        "process.job" => "jobs",
        "web.fetch" | "web.search" => "web",
        "browser.session" => "browser",
        "memory.personal" | "memory.knowledge" | "project.instruction" | "memory.quarantine" => {
            "memory"
        }
        "goal.create" | "goal.status" | "goal.update" | "goal.pause" | "goal.resume"
        | "goal.finish" | "goal.cancel" | "plan.set" | "plan.read" | "plan.update"
        | "checklist" | "problems" => "planning",
        "skill" => "skills",
        _ => "other",
    }
}

pub(super) fn all_tool_definitions() -> Vec<ToolDefinition> {
    let mut defs = dec7_tool_definitions();
    defs.extend(phase1::phase1_tool_definitions());
    defs.extend(phase2::phase2_tool_definitions());
    defs
}

pub(super) fn active_tool_definitions(state: &BridgeToolState) -> Vec<ToolDefinition> {
    all_tool_definitions()
        .into_iter()
        .filter(|d| {
            CORE_TOOL_NAMES.contains(&d.name.as_str()) || state.loaded_tools.contains(&d.name)
        })
        .collect()
}

fn is_sensitive_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let raw = os.to_string_lossy().to_ascii_lowercase();
            let normalized = if cfg!(windows) {
                raw.split(':')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(['.', ' '])
            } else {
                raw.as_str()
            };
            if normalized.ends_with(".dpapi")
                || matches!(
                    normalized,
                    "native-service.key"
                        | "public-pod-config.json"
                        | "keys-index.json"
                        | ".vault.key"
                        | "pod-keys"
                )
            {
                return true;
            }
        }
    }
    false
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    #[cfg(not(windows))]
    false
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name
        .split(':')
        .next()
        .unwrap_or(name)
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(super) fn resolve_confined_path(
    workspace_root: &Path,
    raw: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path must not be empty".to_owned());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Path must not contain control characters".to_owned());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("UNC/network paths are not allowed".to_owned());
    }
    let rel = Path::new(trimmed);
    for comp in rel.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return Err("Path traversal ('..') or drive prefix escapes are not allowed".to_owned());
        }
        if let Component::Normal(os) = comp
            && is_windows_reserved_device_name(&os.to_string_lossy())
        {
            return Err("Reserved device names are not allowed".to_owned());
        }
    }
    let canon_root = workspace_root
        .canonicalize()
        .map_err(|e| format!("Workspace root unavailable: {e}"))?;
    let candidate = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        let mut out = canon_root.clone();
        for comp in rel.components() {
            if let Component::Normal(os) = comp {
                out.push(os);
            }
        }
        out
    };
    if is_sensitive_path(&candidate) {
        return Err("Access to sensitive key/custody files is blocked".to_owned());
    }

    if must_exist {
        let meta = std::fs::symlink_metadata(&candidate)
            .map_err(|e| format!("Path not found or inaccessible: {e}"))?;
        if is_symlink_or_reparse(&meta) {
            let target = candidate
                .canonicalize()
                .map_err(|e| format!("Invalid symlink target: {e}"))?;
            if !target.starts_with(&canon_root) {
                return Err("Symlink escapes workspace root".to_owned());
            }
        }
        let canon = candidate
            .canonicalize()
            .map_err(|e| format!("Could not resolve path: {e}"))?;
        if !canon.starts_with(&canon_root) {
            return Err("Path escapes workspace root".to_owned());
        }
        if is_sensitive_path(&canon) {
            return Err("Access to sensitive key/custody files is blocked".to_owned());
        }
        return Ok(canon);
    }

    // For writes (file may not exist yet): use symlink_metadata so dangling symlinks
    // pointing outside the workspace cannot bypass confinement checks.
    let mut ancestor = candidate.as_path();
    while std::fs::symlink_metadata(ancestor).is_err() {
        ancestor = ancestor
            .parent()
            .ok_or_else(|| "Path has no valid ancestor inside workspace".to_owned())?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(ancestor)
        && is_symlink_or_reparse(&meta)
    {
        let target = ancestor
            .canonicalize()
            .map_err(|_| "Refusing to write through dangling or invalid symlink".to_owned())?;
        if !target.starts_with(&canon_root) {
            return Err("Symlink escapes workspace root".to_owned());
        }
        return Err("Refusing to write through a symlink or reparse point".to_owned());
    }
    let canon_anc = ancestor
        .canonicalize()
        .map_err(|e| format!("Could not resolve ancestor path: {e}"))?;
    if !canon_anc.starts_with(&canon_root) {
        return Err("Write target escapes workspace root".to_owned());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&candidate)
        && is_symlink_or_reparse(&meta)
    {
        return Err("Refusing to write through a symlink or reparse point".to_owned());
    }
    let suffix = candidate
        .strip_prefix(ancestor)
        .map_err(|_| "Path escapes workspace root".to_owned())?;
    let resolved = canon_anc.join(suffix);
    if !resolved.starts_with(&canon_root) || is_sensitive_path(&resolved) {
        return Err("Write target is blocked or escapes workspace root".to_owned());
    }
    Ok(resolved)
}

fn is_confined_entry(p: &Path, canon_root: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return false;
    };
    if is_symlink_or_reparse(&meta) {
        let Ok(target) = p.canonicalize() else {
            return false;
        };
        if !target.starts_with(canon_root) {
            return false;
        }
    }
    true
}

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<(Vec<u8>, bool), String> {
    let file = std::fs::File::open(path).map_err(|e| format!("Open failed: {e}"))?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read failed: {e}"))?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Ok((buf, truncated))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &s[..end])
}

fn tool_file_read(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().ok_or("Missing 'path'")?;
    let path = resolve_confined_path(root, raw_path, true)?;
    let (bytes, file_truncated) = read_bounded_bytes(&path, 2 * 1024 * 1024)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = args["start_line"]
        .as_u64()
        .map(|v| v.max(1) as usize)
        .unwrap_or(1);
    let end = args["end_line"]
        .as_u64()
        .map(|v| (v as usize).min(total))
        .unwrap_or(total);
    let slice = if start <= end && start <= total {
        lines[start - 1..end].join("\n")
    } else {
        String::new()
    };
    let bounded = truncate_utf8(&slice, MAX_READ_BYTES);
    let summary = format!("Read {raw_path} ({total} lines)");
    Ok((
        json!({
            "path": raw_path,
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": file_truncated,
            "content": bounded,
        }),
        summary,
    ))
}

fn tool_file_list(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().unwrap_or(".");
    let dir = resolve_confined_path(root, raw_path, true)?;
    if !dir.is_dir() {
        return Err("Target path is not a directory".to_owned());
    }
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("Workspace root unavailable: {e}"))?;
    let max_depth = args["max_depth"]
        .as_u64()
        .unwrap_or(2)
        .clamp(1, 4) as usize;
    let mut entries = Vec::new();
    fn walk(
        dir: &Path,
        canon_root: &Path,
        depth: usize,
        max_depth: usize,
        out: &mut Vec<Value>,
    ) {
        if depth > max_depth || out.len() >= MAX_LIST_ENTRIES {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<_> = rd.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            if out.len() >= MAX_LIST_ENTRIES {
                break;
            }
            let p = entry.path();
            if is_sensitive_path(&p) || !is_confined_entry(&p, canon_root) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), ".git" | "node_modules" | "target") {
                continue;
            }
            let is_dir = p.is_dir();
            let rel = p
                .strip_prefix(canon_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or(name);
            let size = if is_dir {
                0
            } else {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            };
            out.push(json!({"path": rel, "kind": if is_dir { "dir" } else { "file" }, "bytes": size}));
            if is_dir && depth < max_depth {
                walk(&p, canon_root, depth + 1, max_depth, out);
            }
        }
    }
    walk(&dir, &canon_root, 1, max_depth, &mut entries);
    let summary = format!("Listed {} items in {raw_path}", entries.len());
    Ok((json!({"path": raw_path, "entries": entries}), summary))
}

fn tool_file_search(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let query = args["query"].as_str().ok_or("Missing 'query'")?;
    if query.is_empty() {
        return Err("Query must not be empty".to_owned());
    }
    let q_lower = query.to_ascii_lowercase();
    let raw_path = args["path"].as_str().unwrap_or(".");
    let start_path = resolve_confined_path(root, raw_path, true)?;
    let canon_root = root
        .canonicalize()
        .map_err(|e| format!("Workspace root unavailable: {e}"))?;
    let mut matches = Vec::new();
    fn walk(p: &Path, canon_root: &Path, q_lower: &str, out: &mut Vec<Value>) {
        if out.len() >= MAX_SEARCH_MATCHES || is_sensitive_path(p) || !is_confined_entry(p, canon_root) {
            return;
        }
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, ".git" | "node_modules" | "target") {
                return;
            }
            let Ok(rd) = std::fs::read_dir(p) else {
                return;
            };
            for entry in rd.flatten() {
                walk(&entry.path(), canon_root, q_lower, out);
                if out.len() >= MAX_SEARCH_MATCHES {
                    break;
                }
            }
        } else if p.is_file() {
            let Ok(meta) = p.metadata() else { return };
            if meta.len() > 2 * 1024 * 1024 {
                return;
            }
            let Ok(bytes) = std::fs::read(p) else { return };
            if bytes.contains(&0) {
                return;
            }
            let text = String::from_utf8_lossy(&bytes);
            let rel = p
                .strip_prefix(canon_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            for (idx, line) in text.lines().enumerate() {
                if line.to_ascii_lowercase().contains(q_lower) {
                    out.push(json!({
                        "path": rel,
                        "line": idx + 1,
                        "text": truncate_utf8(line.trim(), 240),
                    }));
                    if out.len() >= MAX_SEARCH_MATCHES {
                        break;
                    }
                }
            }
        }
    }
    walk(&start_path, &canon_root, &q_lower, &mut matches);
    let summary = format!("Search '{query}': {} matches", matches.len());
    Ok((json!({"query": query, "matches": matches}), summary))
}

fn tool_file_write(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().ok_or("Missing 'path'")?;
    let content = args["content"].as_str().ok_or("Missing 'content'")?;
    if content.len() > MAX_WRITE_BYTES {
        return Err(format!("Content exceeds {MAX_WRITE_BYTES} bytes"));
    }
    let path = resolve_confined_path(root, raw_path, false)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Create dir failed: {e}"))?;
    }
    std::fs::write(&path, content.as_bytes()).map_err(|e| format!("Write failed: {e}"))?;
    let summary = format!("Wrote {raw_path} ({} bytes)", content.len());
    Ok((json!({"path": raw_path, "bytes": content.len()}), summary))
}

fn tool_file_edit(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().ok_or("Missing 'path'")?;
    let old_text = args["old_text"].as_str().ok_or("Missing 'old_text'")?;
    let new_text = args["new_text"].as_str().ok_or("Missing 'new_text'")?;
    if old_text.is_empty() {
        return Err("old_text must not be empty".to_owned());
    }
    let path = resolve_confined_path(root, raw_path, true)?;
    let meta = std::fs::metadata(&path).map_err(|e| format!("Metadata failed: {e}"))?;
    if meta.len() > MAX_WRITE_BYTES as u64 {
        return Err(format!("File exceeds edit limit of {MAX_WRITE_BYTES} bytes"));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("Read failed: {e}"))?;
    let uses_crlf = content.contains("\r\n");
    let norm_content = if uses_crlf {
        content.replace("\r\n", "\n")
    } else {
        content
    };
    let norm_old = old_text.replace("\r\n", "\n");
    let norm_new = new_text.replace("\r\n", "\n");
    let count = norm_content.matches(&norm_old).count();
    if count == 0 {
        return Err("old_text not found in file".to_owned());
    }
    let mut updated = norm_content.replacen(&norm_old, &norm_new, 1);
    if uses_crlf {
        updated = updated.replace('\n', "\r\n");
    }
    if updated.len() > MAX_WRITE_BYTES {
        return Err(format!("Updated content exceeds {MAX_WRITE_BYTES} bytes"));
    }
    std::fs::write(&path, updated.as_bytes()).map_err(|e| format!("Write failed: {e}"))?;
    let summary = format!("Edited {raw_path} (1 of {count} match)");
    Ok((json!({"path": raw_path, "replaced": 1, "total_matches": count}), summary))
}

#[derive(Deserialize)]
struct PatchRange {
    start_line: usize,
    end_line: usize,
    new_lines: Vec<String>,
}

#[derive(Deserialize)]
struct PatchEdit {
    old: String,
    new: String,
    #[serde(default)]
    replace_all: bool,
}

fn tool_file_patch(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().ok_or("Missing 'path'")?;
    let has_ranges = args.get("ranges").is_some_and(|v| !v.is_null());
    let has_edits = args.get("edits").is_some_and(|v| !v.is_null());
    if !has_ranges && !has_edits {
        return Err("Provide 'ranges' or 'edits'".to_owned());
    }
    let path = resolve_confined_path(root, raw_path, true)?;
    let meta = std::fs::metadata(&path).map_err(|e| format!("Metadata failed: {e}"))?;
    if meta.len() > MAX_WRITE_BYTES as u64 {
        return Err(format!("File exceeds patch limit of {MAX_WRITE_BYTES} bytes"));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("Read failed: {e}"))?;
    let uses_crlf = content.contains("\r\n");
    let line_sep = if uses_crlf { "\r\n" } else { "\n" };
    let mut updated = content.clone();
    let mut applied = 0usize;

    if has_ranges {
        let mut ranges: Vec<PatchRange> = serde_json::from_value(args["ranges"].clone())
            .map_err(|e| format!("Invalid 'ranges': {e}"))?;
        if ranges.is_empty() {
            return Err("'ranges' must not be empty".to_owned());
        }
        let trailing_newline = updated.ends_with('\n');
        let mut lines: Vec<String> = updated
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
            .collect();
        if trailing_newline && lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        ranges.sort_by_key(|r| r.start_line);
        let mut prev_end = 0usize;
        for r in &ranges {
            if r.start_line == 0 || r.end_line < r.start_line || r.end_line > lines.len() {
                return Err(format!(
                    "Range {}-{} out of bounds (file has {} lines)",
                    r.start_line,
                    r.end_line,
                    lines.len()
                ));
            }
            if r.start_line <= prev_end {
                return Err("Patch ranges must not overlap".to_owned());
            }
            prev_end = r.end_line;
        }
        for r in ranges.into_iter().rev() {
            lines.splice((r.start_line - 1)..r.end_line, r.new_lines);
            applied += 1;
        }
        updated = lines.join(line_sep);
        if trailing_newline {
            updated.push_str(line_sep);
        }
    }

    if has_edits {
        let edits: Vec<PatchEdit> = serde_json::from_value(args["edits"].clone())
            .map_err(|e| format!("Invalid 'edits': {e}"))?;
        if edits.is_empty() {
            return Err("'edits' must not be empty".to_owned());
        }
        let mut norm_updated = if uses_crlf {
            updated.replace("\r\n", "\n")
        } else {
            updated
        };
        for edit in edits {
            let norm_old = edit.old.replace("\r\n", "\n");
            let norm_new = edit.new.replace("\r\n", "\n");
            if norm_old.is_empty() {
                return Err("Each edit 'old' string must not be empty".to_owned());
            }
            let matches = norm_updated.matches(&norm_old).count();
            if matches == 0 {
                return Err(format!(
                    "Edit target not found: {}",
                    truncate_utf8(&edit.old, 80)
                ));
            }
            if edit.replace_all {
                norm_updated = norm_updated.replace(&norm_old, &norm_new);
            } else {
                norm_updated = norm_updated.replacen(&norm_old, &norm_new, 1);
            }
            applied += 1;
        }
        updated = if uses_crlf {
            norm_updated.replace('\n', "\r\n")
        } else {
            norm_updated
        };
    }

    if updated.len() > MAX_WRITE_BYTES {
        return Err(format!("Patched content exceeds {MAX_WRITE_BYTES} bytes"));
    }
    std::fs::write(&path, updated.as_bytes()).map_err(|e| format!("Write failed: {e}"))?;
    let summary = format!("Patched {raw_path} ({applied} hunk(s))");
    Ok((
        json!({"path": raw_path, "hunks_applied": applied, "bytes": updated.len()}),
        summary,
    ))
}

fn tool_project_map(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_rel = args["path"].as_str().unwrap_or(".");
    let max_files = usize::try_from(args["max_files"].as_u64().unwrap_or(40).clamp(1, 120))
        .unwrap_or(40);
    let canon_root = std::fs::canonicalize(root).map_err(|e| format!("Root error: {e}"))?;
    let target = resolve_confined_path(root, raw_rel, true)?;

    let mut files_out = Vec::new();
    let mut stack = vec![target];
    while let Some(cur) = stack.pop() {
        if files_out.len() >= max_files {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !is_confined_entry(&cur, &canon_root) {
            continue;
        }
        if meta.is_file() {
            if is_sensitive_path(&cur) || meta.len() > MAX_WRITE_BYTES as u64 {
                continue;
            }
            let rel = cur
                .strip_prefix(&canon_root)
                .unwrap_or(&cur)
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(src) = std::fs::read_to_string(&cur) {
                let symbols: Vec<Value> = local_ai_project::function_source_ranges(&rel, &src)
                    .unwrap_or_default()
                    .into_iter()
                    .take(40)
                    .map(|f| {
                        json!({
                            "name": f.qualified_name,
                            "start_line": f.span.start_line,
                            "end_line": f.span.end_line,
                        })
                    })
                    .collect();
                files_out.push(json!({
                    "path": rel,
                    "lines": src.lines().count(),
                    "symbols": symbols,
                }));
            }
            continue;
        }
        if meta.is_dir() {
            let dir_name = cur
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if matches!(
                dir_name.as_str(),
                ".git" | "target" | "node_modules" | ".venv" | "__pycache__"
            ) {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(&cur) {
                let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                children.sort();
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }

    let count = files_out.len();
    let summary = format!("Mapped {count} workspace file(s)");
    Ok((json!({"files": files_out, "count": count}), summary))
}

fn tool_file_facts(root: &Path, args: &Value) -> Result<(Value, String), String> {
    let raw_path = args["path"].as_str().ok_or("Missing 'path'")?;
    let path = resolve_confined_path(root, raw_path, true)?;
    let meta = std::fs::metadata(&path).map_err(|e| format!("Metadata failed: {e}"))?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let language = match ext.as_str() {
        "rs" => "rust",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" => "typescript",
        "py" => "python",
        "go" => "go",
        "json" => "json",
        "toml" => "toml",
        "md" => "markdown",
        "html" | "htm" => "html",
        "css" => "css",
        "sh" => "shell",
        _ => "text",
    };
    let (bytes, truncated) = read_bounded_bytes(&path, 2 * 1024 * 1024).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let _ = truncated;
    let line_count = text.lines().count();
    let mut symbols = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let is_sym = [
            "pub fn ",
            "fn ",
            "pub struct ",
            "struct ",
            "pub enum ",
            "enum ",
            "pub trait ",
            "trait ",
            "impl ",
            "class ",
            "def ",
            "export ",
            "import ",
            "function ",
            "const ",
        ]
        .iter()
        .any(|p| trimmed.starts_with(p));
        if is_sym {
            symbols.push(json!({"line": idx + 1, "decl": truncate_utf8(trimmed, 120)}));
            if symbols.len() >= 80 {
                break;
            }
        }
    }
    let summary = format!("Facts for {raw_path}: {language}, {line_count} lines, {} symbols", symbols.len());
    Ok((
        json!({
            "path": raw_path,
            "language": language,
            "bytes": meta.len(),
            "lines": line_count,
            "symbols": symbols,
        }),
        summary,
    ))
}

fn run_bounded_command(
    cmd: &mut Command,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(i32, String, String, bool), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    let (mut child, job) = local_ai_host::windows_job::WindowsJob::spawn(cmd)
        .map(|(c, j)| (c, Some(j)))
        .map_err(|e| format!("Failed to spawn process: {e}"))?;
    #[cfg(unix)]
    let (mut child, job) = {
        use std::os::unix::process::CommandExt;
        (
            cmd.process_group(0)
                .spawn()
                .map_err(|e| format!("Failed to spawn process: {e}"))?,
            None::<()>,
        )
    };
    #[cfg(not(any(windows, unix)))]
    let (mut child, job) = (
        cmd.spawn()
            .map_err(|e| format!("Failed to spawn process: {e}"))?,
        None::<()>,
    );

    #[cfg(windows)]
    type JobGuard = local_ai_host::windows_job::WindowsJob;
    #[cfg(not(windows))]
    type JobGuard = ();
    let kill_tree = |child: &mut std::process::Child, #[cfg_attr(not(windows), allow(unused_variables))] job: &Option<JobGuard>| {
        #[cfg(windows)]
        if let Some(j) = job {
            let _ = j.terminate(Duration::from_secs(2));
        }
        #[cfg(target_os = "linux")]
        if let Some(pgid) = rustix::process::Pid::from_raw(child.id() as i32) {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let drain_pipe = |pipe: Option<Box<dyn Read + Send>>| -> (String, bool) {
        let Some(mut r) = pipe else {
            return (String::new(), false);
        };
        let mut buf = Vec::new();
        let mut scratch = [0u8; 8192];
        let mut truncated = false;
        loop {
            match r.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < MAX_PROCESS_OUTPUT_BYTES {
                        let keep = n.min(MAX_PROCESS_OUTPUT_BYTES - buf.len());
                        buf.extend_from_slice(&scratch[..keep]);
                        if keep < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    };
    let out_t = std::thread::spawn(move || drain_pipe(out_pipe.map(|p| Box::new(p) as Box<dyn Read + Send>)));
    let err_t = std::thread::spawn(move || drain_pipe(err_pipe.map(|p| Box::new(p) as Box<dyn Read + Send>)));

    let deadline = Instant::now() + timeout;
    let mut cancelled_or_timed_out = false;
    let exit_code = loop {
        if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
            cancelled_or_timed_out = true;
            kill_tree(&mut child, &job);
            break child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(0),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                kill_tree(&mut child, &job);
                return Err(format!("Process wait failed: {e}"));
            }
        }
    };
    let (stdout, out_trunc) = out_t.join().unwrap_or_default();
    let (stderr, err_trunc) = err_t.join().unwrap_or_default();
    let stdout = if out_trunc { format!("{stdout}\n...[truncated]") } else { stdout };
    let stderr = if err_trunc { format!("{stderr}\n...[truncated]") } else { stderr };
    Ok((exit_code, stdout, stderr, cancelled_or_timed_out))
}

fn tool_git_inspect(root: &Path, args: &Value, cancel: &AtomicBool) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    let limit = args["limit"].as_u64().unwrap_or(10).clamp(1, 50);
    let mut cmd = Command::new("git");
    cmd.current_dir(root);
    match action {
        "status" => { cmd.args(["status", "--short", "--branch"]); }
        "diff" => { cmd.args(["diff", "--stat"]); }
        "log" => { cmd.args(["log", "--oneline", "-n", &limit.to_string()]); }
        _ => return Err("action must be status, diff, or log".to_owned()),
    }
    let (code, stdout, stderr, aborted) = run_bounded_command(&mut cmd, Duration::from_secs(10), cancel)?;
    let summary = format!("git {action} (exit {code})");
    Ok((
        json!({"action": action, "exit_code": code, "aborted": aborted, "stdout": stdout, "stderr": stderr}),
        summary,
    ))
}

fn tool_git_commit(root: &Path, args: &Value, cancel: &AtomicBool) -> Result<(Value, String), String> {
    let message = args["message"].as_str().ok_or("Missing 'message'")?.trim();
    if message.is_empty() || message.len() > 500 {
        return Err("commit message must be 1..=500 characters".to_owned());
    }
    let stage_all = args["all"].as_bool().unwrap_or(false);
    let mut add_cmd = Command::new("git");
    add_cmd.current_dir(root);
    if let Some(paths_arr) = args.get("paths").and_then(Value::as_array) {
        if paths_arr.is_empty() {
            return Err("'paths' must not be empty when provided".to_owned());
        }
        add_cmd.args(["add", "--"]);
        for p in paths_arr {
            let rel = p.as_str().ok_or("Each path must be a string")?;
            let _ = resolve_confined_path(root, rel, false)?;
            add_cmd.arg(rel);
        }
    } else if stage_all {
        add_cmd.args(["add", "-A"]);
    } else {
        add_cmd.args(["add", "-u"]);
    }
    let (add_code, add_out, add_err, add_aborted) =
        run_bounded_command(&mut add_cmd, Duration::from_secs(15), cancel)?;
    if add_aborted || add_code != 0 {
        return Err(format!("git add failed (exit {add_code}): {add_err} {add_out}"));
    }

    let mut commit_cmd = Command::new("git");
    commit_cmd.current_dir(root).args(["commit", "-m", message]);
    let (code, stdout, stderr, aborted) =
        run_bounded_command(&mut commit_cmd, Duration::from_secs(15), cancel)?;
    if aborted || code != 0 {
        return Err(format!("git commit failed (exit {code}): {stderr} {stdout}"));
    }
    let summary = format!("Committed: {}", truncate_utf8(message, 60));
    Ok((
        json!({"exit_code": code, "stdout": stdout, "stderr": stderr}),
        summary,
    ))
}

fn append_bounded_job_output(buf: &mut String, chunk: &[u8]) {
    if buf.len() >= MAX_JOB_OUTPUT_BYTES {
        return;
    }
    let text = String::from_utf8_lossy(chunk);
    let remaining = MAX_JOB_OUTPUT_BYTES.saturating_sub(buf.len());
    if text.len() <= remaining {
        buf.push_str(&text);
    } else {
        buf.push_str(&truncate_utf8(&text, remaining));
    }
}

fn tool_process_job(
    root: &Path,
    state: &mut BridgeToolState,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    match action {
        "start" => {
            let command = args["command"].as_str().ok_or("Missing 'command'")?;
            if command.trim().is_empty() {
                return Err("command must not be empty".to_owned());
            }
            let work_dir = match args.get("working_directory").and_then(Value::as_str) {
                Some(rel) if !rel.trim().is_empty() => {
                    let p = resolve_confined_path(root, rel, true)?;
                    if !p.is_dir() {
                        return Err(format!("working_directory is not a directory: {rel}"));
                    }
                    p
                }
                _ => root.to_path_buf(),
            };
            let timeout_secs = args["timeout_secs"]
                .as_u64()
                .unwrap_or(300)
                .clamp(1, MAX_JOB_TIMEOUT_SECS);
            let mut cmd = if cfg!(windows) {
                let mut c = Command::new("cmd.exe");
                c.args(["/C", command]);
                c
            } else {
                let mut c = Command::new("sh");
                c.args(["-c", command]);
                c
            };
            cmd.current_dir(&work_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            #[cfg(windows)]
            let (mut child, job) = local_ai_host::windows_job::WindowsJob::spawn(&mut cmd)
                .map(|(c, j)| (c, Some(j)))
                .map_err(|e| format!("Failed to start background job: {e}"))?;
            #[cfg(unix)]
            let mut child = {
                use std::os::unix::process::CommandExt;
                cmd.process_group(0)
                    .spawn()
                    .map_err(|e| format!("Failed to start background job: {e}"))?
            };
            #[cfg(not(any(windows, unix)))]
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("Failed to start background job: {e}"))?;
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let inner = Arc::new(Mutex::new(BridgeJobInner {
                command: command.to_owned(),
                child: Some(child),
                #[cfg(windows)]
                job,
                ..Default::default()
            }));

            let job_id = {
                let mut reg = state
                    .jobs
                    .lock()
                    .map_err(|_| "Job registry busy".to_owned())?;
                reg.next_id = reg.next_id.saturating_add(1);
                let id = format!("job-{}", reg.next_id);
                reg.jobs.insert(id.clone(), inner.clone());
                id
            };

            if let Some(mut out) = stdout_pipe {
                let out_ref = inner.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = out.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if let Ok(mut g) = out_ref.lock() {
                            append_bounded_job_output(&mut g.stdout, &buf[..n]);
                        }
                    }
                });
            }
            if let Some(mut err) = stderr_pipe {
                let err_ref = inner.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = err.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if let Ok(mut g) = err_ref.lock() {
                            append_bounded_job_output(&mut g.stderr, &buf[..n]);
                        }
                    }
                });
            }

            let watch_ref = inner;
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(timeout_secs);
                loop {
                    std::thread::sleep(Duration::from_millis(50));
                    let Ok(mut g) = watch_ref.lock() else {
                        break;
                    };
                    if g.finished {
                        break;
                    }
                    let Some(ref mut ch) = g.child else {
                        g.finished = true;
                        break;
                    };
                    match ch.try_wait() {
                        Ok(Some(status)) => {
                            g.exit_code = status.code();
                            g.finished = true;
                            g.child = None;
                            break;
                        }
                        Ok(None) if Instant::now() >= deadline => {
                            terminate_job_process(&mut g);
                            g.timed_out = true;
                            g.finished = true;
                            break;
                        }
                        Ok(None) => {}
                        Err(_) => {
                            g.finished = true;
                            g.child = None;
                            break;
                        }
                    }
                }
            });

            Ok((
                json!({"job_id": job_id, "status": "running", "timeout_secs": timeout_secs}),
                format!("Started {job_id}: {}", truncate_utf8(command, 60)),
            ))
        }
        "poll" => {
            let job_id = args["job_id"].as_str().ok_or("Missing 'job_id'")?;
            let wait_secs = args["wait_secs"].as_u64().unwrap_or(0).min(15);
            let job = {
                let reg = state
                    .jobs
                    .lock()
                    .map_err(|_| "Job registry busy".to_owned())?;
                reg.jobs
                    .get(job_id)
                    .cloned()
                    .ok_or_else(|| format!("Unknown job_id: {job_id}"))?
            };
            let wait_until = Instant::now() + Duration::from_secs(wait_secs);
            while Instant::now() < wait_until && !cancel.load(Ordering::Acquire) {
                if job.lock().is_ok_and(|g| g.finished) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let g = job.lock().map_err(|_| "Job state busy".to_owned())?;
            let status = if g.cancelled {
                "cancelled"
            } else if g.timed_out {
                "timed_out"
            } else if g.finished {
                "finished"
            } else {
                "running"
            };
            Ok((
                json!({
                    "job_id": job_id,
                    "status": status,
                    "exit_code": g.exit_code,
                    "stdout": g.stdout,
                    "stderr": g.stderr,
                }),
                format!("Polled {job_id}: {status}"),
            ))
        }
        "cancel" => {
            let job_id = args["job_id"].as_str().ok_or("Missing 'job_id'")?;
            let job = {
                let reg = state
                    .jobs
                    .lock()
                    .map_err(|_| "Job registry busy".to_owned())?;
                reg.jobs
                    .get(job_id)
                    .cloned()
                    .ok_or_else(|| format!("Unknown job_id: {job_id}"))?
            };
            let mut g = job.lock().map_err(|_| "Job state busy".to_owned())?;
            terminate_job_process(&mut g);
            g.cancelled = true;
            g.finished = true;
            Ok((
                json!({"job_id": job_id, "status": "cancelled"}),
                format!("Cancelled {job_id}"),
            ))
        }
        "list" => {
            let reg = state
                .jobs
                .lock()
                .map_err(|_| "Job registry busy".to_owned())?;
            let list: Vec<Value> = reg
                .jobs
                .iter()
                .filter_map(|(id, j)| {
                    let g = j.lock().ok()?;
                    let status = if g.cancelled {
                        "cancelled"
                    } else if g.timed_out {
                        "timed_out"
                    } else if g.finished {
                        "finished"
                    } else {
                        "running"
                    };
                    Some(json!({
                        "job_id": id,
                        "status": status,
                        "exit_code": g.exit_code,
                        "command": g.command,
                    }))
                })
                .collect();
            let count = list.len();
            Ok((json!({"jobs": list}), format!("Jobs: {count} tracked")))
        }
        _ => Err("action must be start, poll, cancel, or list".to_owned()),
    }
}

fn tool_process_run(root: &Path, args: &Value, cancel: &AtomicBool) -> Result<(Value, String), String> {
    let command = args["command"].as_str().ok_or("Missing 'command'")?;
    if command.trim().is_empty() {
        return Err("command must not be empty".to_owned());
    }
    let timeout_secs = args["timeout_secs"]
        .as_u64()
        .unwrap_or(15)
        .clamp(1, MAX_PROCESS_TIMEOUT_SECS);
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd.exe");
        c.args(["/C", command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    };
    cmd.current_dir(root);
    let (code, stdout, stderr, aborted) =
        run_bounded_command(&mut cmd, Duration::from_secs(timeout_secs), cancel)?;
    let summary = if aborted {
        format!("Cancelled/timed out: {}", truncate_utf8(command, 60))
    } else {
        format!("Ran '{}' (exit {code})", truncate_utf8(command, 60))
    };
    Ok((
        json!({
            "exit_code": code,
            "aborted": aborted,
            "stdout": stdout,
            "stderr": stderr,
        }),
        summary,
    ))
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || o[0] == 0
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

pub(super) fn validate_public_fetch_url(raw: &str) -> Result<(String, String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL must not be empty or contain whitespace/control chars".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (scheme_len, default_port) = if lower.starts_with("https://") {
        (8, 443u16)
    } else if lower.starts_with("http://") {
        (7, 80u16)
    } else {
        return Err("Only http:// and https:// URLs are allowed".to_owned());
    };
    let rest = &trimmed[scheme_len..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL authority is empty or contains disallowed credentials".to_owned());
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or("Invalid IPv6 host")?;
        let p = tail
            .strip_prefix(':')
            .map(|ps| ps.parse::<u16>().map_err(|_| "Invalid port"))
            .transpose()?
            .unwrap_or(default_port);
        (h.to_owned(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| "Invalid port")?;
        (h.to_owned(), p)
    } else {
        (authority.to_owned(), default_port)
    };
    let h_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if h_lower == "localhost" || h_lower.ends_with(".localhost") || h_lower.ends_with(".local") {
        return Err("Localhost and .local URLs are blocked".to_owned());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err(format!("Blocked private/loopback IP address: {ip}"));
    }
    Ok((trimmed.to_owned(), host, port))
}

fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_forbidden_ip(ip) {
            Err(format!("Blocked private/loopback IP address: {ip}"))
        } else {
            Ok(vec![std::net::SocketAddr::new(ip, port)])
        };
    }
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;
    let mut allowed = Vec::new();
    for sa in addrs {
        if is_forbidden_ip(sa.ip()) {
            return Err(format!("Blocked non-public resolved IP {} for {host}", sa.ip()));
        }
        allowed.push(sa);
    }
    if allowed.is_empty() {
        return Err(format!("No DNS records resolved for {host}"));
    }
    Ok(allowed)
}

#[derive(Debug)]
struct PinnedPublicResolver {
    expected_host: String,
    expected_port: u16,
    addresses: Vec<std::net::SocketAddr>,
}

impl ureq::unversioned::resolver::Resolver for PinnedPublicResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let host_matches = uri
            .host()
            .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
            .is_some_and(|h| h.eq_ignore_ascii_case(&self.expected_host));
        let port = uri.port_u16().or_else(|| match uri.scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        });
        if !host_matches || port != Some(self.expected_port) {
            return Err(ureq::Error::HostNotFound);
        }
        let mut resolved = self.empty();
        for addr in &self.addresses {
            resolved.push(*addr);
        }
        Ok(resolved)
    }
}

fn tool_web_fetch(args: &Value) -> Result<(Value, String), String> {
    let raw_url = args["url"].as_str().ok_or("Missing 'url'")?;
    let (url, host, port) = validate_public_fetch_url(raw_url)?;
    let addresses = resolve_public_addrs(&host, port)?;

    let config = ureq::config::Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .timeout_connect(Some(WEB_TIMEOUT))
        .timeout_recv_response(Some(WEB_TIMEOUT))
        .timeout_recv_body(Some(WEB_TIMEOUT))
        .build();
    let resolver = PinnedPublicResolver {
        expected_host: host,
        expected_port: port,
        addresses,
    };
    let agent = ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        resolver,
    );
    let mut resp = agent
        .get(&url)
        .header("user-agent", "LocalAI-Desktop/1.0")
        .call()
        .map_err(|e| format!("Fetch failed: {e}"))?;
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(MAX_WEB_BYTES as u64 * 4)
        .read_to_vec()
        .map_err(|e| format!("Read body failed: {e}"))?;
    let text = if ct.contains("html") {
        html2text::from_read(&bytes[..], 100)
            .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned())
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let bounded = truncate_utf8(&text, MAX_WEB_BYTES);
    let summary = format!("Fetched {url} (HTTP {status})");
    Ok((json!({"url": url, "status": status, "text": bounded}), summary))
}

fn percent_encode_query(q: &str) -> String {
    let mut out = String::with_capacity(q.len() * 2);
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn tool_web_search(args: &Value) -> Result<(Value, String), String> {
    let query = args["query"].as_str().ok_or("Missing 'query'")?.trim();
    if query.is_empty() {
        return Err("query must not be empty".to_owned());
    }
    let limit = args["limit"].as_u64().unwrap_or(5).clamp(1, MAX_SEARCH_LIMIT as u64) as usize;
    let url = format!("https://html.duckduckgo.com/html/?q={}", percent_encode_query(query));
    let config = ureq::config::Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .timeout_connect(Some(WEB_TIMEOUT))
        .timeout_recv_response(Some(WEB_TIMEOUT))
        .timeout_recv_body(Some(WEB_TIMEOUT))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut resp = agent
        .get(&url)
        .header("user-agent", "LocalAI-Desktop/1.0")
        .call()
        .map_err(|e| format!("Search failed: {e}"))?;
    let status = resp.status().as_u16();
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(MAX_WEB_BYTES as u64 * 8)
        .read_to_vec()
        .map_err(|e| format!("Search body read failed: {e}"))?;
    let text = html2text::from_read(&bytes[..], 100)
        .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned());
    let snippet = truncate_utf8(&text, MAX_WEB_BYTES.min(limit * 4096));
    let summary = format!("Web search '{query}' (HTTP {status})");
    Ok((json!({"query": query, "status": status, "results_text": snippet}), summary))
}

fn tool_checklist(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    match action {
        "list" => Ok((
            json!({"items": state.checklist}),
            format!("Checklist: {} items", state.checklist.len()),
        )),
        "set" => {
            let items: Vec<ChecklistItem> = serde_json::from_value(args["items"].clone())
                .map_err(|e| format!("Invalid items array: {e}"))?;
            state.checklist = items;
            Ok((
                json!({"items": state.checklist}),
                format!("Checklist updated ({} items)", state.checklist.len()),
            ))
        }
        "update" => {
            let id = args["id"].as_str().ok_or("Missing 'id'")?;
            let status = args["status"].as_str().ok_or("Missing 'status'")?;
            let item = state
                .checklist
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| format!("Checklist item not found: {id}"))?;
            item.status = status.to_owned();
            Ok((
                json!({"items": state.checklist}),
                format!("Checklist '{id}' -> {status}"),
            ))
        }
        _ => Err("action must be list, set, or update".to_owned()),
    }
}

fn tool_problems(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    match action {
        "list" => Ok((
            json!({"problems": state.problems}),
            format!("Problems: {} recorded", state.problems.len()),
        )),
        "add" => {
            let title = args["title"].as_str().ok_or("Missing 'title'")?.to_owned();
            let detail = args["detail"].as_str().unwrap_or("").to_owned();
            state.next_problem_id = state.next_problem_id.saturating_add(1);
            let id = format!("P{}", state.next_problem_id);
            state.problems.push(ProblemItem {
                id: id.clone(),
                title: title.clone(),
                detail,
                resolved: false,
            });
            Ok((
                json!({"id": id, "problems": state.problems}),
                format!("Added problem {id}: {title}"),
            ))
        }
        "resolve" => {
            let id = args["id"].as_str().ok_or("Missing 'id'")?;
            let item = state
                .problems
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| format!("Problem not found: {id}"))?;
            item.resolved = true;
            Ok((
                json!({"problems": state.problems}),
                format!("Resolved problem {id}"),
            ))
        }
        _ => Err("action must be list, add, or resolve".to_owned()),
    }
}

fn skill_search_roots(control_root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join("skills"));
    }
    roots.push(control_root.join("skills"));
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        roots.push(parent.join("skills"));
    }
    roots
}

fn is_valid_public_skill_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name != "desktop-use"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn find_skill_path(control_root: &Path, name: &str) -> Option<PathBuf> {
    skill_search_roots(control_root)
        .into_iter()
        .map(|root| root.join(name).join("SKILL.md"))
        .find(|p| p.is_file())
}

const EMBEDDED_SKILL_BUILDER: &str =
    include_str!("../../../../../skills/skill-builder/SKILL.md");

fn tool_skill(control_root: &Path, args: &Value) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    match action {
        "list" => {
            let mut names = std::collections::BTreeSet::new();
            names.insert("skill-builder".to_owned());
            for root in skill_search_roots(control_root) {
                if let Ok(entries) = std::fs::read_dir(&root) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if p.is_dir()
                            && is_valid_public_skill_name(&name)
                            && p.join("SKILL.md").is_file()
                        {
                            names.insert(name);
                        }
                    }
                }
            }
            let skills: Vec<Value> = names
                .iter()
                .map(|n| json!({"name": n, "available": true}))
                .collect();
            let summary = format!(
                "Listed skills ({})",
                names.into_iter().collect::<Vec<_>>().join(", ")
            );
            Ok((json!({"skills": skills}), summary))
        }
        "read" => {
            let name = args["name"].as_str().unwrap_or("").trim();
            if !is_valid_public_skill_name(name) {
                return Err(format!("Skill '{name}' is not available or invalid"));
            }
            let content = match find_skill_path(control_root, name) {
                Some(path) => std::fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read skill '{name}': {e}"))?,
                None if name == "skill-builder" => EMBEDDED_SKILL_BUILDER.to_owned(),
                None => return Err(format!("Skill '{name}' not found in ./skills/")),
            };
            Ok((
                json!({"name": name, "content": truncate_utf8(&content, MAX_READ_BYTES)}),
                format!("Read {name}/SKILL.md"),
            ))
        }
        _ => Err("action must be list or read".to_owned()),
    }
}

fn tool_context_compact(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    if let Some(raw) = args.get("reserve_pct") {
        let pct = raw
            .as_u64()
            .ok_or_else(|| "reserve_pct must be an integer between 5 and 50".to_owned())?;
        let clamped = pct.clamp(
            u64::from(MIN_COMPACTION_RESERVE_PCT),
            u64::from(MAX_COMPACTION_RESERVE_PCT),
        ) as u8;
        state.compaction_reserve_pct = clamped;
    }
    let compact_now = args.get("compact_now").and_then(Value::as_bool).unwrap_or(false);
    if compact_now {
        state.compact_now = true;
    }
    let reserve = state
        .compaction_reserve_pct
        .clamp(MIN_COMPACTION_RESERVE_PCT, MAX_COMPACTION_RESERVE_PCT);
    let trigger_at = 100u8.saturating_sub(reserve);
    Ok((
        json!({
            "reserve_pct": reserve,
            "trigger_at_pct": trigger_at,
            "compact_now": compact_now,
        }),
        format!("Compaction reserve={reserve}% (trigger at {trigger_at}%, compact_now={compact_now})"),
    ))
}

fn tool_catalog_search(state: &BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let family_filter = args
        .get("family")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let defs = all_tool_definitions();
    let mut matches = Vec::new();
    let mut families: BTreeMap<&'static str, usize> = BTreeMap::new();
    for d in &defs {
        let fam = tool_family(&d.name);
        *families.entry(fam).or_insert(0) += 1;
        if let Some(ref f) = family_filter
            && fam != f
            && !d.name.to_ascii_lowercase().starts_with(&format!("{f}."))
        {
            continue;
        }
        if let Some(ref q) = query {
            let hay = format!("{} {} {}", d.name, fam, d.description).to_ascii_lowercase();
            if !hay.contains(q.as_str()) {
                continue;
            }
        }
        let loaded = CORE_TOOL_NAMES.contains(&d.name.as_str()) || state.loaded_tools.contains(&d.name);
        matches.push(json!({
            "name": d.name,
            "family": fam,
            "purpose": truncate_utf8(&d.description, 160),
            "loaded": loaded,
        }));
    }
    let count = matches.len();
    let total = defs.len();
    Ok((
        json!({
            "total_catalog_tools": total,
            "families": families,
            "matches": matches,
        }),
        format!("Catalog search: {count}/{total} match(es)"),
    ))
}

fn tool_catalog_load(state: &mut BridgeToolState, args: &Value) -> Result<(Value, String), String> {
    let defs = all_tool_definitions();
    let mut requested: BTreeSet<String> = BTreeSet::new();
    if let Some(name) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        requested.insert(name.to_owned());
    }
    if let Some(arr) = args.get("tools").and_then(Value::as_array) {
        for item in arr {
            if let Some(name) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                requested.insert(name.to_owned());
            }
        }
    }
    if let Some(fam) = args.get("family").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        let prefix = format!("{fam}.");
        for d in &defs {
            if tool_family(&d.name) == fam || d.name.to_ascii_lowercase().starts_with(&prefix) {
                requested.insert(d.name.clone());
            }
        }
    }
    if requested.is_empty() {
        return Err("Provide 'name', 'tools', or 'family' to load".to_owned());
    }
    let mut loaded = Vec::new();
    let mut loaded_defs = Vec::new();
    let mut unknown = Vec::new();
    for req_name in requested {
        if let Some(def) = defs.iter().find(|d| d.name == req_name) {
            if !CORE_TOOL_NAMES.contains(&def.name.as_str()) {
                state.loaded_tools.insert(def.name.clone());
            }
            loaded.push(def.name.clone());
            loaded_defs.push(json!({
                "name": def.name,
                "description": def.description,
                "input_schema": def.input_schema,
            }));
        } else {
            unknown.push(req_name);
        }
    }
    if loaded.is_empty() {
        return Err(format!("No matching tools found in catalog: {}", unknown.join(", ")));
    }
    let count = loaded.len();
    Ok((
        json!({
            "loaded": loaded,
            "unknown": unknown,
            "tools": loaded_defs,
        }),
        format!("Loaded {count} tool schema(s)"),
    ))
}

fn tool_catalog_explore(args: &Value) -> Result<(Value, String), String> {
    let action = args["action"].as_str().ok_or("Missing 'action'")?;
    let defs = all_tool_definitions();
    match action {
        "list" => {
            let mut families: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for d in &defs {
                let fam = tool_family(&d.name).to_owned();
                families.entry(fam).or_default().push(d.name.clone());
            }
            let total = defs.len();
            Ok((
                json!({"tool_count": total, "families": families}),
                format!("Catalog: {total} tools"),
            ))
        }
        "describe" => {
            let tool_filter = args.get("tool").and_then(Value::as_str).map(str::trim);
            let family_filter = args.get("family").and_then(Value::as_str).map(str::trim);
            let matched: Vec<Value> = defs
                .into_iter()
                .filter(|d| {
                    if let Some(t) = tool_filter {
                        d.name == t
                    } else if let Some(f) = family_filter {
                        tool_family(&d.name) == f
                            || d.name == f
                            || d.name.starts_with(&format!("{f}."))
                    } else {
                        true
                    }
                })
                .map(|d| {
                    json!({
                        "name": d.name,
                        "description": d.description,
                        "input_schema": d.input_schema,
                    })
                })
                .collect();
            if matched.is_empty() {
                return Err("No matching tool or family found in catalog".to_owned());
            }
            let count = matched.len();
            Ok((
                json!({"tools": matched}),
                format!("Described {count} tool(s)"),
            ))
        }
        _ => Err("action must be list or describe".to_owned()),
    }
}

pub(super) fn execute_tool(
    name: &str,
    args: &Value,
    workspace_root: &Path,
    control_root: &Path,
    tool_state: &mut BridgeToolState,
    cancel: &AtomicBool,
) -> (bool, Value, String) {
    execute_tool_with_context(name, args, workspace_root, control_root, tool_state, cancel, None)
}

pub(super) fn execute_tool_with_context(
    name: &str,
    args: &Value,
    workspace_root: &Path,
    control_root: &Path,
    tool_state: &mut BridgeToolState,
    cancel: &AtomicBool,
    ctx: Option<&BridgeToolContext<'_>>,
) -> (bool, Value, String) {
    if !CORE_TOOL_NAMES.contains(&name)
        && all_tool_definitions().iter().any(|d| d.name == name)
    {
        tool_state.loaded_tools.insert(name.to_owned());
    }
    let res = match name {
        "file.read" => tool_file_read(workspace_root, args),
        "file.list" => tool_file_list(workspace_root, args),
        "file.search" => tool_file_search(workspace_root, args),
        "file.write" => tool_file_write(workspace_root, args),
        "file.edit" => tool_file_edit(workspace_root, args),
        "file.patch" => tool_file_patch(workspace_root, args),
        "file.facts" => tool_file_facts(workspace_root, args),
        "project.map" => tool_project_map(workspace_root, args),
        "git.inspect" => tool_git_inspect(workspace_root, args, cancel),
        "git.commit" => tool_git_commit(workspace_root, args, cancel),
        "process.run" => tool_process_run(workspace_root, args, cancel),
        "process.job" => tool_process_job(workspace_root, tool_state, args, cancel),
        "web.fetch" => tool_web_fetch(args),
        "web.search" => tool_web_search(args),
        "checklist" => tool_checklist(tool_state, args),
        "problems" => tool_problems(tool_state, args),
        "skill" => tool_skill(control_root, args),
        "context.compact" => tool_context_compact(tool_state, args),
        "catalog.search" => tool_catalog_search(tool_state, args),
        "catalog.load" => tool_catalog_load(tool_state, args),
        "catalog.explore" => tool_catalog_explore(args),
        other if phase1::is_phase1_tool(other) => {
            phase1::execute_phase1_tool(other, args, tool_state, ctx)
        }
        other if phase2::is_phase2_tool(other) => {
            phase2::execute_phase2_tool(other, args, workspace_root, control_root, tool_state, cancel, ctx)
        }
        _ => Err(format!("Unknown or disabled tool: {name}")),
    };
    match res {
        Ok((val, summary)) => {
            match name {
                "file.read" | "file.facts" => {
                    if let Some(raw_path) = args.get("path").and_then(Value::as_str) {
                        phase1::record_observed_source(tool_state, raw_path);
                        if let (Ok(ws_canon), Ok(p_canon)) = (
                            workspace_root.canonicalize(),
                            resolve_confined_path(workspace_root, raw_path, true),
                        ) && let Ok(rel) = p_canon.strip_prefix(&ws_canon)
                        {
                            phase1::record_observed_source(
                                tool_state,
                                &rel.to_string_lossy(),
                            );
                        }
                    }
                }
                "project.context" => {
                    if let Some(excerpts) = val.get("excerpts").and_then(Value::as_array) {
                        for item in excerpts {
                            if let Some(p) = item.get("path").and_then(Value::as_str) {
                                phase1::record_observed_source(tool_state, p);
                            }
                        }
                    }
                }
                "project.explore" => {
                    if let Some(excerpts) = val
                        .get("context")
                        .and_then(|c| c.get("excerpts"))
                        .and_then(Value::as_array)
                    {
                        for item in excerpts {
                            if let Some(p) = item.get("path").and_then(Value::as_str) {
                                phase1::record_observed_source(tool_state, p);
                            }
                        }
                    }
                }
                "web.fetch" | "browser.session" => {
                    if let Some(url) = val
                        .get("url")
                        .or_else(|| args.get("url"))
                        .and_then(Value::as_str)
                        && url != "about:blank"
                    {
                        phase1::record_observed_source(tool_state, url);
                    }
                }
                _ => {}
            }
            (true, json!({"ok": true, "data": val}), summary)
        }
        Err(err) => (
            false,
            json!({"ok": false, "error": err}),
            format!("{name} failed: {}", truncate_utf8(&err, 120)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_traversal_unc_sensitive_files_and_escaping_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, "top-secret").unwrap();

        assert!(resolve_confined_path(&ws, "../secret.txt", true).is_err());
        assert!(resolve_confined_path(&ws, r"\\server\share\a", false).is_err());
        assert!(resolve_confined_path(&ws, "//server/share/a", false).is_err());
        assert!(resolve_confined_path(&ws, "key-abc.dpapi", false).is_err());
        assert!(resolve_confined_path(&ws, "native-service.key", false).is_err());
        assert!(resolve_confined_path(&ws, "pod-keys/keys-index.json", false).is_err());
        assert!(resolve_confined_path(&ws, &outside.to_string_lossy(), true).is_err());
        assert!(resolve_confined_path(&ws, "CON", true).is_err());
        assert!(resolve_confined_path(&ws, "CON.txt", false).is_err());
        assert!(resolve_confined_path(&ws, "NUL", false).is_err());
        assert!(resolve_confined_path(&ws, "LPT1.log", false).is_err());
        assert!(resolve_confined_path(&ws, "com3", false).is_err());
    }

    #[test]
    fn process_run_drains_large_stdout_without_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();
        let cmd = if cfg!(windows) {
            "for /L %i in (1,1,5000) do @echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        } else {
            "python3 -c \"print('x' * 120000)\""
        };
        let (ok, val, _) = execute_tool(
            "process.run",
            &json!({"command": cmd, "timeout_secs": 15}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);
        assert_eq!(val["data"]["aborted"], false, "val={val}");
        assert_eq!(val["data"]["exit_code"], 0, "val={val}");
        assert!(val["data"]["stdout"].as_str().unwrap().contains("[truncated]"));
    }

    #[test]
    fn file_tools_full_roundtrip_and_facts() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        let (ok, _, _) = execute_tool(
            "file.write",
            &json!({"path": "src/main.rs", "content": "pub fn greet() {\n    println!(\"hi\");\n}\n"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);

        let (ok, list_val, _) = execute_tool("file.list", &json!({"path": "."}), &ws, dir.path(), &mut state, &cancel);
        assert!(ok);
        assert!(list_val["data"]["entries"].as_array().unwrap().len() >= 1);

        let (ok, read_val, _) = execute_tool("file.read", &json!({"path": "src/main.rs"}), &ws, dir.path(), &mut state, &cancel);
        assert!(ok);
        assert!(read_val["data"]["content"].as_str().unwrap().contains("greet"));

        let (ok, _, _) = execute_tool(
            "file.edit",
            &json!({"path": "src/main.rs", "old_text": "hi", "new_text": "hello world"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);

        let (ok, search_val, _) = execute_tool("file.search", &json!({"query": "hello world"}), &ws, dir.path(), &mut state, &cancel);
        assert!(ok);
        assert_eq!(search_val["data"]["matches"].as_array().unwrap().len(), 1);

        let (ok, facts_val, _) = execute_tool("file.facts", &json!({"path": "src/main.rs"}), &ws, dir.path(), &mut state, &cancel);
        assert!(ok);
        assert_eq!(facts_val["data"]["language"], "rust");
        assert_eq!(facts_val["data"]["symbols"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn process_run_respects_cancel_atomic_bool() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        // Normal command
        let (ok, val, _) = execute_tool(
            "process.run",
            &json!({"command": "echo bridge-ok", "timeout_secs": 5}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);
        assert!(val["data"]["stdout"].as_str().unwrap().contains("bridge-ok"));

        // Pre-cancelled command terminates immediately
        cancel.store(true, Ordering::Release);
        let (ok, val, _) = execute_tool(
            "process.run",
            &json!({"command": if cfg!(windows) { "ping -n 10 127.0.0.1" } else { "sleep 10" }, "timeout_secs": 10}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);
        assert_eq!(val["data"]["aborted"], true);
    }

    #[test]
    fn web_fetch_ssrf_blocks_loopback_private_link_local_and_file() {
        for bad in [
            "http://127.0.0.1:8080/",
            "http://localhost:52590/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://172.16.0.5/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "file:///etc/passwd",
            "ftp://example.com/",
        ] {
            assert!(
                validate_public_fetch_url(bad).is_err(),
                "expected SSRF block for {bad:?}"
            );
        }
        assert!(validate_public_fetch_url("https://example.com/page").is_ok());
    }

    #[test]
    fn skill_tool_only_allows_skill_builder_and_no_desktop_use_tool_exists() {
        let dir = tempfile::tempdir().unwrap();
        let skill_dir = dir.path().join("skills/skill-builder");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), "# Skill Builder").unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok, list, _) = execute_tool("skill", &json!({"action": "list"}), dir.path(), dir.path(), &mut state, &cancel);
        assert!(ok);
        assert_eq!(list["data"]["skills"][0]["name"], "skill-builder");

        let (ok, read, _) = execute_tool("skill", &json!({"action": "read", "name": "skill-builder"}), dir.path(), dir.path(), &mut state, &cancel);
        assert!(ok);
        assert!(read["data"]["content"].as_str().unwrap().contains("Skill Builder"));

        let (ok, _, _) = execute_tool("skill", &json!({"action": "read", "name": "../secret"}), dir.path(), dir.path(), &mut state, &cancel);
        assert!(!ok);

        let defs = dec7_tool_definitions();
        assert!(!defs.iter().any(|d| d.name.contains("desktop") || d.name.contains("window")));
    }

    #[test]
    fn bridge_prompt_and_process_run_reflect_host_os() {
        let defs = dec7_tool_definitions();
        let proc_def = defs.iter().find(|d| d.name == "process.run").unwrap();
        if cfg!(windows) {
            assert!(BRIDGE_SYSTEM_PROMPT.contains("Host OS: Windows"));
            assert!(BRIDGE_SYSTEM_PROMPT.contains("cmd.exe /C"));
            assert!(proc_def.description.contains("cmd.exe /C"));
        } else {
            assert!(BRIDGE_SYSTEM_PROMPT.contains("Host OS: Linux/Unix"));
            assert!(BRIDGE_SYSTEM_PROMPT.contains("sh -c"));
            assert!(proc_def.description.contains("sh -c"));
        }
    }

    #[test]
    fn context_compact_defaults_to_15_and_allows_model_adjustment() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);
        assert_eq!(state.compaction_reserve_pct, 15);
        assert!(!state.compact_now);

        let (ok, val, _) = execute_tool(
            "context.compact",
            &json!({"reserve_pct": 25, "compact_now": true}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);
        assert_eq!(state.compaction_reserve_pct, 25);
        assert!(state.compact_now);
        assert_eq!(val["data"]["trigger_at_pct"], 75);

        let (ok_clamp, val_clamp, _) = execute_tool(
            "context.compact",
            &json!({"reserve_pct": 2}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok_clamp);
        assert_eq!(state.compaction_reserve_pct, 5);
        assert_eq!(val_clamp["data"]["trigger_at_pct"], 95);
    }

    #[test]
    fn skill_tool_allows_user_dropped_skill_and_blocks_desktop_use() {
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("skills/my-custom-skill");
        let blocked = dir.path().join("skills/desktop-use");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::create_dir_all(&blocked).unwrap();
        std::fs::write(custom.join("SKILL.md"), "# Custom Skill").unwrap();
        std::fs::write(blocked.join("SKILL.md"), "# Blocked").unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok, list, _) = execute_tool(
            "skill",
            &json!({"action": "list"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok);
        let names: Vec<&str> = list["data"]["skills"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["name"].as_str())
            .collect();
        assert!(names.contains(&"skill-builder"));
        assert!(names.contains(&"my-custom-skill"));
        assert!(!names.contains(&"desktop-use"));

        let (ok_read, read, _) = execute_tool(
            "skill",
            &json!({"action": "read", "name": "my-custom-skill"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(ok_read);
        assert!(read["data"]["content"].as_str().unwrap().contains("Custom Skill"));

        let (ok_blocked, _, _) = execute_tool(
            "skill",
            &json!({"action": "read", "name": "desktop-use"}),
            dir.path(),
            dir.path(),
            &mut state,
            &cancel,
        );
        assert!(!ok_blocked);
    }

    #[test]
    fn file_patch_applies_line_ranges_and_multi_edits_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::write(ws.join("app.py"), "a = 1\nb = 2\nc = 3\nd = 4\n").unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok, res, _) = execute_tool(
            "file.patch",
            &json!({
                "path": "app.py",
                "ranges": [{"start_line": 2, "end_line": 3, "new_lines": ["b = 20", "c = 30"]}],
                "edits": [{"old": "d = 4", "new": "d = 40"}]
            }),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok, "res={res}");
        let content = std::fs::read_to_string(ws.join("app.py")).unwrap();
        assert_eq!(content, "a = 1\nb = 20\nc = 30\nd = 40\n");
    }

    #[test]
    fn process_job_starts_polls_and_cancels_background_command() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok, start_res, _) = execute_tool(
            "process.job",
            &json!({"action": "start", "command": "echo hello-job"}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok, "start_res={start_res}");
        let job_id = start_res["data"]["job_id"].as_str().unwrap().to_owned();

        let (ok_poll, poll_res, _) = execute_tool(
            "process.job",
            &json!({"action": "poll", "job_id": job_id, "wait_secs": 3}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok_poll);
        assert_eq!(poll_res["data"]["status"], "finished");
        assert!(poll_res["data"]["stdout"].as_str().unwrap().contains("hello-job"));

        let (ok_cancel, cancel_res, _) = execute_tool(
            "process.job",
            &json!({"action": "cancel", "job_id": job_id}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok_cancel);
        assert_eq!(cancel_res["data"]["status"], "cancelled");
    }

    #[test]
    fn git_commit_stages_and_commits_confined_changes() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let _ = Command::new("git").args(["init"]).current_dir(ws).output().unwrap();
        let _ = Command::new("git").args(["config", "user.email", "t@example.com"]).current_dir(ws).output().unwrap();
        let _ = Command::new("git").args(["config", "user.name", "Test"]).current_dir(ws).output().unwrap();
        std::fs::write(ws.join("hello.txt"), "v1\n").unwrap();

        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);
        let (ok, res, _) = execute_tool(
            "git.commit",
            &json!({"message": "Add hello", "paths": ["hello.txt"]}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok, "res={res}");
        assert_eq!(res["data"]["exit_code"], 0);
    }

    #[test]
    fn project_map_and_catalog_explore_work_confined() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::write(ws.join("main.py"), "def greet():\n    return 'hi'\n").unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok_map, map_res, _) = execute_tool(
            "project.map",
            &json!({"path": "."}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok_map, "map_res={map_res}");
        assert_eq!(map_res["data"]["count"], 1);
        assert_eq!(map_res["data"]["files"][0]["symbols"][0]["name"], "greet");

        let (ok_cat, cat_res, _) = execute_tool(
            "catalog.explore",
            &json!({"action": "describe", "tool": "file.patch"}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok_cat, "cat_res={cat_res}");
        assert_eq!(cat_res["data"]["tools"][0]["name"], "file.patch");
    }

    #[test]
    fn file_write_handles_dot_slash_and_forward_slash_paths() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok1, r1, _) = execute_tool(
            "file.write",
            &json!({"path": "./root.txt", "content": "hello"}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok1, "r1={r1}");
        let (ok2, r2, _) = execute_tool(
            "file.write",
            &json!({"path": "./sub/nested.txt", "content": "world"}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok2, "r2={r2}");
        assert_eq!(std::fs::read_to_string(ws.join("root.txt")).unwrap(), "hello");
        assert_eq!(std::fs::read_to_string(ws.join("sub/nested.txt")).unwrap(), "world");
    }

    #[test]
    fn file_edit_and_file_patch_match_lf_edits_on_crlf_files() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path();
        std::fs::write(ws.join("crlf.py"), "line1\r\nline2\r\nline3\r\n").unwrap();
        let mut state = BridgeToolState::default();
        let cancel = AtomicBool::new(false);

        let (ok1, r1, _) = execute_tool(
            "file.edit",
            &json!({"path": "./crlf.py", "old_text": "line1\nline2", "new_text": "line1\nline2_edited"}),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok1, "r1={r1}");
        let after_edit = std::fs::read_to_string(ws.join("crlf.py")).unwrap();
        assert_eq!(after_edit, "line1\r\nline2_edited\r\nline3\r\n");

        let (ok2, r2, _) = execute_tool(
            "file.patch",
            &json!({
                "path": "./crlf.py",
                "edits": [{"old": "line2_edited\nline3", "new": "line2_patched\nline3_patched"}]
            }),
            ws,
            ws,
            &mut state,
            &cancel,
        );
        assert!(ok2, "r2={r2}");
        let after_patch = std::fs::read_to_string(ws.join("crlf.py")).unwrap();
        assert_eq!(after_patch, "line1\r\nline2_patched\r\nline3_patched\r\n");
    }
}
