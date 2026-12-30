//! Phase 2 (`v0.1.3`) December 7th crate-backed tools for the direct local/pod chat bridge:
//! - Structural code intelligence (`project.search`, `project.context`, `project.explore`,
//!   `project.navigate`, `project.instructions`) backed by `local-ai-project` (`ProjectCatalog`,
//!   `ProjectRetriever`, `InstructionResolver`) with SQLite state stored outside the workspace root.
//! - Persistent interactive terminals (`terminal.session`) backed by `local-ai-isolation`
//!   (`BoundedPtyChild` ConPTY on Windows; bounded piped sessions on non-Windows).
//! - Headless browser automation (`browser.session`) backed by an isolated Python Playwright
//!   JSON-lines worker with fail-closed SSRF URL validation via `local-ai-research::UrlPolicy`.

use super::phase1::{
    BridgeToolContext, ensure_private_root_outside_workspace, project_id_for_scope,
};
use super::{BridgeToolState, resolve_confined_path, truncate_utf8};
use local_ai_core::Sha256Digest;
use local_ai_core::text_search::{ProximitySearch, SearchUnit};
use local_ai_project::{InstructionResolver, ProjectCatalog, ProjectIndexLimits, ProjectRetriever};
use local_ai_research::{UrlPolicy, is_public_ip};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_PROJECT_LIMIT: usize = 32;
const DEFAULT_PROJECT_LIMIT: usize = 10;
const MAX_TOKEN_BUDGET: usize = 16_384;
const DEFAULT_TOKEN_BUDGET: usize = 2_048;
const MAX_CANDIDATE_LIMIT: usize = 24;
const DEFAULT_CANDIDATE_LIMIT: usize = 8;

const MAX_TERMINAL_SESSIONS: usize = 4;
const MAX_TERMINAL_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_TERMINAL_INPUT_BYTES: u64 = 1024 * 1024;
const DEFAULT_TERMINAL_TIMEOUT_SECS: u64 = 600;
const MAX_TERMINAL_TIMEOUT_SECS: u64 = 1_800;
const DEFAULT_TERMINAL_READ_BYTES: usize = 16 * 1024;
const MAX_TERMINAL_READ_BYTES: usize = 64 * 1024;

const MAX_BROWSER_SESSIONS: usize = 2;
const MAX_BROWSER_URL_BYTES: usize = 8 * 1024;
const MAX_BROWSER_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_BROWSER_TIMEOUT_MS: u64 = 20_000;

const BROWSER_WORKER_PY: &str = r#"import ipaddress
import json
import socket
import sys
from urllib.parse import urlparse

def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()

try:
    from playwright.sync_api import sync_playwright
except Exception as exc:
    send({"id": 0, "ok": False, "error": f"Playwright is not installed. Run: pip install playwright && playwright install chromium ({exc})"})
    sys.exit(0)

def check_ip_allowed(ip, allow_localhost):
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_loopback:
        return bool(allow_localhost)
    if ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or not ip.is_global:
        return False
    return True

def is_allowed_request_url(raw_url, allow_localhost):
    try:
        parsed = urlparse(raw_url)
    except Exception:
        return False
    if parsed.scheme in ("about", "blob"):
        return raw_url == "about:blank" or raw_url.startswith("blob:http")
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip("[]").rstrip(".").lower()
    if not host:
        return False
    if host == "169.254.169.254":
        return False
    try:
        ip = ipaddress.ip_address(host)
        return check_ip_allowed(ip, allow_localhost)
    except ValueError:
        if host == "localhost" or host.endswith(".localhost"):
            return bool(allow_localhost)
        if host.endswith(".local") or host.endswith(".internal") or "." not in host:
            return False
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:
            return False
        if not infos:
            return False
        for info in infos:
            addr_str = info[4][0].split("%")[0]
            try:
                ip = ipaddress.ip_address(addr_str)
            except Exception:
                return False
            if not check_ip_allowed(ip, allow_localhost):
                return False
        return True

pw = sync_playwright().start()
browser = pw.chromium.launch(headless=True)
context = None
page = None
allow_localhost = False
last_elements = {}

def resolve_target(params):
    ref = params.get("element_ref")
    sel = params.get("selector")
    if ref and ref in last_elements:
        return last_elements[ref]
    if sel:
        return sel
    if ref:
        raise ValueError(f"Unknown element_ref '{ref}'. Run observe first.")
    raise ValueError("Missing element_ref or selector")

send({"id": 0, "ok": True, "data": {"ready": True}})

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req_id = 0
    try:
        req = json.loads(line)
        req_id = req.get("id", 0)
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "start":
            allow_localhost = bool(params.get("allow_localhost", False))
            vw = int(params.get("viewport_width", 1280))
            vh = int(params.get("viewport_height", 800))
            context = browser.new_context(viewport={"width": vw, "height": vh})
            def route_guard(route):
                if is_allowed_request_url(route.request.url, allow_localhost):
                    route.continue_()
                else:
                    route.abort("blockedbyclient")
            context.route("**/*", route_guard)
            page = context.new_page()
            send({"id": req_id, "ok": True, "data": {"started": True, "allow_localhost": allow_localhost}})
        elif method == "navigate":
            url = params["url"]
            wait_until = params.get("wait_until", "domcontentloaded")
            timeout_ms = int(params.get("timeout_ms", 20000))
            resp = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            status = resp.status if resp else None
            send({"id": req_id, "ok": True, "data": {"url": page.url, "title": page.title(), "status": status}})
        elif method == "observe":
            max_el = int(params.get("max_elements", 50))
            raw = page.evaluate("""(maxEl) => {
                const nodes = Array.from(document.querySelectorAll('a,button,input,textarea,select,[role="button"],[role="link"],[tabindex]'));
                const out = [];
                for (let i = 0; i < nodes.length && out.length < maxEl; i++) {
                    const el = nodes[i];
                    const rect = el.getBoundingClientRect();
                    if (rect.width <= 0 && rect.height <= 0) continue;
                    const ref = 'e' + (out.length + 1);
                    el.setAttribute('data-cinderstar-ref', ref);
                    const text = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().slice(0, 120);
                    out.push({
                        ref,
                        tag: el.tagName.toLowerCase(),
                        role: el.getAttribute('role') || '',
                        type: el.getAttribute('type') || '',
                        name: text,
                        disabled: !!el.disabled,
                        selector: `[data-cinderstar-ref="${ref}"]`
                    });
                }
                const bodyText = (document.body && document.body.innerText ? document.body.innerText : '').slice(0, 4000);
                return { url: location.href, title: document.title, elements: out, text_preview: bodyText };
            }""", max_el)
            last_elements = {e["ref"]: e["selector"] for e in raw.get("elements", [])}
            clean_elements = [{k: v for k, v in e.items() if k != "selector"} for e in raw.get("elements", [])]
            send({"id": req_id, "ok": True, "data": {
                "url": raw.get("url", ""),
                "title": raw.get("title", ""),
                "elements": clean_elements,
                "text_preview": raw.get("text_preview", "")
            }})
        elif method == "read_text":
            offset = max(0, int(params.get("offset", 0)))
            max_bytes = min(32768, max(64, int(params.get("max_bytes", 16384))))
            full = page.evaluate("() => (document.body && document.body.innerText ? document.body.innerText : '')")
            encoded = full.encode("utf-8", errors="replace")
            chunk = encoded[offset:offset + max_bytes].decode("utf-8", errors="replace")
            next_offset = min(len(encoded), offset + max_bytes)
            send({"id": req_id, "ok": True, "data": {
                "url": page.url,
                "title": page.title(),
                "text": chunk,
                "offset": offset,
                "next_offset": next_offset,
                "total_bytes": len(encoded),
                "has_more": next_offset < len(encoded)
            }})
        elif method == "click":
            sel = resolve_target(params)
            timeout_ms = int(params.get("timeout_ms", 10000))
            page.locator(sel).first.click(timeout=timeout_ms)
            page.wait_for_timeout(150)
            send({"id": req_id, "ok": True, "data": {"url": page.url, "title": page.title(), "clicked": sel}})
        elif method == "fill":
            sel = resolve_target(params)
            text = str(params.get("text", ""))
            timeout_ms = int(params.get("timeout_ms", 10000))
            page.locator(sel).first.fill(text, timeout=timeout_ms)
            send({"id": req_id, "ok": True, "data": {"url": page.url, "filled": sel, "bytes": len(text.encode("utf-8"))}})
        elif method == "press":
            key = str(params["key"])
            timeout_ms = int(params.get("timeout_ms", 10000))
            if params.get("element_ref") or params.get("selector"):
                sel = resolve_target(params)
                page.locator(sel).first.press(key, timeout=timeout_ms)
            else:
                page.keyboard.press(key)
            send({"id": req_id, "ok": True, "data": {"url": page.url, "pressed": key}})
        elif method == "scroll":
            dx = int(params.get("delta_x", 0))
            dy = int(params.get("delta_y", 600))
            page.mouse.wheel(dx, dy)
            page.wait_for_timeout(100)
            send({"id": req_id, "ok": True, "data": {"url": page.url, "delta_x": dx, "delta_y": dy}})
        elif method == "screenshot":
            out_path = str(params["path"])
            full_page = bool(params.get("full_page", False))
            page.screenshot(path=out_path, full_page=full_page)
            send({"id": req_id, "ok": True, "data": {"url": page.url, "saved": True, "full_page": full_page}})
        elif method == "close":
            send({"id": req_id, "ok": True, "data": {"closed": True}})
            break
        else:
            send({"id": req_id, "ok": False, "error": f"Unknown method: {method}"})
    except Exception as exc:
        send({"id": req_id, "ok": False, "error": str(exc)})

try:
    if context is not None:
        context.close()
finally:
    try:
        browser.close()
    finally:
        pw.stop()
"#;

pub(super) fn is_phase2_tool(name: &str) -> bool {
    matches!(
        name,
        "project.search"
            | "project.context"
            | "project.explore"
            | "project.navigate"
            | "project.instructions"
            | "terminal.session"
            | "browser.session"
    )
}

pub(super) fn phase2_tool_definitions() -> Vec<local_ai_core::ToolDefinition> {
    use local_ai_core::ToolDefinition;
    vec![
        ToolDefinition {
            name: "project.search".to_owned(),
            description: "Hybrid code search over the workspace index (local-ai-project): combines exact, path, BM25, symbol, graph, and proximity passage search.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 1024 },
                    "mode": { "type": "string", "enum": ["hybrid", "passages"] },
                    "context_lines": { "type": "integer", "minimum": 0, "maximum": 16 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 32 }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "project.context".to_owned(),
            description: "Compile a token-budgeted code context pack with source SHA-256 and line ranges for a task query.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 1024 },
                    "token_budget": { "type": "integer", "minimum": 256, "maximum": 16384 },
                    "candidate_limit": { "type": "integer", "minimum": 1, "maximum": 24 },
                    "required_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 16
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "project.explore".to_owned(),
            description: "Adaptive graph-novelty code exploration that discovers new unvisited files and dependency neighbors for a query.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 1024 },
                    "token_budget": { "type": "integer", "minimum": 256, "maximum": 16384 },
                    "candidate_limit": { "type": "integer", "minimum": 1, "maximum": 24 },
                    "required_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 16
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "project.navigate".to_owned(),
            description: "Structural symbol navigation (definitions, inbound callers/references, outbound references) across Rust, Python, C/C++, Verilog, and VHDL.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 256 },
                    "path": { "type": "string" },
                    "max_definitions": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "max_references": { "type": "integer", "minimum": 1, "maximum": 64 }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "project.instructions".to_owned(),
            description: "Resolve hierarchical repository instruction files (AGENTS.md, CLAUDE.md, GEMINI.md) applicable to a workspace path.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "token_budget": { "type": "integer", "minimum": 256, "maximum": 8192 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "terminal.session".to_owned(),
            description: "Persistent interactive terminal session confined to the workspace (ConPTY on Windows, bounded PTY/pipe on Unix). Supports start, send, read, resize, list, close.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["start", "send", "read", "resize", "list", "close"]
                    },
                    "session_id": { "type": "string" },
                    "cwd": { "type": "string" },
                    "program": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" }, "maxItems": 32 },
                    "input": { "type": "string" },
                    "append_newline": { "type": "boolean" },
                    "offset": { "type": "integer", "minimum": 0 },
                    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 65536 },
                    "wait_ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "rows": { "type": "integer", "minimum": 10, "maximum": 200 },
                    "cols": { "type": "integer", "minimum": 20, "maximum": 300 },
                    "timeout_secs": { "type": "integer", "minimum": 10, "maximum": 1800 }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "browser.session".to_owned(),
            description: "Headless Chromium browser automation (Playwright) with SSRF protection. Supports start, navigate, observe, read_text, click, fill, press, scroll, screenshot, list, close.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "start", "navigate", "observe", "read_text", "click",
                            "fill", "press", "scroll", "screenshot", "list", "close"
                        ]
                    },
                    "session_id": { "type": "string" },
                    "allow_localhost": { "type": "boolean" },
                    "viewport_width": { "type": "integer", "minimum": 320, "maximum": 2560 },
                    "viewport_height": { "type": "integer", "minimum": 240, "maximum": 1600 },
                    "url": { "type": "string" },
                    "wait_until": { "type": "string", "enum": ["commit", "domcontentloaded", "load", "networkidle"] },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 60000 },
                    "max_elements": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "max_bytes": { "type": "integer", "minimum": 64, "maximum": 32768 },
                    "element_ref": { "type": "string" },
                    "selector": { "type": "string" },
                    "text": { "type": "string" },
                    "key": { "type": "string" },
                    "delta_x": { "type": "integer", "minimum": -5000, "maximum": 5000 },
                    "delta_y": { "type": "integer", "minimum": -5000, "maximum": 5000 },
                    "path": { "type": "string" },
                    "full_page": { "type": "boolean" }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        },
    ]
}

pub(super) fn execute_phase2_tool(
    name: &str,
    args: &Value,
    workspace_root: &Path,
    control_root: &Path,
    tool_state: &mut BridgeToolState,
    cancel: &AtomicBool,
    ctx: Option<&BridgeToolContext<'_>>,
) -> Result<(Value, String), String> {
    match name {
        "project.search" => tool_project_search(workspace_root, control_root, ctx, args),
        "project.context" => tool_project_context(workspace_root, control_root, ctx, args),
        "project.explore" => tool_project_explore(workspace_root, control_root, ctx, args),
        "project.navigate" => tool_project_navigate(workspace_root, control_root, ctx, args),
        "project.instructions" => tool_project_instructions(workspace_root, control_root, ctx, args),
        "terminal.session" => tool_terminal_session(workspace_root, tool_state, args, cancel),
        "browser.session" => {
            tool_browser_session(workspace_root, control_root, tool_state, ctx, args)
        }
        _ => Err(format!("Unknown Phase 2 tool: {name}")),
    }
}

fn now_rfc3339() -> String {
    jiff::Timestamp::now().to_string()
}

fn resolve_catalog_root(control_root: &Path, ctx: Option<&BridgeToolContext<'_>>) -> PathBuf {
    ctx.map_or_else(
        || control_root.join("project-catalogs"),
        |c| c.platform_root.join("project-catalogs"),
    )
}

fn resolve_browser_runtime_root(
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
) -> PathBuf {
    ctx.map_or_else(
        || control_root.join("browser-runtime"),
        |c| c.platform_root.join("browser-runtime"),
    )
}

fn open_fresh_catalog(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
) -> Result<(ProjectCatalog, Sha256Digest), String> {
    let canon_ws = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let catalog_dir = resolve_catalog_root(control_root, ctx);
    let safe_dir = ensure_private_root_outside_workspace(&catalog_dir, &canon_ws)?;
    let ws_hash = Sha256Digest::hash(canon_ws.to_string_lossy().as_bytes());
    let db_path = safe_dir.join(format!("{ws_hash}.sqlite"));
    let scope = ctx.map_or_else(
        || canon_ws.to_string_lossy().into_owned(),
        |c| c.project_scope.to_owned(),
    );
    let project_id = project_id_for_scope(&scope);
    let now = now_rfc3339();
    let mut catalog = ProjectCatalog::open(
        &db_path,
        project_id,
        &canon_ws,
        ProjectIndexLimits::default(),
        &now,
    )
    .map_err(|e| format!("ProjectCatalog open failed: {e}"))?;
    catalog
        .refresh(&now)
        .map_err(|e| format!("ProjectCatalog refresh failed: {e}"))?;
    let snapshot = catalog
        .current_snapshot()
        .map_err(|e| format!("ProjectCatalog snapshot failed: {e}"))?
        .ok_or_else(|| "ProjectCatalog has no snapshot after refresh".to_owned())?;
    Ok((catalog, snapshot.workspace_revision))
}

fn confined_relative_posix(workspace_root: &Path, raw_path: &str) -> Result<String, String> {
    let ws_canon = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let resolved = resolve_confined_path(workspace_root, raw_path, true)?;
    let rel = resolved
        .strip_prefix(&ws_canon)
        .map_err(|_| "Path escaped workspace root".to_owned())?;
    let text = rel
        .to_string_lossy()
        .replace('\\', "/");
    if text.is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(text)
    }
}

fn parse_required_paths(workspace_root: &Path, args: &Value) -> Result<Vec<String>, String> {
    let Some(arr) = args.get("required_paths").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if arr.len() > 16 {
        return Err("required_paths supports at most 16 entries".to_owned());
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item
            .as_str()
            .ok_or_else(|| "required_paths entries must be strings".to_owned())?;
        let rel = confined_relative_posix(workspace_root, raw)?;
        if rel == "." {
            return Err("required_paths entries must point to files inside the workspace".to_owned());
        }
        out.push(rel);
    }
    Ok(out)
}

fn tool_project_search(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing non-empty 'query'".to_owned())?;
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("hybrid");
    let limit = usize::try_from(
        args.get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_PROJECT_LIMIT as u64)
            .clamp(1, MAX_PROJECT_LIMIT as u64),
    )
    .unwrap_or(DEFAULT_PROJECT_LIMIT);

    let (catalog, rev) = open_fresh_catalog(workspace_root, control_root, ctx)?;
    let retriever = ProjectRetriever::new(&catalog);

    match mode {
        "hybrid" => {
            let hits = retriever
                .retrieve(query, rev, limit)
                .map_err(|e| format!("project.search failed: {e}"))?;
            let count = hits.len();
            Ok((
                json!({
                    "mode": "hybrid",
                    "workspace_revision": rev.to_string(),
                    "count": count,
                    "results": hits,
                }),
                format!("project.search (hybrid): {count} hits for '{query}'"),
            ))
        }
        "passages" => {
            let ctx_lines = u8::try_from(
                args.get("context_lines")
                    .and_then(Value::as_u64)
                    .unwrap_or(2)
                    .min(16),
            )
            .unwrap_or(2);
            let terms: Vec<String> = query
                .split_whitespace()
                .take(16)
                .map(ToOwned::to_owned)
                .collect();
            if terms.is_empty() {
                return Err("Query produced no searchable terms".to_owned());
            }
            let search = ProximitySearch {
                terms,
                unit: SearchUnit::Line,
                before: ctx_lines,
                after: ctx_lines,
                preview_bytes: 1_024,
            };
            let passages = retriever
                .search_passages(&search, rev, limit)
                .map_err(|e| format!("project.search (passages) failed: {e}"))?;
            let count = passages.len();
            Ok((
                json!({
                    "mode": "passages",
                    "workspace_revision": rev.to_string(),
                    "count": count,
                    "results": passages,
                }),
                format!("project.search (passages): {count} hits for '{query}'"),
            ))
        }
        other => Err(format!("Unsupported project.search mode: {other}")),
    }
}

fn tool_project_context(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing non-empty 'query'".to_owned())?;
    let token_budget = usize::try_from(
        args.get("token_budget")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TOKEN_BUDGET as u64)
            .clamp(256, MAX_TOKEN_BUDGET as u64),
    )
    .unwrap_or(DEFAULT_TOKEN_BUDGET);
    let candidate_limit = usize::try_from(
        args.get("candidate_limit")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_CANDIDATE_LIMIT as u64)
            .clamp(1, MAX_CANDIDATE_LIMIT as u64),
    )
    .unwrap_or(DEFAULT_CANDIDATE_LIMIT);
    let required_paths = parse_required_paths(workspace_root, args)?;
    let (catalog, rev) = open_fresh_catalog(workspace_root, control_root, ctx)?;
    let pack = ProjectRetriever::new(&catalog)
        .compile_context_pack(
            query,
            rev,
            token_budget,
            candidate_limit,
            &required_paths,
            &now_rfc3339(),
        )
        .map_err(|e| format!("project.context failed: {e}"))?;
    let excerpt_count = pack.excerpts.len();
    let val = serde_json::to_value(&pack).map_err(|e| format!("Serialize ContextPack: {e}"))?;
    Ok((
        val,
        format!("project.context: {excerpt_count} excerpts ({} est tokens)", pack.receipt.estimated_tokens),
    ))
}

fn tool_project_explore(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing non-empty 'query'".to_owned())?;
    let token_budget = usize::try_from(
        args.get("token_budget")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TOKEN_BUDGET as u64)
            .clamp(256, MAX_TOKEN_BUDGET as u64),
    )
    .unwrap_or(DEFAULT_TOKEN_BUDGET);
    let candidate_limit = usize::try_from(
        args.get("candidate_limit")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_CANDIDATE_LIMIT as u64)
            .clamp(1, MAX_CANDIDATE_LIMIT as u64),
    )
    .unwrap_or(DEFAULT_CANDIDATE_LIMIT);
    let required_paths = parse_required_paths(workspace_root, args)?;
    let (catalog, rev) = open_fresh_catalog(workspace_root, control_root, ctx)?;
    let pack = ProjectRetriever::new(&catalog)
        .compile_adaptive_exploration_pack(
            query,
            rev,
            token_budget,
            candidate_limit,
            &required_paths,
            &now_rfc3339(),
        )
        .map_err(|e| format!("project.explore failed: {e}"))?;
    let new_count = pack.new_paths.len();
    let val = serde_json::to_value(&pack)
        .map_err(|e| format!("Serialize AdaptiveExplorationPack: {e}"))?;
    Ok((
        val,
        format!(
            "project.explore: {new_count} new paths (frontier_exhausted={})",
            pack.frontier_exhausted
        ),
    ))
}

fn tool_project_navigate(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing non-empty 'query'".to_owned())?;
    let rel_path = match args.get("path").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => {
            let rel = confined_relative_posix(workspace_root, raw)?;
            if rel == "." { None } else { Some(rel) }
        }
        _ => None,
    };
    let max_defs = usize::try_from(
        args.get("max_definitions")
            .and_then(Value::as_u64)
            .unwrap_or(10)
            .clamp(1, 32),
    )
    .unwrap_or(10);
    let max_refs = usize::try_from(
        args.get("max_references")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, 64),
    )
    .unwrap_or(20);
    let (catalog, rev) = open_fresh_catalog(workspace_root, control_root, ctx)?;
    let nav = ProjectRetriever::new(&catalog)
        .navigate_symbols(query, rel_path.as_deref(), rev, max_defs, max_refs)
        .map_err(|e| format!("project.navigate failed: {e}"))?;
    let defs = nav.definitions.len();
    let in_refs = nav.inbound_references.len();
    let out_refs = nav.outbound_references.len();
    let val = serde_json::to_value(&nav).map_err(|e| format!("Serialize SymbolNavigation: {e}"))?;
    Ok((
        val,
        format!("project.navigate '{query}': {defs} defs, {in_refs} inbound, {out_refs} outbound"),
    ))
}

fn tool_project_instructions(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    let rel = confined_relative_posix(workspace_root, raw_path)?;
    let token_budget = usize::try_from(
        args.get("token_budget")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TOKEN_BUDGET as u64)
            .clamp(256, 8_192),
    )
    .unwrap_or(DEFAULT_TOKEN_BUDGET);
    let (catalog, rev) = open_fresh_catalog(workspace_root, control_root, ctx)?;
    let res = InstructionResolver::new(&catalog)
        .resolve_for_path(&rel, rev, token_budget)
        .map_err(|e| format!("project.instructions failed: {e}"))?;
    let count = res.chain.len();
    let val =
        serde_json::to_value(&res).map_err(|e| format!("Serialize InstructionResolution: {e}"))?;
    Ok((
        val,
        format!("project.instructions ({rel}): {count} instruction file(s)"),
    ))
}

// ============================================================================
// Persistent Interactive Terminals (terminal.session)
// ============================================================================

#[cfg(windows)]
struct TerminalEntry {
    cwd: String,
    program: String,
    child: local_ai_isolation::BoundedPtyChild,
}

#[cfg(not(windows))]
struct UnixTerminalBuffer {
    bytes: std::collections::VecDeque<u8>,
    total_bytes: u64,
}

#[cfg(not(windows))]
struct TerminalEntry {
    cwd: String,
    program: String,
    child: Child,
    stdin: Option<ChildStdin>,
    buffer: Arc<Mutex<UnixTerminalBuffer>>,
    deadline: Instant,
    timed_out: bool,
    exit_code: Option<i32>,
    _readers: Vec<thread::JoinHandle<()>>,
}

#[derive(Default)]
pub(super) struct BridgeTerminalRegistry {
    next_id: u32,
    sessions: BTreeMap<String, TerminalEntry>,
}

impl std::fmt::Debug for BridgeTerminalRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeTerminalRegistry")
            .field("next_id", &self.next_id)
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl Drop for BridgeTerminalRegistry {
    fn drop(&mut self) {
        let keys: Vec<String> = self.sessions.keys().cloned().collect();
        for key in keys {
            if let Some(mut entry) = self.sessions.remove(&key) {
                terminate_terminal_entry(&mut entry);
            }
        }
    }
}

fn terminate_terminal_entry(entry: &mut TerminalEntry) {
    #[cfg(windows)]
    {
        let _ = entry.child.cancel();
    }
    #[cfg(not(windows))]
    {
        drop(entry.stdin.take());
        let pid = entry.child.id();
        if pid > 0 {
            let _ = Command::new("kill").args(["-KILL", &format!("-{pid}")]).status();
        }
        let _ = entry.child.kill();
        let _ = entry.child.wait();
    }
}

#[cfg(windows)]
fn resolve_on_path(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 || p.is_absolute() {
        return Some(p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    let exts: Vec<String> = if p.extension().is_some() {
        vec![String::new()]
    } else {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in &exts {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn resolve_terminal_program(raw: Option<&str>, extra_args: &[String]) -> (PathBuf, Vec<String>) {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    #[cfg(windows)]
    {
        match trimmed {
            None | Some("cmd" | "cmd.exe") => {
                let comspec = std::env::var_os("COMSPEC")
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
                (comspec, extra_args.to_vec())
            }
            Some("powershell" | "powershell.exe") => {
                let args = if extra_args.is_empty() {
                    vec!["-NoLogo".to_owned()]
                } else {
                    extra_args.to_vec()
                };
                (
                    PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
                    args,
                )
            }
            Some(other) => {
                let resolved = resolve_on_path(other).unwrap_or_else(|| PathBuf::from(other));
                (resolved, extra_args.to_vec())
            }
        }
    }
    #[cfg(not(windows))]
    {
        match trimmed {
            None | Some("sh") => (PathBuf::from("/bin/sh"), extra_args.to_vec()),
            Some(other) => (PathBuf::from(other), extra_args.to_vec()),
        }
    }
}

fn align_utf8_end(bytes: &[u8], start: usize, end: usize) -> usize {
    let clamped_end = end.min(bytes.len());
    if clamped_end <= start {
        return clamped_end;
    }
    let window = &bytes[start..clamped_end];
    // Look back up to 3 bytes from the end of `window` for a multi-byte UTF-8 lead byte.
    let tail_len = window.len().min(4);
    for back in 1..=tail_len {
        let idx = window.len() - back;
        let b = window[idx];
        let expected_len = if b < 0x80 {
            1
        } else if (b & 0b1110_0000) == 0b1100_0000 {
            2
        } else if (b & 0b1111_0000) == 0b1110_0000 {
            3
        } else if (b & 0b1111_1000) == 0b1111_0000 {
            4
        } else {
            continue;
        };
        if back < expected_len && idx > 0 {
            return start + idx;
        }
        break;
    }
    clamped_end
}

fn sleep_with_cancel(total_ms: u64, cancel: &AtomicBool) {
    let mut remaining = total_ms;
    while remaining > 0 && !cancel.load(Ordering::Relaxed) {
        let step = remaining.min(50);
        thread::sleep(Duration::from_millis(step));
        remaining -= step;
    }
}

#[cfg(windows)]
fn read_terminal_slice(
    entry: &mut TerminalEntry,
    offset: u64,
    max_bytes: usize,
) -> Result<(String, u64, bool, bool, Option<i32>), String> {
    let snap = entry
        .child
        .poll()
        .map_err(|e| format!("Terminal poll failed: {e}"))?;
    let retained = snap.output.retained_bytes();
    let total = snap.output.total_bytes;
    let retained_len = u64::try_from(retained.len()).unwrap_or(u64::MAX);
    let base_offset = total.saturating_sub(retained_len);
    let truncated_prefix = offset < base_offset;
    let start_idx = if truncated_prefix {
        0
    } else {
        usize::try_from(offset.saturating_sub(base_offset)).unwrap_or(retained.len())
    }
    .min(retained.len());
    let end_idx = align_utf8_end(
        &retained,
        start_idx,
        start_idx.saturating_add(max_bytes).min(retained.len()),
    );
    let text = String::from_utf8_lossy(&retained[start_idx..end_idx]).into_owned();
    let next_offset = base_offset.saturating_add(u64::try_from(end_idx).unwrap_or(0));
    let exit_code = entry.child.final_receipt().and_then(|r| r.exit_code);
    Ok((text, next_offset, truncated_prefix, snap.running, exit_code))
}

#[cfg(not(windows))]
fn poll_unix_running(entry: &mut TerminalEntry) -> bool {
    if entry.exit_code.is_some() || entry.timed_out {
        return false;
    }
    if let Ok(Some(status)) = entry.child.try_wait() {
        entry.exit_code = status.code();
        return false;
    }
    if Instant::now() >= entry.deadline {
        entry.timed_out = true;
        terminate_terminal_entry(entry);
        return false;
    }
    true
}

#[cfg(not(windows))]
fn read_terminal_slice(
    entry: &mut TerminalEntry,
    offset: u64,
    max_bytes: usize,
) -> Result<(String, u64, bool, bool, Option<i32>), String> {
    let running = poll_unix_running(entry);
    let guard = entry
        .buffer
        .lock()
        .map_err(|_| "Terminal output buffer poisoned".to_owned())?;
    let total = guard.total_bytes;
    let retained_len = u64::try_from(guard.bytes.len()).unwrap_or(u64::MAX);
    let base_offset = total.saturating_sub(retained_len);
    let truncated_prefix = offset < base_offset;
    let start_idx = if truncated_prefix {
        0
    } else {
        usize::try_from(offset.saturating_sub(base_offset)).unwrap_or(guard.bytes.len())
    }
    .min(guard.bytes.len());
    let raw_end = start_idx.saturating_add(max_bytes).min(guard.bytes.len());
    let slice: Vec<u8> = guard
        .bytes
        .iter()
        .skip(start_idx)
        .take(raw_end - start_idx)
        .copied()
        .collect();
    drop(guard);
    let aligned_len = align_utf8_end(&slice, 0, slice.len());
    let end_idx = start_idx + aligned_len;
    let text = String::from_utf8_lossy(&slice[..aligned_len]).into_owned();
    let next_offset = base_offset.saturating_add(u64::try_from(end_idx).unwrap_or(0));
    Ok((text, next_offset, truncated_prefix, running, entry.exit_code))
}

fn tool_terminal_session(
    workspace_root: &Path,
    tool_state: &mut BridgeToolState,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<(Value, String), String> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing 'action'".to_owned())?;

    match action {
        "start" => {
            let raw_cwd = args
                .get("cwd")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            let cwd = resolve_confined_path(workspace_root, raw_cwd, true)?;
            if !cwd.is_dir() {
                return Err(format!("cwd '{}' is not a directory", cwd.display()));
            }
            let extra_args: Vec<String> = args
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .take(32)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let (program, prog_args) =
                resolve_terminal_program(args.get("program").and_then(Value::as_str), &extra_args);
            let rows = u16::try_from(
                args.get("rows")
                    .and_then(Value::as_u64)
                    .unwrap_or(40)
                    .clamp(10, 200),
            )
            .unwrap_or(40);
            let cols = u16::try_from(
                args.get("cols")
                    .and_then(Value::as_u64)
                    .unwrap_or(120)
                    .clamp(20, 300),
            )
            .unwrap_or(120);
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_TERMINAL_TIMEOUT_SECS)
                .clamp(10, MAX_TERMINAL_TIMEOUT_SECS);

            let (session_id, pid, output, next_offset, running) = {
                let mut reg = tool_state
                    .terminals
                    .lock()
                    .map_err(|_| "Terminal registry poisoned".to_owned())?;
                if reg.sessions.len() >= MAX_TERMINAL_SESSIONS {
                    return Err(format!(
                        "Maximum concurrent terminal sessions ({MAX_TERMINAL_SESSIONS}) reached; close one first"
                    ));
                }

                #[cfg(windows)]
                let mut entry = {
                    let canon_prog = program
                        .canonicalize()
                        .map_err(|e| format!("Terminal program '{}' not found: {e}", program.display()))?;
                    let canon_cwd = cwd
                        .canonicalize()
                        .map_err(|e| format!("Failed to canonicalize cwd: {e}"))?;
                    let spec = local_ai_isolation::BoundedPtySpec {
                        environment: std::env::vars_os().collect(),
                        initializer: None,
                        program: canon_prog,
                        arguments: prog_args.iter().map(Into::into).collect(),
                        current_directory: canon_cwd,
                        timeout: Duration::from_secs(timeout_secs),
                        terminate_grace: Duration::from_secs(2),
                        rows,
                        columns: cols,
                        max_output_bytes: MAX_TERMINAL_OUTPUT_BYTES,
                        max_input_bytes: MAX_TERMINAL_INPUT_BYTES,
                    };
                    let child = local_ai_isolation::BoundedPtyChild::spawn(&spec)
                        .map_err(|e| format!("Failed to spawn ConPTY terminal: {e}"))?;
                    TerminalEntry {
                        cwd: confined_relative_posix(workspace_root, raw_cwd)?,
                        program: program.to_string_lossy().into_owned(),
                        child,
                    }
                };

                #[cfg(not(windows))]
                let mut entry = {
                    use std::os::unix::process::CommandExt as _;
                    let _ = (rows, cols);
                    let mut cmd = Command::new(&program);
                    cmd.args(&prog_args)
                        .current_dir(&cwd)
                        .process_group(0)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let mut child = cmd
                        .spawn()
                        .map_err(|e| format!("Failed to spawn terminal process: {e}"))?;
                    let stdin = child.stdin.take();
                    let buffer = Arc::new(Mutex::new(UnixTerminalBuffer {
                        bytes: std::collections::VecDeque::new(),
                        total_bytes: 0,
                    }));
                    let mut readers = Vec::new();
                    for pipe in [
                        child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
                        child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        let buf = Arc::clone(&buffer);
                        readers.push(thread::spawn(move || {
                            let mut r = pipe;
                            let mut chunk = [0u8; 4096];
                            while let Ok(n) = r.read(&mut chunk) {
                                if n == 0 {
                                    break;
                                }
                                if let Ok(mut g) = buf.lock() {
                                    for &b in &chunk[..n] {
                                        if g.bytes.len() >= MAX_TERMINAL_OUTPUT_BYTES {
                                            g.bytes.pop_front();
                                        }
                                        g.bytes.push_back(b);
                                    }
                                    g.total_bytes =
                                        g.total_bytes.saturating_add(u64::try_from(n).unwrap_or(0));
                                }
                            }
                        }));
                    }
                    TerminalEntry {
                        cwd: confined_relative_posix(workspace_root, raw_cwd)?,
                        program: program.to_string_lossy().into_owned(),
                        child,
                        stdin,
                        buffer,
                        deadline: Instant::now() + Duration::from_secs(timeout_secs),
                        timed_out: false,
                        exit_code: None,
                        _readers: readers,
                    }
                };

                sleep_with_cancel(150, cancel);
                let (output, next_offset, _, running, _) =
                    read_terminal_slice(&mut entry, 0, DEFAULT_TERMINAL_READ_BYTES)?;
                #[cfg(windows)]
                let pid = entry.child.process_id();
                #[cfg(not(windows))]
                let pid = entry.child.id();

                reg.next_id += 1;
                let sid = format!("term-{}", reg.next_id);
                reg.sessions.insert(sid.clone(), entry);
                (sid, pid, output, next_offset, running)
            };

            Ok((
                json!({
                    "session_id": session_id,
                    "pid": pid,
                    "running": running,
                    "output": output,
                    "next_offset": next_offset,
                }),
                format!("terminal.session started {session_id} (pid={pid})"),
            ))
        }
        "send" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let input = args
                .get("input")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'input'".to_owned())?;
            let append_newline = args
                .get("append_newline")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(400)
                .min(10_000);
            let payload = if append_newline {
                if cfg!(windows) {
                    format!("{input}\r\n")
                } else {
                    format!("{input}\n")
                }
            } else {
                input.to_owned()
            };
            if payload.is_empty() {
                return Err("Cannot send empty input".to_owned());
            }

            let prior_offset = {
                let mut reg = tool_state
                    .terminals
                    .lock()
                    .map_err(|_| "Terminal registry poisoned".to_owned())?;
                let entry = reg
                    .sessions
                    .get_mut(sid)
                    .ok_or_else(|| format!("Unknown terminal session '{sid}'"))?;
                let (_, off, _, _, _) = read_terminal_slice(entry, u64::MAX, 0)?;
                #[cfg(windows)]
                entry
                    .child
                    .write_input(payload.as_bytes())
                    .map_err(|e| format!("Terminal write failed: {e}"))?;
                #[cfg(not(windows))]
                {
                    let stdin = entry
                        .stdin
                        .as_mut()
                        .ok_or_else(|| "Terminal stdin is closed".to_owned())?;
                    stdin
                        .write_all(payload.as_bytes())
                        .and_then(|()| stdin.flush())
                        .map_err(|e| format!("Terminal write failed: {e}"))?;
                }
                off
            };

            sleep_with_cancel(wait_ms, cancel);

            let mut reg = tool_state
                .terminals
                .lock()
                .map_err(|_| "Terminal registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown terminal session '{sid}'"))?;
            let (output, next_offset, truncated_prefix, running, exit_code) =
                read_terminal_slice(entry, prior_offset, DEFAULT_TERMINAL_READ_BYTES)?;
            Ok((
                json!({
                    "session_id": sid,
                    "running": running,
                    "exit_code": exit_code,
                    "output": output,
                    "next_offset": next_offset,
                    "truncated_prefix": truncated_prefix,
                }),
                format!("terminal.session send {sid} ({} bytes out)", output.len()),
            ))
        }
        "read" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let max_bytes = usize::try_from(
                args.get("max_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_TERMINAL_READ_BYTES as u64)
                    .clamp(256, MAX_TERMINAL_READ_BYTES as u64),
            )
            .unwrap_or(DEFAULT_TERMINAL_READ_BYTES);
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(10_000);
            if wait_ms > 0 {
                sleep_with_cancel(wait_ms, cancel);
            }
            let mut reg = tool_state
                .terminals
                .lock()
                .map_err(|_| "Terminal registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown terminal session '{sid}'"))?;
            let (output, next_offset, truncated_prefix, running, exit_code) =
                read_terminal_slice(entry, offset, max_bytes)?;
            Ok((
                json!({
                    "session_id": sid,
                    "running": running,
                    "exit_code": exit_code,
                    "output": output,
                    "offset": offset,
                    "next_offset": next_offset,
                    "truncated_prefix": truncated_prefix,
                }),
                format!("terminal.session read {sid} ({} bytes)", output.len()),
            ))
        }
        "resize" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let rows = u16::try_from(
                args.get("rows")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "Missing 'rows'".to_owned())?
                    .clamp(10, 200),
            )
            .unwrap_or(40);
            let cols = u16::try_from(
                args.get("cols")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "Missing 'cols'".to_owned())?
                    .clamp(20, 300),
            )
            .unwrap_or(120);
            let mut reg = tool_state
                .terminals
                .lock()
                .map_err(|_| "Terminal registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown terminal session '{sid}'"))?;
            #[cfg(windows)]
            {
                entry
                    .child
                    .resize(rows, cols)
                    .map_err(|e| format!("Terminal resize failed: {e}"))?;
                Ok((
                    json!({"session_id": sid, "rows": rows, "cols": cols}),
                    format!("terminal.session resized {sid} to {cols}x{rows}"),
                ))
            }
            #[cfg(not(windows))]
            {
                let _ = (entry, rows, cols);
                Err("Terminal resize is only supported on Windows ConPTY sessions".to_owned())
            }
        }
        "list" => {
            let mut reg = tool_state
                .terminals
                .lock()
                .map_err(|_| "Terminal registry poisoned".to_owned())?;
            let mut items = Vec::with_capacity(reg.sessions.len());
            for (sid, entry) in &mut reg.sessions {
                let (_, total_offset, _, running, exit_code) =
                    read_terminal_slice(entry, u64::MAX, 0)?;
                items.push(json!({
                    "session_id": sid,
                    "cwd": entry.cwd,
                    "program": entry.program,
                    "running": running,
                    "exit_code": exit_code,
                    "total_bytes": total_offset,
                }));
            }
            let count = items.len();
            Ok((
                json!({"sessions": items}),
                format!("terminal.session list: {count} session(s)"),
            ))
        }
        "close" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let mut reg = tool_state
                .terminals
                .lock()
                .map_err(|_| "Terminal registry poisoned".to_owned())?;
            let mut entry = reg
                .sessions
                .remove(sid)
                .ok_or_else(|| format!("Unknown terminal session '{sid}'"))?;
            terminate_terminal_entry(&mut entry);
            Ok((
                json!({"session_id": sid, "closed": true}),
                format!("terminal.session closed {sid}"),
            ))
        }
        other => Err(format!("Unsupported terminal.session action: {other}")),
    }
}

// ============================================================================
// Headless Browser Automation (browser.session)
// ============================================================================

struct BrowserEntry {
    allow_localhost: bool,
    current_url: String,
    next_req_id: u64,
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Result<Value, String>>,
    closed: bool,
}

impl Drop for BrowserEntry {
    fn drop(&mut self) {
        if !self.closed {
            shutdown_browser_entry(self);
        }
    }
}

#[derive(Default)]
pub(super) struct BridgeBrowserRegistry {
    next_id: u32,
    sessions: BTreeMap<String, BrowserEntry>,
}

impl std::fmt::Debug for BridgeBrowserRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeBrowserRegistry")
            .field("next_id", &self.next_id)
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl Drop for BridgeBrowserRegistry {
    fn drop(&mut self) {
        let keys: Vec<String> = self.sessions.keys().cloned().collect();
        for key in keys {
            self.sessions.remove(&key);
        }
    }
}

fn shutdown_browser_entry(entry: &mut BrowserEntry) {
    if entry.closed {
        return;
    }
    entry.closed = true;
    let close_msg = json!({"id": entry.next_req_id, "method": "close", "params": {}});
    if let (Some(stdin), Ok(line)) = (entry.stdin.as_mut(), serde_json::to_string(&close_msg)) {
        let _ = writeln!(stdin, "{line}");
        let _ = stdin.flush();
    }
    drop(entry.stdin.take());
    let deadline = Instant::now() + Duration::from_millis(600);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = entry.child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = entry.child.kill();
    let _ = entry.child.wait();
}

pub(super) fn validate_browser_url(raw: &str, allow_localhost: bool) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_BROWSER_URL_BYTES {
        return Err("URL must be between 1 and 8192 bytes".to_owned());
    }
    if raw.chars().any(char::is_control) {
        return Err("URL contains control characters".to_owned());
    }
    let mut parsed = url::Url::parse(raw).map_err(|e| format!("Invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Blocked URL scheme '{}': only http and https are allowed",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Blocked URL containing embedded credentials".to_owned());
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "URL is missing a host".to_owned())?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host_str = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&raw_host)
        .to_owned();

    let is_loopback_host = if let Ok(ip) = host_str.parse::<IpAddr>() {
        ip.is_loopback()
    } else {
        host_str == "localhost" || host_str.ends_with(".localhost")
    };

    if is_loopback_host {
        if !allow_localhost {
            return Err("Blocked loopback URL (set allow_localhost: true at session start to permit localhost)".to_owned());
        }
        if let Ok(ip) = host_str.parse::<IpAddr>()
            && !ip.is_loopback()
        {
            return Err("Blocked non-loopback IP".to_owned());
        }
        parsed.set_fragment(None);
        return Ok(parsed.to_string());
    }

    let policy = UrlPolicy {
        allow_http: true,
        allow_non_default_ports: true,
        allowed_domains: Vec::new(),
        max_url_bytes: MAX_BROWSER_URL_BYTES,
    };
    let validated = policy
        .parse(raw)
        .map_err(|e| format!("Blocked URL by SSRF policy: {e}"))?;
    let port = validated.port();
    let addrs: Vec<_> = (host_str.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{host_str}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No DNS records resolved for '{host_str}'"));
    }
    for addr in addrs {
        if !is_public_ip(addr.ip()) {
            return Err(format!(
                "Blocked non-public resolved IP {} for '{host_str}'",
                addr.ip()
            ));
        }
    }
    Ok(validated.canonical().to_owned())
}

fn ensure_browser_worker_script(
    workspace_root: &Path,
    control_root: &Path,
    ctx: Option<&BridgeToolContext<'_>>,
) -> Result<PathBuf, String> {
    let canon_ws = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let runtime_dir = resolve_browser_runtime_root(control_root, ctx);
    let safe_dir = ensure_private_root_outside_workspace(&runtime_dir, &canon_ws)?;
    let script_path = safe_dir.join("cinderstar_browser_worker.py");
    let needs_write = match std::fs::read_to_string(&script_path) {
        Ok(existing) => existing != BROWSER_WORKER_PY,
        Err(_) => true,
    };
    if needs_write {
        std::fs::write(&script_path, BROWSER_WORKER_PY)
            .map_err(|e| format!("Failed to stage browser worker script: {e}"))?;
    }
    Ok(script_path)
}

fn spawn_browser_worker(script_path: &Path) -> Result<BrowserEntry, String> {
    const SAFE_ENV_KEYS: &[&str] = &[
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "PLAYWRIGHT_BROWSERS_PATH",
    ];
    let candidates = if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    };
    let mut last_err = String::new();
    let mut spawned = None;
    for bin in candidates {
        let mut cmd = Command::new(bin);
        cmd.args(["-I", "-u", "-X", "utf8"])
            .arg(script_path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = script_path.parent() {
            cmd.current_dir(dir);
        }
        for key in SAFE_ENV_KEYS {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        match cmd.spawn() {
            Ok(child) => {
                spawned = Some(child);
                break;
            }
            Err(e) => {
                last_err = format!("{bin}: {e}");
            }
        }
    }
    let mut child = spawned.ok_or_else(|| {
        format!("Python 3 with Playwright is required for browser.session ({last_err})")
    })?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Browser worker stdin unavailable".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Browser worker stdout unavailable".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Browser worker stderr unavailable".to_owned())?;

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line_res in reader.lines() {
            match line_res {
                Ok(line) if line.trim().is_empty() => {}
                Ok(line) => {
                    let parsed = serde_json::from_str::<Value>(&line)
                        .map_err(|e| format!("Invalid JSON from browser worker: {e}"));
                    if tx.send(parsed).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("Browser worker read error: {e}")));
                    break;
                }
            }
        }
    });
    thread::spawn(move || {
        let mut r = BufReader::new(stderr);
        let mut sink = String::new();
        let _ = std::io::Read::read_to_string(&mut r, &mut sink);
    });

    // Wait for initial readiness handshake from worker.
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Ok(val)) if val.get("ok").and_then(Value::as_bool) == Some(true) => Ok(BrowserEntry {
            allow_localhost: false,
            current_url: "about:blank".to_owned(),
            next_req_id: 1,
            child,
            stdin: Some(stdin),
            rx,
            closed: false,
        }),
        Ok(Ok(val)) => {
            let err = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Browser worker startup failed")
                .to_owned();
            let _ = child.kill();
            let _ = child.wait();
            Err(err)
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
        Err(RecvTimeoutError::Timeout) => {
            let _ = child.kill();
            let _ = child.wait();
            Err("Timed out waiting for Playwright browser worker startup".to_owned())
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = child.kill();
            let _ = child.wait();
            Err("Playwright browser worker exited unexpectedly during startup".to_owned())
        }
    }
}

fn call_browser_worker(
    entry: &mut BrowserEntry,
    method: &str,
    params: Value,
    timeout_ms: u64,
) -> Result<Value, String> {
    let req_id = entry.next_req_id;
    entry.next_req_id = entry.next_req_id.saturating_add(1);
    let req = json!({
        "id": req_id,
        "method": method,
        "params": params,
    });
    let line = serde_json::to_string(&req).map_err(|e| format!("Serialize worker req: {e}"))?;
    let stdin = entry
        .stdin
        .as_mut()
        .ok_or_else(|| "Browser worker stdin is closed".to_owned())?;
    writeln!(stdin, "{line}").map_err(|e| format!("Write to browser worker failed: {e}"))?;
    stdin
        .flush()
        .map_err(|e| format!("Flush browser worker stdin failed: {e}"))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.saturating_add(5_000));
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!("Browser '{method}' timed out"));
        };
        match entry.rx.recv_timeout(remaining) {
            Ok(Ok(val)) => {
                if val.get("id").and_then(Value::as_u64) != Some(req_id) {
                    continue;
                }
                if val.get("ok").and_then(Value::as_bool) == Some(true) {
                    return Ok(val.get("data").cloned().unwrap_or_else(|| json!({})));
                }
                return Err(val
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Browser worker returned an error")
                    .to_owned());
            }
            Ok(Err(e)) => return Err(e),
            Err(RecvTimeoutError::Timeout) => return Err(format!("Browser '{method}' timed out")),
            Err(RecvTimeoutError::Disconnected) => {
                return Err("Browser worker disconnected".to_owned());
            }
        }
    }
}

fn tool_browser_session(
    workspace_root: &Path,
    control_root: &Path,
    tool_state: &mut BridgeToolState,
    ctx: Option<&BridgeToolContext<'_>>,
    args: &Value,
) -> Result<(Value, String), String> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing 'action'".to_owned())?;

    match action {
        "start" => {
            let allow_localhost = args
                .get("allow_localhost")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let vw = u32::try_from(
                args.get("viewport_width")
                    .and_then(Value::as_u64)
                    .unwrap_or(1280)
                    .clamp(320, 2560),
            )
            .unwrap_or(1280);
            let vh = u32::try_from(
                args.get("viewport_height")
                    .and_then(Value::as_u64)
                    .unwrap_or(800)
                    .clamp(240, 1600),
            )
            .unwrap_or(800);

            {
                let reg = tool_state
                    .browsers
                    .lock()
                    .map_err(|_| "Browser registry poisoned".to_owned())?;
                if reg.sessions.len() >= MAX_BROWSER_SESSIONS {
                    return Err(format!(
                        "Maximum concurrent browser sessions ({MAX_BROWSER_SESSIONS}) reached; close one first"
                    ));
                }
            }

            let script_path = ensure_browser_worker_script(workspace_root, control_root, ctx)?;
            let mut entry = spawn_browser_worker(&script_path)?;
            entry.allow_localhost = allow_localhost;
            call_browser_worker(
                &mut entry,
                "start",
                json!({
                    "allow_localhost": allow_localhost,
                    "viewport_width": vw,
                    "viewport_height": vh,
                }),
                10_000,
            )?;

            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            if reg.sessions.len() >= MAX_BROWSER_SESSIONS {
                shutdown_browser_entry(&mut entry);
                return Err(format!(
                    "Maximum concurrent browser sessions ({MAX_BROWSER_SESSIONS}) reached"
                ));
            }
            reg.next_id += 1;
            let sid = format!("browser-{}", reg.next_id);
            reg.sessions.insert(sid.clone(), entry);
            Ok((
                json!({
                    "session_id": sid,
                    "allow_localhost": allow_localhost,
                    "viewport": { "width": vw, "height": vh },
                }),
                format!("browser.session started {sid}"),
            ))
        }
        "navigate" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let raw_url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'url'".to_owned())?;
            let wait_until = args
                .get("wait_until")
                .and_then(Value::as_str)
                .unwrap_or("domcontentloaded");
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_BROWSER_TIMEOUT_MS)
                .clamp(1_000, MAX_BROWSER_TIMEOUT_MS);

            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let safe_url = validate_browser_url(raw_url, entry.allow_localhost)?;
            let data = call_browser_worker(
                entry,
                "navigate",
                json!({"url": safe_url, "wait_until": wait_until, "timeout_ms": timeout_ms}),
                timeout_ms,
            )?;
            if let Some(final_url) = data.get("url").and_then(Value::as_str) {
                if final_url != "about:blank" {
                    validate_browser_url(final_url, entry.allow_localhost)?;
                }
                entry.current_url = final_url.to_owned();
            }
            Ok((
                data.clone(),
                format!("browser.session navigated {sid} -> {}", entry.current_url),
            ))
        }
        "observe" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let max_el = args
                .get("max_elements")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 100);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data =
                call_browser_worker(entry, "observe", json!({"max_elements": max_el}), 10_000)?;
            let count = data
                .get("elements")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            Ok((
                data,
                format!("browser.session observe {sid}: {count} interactive element(s)"),
            ))
        }
        "read_text" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(16_384)
                .clamp(64, 32_768);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data = call_browser_worker(
                entry,
                "read_text",
                json!({"offset": offset, "max_bytes": max_bytes}),
                10_000,
            )?;
            let len = data
                .get("text")
                .and_then(Value::as_str)
                .map_or(0, str::len);
            Ok((data, format!("browser.session read_text {sid}: {len} bytes")))
        }
        "click" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1_000, MAX_BROWSER_TIMEOUT_MS);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data = call_browser_worker(
                entry,
                "click",
                json!({
                    "element_ref": args.get("element_ref"),
                    "selector": args.get("selector"),
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )?;
            if let Some(final_url) = data.get("url").and_then(Value::as_str) {
                if final_url != "about:blank" {
                    validate_browser_url(final_url, entry.allow_localhost)?;
                }
                entry.current_url = final_url.to_owned();
            }
            Ok((data, format!("browser.session click {sid}")))
        }
        "fill" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'text'".to_owned())?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1_000, MAX_BROWSER_TIMEOUT_MS);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data = call_browser_worker(
                entry,
                "fill",
                json!({
                    "element_ref": args.get("element_ref"),
                    "selector": args.get("selector"),
                    "text": text,
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )?;
            Ok((data, format!("browser.session fill {sid}")))
        }
        "press" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let key = args
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'key'".to_owned())?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(1_000, MAX_BROWSER_TIMEOUT_MS);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data = call_browser_worker(
                entry,
                "press",
                json!({
                    "key": key,
                    "element_ref": args.get("element_ref"),
                    "selector": args.get("selector"),
                    "timeout_ms": timeout_ms,
                }),
                timeout_ms,
            )?;
            if let Some(final_url) = data.get("url").and_then(Value::as_str) {
                if final_url != "about:blank" {
                    validate_browser_url(final_url, entry.allow_localhost)?;
                }
                entry.current_url = final_url.to_owned();
            }
            Ok((data, format!("browser.session press '{key}' on {sid}")))
        }
        "scroll" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let dx = args
                .get("delta_x")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .clamp(-5000, 5000);
            let dy = args
                .get("delta_y")
                .and_then(Value::as_i64)
                .unwrap_or(600)
                .clamp(-5000, 5000);
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let data = call_browser_worker(
                entry,
                "scroll",
                json!({"delta_x": dx, "delta_y": dy}),
                10_000,
            )?;
            Ok((data, format!("browser.session scroll {sid} ({dx}, {dy})")))
        }
        "screenshot" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let raw_path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'path'".to_owned())?;
            let full_page = args
                .get("full_page")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resolved = resolve_confined_path(workspace_root, raw_path, false)?;
            let is_png = resolved
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("png"));
            if !is_png {
                return Err("Screenshot path must have a .png extension".to_owned());
            }
            if let Some(parent) = resolved.parent()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create screenshot directory: {e}"))?;
            }
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let entry = reg
                .sessions
                .get_mut(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            let mut data = call_browser_worker(
                entry,
                "screenshot",
                json!({"path": resolved.to_string_lossy(), "full_page": full_page}),
                15_000,
            )?;
            let rel = confined_relative_posix(workspace_root, raw_path)?;
            if let Some(obj) = data.as_object_mut() {
                obj.insert("path".to_owned(), Value::String(rel.clone()));
            }
            Ok((data, format!("browser.session screenshot saved to {rel}")))
        }
        "list" => {
            let reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let items: Vec<Value> = reg
                .sessions
                .iter()
                .map(|(sid, e)| {
                    json!({
                        "session_id": sid,
                        "url": e.current_url,
                        "allow_localhost": e.allow_localhost,
                    })
                })
                .collect();
            let count = items.len();
            Ok((
                json!({"sessions": items}),
                format!("browser.session list: {count} session(s)"),
            ))
        }
        "close" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing 'session_id'".to_owned())?;
            let mut reg = tool_state
                .browsers
                .lock()
                .map_err(|_| "Browser registry poisoned".to_owned())?;
            let mut entry = reg
                .sessions
                .remove(sid)
                .ok_or_else(|| format!("Unknown browser session '{sid}'"))?;
            shutdown_browser_entry(&mut entry);
            Ok((
                json!({"session_id": sid, "closed": true}),
                format!("browser.session closed {sid}"),
            ))
        }
        other => Err(format!("Unsupported browser.session action: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::owner::local_bridge_tools::execute_tool_with_context;

    fn test_ctx<'a>(
        ws: &'a Path,
        platform_root: &'a Path,
        exec_root: &'a Path,
    ) -> BridgeToolContext<'a> {
        BridgeToolContext {
            workspace_root: ws,
            platform_root,
            memory_library_root: None,
            execution_memory_root: exec_root,
            chat_id: "phase2-test-chat",
            project_scope: "phase2-test-scope",
            latest_user_prompt: "Run phase2 test",
        }
    }

    #[test]
    fn project_intelligence_tools_index_navigate_and_resolve_instructions() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let plat = dir.path().join("plat");
        let exec = plat.join("execution-memory");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(&plat).unwrap();
        std::fs::write(
            ws.join("AGENTS.md"),
            "# Workspace Rules\nAlways write tests for helper functions.\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/lib.rs"),
            "pub fn compute_cinderstar_score(x: i32) -> i32 {\n    x * 2 + 1\n}\n\npub fn caller_fn() -> i32 {\n    compute_cinderstar_score(21)\n}\n",
        )
        .unwrap();

        let ctx = test_ctx(&ws, &plat, &exec);
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        // 1. project.search
        let (ok, val, _) = execute_tool_with_context(
            "project.search",
            &json!({"query": "compute_cinderstar_score", "limit": 5}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok, "project.search failed: {val}");
        assert!(val["data"]["count"].as_u64().unwrap() >= 1, "val={val}");

        // 2. project.navigate
        let (ok, val, _) = execute_tool_with_context(
            "project.navigate",
            &json!({"query": "compute_cinderstar_score"}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok, "project.navigate failed: {val}");
        assert!(
            !val["data"]["definitions"].as_array().unwrap().is_empty(),
            "nav={val}"
        );

        // 3. project.context + observed source recording
        let (ok, val, _) = execute_tool_with_context(
            "project.context",
            &json!({"query": "compute_cinderstar_score", "required_paths": ["src/lib.rs"]}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok, "project.context failed: {val}");
        assert!(state.observed_sources.contains("src/lib.rs"));

        // 4. project.explore
        let (ok, val, _) = execute_tool_with_context(
            "project.explore",
            &json!({"query": "caller_fn"}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok, "project.explore failed: {val}");

        // 5. project.instructions
        let (ok, val, _) = execute_tool_with_context(
            "project.instructions",
            &json!({"path": "src/lib.rs"}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(ok, "project.instructions failed: {val}");
        assert_eq!(val["data"]["can_elevate_authority"], false);
        assert!(
            !val["data"]["chain"].as_array().unwrap().is_empty(),
            "instructions={val}"
        );

        // 6. Traversal in required_paths is rejected
        let (ok, _, _) = execute_tool_with_context(
            "project.context",
            &json!({"query": "test", "required_paths": ["../escape.txt"]}),
            &ws,
            &plat,
            &mut state,
            &cancel,
            Some(&ctx),
        );
        assert!(!ok);

        // 7. Catalog DB stored strictly outside workspace
        assert!(plat.join("project-catalogs").exists());
        assert!(!ws.join("project-catalogs").exists());
    }

    #[test]
    fn terminal_session_roundtrip_and_confinement() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        // Reject traversal cwd
        let (ok, _, _) = execute_tool_with_context(
            "terminal.session",
            &json!({"action": "start", "cwd": ".."}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(!ok);

        // Start session
        let (ok, val, _) = execute_tool_with_context(
            "terminal.session",
            &json!({"action": "start"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "start failed: {val}");
        let sid = val["data"]["session_id"].as_str().unwrap().to_owned();

        // Send command
        let (ok, send_val, _) = execute_tool_with_context(
            "terminal.session",
            &json!({"action": "send", "session_id": sid, "input": "echo CINDERSTAR_PTY_OK", "wait_ms": 600}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "send failed: {send_val}");
        let out = send_val["data"]["output"].as_str().unwrap();
        assert!(
            out.contains("CINDERSTAR_PTY_OK"),
            "expected echo output, got: {out:?}"
        );

        // List
        let (ok, list_val, _) = execute_tool_with_context(
            "terminal.session",
            &json!({"action": "list"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok);
        assert_eq!(list_val["data"]["sessions"].as_array().unwrap().len(), 1);

        // Close
        let (ok, close_val, _) = execute_tool_with_context(
            "terminal.session",
            &json!({"action": "close", "session_id": sid}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "close failed: {close_val}");
    }

    #[test]
    fn browser_url_ssrf_and_screenshot_confinement() {
        assert!(validate_browser_url("file:///C:/Windows/win.ini", false).is_err());
        assert!(validate_browser_url("file:///C:/Windows/win.ini", true).is_err());
        assert!(validate_browser_url("javascript:alert(1)", true).is_err());
        assert!(validate_browser_url("data:text/html,hi", true).is_err());
        assert!(validate_browser_url("http://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(validate_browser_url("http://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(validate_browser_url("http://10.0.0.1/", true).is_err());
        assert!(validate_browser_url("http://192.168.1.1/", true).is_err());
        assert!(validate_browser_url("http://127.0.0.1:8080/", false).is_err());
        assert!(validate_browser_url("http://localhost:3000/", false).is_err());
        assert!(validate_browser_url("http://[::1]:8080/", false).is_err());
        assert!(validate_browser_url("http://127.0.0.1:8080/app", true).is_ok());
        assert!(validate_browser_url("http://localhost:3000/app", true).is_ok());
        assert!(validate_browser_url("http://[::1]:8080/app", true).is_ok());

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        let (ok, _, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "screenshot", "session_id": "browser-1", "path": "../outside.png"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(!ok);

        let (ok, _, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "screenshot", "session_id": "browser-1", "path": "shot.txt"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(!ok);
    }

    #[test]
    fn align_utf8_end_splits_multibyte_chars_cleanly() {
        let sample = "hi 🚀 world".as_bytes();
        // 'h'(0), 'i'(1), ' '(2), 🚀(3,4,5,6), ' '(7)...
        // Cutting at 5 slices inside the 4-byte rocket emoji.
        let first_end = align_utf8_end(sample, 0, 5);
        assert_eq!(first_end, 3);
        let first = std::str::from_utf8(&sample[0..first_end]).unwrap();
        let second = std::str::from_utf8(&sample[first_end..]).unwrap();
        assert_eq!(first, "hi ");
        assert_eq!(second, "🚀 world");

        // Also works when the slice itself was pre-truncated (non-Windows ring buffer read).
        let truncated = &sample[0..5];
        assert_eq!(align_utf8_end(truncated, 0, truncated.len()), 3);
    }

    #[test]
    fn browser_session_live_playwright_roundtrip_if_available() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let body = "<!doctype html><html><head><title>Cinderstar Test</title></head><body><h1>Hello Cinderstar</h1><button id=\"btn\">Click Me</button></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cancel = AtomicBool::new(false);
        let mut state = BridgeToolState::default();

        let (ok, start_val, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "start", "allow_localhost": true}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        if !ok {
            let err = start_val["error"].as_str().unwrap_or("");
            if err.contains("Playwright is not installed") || err.contains("Python 3 with Playwright") {
                return;
            }
            panic!("unexpected browser start failure: {start_val}");
        }
        let sid = start_val["data"]["session_id"].as_str().unwrap().to_owned();
        let url = format!("http://127.0.0.1:{port}/");

        let (ok, nav_val, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "navigate", "session_id": sid, "url": url}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "navigate failed: {nav_val}");
        assert_eq!(nav_val["data"]["title"], "Cinderstar Test");
        assert!(state.observed_sources.contains(&url));

        let (ok, obs_val, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "observe", "session_id": sid}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "observe failed: {obs_val}");
        assert!(!obs_val["data"]["elements"].as_array().unwrap().is_empty());

        let (ok, txt_val, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "read_text", "session_id": sid}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "read_text failed: {txt_val}");
        assert!(txt_val["data"]["text"].as_str().unwrap().contains("Hello Cinderstar"));

        let (ok, shot_val, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "screenshot", "session_id": sid, "path": "shots/test.png"}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok, "screenshot failed: {shot_val}");
        assert!(ws.join("shots/test.png").is_file());

        let (ok, _, _) = execute_tool_with_context(
            "browser.session",
            &json!({"action": "close", "session_id": sid}),
            &ws,
            dir.path(),
            &mut state,
            &cancel,
            None,
        );
        assert!(ok);
        drop(handle);
    }
}
