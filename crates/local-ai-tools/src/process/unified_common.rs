//! Shared compact worker schema, alias journal and request-shape rules.
pub use crate::process::names::{JOB, TERMINAL};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    operation_started: bool,
    invalid_request: bool,
}
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            operation_started: true,
            invalid_request: false,
        }
    }
}
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}
impl Failure {
    pub(crate) fn invalid_request(message: String) -> Self {
        Self {
            message,
            operation_started: false,
            invalid_request: true,
        }
    }
    pub(crate) fn before_launch(message: String, recovering: bool, action: &Value) -> Self {
        Self {
            message,
            operation_started: recovering || action != "start",
            invalid_request: false,
        }
    }
    pub fn output(&self) -> Value {
        json!({"error_code":"worker_operation_failed","message":self.message,
            "failure_stage":if self.invalid_request {"request_validation"} else if self.operation_started {"worker_operation"} else {"before_launch"},
            "operation_started":self.operation_started})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) action: String,
    pub(crate) name: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) process: Option<Value>,
    pub(crate) input: Option<String>,
    #[serde(default)]
    pub(crate) submit: bool,
    pub(crate) rows: Option<u16>,
    pub(crate) columns: Option<u16>,
    #[serde(default)]
    pub(crate) cancel: Vec<String>,
    pub(crate) wait_ms: Option<u64>,
}

/// Reuse the exact installed-program, timeout and workspace schema of start.
pub(crate) fn registration(
    mut base: crate::ToolRegistration,
    terminal: bool,
) -> crate::ToolRegistration {
    let old = base.input_schema.clone();
    let properties = old["properties"].as_object().expect("start schema");
    let mut props = json!({
        "action":{"type":"string","enum":["start","use","cancel"],"description":"Literal operation string from the enum, never an object or JSON-encoded request. start requires process; omit target, cancel, input and submit entirely. use selects target or lists workers when omitted; cancel uses only cancel names/IDs."},
        "name":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z][A-Za-z0-9_.-]*$","description":"Optional unique name for a new worker. Completed or failed workers keep their names; another start needs a new name, or omit name. Reuse an existing name/ID with use to observe that worker."},
        "target":{"type":"string","minLength":1,"maxLength":64,"description":"Existing name or returned ID for action=use. Omit on start and when listing workers. Omit unused fields entirely, rather than sending null or the strings None/null."},
        "cancel":{"type":"array","description":"Names/IDs to stop with action=cancel; omit process, name, target and input in that call.","minItems":1,"maxItems":64,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":64}},
        "process":properties["process"],
        "wait_ms":{"type":"integer","minimum":0,"default":1000,"description":"Requested observation wait in milliseconds for start or use with a target; default1000ms. Returns early for new output or exit. Listing/cancellation do not wait. process.timeout_ms controls program lifetime."}
    });
    if terminal {
        props["input"] = json!({"type":"string","description":"action=use only, with target: UTF-8 input sent to the current foreground program. Omit on start, including empty text. On use, omit or use empty text without submit to observe; empty input with submit=true sends Enter alone."});
        props["submit"] = json!({"type":"boolean","default":false,"description":"action=use only, with target and input: append Enter. Omit on start, including submit=false. Input may be empty to send only Enter."});
        props["rows"] = json!({"type":"integer","minimum":1,"maximum":65535,"description":"Terminal height in rows. Resize requires columns too, in a separate call without input. For observation time use wait_ms."});
        props["columns"] = json!({"type":"integer","minimum":1,"maximum":65535,"description":"Terminal width in columns. Resize requires rows too, in a separate call without input."});
    }
    let name = if terminal { TERMINAL } else { JOB };
    base.descriptor.name = crate::ToolName::parse(name).expect("unified worker name");
    base.descriptor.required_capabilities =
        vec![local_ai_core::CapabilityName::parse(name).expect("worker capability")];
    base.descriptor.title = if terminal {
        "Terminal: start, use or cancel"
    } else {
        "Background job: start, inspect or cancel"
    }
    .into();
    base.descriptor.summary = if terminal {
        "Start returns a session ID and initial output/status without waiting for the program to exit. Use for a persistent shell or server when input/PTY is needed. action=start requires process; optional name, rows+columns and wait_ms. Omit target, cancel, input and submit entirely, including empty input and submit=false. To send input after start, call action=use with the returned target, input and optional submit. action=use with target also observes an existing PTY. Input reaches the running foreground program. A server receives stdin; run separate commands with process.run or another terminal. Use target to observe or send input; submit=true appends Enter, including to empty input. Resize with target+rows+columns in a separate use call without input. Omit target and input with use to list workers. Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use. Finished output remains readable; exited programs accept no input. Multiple sessions and restart adoption are supported. Only shell-process networking is offline; browser and research tools have separate network scopes: use research.select for public source text, or artifact.download then artifact.import for source archives/files; unpack imported archives in the workspace, not temporary /tmp."
    } else {
        "Start a noninteractive background command and return its job ID/status without waiting for exit. Use for web servers and long-running jobs while you continue other work. action=start requires a process object and optional name; omit target. action=use with target inspects an existing job. Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use. A job runs its initial command and retains stdout, stderr and exit status. Omit target with use to list workers. Multiple jobs and restart adoption are supported. Only job-process networking is offline; browser and research tools have separate network scopes: acquire public source archives/files with artifact.download then artifact.import and unpack in the workspace."
    }.into();
    base.descriptor.keywords.extend(
        [
            "start",
            "status",
            "observe",
            "cancel",
            "name",
            "server",
            "preview",
            "long-running",
        ]
        .map(str::to_owned),
    );
    base.descriptor.effects = vec![
        crate::EffectClass::WorkspaceMutation,
        crate::EffectClass::ProcessControl,
    ];
    base.input_schema = json!({"type":"object","required":["action"],"additionalProperties":false,"properties":props,
        "oneOf":[
            {"properties":{"action":{"const":"start"}},"required":["process"],"not":{"anyOf":[{"required":["target"]},{"required":["cancel"]},{"required":["input"]},{"required":["submit"]}]}},
            {"properties":{"action":{"const":"use"}},"not":{"anyOf":[{"required":["process"]},{"required":["name"]},{"required":["cancel"]}]},
             "dependentRequired":{"input":["target"],"rows":["columns","target"],"columns":["rows","target"]},
             "allOf":[
                {"not":{"required":["input","rows"]}},
                {"if":{"required":["submit"],"properties":{"submit":{"const":true}}},"then":{"required":["input"],"properties":{"input":{"type":"string"}}}}
             ]},
            {"properties":{"action":{"const":"cancel"}},"required":["cancel"],"not":{"anyOf":[{"required":["process"]},{"required":["target"]},{"required":["name"]},{"required":["input"]},{"required":["submit"]},{"required":["rows"]},{"required":["columns"]}]}}
        ],"$defs":old.get("$defs").cloned().unwrap_or(json!({}))});
    if terminal {
        base.input_schema["dependentRequired"] = json!({"rows":["columns"],"columns":["rows"]});
    } else if let Some(branch) = base.input_schema["oneOf"][1].as_object_mut() {
        branch.remove("dependentRequired");
        branch.remove("allOf");
    }
    // The complete typed supervisor receipt is retained inside each result.
    base.output_schema = Some(
        json!({"type":"object","required":["results","workers"],"properties":{"results":{"type":"array","items":{"type":"object"}},"workers":{"type":"array","items":{"type":"object"}}},"additionalProperties":false}),
    );
    base
}

pub(crate) struct Names(Connection);
impl Names {
    pub(crate) fn open(
        root: &Path,
        configuration: local_ai_core::Sha256Digest,
    ) -> Result<Self, String> {
        let path = root.join(format!("worker-names-{configuration}.db"));
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("worker name journal is a symlink".into());
        }
        let conn = Connection::open(&path).map_err(|e| e.to_string())?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS workers (id TEXT PRIMARY KEY, name TEXT UNIQUE);").map_err(|e|e.to_string())?;
        let has_host = conn
            .prepare("PRAGMA table_info(workers)")
            .map_err(|e| e.to_string())?
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
            .iter()
            .any(|s| s == "host");
        if !has_host {
            conn.execute_batch("ALTER TABLE workers ADD COLUMN host TEXT NOT NULL DEFAULT 'wsl';")
                .map_err(|e| e.to_string())?;
        }
        #[cfg(target_os = "linux")]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(&path).map_err(|e| e.to_string())?;
        Ok(Self(conn))
    }
    pub(crate) fn remember(&self, id: &str, name: Option<&str>) -> Result<(), String> {
        self.remember_host(id, name, "wsl")
    }
    pub(crate) fn host(&self, id: &str) -> Result<String, String> {
        self.0
            .query_row("SELECT host FROM workers WHERE id=?", [id], |r| r.get(0))
            .map_err(|e| e.to_string())
    }
    pub(crate) fn remember_host(
        &self,
        id: &str,
        name: Option<&str>,
        host: &str,
    ) -> Result<(), String> {
        let previous: Option<Option<String>> = self
            .0
            .query_row("SELECT name FROM workers WHERE id=?", [id], |r| r.get(0))
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(previous) = previous {
            return if previous.as_deref() == name && self.host(id)? == host {
                Ok(())
            } else {
                Err("worker start replay changed its name".into())
            };
        }
        self.0
            .execute(
                "INSERT INTO workers(id,name,host) VALUES(?,?,?)",
                params![id, name, host],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE constraint failed: workers.name") {
                    format!("worker name already used. Observe the existing worker with action=use,target=its name. For a new worker omit name or choose a different name. Exited workers keep their names for evidence/recovery; no new worker started. {e}")
                } else { format!("worker journal unavailable; no new worker started: {e}") }
            })?;
        Ok(())
    }
    pub(crate) fn resolve(&self, target: &str) -> Result<String, String> {
        let id: Option<String> = self
            .0
            .query_row(
                "SELECT id FROM workers WHERE id=? OR name=?",
                params![target, target],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(id.unwrap_or_else(|| target.to_owned()))
    }
    pub(crate) fn resolve_id<T: serde::de::DeserializeOwned>(
        &self,
        target: &str,
    ) -> Result<T, String> {
        serde_json::from_value(json!(self.resolve(target)?))
            .map_err(|_| "unknown worker name or ID".into())
    }
    pub(crate) fn workers(&self) -> Result<Vec<(String, Option<String>)>, String> {
        let mut stmt = self
            .0
            .prepare("SELECT id,name FROM workers ORDER BY id")
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())
    }
}

pub(crate) fn request(
    input: &Value,
    terminal: bool,
    validate_process: impl Fn(&Value, bool) -> Result<(), String>,
) -> Result<Request, String> {
    let r: Request = serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
    if r.name.as_ref().is_some_and(|n| {
        n.is_empty()
            || n.len() > 64
            || !n.starts_with(|c: char| c.is_ascii_alphabetic())
            || !n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    }) {
        return Err("invalid worker name".into());
    }
    if !terminal && (r.input.is_some() || r.submit || r.rows.is_some() || r.columns.is_some()) {
        return Err("jobs do not accept terminal input or dimensions".into());
    }
    match r.action.as_str() {
        "start" => {
            if r.process.is_none() {
                return Err("start requires process; name is optional".into());
            }
            validate_process(r.process.as_ref().unwrap(), terminal)?;
            if r.target.is_some()
                || !r.cancel.is_empty()
                || r.input.is_some()
                || input.get("submit").is_some()
            {
                return Err("start accepts process and optional name/dimensions/wait_ms; omit target, cancel, input and submit. Send input later with use+target+input".into());
            }
        }
        "use" => {
            if r.process.is_some() || r.name.is_some() || !r.cancel.is_empty() {
                return Err("use: omit process, name and cancel; select an existing worker with target (name or ID)".into());
            }
            if r.submit && r.input.is_none() {
                return Err(
                    "submit=true requires input and target; input may be empty for Enter alone"
                        .into(),
                );
            }
            if r.rows.is_some() != r.columns.is_some() {
                return Err("resize requires both rows and columns; for command input omit both dimensions and set wait_ms for observation time".into());
            }
            if r.input.is_some() && r.rows.is_some() {
                return Err("use: send input and resize in separate calls; omit rows/columns when sending input. wait_ms controls observation time".into());
            }
            if r.target.is_none() && (r.input.is_some() || r.rows.is_some()) {
                return Err("use with input or dimensions requires target: an existing worker name or returned ID. Omit input/dimensions to list workers".into());
            }
        }
        "cancel" => {
            if r.cancel.is_empty() || r.cancel.len() > 64 {
                return Err(
                    "cancel requires cancel:[names or IDs], between 1 and 64 entries".into(),
                );
            }
            if r.process.is_some()
                || r.name.is_some()
                || r.target.is_some()
                || r.input.is_some()
                || input.get("submit").is_some()
                || r.rows.is_some()
                || r.columns.is_some()
            {
                return Err("cancel accepts cancel:[names or IDs]; omit process, name, target, input, submit and dimensions".into());
            }
        }
        _ => return Err("action must be start, use or cancel".into()),
    }
    if r.rows == Some(0) || r.columns == Some(0) {
        return Err("terminal dimensions must be positive".into());
    }
    Ok(r)
}

pub(crate) fn wait<T>(
    ms: u64,
    mut observe: impl FnMut() -> Result<T, String>,
    ready: impl Fn(&T) -> bool,
) -> Result<T, String> {
    let started = Instant::now();
    let duration = Duration::from_millis(ms);
    loop {
        let value = observe()?;
        if ready(&value) || started.elapsed() >= duration {
            return Ok(value);
        }
        std::thread::sleep(
            Duration::from_millis(10).min(duration.saturating_sub(started.elapsed())),
        );
    }
}
pub(crate) fn failed(target: &str, error: &str) -> Value {
    json!({"target":target,"status":if error.contains("unknown"){"not_found"}else{"unavailable"},"message":error})
}

pub(crate) fn summary(id: &str, name: Option<&str>, receipt: &Value) -> Value {
    json!({"id":id,"name":name,"state":receipt["state"],
        "exit_code":receipt.pointer("/result/outcome/value/exit_code"),
        "exit_signal":receipt.pointer("/result/outcome/value/exit_signal")})
}
