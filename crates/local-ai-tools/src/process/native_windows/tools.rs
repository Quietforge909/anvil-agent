//! Native registrations/executors are assembled here, preserving the existing
//! process.run and process.job names at the desktop action boundary.
use super::super::{ProcessToolIdentity, WindowsAccessMode, WindowsProcessRequest};
use super::{WindowsProcessError, WindowsProcessManager, WindowsProcessObservation};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, ToolCatalog, ToolDescriptor, ToolName,
    ToolRegistration, ToolResourceCost,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{ActionAttemptId, CapabilityName, EgressPolicy, Locality};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, params};
use schemars::schema_for;
use serde_json::{Value, json};
use std::{fs, time::Duration};
use thiserror::Error;

pub use crate::process::names::{JOB, RUN};
const START: &str = "process.job.start";
const STATUS: &str = "process.job.status";
const CANCEL_TOOL: &str = "process.job.cancel";
const JOB_TIMEOUT: u64 = 1_800_000;

pub fn registrations(
    identity: &ProcessToolIdentity,
    manager: &WindowsProcessManager,
) -> std::result::Result<Vec<ToolRegistration>, CatalogError> {
    let mut run = serde_json::to_value(schema_for!(WindowsProcessRequest))?;
    run["properties"]["working_directory"] = json!({"type":"string","minLength":1,"maxLength":4096,"default":".","description":"Optional selected-project-relative directory, e.g. Assets/Audio; defaults to . (project root). No absolute paths or traversal. Commands run with normal host permissions, independently of inference location."});
    run["properties"]["command"] = json!({"type":"string","minLength":1,"maxLength":1_048_576,"description":"Native shell script text, not quoted JSON. Multiline/long scripts are staged automatically. Choose PowerShell or CMD explicitly."});
    run["properties"]["timeout_ms"] = json!({"type":"integer","minimum":1,"maximum":manager.profile.maximum_timeout_ms,"default":60_000_u64.min(manager.profile.maximum_timeout_ms),"description":"Program lifetime in milliseconds. Omit for the displayed default. Use process.job for persistent commands."});
    run["properties"]["shell"] = json!({"type":"string","enum":manager.profile.shells.iter().map(|p|p.name.as_str()).collect::<Vec<_>>()});
    run.as_object_mut()
        .expect("Windows request schema")
        .remove("$defs");
    let mut background = run.clone();
    background["properties"]["timeout_ms"]["default"] =
        json!(JOB_TIMEOUT.min(manager.profile.maximum_timeout_ms));
    background["properties"]["timeout_ms"]["description"] = json!(
        "Background program lifetime; default 1800000ms (30 minutes), capped by profile. Set a longer explicit duration for hours/days. wait_ms controls only observation, not lifetime."
    );
    let job = json!({"type":"object","additionalProperties":false,"required":["action"],"properties":{
    "action":{"enum":["start","use","cancel"]},
    "process":background,"name":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z][A-Za-z0-9_.-]*$","description":"Optional unique name for a new worker. Finished workers retain names; use an existing name with use, or choose a new one."},
    "target":{"type":"string","minLength":1,"maxLength":64},
    "cancel":{"type":"array","minItems":1,"maxItems":64,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":64}},
    "wait_ms":{"type":"integer","minimum":0,"default":1000,"description":"Observation wait for start/use with a target. Returns early for new output or exit. Not command lifetime."}},
    "oneOf":[
        {"properties":{"action":{"const":"start"}},"required":["process"],"not":{"anyOf":[{"required":["target"]},{"required":["cancel"]}]}},
        {"properties":{"action":{"const":"use"}},"not":{"anyOf":[{"required":["process"]},{"required":["name"]},{"required":["cancel"]}]}},
        {"properties":{"action":{"const":"cancel"}},"required":["cancel"],"not":{"anyOf":[{"required":["process"]},{"required":["name"]},{"required":["target"]}]}}
    ]});
    // Preserve the legacy contract for durable calls already in flight.
    let mut modern: Value = serde_json::from_str(include_str!("process_v2.schema.json")).expect("process v2 schema");
    // Modern and retained calls execute through this same selected manager.
    // Bind advertised shells/durations from its authority, never static limits.
    for branch in modern["oneOf"].as_array_mut().expect("modern process branches") {
        let Some(fields) = branch["properties"].as_object_mut() else {continue};
        if let Some(shell) = fields.get_mut("shell") { *shell = run["properties"]["shell"].clone(); }
        if fields.get("wait").is_some_and(|wait|wait["type"]=="integer") {
            fields.insert("wait".into(),run["properties"]["timeout_ms"].clone());
        }
        if fields.contains_key("job_timeout_ms") {
            fields.insert("job_timeout_ms".into(),background["properties"]["timeout_ms"].clone());
        }
    }
    let job = json!({"anyOf":[job,modern]});
    [
        (RUN,run,"Run a finite native Windows command and wait for exit. The selected execution desktop owns files and permissions; the inference host does not select where this runs. Use process.job for long-running or persistent programs.",false),
        (JOB,job,"Run commands or manage background jobs. action=run: shell,command, optional project-relative working_directory (default .); wait defaults to 60000 milliseconds, or wait=background starts a job with optional name,job_timeout_ms,wait_ms. action=status: job_id optional; omit it to observe the only active job, or list=true to list all retained jobs. Multiple active jobs require a job_id. action=cancel: job_ids:[ID_OR_NAME,...]. Background lifetime defaults to 1800000ms; wait_ms controls observation only. Jobs survive controller restarts. Legacy start/use/cancel arguments remain accepted for saved calls.",true),
        (START,json!({"type":"object","additionalProperties":false,"required":["process"],"properties":{"process":background}}),"Retained native background-job start contract; new work can use process.job.",true),
        (STATUS,json!({"type":"object","additionalProperties":false,"required":["job_id"],"properties":{"job_id":{"type":"string"}}}),"Observe a retained native job by its original ID.",true),
        (CANCEL_TOOL,json!({"type":"object","additionalProperties":false,"required":["job_id"],"properties":{"job_id":{"type":"string"}}}),"Request cancellation of a retained native job by its original ID.",true),
    ].into_iter().map(|(name,input_schema,summary,background)| Ok(ToolRegistration {
        descriptor:ToolDescriptor {name:ToolName::parse(name)?,version:identity.version.clone(),title:name.into(),summary:summary.into(),
            keywords:vec!["windows".into(),"powershell".into(),"cmd".into(),"command".into()],
            effects:vec![EffectClass::WorkspaceMutation,EffectClass::ProcessControl],locality:Locality::SameMachine,
            egress_policy:if manager.profile.mode==WindowsAccessMode::Limited {EgressPolicy::Offline}else{EgressPolicy::OwnerAuthorizedSession},
            required_capabilities:vec![CapabilityName::parse(name).map_err(|_|CatalogError::InvalidDescriptor("native process capability"))?],
            resource_cost:ToolResourceCost{supports_background:background,..Default::default()},adapter_revision:identity.adapter_revision.clone(),
            adapter_sha256:identity.adapter_sha256,runtime_sha256:Some(manager.profile.worker.sha256),health:identity.health.clone(),
            qualification:identity.qualification,qualification_evidence_sha256:identity.qualification_evidence_sha256},input_schema,output_schema:None
    })).collect()
}

#[derive(Debug, Error)]
pub enum NativeProcessToolError {
    #[error("native process attempt does not match its authority or runtime")]
    AttemptMismatch,
    #[error("No retained native process job has that name or identity")]
    UnknownJob,
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error(transparent)]
    Arguments(#[from] crate::ToolArgumentError),
    #[error(transparent)]
    Process(#[from] WindowsProcessError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
}
type ToolResult<T> = std::result::Result<T, NativeProcessToolError>;

pub struct NativeProcessToolExecutor<'a> {
    pub manager: &'a WindowsProcessManager,
    pub evidence: &'a EvidenceStore,
    pub catalog: &'a ToolCatalog,
    pub attempt: PinnedToolAttempt,
    pub action_attempt_id: ActionAttemptId,
    pub prepared_at_ms: i64,
    pub cancelled: &'a mut dyn FnMut() -> bool,
    pub execution_workspace_root: Option<std::path::PathBuf>,
    pub draft_overlay_sha256: Option<local_ai_core::Sha256Digest>,
}

impl NativeProcessToolExecutor<'_> {
    pub(super) fn validate(&self, proposal: &ActionProposal) -> ToolResult<()> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.manager.configuration_sha256()?
            || self.attempt.isolation_profile_sha256 != self.manager.isolation_sha256()?
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(self.manager.profile.worker.sha256)
        {
            return Err(NativeProcessToolError::AttemptMismatch);
        }
        if self
            .evidence
            .root()
            .canonicalize()
            .map_err(WindowsProcessError::Io)?
            != self
                .manager
                .profile
                .evidence_root
                .canonicalize()
                .map_err(WindowsProcessError::Io)?
        {
            return Err(NativeProcessToolError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }
    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        output: Value,
    ) -> ToolResult<ActionObservation> {
        self.catalog.validate_output(&self.attempt, &output)?;
        let retained = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: "Native Windows process observation retained".into(),
            output,
            evidence_sha256: Some(retained.sha256),
        })
    }
    fn operation(
        &mut self,
        proposal: &ActionProposal,
        recovering: bool,
    ) -> ToolResult<ActionObservation> {
        self.validate(proposal)?;
        let result = (|| -> ToolResult<(ActionStatus, Value)> {
            let foreground = proposal.action_kind == JOB && proposal.input["action"] == "run"
                && proposal.input["wait"] != "background";
            if proposal.action_kind == RUN || foreground {
                let mut input = proposal.input.clone();
                if foreground {
                    let object = input.as_object_mut().expect("validated process object");
                    object.remove("action");
                    if let Some(timeout) = object.remove("wait") { object.insert("timeout_ms".into(), timeout); }
                }
                let process = decode_process(
                    input,
                    self.manager.profile.maximum_timeout_ms,
                    false,
                )?;
                let mut observed = if recovering {
                    self.manager.observe_with_execution_overlay(
                        self.action_attempt_id,
                        self.execution_workspace_root.as_deref(),
                        self.draft_overlay_sha256,
                    )?
                } else {
                    self.manager.start_with_execution_overlay(
                        self.action_attempt_id,
                        self.prepared_at_ms,
                        process,
                        self.execution_workspace_root.clone(),
                        self.draft_overlay_sha256,
                    )?
                };
                while observed.output.is_none() && observed.state != "interrupted" {
                    observed = self
                        .manager
                        .wait(self.action_attempt_id, 1000, self.cancelled)?;
                }
                let output=observed.output.clone().unwrap_or_else(||json!({"host":"windows","error":"Supervisor ended without a terminal receipt; command effects were not replayed.","recoverable":true,"execution_state":"unknown"}));
                let status = if output["termination"] == "completed" && output["exit_code"] == 0 {
                    ActionStatus::Passed
                } else {
                    ActionStatus::Failed
                };
                return Ok((status, output));
            }
            if self.execution_workspace_root.is_some() || self.draft_overlay_sha256.is_some() {
                return Err(NativeProcessToolError::AttemptMismatch);
            }
            let output = self.job(proposal, recovering)?;
            Ok((
                if output["results"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|v| v["status"] == "failed"))
                {
                    ActionStatus::Failed
                } else {
                    ActionStatus::Passed
                },
                output,
            ))
        })();
        match result {
            Ok((status,value))=>self.observation(proposal,status,value),
            Err(NativeProcessToolError::Process(error))=>self.observation(proposal,ActionStatus::Failed,json!({"host":"windows","error_code":"native_process","message":error.to_string(),"recoverable":true,"execution_state":"not_replayed"})),
            Err(error)=>Err(error),
        }
    }
    fn job(&mut self, proposal: &ActionProposal, recovering: bool) -> ToolResult<Value> {
        let mut normalized = proposal.input.clone();
        match normalized["action"].as_str() {
            Some("run") => {
                let mut process = normalized.clone();
                let object = process.as_object_mut().expect("validated process object");
                for key in ["action","wait","name","wait_ms","job_timeout_ms"] { object.remove(key); }
                if let Some(timeout) = normalized.get("job_timeout_ms") { process["timeout_ms"] = timeout.clone(); }
                normalized = json!({"action":"start","process":process,"name":normalized.get("name"),
                    "wait_ms":normalized.get("wait_ms").cloned().unwrap_or(json!(1000))});
            }
            Some("status") => {
                normalized["action"] = json!("use");
                if let Some(id) = normalized.get("job_id").cloned() {
                    normalized["target"] = id;
                } else if normalized["list"] != true {
                    let names = Names::open(&self.manager.root)?;
                    let mut active = Vec::new();
                    for (job_id, id, _) in names.list()? {
                        let observed = self.manager.observe(id)?;
                        if observed.state == "running" && !observed.cancel_requested { active.push(job_id); }
                    }
                    match active.as_slice() {
                        [id] => normalized["target"] = json!(id),
                        [] => normalized["selection"] = json!("no_active"),
                        _ => {
                            normalized["selection"] = json!("choose_job");
                            normalized["available_job_ids"] = json!(active);
                        }
                    }
                }
            }
            Some("cancel") if normalized.get("job_ids").is_some() => {
                normalized["cancel"] = normalized["job_ids"].clone();
            }
            _ => {}
        }
        let input = &normalized;
        let action = match proposal.action_kind.as_str() {
            START => "start",
            STATUS => "use",
            CANCEL_TOOL => "cancel",
            _ => input["action"].as_str().unwrap_or(""),
        };
        let names = Names::open(&self.manager.root)?;
        let wait = input["wait_ms"].as_u64().unwrap_or(1000);
        let mut results = Vec::new();
        match action {
            "start" => {
                let process = decode_process(
                    input["process"].clone(),
                    self.manager.profile.maximum_timeout_ms,
                    true,
                )?;
                let job_id = proposal.action_id.to_string();
                names.reserve(&job_id, self.action_attempt_id, input["name"].as_str())?;
                let mut observation = if recovering {
                    self.manager.observe(self.action_attempt_id)?
                } else {
                    self.manager
                        .start(self.action_attempt_id, self.prepared_at_ms, process)?
                };
                if observation.output.is_none() && observation.state != "interrupted" {
                    observation =
                        self.manager
                            .wait(self.action_attempt_id, wait, self.cancelled)?;
                }
                results.push(json!({"status":if observation.state=="interrupted" || observation.output.as_ref().is_some_and(|v|v.get("error").is_some()) {"failed"}else{"started"},"receipt":receipt(&observation,&job_id)}));
            }
            "use" => {
                if let Some(target) = input
                    .get("target")
                    .or_else(|| input.get("job_id"))
                    .and_then(Value::as_str)
                {
                    let (job_id, id) = names.resolve(target)?;
                    let observation = self.manager.wait(id, wait, self.cancelled)?;
                    results.push(json!({"target":target,"status":"observed","receipt":receipt(&observation,&job_id)}));
                }
            }
            "cancel" => {
                let targets = if proposal.action_kind == CANCEL_TOOL {
                    vec![input["job_id"].as_str().unwrap_or("")]
                } else {
                    input["cancel"]
                        .as_array()
                        .map(|v| v.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default()
                };
                for target in targets {
                    let result = (|| -> ToolResult<Value> {
                        let (job_id, id) = names.resolve(target)?;
                        let observation = self.manager.cancel(id)?;
                        Ok(
                            json!({"target":target,"status":if observation.output.is_some(){"already_exited"}else{"cancel_requested"},"receipt":receipt(&observation,&job_id)}),
                        )
                    })();
                    results.push(result.unwrap_or_else(
                        |e| json!({"target":target,"status":"failed","message":e.to_string()}),
                    ));
                }
            }
            _ => return Err(WindowsProcessError::Invalid("Unknown worker action".into()).into()),
        }
        let workers = names
            .list()?
            .into_iter()
            .map(|(job_id, id, name)| match self.manager.observe(id) {
                Ok(v) => {
                    json!({"id":job_id,"name":name,"state":v.state,"receipt":receipt(&v,&job_id)})
                }
                Err(e) => {
                    json!({"id":job_id,"name":name,"state":"unavailable","message":e.to_string()})
                }
            })
            .collect::<Vec<_>>();
        let mut output = json!({"results":results,"workers":workers});
        for field in ["selection","available_job_ids"] {
            if let Some(value) = input.get(field) { output[field] = value.clone(); }
        }
        Ok(output)
    }
}
impl ToolExecutor for NativeProcessToolExecutor<'_> {
    type Error = NativeProcessToolError;
    fn execute(&mut self, proposal: &ActionProposal) -> ToolResult<ActionObservation> {
        let result = self.operation(proposal, false);
        crate::recover_tool_argument_result(self.evidence, proposal, result)
    }
}
impl ActionReconciler for NativeProcessToolExecutor<'_> {
    type Error = NativeProcessToolError;
    fn reconcile(&mut self, proposal: &ActionProposal) -> ToolResult<ActionObservation> {
        self.operation(proposal, true)
    }
}

fn decode_process(
    mut value: Value,
    maximum: u64,
    background: bool,
) -> ToolResult<WindowsProcessRequest> {
    if value.get("timeout_ms").is_none()
        && let Some(object) = value.as_object_mut()
    {
        object.insert(
            "timeout_ms".into(),
            json!((if background { JOB_TIMEOUT } else { 60_000 }).min(maximum)),
        );
    }
    let request: WindowsProcessRequest = crate::decode_tool_arguments(value)?;
    request
        .validate(maximum)
        .map_err(WindowsProcessError::Invalid)?;
    Ok(request)
}
fn receipt(v: &WindowsProcessObservation, job_id: &str) -> Value {
    json!({"job_id":job_id,"action_attempt_id":v.action_attempt_id,"host":"windows","state":v.state,"request_sha256":v.request_sha256,
        "configuration_sha256":v.configuration_sha256,"cancel_requested":v.cancel_requested,
        "result":v.output.as_ref().map(|output|json!({"outcome":{"kind":v.state,"value":{"exit_code":output["exit_code"],"output":output}}})),
        "live_progress":v.live_progress})
}

struct Names(Connection);
impl Names {
    fn open(root: &Root) -> ToolResult<Self> {
        let path = root.path().join("worker-names.sqlite");
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(WindowsProcessError::IdentityMismatch.into());
        }
        let db = Connection::open(&path)?;
        private_fs::restrict(&path).map_err(WindowsProcessError::Io)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS workers(id TEXT PRIMARY KEY,attempt TEXT NOT NULL,name TEXT UNIQUE);")?;
        Ok(Self(db))
    }
    fn reserve(&self, id: &str, attempt: ActionAttemptId, name: Option<&str>) -> ToolResult<()> {
        if name.is_some_and(|s| {
            s.is_empty()
                || s.len() > 64
                || !s.as_bytes()[0].is_ascii_alphabetic()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        }) {
            return Err(WindowsProcessError::Invalid("Invalid worker name".into()).into());
        }
        let prior: Option<(String, Option<String>)> = self
            .0
            .query_row("SELECT attempt,name FROM workers WHERE id=?", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((prior_attempt, prior)) = prior {
            return if prior.as_deref() == name && prior_attempt == attempt.to_string() {
                Ok(())
            } else {
                Err(WindowsProcessError::IdentityMismatch.into())
            };
        }
        match self.0.execute("INSERT INTO workers VALUES(?,?,?)",params![id,attempt.to_string(),name]) {
            Ok(_)=>Ok(()),
            Err(rusqlite::Error::SqliteFailure(e,_)) if e.code==rusqlite::ErrorCode::ConstraintViolation =>Err(WindowsProcessError::Invalid("Worker name is already used. Observe it with action=use,target=NAME; choose a new name for new work. No command was started.".into()).into()),
            Err(e)=>Err(e.into()),
        }
    }
    fn resolve(&self, target: &str) -> ToolResult<(String, ActionAttemptId)> {
        let record: Option<(String, String)> = self
            .0
            .query_row(
                "SELECT id,attempt FROM workers WHERE id=?1 OR name=?1",
                [target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (id,attempt)=record.ok_or_else(||WindowsProcessError::Invalid("Unknown worker name or ID. Use action=use without target to list current workers. No command was started.".into()))?;
        Ok((id, serde_json::from_value(json!(attempt))?))
    }
    fn list(&self) -> ToolResult<Vec<(String, ActionAttemptId, Option<String>)>> {
        let mut statement = self
            .0
            .prepare("SELECT id,attempt,name FROM workers ORDER BY rowid")?;
        let records = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        records
            .into_iter()
            .map(|(id, attempt, name)| Ok((id, serde_json::from_value(json!(attempt))?, name)))
            .collect()
    }
}

/// Read native public job IDs from this exact manager without consulting process
/// settings or creating a names database as a side effect of observation.
pub fn named_jobs(manager: &WindowsProcessManager) -> ToolResult<Vec<(String, Option<String>)>> {
    let Some(names) = existing_names(manager)? else {
        return Ok(Vec::new());
    };
    Ok(names
        .list()?
        .into_iter()
        .map(|(id, _, name)| (id, name))
        .collect())
}
pub fn observe_job(manager: &WindowsProcessManager, target: &str) -> ToolResult<Value> {
    observe_job_inner(manager,target,false)
}
/// Recovery-only observation uses the same name mapping/receipt projection and
/// binds a running supervisor's one-shot launch claim before reporting adoption.
pub fn observe_job_for_recovery(manager: &WindowsProcessManager, target: &str) -> ToolResult<Value> {
    observe_job_inner(manager,target,true)
}
fn observe_job_inner(manager: &WindowsProcessManager, target: &str, recovery:bool) -> ToolResult<Value> {
    let names = existing_names(manager)?.ok_or(NativeProcessToolError::UnknownJob)?;
    let record: Option<(String, String)> = names
        .0
        .query_row(
            "SELECT id,attempt FROM workers WHERE id=?1 OR name=?1",
            [target],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (job_id, attempt) = record.ok_or(NativeProcessToolError::UnknownJob)?;
    let attempt = serde_json::from_value(json!(attempt))?;
    let observed=manager.observe(attempt)?;
    let observed=if recovery && matches!(observed.state.as_str(),"running"|"cancellation_requested") {
        manager.verify_running_claim(attempt)?
    } else {observed};
    Ok(receipt(&observed, &job_id))
}
fn existing_names(manager: &WindowsProcessManager) -> ToolResult<Option<Names>> {
    let _guard = match manager.root.open_read("worker-names.sqlite") {
        Ok((guard, _)) => guard,
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(WindowsProcessError::Path(error).into()),
    };
    let db = Connection::open_with_flags(
        manager.root.path().join("worker-names.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(Some(Names(db)))
}
