//! A shared request interface over the existing restart-adoptable supervisors.
//! Names are workspace/configuration scoped. Supervisor IDs and command journals
//! remain authoritative; no process is inferred from a name or a PID alone.
use super::{
    DurableProcessStartRequest,
    DurableTerminalCommandKind, DurableTerminalReceipt,
    DurableTerminalStartRequest, DurableTerminalState, LinuxDurableProcessManager,
    LinuxDurableTerminalManager, ProcessRunRequest,
};
use local_ai_core::{ActionAttemptId, ActionId, EventId, JobId, TerminalSessionId};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
};

pub(crate) use crate::process::unified_common::{Failure,Request,Names,wait,failed,summary};
pub use crate::process::names::{TERMINAL, JOB};
const DEFAULT_WAIT_MS: u64 = 1000;

fn default_job_timeout(maximum: u64) -> u64 {
    maximum.min(30 * 60 * 1000)
}

pub use crate::process::names::{is_tool, starts};

pub(super) fn registration(
    base: crate::ToolRegistration,
    terminal: bool,
) -> crate::ToolRegistration {
    let mut base = crate::process::unified_common::registration(base, terminal);
    if !terminal {
        let process = &mut base.input_schema["$defs"]["ProcessRunRequest"];
        let timeout = &mut process["properties"]["timeout_ms"];
        let maximum = timeout["maximum"]
            .as_u64()
            .expect("registered job timeout maximum");
        timeout["default"] = json!(default_job_timeout(maximum));
        process["required"]
            .as_array_mut()
            .expect("required process fields")
            .retain(|field| field != "timeout_ms");
        if super::windows::enabled() {
            process["properties"]["host"] = json!({"type":"string","enum":["wsl"]});
            let mut windows = json!({"type":"object","required":["host","shell","command","working_directory"],
                "additionalProperties":false,"properties":{
                    "command":{"type":"string","minLength":1,"maxLength":1048576},
                    "working_directory":{"const":"."},
                    "timeout_ms":{"type":"integer","minimum":1,"maximum":local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS,"default":1800000}}});
            super::tools::bind_windows_command(&mut windows);
            windows["properties"]["host"]["enum"] = json!(["windows"]);
            windows["properties"]["timeout_ms"]["description"] = json!(
                "Background program lifetime, default 1800000ms (30 minutes). Set a longer duration explicitly for training or monitoring lasting hours or days. wait_ms only controls observation."
            );
            base.input_schema["properties"]["process"] =
                json!({"anyOf":[{"$ref":"#/$defs/ProcessRunRequest"},windows]});
            base.descriptor.summary = base.descriptor.summary.replace(
                "Only job-process networking is offline",
                "WSL job-process networking is offline",
            );
            base.descriptor.summary.push_str(" In process, omit host for WSL or use host=windows, shell=powershell or cmd, command and working_directory=\".\". Windows supports multiline/long scripts and the owner's Limited/Full access mode. Windows job lifetime defaults to 30 minutes; specify timeout_ms for hours/days. use/cancel route by retained worker identity; no host field is needed on those actions. Windows working_directory=\".\" is the private Windows chat folder, distinct from the WSL file workspace; use an explicit Windows or WSL-share path in commands when transferring files. Windows jobs survive controller/connector restarts, not a PC reboot or WSL shutdown.");
        }
    }
    base
}
fn job_request(input: &Value, maximum: u64) -> Result<(Request, bool), String> {
    if input["action"] == "start" && input["process"].is_object() && input["process"].get("timeout_ms").is_none() {
        let mut args = input.clone();
        args["process"]["timeout_ms"] = json!(if super::windows::selected(&args["process"]) {1800000} else {default_job_timeout(maximum)});
        return Ok((request(&args, false)?, true));
    }
    Ok((request(input, false)?, false))
}

fn linux_request(mut input: Value) -> Result<ProcessRunRequest, String> {
    if let Some(fields)=input.as_object_mut() {
        if fields.get("host").is_some_and(|v|v != "wsl") { return Err("This worker requires host=wsl".into()); }
        fields.remove("host");
    }
    serde_json::from_value(input).map_err(|e|e.to_string())
}

fn request(input:&Value,terminal:bool)->Result<Request,String> {
    crate::process::unified_common::request(input,terminal,|process,terminal| {
        if !super::windows::selected(process) { linux_request(process.clone())?; }
        else if terminal { return Err("terminal.session is WSL-only; use process.job for Windows".into()); }
        Ok(())
    })
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[test]
    fn first_call_job_timeout_obeys_profile_and_preserves_overrides() {
        let mut start = json!({"action":"start","process":{"command":"python3 app.py","working_directory":"."}});
        for (maximum, expected) in [(7200000, 1800000), (60000, 60000)] {
            let (request, defaulted) = job_request(&start, maximum).unwrap();
            assert!(defaulted);
            assert_eq!(request.process.unwrap()["timeout_ms"], expected);
            assert_eq!(request.wait_ms, None);
        }
        assert!(request(&start, true).is_err());
        start["process"]["timeout_ms"] = json!(4321);
        let (explicit, defaulted) = job_request(&start, 60000).unwrap();
        assert!(!defaulted);
        assert_eq!(explicit.process.unwrap()["timeout_ms"], 4321);
        start["process"]["timeout_ms"] = Value::Null;
        assert!(job_request(&start, 60000).is_err());
    }

    #[test]
    fn observation_wait_accepts_long_requests_and_returns_when_ready() {
        assert_eq!(DEFAULT_WAIT_MS, 1000);
        for terminal in [false, true] {
            for value in [json!(0),json!(3000),json!(30000),json!(u64::MAX)] {
                let parsed=request(&json!({"action":"use","target":"worker","wait_ms":value}),terminal).unwrap();
                assert_eq!(parsed.wait_ms, value.as_u64());
            }
            assert!(request(&json!({"action":"use","target":"worker"}),terminal).unwrap().wait_ms.is_none());
            for value in [json!(-1),json!(1.5),json!("3000"),json!(true)] {
                assert!(request(&json!({"action":"use","target":"worker","wait_ms":value}),terminal).is_err());
            }
        }
        assert_eq!(wait(u64::MAX,||Ok(7),|_|true).unwrap(),7);
        assert_eq!(wait(0,||Ok(9),|_|false).unwrap(),9);
    }

    #[test]
    fn invalid_terminal_requests_identify_the_conflicting_fields_without_starting() {
        for (value, expected) in [
            (json!({"action":"use","input":"echo hi","submit":true}), "requires target"),
            (json!({"action":"use","target":"sh","input":"echo hi","rows":1200,"submit":true}), "both rows and columns"),
            (json!({"action":"use","target":"sh","input":"echo hi","rows":24,"columns":80}), "separate calls"),
            (json!({"action":"use","target":"sh","submit":true}), "requires input"),
            (json!({"action":"use","name":"sh"}), "select an existing worker with target"),
        ] {
            let error = request(&value, true).err().expect("invalid request");
            assert!(error.contains(expected), "{error}");
            let failure = Failure::invalid_request(error).output();
            assert_eq!(failure["operation_started"], false);
            assert_eq!(failure["failure_stage"], "request_validation");
        }
        for value in [
            json!({"action":"use"}),
            json!({"action":"use","target":"sh"}),
            json!({"action":"use","target":"sh","input":"echo hi","submit":true,"wait_ms":1500}),
            json!({"action":"use","target":"sh","input":"","submit":true}),
            json!({"action":"use","target":"sh","rows":24,"columns":80}),
            json!({"action":"cancel","cancel":["sh","another"]}),
        ] {
            assert!(request(&value, true).is_ok(), "{value}");
        }
    }
}

fn job_output_bytes(manager: &LinuxDurableProcessManager, id: JobId) -> u64 {
    let directory = manager.profile().state_root.join(id.to_string());
    ["stdout.live.log", "stderr.live.log"].iter()
        .filter_map(|name| fs::metadata(directory.join(name)).ok())
        .fold(0u64, |bytes, meta| bytes.saturating_add(meta.len()))
}
impl crate::process::terminal_facade::TerminalReceipt for DurableTerminalReceipt {
    fn state(&self) -> DurableTerminalState {
        self.state
    }
    fn projection(&self) -> Option<&crate::process::DurableTerminalProjection> {
        self.projection.as_ref()
    }
    fn result(&self) -> Option<&crate::process::DurableTerminalResult> {
        self.result.as_ref()
    }
}
impl crate::process::terminal_facade::TerminalBackend for LinuxDurableTerminalManager {
    type Receipt = DurableTerminalReceipt;
    fn configuration_sha256(&self) -> local_ai_core::Sha256Digest {
        self.configuration_sha256()
    }
    fn names_root(&self) -> &Path {
        &self.profile().state_root
    }
    fn host_label(&self) -> &str {
        "wsl"
    }
    fn enter(&self) -> &str {
        "\n"
    }
    fn parse_process(&self, value: Value) -> Result<ProcessRunRequest, String> {
        linux_request(value)
    }
    fn validate_start(&self, start: &DurableTerminalStartRequest, at: i64) -> Result<(), String> {
        super::durable_terminal::validate_start_request(start, at, self.profile())
            .map_err(|e| e.to_string())
    }
    fn prepare(
        &self,
        start: &DurableTerminalStartRequest,
        at: i64,
    ) -> Result<Self::Receipt, String> {
        self.prepare(start, at).map_err(|e| e.to_string())
    }
    fn launch(&self, id: TerminalSessionId, at: i64) -> Result<Self::Receipt, String> {
        self.launch(id, at).map_err(|e| e.to_string())
    }
    fn reconcile(&self, id: TerminalSessionId, at: i64) -> Result<Self::Receipt, String> {
        self.reconcile(id, at).map_err(|e| e.to_string())
    }
    fn command(
        &self,
        id: TerminalSessionId,
        command: EventId,
        kind: DurableTerminalCommandKind,
        at: i64,
    ) -> Result<Self::Receipt, String> {
        self.command(id, command, kind, at)
            .map_err(|e| e.to_string())
    }
    fn reconcile_command(
        &self,
        id: TerminalSessionId,
        command: EventId,
        kind: &DurableTerminalCommandKind,
        prepared: i64,
        observed: i64,
    ) -> Result<(crate::process::DurableTerminalCommand, Self::Receipt), String> {
        self.reconcile_command(id, command, kind, prepared, observed)
            .map_err(|e| e.to_string())
    }
}
pub(super) fn terminal(
    manager: &LinuxDurableTerminalManager,
    input: &Value,
    action: ActionId,
    attempt: ActionAttemptId,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<Value, Failure> {
    crate::process::terminal_facade::terminal(
        manager, input, action, attempt, prepared, now, recovering,
    )
}
pub(super) fn job(
    manager: &LinuxDurableProcessManager,
    input: &Value,
    action: ActionId,
    attempt: ActionAttemptId,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<Value, Failure> {
    let no_launch = |message| Failure::before_launch(message, recovering, &input["action"]);
    let (r, timeout_defaulted) = job_request(input, manager.profile().process_profile.maximum_timeout_ms)
        .map_err(Failure::invalid_request)?;
    let names = Names::open(&manager.profile().state_root, manager.configuration_sha256()).map_err(no_launch)?;
    let observe = |id: JobId| -> Result<Value, String> {
        if names.host(&id.to_string())? == "windows" {
            return super::windows::job_observation(&id.to_string()).ok_or("Windows worker record missing; not replayed")?;
        }
        manager.reconcile(id, now).map_err(|e|e.to_string())
            .and_then(|r|serde_json::to_value(r).map_err(|e|e.to_string()))
    };
    let done = |v: &Value| !matches!(v["state"].as_str(),Some("prepared"|"running"|"cancellation_requested"|"unknown"));
    let bytes = |v: &Value| -> u64 {
        ["stdout_bytes", "stderr_bytes"].iter().filter_map(|key|v["live_progress"][key].as_u64()).sum()
    };
    let mut results=Vec::new();
    match r.action.as_str() {
        "start" => {
            let id=JobId::from_uuid(action.as_uuid());
            let process=r.process.expect("validated start");
            let windows=super::windows::selected(&process);
            let timeout_ms=process["timeout_ms"].as_u64().ok_or_else(||Failure::invalid_request("timeout_ms must be a positive integer".into()))?;
            let start=if windows {
                super::windows::validate(&process).map_err(Failure::invalid_request)?;
                None
            } else {
                let start=DurableProcessStartRequest {job_id:id,action_attempt_id:attempt,
                    process:linux_request(process.clone()).map_err(Failure::invalid_request)?,execution_workspace_root:None};
                super::durable::validate_start_request(&start,prepared,manager.profile()).map_err(|e|no_launch(e.to_string()))?;
                Some(start)
            };
            names.remember_host(&id.to_string(),r.name.as_deref(),if windows{"windows"}else{"wsl"}).map_err(no_launch)?;
            if recovering {
                let receipt=observe(id)?;
                if receipt["state"]=="prepared" {return Err("start was prepared but launch is not proven".into());}
                results.push(json!({"status":"recovered","timeout_ms":timeout_ms,"timeout_defaulted":timeout_defaulted,"receipt":receipt}));
            } else {
                if windows {
                    super::windows::dispatch(ActionAttemptId::from_uuid(action.as_uuid()),prepared,&process).map_err(|e|e.to_string())?;
                } else {
                    manager.prepare(&start.unwrap(),prepared).map_err(|e|e.to_string())?;
                    manager.launch(id,now).map_err(|e|e.to_string())?;
                }
                results.push(json!({"status":"started","timeout_ms":timeout_ms,"timeout_defaulted":timeout_defaulted,
                    "receipt":wait(r.wait_ms.unwrap_or(DEFAULT_WAIT_MS),||observe(id),|v|done(v)||bytes(v)>0||(!windows&&job_output_bytes(manager,id)>0))?}));
            }
        }
        "use" => {
            if let Some(target)=r.target.as_deref() {
                let id:JobId=names.resolve_id(target)?;
                let before=observe(id)?;
                let before_bytes=bytes(&before)+if names.host(&id.to_string())?=="wsl"{job_output_bytes(manager,id)}else{0};
                let receipt=if recovering||done(&before){before}else{
                    wait(r.wait_ms.unwrap_or(DEFAULT_WAIT_MS),||observe(id),|v|done(v)||bytes(v)+if v["host"]=="windows"{0}else{job_output_bytes(manager,id)}!=before_bytes)?
                };
                results.push(json!({"target":target,"status":"observed","receipt":receipt}));
            }
        }
        "cancel" => {
            for target in &r.cancel {
                let operation=(|| {
                    let id:JobId=names.resolve_id(target)?;
                    let before=observe(id)?;
                    if done(&before){return Ok(json!({"target":target,"status":"already_exited","receipt":before}));}
                    if names.host(&id.to_string())?=="windows" {
                        super::windows::cancel_job(&id.to_string())?;
                        Ok::<_,String>(json!({"target":target,"status":"cancel_requested","receipt":observe(id)?}))
                    } else {
                        let receipt=manager.cancel(id,now).map_err(|e|e.to_string())?;
                        Ok(json!({"target":target,"status":"cancel_requested","receipt":receipt}))
                    }
                })();
                results.push(operation.unwrap_or_else(|e|failed(target,&e)));
            }
        }
        _=>(),
    }
    let mut workers=Vec::new();
    for (id,name) in names.workers()? {
        if let Ok(parsed)=serde_json::from_value::<JobId>(json!(id)) {
            match observe(parsed) {
                Ok(receipt)=>workers.push(summary(&id,name.as_deref(),&receipt)),
                Err(e)=>workers.push(json!({"name":name,"id":id,"state":"unavailable","message":e})),
            }
        }
    }
    Ok(json!({"results":results,"workers":workers}))
}

/// Shared resource observer for Windows jobs, using the exact retained session journal.
/// None means this ID is not a Windows worker in the current session.
pub fn windows_job_observation(id: &str) -> Option<Result<Value,String>> {
    super::windows::job_observation(id)
}

/// A fact-only alias inventory for the existing request-bound status observer.
pub fn names(
    root: &Path,
    configuration: local_ai_core::Sha256Digest,
) -> Result<Vec<(String, Option<String>)>, String> {
    Names::open(root, configuration)?.workers()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_survive_restart_and_configuration_namespaces_do_not_overlap() {
        let d = tempfile::tempdir().unwrap();
        let hash = local_ai_core::Sha256Digest::hash(b"workspace-one");
        Names::open(d.path(), hash)
            .unwrap()
            .remember("id1", Some("build"))
            .unwrap();
        let n = Names::open(d.path(), hash).unwrap();
        assert_eq!(n.resolve("build").unwrap(), "id1");
        assert!(n.remember("id2", Some("build")).is_err());
        assert!(n.remember("id1", Some("other")).is_err());
        n.remember("id1", Some("build")).unwrap();
        n.remember_host("id3", Some("windows-build"), "windows").unwrap();
        let reopened = Names::open(d.path(), hash).unwrap();
        assert_eq!(reopened.host(&reopened.resolve("windows-build").unwrap()).unwrap(), "windows");
        assert_eq!(reopened.host("id1").unwrap(), "wsl");
        assert!(reopened.remember_host("id1", Some("build"), "windows").is_err());
        assert_eq!(
            Names::open(
                d.path(),
                local_ai_core::Sha256Digest::hash(b"workspace-two")
            )
            .unwrap()
            .workers()
            .unwrap()
            .len(),
            0
        );
    }
    #[test]
    fn operations_do_not_mix_and_job_input_is_never_terminal_input() {
        for input in [
            json!({"action":"start"}),
            json!({"action":"use","input":"x"}),
            json!({"action":"use","target":"x","rows":24}),
            json!({"action":"cancel","cancel":["one"],"input":"x"}),
        ] {
            assert!(request(&input, true).is_err());
        }
        assert!(request(&json!({"action":"use","target":"x","input":""}), true).is_ok());
        assert!(request(&json!({"action":"use","target":"x","input":"hello"}), false).is_err());
        assert!(request(&json!({"action":"cancel","cancel":["one","two"]}), false).is_ok());
    }
}
