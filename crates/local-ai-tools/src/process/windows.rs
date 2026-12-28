//! The desktop owns Windows permissions and supervises each native action.
//! The Rust action ledger supplies the exact attempt identity for recovery.
use local_ai_core::ActionAttemptId;
use local_ai_store::EvidenceStore;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{ProcessStreamOutput, ProcessToolExecutorError};

pub(super) fn enabled() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("LOCAL_AI_DESKTOP_WINDOWS_BRIDGE").is_some()
}

pub(super) fn selected(input: &Value) -> bool {
    input.get("host").and_then(Value::as_str) == Some("windows")
}

pub(super) fn validate(input: &Value) -> Result<(), String> {
    if !enabled() { return Err("Windows desktop bridge is unavailable".into()); }
    if !matches!(input["shell"].as_str(), Some("powershell" | "cmd"))
        || input["command"].as_str().is_none_or(|s| s.is_empty() || s.encode_utf16().count() > 1_048_576 || s.contains('\0'))
        || input["working_directory"] != "."
        || ["program", "arguments", "environment"].iter().any(|key| input.get(key).is_some())
        || !input["timeout_ms"].as_u64().is_some_and(|n| (1..=local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS).contains(&n))
    { return Err("Windows requires host=windows, shell=powershell or cmd, command (1..1048576 UTF-16 code units, no NUL), working_directory=\".\" and a positive supported timeout. Omit program, arguments and environment.".into()); }
    Ok(())
}

fn paths(id: &str) -> io::Result<(PathBuf, String)> {
    let id = uuid::Uuid::parse_str(id).map_err(io::Error::other)?.simple().to_string();
    let session = std::env::var_os("LOCAL_AI_DESKTOP_WINDOWS_SESSION")
        .map(PathBuf::from).ok_or_else(||io::Error::other("Windows desktop bridge is unavailable"))?;
    Ok((session.join("windows").join(&id), format!("local-ai-windows-{id}")))
}

pub(super) fn dispatch(id: ActionAttemptId, prepared_ms: i64, input: &Value) -> io::Result<()> {
    validate(input).map_err(io::Error::other)?;
    let (attempt, unit) = paths(&id.to_string())?;
    let session = attempt.parent().unwrap().parent().unwrap();
    fs::create_dir_all(attempt.parent().unwrap())?;
    fs::create_dir(&attempt)?;
    let mut request = File::create_new(attempt.join("request.json"))?;
    serde_json::to_writer(&mut request, &json!({"shell":input["shell"],"command":input["command"],
        "timeout_ms":input["timeout_ms"],"prepared_ms":prepared_ms}))?;
    request.flush()?; request.sync_all()?; File::open(&attempt)?.sync_all()?;
    File::open(attempt.parent().unwrap())?.sync_all()?;
    let env = |key| std::env::var_os(key).ok_or_else(||io::Error::other(format!("Missing {key}")));
    let launched=Command::new("/usr/bin/systemd-run")
        .args(["--user","--quiet","--collect","--property=UMask=0077","--unit"]).arg(unit)
        .arg(format!("--property=RuntimeMaxSec={}ms",input["timeout_ms"].as_u64().unwrap()+20_000))
        .args(["/usr/bin/python3","-B"]).arg(env("LOCAL_AI_DESKTOP_WINDOWS_BRIDGE")?)
        .arg(session).arg(env("LOCAL_AI_DESKTOP_WINDOWS_WORKER")?)
        .arg(env("LOCAL_AI_DESKTOP_WINDOWS_WORKER_SHA256")?).arg(&attempt).output()?;
    if !launched.status.success() { return Err(io::Error::other("Windows worker dispatch failed; retained attempt will not be replayed")); }
    Ok(())
}

/// Observe a retained Windows worker without relaunching it or relying on a PID.
pub(super) fn job_observation(id: &str) -> Option<Result<Value, String>> {
    let (attempt, unit)=match paths(id) { Ok(p)=>p,Err(_)=>return None };
    if !attempt.is_dir() { return None; }
    Some((|| {
        let request: Value=serde_json::from_slice(&fs::read(attempt.join("request.json")).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        let result_path=attempt.join("result.json");
        if result_path.is_file() {
            let mut output: Value=serde_json::from_slice(&fs::read(result_path).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
            // Worker previews consume stdout/stderr text directly. Keep byte counts
            // alongside it; the exact native stream records remain in result.json.
            if output.get("error").is_none() {
                for stream in ["stdout", "stderr"] {
                    output[format!("{stream}_bytes")] = output[stream]["total"].clone();
                    output[stream] = output[stream]["text"].clone();
                }
            }
            let state=if output.get("error").is_some(){"failed"}else{match output["termination"].as_str(){Some("cancelled")=>"cancelled",Some("timed_out")=>"timed_out",_=>"completed"}};
            return Ok(json!({"job_id":id,"host":"windows","state":state,"unit_name":unit,
                "result":{"finished_at_ms":request["prepared_ms"].as_i64().unwrap_or(0)+output["elapsed_ms"].as_i64().unwrap_or(0),
                    "outcome":{"kind":state,"value":{"exit_code":output["exit_code"],"output":output}}}}));
        }
        let active=Command::new("/usr/bin/systemctl").args(["--user","is-active","--quiet",&unit])
            .stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e|e.to_string())?.success();
        // The unit may have settled between reading the result and checking its state.
        if !active && attempt.join("result.json").is_file() { return job_observation(id).unwrap(); }
        let progress=fs::read(attempt.join("progress.json")).ok().and_then(|b|serde_json::from_slice::<Value>(&b).ok());
        Ok(json!({"job_id":id,"host":"windows","unit_name":unit,"result":null,
            "state":if active {if attempt.join("cancel").exists(){"cancellation_requested"}else{"running"}}else{"unknown"},
            "observation_error":if active{Value::Null}else{json!("Worker inactive without a retained result; command was not replayed")},
            "live_progress":progress.map(|p|json!({"stdout":p["stdout"]["text"],"stderr":p["stderr"]["text"],
                "stdout_bytes":p["stdout"]["total"],"stderr_bytes":p["stderr"]["total"]}))}))
    })())
}

pub(super) fn cancel_job(id: &str) -> Result<(), String> {
    let (attempt,_)=paths(id).map_err(|e|e.to_string())?;
    if !attempt.join("request.json").is_file() {return Err("unknown Windows worker".into());}
    let file=File::create(attempt.join("cancel")).map_err(|e|e.to_string())?;
    file.sync_all().map_err(|e|e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_scripts_accept_long_multiline_text_without_losing_native_guards() {
        if !enabled() { return; }
        let valid=json!({"host":"windows","shell":"powershell","command":"# comment\n".repeat(2000),
            "working_directory":".","timeout_ms":3_000_000_000u64});
        assert!(validate(&valid).is_ok());
        let mut cmd=valid.clone();cmd["shell"]=json!("cmd");assert!(validate(&cmd).is_ok());
        for (key,value) in [("command",json!("bad\0text")),("command",json!("x".repeat(1_048_577))),
            ("timeout_ms",Value::Null),("timeout_ms",json!(0)),("shell",json!("bash")),
            ("working_directory",json!("C:\\")),("program",json!("powershell")),("environment",json!({}))] {
            let mut bad=valid.clone();bad[key]=value;assert!(validate(&bad).is_err(),"{key}");
        }
    }
}

#[derive(Deserialize)]
struct WindowsStream {
    text: String,
    total: u64,
}

fn evidence_stream(
    evidence: &EvidenceStore,
    value: &Value,
) -> Result<ProcessStreamOutput, ProcessToolExecutorError> {
    let stream: WindowsStream = serde_json::from_value(value.clone())?;
    let data = stream.text.as_bytes();
    let receipt = evidence.put_bytes(data)?;
    Ok(ProcessStreamOutput {
        total_bytes: stream.total,
        retained_bytes: data.len() as u64,
        // Native bytes are counted before the worker decodes their codepage.
        truncated: stream.total > 8192,
        head_text: stream.text,
        tail_text: String::new(),
        retained_sha256: receipt.sha256,
        retained_evidence_sha256: receipt.sha256,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_or_reconcile(
    evidence: &EvidenceStore,
    id: ActionAttemptId,
    prepared_ms: i64,
    input: &Value,
    execute: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Value, ProcessToolExecutorError> {
    let timeout_ms=input["timeout_ms"].as_u64()
        .filter(|value|(1..=local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS).contains(value))
        .ok_or_else(||io::Error::other("Invalid Windows execution timeout"))?;
    let (attempt, unit) = paths(&id.to_string())?;
    let receipt = attempt.join("result.json");
    if execute { dispatch(id, prepared_ms, input)?; }

    let maximum = timeout_ms + 15_000;
    let deadline = Instant::now() + Duration::from_millis(maximum);
    let mut cancel_recorded = false;
    loop {
        match fs::read(&receipt) {
            Ok(bytes) => {
                let mut value: Value = serde_json::from_slice(&bytes)?;
                if value.get("error").is_none() {
                    for stream in ["stdout", "stderr"] {
                        value[stream] = serde_json::to_value(evidence_stream(evidence, &value[stream])?)?;
                    }
                }
                return Ok(value);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        if cancelled() && !cancel_recorded && attempt.is_dir() {
            File::create(attempt.join("cancel"))?;
            cancel_recorded = true;
        }
        if !execute {
            let active = Command::new("/usr/bin/systemctl")
                .args(["--user", "is-active", "--quiet", &unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?.success();
            if !active {
                // Handle a receipt written while the unit was exiting.
                if receipt.is_file() {
                    continue;
                }
                return Ok(json!({"error":
                    "No retained Windows result. The command was not automatically replayed."}));
            }
        }
        if Instant::now() >= deadline {
            return Err(ProcessToolExecutorError::DurableObservationIncomplete);
        }
        std::thread::sleep(Duration::from_millis(35));
    }
}
