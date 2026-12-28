//! Evidence-only external-handle observations before a native worker rebind.
//! No model call, command start/cancel, input replay, or invented terminal result.
use crate::{execution_context::DesktopExecutionContext,platform::{CumulativePlatform,CumulativeDirectoryToolRuntimeProfile}};
use local_ai_memory::{WorkerCheckpoint,ExternalHandleOutcome,ExternalHandleReconciliation};
use serde_json::{json,Value};
use std::io;
fn error(handle:&str,detail:impl std::fmt::Display)->io::Error {
    io::Error::other(format!("Retained handle {} cannot be reconciled: {detail}. Nothing was replayed; the task and handle remain saved",handle.chars().take(96).collect::<String>()))
}
#[cfg(windows)]
fn job_outcome(handle:&str,id:&str,receipt:&Value)->io::Result<ExternalHandleOutcome> {
    if receipt["job_id"]!=id || receipt["host"]!="windows" {return Err(error(handle,"native job identity differs"));}
    match receipt["state"].as_str() {
        Some("running"|"cancellation_requested")=>Ok(ExternalHandleOutcome::Adopted),
        Some("finished"|"failed"|"cancelled"|"timed_out") if receipt.get("result").is_some_and(|v|!v.is_null())=>Ok(ExternalHandleOutcome::Stopped),
        _=>Err(error(handle,format!("state {} has no verified terminal result",receipt["state"]))),
    }
}
#[cfg(windows)]
fn rejected_job_receipt(platform: &CumulativePlatform, checkpoint: &WorkerCheckpoint, id: &str) -> Option<Value> {
    use local_ai_controller::{ActionObservation, ActionStatus};
    use local_ai_memory::ActionAttemptState;
    let attempt_id = serde_json::from_value(json!(id)).ok()?;
    let attempt = platform.memory().action_attempt(attempt_id).ok()?;
    let head = platform.memory().action_attempt_head(attempt_id).ok()?;
    if attempt.task_id != checkpoint.task_id || attempt.tool_name != "process.job"
        || head.state != ActionAttemptState::Failed
    {
        return None;
    }
    let digest = head.result_sha256?;
    let retained = platform.evidence().verify(digest).ok()?;
    let bytes = platform.evidence().read_verified(digest, retained.bytes, 64 * 1024).ok()?;
    let observation: ActionObservation = serde_json::from_slice(&bytes).ok()?;
    let output = &observation.output;
    if observation.action_id != attempt.controller_action_id || observation.status != ActionStatus::Failed
        || output["host"] != "windows" || output["error_code"] != "native_process"
        || output["execution_state"] != "not_replayed"
        || !output["message"].as_str().is_some_and(|message|
            message.contains("Worker name is already used.") && message.ends_with("No command was started."))
    {
        return None;
    }
    Some(json!({"job_id":id,"host":"windows","state":"absent",
        "reason":"duplicate worker name rejected before start","source_observation_sha256":digest}))
}
#[cfg(windows)]
fn terminal_outcome(handle:&str,receipt:&local_ai_tools::process::native_windows::WindowsDurableTerminalReceipt)->io::Result<ExternalHandleOutcome> {
    use local_ai_tools::DurableTerminalState;
    if receipt.supervisor.interrupted {return Err(error(handle,"terminal broker is absent without a terminal result"));}
    match receipt.state {
        DurableTerminalState::Running if receipt.supervisor.launch_requested && receipt.supervisor.launch_claimed && receipt.supervisor.running=>Ok(ExternalHandleOutcome::Adopted),
        DurableTerminalState::Completed|DurableTerminalState::Cancelled|DurableTerminalState::TimedOut|DurableTerminalState::Failed
            if receipt.result.is_some()&&!receipt.supervisor.running=>Ok(ExternalHandleOutcome::Stopped),
        _=>Err(error(handle,format!("terminal state {:?} is not a verified terminal outcome",receipt.state))),
    }
}
pub(super) fn observe(platform:&CumulativePlatform,context:&DesktopExecutionContext,profiles:&CumulativeDirectoryToolRuntimeProfile,
    checkpoint:&WorkerCheckpoint,at:i64)->io::Result<Vec<ExternalHandleReconciliation>> {
    if checkpoint.task_id!=context.session().task_id||profiles.workbench_id!=context.session().workbench_id {
        return Err(error("checkpoint","selected runtime belongs to another task/workbench"));
    }
    #[cfg(windows)] {
        observe_windows(platform,context,&profiles.process_durable,&profiles.terminal_durable,checkpoint,at)
    }
    #[cfg(not(windows))] {
        let _=(platform,context,profiles,at);
        Err(error("checkpoint","automatic native handle observation for this host is unavailable; supply exact reconciliation evidence"))
    }
}
#[cfg(windows)]
pub(crate) fn observe_windows(platform:&CumulativePlatform,context:&DesktopExecutionContext,
    process:&local_ai_tools::process::native_windows::WindowsProcessProfile,
    terminal:&local_ai_tools::process::native_windows::WindowsTerminalSupervisorProfile,
    checkpoint:&WorkerCheckpoint,at:i64)->io::Result<Vec<ExternalHandleReconciliation>> {
    use local_ai_tools::process::native_windows::{WindowsProcessManager,WindowsDurableTerminalManager,tools};
    if process.chat_id!=context.conversation_id()||process.workspace_root.as_deref()!=Some(context.target().root())
        ||process.state_root!=context.paths().root().join("durable-processes")
        ||terminal.chat_id!=context.conversation_id()||terminal.workspace_root!=context.target().root()
        ||terminal.state_root!=context.paths().root().join("durable-terminals")||checkpoint.task_id!=context.session().task_id {
        return Err(error("checkpoint","native manager scope differs from the selected chat/project"));
    }
    let mut reports=Vec::new();
    for handle in &checkpoint.open_external_handles {
        let (outcome,receipt)=if let Some(id)=handle.strip_prefix("job:") {
            let parsed:local_ai_core::JobId=serde_json::from_value(json!(id)).map_err(|e|error(handle,e))?;
            if !parsed.is_v7(){return Err(error(handle,"invalid native job identity"));}
            let manager=WindowsProcessManager::new(process.clone()).map_err(|e|error(handle,e))?;
            match tools::observe_job_for_recovery(&manager,id) {
                Ok(receipt) => (job_outcome(handle,id,&receipt)?,receipt),
                Err(tools::NativeProcessToolError::UnknownJob) => {
                    let receipt = rejected_job_receipt(platform, checkpoint, id)
                        .ok_or_else(|| error(handle, tools::NativeProcessToolError::UnknownJob))?;
                    (ExternalHandleOutcome::Absent, receipt)
                }
                Err(e) => return Err(error(handle,e)),
            }
        }else if let Some(id)=handle.strip_prefix("terminal:") {
            let parsed:local_ai_core::TerminalSessionId=serde_json::from_value(json!(id)).map_err(|e|error(handle,e))?;
            let manager=WindowsDurableTerminalManager::new(terminal.clone()).map_err(|e|error(handle,e))?;
            let receipt=manager.reconcile(parsed,at).map_err(|e|error(handle,e))?;
            let outcome=terminal_outcome(handle,&receipt)?;
            (outcome,serde_json::to_value(receipt).map_err(|e|error(handle,e))?)
        }else{return Err(error(handle,"unsupported native handle family"));};
        let proof=platform.evidence().put_bytes(&serde_json::to_vec(&json!({
            "schema":"local-ai.native-worker-handle-observation.v1","execution_host_id":context.host_id(),
            "conversation_id":context.conversation_id(),"task_id":checkpoint.task_id,"workbench_id":context.session().workbench_id,
            "checkpoint_sha256":checkpoint.integrity_sha256,"handle":handle,"observed_at_ms":at,"outcome":outcome,
            "receipt":receipt,"command_replayed":false,"process_stopped_by_recovery":false
        })).map_err(|e|error(handle,e))?).map_err(|e|error(handle,e))?;
        reports.push(ExternalHandleReconciliation{handle:handle.clone(),outcome,evidence_sha256:proof.sha256,observed_at_ms:at});
    }
    Ok(reports)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(windows)]
    fn native_job_states_require_exact_identity_and_terminal_evidence() {
        let id=local_ai_core::JobId::new().to_string();let handle=format!("job:{id}");
        for state in ["finished","timed_out","cancelled","failed"] {
            let receipt=json!({"job_id":id,"host":"windows","state":state,"result":{"exit_code":2}});
            assert_eq!(job_outcome(&handle,&id,&receipt).unwrap(),ExternalHandleOutcome::Stopped);
            let mut missing=receipt;missing["result"]=Value::Null;assert!(job_outcome(&handle,&id,&missing).is_err());
        }
        for state in ["running","cancellation_requested"] {
            assert_eq!(job_outcome(&handle,&id,&json!({"job_id":id,"host":"windows","state":state,"result":null})).unwrap(),ExternalHandleOutcome::Adopted);
        }
        for receipt in [json!({"job_id":id,"host":"windows","state":"interrupted","result":null}),
            json!({"job_id":"foreign","host":"windows","state":"finished","result":{}}),
            json!({"job_id":id,"host":"linux","state":"finished","result":{}})] {
            assert!(job_outcome(&handle,&id,&receipt).unwrap_err().to_string().contains("Nothing was replayed"));
        }
    }
    #[test]
    #[cfg(windows)]
    fn native_terminal_absence_and_resultless_terminal_states_are_not_stopped_proof() {
        use local_ai_tools::process::native_windows::{WindowsDurableTerminalReceipt,WindowsTerminalSupervisorObservation};
        use local_ai_tools::DurableTerminalState;
        let id=local_ai_core::TerminalSessionId::new();let handle=format!("terminal:{id}");
        let mut receipt=WindowsDurableTerminalReceipt {version:1,terminal_session_id:id,action_attempt_id:local_ai_core::ActionAttemptId::new(),
            request_sha256:local_ai_core::Sha256Digest::hash(b"request"),configuration_sha256:local_ai_core::Sha256Digest::hash(b"profile"),
            state:DurableTerminalState::Prepared,prepared_at_ms:1,observed_at_ms:2,
            supervisor:WindowsTerminalSupervisorObservation{launch_requested:true,launch_claimed:true,running:false,interrupted:true},
            projection:None,result:None,input_budget:None};
        for state in [DurableTerminalState::Prepared,DurableTerminalState::Failed,DurableTerminalState::Completed,DurableTerminalState::TimedOut,DurableTerminalState::Cancelled] {
            receipt.state=state;assert!(terminal_outcome(&handle,&receipt).unwrap_err().to_string().contains(&handle));
        }
        receipt.state=DurableTerminalState::Running;receipt.supervisor.interrupted=false;receipt.supervisor.running=true;
        assert_eq!(terminal_outcome(&handle,&receipt).unwrap(),ExternalHandleOutcome::Adopted);
    }

}
