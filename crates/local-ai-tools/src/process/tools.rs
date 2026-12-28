use super::{
    DurableProcessError, DurableProcessReceipt, DurableProcessStartRequest, DurableProcessState,
    DurableSupervisorOutcome, LinuxDurableProcessManager, LinuxProcessRunner, ProcessRunOutput,
    ProcessRunRequest, ProcessRunnerError,
};
use super::windows;
use crate::catalog::{
    CatalogError, EffectClass, PinnedToolAttempt, ToolCatalog, ToolDescriptor,
    ToolName, ToolRegistration, ToolResourceCost,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{ActionAttemptId, CapabilityName, EgressPolicy, JobId, Locality, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use local_ai_core::process_timeout::DEFAULT_PROCESS_TIMEOUT_MS;
#[cfg(test)]
use local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS;
use thiserror::Error;

pub const PROCESS_RUN_TOOL: &str = "process.run";

const PROCESS_ARGUMENTS_DESCRIPTION: &str = "Literal argv array with program; omit command entirely. Never send quoted JSON or null placeholders. For shell text use command instead. Python: [\"-m\",\"package_name\"]. Shell text: [\"-c\",\"SCRIPT\"]. Bash -e alone treats SCRIPT as a filename; -e also stops at unhandled nonzero exits.";
const PROCESS_ENVIRONMENT_DESCRIPTION: &str = "Optional extra environment variables; omit when unused (default {}). Profile-fixed keys take precedence. Read effective path variables from the process environment. Processes have fresh /tmp; share persistent files and sockets through workspace-relative paths.";

pub use crate::process::ProcessToolIdentity;

pub fn process_tool_registration(
    identity: &ProcessToolIdentity,
    runner: &LinuxProcessRunner<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let run_capability = CapabilityName::parse("process.run")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in process.run capability"))?;
    let program_names = runner
        .profile()
        .programs
        .keys()
        .cloned()
        .map(Value::String)
        .collect::<Vec<_>>();
    let mut registration = ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(PROCESS_RUN_TOOL)?,
            version: identity.version.clone(),
            title: "Run isolated project process".into(),
            summary: "Synchronous: waits until the command exits or times out. Use for finite tests, builds or scripts. Start web servers and other persistent commands with process.job action=start, or terminal.session action=start when input/PTY is needed; those return a worker ID while the command continues. In WSL run a pinned executable with literal argv in the offline project workspace. WSL has no DNS or outbound sockets: use research.select for public text, or artifact.download then artifact.import for source archives/files. Unpack archives in the workspace. Each call starts a new process with fresh /tmp; save persistent files in the workspace.".into(),
            keywords: vec![
                "process".into(),
                "terminal".into(),
                "command".into(),
                "test".into(),
                "build".into(),
                "synchronous".into(),
                "finite".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![run_capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: None,
                expected_duration_ms: None,
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(runner.profile().bubblewrap.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program": {
                    "type": "string",
                    "enum": program_names,
                    "description": "Pinned executable name from this enum. Select python3 for Python or python -m invocations when available; select bash only for shell syntax."
                },
                "arguments": {
                    "type": "array",
                    "maxItems": 1024,
                    "description": PROCESS_ARGUMENTS_DESCRIPTION,
                    "items": {"type": "string", "maxLength": 1_048_576}
                },
                "working_directory": process_working_directory_schema(),
                "environment": {
                    "type": "object", "default": {},
                    "maxProperties": 256,
                    "description": PROCESS_ENVIRONMENT_DESCRIPTION,
                    "propertyNames": {"pattern": "^[A-Za-z_][A-Za-z0-9_]*$"},
                    "additionalProperties": {"type": "string", "maxLength": 1_048_576}
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": runner.profile().maximum_timeout_ms,
                    "default": DEFAULT_PROCESS_TIMEOUT_MS.min(runner.profile().maximum_timeout_ms),
                    "description": "Optional positive execution timeout in milliseconds; omission uses the displayed default (normally 60000). Waits for exit or timeout; it does not create a background job."
                }
            },
            "required": [
                "program",
                "arguments",
                "working_directory"
            ],
            "additionalProperties": false
        }),
        output_schema: Some(process_output_schema()),
    };
    bind_command_shortcut(&mut registration.input_schema);
    if windows::enabled() {
        registration.descriptor.title = "Run a bounded project or Windows command".into();
        registration.descriptor.summary.push_str(" For native Windows use host=windows, shell=powershell or cmd, command, working_directory=\".\". Optional timeout_ms defaults to 60000; explicit supported durations are honored. Omit program, arguments and environment. Windows scripts accept up to 1048576 UTF-16 code units without NUL, within the normal 1-MiB tool-request limit. Long scripts are staged automatically; both shells accept multiline scripts. process.job also supports Windows; terminal.session is WSL-only. Limited uses the private Windows workspace; Full uses the signed-in user's Windows permissions, selected by the owner.");
        registration.descriptor.egress_policy = EgressPolicy::OwnerAuthorizedSession;
        bind_windows_command(&mut registration.input_schema);
        let output = registration.output_schema.take().expect("process output schema");
        registration.output_schema = Some(json!({
            "oneOf": [output, {
                "type": "object",
                "properties": {
                    "host": {"const": "windows"},
                    "mode": {"enum": ["limited", "full"]},
                    "shell": {"enum": ["powershell", "cmd"]},
                    "program_path": {"type": "string"},
                    "working_directory": {"type": "string"},
                    "exit_code": {"type": ["integer", "null"]},
                    "termination": {"enum": ["completed", "cancelled", "timed_out"]},
                    "elapsed_ms": {"type": "integer", "minimum": 0},
                    "stdout": output["properties"]["stdout"],
                    "stderr": output["properties"]["stderr"]
                },
                "required": ["host", "mode", "shell", "program_path", "working_directory",
                    "exit_code", "termination", "elapsed_ms", "stdout", "stderr"],
                "additionalProperties": false
            }]
        }));
    }
    Ok(registration)
}

pub(super) fn bind_windows_command(schema: &mut Value) {
    let properties = &mut schema["properties"];
    properties["host"] = json!({"type": "string", "enum": ["wsl", "windows"],
        "description": "Omit for the WSL workspace. Select windows for a native command."});
    properties["shell"] = json!({"type": "string", "enum": ["powershell", "cmd"],
        "description": "Required for host=windows. PowerShell accepts multiline scripts. Collect foreach results in a variable before piping; a foreach statement cannot be piped directly."});
    properties["command"]["description"] = json!(
        "Shell text. Defaults to pinned Bash in WSL. For Windows select host and shell; maximum 1048576 UTF-16 code units, no NUL. Scripts are staged automatically when needed. Omit program and arguments."
    );
    properties["timeout_ms"]["description"] = json!("Optional positive execution timeout in milliseconds, for Windows or WSL. Omission uses the schema default (normally 60000). Explicit supported durations are honored. Waits for exit; does not create a background job.");
    schema["allOf"] = json!([{
        "if": {"properties":{"host":{"const":"windows"}},"required":["host"]},
        "then": {"required":["shell","command","working_directory"],
            "properties":{"working_directory":{"const":"."},"command":{"minLength":1,"maxLength":1048576,"pattern":"^[^\\u0000]*$"}},
            "not":{"anyOf":[{"required":["program"]},{"required":["arguments"]},{"required":["environment"]}]}}
    }]);
}

fn default_process_timeout(input: &Value, schema: &Value) -> Value {
    let mut input=input.clone();
    if let Some(fields)=input.as_object_mut() {
        fields.entry("timeout_ms").or_insert_with(||json!(schema["properties"]["timeout_ms"]["default"]
            .as_u64().unwrap_or(DEFAULT_PROCESS_TIMEOUT_MS)));
    }
    input
}

pub(super) fn process_working_directory_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 4096,
        "not": {"const": "null"},
        "description": "Working directory relative to the selected project workspace. Use \".\" for its root; never JSON null or the string \"null\". Commands already start there; note/evidence storage paths are not the project root. A previous call's cd is not retained."
    })
}

pub(super) fn bind_process_working_directory(schema: &mut Value) {
    let Some(working_directory) =
        schema.pointer_mut("/$defs/ProcessRunRequest/properties/working_directory")
    else {
        return;
    };
    *working_directory = process_working_directory_schema();
    if let Some(arguments) = schema.pointer_mut("/$defs/ProcessRunRequest/properties/arguments") {
        arguments["description"] = json!(PROCESS_ARGUMENTS_DESCRIPTION);
    }
    if let Some(environment) = schema.pointer_mut("/$defs/ProcessRunRequest/properties/environment") {
        environment["description"] = json!(PROCESS_ENVIRONMENT_DESCRIPTION);
    }
    if let Some(process) = schema.pointer_mut("/$defs/ProcessRunRequest") {
        bind_command_shortcut(process);
    }
}

/// Both forms reach the same pinned runner. Only advertise shell text when bash
/// is actually present in this profile; never fall back to a host shell.
fn bind_command_shortcut(schema: &mut Value) {
    let bash_available = schema.pointer("/properties/program/enum").and_then(Value::as_array)
        .is_some_and(|names| names.iter().any(|name| name == "bash"));
    if !bash_available { return; }
    schema["properties"]["command"] = json!({"type":"string","minLength":1,"maxLength":1048576,
        "description":"Shell text, run as pinned bash -c inside the same offline sandbox. Use command alone OR program + arguments. Omit unused fields entirely; do not send null placeholders."});
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|name| name != "program" && name != "arguments");
    }
    schema["oneOf"] = json!([
        {"required":["command"],"not":{"anyOf":[{"required":["program"]},{"required":["arguments"]}]}},
        {"required":["program","arguments"],"not":{"required":["command"]}}
    ]);
}

pub struct ProcessToolExecutor<'a> {
    runner: &'a LinuxProcessRunner<'a>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> ProcessToolExecutor<'a> {
    #[must_use]
    pub fn new(
        runner: &'a LinuxProcessRunner<'a>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            runner,
            evidence,
            catalog,
            attempt,
            cancelled,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn successful_observation(
        &self,
        proposal: &ActionProposal,
        output: ProcessRunOutput,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        let status = if output.termination == "completed"
            && output.exit_code == Some(0)
            && output.exit_signal.is_none()
        {
            ActionStatus::Passed
        } else {
            ActionStatus::Failed
        };
        let value = serde_json::to_value(output)?;
        self.catalog.validate_output(&self.attempt, &value)?;
        self.observation(proposal, status, "isolated process completed", value)
    }

    fn failed_observation(
        &self,
        proposal: &ActionProposal,
        error: &ProcessRunnerError,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        self.observation(
            proposal,
            ActionStatus::Failed,
            "isolated process could not complete",
            json!({
                "error_code": process_error_code(error),
                "message": error.to_string(),
            }),
        )
    }
}

impl ToolExecutor for ProcessToolExecutor<'_> {
    type Error = ProcessToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != PROCESS_RUN_TOOL
                || self.attempt.tool.descriptor.name.as_str() != PROCESS_RUN_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.runner.configuration_sha256()
                || self.attempt.isolation_profile_sha256 != self.runner.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256
                    != Some(self.runner.profile().bubblewrap.sha256)
            {
                return Err(ProcessToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let request: ProcessRunRequest = crate::decode_tool_arguments(default_process_timeout(&proposal.input, &self.attempt.input_schema))?;
            match self.runner.run(&request, self.cancelled) {
                Ok(output) => self.successful_observation(proposal, output),
                Err(error) => self.failed_observation(proposal, &error),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

/// Synchronous `process.run` behavior backed by one restart-adoptable durable
/// unit. The model-facing call remains blocking, but controller recovery can
/// adopt the stable action-attempt-derived job instead of launching a second
/// process after an ambiguous response loss.
pub struct DurableProcessRunToolExecutor<'a> {
    manager: &'a LinuxDurableProcessManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    attempt_prepared_at_ms: i64,
    observed_at_ms: i64,
    execution_workspace_root: Option<std::path::PathBuf>,
    draft_overlay_sha256: Option<Sha256Digest>,
    cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a> DurableProcessRunToolExecutor<'a> {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        manager: &'a LinuxDurableProcessManager,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        action_attempt_id: ActionAttemptId,
        attempt_prepared_at_ms: i64,
        observed_at_ms: i64,
        execution_workspace_root: Option<std::path::PathBuf>,
        draft_overlay_sha256: Option<Sha256Digest>,
        cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            action_attempt_id,
            attempt_prepared_at_ms,
            observed_at_ms,
            execution_workspace_root,
            draft_overlay_sha256,
            cancelled,
        }
    }

    fn validate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<(), ProcessToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != PROCESS_RUN_TOOL
            || self.attempt.tool.descriptor.name.as_str() != PROCESS_RUN_TOOL
            || !self.action_attempt_id.is_v7()
            || self.attempt_prepared_at_ms <= 0
            || self.observed_at_ms < self.attempt_prepared_at_ms
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.manager.configuration_sha256()
            || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(self.manager.profile().process_profile.bubblewrap.sha256)
        {
            return Err(ProcessToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn job_id(&self) -> JobId {
        JobId::from_uuid(self.action_attempt_id.as_uuid())
    }

    fn terminal(state: DurableProcessState) -> bool {
        matches!(
            state,
            DurableProcessState::Finished
                | DurableProcessState::Failed
                | DurableProcessState::Cancelled
                | DurableProcessState::TimedOut
                | DurableProcessState::Quarantined
        )
    }

    fn await_terminal(
        &mut self,
        request: &ProcessRunRequest,
        mut receipt: DurableProcessReceipt,
    ) -> Result<DurableProcessReceipt, ProcessToolExecutorError> {
        let maximum_wait_ms = request
            .timeout_ms
            .saturating_add(self.manager.profile().process_profile.terminate_grace_ms)
            .saturating_add(self.manager.profile().supervisor_startup_timeout_ms)
            .min(self.manager.profile().maximum_outer_runtime_ms);
        let deadline = Instant::now() + Duration::from_millis(maximum_wait_ms);
        let mut observation_ordinal = 0_i64;
        while !Self::terminal(receipt.state) {
            observation_ordinal = observation_ordinal.saturating_add(1);
            let observed_at_ms = self.observed_at_ms.saturating_add(observation_ordinal);
            receipt = if (self.cancelled)() {
                self.manager.cancel(self.job_id(), observed_at_ms)?
            } else {
                std::thread::sleep(Duration::from_millis(25));
                self.manager.reconcile(self.job_id(), observed_at_ms)?
            };
            if Instant::now() >= deadline && !Self::terminal(receipt.state) {
                return Err(ProcessToolExecutorError::DurableObservationIncomplete);
            }
        }
        Ok(receipt)
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn terminal_observation(
        &self,
        proposal: &ActionProposal,
        receipt: &DurableProcessReceipt,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        match receipt.result.as_ref().map(|result| &result.outcome) {
            Some(DurableSupervisorOutcome::Process(output)) => {
                let mut output = (**output).clone();
                output.draft_overlay_sha256 = self.draft_overlay_sha256;
                let status = if output.termination == "completed"
                    && output.exit_code == Some(0)
                    && output.exit_signal.is_none()
                {
                    ActionStatus::Passed
                } else {
                    ActionStatus::Failed
                };
                let value = serde_json::to_value(output)?;
                self.catalog.validate_output(&self.attempt, &value)?;
                self.observation(
                    proposal,
                    status,
                    "isolated durable process completed",
                    value,
                )
            }
            Some(DurableSupervisorOutcome::Failure(failure)) => self.observation(
                proposal,
                ActionStatus::Failed,
                "isolated durable process could not complete",
                json!({
                    "error_code": failure.code,
                    "message": failure.message,
                    "durable_state": receipt.state,
                }),
            ),
            None => self.observation(
                proposal,
                ActionStatus::Failed,
                "isolated durable process has no terminal result",
                json!({
                    "error_code": "durable_result_missing",
                    "durable_state": receipt.state,
                    "unit_name": receipt.unit_name,
                }),
            ),
        }
    }

    fn settle_terminal_unit(
        &self,
        receipt: &DurableProcessReceipt,
    ) -> Result<(), ProcessToolExecutorError> {
        if receipt.state == DurableProcessState::Quarantined {
            return Err(ProcessToolExecutorError::DurableObservationIncomplete);
        }
        self.manager
            .release(self.job_id(), receipt.observed_at_ms.saturating_add(1))?;
        Ok(())
    }

    fn run_or_adopt(
        &mut self,
        proposal: &ActionProposal,
        execute: bool,
    ) -> Result<ActionObservation, ProcessToolExecutorError> {
        self.validate(proposal)?;
        if windows::selected(&proposal.input) {
            let input = default_process_timeout(&proposal.input, &self.attempt.input_schema);
            if windows::validate(&input).is_err()
            {
                return self.observation(proposal, ActionStatus::Failed, "Windows command arguments were rejected",
                    json!({"host": "windows", "error_code": "invalid_windows_arguments",
                        "message": "Use host=windows, shell=powershell or cmd, command and working_directory=\".\". Omit timeout_ms for 60000, or supply a positive supported duration. Omit program, arguments and environment. Both shells accept multiline scripts up to 1048576 UTF-16 code units.",
                        "operation_started": false}));
            }
            let output = windows::run_or_reconcile(
                self.evidence,
                self.action_attempt_id,
                self.attempt_prepared_at_ms,
                &input,
                execute,
                self.cancelled,
            )?;
            if let Some(error) = output.get("error") {
                return self.observation(proposal, ActionStatus::Failed, "Windows command could not settle",
                    json!({"host": "windows", "error_code": "windows_process_error", "message": error}));
            }
            self.catalog.validate_output(&self.attempt, &output)?;
            let status = if output["termination"] == "completed" && output["exit_code"] == 0 {
                ActionStatus::Passed
            } else {
                ActionStatus::Failed
            };
            return self.observation(proposal, status, "Windows command settled", output);
        }
        if proposal.input.get("shell").is_some() {
            return self.observation(proposal, ActionStatus::Failed, "WSL command arguments were rejected",
                json!({"error_code": "invalid_wsl_shell", "message": "Use shell only with host=windows.",
                    "operation_started": false}));
        }
        let mut input = default_process_timeout(&proposal.input, &self.attempt.input_schema);
        if let Some(fields) = input.as_object_mut() {
            fields.remove("host");
        }
        let request: ProcessRunRequest = crate::decode_tool_arguments(input)?;
        let job_id = self.job_id();
        let initial = if execute {
            self.manager.prepare(
                &DurableProcessStartRequest {
                    job_id,
                    action_attempt_id: self.action_attempt_id,
                    process: request.clone(),
                    execution_workspace_root: self.execution_workspace_root.clone(),
                },
                self.attempt_prepared_at_ms,
            )?;
            self.manager.launch(job_id, self.observed_at_ms)?
        } else {
            match self.manager.reconcile(job_id, self.observed_at_ms) {
                Ok(receipt) => receipt,
                Err(DurableProcessError::UnknownJob) => {
                    let unit = self.manager.prove_unlaunched(job_id, self.observed_at_ms)?;
                    return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "interrupted process was never durably prepared or launched",
                        json!({
                            "error_code": "interrupted_before_durable_preparation",
                            "durable_state": "unlaunched",
                            "unit": unit,
                        }),
                    );
                }
                Err(error) => return Err(error.into()),
            }
        };
        if !execute && initial.state == DurableProcessState::Prepared {
            return self.observation(
                proposal,
                ActionStatus::Failed,
                "interrupted process was durably prepared but never launched",
                json!({
                    "error_code": "interrupted_before_durable_launch",
                    "durable_state": initial.state,
                    "unit": initial.unit,
                }),
            );
        }
        let terminal = self.await_terminal(&request, initial)?;
        let observation = self.terminal_observation(proposal, &terminal)?;
        self.settle_terminal_unit(&terminal)?;
        Ok(observation)
    }
}

impl ToolExecutor for DurableProcessRunToolExecutor<'_> {
    type Error = ProcessToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result = self.run_or_adopt(proposal, true);
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

impl ActionReconciler for DurableProcessRunToolExecutor<'_> {
    type Error = ProcessToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.run_or_adopt(proposal, false)
    }
}

fn process_error_code(error: &ProcessRunnerError) -> &'static str {
    match error {
        ProcessRunnerError::InvalidProfile(_) => "invalid_profile",
        ProcessRunnerError::UnknownProgram(_) => "unknown_program",
        ProcessRunnerError::ExecutableIdentityChanged(_) => "executable_identity_changed",
        ProcessRunnerError::RuntimeTree(_) => "runtime_tree_identity_changed",
        ProcessRunnerError::InvalidWorkingDirectory => "invalid_working_directory",
        ProcessRunnerError::InvalidEnvironment => "invalid_environment",
        ProcessRunnerError::LimitExceeded => "limit_exceeded",
        ProcessRunnerError::Isolation(_) => "isolation_failed",
        ProcessRunnerError::TerminalIsolation(_) => "terminal_isolation_failed",
        ProcessRunnerError::Evidence(_) => "evidence_failed",
        ProcessRunnerError::Json(_) => "policy_json_failed",
        ProcessRunnerError::Io(_) => "io_failed",
    }
}

fn process_output_schema() -> Value {
    let digest = json!({"type": "string", "pattern": "^[0-9a-f]{64}$"});
    let nullable_integer = json!({"type": ["integer", "null"]});
    let nullable_text = json!({"type": ["string", "null"]});
    let stream = json!({
        "type": "object",
        "properties": {
            "head_text": {"type": "string"},
            "tail_text": {"type": "string"},
            "total_bytes": {"type": "integer", "minimum": 0},
            "retained_bytes": {"type": "integer", "minimum": 0},
            "truncated": {"type": "boolean"},
            "retained_sha256": digest,
            "retained_evidence_sha256": digest
        },
        "required": [
            "head_text", "tail_text", "total_bytes", "retained_bytes", "truncated",
            "retained_sha256", "retained_evidence_sha256"
        ],
        "additionalProperties": false
    });
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "program": {"type": "string"},
            "program_path": {"type": "string"},
            "program_sha256": digest,
            "bubblewrap_sha256": digest,
            "sandbox_helper_sha256": digest,
            "isolation_profile_sha256": digest,
            "draft_overlay_sha256": digest,
            "working_directory": {"type": "string"},
            "elapsed_ms": {"type": "integer", "minimum": 0},
            "termination": {"type": "string", "enum": ["completed", "cancelled", "timed_out"]},
            "exit_code": nullable_integer,
            "exit_signal": nullable_integer,
            "forced_kill": {"type": "boolean"},
            "process_group_kill_delivered": {"type": "boolean"},
            "process_group_kill_error": nullable_text,
            "stdout": stream,
            "stderr": stream
        },
        "required": [
            "program", "program_path", "program_sha256", "bubblewrap_sha256",
            "sandbox_helper_sha256", "isolation_profile_sha256", "working_directory",
            "elapsed_ms", "termination", "exit_code", "exit_signal", "forced_kill",
            "process_group_kill_delivered", "process_group_kill_error", "stdout", "stderr"
        ],
        "additionalProperties": false
    })
}

#[derive(Debug, Error)]
pub enum ProcessToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned process-tool attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("process arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("durable process manager failed: {0}")]
    Durable(#[from] DurableProcessError),
    #[error("Windows terminal bridge failed: {0}")]
    WindowsIo(#[from] std::io::Error),
    #[error("durable process terminal state could not be proven within its bound")]
    DurableObservationIncomplete,
}

#[cfg(test)]
mod tests {
    #[test]
    fn process_timeout_defaults_and_explicit_durations_match_on_both_hosts() {
        let mut schema = serde_json::json!({"type":"object","properties":{
            "timeout_ms":{"type":"integer","minimum":1,"maximum":super::MAX_PROCESS_TIMEOUT_MS,"default":60000},
            "command":{"type":"string"},"working_directory":{"type":"string"}}});
        super::bind_windows_command(&mut schema);
        let validator = local_ai_core::ToolSchemaValidator::compile(&schema, local_ai_core::ToolSchemaLimits::default()).unwrap();
        let valid = serde_json::json!({"host":"windows","shell":"powershell","command":"Write-Output ok","working_directory":".","timeout_ms":120000});
        validator.validate(&valid).unwrap();
        for host in ["windows","wsl"] {
            let mut args=valid.clone();args["host"]=serde_json::json!(host);
            if host=="wsl" {args.as_object_mut().unwrap().remove("shell");args["command"]=serde_json::json!("printf OK");}
            args.as_object_mut().unwrap().remove("timeout_ms");validator.validate(&args).unwrap();
            assert_eq!(super::default_process_timeout(&args,&schema)["timeout_ms"],60000);
            for timeout in [180_000,172_800_000,super::MAX_PROCESS_TIMEOUT_MS] {
                args["timeout_ms"]=serde_json::json!(timeout);validator.validate(&args).unwrap();
                assert_eq!(super::default_process_timeout(&args,&schema)["timeout_ms"],timeout);
            }
            for timeout in [serde_json::Value::Null,serde_json::json!(0),serde_json::json!(-1),serde_json::json!(1.5),serde_json::json!(super::MAX_PROCESS_TIMEOUT_MS+1)] {
                args["timeout_ms"]=timeout;assert!(validator.validate(&args).is_err());
            }
        }
        for (key, value) in [("environment",serde_json::json!({})),("program",serde_json::json!("powershell")),("arguments",serde_json::json!([])),("command",serde_json::json!("x".repeat(1048577))),("command",serde_json::json!("Write-Output \u{0}bad"))] {
            let mut bad = valid.clone(); bad[key] = value;
            assert!(validator.validate(&bad).is_err(), "Windows contract rejects {key}");
        }
        let mut multiline = valid.clone(); multiline["command"]=serde_json::json!("Write-Output first\nWrite-Output second");
        validator.validate(&multiline).unwrap();
        multiline["shell"]=serde_json::json!("cmd"); validator.validate(&multiline).unwrap();
        multiline["command"]=serde_json::json!("#".repeat(12000)); validator.validate(&multiline).unwrap();
        validator.validate(&serde_json::json!({"host":"wsl","timeout_ms":180000})).unwrap();
    }
    use super::{bind_process_working_directory, process_working_directory_schema};
    use crate::process::{
        DurableTerminalStartRequest, ProcessJobStartRequest, TerminalSessionStartRequest,
    };
    use local_ai_core::{ToolSchemaLimits, ToolSchemaValidator};

    fn strip_formats(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(object) => { object.remove("format"); for child in object.values_mut() {strip_formats(child);} }
            serde_json::Value::Array(array) => for child in array {strip_formats(child);},
            _ => {}
        }
    }
    #[test]
    fn command_shortcut_validates_and_normalizes_without_shell_requoting() {
        use serde_json::json;
        use crate::process::ProcessRunRequest;
        let mut schema = serde_json::to_value(schemars::schema_for!(ProcessRunRequest)).unwrap();
        strip_formats(&mut schema);
        schema["properties"]["program"]["enum"] = json!(["bash", "python3"]);
        super::bind_command_shortcut(&mut schema);
        let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).unwrap();
        let script = "printf '%s' 'a b' | cat > 'output file.txt'; exit 7";
        let command = json!({"command":script,"working_directory":".","environment":{},"timeout_ms":5000});
        validator.validate(&command).unwrap();
        let mut omitted = command.clone(); omitted.as_object_mut().unwrap().remove("environment");
        validator.validate(&omitted).unwrap();
        let decoded: ProcessRunRequest = serde_json::from_value(command.clone()).unwrap();
        assert_eq!(decoded, serde_json::from_value::<ProcessRunRequest>(omitted).unwrap());
        assert_eq!(decoded.program, "bash");
        assert_eq!(decoded.arguments, vec!["-c", script]);
        let canonical = serde_json::to_value(&decoded).unwrap();
        validator.validate(&canonical).unwrap();
        assert_eq!(decoded, serde_json::from_value(canonical.clone()).unwrap());
        for (field, value) in [("program",json!("bash")), ("arguments",json!([]))] {
            let mut mixed = command.clone(); mixed[field] = value;
            assert!(validator.validate(&mixed).is_err());
            assert!(serde_json::from_value::<ProcessRunRequest>(mixed).is_err());
        }
        for value in [json!(null), json!([]), json!(""), json!(7)] {
            let mut bad = command.clone(); bad["command"] = value;
            assert!(validator.validate(&bad).is_err());
            assert!(serde_json::from_value::<ProcessRunRequest>(bad).is_err());
        }
        let mut quoted = canonical;
        quoted["arguments"] = json!("[\"-c\",\"echo hello\"]");
        assert!(validator.validate(&quoted).is_err());
        assert!(serde_json::from_value::<ProcessRunRequest>(quoted).is_err());
        let mut no_shell = serde_json::to_value(schemars::schema_for!(ProcessRunRequest)).unwrap();
        strip_formats(&mut no_shell);
        no_shell["properties"]["program"]["enum"] = json!(["python3"]);
        super::bind_command_shortcut(&mut no_shell);
        assert!(no_shell.pointer("/properties/command").is_none());
        assert!(ToolSchemaValidator::compile(&no_shell,ToolSchemaLimits::default()).unwrap().validate(&command).is_err());
    }

    #[test]
    fn command_shortcut_reaches_both_unified_worker_schemas_and_typed_requests() {
        use serde_json::json;
        for terminal in [false,true] {
            let mut base = serde_json::to_value(schemars::schema_for!(crate::process::DurableTerminalStartRequest)).unwrap();
            strip_formats(&mut base);
            base["$defs"]["ProcessRunRequest"]["properties"]["program"]["enum"] = json!(["bash"]);
            bind_process_working_directory(&mut base);
            // Unified registration keeps this exact process schema and its defs.
            let wire = json!({"type":"object","properties":{"action":{"enum":["start"]},"process":base["properties"]["process"]},"required":["action","process"],"$defs":base["$defs"],"additionalProperties":false});
            let input = json!({"action":"start","process":{"command":"printf ready","working_directory":".","timeout_ms":5000}});
            ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).unwrap().validate(&input).unwrap();
            let mut typed = json!({"process":input["process"],"action_attempt_id":local_ai_core::ActionAttemptId::new()});
            if terminal {
                typed["terminal_session_id"] = json!(local_ai_core::TerminalSessionId::new());
                typed["rows"] = json!(24); typed["columns"] = json!(80);
                let request: crate::process::DurableTerminalStartRequest = serde_json::from_value(typed).unwrap();
                assert_eq!(request.process.arguments, vec!["-c","printf ready"]);
            } else {
                typed["job_id"] = json!(local_ai_core::JobId::new());
                let request: crate::process::DurableProcessStartRequest = serde_json::from_value(typed).unwrap();
                assert_eq!(request.process.arguments, vec!["-c","printf ready"]);
            }
        }
    }

    #[test]
    fn process_working_directory_uses_one_canonical_root_string() {
        let schema = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"working_directory": process_working_directory_schema()},
            "required": ["working_directory"],
            "additionalProperties": false,
        });
        let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).unwrap();
        assert!(
            validator
                .validate(&serde_json::json!({"working_directory": null}))
                .is_err()
        );
        assert!(
            validator
                .validate(&serde_json::json!({"working_directory": "."}))
                .is_ok()
        );
        assert!(
            validator
                .validate(&serde_json::json!({"working_directory": "null"}))
                .is_err()
        );
    }

    #[test]
    fn every_model_process_start_schema_uses_the_canonical_root_string() {
        for mut schema in [
            serde_json::to_value(schemars::schema_for!(ProcessJobStartRequest)).unwrap(),
            serde_json::to_value(schemars::schema_for!(TerminalSessionStartRequest)).unwrap(),
            serde_json::to_value(schemars::schema_for!(DurableTerminalStartRequest)).unwrap(),
        ] {
            bind_process_working_directory(&mut schema);
            let working_directory = schema
                .pointer("/$defs/ProcessRunRequest/properties/working_directory")
                .unwrap();
            assert_eq!(working_directory["type"], serde_json::json!("string"));
            assert_eq!(working_directory["not"]["const"], serde_json::json!("null"));
        }
    }
}
