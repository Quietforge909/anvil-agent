use super::{
    LinuxTerminalSessionManager, ProcessToolIdentity, TerminalSessionManagerError,
    TerminalSessionObservation, TerminalSessionObserveRequest, TerminalSessionResizeRequest,
    TerminalSessionStartReceipt, TerminalSessionStartRequest, TerminalSessionWriteRequest,
};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, ToolCatalog, ToolDescriptor, ToolName,
    ToolRegistration, ToolResourceCost,
};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus, ToolExecutor};
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::{JsonSchema, schema_for};
use serde_json::{Value, json};
use thiserror::Error;

pub const TERMINAL_SESSION_START_TOOL: &str = "terminal.session.start";
pub const TERMINAL_SESSION_OBSERVE_TOOL: &str = "terminal.session.observe";
pub const TERMINAL_SESSION_WRITE_TOOL: &str = "terminal.session.write";
pub const TERMINAL_SESSION_RESIZE_TOOL: &str = "terminal.session.resize";
pub const TERMINAL_SESSION_CANCEL_TOOL: &str = "terminal.session.cancel";

pub fn terminal_session_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &LinuxTerminalSessionManager,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    Ok(vec![
        registration::<TerminalSessionStartRequest, TerminalSessionStartReceipt>(
            TERMINAL_SESSION_START_TOOL,
            "Start isolated interactive terminal",
            "Start an exact offline process with a pseudoterminal and return a durable session handle for interactive tools and long-running commands.",
            vec!["terminal", "interactive", "pty", "shell", "tui"],
            vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<TerminalSessionObserveRequest, TerminalSessionObservation>(
            TERMINAL_SESSION_OBSERVE_TOOL,
            "Observe interactive terminal",
            "Read the current bounded terminal transcript and exact process state without blocking conversation or planning.",
            vec!["terminal", "observe", "output", "status", "logs"],
            vec![EffectClass::ReadOnly],
            identity,
            manager,
        )?,
        registration::<TerminalSessionWriteRequest, TerminalSessionObservation>(
            TERMINAL_SESSION_WRITE_TOOL,
            "Write to interactive terminal",
            "Send exact UTF-8 text to a running terminal, optionally submit one Enter after it, and return the current observation.",
            vec![
                "terminal",
                "input",
                "stdin",
                "interactive",
                "enter",
                "submit",
            ],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<TerminalSessionResizeRequest, TerminalSessionObservation>(
            TERMINAL_SESSION_RESIZE_TOOL,
            "Resize interactive terminal",
            "Change terminal rows and columns for a running full-screen or interactive process.",
            vec!["terminal", "resize", "tui", "dimensions"],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<TerminalSessionObserveRequest, TerminalSessionObservation>(
            TERMINAL_SESSION_CANCEL_TOOL,
            "Cancel interactive terminal",
            "Stop and reap the complete terminal process group, then return final output and termination evidence.",
            vec!["terminal", "cancel", "stop", "cleanup"],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
    ])
}

#[allow(clippy::too_many_arguments)]
fn registration<I: JsonSchema, O: JsonSchema>(
    name: &str,
    title: &str,
    summary: &str,
    keywords: Vec<&str>,
    effects: Vec<EffectClass>,
    identity: &ProcessToolIdentity,
    manager: &LinuxTerminalSessionManager,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in terminal capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(O))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    if name == TERMINAL_SESSION_START_TOOL {
        bind_program_names(&mut input_schema, manager);
        super::tools::bind_process_working_directory(&mut input_schema);
    }
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name)?,
            version: identity.version.clone(),
            title: title.into(),
            summary: summary.into(),
            keywords: keywords.into_iter().map(str::to_owned).collect(),
            effects,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: None,
                expected_duration_ms: None,
                supports_background: true,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().bubblewrap.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

fn bind_program_names(schema: &mut Value, manager: &LinuxTerminalSessionManager) {
    let Some(program) = schema
        .pointer_mut("/$defs/ProcessRunRequest/properties/program")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    program.insert(
        "enum".into(),
        Value::Array(
            manager
                .profile()
                .programs
                .keys()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
}

pub struct TerminalSessionToolExecutor<'a> {
    manager: &'a mut LinuxTerminalSessionManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    isolation_profile_sha256: Sha256Digest,
    observed_at_ms: i64,
}

impl<'a> TerminalSessionToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a mut LinuxTerminalSessionManager,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        isolation_profile_sha256: Sha256Digest,
        observed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            isolation_profile_sha256,
            observed_at_ms,
        }
    }

    fn validate(&self, proposal: &ActionProposal) -> Result<(), TerminalSessionToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !matches!(
                proposal.action_kind.as_str(),
                TERMINAL_SESSION_START_TOOL
                    | TERMINAL_SESSION_OBSERVE_TOOL
                    | TERMINAL_SESSION_WRITE_TOOL
                    | TERMINAL_SESSION_RESIZE_TOOL
                    | TERMINAL_SESSION_CANCEL_TOOL
            )
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.manager.configuration_sha256()
            || self.attempt.isolation_profile_sha256 != self.isolation_profile_sha256
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(self.manager.profile().bubblewrap.sha256)
        {
            return Err(TerminalSessionToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, TerminalSessionToolExecutorError> {
        let evidence = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(evidence.sha256),
        })
    }
}

impl ToolExecutor for TerminalSessionToolExecutor<'_> {
    type Error = TerminalSessionToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        let result = self.execute_operation(proposal);
        match result {
            Ok(output) => {
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "interactive terminal operation completed",
                    output,
                )
            }
            Err(error) => self.observation(
                proposal,
                ActionStatus::Failed,
                "interactive terminal operation did not complete",
                json!({
                    "error_code": terminal_error_code(&error),
                    "message": error.to_string(),
                }),
            ),
        }
    }
}

impl TerminalSessionToolExecutor<'_> {
    fn execute_operation(
        &mut self,
        proposal: &ActionProposal,
    ) -> Result<Value, TerminalSessionManagerError> {
        match proposal.action_kind.as_str() {
            TERMINAL_SESSION_START_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionStartRequest>(proposal.input.clone())?;
                to_json(self.manager.start(&request, self.observed_at_ms)?)
            }
            TERMINAL_SESSION_OBSERVE_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                to_json(self.manager.observe(request, self.observed_at_ms)?)
            }
            TERMINAL_SESSION_WRITE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionWriteRequest>(proposal.input.clone())?;
                to_json(self.manager.write(&request, self.observed_at_ms)?)
            }
            TERMINAL_SESSION_RESIZE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionResizeRequest>(proposal.input.clone())?;
                to_json(self.manager.resize(request, self.observed_at_ms)?)
            }
            TERMINAL_SESSION_CANCEL_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                to_json(self.manager.cancel(request, self.observed_at_ms)?)
            }
            _ => Err(TerminalSessionManagerError::InvalidRequest),
        }
    }
}

fn to_json<T: serde::Serialize>(value: T) -> Result<Value, TerminalSessionManagerError> {
    serde_json::to_value(value).map_err(TerminalSessionManagerError::from)
}

fn terminal_error_code(error: &TerminalSessionManagerError) -> &'static str {
    match error {
        TerminalSessionManagerError::InvalidCapacity => "invalid_capacity",
        TerminalSessionManagerError::InvalidRequest => "invalid_request",
        TerminalSessionManagerError::Capacity => "capacity",
        TerminalSessionManagerError::SessionExists(_) => "session_exists",
        TerminalSessionManagerError::UnknownSession(_) => "unknown_session",
        TerminalSessionManagerError::SessionSettled => "session_settled",
        TerminalSessionManagerError::Process(_) => "process_failed",
        TerminalSessionManagerError::Terminal(_) => "terminal_failed",
        TerminalSessionManagerError::Evidence(_) => "evidence_failed",
        TerminalSessionManagerError::Json(_) => "json_failed",
    }
}

fn strip_rust_numeric_formats(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if object
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|format| {
                    matches!(
                        format,
                        "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "usize"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "isize"
                    )
                })
            {
                object.remove("format");
            }
            for nested in object.values_mut() {
                strip_rust_numeric_formats(nested);
            }
        }
        Value::Array(values) => {
            for nested in values {
                strip_rust_numeric_formats(nested);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Error)]
pub enum TerminalSessionToolExecutorError {
    #[error("terminal-session attempt does not match the pinned tool execution")]
    AttemptMismatch,
    #[error("terminal-session catalog validation failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("terminal-session evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("terminal-session JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}
