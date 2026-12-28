use super::{
    LinuxBackgroundJobManager, ProcessJobCancelRequest, ProcessJobManagerError,
    ProcessJobStartReceipt, ProcessJobStartRequest, ProcessJobStatusReceipt,
    ProcessJobStatusRequest, ProcessToolIdentity,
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

pub const PROCESS_JOB_START_TOOL: &str = "process.job.start";
pub const PROCESS_JOB_STATUS_TOOL: &str = "process.job.status";
pub const PROCESS_JOB_CANCEL_TOOL: &str = "process.job.cancel";

pub fn process_job_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &LinuxBackgroundJobManager,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    Ok(vec![
        registration::<ProcessJobStartRequest, ProcessJobStartReceipt>(
            PROCESS_JOB_START_TOOL,
            "Start isolated background job",
            "Start an exact offline process in the candidate workspace and return immediately with a job handle so conversation and planning can continue.",
            vec!["process", "background", "build", "test", "long-running"],
            vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<ProcessJobStatusRequest, ProcessJobStatusReceipt>(
            PROCESS_JOB_STATUS_TOOL,
            "Observe isolated background job",
            "Poll an exact background job without blocking; a finished receipt includes the same bounded output and isolation evidence as process.run.",
            vec!["process", "background", "status", "poll", "logs"],
            vec![EffectClass::ReadOnly],
            identity,
            manager,
        )?,
        registration::<ProcessJobCancelRequest, ProcessJobStatusReceipt>(
            PROCESS_JOB_CANCEL_TOOL,
            "Cancel isolated background job",
            "Request cancellation of an exact background job; poll status to obtain proof that its isolated process group stopped.",
            vec!["process", "background", "cancel", "stop"],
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
    manager: &LinuxBackgroundJobManager,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in process-job capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(O))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    if name == PROCESS_JOB_START_TOOL {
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

fn bind_program_names(schema: &mut Value, manager: &LinuxBackgroundJobManager) {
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

pub struct ProcessJobToolExecutor<'a> {
    manager: &'a mut LinuxBackgroundJobManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    isolation_profile_sha256: Sha256Digest,
    observed_at_ms: i64,
}

impl<'a> ProcessJobToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a mut LinuxBackgroundJobManager,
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

    fn validate(&self, proposal: &ActionProposal) -> Result<(), ProcessJobToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !matches!(
                proposal.action_kind.as_str(),
                PROCESS_JOB_START_TOOL | PROCESS_JOB_STATUS_TOOL | PROCESS_JOB_CANCEL_TOOL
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
            return Err(ProcessJobToolExecutorError::AttemptMismatch);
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
    ) -> Result<ActionObservation, ProcessJobToolExecutorError> {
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

impl ToolExecutor for ProcessJobToolExecutor<'_> {
    type Error = ProcessJobToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.validate(proposal)?;
            let result = match proposal.action_kind.as_str() {
                PROCESS_JOB_START_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobStartRequest>(proposal.input.clone())?;
                    self.manager
                        .start(&request, self.observed_at_ms)
                        .and_then(to_json)
                }
                PROCESS_JOB_STATUS_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobStatusRequest>(proposal.input.clone())?;
                    self.manager
                        .status(request, self.observed_at_ms)
                        .and_then(to_json)
                }
                PROCESS_JOB_CANCEL_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobCancelRequest>(proposal.input.clone())?;
                    self.manager
                        .cancel(request, self.observed_at_ms)
                        .and_then(to_json)
                }
                _ => return Err(ProcessJobToolExecutorError::AttemptMismatch),
            };
            match result {
                Ok(output) => {
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "background process job operation completed",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "background process job operation did not complete",
                    json!({
                        "error_code": job_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

fn to_json<T: serde::Serialize>(value: T) -> Result<Value, ProcessJobManagerError> {
    serde_json::to_value(value).map_err(ProcessJobManagerError::from)
}

fn job_error_code(error: &ProcessJobManagerError) -> &'static str {
    match error {
        ProcessJobManagerError::InvalidCapacity => "invalid_capacity",
        ProcessJobManagerError::InvalidRequest => "invalid_request",
        ProcessJobManagerError::Capacity => "capacity",
        ProcessJobManagerError::JobExists(_) => "job_exists",
        ProcessJobManagerError::UnknownJob(_) => "unknown_job",
        ProcessJobManagerError::WorkerDisconnected => "worker_disconnected",
        ProcessJobManagerError::WorkerPanicked => "worker_panicked",
        ProcessJobManagerError::WorkerStart(_) => "worker_start_failed",
        ProcessJobManagerError::Json(_) => "json_failed",
    }
}

fn strip_rust_numeric_formats(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                strip_rust_numeric_formats(value);
            }
        }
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
            for value in object.values_mut() {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[derive(Debug, Error)]
pub enum ProcessJobToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned process-job attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("process-job arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("process-job evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
}
