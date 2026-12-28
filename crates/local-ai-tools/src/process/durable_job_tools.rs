use super::{
    DurableProcessError, DurableProcessReceipt, DurableProcessStartRequest,
    LinuxDurableProcessManager, PROCESS_JOB_CANCEL_TOOL, PROCESS_JOB_START_TOOL,
    PROCESS_JOB_STATUS_TOOL, ProcessJobCancelRequest, ProcessJobStartRequest,
    ProcessJobStatusRequest, ProcessToolIdentity,
};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, ToolCatalog, ToolDescriptor, ToolName,
    ToolRegistration, ToolResourceCost,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{
    ActionAttemptId, CapabilityName, EgressPolicy, EventId, Locality, Sha256Digest,
};
use local_ai_memory::{
    ActionAttemptExecutionAuthority, ActionAttemptExecutionPin, ActionAttemptState,
    ActionAttemptTransition, MemoryStore, MemoryStoreError,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::{JsonSchema, schema_for};
use serde_json::{Value, json};
use std::fs;
use thiserror::Error;

/// Build the normal `process.job.*` catalog surface for the restart-adoptable
/// systemd backend.
///
/// # Errors
///
/// Returns a catalog error if a built-in identity or generated schema is
/// invalid.
pub fn durable_process_job_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &LinuxDurableProcessManager,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    let mut tools = vec![
        registration::<ProcessJobStartRequest>(
            PROCESS_JOB_START_TOOL,
            "Start restart-adoptable isolated background job",
            "Start a noninteractive offline background process and return job_id/status without waiting for exit. Use for web servers or long-running commands while other work continues. Reuse job_id to observe or cancel it; a platform restart adopts the same job.",
            vec![
                "process",
                "background",
                "durable",
                "restart",
                "build",
                "test",
            ],
            vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
            identity,
            manager,
        )?,
        registration::<ProcessJobStatusRequest>(
            PROCESS_JOB_STATUS_TOOL,
            "Observe restart-adoptable isolated background job",
            "Poll job_id for status and bounded output; a finished job includes its exit result.",
            vec!["process", "background", "durable", "status", "logs"],
            vec![EffectClass::ReadOnly],
            identity,
            manager,
        )?,
        registration::<ProcessJobCancelRequest>(
            PROCESS_JOB_CANCEL_TOOL,
            "Cancel restart-adoptable isolated background job",
            "Request cancellation of job_id and stop its process group; inspect the returned termination status.",
            vec!["process", "background", "durable", "cancel", "stop"],
            vec![EffectClass::ProcessControl],
            identity,
            manager,
        )?,
    ];
    tools.push(super::unified::registration(tools[0].clone(), false));
    Ok(tools)
}

#[allow(clippy::too_many_arguments)]
fn registration<I: JsonSchema>(
    name: &str,
    title: &str,
    summary: &str,
    keywords: Vec<&str>,
    effects: Vec<EffectClass>,
    identity: &ProcessToolIdentity,
    manager: &LinuxDurableProcessManager,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in durable-process capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(DurableProcessReceipt))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    if name == PROCESS_JOB_START_TOOL {
        bind_program_names(&mut input_schema, manager);
        bind_uuid_v7_job_id(&mut input_schema);
        super::tools::bind_process_working_directory(&mut input_schema);
        let maximum = manager.profile().process_profile.maximum_timeout_ms;
        let timeout = input_schema
            .pointer_mut("/$defs/ProcessRunRequest/properties/timeout_ms")
            .expect("job start embeds the process timeout");
        timeout["minimum"] = json!(1);
        timeout["maximum"] = json!(maximum);
        timeout["description"] = json!(format!(
            "Process lifetime in milliseconds, from 1 through {maximum}."
        ));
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
            runtime_sha256: Some(manager.profile().supervisor.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

fn bind_uuid_v7_job_id(schema: &mut Value) {
    let Some(job_id) = schema
        .pointer_mut("/properties/job_id")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    job_id.insert(
        "pattern".into(),
        Value::String(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
                .into(),
        ),
    );
    job_id.insert(
        "description".into(),
        Value::String("A unique UUID version 7 job identifier.".into()),
    );
}

fn bind_program_names(schema: &mut Value, manager: &LinuxDurableProcessManager) {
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
                .process_profile
                .programs
                .keys()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
}

pub struct DurableProcessJobToolExecutor<'a> {
    manager: &'a LinuxDurableProcessManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    attempt_prepared_at_ms: i64,
    observed_at_ms: i64,
}

impl<'a> DurableProcessJobToolExecutor<'a> {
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
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            action_attempt_id,
            attempt_prepared_at_ms,
            observed_at_ms,
        }
    }

    fn validate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<(), DurableProcessJobToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !matches!(
                proposal.action_kind.as_str(),
                PROCESS_JOB_START_TOOL | PROCESS_JOB_STATUS_TOOL | PROCESS_JOB_CANCEL_TOOL | super::unified::JOB
            )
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
                != Some(self.manager.profile().supervisor.sha256)
        {
            return Err(DurableProcessJobToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn unified(&self, proposal: &ActionProposal, recovering: bool) -> Result<ActionObservation, DurableProcessJobToolExecutorError> {
        match super::unified::job(self.manager, &proposal.input, proposal.action_id,
            self.action_attempt_id, self.attempt_prepared_at_ms, self.observed_at_ms, recovering) {
            Ok(output) => {
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(proposal, ActionStatus::Passed, "Worker request accepted; inspect receipt state and result for the process outcome", output)
            }
            Err(failure) => self.observation(proposal, ActionStatus::Failed,
                "background worker operation did not complete", failure.output()),
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, DurableProcessJobToolExecutorError> {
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

impl ToolExecutor for DurableProcessJobToolExecutor<'_> {
    type Error = DurableProcessJobToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.validate(proposal)?;
            if proposal.action_kind == super::unified::JOB {
                return self.unified(proposal, false);
            }
            let result = match proposal.action_kind.as_str() {
                PROCESS_JOB_START_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobStartRequest>(proposal.input.clone())?;
                    let durable = DurableProcessStartRequest {
                        job_id: request.job_id,
                        action_attempt_id: self.action_attempt_id,
                        process: request.process,
                        execution_workspace_root: None,
                    };
                    self.manager
                        .prepare(&durable, self.attempt_prepared_at_ms)
                        .and_then(|_| self.manager.launch(durable.job_id, self.observed_at_ms))
                        .and_then(to_json)
                }
                PROCESS_JOB_STATUS_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobStatusRequest>(proposal.input.clone())?;
                    self.manager
                        .reconcile(request.job_id, self.observed_at_ms)
                        .and_then(to_json)
                }
                PROCESS_JOB_CANCEL_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<ProcessJobCancelRequest>(proposal.input.clone())?;
                    self.manager
                        .cancel(request.job_id, self.observed_at_ms)
                        .and_then(to_json)
                }
                _ => return Err(DurableProcessJobToolExecutorError::AttemptMismatch),
            };
            match result {
                Ok(output) => {
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "Worker request observed; running/prepared means pending, only a retained result proves process completion",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "durable background process operation did not complete",
                    json!({
                        "error_code": error.code(),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

impl ActionReconciler for DurableProcessJobToolExecutor<'_> {
    type Error = DurableProcessJobToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        if proposal.action_kind == super::unified::JOB {
            return self.unified(proposal, true);
        }
        let job_id = match proposal.action_kind.as_str() {
            PROCESS_JOB_START_TOOL => {
                crate::decode_tool_arguments::<ProcessJobStartRequest>(proposal.input.clone())?.job_id
            }
            PROCESS_JOB_STATUS_TOOL => {
                crate::decode_tool_arguments::<ProcessJobStatusRequest>(proposal.input.clone())?.job_id
            }
            PROCESS_JOB_CANCEL_TOOL => {
                crate::decode_tool_arguments::<ProcessJobCancelRequest>(proposal.input.clone())?.job_id
            }
            _ => return Err(DurableProcessJobToolExecutorError::AttemptMismatch),
        };
        match self.manager.reconcile(job_id, self.observed_at_ms) {
            Ok(receipt) => {
                let operation_observed = match proposal.action_kind.as_str() {
                    PROCESS_JOB_START_TOOL => receipt.state != super::DurableProcessState::Prepared,
                    PROCESS_JOB_CANCEL_TOOL => !matches!(
                        receipt.state,
                        super::DurableProcessState::Prepared
                            | super::DurableProcessState::Running
                            | super::DurableProcessState::CancellationRequested
                    ),
                    PROCESS_JOB_STATUS_TOOL => true,
                    _ => false,
                };
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    if operation_observed {
                        ActionStatus::Passed
                    } else {
                        ActionStatus::Failed
                    },
                    if operation_observed {
                        "durable process operation recovered from exact external state"
                    } else {
                        "durable process operation was not proven by external state"
                    },
                    output,
                )
            }
            Err(error) => self.observation(
                proposal,
                ActionStatus::Failed,
                "durable process operation could not be recovered from external state",
                json!({
                    "error_code": error.code(),
                    "message": error.to_string(),
                }),
            ),
        }
    }
}

/// Durable process-job execution that is fail-closed against the canonical
/// Stage 6 action-attempt and checkpoint ledger.
pub struct LedgerBoundDurableProcessJobToolExecutor<'a> {
    manager: &'a LinuxDurableProcessManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    memory: &'a mut MemoryStore,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    observed_at_ms: i64,
}

impl<'a> LedgerBoundDurableProcessJobToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a LinuxDurableProcessManager,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        memory: &'a mut MemoryStore,
        attempt: PinnedToolAttempt,
        action_attempt_id: ActionAttemptId,
        observed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            memory,
            attempt,
            action_attempt_id,
            observed_at_ms,
        }
    }

    fn authority(
        &self,
        proposal: &ActionProposal,
        enforce_deadline: bool,
    ) -> Result<ActionAttemptExecutionAuthority, DurableProcessJobToolExecutorError> {
        let pin = ActionAttemptExecutionPin {
            attempt_id: self.action_attempt_id,
            controller_action_id: self.attempt.action_id,
            tool_name: self.attempt.tool.descriptor.name.to_string(),
            catalog_revision: self.attempt.catalog_revision,
            runtime_profile_evidence_sha256: self.attempt.runtime_profile_evidence_sha256,
            tool_descriptor_sha256: json_digest(&self.attempt.tool.descriptor)?,
            input_schema_sha256: self.attempt.tool.input_schema_sha256,
            arguments_sha256: self.attempt.arguments_sha256,
            capability_grants_sha256: json_digest(&self.attempt.required_grants)?,
            configuration_sha256: self.attempt.configuration_sha256,
            isolation_profile_sha256: self.attempt.isolation_profile_sha256,
            retry_safety: proposal.retry_safety,
        };
        let authority = self.memory.authorize_action_attempt_execution(&pin)?;
        let validator = DurableProcessJobToolExecutor::new(
            self.manager,
            self.evidence,
            self.catalog,
            self.attempt.clone(),
            self.action_attempt_id,
            authority.attempt.prepared_at_ms,
            self.observed_at_ms,
        );
        validator.validate(proposal)?;
        if proposal.action_id != authority.attempt.controller_action_id
            || self.observed_at_ms < authority.attempt.prepared_at_ms
            || (enforce_deadline && self.observed_at_ms > authority.attempt.hard_deadline_at_ms)
        {
            return Err(DurableProcessJobToolExecutorError::AttemptMismatch);
        }
        Ok(authority)
    }

    fn advance_from_observation(
        &mut self,
        proposal: &ActionProposal,
        observation: &ActionObservation,
    ) -> Result<(), DurableProcessJobToolExecutorError> {
        let output_evidence_sha256 = observation
            .evidence_sha256
            .ok_or(DurableProcessJobToolExecutorError::AttemptEvidenceMissing)?;
        self.evidence.verify(output_evidence_sha256)?;
        let result_sha256 = retain_action_observation(self.evidence, observation)?;
        let mut authority = self.authority(proposal, false)?;
        if authority.head.state == ActionAttemptState::Prepared {
            if self.observed_at_ms > authority.attempt.hard_deadline_at_ms {
                self.memory.transition_action_attempt(
                    &ActionAttemptTransition {
                        event_id: EventId::new(),
                        attempt_id: self.action_attempt_id,
                        expected_state: ActionAttemptState::Prepared,
                        expected_event_count: authority.head.event_count,
                        state: ActionAttemptState::Quarantined,
                        occurred_at_ms: self.observed_at_ms,
                        result_sha256: Some(result_sha256),
                        evidence_sha256: result_sha256,
                        rationale:
                            "external process state was observed only after the attempt deadline"
                                .into(),
                    },
                    self.evidence,
                )?;
                return Ok(());
            }
            let launched = self.memory.transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id: self.action_attempt_id,
                    expected_state: ActionAttemptState::Prepared,
                    expected_event_count: authority.head.event_count,
                    state: ActionAttemptState::Launched,
                    occurred_at_ms: self.observed_at_ms,
                    result_sha256: None,
                    evidence_sha256: result_sha256,
                    rationale:
                        "controller retained the exact durable process invocation observation"
                            .into(),
                },
                self.evidence,
            )?;
            authority.head = launched.head;
        }
        if authority.head.state == ActionAttemptState::Launched {
            let state = match observation.status {
                ActionStatus::Passed => ActionAttemptState::Observed,
                ActionStatus::Failed => ActionAttemptState::Failed,
                ActionStatus::Denied => {
                    return Err(DurableProcessJobToolExecutorError::AttemptMismatch);
                }
            };
            self.memory.transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id: self.action_attempt_id,
                    expected_state: ActionAttemptState::Launched,
                    expected_event_count: authority.head.event_count,
                    state,
                    occurred_at_ms: self.observed_at_ms,
                    result_sha256: Some(result_sha256),
                    evidence_sha256: result_sha256,
                    rationale:
                        "controller bound the durable process result to the exact action attempt"
                            .into(),
                },
                self.evidence,
            )?;
            return Ok(());
        }
        let expected_status = match authority.head.state {
            ActionAttemptState::Observed
            | ActionAttemptState::Verified
            | ActionAttemptState::Settled => ActionStatus::Passed,
            ActionAttemptState::Failed
            | ActionAttemptState::Cancelled
            | ActionAttemptState::TimedOut
            | ActionAttemptState::Quarantined => ActionStatus::Failed,
            ActionAttemptState::Prepared | ActionAttemptState::Launched => {
                return Err(DurableProcessJobToolExecutorError::AttemptStateMismatch);
            }
        };
        if authority.head.result_sha256 != Some(result_sha256)
            || observation.status != expected_status
        {
            return Err(DurableProcessJobToolExecutorError::AttemptStateMismatch);
        }
        Ok(())
    }

    fn retained_observation(
        &self,
        proposal: &ActionProposal,
        authority: &ActionAttemptExecutionAuthority,
    ) -> Result<ActionObservation, DurableProcessJobToolExecutorError> {
        let result_sha256 = authority
            .head
            .result_sha256
            .ok_or(DurableProcessJobToolExecutorError::AttemptEvidenceMissing)?;
        let receipt = self.evidence.verify(result_sha256)?;
        let observation: ActionObservation = serde_json::from_slice(&fs::read(receipt.path)?)?;
        let status = match authority.head.state {
            ActionAttemptState::Observed
            | ActionAttemptState::Verified
            | ActionAttemptState::Settled => ActionStatus::Passed,
            ActionAttemptState::Failed
            | ActionAttemptState::Cancelled
            | ActionAttemptState::TimedOut
            | ActionAttemptState::Quarantined => ActionStatus::Failed,
            ActionAttemptState::Prepared | ActionAttemptState::Launched => {
                return Err(DurableProcessJobToolExecutorError::AttemptStateMismatch);
            }
        };
        if observation.action_id != proposal.action_id || observation.status != status {
            return Err(DurableProcessJobToolExecutorError::AttemptStateMismatch);
        }
        self.evidence.verify(
            observation
                .evidence_sha256
                .ok_or(DurableProcessJobToolExecutorError::AttemptEvidenceMissing)?,
        )?;
        if status == ActionStatus::Passed {
            self.catalog
                .validate_output(&self.attempt, &observation.output)?;
        }
        Ok(observation)
    }
}

impl ToolExecutor for LedgerBoundDurableProcessJobToolExecutor<'_> {
    type Error = DurableProcessJobToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, true)?;
        if authority.head.state != ActionAttemptState::Prepared {
            return Err(DurableProcessJobToolExecutorError::AttemptStateMismatch);
        }
        let mut executor = DurableProcessJobToolExecutor::new(
            self.manager,
            self.evidence,
            self.catalog,
            self.attempt.clone(),
            self.action_attempt_id,
            authority.attempt.prepared_at_ms,
            self.observed_at_ms,
        );
        let observation = executor.execute(proposal)?;
        self.advance_from_observation(proposal, &observation)?;
        Ok(observation)
    }
}

impl ActionReconciler for LedgerBoundDurableProcessJobToolExecutor<'_> {
    type Error = DurableProcessJobToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, false)?;
        if !matches!(
            authority.head.state,
            ActionAttemptState::Prepared | ActionAttemptState::Launched
        ) {
            return self.retained_observation(proposal, &authority);
        }
        let mut reconciler = DurableProcessJobToolExecutor::new(
            self.manager,
            self.evidence,
            self.catalog,
            self.attempt.clone(),
            self.action_attempt_id,
            authority.attempt.prepared_at_ms,
            self.observed_at_ms,
        );
        let mut observation = reconciler.reconcile(proposal)?;
        if authority.head.state == ActionAttemptState::Prepared
            && self.observed_at_ms > authority.attempt.hard_deadline_at_ms
        {
            observation.status = ActionStatus::Failed;
            observation.summary =
                "external process state was quarantined after the action-attempt deadline".into();
        }
        self.advance_from_observation(proposal, &observation)?;
        Ok(observation)
    }
}

fn json_digest<T: serde::Serialize>(value: &T) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn retain_action_observation(
    evidence: &EvidenceStore,
    observation: &ActionObservation,
) -> Result<Sha256Digest, DurableProcessJobToolExecutorError> {
    Ok(evidence
        .put_bytes(&serde_json::to_vec(observation)?)?
        .sha256)
}

fn to_json<T: serde::Serialize>(value: T) -> Result<Value, DurableProcessError> {
    serde_json::to_value(value).map_err(DurableProcessError::from)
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
pub enum DurableProcessJobToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned durable process-job attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("durable process-job arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("durable process-job evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("Stage 6 action-attempt authorization or transition failed: {0}")]
    Memory(#[from] MemoryStoreError),
    #[error("Stage 6 action-attempt evidence is missing")]
    AttemptEvidenceMissing,
    #[error("Stage 6 action-attempt state does not match this execution")]
    AttemptStateMismatch,
    #[error("retained Stage 6 action-attempt evidence could not be read: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::{bind_uuid_v7_job_id, retain_action_observation, strip_rust_numeric_formats};
    use crate::process::ProcessJobStartRequest;
    use local_ai_controller::{ActionObservation, ActionStatus};
    use local_ai_core::{ActionId, ToolSchemaLimits, ToolSchemaValidator};
    use local_ai_store::EvidenceStore;
    use serde_json::json;
    use std::fs;

    #[test]
    fn durable_job_schema_requires_uuid_v7() {
        let mut schema = serde_json::to_value(schemars::schema_for!(ProcessJobStartRequest))
            .expect("encode real process-job schema");
        strip_rust_numeric_formats(&mut schema);
        bind_uuid_v7_job_id(&mut schema);
        assert_eq!(
            schema.pointer("/properties/job_id/pattern"),
            Some(&json!(
                "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
            ))
        );
        let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default())
            .expect("compile UUIDv7-bound schema");
        let mut arguments = json!({
            "job_id": "0195d7ee-6f32-7c9f-8f25-65ccfe82e7ad",
            "process": {
                "program": "bash",
                "arguments": ["-c", "true"],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 1000
            }
        });
        validator.validate(&arguments).expect("UUIDv7 is admitted");
        arguments["job_id"] = json!("3f7c9a2e-8b41-4d5a-9c3e-2f6b8d0a1c7e");
        assert!(
            validator.validate(&arguments).is_err(),
            "the UUIDv4 shape from R4 must be rejected before runtime"
        );
    }

    #[test]
    fn durable_job_result_retains_the_complete_action_observation() {
        let root = tempfile::tempdir().expect("evidence root");
        let evidence = EvidenceStore::open(root.path()).expect("evidence store");
        let output = json!({"error_code": "invalid_request"});
        let output_evidence = evidence
            .put_bytes(&serde_json::to_vec(&output).expect("encode output"))
            .expect("retain output");
        let observation = ActionObservation {
            action_id: ActionId::new(),
            status: ActionStatus::Failed,
            summary: "durable process request failed".into(),
            output,
            evidence_sha256: Some(output_evidence.sha256),
        };

        let retained = retain_action_observation(&evidence, &observation)
            .expect("retain complete observation");
        assert_ne!(retained, output_evidence.sha256);
        let receipt = evidence.verify(retained).expect("verify observation");
        let decoded: ActionObservation =
            serde_json::from_slice(&fs::read(receipt.path).expect("read retained observation"))
                .expect("decode retained observation");
        assert_eq!(decoded, observation);
    }
}
