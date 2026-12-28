use super::{
    DurableTerminalCommand, DurableTerminalCommandKind, DurableTerminalError,
    DurableTerminalOutcome, DurableTerminalReceipt, DurableTerminalStartRequest,
    DurableTerminalState, LinuxDurableTerminalManager, ProcessToolIdentity,
    TERMINAL_SESSION_CANCEL_TOOL, TERMINAL_SESSION_OBSERVE_TOOL, TERMINAL_SESSION_RESIZE_TOOL,
    TERMINAL_SESSION_START_TOOL, TERMINAL_SESSION_WRITE_TOOL, TerminalSessionObserveRequest,
    TerminalSessionResizeRequest, TerminalSessionStartRequest, TerminalSessionWriteRequest,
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

/// Build the normal `terminal.session.*` surface on the restart-adoptable
/// systemd/PTY broker rather than the older controller-process-bound manager.
pub fn durable_terminal_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &LinuxDurableTerminalManager,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    let programs = manager
        .profile()
        .process_profile
        .programs
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    registrations(
        identity,
        &programs,
        manager.profile().supervisor.sha256,
        manager.profile().process_profile.maximum_timeout_ms,
    )
}

fn registrations(
    identity: &ProcessToolIdentity,
    programs: &[String],
    supervisor_sha256: Sha256Digest,
    maximum_timeout_ms: u64,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    let mut registrations = vec![
        registration::<TerminalSessionStartRequest>(
            TERMINAL_SESSION_START_TOOL,
            "Start restart-adoptable interactive terminal",
            "Start an offline process in a terminal and return terminal_session_id with initial output/status while the program continues. Use for a persistent shell or server when input/PTY is needed. The session ends when its program exits; a batch such as bash -c is finite. New sessions have fresh /tmp; workspace files persist. Observe returns final output after exit; a platform restart adopts the same session.",
            vec!["terminal", "interactive", "durable", "restart", "pty"],
            vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
            identity,
            supervisor_sha256,
            Some(programs),
        )?,
        registration::<TerminalSessionObserveRequest>(
            TERMINAL_SESSION_OBSERVE_TOOL,
            "Observe restart-adoptable terminal",
            "Read current output and process status using terminal_session_id, without sending input.",
            vec!["terminal", "observe", "durable", "output", "status"],
            vec![EffectClass::ReadOnly],
            identity,
            supervisor_sha256,
            None,
        )?,
        registration::<TerminalSessionWriteRequest>(
            TERMINAL_SESSION_WRITE_TOOL,
            "Write to restart-adoptable terminal",
            "Send nonempty input to a running terminal_session_id; submit=true appends Enter. Observe reads output and final status without input.",
            vec!["terminal", "input", "durable", "stdin", "submit"],
            vec![EffectClass::ProcessControl],
            identity,
            supervisor_sha256,
            None,
        )?,
        registration::<TerminalSessionResizeRequest>(
            TERMINAL_SESSION_RESIZE_TOOL,
            "Resize restart-adoptable terminal",
            "Set rows and columns for the running terminal_session_id.",
            vec!["terminal", "resize", "durable", "tui", "dimensions"],
            vec![EffectClass::ProcessControl],
            identity,
            supervisor_sha256,
            None,
        )?,
        registration::<TerminalSessionObserveRequest>(
            TERMINAL_SESSION_CANCEL_TOOL,
            "Cancel restart-adoptable terminal",
            "Stop terminal_session_id and its process group; return final output and termination status.",
            vec!["terminal", "cancel", "durable", "stop", "cleanup"],
            vec![EffectClass::ProcessControl],
            identity,
            supervisor_sha256,
            None,
        )?,
    ];
    // Bind admission to this exact runtime before an action or session is pinned.
    let timeout = registrations[0]
        .input_schema
        .pointer_mut("/$defs/ProcessRunRequest/properties/timeout_ms")
        .expect("terminal start embeds the process timeout");
    timeout["minimum"] = json!(1);
    timeout["maximum"] = json!(maximum_timeout_ms);
    timeout["description"] = json!(format!(
        "Process lifetime in milliseconds, from 1 through {maximum_timeout_ms}."
    ));
    registrations.push(super::unified::registration(registrations[0].clone(), true));
    Ok(registrations)
}

#[allow(clippy::too_many_arguments)]
fn registration<I: JsonSchema>(
    name: &str,
    title: &str,
    summary: &str,
    keywords: Vec<&str>,
    effects: Vec<EffectClass>,
    identity: &ProcessToolIdentity,
    supervisor_sha256: Sha256Digest,
    programs: Option<&[String]>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in durable-terminal capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(DurableTerminalReceipt))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    // The durable manager validates UUIDv7 before any launch or command effect.
    // The shared request types also serve the legacy terminal adapter, so bind
    // this provider's existing constraint at its exact registration boundary.
    let session_id = input_schema
        .pointer_mut("/properties/terminal_session_id")
        .expect("every durable terminal request has a session identity");
    session_id["pattern"] = serde_json::json!(
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
    );
    session_id["description"] = serde_json::json!(
        "UUIDv7 session identity (the third group starts with 7). Start uses a fresh ID; later operations reuse that same returned terminal_session_id. UUIDv4 is rejected by the durable runtime."
    );
    if matches!(name, TERMINAL_SESSION_START_TOOL | TERMINAL_SESSION_RESIZE_TOOL) {
        // Zero dimensions have always been rejected by the durable manager.
        // Reject them at input admission, before reserving a worker handle.
        for field in ["rows", "columns"] {
            input_schema["properties"][field]["minimum"] = json!(1);
        }
    }
    if name == TERMINAL_SESSION_WRITE_TOOL {
        // Match this durable provider's existing command validation without
        // narrowing the shared legacy request, which supports blank submission.
        let input = input_schema
            .pointer_mut("/properties/input")
            .expect("terminal write has an input property");
        input["minLength"] = json!(1);
        input["description"] = json!(
            "Nonempty UTF-8 input; submit=true appends a line feed. Use terminal.session.observe to read output or status without input."
        );
    }
    if let Some(programs) = programs {
        bind_program_names(&mut input_schema, programs);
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
            runtime_sha256: Some(supervisor_sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

fn bind_program_names(schema: &mut Value, programs: &[String]) {
    let Some(program) = schema
        .pointer_mut("/$defs/ProcessRunRequest/properties/program")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    program.insert(
        "enum".into(),
        Value::Array(programs.iter().cloned().map(Value::String).collect()),
    );
}

/// One action executor over the exact restart-adoptable terminal backend.
pub struct DurableTerminalToolExecutor<'a> {
    manager: &'a LinuxDurableTerminalManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    attempt_prepared_at_ms: i64,
    observed_at_ms: i64,
}

impl<'a> DurableTerminalToolExecutor<'a> {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        manager: &'a LinuxDurableTerminalManager,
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

    fn validate(&self, proposal: &ActionProposal) -> Result<(), DurableTerminalToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !matches!(
                proposal.action_kind.as_str(),
                TERMINAL_SESSION_START_TOOL
                    | TERMINAL_SESSION_OBSERVE_TOOL
                    | TERMINAL_SESSION_WRITE_TOOL
                    | TERMINAL_SESSION_RESIZE_TOOL
                | TERMINAL_SESSION_CANCEL_TOOL
                | super::unified::TERMINAL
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
            return Err(DurableTerminalToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn unified(&self, proposal: &ActionProposal, recovering: bool) -> Result<ActionObservation, DurableTerminalToolExecutorError> {
        match super::unified::terminal(self.manager, &proposal.input, proposal.action_id,
            self.action_attempt_id, self.attempt_prepared_at_ms, self.observed_at_ms, recovering) {
            Ok(output) => {
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(proposal, ActionStatus::Passed, "terminal worker operation completed", output)
            }
            Err(failure) if failure.message == "reconciliation_pending" => Err(DurableTerminalToolExecutorError::ReconciliationPending),
            Err(failure) => self.observation(proposal, ActionStatus::Failed,
                "terminal worker operation did not complete", failure.output()),
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, DurableTerminalToolExecutorError> {
        let evidence = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(evidence.sha256),
        })
    }

    fn command_id(proposal: &ActionProposal) -> EventId {
        EventId::from_uuid(proposal.action_id.as_uuid())
    }

    fn execute_operation(
        &self,
        proposal: &ActionProposal,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        match proposal.action_kind.as_str() {
            TERMINAL_SESSION_START_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionStartRequest>(proposal.input.clone())?;
                let durable = DurableTerminalStartRequest {
                    terminal_session_id: request.terminal_session_id,
                    action_attempt_id: self.action_attempt_id,
                    process: request.process,
                    rows: request.rows,
                    columns: request.columns,
                };
                self.manager
                    .prepare(&durable, self.attempt_prepared_at_ms)
                    .and_then(|_| {
                        self.manager
                            .launch(durable.terminal_session_id, self.observed_at_ms)
                    })
            }
            TERMINAL_SESSION_OBSERVE_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                self.manager
                    .reconcile(request.terminal_session_id, self.observed_at_ms)
            }
            TERMINAL_SESSION_WRITE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionWriteRequest>(proposal.input.clone())?;
                self.manager.command(
                    request.terminal_session_id,
                    Self::command_id(proposal),
                    DurableTerminalCommandKind::Write {
                        input: request.input,
                        submit: request.submit,
                    },
                    self.attempt_prepared_at_ms,
                )
            }
            TERMINAL_SESSION_RESIZE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionResizeRequest>(proposal.input.clone())?;
                self.manager.command(
                    request.terminal_session_id,
                    Self::command_id(proposal),
                    DurableTerminalCommandKind::Resize {
                        rows: request.rows,
                        columns: request.columns,
                    },
                    self.attempt_prepared_at_ms,
                )
            }
            TERMINAL_SESSION_CANCEL_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                self.manager.command(
                    request.terminal_session_id,
                    Self::command_id(proposal),
                    DurableTerminalCommandKind::Cancel,
                    self.attempt_prepared_at_ms,
                )
            }
            _ => Err(DurableTerminalError::InvalidRequest),
        }
    }

    fn reconcile_operation(
        &self,
        proposal: &ActionProposal,
    ) -> Result<ReconciledTerminalOperation, DurableTerminalToolExecutorError> {
        match proposal.action_kind.as_str() {
            TERMINAL_SESSION_START_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionStartRequest>(proposal.input.clone())?;
                let receipt = self
                    .manager
                    .reconcile(request.terminal_session_id, self.observed_at_ms)?;
                Ok(ReconciledTerminalOperation {
                    observed: receipt.state != DurableTerminalState::Prepared,
                    receipt,
                })
            }
            TERMINAL_SESSION_OBSERVE_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                Ok(ReconciledTerminalOperation {
                    receipt: self
                        .manager
                        .reconcile(request.terminal_session_id, self.observed_at_ms)?,
                    observed: true,
                })
            }
            TERMINAL_SESSION_WRITE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionWriteRequest>(proposal.input.clone())?;
                self.reconcile_command(
                    request.terminal_session_id,
                    proposal,
                    &DurableTerminalCommandKind::Write {
                        input: request.input,
                        submit: request.submit,
                    },
                )
            }
            TERMINAL_SESSION_RESIZE_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionResizeRequest>(proposal.input.clone())?;
                self.reconcile_command(
                    request.terminal_session_id,
                    proposal,
                    &DurableTerminalCommandKind::Resize {
                        rows: request.rows,
                        columns: request.columns,
                    },
                )
            }
            TERMINAL_SESSION_CANCEL_TOOL => {
                let request = serde_json::from_value::<TerminalSessionObserveRequest>(
                    proposal.input.clone(),
                )?;
                self.reconcile_command(
                    request.terminal_session_id,
                    proposal,
                    &DurableTerminalCommandKind::Cancel,
                )
            }
            _ => Err(DurableTerminalToolExecutorError::AttemptMismatch),
        }
    }

    fn reconcile_command(
        &self,
        terminal_session_id: local_ai_core::TerminalSessionId,
        proposal: &ActionProposal,
        command: &DurableTerminalCommandKind,
    ) -> Result<ReconciledTerminalOperation, DurableTerminalToolExecutorError> {
        let (command, receipt) = self.manager.reconcile_command(
            terminal_session_id,
            Self::command_id(proposal),
            command,
            self.attempt_prepared_at_ms,
            self.observed_at_ms,
        )?;
        if command_applied(&command, &receipt) {
            Ok(ReconciledTerminalOperation {
                receipt,
                observed: true,
            })
        } else if receipt.state == DurableTerminalState::Running {
            Err(DurableTerminalToolExecutorError::ReconciliationPending)
        } else {
            Ok(ReconciledTerminalOperation {
                receipt,
                observed: false,
            })
        }
    }
}

struct ReconciledTerminalOperation {
    receipt: DurableTerminalReceipt,
    observed: bool,
}

impl ToolExecutor for DurableTerminalToolExecutor<'_> {
    type Error = DurableTerminalToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        if proposal.action_kind == super::unified::TERMINAL { return self.unified(proposal, false); }
        match self.execute_operation(proposal) {
            Ok(receipt) => {
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "durable terminal operation completed",
                    output,
                )
            }
            Err(error) => {
                let mut output = json!({
                    "error_code": error.code(),
                    "message": error.to_string(),
                });
                if matches!(&error, DurableTerminalError::SessionNotRunning)
                    && let Ok(id) = serde_json::from_value(proposal.input["terminal_session_id"].clone())
                    && let Ok(receipt) = self.manager.reconcile(id, self.observed_at_ms)
                {
                    output["current_session"] = serde_json::to_value(receipt)?;
                    output["recovery"] = json!("This session no longer accepts input. Observe reads its retained result; start creates another process.");
                }
                self.observation(proposal, ActionStatus::Failed,
                    "durable terminal operation did not complete", output)
            }
        }
    }
}

impl ActionReconciler for DurableTerminalToolExecutor<'_> {
    type Error = DurableTerminalToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        if proposal.action_kind == super::unified::TERMINAL { return self.unified(proposal, true); }
        match self.reconcile_operation(proposal) {
            Ok(reconciled) => {
                let output = serde_json::to_value(reconciled.receipt)?;
                if reconciled.observed {
                    self.catalog.validate_output(&self.attempt, &output)?;
                }
                self.observation(
                    proposal,
                    if reconciled.observed {
                        ActionStatus::Passed
                    } else {
                        ActionStatus::Failed
                    },
                    if reconciled.observed {
                        "durable terminal operation recovered from exact external state"
                    } else {
                        "durable terminal operation was not proven by external state"
                    },
                    output,
                )
            }
            Err(DurableTerminalToolExecutorError::Terminal(error)) => self.observation(
                proposal,
                ActionStatus::Failed,
                "durable terminal operation could not be recovered from external state",
                json!({
                    "error_code": error.code(),
                    "message": error.to_string(),
                }),
            ),
            Err(error) => Err(error),
        }
    }
}

/// Durable terminal execution that is fail-closed against the canonical
/// Stage 6 action-attempt and checkpoint ledger.
pub struct LedgerBoundDurableTerminalToolExecutor<'a> {
    manager: &'a LinuxDurableTerminalManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    memory: &'a mut MemoryStore,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    observed_at_ms: i64,
}

impl<'a> LedgerBoundDurableTerminalToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a LinuxDurableTerminalManager,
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
    ) -> Result<ActionAttemptExecutionAuthority, DurableTerminalToolExecutorError> {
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
        let validator = DurableTerminalToolExecutor::new(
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
            return Err(DurableTerminalToolExecutorError::AttemptMismatch);
        }
        Ok(authority)
    }

    fn advance_from_observation(
        &mut self,
        proposal: &ActionProposal,
        observation: &ActionObservation,
    ) -> Result<(), DurableTerminalToolExecutorError> {
        let output_evidence_sha256 = observation
            .evidence_sha256
            .ok_or(DurableTerminalToolExecutorError::AttemptEvidenceMissing)?;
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
                            "external terminal state was observed only after the attempt deadline"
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
                    rationale: "controller retained the exact durable terminal observation".into(),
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
                    return Err(DurableTerminalToolExecutorError::AttemptMismatch);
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
                        "controller bound the durable terminal result to the exact action attempt"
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
                return Err(DurableTerminalToolExecutorError::AttemptStateMismatch);
            }
        };
        if authority.head.result_sha256 != Some(result_sha256)
            || observation.status != expected_status
        {
            return Err(DurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        Ok(())
    }

    fn retained_observation(
        &self,
        proposal: &ActionProposal,
        authority: &ActionAttemptExecutionAuthority,
    ) -> Result<ActionObservation, DurableTerminalToolExecutorError> {
        let result_sha256 = authority
            .head
            .result_sha256
            .ok_or(DurableTerminalToolExecutorError::AttemptEvidenceMissing)?;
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
                return Err(DurableTerminalToolExecutorError::AttemptStateMismatch);
            }
        };
        if observation.action_id != proposal.action_id || observation.status != status {
            return Err(DurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        self.evidence.verify(
            observation
                .evidence_sha256
                .ok_or(DurableTerminalToolExecutorError::AttemptEvidenceMissing)?,
        )?;
        if status == ActionStatus::Passed {
            self.catalog
                .validate_output(&self.attempt, &observation.output)?;
        }
        Ok(observation)
    }
}

impl ToolExecutor for LedgerBoundDurableTerminalToolExecutor<'_> {
    type Error = DurableTerminalToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, true)?;
        if authority.head.state != ActionAttemptState::Prepared {
            return Err(DurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        let mut executor = DurableTerminalToolExecutor::new(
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

impl ActionReconciler for LedgerBoundDurableTerminalToolExecutor<'_> {
    type Error = DurableTerminalToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, false)?;
        if !matches!(
            authority.head.state,
            ActionAttemptState::Prepared | ActionAttemptState::Launched
        ) {
            return self.retained_observation(proposal, &authority);
        }
        let mut reconciler = DurableTerminalToolExecutor::new(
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
                "external terminal state was quarantined after the action-attempt deadline".into();
        }
        self.advance_from_observation(proposal, &observation)?;
        Ok(observation)
    }
}

pub(super) fn command_applied(command: &DurableTerminalCommand, receipt: &DurableTerminalReceipt) -> bool {
    receipt_command_sequence(receipt).is_some_and(|sequence| sequence >= command.sequence)
}

fn receipt_command_sequence(receipt: &DurableTerminalReceipt) -> Option<u64> {
    match receipt.result.as_ref().map(|result| &result.outcome) {
        Some(DurableTerminalOutcome::Terminal(exit)) => Some(exit.applied_sequence),
        Some(DurableTerminalOutcome::Failure(_)) => None,
        None => receipt
            .projection
            .as_ref()
            .map(|projection| projection.applied_sequence),
    }
}

fn json_digest<T: serde::Serialize>(value: &T) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn retain_action_observation(
    evidence: &EvidenceStore,
    observation: &ActionObservation,
) -> Result<Sha256Digest, DurableTerminalToolExecutorError> {
    Ok(evidence
        .put_bytes(&serde_json::to_vec(observation)?)?
        .sha256)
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
pub enum DurableTerminalToolExecutorError {
    #[error("action does not match its exact pinned durable terminal attempt")]
    AttemptMismatch,
    #[error("durable terminal command exists but has not reached an authoritative acknowledgement")]
    ReconciliationPending,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("durable terminal arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("durable terminal evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("durable terminal operation failed: {0}")]
    Terminal(#[from] DurableTerminalError),
    #[error("Stage 6 action-attempt authorization or transition failed: {0}")]
    Memory(#[from] MemoryStoreError),
    #[error("Stage 6 terminal action-attempt evidence is missing")]
    AttemptEvidenceMissing,
    #[error("Stage 6 terminal action-attempt state does not match this execution")]
    AttemptStateMismatch,
    #[error("retained Stage 6 terminal action-attempt evidence could not be read: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::{registrations, retain_action_observation};
    use crate::{
        ProcessToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState,
        ToolVersion,
    };
    use local_ai_controller::{ActionObservation, ActionStatus};
    use local_ai_core::{ActionId, Sha256Digest, ToolSchemaLimits};
    use local_ai_store::EvidenceStore;
    use serde_json::json;
    use std::fs;

    #[test]
    fn durable_terminal_result_retains_the_complete_action_observation() {
        let root = tempfile::tempdir().expect("evidence root");
        let evidence = EvidenceStore::open(root.path()).expect("evidence store");
        let output = json!({"error_code": "invalid_request"});
        let output_evidence = evidence
            .put_bytes(&serde_json::to_vec(&output).expect("encode output"))
            .expect("retain output");
        let observation = ActionObservation {
            action_id: ActionId::new(),
            status: ActionStatus::Failed,
            summary: "durable terminal request failed".into(),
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

    fn assert_durable_terminal_input_admission(
        validator: &local_ai_core::ToolSchemaValidator,
        input: &mut serde_json::Value,
    ) {
        for submit in [false, true] {
            input["input"] = json!("");
            input["submit"] = json!(submit);
            assert!(
                validator.validate(input).is_err(),
                "empty durable input must fail admission, including submit=true"
            );
            for text in ["pwd", "\n", "λ"] {
                input["input"] = json!(text);
                validator.validate(input).expect("nonempty terminal input");
            }
        }
        input["input"] = json!("pwd");
    }

    fn assert_start_timeout_admission(validator: &local_ai_core::ToolSchemaValidator, input: &mut serde_json::Value) {
        for timeout in [60_000, 120_000] {
            input["process"]["timeout_ms"] = json!(timeout);
            validator.validate(input).expect("authorized timeout");
        }
        for timeout in [0, 120_001] {
            input["process"]["timeout_ms"] = json!(timeout);
            assert!(validator.validate(input).is_err(), "timeout must fail admission");
        }
        input["process"]["timeout_ms"] = json!(30_000);
    }

    #[test]
    fn durable_terminal_registration_preserves_five_legacy_operations_and_adds_unified_surface() {
        let identity = ProcessToolIdentity {
            version: ToolVersion::parse("1.0.0").unwrap(),
            adapter_revision: "durable-terminal-v1".into(),
            adapter_sha256: Sha256Digest::hash(b"adapter"),
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualification")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: 1,
                detail: "durable terminal fixture".into(),
            },
        };
        let registrations = registrations(
            &identity,
            &["bash".into(), "cargo".into()],
            Sha256Digest::hash(b"supervisor"),
            120_000,
        )
        .expect("registrations");
        assert_eq!(registrations.len(), 6);
        let start = registrations
            .iter()
            .find(|registration| registration.descriptor.name.as_str() == "terminal.session.start")
            .expect("start registration");
        assert_eq!(
            start
                .input_schema
                .pointer("/$defs/ProcessRunRequest/properties/program/enum"),
            Some(&serde_json::json!(["bash", "cargo"]))
        );
        let valid_id = local_ai_core::TerminalSessionId::new();
        let unified = registrations.iter().find(|r| r.descriptor.name.as_str() == crate::unified::TERMINAL).unwrap();
        let unified_validator = local_ai_core::ToolSchemaValidator::compile(&unified.input_schema, ToolSchemaLimits::default()).unwrap();
        unified_validator.validate(&json!({"action":"use","target":"interactive","input":"","submit":true})).expect("Enter alone is one byte of terminal input");
        assert!(unified_validator.validate(&json!({"action":"use","target":"interactive","submit":true})).is_err());
        for registration in registrations.iter().filter(|r|r.descriptor.name.as_str()!=crate::unified::TERMINAL) {
            let mut input = serde_json::json!({"terminal_session_id": valid_id});
            match registration.descriptor.name.as_str() {
                super::TERMINAL_SESSION_START_TOOL => {
                    input["process"] = serde_json::json!({
                        "program": "bash", "arguments": ["-c", "pwd && python3 --version"],
                        "working_directory": ".", "environment": {}, "timeout_ms": 30_000
                    });
                    input["rows"] = serde_json::json!(40);
                    input["columns"] = serde_json::json!(160);
                }
                super::TERMINAL_SESSION_WRITE_TOOL => {
                    input["input"] = serde_json::json!("pwd");
                    input["submit"] = serde_json::json!(true);
                }
                super::TERMINAL_SESSION_RESIZE_TOOL => {
                    input["rows"] = serde_json::json!(40);
                    input["columns"] = serde_json::json!(160);
                }
                _ => {}
            }
            let validator = local_ai_core::ToolSchemaValidator::compile(
                &registration.input_schema,
                ToolSchemaLimits::default(),
            )
            .unwrap();
            validator
                .validate(&input)
                .expect("valid UUIDv7 must remain callable");
            if registration.descriptor.name.as_str() == super::TERMINAL_SESSION_WRITE_TOOL {
                assert_durable_terminal_input_admission(&validator, &mut input);
            }
            if matches!(registration.descriptor.name.as_str(), super::TERMINAL_SESSION_START_TOOL | super::TERMINAL_SESSION_RESIZE_TOOL) {
                for field in ["rows", "columns"] {
                    let original=input[field].clone();input[field]=json!(0);
                    assert!(validator.validate(&input).is_err(),"zero {field} must fail before worker reservation");
                    input[field]=json!(1);validator.validate(&input).expect("one cell dimension is valid");
                    input[field]=original;
                }
            }
            if registration.descriptor.name.as_str() == super::TERMINAL_SESSION_START_TOOL {
                assert_start_timeout_admission(&validator, &mut input);
            }
            for rejected in [
                "1a0b0c0d-0000-4000-8000-000000000001",
                "7c9f2e1a-4b6d-4e8f-9a3c-1d5b7e9f0a2c",
            ] {
                input["terminal_session_id"] = serde_json::json!(rejected);
                assert!(
                    validator.validate(&input).is_err(),
                    "the observed UUIDv4 requests must fail schema admission"
                );
            }
        }
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        for registration in registrations {
            catalog
                .register(registration)
                .expect("catalog registration");
        }
        assert_eq!(catalog.registrations().len(), 6);
    }
}
