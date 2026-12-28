use super::{WindowsDurableTerminalManager, WindowsDurableTerminalReceipt};
use crate::process::{
    DurableTerminalCommand, DurableTerminalCommandKind, DurableTerminalError,
    DurableTerminalOutcome, DurableTerminalStartRequest, DurableTerminalState, ProcessToolIdentity,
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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use thiserror::Error;

pub const TERMINAL_SESSION_START_TOOL: &str = "terminal.session.start";
pub const TERMINAL_SESSION_OBSERVE_TOOL: &str = "terminal.session.observe";
pub const TERMINAL_SESSION_WRITE_TOOL: &str = "terminal.session.write";
pub const TERMINAL_SESSION_RESIZE_TOOL: &str = "terminal.session.resize";
pub const TERMINAL_SESSION_CANCEL_TOOL: &str = "terminal.session.cancel";

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionStartRequest {
    pub terminal_session_id: local_ai_core::TerminalSessionId,
    pub process: crate::process::ProcessRunRequest,
    pub rows: u16,
    pub columns: u16,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionObserveRequest {
    pub terminal_session_id: local_ai_core::TerminalSessionId,
}
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionWriteRequest {
    pub terminal_session_id: local_ai_core::TerminalSessionId,
    pub input: String,
    /// Append native Enter after the exact UTF-8 input.
    pub submit: bool,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionResizeRequest {
    pub terminal_session_id: local_ai_core::TerminalSessionId,
    pub rows: u16,
    pub columns: u16,
}
// Registration projection only: runtime receipts remain the native manager's
// actual serialized value, with shared hashed projection/result records.
#[allow(dead_code)]
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
struct NativeReceiptSchema {
    version: u32,
    terminal_session_id: local_ai_core::TerminalSessionId,
    action_attempt_id: ActionAttemptId,
    request_sha256: Sha256Digest,
    configuration_sha256: Sha256Digest,
    state: DurableTerminalState,
    prepared_at_ms: i64,
    observed_at_ms: i64,
    supervisor: NativeSupervisorSchema,
    projection: Option<crate::process::DurableTerminalProjection>,
    result: Option<crate::process::DurableTerminalResult>,
    input_budget: Option<crate::process::DurableTerminalInputBudget>,
}
#[allow(dead_code)]
#[derive(JsonSchema)]
#[serde(deny_unknown_fields)]
struct NativeSupervisorSchema {
    launch_requested: bool,
    launch_claimed: bool,
    running: bool,
    interrupted: bool,
}

/// Build the normal `terminal.session.*` surface on the restart-adoptable
/// native Windows ConPTY broker. Limited mode is not advertised or executable;
/// retaining its configuration must not prevent the rest of a chat from opening.
pub fn windows_durable_terminal_tool_registrations(
    identity: &ProcessToolIdentity,
    manager: &WindowsDurableTerminalManager,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    if manager.profile().mode != crate::process::WindowsAccessMode::Full {
        return Ok(Vec::new());
    }
    let programs = manager
        .profile()
        .programs
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    registrations(
        identity,
        &programs,
        manager.profile().supervisor.sha256,
        local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS,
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
            "Start a native Windows program in a persistent terminal on the selected desktop project. Select an exposed program alias and argv explicitly: PowerShell uses arguments [-NoLogo,-NoProfile,-Command,SCRIPT]; CMD uses [/d,/c,SCRIPT]. A finite script ends its session. Return initial output/status while the program continues; observe retains final output and desktop-controller restart adopts the same process. Runs with the Windows account's permissions; inference location does not select the execution host.",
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
            "Stop terminal_session_id and its exact owned Windows process tree; return final output and termination status.",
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
    let mut compact = crate::process::unified_common::registration(registrations[0].clone(), true);
    compact.descriptor.summary=compact.descriptor.summary.replace("Only shell-process networking is offline; browser and research tools have separate network scopes: use research.select for public source text, or artifact.download then artifact.import for source archives/files; unpack imported archives in the workspace, not temporary /tmp.","Runs on the selected Windows desktop project with the Windows account's permissions. Choose a pinned native program alias and arguments explicitly; PowerShell uses [-NoLogo,-NoProfile,-Command,SCRIPT], CMD uses [/d,/c,SCRIPT]. Inference location does not select the execution host. Native Enter uses carriage return.");
    for field in ["rows", "columns"] {
        compact.input_schema["properties"][field]["maximum"] = json!(i16::MAX);
    }
    registrations.push(compact);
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
    let mut output_schema = serde_json::to_value(schema_for!(NativeReceiptSchema))?;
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
    if matches!(
        name,
        TERMINAL_SESSION_START_TOOL | TERMINAL_SESSION_RESIZE_TOOL
    ) {
        // Zero dimensions have always been rejected by the durable manager.
        // Reject them at input admission, before reserving a worker handle.
        for field in ["rows", "columns"] {
            input_schema["properties"][field]["minimum"] = json!(1);
            input_schema["properties"][field]["maximum"] = json!(i16::MAX);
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
            "Nonempty UTF-8 input; submit=true appends native Enter (carriage return). Use terminal.session.observe to read output or status without input."
        );
    }
    if let Some(programs) = programs {
        bind_program_names(&mut input_schema, programs);
        input_schema["$defs"]["ProcessRunRequest"]["properties"]["working_directory"]["description"] = json!(
            "Relative directory inside the selected desktop project; . or null uses its root. This does not select the inference host."
        );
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
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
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
pub struct WindowsDurableTerminalToolExecutor<'a> {
    manager: &'a WindowsDurableTerminalManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    attempt_prepared_at_ms: i64,
    observed_at_ms: i64,
}

impl<'a> WindowsDurableTerminalToolExecutor<'a> {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        manager: &'a WindowsDurableTerminalManager,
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
    ) -> Result<(), WindowsDurableTerminalToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !matches!(
                proposal.action_kind.as_str(),
                TERMINAL_SESSION_START_TOOL
                    | TERMINAL_SESSION_OBSERVE_TOOL
                    | TERMINAL_SESSION_WRITE_TOOL
                    | TERMINAL_SESSION_RESIZE_TOOL
                    | TERMINAL_SESSION_CANCEL_TOOL
                    | crate::process::names::TERMINAL
            )
            || !self.action_attempt_id.is_v7()
            || self.attempt_prepared_at_ms <= 0
            || self.observed_at_ms < self.attempt_prepared_at_ms
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.manager.configuration_sha256()
            || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()?
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(self.manager.profile().supervisor.sha256)
        {
            return Err(WindowsDurableTerminalToolExecutorError::AttemptMismatch);
        }
        if self.evidence.root().canonicalize()?
            != self.manager.profile().evidence_root.canonicalize()?
        {
            return Err(WindowsDurableTerminalToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn unified(
        &self,
        proposal: &ActionProposal,
        recovering: bool,
    ) -> Result<ActionObservation, WindowsDurableTerminalToolExecutorError> {
        match crate::process::terminal_facade::windows_terminal(
            self.manager,
            &proposal.input,
            proposal.action_id,
            self.action_attempt_id,
            self.attempt_prepared_at_ms,
            self.observed_at_ms,
            recovering,
        ) {
            Ok(output) => {
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "terminal worker operation completed",
                    output,
                )
            }
            Err(failure) if failure.message == "reconciliation_pending" => {
                Err(WindowsDurableTerminalToolExecutorError::ReconciliationPending)
            }
            Err(failure) => self.observation(
                proposal,
                ActionStatus::Failed,
                "terminal worker operation did not complete",
                failure.output(),
            ),
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, WindowsDurableTerminalToolExecutorError> {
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
    ) -> Result<WindowsDurableTerminalReceipt, DurableTerminalError> {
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
    ) -> Result<ReconciledTerminalOperation, WindowsDurableTerminalToolExecutorError> {
        match proposal.action_kind.as_str() {
            TERMINAL_SESSION_START_TOOL => {
                let request =
                    serde_json::from_value::<TerminalSessionStartRequest>(proposal.input.clone())?;
                // Require an existing journal before comparing its exact start request.
                self.manager
                    .reconcile(request.terminal_session_id, self.observed_at_ms)?;
                self.manager.prepare(
                    &DurableTerminalStartRequest {
                        terminal_session_id: request.terminal_session_id,
                        action_attempt_id: self.action_attempt_id,
                        process: request.process,
                        rows: request.rows,
                        columns: request.columns,
                    },
                    self.attempt_prepared_at_ms,
                )?;
                let receipt = self
                    .manager
                    .reconcile(request.terminal_session_id, self.observed_at_ms)?;
                Ok(ReconciledTerminalOperation {
                    observed: start_observed(&receipt),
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
            _ => Err(WindowsDurableTerminalToolExecutorError::AttemptMismatch),
        }
    }

    fn reconcile_command(
        &self,
        terminal_session_id: local_ai_core::TerminalSessionId,
        proposal: &ActionProposal,
        command: &DurableTerminalCommandKind,
    ) -> Result<ReconciledTerminalOperation, WindowsDurableTerminalToolExecutorError> {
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
            Err(WindowsDurableTerminalToolExecutorError::ReconciliationPending)
        } else {
            Ok(ReconciledTerminalOperation {
                receipt,
                observed: false,
            })
        }
    }
}

struct ReconciledTerminalOperation {
    receipt: WindowsDurableTerminalReceipt,
    observed: bool,
}

impl ToolExecutor for WindowsDurableTerminalToolExecutor<'_> {
    type Error = WindowsDurableTerminalToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        if proposal.action_kind == crate::process::names::TERMINAL {
            return self.unified(proposal, false);
        }
        match self.execute_operation(proposal) {
            Ok(mut receipt) => {
                let applied = if matches!(
                    proposal.action_kind.as_str(),
                    TERMINAL_SESSION_WRITE_TOOL
                        | TERMINAL_SESSION_RESIZE_TOOL
                        | TERMINAL_SESSION_CANCEL_TOOL
                ) {
                    let reconciled = self.reconcile_operation(proposal)?;
                    if !reconciled.observed && receipt.state == DurableTerminalState::Running {
                        return Err(WindowsDurableTerminalToolExecutorError::ReconciliationPending);
                    }
                    receipt = reconciled.receipt;
                    reconciled.observed
                } else if proposal.action_kind == TERMINAL_SESSION_START_TOOL {
                    start_observed(&receipt)
                } else {
                    true
                };
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    if applied {
                        ActionStatus::Passed
                    } else {
                        ActionStatus::Failed
                    },
                    if applied {
                        "native terminal operation observed"
                    } else {
                        "native terminal effect was not proven; it was not replayed"
                    },
                    output,
                )
            }
            Err(error) => {
                let mut output = json!({
                    "error_code": error.code(),
                    "message": error.to_string(),
                });
                if matches!(&error, DurableTerminalError::SessionNotRunning)
                    && let Ok(id) =
                        serde_json::from_value(proposal.input["terminal_session_id"].clone())
                    && let Ok(receipt) = self.manager.reconcile(id, self.observed_at_ms)
                {
                    output["current_session"] = serde_json::to_value(receipt)?;
                    output["recovery"] = json!(
                        "This session no longer accepts input. Observe reads its retained result; start creates another process."
                    );
                }
                self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "durable terminal operation did not complete",
                    output,
                )
            }
        }
    }
}

impl ActionReconciler for WindowsDurableTerminalToolExecutor<'_> {
    type Error = WindowsDurableTerminalToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        if proposal.action_kind == crate::process::names::TERMINAL {
            return self.unified(proposal, true);
        }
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
            Err(WindowsDurableTerminalToolExecutorError::Terminal(error)) => self.observation(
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
pub struct LedgerBoundWindowsDurableTerminalToolExecutor<'a> {
    manager: &'a WindowsDurableTerminalManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    memory: &'a mut MemoryStore,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    observed_at_ms: i64,
}

impl<'a> LedgerBoundWindowsDurableTerminalToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a WindowsDurableTerminalManager,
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
    ) -> Result<ActionAttemptExecutionAuthority, WindowsDurableTerminalToolExecutorError> {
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
        let validator = WindowsDurableTerminalToolExecutor::new(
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
            return Err(WindowsDurableTerminalToolExecutorError::AttemptMismatch);
        }
        Ok(authority)
    }

    fn advance_from_observation(
        &mut self,
        proposal: &ActionProposal,
        observation: &ActionObservation,
    ) -> Result<(), WindowsDurableTerminalToolExecutorError> {
        let output_evidence_sha256 = observation
            .evidence_sha256
            .ok_or(WindowsDurableTerminalToolExecutorError::AttemptEvidenceMissing)?;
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
                    return Err(WindowsDurableTerminalToolExecutorError::AttemptMismatch);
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
                return Err(WindowsDurableTerminalToolExecutorError::AttemptStateMismatch);
            }
        };
        if authority.head.result_sha256 != Some(result_sha256)
            || observation.status != expected_status
        {
            return Err(WindowsDurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        Ok(())
    }

    fn retained_observation(
        &self,
        proposal: &ActionProposal,
        authority: &ActionAttemptExecutionAuthority,
    ) -> Result<ActionObservation, WindowsDurableTerminalToolExecutorError> {
        let result_sha256 = authority
            .head
            .result_sha256
            .ok_or(WindowsDurableTerminalToolExecutorError::AttemptEvidenceMissing)?;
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
                return Err(WindowsDurableTerminalToolExecutorError::AttemptStateMismatch);
            }
        };
        if observation.action_id != proposal.action_id || observation.status != status {
            return Err(WindowsDurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        self.evidence.verify(
            observation
                .evidence_sha256
                .ok_or(WindowsDurableTerminalToolExecutorError::AttemptEvidenceMissing)?,
        )?;
        if status == ActionStatus::Passed {
            self.catalog
                .validate_output(&self.attempt, &observation.output)?;
        }
        Ok(observation)
    }
}

impl ToolExecutor for LedgerBoundWindowsDurableTerminalToolExecutor<'_> {
    type Error = WindowsDurableTerminalToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, true)?;
        if authority.head.state != ActionAttemptState::Prepared {
            return Err(WindowsDurableTerminalToolExecutorError::AttemptStateMismatch);
        }
        let mut executor = WindowsDurableTerminalToolExecutor::new(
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

impl ActionReconciler for LedgerBoundWindowsDurableTerminalToolExecutor<'_> {
    type Error = WindowsDurableTerminalToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, false)?;
        if !matches!(
            authority.head.state,
            ActionAttemptState::Prepared | ActionAttemptState::Launched
        ) {
            return self.retained_observation(proposal, &authority);
        }
        let mut reconciler = WindowsDurableTerminalToolExecutor::new(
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

fn start_observed(receipt: &WindowsDurableTerminalReceipt) -> bool {
    match receipt.result.as_ref().map(|result| &result.outcome) {
        Some(DurableTerminalOutcome::Terminal(_)) => true,
        Some(DurableTerminalOutcome::Failure(_)) => false,
        None => receipt.projection.is_some(),
    }
}

pub(super) fn command_applied(
    command: &DurableTerminalCommand,
    receipt: &WindowsDurableTerminalReceipt,
) -> bool {
    receipt_command_sequence(receipt).is_some_and(|sequence| sequence >= command.sequence)
}

fn receipt_command_sequence(receipt: &WindowsDurableTerminalReceipt) -> Option<u64> {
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
) -> Result<Sha256Digest, WindowsDurableTerminalToolExecutorError> {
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
pub enum WindowsDurableTerminalToolExecutorError {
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
    use super::*;
    #[test]
    fn delivery_requires_applied_sequence_even_after_exit_or_broker_loss() {
        let sha = Sha256Digest::hash(b"component command fixture");
        let id = local_ai_core::TerminalSessionId::new();
        let attempt = ActionAttemptId::new();
        let command = DurableTerminalCommand {
            version: 1,
            command_id: EventId::new(),
            terminal_session_id: id,
            request_sha256: sha,
            sequence: 2,
            previous_command_sha256: Some(sha),
            requested_at_ms: 1,
            command: DurableTerminalCommandKind::Write {
                input: "one".into(),
                submit: true,
            },
            integrity_sha256: sha,
        };
        let output = json!({"head_text":"","tail_text":"","total_bytes":0,"retained_bytes":0,
            "truncated":false,"retained_sha256":sha,"retained_evidence_sha256":sha});
        let projection = json!({"version":1,"terminal_session_id":id,"action_attempt_id":attempt,
            "request_sha256":sha,"state":"running","broker_process_id":1,"target_process_id":2,
            "started_at_ms":1,"observed_at_ms":2,"elapsed_ms":1,"applied_sequence":1,
            "command_head_sha256":sha,"input_bytes":0,"rows":24,"columns":80,"output":output,"integrity_sha256":sha});
        let mut receipt:WindowsDurableTerminalReceipt=serde_json::from_value(json!({
            "version":1,"terminal_session_id":id,"action_attempt_id":attempt,"request_sha256":sha,
            "configuration_sha256":sha,"state":"failed","prepared_at_ms":1,"observed_at_ms":2,
            "supervisor":{"launch_requested":true,"launch_claimed":true,"running":false,"interrupted":true},
            "projection":projection,"result":null,"input_budget":null})).unwrap();
        assert!(!command_applied(&command, &receipt));
        receipt.projection.as_mut().unwrap().applied_sequence = 2;
        assert!(command_applied(&command, &receipt));
        // A final authoritative failure must never be inferred from an older
        // projection as proof of command delivery.
        receipt.result = Some(
            serde_json::from_value(json!({"version":1,"terminal_session_id":id,
            "action_attempt_id":attempt,"request_sha256":sha,"started_at_ms":1,"finished_at_ms":3,
            "outcome":{"kind":"failure","value":{"code":"lost_broker","message":"unproven"}},
            "integrity_sha256":sha}))
            .unwrap(),
        );
        assert!(!command_applied(&command, &receipt));
    }
}
