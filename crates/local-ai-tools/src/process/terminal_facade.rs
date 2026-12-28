//! One compact terminal.session flow over native OS custody backends.
//! Alias journal, action identity, command acknowledgment and recovery are shared.
pub use super::unified_common::Failure as TerminalFacadeFailure;
use super::unified_common::{Names, Request, failed, request, summary, wait};
use super::{
    DurableTerminalCommand, DurableTerminalCommandKind, DurableTerminalOutcome,
    DurableTerminalProjection, DurableTerminalResult, DurableTerminalStartRequest,
    DurableTerminalState, ProcessRunRequest,
};
use TerminalFacadeFailure as Failure;
use local_ai_core::{ActionAttemptId, ActionId, EventId, Sha256Digest, TerminalSessionId};
use serde_json::{Value, json};
use std::path::Path;
const DEFAULT_WAIT_MS: u64 = 1000;

pub(crate) trait TerminalReceipt: serde::Serialize {
    fn state(&self) -> DurableTerminalState;
    fn projection(&self) -> Option<&DurableTerminalProjection>;
    fn result(&self) -> Option<&DurableTerminalResult>;
    fn applied_sequence(&self) -> Option<u64> {
        match self.result().map(|r| &r.outcome) {
            Some(DurableTerminalOutcome::Terminal(exit)) => Some(exit.applied_sequence),
            Some(DurableTerminalOutcome::Failure(_)) => None,
            None => self.projection().map(|p| p.applied_sequence),
        }
    }
    fn start_proven(&self) -> bool {
        match self.result().map(|r| &r.outcome) {
            Some(DurableTerminalOutcome::Terminal(_)) => true,
            Some(DurableTerminalOutcome::Failure(_)) => false,
            None => self.projection().is_some(),
        }
    }
}
pub(crate) trait TerminalBackend {
    type Receipt: TerminalReceipt;
    fn configuration_sha256(&self) -> Sha256Digest;
    fn names_root(&self) -> &Path;
    fn host_label(&self) -> &str;
    fn enter(&self) -> &str;
    fn parse_process(&self, value: Value) -> Result<ProcessRunRequest, String>;
    fn validate_start(&self, start: &DurableTerminalStartRequest, at: i64) -> Result<(), String>;
    fn prepare(
        &self,
        start: &DurableTerminalStartRequest,
        at: i64,
    ) -> Result<Self::Receipt, String>;
    fn launch(&self, id: TerminalSessionId, at: i64) -> Result<Self::Receipt, String>;
    fn reconcile(&self, id: TerminalSessionId, at: i64) -> Result<Self::Receipt, String>;
    fn command(
        &self,
        id: TerminalSessionId,
        command: EventId,
        kind: DurableTerminalCommandKind,
        at: i64,
    ) -> Result<Self::Receipt, String>;
    fn reconcile_command(
        &self,
        id: TerminalSessionId,
        command: EventId,
        kind: &DurableTerminalCommandKind,
        prepared: i64,
        observed: i64,
    ) -> Result<(DurableTerminalCommand, Self::Receipt), String>;
}
fn done(r: &impl TerminalReceipt) -> bool {
    !matches!(
        r.state(),
        DurableTerminalState::Prepared | DurableTerminalState::Running
    )
}
fn output_bytes(r: &impl TerminalReceipt) -> u64 {
    r.projection().map_or_else(
        || match r.result().map(|r| &r.outcome) {
            Some(DurableTerminalOutcome::Terminal(exit)) => exit.output.total_bytes,
            _ => 0,
        },
        |p| p.output.total_bytes,
    )
}
fn command_applied(command: &DurableTerminalCommand, receipt: &impl TerminalReceipt) -> bool {
    receipt
        .applied_sequence()
        .is_some_and(|s| s >= command.sequence)
}
fn deliver<B: TerminalBackend>(
    manager: &B,
    id: TerminalSessionId,
    action: ActionId,
    kind: DurableTerminalCommandKind,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<B::Receipt, String> {
    let command_id = EventId::from_uuid(action.as_uuid());
    if !recovering {
        manager.command(id, command_id, kind.clone(), prepared)?;
    }
    let (command, receipt) = manager.reconcile_command(id, command_id, &kind, prepared, now)?;
    if !command_applied(&command, &receipt) {
        return Err(if receipt.state() == DurableTerminalState::Running {
            "reconciliation_pending"
        } else {
            "terminal command was not proven applied before exit"
        }
        .into());
    }
    Ok(receipt)
}

/// Same alias inventory used by compact terminal and job discovery.
pub fn names(
    root: &Path,
    configuration: Sha256Digest,
) -> Result<Vec<(String, Option<String>)>, String> {
    Names::open(root, configuration)?.workers()
}
fn terminal_use<B: TerminalBackend>(
    manager: &B,
    r: &Request,
    names: &Names,
    action: ActionId,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<Option<Value>, String> {
    let observe = |id| manager.reconcile(id, now).map_err(|e| e.to_string());
    if let Some(target) = r.target.as_deref() {
        let id: TerminalSessionId = names.resolve_id(target)?;
        let command = if let Some(text) = r.input.as_ref().filter(|s| !s.is_empty() || r.submit) {
            // The durable provider accepts nonempty byte payloads. Enter alone
            // is exactly one native Enter byte, charged once by the input budget.
            let (input, submit) = if text.is_empty() {
                (manager.enter().to_owned(), false)
            } else {
                (text.clone(), r.submit)
            };
            Some(DurableTerminalCommandKind::Write { input, submit })
        } else {
            r.rows.map(|rows| DurableTerminalCommandKind::Resize {
                rows,
                columns: r.columns.expect("paired dimensions"),
            })
        };
        let receipt = if let Some(command) = command {
            let before = observe(id)?;
            if !recovering && done(&before) {
                return Ok(Some(
                    json!({"target":target,"status":"not_running","receipt":before}),
                ));
            }
            let writes = matches!(&command, DurableTerminalCommandKind::Write { .. });
            let receipt = deliver(manager, id, action, command, prepared, now, recovering)?;
            if writes && !recovering {
                wait(
                    r.wait_ms.unwrap_or(DEFAULT_WAIT_MS),
                    || observe(id),
                    |current| done(current) || output_bytes(current) != output_bytes(&before),
                )?
            } else {
                receipt
            }
        } else {
            let before = observe(id)?;
            if recovering || done(&before) {
                before
            } else {
                wait(
                    r.wait_ms.unwrap_or(DEFAULT_WAIT_MS),
                    || observe(id),
                    |current| done(current) || output_bytes(current) != output_bytes(&before),
                )?
            }
        };
        return Ok(Some(
            json!({"target":target,"status":"observed","receipt":receipt}),
        ));
    }
    Ok(None)
}

pub(crate) fn terminal<B: TerminalBackend>(
    manager: &B,
    input: &Value,
    action: ActionId,
    attempt: ActionAttemptId,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<Value, Failure> {
    let no_launch = |message| Failure::before_launch(message, recovering, &input["action"]);
    let r = request(input, true, |process, _| {
        manager.parse_process(process.clone()).map(|_| ())
    })
    .map_err(Failure::invalid_request)?;
    let names =
        Names::open(manager.names_root(), manager.configuration_sha256()).map_err(no_launch)?;
    let mut results = Vec::new();
    let observe = |id| manager.reconcile(id, now).map_err(|e| e.to_string());
    match r.action.as_str() {
        "start" => {
            let id = TerminalSessionId::from_uuid(action.as_uuid());
            let text = id.to_string();
            let start = DurableTerminalStartRequest {
                terminal_session_id: id,
                action_attempt_id: attempt,
                process: manager.parse_process(r.process.expect("validated start"))?,
                rows: r.rows.unwrap_or(24),
                columns: r.columns.unwrap_or(120),
            };
            // A rejected request has no supervisor intent to recover. Validate
            // before reserving a name, using the same checks as prepare().
            manager
                .validate_start(&start, prepared)
                .map_err(no_launch)?;
            names
                .remember_host(&text, r.name.as_deref(), manager.host_label())
                .map_err(no_launch)?;
            if recovering {
                // Require the existing exact request before validating a retained
                // start; prepare here may compare it but cannot dispatch it.
                observe(id)?;
                manager.prepare(&start, prepared)?;
                let receipt = observe(id)?;
                if !receipt.start_proven() {
                    return Err("start was prepared but launch is not proven".into());
                }
                results.push(json!({"status":"recovered","receipt":receipt}));
            } else {
                manager
                    .prepare(&start, prepared)
                    .map_err(|e| e.to_string())?;
                manager.launch(id, now).map_err(|e| e.to_string())?;
                let receipt = wait(
                    r.wait_ms.unwrap_or(DEFAULT_WAIT_MS),
                    || observe(id),
                    |v| done(v) || output_bytes(v) > 0,
                )?;
                if !receipt.start_proven() {
                    return Err(if receipt.state() == DurableTerminalState::Running {
                        "reconciliation_pending"
                    } else {
                        "start was not proven by the retained terminal state"
                    }
                    .into());
                }
                results.push(json!({"status":"started","receipt":receipt}));
            }
        }
        "use" => {
            if let Some(result) =
                terminal_use(manager, &r, &names, action, prepared, now, recovering)?
            {
                results.push(result);
            }
        }
        "cancel" => {
            for target in &r.cancel {
                let operation = (|| {
                    let id: TerminalSessionId = names.resolve_id(target)?;
                    let before = observe(id)?;
                    if !recovering && done(&before) {
                        return Ok(
                            json!({"target":target,"status":"already_exited","receipt":before}),
                        );
                    }
                    let receipt = deliver(
                        manager,
                        id,
                        action,
                        DurableTerminalCommandKind::Cancel,
                        prepared,
                        now,
                        recovering,
                    )?;
                    Ok::<_, String>(
                        json!({"target":target,"status":if done(&receipt){"cancelled"}else{"cancel_requested"},"receipt":receipt}),
                    )
                })();
                results.push(operation.unwrap_or_else(|e| failed(target, &e)));
            }
        }
        _ => (),
    }
    let mut workers = Vec::new();
    for (id, name) in names.workers()? {
        if let Ok(id) = serde_json::from_value::<TerminalSessionId>(json!(id)) {
            match observe(id) {
                Ok(receipt) => workers.push(summary(
                    &id.to_string(),
                    name.as_deref(),
                    &serde_json::to_value(receipt).map_err(|e| e.to_string())?,
                )),
                Err(e) => {
                    workers.push(json!({"name":name,"id":id,"state":"unavailable","message":e}));
                }
            }
        }
    }
    Ok(json!({"results":results,"workers":workers}))
}

#[cfg(windows)]
impl TerminalReceipt for super::native_windows::WindowsDurableTerminalReceipt {
    fn state(&self) -> DurableTerminalState {
        self.state
    }
    fn projection(&self) -> Option<&DurableTerminalProjection> {
        self.projection.as_ref()
    }
    fn result(&self) -> Option<&DurableTerminalResult> {
        self.result.as_ref()
    }
}
#[cfg(windows)]
impl TerminalBackend for super::native_windows::WindowsDurableTerminalManager {
    type Receipt = super::native_windows::WindowsDurableTerminalReceipt;
    fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256()
    }
    fn names_root(&self) -> &Path {
        &self.profile().state_root
    }
    fn host_label(&self) -> &str {
        "windows"
    }
    fn enter(&self) -> &str {
        "\r"
    }
    fn parse_process(&self, value: Value) -> Result<ProcessRunRequest, String> {
        // A native terminal never normalizes script shorthand into Bash argv.
        if value.get("command").is_some() || value.get("host").is_some() {
            return Err("Native terminal process requires program and arguments; choose a pinned PowerShell/CMD alias explicitly. Omit command and host.".into());
        }
        serde_json::from_value(value).map_err(|e| e.to_string())
    }
    fn validate_start(&self, start: &DurableTerminalStartRequest, at: i64) -> Result<(), String> {
        self.validate_start(start, at).map_err(|e| e.to_string())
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
    ) -> Result<(DurableTerminalCommand, Self::Receipt), String> {
        self.reconcile_command(id, command, kind, prepared, observed)
            .map_err(|e| e.to_string())
    }
}
/// Native Windows binding of the same compact terminal flow and alias journal.
#[cfg(windows)]
pub fn windows_terminal(
    manager: &super::native_windows::WindowsDurableTerminalManager,
    input: &Value,
    action: ActionId,
    attempt: ActionAttemptId,
    prepared: i64,
    now: i64,
    recovering: bool,
) -> Result<Value, TerminalFacadeFailure> {
    terminal(manager, input, action, attempt, prepared, now, recovering)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[derive(Clone, serde::Serialize)]
    struct Receipt {
        state: DurableTerminalState,
        sequence: u64,
    }
    impl TerminalReceipt for Receipt {
        fn state(&self) -> DurableTerminalState {
            self.state
        }
        fn projection(&self) -> Option<&DurableTerminalProjection> {
            None
        }
        fn result(&self) -> Option<&DurableTerminalResult> {
            None
        }
        fn applied_sequence(&self) -> Option<u64> {
            Some(self.sequence)
        }
    }
    struct Backend {
        commands: Cell<u32>,
        saved: bool,
        receipt: Receipt,
    }
    impl TerminalBackend for Backend {
        type Receipt = Receipt;
        fn configuration_sha256(&self) -> Sha256Digest {
            Sha256Digest::hash(b"unit")
        }
        fn names_root(&self) -> &Path {
            Path::new(".")
        }
        fn host_label(&self) -> &str {
            "unit"
        }
        fn enter(&self) -> &str {
            "\n"
        }
        fn parse_process(&self, v: Value) -> Result<ProcessRunRequest, String> {
            serde_json::from_value(v).map_err(|e| e.to_string())
        }
        fn validate_start(&self, _: &DurableTerminalStartRequest, _: i64) -> Result<(), String> {
            Ok(())
        }
        fn prepare(&self, _: &DurableTerminalStartRequest, _: i64) -> Result<Receipt, String> {
            Ok(self.receipt.clone())
        }
        fn launch(&self, _: TerminalSessionId, _: i64) -> Result<Receipt, String> {
            Ok(self.receipt.clone())
        }
        fn reconcile(&self, _: TerminalSessionId, _: i64) -> Result<Receipt, String> {
            Ok(self.receipt.clone())
        }
        fn command(
            &self,
            _: TerminalSessionId,
            _: EventId,
            _: DurableTerminalCommandKind,
            _: i64,
        ) -> Result<Receipt, String> {
            self.commands.set(self.commands.get() + 1);
            Ok(self.receipt.clone())
        }
        fn reconcile_command(
            &self,
            id: TerminalSessionId,
            event: EventId,
            kind: &DurableTerminalCommandKind,
            at: i64,
            _: i64,
        ) -> Result<(DurableTerminalCommand, Receipt), String> {
            if !self.saved {
                return Err("durable terminal command is unknown".into());
            }
            Ok((
                DurableTerminalCommand {
                    version: 1,
                    command_id: event,
                    terminal_session_id: id,
                    request_sha256: self.configuration_sha256(),
                    sequence: 1,
                    previous_command_sha256: None,
                    requested_at_ms: at,
                    command: kind.clone(),
                    integrity_sha256: self.configuration_sha256(),
                },
                self.receipt.clone(),
            ))
        }
    }
    #[test]
    fn recovering_cancel_never_queues_a_missing_command() {
        let b = Backend {
            commands: Cell::new(0),
            saved: false,
            receipt: Receipt {
                state: DurableTerminalState::Running,
                sequence: 0,
            },
        };
        assert!(
            deliver(
                &b,
                TerminalSessionId::new(),
                ActionId::new(),
                DurableTerminalCommandKind::Cancel,
                1,
                2,
                true
            )
            .is_err()
        );
        assert_eq!(b.commands.get(), 0);
    }
    #[test]
    fn fresh_command_returning_after_exit_without_ack_is_not_delivered() {
        let b = Backend {
            commands: Cell::new(0),
            saved: true,
            receipt: Receipt {
                state: DurableTerminalState::Completed,
                sequence: 0,
            },
        };
        let error = deliver(
            &b,
            TerminalSessionId::new(),
            ActionId::new(),
            DurableTerminalCommandKind::Write {
                input: "once".into(),
                submit: true,
            },
            1,
            2,
            false,
        )
        .err()
        .unwrap();
        assert_eq!(error, "terminal command was not proven applied before exit");
        assert_eq!(b.commands.get(), 1);
    }
    #[test]
    fn recovering_applied_command_only_observes_and_running_unacked_remains_pending() {
        let mut b = Backend {
            commands: Cell::new(0),
            saved: true,
            receipt: Receipt {
                state: DurableTerminalState::Running,
                sequence: 1,
            },
        };
        assert!(
            deliver(
                &b,
                TerminalSessionId::new(),
                ActionId::new(),
                DurableTerminalCommandKind::Cancel,
                1,
                2,
                true
            )
            .is_ok()
        );
        assert_eq!(b.commands.get(), 0);
        b.receipt.sequence = 0;
        assert_eq!(
            deliver(
                &b,
                TerminalSessionId::new(),
                ActionId::new(),
                DurableTerminalCommandKind::Cancel,
                1,
                2,
                true
            )
            .err()
            .unwrap(),
            "reconciliation_pending"
        );
        assert_eq!(b.commands.get(), 0);
    }
}
