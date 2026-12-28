pub use crate::process::terminal_common::{DurableTerminalStartRequest,DurableTerminalCommandKind,DurableTerminalCommand,DurableTerminalState,DurableTerminalProjection,DurableTerminalExit,DurableTerminalFailure,DurableTerminalOutcome,DurableTerminalResult,DurableTerminalInputBudget,DurableTerminalError};
use crate::process::terminal_common::*;
use super::{
    DurableUnitObservation, LinuxProcessRunner, PinnedExecutable, ProcessRunRequest,
    ProcessSandboxProfile, verify_pinned_executable,
};
use local_ai_core::{ActionAttemptId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_isolation::{
    BoundedChild, BoundedCommandSpec, BoundedCommandTermination, BoundedPtyChild,
};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};
#[cfg(test)]
use super::ProcessStreamOutput;

const PROFILE_VERSION: u32 = 1;
const MAXIMUM_CONTROL_TIMEOUT_MS: u64 = 60_000;
const MAXIMUM_OUTER_RUNTIME_MS: u64 = 24 * 60 * 60 * 1_000;
const MAXIMUM_CONTROL_OUTPUT_BYTES: usize = 64 * 1024;
const BOOT_ID_FILE: &str = "/proc/sys/kernel/random/boot_id";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalSupervisorProfile {
    pub version: u32,
    pub systemd_run: PinnedExecutable,
    pub systemctl: PinnedExecutable,
    pub supervisor: PinnedExecutable,
    pub state_root: PathBuf,
    pub evidence_root: PathBuf,
    pub process_profile: ProcessSandboxProfile,
    pub control_environment: BTreeMap<String, String>,
    pub control_timeout_ms: u64,
    pub stop_timeout_ms: u64,
    pub maximum_outer_runtime_ms: u64,
    pub maximum_input_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalReceipt {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub unit_name: String,
    pub state: DurableTerminalState,
    pub prepared_at_ms: i64,
    pub observed_at_ms: i64,
    pub unit: DurableUnitObservation,
    pub projection: Option<DurableTerminalProjection>,
    pub result: Option<DurableTerminalResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_budget: Option<DurableTerminalInputBudget>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurableTerminalEnvelope {
    version: u32,
    terminal_session_id: TerminalSessionId,
    action_attempt_id: ActionAttemptId,
    unit_name: String,
    prepared_at_ms: i64,
    prepared_boot_id: String,
    configuration_sha256: Sha256Digest,
    supervisor_path: PathBuf,
    supervisor_sha256: Sha256Digest,
    evidence_root: PathBuf,
    process_profile: ProcessSandboxProfile,
    process: ProcessRunRequest,
    rows: u16,
    columns: u16,
    maximum_input_bytes: u64,
    integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug)]
struct ControlOutput {
    passed: bool,
    stdout: Vec<u8>,
}

pub struct LinuxDurableTerminalManager {
    profile: DurableTerminalSupervisorProfile,
    configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    boot_id: String,
}

impl LinuxDurableTerminalManager {
    /// Create a restart-adoptable interactive-terminal manager backed by exact
    /// transient user-systemd service identities.
    ///
    /// # Errors
    ///
    /// Rejects changed executable identities, unsafe state roots, sandbox
    /// authority over broker state, and unbounded control settings.
    pub fn new(
        mut profile: DurableTerminalSupervisorProfile,
    ) -> Result<Self, DurableTerminalError> {
        let process_isolation_profile_sha256 = normalize_and_validate_profile(&mut profile)?;
        let configuration_sha256 = Sha256Digest::hash(&serde_json::to_vec(&profile)?);
        let boot_id = read_boot_id()?;
        Ok(Self {
            profile,
            configuration_sha256,
            process_isolation_profile_sha256,
            boot_id,
        })
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.process_isolation_profile_sha256
    }

    #[must_use]
    pub fn profile(&self) -> &DurableTerminalSupervisorProfile {
        &self.profile
    }

    /// Persist exact launch intent without starting an external process.
    ///
    /// # Errors
    ///
    /// Rejects invalid request identity, changed replay, or unsafe state.
    pub fn prepare(
        &self,
        request: &DurableTerminalStartRequest,
        prepared_at_ms: i64,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        validate_start_request(request, prepared_at_ms, &self.profile)?;
        let envelope = build_envelope(
            request,
            prepared_at_ms,
            &self.boot_id,
            self.configuration_sha256,
            &self.profile,
        )?;
        let directory = self.session_directory(request.terminal_session_id);
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                fs::create_dir(directory.join(COMMAND_DIRECTORY))?;
                fs::set_permissions(
                    directory.join(COMMAND_DIRECTORY),
                    fs::Permissions::from_mode(0o700),
                )?;
                sync_directory(&directory)?;
                sync_directory(&self.profile.state_root)?;
                atomic_write_once(
                    &directory.join(REQUEST_FILE),
                    &serde_json::to_vec(&envelope)?,
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                validate_session_directory(&directory)?;
                validate_session_directory(&directory.join(COMMAND_DIRECTORY))?;
                match load_envelope(&directory.join(REQUEST_FILE)) {
                    Ok(stored) if stored == envelope => {}
                    Ok(_) => return Err(DurableTerminalError::ChangedReplay),
                    Err(DurableTerminalError::UnknownSession) => atomic_write_once(
                        &directory.join(REQUEST_FILE),
                        &serde_json::to_vec(&envelope)?,
                    )?,
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.reconcile(request.terminal_session_id, prepared_at_ms)
    }

    /// Launch the exact prepared broker, or adopt the already-running service.
    ///
    /// # Errors
    ///
    /// Rejects corrupt intent, changed binaries, cross-boot ambiguity, and an
    /// unidentifiable launch.
    pub fn launch(
        &self,
        terminal_session_id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        let prior = self.reconcile(terminal_session_id, observed_at_ms)?;
        let adopting_launch = launch_is_in_progress(&prior);
        if prior.state != DurableTerminalState::Prepared && !adopting_launch {
            return Ok(prior);
        }
        let envelope = self.envelope(terminal_session_id)?;
        if envelope.prepared_boot_id != self.boot_id {
            return Err(DurableTerminalError::CrossBootAmbiguity);
        }
        let launch_passed = if adopting_launch {
            true
        } else {
            verify_pinned_executable(&self.profile.supervisor)?;
            let request_path = self
                .session_directory(terminal_session_id)
                .join(REQUEST_FILE);
            let outer_runtime = envelope
                .process
                .timeout_ms
                .saturating_add(self.profile.process_profile.terminate_grace_ms)
                .saturating_add(10_000)
                .min(self.profile.maximum_outer_runtime_ms);
            let arguments = vec![
                OsString::from("--user"),
                OsString::from("--no-ask-password"),
                OsString::from("--quiet"),
                OsString::from("--no-block"),
                OsString::from("--service-type=exec"),
                OsString::from("--remain-after-exit"),
                OsString::from(format!("--unit={}", envelope.unit_name)),
                OsString::from("--property=KillMode=control-group"),
                OsString::from("--property=SendSIGKILL=yes"),
                OsString::from("--property=Restart=no"),
                OsString::from("--property=UMask=0077"),
                OsString::from("--property=StandardOutput=null"),
                OsString::from("--property=StandardError=null"),
                OsString::from(format!(
                    "--property=TimeoutStopSec={}ms",
                    self.profile.stop_timeout_ms
                )),
                OsString::from(format!("--property=RuntimeMaxSec={outer_runtime}ms")),
                envelope.supervisor_path.as_os_str().to_owned(),
                OsString::from("--request"),
                request_path.as_os_str().to_owned(),
                OsString::from("--sha256"),
                OsString::from(envelope.integrity_sha256.to_string()),
            ];
            self.run_control(&self.profile.systemd_run, arguments)?
                .passed
        };
        let deadline = SystemTime::now() + Duration::from_millis(self.profile.control_timeout_ms);
        loop {
            let reconciled = self.reconcile(terminal_session_id, now_ms()?.max(observed_at_ms))?;
            if reconciled.state != DurableTerminalState::Prepared
                && !launch_is_in_progress(&reconciled)
            {
                return Ok(reconciled);
            }
            if SystemTime::now() >= deadline {
                return Err(if launch_passed {
                    DurableTerminalError::UnidentifiableLaunch
                } else {
                    DurableTerminalError::ControlCommandFailed("systemd-run")
                });
            }
            thread::sleep(BROKER_POLL_INTERVAL);
        }
    }

    /// Append one exact hash-chained terminal operation and wait for its
    /// acknowledgement or a terminal result.
    ///
    /// # Errors
    ///
    /// Rejects stale/racing controllers, changed replay, invalid commands,
    /// corrupt command chains, or a missing acknowledgement.
    pub fn command(
        &self,
        terminal_session_id: TerminalSessionId,
        command_id: EventId,
        command: DurableTerminalCommandKind,
        requested_at_ms: i64,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        let durable_command =
            self.prepare_command(terminal_session_id, command_id, command, requested_at_ms)?;
        let deadline = SystemTime::now() + Duration::from_millis(self.profile.control_timeout_ms);
        loop {
            let observed = self.reconcile(terminal_session_id, now_ms()?.max(requested_at_ms))?;
            if (observed
                .projection
                .as_ref()
                .is_some_and(|value| value.applied_sequence >= durable_command.sequence)
                && (!matches!(&durable_command.command, DurableTerminalCommandKind::Cancel)
                    || observed.result.is_some()))
                || observed.result.as_ref().is_some_and(|value| {
                    matches!(
                        &value.outcome,
                        DurableTerminalOutcome::Terminal(exit)
                            if exit.applied_sequence >= durable_command.sequence
                    )
                })
            {
                return Ok(observed);
            }
            if !command_settlement_in_progress(&observed) {
                return Err(DurableTerminalError::CommandUnacknowledged);
            }
            if SystemTime::now() >= deadline {
                return Err(DurableTerminalError::CommandUnacknowledged);
            }
            thread::sleep(BROKER_POLL_INTERVAL);
        }
    }

    /// Persist one exact hash-chained terminal operation without waiting for
    /// acknowledgement. A restarted controller can call [`Self::command`]
    /// with the same identity and payload to reconcile the ambiguous boundary.
    ///
    /// # Errors
    ///
    /// Rejects stale/racing controllers, changed replay, invalid commands, or
    /// corrupt command state.
    pub fn prepare_command(
        &self,
        terminal_session_id: TerminalSessionId,
        command_id: EventId,
        command: DurableTerminalCommandKind,
        requested_at_ms: i64,
    ) -> Result<DurableTerminalCommand, DurableTerminalError> {
        if !terminal_session_id.is_v7() || !command_id.is_v7() || requested_at_ms <= 0 {
            return Err(DurableTerminalError::InvalidRequest);
        }
        validate_command_kind(&command, self.profile.maximum_input_bytes)?;
        let prior = self.reconcile(terminal_session_id, requested_at_ms)?;
        if prior.state != DurableTerminalState::Running {
            return Err(DurableTerminalError::SessionNotRunning);
        }
        let projection = prior
            .projection
            .as_ref()
            .ok_or(DurableTerminalError::IntegrityMismatch)?;
        let envelope = self.envelope(terminal_session_id)?;
        let existing = find_command_by_id(
            &self
                .session_directory(terminal_session_id)
                .join(COMMAND_DIRECTORY),
            command_id,
        )?;
        if let Some(existing) = existing {
            let mut expected = existing.clone();
            expected.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
            let same_payload = existing.terminal_session_id == terminal_session_id
                && existing.request_sha256 == envelope.integrity_sha256
                && existing.requested_at_ms == requested_at_ms
                && existing.command == command
                && command_digest(&expected)? == existing.integrity_sha256;
            if !same_payload {
                return Err(DurableTerminalError::ChangedReplay);
            }
            Ok(existing)
        } else {
            validate_remaining_input(&command, envelope.maximum_input_bytes, projection.input_bytes)?;
            if highest_command_sequence(
                &self
                    .session_directory(terminal_session_id)
                    .join(COMMAND_DIRECTORY),
            )? != projection.applied_sequence
            {
                return Err(DurableTerminalError::StaleController);
            }
            let sequence = projection
                .applied_sequence
                .checked_add(1)
                .ok_or(DurableTerminalError::CommandLimit)?;
            if sequence > MAXIMUM_COMMANDS {
                return Err(DurableTerminalError::CommandLimit);
            }
            let mut value = DurableTerminalCommand {
                version: RECORD_VERSION,
                command_id,
                terminal_session_id,
                request_sha256: envelope.integrity_sha256,
                sequence,
                previous_command_sha256: projection.command_head_sha256,
                requested_at_ms,
                command,
                integrity_sha256: Sha256Digest::from_bytes([0; 32]),
            };
            value.integrity_sha256 = command_digest(&value)?;
            atomic_write_command_once(
                &command_path(
                    &self
                        .session_directory(terminal_session_id)
                        .join(COMMAND_DIRECTORY),
                    sequence,
                ),
                &serde_json::to_vec(&value)?,
            )?;
            Ok(value)
        }
    }

    /// Observe one exact already-persisted command without creating or
    /// replaying an effect. This is the recovery boundary used after a
    /// controller interruption between command publication and settlement.
    pub fn reconcile_command(
        &self,
        terminal_session_id: TerminalSessionId,
        command_id: EventId,
        expected_command: &DurableTerminalCommandKind,
        requested_at_ms: i64,
        observed_at_ms: i64,
    ) -> Result<(DurableTerminalCommand, DurableTerminalReceipt), DurableTerminalError> {
        validate_identity_and_time(terminal_session_id, observed_at_ms)?;
        if !command_id.is_v7() || requested_at_ms <= 0 || observed_at_ms < requested_at_ms {
            return Err(DurableTerminalError::InvalidRequest);
        }
        validate_command_kind(expected_command, self.profile.maximum_input_bytes)?;
        let envelope = self.envelope(terminal_session_id)?;
        let command = find_command_by_id(
            &self
                .session_directory(terminal_session_id)
                .join(COMMAND_DIRECTORY),
            command_id,
        )?
        .ok_or(DurableTerminalError::UnknownCommand)?;
        let mut digest_payload = command.clone();
        digest_payload.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
        if command.terminal_session_id != terminal_session_id
            || command.request_sha256 != envelope.integrity_sha256
            || command.requested_at_ms != requested_at_ms
            || &command.command != expected_command
            || command_digest(&digest_payload)? != command.integrity_sha256
        {
            return Err(DurableTerminalError::ChangedReplay);
        }
        let receipt = self.reconcile(terminal_session_id, observed_at_ms)?;
        Ok((command, receipt))
    }

    /// Reconcile exact service, command, projection, and terminal-result state.
    ///
    /// # Errors
    ///
    /// Rejects changed identities, malformed state, a corrupt command chain,
    /// or cross-boot ambiguity without a terminal result.
    pub fn reconcile(
        &self,
        terminal_session_id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        validate_identity_and_time(terminal_session_id, observed_at_ms)?;
        let envelope = self.envelope(terminal_session_id)?;
        if envelope.configuration_sha256 != self.configuration_sha256 {
            return Err(DurableTerminalError::ConfigurationChanged);
        }
        let directory = self.session_directory(terminal_session_id);
        // The broker publishes its final projection, then its immutable result,
        // then exits. Observe the unit first so exit cannot outrun a result read;
        // read the result before the projection so a final result has a final view.
        let unit = self.observe_unit(&envelope.unit_name, observed_at_ms)?;
        let result = load_result_optional(&directory.join(RESULT_FILE))?;
        let projection = load_projection_optional(&directory.join(PROJECTION_FILE))?;
        if projection.as_ref().is_some_and(|value| {
            value.terminal_session_id != terminal_session_id
                || value.action_attempt_id != envelope.action_attempt_id
                || value.request_sha256 != envelope.integrity_sha256
        }) || result.as_ref().is_some_and(|value| {
            value.terminal_session_id != terminal_session_id
                || value.action_attempt_id != envelope.action_attempt_id
                || value.request_sha256 != envelope.integrity_sha256
        }) {
            return Err(DurableTerminalError::IntegrityMismatch);
        }
        let chain_position = match result.as_ref().map(|value| &value.outcome) {
            Some(DurableTerminalOutcome::Terminal(exit)) => {
                let projection = projection
                    .as_ref()
                    .ok_or(DurableTerminalError::IntegrityMismatch)?;
                validate_terminal_projection(projection, exit)?;
                (exit.applied_sequence, exit.command_head_sha256)
            }
            Some(DurableTerminalOutcome::Failure(_)) | None => {
                projection.as_ref().map_or((0, None), |value| {
                    (value.applied_sequence, value.command_head_sha256)
                })
            }
        };
        verify_command_chain(
            &directory.join(COMMAND_DIRECTORY),
            chain_position.0,
            chain_position.1,
        )?;
        let state = classify_state(
            &unit,
            projection.as_ref(),
            result.as_ref(),
            envelope.prepared_boot_id == self.boot_id,
        );
        if state == DurableTerminalState::Quarantined && unit.load_state == "not-found" {
            return Err(DurableTerminalError::CrossBootAmbiguity);
        }
        let used_bytes = projection.as_ref().map_or(0, |value| value.input_bytes);
        Ok(DurableTerminalReceipt {
            version: RECORD_VERSION,
            terminal_session_id,
            action_attempt_id: envelope.action_attempt_id,
            request_sha256: envelope.integrity_sha256,
            configuration_sha256: self.configuration_sha256,
            unit_name: envelope.unit_name,
            state,
            prepared_at_ms: envelope.prepared_at_ms,
            observed_at_ms,
            unit,
            projection,
            result,
            input_budget: Some(DurableTerminalInputBudget {
                maximum_bytes: envelope.maximum_input_bytes,
                used_bytes,
                remaining_bytes: envelope.maximum_input_bytes.saturating_sub(used_bytes),
            }),
        })
    }

    /// Stop/unload a terminal unit only after a terminal result exists.
    ///
    /// # Errors
    ///
    /// Rejects active sessions, failed exact-unit cleanup, and changed state.
    pub fn release(
        &self,
        terminal_session_id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<DurableTerminalReceipt, DurableTerminalError> {
        let prior = self.reconcile(terminal_session_id, observed_at_ms)?;
        if !matches!(
            prior.state,
            DurableTerminalState::Completed
                | DurableTerminalState::Failed
                | DurableTerminalState::Cancelled
                | DurableTerminalState::TimedOut
        ) || prior.result.is_none()
        {
            return Err(DurableTerminalError::ReleaseBeforeTerminal);
        }
        if matches!(
            prior.unit.active_state.as_str(),
            "active" | "activating" | "reloading"
        ) {
            let stopped = self.run_control(
                &self.profile.systemctl,
                vec![
                    OsString::from("--user"),
                    OsString::from("--no-ask-password"),
                    OsString::from("--no-pager"),
                    OsString::from("stop"),
                    OsString::from(&prior.unit_name),
                ],
            )?;
            if !stopped.passed {
                return Err(DurableTerminalError::ControlCommandFailed(
                    "systemctl stop terminal unit",
                ));
            }
        }
        let _ = self.run_control(
            &self.profile.systemctl,
            vec![
                OsString::from("--user"),
                OsString::from("--no-ask-password"),
                OsString::from("--no-pager"),
                OsString::from("reset-failed"),
                OsString::from(&prior.unit_name),
            ],
        )?;
        let released = self.reconcile(terminal_session_id, observed_at_ms)?;
        if matches!(
            released.unit.active_state.as_str(),
            "active" | "activating" | "reloading"
        ) {
            return Err(DurableTerminalError::ReleaseIncomplete);
        }
        Ok(released)
    }

    fn envelope(
        &self,
        terminal_session_id: TerminalSessionId,
    ) -> Result<DurableTerminalEnvelope, DurableTerminalError> {
        if !terminal_session_id.is_v7() {
            return Err(DurableTerminalError::InvalidRequest);
        }
        load_envelope(
            &self
                .session_directory(terminal_session_id)
                .join(REQUEST_FILE),
        )
    }

    fn session_directory(&self, terminal_session_id: TerminalSessionId) -> PathBuf {
        self.profile
            .state_root
            .join(terminal_session_id.to_string())
    }

    fn observe_unit(
        &self,
        unit_name: &str,
        observed_at_ms: i64,
    ) -> Result<DurableUnitObservation, DurableTerminalError> {
        let output = self.run_control(
            &self.profile.systemctl,
            vec![
                OsString::from("--user"),
                OsString::from("--no-ask-password"),
                OsString::from("--no-pager"),
                OsString::from("show"),
                OsString::from("--property=Id"),
                OsString::from("--property=LoadState"),
                OsString::from("--property=ActiveState"),
                OsString::from("--property=SubState"),
                OsString::from("--property=Result"),
                OsString::from("--property=MainPID"),
                OsString::from("--property=ControlGroup"),
                OsString::from("--property=ExecMainCode"),
                OsString::from("--property=ExecMainStatus"),
                OsString::from("--property=InvocationID"),
                OsString::from("--property=NRestarts"),
                OsString::from(unit_name),
            ],
        )?;
        parse_unit_observation(unit_name, observed_at_ms, &output.stdout)
    }

    fn run_control(
        &self,
        executable: &PinnedExecutable,
        arguments: Vec<OsString>,
    ) -> Result<ControlOutput, DurableTerminalError> {
        verify_pinned_executable(executable)?;
        let spec = BoundedCommandSpec {
            program: executable.path.clone(),
            arguments,
            environment: self
                .profile
                .control_environment
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value)))
                .collect(),
            current_directory: self.profile.state_root.clone(),
            timeout: Duration::from_millis(self.profile.control_timeout_ms),
            terminate_grace: Duration::from_millis(500),
            readiness_timeout: Duration::from_millis(500),
            readiness_prefix: None,
            max_stdout_bytes: MAXIMUM_CONTROL_OUTPUT_BYTES,
            max_stderr_bytes: MAXIMUM_CONTROL_OUTPUT_BYTES,
        };
        let receipt = BoundedChild::spawn(&spec)?.wait(&mut || false)?;
        if receipt.stdout.truncated || receipt.stderr.truncated {
            return Err(DurableTerminalError::ControlOutputInvalid);
        }
        Ok(ControlOutput {
            passed: receipt.termination == BoundedCommandTermination::Completed
                && receipt.exit_code == Some(0)
                && receipt.exit_signal.is_none(),
            stdout: receipt.stdout.retained_bytes(),
        })
    }
}

fn launch_is_in_progress(receipt: &DurableTerminalReceipt) -> bool {
    receipt.state == DurableTerminalState::Quarantined
        && receipt.result.is_none()
        && (matches!(
            receipt.unit.active_state.as_str(),
            "active" | "activating" | "reloading"
        ) || receipt.projection.as_ref().is_some_and(|value| {
            matches!(
                value.state,
                DurableTerminalState::Completed
                    | DurableTerminalState::Cancelled
                    | DurableTerminalState::TimedOut
            )
        }))
}

fn command_settlement_in_progress(receipt: &DurableTerminalReceipt) -> bool {
    receipt.state == DurableTerminalState::Running
        || (receipt.state == DurableTerminalState::Quarantined && receipt.result.is_none())
}

/// Run one durable terminal broker inside its exact transient service.
///
/// # Errors
///
/// Rejects changed request/supervisor identity, unsafe state, malformed command
/// chains, sandbox failures, and result persistence failures.
pub fn run_durable_terminal_supervisor(
    request_path: &Path,
    expected_request_sha256: Sha256Digest,
) -> Result<bool, DurableTerminalError> {
    let envelope = load_envelope(request_path)?;
    if envelope.integrity_sha256 != expected_request_sha256 {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    let current_executable = fs::canonicalize(std::env::current_exe()?)?;
    if current_executable != envelope.supervisor_path {
        return Err(DurableTerminalError::SupervisorIdentityChanged);
    }
    verify_pinned_executable(&PinnedExecutable {
        name: "durable-terminal-supervisor".into(),
        path: current_executable,
        sha256: envelope.supervisor_sha256,
    })?;
    if envelope.prepared_boot_id != read_boot_id()? {
        return Err(DurableTerminalError::CrossBootAmbiguity);
    }
    let directory = request_path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    validate_session_directory(directory)?;
    validate_session_directory(&directory.join(COMMAND_DIRECTORY))?;
    let started_at_ms = now_ms()?;
    let outcome = match run_terminal_broker(&envelope, directory, started_at_ms) {
        Ok(exit) => DurableTerminalOutcome::Terminal(Box::new(exit)),
        Err(error) => DurableTerminalOutcome::Failure(DurableTerminalFailure {
            code: error.code().into(),
            message: bounded_error_message(&error),
        }),
    };
    let succeeded = matches!(
        &outcome,
        DurableTerminalOutcome::Terminal(exit)
            if exit.state == DurableTerminalState::Completed
                && exit.exit_code == Some(0)
                && exit.exit_signal.is_none()
    );
    let mut result = DurableTerminalResult {
        version: RECORD_VERSION,
        terminal_session_id: envelope.terminal_session_id,
        action_attempt_id: envelope.action_attempt_id,
        request_sha256: envelope.integrity_sha256,
        started_at_ms,
        finished_at_ms: now_ms()?,
        outcome,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    result.integrity_sha256 = result_digest(&result)?;
    atomic_write_once(&directory.join(RESULT_FILE), &serde_json::to_vec(&result)?)?;
    Ok(succeeded)
}

fn run_terminal_broker(
    envelope: &DurableTerminalEnvelope,
    directory: &Path,
    started_at_ms: i64,
) -> Result<DurableTerminalExit, DurableTerminalError> {
    let evidence = EvidenceStore::open(&envelope.evidence_root)?;
    let runner = LinuxProcessRunner::new(envelope.process_profile.clone(), &evidence)?;
    let prepared = runner.prepare_pty(
        &envelope.process,
        envelope.rows,
        envelope.columns,
        envelope.maximum_input_bytes,
    )?;
    let child = BoundedPtyChild::spawn(&prepared.spec)?;
    let _policy_file = prepared.policy_file;
    run_terminal_broker_child(&TerminalBrokerBinding{
        terminal_session_id:envelope.terminal_session_id,
        action_attempt_id:envelope.action_attempt_id,
        request_sha256:envelope.integrity_sha256,
        rows:envelope.rows,columns:envelope.columns,
        maximum_input_bytes:envelope.maximum_input_bytes,
    },directory,&evidence,child,started_at_ms)
}

fn normalize_and_validate_profile(
    profile: &mut DurableTerminalSupervisorProfile,
) -> Result<Sha256Digest, DurableTerminalError> {
    if profile.version != PROFILE_VERSION
        || profile.control_timeout_ms == 0
        || profile.control_timeout_ms > MAXIMUM_CONTROL_TIMEOUT_MS
        || profile.stop_timeout_ms == 0
        || profile.stop_timeout_ms > MAXIMUM_CONTROL_TIMEOUT_MS
        || profile.maximum_outer_runtime_ms == 0
        || profile.maximum_outer_runtime_ms > MAXIMUM_OUTER_RUNTIME_MS
        || profile.maximum_input_bytes == 0
        || profile.maximum_input_bytes > MAXIMUM_INPUT_BYTES
    {
        return Err(DurableTerminalError::InvalidProfile);
    }
    profile.state_root = canonical_private_directory(&profile.state_root)?;
    profile.evidence_root = canonical_private_directory(&profile.evidence_root)?;
    for executable in [
        &profile.systemd_run,
        &profile.systemctl,
        &profile.supervisor,
    ] {
        let canonical = fs::canonicalize(&executable.path)?;
        if canonical != executable.path {
            return Err(DurableTerminalError::InvalidProfile);
        }
        verify_pinned_executable(executable)?;
    }
    validate_control_environment(&profile.control_environment)?;
    let evidence = EvidenceStore::open(&profile.evidence_root)?;
    let process = LinuxProcessRunner::new(profile.process_profile.clone(), &evidence)?;
    let isolation = process.isolation_profile_sha256();
    profile.process_profile = process.profile().clone();
    for protected in [&profile.state_root, &profile.evidence_root] {
        if writable_roots(&profile.process_profile)
            .iter()
            .any(|root| paths_overlap(root, protected))
        {
            return Err(DurableTerminalError::StateExposedToSandbox);
        }
    }
    Ok(isolation)
}

fn validate_control_environment(
    values: &BTreeMap<String, String>,
) -> Result<(), DurableTerminalError> {
    let allowed = BTreeSet::from(["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]);
    if values.is_empty()
        || values.len() > allowed.len()
        || values.iter().any(|(key, value)| {
            !allowed.contains(key.as_str())
                || value.is_empty()
                || value.len() > 4_096
                || value.contains('\0')
        })
        || !values.contains_key("XDG_RUNTIME_DIR")
    {
        return Err(DurableTerminalError::InvalidControlEnvironment);
    }
    Ok(())
}

pub(super) fn validate_start_request(
    request: &DurableTerminalStartRequest,
    prepared_at_ms: i64,
    profile: &DurableTerminalSupervisorProfile,
) -> Result<(), DurableTerminalError> {
    if !request.terminal_session_id.is_v7()
        || !request.action_attempt_id.is_v7()
        || prepared_at_ms <= 0
        || request.rows == 0
        || request.columns == 0
    {
        return Err(DurableTerminalError::InvalidRequest);
    }
    if request.process.timeout_ms == 0
        || request.process.timeout_ms > profile.process_profile.maximum_timeout_ms
    {
        return Err(DurableTerminalError::InvalidTimeout {
            requested_ms: request.process.timeout_ms,
            maximum_ms: profile.process_profile.maximum_timeout_ms,
        });
    }
    Ok(())
}

fn build_envelope(
    request: &DurableTerminalStartRequest,
    prepared_at_ms: i64,
    boot_id: &str,
    configuration_sha256: Sha256Digest,
    profile: &DurableTerminalSupervisorProfile,
) -> Result<DurableTerminalEnvelope, DurableTerminalError> {
    let mut value = DurableTerminalEnvelope {
        version: RECORD_VERSION,
        terminal_session_id: request.terminal_session_id,
        action_attempt_id: request.action_attempt_id,
        unit_name: format!("local-ai-terminal-{}.service", request.terminal_session_id),
        prepared_at_ms,
        prepared_boot_id: boot_id.into(),
        configuration_sha256,
        supervisor_path: profile.supervisor.path.clone(),
        supervisor_sha256: profile.supervisor.sha256,
        evidence_root: profile.evidence_root.clone(),
        process_profile: profile.process_profile.clone(),
        process: request.process.clone(),
        rows: request.rows,
        columns: request.columns,
        maximum_input_bytes: profile.maximum_input_bytes,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    value.integrity_sha256 = envelope_digest(&value)?;
    Ok(value)
}

fn classify_state(
    unit: &DurableUnitObservation,
    projection: Option<&DurableTerminalProjection>,
    result: Option<&DurableTerminalResult>,
    same_boot: bool,
) -> DurableTerminalState {
    if let Some(result) = result {
        return match &result.outcome {
            DurableTerminalOutcome::Terminal(value) => value.state,
            DurableTerminalOutcome::Failure(_) => DurableTerminalState::Failed,
        };
    }
    if !same_boot {
        return DurableTerminalState::Quarantined;
    }
    if projection.is_some_and(|value| value.state == DurableTerminalState::Running)
        && matches!(
            unit.active_state.as_str(),
            "active" | "activating" | "reloading"
        )
    {
        return DurableTerminalState::Running;
    }
    if projection.is_none() && unit.load_state == "not-found" {
        return DurableTerminalState::Prepared;
    }
    DurableTerminalState::Quarantined
}

fn parse_unit_observation(
    expected_unit: &str,
    observed_at_ms: i64,
    bytes: &[u8],
) -> Result<DurableUnitObservation, DurableTerminalError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| DurableTerminalError::ControlOutputInvalid)?;
    let mut properties = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or(DurableTerminalError::ControlOutputInvalid)?;
        if properties.insert(key, value).is_some() {
            return Err(DurableTerminalError::ControlOutputInvalid);
        }
    }
    let id = property(&properties, "Id")?;
    let load_state = property(&properties, "LoadState")?;
    if load_state != "not-found" && id != expected_unit {
        return Err(DurableTerminalError::UnitIdentityMismatch);
    }
    let mut value = DurableUnitObservation {
        unit_name: expected_unit.into(),
        load_state: load_state.into(),
        active_state: property(&properties, "ActiveState")?.into(),
        sub_state: property(&properties, "SubState")?.into(),
        service_result: property(&properties, "Result")?.into(),
        main_pid: property(&properties, "MainPID")?
            .parse()
            .map_err(|_| DurableTerminalError::ControlOutputInvalid)?,
        control_group: property(&properties, "ControlGroup")?.into(),
        exec_main_code: property(&properties, "ExecMainCode")?.into(),
        exec_main_status: property(&properties, "ExecMainStatus")?
            .parse()
            .map_err(|_| DurableTerminalError::ControlOutputInvalid)?,
        invocation_id: property(&properties, "InvocationID")?.into(),
        restart_count: property(&properties, "NRestarts")?
            .parse()
            .map_err(|_| DurableTerminalError::ControlOutputInvalid)?,
        observed_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    value.integrity_sha256 = unit_digest(&value)?;
    Ok(value)
}

fn property<'a>(
    values: &'a BTreeMap<&str, &str>,
    key: &str,
) -> Result<&'a str, DurableTerminalError> {
    values
        .get(key)
        .copied()
        .ok_or(DurableTerminalError::ControlOutputInvalid)
}

fn load_envelope(path: &Path) -> Result<DurableTerminalEnvelope, DurableTerminalError> {
    let value: DurableTerminalEnvelope =
        read_json_optional(path)?.ok_or(DurableTerminalError::UnknownSession)?;
    if value.version != RECORD_VERSION
        || !value.terminal_session_id.is_v7()
        || !value.action_attempt_id.is_v7()
        || value.unit_name != format!("local-ai-terminal-{}.service", value.terminal_session_id)
        || value.prepared_at_ms <= 0
        || value.rows == 0
        || value.columns == 0
        || value.maximum_input_bytes == 0
        || envelope_digest(&value)? != value.integrity_sha256
    {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(value)
}

fn writable_roots(profile: &ProcessSandboxProfile) -> Vec<&PathBuf> {
    std::iter::once(&profile.workspace_root)
        .chain(profile.additional_writable_roots.iter())
        .collect()
}

fn paths_overlap(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

fn read_boot_id() -> Result<String, DurableTerminalError> {
    let value = fs::read_to_string(BOOT_ID_FILE)?;
    let value = value.trim();
    if value.len() != 36
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return Err(DurableTerminalError::InvalidBootIdentity);
    }
    Ok(value.into())
}

fn envelope_digest(value: &DurableTerminalEnvelope) -> Result<Sha256Digest, DurableTerminalError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

fn unit_digest(value: &DurableUnitObservation) -> Result<Sha256Digest, DurableTerminalError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_state_requires_result_or_live_exact_unit() {
        let mut unit = DurableUnitObservation {
            unit_name: "local-ai-terminal-fixture.service".into(),
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            service_result: "success".into(),
            main_pid: 1,
            control_group: "/fixture".into(),
            exec_main_code: "0".into(),
            exec_main_status: 0,
            invocation_id: "fixture".into(),
            restart_count: 0,
            observed_at_ms: 1,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let mut projection = DurableTerminalProjection {
            version: RECORD_VERSION,
            terminal_session_id: TerminalSessionId::new(),
            action_attempt_id: ActionAttemptId::new(),
            request_sha256: Sha256Digest::hash(b"request"),
            state: DurableTerminalState::Running,
            broker_process_id: 1,
            target_process_id: 2,
            started_at_ms: 1,
            observed_at_ms: 1,
            elapsed_ms: 0,
            applied_sequence: 0,
            command_head_sha256: None,
            input_bytes: 0,
            rows: 24,
            columns: 80,
            output: ProcessStreamOutput {
                head_text: String::new(),
                tail_text: String::new(),
                total_bytes: 0,
                retained_bytes: 0,
                truncated: false,
                retained_sha256: Sha256Digest::hash(b""),
                retained_evidence_sha256: Sha256Digest::hash(b""),
            },
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        assert_eq!(
            classify_state(&unit, Some(&projection), None, true),
            DurableTerminalState::Running
        );
        projection.state = DurableTerminalState::Completed;
        assert_eq!(
            classify_state(&unit, Some(&projection), None, true),
            DurableTerminalState::Quarantined,
            "a terminal projection cannot replace the immutable result"
        );
        projection.state = DurableTerminalState::Running;
        unit.active_state = "failed".into();
        assert_eq!(
            classify_state(&unit, Some(&projection), None, true),
            DurableTerminalState::Quarantined
        );
        assert_eq!(
            classify_state(&unit, Some(&projection), None, false),
            DurableTerminalState::Quarantined
        );

        unit.active_state = "active".into();
        projection.state = DurableTerminalState::Completed;
        let receipt = DurableTerminalReceipt {
            version: RECORD_VERSION,
            terminal_session_id: projection.terminal_session_id,
            action_attempt_id: projection.action_attempt_id,
            request_sha256: projection.request_sha256,
            configuration_sha256: Sha256Digest::hash(b"configuration"),
            unit_name: unit.unit_name.clone(),
            state: DurableTerminalState::Quarantined,
            prepared_at_ms: 1,
            observed_at_ms: 2,
            unit,
            projection: Some(projection),
            result: None,
            input_budget: None,
        };
        assert!(
            launch_is_in_progress(&receipt),
            "the exact unit's projection-to-result transition must be adopted"
        );
        assert!(
            command_settlement_in_progress(&receipt),
            "a cross-source terminal transition must be re-observed before rejecting acknowledgement"
        );
    }

}
