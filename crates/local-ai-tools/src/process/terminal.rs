use super::{
    LinuxProcessRunner, ProcessRunRequest, ProcessRunnerError, ProcessSandboxProfile,
    ProcessStreamOutput,
};
use super::linux::retain_stream;
use local_ai_core::{Sha256Digest, TerminalSessionId};
use local_ai_isolation::{BoundedPtyChild, BoundedPtyTermination};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;

const RECEIPT_VERSION: u32 = 1;
const MAXIMUM_SESSIONS: usize = 256;
const MAXIMUM_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionStartRequest {
    pub terminal_session_id: TerminalSessionId,
    pub process: ProcessRunRequest,
    pub rows: u16,
    pub columns: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionObserveRequest {
    pub terminal_session_id: TerminalSessionId,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionWriteRequest {
    pub terminal_session_id: TerminalSessionId,
    /// Exact UTF-8 text to write before any requested line submission.
    pub input: String,
    /// Append one line-feed byte after `input`, equivalent to submitting a line.
    pub submit: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionResizeRequest {
    pub terminal_session_id: TerminalSessionId,
    pub rows: u16,
    pub columns: u16,
}

#[derive(Clone, Copy, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalSessionState {
    Running,
    Completed,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionStartReceipt {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub request_sha256: Sha256Digest,
    pub state: TerminalSessionState,
    pub process_id: u32,
    pub started_at_ms: i64,
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSessionObservation {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub request_sha256: Sha256Digest,
    pub state: TerminalSessionState,
    pub process_id: u32,
    pub started_at_ms: i64,
    pub observed_at_ms: i64,
    pub elapsed_ms: u64,
    pub input_bytes: u64,
    pub output: ProcessStreamOutput,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub program: String,
    pub program_path: PathBuf,
    pub program_sha256: Sha256Digest,
    pub bubblewrap_sha256: Sha256Digest,
    pub sandbox_helper_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub working_directory: PathBuf,
}

struct TerminalRecord {
    request_sha256: Sha256Digest,
    started_at_ms: i64,
    process_name: String,
    program_path: PathBuf,
    program_sha256: Sha256Digest,
    working_directory: PathBuf,
    _policy_file: tempfile::NamedTempFile,
    child: BoundedPtyChild,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct TerminalManagerIdentity {
    version: u32,
    process_configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    maximum_sessions: usize,
    maximum_input_bytes: u64,
}

pub struct LinuxTerminalSessionManager {
    profile: ProcessSandboxProfile,
    evidence_root: PathBuf,
    configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    maximum_sessions: usize,
    sessions: BTreeMap<TerminalSessionId, TerminalRecord>,
}

impl LinuxTerminalSessionManager {
    /// Create an interactive-session manager from an already qualified process runner.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for an invalid capacity or identity.
    pub fn new(
        runner: &LinuxProcessRunner<'_>,
        maximum_sessions: usize,
    ) -> Result<Self, TerminalSessionManagerError> {
        if maximum_sessions == 0 || maximum_sessions > MAXIMUM_SESSIONS {
            return Err(TerminalSessionManagerError::InvalidCapacity);
        }
        let process_isolation_profile_sha256 = runner.isolation_profile_sha256();
        let identity = TerminalManagerIdentity {
            version: RECEIPT_VERSION,
            process_configuration_sha256: runner.configuration_sha256(),
            process_isolation_profile_sha256,
            maximum_sessions,
            maximum_input_bytes: MAXIMUM_INPUT_BYTES,
        };
        Ok(Self {
            profile: runner.profile().clone(),
            evidence_root: runner.evidence_root().to_owned(),
            configuration_sha256: Sha256Digest::hash(&serde_json::to_vec(&identity)?),
            process_isolation_profile_sha256,
            maximum_sessions,
            sessions: BTreeMap::new(),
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
    pub const fn profile(&self) -> &ProcessSandboxProfile {
        &self.profile
    }

    #[must_use]
    pub fn active_sessions(&self) -> usize {
        self.sessions
            .values()
            .filter(|record| record.child.is_running())
            .count()
    }

    /// Start an exact sandboxed process attached to a pseudoterminal.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for invalid identity, capacity,
    /// process preparation, or PTY launch failure.
    pub fn start(
        &mut self,
        request: &TerminalSessionStartRequest,
        started_at_ms: i64,
    ) -> Result<TerminalSessionStartReceipt, TerminalSessionManagerError> {
        if !request.terminal_session_id.is_v7() || started_at_ms <= 0 {
            return Err(TerminalSessionManagerError::InvalidRequest);
        }
        if self.sessions.contains_key(&request.terminal_session_id) {
            return Err(TerminalSessionManagerError::SessionExists(
                request.terminal_session_id,
            ));
        }
        if self.active_sessions() >= self.maximum_sessions {
            return Err(TerminalSessionManagerError::Capacity);
        }
        let evidence = EvidenceStore::open(&self.evidence_root)?;
        let runner = LinuxProcessRunner::new(self.profile.clone(), &evidence)?;
        let prepared = runner.prepare_pty(
            &request.process,
            request.rows,
            request.columns,
            MAXIMUM_INPUT_BYTES,
        )?;
        let child = BoundedPtyChild::spawn(&prepared.spec)?;
        let process_id = child.process_id();
        let request_sha256 = Sha256Digest::hash(&serde_json::to_vec(request)?);
        self.sessions.insert(
            request.terminal_session_id,
            TerminalRecord {
                request_sha256,
                started_at_ms,
                process_name: request.process.program.clone(),
                program_path: prepared.program.path,
                program_sha256: prepared.program.sha256,
                working_directory: prepared.working_directory,
                _policy_file: prepared.policy_file,
                child,
            },
        );
        Ok(TerminalSessionStartReceipt {
            version: RECEIPT_VERSION,
            terminal_session_id: request.terminal_session_id,
            request_sha256,
            state: TerminalSessionState::Running,
            process_id,
            started_at_ms,
        })
    }

    /// Observe the current terminal state and retain the bounded output snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for invalid time, unknown
    /// session, PTY failure, or evidence failure.
    pub fn observe(
        &mut self,
        request: TerminalSessionObserveRequest,
        observed_at_ms: i64,
    ) -> Result<TerminalSessionObservation, TerminalSessionManagerError> {
        validate_observed_at(observed_at_ms)?;
        let record = self.sessions.get_mut(&request.terminal_session_id).ok_or(
            TerminalSessionManagerError::UnknownSession(request.terminal_session_id),
        )?;
        record.child.poll()?;
        observation(
            &self.profile,
            &self.evidence_root,
            self.process_isolation_profile_sha256,
            request.terminal_session_id,
            record,
            observed_at_ms,
        )
    }

    /// Write exact UTF-8 bytes to a running terminal and immediately observe it.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for invalid time, unknown or
    /// settled session, input-budget exhaustion, PTY failure, or evidence failure.
    pub fn write(
        &mut self,
        request: &TerminalSessionWriteRequest,
        observed_at_ms: i64,
    ) -> Result<TerminalSessionObservation, TerminalSessionManagerError> {
        validate_observed_at(observed_at_ms)?;
        let record = self.sessions.get_mut(&request.terminal_session_id).ok_or(
            TerminalSessionManagerError::UnknownSession(request.terminal_session_id),
        )?;
        record.child.poll()?;
        if record.child.final_receipt().is_some() {
            return Err(TerminalSessionManagerError::SessionSettled);
        }
        let mut input = request.input.as_bytes().to_vec();
        if request.submit {
            input.push(b'\n');
        }
        record.child.write_input(&input)?;
        record.child.poll()?;
        observation(
            &self.profile,
            &self.evidence_root,
            self.process_isolation_profile_sha256,
            request.terminal_session_id,
            record,
            observed_at_ms,
        )
    }

    /// Resize a running terminal and immediately observe it.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for invalid time, dimensions,
    /// unknown or settled session, PTY failure, or evidence failure.
    pub fn resize(
        &mut self,
        request: TerminalSessionResizeRequest,
        observed_at_ms: i64,
    ) -> Result<TerminalSessionObservation, TerminalSessionManagerError> {
        validate_observed_at(observed_at_ms)?;
        let record = self.sessions.get_mut(&request.terminal_session_id).ok_or(
            TerminalSessionManagerError::UnknownSession(request.terminal_session_id),
        )?;
        record.child.poll()?;
        if record.child.final_receipt().is_some() {
            return Err(TerminalSessionManagerError::SessionSettled);
        }
        record.child.resize(request.rows, request.columns)?;
        observation(
            &self.profile,
            &self.evidence_root,
            self.process_isolation_profile_sha256,
            request.terminal_session_id,
            record,
            observed_at_ms,
        )
    }

    /// Cancel a terminal process group and return its final observation.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalSessionManagerError`] for invalid time, unknown
    /// session, PTY cleanup failure, or evidence failure.
    pub fn cancel(
        &mut self,
        request: TerminalSessionObserveRequest,
        observed_at_ms: i64,
    ) -> Result<TerminalSessionObservation, TerminalSessionManagerError> {
        validate_observed_at(observed_at_ms)?;
        let record = self.sessions.get_mut(&request.terminal_session_id).ok_or(
            TerminalSessionManagerError::UnknownSession(request.terminal_session_id),
        )?;
        record.child.cancel()?;
        observation(
            &self.profile,
            &self.evidence_root,
            self.process_isolation_profile_sha256,
            request.terminal_session_id,
            record,
            observed_at_ms,
        )
    }
}

fn observation(
    profile: &ProcessSandboxProfile,
    evidence_root: &std::path::Path,
    isolation_profile_sha256: Sha256Digest,
    terminal_session_id: TerminalSessionId,
    record: &TerminalRecord,
    observed_at_ms: i64,
) -> Result<TerminalSessionObservation, TerminalSessionManagerError> {
    let evidence = EvidenceStore::open(evidence_root)?;
    let snapshot = record.child.snapshot()?;
    let output = retain_stream(&evidence, &snapshot.output)?;
    let final_receipt = record.child.final_receipt();
    let (state, elapsed_ms, input_bytes, exit_code, exit_signal, forced_kill) =
        if let Some(receipt) = final_receipt {
            (
                match receipt.termination {
                    BoundedPtyTermination::Completed => TerminalSessionState::Completed,
                    BoundedPtyTermination::Cancelled => TerminalSessionState::Cancelled,
                    BoundedPtyTermination::TimedOut => TerminalSessionState::TimedOut,
                },
                receipt.elapsed_ms,
                receipt.input_bytes,
                receipt.exit_code,
                receipt.exit_signal,
                receipt.forced_kill,
            )
        } else {
            (
                TerminalSessionState::Running,
                snapshot.elapsed_ms,
                snapshot.input_bytes,
                None,
                None,
                false,
            )
        };
    Ok(TerminalSessionObservation {
        version: RECEIPT_VERSION,
        terminal_session_id,
        request_sha256: record.request_sha256,
        state,
        process_id: record.child.process_id(),
        started_at_ms: record.started_at_ms,
        observed_at_ms,
        elapsed_ms,
        input_bytes,
        output,
        exit_code,
        exit_signal,
        forced_kill,
        program: record.process_name.clone(),
        program_path: record.program_path.clone(),
        program_sha256: record.program_sha256,
        bubblewrap_sha256: profile.bubblewrap.sha256,
        sandbox_helper_sha256: profile.sandbox_helper.sha256,
        isolation_profile_sha256,
        working_directory: record.working_directory.clone(),
    })
}

fn validate_observed_at(observed_at_ms: i64) -> Result<(), TerminalSessionManagerError> {
    if observed_at_ms <= 0 {
        return Err(TerminalSessionManagerError::InvalidRequest);
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum TerminalSessionManagerError {
    #[error("terminal-session manager capacity is invalid")]
    InvalidCapacity,
    #[error("terminal-session request is invalid")]
    InvalidRequest,
    #[error("terminal-session capacity is exhausted")]
    Capacity,
    #[error("terminal session already exists: {0}")]
    SessionExists(TerminalSessionId),
    #[error("terminal session does not exist: {0}")]
    UnknownSession(TerminalSessionId),
    #[error("terminal session has already settled")]
    SessionSettled,
    #[error("terminal-session process preparation failed: {0}")]
    Process(#[from] ProcessRunnerError),
    #[error("terminal-session execution failed: {0}")]
    Terminal(#[from] local_ai_isolation::BoundedPtyError),
    #[error("terminal-session evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("terminal-session identity JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}
