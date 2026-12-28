//! Shared durable terminal journal, command chain and broker behavior.
use super::{ProcessRunRequest, ProcessStreamOutput};
use local_ai_core::{ActionAttemptId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_isolation::{BoundedPtyChild, BoundedPtyTermination, BoundedStreamReceipt};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::{
    fs::{self, File},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(windows)]
use std::io;
use tempfile::NamedTempFile;
use thiserror::Error;

pub(crate) const RECORD_VERSION: u32 = 1;
pub(crate) const MAXIMUM_RECORD_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAXIMUM_COMMANDS: u64 = 65_536;
pub(crate) const MAXIMUM_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const BROKER_POLL_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const REQUEST_FILE: &str = "terminal-request.json";
pub(crate) const PROJECTION_FILE: &str = "terminal-projection.json";
pub(crate) const RESULT_FILE: &str = "terminal-result.json";
pub(crate) const COMMAND_DIRECTORY: &str = "commands";

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalStartRequest {
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub process: ProcessRunRequest,
    pub rows: u16,
    pub columns: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum DurableTerminalCommandKind {
    Write { input: String, submit: bool },
    Resize { rows: u16, columns: u16 },
    Cancel,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalCommand {
    pub version: u32,
    pub command_id: EventId,
    pub terminal_session_id: TerminalSessionId,
    pub request_sha256: Sha256Digest,
    pub sequence: u64,
    pub previous_command_sha256: Option<Sha256Digest>,
    pub requested_at_ms: i64,
    pub command: DurableTerminalCommandKind,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableTerminalState {
    Prepared,
    Running,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    Quarantined,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalProjection {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub state: DurableTerminalState,
    pub broker_process_id: u32,
    pub target_process_id: u32,
    pub started_at_ms: i64,
    pub observed_at_ms: i64,
    pub elapsed_ms: u64,
    pub applied_sequence: u64,
    pub command_head_sha256: Option<Sha256Digest>,
    pub input_bytes: u64,
    pub rows: u16,
    pub columns: u16,
    pub output: ProcessStreamOutput,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalExit {
    pub state: DurableTerminalState,
    pub broker_process_id: u32,
    pub target_process_id: u32,
    pub elapsed_ms: u64,
    pub input_bytes: u64,
    pub applied_sequence: u64,
    pub command_head_sha256: Option<Sha256Digest>,
    pub rows: u16,
    pub columns: u16,
    pub output: ProcessStreamOutput,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalFailure {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum DurableTerminalOutcome {
    Terminal(Box<DurableTerminalExit>),
    Failure(DurableTerminalFailure),
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalResult {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub outcome: DurableTerminalOutcome,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableTerminalInputBudget {
    pub maximum_bytes: u64,
    pub used_bytes: u64,
    pub remaining_bytes: u64,
}

struct BrokerCommandState {
    sequence: u64,
    head_sha256: Option<Sha256Digest>,
    rows: u16,
    columns: u16,
}

pub(crate) struct TerminalBrokerBinding {
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub rows: u16,
    pub columns: u16,
    pub maximum_input_bytes: u64,
}

pub(crate) fn run_terminal_broker_child(
    binding: &TerminalBrokerBinding,
    directory: &Path,
    evidence: &EvidenceStore,
    mut child: BoundedPtyChild,
    started_at_ms: i64,
) -> Result<DurableTerminalExit, DurableTerminalError> {
    let broker_process_id = std::process::id();
    let target_process_id = child.process_id();
    let mut command_state = BrokerCommandState {
        sequence: 0,
        head_sha256: None,
        rows: binding.rows,
        columns: binding.columns,
    };
    let mut last_projection_identity = None;
    loop {
        let snapshot = child.poll()?;
        let output = retain_terminal_stream(evidence, &snapshot.output)?;
        let state = if snapshot.running {
            DurableTerminalState::Running
        } else {
            match child
                .final_receipt()
                .ok_or(DurableTerminalError::IntegrityMismatch)?
                .termination
            {
                BoundedPtyTermination::Completed => DurableTerminalState::Completed,
                BoundedPtyTermination::Cancelled => DurableTerminalState::Cancelled,
                BoundedPtyTermination::TimedOut => DurableTerminalState::TimedOut,
            }
        };
        let mut projection = DurableTerminalProjection {
            version: RECORD_VERSION,
            terminal_session_id: binding.terminal_session_id,
            action_attempt_id: binding.action_attempt_id,
            request_sha256: binding.request_sha256,
            state,
            broker_process_id,
            target_process_id,
            started_at_ms,
            observed_at_ms: now_ms()?,
            elapsed_ms: snapshot.elapsed_ms,
            applied_sequence: command_state.sequence,
            command_head_sha256: command_state.head_sha256,
            input_bytes: snapshot.input_bytes,
            rows: command_state.rows,
            columns: command_state.columns,
            output: output.clone(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        projection.integrity_sha256 = projection_digest(&projection)?;
        let projection_identity = (
            projection.state,
            projection.applied_sequence,
            projection.command_head_sha256,
            projection.input_bytes,
            projection.output.total_bytes,
            projection.output.retained_sha256,
            projection.rows,
            projection.columns,
        );
        if last_projection_identity != Some(projection_identity) {
            atomic_replace(
                &directory.join(PROJECTION_FILE),
                &serde_json::to_vec(&projection)?,
            )?;
            last_projection_identity = Some(projection_identity);
        }
        if !snapshot.running {
            let receipt = child
                .final_receipt()
                .ok_or(DurableTerminalError::IntegrityMismatch)?;
            return Ok(DurableTerminalExit {
                state,
                broker_process_id,
                target_process_id,
                elapsed_ms: receipt.elapsed_ms,
                input_bytes: receipt.input_bytes,
                applied_sequence: command_state.sequence,
                command_head_sha256: command_state.head_sha256,
                rows: command_state.rows,
                columns: command_state.columns,
                output,
                exit_code: receipt.exit_code,
                exit_signal: receipt.exit_signal,
                forced_kill: receipt.forced_kill,
            });
        }
        if apply_next_terminal_command(&mut child, binding, directory, &mut command_state)? {
            continue;
        }
        thread::sleep(BROKER_POLL_INTERVAL);
    }
}

fn apply_next_terminal_command(
    child: &mut BoundedPtyChild,
    binding: &TerminalBrokerBinding,
    directory: &Path,
    state: &mut BrokerCommandState,
) -> Result<bool, DurableTerminalError> {
    let next = state
        .sequence
        .checked_add(1)
        .ok_or(DurableTerminalError::CommandLimit)?;
    if next > MAXIMUM_COMMANDS {
        return Err(DurableTerminalError::CommandLimit);
    }
    let command_directory = directory.join(COMMAND_DIRECTORY);
    let Some(command) = load_command_optional(&command_path(&command_directory, next))? else {
        reject_skipped_command(&command_directory, next.saturating_add(1))?;
        return Ok(false);
    };
    validate_command(
        &command,
        binding,
        next,
        state.head_sha256,
        binding.maximum_input_bytes,
    )?;
    match &command.command {
        DurableTerminalCommandKind::Write { input, submit } => {
            let mut bytes = input.as_bytes().to_vec();
            if *submit {
                #[cfg(target_os = "linux")]
                bytes.push(b'\n');
                // ConPTY's native console Enter is CR. Explicit input is kept
                // byte-for-byte; only submit=true supplies this one byte.
                #[cfg(windows)]
                bytes.push(b'\r');
            }
            child.write_input(&bytes)?;
        }
        DurableTerminalCommandKind::Resize { rows, columns } => {
            child.resize(*rows, *columns)?;
            state.rows = *rows;
            state.columns = *columns;
        }
        DurableTerminalCommandKind::Cancel => {
            child.cancel()?;
        }
    }
    state.sequence = next;
    state.head_sha256 = Some(command.integrity_sha256);
    Ok(true)
}

pub(crate) fn validate_identity_and_time(
    terminal_session_id: TerminalSessionId,
    observed_at_ms: i64,
) -> Result<(), DurableTerminalError> {
    if !terminal_session_id.is_v7() || observed_at_ms <= 0 {
        return Err(DurableTerminalError::InvalidRequest);
    }
    Ok(())
}

pub(crate) fn validate_remaining_input(
    command: &DurableTerminalCommandKind,
    maximum_bytes: u64,
    used_bytes: u64,
) -> Result<(), DurableTerminalError> {
    if let DurableTerminalCommandKind::Write { input, submit } = command {
        let requested_bytes = u64::try_from(input.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::from(*submit));
        let remaining_bytes = maximum_bytes.saturating_sub(used_bytes);
        if requested_bytes > remaining_bytes {
            return Err(DurableTerminalError::InputBudgetExceeded {
                requested_bytes,
                remaining_bytes,
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_command_kind(
    command: &DurableTerminalCommandKind,
    maximum_input_bytes: u64,
) -> Result<(), DurableTerminalError> {
    match command {
        DurableTerminalCommandKind::Write { input, submit } => {
            let bytes = u64::try_from(input.len()).unwrap_or(u64::MAX);
            if input.is_empty() || bytes.saturating_add(u64::from(*submit)) > maximum_input_bytes {
                return Err(DurableTerminalError::InvalidRequest);
            }
        }
        DurableTerminalCommandKind::Resize { rows, columns } => {
            if *rows == 0 || *columns == 0 {
                return Err(DurableTerminalError::InvalidRequest);
            }
        }
        DurableTerminalCommandKind::Cancel => {}
    }
    Ok(())
}

pub(crate) fn validate_command(
    value: &DurableTerminalCommand,
    binding: &TerminalBrokerBinding,
    sequence: u64,
    previous: Option<Sha256Digest>,
    maximum_input_bytes: u64,
) -> Result<(), DurableTerminalError> {
    if value.version != RECORD_VERSION
        || !value.command_id.is_v7()
        || value.terminal_session_id != binding.terminal_session_id
        || value.request_sha256 != binding.request_sha256
        || value.sequence != sequence
        || value.previous_command_sha256 != previous
        || value.requested_at_ms <= 0
    {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    validate_command_kind(&value.command, maximum_input_bytes)?;
    if command_digest(value)? != value.integrity_sha256 {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(())
}

pub(crate) fn verify_command_chain(
    directory: &Path,
    applied_sequence: u64,
    expected_head: Option<Sha256Digest>,
) -> Result<(), DurableTerminalError> {
    if applied_sequence > MAXIMUM_COMMANDS || expected_head.is_some() != (applied_sequence > 0) {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    let mut previous = None;
    for sequence in 1..=applied_sequence {
        let value = load_command_optional(&command_path(directory, sequence))?
            .ok_or(DurableTerminalError::IntegrityMismatch)?;
        if value.sequence != sequence
            || value.previous_command_sha256 != previous
            || command_digest(&value)? != value.integrity_sha256
        {
            return Err(DurableTerminalError::IntegrityMismatch);
        }
        previous = Some(value.integrity_sha256);
    }
    if previous != expected_head {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    reject_skipped_command(directory, applied_sequence.saturating_add(2))?;
    Ok(())
}

pub(crate) fn reject_skipped_command(
    directory: &Path,
    next_sequence: u64,
) -> Result<(), DurableTerminalError> {
    let entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    if entries.len() > usize::try_from(MAXIMUM_COMMANDS).unwrap_or(usize::MAX) {
        return Err(DurableTerminalError::CommandLimit);
    }
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| DurableTerminalError::InvalidStatePath)?;
        let sequence = parse_command_filename(&name)?;
        if sequence >= next_sequence {
            return Err(DurableTerminalError::IntegrityMismatch);
        }
    }
    Ok(())
}

pub(crate) fn highest_command_sequence(directory: &Path) -> Result<u64, DurableTerminalError> {
    let mut highest = 0;
    for entry in fs::read_dir(directory)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| DurableTerminalError::InvalidStatePath)?;
        highest = highest.max(parse_command_filename(&name)?);
    }
    Ok(highest)
}

pub(crate) fn find_command_by_id(
    directory: &Path,
    command_id: EventId,
) -> Result<Option<DurableTerminalCommand>, DurableTerminalError> {
    let mut found = None;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| DurableTerminalError::InvalidStatePath)?;
        parse_command_filename(&name)?;
        let value =
            load_command_optional(&entry.path())?.ok_or(DurableTerminalError::IntegrityMismatch)?;
        if value.command_id == command_id {
            if found.is_some() {
                return Err(DurableTerminalError::IntegrityMismatch);
            }
            found = Some(value);
        }
    }
    Ok(found)
}

pub(crate) fn command_path(directory: &Path, sequence: u64) -> PathBuf {
    directory.join(format!("{sequence:020}.json"))
}

pub(crate) fn parse_command_filename(value: &str) -> Result<u64, DurableTerminalError> {
    if value.len() != 25 || value.get(20..) != Some(".json") {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    value[..20]
        .parse()
        .map_err(|_| DurableTerminalError::InvalidStatePath)
}

pub(crate) fn load_projection_optional(
    path: &Path,
) -> Result<Option<DurableTerminalProjection>, DurableTerminalError> {
    let value = read_json_optional::<DurableTerminalProjection>(path)?;
    if value.as_ref().is_some_and(|value| {
        value.version != RECORD_VERSION
            || !matches!(
                value.state,
                DurableTerminalState::Running
                    | DurableTerminalState::Completed
                    | DurableTerminalState::Cancelled
                    | DurableTerminalState::TimedOut
            )
            || value.broker_process_id == 0
            || value.target_process_id == 0
            || value.started_at_ms <= 0
            || value.observed_at_ms < value.started_at_ms
            || value.command_head_sha256.is_some() != (value.applied_sequence > 0)
            || value.rows == 0
            || value.columns == 0
            || projection_digest(value).ok() != Some(value.integrity_sha256)
    }) {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(value)
}

pub(crate) fn load_result_optional(
    path: &Path,
) -> Result<Option<DurableTerminalResult>, DurableTerminalError> {
    let value = read_json_optional::<DurableTerminalResult>(path)?;
    if value.as_ref().is_some_and(|value| {
        value.version != RECORD_VERSION
            || value.started_at_ms <= 0
            || value.finished_at_ms < value.started_at_ms
            || !valid_terminal_outcome(&value.outcome)
            || result_digest(value).ok() != Some(value.integrity_sha256)
    }) {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(value)
}

pub(crate) fn valid_terminal_outcome(outcome: &DurableTerminalOutcome) -> bool {
    match outcome {
        DurableTerminalOutcome::Terminal(exit) => {
            matches!(
                exit.state,
                DurableTerminalState::Completed
                    | DurableTerminalState::Cancelled
                    | DurableTerminalState::TimedOut
            ) && exit.broker_process_id > 0
                && exit.target_process_id > 0
                && exit.command_head_sha256.is_some() == (exit.applied_sequence > 0)
                && exit.rows > 0
                && exit.columns > 0
        }
        DurableTerminalOutcome::Failure(failure) => {
            !failure.code.is_empty()
                && failure.code.len() <= 128
                && !failure.message.is_empty()
                && failure.message.len() <= 4_096
        }
    }
}

pub(crate) fn validate_terminal_projection(
    projection: &DurableTerminalProjection,
    exit: &DurableTerminalExit,
) -> Result<(), DurableTerminalError> {
    if projection.state != exit.state
        || projection.broker_process_id != exit.broker_process_id
        || projection.target_process_id != exit.target_process_id
        || projection.elapsed_ms != exit.elapsed_ms
        || projection.input_bytes != exit.input_bytes
        || projection.applied_sequence != exit.applied_sequence
        || projection.command_head_sha256 != exit.command_head_sha256
        || projection.rows != exit.rows
        || projection.columns != exit.columns
        || projection.output != exit.output
    {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(())
}

pub(crate) fn load_command_optional(
    path: &Path,
) -> Result<Option<DurableTerminalCommand>, DurableTerminalError> {
    let value = read_json_optional::<DurableTerminalCommand>(path)?;
    if value.as_ref().is_some_and(|value| {
        value.version != RECORD_VERSION
            || value.sequence == 0
            || value.sequence > MAXIMUM_COMMANDS
            || command_digest(value).ok() != Some(value.integrity_sha256)
    }) {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    Ok(value)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_json_optional<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>, DurableTerminalError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.len() > MAXIMUM_RECORD_BYTES
        || metadata.mode() & 0o077 != 0
    {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    File::open(path)?
        .take(MAXIMUM_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

pub(crate) fn atomic_write_once(path: &Path, bytes: &[u8]) -> Result<(), DurableTerminalError> {
    let directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    atomic_write_once_from(path, bytes, directory)
}

pub(crate) fn atomic_write_command_once(
    path: &Path,
    bytes: &[u8],
) -> Result<(), DurableTerminalError> {
    let command_directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    let session_directory = command_directory
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    atomic_write_once_from(path, bytes, session_directory)
}

#[cfg(target_os = "linux")]
pub(crate) fn atomic_write_once_from(
    path: &Path,
    bytes: &[u8],
    staging_directory: &Path,
) -> Result<(), DurableTerminalError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    let destination_directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    validate_session_directory(destination_directory)?;
    validate_session_directory(staging_directory)?;
    let mut staged = NamedTempFile::new_in(staging_directory)?;
    staged
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            DurableTerminalError::ChangedReplay
        } else {
            DurableTerminalError::Io(error.error)
        }
    })?;
    sync_directory(destination_directory)?;
    if staging_directory != destination_directory {
        sync_directory(staging_directory)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), DurableTerminalError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    let directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    validate_session_directory(directory)?;
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != rustix::process::getuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(DurableTerminalError::InvalidStatePath);
        }
    }
    let mut staged = NamedTempFile::new_in(directory)?;
    staged
        .as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged
        .persist(path)
        .map_err(|error| DurableTerminalError::Io(error.error))?;
    sync_directory(directory)
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_session_directory(path: &Path) -> Result<(), DurableTerminalError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn canonical_private_directory(path: &Path) -> Result<PathBuf, DurableTerminalError> {
    let metadata = fs::symlink_metadata(path)?;
    let canonical = fs::canonicalize(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || canonical != path
        || metadata.mode() & 0o077 != 0
    {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    Ok(canonical)
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_directory(path: &Path) -> Result<(), DurableTerminalError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub(crate) fn now_ms() -> Result<i64, DurableTerminalError> {
    let milliseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DurableTerminalError::InvalidClock)?
        .as_millis();
    i64::try_from(milliseconds).map_err(|_| DurableTerminalError::InvalidClock)
}

pub(crate) fn command_digest(
    value: &DurableTerminalCommand,
) -> Result<Sha256Digest, DurableTerminalError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

pub(crate) fn projection_digest(
    value: &DurableTerminalProjection,
) -> Result<Sha256Digest, DurableTerminalError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

pub(crate) fn result_digest(
    value: &DurableTerminalResult,
) -> Result<Sha256Digest, DurableTerminalError> {
    let mut copy = value.clone();
    copy.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&copy)?))
}

pub(crate) fn bounded_error_message(error: &DurableTerminalError) -> String {
    error.to_string().chars().take(2_048).collect()
}

#[derive(Debug, Error)]
pub enum DurableTerminalError {
    #[error("invalid durable terminal supervisor profile")]
    InvalidProfile,
    #[error("invalid durable terminal request")]
    InvalidRequest,
    #[error("process.timeout_ms must be between 1 and {maximum_ms}; requested {requested_ms}")]
    InvalidTimeout { requested_ms: u64, maximum_ms: u64 },
    #[error("durable terminal state path is unsafe")]
    InvalidStatePath,
    #[error("durable terminal state overlaps a sandbox write grant")]
    StateExposedToSandbox,
    #[error("invalid user-systemd control environment")]
    InvalidControlEnvironment,
    #[error("durable terminal record exceeds its bound")]
    RecordTooLarge,
    #[error("durable terminal identity or record digest changed")]
    IntegrityMismatch,
    #[error("durable terminal replay changed")]
    ChangedReplay,
    #[error("durable terminal session is unknown")]
    UnknownSession,
    #[error("durable terminal command is unknown")]
    UnknownCommand,
    #[error("durable terminal session is not running")]
    SessionNotRunning,
    #[error("durable terminal manager configuration changed")]
    ConfigurationChanged,
    #[error("durable terminal unit identity changed")]
    UnitIdentityMismatch,
    #[error("durable terminal control output is invalid")]
    ControlOutputInvalid,
    #[error("durable terminal control command failed: {0}")]
    ControlCommandFailed(&'static str),
    #[error("durable terminal launch occurred but the exact unit is unidentifiable")]
    UnidentifiableLaunch,
    #[error("durable terminal launch is ambiguous across a host reboot")]
    CrossBootAmbiguity,
    #[error("durable terminal controller is stale or another command is pending")]
    StaleController,
    #[error("durable terminal command limit is exhausted")]
    CommandLimit,
    #[error("durable terminal command was not acknowledged")]
    CommandUnacknowledged,
    #[error(
        "terminal write needs {requested_bytes} bytes, but {remaining_bytes} bytes remain; session unchanged. Use a shorter write or start another session"
    )]
    InputBudgetExceeded {
        requested_bytes: u64,
        remaining_bytes: u64,
    },
    #[error("durable terminal unit cannot be released before terminal state")]
    ReleaseBeforeTerminal,
    #[error("durable terminal unit remained active after release")]
    ReleaseIncomplete,
    #[error("durable terminal supervisor binary identity changed")]
    SupervisorIdentityChanged,
    #[error("host boot identity is invalid")]
    InvalidBootIdentity,
    #[error("host clock is invalid")]
    InvalidClock,
    #[error("durable terminal JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("durable terminal evidence failed: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error("durable terminal process runner failed: {0}")]
    #[cfg(target_os = "linux")]
    Process(#[from] super::ProcessRunnerError),
    #[cfg(windows)]
    #[error("durable terminal process runner failed: {0}")]
    Process(#[from] super::native_windows::WindowsProcessError),
    #[error("durable terminal execution failed: {0}")]
    Terminal(#[from] local_ai_isolation::BoundedPtyError),
    #[error("durable terminal control failed: {0}")]
    Control(#[from] local_ai_isolation::BoundedCommandError),
    #[error("durable terminal I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

impl DurableTerminalError {
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::InvalidProfile => "invalid_profile",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidTimeout { .. } => "invalid_timeout",
            Self::InvalidStatePath => "invalid_state_path",
            Self::StateExposedToSandbox => "state_exposed_to_sandbox",
            Self::InvalidControlEnvironment => "invalid_control_environment",
            Self::RecordTooLarge => "record_too_large",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::ChangedReplay => "changed_replay",
            Self::UnknownSession => "unknown_session",
            Self::UnknownCommand => "unknown_command",
            Self::SessionNotRunning => "session_not_running",
            Self::ConfigurationChanged => "configuration_changed",
            Self::UnitIdentityMismatch => "unit_identity_mismatch",
            Self::ControlOutputInvalid => "control_output_invalid",
            Self::ControlCommandFailed(_) => "control_command_failed",
            Self::UnidentifiableLaunch => "unidentifiable_launch",
            Self::CrossBootAmbiguity => "cross_boot_ambiguity",
            Self::StaleController => "stale_controller",
            Self::CommandLimit => "command_limit",
            Self::CommandUnacknowledged => "command_unacknowledged",
            Self::InputBudgetExceeded { .. } => "input_budget_exceeded",
            Self::ReleaseBeforeTerminal => "release_before_terminal",
            Self::ReleaseIncomplete => "release_incomplete",
            Self::SupervisorIdentityChanged => "supervisor_identity_changed",
            Self::InvalidBootIdentity => "invalid_boot_identity",
            Self::InvalidClock => "invalid_clock",
            Self::Json(_) => "json_failed",
            Self::Evidence(_) => "evidence_failed",
            Self::Process(_) => "process_failed",
            Self::Terminal(_) => "terminal_failed",
            Self::Control(_) => "control_failed",
            Self::Io(_) => "io_failed",
        }
    }
}

fn retain_terminal_stream(
    evidence: &EvidenceStore,
    stream: &BoundedStreamReceipt,
) -> Result<ProcessStreamOutput, DurableTerminalError> {
    let retained = stream.retained_bytes();
    // Retain the original Linux error classification as well as receipt bytes.
    #[cfg(target_os = "linux")]
    let receipt = evidence.put_bytes(&retained).map_err(|error| {
        DurableTerminalError::Process(super::ProcessRunnerError::Evidence(error))
    })?;
    #[cfg(windows)]
    let receipt = evidence.put_bytes(&retained)?;
    Ok(ProcessStreamOutput {
        head_text: String::from_utf8_lossy(&stream.head).into_owned(),
        tail_text: String::from_utf8_lossy(&stream.tail).into_owned(),
        total_bytes: stream.total_bytes,
        retained_bytes: u64::try_from(retained.len()).unwrap_or(u64::MAX),
        truncated: stream.truncated,
        retained_sha256: Sha256Digest::hash(&retained),
        retained_evidence_sha256: receipt.sha256,
    })
}

#[cfg(windows)]
pub(crate) fn read_json_optional<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>, DurableTerminalError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAXIMUM_RECORD_BYTES
        || !local_ai_host::private_fs::is_private(path)?
    {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    let parent = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    let root = local_ai_host::filesystem::Root::open(parent)?;
    let (file, _) = root.open_read(name).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.take(MAXIMUM_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
#[cfg(windows)]
pub(crate) fn atomic_write_once_from(
    path: &Path,
    bytes: &[u8],
    staging_directory: &Path,
) -> Result<(), DurableTerminalError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    let destination_directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    validate_session_directory(destination_directory)?;
    validate_session_directory(staging_directory)?;
    let mut staged = NamedTempFile::new_in(staging_directory)?;
    local_ai_host::private_fs::restrict(staged.path())?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            DurableTerminalError::ChangedReplay
        } else {
            DurableTerminalError::Io(error.error)
        }
    })?;
    sync_directory(destination_directory)?;
    if staging_directory != destination_directory {
        sync_directory(staging_directory)?;
    }
    Ok(())
}
#[cfg(windows)]
pub(crate) fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), DurableTerminalError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAXIMUM_RECORD_BYTES {
        return Err(DurableTerminalError::RecordTooLarge);
    }
    let directory = path
        .parent()
        .ok_or(DurableTerminalError::InvalidStatePath)?;
    validate_session_directory(directory)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || !local_ai_host::private_fs::is_private(path)?
        {
            return Err(DurableTerminalError::InvalidStatePath);
        }
    }
    let mut staged = NamedTempFile::new_in(directory)?;
    local_ai_host::private_fs::restrict(staged.path())?;
    staged.write_all(bytes)?;
    staged.as_file_mut().sync_all()?;
    staged
        .persist(path)
        .map_err(|error| DurableTerminalError::Io(error.error))?;
    sync_directory(directory)
}
#[cfg(windows)]
pub(crate) fn validate_session_directory(path: &Path) -> Result<(), DurableTerminalError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || !local_ai_host::private_fs::is_private(path)?
    {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    Ok(())
}
#[cfg(windows)]
pub(crate) fn canonical_private_directory(path: &Path) -> Result<PathBuf, DurableTerminalError> {
    validate_session_directory(path)?;
    let canonical = path.canonicalize()?;
    if !local_ai_host::is_canonical_path(path)? {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    Ok(canonical)
}
#[cfg(windows)]
pub(crate) fn sync_directory(path: &Path) -> Result<(), DurableTerminalError> {
    Ok(local_ai_host::private_fs::sync_directory(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_input_remaining_counts_utf8_and_submit_without_blocking_control() {
        let write = DurableTerminalCommandKind::Write {
            input: "é".into(),
            submit: true,
        };
        assert!(matches!(
            validate_remaining_input(&write, 4, 2),
            Err(DurableTerminalError::InputBudgetExceeded {
                requested_bytes: 3,
                remaining_bytes: 2
            })
        ));
        validate_remaining_input(
            &DurableTerminalCommandKind::Write {
                input: "é".into(),
                submit: false,
            },
            4,
            2,
        )
        .unwrap();
        validate_remaining_input(
            &DurableTerminalCommandKind::Resize {
                rows: 24,
                columns: 80,
            },
            4,
            4,
        )
        .unwrap();
        validate_remaining_input(&DurableTerminalCommandKind::Cancel, 4, 4).unwrap();
    }

    #[test]
    fn command_digest_binds_sequence_predecessor_and_payload() {
        let terminal_session_id = TerminalSessionId::new();
        let mut command = DurableTerminalCommand {
            version: RECORD_VERSION,
            command_id: EventId::new(),
            terminal_session_id,
            request_sha256: Sha256Digest::hash(b"request"),
            sequence: 1,
            previous_command_sha256: None,
            requested_at_ms: 1,
            command: DurableTerminalCommandKind::Write {
                input: "alpha".into(),
                submit: true,
            },
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        command.integrity_sha256 = command_digest(&command).expect("digest");
        let original = command.integrity_sha256;
        command.sequence = 2;
        assert_ne!(command_digest(&command).expect("sequence digest"), original);
        command.sequence = 1;
        command.previous_command_sha256 = Some(Sha256Digest::hash(b"prior"));
        assert_ne!(
            command_digest(&command).expect("predecessor digest"),
            original
        );
        command.previous_command_sha256 = None;
        command.command = DurableTerminalCommandKind::Resize {
            rows: 40,
            columns: 120,
        };
        assert_ne!(command_digest(&command).expect("payload digest"), original);
    }

    #[test]
    fn terminal_projection_and_result_must_bind_the_same_command_chain() {
        let output = ProcessStreamOutput {
            head_text: "done\n".into(),
            tail_text: String::new(),
            total_bytes: 5,
            retained_bytes: 5,
            truncated: false,
            retained_sha256: Sha256Digest::hash(b"done\n"),
            retained_evidence_sha256: Sha256Digest::hash(b"evidence"),
        };
        let head = Sha256Digest::hash(b"command");
        let projection = DurableTerminalProjection {
            version: RECORD_VERSION,
            terminal_session_id: TerminalSessionId::new(),
            action_attempt_id: ActionAttemptId::new(),
            request_sha256: Sha256Digest::hash(b"request"),
            state: DurableTerminalState::Completed,
            broker_process_id: 10,
            target_process_id: 11,
            started_at_ms: 1,
            observed_at_ms: 2,
            elapsed_ms: 1,
            applied_sequence: 1,
            command_head_sha256: Some(head),
            input_bytes: 6,
            rows: 40,
            columns: 120,
            output: output.clone(),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let mut exit = DurableTerminalExit {
            state: DurableTerminalState::Completed,
            broker_process_id: 10,
            target_process_id: 11,
            elapsed_ms: 1,
            input_bytes: 6,
            applied_sequence: 1,
            command_head_sha256: Some(head),
            rows: 40,
            columns: 120,
            output,
            exit_code: Some(0),
            exit_signal: None,
            forced_kill: false,
        };
        validate_terminal_projection(&projection, &exit).expect("exact terminal binding");
        assert!(valid_terminal_outcome(&DurableTerminalOutcome::Terminal(
            Box::new(exit.clone())
        )));
        exit.command_head_sha256 = Some(Sha256Digest::hash(b"changed"));
        assert!(matches!(
            validate_terminal_projection(&projection, &exit),
            Err(DurableTerminalError::IntegrityMismatch)
        ));
    }

    #[test]
    fn command_publication_is_atomic_and_the_next_sequence_is_not_a_skip() {
        let root = tempfile::tempdir().expect("root");
        let session = root.path().join("session");
        let commands = session.join(COMMAND_DIRECTORY);
        fs::create_dir(&session).expect("session");
        #[cfg(target_os = "linux")]
        fs::set_permissions(&session, fs::Permissions::from_mode(0o700)).expect("session mode");
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(&session).unwrap();
        fs::create_dir(&commands).expect("commands");
        #[cfg(target_os = "linux")]
        fs::set_permissions(&commands, fs::Permissions::from_mode(0o700)).expect("commands mode");
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(&commands).unwrap();
        let path = command_path(&commands, 1);
        atomic_write_command_once(&path, b"fixture").expect("publish command");
        assert_eq!(
            fs::read_dir(&commands)
                .expect("command entries")
                .collect::<Result<Vec<_>, _>>()
                .expect("command entries")
                .len(),
            1
        );
        assert_eq!(
            fs::read_dir(&session)
                .expect("session entries")
                .collect::<Result<Vec<_>, _>>()
                .expect("session entries")
                .len(),
            1,
            "staged command file must not remain visible"
        );
        reject_skipped_command(&commands, 2).expect("sequence one is the allowed next command");
        assert!(matches!(
            reject_skipped_command(&commands, 1),
            Err(DurableTerminalError::IntegrityMismatch)
        ));
    }
}
