//! Native restart-adoptable terminal custody. The independent broker owns
//! ConPTY; managers only publish durable intent and reconcile retained effects.
//! A lost broker is never replaced automatically and pending input is not replayed.
use super::{LOCK, active, digest, read, read_optional, verify_executable, write};
use crate::process::terminal_common::*;
use crate::process::{PinnedExecutable, ProcessRunRequest, WindowsAccessMode};
use local_ai_core::{ActionAttemptId, ConversationId, EventId, Sha256Digest, TerminalSessionId};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_isolation::{BoundedPtyChild, BoundedPtySpec};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io,
    os::windows::fs::OpenOptionsExt as _,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, DurableTerminalError>;
const LAUNCH_INTENT: &str = "terminal-launch-intent.json";
const LAUNCH_CLAIM: &str = "launch.claim";
const VERSION: u32 = 1;
const MAXIMUM_INPUT: u64 = 64 * 1024 * 1024;
const MAXIMUM_OUTPUT: usize = 64 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(10);

/// Native host allocation, separate from inference location and model context.
/// Program aliases are explicit pinned Windows programs, never an implicit Bash.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsTerminalSupervisorProfile {
    pub version: u32,
    pub chat_id: ConversationId,
    pub mode: WindowsAccessMode,
    pub workspace_root: PathBuf,
    pub state_root: PathBuf,
    pub evidence_root: PathBuf,
    pub supervisor: PinnedExecutable,
    pub programs: BTreeMap<String, PinnedExecutable>,
    pub fixed_environment: BTreeMap<String, String>,
    pub maximum_input_bytes: u64,
    pub maximum_output_bytes: usize,
    pub terminate_grace_ms: u64,
    /// Only observation/acknowledgment waiting. Never truncates process lifetime.
    pub control_timeout_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NativeTerminalEnvelope {
    version: u32,
    profile: WindowsTerminalSupervisorProfile,
    start: DurableTerminalStartRequest,
    prepared_at_ms: i64,
}

/// Cancel this chat's retained ConPTY brokers through their command protocol.
/// Identity/custody checks are retained; no terminal or command is relaunched.
pub fn cancel_chat_terminals(state_root: &Path, chat: ConversationId, at: i64) -> Result<serde_json::Value> {
    cancel_chat_terminals_with_wait(state_root,chat,at,5_000)
}
pub fn request_chat_terminal_cancellation(state_root:&Path,chat:ConversationId,at:i64)->Result<serde_json::Value> {
    cancel_chat_terminals_with_wait(state_root,chat,at,0)
}
fn cancel_chat_terminals_with_wait(state_root:&Path,chat:ConversationId,at:i64,wait_ms:u64)->Result<serde_json::Value> {
    let directory = state_root.join(chat.to_string()).join("terminals");
    if !directory.try_exists()? { return Ok(json!({"complete":true,"terminals":[],"errors":[]})); }
    let parent = Root::open(state_root).map_err(io::Error::other)?;
    let owned = parent.open_directory(&chat.to_string()).map_err(io::Error::other)?
        .open_directory("terminals").map_err(io::Error::other)?;
    if !private_fs::is_owner_private(owned.path())? { return Err(DurableTerminalError::IntegrityMismatch); }
    let mut results = Vec::new();
    let mut errors = Vec::new();
    for entry in std::fs::read_dir(owned.path())? {
        let entry=entry?;
        let name=entry.file_name().to_string_lossy().into_owned();
        let Ok(id)=serde_json::from_value::<TerminalSessionId>(json!(name)) else {continue};
        let result=(|| -> Result<_> {
            let root=owned.open_directory(&name).map_err(io::Error::other)?;
            let (envelope,_)=native(read::<NativeTerminalEnvelope>(&root,REQUEST_FILE))?;
            if envelope.version!=VERSION || envelope.profile.chat_id!=chat
                || envelope.profile.state_root!=parent.path() || envelope.start.terminal_session_id!=id {
                return Err(DurableTerminalError::IntegrityMismatch);
            }
            let manager=WindowsDurableTerminalManager::new(envelope.profile)?;
            let receipt=manager.reconcile(id,at)?;
            if receipt.result.is_none() && receipt.supervisor.running {
                manager.prepare_command(id,EventId::new(),DurableTerminalCommandKind::Cancel,at)?;
            }
            Ok((manager,id,receipt))
        })();
        match result {
            Ok(item)=>results.push(item),
            Err(error)=>errors.push(format!("{name}: {error}")),
        }
    }
    let settled=|receipt:&WindowsDurableTerminalReceipt|receipt.result.is_some()||(!receipt.supervisor.running&&!receipt.supervisor.launch_requested);
    let deadline=Instant::now()+Duration::from_millis(wait_ms);
    while results.iter().any(|(_,_,r)|!settled(r)) && Instant::now()<deadline {
        thread::sleep(POLL);
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(io::Error::other)?.as_millis() as i64;
        for (manager,id,receipt) in &mut results {
            if !settled(receipt) {
                match manager.reconcile(*id,now) {
                    Ok(current)=>*receipt=current,
                    Err(error)=>{errors.push(format!("{id}: {error}"));},
                }
            }
        }
    }
    Ok(json!({"complete":errors.is_empty()&&results.iter().all(|(_,_,r)|settled(r)),
        "terminals":results.into_iter().map(|(_,_,r)|json!({"terminal_session_id":r.terminal_session_id,
            "request_sha256":r.request_sha256,"state":r.state,"running":r.supervisor.running,"result_present":r.result.is_some()})).collect::<Vec<_>>(),"errors":errors}))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsTerminalSupervisorObservation {
    pub launch_requested: bool,
    pub launch_claimed: bool,
    pub running: bool,
    /// Retained intent exists, but its exact broker is not currently observable.
    /// This never authorizes a replacement broker or input redispatch.
    pub interrupted: bool,
}

/// Native outer receipt. Shared terminal command/projection/result records keep
/// their original bytes; Windows does not manufacture systemd unit properties.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsDurableTerminalReceipt {
    pub version: u32,
    pub terminal_session_id: TerminalSessionId,
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub state: DurableTerminalState,
    pub prepared_at_ms: i64,
    pub observed_at_ms: i64,
    pub supervisor: WindowsTerminalSupervisorObservation,
    pub projection: Option<DurableTerminalProjection>,
    pub result: Option<DurableTerminalResult>,
    pub input_budget: Option<DurableTerminalInputBudget>,
}

pub struct WindowsDurableTerminalManager {
    profile: WindowsTerminalSupervisorProfile,
    configuration_sha256: Sha256Digest,
    root: Root,
    _workspace: Root,
}
impl WindowsDurableTerminalManager {
    pub fn new(mut profile: WindowsTerminalSupervisorProfile) -> Result<Self> {
        validate_profile(&profile)?;
        // Native pin validation accepts equivalent canonical Win32/verbatim
        // spellings; the shared PTY contract retains std's exact canonical form.
        // Validate first so a noncanonical alias is never silently admitted.
        profile.supervisor.path = profile.supervisor.path.canonicalize()?;
        for pin in profile.programs.values_mut() {
            pin.path = pin.path.canonicalize()?;
        }
        profile.workspace_root = profile.workspace_root.canonicalize()?;
        if !profile.state_root.exists() {
            private_fs::create_directory(&profile.state_root)?;
        }
        private_fs::restrict(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        let state = Root::open(&profile.state_root)?;
        let chat = ensure_directory(&state, &profile.chat_id.to_string())?;
        let root = ensure_directory(&chat, "terminals")?;
        let workspace = Root::open(&profile.workspace_root)?;
        let configuration_sha256 = native(digest(&profile))?;
        Ok(Self {
            profile,
            configuration_sha256,
            root,
            _workspace: workspace,
        })
    }
    pub fn profile(&self) -> &WindowsTerminalSupervisorProfile {
        &self.profile
    }
    pub fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }
    pub fn isolation_profile_sha256(&self) -> Result<Sha256Digest> {
        native(digest(&json!([
            "native-windows-conpty-utf8-v1",
            self.profile.mode,
            self.profile.workspace_root,
            self.profile.programs,
            self.profile.fixed_environment
        ])))
    }

    /// Persist exact intent without starting the target. Repeated preparation
    /// only observes the existing session after verifying the entire request.
    /// No-effect validation for the shared compact facade before name reservation.
    pub(crate) fn validate_start(&self,request:&DurableTerminalStartRequest,at:i64)->Result<()> {
        validate_request(&self.profile,request,at)
    }

    pub fn prepare(
        &self,
        request: &DurableTerminalStartRequest,
        prepared_at_ms: i64,
    ) -> Result<WindowsDurableTerminalReceipt> {
        validate_request(&self.profile, request, prepared_at_ms)?;
        let envelope = NativeTerminalEnvelope {
            version: VERSION,
            profile: self.profile.clone(),
            start: request.clone(),
            prepared_at_ms,
        };
        let name = request.terminal_session_id.to_string();
        let directory = self.root.path().join(&name);
        match private_fs::create_directory(&directory) {
            Ok(()) => {
                let root = self.root.open_directory(&name).map_err(io::Error::other)?;
                let _commands = ensure_directory(&root, COMMAND_DIRECTORY)?;
                drop(
                    root.create_private_child(LOCK, false)
                        .map_err(io::Error::other)?,
                );
                private_fs::sync_directory(root.path())?;
                native(write(&root, REQUEST_FILE, &envelope, false))?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let root = self.root.open_directory(&name).map_err(io::Error::other)?;
                match native(read_optional::<NativeTerminalEnvelope>(&root, REQUEST_FILE))? {
                    Some((prior, _)) if prior == envelope => (),
                    Some(_) => return Err(DurableTerminalError::ChangedReplay),
                    None => {
                        let _commands = ensure_directory(&root, COMMAND_DIRECTORY)?;
                        match root.create_private_child(LOCK, false) {
                            Ok(file) => drop(file),
                            Err(local_ai_host::filesystem::OpenError::Io(error))
                                if error.kind() == io::ErrorKind::AlreadyExists =>
                            {
                                ()
                            }
                            Err(error) => return Err(io::Error::other(error).into()),
                        }
                        native(write(&root, REQUEST_FILE, &envelope, false))?;
                    }
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.reconcile(request.terminal_session_id, prepared_at_ms)
    }

    /// Launch only the newly prepared intent. An already requested dispatch is
    /// reconciled, never repeated, including after a startup observation timeout.
    pub fn launch(
        &self,
        id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<WindowsDurableTerminalReceipt> {
        let prior = self.reconcile(id, observed_at_ms)?;
        if prior.supervisor.launch_requested
            || prior.supervisor.launch_claimed
            || prior.result.is_some()
        {
            return Ok(prior);
        }
        let root = self.session_root(id)?;
        let envelope = self.envelope(&root)?;
        let request_sha = native(digest(&envelope))?;
        let intent = json!({"request_sha256":request_sha,"terminal_session_id":id});
        match native(write(&root, LAUNCH_INTENT, &intent, false)) {
            Ok(()) => (),
            Err(error) => {
                if let Ok(Some((existing, _))) =
                    read_optional::<serde_json::Value>(&root, LAUNCH_INTENT)
                {
                    if existing == intent {
                        return self.reconcile(id, observed_at_ms);
                    }
                }
                return Err(error);
            }
        }
        let _supervisor = native(verify_executable(&self.profile.supervisor))?;
        let mut command = Command::new(&self.profile.supervisor.path);
        command
            .args(["--request"])
            .arg(root.path().join(REQUEST_FILE))
            .arg("--sha256")
            .arg(request_sha.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // The broker outlives this manager/UI. Its own ConPTY Job Object owns
        // target descendants; a controller's handle lifetime does not kill it.
        let mut child = local_ai_host::windows_job::spawn_hidden(&mut command)?;
        let started = Instant::now();
        loop {
            let observed = self.reconcile(id, now_ms()?.max(observed_at_ms))?;
            if observed.projection.is_some()
                || observed.result.is_some()
                || child.try_wait()?.is_some()
                || started.elapsed() >= Duration::from_millis(self.profile.control_timeout_ms)
            {
                return Ok(observed);
            }
            thread::sleep(POLL);
        }
    }

    pub fn reconcile(
        &self,
        id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<WindowsDurableTerminalReceipt> {
        if !id.is_v7() || observed_at_ms <= 0 {
            return Err(DurableTerminalError::InvalidRequest);
        }
        let root = self.session_root(id)?;
        let envelope = self.envelope(&root)?;
        if envelope.start.terminal_session_id != id {
            return Err(DurableTerminalError::IntegrityMismatch);
        }
        let request_sha = native(digest(&envelope))?;
        // Observe custody first, then immutable result, then projection: broker
        // exit cannot outrun a valid final result in this snapshot.
        let running = native(active(&root))?;
        let requested = matching_marker(&root, LAUNCH_INTENT, request_sha)?;
        let claimed = matching_marker(&root, LAUNCH_CLAIM, request_sha)?;
        let result = load_result_optional(&root.path().join(RESULT_FILE))?;
        let projection = load_projection_optional(&root.path().join(PROJECTION_FILE))?;
        if projection.as_ref().is_some_and(|p| {
            p.terminal_session_id != id
                || p.action_attempt_id != envelope.start.action_attempt_id
                || p.request_sha256 != request_sha
        }) || result.as_ref().is_some_and(|r| {
            r.terminal_session_id != id
                || r.action_attempt_id != envelope.start.action_attempt_id
                || r.request_sha256 != request_sha
        }) {
            return Err(DurableTerminalError::IntegrityMismatch);
        }
        let (sequence, head) = match result.as_ref().map(|r| &r.outcome) {
            Some(DurableTerminalOutcome::Terminal(exit)) => {
                validate_terminal_projection(
                    projection
                        .as_ref()
                        .ok_or(DurableTerminalError::IntegrityMismatch)?,
                    exit,
                )?;
                (exit.applied_sequence, exit.command_head_sha256)
            }
            _ => projection
                .as_ref()
                .map_or((0, None), |p| (p.applied_sequence, p.command_head_sha256)),
        };
        verify_command_chain(&root.path().join(COMMAND_DIRECTORY), sequence, head)?;
        let state = match result.as_ref().map(|r| &r.outcome) {
            Some(DurableTerminalOutcome::Terminal(exit)) => exit.state,
            Some(DurableTerminalOutcome::Failure(_)) => DurableTerminalState::Failed,
            None if running => DurableTerminalState::Running,
            None if requested || claimed => DurableTerminalState::Failed,
            None => DurableTerminalState::Prepared,
        };
        let used = projection.as_ref().map_or(0, |p| p.input_bytes);
        Ok(WindowsDurableTerminalReceipt {
            version: VERSION,
            terminal_session_id: id,
            action_attempt_id: envelope.start.action_attempt_id,
            request_sha256: request_sha,
            configuration_sha256: self.configuration_sha256,
            state,
            prepared_at_ms: envelope.prepared_at_ms,
            observed_at_ms,
            supervisor: WindowsTerminalSupervisorObservation {
                launch_requested: requested,
                launch_claimed: claimed,
                running,
                interrupted: result.is_none() && (requested || claimed) && !running,
            },
            projection,
            result,
            input_budget: Some(DurableTerminalInputBudget {
                maximum_bytes: self.profile.maximum_input_bytes,
                used_bytes: used,
                remaining_bytes: self.profile.maximum_input_bytes.saturating_sub(used),
            }),
        })
    }

    pub fn prepare_command(
        &self,
        id: TerminalSessionId,
        command_id: EventId,
        command: DurableTerminalCommandKind,
        requested_at_ms: i64,
    ) -> Result<DurableTerminalCommand> {
        if !id.is_v7() || !command_id.is_v7() || requested_at_ms <= 0 {
            return Err(DurableTerminalError::InvalidRequest);
        }
        validate_command_kind(&command, self.profile.maximum_input_bytes)?;
        let prior = self.reconcile(id, requested_at_ms)?;
        if prior.state != DurableTerminalState::Running {
            return Err(DurableTerminalError::SessionNotRunning);
        }
        let projection = prior
            .projection
            .ok_or(DurableTerminalError::IntegrityMismatch)?;
        let root = self.session_root(id)?;
        let directory = root.path().join(COMMAND_DIRECTORY);
        if let Some(existing) = find_command_by_id(&directory, command_id)? {
            if existing.terminal_session_id != id
                || existing.request_sha256 != prior.request_sha256
                || existing.requested_at_ms != requested_at_ms
                || existing.command != command
                || command_digest(&existing)? != existing.integrity_sha256
            {
                return Err(DurableTerminalError::ChangedReplay);
            }
            return Ok(existing);
        }
        validate_remaining_input(
            &command,
            self.profile.maximum_input_bytes,
            projection.input_bytes,
        )?;
        if highest_command_sequence(&directory)? != projection.applied_sequence {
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
            version: VERSION,
            command_id,
            terminal_session_id: id,
            request_sha256: prior.request_sha256,
            sequence,
            previous_command_sha256: projection.command_head_sha256,
            requested_at_ms,
            command,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        value.integrity_sha256 = command_digest(&value)?;
        atomic_write_command_once(
            &command_path(&directory, sequence),
            &serde_json::to_vec(&value)?,
        )?;
        Ok(value)
    }

    pub fn command(
        &self,
        id: TerminalSessionId,
        command_id: EventId,
        command: DurableTerminalCommandKind,
        requested_at_ms: i64,
    ) -> Result<WindowsDurableTerminalReceipt> {
        let command = self.prepare_command(id, command_id, command, requested_at_ms)?;
        let started = Instant::now();
        loop {
            let receipt = self.reconcile(id, now_ms()?.max(requested_at_ms))?;
            if receipt
                .projection
                .as_ref()
                .is_some_and(|p| p.applied_sequence >= command.sequence)
                && (!matches!(command.command, DurableTerminalCommandKind::Cancel)
                    || receipt.result.is_some())
            {
                return Ok(receipt);
            }
            if receipt.result.is_some() || receipt.supervisor.interrupted {
                return Ok(receipt);
            }
            if started.elapsed() >= Duration::from_millis(self.profile.control_timeout_ms) {
                return Err(DurableTerminalError::CommandUnacknowledged);
            }
            thread::sleep(POLL);
        }
    }

    pub fn reconcile_command(
        &self,
        id: TerminalSessionId,
        command_id: EventId,
        expected: &DurableTerminalCommandKind,
        requested_at_ms: i64,
        observed_at_ms: i64,
    ) -> Result<(DurableTerminalCommand, WindowsDurableTerminalReceipt)> {
        if !command_id.is_v7() || requested_at_ms <= 0 || observed_at_ms < requested_at_ms {
            return Err(DurableTerminalError::InvalidRequest);
        }
        let prior = self.reconcile(id, observed_at_ms)?;
        let root = self.session_root(id)?;
        let command = find_command_by_id(&root.path().join(COMMAND_DIRECTORY), command_id)?
            .ok_or(DurableTerminalError::UnknownCommand)?;
        if command.terminal_session_id != id
            || command.request_sha256 != prior.request_sha256
            || command.requested_at_ms != requested_at_ms
            || &command.command != expected
            || command_digest(&command)? != command.integrity_sha256
        {
            return Err(DurableTerminalError::ChangedReplay);
        }
        Ok((command, prior))
    }
    pub fn release(
        &self,
        id: TerminalSessionId,
        observed_at_ms: i64,
    ) -> Result<WindowsDurableTerminalReceipt> {
        let mut prior = self.reconcile(id, observed_at_ms)?;
        if prior.result.is_none() {
            return Err(DurableTerminalError::ReleaseBeforeTerminal);
        }
        let started = Instant::now();
        while prior.supervisor.running {
            if started.elapsed() >= Duration::from_millis(self.profile.control_timeout_ms) {
                return Err(DurableTerminalError::ReleaseIncomplete);
            }
            thread::sleep(POLL);
            prior = self.reconcile(id, now_ms()?.max(observed_at_ms))?;
        }
        Ok(prior)
    }
    fn session_root(&self, id: TerminalSessionId) -> Result<Root> {
        match self.root.open_directory(&id.to_string()) {
            Ok(root) => Ok(root),
            Err(local_ai_host::filesystem::OpenError::Io(error))
                if error.kind() == io::ErrorKind::NotFound =>
            {
                Err(DurableTerminalError::UnknownSession)
            }
            Err(error) => Err(io::Error::other(error).into()),
        }
    }
    fn envelope(&self, root: &Root) -> Result<NativeTerminalEnvelope> {
        let (value, _) = native(read::<NativeTerminalEnvelope>(root, REQUEST_FILE))?;
        if value.version != VERSION
            || native(digest(&value.profile))? != self.configuration_sha256
            || value.profile != self.profile
        {
            return Err(DurableTerminalError::ConfigurationChanged);
        }
        validate_request(&value.profile, &value.start, value.prepared_at_ms)?;
        Ok(value)
    }
}

/// Persistent Windows entry point. Exactly one broker may claim this request;
/// every invocation after a retained claim observes ambiguity rather than replay.
pub fn run_windows_terminal_supervisor(path: &Path, expected: Sha256Digest) -> Result<bool> {
    if path.file_name().is_none_or(|name| name != REQUEST_FILE) {
        return Err(DurableTerminalError::InvalidStatePath);
    }
    let root = Root::open(
        path.parent()
            .ok_or(DurableTerminalError::InvalidStatePath)?,
    )?;
    let (envelope, observed) = native(read::<NativeTerminalEnvelope>(&root, REQUEST_FILE))?;
    if observed != expected
        || envelope.version != VERSION
        || envelope
            .profile
            .state_root
            .join(envelope.profile.chat_id.to_string())
            .join("terminals")
            .join(envelope.start.terminal_session_id.to_string())
            .canonicalize()?
            != root.path()
    {
        return Err(DurableTerminalError::IntegrityMismatch);
    }
    validate_profile(&envelope.profile)?;
    validate_request(&envelope.profile, &envelope.start, envelope.prepared_at_ms)?;
    if std::env::current_exe()?.canonicalize()?
        != envelope.profile.supervisor.path.canonicalize()?
    {
        return Err(DurableTerminalError::SupervisorIdentityChanged);
    }
    let _image = native(verify_executable(&envelope.profile.supervisor))?;
    let _lock = match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(root.path().join(LOCK))
    {
        Ok(lock) => lock,
        Err(error) if error.raw_os_error() == Some(32) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if matching_marker(&root, LAUNCH_CLAIM, expected)? {
        return Ok(false);
    }
    native(write(
        &root,
        LAUNCH_CLAIM,
        &json!({"request_sha256":expected}),
        false,
    ))?;
    let started_at_ms = now_ms()?;
    let outcome = match run_native_broker(&envelope, &root, expected, started_at_ms) {
        Ok(exit) => DurableTerminalOutcome::Terminal(Box::new(exit)),
        Err(error) => DurableTerminalOutcome::Failure(DurableTerminalFailure {
            code: error.code().into(),
            message: error.to_string().chars().take(2048).collect(),
        }),
    };
    let passed = matches!(&outcome,DurableTerminalOutcome::Terminal(exit)if exit.state==DurableTerminalState::Completed&&exit.exit_code==Some(0)&&exit.exit_signal.is_none());
    let mut result = DurableTerminalResult {
        version: VERSION,
        terminal_session_id: envelope.start.terminal_session_id,
        action_attempt_id: envelope.start.action_attempt_id,
        request_sha256: expected,
        started_at_ms,
        finished_at_ms: now_ms()?,
        outcome,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    result.integrity_sha256 = result_digest(&result)?;
    atomic_write_once(
        &root.path().join(RESULT_FILE),
        &serde_json::to_vec(&result)?,
    )?;
    Ok(passed)
}
fn run_native_broker(
    envelope: &NativeTerminalEnvelope,
    root: &Root,
    request_sha: Sha256Digest,
    started_at_ms: i64,
) -> Result<DurableTerminalExit> {
    let profile = &envelope.profile;
    let request = &envelope.start;
    let _workspace = Root::open(&profile.workspace_root)?;
    let program = profile
        .programs
        .get(&request.process.program)
        .ok_or(DurableTerminalError::InvalidRequest)?;
    let _program = native(verify_executable(program))?;
    let cwd = working_directory(profile, &request.process)?;
    let mut environment = profile.fixed_environment.clone();
    environment.extend(request.process.environment.clone());
    let spec = BoundedPtySpec {
        program: program.path.clone(),
        arguments: request.process.arguments.iter().map(Into::into).collect(),
        current_directory: cwd,
        environment: environment
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
        // This exact supervisor image remains pinned by the broker while its
        // short private-console initializer runs. Target argv is never rewritten.
        initializer: Some((
            profile.supervisor.path.clone(),
            Duration::from_millis(profile.control_timeout_ms),
        )),
        timeout: Duration::from_millis(request.process.timeout_ms),
        terminate_grace: Duration::from_millis(profile.terminate_grace_ms),
        rows: request.rows,
        columns: request.columns,
        max_output_bytes: profile.maximum_output_bytes,
        max_input_bytes: profile.maximum_input_bytes,
    };
    let child = BoundedPtyChild::spawn(&spec)?;
    let evidence = EvidenceStore::open(&profile.evidence_root)?;
    let binding = TerminalBrokerBinding {
        terminal_session_id: request.terminal_session_id,
        action_attempt_id: request.action_attempt_id,
        request_sha256: request_sha,
        rows: request.rows,
        columns: request.columns,
        maximum_input_bytes: profile.maximum_input_bytes,
    };
    run_terminal_broker_child(&binding, root.path(), &evidence, child, started_at_ms)
}
fn validate_profile(profile: &WindowsTerminalSupervisorProfile) -> Result<()> {
    if profile.version != VERSION
        || !profile.chat_id.is_v7()
        || !local_ai_host::is_canonical_path(&profile.workspace_root)?
        || !profile.workspace_root.is_dir()
        || !profile.state_root.is_absolute()
        || !profile.evidence_root.is_absolute()
        || profile.programs.is_empty()
        || profile.programs.len() > 64
        || profile.maximum_input_bytes == 0
        || profile.maximum_input_bytes > MAXIMUM_INPUT
        || profile.maximum_output_bytes == 0
        || profile.maximum_output_bytes > MAXIMUM_OUTPUT
        || profile.terminate_grace_ms == 0
        || profile.control_timeout_ms == 0
    {
        return Err(DurableTerminalError::InvalidProfile);
    }
    let _supervisor = native(verify_executable(&profile.supervisor))?;
    for (name, pin) in &profile.programs {
        if name.is_empty() || name.len() > 128 || name.contains('\0') {
            return Err(DurableTerminalError::InvalidProfile);
        }
        let _image = native(verify_executable(pin))?;
    }
    validate_environment(&profile.fixed_environment)?;
    Ok(())
}
fn validate_request(
    profile: &WindowsTerminalSupervisorProfile,
    request: &DurableTerminalStartRequest,
    at: i64,
) -> Result<()> {
    // Limited chats still assemble the complete runtime. ConPTY execution is
    // Full-only: reject before intent publication, including supervisor replay.
    if profile.mode != WindowsAccessMode::Full {
        return Err(DurableTerminalError::InvalidProfile);
    }
    if !request.terminal_session_id.is_v7()
        || !request.action_attempt_id.is_v7()
        || at <= 0
        || request.process.timeout_ms == 0
        || request.process.timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
        || !profile.programs.contains_key(&request.process.program)
        || request.rows == 0
        || request.columns == 0
        || request.rows > i16::MAX as u16
        || request.columns > i16::MAX as u16
        || request
            .process
            .arguments
            .iter()
            .any(|arg| arg.contains('\0'))
    {
        return Err(DurableTerminalError::InvalidRequest);
    }
    validate_environment(&request.process.environment)?;
    let _cwd = working_directory(profile, &request.process)?;
    Ok(())
}
fn validate_environment(environment: &BTreeMap<String, String>) -> Result<()> {
    if environment.len() > 256
        || environment
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['\0', '=']) || v.contains('\0'))
    {
        return Err(DurableTerminalError::InvalidRequest);
    }
    Ok(())
}
fn working_directory(
    profile: &WindowsTerminalSupervisorProfile,
    request: &ProcessRunRequest,
) -> Result<PathBuf> {
    let relative = Path::new(request.working_directory.as_deref().unwrap_or("."));
    if relative
        .components()
        .any(|part| !matches!(part, Component::CurDir | Component::Normal(_)))
    {
        return Err(DurableTerminalError::InvalidRequest);
    }
    let path = profile.workspace_root.join(relative).canonicalize()?;
    if !path.starts_with(&profile.workspace_root) || !path.is_dir() {
        return Err(DurableTerminalError::InvalidRequest);
    }
    Ok(path)
}
fn ensure_directory(parent: &Root, name: &str) -> Result<Root> {
    match private_fs::create_directory(&parent.path().join(name)) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    parent
        .open_directory(name)
        .map_err(|e| io::Error::other(e).into())
}
fn matching_marker(root: &Root, name: &str, expected: Sha256Digest) -> Result<bool> {
    match native(read_optional::<serde_json::Value>(root, name))? {
        Some((value, _)) if value["request_sha256"] == json!(expected) => Ok(true),
        Some(_) => Err(DurableTerminalError::IntegrityMismatch),
        None => Ok(false),
    }
}
fn native<T>(result: super::Result<T>) -> Result<T> {
    result.map_err(|error| DurableTerminalError::Io(io::Error::other(error)))
}
