//! Native desktop custody for Windows commands and restart-adoptable jobs.
//! The retained C# binary is a bounded AppContainer/Win32 adapter. Rust owns
//! identities, state, progress, cancellation, evidence and recovery decisions.
mod supervisor;
mod live_observation;
mod owned_stop;
pub use owned_stop::cancel_chat_processes;
pub use live_observation::{observe_live_process, WindowsLiveProcessObservation};
pub mod project_access;
mod scoped_launcher;
pub use scoped_launcher::{NativeScopedWindowsLauncher,NativeScopedRuntimeEvidence};
pub use project_access::WindowsProjectAccessProfile;
pub mod terminal;
pub use terminal::{
    WindowsDurableTerminalManager, WindowsDurableTerminalReceipt,
    WindowsTerminalSupervisorObservation, WindowsTerminalSupervisorProfile,
    run_windows_terminal_supervisor,
};
pub mod process_ledger;
pub mod terminal_tools;
pub mod tools;
pub use process_ledger::{
    LedgerBoundWindowsDurableProcessJobToolExecutor, WindowsProcessLedgerError,
};
pub use supervisor::run_supervisor;

use super::{PinnedExecutable, WindowsAccessMode, WindowsProcessRequest};
use local_ai_core::{ActionAttemptId, ConversationId, Sha256Digest};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

const REQUEST: &str = "request.json";
const RESULT: &str = "result.json";
const PROGRESS: &str = "progress.json";
const CANCEL: &str = "cancel.json";
const LOCK: &str = "supervisor.lock";
const MAX_RECORD: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsProcessProfile {
    pub version: u32,
    pub chat_id: ConversationId,
    pub mode: WindowsAccessMode,
    pub workspace_root: Option<PathBuf>,
    pub state_root: PathBuf,
    pub evidence_root: PathBuf,
    pub worker: PinnedExecutable,
    pub supervisor: PinnedExecutable,
    #[serde(default)]
    pub shells: Vec<PinnedExecutable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_access: Option<WindowsProjectAccessProfile>,
    pub maximum_timeout_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RequestRecord {
    version: u32,
    attempt: ActionAttemptId,
    prepared_at_ms: i64,
    profile: WindowsProcessProfile,
    process: WindowsProcessRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution_workspace_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    draft_overlay_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OutputRecord {
    request_sha256: Sha256Digest,
    output_sha256: Sha256Digest,
    output: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finished_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completion_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WindowsProcessObservation {
    pub action_attempt_id: ActionAttemptId,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub state: String,
    pub cancel_requested: bool,
    pub output: Option<Value>,
    pub live_progress: Option<Value>,
}

#[derive(Debug, Error)]
pub enum WindowsProcessError {
    #[error("invalid native Windows process: {0}")]
    Invalid(String),
    #[error("native Windows process state mismatch; no command was replayed")]
    IdentityMismatch,
    #[error("native Windows process I/O: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Path(#[from] local_ai_host::filesystem::OpenError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
}
type Result<T> = std::result::Result<T, WindowsProcessError>;

pub struct WindowsProcessManager {
    profile: WindowsProcessProfile,
    root: Root,
    _workspace: Option<Root>,
}
impl WindowsProcessManager {
    pub fn new(mut profile: WindowsProcessProfile) -> Result<Self> {
        if profile.shells.is_empty() {
            profile.shells = installed_shells()?;
        }
        validate_profile(&profile)?;
        if let Some(root) = &mut profile.workspace_root {
            *root = root.canonicalize()?;
        }
        fs::create_dir_all(&profile.state_root)?;
        if !local_ai_host::is_canonical_path(&profile.state_root)? {
            return Err(WindowsProcessError::Invalid(
                "State root must be canonical".into(),
            ));
        }
        private_fs::restrict(&profile.state_root)?;
        profile.state_root = profile.state_root.canonicalize()?;
        let parent = Root::open(&profile.state_root)?;
        let chat = parent.path().join(profile.chat_id.to_string());
        if !chat.exists() {
            private_fs::create_directory(&chat)?;
        }
        let root = parent.open_directory(&profile.chat_id.to_string())?;
        let workspace = profile
            .workspace_root
            .as_deref()
            .map(Root::open)
            .transpose()?;
        Ok(Self {
            profile,
            root,
            _workspace: workspace,
        })
    }
    #[must_use]
    pub fn profile(&self) -> &WindowsProcessProfile {
        &self.profile
    }
    pub fn configuration_sha256(&self) -> Result<Sha256Digest> {
        digest(&self.profile)
    }
    pub fn isolation_sha256(&self) -> Result<Sha256Digest> {
        digest(&json!([
            "desktop-windows-native-v1",
            self.profile.mode,
            self.profile.workspace_root,
            self.profile.worker.sha256
        ]))
    }

    /// A retained attempt is observed, never relaunched. An ambiguous startup
    /// is a recoverable unknown result, not permission to repeat its effects.
    pub fn start(
        &self,
        attempt: ActionAttemptId,
        prepared_at_ms: i64,
        process: WindowsProcessRequest,
    ) -> Result<WindowsProcessObservation> {
        self.start_with_execution_overlay(attempt, prepared_at_ms, process, None, None)
    }

    /// Controller-owned execution context, bound to one retained draft receipt.
    /// The base profile remains pinned. This never accepts an arbitrary root.
    pub fn start_with_execution_overlay(
        &self,
        attempt: ActionAttemptId,
        prepared_at_ms: i64,
        process: WindowsProcessRequest,
        execution_workspace_root: Option<PathBuf>,
        draft_overlay_sha256: Option<Sha256Digest>,
    ) -> Result<WindowsProcessObservation> {
        process
            .validate(self.profile.maximum_timeout_ms)
            .map_err(WindowsProcessError::Invalid)?;
        let shell = selected_shell(&self.profile, process.shell)?;
        let record = RequestRecord {
            version: 1,
            attempt,
            prepared_at_ms,
            profile: self.profile.clone(),
            process,
            execution_workspace_root,
            draft_overlay_sha256,
        };
        let folder = self.root.path().join(attempt.to_string());
        // Completed/running effects may have changed the execution overlay.
        // Repeated start reconciles the exact retained request, never its mutable files.
        if folder.exists() {
            let root = self.root.open_directory(&attempt.to_string())?;
            let (prior, _) = read::<RequestRecord>(&root, REQUEST)?;
            if digest(&prior)? != digest(&record)? {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            return self.observe(attempt);
        }
        let _execution_workspace = validate_execution_overlay(&record)?;
        // A new call with a missing/invalid cwd is known not to have started.
        // Validate before intent publication; repeated attempts above still
        // reconcile their original effects before checking mutable directories.
        let execution_base = _execution_workspace.as_ref().map(Root::path)
            .or(record.profile.workspace_root.as_deref());
        let _execution_cwd = execution_base.map(|base|project_working_directory(base,&record.process.working_directory)).transpose()?;
        if execution_base.is_none() && record.process.working_directory != "." {
            return Err(WindowsProcessError::Invalid("A project-relative working directory requires the selected project root".into()));
        }
        match private_fs::create_directory(&folder) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let root = self.root.open_directory(&attempt.to_string())?;
                let (prior, _) = read::<RequestRecord>(&root, REQUEST)?;
                if digest(&prior)? != digest(&record)? {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
                return self.observe(attempt);
            }
            Err(e) => return Err(e.into()),
        }
        let root = self.root.open_directory(&attempt.to_string())?;
        write(&root, REQUEST, &record, false)?;
        drop(root.create_private_child(LOCK, false)?);
        private_fs::sync_directory(root.path())?;
        let request_sha256 = digest(&record)?;
        // Keep the pinned image handles through creation to reject replacement.
        let _worker = verify_executable(&self.profile.worker)?;
        let _supervisor = verify_executable(&self.profile.supervisor)?;
        let _shell = verify_executable(shell)?;
        let mut command = Command::new(&self.profile.supervisor.path);
        command
            .arg("--request")
            .arg(root.path().join(REQUEST))
            .arg("--sha256")
            .arg(request_sha256.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = local_ai_host::windows_job::spawn_hidden(&mut command)?;
        // This short bound observes dispatch, not command lifetime. The worker
        // continues in its supervisor if startup observation becomes ambiguous.
        let started = Instant::now();
        loop {
            let observation = self.observe(attempt)?;
            if observation.state != "interrupted"
                || child.try_wait()?.is_some()
                || started.elapsed() >= Duration::from_secs(5)
            {
                return Ok(observation);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Reconcile retained effects with an expected immutable context, without
    /// rechecking draft contents that the process was allowed to modify.
    pub fn observe_with_execution_overlay(
        &self,
        attempt: ActionAttemptId,
        execution_workspace_root: Option<&std::path::Path>,
        draft_overlay_sha256: Option<Sha256Digest>,
    ) -> Result<WindowsProcessObservation> {
        let root = self.root.open_directory(&attempt.to_string())?;
        let (record, _) = read::<RequestRecord>(&root, REQUEST)?;
        if record.execution_workspace_root.as_deref() != execution_workspace_root
            || record.draft_overlay_sha256 != draft_overlay_sha256
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        self.observe(attempt)
    }

    pub fn observe(&self, attempt: ActionAttemptId) -> Result<WindowsProcessObservation> {
        let root = self.root.open_directory(&attempt.to_string())?;
        let (record, request_sha256) = read::<RequestRecord>(&root, REQUEST)?;
        if record.version != 1
            || record.attempt != attempt
            || record.profile.chat_id != self.profile.chat_id
            || record.profile.state_root != self.profile.state_root
            || record.profile.workspace_root != self.profile.workspace_root
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let cancelled = read_optional::<Value>(&root, CANCEL)?
            .is_some_and(|(v, _)| v["request_sha256"] == json!(request_sha256));
        let output = read_optional::<OutputRecord>(&root, RESULT)?
            .map(|(v, _)| {
                if v.request_sha256 != request_sha256 || digest(&v.output)? != v.output_sha256 {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
                Ok(v.output)
            })
            .transpose()?;
        let progress = read_optional::<OutputRecord>(&root, PROGRESS)?
            .map(|(v, _)| {
                if v.request_sha256 != request_sha256 || digest(&v.output)? != v.output_sha256 {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
                Ok(v.output)
            })
            .transpose()?;
        let state = if let Some(output) = &output {
            if output.get("error").is_some() {
                "failed"
            } else {
                match output["termination"].as_str() {
                    Some("completed") => "finished",
                    Some("cancelled") => "cancelled",
                    Some("timed_out") => "timed_out",
                    _ => "failed",
                }
            }
        } else if active(&root)? {
            if cancelled {
                "cancellation_requested"
            } else {
                "running"
            }
        } else {
            "interrupted"
        };
        Ok(WindowsProcessObservation {
            action_attempt_id: attempt,
            request_sha256,
            configuration_sha256: digest(&record.profile)?,
            state: state.into(),
            cancel_requested: cancelled,
            output,
            live_progress: progress,
        })
    }

    /// Verify the existing one-shot launch claim before metadata-only running adoption.
    /// Does not launch, cancel, acquire supervisor custody, or replay command bytes.
    pub fn verify_running_claim(&self, attempt: ActionAttemptId) -> Result<WindowsProcessObservation> {
        let observation=self.observe(attempt)?;
        if observation.output.is_some(){return Ok(observation);}
        if !matches!(observation.state.as_str(),"running"|"cancellation_requested") {return Err(WindowsProcessError::IdentityMismatch);}
        let root=self.root.open_directory(&attempt.to_string())?;
        let (file, _)=root.open_read("launch.claim")?;
        let mut bytes=String::new();file.take(65).read_to_string(&mut bytes)?;
        if bytes!=observation.request_sha256.to_string(){return Err(WindowsProcessError::IdentityMismatch);}
        self.observe(attempt)
    }

    pub fn cancel(&self, attempt: ActionAttemptId) -> Result<WindowsProcessObservation> {
        let observation = self.observe(attempt)?;
        if observation.output.is_none() {
            let root = self.root.open_directory(&attempt.to_string())?;
            let value = json!({"request_sha256":observation.request_sha256});
            if let Some((prior, _)) = read_optional::<Value>(&root, CANCEL)? {
                if prior != value {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
            } else {
                write(&root, CANCEL, &value, false)?;
            }
        }
        self.observe(attempt)
    }

    pub fn wait(
        &self,
        attempt: ActionAttemptId,
        wait_ms: u64,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<WindowsProcessObservation> {
        let started = Instant::now();
        let first = self.observe(attempt)?;
        let progress = digest(&first.live_progress)?;
        loop {
            let observation = if cancelled() {
                self.cancel(attempt)?
            } else {
                self.observe(attempt)?
            };
            if observation.output.is_some()
                || observation.state == "interrupted"
                || digest(&observation.live_progress)? != progress
                || started.elapsed() >= Duration::from_millis(wait_ms)
            {
                return Ok(observation);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Verified completed native process, independent of the currently installed
/// worker/supervisor images. An older result has no publication timestamp.
#[derive(Clone, Debug)]
pub struct RetainedWindowsProcessCompletion {
    pub request: WindowsProcessRequest,
    pub workspace_root: Option<PathBuf>,
    pub execution_workspace_root: Option<PathBuf>,
    pub evidence_root: PathBuf,
    pub request_sha256: Sha256Digest,
    pub configuration_sha256: Sha256Digest,
    pub output: Value,
    pub finished_at_ms: Option<i64>,
    pub completion_sha256: Option<Sha256Digest>,
    pub result_record_sha256: Sha256Digest,
}

/// Read only: never constructs a manager, creates directories, launches a
/// process or demands that old pinned executable bytes remain installed.
/// Accepts the exact chat journal root or its shared manager state root.
/// Duplicate attempt IDs in different chat journals are an identity failure.
pub fn retained_process_completion(
    state_root: &Path,
    attempt: ActionAttemptId,
) -> Result<Option<RetainedWindowsProcessCompletion>> {
    if !attempt.is_v7() {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    if !state_root.try_exists()? {
        return Ok(None);
    }
    let state = Root::open(state_root)?;
    if !private_fs::is_owner_private(state.path())? {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let mut candidates = Vec::new();
    if state.path().join(attempt.to_string()).try_exists()? {
        candidates.push(state.path().join(attempt.to_string()));
    }
    for entry in fs::read_dir(state.path())? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Only retained UUID-shaped chat namespaces can contain attempts.
        if name.len() != 36 || !name.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
            continue;
        }
        let candidate = entry.path().join(attempt.to_string());
        if candidate.try_exists()? {
            // Root::open rejects redirected ancestors before reading records.
            let chat = state.open_directory(&name)?;
            if candidate.parent() != Some(chat.path()) {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            candidates.push(candidate);
        }
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() != 1 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let root = Root::open(&candidates[0])?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let Some((record, request_sha256)) = read_retained_optional::<RequestRecord>(&root, REQUEST)?
    else {
        return Ok(None);
    };
    let profile = &record.profile;
    let expected_chat = profile.state_root.join(profile.chat_id.to_string());
    let expected_attempt = expected_chat.join(attempt.to_string());
    if record.version != 1
        || profile.version != 1
        || record.attempt != attempt
        || record.prepared_at_ms < 0
        || !profile.chat_id.is_v7()
        || expected_attempt != root.path()
        || (state.path() != profile.state_root && state.path() != expected_chat)
        || !profile.evidence_root.is_absolute()
        || profile
            .workspace_root
            .as_ref()
            .is_some_and(|p| !p.is_absolute())
        || record.execution_workspace_root.is_some() != record.draft_overlay_sha256.is_some()
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    record
        .process
        .validate(profile.maximum_timeout_ms)
        .map_err(WindowsProcessError::Invalid)?;
    let Some((result, result_record_sha256)) =
        read_retained_optional::<OutputRecord>(&root, RESULT)?
    else {
        return Ok(None);
    };
    if result.request_sha256 != request_sha256
        || digest(&result.output)? != result.output_sha256
        || result
            .finished_at_ms
            .is_some_and(|at| at < record.prepared_at_ms)
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    match (result.finished_at_ms, result.completion_sha256) {
        (None, None) => {}
        (Some(finished), Some(completion))
            if completion
                == completion_digest(result.request_sha256, result.output_sha256, finished)? => {}
        _ => return Err(WindowsProcessError::IdentityMismatch),
    }
    let (mut claim, before) = root.open_read("launch.claim")?;
    let mut claim_bytes = Vec::new();
    Read::by_ref(&mut claim)
        .take(65)
        .read_to_end(&mut claim_bytes)?;
    if before != local_ai_host::filesystem::file_state(&claim)?
        || claim_bytes != request_sha256.to_string().as_bytes()
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    verify_retained_streams(&profile.evidence_root, &result.output)?;
    Ok(Some(RetainedWindowsProcessCompletion {
        request: record.process,
        workspace_root: profile.workspace_root.clone(),
        execution_workspace_root: record.execution_workspace_root,
        evidence_root: profile.evidence_root.clone(),
        request_sha256,
        configuration_sha256: digest(profile)?,
        output: result.output,
        finished_at_ms: result.finished_at_ms,
        completion_sha256: result.completion_sha256,
        result_record_sha256,
    }))
}

fn completion_digest(
    request: Sha256Digest,
    output: Sha256Digest,
    finished_at_ms: i64,
) -> Result<Sha256Digest> {
    digest(&(request, output, finished_at_ms))
}

fn read_retained_optional<T: DeserializeOwned>(
    root: &Root,
    name: &str,
) -> Result<Option<(T, Sha256Digest)>> {
    let (mut file, before) = match root.open_read(name) {
        Ok(v) => v,
        Err(local_ai_host::filesystem::OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    if !private_fs::is_owner_private(&root.path().join(name))? {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_RECORD + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD
        || before.size < 0
        || before.size as usize != bytes.len()
        || before != local_ai_host::filesystem::file_state(&file)?
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    Ok(Some((
        serde_json::from_slice(&bytes)?,
        Sha256Digest::hash(&bytes),
    )))
}

fn verify_retained_streams(evidence_root: &Path, output: &Value) -> Result<()> {
    // Supervisor startup errors and cancellation before launch have no streams.
    // They remain truthful unsuccessful observations rather than invented output.
    if output.get("error").is_some() || output.get("operation_started") == Some(&json!(false)) {
        return Ok(());
    }
    let codepage = output["codepage"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(WindowsProcessError::IdentityMismatch)?;
    // EvidenceStore's accepted contract permits an ordinary owner-selected
    // directory; it does not apply private-journal DACLs. Pin its real native
    // path and verify each bounded immutable content hash below. Reading a
    // retained completion must neither impose a new ACL nor mutate the store.
    let evidence = Root::open(evidence_root)?;
    for name in ["stdout", "stderr"] {
        let stream: super::ProcessStreamOutput = serde_json::from_value(output[name].clone())?;
        let digest = stream.retained_evidence_sha256;
        let encoded = digest.to_string();
        let relative = format!("sha256/{}/{}", &encoded[..2], encoded);
        let (mut file, before) = evidence.open_read(&relative)?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file).take(8193).read_to_end(&mut bytes)?;
        if bytes.len() > 8192
            || before.size < 0
            || before.size as usize != bytes.len()
            || before != local_ai_host::filesystem::file_state(&file)?
            || Sha256Digest::hash(&bytes) != digest
            || stream.retained_sha256 != digest
            || stream.retained_bytes != bytes.len() as u64
            || stream.total_bytes < stream.retained_bytes
            || stream.truncated != (stream.total_bytes > stream.retained_bytes)
            || !stream.tail_text.is_empty()
            || stream.head_text != local_ai_host::windows_text::decode(&bytes, codepage)?
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
    }
    Ok(())
}

pub(super) fn project_working_directory(base: &Path, relative: &str) -> Result<Root> {
    if !super::contract::valid_project_working_directory(relative) {
        return Err(WindowsProcessError::Invalid("Working directory must be project-relative without traversal".into()));
    }
    let root = Root::open(base)?;
    let selected = if relative == "." { root } else {
        let relative = relative.replace('\\', "/");
        root.open_directory(&relative).map_err(WindowsProcessError::from)?
    };
    Ok(selected)
}

fn validate_profile(profile: &WindowsProcessProfile) -> Result<()> {
    if profile.version != 1
        || !profile.state_root.is_absolute()
        || !profile.evidence_root.is_absolute()
        || profile.maximum_timeout_ms == 0
        || profile.maximum_timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
    {
        return Err(WindowsProcessError::Invalid(
            "Unsupported native process profile".into(),
        ));
    }
    if let Some(root) = &profile.workspace_root
        && (!local_ai_host::is_canonical_path(root)? || !root.is_dir())
    {
        return Err(WindowsProcessError::Invalid(
            "Selected project is not a canonical directory".into(),
        ));
    }
    if profile.shells.is_empty()
        || profile
            .shells
            .iter()
            .any(|p| !matches!(p.name.as_str(), "powershell" | "cmd"))
    {
        return Err(WindowsProcessError::Invalid(
            "Native installed shell identities are missing or invalid".into(),
        ));
    }
    Ok(())
}

fn selected_shell(
    profile: &WindowsProcessProfile,
    shell: super::WindowsShell,
) -> Result<&PinnedExecutable> {
    let name = match shell {
        super::WindowsShell::Powershell => "powershell",
        super::WindowsShell::Cmd => "cmd",
    };
    profile
        .shells
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| {
            WindowsProcessError::Invalid(
                "Requested shell is unavailable on the selected execution desktop".into(),
            )
        })
}
fn installed_shells() -> Result<Vec<PinnedExecutable>> {
    let root = local_ai_host::windows_text::system_directory()?;
    let mut result = Vec::new();
    for (name, path) in [
        (
            "powershell",
            root.join("WindowsPowerShell/v1.0/powershell.exe"),
        ),
        ("cmd", root.join("cmd.exe")),
    ] {
        if path.is_file() {
            let path = path.canonicalize()?;
            let mut file = OpenOptions::new().read(true).share_mode(1).open(&path)?;
            let mut hasher = Sha256::new();
            let mut bytes = vec![0u8; 64 * 1024];
            loop {
                let size = file.read(&mut bytes)?;
                if size == 0 {
                    break;
                }
                hasher.update(&bytes[..size]);
            }
            result.push(PinnedExecutable {
                name: name.into(),
                path,
                sha256: Sha256Digest::from_bytes(hasher.finalize().into()),
            });
        }
    }
    Ok(result)
}

pub(super) fn verify_executable(pin: &PinnedExecutable) -> Result<File> {
    if !local_ai_host::is_canonical_path(&pin.path)? {
        return Err(WindowsProcessError::Invalid(
            "Native adapter path is not canonical".into(),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&pin.path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > 1024 * 1024 * 1024 {
        return Err(WindowsProcessError::Invalid(
            "Invalid native adapter image".into(),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let sha = Sha256Digest::from_bytes(hasher.finalize().into());
    if sha != pin.sha256 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    Ok(file)
}
fn digest(value: &impl Serialize) -> Result<Sha256Digest> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
fn read<T: DeserializeOwned>(root: &Root, name: &str) -> Result<(T, Sha256Digest)> {
    let (file, _) = root.open_read(name)?;
    let mut bytes = Vec::new();
    file.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD {
        return Err(WindowsProcessError::Invalid(
            "Native process journal is oversized".into(),
        ));
    }
    Ok((serde_json::from_slice(&bytes)?, Sha256Digest::hash(&bytes)))
}
fn read_optional<T: DeserializeOwned>(
    root: &Root,
    name: &str,
) -> Result<Option<(T, Sha256Digest)>> {
    match read(root, name) {
        Ok(v) => Ok(Some(v)),
        Err(WindowsProcessError::Path(local_ai_host::filesystem::OpenError::Io(e)))
            if e.kind() == io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
fn write(root: &Root, name: &str, value: &impl Serialize, replace: bool) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(root.path())?;
    private_fs::restrict(temp.path())?;
    serde_json::to_writer(&mut temp, value)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(root.path().join(name)).map_err(|e| e.error)?;
    } else {
        temp.persist_noclobber(root.path().join(name))
            .map_err(|e| e.error)?;
    }
    private_fs::sync_directory(root.path())?;
    Ok(())
}
fn active(root: &Root) -> Result<bool> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(root.path().join(LOCK))
    {
        Ok(_) => Ok(false),
        Err(e) if e.raw_os_error() == Some(32) => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Validate the original controller-owned materialization contract before effects.
/// Root handles pin native ancestor custody through target process creation.
fn validate_execution_overlay(record: &RequestRecord) -> Result<Option<Root>> {
    use super::execution_overlay::{DRAFT_EXECUTION_OVERLAY_RECEIPT, DraftExecutionOverlayReceipt};
    use local_ai_store::DraftStatus;
    let (workspace, receipt_sha) = match (
        &record.execution_workspace_root,
        record.draft_overlay_sha256,
    ) {
        (None, None) => return Ok(None),
        (Some(root), Some(sha)) => (root, sha),
        _ => return Err(WindowsProcessError::IdentityMismatch),
    };
    if record.profile.mode != WindowsAccessMode::Full {
        return Err(WindowsProcessError::Invalid("Draft execution overlays require the selected native Full-mode project binding; no command was executed or upgraded.".into()));
    }
    let base = record
        .profile
        .workspace_root
        .as_ref()
        .ok_or(WindowsProcessError::IdentityMismatch)?;
    if !record.attempt.is_v7()
        || !local_ai_host::is_canonical_path(workspace)?
        || workspace.file_name().is_none_or(|n| n != "workspace")
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let workspace = Root::open(workspace)?;
    let entry = workspace
        .path()
        .parent()
        .ok_or(WindowsProcessError::IdentityMismatch)?;
    if entry
        .file_name()
        .is_none_or(|n| n != record.attempt.to_string().as_str())
        || workspace.path() == base
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let entry = Root::open(entry)?;
    if !private_fs::is_owner_private(entry.path())?
        || !private_fs::is_owner_private(workspace.path())?
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let evidence = EvidenceStore::open(&record.profile.evidence_root)?;
    let expected_bytes = fs::symlink_metadata(evidence.object_path(receipt_sha))?.len();
    let bytes = evidence.read_verified(receipt_sha, expected_bytes, 1024 * 1024)?;
    let receipt: DraftExecutionOverlayReceipt = serde_json::from_slice(&bytes)?;
    let (mut local, metadata) = entry.open_read(DRAFT_EXECUTION_OVERLAY_RECEIPT)?;
    if metadata.size < 0 || metadata.size as u64 > 1024 * 1024 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let mut local_bytes = Vec::new();
    Read::by_ref(&mut local)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut local_bytes)?;
    if local_bytes != bytes || local_ai_host::filesystem::file_state(&local)? != metadata {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    if receipt.version != 1
        || receipt.action_attempt_id != record.attempt
        || receipt.created_at_ms < 0
        || receipt.workspace_root != workspace.path()
        || receipt.drafts.is_empty()
        || receipt.drafts.windows(2).any(|pair| {
            (pair[0].path.as_str(), pair[0].draft_id) >= (pair[1].path.as_str(), pair[1].draft_id)
        })
        || receipt
            .drafts
            .windows(2)
            .any(|pair| pair[0].path == pair[1].path)
        || receipt.overlay_identity_sha256
            != digest(&(
                "local-ai-draft-overlay-v1",
                receipt.action_attempt_id,
                receipt.project_snapshot_sha256,
                receipt.workspace_revision,
                &receipt.drafts,
            ))?
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let task = receipt.drafts[0].task_id;
    let base = Root::open(base)?;
    for draft in &receipt.drafts {
        let path = crate::filesystem::ProjectPath::parse(draft.path.clone())
            .map_err(|_| WindowsProcessError::IdentityMismatch)?;
        if draft.task_id != task
            || draft.status != DraftStatus::Open
            || file_digest(&base, path.as_str())?.map(|v| v.0) != draft.preimage_sha256
            || file_digest(&workspace, path.as_str())?
                != Some((draft.content_sha256, draft.accepted_bytes))
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
    }
    Ok(Some(workspace))
}
fn file_digest(root: &Root, path: &str) -> Result<Option<(Sha256Digest, u64)>> {
    let (mut file, before) = match root.open_read(path) {
        Ok(value) => value,
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    if before.size < 0 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let mut digest = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes = bytes
            .checked_add(n as u64)
            .ok_or(WindowsProcessError::IdentityMismatch)?;
        if bytes > before.size as u64 {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        digest.update(&buffer[..n]);
    }
    if before != local_ai_host::filesystem::file_state(&file)? || bytes != before.size as u64 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    Ok(Some((
        Sha256Digest::from_bytes(digest.finalize().into()),
        bytes,
    )))
}

#[cfg(test)]
mod overlay_compatibility_tests {
    use super::*;
    #[test]
    fn project_subdirectory_cwd_resolves_under_selected_root() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("Assets/Audio")).unwrap();
        let actual = project_working_directory(temp.path(), r"Assets\Audio").unwrap();
        assert_eq!(actual.path(), temp.path().join("Assets/Audio").canonicalize().unwrap());
        assert!(project_working_directory(temp.path(), "../outside").is_err());
        assert!(project_working_directory(temp.path(), r"C:\outside").is_err());
        assert!(project_working_directory(temp.path(), "missing").is_err());
    }
    #[test]
    fn absent_overlay_keeps_original_native_request_wire_bytes() {
        let zero = Sha256Digest::from_bytes([0; 32]);
        let pin = super::super::PinnedExecutable {
            name: "fixture".into(),
            path: PathBuf::from(r"C:\fixture.exe"),
            sha256: zero,
        };
        let profile = WindowsProcessProfile {
            version: 1,
            chat_id: ConversationId::new(),
            mode: WindowsAccessMode::Full,
            workspace_root: None,
            state_root: PathBuf::from(r"C:\state"),
            evidence_root: PathBuf::from(r"C:\evidence"),
            worker: pin.clone(),
            supervisor: pin,
            shells: vec![],
            project_access: None,
            maximum_timeout_ms: 60000,
        };
        let process = WindowsProcessRequest {
            shell: super::super::WindowsShell::Cmd,
            command: "echo fixture".into(),
            working_directory: ".".into(),
            timeout_ms: 60000,
        };
        let attempt = ActionAttemptId::new();
        let original = json!({"version":1,"attempt":attempt,"prepared_at_ms":1,"profile":profile,"process":process});
        let record: RequestRecord = serde_json::from_value(original.clone()).unwrap();
        assert!(record.execution_workspace_root.is_none() && record.draft_overlay_sha256.is_none());
        // Compare against the original struct field order, not serde_json::Value key order.
        #[derive(Serialize)]
        struct Original<'a> {
            version: u32,
            attempt: ActionAttemptId,
            prepared_at_ms: i64,
            profile: &'a WindowsProcessProfile,
            process: &'a WindowsProcessRequest,
        }
        let old = Original {
            version: 1,
            attempt,
            prepared_at_ms: 1,
            profile: &record.profile,
            process: &record.process,
        };
        assert_eq!(
            serde_json::to_vec(&record).unwrap(),
            serde_json::to_vec(&old).unwrap()
        );
        assert_eq!(serde_json::to_value(&record).unwrap(), original);
    }
}
