#[cfg(target_os = "linux")]
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

const MAX_ARGUMENTS: usize = 1_024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_ENVIRONMENT: usize = 256;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIVE_CAPTURE_BYTES: usize = 256 * 1024;
const MAX_STDIN_RELEASE_BYTES: usize = 4 * 1024;
const MAX_DURATION: Duration = Duration::from_hours(24);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Debug)]
pub struct BoundedCommandSpec {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub current_directory: PathBuf,
    pub timeout: Duration,
    pub terminate_grace: Duration,
    pub readiness_timeout: Duration,
    pub readiness_prefix: Option<Vec<u8>>,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BoundedStreamReceipt {
    pub head: Vec<u8>,
    pub tail: Vec<u8>,
    pub total_bytes: u64,
    pub truncated: bool,
}

impl BoundedStreamReceipt {
    #[must_use]
    pub fn retained_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.head.len() + self.tail.len());
        bytes.extend_from_slice(&self.head);
        bytes.extend_from_slice(&self.tail);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundedCommandTermination {
    Completed,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BoundedCommandReceipt {
    pub process_id: u32,
    pub elapsed_ms: u64,
    pub termination: BoundedCommandTermination,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub process_group_kill_delivered: bool,
    pub process_group_kill_error: Option<String>,
    pub stdout: BoundedStreamReceipt,
    pub stderr: BoundedStreamReceipt,
}

impl BoundedCommandReceipt {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.termination == BoundedCommandTermination::Completed
            && self.exit_code == Some(0)
            && self.exit_signal.is_none()
    }
}

pub struct BoundedChild {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    #[cfg(target_os = "linux")]
    process_group: Pid,
    #[cfg(windows)]
    process_job: Option<local_ai_host::windows_job::WindowsJob>,
    started: Instant,
    limits: BoundedLimits,
    readiness: Option<mpsc::Receiver<ReadinessEvent>>,
    stdout_thread: Option<JoinHandle<io::Result<BoundedStreamReceipt>>>,
    stderr_thread: Option<JoinHandle<io::Result<BoundedStreamReceipt>>>,
}

#[derive(Clone, Copy)]
struct BoundedLimits {
    timeout: Duration,
    terminate_grace: Duration,
    readiness_timeout: Duration,
}

impl BoundedChild {
    /// Start one exact command with cleared environment, a private process
    /// group, bounded capture, and optional stdout readiness detection.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedCommandError`] when the specification is unsafe, the
    /// child cannot start, or either capture thread cannot be created.
    pub fn spawn(spec: &BoundedCommandSpec) -> Result<Self, BoundedCommandError> {
        Self::spawn_inner(spec, None, None, None)
    }

    /// Feed a caller-owned regular file as stdin without a blocking pipe write.
    /// The caller owns payload bounds and private file custody. Command timeout,
    /// cancellation, capture and process cleanup remain identical to `spawn`.
    ///
    /// # Errors
    /// Returns launch errors, or an error if the input is not a seekable regular file.
    pub fn spawn_with_stdin_file(
        spec: &BoundedCommandSpec,
        mut input: File,
    ) -> Result<Self, BoundedCommandError> {
        if !input.metadata()?.is_file() {
            return Err(BoundedCommandError::InvalidRelease);
        }
        input.seek(SeekFrom::Start(0))?;
        Self::spawn_inner(spec, None, None, Some(input))
    }

    /// Start one bounded command while mirroring a bounded prefix of stdout
    /// and stderr into caller-owned files for live observation.
    ///
    /// Live mirroring is deliberately best-effort: a later write failure turns
    /// off that mirror but never changes the command's execution or retained
    /// receipt. The caller owns creation, permissions, and lifecycle of both
    /// files.
    ///
    /// # Errors
    ///
    /// Returns the same launch errors as [`Self::spawn`].
    pub fn spawn_with_live_output(
        spec: &BoundedCommandSpec,
        stdout_file: File,
        stderr_file: File,
    ) -> Result<Self, BoundedCommandError> {
        Self::spawn_inner(spec, Some(stdout_file), Some(stderr_file), None)
    }

    fn spawn_inner(
        spec: &BoundedCommandSpec,
        stdout_file: Option<File>,
        stderr_file: Option<File>,
        input_file: Option<File>,
    ) -> Result<Self, BoundedCommandError> {
        validate_spec(spec)?;
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.arguments)
            .env_clear()
            .envs(&spec.environment)
            .current_dir(&spec.current_directory)
            .stdin(input_file.map_or_else(Stdio::piped, Stdio::from))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        command.process_group(0);
        #[cfg(target_os = "linux")]
        let mut child = command.spawn().map_err(BoundedCommandError::Spawn)?;
        #[cfg(target_os = "linux")]
        let process_group = Pid::from_child(&child);
        #[cfg(windows)]
        let (mut child, process_job) = local_ai_host::windows_job::WindowsJob::spawn(&mut command)
            .map_err(BoundedCommandError::Spawn)?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or_else(|| {
            BoundedCommandError::Spawn(io::Error::other("child stdout was not piped"))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            BoundedCommandError::Spawn(io::Error::other("child stderr was not piped"))
        })?;
        let (readiness_sender, readiness) = if spec.readiness_prefix.is_some() {
            let (sender, receiver) = mpsc::channel();
            (Some(sender), Some(receiver))
        } else {
            (None, None)
        };
        let stdout_thread = match spawn_capture(
            "bounded-stdout",
            stdout,
            spec.max_stdout_bytes,
            spec.readiness_prefix.clone(),
            readiness_sender,
            stdout_file,
        ) {
            Ok(handle) => handle,
            Err(error) => {
                #[cfg(target_os = "linux")]
                kill_and_reap(&mut child, process_group);
                #[cfg(windows)]
                kill_and_reap_windows(&mut child, process_job, spec.terminate_grace);
                return Err(BoundedCommandError::Spawn(error));
            }
        };
        let stderr_thread = match spawn_capture(
            "bounded-stderr",
            stderr,
            spec.max_stderr_bytes,
            None,
            None,
            stderr_file,
        ) {
            Ok(handle) => handle,
            Err(error) => {
                #[cfg(target_os = "linux")]
                kill_and_reap(&mut child, process_group);
                #[cfg(windows)]
                kill_and_reap_windows(&mut child, process_job, spec.terminate_grace);
                let _ = stdout_thread.join();
                return Err(BoundedCommandError::Spawn(error));
            }
        };
        Ok(Self {
            child: Some(child),
            stdin,
            #[cfg(target_os = "linux")]
            process_group,
            #[cfg(windows)]
            process_job: Some(process_job),
            started: Instant::now(),
            limits: BoundedLimits {
                timeout: spec.timeout,
                terminate_grace: spec.terminate_grace,
                readiness_timeout: spec.readiness_timeout,
            },
            readiness,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        })
    }

    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }
    /// Creation identity from the exact child handle already held by this
    /// supervisor. A reusable numeric PID is insufficient for a retained
    /// desktop transport receipt.
    #[cfg(windows)]
    pub fn process_birth(&self) -> io::Result<u64> {
        local_ai_host::windows_security_handle::child_birth(
            self.child.as_ref().ok_or_else(||io::Error::other("Owned child is absent"))?
        )
    }

    /// Report whether the owned process is still running without consuming
    /// the child. A completed child remains available for [`Self::wait`] so
    /// its bounded output and exact exit status can still be collected.
    pub fn is_running(&mut self) -> Result<bool, BoundedCommandError> {
        self.child
            .as_mut()
            .ok_or(BoundedCommandError::ChildMissing)?
            .try_wait()
            .map(|status| status.is_none())
            .map_err(BoundedCommandError::Io)
    }

    /// Terminate and reap the complete owned process tree. Unix sends TERM
    /// before KILL; hidden Windows commands use their exact Job Object.
    pub fn terminate(self) -> Result<BoundedCommandReceipt, BoundedCommandError> {
        self.wait(&mut || true)
    }

    /// Wait for the exact configured prefix at the start of stdout.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedCommandError`] if readiness was not configured, the
    /// prefix differs, the pipe closes, or the readiness deadline expires.
    pub fn wait_for_readiness(&mut self) -> Result<(), BoundedCommandError> {
        let receiver = self
            .readiness
            .take()
            .ok_or(BoundedCommandError::ReadinessNotConfigured)?;
        match receiver.recv_timeout(self.limits.readiness_timeout) {
            Ok(ReadinessEvent::Ready) => Ok(()),
            Ok(ReadinessEvent::Mismatch) => Err(BoundedCommandError::ReadinessMismatch),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(BoundedCommandError::ReadinessTimeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(BoundedCommandError::ReadinessPipeClosed)
            }
        }
    }

    /// Send a bounded controller-owned release value and close child stdin.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedCommandError`] if stdin is unavailable, the value is
    /// oversized, or the write fails.
    pub fn release(&mut self, value: &[u8]) -> Result<(), BoundedCommandError> {
        if value.is_empty() || value.len() > MAX_STDIN_RELEASE_BYTES {
            return Err(BoundedCommandError::InvalidRelease);
        }
        let mut stdin = self.stdin.take().ok_or(BoundedCommandError::StdinClosed)?;
        stdin.write_all(value)?;
        stdin.flush()?;
        Ok(())
    }

    /// Wait for completion, cancellation, or timeout and reap the whole owned
    /// process group before returning bounded output.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedCommandError`] when process observation or capture
    /// fails. Cleanup is still attempted before the error is returned.
    pub fn wait(
        mut self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<BoundedCommandReceipt, BoundedCommandError> {
        self.stdin.take();
        let deadline = self.started + self.limits.timeout;
        let mut termination = BoundedCommandTermination::Completed;
        let mut status = None;
        loop {
            if cancelled() {
                termination = BoundedCommandTermination::Cancelled;
                break;
            }
            if Instant::now() >= deadline {
                termination = BoundedCommandTermination::TimedOut;
                break;
            }
            let child = self
                .child
                .as_mut()
                .ok_or(BoundedCommandError::ChildMissing)?;
            match child.try_wait() {
                Ok(Some(observed)) => {
                    status = Some(observed);
                    break;
                }
                Ok(None) => thread::sleep(POLL_INTERVAL),
                Err(error) => return self.fail_with_cleanup(error),
            }
        }
        #[cfg(target_os = "linux")]
        let mut forced_kill = false;
        #[cfg(target_os = "linux")]
        if termination != BoundedCommandTermination::Completed {
            let _ = kill_process_group(self.process_group, Signal::TERM);
            let grace_deadline = Instant::now() + self.limits.terminate_grace;
            while Instant::now() < grace_deadline {
                let child = self
                    .child
                    .as_mut()
                    .ok_or(BoundedCommandError::ChildMissing)?;
                match child.try_wait() {
                    Ok(Some(observed)) => {
                        status = Some(observed);
                        break;
                    }
                    Ok(None) => thread::sleep(POLL_INTERVAL),
                    Err(error) => return self.fail_with_cleanup(error),
                }
            }
            if status.is_none() {
                forced_kill = true;
            }
        }
        #[cfg(target_os = "linux")]
        let (process_group_kill_delivered, process_group_kill_error) =
            match kill_process_group(self.process_group, Signal::KILL) {
                Ok(()) => (true, None),
                Err(Errno::SRCH) => (false, None),
                Err(error) => (false, Some(error.to_string())),
            };
        // Hidden Windows processes have no Unix TERM signal. The existing Job
        // Object ends only this command's descendants; the grace bounds exit
        // confirmation. Retained process_group_* receipt fields identify that
        // native descendant cleanup, without claiming Unix signal delivery.
        #[cfg(windows)]
        let (forced_kill, process_group_kill_delivered, process_group_kill_error) = {
            let job = self
                .process_job
                .as_ref()
                .ok_or(BoundedCommandError::ChildMissing)?;
            let active = job.active_processes()?;
            let result = if active == 0 {
                Ok(())
            } else {
                job.terminate(self.limits.terminate_grace)
            };
            let forced = termination != BoundedCommandTermination::Completed && active > 0;
            let cleanup = match result {
                Ok(()) => (forced, active > 0, None),
                Err(error) => (forced, false, Some(error.to_string())),
            };
            // Closing the last job handle also closes descendants if explicit
            // termination failed, before any capture thread is joined.
            self.process_job.take();
            cleanup
        };
        if status.is_none() {
            let child = self
                .child
                .as_mut()
                .ok_or(BoundedCommandError::ChildMissing)?;
            if forced_kill && !process_group_kill_delivered {
                let _ = child.kill();
            }
            status = Some(child.wait()?);
        }
        #[cfg(windows)]
        let native_process_id = self.process_id();
        self.child.take();
        let stdout = join_capture(self.stdout_thread.take())?;
        let stderr = join_capture(self.stderr_thread.take())?;
        let status = status.ok_or(BoundedCommandError::ChildMissing)?;
        Ok(BoundedCommandReceipt {
            #[cfg(target_os = "linux")]
            process_id: status_process_id(self.process_group),
            #[cfg(windows)]
            process_id: native_process_id,
            elapsed_ms: duration_millis(self.started.elapsed()),
            termination,
            exit_code: status.code(),
            #[cfg(target_os = "linux")]
            exit_signal: status.signal(),
            #[cfg(windows)]
            exit_signal: None,
            forced_kill,
            process_group_kill_delivered,
            process_group_kill_error,
            stdout,
            stderr,
        })
    }

    fn fail_with_cleanup<T>(&mut self, error: io::Error) -> Result<T, BoundedCommandError> {
        self.cleanup();
        Err(BoundedCommandError::Io(error))
    }

    fn cleanup(&mut self) {
        self.stdin.take();
        #[cfg(target_os = "linux")]
        let _ = kill_process_group(self.process_group, Signal::KILL);
        #[cfg(windows)]
        if let Some(job) = self.process_job.take() {
            let _ = job.terminate(self.limits.terminate_grace);
            drop(job);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BoundedChild {
    fn drop(&mut self) {
        if self.child.is_some() {
            self.cleanup();
        }
    }
}

enum ReadinessEvent {
    Ready,
    Mismatch,
}

struct Capture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_capacity: usize,
    tail_capacity: usize,
    total_bytes: u64,
}

struct LiveCapture {
    file: File,
    remaining: usize,
}

impl LiveCapture {
    fn new(file: File, capacity: usize) -> Self {
        Self {
            file,
            remaining: capacity.min(MAX_LIVE_CAPTURE_BYTES),
        }
    }

    fn write_best_effort(&mut self, input: &[u8]) -> bool {
        if self.remaining == 0 {
            return true;
        }
        let count = self.remaining.min(input.len());
        if self.file.write_all(&input[..count]).is_err() || self.file.flush().is_err() {
            return false;
        }
        self.remaining -= count;
        true
    }
}

impl Capture {
    fn new(capacity: usize) -> Self {
        let head_capacity = capacity.div_ceil(2);
        Self {
            head: Vec::with_capacity(head_capacity.min(64 * 1024)),
            tail: VecDeque::with_capacity((capacity - head_capacity).min(64 * 1024)),
            head_capacity,
            tail_capacity: capacity - head_capacity,
            total_bytes: 0,
        }
    }

    fn push(&mut self, input: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(input.len()).unwrap_or(u64::MAX));
        let head_remaining = self.head_capacity.saturating_sub(self.head.len());
        let head_count = head_remaining.min(input.len());
        self.head.extend_from_slice(&input[..head_count]);
        for byte in &input[head_count..] {
            if self.tail_capacity == 0 {
                break;
            }
            if self.tail.len() == self.tail_capacity {
                self.tail.pop_front();
            }
            self.tail.push_back(*byte);
        }
    }

    fn receipt(self) -> BoundedStreamReceipt {
        let tail = self.tail.into_iter().collect::<Vec<_>>();
        let retained = self.head.len().saturating_add(tail.len());
        BoundedStreamReceipt {
            head: self.head,
            tail,
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > u64::try_from(retained).unwrap_or(u64::MAX),
        }
    }
}

fn spawn_capture<R>(
    name: &str,
    mut reader: R,
    capacity: usize,
    readiness_prefix: Option<Vec<u8>>,
    readiness_sender: Option<mpsc::Sender<ReadinessEvent>>,
    live_file: Option<File>,
) -> io::Result<JoinHandle<io::Result<BoundedStreamReceipt>>>
where
    R: Read + Send + 'static,
{
    thread::Builder::new().name(name.to_owned()).spawn(move || {
        let mut capture = Capture::new(capacity);
        let mut live = live_file.map(|file| LiveCapture::new(file, capacity));
        let mut readiness_pending = readiness_prefix.is_some();
        let mut buffer = [0_u8; 8_192];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                if readiness_pending && let Some(sender) = &readiness_sender {
                    let _ = sender.send(ReadinessEvent::Mismatch);
                }
                return Ok(capture.receipt());
            }
            capture.push(&buffer[..count]);
            if live
                .as_mut()
                .is_some_and(|sink| !sink.write_best_effort(&buffer[..count]))
            {
                live = None;
            }
            if readiness_pending
                && let Some(prefix) = &readiness_prefix
                && capture.head.len() >= prefix.len()
            {
                let event = if capture.head.starts_with(prefix) {
                    ReadinessEvent::Ready
                } else {
                    ReadinessEvent::Mismatch
                };
                if let Some(sender) = &readiness_sender {
                    let _ = sender.send(event);
                }
                readiness_pending = false;
            }
        }
    })
}

fn join_capture(
    handle: Option<JoinHandle<io::Result<BoundedStreamReceipt>>>,
) -> Result<BoundedStreamReceipt, BoundedCommandError> {
    handle
        .ok_or(BoundedCommandError::CaptureThreadMissing)?
        .join()
        .map_err(|_| BoundedCommandError::CaptureThreadPanicked)?
        .map_err(BoundedCommandError::Io)
}

fn validate_spec(spec: &BoundedCommandSpec) -> Result<(), BoundedCommandError> {
    validate_exact_file(&spec.program)?;
    validate_exact_directory(&spec.current_directory)?;
    if spec.arguments.len() > MAX_ARGUMENTS
        || aggregate_bytes(spec.arguments.iter().map(OsString::as_os_str)) > MAX_ARGUMENT_BYTES
        || spec.environment.len() > MAX_ENVIRONMENT
        || spec.environment.iter().any(|(name, value)| {
            name.is_empty()
                || os_bytes(name).len() > MAX_TEXT_BYTES
                || os_bytes(value).len() > MAX_TEXT_BYTES
        })
    {
        return Err(BoundedCommandError::InvalidSpec(
            "arguments or environment exceed the bounded contract",
        ));
    }
    if spec.timeout.is_zero() || spec.timeout > Duration::from_millis(local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS) {
        return Err(BoundedCommandError::InvalidSpec("execution timeout exceeds the supported millisecond range"));
    }
    for duration in [spec.terminate_grace, spec.readiness_timeout] {
        if duration.is_zero() || duration > MAX_DURATION {
            return Err(BoundedCommandError::InvalidSpec(
                "durations must be nonzero and no greater than 24 hours",
            ));
        }
    }
    if spec.max_stdout_bytes == 0
        || spec.max_stdout_bytes > MAX_CAPTURE_BYTES
        || spec.max_stderr_bytes == 0
        || spec.max_stderr_bytes > MAX_CAPTURE_BYTES
    {
        return Err(BoundedCommandError::InvalidSpec(
            "capture limits must be between 1 byte and 64 MiB",
        ));
    }
    if spec
        .readiness_prefix
        .as_ref()
        .is_some_and(|prefix| prefix.is_empty() || prefix.len() > 4 * 1024)
    {
        return Err(BoundedCommandError::InvalidSpec(
            "readiness prefix is empty or oversized",
        ));
    }
    Ok(())
}

fn validate_exact_file(path: &Path) -> Result<(), BoundedCommandError> {
    if !path.is_absolute()
        || path.canonicalize().map_err(BoundedCommandError::Io)? != path
        || !path.is_file()
    {
        return Err(BoundedCommandError::InvalidSpec(
            "program must be an exact canonical regular file",
        ));
    }
    Ok(())
}

fn validate_exact_directory(path: &Path) -> Result<(), BoundedCommandError> {
    if !path.is_absolute()
        || path.canonicalize().map_err(BoundedCommandError::Io)? != path
        || !path.is_dir()
    {
        return Err(BoundedCommandError::InvalidSpec(
            "current directory must be an exact canonical directory",
        ));
    }
    Ok(())
}

fn aggregate_bytes<'a>(values: impl Iterator<Item = &'a OsStr>) -> usize {
    values.fold(0_usize, |total, value| {
        total.saturating_add(os_bytes(value).len())
    })
}

#[cfg(target_os = "linux")]
fn os_bytes(value: &OsStr) -> &[u8] {
    use std::os::unix::ffi::OsStrExt as _;
    value.as_bytes()
}

#[cfg(target_os = "linux")]
fn kill_and_reap(child: &mut Child, process_group: Pid) {
    let _ = kill_process_group(process_group, Signal::KILL);
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
fn status_process_id(process_group: Pid) -> u32 {
    process_group.as_raw_nonzero().get().cast_unsigned()
}

#[cfg(windows)]
fn os_bytes(value: &OsStr) -> &[u8] {
    value.as_encoded_bytes()
}

#[cfg(windows)]
fn kill_and_reap_windows(
    child: &mut Child,
    job: local_ai_host::windows_job::WindowsJob,
    grace: Duration,
) {
    let _ = job.terminate(grace);
    drop(job);
    let _ = child.kill();
    let _ = child.wait();
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Error)]
pub enum BoundedCommandError {
    #[error("invalid bounded command specification: {0}")]
    InvalidSpec(&'static str),
    #[error("bounded command spawn failed: {0}")]
    Spawn(#[source] io::Error),
    #[error("bounded command I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("readiness was not configured")]
    ReadinessNotConfigured,
    #[error("readiness prefix did not match")]
    ReadinessMismatch,
    #[error("readiness pipe closed before the marker")]
    ReadinessPipeClosed,
    #[error("readiness marker timed out")]
    ReadinessTimeout,
    #[error("bounded stdin release is empty or oversized")]
    InvalidRelease,
    #[error("bounded child stdin is already closed")]
    StdinClosed,
    #[error("bounded child process is unavailable")]
    ChildMissing,
    #[error("bounded capture thread is unavailable")]
    CaptureThreadMissing,
    #[error("bounded capture thread panicked")]
    CaptureThreadPanicked,
}
