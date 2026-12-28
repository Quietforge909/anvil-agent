use crate::protocol::{ColibriStats, ProtocolError, WireDecoder, WireFrame, WireLimits};
use local_ai_core::SamplingParameters;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

use rustix::process::{Pid, Signal, kill_process_group};

const COLIBRI_MAX_PROMPT_BYTES: usize = 1 << 24;
const RECEIVE_POLL: Duration = Duration::from_millis(25);

#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub clear_environment: bool,
    pub current_directory: Option<PathBuf>,
}

impl LaunchSpec {
    pub(crate) fn validate(&self) -> Result<(), AdapterError> {
        if !self.program.is_absolute() {
            return Err(AdapterError::InvalidLaunch(
                "program path must be absolute".to_owned(),
            ));
        }
        let metadata = std::fs::metadata(&self.program).map_err(|error| {
            AdapterError::InvalidLaunch(format!("program cannot be inspected: {error}"))
        })?;
        if !metadata.is_file() {
            return Err(AdapterError::InvalidLaunch(
                "program path is not a file".to_owned(),
            ));
        }
        if let Some(directory) = &self.current_directory
            && (!directory.is_absolute() || !directory.is_dir())
        {
            return Err(AdapterError::InvalidLaunch(
                "current directory must be an existing absolute directory".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AdapterLimits {
    pub wire: WireLimits,
    pub max_response_bytes: usize,
    pub max_stderr_bytes: usize,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
    pub cancel_grace: Duration,
    pub shutdown_grace: Duration,
}

impl Default for AdapterLimits {
    fn default() -> Self {
        Self {
            wire: WireLimits::default(),
            max_response_bytes: 16 * 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            startup_timeout: Duration::from_mins(15),
            request_timeout: Duration::from_hours(1),
            cancel_grace: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

impl AdapterLimits {
    fn validate(self) -> Result<Self, AdapterError> {
        self.wire.validate()?;
        if !(1..=256 * 1024 * 1024).contains(&self.max_response_bytes) {
            return Err(AdapterError::InvalidLimits(
                "max_response_bytes must be between 1 and 268435456",
            ));
        }
        if self.max_stderr_bytes > 64 * 1024 * 1024 {
            return Err(AdapterError::InvalidLimits(
                "max_stderr_bytes must not exceed 67108864",
            ));
        }
        for (name, duration) in [
            ("startup_timeout", self.startup_timeout),
            ("request_timeout", self.request_timeout),
            ("cancel_grace", self.cancel_grace),
            ("shutdown_grace", self.shutdown_grace),
        ] {
            if duration.is_zero() {
                return Err(AdapterError::InvalidDuration { name });
            }
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StderrSnapshot {
    pub bytes: Vec<u8>,
    pub total_bytes: u64,
    pub truncated: bool,
}

/// Observed lifecycle result for one owned persistent runtime process.
///
/// `launch_child_shutdown` applies only to the direct child named by
/// [`LaunchSpec`], which can be a supervising wrapper. The transport
/// separately sends `SIGKILL` to the owned process group after that child exits
/// so an inherited pipe held by an unexpected descendant cannot deadlock
/// shutdown. Delivery of that cleanup signal does not prove descendants
/// existed, and absence of delivery does not prove the process group was empty.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ColibriShutdownReceipt {
    pub process_id: u32,
    pub shutdown_grace_ms: u64,
    pub elapsed_ms: u64,
    pub launch_child_shutdown: ColibriLaunchChildShutdown,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub process_group_cleanup: ColibriProcessGroupCleanup,
    pub process_group_cleanup_error: Option<String>,
    pub child_termination_error: Option<String>,
    pub wait_error: Option<String>,
}

impl ColibriShutdownReceipt {
    #[must_use]
    pub fn launch_child_graceful(&self) -> bool {
        self.launch_child_shutdown == ColibriLaunchChildShutdown::Graceful
    }

    #[must_use]
    pub fn forced_termination(&self) -> bool {
        self.launch_child_shutdown == ColibriLaunchChildShutdown::Forced
    }

    #[must_use]
    pub fn exit_status_observed(&self) -> bool {
        self.exit_code.is_some() || self.exit_signal.is_some()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColibriLaunchChildShutdown {
    Graceful,
    Unsuccessful,
    Forced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColibriProcessGroupCleanup {
    SignalDelivered,
    SignalNotDelivered,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GenerateOutcome {
    pub text: String,
    pub accepted_prompt_tokens: u64,
    pub stats: ColibriStats,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("invalid launch specification: {0}")]
    InvalidLaunch(String),
    #[error("invalid adapter limits: {0}")]
    InvalidLimits(&'static str),
    #[error("adapter duration must be nonzero: {name}")]
    InvalidDuration { name: &'static str },
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("failed to spawn model runtime: {0}")]
    Spawn(#[source] io::Error),
    #[error("model runtime startup timed out")]
    StartupTimeout,
    #[error("model runtime request timed out (forced_kill={forced_kill})")]
    RequestTimeout { forced_kill: bool },
    #[error("model runtime exited unexpectedly: {status:?}")]
    ChildExited { status: Option<ExitStatus> },
    #[error("model runtime protocol violation: {0}")]
    Protocol(String),
    #[error("model runtime rejected the request: {0}")]
    Remote(String),
    #[error("model runtime request was cancelled")]
    Cancelled,
    #[error("model runtime response exceeded {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("model runtime response was not valid UTF-8")]
    NonUtf8Response,
    #[error("model runtime I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Wire(#[from] ProtocolError),
}

enum ReaderMessage {
    Frame(WireFrame),
    Failed(String),
}

struct GenerationState {
    accepted_prompt_tokens: Option<u64>,
    response: Vec<u8>,
    cancel_sent: bool,
    timed_out: bool,
    deadline: Instant,
}

impl GenerationState {
    fn new(request_timeout: Duration) -> Self {
        Self {
            accepted_prompt_tokens: None,
            response: Vec::new(),
            cancel_sent: false,
            timed_out: false,
            deadline: Instant::now() + request_timeout,
        }
    }

    fn apply(
        &mut self,
        expected_id: &str,
        frame: WireFrame,
        max_response_bytes: usize,
    ) -> Result<Option<GenerateOutcome>, AdapterError> {
        match frame {
            WireFrame::Telemetry { .. } => Ok(None),
            WireFrame::Accept {
                request_id,
                prompt_tokens,
            } => {
                require_matching_id(expected_id, &request_id)?;
                if self.accepted_prompt_tokens.replace(prompt_tokens).is_some() {
                    return Err(AdapterError::Protocol("duplicate ACCEPT frame".to_owned()));
                }
                Ok(None)
            }
            WireFrame::Data { request_id, bytes } => {
                require_matching_id(expected_id, &request_id)?;
                if self.accepted_prompt_tokens.is_none() {
                    return Err(AdapterError::Protocol(
                        "DATA arrived before ACCEPT".to_owned(),
                    ));
                }
                if self.response.len().saturating_add(bytes.len()) > max_response_bytes {
                    return Err(AdapterError::ResponseTooLarge {
                        limit: max_response_bytes,
                    });
                }
                self.response.extend_from_slice(&bytes);
                Ok(None)
            }
            WireFrame::Done { request_id, stats } => {
                require_matching_id(expected_id, &request_id)?;
                let prompt_tokens = self.accepted_prompt_tokens.ok_or_else(|| {
                    AdapterError::Protocol("DONE arrived before ACCEPT".to_owned())
                })?;
                if self.timed_out {
                    return Err(AdapterError::RequestTimeout { forced_kill: false });
                }
                let text = String::from_utf8(std::mem::take(&mut self.response))
                    .map_err(|_| AdapterError::NonUtf8Response)?;
                Ok(Some(GenerateOutcome {
                    text,
                    accepted_prompt_tokens: prompt_tokens,
                    stats,
                    cancelled: self.cancel_sent,
                }))
            }
            WireFrame::Error {
                request_id,
                message,
            } => {
                require_matching_id(expected_id, &request_id)?;
                if self.timed_out {
                    return Err(AdapterError::RequestTimeout { forced_kill: false });
                }
                if self.cancel_sent && message == "CANCELLED" {
                    return Err(AdapterError::Cancelled);
                }
                Err(AdapterError::Remote(message))
            }
            WireFrame::Ready => Err(AdapterError::Protocol("duplicate READY frame".to_owned())),
        }
    }
}

#[derive(Debug)]
struct StderrTail {
    bytes: VecDeque<u8>,
    capacity: usize,
    total_bytes: u64,
}

impl StderrTail {
    fn new(capacity: usize) -> Self {
        Self {
            bytes: VecDeque::with_capacity(capacity.min(64 * 1024)),
            capacity,
            total_bytes: 0,
        }
    }

    fn push(&mut self, input: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(input.len()).unwrap_or(u64::MAX));
        if self.capacity == 0 {
            return;
        }
        let skip = input.len().saturating_sub(self.capacity);
        for byte in &input[skip..] {
            if self.bytes.len() == self.capacity {
                self.bytes.pop_front();
            }
            self.bytes.push_back(*byte);
        }
    }

    fn snapshot(&self) -> StderrSnapshot {
        StderrSnapshot {
            bytes: self.bytes.iter().copied().collect(),
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > self.bytes.len() as u64,
        }
    }
}

fn spawn_stdout_reader(
    stdout: ChildStdout,
    wire_limits: WireLimits,
    sender: mpsc::Sender<ReaderMessage>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("colibri-wire-reader".to_owned())
        .spawn(move || {
            let reader = WireDecoder::new(BufReader::new(stdout), wire_limits);
            let Ok(mut reader) = reader else {
                let _ = sender.send(ReaderMessage::Failed(
                    "wire reader rejected configured limits".to_owned(),
                ));
                return;
            };
            loop {
                match reader.read_frame() {
                    Ok(frame) => {
                        if sender.send(ReaderMessage::Frame(frame)).is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(ReaderMessage::Failed(error.to_string()));
                        return;
                    }
                }
            }
        })
}

fn spawn_stderr_reader(
    stderr_pipe: ChildStderr,
    stderr: Arc<Mutex<StderrTail>>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("colibri-stderr-reader".to_owned())
        .spawn(move || {
            let mut input = BufReader::new(stderr_pipe);
            let mut buffer = [0_u8; 8192];
            loop {
                match input.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(count) => match stderr.lock() {
                        Ok(mut tail) => tail.push(&buffer[..count]),
                        Err(poisoned) => poisoned.into_inner().push(&buffer[..count]),
                    },
                }
            }
        })
}

pub struct ColibriProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    receiver: mpsc::Receiver<ReaderMessage>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    stderr: Arc<Mutex<StderrTail>>,
    process_group: Pid,
    limits: AdapterLimits,
    shutdown_receipt: Option<ColibriShutdownReceipt>,
}

impl ColibriProcess {
    /// Start a persistent Colibri runtime and wait for its readiness frame.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] when launch configuration is invalid, process
    /// setup fails, or the runtime does not become ready within its deadline.
    pub fn spawn(spec: &LaunchSpec, limits: AdapterLimits) -> Result<Self, AdapterError> {
        spec.validate()?;
        let limits = limits.validate()?;
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if spec.clear_environment {
            command.env_clear();
        }
        command.envs(&spec.environment);
        if let Some(directory) = &spec.current_directory {
            command.current_dir(directory);
        }
        let mut child = command.spawn().map_err(AdapterError::Spawn)?;
        let process_group = Pid::from_child(&child);
        let Some(stdin) = child.stdin.take() else {
            kill_group_and_reap(&mut child, process_group);
            return Err(AdapterError::InvalidLaunch(
                "runtime stdin was not piped".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            kill_group_and_reap(&mut child, process_group);
            return Err(AdapterError::InvalidLaunch(
                "runtime stdout was not piped".to_owned(),
            ));
        };
        let Some(stderr_pipe) = child.stderr.take() else {
            kill_group_and_reap(&mut child, process_group);
            return Err(AdapterError::InvalidLaunch(
                "runtime stderr was not piped".to_owned(),
            ));
        };

        let (sender, receiver) = mpsc::channel();
        let stdout_thread = match spawn_stdout_reader(stdout, limits.wire, sender) {
            Ok(handle) => handle,
            Err(error) => {
                kill_group_and_reap(&mut child, process_group);
                return Err(AdapterError::Spawn(error));
            }
        };

        let stderr = Arc::new(Mutex::new(StderrTail::new(limits.max_stderr_bytes)));
        let stderr_thread = match spawn_stderr_reader(stderr_pipe, Arc::clone(&stderr)) {
            Ok(handle) => handle,
            Err(error) => {
                kill_group_and_reap(&mut child, process_group);
                let _ = stdout_thread.join();
                return Err(AdapterError::Spawn(error));
            }
        };

        let mut process = Self {
            child,
            stdin: Some(stdin),
            receiver,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            stderr,
            process_group,
            limits,
            shutdown_receipt: None,
        };
        if let Err(error) = process.wait_for_ready() {
            process.stop();
            return Err(error);
        }
        Ok(process)
    }

    /// Submit one request and collect its bounded response.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] for invalid request data, wire or process
    /// failure, cancellation failure, timeout, or a response over its limit.
    pub fn generate<F>(
        &mut self,
        request_id: &str,
        prompt: &[u8],
        max_tokens: u32,
        cancelled: F,
    ) -> Result<GenerateOutcome, AdapterError>
    where
        F: FnMut() -> bool,
    {
        self.generate_with_sampling(
            request_id,
            prompt,
            max_tokens,
            SamplingParameters::greedy(),
            cancelled,
        )
    }

    /// Submit one request with exact fixed-point sampling controls.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] for invalid request or sampling data, wire or
    /// process failure, cancellation failure, timeout, or an oversized reply.
    pub fn generate_with_sampling<F>(
        &mut self,
        request_id: &str,
        prompt: &[u8],
        max_tokens: u32,
        sampling: SamplingParameters,
        mut cancelled: F,
    ) -> Result<GenerateOutcome, AdapterError>
    where
        F: FnMut() -> bool,
    {
        validate_request(request_id, prompt, max_tokens, sampling)?;
        if !self.is_running()? {
            let error = self.child_exited_error();
            return self.finish_error(error);
        }
        if let Err(error) = self.write_submit(request_id, prompt, max_tokens, sampling) {
            return self.finish_error(error);
        }
        let mut state = GenerationState::new(self.limits.request_timeout);

        loop {
            let now = Instant::now();
            if now >= state.deadline {
                if state.timed_out {
                    let receipt = self.stop_with_receipt();
                    return Err(AdapterError::RequestTimeout {
                        forced_kill: receipt.forced_termination(),
                    });
                }
                if let Err(error) = self.send_control("CANCEL", request_id) {
                    return self.finish_error(error);
                }
                state.cancel_sent = true;
                state.timed_out = true;
                state.deadline = now + self.limits.cancel_grace;
                continue;
            }
            if !state.cancel_sent && cancelled() {
                if let Err(error) = self.send_control("CANCEL", request_id) {
                    return self.finish_error(error);
                }
                state.cancel_sent = true;
            }
            let wait = RECEIVE_POLL.min(state.deadline.saturating_duration_since(Instant::now()));
            match self.receiver.recv_timeout(wait) {
                Ok(ReaderMessage::Frame(frame)) => {
                    match state.apply(request_id, frame, self.limits.max_response_bytes) {
                        Ok(Some(outcome)) => return Ok(outcome),
                        Ok(None) => {}
                        Err(error) => return self.finish_error(error),
                    }
                }
                Ok(ReaderMessage::Failed(message)) => {
                    return self.finish_error(AdapterError::Protocol(message));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !self.is_running()? {
                        let error = self.child_exited_error();
                        return self.finish_error(error);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let error = self.child_exited_error();
                    return self.finish_error(error);
                }
            }
        }
    }

    #[must_use]
    pub fn stderr_snapshot(&self) -> StderrSnapshot {
        match self.stderr.lock() {
            Ok(tail) => tail.snapshot(),
            Err(poisoned) => poisoned.into_inner().snapshot(),
        }
    }

    /// Return the operating-system process identifier owned by this transport.
    ///
    /// A supervising controller can use this stable child identity to verify
    /// effective cgroup membership immediately after startup. The identifier
    /// alone is not an isolation receipt.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    /// Check whether the runtime process is still running.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError`] when the operating system cannot query the
    /// child process state.
    pub fn is_running(&mut self) -> Result<bool, AdapterError> {
        Ok(self.child.try_wait()?.is_none())
    }

    /// Stop the runtime and retain an idempotent observation of how it exited.
    ///
    /// Closing stdin is the pinned Colibri V4 runtime's graceful shutdown
    /// signal. If the child does not exit within `shutdown_grace`, the owned
    /// process group is forcibly terminated. Pipe readers are joined only
    /// after group cleanup so inherited descriptors cannot block forever.
    #[must_use]
    pub fn stop_with_receipt(&mut self) -> ColibriShutdownReceipt {
        if let Some(receipt) = &self.shutdown_receipt {
            return receipt.clone();
        }
        let process_id = self.child.id();
        let shutdown_started = Instant::now();
        self.stdin.take();
        let deadline = Instant::now() + self.limits.shutdown_grace;
        let mut status = None;
        let mut launch_child_exit_observed_before_force = false;
        let mut forced_termination = false;
        let mut wait_error = None;
        loop {
            match self.child.try_wait() {
                Ok(Some(observed)) => {
                    status = Some(observed);
                    launch_child_exit_observed_before_force = true;
                    break;
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    forced_termination = true;
                    break;
                }
                Err(error) => {
                    forced_termination = true;
                    wait_error = Some(error.to_string());
                    break;
                }
            }
        }
        // The runtime is its process-group leader. Always terminate the group
        // before joining pipe readers so descendants cannot inherit a pipe and
        // keep a long-session controller blocked forever.
        let group_cleanup = kill_process_group(self.process_group, Signal::KILL);
        let process_group_cleanup = if group_cleanup.is_ok() {
            ColibriProcessGroupCleanup::SignalDelivered
        } else {
            ColibriProcessGroupCleanup::SignalNotDelivered
        };
        let process_group_cleanup_error = group_cleanup.err().map(|error| error.to_string());
        let mut child_termination_error = None;
        if forced_termination {
            if process_group_cleanup == ColibriProcessGroupCleanup::SignalNotDelivered
                && let Err(error) = self.child.kill()
            {
                child_termination_error = Some(error.to_string());
            }
            match self.child.wait() {
                Ok(observed) => status = Some(observed),
                Err(error) => {
                    if wait_error.is_none() {
                        wait_error = Some(error.to_string());
                    }
                }
            }
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        let exit_code = status.as_ref().and_then(ExitStatus::code);
        let exit_signal = status.as_ref().and_then(ExitStatusExt::signal);
        let launch_child_shutdown = if forced_termination {
            ColibriLaunchChildShutdown::Forced
        } else if launch_child_exit_observed_before_force
            && exit_code == Some(0)
            && exit_signal.is_none()
            && wait_error.is_none()
        {
            ColibriLaunchChildShutdown::Graceful
        } else {
            ColibriLaunchChildShutdown::Unsuccessful
        };
        let receipt = ColibriShutdownReceipt {
            process_id,
            shutdown_grace_ms: duration_millis(self.limits.shutdown_grace),
            elapsed_ms: duration_millis(shutdown_started.elapsed()),
            launch_child_shutdown,
            exit_code,
            exit_signal,
            process_group_cleanup,
            process_group_cleanup_error,
            child_termination_error,
            wait_error,
        };
        self.shutdown_receipt = Some(receipt.clone());
        receipt
    }

    pub fn stop(&mut self) {
        let _ = self.stop_with_receipt();
    }

    fn wait_for_ready(&mut self) -> Result<(), AdapterError> {
        let deadline = Instant::now() + self.limits.startup_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(AdapterError::StartupTimeout);
            }
            match self.receiver.recv_timeout(RECEIVE_POLL.min(remaining)) {
                Ok(ReaderMessage::Frame(WireFrame::Ready)) => return Ok(()),
                Ok(ReaderMessage::Frame(WireFrame::Telemetry { .. })) => {}
                Ok(ReaderMessage::Frame(_)) => {
                    return Err(AdapterError::Protocol(
                        "request frame arrived before READY".to_owned(),
                    ));
                }
                Ok(ReaderMessage::Failed(message)) => {
                    return Err(AdapterError::Protocol(message));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !self.is_running()? {
                        return Err(self.child_exited_error());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(self.child_exited_error());
                }
            }
        }
    }

    fn send_control(&mut self, kind: &str, request_id: &str) -> Result<(), AdapterError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| AdapterError::InvalidLaunch("runtime stdin is closed".to_owned()))?;
        writeln!(stdin, "{kind} {request_id}")?;
        stdin.flush()?;
        Ok(())
    }

    fn write_submit(
        &mut self,
        request_id: &str,
        prompt: &[u8],
        max_tokens: u32,
        sampling: SamplingParameters,
    ) -> Result<(), AdapterError> {
        let temperature = fixed_milli(sampling.temperature_milli);
        let top_p = fixed_milli(sampling.top_p_milli);
        let header = format!(
            "SUBMIT {request_id} 0 {} {max_tokens} {temperature} {top_p} 0\n",
            prompt.len()
        );
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| AdapterError::InvalidLaunch("runtime stdin is closed".to_owned()))?;
        stdin.write_all(header.as_bytes())?;
        stdin.write_all(prompt)?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    }

    fn finish_error<T>(&mut self, error: AdapterError) -> Result<T, AdapterError> {
        if matches!(
            error,
            AdapterError::ChildExited { .. }
                | AdapterError::Protocol(_)
                | AdapterError::ResponseTooLarge { .. }
                | AdapterError::NonUtf8Response
                | AdapterError::Io(_)
        ) {
            self.stop();
        }
        Err(error)
    }

    fn child_exited_error(&mut self) -> AdapterError {
        let status = self.child.try_wait().ok().flatten();
        AdapterError::ChildExited { status }
    }
}

impl Drop for ColibriProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn validate_request(
    request_id: &str,
    prompt: &[u8],
    max_tokens: u32,
    sampling: SamplingParameters,
) -> Result<(), AdapterError> {
    if request_id.is_empty()
        || request_id.len() > 63
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(AdapterError::InvalidRequest("invalid request id"));
    }
    if prompt.is_empty() || prompt.len() > COLIBRI_MAX_PROMPT_BYTES {
        return Err(AdapterError::InvalidRequest(
            "prompt must contain between 1 and 16777216 bytes",
        ));
    }
    if prompt.contains(&0) || std::str::from_utf8(prompt).is_err() {
        return Err(AdapterError::InvalidRequest(
            "prompt must be UTF-8 without NUL bytes",
        ));
    }
    if max_tokens == 0 || max_tokens > i32::MAX as u32 {
        return Err(AdapterError::InvalidRequest(
            "max_tokens must fit a positive signed 32-bit integer",
        ));
    }
    sampling
        .validate()
        .map_err(|_| AdapterError::InvalidRequest("invalid sampling parameters"))?;
    Ok(())
}

fn fixed_milli(value: u16) -> String {
    let whole = value / SamplingParameters::SCALE;
    let fraction = value % SamplingParameters::SCALE;
    format!("{whole}.{fraction:03}")
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn require_matching_id(expected: &str, actual: &str) -> Result<(), AdapterError> {
    if expected == actual {
        Ok(())
    } else {
        Err(AdapterError::Protocol(format!(
            "response id {actual:?} did not match active request {expected:?}"
        )))
    }
}

fn kill_group_and_reap(child: &mut Child, process_group: Pid) {
    let _ = kill_process_group(process_group, Signal::KILL);
    let _ = child.kill();
    let _ = child.wait();
}
