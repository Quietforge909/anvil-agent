use crate::BoundedStreamReceipt;
#[cfg(target_os = "linux")]
use rustix::process::{Pid, Signal, kill_process_group};
#[cfg(target_os = "linux")]
use rustix::termios::{Winsize, tcsetwinsize};
#[cfg(target_os = "linux")]
use rustix_openpty::openpty;
use serde::Serialize;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt as _;
use std::path::PathBuf;
use std::process::ExitStatus;
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
#[cfg(target_os = "linux")]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

const MAX_ARGUMENTS: usize = 1_024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DURATION: Duration = Duration::from_hours(24);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const SUPERVISOR_RUNNING: u8 = 0;
const SUPERVISOR_CANCEL_REQUESTED: u8 = 1;
const SUPERVISOR_TIMED_OUT: u8 = 2;
const SUPERVISOR_SETTLED: u8 = 3;

#[derive(Clone, Debug)]
pub struct BoundedPtySpec {
    #[cfg(target_os = "linux")]
    pub pty_launcher: PathBuf,
    #[cfg(windows)]
    pub environment: std::collections::BTreeMap<OsString, OsString>,
    /// Optional already-pinned private-console bootstrap and its observation
    /// allowance. The caller retains the helper image guard. This does not
    /// change the selected target's argv or requested process lifetime.
    #[cfg(windows)]
    pub initializer: Option<(PathBuf, Duration)>,
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub current_directory: PathBuf,
    pub timeout: Duration,
    pub terminate_grace: Duration,
    pub rows: u16,
    pub columns: u16,
    pub max_output_bytes: usize,
    pub max_input_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundedPtyTermination {
    Completed,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BoundedPtySnapshot {
    pub process_id: u32,
    pub running: bool,
    pub elapsed_ms: u64,
    pub input_bytes: u64,
    pub output: BoundedStreamReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BoundedPtyReceipt {
    pub process_id: u32,
    pub elapsed_ms: u64,
    pub termination: BoundedPtyTermination,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub forced_kill: bool,
    pub input_bytes: u64,
    pub output: BoundedStreamReceipt,
}

pub struct BoundedPtyChild {
    controller: Option<File>,
    #[cfg(target_os = "linux")]
    process_group: Pid,
    #[cfg(windows)]
    process_id: u32,
    #[cfg(windows)]
    terminal: Arc<Mutex<local_ai_host::windows_terminal::WindowsTerminal>>,
    started: Instant,
    supervisor_state: Arc<AtomicU8>,
    supervisor: Option<JoinHandle<io::Result<SupervisedPtyExit>>>,
    max_input_bytes: u64,
    input_bytes: u64,
    capture: Arc<Mutex<PtyCapture>>,
    reader: Option<JoinHandle<io::Result<()>>>,
    final_receipt: Option<BoundedPtyReceipt>,
}

struct SupervisedPtyProcess {
    #[cfg(target_os = "linux")]
    child: Child,
    #[cfg(target_os = "linux")]
    process_group: Pid,
    #[cfg(windows)]
    terminal: Arc<Mutex<local_ai_host::windows_terminal::WindowsTerminal>>,
    started: Instant,
    timeout: Duration,
    terminate_grace: Duration,
}

struct SupervisedPtyExit {
    status: ExitStatus,
    termination: BoundedPtyTermination,
    forced_kill: bool,
    elapsed_ms: u64,
}

impl BoundedPtyChild {
    /// Start a program through the exact PTY launcher with one controlling
    /// terminal and bounded output capture.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] for an invalid specification, PTY failure,
    /// process failure, or reader-thread failure.
    #[cfg(target_os = "linux")]
    pub fn spawn(spec: &BoundedPtySpec) -> Result<Self, BoundedPtyError> {
        validate_spec(spec)?;
        let pty = openpty(
            None,
            Some(&Winsize {
                ws_row: spec.rows,
                ws_col: spec.columns,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
        )
        .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;
        let user = File::from(pty.user);
        let stdin = user.try_clone()?;
        let stdout = user.try_clone()?;
        let stderr = user;
        let controller = File::from(pty.controller);
        let reader_file = controller.try_clone()?;
        let capture = Arc::new(Mutex::new(PtyCapture::new(spec.max_output_bytes)));
        let reader_capture = Arc::clone(&capture);
        let reader = thread::Builder::new()
            .name("bounded-pty-output".into())
            .spawn(move || read_pty(reader_file, &reader_capture))?;
        let mut command = Command::new(&spec.pty_launcher);
        command
            .arg("pty-launch")
            .arg(&spec.program)
            .args(&spec.arguments)
            .env_clear()
            .current_dir(&spec.current_directory)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let supervisor_state = Arc::new(AtomicU8::new(SUPERVISOR_RUNNING));
        let worker_state = Arc::clone(&supervisor_state);
        let (process_sender, process_receiver) = mpsc::sync_channel(1);
        let supervisor = match thread::Builder::new()
            .name("bounded-pty-supervisor".into())
            .spawn(move || {
                let process = process_receiver.recv().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "PTY supervisor process handoff disconnected",
                    )
                })?;
                supervise_pty_process(process, &worker_state)
            }) {
            Ok(supervisor) => supervisor,
            Err(error) => {
                drop(command);
                drop(controller);
                let _ = reader.join();
                return Err(BoundedPtyError::SupervisorSpawn(error));
            }
        };
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                drop(command);
                drop(process_sender);
                drop(controller);
                let _ = reader.join();
                let _ = supervisor.join();
                return Err(BoundedPtyError::Spawn(error));
            }
        };
        let process_group = Pid::from_child(&child);
        let started = Instant::now();
        if let Err(error) = process_sender.send(SupervisedPtyProcess {
            child,
            process_group,
            started,
            timeout: spec.timeout,
            terminate_grace: spec.terminate_grace,
        }) {
            let mut child = error.0.child;
            let _ = kill_process_group(process_group, Signal::KILL);
            let _ = child.kill();
            let _ = child.wait();
            drop(controller);
            let _ = reader.join();
            let _ = supervisor.join();
            return Err(BoundedPtyError::SupervisorDisconnected);
        }
        Ok(Self {
            controller: Some(controller),
            process_group,
            started,
            supervisor_state,
            supervisor: Some(supervisor),
            max_input_bytes: spec.max_input_bytes,
            input_bytes: 0,
            capture,
            reader: Some(reader),
            final_receipt: None,
        })
    }

    #[must_use]
    pub fn process_id(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.process_group.as_raw_nonzero().get().cast_unsigned()
        }
        #[cfg(windows)]
        {
            self.process_id
        }
    }

    /// Return whether the supervisor still owns a live or terminating process.
    /// This does not require the controller to poll and collect the final receipt.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.final_receipt.is_none()
            && self
                .supervisor
                .as_ref()
                .is_some_and(|supervisor| !supervisor.is_finished())
    }

    /// Write exact bytes to the terminal.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] if the session is closed, the input budget
    /// is exceeded, or the PTY write fails.
    pub fn write_input(&mut self, bytes: &[u8]) -> Result<(), BoundedPtyError> {
        self.poll()?;
        if self.final_receipt.is_some()
            || self.supervisor_state.load(Ordering::Acquire) != SUPERVISOR_RUNNING
        {
            return Err(BoundedPtyError::SessionClosed);
        }
        if bytes.is_empty() {
            return Err(BoundedPtyError::InvalidInput);
        }
        let count = u64::try_from(bytes.len()).map_err(|_| BoundedPtyError::InvalidInput)?;
        let next = self
            .input_bytes
            .checked_add(count)
            .ok_or(BoundedPtyError::InputLimit)?;
        if next > self.max_input_bytes {
            return Err(BoundedPtyError::InputLimit);
        }
        let controller = self
            .controller
            .as_mut()
            .ok_or(BoundedPtyError::SessionClosed)?;
        controller.write_all(bytes)?;
        controller.flush()?;
        self.input_bytes = next;
        Ok(())
    }

    /// Resize the terminal window.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] for zero dimensions, a closed session, or
    /// an ioctl failure.
    pub fn resize(&mut self, rows: u16, columns: u16) -> Result<(), BoundedPtyError> {
        self.poll()?;
        if self.final_receipt.is_some()
            || self.supervisor_state.load(Ordering::Acquire) != SUPERVISOR_RUNNING
        {
            return Err(BoundedPtyError::SessionClosed);
        }
        if rows == 0 || columns == 0 {
            return Err(BoundedPtyError::InvalidDimensions);
        }
        #[cfg(target_os = "linux")]
        {
            let controller = self
                .controller
                .as_ref()
                .ok_or(BoundedPtyError::SessionClosed)?;
            tcsetwinsize(
                controller,
                Winsize {
                    ws_row: rows,
                    ws_col: columns,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                },
            )
            .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;
        }
        #[cfg(windows)]
        self.terminal
            .lock()
            .map_err(|_| io::Error::other("PTY terminal mutex poisoned"))?
            .resize(rows, columns)?;
        Ok(())
    }

    /// Poll current output and settle automatically on process exit or the
    /// configured deadline.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] for process, capture, or cleanup failure.
    pub fn poll(&mut self) -> Result<BoundedPtySnapshot, BoundedPtyError> {
        loop {
            if self.final_receipt.is_some() {
                return self.snapshot();
            }
            let supervisor = self
                .supervisor
                .as_ref()
                .ok_or(BoundedPtyError::SessionClosed)?;
            if supervisor.is_finished() {
                let outcome = self.join_supervisor()?;
                let receipt = self.finish(&outcome)?;
                self.final_receipt = Some(receipt);
                continue;
            }
            let snapshot = self.snapshot()?;
            if snapshot.running {
                return Ok(snapshot);
            }
            // The supervisor settled between the first `is_finished` check and
            // snapshot construction. Loop once more and collect its receipt so
            // `poll` never exposes stopped-without-settlement state.
            thread::yield_now();
        }
    }

    /// Capture the current bounded terminal state without changing process state.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] if output capture was poisoned.
    pub fn snapshot(&self) -> Result<BoundedPtySnapshot, BoundedPtyError> {
        let output = self.capture_snapshot()?;
        Ok(BoundedPtySnapshot {
            process_id: self.process_id(),
            running: self.is_running(),
            elapsed_ms: self.final_receipt.as_ref().map_or_else(
                || duration_millis(self.started.elapsed()),
                |value| value.elapsed_ms,
            ),
            input_bytes: self
                .final_receipt
                .as_ref()
                .map_or(self.input_bytes, |value| value.input_bytes),
            output,
        })
    }

    /// Cancel and settle the terminal process group.
    ///
    /// # Errors
    ///
    /// Returns [`BoundedPtyError`] for process or cleanup failure.
    pub fn cancel(&mut self) -> Result<BoundedPtyReceipt, BoundedPtyError> {
        if let Some(receipt) = &self.final_receipt {
            return Ok(receipt.clone());
        }
        let _ = self.supervisor_state.compare_exchange(
            SUPERVISOR_RUNNING,
            SUPERVISOR_CANCEL_REQUESTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let outcome = self.join_supervisor()?;
        let receipt = self.finish(&outcome)?;
        self.final_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    #[must_use]
    pub fn final_receipt(&self) -> Option<&BoundedPtyReceipt> {
        self.final_receipt.as_ref()
    }

    fn join_supervisor(&mut self) -> Result<SupervisedPtyExit, BoundedPtyError> {
        self.supervisor
            .take()
            .ok_or(BoundedPtyError::SessionClosed)?
            .join()
            .map_err(|_| BoundedPtyError::SupervisorPanicked)?
            .map_err(BoundedPtyError::Io)
    }

    fn finish(
        &mut self,
        outcome: &SupervisedPtyExit,
    ) -> Result<BoundedPtyReceipt, BoundedPtyError> {
        #[cfg(target_os = "linux")]
        let _ = kill_process_group(self.process_group, Signal::KILL);
        self.controller.take();
        #[cfg(windows)]
        self.terminal
            .lock()
            .map_err(|_| io::Error::other("PTY terminal mutex poisoned"))?
            .close()?;
        if let Some(reader) = self.reader.take() {
            reader
                .join()
                .map_err(|_| BoundedPtyError::ReaderPanicked)??;
        }
        Ok(BoundedPtyReceipt {
            process_id: self.process_id(),
            elapsed_ms: outcome.elapsed_ms,
            termination: outcome.termination,
            exit_code: outcome.status.code(),
            exit_signal: exit_signal(outcome.status),
            forced_kill: outcome.forced_kill,
            input_bytes: self.input_bytes,
            output: self.capture_snapshot()?,
        })
    }

    fn capture_snapshot(&self) -> Result<BoundedStreamReceipt, BoundedPtyError> {
        self.capture
            .lock()
            .map_err(|_| BoundedPtyError::CapturePoisoned)
            .map(|capture| capture.receipt())
    }

    fn cleanup(&mut self) {
        self.supervisor_state
            .store(SUPERVISOR_CANCEL_REQUESTED, Ordering::Release);
        #[cfg(target_os = "linux")]
        let _ = kill_process_group(self.process_group, Signal::KILL);
        #[cfg(windows)]
        {
            self.controller.take();
            if let Ok(mut terminal) = self.terminal.lock() {
                let _ = terminal.close();
            }
        }
        if let Some(supervisor) = self.supervisor.take() {
            let _ = supervisor.join();
        }
        self.controller.take();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl Drop for BoundedPtyChild {
    fn drop(&mut self) {
        if self.supervisor.is_some() {
            self.cleanup();
        }
    }
}

fn supervise_pty_process(
    mut process: SupervisedPtyProcess,
    state: &AtomicU8,
) -> io::Result<SupervisedPtyExit> {
    let started = process.started;
    let deadline = started + process.timeout;
    loop {
        if let Some(status) = process_try_wait(&mut process)? {
            let elapsed_ms = duration_millis(started.elapsed());
            process_completed(&mut process)?;
            state.store(SUPERVISOR_SETTLED, Ordering::Release);
            return Ok(SupervisedPtyExit {
                status,
                termination: BoundedPtyTermination::Completed,
                forced_kill: false,
                elapsed_ms,
            });
        }
        let now = Instant::now();
        let requested = state.load(Ordering::Acquire);
        let termination = if requested == SUPERVISOR_CANCEL_REQUESTED {
            Some(BoundedPtyTermination::Cancelled)
        } else if now >= deadline {
            match state.compare_exchange(
                SUPERVISOR_RUNNING,
                SUPERVISOR_TIMED_OUT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) | Err(SUPERVISOR_TIMED_OUT) => Some(BoundedPtyTermination::TimedOut),
                Err(SUPERVISOR_CANCEL_REQUESTED) => Some(BoundedPtyTermination::Cancelled),
                Err(_) => None,
            }
        } else {
            None
        };
        if let Some(termination) = termination {
            return terminate_supervised_process(&mut process, termination);
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(now)));
    }
}

#[cfg(target_os = "linux")]
fn terminate_pty_process(
    child: &mut Child,
    process_group: Pid,
    started: Instant,
    terminate_grace: Duration,
    termination: BoundedPtyTermination,
) -> io::Result<SupervisedPtyExit> {
    let _ = kill_process_group(process_group, Signal::TERM);
    let deadline = Instant::now() + terminate_grace;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(SupervisedPtyExit {
                status,
                termination,
                forced_kill: false,
                elapsed_ms: duration_millis(started.elapsed()),
            });
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    let _ = kill_process_group(process_group, Signal::KILL);
    let status = child.wait()?;
    Ok(SupervisedPtyExit {
        status,
        termination,
        forced_kill: true,
        elapsed_ms: duration_millis(started.elapsed()),
    })
}

struct PtyCapture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_capacity: usize,
    tail_capacity: usize,
    total_bytes: u64,
}

impl PtyCapture {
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

    fn push(&mut self, bytes: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let head_count = self
            .head_capacity
            .saturating_sub(self.head.len())
            .min(bytes.len());
        self.head.extend_from_slice(&bytes[..head_count]);
        for byte in &bytes[head_count..] {
            if self.tail_capacity == 0 {
                break;
            }
            if self.tail.len() == self.tail_capacity {
                self.tail.pop_front();
            }
            self.tail.push_back(*byte);
        }
    }

    fn receipt(&self) -> BoundedStreamReceipt {
        let tail = self.tail.iter().copied().collect::<Vec<_>>();
        let retained = self.head.len().saturating_add(tail.len());
        BoundedStreamReceipt {
            head: self.head.clone(),
            tail,
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > u64::try_from(retained).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(target_os = "linux")]
fn read_pty(mut reader: File, capture: &Mutex<PtyCapture>) -> io::Result<()> {
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => capture
                .lock()
                .map_err(|_| io::Error::other("PTY capture mutex poisoned"))?
                .push(&buffer[..count]),
            Err(error) if error.raw_os_error() == Some(libc::EIO) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn validate_spec(spec: &BoundedPtySpec) -> Result<(), BoundedPtyError> {
    #[cfg(target_os = "linux")]
    let paths = [&spec.pty_launcher, &spec.program];
    #[cfg(windows)]
    let paths = [&spec.program];
    for path in paths {
        let metadata = std::fs::symlink_metadata(path)?;
        if !path.is_absolute()
            || path.canonicalize()? != *path
            || metadata.file_type().is_symlink()
            || !metadata.is_file()
        {
            return Err(BoundedPtyError::InvalidSpec);
        }
    }
    if !spec.current_directory.is_absolute()
        || spec.current_directory.canonicalize()? != spec.current_directory
        || !spec.current_directory.is_dir()
        || spec.arguments.len() > MAX_ARGUMENTS
        || spec
            .arguments
            .iter()
            .fold(0_usize, |total, value| total.saturating_add(value.len()))
            > MAX_ARGUMENT_BYTES
        || spec.timeout.is_zero()
        || spec.timeout
            > Duration::from_millis(local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS)
        || spec.terminate_grace.is_zero()
        || spec.terminate_grace > MAX_DURATION
        || spec.rows == 0
        || spec.columns == 0
        || spec.max_output_bytes == 0
        || spec.max_output_bytes > MAX_CAPTURE_BYTES
        || spec.max_input_bytes == 0
        || spec.max_input_bytes > MAX_INPUT_BYTES
    {
        return Err(BoundedPtyError::InvalidSpec);
    }
    Ok(())
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Error)]
pub enum BoundedPtyError {
    #[error("bounded PTY specification is invalid")]
    InvalidSpec,
    #[error("bounded PTY dimensions are invalid")]
    InvalidDimensions,
    #[error("bounded PTY input is empty or invalid")]
    InvalidInput,
    #[error("bounded PTY input budget is exhausted")]
    InputLimit,
    #[error("bounded PTY session is closed")]
    SessionClosed,
    #[error("bounded PTY output reader panicked")]
    ReaderPanicked,
    #[error("bounded PTY output capture was poisoned")]
    CapturePoisoned,
    #[error("bounded PTY process spawn failed: {0}")]
    Spawn(#[source] io::Error),
    #[error("bounded PTY supervisor thread could not start: {0}")]
    SupervisorSpawn(#[source] io::Error),
    #[error("bounded PTY supervisor process handoff disconnected")]
    SupervisorDisconnected,
    #[error("bounded PTY supervisor thread panicked")]
    SupervisorPanicked,
    #[error("bounded PTY I/O failed: {0}")]
    Io(#[from] io::Error),
}

#[cfg(windows)]
#[path = "pty_command_windows.rs"]
mod windows;
#[cfg(windows)]
use windows::{exit_signal, process_completed, process_try_wait, terminate_supervised_process};
#[cfg(target_os = "linux")]
fn process_try_wait(process: &mut SupervisedPtyProcess) -> io::Result<Option<ExitStatus>> {
    process.child.try_wait()
}
#[cfg(target_os = "linux")]
fn process_completed(_process: &mut SupervisedPtyProcess) -> io::Result<()> {
    Ok(())
}
#[cfg(target_os = "linux")]
fn terminate_supervised_process(
    process: &mut SupervisedPtyProcess,
    termination: BoundedPtyTermination,
) -> io::Result<SupervisedPtyExit> {
    terminate_pty_process(
        &mut process.child,
        process.process_group,
        process.started,
        process.terminate_grace,
        termination,
    )
}
#[cfg(target_os = "linux")]
fn exit_signal(status: ExitStatus) -> Option<i32> {
    status.signal()
}
