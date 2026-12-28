use crate::{LaunchSpec, UnixSseClient, UnixSseClientConfig, UnixSseError, UnixSseLimits};
use local_ai_core::Sha256Digest;
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, flock, fstat, open, openat, statat,
    unlinkat,
};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, geteuid, kill_process_group};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

const SOCKET_LOCK_NAME: &str = ".local-ai-llama-server.lock";
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;
const MAX_PROC_MAPS_BYTES: usize = 8 * 1024 * 1024;
const MAX_MAPPED_OBJECTS: usize = 512;
const MAX_MAPPED_REGULAR_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LlamaCppSupervisorLimits {
    pub startup_timeout: Duration,
    pub health_request_timeout: Duration,
    pub poll_interval: Duration,
    pub shutdown_grace: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl Default for LlamaCppSupervisorLimits {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_mins(15),
            health_request_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(25),
            shutdown_grace: Duration::from_secs(30),
            max_stdout_bytes: 1024 * 1024,
            max_stderr_bytes: 4 * 1024 * 1024,
        }
    }
}

impl LlamaCppSupervisorLimits {
    fn validate(self) -> Result<Self, LlamaCppSupervisorError> {
        for (name, value) in [
            ("startup_timeout", self.startup_timeout),
            ("health_request_timeout", self.health_request_timeout),
            ("poll_interval", self.poll_interval),
            ("shutdown_grace", self.shutdown_grace),
        ] {
            if value.is_zero() {
                return Err(LlamaCppSupervisorError::InvalidConfig(name));
            }
        }
        if self.health_request_timeout > self.startup_timeout {
            return Err(LlamaCppSupervisorError::InvalidConfig(
                "health_request_timeout must not exceed startup_timeout",
            ));
        }
        if self.max_stdout_bytes > 64 * 1024 * 1024 || self.max_stderr_bytes > 64 * 1024 * 1024 {
            return Err(LlamaCppSupervisorError::InvalidConfig(
                "runtime log tails must not exceed 67108864 bytes",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeLogSnapshot {
    pub bytes: Vec<u8>,
    pub total_bytes: u64,
    pub truncated: bool,
}

/// Kind of a file-backed object observed in the runtime's live memory map.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMappedObjectKind {
    RegularFile,
    CharacterDevice,
}

/// Hash-bound identity of one unique file-backed object actually mapped by the
/// supervised runtime. Mapping addresses are intentionally excluded because
/// ASLR does not affect executable identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeMappedObjectIdentity {
    pub path: PathBuf,
    pub kind: RuntimeMappedObjectKind,
    pub permissions: Vec<String>,
    pub filesystem_device_major: u32,
    pub filesystem_device_minor: u32,
    pub inode: u64,
    pub size_bytes: u64,
    pub special_device_major: Option<u32>,
    pub special_device_minor: Option<u32>,
    pub sha256: Option<Sha256Digest>,
}

/// Exact post-workload snapshot of every regular file and character device
/// still mapped by a supervised runtime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeMappedObjectsSnapshot {
    pub process_id: u32,
    pub objects: Vec<RuntimeMappedObjectIdentity>,
    pub manifest_sha256: Sha256Digest,
    pub regular_file_bytes_hashed: u64,
    pub hash_elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppLaunchChildShutdown {
    Graceful,
    Unsuccessful,
    Forced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppProcessGroupCleanup {
    SignalDelivered,
    SignalNotDelivered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LlamaCppSocketCleanup {
    Absent,
    Removed,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LlamaCppShutdownReceipt {
    pub process_id: u32,
    pub shutdown_grace_ms: u64,
    pub elapsed_ms: u64,
    pub term_signal_delivered: bool,
    pub launch_child_shutdown: LlamaCppLaunchChildShutdown,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    pub process_group_cleanup: LlamaCppProcessGroupCleanup,
    pub process_group_cleanup_error: Option<String>,
    pub wait_error: Option<String>,
    pub socket_cleanup: LlamaCppSocketCleanup,
    pub socket_cleanup_error: Option<String>,
}

impl LlamaCppShutdownReceipt {
    #[must_use]
    pub fn launch_child_graceful(&self) -> bool {
        self.launch_child_shutdown == LlamaCppLaunchChildShutdown::Graceful
    }

    #[must_use]
    pub fn forced_termination(&self) -> bool {
        self.launch_child_shutdown == LlamaCppLaunchChildShutdown::Forced
    }
}

#[derive(Debug, Error)]
pub enum LlamaCppSupervisorError {
    #[error("invalid llama.cpp supervisor configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid llama.cpp launch specification: {0}")]
    InvalidLaunch(String),
    #[error("private socket directory is unsafe: {0}")]
    UnsafeSocketDirectory(&'static str),
    #[error("private socket path is unsafe: {0}")]
    UnsafeSocketPath(&'static str),
    #[error("another supervisor owns the private socket directory")]
    SupervisorAlreadyActive,
    #[error("the configured inference socket has an active listener")]
    ActiveSocket,
    #[error("the configured inference socket is not an owned socket")]
    UnexpectedSocketObject,
    #[error("the configured inference socket changed during stale-path validation")]
    SocketChangedDuringValidation,
    #[error("socket operation {action} failed: {source}")]
    SocketOperation {
        action: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("failed to spawn llama.cpp runtime: {0}")]
    Spawn(#[source] io::Error),
    #[error("failed to start runtime log reader: {0}")]
    LogReader(#[source] io::Error),
    #[error("llama.cpp runtime startup timed out")]
    StartupTimeout,
    #[error("llama.cpp runtime exited before readiness: {0:?}")]
    ChildExited(Option<ExitStatus>),
    #[error("llama.cpp runtime failed before readiness: {0}")]
    StartupFailure(Box<LlamaCppStartupFailureEvidence>),
    #[error("llama.cpp health response was not a supported ready/loading state")]
    UnexpectedHealth,
    #[error("llama.cpp health transport failed: {0}")]
    Health(#[source] UnixSseError),
    #[error("failed to inspect llama.cpp runtime: {0}")]
    Process(#[source] io::Error),
    #[error("runtime memory-map evidence is invalid: {0}")]
    InvalidRuntimeMappings(&'static str),
    #[error("runtime mapped object is unsafe at {path}: {reason}")]
    UnsafeRuntimeMapping { path: PathBuf, reason: &'static str },
    #[error("runtime mapped object I/O failed at {path}: {source}")]
    RuntimeMappingIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("runtime mapped-object manifest serialization failed: {0}")]
    RuntimeMappingJson(#[source] serde_json::Error),
}

#[derive(Debug)]
pub struct LlamaCppStartupFailureEvidence {
    cause: Box<LlamaCppSupervisorError>,
    stdout: RuntimeLogSnapshot,
    stderr: RuntimeLogSnapshot,
    shutdown: LlamaCppShutdownReceipt,
}

impl std::fmt::Display for LlamaCppStartupFailureEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.cause.fmt(formatter)
    }
}

impl std::error::Error for LlamaCppStartupFailureEvidence {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

#[derive(Debug)]
struct SocketIdentity {
    device: u64,
    inode: u64,
    mode: u32,
    owner: u32,
    links: u64,
}

impl SocketIdentity {
    fn from_stat(stat: &Stat) -> Self {
        Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            mode: stat.st_mode,
            owner: stat.st_uid,
            links: stat.st_nlink,
        }
    }
}

impl PartialEq for SocketIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.device == other.device
            && self.inode == other.inode
            && self.mode == other.mode
            && self.owner == other.owner
            && self.links == other.links
    }
}

struct PrivateSocketLease {
    directory: OwnedFd,
    _lock: OwnedFd,
    socket_path: PathBuf,
    socket_name: OsString,
    startup_stale_socket_removed: bool,
}

impl Drop for PrivateSocketLease {
    fn drop(&mut self) {
        // flock belongs to the open file description. A concurrent fork can
        // briefly inherit this CLOEXEC fd; closing only our copy can leave the
        // stopped owner's lock held until that unrelated child execs. Release
        // our logical lease explicitly, without unlinking the lock or touching
        // another supervisor's independently opened descriptor.
        let _ = flock(&self._lock, FlockOperation::Unlock);
    }
}

impl PrivateSocketLease {
    fn acquire(socket_path: &Path) -> Result<Self, LlamaCppSupervisorError> {
        validate_socket_path(socket_path)?;
        let parent = socket_path
            .parent()
            .ok_or(LlamaCppSupervisorError::UnsafeSocketPath(
                "socket path must have a parent",
            ))?;
        let canonical = std::fs::canonicalize(parent)
            .map_err(|source| socket_io("canonicalize private directory", source))?;
        if canonical != parent {
            return Err(LlamaCppSupervisorError::UnsafeSocketDirectory(
                "directory path must already be canonical",
            ));
        }
        let metadata = std::fs::symlink_metadata(parent)
            .map_err(|source| socket_io("inspect private directory", source))?;
        if !metadata.file_type().is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o777 != 0o700
        {
            return Err(LlamaCppSupervisorError::UnsafeSocketDirectory(
                "directory must be a non-symlink owned directory with mode 0700",
            ));
        }
        let directory = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| socket_errno("open private directory", source))?;
        let opened = fstat(&directory)
            .map_err(|source| socket_errno("inspect opened private directory", source))?;
        if opened.st_dev != metadata.dev()
            || opened.st_ino != metadata.ino()
            || FileType::from_raw_mode(opened.st_mode) != FileType::Directory
            || opened.st_uid != geteuid().as_raw()
            || opened.st_mode & 0o777 != 0o700
        {
            return Err(LlamaCppSupervisorError::UnsafeSocketDirectory(
                "opened directory identity or permissions changed",
            ));
        }

        let lock = openat(
            &directory,
            SOCKET_LOCK_NAME,
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|source| socket_errno("open supervisor lock", source))?;
        let lock_stat =
            fstat(&lock).map_err(|source| socket_errno("inspect supervisor lock", source))?;
        if FileType::from_raw_mode(lock_stat.st_mode) != FileType::RegularFile
            || lock_stat.st_uid != geteuid().as_raw()
            || lock_stat.st_nlink != 1
            || lock_stat.st_mode & 0o777 != 0o600
        {
            return Err(LlamaCppSupervisorError::UnsafeSocketDirectory(
                "lock must be a singly linked owned regular file with mode 0600",
            ));
        }
        match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => {
                return Err(LlamaCppSupervisorError::SupervisorAlreadyActive);
            }
            Err(source) => return Err(socket_errno("lock private directory", source)),
        }

        let socket_name = socket_path
            .file_name()
            .ok_or(LlamaCppSupervisorError::UnsafeSocketPath(
                "socket path must have a file name",
            ))?
            .to_os_string();
        let mut lease = Self {
            directory,
            _lock: lock,
            socket_path: socket_path.to_owned(),
            socket_name,
            startup_stale_socket_removed: false,
        };
        lease.startup_stale_socket_removed = lease.remove_stale_socket()?;
        Ok(lease)
    }

    fn remove_stale_socket(&self) -> Result<bool, LlamaCppSupervisorError> {
        let initial = match statat(
            &self.directory,
            &self.socket_name,
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(false),
            Err(source) => return Err(socket_errno("inspect socket path", source)),
        };
        let identity = SocketIdentity::from_stat(&initial);
        if FileType::from_raw_mode(initial.st_mode) != FileType::Socket
            || initial.st_uid != geteuid().as_raw()
            || initial.st_nlink != 1
        {
            return Err(LlamaCppSupervisorError::UnexpectedSocketObject);
        }
        match std::os::unix::net::UnixStream::connect(&self.socket_path) {
            Ok(_) => return Err(LlamaCppSupervisorError::ActiveSocket),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return match statat(
                    &self.directory,
                    &self.socket_name,
                    AtFlags::SYMLINK_NOFOLLOW,
                ) {
                    Err(Errno::NOENT) => Ok(false),
                    Ok(_) => Err(LlamaCppSupervisorError::SocketChangedDuringValidation),
                    Err(source) => Err(socket_errno("reinspect missing socket", source)),
                };
            }
            Err(source) => return Err(socket_io("probe socket listener", source)),
        }
        let current = statat(
            &self.directory,
            &self.socket_name,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|source| socket_errno("reinspect stale socket", source))?;
        if SocketIdentity::from_stat(&current) != identity {
            return Err(LlamaCppSupervisorError::SocketChangedDuringValidation);
        }
        unlinkat(&self.directory, &self.socket_name, AtFlags::empty())
            .map_err(|source| socket_errno("unlink exact stale socket", source))?;
        match statat(
            &self.directory,
            &self.socket_name,
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(Errno::NOENT) => Ok(true),
            Ok(_) => Err(LlamaCppSupervisorError::SocketChangedDuringValidation),
            Err(source) => Err(socket_errno("verify stale socket removal", source)),
        }
    }
}

fn validate_socket_path(path: &Path) -> Result<(), LlamaCppSupervisorError> {
    if !path.is_absolute() {
        return Err(LlamaCppSupervisorError::UnsafeSocketPath(
            "socket path must be absolute",
        ));
    }
    if path.as_os_str().as_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(LlamaCppSupervisorError::UnsafeSocketPath(
            "socket path exceeds the qualified pathname limit",
        ));
    }
    let name = path
        .file_name()
        .ok_or(LlamaCppSupervisorError::UnsafeSocketPath(
            "socket path must have a file name",
        ))?;
    if !name.as_bytes().ends_with(b".sock")
        || name.as_bytes().contains(&0)
        || matches!(name.as_bytes(), b"." | b"..")
    {
        return Err(LlamaCppSupervisorError::UnsafeSocketPath(
            "socket file name must be a non-special .sock name without NUL",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct LogTail {
    bytes: VecDeque<u8>,
    capacity: usize,
    total_bytes: u64,
}

impl LogTail {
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

    fn snapshot(&self) -> RuntimeLogSnapshot {
        RuntimeLogSnapshot {
            bytes: self.bytes.iter().copied().collect(),
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > self.bytes.len() as u64,
        }
    }
}

fn spawn_log_reader<R: Read + Send + 'static>(
    name: &str,
    pipe: R,
    tail: Arc<Mutex<LogTail>>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name.to_owned()).spawn(move || {
        let mut input = BufReader::new(pipe);
        let mut buffer = [0_u8; 8192];
        loop {
            match input.read(&mut buffer) {
                Ok(0) | Err(_) => return,
                Ok(count) => match tail.lock() {
                    Ok(mut value) => value.push(&buffer[..count]),
                    Err(poisoned) => poisoned.into_inner().push(&buffer[..count]),
                },
            }
        }
    })
}

pub struct LlamaCppSupervisor {
    child: Child,
    process_group: Pid,
    socket: Option<PrivateSocketLease>,
    health_client: UnixSseClient,
    ready_model: Option<String>,
    ready_model_context: Option<u32>,
    limits: LlamaCppSupervisorLimits,
    stdout: Arc<Mutex<LogTail>>,
    stderr: Arc<Mutex<LogTail>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    shutdown_receipt: Option<LlamaCppShutdownReceipt>,
}

impl LlamaCppSupervisor {
    /// Start one owned runtime process and wait for exact `/health` readiness.
    ///
    /// The socket parent must already be a canonical, owner-controlled `0700`
    /// directory. A nonblocking lock prevents two cooperating supervisors from
    /// sharing it. An exact stale socket may be removed only after type,
    /// ownership, link count, listener, and identity checks.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths, a conflicting supervisor/listener,
    /// invalid launch/limits, process failure, or a readiness timeout.
    pub fn spawn(
        spec: &LaunchSpec,
        socket_path: &Path,
        limits: LlamaCppSupervisorLimits,
    ) -> Result<Self, LlamaCppSupervisorError> {
        Self::spawn_with_model_readiness(spec, socket_path, limits, None)
    }

    /// vLLM serves an empty health body. Its ready model catalog is JSON and
    /// binds startup to the selected alias without changing llama.cpp readiness.
    pub(crate) fn spawn_with_model_readiness(
        spec: &LaunchSpec,
        socket_path: &Path,
        limits: LlamaCppSupervisorLimits,
        ready_model: Option<&str>,
    ) -> Result<Self, LlamaCppSupervisorError> {
        spec.validate()
            .map_err(|error| LlamaCppSupervisorError::InvalidLaunch(error.to_string()))?;
        let limits = limits.validate()?;
        let socket = PrivateSocketLease::acquire(socket_path)?;
        let health_client = UnixSseClient::new(UnixSseClientConfig {
            socket_path: socket_path.to_owned(),
            request_timeout: limits.health_request_timeout,
            poll_interval: limits.poll_interval,
            limits: health_limits(),
        })
        .map_err(LlamaCppSupervisorError::Health)?;

        let mut command = Command::new(&spec.program);
        command
            .args(&spec.arguments)
            .stdin(Stdio::null())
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
        let mut child = command.spawn().map_err(LlamaCppSupervisorError::Spawn)?;
        let process_group = Pid::from_child(&child);
        let Some(stdout_pipe) = child.stdout.take() else {
            kill_group_and_reap(&mut child, process_group);
            return Err(LlamaCppSupervisorError::InvalidLaunch(
                "runtime stdout was not piped".to_owned(),
            ));
        };
        let Some(stderr_pipe) = child.stderr.take() else {
            kill_group_and_reap(&mut child, process_group);
            return Err(LlamaCppSupervisorError::InvalidLaunch(
                "runtime stderr was not piped".to_owned(),
            ));
        };
        let stdout = Arc::new(Mutex::new(LogTail::new(limits.max_stdout_bytes)));
        let stderr = Arc::new(Mutex::new(LogTail::new(limits.max_stderr_bytes)));
        let stdout_thread =
            match spawn_log_reader("llama-server-stdout", stdout_pipe, Arc::clone(&stdout)) {
                Ok(handle) => handle,
                Err(error) => {
                    kill_group_and_reap(&mut child, process_group);
                    return Err(LlamaCppSupervisorError::LogReader(error));
                }
            };
        let stderr_thread =
            match spawn_log_reader("llama-server-stderr", stderr_pipe, Arc::clone(&stderr)) {
                Ok(handle) => handle,
                Err(error) => {
                    kill_group_and_reap(&mut child, process_group);
                    let _ = stdout_thread.join();
                    return Err(LlamaCppSupervisorError::LogReader(error));
                }
            };
        let mut supervisor = Self {
            child,
            process_group,
            socket: Some(socket),
            health_client,
            ready_model: ready_model.map(str::to_owned),
            ready_model_context: None,
            limits,
            stdout,
            stderr,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            shutdown_receipt: None,
        };
        if let Err(error) = supervisor.wait_until_ready() {
            let shutdown = supervisor.stop_with_receipt();
            return Err(LlamaCppSupervisorError::StartupFailure(Box::new(
                LlamaCppStartupFailureEvidence {
                    cause: Box::new(error),
                    stdout: supervisor.stdout_snapshot(),
                    stderr: supervisor.stderr_snapshot(),
                    shutdown,
                },
            )));
        }
        Ok(supervisor)
    }

    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    #[must_use]
    pub fn startup_stale_socket_removed(&self) -> bool {
        self.socket
            .as_ref()
            .is_some_and(|socket| socket.startup_stale_socket_removed)
    }

    #[must_use]
    pub fn stdout_snapshot(&self) -> RuntimeLogSnapshot {
        snapshot(&self.stdout)
    }

    #[must_use]
    pub fn stderr_snapshot(&self) -> RuntimeLogSnapshot {
        snapshot(&self.stderr)
    }

    /// Hash every unique regular file and identify every character device in
    /// the live runtime's `/proc/<pid>/maps` view.
    ///
    /// The snapshot is intended for post-workload evidence, before shutdown,
    /// so it includes dependencies loaded lazily during inference. Pseudo and
    /// anonymous mappings are excluded. Deleted, missing, changed, oversized,
    /// or unsupported mapped objects fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error when the process map cannot be read within its bound,
    /// a pathname or mapped identity is unsafe, a file changes while hashing,
    /// or the evidence manifest cannot be serialized.
    pub fn mapped_objects_snapshot(
        &self,
    ) -> Result<RuntimeMappedObjectsSnapshot, LlamaCppSupervisorError> {
        snapshot_mapped_objects(self.child.id())
    }

    /// Check the owned launch child without changing runtime state.
    ///
    /// # Errors
    ///
    /// Returns an error if the operating system cannot query the child.
    pub fn is_running(&mut self) -> Result<bool, LlamaCppSupervisorError> {
        Ok(self
            .child
            .try_wait()
            .map_err(LlamaCppSupervisorError::Process)?
            .is_none())
    }

    /// Wait for the exact ready health response. This is also the bounded
    /// recovery probe after cancellation; it never replays inference.
    ///
    /// # Errors
    ///
    /// Returns an error for timeout, child exit, malformed health state, or an
    /// unrecoverable transport failure.
    pub fn wait_until_ready(&mut self) -> Result<(), LlamaCppSupervisorError> {
        let deadline = Instant::now()
            .checked_add(self.limits.startup_timeout)
            .ok_or(LlamaCppSupervisorError::InvalidConfig(
                "startup timeout overflows",
            ))?;
        loop {
            if let Some(status) = self
                .child
                .try_wait()
                .map_err(LlamaCppSupervisorError::Process)?
            {
                return Err(LlamaCppSupervisorError::ChildExited(Some(status)));
            }
            if Instant::now() >= deadline {
                return Err(LlamaCppSupervisorError::StartupTimeout);
            }
            let route = if self.ready_model.is_some() { "/v1/models" } else { "/health" };
            match self.health_client.get_json(route, &mut || false) {
                Ok(response) if response.status_code == 200 && self.ready_model.as_ref().is_some_and(|alias|
                    response.body["object"] == "list" &&
                    response.body["data"].as_array().is_some_and(|models|
                        models.iter().any(|m| m["id"].as_str() == Some(alias.as_str())))) =>
                {
                    self.ready_model_context = response.body["data"].as_array()
                        .and_then(|models| models.iter().find(|m| m["id"].as_str() == self.ready_model.as_deref()))
                        .and_then(|model| model["max_model_len"].as_u64())
                        .and_then(|length| u32::try_from(length).ok());
                    return Ok(());
                }
                Ok(response)
                    if self.ready_model.is_none() && response.status_code == 200
                        && response
                            .body
                            .get("status")
                            .and_then(serde_json::Value::as_str)
                            == Some("ok") =>
                {
                    return Ok(());
                }
                Ok(response) if response.status_code == 503 => {}
                Ok(_) => return Err(LlamaCppSupervisorError::UnexpectedHealth),
                Err(error) if retryable_startup_health_error(&error) => {}
                Err(error) => return Err(LlamaCppSupervisorError::Health(error)),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(LlamaCppSupervisorError::StartupTimeout);
            }
            thread::sleep(self.limits.poll_interval.min(remaining));
        }
    }

    pub(crate) const fn ready_model_context(&self) -> Option<u32> {
        self.ready_model_context
    }

    /// Stop the process group, reap the launch child, clean the exact stale
    /// socket, and retain an idempotent lifecycle receipt.
    #[must_use]
    pub fn stop_with_receipt(&mut self) -> LlamaCppShutdownReceipt {
        if let Some(receipt) = &self.shutdown_receipt {
            return receipt.clone();
        }
        let process_id = self.child.id();
        let started = Instant::now();
        let term = kill_process_group(self.process_group, Signal::TERM);
        let term_signal_delivered = term.is_ok();
        let deadline = Instant::now() + self.limits.shutdown_grace;
        let mut status = None;
        let mut exited_before_force = false;
        let mut forced = false;
        let mut wait_error = None;
        loop {
            match self.child.try_wait() {
                Ok(Some(value)) => {
                    status = Some(value);
                    exited_before_force = true;
                    break;
                }
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    forced = true;
                    break;
                }
                Err(error) => {
                    forced = true;
                    wait_error = Some(error.to_string());
                    break;
                }
            }
        }
        let group_cleanup = kill_process_group(self.process_group, Signal::KILL);
        let process_group_cleanup = if group_cleanup.is_ok() {
            LlamaCppProcessGroupCleanup::SignalDelivered
        } else {
            LlamaCppProcessGroupCleanup::SignalNotDelivered
        };
        let process_group_cleanup_error = group_cleanup.err().map(|error| error.to_string());
        if forced {
            if process_group_cleanup == LlamaCppProcessGroupCleanup::SignalNotDelivered {
                let _ = self.child.kill();
            }
            match self.child.wait() {
                Ok(value) => status = Some(value),
                Err(error) if wait_error.is_none() => wait_error = Some(error.to_string()),
                Err(_) => {}
            }
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        let (socket_cleanup, socket_cleanup_error) = match self.socket.as_ref() {
            Some(socket) => match socket.remove_stale_socket() {
                Ok(true) => (LlamaCppSocketCleanup::Removed, None),
                Ok(false) => (LlamaCppSocketCleanup::Absent, None),
                Err(error) => (LlamaCppSocketCleanup::Failed, Some(error.to_string())),
            },
            None => (LlamaCppSocketCleanup::Absent, None),
        };
        self.socket.take();
        let exit_code = status.as_ref().and_then(ExitStatus::code);
        let exit_signal = status.as_ref().and_then(ExitStatusExt::signal);
        let launch_child_shutdown = if forced {
            LlamaCppLaunchChildShutdown::Forced
        } else if exited_before_force
            && exit_code == Some(0)
            && exit_signal.is_none()
            && wait_error.is_none()
        {
            LlamaCppLaunchChildShutdown::Graceful
        } else {
            LlamaCppLaunchChildShutdown::Unsuccessful
        };
        let receipt = LlamaCppShutdownReceipt {
            process_id,
            shutdown_grace_ms: duration_millis(self.limits.shutdown_grace),
            elapsed_ms: duration_millis(started.elapsed()),
            term_signal_delivered,
            launch_child_shutdown,
            exit_code,
            exit_signal,
            process_group_cleanup,
            process_group_cleanup_error,
            wait_error,
            socket_cleanup,
            socket_cleanup_error,
        };
        self.shutdown_receipt = Some(receipt.clone());
        receipt
    }
}

fn retryable_startup_health_error(error: &UnixSseError) -> bool {
    match error {
        UnixSseError::Connect(source) => matches!(
            source.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        ),
        UnixSseError::Read(source) | UnixSseError::Write(source) => matches!(
            source.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
        ),
        UnixSseError::Timeout | UnixSseError::UnexpectedEof(_) => true,
        _ => false,
    }
}

impl LlamaCppSupervisorError {
    /// Return bounded runtime evidence when a spawned child failed before
    /// readiness. The display form deliberately excludes raw log bytes.
    #[must_use]
    pub fn startup_failure_evidence(
        &self,
    ) -> Option<(
        &LlamaCppSupervisorError,
        &RuntimeLogSnapshot,
        &RuntimeLogSnapshot,
        &LlamaCppShutdownReceipt,
    )> {
        match self {
            Self::StartupFailure(evidence) => Some((
                &evidence.cause,
                &evidence.stdout,
                &evidence.stderr,
                &evidence.shutdown,
            )),
            _ => None,
        }
    }
}

impl Drop for LlamaCppSupervisor {
    fn drop(&mut self) {
        let _ = self.stop_with_receipt();
    }
}

fn health_limits() -> UnixSseLimits {
    UnixSseLimits {
        max_request_bytes: 1024,
        max_response_header_bytes: 16 * 1024,
        max_chunk_line_bytes: 256,
        max_chunk_bytes: 8 * 1024,
        max_event_bytes: 8 * 1024,
        max_events: 1,
        max_body_bytes: 8 * 1024,
    }
}

#[derive(Debug)]
struct ParsedMappedObject {
    filesystem_device_major: u32,
    filesystem_device_minor: u32,
    inode: u64,
    permissions: BTreeSet<String>,
}

fn snapshot_mapped_objects(
    process_id: u32,
) -> Result<RuntimeMappedObjectsSnapshot, LlamaCppSupervisorError> {
    let started = Instant::now();
    let maps = read_process_maps(process_id)?;
    let parsed = parse_mapped_objects(&maps)?;
    let mut objects = Vec::with_capacity(parsed.len());
    let mut regular_file_bytes_hashed = 0_u64;
    for (path, mapping) in parsed {
        objects.push(identify_mapped_object(
            path,
            mapping,
            &mut regular_file_bytes_hashed,
        )?);
    }
    if objects.is_empty() {
        return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
            "runtime has no file-backed mappings",
        ));
    }
    let manifest =
        serde_json::to_vec(&objects).map_err(LlamaCppSupervisorError::RuntimeMappingJson)?;
    Ok(RuntimeMappedObjectsSnapshot {
        process_id,
        manifest_sha256: Sha256Digest::hash(&manifest),
        objects,
        regular_file_bytes_hashed,
        hash_elapsed_ms: duration_millis(started.elapsed()),
    })
}

fn read_process_maps(process_id: u32) -> Result<String, LlamaCppSupervisorError> {
    let maps_path = PathBuf::from(format!("/proc/{process_id}/maps"));
    let mut maps_file =
        File::open(&maps_path).map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: maps_path.clone(),
            source,
        })?;
    let mut maps_bytes = Vec::new();
    maps_file
        .by_ref()
        .take(MAX_PROC_MAPS_BYTES as u64 + 1)
        .read_to_end(&mut maps_bytes)
        .map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: maps_path.clone(),
            source,
        })?;
    if maps_bytes.len() > MAX_PROC_MAPS_BYTES {
        return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
            "proc maps exceeds 8 MiB",
        ));
    }
    String::from_utf8(maps_bytes).map_err(|_| {
        LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps is not valid UTF-8")
    })
}

fn identify_mapped_object(
    path: PathBuf,
    mapping: ParsedMappedObject,
    regular_file_bytes_hashed: &mut u64,
) -> Result<RuntimeMappedObjectIdentity, LlamaCppSupervisorError> {
    let canonical =
        fs::canonicalize(&path).map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: path.clone(),
            source,
        })?;
    if canonical != path {
        return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
            path,
            reason: "mapped pathname is not canonical",
        });
    }
    let before =
        fs::metadata(&canonical).map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: canonical.clone(),
            source,
        })?;
    if rustix::fs::major(before.dev()) != mapping.filesystem_device_major
        || rustix::fs::minor(before.dev()) != mapping.filesystem_device_minor
        || before.ino() != mapping.inode
    {
        return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
            path: canonical,
            reason: "pathname identity differs from the live memory mapping",
        });
    }
    let file_type = before.file_type();
    let (kind, sha256, special_device_major, special_device_minor) = if file_type.is_file() {
        *regular_file_bytes_hashed = regular_file_bytes_hashed.checked_add(before.len()).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings(
                "mapped regular-file byte count overflowed",
            ),
        )?;
        if *regular_file_bytes_hashed > MAX_MAPPED_REGULAR_BYTES {
            return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "mapped regular files exceed 1 TiB",
            ));
        }
        (
            RuntimeMappedObjectKind::RegularFile,
            Some(hash_stable_mapped_file(&canonical, &before)?),
            None,
            None,
        )
    } else if file_type.is_char_device() {
        (
            RuntimeMappedObjectKind::CharacterDevice,
            None,
            Some(rustix::fs::major(before.rdev())),
            Some(rustix::fs::minor(before.rdev())),
        )
    } else {
        return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
            path: canonical,
            reason: "mapped object is neither a regular file nor a character device",
        });
    };
    Ok(RuntimeMappedObjectIdentity {
        path: canonical,
        kind,
        permissions: mapping.permissions.into_iter().collect(),
        filesystem_device_major: mapping.filesystem_device_major,
        filesystem_device_minor: mapping.filesystem_device_minor,
        inode: mapping.inode,
        size_bytes: before.len(),
        special_device_major,
        special_device_minor,
        sha256,
    })
}

fn parse_mapped_objects(
    maps: &str,
) -> Result<BTreeMap<PathBuf, ParsedMappedObject>, LlamaCppSupervisorError> {
    let mut objects = BTreeMap::<PathBuf, ParsedMappedObject>::new();
    for line in maps.lines() {
        let mut cursor = 0_usize;
        let address = next_maps_token(line, &mut cursor).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line lacks an address"),
        )?;
        let permissions = next_maps_token(line, &mut cursor).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line lacks permissions"),
        )?;
        let offset = next_maps_token(line, &mut cursor).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line lacks an offset"),
        )?;
        let device = next_maps_token(line, &mut cursor).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line lacks a device"),
        )?;
        let inode = next_maps_token(line, &mut cursor).ok_or(
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line lacks an inode"),
        )?;
        if !valid_mapping_address(address)
            || !valid_mapping_permissions(permissions)
            || u64::from_str_radix(offset, 16).is_err()
        {
            return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "proc maps line has malformed fixed fields",
            ));
        }
        let (device_major, device_minor) = parse_mapping_device(device)?;
        let inode = inode.parse::<u64>().map_err(|_| {
            LlamaCppSupervisorError::InvalidRuntimeMappings("proc maps line has a malformed inode")
        })?;
        while line
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        let pathname = &line[cursor..];
        if pathname.is_empty() || pathname.starts_with('[') {
            continue;
        }
        if !pathname.starts_with('/') {
            return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "file-backed mapping pathname is not absolute",
            ));
        }
        // These non-executable shared mappings use the kernel shmem mount
        // and have no filesystem payload. WSL GPU doorbell mappings can
        // carry a nonzero offset under the kernel's dev/zero name.
        let kernel_shmem_name = pathname == "/dev/zero (deleted)"
            || (pathname == "/memfd:rocr4wsl_gtt (deleted)"
                && u64::from_str_radix(offset, 16) == Ok(0));
        if kernel_shmem_name
            && device_major == 0
            && device_minor == 1
            && inode != 0
            && permissions == "rw-s"
        {
            continue;
        }
        if pathname.ends_with(" (deleted)") {
            return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
                path: PathBuf::from(pathname.trim_end_matches(" (deleted)")),
                reason: "mapped object was deleted",
            });
        }
        if inode == 0 {
            return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "file-backed mapping has inode zero",
            ));
        }
        let path = PathBuf::from(pathname);
        match objects.entry(path) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(ParsedMappedObject {
                    filesystem_device_major: device_major,
                    filesystem_device_minor: device_minor,
                    inode,
                    permissions: BTreeSet::from([permissions.to_owned()]),
                });
                if objects.len() > MAX_MAPPED_OBJECTS {
                    return Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                        "runtime maps more than 512 unique file-backed objects",
                    ));
                }
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if existing.filesystem_device_major != device_major
                    || existing.filesystem_device_minor != device_minor
                    || existing.inode != inode
                {
                    return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
                        path: entry.key().clone(),
                        reason: "one pathname identifies multiple mapped files",
                    });
                }
                existing.permissions.insert(permissions.to_owned());
            }
        }
    }
    Ok(objects)
}

fn next_maps_token<'a>(line: &'a str, cursor: &mut usize) -> Option<&'a str> {
    let bytes = line.as_bytes();
    while bytes.get(*cursor).is_some_and(u8::is_ascii_whitespace) {
        *cursor += 1;
    }
    let start = *cursor;
    while bytes
        .get(*cursor)
        .is_some_and(|byte| !byte.is_ascii_whitespace())
    {
        *cursor += 1;
    }
    (start < *cursor).then_some(&line[start..*cursor])
}

fn valid_mapping_address(value: &str) -> bool {
    value.split_once('-').is_some_and(|(start, end)| {
        u64::from_str_radix(start, 16)
            .ok()
            .zip(u64::from_str_radix(end, 16).ok())
            .is_some_and(|(start, end)| start < end)
    })
}

fn valid_mapping_permissions(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 4
        && matches!(bytes[0], b'r' | b'-')
        && matches!(bytes[1], b'w' | b'-')
        && matches!(bytes[2], b'x' | b'-')
        && matches!(bytes[3], b'p' | b's')
}

fn parse_mapping_device(value: &str) -> Result<(u32, u32), LlamaCppSupervisorError> {
    let (major, minor) =
        value
            .split_once(':')
            .ok_or(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "proc maps line has a malformed device",
            ))?;
    let major = u32::from_str_radix(major, 16).map_err(|_| {
        LlamaCppSupervisorError::InvalidRuntimeMappings(
            "proc maps line has a malformed device major",
        )
    })?;
    let minor = u32::from_str_radix(minor, 16).map_err(|_| {
        LlamaCppSupervisorError::InvalidRuntimeMappings(
            "proc maps line has a malformed device minor",
        )
    })?;
    Ok((major, minor))
}

fn hash_stable_mapped_file(
    path: &Path,
    expected: &fs::Metadata,
) -> Result<Sha256Digest, LlamaCppSupervisorError> {
    let mut file =
        File::open(path).map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: path.to_owned(),
            source,
        })?;
    let opened = file
        .metadata()
        .map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: path.to_owned(),
            source,
        })?;
    if !same_regular_file_state(expected, &opened) {
        return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
            path: path.to_owned(),
            reason: "mapped file changed while opening for hashing",
        });
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read =
            file.read(&mut buffer)
                .map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
                    path: path.to_owned(),
                    source,
                })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let after = file
        .metadata()
        .map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: path.to_owned(),
            source,
        })?;
    let path_after =
        fs::metadata(path).map_err(|source| LlamaCppSupervisorError::RuntimeMappingIo {
            path: path.to_owned(),
            source,
        })?;
    if !same_regular_file_state(expected, &after) || !same_regular_file_state(expected, &path_after)
    {
        return Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
            path: path.to_owned(),
            reason: "mapped file changed while hashing",
        });
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn same_regular_file_state(first: &fs::Metadata, second: &fs::Metadata) -> bool {
    first.file_type().is_file()
        && second.file_type().is_file()
        && first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.len() == second.len()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
        && first.ctime() == second.ctime()
        && first.ctime_nsec() == second.ctime_nsec()
}

fn snapshot(tail: &Arc<Mutex<LogTail>>) -> RuntimeLogSnapshot {
    match tail.lock() {
        Ok(value) => value.snapshot(),
        Err(poisoned) => poisoned.into_inner().snapshot(),
    }
}

fn socket_io(action: &'static str, source: io::Error) -> LlamaCppSupervisorError {
    LlamaCppSupervisorError::SocketOperation { action, source }
}

fn socket_errno(action: &'static str, source: Errno) -> LlamaCppSupervisorError {
    socket_io(action, io::Error::from_raw_os_error(source.raw_os_error()))
}

fn kill_group_and_reap(child: &mut Child, process_group: Pid) {
    let _ = kill_process_group(process_group, Signal::KILL);
    let _ = child.kill();
    let _ = child.wait();
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod mapped_object_tests {
    use super::*;
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn releasing_socket_lease_unlocks_inherited_descriptor_without_unlocking_successor() {
        let root=tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let path=root.path().join("inference.sock");
        let first=PrivateSocketLease::acquire(&path).unwrap();
        // dup has the same flock ownership semantics as a transient fork
        // before close-on-exec; make that restart race deterministic.
        let inherited=rustix::io::dup(&first._lock).unwrap();
        assert!(matches!(PrivateSocketLease::acquire(&path),Err(LlamaCppSupervisorError::SupervisorAlreadyActive)));
        drop(first);
        let successor=PrivateSocketLease::acquire(&path).expect("logical owner released its lease even while a duplicate remains open");
        drop(inherited);
        assert!(matches!(PrivateSocketLease::acquire(&path),Err(LlamaCppSupervisorError::SupervisorAlreadyActive)));
        drop(successor);
        assert!(PrivateSocketLease::acquire(&path).is_ok());
    }

    #[test]
    fn tunneled_startup_retries_only_transient_transport_failures() {
        for error in [
            UnixSseError::Read(io::Error::from(io::ErrorKind::ConnectionReset)),
            UnixSseError::Write(io::Error::from(io::ErrorKind::BrokenPipe)),
            UnixSseError::Connect(io::Error::from(io::ErrorKind::ConnectionRefused)),
            UnixSseError::UnexpectedEof("status line"),
            UnixSseError::Timeout,
        ] {
            assert!(retryable_startup_health_error(&error), "{error}");
        }
        for error in [
            UnixSseError::Read(io::Error::from(io::ErrorKind::InvalidData)),
            UnixSseError::Connect(io::Error::from(io::ErrorKind::PermissionDenied)),
            UnixSseError::InvalidHeaders,
        ] {
            assert!(!retryable_startup_health_error(&error), "{error}");
        }
    }

    #[test]
    fn parser_aggregates_permissions_and_orders_exact_paths() {
        let maps = concat!(
            "00400000-00401000 r--p 00000000 08:01 11 /tmp/z-runtime\n",
            "00401000-00402000 r-xp 00001000 08:01 11 /tmp/z-runtime\n",
            "00500000-00501000 rw-p 00000000 08:01 12 /tmp/a-model\n",
            "00600000-00601000 rw-p 00000000 00:00 0 [heap]\n",
            "00700000-00701000 rw-p 00000000 00:00 0\n",
        );
        let parsed = parse_mapped_objects(maps).expect("valid mapping fixture");
        assert_eq!(
            parsed.keys().collect::<Vec<_>>(),
            vec![
                &PathBuf::from("/tmp/a-model"),
                &PathBuf::from("/tmp/z-runtime")
            ]
        );
        assert_eq!(
            parsed[Path::new("/tmp/z-runtime")]
                .permissions
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["r--p", "r-xp"]
        );
    }

    #[test]
    fn parser_accepts_shared_anonymous_zero_mappings_without_hiding_deleted_files() {
        let maps = concat!(
            "00400000-00401000 r-xp 00000000 08:01 11 /tmp/runtime\n",
            "77285e000000-772860a03000 rw-s 00000000 00:01 1083 /dev/zero (deleted)\n",
            "772865200000-7728afe69000 rw-s 00000000 00:01 7242 /dev/zero (deleted)\n",
            "7a9e69247000-7a9e69248000 rw-s a03e37000 00:01 22532 /dev/zero (deleted)\n",
            "7728b0000000-7728b0800000 rw-s 00000000 00:01 7277 /memfd:rocr4wsl_gtt (deleted)\n",
        );
        let parsed = parse_mapped_objects(maps).expect("kernel anonymous shared mappings");
        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains_key(Path::new("/tmp/runtime")));

        for (permissions, offset, device, inode, path) in [
            ("rw-s", "00000000", "08:01", "11", "/dev/zero (deleted)"),
            ("r-xs", "00000000", "00:01", "11", "/dev/zero (deleted)"),
            ("rw-p", "00000000", "00:01", "11", "/dev/zero (deleted)"),
            ("r-xs", "a03e37000", "00:01", "11", "/dev/zero (deleted)"),
            ("rw-s", "00000000", "00:01", "0", "/dev/zero (deleted)"),
            ("rw-s", "00000000", "00:01", "11", "/tmp/runtime (deleted)"),
            ("rw-s", "00000000", "08:01", "11", "/memfd:rocr4wsl_gtt (deleted)"),
            ("r-xs", "00000000", "00:01", "11", "/memfd:rocr4wsl_gtt (deleted)"),
            ("rw-p", "00000000", "00:01", "11", "/memfd:rocr4wsl_gtt (deleted)"),
            ("rw-s", "00001000", "00:01", "11", "/memfd:rocr4wsl_gtt (deleted)"),
            ("rw-s", "00000000", "00:01", "0", "/memfd:rocr4wsl_gtt (deleted)"),
            ("rw-s", "00000000", "00:01", "11", "/memfd:unknown (deleted)"),
        ] {
            let line =
                format!("00400000-00401000 {permissions} {offset} {device} {inode} {path}\n");
            assert!(
                matches!(
                    parse_mapped_objects(&line),
                    Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
                        reason: "mapped object was deleted",
                        ..
                    })
                ),
                "accepted a non-anonymous deleted mapping: {line:?}",
            );
        }
    }

    #[test]
    fn parser_rejects_deleted_ambiguous_and_malformed_mappings() {
        let deleted = "00400000-00401000 r--p 00000000 08:01 11 /tmp/runtime (deleted)\n";
        assert!(matches!(
            parse_mapped_objects(deleted),
            Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
                reason: "mapped object was deleted",
                ..
            })
        ));

        let ambiguous = concat!(
            "00400000-00401000 r--p 00000000 08:01 11 /tmp/runtime\n",
            "00401000-00402000 r-xp 00001000 08:01 12 /tmp/runtime\n",
        );
        assert!(matches!(
            parse_mapped_objects(ambiguous),
            Err(LlamaCppSupervisorError::UnsafeRuntimeMapping {
                reason: "one pathname identifies multiple mapped files",
                ..
            })
        ));

        for malformed in [
            "00401000-00400000 r--p 00000000 08:01 11 /tmp/runtime\n",
            "00400000-00401000 rwap 00000000 08:01 11 /tmp/runtime\n",
            "00400000-00401000 r--p not-hex 08:01 11 /tmp/runtime\n",
            "00400000-00401000 r--p 00000000 08:01 11 relative\n",
            "00400000-00401000 r--p 00000000 08:01 0 /tmp/runtime\n",
        ] {
            assert!(
                parse_mapped_objects(malformed).is_err(),
                "accepted malformed mapping: {malformed:?}"
            );
        }
    }

    #[test]
    fn parser_enforces_the_unique_object_bound() {
        let mut maps = String::new();
        for index in 0..=MAX_MAPPED_OBJECTS {
            let start = 0x1000_u64 + (index as u64 * 0x2000);
            let end = start + 0x1000;
            writeln!(
                maps,
                "{start:016x}-{end:016x} r--p 00000000 08:01 {} /tmp/object-{index}",
                index + 1
            )
            .expect("bounded mapping fixture");
        }
        assert!(matches!(
            parse_mapped_objects(&maps),
            Err(LlamaCppSupervisorError::InvalidRuntimeMappings(
                "runtime maps more than 512 unique file-backed objects"
            ))
        ));
    }
}
