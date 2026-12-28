use super::types::{
    PinnedExecutable, ProcessRunOutput, ProcessRunRequest, ProcessRunnerError,
    ProcessSandboxProfile, ProcessStreamOutput,
};
use local_ai_core::Sha256Digest;
use local_ai_isolation::{
    BoundedChild, BoundedCommandSpec, BoundedCommandTermination, BoundedPtySpec,
    BoundedStreamReceipt, EnvironmentVariable, SandboxPolicy,
};
use local_ai_store::EvidenceStore;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const PROFILE_VERSION: u32 = 1;
const MAX_EXECUTABLE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARGUMENTS: usize = 1_024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_ENVIRONMENT: usize = 256;
const MAX_ENVIRONMENT_BYTES: usize = 1024 * 1024;
const SANDBOX_PROGRAM_PATH: &str = "/run/local-ai/program";

pub struct LinuxProcessRunner<'a> {
    profile: ProcessSandboxProfile,
    evidence: &'a EvidenceStore,
    configuration_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
}

pub(super) struct PreparedPtyProcess {
    pub policy_file: tempfile::NamedTempFile,
    pub spec: BoundedPtySpec,
    pub program: PinnedExecutable,
    pub working_directory: PathBuf,
}

pub(crate) struct PreparedSandboxProcess {
    pub policy_file: tempfile::NamedTempFile,
    pub policy: SandboxPolicy,
    pub arguments: Vec<String>,
    pub program: PinnedExecutable,
    pub working_directory: PathBuf,
}

impl<'a> LinuxProcessRunner<'a> {
    pub fn new(
        mut profile: ProcessSandboxProfile,
        evidence: &'a EvidenceStore,
    ) -> Result<Self, ProcessRunnerError> {
        normalize_profile(&mut profile)?;
        verify_profile_identities(&profile)?;
        let configuration_sha256 = digest_json(&profile)?;
        let isolation_profile_sha256 = isolation_digest(&profile)?;
        Ok(Self {
            profile,
            evidence,
            configuration_sha256,
            isolation_profile_sha256,
        })
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.isolation_profile_sha256
    }

    #[must_use]
    pub const fn profile(&self) -> &ProcessSandboxProfile {
        &self.profile
    }

    #[must_use]
    pub fn evidence_root(&self) -> &Path {
        self.evidence.root()
    }

    pub fn run(
        &self,
        request: &ProcessRunRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ProcessRunOutput, ProcessRunnerError> {
        self.run_inner(request, cancelled, None)
    }

    pub(crate) fn run_with_live_output(
        &self,
        request: &ProcessRunRequest,
        cancelled: &mut dyn FnMut() -> bool,
        stdout_file: File,
        stderr_file: File,
    ) -> Result<ProcessRunOutput, ProcessRunnerError> {
        self.run_inner(request, cancelled, Some((stdout_file, stderr_file)))
    }

    fn run_inner(
        &self,
        request: &ProcessRunRequest,
        cancelled: &mut dyn FnMut() -> bool,
        live_output: Option<(File, File)>,
    ) -> Result<ProcessRunOutput, ProcessRunnerError> {
        let prepared = self.prepare_sandbox(request, true)?;
        // Cancellation can be durably recorded while an asynchronous outer
        // supervisor is still starting. Check it after validating the exact
        // request and pinned runtime, but before spawning Bubblewrap, so a
        // command that was cancelled before launch can never begin later.
        if cancelled() {
            let empty = BoundedStreamReceipt {
                head: Vec::new(),
                tail: Vec::new(),
                total_bytes: 0,
                truncated: false,
            };
            return Ok(ProcessRunOutput {
                program: request.program.clone(),
                program_path: prepared.program.path,
                program_sha256: prepared.program.sha256,
                bubblewrap_sha256: self.profile.bubblewrap.sha256,
                sandbox_helper_sha256: self.profile.sandbox_helper.sha256,
                isolation_profile_sha256: self.isolation_profile_sha256,
                draft_overlay_sha256: None,
                working_directory: prepared.working_directory,
                elapsed_ms: 0,
                termination: "cancelled".to_owned(),
                exit_code: None,
                exit_signal: None,
                forced_kill: false,
                process_group_kill_delivered: false,
                process_group_kill_error: None,
                stdout: retain_stream(self.evidence, &empty)?,
                stderr: retain_stream(self.evidence, &empty)?,
            });
        }
        let spec = BoundedCommandSpec {
            program: self.profile.bubblewrap.path.clone(),
            arguments: prepared.arguments.iter().map(OsString::from).collect(),
            environment: BTreeMap::new(),
            current_directory: prepared.working_directory.clone(),
            timeout: Duration::from_millis(request.timeout_ms),
            terminate_grace: Duration::from_millis(self.profile.terminate_grace_ms),
            readiness_timeout: Duration::from_secs(1),
            readiness_prefix: None,
            max_stdout_bytes: self.profile.maximum_stdout_bytes,
            max_stderr_bytes: self.profile.maximum_stderr_bytes,
        };
        let child = match live_output {
            Some((stdout_file, stderr_file)) => {
                BoundedChild::spawn_with_live_output(&spec, stdout_file, stderr_file)?
            }
            None => BoundedChild::spawn(&spec)?,
        };
        let receipt = child.wait(cancelled)?;
        let _policy_file = prepared.policy_file;
        let stdout = retain_stream(self.evidence, &receipt.stdout)?;
        let stderr = retain_stream(self.evidence, &receipt.stderr)?;
        Ok(ProcessRunOutput {
            program: request.program.clone(),
            program_path: prepared.program.path,
            program_sha256: prepared.program.sha256,
            bubblewrap_sha256: self.profile.bubblewrap.sha256,
            sandbox_helper_sha256: self.profile.sandbox_helper.sha256,
            isolation_profile_sha256: self.isolation_profile_sha256,
            draft_overlay_sha256: None,
            working_directory: prepared.working_directory,
            elapsed_ms: receipt.elapsed_ms,
            termination: match receipt.termination {
                BoundedCommandTermination::Completed => "completed",
                BoundedCommandTermination::Cancelled => "cancelled",
                BoundedCommandTermination::TimedOut => "timed_out",
            }
            .to_owned(),
            exit_code: receipt.exit_code,
            exit_signal: receipt.exit_signal,
            forced_kill: receipt.forced_kill,
            process_group_kill_delivered: receipt.process_group_kill_delivered,
            process_group_kill_error: receipt.process_group_kill_error,
            stdout,
            stderr,
        })
    }

    pub(super) fn prepare_pty(
        &self,
        request: &ProcessRunRequest,
        rows: u16,
        columns: u16,
        maximum_input_bytes: u64,
    ) -> Result<PreparedPtyProcess, ProcessRunnerError> {
        let prepared = self.prepare_sandbox(request, false)?;
        Ok(PreparedPtyProcess {
            spec: BoundedPtySpec {
                pty_launcher: self.profile.sandbox_helper.path.clone(),
                program: self.profile.bubblewrap.path.clone(),
                arguments: prepared.arguments.iter().map(OsString::from).collect(),
                current_directory: prepared.working_directory.clone(),
                timeout: Duration::from_millis(request.timeout_ms),
                terminate_grace: Duration::from_millis(self.profile.terminate_grace_ms),
                rows,
                columns,
                max_output_bytes: self
                    .profile
                    .maximum_stdout_bytes
                    .max(self.profile.maximum_stderr_bytes),
                max_input_bytes: maximum_input_bytes,
            },
            policy_file: prepared.policy_file,
            program: prepared.program,
            working_directory: prepared.working_directory,
        })
    }

    pub(crate) fn prepare_persistent_stdio(
        &self,
        request: &ProcessRunRequest,
    ) -> Result<PreparedSandboxProcess, ProcessRunnerError> {
        self.prepare_sandbox(request, true)
    }

    fn prepare_sandbox(
        &self,
        request: &ProcessRunRequest,
        new_session: bool,
    ) -> Result<PreparedSandboxProcess, ProcessRunnerError> {
        validate_request(request, &self.profile)?;
        verify_profile_identities(&self.profile)?;
        let program = self
            .profile
            .programs
            .get(&request.program)
            .ok_or_else(|| ProcessRunnerError::UnknownProgram(request.program.clone()))?
            .clone();
        let working_directory = resolve_working_directory(
            &self.profile.workspace_root,
            request.working_directory.as_deref(),
        )?;
        let environment = merge_environment(&self.profile.fixed_environment, &request.environment)?;
        // Script interpreters derive $0 from the script filename. Relocating a
        // pinned launcher to the generic alias breaks sibling-resource lookup
        // (for example Vivado's setupEnv.sh). Its verified canonical path is
        // already inside the profile's read-only mounts; retain that location.
        let mut magic = [0_u8; 2];
        let magic_bytes = File::open(&program.path)?.read(&mut magic)?;
        let sandbox_program = if magic_bytes == 2 && magic == *b"#!" {
            program.path.clone()
        } else {
            PathBuf::from(SANDBOX_PROGRAM_PATH)
        };
        let policy = SandboxPolicy {
            version: 1,
            landlock_abi: self.profile.landlock_abi,
            seccomp_profile: self.profile.seccomp_profile,
            read_only: self
                .profile
                .read_only_roots
                .iter()
                .cloned()
                .chain([PathBuf::from(SANDBOX_PROGRAM_PATH)])
                .collect(),
            read_write: writable_roots(&self.profile),
            device_ioctl: Vec::new(),
            device_read_write: Vec::new(),
            program: sandbox_program,
            arguments: request.arguments.clone(),
            environment: environment
                .iter()
                .map(|(name, value)| EnvironmentVariable {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect(),
            current_directory: working_directory.clone(),
        };
        let policy_file = tempfile::Builder::new()
            .prefix("local-ai-process-")
            .suffix(".json")
            .tempfile()?;
        serde_json::to_writer(policy_file.as_file(), &policy)?;
        policy_file.as_file().sync_all()?;
        let arguments = bubblewrap_arguments(
            &self.profile,
            &program.path,
            policy_file.path(),
            new_session,
        );
        Ok(PreparedSandboxProcess {
            policy_file,
            policy,
            arguments,
            program,
            working_directory,
        })
    }
}

fn normalize_profile(profile: &mut ProcessSandboxProfile) -> Result<(), ProcessRunnerError> {
    if let local_ai_isolation::SeccompProfile::ApplicationPrivateLoopbackV1 {
        outer_namespace_inode,
    } = profile.seccomp_profile {
        if outer_namespace_inode != fs::metadata("/proc/self/ns/net")?.ino() {
            return Err(ProcessRunnerError::InvalidProfile(
                "private loopback profile must bind the current outer network namespace",
            ));
        }
    }
    if profile.version != PROFILE_VERSION
        || profile.programs.is_empty()
        || profile.read_only_roots.is_empty()
        || profile.pinned_runtime_trees.len() > 16
        || profile.maximum_timeout_ms == 0
        || profile.maximum_timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
        || profile.terminate_grace_ms == 0
        || profile.terminate_grace_ms > 60_000
        || profile.maximum_stdout_bytes == 0
        || profile.maximum_stdout_bytes > 64 * 1024 * 1024
        || profile.maximum_stderr_bytes == 0
        || profile.maximum_stderr_bytes > 64 * 1024 * 1024
    {
        return Err(ProcessRunnerError::InvalidProfile("shape or limits"));
    }
    profile.workspace_root = canonical_directory(&profile.workspace_root)?;
    if profile.additional_writable_roots.len() > 30 {
        return Err(ProcessRunnerError::InvalidProfile(
            "too many additional writable roots",
        ));
    }
    let mut writable_roots = Vec::with_capacity(profile.additional_writable_roots.len());
    for root in &profile.additional_writable_roots {
        let canonical = canonical_directory(root)?;
        if canonical == Path::new("/") || canonical == profile.workspace_root {
            return Err(ProcessRunnerError::InvalidProfile("writable root identity"));
        }
        writable_roots.push(canonical);
    }
    writable_roots.sort();
    writable_roots.dedup();
    profile.additional_writable_roots = writable_roots;
    profile.bubblewrap.path = canonical_file(&profile.bubblewrap.path)?;
    profile.sandbox_helper.path = canonical_file(&profile.sandbox_helper.path)?;
    for (name, executable) in &mut profile.programs {
        if !valid_identifier(name) || executable.name != *name {
            return Err(ProcessRunnerError::InvalidProfile("program identity"));
        }
        executable.path = canonical_file(&executable.path)?;
        if executable.path.starts_with(&profile.workspace_root) {
            return Err(ProcessRunnerError::InvalidProfile(
                "entrypoint must be outside the writable workspace",
            ));
        }
        if profile
            .additional_writable_roots
            .iter()
            .any(|root| executable.path.starts_with(root))
        {
            return Err(ProcessRunnerError::InvalidProfile(
                "entrypoint must be outside writable roots",
            ));
        }
    }
    let mut roots = Vec::with_capacity(profile.read_only_roots.len());
    for root in &profile.read_only_roots {
        let canonical = fs::canonicalize(root)?;
        fs::symlink_metadata(&canonical)?;
        roots.push(canonical);
    }
    roots.sort();
    roots.dedup();
    profile.read_only_roots = roots;
    normalize_pinned_runtime_trees(profile)?;
    validate_root_symlinks(&profile.root_symlinks, &profile.read_only_roots)?;
    if profile.programs.values().any(|program| {
        !profile
            .read_only_roots
            .iter()
            .any(|root| program.path.starts_with(root))
    }) {
        return Err(ProcessRunnerError::InvalidProfile(
            "program is outside read-only roots",
        ));
    }
    validate_environment(&profile.fixed_environment)?;
    Ok(())
}

fn normalize_pinned_runtime_trees(
    profile: &mut ProcessSandboxProfile,
) -> Result<(), ProcessRunnerError> {
    for identity in &mut profile.pinned_runtime_trees {
        identity.root = fs::canonicalize(&identity.root)?;
        let metadata = fs::symlink_metadata(&identity.root)?;
        if identity.root == Path::new("/")
            || !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || identity.root.starts_with(&profile.workspace_root)
            || profile
                .additional_writable_roots
                .iter()
                .any(|root| identity.root.starts_with(root))
            || !profile
                .read_only_roots
                .iter()
                .any(|root| identity.root.starts_with(root))
        {
            return Err(ProcessRunnerError::InvalidProfile(
                "pinned runtime tree boundary",
            ));
        }
    }
    profile
        .pinned_runtime_trees
        .sort_by(|left, right| left.root.cmp(&right.root));
    if profile
        .pinned_runtime_trees
        .windows(2)
        .any(|pair| pair[0].root == pair[1].root)
    {
        return Err(ProcessRunnerError::InvalidProfile(
            "duplicate pinned runtime tree",
        ));
    }
    Ok(())
}

fn verify_profile_identities(profile: &ProcessSandboxProfile) -> Result<(), ProcessRunnerError> {
    verify_pinned_executable(&profile.bubblewrap)?;
    verify_pinned_executable(&profile.sandbox_helper)?;
    for executable in profile.programs.values() {
        verify_pinned_executable(executable)?;
    }
    for identity in &profile.pinned_runtime_trees {
        super::verify_runtime_tree(identity)?;
    }
    Ok(())
}

pub fn verify_pinned_executable(executable: &PinnedExecutable) -> Result<(), ProcessRunnerError> {
    let observed = hash_regular_file(&executable.path)?;
    if observed != executable.sha256 {
        return Err(ProcessRunnerError::ExecutableIdentityChanged(
            executable.name.clone(),
        ));
    }
    Ok(())
}

fn hash_regular_file(path: &Path) -> Result<Sha256Digest, ProcessRunnerError> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() > MAX_EXECUTABLE_BYTES
        || before.mode() & 0o111 == 0
    {
        return Err(ProcessRunnerError::InvalidProfile(
            "executable type, mode, or size",
        ));
    }
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened) {
        return Err(ProcessRunnerError::ExecutableIdentityChanged(
            path.to_string_lossy().into_owned(),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let after = file.metadata()?;
    if !same_file(&opened, &after) || opened.len() != after.len() {
        return Err(ProcessRunnerError::ExecutableIdentityChanged(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn same_file(first: &Metadata, second: &Metadata) -> bool {
    first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.len() == second.len()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
}

fn canonical_file(path: &Path) -> Result<PathBuf, ProcessRunnerError> {
    let canonical = fs::canonicalize(path)?;
    if canonical != path || !canonical.is_file() {
        return Err(ProcessRunnerError::InvalidProfile(
            "executable path must be exact and canonical",
        ));
    }
    Ok(canonical)
}

fn canonical_directory(path: &Path) -> Result<PathBuf, ProcessRunnerError> {
    let canonical = fs::canonicalize(path)?;
    if canonical != path || !canonical.is_dir() {
        return Err(ProcessRunnerError::InvalidProfile(
            "workspace path must be exact and canonical",
        ));
    }
    Ok(canonical)
}

fn validate_request(
    request: &ProcessRunRequest,
    profile: &ProcessSandboxProfile,
) -> Result<(), ProcessRunnerError> {
    if !valid_identifier(&request.program)
        || request.arguments.len() > MAX_ARGUMENTS
        || request
            .arguments
            .iter()
            .fold(0_usize, |total, value| total.saturating_add(value.len()))
            > MAX_ARGUMENT_BYTES
        || request
            .arguments
            .iter()
            .any(|argument| argument.as_bytes().contains(&0))
        || request.timeout_ms == 0
        || request.timeout_ms > profile.maximum_timeout_ms
    {
        return Err(ProcessRunnerError::LimitExceeded);
    }
    validate_environment(&request.environment)?;
    Ok(())
}

fn validate_root_symlinks(
    links: &BTreeMap<PathBuf, PathBuf>,
    read_only_roots: &[PathBuf],
) -> Result<(), ProcessRunnerError> {
    if links.len() > 32 {
        return Err(ProcessRunnerError::InvalidProfile("too many root symlinks"));
    }
    for (destination, target) in links {
        if !destination.is_absolute()
            || destination.components().count() != 2
            || target.is_absolute()
            || target
                .components()
                .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
            || fs::read_link(destination)? != *target
        {
            return Err(ProcessRunnerError::InvalidProfile("root symlink identity"));
        }
        let canonical = fs::canonicalize(destination)?;
        if !read_only_roots
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            return Err(ProcessRunnerError::InvalidProfile(
                "root symlink target is outside read-only roots",
            ));
        }
    }
    Ok(())
}

fn merge_environment(
    fixed: &BTreeMap<String, String>,
    requested: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, ProcessRunnerError> {
    // Request values are additional to the controller-owned runtime.  A model
    // may add task-specific variables, but it must not silently replace PATH,
    // HOME, offline mode, cache placement, or another fixed isolation input.
    let mut merged = requested.clone();
    merged.extend(fixed.clone());
    validate_environment(&merged)?;
    Ok(merged)
}

fn validate_environment(environment: &BTreeMap<String, String>) -> Result<(), ProcessRunnerError> {
    let bytes = environment.iter().fold(0_usize, |total, (name, value)| {
        total.saturating_add(name.len()).saturating_add(value.len())
    });
    if environment.len() > MAX_ENVIRONMENT
        || bytes > MAX_ENVIRONMENT_BYTES
        || environment
            .iter()
            .any(|(name, value)| !valid_environment_name(name) || value.as_bytes().contains(&0))
    {
        return Err(ProcessRunnerError::InvalidEnvironment);
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_environment_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn resolve_working_directory(
    workspace: &Path,
    relative: Option<&str>,
) -> Result<PathBuf, ProcessRunnerError> {
    let candidate = match relative {
        None | Some(".") => workspace.to_owned(),
        Some(value) => {
            if value.is_empty()
                || value.len() > 4_096
                || value.starts_with('/')
                || value.contains('\\')
                || value.split('/').any(|part| {
                    part.is_empty() || matches!(part, "." | "..") || part.as_bytes().contains(&0)
                })
            {
                return Err(ProcessRunnerError::InvalidWorkingDirectory);
            }
            workspace.join(value)
        }
    };
    let canonical = fs::canonicalize(candidate)?;
    if !canonical.is_dir() || !canonical.starts_with(workspace) {
        return Err(ProcessRunnerError::InvalidWorkingDirectory);
    }
    Ok(canonical)
}

fn bubblewrap_arguments(
    profile: &ProcessSandboxProfile,
    program_path: &Path,
    policy_path: &Path,
    new_session: bool,
) -> Vec<String> {
    let mut arguments = vec![
        "--unshare-all".to_owned(),
        "--die-with-parent".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--dir".to_owned(),
        "/tmp/home".to_owned(),
        "--dir".to_owned(),
        "/run/local-ai".to_owned(),
    ];
    if new_session {
        arguments.insert(1, "--new-session".to_owned());
    }
    for (destination, target) in &profile.root_symlinks {
        arguments.extend([
            "--symlink".to_owned(),
            target.to_string_lossy().into_owned(),
            destination.to_string_lossy().into_owned(),
        ]);
    }
    for root in minimal_mount_roots(&profile.read_only_roots) {
        if root == Path::new("/proc")
            || root == Path::new("/tmp")
            || root.starts_with(Path::new("/dev"))
        {
            continue;
        }
        arguments.extend([
            "--ro-bind".to_owned(),
            root.to_string_lossy().into_owned(),
            root.to_string_lossy().into_owned(),
        ]);
    }
    arguments.extend([
        "--bind".to_owned(),
        profile.workspace_root.to_string_lossy().into_owned(),
        profile.workspace_root.to_string_lossy().into_owned(),
    ]);
    for root in &profile.additional_writable_roots {
        arguments.extend([
            "--bind".to_owned(),
            root.to_string_lossy().into_owned(),
            root.to_string_lossy().into_owned(),
        ]);
    }
    arguments.extend([
        "--ro-bind".to_owned(),
        program_path.to_string_lossy().into_owned(),
        SANDBOX_PROGRAM_PATH.to_owned(),
        "--ro-bind".to_owned(),
        profile.sandbox_helper.path.to_string_lossy().into_owned(),
        profile.sandbox_helper.path.to_string_lossy().into_owned(),
        "--ro-bind".to_owned(),
        policy_path.to_string_lossy().into_owned(),
        policy_path.to_string_lossy().into_owned(),
        "--chdir".to_owned(),
        profile.workspace_root.to_string_lossy().into_owned(),
        "--clearenv".to_owned(),
        "--".to_owned(),
        profile.sandbox_helper.path.to_string_lossy().into_owned(),
        "exec".to_owned(),
        policy_path.to_string_lossy().into_owned(),
    ]);
    arguments
}

fn minimal_mount_roots(roots: &[PathBuf]) -> Vec<&Path> {
    let mut selected = Vec::new();
    for root in roots {
        if !selected
            .iter()
            .any(|parent: &&Path| root.starts_with(parent))
        {
            selected.push(root.as_path());
        }
    }
    selected
}

pub(super) fn retain_stream(
    evidence: &EvidenceStore,
    stream: &BoundedStreamReceipt,
) -> Result<ProcessStreamOutput, ProcessRunnerError> {
    let retained = stream.retained_bytes();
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

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, ProcessRunnerError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

fn isolation_digest(profile: &ProcessSandboxProfile) -> Result<Sha256Digest, ProcessRunnerError> {
    #[derive(Serialize)]
    struct IsolationIdentity<'a> {
        version: u32,
        bubblewrap: &'a PinnedExecutable,
        sandbox_helper: &'a PinnedExecutable,
        workspace_root: &'a Path,
        read_only_roots: &'a [PathBuf],
        pinned_runtime_trees: &'a [super::PinnedRuntimeTree],
        additional_writable_roots: &'a [PathBuf],
        root_symlinks: &'a BTreeMap<PathBuf, PathBuf>,
        landlock_abi: local_ai_isolation::LandlockAbi,
        seccomp_profile: local_ai_isolation::SeccompProfile,
    }
    digest_json(&IsolationIdentity {
        version: profile.version,
        bubblewrap: &profile.bubblewrap,
        sandbox_helper: &profile.sandbox_helper,
        workspace_root: &profile.workspace_root,
        read_only_roots: &profile.read_only_roots,
        pinned_runtime_trees: &profile.pinned_runtime_trees,
        additional_writable_roots: &profile.additional_writable_roots,
        root_symlinks: &profile.root_symlinks,
        landlock_abi: profile.landlock_abi,
        seccomp_profile: profile.seccomp_profile,
    })
}

fn writable_roots(profile: &ProcessSandboxProfile) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(profile.additional_writable_roots.len() + 3);
    roots.push(profile.workspace_root.clone());
    roots.extend(profile.additional_writable_roots.iter().cloned());
    roots.push(PathBuf::from("/tmp"));
    // Bubblewrap creates a private minimal /dev. Tools commonly open
    // /dev/null read-write; this does not expose the host device tree.
    roots.push(PathBuf::from("/dev"));
    roots
}

#[cfg(test)]
mod tests {
    use super::{
        ProcessRunRequest, ProcessRunnerError, merge_environment, resolve_working_directory,
    };
    use std::collections::BTreeMap;

    #[test]
    fn working_directory_rejects_lexical_and_symlink_escape() {
        let root = tempfile::tempdir().expect("workspace");
        let outside = tempfile::tempdir().expect("outside");
        std::fs::create_dir(root.path().join("nested")).expect("nested");
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).expect("symlink");
        assert_eq!(
            resolve_working_directory(root.path(), Some("nested")).expect("nested"),
            root.path().join("nested")
        );
        assert_eq!(
            resolve_working_directory(root.path(), Some(".")).expect("workspace root alias"),
            root.path()
        );
        assert!(matches!(
            resolve_working_directory(root.path(), Some("../outside")),
            Err(ProcessRunnerError::InvalidWorkingDirectory)
        ));
        assert!(matches!(
            resolve_working_directory(root.path(), Some("escape")),
            Err(ProcessRunnerError::InvalidWorkingDirectory)
        ));
    }

    #[test]
    fn request_json_defaults_only_environment_and_rejects_unknown_fields() {
        let value = serde_json::json!({
            "program": "cargo",
            "arguments": ["test"],
            "working_directory": null,
            "environment": {},
            "timeout_ms": 1_000,
            "command": "cargo test"
        });
        assert!(serde_json::from_value::<ProcessRunRequest>(value).is_err());
        for missing in ["arguments", "working_directory", "timeout_ms"] {
            let mut value = serde_json::json!({
                "program": "cargo",
                "arguments": ["test"],
                "working_directory": null,
                "environment": {},
                "timeout_ms": 1_000
            });
            value
                .as_object_mut()
                .expect("request object")
                .remove(missing);
            assert!(
                serde_json::from_value::<ProcessRunRequest>(value).is_err(),
                "missing {missing} must be rejected"
            );
        }
        let schema = serde_json::to_value(schemars::schema_for!(ProcessRunRequest))
            .expect("process request schema");
        let required = schema["required"].as_array().expect("required fields");
        assert!(!required.contains(&serde_json::json!("environment")));
        assert_eq!(schema["properties"]["environment"]["default"],serde_json::json!({}));
        for name in ["program", "arguments", "working_directory", "timeout_ms"] {
            assert!(required.contains(&serde_json::Value::String(name.into())));
        }
        let request = ProcessRunRequest {
            program: "cargo".to_owned(),
            arguments: vec!["test".to_owned()],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 1_000,
        };
        assert_eq!(request.program, "cargo");
    }

    #[test]
    fn omitted_environment_matches_explicit_empty_and_keeps_fixed_values() {
        let explicit=serde_json::json!({"program":"bash","arguments":["-c","printf ok"],
            "working_directory":".","environment":{},"timeout_ms":1000});
        let mut omitted=explicit.clone();omitted.as_object_mut().unwrap().remove("environment");
        let a:ProcessRunRequest=serde_json::from_value(explicit.clone()).unwrap();
        let b:ProcessRunRequest=serde_json::from_value(omitted).unwrap();assert_eq!(a,b);
        let fixed=BTreeMap::from([("PATH".to_owned(),"/sandbox/bin".to_owned())]);
        assert_eq!(merge_environment(&fixed,&b.environment).unwrap(),fixed);
        assert_eq!(serde_json::to_value(b).unwrap(),explicit);
        for value in [serde_json::json!(null),serde_json::json!([]),serde_json::json!("{}"),serde_json::json!({"X":1})] {
            let mut bad=explicit.clone();bad["environment"]=value;
            assert!(serde_json::from_value::<ProcessRunRequest>(bad).is_err());
        }
    }

    #[test]
    fn requested_environment_adds_values_without_replacing_controller_fixed_values() {
        let fixed = BTreeMap::from([
            ("CARGO_NET_OFFLINE".to_owned(), "true".to_owned()),
            ("PATH".to_owned(), "/controller/bin".to_owned()),
        ]);
        let requested = BTreeMap::from([
            ("CC".to_owned(), "/usr/bin/gcc".to_owned()),
            ("PATH".to_owned(), "/model/bin".to_owned()),
        ]);

        let merged = merge_environment(&fixed, &requested).expect("merge bounded environment");

        assert_eq!(merged["PATH"], "/controller/bin");
        assert_eq!(merged["CARGO_NET_OFFLINE"], "true");
        assert_eq!(merged["CC"], "/usr/bin/gcc");
    }
}
