use crate::process_identity::{ProcessGuard, ProcessIdentityError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const CGROUP_SCOPE_POLICY_VERSION: u32 = 1;
const MIN_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMORY_BYTES: u64 = 1 << 50;
const MAX_ARGUMENTS: usize = 1_024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_CGROUP_FILE_BYTES: u64 = 64 * 1024;
const MAX_SCOPE_RUNTIME_SECONDS: u64 = 7 * 24 * 60 * 60;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupScopePolicy {
    pub version: u32,
    pub unit_name: String,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub cpu_weight: Option<u16>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveCgroupRequest {
    pub version: u32,
    pub cgroup_path: PathBuf,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub cpu_weight: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedCommand {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveCgroupReceipt {
    pub version: u32,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub unit_name: String,
    pub requested_cgroup_path: PathBuf,
    pub cgroup_path: PathBuf,
    pub observed_unix_milliseconds: u64,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub memory_oom_group: bool,
    pub tasks_max: u32,
    pub cpu_weight: Option<u16>,
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: u64,
    pub memory_swap_current_bytes: u64,
    pub memory_swap_peak_bytes: u64,
    pub tasks_current: u64,
    pub tasks_peak: u64,
    pub memory_stat: BTreeMap<String, u64>,
    pub memory_events: BTreeMap<String, u64>,
    pub pids_events: BTreeMap<String, u64>,
}

impl CgroupScopePolicy {
    /// Validate the transient cgroup request before contacting systemd.
    ///
    /// # Errors
    ///
    /// Returns [`CgroupScopeError`] for an unsupported version, unsafe unit
    /// identity, invalid memory/task limits, or invalid CPU weight.
    pub fn validate(&self) -> Result<(), CgroupScopeError> {
        if self.version != CGROUP_SCOPE_POLICY_VERSION {
            return Err(CgroupScopeError::UnsupportedVersion {
                actual: self.version,
            });
        }
        validate_unit_name(&self.unit_name)?;
        validate_limits(
            self.memory_high_bytes,
            self.memory_max_bytes,
            self.memory_swap_max_bytes,
            self.tasks_max,
            self.cpu_weight,
        )
    }
}

impl EffectiveCgroupRequest {
    /// Validate an exact cgroup-v2 membership and finite resource request.
    ///
    /// # Errors
    ///
    /// Returns [`CgroupScopeError`] for an unsupported version, unsafe path,
    /// or resource value outside the bounded inference contract.
    pub fn validate(&self) -> Result<(), CgroupScopeError> {
        if self.version != CGROUP_SCOPE_POLICY_VERSION {
            return Err(CgroupScopeError::UnsupportedVersion {
                actual: self.version,
            });
        }
        validate_cgroup_path(&self.cgroup_path)?;
        validate_limits(
            self.memory_high_bytes,
            self.memory_max_bytes,
            self.memory_swap_max_bytes,
            self.tasks_max,
            self.cpu_weight,
        )
    }
}

/// Build an argument-safe transient user-scope command.
///
/// The resulting command requests cgroup controls. A successful request is not
/// an enforcement receipt; callers must inspect the effective cgroup files.
///
/// # Errors
///
/// Returns [`CgroupScopeError`] when policy validation fails, either executable
/// is not an exact canonical regular file, or child arguments exceed bounds.
pub fn systemd_scope_command(
    systemd_run: &Path,
    policy: &CgroupScopePolicy,
    child_program: &Path,
    child_arguments: &[OsString],
) -> Result<ScopedCommand, CgroupScopeError> {
    systemd_scope_command_inner(systemd_run, policy, None, child_program, child_arguments)
}

/// Build an argument-safe transient user-scope command with an autonomous
/// systemd runtime deadline.
///
/// The deadline remains enforced by the user systemd manager if the launching
/// controller exits. This is distinct from a controller-side child timeout.
///
/// # Errors
///
/// Returns [`CgroupScopeError`] for an invalid deadline or any error accepted
/// by [`systemd_scope_command`].
pub fn systemd_scope_command_with_runtime_max(
    systemd_run: &Path,
    policy: &CgroupScopePolicy,
    runtime_max_seconds: u64,
    child_program: &Path,
    child_arguments: &[OsString],
) -> Result<ScopedCommand, CgroupScopeError> {
    if !(1..=MAX_SCOPE_RUNTIME_SECONDS).contains(&runtime_max_seconds) {
        return Err(CgroupScopeError::InvalidRuntimeMaxSeconds);
    }
    systemd_scope_command_inner(
        systemd_run,
        policy,
        Some(runtime_max_seconds),
        child_program,
        child_arguments,
    )
}

fn systemd_scope_command_inner(
    systemd_run: &Path,
    policy: &CgroupScopePolicy,
    runtime_max_seconds: Option<u64>,
    child_program: &Path,
    child_arguments: &[OsString],
) -> Result<ScopedCommand, CgroupScopeError> {
    policy.validate()?;
    let systemd_run = canonical_executable(systemd_run, "systemd-run")?;
    let child_program = canonical_executable(child_program, "child program")?;
    validate_arguments(child_arguments)?;

    let mut arguments = vec![
        OsString::from("--user"),
        OsString::from("--scope"),
        OsString::from("--quiet"),
        OsString::from("--collect"),
        OsString::from("--unit"),
        OsString::from(&policy.unit_name),
    ];
    push_property(&mut arguments, "MemoryAccounting=yes");
    push_property(
        &mut arguments,
        &format!("MemoryHigh={}", policy.memory_high_bytes),
    );
    push_property(
        &mut arguments,
        &format!("MemoryMax={}", policy.memory_max_bytes),
    );
    push_property(
        &mut arguments,
        &format!("MemorySwapMax={}", policy.memory_swap_max_bytes),
    );
    push_property(&mut arguments, "TasksAccounting=yes");
    push_property(&mut arguments, &format!("TasksMax={}", policy.tasks_max));
    if let Some(runtime_max_seconds) = runtime_max_seconds {
        push_property(
            &mut arguments,
            &format!("RuntimeMaxSec={runtime_max_seconds}s"),
        );
    }
    if let Some(cpu_weight) = policy.cpu_weight {
        push_property(&mut arguments, "CPUAccounting=yes");
        push_property(&mut arguments, &format!("CPUWeight={cpu_weight}"));
    }
    arguments.push(OsString::from("--"));
    arguments.push(child_program.into_os_string());
    arguments.extend_from_slice(child_arguments);

    Ok(ScopedCommand {
        program: systemd_run,
        arguments,
    })
}

/// Verify a live process against the effective cgroup v2 controller files.
///
/// This is the enforcement receipt step: it reads the process membership and
/// kernel-exposed limits, compares every requested value, captures event
/// counters, and rechecks membership after observation. Merely accepting a
/// transient systemd scope request is not sufficient.
///
/// # Errors
///
/// Returns [`CgroupScopeError`] when the process is unavailable, is not in the
/// requested scope, any controller file is missing or malformed, an effective
/// limit differs from policy, or the process moves while being inspected.
pub fn verify_process_cgroup(
    policy: &CgroupScopePolicy,
    process_id: u32,
) -> Result<EffectiveCgroupReceipt, CgroupScopeError> {
    policy.validate()?;
    verify_cgroup(
        MembershipExpectation::UnitName(&policy.unit_name),
        RequestedLimits::from(policy),
        process_id,
    )
}

/// Enable and verify cgroup-v2 group OOM semantics for an owned live scope.
///
/// The systemd version on some supported hosts does not expose
/// `MemoryOOMGroup=` even though the kernel controller file is delegated to the
/// user manager. This post-launch step binds the write to the already verified
/// process identity and scope, writes the kernel file without following a
/// symlink, and returns a fresh effective receipt. Callers must complete it
/// before admitting memory-consuming work to the scope.
///
/// # Errors
///
/// Returns [`CgroupScopeError`] if the process or scope is not the requested
/// live identity, the controller file is unsafe or cannot be changed, the
/// kernel does not report the enabled value, or membership changes during the
/// operation.
pub fn enable_memory_oom_group(
    policy: &CgroupScopePolicy,
    process_id: u32,
) -> Result<EffectiveCgroupReceipt, CgroupScopeError> {
    let before = verify_process_cgroup(policy, process_id)?;
    let guard = ProcessGuard::open(process_id)?;
    if guard.start_time_ticks() != before.process_start_time_ticks {
        return Err(CgroupScopeError::CgroupMembershipChanged);
    }
    let path = before.cgroup_path.join("memory.oom.group");
    let metadata = fs::symlink_metadata(&path).map_err(|source| CgroupScopeError::InspectFile {
        kind: "memory.oom.group",
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CgroupScopeError::InvalidFileType {
            kind: "memory.oom.group",
        });
    }
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|source| CgroupScopeError::ConfigureFile {
            kind: "memory.oom.group",
            source,
        })?;
    file.write_all(b"1\n")
        .map_err(|source| CgroupScopeError::ConfigureFile {
            kind: "memory.oom.group",
            source,
        })?;
    drop(file);
    guard.checkpoint()?;
    let after = verify_process_cgroup(policy, process_id)?;
    if after.process_start_time_ticks != before.process_start_time_ticks
        || after.cgroup_path != before.cgroup_path
    {
        return Err(CgroupScopeError::CgroupMembershipChanged);
    }
    if !after.memory_oom_group {
        return Err(CgroupScopeError::EffectiveLimitMismatch {
            kind: "memory.oom.group",
            expected: 1,
            actual: 0,
        });
    }
    Ok(after)
}

/// Verify exact cgroup-v2 membership and effective controller values for a
/// live process.
///
/// This form is suitable for OCI inspection because it compares the entire
/// cgroup path reported by the runtime, rather than accepting a matching leaf
/// unit beneath an arbitrary parent.
///
/// # Errors
///
/// Returns [`CgroupScopeError`] if the process exits or changes identity,
/// membership differs from the exact request, any controller file is missing
/// or malformed, a limit differs, or membership changes during observation.
pub fn verify_effective_cgroup(
    request: &EffectiveCgroupRequest,
    process_id: u32,
) -> Result<EffectiveCgroupReceipt, CgroupScopeError> {
    request.validate()?;
    verify_cgroup(
        MembershipExpectation::Exact(&request.cgroup_path),
        RequestedLimits::from(request),
        process_id,
    )
}

#[derive(Clone, Copy)]
enum MembershipExpectation<'a> {
    Exact(&'a Path),
    UnitName(&'a str),
}

#[derive(Clone, Copy)]
struct RequestedLimits {
    memory_high: u64,
    memory_max: u64,
    swap_max: u64,
    tasks_max: u32,
    cpu_weight: Option<u16>,
}

impl From<&CgroupScopePolicy> for RequestedLimits {
    fn from(policy: &CgroupScopePolicy) -> Self {
        Self {
            memory_high: policy.memory_high_bytes,
            memory_max: policy.memory_max_bytes,
            swap_max: policy.memory_swap_max_bytes,
            tasks_max: policy.tasks_max,
            cpu_weight: policy.cpu_weight,
        }
    }
}

impl From<&EffectiveCgroupRequest> for RequestedLimits {
    fn from(request: &EffectiveCgroupRequest) -> Self {
        Self {
            memory_high: request.memory_high_bytes,
            memory_max: request.memory_max_bytes,
            swap_max: request.memory_swap_max_bytes,
            tasks_max: request.tasks_max,
            cpu_weight: request.cpu_weight,
        }
    }
}

struct ObservedLimits {
    memory_high: u64,
    memory_max: u64,
    swap_max: u64,
    memory_oom_group: bool,
    tasks_max: u32,
    cpu_weight: Option<u16>,
    memory_current: u64,
    memory_peak: u64,
    swap_current: u64,
    swap_peak: u64,
    tasks_current: u64,
    tasks_peak: u64,
    memory_stat: BTreeMap<String, u64>,
    memory_events: BTreeMap<String, u64>,
    pids_events: BTreeMap<String, u64>,
}

fn verify_cgroup(
    expectation: MembershipExpectation<'_>,
    expected: RequestedLimits,
    process_id: u32,
) -> Result<EffectiveCgroupReceipt, CgroupScopeError> {
    let guard = ProcessGuard::open(process_id)?;
    let proc_cgroup = PathBuf::from(format!("/proc/{process_id}/cgroup"));
    let membership_before = read_bounded(&proc_cgroup, "process cgroup membership")?;
    let relative = parse_unified_membership(&membership_before)?;
    let matches = match expectation {
        MembershipExpectation::Exact(expected) => relative == expected,
        MembershipExpectation::UnitName(expected) => {
            relative.file_name().and_then(|name| name.to_str()) == Some(expected)
        }
    };
    if !matches {
        return Err(CgroupScopeError::UnexpectedCgroupMembership { actual: relative });
    }

    let root = Path::new(CGROUP_ROOT);
    let canonical_root =
        fs::canonicalize(root).map_err(|source| CgroupScopeError::InspectFile {
            kind: "cgroup root",
            source,
        })?;
    if canonical_root != root {
        return Err(CgroupScopeError::NonCanonicalCgroupRoot {
            canonical: canonical_root,
        });
    }
    let candidate = root.join(
        relative
            .strip_prefix("/")
            .map_err(|_| CgroupScopeError::InvalidCgroupMembership)?,
    );
    let cgroup_path =
        fs::canonicalize(&candidate).map_err(|source| CgroupScopeError::InspectFile {
            kind: "process cgroup directory",
            source,
        })?;
    if cgroup_path != candidate || !cgroup_path.starts_with(root) {
        return Err(CgroupScopeError::NonCanonicalCgroupPath {
            actual: cgroup_path,
        });
    }

    let observed = inspect_controller_files(&cgroup_path, expected)?;

    let membership_after = read_bounded(&proc_cgroup, "process cgroup membership")?;
    if membership_before != membership_after {
        return Err(CgroupScopeError::CgroupMembershipChanged);
    }
    guard.checkpoint()?;
    let observed_unix_milliseconds = current_unix_milliseconds()?;
    let unit_name = relative
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(CgroupScopeError::InvalidCgroupMembership)?
        .to_owned();

    Ok(EffectiveCgroupReceipt {
        version: CGROUP_SCOPE_POLICY_VERSION,
        process_id,
        process_start_time_ticks: guard.start_time_ticks(),
        unit_name,
        requested_cgroup_path: relative,
        cgroup_path,
        observed_unix_milliseconds,
        memory_high_bytes: observed.memory_high,
        memory_max_bytes: observed.memory_max,
        memory_swap_max_bytes: observed.swap_max,
        memory_oom_group: observed.memory_oom_group,
        tasks_max: observed.tasks_max,
        cpu_weight: observed.cpu_weight,
        memory_current_bytes: observed.memory_current,
        memory_peak_bytes: observed.memory_peak,
        memory_swap_current_bytes: observed.swap_current,
        memory_swap_peak_bytes: observed.swap_peak,
        tasks_current: observed.tasks_current,
        tasks_peak: observed.tasks_peak,
        memory_stat: observed.memory_stat,
        memory_events: observed.memory_events,
        pids_events: observed.pids_events,
    })
}

fn inspect_controller_files(
    cgroup_path: &Path,
    expected: RequestedLimits,
) -> Result<ObservedLimits, CgroupScopeError> {
    let memory_high = read_number(&cgroup_path.join("memory.high"), "memory.high")?;
    let memory_max = read_number(&cgroup_path.join("memory.max"), "memory.max")?;
    let swap_max = read_number(&cgroup_path.join("memory.swap.max"), "memory.swap.max")?;
    let memory_oom_group =
        match read_number(&cgroup_path.join("memory.oom.group"), "memory.oom.group")? {
            0 => false,
            1 => true,
            _ => {
                return Err(CgroupScopeError::InvalidControllerValue {
                    kind: "memory.oom.group",
                });
            }
        };
    let tasks_max_value = read_number(&cgroup_path.join("pids.max"), "pids.max")?;
    let tasks_max = u32::try_from(tasks_max_value)
        .map_err(|_| CgroupScopeError::InvalidControllerValue { kind: "pids.max" })?;
    let cpu_weight = expected
        .cpu_weight
        .map(|_| {
            let value = read_number(&cgroup_path.join("cpu.weight"), "cpu.weight")?;
            u16::try_from(value)
                .map_err(|_| CgroupScopeError::InvalidControllerValue { kind: "cpu.weight" })
        })
        .transpose()?;
    let observed = RequestedLimits {
        memory_high,
        memory_max,
        swap_max,
        tasks_max,
        cpu_weight,
    };
    verify_requested_limits(expected, observed)?;

    let memory_current = read_number(&cgroup_path.join("memory.current"), "memory.current")?;
    let memory_peak = read_number(&cgroup_path.join("memory.peak"), "memory.peak")?;
    let swap_current = read_number(
        &cgroup_path.join("memory.swap.current"),
        "memory.swap.current",
    )?;
    let swap_peak = read_number(&cgroup_path.join("memory.swap.peak"), "memory.swap.peak")?;
    let tasks_current = read_number(&cgroup_path.join("pids.current"), "pids.current")?;
    let tasks_peak = read_number(&cgroup_path.join("pids.peak"), "pids.peak")?;

    let memory_stat = read_events(&cgroup_path.join("memory.stat"), "memory.stat")?;
    for required in ["anon", "file", "file_mapped"] {
        if !memory_stat.contains_key(required) {
            return Err(CgroupScopeError::MissingEventCounter {
                kind: "memory.stat",
                counter: required,
            });
        }
    }
    let memory_events = read_events(&cgroup_path.join("memory.events"), "memory.events")?;
    for required in ["high", "max", "oom", "oom_kill"] {
        if !memory_events.contains_key(required) {
            return Err(CgroupScopeError::MissingEventCounter {
                kind: "memory.events",
                counter: required,
            });
        }
    }
    let pids_events = read_events(&cgroup_path.join("pids.events"), "pids.events")?;
    if !pids_events.contains_key("max") {
        return Err(CgroupScopeError::MissingEventCounter {
            kind: "pids.events",
            counter: "max",
        });
    }
    Ok(ObservedLimits {
        memory_high,
        memory_max,
        swap_max,
        memory_oom_group,
        tasks_max,
        cpu_weight,
        memory_current,
        memory_peak,
        swap_current,
        swap_peak,
        tasks_current,
        tasks_peak,
        memory_stat,
        memory_events,
        pids_events,
    })
}

fn push_property(arguments: &mut Vec<OsString>, property: &str) {
    arguments.push(OsString::from("--property"));
    arguments.push(OsString::from(property));
}

fn validate_unit_name(unit: &str) -> Result<(), CgroupScopeError> {
    let stem = unit
        .strip_prefix("local-ai-")
        .and_then(|value| value.strip_suffix(".scope"))
        .ok_or(CgroupScopeError::InvalidUnitName)?;
    if stem.is_empty()
        || unit.len() > 128
        || stem.starts_with('-')
        || stem.ends_with('-')
        || stem
            .bytes()
            .any(|byte| !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
    {
        return Err(CgroupScopeError::InvalidUnitName);
    }
    Ok(())
}

fn validate_cgroup_path(path: &Path) -> Result<(), CgroupScopeError> {
    let Some(text) = path.to_str() else {
        return Err(CgroupScopeError::InvalidExpectedCgroupPath);
    };
    if text.len() > 4096
        || text.as_bytes().contains(&0)
        || !path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
        || path.file_name().is_none()
    {
        return Err(CgroupScopeError::InvalidExpectedCgroupPath);
    }
    Ok(())
}

fn validate_limits(
    memory_high_bytes: u64,
    memory_max_bytes: u64,
    memory_swap_max_bytes: u64,
    tasks_max: u32,
    cpu_weight: Option<u16>,
) -> Result<(), CgroupScopeError> {
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&memory_high_bytes)
        || !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&memory_max_bytes)
        || memory_high_bytes > memory_max_bytes
        || memory_swap_max_bytes > MAX_MEMORY_BYTES
    {
        return Err(CgroupScopeError::InvalidMemoryLimits);
    }
    if !(4..=65_535).contains(&tasks_max) {
        return Err(CgroupScopeError::InvalidTasksMax);
    }
    if cpu_weight.is_some_and(|weight| !(1..=10_000).contains(&weight)) {
        return Err(CgroupScopeError::InvalidCpuWeight);
    }
    Ok(())
}

fn canonical_executable(path: &Path, kind: &'static str) -> Result<PathBuf, CgroupScopeError> {
    if !path.is_absolute() {
        return Err(CgroupScopeError::InvalidExecutable { kind });
    }
    let canonical = fs::canonicalize(path)
        .map_err(|source| CgroupScopeError::InspectExecutable { kind, source })?;
    if canonical != path {
        return Err(CgroupScopeError::NonCanonicalExecutable { kind, canonical });
    }
    let metadata = fs::metadata(path)
        .map_err(|source| CgroupScopeError::InspectExecutable { kind, source })?;
    if !metadata.is_file() {
        return Err(CgroupScopeError::InvalidExecutable { kind });
    }
    Ok(canonical)
}

fn validate_arguments(arguments: &[OsString]) -> Result<(), CgroupScopeError> {
    if arguments.len() > MAX_ARGUMENTS {
        return Err(CgroupScopeError::ArgumentsTooLarge);
    }
    let mut bytes = 0_usize;
    for argument in arguments {
        if argument.as_os_str().as_bytes().contains(&0) {
            return Err(CgroupScopeError::ArgumentsTooLarge);
        }
        bytes = bytes
            .checked_add(argument.as_os_str().as_bytes().len())
            .and_then(|value| value.checked_add(1))
            .ok_or(CgroupScopeError::ArgumentsTooLarge)?;
        if bytes > MAX_ARGUMENT_BYTES {
            return Err(CgroupScopeError::ArgumentsTooLarge);
        }
    }
    Ok(())
}

fn parse_unified_membership(contents: &[u8]) -> Result<PathBuf, CgroupScopeError> {
    let text =
        std::str::from_utf8(contents).map_err(|_| CgroupScopeError::InvalidCgroupMembership)?;
    let mut unified = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            if unified.is_some() {
                return Err(CgroupScopeError::InvalidCgroupMembership);
            }
            if path.as_bytes().contains(&0) {
                return Err(CgroupScopeError::InvalidCgroupMembership);
            }
            let parsed = PathBuf::from(path);
            if !parsed.is_absolute()
                || parsed.components().any(|component| {
                    !matches!(component, Component::RootDir | Component::Normal(_))
                })
            {
                return Err(CgroupScopeError::InvalidCgroupMembership);
            }
            unified = Some(parsed);
        }
    }
    unified.ok_or(CgroupScopeError::InvalidCgroupMembership)
}

fn read_bounded(path: &Path, kind: &'static str) -> Result<Vec<u8>, CgroupScopeError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| CgroupScopeError::InspectFile { kind, source })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CgroupScopeError::InvalidFileType { kind });
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|source| CgroupScopeError::InspectFile { kind, source })?
        .take(MAX_CGROUP_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CgroupScopeError::InspectFile { kind, source })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CGROUP_FILE_BYTES {
        return Err(CgroupScopeError::ControllerFileTooLarge { kind });
    }
    Ok(bytes)
}

fn read_number(path: &Path, kind: &'static str) -> Result<u64, CgroupScopeError> {
    let bytes = read_bounded(path, kind)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CgroupScopeError::InvalidControllerValue { kind })?;
    let value = text
        .strip_suffix('\n')
        .unwrap_or(text)
        .parse::<u64>()
        .map_err(|_| CgroupScopeError::InvalidControllerValue { kind })?;
    Ok(value)
}

fn read_events(path: &Path, kind: &'static str) -> Result<BTreeMap<String, u64>, CgroupScopeError> {
    let bytes = read_bounded(path, kind)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CgroupScopeError::InvalidControllerValue { kind })?;
    let mut events = BTreeMap::new();
    for line in text.lines() {
        let (name, value) = line
            .split_once(' ')
            .ok_or(CgroupScopeError::InvalidControllerValue { kind })?;
        if name.is_empty()
            || name
                .bytes()
                .any(|byte| !(byte.is_ascii_lowercase() || byte == b'_'))
            || value.is_empty()
            || value.bytes().any(|byte| !byte.is_ascii_digit())
        {
            return Err(CgroupScopeError::InvalidControllerValue { kind });
        }
        let value = value
            .parse::<u64>()
            .map_err(|_| CgroupScopeError::InvalidControllerValue { kind })?;
        if events.insert(name.to_owned(), value).is_some() {
            return Err(CgroupScopeError::InvalidControllerValue { kind });
        }
    }
    Ok(events)
}

fn verify_limit(kind: &'static str, expected: u64, actual: u64) -> Result<(), CgroupScopeError> {
    if expected != actual {
        return Err(CgroupScopeError::EffectiveLimitMismatch {
            kind,
            expected,
            actual,
        });
    }
    Ok(())
}

fn verify_requested_limits(
    expected: RequestedLimits,
    observed: RequestedLimits,
) -> Result<(), CgroupScopeError> {
    verify_limit("memory.high", expected.memory_high, observed.memory_high)?;
    verify_limit("memory.max", expected.memory_max, observed.memory_max)?;
    verify_limit("memory.swap.max", expected.swap_max, observed.swap_max)?;
    verify_limit(
        "pids.max",
        u64::from(expected.tasks_max),
        u64::from(observed.tasks_max),
    )?;
    if let (Some(expected), Some(actual)) = (expected.cpu_weight, observed.cpu_weight) {
        verify_limit("cpu.weight", u64::from(expected), u64::from(actual))?;
    }
    Ok(())
}

fn current_unix_milliseconds() -> Result<u64, CgroupScopeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CgroupScopeError::InvalidSystemClock)?
        .as_millis()
        .try_into()
        .map_err(|_| CgroupScopeError::InvalidSystemClock)
}

#[derive(Debug, Error)]
pub enum CgroupScopeError {
    #[error("cgroup scope policy version {actual} is unsupported")]
    UnsupportedVersion { actual: u32 },
    #[error("cgroup scope unit name is invalid")]
    InvalidUnitName,
    #[error("expected cgroup path must be bounded, absolute, UTF-8, and traversal-free")]
    InvalidExpectedCgroupPath,
    #[error("cgroup memory limits are invalid")]
    InvalidMemoryLimits,
    #[error("cgroup tasks_max must be between 4 and 65535")]
    InvalidTasksMax,
    #[error("scope runtime_max_seconds must be between 1 and 604800")]
    InvalidRuntimeMaxSeconds,
    #[error("cgroup CPU weight must be between 1 and 10000")]
    InvalidCpuWeight,
    #[error("{kind} must be an absolute canonical regular file")]
    InvalidExecutable { kind: &'static str },
    #[error("{kind} is noncanonical and resolves to {canonical:?}")]
    NonCanonicalExecutable {
        kind: &'static str,
        canonical: PathBuf,
    },
    #[error("cannot inspect {kind}: {source}")]
    InspectExecutable {
        kind: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("child argument count or aggregate bytes exceed the bounded command contract")]
    ArgumentsTooLarge,
    #[error("process ID must be nonzero")]
    InvalidProcessId,
    #[error(transparent)]
    ProcessIdentity(#[from] ProcessIdentityError),
    #[error("process cgroup membership is not a valid unified cgroup v2 path")]
    InvalidCgroupMembership,
    #[error("process belongs to unexpected cgroup {actual:?}")]
    UnexpectedCgroupMembership { actual: PathBuf },
    #[error("cgroup root is noncanonical and resolves to {canonical:?}")]
    NonCanonicalCgroupRoot { canonical: PathBuf },
    #[error("process cgroup path is noncanonical: {actual:?}")]
    NonCanonicalCgroupPath { actual: PathBuf },
    #[error("cannot inspect {kind}: {source}")]
    InspectFile {
        kind: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot configure {kind}: {source}")]
    ConfigureFile {
        kind: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{kind} is not a regular non-symlink file")]
    InvalidFileType { kind: &'static str },
    #[error("{kind} exceeds the bounded cgroup file size")]
    ControllerFileTooLarge { kind: &'static str },
    #[error("{kind} contains an invalid controller value")]
    InvalidControllerValue { kind: &'static str },
    #[error("{kind} effective value {actual} does not match requested value {expected}")]
    EffectiveLimitMismatch {
        kind: &'static str,
        expected: u64,
        actual: u64,
    },
    #[error("{kind} lacks required counter {counter}")]
    MissingEventCounter {
        kind: &'static str,
        counter: &'static str,
    },
    #[error("process moved to a different cgroup during verification")]
    CgroupMembershipChanged,
    #[error("system clock cannot be represented in the cgroup receipt")]
    InvalidSystemClock,
}

#[cfg(test)]
mod tests {
    use super::{
        CGROUP_SCOPE_POLICY_VERSION, CgroupScopeError, CgroupScopePolicy, parse_unified_membership,
        read_events, systemd_scope_command, systemd_scope_command_with_runtime_max,
    };
    use std::ffi::OsString;
    use std::fs;
    use std::path::Path;

    fn policy() -> CgroupScopePolicy {
        CgroupScopePolicy {
            version: CGROUP_SCOPE_POLICY_VERSION,
            unit_name: "local-ai-fixture-1.scope".to_owned(),
            memory_high_bytes: 48 * 1024 * 1024,
            memory_max_bytes: 64 * 1024 * 1024,
            memory_swap_max_bytes: 0,
            tasks_max: 16,
            cpu_weight: Some(100),
        }
    }

    #[test]
    fn command_is_argument_safe_and_deterministic() {
        let command = systemd_scope_command(
            Path::new("/usr/bin/systemd-run"),
            &policy(),
            Path::new("/usr/bin/true"),
            &[OsString::from("--not-a-systemd-option")],
        )
        .expect("valid systemd scope command");
        assert_eq!(command.program, Path::new("/usr/bin/systemd-run"));
        let separator = command
            .arguments
            .iter()
            .position(|argument| argument == "--")
            .expect("option separator");
        assert_eq!(command.arguments[separator + 1], "/usr/bin/true");
        assert_eq!(command.arguments[separator + 2], "--not-a-systemd-option");
        assert!(
            command
                .arguments
                .iter()
                .any(|argument| argument == "MemoryMax=67108864")
        );
        assert!(
            command
                .arguments
                .iter()
                .any(|argument| argument == "CPUWeight=100")
        );
        assert!(
            !command
                .arguments
                .iter()
                .any(|argument| argument.to_string_lossy().starts_with("RuntimeMaxSec="))
        );

        let bounded = systemd_scope_command_with_runtime_max(
            Path::new("/usr/bin/systemd-run"),
            &policy(),
            20,
            Path::new("/usr/bin/true"),
            &[],
        )
        .expect("valid bounded systemd scope command");
        assert!(
            bounded
                .arguments
                .iter()
                .any(|argument| argument == "RuntimeMaxSec=20s")
        );
        assert!(matches!(
            systemd_scope_command_with_runtime_max(
                Path::new("/usr/bin/systemd-run"),
                &policy(),
                0,
                Path::new("/usr/bin/true"),
                &[],
            ),
            Err(CgroupScopeError::InvalidRuntimeMaxSeconds)
        ));
    }

    #[test]
    fn unsafe_units_and_limits_fail_before_launch() {
        let mut invalid = policy();
        invalid.unit_name = "--property=MemoryMax=infinity".to_owned();
        assert!(matches!(
            invalid.validate(),
            Err(CgroupScopeError::InvalidUnitName)
        ));
        invalid = policy();
        invalid.memory_high_bytes = invalid.memory_max_bytes + 1;
        assert!(matches!(
            invalid.validate(),
            Err(CgroupScopeError::InvalidMemoryLimits)
        ));
        invalid = policy();
        invalid.tasks_max = 1;
        assert!(matches!(
            invalid.validate(),
            Err(CgroupScopeError::InvalidTasksMax)
        ));
    }

    #[test]
    fn unified_membership_parser_rejects_ambiguity_and_traversal() {
        let valid =
            parse_unified_membership(b"0::/user.slice/user-1000.slice/local-ai-fixture-1.scope\n")
                .expect("valid unified membership");
        assert_eq!(
            valid,
            Path::new("/user.slice/user-1000.slice/local-ai-fixture-1.scope")
        );
        assert!(parse_unified_membership(b"1:name=/legacy\n").is_err());
        assert!(parse_unified_membership(b"0::/safe\n0::/duplicate\n").is_err());
        assert!(parse_unified_membership(b"0::/safe/../escape\n").is_err());
        assert!(parse_unified_membership(b"0::relative\n").is_err());
        assert!(parse_unified_membership(b"0::/bad\0name\n").is_err());
    }

    #[test]
    fn event_parser_is_bounded_strict_and_forward_compatible() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let events_path = temporary.path().join("events");
        fs::write(&events_path, b"high 2\noom_kill 1\nfuture_counter 9\n")
            .expect("write event fixture");
        let events = read_events(&events_path, "fixture").expect("valid events");
        assert_eq!(events["future_counter"], 9);

        fs::write(&events_path, b"oom 1\noom 2\n").expect("write duplicate fixture");
        assert!(read_events(&events_path, "fixture").is_err());
        fs::write(&events_path, b"oom max\n").expect("write malformed fixture");
        assert!(read_events(&events_path, "fixture").is_err());
        fs::write(&events_path, vec![b'x'; 64 * 1024 + 1]).expect("write oversized fixture");
        assert!(matches!(
            read_events(&events_path, "fixture"),
            Err(CgroupScopeError::ControllerFileTooLarge { .. })
        ));
    }
}
