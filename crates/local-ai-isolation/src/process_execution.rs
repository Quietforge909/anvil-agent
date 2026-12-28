use crate::process_identity::{ProcessGuard, ProcessIdentityError, read_bounded_proc_file};
use crate::{EnvironmentVariable, FilesystemIdentity, SandboxPolicy};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PROCESS_EXECUTION_RECEIPT_VERSION: u32 = 1;
const SANDBOX_POLICY_VERSION: u32 = 1;
const MAX_ARGUMENTS: usize = 1_024;
const MAX_ENVIRONMENT: usize = 256;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_PATH_BYTES: usize = 4_096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProcessExecutionReceipt {
    pub version: u32,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub observed_unix_milliseconds: u64,
    pub executable_path: PathBuf,
    pub executable_identity: FilesystemIdentity,
    pub arguments: Vec<String>,
    pub environment: Vec<EnvironmentVariable>,
    pub current_directory: PathBuf,
    pub current_directory_identity: FilesystemIdentity,
    pub command_line_sha256: String,
    pub initial_environment_sha256: String,
}

/// Verify the final executable, argument vector, initial environment, and
/// working directory of a live sandboxed process.
///
/// This is a point-in-time receipt. Linux exposes `cmdline` from mutable
/// process memory, so the executable inode and pidfd-bound lifetime checks are
/// retained separately and callers must not treat the argument observation as
/// a permanent kernel-enforced property.
///
/// # Errors
///
/// Returns [`ProcessExecutionError`] if the expected policy is invalid, the
/// process changes lifetime, proc data is malformed or mismatched, the final
/// executable is not the expected inode, or the working directory differs.
pub fn verify_process_execution(
    policy: &SandboxPolicy,
    process_id: u32,
    expected_start_time_ticks: u64,
) -> Result<ProcessExecutionReceipt, ProcessExecutionError> {
    validate_policy(policy)?;
    let guard = ProcessGuard::open(process_id)?;
    if guard.start_time_ticks() != expected_start_time_ticks {
        return Err(ProcessExecutionError::ProcessLifetimeMismatch);
    }

    let proc_root = PathBuf::from(format!("/proc/{process_id}/root"));
    let expected_executable_path = inside_process_root(&proc_root, &policy.program)?;
    let expected_directory_path = inside_process_root(&proc_root, &policy.current_directory)?;
    let executable_link = PathBuf::from(format!("/proc/{process_id}/exe"));
    let directory_link = PathBuf::from(format!("/proc/{process_id}/cwd"));

    let (executable_file, executable_identity) =
        open_identity(&executable_link, "process executable")?;
    let (expected_executable_file, expected_executable_identity) =
        open_identity(&expected_executable_path, "expected executable")?;
    if executable_identity.file_type != "regular"
        || executable_identity != expected_executable_identity
    {
        return Err(ProcessExecutionError::ExecutableMismatch);
    }

    let executable_path = read_utf8_link(&executable_link, "process executable")?;
    if executable_path != policy.program {
        return Err(ProcessExecutionError::ExecutablePathMismatch {
            expected: policy.program.clone(),
            actual: executable_path,
        });
    }

    let (directory_file, current_directory_identity) =
        open_identity(&directory_link, "process working directory")?;
    let (expected_directory_file, expected_directory_identity) =
        open_identity(&expected_directory_path, "expected working directory")?;
    if current_directory_identity.file_type != "directory"
        || current_directory_identity != expected_directory_identity
    {
        return Err(ProcessExecutionError::WorkingDirectoryMismatch);
    }
    let current_directory = read_utf8_link(&directory_link, "process working directory")?;
    if current_directory != policy.current_directory {
        return Err(ProcessExecutionError::WorkingDirectoryPathMismatch {
            expected: policy.current_directory.clone(),
            actual: current_directory,
        });
    }

    let process_inputs = verify_process_inputs(policy, process_id)?;

    verify_pinned_identity(
        &executable_link,
        &executable_file,
        &executable_identity,
        "process executable",
    )?;
    verify_pinned_identity(
        &expected_executable_path,
        &expected_executable_file,
        &expected_executable_identity,
        "expected executable",
    )?;
    verify_pinned_identity(
        &directory_link,
        &directory_file,
        &current_directory_identity,
        "process working directory",
    )?;
    verify_pinned_identity(
        &expected_directory_path,
        &expected_directory_file,
        &expected_directory_identity,
        "expected working directory",
    )?;
    if read_utf8_link(&executable_link, "process executable")? != policy.program
        || read_utf8_link(&directory_link, "process working directory")? != policy.current_directory
    {
        return Err(ProcessExecutionError::ProcessStateChanged);
    }
    guard.checkpoint()?;

    Ok(ProcessExecutionReceipt {
        version: PROCESS_EXECUTION_RECEIPT_VERSION,
        process_id,
        process_start_time_ticks: guard.start_time_ticks(),
        observed_unix_milliseconds: current_unix_milliseconds()?,
        executable_path: policy.program.clone(),
        executable_identity,
        arguments: process_inputs.arguments,
        environment: process_inputs
            .environment
            .into_iter()
            .map(|(name, value)| EnvironmentVariable { name, value })
            .collect(),
        current_directory: policy.current_directory.clone(),
        current_directory_identity,
        command_line_sha256: lower_hex(&Sha256::digest(&process_inputs.command_line)),
        initial_environment_sha256: lower_hex(&Sha256::digest(&process_inputs.environment_bytes)),
    })
}

struct VerifiedProcessInputs {
    command_line: Vec<u8>,
    arguments: Vec<String>,
    environment_bytes: Vec<u8>,
    environment: BTreeMap<String, String>,
}

fn verify_process_inputs(
    policy: &SandboxPolicy,
    process_id: u32,
) -> Result<VerifiedProcessInputs, ProcessExecutionError> {
    let command_line_path = PathBuf::from(format!("/proc/{process_id}/cmdline"));
    let command_line = read_bounded_proc_file(&command_line_path, "process command line")?;
    let arguments = parse_command_line(&command_line)?;
    let mut expected_arguments = Vec::with_capacity(policy.arguments.len() + 1);
    expected_arguments.push(path_text(&policy.program, "program")?.to_owned());
    expected_arguments.extend(policy.arguments.iter().cloned());
    if arguments != expected_arguments {
        return Err(ProcessExecutionError::ArgumentsMismatch);
    }

    let environment_path = PathBuf::from(format!("/proc/{process_id}/environ"));
    let environment_bytes =
        read_bounded_proc_file(&environment_path, "process initial environment")?;
    let environment = parse_environment(&environment_bytes)?;
    let expected_environment = normalized_environment(&policy.environment)?;
    if environment != expected_environment {
        return Err(ProcessExecutionError::EnvironmentMismatch);
    }

    Ok(VerifiedProcessInputs {
        command_line,
        arguments,
        environment_bytes,
        environment,
    })
}

fn validate_policy(policy: &SandboxPolicy) -> Result<(), ProcessExecutionError> {
    if policy.version != SANDBOX_POLICY_VERSION {
        return Err(ProcessExecutionError::InvalidPolicy(
            "unsupported sandbox policy version",
        ));
    }
    validate_absolute_path(&policy.program, false)?;
    validate_absolute_path(&policy.current_directory, true)?;
    if policy.arguments.len() > MAX_ARGUMENTS || policy.environment.len() > MAX_ENVIRONMENT {
        return Err(ProcessExecutionError::InvalidPolicy(
            "execution policy contains too many arguments or environment variables",
        ));
    }
    let argument_bytes = policy.arguments.iter().try_fold(0_usize, |total, value| {
        if value.as_bytes().contains(&0) {
            return Err(ProcessExecutionError::InvalidPolicy(
                "argument contains NUL",
            ));
        }
        total
            .checked_add(value.len())
            .ok_or(ProcessExecutionError::InvalidPolicy(
                "argument byte count overflow",
            ))
    })?;
    if argument_bytes > MAX_TEXT_BYTES {
        return Err(ProcessExecutionError::InvalidPolicy(
            "arguments exceed 1 MiB",
        ));
    }
    normalized_environment(&policy.environment)?;
    Ok(())
}

fn validate_absolute_path(path: &Path, allow_root: bool) -> Result<(), ProcessExecutionError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || (!allow_root && path == Path::new("/"))
        || bytes.len() > MAX_PATH_BYTES
        || path.to_str().is_none()
        || bytes.contains(&0)
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(ProcessExecutionError::InvalidPolicy(
            "execution paths must be bounded absolute normalized UTF-8 paths",
        ));
    }
    Ok(())
}

fn inside_process_root(root: &Path, path: &Path) -> Result<PathBuf, ProcessExecutionError> {
    let relative = path
        .strip_prefix(Path::new("/"))
        .map_err(|_| ProcessExecutionError::InvalidPolicy("execution path is not absolute"))?;
    Ok(root.join(relative))
}

fn open_identity(
    path: &Path,
    kind: &'static str,
) -> Result<(File, FilesystemIdentity), ProcessExecutionError> {
    let file =
        File::open(path).map_err(|source| ProcessExecutionError::Inspect { kind, source })?;
    let metadata = file
        .metadata()
        .map_err(|source| ProcessExecutionError::Inspect { kind, source })?;
    let identity = filesystem_identity(&metadata)?;
    Ok((file, identity))
}

fn verify_pinned_identity(
    path: &Path,
    pinned: &File,
    expected: &FilesystemIdentity,
    kind: &'static str,
) -> Result<(), ProcessExecutionError> {
    let pinned_identity = filesystem_identity(
        &pinned
            .metadata()
            .map_err(|source| ProcessExecutionError::Inspect { kind, source })?,
    )?;
    let current =
        fs::metadata(path).map_err(|source| ProcessExecutionError::Inspect { kind, source })?;
    if &pinned_identity != expected || filesystem_identity(&current)? != *expected {
        return Err(ProcessExecutionError::ProcessStateChanged);
    }
    Ok(())
}

fn filesystem_identity(metadata: &Metadata) -> Result<FilesystemIdentity, ProcessExecutionError> {
    let file_type = if metadata.is_file() {
        "regular"
    } else if metadata.is_dir() {
        "directory"
    } else {
        return Err(ProcessExecutionError::UnexpectedFileType);
    };
    Ok(FilesystemIdentity {
        device_id: metadata.dev(),
        inode: metadata.ino(),
        file_type: file_type.to_owned(),
    })
}

fn read_utf8_link(path: &Path, kind: &'static str) -> Result<PathBuf, ProcessExecutionError> {
    let target =
        fs::read_link(path).map_err(|source| ProcessExecutionError::Inspect { kind, source })?;
    if target.to_str().is_none() {
        return Err(ProcessExecutionError::InvalidLinkTarget { kind });
    }
    Ok(target)
}

fn parse_command_line(bytes: &[u8]) -> Result<Vec<String>, ProcessExecutionError> {
    let entries = parse_nul_entries(bytes, false, "command line")?;
    entries
        .into_iter()
        .map(|entry| {
            std::str::from_utf8(entry)
                .map(ToOwned::to_owned)
                .map_err(|_| ProcessExecutionError::InvalidProcData {
                    kind: "command line",
                })
        })
        .collect()
}

fn parse_environment(bytes: &[u8]) -> Result<BTreeMap<String, String>, ProcessExecutionError> {
    let mut environment = BTreeMap::new();
    for entry in parse_nul_entries(bytes, true, "initial environment")? {
        let Some(separator) = entry.iter().position(|byte| *byte == b'=') else {
            return Err(ProcessExecutionError::InvalidProcData {
                kind: "initial environment",
            });
        };
        let name = std::str::from_utf8(&entry[..separator]).map_err(|_| {
            ProcessExecutionError::InvalidProcData {
                kind: "initial environment",
            }
        })?;
        let value = std::str::from_utf8(&entry[separator + 1..]).map_err(|_| {
            ProcessExecutionError::InvalidProcData {
                kind: "initial environment",
            }
        })?;
        if !valid_environment_name(name)
            || environment
                .insert(name.to_owned(), value.to_owned())
                .is_some()
        {
            return Err(ProcessExecutionError::InvalidProcData {
                kind: "initial environment",
            });
        }
    }
    Ok(environment)
}

fn parse_nul_entries<'a>(
    bytes: &'a [u8],
    allow_empty: bool,
    kind: &'static str,
) -> Result<Vec<&'a [u8]>, ProcessExecutionError> {
    let body = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if body.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err(ProcessExecutionError::InvalidProcData { kind })
        };
    }
    let entries = body.split(|byte| *byte == 0).collect::<Vec<_>>();
    if entries.iter().any(|entry| entry.is_empty()) {
        return Err(ProcessExecutionError::InvalidProcData { kind });
    }
    Ok(entries)
}

fn normalized_environment(
    values: &[EnvironmentVariable],
) -> Result<BTreeMap<String, String>, ProcessExecutionError> {
    let mut environment = BTreeMap::new();
    let mut bytes = 0_usize;
    for variable in values {
        if !valid_environment_name(&variable.name) || variable.value.as_bytes().contains(&0) {
            return Err(ProcessExecutionError::InvalidPolicy(
                "environment contains an invalid name or NUL",
            ));
        }
        bytes = bytes
            .checked_add(variable.name.len())
            .and_then(|value| value.checked_add(variable.value.len()))
            .ok_or(ProcessExecutionError::InvalidPolicy(
                "environment byte count overflow",
            ))?;
        if environment
            .insert(variable.name.clone(), variable.value.clone())
            .is_some()
        {
            return Err(ProcessExecutionError::InvalidPolicy(
                "environment names must be unique",
            ));
        }
    }
    if bytes > MAX_TEXT_BYTES {
        return Err(ProcessExecutionError::InvalidPolicy(
            "environment exceeds 1 MiB",
        ));
    }
    Ok(environment)
}

fn valid_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn path_text<'a>(path: &'a Path, kind: &'static str) -> Result<&'a str, ProcessExecutionError> {
    path.to_str()
        .ok_or(ProcessExecutionError::InvalidPolicy(kind))
}

fn current_unix_milliseconds() -> Result<u64, ProcessExecutionError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProcessExecutionError::ClockBeforeEpoch)?;
    u64::try_from(duration.as_millis()).map_err(|_| ProcessExecutionError::ClockOverflow)
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[derive(Debug, Error)]
pub enum ProcessExecutionError {
    #[error("invalid effective execution policy: {0}")]
    InvalidPolicy(&'static str),
    #[error(transparent)]
    ProcessIdentity(#[from] ProcessIdentityError),
    #[error("process lifetime does not match the admitted receipt")]
    ProcessLifetimeMismatch,
    #[error("cannot inspect {kind}: {source}")]
    Inspect {
        kind: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{kind} has a non-UTF-8 link target")]
    InvalidLinkTarget { kind: &'static str },
    #[error("{kind} is malformed or outside the bounded execution contract")]
    InvalidProcData { kind: &'static str },
    #[error("the effective executable inode does not match the admitted program")]
    ExecutableMismatch,
    #[error("effective executable path differs: expected {expected}, observed {actual}")]
    ExecutablePathMismatch { expected: PathBuf, actual: PathBuf },
    #[error("the effective working-directory inode does not match the admitted directory")]
    WorkingDirectoryMismatch,
    #[error("effective working directory differs: expected {expected}, observed {actual}")]
    WorkingDirectoryPathMismatch { expected: PathBuf, actual: PathBuf },
    #[error("effective arguments differ from the admitted argument vector")]
    ArgumentsMismatch,
    #[error("effective initial environment differs from the admitted environment")]
    EnvironmentMismatch,
    #[error("an executable or working-directory path has an unexpected file type")]
    UnexpectedFileType,
    #[error("effective process state changed while it was being inspected")]
    ProcessStateChanged,
    #[error("system clock is before the Unix epoch")]
    ClockBeforeEpoch,
    #[error("millisecond timestamp exceeds the receipt representation")]
    ClockOverflow,
}

#[cfg(test)]
mod tests {
    use super::{
        ProcessExecutionError, parse_command_line, parse_environment, verify_process_execution,
    };
    use crate::{EnvironmentVariable, LandlockAbi, SandboxPolicy, SeccompProfile};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    fn policy(arguments: Vec<String>, environment: Vec<EnvironmentVariable>) -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            landlock_abi: LandlockAbi::V4,
            seccomp_profile: SeccompProfile::InferenceOfflineV1,
            read_only: vec![PathBuf::from("/")],
            read_write: Vec::new(),
            device_ioctl: Vec::new(),
            device_read_write: Vec::new(),
            program: PathBuf::from("/usr/bin/sleep"),
            arguments,
            environment,
            current_directory: PathBuf::from("/"),
        }
    }

    fn wait_for_exact_sleep_exec(process_id: u32) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let process_root = PathBuf::from(format!("/proc/{process_id}"));
        loop {
            let exact_executable = fs::read_link(process_root.join("exe"))
                .is_ok_and(|path| path == Path::new("/usr/bin/sleep"));
            let command_line_ready =
                fs::read(process_root.join("cmdline")).is_ok_and(|bytes| !bytes.is_empty());
            if exact_executable && command_line_ready {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "fixture process did not reach its exact exec boundary"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn parsers_reject_ambiguous_nul_and_environment_records() {
        assert_eq!(
            parse_command_line(b"/usr/bin/sleep\0").expect("valid command line"),
            vec!["/usr/bin/sleep".to_owned()]
        );
        assert!(parse_command_line(b"/usr/bin/sleep\0\0").is_err());
        assert_eq!(
            parse_environment(b"A=1\0B=x=y\0").expect("valid environment")["B"],
            "x=y"
        );
        assert!(parse_environment(b"A=1\0A=2\0").is_err());
        assert!(parse_environment(b"MISSING_SEPARATOR\0").is_err());
    }

    #[test]
    fn live_receipt_matches_exact_exec_and_rejects_drift() {
        let environment = vec![EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "C".to_owned(),
        }];
        let expected = policy(vec!["30".to_owned()], environment);
        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("launch exact process fixture");
        let process_id = child.id();
        wait_for_exact_sleep_exec(process_id);
        let start_time = crate::process_identity::ProcessGuard::open(process_id)
            .expect("pin fixture process")
            .start_time_ticks();
        let receipt = verify_process_execution(&expected, process_id, start_time);
        let mut drifted = expected;
        drifted.arguments[0] = "31".to_owned();
        let rejects_drift = matches!(
            verify_process_execution(&drifted, process_id, start_time),
            Err(ProcessExecutionError::ArgumentsMismatch)
        );
        child.kill().expect("terminate exact process fixture");
        child.wait().expect("reap exact process fixture");

        let receipt = receipt.expect("exact process receives receipt");
        assert_eq!(receipt.executable_path, PathBuf::from("/usr/bin/sleep"));
        assert_eq!(receipt.arguments, ["/usr/bin/sleep", "30"]);
        assert_eq!(receipt.environment.len(), 1);
        assert!(rejects_drift);
    }
}
