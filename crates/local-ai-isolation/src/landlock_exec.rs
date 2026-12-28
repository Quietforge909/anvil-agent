use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

use crate::seccomp::{self, SeccompProfile, SeccompStatus};

const POLICY_VERSION: u32 = 1;
const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_READ_ONLY_ROOTS: usize = 64;
const MAX_READ_WRITE_ROOTS: usize = 32;
const MAX_IOCTL_DEVICES: usize = 16;
const MAX_ARGUMENTS: usize = 1024;
const MAX_ENVIRONMENT: usize = 256;
const MAX_TEXT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum LandlockAbi {
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
}

impl TryFrom<u8> for LandlockAbi {
    type Error = SandboxError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            4 => Ok(Self::V4),
            5 => Ok(Self::V5),
            6 => Ok(Self::V6),
            7 => Ok(Self::V7),
            8 => Ok(Self::V8),
            9 => Ok(Self::V9),
            _ => Err(SandboxError::InvalidPolicy(
                "landlock_abi must be an explicitly supported value from 4 through 9",
            )),
        }
    }
}

impl From<LandlockAbi> for u8 {
    fn from(value: LandlockAbi) -> Self {
        match value {
            LandlockAbi::V4 => 4,
            LandlockAbi::V5 => 5,
            LandlockAbi::V6 => 6,
            LandlockAbi::V7 => 7,
            LandlockAbi::V8 => 8,
            LandlockAbi::V9 => 9,
        }
    }
}

impl From<LandlockAbi> for ABI {
    fn from(value: LandlockAbi) -> Self {
        match value {
            LandlockAbi::V4 => Self::V4,
            LandlockAbi::V5 => Self::V5,
            LandlockAbi::V6 => Self::V6,
            LandlockAbi::V7 => Self::V7,
            LandlockAbi::V8 => Self::V8,
            LandlockAbi::V9 => Self::V9,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentVariable {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPolicy {
    pub version: u32,
    pub landlock_abi: LandlockAbi,
    pub seccomp_profile: SeccompProfile,
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    pub device_ioctl: Vec<PathBuf>,
    #[serde(default)]
    pub device_read_write: Vec<PathBuf>,
    pub program: PathBuf,
    pub arguments: Vec<String>,
    pub environment: Vec<EnvironmentVariable>,
    pub current_directory: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    Enforced,
    NotRequested,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PrivateLoopbackStatus {
    pub outer_namespace_inode: u64,
    pub receipt: crate::network_namespace::NetworkNamespaceReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IsolationStatus {
    pub requested_abi: u8,
    pub effective_abi: u8,
    pub kernel_abi: Option<i32>,
    pub no_new_privileges: Enforcement,
    pub filesystem: Enforcement,
    pub tcp_bind_denied_by_default: Enforcement,
    pub tcp_connect_denied_by_default: Enforcement,
    pub seccomp: SeccompStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_loopback_network: Option<PrivateLoopbackStatus>,
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("private network namespace enforcement failed: {0}")]
    PrivateNetwork(String),
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("invalid sandbox path {path}: {reason}")]
    InvalidPath { path: PathBuf, reason: &'static str },
    #[error("sandbox policy I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("sandbox policy JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Landlock enforcement failed: {0}")]
    Landlock(String),
    #[error("seccomp enforcement failed: {0}")]
    Seccomp(String),
    #[error("sandboxed program exec failed: {0}")]
    Exec(io::Error),
}

struct ResolvedPolicy {
    landlock_abi: LandlockAbi,
    seccomp_profile: SeccompProfile,
    read_only: Vec<PathBuf>,
    read_write: Vec<PathBuf>,
    device_ioctl: Vec<PathBuf>,
    device_read_write: Vec<PathBuf>,
    program: PathBuf,
    arguments: Vec<String>,
    environment: Vec<EnvironmentVariable>,
    current_directory: PathBuf,
}

/// Load one bounded, regular, non-symlink policy file.
///
/// # Errors
///
/// Returns [`SandboxError`] for unsafe file identity, excessive size, I/O, JSON,
/// or policy validation failures.
pub fn load_policy(path: &Path) -> Result<SandboxPolicy, SandboxError> {
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(SandboxError::InvalidPath {
            path: path.to_owned(),
            reason: "policy must be a regular non-symlink file",
        });
    }
    if before.len() > MAX_POLICY_BYTES as u64 {
        return Err(SandboxError::InvalidPolicy(
            "serialized policy exceeds 1 MiB",
        ));
    }
    let mut file = File::open(path)?;
    let after = file.metadata()?;
    if !same_file(&before, &after) {
        return Err(SandboxError::InvalidPath {
            path: path.to_owned(),
            reason: "policy identity changed while opening",
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    file.by_ref()
        .take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(SandboxError::InvalidPolicy(
            "serialized policy exceeds 1 MiB",
        ));
    }
    parse_policy(&bytes)
}

/// Parse and validate one bounded policy document without applying it.
///
/// # Errors
///
/// Returns [`SandboxError`] when the input is oversized, malformed, or violates
/// the canonical path and process policy contract.
pub fn parse_policy(bytes: &[u8]) -> Result<SandboxPolicy, SandboxError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(SandboxError::InvalidPolicy(
            "serialized policy exceeds 1 MiB",
        ));
    }
    let policy: SandboxPolicy = serde_json::from_slice(bytes)?;
    policy.resolve()?;
    Ok(policy)
}

/// Apply the filesystem and TCP restrictions to the calling thread/process.
///
/// # Errors
///
/// Returns [`SandboxError`] if validation, path opening, or complete hard
/// enforcement fails. The restriction is irreversible on success.
pub fn apply_policy(policy: &SandboxPolicy) -> Result<IsolationStatus, SandboxError> {
    let resolved = policy.resolve()?;
    apply_resolved(&resolved)
}

/// Apply the policy and replace the helper with the configured program.
///
/// # Errors
///
/// Returns [`SandboxError`] if the policy cannot be fully applied or `exec`
/// fails. Successful execution does not return.
pub fn execute(policy: &SandboxPolicy) -> Result<(), SandboxError> {
    let resolved = policy.resolve()?;
    apply_resolved(&resolved)?;
    let mut command = Command::new(&resolved.program);
    command
        .args(&resolved.arguments)
        .env_clear()
        .envs(
            resolved
                .environment
                .iter()
                .map(|entry| (&entry.name, &entry.value)),
        )
        .current_dir(&resolved.current_directory);
    Err(SandboxError::Exec(command.exec()))
}

impl SandboxPolicy {
    fn resolve(&self) -> Result<ResolvedPolicy, SandboxError> {
        self.validate_shape()?;

        let read_only = canonical_roots(&self.read_only, false)?;
        let read_write = canonical_roots(&self.read_write, true)?;
        let device_ioctl = canonical_ioctl_devices(&self.device_ioctl, self.landlock_abi)?;
        let device_read_write = canonical_devices(&self.device_read_write)?;
        if device_ioctl
            .iter()
            .any(|path| device_read_write.contains(path))
        {
            return Err(SandboxError::InvalidPolicy(
                "device paths cannot occur in both device classes",
            ));
        }
        if read_write.iter().any(|path| path == Path::new("/")) {
            return Err(SandboxError::InvalidPolicy(
                "filesystem root cannot be writable",
            ));
        }
        let program = canonical_exact(&self.program, "program path must be canonical")?;
        if !program.is_file() {
            return Err(SandboxError::InvalidPath {
                path: program,
                reason: "program must be a regular file",
            });
        }
        let current_directory = canonical_exact(
            &self.current_directory,
            "current directory path must be canonical",
        )?;
        if !current_directory.is_dir() {
            return Err(SandboxError::InvalidPath {
                path: current_directory,
                reason: "current directory must be a directory",
            });
        }
        if !is_under_any(&program, &read_only)
            || is_under_any(&program, &read_write)
            || !is_under_any_either(&current_directory, &read_only, &read_write)
        {
            return Err(SandboxError::InvalidPolicy(
                "program must be immutable and current directory must be accessible",
            ));
        }

        validate_arguments(&self.arguments)?;
        validate_environment(&self.environment)?;

        Ok(ResolvedPolicy {
            landlock_abi: self.landlock_abi,
            seccomp_profile: self.seccomp_profile,
            read_only,
            read_write,
            device_ioctl,
            device_read_write,
            program,
            arguments: self.arguments.clone(),
            environment: self.environment.clone(),
            current_directory,
        })
    }

    fn validate_shape(&self) -> Result<(), SandboxError> {
        if self.version != POLICY_VERSION {
            return Err(SandboxError::InvalidPolicy(
                "unsupported sandbox policy version",
            ));
        }
        if self.read_only.is_empty() || self.read_only.len() > MAX_READ_ONLY_ROOTS {
            return Err(SandboxError::InvalidPolicy(
                "read_only must contain between 1 and 64 roots",
            ));
        }
        if self.read_write.len() > MAX_READ_WRITE_ROOTS {
            return Err(SandboxError::InvalidPolicy(
                "read_write cannot contain more than 32 roots",
            ));
        }
        if self
            .device_ioctl
            .len()
            .checked_add(self.device_read_write.len())
            .is_none_or(|count| count > MAX_IOCTL_DEVICES)
        {
            return Err(SandboxError::InvalidPolicy(
                "device classes cannot contain more than 16 devices in aggregate",
            ));
        }
        if self.arguments.len() > MAX_ARGUMENTS {
            return Err(SandboxError::InvalidPolicy(
                "arguments cannot contain more than 1024 entries",
            ));
        }
        if self.environment.len() > MAX_ENVIRONMENT {
            return Err(SandboxError::InvalidPolicy(
                "environment cannot contain more than 256 entries",
            ));
        }
        Ok(())
    }
}

fn verify_private_loopback(profile: SeccompProfile) -> Result<Option<PrivateLoopbackStatus>, SandboxError> {
    let SeccompProfile::ApplicationPrivateLoopbackV1 { outer_namespace_inode } = profile else {
        return Ok(None);
    };
    let inner_namespace_inode = fs::metadata("/proc/self/ns/net")?.ino();
    if outer_namespace_inode == 0 || outer_namespace_inode == inner_namespace_inode {
        return Err(SandboxError::InvalidPolicy(
            "private loopback requires a distinct network namespace containing only lo",
        ));
    }
    let pid = std::process::id();
    let guard = crate::process_identity::ProcessGuard::open(pid)
        .map_err(|error| SandboxError::PrivateNetwork(error.to_string()))?;
    let receipt = crate::network_namespace::verify_network_namespace(pid, guard.start_time_ticks())
        .map_err(|error| SandboxError::PrivateNetwork(error.to_string()))?;
    if receipt.network_namespace_inode != inner_namespace_inode {
        return Err(SandboxError::InvalidPolicy("private network namespace changed"));
    }
    Ok(Some(PrivateLoopbackStatus { outer_namespace_inode, receipt }))
}

fn apply_resolved(policy: &ResolvedPolicy) -> Result<IsolationStatus, SandboxError> {
    let private_loopback_network = verify_private_loopback(policy.seccomp_profile)?;
    let abi = ABI::from(policy.landlock_abi);
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(landlock_error)?;
    if private_loopback_network.is_none() {
        ruleset = ruleset.handle_access(AccessNet::BindTcp).map_err(landlock_error)?
            .handle_access(AccessNet::ConnectTcp).map_err(landlock_error)?;
    }
    let mut created = ruleset.create().map_err(landlock_error)?;
    for path in &policy.read_only {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(landlock_error)?,
                read_only_access(path, abi),
            ))
            .map_err(landlock_error)?;
    }
    for path in &policy.read_write {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(landlock_error)?,
                AccessFs::from_all(abi),
            ))
            .map_err(landlock_error)?;
    }
    for path in &policy.device_ioctl {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(landlock_error)?,
                AccessFs::from_read(abi) | AccessFs::IoctlDev,
            ))
            .map_err(landlock_error)?;
    }
    for path in &policy.device_read_write {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(landlock_error)?,
                device_read_write_access(abi),
            ))
            .map_err(landlock_error)?;
    }
    let status = created.restrict_self().map_err(landlock_error)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(SandboxError::Landlock(format!(
            "partial or missing enforcement: {status:?}"
        )));
    }
    let LandlockStatus::Available {
        effective_abi,
        kernel_abi,
    } = status.landlock
    else {
        return Err(SandboxError::Landlock(format!(
            "Landlock is unavailable: {:?}",
            status.landlock
        )));
    };
    let seccomp = seccomp::apply(policy.seccomp_profile).map_err(SandboxError::Seccomp)?;
    Ok(IsolationStatus {
        requested_abi: policy.landlock_abi.into(),
        effective_abi: abi_number(effective_abi),
        kernel_abi,
        no_new_privileges: Enforcement::Enforced,
        filesystem: Enforcement::Enforced,
        tcp_bind_denied_by_default: if private_loopback_network.is_some() {
            Enforcement::NotRequested
        } else { Enforcement::Enforced },
        tcp_connect_denied_by_default: if private_loopback_network.is_some() {
            Enforcement::NotRequested
        } else { Enforcement::Enforced },
        seccomp,
        private_loopback_network,
    })
}

fn read_only_access(path: &Path, abi: ABI) -> BitFlags<AccessFs> {
    if path.is_dir() {
        AccessFs::from_read(abi)
    } else {
        AccessFs::Execute | AccessFs::ReadFile
    }
}

fn device_read_write_access(abi: ABI) -> BitFlags<AccessFs> {
    let access = AccessFs::ReadFile | AccessFs::WriteFile;
    if abi >= ABI::V5 {
        access | AccessFs::IoctlDev
    } else {
        access
    }
}

fn validate_arguments(arguments: &[String]) -> Result<(), SandboxError> {
    let bytes = arguments.iter().try_fold(0usize, |total, value| {
        if value.as_bytes().contains(&0) {
            return Err(SandboxError::InvalidPolicy("argument contains NUL"));
        }
        total
            .checked_add(value.len())
            .ok_or(SandboxError::InvalidPolicy("argument bytes overflow"))
    })?;
    if bytes > MAX_TEXT_BYTES {
        return Err(SandboxError::InvalidPolicy(
            "arguments exceed 1 MiB in aggregate",
        ));
    }
    Ok(())
}

fn validate_environment(environment: &[EnvironmentVariable]) -> Result<(), SandboxError> {
    let mut names = HashSet::with_capacity(environment.len());
    let bytes =
        environment
            .iter()
            .try_fold(0usize, |total, entry| -> Result<usize, SandboxError> {
                if !valid_environment_name(&entry.name) || !names.insert(entry.name.clone()) {
                    return Err(SandboxError::InvalidPolicy(
                        "environment names must be unique portable identifiers",
                    ));
                }
                if entry.value.as_bytes().contains(&0) {
                    return Err(SandboxError::InvalidPolicy(
                        "environment value contains NUL",
                    ));
                }
                total
                    .checked_add(entry.name.len())
                    .and_then(|value| value.checked_add(entry.value.len()))
                    .ok_or(SandboxError::InvalidPolicy("environment bytes overflow"))
            })?;
    if bytes > MAX_TEXT_BYTES {
        return Err(SandboxError::InvalidPolicy(
            "environment exceeds 1 MiB in aggregate",
        ));
    }
    Ok(())
}

fn canonical_roots(
    paths: &[PathBuf],
    require_directory: bool,
) -> Result<Vec<PathBuf>, SandboxError> {
    let mut resolved = Vec::with_capacity(paths.len());
    let mut unique = HashSet::with_capacity(paths.len());
    for path in paths {
        let canonical = canonical_exact(path, "sandbox root must be canonical")?;
        if require_directory && !canonical.is_dir() {
            return Err(SandboxError::InvalidPath {
                path: canonical,
                reason: "writable root must be a directory",
            });
        }
        if !unique.insert(canonical.clone()) {
            return Err(SandboxError::InvalidPolicy(
                "sandbox roots cannot contain duplicates",
            ));
        }
        resolved.push(canonical);
    }
    Ok(resolved)
}

fn canonical_ioctl_devices(
    paths: &[PathBuf],
    abi: LandlockAbi,
) -> Result<Vec<PathBuf>, SandboxError> {
    if !paths.is_empty() && abi == LandlockAbi::V4 {
        return Err(SandboxError::InvalidPolicy(
            "device_ioctl requires a qualified Landlock ABI V5 or newer",
        ));
    }
    canonical_devices(paths)
}

fn canonical_devices(paths: &[PathBuf]) -> Result<Vec<PathBuf>, SandboxError> {
    let mut resolved = Vec::with_capacity(paths.len());
    let mut unique = HashSet::with_capacity(paths.len());
    for path in paths {
        let canonical = canonical_exact(path, "device path must be canonical")?;
        if !fs::symlink_metadata(&canonical)?
            .file_type()
            .is_char_device()
        {
            return Err(SandboxError::InvalidPath {
                path: canonical,
                reason: "device entry must be a character device",
            });
        }
        if !unique.insert(canonical.clone()) {
            return Err(SandboxError::InvalidPolicy(
                "device class cannot contain duplicates",
            ));
        }
        resolved.push(canonical);
    }
    Ok(resolved)
}

fn canonical_exact(path: &Path, reason: &'static str) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::InvalidPath {
            path: path.to_owned(),
            reason: "path must be absolute",
        });
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(SandboxError::InvalidPath {
            path: path.to_owned(),
            reason,
        });
    }
    Ok(canonical)
}

fn valid_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|value| value == b'_' || value.is_ascii_alphanumeric())
}

fn is_under_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

fn is_under_any_either(path: &Path, first: &[PathBuf], second: &[PathBuf]) -> bool {
    is_under_any(path, first) || is_under_any(path, second)
}

fn same_file(first: &Metadata, second: &Metadata) -> bool {
    first.dev() == second.dev() && first.ino() == second.ino()
}

fn abi_number(abi: ABI) -> u8 {
    match abi {
        ABI::Unsupported => 0,
        ABI::V1 => 1,
        ABI::V2 => 2,
        ABI::V3 => 3,
        ABI::V4 => 4,
        ABI::V5 => 5,
        ABI::V6 => 6,
        ABI::V7 => 7,
        ABI::V8 => 8,
        ABI::V9 => 9,
        _ => u8::MAX,
    }
}

fn landlock_error(error: impl std::fmt::Display) -> SandboxError {
    SandboxError::Landlock(error.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn private_loopback_refuses_the_controller_namespace_or_missing_identity() {
        use std::os::unix::fs::MetadataExt as _;
        let current = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
        for inode in [0, current] {
            assert!(super::verify_private_loopback(super::SeccompProfile::ApplicationPrivateLoopbackV1 {
                outer_namespace_inode: inode,
            }).is_err());
        }
        assert!(super::verify_private_loopback(super::SeccompProfile::InferenceOfflineV1)
            .unwrap().is_none());
    }
    use super::{
        ABI, AccessFs, EnvironmentVariable, LandlockAbi, SandboxError, SandboxPolicy,
        SeccompProfile, device_read_write_access, read_only_access,
    };
    use std::{fs, path::PathBuf};

    fn base_policy() -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            landlock_abi: LandlockAbi::V4,
            seccomp_profile: SeccompProfile::InferenceOfflineV1,
            read_only: vec![PathBuf::from("/")],
            read_write: Vec::new(),
            device_ioctl: Vec::new(),
            device_read_write: Vec::new(),
            program: PathBuf::from("/usr/bin/true"),
            arguments: Vec::new(),
            environment: vec![EnvironmentVariable {
                name: "LC_ALL".to_owned(),
                value: "C".to_owned(),
            }],
            current_directory: PathBuf::from("/"),
        }
    }

    #[test]
    fn policy_rejects_unsafe_shapes_before_enforcement() {
        let mut policy = base_policy();
        policy.version = 2;
        assert!(matches!(
            policy.resolve(),
            Err(SandboxError::InvalidPolicy(
                "unsupported sandbox policy version"
            ))
        ));

        let mut policy = base_policy();
        policy.device_ioctl.push(PathBuf::from("/dev/null"));
        assert!(matches!(
            policy.resolve(),
            Err(SandboxError::InvalidPolicy(
                "device_ioctl requires a qualified Landlock ABI V5 or newer"
            ))
        ));

        let mut policy = base_policy();
        policy
            .device_read_write
            .push(PathBuf::from("/usr/bin/true"));
        assert!(matches!(
            policy.resolve(),
            Err(SandboxError::InvalidPath {
                reason: "device entry must be a character device",
                ..
            })
        ));

        let mut policy = base_policy();
        policy.read_write.push(PathBuf::from("/"));
        assert!(matches!(
            policy.resolve(),
            Err(SandboxError::InvalidPolicy(
                "filesystem root cannot be writable"
            ))
        ));

        let mut policy = base_policy();
        policy.environment.push(EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "duplicate".to_owned(),
        });
        assert!(matches!(
            policy.resolve(),
            Err(SandboxError::InvalidPolicy(
                "environment names must be unique portable identifiers"
            ))
        ));
    }

    #[test]
    fn abi_json_is_numeric_and_bounded() {
        assert_eq!(
            serde_json::to_string(&LandlockAbi::V4).expect("serialize"),
            "4"
        );
        assert!(serde_json::from_str::<LandlockAbi>("3").is_err());
        assert!(serde_json::from_str::<LandlockAbi>("10").is_err());
    }

    #[test]
    fn read_only_file_root_excludes_directory_only_access() {
        let directory = tempfile::tempdir().expect("temporary read-only roots");
        let file = directory.path().join("runtime");
        fs::write(&file, b"fixture").expect("write regular file");

        assert_eq!(
            read_only_access(directory.path(), ABI::V4),
            AccessFs::from_read(ABI::V4)
        );
        assert_eq!(
            read_only_access(&file, ABI::V4),
            AccessFs::Execute | AccessFs::ReadFile
        );
        assert!(!read_only_access(&file, ABI::V4).contains(AccessFs::ReadDir));
    }

    #[test]
    fn device_read_write_access_tracks_ioctl_abi() {
        let v4 = device_read_write_access(ABI::V4);
        assert!(v4.contains(AccessFs::ReadFile));
        assert!(v4.contains(AccessFs::WriteFile));
        assert!(!v4.contains(AccessFs::IoctlDev));

        let v5 = device_read_write_access(ABI::V5);
        assert!(v5.contains(AccessFs::ReadFile));
        assert!(v5.contains(AccessFs::WriteFile));
        assert!(v5.contains(AccessFs::IoctlDev));
    }
}
