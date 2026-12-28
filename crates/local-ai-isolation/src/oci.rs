use crate::EnvironmentVariable;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const OCI_INFERENCE_POLICY_VERSION: u32 = 1;
const MIN_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MEMORY_BYTES: u64 = 1 << 50;
const MIN_TMPFS_BYTES: u64 = 1024 * 1024;
const MAX_TMPFS_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_MOUNTS: usize = 32;
const MAX_TMPFS_MOUNTS: usize = 16;
const MAX_CDI_DEVICES: usize = 16;
const MAX_ENVIRONMENT: usize = 128;
const MAX_ARGUMENTS: usize = 1_024;
const MAX_ARGUMENT_BYTES: usize = 1024 * 1024;
const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_SECCOMP_BYTES: u64 = 1024 * 1024;
const MAX_RUNTIME_BINARY_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OciBindMount {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub read_only: bool,
    pub allow_execution: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OciTmpfsMount {
    pub destination: PathBuf,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OciInferencePolicy {
    pub version: u32,
    pub container_name: String,
    pub image_reference: String,
    pub podman_sha256: String,
    pub crun_sha256: String,
    pub empty_hooks_directory: PathBuf,
    pub seccomp_profile_path: PathBuf,
    pub seccomp_profile_sha256: String,
    pub apparmor_profile: String,
    pub mounts: Vec<OciBindMount>,
    pub tmpfs: Vec<OciTmpfsMount>,
    pub cdi_devices: Vec<String>,
    pub entrypoint: PathBuf,
    pub arguments: Vec<String>,
    pub environment: Vec<EnvironmentVariable>,
    pub working_directory: PathBuf,
    pub run_as_uid: u32,
    pub run_as_gid: u32,
    pub keep_supplementary_groups: bool,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub shm_size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciCommand {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub podman_sha256: String,
    pub crun_sha256: String,
    pub seccomp_profile_sha256: String,
}

/// Parse and structurally validate one bounded model-facing OCI policy.
///
/// Filesystem identities and digests are deliberately checked later by
/// [`podman_inference_command`], immediately before the launch is constructed.
///
/// # Errors
///
/// Returns [`OciError`] for oversized or invalid JSON and for any policy value
/// outside the bounded offline-inference contract.
pub fn parse_oci_inference_policy(bytes: &[u8]) -> Result<OciInferencePolicy, OciError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(OciError::PolicyTooLarge);
    }
    let policy = serde_json::from_slice(bytes)?;
    validate_policy(&policy)?;
    Ok(policy)
}

/// Build an argument-safe rootless Podman launch for offline inference.
///
/// The returned command is only a requested launch contract. Production code
/// must inspect the running container and retain an effective receipt before
/// treating the namespace, mount, resource, LSM, or CDI policy as enforced.
///
/// # Errors
///
/// Returns [`OciError`] when an executable, mount, image, security profile,
/// device, environment, resource limit, or command value is outside the
/// bounded inference contract.
pub fn podman_inference_command(
    podman_path: &Path,
    crun_path: &Path,
    policy: &OciInferencePolicy,
    approved_host_mount_roots: &[PathBuf],
) -> Result<OciCommand, OciError> {
    let podman = canonical_executable(podman_path, "podman")?;
    let crun = canonical_executable(crun_path, "crun")?;
    validate_policy(policy)?;
    let podman_sha256 = hash_bounded_regular_file(&podman, "podman", MAX_RUNTIME_BINARY_BYTES)?;
    verify_digest("podman", &policy.podman_sha256, &podman_sha256)?;
    let crun_sha256 = hash_bounded_regular_file(&crun, "crun", MAX_RUNTIME_BINARY_BYTES)?;
    verify_digest("crun", &policy.crun_sha256, &crun_sha256)?;
    let empty_hooks_directory = canonical_empty_directory(&policy.empty_hooks_directory)?;
    let approved_roots = resolve_approved_roots(approved_host_mount_roots)?;
    validate_mounts(&policy.mounts, &approved_roots)?;
    validate_tmpfs(&policy.tmpfs, &policy.mounts)?;
    let seccomp_profile = canonical_regular_file(
        &policy.seccomp_profile_path,
        "seccomp profile",
        MAX_SECCOMP_BYTES,
    )?;
    let observed_seccomp_sha256 =
        hash_bounded_regular_file(&seccomp_profile, "seccomp profile", MAX_SECCOMP_BYTES)?;
    verify_digest(
        "seccomp profile",
        &policy.seccomp_profile_sha256,
        &observed_seccomp_sha256,
    )?;

    let mut arguments = base_arguments(crun, policy, &empty_hooks_directory, &seccomp_profile);
    if policy.keep_supplementary_groups {
        arguments.push(OsString::from("--group-add=keep-groups"));
    }
    for device in &policy.cdi_devices {
        arguments.push(OsString::from(format!("--device={device}")));
    }
    for mount in &policy.mounts {
        arguments.push(OsString::from("--mount"));
        arguments.push(OsString::from(format!(
            "type=bind,source={},destination={},ro={},nodev,nosuid,{},rprivate",
            mount.source.display(),
            mount.destination.display(),
            mount.read_only,
            if mount.allow_execution {
                "exec"
            } else {
                "noexec"
            }
        )));
    }
    for mount in &policy.tmpfs {
        arguments.push(OsString::from("--tmpfs"));
        arguments.push(OsString::from(format!(
            "{}:rw,noexec,nosuid,nodev,size={}b",
            mount.destination.display(),
            mount.size_bytes
        )));
    }
    for variable in &policy.environment {
        arguments.push(OsString::from("--env"));
        arguments.push(OsString::from(format!(
            "{}={}",
            variable.name, variable.value
        )));
    }
    arguments.push(OsString::from(format!(
        "--entrypoint={}",
        policy.entrypoint.display()
    )));
    arguments.push(OsString::from(&policy.image_reference));
    arguments.extend(policy.arguments.iter().map(OsString::from));

    validate_os_arguments(&arguments)?;
    Ok(OciCommand {
        program: podman,
        arguments,
        podman_sha256,
        crun_sha256,
        seccomp_profile_sha256: observed_seccomp_sha256,
    })
}

fn base_arguments(
    crun: PathBuf,
    policy: &OciInferencePolicy,
    empty_hooks_directory: &Path,
    seccomp_profile: &Path,
) -> Vec<OsString> {
    vec![
        OsString::from("--remote=false"),
        OsString::from("--runtime"),
        crun.into_os_string(),
        OsString::from(format!("--hooks-dir={}", empty_hooks_directory.display())),
        OsString::from("run"),
        OsString::from("--rm"),
        OsString::from("--interactive"),
        OsString::from("--attach=stdin"),
        OsString::from("--attach=stdout"),
        OsString::from("--attach=stderr"),
        OsString::from("--preserve-fds=0"),
        OsString::from("--pull=never"),
        OsString::from(format!("--name={}", policy.container_name)),
        OsString::from("--network=none"),
        OsString::from("--no-hosts"),
        OsString::from("--http-proxy=false"),
        OsString::from("--unsetenv-all"),
        OsString::from("--image-volume=ignore"),
        OsString::from("--read-only"),
        OsString::from("--read-only-tmpfs=false"),
        OsString::from("--cap-drop=all"),
        OsString::from("--security-opt=no-new-privileges"),
        OsString::from(format!(
            "--security-opt=seccomp={}",
            seccomp_profile.display()
        )),
        OsString::from(format!(
            "--security-opt=apparmor={}",
            policy.apparmor_profile
        )),
        OsString::from(format!(
            "--userns=keep-id:uid={},gid={}",
            policy.run_as_uid, policy.run_as_gid
        )),
        OsString::from(format!(
            "--user={}:{}",
            policy.run_as_uid, policy.run_as_gid
        )),
        OsString::from("--pid=private"),
        OsString::from("--ipc=private"),
        OsString::from("--uts=private"),
        OsString::from("--cgroupns=private"),
        OsString::from("--cgroups=enabled"),
        OsString::from("--systemd=false"),
        OsString::from("--sdnotify=ignore"),
        OsString::from("--no-healthcheck"),
        OsString::from("--restart=no"),
        OsString::from("--log-driver=none"),
        OsString::from(format!("--pids-limit={}", policy.tasks_max)),
        OsString::from(format!("--memory={}b", policy.memory_max_bytes)),
        OsString::from(format!(
            "--cgroup-conf=memory.high={}",
            policy.memory_high_bytes
        )),
        OsString::from(format!(
            "--cgroup-conf=memory.swap.max={}",
            policy.memory_swap_max_bytes
        )),
        OsString::from(format!("--shm-size={}b", policy.shm_size_bytes)),
        OsString::from(format!("--workdir={}", policy.working_directory.display())),
    ]
}

fn validate_policy(policy: &OciInferencePolicy) -> Result<(), OciError> {
    if policy.version != OCI_INFERENCE_POLICY_VERSION {
        return Err(OciError::UnsupportedVersion {
            actual: policy.version,
        });
    }
    validate_container_name(&policy.container_name)?;
    validate_image_reference(&policy.image_reference)?;
    validate_hex_digest(&policy.podman_sha256)?;
    validate_hex_digest(&policy.crun_sha256)?;
    validate_hex_digest(&policy.seccomp_profile_sha256)?;
    validate_profile_name(&policy.apparmor_profile)?;
    validate_container_path(&policy.entrypoint, "entrypoint")?;
    validate_container_path(&policy.working_directory, "working directory")?;
    if policy.run_as_uid == 0 || policy.run_as_gid == 0 {
        return Err(OciError::RootContainerUser);
    }
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&policy.memory_high_bytes)
        || !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&policy.memory_max_bytes)
        || policy.memory_high_bytes > policy.memory_max_bytes
        || policy.memory_swap_max_bytes > MAX_MEMORY_BYTES
    {
        return Err(OciError::InvalidMemoryLimits);
    }
    if !(4..=65_535).contains(&policy.tasks_max) {
        return Err(OciError::InvalidTasksMax);
    }
    if !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&policy.shm_size_bytes) {
        return Err(OciError::InvalidShmSize);
    }
    validate_strings(
        &policy.arguments,
        MAX_ARGUMENTS,
        MAX_ARGUMENT_BYTES,
        "arguments",
    )?;
    validate_environment(&policy.environment, !policy.cdi_devices.is_empty())?;
    validate_cdi_devices(&policy.cdi_devices, policy.keep_supplementary_groups)?;
    Ok(())
}

fn validate_container_name(value: &str) -> Result<(), OciError> {
    if !(1..=128).contains(&value.len())
        || !value.starts_with("local-ai-model-")
        || value.bytes().any(|byte| {
            !(byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(OciError::InvalidContainerName);
    }
    Ok(())
}

fn validate_image_reference(value: &str) -> Result<(), OciError> {
    if value.len() > 512 || value.matches('@').count() != 1 {
        return Err(OciError::MutableImageReference);
    }
    let Some((name, digest)) = value.split_once("@sha256:") else {
        return Err(OciError::MutableImageReference);
    };
    if name.is_empty()
        || !name.contains('/')
        || name.bytes().any(|byte| {
            !(byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':'))
        })
        || name
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err(OciError::MutableImageReference);
    }
    let last_slash = name.rfind('/').unwrap_or(0);
    if name[last_slash + 1..].contains(':') || validate_hex_digest(digest).is_err() {
        return Err(OciError::MutableImageReference);
    }
    Ok(())
}

fn validate_hex_digest(value: &str) -> Result<(), OciError> {
    if value.len() != 64
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    {
        return Err(OciError::InvalidDigest);
    }
    Ok(())
}

fn validate_profile_name(value: &str) -> Result<(), OciError> {
    if !(1..=128).contains(&value.len())
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    {
        return Err(OciError::InvalidApparmorProfile);
    }
    Ok(())
}

fn validate_environment(
    environment: &[EnvironmentVariable],
    uses_cdi: bool,
) -> Result<(), OciError> {
    if environment.len() > MAX_ENVIRONMENT {
        return Err(OciError::CommandTooLarge {
            kind: "environment",
        });
    }
    let mut names = HashSet::new();
    let mut bytes = 0_usize;
    for variable in environment {
        if variable.name.is_empty()
            || variable.name.len() > 128
            || !variable
                .name
                .bytes()
                .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
            || variable.name.as_bytes()[0].is_ascii_digit()
            || variable.value.as_bytes().contains(&0)
            || (uses_cdi && variable.name == "NVIDIA_VISIBLE_DEVICES")
            || !names.insert(variable.name.as_str())
        {
            return Err(OciError::InvalidEnvironment);
        }
        bytes = bytes
            .checked_add(variable.name.len())
            .and_then(|value| value.checked_add(variable.value.len()))
            .ok_or(OciError::CommandTooLarge {
                kind: "environment",
            })?;
    }
    if bytes > MAX_ARGUMENT_BYTES {
        return Err(OciError::CommandTooLarge {
            kind: "environment",
        });
    }
    Ok(())
}

fn validate_cdi_devices(devices: &[String], keep_groups: bool) -> Result<(), OciError> {
    if devices.len() > MAX_CDI_DEVICES || (!devices.is_empty() && !keep_groups) {
        return Err(OciError::InvalidCdiDevice);
    }
    if devices.is_empty() && keep_groups {
        return Err(OciError::UnnecessarySupplementaryGroups);
    }
    let mut unique = HashSet::new();
    for device in devices {
        let Some(identity) = device.strip_prefix("nvidia.com/gpu=") else {
            return Err(OciError::InvalidCdiDevice);
        };
        if identity.is_empty()
            || identity == "all"
            || identity.len() > 128
            || identity.bytes().any(|byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/'))
            })
            || !unique.insert(device.as_str())
        {
            return Err(OciError::InvalidCdiDevice);
        }
    }
    Ok(())
}

fn resolve_approved_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>, OciError> {
    if roots.is_empty() || roots.len() > MAX_MOUNTS {
        return Err(OciError::InvalidApprovedRoots);
    }
    let mut resolved = Vec::with_capacity(roots.len());
    for root in roots {
        let canonical = fs::canonicalize(root).map_err(|source| OciError::InspectPath {
            kind: "approved host mount root",
            path: root.clone(),
            source,
        })?;
        let metadata = fs::symlink_metadata(root).map_err(|source| OciError::InspectPath {
            kind: "approved host mount root",
            path: root.clone(),
            source,
        })?;
        if root != &canonical || !root.is_absolute() || !metadata.is_dir() || root == Path::new("/")
        {
            return Err(OciError::InvalidApprovedRoots);
        }
        if resolved.iter().any(|existing: &PathBuf| {
            existing.starts_with(&canonical) || canonical.starts_with(existing)
        }) {
            return Err(OciError::InvalidApprovedRoots);
        }
        resolved.push(canonical);
    }
    Ok(resolved)
}

fn validate_mounts(mounts: &[OciBindMount], roots: &[PathBuf]) -> Result<(), OciError> {
    if mounts.is_empty() || mounts.len() > MAX_MOUNTS {
        return Err(OciError::InvalidMount {
            kind: "mount count",
        });
    }
    let mut destinations = Vec::with_capacity(mounts.len());
    for mount in mounts {
        if path_contains_delimiter(&mount.source) || path_contains_delimiter(&mount.destination) {
            return Err(OciError::InvalidMount { kind: "mount path" });
        }
        let canonical =
            fs::canonicalize(&mount.source).map_err(|source| OciError::InspectPath {
                kind: "mount source",
                path: mount.source.clone(),
                source,
            })?;
        let metadata =
            fs::symlink_metadata(&mount.source).map_err(|source| OciError::InspectPath {
                kind: "mount source",
                path: mount.source.clone(),
                source,
            })?;
        if canonical != mount.source
            || !(metadata.is_file() || metadata.is_dir())
            || !roots.iter().any(|root| canonical.starts_with(root))
        {
            return Err(OciError::UnapprovedMountSource {
                path: mount.source.clone(),
            });
        }
        validate_container_path(&mount.destination, "mount destination")?;
        let allowed_destination = if mount.read_only {
            mount.destination.starts_with("/opt/local-ai")
        } else {
            mount.destination.starts_with("/var/local-ai")
        };
        if !allowed_destination
            || (mount.allow_execution
                && (!mount.read_only || mount.destination != Path::new("/opt/local-ai/runtime")))
            || destinations.iter().any(|existing: &PathBuf| {
                existing.starts_with(&mount.destination) || mount.destination.starts_with(existing)
            })
        {
            return Err(OciError::InvalidMount {
                kind: "mount destination",
            });
        }
        destinations.push(mount.destination.clone());
    }
    Ok(())
}

fn validate_tmpfs(tmpfs: &[OciTmpfsMount], mounts: &[OciBindMount]) -> Result<(), OciError> {
    if tmpfs.len() > MAX_TMPFS_MOUNTS {
        return Err(OciError::InvalidTmpfs);
    }
    let mut destinations = Vec::with_capacity(tmpfs.len());
    for mount in tmpfs {
        validate_container_path(&mount.destination, "tmpfs destination")?;
        let allowed = matches!(
            mount.destination.to_str(),
            Some("/run" | "/tmp" | "/dev/shm")
        ) || mount.destination.starts_with("/var/local-ai/tmp/");
        if !allowed
            || !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&mount.size_bytes)
            || destinations.iter().any(|existing: &PathBuf| {
                existing.starts_with(&mount.destination) || mount.destination.starts_with(existing)
            })
            || mounts.iter().any(|existing| {
                existing.destination.starts_with(&mount.destination)
                    || mount.destination.starts_with(&existing.destination)
            })
        {
            return Err(OciError::InvalidTmpfs);
        }
        destinations.push(mount.destination.clone());
    }
    Ok(())
}

fn validate_container_path(path: &Path, kind: &'static str) -> Result<(), OciError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path.as_os_str().as_encoded_bytes().len() > 4096
        || path_contains_delimiter(path)
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(OciError::InvalidContainerPath {
            kind,
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn path_contains_delimiter(path: &Path) -> bool {
    path.to_str().is_none()
        || path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|byte| matches!(byte, 0 | b',' | b'\n' | b'\r'))
}

fn validate_strings(
    values: &[String],
    maximum_count: usize,
    maximum_bytes: usize,
    kind: &'static str,
) -> Result<(), OciError> {
    if values.len() > maximum_count {
        return Err(OciError::CommandTooLarge { kind });
    }
    let bytes = values.iter().try_fold(0_usize, |total, value| {
        if value.as_bytes().contains(&0) {
            return Err(OciError::InvalidArgument);
        }
        total
            .checked_add(value.len())
            .ok_or(OciError::CommandTooLarge { kind })
    })?;
    if bytes > maximum_bytes {
        return Err(OciError::CommandTooLarge { kind });
    }
    Ok(())
}

fn validate_os_arguments(values: &[OsString]) -> Result<(), OciError> {
    if values.len() > MAX_ARGUMENTS + 256 {
        return Err(OciError::CommandTooLarge {
            kind: "launch command",
        });
    }
    let bytes = values.iter().try_fold(0_usize, |total, value| {
        total
            .checked_add(value.as_encoded_bytes().len())
            .ok_or(OciError::CommandTooLarge {
                kind: "launch command",
            })
    })?;
    if bytes > MAX_ARGUMENT_BYTES * 2 {
        return Err(OciError::CommandTooLarge {
            kind: "launch command",
        });
    }
    Ok(())
}

fn canonical_executable(path: &Path, kind: &'static str) -> Result<PathBuf, OciError> {
    let canonical = fs::canonicalize(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    if !path.is_absolute()
        || path.to_str().is_none()
        || canonical != path
        || !metadata.is_file()
        || metadata.permissions().mode() & 0o111 == 0
    {
        return Err(OciError::InvalidExecutable { kind });
    }
    Ok(canonical)
}

fn canonical_regular_file(
    path: &Path,
    kind: &'static str,
    maximum_bytes: u64,
) -> Result<PathBuf, OciError> {
    let canonical = fs::canonicalize(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    if !path.is_absolute()
        || canonical != path
        || !metadata.is_file()
        || metadata.len() > maximum_bytes
    {
        return Err(OciError::InvalidRegularFile { kind });
    }
    Ok(canonical)
}

fn canonical_empty_directory(path: &Path) -> Result<PathBuf, OciError> {
    if path_contains_delimiter(path) {
        return Err(OciError::InvalidHooksDirectory);
    }
    let canonical = fs::canonicalize(path).map_err(|source| OciError::InspectPath {
        kind: "empty OCI hooks directory",
        path: path.to_owned(),
        source,
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|source| OciError::InspectPath {
        kind: "empty OCI hooks directory",
        path: path.to_owned(),
        source,
    })?;
    if !path.is_absolute() || canonical != path || !metadata.is_dir() {
        return Err(OciError::InvalidHooksDirectory);
    }
    let mut entries = fs::read_dir(path).map_err(|source| OciError::InspectPath {
        kind: "empty OCI hooks directory",
        path: path.to_owned(),
        source,
    })?;
    if entries.next().is_some() {
        return Err(OciError::InvalidHooksDirectory);
    }
    Ok(canonical)
}

fn hash_bounded_regular_file(
    path: &Path,
    kind: &'static str,
    maximum_bytes: u64,
) -> Result<String, OciError> {
    let before = fs::symlink_metadata(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    if !before.is_file() || before.len() > maximum_bytes {
        return Err(OciError::InvalidRegularFile { kind });
    }
    let mut file = File::open(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    let opened = file.metadata().map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    if !same_file(&before, &opened) {
        return Err(OciError::FileIdentityChanged { kind });
    }
    let mut hasher = Sha256::new();
    let mut observed_bytes = 0_u64;
    let mut buffer = [0_u8; 8 * 1024];
    let mut limited = file.by_ref().take(maximum_bytes + 1);
    loop {
        let read = limited
            .read(&mut buffer)
            .map_err(|source| OciError::InspectPath {
                kind,
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        observed_bytes = observed_bytes
            .checked_add(u64::try_from(read).unwrap_or(u64::MAX))
            .ok_or(OciError::InvalidRegularFile { kind })?;
        if observed_bytes > maximum_bytes {
            return Err(OciError::InvalidRegularFile { kind });
        }
        hasher.update(&buffer[..read]);
    }
    if observed_bytes != before.len() {
        return Err(OciError::InvalidRegularFile { kind });
    }
    let after = fs::symlink_metadata(path).map_err(|source| OciError::InspectPath {
        kind,
        path: path.to_owned(),
        source,
    })?;
    if !same_file(&before, &after) {
        return Err(OciError::FileIdentityChanged { kind });
    }
    Ok(lower_hex(&hasher.finalize()))
}

fn verify_digest(kind: &'static str, expected: &str, actual: &str) -> Result<(), OciError> {
    if expected != actual {
        return Err(OciError::DigestMismatch {
            kind,
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        });
    }
    Ok(())
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[derive(Debug, Error)]
pub enum OciError {
    #[error("serialized OCI policy exceeds 1 MiB")]
    PolicyTooLarge,
    #[error("OCI policy JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("OCI inference policy version {actual} is unsupported")]
    UnsupportedVersion { actual: u32 },
    #[error("container name must use the bounded local-ai-model-* identity")]
    InvalidContainerName,
    #[error("image reference must be a lowercase repository pinned by sha256 digest")]
    MutableImageReference,
    #[error("digest must be exactly 64 lowercase hexadecimal characters")]
    InvalidDigest,
    #[error("AppArmor profile name is invalid")]
    InvalidApparmorProfile,
    #[error("container entrypoint cannot run as UID or GID zero")]
    RootContainerUser,
    #[error("OCI memory limits are invalid")]
    InvalidMemoryLimits,
    #[error("OCI tasks_max must be between 4 and 65535")]
    InvalidTasksMax,
    #[error("OCI shared-memory size is invalid")]
    InvalidShmSize,
    #[error("{kind} executable is not an absolute canonical executable regular file")]
    InvalidExecutable { kind: &'static str },
    #[error("{kind} is not an absolute canonical bounded regular file")]
    InvalidRegularFile { kind: &'static str },
    #[error("cannot inspect {kind} at {path:?}: {source}")]
    InspectPath {
        kind: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{kind} identity changed while it was being read")]
    FileIdentityChanged { kind: &'static str },
    #[error("{kind} digest mismatch: expected {expected}, observed {actual}")]
    DigestMismatch {
        kind: &'static str,
        expected: String,
        actual: String,
    },
    #[error("OCI hooks directory must be absolute, canonical, and empty")]
    InvalidHooksDirectory,
    #[error("approved host mount roots are absent, broad, overlapping, or noncanonical")]
    InvalidApprovedRoots,
    #[error("mount source is outside approved canonical roots: {path:?}")]
    UnapprovedMountSource { path: PathBuf },
    #[error("invalid OCI mount: {kind}")]
    InvalidMount { kind: &'static str },
    #[error("invalid OCI tmpfs mount")]
    InvalidTmpfs,
    #[error("invalid {kind} path: {path:?}")]
    InvalidContainerPath { kind: &'static str, path: PathBuf },
    #[error("CDI device must be exact, unique, NVIDIA-scoped, and never 'all'")]
    InvalidCdiDevice,
    #[error("supplementary groups are forbidden when no exact CDI device needs them")]
    UnnecessarySupplementaryGroups,
    #[error("environment names, values, or uniqueness are invalid")]
    InvalidEnvironment,
    #[error("OCI child argument contains NUL")]
    InvalidArgument,
    #[error("{kind} exceeds the bounded OCI command contract")]
    CommandTooLarge { kind: &'static str },
}
