use crate::{OciCommand, OciInferencePolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const OCI_INSPECT_RECEIPT_VERSION: u32 = 1;
const MAX_INSPECT_BYTES: usize = 4 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OciInspectMount {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub read_write: bool,
    pub options: Vec<String>,
    pub propagation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OciInspectReceipt {
    pub version: u32,
    pub podman_version: String,
    pub crun_version: String,
    pub podman_sha256: String,
    pub crun_sha256: String,
    pub launch_command_sha256: String,
    pub container_id: String,
    pub container_name: String,
    pub process_id: u32,
    pub cgroup_path: PathBuf,
    pub image_digest: String,
    pub image_name: String,
    pub oci_runtime: String,
    pub apparmor_profile: String,
    pub security_options: Vec<String>,
    pub network_mode: String,
    pub userns_mode: String,
    pub uid_map: Vec<String>,
    pub gid_map: Vec<String>,
    pub memory_max_bytes: u64,
    pub memory_high_bytes: u64,
    pub memory_swap_max_bytes: u64,
    pub tasks_max: u32,
    pub mounts: Vec<OciInspectMount>,
    pub observed_devices: Vec<String>,
    pub requested_cdi_devices: Vec<String>,
    pub requires_kernel_namespace_receipt: bool,
    pub requires_effective_cgroup_receipt: bool,
    pub requires_cdi_device_receipt: bool,
}

/// Parse the bounded Podman inspect shape without promoting it as evidence.
///
/// This entry point exists for deterministic parser tests and fuzzing. Call
/// [`verify_podman_inspect`] to compare a snapshot with an admitted policy.
///
/// # Errors
///
/// Returns [`OciInspectError`] for oversized/malformed input or anything other
/// than exactly one inspect record.
pub fn validate_podman_inspect_json(bytes: &[u8]) -> Result<(), OciInspectError> {
    let _ = parse_inspect(bytes)?;
    Ok(())
}

/// Compare one live Podman inspect snapshot with the exact launch contract.
///
/// Podman inspect is configuration evidence, not complete kernel attestation.
/// The returned receipt explicitly requires separate live namespace, cgroup,
/// and CDI/device receipts before production promotion.
///
/// # Errors
///
/// Returns [`OciInspectError`] when parsing fails or any security-relevant
/// image, process, mount, namespace request, resource, identity, environment,
/// capability, or launch-command field differs from policy.
pub fn verify_podman_inspect(
    bytes: &[u8],
    policy: &OciInferencePolicy,
    command: &OciCommand,
    podman_version: &str,
    crun_version: &str,
) -> Result<OciInspectReceipt, OciInspectError> {
    validate_version(podman_version, "Podman version")?;
    validate_version(crun_version, "crun version")?;
    let inspect = parse_inspect(bytes)?;
    verify_identity_and_state(&inspect, policy, command)?;
    verify_config(&inspect, policy, command)?;
    verify_host_config(&inspect, policy)?;
    let mounts = verify_mounts(&inspect.mounts, policy)?;
    let process_id = u32::try_from(inspect.state.pid)
        .map_err(|_| OciInspectError::Mismatch { kind: "process ID" })?;
    let memory_max_bytes = u64::try_from(inspect.host_config.memory)
        .map_err(|_| OciInspectError::Mismatch { kind: "memory max" })?;
    let tasks_max = u32::try_from(inspect.host_config.pids_limit)
        .map_err(|_| OciInspectError::Mismatch { kind: "PID limit" })?;
    let observed_devices = inspect
        .host_config
        .devices
        .iter()
        .map(|device| format!("{}:{}", device.path_on_host, device.path_in_container))
        .collect();

    Ok(OciInspectReceipt {
        version: OCI_INSPECT_RECEIPT_VERSION,
        podman_version: podman_version.to_owned(),
        crun_version: crun_version.to_owned(),
        podman_sha256: command.podman_sha256.clone(),
        crun_sha256: command.crun_sha256.clone(),
        launch_command_sha256: command_digest(command)?,
        container_id: inspect.id,
        container_name: inspect.name,
        process_id,
        cgroup_path: PathBuf::from(inspect.state.cgroup_path),
        image_digest: inspect.image_digest,
        image_name: inspect.image_name,
        oci_runtime: inspect.oci_runtime,
        apparmor_profile: inspect.app_armor_profile,
        security_options: inspect.host_config.security_opt,
        network_mode: inspect.host_config.network_mode,
        userns_mode: inspect.host_config.userns_mode,
        uid_map: inspect.host_config.id_mappings.uid_map,
        gid_map: inspect.host_config.id_mappings.gid_map,
        memory_max_bytes,
        memory_high_bytes: policy.memory_high_bytes,
        memory_swap_max_bytes: policy.memory_swap_max_bytes,
        tasks_max,
        mounts,
        observed_devices,
        requested_cdi_devices: policy.cdi_devices.clone(),
        requires_kernel_namespace_receipt: true,
        requires_effective_cgroup_receipt: true,
        requires_cdi_device_receipt: !policy.cdi_devices.is_empty(),
    })
}

fn parse_inspect(bytes: &[u8]) -> Result<InspectData, OciInspectError> {
    if bytes.len() > MAX_INSPECT_BYTES {
        return Err(OciInspectError::TooLarge);
    }
    let mut records = serde_json::from_slice::<Vec<InspectData>>(bytes)?;
    if records.len() != 1 {
        return Err(OciInspectError::RecordCount {
            actual: records.len(),
        });
    }
    records
        .pop()
        .ok_or(OciInspectError::RecordCount { actual: 0 })
}

fn verify_identity_and_state(
    inspect: &InspectData,
    policy: &OciInferencePolicy,
    command: &OciCommand,
) -> Result<(), OciInspectError> {
    if inspect.id.len() != 64 || !is_lower_hex(&inspect.id) {
        return Err(OciInspectError::Mismatch {
            kind: "container ID",
        });
    }
    let expected_digest = policy
        .image_reference
        .split_once('@')
        .map(|(_, digest)| digest)
        .ok_or(OciInspectError::Mismatch {
            kind: "image digest",
        })?;
    if inspect.name != policy.container_name
        || inspect.image_digest != expected_digest
        || inspect.image_name != policy.image_reference
        || inspect.config.image != policy.image_reference
        || inspect.oci_runtime != expected_runtime(command)?
        || !inspect.state.running
        || inspect.state.paused
        || inspect.state.restarting
        || inspect.state.oom_killed
        || inspect.state.dead
        || inspect.state.pid <= 0
        || inspect.state.cgroup_path.is_empty()
        || inspect.app_armor_profile != policy.apparmor_profile
        || !inspect.effective_caps.is_empty()
        || !inspect.bounding_caps.is_empty()
    {
        return Err(OciInspectError::Mismatch {
            kind: "container identity or live state",
        });
    }
    Ok(())
}

fn verify_config(
    inspect: &InspectData,
    policy: &OciInferencePolicy,
    command: &OciCommand,
) -> Result<(), OciInspectError> {
    let expected_user = format!("{}:{}", policy.run_as_uid, policy.run_as_gid);
    let expected_environment = policy
        .environment
        .iter()
        .map(|variable| format!("{}={}", variable.name, variable.value))
        .collect::<Vec<_>>();
    let expected_entrypoint = vec![path_text(&policy.entrypoint)?];
    if inspect.config.user != expected_user
        || inspect.config.tty
        || !inspect.config.open_stdin
        || inspect.config.env != expected_environment
        || inspect.config.cmd != policy.arguments
        || inspect.config.working_dir != path_text(&policy.working_directory)?
        || inspect.config.entrypoint != expected_entrypoint
        || !inspect.config.volumes.is_empty()
        || inspect.config.systemd_mode
        || !inspect.config.secrets.is_empty()
        || !inspect.config.exposed_ports.is_empty()
        || inspect.config.create_command != expected_create_command(command)?
    {
        return Err(OciInspectError::Mismatch {
            kind: "container config",
        });
    }
    Ok(())
}

fn verify_host_config(
    inspect: &InspectData,
    policy: &OciInferencePolicy,
) -> Result<(), OciInspectError> {
    let host = &inspect.host_config;
    let expected_groups = if policy.keep_supplementary_groups {
        vec!["keep-groups".to_owned()]
    } else {
        Vec::new()
    };
    if host.cgroup_mode != "private"
        || host.network_mode != "none"
        || !host.port_bindings.is_empty()
        || !matches!(host.restart_policy.name.as_str(), "" | "no")
        || host.restart_policy.maximum_retry_count != 0
        || !host.auto_remove
        || host.auto_remove_image
        || !host.cap_add.is_empty()
        || !host.dns.is_empty()
        || !host.dns_options.is_empty()
        || !host.dns_search.is_empty()
        || !host.extra_hosts.is_empty()
        || host.group_add != expected_groups
        || host.ipc_mode != "private"
        || host.cgroups != "default"
        || host.pid_mode != "private"
        || host.privileged
        || host.publish_all_ports
        || !host.readonly_rootfs
        || host.uts_mode != "private"
        || !matches!(host.userns_mode.as_str(), "" | "private")
        || host.id_mappings.uid_map.is_empty()
        || host.id_mappings.gid_map.is_empty()
        || host.shm_size != i64::try_from(policy.shm_size_bytes).unwrap_or(-1)
        || host.memory != i64::try_from(policy.memory_max_bytes).unwrap_or(-1)
        || host.pids_limit != i64::from(policy.tasks_max)
        || host.log_config.log_type != "none"
    {
        return Err(OciInspectError::Mismatch {
            kind: "host config",
        });
    }
    verify_security_options(&host.security_opt, policy)?;
    verify_cgroup_conf(&host.cgroup_conf, policy)?;
    verify_tmpfs(&host.tmpfs, policy)?;
    if !policy.cdi_devices.is_empty() && host.devices.is_empty() {
        return Err(OciInspectError::Mismatch {
            kind: "CDI-expanded devices",
        });
    }
    Ok(())
}

fn verify_security_options(
    actual: &[String],
    policy: &OciInferencePolicy,
) -> Result<(), OciInspectError> {
    let expected = BTreeSet::from([
        "no-new-privileges".to_owned(),
        format!("apparmor={}", policy.apparmor_profile),
        format!("seccomp={}", policy.seccomp_profile_path.display()),
    ]);
    let normalized = actual
        .iter()
        .map(|value| {
            if value == "no-new-privileges=true" {
                "no-new-privileges".to_owned()
            } else {
                value.clone()
            }
        })
        .collect::<BTreeSet<_>>();
    if normalized != expected {
        return Err(OciInspectError::Mismatch {
            kind: "security options",
        });
    }
    Ok(())
}

fn verify_cgroup_conf(
    actual: &BTreeMap<String, String>,
    policy: &OciInferencePolicy,
) -> Result<(), OciInspectError> {
    let expected = BTreeMap::from([
        (
            "memory.high".to_owned(),
            policy.memory_high_bytes.to_string(),
        ),
        (
            "memory.swap.max".to_owned(),
            policy.memory_swap_max_bytes.to_string(),
        ),
    ]);
    if actual != &expected {
        return Err(OciInspectError::Mismatch {
            kind: "cgroup configuration",
        });
    }
    Ok(())
}

fn verify_tmpfs(
    actual: &BTreeMap<String, String>,
    policy: &OciInferencePolicy,
) -> Result<(), OciInspectError> {
    let expected = policy
        .tmpfs
        .iter()
        .map(|mount| {
            Ok((
                path_text(&mount.destination)?,
                format!("rw,noexec,nosuid,nodev,size={}b", mount.size_bytes),
            ))
        })
        .collect::<Result<BTreeMap<_, _>, OciInspectError>>()?;
    if actual != &expected {
        return Err(OciInspectError::Mismatch { kind: "tmpfs" });
    }
    Ok(())
}

fn verify_mounts(
    actual: &[InspectMount],
    policy: &OciInferencePolicy,
) -> Result<Vec<OciInspectMount>, OciInspectError> {
    if actual.len() != policy.mounts.len() {
        return Err(OciInspectError::Mismatch {
            kind: "mount count",
        });
    }
    let expected = policy
        .mounts
        .iter()
        .map(|mount| (mount.destination.clone(), mount))
        .collect::<BTreeMap<_, _>>();
    let mut receipts = Vec::with_capacity(actual.len());
    for mount in actual {
        let destination = PathBuf::from(&mount.destination);
        let Some(policy_mount) = expected.get(&destination) else {
            return Err(OciInspectError::Mismatch { kind: "mount" });
        };
        let options = mount.options.iter().cloned().collect::<BTreeSet<_>>();
        let required_execution = if policy_mount.allow_execution {
            "exec"
        } else {
            "noexec"
        };
        let forbidden_execution = if policy_mount.allow_execution {
            "noexec"
        } else {
            "exec"
        };
        if mount.mount_type != "bind"
            || Path::new(&mount.source) != policy_mount.source
            || mount.read_write == policy_mount.read_only
            || !matches!(mount.propagation.as_str(), "" | "private" | "rprivate")
            || !options.contains("nodev")
            || !options.contains("nosuid")
            || !options.contains(required_execution)
            || options.contains("dev")
            || options.contains("suid")
            || options.contains(forbidden_execution)
            || options
                .iter()
                .any(|option| matches!(option.as_str(), "shared" | "rshared" | "slave" | "rslave"))
        {
            return Err(OciInspectError::Mismatch { kind: "mount" });
        }
        receipts.push(OciInspectMount {
            source: PathBuf::from(&mount.source),
            destination,
            read_write: mount.read_write,
            options: mount.options.clone(),
            propagation: mount.propagation.clone(),
        });
    }
    receipts.sort_by(|left, right| left.destination.cmp(&right.destination));
    Ok(receipts)
}

fn expected_create_command(command: &OciCommand) -> Result<Vec<String>, OciInspectError> {
    let program = command
        .program
        .to_str()
        .ok_or(OciInspectError::NonUtf8Command)?;
    let mut expected = vec![program.to_owned()];
    for argument in &command.arguments {
        expected.push(
            argument
                .to_str()
                .ok_or(OciInspectError::NonUtf8Command)?
                .to_owned(),
        );
    }
    Ok(expected)
}

fn expected_runtime(command: &OciCommand) -> Result<String, OciInspectError> {
    let Some(index) = command
        .arguments
        .iter()
        .position(|argument| argument == "--runtime")
    else {
        return Err(OciInspectError::Mismatch {
            kind: "runtime command",
        });
    };
    command
        .arguments
        .get(index + 1)
        .and_then(|argument| argument.to_str())
        .map(str::to_owned)
        .ok_or(OciInspectError::NonUtf8Command)
}

fn path_text(path: &std::path::Path) -> Result<String, OciInspectError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or(OciInspectError::NonUtf8Command)
}

fn command_digest(command: &OciCommand) -> Result<String, OciInspectError> {
    let mut hasher = Sha256::new();
    for component in expected_create_command(command)? {
        let bytes = component.as_bytes();
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(bytes);
    }
    Ok(lower_hex(&hasher.finalize()))
}

fn validate_version(value: &str, kind: &'static str) -> Result<(), OciInspectError> {
    if value.is_empty()
        || value.len() > MAX_VERSION_BYTES
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || !byte.is_ascii())
    {
        return Err(OciInspectError::InvalidVersion { kind });
    }
    Ok(())
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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

#[derive(Debug, Error)]
pub enum OciInspectError {
    #[error("Podman inspect JSON exceeds 4 MiB")]
    TooLarge,
    #[error("Podman inspect JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Podman inspect must contain exactly one record, observed {actual}")]
    RecordCount { actual: usize },
    #[error("Podman inspect differs from policy: {kind}")]
    Mismatch { kind: &'static str },
    #[error("{kind} is empty, non-ASCII, contains controls, or exceeds 128 bytes")]
    InvalidVersion { kind: &'static str },
    #[error("launch command contains a non-UTF-8 component")]
    NonUtf8Command,
}

#[derive(Debug, Deserialize)]
struct InspectData {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "State")]
    state: InspectState,
    #[serde(rename = "ImageDigest")]
    image_digest: String,
    #[serde(rename = "ImageName")]
    image_name: String,
    #[serde(rename = "OCIRuntime")]
    oci_runtime: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "AppArmorProfile")]
    app_armor_profile: String,
    #[serde(rename = "EffectiveCaps")]
    effective_caps: Vec<String>,
    #[serde(rename = "BoundingCaps")]
    bounding_caps: Vec<String>,
    #[serde(rename = "Mounts")]
    mounts: Vec<InspectMount>,
    #[serde(rename = "Config")]
    config: InspectConfig,
    #[serde(rename = "HostConfig")]
    host_config: InspectHostConfig,
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Mirrors the pinned Podman inspect wire schema.
struct InspectState {
    #[serde(rename = "Running")]
    running: bool,
    #[serde(rename = "Paused")]
    paused: bool,
    #[serde(rename = "Restarting")]
    restarting: bool,
    #[serde(rename = "OOMKilled")]
    oom_killed: bool,
    #[serde(rename = "Dead")]
    dead: bool,
    #[serde(rename = "Pid")]
    pid: i64,
    #[serde(rename = "CgroupPath")]
    cgroup_path: String,
}

#[derive(Debug, Deserialize)]
struct InspectConfig {
    #[serde(rename = "User")]
    user: String,
    #[serde(rename = "Tty")]
    tty: bool,
    #[serde(rename = "OpenStdin")]
    open_stdin: bool,
    #[serde(rename = "Env")]
    env: Vec<String>,
    #[serde(rename = "Cmd")]
    cmd: Vec<String>,
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "Volumes")]
    volumes: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "WorkingDir")]
    working_dir: String,
    #[serde(rename = "Entrypoint")]
    entrypoint: Vec<String>,
    #[serde(rename = "CreateCommand")]
    create_command: Vec<String>,
    #[serde(rename = "SystemdMode", default)]
    systemd_mode: bool,
    #[serde(rename = "Secrets", default)]
    secrets: Vec<serde_json::Value>,
    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Mirrors the pinned Podman inspect wire schema.
struct InspectHostConfig {
    #[serde(rename = "CgroupMode")]
    cgroup_mode: String,
    #[serde(rename = "NetworkMode")]
    network_mode: String,
    #[serde(rename = "PortBindings")]
    port_bindings: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "RestartPolicy")]
    restart_policy: InspectRestartPolicy,
    #[serde(rename = "AutoRemove")]
    auto_remove: bool,
    #[serde(rename = "AutoRemoveImage")]
    auto_remove_image: bool,
    #[serde(rename = "CapAdd")]
    cap_add: Vec<String>,
    #[serde(rename = "Dns")]
    dns: Vec<String>,
    #[serde(rename = "DnsOptions")]
    dns_options: Vec<String>,
    #[serde(rename = "DnsSearch")]
    dns_search: Vec<String>,
    #[serde(rename = "ExtraHosts")]
    extra_hosts: Vec<String>,
    #[serde(rename = "GroupAdd")]
    group_add: Vec<String>,
    #[serde(rename = "IpcMode")]
    ipc_mode: String,
    #[serde(rename = "Cgroups")]
    cgroups: String,
    #[serde(rename = "PidMode")]
    pid_mode: String,
    #[serde(rename = "Privileged")]
    privileged: bool,
    #[serde(rename = "PublishAllPorts")]
    publish_all_ports: bool,
    #[serde(rename = "ReadonlyRootfs")]
    readonly_rootfs: bool,
    #[serde(rename = "SecurityOpt")]
    security_opt: Vec<String>,
    #[serde(rename = "Tmpfs")]
    tmpfs: BTreeMap<String, String>,
    #[serde(rename = "UTSMode")]
    uts_mode: String,
    #[serde(rename = "UsernsMode")]
    userns_mode: String,
    #[serde(rename = "IDMappings")]
    id_mappings: InspectIdMappings,
    #[serde(rename = "ShmSize")]
    shm_size: i64,
    #[serde(rename = "Memory")]
    memory: i64,
    #[serde(rename = "PidsLimit")]
    pids_limit: i64,
    #[serde(rename = "CgroupConf")]
    cgroup_conf: BTreeMap<String, String>,
    #[serde(rename = "Devices")]
    devices: Vec<InspectDevice>,
    #[serde(rename = "LogConfig")]
    log_config: InspectLogConfig,
}

#[derive(Debug, Deserialize)]
struct InspectRestartPolicy {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "MaximumRetryCount")]
    maximum_retry_count: u32,
}

#[derive(Debug, Deserialize)]
struct InspectIdMappings {
    #[serde(rename = "UidMap")]
    uid_map: Vec<String>,
    #[serde(rename = "GidMap")]
    gid_map: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct InspectLogConfig {
    #[serde(rename = "Type")]
    log_type: String,
}

#[derive(Debug, Deserialize)]
struct InspectDevice {
    #[serde(rename = "PathOnHost")]
    path_on_host: String,
    #[serde(rename = "PathInContainer")]
    path_in_container: String,
}

#[derive(Debug, Deserialize)]
struct InspectMount {
    #[serde(rename = "Type")]
    mount_type: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "Options")]
    options: Vec<String>,
    #[serde(rename = "RW")]
    read_write: bool,
    #[serde(rename = "Propagation")]
    propagation: String,
}
