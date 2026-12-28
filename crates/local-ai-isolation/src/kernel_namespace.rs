use crate::process_identity::{ProcessGuard, ProcessIdentityError, read_bounded_proc_file};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const KERNEL_NAMESPACE_POLICY_VERSION: u32 = 1;
pub const KERNEL_NAMESPACE_RECEIPT_VERSION: u32 = 1;
const NAMESPACE_KINDS: [&str; 7] = ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelNamespacePolicy {
    pub version: u32,
    pub run_as_uid: u32,
    pub run_as_gid: u32,
    pub keep_supplementary_groups: bool,
    pub require_container_init: bool,
    pub expected_apparmor_profile: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NamespaceIdentity {
    pub kind: String,
    pub link_target: String,
    pub device_id: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NamespaceComparison {
    pub controller: NamespaceIdentity,
    pub target: NamespaceIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IdMapEntry {
    pub namespace_start: u32,
    pub host_start: u32,
    pub length: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct KernelNamespaceReceipt {
    pub version: u32,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub observed_unix_milliseconds: u64,
    pub namespaces: BTreeMap<String, NamespaceComparison>,
    pub namespace_pids: Vec<u32>,
    pub uid_map: Vec<IdMapEntry>,
    pub gid_map: Vec<IdMapEntry>,
    pub host_effective_uid: u32,
    pub host_effective_gid: u32,
    pub supplementary_groups: Vec<u32>,
    pub no_new_privileges: bool,
    pub seccomp_mode: u32,
    pub seccomp_filter_count: u32,
    pub capability_sets: BTreeMap<String, String>,
    pub apparmor_label: String,
}

impl KernelNamespacePolicy {
    fn validate(&self) -> Result<(), KernelNamespaceError> {
        if self.version != KERNEL_NAMESPACE_POLICY_VERSION {
            return Err(KernelNamespaceError::UnsupportedVersion {
                actual: self.version,
            });
        }
        if self.expected_apparmor_profile.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 256
                || name.bytes().any(|byte| {
                    !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
                })
        }) {
            return Err(KernelNamespaceError::InvalidAppArmorProfile);
        }
        Ok(())
    }
}

/// Verify a live process's kernel namespaces, identity maps, capability sets,
/// `no_new_privs`, and seccomp state.
///
/// A distinct network namespace proves namespace separation only. It does not
/// prove that the namespace lacks routes, interfaces, or working egress; that
/// requires a separate negative network receipt.
///
/// # Errors
///
/// Returns [`KernelNamespaceError`] if the process exits or changes identity,
/// a requested private namespace matches the controller, proc data is missing
/// or malformed, identity maps differ, capabilities remain, or required
/// seccomp/`no_new_privs` state is absent.
pub fn verify_process_namespaces(
    policy: &KernelNamespacePolicy,
    process_id: u32,
) -> Result<KernelNamespaceReceipt, KernelNamespaceError> {
    policy.validate()?;
    let guard = ProcessGuard::open(process_id)?;
    let mut namespaces = BTreeMap::new();
    let mut pinned_namespace_files = Vec::with_capacity(NAMESPACE_KINDS.len() * 2);

    for kind in NAMESPACE_KINDS {
        let controller_path = PathBuf::from(format!("/proc/self/ns/{kind}"));
        let target_path = PathBuf::from(format!("/proc/{process_id}/ns/{kind}"));
        let (controller, controller_file) = read_namespace(&controller_path, kind)?;
        let (target, target_file) = read_namespace(&target_path, kind)?;
        if same_namespace(&controller, &target) {
            return Err(KernelNamespaceError::SharedNamespace { kind });
        }
        pinned_namespace_files.push(controller_file);
        pinned_namespace_files.push(target_file);
        namespaces.insert(kind.to_owned(), NamespaceComparison { controller, target });
    }

    let status_path = PathBuf::from(format!("/proc/{process_id}/status"));
    let status = parse_status(&read_bounded_proc_file(&status_path, "process status")?)?;
    verify_status(policy, process_id, &status)?;
    let apparmor_path = PathBuf::from(format!("/proc/{process_id}/attr/current"));
    let apparmor_label = parse_apparmor_label(&read_bounded_proc_file(
        &apparmor_path,
        "process AppArmor label",
    )?)?;
    if let Some(profile) = &policy.expected_apparmor_profile {
        let expected = format!("{profile} (enforce)");
        if apparmor_label != expected {
            return Err(KernelNamespaceError::AppArmorMismatch {
                expected,
                actual: apparmor_label,
            });
        }
    }

    let uid_map_path = PathBuf::from(format!("/proc/{process_id}/uid_map"));
    let gid_map_path = PathBuf::from(format!("/proc/{process_id}/gid_map"));
    let uid_map = parse_id_map(&read_bounded_proc_file(&uid_map_path, "process UID map")?)?;
    let gid_map = parse_id_map(&read_bounded_proc_file(&gid_map_path, "process GID map")?)?;
    let controller_account_id = rustix::process::geteuid().as_raw();
    let controller_primary_group = rustix::process::getegid().as_raw();
    verify_mapped_id(&uid_map, policy.run_as_uid, controller_account_id, "UID")?;
    verify_mapped_id(&gid_map, policy.run_as_gid, controller_primary_group, "GID")?;

    for (kind, comparison) in &namespaces {
        let target_path = PathBuf::from(format!("/proc/{process_id}/ns/{kind}"));
        let current = metadata_identity(&target_path, kind)?;
        if !same_namespace(&comparison.target, &current) {
            return Err(KernelNamespaceError::NamespaceChanged { kind: kind.clone() });
        }
    }
    guard.checkpoint()?;
    drop(pinned_namespace_files);

    Ok(KernelNamespaceReceipt {
        version: KERNEL_NAMESPACE_RECEIPT_VERSION,
        process_id,
        process_start_time_ticks: guard.start_time_ticks(),
        observed_unix_milliseconds: current_unix_milliseconds()?,
        namespaces,
        namespace_pids: status.namespace_pids,
        uid_map,
        gid_map,
        host_effective_uid: controller_account_id,
        host_effective_gid: controller_primary_group,
        supplementary_groups: status.supplementary_groups,
        no_new_privileges: true,
        seccomp_mode: status.seccomp_mode,
        seccomp_filter_count: status.seccomp_filter_count,
        capability_sets: status.capability_sets,
        apparmor_label,
    })
}

fn read_namespace(
    path: &Path,
    kind: &str,
) -> Result<(NamespaceIdentity, File), KernelNamespaceError> {
    let file = File::open(path).map_err(|source| KernelNamespaceError::InspectNamespace {
        kind: kind.to_owned(),
        source,
    })?;
    let metadata = file
        .metadata()
        .map_err(|source| KernelNamespaceError::InspectNamespace {
            kind: kind.to_owned(),
            source,
        })?;
    let identity = namespace_identity(path, kind, &metadata)?;
    Ok((identity, file))
}

fn metadata_identity(path: &Path, kind: &str) -> Result<NamespaceIdentity, KernelNamespaceError> {
    let metadata = fs::metadata(path).map_err(|source| KernelNamespaceError::InspectNamespace {
        kind: kind.to_owned(),
        source,
    })?;
    namespace_identity(path, kind, &metadata)
}

fn namespace_identity(
    path: &Path,
    kind: &str,
    metadata: &Metadata,
) -> Result<NamespaceIdentity, KernelNamespaceError> {
    let link = fs::read_link(path).map_err(|source| KernelNamespaceError::InspectNamespace {
        kind: kind.to_owned(),
        source,
    })?;
    let link_target =
        link.to_str()
            .ok_or_else(|| KernelNamespaceError::InvalidNamespaceIdentity {
                kind: kind.to_owned(),
            })?;
    let prefix = format!("{kind}:[");
    let inode_text = link_target
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix(']'))
        .ok_or_else(|| KernelNamespaceError::InvalidNamespaceIdentity {
            kind: kind.to_owned(),
        })?;
    let inode =
        inode_text
            .parse::<u64>()
            .map_err(|_| KernelNamespaceError::InvalidNamespaceIdentity {
                kind: kind.to_owned(),
            })?;
    if inode != metadata.ino() {
        return Err(KernelNamespaceError::InvalidNamespaceIdentity {
            kind: kind.to_owned(),
        });
    }
    Ok(NamespaceIdentity {
        kind: kind.to_owned(),
        link_target: link_target.to_owned(),
        device_id: metadata.dev(),
        inode,
    })
}

fn same_namespace(left: &NamespaceIdentity, right: &NamespaceIdentity) -> bool {
    left.device_id == right.device_id && left.inode == right.inode
}

#[derive(Debug)]
struct ProcessStatus {
    namespace_pids: Vec<u32>,
    uids: Vec<u32>,
    gids: Vec<u32>,
    supplementary_groups: Vec<u32>,
    no_new_privileges: u32,
    seccomp_mode: u32,
    seccomp_filter_count: u32,
    capability_sets: BTreeMap<String, String>,
    pid: u32,
    tgid: u32,
}

fn parse_status(bytes: &[u8]) -> Result<ProcessStatus, KernelNamespaceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| KernelNamespaceError::InvalidStatus)?;
    let wanted = [
        "NSpid",
        "Uid",
        "Gid",
        "Groups",
        "NoNewPrivs",
        "Seccomp",
        "Seccomp_filters",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "Pid",
        "Tgid",
    ];
    let wanted = wanted.into_iter().collect::<BTreeSet<_>>();
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if wanted.contains(name) && values.insert(name, value.trim()).is_some() {
            return Err(KernelNamespaceError::InvalidStatus);
        }
    }
    let mut capability_sets = BTreeMap::new();
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let value = required(&values, name)?;
        if value.is_empty()
            || value.len() > 32
            || value.bytes().any(|byte| !byte.is_ascii_hexdigit())
        {
            return Err(KernelNamespaceError::InvalidStatus);
        }
        capability_sets.insert(name.to_owned(), value.to_ascii_lowercase());
    }
    Ok(ProcessStatus {
        namespace_pids: parse_numbers(required(&values, "NSpid")?)?,
        uids: parse_numbers(required(&values, "Uid")?)?,
        gids: parse_numbers(required(&values, "Gid")?)?,
        supplementary_groups: parse_numbers_allow_empty(required(&values, "Groups")?)?,
        no_new_privileges: parse_one(required(&values, "NoNewPrivs")?)?,
        seccomp_mode: parse_one(required(&values, "Seccomp")?)?,
        seccomp_filter_count: parse_one(required(&values, "Seccomp_filters")?)?,
        capability_sets,
        pid: parse_one(required(&values, "Pid")?)?,
        tgid: parse_one(required(&values, "Tgid")?)?,
    })
}

fn required<'a>(
    values: &'a BTreeMap<&str, &str>,
    name: &str,
) -> Result<&'a str, KernelNamespaceError> {
    values
        .get(name)
        .copied()
        .ok_or(KernelNamespaceError::InvalidStatus)
}

fn parse_one(value: &str) -> Result<u32, KernelNamespaceError> {
    if value.is_empty() || value.bytes().any(|byte| !byte.is_ascii_digit()) {
        return Err(KernelNamespaceError::InvalidStatus);
    }
    value
        .parse()
        .map_err(|_| KernelNamespaceError::InvalidStatus)
}

fn parse_numbers(value: &str) -> Result<Vec<u32>, KernelNamespaceError> {
    let values = value
        .split_ascii_whitespace()
        .map(parse_one)
        .collect::<Result<Vec<_>, _>>()?;
    if values.is_empty() || values.len() > 1024 {
        return Err(KernelNamespaceError::InvalidStatus);
    }
    Ok(values)
}

fn parse_numbers_allow_empty(value: &str) -> Result<Vec<u32>, KernelNamespaceError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    parse_numbers(value)
}

fn verify_status(
    policy: &KernelNamespacePolicy,
    process_id: u32,
    status: &ProcessStatus,
) -> Result<(), KernelNamespaceError> {
    let controller_account_id = rustix::process::geteuid().as_raw();
    let controller_primary_group = rustix::process::getegid().as_raw();
    if status.pid != process_id
        || status.tgid != process_id
        || status.uids != vec![controller_account_id; 4]
        || status.gids != vec![controller_primary_group; 4]
        || status.namespace_pids.len() < 2
        || status.namespace_pids.first() != Some(&process_id)
        || (policy.require_container_init && status.namespace_pids.last() != Some(&1))
        || status.no_new_privileges != 1
        || status.seccomp_mode != 2
        || status.seccomp_filter_count == 0
        || (!policy.keep_supplementary_groups && !status.supplementary_groups.is_empty())
        || status
            .capability_sets
            .values()
            .any(|value| value.bytes().any(|byte| byte != b'0'))
    {
        return Err(KernelNamespaceError::StatusMismatch);
    }
    Ok(())
}

fn parse_apparmor_label(bytes: &[u8]) -> Result<String, KernelNamespaceError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| KernelNamespaceError::InvalidAppArmorLabel)?;
    let label = text.strip_suffix('\n').unwrap_or(text);
    if label.is_empty()
        || label.len() > 512
        || label.contains('\0')
        || label.contains('\n')
        || label.contains('\r')
    {
        return Err(KernelNamespaceError::InvalidAppArmorLabel);
    }
    Ok(label.to_owned())
}

fn parse_id_map(bytes: &[u8]) -> Result<Vec<IdMapEntry>, KernelNamespaceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| KernelNamespaceError::InvalidIdMap)?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let values = line
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| KernelNamespaceError::InvalidIdMap)?;
        if values.len() != 3 || values[2] == 0 {
            return Err(KernelNamespaceError::InvalidIdMap);
        }
        u64::from(values[0])
            .checked_add(u64::from(values[2]))
            .filter(|end| *end <= u64::from(u32::MAX) + 1)
            .ok_or(KernelNamespaceError::InvalidIdMap)?;
        u64::from(values[1])
            .checked_add(u64::from(values[2]))
            .filter(|end| *end <= u64::from(u32::MAX) + 1)
            .ok_or(KernelNamespaceError::InvalidIdMap)?;
        entries.push(IdMapEntry {
            namespace_start: values[0],
            host_start: values[1],
            length: values[2],
        });
    }
    if entries.is_empty() || entries.len() > 340 {
        return Err(KernelNamespaceError::InvalidIdMap);
    }
    for (index, left) in entries.iter().enumerate() {
        for right in entries.iter().skip(index + 1) {
            if ranges_overlap(
                left.namespace_start,
                left.length,
                right.namespace_start,
                right.length,
            ) || ranges_overlap(left.host_start, left.length, right.host_start, right.length)
            {
                return Err(KernelNamespaceError::InvalidIdMap);
            }
        }
    }
    Ok(entries)
}

fn ranges_overlap(left: u32, left_len: u32, right: u32, right_len: u32) -> bool {
    let left_end = u64::from(left) + u64::from(left_len);
    let right_end = u64::from(right) + u64::from(right_len);
    u64::from(left) < right_end && u64::from(right) < left_end
}

fn verify_mapped_id(
    entries: &[IdMapEntry],
    namespace_id: u32,
    expected_host_id: u32,
    kind: &'static str,
) -> Result<(), KernelNamespaceError> {
    let mut observed = None;
    for entry in entries {
        let start = u64::from(entry.namespace_start);
        let end = start + u64::from(entry.length);
        if (start..end).contains(&u64::from(namespace_id)) {
            let mapped = u64::from(entry.host_start) + u64::from(namespace_id) - start;
            if observed.replace(mapped).is_some() {
                return Err(KernelNamespaceError::InvalidIdMap);
            }
        }
    }
    if observed != Some(u64::from(expected_host_id)) {
        return Err(KernelNamespaceError::IdentityMapMismatch { kind });
    }
    Ok(())
}

fn current_unix_milliseconds() -> Result<u64, KernelNamespaceError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| KernelNamespaceError::InvalidSystemClock)?
        .as_millis()
        .try_into()
        .map_err(|_| KernelNamespaceError::InvalidSystemClock)
}

#[derive(Debug, Error)]
pub enum KernelNamespaceError {
    #[error("kernel namespace policy version {actual} is unsupported")]
    UnsupportedVersion { actual: u32 },
    #[error("expected AppArmor profile name is invalid")]
    InvalidAppArmorProfile,
    #[error(transparent)]
    ProcessIdentity(#[from] ProcessIdentityError),
    #[error("cannot inspect {kind} namespace: {source}")]
    InspectNamespace {
        kind: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{kind} namespace has an invalid link or inode identity")]
    InvalidNamespaceIdentity { kind: String },
    #[error("target process still shares the controller's {kind} namespace")]
    SharedNamespace { kind: &'static str },
    #[error("target process changed its {kind} namespace during inspection")]
    NamespaceChanged { kind: String },
    #[error("process status is missing, malformed, or ambiguous")]
    InvalidStatus,
    #[error("effective process identity, capabilities, PID ancestry, or sandbox status differ")]
    StatusMismatch,
    #[error("process AppArmor label is missing, malformed, or ambiguous")]
    InvalidAppArmorLabel,
    #[error("effective AppArmor label {actual:?} does not match {expected:?}")]
    AppArmorMismatch { expected: String, actual: String },
    #[error("process UID or GID map is invalid or ambiguous")]
    InvalidIdMap,
    #[error("container {kind} does not map to the controller's effective identity")]
    IdentityMapMismatch { kind: &'static str },
    #[error("system clock cannot be represented in the namespace receipt")]
    InvalidSystemClock,
}

#[cfg(test)]
mod tests {
    use super::{KernelNamespacePolicy, parse_id_map, parse_status, verify_process_namespaces};

    #[test]
    fn strict_status_and_id_map_parsers_accept_complete_fixtures() {
        let status = b"Tgid:\t42\nPid:\t42\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNSpid:\t42\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        let parsed = parse_status(status).expect("complete status fixture");
        assert_eq!(parsed.namespace_pids, vec![42, 1]);
        assert!(parsed.supplementary_groups.is_empty());
        let map = parse_id_map(b"      1000       1000          1\n")
            .expect("valid one-line identity map");
        assert_eq!(map[0].namespace_start, 1000);
        assert!(parse_id_map(b"1000 1000 2\n1001 2000 1\n").is_err());
    }

    #[test]
    fn current_process_is_rejected_because_namespaces_are_not_private() {
        let policy = KernelNamespacePolicy {
            version: 1,
            run_as_uid: rustix::process::geteuid().as_raw(),
            run_as_gid: rustix::process::getegid().as_raw(),
            keep_supplementary_groups: true,
            require_container_init: false,
            expected_apparmor_profile: None,
        };
        assert!(verify_process_namespaces(&policy, std::process::id()).is_err());
    }
}
