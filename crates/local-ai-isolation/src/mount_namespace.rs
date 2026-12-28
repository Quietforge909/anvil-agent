use crate::process_identity::{ProcessGuard, ProcessIdentityError, read_bounded_proc_file};
use crate::{OciBindMount, OciTmpfsMount};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const EFFECTIVE_MOUNT_POLICY_VERSION: u32 = 1;
pub const EFFECTIVE_MOUNT_RECEIPT_VERSION: u32 = 1;
const MAX_MOUNT_ENTRIES: usize = 4096;
const MAX_MOUNTS: usize = 32;
const MAX_TMPFS: usize = 16;
const MIN_TMPFS_BYTES: u64 = 1024 * 1024;
const MAX_TMPFS_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectiveMountPolicy {
    pub version: u32,
    pub require_read_only_root: bool,
    pub mounts: Vec<OciBindMount>,
    pub tmpfs: Vec<OciTmpfsMount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FilesystemIdentity {
    pub device_id: u64,
    pub inode: u64,
    pub file_type: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveBindMount {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub read_only: bool,
    pub allow_execution: bool,
    pub mount_id: u32,
    pub filesystem_type: String,
    pub mount_options: Vec<String>,
    pub source_identity: FilesystemIdentity,
    pub target_identity: FilesystemIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveTmpfsMount {
    pub destination: PathBuf,
    pub requested_size_bytes: u64,
    pub effective_size_bytes: u64,
    pub mount_id: u32,
    pub mount_options: Vec<String>,
    pub super_options: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveMountReceipt {
    pub version: u32,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub observed_unix_milliseconds: u64,
    pub mount_namespace_device_id: u64,
    pub mount_namespace_inode: u64,
    pub root_read_only: bool,
    pub root_private: bool,
    pub mountinfo_sha256: String,
    pub bind_mounts: Vec<EffectiveBindMount>,
    pub tmpfs_mounts: Vec<EffectiveTmpfsMount>,
}

impl EffectiveMountPolicy {
    /// Validate a bounded effective-mount request.
    ///
    /// # Errors
    ///
    /// Returns [`MountNamespaceError`] for unsupported versions, excessive or
    /// overlapping destinations, unsafe paths, invalid sources, or tmpfs sizes.
    pub fn validate(&self) -> Result<(), MountNamespaceError> {
        if self.version != EFFECTIVE_MOUNT_POLICY_VERSION {
            return Err(MountNamespaceError::UnsupportedVersion {
                actual: self.version,
            });
        }
        if self.mounts.len() > MAX_MOUNTS || self.tmpfs.len() > MAX_TMPFS {
            return Err(MountNamespaceError::TooManyMounts);
        }
        let mut destinations = Vec::with_capacity(self.mounts.len() + self.tmpfs.len());
        for mount in &self.mounts {
            validate_path(&mount.destination)?;
            validate_source(&mount.source)?;
            destinations.push(&mount.destination);
        }
        for mount in &self.tmpfs {
            validate_path(&mount.destination)?;
            if !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&mount.size_bytes) {
                return Err(MountNamespaceError::InvalidTmpfsSize);
            }
            destinations.push(&mount.destination);
        }
        for (index, left) in destinations.iter().enumerate() {
            for right in destinations.iter().skip(index + 1) {
                if left == right || left.starts_with(right) || right.starts_with(left) {
                    return Err(MountNamespaceError::OverlappingDestinations);
                }
            }
        }
        Ok(())
    }
}

/// Verify the effective root, bind mounts, tmpfs mounts, source identities,
/// mount flags, propagation state, and absence of nested mount shadowing for a
/// live process.
///
/// # Errors
///
/// Returns [`MountNamespaceError`] if the process changes lifetime or mount
/// namespace, mountinfo is malformed, root policy differs, a source identity
/// changes, a destination is missing/stacked/shadowed, flags differ, or tmpfs
/// capacity differs from the requested size.
pub fn verify_process_mounts(
    policy: &EffectiveMountPolicy,
    process_id: u32,
    expected_start_time_ticks: u64,
) -> Result<EffectiveMountReceipt, MountNamespaceError> {
    policy.validate()?;
    let guard = ProcessGuard::open(process_id)?;
    if guard.start_time_ticks() != expected_start_time_ticks {
        return Err(MountNamespaceError::ProcessLifetimeMismatch);
    }
    let namespace_path = PathBuf::from(format!("/proc/{process_id}/ns/mnt"));
    let namespace_before = fs::metadata(&namespace_path).map_err(MountNamespaceError::Inspect)?;
    let mountinfo_path = PathBuf::from(format!("/proc/{process_id}/mountinfo"));
    let mountinfo = read_bounded_proc_file(&mountinfo_path, "process mountinfo")?;
    let entries = parse_mountinfo(&mountinfo)?;
    let root = find_one(&entries, Path::new("/"))?;
    let root_read_only = has_option(&root.mount_options, "ro");
    let root_private = is_private(root);
    if (policy.require_read_only_root && !root_read_only) || !root_private {
        return Err(MountNamespaceError::RootMountMismatch);
    }

    let mut bind_mounts = Vec::with_capacity(policy.mounts.len());
    for expected in &policy.mounts {
        bind_mounts.push(verify_bind(&entries, expected, process_id)?);
    }
    let mut tmpfs_mounts = Vec::with_capacity(policy.tmpfs.len());
    for expected in &policy.tmpfs {
        tmpfs_mounts.push(verify_tmpfs(&entries, expected, process_id)?);
    }

    let namespace_after = fs::metadata(&namespace_path).map_err(MountNamespaceError::Inspect)?;
    if namespace_before.dev() != namespace_after.dev()
        || namespace_before.ino() != namespace_after.ino()
    {
        return Err(MountNamespaceError::MountNamespaceChanged);
    }
    guard.checkpoint()?;
    Ok(EffectiveMountReceipt {
        version: EFFECTIVE_MOUNT_RECEIPT_VERSION,
        process_id,
        process_start_time_ticks: guard.start_time_ticks(),
        observed_unix_milliseconds: current_unix_milliseconds()?,
        mount_namespace_device_id: namespace_before.dev(),
        mount_namespace_inode: namespace_before.ino(),
        root_read_only,
        root_private,
        mountinfo_sha256: lower_hex(&Sha256::digest(&mountinfo)),
        bind_mounts,
        tmpfs_mounts,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MountInfoEntry {
    mount_id: u32,
    parent_id: u32,
    major: u32,
    minor: u32,
    root: PathBuf,
    mount_point: PathBuf,
    mount_options: BTreeSet<String>,
    optional_fields: Vec<String>,
    filesystem_type: String,
    source: String,
    super_options: BTreeSet<String>,
}

fn parse_mountinfo(bytes: &[u8]) -> Result<Vec<MountInfoEntry>, MountNamespaceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| MountNamespaceError::InvalidMountinfo)?;
    let mut entries = Vec::new();
    let mut ids = BTreeSet::new();
    for line in text.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let separator = fields
            .iter()
            .position(|field| *field == "-")
            .ok_or(MountNamespaceError::InvalidMountinfo)?;
        if separator < 6 || fields.len() < separator + 4 {
            return Err(MountNamespaceError::InvalidMountinfo);
        }
        let mount_id = parse_decimal(fields[0])?;
        let parent_id = parse_decimal(fields[1])?;
        let (major, minor) = parse_device(fields[2])?;
        if !ids.insert(mount_id) {
            return Err(MountNamespaceError::InvalidMountinfo);
        }
        let root = PathBuf::from(decode_mount_field(fields[3])?);
        let mount_point = PathBuf::from(decode_mount_field(fields[4])?);
        validate_path(&root)?;
        validate_path(&mount_point)?;
        let mount_options = parse_options(fields[5])?;
        let optional_fields = fields[6..separator]
            .iter()
            .map(|field| validate_token(field).map(ToOwned::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        let filesystem_type = validate_token(fields[separator + 1])?.to_owned();
        let source = decode_mount_field(fields[separator + 2])?;
        let super_options = parse_options(fields[separator + 3])?;
        entries.push(MountInfoEntry {
            mount_id,
            parent_id,
            major,
            minor,
            root,
            mount_point,
            mount_options,
            optional_fields,
            filesystem_type,
            source,
            super_options,
        });
        if entries.len() > MAX_MOUNT_ENTRIES {
            return Err(MountNamespaceError::TooManyMountEntries);
        }
    }
    if entries.is_empty() {
        return Err(MountNamespaceError::InvalidMountinfo);
    }
    Ok(entries)
}

fn verify_bind(
    entries: &[MountInfoEntry],
    expected: &OciBindMount,
    process_id: u32,
) -> Result<EffectiveBindMount, MountNamespaceError> {
    let source_before = fs::metadata(&expected.source).map_err(MountNamespaceError::Inspect)?;
    let entry = find_one(entries, &expected.destination)?;
    verify_common_options(entry, expected.read_only, expected.allow_execution)?;
    reject_nested(entries, &expected.destination)?;
    let target_path = process_root_path(process_id, &expected.destination)?;
    let target = fs::metadata(&target_path).map_err(MountNamespaceError::Inspect)?;
    let source_after = fs::metadata(&expected.source).map_err(MountNamespaceError::Inspect)?;
    if !same_metadata(&source_before, &source_after)
        || source_before.dev() != target.dev()
        || source_before.ino() != target.ino()
        || source_before.file_type() != target.file_type()
    {
        return Err(MountNamespaceError::BindIdentityMismatch {
            destination: expected.destination.clone(),
        });
    }
    Ok(EffectiveBindMount {
        source: expected.source.clone(),
        destination: expected.destination.clone(),
        read_only: expected.read_only,
        allow_execution: expected.allow_execution,
        mount_id: entry.mount_id,
        filesystem_type: entry.filesystem_type.clone(),
        mount_options: entry.mount_options.iter().cloned().collect(),
        source_identity: filesystem_identity(&source_before),
        target_identity: filesystem_identity(&target),
    })
}

fn verify_tmpfs(
    entries: &[MountInfoEntry],
    expected: &OciTmpfsMount,
    process_id: u32,
) -> Result<EffectiveTmpfsMount, MountNamespaceError> {
    let entry = find_one(entries, &expected.destination)?;
    if entry.filesystem_type != "tmpfs" || entry.source != "tmpfs" {
        return Err(MountNamespaceError::TmpfsMismatch {
            destination: expected.destination.clone(),
        });
    }
    verify_common_options(entry, false, false)?;
    reject_nested(entries, &expected.destination)?;
    let target_path = process_root_path(process_id, &expected.destination)?;
    let target = File::open(&target_path).map_err(MountNamespaceError::Inspect)?;
    let statistics = rustix::fs::fstatvfs(&target)
        .map_err(std::io::Error::from)
        .map_err(MountNamespaceError::Inspect)?;
    let fragment_size = if statistics.f_frsize == 0 {
        statistics.f_bsize
    } else {
        statistics.f_frsize
    };
    let effective_size_bytes = statistics
        .f_blocks
        .checked_mul(fragment_size)
        .ok_or(MountNamespaceError::CapacityOverflow)?;
    if effective_size_bytes != expected.size_bytes {
        return Err(MountNamespaceError::TmpfsSizeMismatch {
            destination: expected.destination.clone(),
            expected: expected.size_bytes,
            actual: effective_size_bytes,
        });
    }
    Ok(EffectiveTmpfsMount {
        destination: expected.destination.clone(),
        requested_size_bytes: expected.size_bytes,
        effective_size_bytes,
        mount_id: entry.mount_id,
        mount_options: entry.mount_options.iter().cloned().collect(),
        super_options: entry.super_options.iter().cloned().collect(),
    })
}

fn verify_common_options(
    entry: &MountInfoEntry,
    read_only: bool,
    allow_execution: bool,
) -> Result<(), MountNamespaceError> {
    let expected_access = if read_only { "ro" } else { "rw" };
    let rejected_access = if read_only { "rw" } else { "ro" };
    if !has_option(&entry.mount_options, expected_access)
        || has_option(&entry.mount_options, rejected_access)
        || !has_option(&entry.mount_options, "nodev")
        || !has_option(&entry.mount_options, "nosuid")
        || (allow_execution && has_option(&entry.mount_options, "noexec"))
        || (!allow_execution && !has_option(&entry.mount_options, "noexec"))
        || !is_private(entry)
    {
        return Err(MountNamespaceError::MountOptionsMismatch {
            destination: entry.mount_point.clone(),
        });
    }
    Ok(())
}

fn find_one<'a>(
    entries: &'a [MountInfoEntry],
    destination: &Path,
) -> Result<&'a MountInfoEntry, MountNamespaceError> {
    let mut matches = entries
        .iter()
        .filter(|entry| entry.mount_point == destination);
    let result = matches
        .next()
        .ok_or_else(|| MountNamespaceError::MissingMount {
            destination: destination.to_path_buf(),
        })?;
    if matches.next().is_some() {
        return Err(MountNamespaceError::StackedMount {
            destination: destination.to_path_buf(),
        });
    }
    Ok(result)
}

fn reject_nested(
    entries: &[MountInfoEntry],
    destination: &Path,
) -> Result<(), MountNamespaceError> {
    if entries
        .iter()
        .any(|entry| entry.mount_point != destination && entry.mount_point.starts_with(destination))
    {
        return Err(MountNamespaceError::NestedMount {
            destination: destination.to_path_buf(),
        });
    }
    Ok(())
}

fn is_private(entry: &MountInfoEntry) -> bool {
    !entry.optional_fields.iter().any(|field| {
        field.starts_with("shared:")
            || field.starts_with("master:")
            || field.starts_with("propagate_from:")
    })
}

fn process_root_path(process_id: u32, destination: &Path) -> Result<PathBuf, MountNamespaceError> {
    let relative = destination
        .strip_prefix("/")
        .map_err(|_| MountNamespaceError::InvalidPath)?;
    Ok(PathBuf::from(format!("/proc/{process_id}/root")).join(relative))
}

fn validate_source(path: &Path) -> Result<(), MountNamespaceError> {
    validate_path(path)?;
    let canonical = fs::canonicalize(path).map_err(MountNamespaceError::Inspect)?;
    if canonical != path {
        return Err(MountNamespaceError::NonCanonicalSource { canonical });
    }
    let metadata = fs::metadata(path).map_err(MountNamespaceError::Inspect)?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(MountNamespaceError::InvalidSourceType);
    }
    Ok(())
}

fn validate_path(path: &Path) -> Result<(), MountNamespaceError> {
    let Some(text) = path.to_str() else {
        return Err(MountNamespaceError::InvalidPath);
    };
    if text.len() > 4096
        || text.as_bytes().contains(&0)
        || !path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(MountNamespaceError::InvalidPath);
    }
    Ok(())
}

fn parse_decimal(value: &str) -> Result<u32, MountNamespaceError> {
    if value.is_empty() || value.bytes().any(|byte| !byte.is_ascii_digit()) {
        return Err(MountNamespaceError::InvalidMountinfo);
    }
    value
        .parse()
        .map_err(|_| MountNamespaceError::InvalidMountinfo)
}

fn parse_device(value: &str) -> Result<(u32, u32), MountNamespaceError> {
    let (major, minor) = value
        .split_once(':')
        .ok_or(MountNamespaceError::InvalidMountinfo)?;
    Ok((parse_decimal(major)?, parse_decimal(minor)?))
}

fn parse_options(value: &str) -> Result<BTreeSet<String>, MountNamespaceError> {
    let mut options = BTreeSet::new();
    for option in value.split(',') {
        let option = validate_token(option)?;
        if !options.insert(option.to_owned()) {
            return Err(MountNamespaceError::InvalidMountinfo);
        }
    }
    if options.is_empty() {
        return Err(MountNamespaceError::InvalidMountinfo);
    }
    Ok(options)
}

fn validate_token(value: &str) -> Result<&str, MountNamespaceError> {
    if value.is_empty()
        || value.len() > 4096
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'.' | b':' | b'=' | b'/' | b'\\'))
        })
    {
        return Err(MountNamespaceError::InvalidMountinfo);
    }
    Ok(value)
}

fn decode_mount_field(value: &str) -> Result<String, MountNamespaceError> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            output.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 3 >= bytes.len() || !bytes[index + 1..=index + 3].iter().all(u8::is_ascii_digit)
        {
            return Err(MountNamespaceError::InvalidMountinfo);
        }
        let encoded = (bytes[index + 1] - b'0') * 64
            + (bytes[index + 2] - b'0') * 8
            + (bytes[index + 3] - b'0');
        if !matches!(encoded, b' ' | b'\t' | b'\n' | b'\\') {
            return Err(MountNamespaceError::InvalidMountinfo);
        }
        output.push(encoded);
        index += 4;
    }
    String::from_utf8(output).map_err(|_| MountNamespaceError::InvalidMountinfo)
}

fn has_option(options: &BTreeSet<String>, option: &str) -> bool {
    options.contains(option)
}

fn same_metadata(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.file_type() == right.file_type()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn filesystem_identity(metadata: &Metadata) -> FilesystemIdentity {
    let file_type = if metadata.is_dir() {
        "directory"
    } else {
        "file"
    };
    FilesystemIdentity {
        device_id: metadata.dev(),
        inode: metadata.ino(),
        file_type: file_type.to_owned(),
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn current_unix_milliseconds() -> Result<u64, MountNamespaceError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MountNamespaceError::InvalidSystemClock)?
        .as_millis()
        .try_into()
        .map_err(|_| MountNamespaceError::InvalidSystemClock)
}

#[derive(Debug, Error)]
pub enum MountNamespaceError {
    #[error("effective mount policy version {actual} is unsupported")]
    UnsupportedVersion { actual: u32 },
    #[error("effective mount policy contains too many mounts")]
    TooManyMounts,
    #[error("effective mount path must be absolute, bounded, UTF-8, and traversal-free")]
    InvalidPath,
    #[error("mount source is noncanonical and resolves to {canonical:?}")]
    NonCanonicalSource { canonical: PathBuf },
    #[error("mount source must be a directory or regular file")]
    InvalidSourceType,
    #[error("effective mount destinations overlap")]
    OverlappingDestinations,
    #[error("tmpfs size is outside the bounded policy")]
    InvalidTmpfsSize,
    #[error(transparent)]
    ProcessIdentity(#[from] ProcessIdentityError),
    #[error("mount receipt process lifetime differs from the preceding receipt")]
    ProcessLifetimeMismatch,
    #[error("cannot inspect effective mount state: {0}")]
    Inspect(#[source] std::io::Error),
    #[error("mountinfo is malformed or ambiguous")]
    InvalidMountinfo,
    #[error("mountinfo contains too many entries")]
    TooManyMountEntries,
    #[error("effective root mount is writable or propagation-connected")]
    RootMountMismatch,
    #[error("required mount is missing at {destination:?}")]
    MissingMount { destination: PathBuf },
    #[error("multiple stacked mounts exist at {destination:?}")]
    StackedMount { destination: PathBuf },
    #[error("an unapproved nested mount shadows content below {destination:?}")]
    NestedMount { destination: PathBuf },
    #[error("mount flags or propagation differ at {destination:?}")]
    MountOptionsMismatch { destination: PathBuf },
    #[error("bind mount target identity differs at {destination:?}")]
    BindIdentityMismatch { destination: PathBuf },
    #[error("mount at {destination:?} is not the required tmpfs")]
    TmpfsMismatch { destination: PathBuf },
    #[error("tmpfs capacity arithmetic overflowed")]
    CapacityOverflow,
    #[error("tmpfs at {destination:?} has {actual} bytes, expected {expected}")]
    TmpfsSizeMismatch {
        destination: PathBuf,
        expected: u64,
        actual: u64,
    },
    #[error("process changed mount namespace during inspection")]
    MountNamespaceChanged,
    #[error("system clock cannot be represented in the mount receipt")]
    InvalidSystemClock,
}

#[cfg(test)]
mod tests {
    use super::{decode_mount_field, parse_mountinfo};

    #[test]
    fn strict_mountinfo_parser_handles_kernel_escapes_and_rejects_ambiguity() {
        let fixture = b"36 35 98:0 /source\\040dir /target\\040dir ro,nodev,nosuid,noexec master:1 - ext4 /dev/root rw,errors=continue\n";
        let parsed = parse_mountinfo(fixture).expect("valid mountinfo fixture");
        assert_eq!(parsed[0].mount_id, 36);
        assert_eq!(parsed[0].parent_id, 35);
        assert_eq!((parsed[0].major, parsed[0].minor), (98, 0));
        assert_eq!(parsed[0].root.to_str(), Some("/source dir"));
        assert_eq!(parsed[0].mount_point.to_str(), Some("/target dir"));
        assert_eq!(
            decode_mount_field(r"a\134b").expect("escaped slash"),
            r"a\b"
        );
        assert!(parse_mountinfo(b"36 malformed\n").is_err());
        assert!(
            parse_mountinfo(b"36 35 1:1 / / rw - ext4 x rw\n36 35 1:1 / /x rw - ext4 x rw\n")
                .is_err()
        );
    }
}
