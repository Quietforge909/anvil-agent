use super::PinnedRuntimeTree;
use local_ai_core::Sha256Digest;
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::Read as _,
    path::{Component, Path, PathBuf},
};
use thiserror::Error;

#[cfg(target_os = "linux")]
use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};
#[cfg(windows)]
use std::os::windows::{
    ffi::OsStrExt as _,
    fs::{MetadataExt as _, OpenOptionsExt as _},
};

#[cfg(target_os = "linux")]
const DIGEST_DOMAIN: &[u8] = b"local-ai-runtime-tree-v1\0";
#[cfg(windows)]
const DIGEST_DOMAIN: &[u8] = b"local-ai-runtime-tree-windows-v1\0";
const HASH_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeTreeLimits {
    pub maximum_files: u64,
    pub maximum_directories: u64,
    pub maximum_symlinks: u64,
    pub maximum_total_file_bytes: u64,
    pub maximum_path_bytes: usize,
}

impl Default for RuntimeTreeLimits {
    fn default() -> Self {
        Self {
            maximum_files: 1_000_000,
            maximum_directories: 100_000,
            maximum_symlinks: 100_000,
            maximum_total_file_bytes: 1024 * 1024 * 1024 * 1024,
            maximum_path_bytes: 4096,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ShapeEntry {
    relative: PathBuf,
    kind: EntryKind,
    mode: u32,
    length: u64,
    #[cfg(target_os = "linux")]
    device: u64,
    #[cfg(target_os = "linux")]
    inode: u64,
    #[cfg(target_os = "linux")]
    links: u64,
    #[cfg(target_os = "linux")]
    modified_seconds: i64,
    #[cfg(target_os = "linux")]
    modified_nanoseconds: i64,
    #[cfg(target_os = "linux")]
    changed_seconds: i64,
    #[cfg(target_os = "linux")]
    changed_nanoseconds: i64,
    #[cfg(windows)]
    native_state: local_ai_host::filesystem::FileState,
    symlink_target: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryKind {
    Directory,
    File,
    Symlink,
}

struct ScanReceipt {
    sha256: Sha256Digest,
    file_count: u64,
    directory_count: u64,
    symlink_count: u64,
    total_file_bytes: u64,
}

/// Measure one platform-specific, read-only runtime tree.
///
/// Paths, entry type, native permission/attribute mode, ordinary-file bytes, and
/// relative symlink targets contribute to the identity. Volatile inode and time
/// fields are used only to reject a tree that changes while it is measured.
/// Linux keeps its original byte domain. Windows uses UTF-16LE paths and file
/// attributes under a separate domain; identities are deliberately OS-specific.
pub fn measure_runtime_tree(
    root: &Path,
    limits: RuntimeTreeLimits,
) -> Result<PinnedRuntimeTree, RuntimeTreeError> {
    validate_limits(limits)?;
    let root = canonical_root(root)?;
    let receipt = scan(&root, limits)?;
    Ok(PinnedRuntimeTree {
        root,
        sha256: receipt.sha256,
        file_count: receipt.file_count,
        directory_count: receipt.directory_count,
        symlink_count: receipt.symlink_count,
        total_file_bytes: receipt.total_file_bytes,
    })
}

/// Recompute and compare one admitted runtime tree before an action starts.
pub fn verify_runtime_tree(identity: &PinnedRuntimeTree) -> Result<(), RuntimeTreeError> {
    if identity.file_count == 0 || identity.total_file_bytes == 0 {
        return Err(RuntimeTreeError::InvalidIdentity);
    }
    let root = canonical_root(&identity.root)?;
    if root != identity.root {
        return Err(RuntimeTreeError::InvalidRoot);
    }
    let limits = RuntimeTreeLimits {
        maximum_files: identity.file_count,
        maximum_directories: identity.directory_count,
        maximum_symlinks: identity.symlink_count,
        maximum_total_file_bytes: identity.total_file_bytes,
        maximum_path_bytes: 4096,
    };
    let observed = scan(&root, limits)?;
    if observed.sha256 != identity.sha256
        || observed.file_count != identity.file_count
        || observed.directory_count != identity.directory_count
        || observed.symlink_count != identity.symlink_count
        || observed.total_file_bytes != identity.total_file_bytes
    {
        return Err(RuntimeTreeError::IdentityChanged);
    }
    Ok(())
}

fn validate_limits(limits: RuntimeTreeLimits) -> Result<(), RuntimeTreeError> {
    if limits.maximum_files == 0
        || limits.maximum_total_file_bytes == 0
        || limits.maximum_path_bytes == 0
        || limits.maximum_path_bytes > 1024 * 1024
    {
        return Err(RuntimeTreeError::InvalidLimits);
    }
    Ok(())
}

fn canonical_root(root: &Path) -> Result<PathBuf, RuntimeTreeError> {
    let canonical = fs::canonicalize(root)?;
    let metadata = fs::symlink_metadata(root)?;
    if canonical.parent().is_none()
        || canonical != root
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
    {
        return Err(RuntimeTreeError::InvalidRoot);
    }
    Ok(canonical)
}

fn scan(root: &Path, limits: RuntimeTreeLimits) -> Result<ScanReceipt, RuntimeTreeError> {
    #[cfg(target_os = "linux")]
    let root_before = fs::symlink_metadata(root)?;
    #[cfg(windows)]
    let root_before = windows_path_state(root)?;
    let before = collect_shape(root, limits)?;
    let mut digest = Sha256::new();
    digest.update(DIGEST_DOMAIN);
    let mut file_count = 0_u64;
    let mut directory_count = 0_u64;
    let mut symlink_count = 0_u64;
    let mut total_file_bytes = 0_u64;
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    for entry in &before {
        update_path_and_mode(&mut digest, entry)?;
        match entry.kind {
            EntryKind::Directory => {
                digest.update(b"D");
                directory_count = checked_increment(directory_count)?;
            }
            EntryKind::Symlink => {
                digest.update(b"L");
                let target = entry
                    .symlink_target
                    .as_ref()
                    .ok_or(RuntimeTreeError::TreeChanged)?;
                update_bytes(&mut digest, &path_bytes(target.as_os_str()))?;
                symlink_count = checked_increment(symlink_count)?;
            }
            EntryKind::File => {
                digest.update(b"F");
                digest.update(entry.length.to_be_bytes());
                let path = root.join(&entry.relative);
                let before_path = fs::symlink_metadata(&path)?;
                if !path_matches(entry, &path, &before_path)? {
                    return Err(RuntimeTreeError::FileChanged);
                }
                let mut file = File::open(&path)?;
                if !open_file_matches(entry, &file)? {
                    return Err(RuntimeTreeError::FileChanged);
                }
                let mut observed = 0_u64;
                loop {
                    let read = file.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    observed = observed
                        .checked_add(u64::try_from(read).map_err(|_| RuntimeTreeError::Overflow)?)
                        .ok_or(RuntimeTreeError::Overflow)?;
                    if observed > entry.length {
                        return Err(RuntimeTreeError::FileChanged);
                    }
                    digest.update(&buffer[..read]);
                }
                if observed != entry.length
                    || !open_file_matches(entry, &file)?
                    || !path_matches(entry, &path, &fs::symlink_metadata(&path)?)?
                {
                    return Err(RuntimeTreeError::FileChanged);
                }
                total_file_bytes = total_file_bytes
                    .checked_add(observed)
                    .ok_or(RuntimeTreeError::Overflow)?;
                file_count = checked_increment(file_count)?;
            }
        }
    }
    #[cfg(target_os = "linux")]
    let root_after = fs::symlink_metadata(root)?;
    #[cfg(windows)]
    let root_after = windows_path_state(root)?;
    let after = collect_shape(root, limits)?;
    if !same_root_state(&root_before, &root_after) || before != after {
        return Err(RuntimeTreeError::TreeChanged);
    }
    Ok(ScanReceipt {
        sha256: Sha256Digest::from_bytes(digest.finalize().into()),
        file_count,
        directory_count,
        symlink_count,
        total_file_bytes,
    })
}

fn collect_shape(
    root: &Path,
    limits: RuntimeTreeLimits,
) -> Result<Vec<ShapeEntry>, RuntimeTreeError> {
    let mut observed_files = 0_u64;
    let mut observed_directories = 0_u64;
    let mut observed_symlinks = 0_u64;
    let mut observed_bytes = 0_u64;
    let mut pending = vec![root.to_owned()];
    let mut entries = Vec::new();
    while let Some(directory) = pending.pop() {
        let mut children = fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by(|left, right| {
            path_bytes(&left.file_name()).cmp(&path_bytes(&right.file_name()))
        });
        for child in children.into_iter().rev() {
            let path = child.path();
            let relative = path
                .strip_prefix(root)
                .map_err(|_| RuntimeTreeError::PathEscaped)?
                .to_owned();
            if path_bytes(relative.as_os_str()).len() > limits.maximum_path_bytes {
                return Err(RuntimeTreeError::PathTooLong);
            }
            let metadata = fs::symlink_metadata(&path)?;
            let (kind, symlink_target) = if metadata.file_type().is_dir() {
                observed_directories = checked_increment(observed_directories)?;
                if observed_directories > limits.maximum_directories {
                    return Err(RuntimeTreeError::LimitExceeded);
                }
                pending.push(path.clone());
                (EntryKind::Directory, None)
            } else if metadata.file_type().is_file() {
                observed_files = checked_increment(observed_files)?;
                observed_bytes = observed_bytes
                    .checked_add(metadata.len())
                    .ok_or(RuntimeTreeError::Overflow)?;
                if observed_files > limits.maximum_files
                    || observed_bytes > limits.maximum_total_file_bytes
                {
                    return Err(RuntimeTreeError::LimitExceeded);
                }
                (EntryKind::File, None)
            } else if metadata.file_type().is_symlink() {
                observed_symlinks = checked_increment(observed_symlinks)?;
                if observed_symlinks > limits.maximum_symlinks {
                    return Err(RuntimeTreeError::LimitExceeded);
                }
                let target = fs::read_link(&path)?;
                validate_symlink(root, &relative, &target)?;
                (EntryKind::Symlink, Some(target))
            } else {
                return Err(RuntimeTreeError::UnsupportedFileType);
            };
            #[cfg(target_os = "linux")]
            entries.push(shape_entry(relative, kind, symlink_target, &metadata));
            #[cfg(windows)]
            entries.push(ShapeEntry {
                relative,
                kind,
                mode: metadata.file_attributes(),
                length: metadata.len(),
                native_state: windows_path_state(&path)?,
                symlink_target,
            });
        }
    }
    entries.sort_by(|left, right| {
        path_bytes(left.relative.as_os_str()).cmp(&path_bytes(right.relative.as_os_str()))
    });
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn shape_entry(
    relative: PathBuf,
    kind: EntryKind,
    symlink_target: Option<PathBuf>,
    metadata: &Metadata,
) -> ShapeEntry {
    ShapeEntry {
        relative,
        kind,
        mode: metadata.mode() & 0o7777,
        length: metadata.len(),
        device: metadata.dev(),
        inode: metadata.ino(),
        links: metadata.nlink(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
        symlink_target,
    }
}

fn update_path_and_mode(digest: &mut Sha256, entry: &ShapeEntry) -> Result<(), RuntimeTreeError> {
    update_bytes(digest, &path_bytes(entry.relative.as_os_str()))?;
    digest.update(entry.mode.to_be_bytes());
    Ok(())
}

fn update_bytes(digest: &mut Sha256, bytes: &[u8]) -> Result<(), RuntimeTreeError> {
    digest.update(
        u32::try_from(bytes.len())
            .map_err(|_| RuntimeTreeError::PathTooLong)?
            .to_be_bytes(),
    );
    digest.update(bytes);
    Ok(())
}

fn validate_symlink(root: &Path, relative: &Path, target: &Path) -> Result<(), RuntimeTreeError> {
    if target.is_absolute() {
        return Err(RuntimeTreeError::SymlinkEscaped);
    }
    let mut normalized = Vec::new();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            if let Component::Normal(name) = component {
                normalized.push(name.to_owned());
            }
        }
    }
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => normalized.push(name.to_owned()),
            Component::ParentDir => {
                normalized.pop().ok_or(RuntimeTreeError::SymlinkEscaped)?;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RuntimeTreeError::SymlinkEscaped);
            }
        }
    }
    let mut destination = root.to_owned();
    for component in normalized {
        destination.push(component);
    }
    let canonical = fs::canonicalize(destination)?;
    if canonical != root && !canonical.starts_with(root) {
        return Err(RuntimeTreeError::SymlinkEscaped);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn same_state(expected: &ShapeEntry, observed: &Metadata) -> bool {
    expected.kind == metadata_kind(observed)
        && expected.mode == observed.mode() & 0o7777
        && expected.length == observed.len()
        && expected.device == observed.dev()
        && expected.inode == observed.ino()
        && expected.links == observed.nlink()
        && expected.modified_seconds == observed.mtime()
        && expected.modified_nanoseconds == observed.mtime_nsec()
        && expected.changed_seconds == observed.ctime()
        && expected.changed_nanoseconds == observed.ctime_nsec()
}

#[cfg(target_os = "linux")]
fn same_metadata_state(first: &Metadata, second: &Metadata) -> bool {
    first.mode() == second.mode()
        && first.len() == second.len()
        && first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.nlink() == second.nlink()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
        && first.ctime() == second.ctime()
        && first.ctime_nsec() == second.ctime_nsec()
}

fn metadata_kind(metadata: &Metadata) -> EntryKind {
    if metadata.file_type().is_dir() {
        EntryKind::Directory
    } else if metadata.file_type().is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::File
    }
}

#[cfg(target_os = "linux")]
fn path_bytes(path: &std::ffi::OsStr) -> std::borrow::Cow<'_, [u8]> {
    std::borrow::Cow::Borrowed(path.as_bytes())
}
#[cfg(windows)]
fn path_bytes(path: &std::ffi::OsStr) -> std::borrow::Cow<'_, [u8]> {
    std::borrow::Cow::Owned(path.encode_wide().flat_map(u16::to_le_bytes).collect())
}
#[cfg(target_os = "linux")]
fn path_matches(
    expected: &ShapeEntry,
    _path: &Path,
    observed: &Metadata,
) -> Result<bool, RuntimeTreeError> {
    Ok(same_state(expected, observed))
}
#[cfg(target_os = "linux")]
fn open_file_matches(expected: &ShapeEntry, file: &File) -> Result<bool, RuntimeTreeError> {
    Ok(same_state(expected, &file.metadata()?))
}
#[cfg(target_os = "linux")]
fn same_root_state(first: &Metadata, second: &Metadata) -> bool {
    same_metadata_state(first, second)
}
#[cfg(windows)]
fn same_root_state(
    first: &local_ai_host::filesystem::FileState,
    second: &local_ai_host::filesystem::FileState,
) -> bool {
    first == second
}
#[cfg(windows)]
fn windows_path_state(
    path: &Path,
) -> Result<local_ai_host::filesystem::FileState, RuntimeTreeError> {
    // Query the link/directory itself, sharing access exactly as ordinary reads.
    // BACKUP_SEMANTICS and OPEN_REPARSE_POINT are existing Win32 open modes;
    // no directory locks or new access policy are introduced here.
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)?;
    Ok(local_ai_host::filesystem::file_state(&file)?)
}
#[cfg(windows)]
fn path_matches(
    expected: &ShapeEntry,
    path: &Path,
    observed: &Metadata,
) -> Result<bool, RuntimeTreeError> {
    Ok(expected.kind == metadata_kind(observed)
        && expected.mode == observed.file_attributes()
        && expected.length == observed.len()
        && expected.native_state == windows_path_state(path)?)
}
#[cfg(windows)]
fn open_file_matches(expected: &ShapeEntry, file: &File) -> Result<bool, RuntimeTreeError> {
    let observed = file.metadata()?;
    Ok(expected.kind == metadata_kind(&observed)
        && expected.mode == observed.file_attributes()
        && expected.length == observed.len()
        && expected.native_state == local_ai_host::filesystem::file_state(file)?)
}

fn checked_increment(value: u64) -> Result<u64, RuntimeTreeError> {
    value.checked_add(1).ok_or(RuntimeTreeError::Overflow)
}

#[derive(Debug, Error)]
pub enum RuntimeTreeError {
    #[error("runtime tree root must be one canonical non-root directory")]
    InvalidRoot,
    #[error("runtime tree limits are invalid")]
    InvalidLimits,
    #[error("runtime tree identity is invalid")]
    InvalidIdentity,
    #[error("runtime tree exceeded its admitted bounds")]
    LimitExceeded,
    #[error("runtime tree path exceeded its admitted bound")]
    PathTooLong,
    #[error("runtime tree path escaped its root")]
    PathEscaped,
    #[error("runtime tree symlink escaped its root")]
    SymlinkEscaped,
    #[error("runtime tree contains an unsupported file type")]
    UnsupportedFileType,
    #[error("runtime tree changed while it was being measured")]
    TreeChanged,
    #[error("runtime tree file changed while it was being measured")]
    FileChanged,
    #[error("runtime tree identity changed")]
    IdentityChanged,
    #[error("runtime tree counter overflowed")]
    Overflow,
    #[error("runtime tree I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{RuntimeTreeError, RuntimeTreeLimits, measure_runtime_tree, verify_runtime_tree};
    use std::{fs, os::unix::fs::PermissionsExt as _};

    #[test]
    fn content_modes_and_relative_symlinks_have_one_recheckable_identity() {
        let root = tempfile::tempdir().expect("runtime root");
        fs::create_dir(root.path().join("bin")).expect("bin");
        fs::set_permissions(root.path().join("bin"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.path().join("bin/tool"), b"runtime-tool").expect("tool");
        fs::set_permissions(
            root.path().join("bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("executable mode");
        std::os::unix::fs::symlink("tool", root.path().join("bin/tool-link"))
            .expect("relative symlink");
        let identity = measure_runtime_tree(root.path(), RuntimeTreeLimits::default())
            .expect("measure runtime tree");
        assert_eq!(identity.file_count, 1);
        assert_eq!(identity.directory_count, 1);
        assert_eq!(identity.symlink_count, 1);
        assert_eq!(identity.total_file_bytes, 12);
        assert_eq!(identity.sha256.to_string(), "591682cdcd4100d2e5680048ab02c5dc6e03a1e990676b5657a4dcc3a5edb25b");
        verify_runtime_tree(&identity).expect("verify unchanged tree");

        fs::set_permissions(
            root.path().join("bin/tool"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("change mode");
        assert!(matches!(
            verify_runtime_tree(&identity),
            Err(RuntimeTreeError::IdentityChanged)
        ));
    }

    #[test]
    fn extra_content_bounds_and_escaping_symlinks_are_rejected() {
        let root = tempfile::tempdir().expect("runtime root");
        let outside = tempfile::tempdir().expect("outside");
        fs::write(root.path().join("tool"), b"one").expect("tool");
        let identity = measure_runtime_tree(root.path(), RuntimeTreeLimits::default())
            .expect("measure runtime tree");
        fs::write(root.path().join("extra"), b"two").expect("extra");
        assert!(matches!(
            verify_runtime_tree(&identity),
            Err(RuntimeTreeError::LimitExceeded)
        ));

        let links = tempfile::tempdir().expect("link root");
        std::os::unix::fs::symlink(outside.path(), links.path().join("escape"))
            .expect("escape link");
        assert!(matches!(
            measure_runtime_tree(links.path(), RuntimeTreeLimits::default()),
            Err(RuntimeTreeError::SymlinkEscaped)
        ));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    fn root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }
    #[test]
    fn windows_unicode_content_drift_and_native_readonly_mode_are_verified() {
        let temporary = root();
        let root = temporary.path().canonicalize().unwrap();
        fs::create_dir(root.join("tools 惟")).unwrap();
        let image = root.join("tools 惟/绋嬪簭馃専.bin");
        fs::write(&image, b"runtime-one").unwrap();
        let identity = measure_runtime_tree(&root, RuntimeTreeLimits::default()).unwrap();
        assert_eq!(
            (
                identity.file_count,
                identity.directory_count,
                identity.total_file_bytes
            ),
            (1, 1, 11)
        );
        verify_runtime_tree(&identity).unwrap();
        fs::write(&image, b"runtime-two").unwrap();
        assert!(matches!(
            verify_runtime_tree(&identity),
            Err(RuntimeTreeError::IdentityChanged)
        ));
        let changed = measure_runtime_tree(&root, RuntimeTreeLimits::default()).unwrap();
        let mut permissions = fs::metadata(&image).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&image, permissions).unwrap();
        assert!(matches!(
            verify_runtime_tree(&changed),
            Err(RuntimeTreeError::IdentityChanged)
        ));
        let mut permissions = fs::metadata(&image).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(&image, permissions).unwrap();
    }
    #[test]
    fn windows_identity_excludes_volatile_file_ids_and_preserves_wire_fields() {
        let first = root();
        let second = root();
        for directory in [first.path(), second.path()] {
            fs::create_dir(directory.join("bin")).unwrap();
            fs::write(directory.join("bin/tool"), b"identical").unwrap();
        }
        let first = measure_runtime_tree(
            &first.path().canonicalize().unwrap(),
            RuntimeTreeLimits::default(),
        )
        .unwrap();
        let second = measure_runtime_tree(
            &second.path().canonicalize().unwrap(),
            RuntimeTreeLimits::default(),
        )
        .unwrap();
        assert_eq!(first.sha256, second.sha256);
        let value = serde_json::to_value(&first).unwrap();
        assert_eq!(
            value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            [
                "root",
                "sha256",
                "file_count",
                "directory_count",
                "symlink_count",
                "total_file_bytes"
            ]
            .into_iter()
            .collect()
        );
        fs::write(first.root.join("extra"), b"extra").unwrap();
        assert!(matches!(
            verify_runtime_tree(&first),
            Err(RuntimeTreeError::LimitExceeded)
        ));
    }
    #[test]
    fn windows_relative_symlink_is_measured_and_escape_is_rejected_when_supported() {
        let temporary = root();
        let root = temporary.path().canonicalize().unwrap();
        let outside = root
            .parent()
            .unwrap()
            .join(format!("runtime-outside-{}", uuid::Uuid::now_v7()));
        fs::write(root.join("target"), b"target").unwrap();
        match std::os::windows::fs::symlink_file("target", root.join("link")) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!(
                    "Windows symbolic-link creation unavailable to this test token; ordinary/Unicode/drift tests remain required"
                );
                return;
            }
            Err(error) => panic!("relative link failed: {error}"),
        }
        let identity = measure_runtime_tree(&root, RuntimeTreeLimits::default()).unwrap();
        assert_eq!(identity.symlink_count, 1);
        verify_runtime_tree(&identity).unwrap();
        fs::remove_file(root.join("link")).unwrap();
        // Absolute targets are rejected without following or creating the target.
        std::os::windows::fs::symlink_file(outside, root.join("link")).unwrap();
        assert!(matches!(
            measure_runtime_tree(&root, RuntimeTreeLimits::default()),
            Err(RuntimeTreeError::SymlinkEscaped)
        ));
    }
}
