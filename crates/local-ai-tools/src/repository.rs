//! Complete bounded repository IO shared by practical and owner workflows.
use crate::{FileKind, NativeProjectFilesystem, ProjectPath};
use local_ai_controller::{RepositoryArtifact, RepositorySnapshot, RepositorySnapshotLimits};
use local_ai_core::ActionId;
use local_ai_store::EvidenceStore;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::{collections::BTreeMap, fs, io, path::Path};

/// Retain every supported regular file and explicit directory without name filters.
pub fn capture_repository_snapshot(
    filesystem: &NativeProjectFilesystem,
    evidence: &local_ai_store::EvidenceStore,
    limits: RepositorySnapshotLimits,
    writable: impl Fn(&str) -> bool,
) -> io::Result<RepositorySnapshot> {
    RepositorySnapshot::new(Vec::new(), BTreeMap::new(), limits).map_err(io::Error::other)?;
    let mut pending = vec![None];
    let mut files = Vec::new();
    let mut directories = BTreeMap::new();
    let mut total = 0_u64;
    let mut entries = 0_usize;
    while let Some(directory) = pending.pop() {
        for entry in filesystem
            .list(directory.as_ref())
            .map_err(io::Error::other)?
        {
            entries += 1;
            if entries > limits.max_entries {
                return Err(io::Error::other(
                    "workspace entry limit exceeded; workspace retained",
                ));
            }
            let path = entry.path.to_string();
            match entry.kind {
                FileKind::Directory => {
                    let mode = filesystem
                        .directory_mode(&entry.path)
                        .map_err(io::Error::other)?;
                    if mode & 0o7000 != 0 {
                        return Err(io::Error::other("unsupported workspace directory mode"));
                    }
                    directories.insert(path, mode);
                    pending.push(Some(entry.path));
                }
                FileKind::File => {
                    if files.len() >= limits.max_files {
                        return Err(io::Error::other("workspace file count limit exceeded"));
                    }
                    let read = filesystem
                        .retain_file(&entry.path, evidence, limits.max_file_bytes)
                        .map_err(io::Error::other)?;
                    total = total
                        .checked_add(read.bytes)
                        .ok_or_else(|| io::Error::other("workspace size overflow"))?;
                    if total > limits.max_total_bytes {
                        return Err(io::Error::other(
                            "workspace byte limit exceeded; workspace retained",
                        ));
                    }
                    files.push(RepositoryArtifact {
                        mode: read.mode,
                        writable: writable(&path),
                        path,
                        content_sha256: read.content_sha256,
                        bytes: read.bytes,
                    });
                }
                _ => {
                    return Err(io::Error::other(
                        "workspace contains a link or special file; workspace retained",
                    ));
                }
            }
        }
    }
    RepositorySnapshot::new(files, directories, limits).map_err(io::Error::other)
}

/// Write retained complete material into a fresh empty, controller-owned root.
pub fn write_repository_snapshot(
    root: &Path,
    snapshot: &local_ai_controller::RepositorySnapshot,
    evidence: &EvidenceStore,
) -> io::Result<()> {
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || fs::read_dir(root)?.next().is_some() {
        return Err(io::Error::other(
            "complete snapshot destination must be an empty directory",
        ));
    }
    #[cfg(windows)]
    validate_windows_snapshot_modes(snapshot)?;
    for directory in snapshot.directories().keys() {
        let path = root.join(directory);
        create_snapshot_directory(&path)?;
    }
    let filesystem = NativeProjectFilesystem::open(root, 2 * 1024 * 1024 * 1024, 8192)
        .map_err(io::Error::other)?;
    for file in snapshot.files() {
        filesystem
            .import_evidence(
                &crate::FileImportRequest {
                    operation_id: ActionId::new(),
                    path: ProjectPath::parse(&file.path).map_err(io::Error::other)?,
                    expected_sha256: None,
                    source_sha256: file.content_sha256,
                    source_bytes: file.bytes,
                },
                evidence,
            )
            .map_err(io::Error::other)?;
        finalize_snapshot_file(&root.join(&file.path), file.mode)?;
    }
    // Finalize child directories before restricting access through parents.
    for (directory, mode) in snapshot.directories().iter().rev() {
        let path = root.join(directory);
        finalize_snapshot_directory(&path, *mode)?;
    }
    sync_snapshot_directory(root)
}

#[cfg(target_os = "linux")]
fn create_snapshot_directory(path: &Path) -> io::Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
#[cfg(windows)]
fn create_snapshot_directory(path: &Path) -> io::Result<()> {
    local_ai_host::private_fs::create_directory(path)
}
#[cfg(target_os = "linux")]
fn finalize_snapshot_file(path: &Path, mode: u32) -> io::Result<()> {
    let handle = fs::File::open(path)?;
    handle.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    handle.sync_all()
}
#[cfg(windows)]
fn finalize_snapshot_file(path: &Path, mode: u32) -> io::Result<()> {
    // Open with write access before setting READONLY so FlushFileBuffers can
    // complete. These mode values are the existing native filesystem's
    // readonly/writable representation, not a claim of POSIX ACL enforcement.
    let handle = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut permissions = handle.metadata()?.permissions();
    permissions.set_readonly(mode == 0o100444);
    handle.set_permissions(permissions)?;
    handle.sync_all()
}
#[cfg(target_os = "linux")]
fn finalize_snapshot_directory(path: &Path, mode: u32) -> io::Result<()> {
    let handle = fs::File::open(path)?;
    handle.set_permissions(fs::Permissions::from_mode(mode))?;
    handle.sync_all()
}
#[cfg(windows)]
fn finalize_snapshot_directory(path: &Path, _mode: u32) -> io::Result<()> {
    local_ai_host::private_fs::sync_directory(path)
}
#[cfg(target_os = "linux")]
fn sync_snapshot_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}
#[cfg(windows)]
fn sync_snapshot_directory(path: &Path) -> io::Result<()> {
    local_ai_host::private_fs::sync_directory(path)
}
#[cfg(windows)]
fn validate_windows_snapshot_modes(snapshot: &RepositorySnapshot) -> io::Result<()> {
    // The retained Windows filesystem reports regular files as 0100644 or
    // 0100444 and directories as 0755. Reject foreign POSIX-only mode claims
    // before writing instead of silently altering the snapshot identity.
    if snapshot
        .files()
        .iter()
        .any(|file| !matches!(file.mode, 0o100644 | 0o100444))
        || snapshot.directories().values().any(|mode| *mode != 0o755)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Snapshot contains POSIX modes not represented by this native Windows filesystem; no materialization was started",
        ));
    }
    Ok(())
}
