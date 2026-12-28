//! Windows equivalents for the retained private journal/pointer operations.
//! Unix stores keep their existing creation, lock and publication paths.
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

pub(crate) fn open_read(path: &Path) -> io::Result<File> {
    let root = Root::open(path.parent().ok_or_else(unsafe_object)?)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(unsafe_object)?;
    let (file, state) = root.open_read(name).map_err(io::Error::other)?;
    if state.links != 1 || !private_fs::is_owner_private(path)? {
        return Err(unsafe_object());
    }
    Ok(file)
}

pub(crate) fn atomic_pointer(root: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    atomic_publication(root, name, bytes, Publication::Replace)
}

pub(crate) fn atomic_new(root: &Root, name: &str, bytes: &[u8]) -> io::Result<()> {
    atomic_publication(root, name, bytes, Publication::Create)
}

#[derive(Clone, Copy)]
enum Publication {
    Replace,
    Create,
}

fn atomic_publication(
    root: &Root,
    name: &str,
    bytes: &[u8],
    publication: Publication,
) -> io::Result<()> {
    let stage = format!(".pointer-{}.pending", uuid::Uuid::now_v7());
    let result = (|| {
        let mut file = root
            .create_private_child(&stage, false)
            .map_err(io::Error::other)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        match publication {
            Publication::Replace => root.replace_child(&stage, name),
            Publication::Create => root.rename_child_no_replace(&stage, name),
        }
        .map_err(native_error)?;
        private_fs::sync_directory(root.path())
    })();
    if result.is_err() {
        let _ = root.remove_child(&stage);
    }
    result
}

pub(crate) fn lock(root: &Root) -> io::Result<File> {
    lock_named(root, ".lock")
}

/// A caller without a retained root keeps both the directory pins and lock.
pub(crate) struct OwnedLock {
    _file: File,
    _root: Root,
}

pub(crate) fn owned_lock(root: Root, name: &str) -> io::Result<OwnedLock> {
    let file = lock_named(&root, name)?;
    Ok(OwnedLock {
        _file: file,
        _root: root,
    })
}

pub(crate) fn lock_named(root: &Root, name: &str) -> io::Result<File> {
    let file = open_lock_file(root, name)?;
    file.lock()?;
    Ok(file)
}

/// Open the same checked journal lock without waiting. The platform singleton
/// uses try_lock so another running desktop can be detected and reconnected.
pub(crate) fn open_lock_file(root: &Root, name: &str) -> io::Result<File> {
    match root.create_private_child(name, false) {
        Ok(file) => {
            file.sync_all()?;
            private_fs::sync_directory(root.path())?;
        }
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(io::Error::other(error)),
    }
    let checked = open_read(&root.path().join(name))?;
    let before = file_state(&checked)?;
    drop(checked);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0x0000_0003) // FILE_SHARE_READ | FILE_SHARE_WRITE; pin lock identity.
        .open(root.path().join(name))?;
    let after = file_state(&file)?;
    if (before.device, before.inode) != (after.device, after.inode) {
        return Err(unsafe_object());
    }
    Ok(file)
}

fn unsafe_object() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Private state must be an owner-held regular file with one link",
    )
}

fn native_error(error: local_ai_host::filesystem::OpenError) -> io::Error {
    match error {
        local_ai_host::filesystem::OpenError::Io(error) => error,
        other => io::Error::other(other),
    }
}
