//! Native Windows custody for retained workspace journals. ACLs, file IDs and
//! rooted handles are inspected directly; portable mode bits are never ACL proof.
use local_ai_host::{
    filesystem::{FileState, Root, file_state},
    private_fs,
};
use std::{
    fs::{self, File},
    io,
    path::Path,
};
pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Unsafe native workspace state object",
    )
}
pub(super) fn root(path: &Path) -> io::Result<Root> {
    Root::open(path)
}
pub(super) fn directory(path: &Path) -> io::Result<()> {
    let _root = Root::open(path)?;
    if !private_fs::is_owner_private(path)? {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    match private_fs::create_directory(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    directory(path)
}
pub(super) fn open_file(path: &Path) -> io::Result<File> {
    let parent = Root::open(path.parent().ok_or_else(invalid)?)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    parent
        .open_read(name)
        .map(|(file, _)| file)
        .map_err(io::Error::other)
}
pub(super) fn private_file(path: &Path) -> io::Result<File> {
    let file = open_file(path)?;
    let state = file_state(&file)?;
    if state.links != 1 || !private_fs::is_owner_private(path)? {
        return Err(invalid());
    }
    Ok(file)
}
pub(super) fn create_file(path: &Path) -> io::Result<File> {
    private_fs::create_file(path, false)
}
pub(super) fn lock_file(path: &Path) -> io::Result<File> {
    match private_fs::create_file(path, false) {
        Ok(file) => {
            file.sync_all()?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let _validation = private_file(path)?;
    let parent = Root::open(path.parent().ok_or_else(invalid)?)?;
    parent
        .open_write_child(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(invalid)?,
        )
        .map_err(io::Error::other)
}
pub(super) fn identity(path: &Path) -> io::Result<FileState> {
    if fs::symlink_metadata(path)?.is_dir() {
        Root::open(path)?.identity()
    } else {
        file_state(&open_file(path)?)
    }
}
pub(super) fn rename_no_replace(source: &Path, target: &Path) -> io::Result<()> {
    let from = Root::open(source.parent().ok_or_else(invalid)?)?;
    let to = Root::open(target.parent().ok_or_else(invalid)?)?;
    from.rename_child_no_replace_into(
        source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?,
        &to,
        target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?,
    )
    .map_err(io::Error::other)
}
pub(super) fn sync_directory(path: &Path) -> io::Result<()> {
    private_fs::sync_directory(path)
}
