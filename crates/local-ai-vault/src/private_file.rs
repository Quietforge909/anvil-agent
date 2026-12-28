//! Shared native custody checks for key files and staged credentials.

use local_ai_host::{
    filesystem::{FileState, OpenError, Root, file_state},
    private_fs,
};
use std::{
    fs::{File, TryLockError},
    io,
};

#[derive(Debug)]
pub(crate) enum Error {
    Unsafe,
    Busy,
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<OpenError> for Error {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Io(error) => Self::Io(error),
            _ => Self::Unsafe,
        }
    }
}

pub(crate) fn open(
    root: &Root,
    name: &str,
    minimum: usize,
    maximum: usize,
) -> Result<(File, FileState), Error> {
    let (file, state) = root.open_read(name)?;
    let size = usize::try_from(state.size).map_err(|_| Error::Unsafe)?;
    if state.links != 1
        || size < minimum
        || size > maximum
        || !private_fs::is_owner_private(&root.path().join(name))?
    {
        return Err(Error::Unsafe);
    }
    let (_, current) = root.open_read(name)?;
    if state != current {
        return Err(Error::Unsafe);
    }
    Ok((file, state))
}

pub(crate) fn verify(
    root: &Root,
    name: &str,
    file: &File,
    expected: FileState,
) -> Result<(), Error> {
    let (_, current) = open(root, name, 0, usize::MAX)?;
    if file_state(file)? != expected || current != expected {
        return Err(Error::Unsafe);
    }
    Ok(())
}

pub(crate) fn lock(root: &Root, name: &str) -> Result<File, Error> {
    match root.create_private_child(name, false) {
        Ok(file) => {
            file.sync_all()?;
            root.sync()?;
        }
        Err(OpenError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let (file, _) = open(root, name, 0, 0)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Busy),
        Err(TryLockError::Error(error)) => Err(Error::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_rejects_a_second_handle_and_releases_on_drop() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("private");
        private_fs::create_directory(&path).unwrap();
        let root = Root::open(&path).unwrap();
        let first = lock(&root, "key.lock").unwrap();
        assert!(matches!(lock(&root, "key.lock"), Err(Error::Busy)));
        drop(first);
        let _again = lock(&root, "key.lock").unwrap();
    }
}
