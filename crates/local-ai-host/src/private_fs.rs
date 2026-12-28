//! Owner-private journal/evidence creation and directory durability.
//!
//! Unix retains the existing 0700/0600 behavior. Windows creates objects with
//! a protected DACL for the process user, rather than inheriting a public ACL.

use std::{fs::File, io, path::Path};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

/// Native process-user identity for a Windows desktop authority record. This
/// is a SID, not a fabricated Unix UID and not an execution permission grant.
#[cfg(windows)]
pub fn current_user_sid() -> io::Result<String> {
    windows::current_user_sid()
}

/// Capture owner, group and DACL (including inheritance/protection) as opaque
/// canonical Windows SDDL bytes. This does not capture privileged SACL state.
#[cfg(windows)]
pub fn capture_security_descriptor(file: &File) -> io::Result<Vec<u8>> {
    windows::capture_security_descriptor(file)
}

/// Recheck a private object while one independently verified, journal-owned ACL
/// delta is live. The caller must bind the handle and delta to its actual grant
/// journal. This only observes security; it never authorizes or applies a grant.
#[cfg(windows)]
pub fn is_owner_private_with_exact_acl_delta(
    file: &File,
    before_acl: &[u8],
    own_ace: &[u8],
) -> io::Result<bool> {
    windows::is_owner_private_with_exact_acl_delta(file, before_acl, own_ace)
}

/// Restore a captured native descriptor to a staged object. The handle must
/// permit WRITE_DAC and WRITE_OWNER. Verify the readback before publication.
#[cfg(windows)]
pub fn apply_security_descriptor(file: &File, descriptor: &[u8]) -> io::Result<()> {
    windows::apply_security_descriptor(file, descriptor)
}

/// Open a pinned regular file or directory for native descriptor inspection or
/// restoration; reparse points are rejected without following them.
#[cfg(windows)]
pub fn open_security_file(path: &Path, write: bool) -> io::Result<File> {
    windows::open_security_file(path, write)
}

/// Create a new direct child with actual filesystem inheritance under a pinned
/// parent. This does not approximate control flags or replace an existing entry.
#[cfg(windows)]
pub fn create_inheriting_child(
    parent: &crate::filesystem::Root,
    name: &str,
    directory: bool,
) -> io::Result<File> {
    windows::create_inheriting_child(parent, name, directory)
}

/// Create a new Windows replacement with the source descriptor before any
/// content is copied, retaining private DACLs without an exposure interval.
#[cfg(windows)]
pub fn create_file_like(source: &File, target: &Path) -> io::Result<File> {
    windows::create_file_like(source, target)
}

/// Create a new private directory, failing if the path already exists.
pub fn create_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        windows::create_directory(path)
    }
}

/// Create a new private writable file, optionally with append-only writes.
pub fn create_file(path: &Path, append: bool) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .append(append)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        windows::create_file(path, append)
    }
}

/// Inspect permissions without making an existing object more permissive.
pub fn is_private(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(!metadata.file_type().is_symlink() && metadata.mode() & 0o077 == 0)
    }
    #[cfg(windows)]
    {
        windows::is_private(path)
    }
}

/// Check current-user custody of a private vault parent or regular file.
pub fn is_owner_private(path: &Path) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path)?;
        let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
        Ok(!metadata.file_type().is_symlink()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o777 == mode)
    }
    #[cfg(windows)]
    {
        Ok(
            windows::is_private(path)?
                && !std::fs::symlink_metadata(path)?.permissions().readonly(),
        )
    }
}

/// Restrict an existing owner-owned state object without changing its owner.
pub fn restrict(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !(metadata.is_dir() || metadata.is_file()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Private state must be a regular object",
            ));
        }
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(if metadata.is_dir() { 0o700 } else { 0o600 }),
        )
    }
    #[cfg(windows)]
    {
        windows::restrict(path)
    }
}

/// Flush directory metadata using a handle opened with native directory flags.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::GENERIC_WRITE,
            Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            },
        };
        std::fs::OpenOptions::new()
            .access_mode(GENERIC_WRITE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn private_journal_survives_reopen_and_preserves_append_and_no_replace() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("private journal");
        create_directory(&root).unwrap();
        assert!(is_private(&root).unwrap());
        let path = root.join("events.jsonl");
        let mut journal = create_file(&path, true).unwrap();
        journal.write_all(b"first\n").unwrap();
        journal.seek(SeekFrom::Start(0)).unwrap();
        journal.write_all(b"still appended\n").unwrap();
        journal.sync_all().unwrap();
        drop(journal);
        assert!(is_private(&path).unwrap());
        assert_eq!(
            create_file(&path, false).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut journal = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        journal.write_all(b"second\n").unwrap();
        journal.sync_all().unwrap();
        sync_directory(&root).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"first\nstill appended\nsecond\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn existing_public_object_is_rejected_without_permission_rewrite() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("public");
        std::fs::write(&path, b"keep").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_private(&path).unwrap());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}
