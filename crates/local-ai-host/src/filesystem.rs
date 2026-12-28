//! Native project-rooted access. Platform tools share these OS primitives.

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(windows)]
pub use windows::component_eq;

/// Native identity and change stamps, retaining Unix units for saved receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileState {
    pub device: u64,
    pub inode: u64,
    pub size: i64,
    pub mode: u32,
    pub links: u64,
    pub unix_owner: Option<u32>,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
}

/// An existing project root pinned by native directory handles.
pub struct Root {
    canonical: PathBuf,
    #[cfg(target_os = "linux")]
    directory: File,
    #[cfg(windows)]
    _ancestors: Vec<File>,
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("Path must be normalized and project-relative")]
    InvalidRelativePath,
    #[error("Native resolution rejected a link or escape")]
    ResolutionRejected,
    #[error("Project source is not a regular file")]
    NotRegular,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl Root {
    #[cfg(target_os = "linux")]
    pub fn open_directory(&self, relative: &str) -> Result<Self, OpenError> {
        use rustix::{fs::{Mode, OFlags, ResolveFlags, openat2}, io::Errno};
        validate_relative(relative)?;
        let handle = openat2(&self.directory, relative,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(), ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS)
            .map_err(|error| match error {
                Errno::XDEV | Errno::LOOP | Errno::AGAIN => OpenError::ResolutionRejected,
                other => OpenError::Io(io::Error::from(other)),
            })?;
        let directory = File::from(handle);
        let canonical = self.canonical.join(relative);
        if canonical.canonicalize()? != canonical { return Err(OpenError::ResolutionRejected); }
        let current = File::open(&canonical)?;
        let selected = file_state(&directory)?; let observed = file_state(&current)?;
        if selected.device != observed.device || selected.inode != observed.inode { return Err(OpenError::ResolutionRejected); }
        Ok(Self { canonical, directory })
    }

    #[cfg(windows)]
    pub fn open_directory(&self, relative: &str) -> Result<Self, OpenError> {
        validate_relative(relative)?;
        let (canonical, ancestors) = windows::pin_relative_directory(&self.canonical, relative)?;
        Ok(Self {
            canonical,
            _ancestors: ancestors,
        })
    }

    #[cfg(windows)]
    pub fn create_child(&self, name: &str) -> Result<File, OpenError> {
        validate_child(name)?;
        Ok(std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(self.canonical.join(name))?)
    }

    #[cfg(windows)]
    pub fn clone_child(&self, source: &str, target: &str) -> Result<(), OpenError> {
        validate_child(source)?;
        validate_child(target)?;
        let (source_file, before) = self.open_read(source)?;
        let copied =
            crate::private_fs::create_file_like(&source_file, &self.canonical.join(target))?;
        windows::copy_file(&self.canonical.join(source), &self.canonical.join(target))?;
        windows::copy_creation_time(&source_file, &copied)?;
        copied.sync_all()?;
        let (_, current) = self.open_read(source)?;
        if before != current || file_state(&source_file)? != before {
            return Err(OpenError::ResolutionRejected);
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn open_write_child(&self, name: &str) -> Result<File, OpenError> {
        validate_child(name)?;
        windows::open_write(&self.canonical.join(name))
    }

    /// One same-directory rename, with no copy/delete fallback. Metadata and
    /// recovery copies are prepared before this namespace publication.
    #[cfg(windows)]
    pub fn replace_child(&self, source: &str, target: &str) -> Result<(), OpenError> {
        validate_child(source)?;
        validate_child(target)?;
        Ok(windows::replace_file(
            &self.canonical.join(source),
            &self.canonical.join(target),
        )?)
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let canonical = path.canonicalize()?;
        #[cfg(target_os = "linux")]
        {
            let directory = File::open(&canonical)?;
            if !directory.metadata()?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "Project root must be a directory",
                ));
            }
            Ok(Self {
                canonical,
                directory,
            })
        }
        #[cfg(windows)]
        {
            let ancestors = windows::pin_directories(&canonical)?;
            Ok(Self {
                canonical,
                _ancestors: ancestors,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.canonical
    }

    /// Create a private direct child without replacing an existing entry.
    pub fn create_private_child(&self, name: &str, append: bool) -> Result<File, OpenError> {
        validate_child(name)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, openat};
            let mut flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            if append {
                flags |= OFlags::APPEND;
            }
            let file = openat(&self.directory, name, flags, Mode::from_bits_retain(0o600))
                .map_err(|e| OpenError::Io(e.into()))?;
            Ok(File::from(file))
        }
        #[cfg(windows)]
        {
            Ok(crate::private_fs::create_file(
                &self.canonical.join(name),
                append,
            )?)
        }
    }

    /// Atomically rename direct children, preserving any existing destination.
    pub fn rename_child_no_replace(&self, source: &str, target: &str) -> Result<(), OpenError> {
        validate_child(source)?;
        validate_child(target)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{RenameFlags, renameat_with};
            renameat_with(
                &self.directory,
                source,
                &self.directory,
                target,
                RenameFlags::NOREPLACE,
            )
            .map_err(|e| OpenError::Io(e.into()))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            Ok(windows::rename_no_replace(
                &self.canonical.join(source),
                &self.canonical.join(target),
            )?)
        }
    }

    /// Publish a child into another pinned directory on the same volume.
    /// Never replace an existing destination or fall back to copying.
    pub fn rename_child_no_replace_into(
        &self,
        source: &str,
        destination: &Self,
        target: &str,
    ) -> Result<(), OpenError> {
        validate_child(source)?;
        validate_child(target)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{RenameFlags, renameat_with};
            renameat_with(
                &self.directory,
                source,
                &destination.directory,
                target,
                RenameFlags::NOREPLACE,
            )
            .map_err(|e| OpenError::Io(e.into()))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            Ok(windows::rename_no_replace(
                &self.canonical.join(source),
                &destination.canonical.join(target),
            )?)
        }
    }

    /// Remove a direct child entry; never traverse a child directory path.
    pub fn remove_child(&self, name: &str) -> Result<(), OpenError> {
        validate_child(name)?;
        #[cfg(target_os = "linux")]
        {
            rustix::fs::unlinkat(&self.directory, name, rustix::fs::AtFlags::empty())
                .map_err(|e| OpenError::Io(e.into()))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            Ok(std::fs::remove_file(self.canonical.join(name))?)
        }
    }

    pub fn sync(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.directory.sync_all()
        }
        #[cfg(windows)]
        {
            crate::private_fs::sync_directory(&self.canonical)
        }
    }

    pub fn identity(&self) -> io::Result<FileState> {
        #[cfg(target_os = "linux")]
        {
            file_state(&self.directory)
        }
        #[cfg(windows)]
        {
            file_state(
                self._ancestors
                    .last()
                    .expect("Root always pins at least its volume directory"),
            )
        }
    }

    pub fn open_read(&self, relative: &str) -> Result<(File, FileState), OpenError> {
        validate_relative(relative)?;
        #[cfg(target_os = "linux")]
        {
            use rustix::{
                fs::{Mode, OFlags, ResolveFlags, openat2},
                io::Errno,
            };
            let handle = openat2(
                &self.directory,
                relative,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
            )
            .map_err(|e| match e {
                Errno::XDEV | Errno::LOOP | Errno::AGAIN => OpenError::ResolutionRejected,
                other => OpenError::Io(io::Error::from(other)),
            })?;
            let file = File::from(handle);
            let state = file_state(&file)?;
            if state.mode & 0o170000 != 0o100000 {
                return Err(OpenError::NotRegular);
            }
            Ok((file, state))
        }
        #[cfg(windows)]
        {
            windows::open_read(&self.canonical, relative)
        }
    }
}

pub fn file_state(file: &File) -> io::Result<FileState> {
    #[cfg(target_os = "linux")]
    {
        let stat = rustix::fs::fstat(file).map_err(io::Error::from)?;
        Ok(FileState {
            device: stat.st_dev,
            inode: stat.st_ino,
            size: stat.st_size,
            mode: stat.st_mode,
            links: stat.st_nlink,
            unix_owner: Some(stat.st_uid),
            modified_seconds: stat.st_mtime,
            modified_nanoseconds: i64::try_from(stat.st_mtime_nsec).unwrap_or(i64::MAX),
            changed_seconds: stat.st_ctime,
            changed_nanoseconds: i64::try_from(stat.st_ctime_nsec).unwrap_or(i64::MAX),
        })
    }
    #[cfg(windows)]
    {
        windows::file_state(file)
    }
}

pub fn validate_relative(path: &str) -> Result<(), OpenError> {
    if path.is_empty()
        || path.contains(['\\', '\0'])
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(OpenError::InvalidRelativePath);
    }
    #[cfg(windows)]
    if path.split('/').any(windows::invalid_component) {
        return Err(OpenError::InvalidRelativePath);
    }
    Ok(())
}

fn validate_child(name: &str) -> Result<(), OpenError> {
    validate_relative(name)?;
    if name.contains('/') {
        return Err(OpenError::InvalidRelativePath);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn publication_between_pinned_directories_preserves_collisions_and_rejects_escape() {
        let temporary = tempfile::tempdir().unwrap();
        let first = temporary.path().join("staging");
        let second = temporary.path().join("objects café");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        std::fs::write(first.join("pending"), b"completed").unwrap();
        let source = Root::open(&first).unwrap();
        let destination = Root::open(&second).unwrap();
        source
            .rename_child_no_replace_into("pending", &destination, "final")
            .unwrap();
        assert!(!first.join("pending").exists());
        assert_eq!(std::fs::read(second.join("final")).unwrap(), b"completed");
        std::fs::write(first.join("pending"), b"successor").unwrap();
        assert!(
            matches!(source.rename_child_no_replace_into("pending", &destination, "final"),
            Err(OpenError::Io(error)) if error.kind()==io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(first.join("pending")).unwrap(), b"successor");
        assert!(
            source
                .rename_child_no_replace_into("pending", &destination, "../escape")
                .is_err()
        );
        assert_eq!(std::fs::read(second.join("final")).unwrap(), b"completed");
    }

    #[test]
    fn direct_child_publication_never_replaces_existing_bytes() {
        let project = tempfile::tempdir().unwrap();
        let root = Root::open(project.path()).unwrap();
        let mut pending = root.create_private_child("pending", false).unwrap();
        pending.write_all(b"retained").unwrap();
        pending.sync_all().unwrap();
        root.rename_child_no_replace("pending", "ready").unwrap();
        root.sync().unwrap();
        let mut next = root.create_private_child("pending", false).unwrap();
        next.write_all(b"successor").unwrap();
        next.sync_all().unwrap();
        assert!(matches!(root.rename_child_no_replace("pending", "ready"),
            Err(OpenError::Io(error)) if error.kind()==io::ErrorKind::AlreadyExists));
        assert_eq!(
            std::fs::read(root.path().join("ready")).unwrap(),
            b"retained"
        );
        assert_eq!(
            std::fs::read(root.path().join("pending")).unwrap(),
            b"successor"
        );
        root.remove_child("pending").unwrap();
        assert!(!root.path().join("pending").exists());
        assert!(matches!(
            root.create_private_child("sub/escape", false),
            Err(OpenError::InvalidRelativePath)
        ));
    }

    #[test]
    fn rooted_read_preserves_native_identity_and_rejects_escape_and_directories() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = Root::open(&project).unwrap();
        let (mut file, before) = root.open_read("src/main.rs").unwrap();
        let mut content = String::new();
        file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "fn main() {}\n");
        assert_eq!(before, file_state(&file).unwrap());
        assert_ne!(before.inode, 0);
        assert!(matches!(
            root.open_read("src/../main.rs"),
            Err(OpenError::InvalidRelativePath)
        ));
        assert!(matches!(
            root.open_read("/outside"),
            Err(OpenError::InvalidRelativePath)
        ));
        assert!(matches!(root.open_read("src"), Err(OpenError::NotRegular)));
    }

    #[cfg(unix)]
    #[test]
    fn linked_parent_never_opens_an_outside_file() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(parent.path().join("outside.txt"), "private").unwrap();
        std::os::unix::fs::symlink(parent.path(), project.join("link")).unwrap();
        let root = Root::open(&project).unwrap();
        // O_DIRECTORY|O_NOFOLLOW may report ENOTDIR for a final symlink;
        // either representation must reject it without opening the target.
        assert!(root.open_directory("link").is_err());
        assert!(matches!(
            root.open_read("link/outside.txt"),
            Err(OpenError::ResolutionRejected)
        ));
    }

    #[test]
    fn rooted_directory_selection_keeps_child_access_scoped() {
        let parent = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(parent.path().join("root/a/b")).unwrap();
        std::fs::write(parent.path().join("root/a/b/input.txt"), b"inside").unwrap();
        let root = Root::open(&parent.path().join("root")).unwrap();
        let child = root.open_directory("a/b").unwrap();
        assert_eq!(child.path(), root.path().join("a/b"));
        let (mut file, _) = child.open_read("input.txt").unwrap();
        let mut text = String::new();file.read_to_string(&mut text).unwrap();assert_eq!(text,"inside");
        for path in ["../outside", "/outside", "a/../b", "a//b"] {
            assert!(matches!(root.open_directory(path),Err(OpenError::InvalidRelativePath)),"{path}");
        }
        assert!(root.open_directory("a/b/input.txt").is_err());
    }
}
