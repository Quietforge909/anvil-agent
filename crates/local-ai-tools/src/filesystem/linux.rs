use super::types::{
    FileArtifact, FileBytes, FileEntry, FileImportRequest, FileKind, FileRead, FileWriteReceipt,
    FileWriteRequest, FilesystemError, ProjectPath,
};
use local_ai_core::Sha256Digest;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, ResolveFlags, fchmod, fstat, fsync, mkdirat,
    openat2, renameat, renameat_with, unlinkat,
};
use rustix::io::Errno;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const RESOLVE_PROJECT: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_MAGICLINKS);
const RESOLVE_WRITE_PARENT: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const MAX_CREATED_PARENT_DIRECTORIES: usize = 64;
const CREATED_DIRECTORY_MODE: Mode = Mode::RUSR
    .union(Mode::WUSR)
    .union(Mode::XUSR)
    .union(Mode::RGRP)
    .union(Mode::XGRP)
    .union(Mode::ROTH)
    .union(Mode::XOTH);

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use local_ai_core::ActionId;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn exact_binary_read_retains_bytes_and_modes_and_obeys_limits() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("artifact.bin");
        std::fs::write(&binary, [0, 255, 128, 10]).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o660)).unwrap();
        std::fs::create_dir(root.path().join("empty")).unwrap();
        std::fs::set_permissions(
            root.path().join("empty"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let filesystem = LinuxProjectFilesystem::open(root.path(), 4, 16).unwrap();
        let path = ProjectPath::parse("artifact.bin").unwrap();
        let read = filesystem.read_file_bytes(&path).unwrap();
        assert_eq!(read.content, [0, 255, 128, 10]);
        assert_eq!(read.mode, 0o100_660);
        assert_eq!(read.sha256, Sha256Digest::hash(&[0, 255, 128, 10]));
        assert_eq!(
            filesystem
                .directory_mode(&ProjectPath::parse("empty").unwrap())
                .unwrap(),
            0o750
        );
        assert!(matches!(
            filesystem.read_text(&path),
            Err(FilesystemError::NonUtf8File)
        ));
        std::fs::write(&binary, [0, 255, 128, 10, 4]).unwrap();
        assert!(matches!(
            filesystem.read_file_bytes(&path),
            Err(FilesystemError::FileTooLarge { maximum: 4 })
        ));
    }

    #[test]
    fn snapshot_reads_reject_links_and_special_files_without_changing_text_tool_policy() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("actual"), "text").unwrap();
        std::fs::create_dir(root.path().join("directory")).unwrap();
        symlink("actual", root.path().join("link")).unwrap();
        symlink("directory", root.path().join("directory-link")).unwrap();
        symlink("/etc/passwd", root.path().join("escape")).unwrap();
        let filesystem = LinuxProjectFilesystem::open(root.path(), 1024, 16).unwrap();
        let evidence_root = tempfile::tempdir().unwrap();
        let evidence =
            local_ai_store::EvidenceStore::open(evidence_root.path().join("evidence")).unwrap();
        for path in ["link", "escape", "directory"] {
            assert!(
                filesystem
                    .retain_file(&ProjectPath::parse(path).unwrap(), &evidence, 1024)
                    .is_err()
            );
            assert!(
                filesystem
                    .read_file_bytes(&ProjectPath::parse(path).unwrap())
                    .is_err()
            );
        }
        assert!(
            filesystem
                .directory_mode(&ProjectPath::parse("directory-link").unwrap())
                .is_err()
        );
        assert_eq!(
            filesystem
                .read_text(&ProjectPath::parse("link").unwrap())
                .unwrap()
                .text,
            "text"
        );
        // NONBLOCK lets the type check reject a FIFO without waiting for a writer.
        rustix::fs::mknodat(
            &filesystem.root,
            "pipe",
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(matches!(
            filesystem.read_file_bytes(&ProjectPath::parse("pipe").unwrap()),
            Err(FilesystemError::NotAFile)
        ));
        assert!(
            filesystem
                .retain_file(&ProjectPath::parse("pipe").unwrap(), &evidence, 1024)
                .is_err()
        );
        assert!(
            filesystem
                .retain_file(&ProjectPath::parse("actual").unwrap(), &evidence, 3)
                .is_err()
        );
        let retained = filesystem
            .retain_file(&ProjectPath::parse("actual").unwrap(), &evidence, 4)
            .unwrap();
        assert_eq!(retained.bytes, 4);
        assert_eq!(retained.content_sha256, Sha256Digest::hash(b"text"));
    }

    #[test]
    fn protected_controller_path_remains_readable_but_cannot_be_replaced() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".git"), "gitdir: /controller/admin\n").unwrap();
        std::fs::write(root.path().join("source.txt"), "before\n").unwrap();
        let filesystem = LinuxProjectFilesystem::open_protected(
            root.path(),
            1024,
            16,
            vec![ProjectPath::parse(".git").unwrap()],
        )
        .unwrap();
        let git_path = ProjectPath::parse(".git").unwrap();
        assert!(filesystem.read_text(&git_path).is_ok());
        assert!(matches!(
            filesystem.replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: git_path,
                expected_sha256: None,
                text: "changed\n".into(),
            }),
            Err(FilesystemError::WriteOutsideScope)
        ));
        filesystem
            .replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: ProjectPath::parse("source.txt").unwrap(),
                expected_sha256: Some(Sha256Digest::hash(b"before\n")),
                text: "after\n".into(),
            })
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root.path().join("source.txt")).unwrap(),
            "after\n"
        );
    }
}

struct CreatedDirectory {
    parent: File,
    name: String,
}

struct ParentDirectory {
    file: File,
    created: Vec<CreatedDirectory>,
    preserve: bool,
}

impl ParentDirectory {
    fn file(&self) -> &File {
        &self.file
    }

    fn preserve(&mut self) {
        self.preserve = true;
    }
}

impl Drop for ParentDirectory {
    fn drop(&mut self) {
        if self.preserve {
            return;
        }
        for created in self.created.iter().rev() {
            let _ = unlinkat(&created.parent, created.name.as_str(), AtFlags::REMOVEDIR);
            let _ = fsync(&created.parent);
        }
    }
}

pub struct LinuxProjectFilesystem {
    canonical_root: PathBuf,
    root: File,
    max_file_bytes: usize,
    max_directory_entries: usize,
    write_scopes: Option<Vec<ProjectPath>>,
    protected_write_paths: Vec<ProjectPath>,
}

impl LinuxProjectFilesystem {
    pub fn open(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
    ) -> Result<Self, FilesystemError> {
        Self::open_with_write_scopes(
            root,
            max_file_bytes,
            max_directory_entries,
            None,
            Vec::new(),
        )
    }

    /// Open a descriptor-rooted project filesystem whose mutations are
    /// restricted to the supplied owner-approved path subtrees. Reads remain
    /// available across the isolated candidate so the worker can understand
    /// connected code without receiving broader write authority.
    pub fn open_scoped(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
        write_scopes: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if write_scopes.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_write_scopes(
            root,
            max_file_bytes,
            max_directory_entries,
            Some(write_scopes),
            Vec::new(),
        )
    }

    /// Open a writable filesystem while protecting controller-owned entries
    /// such as a linked worktree's `.git` pointer from every mutation method.
    pub fn open_protected(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
        protected_write_paths: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if protected_write_paths.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_write_scopes(
            root,
            max_file_bytes,
            max_directory_entries,
            None,
            protected_write_paths,
        )
    }

    /// Scoped-write equivalent of [`Self::open_protected`].
    pub fn open_scoped_protected(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
        write_scopes: Vec<ProjectPath>,
        protected_write_paths: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if write_scopes.is_empty() || protected_write_paths.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_write_scopes(
            root,
            max_file_bytes,
            max_directory_entries,
            Some(write_scopes),
            protected_write_paths,
        )
    }

    /// Open the same descriptor-rooted read surface while rejecting every
    /// mutation method with a typed scope error.
    pub fn open_read_only(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
    ) -> Result<Self, FilesystemError> {
        Self::open_with_write_scopes(
            root,
            max_file_bytes,
            max_directory_entries,
            Some(Vec::new()),
            Vec::new(),
        )
    }

    fn open_with_write_scopes(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
        mut write_scopes: Option<Vec<ProjectPath>>,
        mut protected_write_paths: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if max_file_bytes == 0 || max_directory_entries == 0 {
            return Err(FilesystemError::InvalidLimits);
        }
        let metadata = std::fs::symlink_metadata(root)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(FilesystemError::RootNotDirectory);
        }
        let canonical_root = root.canonicalize()?;
        if let Some(scopes) = &mut write_scopes {
            scopes.sort();
            scopes.dedup();
        }
        protected_write_paths.sort();
        protected_write_paths.dedup();
        let root = File::open(&canonical_root)?;
        let stat = fstat(&root).map_err(errno)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(FilesystemError::RootNotDirectory);
        }
        Ok(Self {
            canonical_root,
            root,
            max_file_bytes,
            max_directory_entries,
            write_scopes,
            protected_write_paths,
        })
    }

    /// Atomically publish a fully materialized sibling workspace and rebind
    /// this descriptor to it. The caller must hold exclusive workspace access
    /// and retain recovery evidence before calling. An fsync error after the
    /// exchange is an uncertain publication, never permission to retry blindly.
    pub fn exchange_root(&mut self, replacement: Self) -> Result<(), FilesystemError> {
        if self.write_scopes.is_some()
            || replacement.write_scopes.is_some()
            || !self.protected_write_paths.is_empty()
            || !replacement.protected_write_paths.is_empty()
        {
            return Err(FilesystemError::InvalidWriteScope);
        }
        let parent_path = self
            .canonical_root
            .parent()
            .ok_or(FilesystemError::RootNotDirectory)?;
        if replacement.canonical_root.parent() != Some(parent_path)
            || replacement.canonical_root == self.canonical_root
        {
            return Err(FilesystemError::RootNotDirectory);
        }
        let parent = File::open(parent_path)?;
        let current_name = self
            .canonical_root
            .file_name()
            .ok_or(FilesystemError::RootNotDirectory)?;
        let replacement_name = replacement
            .canonical_root
            .file_name()
            .ok_or(FilesystemError::RootNotDirectory)?;
        for (name, expected) in [
            (current_name, &self.root),
            (replacement_name, &replacement.root),
        ] {
            let live = openat2(
                &parent,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE_WRITE_PARENT,
            )
            .map_err(map_resolution)?;
            let live = fstat(&live).map_err(errno)?;
            let pinned = fstat(expected).map_err(errno)?;
            if live.st_dev != pinned.st_dev || live.st_ino != pinned.st_ino {
                return Err(FilesystemError::RootNotDirectory);
            }
        }
        renameat_with(
            &parent,
            current_name,
            &parent,
            replacement_name,
            RenameFlags::EXCHANGE,
        )
        .map_err(errno)?;
        self.root = replacement.root;
        fsync(&parent).map_err(errno)?;
        Ok(())
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    #[must_use]
    pub const fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    #[must_use]
    pub fn write_scopes(&self) -> Option<&[ProjectPath]> {
        self.write_scopes.as_deref()
    }

    #[must_use]
    pub fn protected_write_paths(&self) -> &[ProjectPath] {
        &self.protected_write_paths
    }

    pub fn list(&self, directory: Option<&ProjectPath>) -> Result<Vec<FileEntry>, FilesystemError> {
        let directory_text = directory.map_or(".", ProjectPath::as_str);
        let fd = openat2(
            &self.root,
            directory_text,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_PROJECT,
        )
        .map_err(map_resolution)?;
        let mut dir = Dir::read_from(fd).map_err(errno)?;
        let mut entries = Vec::new();
        for entry in &mut dir {
            let entry = entry.map_err(errno)?;
            let name = entry
                .file_name()
                .to_str()
                .map_err(|_| FilesystemError::NonUtf8Name)?;
            if matches!(name, "." | "..") {
                continue;
            }
            if entries.len() >= self.max_directory_entries {
                return Err(FilesystemError::DirectoryTooLarge {
                    maximum: self.max_directory_entries,
                });
            }
            let path = match directory {
                Some(parent) => ProjectPath::parse(format!("{parent}/{name}"))?,
                None => ProjectPath::parse(name)?,
            };
            entries.push(FileEntry {
                path,
                kind: file_kind(entry.file_type()),
            });
        }
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }

    pub fn read_text(&self, path: &ProjectPath) -> Result<FileRead, FilesystemError> {
        let mut file = self.open_file(path)?;
        let bytes = read_bounded(&mut file, self.max_file_bytes)?;
        let text = String::from_utf8(bytes).map_err(|_| FilesystemError::NonUtf8File)?;
        let bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
        Ok(FileRead {
            path: path.clone(),
            sha256: Sha256Digest::hash(text.as_bytes()),
            text,
            bytes,
        })
    }

    /// Read exact bytes for a stopped workspace snapshot. Unlike the ordinary
    /// text read tool, this does not follow even an in-project symbolic link:
    /// a snapshot must retain an entry's identity instead of dereferencing it.
    /// The caller must hold exclusive workspace ownership while collecting a tree.
    pub fn read_file_bytes(&self, path: &ProjectPath) -> Result<FileBytes, FilesystemError> {
        let fd = openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_WRITE_PARENT,
        )
        .map_err(map_resolution)?;
        let mut file = File::from(fd);
        let before = file.metadata()?;
        if !before.is_file() {
            return Err(FilesystemError::NotAFile);
        }
        let content = read_bounded(&mut file, self.max_file_bytes)?;
        let after = file.metadata()?;
        if before.mode() != after.mode()
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || u64::try_from(content.len()).ok() != Some(after.len())
        {
            return Err(std::io::Error::other("file changed during snapshot read").into());
        }
        Ok(FileBytes {
            path: path.clone(),
            mode: after.mode(),
            sha256: Sha256Digest::hash(&content),
            content,
        })
    }

    /// Read directory permissions from a constrained descriptor, never from a
    /// second unconstrained host-path lookup. The snapshot root is not an entry.
    pub fn directory_mode(&self, path: &ProjectPath) -> Result<u32, FilesystemError> {
        let fd = openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_WRITE_PARENT,
        )
        .map_err(map_resolution)?;
        Ok(fstat(&fd).map_err(errno)?.st_mode & 0o7777)
    }

    /// Stream a stopped file into durable evidence using an artifact budget,
    /// independent of this filesystem handle's bounded text-edit budget.
    pub fn retain_file(
        &self,
        path: &ProjectPath,
        evidence: &local_ai_store::EvidenceStore,
        maximum_bytes: u64,
    ) -> Result<FileArtifact, FilesystemError> {
        if maximum_bytes == 0 || maximum_bytes > 2 * 1024 * 1024 * 1024 {
            return Err(std::io::Error::other("invalid artifact byte budget").into());
        }
        let fd = openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_WRITE_PARENT,
        )
        .map_err(map_resolution)?;
        let mut file = File::from(fd);
        let before = file.metadata()?;
        if !before.is_file() {
            return Err(FilesystemError::NotAFile);
        }
        if before.len() > maximum_bytes {
            return Err(std::io::Error::other("artifact exceeds retained-file budget").into());
        }
        let retained = evidence
            .put_reader((&mut file).take(maximum_bytes + 1))
            .map_err(std::io::Error::other)?;
        let after = file.metadata()?;
        if retained.bytes > maximum_bytes
            || retained.bytes != after.len()
            || before.len() != after.len()
            || before.mode() != after.mode()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(std::io::Error::other("file changed during artifact retention").into());
        }
        Ok(FileArtifact {
            path: path.clone(),
            bytes: retained.bytes,
            mode: after.mode(),
            content_sha256: retained.sha256,
        })
    }

    /// Import a retained object with the existing streamed length/hash check.
    /// The source is opened without following links; corrupt input is never
    /// published as a candidate file.
    pub fn import_evidence(
        &self,
        request: &FileImportRequest,
        evidence: &local_ai_store::EvidenceStore,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        let fd = openat2(
            rustix::fs::CWD,
            evidence.object_path(request.source_sha256),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(map_resolution)?;
        if FileType::from_raw_mode(fstat(&fd).map_err(errno)?.st_mode) != FileType::RegularFile {
            return Err(FilesystemError::NotAFile);
        }
        self.import_file(request, File::from(fd))
    }

    pub fn replace_text(
        &self,
        request: &FileWriteRequest,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        self.require_write_scope(&request.path)?;
        if request.text.len() > self.max_file_bytes {
            return Err(FilesystemError::FileTooLarge {
                maximum: self.max_file_bytes,
            });
        }
        let current_sha256 = self.current_digest(&request.path)?;
        match (current_sha256, request.expected_sha256) {
            (Some(_), None) => return Err(FilesystemError::ExpectedDigestRequired),
            (None, Some(_)) => return Err(FilesystemError::ExpectedDigestForMissingFile),
            (Some(observed), Some(expected)) if observed != expected => {
                return Err(FilesystemError::StaleFile);
            }
            _ => {}
        }
        let created = current_sha256.is_none();
        let previous_sha256 = current_sha256;
        let (_, name) = request.path.parent_and_name();
        let mut parent = self.open_or_create_parent(&request.path)?;
        let temporary_name = format!(".local-ai-write-{}", request.operation_id);
        let mode = self
            .existing_mode(&request.path)?
            .unwrap_or(Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH);
        let temporary = openat2(
            parent.file(),
            temporary_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            mode,
            RESOLVE_WRITE_PARENT,
        )
        .map_err(|error| {
            if error == Errno::EXIST {
                FilesystemError::CreateConflict
            } else {
                errno(error)
            }
        })?;
        if let Err(error) = fchmod(&temporary, mode) {
            drop(temporary);
            remove_temporary(parent.file(), &temporary_name);
            return Err(errno(error));
        }
        let mut temporary = File::from(temporary);
        if let Err(error) = temporary
            .write_all(request.text.as_bytes())
            .and_then(|()| temporary.flush())
            .and_then(|()| temporary.sync_all())
        {
            drop(temporary);
            remove_temporary(parent.file(), &temporary_name);
            return Err(FilesystemError::Io(error));
        }
        drop(temporary);
        let current_again = self
            .current_digest(&request.path)
            .inspect_err(|_| remove_temporary(parent.file(), &temporary_name))?;
        if current_again != previous_sha256 {
            remove_temporary(parent.file(), &temporary_name);
            return Err(FilesystemError::StaleFile);
        }
        let rename = if created {
            renameat_with(
                parent.file(),
                temporary_name.as_str(),
                parent.file(),
                name,
                RenameFlags::NOREPLACE,
            )
        } else {
            renameat(parent.file(), temporary_name.as_str(), parent.file(), name)
        };
        if let Err(error) = rename {
            remove_temporary(parent.file(), &temporary_name);
            return Err(if created && error == Errno::EXIST {
                FilesystemError::CreateConflict
            } else {
                errno(error)
            });
        }
        parent.preserve();
        fsync(parent.file()).map_err(errno)?;
        Ok(FileWriteReceipt {
            operation_id: request.operation_id,
            path: request.path.clone(),
            created,
            previous_sha256,
            sha256: Sha256Digest::hash(request.text.as_bytes()),
            bytes: u64::try_from(request.text.len()).unwrap_or(u64::MAX),
        })
    }

    pub fn import_file(
        &self,
        request: &FileImportRequest,
        mut source: impl Read,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        self.require_write_scope(&request.path)?;
        let maximum = u64::try_from(self.max_file_bytes).unwrap_or(u64::MAX);
        if request.source_bytes > maximum {
            return Err(FilesystemError::FileTooLarge {
                maximum: self.max_file_bytes,
            });
        }
        let current_sha256 = self.current_digest(&request.path)?;
        match (current_sha256, request.expected_sha256) {
            (Some(_), None) => return Err(FilesystemError::ExpectedDigestRequired),
            (None, Some(_)) => return Err(FilesystemError::ExpectedDigestForMissingFile),
            (Some(observed), Some(expected)) if observed != expected => {
                return Err(FilesystemError::StaleFile);
            }
            _ => {}
        }
        let created = current_sha256.is_none();
        let previous_sha256 = current_sha256;
        let (_, name) = request.path.parent_and_name();
        let mut parent = self.open_or_create_parent(&request.path)?;
        let temporary_name = format!(".local-ai-import-{}", request.operation_id);
        let mode = self
            .existing_mode(&request.path)?
            .unwrap_or(Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH);
        let temporary = openat2(
            parent.file(),
            temporary_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            mode,
            RESOLVE_WRITE_PARENT,
        )
        .map_err(|error| {
            if error == Errno::EXIST {
                FilesystemError::CreateConflict
            } else {
                errno(error)
            }
        })?;
        if let Err(error) = fchmod(&temporary, mode) {
            drop(temporary);
            remove_temporary(parent.file(), &temporary_name);
            return Err(errno(error));
        }
        let mut temporary = File::from(temporary);
        let copied = match copy_verified(
            &mut source,
            &mut temporary,
            request.source_bytes,
            request.source_sha256,
        ) {
            Ok(copied) => copied,
            Err(error) => {
                drop(temporary);
                remove_temporary(parent.file(), &temporary_name);
                return Err(error);
            }
        };
        drop(temporary);
        let current_again = self
            .current_digest(&request.path)
            .inspect_err(|_| remove_temporary(parent.file(), &temporary_name))?;
        if current_again != previous_sha256 {
            remove_temporary(parent.file(), &temporary_name);
            return Err(FilesystemError::StaleFile);
        }
        let rename = if created {
            renameat_with(
                parent.file(),
                temporary_name.as_str(),
                parent.file(),
                name,
                RenameFlags::NOREPLACE,
            )
        } else {
            renameat(parent.file(), temporary_name.as_str(), parent.file(), name)
        };
        if let Err(error) = rename {
            remove_temporary(parent.file(), &temporary_name);
            return Err(if created && error == Errno::EXIST {
                FilesystemError::CreateConflict
            } else {
                errno(error)
            });
        }
        parent.preserve();
        fsync(parent.file()).map_err(errno)?;
        Ok(FileWriteReceipt {
            operation_id: request.operation_id,
            path: request.path.clone(),
            created,
            previous_sha256,
            sha256: request.source_sha256,
            bytes: copied,
        })
    }

    fn open_file(&self, path: &ProjectPath) -> Result<File, FilesystemError> {
        let fd = openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_PROJECT,
        )
        .map_err(map_resolution)?;
        let stat = fstat(&fd).map_err(errno)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(FilesystemError::NotAFile);
        }
        Ok(File::from(fd))
    }

    fn require_write_scope(&self, path: &ProjectPath) -> Result<(), FilesystemError> {
        if self.protected_write_paths.iter().any(|protected| {
            path == protected
                || path
                    .as_str()
                    .strip_prefix(protected.as_str())
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }) {
            return Err(FilesystemError::WriteOutsideScope);
        }
        let Some(scopes) = &self.write_scopes else {
            return Ok(());
        };
        if scopes.iter().any(|scope| {
            path == scope
                || path
                    .as_str()
                    .strip_prefix(scope.as_str())
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }) {
            Ok(())
        } else {
            Err(FilesystemError::WriteOutsideScope)
        }
    }

    /// Return the complete digest of one project file, or `None` when the path
    /// does not exist.
    ///
    /// The descriptor-rooted resolution and configured size limit are the same
    /// as for reads and atomic replacement.
    pub fn current_digest(
        &self,
        path: &ProjectPath,
    ) -> Result<Option<Sha256Digest>, FilesystemError> {
        let mut file = match self.open_file(path) {
            Ok(file) => file,
            Err(FilesystemError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let maximum = u64::try_from(self.max_file_bytes).unwrap_or(u64::MAX);
        let mut observed = 0_u64;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            observed = observed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            if observed > maximum {
                return Err(FilesystemError::FileTooLarge {
                    maximum: self.max_file_bytes,
                });
            }
            hasher.update(&buffer[..read]);
        }
        Ok(Some(Sha256Digest::from_bytes(hasher.finalize().into())))
    }

    fn existing_mode(&self, path: &ProjectPath) -> Result<Option<Mode>, FilesystemError> {
        let fd = match openat2(
            &self.root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_PROJECT,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(map_resolution(error)),
        };
        let stat = fstat(fd).map_err(errno)?;
        Ok(Some(Mode::from_raw_mode(stat.st_mode)))
    }

    fn open_or_create_parent(
        &self,
        path: &ProjectPath,
    ) -> Result<ParentDirectory, FilesystemError> {
        let (parent_path, _) = path.parent_and_name();
        let mut parent = ParentDirectory {
            file: self.root.try_clone()?,
            created: Vec::new(),
            preserve: false,
        };
        if parent_path == "." {
            return Ok(parent);
        }

        for segment in parent_path.split('/') {
            let opened = openat2(
                parent.file(),
                segment,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE_WRITE_PARENT,
            );
            let child = match opened {
                Ok(child) => child,
                Err(Errno::NOENT) => {
                    if parent.created.len() >= MAX_CREATED_PARENT_DIRECTORIES {
                        return Err(FilesystemError::DirectoryCreationLimit {
                            maximum: MAX_CREATED_PARENT_DIRECTORIES,
                        });
                    }
                    let rollback_parent = parent.file.try_clone()?;
                    match mkdirat(parent.file(), segment, CREATED_DIRECTORY_MODE) {
                        Ok(()) => {
                            parent.created.push(CreatedDirectory {
                                parent: rollback_parent,
                                name: segment.to_owned(),
                            });
                            fsync(parent.file()).map_err(errno)?;
                        }
                        Err(Errno::EXIST) => {}
                        Err(error) => return Err(map_resolution(error)),
                    }
                    openat2(
                        parent.file(),
                        segment,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                        RESOLVE_WRITE_PARENT,
                    )
                    .map_err(map_resolution)?
                }
                Err(error) => return Err(map_resolution(error)),
            };
            parent.file = File::from(child);
        }
        Ok(parent)
    }
}

fn read_bounded(file: &mut File, maximum: usize) -> Result<Vec<u8>, FilesystemError> {
    let limit = u64::try_from(maximum).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(FilesystemError::FileTooLarge { maximum });
    }
    Ok(bytes)
}

fn copy_verified(
    source: &mut impl Read,
    destination: &mut File,
    expected_bytes: u64,
    expected_sha256: Sha256Digest,
) -> Result<u64, FilesystemError> {
    let mut hasher = Sha256::new();
    let mut copied = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        copied = copied.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if copied > expected_bytes {
            return Err(FilesystemError::SourceLengthMismatch {
                expected: expected_bytes,
                actual: copied,
            });
        }
        hasher.update(&buffer[..read]);
        destination.write_all(&buffer[..read])?;
    }
    if copied != expected_bytes {
        return Err(FilesystemError::SourceLengthMismatch {
            expected: expected_bytes,
            actual: copied,
        });
    }
    if Sha256Digest::from_bytes(hasher.finalize().into()) != expected_sha256 {
        return Err(FilesystemError::SourceDigestMismatch);
    }
    destination.flush()?;
    destination.sync_all()?;
    Ok(copied)
}

fn remove_temporary(parent: &impl std::os::fd::AsFd, name: &str) {
    let _ = unlinkat(parent, name, rustix::fs::AtFlags::empty());
}

fn file_kind(kind: FileType) -> FileKind {
    match kind {
        FileType::RegularFile => FileKind::File,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        _ => FileKind::Other,
    }
}

fn map_resolution(error: Errno) -> FilesystemError {
    match error {
        Errno::NOENT => FilesystemError::NotFound,
        Errno::NOTDIR => FilesystemError::NotADirectory,
        Errno::XDEV | Errno::LOOP | Errno::AGAIN => FilesystemError::ResolutionRejected,
        other => errno(other),
    }
}

fn errno(error: Errno) -> FilesystemError {
    FilesystemError::Io(std::io::Error::from_raw_os_error(error.raw_os_error()))
}

#[cfg(test)]
mod tests {
    use super::LinuxProjectFilesystem;
    use crate::filesystem::{
        FileImportRequest, FileKind, FileWriteRequest, FilesystemError, ProjectPath,
    };
    use local_ai_core::{ActionId, Sha256Digest};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::tempdir;

    fn path(value: &str) -> ProjectPath {
        ProjectPath::parse(value).expect("project path")
    }

    #[test]
    fn descriptor_relative_list_and_read_preserve_exact_identity() {
        let root = tempdir().expect("root");
        fs::create_dir(root.path().join("src")).expect("src");
        fs::write(
            root.path().join("src/lib.rs"),
            "pub fn value() -> u8 { 37 }\n",
        )
        .expect("file");
        let provider = LinuxProjectFilesystem::open(root.path(), 4_096, 32).expect("provider");
        let root_entries = provider.list(None).expect("root list");
        assert_eq!(root_entries.len(), 1);
        assert_eq!(root_entries[0].path.as_str(), "src");
        assert_eq!(root_entries[0].kind, FileKind::Directory);
        let source_entries = provider.list(Some(&path("src"))).expect("source list");
        assert_eq!(source_entries[0].path.as_str(), "src/lib.rs");
        let read = provider.read_text(&path("src/lib.rs")).expect("read");
        assert_eq!(read.sha256, Sha256Digest::hash(read.text.as_bytes()));
        assert_eq!(read.text, "pub fn value() -> u8 { 37 }\n");
    }

    #[test]
    fn atomic_create_and_digest_bound_replace_preserve_file_mode() {
        let root = tempdir().expect("root");
        fs::write(root.path().join("script.sh"), "#!/bin/sh\nexit 0\n").expect("script");
        fs::set_permissions(
            root.path().join("script.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("mode");
        let provider = LinuxProjectFilesystem::open(root.path(), 4_096, 32).expect("provider");
        let before = provider.read_text(&path("script.sh")).expect("before");
        let replaced = provider
            .replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: path("script.sh"),
                expected_sha256: Some(before.sha256),
                text: "#!/bin/sh\nexit 37\n".into(),
            })
            .expect("replace");
        assert!(!replaced.created);
        assert_eq!(replaced.previous_sha256, Some(before.sha256));
        assert_eq!(
            fs::metadata(root.path().join("script.sh"))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let created = provider
            .replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: path("new.txt"),
                expected_sha256: None,
                text: "new evidence\n".into(),
            })
            .expect("create");
        assert!(created.created);
        assert_eq!(
            provider.read_text(&path("new.txt")).expect("new file").text,
            "new evidence\n"
        );
    }

    #[test]
    fn stale_replace_and_escape_symlink_are_rejected_without_mutation() {
        let root = tempdir().expect("root");
        let outside = tempdir().expect("outside");
        fs::write(root.path().join("value.txt"), "current").expect("file");
        fs::write(outside.path().join("secret.txt"), "secret").expect("secret");
        symlink(
            outside.path().join("secret.txt"),
            root.path().join("escape"),
        )
        .expect("escape symlink");
        symlink("value.txt", root.path().join("inside")).expect("inside symlink");
        let provider = LinuxProjectFilesystem::open(root.path(), 4_096, 32).expect("provider");
        let stale = provider.replace_text(&FileWriteRequest {
            operation_id: ActionId::new(),
            path: path("value.txt"),
            expected_sha256: Some(Sha256Digest::hash(b"older")),
            text: "replacement".into(),
        });
        assert!(matches!(stale, Err(FilesystemError::StaleFile)));
        assert_eq!(
            fs::read_to_string(root.path().join("value.txt")).expect("unchanged"),
            "current"
        );
        assert!(matches!(
            provider.read_text(&path("escape")),
            Err(FilesystemError::ResolutionRejected)
        ));
        assert_eq!(
            provider.read_text(&path("inside")).expect("inside").text,
            "current"
        );
    }

    #[test]
    fn lexical_traversal_never_reaches_the_kernel_provider() {
        for rejected in ["", "/etc/passwd", "../secret", "src/../secret", "src\\file"] {
            assert!(matches!(
                ProjectPath::parse(rejected),
                Err(FilesystemError::InvalidPath)
            ));
        }
    }

    #[test]
    fn binary_import_is_streamed_digest_bound_and_atomic() {
        let root = tempdir().expect("root");
        let provider =
            LinuxProjectFilesystem::open(root.path(), 1024 * 1024, 32).expect("provider");
        let bytes = (0_u32..100_000)
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let request = FileImportRequest {
            operation_id: ActionId::new(),
            path: path("artifact.bin"),
            expected_sha256: None,
            source_sha256: Sha256Digest::hash(&bytes),
            source_bytes: u64::try_from(bytes.len()).expect("length"),
        };
        let receipt = provider
            .import_file(&request, bytes.as_slice())
            .expect("import");
        assert!(receipt.created);
        assert_eq!(receipt.sha256, request.source_sha256);
        assert_eq!(
            fs::read(root.path().join("artifact.bin")).expect("file"),
            bytes
        );

        let wrong_digest = FileImportRequest {
            operation_id: ActionId::new(),
            path: path("rejected.bin"),
            source_sha256: Sha256Digest::hash(b"wrong"),
            source_bytes: u64::try_from(bytes.len()).expect("length"),
            ..request
        };
        assert!(matches!(
            provider.import_file(&wrong_digest, bytes.as_slice()),
            Err(FilesystemError::SourceDigestMismatch)
        ));
        assert!(!root.path().join("rejected.bin").exists());
    }

    #[test]
    fn new_text_and_import_files_bootstrap_nested_directories() {
        let root = tempdir().expect("root");
        let provider =
            LinuxProjectFilesystem::open(root.path(), 1024 * 1024, 32).expect("provider");

        let text = provider
            .replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: path("src/generated/api/mod.rs"),
                expected_sha256: None,
                text: "pub const VALUE: u8 = 37;\n".into(),
            })
            .expect("nested text create");
        assert!(text.created);
        assert_eq!(
            fs::read_to_string(root.path().join("src/generated/api/mod.rs"))
                .expect("nested source"),
            "pub const VALUE: u8 = 37;\n"
        );

        let payload = b"nested imported evidence";
        let imported = provider
            .import_file(
                &FileImportRequest {
                    operation_id: ActionId::new(),
                    path: path("artifacts/reports/final.bin"),
                    expected_sha256: None,
                    source_sha256: Sha256Digest::hash(payload),
                    source_bytes: u64::try_from(payload.len()).expect("length"),
                },
                payload.as_slice(),
            )
            .expect("nested import");
        assert!(imported.created);
        assert_eq!(
            fs::read(root.path().join("artifacts/reports/final.bin")).expect("nested artifact"),
            payload
        );
    }

    #[test]
    fn failed_nested_import_rolls_back_only_new_empty_directories() {
        let root = tempdir().expect("root");
        fs::create_dir(root.path().join("existing")).expect("existing");
        fs::write(root.path().join("existing/keep.txt"), "keep").expect("sentinel");
        let provider = LinuxProjectFilesystem::open(root.path(), 4_096, 32).expect("provider");
        let payload = b"actual payload";

        assert!(matches!(
            provider.import_file(
                &FileImportRequest {
                    operation_id: ActionId::new(),
                    path: path("existing/new/deep/rejected.bin"),
                    expected_sha256: None,
                    source_sha256: Sha256Digest::hash(b"different payload"),
                    source_bytes: u64::try_from(payload.len()).expect("length"),
                },
                payload.as_slice(),
            ),
            Err(FilesystemError::SourceDigestMismatch)
        ));
        assert!(root.path().join("existing").is_dir());
        assert_eq!(
            fs::read_to_string(root.path().join("existing/keep.txt")).expect("sentinel"),
            "keep"
        );
        assert!(!root.path().join("existing/new").exists());
    }

    #[test]
    fn nested_creation_rejects_a_symlinked_parent_even_when_it_stays_inside_project() {
        let root = tempdir().expect("root");
        fs::create_dir(root.path().join("actual")).expect("actual");
        symlink("actual", root.path().join("alias")).expect("internal alias");
        let provider = LinuxProjectFilesystem::open(root.path(), 4_096, 32).expect("provider");

        assert!(matches!(
            provider.replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: path("alias/new/file.txt"),
                expected_sha256: None,
                text: "must not follow alias\n".into(),
            }),
            Err(FilesystemError::ResolutionRejected)
        ));
        assert!(!root.path().join("actual/new").exists());
    }
}

#[cfg(test)]
mod exchange_tests {
    use super::*;

    #[test]
    fn workspace_exchange_preserves_both_trees_and_rebinds_the_descriptor() {
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("live");
        let staged = root.path().join("staged");
        std::fs::create_dir(&live).unwrap();
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(live.join("old.txt"), "old").unwrap();
        std::fs::write(staged.join("new.txt"), "new").unwrap();
        let mut current = LinuxProjectFilesystem::open(&live, 4096, 10).unwrap();
        let replacement = LinuxProjectFilesystem::open(&staged, 4096, 10).unwrap();
        current.exchange_root(replacement).unwrap();
        assert_eq!(
            current
                .read_text(&ProjectPath::parse("new.txt").unwrap())
                .unwrap()
                .text,
            "new"
        );
        assert_eq!(
            std::fs::read_to_string(staged.join("old.txt")).unwrap(),
            "old"
        );
        assert!(!live.join("old.txt").exists());
        let replacement = LinuxProjectFilesystem::open_read_only(&staged, 4096, 10).unwrap();
        assert!(matches!(
            current.exchange_root(replacement),
            Err(FilesystemError::InvalidWriteScope)
        ));
        assert_eq!(
            std::fs::read_to_string(live.join("new.txt")).unwrap(),
            "new"
        );
        let replacement = LinuxProjectFilesystem::open(&staged, 4096, 10).unwrap();
        std::fs::rename(&staged, root.path().join("retained-old")).unwrap();
        std::fs::create_dir(&staged).unwrap();
        assert!(matches!(
            current.exchange_root(replacement),
            Err(FilesystemError::RootNotDirectory)
        ));
        assert_eq!(
            std::fs::read_to_string(live.join("new.txt")).unwrap(),
            "new"
        );
    }
}
