//! Native Windows storage beneath the existing file tool contracts.

use super::types::*;
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{FileState, OpenError, Root, component_eq, file_state, validate_relative},
    private_fs,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_CREATED_PARENTS: usize = 64;
/// Desktop-bound authority applied to staged native files before publication.
/// A returned guard holds revocation serialization through the atomic rename.
pub trait NativePublicationGuard {}
pub trait NativePublicationAccess: Send + Sync {
    fn before_publish(&self, staged:&Path,target:&Path,recovery_copy:Option<&Path>)->io::Result<Box<dyn NativePublicationGuard>>;
}

pub struct NativeProjectFilesystem {
    root: Root,
    max_file_bytes: usize,
    max_directory_entries: usize,
    write_scopes: Option<Vec<ProjectPath>>,
    protected_write_paths: Vec<ProjectPath>,
    publication_access: Option<std::sync::Arc<dyn NativePublicationAccess>>,
}

struct ParentDirectory {
    root: Option<Root>,
    created: Vec<(PathBuf, FileState)>,
    preserve: bool,
}
impl ParentDirectory {
    fn root(&self) -> &Root {
        self.root.as_ref().expect("pinned write parent")
    }
}
impl Drop for ParentDirectory {
    fn drop(&mut self) {
        self.root.take();
        if self.preserve {
            return;
        }
        for (path, expected) in self.created.iter().rev() {
            // Remove only directories this operation created, still bearing
            // the same identity, and still empty. Never recurse on rollback.
            let matches = Root::open(path)
                .and_then(|root| root.identity())
                .is_ok_and(|state| {
                    state.device == expected.device && state.inode == expected.inode
                });
            if matches && fs::remove_dir(path).is_ok() {
                if let Some(parent) = path.parent() {
                    let _ = private_fs::sync_directory(parent);
                }
            }
        }
    }
}

impl NativeProjectFilesystem {
    pub fn open(root: &Path, bytes: usize, entries: usize) -> Result<Self, FilesystemError> {
        Self::open_with_scopes(root, bytes, entries, None, Vec::new())
    }
    pub fn open_scoped(
        root: &Path,
        bytes: usize,
        entries: usize,
        scopes: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if scopes.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_scopes(root, bytes, entries, Some(scopes), Vec::new())
    }
    pub fn open_protected(
        root: &Path,
        bytes: usize,
        entries: usize,
        protected: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if protected.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_scopes(root, bytes, entries, None, protected)
    }
    pub fn open_scoped_protected(
        root: &Path,
        bytes: usize,
        entries: usize,
        scopes: Vec<ProjectPath>,
        protected: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if scopes.is_empty() || protected.is_empty() {
            return Err(FilesystemError::InvalidWriteScope);
        }
        Self::open_with_scopes(root, bytes, entries, Some(scopes), protected)
    }
    pub fn open_read_only(
        root: &Path,
        bytes: usize,
        entries: usize,
    ) -> Result<Self, FilesystemError> {
        Self::open_with_scopes(root, bytes, entries, Some(Vec::new()), Vec::new())
    }
    fn open_with_scopes(
        root: &Path,
        max_file_bytes: usize,
        max_directory_entries: usize,
        mut write_scopes: Option<Vec<ProjectPath>>,
        mut protected_write_paths: Vec<ProjectPath>,
    ) -> Result<Self, FilesystemError> {
        if max_file_bytes == 0 || max_directory_entries == 0 {
            return Err(FilesystemError::InvalidLimits);
        }
        let metadata = fs::symlink_metadata(root)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(FilesystemError::RootNotDirectory);
        }
        if let Some(scopes) = &mut write_scopes {
            scopes.sort();
            scopes.dedup();
        }
        protected_write_paths.sort();
        protected_write_paths.dedup();
        Ok(Self {
            root: Root::open(root)?,
            max_file_bytes,
            max_directory_entries,
            write_scopes,
            protected_write_paths,
            publication_access:None,
        })
    }
    pub fn root(&self) -> &Path {
        self.root.path()
    }
    pub fn with_publication_access(mut self,access:std::sync::Arc<dyn NativePublicationAccess>)->Self {self.publication_access=Some(access);self}
    pub const fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }
    pub fn write_scopes(&self) -> Option<&[ProjectPath]> {
        self.write_scopes.as_deref()
    }
    pub fn protected_write_paths(&self) -> &[ProjectPath] {
        &self.protected_write_paths
    }

    fn read_target(&self, path: &ProjectPath) -> Result<PathBuf, FilesystemError> {
        validate_relative(path.as_str()).map_err(open_error)?;
        let canonical = self
            .root
            .path()
            .join(path.as_str())
            .canonicalize()
            .map_err(io_error)?;
        if !canonical.starts_with(self.root.path()) {
            return Err(FilesystemError::ResolutionRejected);
        }
        Ok(canonical)
    }
    fn relative_target(&self, path: &Path) -> Result<String, FilesystemError> {
        let relative = path
            .strip_prefix(self.root.path())
            .map_err(|_| FilesystemError::ResolutionRejected)?;
        Ok(relative
            .to_str()
            .ok_or(FilesystemError::NonUtf8Name)?
            .replace('\\', "/"))
    }
    pub fn list(&self, directory: Option<&ProjectPath>) -> Result<Vec<FileEntry>, FilesystemError> {
        let held = directory
            .map(|path| {
                self.read_target(path).and_then(|target| {
                    self.root
                        .open_directory(&self.relative_target(&target)?)
                        .map_err(open_error)
                })
            })
            .transpose()?;
        let root = held.as_ref().unwrap_or(&self.root);
        let mut entries = Vec::new();
        for entry in fs::read_dir(root.path()).map_err(io_error)? {
            let entry = entry?;
            if entries.len() >= self.max_directory_entries {
                return Err(FilesystemError::DirectoryTooLarge {
                    maximum: self.max_directory_entries,
                });
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| FilesystemError::NonUtf8Name)?;
            let kind = entry.file_type()?;
            entries.push(FileEntry {
                path: ProjectPath::parse(
                    directory.map_or_else(|| name.clone(), |parent| format!("{parent}/{name}")),
                )?,
                kind: if kind.is_symlink() {
                    FileKind::Symlink
                } else if kind.is_dir() {
                    FileKind::Directory
                } else if kind.is_file() {
                    FileKind::File
                } else {
                    FileKind::Other
                },
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }
    pub fn read_text(&self, path: &ProjectPath) -> Result<FileRead, FilesystemError> {
        // Ordinary text may follow an internal alias, while exact snapshots and
        // mutations use strict names and never traverse a linked entry.
        let target = self.read_target(path)?;
        let exact = ProjectPath::parse(self.relative_target(&target)?)?;
        let read = self.read_file_bytes(&exact)?;
        let text = String::from_utf8(read.content).map_err(|_| FilesystemError::NonUtf8File)?;
        Ok(FileRead {
            path: path.clone(),
            bytes: text.len() as u64,
            text,
            sha256: read.sha256,
        })
    }
    pub fn read_file_bytes(&self, path: &ProjectPath) -> Result<FileBytes, FilesystemError> {
        let (mut file, before) = self.root.open_read(path.as_str()).map_err(open_error)?;
        let mut content = Vec::new();
        (&mut file)
            .take(self.max_file_bytes.saturating_add(1) as u64)
            .read_to_end(&mut content)?;
        if content.len() > self.max_file_bytes {
            return Err(FilesystemError::FileTooLarge {
                maximum: self.max_file_bytes,
            });
        }
        if file_state(&file)? != before || i64::try_from(content.len()).ok() != Some(before.size) {
            return Err(FilesystemError::StaleFile);
        }
        Ok(FileBytes {
            path: path.clone(),
            mode: before.mode,
            sha256: Sha256Digest::hash(&content),
            content,
        })
    }
    pub fn directory_mode(&self, path: &ProjectPath) -> Result<u32, FilesystemError> {
        Ok(self
            .root
            .open_directory(path.as_str())
            .map_err(open_error)?
            .identity()?
            .mode
            & 0o7777)
    }
    pub fn retain_file(
        &self,
        path: &ProjectPath,
        evidence: &local_ai_store::EvidenceStore,
        maximum: u64,
    ) -> Result<FileArtifact, FilesystemError> {
        if maximum == 0 || maximum > 2 * 1024 * 1024 * 1024 {
            return Err(io::Error::other("invalid artifact byte budget").into());
        }
        let (mut file, before) = self.root.open_read(path.as_str()).map_err(open_error)?;
        if u64::try_from(before.size).unwrap_or(u64::MAX) > maximum {
            return Err(io::Error::other("artifact exceeds retained-file budget").into());
        }
        let retained = evidence
            .put_reader((&mut file).take(maximum + 1))
            .map_err(io::Error::other)?;
        if before != file_state(&file)? || i64::try_from(retained.bytes).ok() != Some(before.size) {
            return Err(FilesystemError::StaleFile);
        }
        Ok(FileArtifact {
            path: path.clone(),
            bytes: retained.bytes,
            mode: before.mode,
            content_sha256: retained.sha256,
        })
    }
    pub fn import_evidence(
        &self,
        request: &FileImportRequest,
        evidence: &local_ai_store::EvidenceStore,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        let path = evidence.object_path(request.source_sha256);
        let parent = path.parent().ok_or(FilesystemError::InvalidPath)?;
        if !local_ai_host::is_canonical_path(parent)? {
            return Err(FilesystemError::ResolutionRejected);
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(FilesystemError::InvalidPath)?;
        let root = Root::open(parent)?;
        let (file, _) = root.open_read(name).map_err(open_error)?;
        self.import_file(request, file)
    }
    pub fn current_digest(
        &self,
        path: &ProjectPath,
    ) -> Result<Option<Sha256Digest>, FilesystemError> {
        let (mut file, before) = match self.root.open_read(path.as_str()).map_err(open_error) {
            Ok(value) => value,
            Err(FilesystemError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut hash = Sha256::new();
        let mut observed = 0_usize;
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            observed = observed.saturating_add(count);
            if observed > self.max_file_bytes {
                return Err(FilesystemError::FileTooLarge {
                    maximum: self.max_file_bytes,
                });
            }
            hash.update(&buffer[..count]);
        }
        if file_state(&file)? != before || i64::try_from(observed).ok() != Some(before.size) {
            return Err(FilesystemError::StaleFile);
        }
        Ok(Some(Sha256Digest::from_bytes(hash.finalize().into())))
    }
    pub fn replace_text(
        &self,
        request: &FileWriteRequest,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        self.publish(
            &FileImportRequest {
                operation_id: request.operation_id,
                path: request.path.clone(),
                expected_sha256: request.expected_sha256,
                source_sha256: Sha256Digest::hash(request.text.as_bytes()),
                source_bytes: request.text.len() as u64,
            },
            request.text.as_bytes(),
        )
    }
    pub fn import_file(
        &self,
        request: &FileImportRequest,
        source: impl Read,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        self.publish(request, source)
    }

    fn publish(
        &self,
        request: &FileImportRequest,
        mut source: impl Read,
    ) -> Result<FileWriteReceipt, FilesystemError> {
        self.require_write_scope(&request.path)?;
        if request.source_bytes > self.max_file_bytes as u64 {
            return Err(FilesystemError::FileTooLarge {
                maximum: self.max_file_bytes,
            });
        }
        let previous = self.current_digest(&request.path)?;
        match (previous, request.expected_sha256) {
            (Some(_), None) => return Err(FilesystemError::ExpectedDigestRequired),
            (None, Some(_)) => return Err(FilesystemError::ExpectedDigestForMissingFile),
            (Some(observed), Some(expected)) if observed != expected => {
                return Err(FilesystemError::StaleFile);
            }
            _ => {}
        }
        let (_, name) = request.path.parent_and_name();
        let mut parent = self.open_or_create_parent(&request.path)?;
        let temporary = format!(".local-ai-write-{}", request.operation_id);
        let backup = format!(".local-ai-backup-{}", request.operation_id);
        let backup_created = previous.is_some();
        let mut destination = if backup_created {
            // Copy metadata, security and alternate streams before the atomic
            // rename. A unique backup preserves the old version for recovery.
            parent
                .root()
                .clone_child(name, &backup)
                .map_err(open_error)?;
            parent.preserve = true;
            let (parent_text, _) = request.path.parent_and_name();
            let backup_path = ProjectPath::parse(if parent_text == "." {
                backup.clone()
            } else {
                format!("{parent_text}/{backup}")
            })?;
            if self.current_digest(&backup_path)? != previous {
                return Err(FilesystemError::StaleFile);
            }
            parent
                .root()
                .clone_child(&backup, &temporary)
                .map_err(open_error)?;
            parent
                .root()
                .open_write_child(&temporary)
                .map_err(open_error)?
        } else {
            parent.root().create_child(&temporary).map_err(open_error)?
        };
        destination.set_len(0)?;
        let result = copy_verified(
            &mut source,
            &mut destination,
            request.source_bytes,
            request.source_sha256,
        );
        drop(destination);
        if let Err(error) = result {
            let _ = parent.root().remove_child(&temporary);
            if backup_created {
                let _ = parent.root().remove_child(&backup);
            }
            return Err(error);
        }
        let current = self.current_digest(&request.path);
        if !matches!(&current, Ok(value) if *value == previous) {
            let _ = parent.root().remove_child(&temporary);
            if backup_created {
                let _ = parent.root().remove_child(&backup);
            }
            return match current {
                Err(error) => Err(error),
                _ => Err(FilesystemError::StaleFile),
            };
        }
        let _publication_access=if let Some(access)=&self.publication_access {
            let staged=parent.root().path().join(&temporary);
            let target=parent.root().path().join(name);
            let recovery=backup_created.then(||parent.root().path().join(&backup));
            Some(access.before_publish(&staged,&target,recovery.as_deref())?)
        }else{None};
        if previous.is_some() {
            parent
                .root()
                .replace_child(&temporary, name)
                .map_err(open_error)?;
        } else {
            match parent.root().rename_child_no_replace(&temporary, name) {
                Ok(()) => parent.preserve = true,
                Err(OpenError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = parent.root().remove_child(&temporary);
                    return Err(FilesystemError::CreateConflict);
                }
                Err(error) => {
                    parent.preserve = true;
                    return Err(open_error(error));
                }
            }
        }
        parent.root().sync()?;
        if self.current_digest(&request.path)? != Some(request.source_sha256) {
            return Err(FilesystemError::StaleFile);
        }
        if previous.is_some() {
            parent.root().remove_child(&backup).map_err(open_error)?;
            parent.root().sync()?;
        }
        Ok(FileWriteReceipt {
            operation_id: request.operation_id,
            path: request.path.clone(),
            created: previous.is_none(),
            previous_sha256: previous,
            sha256: request.source_sha256,
            bytes: request.source_bytes,
        })
    }
    fn require_write_scope(&self, path: &ProjectPath) -> Result<(), FilesystemError> {
        validate_relative(path.as_str()).map_err(open_error)?;
        let path = self.scope_path(path)?;
        if self
            .protected_write_paths
            .iter()
            .map(|protected| self.scope_path(protected))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|protected| within(&path, protected))
            || self
                .write_scopes
                .as_ref()
                .map(|scopes| {
                    scopes
                        .iter()
                        .map(|scope| self.scope_path(scope))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .is_some_and(|scopes| !scopes.iter().any(|scope| within(&path, scope)))
        {
            return Err(FilesystemError::WriteOutsideScope);
        }
        Ok(())
    }

    /// Resolve existing prefixes before scope comparison, including Windows
    /// short-name aliases. Preserve the normalized suffix of a new file.
    fn scope_path(&self, path: &ProjectPath) -> Result<ProjectPath, FilesystemError> {
        validate_relative(path.as_str()).map_err(open_error)?;
        let mut candidate = self.root.path().join(path.as_str());
        let mut missing = Vec::new();
        loop {
            match candidate.canonicalize() {
                Ok(canonical) => {
                    let relative = canonical
                        .strip_prefix(self.root.path())
                        .map_err(|_| FilesystemError::ResolutionRejected)?;
                    let mut parts = relative
                        .iter()
                        .map(|part| part.to_str().ok_or(FilesystemError::NonUtf8Name))
                        .collect::<Result<Vec<_>, _>>()?;
                    parts.extend(missing.iter().rev().map(String::as_str));
                    return ProjectPath::parse(parts.join("/"));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let name = candidate
                        .file_name()
                        .and_then(|part| part.to_str())
                        .ok_or(FilesystemError::InvalidPath)?
                        .to_owned();
                    if !candidate.pop() || !candidate.starts_with(self.root.path()) {
                        return Err(FilesystemError::ResolutionRejected);
                    }
                    missing.push(name);
                }
                Err(error) => return Err(io_error(error)),
            }
        }
    }
    fn open_or_create_parent(
        &self,
        path: &ProjectPath,
    ) -> Result<ParentDirectory, FilesystemError> {
        let (parent_path, _) = path.parent_and_name();
        let mut parent = ParentDirectory {
            root: Some(Root::open(self.root.path())?),
            created: Vec::new(),
            preserve: false,
        };
        if parent_path == "." {
            return Ok(parent);
        }
        for segment in parent_path.split('/') {
            let child = match parent.root().open_directory(segment) {
                Ok(child) => child,
                Err(OpenError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                    if parent.created.len() >= MAX_CREATED_PARENTS {
                        return Err(FilesystemError::DirectoryCreationLimit {
                            maximum: MAX_CREATED_PARENTS,
                        });
                    }
                    let child_path = parent.root().path().join(segment);
                    let created = match fs::create_dir(&child_path) {
                        Ok(()) => true,
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
                        Err(error) => return Err(io_error(error)),
                    };
                    let child = parent.root().open_directory(segment).map_err(open_error)?;
                    if created {
                        parent.created.push((child_path, child.identity()?));
                        parent.root().sync()?;
                    }
                    child
                }
                Err(error) => return Err(open_error(error)),
            };
            if child.identity()?.device != self.root.identity()?.device {
                return Err(FilesystemError::ResolutionRejected);
            }
            parent.root = Some(child);
        }
        Ok(parent)
    }
}

fn within(path: &ProjectPath, scope: &ProjectPath) -> bool {
    let mut path = path.as_str().split('/');
    scope.as_str().split('/').all(|part| {
        path.next()
            .is_some_and(|candidate| component_eq(candidate, part))
    })
}
fn io_error(error: io::Error) -> FilesystemError {
    match error.kind() {
        io::ErrorKind::NotFound => FilesystemError::NotFound,
        io::ErrorKind::NotADirectory => FilesystemError::NotADirectory,
        io::ErrorKind::AlreadyExists => FilesystemError::CreateConflict,
        _ => FilesystemError::Io(error),
    }
}
fn open_error(error: OpenError) -> FilesystemError {
    match error {
        OpenError::InvalidRelativePath => FilesystemError::InvalidPath,
        OpenError::NotRegular => FilesystemError::NotAFile,
        OpenError::ResolutionRejected => FilesystemError::ResolutionRejected,
        OpenError::Io(error) => io_error(error),
    }
}
fn copy_verified(
    source: &mut impl Read,
    destination: &mut File,
    expected_bytes: u64,
    expected_sha256: Sha256Digest,
) -> Result<(), FilesystemError> {
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes = bytes.saturating_add(count as u64);
        if bytes > expected_bytes {
            return Err(FilesystemError::SourceLengthMismatch {
                expected: expected_bytes,
                actual: bytes,
            });
        }
        hasher.update(&buffer[..count]);
        destination.write_all(&buffer[..count])?;
    }
    if bytes != expected_bytes {
        return Err(FilesystemError::SourceLengthMismatch {
            expected: expected_bytes,
            actual: bytes,
        });
    }
    if Sha256Digest::from_bytes(hasher.finalize().into()) != expected_sha256 {
        return Err(FilesystemError::SourceDigestMismatch);
    }
    destination.flush()?;
    destination.sync_all()?;
    Ok(())
}
