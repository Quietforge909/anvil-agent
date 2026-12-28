//! Complete artifact storage for the existing repository controller.
use super::{
    BTreeMap, CodingVerifierStatus, CompleteRepositoryStorage, RepositoryContent,
    SealedRepositoryCallError, SealedRepositoryEnvironment, Sha256Digest, StoredRepositoryFile,
    path_is_within_root,
};
use crate::{RepositoryArtifact, RepositorySnapshot, RepositorySnapshotLimits};
use local_ai_store::EvidenceStore;

impl<V> SealedRepositoryEnvironment<V> {
    /// Adopt exact initial files and directories before the first verifier run.
    /// Existing fixture files must match; additional owner-provided artifacts
    /// become part of the same baseline and readonly authority.
    pub fn enable_complete_storage(
        &mut self,
        snapshot: RepositorySnapshot,
        evidence: EvidenceStore,
        limits: RepositorySnapshotLimits,
    ) -> Result<(), SealedRepositoryCallError> {
        if self.complete.is_some() || !self.verification_history.is_empty() {
            return Err(SealedRepositoryCallError::InvalidCandidateState);
        }
        usize::try_from(limits.max_total_bytes)
            .map_err(|_| SealedRepositoryCallError::InvalidCandidateState)?;
        let (files, directories) = snapshot.into_parts();
        let snapshot = RepositorySnapshot::new(files, directories, limits)
            .map_err(|_| SealedRepositoryCallError::InvalidCandidateState)?;
        for (path, old) in &self.files {
            let actual = snapshot
                .files()
                .iter()
                .find(|file| &file.path == path)
                .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
            if actual.content_sha256 != old.content.sha256()
                || actual.bytes != old.content.len() as u64
                || actual.writable != old.writable
                || Some(&actual.mode) != self.file_modes.get(path)
            {
                return Err(SealedRepositoryCallError::InvalidCandidateState);
            }
        }
        verify_objects(&snapshot, &evidence)?;
        let files = stored_files(&snapshot)?;
        let modes = snapshot
            .files()
            .iter()
            .map(|f| (f.path.clone(), f.mode))
            .collect::<BTreeMap<_, _>>();
        self.origins = files
            .keys()
            .map(|path| (path.clone(), Some(path.clone())))
            .collect();
        self.baseline_files = files.clone();
        self.files = files;
        self.baseline_modes = modes.clone();
        self.file_modes = modes;
        self.complete = Some(CompleteRepositoryStorage {
            evidence,
            limits,
            directories: snapshot.directories().clone(),
            baseline_directories: snapshot.directories().clone(),
        });
        self.verifier_status = CodingVerifierStatus::NotRun;
        Ok(())
    }

    #[must_use]
    pub fn complete_snapshot(&self) -> Option<RepositorySnapshot> {
        let storage = self.complete.as_ref()?;
        Some(
            self.build_complete_snapshot(&self.files, &self.file_modes, &storage.directories)
                .expect("every complete repository mutation validates its full postimage"),
        )
    }

    pub(super) fn build_complete_snapshot(
        &self,
        files: &BTreeMap<String, StoredRepositoryFile>,
        modes: &BTreeMap<String, u32>,
        directories: &BTreeMap<String, u32>,
    ) -> Result<RepositorySnapshot, SealedRepositoryCallError> {
        let storage = self
            .complete
            .as_ref()
            .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
        let artifacts = files
            .values()
            .map(|file| {
                Ok(RepositoryArtifact {
                    path: file.path.clone(),
                    content_sha256: file.content.sha256(),
                    bytes: file.content.len() as u64,
                    mode: *modes
                        .get(&file.path)
                        .ok_or(SealedRepositoryCallError::InvalidCandidateState)?,
                    writable: file.writable,
                })
            })
            .collect::<Result<Vec<_>, SealedRepositoryCallError>>()?;
        RepositorySnapshot::new(artifacts, directories.clone(), storage.limits)
            .map_err(|_| SealedRepositoryCallError::InvalidCandidateState)
    }

    pub(super) fn transaction_directories(
        &self,
        files: &BTreeMap<String, StoredRepositoryFile>,
    ) -> Result<Option<BTreeMap<String, u32>>, SealedRepositoryCallError> {
        let Some(storage) = &self.complete else {
            return Ok(None);
        };
        let mut directories = storage.directories.clone();
        // Direct file operations cannot silently replace or remove a directory.
        for path in files.keys() {
            if directories.contains_key(path) {
                return Err(SealedRepositoryCallError::TransactionPathConflict);
            }
            let mut parent = path.as_str();
            while let Some((ancestor, _)) = parent.rsplit_once('/') {
                if files.contains_key(ancestor) {
                    return Err(SealedRepositoryCallError::TransactionPathConflict);
                }
                directories.entry(ancestor.to_owned()).or_insert(0o755);
                parent = ancestor;
            }
        }
        Ok(Some(directories))
    }

    /// Compare and settle the full stopped workspace. Verification and preflight
    /// complete before the candidate or its verifier status changes.
    pub fn settle_complete_snapshot(
        &mut self,
        expected: Sha256Digest,
        snapshot: RepositorySnapshot,
    ) -> Result<bool, SealedRepositoryCallError> {
        if expected != self.candidate_sha256() {
            return Err(SealedRepositoryCallError::StaleCandidate);
        }
        let storage = self
            .complete
            .as_ref()
            .ok_or(SealedRepositoryCallError::InvalidCandidateState)?;
        let (files, directories) = snapshot.into_parts();
        let snapshot = RepositorySnapshot::new(files, directories, storage.limits)
            .map_err(|_| SealedRepositoryCallError::InvalidCandidateState)?;
        let next = stored_files(&snapshot)?;
        let modes = snapshot
            .files()
            .iter()
            .map(|f| (f.path.clone(), f.mode))
            .collect::<BTreeMap<_, _>>();
        for (path, prior) in &self.files {
            if !prior.writable
                && (next.get(path) != Some(prior) || modes.get(path) != self.file_modes.get(path))
            {
                return Err(SealedRepositoryCallError::ReadOnlyPath);
            }
        }
        for (path, file) in &next {
            if let Some(prior) = self.files.get(path) {
                if prior.writable != file.writable {
                    return Err(SealedRepositoryCallError::ReadOnlyPath);
                }
            } else {
                self.validate_destination(path)?;
                if !file.writable {
                    return Err(SealedRepositoryCallError::InvalidCandidateState);
                }
            }
        }
        // Directory changes outside the admitted subtrees also require scope.
        for path in storage
            .directories
            .keys()
            .chain(snapshot.directories().keys())
        {
            if storage.directories.get(path) != snapshot.directories().get(path) {
                let ancestor_creation = !storage.directories.contains_key(path)
                    && self
                        .writable_roots
                        .iter()
                        .any(|root| path_is_within_root(root, path));
                if !ancestor_creation {
                    self.validate_destination(path)?;
                }
            }
        }
        for file in self.files.values().filter(|file| !file.writable) {
            let mut path = file.path.as_str();
            while let Some((parent, _)) = path.rsplit_once('/') {
                if storage.directories.get(parent) != snapshot.directories().get(parent) {
                    return Err(SealedRepositoryCallError::ReadOnlyPath);
                }
                path = parent;
            }
        }
        verify_objects(&snapshot, &storage.evidence)?;
        if snapshot.sha256() == expected {
            return Ok(false);
        }
        let origins = next
            .keys()
            .map(|path| (path.clone(), self.origins.get(path).cloned().flatten()))
            .collect();
        self.files = next;
        self.file_modes = modes;
        self.origins = origins;
        self.complete.as_mut().expect("checked storage").directories =
            snapshot.directories().clone();
        self.verifier_status = CodingVerifierStatus::NotRun;
        Ok(true)
    }
}

fn stored_files(
    snapshot: &RepositorySnapshot,
) -> Result<BTreeMap<String, StoredRepositoryFile>, SealedRepositoryCallError> {
    snapshot
        .files()
        .iter()
        .map(|file| {
            Ok((
                file.path.clone(),
                StoredRepositoryFile {
                    path: file.path.clone(),
                    writable: file.writable,
                    content: RepositoryContent::Artifact {
                        sha256: file.content_sha256,
                        bytes: usize::try_from(file.bytes)
                            .map_err(|_| SealedRepositoryCallError::FileTooLarge)?,
                    },
                },
            ))
        })
        .collect()
}

fn verify_objects(
    snapshot: &RepositorySnapshot,
    evidence: &EvidenceStore,
) -> Result<(), SealedRepositoryCallError> {
    for file in snapshot.files() {
        let receipt = evidence
            .verify(file.content_sha256)
            .map_err(|_| SealedRepositoryCallError::ArtifactUnavailable)?;
        if receipt.bytes != file.bytes {
            return Err(SealedRepositoryCallError::ArtifactUnavailable);
        }
    }
    Ok(())
}
