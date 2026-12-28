//! Content-addressed regular files and explicit directories at the verifier boundary.
//!
//! The workspace root is the controller's private enclosure, not a candidate
//! entry. Every descendant directory is explicit, including empty directories.
//! This value describes a stopped workspace; collecting it does not stop writers.

use crate::SealedRepositoryFile;
use local_ai_core::Sha256Digest;
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::Serialize;
use std::collections::BTreeMap;
use thiserror::Error;

/// One regular file with an exact retained object identity; no encoding assumption.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepositoryArtifact {
    pub path: String,
    pub content_sha256: Sha256Digest,
    pub bytes: u64,
    /// Full regular-file mode, including the `0100000` file-type bits.
    pub mode: u32,
    pub writable: bool,
}

/// Resource budget for stored artifacts, independent of bounded text editing.
#[derive(Clone, Copy, Debug)]
pub struct RepositorySnapshotLimits {
    pub max_files: usize,
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

/// A validated immutable manifest. Referenced bytes must be verified when consumed.
/// Construction sorts files and rejects
/// ambiguous paths; callers cannot mutate a validated value behind its identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepositorySnapshot {
    files: Vec<RepositoryArtifact>,
    /// Permission bits only; the entry type is always directory.
    directories: BTreeMap<String, u32>,
}

impl RepositorySnapshot {
    /// Validate the complete tree before admitting it. No file is filtered.
    ///
    /// # Errors
    /// Returns an error for invalid paths, modes, tree shape or byte/entry limits.
    pub fn new(
        mut files: Vec<RepositoryArtifact>,
        directories: BTreeMap<String, u32>,
        limits: RepositorySnapshotLimits,
    ) -> Result<Self, RepositorySnapshotError> {
        if limits.max_files == 0
            || limits.max_files > 100_000
            || limits.max_entries < limits.max_files
            || limits.max_entries > 200_000
            || limits.max_file_bytes == 0
            || limits.max_file_bytes > 2 * 1024 * 1024 * 1024
            || limits.max_total_bytes < limits.max_file_bytes
            || limits.max_total_bytes > 16 * 1024 * 1024 * 1024
        {
            return Err(RepositorySnapshotError::InvalidLimits);
        }
        if files.len() > limits.max_files
            || files.len().saturating_add(directories.len()) > limits.max_entries
        {
            return Err(RepositorySnapshotError::EntryLimit);
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut total = 0_u64;
        let mut previous: Option<&str> = None;
        for file in &files {
            validate_path(&file.path)?;
            if previous == Some(&file.path) || directories.contains_key(&file.path) {
                return Err(RepositorySnapshotError::PathConflict(file.path.clone()));
            }
            previous = Some(&file.path);
            if file.mode & !0o777 != 0o100_000 {
                return Err(RepositorySnapshotError::InvalidMode(file.path.clone()));
            }
            if file.bytes > limits.max_file_bytes {
                return Err(RepositorySnapshotError::FileLimit(file.path.clone()));
            }
            total = total
                .checked_add(file.bytes)
                .ok_or(RepositorySnapshotError::ByteLimit)?;
            if total > limits.max_total_bytes {
                return Err(RepositorySnapshotError::ByteLimit);
            }
            require_parent(&file.path, &directories)?;
        }
        for (path, mode) in &directories {
            validate_path(path)?;
            if mode & !0o777 != 0 {
                return Err(RepositorySnapshotError::InvalidMode(path.clone()));
            }
            require_parent(path, &directories)?;
        }
        Ok(Self { files, directories })
    }

    pub(crate) fn into_parts(self) -> (Vec<RepositoryArtifact>, BTreeMap<String, u32>) {
        (self.files, self.directories)
    }

    #[must_use]
    pub fn files(&self) -> &[RepositoryArtifact] {
        &self.files
    }

    #[must_use]
    pub const fn directories(&self) -> &BTreeMap<String, u32> {
        &self.directories
    }

    /// Versioned identity over every content digest, byte length, mode and path.
    /// File and directory entries have distinct tags. Writable authority also
    /// participates, so changing it invalidates revision-bound actions.
    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        let mut identity = b"local-ai.repository-snapshot.v1\0".to_vec();
        for (path, mode) in &self.directories {
            identity.push(b'd');
            append(&mut identity, path.as_bytes());
            identity.extend_from_slice(&mode.to_le_bytes());
        }
        for file in &self.files {
            identity.push(b'f');
            append(&mut identity, file.path.as_bytes());
            identity.extend_from_slice(&file.mode.to_le_bytes());
            identity.push(u8::from(file.writable));
            identity.extend_from_slice(&file.bytes.to_le_bytes());
            append(&mut identity, file.content_sha256.to_hex().as_bytes());
        }
        Sha256Digest::hash(&identity)
    }

    /// Explicit all-or-error bridge for historical text-only evaluators.
    /// This is not a filter and never returns an incomplete file inventory.
    /// Directory support must be checked separately by a historical evaluator.
    ///
    /// # Errors
    /// Returns the first binary path instead of silently discarding its bytes.
    pub fn text_files(
        &self,
        evidence: &EvidenceStore,
        maximum_file_bytes: u64,
        maximum_total_bytes: u64,
    ) -> Result<Vec<SealedRepositoryFile>, SnapshotContentError> {
        let total = self
            .files
            .iter()
            .try_fold(0_u64, |n, f| n.checked_add(f.bytes))
            .ok_or(SnapshotContentError::TextBudget)?;
        if total > maximum_total_bytes {
            return Err(SnapshotContentError::TextBudget);
        }
        self.files
            .iter()
            .map(|file| {
                let bytes =
                    evidence.read_verified(file.content_sha256, file.bytes, maximum_file_bytes)?;
                let content = String::from_utf8(bytes)
                    .map_err(|_| SnapshotContentError::BinaryFile(file.path.clone()))?;
                if content.contains('\0') {
                    return Err(SnapshotContentError::BinaryFile(file.path.clone()));
                }
                Ok(SealedRepositoryFile {
                    path: file.path.clone(),
                    content,
                    writable: file.writable,
                })
            })
            .collect()
    }
}

fn append(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    output.extend_from_slice(value);
}

fn validate_path(path: &str) -> Result<(), RepositorySnapshotError> {
    if path.is_empty()
        || path.len() > 4096
        || path.contains(['\\', '\0'])
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(RepositorySnapshotError::InvalidPath(path.to_owned()));
    }
    Ok(())
}

fn require_parent(
    path: &str,
    directories: &BTreeMap<String, u32>,
) -> Result<(), RepositorySnapshotError> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !directories.contains_key(parent)
    {
        return Err(RepositorySnapshotError::MissingParent(parent.to_owned()));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RepositorySnapshotError {
    #[error("invalid snapshot limits")]
    InvalidLimits,
    #[error("snapshot exceeds entry limit")]
    EntryLimit,
    #[error("snapshot exceeds total-byte limit")]
    ByteLimit,
    #[error("snapshot file exceeds byte limit: {0}")]
    FileLimit(String),
    #[error("invalid snapshot path: {0}")]
    InvalidPath(String),
    #[error("snapshot path has conflicting entries: {0}")]
    PathConflict(String),
    #[error("snapshot omits parent directory: {0}")]
    MissingParent(String),
    #[error("unsupported snapshot mode: {0}")]
    InvalidMode(String),
}

/// Failure to evaluate a complete snapshot is infrastructure/adapter failure,
/// not an ordinary failed candidate test.
#[derive(Debug, Error)]
pub enum SnapshotVerificationError<E: std::error::Error + 'static> {
    #[error("legacy verifier cannot evaluate explicit directory state")]
    UnsupportedDirectories,
    #[error("legacy verifier cannot evaluate this file mode: {0}")]
    UnsupportedMode(String),
    #[error("legacy verifier cannot evaluate this snapshot: {0}")]
    UnsupportedContent(#[source] SnapshotContentError),
    #[error("candidate verifier failed: {0}")]
    Verifier(#[source] E),
}

/// A snapshot manifest does not authorize unverified object bytes.
#[derive(Debug, Error)]
pub enum SnapshotContentError {
    #[error("text-only adapter cannot consume binary file: {0}")]
    BinaryFile(String),
    #[error("snapshot exceeds the text adapter's byte budget")]
    TextBudget,
    #[error("snapshot content cannot be verified: {0}")]
    Evidence(#[from] EvidenceError),
}
