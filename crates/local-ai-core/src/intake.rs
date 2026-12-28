use crate::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const ARTIFACT_MANIFEST_FORMAT_VERSION: u16 = 1;
pub const ARTIFACT_RECEIPT_FORMAT_VERSION: u16 = 1;
pub const ARTIFACT_PROMOTION_RECEIPT_FORMAT_VERSION: u16 = 1;
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_MANIFEST_FILES: usize = 100_000;
const MINIMUM_FREE_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactProvider {
    HuggingFaceHub,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRepositoryType {
    Model,
    Dataset,
    Space,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSource {
    pub provider: ArtifactProvider,
    pub repository_type: ArtifactRepositoryType,
    pub repository: String,
    pub immutable_revision: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifestEntry {
    pub path: String,
    pub size_bytes: u64,
    pub source_blob_id: String,
    pub expected_sha256: Option<Sha256Digest>,
    pub xet_hash: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    pub format_version: u16,
    pub source: ArtifactSource,
    pub resolved_at_ms: i64,
    pub declared_total_bytes: u64,
    pub files: Vec<ArtifactManifestEntry>,
}

impl ArtifactManifest {
    /// Parse and validate a bounded immutable artifact manifest.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if the JSON is oversized, malformed, or violates
    /// immutable-source, canonical-path, ordering, identity, or size rules.
    pub fn from_json(bytes: &[u8]) -> Result<Self, IntakeError> {
        if bytes.len() > MAX_MANIFEST_JSON_BYTES {
            return Err(IntakeError::ManifestTooLarge {
                actual: bytes.len(),
            });
        }
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all immutable artifact manifest invariants.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] when the manifest is not canonical and complete.
    pub fn validate(&self) -> Result<(), IntakeError> {
        if self.format_version != ARTIFACT_MANIFEST_FORMAT_VERSION {
            return Err(IntakeError::UnsupportedManifestFormat {
                actual: self.format_version,
            });
        }
        validate_source(&self.source)?;
        if self.resolved_at_ms <= 0 {
            return Err(IntakeError::InvalidResolvedTime);
        }
        if self.files.is_empty() || self.files.len() > MAX_MANIFEST_FILES {
            return Err(IntakeError::InvalidFileCount {
                actual: self.files.len(),
            });
        }

        let mut prior_path: Option<&str> = None;
        let mut total = 0_u64;
        for file in &self.files {
            validate_relative_path(&file.path)?;
            if prior_path.is_some_and(|prior| prior >= file.path.as_str()) {
                return Err(IntakeError::FilesNotStrictlySorted {
                    path: file.path.clone(),
                });
            }
            validate_lower_hex(&file.source_blob_id, 40).map_err(|()| {
                IntakeError::InvalidSourceBlobId {
                    path: file.path.clone(),
                }
            })?;
            if file.xet_hash.is_some() && file.expected_sha256.is_none() {
                return Err(IntakeError::MissingPublishedContentDigest {
                    path: file.path.clone(),
                });
            }
            total = total
                .checked_add(file.size_bytes)
                .ok_or(IntakeError::SizeOverflow)?;
            prior_path = Some(&file.path);
        }
        if total != self.declared_total_bytes {
            return Err(IntakeError::DeclaredTotalMismatch {
                declared: self.declared_total_bytes,
                computed: total,
            });
        }
        Ok(())
    }

    /// Hash the canonical Serde representation of a validated manifest.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] if validation or serialization fails.
    pub fn digest(&self) -> Result<Sha256Digest, IntakeError> {
        self.validate()?;
        let canonical = serde_json::to_vec(self)?;
        Ok(Sha256Digest::hash(&canonical))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactFileReceipt {
    pub path: String,
    pub observed_bytes: u64,
    pub observed_sha256: Sha256Digest,
    pub observed_git_blob_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSnapshotReceipt {
    pub format_version: u16,
    pub manifest_sha256: Sha256Digest,
    pub completed_at_ms: i64,
    pub observed_total_bytes: u64,
    pub files: Vec<ArtifactFileReceipt>,
}

impl ArtifactSnapshotReceipt {
    /// Reconcile every observed file against an immutable manifest.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] for a missing, extra, reordered, resized, or
    /// digest-mismatched file, or for an inconsistent aggregate receipt.
    pub fn validate_against(&self, manifest: &ArtifactManifest) -> Result<(), IntakeError> {
        manifest.validate()?;
        if self.format_version != ARTIFACT_RECEIPT_FORMAT_VERSION {
            return Err(IntakeError::UnsupportedReceiptFormat {
                actual: self.format_version,
            });
        }
        if self.completed_at_ms <= 0 {
            return Err(IntakeError::InvalidCompletionTime);
        }
        if self.manifest_sha256 != manifest.digest()? {
            return Err(IntakeError::ManifestDigestMismatch);
        }
        if self.files.len() != manifest.files.len() {
            return Err(IntakeError::ReceiptFileCountMismatch {
                expected: manifest.files.len(),
                actual: self.files.len(),
            });
        }

        let mut total = 0_u64;
        for (expected, observed) in manifest.files.iter().zip(&self.files) {
            if observed.path != expected.path {
                return Err(IntakeError::ReceiptPathMismatch {
                    expected: expected.path.clone(),
                    actual: observed.path.clone(),
                });
            }
            if observed.observed_bytes != expected.size_bytes {
                return Err(IntakeError::ReceiptSizeMismatch {
                    path: expected.path.clone(),
                    expected: expected.size_bytes,
                    actual: observed.observed_bytes,
                });
            }
            if expected
                .expected_sha256
                .is_some_and(|digest| digest != observed.observed_sha256)
            {
                return Err(IntakeError::ReceiptDigestMismatch {
                    path: expected.path.clone(),
                });
            }
            if expected.expected_sha256.is_none()
                && observed.observed_git_blob_id.as_deref()
                    != Some(expected.source_blob_id.as_str())
            {
                return Err(IntakeError::ReceiptSourceIdentityMismatch {
                    path: expected.path.clone(),
                });
            }
            if expected.expected_sha256.is_some() && observed.observed_git_blob_id.is_some() {
                return Err(IntakeError::UnexpectedGitBlobIdentity {
                    path: expected.path.clone(),
                });
            }
            if observed
                .observed_git_blob_id
                .as_deref()
                .is_some_and(|blob| validate_lower_hex(blob, 40).is_err())
            {
                return Err(IntakeError::ReceiptSourceIdentityMismatch {
                    path: expected.path.clone(),
                });
            }
            total = total
                .checked_add(observed.observed_bytes)
                .ok_or(IntakeError::SizeOverflow)?;
        }
        if total != self.observed_total_bytes || total != manifest.declared_total_bytes {
            return Err(IntakeError::ReceiptTotalMismatch {
                declared: self.observed_total_bytes,
                computed: total,
            });
        }
        Ok(())
    }

    /// Hash the canonical receipt after reconciling it with its manifest.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] when the receipt does not describe the exact
    /// manifest or cannot be serialized.
    pub fn digest_against(&self, manifest: &ArtifactManifest) -> Result<Sha256Digest, IntakeError> {
        self.validate_against(manifest)?;
        Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPromotionReceipt {
    pub format_version: u16,
    pub manifest_sha256: Sha256Digest,
    pub snapshot_receipt_sha256: Sha256Digest,
    pub promoted_at_ms: i64,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub root_device_id: u64,
    pub root_inode: u64,
    pub file_count: usize,
    pub total_bytes: u64,
    pub owner_write_bits_cleared: bool,
    pub no_replace_atomic_rename: bool,
}

impl ArtifactPromotionReceipt {
    /// Reconcile a promotion receipt with the manifest and verified snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`IntakeError`] when identity, counts, paths, time, or promotion
    /// guarantees are inconsistent.
    pub fn validate_against(
        &self,
        manifest: &ArtifactManifest,
        snapshot: &ArtifactSnapshotReceipt,
    ) -> Result<(), IntakeError> {
        snapshot.validate_against(manifest)?;
        if self.format_version != ARTIFACT_PROMOTION_RECEIPT_FORMAT_VERSION {
            return Err(IntakeError::UnsupportedPromotionReceiptFormat {
                actual: self.format_version,
            });
        }
        if self.manifest_sha256 != manifest.digest()? {
            return Err(IntakeError::ManifestDigestMismatch);
        }
        if self.snapshot_receipt_sha256 != snapshot.digest_against(manifest)? {
            return Err(IntakeError::SnapshotReceiptDigestMismatch);
        }
        if self.promoted_at_ms <= 0 {
            return Err(IntakeError::InvalidCompletionTime);
        }
        if !self.source.is_absolute()
            || !self.destination.is_absolute()
            || self.source == self.destination
        {
            return Err(IntakeError::InvalidPromotionPaths);
        }
        if self.root_device_id == 0 || self.root_inode == 0 {
            return Err(IntakeError::InvalidPromotionIdentity);
        }
        if self.file_count != manifest.files.len()
            || self.total_bytes != manifest.declared_total_bytes
        {
            return Err(IntakeError::PromotionAggregateMismatch);
        }
        if !self.owner_write_bits_cleared || !self.no_replace_atomic_rename {
            return Err(IntakeError::PromotionGuaranteeMissing);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionMethod {
    AtomicRename,
    HardLink,
    Reflink,
    Copy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageTopology {
    pub same_filesystem: bool,
    pub promotion_method: PromotionMethod,
    pub qualified_reusable_bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageBudget {
    pub transfer_cache_bytes: u64,
    pub transfer_scratch_bytes: u64,
    pub verification_scratch_bytes: u64,
    pub runtime_work_bytes: u64,
    pub evidence_bytes: u64,
    pub minimum_remaining_bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityDecision {
    Approved,
    Refused,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemCapacity {
    pub canonical_path: PathBuf,
    pub device_id: u64,
    pub available_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePlan {
    pub artifact_bytes: u64,
    pub new_artifact_bytes: u64,
    pub promotion_extra_bytes: u64,
    pub auxiliary_bytes: u64,
    pub operation_peak_bytes: u64,
    pub minimum_remaining_bytes: u64,
    pub required_available_bytes: u64,
    pub observed_available_bytes: u64,
    pub projected_remaining_bytes: Option<u64>,
    pub decision: CapacityDecision,
}

/// Calculate peak single-filesystem intake space with checked arithmetic.
///
/// # Errors
///
/// Returns [`IntakeError`] for an invalid manifest, reserve, topology, cache
/// reuse claim, or arithmetic overflow.
pub fn plan_storage(
    manifest: &ArtifactManifest,
    topology: StorageTopology,
    budget: StorageBudget,
    capacity: &FilesystemCapacity,
) -> Result<StoragePlan, IntakeError> {
    manifest.validate()?;
    if !topology.same_filesystem {
        return Err(IntakeError::CrossFilesystemPlanUnsupported);
    }
    if budget.minimum_remaining_bytes < MINIMUM_FREE_RESERVE_BYTES {
        return Err(IntakeError::FreeReserveTooSmall {
            actual: budget.minimum_remaining_bytes,
        });
    }
    if topology.qualified_reusable_bytes > manifest.declared_total_bytes {
        return Err(IntakeError::ReusableBytesExceedArtifact);
    }
    if topology.qualified_reusable_bytes > 0
        && !matches!(
            topology.promotion_method,
            PromotionMethod::HardLink | PromotionMethod::Reflink
        )
    {
        return Err(IntakeError::ReuseNotSupportedByPromotion);
    }

    let new_artifact_bytes = manifest
        .declared_total_bytes
        .checked_sub(topology.qualified_reusable_bytes)
        .ok_or(IntakeError::SizeOverflow)?;
    let promotion_extra_bytes = match topology.promotion_method {
        PromotionMethod::Copy => manifest.declared_total_bytes,
        PromotionMethod::AtomicRename | PromotionMethod::HardLink | PromotionMethod::Reflink => 0,
    };
    let auxiliary_bytes = checked_sum(&[
        budget.transfer_cache_bytes,
        budget.transfer_scratch_bytes,
        budget.verification_scratch_bytes,
        budget.runtime_work_bytes,
        budget.evidence_bytes,
    ])?;
    let operation_peak_bytes =
        checked_sum(&[new_artifact_bytes, promotion_extra_bytes, auxiliary_bytes])?;
    let required_available_bytes = operation_peak_bytes
        .checked_add(budget.minimum_remaining_bytes)
        .ok_or(IntakeError::SizeOverflow)?;
    let projected_remaining_bytes = capacity.available_bytes.checked_sub(operation_peak_bytes);
    let decision = if capacity.available_bytes >= required_available_bytes {
        CapacityDecision::Approved
    } else {
        CapacityDecision::Refused
    };

    Ok(StoragePlan {
        artifact_bytes: manifest.declared_total_bytes,
        new_artifact_bytes,
        promotion_extra_bytes,
        auxiliary_bytes,
        operation_peak_bytes,
        minimum_remaining_bytes: budget.minimum_remaining_bytes,
        required_available_bytes,
        observed_available_bytes: capacity.available_bytes,
        projected_remaining_bytes,
        decision,
    })
}

/// Probe bytes available to the current unprivileged process on a canonical
/// existing directory.
///
/// # Errors
///
/// Returns [`CapacityProbeError`] for a relative, aliased, missing, non-directory,
/// or unqueryable path, or when the filesystem response overflows `u64`.
#[cfg(unix)]
pub fn probe_filesystem_capacity(path: &Path) -> Result<FilesystemCapacity, CapacityProbeError> {
    use std::os::unix::fs::MetadataExt as _;

    if !path.is_absolute() {
        return Err(CapacityProbeError::PathNotAbsolute);
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(CapacityProbeError::PathNotCanonical {
            resolved: canonical,
        });
    }
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(CapacityProbeError::NotDirectory);
    }
    let statistics = rustix::fs::fstatvfs(&file).map_err(std::io::Error::from)?;
    let fragment_size = if statistics.f_frsize == 0 {
        statistics.f_bsize
    } else {
        statistics.f_frsize
    };
    let available_bytes = statistics
        .f_bavail
        .checked_mul(fragment_size)
        .ok_or(CapacityProbeError::CapacityOverflow)?;
    Ok(FilesystemCapacity {
        canonical_path: path.to_path_buf(),
        device_id: metadata.dev(),
        available_bytes,
    })
}

#[cfg(not(unix))]
pub fn probe_filesystem_capacity(_path: &Path) -> Result<FilesystemCapacity, CapacityProbeError> {
    Err(CapacityProbeError::UnsupportedPlatform)
}

fn validate_source(source: &ArtifactSource) -> Result<(), IntakeError> {
    if source.repository.is_empty()
        || source.repository.len() > 512
        || source.repository.matches('/').count() != 1
        || source.repository.split('/').any(|segment| {
            segment.is_empty()
                || matches!(segment, "." | "..")
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(IntakeError::InvalidRepository);
    }
    match source.provider {
        ArtifactProvider::HuggingFaceHub => {
            validate_lower_hex(&source.immutable_revision, 40)
                .map_err(|()| IntakeError::MutableOrInvalidRevision)?;
        }
    }
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<(), IntakeError> {
    if path.is_empty()
        || path.len() > 4_096
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
        || path
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        return Err(IntakeError::InvalidArtifactPath {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn validate_lower_hex(value: &str, length: usize) -> Result<(), ()> {
    if value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(())
    }
}

fn checked_sum(values: &[u64]) -> Result<u64, IntakeError> {
    values.iter().try_fold(0_u64, |total, value| {
        total.checked_add(*value).ok_or(IntakeError::SizeOverflow)
    })
}

#[derive(Debug, Error)]
pub enum CapacityProbeError {
    #[error("capacity path must be absolute")]
    PathNotAbsolute,
    #[error("capacity path is not canonical; it resolves to {resolved:?}")]
    PathNotCanonical { resolved: PathBuf },
    #[error("capacity path is not a directory")]
    NotDirectory,
    #[error("filesystem capacity arithmetic overflowed")]
    CapacityOverflow,
    #[error("filesystem capacity probing is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("filesystem capacity probe failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Error)]
pub enum IntakeError {
    #[error("manifest JSON exceeds the {MAX_MANIFEST_JSON_BYTES}-byte limit: {actual}")]
    ManifestTooLarge { actual: usize },
    #[error("manifest JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("manifest format {actual} is unsupported")]
    UnsupportedManifestFormat { actual: u16 },
    #[error("receipt format {actual} is unsupported")]
    UnsupportedReceiptFormat { actual: u16 },
    #[error("promotion receipt format {actual} is unsupported")]
    UnsupportedPromotionReceiptFormat { actual: u16 },
    #[error("artifact repository identity is invalid")]
    InvalidRepository,
    #[error("artifact revision must be a canonical immutable provider revision")]
    MutableOrInvalidRevision,
    #[error("manifest resolution time must be positive")]
    InvalidResolvedTime,
    #[error("receipt completion time must be positive")]
    InvalidCompletionTime,
    #[error("manifest must contain 1 to {MAX_MANIFEST_FILES} files, got {actual}")]
    InvalidFileCount { actual: usize },
    #[error("artifact path is not canonical and relative: {path}")]
    InvalidArtifactPath { path: String },
    #[error("manifest files must be strictly path-sorted; violation at {path}")]
    FilesNotStrictlySorted { path: String },
    #[error("source Git blob identity is invalid for {path}")]
    InvalidSourceBlobId { path: String },
    #[error("Xet-backed file is missing its published content SHA-256: {path}")]
    MissingPublishedContentDigest { path: String },
    #[error("artifact size arithmetic overflowed")]
    SizeOverflow,
    #[error("declared total {declared} does not equal computed total {computed}")]
    DeclaredTotalMismatch { declared: u64, computed: u64 },
    #[error("receipt references a different manifest")]
    ManifestDigestMismatch,
    #[error("promotion receipt references a different snapshot receipt")]
    SnapshotReceiptDigestMismatch,
    #[error("promotion source and destination must be distinct absolute paths")]
    InvalidPromotionPaths,
    #[error("promotion root device and inode identity must be nonzero")]
    InvalidPromotionIdentity,
    #[error("promotion receipt totals differ from the immutable manifest")]
    PromotionAggregateMismatch,
    #[error("promotion receipt is missing a sealing or no-replace guarantee")]
    PromotionGuaranteeMissing,
    #[error("receipt has {actual} files; manifest requires {expected}")]
    ReceiptFileCountMismatch { expected: usize, actual: usize },
    #[error("receipt path {actual} does not match manifest path {expected}")]
    ReceiptPathMismatch { expected: String, actual: String },
    #[error("receipt size for {path} is {actual}; expected {expected}")]
    ReceiptSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("receipt content digest does not match the published digest for {path}")]
    ReceiptDigestMismatch { path: String },
    #[error("receipt Git blob identity does not match the published identity for {path}")]
    ReceiptSourceIdentityMismatch { path: String },
    #[error("LFS/Xet content receipt must not claim a Git blob identity for {path}")]
    UnexpectedGitBlobIdentity { path: String },
    #[error("receipt total {declared} does not equal computed total {computed}")]
    ReceiptTotalMismatch { declared: u64, computed: u64 },
    #[error("the first storage planner requires one qualified filesystem")]
    CrossFilesystemPlanUnsupported,
    #[error("minimum remaining free space must be at least 1 GiB, got {actual}")]
    FreeReserveTooSmall { actual: u64 },
    #[error("qualified reusable bytes exceed artifact bytes")]
    ReusableBytesExceedArtifact,
    #[error("reuse requires a qualified hard-link or reflink promotion profile")]
    ReuseNotSupportedByPromotion,
}

#[cfg(test)]
mod tests {
    use super::{
        ARTIFACT_MANIFEST_FORMAT_VERSION, ARTIFACT_RECEIPT_FORMAT_VERSION, ArtifactFileReceipt,
        ArtifactManifest, ArtifactManifestEntry, ArtifactProvider, ArtifactRepositoryType,
        ArtifactSnapshotReceipt, ArtifactSource, CapacityDecision, FilesystemCapacity, IntakeError,
        PromotionMethod, StorageBudget, StorageTopology, plan_storage, probe_filesystem_capacity,
    };
    use crate::Sha256Digest;
    use proptest::prelude::*;
    use std::path::PathBuf;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn manifest(files: Vec<ArtifactManifestEntry>) -> ArtifactManifest {
        ArtifactManifest {
            format_version: ARTIFACT_MANIFEST_FORMAT_VERSION,
            source: ArtifactSource {
                provider: ArtifactProvider::HuggingFaceHub,
                repository_type: ArtifactRepositoryType::Model,
                repository: "owner/model".to_owned(),
                immutable_revision: "7".repeat(40),
            },
            resolved_at_ms: 1,
            declared_total_bytes: files.iter().map(|file| file.size_bytes).sum(),
            files,
        }
    }

    fn entry(path: &str, bytes: u64, content: &[u8]) -> ArtifactManifestEntry {
        ArtifactManifestEntry {
            path: path.to_owned(),
            size_bytes: bytes,
            source_blob_id: "a".repeat(40),
            expected_sha256: Some(Sha256Digest::hash(content)),
            xet_hash: Some(Sha256Digest::hash(path.as_bytes())),
        }
    }

    fn budget(reserve: u64) -> StorageBudget {
        StorageBudget {
            transfer_cache_bytes: 0,
            transfer_scratch_bytes: 64,
            verification_scratch_bytes: 32,
            runtime_work_bytes: 16,
            evidence_bytes: 8,
            minimum_remaining_bytes: reserve,
        }
    }

    fn capacity(available_bytes: u64) -> FilesystemCapacity {
        FilesystemCapacity {
            canonical_path: PathBuf::from("/fixture"),
            device_id: 1,
            available_bytes,
        }
    }

    #[test]
    fn immutable_manifest_and_complete_receipt_reconcile() {
        let mut config = entry("config.json", 3, b"cfg");
        config.expected_sha256 = None;
        config.xet_hash = None;
        let manifest = manifest(vec![config, entry("weights.bin", 4, b"data")]);
        manifest.validate().expect("valid manifest");
        let receipt = ArtifactSnapshotReceipt {
            format_version: ARTIFACT_RECEIPT_FORMAT_VERSION,
            manifest_sha256: manifest.digest().expect("manifest digest"),
            completed_at_ms: 2,
            observed_total_bytes: 7,
            files: vec![
                ArtifactFileReceipt {
                    path: "config.json".to_owned(),
                    observed_bytes: 3,
                    observed_sha256: Sha256Digest::hash(b"cfg"),
                    observed_git_blob_id: Some("a".repeat(40)),
                },
                ArtifactFileReceipt {
                    path: "weights.bin".to_owned(),
                    observed_bytes: 4,
                    observed_sha256: Sha256Digest::hash(b"data"),
                    observed_git_blob_id: None,
                },
            ],
        };
        receipt
            .validate_against(&manifest)
            .expect("receipt matches manifest");
    }

    #[test]
    fn mutable_paths_order_totals_and_digests_fail_closed() {
        let duplicate_field = br#"{
            "format_version": 1,
            "format_version": 1,
            "source": {
                "provider": "hugging_face_hub",
                "repository_type": "model",
                "repository": "owner/model",
                "immutable_revision": "7777777777777777777777777777777777777777"
            },
            "resolved_at_ms": 1,
            "declared_total_bytes": 0,
            "files": []
        }"#;
        assert!(matches!(
            ArtifactManifest::from_json(duplicate_field),
            Err(IntakeError::Json(_))
        ));

        let mut mutable = manifest(vec![entry("weights.bin", 4, b"data")]);
        mutable.source.immutable_revision = "main".to_owned();
        assert!(matches!(
            mutable.validate(),
            Err(IntakeError::MutableOrInvalidRevision)
        ));

        let traversal = manifest(vec![entry("../weights.bin", 4, b"data")]);
        assert!(matches!(
            traversal.validate(),
            Err(IntakeError::InvalidArtifactPath { .. })
        ));

        let unsorted = manifest(vec![entry("z", 1, b"z"), entry("a", 1, b"a")]);
        assert!(matches!(
            unsorted.validate(),
            Err(IntakeError::FilesNotStrictlySorted { .. })
        ));

        let mut wrong_total = manifest(vec![entry("weights.bin", 4, b"data")]);
        wrong_total.declared_total_bytes = 3;
        assert!(matches!(
            wrong_total.validate(),
            Err(IntakeError::DeclaredTotalMismatch { .. })
        ));

        let good = manifest(vec![entry("weights.bin", 4, b"data")]);
        let bad_receipt = ArtifactSnapshotReceipt {
            format_version: ARTIFACT_RECEIPT_FORMAT_VERSION,
            manifest_sha256: good.digest().expect("manifest digest"),
            completed_at_ms: 2,
            observed_total_bytes: 4,
            files: vec![ArtifactFileReceipt {
                path: "weights.bin".to_owned(),
                observed_bytes: 4,
                observed_sha256: Sha256Digest::hash(b"evil"),
                observed_git_blob_id: None,
            }],
        };
        assert!(matches!(
            bad_receipt.validate_against(&good),
            Err(IntakeError::ReceiptDigestMismatch { .. })
        ));

        let mut regular_file = entry("config.json", 3, b"cfg");
        regular_file.expected_sha256 = None;
        regular_file.xet_hash = None;
        let regular_manifest = manifest(vec![regular_file]);
        let missing_blob_receipt = ArtifactSnapshotReceipt {
            format_version: ARTIFACT_RECEIPT_FORMAT_VERSION,
            manifest_sha256: regular_manifest.digest().expect("manifest digest"),
            completed_at_ms: 2,
            observed_total_bytes: 3,
            files: vec![ArtifactFileReceipt {
                path: "config.json".to_owned(),
                observed_bytes: 3,
                observed_sha256: Sha256Digest::hash(b"cfg"),
                observed_git_blob_id: None,
            }],
        };
        assert!(matches!(
            missing_blob_receipt.validate_against(&regular_manifest),
            Err(IntakeError::ReceiptSourceIdentityMismatch { .. })
        ));
    }

    #[test]
    fn planner_distinguishes_rename_reuse_and_copy_peak() {
        let manifest = manifest(vec![entry("weights.bin", 1000, b"data")]);
        let rename = plan_storage(
            &manifest,
            StorageTopology {
                same_filesystem: true,
                promotion_method: PromotionMethod::AtomicRename,
                qualified_reusable_bytes: 0,
            },
            budget(GIB),
            &capacity(2 * GIB),
        )
        .expect("rename plan");
        assert_eq!(rename.new_artifact_bytes, 1000);
        assert_eq!(rename.promotion_extra_bytes, 0);
        assert_eq!(rename.decision, CapacityDecision::Approved);

        let copy = plan_storage(
            &manifest,
            StorageTopology {
                same_filesystem: true,
                promotion_method: PromotionMethod::Copy,
                qualified_reusable_bytes: 0,
            },
            budget(GIB),
            &capacity(GIB + 1500),
        )
        .expect("copy plan");
        assert_eq!(copy.promotion_extra_bytes, 1000);
        assert_eq!(copy.decision, CapacityDecision::Refused);

        let reuse = plan_storage(
            &manifest,
            StorageTopology {
                same_filesystem: true,
                promotion_method: PromotionMethod::HardLink,
                qualified_reusable_bytes: 750,
            },
            budget(GIB),
            &capacity(2 * GIB),
        )
        .expect("qualified reuse plan");
        assert_eq!(reuse.new_artifact_bytes, 250);
    }

    #[test]
    fn exact_deepseek_root_observation_is_refused() {
        let manifest = manifest(vec![ArtifactManifestEntry {
            path: "repository.snapshot".to_owned(),
            size_bytes: 166_898_661_074,
            source_blob_id: "a".repeat(40),
            expected_sha256: None,
            xet_hash: None,
        }]);
        let plan = plan_storage(
            &manifest,
            StorageTopology {
                same_filesystem: true,
                promotion_method: PromotionMethod::AtomicRename,
                qualified_reusable_bytes: 0,
            },
            StorageBudget {
                transfer_cache_bytes: 0,
                transfer_scratch_bytes: 4 * GIB,
                verification_scratch_bytes: GIB,
                runtime_work_bytes: 8 * GIB,
                evidence_bytes: GIB,
                minimum_remaining_bytes: 64 * GIB,
            },
            &capacity(208_369_389_568),
        )
        .expect("valid root capacity plan");
        assert_eq!(plan.decision, CapacityDecision::Refused);
        assert!(plan.required_available_bytes > plan.observed_available_bytes);
    }

    #[test]
    fn ten_thousand_file_manifest_stress_round_trips() {
        let files = (0..10_000)
            .map(|index| ArtifactManifestEntry {
                path: format!("weights/file-{index:05}.bin"),
                size_bytes: 7,
                source_blob_id: "b".repeat(40),
                expected_sha256: None,
                xet_hash: None,
            })
            .collect();
        let manifest = manifest(files);
        let json = serde_json::to_vec(&manifest).expect("serialize stress manifest");
        let parsed = ArtifactManifest::from_json(&json).expect("parse stress manifest");
        assert_eq!(parsed.files.len(), 10_000);
        assert_eq!(parsed.declared_total_bytes, 70_000);
        assert_eq!(
            parsed.digest().expect("parsed digest"),
            manifest.digest().expect("original digest")
        );
    }

    #[cfg(unix)]
    #[test]
    fn capacity_probe_requires_canonical_directory() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let canonical = directory.path().canonicalize().expect("canonical path");
        let observation = probe_filesystem_capacity(&canonical).expect("probe capacity");
        assert_eq!(observation.canonical_path, canonical);
        assert!(observation.available_bytes > 0);
        assert!(probe_filesystem_capacity(PathBuf::from("relative").as_path()).is_err());
    }

    proptest! {
        #[test]
        fn planner_matches_u128_oracle(
            artifact in 1_u64..1_000_000_000,
            cache in 0_u64..1_000_000,
            scratch in 0_u64..1_000_000,
            available in 0_u64..4_000_000_000,
            copy in any::<bool>(),
        ) {
            let manifest = manifest(vec![entry("weights.bin", artifact, b"data")]);
            let promotion_method = if copy {
                PromotionMethod::Copy
            } else {
                PromotionMethod::AtomicRename
            };
            let budget = StorageBudget {
                transfer_cache_bytes: cache,
                transfer_scratch_bytes: scratch,
                verification_scratch_bytes: 0,
                runtime_work_bytes: 0,
                evidence_bytes: 0,
                minimum_remaining_bytes: GIB,
            };
            let plan = plan_storage(
                &manifest,
                StorageTopology {
                    same_filesystem: true,
                    promotion_method,
                    qualified_reusable_bytes: 0,
                },
                budget,
                &capacity(available),
            ).expect("bounded values cannot overflow");
            let expected = u128::from(artifact)
                * if copy { 2 } else { 1 }
                + u128::from(cache)
                + u128::from(scratch)
                + u128::from(GIB);
            prop_assert_eq!(u128::from(plan.required_available_bytes), expected);
            prop_assert_eq!(
                plan.decision == CapacityDecision::Approved,
                u128::from(available) >= expected,
            );
        }
    }
}
