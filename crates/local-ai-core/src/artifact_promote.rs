#[cfg(target_os = "linux")]
use crate::artifact_scan::verify_artifact_tree_shape;
#[cfg(target_os = "linux")]
use crate::intake::ARTIFACT_PROMOTION_RECEIPT_FORMAT_VERSION;
#[cfg(target_os = "linux")]
use crate::scan_artifact_snapshot;
use crate::{
    ArtifactManifest, ArtifactPromotionReceipt, ArtifactScanError, ArtifactSnapshotReceipt,
    IntakeError,
};
#[cfg(target_os = "linux")]
use std::fs::{self, File, Metadata, Permissions};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(target_os = "linux")]
const SEALED_FILE_MODE: u32 = 0o400;
#[cfg(target_os = "linux")]
const SEALED_DIRECTORY_MODE: u32 = 0o500;

/// Seal, verify, durably flush, and atomically promote an exact artifact tree.
///
/// The Linux implementation uses `renameat2(RENAME_NOREPLACE)`, so an existing
/// destination is never replaced. The source and destination must reside on
/// the same filesystem. Promotion clears every write bit before the one full
/// content scan and retains both the snapshot and promotion receipts.
///
/// # Errors
///
/// Returns [`ArtifactPromotionError`] when paths are aliased, the destination
/// exists, the filesystems differ, the tree is not exact, sealing or syncing
/// fails, content differs, or the no-replace rename cannot be completed.
#[cfg(target_os = "linux")]
pub fn promote_artifact_snapshot(
    source: &Path,
    destination: &Path,
    manifest: &ArtifactManifest,
    promoted_at_ms: i64,
) -> Result<(ArtifactSnapshotReceipt, ArtifactPromotionReceipt), ArtifactPromotionError> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::MetadataExt as _;

    if promoted_at_ms <= 0 {
        return Err(ArtifactPromotionError::InvalidPromotionTime);
    }
    manifest.validate()?;
    let source_metadata = validate_source(source)?;
    let destination_parent = validate_destination(destination)?;
    let destination_parent_metadata = fs::symlink_metadata(&destination_parent)?;
    if source_metadata.dev() != destination_parent_metadata.dev() {
        return Err(ArtifactPromotionError::CrossFilesystem {
            source_device: source_metadata.dev(),
            destination_device: destination_parent_metadata.dev(),
        });
    }
    verify_artifact_tree_shape(source, manifest)?;

    seal_descendants(source, manifest)?;
    verify_sealed_descendants(source, manifest)?;
    sync_tree(source, manifest)?;

    let source_parent = source
        .parent()
        .ok_or(ArtifactPromotionError::InvalidSourcePath)?;
    let source_parent_handle = File::open(source_parent)?;
    let destination_parent_handle = File::open(&destination_parent)?;
    let sealed_root = fs::symlink_metadata(source)?;
    let root_device_id = sealed_root.dev();
    let root_inode = sealed_root.ino();

    renameat_with(CWD, source, CWD, destination, RenameFlags::NOREPLACE)
        .map_err(|error| ArtifactPromotionError::AtomicRename(std::io::Error::from(error)))?;

    let promoted_root = fs::symlink_metadata(destination)?;
    if promoted_root.dev() != root_device_id || promoted_root.ino() != root_inode {
        return Err(ArtifactPromotionError::RootIdentityChanged);
    }
    let canonical_destination = fs::canonicalize(destination)?;
    if canonical_destination != destination {
        return Err(ArtifactPromotionError::DestinationChanged {
            resolved: canonical_destination,
        });
    }
    let (snapshot, promotion) = finalize_moved_artifact_snapshot(
        source,
        destination,
        manifest,
        promoted_at_ms,
        root_device_id,
        root_inode,
    )?;
    source_parent_handle.sync_all()?;
    destination_parent_handle.sync_all()?;
    Ok((snapshot, promotion))
}

/// Seal and attest a tree whose no-replace rename completed before its durable
/// promotion bundle was published.
///
/// The prepared journal must supply the original source path and the exact
/// device/inode identity captured before the rename. The full content hash is
/// performed only after the destination root has been sealed.
#[cfg(target_os = "linux")]
pub fn finalize_moved_artifact_snapshot(
    source: &Path,
    destination: &Path,
    manifest: &ArtifactManifest,
    promoted_at_ms: i64,
    expected_device_id: u64,
    expected_inode: u64,
) -> Result<(ArtifactSnapshotReceipt, ArtifactPromotionReceipt), ArtifactPromotionError> {
    use std::os::unix::fs::MetadataExt as _;

    if promoted_at_ms <= 0 {
        return Err(ArtifactPromotionError::InvalidPromotionTime);
    }
    manifest.validate()?;
    if !source.is_absolute() || source.file_name().is_none() {
        return Err(ArtifactPromotionError::InvalidSourcePath);
    }
    let destination_metadata = validate_source(destination)?;
    if destination_metadata.dev() != expected_device_id
        || destination_metadata.ino() != expected_inode
    {
        return Err(ArtifactPromotionError::ReceiptRootIdentityMismatch);
    }
    verify_artifact_tree_shape(destination, manifest)?;
    seal_tree(destination, manifest)?;
    verify_sealed_tree(destination, manifest)?;
    sync_tree(destination, manifest)?;
    let snapshot = scan_artifact_snapshot(destination, manifest, promoted_at_ms)?;
    verify_sealed_tree(destination, manifest)?;

    let promotion = ArtifactPromotionReceipt {
        format_version: ARTIFACT_PROMOTION_RECEIPT_FORMAT_VERSION,
        manifest_sha256: manifest.digest()?,
        snapshot_receipt_sha256: snapshot.digest_against(manifest)?,
        promoted_at_ms,
        source: source.to_path_buf(),
        destination: destination.to_path_buf(),
        root_device_id: expected_device_id,
        root_inode: expected_inode,
        file_count: manifest.files.len(),
        total_bytes: manifest.declared_total_bytes,
        owner_write_bits_cleared: true,
        no_replace_atomic_rename: true,
    };
    promotion.validate_against(manifest, &snapshot)?;
    Ok((snapshot, promotion))
}

/// Re-attest a promoted tree without rehashing every immutable model byte.
///
/// This checks the linked receipts, exact path tree, root device/inode,
/// regular-file sizes/link counts, and sealed modes. Content integrity remains
/// grounded in the promotion-time full hash; callers must mount the admitted
/// tree read-only before executing a runtime.
///
/// # Errors
///
/// Returns [`ArtifactPromotionError`] when the receipts or current filesystem
/// state no longer describe the promoted artifact.
#[cfg(target_os = "linux")]
pub fn attest_promoted_artifact(
    root: &Path,
    manifest: &ArtifactManifest,
    snapshot: &ArtifactSnapshotReceipt,
    promotion: &ArtifactPromotionReceipt,
) -> Result<(), ArtifactPromotionError> {
    use std::os::unix::fs::MetadataExt as _;

    promotion.validate_against(manifest, snapshot)?;
    if root != promotion.destination {
        return Err(ArtifactPromotionError::ReceiptDestinationMismatch);
    }
    let metadata = validate_source(root)?;
    if metadata.dev() != promotion.root_device_id || metadata.ino() != promotion.root_inode {
        return Err(ArtifactPromotionError::ReceiptRootIdentityMismatch);
    }
    verify_artifact_tree_shape(root, manifest)?;
    verify_sealed_tree(root, manifest)
}

#[cfg(not(target_os = "linux"))]
pub fn finalize_moved_artifact_snapshot(
    _source: &Path,
    _destination: &Path,
    _manifest: &ArtifactManifest,
    _promoted_at_ms: i64,
    _expected_device_id: u64,
    _expected_inode: u64,
) -> Result<(ArtifactSnapshotReceipt, ArtifactPromotionReceipt), ArtifactPromotionError> {
    Err(ArtifactPromotionError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
pub fn promote_artifact_snapshot(
    _source: &Path,
    _destination: &Path,
    _manifest: &ArtifactManifest,
    _promoted_at_ms: i64,
) -> Result<(ArtifactSnapshotReceipt, ArtifactPromotionReceipt), ArtifactPromotionError> {
    Err(ArtifactPromotionError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
pub fn attest_promoted_artifact(
    _root: &Path,
    _manifest: &ArtifactManifest,
    _snapshot: &ArtifactSnapshotReceipt,
    _promotion: &ArtifactPromotionReceipt,
) -> Result<(), ArtifactPromotionError> {
    Err(ArtifactPromotionError::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
fn validate_source(source: &Path) -> Result<Metadata, ArtifactPromotionError> {
    if !source.is_absolute() {
        return Err(ArtifactPromotionError::InvalidSourcePath);
    }
    let canonical = fs::canonicalize(source)?;
    let metadata = fs::symlink_metadata(source)?;
    if canonical != source || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ArtifactPromotionError::InvalidSource {
            resolved: canonical,
        });
    }
    Ok(metadata)
}

#[cfg(target_os = "linux")]
fn validate_destination(destination: &Path) -> Result<PathBuf, ArtifactPromotionError> {
    if !destination.is_absolute() || destination.file_name().is_none() {
        return Err(ArtifactPromotionError::InvalidDestinationPath);
    }
    let parent = destination
        .parent()
        .ok_or(ArtifactPromotionError::InvalidDestinationPath)?;
    let file_name = destination
        .file_name()
        .ok_or(ArtifactPromotionError::InvalidDestinationPath)?;
    let canonical_parent = fs::canonicalize(parent)?;
    if canonical_parent != parent || parent.join(file_name) != destination {
        return Err(ArtifactPromotionError::InvalidDestinationParent {
            resolved: canonical_parent,
        });
    }
    match fs::symlink_metadata(destination) {
        Ok(_) => return Err(ArtifactPromotionError::DestinationExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(parent.to_path_buf())
}

#[cfg(target_os = "linux")]
fn seal_tree(root: &Path, manifest: &ArtifactManifest) -> Result<(), ArtifactPromotionError> {
    use std::os::unix::fs::PermissionsExt as _;

    seal_descendants(root, manifest)?;
    fs::set_permissions(root, Permissions::from_mode(SEALED_DIRECTORY_MODE))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn seal_descendants(
    root: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), ArtifactPromotionError> {
    use std::os::unix::fs::PermissionsExt as _;

    for entry in &manifest.files {
        let path = root.join(&entry.path);
        require_regular_file(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(SEALED_FILE_MODE))?;
    }
    let mut directories = manifest_directories(manifest);
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for relative in directories {
        let path = root.join(relative);
        require_directory(&path)?;
        fs::set_permissions(path, Permissions::from_mode(SEALED_DIRECTORY_MODE))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_sealed_tree(
    root: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), ArtifactPromotionError> {
    let root_metadata = require_directory(root)?;
    require_mode(root, &root_metadata, SEALED_DIRECTORY_MODE)?;
    verify_sealed_descendants(root, manifest)
}

#[cfg(target_os = "linux")]
fn verify_sealed_descendants(
    root: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), ArtifactPromotionError> {
    use std::os::unix::fs::MetadataExt as _;

    for entry in &manifest.files {
        let path = root.join(&entry.path);
        let metadata = require_regular_file(&path)?;
        require_mode(&path, &metadata, SEALED_FILE_MODE)?;
        if metadata.len() != entry.size_bytes || metadata.nlink() != 1 {
            return Err(ArtifactPromotionError::SealedFileStateMismatch {
                path,
                expected_bytes: entry.size_bytes,
                actual_bytes: metadata.len(),
                links: metadata.nlink(),
            });
        }
    }
    for relative in manifest_directories(manifest) {
        let path = root.join(relative);
        let metadata = require_directory(&path)?;
        require_mode(&path, &metadata, SEALED_DIRECTORY_MODE)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_mode(
    path: &Path,
    metadata: &Metadata,
    expected: u32,
) -> Result<(), ArtifactPromotionError> {
    use std::os::unix::fs::PermissionsExt as _;

    let actual = metadata.permissions().mode() & 0o7777;
    if actual != expected {
        return Err(ArtifactPromotionError::ModeMismatch {
            path: path.to_path_buf(),
            expected,
            actual,
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sync_tree(root: &Path, manifest: &ArtifactManifest) -> Result<(), ArtifactPromotionError> {
    for entry in &manifest.files {
        File::open(root.join(&entry.path))?.sync_all()?;
    }
    let mut directories = manifest_directories(manifest);
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for relative in directories {
        File::open(root.join(relative))?.sync_all()?;
    }
    File::open(root)?.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn manifest_directories(manifest: &ArtifactManifest) -> Vec<PathBuf> {
    let mut directories = std::collections::BTreeSet::new();
    for entry in &manifest.files {
        let mut parent = Path::new(&entry.path).parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            directories.insert(path.to_path_buf());
            parent = path.parent();
        }
    }
    directories.into_iter().collect()
}

#[cfg(target_os = "linux")]
fn require_regular_file(path: &Path) -> Result<Metadata, ArtifactPromotionError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(ArtifactPromotionError::UnexpectedFileType {
            path: path.to_path_buf(),
        });
    }
    Ok(metadata)
}

#[cfg(target_os = "linux")]
fn require_directory(path: &Path) -> Result<Metadata, ArtifactPromotionError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ArtifactPromotionError::UnexpectedFileType {
            path: path.to_path_buf(),
        });
    }
    Ok(metadata)
}

#[derive(Debug, Error)]
pub enum ArtifactPromotionError {
    #[error(transparent)]
    Intake(#[from] IntakeError),
    #[error(transparent)]
    Scan(#[from] ArtifactScanError),
    #[error("artifact promotion is implemented only on Linux")]
    UnsupportedPlatform,
    #[error("artifact promotion time must be positive")]
    InvalidPromotionTime,
    #[error("artifact promotion source must be one canonical absolute directory")]
    InvalidSourcePath,
    #[error("artifact promotion source is not canonical; it resolves to {resolved:?}")]
    InvalidSource { resolved: PathBuf },
    #[error("artifact promotion destination must be one absent absolute path")]
    InvalidDestinationPath,
    #[error("artifact promotion destination parent is not canonical; it resolves to {resolved:?}")]
    InvalidDestinationParent { resolved: PathBuf },
    #[error("artifact promotion destination already exists")]
    DestinationExists,
    #[error(
        "artifact promotion requires one filesystem; source device {source_device}, destination device {destination_device}"
    )]
    CrossFilesystem {
        source_device: u64,
        destination_device: u64,
    },
    #[error("artifact tree contains an unexpected file type at {path:?}")]
    UnexpectedFileType { path: PathBuf },
    #[error("artifact mode at {path:?} is {actual:o}; expected {expected:o}")]
    ModeMismatch {
        path: PathBuf,
        expected: u32,
        actual: u32,
    },
    #[error("atomic no-replace artifact rename failed: {0}")]
    AtomicRename(std::io::Error),
    #[error("artifact root identity changed across its atomic rename")]
    RootIdentityChanged,
    #[error("artifact attestation path differs from the promotion receipt destination")]
    ReceiptDestinationMismatch,
    #[error("artifact root device/inode differs from the promotion receipt")]
    ReceiptRootIdentityMismatch,
    #[error(
        "sealed artifact file {path:?} has {actual_bytes} bytes/{links} links; expected {expected_bytes} bytes/1 link"
    )]
    SealedFileStateMismatch {
        path: PathBuf,
        expected_bytes: u64,
        actual_bytes: u64,
        links: u64,
    },
    #[error("artifact destination changed during promotion; it resolves to {resolved:?}")]
    DestinationChanged { resolved: PathBuf },
    #[error("artifact promotion I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{ArtifactPromotionError, attest_promoted_artifact, promote_artifact_snapshot};
    use crate::intake::ARTIFACT_MANIFEST_FORMAT_VERSION;
    use crate::{
        ArtifactManifest, ArtifactManifestEntry, ArtifactProvider, ArtifactRepositoryType,
        ArtifactSource, Sha256Digest,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    fn manifest() -> ArtifactManifest {
        ArtifactManifest {
            format_version: ARTIFACT_MANIFEST_FORMAT_VERSION,
            source: ArtifactSource {
                provider: ArtifactProvider::HuggingFaceHub,
                repository_type: ArtifactRepositoryType::Model,
                repository: "owner/model".to_owned(),
                immutable_revision: "7".repeat(40),
            },
            resolved_at_ms: 1,
            declared_total_bytes: 7,
            files: vec![
                ArtifactManifestEntry {
                    path: "config.json".to_owned(),
                    size_bytes: 3,
                    source_blob_id: "31bb52e517f2ea3cac946408724fd8f5795b22da".to_owned(),
                    expected_sha256: None,
                    xet_hash: None,
                },
                ArtifactManifestEntry {
                    path: "weights/model.bin".to_owned(),
                    size_bytes: 4,
                    source_blob_id: "a".repeat(40),
                    expected_sha256: Some(Sha256Digest::hash(b"data")),
                    xet_hash: Some(Sha256Digest::hash(b"xet")),
                },
            ],
        }
    }

    fn fixture() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("temporary promotion parent");
        let source = directory.path().join("staging");
        fs::create_dir(&source).expect("staging directory");
        fs::create_dir(source.join("weights")).expect("weight directory");
        fs::write(source.join("config.json"), b"cfg").expect("config fixture");
        fs::write(source.join("weights/model.bin"), b"data").expect("weight fixture");
        directory
    }

    #[test]
    fn exact_tree_is_sealed_and_promoted_without_replacement() {
        let directory = fixture();
        let source = directory
            .path()
            .join("staging")
            .canonicalize()
            .expect("canonical staging");
        let destination_parent = directory.path().join("artifacts");
        fs::create_dir(&destination_parent).expect("artifact parent");
        let destination = destination_parent.join("artifact");
        let (snapshot, promotion) =
            promote_artifact_snapshot(&source, &destination, &manifest(), 2)
                .expect("promote fixture");

        assert!(!source.exists());
        assert!(destination.is_dir());
        assert_eq!(snapshot.observed_total_bytes, 7);
        promotion
            .validate_against(&manifest(), &snapshot)
            .expect("valid promotion receipt");
        attest_promoted_artifact(&destination, &manifest(), &snapshot, &promotion)
            .expect("promoted tree re-attests");
        assert_eq!(
            fs::metadata(destination.join("config.json"))
                .expect("promoted config")
                .permissions()
                .mode()
                & 0o7777,
            0o400
        );
        assert_eq!(
            fs::metadata(destination.join("weights"))
                .expect("promoted directory")
                .permissions()
                .mode()
                & 0o7777,
            0o500
        );
    }

    #[test]
    fn existing_destination_is_never_replaced() {
        let directory = fixture();
        let source = directory
            .path()
            .join("staging")
            .canonicalize()
            .expect("canonical staging");
        let destination = directory.path().join("artifact");
        fs::create_dir(&destination).expect("existing destination");
        fs::write(destination.join("owner-data"), b"preserve").expect("owner fixture");

        assert!(matches!(
            promote_artifact_snapshot(&source, &destination, &manifest(), 2),
            Err(ArtifactPromotionError::DestinationExists)
        ));
        assert_eq!(
            fs::read(destination.join("owner-data")).expect("preserved destination"),
            b"preserve"
        );
        assert!(source.exists());
    }

    #[test]
    fn extra_content_is_rejected_before_sealing_or_rename() {
        let directory = fixture();
        let source = directory
            .path()
            .join("staging")
            .canonicalize()
            .expect("canonical staging");
        let destination = directory.path().join("artifact");
        fs::write(source.join("transport.cache"), b"extra").expect("extra fixture");

        assert!(matches!(
            promote_artifact_snapshot(&source, &destination, &manifest(), 2),
            Err(ArtifactPromotionError::Scan(_))
        ));
        assert!(source.exists());
        assert!(!destination.exists());
        assert_ne!(
            fs::metadata(source.join("config.json"))
                .expect("source config")
                .permissions()
                .mode()
                & 0o7777,
            0o400
        );
    }
}
