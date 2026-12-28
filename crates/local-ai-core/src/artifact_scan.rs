use crate::intake::ARTIFACT_RECEIPT_FORMAT_VERSION;
use crate::{
    ArtifactFileReceipt, ArtifactManifest, ArtifactSnapshotReceipt, IntakeError, Sha256Digest,
};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

const HASH_BUFFER_BYTES: usize = 1024 * 1024;
const MAX_SCAN_DIRECTORIES: usize = 100_000;

/// Hash and reconcile one exact immutable artifact tree.
///
/// The scan rejects extra or missing files/directories, links, special files,
/// multiply-linked regular files, size drift, identity changes, and content
/// mismatches. Git SHA-1 is calculated only for legacy Hub blob identity
/// interoperability; SHA-256 remains the content-security receipt.
///
/// # Errors
///
/// Returns [`ArtifactScanError`] when the manifest or root is invalid, the
/// tree differs, a file changes while hashing, or any observed identity does
/// not match the immutable manifest.
#[cfg(unix)]
pub fn scan_artifact_snapshot(
    root: &Path,
    manifest: &ArtifactManifest,
    completed_at_ms: i64,
) -> Result<ArtifactSnapshotReceipt, ArtifactScanError> {
    use std::os::unix::fs::MetadataExt as _;

    manifest.validate()?;
    if completed_at_ms <= 0 {
        return Err(ArtifactScanError::InvalidCompletionTime);
    }
    let expected_files = manifest
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect::<Vec<_>>();
    let expected_directories = expected_directories(&expected_files);
    validate_artifact_root(root)?;
    let observed_before = collect_tree(root, manifest.files.len())?;
    verify_tree(&observed_before, &expected_files, &expected_directories)?;

    let mut receipts = Vec::with_capacity(manifest.files.len());
    let mut observed_total_bytes = 0_u64;
    for expected in &manifest.files {
        let path = root.join(&expected.path);
        let before = fs::symlink_metadata(&path)?;
        if !before.is_file() || before.file_type().is_symlink() {
            return Err(ArtifactScanError::UnexpectedFileType {
                path: expected.path.clone(),
            });
        }
        if before.nlink() != 1 {
            return Err(ArtifactScanError::MultipleHardLinks {
                path: expected.path.clone(),
                links: before.nlink(),
            });
        }
        if before.len() != expected.size_bytes {
            return Err(ArtifactScanError::SizeMismatch {
                path: expected.path.clone(),
                expected: expected.size_bytes,
                actual: before.len(),
            });
        }

        let mut file = File::open(&path)?;
        let opened = file.metadata()?;
        if !same_file_state(&before, &opened) {
            return Err(ArtifactScanError::FileChanged {
                path: expected.path.clone(),
            });
        }
        let (observed_bytes, observed_sha256, observed_git_blob_id) = hash_file(
            &mut file,
            expected.size_bytes,
            expected.expected_sha256.is_none(),
        )?;
        let after_handle = file.metadata()?;
        let after_path = fs::symlink_metadata(&path)?;
        if !same_file_state(&before, &after_handle) || !same_file_state(&before, &after_path) {
            return Err(ArtifactScanError::FileChanged {
                path: expected.path.clone(),
            });
        }
        if expected
            .expected_sha256
            .is_some_and(|digest| digest != observed_sha256)
        {
            return Err(ArtifactScanError::ContentDigestMismatch {
                path: expected.path.clone(),
            });
        }
        if expected.expected_sha256.is_none()
            && observed_git_blob_id.as_deref() != Some(expected.source_blob_id.as_str())
        {
            return Err(ArtifactScanError::GitBlobMismatch {
                path: expected.path.clone(),
            });
        }
        observed_total_bytes = observed_total_bytes
            .checked_add(observed_bytes)
            .ok_or(ArtifactScanError::SizeOverflow)?;
        receipts.push(ArtifactFileReceipt {
            path: expected.path.clone(),
            observed_bytes,
            observed_sha256,
            observed_git_blob_id,
        });
    }

    let observed_after = collect_tree(root, manifest.files.len())?;
    if observed_before != observed_after {
        return Err(ArtifactScanError::TreeChanged);
    }
    let receipt = ArtifactSnapshotReceipt {
        format_version: ARTIFACT_RECEIPT_FORMAT_VERSION,
        manifest_sha256: manifest.digest()?,
        completed_at_ms,
        observed_total_bytes,
        files: receipts,
    };
    receipt.validate_against(manifest)?;
    Ok(receipt)
}

#[cfg(unix)]
pub(crate) fn verify_artifact_tree_shape(
    root: &Path,
    manifest: &ArtifactManifest,
) -> Result<(), ArtifactScanError> {
    manifest.validate()?;
    validate_artifact_root(root)?;
    let expected_files = manifest
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect::<Vec<_>>();
    let expected_directories = expected_directories(&expected_files);
    let observed = collect_tree(root, manifest.files.len())?;
    verify_tree(&observed, &expected_files, &expected_directories)
}

#[cfg(unix)]
fn validate_artifact_root(root: &Path) -> Result<(), ArtifactScanError> {
    let canonical = fs::canonicalize(root)?;
    let root_metadata = fs::symlink_metadata(root)?;
    if canonical != root || !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Err(ArtifactScanError::InvalidRoot {
            resolved: canonical,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn scan_artifact_snapshot(
    _root: &Path,
    _manifest: &ArtifactManifest,
    _completed_at_ms: i64,
) -> Result<ArtifactSnapshotReceipt, ArtifactScanError> {
    Err(ArtifactScanError::UnsupportedPlatform)
}

#[derive(Debug, Eq, PartialEq)]
struct ObservedTree {
    files: Vec<String>,
    directories: BTreeSet<String>,
}

fn collect_tree(root: &Path, maximum_files: usize) -> Result<ObservedTree, ArtifactScanError> {
    let mut files = Vec::with_capacity(maximum_files);
    let mut directories = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let mut entries = fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                return Err(ArtifactScanError::SymbolicLink {
                    path: relative_text(root, &path)?,
                });
            }
            if metadata.is_dir() {
                let relative = relative_text(root, &path)?;
                if directories.len() >= MAX_SCAN_DIRECTORIES {
                    return Err(ArtifactScanError::TooManyDirectories);
                }
                if !directories.insert(relative) {
                    return Err(ArtifactScanError::TreeChanged);
                }
                pending.push(path);
            } else if metadata.is_file() {
                if files.len() >= maximum_files {
                    return Err(ArtifactScanError::TooManyFiles);
                }
                files.push(relative_text(root, &path)?);
            } else {
                return Err(ArtifactScanError::UnexpectedFileType {
                    path: relative_text(root, &path)?,
                });
            }
        }
    }
    files.sort();
    Ok(ObservedTree { files, directories })
}

fn expected_directories(files: &[String]) -> BTreeSet<String> {
    let mut directories = BTreeSet::new();
    for file in files {
        let mut parent = Path::new(file).parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            directories.insert(path.to_string_lossy().into_owned());
            parent = path.parent();
        }
    }
    directories
}

fn verify_tree(
    observed: &ObservedTree,
    expected_files: &[String],
    expected_directories: &BTreeSet<String>,
) -> Result<(), ArtifactScanError> {
    if observed.files != expected_files || &observed.directories != expected_directories {
        return Err(ArtifactScanError::TreeMismatch {
            expected_files: expected_files.len(),
            observed_files: observed.files.len(),
            expected_directories: expected_directories.len(),
            observed_directories: observed.directories.len(),
        });
    }
    Ok(())
}

fn relative_text(root: &Path, path: &Path) -> Result<String, ArtifactScanError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| ArtifactScanError::PathEscapedRoot)?;
    relative
        .to_str()
        .map(ToOwned::to_owned)
        .ok_or(ArtifactScanError::NonUtf8Path)
}

fn hash_file(
    file: &mut File,
    expected_bytes: u64,
    calculate_git_blob: bool,
) -> Result<(u64, Sha256Digest, Option<String>), ArtifactScanError> {
    let mut sha256 = Sha256::new();
    let mut git_blob = calculate_git_blob.then(Sha1::new);
    if let Some(hasher) = &mut git_blob {
        hasher.update(format!("blob {expected_bytes}\0").as_bytes());
    }
    let mut observed_bytes = 0_u64;
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        observed_bytes = observed_bytes
            .checked_add(u64::try_from(count).map_err(|_| ArtifactScanError::SizeOverflow)?)
            .ok_or(ArtifactScanError::SizeOverflow)?;
        if observed_bytes > expected_bytes {
            return Err(ArtifactScanError::UnexpectedByteCount {
                expected: expected_bytes,
                actual: observed_bytes,
            });
        }
        sha256.update(&buffer[..count]);
        if let Some(hasher) = &mut git_blob {
            hasher.update(&buffer[..count]);
        }
    }
    if observed_bytes != expected_bytes {
        return Err(ArtifactScanError::UnexpectedByteCount {
            expected: expected_bytes,
            actual: observed_bytes,
        });
    }
    let sha256 = Sha256Digest::from_bytes(sha256.finalize().into());
    let git_blob = git_blob.map(|hasher| lower_hex(&hasher.finalize()));
    Ok((observed_bytes, sha256, git_blob))
}

#[cfg(unix)]
fn same_file_state(first: &Metadata, second: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    first.dev() == second.dev()
        && first.ino() == second.ino()
        && first.len() == second.len()
        && first.nlink() == second.nlink()
        && first.mtime() == second.mtime()
        && first.mtime_nsec() == second.mtime_nsec()
        && first.ctime() == second.ctime()
        && first.ctime_nsec() == second.ctime_nsec()
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[derive(Debug, Error)]
pub enum ArtifactScanError {
    #[error(transparent)]
    Intake(#[from] IntakeError),
    #[error("artifact completion time must be positive")]
    InvalidCompletionTime,
    #[error("artifact root is not one canonical non-symlink directory; resolved to {resolved:?}")]
    InvalidRoot { resolved: PathBuf },
    #[error("artifact scanning is not implemented for this platform")]
    UnsupportedPlatform,
    #[error("artifact scan I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("artifact tree contains too many files")]
    TooManyFiles,
    #[error("artifact tree contains too many directories")]
    TooManyDirectories,
    #[error("artifact path escaped the admitted root")]
    PathEscapedRoot,
    #[error("artifact tree contains a non-UTF-8 path")]
    NonUtf8Path,
    #[error("artifact tree contains a symbolic link at {path}")]
    SymbolicLink { path: String },
    #[error("artifact tree contains an unexpected file type at {path}")]
    UnexpectedFileType { path: String },
    #[error(
        "artifact tree differs: expected {expected_files} files/{expected_directories} directories, observed {observed_files} files/{observed_directories} directories"
    )]
    TreeMismatch {
        expected_files: usize,
        observed_files: usize,
        expected_directories: usize,
        observed_directories: usize,
    },
    #[error("artifact tree changed while it was being scanned")]
    TreeChanged,
    #[error("artifact file {path} has {links} hard links; exactly one is required")]
    MultipleHardLinks { path: String, links: u64 },
    #[error("artifact file {path} has {actual} bytes; expected {expected}")]
    SizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("artifact file changed while hashing: {path}")]
    FileChanged { path: String },
    #[error("artifact stream contains {actual} bytes; expected {expected}")]
    UnexpectedByteCount { expected: u64, actual: u64 },
    #[error("artifact file SHA-256 differs from publisher metadata: {path}")]
    ContentDigestMismatch { path: String },
    #[error("artifact file Git blob identity differs from publisher metadata: {path}")]
    GitBlobMismatch { path: String },
    #[error("artifact size arithmetic overflowed")]
    SizeOverflow,
}

#[cfg(all(test, unix))]
mod tests {
    use super::{ArtifactScanError, scan_artifact_snapshot};
    use crate::intake::ARTIFACT_MANIFEST_FORMAT_VERSION;
    use crate::{
        ArtifactManifest, ArtifactManifestEntry, ArtifactProvider, ArtifactRepositoryType,
        ArtifactSource, Sha256Digest,
    };
    use std::fs;
    use std::os::unix::fs::symlink;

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
        let directory = tempfile::tempdir().expect("temporary artifact tree");
        fs::create_dir(directory.path().join("weights")).expect("weight directory");
        fs::write(directory.path().join("config.json"), b"cfg").expect("config fixture");
        fs::write(directory.path().join("weights/model.bin"), b"data").expect("weight fixture");
        directory
    }

    #[test]
    fn exact_tree_produces_a_reconciled_receipt() {
        let directory = fixture();
        let root = directory.path().canonicalize().expect("canonical fixture");
        let receipt = scan_artifact_snapshot(&root, &manifest(), 2).expect("exact receipt");
        assert_eq!(receipt.observed_total_bytes, 7);
        assert_eq!(receipt.files.len(), 2);
        assert_eq!(
            receipt.files[0].observed_git_blob_id.as_deref(),
            Some("31bb52e517f2ea3cac946408724fd8f5795b22da")
        );
    }

    #[test]
    fn extra_content_and_digest_drift_fail_closed() {
        let directory = fixture();
        let root = directory.path().canonicalize().expect("canonical fixture");
        fs::write(root.join("extra"), b"extra").expect("extra fixture");
        assert!(matches!(
            scan_artifact_snapshot(&root, &manifest(), 2),
            Err(ArtifactScanError::TooManyFiles | ArtifactScanError::TreeMismatch { .. })
        ));

        fs::remove_file(root.join("extra")).expect("remove extra fixture");
        fs::write(root.join("weights/model.bin"), b"evil").expect("drift fixture");
        assert!(matches!(
            scan_artifact_snapshot(&root, &manifest(), 2),
            Err(ArtifactScanError::ContentDigestMismatch { .. })
        ));
    }

    #[test]
    fn symbolic_links_are_never_followed() {
        let directory = fixture();
        let root = directory.path().canonicalize().expect("canonical fixture");
        fs::remove_file(root.join("config.json")).expect("remove config fixture");
        symlink("/etc/passwd", root.join("config.json")).expect("create link fixture");
        assert!(matches!(
            scan_artifact_snapshot(&root, &manifest(), 2),
            Err(ArtifactScanError::SymbolicLink { .. })
        ));
    }
}
