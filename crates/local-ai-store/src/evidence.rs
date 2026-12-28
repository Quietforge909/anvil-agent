use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;

pub const EVIDENCE_STORE_RUNTIME_RECEIPT_VERSION: u16 = 1;
#[cfg(test)]
mod repeated_byte_publication_tests {
    use super::*;
    #[test]
    fn verified_existing_bytes_need_no_staging_write_but_corruption_still_fails(){
        let temp=tempfile::tempdir().unwrap();let store=EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let first=store.put_bytes(b"immutable source receipt").unwrap();
        std::fs::remove_dir(&store.staging).unwrap();
        let reused=store.put_bytes(b"immutable source receipt").unwrap();assert!(reused.already_present);assert_eq!(first.sha256,reused.sha256);
        assert!(store.put_bytes(b"new source receipt").is_err(),"New objects still require durable staging");
        std::fs::write(first.path,b"corrupt").unwrap();assert!(store.put_bytes(b"immutable source receipt").is_err());
    }
}
const EVIDENCE_STORE_CONTRACT_REVISION: &str =
    "sha256-streaming-atomic-noclobber-fsync-verified-read-v1";

/// Exact limits, durable paths, and storage semantics held by one live
/// content-addressed evidence store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct EvidenceStoreRuntimeReceipt {
    pub version: u16,
    pub root: PathBuf,
    pub objects_root: PathBuf,
    pub staging_root: PathBuf,
    pub max_object_bytes: u64,
    pub contract_revision: String,
    pub contract_sha256: Sha256Digest,
    pub content_address_sha256: bool,
    pub atomic_noclobber_publish: bool,
    pub file_sync_before_publish: bool,
    pub parent_directory_sync_after_publish: bool,
    pub symlink_directories_rejected: bool,
    pub verified_reads_rehash: bool,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl EvidenceStoreRuntimeReceipt {
    /// Recompute every derived field without opening or mutating a store.
    pub fn verify(&self) -> Result<(), EvidenceStoreRuntimeReceiptError> {
        if self.version != EVIDENCE_STORE_RUNTIME_RECEIPT_VERSION
            || self.max_object_bytes == 0
            || !self.root.is_absolute()
            || self.objects_root != self.root.join("sha256")
            || self.staging_root != self.root.join("staging")
            || self.contract_revision != EVIDENCE_STORE_CONTRACT_REVISION
            || self.contract_sha256
                != Sha256Digest::hash(EVIDENCE_STORE_CONTRACT_REVISION.as_bytes())
            || !self.content_address_sha256
            || !self.atomic_noclobber_publish
            || !self.file_sync_before_publish
            || !self.parent_directory_sync_after_publish
            || !self.symlink_directories_rejected
            || !self.verified_reads_rehash
        {
            return Err(EvidenceStoreRuntimeReceiptError::Invalid(
                "evidence store profile",
            ));
        }
        if self.configuration_sha256 != evidence_configuration_digest(self)?
            || self.isolation_profile_sha256 != evidence_isolation_digest(self)?
        {
            return Err(EvidenceStoreRuntimeReceiptError::Invalid(
                "evidence store aggregate",
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(EvidenceStoreRuntimeReceiptError::Invalid(
                "evidence store integrity",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceReceipt {
    pub sha256: Sha256Digest,
    pub bytes: u64,
    pub path: PathBuf,
    pub already_present: bool,
}

#[derive(Clone, Debug)]
pub struct EvidenceStore {
    root: PathBuf,
    objects: PathBuf,
    staging: PathBuf,
    max_object_bytes: u64,
}

impl EvidenceStore {
    /// Select an already initialized store without creating directories or
    /// changing stored state. Read-only UI projections use this opener.
    pub fn open_existing(root: impl AsRef<Path>, max_object_bytes: u64) -> Result<Self, EvidenceError> {
        if max_object_bytes == 0 { return Err(EvidenceError::InvalidLimit); }
        let root = root.as_ref();
        if !root.is_absolute() || !local_ai_host::is_canonical_path(root)? {
            return Err(EvidenceError::UnsafeDirectory(root.to_path_buf()));
        }
        for path in [root.to_path_buf(), root.join("sha256")] {
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() || !local_ai_host::is_canonical_path(&path)? {
                return Err(EvidenceError::UnsafeDirectory(path));
            }
        }
        // Selected archive copies can omit empty write-only staging. Reading
        // existing immutable objects never requires creating that directory.
        // Existing unsafe staging remains an error; writer initialization owns
        // its recreation before publishing any new evidence.
        let staging=root.join("staging");
        match fs::symlink_metadata(&staging) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() || !local_ai_host::is_canonical_path(&staging)? => return Err(EvidenceError::UnsafeDirectory(staging)),
            Ok(_) => {},
            Err(error) if error.kind()==std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(EvidenceError::Io(error)),
        }
        let root = root.canonicalize()?;
        Ok(Self { objects:root.join("sha256"), staging:root.join("staging"), root, max_object_bytes })
    }

    /// Open or create a content-addressed evidence store with no size cap.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] when the root is unsafe or cannot be created
    /// and canonicalized.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        Self::open_with_limit(root, u64::MAX)
    }

    /// Open or create a content-addressed evidence store with an object limit.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] for a zero limit, an unsafe root, or a
    /// filesystem failure while preparing the store.
    pub fn open_with_limit(
        root: impl AsRef<Path>,
        max_object_bytes: u64,
    ) -> Result<Self, EvidenceError> {
        if max_object_bytes == 0 {
            return Err(EvidenceError::InvalidLimit);
        }
        let root = root.as_ref();
        ensure_directory(root)?;
        let root = fs::canonicalize(root)?;
        let objects = root.join("sha256");
        let staging = root.join("staging");
        ensure_directory(&objects)?;
        ensure_directory(&staging)?;
        Ok(Self {
            root,
            objects,
            staging,
            max_object_bytes,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn max_object_bytes(&self) -> u64 {
        self.max_object_bytes
    }

    /// Derive an immutable identity from the exact paths and object bound held
    /// by this live store. The directory checks are read-only and reject a
    /// post-open replacement with a symlink or non-directory.
    pub fn runtime_receipt(
        &self,
    ) -> Result<EvidenceStoreRuntimeReceipt, EvidenceStoreRuntimeReceiptError> {
        validate_live_directory(&self.root)?;
        validate_live_directory(&self.objects)?;
        validate_live_directory(&self.staging)?;
        if self.max_object_bytes == 0
            || self.objects != self.root.join("sha256")
            || self.staging != self.root.join("staging")
        {
            return Err(EvidenceStoreRuntimeReceiptError::Invalid(
                "live evidence store state",
            ));
        }
        let mut receipt = EvidenceStoreRuntimeReceipt {
            version: EVIDENCE_STORE_RUNTIME_RECEIPT_VERSION,
            root: self.root.clone(),
            objects_root: self.objects.clone(),
            staging_root: self.staging.clone(),
            max_object_bytes: self.max_object_bytes,
            contract_revision: EVIDENCE_STORE_CONTRACT_REVISION.into(),
            contract_sha256: Sha256Digest::hash(EVIDENCE_STORE_CONTRACT_REVISION.as_bytes()),
            content_address_sha256: true,
            atomic_noclobber_publish: true,
            file_sync_before_publish: true,
            parent_directory_sync_after_publish: true,
            symlink_directories_rejected: true,
            verified_reads_rehash: true,
            configuration_sha256: zero_digest(),
            isolation_profile_sha256: zero_digest(),
            integrity_sha256: zero_digest(),
        };
        receipt.configuration_sha256 = evidence_configuration_digest(&receipt)?;
        receipt.isolation_profile_sha256 = evidence_isolation_digest(&receipt)?;
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify()?;
        Ok(receipt)
    }

    /// Store a byte slice and return its durable content-addressed receipt.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] when the object exceeds the configured limit,
    /// storage fails, or an existing object does not match its receipt.
    pub fn put_bytes(&self, bytes: &[u8]) -> Result<EvidenceReceipt, EvidenceError> {
        let length = u64::try_from(bytes.len()).map_err(|_| EvidenceError::VerificationOverflow)?;
        if length > self.max_object_bytes {
            return Err(EvidenceError::TooLarge { limit: self.max_object_bytes, observed_at_least: length });
        }
        let digest = Sha256Digest::hash(bytes);
        let destination = self.object_path(digest);
        // Reuse an existing immutable object only after verifying its bytes.
        // This avoids staging/fsync writes on every repeated profile lookup.
        match fs::symlink_metadata(&destination) {
            Ok(_) => {
                Self::verify_expected(&destination, digest, length)?;
                return Ok(EvidenceReceipt {sha256:digest,bytes:length,path:destination,already_present:true});
            }
            Err(error) if error.kind()==std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(EvidenceError::Io(error)),
        }
        self.put_reader(Cursor::new(bytes))
    }

    /// Stream an object into durable content-addressed storage.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] for input or storage I/O failure, limit
    /// overflow, an unsafe destination, or conflicting existing content.
    pub fn put_reader(&self, mut reader: impl Read) -> Result<EvidenceReceipt, EvidenceError> {
        let mut staged = NamedTempFile::new_in(&self.staging)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
        let mut expected_bytes = 0_u64;
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            expected_bytes = expected_bytes
                .checked_add(u64::try_from(read).map_err(|_| EvidenceError::TooLarge {
                    limit: self.max_object_bytes,
                    observed_at_least: u64::MAX,
                })?)
                .ok_or(EvidenceError::TooLarge {
                    limit: self.max_object_bytes,
                    observed_at_least: u64::MAX,
                })?;
            if expected_bytes > self.max_object_bytes {
                return Err(EvidenceError::TooLarge {
                    limit: self.max_object_bytes,
                    observed_at_least: expected_bytes,
                });
            }
            hasher.update(&buffer[..read]);
            staged.write_all(&buffer[..read])?;
        }
        staged.as_file_mut().sync_all()?;
        let digest = Sha256Digest::from_bytes(hasher.finalize().into());
        let destination = self.object_path(digest);
        if destination.exists() {
            Self::verify_expected(&destination, digest, expected_bytes)?;
            return Ok(EvidenceReceipt {
                sha256: digest,
                bytes: expected_bytes,
                path: destination,
                already_present: true,
            });
        }

        let parent = destination
            .parent()
            .ok_or(EvidenceError::InvalidObjectPath)?;
        ensure_directory(parent)?;

        match staged.persist_noclobber(&destination) {
            Ok(file) => {
                file.sync_all()?;
                sync_directory(parent)?;
                Ok(EvidenceReceipt {
                    sha256: digest,
                    bytes: expected_bytes,
                    path: destination,
                    already_present: false,
                })
            }
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                Self::verify_expected(&destination, digest, expected_bytes)?;
                Ok(EvidenceReceipt {
                    sha256: digest,
                    bytes: expected_bytes,
                    path: destination,
                    already_present: true,
                })
            }
            Err(error) => Err(EvidenceError::Io(error.error)),
        }
    }

    /// Recompute and verify a stored object's size, type, and SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] when the object is missing, unsafe, unreadable,
    /// or differs from the requested digest or recorded length.
    pub fn verify(&self, digest: Sha256Digest) -> Result<EvidenceReceipt, EvidenceError> {
        let path = self.object_path(digest);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EvidenceError::UnsafeObjectType(path));
        }
        let bytes = metadata.len();
        Self::verify_expected(&path, digest, bytes)?;
        Ok(EvidenceReceipt {
            sha256: digest,
            bytes,
            path,
            already_present: true,
        })
    }

    /// Read and verify one bounded immutable object in a single pass.
    ///
    /// The returned bytes are accepted only when the stored object is a regular
    /// file whose complete length and SHA-256 still match the requested
    /// identity. This is intended for controller-owned consumers that must not
    /// act on bytes verified by a separate, racy read.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] when the object is missing, unsafe, oversized,
    /// unreadable, truncated, or corrupt.
    pub fn read_verified(
        &self,
        digest: Sha256Digest,
        expected_bytes: u64,
        maximum_bytes: u64,
    ) -> Result<Vec<u8>, EvidenceError> {
        if maximum_bytes == 0 || expected_bytes > maximum_bytes {
            return Err(EvidenceError::TooLarge {
                limit: maximum_bytes,
                observed_at_least: expected_bytes,
            });
        }
        let path = self.object_path(digest);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EvidenceError::UnsafeObjectType(path));
        }
        if metadata.len() != expected_bytes {
            return Err(EvidenceError::LengthMismatch {
                expected: expected_bytes,
                actual: metadata.len(),
            });
        }
        let capacity =
            usize::try_from(expected_bytes).map_err(|_| EvidenceError::VerificationOverflow)?;
        let file = File::open(path)?;
        let mut bytes = Vec::with_capacity(capacity);
        file.take(maximum_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let actual_bytes =
            u64::try_from(bytes.len()).map_err(|_| EvidenceError::VerificationOverflow)?;
        if actual_bytes > maximum_bytes {
            return Err(EvidenceError::TooLarge {
                limit: maximum_bytes,
                observed_at_least: actual_bytes,
            });
        }
        if actual_bytes != expected_bytes {
            return Err(EvidenceError::LengthMismatch {
                expected: expected_bytes,
                actual: actual_bytes,
            });
        }
        let actual_digest = Sha256Digest::hash(&bytes);
        if actual_digest != digest {
            return Err(EvidenceError::DigestMismatch {
                expected: digest,
                actual: actual_digest,
            });
        }
        Ok(bytes)
    }

    #[must_use]
    pub fn object_path(&self, digest: Sha256Digest) -> PathBuf {
        let encoded = digest.to_hex();
        self.objects.join(&encoded[..2]).join(encoded)
    }

    fn verify_expected(
        path: &Path,
        digest: Sha256Digest,
        expected_bytes: u64,
    ) -> Result<(), EvidenceError> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EvidenceError::UnsafeObjectType(path.to_owned()));
        }
        if metadata.len() != expected_bytes {
            return Err(EvidenceError::LengthMismatch {
                expected: expected_bytes,
                actual: metadata.len(),
            });
        }
        verify_reader(&mut File::open(path)?, digest, expected_bytes)
    }
}

fn evidence_configuration_digest(
    receipt: &EvidenceStoreRuntimeReceipt,
) -> Result<Sha256Digest, EvidenceStoreRuntimeReceiptError> {
    digest_json(&(
        "evidence-store-configuration-v1",
        receipt.max_object_bytes,
        &receipt.contract_revision,
        receipt.contract_sha256,
        receipt.content_address_sha256,
        receipt.atomic_noclobber_publish,
        receipt.file_sync_before_publish,
        receipt.parent_directory_sync_after_publish,
        receipt.verified_reads_rehash,
    ))
}

fn evidence_isolation_digest(
    receipt: &EvidenceStoreRuntimeReceipt,
) -> Result<Sha256Digest, EvidenceStoreRuntimeReceiptError> {
    digest_json(&(
        "evidence-store-isolation-v1",
        &receipt.root,
        &receipt.objects_root,
        &receipt.staging_root,
        receipt.symlink_directories_rejected,
        receipt.max_object_bytes,
        receipt.contract_sha256,
    ))
}

fn digest_json<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Sha256Digest, EvidenceStoreRuntimeReceiptError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

fn validate_live_directory(path: &Path) -> Result<(), EvidenceStoreRuntimeReceiptError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(EvidenceStoreRuntimeReceiptError::Invalid(
            "live evidence store directory",
        ));
    }
    Ok(())
}

fn verify_reader(
    reader: &mut impl Read,
    expected_digest: Sha256Digest,
    expected_bytes: u64,
) -> Result<(), EvidenceError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut actual_bytes = 0_u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        actual_bytes = actual_bytes
            .checked_add(u64::try_from(read).map_err(|_| EvidenceError::VerificationOverflow)?)
            .ok_or(EvidenceError::VerificationOverflow)?;
        hasher.update(&buffer[..read]);
    }
    if actual_bytes != expected_bytes {
        return Err(EvidenceError::LengthMismatch {
            expected: expected_bytes,
            actual: actual_bytes,
        });
    }
    let actual_digest = Sha256Digest::from_bytes(hasher.finalize().into());
    if actual_digest != expected_digest {
        return Err(EvidenceError::DigestMismatch {
            expected: expected_digest,
            actual: actual_digest,
        });
    }
    Ok(())
}

fn ensure_directory(path: &Path) -> Result<(), EvidenceError> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(EvidenceError::UnsafeDirectory(path.to_owned()));
        }
    } else {
        fs::create_dir_all(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(EvidenceError::UnsafeDirectory(path.to_owned()));
        }
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), EvidenceError> {
    local_ai_host::private_fs::sync_directory(path)?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("evidence I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "evidence payload reached at least {observed_at_least} bytes, exceeding the configured {limit}-byte limit"
    )]
    TooLarge { limit: u64, observed_at_least: u64 },
    #[error("evidence verification byte count overflowed this platform")]
    VerificationOverflow,
    #[error("evidence limit must be greater than zero")]
    InvalidLimit,
    #[error("invalid content-addressed object path")]
    InvalidObjectPath,
    #[error("evidence directory is a link or non-directory: {0}")]
    UnsafeDirectory(PathBuf),
    #[error("evidence object is a link or non-file: {0}")]
    UnsafeObjectType(PathBuf),
    #[error("evidence length mismatch: expected {expected}, got {actual}")]
    LengthMismatch { expected: u64, actual: u64 },
    #[error("evidence digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
}

#[derive(Debug, Error)]
pub enum EvidenceStoreRuntimeReceiptError {
    #[error("invalid evidence-store runtime receipt: {0}")]
    Invalid(&'static str),
    #[error("evidence-store runtime receipt serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("evidence-store runtime receipt I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::{EvidenceError, EvidenceStore};
    use local_ai_core::Sha256Digest;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn existing_store_opener_never_initializes_missing_or_partial_ui_sources() {
        let temporary = tempdir().unwrap();
        let root = temporary.path().join("not-created");
        assert!(EvidenceStore::open_existing(&root, 1024).is_err());
        assert!(!root.exists());
        fs::create_dir(&root).unwrap();
        assert!(EvidenceStore::open_existing(&root, 1024).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let writer = EvidenceStore::open(&root).unwrap();
        let receipt = writer.put_bytes(b"retained original bytes").unwrap();
        let reader = EvidenceStore::open_existing(root.canonicalize().unwrap(), 1024).unwrap();
        assert_eq!(reader.read_verified(receipt.sha256,receipt.bytes,1024).unwrap(),b"retained original bytes");
        assert!(EvidenceStore::open_existing(root.canonicalize().unwrap(),0).is_err());
    }

    #[test]
    fn imported_read_only_evidence_needs_no_empty_write_staging_and_keeps_safe_write_rules() {
        let temporary=tempdir().unwrap();let store=EvidenceStore::open(temporary.path().join("evidence")).unwrap();
        let receipt=store.put_bytes(b"immutable imported evidence").unwrap();
        fs::remove_dir(&store.staging).unwrap();
        let reader=EvidenceStore::open_existing(&store.root,1024).unwrap();
        assert_eq!(reader.read_verified(receipt.sha256,receipt.bytes,1024).unwrap(),b"immutable imported evidence");
        assert!(!reader.staging.exists(),"read-only open/read must not create runtime directories");
        assert!(reader.put_bytes(b"new evidence requires writable initialization").is_err());
        fs::write(&reader.staging,b"not a staging directory").unwrap();
        assert!(EvidenceStore::open_existing(&store.root,1024).is_err(),"existing unsafe staging must still be rejected");
        fs::remove_file(&reader.staging).unwrap();
        let writer=EvidenceStore::open_with_limit(&store.root,1024).unwrap();
        assert!(writer.staging.is_dir());writer.put_bytes(b"new evidence after writer initialization").unwrap();
        assert_eq!(writer.read_verified(receipt.sha256,receipt.bytes,1024).unwrap(),b"immutable imported evidence");
    }

    #[test]
    fn put_is_content_addressed_and_idempotent() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open(directory.path()).expect("open evidence store");
        let first = store.put_bytes(b"retained evidence").expect("first put");
        let second = store.put_bytes(b"retained evidence").expect("second put");
        assert!(!first.already_present);
        assert!(second.already_present);
        assert_eq!(first.sha256, second.sha256);
        assert_eq!(store.verify(first.sha256).expect("verify").bytes, 17);
    }

    #[test]
    fn live_runtime_receipt_binds_paths_limit_and_storage_contract() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open_with_limit(directory.path(), 4096).expect("open store");
        let receipt = store.runtime_receipt().expect("runtime receipt");
        receipt.verify().expect("verify runtime receipt");
        assert_eq!(receipt.root, store.root());
        assert_eq!(receipt.max_object_bytes, 4096);
        assert!(receipt.atomic_noclobber_publish);
        assert!(receipt.verified_reads_rehash);

        let mut changed_limit = receipt.clone();
        changed_limit.max_object_bytes += 1;
        assert!(changed_limit.verify().is_err());

        let mut forged = receipt;
        forged.integrity_sha256 = Sha256Digest::hash(b"forged evidence-store receipt");
        assert!(forged.verify().is_err());
    }

    #[test]
    fn corruption_is_detected() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open(directory.path()).expect("open evidence store");
        let receipt = store.put_bytes(b"original").expect("put evidence");
        fs::write(&receipt.path, b"tampered").expect("tamper fixture");
        assert!(matches!(
            store.verify(receipt.sha256),
            Err(EvidenceError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn streaming_put_handles_large_chunked_evidence() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open(directory.path()).expect("open evidence store");
        let bytes = vec![0x5a_u8; 8 * 1024 * 1024];
        let receipt = store
            .put_reader(std::io::Cursor::new(&bytes))
            .expect("stream evidence");
        assert_eq!(receipt.bytes, 8 * 1024 * 1024);
        assert_eq!(receipt.sha256, local_ai_core::Sha256Digest::hash(&bytes));
        assert_eq!(
            store.verify(receipt.sha256).expect("verify").bytes,
            receipt.bytes
        );
    }

    #[test]
    fn configured_object_limit_rejects_oversized_streams() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open_with_limit(directory.path(), 4).expect("open store");
        assert!(matches!(
            store.put_bytes(b"12345"),
            Err(EvidenceError::TooLarge {
                limit: 4,
                observed_at_least: 5
            })
        ));
        assert_eq!(
            fs::read_dir(directory.path().join("staging"))
                .expect("read staging")
                .count(),
            0
        );
    }

    #[test]
    fn verified_read_rejects_wrong_length_limit_and_corruption() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open(directory.path()).expect("open evidence store");
        let receipt = store.put_bytes(b"durable draft chunk").expect("put chunk");
        assert_eq!(
            store
                .read_verified(receipt.sha256, receipt.bytes, 64)
                .expect("verified read"),
            b"durable draft chunk"
        );
        assert!(matches!(
            store.read_verified(receipt.sha256, receipt.bytes + 1, 64),
            Err(EvidenceError::LengthMismatch { .. })
        ));
        assert!(matches!(
            store.read_verified(receipt.sha256, receipt.bytes, 4),
            Err(EvidenceError::TooLarge { .. })
        ));
        fs::write(&receipt.path, b"corrupt draft chunk").expect("tamper fixture");
        assert!(matches!(
            store.read_verified(receipt.sha256, receipt.bytes, 64),
            Err(EvidenceError::DigestMismatch { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_root_is_rejected() {
        use std::os::unix::fs::symlink;

        let directory = tempdir().expect("temporary directory");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("create target");
        let link = directory.path().join("link");
        symlink(&target, &link).expect("create link");
        assert!(matches!(
            EvidenceStore::open(link),
            Err(EvidenceError::UnsafeDirectory(_))
        ));
    }
}
