use crate::filesystem::{
    FileImportRequest, FileWriteReceipt, FilesystemError, NativeProjectFilesystem, ProjectPath,
};
use local_ai_core::{ActionId, Sha256Digest};
#[cfg(target_os = "linux")]
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{fs, fs::File, io::Read as _, path::PathBuf};
use thiserror::Error;

pub const ARTIFACT_IMPORT_PROFILE_VERSION: u32 = 1;
pub const ARTIFACT_IMPORT_RECEIPT_VERSION: u32 = 1;

#[cfg(target_os = "linux")]
const RESOLVE_OBJECT: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_SYMLINKS);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactImportProfile {
    pub version: u32,
    pub quarantine_root: PathBuf,
    pub maximum_import_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactImportRequest {
    pub sha256: Sha256Digest,
    pub expected_bytes: u64,
    pub destination: ProjectPath,
    pub expected_destination_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactImportReceipt {
    pub version: u32,
    pub action_id: ActionId,
    pub quarantine_sha256: Sha256Digest,
    pub quarantine_bytes: u64,
    pub destination: FileWriteReceipt,
    pub imported_at_ms: i64,
    pub import_profile_sha256: Sha256Digest,
}

pub struct ArtifactImportManager<'a> {
    profile: ArtifactImportProfile,
    #[cfg(target_os = "linux")]
    objects_root: File,
    #[cfg(windows)]
    objects_root: local_ai_host::filesystem::Root,
    filesystem: &'a NativeProjectFilesystem,
    profile_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
}

impl<'a> ArtifactImportManager<'a> {
    pub fn open(
        mut profile: ArtifactImportProfile,
        filesystem: &'a NativeProjectFilesystem,
    ) -> Result<Self, ArtifactImportError> {
        if profile.version != ARTIFACT_IMPORT_PROFILE_VERSION || profile.maximum_import_bytes == 0 {
            return Err(ArtifactImportError::InvalidProfile);
        }
        let root_metadata = fs::symlink_metadata(&profile.quarantine_root)?;
        if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
            return Err(ArtifactImportError::InvalidQuarantineRoot);
        }
        profile.quarantine_root = fs::canonicalize(&profile.quarantine_root)?;
        let objects_path = profile.quarantine_root.join("sha256");
        let objects_metadata = fs::symlink_metadata(&objects_path)?;
        if objects_metadata.file_type().is_symlink() || !objects_metadata.is_dir() {
            return Err(ArtifactImportError::InvalidQuarantineRoot);
        }
        #[cfg(target_os = "linux")]
        let objects_root = File::open(&objects_path)?;
        #[cfg(windows)]
        let objects_root = local_ai_host::filesystem::Root::open(&objects_path)?;
        let profile_sha256 = digest_json(&profile)?;
        let isolation_profile_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&serde_json::json!({
                "profile_sha256": profile_sha256,
                "source": "content-addressed-quarantine-v1",
                "destination": "descriptor-rooted-project-v1",
                "publication": "fsync-atomic-rename-v1"
            }))?);
        Ok(Self {
            profile,
            objects_root,
            filesystem,
            profile_sha256,
            isolation_profile_sha256,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &ArtifactImportProfile {
        &self.profile
    }

    /// Metadata-only readiness; old retained objects count just like newly
    /// downloaded ones. Hash, byte and publication checks remain in import.
    pub fn has_quarantined_objects(&self) -> Result<bool, ArtifactImportError> {
        let objects = self.profile.quarantine_root.join("sha256");
        for bucket in fs::read_dir(objects)? {
            let bucket = bucket?;
            let name = bucket.file_name();
            let Some(prefix) = name.to_str() else {
                continue;
            };
            if prefix.len() != 2
                || !prefix.bytes().all(|b| b.is_ascii_hexdigit())
                || !bucket.file_type()?.is_dir()
            {
                continue;
            }
            for entry in fs::read_dir(bucket.path())? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(digest) = name.to_str() else {
                    continue;
                };
                if digest.len() == 64
                    && digest.starts_with(prefix)
                    && digest.bytes().all(|b| b.is_ascii_hexdigit())
                    && entry.file_type()?.is_file()
                    && entry.metadata()?.len() > 0
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Freeze selectable retained objects without hashing payloads on every turn.
    /// Import still verifies the full digest/length immediately before publication.
    pub fn quarantined_objects(
        &self,
    ) -> Result<
        std::collections::BTreeMap<String, local_ai_core::tool_owned_state::ArtifactState>,
        ArtifactImportError,
    > {
        let mut objects = Vec::new();
        for bucket in fs::read_dir(self.profile.quarantine_root.join("sha256"))? {
            let bucket = bucket?;
            if !bucket.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(bucket.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.len() != 64
                    || !name.bytes().all(|b| b.is_ascii_hexdigit())
                    || name[..2] != bucket.file_name().to_string_lossy()
                {
                    continue;
                }
                let Ok(sha256) = name.parse() else {
                    continue;
                };
                let bytes = entry.metadata()?.len();
                if bytes > 0 {
                    objects.push((
                        name,
                        local_ai_core::tool_owned_state::ArtifactState { sha256, bytes },
                    ));
                }
            }
        }
        let mut result = std::collections::BTreeMap::new();
        for (name, object) in &objects {
            let duplicate = objects
                .iter()
                .filter(|(other, _)| other[..16] == name[..16])
                .count()
                > 1;
            let reference = format!(
                "artifact-{}",
                if duplicate {
                    name.as_str()
                } else {
                    &name[..16]
                }
            );
            result.insert(reference, object.clone());
        }
        Ok(result)
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.isolation_profile_sha256
    }

    #[must_use]
    pub fn filesystem_root(&self) -> &std::path::Path {
        self.filesystem.root()
    }

    pub fn import(
        &self,
        action_id: ActionId,
        request: &ArtifactImportRequest,
        imported_at_ms: i64,
    ) -> Result<ArtifactImportReceipt, ArtifactImportError> {
        self.validate_request(request, imported_at_ms)?;
        let object = self.open_quarantine_object(request)?;
        let destination = self.filesystem.import_file(
            &FileImportRequest {
                operation_id: action_id,
                path: request.destination.clone(),
                expected_sha256: request.expected_destination_sha256,
                source_sha256: request.sha256,
                source_bytes: request.expected_bytes,
            },
            object,
        )?;
        Ok(self.receipt(action_id, request, destination, imported_at_ms))
    }

    /// Inspect an interrupted import without writing. An exact postimage is
    /// reconstructed as the original public receipt; an exact preimage means
    /// publication did not occur. Any third state is ambiguous and fails
    /// closed.
    pub fn reconcile_import(
        &self,
        action_id: ActionId,
        request: &ArtifactImportRequest,
        imported_at_ms: i64,
    ) -> Result<Option<ArtifactImportReceipt>, ArtifactImportError> {
        self.validate_request(request, imported_at_ms)?;
        let mut object = self.open_quarantine_object(request)?;
        verify_object_digest(&mut object, request.expected_bytes, request.sha256)?;
        let observed = match self.filesystem.read_file_bytes(&request.destination) {
            Ok(file) => Some((
                file.sha256,
                u64::try_from(file.content.len()).unwrap_or(u64::MAX),
            )),
            Err(FilesystemError::NotFound) => None,
            Err(error) => return Err(error.into()),
        };
        if observed == Some((request.sha256, request.expected_bytes)) {
            let destination = FileWriteReceipt {
                operation_id: action_id,
                path: request.destination.clone(),
                created: request.expected_destination_sha256.is_none(),
                previous_sha256: request.expected_destination_sha256,
                sha256: request.sha256,
                bytes: request.expected_bytes,
            };
            return Ok(Some(self.receipt(
                action_id,
                request,
                destination,
                imported_at_ms,
            )));
        }
        let exact_preimage = match request.expected_destination_sha256 {
            None => observed.is_none(),
            Some(expected) => observed.is_some_and(|(sha256, _)| sha256 == expected),
        };
        if exact_preimage {
            Ok(None)
        } else {
            Err(ArtifactImportError::ReconciliationMismatch)
        }
    }

    fn validate_request(
        &self,
        request: &ArtifactImportRequest,
        imported_at_ms: i64,
    ) -> Result<(), ArtifactImportError> {
        if imported_at_ms <= 0
            || request.expected_bytes == 0
            || request.expected_bytes > self.profile.maximum_import_bytes
        {
            return Err(ArtifactImportError::InvalidRequest);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn open_quarantine_object(
        &self,
        request: &ArtifactImportRequest,
    ) -> Result<File, ArtifactImportError> {
        let encoded = request.sha256.to_hex();
        let relative = format!("{}/{}", &encoded[..2], encoded);
        let object = openat2(
            &self.objects_root,
            relative,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            RESOLVE_OBJECT,
        )
        .map_err(|error| {
            if error == rustix::io::Errno::NOENT {
                ArtifactImportError::ObjectNotFound
            } else {
                ArtifactImportError::Io(std::io::Error::from_raw_os_error(error.raw_os_error()))
            }
        })?;
        let stat = fstat(&object).map_err(|error| {
            ArtifactImportError::Io(std::io::Error::from_raw_os_error(error.raw_os_error()))
        })?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(ArtifactImportError::InvalidObject);
        }
        let object_bytes =
            u64::try_from(stat.st_size).map_err(|_| ArtifactImportError::InvalidObject)?;
        if object_bytes != request.expected_bytes {
            return Err(ArtifactImportError::ObjectLengthMismatch {
                expected: request.expected_bytes,
                actual: object_bytes,
            });
        }
        Ok(File::from(object))
    }

    #[cfg(windows)]
    fn open_quarantine_object(
        &self,
        request: &ArtifactImportRequest,
    ) -> Result<File, ArtifactImportError> {
        use local_ai_host::filesystem::OpenError;
        let encoded = request.sha256.to_hex();
        let relative = format!("{}/{}", &encoded[..2], encoded);
        let (file, state) =
            self.objects_root
                .open_read(&relative)
                .map_err(|error| match error {
                    OpenError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        ArtifactImportError::ObjectNotFound
                    }
                    OpenError::Io(e) => ArtifactImportError::Io(e),
                    _ => ArtifactImportError::InvalidObject,
                })?;
        let bytes = u64::try_from(state.size).map_err(|_| ArtifactImportError::InvalidObject)?;
        if bytes != request.expected_bytes {
            return Err(ArtifactImportError::ObjectLengthMismatch {
                expected: request.expected_bytes,
                actual: bytes,
            });
        }
        Ok(file)
    }

    fn receipt(
        &self,
        action_id: ActionId,
        request: &ArtifactImportRequest,
        destination: FileWriteReceipt,
        imported_at_ms: i64,
    ) -> ArtifactImportReceipt {
        ArtifactImportReceipt {
            version: ARTIFACT_IMPORT_RECEIPT_VERSION,
            action_id,
            quarantine_sha256: request.sha256,
            quarantine_bytes: request.expected_bytes,
            destination,
            imported_at_ms,
            import_profile_sha256: self.profile_sha256,
        }
    }
}

fn verify_object_digest(
    object: &mut File,
    expected_bytes: u64,
    expected_sha256: Sha256Digest,
) -> Result<(), ArtifactImportError> {
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = object.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        observed = observed
            .checked_add(u64::try_from(read).map_err(|_| ArtifactImportError::InvalidObject)?)
            .ok_or(ArtifactImportError::InvalidObject)?;
        if observed > expected_bytes {
            return Err(ArtifactImportError::ObjectLengthMismatch {
                expected: expected_bytes,
                actual: observed,
            });
        }
        hasher.update(&buffer[..read]);
    }
    if observed != expected_bytes {
        return Err(ArtifactImportError::ObjectLengthMismatch {
            expected: expected_bytes,
            actual: observed,
        });
    }
    if Sha256Digest::from_bytes(hasher.finalize().into()) != expected_sha256 {
        return Err(ArtifactImportError::InvalidObject);
    }
    Ok(())
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, ArtifactImportError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[derive(Debug, Error)]
pub enum ArtifactImportError {
    #[error("artifact import profile is invalid")]
    InvalidProfile,
    #[error("artifact quarantine root is not an exact ordinary directory")]
    InvalidQuarantineRoot,
    #[error("artifact import request is invalid")]
    InvalidRequest,
    #[error("artifact does not exist in content-addressed quarantine")]
    ObjectNotFound,
    #[error("quarantine object is not an ordinary file")]
    InvalidObject,
    #[error("quarantine object length is {actual} bytes; expected {expected}")]
    ObjectLengthMismatch { expected: u64, actual: u64 },
    #[error("artifact import destination is neither the exact preimage nor postimage")]
    ReconciliationMismatch,
    #[error("candidate filesystem import failed: {0}")]
    Filesystem(#[from] FilesystemError),
    #[error("artifact import JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("artifact import I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
