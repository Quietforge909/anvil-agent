use crate::{SecretValue, StagedCredentialImportProfile, VaultError, private_file};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{FileState, Root},
    private_fs,
};
use std::{
    fs::{self, File},
    io::Read as _,
    path::Path,
};
use zeroize::Zeroizing;

const MAX_STAGED_PATH_BYTES: usize = 4 * 1024;

pub(crate) enum StagedSecretClaim {
    Present(Box<ClaimedStagedSecret>),
    Missing(StagedSourceSlot),
}

pub(crate) struct StagedSourceSlot {
    _lock: File,
    _parent: Root,
    pub source_path_sha256: Sha256Digest,
    pub profile_sha256: Sha256Digest,
}

pub(crate) struct ClaimedStagedSecret {
    _lock: File,
    parent: Root,
    claimed_name: String,
    expected: FileState,
    pub source_path_sha256: Sha256Digest,
    pub profile_sha256: Sha256Digest,
    pub source_bytes: u64,
    pub secret: Option<SecretValue>,
    pub resumed: bool,
}

impl ClaimedStagedSecret {
    pub fn consume(self) -> Result<(), VaultError> {
        let (file, current) = private_file::open(&self.parent, &self.claimed_name, 0, usize::MAX)
            .map_err(changed_error)?;
        if current != self.expected {
            return Err(VaultError::StagedSourceChanged);
        }
        drop(file);
        self.parent
            .remove_child(&self.claimed_name)
            .map_err(|error| match error {
                local_ai_host::filesystem::OpenError::Io(error) => changed_or_io(error),
                _ => VaultError::StagedSourceChanged,
            })?;
        self.parent.sync()?;
        Ok(())
    }
}

pub(crate) fn claim_staged_secret(
    source: &Path,
    profile: &StagedCredentialImportProfile,
) -> Result<StagedSecretClaim, VaultError> {
    validate_profile(profile)?;
    let name = validate_source_path(source)?;
    let parent_path = source
        .parent()
        .ok_or(VaultError::InvalidStagedImportProfile)?;
    let parent = Root::open(parent_path)?;
    if !private_fs::is_owner_private(parent.path())? {
        return Err(VaultError::UnsafeStagedSource);
    }
    let claimed_name = format!(".{name}.importing");
    let lock = private_file::lock(&parent, &format!(".{name}.lock")).map_err(private_error)?;
    let source_path_sha256 = digest_source_slot(parent_path, &name);
    let profile_sha256 = Sha256Digest::hash(&serde_json::to_vec(profile)?);
    let pending_exists = path_entry_exists(&parent.path().join(&name))?;
    let claimed_exists = path_entry_exists(&parent.path().join(&claimed_name))?;
    if pending_exists && claimed_exists {
        return Err(VaultError::StagedSourceConflict);
    }
    if !pending_exists && !claimed_exists {
        return Ok(StagedSecretClaim::Missing(StagedSourceSlot {
            _lock: lock,
            _parent: parent,
            source_path_sha256,
            profile_sha256,
        }));
    }
    let resumed = claimed_exists;
    if pending_exists {
        private_file::open(&parent, &name, profile.minimum_bytes, profile.maximum_bytes)
            .map_err(private_error)?;
        parent
            .rename_child_no_replace(&name, &claimed_name)
            .map_err(|error| match error {
                local_ai_host::filesystem::OpenError::Io(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    VaultError::StagedSourceConflict
                }
                local_ai_host::filesystem::OpenError::Io(error) => VaultError::Io(error),
                _ => VaultError::UnsafeStagedSource,
            })?;
        parent.sync()?;
    }
    let (mut file, before) = private_file::open(
        &parent,
        &claimed_name,
        profile.minimum_bytes,
        profile.maximum_bytes,
    )
    .map_err(private_error)?;
    let limit = u64::try_from(profile.maximum_bytes)
        .map_err(|_| VaultError::InvalidStagedImportProfile)?
        .saturating_add(1);
    let capacity = usize::try_from(before.size).map_err(|_| VaultError::UnsafeStagedSource)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    (&mut file).take(limit).read_to_end(&mut bytes)?;
    if bytes.len() < profile.minimum_bytes
        || bytes.len() > profile.maximum_bytes
        || !bytes.starts_with(profile.required_prefix.as_bytes())
        || (profile.reject_ascii_control && bytes.iter().any(u8::is_ascii_control))
    {
        return Err(VaultError::UnsafeStagedSource);
    }
    private_file::verify(&parent, &claimed_name, &file, before).map_err(changed_error)?;
    let source_bytes = u64::try_from(bytes.len()).map_err(|_| VaultError::UnsafeStagedSource)?;
    let secret = SecretValue::from_zeroizing(bytes)?;
    Ok(StagedSecretClaim::Present(Box::new(ClaimedStagedSecret {
        _lock: lock,
        parent,
        claimed_name,
        expected: before,
        source_path_sha256,
        profile_sha256,
        source_bytes,
        secret: Some(secret),
        resumed,
    })))
}

fn validate_profile(profile: &StagedCredentialImportProfile) -> Result<(), VaultError> {
    super::types::validate_metadata(&profile.service, &profile.purpose)?;
    if !super::types::valid_scope_text(&profile.field, 128)
        || profile.minimum_bytes == 0
        || profile.minimum_bytes > profile.maximum_bytes
        || profile.maximum_bytes > super::types::MAX_FIELD_BYTES
        || profile.required_prefix.is_empty()
        || profile.required_prefix.len() > profile.minimum_bytes
        || !profile.required_prefix.is_ascii()
        || profile
            .required_prefix
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(VaultError::InvalidStagedImportProfile);
    }
    Ok(())
}

fn validate_source_path(source: &Path) -> Result<String, VaultError> {
    if !source.is_absolute() || source.as_os_str().as_encoded_bytes().len() > MAX_STAGED_PATH_BYTES
    {
        return Err(VaultError::InvalidStagedImportProfile);
    }
    let parent = source
        .parent()
        .ok_or(VaultError::InvalidStagedImportProfile)?;
    if !local_ai_host::is_canonical_path(parent)? {
        return Err(VaultError::UnsafeStagedSource);
    }
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(VaultError::InvalidStagedImportProfile)?;
    if name.is_empty()
        || name.len() > 200
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(VaultError::InvalidStagedImportProfile);
    }
    Ok(name.to_owned())
}

fn path_entry_exists(path: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn digest_source_slot(parent: &Path, name: &str) -> Sha256Digest {
    let mut bytes = b"local-ai:staged-credential-source:v1\0".to_vec();
    bytes.extend_from_slice(parent.as_os_str().as_encoded_bytes());
    bytes.push(0);
    bytes.extend_from_slice(name.as_bytes());
    Sha256Digest::hash(&bytes)
}

fn private_error(error: private_file::Error) -> VaultError {
    match error {
        private_file::Error::Unsafe => VaultError::UnsafeStagedSource,
        private_file::Error::Busy => VaultError::StagedSourceBusy,
        private_file::Error::Io(error) => VaultError::Io(error),
    }
}
fn changed_error(error: private_file::Error) -> VaultError {
    match error {
        private_file::Error::Unsafe => VaultError::StagedSourceChanged,
        private_file::Error::Io(error) => changed_or_io(error),
        other => private_error(other),
    }
}
fn changed_or_io(error: std::io::Error) -> VaultError {
    if error.kind() == std::io::ErrorKind::NotFound {
        VaultError::StagedSourceChanged
    } else {
        VaultError::Io(error)
    }
}
