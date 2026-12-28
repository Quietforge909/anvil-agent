use local_ai_core::{ActionId, CredentialHandleId, CredentialId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use thiserror::Error;
use zeroize::Zeroizing;

pub(crate) const MAX_FIELDS: usize = 32;
pub(crate) const MAX_FIELD_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_MATERIAL_BYTES: usize = 2 * 1024 * 1024;

/// Bounded format and durable metadata for one owner-staged secret file.
///
/// The prefix is public format metadata, such as `sk-or-v1-`; it must never
/// contain a complete credential.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StagedCredentialImportProfile {
    pub service: String,
    pub purpose: String,
    pub field: String,
    pub minimum_bytes: usize,
    pub maximum_bytes: usize,
    pub required_prefix: String,
    pub reject_ascii_control: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialImportDisposition {
    Imported,
    Resumed,
    Replayed,
    ReconciledMissingSource,
}

/// Non-secret receipt for one durably imported and consumed staged source.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialImportReceipt {
    pub import_id: uuid::Uuid,
    pub disposition: CredentialImportDisposition,
    pub source_path_sha256: Sha256Digest,
    pub source_bytes: u64,
    pub imported_at_ms: i64,
    pub consumed_at_ms: i64,
    pub credential: CredentialRecord,
}

pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    pub fn new(value: impl Into<Vec<u8>>) -> Result<Self, VaultError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_FIELD_BYTES {
            return Err(VaultError::InvalidMaterial("secret value length"));
        }
        Ok(Self(Zeroizing::new(value)))
    }

    pub(crate) fn from_zeroizing(value: Zeroizing<Vec<u8>>) -> Result<Self, VaultError> {
        if value.is_empty() || value.len() > MAX_FIELD_BYTES {
            return Err(VaultError::InvalidMaterial("secret value length"));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretValue")
            .field("bytes", &self.0.len())
            .field("value", &"[REDACTED]")
            .finish()
    }
}

pub struct CredentialMaterial {
    fields: BTreeMap<String, SecretValue>,
}

impl CredentialMaterial {
    pub fn new(fields: BTreeMap<String, SecretValue>) -> Result<Self, VaultError> {
        validate_fields(&fields)?;
        Ok(Self { fields })
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SecretValue> {
        self.fields.get(name)
    }

    pub fn take(&mut self, name: &str) -> Option<SecretValue> {
        self.fields.remove(name)
    }

    pub fn replace_existing(&mut self, name: &str, value: SecretValue) -> Result<(), VaultError> {
        if !self.fields.contains_key(name) {
            return Err(VaultError::CredentialFieldNotFound);
        }
        self.fields.insert(name.to_owned(), value);
        validate_fields(&self.fields)
    }

    pub fn field_names(&self) -> impl Iterator<Item = &str> {
        self.fields.keys().map(String::as_str)
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        validate_fields(&self.fields)?;
        let mut encoded = Zeroizing::new(Vec::with_capacity(material_encoded_size(&self.fields)));
        encoded.extend_from_slice(b"LAV1");
        encoded.extend_from_slice(
            &u16::try_from(self.fields.len())
                .map_err(|_| VaultError::InvalidMaterial("field count"))?
                .to_be_bytes(),
        );
        for (name, value) in &self.fields {
            encoded.extend_from_slice(
                &u16::try_from(name.len())
                    .map_err(|_| VaultError::InvalidMaterial("field name length"))?
                    .to_be_bytes(),
            );
            encoded.extend_from_slice(
                &u32::try_from(value.expose().len())
                    .map_err(|_| VaultError::InvalidMaterial("field value length"))?
                    .to_be_bytes(),
            );
            encoded.extend_from_slice(name.as_bytes());
            encoded.extend_from_slice(value.expose());
        }
        Ok(encoded)
    }

    pub(crate) fn decode(mut encoded: Zeroizing<Vec<u8>>) -> Result<Self, VaultError> {
        if encoded.len() < 6 || &encoded[..4] != b"LAV1" || encoded.len() > MAX_MATERIAL_BYTES {
            return Err(VaultError::InvalidCiphertext);
        }
        let field_count = usize::from(u16::from_be_bytes([encoded[4], encoded[5]]));
        if field_count == 0 || field_count > MAX_FIELDS {
            return Err(VaultError::InvalidCiphertext);
        }
        let mut offset = 6_usize;
        let mut fields = BTreeMap::new();
        for _ in 0..field_count {
            let name_length = usize::from(read_u16(&encoded, &mut offset)?);
            let value_length = usize::try_from(read_u32(&encoded, &mut offset)?)
                .map_err(|_| VaultError::InvalidCiphertext)?;
            if name_length == 0
                || name_length > 128
                || value_length == 0
                || value_length > MAX_FIELD_BYTES
            {
                return Err(VaultError::InvalidCiphertext);
            }
            let name_end = offset
                .checked_add(name_length)
                .ok_or(VaultError::InvalidCiphertext)?;
            let value_end = name_end
                .checked_add(value_length)
                .ok_or(VaultError::InvalidCiphertext)?;
            if value_end > encoded.len() {
                return Err(VaultError::InvalidCiphertext);
            }
            let name = std::str::from_utf8(&encoded[offset..name_end])
                .map_err(|_| VaultError::InvalidCiphertext)?
                .to_owned();
            let value = SecretValue::new(encoded[name_end..value_end].to_vec())?;
            if fields.insert(name, value).is_some() {
                return Err(VaultError::InvalidCiphertext);
            }
            offset = value_end;
        }
        if offset != encoded.len() {
            return Err(VaultError::InvalidCiphertext);
        }
        encoded.as_mut_slice().fill(0);
        Self::new(fields).map_err(|_| VaultError::InvalidCiphertext)
    }
}

impl fmt::Debug for CredentialMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialMaterial")
            .field("field_names", &self.fields.keys().collect::<Vec<_>>())
            .field("values", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRecord {
    pub credential_id: CredentialId,
    pub version: u64,
    pub service: String,
    pub purpose: String,
    pub status: CredentialStatus,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub ciphertext_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialHandle {
    pub handle_id: CredentialHandleId,
    pub credential_id: CredentialId,
    pub credential_version: u64,
    pub adapter: String,
    pub operation: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub maximum_resolutions: u32,
}

/// Durable non-secret identity for a controller-owned credential mutation.
///
/// The vault commits this row in the same `SQLite` transaction as the encrypted
/// credential effect. It is therefore safe to inspect after an ambiguous
/// controller or process failure without repeating the mutation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialOperationKind {
    Generate,
    Revoke,
}

/// Immutable, non-secret receipt for one credential mutation.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialOperationReceipt {
    pub action_id: ActionId,
    pub kind: CredentialOperationKind,
    pub arguments_sha256: Sha256Digest,
    pub credential_id: CredentialId,
    pub credential_version: u64,
    pub completed_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialOperationDisposition {
    Executed,
    Replayed,
}

pub(crate) fn validate_metadata(service: &str, purpose: &str) -> Result<(), VaultError> {
    if !valid_scope_text(service, 128) || purpose.trim().is_empty() || purpose.len() > 512 {
        return Err(VaultError::InvalidMetadata);
    }
    Ok(())
}

pub(crate) fn valid_scope_text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

fn validate_fields(fields: &BTreeMap<String, SecretValue>) -> Result<(), VaultError> {
    if fields.is_empty() || fields.len() > MAX_FIELDS {
        return Err(VaultError::InvalidMaterial("field count"));
    }
    let mut total = 6_usize;
    for (name, value) in fields {
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            })
            || value.expose().is_empty()
            || value.expose().len() > MAX_FIELD_BYTES
        {
            return Err(VaultError::InvalidMaterial("field shape"));
        }
        total = total
            .saturating_add(6)
            .saturating_add(name.len())
            .saturating_add(value.expose().len());
    }
    if total > MAX_MATERIAL_BYTES {
        return Err(VaultError::InvalidMaterial("total material length"));
    }
    Ok(())
}

fn material_encoded_size(fields: &BTreeMap<String, SecretValue>) -> usize {
    fields.iter().fold(6_usize, |total, (name, value)| {
        total
            .saturating_add(6)
            .saturating_add(name.len())
            .saturating_add(value.expose().len())
    })
}

fn read_u16(bytes: &[u8], offset: &mut usize) -> Result<u16, VaultError> {
    let end = offset.checked_add(2).ok_or(VaultError::InvalidCiphertext)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(VaultError::InvalidCiphertext)?;
    *offset = end;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: &mut usize) -> Result<u32, VaultError> {
    let end = offset.checked_add(4).ok_or(VaultError::InvalidCiphertext)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(VaultError::InvalidCiphertext)?;
    *offset = end;
    Ok(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault metadata is invalid")]
    InvalidMetadata,
    #[error("vault material is invalid: {0}")]
    InvalidMaterial(&'static str),
    #[error("vault ciphertext or authenticated metadata is invalid")]
    InvalidCiphertext,
    #[error("vault key does not open this database")]
    WrongKey,
    #[error("vault is already initialized")]
    AlreadyInitialized,
    #[error("vault is not initialized")]
    NotInitialized,
    #[error("vault schema version {found} is unsupported")]
    UnsupportedSchemaVersion { found: i64 },
    #[error("staged credential import profile is invalid")]
    InvalidStagedImportProfile,
    #[error("staged credential source is missing and has no pending durable import")]
    StagedSourceMissing,
    #[error("staged credential source is currently locked")]
    StagedSourceBusy,
    #[error("staged credential source or parent is unsafe")]
    UnsafeStagedSource,
    #[error("pending staged credential state conflicts with this source")]
    StagedSourceConflict,
    #[error("staged credential source changed during import")]
    StagedSourceChanged,
    #[error("durable staged credential import state is invalid")]
    InvalidStagedImportState,
    #[error("credential operation identity conflicts with retained intent or result")]
    CredentialOperationConflict,
    #[error("credential does not exist")]
    CredentialNotFound,
    #[error("credential does not contain the requested field")]
    CredentialFieldNotFound,
    #[error("credential is revoked")]
    CredentialRevoked,
    #[error("credential version changed")]
    CredentialChanged,
    #[error("credential handle does not exist or was revoked")]
    HandleNotFound,
    #[error("credential handle scope does not match the adapter operation")]
    HandleScopeMismatch,
    #[error("credential handle expired")]
    HandleExpired,
    #[error("credential handle resolution budget is exhausted")]
    HandleExhausted,
    #[error("vault cryptographic operation failed: {0}")]
    Cryptography(&'static str),
    #[error("vault database failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("vault JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault filesystem failed: {0}")]
    Io(#[from] std::io::Error),
}
