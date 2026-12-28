use crate::{
    CredentialHandle, CredentialImportDisposition, CredentialImportReceipt, CredentialMaterial,
    CredentialOperationDisposition, CredentialOperationKind, CredentialOperationReceipt,
    CredentialRecord, CredentialStatus, PassphraseKdf, SecretValue, StagedCredentialImportProfile,
    VaultError, VaultMasterKey,
    crypto::{NONCE_BYTES, decrypt, derive_master_key, encrypt, keyed_fingerprint},
    staged::{StagedSecretClaim, StagedSourceSlot, claim_staged_secret},
    types::{valid_scope_text, validate_metadata},
};
use local_ai_core::{ActionId, CredentialHandleId, CredentialId, Sha256Digest};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, Transaction, params};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
};
use uuid::Uuid;

const FORMAT_VERSION: i64 = 1;
const SCHEMA_VERSION: i64 = 3;
const KEY_CHECK_PLAINTEXT: &[u8] = b"local-ai-vault-key-check-v1";
const KEY_CHECK_AAD: &[u8] = b"local-ai-vault-header-v1";
const MAX_HANDLE_LIFETIME_MS: i64 = 30 * 24 * 60 * 60 * 1_000;
const MAX_HANDLE_RESOLUTIONS: u32 = 1_024;

struct HandleState {
    public: CredentialHandle,
    remaining: u32,
    revoked: bool,
}

struct StoredEnvelope {
    credential_id: CredentialId,
    version: u64,
    service: String,
    purpose: String,
    created_at_ms: i64,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    ciphertext_sha256: Sha256Digest,
}

#[derive(Clone)]
struct StoredCredentialImport {
    import_id: Uuid,
    source_path_sha256: Sha256Digest,
    profile_sha256: Sha256Digest,
    secret_fingerprint: [u8; 32],
    credential_id: CredentialId,
    credential_version: u64,
    credential_current_version: u64,
    credential_status: CredentialStatus,
    source_bytes: u64,
    imported_at_ms: i64,
    consumed_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StagedImportPoint {
    AfterVaultCommit,
    AfterSourceConsumption,
}

pub struct CredentialVault {
    connection: Connection,
    key: VaultMasterKey,
    handles: BTreeMap<CredentialHandleId, HandleState>,
}

impl CredentialVault {
    /// Whether this runtime owns any handle that can be explicitly revoked.
    /// Includes already revoked handles because revocation is idempotent.
    #[must_use]
    pub fn has_known_handles(&self) -> bool {
        !self.handles.is_empty()
    }

    /// Non-secret identities owned by this process, including revoked handles.
    /// This does not resolve, consume, extend or grant access to any handle.
    #[must_use]
    pub fn known_handle_ids(&self) -> Vec<CredentialHandleId> {
        self.handles.keys().copied().collect()
    }

    pub fn create_with_key(
        path: impl AsRef<Path>,
        key: VaultMasterKey,
    ) -> Result<Self, VaultError> {
        Self::create_internal(path.as_ref(), key, None)
    }

    pub fn create_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &SecretValue,
    ) -> Result<Self, VaultError> {
        let parameters = PassphraseKdf::rfc_9106_low_memory()?;
        let key = derive_master_key(passphrase, &parameters)?;
        Self::create_internal(path.as_ref(), key, Some(&parameters))
    }

    pub fn open_with_key(path: impl AsRef<Path>, key: VaultMasterKey) -> Result<Self, VaultError> {
        let mut connection = open_existing(path.as_ref())?;
        configure_connection(&connection)?;
        verify_header(&connection, &key)?;
        apply_schema_migrations(&mut connection)?;
        Ok(Self {
            connection,
            key,
            handles: BTreeMap::new(),
        })
    }

    pub fn open_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &SecretValue,
    ) -> Result<Self, VaultError> {
        let mut connection = open_existing(path.as_ref())?;
        configure_connection(&connection)?;
        let parameters = read_passphrase_kdf(&connection)?.ok_or(VaultError::WrongKey)?;
        let key = derive_master_key(passphrase, &parameters)?;
        verify_header(&connection, &key)?;
        apply_schema_migrations(&mut connection)?;
        Ok(Self {
            connection,
            key,
            handles: BTreeMap::new(),
        })
    }

    fn create_internal(
        path: &Path,
        key: VaultMasterKey,
        passphrase_kdf: Option<&PassphraseKdf>,
    ) -> Result<Self, VaultError> {
        create_private_file(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure_connection(&connection)?;
        create_schema(&connection)?;
        let check = encrypt(&key, KEY_CHECK_PLAINTEXT, KEY_CHECK_AAD)?;
        let kdf_json = passphrase_kdf.map(serde_json::to_string).transpose()?;
        connection.execute(
            "INSERT INTO vault_header(
                singleton, format_version, kdf_json, key_check_nonce, key_check_ciphertext
             ) VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                FORMAT_VERSION,
                kdf_json,
                check.nonce.as_slice(),
                check.ciphertext
            ],
        )?;
        Ok(Self {
            connection,
            key,
            handles: BTreeMap::new(),
        })
    }

    pub fn put(
        &mut self,
        service: &str,
        purpose: &str,
        material: &CredentialMaterial,
        now_ms: i64,
    ) -> Result<CredentialRecord, VaultError> {
        validate_metadata(service, purpose)?;
        validate_timestamp(now_ms)?;
        let credential_id = CredentialId::new();
        let version = 1_u64;
        let encoded = material.encode()?;
        let aad = credential_aad(credential_id, version, service, purpose, now_ms)?;
        let encrypted = encrypt(&self.key, &encoded, &aad)?;
        let ciphertext_sha256 = Sha256Digest::hash(&encrypted.ciphertext);
        let transaction = self.connection.transaction()?;
        insert_version(
            &transaction,
            credential_id,
            version,
            service,
            purpose,
            now_ms,
            &encrypted.nonce,
            &encrypted.ciphertext,
            ciphertext_sha256,
        )?;
        transaction.execute(
            "INSERT INTO credential_heads(
                credential_id, current_version, status, updated_at_ms
             ) VALUES (?1, ?2, 'active', ?3)",
            params![credential_id.to_string(), version_to_sql(version)?, now_ms],
        )?;
        transaction.commit()?;
        Ok(CredentialRecord {
            credential_id,
            version,
            service: service.to_owned(),
            purpose: purpose.to_owned(),
            status: CredentialStatus::Active,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            ciphertext_sha256,
        })
    }

    /// Encrypt one credential at most once for an exact controller action.
    ///
    /// The immutable operation receipt and encrypted credential are committed
    /// together. Reusing the action with any changed intent fails closed.
    pub fn put_once(
        &mut self,
        action_id: ActionId,
        arguments_sha256: Sha256Digest,
        service: &str,
        purpose: &str,
        material: &CredentialMaterial,
        now_ms: i64,
    ) -> Result<(CredentialRecord, CredentialOperationDisposition), VaultError> {
        validate_operation_identity(action_id, arguments_sha256, now_ms)?;
        validate_metadata(service, purpose)?;
        let encoded = material.encode()?;
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(operation) = credential_operation_for_action(&transaction, action_id)? {
            validate_operation_replay(
                &operation,
                CredentialOperationKind::Generate,
                arguments_sha256,
                now_ms,
            )?;
            let record = credential_record_at_version(
                &transaction,
                operation.credential_id,
                operation.credential_version,
            )?;
            if record.service != service
                || record.purpose != purpose
                || record.created_at_ms != now_ms
            {
                return Err(VaultError::CredentialOperationConflict);
            }
            transaction.commit()?;
            return Ok((record, CredentialOperationDisposition::Replayed));
        }

        let credential_id = CredentialId::new();
        let version = 1_u64;
        let aad = credential_aad(credential_id, version, service, purpose, now_ms)?;
        let encrypted = encrypt(&self.key, &encoded, &aad)?;
        let ciphertext_sha256 = Sha256Digest::hash(&encrypted.ciphertext);
        insert_version(
            &transaction,
            credential_id,
            version,
            service,
            purpose,
            now_ms,
            &encrypted.nonce,
            &encrypted.ciphertext,
            ciphertext_sha256,
        )?;
        transaction.execute(
            "INSERT INTO credential_heads(
                credential_id, current_version, status, updated_at_ms
             ) VALUES (?1, ?2, 'active', ?3)",
            params![credential_id.to_string(), version_to_sql(version)?, now_ms],
        )?;
        insert_credential_operation(
            &transaction,
            &CredentialOperationReceipt {
                action_id,
                kind: CredentialOperationKind::Generate,
                arguments_sha256,
                credential_id,
                credential_version: version,
                completed_at_ms: now_ms,
            },
        )?;
        transaction.commit()?;
        Ok((
            CredentialRecord {
                credential_id,
                version,
                service: service.to_owned(),
                purpose: purpose.to_owned(),
                status: CredentialStatus::Active,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                ciphertext_sha256,
            },
            CredentialOperationDisposition::Executed,
        ))
    }

    /// Return one immutable controller-operation receipt without decrypting
    /// credential material.
    pub fn completed_operation(
        &self,
        action_id: ActionId,
    ) -> Result<Option<CredentialOperationReceipt>, VaultError> {
        if !action_id.is_v7() {
            return Err(VaultError::CredentialOperationConflict);
        }
        credential_operation_for_action(&self.connection, action_id)
    }

    /// Return the immutable credential version named by an operation receipt.
    pub fn credential_version_record(
        &self,
        credential_id: CredentialId,
        version: u64,
    ) -> Result<CredentialRecord, VaultError> {
        let record = credential_record_at_version(&self.connection, credential_id, version)?;
        let envelope = self.load_envelope(credential_id, version)?;
        drop(decrypt_envelope(&self.key, &envelope)?);
        Ok(record)
    }

    /// Claim one owner-private staged secret, durably encrypt it exactly once,
    /// consume the source, and append a non-secret consumption marker.
    ///
    /// A crash between the `SQLite` commit and source removal leaves the claimed
    /// file available for an exact replay. A crash after removal but before the
    /// consumption marker is reconciled from the pending import row on the next
    /// call. The plaintext and its keyed fingerprint are never returned.
    pub fn import_staged_field(
        &mut self,
        source: impl AsRef<Path>,
        profile: &StagedCredentialImportProfile,
        now_ms: i64,
    ) -> Result<CredentialImportReceipt, VaultError> {
        self.import_staged_field_with_fault(source.as_ref(), profile, now_ms, |_| Ok(()))
    }

    #[allow(clippy::too_many_lines)]
    fn import_staged_field_with_fault<F>(
        &mut self,
        source: &Path,
        profile: &StagedCredentialImportProfile,
        now_ms: i64,
        mut inject: F,
    ) -> Result<CredentialImportReceipt, VaultError>
    where
        F: FnMut(StagedImportPoint) -> Result<(), VaultError>,
    {
        validate_timestamp(now_ms)?;
        match claim_staged_secret(source, profile)? {
            StagedSecretClaim::Missing(slot) => {
                self.reconcile_missing_staged_source(&slot, profile, now_ms)
            }
            StagedSecretClaim::Present(mut claim) => {
                let secret = claim
                    .secret
                    .as_ref()
                    .ok_or(VaultError::InvalidStagedImportState)?;
                let secret_fingerprint = keyed_fingerprint(
                    &self.key,
                    b"local-ai:credential-import-fingerprint:v1",
                    secret.expose(),
                );
                let transaction = self
                    .connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let imports =
                    credential_imports_for_source(&transaction, claim.source_path_sha256)?;
                let pending = imports
                    .iter()
                    .filter(|candidate| candidate.consumed_at_ms.is_none())
                    .collect::<Vec<_>>();
                if pending.len() > 1 {
                    return Err(VaultError::InvalidStagedImportState);
                }

                let (stored, disposition) = if let Some(stored) = pending.first() {
                    validate_import_match(
                        stored,
                        claim.profile_sha256,
                        secret_fingerprint,
                        claim.source_bytes,
                    )?;
                    ((*stored).clone(), CredentialImportDisposition::Resumed)
                } else {
                    let matching = imports
                        .iter()
                        .filter(|candidate| {
                            candidate.profile_sha256 == claim.profile_sha256
                                && candidate.secret_fingerprint == secret_fingerprint
                                && candidate.source_bytes == claim.source_bytes
                        })
                        .collect::<Vec<_>>();
                    if matching.len() > 1 {
                        return Err(VaultError::InvalidStagedImportState);
                    }
                    if let Some(stored) = matching.first() {
                        validate_import_association(stored)?;
                        ((*stored).clone(), CredentialImportDisposition::Replayed)
                    } else {
                        let material = CredentialMaterial::new(BTreeMap::from([(
                            profile.field.clone(),
                            claim
                                .secret
                                .take()
                                .ok_or(VaultError::InvalidStagedImportState)?,
                        )]))?;
                        let credential_id = CredentialId::new();
                        let credential_version = 1_u64;
                        let encoded = material.encode()?;
                        let aad = credential_aad(
                            credential_id,
                            credential_version,
                            &profile.service,
                            &profile.purpose,
                            now_ms,
                        )?;
                        let encrypted = encrypt(&self.key, &encoded, &aad)?;
                        let ciphertext_sha256 = Sha256Digest::hash(&encrypted.ciphertext);
                        insert_version(
                            &transaction,
                            credential_id,
                            credential_version,
                            &profile.service,
                            &profile.purpose,
                            now_ms,
                            &encrypted.nonce,
                            &encrypted.ciphertext,
                            ciphertext_sha256,
                        )?;
                        transaction.execute(
                            "INSERT INTO credential_heads(
                                credential_id, current_version, status, updated_at_ms
                             ) VALUES (?1, ?2, 'active', ?3)",
                            params![
                                credential_id.to_string(),
                                version_to_sql(credential_version)?,
                                now_ms,
                            ],
                        )?;
                        let stored = StoredCredentialImport {
                            import_id: Uuid::now_v7(),
                            source_path_sha256: claim.source_path_sha256,
                            profile_sha256: claim.profile_sha256,
                            secret_fingerprint,
                            credential_id,
                            credential_version,
                            credential_current_version: credential_version,
                            credential_status: CredentialStatus::Active,
                            source_bytes: claim.source_bytes,
                            imported_at_ms: now_ms,
                            consumed_at_ms: None,
                        };
                        insert_credential_import(&transaction, &stored)?;
                        let disposition = if claim.resumed {
                            CredentialImportDisposition::Resumed
                        } else {
                            CredentialImportDisposition::Imported
                        };
                        (stored, disposition)
                    }
                };
                transaction.commit()?;
                inject(StagedImportPoint::AfterVaultCommit)?;
                self.verify_credential_import(&stored, profile)?;
                claim.consume()?;
                inject(StagedImportPoint::AfterSourceConsumption)?;
                let consumed_at_ms = record_import_consumption(
                    &self.connection,
                    stored.import_id,
                    stored.imported_at_ms,
                    now_ms,
                )?;
                self.import_receipt(&stored, disposition, consumed_at_ms, profile)
            }
        }
    }

    fn reconcile_missing_staged_source(
        &self,
        slot: &StagedSourceSlot,
        profile: &StagedCredentialImportProfile,
        now_ms: i64,
    ) -> Result<CredentialImportReceipt, VaultError> {
        let imports = credential_imports_for_source(&self.connection, slot.source_path_sha256)?;
        let pending = imports
            .iter()
            .filter(|candidate| candidate.consumed_at_ms.is_none())
            .collect::<Vec<_>>();
        let stored = match pending.as_slice() {
            [stored] => *stored,
            [] => imports
                .iter()
                .rev()
                .find(|candidate| {
                    candidate.profile_sha256 == slot.profile_sha256
                        && candidate.consumed_at_ms.is_some()
                })
                .ok_or(VaultError::StagedSourceMissing)?,
            _ => return Err(VaultError::InvalidStagedImportState),
        };
        if stored.profile_sha256 != slot.profile_sha256 {
            return Err(VaultError::StagedSourceConflict);
        }
        validate_import_association(stored)?;
        self.verify_credential_import(stored, profile)?;
        let (disposition, consumed_at_ms) = if let Some(consumed_at_ms) = stored.consumed_at_ms {
            (CredentialImportDisposition::Replayed, consumed_at_ms)
        } else {
            (
                CredentialImportDisposition::ReconciledMissingSource,
                record_import_consumption(
                    &self.connection,
                    stored.import_id,
                    stored.imported_at_ms,
                    now_ms,
                )?,
            )
        };
        self.import_receipt(stored, disposition, consumed_at_ms, profile)
    }

    fn import_receipt(
        &self,
        stored: &StoredCredentialImport,
        disposition: CredentialImportDisposition,
        consumed_at_ms: i64,
        profile: &StagedCredentialImportProfile,
    ) -> Result<CredentialImportReceipt, VaultError> {
        if stored
            .consumed_at_ms
            .is_some_and(|prior| prior != consumed_at_ms)
            || consumed_at_ms < stored.imported_at_ms
        {
            return Err(VaultError::InvalidStagedImportState);
        }
        let credential = self.current_record(stored.credential_id)?;
        if credential.version != stored.credential_version
            || stored.credential_current_version != stored.credential_version
            || stored.credential_status != CredentialStatus::Active
            || credential.status != CredentialStatus::Active
            || credential.service != profile.service
            || credential.purpose != profile.purpose
        {
            return Err(VaultError::InvalidStagedImportState);
        }
        Ok(CredentialImportReceipt {
            import_id: stored.import_id,
            disposition,
            source_path_sha256: stored.source_path_sha256,
            source_bytes: stored.source_bytes,
            imported_at_ms: stored.imported_at_ms,
            consumed_at_ms,
            credential,
        })
    }

    fn verify_credential_import(
        &self,
        stored: &StoredCredentialImport,
        profile: &StagedCredentialImportProfile,
    ) -> Result<(), VaultError> {
        validate_import_association(stored)?;
        let credential = self.current_record(stored.credential_id)?;
        if credential.version != stored.credential_version
            || credential.status != CredentialStatus::Active
            || credential.service != profile.service
            || credential.purpose != profile.purpose
        {
            return Err(VaultError::InvalidStagedImportState);
        }
        let envelope = self.load_envelope(stored.credential_id, stored.credential_version)?;
        let material = decrypt_envelope(&self.key, &envelope)?;
        let secret = material
            .get(&profile.field)
            .ok_or(VaultError::InvalidStagedImportState)?;
        let fingerprint = keyed_fingerprint(
            &self.key,
            b"local-ai:credential-import-fingerprint:v1",
            secret.expose(),
        );
        if fingerprint != stored.secret_fingerprint
            || u64::try_from(secret.expose().len())
                .map_err(|_| VaultError::InvalidStagedImportState)?
                != stored.source_bytes
        {
            return Err(VaultError::InvalidStagedImportState);
        }
        Ok(())
    }

    pub fn replace(
        &mut self,
        credential_id: CredentialId,
        expected_version: u64,
        service: &str,
        purpose: &str,
        material: &CredentialMaterial,
        now_ms: i64,
    ) -> Result<CredentialRecord, VaultError> {
        validate_metadata(service, purpose)?;
        validate_timestamp(now_ms)?;
        let current = self.current_record(credential_id)?;
        if current.status == CredentialStatus::Revoked {
            return Err(VaultError::CredentialRevoked);
        }
        if current.version != expected_version {
            return Err(VaultError::CredentialChanged);
        }
        let version = expected_version
            .checked_add(1)
            .ok_or(VaultError::CredentialChanged)?;
        let encoded = material.encode()?;
        let aad = credential_aad(credential_id, version, service, purpose, now_ms)?;
        let encrypted = encrypt(&self.key, &encoded, &aad)?;
        let ciphertext_sha256 = Sha256Digest::hash(&encrypted.ciphertext);
        let transaction = self.connection.transaction()?;
        insert_version(
            &transaction,
            credential_id,
            version,
            service,
            purpose,
            now_ms,
            &encrypted.nonce,
            &encrypted.ciphertext,
            ciphertext_sha256,
        )?;
        let changed = transaction.execute(
            "UPDATE credential_heads
             SET current_version = ?1, updated_at_ms = ?2
             WHERE credential_id = ?3 AND current_version = ?4 AND status = 'active'",
            params![
                version_to_sql(version)?,
                now_ms,
                credential_id.to_string(),
                version_to_sql(expected_version)?
            ],
        )?;
        if changed != 1 {
            return Err(VaultError::CredentialChanged);
        }
        transaction.commit()?;
        Ok(CredentialRecord {
            credential_id,
            version,
            service: service.to_owned(),
            purpose: purpose.to_owned(),
            status: CredentialStatus::Active,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            ciphertext_sha256,
        })
    }

    pub fn revoke(
        &mut self,
        credential_id: CredentialId,
        expected_version: u64,
        now_ms: i64,
    ) -> Result<(), VaultError> {
        validate_timestamp(now_ms)?;
        let changed = self.connection.execute(
            "UPDATE credential_heads
             SET status = 'revoked', updated_at_ms = ?1
             WHERE credential_id = ?2 AND current_version = ?3 AND status = 'active'",
            params![
                now_ms,
                credential_id.to_string(),
                version_to_sql(expected_version)?
            ],
        )?;
        if changed != 1 {
            let current = self.current_record(credential_id)?;
            return if current.status == CredentialStatus::Revoked {
                Err(VaultError::CredentialRevoked)
            } else {
                Err(VaultError::CredentialChanged)
            };
        }
        Ok(())
    }

    /// Revoke one exact credential version at most once for a controller
    /// action, committing the mutation and immutable operation receipt in the
    /// same transaction.
    pub fn revoke_once(
        &mut self,
        action_id: ActionId,
        arguments_sha256: Sha256Digest,
        credential_id: CredentialId,
        expected_version: u64,
        now_ms: i64,
    ) -> Result<CredentialOperationDisposition, VaultError> {
        validate_operation_identity(action_id, arguments_sha256, now_ms)?;
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(operation) = credential_operation_for_action(&transaction, action_id)? {
            validate_operation_replay(
                &operation,
                CredentialOperationKind::Revoke,
                arguments_sha256,
                now_ms,
            )?;
            if operation.credential_id != credential_id
                || operation.credential_version != expected_version
            {
                return Err(VaultError::CredentialOperationConflict);
            }
            let status = credential_head_status(&transaction, credential_id, expected_version)?;
            if status != CredentialStatus::Revoked {
                return Err(VaultError::CredentialOperationConflict);
            }
            transaction.commit()?;
            return Ok(CredentialOperationDisposition::Replayed);
        }

        let changed = transaction.execute(
            "UPDATE credential_heads
             SET status = 'revoked', updated_at_ms = ?1
             WHERE credential_id = ?2 AND current_version = ?3 AND status = 'active'",
            params![
                now_ms,
                credential_id.to_string(),
                version_to_sql(expected_version)?
            ],
        )?;
        if changed != 1 {
            let current = current_record_from_connection(&transaction, credential_id)?;
            return if current.status == CredentialStatus::Revoked {
                Err(VaultError::CredentialRevoked)
            } else {
                Err(VaultError::CredentialChanged)
            };
        }
        insert_credential_operation(
            &transaction,
            &CredentialOperationReceipt {
                action_id,
                kind: CredentialOperationKind::Revoke,
                arguments_sha256,
                credential_id,
                credential_version: expected_version,
                completed_at_ms: now_ms,
            },
        )?;
        transaction.commit()?;
        Ok(CredentialOperationDisposition::Executed)
    }

    pub fn list(&self) -> Result<Vec<CredentialRecord>, VaultError> {
        let mut statement = self.connection.prepare(
            "SELECT v.credential_id, v.version, v.service, v.purpose,
                    h.status, v.created_at_ms, h.updated_at_ms, v.ciphertext_sha256
             FROM credential_heads h
             JOIN credential_versions v
               ON v.credential_id = h.credential_id AND v.version = h.current_version
             ORDER BY v.credential_id",
        )?;
        let rows = statement.query_map([], record_from_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(VaultError::from)
    }

    pub fn issue_handle(
        &mut self,
        credential_id: CredentialId,
        adapter: &str,
        operation: &str,
        now_ms: i64,
        expires_at_ms: i64,
        maximum_resolutions: u32,
    ) -> Result<CredentialHandle, VaultError> {
        if !valid_scope_text(adapter, 128)
            || !valid_scope_text(operation, 128)
            || now_ms < 0
            || expires_at_ms <= now_ms
            || expires_at_ms.saturating_sub(now_ms) > MAX_HANDLE_LIFETIME_MS
            || maximum_resolutions == 0
            || maximum_resolutions > MAX_HANDLE_RESOLUTIONS
        {
            return Err(VaultError::InvalidMetadata);
        }
        let record = self.current_record(credential_id)?;
        if record.status == CredentialStatus::Revoked {
            return Err(VaultError::CredentialRevoked);
        }
        let handle = CredentialHandle {
            handle_id: CredentialHandleId::new(),
            credential_id,
            credential_version: record.version,
            adapter: adapter.to_owned(),
            operation: operation.to_owned(),
            issued_at_ms: now_ms,
            expires_at_ms,
            maximum_resolutions,
        };
        self.handles.insert(
            handle.handle_id,
            HandleState {
                public: handle.clone(),
                remaining: maximum_resolutions,
                revoked: false,
            },
        );
        Ok(handle)
    }

    pub fn resolve(
        &mut self,
        handle_id: CredentialHandleId,
        adapter: &str,
        operation: &str,
        now_ms: i64,
    ) -> Result<CredentialMaterial, VaultError> {
        let material = self.resolve_unconsumed(handle_id, adapter, operation, now_ms)?;
        self.consume_handle(handle_id)?;
        Ok(material)
    }

    pub fn resolve_field(
        &mut self,
        handle_id: CredentialHandleId,
        adapter: &str,
        operation: &str,
        field: &str,
        now_ms: i64,
    ) -> Result<SecretValue, VaultError> {
        let mut material = self.resolve_unconsumed(handle_id, adapter, operation, now_ms)?;
        let value = material
            .take(field)
            .ok_or(VaultError::CredentialFieldNotFound)?;
        self.consume_handle(handle_id)?;
        Ok(value)
    }

    pub fn replace_field(
        &mut self,
        handle_id: CredentialHandleId,
        adapter: &str,
        operation: &str,
        field: &str,
        value: SecretValue,
        now_ms: i64,
    ) -> Result<CredentialRecord, VaultError> {
        let mut material = self.resolve_unconsumed(handle_id, adapter, operation, now_ms)?;
        material.replace_existing(field, value)?;
        let handle = self
            .handles
            .get(&handle_id)
            .ok_or(VaultError::HandleNotFound)?
            .public
            .clone();
        let current = self.current_record(handle.credential_id)?;
        let record = self.replace(
            handle.credential_id,
            handle.credential_version,
            &current.service,
            &current.purpose,
            &material,
            now_ms,
        )?;
        self.consume_handle(handle_id)?;
        Ok(record)
    }

    fn resolve_unconsumed(
        &self,
        handle_id: CredentialHandleId,
        adapter: &str,
        operation: &str,
        now_ms: i64,
    ) -> Result<CredentialMaterial, VaultError> {
        let handle = self
            .handles
            .get(&handle_id)
            .ok_or(VaultError::HandleNotFound)?;
        if handle.revoked {
            return Err(VaultError::HandleNotFound);
        }
        if handle.public.adapter != adapter || handle.public.operation != operation {
            return Err(VaultError::HandleScopeMismatch);
        }
        if now_ms < handle.public.issued_at_ms || now_ms >= handle.public.expires_at_ms {
            return Err(VaultError::HandleExpired);
        }
        if handle.remaining == 0 {
            return Err(VaultError::HandleExhausted);
        }
        let public = handle.public.clone();
        let current = self.current_record(public.credential_id)?;
        if current.status == CredentialStatus::Revoked {
            return Err(VaultError::CredentialRevoked);
        }
        if current.version != public.credential_version {
            return Err(VaultError::CredentialChanged);
        }
        let envelope = self.load_envelope(public.credential_id, public.credential_version)?;
        decrypt_envelope(&self.key, &envelope)
    }

    fn consume_handle(&mut self, handle_id: CredentialHandleId) -> Result<(), VaultError> {
        let state = self
            .handles
            .get_mut(&handle_id)
            .ok_or(VaultError::HandleNotFound)?;
        state.remaining = state.remaining.saturating_sub(1);
        Ok(())
    }

    pub fn revoke_handle(&mut self, handle_id: CredentialHandleId) -> Result<(), VaultError> {
        let state = self
            .handles
            .get_mut(&handle_id)
            .ok_or(VaultError::HandleNotFound)?;
        state.revoked = true;
        Ok(())
    }

    fn current_record(&self, credential_id: CredentialId) -> Result<CredentialRecord, VaultError> {
        current_record_from_connection(&self.connection, credential_id)
    }

    fn load_envelope(
        &self,
        credential_id: CredentialId,
        version: u64,
    ) -> Result<StoredEnvelope, VaultError> {
        self.connection
            .query_row(
                "SELECT credential_id, version, service, purpose, created_at_ms,
                        nonce, ciphertext, ciphertext_sha256
                 FROM credential_versions
                 WHERE credential_id = ?1 AND version = ?2",
                params![credential_id.to_string(), version_to_sql(version)?],
                |row| {
                    Ok(StoredEnvelope {
                        credential_id: parse_credential_id(&row.get::<_, String>(0)?)?,
                        version: version_from_row(row, 1)?,
                        service: row.get(2)?,
                        purpose: row.get(3)?,
                        created_at_ms: row.get(4)?,
                        nonce: row.get(5)?,
                        ciphertext: row.get(6)?,
                        ciphertext_sha256: parse_digest(row.get::<_, Vec<u8>>(7)?)?,
                    })
                },
            )
            .optional()?
            .ok_or(VaultError::CredentialNotFound)
    }
}

fn create_schema(connection: &Connection) -> Result<(), VaultError> {
    connection.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE vault_header(
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            format_version INTEGER NOT NULL CHECK(format_version = 1),
            kdf_json TEXT,
            key_check_nonce BLOB NOT NULL CHECK(length(key_check_nonce) = 24),
            key_check_ciphertext BLOB NOT NULL CHECK(length(key_check_ciphertext) >= 16)
         ) STRICT;
         CREATE TABLE credential_versions(
            credential_id TEXT NOT NULL,
            version INTEGER NOT NULL CHECK(version > 0),
            service TEXT NOT NULL CHECK(length(service) BETWEEN 1 AND 128),
            purpose TEXT NOT NULL CHECK(length(purpose) BETWEEN 1 AND 512),
            created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
            nonce BLOB NOT NULL CHECK(length(nonce) = 24),
            ciphertext BLOB NOT NULL CHECK(length(ciphertext) BETWEEN 17 AND 2097168),
            ciphertext_sha256 BLOB NOT NULL CHECK(length(ciphertext_sha256) = 32),
            PRIMARY KEY(credential_id, version)
         ) STRICT;
         CREATE TABLE credential_heads(
            credential_id TEXT PRIMARY KEY,
            current_version INTEGER NOT NULL CHECK(current_version > 0),
            status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
            updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            FOREIGN KEY(credential_id, current_version)
                REFERENCES credential_versions(credential_id, version)
         ) STRICT;
         CREATE TRIGGER credential_versions_no_update
         BEFORE UPDATE ON credential_versions
         BEGIN SELECT RAISE(ABORT, 'credential versions are immutable'); END;
         CREATE TRIGGER credential_versions_no_delete
         BEFORE DELETE ON credential_versions
         BEGIN SELECT RAISE(ABORT, 'credential versions are immutable'); END;
         CREATE TABLE credential_imports(
            import_id TEXT PRIMARY KEY,
            source_path_sha256 BLOB NOT NULL CHECK(length(source_path_sha256) = 32),
            profile_sha256 BLOB NOT NULL CHECK(length(profile_sha256) = 32),
            secret_fingerprint BLOB NOT NULL CHECK(length(secret_fingerprint) = 32),
            credential_id TEXT NOT NULL,
            credential_version INTEGER NOT NULL CHECK(credential_version > 0),
            source_bytes INTEGER NOT NULL CHECK(source_bytes > 0),
            imported_at_ms INTEGER NOT NULL CHECK(imported_at_ms >= 0),
            UNIQUE(source_path_sha256, profile_sha256, secret_fingerprint),
            FOREIGN KEY(credential_id, credential_version)
                REFERENCES credential_versions(credential_id, version)
         ) STRICT;
         CREATE INDEX credential_imports_by_source
             ON credential_imports(source_path_sha256, imported_at_ms);
         CREATE TABLE credential_import_consumptions(
            import_id TEXT PRIMARY KEY REFERENCES credential_imports(import_id),
            consumed_at_ms INTEGER NOT NULL CHECK(consumed_at_ms >= 0)
         ) STRICT, WITHOUT ROWID;
         CREATE TRIGGER credential_imports_no_update
         BEFORE UPDATE ON credential_imports
         BEGIN SELECT RAISE(ABORT, 'credential imports are immutable'); END;
         CREATE TRIGGER credential_imports_no_delete
         BEFORE DELETE ON credential_imports
         BEGIN SELECT RAISE(ABORT, 'credential imports are immutable'); END;
         CREATE TRIGGER credential_import_consumptions_no_update
         BEFORE UPDATE ON credential_import_consumptions
         BEGIN SELECT RAISE(ABORT, 'credential import consumptions are immutable'); END;
         CREATE TRIGGER credential_import_consumptions_no_delete
         BEFORE DELETE ON credential_import_consumptions
         BEGIN SELECT RAISE(ABORT, 'credential import consumptions are immutable'); END;
         CREATE TABLE credential_operations(
            action_id TEXT PRIMARY KEY,
            operation_kind TEXT NOT NULL CHECK(operation_kind IN ('generate', 'revoke')),
            arguments_sha256 BLOB NOT NULL CHECK(length(arguments_sha256) = 32),
            credential_id TEXT NOT NULL,
            credential_version INTEGER NOT NULL CHECK(credential_version > 0),
            completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms >= 0),
            FOREIGN KEY(credential_id, credential_version)
                REFERENCES credential_versions(credential_id, version)
         ) STRICT, WITHOUT ROWID;
         CREATE TRIGGER credential_operations_no_update
         BEFORE UPDATE ON credential_operations
         BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
         CREATE TRIGGER credential_operations_no_delete
         BEFORE DELETE ON credential_operations
         BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
         PRAGMA user_version = 3;
         COMMIT;",
    )?;
    Ok(())
}

fn apply_schema_migrations(connection: &mut Connection) -> Result<(), VaultError> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        SCHEMA_VERSION => Ok(()),
        1 => {
            connection.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE credential_imports(
                    import_id TEXT PRIMARY KEY,
                    source_path_sha256 BLOB NOT NULL CHECK(length(source_path_sha256) = 32),
                    profile_sha256 BLOB NOT NULL CHECK(length(profile_sha256) = 32),
                    secret_fingerprint BLOB NOT NULL CHECK(length(secret_fingerprint) = 32),
                    credential_id TEXT NOT NULL,
                    credential_version INTEGER NOT NULL CHECK(credential_version > 0),
                    source_bytes INTEGER NOT NULL CHECK(source_bytes > 0),
                    imported_at_ms INTEGER NOT NULL CHECK(imported_at_ms >= 0),
                    UNIQUE(source_path_sha256, profile_sha256, secret_fingerprint),
                    FOREIGN KEY(credential_id, credential_version)
                        REFERENCES credential_versions(credential_id, version)
                 ) STRICT;
                 CREATE INDEX credential_imports_by_source
                     ON credential_imports(source_path_sha256, imported_at_ms);
                 CREATE TABLE credential_import_consumptions(
                    import_id TEXT PRIMARY KEY REFERENCES credential_imports(import_id),
                    consumed_at_ms INTEGER NOT NULL CHECK(consumed_at_ms >= 0)
                 ) STRICT, WITHOUT ROWID;
                 CREATE TRIGGER credential_imports_no_update
                 BEFORE UPDATE ON credential_imports
                 BEGIN SELECT RAISE(ABORT, 'credential imports are immutable'); END;
                 CREATE TRIGGER credential_imports_no_delete
                 BEFORE DELETE ON credential_imports
                 BEGIN SELECT RAISE(ABORT, 'credential imports are immutable'); END;
                 CREATE TRIGGER credential_import_consumptions_no_update
                 BEFORE UPDATE ON credential_import_consumptions
                 BEGIN SELECT RAISE(ABORT, 'credential import consumptions are immutable'); END;
                 CREATE TRIGGER credential_import_consumptions_no_delete
                 BEFORE DELETE ON credential_import_consumptions
                 BEGIN SELECT RAISE(ABORT, 'credential import consumptions are immutable'); END;
                 CREATE TABLE credential_operations(
                    action_id TEXT PRIMARY KEY,
                    operation_kind TEXT NOT NULL CHECK(operation_kind IN ('generate', 'revoke')),
                    arguments_sha256 BLOB NOT NULL CHECK(length(arguments_sha256) = 32),
                    credential_id TEXT NOT NULL,
                    credential_version INTEGER NOT NULL CHECK(credential_version > 0),
                    completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms >= 0),
                    FOREIGN KEY(credential_id, credential_version)
                        REFERENCES credential_versions(credential_id, version)
                 ) STRICT, WITHOUT ROWID;
                 CREATE TRIGGER credential_operations_no_update
                 BEFORE UPDATE ON credential_operations
                 BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
                 CREATE TRIGGER credential_operations_no_delete
                 BEFORE DELETE ON credential_operations
                 BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
                 PRAGMA user_version = 3;
                 COMMIT;",
            )?;
            Ok(())
        }
        2 => {
            connection.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE credential_operations(
                    action_id TEXT PRIMARY KEY,
                    operation_kind TEXT NOT NULL CHECK(operation_kind IN ('generate', 'revoke')),
                    arguments_sha256 BLOB NOT NULL CHECK(length(arguments_sha256) = 32),
                    credential_id TEXT NOT NULL,
                    credential_version INTEGER NOT NULL CHECK(credential_version > 0),
                    completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms >= 0),
                    FOREIGN KEY(credential_id, credential_version)
                        REFERENCES credential_versions(credential_id, version)
                 ) STRICT, WITHOUT ROWID;
                 CREATE TRIGGER credential_operations_no_update
                 BEFORE UPDATE ON credential_operations
                 BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
                 CREATE TRIGGER credential_operations_no_delete
                 BEFORE DELETE ON credential_operations
                 BEGIN SELECT RAISE(ABORT, 'credential operations are immutable'); END;
                 PRAGMA user_version = 3;
                 COMMIT;",
            )?;
            Ok(())
        }
        found => Err(VaultError::UnsupportedSchemaVersion { found }),
    }
}

fn configure_connection(connection: &Connection) -> Result<(), VaultError> {
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA trusted_schema = OFF;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

fn verify_header(connection: &Connection, key: &VaultMasterKey) -> Result<(), VaultError> {
    let header = connection
        .query_row(
            "SELECT format_version, key_check_nonce, key_check_ciphertext
             FROM vault_header WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or(VaultError::NotInitialized)?;
    if header.0 != FORMAT_VERSION {
        return Err(VaultError::NotInitialized);
    }
    let plaintext =
        decrypt(key, &header.1, &header.2, KEY_CHECK_AAD).map_err(|_| VaultError::WrongKey)?;
    if plaintext.as_slice() != KEY_CHECK_PLAINTEXT {
        return Err(VaultError::WrongKey);
    }
    Ok(())
}

fn read_passphrase_kdf(connection: &Connection) -> Result<Option<PassphraseKdf>, VaultError> {
    let encoded = connection
        .query_row(
            "SELECT kdf_json FROM vault_header WHERE singleton = 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or(VaultError::NotInitialized)?;
    encoded
        .map(|value| serde_json::from_str(&value).map_err(VaultError::from))
        .transpose()
}

#[allow(clippy::too_many_arguments)]
fn insert_version(
    transaction: &Transaction<'_>,
    credential_id: CredentialId,
    version: u64,
    service: &str,
    purpose: &str,
    created_at_ms: i64,
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
    ciphertext_sha256: Sha256Digest,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO credential_versions(
            credential_id, version, service, purpose, created_at_ms,
            nonce, ciphertext, ciphertext_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            credential_id.to_string(),
            version_to_sql(version)?,
            service,
            purpose,
            created_at_ms,
            nonce.as_slice(),
            ciphertext,
            ciphertext_sha256.as_bytes().as_slice()
        ],
    )?;
    Ok(())
}

fn insert_credential_operation(
    transaction: &Transaction<'_>,
    operation: &CredentialOperationReceipt,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO credential_operations(
            action_id, operation_kind, arguments_sha256, credential_id,
            credential_version, completed_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            operation.action_id.to_string(),
            credential_operation_kind_text(operation.kind),
            operation.arguments_sha256.as_bytes().as_slice(),
            operation.credential_id.to_string(),
            version_to_sql(operation.credential_version)?,
            operation.completed_at_ms,
        ],
    )?;
    Ok(())
}

fn credential_operation_for_action(
    connection: &Connection,
    action_id: ActionId,
) -> Result<Option<CredentialOperationReceipt>, VaultError> {
    let operation = connection
        .query_row(
            "SELECT action_id, operation_kind, arguments_sha256, credential_id,
                    credential_version, completed_at_ms
             FROM credential_operations WHERE action_id = ?1",
            [action_id.to_string()],
            |row| {
                Ok(CredentialOperationReceipt {
                    action_id: parse_action_id(&row.get::<_, String>(0)?)?,
                    kind: parse_credential_operation_kind(&row.get::<_, String>(1)?)?,
                    arguments_sha256: parse_digest(row.get::<_, Vec<u8>>(2)?)?,
                    credential_id: parse_credential_id(&row.get::<_, String>(3)?)?,
                    credential_version: version_from_row(row, 4)?,
                    completed_at_ms: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(VaultError::from)?;
    if operation.as_ref().is_some_and(|operation| {
        operation.action_id != action_id
            || !operation.action_id.is_v7()
            || !operation.credential_id.is_v7()
            || operation.arguments_sha256 == Sha256Digest::from_bytes([0_u8; 32])
            || operation.credential_version == 0
            || operation.completed_at_ms < 0
    }) {
        return Err(VaultError::CredentialOperationConflict);
    }
    Ok(operation)
}

fn credential_record_at_version(
    connection: &Connection,
    credential_id: CredentialId,
    version: u64,
) -> Result<CredentialRecord, VaultError> {
    connection
        .query_row(
            "SELECT credential_id, version, service, purpose, 'active',
                    created_at_ms, created_at_ms, ciphertext_sha256
             FROM credential_versions
             WHERE credential_id = ?1 AND version = ?2",
            params![credential_id.to_string(), version_to_sql(version)?],
            record_from_row,
        )
        .optional()?
        .ok_or(VaultError::CredentialOperationConflict)
}

fn current_record_from_connection(
    connection: &Connection,
    credential_id: CredentialId,
) -> Result<CredentialRecord, VaultError> {
    connection
        .query_row(
            "SELECT v.credential_id, v.version, v.service, v.purpose,
                    h.status, v.created_at_ms, h.updated_at_ms, v.ciphertext_sha256
             FROM credential_heads h
             JOIN credential_versions v
               ON v.credential_id = h.credential_id AND v.version = h.current_version
             WHERE h.credential_id = ?1",
            [credential_id.to_string()],
            record_from_row,
        )
        .optional()?
        .ok_or(VaultError::CredentialNotFound)
}

fn credential_head_status(
    connection: &Connection,
    credential_id: CredentialId,
    expected_version: u64,
) -> Result<CredentialStatus, VaultError> {
    connection
        .query_row(
            "SELECT status FROM credential_heads
             WHERE credential_id = ?1 AND current_version = ?2",
            params![credential_id.to_string(), version_to_sql(expected_version)?],
            |row| parse_status(&row.get::<_, String>(0)?),
        )
        .optional()?
        .ok_or(VaultError::CredentialOperationConflict)
}

fn validate_operation_identity(
    action_id: ActionId,
    arguments_sha256: Sha256Digest,
    completed_at_ms: i64,
) -> Result<(), VaultError> {
    validate_timestamp(completed_at_ms)?;
    if !action_id.is_v7() || arguments_sha256 == Sha256Digest::from_bytes([0_u8; 32]) {
        return Err(VaultError::CredentialOperationConflict);
    }
    Ok(())
}

fn validate_operation_replay(
    operation: &CredentialOperationReceipt,
    kind: CredentialOperationKind,
    arguments_sha256: Sha256Digest,
    completed_at_ms: i64,
) -> Result<(), VaultError> {
    if operation.kind != kind
        || operation.arguments_sha256 != arguments_sha256
        || operation.completed_at_ms != completed_at_ms
    {
        return Err(VaultError::CredentialOperationConflict);
    }
    Ok(())
}

const fn credential_operation_kind_text(kind: CredentialOperationKind) -> &'static str {
    match kind {
        CredentialOperationKind::Generate => "generate",
        CredentialOperationKind::Revoke => "revoke",
    }
}

fn parse_credential_operation_kind(value: &str) -> rusqlite::Result<CredentialOperationKind> {
    match value {
        "generate" => Ok(CredentialOperationKind::Generate),
        "revoke" => Ok(CredentialOperationKind::Revoke),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            invalid_data("invalid credential operation kind"),
        )),
    }
}

fn insert_credential_import(
    transaction: &Transaction<'_>,
    stored: &StoredCredentialImport,
) -> Result<(), VaultError> {
    transaction.execute(
        "INSERT INTO credential_imports(
            import_id, source_path_sha256, profile_sha256, secret_fingerprint,
            credential_id, credential_version, source_bytes, imported_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            stored.import_id.to_string(),
            stored.source_path_sha256.as_bytes().as_slice(),
            stored.profile_sha256.as_bytes().as_slice(),
            stored.secret_fingerprint.as_slice(),
            stored.credential_id.to_string(),
            version_to_sql(stored.credential_version)?,
            i64::try_from(stored.source_bytes).map_err(|_| VaultError::InvalidStagedImportState)?,
            stored.imported_at_ms,
        ],
    )?;
    Ok(())
}

fn credential_imports_for_source(
    connection: &Connection,
    source_path_sha256: Sha256Digest,
) -> Result<Vec<StoredCredentialImport>, VaultError> {
    let mut statement = connection.prepare(
        "SELECT i.import_id, i.source_path_sha256, i.profile_sha256,
                i.secret_fingerprint, i.credential_id, i.credential_version,
                h.current_version, h.status, i.source_bytes, i.imported_at_ms,
                c.consumed_at_ms
         FROM credential_imports i
         JOIN credential_heads h ON h.credential_id = i.credential_id
         LEFT JOIN credential_import_consumptions c ON c.import_id = i.import_id
         WHERE i.source_path_sha256 = ?1
         ORDER BY i.imported_at_ms, i.import_id",
    )?;
    let rows = statement.query_map([source_path_sha256.as_bytes().as_slice()], |row| {
        let import_id = Uuid::parse_str(&row.get::<_, String>(0)?).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        let source_bytes = row.get::<_, i64>(8)?;
        Ok(StoredCredentialImport {
            import_id,
            source_path_sha256: parse_digest(row.get::<_, Vec<u8>>(1)?)?,
            profile_sha256: parse_digest(row.get::<_, Vec<u8>>(2)?)?,
            secret_fingerprint: parse_fixed_digest(row.get::<_, Vec<u8>>(3)?, 3)?,
            credential_id: parse_credential_id(&row.get::<_, String>(4)?)?,
            credential_version: version_from_row(row, 5)?,
            credential_current_version: version_from_row(row, 6)?,
            credential_status: parse_status(&row.get::<_, String>(7)?)?,
            source_bytes: u64::try_from(source_bytes).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
            imported_at_ms: row.get(9)?,
            consumed_at_ms: row.get(10)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(VaultError::from)
}

fn validate_import_match(
    stored: &StoredCredentialImport,
    profile_sha256: Sha256Digest,
    secret_fingerprint: [u8; 32],
    source_bytes: u64,
) -> Result<(), VaultError> {
    if stored.profile_sha256 != profile_sha256
        || stored.secret_fingerprint != secret_fingerprint
        || stored.source_bytes != source_bytes
    {
        return Err(VaultError::StagedSourceConflict);
    }
    validate_import_association(stored)
}

fn validate_import_association(stored: &StoredCredentialImport) -> Result<(), VaultError> {
    if stored.credential_current_version != stored.credential_version
        || stored.credential_status != CredentialStatus::Active
    {
        return Err(VaultError::StagedSourceConflict);
    }
    Ok(())
}

fn record_import_consumption(
    connection: &Connection,
    import_id: Uuid,
    imported_at_ms: i64,
    consumed_at_ms: i64,
) -> Result<i64, VaultError> {
    if consumed_at_ms < imported_at_ms {
        return Err(VaultError::InvalidStagedImportState);
    }
    let prior = connection
        .query_row(
            "SELECT consumed_at_ms FROM credential_import_consumptions WHERE import_id = ?1",
            [import_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    if let Some(prior) = prior {
        return Ok(prior);
    }
    connection.execute(
        "INSERT INTO credential_import_consumptions(import_id, consumed_at_ms) VALUES (?1, ?2)",
        params![import_id.to_string(), consumed_at_ms],
    )?;
    Ok(consumed_at_ms)
}

fn parse_fixed_digest(value: Vec<u8>, index: usize) -> rusqlite::Result<[u8; 32]> {
    value.try_into().map_err(|_value: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Blob,
            invalid_data("invalid keyed fingerprint length"),
        )
    })
}

fn decrypt_envelope(
    key: &VaultMasterKey,
    envelope: &StoredEnvelope,
) -> Result<CredentialMaterial, VaultError> {
    if Sha256Digest::hash(&envelope.ciphertext) != envelope.ciphertext_sha256 {
        return Err(VaultError::InvalidCiphertext);
    }
    let aad = credential_aad(
        envelope.credential_id,
        envelope.version,
        &envelope.service,
        &envelope.purpose,
        envelope.created_at_ms,
    )?;
    CredentialMaterial::decode(decrypt(key, &envelope.nonce, &envelope.ciphertext, &aad)?)
}

fn credential_aad(
    credential_id: CredentialId,
    version: u64,
    service: &str,
    purpose: &str,
    created_at_ms: i64,
) -> Result<Vec<u8>, VaultError> {
    validate_metadata(service, purpose)?;
    validate_timestamp(created_at_ms)?;
    let mut aad = Vec::with_capacity(64 + service.len() + purpose.len());
    aad.extend_from_slice(b"local-ai-credential-v1\0");
    aad.extend_from_slice(credential_id.as_bytes());
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&created_at_ms.to_be_bytes());
    aad.extend_from_slice(
        &u16::try_from(service.len())
            .map_err(|_| VaultError::InvalidMetadata)?
            .to_be_bytes(),
    );
    aad.extend_from_slice(service.as_bytes());
    aad.extend_from_slice(
        &u16::try_from(purpose.len())
            .map_err(|_| VaultError::InvalidMetadata)?
            .to_be_bytes(),
    );
    aad.extend_from_slice(purpose.as_bytes());
    Ok(aad)
}

fn record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialRecord> {
    Ok(CredentialRecord {
        credential_id: parse_credential_id(&row.get::<_, String>(0)?)?,
        version: version_from_row(row, 1)?,
        service: row.get(2)?,
        purpose: row.get(3)?,
        status: parse_status(&row.get::<_, String>(4)?)?,
        created_at_ms: row.get(5)?,
        updated_at_ms: row.get(6)?,
        ciphertext_sha256: parse_digest(row.get::<_, Vec<u8>>(7)?)?,
    })
}

fn parse_credential_id(value: &str) -> rusqlite::Result<CredentialId> {
    Uuid::parse_str(value)
        .map(CredentialId::from_uuid)
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn parse_action_id(value: &str) -> rusqlite::Result<ActionId> {
    Uuid::parse_str(value)
        .map(ActionId::from_uuid)
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

fn parse_digest(value: Vec<u8>) -> rusqlite::Result<Sha256Digest> {
    let bytes: [u8; 32] = value.try_into().map_err(|value: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            value.len(),
            rusqlite::types::Type::Blob,
            invalid_data("invalid SHA-256 length"),
        )
    })?;
    Ok(Sha256Digest::from_bytes(bytes))
}

fn parse_status(value: &str) -> rusqlite::Result<CredentialStatus> {
    match value {
        "active" => Ok(CredentialStatus::Active),
        "revoked" => Ok(CredentialStatus::Revoked),
        _ => Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            invalid_data("invalid credential status"),
        )),
    }
}

fn version_to_sql(version: u64) -> Result<i64, VaultError> {
    i64::try_from(version).map_err(|_| VaultError::InvalidMetadata)
}

fn version_from_row(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let version = row.get::<_, i64>(index)?;
    u64::try_from(version).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn invalid_data(message: &'static str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message,
    ))
}

fn validate_timestamp(timestamp: i64) -> Result<(), VaultError> {
    if timestamp < 0 {
        Err(VaultError::InvalidMetadata)
    } else {
        Ok(())
    }
}

fn create_private_file(path: &Path) -> Result<(), VaultError> {
    if path.exists() {
        return Err(VaultError::AlreadyInitialized);
    }
    let parent = path.parent().ok_or(VaultError::InvalidMetadata)?;
    if !parent.is_dir() {
        return Err(VaultError::InvalidMetadata);
    }
    local_ai_host::private_fs::create_file(path, false)?.sync_all()?;
    local_ai_host::private_fs::sync_directory(parent)?;
    Ok(())
}

fn open_existing(path: &Path) -> Result<Connection, VaultError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultError::InvalidMetadata);
    }
    if !local_ai_host::private_fs::is_private(path)? {
        return Err(VaultError::InvalidMetadata);
    }
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

#[cfg(test)]
mod staged_import_fault_tests {
    use super::{CredentialVault, StagedImportPoint};
    use crate::{
        CredentialImportDisposition, StagedCredentialImportProfile, VaultError, VaultMasterKey,
    };
    use std::{
        io::Write as _,
        path::Path,
    };

    const SECRET: &[u8] = b"sk-or-v1-fixture-crash-recovery-abcdefghijklmnopqrstuvwxyz";

    fn profile() -> StagedCredentialImportProfile {
        StagedCredentialImportProfile {
            service: "openrouter.ai".to_owned(),
            purpose: "hosted model inference".to_owned(),
            field: "api_key".to_owned(),
            minimum_bytes: 32,
            maximum_bytes: 512,
            required_prefix: "sk-or-v1-".to_owned(),
            reject_ascii_control: true,
        }
    }

    fn fixture(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let inbox = root.join("owner-secret-inbox");
        local_ai_host::private_fs::create_directory(&inbox).expect("private inbox");
        let source = inbox.join("openrouter-api-key.pending");
        let mut file = local_ai_host::private_fs::create_file(&source, false).expect("staged source");
        file.write_all(SECRET).expect("write source");
        file.sync_all().expect("sync source");
        (source, root.join("credentials.sqlite3"))
    }

    #[test]
    fn crash_after_vault_commit_resumes_claim_without_duplicate_credential() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (source, vault_path) = fixture(directory.path());
        let mut vault =
            CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0xA1; 32]))
                .expect("vault");
        let result = vault.import_staged_field_with_fault(&source, &profile(), 100, |point| {
            if point == StagedImportPoint::AfterVaultCommit {
                Err(VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "injected after vault commit",
                )))
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            result,
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted
        ));
        let first_id = vault.list().expect("committed credential")[0].credential_id;
        assert!(!source.exists());
        assert!(
            source
                .parent()
                .expect("parent")
                .join(".openrouter-api-key.pending.importing")
                .exists()
        );
        drop(vault);

        let mut reopened =
            CredentialVault::open_with_key(&vault_path, VaultMasterKey::from_bytes([0xA1; 32]))
                .expect("reopen vault");
        let receipt = reopened
            .import_staged_field(&source, &profile(), 200)
            .expect("resume import");
        assert_eq!(receipt.disposition, CredentialImportDisposition::Resumed);
        assert_eq!(receipt.credential.credential_id, first_id);
        assert_eq!(reopened.list().expect("one credential").len(), 1);
        assert!(
            !source
                .parent()
                .expect("parent")
                .join(".openrouter-api-key.pending.importing")
                .exists()
        );
    }

    #[test]
    fn crash_after_source_removal_reconciles_missing_slot_without_duplicate() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (source, vault_path) = fixture(directory.path());
        let mut vault =
            CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0xA2; 32]))
                .expect("vault");
        let result = vault.import_staged_field_with_fault(&source, &profile(), 100, |point| {
            if point == StagedImportPoint::AfterSourceConsumption {
                Err(VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "injected after source consumption",
                )))
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            result,
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted
        ));
        let first_id = vault.list().expect("committed credential")[0].credential_id;
        assert!(!source.exists());
        drop(vault);

        let mut reopened =
            CredentialVault::open_with_key(&vault_path, VaultMasterKey::from_bytes([0xA2; 32]))
                .expect("reopen vault");
        let receipt = reopened
            .import_staged_field(&source, &profile(), 200)
            .expect("reconcile absent source");
        assert_eq!(
            receipt.disposition,
            CredentialImportDisposition::ReconciledMissingSource
        );
        assert_eq!(receipt.credential.credential_id, first_id);
        assert_eq!(reopened.list().expect("one credential").len(), 1);
    }
}
