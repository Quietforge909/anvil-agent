use super::{
    CredentialGenerateReceipt, CredentialGenerateRequest, generate_credential_once,
    retained_generated_credential,
};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{
    CapabilityName, CredentialHandleId, CredentialId, EgressPolicy, Locality, Sha256Digest,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use local_ai_vault::{
    CredentialHandle, CredentialOperationKind, CredentialRecord, CredentialStatus, CredentialVault,
    VaultError,
};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use super::generator::CredentialGenerationError;

pub const CREDENTIAL_GENERATE_TOOL: &str = "credential.generate";
pub const CREDENTIAL_LIST_TOOL: &str = "credential.list";
pub const CREDENTIAL_HANDLE_ISSUE_TOOL: &str = "credential.handle.issue";
pub const CREDENTIAL_REVOKE_TOOL: &str = "credential.revoke";
pub const CREDENTIAL_HANDLE_REVOKE_TOOL: &str = "credential.handle.revoke";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn credential_tool_registrations(
    identity: &CredentialToolIdentity,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    Ok(vec![
        registration::<CredentialGenerateRequest, CredentialGenerateReceipt>(
            identity,
            CREDENTIAL_GENERATE_TOOL,
            "Generate and encrypt account credentials",
            "Store known_utf8_fields and generated_password_fields in the encrypted vault. Use known_utf8_fields for known values such as usernames; use generated_password_fields for new password recipes. The maps must be disjoint. Passwords use OS randomness and never appear in model input or output.",
            &["credential", "account", "password", "generate", "vault"],
            EffectClass::MachineMutation,
        )?,
        registration::<CredentialListRequest, CredentialListReceipt>(
            identity,
            CREDENTIAL_LIST_TOOL,
            "List encrypted credential metadata",
            "List bounded public credential identities, versions, purposes and status without decrypting or returning secret fields.",
            &["credential", "account", "list", "metadata", "vault"],
            EffectClass::ReadOnly,
        )?,
        registration::<CredentialHandleIssueRequest, CredentialHandle>(
            identity,
            CREDENTIAL_HANDLE_ISSUE_TOOL,
            "Issue scoped credential handle",
            "Issue a credential handle scoped to one adapter and operation, with expiry and use limits. Secret bytes remain in the vault.",
            &["credential", "handle", "issue", "scope", "browser"],
            EffectClass::MachineMutation,
        )?,
        registration::<CredentialRevokeRequest, CredentialRevocationReceipt>(
            identity,
            CREDENTIAL_REVOKE_TOOL,
            "Revoke encrypted credential",
            "Revoke the exact current credential version so it and every outstanding handle can no longer be resolved.",
            &["credential", "account", "revoke", "vault"],
            EffectClass::MachineMutation,
        )?,
        registration::<CredentialHandleRevokeRequest, CredentialHandleRevocationReceipt>(
            identity,
            CREDENTIAL_HANDLE_REVOKE_TOOL,
            "Revoke ephemeral credential handle",
            "Revoke one ephemeral credential handle without changing the encrypted credential.",
            &["credential", "handle", "revoke", "scope"],
            EffectClass::MachineMutation,
        )?,
    ])
}

fn registration<I: JsonSchema, O: JsonSchema>(
    identity: &CredentialToolIdentity,
    name: &str,
    title: &str,
    summary: &str,
    keywords: &[&str],
    effect: EffectClass,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(name)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in credential capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(O))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name)?,
            version: identity.version.clone(),
            title: title.into(),
            summary: summary.into(),
            keywords: keywords
                .iter()
                .map(|keyword| (*keyword).to_owned())
                .collect(),
            effects: vec![effect],
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(8),
                expected_duration_ms: Some(100),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: None,
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialListRequest {
    pub include_revoked: bool,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialListReceipt {
    pub credentials: Vec<CredentialRecord>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialHandleIssueRequest {
    pub credential_id: CredentialId,
    #[schemars(length(min = 1, max = 128))]
    pub adapter: String,
    #[schemars(length(min = 1, max = 128))]
    pub operation: String,
    #[schemars(range(min = 1, max = 2_592_000_000_u64))]
    pub lifetime_ms: u64,
    #[schemars(range(min = 1, max = 1024))]
    pub maximum_resolutions: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialRevokeRequest {
    pub credential_id: CredentialId,
    #[schemars(range(min = 1))]
    pub expected_version: u64,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRevocationReceipt {
    pub credential_id: CredentialId,
    pub revoked_version: u64,
    pub revoked_at_ms: i64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialHandleRevokeRequest {
    pub handle_id: CredentialHandleId,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialHandleRevocationReceipt {
    pub handle_id: CredentialHandleId,
    pub revoked_at_ms: i64,
}

pub struct CredentialToolExecutor<'a> {
    vault: &'a mut CredentialVault,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    configuration_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
    now_ms: i64,
}

impl<'a> CredentialToolExecutor<'a> {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        vault: &'a mut CredentialVault,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        configuration_sha256: Sha256Digest,
        isolation_profile_sha256: Sha256Digest,
        now_ms: i64,
    ) -> Self {
        Self {
            vault,
            evidence,
            catalog,
            attempt,
            configuration_sha256,
            isolation_profile_sha256,
            now_ms,
        }
    }

    fn validate(&self, proposal: &ActionProposal) -> Result<(), CredentialToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.configuration_sha256
            || self.attempt.isolation_profile_sha256 != self.isolation_profile_sha256
            || self.attempt.tool.descriptor.runtime_sha256.is_some()
        {
            return Err(CredentialToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, CredentialToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn finish<T: Serialize>(
        &self,
        proposal: &ActionProposal,
        result: Result<T, CredentialOperationError>,
    ) -> Result<ActionObservation, CredentialToolExecutorError> {
        match result {
            Ok(receipt) => {
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "credential operation completed",
                    output,
                )
            }
            Err(error) => self.observation(
                proposal,
                ActionStatus::Failed,
                "credential operation was rejected or could not be completed",
                json!({
                    "error_code": credential_error_code(&error),
                    "message": error.to_string(),
                }),
            ),
        }
    }
}

impl ToolExecutor for CredentialToolExecutor<'_> {
    type Error = CredentialToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.validate(proposal)?;
            match proposal.action_kind.as_str() {
                CREDENTIAL_GENERATE_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<CredentialGenerateRequest>(proposal.input.clone())?;
                    let result = generate_credential_once(
                        self.vault,
                        request,
                        proposal.action_id,
                        self.attempt.arguments_sha256,
                        self.now_ms,
                    )
                    .map_err(CredentialOperationError::from);
                    self.finish(proposal, result)
                }
                CREDENTIAL_LIST_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<CredentialListRequest>(proposal.input.clone())?;
                    let result = self.vault.list().map(|mut credentials| {
                        if !request.include_revoked {
                            credentials.retain(|record| record.status == CredentialStatus::Active);
                        }
                        CredentialListReceipt { credentials }
                    });
                    self.finish(proposal, result.map_err(CredentialOperationError::from))
                }
                CREDENTIAL_HANDLE_ISSUE_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<CredentialHandleIssueRequest>(proposal.input.clone())?;
                    let expires_at_ms = i64::try_from(request.lifetime_ms)
                        .ok()
                        .and_then(|lifetime| self.now_ms.checked_add(lifetime));
                    let result = expires_at_ms
                        .ok_or(CredentialOperationError::InvalidRequest("handle lifetime"))
                        .and_then(|expires_at_ms| {
                            self.vault
                                .issue_handle(
                                    request.credential_id,
                                    &request.adapter,
                                    &request.operation,
                                    self.now_ms,
                                    expires_at_ms,
                                    request.maximum_resolutions,
                                )
                                .map_err(CredentialOperationError::from)
                        });
                    self.finish(proposal, result)
                }
                CREDENTIAL_REVOKE_TOOL => {
                    let request =
                        crate::decode_tool_arguments::<CredentialRevokeRequest>(proposal.input.clone())?;
                    let result = self
                        .vault
                        .revoke_once(
                            proposal.action_id,
                            self.attempt.arguments_sha256,
                            request.credential_id,
                            request.expected_version,
                            self.now_ms,
                        )
                        .map(|_| CredentialRevocationReceipt {
                            credential_id: request.credential_id,
                            revoked_version: request.expected_version,
                            revoked_at_ms: self.now_ms,
                        })
                        .map_err(CredentialOperationError::from);
                    self.finish(proposal, result)
                }
                CREDENTIAL_HANDLE_REVOKE_TOOL => {
                    let request = crate::decode_tool_arguments::<CredentialHandleRevokeRequest>(proposal.input.clone())?;
                    let result = self
                        .vault
                        .revoke_handle(request.handle_id)
                        .map(|()| CredentialHandleRevocationReceipt {
                            handle_id: request.handle_id,
                            revoked_at_ms: self.now_ms,
                        })
                        .map_err(CredentialOperationError::from);
                    self.finish(proposal, result)
                }
                _ => Err(CredentialToolExecutorError::AttemptMismatch),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

impl ActionReconciler for CredentialToolExecutor<'_> {
    type Error = CredentialToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        match proposal.action_kind.as_str() {
            CREDENTIAL_GENERATE_TOOL => {
                let request =
                    crate::decode_tool_arguments::<CredentialGenerateRequest>(proposal.input.clone())?;
                match retained_generated_credential(
                    self.vault,
                    &request,
                    proposal.action_id,
                    self.attempt.arguments_sha256,
                    self.now_ms,
                ) {
                    Ok(Some(receipt)) => self.finish(proposal, Ok(receipt)),
                    Ok(None) => self.interrupted_failure(
                        proposal,
                        "interrupted_before_durable_credential_generation",
                        "no exact atomic vault operation receipt exists; no credential was created",
                    ),
                    Err(error) => self.finish::<CredentialGenerateReceipt>(
                        proposal,
                        Err(CredentialOperationError::Generation(error)),
                    ),
                }
            }
            CREDENTIAL_REVOKE_TOOL => {
                let request =
                    crate::decode_tool_arguments::<CredentialRevokeRequest>(proposal.input.clone())?;
                match self.vault.completed_operation(proposal.action_id) {
                    Ok(Some(operation))
                        if operation.kind == CredentialOperationKind::Revoke
                            && operation.arguments_sha256 == self.attempt.arguments_sha256
                            && operation.credential_id == request.credential_id
                            && operation.credential_version == request.expected_version
                            && operation.completed_at_ms == self.now_ms =>
                    {
                        self.finish(
                            proposal,
                            Ok(CredentialRevocationReceipt {
                                credential_id: operation.credential_id,
                                revoked_version: operation.credential_version,
                                revoked_at_ms: operation.completed_at_ms,
                            }),
                        )
                    }
                    Ok(None) => self.interrupted_failure(
                        proposal,
                        "interrupted_before_durable_credential_revocation",
                        "no exact atomic vault operation receipt exists; revocation was not proven",
                    ),
                    Ok(Some(_)) => self.finish::<CredentialRevocationReceipt>(
                        proposal,
                        Err(CredentialOperationError::Vault(
                            VaultError::CredentialOperationConflict,
                        )),
                    ),
                    Err(error) => self.finish::<CredentialRevocationReceipt>(
                        proposal,
                        Err(CredentialOperationError::Vault(error)),
                    ),
                }
            }
            CREDENTIAL_HANDLE_ISSUE_TOOL | CREDENTIAL_HANDLE_REVOKE_TOOL => self
                .interrupted_failure(
                    proposal,
                    "interrupted_ephemeral_handle_state_unavailable",
                    "credential handles are process-ephemeral and are invalid after runtime loss",
                ),
            _ => Err(CredentialToolExecutorError::AttemptMismatch),
        }
    }
}

impl CredentialToolExecutor<'_> {
    fn interrupted_failure(
        &self,
        proposal: &ActionProposal,
        error_code: &str,
        message: &str,
    ) -> Result<ActionObservation, CredentialToolExecutorError> {
        self.observation(
            proposal,
            ActionStatus::Failed,
            "interrupted credential operation failed closed",
            json!({
                "error_code": error_code,
                "message": message,
            }),
        )
    }
}

fn credential_error_code(error: &CredentialOperationError) -> &'static str {
    match error {
        CredentialOperationError::InvalidRequest(_)
        | CredentialOperationError::Generation(CredentialGenerationError::InvalidRequest(_)) => {
            "invalid_request"
        }
        CredentialOperationError::Generation(CredentialGenerationError::RandomFailed) => {
            "random_failed"
        }
        CredentialOperationError::Generation(CredentialGenerationError::Vault(error))
        | CredentialOperationError::Vault(error) => vault_error_code(error),
    }
}

fn vault_error_code(error: &VaultError) -> &'static str {
    match error {
        VaultError::InvalidMetadata
        | VaultError::InvalidMaterial(_)
        | VaultError::InvalidStagedImportProfile => "invalid_request",
        VaultError::InvalidCiphertext => "invalid_ciphertext",
        VaultError::WrongKey => "wrong_key",
        VaultError::AlreadyInitialized => "already_initialized",
        VaultError::NotInitialized => "not_initialized",
        VaultError::UnsupportedSchemaVersion { .. } => "unsupported_schema_version",
        VaultError::StagedSourceMissing => "staged_source_missing",
        VaultError::StagedSourceBusy => "staged_source_busy",
        VaultError::UnsafeStagedSource => "unsafe_staged_source",
        VaultError::StagedSourceConflict => "staged_source_conflict",
        VaultError::StagedSourceChanged => "staged_source_changed",
        VaultError::InvalidStagedImportState => "invalid_staged_import_state",
        VaultError::CredentialOperationConflict => "credential_operation_conflict",
        VaultError::CredentialNotFound => "credential_not_found",
        VaultError::CredentialFieldNotFound => "credential_field_not_found",
        VaultError::CredentialRevoked => "credential_revoked",
        VaultError::CredentialChanged => "credential_changed",
        VaultError::HandleNotFound => "handle_not_found",
        VaultError::HandleScopeMismatch => "handle_scope_mismatch",
        VaultError::HandleExpired => "handle_expired",
        VaultError::HandleExhausted => "handle_exhausted",
        VaultError::Cryptography(_) => "cryptography_failed",
        VaultError::Database(_) => "database_failed",
        VaultError::Json(_) => "json_failed",
        VaultError::Io(_) => "io_failed",
    }
}

fn strip_rust_numeric_formats(value: &mut Value) {
    match value {
        Value::Array(values) => {
            for value in values {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Object(object) => {
            if object
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|format| {
                    matches!(
                        format,
                        "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "usize"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "isize"
                    )
                })
            {
                object.remove("format");
            }
            for value in object.values_mut() {
                strip_rust_numeric_formats(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[derive(Debug, Error)]
enum CredentialOperationError {
    #[error("credential operation request is invalid: {0}")]
    InvalidRequest(&'static str),
    #[error("credential generation failed: {0}")]
    Generation(#[from] CredentialGenerationError),
    #[error("credential vault failed: {0}")]
    Vault(#[from] VaultError),
}

#[derive(Debug, Error)]
pub enum CredentialToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned credential-tool attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("credential arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("credential evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
}
