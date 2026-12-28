use super::{DownloadError, DownloadManager, DownloadReceipt, DownloadRequest, DownloadTransport};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus, ToolExecutor};
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use local_ai_research::AddressResolver;
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::schema_for;
use serde_json::{Value, json};
use thiserror::Error;

pub const ARTIFACT_DOWNLOAD_TOOL: &str = "artifact.download";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn download_tool_registration<R, T>(
    identity: &DownloadToolIdentity,
    manager: &DownloadManager<R, T>,
) -> Result<ToolRegistration, CatalogError>
where
    R: AddressResolver,
    T: DownloadTransport,
{
    let capability = CapabilityName::parse("network.download")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in download capability"))?;
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(ARTIFACT_DOWNLOAD_TOOL)?,
            version: identity.version.clone(),
            title: "Download artifact to quarantine".into(),
            summary: "Download a public HTTPS file or source repository archive outside the offline shell into resumable local quarantine. For GitHub source use a public archive URL (prefer an exact commit). Then call artifact.import with the returned digest and byte count to place the file in the project, and unpack with process.run or terminal.session. Downloading does not install, unpack or execute it; omit expected hashes/counts when unknown.".into(),
            keywords: vec![
                "download".into(),
                "artifact".into(),
                "model".into(),
                "dataset".into(),
                "document".into(),
                "package".into(),
                "https".into(),
                "source".into(),
                "repository".into(),
                "git".into(),
                "clone".into(),
                "archive".into(),
            ],
            effects: vec![EffectClass::MachineMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(16),
                expected_duration_ms: None,
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: None,
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "url": {"type": "string", "format": "uri", "minLength": 1, "maxLength": 8192},
                "purpose": {"type": "string", "minLength": 1, "maxLength": 2048},
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": manager.profile().maximum_artifact_bytes
                },
                "expected_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional exact byte count. Omit this field when unknown."
                },
                "expected_sha256": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                    "description": "Optional expected SHA-256. Omit this field when unknown."
                }
            },
            "required": ["url", "purpose", "max_bytes"],
            "additionalProperties": false
        }),
        output_schema: Some(download_output_schema()?),
    })
}

fn download_output_schema() -> Result<Value, CatalogError> {
    let mut schema = serde_json::to_value(schema_for!(DownloadReceipt))?;
    strip_rust_numeric_formats(&mut schema);
    Ok(schema)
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

pub struct DownloadToolExecutor<'a, R, T> {
    manager: &'a DownloadManager<R, T>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    retrieved_at_ms: i64,
    cancelled: &'a mut dyn FnMut() -> bool,
}

impl<'a, R, T> DownloadToolExecutor<'a, R, T> {
    #[must_use]
    pub fn new(
        manager: &'a DownloadManager<R, T>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        retrieved_at_ms: i64,
        cancelled: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            retrieved_at_ms,
            cancelled,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, DownloadToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }
}

impl<R, T> ToolExecutor for DownloadToolExecutor<'_, R, T>
where
    R: AddressResolver,
    T: DownloadTransport,
{
    type Error = DownloadToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != ARTIFACT_DOWNLOAD_TOOL
                || self.attempt.tool.descriptor.name.as_str() != ARTIFACT_DOWNLOAD_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.manager.configuration_sha256()
                || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256.is_some()
            {
                return Err(DownloadToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let request: DownloadRequest = crate::decode_tool_arguments(proposal.input.clone())?;
            // Keep owner cancellation on the existing interrupted-control path;
            // ordinary transport loss is a model-visible failed tool result.
            let mut owner_cancelled = false;
            let mut cancelled = || {
                let value = (self.cancelled)();
                owner_cancelled |= value;
                value
            };
            let result = self.manager.download(
                proposal.action_id,
                &request,
                self.retrieved_at_ms,
                &mut cancelled,
            );
            match result {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "artifact download completed in quarantine",
                        output,
                    )
                }
                Err(error @ (DownloadError::Interrupted { .. } | DownloadError::Transport(_))) if owner_cancelled => {
                    Err(DownloadToolExecutorError::RecoverableDownload(error))
                }
                Err(error @ (DownloadError::Interrupted { .. } | DownloadError::Transport(_))) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "artifact download interrupted; retry-safe quarantine state retained",
                    json!({
                        "error_code": download_error_code(&error),
                        "message": error.to_string(),
                        "recoverable": true,
                        "completed": false,
                        "execution_state": "download_incomplete",
                        "action_id": proposal.action_id,
                        "retained_partial_bytes": match &error {DownloadError::Interrupted {observed_bytes,..}=>Some(*observed_bytes),_=>None},
                        "checkpoint_policy": "Original action-bound partial/checkpoint files are preserved; no artifact was published by this failed attempt.",
                        "retry_hint": "You may retry the download or choose another source. A new tool call is a new action and may restart; exact retained action recovery can reuse its verified checkpoint."
                    }),
                ),
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "artifact download was rejected or could not be verified",
                    json!({
                        "error_code": download_error_code(&error),
                        "http_status": match &error { DownloadError::HttpStatus(status) => Some(*status), _ => None },
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

fn download_error_code(error: &DownloadError) -> &'static str {
    match error {
        DownloadError::InvalidProfile(_) => "invalid_profile",
        DownloadError::InvalidRequest(_) => "invalid_request",
        DownloadError::Url(_) => "url_rejected",
        DownloadError::Resolve(_) => "dns_failed",
        DownloadError::InvalidAddresses => "invalid_addresses",
        DownloadError::NonPublicAddress(_) => "non_public_address",
        DownloadError::Transport(_) => "transport_failed",
        DownloadError::InvalidHeaders(_) => "invalid_headers",
        DownloadError::MissingLocation => "missing_redirect_location",
        DownloadError::TooManyRedirects => "too_many_redirects",
        DownloadError::RedirectCycle(_) => "redirect_cycle",
        DownloadError::TotalTimeout => "total_timeout",
        DownloadError::HttpStatus(_) => "http_status",
        DownloadError::RangeMismatch => "range_mismatch",
        DownloadError::ValidatorMismatch => "validator_mismatch",
        DownloadError::TooLarge { .. } => "too_large",
        DownloadError::LengthMismatch { .. } => "length_mismatch",
        DownloadError::DigestMismatch => "digest_mismatch",
        DownloadError::Interrupted { .. } => "interrupted",
        DownloadError::InvalidCheckpoint => "invalid_checkpoint",
        DownloadError::QuarantineConflict => "quarantine_conflict",
        DownloadError::Json(_) => "receipt_json_failed",
        DownloadError::Io(_) => "io_failed",
    }
}

#[derive(Debug, Error)]
pub enum DownloadToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned download-tool attempt")]
    AttemptMismatch,
    #[error("download stopped in a retry-safe state: {0}")]
    RecoverableDownload(DownloadError),
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("download arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("download evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
}
