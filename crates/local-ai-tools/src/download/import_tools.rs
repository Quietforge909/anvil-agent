use super::{
    ArtifactImportError, ArtifactImportManager, ArtifactImportReceipt, ArtifactImportRequest,
};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::schema_for;
use serde_json::{Value, json};
use thiserror::Error;

pub const ARTIFACT_IMPORT_TOOL: &str = "artifact.import";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactImportToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn artifact_import_tool_registration(
    identity: &ArtifactImportToolIdentity,
    manager: &ArtifactImportManager<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse(ARTIFACT_IMPORT_TOOL)
        .map_err(|_| CatalogError::InvalidDescriptor("built-in artifact import capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(ArtifactImportRequest))?;
    let mut output_schema = serde_json::to_value(schema_for!(ArtifactImportReceipt))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    if let Some(maximum) = input_schema
        .get_mut("properties")
        .and_then(|value| value.get_mut("expected_bytes"))
        .and_then(Value::as_object_mut)
    {
        maximum.insert(
            "maximum".into(),
            Value::from(manager.profile().maximum_import_bytes),
        );
        maximum.insert("minimum".into(), Value::from(1));
    }
    let expected_destination = input_schema
        .get_mut("properties")
        .and_then(|value| value.get_mut("expected_destination_sha256"))
        .ok_or(CatalogError::InvalidDescriptor(
            "artifact import schema lacks expected destination digest",
        ))?;
    *expected_destination = json!({
        "type": "string",
        "minLength": 64,
        "maxLength": 64,
        "pattern": "^[0-9A-Fa-f]{64}$",
        "description": "Optional compare-and-swap digest for an existing destination. Omit this field when the destination must be absent."
    });
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(ARTIFACT_IMPORT_TOOL)?,
            version: identity.version.clone(),
            title: "Import exact quarantined artifact".into(),
            summary: "Copy a retained artifact.download quarantine object into the project. Use the download result's SHA-256 and byte count; destination is a project-relative file path. Bytes are verified and published atomically. Source archives remain archives: unpack them in the workspace with process.run or terminal.session; the offline shell does not fetch them.".into(),
            keywords: vec![
                "artifact".into(),
                "download".into(),
                "import".into(),
                "quarantine".into(),
                "workspace".into(),
                "source".into(),
                "repository".into(),
                "archive".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(1),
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
        input_schema,
        output_schema: Some(output_schema),
    })
}

pub struct ArtifactImportToolExecutor<'a, 'project> {
    manager: &'a ArtifactImportManager<'project>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    imported_at_ms: i64,
}

impl<'a, 'project> ArtifactImportToolExecutor<'a, 'project> {
    #[must_use]
    pub fn new(
        manager: &'a ArtifactImportManager<'project>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        imported_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            imported_at_ms,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, ArtifactImportToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn validate(&self, proposal: &ActionProposal) -> Result<(), ArtifactImportToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != ARTIFACT_IMPORT_TOOL
            || self.attempt.tool.descriptor.name.as_str() != ARTIFACT_IMPORT_TOOL
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.manager.configuration_sha256()
            || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
            || self.attempt.tool.descriptor.runtime_sha256.is_some()
        {
            return Err(ArtifactImportToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        Ok(())
    }
}

impl ToolExecutor for ArtifactImportToolExecutor<'_, '_> {
    type Error = ArtifactImportToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            self.validate(proposal)?;
            let request: ArtifactImportRequest = crate::decode_tool_arguments(proposal.input.clone())?;
            match self
                .manager
                .import(proposal.action_id, &request, self.imported_at_ms)
            {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "exact quarantined artifact imported into isolated project",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "quarantined artifact was not imported",
                    json!({
                        "error_code": artifact_import_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

impl ActionReconciler for ArtifactImportToolExecutor<'_, '_> {
    type Error = ArtifactImportToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.validate(proposal)?;
        let request: ArtifactImportRequest = crate::decode_tool_arguments(proposal.input.clone())?;
        match self
            .manager
            .reconcile_import(proposal.action_id, &request, self.imported_at_ms)
        {
            Ok(Some(receipt)) => {
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "exact artifact-import postimage reconciled",
                    output,
                )
            }
            Ok(None) => self.observation(
                proposal,
                ActionStatus::Failed,
                "artifact import was interrupted before publication",
                json!({
                    "error_code": "interrupted_before_artifact_publication",
                    "workspace_mutated": false,
                }),
            ),
            Err(error) => Err(error.into()),
        }
    }
}

fn artifact_import_error_code(error: &ArtifactImportError) -> &'static str {
    match error {
        ArtifactImportError::InvalidProfile => "invalid_profile",
        ArtifactImportError::InvalidQuarantineRoot => "invalid_quarantine_root",
        ArtifactImportError::InvalidRequest => "invalid_request",
        ArtifactImportError::ObjectNotFound => "object_not_found",
        ArtifactImportError::InvalidObject => "invalid_object",
        ArtifactImportError::ObjectLengthMismatch { .. } => "object_length_mismatch",
        ArtifactImportError::ReconciliationMismatch => "reconciliation_mismatch",
        ArtifactImportError::Filesystem(error) => match error {
            crate::FilesystemError::InvalidLimits => "invalid_limits",
            crate::FilesystemError::InvalidPath => "invalid_path",
            crate::FilesystemError::RootNotDirectory => "root_not_directory",
            crate::FilesystemError::InvalidWriteScope => "invalid_write_scope",
            crate::FilesystemError::WriteOutsideScope => "write_outside_scope",
            crate::FilesystemError::NotFound => "destination_parent_not_found",
            crate::FilesystemError::NotAFile => "destination_not_file",
            crate::FilesystemError::NotADirectory => "destination_parent_not_directory",
            crate::FilesystemError::NonUtf8Name => "non_utf8_name",
            crate::FilesystemError::NonUtf8File => "non_utf8_file",
            crate::FilesystemError::FileTooLarge { .. } => "file_too_large",
            crate::FilesystemError::DirectoryTooLarge { .. } => "directory_too_large",
            crate::FilesystemError::DirectoryCreationLimit { .. } => "directory_creation_limit",
            crate::FilesystemError::ExpectedDigestRequired => "expected_digest_required",
            crate::FilesystemError::ExpectedDigestForMissingFile => {
                "expected_digest_for_missing_file"
            }
            crate::FilesystemError::StaleFile => "stale_destination",
            crate::FilesystemError::ResolutionRejected => "destination_resolution_rejected",
            crate::FilesystemError::CreateConflict => "destination_create_conflict",
            crate::FilesystemError::SourceLengthMismatch { .. } => "source_length_mismatch",
            crate::FilesystemError::SourceDigestMismatch => "source_digest_mismatch",
            crate::FilesystemError::Io(_) => "filesystem_io_failed",
        },
        ArtifactImportError::Json(_) => "json_failed",
        ArtifactImportError::Io(_) => "io_failed",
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
pub enum ArtifactImportToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned artifact-import attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("artifact import arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("artifact import evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("artifact import reconciliation failed: {0}")]
    Import(#[from] ArtifactImportError),
}
