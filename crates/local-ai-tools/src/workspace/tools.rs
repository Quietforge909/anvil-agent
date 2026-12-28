use super::{
    GitCandidateAttestationReceipt, GitCandidatePromotionReceipt, GitCandidateReceipt,
    GitCandidateSealReceipt, GitWorkspaceError, GitWorkspaceManager, ValidatedCandidateBundle,
};
use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus, ToolExecutor};
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::schema_for;
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

pub use crate::workspace_names::WORKSPACE_CANDIDATE_CREATE_TOOL;
pub use crate::workspace_names::WORKSPACE_CANDIDATE_SEAL_TOOL;
pub use crate::workspace_names::WORKSPACE_CANDIDATE_ATTEST_TOOL;
pub use crate::workspace_names::WORKSPACE_CANDIDATE_PROMOTE_TOOL;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn workspace_tool_registration(
    identity: &WorkspaceToolIdentity,
    manager: &GitWorkspaceManager<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse("workspace.candidate.create")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in workspace capability"))?;
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(WORKSPACE_CANDIDATE_CREATE_TOOL)?,
            version: identity.version.clone(),
            title: "Create isolated Git candidate".into(),
            #[cfg(target_os="linux")]
            summary: "Resolve an exact source commit, create a locked detached worktree without checkout side effects, then materialize it in the offline process sandbox.".into(),
            #[cfg(windows)]
            summary: "Resolve an exact source commit, create a locked detached worktree without checkout side effects, then materialize it through the selected native Windows Full profile. This profile does not provide the Linux filesystem sandbox.".into(),
            keywords: vec![
                "workspace".into(),
                "candidate".into(),
                "git".into(),
                "worktree".into(),
                "isolation".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(64),
                expected_duration_ms: Some(10_000),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().git.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "base_revision": {"type": "string", "minLength": 1, "maxLength": 256}
            },
            "required": ["base_revision"],
            "additionalProperties": false
        }),
        output_schema: Some(candidate_output_schema()?),
    })
}

pub fn workspace_seal_tool_registration(
    identity: &WorkspaceToolIdentity,
    manager: &GitWorkspaceManager<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse("workspace.candidate.seal")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in workspace seal capability"))?;
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(WORKSPACE_CANDIDATE_SEAL_TOOL)?,
            version: identity.version.clone(),
            title: "Seal exact Git candidate snapshot".into(),
            summary: "Capture candidate source in a private Git object directory, bind its base/tree/commit and full binary diff, and retain exact evidence without updating owner refs.".into(),
            keywords: vec![
                "workspace".into(),
                "candidate".into(),
                "seal".into(),
                "snapshot".into(),
                "diff".into(),
                "verification".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(128),
                expected_duration_ms: Some(30_000),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().git.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "candidate_id": {"type": "string", "format": "uuid"},
                "expected_base_commit": {
                    "type": "string", "minLength": 40, "maxLength": 64,
                    "pattern": "^[0-9a-f]+$"
                },
                "expected_base_tree": {
                    "type": "string", "minLength": 40, "maxLength": 64,
                    "pattern": "^[0-9a-f]+$"
                }
            },
            "required": ["candidate_id", "expected_base_commit", "expected_base_tree"],
            "additionalProperties": false
        }),
        output_schema: Some(seal_output_schema()?),
    })
}

pub fn workspace_attest_tool_registration(
    identity: &WorkspaceToolIdentity,
    manager: &GitWorkspaceManager<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse("workspace.candidate.attest")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in workspace attest capability"))?;
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(WORKSPACE_CANDIDATE_ATTEST_TOOL)?,
            version: identity.version.clone(),
            title: "Attest sealed Git candidate source".into(),
            summary: "Recompute the current candidate tree in its private Git object directory and prove it still equals the declared sealed tree and commit.".into(),
            keywords: vec![
                "workspace".into(),
                "candidate".into(),
                "attest".into(),
                "unchanged".into(),
                "verification".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(128),
                expected_duration_ms: Some(30_000),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().git.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "candidate_id": {"type": "string", "format": "uuid"},
                "expected_base_commit": object_id_schema(),
                "expected_base_tree": object_id_schema(),
                "expected_candidate_tree": object_id_schema(),
                "expected_candidate_commit": object_id_schema()
            },
            "required": [
                "candidate_id", "expected_base_commit", "expected_base_tree",
                "expected_candidate_tree", "expected_candidate_commit"
            ],
            "additionalProperties": false
        }),
        output_schema: Some(attestation_output_schema()?),
    })
}

pub fn workspace_promote_tool_registration(
    identity: &WorkspaceToolIdentity,
    manager: &GitWorkspaceManager<'_>,
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse("workspace.candidate.promote")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in workspace promote capability"))?;
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(WORKSPACE_CANDIDATE_PROMOTE_TOOL)?,
            version: identity.version.clone(),
            title: "Publish verified Git candidate reference".into(),
            summary: "Re-attest a ledger-validated candidate, import its private objects through an offline Git bundle, and compare-and-swap a namespaced verified ref without changing the owner branch or working tree.".into(),
            keywords: vec![
                "workspace".into(),
                "candidate".into(),
                "promote".into(),
                "verified".into(),
                "reference".into(),
            ],
            effects: vec![EffectClass::WorkspaceMutation],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(256),
                expected_duration_ms: Some(60_000),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: Some(manager.profile().git.sha256),
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "verification_bundle_sha256": {
                    "type": "string", "minLength": 64, "maxLength": 64,
                    "pattern": "^[0-9a-f]{64}$"
                }
            },
            "required": ["verification_bundle_sha256"],
            "additionalProperties": false
        }),
        output_schema: Some(promotion_output_schema()?),
    })
}

fn object_id_schema() -> Value {
    json!({
        "type": "string", "minLength": 40, "maxLength": 64,
        "pattern": "^[0-9a-f]+$"
    })
}

fn candidate_output_schema() -> Result<Value, CatalogError> {
    let mut schema = serde_json::to_value(schema_for!(GitCandidateReceipt))?;
    strip_rust_numeric_formats(&mut schema);
    Ok(schema)
}

fn seal_output_schema() -> Result<Value, CatalogError> {
    let mut schema = serde_json::to_value(schema_for!(GitCandidateSealReceipt))?;
    strip_rust_numeric_formats(&mut schema);
    Ok(schema)
}

fn attestation_output_schema() -> Result<Value, CatalogError> {
    let mut schema = serde_json::to_value(schema_for!(GitCandidateAttestationReceipt))?;
    strip_rust_numeric_formats(&mut schema);
    Ok(schema)
}

fn promotion_output_schema() -> Result<Value, CatalogError> {
    let mut schema = serde_json::to_value(schema_for!(GitCandidatePromotionReceipt))?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCandidateArguments {
    base_revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealCandidateArguments {
    candidate_id: local_ai_core::ActionId,
    expected_base_commit: String,
    expected_base_tree: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestCandidateArguments {
    candidate_id: local_ai_core::ActionId,
    expected_base_commit: String,
    expected_base_tree: String,
    expected_candidate_tree: String,
    expected_candidate_commit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PromoteCandidateArguments {
    verification_bundle_sha256: Sha256Digest,
}

pub struct WorkspaceToolExecutor<'a> {
    manager: &'a GitWorkspaceManager<'a>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    resolved_at_ms: i64,
}

impl<'a> WorkspaceToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        manager: &'a GitWorkspaceManager<'a>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        resolved_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            resolved_at_ms,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, WorkspaceToolExecutorError> {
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

impl ToolExecutor for WorkspaceToolExecutor<'_> {
    type Error = WorkspaceToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != WORKSPACE_CANDIDATE_CREATE_TOOL
                || self.attempt.tool.descriptor.name.as_str() != WORKSPACE_CANDIDATE_CREATE_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.manager.profile_sha256()
                || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256
                    != Some(self.manager.profile().git.sha256)
            {
                return Err(WorkspaceToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let arguments: CreateCandidateArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            match self.manager.create_candidate(
                proposal.action_id,
                &arguments.base_revision,
                self.resolved_at_ms,
            ) {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "isolated Git candidate created",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "Git candidate creation needs reconciliation",
                    json!({
                        "error_code": workspace_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

pub struct WorkspaceSealToolExecutor<'a> {
    manager: &'a GitWorkspaceManager<'a>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    sealed_at_ms: i64,
}

impl<'a> WorkspaceSealToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        manager: &'a GitWorkspaceManager<'a>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        sealed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            sealed_at_ms,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, WorkspaceToolExecutorError> {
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

impl ToolExecutor for WorkspaceSealToolExecutor<'_> {
    type Error = WorkspaceToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != WORKSPACE_CANDIDATE_SEAL_TOOL
                || self.attempt.tool.descriptor.name.as_str() != WORKSPACE_CANDIDATE_SEAL_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.manager.profile_sha256()
                || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256
                    != Some(self.manager.profile().git.sha256)
            {
                return Err(WorkspaceToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let arguments: SealCandidateArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            match self.manager.seal_candidate(
                arguments.candidate_id,
                &arguments.expected_base_commit,
                &arguments.expected_base_tree,
                self.sealed_at_ms,
            ) {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "exact Git candidate snapshot sealed",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "Git candidate snapshot was not sealed",
                    json!({
                        "error_code": workspace_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

pub struct WorkspaceAttestToolExecutor<'a> {
    manager: &'a GitWorkspaceManager<'a>,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    attested_at_ms: i64,
}

impl<'a> WorkspaceAttestToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        manager: &'a GitWorkspaceManager<'a>,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        attested_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            attested_at_ms,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, WorkspaceToolExecutorError> {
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

impl ToolExecutor for WorkspaceAttestToolExecutor<'_> {
    type Error = WorkspaceToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != WORKSPACE_CANDIDATE_ATTEST_TOOL
                || self.attempt.tool.descriptor.name.as_str() != WORKSPACE_CANDIDATE_ATTEST_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.manager.profile_sha256()
                || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256
                    != Some(self.manager.profile().git.sha256)
            {
                return Err(WorkspaceToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let arguments: AttestCandidateArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            match self.manager.attest_candidate(
                arguments.candidate_id,
                &arguments.expected_base_commit,
                &arguments.expected_base_tree,
                &arguments.expected_candidate_tree,
                &arguments.expected_candidate_commit,
                self.attested_at_ms,
            ) {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "sealed Git candidate source remains unchanged",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "Git candidate no longer matches its sealed snapshot",
                    json!({
                        "error_code": workspace_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

pub struct WorkspacePromoteToolExecutor<'a> {
    manager: &'a GitWorkspaceManager<'a>,
    validated_bundle: &'a ValidatedCandidateBundle,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    promoted_at_ms: i64,
}

impl<'a> WorkspacePromoteToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        manager: &'a GitWorkspaceManager<'a>,
        validated_bundle: &'a ValidatedCandidateBundle,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        promoted_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            validated_bundle,
            evidence,
            catalog,
            attempt,
            promoted_at_ms,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, WorkspaceToolExecutorError> {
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

impl ToolExecutor for WorkspacePromoteToolExecutor<'_> {
    type Error = WorkspaceToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != WORKSPACE_CANDIDATE_PROMOTE_TOOL
                || self.attempt.tool.descriptor.name.as_str() != WORKSPACE_CANDIDATE_PROMOTE_TOOL
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
                || self.attempt.configuration_sha256 != self.manager.profile_sha256()
                || self.attempt.isolation_profile_sha256 != self.manager.isolation_profile_sha256()
                || self.attempt.tool.descriptor.runtime_sha256
                    != Some(self.manager.profile().git.sha256)
            {
                return Err(WorkspaceToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let arguments: PromoteCandidateArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            if arguments.verification_bundle_sha256 != self.validated_bundle.sha256() {
                return self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "requested verification bundle does not match the retained validated bundle",
                    json!({
                        "error_code": "verification_bundle_mismatch",
                        "message": "use the exact digest returned by the retained verification-bundle action",
                        "expected_verification_bundle_sha256": self.validated_bundle.sha256(),
                        "recoverable": true,
                    }),
                );
            }
            match self
                .manager
                .promote_candidate(self.validated_bundle, self.promoted_at_ms)
            {
                Ok(receipt) => {
                    let output = serde_json::to_value(receipt)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "verified candidate published to namespaced Git ref",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "verified candidate was not published",
                    json!({
                        "error_code": workspace_error_code(&error),
                        "message": error.to_string(),
                    }),
                ),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

fn workspace_error_code(error: &GitWorkspaceError) -> &'static str {
    match error {
        GitWorkspaceError::NotRepository { .. } => "not_repository",
        GitWorkspaceError::RepositoryBindingChanged { .. } => "repository_binding_changed",
        GitWorkspaceError::InvalidProfile(_) => "invalid_profile",
        GitWorkspaceError::InvalidRevision => "invalid_revision",
        GitWorkspaceError::CandidateExists => "candidate_exists",
        GitWorkspaceError::GitCommandFailed { .. } => "git_command_failed",
        GitWorkspaceError::MalformedGitOutput => "malformed_git_output",
        GitWorkspaceError::InvalidGitAdminPath => "invalid_git_admin_path",
        GitWorkspaceError::MaterializationFailed { .. } => "materialization_failed",
        GitWorkspaceError::CandidateNotClean { .. } => "candidate_not_clean",
        GitWorkspaceError::CandidateIdentityMismatch => "candidate_identity_mismatch",
        GitWorkspaceError::CandidateChangedDuringSeal => "candidate_changed_during_seal",
        GitWorkspaceError::CandidateChangedAfterSeal => "candidate_changed_after_seal",
        GitWorkspaceError::InvalidCandidateSnapshot => "invalid_candidate_snapshot",
        GitWorkspaceError::InvalidVerificationBundle => "invalid_verification_bundle",
        GitWorkspaceError::PromotionAlreadyStarted => "promotion_already_started",
        GitWorkspaceError::PublishedIdentityMismatch => "published_identity_mismatch",
        GitWorkspaceError::SnapshotFailed { .. } => "snapshot_failed",
        GitWorkspaceError::Process(_) => "process_failed",
        GitWorkspaceError::Bounded(_) => "bounded_command_failed",
        GitWorkspaceError::Evidence(_) => "evidence_failed",
        GitWorkspaceError::Json(_) => "json_failed",
        GitWorkspaceError::Io(_) => "io_failed",
    }
}

#[derive(Debug, Error)]
pub enum WorkspaceToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned workspace-tool attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("workspace arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
}
