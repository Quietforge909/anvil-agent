pub(crate) mod write;

use super::{
    DRAFT_ABANDON_TOOL, DRAFT_APPEND_TOOL, DRAFT_BEGIN_TOOL, DRAFT_COMMIT_TOOL, DRAFT_INSPECT_TOOL,
    DRAFT_REBASE_TOOL, DraftManager, DraftManagerError,
};
use crate::catalog::{CatalogError, PinnedToolAttempt, ToolCatalog};
use crate::filesystem::ProjectPath;
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{DraftId, Sha256Digest};
use local_ai_project::{ProjectCatalog, ProjectCatalogError, ProjectMutationStatus};
use local_ai_research::{
    ResearchArtifactGroundingSource, ResearchArtifactReleaseError, ResearchArtifactReleaseReceipt,
    verify_research_derived_json_artifact,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::RefCell;
use thiserror::Error;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginArguments {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendArguments {
    draft_id: DraftId,
    expected_version: u64,
    expected_offset: u64,
    expected_workspace_revision: Sha256Digest,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArguments {
    draft_id: DraftId,
    offset: u64,
    limit_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadArguments {
    draft_id: DraftId,
    expected_version: u64,
    expected_workspace_revision: Sha256Digest,
}

pub struct DraftToolExecutor<'manager, 'state, 'resources> {
    manager: &'manager mut DraftManager<'state>,
    evidence: &'resources EvidenceStore,
    catalog: &'resources ToolCatalog,
    attempt: PinnedToolAttempt,
    occurred_at_ms: i64,
    project_catalog: Option<&'manager mut ProjectCatalog>,
    project_observed_at: Option<&'manager str>,
    research_grounding_sources: &'resources [ResearchArtifactGroundingSource],
    research_audit_only: bool,
    research_audit_evidence: RefCell<Vec<Sha256Digest>>,
}

impl<'manager, 'state, 'resources> DraftToolExecutor<'manager, 'state, 'resources> {
    #[must_use]
    pub const fn new(
        manager: &'manager mut DraftManager<'state>,
        evidence: &'resources EvidenceStore,
        catalog: &'resources ToolCatalog,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            occurred_at_ms,
            project_catalog: None,
            project_observed_at: None,
            research_grounding_sources: &[],
            research_audit_only: false,
            research_audit_evidence: RefCell::new(Vec::new()),
        }
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_with_project_catalog(
        manager: &'manager mut DraftManager<'state>,
        evidence: &'resources EvidenceStore,
        catalog: &'resources ToolCatalog,
        attempt: PinnedToolAttempt,
        occurred_at_ms: i64,
        project_catalog: &'manager mut ProjectCatalog,
        project_observed_at: &'manager str,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            attempt,
            occurred_at_ms,
            project_catalog: Some(project_catalog),
            project_observed_at: Some(project_observed_at),
            research_grounding_sources: &[],
            research_audit_only: false,
            research_audit_evidence: RefCell::new(Vec::new()),
        }
    }

    /// Attach the durable accepted-claim corpus used to guard publication of
    /// JSON artifacts that attribute factual content to retained source URLs.
    #[must_use]
    pub fn with_research_grounding_sources(
        mut self,
        sources: &'resources [ResearchArtifactGroundingSource],
    ) -> Self {
        self.research_grounding_sources = sources;
        self
    }

    /// Active owner runs retain content-audit findings without a semantic
    /// publication veto. Filesystem/version/scope/integrity checks stay exact.
    #[must_use]
    pub const fn with_research_audit_only(mut self, enabled: bool) -> Self {
        self.research_audit_only = enabled;
        self
    }

    fn finish<T: Serialize>(
        &self,
        proposal: &ActionProposal,
        result: Result<T, DraftManagerError>,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        self.finish_with_grounding(proposal, result, None)
    }

    fn finish_with_grounding<T: Serialize>(
        &self,
        proposal: &ActionProposal,
        result: Result<T, DraftManagerError>,
        research_grounding: Option<&ResearchArtifactReleaseReceipt>,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        match result {
            Ok(value) => {
                let mut output = serde_json::to_value(value)?;
                if let Some(receipt) = research_grounding {
                    output
                        .as_object_mut()
                        .ok_or(DraftToolExecutorError::AttemptMismatch)?
                        .insert("research_grounding".into(), serde_json::to_value(receipt)?);
                }
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "staged draft tool completed",
                    output,
                )
            }
            Err(error) => {
                let recoverable = draft_error_recoverable(&error);
                let mut output = json!({
                    "error_code": draft_error_code(&error),
                    "recoverable": recoverable,
                    "message": error.to_string(),
                });
                if matches!(error, DraftManagerError::UnknownDraft(_)) {
                    output["recovery"] = self.task_scoped_unknown_draft_recovery()?;
                }
                self.observation(
                    proposal,
                    ActionStatus::Failed,
                    if recoverable {
                        "staged draft tool returned a recoverable error"
                    } else {
                        "staged draft tool failed closed and requires controller reconciliation"
                    },
                    output,
                )
            }
        }
    }

    fn research_grounding(
        &self,
        draft_id: DraftId,
    ) -> Result<Option<ResearchArtifactReleaseReceipt>, DraftToolExecutorError> {
        let content = self.manager.read_task_draft_text(draft_id)?;
        let result = verify_research_derived_json_artifact(
            content.as_bytes(),
            self.research_grounding_sources,
        );
        match result {
            Err(error) if self.research_audit_only => {
                let (finding, violations) = match &error {
                    ResearchArtifactReleaseError::UnsupportedPropositions { violations } => (
                        "literal_not_supported_by_observed_source_text",
                        Some(violations),
                    ),
                    _ => ("source_text_audit_incomplete", None),
                };
                let retained = self.evidence.put_bytes(&serde_json::to_vec(&json!({
                    "schema":"local-ai.owner-research-content-audit.v1",
                    "artifact_sha256":Sha256Digest::hash(content.as_bytes()),
                    "draft_id":draft_id,
                    "finding":finding,"detail":error.to_string(),
                    "violations":violations,
                    "source_report_evidence":self.research_grounding_sources.iter()
                        .map(|source|source.report_evidence_sha256).collect::<Vec<_>>(),
                    "publication_blocked":false,"model_content_rewritten":false,
                    "factual_truth_assessed":false,
                }))?)?;
                self.research_audit_evidence
                    .borrow_mut()
                    .push(retained.sha256);
                Ok(None)
            }
            result => Ok(result?),
        }
    }

    fn research_grounding_rejection(
        &self,
        proposal: &ActionProposal,
        error: &ResearchArtifactReleaseError,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        let violations = match error {
            ResearchArtifactReleaseError::UnsupportedPropositions { violations } => {
                Some(violations.as_slice())
            }
            _ => None,
        };
        let first = violations.and_then(|violations| violations.first());
        self.observation(
            proposal,
            ActionStatus::Failed,
            "research-derived draft publication was blocked before workspace mutation",
            json!({
                "error_code": "research_artifact_grounding_rejected",
                "recoverable": true,
                "workspace_mutated": false,
                "message": error.to_string(),
                "json_pointer": first.map(|violation| violation.json_pointer.as_str()),
                "unsupported_literal": first.map(|violation| violation.literal.as_str()),
                "source_id": first.map(|violation| violation.source_id.as_str()),
                "source_url": first.map(|violation| violation.source_url.as_str()),
                "violations": violations,
                "instruction": "Correct or remove every listed unsupported factual proposition using the accepted research claims for each exact source, then publish one corrected draft. Do not guess replacements.",
            }),
        )
    }

    fn task_scoped_unknown_draft_recovery(&self) -> Result<Value, DraftToolExecutorError> {
        let current_workspace_revision = self.manager.current_workspace_revision()?;
        let open_drafts = self
            .manager
            .open_drafts()?
            .into_iter()
            .map(|draft| {
                json!({
                    "draft_id": draft.draft_id,
                    "path": draft.path,
                    "version": draft.version,
                    "accepted_bytes": draft.accepted_bytes,
                    "base_workspace_revision": draft.base_workspace_revision,
                    "content_sha256": draft.content_sha256,
                })
            })
            .collect::<Vec<_>>();
        let next_tool_call = if let [draft] = open_drafts.as_slice() {
            json!({
                "name": DRAFT_INSPECT_TOOL,
                "arguments": {
                    "draft_id": draft["draft_id"],
                    "offset": 0,
                    "limit_bytes": 1024,
                },
            })
        } else {
            Value::Null
        };
        Ok(json!({
            "kind": "task_scoped_unknown_draft_recovery_v1",
            "workspace_mutated": false,
            "draft_mutated": false,
            "current_workspace_revision": current_workspace_revision,
            "open_drafts": open_drafts,
            "next_tool_call": next_tool_call,
            "detail": "The supplied draft ID does not exist and the failed call changed nothing. Inspect the exact task-owned draft returned here before choosing an operation. If no draft is open, begin a new draft. No substitute draft was selected.",
        }))
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: if self.research_audit_evidence.borrow().is_empty() {
                summary.to_owned()
            } else {
                format!(
                    "{summary}; source-text audit findings retained for owner review (no content veto): {}",
                    self.research_audit_evidence
                        .borrow()
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            },
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn request_sha256(proposal: &ActionProposal) -> Result<Sha256Digest, DraftToolExecutorError> {
        let request = serde_json::to_value(proposal)?;
        Ok(Sha256Digest::hash(&serde_json::to_vec(&request)?))
    }

    #[allow(clippy::too_many_lines)]
    fn commit_with_project_refresh(
        &mut self,
        proposal: &ActionProposal,
        arguments: &HeadArguments,
        request_sha256: Sha256Digest,
        research_grounding: Option<&ResearchArtifactReleaseReceipt>,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        let Some(project_catalog) = self.project_catalog.as_deref_mut() else {
            let result = self.manager.commit_file_write_or_legacy(
                proposal.action_id,
                request_sha256,
                arguments.draft_id,
                arguments.expected_version,
                arguments.expected_workspace_revision,
                self.occurred_at_ms,
                proposal.action_kind == write::FILE_WRITE_TOOL,
            );
            return self.finish_with_grounding(proposal, result, research_grounding);
        };
        let observed_at = self
            .project_observed_at
            .expect("project catalog constructor supplies observed time");
        let record = match self.manager.draft_record(arguments.draft_id) {
            Ok(record) => record,
            Err(error) => return self.finish::<Value>(proposal, Err(error)),
        };
        let mut preparation =
            project_catalog.prepare_target_mutation(proposal.action_id, &record.path, observed_at);
        if matches!(
            &preparation,
            Err(ProjectCatalogError::ContextStale | ProjectCatalogError::MissingSnapshot)
        ) {
            // A new catalog still needs an evidence anchor. Once it has one,
            // target-scoped publication never races a whole-project rescan.
            preparation = project_catalog.refresh(observed_at).and_then(|_| {
                project_catalog.prepare_target_mutation(proposal.action_id, &record.path, observed_at)
            });
        }
        let ticket = match preparation {
            Ok(ticket) => ticket,
            Err(error) => return self.observation(
                proposal,
                ActionStatus::Failed,
                "project mutation ticket failed closed before draft publication",
                json!({
                    "error_code": "project_mutation_prepare_failed",
                    "message": error.to_string(),
                    "workspace_mutated": false,
                    "project_context_current": false,
                }),
            ),
        };
        let result = self.manager.commit_file_write_or_legacy_after_prepared(
            proposal.action_id,
            request_sha256,
            arguments.draft_id,
            arguments.expected_version,
            arguments.expected_workspace_revision,
            self.occurred_at_ms,
            ticket.prior_workspace_revision,
            proposal.action_kind == write::FILE_WRITE_TOOL,
        );
        let caller_reports_published = result.is_ok();
        let settlement = project_catalog.settle_mutation(
            proposal.action_id,
            caller_reports_published,
            observed_at,
        );
        match (result, settlement) {
            (Ok(draft_receipt), Ok(project_refresh)) => {
                let mut output = serde_json::to_value(draft_receipt)?;
                output
                    .as_object_mut()
                    .expect("draft receipt serializes as an object")
                    .insert(
                        "project_refresh".into(),
                        serde_json::to_value(&project_refresh)?,
                    );
                if let Some(receipt) = research_grounding {
                    output
                        .as_object_mut()
                        .expect("draft receipt serializes as an object")
                        .insert("research_grounding".into(), serde_json::to_value(receipt)?);
                }
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    if project_refresh.project_context_current {
                        ActionStatus::Passed
                    } else {
                        ActionStatus::Failed
                    },
                    if project_refresh.project_context_current {
                        "draft publication and project-context refresh completed"
                    } else {
                        "draft published but project context remains invalid pending reconciliation"
                    },
                    output,
                )
            }
            (Err(draft_error), Ok(project_refresh)) => {
                let recoverable = draft_error_recoverable(&draft_error);
                self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "draft commit failed; project mutation ticket was reconciled",
                    json!({
                        "error_code": draft_error_code(&draft_error),
                        "recoverable": recoverable,
                        "message": draft_error.to_string(),
                        "project_refresh": project_refresh,
                    }),
                )
            }
            (Ok(draft_receipt), Err(_)) => self.observation(
                proposal,
                ActionStatus::Failed,
                "draft bytes may be published but project settlement failed closed",
                json!({
                    "error_code": "project_mutation_settlement_failed",
                    "workspace_mutated": true,
                    "project_context_current": false,
                    "draft_receipt": draft_receipt,
                }),
            ),
            (Err(draft_error), Err(_)) => self.observation(
                proposal,
                ActionStatus::Failed,
                "draft commit and project settlement both failed closed",
                json!({
                    "error_code": draft_error_code(&draft_error),
                    "recoverable": false,
                    "project_context_current": false,
                }),
            ),
        }
    }

    fn reconcile_commit_with_project_refresh(
        &mut self,
        proposal: &ActionProposal,
        arguments: &HeadArguments,
        request_sha256: Sha256Digest,
        research_grounding: Option<&ResearchArtifactReleaseReceipt>,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        let Some(project_catalog) = self.project_catalog.as_deref_mut() else {
            let receipt = self.manager.reconcile_file_write_or_legacy(
                proposal.action_id,
                request_sha256,
                arguments.draft_id,
                arguments.expected_version,
                arguments.expected_workspace_revision,
                self.occurred_at_ms,
                proposal.action_kind == write::FILE_WRITE_TOOL,
            )?;
            let output = serde_json::to_value(receipt)?;
            let mut output = output;
            if let Some(receipt) = research_grounding {
                output
                    .as_object_mut()
                    .expect("draft receipt serializes as an object")
                    .insert("research_grounding".into(), serde_json::to_value(receipt)?);
            }
            self.catalog.validate_output(&self.attempt, &output)?;
            return self.observation(
                proposal,
                ActionStatus::Passed,
                "interrupted draft publication reconciled without replay",
                output,
            );
        };
        let observed_at = self
            .project_observed_at
            .expect("project catalog constructor supplies observed time");
        let record = self.manager.draft_record(arguments.draft_id)?;
        let ticket = project_catalog
            .load_mutation_ticket(proposal.action_id)?
            .ok_or(DraftToolExecutorError::AttemptMismatch)?;
        if ticket.path != record.path
            || ticket.prior_workspace_revision != record.base_workspace_revision
            || ticket.prior_path_sha256 != record.preimage_sha256
            || ticket.status == ProjectMutationStatus::Canceled
        {
            return Err(DraftToolExecutorError::AttemptMismatch);
        }
        let draft_receipt = self.manager.reconcile_file_write_or_legacy(
            proposal.action_id,
            request_sha256,
            arguments.draft_id,
            arguments.expected_version,
            arguments.expected_workspace_revision,
            self.occurred_at_ms,
            proposal.action_kind == write::FILE_WRITE_TOOL,
        )?;
        let project_refresh =
            project_catalog.settle_mutation(proposal.action_id, false, observed_at)?;
        let mut output = serde_json::to_value(draft_receipt)?;
        output
            .as_object_mut()
            .expect("draft receipt serializes as an object")
            .insert(
                "project_refresh".into(),
                serde_json::to_value(&project_refresh)?,
            );
        if let Some(receipt) = research_grounding {
            output
                .as_object_mut()
                .expect("draft receipt serializes as an object")
                .insert("research_grounding".into(), serde_json::to_value(receipt)?);
        }
        self.catalog.validate_output(&self.attempt, &output)?;
        self.observation(
            proposal,
            if project_refresh.project_context_current {
                ActionStatus::Passed
            } else {
                ActionStatus::Failed
            },
            if project_refresh.project_context_current {
                "interrupted draft publication and project context reconciled"
            } else {
                "draft publication reconciled but project context remains stale"
            },
            output,
        )
    }
}

impl ToolExecutor for DraftToolExecutor<'_, '_, '_> {
    type Error = DraftToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
            {
                return Err(DraftToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            let request_sha256 = Self::request_sha256(proposal)?;
            match proposal.action_kind.as_str() {
                write::FILE_WRITE_TOOL => self.execute_file_write(proposal, false),
                DRAFT_BEGIN_TOOL => {
                    let arguments: BeginArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let result = ProjectPath::parse(arguments.path)
                        .map_err(DraftManagerError::from)
                        .and_then(|path| {
                            self.manager.begin(
                                proposal.action_id,
                                request_sha256,
                                &path,
                                self.occurred_at_ms,
                            )
                        });
                    self.finish(proposal, result)
                }
                DRAFT_APPEND_TOOL => {
                    let arguments: AppendArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let result = self.manager.append(
                        proposal.action_id,
                        request_sha256,
                        arguments.draft_id,
                        arguments.expected_version,
                        arguments.expected_offset,
                        arguments.expected_workspace_revision,
                        &arguments.text,
                        self.occurred_at_ms,
                    );
                    self.finish(proposal, result)
                }
                DRAFT_INSPECT_TOOL => {
                    let arguments: InspectArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let result = self.manager.inspect(
                        arguments.draft_id,
                        arguments.offset,
                        arguments.limit_bytes,
                    );
                    self.finish(proposal, result)
                }
                DRAFT_REBASE_TOOL => {
                    let arguments: HeadArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let result = self.manager.rebase(
                        proposal.action_id,
                        request_sha256,
                        arguments.draft_id,
                        arguments.expected_version,
                        arguments.expected_workspace_revision,
                        self.occurred_at_ms,
                    );
                    self.finish(proposal, result)
                }
                DRAFT_COMMIT_TOOL => {
                    let arguments: HeadArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let research_grounding = match self.research_grounding(arguments.draft_id) {
                        Ok(receipt) => receipt,
                        Err(DraftToolExecutorError::ResearchArtifactRelease(error)) => {
                            return self.research_grounding_rejection(proposal, &error);
                        }
                        Err(error) => return Err(error),
                    };
                    self.commit_with_project_refresh(
                        proposal,
                        &arguments,
                        request_sha256,
                        research_grounding.as_ref(),
                    )
                }
                DRAFT_ABANDON_TOOL => {
                    let arguments: HeadArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                    let result = self.manager.abandon(
                        proposal.action_id,
                        request_sha256,
                        arguments.draft_id,
                        arguments.expected_version,
                        arguments.expected_workspace_revision,
                        self.occurred_at_ms,
                    );
                    self.finish(proposal, result)
                }
                _ => Err(DraftToolExecutorError::AttemptMismatch),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

impl ActionReconciler for DraftToolExecutor<'_, '_, '_> {
    type Error = DraftToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if proposal.action_kind == write::FILE_WRITE_TOOL {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
            {
                return Err(DraftToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            return self.execute_file_write(proposal, true);
        }
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != DRAFT_COMMIT_TOOL
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
        {
            return Err(DraftToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        let arguments: HeadArguments = crate::decode_tool_arguments(proposal.input.clone())?;
        let request_sha256 = Self::request_sha256(proposal)?;
        let research_grounding = match self.research_grounding(arguments.draft_id) {
            Ok(receipt) => receipt,
            Err(DraftToolExecutorError::ResearchArtifactRelease(error)) => {
                return self.research_grounding_rejection(proposal, &error);
            }
            Err(error) => return Err(error),
        };
        self.reconcile_commit_with_project_refresh(
            proposal,
            &arguments,
            request_sha256,
            research_grounding.as_ref(),
        )
    }
}

fn draft_error_code(error: &DraftManagerError) -> &'static str {
    match error {
        DraftManagerError::InvalidLimits => "invalid_limits",
        DraftManagerError::InvalidTask => "invalid_task",
        DraftManagerError::WorkspaceRevisionUnavailable(_) => "workspace_revision_unavailable",
        DraftManagerError::ActionConflict(_) => "action_conflict",
        DraftManagerError::UnknownDraft(_) => "unknown_draft",
        DraftManagerError::ForeignTaskDraft(_) => "foreign_task_draft",
        DraftManagerError::DraftClosed(_) => "draft_closed",
        DraftManagerError::StaleVersion { .. } => "stale_version",
        DraftManagerError::StaleOffset { .. } => "stale_offset",
        DraftManagerError::StaleWorkspaceRevision { .. } => "stale_workspace_revision",
        DraftManagerError::CurrentWorkspaceRevisionChanged { .. } => {
            "current_workspace_revision_changed"
        }
        DraftManagerError::AlreadyCurrent => "draft_already_current",
        DraftManagerError::EmptyAppend => "empty_append",
        DraftManagerError::AppendTooLarge { .. } => "append_too_large",
        DraftManagerError::DraftTooLarge { .. } => "draft_too_large",
        DraftManagerError::ReplaySubset => "replay_subset",
        DraftManagerError::DivergentReplay { .. } => "divergent_replay",
        DraftManagerError::ReplayHasNoContinuation => "replay_has_no_continuation",
        DraftManagerError::RecoveryRequiresOutputLimit => "recovery_requires_output_limit",
        DraftManagerError::RecoveryRequiresOneToolCall => "recovery_requires_one_tool_call",
        DraftManagerError::RecoveryWrongTool => "recovery_wrong_tool",
        DraftManagerError::RecoveryFragmentIdentityMismatch => {
            "recovery_fragment_identity_mismatch"
        }
        DraftManagerError::UnrecoverableArguments => "unrecoverable_arguments",
        DraftManagerError::AmbiguousRecoveryDraft => "ambiguous_recovery_draft",
        DraftManagerError::AmbiguousRecoveryContinuation => "ambiguous_recovery_continuation",
        DraftManagerError::CorruptChunkSequence => "corrupt_chunk_sequence",
        DraftManagerError::CorruptContentDigest => "corrupt_content_digest",
        DraftManagerError::CorruptUtf8Draft => "corrupt_utf8_draft",
        DraftManagerError::InspectLimit { .. } => "inspect_limit",
        DraftManagerError::InvalidInspectRange => "invalid_inspect_range",
        DraftManagerError::TargetPreimageChanged { .. } => "target_preimage_changed",
        DraftManagerError::EmptyCommit => "empty_commit",
        DraftManagerError::CommitPublicationMismatch { .. } => "commit_publication_mismatch",
        DraftManagerError::Overflow => "overflow",
        DraftManagerError::Store(_) => "draft_store",
        DraftManagerError::Evidence(_) => "evidence",
        DraftManagerError::Filesystem(_) => "filesystem",
        DraftManagerError::Json(_) => "json",
    }
}

const fn draft_error_recoverable(error: &DraftManagerError) -> bool {
    matches!(
        error,
        DraftManagerError::UnknownDraft(_)
            | DraftManagerError::DraftClosed(_)
            | DraftManagerError::StaleVersion { .. }
            | DraftManagerError::StaleOffset { .. }
            | DraftManagerError::StaleWorkspaceRevision { .. }
            | DraftManagerError::CurrentWorkspaceRevisionChanged { .. }
            | DraftManagerError::AlreadyCurrent
            | DraftManagerError::EmptyAppend
            | DraftManagerError::AppendTooLarge { .. }
            | DraftManagerError::DraftTooLarge { .. }
            | DraftManagerError::ReplaySubset
            | DraftManagerError::DivergentReplay { .. }
            | DraftManagerError::ReplayHasNoContinuation
            | DraftManagerError::InspectLimit { .. }
            | DraftManagerError::InvalidInspectRange
            | DraftManagerError::TargetPreimageChanged { .. }
            | DraftManagerError::EmptyCommit
    )
}

#[derive(Debug, Error)]
pub enum DraftToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned draft-tool attempt. Reuse the returned write_id and its matching path; inspect reads only that staged draft. To read another file, call file.read; if its schema is absent, reload it with catalog.load(name=file.read). Loading runs no file action.")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("draft arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("draft observation evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("draft reconciliation failed: {0}")]
    Draft(#[from] DraftManagerError),
    #[error(transparent)]
    ResearchArtifactRelease(#[from] ResearchArtifactReleaseError),
    #[error("project-context reconciliation failed: {0}")]
    ProjectCatalog(#[from] ProjectCatalogError),
}

#[cfg(test)]
mod tests {
    use super::draft_error_recoverable;
    use crate::draft::DraftManagerError;
    use local_ai_core::{DraftId, Sha256Digest};

    #[test]
    fn only_model_repairable_draft_failures_are_marked_recoverable() {
        assert!(draft_error_recoverable(&DraftManagerError::StaleVersion {
            expected: 2,
            actual: 1,
        }));
        assert!(draft_error_recoverable(
            &DraftManagerError::TargetPreimageChanged {
                expected: None,
                actual: Some(Sha256Digest::hash(b"foreign")),
            }
        ));
        assert!(!draft_error_recoverable(
            &DraftManagerError::CorruptContentDigest
        ));
        assert!(!draft_error_recoverable(
            &DraftManagerError::ForeignTaskDraft(DraftId::new())
        ));
        assert!(!draft_error_recoverable(
            &DraftManagerError::RecoveryFragmentIdentityMismatch
        ));
    }
}
